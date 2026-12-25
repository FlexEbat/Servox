package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"servox/internal/auth"
	"servox/internal/config"
	"servox/internal/httpapi"
	"servox/internal/secrets"
	"servox/internal/store"
	"servox/web"
	"syscall"
	"time"
)

func main() {
	ctx, finish := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Getenv, os.Stdout, os.Stderr)
	finish()
	os.Exit(code)
}
func run(ctx context.Context, args []string, get func(string) string, out, errOut io.Writer) int {
	return runProtected(ctx, args, get, out, errOut, secrets.ProtectProcess)
}

const usage = "Usage: servox serve | keygen --out PATH | rekey --new-key-file PATH | audit verify | admin mfa-enrollment optional|required | admin enable-local-login | admin create|reset-password|unlock|disable-2fa NAME [--json]"

func runProtected(ctx context.Context, args []string, get func(string) string, out, errOut io.Writer, protect func() error) int {
	if len(args) == 0 || (args[0] != "serve" && args[0] != "keygen" && args[0] != "rekey" && args[0] != "admin" && args[0] != "audit") || (args[0] == "serve" && len(args) != 1) {
		_, _ = fmt.Fprintln(errOut, usage)
		return 2
	}
	if e := protect(); e != nil {
		_, _ = fmt.Fprintln(errOut, "cannot disable process dumping")
		return 1
	}
	if args[0] == "audit" {
		return auditCommand(ctx, args, get, out, errOut)
	}
	if args[0] == "admin" {
		return adminCommand(ctx, args, get, out, errOut)
	}
	if args[0] != "serve" {
		return keyCommand(ctx, args, get, out, errOut)
	}
	c, e := config.Load(get)
	if e != nil {
		_, _ = fmt.Fprintln(errOut, e)
		return 1
	}
	var handler slog.Handler
	lo := &slog.HandlerOptions{Level: c.LogLevel}
	if c.LogFormat == "text" {
		handler = slog.NewTextHandler(out, lo)
	} else {
		handler = slog.NewJSONHandler(out, lo)
	}
	log := slog.New(handler)
	var pair tls.Certificate
	if c.TLSCert != "" {
		pair, e = tls.LoadX509KeyPair(c.TLSCert, c.TLSKey)
		if e != nil {
			_, _ = fmt.Fprintln(errOut, "unable to load TLS certificate and key")
			return 1
		}
	}
	assets, e := web.Assets()
	if e != nil {
		_, _ = fmt.Fprintln(errOut, "unable to open the embedded web interface") // servox-cov:uncovered: fs.Sub is given the constant valid path dist in the compiled embed.FS.
		return 1                                                                 // servox-cov:uncovered: The asset-error exit requires a failing constant-path embed.FS lookup.
	}
	key, fallback, e := secrets.Load(get)
	if e != nil {
		_, _ = fmt.Fprintln(errOut, e)
		return 1
	}
	defer key.Wipe()
	if fallback {
		log.Warn("using the SERVOX_MASTER_KEY environment fallback; prefer a credential file")
	}
	storage, e := store.OpenForServe(ctx, c.DataDir, key)
	if e != nil {
		_, _ = fmt.Fprintln(errOut, e)
		return 1
	}
	defer func() {
		if e := storage.Close(); e != nil {
			log.Error("storage close failed") // servox-cov:uncovered: The real registered SQLite driver has no portable end-of-process close failure trigger.
		}
	}()
	if e = storage.CheckKey(ctx, key); e != nil {
		if errors.Is(e, store.ErrWrongKey) {
			_, _ = fmt.Fprintln(errOut, store.ErrWrongKey)
		} else {
			_, _ = fmt.Fprintln(errOut, "cannot verify protected storage")
		}
		return 1
	}
	authentication := auth.New(storage, key)
	base := c.BaseURL
	if base == "" {
		proto := "http"
		if c.TLSCert != "" {
			proto = "https"
		}
		base = proto + "://" + c.Listen
	}
	authentication.ConfigureOIDC(base, c.OutboundAllowPrivate)
	authentication.ConfigureHostKeyCapabilities(c.HostKeyTargets, c.HostFactsTargets, c.ServiceProofTargets, c.ServiceUser)
	authentication.ConfigureHostKeyNames(c.HostKeyNames)
	jobs, stopJobs := context.WithCancel(ctx)
	doneJobs := make(chan struct{})
	go func() { defer close(doneJobs); auditMaintenance(jobs, authentication, log, 24*time.Hour) }()
	defer func() { stopJobs(); <-doneJobs }()
	srv := &http.Server{Handler: httpapi.New(httpapi.Options{Auth: authentication, Assets: assets, BaseURL: c.BaseURL, BehindProxy: c.BehindProxy, TrustedProxies: c.TrustedProxies, MaxBodyBytes: c.MaxBodyBytes, Log: log}), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 120 * time.Second, MaxHeaderBytes: 1 << 20}
	var listenConfig net.ListenConfig
	listener, e := listenConfig.Listen(ctx, "tcp", c.Listen)
	if e != nil {
		_, _ = fmt.Fprintln(errOut, e)
		return 1
	}
	if c.TLSCert != "" {
		listener = tls.NewListener(listener, &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair}})
	}
	setup, e := authentication.Bootstrap(ctx)
	if e != nil {
		_ = listener.Close()
		_, _ = fmt.Fprintln(errOut, "cannot initialize first-user setup")
		return 1
	}
	if setup != "" {
		log.Log(ctx, slog.LevelError, "first administrator setup token; keep private", "setup_token", setup)
	}
	log.Info("server listening", "address", listener.Addr().String(), "schema_version", storage.SchemaVersion())
	return serveUntilStopped(ctx, srv, listener, 5*time.Second, log, errOut)
}

func keyCommand(ctx context.Context, args []string, get func(string) string, out, errOut io.Writer) int {
	gen := args[0] == "keygen"
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	name := "new-key-file"
	if gen {
		name = "out"
	}
	path := fs.String(name, "", "key file")
	asJSON := fs.Bool("json", false, "machine-readable result")
	if e := fs.Parse(args[1:]); e != nil || *path == "" || fs.NArg() != 0 {
		_, _ = fmt.Fprintln(errOut, usage)
		return 2
	}
	if gen {
		fingerprint, e := secrets.GenerateFile(*path)
		if e != nil {
			_, _ = fmt.Fprintln(errOut, e)
			return 1
		}
		if *asJSON {
			e = json.NewEncoder(out).Encode(map[string]string{"fingerprint": fingerprint})
		} else {
			_, e = fmt.Fprintln(out, fingerprint)
		}
		return keyResult(e, errOut)
	}
	dir, e := config.DataDirectory(get)
	if e != nil {
		_, _ = fmt.Fprintln(errOut, e)
		return 1
	}
	old, fallback, e := secrets.Load(get)
	if e != nil {
		_, _ = fmt.Fprintln(errOut, e)
		return 1
	}
	defer old.Wipe()
	if fallback {
		_, _ = fmt.Fprintln(errOut, "warning: using SERVOX_MASTER_KEY; prefer a credential file")
	}
	next, e := secrets.ReadKeyFile(*path)
	if e != nil {
		_, _ = fmt.Fprintln(errOut, e)
		return 1
	}
	defer next.Wipe()
	data, e := store.ManagedOpen(dir, true)
	if e != nil {
		_, _ = fmt.Fprintln(errOut, e)
		return 1
	}
	defer func() { _ = data.Close() }()
	backup, e := data.Rekey(ctx, old, next, func(p string, id int64, val string) (string, error) { return secrets.Rewrap(old, next, p, id, val) })
	if e != nil {
		switch {
		case errors.Is(e, store.ErrWrongKey):
			_, _ = fmt.Fprintln(errOut, store.ErrWrongKey)
		case errors.Is(e, store.ErrOpaqueOIDC):
			_, _ = fmt.Fprintln(errOut, store.ErrOpaqueOIDC)
		case backup != "":
			_, _ = fmt.Fprintf(errOut, "key rotation failed; check the retained recovery path %q. Keep both keys and verify the active database and backup on copies before retrying.\n", backup)
		default:
			_, _ = fmt.Fprintln(errOut, "key rotation failed; verify the active key before restarting")
		}
		return 1
	}
	if *asJSON {
		e = json.NewEncoder(out).Encode(map[string]any{"changed": backup != "", "backup": backup})
	} else if backup == "" {
		_, e = fmt.Fprintln(out, "already using this master key")
	} else {
		_, e = fmt.Fprintln(out, "Backup:", backup)
	}
	return keyResult(e, errOut)
}
func keyResult(err error, errOut io.Writer) int {
	if err != nil {
		_, _ = fmt.Fprintln(errOut, "key operation completed but confirmation output failed")
		return 1
	}
	return 0
}

// serveUntilStopped joins the serving goroutine and gives active requests a
// bounded window to finish. Its listener and deadline are explicit for tests.
func serveUntilStopped(ctx context.Context, srv *http.Server, listener net.Listener, grace time.Duration, log *slog.Logger, errOut io.Writer) int {
	var e error
	exited := make(chan error, 1)
	go func() { exited <- srv.Serve(listener) }()
	select {
	case <-ctx.Done():
		shut, cancel := context.WithTimeout(context.Background(), grace)
		defer cancel()
		if e := srv.Shutdown(shut); e != nil {
			_ = srv.Close()
			_, _ = fmt.Fprintln(errOut, "shutdown timed out")
			return 1
		}
		e = <-exited
	case e = <-exited:
	}
	if e != nil && !errors.Is(e, http.ErrServerClosed) {
		_, _ = fmt.Fprintln(errOut, e)
		return 1
	}
	log.Info("server stopped")
	return 0
}
