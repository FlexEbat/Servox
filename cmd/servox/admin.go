package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"servox/internal/auth"
	"servox/internal/config"
	"servox/internal/secrets"
	"servox/internal/store"
	"servox/internal/validate"
	"strings"
)

func adminCommand(ctx context.Context, args []string, get func(string) string, out, errOut io.Writer) int {
	positional := make([]string, 0, 2)
	asJSON := false
	for _, a := range args[1:] {
		if a == "--json" && !asJSON {
			asJSON = true
			continue
		}
		if strings.HasPrefix(a, "-") {
			_, _ = fmt.Fprintln(errOut, usage)
			return 2
		}
		positional = append(positional, a)
	}
	if len(positional) == 1 && positional[0] == "enable-local-login" {
		positional = append(positional, "")
	}
	if len(positional) != 2 {
		_, _ = fmt.Fprintln(errOut, usage)
		return 2
	}
	op, rawName := positional[0], positional[1]
	open := store.OpenForAdmin
	check := (*store.Store).CheckKey
	auditOp := op
	name, _ := validate.Username(rawName)
	switch op {
	case "mfa-enrollment":
		if rawName != "optional" && rawName != "required" {
			_, _ = fmt.Fprintln(errOut, usage)
			return 2
		}
		open, check = store.OpenExisting, (*store.Store).VerifyKey
		auditOp, name = op+"-"+rawName, ""
	case "create", "reset-password", "unlock", "disable-2fa", "enable-local-login":
	default:
		_, _ = fmt.Fprintln(errOut, usage)
		return 2
	}
	dir, e := config.DataDirectory(get)
	if e != nil {
		_, _ = fmt.Fprintln(errOut, e)
		return 1
	}
	key, fallback, e := secrets.Load(get)
	if e != nil {
		_, _ = fmt.Fprintln(errOut, e)
		return 1
	}
	defer key.Wipe()
	logger := slog.New(slog.NewJSONHandler(errOut, nil))
	if fallback {
		logger.Warn("using the SERVOX_MASTER_KEY environment fallback; prefer a credential file")
	}
	db, e := open(dir)
	if e != nil {
		_, _ = fmt.Fprintln(errOut, "cannot open private storage")
		return 1
	}
	defer func() { _ = db.Close() }()
	if e = check(db, ctx, key); e != nil {
		_, _ = fmt.Fprintln(errOut, "cannot verify protected storage")
		return 1
	}
	svc := auth.New(db, key)
	ctx = auth.LocalAuditContext(ctx, auditOp)
	res, e := svc.LocalAdmin(ctx, op, rawName)
	if e != nil {
		if er := svc.FailedAudit(ctx, auth.MapError(e).Status); er != nil {
			_, _ = fmt.Fprintln(errOut, "cannot record local administration failure")
		}
		logger.Warn("local admin", "action", auditOp, "target", name, "actor_uid", os.Geteuid(), "result", auth.MapError(e).Code)
		return 1
	}
	logger.Info("local admin", "action", auditOp, "target", name, "actor_uid", os.Geteuid(), "result", "success")
	if res.Data != nil {
		if asJSON {
			e = json.NewEncoder(out).Encode(res.Data)
		} else {
			_, e = fmt.Fprintf(out, "Temporary password for %s: %s\n", name, res.TemporaryPassword)
		}
		if e != nil {
			_, _ = fmt.Fprintln(errOut, "cannot deliver command result")
			return 1
		}
	}
	return 0
}
