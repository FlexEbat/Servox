package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"servox/internal/auth"
	"servox/internal/config"
	"servox/internal/store"
	"time"
)

func auditCommand(ctx context.Context, args []string, get func(string) string, out, errOut io.Writer) int {
	if len(args) != 2 || args[1] != "verify" {
		_, _ = fmt.Fprintln(errOut, usage)
		return 2
	}
	dir, e := config.DataDirectory(get)
	if e != nil {
		_, _ = fmt.Fprintln(errOut, "cannot locate private storage")
		return 1
	}
	v, e := store.VerifyExistingAudit(ctx, dir)
	if e != nil {
		switch {
		case errors.Is(e, store.ErrNoAuditStore):
			_, _ = fmt.Fprintln(errOut, "existing private storage is required")
		case errors.Is(e, store.ErrOpenAudit):
			_, _ = fmt.Fprintln(errOut, "cannot open private storage")
		default:
			_, _ = fmt.Fprintln(errOut, "cannot verify audit chain")
		}
		return 1
	}
	if !v.OK {
		_, _ = fmt.Fprintf(errOut, "audit chain is broken at event %d (verified through %d)\n", v.FirstBroken, v.OKThrough)
		return 1
	}
	if _, e = fmt.Fprintf(out, "Audit verified through event %d.\n", v.OKThrough); e != nil {
		return 1
	}
	return 0
}
func auditMaintenance(ctx context.Context, s *auth.Service, log *slog.Logger, interval time.Duration) {
	timer := time.NewTicker(interval)
	defer timer.Stop()
	for {
		if e := s.PruneAudit(ctx); e != nil && ctx.Err() == nil {
			log.Warn("audit retention could not complete")
		}
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
	}
}
