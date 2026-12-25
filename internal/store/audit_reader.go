package store

import (
	"context"
	"database/sql"
	"errors"
	"golang.org/x/sys/unix"
	"net/url"
	"os"
	"path/filepath"
	"servox/internal/audit"
)

var ErrNoAuditStore = errors.New("existing private storage is required")
var ErrOpenAudit = errors.New("cannot open private storage")

// VerifyExistingAudit opens only a previously initialized main.db. Unlike
// serving, an integrity inspection must not initialize storage or run migrations.
func VerifyExistingAudit(ctx context.Context, dir string) (audit.Verification, error) {
	var zero audit.Verification
	guard, e := os.OpenFile(dir, os.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0) // #nosec G304 -- Only the configured existing directory is opened, checked for ownership and never followed through a symbolic link.
	if e != nil {
		return zero, ErrNoAuditStore
	}
	defer func() { _ = guard.Close() }()
	s := &Store{dir: dir, guard: guard}
	anchor, e := s.checkedDir()
	if e != nil {
		return zero, ErrOpenAudit
	}
	if e = unix.Flock(int(guard.Fd()), unix.LOCK_SH|unix.LOCK_NB); e != nil {
		return zero, ErrOpenAudit
	} // #nosec G115 -- Linux file descriptors fit in int.
	name := filepath.Join(anchor, "main.db")
	info, e := os.Lstat(name)
	if e != nil || !info.Mode().IsRegular() || info.Size() == 0 {
		return zero, ErrNoAuditStore
	}
	u := url.URL{Scheme: "file", Path: name}
	q := u.Query()
	q.Set("mode", "ro")
	q.Add("_pragma", "query_only(1)")
	q.Add("_pragma", "busy_timeout(5000)")
	u.RawQuery = q.Encode()
	// Known registered driver and URL built from the anchored path. SQLite
	// opens lazily: readVersion below verifies both the file and schema.
	s.main, _ = sql.Open("sqlite", u.String())
	defer func() { _ = s.main.Close() }()
	s.main.SetMaxOpenConns(1)
	if n, e := readVersionLimit(s.main, mainSchemaVersion); e != nil || !initializedVersion(n, mainSchemaVersion) {
		return zero, ErrOpenAudit
	}
	return s.VerifyAuditChain(ctx)
}
