package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"database/sql/driver"
	"encoding/hex"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"servox/internal/secrets"
	"strings"
	"testing"
	"time"
)

// Faults are injected at the database/sql driver boundary, not into production
// code. All other statements run against a real, temporary on-disk SQLite DB.
var errFixtureIO = errors.New("fixture: SQLite write/read unavailable")

type dbFault struct {
	operation, match string
	occurrence       int
	seen             int
}

func (f *dbFault) fails(op, statement string) bool {
	if op != f.operation || !strings.HasPrefix(statement, f.match) {
		return false
	}
	f.seen++
	return f.seen == f.occurrence
}

type failConnector struct {
	base driver.Driver
	path string
	f    *dbFault
}

func (c failConnector) Driver() driver.Driver { return c.base }
func (c failConnector) Connect(context.Context) (driver.Conn, error) {
	conn, e := c.base.Open(c.path)
	if e != nil {
		return nil, e
	}
	return &failConn{Conn: conn, f: c.f}, nil
}

type failConn struct {
	driver.Conn
	f *dbFault
}

func (c *failConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	if c.f.fails("begin", "") {
		return nil, errFixtureIO
	}
	return c.Conn.(driver.ConnBeginTx).BeginTx(ctx, opts)
}
func (c *failConn) ExecContext(ctx context.Context, q string, args []driver.NamedValue) (driver.Result, error) {
	if c.f.fails("exec", q) {
		return nil, errFixtureIO
	}
	return c.Conn.(driver.ExecerContext).ExecContext(ctx, q, args)
}
func (c *failConn) QueryContext(ctx context.Context, q string, args []driver.NamedValue) (driver.Rows, error) {
	if c.f.fails("query", q) {
		return nil, errFixtureIO
	}
	return c.Conn.(driver.QueryerContext).QueryContext(ctx, q, args)
}
func TestInterruptedMigrationLeavesLegacyDataUntouched(t *testing.T) {
	for _, test := range []struct {
		name, op, prefix string
		n                int
	}{
		{"journal", "query", "PRAGMA journal_mode", 1}, {"transaction", "begin", "", 1},
		{"version", "query", "PRAGMA user_version", 1}, {"metadata lookup", "query", "SELECT count(*) FROM sqlite_schema", 1},
		{"catalog read", "query", "SELECT type,name,sql", 1}, {"rename", "exec", "ALTER TABLE setting", 1},
		{"metadata creation", "exec", metaV1, 1}, {"schema creation", "exec", mainV1, 1},
		{"legacy copy", "exec", "INSERT INTO setting(key,value) SELECT", 1},
		{"legacy cleanup", "exec", "DROP TABLE servox_legacy_setting", 1},
		{"postcondition catalog", "query", "SELECT type,name,sql", 2},
		{"stored version", "exec", "INSERT INTO meta(key,value)", 1}, {"version marker", "exec", "PRAGMA user_version=1", 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			file := filepath.Join(t.TempDir(), "main.db")
			control, e := sql.Open("sqlite", file)
			if e != nil {
				t.Fatal(e)
			}
			defer func() { _ = control.Close() }()
			if _, e = control.Exec("CREATE TABLE setting(key TEXT PRIMARY KEY, value TEXT NOT NULL); INSERT INTO setting VALUES('keep','true')"); e != nil {
				t.Fatal(e)
			}
			f := &dbFault{operation: test.op, match: test.prefix, occurrence: test.n}
			db := sql.OpenDB(failConnector{control.Driver(), file, f})
			db.SetMaxOpenConns(1)
			defer func() { _ = db.Close() }()
			if e = migrate(db, mainV1); !errors.Is(e, errFixtureIO) {
				t.Fatalf("expected injected failure, got %v", e)
			}
			var row string
			var version, partial int
			if e := control.QueryRow("SELECT value FROM setting WHERE key='keep'").Scan(&row); e != nil || row != "true" {
				t.Fatalf("lost legacy data: %s %v", row, e)
			}
			if e := control.QueryRow("PRAGMA user_version").Scan(&version); e != nil || version != 0 {
				t.Fatalf("stamped on failure: %d %v", version, e)
			}
			if e := control.QueryRow("SELECT count(*) FROM sqlite_schema WHERE name IN ('servox_legacy_setting','meta','server_group')").Scan(&partial); e != nil || partial != 0 {
				t.Fatalf("partial migration remains: %d %v", partial, e)
			}
		})
	}
}

// The observation channel is signaled by the real SQLite driver only after its
// rollback has returned. This makes an automatic-before-explicit ordering
// deterministic without sleeps or reaching into database/sql internals.
type rotationWitness struct {
	begun       context.Context
	rolled      chan struct{}
	rollbackErr error
	commits     int
}
type witnessConnector struct {
	failConnector
	w *rotationWitness
}

func (c witnessConnector) Connect(ctx context.Context) (driver.Conn, error) {
	base, e := c.failConnector.Connect(ctx)
	if e != nil {
		return nil, e
	}
	return &witnessConn{base.(*failConn), c.w}, nil
}

type witnessConn struct {
	*failConn
	w *rotationWitness
}

func (c *witnessConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	tx, e := c.failConn.BeginTx(ctx, opts)
	if e != nil {
		return nil, e
	}
	c.w.begun = ctx
	return &witnessTx{tx, c.w}, nil
}

type witnessTx struct {
	driver.Tx
	w *rotationWitness
}

func (tx *witnessTx) Rollback() error {
	e := tx.Tx.Rollback()
	tx.w.rollbackErr = e
	close(tx.w.rolled)
	return e
}
func (tx *witnessTx) Commit() error { tx.w.commits++; return tx.Tx.Commit() }

func TestS1_6CancelBeforeCommitAndRetry(t *testing.T) {
	t.Run("BUG-23 cancellation during row wrapping acknowledges rollback and permits immediate retry", func(t *testing.T) {
		s := newStore(t)
		a, b := fixtureKey(t), fixtureKey(t)
		if e := s.CheckKey(t.Context(), a); e != nil {
			t.Fatal(e)
		}
		secret := secrets.New([]byte("disposable cancellation example"))
		defer secret.Wipe()
		initial, e := secrets.Seal(a, "variable.value_enc", 1, secret)
		if e != nil {
			t.Fatal(e)
		}
		secureRow(t, s, "variable", map[string]any{"scope_type": "global", "value_enc": initial})
		original := s.main
		w := &rotationWitness{rolled: make(chan struct{})}
		traced := sql.OpenDB(witnessConnector{failConnector{original.Driver(), filepath.Join(s.dir, "main.db"), &dbFault{}}, w})
		traced.SetMaxOpenConns(1)
		s.main = traced
		defer func() { s.main = original; _ = traced.Close() }()
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		backup, e := s.Rekey(ctx, a, b, func(string, int64, string) (string, error) {
			cancel()
			if w.begun == nil {
				t.Fatal("missing driver transaction")
			}
			if w.begun.Err() != nil {
				// When the driver transaction has inherited cancellation, give that
				// automatic rollback the first turn, before returning from wrapping.
				select {
				case <-w.rolled:
				case <-time.After(5 * time.Second):
					t.Fatal("canceled database/sql transaction did not roll back")
				}
			}
			return "", ctx.Err()
		})
		select {
		case <-w.rolled:
		default:
			t.Fatal("no driver rollback acknowledgement")
		}
		if w.rollbackErr != nil || w.commits != 0 || !errors.Is(e, context.Canceled) || backup != "" {
			t.Fatal("confirmed pre-commit cancellation left an ambiguous recovery receipt")
		}
		names, e := filepath.Glob(filepath.Join(s.dir, "main-before-rekey-*.db"))
		if e != nil || len(names) != 0 {
			t.Fatal("interrupted rotation left a blocking copy")
		}
		s.main = original
		var old string
		if e = s.main.QueryRow("SELECT value_enc FROM variable WHERE id=1").Scan(&old); e != nil || old != initial || s.CheckKey(t.Context(), a) != nil || !errors.Is(s.CheckKey(t.Context(), b), ErrWrongKey) {
			t.Fatal("old data or old key changed")
		}
		out, e := s.Rekey(t.Context(), a, b, func(p string, i int64, v string) (string, error) { return secrets.Rewrap(a, b, p, i, v) })
		if e != nil || out == "" || s.CheckKey(t.Context(), b) != nil {
			t.Fatal("immediate retry did not complete", e)
		}
		var enc string
		if e = s.main.QueryRow("SELECT value_enc FROM variable WHERE id=1").Scan(&enc); e != nil {
			t.Fatal(e)
		}
		now, e := secrets.Open(b, "variable.value_enc", 1, enc)
		if e != nil || !bytes.Equal(now.Reveal(), secret.Reveal()) {
			t.Fatal("retried rotation changed fixture content")
		}
		now.Wipe()
	})
}

func TestS1_6PreexistingRecoveryCheckedFirst(t *testing.T) {
	t.Run("BUG-24 recovery receipt precedes opening source or allocating a second backup", func(t *testing.T) {
		dir := privateStoreDir(t)
		generation := "synthetic recovery generation"
		id := sha256.Sum256([]byte(generation))
		existing := filepath.Join(dir, "main-before-rekey-"+hex.EncodeToString(id[:])+".db")
		data := []byte("existing independent recovery copy")
		if e := os.WriteFile(existing, data, 0600); e != nil {
			t.Fatal(e)
		}
		first, e := os.Stat(existing)
		if e != nil {
			t.Fatal(e)
		}
		// The missing source is intentional. Opening it for a second online
		// backup would create main.db instead of reporting the already-held file.
		snapshot, e := backupMain(t.Context(), dir, generation)
		if e == nil || snapshot.path != existing || snapshot.identity != nil {
			t.Fatal("existing recovery location was not returned before backup work")
		}
		names, e := os.ReadDir(dir)
		if e != nil || len(names) != 1 || names[0].Name() != filepath.Base(existing) {
			t.Fatal("touched the source or allocated a second backup")
		}
		after, e := os.Stat(existing)
		if e != nil || !os.SameFile(first, after) {
			t.Fatal("replaced existing recovery file")
		}
		got, e := os.ReadFile(existing) // #nosec G304 -- Explicitly created inside this test's private directory.
		if e != nil || !bytes.Equal(got, data) {
			t.Fatal("existing recovery file changed")
		}
	})
}

func TestS1_6RekeyCancellationBoundaries(t *testing.T) {
	s := newStore(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	nofn := func(*Tx) error { t.Fatal("unavailable transaction entered application callback"); return nil }
	if rb, e := s.rekeyTransaction(ctx, nofn); rb || !errors.Is(e, context.Canceled) {
		t.Fatal("canceled connection acquisition", e)
	}
	f := &dbFault{operation: "begin", occurrence: 1}
	broken := sql.OpenDB(failConnector{s.main.Driver(), filepath.Join(s.dir, "main.db"), f})
	defer func() { _ = broken.Close() }()
	if rb, e := (&Store{main: broken}).rekeyTransaction(t.Context(), nofn); rb || !errors.Is(e, errFixtureIO) {
		t.Fatal("failed BEGIN reported as rollback or success", e)
	}
	ctx, cancel = context.WithCancel(t.Context())
	defer cancel()
	rb, e := s.rekeyTransaction(ctx, func(tx *Tx) error {
		if _, e := tx.db.ExecContext(ctx, "INSERT INTO setting(key,value) VALUES('cancel_boundary','true')"); e != nil {
			t.Fatal(e)
		}
		cancel()
		return nil
	})
	if !rb || !errors.Is(e, context.Canceled) {
		t.Fatal("cancellation immediately before commit was not rolled back", e)
	}
	if _, ok, e := s.GetSetting(t.Context(), "cancel_boundary"); e != nil || ok {
		t.Fatal("canceled transaction persisted a row")
	}
}

func TestS1_6LateRecoveryPublicationStillNoReplace(t *testing.T) {
	source := newStore(t)
	dir := privateStoreDir(t)
	if snap, e := backupMain(t.Context(), "invalid\x00directory", "g"); e == nil || snap.path != "" {
		t.Fatal("preflight filesystem error treated as a valid recovery copy")
	}
	f, e := os.CreateTemp(dir, "scratch-")
	if e != nil {
		t.Fatal(e)
	}
	defer func() { _ = f.Close() }()
	uri := (&url.URL{Scheme: "file", Path: f.Name()}).String()
	if e = copyOnline(t.Context(), source.dir, uri); e != nil {
		t.Fatal(e)
	}
	dest := recoveryPath(dir, "g")
	if e = os.WriteFile(dest, []byte("existing recovery content"), 0600); e != nil {
		t.Fatal(e)
	}
	snap, e := publishSnapshot(t.Context(), dir, f, uri, "g")
	if !errors.Is(e, os.ErrExist) || snap.path != dest || snap.identity != nil || snap.discard() {
		t.Fatal("late competing file was claimed or replaced")
	}
	got, e := os.ReadFile(dest) // #nosec G304 -- Explicit test-owned temporary recovery path.
	if e != nil || string(got) != "existing recovery content" {
		t.Fatal("late publication overwrote a file")
	}
}
