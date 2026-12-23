package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestPublicValuesAndTransactionReads(t *testing.T) {
	s := newStore(t)
	if e := s.Tx(t.Context(), func(tx *Tx) error {
		if e := tx.PutSetting(t.Context(), "local", json.RawMessage("42")); e != nil {
			return e
		}
		v, ok, e := tx.GetSetting(t.Context(), "local")
		if !ok || string(v) != "42" {
			t.Fatalf("transaction lost value: %s %t", v, ok)
		}
		return e
	}); e != nil {
		t.Fatal(e)
	}
	g, e := s.CreateServerGroup(t.Context(), NewServerGroup{Name: "position"})
	if e != nil {
		t.Fatal(e)
	}
	p := 12
	if got, ok, e := s.UpdateServerGroup(t.Context(), g.ID, ServerGroupPatch{Position: &p}); e != nil || !ok || got.Position != p {
		t.Fatal(got, ok, e)
	}
	if _, e := Role("not-a-role").Value(); e == nil {
		t.Fatal("serialized unknown role")
	}
}
func TestMalformedRowCannotYieldPartialResult(t *testing.T) {
	db := memDB(t)
	s := &Store{main: db}
	if _, e := db.Exec("CREATE TABLE setting(key TEXT,value TEXT); INSERT INTO setting VALUES(NULL,'true'); CREATE TABLE server_group(id TEXT,name TEXT,position INTEGER); INSERT INTO server_group VALUES('not-numeric','a',0)"); e != nil {
		t.Fatal(e)
	}
	if v, e := s.GetSettings(); e == nil || v != nil {
		t.Fatal(v, e)
	}
	if v, n, e := s.ListServerGroups(t.Context(), ServerGroupFilter{}, Page{Limit: 2}); e == nil || v != nil || n != 0 {
		t.Fatal(v, n, e)
	}
}

type badCatalog struct{ db *sql.DB }

func (q badCatalog) Query(string, ...any) (*sql.Rows, error) {
	return q.db.Query("SELECT NULL,'name','schema'")
}
func TestMigrationInputAndLegacyMetadata(t *testing.T) {
	if _, e := catalog(badCatalog{memDB(t)}); e == nil {
		t.Fatal("accepted malformed catalog")
	}
	db := memDB(t)
	if _, e := db.Exec("PRAGMA user_version=9"); e != nil {
		t.Fatal(e)
	}
	if _, e := readVersion(db); e == nil {
		t.Fatal("accepted future native marker")
	}
	if _, ok := supportedLegacy(schemaKey{"view", "meta"}, "", true); ok {
		t.Fatal("unsupported object treated as a legacy table")
	}
	for _, ddl := range []string{metaV1, "CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT NOT NULL)"} {
		dir := t.TempDir()
		control, e := openFile(filepath.Join(dir, "main.db"))
		if e != nil {
			t.Fatal(e)
		}
		if _, e = control.Exec(ddl); e != nil {
			t.Fatal(e)
		}
		if _, e = control.Exec("INSERT INTO meta VALUES('preserve','value')"); e != nil {
			t.Fatal(e)
		}
		if e = migrate(control, "invalid SQL"); e == nil {
			t.Fatal("accepted invalid expected schema")
		}
		if e = migrate(control, mainV1); e != nil {
			t.Fatal(e)
		}
		var v string
		if e = control.QueryRow("SELECT value FROM meta WHERE key='preserve'").Scan(&v); e != nil || v != "value" {
			t.Fatal(v, e)
		}
		if e = control.Close(); e != nil {
			t.Fatal(e)
		}
	}
}
func TestRelativeStoreRequiresAnExistingWorkingDirectory(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	if e := os.Remove(dir); e != nil {
		t.Fatal(e)
	}
	if _, e := Open("."); e == nil {
		t.Fatal("opened a store under a deleted working directory")
	}
}
func TestListQueryFailureDoesNotReturnTheEarlierCount(t *testing.T) {
	file := filepath.Join(t.TempDir(), "main.db")
	base, e := openFile(file)
	if e != nil {
		t.Fatal(e)
	}
	defer func() { _ = base.Close() }()
	if e = migrate(base, mainV1); e != nil {
		t.Fatal(e)
	}
	f := &dbFault{operation: "query", match: "SELECT id,name,position FROM server_group", occurrence: 1}
	fault := sql.OpenDB(failConnector{base.Driver(), file, f})
	defer func() { _ = fault.Close() }()
	s := &Store{main: fault}
	if items, n, e := s.ListServerGroups(t.Context(), ServerGroupFilter{}, Page{Limit: 1}); !errors.Is(e, errFixtureIO) || items != nil || n != 0 {
		t.Fatal(items, n, e)
	}
}

type incompleteCatalogConnector struct{ failConnector }

func (c incompleteCatalogConnector) Connect(ctx context.Context) (driver.Conn, error) {
	conn, e := c.failConnector.Connect(ctx)
	if e != nil {
		return nil, e
	}
	return &incompleteCatalogConn{failConn: conn.(*failConn)}, nil
}

type incompleteCatalogConn struct {
	*failConn
	n int
}
type emptySnapshot struct{ driver.Rows }

func (emptySnapshot) Next([]driver.Value) error { return io.EOF }
func (c *incompleteCatalogConn) QueryContext(ctx context.Context, q string, args []driver.NamedValue) (driver.Rows, error) {
	rows, e := c.failConn.QueryContext(ctx, q, args)
	if e != nil {
		return nil, e
	}
	if q == "SELECT type,name,sql FROM sqlite_schema WHERE name NOT GLOB 'sqlite_*' AND sql IS NOT NULL" {
		c.n++
		if c.n == 2 {
			return emptySnapshot{rows}, nil
		}
	}
	return rows, nil
}
func TestSchemaPostconditionFailureRollsBack(t *testing.T) {
	file := filepath.Join(t.TempDir(), "main.db")
	real, e := openFile(file)
	if e != nil {
		t.Fatal(e)
	}
	defer func() { _ = real.Close() }()
	inconsistent := sql.OpenDB(incompleteCatalogConnector{failConnector{real.Driver(), file, &dbFault{}}})
	defer func() { _ = inconsistent.Close() }()
	if e := migrate(inconsistent, mainV1); e == nil {
		t.Fatal("stamped an incomplete catalog")
	}
	var v, n int
	if e := real.QueryRow("PRAGMA user_version").Scan(&v); e != nil || v != 0 {
		t.Fatal(v, e)
	}
	if e := real.QueryRow("SELECT count(*) FROM sqlite_schema WHERE name='server_group'").Scan(&n); e != nil || n != 0 {
		t.Fatalf("partial schema persisted: %d %v", n, e)
	}
}
