package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"testing"
)

type authFixtureConnector struct {
	drv    driver.Driver
	dsn    string
	before func(string) error
}

func (c authFixtureConnector) Driver() driver.Driver { return c.drv }
func (c authFixtureConnector) Connect(context.Context) (driver.Conn, error) {
	raw, e := c.drv.Open(c.dsn)
	if e != nil {
		return nil, e
	}
	return &authFixtureConn{raw, c.before}, nil
}

type authFixtureConn struct {
	driver.Conn
	before func(string) error
}

func (c *authFixtureConn) ExecContext(ctx context.Context, q string, args []driver.NamedValue) (driver.Result, error) {
	if e := c.before(q); e != nil {
		return nil, e
	}
	return c.Conn.(driver.ExecerContext).ExecContext(ctx, q, args)
}
func (c *authFixtureConn) QueryContext(ctx context.Context, q string, args []driver.NamedValue) (driver.Rows, error) {
	if e := c.before(q); e != nil {
		return nil, e
	}
	return c.Conn.(driver.QueryerContext).QueryContext(ctx, q, args)
}
func (c *authFixtureConn) BeginTx(ctx context.Context, o driver.TxOptions) (driver.Tx, error) {
	return c.Conn.(driver.ConnBeginTx).BeginTx(ctx, o)
}

// AuthFaultFixture is compiled ONLY into internal/store's test binary. It
// creates an in-memory current SQLite database, never opens a filesystem path, and
// lets the external integration test fail one genuine statement at a time.
func AuthFaultFixture(t *testing.T, before func(string) error) *Store {
	t.Helper()
	base := memDB(t)
	db := sql.OpenDB(authFixtureConnector{base.Driver(), "file::memory:?_pragma=foreign_keys(1)", before})
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = db.Close() })
	if _, e := db.Exec(metaV1); e != nil {
		t.Fatal(e)
	}
	if _, e := db.Exec(mainV1); e != nil {
		t.Fatal(e)
	}
	if _, e := db.Exec(mainV2); e != nil {
		t.Fatal(e)
	}
	return &Store{main: db, mainVersion: mainSchemaVersion}
}
