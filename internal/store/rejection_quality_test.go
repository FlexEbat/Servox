package store

import (
	"testing"
	"time"
)

func TestStorageEncodingRejectsInvalidInputsAndYears(t *testing.T) {
	var b DBBool
	v, e := b.Value()
	if e != nil || v != int64(0) {
		t.Fatal(v, e)
	}
	b = true
	v, e = b.Value()
	if e != nil || v != int64(1) {
		t.Fatal(v, e)
	}
	if _, e := (UTC{Time: time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)}).Value(); e == nil {
		t.Fatal("unrepresentable year accepted")
	}
	var role Role
	if e := role.Scan(struct{}{}); e == nil {
		t.Fatal("unsupported wire type accepted")
	}
	s := newStore(t)
	var value string
	if e := s.main.QueryRow("SELECT servox_fold(NULL)").Scan(&value); e == nil {
		t.Fatal("null group name accepted")
	}
}
func TestIncompleteCatalogAndCorruptSettingsAreErrors(t *testing.T) {
	db := memDB(t)
	if _, e := db.Exec("CREATE TABLE setting(key TEXT, value TEXT); INSERT INTO setting VALUES('a','not JSON')"); e != nil {
		t.Fatal(e)
	}
	s := &Store{main: db}
	if values, e := s.GetSettings(); e == nil || values != nil {
		t.Fatal("invalid serialized setting returned")
	}
	if _, e := s.CreateServerGroup(t.Context(), NewServerGroup{Name: "one"}); e == nil {
		t.Fatal("accepted unusable schema")
	}
	if _, _, e := s.ListServerGroups(t.Context(), ServerGroupFilter{}, Page{Limit: 2}); e == nil {
		t.Fatal("empty list masked unusable schema")
	}
}
