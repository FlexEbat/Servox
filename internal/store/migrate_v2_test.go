package store

import (
	"bytes"
	"crypto/ed25519"
	"database/sql"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"servox/internal/secrets"
	"strings"
	"testing"
	"time"
)

func TestMainV2FreshAndControlledV1Upgrade(t *testing.T) {
	dirFresh := privateStoreDir(t)
	fresh, e := Open(dirFresh)
	if e != nil {
		t.Fatal(e)
	}
	if fresh.SchemaVersion() != 2 {
		t.Fatalf("current fresh main schema=%d", fresh.SchemaVersion())
	}
	for _, entry := range []struct {
		db   *sql.DB
		want int
	}{{fresh.main, 2}, {fresh.metrics, 1}} {
		version, e := readVersionLimit(entry.db, entry.want)
		if e != nil || version != entry.want {
			t.Fatal("fresh version markers", version, e)
		}
	}
	if e = verifyCandidateSchema(fresh.main); e != nil {
		t.Fatal(e)
	}
	if _, e = os.Stat(filepath.Join(dirFresh, migrationBackupName)); !os.IsNotExist(e) {
		t.Fatal("fresh installation created migration backup")
	}
	if e = fresh.Close(); e != nil {
		t.Fatal(e)
	}
	dir := privateStoreDir(t)
	main, e := openFile(filepath.Join(dir, "main.db"))
	if e != nil {
		t.Fatal(e)
	}
	metrics, e := openFile(filepath.Join(dir, "metrics.db"))
	if e != nil {
		t.Fatal(e)
	}
	if e = migrate(main, mainV1); e != nil {
		t.Fatal(e)
	}
	if e = migrate(metrics, metricsV1); e != nil {
		t.Fatal(e)
	}
	key, wrong := fixtureKey(t), fixtureKey(t)
	check, e := key.NewCheck("")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = main.Exec(writeCheck, check); e != nil {
		t.Fatal(e)
	}
	if _, e = main.Exec("INSERT INTO setting(key,value) VALUES('retention.jobs_days','54')"); e != nil {
		t.Fatal(e)
	}
	if e = main.Close(); e != nil {
		t.Fatal(e)
	}
	if e = metrics.Close(); e != nil {
		t.Fatal(e)
	}
	backup := filepath.Join(dir, "main.db.pre-v2")
	if s, e := OpenForServe(t.Context(), dir, wrong); !errors.Is(e, ErrWrongKey) || s != nil {
		t.Fatal("wrong key could migrate", e)
	}
	if _, e = os.Lstat(backup); !os.IsNotExist(e) {
		t.Fatal("wrong key created backup")
	}
	s, e := OpenForServe(t.Context(), dir, key)
	if e != nil {
		t.Fatal(e)
	}
	defer func() { _ = s.Close() }()
	if s.SchemaVersion() != 2 {
		t.Fatal("main not upgraded")
	}
	var mv int
	if e = s.metrics.QueryRow("PRAGMA user_version").Scan(&mv); e != nil || mv != 1 {
		t.Fatal("metrics changed schema")
	}
	if v, ok, e := s.GetSetting(t.Context(), "retention.jobs_days"); e != nil || !ok || string(v) != "54" {
		t.Fatal("lost existing setting")
	}
	if e = s.VerifyKey(t.Context(), key); e != nil {
		t.Fatal(e)
	}
	info, e := os.Stat(backup)
	if e != nil || info.Mode().Perm() != 0600 {
		t.Fatal("missing private migration backup")
	}
}

func TestMainV2RekeyCandidateUsesIndependentPurpose(t *testing.T) {
	s := newStore(t)
	old, next := fixtureKey(t), fixtureKey(t)
	if e := s.CheckKey(t.Context(), old); e != nil {
		t.Fatal(e)
	}
	// Synthetic sealed content only; the lifecycle is deliberately not yet exposed.
	var id int64
	secret := secrets.New(make([]byte, 32))
	defer secret.Wipe()
	if e := s.AuthTransaction(t.Context(), func(tx *AuthTx) error {
		card := pinnedKeyCard(t, tx, "migration fixture", time.Unix(100, 0).UTC())
		id = card.ID
		d, e := tx.IssueServiceKeyDraft(id, card.EndpointRevision, card.Name, old, time.Unix(100, 0).UTC())
		if e != nil {
			return e
		}
		sealed, e := secrets.Seal(old, "server_credential_candidate.private_key_enc", id, secret)
		if e != nil {
			return e
		}
		private := ed25519.NewKeyFromSeed(secret.Reveal())
		defer clear(private)
		public := serviceKeyPrefix + base64.StdEncoding.EncodeToString(append([]byte(ed25519WirePrefix), private[ed25519.SeedSize:]...))
		if public == d.PublicKey {
			t.Fatal("duplicate fixture key")
		}
		return tx.exec("INSERT INTO server_credential_candidate(server_id,public_key,private_key_enc,created_at,base_fingerprint,base_created_at,binding,proof_outcome,proof_checked_at,proof_binding,proof_revision) VALUES(?,?,?,?,?,?,?,'','','','')", id, public, sealed, d.CreatedAt, d.Fingerprint, d.CreatedAt, strings.Repeat("a", 64))
	}); e != nil {
		t.Fatal(e)
	}
	if _, e := s.Rekey(t.Context(), old, next, func(p string, i int64, v string) (string, error) { return secrets.Rewrap(old, next, p, i, v) }); e != nil {
		t.Fatal(e)
	}
	var enc string
	if e := s.main.QueryRow("SELECT private_key_enc FROM server_credential_candidate WHERE server_id=?", id).Scan(&enc); e != nil {
		t.Fatal(e)
	}
	if v, e := secrets.Open(next, "server_credential_candidate.private_key_enc", id, enc); e != nil {
		t.Fatal(e)
	} else {
		if !bytes.Equal(v.Reveal(), secret.Reveal()) {
			t.Fatal("candidate seed changed")
		}
		v.Wipe()
	}
	if v, e := secrets.Open(old, "server_credential_candidate.private_key_enc", id, enc); e == nil {
		v.Wipe()
		t.Fatal("old master retained candidate")
	}
	for _, trial := range []struct {
		purpose string
		id      int64
	}{{serviceKeyPurpose, id}, {"server_credential_candidate.private_key_enc", id + 1}} {
		if v, e := secrets.Open(next, trial.purpose, trial.id, enc); e == nil {
			v.Wipe()
			t.Fatal("candidate AAD accepted another identity")
		}
	}

}
