package store

import (
	"servox/internal/audit"
	"servox/internal/validate"
	"strings"
	"testing"
	"time"
)

func TestS3_4AuditRejectsInvalidRowsAndCheckpoints(t *testing.T) {
	for _, tc := range []struct {
		name, sql string
		first     int64
		native    bool
	}{{"role outside allowlist", "UPDATE audit_event SET details='{\"new_role\":\"other\",\"old_role\":\"admin\"}' WHERE id=2", 2, false}, {"unparseable details", "UPDATE audit_event SET details='not-json' WHERE id=2", 2, false}, {"extra detail", "UPDATE audit_event SET details='{\"unknown\":1}' WHERE id=2", 2, false}, {"scan refusal", "UPDATE audit_event SET actor_id='invalid' WHERE id=2", 2, false}, {"earlier tip", "UPDATE meta SET value=json_set(value,'$.id',1) WHERE key='audit.tip'", 2, false}, {"different tip", "UPDATE meta SET value=json_set(value,'$.hash',printf('%064d',0)) WHERE key='audit.tip'", 2, false}, {"malformed anchor", "INSERT INTO meta(key,value) VALUES('audit.anchor','{}')", 0, true}, {"malformed tip", "UPDATE meta SET value='null' WHERE key='audit.tip'", 0, true}} {
		t.Run(tc.name, func(t *testing.T) {
			s := newStore(t)
			if tc.name != "malformed anchor" {
				auditSample(t, s, 2)
			}
			if _, e := s.main.Exec(tc.sql); e != nil {
				t.Fatal(e)
			}
			v, e := s.VerifyAuditChain(t.Context())
			if v.OK || (e != nil) != tc.native || v.FirstBroken != tc.first {
				t.Fatal(v, e)
			}
			if tc.first == 2 && (strings.Contains(tc.name, "detail") || tc.name == "scan refusal") {
				if _, _, e = s.ListAudit(t.Context(), audit.Filter{}, Page{Limit: 10}); e == nil {
					t.Fatal("invalid audit row listed")
				}
			}
			if tc.native || strings.Contains(tc.name, "tip") {
				if _, e = s.AppendAudit(t.Context(), audit.Record{At: time.Now().Format(time.RFC3339), ActorType: "system", Result: "ok"}); e == nil {
					t.Fatal("inconsistent head overwritten")
				}
			}
		})
	}
	s := newStore(t)
	if _, e := s.AppendAudit(t.Context(), audit.Record{At: "invalid"}); e == nil {
		t.Fatal("invalid timestamp")
	}
	for _, f := range []audit.Filter{{From: "not-a-date"}, {To: "not-a-date"}} {
		if _, _, e := s.ListAudit(t.Context(), f, Page{Limit: 1}); e == nil {
			t.Fatal("invalid lower-level date filter")
		}
	}
}
func TestS3_6InvalidStoredTokenAddressListFailsClosed(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	now := time.Now()
	for _, raw := range []string{"null", "false", "not json"} {
		var id int64
		if e := s.AuthTransaction(ctx, func(tx *AuthTx) error {
			u, ok, e := tx.GetUserByUsername("actor")
			if e != nil {
				return e
			}
			if !ok {
				u, e = tx.CreateUser(NewUser{Profile: validate.UserInput{Username: "actor", Locale: "ru", Theme: "system", Timezone: "UTC"}, Role: RoleViewer}, now)
			}
			if e != nil {
				return e
			}
			id = u.ID
			return nil
		}); e != nil {
			t.Fatal(e)
		}
		if _, e := s.main.Exec("INSERT OR REPLACE INTO api_token(user_id,name,prefix,token_hash,role,ip_allowlist,expires_at,last_used_at,revoked_at,created_at) VALUES(?,'fixture','prefix','fixture-digest','viewer',?,'','','','')", id, raw); e != nil {
			t.Fatal(e)
		}
		if e := s.AuthTransaction(ctx, func(tx *AuthTx) error {
			_, ok, e := tx.TokenByHash("fixture-digest")
			if e == nil || ok {
				t.Fatal("unreadable address list accepted")
			}
			_, _, e = tx.ListTokens(id, false, Page{Limit: 3})
			if e == nil {
				t.Fatal("malformed metadata listed")
			}
			return nil
		}); e != nil {
			t.Fatal(e)
		}
	}

}
