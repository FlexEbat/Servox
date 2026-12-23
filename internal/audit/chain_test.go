package audit

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestS3_1CanonicalAuditVector(t *testing.T) {
	r := Record{ID: 1, ActorID: 7, Action: "auth.login", ActorName: "demo", ActorType: "user", At: "2030-01-02T03:04:05.000000000Z", EntityType: "auth", IP: "192.0.2.1", Result: "ok", Details: Details{Status: 200}}
	const want = "4e8a4f547fe343e5073a64a072da7c772727963e2486970ba3279daca5585fce"
	h, e := Fingerprint(Genesis, r)
	if e != nil || h != want {
		t.Fatal(h, e)
	}
	b, e := json.Marshal(Event{r, Genesis, h})
	if e != nil || !strings.Contains(string(b), "\"server_id\":null") || !strings.Contains(string(b), "\"actor_id\":\"7\"") || !strings.Contains(string(b), want) {
		t.Fatal(string(b), e)
	}
	for _, v := range []string{"", strings.Repeat("x", 64), strings.ToUpper(want), want + "ab", want[:62]} {
		if ValidHash(v) {
			t.Fatal("invalid digest")
		}
		if _, e = Fingerprint(v, r); e == nil {
			t.Fatal("invalid parent")
		}
	}
	if !ValidHash(want) {
		t.Fatal("canonical hex rejected")
	}
	r.Action = "auth.logout"
	a, _ := Fingerprint(Genesis, r)
	b2, _ := Fingerprint(want, r)
	if a == h || a == b2 {
		t.Fatal("missing record or previous digest")
	}
	at, e := Time("2030-01-02T04:04:05+01:00")
	if e != nil || at != r.At {
		t.Fatal(at, e)
	}
	if _, e = Time("bad"); e == nil {
		t.Fatal("invalid time")
	}
}

func TestAuditRoleDetails(t *testing.T) {
	t.Run("BUG-36: role details admit only complete changes between panel roles", func(t *testing.T) {
		for _, old := range []string{"", "viewer", "operator", "admin", "other"} {
			for _, next := range []string{"", "viewer", "operator", "admin", "other"} {
				known := map[string]bool{"viewer": true, "operator": true, "admin": true}
				want := old == "" && next == "" || known[old] && known[next] && old != next
				d := Details{OldRole: old, NewRole: next}
				if got := d.Valid(); got != want {
					t.Fatalf("transition %q -> %q: got %t, want %t", old, next, got, want)
				}
			}
		}
	})
}
