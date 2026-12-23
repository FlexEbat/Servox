package auth

import (
	"strings"
	"testing"
)

func TestS2_2PasswordHash(t *testing.T) {
	const pw = "sample password only"
	h := hashPassword(pw, policy)
	if !strings.HasPrefix(h, "$argon2id$v=19$m=65536,t=3,p=2$") {
		t.Fatal("wrong policy")
	}
	if ok, old := verifyPassword(pw, h); !ok || old {
		t.Fatal("verification")
	}
	if ok, _ := verifyPassword("different sample", h); ok {
		t.Fatal("mismatch")
	}
	oldHash := hashPassword(pw, work{8192, 1, 1})
	if ok, old := verifyPassword(pw, oldHash); !ok || !old {
		t.Fatal("older policy")
	}
	for _, x := range []string{"", strings.Replace(h, "$argon2id", "$other", 1), strings.Replace(h, "v=19", "v=1", 1), strings.Replace(h, "65536", "999999999", 1), strings.Replace(h, "p=2", "p=0", 1), strings.Replace(h, "t=3", "t=0", 1), h + "x"} {
		if ok, _ := verifyPassword(pw, x); ok {
			t.Fatal("accepted invalid PHC")
		}
	}
}
