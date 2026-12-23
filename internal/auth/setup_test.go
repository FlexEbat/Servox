package auth

import (
	"encoding/base64"
	"sync"
	"testing"
)

func TestS2_1OneTimeSetup(t *testing.T) {
	l := fixture(t)
	ctx := t.Context()
	needs, e := l.NeedsSetup(ctx)
	if e != nil || !needs {
		t.Fatal(needs, e)
	}
	raw, e := l.Bootstrap(ctx)
	decoded, de := base64.RawURLEncoding.DecodeString(raw)
	if e != nil || de != nil || len(decoded) < 16 {
		t.Fatal("setup entropy")
	}
	if other, e := l.Bootstrap(ctx); e != nil || other != "" {
		t.Fatal("bootstrap repeated")
	}
	for _, wrong := range []string{"", "wrong"} {
		_, e = l.Setup(ctx, wrong, "alice", samplePW)
		wantCode(t, e, "setup_token_invalid")
	}
	_, e = l.Setup(ctx, raw, "?", "invalid")
	wantCode(t, e, "username_invalid")
	_, e = l.Setup(ctx, raw, "alice", "short")
	wantCode(t, e, "password_too_short")
	var wg sync.WaitGroup
	results := make(chan error, 2)
	for range 2 {
		wg.Add(1)
		go func() { defer wg.Done(); _, e := l.Setup(ctx, raw, "ALICE", samplePW); results <- e }()
	}
	wg.Wait()
	close(results)
	won, spent := 0, 0
	for e := range results {
		if e == nil {
			won++
		} else if MapError(e).Status == 409 {
			spent++
		}
	}
	if won != 1 || spent != 1 {
		t.Fatalf("setup results %d/%d", won, spent)
	}
	_, e = l.Setup(ctx, raw, "different-recipient", samplePW)
	wantCode(t, e, "not_found")
	_, e = l.Setup(ctx, "unknown", "bob", samplePW)
	wantCode(t, e, "not_found")
	if raw, e = l.Bootstrap(ctx); e != nil || raw != "" {
		t.Fatal("token after first admin")
	}
	if n, e := l.NeedsSetup(ctx); e != nil || n {
		t.Fatal(n, e)
	}
}
