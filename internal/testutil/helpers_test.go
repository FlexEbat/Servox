package testutil

import (
	"testing"
	"time"
)

func TestClockPreservesInstantAndAdvancesPrecisely(t *testing.T) {
	start := time.Date(2026, 1, 1, 12, 30, 0, 123, time.FixedZone("local", 3600))
	c := NewClock(start)
	if c.Now().Location() != time.UTC || !start.Equal(c.Now()) {
		t.Fatal(c.Now())
	}
	c.Advance(53 * time.Millisecond)
	if c.Now().Sub(start) != 53*time.Millisecond {
		t.Fatal(c.Now())
	}
}
