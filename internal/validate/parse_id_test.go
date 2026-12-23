package validate

import (
	"strconv"
	"testing"
)

func TestS0A_7ParseID(t *testing.T) {
	valid := map[string]int64{"1": 1, "10": 10, "999999999999999": 999999999999999}
	for raw, want := range valid {
		got, ok := ParseID(raw)
		if !ok || got != want {
			t.Errorf("ParseID(%q) = %d, %t; want %d", raw, got, ok, want)
		}
	}
	for _, raw := range []string{"", "0", "00", "01", "-1", "+1", "1.5", "1e3", " 1", "1 ", "1\x00", "abc", "\uff11", "1000000000000000"} {
		if id, ok := ParseID(raw); ok || id != 0 {
			t.Errorf("accepted invalid ID %q: %d", raw, id)
		}
	}
}

func FuzzS0A_7ParseID(f *testing.F) {
	for _, raw := range []string{"", "1", "001", "999999999999999", "+42", "\u0661"} {
		f.Add(raw)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		id, ok := ParseID(raw)
		if ok && (id < 1 || len(raw) > 15 || strconv.FormatInt(id, 10) != raw) {
			t.Fatalf("unrepresentable round-trip %q -> %d", raw, id)
		}
	})
}
