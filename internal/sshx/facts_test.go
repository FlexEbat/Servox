package sshx

import (
	"strings"
	"testing"
)

func TestRecordedFactsWireParser(t *testing.T) {
	const valid = "PRETTY_NAME=\"Synthetic Linux\"\nID=debian\nVERSION_ID=\"12.5\"\n\n--servox-facts-v1--\n6.1.0-42-amd64\nx86_64\n"
	f, e := parseFacts([]byte(valid))
	if e != nil || f.OSID != "debian" || f.OSVersion != "12.5" || f.Kernel != "6.1.0-42-amd64" || f.Arch != "x86_64" {
		t.Fatal("valid structured facts refused", e)
	}
	for _, bad := range []string{"", strings.Repeat("x", 16385), strings.Replace(valid, "ID=debian", "ID=debian\nID=ubuntu", 1), strings.Replace(valid, "ID=debian", "ID=unrecognized", 1), strings.Replace(valid, "ID=debian", "ID=de\\x1bbian", 1), strings.Replace(valid, "ID=debian", "ID=de\x1bbian", 1), strings.Replace(valid, "VERSION_ID=\"12.5\"", "VERSION_ID='other'", 1), strings.Replace(valid, "VERSION_ID=\"12.5\"", "VERSION_ID=12\x00", 1), strings.Replace(valid, "VERSION_ID=\"12.5\"", "OTHER=12", 1), strings.Replace(valid, "x86_64", "unknown", 1), strings.Replace(valid, "6.1.0-42-amd64", "not a kernel", 1), strings.Replace(valid, "--servox-facts-v1--", "garbage", 1), valid + "unexpected\n", strings.Replace(valid, "x86_64\n", "x86_64", 1), valid + "\n--servox-facts-v1--\n", valid + "\xff"} {
		if got, e := parseFacts([]byte(bad)); e == nil || got.OSID != "" {
			t.Fatal("unsafe partial fact accepted")
		}
	}
	compressed := strings.Replace(valid, "VERSION_ID=\"12.5\"", "VERSION_ID=12.5", 1)
	if f, e := parseFacts([]byte(compressed)); e != nil || f.OSVersion != "12.5" {
		t.Fatal("unquoted release rejected")
	}
}
