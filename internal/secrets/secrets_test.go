package secrets

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"testing/iotest"
	"unicode/utf8"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/sys/unix"
)

func testKey(t *testing.T) Secret {
	t.Helper()
	var k [32]byte
	_, _ = rand.Read(k[:])
	s := New(k[:])
	clear(k[:])
	t.Cleanup(s.Wipe)
	return s
}
func TestS1_1Keygen(t *testing.T) {
	dir := t.TempDir()
	name := filepath.Join(dir, "master")
	finger, err := GenerateFile(name)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := os.ReadFile(name) // #nosec G304 -- Reads only the explicit file in this test-owned temporary directory.
	if err != nil {
		t.Fatal(err)
	}
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(encoded)))
	if err != nil || len(key) != 32 {
		t.Fatal("not 32 random bytes in base64")
	}
	h := sha256.Sum256(key)
	if finger != fmt.Sprintf("%x", h[:4]) {
		t.Fatal("incorrect public fingerprint")
	}
	if info, err := os.Stat(name); err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("key mode")
	}
	if _, err = GenerateFile(name); err == nil {
		t.Fatal("overwrote a key")
	}
	again, _ := os.ReadFile(name) // #nosec G304 -- Reads only the explicit file in this test-owned temporary directory.
	if !bytes.Equal(again, encoded) {
		t.Fatal("existing key changed")
	}
	second := filepath.Join(dir, "second")
	if _, e := GenerateFile(second); e != nil {
		t.Fatal(e)
	}
	other, _ := os.ReadFile(second) // #nosec G304 -- Reads only the explicit file in this test-owned temporary directory.
	if bytes.Equal(encoded, other) {
		t.Fatal("keys reused")
	}
}
func TestS1_2LoadMasterKey(t *testing.T) {
	dir := t.TempDir()
	a, b, c := testKey(t), testKey(t), testKey(t)
	enc := func(k Secret) string { return base64.StdEncoding.EncodeToString(k.Reveal()) }
	write := func(p, s string, mode os.FileMode) {
		t.Helper()
		if e := os.WriteFile(p, []byte(s), 0600); e != nil {
			t.Fatal(e)
		}
		if e := os.Chmod(p, mode); e != nil {
			t.Fatal(e)
		}
	}
	cred := filepath.Join(dir, "master_key")
	file := filepath.Join(dir, "file")
	write(cred, enc(a)+"\r\n", 0400)
	write(file, enc(b), 0600)
	env := map[string]string{"CREDENTIALS_DIRECTORY": dir, "SERVOX_MASTER_KEY_FILE": file, "SERVOX_MASTER_KEY": enc(c)}
	get := func(k string) string { return env[k] }
	for i, expected := range []Secret{a, b, c} {
		v, w, e := Load(get)
		if e != nil || w != (i == 2) || !bytes.Equal(v.Reveal(), expected.Reveal()) {
			t.Fatalf("priority %d: %v", i, e)
		}
		v.Wipe()
		if i == 0 {
			if e := os.Remove(cred); e != nil {
				t.Fatal(e)
			}
		}
		if i == 1 {
			delete(env, "SERVOX_MASTER_KEY_FILE")
		}
	}
	for _, tc := range []struct {
		name, value string
		mode        os.FileMode
	}{{"empty", "", 0600}, {"invalid", "not-a-real-master!", 0600}, {"short", base64.StdEncoding.EncodeToString(make([]byte, 31)), 0600}, {"broad", enc(a), 0640}, {"execute", enc(a), 0700}, {"long", strings.Repeat("x", 700), 0600}} {
		t.Run(tc.name, func(t *testing.T) {
			write(cred, tc.value, tc.mode)
			v, _, e := Load(get)
			if e == nil || len(v.Reveal()) != 0 || tc.value != "" && strings.Contains(e.Error(), tc.value) {
				t.Fatal("invalid preferred file accepted or leaked")
			}
		})
	}
	if e := os.Remove(cred); e != nil {
		t.Fatal(e)
	}
	if e := os.Symlink(file, cred); e != nil {
		t.Fatal(e)
	}
	if _, _, e := Load(get); e == nil {
		t.Fatal("symlink accepted")
	}
	delete(env, "CREDENTIALS_DIRECTORY")
	env["SERVOX_MASTER_KEY_FILE"] = filepath.Join(dir, "missing")
	if _, _, e := Load(get); e == nil {
		t.Fatal("fell back from explicitly broken key file")
	}
	delete(env, "SERVOX_MASTER_KEY_FILE")
	delete(env, "SERVOX_MASTER_KEY")
	if _, _, e := Load(get); e == nil {
		t.Fatal("no key")
	}
}
func TestS1_3ProtectProcess(t *testing.T) {
	if e := ProtectProcess(); e != nil {
		t.Fatal(e)
	}
	n, e := unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0)
	if e != nil || n != 0 {
		t.Fatalf("dumpable=%d: %v", n, e)
	}
}
func TestS1_4AEADContract(t *testing.T) {
	k, other := testKey(t), testKey(t)
	value := New([]byte("disposable fixture only"))
	defer value.Wipe()
	cipher, e := Seal(k, "variable.value_enc", 42, value)
	if e != nil {
		t.Fatal(e)
	}
	second, e := Seal(k, "variable.value_enc", 42, value)
	if e != nil || cipher == second {
		t.Fatal("nonce reuse")
	}
	if !strings.HasPrefix(cipher, "v1:") {
		t.Fatal("version")
	}
	raw, e := base64.StdEncoding.DecodeString(cipher[3:])
	if e != nil || len(raw) != 24+len(value.Reveal())+16 {
		t.Fatal("bad frame")
	}
	a, _ := chacha20poly1305.NewX(k.Reveal())
	plain, e := a.Open(nil, raw[:24], raw[24:], []byte("variable.value_enc\x00\x00\x00\x00\x00\x00\x00\x2a"))
	if e != nil || !bytes.Equal(plain, value.Reveal()) {
		t.Fatal("does not interoperate with standard XChaCha20-Poly1305")
	}
	clear(plain)
	opened, e := Open(k, "variable.value_enc", 42, cipher)
	if e != nil || !bytes.Equal(opened.Reveal(), value.Reveal()) {
		t.Fatal("round-trip")
	}
	opened.Wipe()
	for _, tc := range []struct {
		k  Secret
		p  string
		id int64
		c  string
	}{{other, "variable.value_enc", 42, cipher}, {k, "variable.value_enc", 43, cipher}, {k, "user.totp_secret_enc", 42, cipher}, {k, "variable.value_enc", 42, "v2:" + cipher[3:]}, {k, "p", 0, "v1:%"}, {k, "p", 0, "v1:YQ=="}, {Secret{}, "p", 0, cipher}} {
		bad, e := Open(tc.k, tc.p, tc.id, tc.c)
		if e != ErrDecrypt || len(bad.Reveal()) != 0 {
			t.Fatal("invalid envelope or binding released partial data")
		}
	}
	for _, at := range []int{0, 23, 24, len(raw) - 1} {
		t.Run(fmt.Sprintf("frame-byte-%d", at), func(t *testing.T) {
			b := bytes.Clone(raw)
			b[at] ^= 1
			bad, e := Open(k, "variable.value_enc", 42, "v1:"+base64.StdEncoding.EncodeToString(b))
			if e != ErrDecrypt || len(bad.Reveal()) != 0 {
				t.Fatal("rejected frame leaked")
			}
		})
	}
	if _, e := Seal(Secret{}, "p", 1, value); e == nil {
		t.Fatal("invalid key accepted")
	}
}
func TestS1_7Secret(t *testing.T) {
	src := []byte("disposable value")
	s := New(src)
	clear(src)
	b := s.Reveal()
	if string(b) != "disposable value" {
		t.Fatal("constructor must take an owned copy")
	}
	for _, format := range []string{"%v", "%+v", "%#v", "%s", "%x"} {
		if fmt.Sprintf(format, s) != "[redacted]" {
			t.Fatal("formatted secret escaped")
		}
	}
	j, e := json.Marshal(s)
	if e != nil || string(j) != "\"[redacted]\"" {
		t.Fatal("JSON")
	}
	txt, e := s.MarshalText()
	if e != nil || string(txt) != "[redacted]" || s.String() != "[redacted]" {
		t.Fatal("text")
	}
	s.Wipe()
	for _, c := range b {
		if c != 0 {
			t.Fatal("bytes survived wipe")
		}
	}
	if len(s.Reveal()) != 0 {
		t.Fatal("wiped value retained")
	}
}
func TestS1_7And8LogFormatting(t *testing.T) {
	t.Run("BUG-20 raw and encoded canaries stay out of fmt and slog, including nested private fields", func(t *testing.T) {
		raw := []byte("logging-canary-ONLY-73129")
		pending := []byte("buffered-only-84173")
		key := New(raw)
		defer key.Wipe()
		mask := NewRedactor(key)
		_ = mask.Chunk(pending)
		type carrier struct {
			hidden  Secret
			masker  Redactor
			Visible Secret
			Matcher *Redactor
		}
		bundle := carrier{key, *mask, key, mask}
		var renders []string
		for _, v := range []any{key, mask, *mask, bundle, &bundle} {
			for _, verb := range []string{"%v", "%+v", "%#v", "%q", "%x"} {
				renders = append(renders, fmt.Sprintf(verb, v))
			}
			out, err := json.Marshal(v)
			if err != nil {
				t.Fatal(err)
			}
			renders = append(renders, string(out))
			var a, b bytes.Buffer
			for _, handler := range []slog.Handler{slog.NewTextHandler(&a, nil), slog.NewJSONHandler(&b, nil)} {
				slog.New(handler).Info("synthetic event", slog.Any("value", v))
			}
			renders = append(renders, a.String(), b.String())
		}
		for _, canary := range [][]byte{raw, pending} {
			var decimals []string
			for _, b := range canary {
				decimals = append(decimals, strconv.Itoa(int(b)))
			}
			candidates := []string{string(canary), hex.EncodeToString(canary), "[" + strings.Join(decimals, " ") + "]", strings.TrimPrefix(fmt.Sprintf("%#v", canary), "[]byte"), base64.StdEncoding.EncodeToString(canary)}
			for i, out := range renders {
				for j, needle := range candidates {
					if strings.Contains(out, needle) {
						t.Fatalf("synthetic canary leaked through diagnostic formatting (case %d, encoding %d)", i, j)
					}
				}
			}
		}
		for _, v := range []any{mask, *mask} {
			enc, err := json.Marshal(v)
			if err != nil || string(enc) != "\"[redacted]\"" || fmt.Sprintf("%#v", v) != "[redacted]" {
				t.Fatal("direct masker formatting must be redacted")
			}
		}
		var zero Redactor
		if string(zero.Chunk([]byte("ordinary"))) != "ordinary" || len(zero.Flush()) != 0 {
			t.Fatal("zero-valued redactor must be a passthrough")
		}
	})
}

func TestS1_8Redactor(t *testing.T) {
	base := "p@ss 'word"
	raw := New([]byte(base))
	defer raw.Wipe()
	variants := []string{base, base64.StdEncoding.EncodeToString([]byte(base)), url.QueryEscape(base), url.PathEscape(base), "'p@ss '\\''word'", "'p@ss '\"'\"'word'"}
	var every, mixed strings.Builder
	for i, b := range []byte(base) {
		fmt.Fprintf(&every, "%%%02x", b)
		if i%2 == 0 {
			fmt.Fprintf(&mixed, "%%%02X", b)
		} else {
			mixed.WriteByte(b)
		}
	}
	variants = append(variants, every.String(), mixed.String())
	t.Run("BUG-17 mixed percent casing and escaped literal URL bytes", func(t *testing.T) {
		r := NewRedactor(raw)
		got := append(r.Chunk([]byte(mixed.String())), r.Flush()...)
		if string(got) != "[redacted]" {
			t.Fatal("mixed URL representation was not removed")
		}
	})
	for _, v := range variants {
		for _, step := range []int{1, 2, 7, 128} {
			r := NewRedactor(raw)
			src := []byte("prefix|" + v + "|suffix")
			var out []byte
			for i := 0; i < len(src); i += step {
				out = append(out, r.Chunk(src[i:min(i+step, len(src))])...)
			}
			out = append(out, r.Flush()...)
			if string(out) != "prefix|[redacted]|suffix" {
				t.Fatalf("mask differs (%d-byte chunks)", step)
			}
		}
	}
	small := New([]byte("abc"))
	r := NewRedactor(small)
	if string(append(r.Chunk([]byte("abc:plain")), r.Flush()...)) != "abc:plain" {
		t.Fatal("short unregistered text changed")
	}
	small.Wipe()
	for _, vals := range [][]string{{"foobar", "barbaz"}, {"redacted", "another"}, {"abc[re", "another"}, {"]BCDEF", "another"}, {"ünïcødé"}} {
		var ss []Secret
		for _, v := range vals {
			ss = append(ss, New([]byte(v)))
		}
		r := NewRedactor(ss...)
		input := "xxabc" + strings.Join(vals, "") + "BCDEFzz"
		var out []byte
		for _, b := range []byte(input) {
			out = append(out, r.Chunk([]byte{b})...)
		}
		out = append(out, r.Flush()...)
		for _, v := range vals {
			if strings.Contains(string(out), v) {
				t.Fatal("output reconstructed a registered value")
			}
		}
		for i := range ss {
			ss[i].Wipe()
		}
	}
}
func FuzzS1_8EveryChunkBoundary(f *testing.F) {
	for _, s := range []string{"secret-value", "redacted", "abcdef", "ünïcødé"} {
		f.Add(s, byte(2))
	}
	f.Fuzz(func(t *testing.T, s string, size byte) {
		if len(s) < 6 || len(s) > 1024 || utf8.RuneCountInString(s) < 6 {
			return
		}
		v := New([]byte(s))
		defer v.Wipe()
		r := NewRedactor(v)
		input := []byte(s + " prefix " + s + s + " suffix " + s)
		var out []byte
		step := int(size) + 1
		for i := 0; i < len(input); i += step {
			out = append(out, r.Chunk(input[i:min(i+step, len(input))])...)
		}
		out = append(out, r.Flush()...)
		if bytes.Contains(out, []byte(s)) {
			t.Fatal("registered value was emitted")
		}
	})
}

func TestS1_3FallbackNotInheritedOrLogged(t *testing.T) {
	k := testKey(t)
	encoded := base64.StdEncoding.EncodeToString(k.Reveal())
	t.Setenv("CREDENTIALS_DIRECTORY", "")
	t.Setenv("SERVOX_MASTER_KEY_FILE", "")
	t.Setenv("SERVOX_MASTER_KEY", encoded)
	v, w, e := Load(os.Getenv)
	if e != nil || !w || !bytes.Equal(v.Reveal(), k.Reveal()) {
		t.Fatal("environment fallback")
	}
	defer v.Wipe()
	if _, present := os.LookupEnv("SERVOX_MASTER_KEY"); present {
		t.Fatal("fallback still inherited")
	}
	for _, entry := range os.Environ() {
		if strings.HasPrefix(entry, "SERVOX_MASTER_KEY=") {
			t.Fatal("child default environment would receive the key")
		}
	}
}
func TestS1_4And5CheckRoundTripAndBinding(t *testing.T) {
	a, b := testKey(t), testKey(t)
	x, e := a.NewCheck("")
	_, okA := a.ReadCheck(x)
	_, okB := b.ReadCheck(x)
	if e != nil || !okA || okB {
		t.Fatal("check was not bound to its key")
	}
	wrong := New([]byte("not the key-check sentinel"))
	defer wrong.Wipe()
	enc, e := Seal(a, checkPurpose, 0, wrong)
	_, okWrong := a.ReadCheck(enc)
	if e != nil || okWrong {
		t.Fatal("wrong check payload accepted")
	}
	locked, e := Seal(a, "value", 7, wrong)
	if e != nil {
		t.Fatal(e)
	}
	rewrapped, e := Rewrap(a, b, "value", 7, locked)
	if e != nil {
		t.Fatal(e)
	}
	opened, e := Open(b, "value", 7, rewrapped)
	if e != nil || !bytes.Equal(opened.Reveal(), wrong.Reveal()) {
		t.Fatal("bad rewrap")
	}
	opened.Wipe()
	if _, e := Rewrap(b, a, "value", 7, locked); e != ErrDecrypt {
		t.Fatal("wrong wrapping key accepted")
	}
	if _, e := Rewrap(a, Secret{}, "value", 7, locked); e == nil {
		t.Fatal("invalid destination key")
	}
}

func TestS1_1PublishedKeyDirectory(t *testing.T) {
	t.Run("BUG-18 directory sync failure is reported after publication without replacing or deleting the key", func(t *testing.T) {
		dir := t.TempDir()
		target := filepath.Join(dir, "master.key")
		var observed Secret
		defer observed.Wipe()
		calls := 0
		fingerprint, err := generateFile(target, os.CreateTemp, func(parent string) error {
			calls++
			if parent != dir {
				t.Fatal("wrong publication directory")
			}
			names, e := os.ReadDir(parent)
			if e != nil || len(names) != 1 || names[0].Name() != filepath.Base(target) {
				t.Fatal("key was not exclusively published before directory sync")
			}
			observed, e = ReadKeyFile(target)
			if e != nil {
				t.Fatal(e)
			}
			return errors.New("simulated directory I/O failure")
		})
		if calls != 1 || err == nil || !strings.Contains(err.Error(), "created") || !strings.Contains(err.Error(), "directory") || fingerprint != "" {
			t.Fatal("durability failure was not acknowledged after publication")
		}
		if _, e := GenerateFile(target); e == nil {
			t.Fatal("retry replaced the published key")
		}
		current, e := ReadKeyFile(target)
		if e != nil {
			t.Fatal("published key was removed on sync failure")
		}
		defer current.Wipe()
		if !bytes.Equal(observed.Reveal(), current.Reveal()) {
			t.Fatal("published key changed")
		}
	})
	if err := syncKeyDirectory(filepath.Join(t.TempDir(), "absent")); err == nil {
		t.Fatal("missing directory reported synced")
	}
}
func TestS1_1And2UnwritableAndUnreadableFixtures(t *testing.T) {
	if _, e := GenerateFile(filepath.Join(t.TempDir(), "missing", "master.key")); e == nil {
		t.Fatal("unwritable directory accepted")
	}
	d := t.TempDir()
	f, e := os.CreateTemp(d, "closed-")
	if e != nil {
		t.Fatal(e)
	}
	if e = f.Close(); e != nil {
		t.Fatal(e)
	}
	if _, e := generateFile(filepath.Join(d, "target"), func(string, string) (*os.File, error) { return f, nil }, syncKeyDirectory); e == nil {
		t.Fatal("failed write reported success")
	}
	if v, e := decodeReader(iotest.ErrReader(errors.New("synthetic private input error"))); e == nil || len(v.Reveal()) != 0 || strings.Contains(e.Error(), "synthetic") {
		t.Fatal("reader failed open or disclosed input")
	}
	if v, e := ReadKeyFile(d); e == nil || len(v.Reveal()) != 0 {
		t.Fatal("directory accepted as key")
	}
}

func TestS1_6ReplayProofIsOneSealedPreviousReference(t *testing.T) {
	a, b := testKey(t), testKey(t)
	proof, e := a.NewCheck("")
	if e != nil {
		t.Fatal(e)
	}
	x, e := b.NewCheck(proof)
	if e != nil {
		t.Fatal(e)
	}
	p, ok := b.ReadCheck(x)
	if !ok || p != proof {
		t.Fatal("predecessor not authenticated")
	}
	if _, ok := a.ReadCheck(x); ok {
		t.Fatal("old key can read new check")
	}
	if prev, ok := a.ReadCheck(p); !ok || prev != "" {
		t.Fatal("bad predecessor")
	}
	bad, e := b.NewCheck("not-an-envelope")
	if e != nil {
		t.Fatal(e)
	}
	if _, ok := b.ReadCheck(bad); ok {
		t.Fatal("malformed check history accepted")
	}
}

func TestS1_8URLPrefixBoundariesAndFlush(t *testing.T) {
	for _, tc := range []struct {
		src, want string
		n         int
	}{{"", "a", 0}, {"%4", "A", 0}, {"%GG", "A", 0}, {"%42", "A", 0}, {"%41", "A", 3}, {"+", " ", 1}, {"+", "+", 1}, {"x", " ", 0}, {"%25", "%", 3}, {"abc", "abcD", 0}, {"%GG", "%GG", 3}} {
		if n := urlPrefix([]byte(tc.src), []byte(tc.want)); n != tc.n {
			t.Fatal(tc, n)
		}
	}
	v := New([]byte("abcdef"))
	r := NewRedactor(v)
	v.Wipe()
	ordinary := strings.Repeat("x", 130)
	if got := string(append(r.Chunk([]byte(ordinary)), r.Flush()...)); got != ordinary {
		t.Fatal("unrelated data changed")
	}
	if len(r.Flush()) != 0 {
		t.Fatal("repeated flush repeated output")
	}
}
