package secrets

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"

	"golang.org/x/crypto/chacha20poly1305"
)

const redacted = "[redacted]"

var ErrDecrypt = errors.New("secret_decrypt_failed")

// A carrier's unexported fields are formatted reflectively by fmt, without
// calling their methods. A closure keeps bytes out of its field representation,
// including fmt’s diagnostic fallback for a mismatched verb.
type Secret struct {
	protectedFormat
	buffer func() []byte
}
type protectedFormat struct{}

func (protectedFormat) String() string                 { return redacted }
func (protectedFormat) Format(state fmt.State, _ rune) { _, _ = io.WriteString(state, redacted) }
func (protectedFormat) MarshalJSON() ([]byte, error)   { return []byte("\"[redacted]\""), nil }
func (protectedFormat) MarshalText() ([]byte, error)   { return []byte(redacted), nil }
func (protectedFormat) LogValue() slog.Value           { return slog.StringValue(redacted) }
func own(b []byte) Secret                              { return Secret{buffer: func() []byte { return b }} }
func New(b []byte) Secret                              { return own(bytes.Clone(b)) }
func (s Secret) Reveal() []byte {
	if s.buffer == nil {
		return nil
	}
	return s.buffer()
}
func (s *Secret) Wipe() { clear(s.Reveal()); s.buffer = nil }

// The fixed-width signed record identifier is appended to the purpose, so
// distinct purpose/ID pairs cannot share an associated-data encoding.
func associated(purpose string, id int64) []byte {
	return binary.BigEndian.AppendUint64([]byte(purpose), uint64(id))
} // #nosec G115 -- Preserve the full signed ID's bit pattern; zero is reserved for the metadata sentinel.
func Seal(key Secret, purpose string, id int64, value Secret) (string, error) {
	a, err := chacha20poly1305.NewX(key.Reveal())
	if err != nil {
		return "", errInvalidKey
	}
	nonce := make([]byte, chacha20poly1305.NonceSizeX)
	_, _ = rand.Read(nonce)
	frame := a.Seal(nonce, nonce, value.Reveal(), associated(purpose, id))
	return "v1:" + base64.StdEncoding.EncodeToString(frame), nil
}
func Open(key Secret, purpose string, id int64, sealed string) (Secret, error) {
	text, ok := strings.CutPrefix(sealed, "v1:")
	if !ok || strings.ContainsAny(text, "\r\n") {
		return Secret{}, ErrDecrypt
	}
	frame, e := base64.StdEncoding.Strict().DecodeString(text)
	if e != nil || len(frame) < chacha20poly1305.NonceSizeX+chacha20poly1305.Overhead {
		return Secret{}, ErrDecrypt
	}
	a, e := chacha20poly1305.NewX(key.Reveal())
	if e != nil {
		return Secret{}, ErrDecrypt
	}
	value, e := a.Open(nil, frame[:chacha20poly1305.NonceSizeX], frame[chacha20poly1305.NonceSizeX:], associated(purpose, id))
	if e != nil {
		return Secret{}, ErrDecrypt
	}
	return own(value), nil
}

const checkPurpose = "meta.master_key_check"
const checkPlain = "Servox master key check v1"

// A rotated check may contain a fresh, sealed check made by the immediately
// previous key. It is encrypted again under the current key. This permits an
// authentic one-step retry without retaining any old master or unbounded history.
func (k Secret) NewCheck(previous string) (string, error) {
	plain := []byte(checkPlain)
	if previous != "" {
		plain = append(plain, '\n')
		plain = append(plain, previous...)
	}
	v := own(plain)
	defer v.Wipe()
	return Seal(k, checkPurpose, 0, v)
}
func (k Secret) ReadCheck(sealed string) (string, bool) {
	v, e := Open(k, checkPurpose, 0, sealed)
	if e != nil {
		return "", false
	}
	defer v.Wipe()
	head, tail, has := bytes.Cut(v.Reveal(), []byte{'\n'})
	if !bytes.Equal(head, []byte(checkPlain)) || has && !bytes.HasPrefix(tail, []byte("v1:")) {
		return "", false
	}
	return string(tail), true
}
func Rewrap(old, next Secret, purpose string, id int64, sealed string) (string, error) {
	v, e := Open(old, purpose, id, sealed)
	if e != nil {
		return "", e
	}
	defer v.Wipe()
	return Seal(next, purpose, id, v)
}
