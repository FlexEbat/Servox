package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
	"net/url"
	"rsc.io/qr"
	"servox/internal/secrets"
	"strings"
	"time"
)

const seedPurpose = "user.totp_secret_enc"

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

func random(n int) []byte    { v := make([]byte, n); _, _ = rand.Read(v); return v }
func token() string          { return base64.RawURLEncoding.EncodeToString(random(32)) }
func digest(v string) string { sum := sha256.Sum256([]byte(v)); return hex.EncodeToString(sum[:]) }
func mac(key secrets.Secret, v string) string {
	h := hmac.New(sha256.New, key.Reveal())
	h.Write([]byte(v))
	return hex.EncodeToString(h.Sum(nil))
}
func recoverySet(key secrets.Secret) ([]string, []string) {
	plain := make([]string, 10)
	hashes := make([]string, 10)
	seen := map[string]bool{}
	for i := range plain {
		for {
			c := b32.EncodeToString(random(7))[:10]
			if !seen[c] {
				plain[i], hashes[i], seen[c] = c, mac(key, c), true
				break
			}
		}
	}
	return plain, hashes
}
func matchTOTP(seed, code string, now time.Time) (int64, bool) {
	if len(code) != 6 {
		return 0, false
	}
	step := now.Unix() / 30
	for _, delta := range []int64{0, -1, 1} {
		s := step + delta
		if s < 0 {
			continue
		}
		v, e := totp.GenerateCodeCustom(seed, time.Unix(s*30, 0), totp.ValidateOpts{Period: 30, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1})
		if e == nil && subtle.ConstantTimeCompare([]byte(v), []byte(code)) == 1 {
			return s, true
		}
	}
	return 0, false
}

type Enrollment struct {
	Key string `json:"manual_key"`
	QR  string `json:"qr"`
}

func enrollment(name, seed string) (Enrollment, error) {
	parameters := url.Values{"secret": {seed}, "issuer": {"Servox"}, "algorithm": {"SHA1"}, "digits": {"6"}, "period": {"30"}}
	uri := "otpauth://totp/" + url.PathEscape("Servox:"+name) + "?" + parameters.Encode()
	img, e := qr.Encode(uri, qr.M)
	if e != nil {
		return Enrollment{}, e
	}
	return Enrollment{Key: seed, QR: "data:image/png;base64," + base64.StdEncoding.EncodeToString(img.PNG())}, nil
}
func normalizeRecovery(s string) string { return strings.ToUpper(strings.TrimSpace(s)) }
