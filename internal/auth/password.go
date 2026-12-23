// Package auth owns authentication and authorization for the local panel.
package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"golang.org/x/crypto/argon2"
	"regexp"
	"strconv"
	"strings"
)

type work struct {
	memory, passes uint32
	lanes          uint8
}

var policy = work{65536, 3, 2}
var phc = regexp.MustCompile("^m=([0-9]{1,6}),t=([0-9]{1,2}),p=([0-9]{1,2})$")
var kdfSlots = make(chan struct{}, 2)

func derive(password string, salt []byte, p work) []byte {
	kdfSlots <- struct{}{}
	defer func() { <-kdfSlots }()
	return argon2.IDKey([]byte(password), salt, p.passes, p.memory, p.lanes, 32)
}
func hashPassword(password string, p work) string {
	salt := make([]byte, 16)
	_, _ = rand.Read(salt)
	enc := base64.RawStdEncoding
	digest := derive(password, salt, p)
	defer clear(digest)
	return fmt.Sprintf("$argon2id$v=19$m=%d,t=%d,p=%d$%s$%s", p.memory, p.passes, p.lanes, enc.EncodeToString(salt), enc.EncodeToString(digest))
}
func verifyPassword(password, encoded string) (valid, obsolete bool) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" || parts[2] != "v=19" {
		return false, false
	}
	m := phc.FindStringSubmatch(parts[3])
	if m == nil {
		return false, false
	}
	mem, _ := strconv.ParseUint(m[1], 10, 32)
	passes, _ := strconv.ParseUint(m[2], 10, 32)
	lanes, _ := strconv.ParseUint(m[3], 10, 8)
	if lanes < 1 || lanes > 4 || mem < 8*lanes || mem > 131072 || passes < 1 || passes > 6 {
		return false, false
	}
	enc := base64.RawStdEncoding.Strict()
	salt, es := enc.DecodeString(parts[4])
	hash, eh := enc.DecodeString(parts[5])
	if es != nil || eh != nil || len(salt) != 16 || len(hash) != 32 {
		return false, false
	}
	p := work{uint32(mem), uint32(passes), uint8(lanes)} // #nosec G115 -- Explicitly bounded parsed parameters above.
	digest := derive(password, salt, p)
	defer clear(digest)
	valid = subtle.ConstantTimeCompare(digest, hash) == 1
	return valid, valid && p != policy
}
