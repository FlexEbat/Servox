package secrets

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"net/url"
	"sort"
	"strings"
	"unicode/utf8"
)

// Redactor belongs to one output stream. It decides a prefix only after it
// has seen enough input to identify the longest protected representation.
type Redactor struct {
	protectedFormat
	state func() *maskState
}
type maskState struct {
	patterns, urlValues [][]byte
	endings             map[byte][][]byte
	width               int
	pending, tail       []byte
}

func NewRedactor(values ...Secret) *Redactor {
	unique := map[string]bool{}
	r := &maskState{endings: map[byte][][]byte{}}
	for _, v := range values {
		b := v.Reveal()
		if utf8.RuneCount(b) < 6 {
			continue
		}
		r.urlValues = append(r.urlValues, bytes.Clone(b))
		r.width = max(r.width, 3*len(b))
		s := string(b)
		for _, p := range []string{s, base64.StdEncoding.EncodeToString(b), base64.RawStdEncoding.EncodeToString(b), base64.URLEncoding.EncodeToString(b), base64.RawURLEncoding.EncodeToString(b), url.QueryEscape(s), url.PathEscape(s), "'" + strings.ReplaceAll(s, "'", "'\\''") + "'", "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'"} {
			unique[p] = true
		}
	}
	for p := range unique {
		b := []byte(p)
		r.patterns = append(r.patterns, b)
		end := b[len(b)-1]
		r.endings[end] = append(r.endings[end], b)
		r.width = max(r.width, len(b))
	}
	sort.Slice(r.patterns, func(i, j int) bool { return len(r.patterns[i]) > len(r.patterns[j]) })
	return &Redactor{state: func() *maskState { return r }}
}

// A percent escape may use either hex case and may be mixed with literal
// bytes. Match the bytes directly rather than enumerating exponential variants.
func urlPrefix(src, want []byte) int {
	pos := 0
	for _, b := range want {
		if pos == len(src) {
			return 0
		}
		if src[pos] == '%' && len(src)-pos >= 3 {
			var one [1]byte
			if _, err := hex.Decode(one[:], src[pos+1:pos+3]); err == nil && one[0] == b {
				pos += 3
				continue
			}
		}
		if src[pos] == b || src[pos] == '+' && b == ' ' {
			pos++
			continue
		}
		return 0
	}
	return pos
}

// Guard the emitted stream as well: replacement text can itself contain a
// registered value or join intact fragments on opposite sides of a marker.
func (r *maskState) emit(out []byte, buf []byte) []byte {
	for _, b := range buf {
		r.tail = append(r.tail, b)
		blocked := false
		for _, p := range r.endings[b] {
			if bytes.HasSuffix(r.tail, p) {
				blocked = true
				break
			}
		}
		if blocked {
			r.tail = r.tail[:len(r.tail)-1]
			continue
		}
		out = append(out, b)
		if len(r.tail) >= r.width {
			r.tail = r.tail[1:]
		}
	}
	return out
}
func (r *Redactor) Chunk(src []byte) []byte {
	if r.state == nil || r.state().width == 0 {
		return bytes.Clone(src)
	}
	st := r.state()
	st.pending = append(st.pending, src...)
	return st.drain(false)
}
func (r *Redactor) Flush() []byte {
	if r.state == nil {
		return nil
	}
	return r.state().drain(true)
}
func (r *maskState) drain(final bool) []byte {
	var out []byte
	pos := 0
	for pos < len(r.pending) && (final || len(r.pending)-pos >= r.width) {
		match := 0
		for _, p := range r.patterns {
			if bytes.HasPrefix(r.pending[pos:], p) {
				match = len(p)
				break
			}
		}
		for _, v := range r.urlValues {
			match = max(match, urlPrefix(r.pending[pos:], v))
		}
		if match == 0 {
			out = r.emit(out, r.pending[pos:pos+1])
			pos++
			continue
		}
		out = r.emit(out, []byte(redacted))
		pos += match
	}
	retained := copy(r.pending, r.pending[pos:])
	clear(r.pending[retained:])
	r.pending = r.pending[:retained]
	return out
}
