package sshx

import (
	"context"
	"errors"
	"golang.org/x/crypto/ssh"
	"servox/internal/validate"
	"strings"
	"unicode"
	"unicode/utf8"
)

const factsMaxOutput = 16 * 1024
const factsMarker = "\n--servox-facts-v1--\n"

// The only command exposed by this operation. No arguments or fragments come
// from the request, host metadata, credentials, or peer output. The release
// file is read as data, never sourced or evaluated.
const factsCommand = "/usr/bin/cat /etc/os-release && /usr/bin/printf '\\n--servox-facts-v1--\\n' && /usr/bin/uname -r && /usr/bin/uname -m"

var ErrFactsCheck = errors.New("structured facts not confirmed")

func parseFacts(raw []byte) (validate.HostFacts, error) {
	var result validate.HostFacts
	if len(raw) == 0 || len(raw) > factsMaxOutput || !utf8.Valid(raw) {
		return result, ErrFactsCheck
	}
	for _, r := range string(raw) {
		if r != '\n' && (unicode.IsControl(r) || unicode.In(r, unicode.Cf)) {
			return result, ErrFactsCheck
		}
	}
	release, tail, ok := strings.Cut(string(raw), factsMarker)
	if !ok || strings.Contains(tail, factsMarker) {
		return result, ErrFactsCheck
	}
	values := strings.Split(tail, "\n")
	if len(values) != 3 || values[2] != "" {
		return result, ErrFactsCheck
	}
	fields := map[string]string{}
	for _, line := range strings.Split(release, "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok || (k != "ID" && k != "VERSION_ID") {
			continue
		}
		if _, duplicate := fields[k]; duplicate {
			return result, ErrFactsCheck
		}
		if len(v) >= 2 && ((v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'')) {
			v = v[1 : len(v)-1]
		}
		fields[k] = v
	}
	result = validate.HostFacts{OSID: fields["ID"], OSVersion: fields["VERSION_ID"], Kernel: values[0], Arch: values[1]}
	if !result.Valid() {
		return validate.HostFacts{}, ErrFactsCheck
	}
	return result, nil
}

// Keep one fixed mutable bounded buffer; an overflow or any stderr aborts
// the shared operation immediately. Never return or format a peer error.
type factsOutput struct {
	data   [factsMaxOutput]byte
	n      int
	cancel context.CancelFunc
}

func (o *factsOutput) Write(p []byte) (int, error) {
	if len(p) > len(o.data)-o.n {
		o.cancel()
		return 0, ErrFactsCheck
	}
	n := copy(o.data[o.n:], p)
	o.n += n
	return n, nil
}

type factsStderr struct{ cancel context.CancelFunc }

func (w factsStderr) Write(_ []byte) (int, error) { w.cancel(); return 0, ErrFactsCheck }
func collectFacts(ctx context.Context, cancel context.CancelFunc, conn ssh.Conn, chans <-chan ssh.NewChannel, requests <-chan *ssh.Request) (validate.HostFacts, error) {
	var zero validate.HostFacts
	client := ssh.NewClient(conn, chans, requests)
	defer func() { _ = client.Close() }()
	session, e := client.NewSession()
	if e != nil || ctx.Err() != nil {
		return zero, ErrFactsCheck
	}
	defer func() { _ = session.Close() }()
	output := factsOutput{cancel: cancel}
	defer clear(output.data[:])
	session.Stdout = &output
	session.Stderr = factsStderr{cancel}
	if e = session.Run(factsCommand); e != nil || ctx.Err() != nil {
		return zero, ErrFactsCheck
	}
	return parseFacts(output.data[:output.n])
}
