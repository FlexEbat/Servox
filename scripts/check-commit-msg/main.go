// Command check-commit-msg validates a Conventional Commits subject from stdin or a message file.
package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
)

func run(args []string, in io.Reader) error {
	if len(args) > 1 {
		return fmt.Errorf("usage: check-commit-msg [message-file]")
	}
	if len(args) == 1 {
		root, e := os.OpenRoot(filepath.Dir(args[0]))
		if e != nil {
			return e
		}
		defer func() { _ = root.Close() }()
		f, e := root.Open(filepath.Base(args[0]))
		if e != nil {
			return e
		}
		defer func() { _ = f.Close() }()
		in = f
	}
	b, e := io.ReadAll(io.LimitReader(in, 1<<20+1))
	if e != nil {
		return e
	}
	if len(b) > 1<<20 {
		return fmt.Errorf("commit message too large")
	}
	return Validate(string(b))
}
func main() {
	if e := run(os.Args[1:], os.Stdin); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
