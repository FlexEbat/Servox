// Command check-docs validates the source specification and, when enabled, its translation.
package main

import (
	"fmt"
	"io/fs"
	"os"
)

func checkTree(files fs.FS) error {
	src, e := fs.ReadFile(files, "tech.en.md")
	if e != nil {
		return fmt.Errorf("source tech.en.md: %w", e)
	}
	var tr map[string]string
	d, e := parse(string(src))
	if e != nil {
		return e
	}
	if d.mode == "enabled" {
		b, e := fs.ReadFile(files, "tech.ru.md")
		if e != nil {
			return e
		}
		tr = map[string]string{"ru": string(b)}
	}
	return Validate(string(src), tr)
}
func main() {
	if e := checkTree(os.DirFS(".")); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
