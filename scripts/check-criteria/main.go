// Command check-criteria checks actual test names against section 15 of the specification.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"strings"
)

func run(files fs.FS, args []string, out io.Writer) error {
	flags := flag.NewFlagSet("check-criteria", flag.ContinueOnError)
	flags.SetOutput(out)
	spec := flags.String("spec", "tech.en.md", "path to the source specification")
	through := flags.String("through", "", "optional inclusive slice boundary; default checks the entire plan")
	if e := flags.Parse(args); e != nil {
		return e
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("unexpected positional argument")
	}
	src, e := fs.ReadFile(files, *spec)
	if e != nil {
		return e
	}
	tests := map[string]string{}
	e = fs.WalkDir(files, ".", func(p string, d fs.DirEntry, e error) error {
		if e != nil {
			return e
		}
		if d.IsDir() {
			name := path.Base(p)
			jsArea := p == "web" || p == "web/src" || p == "e2e" || strings.HasPrefix(p, "web/src/") || strings.HasPrefix(p, "e2e/")
			if p != "." && (excludedTree(p) || !jsArea && ignoredGoPart(name)) {
				return fs.SkipDir
			}
			if p != "." {
				marker := path.Join(p, "go.mod")
				if info, err := fs.Lstat(files, marker); err == nil && !info.IsDir() {
					tests[marker] = "" // metadata only; do not read a foreign module
					if !jsArea {
						return fs.SkipDir
					}
				} else if err != nil && !errors.Is(err, fs.ErrNotExist) {
					return err
				}
			}
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 || !testFile(p) {
			return nil
		}
		if strings.HasSuffix(p, ".go") && !rootModuleFile(p, tests) {
			return nil
		}
		b, e := fs.ReadFile(files, p)
		if e == nil {
			tests[p] = string(b)
		}
		return e
	})
	if e != nil {
		return e
	}
	missing, later, e := missingThrough(string(src), tests, *through)
	if e != nil {
		return e
	}
	if len(missing) > 0 {
		return fmt.Errorf("%d criteria without tests: %s", len(missing), strings.Join(missing, ", "))
	}
	if *through != "" {
		_, e = fmt.Fprintf(out, "Through slice %s: every required criterion has a test; %d later required criteria are outside this check, not marked passed.\n", strings.ToUpper(*through), later)
		return e
	}
	_, e = fmt.Fprintln(out, "Every required criterion has a test.")
	return e
}
func main() {
	if e := run(os.DirFS("."), os.Args[1:], os.Stderr); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
