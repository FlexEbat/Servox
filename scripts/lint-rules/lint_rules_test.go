package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestS0A_13ProjectRules(t *testing.T) {
	for _, tc := range []struct {
		name, src string
		bad       bool
	}{
		{"comment", "// TO" + "DO finish\n", true}, {"fix", "// FIX" + "ME reason\n", true}, {"stub", "func f(){panic(\"not implemented\")}", true}, {"literal", "const Message=\"Форма\"", true}, {"translated", "// Пример\nconst Message=\"form\"", false},
		{"format", `import ("os/exec";"fmt");func f(s string){_ = exec.Command(fmt.Sprintf("%s",s))}`, true}, {"join", `import x "os/exec";func f(s string){arg:="word"+s;_ = x.Command("example",arg)}`, true}, {"constant", `import "os/exec";func f(s string){_ = exec.Command("example",s)}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, e := inspectFile("internal/sample/sample.go", []byte("package sample\n"+tc.src))
			if e != nil || len(p) > 0 != tc.bad {
				t.Fatalf("%v %v", p, e)
			}
		})
	}
}

// The lint subprocess reads inert fixture packages. None of their functions is executed.
func TestS0A_13ActualGolangCILint(t *testing.T) {
	t.Run("BUG-5 SSH session method restrictions", actualGolangCILint)
}

func actualGolangCILint(t *testing.T) {
	base, e := filepath.Abs("../..")
	if e != nil {
		t.Fatal(e)
	}
	repo, e := os.OpenRoot(base)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = repo.Close() })
	dir := t.TempDir()
	root, e := os.OpenRoot(dir)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = root.Close() })
	write := func(name, content string) {
		t.Helper()
		if e := root.MkdirAll(filepath.Dir(name), 0700); e != nil {
			t.Fatal(e)
		}
		if e := root.WriteFile(name, []byte(content), 0600); e != nil {
			t.Fatal(e)
		}
	}
	conf, e := repo.ReadFile(".golangci.yml")
	if e != nil {
		t.Fatal(e)
	}
	write(".golangci.yml", string(conf))
	write("go.mod", "module fixture\n\ngo 1.26.0\nrequire golang.org/x/crypto v0.55.0\nreplace golang.org/x/crypto => ./third-party\n")
	write("third-party/go.mod", "module golang.org/x/crypto\n\ngo 1.26.0\n")
	write("third-party/ssh/ssh.go", `package ssh
type Session struct{}
func(*Session) Run(){}
func(*Session) Start(){}
func(*Session) Output(){}
func(*Session) CombinedOutput(){}
`)
	write("internal/sshx/allowed.go", `package sshx
import "golang.org/x/crypto/ssh"
func Sample() *ssh.Session { return new(ssh.Session) }
func Allowed(){s:=Sample();s.Run();s.Start();s.Output();s.CombinedOutput()}
`)
	for _, method := range []string{"Run", "Start", "Output", "CombinedOutput"} {
		write("internal/consumer/"+method+".go", "package consumer\nimport \"fixture/internal/sshx\"\nfunc Use"+method+"(){sshx.Sample()."+method+"()}\n")
	}
	sources := map[string]string{
		"process": `import _ "os/exec"`, "storage": `import _ "database/sql"`, "ssh": `import _ "golang.org/x/crypto/ssh"`,
		"client": `import "net/http";var Client http.Client`, "weak": `import _ "crypto/md5"`, "sha": `import _ "crypto/sha1"`,
		"paused": `import "testing";func TestPaused(t *testing.T){t.Skip("example")}`,
		"marker": "// TO" + "DO provisional\nconst Marker=1",
	}
	for name, src := range sources {
		ext := ".go"
		if name == "paused" {
			ext = "_test.go"
		}
		write("internal/"+name+"/case"+ext, "package "+name+"\n"+src+"\n")
	}
	write("internal/store/query.go", `package store
import ("database/sql";"fmt")
func Query(db *sql.DB, field string) (int,error) { var n int; q:=fmt.Sprintf("SELECT count(*) FROM source WHERE name='%s'",field); row:=db.QueryRow(q); e:=row.Scan(&n); return n,e }
func Join(db *sql.DB, field string) (int,error) { var n int; row:=db.QueryRow("SELECT count(*) FROM source WHERE name='"+field+"'"); e:=row.Scan(&n); return n,e }
`)
	write("internal/netguard/allowed.go", `package netguard
import "net/http"
var Client http.Client
`)
	exe := os.Getenv("GOLANGCI_LINT")
	if exe == "" {
		exe = filepath.Join(base, "bin", "tools", "golangci-lint")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	// The fixture process can run only the repository-selected linter, never its samples.
	if e := root.Symlink(exe, "fixture-linter"); e != nil {
		t.Fatal(e)
	}
	cmd := exec.CommandContext(ctx, "./fixture-linter", "run", "--allow-serial-runners", "--show-stats=false", "--output.text.path=stdout", "./...")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOPROXY=off", "GOWORK=off", "GOTOOLCHAIN="+runtime.Version())
	out, e := cmd.CombinedOutput()
	got := string(out)
	if e == nil {
		t.Fatal("the deliberately invalid fixtures were accepted")
	}
	for _, s := range []string{"internal/consumer/Run.go:", "internal/consumer/Start.go:", "internal/consumer/Output.go:", "internal/consumer/CombinedOutput.go:", "internal/process/case", "internal/storage/case", "internal/ssh/case", "internal/client/case", "internal/weak/case", "internal/sha/case", "internal/paused/case", "internal/marker/case", "G201", "G202"} {
		if !strings.Contains(got, s) {
			t.Errorf("missing %q in fixture diagnostics:\n%s", s, got)
		}
	}
	if strings.Contains(got, "internal/netguard/allowed.go:") || strings.Contains(got, "internal/sshx/allowed.go:") {
		t.Fatalf("allowed outbound package rejected: %s", got)
	}
}
