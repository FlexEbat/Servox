package main

import (
	"strings"
	"testing"
)

func TestStorageLintDistinguishesLiteralBoundParametersFromFormatting(t *testing.T) {
	const pre = "package sample\nimport (\"fmt\";\"database/sql\";\"context\")\n"
	for _, tc := range []struct {
		line string
		bad  bool
	}{
		{`const prefix="SELECT ";func use(db *sql.DB,arg string){db.Query((prefix+"1"))}`, false},
		{`func use(db *sql.DB,arg string){db.Query(("SELECT "+arg))}`, true},
		{`func use(db *sql.DB,arg string){var q=fmt.Sprintf("%s",arg);db.QueryContext(context.Background(),q)}`, true},
		{`func use(db *sql.DB,arg string){db.ExecContext(context.Background(),"SELECT ?",arg)}`, false},
		{`func use(db *sql.DB,arg string){db.Close()}`, false},
	} {
		issues, e := inspectFile("internal/store/sample.go", []byte(pre+tc.line))
		if e != nil || len(issues) > 0 != tc.bad {
			t.Fatalf("expected flag=%t; %v %v", tc.bad, issues, e)
		}
		if tc.bad && !strings.Contains(issues[0], "placeholders") {
			t.Fatal(issues)
		}
	}
}
