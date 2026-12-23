package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
	"testing/iotest"
)

func TestNativeLexerUsesActualCommentsAndBytePositions(t *testing.T) {
	src := "package sample\nfunc Value() string {\n return `// not a marker` // actual note\n}\n"
	var b bytes.Buffer
	if e := lex(strings.NewReader(src), &b); e != nil {
		t.Fatal(e)
	}
	var got lexicalSource
	if e := json.Unmarshal(b.Bytes(), &got); e != nil {
		t.Fatal(e)
	}
	if len(got.Comments) != 1 || got.Comments[0].Line != 3 || got.Comments[0].Text != "// actual note" {
		t.Fatal(got.Comments)
	}
	code := false
	for _, p := range got.Code {
		if p == [2]int{3, 2} {
			code = true
		}
		if p[0] == 4 {
			t.Fatal("counted delimiter-only line")
		}
	}
	if !code {
		t.Fatal("missing return position")
	}
	if e := lex(iotest.ErrReader(errors.New("read error")), io.Discard); e == nil {
		t.Fatal("hidden read error")
	}
	if e := lex(strings.NewReader("\x00"), io.Discard); e == nil {
		t.Fatal("hidden scanner error")
	}
}
