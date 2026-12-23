package main

import (
	"encoding/json"
	"fmt"
	"go/scanner"
	"go/token"
	"io"
)

type lexicalComment struct {
	Line, Column int
	Text         string
}
type lexicalSource struct {
	Code     [][2]int
	Comments []lexicalComment
}

// lex records native byte columns (as in coverage.out); a comment-looking
// substring inside a literal is not a marker and delimiter-only lines do not execute.
func lex(r io.Reader, w io.Writer) error {
	src, e := io.ReadAll(r)
	if e != nil {
		return e
	}
	set := token.NewFileSet()
	f := set.AddFile("source.go", set.Base(), len(src))
	var sc scanner.Scanner
	sc.Init(f, src, func(pos token.Position, msg string) { e = fmt.Errorf("%s: %s", pos, msg) }, scanner.ScanComments)
	out := lexicalSource{Code: [][2]int{}, Comments: []lexicalComment{}}
	for {
		pos, t, lit := sc.Scan()
		if t == token.EOF {
			break
		}
		p := f.Position(pos)
		switch t {
		case token.COMMENT:
			out.Comments = append(out.Comments, lexicalComment{p.Line, p.Column, lit})
		case token.LBRACE, token.RBRACE, token.LPAREN, token.RPAREN, token.LBRACK, token.RBRACK, token.COMMA, token.SEMICOLON, token.COLON:
		default:
			out.Code = append(out.Code, [2]int{p.Line, p.Column})
		}
	}
	if e != nil {
		return e
	}
	return json.NewEncoder(w).Encode(out)
}
