package main

import (
	"io"
	"path/filepath"
	"testing"
)

func TestProbeRejectsMissingOrUnmarkedCounters(t *testing.T) {
	for _, src := range []string{
		"func f(){}", "func f(){_=1}", "func f(){f,g := 1,2;_,_ = f,g}", "func f(){_=false}", "func f(){_ = 0; g:=func(){if true {_=0};return};g()}",
		"func f(){_ = 0;for range []int{1}{_ = 0}}", "func f(){_ = 0;switch {case true:}}",
	} {
		if _, e := points([]byte("package sample\n" + src)); e == nil {
			t.Errorf("accepted uninstrumented source %q", src)
		}
	}
	absent := filepath.Join(t.TempDir(), "absent", "sample.go")
	if e := rewrite(absent); e == nil {
		t.Fatal("rewrote missing directory")
	}
	if e := inventory(absent, io.Discard); e == nil {
		t.Fatal("inventoried missing directory")
	}
}
func TestProbeRangesWithinSelectAndCases(t *testing.T) {
	raw := `package p
 func f(ch <-chan int, list []int){
  select{case n:=<-ch: for range list{ _ = n }; default:}
  switch len(list){case 0: for range list{}}
 loop: for range list{break loop}
 }
 `
	s, e := instrument("examples.go", []byte(raw))
	if e != nil {
		t.Fatal(e)
	}
	markers, e := points(s)
	if e != nil {
		t.Fatal(e)
	}
	b := 0
	for _, m := range markers {
		if m.Kind == "branch" {
			b++
		}
	}
	// Two select arms, two switch arms, three independent range entry/exit pairs.
	if b != 10 {
		t.Fatalf("expected ten branches; found %d", b)
	}
}
