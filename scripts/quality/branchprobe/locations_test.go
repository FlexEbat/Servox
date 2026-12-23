package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestProbeInventoryDistinguishesRealFunctionsAndDecisionArms(t *testing.T) {
	text := `package p
 func f(input []int,v any) bool{
  visit:=func(){}
  for _, n:=range input {if n==1 {visit()}}
  switch v.(type){case string: visit()}
  return len(input)>0
 }
 `
	generated, e := instrument("small.go", []byte(text))
	if e != nil {
		t.Fatal(e)
	}
	spots, e := points(generated)
	if e != nil {
		t.Fatal(e)
	}
	counts := map[string]int{}
	for _, p := range spots {
		counts[p.Kind]++
		if p.Line < 1 || p.Col < 1 {
			t.Fatal(p)
		}
	}
	if counts["function"] != 2 || counts["branch"] != 6 {
		t.Fatalf("expected two real functions and six branch exits, got %v", counts)
	}
	if _, e := points([]byte("not go")); e == nil {
		t.Fatal("accepted malformed source")
	}
	dir := t.TempDir()
	file := filepath.Join(dir, "fixture.go")
	var out bytes.Buffer
	if e := inventory(file, &out); e == nil {
		t.Fatal("inventoried missing file")
	}
	if e := os.WriteFile(file, []byte("not go"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := inventory(file, &out); e == nil {
		t.Fatal("inventoried invalid file")
	}
	if e := os.WriteFile(file, generated, 0600); e != nil {
		t.Fatal(e)
	}
	if e := inventory(file, &out); e != nil || !bytes.Contains(out.Bytes(), []byte(`"Kind":"branch"`)) {
		t.Fatalf("inventory: %v %s", e, out.String())
	}
}
