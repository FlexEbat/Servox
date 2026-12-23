package testdb

import "testing"

func TestFixtureRejectsUnknownMutation(t *testing.T) {
	_, apply := Temp(t)
	if apply("not-a-mode") == nil || apply("create-user") == nil {
		t.Fatal("uninitialized database changed")
	}
}
