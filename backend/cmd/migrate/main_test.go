package main

import "testing"

func TestMissingOperation(t *testing.T) {
	if err := run(nil); err == nil {
		t.Fatal("expected usage error")
	}
}
func TestMissingDatabaseURL(t *testing.T) {
	t.Setenv("DATABASE_URL", "")
	if err := run([]string{"up"}); err == nil {
		t.Fatal("expected missing URL error")
	}
}
