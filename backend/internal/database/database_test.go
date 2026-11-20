package database

import (
	"context"
	"scanova/backend/internal/config"
	"testing"
)

func TestMissingDSN(t *testing.T) {
	_, err := Open(context.Background(), config.Config{})
	if err == nil {
		t.Fatal("missing DATABASE_URL must fail")
	}
}
func TestUnconfiguredReadiness(t *testing.T) {
	var conn *Connection
	if err := conn.Check(context.Background()); err == nil {
		t.Fatal("expected not ready")
	}
}
func TestNilClose(t *testing.T) {
	var conn *Connection
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
}
