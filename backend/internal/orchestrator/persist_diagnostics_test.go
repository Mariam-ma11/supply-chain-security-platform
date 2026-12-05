package orchestrator

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestM1PersistenceDiagnosticsNeverExposeRawError(t *testing.T) {
	cases := []struct {
		in       error
		expected string
	}{
		{context.DeadlineExceeded, "timeout"},
		{errors.New("sensitive-password-here SQLSTATE 40P01"), "postgres_sqlstate_40P01"},
		{errors.New("SBOM artifact missing /private/data"), "sbom_artifact_missing"},
		{errors.New("sensitive-password-here"), "unclassified_database_or_storage_error"},
	}
	for _, tc := range cases {
		got := safePersistenceReason(tc.in)
		if got != tc.expected || strings.Contains(got, "sensitive") || strings.Contains(got, "/private/") {
			t.Fatalf("unsafe diagnostic got %q, expected %q", got, tc.expected)
		}
	}
}
