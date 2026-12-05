package orchestrator

import (
	"context"
	"errors"
	"strings"
)

// safePersistenceReason deliberately avoids logging database SQL,
// scanner output, secrets, tokens, file paths, or raw error messages.
func safePersistenceReason(err error) string {
	if err == nil {
		return "none"
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "timeout"
	}
	if errors.Is(err, context.Canceled) {
		return "cancelled"
	}
	s := err.Error()
	for _, sqlstate := range []string{"40P01", "40001", "23505", "23514", "23503", "57014", "08006", "08001"} {
		if strings.Contains(s, "SQLSTATE "+sqlstate) {
			return "postgres_sqlstate_" + sqlstate
		}
	}
	for _, x := range []struct{ fragment, reason string }{
		{"invalid persisted scanner result", "scanner_payload_invalid"},
		{"scanner result exceeds configured record limits", "payload_record_limit"},
		{"invalid dependency report schema/count", "dependency_report_invalid"},
		{"invalid dependency report size or type", "dependency_report_size"},
		{"SBOM artifact missing", "sbom_artifact_missing"},
		{"SBOM artifact unreadable/oversized", "sbom_artifact_unreadable"},
		{"SBOM path must not contain symlinks", "sbom_symlink_rejected"},
		{"invalid SBOM artifact location", "sbom_location_invalid"},
		{"artifact root not set", "artifact_dir_missing"},
	} {
		if strings.Contains(s, x.fragment) {
			return x.reason
		}
	}
	return "unclassified_database_or_storage_error"
}
