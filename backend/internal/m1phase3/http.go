package m1phase3

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
)

type Resolver interface {
	Resolve(context.Context, string, string, string) (Target, error)
}
type ResolveFunc func(context.Context, string, string, string) (Target, error)

func (f ResolveFunc) Resolve(ctx context.Context, owner, project, sha string) (Target, error) {
	return f(ctx, owner, project, sha)
}

type API struct {
	Engine        Engine
	Storage       Store
	Authorization Authorizer
	Resolver      Resolver
}

func respond(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
func fail(w http.ResponseWriter, status int, code string) {
	respond(w, status, map[string]any{"error": map[string]string{"code": code}})
}

// ServeHTTP provides local Phase 3 integration endpoints. In the original server
// mount this router BEHIND its existing authenticated middleware. Never expose
// this handler directly to the public internet or enable dev identity in prod.
func (a API) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	owner := authenticatedUser(r.Context())
	if owner == "" {
		fail(w, 401, "AUTH_REQUIRED")
		return
	}
	if a.Storage == nil || a.Authorization == nil || a.Resolver == nil {
		fail(w, 503, "INTEGRATION_NOT_CONFIGURED")
		return
	}
	route := strings.TrimPrefix(r.URL.Path, "/api/v1/phase3/")
	if route == r.URL.Path {
		fail(w, 404, "NOT_FOUND")
		return
	}
	if route == "scans" && r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
		var in struct {
			ProjectID    string   `json:"project_id"`
			CommitSHA    string   `json:"commit_sha"`
			ScannerTypes []string `json:"scanner_types"`
		}
		decoder := json.NewDecoder(r.Body)
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&in); err != nil {
			fail(w, 400, "INVALID_BODY")
			return
		}
		var trailing any
		if err := decoder.Decode(&trailing); err != io.EOF {
			fail(w, 400, "INVALID_BODY")
			return
		}
		if in.ProjectID == "" || (in.CommitSHA != "" && !ValidCommit(in.CommitSHA)) {
			fail(w, 422, "INVALID_PROJECT_OR_SHA")
			return
		}
		kinds, err := NormalizeTypes(in.ScannerTypes)
		if err != nil {
			fail(w, 422, "INVALID_SCANNERS")
			return
		}
		allowed, err := a.Authorization.CanScan(r.Context(), owner, in.ProjectID)
		if err != nil {
			fail(w, 503, "AUTHORIZATION_UNAVAILABLE")
			return
		}
		if !allowed {
			fail(w, 404, "PROJECT_NOT_FOUND")
			return
		}
		target, err := a.Resolver.Resolve(r.Context(), owner, in.ProjectID, in.CommitSHA)
		if err != nil {
			fail(w, 422, "STAGED_REPOSITORY_UNAVAILABLE")
			return
		}
		if in.CommitSHA != "" && target.CommitSHA != in.CommitSHA {
			fail(w, 409, "COMMIT_MISMATCH")
			return
		}
		record, err := a.Engine.Scan(r.Context(), owner, in.ProjectID, target, kinds)
		if err != nil {
			fail(w, 422, "SCAN_REJECTED")
			return
		}
		if err = a.Storage.Save(r.Context(), record); err != nil {
			fail(w, 503, "PERSIST_FAILED")
			return
		}
		// Intentionally synchronous until wired to M1's durable scan queue. Do not
		// lie by returning 202 when the result is not guaranteed to be persisted.
		respond(w, 200, record)
		return
	}
	if strings.HasPrefix(route, "scans/") && r.Method == http.MethodGet {
		seg := strings.Split(strings.TrimPrefix(route, "scans/"), "/")
		if len(seg) > 2 || seg[0] == "" {
			fail(w, 404, "NOT_FOUND")
			return
		}
		if len(seg) == 2 && seg[1] != "findings" {
			fail(w, 404, "NOT_FOUND")
			return
		}
		assessment, err := a.Storage.Get(r.Context(), seg[0], owner)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				fail(w, 404, "SCAN_NOT_FOUND")
			} else {
				fail(w, 503, "STORAGE_UNAVAILABLE")
			}
			return
		}
		if len(seg) == 1 {
			respond(w, 200, assessment)
			return
		}
		filtered := make([]Finding, 0)
		for _, f := range assessment.Findings {
			if s := r.URL.Query().Get("severity"); s != "" && s != string(f.Severity) {
				continue
			}
			if s := r.URL.Query().Get("type"); s != "" && s != f.Type {
				continue
			}
			filtered = append(filtered, f)
		}
		respond(w, 200, map[string]any{"scan_id": assessment.ScanID, "scan_status": assessment.Status, "coverage": assessment.Coverage, "items": filtered, "next_cursor": nil, "total": len(filtered)})
		return
	}
	fail(w, 404, "NOT_FOUND")
}
