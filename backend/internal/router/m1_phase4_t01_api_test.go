package router

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"scanova/backend/internal/api"
	"scanova/backend/internal/config"
	"scanova/backend/internal/maliciouspackage"
	"scanova/backend/internal/models"
	"scanova/backend/internal/orchestrator"
	"scanova/backend/internal/store"
)

const (
	p4Owner   = "e0c4fc16-cdb1-4636-a17b-8ca00d457b22"
	p4Project = "2d12cc36-c1d7-4199-9d6b-f417fe49851f"
	p4Scan    = "2de5a50a-2d26-4e5f-bf35-2fb0e58686fb"
	p4Token   = "synthetic-m1-phase4-api-test-token-only"
	p4API     = "/api/v1"
)

// The fake is intentionally in-memory: T01 verifies the HTTP contract,
// not database persistence, actual scanner execution or production auth.
type p4Repo struct {
	calls      int
	owner      string
	id         string
	err        error
	created    store.NewProject
	patch      store.ProjectPatch
	sha        *string
	filter     store.FindingFilter
	limit, off int
}

func (r *p4Repo) record(owner, id string) error {
	r.calls++
	r.owner, r.id = owner, id
	return r.err
}

func (r *p4Repo) CreateProject(_ context.Context, owner string, in store.NewProject) (models.Project, error) {
	r.created = in
	return models.Project{ID: p4Project, OwnerID: owner, Name: in.Name, RepositoryURL: in.RepositoryURL, DefaultBranch: in.DefaultBranch}, r.record(owner, p4Project)
}
func (r *p4Repo) ListProjects(_ context.Context, owner string, limit, offset int) ([]models.Project, int64, error) {
	r.limit, r.off = limit, offset
	return []models.Project{{ID: p4Project, OwnerID: owner}}, 1, r.record(owner, "")
}
func (r *p4Repo) GetProject(_ context.Context, owner, id string) (models.Project, error) {
	return models.Project{ID: id, OwnerID: owner}, r.record(owner, id)
}
func (r *p4Repo) UpdateProject(_ context.Context, owner, id string, in store.ProjectPatch) (models.Project, error) {
	r.patch = in
	p := models.Project{ID: id, OwnerID: owner}
	if in.Name != nil {
		p.Name = *in.Name
	}
	return p, r.record(owner, id)
}
func (r *p4Repo) CreateScan(_ context.Context, owner, id string, sha *string) (models.Scan, error) {
	r.sha = sha
	return models.Scan{ID: p4Scan, ProjectID: id, Status: "pending", CommitSHA: sha}, r.record(owner, id)
}
func (r *p4Repo) GetScan(_ context.Context, owner, id string) (models.Scan, error) {
	return models.Scan{ID: id, ProjectID: p4Project, Status: "pending"}, r.record(owner, id)
}
func (r *p4Repo) ListScanTasks(_ context.Context, owner, id string) ([]models.ScanTask, error) {
	return []models.ScanTask{}, r.record(owner, id)
}
func (r *p4Repo) ListFindings(_ context.Context, owner, id string, in store.FindingFilter) ([]models.Finding, int64, error) {
	r.filter = in
	return []models.Finding{}, 0, r.record(owner, id)
}
func (r *p4Repo) ListSBOM(_ context.Context, owner, id string) ([]models.SBOMDocument, []models.Component, error) {
	return []models.SBOMDocument{}, []models.Component{}, r.record(owner, id)
}
func (r *p4Repo) GetRisk(_ context.Context, owner, id string) (models.RiskAssessment, error) {
	score := 42.0
	return models.RiskAssessment{ScanID: id, RiskScore: &score, RiskLevel: "medium", Summary: json.RawMessage(`{}`)}, r.record(owner, id)
}
func (r *p4Repo) GetDependencyAnalysis(_ context.Context, owner, id string) (json.RawMessage, error) {
	return json.RawMessage(`{"schema_version":"m2.3-v1"}`), r.record(owner, id)
}
func (r *p4Repo) ListPackageRisks(_ context.Context, owner, id string, limit, offset int) ([]maliciouspackage.RiskAPIItem, int64, error) {
	r.limit, r.off = limit, offset
	return []maliciouspackage.RiskAPIItem{}, 0, r.record(owner, id)
}
func (r *p4Repo) UnifiedRisk(_ context.Context, owner, id string) (map[string]interface{}, error) {
	return map[string]interface{}{"scan_id": id}, r.record(owner, id)
}

func p4Router(repo *p4Repo, executors bool) http.Handler {
	cfg := config.Config{
		Environment: "test", DevUserID: p4Owner, DemoAPIToken: p4Token,
		AllowedOrigins: []string{"http://localhost:5173"}, RateLimitPerMinute: 1000,
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	ready := func(context.Context) error { return nil }

	if executors {
		// Non-started engines register both routes without creating a queue
		// or touching repositories, filesystem workspaces or external tools.
		return NewWithScanners(cfg, logger, ready, repo, &orchestrator.Engine{}, &orchestrator.Engine{})
	}
	return NewWithRepository(cfg, logger, ready, repo)
}

func p4Request(r http.Handler, method, path, body, token, contentType string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	req.Header.Set("X-Request-ID", "untrusted-test-id")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	return rec
}

func p4JSON(t *testing.T, rec *httptest.ResponseRecorder, status int) map[string]json.RawMessage {
	t.Helper()
	if rec.Code != status {
		t.Fatalf("status=%d want=%d body=%s", rec.Code, status, rec.Body.String())
	}
	if !strings.HasPrefix(rec.Header().Get("Content-Type"), "application/json") {
		t.Fatalf("expected JSON, got %q", rec.Header().Get("Content-Type"))
	}
	if id := rec.Header().Get("X-Request-ID"); !strings.HasPrefix(id, "req_") || id == "untrusted-test-id" {
		t.Fatalf("missing server-generated request ID: %q", id)
	}
	var body map[string]json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("invalid JSON response: %v", err)
	}
	return body
}

func p4Error(t *testing.T, rec *httptest.ResponseRecorder, status int, code string) {
	t.Helper()
	p4JSON(t, rec, status)
	var response api.ErrorResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if response.Error.Code != code || response.Error.Message == "" ||
		response.RequestID != rec.Header().Get("X-Request-ID") {
		t.Fatalf("invalid API error contract: %+v", response)
	}
}

var p4Protected = []struct {
	name, method, path, body, key string
	status                        int
}{
	{"create_project", "POST", p4API + "/projects", `{"name":"T01","repository_url":"https://github.com/example/repo"}`, "project", 201},
	{"list_projects", "GET", p4API + "/projects?limit=5&offset=2", "", "projects", 200},
	{"get_project", "GET", p4API + "/projects/" + p4Project, "", "project", 200},
	{"update_project", "PATCH", p4API + "/projects/" + p4Project, `{"name":"Updated"}`, "project", 200},
	{"create_scan", "POST", p4API + "/projects/" + p4Project + "/scans", `{"commit_sha":"abcdef123456"}`, "scan", 202},
	{"get_scan", "GET", p4API + "/scans/" + p4Scan, "", "scan", 200},
	{"list_tasks", "GET", p4API + "/scans/" + p4Scan + "/tasks", "", "tasks", 200},
	{"list_findings", "GET", p4API + "/scans/" + p4Scan + "/findings?severity=HIGH&scanner_type=secret&limit=10&offset=3", "", "findings", 200},
	{"list_package_risks", "GET", p4API + "/scans/" + p4Scan + "/package-risks?limit=5&offset=1", "", "risks", 200},
	{"unified_risk", "GET", p4API + "/scans/" + p4Scan + "/unified-risk", "", "scan_id", 200},
	{"dependency_analysis", "GET", p4API + "/scans/" + p4Scan + "/dependency-analysis", "", "analysis", 200},
	{"list_sbom", "GET", p4API + "/scans/" + p4Scan + "/sbom", "", "documents", 200},
	{"risk_summary", "GET", p4API + "/scans/" + p4Scan + "/risk-summary", "", "risk_assessment", 200},
}

func TestM1P4T01PublicAPI(t *testing.T) {
	r := p4Router(&p4Repo{}, false)
	for _, tc := range []struct{ path, key string }{{"/health", "status"}, {"/ready", "database"}, {p4API + "/ping", "message"}} {
		t.Run(tc.path, func(t *testing.T) {
			rec := p4Request(r, "GET", tc.path, "", "", "")
			obj := p4JSON(t, rec, 200)
			if _, ok := obj[tc.key]; !ok {
				t.Fatalf("missing %q", tc.key)
			}
		})
	}
}

func TestM1P4T01ProtectedAPI(t *testing.T) {
	for _, tc := range p4Protected {
		t.Run(tc.name, func(t *testing.T) {
			repo := &p4Repo{}
			r := p4Router(repo, false)
			for _, credential := range []string{"", "wrong-synthetic-token"} {
				rec := p4Request(r, tc.method, tc.path, tc.body, credential, "application/json")
				p4Error(t, rec, 401, "UNAUTHORIZED")
				if rec.Header().Get("WWW-Authenticate") == "" || repo.calls != 0 {
					t.Fatal("unauthorized request reached repository or missing challenge")
				}
			}
			rec := p4Request(r, tc.method, tc.path, tc.body, p4Token, "application/json")
			obj := p4JSON(t, rec, tc.status)
			if _, ok := obj[tc.key]; !ok {
				t.Fatalf("missing response field %q", tc.key)
			}
			if repo.calls != 1 || repo.owner != p4Owner {
				t.Fatalf("incorrect repository handoff: calls=%d owner=%q", repo.calls, repo.owner)
			}
			if rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("X-Content-Type-Options") != "nosniff" {
				t.Fatal("missing expected response security headers")
			}
			switch tc.name {
			case "create_project":
				if repo.created.DefaultBranch != "main" || repo.created.Name != "T01" || rec.Header().Get("Location") != p4API+"/projects/"+p4Project {
					t.Fatal("create project contract changed")
				}
			case "list_projects":
				if repo.limit != 5 || repo.off != 2 || string(obj["total"]) != "1" {
					t.Fatal("project pagination handoff changed")
				}
			case "update_project":
				if repo.patch.Name == nil || *repo.patch.Name != "Updated" || repo.id != p4Project {
					t.Fatal("PATCH handoff changed")
				}
			case "create_scan":
				if repo.sha == nil || *repo.sha != "abcdef123456" || repo.id != p4Project || rec.Header().Get("Location") != p4API+"/scans/"+p4Scan || string(obj["execution_state"]) != `"not_scheduled"` {
					t.Fatal("create scan contract changed")
				}
			case "list_findings":
				if repo.filter != (store.FindingFilter{Severity: "HIGH", ScannerType: "secret", Limit: 10, Offset: 3}) {
					t.Fatalf("finding filter lost: %+v", repo.filter)
				}
			case "list_package_risks":
				if repo.limit != 5 || repo.off != 1 {
					t.Fatal("package risk pagination handoff changed")
				}
			case "list_sbom":
				if _, ok := obj["components"]; !ok {
					t.Fatal("missing SBOM components")
				}
			}
		})
	}
}

func TestM1P4T01InvalidRequests(t *testing.T) {
	projectPath := p4API + "/projects/" + p4Project
	scanPath := p4API + "/scans/" + p4Scan
	for _, tc := range []struct {
		name, method, path, body, contentType string
	}{
		{"malformed_json", "POST", p4API + "/projects", `{"name":`, "application/json"},
		{"unknown_field", "POST", p4API + "/projects", `{"name":"X","repository_url":"https://github.com/a/b","owner_id":"other"}`, "application/json"},
		{"trailing_json", "POST", p4API + "/projects", `{"name":"X","repository_url":"https://github.com/a/b"}{}`, "application/json"},
		{"wrong_content_type", "POST", p4API + "/projects", `{}`, "text/plain"},
		{"oversized_json", "POST", p4API + "/projects", `{"name":"` + strings.Repeat("x", 70*1024) + `"}`, "application/json"},
		{"unsafe_repo_url", "POST", p4API + "/projects", `{"name":"X","repository_url":"http://example.test/a/b"}`, "application/json"},
		{"empty_patch", "PATCH", projectPath, `{}`, "application/json"},
		{"bad_branch", "PATCH", projectPath, `{"default_branch":"../invalid"}`, "application/json"},
		{"bad_project_uuid", "GET", p4API + "/projects/not-a-uuid", "", ""},
		{"bad_scan_uuid", "GET", p4API + "/scans/not-a-uuid", "", ""},
		{"invalid_commit", "POST", projectPath + "/scans", `{"commit_sha":"not-a-sha"}`, "application/json"},
		{"null_scan_body", "POST", projectPath + "/scans", `null`, "application/json"},
		{"array_scan_body", "POST", projectPath + "/scans", `[]`, "application/json"},
		{"low_limit", "GET", p4API + "/projects?limit=0", "", ""},
		{"high_limit", "GET", p4API + "/projects?limit=101", "", ""},
		{"negative_offset", "GET", p4API + "/projects?offset=-1", "", ""},
		{"bad_severity", "GET", scanPath + "/findings?severity=INVALID", "", ""},
		{"bad_scanner", "GET", scanPath + "/findings?scanner_type=INVALID", "", ""},
		{"bad_package_limit", "GET", scanPath + "/package-risks?limit=abc", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repo := &p4Repo{}
			rec := p4Request(p4Router(repo, false), tc.method, tc.path, tc.body, p4Token, tc.contentType)
			p4Error(t, rec, 400, "INVALID_REQUEST")
			if repo.calls != 0 {
				t.Fatal("invalid request reached repository")
			}
		})
	}
}

func TestM1P4T01OptionalScanBody(t *testing.T) {
	for _, ct := range []string{"", "application/json"} {
		repo := &p4Repo{}
		rec := p4Request(p4Router(repo, false), "POST", p4API+"/projects/"+p4Project+"/scans", "", p4Token, ct)
		p4JSON(t, rec, 202)
		if repo.calls != 1 || repo.sha != nil {
			t.Fatal("empty optional body contract changed")
		}
	}
}

func TestM1P4T01ErrorContracts(t *testing.T) {
	cases := []struct {
		name, method, path, code string
		err                      error
		want                     int
	}{
		{"missing_project", "GET", p4API + "/projects/" + p4Project, "NOT_FOUND", store.ErrNotFound, 404},
		{"missing_scan", "GET", p4API + "/scans/" + p4Scan, "NOT_FOUND", store.ErrNotFound, 404},
		{"missing_risk", "GET", p4API + "/scans/" + p4Scan + "/risk-summary", "RISK_NOT_AVAILABLE", store.ErrNotFound, 404},
		{"missing_dependency_analysis", "GET", p4API + "/scans/" + p4Scan + "/dependency-analysis", "ANALYSIS_NOT_AVAILABLE", store.ErrNotFound, 404},
		{"database_error", "GET", p4API + "/projects", "DATABASE_ERROR", errors.New("synthetic-db-secret-canary"), 500},
		{"unknown_route", "GET", p4API + "/no-such-route", "NOT_FOUND", nil, 404},
		{"unsupported_method", "DELETE", p4API + "/projects/" + p4Project, "METHOD_NOT_ALLOWED", nil, 405},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			repo := &p4Repo{err: tc.err}
			rec := p4Request(p4Router(repo, false), tc.method, tc.path, "", p4Token, "")
			p4Error(t, rec, tc.want, tc.code)
			if strings.Contains(rec.Body.String(), "synthetic-db-secret-canary") {
				t.Fatal("internal error detail leaked")
			}
		})
	}
}

func TestM1P4T01ExecutorAPI(t *testing.T) {
	for _, suffix := range []string{"/execute-mock", "/execute-real"} {
		t.Run(suffix, func(t *testing.T) {
			path := p4API + "/scans/" + p4Scan + suffix
			repo := &p4Repo{}
			p4Error(t, p4Request(p4Router(repo, false), "POST", path, "", p4Token, ""), 404, "NOT_FOUND")
			r := p4Router(repo, true)
			p4Error(t, p4Request(r, "POST", path, "", "", ""), 401, "UNAUTHORIZED")
			p4Error(t, p4Request(r, "POST", path, "", "wrong-token", ""), 401, "UNAUTHORIZED")
			p4Error(t, p4Request(r, "POST", path, "", p4Token, ""), 503, "EXECUTOR_UNAVAILABLE")
			if repo.calls != 0 {
				t.Fatal("inactive/disabled executor touched repository")
			}
		})
	}
}
