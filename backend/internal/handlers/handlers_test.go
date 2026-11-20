package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"scanova/backend/internal/models"
	"scanova/backend/internal/store"
)

const owner = "e0c4fc16-cdb1-4636-a17b-8ca00d457b22"
const project = "2d12cc36-c1d7-4199-9d6b-f417fe49851f"
const scan = "2de5a50a-2d26-4e5f-bf35-2fb0e58686fb"

type fakeRepository struct{ received string }

func (f *fakeRepository) CreateProject(_ context.Context, user string, p store.NewProject) (models.Project, error) {
	f.received = user
	return models.Project{ID: project, OwnerID: user, Name: p.Name, RepositoryURL: p.RepositoryURL, DefaultBranch: p.DefaultBranch}, nil
}
func (f *fakeRepository) ListProjects(_ context.Context, user string, limit, offset int) ([]models.Project, int64, error) {
	return []models.Project{}, 0, nil
}
func (f *fakeRepository) GetProject(_ context.Context, user, id string) (models.Project, error) {
	if id != project {
		return models.Project{}, store.ErrNotFound
	}
	return models.Project{ID: project, OwnerID: user}, nil
}
func (f *fakeRepository) UpdateProject(_ context.Context, user, id string, p store.ProjectPatch) (models.Project, error) {
	return models.Project{ID: project, OwnerID: user}, nil
}
func (f *fakeRepository) CreateScan(_ context.Context, user, id string, sha *string) (models.Scan, error) {
	if id != project {
		return models.Scan{}, store.ErrNotFound
	}
	return models.Scan{ID: scan, ProjectID: id, Status: "pending"}, nil
}
func (f *fakeRepository) GetScan(_ context.Context, user, id string) (models.Scan, error) {
	if id != scan {
		return models.Scan{}, store.ErrNotFound
	}
	return models.Scan{ID: scan, ProjectID: project, Status: "pending"}, nil
}
func (f *fakeRepository) ListScanTasks(_ context.Context, user, id string) ([]models.ScanTask, error) {
	return []models.ScanTask{}, nil
}
func (f *fakeRepository) ListFindings(_ context.Context, user, id string, filter store.FindingFilter) ([]models.Finding, int64, error) {
	return []models.Finding{}, 0, nil
}
func (f *fakeRepository) ListSBOM(_ context.Context, user, id string) ([]models.SBOMDocument, []models.Component, error) {
	return []models.SBOMDocument{}, []models.Component{}, nil
}
func (f *fakeRepository) GetRisk(_ context.Context, user, id string) (models.RiskAssessment, error) {
	return models.RiskAssessment{}, store.ErrNotFound
}
func testHandler() (http.Handler, *fakeRepository) {
	gin.SetMode(gin.TestMode)
	repo := &fakeRepository{}
	h := New(repo, owner)
	r := gin.New()
	r.POST("/projects", h.CreateProject)
	r.GET("/projects", h.ListProjects)
	r.GET("/projects/:project_id", h.GetProject)
	r.PATCH("/projects/:project_id", h.UpdateProject)
	r.POST("/projects/:project_id/scans", h.CreateScan)
	r.GET("/scans/:scan_id", h.GetScan)
	r.GET("/scans/:scan_id/findings", h.ListFindings)
	r.GET("/scans/:scan_id/risk-summary", h.GetRisk)
	return r, repo
}
func send(r http.Handler, method, path, body string, jsonContent bool) *httptest.ResponseRecorder {
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
	if jsonContent {
		req.Header.Set("Content-Type", "application/json")
	}
	r.ServeHTTP(rr, req)
	return rr
}
func TestCreateAndReadProjects(t *testing.T) {
	r, repo := testHandler()
	rr := send(r, "POST", "/projects", `{"name":"DEPSCOPE","repository_url":"https://github.com/org/repo"}`, true)
	if rr.Code != 201 || repo.received != owner {
		t.Fatalf("code=%d body=%s", rr.Code, rr.Body.String())
	}
	var body struct {
		Project struct {
			ID            string `json:"id"`
			DefaultBranch string `json:"default_branch"`
		} `json:"project"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil || body.Project.ID != project || body.Project.DefaultBranch != "main" {
		t.Fatalf("bad body: %s (%v)", rr.Body.String(), err)
	}
	rr = send(r, "GET", "/projects?limit=5&offset=0", "", false)
	if rr.Code != 200 {
		t.Fatalf("list %d: %s", rr.Code, rr.Body.String())
	}
}
func TestRejectBadInput(t *testing.T) {
	r, _ := testHandler()
	cases := []struct{ method, path, body string }{
		{"POST", "/projects", `{"name":"X","repository_url":"http://github.com/a/b"}`},
		{"POST", "/projects", `{"name":"X","repository_url":"https://github.com/a/b","admin":true}`},
		{"POST", "/projects", `{"name":"X","repository_url":"https://github.com/a/b"} {}`},
		{"PATCH", "/projects/" + project, `{}`},
		{"POST", "/projects/not-a-uuid/scans", `{}`},
		{"POST", "/projects/" + project + "/scans", `{"commit_sha":"not-a-sha"}`},
	}
	for _, tt := range cases {
		rr := send(r, tt.method, tt.path, tt.body, true)
		if rr.Code != 400 {
			t.Errorf("%s %s got %d: %s", tt.method, tt.path, rr.Code, rr.Body.String())
		}
	}
}
func TestCreateScanIsNotExecuted(t *testing.T) {
	r, _ := testHandler()
	rr := send(r, "POST", "/projects/"+project+"/scans", `{}`, true)
	if rr.Code != 202 {
		t.Fatalf("got %d: %s", rr.Code, rr.Body.String())
	}
	var v map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &v); err != nil || v["execution_state"] != "not_scheduled" {
		t.Fatalf("scan incorrectly claims execution: %s", rr.Body.String())
	}
}
func TestMissingRiskNotZero(t *testing.T) {
	r, _ := testHandler()
	rr := send(r, "GET", "/scans/"+scan+"/risk-summary", "", false)
	if rr.Code != 404 || !bytes.Contains(rr.Body.Bytes(), []byte("RISK_NOT_AVAILABLE")) {
		t.Fatalf("expected missing risk, got %d %s", rr.Code, rr.Body.String())
	}
}
