package m1phase3

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeAdapter struct {
	K ScannerType
	R Result
	E error
}

func (f fakeAdapter) Kind() ScannerType                           { return f.K }
func (f fakeAdapter) Run(context.Context, Target) (Result, error) { return f.R, f.E }

type memoryStore struct {
	mu   sync.Mutex
	data map[string]Assessment
}

func (m *memoryStore) Save(_ context.Context, a Assessment) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.data == nil {
		m.data = map[string]Assessment{}
	}
	m.data[a.ScanID] = a
	return nil
}
func (m *memoryStore) Get(_ context.Context, id, owner string) (Assessment, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.data[id]
	if !ok || v.OwnerID != owner {
		return Assessment{}, sql.ErrNoRows
	}
	return v, nil
}

func TestT01ScannerContractValidation(t *testing.T) {
	got, err := NormalizeTypes([]string{"dependency", "sbom", "secret", "container"})
	if err != nil || len(got) != 4 || got[0] != Dependencies {
		t.Fatalf("normalization: %v %v", got, err)
	}
	bad := [][]string{{}, {"fake"}, {"secret", "secrets"}, {"dependencies", "dependencies"}, {"sbom", "secrets", "containers", "dependencies", "malicious_packages", "sbom"}}
	for _, in := range bad {
		if _, err := NormalizeTypes(in); err == nil {
			t.Errorf("should reject %v", in)
		}
	}
	if ValidCommit("abc") {
		t.Fatal("accepted invalid commit SHA")
	}
	if !ValidCommit(strings.Repeat("a", 40)) {
		t.Fatal("rejected valid SHA")
	}
}
func TestT02EnginePartialNeverClaimsSafe(t *testing.T) {
	e := Engine{Adapters: map[ScannerType]Adapter{Dependencies: fakeAdapter{K: Dependencies, R: Result{Findings: []Finding{{Type: "dependency_vulnerability", Severity: High, Title: "example"}}}}, Secrets: fakeAdapter{K: Secrets, E: errors.New("scanner failed")}}, Timeout: time.Second}
	r, err := e.Scan(context.Background(), "owner", "project", Target{}, []ScannerType{Dependencies, Secrets})
	if err != nil || r.Status != Partial || r.Coverage != "partial" || len(r.Findings) != 1 || r.Score != nil {
		t.Fatalf("partial coverage: %+v err=%v", r, err)
	}
	if r.Tasks[1].ErrorCode != "SCANNER_FAILED" {
		t.Fatalf("failure not reported: %+v", r.Tasks)
	}
	e.Adapters = map[ScannerType]Adapter{}
	r, err = e.Scan(context.Background(), "owner", "project", Target{}, []ScannerType{Dependencies})
	if err != nil || r.Status != Failed || r.Coverage != "unavailable" {
		t.Fatalf("missing adapter must fail, not report no risk: %+v", r)
	}
}
func TestT02JSONParsersRealFormatsAndRedaction(t *testing.T) {
	osv := `{"results":[{"packages":[{"package":{"name":"example-lib","version":"1.2.3"},"vulnerabilities":[{"id":"GHSA-xxx","summary":"Vulnerable dependency","database_specific":{"severity":"HIGH"}}]}]}]}`
	r, err := ParseScannerResult(Dependencies, []byte(osv))
	if err != nil || len(r.Findings) != 1 || r.Findings[0].Severity != High {
		t.Fatalf("osv parse: %+v %v", r, err)
	}
	syft := `{"bomFormat":"CycloneDX","components":[{"name":"example-lib","version":"1.2.3","purl":"pkg:npm/example-lib@1.2.3","type":"library"}]}`
	r, err = ParseScannerResult(SBOM, []byte(syft))
	if err != nil || len(r.Components) != 1 || len(r.Findings) != 0 {
		t.Fatalf("syft parse: %+v %v", r, err)
	}
	secret := `[{"RuleID":"aws-access-token","Description":"AWS","File":"/tmp/repo/.env","StartLine":12,"Secret":"DO_NOT_LEAK_123","Match":"DO_NOT_LEAK_123","Fingerprint":"xyz"}]`
	r, err = ParseScannerResult(Secrets, []byte(secret))
	b, _ := json.Marshal(r)
	if err != nil || len(r.Findings) != 1 || bytes.Contains(b, []byte("DO_NOT_LEAK_123")) || strings.Contains(string(b), "/tmp/repo") {
		t.Fatalf("unsafe Gitleaks parser: %s,err=%v", b, err)
	}
	trivy := `{"Results":[{"Target":"alpine:3.18","Vulnerabilities":[{"VulnerabilityID":"CVE-2025-0001","PkgName":"curl","InstalledVersion":"1","Severity":"CRITICAL"}],"Misconfigurations":[{"ID":"AVD-DS-001","Title":"Run as root","Severity":"HIGH"}]}]}`
	r, err = ParseScannerResult(Containers, []byte(trivy))
	if err != nil || len(r.Findings) != 2 || r.Findings[0].Severity != Critical {
		t.Fatalf("trivy parse: %+v %v", r, err)
	}
}
func TestT02WorkspaceCannotEscapeRoot(t *testing.T) {
	root := t.TempDir()
	w := filepath.Join(root, "checkout")
	if err := os.Mkdir(w, 0700); err != nil {
		t.Fatal(err)
	}
	os.Mkdir(filepath.Join(w, ".git"), 0700)
	if _, err := validateStaging(root, w); err != nil {
		t.Fatal(err)
	}
	if _, err := validateStaging(root, root); err == nil {
		t.Fatal("root should be rejected")
	}
	if _, err := validateStaging(root, filepath.Dir(root)); err == nil {
		t.Fatal("outside workspace accepted")
	}
}
func TestT04AuthScopedAndT05EndToEndHTTP(t *testing.T) {
	store := &memoryStore{}
	e := Engine{Adapters: map[ScannerType]Adapter{Dependencies: fakeAdapter{K: Dependencies, R: Result{Findings: []Finding{{FindingID: "fake", Type: "dependency_vulnerability", Scanner: Dependencies, Severity: High, Title: "Test vulnerability"}}}}}}
	a := API{Engine: e, Storage: store, Authorization: AuthorizeFunc(func(_ context.Context, u, p string) (bool, error) { return u == "alice" && p == "owned", nil }), Resolver: ResolveFunc(func(_ context.Context, u, p, sha string) (Target, error) { return Target{CommitSHA: sha}, nil })}
	body := `{"project_id":"owned","scanner_types":["dependencies"]}`
	post := func(user string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/api/v1/phase3/scans", strings.NewReader(body))
		if user != "" {
			r = r.WithContext(WithAuthenticatedUser(r.Context(), user))
		}
		w := httptest.NewRecorder()
		a.ServeHTTP(w, r)
		return w
	}
	if w := post(""); w.Code != 401 {
		t.Fatalf("missing login: %d", w.Code)
	}
	if w := post("bob"); w.Code != 404 {
		t.Fatalf("cross-user project: %d", w.Code)
	}
	w := post("alice")
	if w.Code != 200 {
		t.Fatalf("e2e scan: %d %s", w.Code, w.Body.String())
	}
	var created Assessment
	if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.Status != Completed || created.Coverage != "complete" || created.Score != nil {
		t.Fatalf("bad result: %+v", created)
	}
	get := func(user, path string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", path, nil).WithContext(WithAuthenticatedUser(context.Background(), user))
		w := httptest.NewRecorder()
		a.ServeHTTP(w, r)
		return w
	}
	path := "/api/v1/phase3/scans/" + created.ScanID
	if w := get("bob", path); w.Code != 404 {
		t.Errorf("cross-user scan leaked: %d", w.Code)
	}
	if w := get("alice", path); w.Code != 200 {
		t.Errorf("owner read error: %d", w.Code)
	}
	if w := get("alice", path+"/findings?severity=high"); w.Code != 200 || !strings.Contains(w.Body.String(), "Test vulnerability") {
		t.Errorf("findings list: %d %s", w.Code, w.Body.String())
	}
	if w := get("alice", path+"/findings?severity=critical"); w.Code != 200 || !strings.Contains(w.Body.String(), `"total":0`) {
		t.Errorf("filter error: %d %s", w.Code, w.Body.String())
	}
}
func TestT05ConcurrentScans(t *testing.T) {
	e := Engine{Concurrency: 4, Adapters: map[ScannerType]Adapter{SBOM: fakeAdapter{K: SBOM, R: Result{Components: []Component{{Name: "example"}}}}}}
	wg := sync.WaitGroup{}
	for i := 0; i < 25; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			v, err := e.Scan(context.Background(), "owner", "project", Target{}, []ScannerType{SBOM})
			if err != nil || len(v.Components) != 1 || v.Status != Completed {
				t.Error(fmt.Errorf("concurrent run failure %v %v", v, err))
			}
		}()
	}
	wg.Wait()
}
func TestT04RejectRawWorkspaceHTTPField(t *testing.T) {
	a := API{Storage: &memoryStore{}, Authorization: AuthorizeFunc(func(context.Context, string, string) (bool, error) { return true, nil }), Resolver: ResolveFunc(func(context.Context, string, string, string) (Target, error) { return Target{}, nil })}
	r := httptest.NewRequest("POST", "/api/v1/phase3/scans", strings.NewReader(`{"project_id":"owned","scanner_types":["sbom"],"workspace":"/etc"}`)).WithContext(WithAuthenticatedUser(context.Background(), "alice"))
	w := httptest.NewRecorder()
	a.ServeHTTP(w, r)
	if w.Code != 400 {
		t.Fatalf("untrusted path accepted: %d", w.Code)
	}
}
