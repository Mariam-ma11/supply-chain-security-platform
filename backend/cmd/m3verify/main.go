// Local development verification. Uses the existing API, never logs tokens or raw findings.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"scanova/backend/internal/m3sbomcheck"
	"strings"
	"time"
)

type obj = map[string]interface{}

var base, token string
var client = &http.Client{Timeout: 25 * time.Second, Transport: &http.Transport{}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

func env(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}
func require(ok bool, msg string) {
	if !ok {
		fmt.Fprintln(os.Stderr, "FAIL:", msg)
		os.Exit(1)
	}
}
func getObj(v interface{}) obj        { a, _ := v.(map[string]interface{}); return a }
func arr(v interface{}) []interface{} { a, _ := v.([]interface{}); return a }
func str(v interface{}) string        { a, _ := v.(string); return a }
func num(v interface{}) int {
	a, ok := v.(float64)
	if !ok || a < 0 || a > 200000 || float64(int(a)) != a {
		return -1
	}
	return int(a)
}
func req(method, path, bearer string, body []byte) (int, obj) {
	r, e := http.NewRequest(method, base+path, bytes.NewReader(body))
	require(e == nil, "request creation")
	r.Header.Set("Accept", "application/json")
	if bearer != "" {
		r.Header.Set("Authorization", "Bearer "+bearer)
	}
	if body != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	res, e := client.Do(r)
	require(e == nil, "local API connection")
	defer res.Body.Close()
	var out obj
	b, e := io.ReadAll(io.LimitReader(res.Body, 8*1024*1024+1))
	require(e == nil && len(b) <= 8*1024*1024, "response size")
	_ = json.Unmarshal(b, &out)
	return res.StatusCode, out
}
func must(method, path string, code int, body []byte) obj {
	c, d := req(method, path, token, body)
	require(c == code, fmt.Sprintf("%s %s HTTP %d expected %d", method, path, c, code))
	return d
}
func main() {
	base = strings.TrimRight(env("DEPSCOPE_VERIFY_API", "http://127.0.0.1:8088"), "/")
	u, e := url.Parse(base)
	require(e == nil && u.Scheme == "http" && (u.Hostname() == "127.0.0.1" || u.Hostname() == "::1") && u.User == nil && u.Path == "" && u.RawQuery == "" && u.Fragment == "", "use literal loopback HTTP URL")
	home, _ := os.UserHomeDir()
	b, e := os.ReadFile(env("DEPSCOPE_VERIFY_TOKEN_FILE", filepath.Join(home, ".config/depscope/demo.token")))
	require(e == nil, "demo token file missing")
	token = strings.TrimSpace(string(b))
	require(token != "", "empty token")
	uuid := regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	project := os.Getenv("DEPSCOPE_VERIFY_PROJECT")
	require(uuid.MatchString(project), "set DEPSCOPE_VERIFY_PROJECT to authorized local demo project UUID")
	require(os.Getenv("DEPSCOPE_M3_CONFIRM_LOCAL") == "yes", "set DEPSCOPE_M3_CONFIRM_LOCAL=yes only for your local test backend and DB")
	require(str(must("GET", "/health", 200, nil)["service"]) == "depscope-backend", "unexpected service")
	require(str(must("GET", "/ready", 200, nil)["database"]) == "ok", "database not ready")
	c, _ := req("GET", "/api/v1/projects", "", nil)
	require(c == 401, "anonymous guard")
	c, _ = req("GET", "/api/v1/projects", "M3_INVALID_TEST_TOKEN", nil)
	require(c == 401, "invalid token guard")
	found := false
	for _, p := range arr(must("GET", "/api/v1/projects", 200, nil)["projects"]) {
		if str(getObj(p)["id"]) == project {
			found = true
		}
	}
	require(found, "project not visible to dev identity")
	id := str(getObj(must("POST", "/api/v1/projects/"+project+"/scans", 202, []byte(`{}`))["scan"])["id"])
	require(uuid.MatchString(id), "invalid scan ID")
	p := "/api/v1/scans/" + id
	fmt.Println("Fresh scan:", id)
	start := must("POST", p+"/execute-real", 202, nil)
	require(str(start["execution_state"]) == "queued_real" && num(start["task_count"]) == 4, "four real tasks not queued")
	deadline := time.Now().Add(12 * time.Minute)
	for {
		status := str(getObj(must("GET", p, 200, nil)["scan"])["status"])
		if status == "completed" {
			break
		}
		require(status != "failed" && status != "partial", "scan ended "+status)
		require(time.Now().Before(deadline), "scan timeout")
		time.Sleep(5 * time.Second)
	}
	tasks := map[string]bool{}
	for _, x := range arr(must("GET", p+"/tasks", 200, nil)["tasks"]) {
		t := getObj(x)
		kind := str(t["scanner_type"])
		require(!tasks[kind] && str(t["status"]) == "completed", "duplicate or incomplete task")
		tasks[kind] = true
	}
	require(len(tasks) == 4 && tasks["container"] && tasks["dependency"] && tasks["secret"] && tasks["sbom"], "missing real scanner tasks")

	require(str(getObj(must("GET", p, 200, nil)["scan"])["execution_mode"]) == "real", "scan is not real")
	fmt.Println("PASS Task 1: fresh real SBOM orchestration")
	c, _ = req("GET", p+"/sbom", "", nil)
	require(c == 401, "SBOM anonymous guard")
	c, _ = req("GET", p+"/sbom", "M3_INVALID_TOKEN", nil)
	require(c == 401, "SBOM invalid token guard")
	data := must("GET", p+"/sbom", 200, nil)
	require(str(data["scan_id"]) == id, "SBOM response belongs to another scan")
	docs := arr(data["documents"])
	require(len(docs) == 1, "expected one CycloneDX document")
	doc := getObj(docs[0])
	require(str(doc["scan_id"]) == id && str(doc["format"]) == "cyclonedx-json", "incorrect document attribution/format")
	rel := filepath.Join(id, "bom.cdx.json")
	require(str(doc["relative_path"]) == rel, "unexpected artifact path")
	root := env("DEPSCOPE_ARTIFACT_DIR", filepath.Join(home, "Downloads/depscope-real-scan-artifacts"))
	root, e = filepath.Abs(root)
	require(e == nil, "artifact root invalid")
	full := filepath.Join(root, rel)
	canonical, e := filepath.EvalSymlinks(full)
	require(e == nil && canonical == full, "artifact missing or symlinked")
	info, e := os.Lstat(full)
	require(e == nil && info.Mode().IsRegular() && info.Mode().Perm() == 0600 && info.Size() <= sbomcheck.MaxBytes, "artifact mode/type/size invalid")
	f, e := os.Open(full)
	require(e == nil, "cannot open artifact")
	raw, e := io.ReadAll(io.LimitReader(f, sbomcheck.MaxBytes+1))
	f.Close()
	require(e == nil && len(raw) <= sbomcheck.MaxBytes, "artifact read failed")
	digest := fmt.Sprintf("%x", sha256.Sum256(raw))
	require(strings.EqualFold(digest, str(doc["sha256"])), "SHA256 does not match stored document")
	bom, summary, e := sbomcheck.Inspect(raw, env("DEPSCOPE_M3_ROOT_PURL", "pkg:golang/scanova/backend"))
	require(e == nil, "invalid persisted CycloneDX graph")
	require(bom.Version == str(doc["spec_version"]) && summary.Components > 0, "SBOM spec version or component count mismatch")
	fmt.Printf("PASS Task 2: CycloneDX %s, SHA256, private artifact, %d BOM components\n", bom.Version, summary.Components)
	require(summary.Root != "" && summary.Direct > 0, "expected direct relationships for configured module root; check workspace/root PURL")
	fmt.Printf("PASS Task 3: %d unique edges, %d direct and %d transitive-only reachable from configured root\n", summary.Edges, summary.Direct, summary.Transitive)
	// API components are a normalized inventory; multiple BOM refs may share a PURL.
	apiRows := arr(data["components"])
	require(len(apiRows) > 0, "API inventory empty")
	artifactPURLs := map[string]bool{}
	for _, c := range bom.Components {
		if c.PURL != "" {
			artifactPURLs[c.PURL] = true
		}
	}
	apiPURLs := map[string]bool{}
	ids := map[string]bool{}
	for _, x := range apiRows {
		row := getObj(x)
		cid := str(row["id"])
		require(cid != "" && !ids[cid] && str(row["scan_id"]) == id, "duplicate or cross-scan component row")
		ids[cid] = true
		require(str(row["name"]) != "" && str(row["version"]) != "", "missing inventory name/version")
		if pu := str(row["purl"]); pu != "" {
			require(artifactPURLs[pu], "API PURL absent from artifact")
			apiPURLs[pu] = true
		}
	}
	require(len(apiPURLs) > 0 && len(apiPURLs) == len(artifactPURLs), "API and artifact PURL sets differ")
	fmt.Printf("PASS Task 4: authorized SBOM API, %d component rows, %d matching unique PURLs\n", len(apiRows), len(apiPURLs))
	// Escaped, private offline review page, not a modification of M8's frontend.
	out := filepath.Join(home, "Downloads", "DEPSCOPE_M3_SBOM_"+id+".html")
	file, e := os.OpenFile(out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	require(e == nil, "could not create private review report")
	e = viewer.Execute(file, struct {
		ID, Version, Digest string
		Summary             sbomcheck.Summary
		Components          []sbomcheck.Component
		Dependencies        []sbomcheck.Dependency
		APICount            int
	}{id, bom.Version, digest, summary, bom.Components, bom.Dependencies, len(apiRows)})
	closeErr := file.Close()
	require(e == nil && closeErr == nil, "viewer output failed")
	fmt.Println("PASS Task 5: offline SBOM viewer generated:", out)
	fmt.Println("M3 LIVE VERIFICATION PASS (local demo API and offline viewer; not production auth or M8 browser integration)")
}

var viewer = template.Must(template.New("sbom").Parse(`<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>DEPSCOPE SBOM</title><style>body{font:15px system-ui;background:#101722;color:#e8edf4;max-width:1100px;margin:40px auto;padding:0 20px}h1,h2{color:#80d4df}table{width:100%;border-collapse:collapse;table-layout:fixed}th,td{text-align:left;padding:9px;border-bottom:1px solid #354252;overflow-wrap:anywhere}th{color:#80d4df}code{overflow-wrap:anywhere}section{background:#1c2939;padding:20px;border-radius:10px}li{overflow-wrap:anywhere}</style><h1>DEPSCOPE / M3 SBOM</h1><p>Fresh local real scan <code>{{.ID}}</code> · CycloneDX {{.Version}}</p><section><b>{{.Summary.Components}}</b> BOM entries · <b>{{.APICount}}</b> database/API rows · <b>{{.Summary.UniquePURLs}}</b> unique PURLs · <b>{{.Summary.Edges}}</b> unique edges<p>Root: <code>{{.Summary.Root}}</code></p><p>{{.Summary.Direct}} direct · {{.Summary.Transitive}} transitive-only (reachable through reported edges; not a complete transitive inventory)</p><p>SHA-256: <code>{{.Digest}}</code></p></section><h2>Component inventory</h2><table><tr><th>Name</th><th>Version</th><th>PURL</th><th>BOM ref</th></tr>{{range .Components}}<tr><td>{{.Name}}</td><td>{{.Version}}</td><td>{{.PURL}}</td><td>{{.Ref}}</td></tr>{{end}}</table><h2>Reported relationships</h2><ul>{{range .Dependencies}}<li>{{.Ref}} → {{range .DependsOn}}<code>{{.}}</code> · {{end}}</li>{{end}}</ul><p>Offline local review only. No token or raw scanner evidence. Keep private.</p></html>`))
