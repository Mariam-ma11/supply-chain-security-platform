// Local development verification. Uses the existing API, never logs tokens or raw findings.
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"scanova/backend/internal/m2reconcile"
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
	if res.StatusCode >= 200 && res.StatusCode < 300 {
		require(json.Unmarshal(b, &out) == nil && out != nil, "invalid JSON response")
	}
	return res.StatusCode, out
}
func must(method, path string, code int, body []byte) obj {
	c, d := req(method, path, token, body)
	require(c == code, fmt.Sprintf("%s %s HTTP %d expected %d", method, path, c, code))
	return d
}
func main() {
	base = strings.TrimRight(env("DEPSCOPE_VERIFY_API", "http://127.0.0.1:8089"), "/")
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
	require(os.Getenv("DEPSCOPE_M2_CONFIRM_LOCAL") == "yes", "set DEPSCOPE_M2_CONFIRM_LOCAL=yes only for your local test backend and DB")
	require(str(must("GET", "/health", 200, nil)["service"]) == "depscope-backend", "unexpected service")
	require(str(must("GET", "/ready", 200, nil)["database"]) == "ok", "database not ready")
	c, _ := req("GET", "/api/v1/projects", "", nil)
	require(c == 401, "anonymous guard")
	c, _ = req("GET", "/api/v1/projects", "M2_INVALID_TEST_TOKEN", nil)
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
	fmt.Println("PASS Task 1: fresh real OSV and SBOM tasks completed")
	for _, endpoint := range []string{"/findings", "/sbom", "/risk-summary"} {
		c, _ := req("GET", p+endpoint, "", nil)
		require(c == 401, "anonymous access guard "+endpoint)
		c, _ = req("GET", p+endpoint, "M2_INVALID_TOKEN", nil)
		require(c == 401, "invalid token guard "+endpoint)
	}
	data := must("GET", p+"/sbom", 200, nil)
	require(str(data["scan_id"]) == id, "SBOM scan mismatch")
	cs := []m2reconcile.Component{}
	for _, x := range arr(data["components"]) {
		c := getObj(x)
		require(str(c["scan_id"]) == id, "cross-scan component")
		cs = append(cs, m2reconcile.Component{ID: str(c["id"]), Name: str(c["name"]), Version: str(c["version"]), PURL: str(c["purl"])})
	}
	require(len(cs) > 0, "empty SBOM inventory")
	fs := []m2reconcile.Finding{}
	seen := map[string]bool{}
	fingerprints := map[string]bool{}
	severity := map[string]int{}
	total, offset := -1, 0
	for {
		d := must("GET", fmt.Sprintf("%s/findings?limit=100&offset=%d", p, offset), 200, nil)
		n := num(d["total"])
		if total == -1 {
			total = n
		}
		require(n >= 0 && n == total && str(d["scan_id"]) == id, "pagination or scan mismatch")
		items := arr(d["findings"])
		for _, x := range items {
			f := getObj(x)
			fid := str(f["id"])
			require(fid != "" && !seen[fid] && str(f["scan_id"]) == id, "duplicate or cross-scan finding")
			seen[fid] = true
			sev := strings.ToLower(str(f["severity"]))
			require(sev != "", "missing severity")
			severity[sev]++
			if str(f["scanner_type"]) != "dependency" {
				continue
			}
			fp := str(f["fingerprint"])
			require(fp != "" && !fingerprints[fp], "duplicate dependency fingerprint")
			fingerprints[fp] = true
			fs = append(fs, m2reconcile.Finding{ID: fid, Advisory: str(f["vulnerability_id"]), Name: str(f["package_name"]), Version: str(f["installed_version"]), Severity: sev, PURL: str(f["purl"])})
		}
		offset += len(items)
		require(offset <= total, "pagination overflow")
		if offset == total {
			break
		}
		require(len(items) > 0, "pagination ended early")
	}
	require(len(fs) > 0, "expected vulnerable dependencies in local demo workspace")
	links, e := m2reconcile.Match(fs, cs)
	require(e == nil, "invalid dependency identities or inventory")
	stats := map[string]int{}
	for _, l := range links {
		stats[l.Status]++
	}
	require(stats["exact-purl"]+stats["name-version-candidate"] > 0, "no dependency/SBOM correlations")
	fmt.Printf("PASS Task 2: same-scan SBOM reconciliation: exact PURL=%d, name/version candidates=%d, ambiguous=%d, unmatched=%d\n", stats["exact-purl"], stats["name-version-candidate"], stats["ambiguous"], stats["unmatched"])
	risk := getObj(must("GET", p+"/risk-summary", 200, nil)["risk_assessment"])
	require(risk != nil && str(risk["risk_level"]) != "", "risk summary missing")
	score, ok := risk["risk_score"].(float64)
	require(ok && score >= 0 && score <= 100, "invalid risk score")
	summary := getObj(risk["summary"])
	if summary == nil {
		_ = json.Unmarshal([]byte(str(risk["summary"])), &summary)
	}
	counts := getObj(summary["severity_counts"])
	for k, v := range severity {
		require(num(counts[k]) == v, "risk/API count mismatch: "+k)
	}
	for k, v := range counts {
		require(num(v) == severity[k], "unexpected risk severity count: "+k)
	}
	fmt.Println("PASS Task 3: unique dependency fingerprints and consistent risk severity totals")
	// The DB check is a read-only query, restricted to the operator's loopback database.
	require(verifyDB(id, len(fs)) == nil, "structured dependency report missing or count mismatch; confirm M2 integration enabled and same local database")
	fmt.Printf("PASS Task 4: authorized paginated API and stored structured dependency report, dependency=%d total=%d\n", len(fs), total)
	out := filepath.Join(home, "Downloads", "DEPSCOPE_M2_DEPENDENCIES_"+id+".html")
	file, e := os.OpenFile(out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	require(e == nil, "cannot create private report")
	e = viewer.Execute(file, struct {
		ID           string
		Total, Count int
		Stats        map[string]int
		Links        []m2reconcile.Link
	}{id, total, len(fs), stats, links})
	closeErr := file.Close()
	require(e == nil && closeErr == nil, "report write failed")
	fmt.Println("PASS Task 5: private dependency review generated:", out)
	fmt.Println("M2 LIVE VERIFICATION PASS (local demo DB/API and offline correlation only; not production auth, DB foreign-key mapping or M8 browser integration)")
}

var viewer = template.Must(template.New("report").Parse(`<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>DEPSCOPE M2</title><style>body{font:15px system-ui;background:#101722;color:#e8edf4;max-width:1200px;margin:40px auto;padding:0 20px}h1,h2{color:#80d4df}table{width:100%;border-collapse:collapse}td,th{padding:9px;border-bottom:1px solid #354252;text-align:left;overflow-wrap:anywhere}section{background:#1c2939;padding:20px;border-radius:10px}</style><h1>DEPSCOPE / M2 Dependency Review</h1><p>Fresh local scan {{.ID}}</p><section>{{.Count}} dependency findings · {{.Total}} total scan findings<p>{{range $k,$v:=.Stats}}{{$k}}: {{$v}} · {{end}}</p><p>Name/version candidates are not confirmed ecosystem identities. Ambiguous and unmatched findings remain visible. No raw evidence or tokens included.</p></section><h2>Dependency to SBOM correlations</h2><table><tr><th>Advisory</th><th>Package</th><th>Version</th><th>Severity</th><th>Status</th><th>Component PURL</th></tr>{{range .Links}}<tr><td>{{.Advisory}}</td><td>{{.Name}}</td><td>{{.Version}}</td><td>{{.Severity}}</td><td>{{.Status}}</td><td>{{.PURL}}</td></tr>{{end}}</table><p>Private offline review, not the production dashboard.</p></html>`))
