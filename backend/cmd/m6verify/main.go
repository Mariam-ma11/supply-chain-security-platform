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
	"scanova/backend/internal/m6review"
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
	base = strings.TrimRight(env("DEPSCOPE_VERIFY_API", "http://127.0.0.1:8090"), "/")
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
	require(os.Getenv("DEPSCOPE_M6_CONFIRM_LOCAL") == "yes", "set DEPSCOPE_M6_CONFIRM_LOCAL=yes only for your local test backend and DB")
	require(str(must("GET", "/health", 200, nil)["service"]) == "depscope-backend", "unexpected service")
	require(str(must("GET", "/ready", 200, nil)["database"]) == "ok", "database not ready")
	c, _ := req("GET", "/api/v1/projects", "", nil)
	require(c == 401, "anonymous guard")
	c, _ = req("GET", "/api/v1/projects", "M6_INVALID_TEST_TOKEN", nil)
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
	fmt.Println("PASS Task 1: fresh real scan, all four scanners completed")
	for _, endpoint := range []string{"/package-risks", "/unified-risk"} {
		for _, bad := range []string{"", "M6_INVALID_TOKEN"} {
			c, _ := req("GET", p+endpoint, bad, nil)
			require(c == 401, "unauthorized route accessible")
		}
	}
	sb := must("GET", p+"/sbom", 200, nil)
	require(str(sb["scan_id"]) == id, "SBOM scan mismatch")
	cs := []m6review.Component{}
	for _, x := range arr(sb["components"]) {
		r := getObj(x)
		require(str(r["scan_id"]) == id, "cross-scan component")
		cs = append(cs, m6review.Component{Name: str(r["name"]), Version: str(r["version"]), PURL: str(r["purl"])})
	}
	inventory, excluded := m6review.Inventory(cs)
	require(len(inventory) > 0, "no eligible package inventory")
	// Never invoke a backfill or ProcessScan: rows must be created automatically.
	rows := []m6review.PackageRisk{}
	items := []row{}
	seen := map[string]bool{}
	total := -1
	for off := 0; ; {
		d := must("GET", fmt.Sprintf("%s/package-risks?limit=100&offset=%d", p, off), 200, nil)
		n := num(d["total"])
		if total < 0 {
			total = n
		}
		require(n >= 0 && n == total && str(d["scan_id"]) == id, "package page mismatch")
		batch := arr(d["risks"])
		for _, x := range batch {
			r := getObj(x)
			aid := str(r["assessment_id"])
			require(aid != "" && !seen[aid] && str(r["scan_id"]) == id, "duplicate or cross-scan package risk")
			seen[aid] = true
			var score *int
			if r["score"] != nil {
				v := num(r["score"])
				require(v >= 0 && v <= 100, "score out of range")
				score = &v
			}
			rank := num(r["rank"])
			require(rank == len(rows)+1, "package ranking not sequential")
			rows = append(rows, m6review.PackageRisk{ID: aid, Score: score, Rank: rank})
			require(str(r["registry_url"]) == "", "registry provenance unexpectedly inferred")
			items = append(items, row{str(r["ecosystem"]), str(r["package_name"]), str(r["package_version"]), str(r["risk_band"]), str(r["evidence_status"]), str(r["review_priority"]), score, rank})
		}
		off += len(batch)
		require(off <= total, "package pagination overflow")
		if off == total {
			break
		}
		require(len(batch) > 0, "incomplete package page")
	}
	require(len(rows) == len(inventory), "automatic package review coverage mismatch")
	keys := map[m6review.Package]bool{}
	for _, v := range inventory {
		keys[v] = true
	}
	for _, v := range items {
		k := m6review.Package{Ecosystem: v.Ecosystem, Name: v.Name, Version: v.Version}
		require(keys[k], "package risk identity not present in SBOM")
		delete(keys, k)
	}
	require(len(keys) == 0, "missing package risk identity")
	cov, e := m6review.Summarize(rows)
	require(e == nil, "invalid assessment summary")
	fmt.Printf("PASS Task 2: auto SBOM package assessment: eligible=%d excluded=%d scored=%d unassessed=%d\n", len(inventory), excluded, cov.Scored, cov.Unassessed)
	uRisk := must("GET", p+"/unified-risk", 200, nil)
	require(str(uRisk["scan_id"]) == id && str(uRisk["package_review_status"]) == "inventory_reviewed" && num(uRisk["eligible_packages"]) == len(inventory) && num(uRisk["excluded_component_rows"]) == excluded, "unified inventory coverage mismatch")
	coverageObj := getObj(uRisk["package_review"])
	require(num(coverageObj["total"]) == cov.Total && num(coverageObj["scored"]) == cov.Scored && num(coverageObj["unassessed"]) == cov.Unassessed, "unified coverage mismatch")
	if cov.MaxScore == nil {
		require(coverageObj["max_score"] == nil, "unknown score replaced by numeric score")
	} else {
		require(num(coverageObj["max_score"]) == *cov.MaxScore, "max score mismatch")
	}
	risk := getObj(must("GET", p+"/risk-summary", 200, nil)["risk_assessment"])
	sr := getObj(uRisk["scanner_risk"])
	score, ok := risk["risk_score"].(float64)
	require(ok && score >= 0 && score <= 100 && sr["score"] == risk["risk_score"] && sr["level"] == risk["risk_level"], "M1 score mismatch")
	counts := map[string]int{}
	sevs := map[string]int{}
	ft := -1
	ids := map[string]bool{}
	for off := 0; ; {
		d := must("GET", fmt.Sprintf("%s/findings?limit=100&offset=%d", p, off), 200, nil)
		n := num(d["total"])
		if ft < 0 {
			ft = n
		}
		require(n >= 0 && n == ft && str(d["scan_id"]) == id, "findings page mismatch")
		a := arr(d["findings"])
		for _, x := range a {
			f := getObj(x)
			fid := str(f["id"])
			require(fid != "" && !ids[fid] && str(f["scan_id"]) == id, "duplicate or cross-scan finding")
			ids[fid] = true
			counts[str(f["scanner_type"])]++
			sevs[strings.ToLower(str(f["severity"]))]++
		}
		off += len(a)
		require(off <= ft, "findings pagination overflow")
		if off == ft {
			break
		}
		require(len(a) > 0, "findings page incomplete")
	}
	compare := func(a map[string]int, b obj) {
		for k, v := range a {
			require(num(b[k]) == v, "count mismatch "+k)
		}
		for k, v := range b {
			require(num(v) == a[k], "extra count "+k)
		}
	}
	compare(counts, getObj(uRisk["scanner_counts"]))
	compare(sevs, getObj(uRisk["severity_counts"]))
	fmt.Printf("PASS Task 3: unified risk agrees with M1 and %d scanner findings; heuristic scores kept separate\n", ft)
	require(str(uRisk["metadata_coverage"]) == "not_verified", "metadata status invalid")
	fmt.Println("PASS Task 4: owner-bound authenticated API, paginated stored package reviews, score and coverage consistency")
	out := filepath.Join(home, "Downloads", "DEPSCOPE_M6_RISK_"+id+".html")
	file, e := os.OpenFile(out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	require(e == nil, "private report creation")
	e = viewer.Execute(file, struct {
		ID       string
		Score    float64
		Level    string
		Coverage m6review.Coverage
		Counts   map[string]int
		Items    []row
	}{id, score, str(risk["risk_level"]), cov, counts, items})
	closeErr := file.Close()
	require(e == nil && closeErr == nil, "report write failed")
	fmt.Println("PASS Task 5: offline unified risk report:", out)
	fmt.Println("M6 LIVE VERIFICATION PASS (local demo, no external reputation evidence; no production auth or M8 UI)")
}

type row struct {
	Ecosystem, Name, Version, Band, Evidence, Priority string
	Score                                              *int
	Rank                                               int
}

var viewer = template.Must(template.New("report").Parse(`<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>DEPSCOPE M6</title><style>body{font:15px system-ui;background:#101722;color:#e8edf4;max-width:1200px;margin:40px auto;padding:0 20px}h1,h2{color:#80d4df}table{width:100%;border-collapse:collapse}td,th{padding:9px;border-bottom:1px solid #354252;text-align:left;overflow-wrap:anywhere}section{background:#1c2939;padding:20px;border-radius:10px}</style><h1>DEPSCOPE / M6 Unified Risk Review</h1><p>Fresh local scan {{.ID}}</p><section><h2>Scanner risk</h2>{{.Score}} / 100 · {{.Level}}<p>{{range $k,$v:=.Counts}}{{$k}}: {{$v}} · {{end}}</p><h2>Independent package heuristics</h2>{{.Coverage.Total}} reviewed · {{.Coverage.Scored}} scored · {{.Coverage.Unassessed}} unassessed<p>Max package heuristic: {{if .Coverage.MaxScore}}{{.Coverage.MaxScore}}{{else}}Unknown{{end}}</p><p>Neither missing evidence nor name similarity proves safety or malware. Registry and reputation metadata are not independently verified.</p></section><table><tr><th>Rank</th><th>Package</th><th>Version</th><th>Ecosystem</th><th>Score</th><th>Band</th><th>Priority</th><th>Evidence</th></tr>{{range .Items}}<tr><td>{{.Rank}}</td><td>{{.Name}}</td><td>{{.Version}}</td><td>{{.Ecosystem}}</td><td>{{if .Score}}{{.Score}}{{else}}Unknown{{end}}</td><td>{{.Band}}</td><td>{{.Priority}}</td><td>{{.Evidence}}</td></tr>{{end}}</table><p>Private offline report — not production dashboard.</p></html>`))
