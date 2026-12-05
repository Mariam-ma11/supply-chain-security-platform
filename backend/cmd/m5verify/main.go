// Local development verification. Uses the existing API, never logs tokens or raw findings.
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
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
	base = strings.TrimRight(env("DEPSCOPE_VERIFY_API", "http://127.0.0.1:8085"), "/")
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
	require(os.Getenv("DEPSCOPE_M5_CONFIRM_LOCAL") == "yes", "set DEPSCOPE_M5_CONFIRM_LOCAL=yes only for your local test backend and DB")
	require(str(must("GET", "/health", 200, nil)["service"]) == "depscope-backend", "unexpected service")
	require(str(must("GET", "/ready", 200, nil)["database"]) == "ok", "database not ready")
	c, _ := req("GET", "/api/v1/projects", "", nil)
	require(c == 401, "anonymous guard")
	c, _ = req("GET", "/api/v1/projects", "M5_INVALID_TEST_TOKEN", nil)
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
	fmt.Println("PASS Task 1: container orchestrator completed")
	total, offset, container, cves, configs := -1, 0, 0, 0, 0
	severity := map[string]int{}
	seen := map[string]bool{}
	for {
		d := must("GET", fmt.Sprintf("%s/findings?limit=100&offset=%d", p, offset), 200, nil)
		n := num(d["total"])
		if total == -1 {
			total = n
		}
		require(n >= 0 && n == total, "inconsistent total")
		items := arr(d["findings"])
		for _, x := range items {
			f := getObj(x)
			sev := strings.ToLower(str(f["severity"]))
			require(sev != "", "empty severity")
			severity[sev]++
			if str(f["scanner_type"]) != "container" {
				continue
			}
			container++
			fid := str(f["id"])
			require(fid != "" && !seen[fid], "duplicate/missing container finding ID")
			seen[fid] = true
			if strings.HasPrefix(str(f["vulnerability_id"]), "CVE-") {
				cves++
			}
			if strings.Contains(strings.ToLower(str(f["category"])), "misconfig") {
				configs++
			}
			if ev := str(f["evidence_redacted"]); ev != "" {
				require(ev == "[REDACTED]", "unsafe container evidence")
			}
		}
		offset += len(items)
		require(offset <= total, "pagination overflow")
		if offset == total {
			break
		}
		require(len(items) > 0, "pagination ended early")
	}
	require(container > 0 && cves > 0 && configs > 0, "expected vulnerable fixture CVEs and misconfigurations (configure alpine:3.17.1)")
	risk := getObj(must("GET", p+"/risk-summary", 200, nil)["risk_assessment"])
	require(risk != nil && str(risk["risk_level"]) != "", "risk summary missing")
	score, ok := risk["risk_score"].(float64)
	require(ok && score >= 0 && score <= 100, "risk score invalid or unavailable")
	summary := getObj(risk["summary"])
	if summary == nil {
		_ = json.Unmarshal([]byte(str(risk["summary"])), &summary)
	}
	counts := getObj(summary["severity_counts"])
	for k, v := range severity {
		require(num(counts[k]) == v, "risk/API severity count mismatch: "+k)
	}
	fmt.Println("PASS Task 3: fresh scan risk summary agrees with findings severity counts")
	fmt.Printf("PASS Task 4: authorized paginated API, container=%d CVEs=%d misconfigs=%d total=%d\n", container, cves, configs, total)
	fmt.Println("M5 LIVE VERIFICATION PASS (local demo API only; not production auth or browser rendering)")
}
