package githubintegration

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const m7p3Repo = "Mariam-ma11/supply-chain-security-platform"
const m7p3Project = "2fbb9555-769d-4ebf-991f-896e3d9b81c9"
const m7p3Scan = "11111111-1111-4111-8111-111111111111"
const m7p3Secret = "synthetic-only-m7-phase3-test-secret"
const m7p3Token = "synthetic-only-m7-phase3-token"

func m7p3Setup(t *testing.T, handler http.HandlerFunc) (*RealScanSink, ScanTriggerConfig) {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	cfg := ScanTriggerConfig{Repository: m7p3Repo, BranchRef: "refs/heads/main", ProjectID: m7p3Project, BackendBaseURL: srv.URL, ServiceToken: m7p3Token, DeliveryStateDir: filepath.Join(t.TempDir(), "ledger")}
	s, err := NewRealScanSink(cfg, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s.check = func(_ context.Context, sha string) error {
		if sha != strings.Repeat("a", 40) {
			return ErrM7CommitMismatch
		}
		return nil
	}
	return s, cfg
}

func m7p3Send(t *testing.T, h http.Handler, kind, delivery, sha, ref, repo string, valid bool) int {
	t.Helper()
	raw := []byte(fmt.Sprintf(`{"ref":%q,"after":%q,"repository":{"id":123,"full_name":%q},"action":"opened","number":1,"pull_request":{"head":{"sha":%q}}}`, ref, sha, repo, sha))
	req := httptest.NewRequest("POST", "/github/webhooks", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-GitHub-Event", kind)
	req.Header.Set("X-GitHub-Delivery", delivery)
	mac := hmac.New(sha256.New, []byte(m7p3Secret))
	mac.Write(raw)
	sig := hex.EncodeToString(mac.Sum(nil))
	if !valid {
		sig = strings.Repeat("0", 64)
	}
	req.Header.Set("X-Hub-Signature-256", "sha256="+sig)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w.Code
}

func TestM7Phase3SignedPushQueuesRealExactlyOnce(t *testing.T) {
	calls := []string{}
	s, cfg := m7p3Setup(t, func(w http.ResponseWriter, r *http.Request) {
		calls = append(calls, r.URL.Path)
		if r.Method != "POST" || r.Header.Get("Authorization") != "Bearer "+m7p3Token {
			t.Error("wrong API method/auth")
		}
		w.WriteHeader(202)
		switch r.URL.Path {
		case "/api/v1/projects/" + m7p3Project + "/scans":
			fmt.Fprintf(w, `{"scan":{"id":%q}}`, m7p3Scan)
		case "/api/v1/scans/" + m7p3Scan + "/execute-real":
			fmt.Fprint(w, `{"execution_state":"queued_real","task_count":4}`)
		default:
			t.Error("unexpected path")
		}
	})
	receiver, err := NewWebhookHandler(m7p3Secret, m7p3Repo, s)
	if err != nil {
		t.Fatal(err)
	}
	d1 := "11111111-1111-4111-8111-111111111111"
	d2 := "22222222-2222-4222-8222-222222222222"
	sha := strings.Repeat("a", 40)
	if code := m7p3Send(t, receiver, "push", d1, sha, "refs/heads/main", m7p3Repo, false); code != 401 {
		t.Fatalf("bad signature %d", code)
	}
	if code := m7p3Send(t, receiver, "push", d1, sha, "refs/heads/main", "other/repo", true); code != 403 {
		t.Fatalf("wrong repo %d", code)
	}
	if code := m7p3Send(t, receiver, "pull_request", d2, sha, "refs/heads/main", m7p3Repo, true); code != 202 {
		t.Fatalf("PR %d", code)
	}
	if code := m7p3Send(t, receiver, "push", "33333333-3333-4333-8333-333333333333", sha, "refs/heads/other", m7p3Repo, true); code != 202 {
		t.Fatalf("other branch %d", code)
	}
	if code := m7p3Send(t, receiver, "push", "44444444-4444-4444-8444-444444444444", strings.Repeat("b", 40), "refs/heads/main", m7p3Repo, true); code != 503 {
		t.Fatalf("wrong commit %d", code)
	}
	if len(calls) != 0 {
		t.Fatal("untrusted events triggered API")
	}
	if code := m7p3Send(t, receiver, "push", d1, sha, "refs/heads/main", m7p3Repo, true); code != 202 {
		t.Fatalf("push %d", code)
	}
	if code := m7p3Send(t, receiver, "push", d1, sha, "refs/heads/main", m7p3Repo, true); code != 200 {
		t.Fatalf("replay %d", code)
	}
	// Restart receiver and sink; a distinct delivery of same commit is deduped.
	again, err := NewRealScanSink(cfg, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	again.check = s.check
	restarted, err := NewWebhookHandler(m7p3Secret, m7p3Repo, again)
	if err != nil {
		t.Fatal(err)
	}
	if code := m7p3Send(t, restarted, "push", d2, sha, "refs/heads/main", m7p3Repo, true); code != 202 {
		t.Fatalf("restart duplicate %d", code)
	}
	if len(calls) != 2 {
		t.Fatalf("expected 2 API calls, got %v", calls)
	}
}

func TestM7Phase3AmbiguousCreationFailsClosed(t *testing.T) {
	calls := 0
	s, _ := m7p3Setup(t, func(w http.ResponseWriter, r *http.Request) { calls++; w.WriteHeader(503) })
	e := VerifiedWebhookEvent{Kind: "push", Repository: m7p3Repo, RepositoryID: 123, Ref: "refs/heads/main", CommitSHA: strings.Repeat("a", 40), DeliveryID: "11111111-1111-4111-8111-111111111111"}
	if err := s.HandleVerifiedWebhook(context.Background(), e); err == nil {
		t.Fatal("failure accepted")
	}
	if err := s.HandleVerifiedWebhook(context.Background(), e); err == nil {
		t.Fatal("ambiguous retry accepted")
	}
	if calls != 1 {
		t.Fatalf("duplicate side effect: %d", calls)
	}
	records, _ := filepath.Glob(filepath.Join(s.base.cfg.DeliveryStateDir, "*.real.json"))
	if len(records) != 1 {
		t.Fatal("intent missing")
	}
	b, err := os.ReadFile(records[0])
	if err != nil || !bytes.Contains(b, []byte(`"state":"creating"`)) {
		t.Fatal("wrong intent state")
	}
}
