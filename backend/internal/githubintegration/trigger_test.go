package githubintegration

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

const m7ProjectID = "11111111-2222-4333-8444-555555555555"
const m7TriggerToken = "SYNTHETIC_M7_SERVICE_TOKEN_DO_NOT_USE"

func testScanSink(t *testing.T, code int, counter *atomic.Int64) (*HTTPScanSink, *httptest.Server) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		counter.Add(1)
		if r.URL.Path != "/api/v1/projects/"+m7ProjectID+"/scans" || r.Method != "POST" || r.Header.Get("Authorization") != "Bearer "+m7TriggerToken || r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("invalid scan API request")
			w.WriteHeader(400)
			return
		}
		w.WriteHeader(code)
	}))
	cfg := ScanTriggerConfig{Repository: m7TargetRepository, BranchRef: "refs/heads/main", ProjectID: m7ProjectID, BackendBaseURL: srv.URL, ServiceToken: m7TriggerToken, DeliveryStateDir: filepath.Join(t.TempDir(), "state")}
	s, err := newHTTPScanSink(cfg, srv.Client())
	if err != nil {
		srv.Close()
		t.Fatal(err)
	}
	return s, srv
}
func testPushEvent() VerifiedWebhookEvent {
	return VerifiedWebhookEvent{DeliveryID: m7Delivery, Kind: "push", Ref: "refs/heads/main", CommitSHA: m7SampleCommit, Repository: m7TargetRepository, RepositoryID: 415}
}
func TestM7Task3VerifiedTrustedPushSchedulesScanAndDeduplicates(t *testing.T) {
	var calls atomic.Int64
	s, srv := testScanSink(t, 201, &calls)
	defer srv.Close()
	e := testPushEvent()
	if err := s.HandleVerifiedWebhook(context.Background(), e); err != nil {
		t.Fatal(err)
	}
	e.DeliveryID = "aaaaaaaa-bbbb-4444-8888-999999999999" // same commit, different GitHub delivery
	if err := s.HandleVerifiedWebhook(context.Background(), e); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 1 {
		t.Fatalf("expected one scan scheduling call, got %d", calls.Load())
	}
	t.Log("PASS: verified default-branch push triggered one backend scan; duplicate commit replay persisted")
}
func TestM7Task3UntrustedPRAndWrongBranchNeverSchedule(t *testing.T) {
	var calls atomic.Int64
	s, srv := testScanSink(t, 201, &calls)
	defer srv.Close()
	e := testPushEvent()
	e.Kind = "pull_request"
	e.UntrustedPullRequest = true
	if err := s.HandleVerifiedWebhook(context.Background(), e); err != nil {
		t.Fatal(err)
	}
	e = testPushEvent()
	e.Ref = "refs/heads/feature/test"
	if err := s.HandleVerifiedWebhook(context.Background(), e); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 0 {
		t.Fatalf("untrusted event scheduled scan: %d", calls.Load())
	}
	t.Log("PASS: untrusted pull requests and unapproved branches cannot trigger privileged scan")
}
func TestM7Task3FailedBackendCanRetryWithoutLeakingCredentials(t *testing.T) {
	var calls atomic.Int64
	s, srv := testScanSink(t, 503, &calls)
	defer srv.Close()
	e := testPushEvent()
	err := s.HandleVerifiedWebhook(context.Background(), e)
	if !errors.Is(err, ErrScanTriggerUnavailable) || strings.Contains(err.Error(), m7TriggerToken) {
		t.Fatalf("wrong or sensitive error: %v", err)
	}
	if err := s.HandleVerifiedWebhook(context.Background(), e); !errors.Is(err, ErrScanTriggerUnavailable) {
		t.Fatalf("retry locked: %v", err)
	}
	if calls.Load() != 2 {
		t.Fatalf("expected retryable backend calls, got %d", calls.Load())
	}
}
func TestM7Task3JournalSurvivesRestart(t *testing.T) {
	var calls atomic.Int64
	s, srv := testScanSink(t, 202, &calls)
	defer srv.Close()
	e := testPushEvent()
	if err := s.HandleVerifiedWebhook(context.Background(), e); err != nil {
		t.Fatal(err)
	}
	restarted, err := newHTTPScanSink(s.cfg, s.client)
	if err != nil {
		t.Fatal(err)
	}
	if err := restarted.HandleVerifiedWebhook(context.Background(), e); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 1 {
		t.Fatal("restart duplicated scan request")
	}
	entries, err := os.ReadDir(s.cfg.DeliveryStateDir)
	if err != nil || len(entries) != 1 || !strings.HasSuffix(entries[0].Name(), ".done") {
		t.Fatalf("bad journal: %v %v", entries, err)
	}
}
func TestM7Task3HMACWebhookToBackendIntegration(t *testing.T) {
	var calls atomic.Int64
	s, srv := testScanSink(t, 201, &calls)
	defer srv.Close()
	h := m7NewHandler(t, s)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, m7SignedWebhook(t, m7SyntheticWebhookSecret, "push", m7Delivery, m7Push()))
	if rec.Code != http.StatusAccepted || calls.Load() != 1 {
		t.Fatalf("expected signed webhook -> scan: status=%d calls=%d", rec.Code, calls.Load())
	}
	bad := httptest.NewRecorder()
	req := m7SignedWebhook(t, "wrong-secret-that-is-long", "push", "aaaaaaaa-bbbb-4444-8888-999999999999", m7Push())
	h.ServeHTTP(bad, req)
	if bad.Code == http.StatusAccepted || calls.Load() != 1 {
		t.Fatal("invalid HMAC scheduled scan")
	}
	t.Log("PASS: signed GitHub delivery reached DEPSCOPE scan API; invalid HMAC blocked")
}
func TestM7Task3RejectUnsafeConfiguration(t *testing.T) {
	var calls atomic.Int64
	s, srv := testScanSink(t, 201, &calls)
	defer srv.Close()
	cfg := s.cfg
	cfg.BackendBaseURL = "http://example.org"
	if _, err := NewHTTPScanSink(cfg); !errors.Is(err, ErrScanTriggerConfig) {
		t.Fatal("cleartext nonloopback accepted")
	}
	cfg = s.cfg
	cfg.BranchRef = "refs/heads/../../evil"
	if _, err := NewHTTPScanSink(cfg); !errors.Is(err, ErrScanTriggerConfig) {
		t.Fatal("unsafe branch accepted")
	}
	cfg = s.cfg
	cfg.ServiceToken = "bad\nHeader: X"
	if _, err := NewHTTPScanSink(cfg); !errors.Is(err, ErrScanTriggerConfig) {
		t.Fatal("header injection accepted")
	}
}
