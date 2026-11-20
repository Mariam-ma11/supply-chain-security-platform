package githubintegration

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

const m7SyntheticWebhookSecret = "SYNTHETIC_TASK2_HMAC_SECRET_NOT_REAL"
const m7TargetRepository = "Mariam-ma11/supply-chain-security-platform"
const m7SampleCommit = "0123456789abcdef0123456789abcdef01234567"
const m7Delivery = "11111111-2222-4333-8444-555555555555"

func m7SignedWebhook(t *testing.T, secret, kind, id, raw string) *http.Request {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, "/github/webhooks", strings.NewReader(raw))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-GitHub-Delivery", id)
	r.Header.Set("X-GitHub-Event", kind)
	h := hmac.New(sha256.New, []byte(secret))
	_, _ = h.Write([]byte(raw))
	r.Header.Set("X-Hub-Signature-256", "sha256="+hex.EncodeToString(h.Sum(nil)))
	return r
}

func m7Push() string {
	return fmt.Sprintf(`{"ref":"refs/heads/main","after":"%s","repository":{"id":415,"full_name":"%s"}}`, m7SampleCommit, m7TargetRepository)
}

func m7NewHandler(t *testing.T, sink VerifiedWebhookSink) http.Handler {
	t.Helper()
	h, err := NewWebhookHandler(m7SyntheticWebhookSecret, m7TargetRepository, sink)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestM7Task2SignedPushAndPullRequestNormalized(t *testing.T) {
	var events []VerifiedWebhookEvent
	h := m7NewHandler(t, VerifiedWebhookSinkFunc(func(_ context.Context, e VerifiedWebhookEvent) error { events = append(events, e); return nil }))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, m7SignedWebhook(t, m7SyntheticWebhookSecret, "push", m7Delivery, m7Push()))
	if rec.Code != http.StatusAccepted || len(events) != 1 || events[0].Kind != "push" || events[0].CommitSHA != m7SampleCommit || events[0].Ref != "refs/heads/main" || events[0].UntrustedPullRequest {
		t.Fatalf("bad push status or event: %d %+v", rec.Code, events)
	}
	raw := fmt.Sprintf(`{"action":"synchronize","number":7,"pull_request":{"head":{"sha":"%s"}},"repository":{"id":415,"full_name":"%s"}}`, m7SampleCommit, m7TargetRepository)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, m7SignedWebhook(t, m7SyntheticWebhookSecret, "pull_request", "22222222-3333-4444-8555-666666666666", raw))
	if rec.Code != http.StatusAccepted || len(events) != 2 || events[1].Action != "synchronize" || events[1].PullRequestNumber != 7 || !events[1].UntrustedPullRequest {
		t.Fatalf("bad PR status or event: %d %+v", rec.Code, events)
	}
	t.Log("PASS: signed push / PR events normalized; PR explicitly marked untrusted")
}

func TestM7Task2RejectBadSignaturesWithoutDispatch(t *testing.T) {
	calls := 0
	h := m7NewHandler(t, VerifiedWebhookSinkFunc(func(context.Context, VerifiedWebhookEvent) error { calls++; return nil }))
	for _, mode := range []string{"no-signature", "wrong-secret", "modified-body", "bad-hex", "bad-delivery"} {
		t.Run(mode, func(t *testing.T) {
			req := m7SignedWebhook(t, m7SyntheticWebhookSecret, "push", m7Delivery, m7Push())
			switch mode {
			case "no-signature":
				req.Header.Del("X-Hub-Signature-256")
			case "wrong-secret":
				req.Header.Set("X-Hub-Signature-256", "sha256="+strings.Repeat("0", 64))
			case "modified-body":
				req.Body = ioBody(m7Push() + " ")
			case "bad-hex":
				req.Header.Set("X-Hub-Signature-256", "sha256="+strings.Repeat("z", 64))
			case "bad-delivery":
				req.Header.Set("X-GitHub-Delivery", "not-a-guid")
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code == http.StatusAccepted || rec.Code == http.StatusOK {
				t.Fatalf("accepted %s: %d", mode, rec.Code)
			}
			if strings.Contains(rec.Body.String(), m7SyntheticWebhookSecret) {
				t.Fatal("secret leaked")
			}
		})
	}
	if calls != 0 {
		t.Fatalf("unsigned events dispatched: %d", calls)
	}
	t.Log("PASS: HMAC over raw request bytes required and compared securely")
}

func ioBody(s string) *nopCloserReader { return &nopCloserReader{Reader: strings.NewReader(s)} }

type nopCloserReader struct{ *strings.Reader }

func (r *nopCloserReader) Close() error { return nil }

func TestM7Task2RejectWrongRepositoryMalformedPayloadAndOversize(t *testing.T) {
	calls := 0
	h := m7NewHandler(t, VerifiedWebhookSinkFunc(func(context.Context, VerifiedWebhookEvent) error { calls++; return nil }))
	cases := []struct {
		name, kind, raw string
		want            int
	}{
		{"wrong-repository", "push", fmt.Sprintf(`{"ref":"refs/heads/main","after":"%s","repository":{"id":415,"full_name":"other/private"}}`, m7SampleCommit), http.StatusForbidden},
		{"missing-repo-id", "push", fmt.Sprintf(`{"ref":"refs/heads/main","after":"%s","repository":{"full_name":"%s"}}`, m7SampleCommit, m7TargetRepository), http.StatusForbidden},
		{"bad-json", "push", `{"repository":`, http.StatusBadRequest},
		{"bad-sha", "push", fmt.Sprintf(`{"ref":"refs/heads/main","after":"notsha","repository":{"id":415,"full_name":"%s"}}`, m7TargetRepository), http.StatusBadRequest},
		{"oversized", "push", strings.Repeat("x", int(maxWebhookPayloadBytes)+1), http.StatusRequestEntityTooLarge},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			id := fmt.Sprintf("aaaaaaaa-bbbb-4ccc-8ddd-%012x", i+1)
			req := m7SignedWebhook(t, m7SyntheticWebhookSecret, tc.kind, id, tc.raw)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != tc.want {
				t.Fatalf("status: got %d want %d", rec.Code, tc.want)
			}
		})
	}
	if calls != 0 {
		t.Fatalf("invalid events dispatched: %d", calls)
	}
	t.Log("PASS: wrong repositories, malformed commits and oversized bodies rejected")
}

func TestM7Task2IgnoresNonScanEvents(t *testing.T) {
	calls := 0
	h := m7NewHandler(t, VerifiedWebhookSinkFunc(func(context.Context, VerifiedWebhookEvent) error { calls++; return nil }))
	cases := []struct{ kind, raw string }{
		{"ping", fmt.Sprintf(`{"repository":{"id":415,"full_name":"%s"}}`, m7TargetRepository)},
		{"issues", fmt.Sprintf(`{"action":"opened","repository":{"id":415,"full_name":"%s"}}`, m7TargetRepository)},
		{"pull_request", fmt.Sprintf(`{"action":"closed","number":8,"repository":{"id":415,"full_name":"%s"}}`, m7TargetRepository)},
		{"push", fmt.Sprintf(`{"deleted":true,"ref":"refs/heads/old","repository":{"id":415,"full_name":"%s"}}`, m7TargetRepository)},
	}
	for i, tc := range cases {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, m7SignedWebhook(t, m7SyntheticWebhookSecret, tc.kind, fmt.Sprintf("eeeeeeee-ffff-4444-8888-%012x", i+1), tc.raw))
		if rec.Code != http.StatusAccepted {
			t.Fatalf("ignored event status=%d", rec.Code)
		}
	}
	if calls != 0 {
		t.Fatalf("ignored events dispatched: %d", calls)
	}
	t.Log("PASS: only scan-relevant push / PR actions dispatched")
}

func TestM7Task2DeduplicationAndRetryOnSinkFailure(t *testing.T) {
	calls := 0
	h := m7NewHandler(t, VerifiedWebhookSinkFunc(func(context.Context, VerifiedWebhookEvent) error {
		calls++
		if calls == 1 {
			return errors.New("SYNTHETIC_INTERNAL_SECRET_DO_NOT_ECHO")
		}
		return nil
	}))
	statuses := []int{http.StatusServiceUnavailable, http.StatusAccepted, http.StatusOK}
	for _, want := range statuses {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, m7SignedWebhook(t, m7SyntheticWebhookSecret, "push", m7Delivery, m7Push()))
		if rec.Code != want {
			t.Fatalf("want %d got %d", want, rec.Code)
		}
		if bytes.Contains(rec.Body.Bytes(), []byte("SYNTHETIC_INTERNAL_SECRET_DO_NOT_ECHO")) {
			t.Fatal("internal sink error leaked")
		}
	}
	if calls != 2 {
		t.Fatalf("expected 2 attempts, got %d", calls)
	}
	t.Log("PASS: retry after failure, in-process duplicate delivery suppressed")
}

func TestM7Task2ConcurrentReplayNoDoubleDispatch(t *testing.T) {
	var mu sync.Mutex
	count := 0
	h := m7NewHandler(t, VerifiedWebhookSinkFunc(func(context.Context, VerifiedWebhookEvent) error { mu.Lock(); count++; mu.Unlock(); return nil }))
	var wg sync.WaitGroup
	codes := make(chan int, 16)
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, m7SignedWebhook(t, m7SyntheticWebhookSecret, "push", m7Delivery, m7Push()))
			codes <- rec.Code
		}()
	}
	wg.Wait()
	close(codes)
	for code := range codes {
		if code != http.StatusAccepted && code != http.StatusOK {
			t.Fatalf("unexpected status: %d", code)
		}
	}
	if count != 1 {
		t.Fatalf("duplicate dispatch under concurrency: %d", count)
	}
	t.Log("PASS: concurrent replay delivered only once per process")
}

func TestM7Task2ConfigurationAndContentType(t *testing.T) {
	sink := VerifiedWebhookSinkFunc(func(context.Context, VerifiedWebhookEvent) error { return nil })
	for _, bad := range []struct {
		secret, repo string
		sink         VerifiedWebhookSink
	}{
		{"weak", m7TargetRepository, sink}, {m7SyntheticWebhookSecret, "not-a-repository", sink}, {m7SyntheticWebhookSecret, m7TargetRepository, nil},
	} {
		if _, err := NewWebhookHandler(bad.secret, bad.repo, bad.sink); !errors.Is(err, ErrWebhookConfiguration) {
			t.Fatalf("unsafe configuration accepted: %v", err)
		}
	}
	h := m7NewHandler(t, sink)
	req := m7SignedWebhook(t, m7SyntheticWebhookSecret, "push", m7Delivery, m7Push())
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("unexpected media type accepted: %d", rec.Code)
	}
	req = httptest.NewRequest(http.MethodGet, "/github/webhooks", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET accepted: %d", rec.Code)
	}
}
