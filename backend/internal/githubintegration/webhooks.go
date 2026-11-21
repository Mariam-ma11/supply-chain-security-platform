package githubintegration

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"regexp"
	"strings"
	"sync"
)

const (
	maxWebhookPayloadBytes  int64 = 2 << 20
	maxRememberedDeliveries       = 4096
)

var (
	webhookGUID             = regexp.MustCompile(`^[A-Fa-f0-9]{8}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{12}$`)
	webhookCommitSHA        = regexp.MustCompile(`^(?:[A-Fa-f0-9]{40}|[A-Fa-f0-9]{64})$`)
	ErrWebhookConfiguration = errors.New("invalid GitHub webhook configuration")
)

// VerifiedWebhookEvent contains only the allowlisted fields that later scan
// orchestration may consume. Pull request code must be treated as untrusted.
// Nothing in Task 2 executes or checks out code from webhook payloads.
type VerifiedWebhookEvent struct {
	DeliveryID           string
	Kind                 string
	Action               string
	Repository           string
	RepositoryID         int64
	Ref                  string
	CommitSHA            string
	PullRequestNumber    int
	UntrustedPullRequest bool
}

// VerifiedWebhookSink receives verified, normalized events; Task 3 will wire
// a persistent queue and scan scheduling. Failure allows GitHub redelivery.
type VerifiedWebhookSink interface {
	HandleVerifiedWebhook(context.Context, VerifiedWebhookEvent) error
}

type VerifiedWebhookSinkFunc func(context.Context, VerifiedWebhookEvent) error

func (fn VerifiedWebhookSinkFunc) HandleVerifiedWebhook(ctx context.Context, e VerifiedWebhookEvent) error {
	return fn(ctx, e)
}

type webhookReceiver struct {
	secret     []byte
	repository string
	sink       VerifiedWebhookSink
	mu         sync.Mutex
	seen       map[string]struct{}
}

// NewWebhookHandler creates a self-contained HTTP handler for a *single*
// explicitly configured repository. It does not register a public route or
// persist credentials. Caller must supply a high-entropy webhook secret.
func NewWebhookHandler(secret, repository string, sink VerifiedWebhookSink) (http.Handler, error) {
	if len(secret) < 16 || strings.TrimSpace(secret) != secret || strings.ContainsAny(secret, "\r\n") || sink == nil {
		return nil, ErrWebhookConfiguration
	}
	if _, _, err := splitRepository(repository); err != nil {
		return nil, ErrWebhookConfiguration
	}
	return &webhookReceiver{secret: []byte(secret), repository: repository, sink: sink, seen: make(map[string]struct{})}, nil
}

type webhookPayload struct {
	Action     string `json:"action"`
	Ref        string `json:"ref"`
	After      string `json:"after"`
	Deleted    bool   `json:"deleted"`
	Number     int    `json:"number"`
	Repository struct {
		ID       int64  `json:"id"`
		FullName string `json:"full_name"`
	} `json:"repository"`
	PullRequest struct {
		Head struct {
			SHA string `json:"sha"`
		} `json:"head"`
	} `json:"pull_request"`
}

func (h *webhookReceiver) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	contentType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || contentType != "application/json" {
		http.Error(w, "expected application/json", http.StatusUnsupportedMediaType)
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxWebhookPayloadBytes))
	if err != nil {
		// Oversize bodies and read errors are never echoed to the client.
		http.Error(w, "webhook payload rejected", http.StatusRequestEntityTooLarge)
		return
	}
	// IMPORTANT: HMAC over *unmodified raw bytes* before attempting JSON decoding.
	sig := r.Header.Get("X-Hub-Signature-256")
	if !strings.HasPrefix(sig, "sha256=") || len(sig) != len("sha256=")+sha256.Size*2 {
		http.Error(w, "webhook signature invalid", http.StatusUnauthorized)
		return
	}
	got, err := hex.DecodeString(strings.TrimPrefix(sig, "sha256="))
	if err != nil {
		http.Error(w, "webhook signature invalid", http.StatusUnauthorized)
		return
	}
	mac := hmac.New(sha256.New, h.secret)
	_, _ = mac.Write(raw)
	if !hmac.Equal(mac.Sum(nil), got) {
		http.Error(w, "webhook signature invalid", http.StatusUnauthorized)
		return
	}
	deliveryID := r.Header.Get("X-GitHub-Delivery")
	if !webhookGUID.MatchString(deliveryID) {
		http.Error(w, "invalid delivery identifier", http.StatusBadRequest)
		return
	}
	kind := r.Header.Get("X-GitHub-Event")
	var p webhookPayload
	if len(raw) == 0 || json.Unmarshal(raw, &p) != nil {
		http.Error(w, "invalid webhook payload", http.StatusBadRequest)
		return
	}
	if p.Repository.ID <= 0 || !strings.EqualFold(p.Repository.FullName, h.repository) {
		http.Error(w, "repository not authorized", http.StatusForbidden)
		return
	}
	event := VerifiedWebhookEvent{DeliveryID: deliveryID, Kind: kind, Repository: h.repository, RepositoryID: p.Repository.ID}
	switch kind {
	case "push":
		if p.Deleted || !strings.HasPrefix(p.Ref, "refs/heads/") {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		if !webhookCommitSHA.MatchString(p.After) {
			http.Error(w, "invalid push commit", http.StatusBadRequest)
			return
		}
		event.Ref, event.CommitSHA = p.Ref, p.After
	case "pull_request":
		switch p.Action {
		case "opened", "reopened", "synchronize":
		default:
			w.WriteHeader(http.StatusAccepted)
			return
		}
		if p.Number < 1 || !webhookCommitSHA.MatchString(p.PullRequest.Head.SHA) {
			http.Error(w, "invalid pull request", http.StatusBadRequest)
			return
		}
		event.Action, event.CommitSHA, event.PullRequestNumber = p.Action, p.PullRequest.Head.SHA, p.Number
		event.UntrustedPullRequest = true
	default:
		// E.g. GitHub's ping event; don't schedule an unrecognized event.
		w.WriteHeader(http.StatusAccepted)
		return
	}
	// In-process replay protection; intentionally bounded and fail-closed.
	// A durable delivery table / multi-worker idempotency is part of Task 3.
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, ok := h.seen[deliveryID]; ok {
		w.WriteHeader(http.StatusOK)
		return
	}
	if len(h.seen) >= maxRememberedDeliveries {
		http.Error(w, "webhook receiver capacity reached", http.StatusServiceUnavailable)
		return
	}
	if err := h.sink.HandleVerifiedWebhook(r.Context(), event); err != nil {
		// Never expose sink, SQL, token, or transport error details.
		http.Error(w, "webhook processing unavailable", http.StatusServiceUnavailable)
		return
	}
	h.seen[deliveryID] = struct{}{}
	w.WriteHeader(http.StatusAccepted)
}
