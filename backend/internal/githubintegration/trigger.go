package githubintegration

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

var (
	ErrScanTriggerConfig      = errors.New("invalid GitHub scan trigger configuration")
	ErrScanTriggerUnavailable = errors.New("DEPSCOPE scan API unavailable")
	ErrScanAlreadyRunning     = errors.New("GitHub scan delivery already being processed")
	projectUUIDPattern        = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	safeBranchPattern         = regexp.MustCompile(`^refs/heads/[A-Za-z0-9][A-Za-z0-9._/-]{0,150}$`)
)

// ScanTriggerConfig binds one verified GitHub repository and one protected branch
// to one DEPSCOPE project. It deliberately does not accept arbitrary API paths
// or a URL supplied by a webhook sender.
type ScanTriggerConfig struct {
	Repository       string
	BranchRef        string
	ProjectID        string
	BackendBaseURL   string
	ServiceToken     string
	DeliveryStateDir string
}

type HTTPScanSink struct {
	cfg     ScanTriggerConfig
	baseURL string
	client  *http.Client
}

func NewHTTPScanSink(cfg ScanTriggerConfig) (*HTTPScanSink, error) {
	return newHTTPScanSink(cfg, nil)
}

func newHTTPScanSink(cfg ScanTriggerConfig, client *http.Client) (*HTTPScanSink, error) {
	if _, _, err := splitRepository(cfg.Repository); err != nil {
		return nil, ErrScanTriggerConfig
	}
	if !safeBranchPattern.MatchString(cfg.BranchRef) || strings.Contains(cfg.BranchRef, "..") || strings.Contains(cfg.BranchRef, "//") {
		return nil, ErrScanTriggerConfig
	}
	if !projectUUIDPattern.MatchString(cfg.ProjectID) || len(cfg.ServiceToken) < 16 || strings.TrimSpace(cfg.ServiceToken) != cfg.ServiceToken || strings.ContainsAny(cfg.ServiceToken, "\r\n") {
		return nil, ErrScanTriggerConfig
	}
	u, err := url.Parse(cfg.BackendBaseURL)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "" || (u.Scheme != "https" && u.Scheme != "http") {
		return nil, ErrScanTriggerConfig
	}
	if u.Scheme == "http" {
		host := u.Hostname()
		ip := net.ParseIP(host)
		if !strings.EqualFold(host, "localhost") && (ip == nil || !ip.IsLoopback()) {
			return nil, ErrScanTriggerConfig
		}
	}
	if cfg.DeliveryStateDir == "" || !filepath.IsAbs(cfg.DeliveryStateDir) {
		return nil, ErrScanTriggerConfig
	}
	// Never use a symbolic-link target as the delivery ledger root.
	if err := os.MkdirAll(cfg.DeliveryStateDir, 0700); err != nil {
		return nil, ErrScanTriggerConfig
	}
	info, err := os.Lstat(cfg.DeliveryStateDir)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0077 != 0 {
		return nil, ErrScanTriggerConfig
	}
	hc := &http.Client{Timeout: 7 * time.Second}
	if client != nil {
		clone := *client
		hc = &clone
		hc.Timeout = 7 * time.Second
	}
	hc.CheckRedirect = func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }
	return &HTTPScanSink{cfg: cfg, baseURL: strings.TrimSuffix(u.String(), "/"), client: hc}, nil
}

func (s *HTTPScanSink) HandleVerifiedWebhook(ctx context.Context, e VerifiedWebhookEvent) error {
	if s == nil {
		return ErrScanTriggerConfig
	}
	if !strings.EqualFold(e.Repository, s.cfg.Repository) || e.RepositoryID <= 0 {
		return ErrScanTriggerConfig
	}
	// Untrusted pull-request heads are NEVER run in the privileged scanner.
	// Pushes to the configured trusted branch are scheduled; other events are ignored.
	if e.Kind != "push" || e.UntrustedPullRequest || e.Ref != s.cfg.BranchRef {
		return nil
	}
	if !webhookCommitSHA.MatchString(e.CommitSHA) || !webhookGUID.MatchString(e.DeliveryID) {
		return ErrScanTriggerConfig
	}
	key := sha256.Sum256([]byte(strings.ToLower(e.Repository) + "\n" + e.CommitSHA))
	name := hex.EncodeToString(key[:])
	done := filepath.Join(s.cfg.DeliveryStateDir, name+".done")
	lock := filepath.Join(s.cfg.DeliveryStateDir, name+".lock")
	if _, err := os.Lstat(done); err == nil {
		return nil
	} else if !os.IsNotExist(err) {
		return ErrScanTriggerUnavailable
	}
	f, err := os.OpenFile(lock, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if os.IsExist(err) {
		return ErrScanAlreadyRunning
	}
	if err != nil {
		return ErrScanTriggerUnavailable
	}
	_, _ = f.WriteString(time.Now().UTC().Format(time.RFC3339Nano))
	_ = f.Close()
	defer os.Remove(lock)
	// Double check completion after acquiring lock.
	if _, err := os.Lstat(done); err == nil {
		return nil
	}
	api := s.baseURL + "/api/v1/projects/" + s.cfg.ProjectID + "/scans"
	// The existing CreateScan API takes a project, not a trusted immutable commit.
	// An empty JSON body requests the server's default scan; see M7 docs.
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, api, bytes.NewBufferString(`{}`))
	if err != nil {
		return ErrScanTriggerUnavailable
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+s.cfg.ServiceToken)
	req.Header.Set("X-GitHub-Delivery", e.DeliveryID)
	resp, err := s.client.Do(req)
	if err != nil {
		return ErrScanTriggerUnavailable
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusAccepted && resp.StatusCode != http.StatusOK {
		return ErrScanTriggerUnavailable
	}
	out, err := os.OpenFile(done, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return ErrScanTriggerUnavailable
	}
	if _, err = fmt.Fprintln(out, "created"); err != nil {
		_ = out.Close()
		return ErrScanTriggerUnavailable
	}
	if err = out.Sync(); err != nil {
		_ = out.Close()
		return ErrScanTriggerUnavailable
	}
	if err = out.Close(); err != nil {
		return ErrScanTriggerUnavailable
	}
	return nil
}
