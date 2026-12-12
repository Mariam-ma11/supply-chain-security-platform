package githubintegration

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// RealScanSink is the explicitly enabled, single-workspace local demo trigger.
// It does not fetch or execute webhook-provided code. The API and receiver must
// use the same operator-controlled, read-only-for-the-duration checkout.
type RealScanSink struct {
	base      *HTTPScanSink
	workspace string
	check     func(context.Context, string) error
}

var ErrM7CommitMismatch = errors.New("configured scan workspace does not match verified push")

func NewRealScanSink(cfg ScanTriggerConfig, workspace string) (*RealScanSink, error) {
	b, err := NewHTTPScanSink(cfg)
	if err != nil {
		return nil, err
	}
	u, err := url.Parse(cfg.BackendBaseURL)
	if err != nil || u.Scheme != "http" || u.Hostname() != "127.0.0.1" || !filepath.IsAbs(workspace) {
		return nil, ErrScanTriggerConfig
	}
	s := &RealScanSink{base: b, workspace: workspace}
	s.check = s.verifyWorkspace
	return s, nil
}

func (s *RealScanSink) verifyWorkspace(ctx context.Context, sha string) error {
	// The operator selects this directory, never the event payload.
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	git := func(args ...string) (string, error) {
		c := exec.CommandContext(ctx, "git", append([]string{"-C", s.workspace}, args...)...)
		// Do not let inherited Git environment redirect the repository or index.
		c.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + os.Getenv("HOME"), "GIT_CONFIG_NOSYSTEM=1", "GIT_OPTIONAL_LOCKS=0"}
		out, err := c.Output()
		return strings.TrimSpace(string(out)), err
	}
	root, err := git("rev-parse", "--show-toplevel")
	if err != nil {
		return ErrM7CommitMismatch
	}
	actual, err := filepath.EvalSymlinks(s.workspace)
	if err != nil {
		return ErrM7CommitMismatch
	}
	root, err = filepath.EvalSymlinks(root)
	if err != nil || root != actual {
		return ErrM7CommitMismatch
	}
	remote, err := git("remote", "get-url", "origin")
	if err != nil {
		return ErrM7CommitMismatch
	}
	repo := strings.ToLower(s.base.cfg.Repository)
	remote = strings.TrimSuffix(strings.ToLower(remote), ".git")
	if remote != "https://github.com/"+repo && remote != "git@github.com:"+repo && remote != "ssh://git@github.com/"+repo {
		return ErrM7CommitMismatch
	}
	head, err := git("rev-parse", "HEAD")
	if err != nil || !strings.EqualFold(head, sha) {
		return ErrM7CommitMismatch
	}
	status, err := git("status", "--porcelain", "--untracked-files=all", "--ignore-submodules=none")
	if err != nil || status != "" {
		return ErrM7CommitMismatch
	}
	return nil
}

type realDeliveryRecord struct {
	State  string `json:"state"`
	ScanID string `json:"scan_id,omitempty"`
	Commit string `json:"commit"`
}

// A durable intent precedes any side effect. On an ambiguous response we stop
// automatic retries instead of creating a second scan. Operator reconciliation
// is required for interrupted intents; this is not distributed exactly-once.
func writeRealRecord(path string, r realDeliveryRecord) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".m7-record-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if err = json.NewEncoder(f).Encode(r); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = os.Rename(f.Name(), path); err != nil {
		return err
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

func (s *RealScanSink) post(ctx context.Context, path string, e VerifiedWebhookEvent, out any) error {
	var body io.Reader
	if !strings.HasSuffix(path, "/execute-real") {
		// Persist the verified immutable commit on the scan record. The workspace
		// verifier below ensures the configured trusted checkout is that commit.
		payload, marshalErr := json.Marshal(struct {
			CommitSHA string `json:"commit_sha"`
		}{CommitSHA: strings.ToLower(e.CommitSHA)})
		if marshalErr != nil {
			return ErrScanTriggerUnavailable
		}
		body = bytes.NewReader(payload)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.base.baseURL+path, body)
	if err != nil {
		return ErrScanTriggerUnavailable
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+s.base.cfg.ServiceToken)
	req.Header.Set("X-GitHub-Delivery", e.DeliveryID)
	resp, err := s.base.client.Do(req)
	if err != nil {
		return ErrScanTriggerUnavailable
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		return ErrScanTriggerUnavailable
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 65537))
	if err != nil || len(raw) > 65536 || json.Unmarshal(raw, out) != nil {
		return ErrScanTriggerUnavailable
	}
	return nil
}

func (s *RealScanSink) HandleVerifiedWebhook(ctx context.Context, e VerifiedWebhookEvent) error {
	if s == nil || s.base == nil || !strings.EqualFold(e.Repository, s.base.cfg.Repository) || e.RepositoryID <= 0 {
		return ErrScanTriggerConfig
	}
	if e.Kind != "push" || e.UntrustedPullRequest || e.Ref != s.base.cfg.BranchRef {
		return nil
	}
	if !webhookCommitSHA.MatchString(e.CommitSHA) || !webhookGUID.MatchString(e.DeliveryID) {
		return ErrScanTriggerConfig
	}
	sha := strings.ToLower(e.CommitSHA)
	key := sha256.Sum256([]byte(strings.ToLower(e.Repository) + "\n" + s.base.cfg.ProjectID + "\n" + e.Ref + "\n" + sha))
	name := hex.EncodeToString(key[:])
	record := filepath.Join(s.base.cfg.DeliveryStateDir, name+".real.json")
	lock := record + ".lock"
	f, err := os.OpenFile(lock, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if os.IsExist(err) {
		return ErrScanAlreadyRunning
	}
	if err != nil {
		return ErrScanTriggerUnavailable
	}
	f.Close()
	defer os.Remove(lock)
	if raw, err := os.ReadFile(record); err == nil {
		var r realDeliveryRecord
		if json.Unmarshal(raw, &r) == nil && r.State == "queued_real" && r.Commit == sha && projectUUIDPattern.MatchString(r.ScanID) {
			return nil
		}
		return ErrScanTriggerUnavailable // Never resubmit an ambiguous creation/queue.
	} else if !os.IsNotExist(err) {
		return ErrScanTriggerUnavailable
	}
	if err = s.check(ctx, sha); err != nil {
		return err
	}
	r := realDeliveryRecord{State: "creating", Commit: sha}
	if writeRealRecord(record, r) != nil {
		return ErrScanTriggerUnavailable
	}
	var created struct {
		Scan struct {
			ID string `json:"id"`
		} `json:"scan"`
	}
	if err = s.post(ctx, "/api/v1/projects/"+s.base.cfg.ProjectID+"/scans", e, &created); err != nil {
		return err
	}
	if !projectUUIDPattern.MatchString(created.Scan.ID) {
		return ErrScanTriggerUnavailable
	}
	r.ScanID = created.Scan.ID
	r.State = "created"
	if writeRealRecord(record, r) != nil {
		return ErrScanTriggerUnavailable
	}
	// Check again immediately before queueing. The operator must leave workspace
	// unchanged through completion; the current backend has no per-scan checkout.
	if err = s.check(ctx, sha); err != nil {
		return err
	}
	var queued struct {
		ExecutionState string `json:"execution_state"`
		TaskCount      int    `json:"task_count"`
	}
	if err = s.post(ctx, fmt.Sprintf("/api/v1/scans/%s/execute-real", r.ScanID), e, &queued); err != nil {
		return err
	}
	if queued.ExecutionState != "queued_real" || queued.TaskCount != 4 {
		return ErrScanTriggerUnavailable
	}
	r.State = "queued_real"
	if writeRealRecord(record, r) != nil {
		return ErrScanTriggerUnavailable
	}
	return nil
}
