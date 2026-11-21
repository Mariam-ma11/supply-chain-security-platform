// Package githubintegration validates access to an explicitly selected GitHub
// repository. It has no credential persistence and does not create webhooks.
package githubintegration

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

const (
	officialAPI      = "https://api.github.com"
	apiVersion       = "2026-03-10"
	maxResponseBytes = 1 << 20
)

var (
	ownerPattern         = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$`)
	repoPattern          = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,100}$`)
	ErrTokenRequired     = errors.New("GitHub access token is required")
	ErrInvalidRepository = errors.New("invalid GitHub repository name: expected OWNER/REPO")
	ErrUnauthorized      = errors.New("GitHub token is invalid or expired")
	ErrForbidden         = errors.New("GitHub token lacks access to the selected repository or its contents")
	ErrNotFound          = errors.New("GitHub repository was not found or is not accessible")
	ErrRateLimited       = errors.New("GitHub API rate limit or abuse protection denied access")
	ErrUnavailable       = errors.New("GitHub API is unavailable")
	ErrBadResponse       = errors.New("unexpected GitHub API response")
)

type Connection struct {
	RepositoryID  int64  `json:"repository_id"`
	FullName      string `json:"full_name"`
	DefaultBranch string `json:"default_branch"`
	Private       bool   `json:"private"`
	Archived      bool   `json:"archived"`
	Readable      bool   `json:"contents_readable"`
	WebURL        string `json:"web_url"`
}

type Client struct {
	token      string
	apiBase    string
	httpClient *http.Client
}

// New deliberately pins the production API host. Tokens are never written to disk.
// For per-user installations a scoped GitHub App installation token is preferred;
// a fine-grained token is also supported for this developer-only connection check.
func New(token string) (*Client, error) {
	return newClient(token, officialAPI, nil)
}

// newClient is deliberately unexported: arbitrary API hosts are allowed only
// for local httptest fixtures in this package, never for production callers.
func newClient(token, apiBase string, supplied *http.Client) (*Client, error) {
	if strings.TrimSpace(token) == "" || strings.TrimSpace(token) != token || strings.ContainsAny(token, "\r\n") {
		return nil, ErrTokenRequired
	}
	parsed, err := url.Parse(apiBase)
	if err != nil || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.Path != "" || (parsed.Scheme != "https" && parsed.Scheme != "http") {
		return nil, ErrBadResponse
	}
	hc := &http.Client{Timeout: 10 * time.Second}
	if supplied != nil {
		copyClient := *supplied
		hc = &copyClient
		if hc.Timeout <= 0 || hc.Timeout > 15*time.Second {
			hc.Timeout = 10 * time.Second
		}
	}
	// Prevent a redirect to another host from receiving our Authorization header.
	hc.CheckRedirect = func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }
	return &Client{token: token, apiBase: apiBase, httpClient: hc}, nil
}

func splitRepository(full string) (string, string, error) {
	parts := strings.Split(full, "/")
	if len(parts) != 2 || !ownerPattern.MatchString(parts[0]) || !repoPattern.MatchString(parts[1]) || parts[1] == "." || parts[1] == ".." {
		return "", "", ErrInvalidRepository
	}
	return parts[0], parts[1], nil
}

type repoPayload struct {
	ID            int64  `json:"id"`
	FullName      string `json:"full_name"`
	DefaultBranch string `json:"default_branch"`
	Private       bool   `json:"private"`
	Archived      bool   `json:"archived"`
	Disabled      bool   `json:"disabled"`
}

// Connect checks both repository metadata AND read access to repository files.
// A metadata-only token must not be mistaken for scanning-ready access.
// It does not download source code, alter a repository, or store credentials.
func (c *Client) Connect(ctx context.Context, fullName string) (Connection, error) {
	owner, repo, err := splitRepository(fullName)
	if err != nil {
		return Connection{}, err
	}
	if c == nil || c.httpClient == nil {
		return Connection{}, ErrBadResponse
	}
	base := "/repos/" + owner + "/" + repo
	var data repoPayload
	if err := c.getJSON(ctx, base, &data); err != nil {
		return Connection{}, err
	}
	canonicalOwner, canonicalRepo, err := splitRepository(data.FullName)
	if err != nil || !strings.EqualFold(owner, canonicalOwner) || !strings.EqualFold(repo, canonicalRepo) || data.ID <= 0 || data.DefaultBranch == "" || data.Disabled {
		return Connection{}, ErrBadResponse
	}
	// GitHub returns a list of content entries at repository root.
	// This is the least-privilege Contents:read validation for later scans.
	var rootEntries []json.RawMessage
	if err := c.getJSON(ctx, base+"/contents", &rootEntries); err != nil {
		return Connection{}, err
	}
	if rootEntries == nil {
		return Connection{}, ErrBadResponse
	}
	canonical := canonicalOwner + "/" + canonicalRepo
	return Connection{
		RepositoryID:  data.ID,
		FullName:      canonical,
		DefaultBranch: data.DefaultBranch,
		Private:       data.Private,
		Archived:      data.Archived,
		Readable:      true,
		WebURL:        "https://github.com/" + canonical,
	}, nil
}

func (c *Client) getJSON(ctx context.Context, requestPath string, target interface{}) error {
	u := c.apiBase + requestPath
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return ErrBadResponse
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("X-GitHub-Api-Version", apiVersion)
	req.Header.Set("User-Agent", "DEPSCOPE-M7-Connection-Check")
	resp, err := c.httpClient.Do(req)
	if err != nil {
		// Never propagate a raw error which could include request details.
		return fmt.Errorf("GitHub connection failed: %w", ErrUnavailable)
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusUnauthorized:
		return ErrUnauthorized
	case http.StatusForbidden:
		return ErrForbidden
	case http.StatusNotFound:
		return ErrNotFound
	case http.StatusTooManyRequests:
		return ErrRateLimited
	default:
		if resp.StatusCode >= 500 {
			return ErrUnavailable
		}
		return ErrBadResponse
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil || len(raw) > maxResponseBytes {
		return ErrBadResponse
	}
	if err := json.Unmarshal(raw, target); err != nil {
		return ErrBadResponse
	}
	return nil
}
