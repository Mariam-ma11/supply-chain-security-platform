// Package validation contains side-effect-free API input validation helpers.
package validation

import (
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

var uuidPattern = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
var shaPattern = regexp.MustCompile(`(?i)^[0-9a-f]{7,64}$`)

func UUID(s string) bool      { return uuidPattern.MatchString(s) }
func CommitSHA(s string) bool { return shaPattern.MatchString(s) }

func ProjectName(s string) error {
	if len(s) == 0 || len(s) > 200 || strings.TrimSpace(s) != s {
		return fmt.Errorf("name must contain 1 to 200 characters without surrounding whitespace")
	}
	for _, r := range s {
		if r < 32 || r == 127 {
			return fmt.Errorf("name contains control characters")
		}
	}
	return nil
}
func BranchName(s string) error {
	if len(s) == 0 || len(s) > 255 || strings.TrimSpace(s) != s {
		return fmt.Errorf("default_branch must contain 1 to 255 characters")
	}
	if strings.ContainsAny(s, " \t\n\r~^:?*\\[\\\\") || strings.Contains(s, "..") || strings.Contains(s, "@{") || strings.HasSuffix(s, ".lock") || strings.HasPrefix(s, "-") || strings.HasSuffix(s, "/") || strings.HasPrefix(s, "/") || strings.Contains(s, "//") {
		return fmt.Errorf("default_branch is invalid")
	}
	for _, r := range s {
		if r < 32 || r == 127 {
			return fmt.Errorf("default_branch contains control characters")
		}
	}
	return nil
}

// RepositoryURL accepts only GitHub HTTPS repository URLs in this MVP.
// This is not permission to clone arbitrary URLs: M1.5 must still isolate workers.
func RepositoryURL(raw string) error {
	if len(raw) == 0 || len(raw) > 2048 || strings.TrimSpace(raw) != raw {
		return fmt.Errorf("repository_url must be a nonempty URL (max 2048 bytes)")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || !strings.EqualFold(u.Host, "github.com") || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		return fmt.Errorf("repository_url must be an HTTPS github.com repository URL")
	}
	if u.EscapedPath() != u.Path {
		return fmt.Errorf("encoded repository paths are not allowed")
	}
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" || strings.HasSuffix(u.Path, "/") {
		return fmt.Errorf("repository_url must be https://github.com/owner/repo")
	}
	repo := strings.TrimSuffix(parts[1], ".git")
	for _, part := range []string{parts[0], repo} {
		if len(part) > 100 || len(part) == 0 {
			return fmt.Errorf("invalid owner or repo name")
		}
		for _, r := range part {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.') {
				return fmt.Errorf("invalid owner or repo name")
			}
		}
	}
	if strings.HasPrefix(parts[0], ".") || strings.HasPrefix(repo, ".") || repo == ".." {
		return fmt.Errorf("invalid repository path")
	}
	return nil
}
func Pagination(limitValue, offsetValue string) (int, int, error) {
	limit := 20
	offset := 0
	if limitValue != "" {
		n, e := strconv.Atoi(limitValue)
		if e != nil || n < 1 || n > 100 {
			return 0, 0, fmt.Errorf("limit must be 1..100")
		}
		limit = n
	}
	if offsetValue != "" {
		n, e := strconv.Atoi(offsetValue)
		if e != nil || n < 0 || n > 1000000 {
			return 0, 0, fmt.Errorf("offset must be 0..1000000")
		}
		offset = n
	}
	return limit, offset, nil
}
