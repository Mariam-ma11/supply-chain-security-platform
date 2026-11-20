package githubintegration

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const m7FakeToken = "SYNTHETIC_M7_DO_NOT_USE_REAL_TOKENS"

func fakeGitHub(t *testing.T, denyContents bool) (*Client, *httptest.Server, *int) {
	t.Helper()
	calls := new(int)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*calls++
		if r.Header.Get("Authorization") != "Bearer "+m7FakeToken || r.Header.Get("X-GitHub-Api-Version") != apiVersion || r.Method != "GET" {
			t.Errorf("GitHub API contract violated")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/repos/Mariam-ma11/supply-chain-security-platform":
			fmt.Fprint(w, `{"id":415,"full_name":"Mariam-ma11/supply-chain-security-platform","default_branch":"main","private":true,"archived":false}`)
		case "/repos/Mariam-ma11/supply-chain-security-platform/contents":
			if denyContents {
				http.Error(w, "synthetic sensitive response", http.StatusForbidden)
				return
			}
			fmt.Fprint(w, `[{"name":"backend","type":"dir"}]`)
		default:
			http.NotFound(w, r)
		}
	}))
	c, err := newClient(m7FakeToken, srv.URL, srv.Client())
	if err != nil {
		srv.Close()
		t.Fatal(err)
	}
	return c, srv, calls
}

func TestM7Task1ConnectPrivateRepositoryAndCheckContents(t *testing.T) {
	c, srv, calls := fakeGitHub(t, false)
	defer srv.Close()
	got, err := c.Connect(context.Background(), "Mariam-ma11/supply-chain-security-platform")
	if err != nil {
		t.Fatal(err)
	}
	if *calls != 2 || got.RepositoryID != 415 || got.FullName != "Mariam-ma11/supply-chain-security-platform" || got.DefaultBranch != "main" || !got.Private || !got.Readable || got.WebURL != "https://github.com/Mariam-ma11/supply-chain-security-platform" {
		t.Fatalf("unexpected connection: %+v, calls=%d", got, *calls)
	}
	encoded, _ := json.Marshal(got)
	if strings.Contains(string(encoded), m7FakeToken) {
		t.Fatal("access token exposed in returned connection")
	}
	t.Log("PASS: Go verified private GitHub repository metadata and actual Contents:read access using safe mocked API")
}

func TestM7Task1RejectMalformedRepositoryNamesBeforeNetwork(t *testing.T) {
	c, srv, calls := fakeGitHub(t, false)
	defer srv.Close()
	for _, name := range []string{"", "../repo", "owner/../repo", "owner/repo/extra", "https://github.com/owner/repo", "owner/repo?token=abc", "owner/repo%2fother", "owner/repo name", "owner/.."} {
		if _, err := c.Connect(context.Background(), name); !errors.Is(err, ErrInvalidRepository) {
			t.Fatalf("%q accepted: %v", name, err)
		}
	}
	if *calls != 0 {
		t.Fatal("sent network requests for rejected names")
	}
}

func TestM7Task1RefuseMetadataOnlyAccess(t *testing.T) {
	c, srv, calls := fakeGitHub(t, true)
	defer srv.Close()
	conn, err := c.Connect(context.Background(), "Mariam-ma11/supply-chain-security-platform")
	if !errors.Is(err, ErrForbidden) || conn.Readable || *calls != 2 {
		t.Fatalf("metadata-only access treated as connected: %+v %v", conn, err)
	}
	if strings.Contains(err.Error(), "synthetic sensitive response") {
		t.Fatal("raw API error leaked")
	}
	t.Log("PASS: metadata-only permissions not misrepresented as permission to scan contents")
}

func TestM7Task1SanitizeAPIErrorAndRejectRedirect(t *testing.T) {
	for _, status := range []int{401, 403, 404, 429, 500, 302} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Location", "https://example.org/untrusted")
				w.WriteHeader(status)
				fmt.Fprint(w, m7FakeToken+" internal-secret")
			}))
			defer srv.Close()
			c, err := newClient(m7FakeToken, srv.URL, srv.Client())
			if err != nil {
				t.Fatal(err)
			}
			_, err = c.Connect(context.Background(), "Mariam-ma11/supply-chain-security-platform")
			if err == nil || strings.Contains(err.Error(), m7FakeToken) || strings.Contains(err.Error(), "internal-secret") {
				t.Fatalf("unsafe status handling: %v", err)
			}
		})
	}
}

func TestM7Task1RejectInvalidResponseAndMisidentifiedRepository(t *testing.T) {
	tests := []string{`{"id":0,"full_name":"Mariam-ma11/supply-chain-security-platform","default_branch":"main"}`, `{"id":5,"full_name":"someone-else/repo","default_branch":"main"}`, `{"id":5,"full_name":"Mariam-ma11/supply-chain-security-platform","default_branch":"","disabled":false}`, `not-json`}
	for _, payload := range tests {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, payload)
		}))
		c, err := newClient(m7FakeToken, srv.URL, srv.Client())
		if err != nil {
			t.Fatal(err)
		}
		_, err = c.Connect(context.Background(), "Mariam-ma11/supply-chain-security-platform")
		srv.Close()
		if !errors.Is(err, ErrBadResponse) {
			t.Fatalf("bad GitHub response accepted: %s (%v)", payload, err)
		}
	}
}

func TestM7Task1NeverPersistOrExposeToken(t *testing.T) {
	if _, err := New(""); !errors.Is(err, ErrTokenRequired) {
		t.Fatalf("empty token accepted: %v", err)
	}
	if _, err := New(" real\ntoken"); !errors.Is(err, ErrTokenRequired) {
		t.Fatalf("invalid token accepted: %v", err)
	}
	c, srv, _ := fakeGitHub(t, false)
	defer srv.Close()
	// A short-lived token stays private and must not appear in the public output.
	conn, err := c.Connect(context.Background(), "Mariam-ma11/supply-chain-security-platform")
	if err != nil {
		t.Fatal(err)
	}
	public, _ := json.Marshal(conn)
	if strings.Contains(string(public), m7FakeToken) {
		t.Fatal("token serialized")
	}
}
