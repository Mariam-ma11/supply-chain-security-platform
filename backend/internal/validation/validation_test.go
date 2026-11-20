package validation

import "testing"

func TestRepositoryURL(t *testing.T) {
	good := []string{"https://github.com/Mariam-ma11/supply-chain-security-platform.git", "https://github.com/org/repo"}
	for _, v := range good {
		if e := RepositoryURL(v); e != nil {
			t.Errorf("valid %q: %v", v, e)
		}
	}
	bad := []string{"http://github.com/a/b", "https://github.com.evil.example/a/b", "https://github.com/a/b?x=1", "https://user:token@github.com/a/b", "https://127.0.0.1/a/b", "https://github.com/a/%2e%2e", "https://github.com/a/b/tree/main", "https://github.com/a/b/", "https://github.com/a/.git"}
	for _, v := range bad {
		if e := RepositoryURL(v); e == nil {
			t.Errorf("invalid URL accepted: %s", v)
		}
	}
}
func TestPagination(t *testing.T) {
	if a, b, e := Pagination("", ""); e != nil || a != 20 || b != 0 {
		t.Fatal(a, b, e)
	}
	for _, v := range []string{"0", "101", "-3", "hello"} {
		if _, _, e := Pagination(v, ""); e == nil {
			t.Errorf("invalid limit %q", v)
		}
	}
}
func TestIdentifiers(t *testing.T) {
	if !UUID("e0c4fc16-cdb1-4636-a17b-8ca00d457b22") || UUID("' OR 1=1 --") {
		t.Fatal("uuid validation")
	}
	if !CommitSHA("abc1234") || CommitSHA("../secrets") {
		t.Fatal("sha validation")
	}
}
func TestBranch(t *testing.T) {
	for _, v := range []string{"main", "feature/depscope-api"} {
		if e := BranchName(v); e != nil {
			t.Fatal(e)
		}
	}
	for _, v := range []string{"bad branch", "../bad", "a..b", "-unsafe", "foo.lock"} {
		if BranchName(v) == nil {
			t.Errorf("accepted %s", v)
		}
	}
}
