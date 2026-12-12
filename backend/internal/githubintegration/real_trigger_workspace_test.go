package githubintegration

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"strings"
)

func gitForWorkspaceTest(t *testing.T, dir string, args ...string) string {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is required for workspace verification test")
	}
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v: %s", args, err, out)
	}
	return string(out)
}

func TestRealScanWorkspaceRequiresExactCleanTrustedCheckout(t *testing.T) {
	workspace := t.TempDir()
	gitForWorkspaceTest(t, workspace, "init", "-q")
	gitForWorkspaceTest(t, workspace, "config", "user.email", "m7-test@example.invalid")
	gitForWorkspaceTest(t, workspace, "config", "user.name", "M7 workspace test")

	source := filepath.Join(workspace, "README.md")
	if err := os.WriteFile(source, []byte("trusted test fixture\n"), 0600); err != nil {
		t.Fatal(err)
	}
	gitForWorkspaceTest(t, workspace, "add", "README.md")
	gitForWorkspaceTest(t, workspace, "commit", "-q", "-m", "trusted fixture")
	sha := gitForWorkspaceTest(t, workspace, "rev-parse", "HEAD")
	gitForWorkspaceTest(t, workspace, "remote", "add", "origin", "https://github.com/Mariam-ma11/supply-chain-security-platform.git")

	sink := &RealScanSink{
		base: &HTTPScanSink{cfg: ScanTriggerConfig{Repository: "Mariam-ma11/supply-chain-security-platform"}},
		workspace: workspace,
	}
	if err := sink.verifyWorkspace(context.Background(), trimTestOutput(sha)); err != nil {
		t.Fatalf("expected exact clean trusted checkout to pass: %v", err)
	}
	if err := sink.verifyWorkspace(context.Background(), "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"); err == nil {
		t.Fatal("different commit must be rejected")
	}

	if err := os.WriteFile(source, []byte("modified after verification\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := sink.verifyWorkspace(context.Background(), trimTestOutput(sha)); err == nil {
		t.Fatal("dirty workspace must be rejected")
	}
	gitForWorkspaceTest(t, workspace, "checkout", "--", "README.md")
	if err := sink.verifyWorkspace(context.Background(), trimTestOutput(sha)); err != nil {
		t.Fatalf("restored clean checkout should pass: %v", err)
	}

	gitForWorkspaceTest(t, workspace, "remote", "set-url", "origin", "https://github.com/attacker/untrusted.git")
	if err := sink.verifyWorkspace(context.Background(), trimTestOutput(sha)); err == nil {
		t.Fatal("untrusted origin must be rejected")
	}
}

func trimTestOutput(value string) string {
	return strings.TrimSpace(value)
}
