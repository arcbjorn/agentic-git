package gitcmd

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func newRepo(t *testing.T) (*Runner, string) {
	t.Helper()
	r := &Runner{Timeout: 30 * time.Second}
	if err := r.Available(); err != nil {
		t.Skipf("git unavailable: %v", err)
	}
	dir := t.TempDir()
	if _, err := r.Run(context.Background(), dir, "init", "--quiet", "--bare"); err != nil {
		t.Fatalf("init: %v", err)
	}
	return r, dir
}

func TestRunCapturesStdout(t *testing.T) {
	r, dir := newRepo(t)
	res, err := r.Run(context.Background(), dir, "rev-parse", "--is-bare-repository")
	if err != nil {
		t.Fatalf("rev-parse: %v", err)
	}
	if res.Stdout != "true" {
		t.Fatalf("got %q, want %q", res.Stdout, "true")
	}
}

func TestRunReportsGitError(t *testing.T) {
	r, dir := newRepo(t)
	// HEAD does not resolve in an empty bare repo.
	if _, err := r.Run(context.Background(), dir, "rev-parse", "--verify", "HEAD"); err == nil {
		t.Fatal("expected an error resolving HEAD in an empty repo")
	}
}

func TestRunRejectsEmptyArgs(t *testing.T) {
	r := &Runner{}
	if _, err := r.Run(context.Background(), ""); err == nil {
		t.Fatal("expected an error with no arguments")
	}
}

// Arguments must reach git as literal data. If any shell were involved, this
// name would be interpreted and the file would be created.
func TestArgsAreNotShellInterpreted(t *testing.T) {
	r, dir := newRepo(t)
	canary := filepath.Join(t.TempDir(), "pwned")
	evil := "x; touch " + canary

	// The command fails (no such branch) but must fail as *git*, not as a shell.
	_, _ = r.Run(context.Background(), dir, "rev-parse", "--verify", evil)

	if _, err := os.Stat(canary); err == nil {
		t.Fatal("argument was shell-interpreted: canary file was created")
	}
}

// A backgrounded subshell in an argument must likewise be inert.
func TestArgsWithSubshellAreInert(t *testing.T) {
	r, dir := newRepo(t)
	canary := filepath.Join(t.TempDir(), "subshell")
	evil := "$(touch " + canary + ")"

	_, _ = r.Run(context.Background(), dir, "rev-parse", "--verify", evil)

	if _, err := os.Stat(canary); err == nil {
		t.Fatal("argument was shell-interpreted: subshell executed")
	}
}

// The timeout must kill a git process that would otherwise run indefinitely.
// `git help --all` is not slow, so instead we drive the real mechanism: a
// subprocess that ignores its parent and sleeps. Using git itself for this
// would depend on network timing, which makes the test slow and flaky.
func TestTimeoutIsEnforced(t *testing.T) {
	r := &Runner{
		Bin:     "/bin/sleep",
		Timeout: 100 * time.Millisecond,
	}
	start := time.Now()
	_, err := r.Run(context.Background(), t.TempDir(), "30")
	elapsed := time.Since(start)

	if err == nil {
		t.Fatal("expected the command to be killed by the timeout")
	}
	if !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("expected a timeout error, got: %v", err)
	}
	// Generous bound: the point is that it did not run for the full 30s.
	if elapsed > 5*time.Second {
		t.Fatalf("timeout not enforced promptly: took %s", elapsed)
	}
}

// The subprocess environment is built from scratch, so host variables that
// would change git's behaviour must not leak in.
func TestEnvIsNotInherited(t *testing.T) {
	t.Setenv("GIT_CONFIG_GLOBAL", "/tmp/attacker-controlled")
	t.Setenv("GIT_TERMINAL_PROMPT", "1")

	r := &Runner{}
	env := r.env()

	var sawGlobal, sawPrompt bool
	for _, kv := range env {
		if kv == "GIT_CONFIG_GLOBAL=/dev/null" {
			sawGlobal = true
		}
		if kv == "GIT_TERMINAL_PROMPT=0" {
			sawPrompt = true
		}
		if strings.HasPrefix(kv, "GIT_CONFIG_GLOBAL=/tmp/") {
			t.Fatal("host GIT_CONFIG_GLOBAL leaked into the subprocess env")
		}
	}
	if !sawGlobal || !sawPrompt {
		t.Fatalf("hardened env missing entries: %v", env)
	}
}

func TestSSHKeyProducesBatchModeCommand(t *testing.T) {
	r := &Runner{SSHKey: "/var/lib/agentic-git/id_ed25519"}
	var found string
	for _, kv := range r.env() {
		if strings.HasPrefix(kv, "GIT_SSH_COMMAND=") {
			found = kv
		}
	}
	if found == "" {
		t.Fatal("GIT_SSH_COMMAND not set when SSHKey is configured")
	}
	for _, want := range []string{"BatchMode=yes", "IdentitiesOnly=yes", "/var/lib/agentic-git/id_ed25519"} {
		if !strings.Contains(found, want) {
			t.Fatalf("GIT_SSH_COMMAND %q missing %q", found, want)
		}
	}
}

// GIT_PROTOCOL arrives from a remote client, so only the exact values the
// protocol negotiates are accepted. Anything else yields "", which leaves the
// subprocess on the default rather than forwarding an unvetted value.
func TestProtocolVersion(t *testing.T) {
	valid := []string{"version=2", "version=1"}
	for _, s := range valid {
		if got := ProtocolVersion(s); got != s {
			t.Errorf("ProtocolVersion(%q) = %q, want %q", s, got, s)
		}
	}

	rejected := []string{
		"",
		"version=0",
		"version=3",
		"version=2:extra",
		"VERSION=2",
		"version=2\nGIT_DIR=/etc",
		"GIT_DIR=/etc",
		"version=2 ",
	}
	for _, s := range rejected {
		if got := ProtocolVersion(s); got != "" {
			t.Errorf("ProtocolVersion(%q) = %q, want \"\"", s, got)
		}
	}
}
