package audit

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/arcbjorn/agentic-git/internal/gitcmd"
)

func headTestRunner(t *testing.T) *gitcmd.Runner {
	t.Helper()
	r := &gitcmd.Runner{Timeout: 30 * time.Second}
	if err := r.Available(); err != nil {
		t.Skipf("git unavailable: %v", err)
	}
	return r
}

// bareRepo creates a bare repo whose HEAD points at defaultBranch.
func bareRepo(t *testing.T, r *gitcmd.Runner, defaultBranch string) string {
	t.Helper()
	dir := t.TempDir()
	ctx := context.Background()
	if _, err := r.Run(ctx, "", "init", "--bare", "--quiet", "-b", defaultBranch, dir); err != nil {
		t.Fatalf("init bare: %v", err)
	}
	return dir
}

func headOf(t *testing.T, r *gitcmd.Runner, path string) string {
	t.Helper()
	res, err := r.Run(context.Background(), path, "symbolic-ref", "HEAD")
	if err != nil {
		t.Fatalf("symbolic-ref: %v", err)
	}
	return strings.TrimSpace(res.Stdout)
}

// The case that motivated this: init leaves HEAD on master, the first push
// creates main, and without adoption every clone checks out nothing.
func TestAdoptHeadPointsAtPushedBranch(t *testing.T) {
	r := headTestRunner(t)
	path := bareRepo(t, r, "master")
	rec := &Recorder{Git: r}

	rec.AdoptHead(context.Background(), path, Snapshot{
		"refs/heads/main": "abc123",
	})

	if got := headOf(t, r, path); got != "refs/heads/main" {
		t.Errorf("HEAD = %q, want refs/heads/main", got)
	}
}

// A HEAD that already resolves must not be moved: that would silently change a
// repository's default branch.
func TestAdoptHeadLeavesValidHeadAlone(t *testing.T) {
	r := headTestRunner(t)
	ctx := context.Background()
	path := bareRepo(t, r, "master")

	// Give master a real commit so HEAD resolves.
	work := t.TempDir()
	for _, args := range [][]string{
		{"init", "--quiet", "-b", "master"},
		{"config", "user.email", "t@e.com"},
		{"config", "user.name", "T"},
		{"commit", "--quiet", "--allow-empty", "-m", "c"},
		{"push", "--quiet", path, "master"},
	} {
		if _, err := r.Run(ctx, work, args...); err != nil {
			t.Fatalf("git %v: %v", args, err)
		}
	}

	rec := &Recorder{Git: r}
	rec.AdoptHead(ctx, path, Snapshot{
		"refs/heads/master": "x",
		"refs/heads/main":   "y",
	})

	if got := headOf(t, r, path); got != "refs/heads/master" {
		t.Errorf("HEAD = %q, want it left on refs/heads/master", got)
	}
}

func TestPreferredBranch(t *testing.T) {
	cases := []struct {
		name string
		refs Snapshot
		want string
	}{
		{"prefers main", Snapshot{"refs/heads/topic": "a", "refs/heads/main": "b"}, "refs/heads/main"},
		{"prefers master", Snapshot{"refs/heads/zzz": "a", "refs/heads/master": "b"}, "refs/heads/master"},
		{"falls back to lowest name", Snapshot{"refs/heads/beta": "a", "refs/heads/alpha": "b"}, "refs/heads/alpha"},
		{"ignores tags", Snapshot{"refs/tags/v1": "a"}, ""},
		{"empty", Snapshot{}, ""},
	}
	for _, tc := range cases {
		if got := preferredBranch(tc.refs); got != tc.want {
			t.Errorf("%s: preferredBranch = %q, want %q", tc.name, got, tc.want)
		}
	}
}
