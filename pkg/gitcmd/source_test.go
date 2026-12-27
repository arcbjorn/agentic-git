package gitcmd

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// upstream builds a real non-bare repository to fetch from, so these tests
// exercise git rather than a fake.
func upstream(t *testing.T, files map[string]string) (*Runner, string) {
	t.Helper()
	git := &Runner{Timeout: 30 * time.Second}
	if err := git.Available(); err != nil {
		t.Skipf("git unavailable: %v", err)
	}
	dir := t.TempDir()
	ctx := context.Background()
	if _, err := git.Run(ctx, dir, "init", "--quiet", "-b", "main"); err != nil {
		t.Fatalf("init: %v", err)
	}
	writeAndCommit(t, git, dir, files, "initial")
	return git, dir
}

func writeAndCommit(t *testing.T, git *Runner, dir string, files map[string]string, message string) {
	t.Helper()
	ctx := context.Background()
	for path, content := range files {
		full := filepath.Join(dir, path)
		if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := git.Run(ctx, dir, "add", "-A"); err != nil {
		t.Fatalf("add: %v", err)
	}
	// Identity is passed per-invocation because the runner blanks HOME and global
	// config, so there is no user.name to fall back on.
	if _, err := git.Run(ctx, dir,
		"-c", "user.name=test", "-c", "user.email=test@example.com",
		"commit", "--quiet", "-m", message); err != nil {
		t.Fatalf("commit: %v", err)
	}
}

func TestSourceSyncAndReadFile(t *testing.T) {
	git, remote := upstream(t, map[string]string{
		"goals/web.json": `{"id":"web-public"}`,
		"README.md":      "docs",
	})
	source := NewSource(git, filepath.Join(t.TempDir(), "mirror.git"), remote, "main")

	commit, err := source.Sync(context.Background())
	if err != nil {
		t.Fatalf("sync: %v", err)
	}
	if len(commit) != 40 {
		t.Fatalf("expected a full commit sha, got %q", commit)
	}

	content, err := source.ReadFile(context.Background(), commit, "goals/web.json")
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(content) != `{"id":"web-public"}` {
		t.Fatalf("unexpected content: %q", content)
	}
}

// Nothing is checked out: the mirror is bare, so a repository cannot write a
// working tree onto the host that reads it.
func TestSourceMirrorIsBare(t *testing.T) {
	git, remote := upstream(t, map[string]string{"a.txt": "a"})
	dir := filepath.Join(t.TempDir(), "mirror.git")
	source := NewSource(git, dir, remote, "main")
	if _, err := source.Sync(context.Background()); err != nil {
		t.Fatalf("sync: %v", err)
	}

	res, err := git.Run(context.Background(), dir, "rev-parse", "--is-bare-repository")
	if err != nil {
		t.Fatal(err)
	}
	if res.Stdout != "true" {
		t.Fatalf("mirror is not bare: %q", res.Stdout)
	}
	if _, err := os.Stat(filepath.Join(dir, "a.txt")); err == nil {
		t.Fatal("the mirror wrote a working tree")
	}
}

// Syncing again picks up a new commit, which is what makes this usable as a
// polling source.
func TestSourceSyncObservesNewCommits(t *testing.T) {
	git, remote := upstream(t, map[string]string{"goals/web.json": `{"replicas":1}`})
	source := NewSource(git, filepath.Join(t.TempDir(), "mirror.git"), remote, "main")

	first, err := source.Sync(context.Background())
	if err != nil {
		t.Fatalf("first sync: %v", err)
	}
	writeAndCommit(t, git, remote,
		map[string]string{"goals/web.json": `{"replicas":3}`}, "scale up")

	second, err := source.Sync(context.Background())
	if err != nil {
		t.Fatalf("second sync: %v", err)
	}
	if first == second {
		t.Fatal("sync did not observe the new commit")
	}

	content, err := source.ReadFile(context.Background(), second, "goals/web.json")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(content), `"replicas":3`) {
		t.Fatalf("read stale content: %q", content)
	}
	// The earlier commit is still addressable, so a caller can compare revisions.
	old, err := source.ReadFile(context.Background(), first, "goals/web.json")
	if err != nil {
		t.Fatalf("read at the previous commit: %v", err)
	}
	if !strings.Contains(string(old), `"replicas":1`) {
		t.Fatalf("previous revision changed: %q", old)
	}
}

func TestSourceListFiles(t *testing.T) {
	git, remote := upstream(t, map[string]string{
		"goals/web.json": "{}", "goals/api.json": "{}", "README.md": "x",
	})
	source := NewSource(git, filepath.Join(t.TempDir(), "mirror.git"), remote, "main")
	commit, err := source.Sync(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	files, err := source.ListFiles(context.Background(), commit, "goals")
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(files) != 2 {
		t.Fatalf("expected two goal files, got %v", files)
	}
	for _, file := range files {
		if !strings.HasPrefix(file, "goals/") {
			t.Fatalf("list escaped the directory: %v", files)
		}
	}
}

func TestSourceCommitMessage(t *testing.T) {
	git, remote := upstream(t, map[string]string{"a.txt": "a"})
	source := NewSource(git, filepath.Join(t.TempDir(), "mirror.git"), remote, "main")
	commit, err := source.Sync(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	message, err := source.CommitMessage(context.Background(), commit)
	if err != nil {
		t.Fatalf("message: %v", err)
	}
	if message != "initial" {
		t.Fatalf("got %q, want %q", message, "initial")
	}
}

// A repository must not be able to name a path that reads outside itself or
// reaches git's own metadata.
func TestSourceRejectsEscapingPaths(t *testing.T) {
	git, remote := upstream(t, map[string]string{"a.txt": "a"})
	source := NewSource(git, filepath.Join(t.TempDir(), "mirror.git"), remote, "main")
	commit, err := source.Sync(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	for _, path := range []string{"", "../outside", "/etc/passwd", ".git/config", "a/../../b"} {
		if _, err := source.ReadFile(context.Background(), commit, path); err == nil {
			t.Fatalf("path %q was accepted", path)
		}
	}
}

func TestSourceRequiresAbsoluteMirror(t *testing.T) {
	source := NewSource(&Runner{}, "relative/mirror.git", "https://example.invalid/x.git", "main")
	if _, err := source.Sync(context.Background()); err == nil {
		t.Fatal("a relative mirror directory was accepted")
	}
}

func TestSourceQualifiesRefs(t *testing.T) {
	cases := map[string]string{
		"":                  "refs/heads/main",
		"main":              "refs/heads/main",
		"release":           "refs/heads/release",
		"refs/tags/v1":      "refs/tags/v1",
		"refs/heads/custom": "refs/heads/custom",
	}
	for input, want := range cases {
		source := &Source{Ref: input}
		if got := source.qualifiedRef(); got != want {
			t.Fatalf("ref %q qualified to %q, want %q", input, got, want)
		}
	}
}

// A new mirror takes only the newest commit. Once somebody has fetched the rest, it stays: a fetch with a
// depth cut it off again, and a reader of the mirror saw a repository with one commit.
func TestSourceKeepsAHistoryThatIsThere(t *testing.T) {
	git, dir := upstream(t, map[string]string{"a": "1"})
	writeAndCommit(t, git, dir, map[string]string{"a": "2"}, "second")
	ctx, remote := context.Background(), "file://"+dir // a plain path is fetched without a depth
	source := NewSource(git, filepath.Join(t.TempDir(), "mirror.git"), remote, "main")
	commits := func() string {
		t.Helper()
		commit, err := source.Sync(ctx)
		if err != nil {
			t.Fatal(err)
		}
		res, err := git.Run(ctx, source.Dir, "rev-list", "--count", commit)
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(res.Stdout)
	}
	for range 2 {
		if got := commits(); got != "1" {
			t.Errorf("a new mirror has %s commits", got)
		}
	}
	if _, err := git.Run(ctx, source.Dir, "fetch", "--quiet", "--unshallow", remote); err != nil {
		t.Fatal(err)
	}
	writeAndCommit(t, git, dir, map[string]string{"a": "3"}, "third")
	if got := commits(); got != "3" {
		t.Errorf("with its history the mirror has %s commits, want 3", got)
	}
}
