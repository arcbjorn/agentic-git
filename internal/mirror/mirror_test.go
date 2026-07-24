package mirror

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/arcbjorn/agentic-git/internal/config"
	"github.com/arcbjorn/agentic-git/internal/gitcmd"
)

func quietLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func testRunner(t *testing.T) *gitcmd.Runner {
	t.Helper()
	r := &gitcmd.Runner{Timeout: 60 * time.Second}
	if err := r.Available(); err != nil {
		t.Skipf("git unavailable: %v", err)
	}
	return r
}

// upstream builds a real local repository with one commit and returns its path.
// Mirroring from a local path exercises the same clone/fetch machinery as a
// network remote without the flakiness.
func upstream(t *testing.T, r *gitcmd.Runner) string {
	t.Helper()
	dir := t.TempDir()
	ctx := context.Background()
	run := func(args ...string) {
		t.Helper()
		if _, err := r.Run(ctx, dir, args...); err != nil {
			t.Fatalf("git %s: %v", strings.Join(args, " "), err)
		}
	}
	run("init", "--quiet", "-b", "main")
	run("config", "user.email", "test@example.com")
	run("config", "user.name", "Test")
	if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("hello\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run("add", "README.md")
	run("commit", "--quiet", "-m", "initial")
	return dir
}

// newMirrorer wires a Mirrorer whose data dir is a temp dir. ValidateSource
// rejects local paths, so tests construct the config directly rather than
// parsing one -- the validation is covered in the config package.
func newMirrorer(t *testing.T, r *gitcmd.Runner, repos ...config.Repo) (*Mirrorer, *config.Config) {
	t.Helper()
	cfg := &config.Config{
		DataDir:         t.TempDir(),
		DefaultInterval: time.Hour,
		Repos:           repos,
	}
	return New(cfg, r, quietLogger()), cfg
}

// A native repo has no upstream, so Sync must not touch it at all. If it ever
// fell through to the clone path it would try to clone from "" -- and worse, a
// re-clone would destroy history this server holds the only copy of.
func TestSyncSkipsNativeRepo(t *testing.T) {
	r := testRunner(t)
	repo := config.Repo{Name: "scratch"}
	m, cfg := newMirrorer(t, r, repo)

	rep := m.Sync(context.Background(), repo)
	if !rep.OK() {
		t.Fatalf("sync of a native repo should not fail: %v", rep.Err)
	}
	if !rep.Skipped {
		t.Error("expected Skipped for a native repo")
	}
	if rep.Created {
		t.Error("sync must not create a native repo; init does that")
	}
	if _, err := os.Stat(cfg.Path("scratch")); !os.IsNotExist(err) {
		t.Error("sync must not have written anything to disk")
	}
}

func TestInitCreatesNativeRepo(t *testing.T) {
	r := testRunner(t)
	m, cfg := newMirrorer(t, r, config.Repo{Name: "scratch"})

	ctx := context.Background()
	if err := m.Init(ctx, "scratch"); err != nil {
		t.Fatalf("init: %v", err)
	}
	if _, err := os.Stat(filepath.Join(cfg.Path("scratch"), "HEAD")); err != nil {
		t.Fatalf("expected a bare repo on disk: %v", err)
	}
	// It must be usable as a push target straight away.
	rep := m.Verify(ctx, "scratch")
	if !rep.OK() {
		t.Fatalf("freshly created repo does not verify: %v", rep.Err)
	}
}

// Init on a mirror would create an empty repo that the next sync then has to
// reconcile, so it is refused.
func TestInitRefusesMirrorAndUnknownAndExisting(t *testing.T) {
	r := testRunner(t)
	m, _ := newMirrorer(t, r,
		config.Repo{Name: "scratch"},
		config.Repo{Name: "upstream", Source: "https://example.com/x.git"},
	)
	ctx := context.Background()

	if err := m.Init(ctx, "upstream"); err == nil {
		t.Error("init should refuse a repo that has an upstream")
	}
	if err := m.Init(ctx, "nope"); err == nil {
		t.Error("init should refuse a repo that is not in the config")
	}
	if err := m.Init(ctx, "scratch"); err != nil {
		t.Fatalf("first init: %v", err)
	}
	if err := m.Init(ctx, "scratch"); err == nil {
		t.Error("init should refuse an existing repo rather than silently succeeding")
	}
}

// An empty native repo -- created but never pushed to -- is a legitimate state,
// not a broken mirror.
func TestVerifyAcceptsEmptyNativeRepo(t *testing.T) {
	r := testRunner(t)
	repo := config.Repo{Name: "scratch"}
	m, cfg := newMirrorer(t, r, repo)

	ctx := context.Background()
	if _, err := r.Run(ctx, "", "init", "--bare", "--quiet", cfg.Path("scratch")); err != nil {
		t.Fatalf("init: %v", err)
	}

	rep := m.Verify(ctx, "scratch")
	if !rep.OK() {
		t.Fatalf("an empty native repo should verify: %v", rep.Err)
	}
	if rep.Refs != 0 {
		t.Errorf("refs = %d, want 0 for an empty repo", rep.Refs)
	}
}

// A native repo that was never created should say so, and point at the fix.
func TestVerifyReportsUncreatedNativeRepo(t *testing.T) {
	r := testRunner(t)
	repo := config.Repo{Name: "scratch"}
	m, _ := newMirrorer(t, r, repo)

	rep := m.Verify(context.Background(), "scratch")
	if rep.OK() {
		t.Fatal("expected an error for a repo that does not exist")
	}
	if !strings.Contains(rep.Err.Error(), "init") {
		t.Errorf("error should suggest init, got: %v", rep.Err)
	}
}

func TestSyncCreatesAndVerifiesMirror(t *testing.T) {
	r := testRunner(t)
	src := upstream(t, r)
	repo := config.Repo{Name: "demo", Source: src}
	m, cfg := newMirrorer(t, r, repo)

	rep := m.Sync(context.Background(), repo)
	if !rep.OK() {
		t.Fatalf("sync failed: %v", rep.Err)
	}
	if !rep.Created {
		t.Fatal("expected Created on first sync")
	}
	if rep.HeadSHA == "" {
		t.Fatal("HeadSHA not populated")
	}
	if rep.Refs == 0 {
		t.Fatal("Refs not populated")
	}
	if _, err := os.Stat(filepath.Join(cfg.Path("demo"), "HEAD")); err != nil {
		t.Fatalf("mirror not on disk: %v", err)
	}
}

// The ref count is the number of refs, not refs plus HEAD.
//
// `show-ref --head` prepends HEAD, which is a symbolic pointer at one of the
// refs rather than a ref in its own right. Counting it reported one too many,
// and the number is persisted in state and served by `status -json`.
func TestVerifyCountsRefsWithoutHead(t *testing.T) {
	r := testRunner(t)
	ctx := context.Background()
	src := upstream(t, r)

	// Two branches and a tag on top of the fixture's single branch.
	for _, args := range [][]string{
		{"branch", "second"},
		{"branch", "third"},
		{"tag", "v1.0.0"},
	} {
		if _, err := r.Run(ctx, src, args...); err != nil {
			t.Fatalf("git %s: %v", strings.Join(args, " "), err)
		}
	}

	repo := config.Repo{Name: "demo", Source: src}
	m, cfg := newMirrorer(t, r, repo)
	if rep := m.Sync(ctx, repo); !rep.OK() {
		t.Fatalf("sync failed: %v", rep.Err)
	}

	// Ask git directly what the mirror actually holds.
	res, err := r.Run(ctx, cfg.Path("demo"), "show-ref")
	if err != nil {
		t.Fatalf("show-ref: %v", err)
	}
	want := len(strings.Split(strings.TrimSpace(res.Stdout), "\n"))

	rep := m.Verify(ctx, "demo")
	if !rep.OK() {
		t.Fatalf("verify failed: %v", rep.Err)
	}
	if rep.Refs != want {
		t.Errorf("Refs = %d, want %d (HEAD counted as a ref?)", rep.Refs, want)
	}
}

// A mirror and a native repo holding the same refs must report the same count:
// the two verify paths are separate functions and drifted apart once already.
func TestNativeAndMirrorAgreeOnRefCount(t *testing.T) {
	r := testRunner(t)
	ctx := context.Background()
	src := upstream(t, r)

	mirrored := config.Repo{Name: "mirrored", Source: src}
	native := config.Repo{Name: "native"}
	m, cfg := newMirrorer(t, r, mirrored, native)

	if rep := m.Sync(ctx, mirrored); !rep.OK() {
		t.Fatalf("sync failed: %v", rep.Err)
	}
	if err := m.Init(ctx, "native"); err != nil {
		t.Fatalf("init: %v", err)
	}
	// Give the native repo the same history by pushing the mirror into it.
	if _, err := r.Run(ctx, cfg.Path("mirrored"), "push", "--quiet", cfg.Path("native"), "refs/heads/main:refs/heads/main"); err != nil {
		t.Fatalf("push: %v", err)
	}

	mirrorRep := m.Verify(ctx, "mirrored")
	nativeRep := m.Verify(ctx, "native")
	if !mirrorRep.OK() || !nativeRep.OK() {
		t.Fatalf("verify failed: mirror=%v native=%v", mirrorRep.Err, nativeRep.Err)
	}
	if mirrorRep.Refs != nativeRep.Refs {
		t.Errorf("mirror reports %d refs, native reports %d for the same single branch",
			mirrorRep.Refs, nativeRep.Refs)
	}
}

func TestSyncIsIdempotent(t *testing.T) {
	r := testRunner(t)
	src := upstream(t, r)
	repo := config.Repo{Name: "demo", Source: src}
	m, _ := newMirrorer(t, r, repo)
	ctx := context.Background()

	first := m.Sync(ctx, repo)
	if !first.OK() {
		t.Fatalf("first sync: %v", first.Err)
	}
	second := m.Sync(ctx, repo)
	if !second.OK() {
		t.Fatalf("second sync: %v", second.Err)
	}
	if second.Created {
		t.Fatal("second sync should not report Created")
	}
	if first.HeadSHA != second.HeadSHA {
		t.Fatalf("HEAD changed without an upstream commit: %s -> %s", first.HeadSHA, second.HeadSHA)
	}
}

func TestSyncPicksUpNewCommits(t *testing.T) {
	r := testRunner(t)
	src := upstream(t, r)
	repo := config.Repo{Name: "demo", Source: src}
	m, _ := newMirrorer(t, r, repo)
	ctx := context.Background()

	first := m.Sync(ctx, repo)
	if !first.OK() {
		t.Fatalf("first sync: %v", first.Err)
	}

	if err := os.WriteFile(filepath.Join(src, "second.txt"), []byte("more\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"add", "second.txt"}, {"commit", "--quiet", "-m", "second"}} {
		if _, err := r.Run(ctx, src, args...); err != nil {
			t.Fatalf("git %v: %v", args, err)
		}
	}

	second := m.Sync(ctx, repo)
	if !second.OK() {
		t.Fatalf("second sync: %v", second.Err)
	}
	if first.HeadSHA == second.HeadSHA {
		t.Fatal("mirror did not pick up the new commit")
	}
}

func TestSyncFailsOnUnreachableSource(t *testing.T) {
	r := &gitcmd.Runner{Timeout: 10 * time.Second}
	if err := r.Available(); err != nil {
		t.Skipf("git unavailable: %v", err)
	}
	repo := config.Repo{Name: "gone", Source: filepath.Join(t.TempDir(), "does-not-exist")}
	m, cfg := newMirrorer(t, r, repo)

	rep := m.Sync(context.Background(), repo)
	if rep.OK() {
		t.Fatal("expected failure cloning a nonexistent source")
	}
	// A half-built directory would be misread as an existing mirror forever.
	if _, err := os.Stat(cfg.Path("gone")); !os.IsNotExist(err) {
		t.Fatal("failed clone left a directory behind")
	}
}

func TestSyncAllContinuesAfterFailure(t *testing.T) {
	r := testRunner(t)
	good := config.Repo{Name: "good", Source: upstream(t, r)}
	bad := config.Repo{Name: "bad", Source: filepath.Join(t.TempDir(), "missing")}
	// The failure is listed first: a later repo must still be attempted.
	m, _ := newMirrorer(t, r, bad, good)

	reports, err := m.SyncAll(context.Background())
	if err == nil {
		t.Fatal("expected SyncAll to report an error")
	}
	if len(reports) != 2 {
		t.Fatalf("got %d reports, want 2", len(reports))
	}
	byName := map[string]Report{}
	for _, rep := range reports {
		byName[rep.Name] = rep
	}
	if byName["bad"].OK() {
		t.Fatal("bad repo should have failed")
	}
	if !byName["good"].OK() {
		t.Fatalf("good repo should have synced despite the earlier failure: %v", byName["good"].Err)
	}
}

func TestVerifyDetectsMissingMirror(t *testing.T) {
	r := testRunner(t)
	m, _ := newMirrorer(t, r)
	if rep := m.Verify(context.Background(), "absent"); rep.OK() {
		t.Fatal("expected verify to fail for a missing mirror")
	}
}

// A directory that exists but is not a repository must be an error, not a
// silent re-clone that could destroy whatever is there.
func TestSyncRefusesNonRepoDirectory(t *testing.T) {
	r := testRunner(t)
	repo := config.Repo{Name: "occupied", Source: upstream(t, r)}
	m, cfg := newMirrorer(t, r, repo)

	path := cfg.Path("occupied")
	if err := os.MkdirAll(path, 0o750); err != nil {
		t.Fatal(err)
	}
	sentinel := filepath.Join(path, "important.txt")
	if err := os.WriteFile(sentinel, []byte("do not delete\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	rep := m.Sync(context.Background(), repo)
	if rep.OK() {
		t.Fatal("expected an error for a non-repository directory")
	}
	if _, err := os.Stat(sentinel); err != nil {
		t.Fatal("sync destroyed pre-existing data in the target directory")
	}
}

func TestVerifyDetectsCorruptRepo(t *testing.T) {
	r := testRunner(t)
	repo := config.Repo{Name: "demo", Source: upstream(t, r)}
	m, cfg := newMirrorer(t, r, repo)
	ctx := context.Background()

	if rep := m.Sync(ctx, repo); !rep.OK() {
		t.Fatalf("initial sync: %v", rep.Err)
	}
	// Removing the refs directory leaves a directory that still looks like a
	// repo (HEAD exists) but can no longer resolve anything.
	if err := os.RemoveAll(filepath.Join(cfg.Path("demo"), "refs")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(cfg.Path("demo"), "packed-refs")); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if rep := m.Verify(ctx, "demo"); rep.OK() {
		t.Fatal("verify passed on a mirror whose refs were destroyed")
	}
}

func TestParseSizePack(t *testing.T) {
	out := "count: 0\nsize: 0\nin-pack: 12\npacks: 1\nsize-pack: 42\n"
	if got := parseSizePack(out); got != 42*1024 {
		t.Fatalf("got %d, want %d", got, 42*1024)
	}
	if got := parseSizePack("no such field"); got != 0 {
		t.Fatalf("got %d, want 0", got)
	}
}
