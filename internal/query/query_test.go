package query

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/arcbjorn/agentic-git/internal/gitcmd"
)

// fixture builds a bare repository with a known history and returns an Engine.
//
// The history is deliberately varied — a rename, a binary file, a deletion, a
// large file — because those are where output parsing actually breaks.
func fixture(t *testing.T) *Engine {
	t.Helper()
	git := &gitcmd.Runner{Timeout: 60 * time.Second}
	if err := git.Available(); err != nil {
		t.Skipf("git unavailable: %v", err)
	}
	ctx := context.Background()
	work := t.TempDir()

	run := func(args ...string) {
		t.Helper()
		if _, err := git.Run(ctx, work, args...); err != nil {
			t.Fatalf("git %s: %v", strings.Join(args, " "), err)
		}
	}
	write := func(name, body string) {
		t.Helper()
		full := filepath.Join(work, name)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	run("init", "--quiet", "-b", "main")
	run("config", "user.email", "dev@example.com")
	run("config", "user.name", "Dev")

	write("README.md", "# Project\n\nhello world\n")
	write("src/app.go", "package main\n\nfunc main() {}\n")
	run("add", ".")
	run("commit", "--quiet", "-m", "initial commit")

	write("src/app.go", "package main\n\nfunc main() {\n\tprintln(\"needle\")\n}\n")
	write("docs/guide.md", "a guide\n")
	run("add", ".")
	run("commit", "--quiet", "-m", "add guide and a needle")

	// A rename, to exercise --find-renames parsing.
	run("mv", "docs/guide.md", "docs/manual.md")
	run("commit", "--quiet", "-m", "rename guide to manual")

	// A binary file, to exercise the numstat "-" case and blob detection.
	if err := os.WriteFile(filepath.Join(work, "logo.bin"),
		[]byte{0x00, 0x01, 0x02, 0x00, 0xff}, 0o644); err != nil {
		t.Fatal(err)
	}
	run("add", "logo.bin")
	run("commit", "--quiet", "-m", "add binary asset")

	run("tag", "v1.0.0")

	bare := filepath.Join(t.TempDir(), "repo.git")
	if _, err := git.Run(ctx, "", "clone", "--mirror", "--", work, bare); err != nil {
		t.Fatalf("mirror: %v", err)
	}
	return New(git, bare)
}

// emptyTreeSHA is git's fixed hash for the empty tree, usable as a diff base so
// every file in a commit shows up as an addition.
const emptyTreeSHA = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"

// fixtureWith builds a bare repository containing exactly the given files, for
// tests that need a specific shape rather than the shared history above.
func fixtureWith(t *testing.T, files map[string]string) *Engine {
	t.Helper()
	git := &gitcmd.Runner{Timeout: 60 * time.Second}
	if err := git.Available(); err != nil {
		t.Skipf("git unavailable: %v", err)
	}
	ctx := context.Background()
	work := t.TempDir()

	run := func(args ...string) {
		t.Helper()
		if _, err := git.Run(ctx, work, args...); err != nil {
			t.Fatalf("git %s: %v", strings.Join(args, " "), err)
		}
	}

	run("init", "--quiet", "-b", "main")
	run("config", "user.email", "dev@example.com")
	run("config", "user.name", "Dev")

	for name, body := range files {
		full := filepath.Join(work, name)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	run("add", ".")
	run("commit", "--quiet", "-m", "fixture")

	bare := filepath.Join(t.TempDir(), "repo.git")
	if _, err := git.Run(ctx, "", "clone", "--mirror", "--", work, bare); err != nil {
		t.Fatalf("mirror: %v", err)
	}
	return New(git, bare)
}

func TestRefs(t *testing.T) {
	e := fixture(t)
	refs, err := e.Refs(context.Background())
	if err != nil {
		t.Fatalf("refs: %v", err)
	}

	var branches, tags int
	for _, r := range refs {
		switch r.Type {
		case "branch":
			branches++
		case "tag":
			tags++
		}
		if r.SHA == "" {
			t.Errorf("ref %q has no SHA", r.Name)
		}
	}
	if branches < 1 {
		t.Error("expected at least one branch")
	}
	if tags != 1 {
		t.Errorf("got %d tags, want 1", tags)
	}
}

func TestLogReturnsNewestFirst(t *testing.T) {
	e := fixture(t)
	commits, err := e.Log(context.Background(), LogOptions{})
	if err != nil {
		t.Fatalf("log: %v", err)
	}
	if len(commits) != 4 {
		t.Fatalf("got %d commits, want 4", len(commits))
	}
	if commits[0].Subject != "add binary asset" {
		t.Fatalf("newest commit = %q, want the last one made", commits[0].Subject)
	}
	if commits[len(commits)-1].Subject != "initial commit" {
		t.Fatalf("oldest commit = %q", commits[len(commits)-1].Subject)
	}
	c := commits[0]
	if c.SHA == "" || c.Short == "" || c.Author != "Dev" || c.AuthorEmail != "dev@example.com" {
		t.Fatalf("commit fields not populated: %+v", c)
	}
	if c.Date == "" {
		t.Error("date not populated")
	}
}

// A commit body spans multiple lines; the record separator must keep entries
// from bleeding into each other.
func TestLogHandlesMultilineBodies(t *testing.T) {
	git := &gitcmd.Runner{Timeout: 60 * time.Second}
	if err := git.Available(); err != nil {
		t.Skipf("git unavailable: %v", err)
	}
	ctx := context.Background()
	work := t.TempDir()
	run := func(args ...string) {
		t.Helper()
		if _, err := git.Run(ctx, work, args...); err != nil {
			t.Fatalf("git %v: %v", args, err)
		}
	}
	run("init", "--quiet", "-b", "main")
	run("config", "user.email", "d@e.com")
	run("config", "user.name", "D")
	run("commit", "--quiet", "--allow-empty", "-m", "subject line\n\nbody line one\nbody line two")
	run("commit", "--quiet", "--allow-empty", "-m", "second subject")

	bare := filepath.Join(t.TempDir(), "r.git")
	if _, err := git.Run(ctx, "", "clone", "--mirror", "--", work, bare); err != nil {
		t.Fatal(err)
	}

	commits, err := New(git, bare).Log(ctx, LogOptions{})
	if err != nil {
		t.Fatalf("log: %v", err)
	}
	if len(commits) != 2 {
		t.Fatalf("got %d commits, want 2 (multiline body broke parsing)", len(commits))
	}
	if commits[1].Subject != "subject line" {
		t.Fatalf("subject = %q", commits[1].Subject)
	}
	if !strings.Contains(commits[1].Body, "body line two") {
		t.Fatalf("body not captured: %q", commits[1].Body)
	}
	if commits[0].Subject != "second subject" {
		t.Fatalf("second commit leaked into the first: %q", commits[0].Subject)
	}
}

func TestLogLimitIsClamped(t *testing.T) {
	e := fixture(t)
	ctx := context.Background()

	commits, err := e.Log(ctx, LogOptions{Limit: 2})
	if err != nil {
		t.Fatalf("log: %v", err)
	}
	if len(commits) != 2 {
		t.Fatalf("got %d commits, want 2", len(commits))
	}

	// An absurd limit is clamped, not rejected.
	if _, err := e.Log(ctx, LogOptions{Limit: 100000}); err != nil {
		t.Fatalf("an oversized limit should be clamped, not rejected: %v", err)
	}
}

func TestLogFilteredByPath(t *testing.T) {
	e := fixture(t)
	commits, err := e.Log(context.Background(), LogOptions{Path: "src/app.go"})
	if err != nil {
		t.Fatalf("log: %v", err)
	}
	if len(commits) != 2 {
		t.Fatalf("got %d commits touching src/app.go, want 2", len(commits))
	}
}

func TestLogUnknownRefIsNotFound(t *testing.T) {
	e := fixture(t)
	_, err := e.Log(context.Background(), LogOptions{Ref: "no-such-branch"})
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("want ErrNotFound, got %v", err)
	}
}

func TestTree(t *testing.T) {
	e := fixture(t)
	ctx := context.Background()

	root, err := e.Tree(ctx, "main", "")
	if err != nil {
		t.Fatalf("tree: %v", err)
	}
	byPath := map[string]TreeEntry{}
	for _, entry := range root {
		byPath[entry.Path] = entry
	}
	if _, ok := byPath["README.md"]; !ok {
		t.Fatalf("README.md missing from the root tree: %+v", root)
	}
	if e, ok := byPath["src"]; !ok || e.Type != "tree" {
		t.Fatalf("src should be listed as a tree: %+v", byPath["src"])
	}
	if readme := byPath["README.md"]; readme.Size == 0 {
		t.Error("blob size not populated")
	}

	sub, err := e.Tree(ctx, "main", "src")
	if err != nil {
		t.Fatalf("subtree: %v", err)
	}
	if len(sub) != 1 || sub[0].Path != "src/app.go" {
		t.Fatalf("unexpected subtree contents: %+v", sub)
	}
}

func TestShow(t *testing.T) {
	e := fixture(t)
	blob, err := e.Show(context.Background(), "main", "README.md")
	if err != nil {
		t.Fatalf("show: %v", err)
	}
	if !strings.Contains(blob.Content, "hello world") {
		t.Fatalf("content wrong: %q", blob.Content)
	}
	if blob.Binary || blob.Truncated {
		t.Fatalf("text file misclassified: %+v", blob)
	}
}

// A binary file must be reported as binary rather than returned as bytes.
func TestShowBinaryIsFlaggedNotReturned(t *testing.T) {
	e := fixture(t)
	blob, err := e.Show(context.Background(), "main", "logo.bin")
	if err != nil {
		t.Fatalf("show: %v", err)
	}
	if !blob.Binary {
		t.Fatal("binary file not detected")
	}
	if blob.Content != "" {
		t.Fatal("binary content should not be returned")
	}
}

// A file larger than the cap is truncated, and Size still reports the whole
// file rather than the returned prefix — the flag is only meaningful next to a
// true size.
func TestShowTruncatesLargeFileButReportsFullSize(t *testing.T) {
	const oversize = MaxBlobBytes + 5000
	e := fixtureWith(t, map[string]string{
		"big.txt": strings.Repeat("a", oversize),
	})
	blob, err := e.Show(context.Background(), "main", "big.txt")
	if err != nil {
		t.Fatalf("show: %v", err)
	}
	if !blob.Truncated {
		t.Error("an oversized file should be marked truncated")
	}
	if len(blob.Content) != MaxBlobBytes {
		t.Errorf("content = %d bytes, want the cap of %d", len(blob.Content), MaxBlobBytes)
	}
	if blob.Size != oversize {
		t.Errorf("size = %d, want the full %d", blob.Size, oversize)
	}
}

// A file sitting exactly on the cap is complete, not truncated. Reading one
// byte past the limit is what distinguishes the two.
func TestShowFileExactlyAtCapIsNotTruncated(t *testing.T) {
	e := fixtureWith(t, map[string]string{
		"exact.txt": strings.Repeat("b", MaxBlobBytes),
	})
	blob, err := e.Show(context.Background(), "main", "exact.txt")
	if err != nil {
		t.Fatalf("show: %v", err)
	}
	if blob.Truncated {
		t.Error("a file exactly at the cap is complete, not truncated")
	}
	if len(blob.Content) != MaxBlobBytes {
		t.Errorf("content = %d bytes, want %d", len(blob.Content), MaxBlobBytes)
	}
}

func TestShowMissingPathIsNotFound(t *testing.T) {
	e := fixture(t)
	_, err := e.Show(context.Background(), "main", "does/not/exist.txt")
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("want ErrNotFound, got %v", err)
	}
}

func TestCompareSummary(t *testing.T) {
	e := fixture(t)
	ctx := context.Background()

	d, err := e.Compare(ctx, DiffOptions{From: "main~3", To: "main~2"})
	if err != nil {
		t.Fatalf("compare: %v", err)
	}
	if len(d.Files) == 0 {
		t.Fatal("no files in the diff")
	}
	if d.Additions == 0 {
		t.Fatal("additions not counted")
	}
	// The patch body is omitted unless asked for.
	if d.Patch != "" {
		t.Error("patch should be empty unless requested")
	}

	var sawAdded bool
	for _, f := range d.Files {
		if f.Status == "added" {
			sawAdded = true
		}
	}
	if !sawAdded {
		t.Fatalf("expected an added file: %+v", d.Files)
	}
}

func TestCompareDetectsRename(t *testing.T) {
	e := fixture(t)
	d, err := e.Compare(context.Background(), DiffOptions{From: "main~2", To: "main~1"})
	if err != nil {
		t.Fatalf("compare: %v", err)
	}
	var found *DiffFile
	for i := range d.Files {
		if d.Files[i].Status == "renamed" {
			found = &d.Files[i]
		}
	}
	if found == nil {
		t.Fatalf("rename not detected: %+v", d.Files)
	}
	if found.OldPath != "docs/guide.md" || found.Path != "docs/manual.md" {
		t.Fatalf("rename paths wrong: %+v", found)
	}
}

// git writes "-" instead of counts for binary files; that must not be parsed
// as zero-with-no-flag.
func TestCompareMarksBinaryFiles(t *testing.T) {
	e := fixture(t)
	d, err := e.Compare(context.Background(), DiffOptions{From: "main~1", To: "main"})
	if err != nil {
		t.Fatalf("compare: %v", err)
	}
	var found *DiffFile
	for i := range d.Files {
		if d.Files[i].Path == "logo.bin" {
			found = &d.Files[i]
		}
	}
	if found == nil {
		t.Fatalf("binary file missing from the diff: %+v", d.Files)
	}
	if !found.Binary {
		t.Fatal("binary file not flagged")
	}
}

func TestComparePatchIncluded(t *testing.T) {
	e := fixture(t)
	d, err := e.Compare(context.Background(), DiffOptions{From: "main~3", To: "main~2", Patch: true})
	if err != nil {
		t.Fatalf("compare: %v", err)
	}
	if d.Patch == "" {
		t.Fatal("patch requested but empty")
	}
	if !strings.Contains(d.Patch, "needle") {
		t.Fatalf("patch does not contain the change: %q", truncate(d.Patch, 200))
	}
}

// A patch larger than the cap is truncated rather than returned whole, and the
// per-file statistics still cover every file: only the patch body is bounded.
func TestComparePatchIsTruncatedAtCap(t *testing.T) {
	files := map[string]string{}
	for i := 0; i < 60; i++ {
		files[fmt.Sprintf("f%02d.txt", i)] = strings.Repeat("some content line\n", 400)
	}
	e := fixtureWith(t, files)

	// Against the empty tree, so every file counts as an addition and the patch
	// is comfortably larger than MaxDiffBytes.
	d, err := e.Compare(context.Background(), DiffOptions{
		From: emptyTreeSHA, To: "main", Patch: true,
	})
	if err != nil {
		t.Fatalf("compare: %v", err)
	}
	if !d.Truncated {
		t.Fatalf("an oversized patch should be marked truncated (got %d bytes)", len(d.Patch))
	}
	if len(d.Patch) != MaxDiffBytes {
		t.Errorf("patch = %d bytes, want the cap of %d", len(d.Patch), MaxDiffBytes)
	}
	if len(d.Files) != len(files) {
		t.Errorf("got %d files in the summary, want all %d", len(d.Files), len(files))
	}
}

func TestCompareDefaultsToParent(t *testing.T) {
	e := fixture(t)
	d, err := e.Compare(context.Background(), DiffOptions{To: "main"})
	if err != nil {
		t.Fatalf("compare: %v", err)
	}
	if d.From != "main^" {
		t.Fatalf("from = %q, want main^", d.From)
	}
	if len(d.Files) == 0 {
		t.Fatal("expected the last commit to have changed something")
	}
}

func TestSearch(t *testing.T) {
	e := fixture(t)
	hits, err := e.Search(context.Background(), "main", "needle", 10)
	if err != nil {
		t.Fatalf("search: %v", err)
	}
	if len(hits) == 0 {
		t.Fatal("no hits for a string that is present")
	}
	h := hits[0]
	if h.Path != "src/app.go" {
		t.Fatalf("path = %q", h.Path)
	}
	if h.Line == 0 {
		t.Error("line number not parsed")
	}
	if !strings.Contains(h.Text, "needle") {
		t.Fatalf("text = %q", h.Text)
	}
}

// No matches is an empty result, not an error: git grep exits 1 in that case.
func TestSearchNoMatchesIsEmpty(t *testing.T) {
	e := fixture(t)
	hits, err := e.Search(context.Background(), "main", "definitely-not-present-xyzzy", 10)
	if err != nil {
		t.Fatalf("a search with no matches should not error: %v", err)
	}
	if len(hits) != 0 {
		t.Fatalf("got %d hits, want 0", len(hits))
	}
}

// A colon in a filename must not corrupt parsing.
//
// git grep prints "<ref>:<path>:<line>:<text>", so splitting on colons attributes
// part of the path to the line number and the hit is dropped. -z terminates the
// filename with NUL, which is what makes this unambiguous.
func TestSearchFindsPathContainingColon(t *testing.T) {
	e := fixtureWith(t, map[string]string{
		"we:ird.txt": "needle in a colon path\n",
	})
	hits, err := e.Search(context.Background(), "main", "needle in a colon path", 10)
	if err != nil {
		t.Fatalf("search: %v", err)
	}
	for _, h := range hits {
		if h.Path == "we:ird.txt" {
			if h.Line != 1 {
				t.Errorf("line = %d, want 1", h.Line)
			}
			return
		}
	}
	t.Fatalf("a path containing a colon was not returned; got %+v", hits)
}

// The limit bounds the result even when many files match.
//
// git grep's --max-count is per file, so a repository with many matching files
// produces files*limit lines. Reading must stop at the limit rather than
// buffering all of it and discarding the remainder.
func TestSearchLimitIsGlobalNotPerFile(t *testing.T) {
	files := map[string]string{}
	for i := 0; i < 20; i++ {
		// Several matching lines per file, so a per-file cap alone cannot
		// produce the expected total.
		files[fmt.Sprintf("f%02d.txt", i)] = strings.Repeat("needle everywhere\n", 5)
	}
	e := fixtureWith(t, files)

	hits, err := e.Search(context.Background(), "main", "needle everywhere", 3)
	if err != nil {
		t.Fatalf("search: %v", err)
	}
	if len(hits) != 3 {
		t.Fatalf("got %d hits, want exactly 3 across %d matching files", len(hits), len(files))
	}
}

// The pattern is treated as a fixed string, so regex metacharacters match
// literally rather than being compiled.
func TestSearchIsFixedString(t *testing.T) {
	e := fixture(t)
	hits, err := e.Search(context.Background(), "main", ".*", 10)
	if err != nil {
		t.Fatalf("search: %v", err)
	}
	// If this were a regex, ".*" would match every line in the repository.
	if len(hits) > 0 {
		t.Fatalf("regex metacharacters were interpreted: got %d hits for %q", len(hits), ".*")
	}
}

func TestSearchRejectsEmptyPattern(t *testing.T) {
	e := fixture(t)
	if _, err := e.Search(context.Background(), "main", "", 10); err == nil {
		t.Fatal("an empty pattern should be rejected")
	}
}

// Refs and paths reach the git command line, so leading dashes and control
// characters must be refused before they get there.
func TestValidationRejectsOptionInjection(t *testing.T) {
	badRefs := []string{
		"",
		"--upload-pack=touch /tmp/pwned",
		"-x",
		"main\nrm -rf /",
		"a\x00b",
		strings.Repeat("x", 256),
	}
	for _, ref := range badRefs {
		if err := validateRef(ref); err == nil {
			t.Errorf("validateRef(%q) accepted an unsafe ref", ref)
		}
	}

	badPaths := []string{"-x", "--output=/tmp/x", "a\x00b", "a\nb"}
	for _, p := range badPaths {
		if err := validatePath(p); err == nil {
			t.Errorf("validatePath(%q) accepted an unsafe path", p)
		}
	}

	// Valid values must still pass.
	for _, ref := range []string{"main", "v1.0.0", "refs/heads/main", "abc123", "main^", "main~3"} {
		if err := validateRef(ref); err != nil {
			t.Errorf("validateRef(%q) rejected a valid ref: %v", ref, err)
		}
	}
}

func TestEngineRejectsInjectionEndToEnd(t *testing.T) {
	e := fixture(t)
	ctx := context.Background()

	if _, err := e.Log(ctx, LogOptions{Ref: "--upload-pack=id"}); err == nil {
		t.Error("Log accepted an option-like ref")
	}
	if _, err := e.Show(ctx, "main", "-/etc/passwd"); err == nil {
		t.Error("Show accepted an option-like path")
	}
	if _, err := e.Tree(ctx, "-x", ""); err == nil {
		t.Error("Tree accepted an option-like ref")
	}
	if _, err := e.Compare(ctx, DiffOptions{From: "-x", To: "main"}); err == nil {
		t.Error("Compare accepted an option-like ref")
	}
}

func TestClampLimit(t *testing.T) {
	cases := map[int]int{0: DefaultLimit, -5: DefaultLimit, 10: 10, MaxLimit + 1: MaxLimit, 99999: MaxLimit}
	for in, want := range cases {
		if got := clampLimit(in); got != want {
			t.Errorf("clampLimit(%d) = %d, want %d", in, got, want)
		}
	}
}

func TestIsBinary(t *testing.T) {
	if isBinary("plain text\nwith newlines\n") {
		t.Error("text misdetected as binary")
	}
	if !isBinary("has\x00nul") {
		t.Error("NUL byte not detected")
	}
}
