package gitcmd

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
)

// Source reads files from a git remote at a specific ref.
//
// It exists for consumers that treat a repository as a versioned configuration
// source rather than something to check out: a control plane reading desired
// state, a deployment tool reading manifests. The distinction matters because a
// working tree is a liability for that job. Checking out arbitrary repository
// content means honouring whatever is in it — symlinks, .gitattributes filters,
// hooks — none of which a configuration reader wants. Reading blobs straight out
// of the object database avoids all of it.
//
// The mirror is bare and local. Every read resolves against a commit that was
// fetched explicitly, so a ref moving mid-read cannot make one read observe two
// different revisions.
type Source struct {
	// Dir is the local bare mirror. It is created on first Sync.
	Dir string
	// Remote is the upstream URL.
	Remote string
	// Ref is the branch or tag to track, for example "main" or "refs/heads/main".
	Ref string

	git *Runner
}

// NewSource prepares a source. The runner carries the exec hardening and the
// SSH identity, if any.
func NewSource(git *Runner, dir, remote, ref string) *Source {
	return &Source{Dir: dir, Remote: remote, Ref: ref, git: git}
}

// runner returns the configured runner, or a default one.
func (s *Source) runner() *Runner {
	if s.git != nil {
		return s.git
	}
	return &Runner{}
}

// qualifiedRef expands a bare branch name to a full ref.
//
// A caller writing "main" means the branch, and resolving that against a mirror
// where a tag of the same name also exists would otherwise be ambiguous.
func (s *Source) qualifiedRef() string {
	if s.Ref == "" {
		return "refs/heads/main"
	}
	if strings.HasPrefix(s.Ref, "refs/") {
		return s.Ref
	}
	return "refs/heads/" + s.Ref
}

// Sync fetches the tracked ref and reports the commit it now points at.
//
// The fetch is a mirror fetch into a bare repository, so nothing is checked out
// and no working tree is written. Returning the resolved commit is what lets a
// caller notice that nothing changed and skip work.
func (s *Source) Sync(ctx context.Context) (string, error) {
	if s.Dir == "" || !filepath.IsAbs(s.Dir) {
		return "", fmt.Errorf("git source needs an absolute mirror directory")
	}
	if s.Remote == "" {
		return "", fmt.Errorf("git source needs a remote")
	}
	git := s.runner()

	// init is idempotent: on an existing mirror it leaves the objects alone.
	if _, err := git.Run(ctx, "", "init", "--quiet", "--bare", s.Dir); err != nil {
		return "", fmt.Errorf("init git mirror: %w", err)
	}
	ref := s.qualifiedRef()
	// Fetch into a local ref namespace of our own rather than trusting the
	// remote's layout, and force it so a rewritten upstream history still
	// converges instead of failing forever.
	spec := fmt.Sprintf("+%s:%s", ref, ref)
	args := []string{"fetch", "--prune", "--no-tags"}
	if !s.hasHistory(ctx, ref) {
		args = append(args, "--depth=1")
	}
	if _, err := git.Run(ctx, s.Dir, append(args, s.Remote, spec)...); err != nil {
		return "", fmt.Errorf("fetch %s: %w", ref, err)
	}
	return s.Resolve(ctx, ref)
}

// hasHistory reports whether the mirror has more than the newest commit. A new one does not need
// more. But when somebody fetched the rest, a fetch with a depth would cut it off again, and
// whoever reads the mirror would see a repository with one commit.
func (s *Source) hasHistory(ctx context.Context, ref string) bool {
	if _, err := s.Resolve(ctx, ref); err != nil {
		return false // nothing was fetched yet
	}
	shallow, err := s.runner().Run(ctx, s.Dir, "rev-parse", "--is-shallow-repository")
	return err == nil && strings.TrimSpace(shallow.Stdout) == "false"
}

// Resolve reports the commit a ref points at in the local mirror.
func (s *Source) Resolve(ctx context.Context, ref string) (string, error) {
	if ref == "" {
		ref = s.qualifiedRef()
	}
	res, err := s.runner().Run(ctx, s.Dir, "rev-parse", "--verify", ref+"^{commit}")
	if err != nil {
		return "", fmt.Errorf("resolve %s: %w", ref, err)
	}
	commit := strings.TrimSpace(res.Stdout)
	if commit == "" {
		return "", fmt.Errorf("resolve %s: empty result", ref)
	}
	return commit, nil
}

// ReadFile returns the contents of one path at a commit.
//
// The commit is named explicitly rather than taken from a ref, so a caller that
// reads several files sees one consistent revision even if the branch moves in
// between.
func (s *Source) ReadFile(ctx context.Context, commit, path string) ([]byte, error) {
	if commit == "" {
		return nil, fmt.Errorf("read %s: no commit given", path)
	}
	if err := validPath(path); err != nil {
		return nil, err
	}
	// <commit>:<path> addresses the blob directly in the object database.
	res, err := s.runner().Run(ctx, s.Dir, "cat-file", "blob", commit+":"+path)
	if err != nil {
		return nil, fmt.Errorf("read %s at %s: %w", path, shortCommit(commit), err)
	}
	return []byte(res.Stdout), nil
}

// ListFiles returns the paths under a directory at a commit.
//
// dir may be empty for the repository root. Only blobs are returned; trees are
// omitted, because a caller asking for configuration files does not want to
// distinguish them itself.
func (s *Source) ListFiles(ctx context.Context, commit, dir string) ([]string, error) {
	if commit == "" {
		return nil, fmt.Errorf("list: no commit given")
	}
	args := []string{"ls-tree", "-r", "--name-only", "--full-tree", commit}
	if dir != "" {
		if err := validPath(dir); err != nil {
			return nil, err
		}
		args = append(args, "--", dir)
	}
	res, err := s.runner().Run(ctx, s.Dir, args...)
	if err != nil {
		return nil, fmt.Errorf("list %q at %s: %w", dir, shortCommit(commit), err)
	}
	if strings.TrimSpace(res.Stdout) == "" {
		return nil, nil
	}
	return strings.Split(res.Stdout, "\n"), nil
}

// CommitMessage returns the subject line of a commit, for attributing a change
// to whoever made it.
func (s *Source) CommitMessage(ctx context.Context, commit string) (string, error) {
	if commit == "" {
		return "", fmt.Errorf("no commit given")
	}
	res, err := s.runner().Run(ctx, s.Dir, "log", "-1", "--format=%s", commit)
	if err != nil {
		return "", fmt.Errorf("read message at %s: %w", shortCommit(commit), err)
	}
	return strings.TrimSpace(res.Stdout), nil
}

// validPath rejects paths that try to escape the repository or address git's own
// metadata.
//
// Arguments never reach a shell, so this is not about injection. It is about a
// repository naming ".." or ".git/config" and a caller reading something it did
// not mean to.
func validPath(path string) error {
	if path == "" {
		return fmt.Errorf("empty repository path")
	}
	if filepath.IsAbs(path) {
		return fmt.Errorf("repository path %q must be relative", path)
	}
	clean := filepath.ToSlash(filepath.Clean(path))
	if clean == ".." || strings.HasPrefix(clean, "../") {
		return fmt.Errorf("repository path %q escapes the repository", path)
	}
	for _, element := range strings.Split(clean, "/") {
		if element == ".git" {
			return fmt.Errorf("repository path %q addresses git metadata", path)
		}
	}
	return nil
}

func shortCommit(commit string) string {
	if len(commit) > 8 {
		return commit[:8]
	}
	return commit
}
