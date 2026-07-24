// Package mirror keeps local bare clones in sync with their upstreams.
//
// The unit of work is one repository: clone it if absent, otherwise fetch and
// prune, then verify the result is actually usable. "git exited 0" is treated
// as necessary but not sufficient — a mirror that fetched successfully but has
// no resolvable HEAD is not a mirror you can restore from.
package mirror

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/arcbjorn/agentic-git/internal/config"
	"github.com/arcbjorn/agentic-git/internal/gitcmd"
)

// Mirrorer syncs repositories described by a Config.
type Mirrorer struct {
	cfg *config.Config
	git *gitcmd.Runner
	log *slog.Logger
}

// New builds a Mirrorer. A nil logger falls back to slog.Default.
func New(cfg *config.Config, git *gitcmd.Runner, log *slog.Logger) *Mirrorer {
	if log == nil {
		log = slog.Default()
	}
	return &Mirrorer{cfg: cfg, git: git, log: log}
}

// Report describes the outcome of syncing one repository.
type Report struct {
	Name string
	// Created is true when this run made the initial clone.
	Created bool
	// Skipped is true when there was nothing to sync, which is the normal
	// outcome for a native repo. It is distinct from a successful sync: no
	// network call happened and the freshness clock should not be reset.
	Skipped bool
	// HeadSHA is the commit HEAD resolved to after the sync.
	HeadSHA string
	// Refs is the number of refs present after the sync.
	Refs int
	// SizeBytes is the on-disk size of the object store.
	SizeBytes int64
	// Duration is how long the sync took.
	Duration time.Duration
	// Err is non-nil if the sync or its verification failed.
	Err error
}

// OK reports whether the repository is currently in a good state.
func (r Report) OK() bool { return r.Err == nil }

// SyncAll mirrors every configured repository.
//
// One repository failing does not stop the others: a single unreachable
// upstream must not prevent the rest of the mirror set from refreshing. The
// returned error is non-nil if any repository failed, but every report is
// always populated.
func (m *Mirrorer) SyncAll(ctx context.Context) ([]Report, error) {
	reports := make([]Report, 0, len(m.cfg.Repos))
	var failed int

	for _, repo := range m.cfg.Repos {
		if err := ctx.Err(); err != nil {
			return reports, err
		}
		rep := m.Sync(ctx, repo)
		if !rep.OK() {
			failed++
		}
		reports = append(reports, rep)
	}

	if failed > 0 {
		return reports, fmt.Errorf("%d of %d repositories failed to sync", failed, len(m.cfg.Repos))
	}
	return reports, nil
}

// Sync mirrors a single repository and verifies the result.
func (m *Mirrorer) Sync(ctx context.Context, repo config.Repo) Report {
	start := time.Now()
	rep := Report{Name: repo.Name}
	path := m.cfg.Path(repo.Name)
	log := m.log.With("repo", repo.Name)

	// A native repo has no upstream to fetch from, and this server holds its
	// only copy. Returning early is not just an optimisation: `git remote
	// update` on it would be an error, and any fallback to re-cloning would
	// destroy history that exists nowhere else.
	if repo.Native() {
		rep.Skipped = true
		rep.Duration = time.Since(start)
		return rep
	}

	exists, err := isBareRepo(path)
	if err != nil {
		rep.Err = err
		rep.Duration = time.Since(start)
		return rep
	}

	if exists {
		log.Info("updating mirror")
		// --prune makes the local copy match the remote exactly, including
		// deletions. Without it a branch deleted upstream lingers forever and
		// the mirror slowly diverges from the thing it is meant to reproduce.
		if _, err := m.git.Run(ctx, path, "remote", "update", "--prune"); err != nil {
			rep.Err = fmt.Errorf("update: %w", err)
			rep.Duration = time.Since(start)
			return rep
		}
	} else {
		log.Info("creating mirror", "source", repo.Source)
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			rep.Err = fmt.Errorf("create data dir: %w", err)
			rep.Duration = time.Since(start)
			return rep
		}
		// `--` terminates option parsing so a source or path beginning with a
		// dash cannot be read as a flag.
		if _, err := m.git.Run(ctx, "", "clone", "--mirror", "--", repo.Source, path); err != nil {
			// Leave nothing half-built: a partial directory would be detected
			// as "exists" next run and never re-cloned.
			os.RemoveAll(path)
			rep.Err = fmt.Errorf("clone: %w", err)
			rep.Duration = time.Since(start)
			return rep
		}
		rep.Created = true
	}

	if err := m.verify(ctx, path, &rep); err != nil {
		rep.Err = err
		rep.Duration = time.Since(start)
		return rep
	}

	rep.Duration = time.Since(start)
	log.Info("mirror ok",
		"head", shortSHA(rep.HeadSHA),
		"refs", rep.Refs,
		"size", rep.SizeBytes,
		"took", rep.Duration.Round(time.Millisecond))
	return rep
}

// Init creates an empty bare repository for a native repo.
//
// It refuses to touch a repo that has an upstream: those are created by Sync as
// a mirror clone, and initialising one by hand would produce an empty
// repository that the next sync then has to reconcile.
//
// Creating an existing repository is an error rather than a no-op. `init` on a
// repo that already holds commits is almost always a typo'd name, and the
// alternative reading -- "make sure this exists" -- is what verify is for.
func (m *Mirrorer) Init(ctx context.Context, name string) error {
	repo, ok := m.cfg.Lookup(name)
	if !ok {
		return fmt.Errorf("repo %q is not in the config", name)
	}
	if !repo.Native() {
		return fmt.Errorf("repo %q mirrors %s; run `agentic-git mirror` to create it", name, repo.Source)
	}

	path := m.cfg.Path(name)
	exists, err := isBareRepo(path)
	if err != nil {
		return err
	}
	if exists {
		return fmt.Errorf("repo %q already exists at %s", name, path)
	}

	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return fmt.Errorf("create data dir: %w", err)
	}
	// --shared=false keeps the permissions the service user's umask gives it;
	// the directory is already restricted to that user.
	if _, err := m.git.Run(ctx, "", "init", "--bare", "--quiet", "--", path); err != nil {
		// Leave nothing half-built, matching the clone path.
		os.RemoveAll(path)
		return fmt.Errorf("init: %w", err)
	}
	m.log.Info("created native repo", "repo", name, "path", path)
	return nil
}

// Verify checks an existing repository without touching the network.
//
// This is what makes "the backup is fine" a claim rather than an assumption:
// it is runnable at any time, independently of whether a sync just happened.
func (m *Mirrorer) Verify(ctx context.Context, name string) Report {
	rep := Report{Name: name}
	path := m.cfg.Path(name)

	exists, err := isBareRepo(path)
	if err != nil {
		rep.Err = err
		return rep
	}
	if !exists {
		repo, known := m.cfg.Lookup(name)
		if known && repo.Native() {
			rep.Err = fmt.Errorf("no repository at %s (run: agentic-git init %s)", path, name)
		} else {
			rep.Err = fmt.Errorf("no mirror at %s", path)
		}
		return rep
	}

	// An empty native repo is a legitimate state: it has been created but not
	// yet pushed to. Demanding a resolvable HEAD would report a brand new
	// repository as broken. Its object database is still checked below.
	repo, known := m.cfg.Lookup(name)
	if known && repo.Native() {
		if err := m.verifyAllowingEmpty(ctx, path, &rep); err != nil {
			rep.Err = err
		}
		return rep
	}

	if err := m.verify(ctx, path, &rep); err != nil {
		rep.Err = err
	}
	return rep
}

// verifyAllowingEmpty checks integrity without requiring any commits, for a
// native repo that may not have been pushed to yet.
func (m *Mirrorer) verifyAllowingEmpty(ctx context.Context, path string, rep *Report) error {
	if _, err := m.git.Run(ctx, path, "fsck", "--connectivity-only", "--no-progress"); err != nil {
		return fmt.Errorf("integrity check failed: %w", err)
	}
	// No refs means empty, not broken; record it and stop.
	refs, err := m.git.Run(ctx, path, "show-ref")
	if err != nil || strings.TrimSpace(refs.Stdout) == "" {
		return nil
	}
	rep.Refs = countLines(refs.Stdout)

	// HEAD may point at an unborn branch even when other refs exist, so a
	// failure to resolve it is not an error here.
	if head, err := m.git.Run(ctx, path, "rev-parse", "HEAD"); err == nil {
		rep.HeadSHA = strings.TrimSpace(head.Stdout)
	}
	if size, err := m.git.Run(ctx, path, "count-objects", "-v"); err == nil {
		rep.SizeBytes = parseSizePack(size.Stdout)
	}
	return nil
}

// verify populates rep with observed state and fails if the repository is not
// usable. Each check answers a distinct question:
//
//   - fsck: is the object database internally consistent?
//   - HEAD: does the default branch resolve to a real commit?
//   - refs: are there any refs at all?
//
// A mirror can pass "git exited 0" and still fail every one of these.
func (m *Mirrorer) verify(ctx context.Context, path string, rep *Report) error {
	// --connectivity-only keeps this fast enough to run on every sync; a full
	// object checksum on a large repo is minutes, not seconds.
	if _, err := m.git.Run(ctx, path, "fsck", "--connectivity-only", "--no-progress"); err != nil {
		return fmt.Errorf("integrity check failed: %w", err)
	}

	head, err := m.git.Run(ctx, path, "rev-parse", "HEAD")
	if err != nil {
		return fmt.Errorf("HEAD does not resolve (mirror is unusable): %w", err)
	}
	rep.HeadSHA = strings.TrimSpace(head.Stdout)

	// No --head: that flag adds HEAD to the listing, which is a symbolic pointer
	// at one of the refs below rather than a ref of its own. Counting it would
	// report one more ref than the repository has, and would disagree with the
	// count a native repo reports for identical contents.
	refs, err := m.git.Run(ctx, path, "show-ref")
	if err != nil {
		return fmt.Errorf("no refs found: %w", err)
	}
	rep.Refs = countLines(refs.Stdout)
	if rep.Refs == 0 {
		return errors.New("mirror contains no refs")
	}

	if size, err := m.git.Run(ctx, path, "count-objects", "-v"); err == nil {
		rep.SizeBytes = parseSizePack(size.Stdout)
	}
	return nil
}

// isBareRepo reports whether path is an existing bare repository.
//
// A directory that exists but is not a repository is an error rather than
// "absent": silently re-cloning over it could destroy unrelated data.
func isBareRepo(path string) (bool, error) {
	info, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("stat %s: %w", path, err)
	}
	if !info.IsDir() {
		return false, fmt.Errorf("%s exists and is not a directory", path)
	}
	// HEAD is present in every git repository, bare or not.
	if _, err := os.Stat(filepath.Join(path, "HEAD")); err != nil {
		return false, fmt.Errorf("%s exists but is not a git repository", path)
	}
	return true, nil
}

// countLines counts non-empty lines in command output.
//
// strings.Split on an empty string yields one empty element, so counting its
// result reports 1 for output containing nothing. That makes an "is it zero"
// check silently unreachable, which is why this counts what is actually there.
func countLines(out string) int {
	n := 0
	for _, line := range strings.Split(out, "\n") {
		if strings.TrimSpace(line) != "" {
			n++
		}
	}
	return n
}

// parseSizePack extracts "size-pack: <kib>" from `git count-objects -v`.
func parseSizePack(out string) int64 {
	for _, line := range strings.Split(out, "\n") {
		if rest, ok := strings.CutPrefix(line, "size-pack:"); ok {
			kib, err := strconv.ParseInt(strings.TrimSpace(rest), 10, 64)
			if err != nil {
				return 0
			}
			return kib * 1024
		}
	}
	return 0
}

func shortSHA(sha string) string {
	if len(sha) > 8 {
		return sha[:8]
	}
	return sha
}
