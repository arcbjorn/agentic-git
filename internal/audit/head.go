package audit

import (
	"context"
	"strings"
)

// AdoptHead points a repository's HEAD at an existing branch when it currently
// dangles.
//
// A freshly created bare repo has HEAD set to whatever git's init.defaultBranch
// happened to be — often "master" — while the first push may create "main".
// HEAD then references a branch that does not exist, and every subsequent clone
// succeeds but checks out nothing, with only a warning. Adopting the first
// branch that actually arrives is what a hosting service does, and it makes the
// common case (init, then push) behave the way anyone would expect.
//
// It only ever moves a HEAD that is already broken: if HEAD resolves to a real
// branch, this does nothing, so it cannot change the default branch of a
// repository that has one.
func (r *Recorder) AdoptHead(ctx context.Context, path string, after Snapshot) {
	if len(after) == 0 {
		return
	}
	// A resolvable HEAD is left alone.
	if _, err := r.Git.Run(ctx, path, "rev-parse", "--verify", "--quiet", "HEAD"); err == nil {
		return
	}

	target := preferredBranch(after)
	if target == "" {
		return
	}
	if _, err := r.Git.Run(ctx, path, "symbolic-ref", "HEAD", target); err != nil {
		r.logger().Warn("could not point HEAD at a pushed branch", "path", path, "ref", target, "err", err)
		return
	}
	r.logger().Info("adopted default branch", "ref", strings.TrimPrefix(target, "refs/heads/"))
}

// preferredBranch picks which branch HEAD should adopt.
//
// main and master win when present so the result matches what the pusher almost
// certainly means; otherwise any branch beats leaving HEAD dangling. Map
// iteration is unordered, so the fallback is chosen deterministically by name to
// avoid a repository whose default branch depends on hash ordering.
func preferredBranch(refs Snapshot) string {
	const prefix = "refs/heads/"
	var fallback string
	for name := range refs {
		if !strings.HasPrefix(name, prefix) {
			continue
		}
		switch strings.TrimPrefix(name, prefix) {
		case "main", "master":
			return name
		}
		if fallback == "" || name < fallback {
			fallback = name
		}
	}
	return fallback
}
