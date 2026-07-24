package audit

import (
	"context"
	"log/slog"
	"strings"

	"github.com/arcbjorn/agentic-git/internal/gitcmd"
)

// Recorder captures what a push changed and writes it to the log.
//
// It lives here, rather than in a transport, because SSH and HTTP must produce
// identical records: an audit trail whose contents depend on which port the
// client used is not one you can reason about. Both transports wrap a push with
// Before and After.
//
// git-receive-pack does not report the refs it moved to its parent process, so
// the change set is captured by snapshotting every ref before and after and
// diffing the two. The alternative — installing an update hook in each
// repository — would mean writing executable files into repositories this
// program otherwise only ever reads, and a hook that fails to install silently
// produces unaudited writes. Diffing cannot silently skip a ref.
type Recorder struct {
	Git *gitcmd.Runner
	Log *Log
	// Logger receives a line per ref change, so force-pushes are visible in the
	// journal without reading the audit log.
	Logger *slog.Logger
}

// Snapshot is the ref state of a repository at a point in time.
type Snapshot map[string]string

// Before captures the ref state prior to a push.
//
// A failure here should abort the push: without a baseline the write cannot be
// attributed, and an unaudited write is what the audit log exists to prevent.
func (r *Recorder) Before(ctx context.Context, path string) (Snapshot, error) {
	return r.snapshot(ctx, path)
}

// After captures the ref state afterwards and records every difference.
//
// It is called regardless of the push's exit status: receive-pack can apply
// some refs and reject others, and a partial success still changed the
// repository.
func (r *Recorder) After(ctx context.Context, path string, before Snapshot, meta Meta) {
	after, err := r.snapshot(ctx, path)
	if err != nil {
		r.logger().Error("could not snapshot refs after push; changes are unaudited",
			"identity", meta.Identity, "repo", meta.Repo, "err", err)
		return
	}
	r.record(ctx, path, meta, before, after)

	// Recording the write is the priority, so this runs afterwards: a repo
	// whose HEAD dangles is a usability problem, an unrecorded write is not
	// recoverable.
	if len(before) == 0 {
		r.AdoptHead(ctx, path, after)
	}
}

// Meta identifies who performed a push and from where.
type Meta struct {
	Identity string
	Repo     string
	Remote   string
}

func (r *Recorder) logger() *slog.Logger {
	if r.Logger != nil {
		return r.Logger
	}
	return slog.Default()
}

// snapshot returns a map of ref name to SHA for every ref in the repository.
func (r *Recorder) snapshot(ctx context.Context, path string) (Snapshot, error) {
	res, err := r.Git.Run(ctx, path, "for-each-ref", "--format=%(refname) %(objectname)")
	if err != nil {
		return nil, err
	}
	refs := Snapshot{}
	for _, line := range strings.Split(res.Stdout, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		name, sha, ok := strings.Cut(line, " ")
		if !ok {
			continue
		}
		refs[name] = sha
	}
	return refs, nil
}

// record writes an audit event for every ref that differs.
func (r *Recorder) record(ctx context.Context, path string, meta Meta, before, after Snapshot) {
	// Updated and created refs.
	for name, newSHA := range after {
		oldSHA, existed := before[name]
		if existed && oldSHA == newSHA {
			continue
		}
		if !existed {
			oldSHA = ZeroSHA
		}
		r.emit(ctx, path, meta, name, oldSHA, newSHA)
	}
	// Deleted refs.
	for name, oldSHA := range before {
		if _, stillThere := after[name]; !stillThere {
			r.emit(ctx, path, meta, name, oldSHA, ZeroSHA)
		}
	}
}

// emit classifies one ref change and appends it to the log.
func (r *Recorder) emit(ctx context.Context, path string, meta Meta, ref, oldSHA, newSHA string) {
	fastForward := true
	if oldSHA != ZeroSHA && newSHA != ZeroSHA {
		fastForward = r.isAncestor(ctx, path, oldSHA, newSHA)
	}
	kind := ClassifyKind(oldSHA, newSHA, fastForward)

	// A force-push discards history; surface it at warn level.
	logFn := r.logger().Info
	msg := "ref updated"
	if kind == KindForce || kind == KindDelete {
		logFn = r.logger().Warn
		msg = "ref history rewritten"
	}
	logFn(msg,
		"identity", meta.Identity, "repo", meta.Repo, "ref", ref,
		"kind", kind, "old", ShortSHA(oldSHA), "new", ShortSHA(newSHA))

	if r.Log == nil {
		return
	}
	err := r.Log.Record(Event{
		Identity: meta.Identity,
		Repo:     meta.Repo,
		Ref:      ref,
		OldSHA:   oldSHA,
		NewSHA:   newSHA,
		Kind:     kind,
		Remote:   meta.Remote,
	})
	if err != nil {
		// The write already happened; losing the record is bad but silently
		// losing it would be worse.
		r.logger().Error("could not write audit record",
			"identity", meta.Identity, "repo", meta.Repo, "ref", ref, "err", err)
	}
}

// isAncestor reports whether oldSHA is an ancestor of newSHA, i.e. whether the
// update is a fast-forward. A git error is treated as "not a fast-forward":
// classifying an unknown as the more serious kind keeps the log honest.
func (r *Recorder) isAncestor(ctx context.Context, path, oldSHA, newSHA string) bool {
	_, err := r.Git.Run(ctx, path, "merge-base", "--is-ancestor", oldSHA, newSHA)
	return err == nil
}

// ShortSHA abbreviates a SHA for log output.
func ShortSHA(sha string) string {
	// The all-zero SHA means the ref did not exist. Abbreviating it to
	// 00000000 reads like a real commit in the logs, so name it instead.
	if sha == ZeroSHA {
		return "(none)"
	}
	if len(sha) > 8 {
		return sha[:8]
	}
	return sha
}
