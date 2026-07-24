package sshd

import (
	"context"
	"fmt"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/arcbjorn/agentic-git/internal/audit"
	"github.com/arcbjorn/agentic-git/internal/gitcmd"
)

// receivePack serves a push and records what it changed.
//
// git-receive-pack does not report the refs it moved to its parent process, so
// the change set is captured by snapshotting every ref before and after and
// diffing the two. The alternative — installing an update hook in each mirror —
// would mean writing executable files into repositories this program otherwise
// only ever reads, and a hook that fails to install silently produces
// unaudited writes. Diffing cannot silently skip a ref.
//
// The audit record is written after the push succeeds. A push that fails
// changes nothing, so there is nothing to attribute.
func (s *Server) receivePack(ctx context.Context, ch ssh.Channel, identity, repo, path, remote string) error {
	before, err := s.snapshotRefs(ctx, path)
	if err != nil {
		// Without a baseline the write cannot be attributed, and an unaudited
		// write is exactly what this phase exists to prevent. Refuse it.
		return fmt.Errorf("could not snapshot refs before push: %w", err)
	}

	pushErr := s.cfg.Git.RunPipe(ctx, gitcmd.Pipe{
		Args:   []string{"receive-pack", "--", path},
		Stdin:  ch,
		Stdout: ch,
		Stderr: ch.Stderr(),
	})

	// Diff regardless of the push's exit status: receive-pack can apply some
	// refs and reject others, and a partial success still changed the
	// repository.
	after, snapErr := s.snapshotRefs(ctx, path)
	if snapErr != nil {
		s.log.Error("could not snapshot refs after push; changes are unaudited",
			"identity", identity, "repo", repo, "err", snapErr)
		return pushErr
	}

	s.recordChanges(ctx, identity, repo, path, remote, before, after)
	return pushErr
}

// snapshotRefs returns a map of ref name to SHA for every ref in the repository.
func (s *Server) snapshotRefs(ctx context.Context, path string) (map[string]string, error) {
	res, err := s.cfg.Git.Run(ctx, path, "for-each-ref", "--format=%(refname) %(objectname)")
	if err != nil {
		return nil, err
	}
	refs := map[string]string{}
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

// recordChanges writes an audit event for every ref that differs.
func (s *Server) recordChanges(ctx context.Context, identity, repo, path, remote string, before, after map[string]string) {
	// Updated and created refs.
	for name, newSHA := range after {
		oldSHA, existed := before[name]
		if existed && oldSHA == newSHA {
			continue
		}
		if !existed {
			oldSHA = audit.ZeroSHA
		}
		s.emit(ctx, identity, repo, path, remote, name, oldSHA, newSHA)
	}
	// Deleted refs.
	for name, oldSHA := range before {
		if _, stillThere := after[name]; !stillThere {
			s.emit(ctx, identity, repo, path, remote, name, oldSHA, audit.ZeroSHA)
		}
	}
}

// emit classifies one ref change and appends it to the audit log.
func (s *Server) emit(ctx context.Context, identity, repo, path, remote, ref, oldSHA, newSHA string) {
	fastForward := true
	if oldSHA != audit.ZeroSHA && newSHA != audit.ZeroSHA {
		fastForward = s.isAncestor(ctx, path, oldSHA, newSHA)
	}
	kind := audit.ClassifyKind(oldSHA, newSHA, fastForward)

	event := audit.Event{
		Identity: identity,
		Repo:     repo,
		Ref:      ref,
		OldSHA:   oldSHA,
		NewSHA:   newSHA,
		Kind:     kind,
		Remote:   remote,
	}

	// A force-push discards history; surface it at warn level so it is visible
	// in the journal without reading the audit log.
	if kind == audit.KindForce || kind == audit.KindDelete {
		s.log.Warn("ref history rewritten",
			"identity", identity, "repo", repo, "ref", ref,
			"kind", kind, "old", shortSHA(oldSHA), "new", shortSHA(newSHA))
	} else {
		s.log.Info("ref updated",
			"identity", identity, "repo", repo, "ref", ref,
			"kind", kind, "old", shortSHA(oldSHA), "new", shortSHA(newSHA))
	}

	if s.cfg.Audit == nil {
		return
	}
	if err := s.cfg.Audit.Record(event); err != nil {
		// The write already happened; losing the record is bad but silently
		// losing it would be worse.
		s.log.Error("could not write audit record",
			"identity", identity, "repo", repo, "ref", ref, "err", err)
	}
}

// isAncestor reports whether oldSHA is an ancestor of newSHA, i.e. whether the
// update is a fast-forward. A git error is treated as "not a fast-forward":
// classifying an unknown as the more serious kind keeps the log honest.
func (s *Server) isAncestor(ctx context.Context, path, oldSHA, newSHA string) bool {
	_, err := s.cfg.Git.Run(ctx, path, "merge-base", "--is-ancestor", oldSHA, newSHA)
	return err == nil
}

func shortSHA(sha string) string {
	// The all-zero SHA means the ref did not exist. Abbreviating it to
	// 00000000 reads like a real commit in the logs, so name it instead.
	if sha == audit.ZeroSHA {
		return "(none)"
	}
	if len(sha) > 8 {
		return sha[:8]
	}
	return sha
}
