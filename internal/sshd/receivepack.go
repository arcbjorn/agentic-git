package sshd

import (
	"context"
	"fmt"

	"golang.org/x/crypto/ssh"

	"github.com/arcbjorn/agentic-git/internal/audit"
	"github.com/arcbjorn/agentic-git/internal/gitcmd"
)

// receivePack serves a push and records what it changed.
//
// The capture-and-diff logic lives in audit.Recorder so this transport and the
// HTTP one produce identical records. The audit entries are written after the
// push, since a push that fails changes nothing and has nothing to attribute.
func (s *Server) receivePack(ctx context.Context, ch ssh.Channel, identity, repo, path, remote string) error {
	rec := s.recorder()

	before, err := rec.Before(ctx, path)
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

	rec.After(ctx, path, before, audit.Meta{Identity: identity, Repo: repo, Remote: remote})
	return pushErr
}

func (s *Server) recorder() *audit.Recorder {
	return &audit.Recorder{Git: s.cfg.Git, Log: s.cfg.Audit, Logger: s.log}
}
