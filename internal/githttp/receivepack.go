package githttp

import (
	"net/http"
	"os"

	"github.com/arcbjorn/agentic-git/internal/audit"
	"github.com/arcbjorn/agentic-git/internal/gitcmd"
)

// handleReceivePack accepts a push and records what it changed.
//
// The audit capture is the same audit.Recorder the SSH server uses, so a push
// produces the same record whichever transport carried it.
func (s *Server) handleReceivePack(w http.ResponseWriter, r *http.Request) {
	if !checkContentType(w, r, receivePack) {
		return
	}
	name, path, ok := s.authorize(w, r, receivePack)
	if !ok {
		return
	}

	id, _ := s.identify(r)
	s.log.Info("receive-pack", "identity", id.Name, "repo", name, "transport", "http")

	// Unbounded on purpose: here the request body is the pack being pushed, so
	// a byte cap would be a cap on repository size. See
	// DefaultMaxRequestBuffer.
	body, err := decodeBody(r, 0)
	if err != nil {
		http.Error(w, "could not read request body", http.StatusBadRequest)
		return
	}
	defer body.Close()

	rec := &audit.Recorder{Git: s.cfg.Git, Log: s.cfg.Audit, Logger: s.log}

	// Snapshot before writing any response: if the baseline cannot be taken the
	// push must be refused, and that is only possible while the status line is
	// still unwritten.
	before, err := rec.Before(r.Context(), path)
	if err != nil {
		s.log.Error("could not snapshot refs before push", "repo", name, "err", err)
		http.Error(w, "push refused: cannot record this write", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/x-git-receive-pack-result")
	noCache(w)

	pushErr := s.cfg.Git.RunPipe(r.Context(), gitcmd.Pipe{
		Args:   []string{"receive-pack", "--stateless-rpc", "--", path},
		Stdin:  body,
		Stdout: newFlushWriter(w),
		Stderr: os.Stderr,
	})
	if pushErr != nil {
		s.log.Error("receive-pack failed", "identity", id.Name, "repo", name, "err", pushErr)
	}

	// Runs even when the push errored: receive-pack can apply some refs and
	// reject others, and a partial success still changed the repository.
	rec.After(r.Context(), path, before, audit.Meta{
		Identity: id.Name,
		Repo:     name,
		Remote:   r.RemoteAddr,
	})
}
