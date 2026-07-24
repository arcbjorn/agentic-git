// Package githttp serves git repositories over smart HTTP.
//
// It exists alongside the SSH server because not every client has a key: CI
// runners, containers, and anything driving git through a token are far easier
// to point at an HTTPS URL. The authorization model is deliberately identical to
// the SSH path — same identities, same grants, same audit log — so there is one
// set of rules to reason about and two ways to reach it.
//
// Only the smart protocol is implemented. The "dumb" transport serves the
// object files directly over static HTTP, which requires the server to keep
// info/refs and objects/info/packs updated and leaks the whole object database
// to anyone who can guess paths; git has preferred smart HTTP for well over a
// decade.
//
// Two routes make up the protocol:
//
//	GET  /<repo>.git/info/refs?service=git-upload-pack   advertise refs
//	POST /<repo>.git/git-upload-pack                     negotiate and send a pack
//
// with the git-receive-pack pair doing the same for writes. Both are handled by
// running the real git binary in --stateless-rpc mode, matching the SSH path's
// refusal to reimplement pack negotiation.
package githttp

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/arcbjorn/agentic-git/internal/audit"
	"github.com/arcbjorn/agentic-git/internal/authz"
	"github.com/arcbjorn/agentic-git/internal/config"
	"github.com/arcbjorn/agentic-git/internal/gitcmd"
)

// Config configures the HTTP git server.
type Config struct {
	// DataDir is the directory holding <name>.git repositories.
	DataDir string
	// Tokens maps a token digest to an identity, as loaded by api.LoadTokens.
	Tokens map[string]*authz.Identity
	// Git runs the upload-pack and receive-pack processes.
	Git *gitcmd.Runner
	// Logger receives request and authorization events.
	Logger *slog.Logger
	// AllowPush enables git-receive-pack on mirrors, mirroring the SSH server's
	// flag of the same name.
	AllowPush bool
	// IsNative reports whether a repo has no upstream. Native repos accept
	// pushes without AllowPush; the per-identity write grant still applies. A
	// nil func means nothing is native.
	IsNative func(repo string) bool
	// Audit records accepted ref updates. Required whenever writes are
	// possible.
	Audit *audit.Log
	// MaxRequestBuffer bounds a fetch negotiation request, after decompression.
	// Zero means DefaultMaxRequestBuffer. This is the analogue of git's
	// GIT_HTTP_MAX_REQUEST_BUFFER, and like it does not apply to pushes, where
	// the body is the pack itself.
	MaxRequestBuffer int64
}

// Server serves git over smart HTTP.
type Server struct {
	cfg Config
	log *slog.Logger
	mux *http.ServeMux
}

// New validates the configuration and returns a Server.
func New(cfg Config) (*Server, error) {
	if cfg.DataDir == "" {
		return nil, errors.New("githttp: data dir is required")
	}
	if cfg.Git == nil {
		cfg.Git = &gitcmd.Runner{}
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	// The same invariant the SSH server enforces: anything that can accept a
	// write needs somewhere to record it.
	if cfg.Audit == nil {
		if cfg.AllowPush {
			return nil, errors.New("githttp: AllowPush requires an audit log")
		}
		if cfg.IsNative != nil {
			return nil, errors.New("githttp: serving native repos requires an audit log")
		}
	}
	abs, err := filepath.Abs(cfg.DataDir)
	if err != nil {
		return nil, fmt.Errorf("githttp: resolve data dir: %w", err)
	}
	cfg.DataDir = abs

	s := &Server{cfg: cfg, log: cfg.Logger, mux: http.NewServeMux()}
	s.routes()
	return s, nil
}

func (s *Server) routes() {
	// {repo} matches one path segment, so a name containing a slash cannot
	// reach the handler at all. The name is still validated afterwards.
	s.mux.HandleFunc("GET /{repo}/info/refs", s.handleInfoRefs)
	s.mux.HandleFunc("POST /{repo}/git-upload-pack", s.handleUploadPack)
	s.mux.HandleFunc("POST /{repo}/git-receive-pack", s.handleReceivePack)
}

// ServeHTTP implements http.Handler.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mux.ServeHTTP(w, r)
}

// Handler returns the server as an http.Handler.
//
// Unlike the JSON API there is no timeout wrapper: a clone of a large
// repository is legitimately long-running, and http.TimeoutHandler buffers the
// entire response in memory, which would defeat streaming a multi-gigabyte
// pack.
func (s *Server) Handler() http.Handler { return s }

// service is one of the two git wire services.
type service string

const (
	uploadPack  service = "git-upload-pack"
	receivePack service = "git-receive-pack"
)

// subcommand is the git subcommand implementing the service: the wire name
// without its "git-" prefix.
func (s service) subcommand() string { return strings.TrimPrefix(string(s), "git-") }

// authorize resolves the credential and repository for a request.
//
// Failure modes are deliberately collapsed: an unknown repository, a repository
// the caller cannot see, and a repository that does not exist on disk all
// return 404, so the endpoint cannot be used to enumerate repositories. Only a
// missing or invalid credential produces 401, because a client that supplied no
// credential needs to be told to supply one.
//
// The resolved identity is returned rather than looked up again by the caller:
// a push has to record who made it, and re-deriving that from the request a
// second time both repeats the digest comparison and leaves the caller holding
// a value it has to trust is non-nil.
func (s *Server) authorize(w http.ResponseWriter, r *http.Request, svc service) (id *authz.Identity, name, path string, ok bool) {
	id, authed := s.identify(r)
	if !authed {
		// The realm prompts git to retry with credentials rather than failing
		// outright, which is what makes `git clone` prompt for a token.
		w.Header().Set("WWW-Authenticate", `Basic realm="agentic-git"`)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return nil, "", "", false
	}

	name = strings.TrimSuffix(r.PathValue("repo"), ".git")
	if err := config.ValidateName(name); err != nil {
		http.Error(w, "repository not found", http.StatusNotFound)
		return nil, "", "", false
	}

	access := id.Can(name)
	if access < authz.Read {
		s.log.Warn("denied", "identity", id.Name, "repo", name, "service", svc)
		http.Error(w, "repository not found", http.StatusNotFound)
		return nil, "", "", false
	}

	if svc == receivePack {
		if !s.cfg.AllowPush && !s.native(name) {
			s.log.Warn("push refused: server is read-only", "identity", id.Name, "repo", name)
			http.Error(w, "this server is read-only for mirrors; push is not enabled", http.StatusForbidden)
			return nil, "", "", false
		}
		if access < authz.Write {
			s.log.Warn("push denied: no write grant", "identity", id.Name, "repo", name)
			http.Error(w, "you do not have write access to this repository", http.StatusForbidden)
			return nil, "", "", false
		}
	}

	path, err := s.resolveRepo(name)
	if err != nil {
		http.Error(w, "repository not found", http.StatusNotFound)
		return nil, "", "", false
	}
	return id, name, path, true
}

// resolveRepo maps a validated name to its path and confirms containment,
// matching the SSH server's defence in depth.
func (s *Server) resolveRepo(name string) (string, error) {
	path := filepath.Join(s.cfg.DataDir, name+".git")
	resolved, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	if !strings.HasPrefix(resolved, s.cfg.DataDir+string(os.PathSeparator)) {
		return "", errors.New("path escapes the data directory")
	}
	if _, err := os.Stat(filepath.Join(resolved, "HEAD")); err != nil {
		return "", errors.New("not a repository")
	}
	return resolved, nil
}

func (s *Server) native(repo string) bool {
	return s.cfg.IsNative != nil && s.cfg.IsNative(repo)
}

// maxRequestBuffer is the limit for fetch negotiation, defaulted when unset.
func (s *Server) maxRequestBuffer() int64 {
	if s.cfg.MaxRequestBuffer > 0 {
		return s.cfg.MaxRequestBuffer
	}
	return DefaultMaxRequestBuffer
}

// handleInfoRefs advertises refs for the requested service.
//
// A request with no service parameter is a dumb-protocol client. Rather than
// falling back, it is refused: serving the dumb protocol would expose the object
// database over static paths.
func (s *Server) handleInfoRefs(w http.ResponseWriter, r *http.Request) {
	svc := service(r.URL.Query().Get("service"))
	if svc != uploadPack && svc != receivePack {
		http.Error(w, "only the smart HTTP protocol is supported", http.StatusForbidden)
		return
	}

	_, name, path, ok := s.authorize(w, r, svc)
	if !ok {
		return
	}

	w.Header().Set("Content-Type", fmt.Sprintf("application/x-%s-advertisement", svc))
	noCache(w)

	// Protocol v2 is negotiated by this header. Git has requested v2 by default
	// since 2.26, and it exists so a fetch does not have to receive every ref on
	// the server first; dropping the header silently downgrades every client.
	proto := gitcmd.ProtocolVersion(r.Header.Get("Git-Protocol"))

	// The advertisement is prefixed with a pkt-line naming the service, which
	// the CGI-style transport would otherwise add. --stateless-rpc
	// --advertise-refs produces the body only.
	//
	// In v2 the service line is still sent, but git emits the version line and
	// capability list itself, so nothing else changes here.
	if err := writePktLine(w, "# service="+string(svc)+"\n"); err != nil {
		return
	}
	if _, err := w.Write([]byte("0000")); err != nil {
		return
	}

	err := s.cfg.Git.RunPipe(r.Context(), gitcmd.Pipe{
		Args:     []string{svc.subcommand(), "--stateless-rpc", "--advertise-refs", "--", path},
		Stdout:   w,
		Stderr:   os.Stderr,
		Protocol: proto,
	})
	if err != nil {
		// The header is already written, so the response cannot become an error
		// status; log it and let the client see a truncated advertisement.
		s.log.Error("advertise refs failed", "repo", name, "service", svc, "err", err)
	}
}

// handleUploadPack streams a fetch or clone.
func (s *Server) handleUploadPack(w http.ResponseWriter, r *http.Request) {
	if !checkContentType(w, r, uploadPack) {
		return
	}
	_, name, path, ok := s.authorize(w, r, uploadPack)
	if !ok {
		return
	}
	s.log.Info("upload-pack", "repo", name, "transport", "http")

	// Fetch negotiation is bounded: the body is a want/have list the client can
	// pad for free.
	max := s.maxRequestBuffer()

	// Reject on the declared length first. Once the response header is written
	// the status is fixed, so a body that only reveals its size mid-stream can
	// no longer produce a 413 -- the client would see a 200 carrying a
	// truncated conversation instead. ContentLength is a hint, so the reader
	// below still enforces the limit for chunked or misdeclared bodies.
	if r.ContentLength > max {
		http.Error(w, "request body exceeds the maximum size", http.StatusRequestEntityTooLarge)
		return
	}

	body, err := decodeBody(r, max)
	if err != nil {
		http.Error(w, "could not read request body", http.StatusBadRequest)
		return
	}
	defer body.Close()

	w.Header().Set("Content-Type", "application/x-git-upload-pack-result")
	noCache(w)

	if err := s.cfg.Git.RunPipe(r.Context(), gitcmd.Pipe{
		Args:     []string{"upload-pack", "--stateless-rpc", "--", path},
		Stdin:    body,
		Stdout:   newFlushWriter(w),
		Stderr:   os.Stderr,
		Protocol: gitcmd.ProtocolVersion(r.Header.Get("Git-Protocol")),
	}); err != nil {
		s.log.Error("upload-pack failed", "repo", name, "err", err)
	}
}

// checkContentType rejects a request body that is not the expected git RPC.
//
// git-http-backend enforces this, and it is a cheap CSRF defence: a browser
// form can only send a handful of content types, none of which match
// application/x-git-*-request. Without the check, a page could aim a
// cross-origin POST at this endpoint using the victim's cached credentials.
func checkContentType(w http.ResponseWriter, r *http.Request, svc service) bool {
	want := fmt.Sprintf("application/x-%s-request", svc)
	// The header may carry parameters (charset, etc.), so compare the media
	// type rather than the raw value.
	got := r.Header.Get("Content-Type")
	if i := strings.IndexByte(got, ';'); i >= 0 {
		got = got[:i]
	}
	if strings.TrimSpace(got) != want {
		http.Error(w, "unsupported content type", http.StatusUnsupportedMediaType)
		return false
	}
	return true
}

// noCache marks a response uncacheable.
//
// Ref advertisements and pack results are request-specific; a proxy caching one
// would hand a stale ref set to the next client.
func noCache(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-cache, max-age=0, must-revalidate")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("Expires", "Fri, 01 Jan 1980 00:00:00 GMT")
}
