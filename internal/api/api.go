// Package api exposes the query engine over HTTP as JSON.
//
// This is the interface an agent actually uses. The design constraints come
// from the consumer being a language model rather than a browser:
//
//   - Every response is JSON, including errors. An agent should never have to
//     distinguish a JSON body from an HTML error page.
//   - Results are bounded by the query layer, so no endpoint can return an
//     unbounded blob.
//   - Authorization reuses the same identity model as SSH: a token maps to an
//     authz.Identity, and repository scope is enforced per request. An agent
//     that cannot clone a repository cannot read it here either.
//
// The listener is intended for the tailnet or loopback. There is no TLS here:
// terminating it belongs to the network layer, and a half-configured TLS
// listener is worse than an honest plaintext one on a trusted interface.
package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/arcbjorn/agentic-git/internal/authz"
	"github.com/arcbjorn/agentic-git/internal/config"
	"github.com/arcbjorn/agentic-git/internal/query"
	"github.com/arcbjorn/agentic-git/internal/store"
	"github.com/arcbjorn/agentic-git/pkg/gitcmd"
)

// Config configures the API server.
type Config struct {
	// DataDir holds the bare mirrors.
	DataDir string
	// Tokens maps a token's SHA-256 hex digest to the identity it
	// authenticates — never the plaintext token, so the file on disk is not a
	// set of working credentials. Tokens exist because HTTP clients cannot
	// present an SSH key, but they resolve to the same identities and the same
	// repository scopes as the SSH path.
	Tokens map[string]*authz.Identity
	// Git runs the read-only git commands.
	Git *gitcmd.Runner
	// Store supplies mirror freshness for the status endpoint.
	Store *store.Store
	// Repos is the configured mirror set, used to list what exists.
	Repos *config.Config
	// Logger receives request logs.
	Logger *slog.Logger
}

// Server serves the read API.
type Server struct {
	cfg Config
	log *slog.Logger
	mux *http.ServeMux
}

// New builds the API server and its routes.
func New(cfg Config) (*Server, error) {
	if cfg.DataDir == "" {
		return nil, errors.New("api: data dir is required")
	}
	if cfg.Git == nil {
		cfg.Git = &gitcmd.Runner{}
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	abs, err := filepath.Abs(cfg.DataDir)
	if err != nil {
		return nil, fmt.Errorf("api: resolve data dir: %w", err)
	}
	cfg.DataDir = abs

	s := &Server{cfg: cfg, log: cfg.Logger, mux: http.NewServeMux()}
	s.routes()
	return s, nil
}

func (s *Server) routes() {
	// Go 1.22+ pattern matching keeps the routing table readable and avoids
	// hand-rolled path splitting, which is where traversal bugs usually hide.
	s.mux.HandleFunc("GET /v1/health", s.handleHealth)
	s.mux.HandleFunc("GET /v1/repos", s.auth(s.handleRepos))
	s.mux.HandleFunc("GET /v1/repos/{repo}/refs", s.auth(s.handleRefs))
	s.mux.HandleFunc("GET /v1/repos/{repo}/log", s.auth(s.handleLog))
	s.mux.HandleFunc("GET /v1/repos/{repo}/tree", s.auth(s.handleTree))
	s.mux.HandleFunc("GET /v1/repos/{repo}/blob", s.auth(s.handleBlob))
	s.mux.HandleFunc("GET /v1/repos/{repo}/diff", s.auth(s.handleDiff))
	s.mux.HandleFunc("GET /v1/repos/{repo}/search", s.auth(s.handleSearch))
}

// ServeHTTP implements http.Handler.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mux.ServeHTTP(w, r)
}

// Handler returns the server as an http.Handler with a request timeout.
//
// The timeout is a backstop: the query layer bounds result sizes, but a git
// process on a huge repository can still be slow, and an agent waiting forever
// is worse than an error it can retry.
func (s *Server) Handler() http.Handler {
	return http.TimeoutHandler(s, 60*time.Second, `{"error":"request timed out"}`)
}

// contextKey is unexported so no other package can collide with it.
type contextKey string

const identityKey contextKey = "identity"

// auth wraps a handler with bearer-token authentication.
//
// A missing or unknown token is 401 with no detail: telling a caller whether a
// token merely lacks scope, versus does not exist, is a free oracle.
func (s *Server) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token := bearerToken(r)
		if token == "" {
			s.writeError(w, http.StatusUnauthorized, "missing bearer token")
			return
		}
		// Tokens is keyed by SHA-256, so this hashes the presented value and
		// compares digests rather than looking up the plaintext.
		id, ok := LookupToken(s.cfg.Tokens, token)
		if !ok {
			s.log.Warn("rejected unknown token", "remote", r.RemoteAddr, "path", r.URL.Path)
			s.writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		r = r.WithContext(withIdentity(r.Context(), id))
		next(w, r)
	}
}

// engineFor authorizes the repository in the request and returns a query engine.
//
// Authorization failure and a missing repository return the same 404, so a
// caller cannot enumerate repositories it has no access to — the same rule the
// SSH server follows.
func (s *Server) engineFor(w http.ResponseWriter, r *http.Request) (*query.Engine, string, bool) {
	name := r.PathValue("repo")
	if err := config.ValidateName(name); err != nil {
		s.writeError(w, http.StatusNotFound, "repository not found")
		return nil, "", false
	}

	id := identityFrom(r.Context())
	if id == nil || id.Can(name) < authz.Read {
		s.log.Warn("denied", "identity", identityName(id), "repo", name)
		s.writeError(w, http.StatusNotFound, "repository not found")
		return nil, "", false
	}

	path := filepath.Join(s.cfg.DataDir, name+".git")
	// Defence in depth: the name is validated, but confirm the resolved path is
	// still inside the data directory before touching it.
	if !strings.HasPrefix(path, s.cfg.DataDir+string(os.PathSeparator)) {
		s.writeError(w, http.StatusNotFound, "repository not found")
		return nil, "", false
	}
	if _, err := os.Stat(filepath.Join(path, "HEAD")); err != nil {
		s.writeError(w, http.StatusNotFound, "repository not found")
		return nil, "", false
	}
	return query.New(s.cfg.Git, path), name, true
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	s.writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// repoSummary is what /v1/repos returns per repository.
type repoSummary struct {
	Name string `json:"name"`
	// Native repositories have no upstream, so there is no success to be old.
	// They are healthy when they are there.
	Native      bool   `json:"native,omitempty"`
	Healthy     bool   `json:"healthy"`
	LastSuccess string `json:"last_success,omitempty"`
	HeadSHA     string `json:"head_sha,omitempty"`
	SizeBytes   int64  `json:"size_bytes,omitempty"`
	CloneURL    string `json:"clone_url,omitempty"`
}

func (s *Server) handleRepos(w http.ResponseWriter, r *http.Request) {
	id := identityFrom(r.Context())
	out := []repoSummary{}

	if s.cfg.Store != nil {
		if err := s.cfg.Store.Refresh(); err != nil {
			s.log.Warn("state not read again, the listing may be old", "err", err)
		}
	}
	if s.cfg.Repos != nil {
		for _, repo := range s.cfg.Repos.Repos {
			// Only list what this identity may read, so the listing matches
			// what the rest of the API will actually serve.
			if id == nil || id.Can(repo.Name) < authz.Read {
				continue
			}
			sum := repoSummary{Name: repo.Name}
			if repo.Native() {
				_, err := os.Stat(filepath.Join(s.cfg.Repos.Path(repo.Name), "HEAD"))
				sum.Native, sum.Healthy = true, err == nil
			} else if s.cfg.Store != nil {
				if e, ok := s.cfg.Store.Get(repo.Name); ok {
					sum.Healthy = e.Healthy()
					sum.HeadSHA = e.HeadSHA
					sum.SizeBytes = e.SizeBytes
					if !e.LastSuccess.IsZero() {
						sum.LastSuccess = e.LastSuccess.Format(time.RFC3339)
					}
				}
			}
			out = append(out, sum)
		}
	}
	s.writeJSON(w, http.StatusOK, map[string]any{"repos": out})
}

func (s *Server) handleRefs(w http.ResponseWriter, r *http.Request) {
	e, name, ok := s.engineFor(w, r)
	if !ok {
		return
	}
	refs, err := e.Refs(r.Context())
	if err != nil {
		s.fail(w, name, "refs", err)
		return
	}
	if refs == nil {
		refs = []query.Ref{}
	}
	s.writeJSON(w, http.StatusOK, map[string]any{"refs": refs})
}

func (s *Server) handleLog(w http.ResponseWriter, r *http.Request) {
	e, name, ok := s.engineFor(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	commits, err := e.Log(r.Context(), query.LogOptions{
		Ref:   q.Get("ref"),
		Limit: intParam(q.Get("limit")),
		Path:  q.Get("path"),
		Since: q.Get("since"),
	})
	if err != nil {
		s.fail(w, name, "log", err)
		return
	}
	if commits == nil {
		commits = []query.Commit{}
	}
	s.writeJSON(w, http.StatusOK, map[string]any{"commits": commits})
}

func (s *Server) handleTree(w http.ResponseWriter, r *http.Request) {
	e, name, ok := s.engineFor(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	entries, err := e.Tree(r.Context(), q.Get("ref"), q.Get("path"))
	if err != nil {
		s.fail(w, name, "tree", err)
		return
	}
	if entries == nil {
		entries = []query.TreeEntry{}
	}
	s.writeJSON(w, http.StatusOK, map[string]any{"entries": entries})
}

func (s *Server) handleBlob(w http.ResponseWriter, r *http.Request) {
	e, name, ok := s.engineFor(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	blob, err := e.Show(r.Context(), q.Get("ref"), q.Get("path"))
	if err != nil {
		s.fail(w, name, "blob", err)
		return
	}
	s.writeJSON(w, http.StatusOK, blob)
}

func (s *Server) handleDiff(w http.ResponseWriter, r *http.Request) {
	e, name, ok := s.engineFor(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	diff, err := e.Compare(r.Context(), query.DiffOptions{
		From:  q.Get("from"),
		To:    q.Get("to"),
		Patch: q.Get("patch") == "true" || q.Get("patch") == "1",
	})
	if err != nil {
		s.fail(w, name, "diff", err)
		return
	}
	if diff.Files == nil {
		diff.Files = []query.DiffFile{}
	}
	s.writeJSON(w, http.StatusOK, diff)
}

func (s *Server) handleSearch(w http.ResponseWriter, r *http.Request) {
	e, name, ok := s.engineFor(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	pattern := q.Get("q")
	if pattern == "" {
		s.writeError(w, http.StatusBadRequest, "missing query parameter q")
		return
	}
	hits, err := e.Search(r.Context(), q.Get("ref"), pattern, intParam(q.Get("limit")))
	if err != nil {
		s.fail(w, name, "search", err)
		return
	}
	if hits == nil {
		hits = []query.SearchHit{}
	}
	s.writeJSON(w, http.StatusOK, map[string]any{"hits": hits})
}

// fail maps a query error to a status code.
//
// ErrNotFound is a normal answer — a ref or path that does not exist — and must
// not be reported as a server error, or a caller cannot tell "you asked for
// something absent" from "this service is broken".
func (s *Server) fail(w http.ResponseWriter, repo, op string, err error) {
	if errors.Is(err, query.ErrNotFound) {
		s.writeError(w, http.StatusNotFound, err.Error())
		return
	}
	s.log.Error("query failed", "repo", repo, "op", op, "err", err)
	s.writeError(w, http.StatusBadRequest, err.Error())
}

func (s *Server) writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	// Nothing here is cacheable: mirrors change under the caller's feet.
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(body); err != nil {
		s.log.Error("could not encode response", "err", err)
	}
}

func (s *Server) writeError(w http.ResponseWriter, status int, msg string) {
	s.writeJSON(w, status, map[string]string{"error": msg})
}

func bearerToken(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if token, ok := strings.CutPrefix(h, "Bearer "); ok {
		return strings.TrimSpace(token)
	}
	return ""
}

func intParam(s string) int {
	n, err := strconv.Atoi(s)
	if err != nil {
		return 0
	}
	return n
}

func identityName(id *authz.Identity) string {
	if id == nil {
		return "(none)"
	}
	return id.Name
}
