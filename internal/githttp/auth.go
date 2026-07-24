package githttp

import (
	"encoding/base64"
	"net/http"
	"strings"

	"github.com/arcbjorn/agentic-git/internal/api"
	"github.com/arcbjorn/agentic-git/internal/authz"
)

// identify resolves the request's credential to an identity.
//
// Two schemes are accepted, because git and agents present credentials
// differently:
//
//   - Basic, which is what the git HTTP client sends. git has no notion of a
//     bearer token, so a token is carried as the password and the username is
//     ignored — the same convention GitHub and GitLab use, which means an agent
//     can use a stock credential helper with no custom configuration.
//   - Bearer, matching the JSON API, so a script already holding a token can
//     talk to both without special-casing.
//
// Both resolve through the same digest comparison as the JSON API: the token
// file stores only SHA-256, never the plaintext.
func (s *Server) identify(r *http.Request) (*authz.Identity, bool) {
	token, ok := credential(r)
	if !ok {
		return nil, false
	}
	id, found := api.LookupToken(s.cfg.Tokens, token)
	if !found {
		s.log.Warn("rejected unknown token", "remote", r.RemoteAddr, "path", r.URL.Path)
		return nil, false
	}
	return id, true
}

// credential extracts a token from either supported auth scheme.
func credential(r *http.Request) (string, bool) {
	h := r.Header.Get("Authorization")
	if h == "" {
		return "", false
	}

	if token, ok := strings.CutPrefix(h, "Bearer "); ok {
		token = strings.TrimSpace(token)
		return token, token != ""
	}

	if encoded, ok := strings.CutPrefix(h, "Basic "); ok {
		raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encoded))
		if err != nil {
			return "", false
		}
		// "user:password" — the token is the password half. A token pasted as
		// the username with an empty password also works, since one of the two
		// halves being empty is the common shape of a token-only credential.
		user, pass, found := strings.Cut(string(raw), ":")
		if !found {
			return "", false
		}
		if pass != "" {
			return pass, true
		}
		return user, user != ""
	}

	return "", false
}
