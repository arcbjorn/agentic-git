package api

import (
	"bufio"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/arcbjorn/agentic-git/internal/authz"
)

// Token files carry one entry per line:
//
//	<sha256-hex>  <name>:read=<repos>
//
// The token itself is never stored — only its SHA-256. A leaked token file is
// then not a set of working credentials, which matters because this file sits
// next to the config rather than in a secret store. The grant syntax is
// identical to authorized_keys so there is one thing to learn, not two.

// LoadTokens reads a token file into a lookup table.
func LoadTokens(path string) (map[string]*authz.Identity, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open token file: %w", err)
	}
	defer f.Close()
	return ParseTokens(f)
}

// ParseTokens parses token entries from r.
func ParseTokens(r io.Reader) (map[string]*authz.Identity, error) {
	// Keyed by hash, not by token: the plaintext never exists here.
	byHash := map[string]*authz.Identity{}

	// Tracks identity names already claimed. Two tokens sharing a name make the
	// audit log ambiguous about which credential acted, exactly as two keys
	// sharing one would -- and a token can push over smart HTTP, so the record
	// it leaves has to identify a single revocable credential. authorized_keys
	// refuses this at load; the token file holds the same line.
	names := map[string]bool{}

	sc := bufio.NewScanner(r)
	line := 0
	for sc.Scan() {
		line++
		text := strings.TrimSpace(sc.Text())
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}

		hash, grant, ok := strings.Cut(text, " ")
		if !ok {
			hash, grant, ok = strings.Cut(text, "\t")
		}
		if !ok {
			return nil, fmt.Errorf("line %d: want \"<sha256> <name>:read=...\"", line)
		}
		hash = strings.ToLower(strings.TrimSpace(hash))
		grant = strings.TrimSpace(grant)

		raw, err := hex.DecodeString(hash)
		if err != nil || len(raw) != sha256.Size {
			return nil, fmt.Errorf("line %d: first field must be a sha256 hex digest", line)
		}

		id, err := authz.ParseGrant(grant)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", line, err)
		}
		if prev, exists := byHash[hash]; exists {
			return nil, fmt.Errorf("line %d: token already assigned to identity %q", line, prev.Name)
		}
		if names[id.Name] {
			return nil, fmt.Errorf("line %d: identity name %q is already used by another token; names must be unique", line, id.Name)
		}
		names[id.Name] = true
		byHash[hash] = id
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("read token file: %w", err)
	}
	return byHash, nil
}

// LookupToken resolves a plaintext token to its identity.
//
// The presented token is hashed and the digest is looked up directly, which is
// what makes this O(1) in the number of tokens rather than a scan of them.
//
// There is deliberately no constant-time comparison here. What must not leak is
// the token, and by this point it has already been through SHA-256: an attacker
// who learned a stored digest byte by byte could not invert it into a working
// credential. Comparing digests in constant time would protect a secret that is
// not in this comparison, at the cost of making the lookup linear.
func LookupToken(tokens map[string]*authz.Identity, token string) (*authz.Identity, bool) {
	if token == "" {
		return nil, false
	}
	sum := sha256.Sum256([]byte(token))
	id, ok := tokens[hex.EncodeToString(sum[:])]
	return id, ok
}

// GenerateToken returns a new random token and its SHA-256 digest.
//
// 32 bytes of crypto/rand: long enough that guessing is not a threat model, and
// URL-safe so it survives being pasted into an environment variable or a curl
// command without escaping.
func GenerateToken() (token, hash string, err error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", "", fmt.Errorf("generate token: %w", err)
	}
	token = base64.RawURLEncoding.EncodeToString(buf)
	sum := sha256.Sum256([]byte(token))
	return token, hex.EncodeToString(sum[:]), nil
}
