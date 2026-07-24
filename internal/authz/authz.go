// Package authz maps SSH public keys to named identities and their permissions.
//
// The model is deliberately small: an identity is a name plus a set of
// repositories it may read or write. There are no roles, groups, or inheritance
// — with a handful of agents those add indirection without adding safety, and
// the authorization decision should be obvious from reading one file.
//
// The file format is the OpenSSH authorized_keys format with the identity and
// its grants carried in the comment field, so existing tooling can read it:
//
//	ssh-ed25519 AAAAC3Nz... watch:read=*
//	ssh-ed25519 AAAAC3Nz... builder:read=odin,write=odin
package authz

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"golang.org/x/crypto/ssh"
)

// Access is what an identity may do to a repository.
type Access int

const (
	// None means the identity may not see the repository at all.
	None Access = iota
	// Read allows clone and fetch (git-upload-pack).
	Read
	// Write additionally allows push (git-receive-pack). Reserved for a later
	// phase; the ssh server does not act on it yet.
	Write
)

func (a Access) String() string {
	switch a {
	case Read:
		return "read"
	case Write:
		return "write"
	default:
		return "none"
	}
}

// Identity is a named principal authenticated by one public key.
type Identity struct {
	// Name is the log-visible principal, e.g. "watch".
	Name string
	// Fingerprint is the SHA256 fingerprint of the authorized key.
	Fingerprint string

	// readAll / writeAll record a "*" grant.
	readAll  bool
	writeAll bool
	// read / write are explicit per-repository grants.
	read  map[string]bool
	write map[string]bool
}

// Can reports the access this identity has to a repository.
//
// Write implies read: an identity granted push on a repo can necessarily fetch
// it, and requiring both to be spelled out invites a config that denies clones
// to something allowed to push.
func (i *Identity) Can(repo string) Access {
	if i.writeAll || i.write[repo] {
		return Write
	}
	if i.readAll || i.read[repo] {
		return Read
	}
	return None
}

// Repos lists the repositories explicitly named for this identity. A wildcard
// grant returns nothing here, since the set is not knowable from the ACL alone.
func (i *Identity) Repos() []string {
	seen := map[string]bool{}
	for r := range i.read {
		seen[r] = true
	}
	for r := range i.write {
		seen[r] = true
	}
	out := make([]string, 0, len(seen))
	for r := range seen {
		out = append(out, r)
	}
	sort.Strings(out)
	return out
}

// HasWildcard reports whether this identity holds a "*" grant.
func (i *Identity) HasWildcard() bool { return i.readAll || i.writeAll }

// Registry holds the authorized identities, indexed by key fingerprint.
type Registry struct {
	byFingerprint map[string]*Identity
}

// Lookup finds the identity for an offered public key. A key that is not
// present is simply unknown; there is no fallback or default identity.
func (r *Registry) Lookup(key ssh.PublicKey) (*Identity, bool) {
	if r == nil || len(r.byFingerprint) == 0 {
		return nil, false
	}
	id, ok := r.byFingerprint[ssh.FingerprintSHA256(key)]
	return id, ok
}

// ByFingerprint returns the identity for a key fingerprint.
//
// Authorization must resolve an authenticated session through this rather than
// by identity name: names are not unique, so a name lookup returns whichever
// entry appears first in the file and can hand one key another key's grants.
// The fingerprint is what authentication actually proved.
func (r *Registry) ByFingerprint(fp string) (*Identity, bool) {
	if r == nil || fp == "" {
		return nil, false
	}
	id, ok := r.byFingerprint[fp]
	return id, ok
}

// Identities returns every configured identity, sorted by name.
func (r *Registry) Identities() []*Identity {
	out := make([]*Identity, 0, len(r.byFingerprint))
	for _, id := range r.byFingerprint {
		out = append(out, id)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// LoadRegistry reads an authorized-keys file.
func LoadRegistry(path string) (*Registry, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open keys file: %w", err)
	}
	defer f.Close()
	return ParseRegistry(f)
}

// ParseRegistry reads authorized keys with identity grants in the comment.
func ParseRegistry(r io.Reader) (*Registry, error) {
	reg := &Registry{byFingerprint: map[string]*Identity{}}

	sc := bufio.NewScanner(r)
	// Keys are long; the default 64KiB token size is ample but be explicit.
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	// Tracks identity names already claimed, so a duplicate is a load error
	// rather than an ambiguous audit trail.
	names := map[string]bool{}

	line := 0
	for sc.Scan() {
		line++
		text := strings.TrimSpace(sc.Text())
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}

		key, comment, _, _, err := ssh.ParseAuthorizedKey([]byte(text))
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", line, err)
		}
		if comment == "" {
			return nil, fmt.Errorf("line %d: key has no identity comment (want e.g. \"watch:read=*\")", line)
		}

		id, err := ParseGrant(comment)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", line, err)
		}
		id.Fingerprint = ssh.FingerprintSHA256(key)

		// A duplicate key would make authorization depend on file order.
		if prev, exists := reg.byFingerprint[id.Fingerprint]; exists {
			return nil, fmt.Errorf("line %d: key already authorized for identity %q", line, prev.Name)
		}
		// So would a duplicate name. Authorization resolves on the fingerprint,
		// so this is not what keeps grants correct -- but two keys sharing a
		// name make the logs and the audit log ambiguous about which key acted,
		// and an operator reading "worker pushed" could not tell them apart.
		// Reject it at load rather than serving an unattributable trail.
		if _, exists := names[id.Name]; exists {
			return nil, fmt.Errorf("line %d: identity name %q is already used by another key; names must be unique", line, id.Name)
		}
		names[id.Name] = true
		reg.byFingerprint[id.Fingerprint] = id
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("read keys file: %w", err)
	}
	return reg, nil
}

// ParseGrant reads `name:read=a,b,write=c` into an Identity.
//
// Exported so the HTTP token file uses exactly the same grant syntax as
// authorized_keys. Two parsers for one concept would eventually disagree, and
// an authorization mismatch between transports is the kind of divergence nobody
// notices until it matters.
func ParseGrant(comment string) (*Identity, error) {
	name, rest, ok := strings.Cut(comment, ":")
	name = strings.TrimSpace(name)
	if !ok || name == "" {
		return nil, fmt.Errorf("comment %q must look like \"name:read=repo,...\"", comment)
	}
	if strings.ContainsAny(name, " \t") {
		return nil, fmt.Errorf("identity name %q must not contain whitespace", name)
	}

	id := &Identity{
		Name:  name,
		read:  map[string]bool{},
		write: map[string]bool{},
	}

	// Split on commas, then interpret `read=`/`write=` as mode switches so that
	// `read=a,b,write=c` assigns a and b to read and c to write.
	mode := ""
	for _, field := range strings.Split(rest, ",") {
		field = strings.TrimSpace(field)
		if field == "" {
			continue
		}
		if k, v, isAssign := strings.Cut(field, "="); isAssign {
			k = strings.TrimSpace(k)
			if k != "read" && k != "write" {
				return nil, fmt.Errorf("unknown grant %q (want read= or write=)", k)
			}
			mode = k
			field = strings.TrimSpace(v)
			if field == "" {
				continue
			}
		}
		if mode == "" {
			return nil, fmt.Errorf("repository %q listed before any read=/write=", field)
		}
		switch mode {
		case "read":
			if field == "*" {
				id.readAll = true
			} else {
				id.read[field] = true
			}
		case "write":
			if field == "*" {
				id.writeAll = true
			} else {
				id.write[field] = true
			}
		}
	}

	if !id.readAll && !id.writeAll && len(id.read) == 0 && len(id.write) == 0 {
		return nil, fmt.Errorf("identity %q has no grants", name)
	}
	return id, nil
}
