package authz

import (
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// newKey returns a real ed25519 SSH key and its authorized_keys line, minus the
// comment. Using genuine keys means ParseAuthorizedKey and FingerprintSHA256
// are exercised exactly as they are in production.
func newKey(t *testing.T) (ssh.PublicKey, string) {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))
	return sshPub, line
}

func TestLookupAndWildcardRead(t *testing.T) {
	key, line := newKey(t)
	reg, err := ParseRegistry(strings.NewReader(line + " watch:read=*\n"))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}

	id, ok := reg.Lookup(key)
	if !ok {
		t.Fatal("key not found")
	}
	if id.Name != "watch" {
		t.Fatalf("name = %q", id.Name)
	}
	if got := id.Can("anything"); got != Read {
		t.Fatalf("wildcard read: got %v, want read", got)
	}
	if got := id.Can("other"); got != Read {
		t.Fatalf("wildcard should cover every repo, got %v", got)
	}
	if !id.HasWildcard() {
		t.Fatal("HasWildcard should be true")
	}
}

func TestUnknownKeyIsDenied(t *testing.T) {
	_, line := newKey(t)
	reg, err := ParseRegistry(strings.NewReader(line + " watch:read=*\n"))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	stranger, _ := newKey(t)
	if _, ok := reg.Lookup(stranger); ok {
		t.Fatal("an unlisted key must not resolve to an identity")
	}
}

func TestScopedGrants(t *testing.T) {
	key, line := newKey(t)
	reg, err := ParseRegistry(strings.NewReader(line + " builder:read=odin,infra,write=odin\n"))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	id, _ := reg.Lookup(key)

	if got := id.Can("odin"); got != Write {
		t.Fatalf("odin: got %v, want write", got)
	}
	if got := id.Can("infra"); got != Read {
		t.Fatalf("infra: got %v, want read", got)
	}
	// A repo that was never granted must be invisible, not read-only.
	if got := id.Can("secrets"); got != None {
		t.Fatalf("ungranted repo: got %v, want none", got)
	}
	if id.HasWildcard() {
		t.Fatal("scoped identity must not report a wildcard")
	}
	repos := id.Repos()
	if len(repos) != 2 || repos[0] != "infra" || repos[1] != "odin" {
		t.Fatalf("Repos() = %v", repos)
	}
}

// Write must imply read, or an identity allowed to push could not clone.
func TestWriteImpliesRead(t *testing.T) {
	key, line := newKey(t)
	reg, err := ParseRegistry(strings.NewReader(line + " deployer:write=infra\n"))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	id, _ := reg.Lookup(key)
	if got := id.Can("infra"); got != Write {
		t.Fatalf("got %v, want write", got)
	}
	if id.Can("infra") < Read {
		t.Fatal("write access must also permit reads")
	}
}

func TestCommentsAndBlankLinesIgnored(t *testing.T) {
	key, line := newKey(t)
	body := "# a comment\n\n   \n" + line + " watch:read=*\n# trailing\n"
	reg, err := ParseRegistry(strings.NewReader(body))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if _, ok := reg.Lookup(key); !ok {
		t.Fatal("key not parsed alongside comments")
	}
	if len(reg.Identities()) != 1 {
		t.Fatalf("got %d identities, want 1", len(reg.Identities()))
	}
}

func TestParseRejectsBadEntries(t *testing.T) {
	_, line := newKey(t)
	cases := map[string]string{
		"no comment":       line + "\n",
		"no grants":        line + " watch:\n",
		"unknown grant":    line + " watch:exec=*\n",
		"repo before mode": line + " watch:odin\n",
		"missing name":     line + " :read=*\n",
		"not a key":        "definitely-not-a-key watch:read=*\n",
		"name with space":  line + " \"my watcher\":read=*\n",
	}
	for label, body := range cases {
		if _, err := ParseRegistry(strings.NewReader(body)); err == nil {
			t.Errorf("%s: expected an error", label)
		}
	}
}

// The same key appearing twice would make authorization depend on file order.
func TestDuplicateKeyIsRejected(t *testing.T) {
	_, line := newKey(t)
	body := fmt.Sprintf("%s watch:read=*\n%s other:write=*\n", line, line)
	if _, err := ParseRegistry(strings.NewReader(body)); err == nil {
		t.Fatal("expected an error for a duplicate key")
	}
}

func TestNilRegistryDeniesEverything(t *testing.T) {
	var reg *Registry
	key, _ := newKey(t)
	if _, ok := reg.Lookup(key); ok {
		t.Fatal("a nil registry must deny all keys")
	}
}

func TestMultipleIdentities(t *testing.T) {
	k1, l1 := newKey(t)
	k2, l2 := newKey(t)
	reg, err := ParseRegistry(strings.NewReader(
		l1 + " watch:read=*\n" + l2 + " builder:write=odin\n"))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	id1, ok1 := reg.Lookup(k1)
	id2, ok2 := reg.Lookup(k2)
	if !ok1 || !ok2 {
		t.Fatal("both keys should resolve")
	}
	if id1.Name != "watch" || id2.Name != "builder" {
		t.Fatalf("names: %q, %q", id1.Name, id2.Name)
	}
	// Identities must not bleed into each other.
	if id2.Can("unrelated") != None {
		t.Fatal("builder must not inherit watch's wildcard")
	}
	if got := reg.Identities(); len(got) != 2 || got[0].Name != "builder" {
		t.Fatalf("Identities() not sorted: %v", got)
	}
}

// Two keys sharing an identity name make every log line and audit record
// ambiguous about which key acted, so the file is rejected at load. Before this
// check, authorization also resolved by name and handed one key the other's
// grants -- see TestAuthorizationResolvesByFingerprint in the sshd package.
func TestDuplicateIdentityNameIsRejected(t *testing.T) {
	_, k1 := newKey(t)
	_, k2 := newKey(t)

	_, err := ParseRegistry(strings.NewReader(
		k1 + " worker:write=secret\n" + k2 + " worker:read=public\n"))
	if err == nil {
		t.Fatal("two keys sharing an identity name must be refused")
	}
	if !strings.Contains(err.Error(), "already used by another key") {
		t.Errorf("unexpected error: %v", err)
	}
}

// Distinct names remain fine, and each keeps its own grants.
func TestDistinctNamesKeepTheirOwnGrants(t *testing.T) {
	pub1, k1 := newKey(t)
	pub2, k2 := newKey(t)
	fp1 := ssh.FingerprintSHA256(pub1)
	fp2 := ssh.FingerprintSHA256(pub2)

	reg, err := ParseRegistry(strings.NewReader(
		k1 + " highpriv:write=secret\n" + k2 + " lowpriv:read=public\n"))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}

	high, ok := reg.ByFingerprint(fp1)
	if !ok {
		t.Fatal("highpriv not found by fingerprint")
	}
	if high.Can("secret") != Write {
		t.Errorf("highpriv secret = %v, want write", high.Can("secret"))
	}
	if high.Can("public") != None {
		t.Errorf("highpriv leaked access to public: %v", high.Can("public"))
	}

	low, ok := reg.ByFingerprint(fp2)
	if !ok {
		t.Fatal("lowpriv not found by fingerprint")
	}
	if low.Can("public") != Read {
		t.Errorf("lowpriv public = %v, want read", low.Can("public"))
	}
	if low.Can("secret") != None {
		t.Errorf("lowpriv leaked access to secret: %v", low.Can("secret"))
	}
}

func TestByFingerprintRejectsUnknown(t *testing.T) {
	_, k1 := newKey(t)
	reg, err := ParseRegistry(strings.NewReader(k1 + " watch:read=*\n"))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if _, ok := reg.ByFingerprint("SHA256:nonexistent"); ok {
		t.Error("an unknown fingerprint must not resolve")
	}
	if _, ok := reg.ByFingerprint(""); ok {
		t.Error("an empty fingerprint must not resolve")
	}
}
