package sshd

import (
	"strings"
	"testing"

	"github.com/arcbjorn/agentic-git/internal/authz"
)

func TestParseGitCommandAcceptsUploadPack(t *testing.T) {
	cases := map[string]string{
		"git-upload-pack '/odin.git'": "/odin.git",
		"git upload-pack '/odin.git'": "/odin.git",
		`git-upload-pack "/odin.git"`: "/odin.git",
		"git-upload-pack /odin.git":   "/odin.git",
		"git-upload-pack 'odin.git'":  "odin.git",
	}
	for cmd, wantRepo := range cases {
		service, repo, err := parseGitCommand(cmd)
		if err != nil {
			t.Errorf("parseGitCommand(%q): %v", cmd, err)
			continue
		}
		if service != "git-upload-pack" {
			t.Errorf("parseGitCommand(%q) service = %q", cmd, service)
		}
		if repo != wantRepo {
			t.Errorf("parseGitCommand(%q) repo = %q, want %q", cmd, repo, wantRepo)
		}
	}
}

// Parsing recognizes receive-pack; whether it may run is decided later by
// AllowPush and the identity's grant, which the integration tests cover.
func TestParseGitCommandRecognizesReceivePack(t *testing.T) {
	for _, cmd := range []string{
		"git-receive-pack '/odin.git'",
		"git receive-pack '/odin.git'",
	} {
		service, repo, err := parseGitCommand(cmd)
		if err != nil {
			t.Fatalf("parseGitCommand(%q): %v", cmd, err)
		}
		if service != "git-receive-pack" {
			t.Errorf("parseGitCommand(%q) service = %q", cmd, service)
		}
		if repo != "/odin.git" {
			t.Errorf("parseGitCommand(%q) repo = %q", cmd, repo)
		}
	}
}

// Anything that is not a permitted git service must be refused outright. These
// are the commands an attacker would try after obtaining a valid key.
func TestParseGitCommandRejectsArbitraryCommands(t *testing.T) {
	bad := []string{
		"",
		"   ",
		"sh",
		"/bin/sh -c 'id'",
		"cat /etc/passwd",
		"git log",
		"git-upload-archive '/odin.git'",
		"scp -f /etc/shadow",
		"git-upload-pack",             // no repository
		"git-upload-pack ''",          // empty repository
		"echo hi; git-upload-pack /a", // no shell, so this is one opaque command
	}
	for _, cmd := range bad {
		if _, _, err := parseGitCommand(cmd); err == nil {
			t.Errorf("parseGitCommand(%q) should have been rejected", cmd)
		}
	}
}

// The repository argument arrives from a remote client, so traversal must be
// rejected rather than normalized into something that happens to be safe.
func TestRepoNameFromArgRejectsTraversal(t *testing.T) {
	bad := []string{
		"/../../etc/passwd",
		"../escape.git",
		"/a/b.git",
		"~/../../root/.ssh/id_rsa",
		"/.ssh",
		"",
		"/",
		"/-flag.git",
		"/repo;rm -rf.git",
		"/repo$(id).git",
	}
	for _, arg := range bad {
		if name, err := repoNameFromArg(arg); err == nil {
			t.Errorf("repoNameFromArg(%q) accepted, yielding %q", arg, name)
		}
	}
}

func TestRepoNameFromArgAcceptsValidForms(t *testing.T) {
	cases := map[string]string{
		"/odin.git":    "odin",
		"odin.git":     "odin",
		"~/odin.git":   "odin",
		"/infra.git":   "infra",
		"/my-repo.git": "my-repo",
		"/odin":        "odin",
	}
	for arg, want := range cases {
		got, err := repoNameFromArg(arg)
		if err != nil {
			t.Errorf("repoNameFromArg(%q): %v", arg, err)
			continue
		}
		if got != want {
			t.Errorf("repoNameFromArg(%q) = %q, want %q", arg, got, want)
		}
	}
}

func TestParseExecPayload(t *testing.T) {
	cmd := "git-upload-pack '/odin.git'"
	payload := append([]byte{0, 0, 0, byte(len(cmd))}, cmd...)
	got, err := parseExecPayload(payload)
	if err != nil {
		t.Fatalf("parseExecPayload: %v", err)
	}
	if got != cmd {
		t.Fatalf("got %q, want %q", got, cmd)
	}
}

// A malformed payload must be an error, never a panic or an out-of-range read.
func TestParseExecPayloadRejectsMalformed(t *testing.T) {
	bad := [][]byte{
		{},
		{0},
		{0, 0, 0},
		{0, 0, 0, 99},             // length exceeds payload
		{255, 255, 255, 255, 'x'}, // negative/huge length
	}
	for _, payload := range bad {
		if _, err := parseExecPayload(payload); err == nil {
			t.Errorf("parseExecPayload(%v) should have failed", payload)
		}
	}
}

func TestUnquote(t *testing.T) {
	cases := map[string]string{
		"'/a.git'":  "/a.git",
		`"/a.git"`:  "/a.git",
		"/a.git":    "/a.git",
		"'":         "'",
		"":          "",
		"'unclosed": "'unclosed",
	}
	for in, want := range cases {
		if got := unquote(in); got != want {
			t.Errorf("unquote(%q) = %q, want %q", in, got, want)
		}
	}
}

// The session must carry the fingerprint, not just the display name, so
// authorization can resolve the exact key that authenticated.
//
// This guards the primary fix for the duplicate-name escalation: even if two
// entries ever share a name (the registry rejects that today, but that is a
// second line of defence), resolving by fingerprint returns the right grants.
func TestPermissionsCarryFingerprint(t *testing.T) {
	signer, _, authLine := keyPair(t, t.TempDir(), "k")
	reg, err := authz.ParseRegistry(strings.NewReader(authLine + " watch:read=*\n"))
	if err != nil {
		t.Fatalf("registry: %v", err)
	}

	id, ok := reg.Lookup(signer.PublicKey())
	if !ok {
		t.Fatal("key not in registry")
	}
	if id.Fingerprint == "" {
		t.Fatal("identity has no fingerprint to carry")
	}

	// What runGitCommand resolves on must return this exact identity.
	got, ok := reg.ByFingerprint(id.Fingerprint)
	if !ok {
		t.Fatal("ByFingerprint did not resolve the authenticated key")
	}
	if got != id {
		t.Error("ByFingerprint returned a different identity than authentication did")
	}
}
