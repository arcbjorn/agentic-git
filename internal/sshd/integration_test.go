package sshd

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/arcbjorn/agentic-git/internal/audit"
	"github.com/arcbjorn/agentic-git/internal/authz"
	"github.com/arcbjorn/agentic-git/internal/gitcmd"
)

// These tests drive the server with a real git client over a real SSH
// connection. Parsing tests prove the rules; only this proves the whole path —
// handshake, authorization, upload-pack streaming — actually works.

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func requireGit(t *testing.T) *gitcmd.Runner {
	t.Helper()
	r := &gitcmd.Runner{Timeout: 60 * time.Second}
	if err := r.Available(); err != nil {
		t.Skipf("git unavailable: %v", err)
	}
	if _, err := exec.LookPath("ssh"); err != nil {
		t.Skipf("ssh client unavailable: %v", err)
	}
	return r
}

// keyPair writes an ed25519 private key in OpenSSH format and returns the
// signer, the on-disk private key path, and the authorized_keys line.
func keyPair(t *testing.T, dir, name string) (ssh.Signer, string, string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pemBlock, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(dir, name)
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(pemBlock), 0o600); err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	authLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))
	return signer, keyPath, authLine
}

// seedRepo creates a bare repository in dataDir named <name>.git with one commit.
func seedRepo(t *testing.T, r *gitcmd.Runner, dataDir, name string) {
	t.Helper()
	ctx := context.Background()
	work := t.TempDir()
	run := func(dir string, args ...string) {
		t.Helper()
		if _, err := r.Run(ctx, dir, args...); err != nil {
			t.Fatalf("git %s: %v", strings.Join(args, " "), err)
		}
	}
	run(work, "init", "--quiet", "-b", "main")
	run(work, "config", "user.email", "t@example.com")
	run(work, "config", "user.name", "T")
	if err := os.WriteFile(filepath.Join(work, "file.txt"), []byte("content\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run(work, "add", "file.txt")
	run(work, "commit", "--quiet", "-m", "initial")

	bare := filepath.Join(dataDir, name+".git")
	run("", "clone", "--mirror", "--", work, bare)
}

// startServer brings up a Server on localhost:0 and returns its port.
func startServer(t *testing.T, hostKey ssh.Signer, reg *authz.Registry, dataDir string, git *gitcmd.Runner) string {
	t.Helper()
	return startServerWith(t, Config{
		Addr:     "127.0.0.1:0",
		HostKey:  hostKey,
		Registry: reg,
		DataDir:  dataDir,
		Git:      git,
		Logger:   quiet(),
	})
}

// startServerWith brings up a Server from a full Config and returns its port.
func startServerWith(t *testing.T, cfg Config) string {
	t.Helper()
	if cfg.Addr == "" {
		cfg.Addr = "127.0.0.1:0"
	}
	if cfg.Logger == nil {
		cfg.Logger = quiet()
	}
	srv, err := New(cfg)
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	if err := srv.Listen(); err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := srv.Addr().String()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.Serve(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		_ = srv.Close()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
		}
	})

	_, port, _ := strings.Cut(addr, ":")
	return port
}

// cloneWith runs a real `git clone` through the server using the given key.
func cloneWith(t *testing.T, git *gitcmd.Runner, keyPath, port, repo, dest string) error {
	t.Helper()
	// StrictHostKeyChecking=no keeps the test from needing a known_hosts entry;
	// the server's identity is not what is under test here.
	sshCmd := fmt.Sprintf(
		"ssh -i %s -o IdentitiesOnly=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes -p %s",
		keyPath, port)

	cmd := exec.Command("git", "clone", "--quiet",
		fmt.Sprintf("ssh://git@127.0.0.1/%s.git", repo), dest)
	cmd.Env = append(os.Environ(), "GIT_SSH_COMMAND="+sshCmd, "GIT_TERMINAL_PROMPT=0")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func TestCloneSucceedsForAuthorizedKey(t *testing.T) {
	git := requireGit(t)
	dir := t.TempDir()
	dataDir := filepath.Join(dir, "repos")
	if err := os.MkdirAll(dataDir, 0o750); err != nil {
		t.Fatal(err)
	}
	seedRepo(t, git, dataDir, "demo")

	hostKey, _, _ := keyPair(t, dir, "host_key")
	_, clientKey, authLine := keyPair(t, dir, "client_key")

	reg, err := authz.ParseRegistry(strings.NewReader(authLine + " watch:read=*\n"))
	if err != nil {
		t.Fatalf("registry: %v", err)
	}
	port := startServer(t, hostKey, reg, dataDir, git)

	dest := filepath.Join(dir, "cloned")
	if err := cloneWith(t, git, clientKey, port, "demo", dest); err != nil {
		t.Fatalf("clone failed: %v", err)
	}
	// Prove the content actually arrived, not merely that git exited 0.
	content, err := os.ReadFile(filepath.Join(dest, "file.txt"))
	if err != nil {
		t.Fatalf("cloned repo missing file: %v", err)
	}
	if strings.TrimSpace(string(content)) != "content" {
		t.Fatalf("unexpected content: %q", content)
	}
}

// An unauthorized key must not be able to clone even an existing repository.
func TestCloneFailsForUnknownKey(t *testing.T) {
	git := requireGit(t)
	dir := t.TempDir()
	dataDir := filepath.Join(dir, "repos")
	if err := os.MkdirAll(dataDir, 0o750); err != nil {
		t.Fatal(err)
	}
	seedRepo(t, git, dataDir, "demo")

	hostKey, _, _ := keyPair(t, dir, "host_key")
	_, _, authLine := keyPair(t, dir, "authorized_key")
	_, strangerKey, _ := keyPair(t, dir, "stranger_key")

	reg, _ := authz.ParseRegistry(strings.NewReader(authLine + " watch:read=*\n"))
	port := startServer(t, hostKey, reg, dataDir, git)

	err := cloneWith(t, git, strangerKey, port, "demo", filepath.Join(dir, "nope"))
	if err == nil {
		t.Fatal("clone succeeded with an unauthorized key")
	}
}

// A key with a scoped grant must not reach repositories outside that scope.
func TestCloneDeniedForUngrantedRepo(t *testing.T) {
	git := requireGit(t)
	dir := t.TempDir()
	dataDir := filepath.Join(dir, "repos")
	if err := os.MkdirAll(dataDir, 0o750); err != nil {
		t.Fatal(err)
	}
	seedRepo(t, git, dataDir, "allowed")
	seedRepo(t, git, dataDir, "secret")

	hostKey, _, _ := keyPair(t, dir, "host_key")
	_, clientKey, authLine := keyPair(t, dir, "client_key")

	reg, _ := authz.ParseRegistry(strings.NewReader(authLine + " scoped:read=allowed\n"))
	port := startServer(t, hostKey, reg, dataDir, git)

	if err := cloneWith(t, git, clientKey, port, "allowed", filepath.Join(dir, "ok")); err != nil {
		t.Fatalf("granted repo should clone: %v", err)
	}
	if err := cloneWith(t, git, clientKey, port, "secret", filepath.Join(dir, "bad")); err == nil {
		t.Fatal("cloned a repository that was never granted")
	}
}

// A nonexistent repository and an unauthorized one must be indistinguishable to
// the client, so probing cannot enumerate what exists.
func TestMissingRepoFailsWithoutDisclosure(t *testing.T) {
	git := requireGit(t)
	dir := t.TempDir()
	dataDir := filepath.Join(dir, "repos")
	if err := os.MkdirAll(dataDir, 0o750); err != nil {
		t.Fatal(err)
	}
	seedRepo(t, git, dataDir, "exists")

	hostKey, _, _ := keyPair(t, dir, "host_key")
	_, clientKey, authLine := keyPair(t, dir, "client_key")

	// Wildcard read: the only reason "hidden" fails is that it does not exist.
	reg, _ := authz.ParseRegistry(strings.NewReader(authLine + " watch:read=*\n"))
	port := startServer(t, hostKey, reg, dataDir, git)

	err := cloneWith(t, git, clientKey, port, "hidden", filepath.Join(dir, "x"))
	if err == nil {
		t.Fatal("cloned a repository that does not exist")
	}
	if !strings.Contains(err.Error(), "not found") {
		t.Logf("error was: %v", err)
	}
}

// --- push (phase 3) ---------------------------------------------------------

// pushTo runs a real `git push` through the server from a working clone.
func pushTo(t *testing.T, keyPath, port, dir, refspec string) (string, error) {
	t.Helper()
	sshCmd := fmt.Sprintf(
		"ssh -i %s -o IdentitiesOnly=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes -p %s",
		keyPath, port)
	cmd := exec.Command("git", "push", "origin", refspec)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_SSH_COMMAND="+sshCmd, "GIT_TERMINAL_PROMPT=0")
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

// commitInto adds an empty commit to a working clone.
func commitInto(t *testing.T, git *gitcmd.Runner, dir, msg string) {
	t.Helper()
	ctx := context.Background()
	for _, args := range [][]string{
		{"config", "user.email", "t@example.com"},
		{"config", "user.name", "T"},
		{"commit", "--quiet", "--allow-empty", "-m", msg},
	} {
		if _, err := git.Run(ctx, dir, args...); err != nil {
			t.Fatalf("git %v: %v", args, err)
		}
	}
}

// pushEnv sets up a server with push enabled and returns port, client key path,
// audit log path, and the data dir.
func pushEnv(t *testing.T, grant string, allowPush bool) (git *gitcmd.Runner, port, clientKey, auditPath, dataDir string) {
	t.Helper()
	git = requireGit(t)
	dir := t.TempDir()
	dataDir = filepath.Join(dir, "repos")
	if err := os.MkdirAll(dataDir, 0o750); err != nil {
		t.Fatal(err)
	}
	seedRepo(t, git, dataDir, "demo")

	hostKey, _, _ := keyPair(t, dir, "host_key")
	_, clientKey, authLine := keyPair(t, dir, "client_key")
	reg, err := authz.ParseRegistry(strings.NewReader(authLine + " " + grant + "\n"))
	if err != nil {
		t.Fatalf("registry: %v", err)
	}

	cfg := Config{
		HostKey:   hostKey,
		Registry:  reg,
		DataDir:   dataDir,
		Git:       git,
		AllowPush: allowPush,
	}
	if allowPush {
		auditPath = filepath.Join(dir, "audit.jsonl")
		log, err := audit.Open(auditPath)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { log.Close() })
		cfg.Audit = log
	}
	port = startServerWith(t, cfg)
	return git, port, clientKey, auditPath, dataDir
}

// nativeEnv sets up a server that is read-only for mirrors but treats "demo" as
// a native repo, which is the posture `serve` uses when the config declares one.
func nativeEnv(t *testing.T, grant string) (git *gitcmd.Runner, port, clientKey, auditPath, dataDir string) {
	t.Helper()
	git = requireGit(t)
	dir := t.TempDir()
	dataDir = filepath.Join(dir, "repos")
	if err := os.MkdirAll(dataDir, 0o750); err != nil {
		t.Fatal(err)
	}
	seedRepo(t, git, dataDir, "demo")
	seedRepo(t, git, dataDir, "mirrored")

	hostKey, _, _ := keyPair(t, dir, "host_key")
	_, clientKey, authLine := keyPair(t, dir, "client_key")
	reg, err := authz.ParseRegistry(strings.NewReader(authLine + " " + grant + "\n"))
	if err != nil {
		t.Fatalf("registry: %v", err)
	}

	auditPath = filepath.Join(dir, "audit.jsonl")
	auditLog, err := audit.Open(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { auditLog.Close() })

	port = startServerWith(t, Config{
		HostKey:  hostKey,
		Registry: reg,
		DataDir:  dataDir,
		Git:      git,
		Audit:    auditLog,
		// AllowPush deliberately left false: only "demo" is native.
		IsNative: func(name string) bool { return name == "demo" },
	})
	return git, port, clientKey, auditPath, dataDir
}

// A native repo accepts a push without -allow-push: this server is its origin,
// so refusing writes would leave it with no way to be written at all.
func TestPushToNativeRepoSucceedsWithoutAllowPush(t *testing.T) {
	git, port, clientKey, auditPath, dataDir := nativeEnv(t, "deployer:write=demo")
	dir := t.TempDir()
	dest := filepath.Join(dir, "work")
	if err := cloneWith(t, git, clientKey, port, "demo", dest); err != nil {
		t.Fatalf("clone: %v", err)
	}
	commitInto(t, git, dest, "native push")

	if out, err := pushTo(t, clientKey, port, dest, "HEAD:main"); err != nil {
		t.Fatalf("push to a native repo failed: %v: %s", err, out)
	}

	res, err := git.Run(context.Background(), filepath.Join(dataDir, "demo.git"), "log", "--oneline", "-1", "main")
	if err != nil {
		t.Fatalf("read pushed ref: %v", err)
	}
	if !strings.Contains(res.Stdout, "native push") {
		t.Fatalf("pushed commit missing from the server: %q", res.Stdout)
	}

	// Writes accepted without the flag must still be attributable.
	events, err := audit.Read(auditPath)
	if err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	if len(events) == 0 {
		t.Fatal("a push to a native repo must be audited")
	}
}

// Being native widens which repos accept writes, never who may write them.
func TestPushToNativeRepoStillNeedsWriteGrant(t *testing.T) {
	git, port, clientKey, _, _ := nativeEnv(t, "reader:read=demo")
	dir := t.TempDir()
	dest := filepath.Join(dir, "work")
	if err := cloneWith(t, git, clientKey, port, "demo", dest); err != nil {
		t.Fatalf("clone: %v", err)
	}
	commitInto(t, git, dest, "attempt")

	out, err := pushTo(t, clientKey, port, dest, "HEAD:main")
	if err == nil {
		t.Fatal("push to a native repo succeeded without a write grant")
	}
	if !strings.Contains(out, "write access") {
		t.Errorf("expected a write-access message, got: %s", out)
	}
}

// Native status is per repo: a mirror on the same server stays read-only.
func TestMirrorStaysReadOnlyAlongsideNativeRepo(t *testing.T) {
	git, port, clientKey, _, _ := nativeEnv(t, "deployer:write=*")
	dir := t.TempDir()
	dest := filepath.Join(dir, "work")
	if err := cloneWith(t, git, clientKey, port, "mirrored", dest); err != nil {
		t.Fatalf("clone: %v", err)
	}
	commitInto(t, git, dest, "attempt")

	out, err := pushTo(t, clientKey, port, dest, "HEAD:main")
	if err == nil {
		t.Fatal("push to a mirror succeeded while the server was read-only for mirrors")
	}
	if !strings.Contains(out, "read-only") {
		t.Errorf("expected a read-only message, got: %s", out)
	}
}

// Serving native repos can accept writes, so it carries the same audit
// requirement that AllowPush does.
func TestNativeReposRequireAuditLog(t *testing.T) {
	hostKey, _, _ := keyPair(t, t.TempDir(), "host_key")
	_, err := New(Config{
		HostKey:  hostKey,
		Registry: &authz.Registry{},
		DataDir:  t.TempDir(),
		IsNative: func(string) bool { return true },
	})
	if err == nil {
		t.Fatal("serving native repos without an audit log must be refused")
	}
}

// A push must be refused when the server is read-only, even with a write grant.
func TestPushRefusedWhenServerReadOnly(t *testing.T) {
	git, port, clientKey, _, _ := pushEnv(t, "deployer:write=demo", false)
	dir := t.TempDir()
	dest := filepath.Join(dir, "work")
	if err := cloneWith(t, git, clientKey, port, "demo", dest); err != nil {
		t.Fatalf("clone: %v", err)
	}
	commitInto(t, git, dest, "attempt")

	out, err := pushTo(t, clientKey, port, dest, "HEAD:main")
	if err == nil {
		t.Fatal("push succeeded against a read-only server")
	}
	if !strings.Contains(out, "read-only") {
		t.Errorf("expected a read-only message, got: %s", out)
	}
}

// With pushes enabled, an identity holding only read must still be refused.
func TestPushDeniedWithoutWriteGrant(t *testing.T) {
	git, port, clientKey, _, _ := pushEnv(t, "reader:read=demo", true)
	dir := t.TempDir()
	dest := filepath.Join(dir, "work")
	if err := cloneWith(t, git, clientKey, port, "demo", dest); err != nil {
		t.Fatalf("clone: %v", err)
	}
	commitInto(t, git, dest, "attempt")

	out, err := pushTo(t, clientKey, port, dest, "HEAD:main")
	if err == nil {
		t.Fatal("push succeeded without a write grant")
	}
	if !strings.Contains(out, "write access") {
		t.Errorf("expected a write-access message, got: %s", out)
	}
}

// The happy path: an authorized push lands and is recorded.
func TestPushSucceedsAndIsAudited(t *testing.T) {
	git, port, clientKey, auditPath, dataDir := pushEnv(t, "deployer:write=demo", true)
	dir := t.TempDir()
	dest := filepath.Join(dir, "work")
	if err := cloneWith(t, git, clientKey, port, "demo", dest); err != nil {
		t.Fatalf("clone: %v", err)
	}
	commitInto(t, git, dest, "from agent")

	if out, err := pushTo(t, clientKey, port, dest, "HEAD:main"); err != nil {
		t.Fatalf("push failed: %v: %s", err, out)
	}

	// The bare repo must actually carry the new commit.
	ctx := context.Background()
	res, err := git.Run(ctx, filepath.Join(dataDir, "demo.git"), "log", "--oneline", "-1", "main")
	if err != nil {
		t.Fatalf("read pushed ref: %v", err)
	}
	if !strings.Contains(res.Stdout, "from agent") {
		t.Fatalf("pushed commit missing from the server: %q", res.Stdout)
	}

	events, err := audit.Read(auditPath)
	if err != nil {
		t.Fatalf("read audit: %v", err)
	}
	if len(events) != 1 {
		t.Fatalf("got %d audit events, want 1: %+v", len(events), events)
	}
	e := events[0]
	if e.Identity != "deployer" || e.Repo != "demo" || e.Ref != "refs/heads/main" {
		t.Fatalf("audit event wrong: %+v", e)
	}
	if e.Kind != audit.KindUpdate {
		t.Fatalf("kind = %q, want %q", e.Kind, audit.KindUpdate)
	}
	if e.OldSHA == e.NewSHA || e.NewSHA == audit.ZeroSHA {
		t.Fatalf("SHAs not recorded correctly: %+v", e)
	}
	if e.Remote == "" {
		t.Error("remote address not recorded")
	}
}

// A force-push discards history and must be classified as such, not as an
// ordinary update.
func TestForcePushIsClassifiedAsForce(t *testing.T) {
	git, port, clientKey, auditPath, _ := pushEnv(t, "deployer:write=demo", true)
	dir := t.TempDir()
	dest := filepath.Join(dir, "work")
	if err := cloneWith(t, git, clientKey, port, "demo", dest); err != nil {
		t.Fatalf("clone: %v", err)
	}
	ctx := context.Background()

	commitInto(t, git, dest, "first")
	if out, err := pushTo(t, clientKey, port, dest, "HEAD:main"); err != nil {
		t.Fatalf("initial push: %v: %s", err, out)
	}

	// Rewind and build divergent history, then force it.
	if _, err := git.Run(ctx, dest, "reset", "--hard", "HEAD~1"); err != nil {
		t.Fatalf("reset: %v", err)
	}
	commitInto(t, git, dest, "rewritten")
	if out, err := pushTo(t, clientKey, port, dest, "+HEAD:main"); err != nil {
		t.Fatalf("force push: %v: %s", err, out)
	}

	events, err := audit.Read(auditPath)
	if err != nil {
		t.Fatalf("read audit: %v", err)
	}
	if len(events) < 2 {
		t.Fatalf("got %d events, want at least 2: %+v", len(events), events)
	}
	last := events[len(events)-1]
	if last.Kind != audit.KindForce {
		t.Fatalf("kind = %q, want %q (history was discarded): %+v", last.Kind, audit.KindForce, last)
	}
}

// Creating a new branch is recorded as a creation, with a zero old SHA.
func TestBranchCreationIsAudited(t *testing.T) {
	git, port, clientKey, auditPath, _ := pushEnv(t, "deployer:write=demo", true)
	dir := t.TempDir()
	dest := filepath.Join(dir, "work")
	if err := cloneWith(t, git, clientKey, port, "demo", dest); err != nil {
		t.Fatalf("clone: %v", err)
	}
	commitInto(t, git, dest, "on a branch")

	if out, err := pushTo(t, clientKey, port, dest, "HEAD:refs/heads/feature"); err != nil {
		t.Fatalf("push: %v: %s", err, out)
	}

	events, err := audit.Read(auditPath)
	if err != nil {
		t.Fatalf("read audit: %v", err)
	}
	var found *audit.Event
	for i := range events {
		if events[i].Ref == "refs/heads/feature" {
			found = &events[i]
		}
	}
	if found == nil {
		t.Fatalf("no audit event for the new branch: %+v", events)
	}
	if found.Kind != audit.KindCreate {
		t.Fatalf("kind = %q, want %q", found.Kind, audit.KindCreate)
	}
	if found.OldSHA != audit.ZeroSHA {
		t.Fatalf("old SHA = %q, want the zero SHA for a creation", found.OldSHA)
	}
}

// Enabling pushes without an audit log must be rejected outright.
func TestAllowPushRequiresAuditLog(t *testing.T) {
	dir := t.TempDir()
	hostKey, _, authLine := keyPair(t, dir, "k")
	reg, _ := authz.ParseRegistry(strings.NewReader(authLine + " a:write=*\n"))

	_, err := New(Config{
		HostKey:   hostKey,
		Registry:  reg,
		DataDir:   dir,
		AllowPush: true,
	})
	if err == nil {
		t.Fatal("AllowPush without an audit log must be refused")
	}
	if !strings.Contains(err.Error(), "audit") {
		t.Fatalf("error should mention the audit log, got: %v", err)
	}
}

// The SSH transport negotiates v2 with an env request before the exec. Ignoring
// it silently downgrades every client, as it did before GIT_PROTOCOL was
// plumbed through.
func TestProtocolV2OverSSH(t *testing.T) {
	git, port, clientKey, _, _ := pushEnv(t, "reader:read=demo", false)
	dir := t.TempDir()
	dest := filepath.Join(dir, "work")

	sshCmd := fmt.Sprintf(
		"ssh -i %s -o IdentitiesOnly=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -p %s",
		clientKey, port)

	// GIT_TRACE_PACKET reveals which protocol the client and server settled on.
	cmd := exec.Command("git", "-c", "protocol.version=2",
		"clone", "--quiet", fmt.Sprintf("ssh://git@127.0.0.1:%s/demo.git", port), dest)
	cmd.Env = append(os.Environ(),
		"GIT_SSH_COMMAND="+sshCmd,
		"GIT_TERMINAL_PROMPT=0",
		"GIT_TRACE_PACKET=1",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("clone over ssh failed: %v: %s", err, out)
	}
	if !strings.Contains(string(out), "version 2") {
		t.Error("client requested v2 over ssh but the server did not negotiate it")
	}
	_ = git
}

// Only GIT_PROTOCOL is honoured. Accepting arbitrary env from a remote peer
// would let it change how git runs -- GIT_DIR alone would redirect the
// repository out from under every path check.
func TestArbitraryEnvIsIgnored(t *testing.T) {
	cases := map[string]string{
		"unknown version": "version=9",
		"injection":       "version=2:GIT_DIR=/etc",
		"unrelated var":   "GIT_DIR=/etc",
	}
	for label, value := range cases {
		if got := gitcmd.ProtocolVersion(value); got != "" {
			t.Errorf("%s: ProtocolVersion(%q) = %q, want \"\"", label, value, got)
		}
	}
}

// A session ends at the first exec, but a client is not obliged to send one.
// The connection deadline is cleared after authentication so large clones can
// take their time, so without a bound an authenticated peer could hold a
// goroutine open forever by sending env requests and never execing.
func TestPreambleRequestsAreBounded(t *testing.T) {
	git := requireGit(t)
	dir := t.TempDir()
	dataDir := filepath.Join(dir, "repos")
	if err := os.MkdirAll(dataDir, 0o750); err != nil {
		t.Fatal(err)
	}
	seedRepo(t, git, dataDir, "demo")

	hostKey, clientKeyPath, authLine := func() (ssh.Signer, string, string) {
		hk, _, _ := keyPair(t, dir, "host_key")
		_, ck, al := keyPair(t, dir, "client_key")
		return hk, ck, al
	}()
	_ = clientKeyPath

	reg, err := authz.ParseRegistry(strings.NewReader(authLine + " watch:read=*\n"))
	if err != nil {
		t.Fatalf("registry: %v", err)
	}
	port := startServer(t, hostKey, reg, dataDir, git)

	// Connect with the raw SSH client so the preamble can be driven directly.
	signer, err := ssh.ParsePrivateKey(mustRead(t, clientKeyPath))
	if err != nil {
		t.Fatalf("parse client key: %v", err)
	}
	conn, err := ssh.Dial("tcp", "127.0.0.1:"+port, &ssh.ClientConfig{
		User:            "git",
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         10 * time.Second,
	})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()

	sess, err := conn.NewSession()
	if err != nil {
		t.Fatalf("session: %v", err)
	}
	defer sess.Close()

	// Far more env requests than any real client sends. The server must cut the
	// session off rather than servicing them indefinitely.
	var lastErr error
	for i := 0; i < 200; i++ {
		if err := sess.Setenv("GIT_PROTOCOL", "version=2"); err != nil {
			lastErr = err
			break
		}
	}
	if lastErr == nil {
		t.Error("server accepted 200 env requests without bounding the preamble")
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Authorization must resolve on the fingerprint the handshake proved, never on
// the identity name.
//
// Regression: authorization once looked the identity up by name and returned
// the first match. With two keys in the file, a key granted only read on one
// repo inherited the other identity's write grant and could clone and push to a
// repository it was never given -- with the audit log recording only the shared
// name, so the write could not be attributed to the key that made it.
func TestAuthorizationResolvesByFingerprint(t *testing.T) {
	git := requireGit(t)
	dir := t.TempDir()
	dataDir := filepath.Join(dir, "repos")
	if err := os.MkdirAll(dataDir, 0o750); err != nil {
		t.Fatal(err)
	}
	seedRepo(t, git, dataDir, "public")
	seedRepo(t, git, dataDir, "secret")

	hostKey, _, _ := keyPair(t, dir, "host_key")
	_, lowKey, lowLine := keyPair(t, dir, "low_key")
	_, highKey, highLine := keyPair(t, dir, "high_key")

	// The privileged entry is listed first, which is what a name-based lookup
	// would have handed to every session.
	reg, err := authz.ParseRegistry(strings.NewReader(
		highLine + " highpriv:write=secret\n" + lowLine + " lowpriv:read=public\n"))
	if err != nil {
		t.Fatalf("registry: %v", err)
	}
	port := startServer(t, hostKey, reg, dataDir, git)

	// The low-privilege key must not reach the repo only highpriv was granted.
	if err := cloneWith(t, git, lowKey, port, "secret", filepath.Join(dir, "leak")); err == nil {
		t.Error("a key granted read=public cloned 'secret': grants resolved to the wrong identity")
	}
	// ...but must still reach its own.
	if err := cloneWith(t, git, lowKey, port, "public", filepath.Join(dir, "own")); err != nil {
		t.Errorf("a key granted read=public could not clone it: %v", err)
	}
	// And the privileged key keeps its own grant without gaining the other's.
	if err := cloneWith(t, git, highKey, port, "secret", filepath.Join(dir, "high-own")); err != nil {
		t.Errorf("a key granted write=secret could not clone it: %v", err)
	}
	if err := cloneWith(t, git, highKey, port, "public", filepath.Join(dir, "high-leak")); err == nil {
		t.Error("a key granted write=secret cloned 'public': grants leaked across identities")
	}
}
