package githttp

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/arcbjorn/agentic-git/internal/audit"
	"github.com/arcbjorn/agentic-git/internal/authz"
	"github.com/arcbjorn/agentic-git/internal/gitcmd"
)

// These tests drive the real git binary against a real HTTP listener. Anything
// less would not exercise the part most likely to break: whether an actual git
// client accepts what this server sends on the wire.

func requireGit(t *testing.T) *gitcmd.Runner {
	t.Helper()
	r := &gitcmd.Runner{Timeout: 60 * time.Second}
	if err := r.Available(); err != nil {
		t.Skipf("git unavailable: %v", err)
	}
	return r
}

func quietLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// seedRepo creates a bare repo with one commit, as a mirror would hold.
func seedRepo(t *testing.T, git *gitcmd.Runner, dataDir, name string) {
	t.Helper()
	ctx := context.Background()
	work := t.TempDir()
	run := func(dir string, args ...string) {
		t.Helper()
		if _, err := git.Run(ctx, dir, args...); err != nil {
			t.Fatalf("git %s: %v", strings.Join(args, " "), err)
		}
	}
	run(work, "init", "--quiet", "-b", "main")
	run(work, "config", "user.email", "t@example.com")
	run(work, "config", "user.name", "T")
	if err := os.WriteFile(filepath.Join(work, "README.md"), []byte("hi\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run(work, "add", "README.md")
	run(work, "commit", "--quiet", "-m", "initial")

	bare := filepath.Join(dataDir, name+".git")
	run("", "clone", "--bare", "--quiet", work, bare)
}

// emptyRepo creates a bare repo with no commits, as `init` would.
func emptyRepo(t *testing.T, git *gitcmd.Runner, dataDir, name string) {
	t.Helper()
	if _, err := git.Run(context.Background(), "", "init", "--bare", "--quiet", filepath.Join(dataDir, name+".git")); err != nil {
		t.Fatalf("init bare: %v", err)
	}
}

// tokenFor builds a token table holding one grant, returning the plaintext.
func tokenFor(t *testing.T, grant string) (map[string]*authz.Identity, string) {
	t.Helper()
	id, err := authz.ParseGrant(grant)
	if err != nil {
		t.Fatalf("grant %q: %v", grant, err)
	}
	const token = "test-token-value"
	sum := sha256.Sum256([]byte(token))
	return map[string]*authz.Identity{hex.EncodeToString(sum[:]): id}, token
}

// testEnv starts a server and returns it with the data dir and audit path.
func testEnv(t *testing.T, cfg Config) (*httptest.Server, string) {
	t.Helper()
	if cfg.Logger == nil {
		cfg.Logger = quietLogger()
	}
	srv, err := New(cfg)
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts, cfg.DataDir
}

// gitURL embeds the token as the Basic-auth password, which is how a git client
// carries a token.
func gitURL(ts *httptest.Server, token, repo string) string {
	return strings.Replace(ts.URL, "://", "://git:"+token+"@", 1) + "/" + repo + ".git"
}

// runGit executes the real git binary, which is the point of these tests.
func runGit(t *testing.T, dir string, args ...string) (string, error) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"GIT_TERMINAL_PROMPT=0",
		"GIT_CONFIG_NOSYSTEM=1",
		"HOME="+t.TempDir(),
	)
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func TestCloneOverHTTP(t *testing.T) {
	git := requireGit(t)
	dataDir := t.TempDir()
	seedRepo(t, git, dataDir, "demo")
	tokens, token := tokenFor(t, "reader:read=demo")

	ts, _ := testEnv(t, Config{DataDir: dataDir, Tokens: tokens, Git: git})

	dest := filepath.Join(t.TempDir(), "work")
	if out, err := runGit(t, t.TempDir(), "clone", "--quiet", gitURL(ts, token, "demo"), dest); err != nil {
		t.Fatalf("clone over http failed: %v: %s", err, out)
	}
	if _, err := os.Stat(filepath.Join(dest, "README.md")); err != nil {
		t.Fatalf("cloned tree is missing the file: %v", err)
	}
}

func TestCloneRejectedWithoutToken(t *testing.T) {
	git := requireGit(t)
	dataDir := t.TempDir()
	seedRepo(t, git, dataDir, "demo")
	tokens, _ := tokenFor(t, "reader:read=demo")

	ts, _ := testEnv(t, Config{DataDir: dataDir, Tokens: tokens, Git: git})

	dest := filepath.Join(t.TempDir(), "work")
	if _, err := runGit(t, t.TempDir(), "clone", "--quiet", ts.URL+"/demo.git", dest); err == nil {
		t.Fatal("clone succeeded with no credential")
	}
}

// A repo outside the token's grant must look identical to one that is absent.
func TestCloneDeniedForUngrantedRepo(t *testing.T) {
	git := requireGit(t)
	dataDir := t.TempDir()
	seedRepo(t, git, dataDir, "demo")
	seedRepo(t, git, dataDir, "secret")
	tokens, token := tokenFor(t, "reader:read=demo")

	ts, _ := testEnv(t, Config{DataDir: dataDir, Tokens: tokens, Git: git})

	dest := filepath.Join(t.TempDir(), "work")
	out, err := runGit(t, t.TempDir(), "clone", "--quiet", gitURL(ts, token, "secret"), dest)
	if err == nil {
		t.Fatal("clone succeeded for a repo outside the grant")
	}
	if strings.Contains(strings.ToLower(out), "forbidden") {
		t.Errorf("denial should not distinguish existence, got: %s", out)
	}
}

// Mirrors stay read-only unless the flag is set, matching the SSH server.
func TestPushToMirrorRefusedByDefault(t *testing.T) {
	git := requireGit(t)
	dataDir := t.TempDir()
	seedRepo(t, git, dataDir, "demo")
	tokens, token := tokenFor(t, "deployer:write=demo")

	ts, _ := testEnv(t, Config{DataDir: dataDir, Tokens: tokens, Git: git})

	dest := filepath.Join(t.TempDir(), "work")
	url := gitURL(ts, token, "demo")
	if out, err := runGit(t, t.TempDir(), "clone", "--quiet", url, dest); err != nil {
		t.Fatalf("clone: %v: %s", err, out)
	}
	if out, err := runGit(t, dest, "-c", "user.email=t@e.com", "-c", "user.name=T",
		"commit", "--quiet", "--allow-empty", "-m", "x"); err != nil {
		t.Fatalf("commit: %v: %s", err, out)
	}

	if _, err := runGit(t, dest, "push", "origin", "HEAD:main"); err == nil {
		t.Fatal("push to a mirror succeeded while the server was read-only")
	}
}

// The full write path: a native repo accepts a push over HTTP without
// -allow-push, and the write is audited.
func TestPushToNativeRepoOverHTTP(t *testing.T) {
	git := requireGit(t)
	dataDir := t.TempDir()
	emptyRepo(t, git, dataDir, "scratch")
	tokens, token := tokenFor(t, "deployer:write=scratch")

	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	auditLog, err := audit.Open(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	defer auditLog.Close()

	ts, _ := testEnv(t, Config{
		DataDir:  dataDir,
		Tokens:   tokens,
		Git:      git,
		Audit:    auditLog,
		IsNative: func(name string) bool { return name == "scratch" },
	})

	// Build a local repo and push it up, which is how a native repo gets its
	// first content.
	work := t.TempDir()
	for _, args := range [][]string{
		{"init", "--quiet", "-b", "main"},
		{"config", "user.email", "t@example.com"},
		{"config", "user.name", "T"},
		{"commit", "--quiet", "--allow-empty", "-m", "first"},
		{"remote", "add", "origin", gitURL(ts, token, "scratch")},
	} {
		if out, err := runGit(t, work, args...); err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
	}

	if out, err := runGit(t, work, "push", "--quiet", "origin", "main"); err != nil {
		t.Fatalf("push to native repo over http failed: %v: %s", err, out)
	}

	// The bare repo must carry the commit.
	res, err := git.Run(context.Background(), filepath.Join(dataDir, "scratch.git"), "log", "--oneline", "-1", "main")
	if err != nil {
		t.Fatalf("read pushed ref: %v", err)
	}
	if !strings.Contains(res.Stdout, "first") {
		t.Fatalf("pushed commit missing: %q", res.Stdout)
	}

	// And the write must be attributable.
	events, err := audit.Read(auditPath)
	if err != nil {
		t.Fatalf("read audit: %v", err)
	}
	if len(events) == 0 {
		t.Fatal("push over http was not audited")
	}
	if events[0].Identity != "deployer" || events[0].Repo != "scratch" {
		t.Errorf("unexpected audit event: %+v", events[0])
	}
	if events[0].Kind != audit.KindCreate {
		t.Errorf("kind = %q, want create for a new branch", events[0].Kind)
	}
}

// Being native widens which repos accept writes, never who may write them.
func TestPushToNativeRepoStillNeedsWriteGrant(t *testing.T) {
	git := requireGit(t)
	dataDir := t.TempDir()
	seedRepo(t, git, dataDir, "scratch")
	tokens, token := tokenFor(t, "reader:read=scratch")

	auditLog, err := audit.Open(filepath.Join(t.TempDir(), "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer auditLog.Close()

	ts, _ := testEnv(t, Config{
		DataDir:  dataDir,
		Tokens:   tokens,
		Git:      git,
		Audit:    auditLog,
		IsNative: func(string) bool { return true },
	})

	dest := filepath.Join(t.TempDir(), "work")
	url := gitURL(ts, token, "scratch")
	if out, err := runGit(t, t.TempDir(), "clone", "--quiet", url, dest); err != nil {
		t.Fatalf("clone: %v: %s", err, out)
	}
	if out, err := runGit(t, dest, "-c", "user.email=t@e.com", "-c", "user.name=T",
		"commit", "--quiet", "--allow-empty", "-m", "x"); err != nil {
		t.Fatalf("commit: %v: %s", err, out)
	}

	if _, err := runGit(t, dest, "push", "origin", "HEAD:main"); err == nil {
		t.Fatal("push succeeded without a write grant")
	}
}

// The dumb protocol would expose the object database over static paths, so a
// request without a service parameter is refused rather than falling back.
func TestDumbProtocolRefused(t *testing.T) {
	git := requireGit(t)
	dataDir := t.TempDir()
	seedRepo(t, git, dataDir, "demo")
	tokens, token := tokenFor(t, "reader:read=demo")

	ts, _ := testEnv(t, Config{DataDir: dataDir, Tokens: tokens, Git: git})

	req, err := http.NewRequest("GET", ts.URL+"/demo.git/info/refs", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("status = %d, want 403 for a dumb-protocol request", resp.StatusCode)
	}
}

// An agent holding an API token should be able to use it here unchanged.
func TestBearerTokenIsAccepted(t *testing.T) {
	git := requireGit(t)
	dataDir := t.TempDir()
	seedRepo(t, git, dataDir, "demo")
	tokens, token := tokenFor(t, "reader:read=demo")

	ts, _ := testEnv(t, Config{DataDir: dataDir, Tokens: tokens, Git: git})

	req, err := http.NewRequest("GET", ts.URL+"/demo.git/info/refs?service=git-upload-pack", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	body, _ := io.ReadAll(resp.Body)
	if !strings.HasPrefix(string(body), "001e# service=git-upload-pack") {
		t.Errorf("advertisement is malformed: %q", string(body[:min(60, len(body))]))
	}
}

// The token file stores only digests, so LookupToken must reject a value that
// is not a live credential.
func TestUnknownTokenRejected(t *testing.T) {
	git := requireGit(t)
	dataDir := t.TempDir()
	seedRepo(t, git, dataDir, "demo")
	tokens, _ := tokenFor(t, "reader:read=demo")

	ts, _ := testEnv(t, Config{DataDir: dataDir, Tokens: tokens, Git: git})

	req, err := http.NewRequest("GET", ts.URL+"/demo.git/info/refs?service=git-upload-pack", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer not-a-real-token")
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", resp.StatusCode)
	}
}

// Git has requested protocol v2 by default since 2.26. Dropping the
// Git-Protocol header silently downgrades every client to v0, where a fetch
// must receive the server's entire ref advertisement first.
func TestProtocolV2IsNegotiated(t *testing.T) {
	git := requireGit(t)
	dataDir := t.TempDir()
	seedRepo(t, git, dataDir, "demo")
	tokens, token := tokenFor(t, "reader:read=demo")

	ts, _ := testEnv(t, Config{DataDir: dataDir, Tokens: tokens, Git: git})

	req, err := http.NewRequest("GET", ts.URL+"/demo.git/info/refs?service=git-upload-pack", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Git-Protocol", "version=2")

	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)

	if !strings.Contains(string(body), "version 2") {
		t.Errorf("v2 was requested but not advertised: %q", string(body[:min(80, len(body))]))
	}
}

// Without the header the server must stay on v0, rather than upgrading a client
// that did not ask for it.
func TestWithoutHeaderProtocolStaysV0(t *testing.T) {
	git := requireGit(t)
	dataDir := t.TempDir()
	seedRepo(t, git, dataDir, "demo")
	tokens, token := tokenFor(t, "reader:read=demo")

	ts, _ := testEnv(t, Config{DataDir: dataDir, Tokens: tokens, Git: git})

	req, err := http.NewRequest("GET", ts.URL+"/demo.git/info/refs?service=git-upload-pack", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)

	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)

	if strings.Contains(string(body), "version 2") {
		t.Error("server upgraded a client that did not request v2")
	}
}

// git-http-backend validates the RPC content type, and so does this. It is also
// a cheap CSRF defence: a browser form cannot send application/x-git-*-request,
// so a cross-origin POST cannot reach the git RPC with cached credentials.
func TestWrongContentTypeRejected(t *testing.T) {
	git := requireGit(t)
	dataDir := t.TempDir()
	seedRepo(t, git, dataDir, "demo")
	tokens, token := tokenFor(t, "reader:read=demo")

	ts, _ := testEnv(t, Config{DataDir: dataDir, Tokens: tokens, Git: git})

	post := func(contentType string) int {
		req, err := http.NewRequest("POST", ts.URL+"/demo.git/git-upload-pack",
			strings.NewReader("0000"))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", contentType)
		resp, err := ts.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		io.Copy(io.Discard, resp.Body)
		return resp.StatusCode
	}

	if got := post("text/plain"); got != http.StatusUnsupportedMediaType {
		t.Errorf("text/plain: status = %d, want 415", got)
	}
	if got := post(""); got != http.StatusUnsupportedMediaType {
		t.Errorf("empty: status = %d, want 415", got)
	}
	// The correct type must pass, including with parameters attached.
	if got := post("application/x-git-upload-pack-request"); got == http.StatusUnsupportedMediaType {
		t.Error("the correct content type was rejected")
	}
	if got := post("application/x-git-upload-pack-request; charset=utf-8"); got == http.StatusUnsupportedMediaType {
		t.Error("a parameterised content type was rejected")
	}
}

// Both Basic conventions are supported: token-as-password (GitLab's, and what a
// user:token@host URL produces) and token-as-username (GitHub's).
func TestBothBasicAuthConventions(t *testing.T) {
	git := requireGit(t)
	dataDir := t.TempDir()
	seedRepo(t, git, dataDir, "demo")
	tokens, token := tokenFor(t, "reader:read=demo")

	ts, _ := testEnv(t, Config{DataDir: dataDir, Tokens: tokens, Git: git})

	get := func(user, pass string) int {
		req, err := http.NewRequest("GET", ts.URL+"/demo.git/info/refs?service=git-upload-pack", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.SetBasicAuth(user, pass)
		resp, err := ts.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		io.Copy(io.Discard, resp.Body)
		return resp.StatusCode
	}

	if got := get("git", token); got != http.StatusOK {
		t.Errorf("token-as-password: status = %d, want 200", got)
	}
	if got := get(token, ""); got != http.StatusOK {
		t.Errorf("token-as-username: status = %d, want 200", got)
	}
	if got := get("git", "wrong"); got != http.StatusUnauthorized {
		t.Errorf("bad token: status = %d, want 401", got)
	}
}

// Fetch negotiation is bounded, since a client can pad a want/have list for
// free. The check happens before any header is written so the client gets a
// real 413 rather than a 200 carrying a truncated conversation.
func TestOversizedFetchRejected(t *testing.T) {
	git := requireGit(t)
	dataDir := t.TempDir()
	seedRepo(t, git, dataDir, "demo")
	tokens, token := tokenFor(t, "reader:read=demo")

	ts, _ := testEnv(t, Config{
		DataDir:          dataDir,
		Tokens:           tokens,
		Git:              git,
		MaxRequestBuffer: 1024,
	})

	req, err := http.NewRequest("POST", ts.URL+"/demo.git/git-upload-pack",
		strings.NewReader(strings.Repeat("x", 8192)))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/x-git-upload-pack-request")

	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body)

	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Errorf("status = %d, want 413", resp.StatusCode)
	}
}

// Regression: the request-size cap must not apply to pushes. There the body is
// the pack itself, so a byte limit becomes a limit on repository size -- an
// earlier version of this capped receive-pack and a large push died with
// "early EOF", which reads like a network fault rather than a policy.
func TestLargePushIsNotCapped(t *testing.T) {
	git := requireGit(t)
	dataDir := t.TempDir()
	emptyRepo(t, git, dataDir, "scratch")
	tokens, token := tokenFor(t, "deployer:write=scratch")

	auditLog, err := audit.Open(filepath.Join(t.TempDir(), "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer auditLog.Close()

	// A deliberately tiny cap: if it were applied to pushes, this could not
	// possibly succeed.
	ts, _ := testEnv(t, Config{
		DataDir:          dataDir,
		Tokens:           tokens,
		Git:              git,
		Audit:            auditLog,
		IsNative:         func(string) bool { return true },
		MaxRequestBuffer: 2048,
	})

	work := t.TempDir()
	// Incompressible content, so the pack really does exceed the cap.
	payload := make([]byte, 512*1024)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(work, "blob.bin"), payload, 0o644); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"init", "--quiet", "-b", "main"},
		{"config", "user.email", "t@example.com"},
		{"config", "user.name", "T"},
		{"add", "blob.bin"},
		{"commit", "--quiet", "-m", "large"},
		{"remote", "add", "origin", gitURL(ts, token, "scratch")},
	} {
		if out, err := runGit(t, work, args...); err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
	}

	if out, err := runGit(t, work, "push", "--quiet", "origin", "main"); err != nil {
		t.Fatalf("a push larger than MaxRequestBuffer must still succeed: %v: %s", err, out)
	}

	// And the data must have arrived intact, not merely been accepted.
	res, err := git.Run(context.Background(), filepath.Join(dataDir, "scratch.git"),
		"cat-file", "-s", "main:blob.bin")
	if err != nil {
		t.Fatalf("read pushed blob: %v", err)
	}
	if strings.TrimSpace(res.Stdout) != "524288" {
		t.Errorf("pushed blob size = %s, want 524288", strings.TrimSpace(res.Stdout))
	}
}
