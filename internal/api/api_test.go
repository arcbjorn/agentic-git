package api

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/arcbjorn/agentic-git/internal/authz"
	"github.com/arcbjorn/agentic-git/internal/config"
	"github.com/arcbjorn/agentic-git/internal/gitcmd"
	"github.com/arcbjorn/agentic-git/internal/query"
)

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// testAPI builds a server over two real repositories: "visible" and "secret".
// Having both is what makes the scope tests meaningful — a caller granted one
// must not be able to see or read the other.
func testAPI(t *testing.T, grant string) (*httptest.Server, string) {
	t.Helper()
	git := &gitcmd.Runner{Timeout: 60 * time.Second}
	if err := git.Available(); err != nil {
		t.Skipf("git unavailable: %v", err)
	}
	ctx := context.Background()
	dataDir := t.TempDir()

	for _, name := range []string{"visible", "secret"} {
		work := t.TempDir()
		run := func(args ...string) {
			t.Helper()
			if _, err := git.Run(ctx, work, args...); err != nil {
				t.Fatalf("git %v: %v", args, err)
			}
		}
		run("init", "--quiet", "-b", "main")
		run("config", "user.email", "d@e.com")
		run("config", "user.name", "D")
		if err := os.WriteFile(filepath.Join(work, "README.md"),
			[]byte("# "+name+"\n\nneedle here\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		run("add", ".")
		run("commit", "--quiet", "-m", "initial "+name)
		if _, err := git.Run(ctx, "", "clone", "--mirror", "--",
			work, filepath.Join(dataDir, name+".git")); err != nil {
			t.Fatal(err)
		}
	}

	token, hash, err := GenerateToken()
	if err != nil {
		t.Fatal(err)
	}
	tokens, err := ParseTokens(strings.NewReader(hash + " " + grant + "\n"))
	if err != nil {
		t.Fatalf("tokens: %v", err)
	}

	cfg := &config.Config{
		DataDir: dataDir,
		Repos: []config.Repo{
			{Name: "visible", Source: "https://example.com/visible.git"},
			{Name: "secret", Source: "https://example.com/secret.git"},
		},
	}
	srv, err := New(Config{
		DataDir: dataDir,
		Tokens:  tokens,
		Git:     git,
		Repos:   cfg,
		Logger:  quiet(),
	})
	if err != nil {
		t.Fatalf("new api: %v", err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts, token
}

func get(t *testing.T, ts *httptest.Server, token, path string) (int, map[string]any) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, ts.URL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	// Every response must be JSON, including errors: an agent should never
	// have to guess whether it got a body it can parse.
	if ct := resp.Header.Get("Content-Type"); !strings.Contains(ct, "application/json") {
		t.Fatalf("Content-Type = %q, want JSON (path %s)", ct, path)
	}
	var body map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode %s: %v", path, err)
	}
	return resp.StatusCode, body
}

func TestHealthNeedsNoAuth(t *testing.T) {
	ts, _ := testAPI(t, "watch:read=*")
	status, body := get(t, ts, "", "/v1/health")
	if status != http.StatusOK {
		t.Fatalf("status = %d", status)
	}
	if body["status"] != "ok" {
		t.Fatalf("body = %v", body)
	}
}

func TestMissingTokenIsUnauthorized(t *testing.T) {
	ts, _ := testAPI(t, "watch:read=*")
	for _, path := range []string{
		"/v1/repos",
		"/v1/repos/visible/refs",
		"/v1/repos/visible/log",
	} {
		status, _ := get(t, ts, "", path)
		if status != http.StatusUnauthorized {
			t.Errorf("%s without a token: status = %d, want 401", path, status)
		}
	}
}

func TestUnknownTokenIsUnauthorized(t *testing.T) {
	ts, _ := testAPI(t, "watch:read=*")
	status, _ := get(t, ts, "not-a-real-token", "/v1/repos")
	if status != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", status)
	}
}

func TestReposListsOnlyReadableRepos(t *testing.T) {
	ts, token := testAPI(t, "scoped:read=visible")
	status, body := get(t, ts, token, "/v1/repos")
	if status != http.StatusOK {
		t.Fatalf("status = %d", status)
	}
	repos, _ := body["repos"].([]any)
	if len(repos) != 1 {
		t.Fatalf("got %d repos, want only the granted one: %v", len(repos), repos)
	}
	first, _ := repos[0].(map[string]any)
	if first["name"] != "visible" {
		t.Fatalf("listed the wrong repo: %v", first)
	}
}

// An ungranted repository must be indistinguishable from one that does not
// exist, or the API becomes an enumeration oracle.
func TestUngrantedRepoIsNotFound(t *testing.T) {
	ts, token := testAPI(t, "scoped:read=visible")

	statusSecret, bodySecret := get(t, ts, token, "/v1/repos/secret/refs")
	statusAbsent, bodyAbsent := get(t, ts, token, "/v1/repos/nosuchrepo/refs")

	if statusSecret != http.StatusNotFound {
		t.Fatalf("ungranted repo: status = %d, want 404", statusSecret)
	}
	if statusAbsent != http.StatusNotFound {
		t.Fatalf("absent repo: status = %d, want 404", statusAbsent)
	}
	if bodySecret["error"] != bodyAbsent["error"] {
		t.Fatalf("responses differ and leak existence: %q vs %q",
			bodySecret["error"], bodyAbsent["error"])
	}
}

func TestRefsLogTreeBlob(t *testing.T) {
	ts, token := testAPI(t, "watch:read=*")

	status, body := get(t, ts, token, "/v1/repos/visible/refs")
	if status != http.StatusOK {
		t.Fatalf("refs status = %d", status)
	}
	if refs, _ := body["refs"].([]any); len(refs) == 0 {
		t.Fatal("no refs returned")
	}

	status, body = get(t, ts, token, "/v1/repos/visible/log?limit=5")
	if status != http.StatusOK {
		t.Fatalf("log status = %d", status)
	}
	commits, _ := body["commits"].([]any)
	if len(commits) == 0 {
		t.Fatal("no commits returned")
	}
	first, _ := commits[0].(map[string]any)
	if first["subject"] != "initial visible" {
		t.Fatalf("unexpected subject: %v", first["subject"])
	}

	status, body = get(t, ts, token, "/v1/repos/visible/tree")
	if status != http.StatusOK {
		t.Fatalf("tree status = %d", status)
	}
	if entries, _ := body["entries"].([]any); len(entries) == 0 {
		t.Fatal("no tree entries returned")
	}

	status, body = get(t, ts, token, "/v1/repos/visible/blob?path=README.md")
	if status != http.StatusOK {
		t.Fatalf("blob status = %d", status)
	}
	content, _ := body["content"].(string)
	if !strings.Contains(content, "needle here") {
		t.Fatalf("blob content wrong: %q", content)
	}
}

func TestSearch(t *testing.T) {
	ts, token := testAPI(t, "watch:read=*")
	status, body := get(t, ts, token, "/v1/repos/visible/search?q=needle")
	if status != http.StatusOK {
		t.Fatalf("status = %d", status)
	}
	hits, _ := body["hits"].([]any)
	if len(hits) == 0 {
		t.Fatal("no hits for a string that is present")
	}
}

func TestSearchWithoutQueryIsBadRequest(t *testing.T) {
	ts, token := testAPI(t, "watch:read=*")
	status, _ := get(t, ts, token, "/v1/repos/visible/search")
	if status != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", status)
	}
}

// A missing ref is a normal answer, not a server error.
func TestUnknownRefIsNotFoundNotServerError(t *testing.T) {
	ts, token := testAPI(t, "watch:read=*")
	status, _ := get(t, ts, token, "/v1/repos/visible/log?ref=no-such-branch")
	if status != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", status)
	}
}

// Repository names in the path must not escape the data directory.
func TestPathTraversalInRepoName(t *testing.T) {
	ts, token := testAPI(t, "watch:read=*")
	for _, path := range []string{
		"/v1/repos/..%2f..%2fetc/refs",
		"/v1/repos/.../refs",
		"/v1/repos/-flag/refs",
	} {
		status, _ := get(t, ts, token, path)
		if status == http.StatusOK {
			t.Errorf("%s returned 200; traversal was not rejected", path)
		}
	}
}

// Empty results must serialize as [] rather than null, so a client can iterate
// without a nil check.
func TestEmptyResultsAreArraysNotNull(t *testing.T) {
	ts, token := testAPI(t, "watch:read=*")
	status, body := get(t, ts, token, "/v1/repos/visible/search?q=definitely-absent-xyzzy")
	if status != http.StatusOK {
		t.Fatalf("status = %d", status)
	}
	hits, ok := body["hits"]
	if !ok {
		t.Fatal("hits key missing")
	}
	if hits == nil {
		t.Fatal("hits serialized as null; want an empty array")
	}
	if _, isSlice := hits.([]any); !isSlice {
		t.Fatalf("hits = %T, want an array", hits)
	}
}

func TestDiffEndpoint(t *testing.T) {
	ts, token := testAPI(t, "watch:read=*")
	// A single-commit repo has no parent, so this must 404 rather than 500.
	status, _ := get(t, ts, token, "/v1/repos/visible/diff")
	if status != http.StatusNotFound && status != http.StatusBadRequest {
		t.Fatalf("diff against a missing parent: status = %d", status)
	}
}

func TestTokenParsing(t *testing.T) {
	token, hash, err := GenerateToken()
	if err != nil {
		t.Fatal(err)
	}
	tokens, err := ParseTokens(strings.NewReader(
		"# a comment\n\n" + hash + " watch:read=*\n"))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}

	id, ok := LookupToken(tokens, token)
	if !ok {
		t.Fatal("generated token did not resolve")
	}
	if id.Name != "watch" {
		t.Fatalf("name = %q", id.Name)
	}
	if _, ok := LookupToken(tokens, "wrong-token"); ok {
		t.Fatal("an unknown token resolved")
	}
	if _, ok := LookupToken(tokens, ""); ok {
		t.Fatal("an empty token resolved")
	}
}

// The plaintext token must never appear in the file that stores it.
func TestTokenFileStoresOnlyHashes(t *testing.T) {
	token, hash, err := GenerateToken()
	if err != nil {
		t.Fatal(err)
	}
	line := hash + " watch:read=*"
	if strings.Contains(line, token) {
		t.Fatal("the token file line contains the plaintext token")
	}
	if len(hash) != 64 {
		t.Fatalf("hash length = %d, want 64 hex chars", len(hash))
	}
}

func TestParseTokensRejectsBadEntries(t *testing.T) {
	_, hash, _ := GenerateToken()
	cases := map[string]string{
		"no grant":       hash + "\n",
		"not a digest":   "nothex watch:read=*\n",
		"short digest":   "abcd watch:read=*\n",
		"no grants":      hash + " watch:\n",
		"unknown grant":  hash + " watch:exec=*\n",
		"duplicate hash": hash + " a:read=*\n" + hash + " b:read=*\n",
	}
	for label, body := range cases {
		if _, err := ParseTokens(strings.NewReader(body)); err == nil {
			t.Errorf("%s: expected an error", label)
		}
	}
}

// Two tokens sharing an identity name are refused, matching authorized_keys.
//
// A token can push over smart HTTP, and the audit log records the identity
// name. If two live tokens both call themselves "worker" then a recorded push
// does not identify which credential made it, and revoking the wrong one leaves
// the write path open.
func TestParseTokensRejectsDuplicateNames(t *testing.T) {
	_, first, _ := GenerateToken()
	_, second, _ := GenerateToken()

	body := first + " worker:read=odin\n" + second + " worker:write=scratch\n"
	_, err := ParseTokens(strings.NewReader(body))
	if err == nil {
		t.Fatal("expected two tokens named \"worker\" to be rejected")
	}
	if !strings.Contains(err.Error(), "already used by another token") {
		t.Errorf("unexpected error: %v", err)
	}

	// Distinct names remain fine, so the check does not reject a valid file.
	ok := first + " worker:read=odin\n" + second + " deployer:write=scratch\n"
	if _, err := ParseTokens(strings.NewReader(ok)); err != nil {
		t.Errorf("distinct names should load: %v", err)
	}
}

func TestLimitsAreEnforcedByQueryLayer(t *testing.T) {
	// The API passes limits straight through, so the clamp lives in query.
	// This guards against the API growing its own unbounded path later.
	if query.MaxLimit <= 0 || query.MaxLimit > 1000 {
		t.Fatalf("query.MaxLimit = %d, which is not a sane bound", query.MaxLimit)
	}
	ts, token := testAPI(t, "watch:read=*")
	status, body := get(t, ts, token, "/v1/repos/visible/log?limit=999999")
	if status != http.StatusOK {
		t.Fatalf("an oversized limit should be clamped, not rejected: %d", status)
	}
	commits, _ := body["commits"].([]any)
	if len(commits) > query.MaxLimit {
		t.Fatalf("returned %d commits, above MaxLimit %d", len(commits), query.MaxLimit)
	}
}

func TestIdentityFromEmptyContextIsNil(t *testing.T) {
	if id := identityFrom(context.Background()); id != nil {
		t.Fatal("an empty context must yield no identity")
	}
	var nilID *authz.Identity
	if identityName(nilID) != "(none)" {
		t.Fatal("nil identity should render as (none)")
	}
}
