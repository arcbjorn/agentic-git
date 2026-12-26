package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/arcbjorn/agentic-git/internal/config"
	"github.com/arcbjorn/agentic-git/internal/store"
	"github.com/arcbjorn/agentic-git/pkg/gitcmd"
)

// The mirror runs in a process of its own, so the listing has to follow its file.
func TestReposFollowTheMirrorAndKnowNativeOnes(t *testing.T) {
	git := &gitcmd.Runner{}
	if err := git.Available(); err != nil {
		t.Skipf("git unavailable: %v", err)
	}
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "here.git"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "here.git", "HEAD"), []byte("ref: refs/heads/main\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	state := filepath.Join(dir, "state.json")
	seen, err := store.Open(state)
	if err != nil {
		t.Fatal(err)
	}
	token, hash, err := GenerateToken()
	if err != nil {
		t.Fatal(err)
	}
	tokens, err := ParseTokens(strings.NewReader(hash + " reader:read=*\n"))
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(Config{DataDir: dir, Tokens: tokens, Git: git, Store: seen, Logger: quiet(), Repos: &config.Config{
		DataDir: dir,
		Repos:   []config.Repo{{Name: "copy", Source: "https://example.com/copy.git"}, {Name: "here"}, {Name: "gone"}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	list := func() map[string]repoSummary {
		t.Helper()
		status, body := get(t, ts, token, "/v1/repos")
		if status != http.StatusOK {
			t.Fatalf("status %d: %v", status, body)
		}
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		var answer struct{ Repos []repoSummary }
		if err := json.Unmarshal(raw, &answer); err != nil {
			t.Fatal(err)
		}
		byName := map[string]repoSummary{}
		for _, repo := range answer.Repos {
			byName[repo.Name] = repo
		}
		return byName
	}

	before := list()
	if before["copy"].Healthy {
		t.Fatal("a mirror that was never made is healthy")
	}
	if here := before["here"]; !here.Native || !here.Healthy {
		t.Fatalf("a native repository that is there: %+v", here)
	}
	if gone := before["gone"]; !gone.Native || gone.Healthy {
		t.Fatalf("a native repository that is not there: %+v", gone)
	}

	mirror, err := store.Open(state)
	if err != nil {
		t.Fatal(err)
	}
	mirror.RecordSuccess("copy", time.Now().UTC(), "abc", 1, 1)
	if err := mirror.Save(); err != nil {
		t.Fatal(err)
	}
	if after := list()["copy"]; !after.Healthy || after.LastSuccess == "" {
		t.Fatalf("the listing did not follow the mirror: %+v", after)
	}
}
