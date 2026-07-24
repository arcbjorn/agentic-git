package config

import (
	"strings"
	"testing"
	"time"
)

func TestParseMinimal(t *testing.T) {
	cfg, err := Parse(strings.NewReader(`
[[repo]]
name = "infra"
source = "git@github.com:acme/infra.git"
`))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(cfg.Repos) != 1 {
		t.Fatalf("got %d repos, want 1", len(cfg.Repos))
	}
	if cfg.Repos[0].Name != "infra" {
		t.Fatalf("name = %q", cfg.Repos[0].Name)
	}
	if cfg.DefaultInterval != defaultInterval {
		t.Fatalf("default interval = %s", cfg.DefaultInterval)
	}
}

func TestParseFullConfig(t *testing.T) {
	cfg, err := Parse(strings.NewReader(`
# Mirror set
data_dir = "/srv/mirrors"
default_interval = "12h"

[[repo]]
name = "odin"
source = "git@github.com:arcbjorn/odin.git"
interval = "30m"

[[repo]]
name = "infra"   # trailing comment
source = "https://github.com/acme/infra.git"
`))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if cfg.DataDir != "/srv/mirrors" {
		t.Fatalf("data_dir = %q", cfg.DataDir)
	}
	if cfg.DefaultInterval != 12*time.Hour {
		t.Fatalf("default_interval = %s", cfg.DefaultInterval)
	}
	if len(cfg.Repos) != 2 {
		t.Fatalf("got %d repos, want 2", len(cfg.Repos))
	}
	odin, ok := cfg.Lookup("odin")
	if !ok {
		t.Fatal("odin not found")
	}
	if got := cfg.IntervalFor(odin); got != 30*time.Minute {
		t.Fatalf("odin interval = %s", got)
	}
	infra, _ := cfg.Lookup("infra")
	if got := cfg.IntervalFor(infra); got != 12*time.Hour {
		t.Fatalf("infra should inherit the default, got %s", got)
	}
	if got := cfg.Path("odin"); got != "/srv/mirrors/odin.git" {
		t.Fatalf("path = %q", got)
	}
}

// Repo names become filesystem paths and arrive from remote clients, so
// traversal and separators must be rejected outright.
func TestValidateNameRejectsUnsafe(t *testing.T) {
	bad := []string{
		"",
		"../etc",
		"..",
		"a/b",
		`a\b`,
		".hidden",
		"-flag",
		"has space",
		"semi;colon",
		"dollar$sign",
		"new\nline",
		strings.Repeat("x", 101),
	}
	for _, name := range bad {
		if err := ValidateName(name); err == nil {
			t.Errorf("ValidateName(%q) accepted an unsafe name", name)
		}
	}
}

func TestValidateNameAcceptsReasonable(t *testing.T) {
	good := []string{"odin", "infra", "my-repo", "repo.v2", "a"}
	for _, name := range good {
		if err := ValidateName(name); err != nil {
			t.Errorf("ValidateName(%q) rejected a valid name: %v", name, err)
		}
	}
}

// file:// and ext:: are real git transports; the latter executes a command.
// Neither belongs in a mirror config.
func TestValidateSourceRejectsLocalAndExec(t *testing.T) {
	bad := []string{
		"",
		"file:///etc/passwd",
		"/local/path.git",
		"ext::sh -c 'touch /tmp/pwned'",
		"--upload-pack=touch /tmp/pwned",
		"./relative.git",
	}
	for _, src := range bad {
		if err := ValidateSource(src); err == nil {
			t.Errorf("ValidateSource(%q) accepted an unsafe source", src)
		}
	}
}

func TestValidateSourceAcceptsNetworkTransports(t *testing.T) {
	good := []string{
		"https://github.com/a/b.git",
		"http://internal/a/b.git",
		"ssh://git@github.com/a/b.git",
		"git@github.com:acme/infra.git",
	}
	for _, src := range good {
		if err := ValidateSource(src); err != nil {
			t.Errorf("ValidateSource(%q) rejected a valid source: %v", src, err)
		}
	}
}

func TestParseRejectsBadRepo(t *testing.T) {
	cases := map[string]string{
		"traversal name": "[[repo]]\nname = \"../escape\"\nsource = \"https://x/y.git\"\n",
		"local source":   "[[repo]]\nname = \"ok\"\nsource = \"file:///etc\"\n",
		"unknown key":    "[[repo]]\nname = \"ok\"\nsource = \"https://x/y.git\"\nbogus = \"1\"\n",
		"bad interval":   "[[repo]]\nname = \"ok\"\nsource = \"https://x/y.git\"\ninterval = \"soon\"\n",
		"no repos":       "data_dir = \"/tmp/x\"\n",
		"relative dir":   "data_dir = \"relative\"\n[[repo]]\nname = \"ok\"\nsource = \"https://x/y.git\"\n",
	}
	for label, body := range cases {
		if _, err := Parse(strings.NewReader(body)); err == nil {
			t.Errorf("%s: expected an error", label)
		}
	}
}

func TestParseNativeRepo(t *testing.T) {
	cfg, err := Parse(strings.NewReader(`
[[repo]]
name = "scratch"

[[repo]]
name = "infra"
source = "https://github.com/acme/infra.git"
`))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	scratch, ok := cfg.Lookup("scratch")
	if !ok {
		t.Fatal("scratch not found")
	}
	if !scratch.Native() {
		t.Error("a repo with no source should be native")
	}
	infra, ok := cfg.Lookup("infra")
	if !ok {
		t.Fatal("infra not found")
	}
	if infra.Native() {
		t.Error("a repo with a source should not be native")
	}
}

// A malformed source must stay an error rather than being read as "native".
// Otherwise a typo'd URL silently produces a repo that never syncs.
func TestParseRejectsMalformedSourceRatherThanTreatingItAsNative(t *testing.T) {
	_, err := Parse(strings.NewReader(`
[[repo]]
name = "oops"
source = "file:///etc"
`))
	if err == nil {
		t.Fatal("expected an error for a non-network source")
	}
}

func TestParseRejectsDuplicateNames(t *testing.T) {
	_, err := Parse(strings.NewReader(`
[[repo]]
name = "dup"
source = "https://x/y.git"

[[repo]]
name = "dup"
source = "https://x/z.git"
`))
	if err == nil {
		t.Fatal("expected an error for duplicate repo names")
	}
}
