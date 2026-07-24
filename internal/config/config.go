// Package config loads the mirror set and access rules.
//
// The format is a small hand-parsed subset of TOML. That is a deliberate
// dependency choice: the whole config is a list of repos and a list of keys,
// and matching odin's near-zero-dependency posture is worth more here than
// supporting arbitrary TOML.
package config

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Repo is one served repository, either a mirror of an upstream or a native
// repository that originates here.
type Repo struct {
	// Name is the local identity: the directory on disk (<Name>.git) and the
	// path clients clone from. Validated by ValidateName.
	Name string
	// Source is the upstream URL passed to `git clone --mirror`. Empty means
	// the repository is native: it has no upstream and this server is its
	// origin. See Native.
	Source string
	// Interval is how often to refresh. Zero means use the global default.
	// Ignored for native repos, which have nothing to refresh from.
	Interval time.Duration
}

// Native reports whether the repository originates here rather than mirroring
// an upstream.
//
// The distinction runs through the whole program, and always in the same
// direction: a mirror is a reproducible copy whose authority lives elsewhere,
// so it can be re-cloned and is read-only by default. A native repo is the only
// copy of its history, so nothing may overwrite it from the network and writes
// to it are the point rather than an exception.
func (r Repo) Native() bool { return r.Source == "" }

// Config is the parsed configuration file.
type Config struct {
	// DataDir holds the bare mirrors. Each repo lives at <DataDir>/<Name>.git.
	DataDir string
	// DefaultInterval applies to repos that do not set their own.
	DefaultInterval time.Duration
	// Repos is the explicit mirror list. Discovery is deliberately not
	// supported: what gets mirrored should be reviewable in git.
	Repos []Repo
}

const (
	defaultDataDir  = "/var/lib/agentic-git/repos"
	defaultInterval = 6 * time.Hour
)

// ValidateName rejects repository names that are unsafe as path components.
//
// Name is joined onto DataDir to produce a filesystem path and is also accepted
// from remote clients over SSH, so this is a security boundary rather than a
// cosmetic check. Rejecting traversal here means the sshd layer cannot be
// tricked into serving /etc or a path outside the data directory.
func ValidateName(name string) error {
	switch {
	case name == "":
		return fmt.Errorf("repo name is empty")
	case len(name) > 100:
		return fmt.Errorf("repo name %q is too long (max 100)", name)
	case strings.ContainsAny(name, "/\\"):
		return fmt.Errorf("repo name %q must not contain a path separator", name)
	case strings.Contains(name, ".."):
		return fmt.Errorf("repo name %q must not contain %q", name, "..")
	case strings.HasPrefix(name, "."):
		return fmt.Errorf("repo name %q must not start with a dot", name)
	case strings.HasPrefix(name, "-"):
		// A leading dash would be parsed as a flag by git.
		return fmt.Errorf("repo name %q must not start with a dash", name)
	}
	for _, r := range name {
		isOK := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') ||
			(r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-'
		if !isOK {
			return fmt.Errorf("repo name %q contains an unsupported character %q", name, r)
		}
	}
	return nil
}

// ValidateSource rejects upstream URLs whose scheme we do not intend to fetch.
//
// A `file://` or bare local path would let a config edit read arbitrary
// repositories off the host, and `ext::` is a documented git transport that
// executes a command. Restricting to network transports keeps the mirror job
// doing only what its name suggests.
//
// An empty source is an error here. Callers that permit native repos check
// Repo.Native first rather than passing the empty string through.
func ValidateSource(src string) error {
	if src == "" {
		return fmt.Errorf("source URL is empty")
	}
	if strings.HasPrefix(src, "-") {
		return fmt.Errorf("source %q must not start with a dash", src)
	}
	switch {
	case strings.HasPrefix(src, "https://"),
		strings.HasPrefix(src, "http://"),
		strings.HasPrefix(src, "ssh://"):
		return nil
	}
	// scp-style: git@host:owner/repo.git
	if i := strings.Index(src, "@"); i > 0 {
		if j := strings.Index(src[i:], ":"); j > 0 {
			return nil
		}
	}
	return fmt.Errorf("source %q must be an http(s), ssh, or git@host:path URL", src)
}

// Path returns the on-disk location of a repository's bare mirror.
func (c *Config) Path(name string) string {
	return filepath.Join(c.DataDir, name+".git")
}

// Lookup finds a repo by name.
func (c *Config) Lookup(name string) (Repo, bool) {
	for _, r := range c.Repos {
		if r.Name == name {
			return r, true
		}
	}
	return Repo{}, false
}

// IntervalFor returns the refresh interval that applies to a repo.
func (c *Config) IntervalFor(r Repo) time.Duration {
	if r.Interval > 0 {
		return r.Interval
	}
	return c.DefaultInterval
}

// Load reads and validates a configuration file.
func Load(path string) (*Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open config: %w", err)
	}
	defer f.Close()
	return Parse(f)
}

// Parse reads configuration from r.
//
// Supported shape:
//
//	data_dir = "/var/lib/agentic-git/repos"
//	default_interval = "6h"
//
//	[[repo]]
//	name = "infra"
//	source = "git@github.com:acme/infra.git"
//	interval = "1h"
func Parse(r io.Reader) (*Config, error) {
	cfg := &Config{
		DataDir:         defaultDataDir,
		DefaultInterval: defaultInterval,
	}

	var current *Repo
	// flush appends the repo under construction, if any.
	flush := func() error {
		if current == nil {
			return nil
		}
		if err := ValidateName(current.Name); err != nil {
			return err
		}
		// An absent source declares a native repo. A source that is present but
		// malformed is still an error: silently treating it as native would
		// turn a typo'd URL into a repository that never syncs and never says
		// why.
		if !current.Native() {
			if err := ValidateSource(current.Source); err != nil {
				return fmt.Errorf("repo %q: %w", current.Name, err)
			}
		}
		for _, existing := range cfg.Repos {
			if existing.Name == current.Name {
				return fmt.Errorf("duplicate repo name %q", current.Name)
			}
		}
		cfg.Repos = append(cfg.Repos, *current)
		current = nil
		return nil
	}

	sc := bufio.NewScanner(r)
	line := 0
	for sc.Scan() {
		line++
		text := strings.TrimSpace(sc.Text())
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}

		if text == "[[repo]]" {
			if err := flush(); err != nil {
				return nil, fmt.Errorf("line %d: %w", line, err)
			}
			current = &Repo{}
			continue
		}

		key, value, ok := splitKeyValue(text)
		if !ok {
			return nil, fmt.Errorf("line %d: cannot parse %q", line, text)
		}

		if current != nil {
			switch key {
			case "name":
				current.Name = value
			case "source":
				current.Source = value
			case "interval":
				d, err := time.ParseDuration(value)
				if err != nil {
					return nil, fmt.Errorf("line %d: interval %q: %w", line, value, err)
				}
				current.Interval = d
			default:
				return nil, fmt.Errorf("line %d: unknown repo key %q", line, key)
			}
			continue
		}

		switch key {
		case "data_dir":
			if !filepath.IsAbs(value) {
				return nil, fmt.Errorf("line %d: data_dir must be an absolute path", line)
			}
			cfg.DataDir = value
		case "default_interval":
			d, err := time.ParseDuration(value)
			if err != nil {
				return nil, fmt.Errorf("line %d: default_interval %q: %w", line, value, err)
			}
			if d <= 0 {
				return nil, fmt.Errorf("line %d: default_interval must be positive", line)
			}
			cfg.DefaultInterval = d
		default:
			return nil, fmt.Errorf("line %d: unknown key %q", line, key)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	if err := flush(); err != nil {
		return nil, err
	}
	if len(cfg.Repos) == 0 {
		return nil, fmt.Errorf("no [[repo]] entries configured")
	}
	return cfg, nil
}

// splitKeyValue parses `key = "value"`, tolerating unquoted values and a
// trailing comment.
func splitKeyValue(s string) (key, value string, ok bool) {
	i := strings.Index(s, "=")
	if i < 0 {
		return "", "", false
	}
	key = strings.TrimSpace(s[:i])
	value = strings.TrimSpace(s[i+1:])

	if strings.HasPrefix(value, `"`) {
		// Quoted: take up to the closing quote so a `#` inside stays intact.
		if end := strings.Index(value[1:], `"`); end >= 0 {
			value = value[1 : 1+end]
		} else {
			return "", "", false
		}
	} else if j := strings.Index(value, "#"); j >= 0 {
		value = strings.TrimSpace(value[:j])
	}

	if key == "" || value == "" {
		return "", "", false
	}
	return key, value, true
}
