// Package store persists what happened on each sync.
//
// The distinction that matters here is last-attempt versus last-success. A
// mirror that has been failing for a week still has files on disk and still
// looks plausible; only a recorded last-success timestamp reveals that it is
// stale. That is the difference between a backup and the belief in one.
//
// State is a single JSON file. It is small, human-readable during an incident,
// and needs no database — the same reasoning that keeps this program's
// dependency list empty.
package store

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

// Entry is the recorded state of one repository.
type Entry struct {
	Name string `json:"name"`
	// LastAttempt is when a sync was last tried, successful or not.
	LastAttempt time.Time `json:"last_attempt"`
	// LastSuccess is when a sync last completed and verified. A zero value
	// means this mirror has never been known-good.
	LastSuccess time.Time `json:"last_success,omitempty"`
	// LastError is the most recent failure message, cleared on success.
	LastError string `json:"last_error,omitempty"`
	// ConsecutiveFailures counts failures since the last success, so alerting
	// can distinguish a blip from a mirror that has genuinely stopped working.
	ConsecutiveFailures int `json:"consecutive_failures"`

	HeadSHA   string `json:"head_sha,omitempty"`
	Refs      int    `json:"refs,omitempty"`
	SizeBytes int64  `json:"size_bytes,omitempty"`
}

// Healthy reports whether the last sync attempt succeeded.
func (e Entry) Healthy() bool { return e.ConsecutiveFailures == 0 && !e.LastSuccess.IsZero() }

// StaleAfter reports whether the last success is older than d. A mirror that
// has never succeeded is always stale.
func (e Entry) StaleAfter(d time.Duration, now time.Time) bool {
	if e.LastSuccess.IsZero() {
		return true
	}
	return now.Sub(e.LastSuccess) > d
}

// Store is a JSON-file-backed record of sync state. It is safe for concurrent
// use: the mirror loop and the status endpoint touch it from different
// goroutines.
type Store struct {
	path string

	mu      sync.Mutex
	entries map[string]Entry
	// read is the file that entries came from, to notice a newer one.
	read os.FileInfo
}

// Open loads existing state, or starts empty if the file does not exist yet.
func Open(path string) (*Store, error) {
	s := &Store{path: path, entries: map[string]Entry{}}

	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return s, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read state: %w", err)
	}
	if len(data) == 0 {
		return s, nil
	}

	var entries []Entry
	if err := json.Unmarshal(data, &entries); err != nil {
		// Corrupt state must not stop the program from mirroring: the repos on
		// disk are the real artifact, and this file can be rebuilt.
		return s, fmt.Errorf("state file %s is corrupt (starting fresh): %w", path, err)
	}
	for _, e := range entries {
		s.entries[e.Name] = e
	}
	return s, nil
}

// Refresh takes over what another process has written since the last look. The
// mirror and the read API are separate processes, and without this the API would
// report for ever what was true when it started.
//
// On an error the entries stay as they were: old state is better than none.
func (s *Store) Refresh() error {
	info, err := os.Stat(s.path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("look at state: %w", err)
	}
	s.mu.Lock()
	// Save replaces the file, so a newer one is another file.
	same := s.read != nil && os.SameFile(s.read, info) && s.read.ModTime().Equal(info.ModTime()) && s.read.Size() == info.Size()
	s.mu.Unlock()
	if same {
		return nil
	}
	fresh, err := Open(s.path)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.entries, s.read = fresh.entries, info
	s.mu.Unlock()
	return nil
}

// RecordSuccess marks a repository as synced and verified at now.
func (s *Store) RecordSuccess(name string, now time.Time, headSHA string, refs int, size int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.entries[name] = Entry{
		Name:        name,
		LastAttempt: now,
		LastSuccess: now,
		HeadSHA:     headSHA,
		Refs:        refs,
		SizeBytes:   size,
	}
}

// RecordFailure marks a failed attempt, preserving the previous success.
//
// LastSuccess is deliberately carried forward: knowing a mirror last worked
// three hours ago versus never is the whole point of tracking this separately.
func (s *Store) RecordFailure(name string, now time.Time, cause error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.entries[name]
	e.Name = name
	e.LastAttempt = now
	e.ConsecutiveFailures++
	if cause != nil {
		e.LastError = cause.Error()
	}
	s.entries[name] = e
}

// Get returns the entry for a repository.
func (s *Store) Get(name string) (Entry, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.entries[name]
	return e, ok
}

// All returns every entry, sorted by name for stable output.
func (s *Store) All() []Entry {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Entry, 0, len(s.entries))
	for _, e := range s.entries {
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Save writes state to disk atomically.
//
// The write goes to a temp file in the same directory and is then renamed, so a
// crash mid-write leaves the previous state intact rather than a truncated file
// that fails to parse on the next start.
func (s *Store) Save() error {
	s.mu.Lock()
	entries := make([]Entry, 0, len(s.entries))
	for _, e := range s.entries {
		entries = append(entries, e)
	}
	s.mu.Unlock()
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name < entries[j].Name })

	data, err := json.MarshalIndent(entries, "", "  ")
	if err != nil {
		return fmt.Errorf("encode state: %w", err)
	}
	data = append(data, '\n')

	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return fmt.Errorf("create state dir: %w", err)
	}

	tmp, err := os.CreateTemp(dir, ".state-*.json")
	if err != nil {
		return fmt.Errorf("create temp state: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // no-op once the rename succeeds

	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return fmt.Errorf("write temp state: %w", err)
	}
	// fsync before rename: without it a power loss can leave the renamed file
	// present but empty.
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return fmt.Errorf("sync temp state: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp state: %w", err)
	}
	if err := os.Chmod(tmpName, 0o640); err != nil {
		return fmt.Errorf("chmod temp state: %w", err)
	}
	if err := os.Rename(tmpName, s.path); err != nil {
		return fmt.Errorf("replace state: %w", err)
	}
	return nil
}
