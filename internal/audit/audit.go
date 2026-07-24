// Package audit records every accepted write as an append-only log.
//
// This exists so that "an agent changed a branch" is a fact you can look up
// rather than something you infer from a repository's current state. A ref
// update is destructive in a way a read never is: a force-push can discard
// commits, and without a record of the previous SHA there is nothing to
// recover from and no way to attribute the change.
//
// The format is JSON Lines: one self-contained object per line, appended and
// fsynced. That survives a crash mid-write with at most a partial trailing
// line, which a reader can discard — unlike a JSON array, where a truncated
// file is entirely unparseable.
package audit

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// ZeroSHA is what git sends for the missing side of a ref creation or deletion.
const ZeroSHA = "0000000000000000000000000000000000000000"

// Event is one recorded ref update.
type Event struct {
	Time     time.Time `json:"time"`
	Identity string    `json:"identity"`
	Repo     string    `json:"repo"`
	Ref      string    `json:"ref"`
	// OldSHA is the ref's value before the update, or ZeroSHA when created.
	OldSHA string `json:"old_sha"`
	// NewSHA is the value after, or ZeroSHA when deleted.
	NewSHA string `json:"new_sha"`
	// Kind is create, update, delete, or force.
	Kind string `json:"kind"`
	// Remote is the client address, for correlating with SSH logs.
	Remote string `json:"remote,omitempty"`
}

// Kind classifications.
const (
	KindCreate = "create"
	KindUpdate = "update"
	KindDelete = "delete"
	// KindForce is a non-fast-forward update: history was discarded. This is
	// the event worth alerting on.
	KindForce = "force"
)

// ClassifyKind labels a ref update from its old and new SHAs.
//
// fastForward must report whether newSHA is a descendant of oldSHA; the caller
// supplies it because only the repository can answer that.
func ClassifyKind(oldSHA, newSHA string, fastForward bool) string {
	switch {
	case oldSHA == ZeroSHA:
		return KindCreate
	case newSHA == ZeroSHA:
		return KindDelete
	case !fastForward:
		return KindForce
	default:
		return KindUpdate
	}
}

// Log is an append-only audit log.
type Log struct {
	path string
	mu   sync.Mutex
	f    *os.File
}

// Open opens or creates the log for appending.
func Open(path string) (*Log, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, fmt.Errorf("create audit dir: %w", err)
	}
	// O_APPEND makes concurrent writes from this process interleave safely at
	// record granularity rather than overwriting each other.
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o640)
	if err != nil {
		return nil, fmt.Errorf("open audit log: %w", err)
	}
	return &Log{path: path, f: f}, nil
}

// Record appends an event and flushes it to disk.
//
// The fsync is deliberate: an audit record that is still in the page cache when
// the host loses power did not record anything. Writes are infrequent enough
// that the cost is irrelevant.
func (l *Log) Record(e Event) error {
	if e.Time.IsZero() {
		e.Time = time.Now().UTC()
	}

	line, err := json.Marshal(e)
	if err != nil {
		return fmt.Errorf("encode audit event: %w", err)
	}
	line = append(line, '\n')

	l.mu.Lock()
	defer l.mu.Unlock()

	if _, err := l.f.Write(line); err != nil {
		return fmt.Errorf("write audit event: %w", err)
	}
	if err := l.f.Sync(); err != nil {
		return fmt.Errorf("sync audit log: %w", err)
	}
	return nil
}

// Close releases the log file.
func (l *Log) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return nil
	}
	err := l.f.Close()
	l.f = nil
	return err
}

// Read returns the recorded events, oldest first.
//
// A truncated final line — the signature of a crash mid-append — is skipped
// rather than treated as corruption, because every earlier record is still
// valid and readable.
func Read(path string) ([]Event, error) {
	f, err := os.Open(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("open audit log: %w", err)
	}
	defer f.Close()
	return ReadFrom(f)
}

// ReadFrom parses JSON Lines audit events from r.
func ReadFrom(r io.Reader) ([]Event, error) {
	var events []Event
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var e Event
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			// A partial trailing line is expected after an unclean shutdown.
			// Everything before it remains valid, so stop rather than fail.
			break
		}
		events = append(events, e)
	}
	if err := sc.Err(); err != nil {
		return events, fmt.Errorf("read audit log: %w", err)
	}
	return events, nil
}
