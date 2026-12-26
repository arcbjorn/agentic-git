package store

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func tempStore(t *testing.T) (*Store, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "state.json")
	s, err := Open(path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	return s, path
}

func TestRecordAndReload(t *testing.T) {
	s, path := tempStore(t)
	now := time.Now().UTC().Truncate(time.Second)

	s.RecordSuccess("odin", now, "abc123", 7, 4096)
	if err := s.Save(); err != nil {
		t.Fatalf("save: %v", err)
	}

	reopened, err := Open(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	e, ok := reopened.Get("odin")
	if !ok {
		t.Fatal("entry missing after reload")
	}
	if e.HeadSHA != "abc123" || e.Refs != 7 || e.SizeBytes != 4096 {
		t.Fatalf("entry not round-tripped: %+v", e)
	}
	if !e.Healthy() {
		t.Fatal("entry should be healthy after a success")
	}
}

// The point of the store: a failing mirror must not erase the knowledge of when
// it last actually worked.
func TestFailurePreservesLastSuccess(t *testing.T) {
	s, _ := tempStore(t)
	success := time.Now().UTC().Add(-2 * time.Hour)
	s.RecordSuccess("odin", success, "abc123", 3, 100)

	failAt := time.Now().UTC()
	s.RecordFailure("odin", failAt, errors.New("upstream unreachable"))

	e, _ := s.Get("odin")
	if !e.LastSuccess.Equal(success) {
		t.Fatalf("LastSuccess was lost: %v", e.LastSuccess)
	}
	if !e.LastAttempt.Equal(failAt) {
		t.Fatalf("LastAttempt not updated: %v", e.LastAttempt)
	}
	if e.ConsecutiveFailures != 1 {
		t.Fatalf("ConsecutiveFailures = %d, want 1", e.ConsecutiveFailures)
	}
	if e.Healthy() {
		t.Fatal("entry should not be healthy after a failure")
	}
	if e.LastError == "" {
		t.Fatal("LastError not recorded")
	}
}

func TestConsecutiveFailuresAccumulateAndReset(t *testing.T) {
	s, _ := tempStore(t)
	now := time.Now().UTC()

	for i := 0; i < 3; i++ {
		s.RecordFailure("flaky", now, errors.New("nope"))
	}
	if e, _ := s.Get("flaky"); e.ConsecutiveFailures != 3 {
		t.Fatalf("got %d failures, want 3", e.ConsecutiveFailures)
	}

	s.RecordSuccess("flaky", now, "sha", 1, 10)
	e, _ := s.Get("flaky")
	if e.ConsecutiveFailures != 0 {
		t.Fatalf("failures not reset after success: %d", e.ConsecutiveFailures)
	}
	if e.LastError != "" {
		t.Fatal("LastError not cleared after success")
	}
}

func TestStaleAfter(t *testing.T) {
	now := time.Now().UTC()

	never := Entry{Name: "never"}
	if !never.StaleAfter(time.Hour, now) {
		t.Fatal("a mirror that never succeeded must count as stale")
	}

	fresh := Entry{Name: "fresh", LastSuccess: now.Add(-10 * time.Minute)}
	if fresh.StaleAfter(time.Hour, now) {
		t.Fatal("recent success should not be stale")
	}

	old := Entry{Name: "old", LastSuccess: now.Add(-25 * time.Hour)}
	if !old.StaleAfter(24*time.Hour, now) {
		t.Fatal("day-old success should be stale against a 24h budget")
	}
}

func TestOpenMissingFileStartsEmpty(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "nope.json"))
	if err != nil {
		t.Fatalf("open should tolerate a missing file: %v", err)
	}
	if len(s.All()) != 0 {
		t.Fatal("expected an empty store")
	}
}

// Corrupt state must not be fatal: the repositories on disk are the real
// artifact and this file can be rebuilt.
func TestOpenCorruptFileStartsEmpty(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := Open(path)
	if err == nil {
		t.Fatal("expected a reported error for corrupt state")
	}
	if s == nil {
		t.Fatal("a usable store must still be returned")
	}
	if len(s.All()) != 0 {
		t.Fatal("expected an empty store after corruption")
	}
	// It must still be usable and repairable.
	s.RecordSuccess("odin", time.Now().UTC(), "sha", 1, 1)
	if err := s.Save(); err != nil {
		t.Fatalf("store should be writable after corruption: %v", err)
	}
}

func TestSaveIsAtomic(t *testing.T) {
	s, path := tempStore(t)
	s.RecordSuccess("a", time.Now().UTC(), "sha", 1, 1)
	if err := s.Save(); err != nil {
		t.Fatalf("save: %v", err)
	}
	// No temp files may survive a successful save.
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.Name() != "state.json" {
			t.Fatalf("leftover file after save: %s", e.Name())
		}
	}
}

func TestAllIsSorted(t *testing.T) {
	s, _ := tempStore(t)
	now := time.Now().UTC()
	for _, n := range []string{"zeta", "alpha", "mid"} {
		s.RecordSuccess(n, now, "sha", 1, 1)
	}
	all := s.All()
	if len(all) != 3 {
		t.Fatalf("got %d entries", len(all))
	}
	if all[0].Name != "alpha" || all[1].Name != "mid" || all[2].Name != "zeta" {
		t.Fatalf("not sorted: %v", []string{all[0].Name, all[1].Name, all[2].Name})
	}
}

func TestRefreshSeesWhatAnotherProcessWrote(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	reader, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := reader.Refresh(); err != nil {
		t.Fatalf("no file yet is no error: %v", err)
	}
	writer, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	first := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	for i, when := range []time.Time{first, first.Add(time.Hour)} {
		writer.RecordSuccess("odin", when, "abc", 1, 1)
		if err := writer.Save(); err != nil {
			t.Fatal(err)
		}
		if err := reader.Refresh(); err != nil {
			t.Fatal(err)
		}
		if e, ok := reader.Get("odin"); !ok || !e.LastSuccess.Equal(when) {
			t.Fatalf("look %d: got %+v, want a success at %v", i, e, when)
		}
	}
	// A broken file takes nothing away.
	if err := os.WriteFile(path, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := reader.Refresh(); err == nil {
		t.Fatal("a broken file was taken")
	}
	if _, ok := reader.Get("odin"); !ok {
		t.Fatal("a broken file emptied the state")
	}
}
