package audit

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestRecordAndRead(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	log, err := Open(path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer log.Close()

	want := Event{
		Identity: "builder",
		Repo:     "odin",
		Ref:      "refs/heads/main",
		OldSHA:   "aaaa111",
		NewSHA:   "bbbb222",
		Kind:     KindUpdate,
		Remote:   "100.64.0.5:51234",
	}
	if err := log.Record(want); err != nil {
		t.Fatalf("record: %v", err)
	}

	events, err := Read(path)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if len(events) != 1 {
		t.Fatalf("got %d events, want 1", len(events))
	}
	got := events[0]
	if got.Identity != want.Identity || got.Repo != want.Repo || got.Ref != want.Ref {
		t.Fatalf("event not round-tripped: %+v", got)
	}
	if got.OldSHA != want.OldSHA || got.NewSHA != want.NewSHA {
		t.Fatalf("SHAs lost: %+v", got)
	}
	if got.Time.IsZero() {
		t.Fatal("Time should be filled in when omitted")
	}
}

// The log must only ever grow: a second Open appends rather than truncating,
// or history would vanish on every service restart.
func TestOpenAppendsRatherThanTruncates(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")

	first, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := first.Record(Event{Identity: "a", Repo: "r", Ref: "refs/heads/main"}); err != nil {
		t.Fatal(err)
	}
	first.Close()

	second, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := second.Record(Event{Identity: "b", Repo: "r", Ref: "refs/heads/main"}); err != nil {
		t.Fatal(err)
	}
	second.Close()

	events, err := Read(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 2 {
		t.Fatalf("got %d events, want 2 (reopen truncated the log)", len(events))
	}
	if events[0].Identity != "a" || events[1].Identity != "b" {
		t.Fatalf("order not preserved: %v, %v", events[0].Identity, events[1].Identity)
	}
}

// A crash mid-append leaves a partial line. Everything before it must survive.
func TestReadToleratesTruncatedFinalLine(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	log, _ := Open(path)
	for _, id := range []string{"a", "b"} {
		if err := log.Record(Event{Identity: id, Repo: "r", Ref: "refs/heads/main"}); err != nil {
			t.Fatal(err)
		}
	}
	log.Close()

	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o640)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(`{"identity":"c","repo":"r"`); err != nil {
		t.Fatal(err)
	}
	f.Close()

	events, err := Read(path)
	if err != nil {
		t.Fatalf("read should tolerate a partial line: %v", err)
	}
	if len(events) != 2 {
		t.Fatalf("got %d events, want the 2 complete ones", len(events))
	}
}

func TestReadMissingFileIsEmpty(t *testing.T) {
	events, err := Read(filepath.Join(t.TempDir(), "absent.jsonl"))
	if err != nil {
		t.Fatalf("a missing log is not an error: %v", err)
	}
	if len(events) != 0 {
		t.Fatalf("got %d events, want 0", len(events))
	}
}

func TestClassifyKind(t *testing.T) {
	cases := []struct {
		old, new    string
		fastForward bool
		want        string
	}{
		{ZeroSHA, "abc", true, KindCreate},
		{"abc", ZeroSHA, true, KindDelete},
		{"abc", "def", true, KindUpdate},
		// The one that matters: history discarded.
		{"abc", "def", false, KindForce},
		// A creation is a creation even when not a fast-forward.
		{ZeroSHA, "abc", false, KindCreate},
	}
	for _, c := range cases {
		if got := ClassifyKind(c.old, c.new, c.fastForward); got != c.want {
			t.Errorf("ClassifyKind(%q, %q, %v) = %q, want %q",
				c.old, c.new, c.fastForward, got, c.want)
		}
	}
}

// Records must not interleave into corrupt lines under concurrent pushes.
func TestConcurrentRecordsAreIntact(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	log, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()

	const n = 50
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_ = log.Record(Event{
				Time:     time.Now().UTC(),
				Identity: "agent",
				Repo:     "repo",
				Ref:      "refs/heads/main",
				NewSHA:   strings.Repeat("a", 40),
			})
		}(i)
	}
	wg.Wait()

	events, err := Read(path)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if len(events) != n {
		t.Fatalf("got %d events, want %d (records were lost or corrupted)", len(events), n)
	}
}
