package githttp

import (
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestDecodeBodyEnforcesLimit(t *testing.T) {
	r, err := http.NewRequest("POST", "/", strings.NewReader(strings.Repeat("x", 5000)))
	if err != nil {
		t.Fatal(err)
	}
	body, err := decodeBody(r, 1000)
	if err != nil {
		t.Fatal(err)
	}
	defer body.Close()

	if _, err := io.Copy(io.Discard, body); !errors.Is(err, ErrRequestTooLarge) {
		t.Errorf("err = %v, want ErrRequestTooLarge", err)
	}
}

// A body at or under the limit must read cleanly to EOF rather than tripping
// the off-by-one at the boundary.
func TestDecodeBodyAllowsBodyAtLimit(t *testing.T) {
	const size = 1000
	r, err := http.NewRequest("POST", "/", strings.NewReader(strings.Repeat("x", size)))
	if err != nil {
		t.Fatal(err)
	}
	body, err := decodeBody(r, size)
	if err != nil {
		t.Fatal(err)
	}
	defer body.Close()

	n, err := io.Copy(io.Discard, body)
	if err != nil {
		t.Fatalf("a body exactly at the limit must be accepted: %v", err)
	}
	if n != size {
		t.Errorf("read %d bytes, want %d", n, size)
	}
}

// The limit must apply after decompression. A gzip bomb is small on the wire,
// so capping the socket alone would leave the expansion unbounded.
func TestDecodeBodyLimitsDecompressedSize(t *testing.T) {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	// Highly compressible: ~1MB of zeros shrinks to a couple of kilobytes.
	if _, err := zw.Write(make([]byte, 1<<20)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if buf.Len() > 64*1024 {
		t.Fatalf("test payload did not compress as expected: %d bytes", buf.Len())
	}

	r, err := http.NewRequest("POST", "/", bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Content-Encoding", "gzip")

	// A limit far above the compressed size but far below the expanded size.
	body, err := decodeBody(r, 128*1024)
	if err != nil {
		t.Fatal(err)
	}
	defer body.Close()

	if _, err := io.Copy(io.Discard, body); !errors.Is(err, ErrRequestTooLarge) {
		t.Errorf("gzip expansion was not bounded: err = %v", err)
	}
}

// A max of 0 means unlimited, which is what the push path relies on.
func TestDecodeBodyUnlimited(t *testing.T) {
	const size = 100000
	r, err := http.NewRequest("POST", "/", strings.NewReader(strings.Repeat("x", size)))
	if err != nil {
		t.Fatal(err)
	}
	body, err := decodeBody(r, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer body.Close()

	n, err := io.Copy(io.Discard, body)
	if err != nil {
		t.Fatalf("unlimited body returned an error: %v", err)
	}
	if n != size {
		t.Errorf("read %d bytes, want %d", n, size)
	}
}

// Gzipped bodies must still decompress correctly when unlimited.
func TestDecodeBodyUnlimitedGzip(t *testing.T) {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	want := strings.Repeat("payload", 1000)
	if _, err := zw.Write([]byte(want)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}

	r, err := http.NewRequest("POST", "/", bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Content-Encoding", "gzip")

	body, err := decodeBody(r, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer body.Close()

	got, err := io.ReadAll(body)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(got) != want {
		t.Errorf("decompressed body did not round-trip (%d bytes vs %d)", len(got), len(want))
	}
}
