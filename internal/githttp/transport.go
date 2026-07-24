package githttp

import (
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"net/http"
)

// writePktLine writes one pkt-line: a four-digit hex length covering the header
// and payload, then the payload. This is git's framing format, used here only
// for the service advertisement that precedes a ref list.
func writePktLine(w io.Writer, payload string) error {
	_, err := fmt.Fprintf(w, "%04x%s", len(payload)+4, payload)
	return err
}

// DefaultMaxRequestBuffer bounds an upload-pack negotiation request. It matches
// the default of git's own GIT_HTTP_MAX_REQUEST_BUFFER.
//
// It applies to fetch negotiation only. That body is a want/have list — a few
// kilobytes in normal use, and the part a client can make arbitrarily long for
// free, since generating ref names costs it nothing.
//
// It deliberately does NOT apply to receive-pack. There the request body *is*
// the pack being pushed, so any fixed cap is a cap on repository size: a 40 MB
// push against a 10 MB limit fails with "early EOF", which reads like a network
// fault rather than a policy. Pushes are already gated by authentication and a
// write grant, so an attacker able to send an oversized one is an authenticated
// identity that could equally push the same data in pieces.
const DefaultMaxRequestBuffer = 10 << 20 // 10 MiB

// ErrRequestTooLarge reports a request body that exceeded the configured limit.
var ErrRequestTooLarge = errors.New("request body exceeds the maximum size")

// decodeBody returns the request body, transparently decompressing it and
// bounding its length.
//
// git sets Content-Encoding: gzip on request bodies when the client has
// compression enabled, and net/http does not decompress requests — only
// responses. Without this, upload-pack receives gzip bytes where it expects
// pkt-lines and the negotiation fails in a way that looks like a protocol bug.
//
// A max of 0 means unlimited, which is what receive-pack needs: see
// DefaultMaxRequestBuffer for why a push must not be capped.
//
// When a limit does apply it is applied to the *decompressed* stream, which is
// the part that matters: a few kilobytes of gzip can expand to gigabytes, so
// capping the socket alone would leave the expansion unbounded.
func decodeBody(r *http.Request, max int64) (io.ReadCloser, error) {
	gzipped := r.Header.Get("Content-Encoding") == "gzip"

	if !gzipped {
		if max <= 0 {
			return r.Body, nil
		}
		return limitedBody{Reader: newLimitReader(r.Body, max), underlying: r.Body}, nil
	}

	zr, err := gzip.NewReader(r.Body)
	if err != nil {
		return nil, err
	}
	decompressed := gzipBody{Reader: zr, underlying: r.Body}
	if max <= 0 {
		return decompressed, nil
	}
	// Wrap the decompressor, not the socket, so expansion counts against the
	// limit.
	return limitedBody{
		Reader:     newLimitReader(zr, max),
		underlying: decompressed,
	}, nil
}

// limitedBody pairs a bounded reader with the closer for what it wraps.
type limitedBody struct {
	io.Reader
	underlying io.ReadCloser
}

func (b limitedBody) Close() error { return b.underlying.Close() }

// limitReader fails with ErrRequestTooLarge once more than max bytes arrive.
//
// io.LimitedReader reports EOF at the limit instead, which git would read as a
// truncated-but-valid request and act on. Returning an error makes an
// over-limit request fail as one.
//
// The limit is inclusive: a body of exactly max bytes is allowed, and only the
// byte after it trips the error. Tracking "bytes seen" rather than a countdown
// keeps that boundary explicit.
type limitReader struct {
	r    io.Reader
	max  int64
	seen int64
}

func newLimitReader(r io.Reader, max int64) *limitReader {
	return &limitReader{r: r, max: max}
}

func (l *limitReader) Read(p []byte) (int, error) {
	// Read at most one byte beyond the limit: enough to detect an oversized
	// body, without consuming more of it than necessary.
	if room := l.max - l.seen + 1; int64(len(p)) > room {
		p = p[:room]
	}
	n, err := l.r.Read(p)
	l.seen += int64(n)
	if l.seen > l.max {
		// Report the overrun, discarding the extra byte: the caller must not
		// receive data it is about to reject.
		over := int(l.seen - l.max)
		return n - over, ErrRequestTooLarge
	}
	return n, err
}

// gzipBody closes both the decompressor and the underlying body.
type gzipBody struct {
	*gzip.Reader
	underlying io.ReadCloser
}

func (g gzipBody) Close() error {
	err := g.Reader.Close()
	if cerr := g.underlying.Close(); err == nil {
		err = cerr
	}
	return err
}

// flushWriter flushes after every write.
//
// The pack protocol interleaves progress messages with data, and git's client
// shows them as they arrive. Without flushing, net/http buffers output and a
// long clone appears frozen until it completes. It also matters for
// correctness during negotiation, where the client waits on a response before
// continuing.
type flushWriter struct {
	w io.Writer
	f http.Flusher
}

func newFlushWriter(w io.Writer) io.Writer {
	if f, ok := w.(http.Flusher); ok {
		return flushWriter{w: w, f: f}
	}
	return w
}

func (fw flushWriter) Write(p []byte) (int, error) {
	n, err := fw.w.Write(p)
	if n > 0 {
		fw.f.Flush()
	}
	return n, err
}
