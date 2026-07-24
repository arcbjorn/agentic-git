package githttp

import (
	"compress/gzip"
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

// decodeBody returns the request body, transparently decompressing it.
//
// git sets Content-Encoding: gzip on request bodies when the client has
// compression enabled, and net/http does not decompress requests — only
// responses. Without this, upload-pack receives gzip bytes where it expects
// pkt-lines and the negotiation fails in a way that looks like a protocol bug.
func decodeBody(r *http.Request) (io.ReadCloser, error) {
	if r.Header.Get("Content-Encoding") != "gzip" {
		return r.Body, nil
	}
	zr, err := gzip.NewReader(r.Body)
	if err != nil {
		return nil, err
	}
	return gzipBody{Reader: zr, underlying: r.Body}, nil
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
