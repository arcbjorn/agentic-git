// Package query answers questions about a mirrored repository without cloning
// it.
//
// This is the part that makes the tool agent-native rather than merely
// agent-compatible. An agent asking "what changed in infra this week"
// should not have to fetch 500MB and shell out to git; it should get
// structured data it can reason about directly.
//
// Every operation is read-only and bounded. Unbounded results are the failure
// mode that matters here: a `log` with no limit on a large repository produces
// a response no model can use and no process should have to buffer. Limits are
// clamped rather than rejected, so a caller asking for too much gets the
// maximum instead of an error.
package query

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/arcbjorn/agentic-git/internal/gitcmd"
)

// Bounds on result sizes. These are deliberately modest: the caller is usually
// a language model with a context window, not a pager.
const (
	// DefaultLimit applies when a caller does not specify one.
	DefaultLimit = 20
	// MaxLimit caps any requested limit.
	MaxLimit = 200
	// MaxBlobBytes caps a single file read. Larger files are truncated with a
	// flag rather than refused, since a prefix is usually still useful.
	MaxBlobBytes = 256 * 1024
	// MaxDiffBytes caps a diff body for the same reason.
	MaxDiffBytes = 256 * 1024
)

// ErrNotFound reports a ref, path, or object that does not exist. Callers map
// this to a 404 rather than a 500: it is a normal answer, not a failure.
var ErrNotFound = errors.New("not found")

// Engine answers queries against one repository directory.
type Engine struct {
	git  *gitcmd.Runner
	path string
}

// New returns an Engine for a bare repository at path.
func New(git *gitcmd.Runner, path string) *Engine {
	return &Engine{git: git, path: path}
}

// clampLimit keeps result sizes sane without rejecting the request.
func clampLimit(n int) int {
	switch {
	case n <= 0:
		return DefaultLimit
	case n > MaxLimit:
		return MaxLimit
	default:
		return n
	}
}

// validateRef rejects ref strings that could be read as flags or option
// injection into the git command line.
//
// Refs arrive from remote callers. Even though arguments are passed as a slice
// and never through a shell, a value beginning with `-` would still be parsed
// by git as an option, and `--upload-pack=...` style arguments are a real
// escalation path in some subcommands.
func validateRef(ref string) error {
	if ref == "" {
		return fmt.Errorf("%w: empty ref", ErrNotFound)
	}
	if strings.HasPrefix(ref, "-") {
		return fmt.Errorf("ref %q must not start with a dash", ref)
	}
	if strings.ContainsAny(ref, "\x00\n\r") {
		return fmt.Errorf("ref contains a control character")
	}
	if len(ref) > 255 {
		return fmt.Errorf("ref is too long")
	}
	return nil
}

// validatePath rejects unsafe path arguments.
//
// Paths are resolved by git inside the repository tree, so traversal cannot
// escape onto the filesystem, but a leading dash would still be read as a flag.
func validatePath(p string) error {
	if strings.HasPrefix(p, "-") {
		return fmt.Errorf("path %q must not start with a dash", p)
	}
	if strings.ContainsAny(p, "\x00\n\r") {
		return fmt.Errorf("path contains a control character")
	}
	if len(p) > 4096 {
		return fmt.Errorf("path is too long")
	}
	return nil
}

// Ref is a branch or tag.
type Ref struct {
	Name    string `json:"name"`
	SHA     string `json:"sha"`
	Type    string `json:"type"` // branch or tag
	Subject string `json:"subject,omitempty"`
}

// Refs lists branches and tags.
func (e *Engine) Refs(ctx context.Context) ([]Ref, error) {
	// %00 as a field separator: it cannot appear in any of these values, unlike
	// spaces or tabs which appear freely in commit subjects.
	res, err := e.git.Run(ctx, e.path, "for-each-ref",
		"--format=%(refname)%00%(objectname)%00%(contents:subject)",
		"refs/heads", "refs/tags")
	if err != nil {
		return nil, fmt.Errorf("list refs: %w", err)
	}

	var refs []Ref
	for _, line := range strings.Split(res.Stdout, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		parts := strings.Split(line, "\x00")
		if len(parts) < 2 {
			continue
		}
		r := Ref{Name: parts[0], SHA: parts[1], Type: "branch"}
		if strings.HasPrefix(r.Name, "refs/tags/") {
			r.Type = "tag"
		}
		if len(parts) > 2 {
			r.Subject = parts[2]
		}
		refs = append(refs, r)
	}
	return refs, nil
}

// Commit is one entry in a log.
type Commit struct {
	SHA         string `json:"sha"`
	Short       string `json:"short"`
	Author      string `json:"author"`
	AuthorEmail string `json:"author_email"`
	Date        string `json:"date"`
	Subject     string `json:"subject"`
	Body        string `json:"body,omitempty"`
}

// LogOptions bounds a log query.
type LogOptions struct {
	Ref   string
	Limit int
	Path  string
	Since string
}

// Log returns recent commits, newest first.
func (e *Engine) Log(ctx context.Context, opts LogOptions) ([]Commit, error) {
	ref := opts.Ref
	if ref == "" {
		ref = "HEAD"
	}
	if err := validateRef(ref); err != nil {
		return nil, err
	}

	args := []string{"log",
		"--format=%H%x00%an%x00%ae%x00%aI%x00%s%x00%b%x1e",
		"--max-count=" + strconv.Itoa(clampLimit(opts.Limit)),
	}
	if opts.Since != "" {
		if strings.HasPrefix(opts.Since, "-") {
			return nil, fmt.Errorf("since %q must not start with a dash", opts.Since)
		}
		args = append(args, "--since="+opts.Since)
	}
	args = append(args, ref)

	// `--` separates revisions from paths so a path that looks like a ref is
	// unambiguous.
	if opts.Path != "" {
		if err := validatePath(opts.Path); err != nil {
			return nil, err
		}
		args = append(args, "--", opts.Path)
	}

	res, err := e.git.Run(ctx, e.path, args...)
	if err != nil {
		return nil, fmt.Errorf("%w: ref %q", ErrNotFound, ref)
	}

	var commits []Commit
	// \x1e (record separator) terminates each commit, since bodies contain
	// newlines.
	for _, record := range strings.Split(res.Stdout, "\x1e") {
		record = strings.Trim(record, "\n")
		if record == "" {
			continue
		}
		f := strings.Split(record, "\x00")
		if len(f) < 5 {
			continue
		}
		c := Commit{
			SHA:         f[0],
			Short:       shortSHA(f[0]),
			Author:      f[1],
			AuthorEmail: f[2],
			Date:        f[3],
			Subject:     f[4],
		}
		if len(f) > 5 {
			c.Body = strings.TrimSpace(f[5])
		}
		commits = append(commits, c)
	}
	return commits, nil
}

// TreeEntry is one file or directory listing.
type TreeEntry struct {
	Path string `json:"path"`
	Type string `json:"type"` // blob or tree
	Mode string `json:"mode"`
	SHA  string `json:"sha"`
	Size int64  `json:"size,omitempty"`
}

// Tree lists the entries at a path.
func (e *Engine) Tree(ctx context.Context, ref, path string) ([]TreeEntry, error) {
	if ref == "" {
		ref = "HEAD"
	}
	if err := validateRef(ref); err != nil {
		return nil, err
	}
	if err := validatePath(path); err != nil {
		return nil, err
	}

	// The trailing slash makes git list the directory's contents rather than
	// the directory entry itself.
	target := ref + ":" + path
	if path != "" && !strings.HasSuffix(path, "/") {
		target += "/"
	}

	res, err := e.git.Run(ctx, e.path, "ls-tree", "--long", "--", target)
	if err != nil {
		return nil, fmt.Errorf("%w: %s", ErrNotFound, target)
	}

	var entries []TreeEntry
	for _, line := range strings.Split(res.Stdout, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		// <mode> SP <type> SP <sha> SP* <size> TAB <path>
		meta, name, ok := strings.Cut(line, "\t")
		if !ok {
			continue
		}
		fields := strings.Fields(meta)
		if len(fields) < 3 {
			continue
		}
		// ls-tree on `ref:dir/` reports names relative to that directory, so
		// re-attach the prefix. Without this a caller cannot use the returned
		// path in a follow-up Show or Tree call.
		full := name
		if path != "" {
			full = strings.TrimSuffix(path, "/") + "/" + name
		}
		entry := TreeEntry{
			Mode: fields[0],
			Type: fields[1],
			SHA:  fields[2],
			Path: full,
		}
		if len(fields) > 3 && fields[3] != "-" {
			if n, err := strconv.ParseInt(fields[3], 10, 64); err == nil {
				entry.Size = n
			}
		}
		entries = append(entries, entry)
	}
	return entries, nil
}

// Blob is a file's contents at a ref.
type Blob struct {
	Path      string `json:"path"`
	Ref       string `json:"ref"`
	Size      int64  `json:"size"`
	Truncated bool   `json:"truncated"`
	Binary    bool   `json:"binary"`
	Content   string `json:"content,omitempty"`
}

// Show returns a file's contents.
//
// Binary files report Binary rather than returning bytes: a base64 blob in a
// JSON response is useless to a model and expensive to move.
//
// At most MaxBlobBytes is ever read into memory. Reading the whole object and
// slicing afterwards would make a 256KiB answer cost whatever the file happens
// to weigh -- a 20MiB blob allocated ~84MiB once buffer growth and the string
// conversion are counted, and any identity with read access could ask for it
// concurrently. The size is queried separately so truncation still reports what
// the file actually weighs.
func (e *Engine) Show(ctx context.Context, ref, path string) (*Blob, error) {
	if ref == "" {
		ref = "HEAD"
	}
	if err := validateRef(ref); err != nil {
		return nil, err
	}
	if path == "" {
		return nil, fmt.Errorf("%w: no path given", ErrNotFound)
	}
	if err := validatePath(path); err != nil {
		return nil, err
	}

	target := ref + ":" + path
	// -s reads the object header only, so this costs nothing on a large file
	// and doubles as the existence check.
	sizeRes, err := e.git.Run(ctx, e.path, "cat-file", "-s", target)
	if err != nil {
		return nil, fmt.Errorf("%w: %s", ErrNotFound, target)
	}
	size, err := strconv.ParseInt(strings.TrimSpace(sizeRes.Stdout), 10, 64)
	if err != nil {
		return nil, fmt.Errorf("%w: %s", ErrNotFound, target)
	}

	blob := &Blob{Path: path, Ref: ref, Size: size}

	// One byte past the cap, so a file sitting exactly on it is not mislabelled
	// as truncated.
	content, err := e.readCapped(ctx, []string{"cat-file", "-p", target}, MaxBlobBytes+1)
	if err != nil {
		return nil, fmt.Errorf("%w: %s", ErrNotFound, target)
	}

	if isBinary(content) {
		blob.Binary = true
		return blob, nil
	}
	if len(content) > MaxBlobBytes {
		content = content[:MaxBlobBytes]
		blob.Truncated = true
	}
	blob.Content = content
	return blob, nil
}

// readCapped runs git and returns at most max bytes of its output.
//
// Reading stops as soon as the cap is reached and git is cancelled, so the cost
// of the call is bounded by max rather than by how much the command would
// otherwise produce. Both callers cap output they then truncate anyway, so
// buffering the whole of it first would only be paying for bytes destined to be
// discarded.
func (e *Engine) readCapped(ctx context.Context, args []string, max int64) (string, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	pr, pw := io.Pipe()
	var runErr error
	done := make(chan struct{})
	go func() {
		defer close(done)
		runErr = e.git.RunPipe(ctx, gitcmd.Pipe{
			Dir:    e.path,
			Args:   args,
			Stdout: pw,
			Stderr: io.Discard,
		})
		pw.Close()
	}()

	var buf strings.Builder
	_, copyErr := io.Copy(&buf, io.LimitReader(pr, max))
	cancel()
	pr.Close()
	<-done

	if copyErr != nil {
		return "", copyErr
	}
	// A cancelled git is how a capped read ends, so its status only matters
	// when nothing arrived.
	if runErr != nil && buf.Len() == 0 {
		return "", runErr
	}
	return buf.String(), nil
}

// DiffFile summarizes one changed file.
type DiffFile struct {
	Path      string `json:"path"`
	OldPath   string `json:"old_path,omitempty"`
	Status    string `json:"status"`
	Additions int    `json:"additions"`
	Deletions int    `json:"deletions"`
	Binary    bool   `json:"binary,omitempty"`
}

// Diff is a comparison between two revisions.
type Diff struct {
	From      string     `json:"from"`
	To        string     `json:"to"`
	Files     []DiffFile `json:"files"`
	Additions int        `json:"additions"`
	Deletions int        `json:"deletions"`
	Patch     string     `json:"patch,omitempty"`
	Truncated bool       `json:"truncated,omitempty"`
}

// DiffOptions bounds a diff query.
type DiffOptions struct {
	From string
	To   string
	// Patch includes the unified diff text, capped at MaxDiffBytes. Without it
	// only per-file statistics are returned, which is usually what an agent
	// needs to decide whether to look closer.
	Patch bool
}

// Compare diffs two revisions.
func (e *Engine) Compare(ctx context.Context, opts DiffOptions) (*Diff, error) {
	from, to := opts.From, opts.To
	if to == "" {
		to = "HEAD"
	}
	if from == "" {
		// Default to the parent, i.e. "what did this commit change".
		from = to + "^"
	}
	for _, r := range []string{from, to} {
		if err := validateRef(r); err != nil {
			return nil, err
		}
	}

	d := &Diff{From: from, To: to}

	// -z is required, not cosmetic. Without it a rename is rendered as the
	// compact form `docs/{guide.md => manual.md}`, which is ambiguous to parse
	// and wrong to treat as a path. With -z, git emits the old and new paths as
	// two separate NUL-terminated fields.
	res, err := e.git.Run(ctx, e.path, "diff", "--numstat", "-z", "--find-renames", from, to)
	if err != nil {
		return nil, fmt.Errorf("%w: %s..%s", ErrNotFound, from, to)
	}
	statuses, err := e.nameStatus(ctx, from, to)
	if err != nil {
		return nil, err
	}

	for _, f := range parseNumstatZ(res.Stdout) {
		if st, ok := statuses[f.Path]; ok {
			f.Status = st.status
			if f.OldPath == "" {
				f.OldPath = st.oldPath
			}
		}
		if f.Status == "" {
			f.Status = "modified"
		}
		d.Additions += f.Additions
		d.Deletions += f.Deletions
		d.Files = append(d.Files, f)
	}

	if opts.Patch {
		// Capped for the same reason as a blob: a single large commit produces
		// megabytes of patch, and all but MaxDiffBytes of it would be discarded
		// after being buffered. One byte past the cap distinguishes a patch that
		// merely reaches it from one that exceeds it.
		body, err := e.readCapped(ctx,
			[]string{"diff", "--find-renames", from, to}, MaxDiffBytes+1)
		if err != nil {
			return nil, fmt.Errorf("diff patch: %w", err)
		}
		if len(body) > MaxDiffBytes {
			body = body[:MaxDiffBytes]
			d.Truncated = true
		}
		d.Patch = body
	}
	return d, nil
}

// parseNumstatZ parses `git diff --numstat -z` output.
//
// The format is NUL-separated with a quirk: an ordinary entry is
//
//	"<add>\t<del>\t<path>" NUL
//
// but a rename or copy splits the paths into their own fields:
//
//	"<add>\t<del>\t" NUL "<oldpath>" NUL "<newpath>" NUL
//
// Detecting that case is what the trailing-tab check below is for.
func parseNumstatZ(out string) []DiffFile {
	fields := strings.Split(out, "\x00")
	var files []DiffFile

	for i := 0; i < len(fields); i++ {
		record := fields[i]
		if record == "" {
			continue
		}
		parts := strings.SplitN(record, "\t", 3)
		if len(parts) < 3 {
			continue
		}

		f := DiffFile{}
		// git writes "-" for binary files rather than a count.
		if parts[0] == "-" || parts[1] == "-" {
			f.Binary = true
		} else {
			f.Additions, _ = strconv.Atoi(parts[0])
			f.Deletions, _ = strconv.Atoi(parts[1])
		}

		if parts[2] == "" {
			// Rename or copy: the next two fields are old and new paths.
			if i+2 < len(fields) {
				f.OldPath = fields[i+1]
				f.Path = fields[i+2]
				i += 2
			} else {
				continue
			}
		} else {
			f.Path = parts[2]
		}
		files = append(files, f)
	}
	return files
}

type statusEntry struct {
	status  string
	oldPath string
}

// nameStatus maps path to change kind, resolving renames.
//
// -z here for the same reason as numstat: the status code, old path, and new
// path each become their own NUL-terminated field, so a path containing a tab
// or an unusual character cannot be misparsed.
func (e *Engine) nameStatus(ctx context.Context, from, to string) (map[string]statusEntry, error) {
	res, err := e.git.Run(ctx, e.path, "diff", "--name-status", "-z", "--find-renames", from, to)
	if err != nil {
		return nil, fmt.Errorf("%w: %s..%s", ErrNotFound, from, to)
	}

	fields := strings.Split(res.Stdout, "\x00")
	out := map[string]statusEntry{}
	for i := 0; i < len(fields); i++ {
		code := fields[i]
		if code == "" {
			continue
		}
		// R and C carry a similarity score (R100) and two paths; everything
		// else carries one.
		if (strings.HasPrefix(code, "R") || strings.HasPrefix(code, "C")) && i+2 < len(fields) {
			status := "renamed"
			if strings.HasPrefix(code, "C") {
				status = "copied"
			}
			out[fields[i+2]] = statusEntry{status: status, oldPath: fields[i+1]}
			i += 2
			continue
		}
		if i+1 < len(fields) {
			out[fields[i+1]] = statusEntry{status: statusName(code)}
			i++
		}
	}
	return out, nil
}

func statusName(code string) string {
	if code == "" {
		return "modified"
	}
	switch code[0] {
	case 'A':
		return "added"
	case 'D':
		return "deleted"
	case 'M':
		return "modified"
	case 'C':
		return "copied"
	case 'T':
		return "typechange"
	default:
		return "modified"
	}
}

// SearchHit is one match from a content search.
type SearchHit struct {
	Path string `json:"path"`
	Line int    `json:"line"`
	Text string `json:"text"`
}

// Search runs a fixed-string content search across a revision.
//
// Fixed-string, not regex: an agent-supplied pattern is untrusted input, and a
// pathological regex against a large repository is a denial of service. Callers
// wanting regex should be given it deliberately, with a timeout.
//
// The output is streamed and reading stops at the limit. git grep's
// --max-count is per *file*, not per invocation, so it does not bound the
// result: a repository with 2000 matching files answers a 20-hit query with
// 40000 lines. Buffering that to discard all but 20 would make the cost of a
// bounded query scale with the size of the repository, which is the failure
// mode the limits in this package exist to prevent. Closing the pipe early
// also lets git stop searching rather than scan to the end.
func (e *Engine) Search(ctx context.Context, ref, pattern string, limit int) ([]SearchHit, error) {
	if ref == "" {
		ref = "HEAD"
	}
	if err := validateRef(ref); err != nil {
		return nil, err
	}
	if pattern == "" {
		return nil, errors.New("search pattern is empty")
	}
	if len(pattern) > 1024 {
		return nil, errors.New("search pattern is too long")
	}
	limit = clampLimit(limit)

	// Cancelling this context is what stops git once enough hits are read.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	pr, pw := io.Pipe()
	var runErr error
	// Kept so a genuine failure can be told from "no match": grep exits 1 in
	// both cases, and an empty stderr is what distinguishes them.
	var stderr strings.Builder
	done := make(chan struct{})
	go func() {
		defer close(done)
		// -z NUL-terminates the filename, so a path containing a colon parses
		// correctly. Without it, "we:ird.txt" splits at the wrong colon and the
		// line number fails to parse, silently dropping the hit.
		runErr = e.git.RunPipe(ctx, gitcmd.Pipe{
			Dir: e.path,
			Args: []string{"grep",
				"-z", "--fixed-strings", "--line-number", "--no-color",
				"--max-count=" + strconv.Itoa(limit),
				"-I", // skip binary files
				"-e", pattern,
				ref},
			Stdout: pw,
			Stderr: &stderr,
		})
		// Close cleanly regardless of how git exited: a non-zero status is
		// judged below, once it is known whether anything was parsed. Passing it
		// to the reader instead would turn "no match" -- grep's exit 1 -- into a
		// read error.
		pw.Close()
	}()

	hits, parseErr := scanGrepZ(pr, ref, limit)
	// Stop git and drain, so the goroutine cannot outlive this call.
	cancel()
	pr.Close()
	<-done

	if parseErr != nil {
		return nil, fmt.Errorf("search: %w", parseErr)
	}
	// A non-zero exit after hits were read is expected: reading stops at the
	// limit, so git is killed mid-search and reports failure for that alone.
	if runErr != nil && len(hits) == 0 {
		// grep exits 1 with nothing on stderr when the pattern simply is not
		// present. That is an empty result, not an error. A bad ref, by
		// contrast, explains itself on stderr and must not be reported as
		// "no matches found".
		if msg := strings.TrimSpace(stderr.String()); msg != "" {
			return nil, fmt.Errorf("%w: ref %q", ErrNotFound, ref)
		}
		return nil, nil
	}
	return hits, nil
}

// scanGrepZ parses `git grep -z --line-number` output, stopping at limit.
//
// Each match is "<ref>:<path>" NUL "<line>" NUL "<text>" LF. Only the filename
// is NUL-terminated; the ref stays colon-joined to it, and is stripped by
// prefix since the caller knows the exact ref string it asked for.
func scanGrepZ(r io.Reader, ref string, limit int) ([]SearchHit, error) {
	var hits []SearchHit

	sc := bufio.NewScanner(r)
	// A single matched line can be long; cap it rather than failing the search.
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	for sc.Scan() {
		line := sc.Text()
		if strings.TrimSpace(line) == "" {
			continue
		}
		path, after, ok := strings.Cut(line, "\x00")
		if !ok {
			continue
		}
		path = strings.TrimPrefix(path, ref+":")
		num, text, ok := strings.Cut(after, "\x00")
		if !ok {
			continue
		}
		n, err := strconv.Atoi(num)
		if err != nil {
			continue
		}
		hits = append(hits, SearchHit{Path: path, Line: n, Text: truncate(text, 500)})
		if len(hits) >= limit {
			return hits, nil
		}
	}
	if err := sc.Err(); err != nil {
		// The pipe closing under us is how an early stop looks, not a failure.
		if errors.Is(err, io.ErrClosedPipe) {
			return hits, nil
		}
		return hits, err
	}
	return hits, nil
}

// isBinary uses the same heuristic git does: a NUL byte near the start.
func isBinary(s string) bool {
	head := s
	if len(head) > 8000 {
		head = head[:8000]
	}
	return strings.IndexByte(head, 0) >= 0
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}

func shortSHA(sha string) string {
	if len(sha) > 8 {
		return sha[:8]
	}
	return sha
}
