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
	"context"
	"errors"
	"fmt"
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
	res, err := e.git.Run(ctx, e.path, "cat-file", "-p", target)
	if err != nil {
		return nil, fmt.Errorf("%w: %s", ErrNotFound, target)
	}

	content := res.Stdout
	blob := &Blob{Path: path, Ref: ref, Size: int64(len(content))}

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
		patch, err := e.git.Run(ctx, e.path, "diff", "--find-renames", from, to)
		if err != nil {
			return nil, fmt.Errorf("diff patch: %w", err)
		}
		body := patch.Stdout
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
	res, err := e.git.Run(ctx, e.path, "grep",
		"--fixed-strings", "--line-number", "--no-color",
		"--max-count="+strconv.Itoa(limit),
		"-I", // skip binary files
		"-e", pattern,
		ref)
	if err != nil {
		// grep exits 1 with no output when nothing matches; that is an empty
		// result, not an error.
		if res.Stdout == "" && res.Stderr == "" {
			return nil, nil
		}
		return nil, fmt.Errorf("search: %w", err)
	}

	var hits []SearchHit
	for _, line := range strings.Split(res.Stdout, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		// <ref>:<path>:<line>:<text>
		rest, ok := strings.CutPrefix(line, ref+":")
		if !ok {
			rest = line
		}
		path, after, ok := strings.Cut(rest, ":")
		if !ok {
			continue
		}
		num, text, ok := strings.Cut(after, ":")
		if !ok {
			continue
		}
		n, err := strconv.Atoi(num)
		if err != nil {
			continue
		}
		hits = append(hits, SearchHit{Path: path, Line: n, Text: truncate(text, 500)})
		if len(hits) >= limit {
			break
		}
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
