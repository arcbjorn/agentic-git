// Package gitcmd is the only place in this program that executes git.
//
// Everything funnels through here so the exec surface is one reviewable file
// rather than scattered call sites. The rules it enforces:
//
//   - Arguments are passed as a slice, never a shell string. There is no shell
//     involved at any point, so a repository name containing `;` or `$(...)` is
//     inert data rather than a command.
//   - Every run has a timeout. A hung fetch against an unreachable remote must
//     not wedge the mirror loop forever.
//   - The environment is replaced, not inherited. A stray GIT_SSH_COMMAND or
//     GIT_CONFIG in the service environment would otherwise silently change
//     what these commands do.
//   - Interactive prompts are disabled. Without this, a credential prompt turns
//     a failed fetch into a permanent hang instead of an error.
package gitcmd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"time"
)

// DefaultTimeout bounds a single git invocation. Mirroring a large repository
// over a slow link is legitimately slow, so this is generous; the point is that
// it terminates at all.
const DefaultTimeout = 30 * time.Minute

// Runner executes git commands. The zero value is usable and uses the git
// binary found on PATH.
type Runner struct {
	// Bin is the git executable. Empty means "git" from PATH.
	Bin string
	// Timeout overrides DefaultTimeout when non-zero.
	Timeout time.Duration
	// SSHKey, when set, is the identity used for remote operations. It is
	// passed via GIT_SSH_COMMAND with strict host checking left to the user's
	// known_hosts, which is why the key path is validated by the caller.
	SSHKey string
}

// ErrNotFound reports that the git binary is missing. Callers surface this as a
// setup problem rather than a transient failure, since retrying cannot fix it.
var ErrNotFound = errors.New("git binary not found in PATH")

func (r *Runner) bin() string {
	if r.Bin != "" {
		return r.Bin
	}
	return "git"
}

func (r *Runner) timeout() time.Duration {
	if r.Timeout > 0 {
		return r.Timeout
	}
	return DefaultTimeout
}

// Available reports whether git can be executed at all. Checked once at startup
// so the failure is a clear message rather than every mirror failing in turn.
func (r *Runner) Available() error {
	if _, err := exec.LookPath(r.bin()); err != nil {
		return fmt.Errorf("%w: %v", ErrNotFound, err)
	}
	return nil
}

// env builds the environment for a git subprocess.
//
// It is constructed from nothing rather than appended to os.Environ(): the
// service inherits whatever systemd and the login shell happen to set, and git
// reads a surprising number of those. Starting empty means the behaviour here
// is determined by this function alone.
func (r *Runner) env() []string {
	env := []string{
		// Never prompt. Without this a missing credential blocks forever on a
		// terminal read that no one is watching.
		"GIT_TERMINAL_PROMPT=0",
		"GIT_ASKPASS=",
		"SSH_ASKPASS=",
		// Deterministic output regardless of the host locale.
		"LC_ALL=C",
		// git needs HOME for some operations; point it somewhere inert so it
		// cannot pick up a developer's ~/.gitconfig.
		"HOME=/nonexistent",
		// Ignore system and global config for the same reason.
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		// PATH is still needed to locate ssh for remote transports.
		"PATH=/usr/local/bin:/usr/bin:/bin",
	}
	if r.SSHKey != "" {
		// BatchMode makes ssh fail instead of prompting. IdentitiesOnly stops
		// the agent from silently offering a different key than the one we
		// intend to authenticate with.
		env = append(env, fmt.Sprintf(
			"GIT_SSH_COMMAND=ssh -i %s -o IdentitiesOnly=yes -o BatchMode=yes",
			r.SSHKey))
	}
	return env
}

// ProtocolVersion sanitizes a client-supplied GIT_PROTOCOL value.
//
// Git's own transports pass this string through to the server, and it may carry
// extra colon-separated keys beyond the version. Rather than reason about which
// of those are safe, this accepts only the exact forms the protocol actually
// negotiates and drops everything else. Anything unrecognised yields "", which
// leaves the subprocess on the default (v0) — a client asking for something
// unknown gets the old protocol, not an unfiltered environment variable.
func ProtocolVersion(s string) string {
	switch s {
	case "version=2", "version=1":
		return s
	default:
		return ""
	}
}

// Result carries the outcome of a git invocation.
type Result struct {
	Stdout string
	Stderr string
}

// Run executes git with the given arguments in dir and returns its output.
//
// args are passed directly to execve; they are never interpreted by a shell.
// dir may be empty for commands that do not operate on a repository.
func (r *Runner) Run(ctx context.Context, dir string, args ...string) (Result, error) {
	if len(args) == 0 {
		return Result{}, errors.New("gitcmd: no arguments given")
	}

	ctx, cancel := context.WithTimeout(ctx, r.timeout())
	defer cancel()

	cmd := exec.CommandContext(ctx, r.bin(), args...)
	cmd.Dir = dir
	cmd.Env = r.env()
	// Close stdin explicitly. A git subprocess that reads from an inherited
	// stdin can block indefinitely.
	cmd.Stdin = nil

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err := cmd.Run()
	res := Result{
		Stdout: strings.TrimRight(stdout.String(), "\n"),
		Stderr: strings.TrimRight(stderr.String(), "\n"),
	}
	if err != nil {
		// Distinguish a timeout from a genuine git error: the first is worth
		// retrying, the second usually is not.
		if ctx.Err() == context.DeadlineExceeded {
			return res, fmt.Errorf("git %s: timed out after %s", args[0], r.timeout())
		}
		return res, fmt.Errorf("git %s: %w: %s", args[0], err, firstLine(res.Stderr))
	}
	return res, nil
}

// Pipe describes a streaming git invocation.
//
// Buffering is wrong for the pack protocol: upload-pack is a bidirectional
// conversation with the client, and a clone can be gigabytes. Stdin/Stdout are
// wired straight to the transport instead.
type Pipe struct {
	Dir    string
	Args   []string
	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer
	// Protocol is the value of GIT_PROTOCOL to pass to the subprocess, which is
	// how a client negotiates wire protocol v2. It arrives from a remote client,
	// so it is validated by ProtocolVersion rather than forwarded verbatim: the
	// environment is otherwise constructed from nothing precisely so a remote
	// peer cannot influence how git runs.
	Protocol string
}

// RunPipe executes git with streaming I/O.
//
// It shares the hardened environment and no-shell guarantee of Run. There is no
// timeout: a large clone over a slow link is legitimately long-running, and the
// caller's context governs the lifetime instead.
//
// Stdin is wired through an explicit pipe rather than by assigning cmd.Stdin.
// When cmd.Stdin is not an *os.File, exec starts a copy goroutine and Wait
// blocks until that goroutine sees EOF. An SSH channel does not reach EOF when
// the remote git client finishes sending — it stays open for the response — so
// assigning it directly deadlocks Wait after upload-pack has already exited.
// Copying in our own goroutine lets Wait return as soon as the process does.
func (r *Runner) RunPipe(ctx context.Context, p Pipe) error {
	if len(p.Args) == 0 {
		return errors.New("gitcmd: no arguments given")
	}

	cmd := exec.CommandContext(ctx, r.bin(), p.Args...)
	cmd.Dir = p.Dir
	cmd.Env = r.env()
	// Validated, not forwarded: ProtocolVersion returns "" for anything it does
	// not recognise, so an unexpected value cannot reach the subprocess.
	if v := ProtocolVersion(p.Protocol); v != "" {
		cmd.Env = append(cmd.Env, "GIT_PROTOCOL="+v)
	}
	cmd.Stdout = p.Stdout
	cmd.Stderr = p.Stderr

	var stdin io.WriteCloser
	if p.Stdin != nil {
		var err error
		stdin, err = cmd.StdinPipe()
		if err != nil {
			return fmt.Errorf("git %s: stdin pipe: %w", p.Args[0], err)
		}
	}

	if err := cmd.Start(); err != nil {
		return fmt.Errorf("git %s: %w", p.Args[0], err)
	}

	if stdin != nil {
		go func() {
			// Errors here are expected in normal operation: the pipe closes as
			// soon as git exits, and the client half may vanish mid-copy.
			_, _ = io.Copy(stdin, p.Stdin)
			_ = stdin.Close()
		}()
	}

	if err := cmd.Wait(); err != nil {
		return fmt.Errorf("git %s: %w", p.Args[0], err)
	}
	return nil
}

// firstLine keeps error messages to one line. git writes progress and hints to
// stderr, and embedding all of it in an error makes logs unreadable.
func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}
