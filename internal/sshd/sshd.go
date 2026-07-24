// Package sshd serves git repositories over SSH.
//
// Two services are reachable and nothing else: git-upload-pack (fetch) and,
// when explicitly enabled, git-receive-pack (push). Shell requests and every
// other command are refused.
//
// The request path is:
//
//	public key -> authz.Identity -> repo name -> permission check -> git service
//
// Each step can only narrow what happens. The repository name is validated
// against the same rules the config uses, then resolved against the data dir,
// then checked to be inside it — path traversal is rejected three times over
// because this is the one input that arrives from a remote client.
//
// Writes always require the identity to hold a write grant for the repository.
// Whether the server accepts writes to that repository at all depends on what
// it is: a mirror needs Config.AllowPush, because its authority lives upstream
// and a push would silently diverge it. A native repo has no upstream and this
// server is its origin, so it accepts writes without the flag — refusing them
// would leave the repository with no way to be written at all.
//
// Any configuration that can accept a write requires an audit log, so an
// accepted write is always attributable — New refuses the configuration
// otherwise.
package sshd

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/arcbjorn/agentic-git/internal/audit"
	"github.com/arcbjorn/agentic-git/internal/authz"
	"github.com/arcbjorn/agentic-git/internal/config"
	"github.com/arcbjorn/agentic-git/internal/gitcmd"
)

// Config configures the SSH server.
type Config struct {
	// Addr is the listen address, e.g. "100.64.0.1:2223". Binding to the
	// Tailscale address keeps this off the public interface entirely.
	Addr string
	// HostKey is the server's private host key.
	HostKey ssh.Signer
	// Registry maps public keys to identities.
	Registry *authz.Registry
	// DataDir is the directory holding <name>.git mirrors.
	DataDir string
	// Git runs the upload-pack process.
	Git *gitcmd.Runner
	// Logger receives connection and authorization events.
	Logger *slog.Logger
	// AllowPush enables git-receive-pack on mirrors. It defaults to false so
	// that serving a mirror is read-only unless writes are turned on
	// deliberately; an identity's write grant alone is not enough.
	//
	// It does not gate native repos: see IsNative.
	AllowPush bool
	// IsNative reports whether a repo has no upstream. Native repos accept
	// pushes without AllowPush, because a repository whose only copy lives here
	// is useless read-only -- there is no upstream to push to instead. The
	// per-identity write grant still applies, so this widens which repos can be
	// written, never who may write them.
	//
	// A nil func means "nothing is native", which keeps a zero Config
	// read-only.
	IsNative func(repo string) bool
	// Audit records accepted ref updates. Required when AllowPush is set: a
	// write nobody recorded is the thing this phase exists to prevent.
	Audit *audit.Log
	// HandshakeTimeout bounds how long an unauthenticated connection may sit
	// before completing its handshake. Without it, idle sockets accumulate.
	HandshakeTimeout time.Duration
}

// authenticated is what the handshake proved about a peer.
//
// The fingerprint is the authorization key: it is unique per authorized_keys
// entry, whereas identity names are not, so resolving grants by name can hand
// one key another key's access. The name exists for logs and audit records.
type authenticated struct {
	name        string
	fingerprint string
}

// Server serves git-upload-pack over SSH.
type Server struct {
	cfg      Config
	log      *slog.Logger
	listener net.Listener

	mu     sync.Mutex
	closed bool
	wg     sync.WaitGroup
}

const defaultHandshakeTimeout = 30 * time.Second

// New validates the configuration and returns a Server.
func New(cfg Config) (*Server, error) {
	if cfg.HostKey == nil {
		return nil, errors.New("sshd: host key is required")
	}
	if cfg.Registry == nil {
		return nil, errors.New("sshd: key registry is required")
	}
	if cfg.DataDir == "" {
		return nil, errors.New("sshd: data dir is required")
	}
	if cfg.Git == nil {
		cfg.Git = &gitcmd.Runner{}
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.HandshakeTimeout == 0 {
		cfg.HandshakeTimeout = defaultHandshakeTimeout
	}
	// Refuse to serve writes with no audit log rather than quietly accepting
	// unrecorded pushes. Native repos are writable without AllowPush, so they
	// carry the same requirement: any configuration that can accept a push
	// needs somewhere to record it.
	if cfg.Audit == nil {
		if cfg.AllowPush {
			return nil, errors.New("sshd: AllowPush requires an audit log")
		}
		if cfg.IsNative != nil {
			return nil, errors.New("sshd: serving native repos requires an audit log")
		}
	}
	// Resolve once so every later comparison is against a canonical path.
	abs, err := filepath.Abs(cfg.DataDir)
	if err != nil {
		return nil, fmt.Errorf("sshd: resolve data dir: %w", err)
	}
	cfg.DataDir = abs
	return &Server{cfg: cfg, log: cfg.Logger}, nil
}

// serverConfig builds the ssh.ServerConfig with public-key auth wired to the
// registry. Password and keyboard-interactive auth are left nil, which makes
// them unavailable rather than merely discouraged.
func (s *Server) serverConfig() *ssh.ServerConfig {
	cfg := &ssh.ServerConfig{
		PublicKeyCallback: func(conn ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			id, ok := s.cfg.Registry.Lookup(key)
			if !ok {
				s.log.Warn("rejected unknown key",
					"remote", conn.RemoteAddr().String(),
					"fingerprint", ssh.FingerprintSHA256(key))
				return nil, fmt.Errorf("unknown public key")
			}
			s.log.Info("authenticated",
				"identity", id.Name,
				"remote", conn.RemoteAddr().String())
			// Carry both through to the session. Extensions is the supported
			// channel for this and is not attacker-controlled.
			//
			// The fingerprint is what authorization resolves on: identity names
			// are not required to be unique, so looking one up by name returns
			// whichever entry comes first and would hand this key another
			// key's grants. The name is kept for logs only.
			return &ssh.Permissions{
				Extensions: map[string]string{
					"identity":    id.Name,
					"fingerprint": id.Fingerprint,
				},
			}, nil
		},
		// The SSH username is ignored for authorization: identity comes from
		// the key. Clients conventionally use "git".
		ServerVersion: "SSH-2.0-agentic-git",
	}
	cfg.AddHostKey(s.cfg.HostKey)
	return cfg
}

// Addr returns the address the server is listening on, useful when the
// configured port was 0.
func (s *Server) Addr() net.Addr {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.listener == nil {
		return nil
	}
	return s.listener.Addr()
}

// Listen binds the configured address without serving.
func (s *Server) Listen() error {
	ln, err := net.Listen("tcp", s.cfg.Addr)
	if err != nil {
		return fmt.Errorf("sshd: listen on %s: %w", s.cfg.Addr, err)
	}
	s.mu.Lock()
	s.listener = ln
	s.mu.Unlock()
	return nil
}

// Serve accepts connections until ctx is cancelled or Close is called.
func (s *Server) Serve(ctx context.Context) error {
	s.mu.Lock()
	ln := s.listener
	s.mu.Unlock()
	if ln == nil {
		if err := s.Listen(); err != nil {
			return err
		}
		s.mu.Lock()
		ln = s.listener
		s.mu.Unlock()
	}

	s.log.Info("serving git over ssh", "addr", ln.Addr().String(), "data_dir", s.cfg.DataDir)

	// Unblock Accept when the caller cancels.
	go func() {
		<-ctx.Done()
		s.Close()
	}()

	sshCfg := s.serverConfig()
	for {
		conn, err := ln.Accept()
		if err != nil {
			s.mu.Lock()
			closed := s.closed
			s.mu.Unlock()
			if closed {
				s.wg.Wait()
				return nil
			}
			return fmt.Errorf("sshd: accept: %w", err)
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.handleConn(ctx, conn, sshCfg)
		}()
	}
}

// Close stops the listener and waits for in-flight connections.
func (s *Server) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	ln := s.listener
	s.mu.Unlock()

	if ln != nil {
		return ln.Close()
	}
	return nil
}

func (s *Server) handleConn(ctx context.Context, nConn net.Conn, sshCfg *ssh.ServerConfig) {
	defer nConn.Close()

	// Bound the handshake so an unauthenticated peer cannot hold a slot open.
	_ = nConn.SetDeadline(time.Now().Add(s.cfg.HandshakeTimeout))

	sConn, chans, reqs, err := ssh.NewServerConn(nConn, sshCfg)
	if err != nil {
		// Failed handshakes are routine (scanners, wrong keys); log at debug.
		s.log.Debug("handshake failed", "remote", nConn.RemoteAddr().String(), "err", err)
		return
	}
	defer sConn.Close()

	// Clear the deadline: a legitimate clone of a large repo takes time.
	_ = nConn.SetDeadline(time.Time{})

	peer := authenticated{
		name:        sConn.Permissions.Extensions["identity"],
		fingerprint: sConn.Permissions.Extensions["fingerprint"],
	}
	go ssh.DiscardRequests(reqs)

	for newChan := range chans {
		if newChan.ChannelType() != "session" {
			_ = newChan.Reject(ssh.UnknownChannelType, "only session channels are supported")
			continue
		}
		ch, chReqs, err := newChan.Accept()
		if err != nil {
			s.log.Debug("channel accept failed", "identity", peer.name, "err", err)
			return
		}
		s.handleSession(ctx, ch, chReqs, peer, nConn.RemoteAddr().String())
	}
}

// handleSession processes requests on one session channel.
//
// Only "exec" is honoured. A "shell" request — what a human typing `ssh host`
// sends — is refused, so these credentials cannot be used for interactive
// access to the host even if the service user were misconfigured.
func (s *Server) handleSession(ctx context.Context, ch ssh.Channel, reqs <-chan *ssh.Request, peer authenticated, remote string) {
	defer ch.Close()

	// Protocol version requested by the client, if any. It arrives as an env
	// request before the exec, so it is accumulated here and applied below.
	var protocol string

	// A session ends at the first exec, but nothing obliges a client to send
	// one. Since the connection deadline is cleared after authentication so
	// that large clones can take their time, an authenticated peer could
	// otherwise hold a goroutine open indefinitely by sending env requests and
	// never execing. Bounding the preamble costs a legitimate client nothing:
	// git sends at most a couple of requests before exec.
	const maxPreamble = 32
	preamble := 0

	for req := range reqs {
		preamble++
		if preamble > maxPreamble {
			s.log.Warn("too many requests before exec", "identity", peer.name, "remote", remote)
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
			s.fail(ch, "too many requests")
			sendExitStatus(ch, 1)
			return
		}

		switch req.Type {
		case "exec":
			cmd, err := parseExecPayload(req.Payload)
			if err != nil {
				_ = req.Reply(false, nil)
				s.fail(ch, "malformed exec request")
				return
			}
			_ = req.Reply(true, nil)
			status := s.runGitCommand(ctx, ch, peer, remote, cmd, protocol)
			sendExitStatus(ch, status)
			return

		case "env":
			// Only GIT_PROTOCOL is honoured, and only after validation. Every
			// other environment variable a client offers is ignored: accepting
			// arbitrary env would let a remote peer change how git runs.
			if name, value, err := parseEnvPayload(req.Payload); err == nil && name == "GIT_PROTOCOL" {
				protocol = gitcmd.ProtocolVersion(value)
			}
			if req.WantReply {
				_ = req.Reply(true, nil)
			}

		case "shell":
			_ = req.Reply(false, nil)
			s.log.Warn("rejected shell request", "identity", peer.name)
			s.fail(ch, "interactive shell is not available")
			sendExitStatus(ch, 1)
			return

		default:
			// pty-req, env, and friends are simply not needed here.
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
		}
	}
}

// runGitCommand authorizes and executes a git service request, returning the
// exit status to report to the client.
func (s *Server) runGitCommand(ctx context.Context, ch ssh.Channel, peer authenticated, remote, cmd, protocol string) int {
	service, repoArg, err := parseGitCommand(cmd)
	if err != nil {
		s.log.Warn("rejected command", "identity", peer.name, "cmd", cmd, "err", err)
		s.fail(ch, err.Error())
		return 1
	}

	name, err := repoNameFromArg(repoArg)
	if err != nil {
		s.log.Warn("rejected repo path", "identity", peer.name, "arg", repoArg, "err", err)
		s.fail(ch, "invalid repository")
		return 1
	}

	// Resolve on the fingerprint the handshake proved, never on the identity
	// name. Names are not unique across authorized_keys entries, so a name
	// lookup returns whichever line comes first and would grant this key
	// another key's access -- in either direction, silently.
	id, ok := s.cfg.Registry.ByFingerprint(peer.fingerprint)
	if !ok {
		s.log.Warn("no identity for authenticated key",
			"identity", peer.name, "fingerprint", peer.fingerprint)
		s.fail(ch, "unknown identity")
		return 1
	}

	access := id.Can(name)
	if access < authz.Read {
		// Deliberately identical to the not-found message below: an
		// unauthorized client should not learn which repositories exist.
		s.log.Warn("denied", "identity", peer.name, "repo", name, "service", service)
		s.fail(ch, "repository not found")
		return 1
	}

	// Writes need two independent things to be true: the server must be
	// configured to accept pushes at all, and this identity must hold a write
	// grant on this repository. Either alone is not enough.
	if service == "git-receive-pack" {
		// A native repo is this server's own; -allow-push exists to protect
		// mirrors, whose authority lives upstream, from being diverged by a
		// write. It does not apply here.
		if !s.cfg.AllowPush && !s.native(name) {
			s.log.Warn("push refused: server is read-only", "identity", peer.name, "repo", name)
			s.fail(ch, "this server is read-only for mirrors; push is not enabled")
			return 1
		}
		if access < authz.Write {
			s.log.Warn("push denied: no write grant", "identity", peer.name, "repo", name)
			s.fail(ch, "you do not have write access to this repository")
			return 1
		}
	}

	path, err := s.resolveRepo(name)
	if err != nil {
		s.log.Warn("repo unavailable", "identity", peer.name, "repo", name, "err", err)
		s.fail(ch, "repository not found")
		return 1
	}

	if service == "git-receive-pack" {
		s.log.Info("receive-pack", "identity", peer.name, "repo", name)
		if err := s.receivePack(ctx, ch, peer.name, name, path, remote); err != nil {
			s.log.Error("receive-pack failed", "identity", peer.name, "repo", name, "err", err)
			return 1
		}
		return 0
	}

	s.log.Info("upload-pack", "identity", peer.name, "repo", name, "access", access.String())
	if err := s.uploadPack(ctx, ch, path, protocol); err != nil {
		s.log.Error("upload-pack failed", "identity", peer.name, "repo", name, "err", err)
		return 1
	}
	return 0
}

// native reports whether a repo accepts writes without AllowPush.
func (s *Server) native(repo string) bool {
	return s.cfg.IsNative != nil && s.cfg.IsNative(repo)
}

// resolveRepo maps a validated repo name to its path and confirms the result is
// inside the data dir.
//
// The name is already validated, so this is defence in depth: if validation
// ever regresses, the containment check still holds.
func (s *Server) resolveRepo(name string) (string, error) {
	path := filepath.Join(s.cfg.DataDir, name+".git")

	resolved, err := filepath.Abs(path)
	if err != nil {
		return "", fmt.Errorf("resolve: %w", err)
	}
	// Compare against DataDir + separator so "/data-evil" cannot pass a naive
	// prefix test against "/data".
	if resolved != s.cfg.DataDir && !strings.HasPrefix(resolved, s.cfg.DataDir+string(os.PathSeparator)) {
		return "", fmt.Errorf("path escapes the data directory")
	}
	if _, err := os.Stat(filepath.Join(resolved, "HEAD")); err != nil {
		return "", fmt.Errorf("not a repository")
	}
	return resolved, nil
}

// uploadPack streams git-upload-pack between the client and the repository.
func (s *Server) uploadPack(ctx context.Context, ch ssh.Channel, path, protocol string) error {
	// No --stateless-rpc: that flag is for the HTTP transport, where each
	// request is a separate invocation. Over SSH this is one long-lived
	// bidirectional conversation, which is upload-pack's default mode.
	return s.cfg.Git.RunPipe(ctx, gitcmd.Pipe{
		Dir:      "",
		Args:     []string{"upload-pack", "--", path},
		Stdin:    ch,
		Stdout:   ch,
		Stderr:   ch.Stderr(),
		Protocol: protocol,
	})
}

// fail writes a message to the client's stderr in a form git surfaces to users.
func (s *Server) fail(ch ssh.Channel, msg string) {
	fmt.Fprintf(ch.Stderr(), "agentic-git: %s\n", msg)
}

// parseExecPayload extracts the command from an SSH exec request. The payload
// is a length-prefixed string per RFC 4254 §6.5.
func parseExecPayload(payload []byte) (string, error) {
	if len(payload) < 4 {
		return "", errors.New("payload too short")
	}
	n := int(payload[0])<<24 | int(payload[1])<<16 | int(payload[2])<<8 | int(payload[3])
	if n < 0 || 4+n > len(payload) {
		return "", errors.New("declared length exceeds payload")
	}
	return string(payload[4 : 4+n]), nil
}

// parseEnvPayload extracts a name/value pair from an SSH env request. The
// payload is two length-prefixed strings per RFC 4254 §6.4.
func parseEnvPayload(payload []byte) (name, value string, err error) {
	name, rest, err := readString(payload)
	if err != nil {
		return "", "", err
	}
	value, _, err = readString(rest)
	if err != nil {
		return "", "", err
	}
	return name, value, nil
}

// readString reads one length-prefixed string, returning it and the remainder.
func readString(b []byte) (string, []byte, error) {
	if len(b) < 4 {
		return "", nil, errors.New("payload too short")
	}
	n := int(b[0])<<24 | int(b[1])<<16 | int(b[2])<<8 | int(b[3])
	if n < 0 || 4+n > len(b) {
		return "", nil, errors.New("declared length exceeds payload")
	}
	return string(b[4 : 4+n]), b[4+n:], nil
}

// ErrUnsupportedService reports a command that is not a permitted git service.
var ErrUnsupportedService = errors.New("only git-upload-pack and git-receive-pack are supported")

// parseGitCommand splits a git service invocation into service and repo path.
//
// Accepted, and nothing else:
//
//	git-upload-pack '/repo.git'   / git upload-pack '/repo.git'
//	git-receive-pack '/repo.git'  / git receive-pack '/repo.git'
//
// Parsing receive-pack here does not mean it will run: the caller still
// requires both Config.AllowPush and a write grant for the identity. Keeping
// parsing separate from authorization means the refusal is one obvious check
// rather than a property of string matching.
func parseGitCommand(cmd string) (service, repo string, err error) {
	cmd = strings.TrimSpace(cmd)
	if cmd == "" {
		return "", "", errors.New("empty command")
	}

	var rest string
	switch {
	case strings.HasPrefix(cmd, "git-upload-pack "):
		service = "git-upload-pack"
		rest = strings.TrimPrefix(cmd, "git-upload-pack ")
	case strings.HasPrefix(cmd, "git upload-pack "):
		service = "git-upload-pack"
		rest = strings.TrimPrefix(cmd, "git upload-pack ")
	case strings.HasPrefix(cmd, "git-receive-pack "):
		service = "git-receive-pack"
		rest = strings.TrimPrefix(cmd, "git-receive-pack ")
	case strings.HasPrefix(cmd, "git receive-pack "):
		service = "git-receive-pack"
		rest = strings.TrimPrefix(cmd, "git receive-pack ")
	default:
		return "", "", ErrUnsupportedService
	}

	repo = unquote(strings.TrimSpace(rest))
	if repo == "" {
		return "", "", errors.New("no repository given")
	}
	return service, repo, nil
}

// repoNameFromArg turns the client's path argument into a validated repo name.
//
// Clients send forms like '/odin.git', 'odin.git', or '~/odin.git'. Everything
// but the final component is discarded, then the name is validated with the
// same rules the config file uses.
func repoNameFromArg(arg string) (string, error) {
	name := strings.TrimSpace(arg)
	name = strings.TrimPrefix(name, "~")
	name = strings.TrimPrefix(name, "/")
	name = strings.TrimSuffix(name, "/")
	name = strings.TrimSuffix(name, ".git")

	// Reject rather than sanitize: a client sending a path separator is not
	// making a request this server should try to interpret.
	if strings.ContainsAny(name, "/\\") {
		return "", fmt.Errorf("repository must be a bare name")
	}
	if err := config.ValidateName(name); err != nil {
		return "", err
	}
	return name, nil
}

// unquote strips one layer of surrounding single or double quotes, which git
// adds around the repository path.
func unquote(s string) string {
	if len(s) >= 2 {
		if (s[0] == '\'' && s[len(s)-1] == '\'') || (s[0] == '"' && s[len(s)-1] == '"') {
			return s[1 : len(s)-1]
		}
	}
	return s
}

// sendExitStatus reports the command's exit code, which git clients read to
// decide whether the operation succeeded.
func sendExitStatus(ch ssh.Channel, status int) {
	payload := []byte{
		byte(status >> 24), byte(status >> 16), byte(status >> 8), byte(status),
	}
	_, _ = ch.SendRequest("exit-status", false, payload)
}

// LoadHostKey reads a private host key from disk.
func LoadHostKey(path string) (ssh.Signer, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read host key: %w", err)
	}
	signer, err := ssh.ParsePrivateKey(data)
	if err != nil {
		return nil, fmt.Errorf("parse host key: %w", err)
	}
	return signer, nil
}
