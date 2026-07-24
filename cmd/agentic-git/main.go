// Command agentic-git mirrors git repositories and serves them to agents.
//
// Subcommands:
//
//	mirror   sync every configured repository once, or on a schedule
//	init     create an empty native repository (one with no upstream)
//	serve    serve repositories over SSH
//	http     serve repositories over smart HTTP
//	api      serve the JSON read API over HTTP
//	token    mint a bearer token for the API
//	status   report mirror freshness, as text or JSON
//	verify   re-check a mirror's integrity without touching the network
//	audit    show recorded ref updates
//	keygen   create the SSH host key
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/arcbjorn/agentic-git/internal/api"
	"github.com/arcbjorn/agentic-git/internal/audit"
	"github.com/arcbjorn/agentic-git/internal/authz"
	"github.com/arcbjorn/agentic-git/internal/config"
	"github.com/arcbjorn/agentic-git/internal/gitcmd"
	"github.com/arcbjorn/agentic-git/internal/githttp"
	"github.com/arcbjorn/agentic-git/internal/mirror"
	"github.com/arcbjorn/agentic-git/internal/sshd"
	"github.com/arcbjorn/agentic-git/internal/store"
)

const usage = `agentic-git — a git mirror and server for agents

Usage:
  agentic-git mirror [-config FILE] [-state FILE] [-once] [-interval D]
  agentic-git init   [-config FILE] NAME...
  agentic-git serve  [-config FILE] [-keys FILE] [-host-key FILE] [-addr ADDR]
  agentic-git status [-config FILE] [-state FILE] [-json] [-stale D]
  agentic-git verify [-config FILE] [REPO...]
  agentic-git audit  [-audit FILE] [-json] [-repo NAME] [-kind KIND]
  agentic-git api    [-config FILE] [-tokens FILE] [-addr ADDR]
  agentic-git http   [-config FILE] [-tokens FILE] [-addr ADDR] [-allow-push] [-max-request N]
  agentic-git token  NAME:read=REPOS[,write=REPOS]
  agentic-git keygen [-host-key FILE]

Run a subcommand with -h for its flags.
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}

	// Signals cancel the context so long operations stop promptly under
	// systemd rather than being killed mid-write.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var err error
	switch os.Args[1] {
	case "mirror":
		err = cmdMirror(ctx, os.Args[2:])
	case "serve":
		err = cmdServe(ctx, os.Args[2:])
	case "status":
		err = cmdStatus(os.Args[2:])
	case "init":
		err = cmdInit(ctx, os.Args[2:])
	case "verify":
		err = cmdVerify(ctx, os.Args[2:])
	case "audit":
		err = cmdAudit(os.Args[2:])
	case "api":
		err = cmdAPI(ctx, os.Args[2:])
	case "http":
		err = cmdHTTP(ctx, os.Args[2:])
	case "token":
		err = cmdToken(os.Args[2:])
	case "keygen":
		err = cmdKeygen(os.Args[2:])
	case "-h", "--help", "help":
		fmt.Print(usage)
		return
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand %q\n\n%s", os.Args[1], usage)
		os.Exit(2)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "agentic-git: %v\n", err)
		os.Exit(1)
	}
}

func newLogger(jsonOut bool) *slog.Logger {
	opts := &slog.HandlerOptions{Level: slog.LevelInfo}
	if jsonOut {
		return slog.New(slog.NewJSONHandler(os.Stderr, opts))
	}
	return slog.New(slog.NewTextHandler(os.Stderr, opts))
}

func loadConfig(path string) (*config.Config, error) {
	cfg, err := config.Load(path)
	if err != nil {
		return nil, fmt.Errorf("config %s: %w", path, err)
	}
	return cfg, nil
}

func cmdMirror(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("mirror", flag.ExitOnError)
	configPath := fs.String("config", "/etc/agentic-git/repos.toml", "configuration file")
	statePath := fs.String("state", "/var/lib/agentic-git/state.json", "state file")
	once := fs.Bool("once", true, "sync once and exit; -once=false loops")
	interval := fs.Duration("interval", 0, "loop interval (default: config default_interval)")
	jsonLog := fs.Bool("json", false, "log in JSON")
	sshKey := fs.String("ssh-key", "", "SSH private key for authenticating to upstreams")
	_ = fs.Parse(args)

	log := newLogger(*jsonLog)
	cfg, err := loadConfig(*configPath)
	if err != nil {
		return err
	}

	git := &gitcmd.Runner{SSHKey: *sshKey}
	if err := git.Available(); err != nil {
		return err
	}

	st, err := store.Open(*statePath)
	if err != nil {
		// Corrupt state is recoverable: the repositories are the real artifact.
		log.Warn("state file unusable, continuing", "err", err)
	}

	m := mirror.New(cfg, git, log)

	runOnce := func() error {
		reports, syncErr := m.SyncAll(ctx)
		now := time.Now().UTC()
		for _, rep := range reports {
			// A native repo was never fetched, so recording a success would
			// reset a freshness clock that does not apply to it.
			if rep.Skipped {
				continue
			}
			if rep.OK() {
				st.RecordSuccess(rep.Name, now, rep.HeadSHA, rep.Refs, rep.SizeBytes)
			} else {
				st.RecordFailure(rep.Name, now, rep.Err)
				log.Error("mirror failed", "repo", rep.Name, "err", rep.Err)
			}
		}
		if err := st.Save(); err != nil {
			log.Error("could not persist state", "err", err)
		}
		return syncErr
	}

	if *once {
		return runOnce()
	}

	every := *interval
	if every <= 0 {
		every = cfg.DefaultInterval
	}
	log.Info("mirror loop started", "interval", every, "repos", len(cfg.Repos))

	// Sync immediately so a restart does not wait a full interval.
	if err := runOnce(); err != nil {
		log.Error("initial sync had failures", "err", err)
	}

	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			log.Info("mirror loop stopping")
			return nil
		case <-ticker.C:
			if err := runOnce(); err != nil {
				log.Error("sync had failures", "err", err)
			}
		}
	}
}

func cmdServe(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	configPath := fs.String("config", "/etc/agentic-git/repos.toml", "configuration file")
	keysPath := fs.String("keys", "/etc/agentic-git/authorized_keys", "authorized keys file")
	hostKeyPath := fs.String("host-key", "/var/lib/agentic-git/ssh_host_ed25519_key", "SSH host key")
	addr := fs.String("addr", "127.0.0.1:2223", "listen address")
	jsonLog := fs.Bool("json", false, "log in JSON")
	allowPush := fs.Bool("allow-push", false, "accept pushes (requires a write grant per identity)")
	auditPath := fs.String("audit", "/var/lib/agentic-git/audit.jsonl", "append-only audit log for accepted writes")
	_ = fs.Parse(args)

	log := newLogger(*jsonLog)
	cfg, err := loadConfig(*configPath)
	if err != nil {
		return err
	}

	hostKey, err := sshd.LoadHostKey(*hostKeyPath)
	if err != nil {
		return fmt.Errorf("%w (run: agentic-git keygen)", err)
	}

	reg, err := authz.LoadRegistry(*keysPath)
	if err != nil {
		return fmt.Errorf("keys %s: %w", *keysPath, err)
	}
	ids := reg.Identities()
	if len(ids) == 0 {
		return fmt.Errorf("keys %s: no identities configured", *keysPath)
	}
	for _, id := range ids {
		scope := strings.Join(id.Repos(), ",")
		if id.HasWildcard() {
			scope = "*"
		}
		log.Info("identity loaded", "name", id.Name, "scope", scope)
	}

	git := &gitcmd.Runner{}
	if err := git.Available(); err != nil {
		return err
	}

	serveCfg := sshd.Config{
		Addr:      *addr,
		HostKey:   hostKey,
		Registry:  reg,
		DataDir:   cfg.DataDir,
		Git:       git,
		Logger:    log,
		AllowPush: *allowPush,
	}

	natives := nativeNames(cfg)
	if len(natives) > 0 {
		serveCfg.IsNative = nativeLookup(cfg)
	}

	// Any configuration that can accept a write needs an audit log: either the
	// flag is set, or there is at least one native repo, which is writable
	// without it.
	if *allowPush || len(natives) > 0 {
		// Opened here rather than inside the server so a bad path fails at
		// startup instead of on the first push.
		auditLog, err := audit.Open(*auditPath)
		if err != nil {
			return fmt.Errorf("audit log: %w", err)
		}
		defer auditLog.Close()
		serveCfg.Audit = auditLog
	}

	switch {
	case *allowPush:
		log.Warn("pushes are ENABLED for all repositories", "audit_log", *auditPath)
	case len(natives) > 0:
		log.Info("pushes enabled for native repos; mirrors are read-only",
			"native", strings.Join(natives, ","), "audit_log", *auditPath)
	default:
		log.Info("serving read-only (pass -allow-push to accept writes)")
	}

	srv, err := sshd.New(serveCfg)
	if err != nil {
		return err
	}
	return srv.Serve(ctx)
}

// nativeNames lists the configured repos that have no upstream.
func nativeNames(cfg *config.Config) []string {
	var names []string
	for _, r := range cfg.Repos {
		if r.Native() {
			names = append(names, r.Name)
		}
	}
	return names
}

// nativeLookup builds the predicate the servers use to decide whether a repo is
// writable without -allow-push. It resolves against the config rather than the
// filesystem: what a repository *is* comes from the reviewable config, not from
// what happens to be on disk.
func nativeLookup(cfg *config.Config) func(string) bool {
	native := map[string]bool{}
	for _, r := range cfg.Repos {
		if r.Native() {
			native[r.Name] = true
		}
	}
	return func(name string) bool { return native[name] }
}

// statusLine is the JSON shape emitted by `status -json`. It is a stable
// contract for agents, kept separate from store.Entry so the on-disk format can
// change without breaking consumers.
type statusLine struct {
	Name string `json:"name"`
	// Native marks a repository with no upstream. Freshness fields are absent
	// for these: there is nothing to be fresh with respect to.
	Native      bool   `json:"native,omitempty"`
	Healthy     bool   `json:"healthy"`
	Stale       bool   `json:"stale"`
	LastSuccess string `json:"last_success,omitempty"`
	LastAttempt string `json:"last_attempt,omitempty"`
	LastError   string `json:"last_error,omitempty"`
	Failures    int    `json:"consecutive_failures"`
	HeadSHA     string `json:"head_sha,omitempty"`
	Refs        int    `json:"refs,omitempty"`
	SizeBytes   int64  `json:"size_bytes,omitempty"`
}

// statusState labels one repository for the status table.
//
// Order matters. A mirror that has never succeeded is also stale — StaleAfter
// reports true for a zero last-success — so NEVER has to be tested before
// STALE or it can never be reached. The two are different diagnoses: STALE is a
// copy that worked and has since aged out, NEVER is one that has yet to produce
// a usable copy at all, and waiting fixes only the first.
func statusState(l statusLine) string {
	switch {
	case l.Native && !l.Healthy:
		return "MISSING"
	case l.Native:
		return "native"
	case !l.Healthy && l.Failures > 0:
		return "FAILING"
	case l.LastSuccess == "":
		return "NEVER"
	case l.Stale:
		return "STALE"
	}
	return "ok"
}

func cmdStatus(args []string) error {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	configPath := fs.String("config", "/etc/agentic-git/repos.toml", "configuration file")
	statePath := fs.String("state", "/var/lib/agentic-git/state.json", "state file")
	asJSON := fs.Bool("json", false, "emit JSON")
	stale := fs.Duration("stale", 24*time.Hour, "age after which a mirror counts as stale")
	_ = fs.Parse(args)

	cfg, err := loadConfig(*configPath)
	if err != nil {
		return err
	}
	// Corrupt state yields a usable empty store alongside the error, the same as
	// it does for `mirror` and `api`. Bailing out here would withhold the
	// per-repo table at exactly the moment it is most wanted: every mirror then
	// reads as never-synced, which is the honest answer and still exits
	// non-zero. The warning goes to stderr so `-json` stays parseable.
	st, err := store.Open(*statePath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "agentic-git: %v\n", err)
	}

	now := time.Now().UTC()
	lines := make([]statusLine, 0, len(cfg.Repos))
	problems := 0

	// Iterate the config, not the state, so a repo that has never synced still
	// appears — silence is exactly the failure worth surfacing.
	for _, repo := range cfg.Repos {
		// Native repos never sync, so staleness does not apply. The only thing
		// that can be wrong is that the repository was never created; treating
		// absence of sync state as a problem would make `status` permanently
		// non-zero and useless as a monitoring check.
		if repo.Native() {
			line := statusLine{Name: repo.Name, Native: true, Healthy: true}
			if _, err := os.Stat(filepath.Join(cfg.Path(repo.Name), "HEAD")); err != nil {
				line.Healthy = false
				line.LastError = "not created (run: agentic-git init " + repo.Name + ")"
				problems++
			}
			lines = append(lines, line)
			continue
		}

		e, ok := st.Get(repo.Name)
		if !ok {
			lines = append(lines, statusLine{Name: repo.Name, Stale: true})
			problems++
			continue
		}
		line := statusLine{
			Name:      e.Name,
			Healthy:   e.Healthy(),
			Stale:     e.StaleAfter(*stale, now),
			LastError: e.LastError,
			Failures:  e.ConsecutiveFailures,
			HeadSHA:   e.HeadSHA,
			Refs:      e.Refs,
			SizeBytes: e.SizeBytes,
		}
		if !e.LastSuccess.IsZero() {
			line.LastSuccess = e.LastSuccess.Format(time.RFC3339)
		}
		if !e.LastAttempt.IsZero() {
			line.LastAttempt = e.LastAttempt.Format(time.RFC3339)
		}
		if !line.Healthy || line.Stale {
			problems++
		}
		lines = append(lines, line)
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(lines); err != nil {
			return err
		}
	} else {
		fmt.Printf("%-28s %-8s %-22s %s\n", "REPO", "STATE", "LAST SUCCESS", "DETAIL")
		for _, l := range lines {
			state := statusState(l)
			last := l.LastSuccess
			if last == "" {
				last = "-"
			}
			detail := l.LastError
			if detail == "" && l.HeadSHA != "" {
				detail = shortSHA(l.HeadSHA)
			}
			fmt.Printf("%-28s %-8s %-22s %s\n", l.Name, state, last, detail)
		}
	}

	// Non-zero exit when anything is wrong, so a monitor can call this directly.
	if problems > 0 {
		return fmt.Errorf("%d of %d mirrors need attention", problems, len(lines))
	}
	return nil
}

// cmdInit creates the on-disk repository for a native repo declared in the
// config. Declaring and creating are separate steps on purpose: the config is
// the reviewable list of what should exist, and this is the action that makes
// it so.
func cmdInit(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("init", flag.ExitOnError)
	configPath := fs.String("config", "/etc/agentic-git/repos.toml", "configuration file")
	_ = fs.Parse(args)

	names := fs.Args()
	if len(names) == 0 {
		return fmt.Errorf("usage: agentic-git init NAME...")
	}

	cfg, err := loadConfig(*configPath)
	if err != nil {
		return err
	}
	git := &gitcmd.Runner{}
	if err := git.Available(); err != nil {
		return err
	}
	m := mirror.New(cfg, git, newLogger(false))

	for _, name := range names {
		if err := m.Init(ctx, name); err != nil {
			return err
		}
		fmt.Printf("created %s\n", cfg.Path(name))
	}
	return nil
}

func cmdVerify(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	configPath := fs.String("config", "/etc/agentic-git/repos.toml", "configuration file")
	_ = fs.Parse(args)

	cfg, err := loadConfig(*configPath)
	if err != nil {
		return err
	}
	git := &gitcmd.Runner{}
	if err := git.Available(); err != nil {
		return err
	}
	m := mirror.New(cfg, git, newLogger(false))

	names := fs.Args()
	if len(names) == 0 {
		for _, r := range cfg.Repos {
			names = append(names, r.Name)
		}
	}

	failed := 0
	for _, name := range names {
		rep := m.Verify(ctx, name)
		if rep.OK() {
			fmt.Printf("ok      %-28s %s (%d refs)\n", name, shortSHA(rep.HeadSHA), rep.Refs)
		} else {
			fmt.Printf("FAILED  %-28s %v\n", name, rep.Err)
			failed++
		}
	}
	if failed > 0 {
		return fmt.Errorf("%d of %d mirrors failed verification", failed, len(names))
	}
	return nil
}

func cmdKeygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	hostKeyPath := fs.String("host-key", "/var/lib/agentic-git/ssh_host_ed25519_key", "where to write the host key")
	force := fs.Bool("force", false, "overwrite an existing key")
	_ = fs.Parse(args)

	// Replacing a host key makes every client report a changed fingerprint, so
	// it must be deliberate.
	if _, err := os.Stat(*hostKeyPath); err == nil && !*force {
		return fmt.Errorf("%s already exists (use -force to replace it, but clients will warn about the changed host key)", *hostKeyPath)
	}

	if err := os.MkdirAll(filepath.Dir(*hostKeyPath), 0o750); err != nil {
		return fmt.Errorf("create key dir: %w", err)
	}
	pub, err := sshd.GenerateHostKey(*hostKeyPath)
	if err != nil {
		return err
	}
	fmt.Printf("wrote host key: %s\n", *hostKeyPath)
	fmt.Printf("fingerprint:    %s\n", pub)
	return nil
}

func shortSHA(sha string) string {
	// The all-zero SHA means "this ref did not exist". Abbreviating it to
	// 00000000 reads like a real commit, so name it instead.
	if sha == audit.ZeroSHA {
		return "(none)"
	}
	if len(sha) > 8 {
		return sha[:8]
	}
	return sha
}

// cmdAudit prints the recorded ref updates.
//
// Reading the log is a first-class operation rather than something you do with
// jq: the whole point of recording writes is being able to answer "who changed
// this branch, and what was it before" quickly during an incident.
func cmdAudit(args []string) error {
	fs := flag.NewFlagSet("audit", flag.ExitOnError)
	auditPath := fs.String("audit", "/var/lib/agentic-git/audit.jsonl", "audit log file")
	asJSON := fs.Bool("json", false, "emit JSON")
	repoFilter := fs.String("repo", "", "only show events for this repository")
	kindFilter := fs.String("kind", "", "only show this kind (create, update, delete, force)")
	limit := fs.Int("n", 50, "show at most this many of the most recent events")
	_ = fs.Parse(args)

	events, err := audit.Read(*auditPath)
	if err != nil {
		return fmt.Errorf("audit log: %w", err)
	}

	filtered := events[:0:0]
	for _, e := range events {
		if *repoFilter != "" && e.Repo != *repoFilter {
			continue
		}
		if *kindFilter != "" && e.Kind != *kindFilter {
			continue
		}
		filtered = append(filtered, e)
	}
	// Most recent last is the natural reading order for a log, so trim from
	// the front when limiting.
	if *limit > 0 && len(filtered) > *limit {
		filtered = filtered[len(filtered)-*limit:]
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(filtered)
	}

	if len(filtered) == 0 {
		fmt.Println("no audit events")
		return nil
	}
	fmt.Printf("%-20s %-12s %-16s %-24s %s\n", "TIME", "IDENTITY", "REPO", "REF", "CHANGE")
	for _, e := range filtered {
		change := fmt.Sprintf("%-6s %s -> %s", e.Kind, shortSHA(e.OldSHA), shortSHA(e.NewSHA))
		fmt.Printf("%-20s %-12s %-16s %-24s %s\n",
			e.Time.Format("2006-01-02 15:04:05"),
			e.Identity, e.Repo, e.Ref, change)
	}
	return nil
}

func cmdAPI(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("api", flag.ExitOnError)
	configPath := fs.String("config", "/etc/agentic-git/repos.toml", "configuration file")
	tokensPath := fs.String("tokens", "/etc/agentic-git/tokens", "bearer token file")
	statePath := fs.String("state", "/var/lib/agentic-git/state.json", "state file")
	addr := fs.String("addr", "127.0.0.1:2224", "listen address")
	jsonLog := fs.Bool("json", false, "log in JSON")
	_ = fs.Parse(args)

	log := newLogger(*jsonLog)
	cfg, err := loadConfig(*configPath)
	if err != nil {
		return err
	}

	tokens, err := api.LoadTokens(*tokensPath)
	if err != nil {
		return fmt.Errorf("tokens %s: %w", *tokensPath, err)
	}
	if len(tokens) == 0 {
		return fmt.Errorf("tokens %s: no tokens configured", *tokensPath)
	}

	git := &gitcmd.Runner{}
	if err := git.Available(); err != nil {
		return err
	}

	// State is optional: without it the repo listing simply omits freshness
	// rather than failing, since the query endpoints do not depend on it.
	st, err := store.Open(*statePath)
	if err != nil {
		log.Warn("state unavailable; freshness will be omitted", "err", err)
	}

	srv, err := api.New(api.Config{
		DataDir: cfg.DataDir,
		Tokens:  tokens,
		Git:     git,
		Store:   st,
		Repos:   cfg,
		Logger:  log,
	})
	if err != nil {
		return err
	}

	httpSrv := &http.Server{
		Addr:              *addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	// Shut down on signal rather than dropping connections mid-response.
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutdownCtx)
	}()

	log.Info("serving read API", "addr", *addr, "identities", len(tokens))
	if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		return err
	}
	return nil
}

// cmdHTTP serves git over smart HTTP.
//
// It is a separate listener from `api` rather than more routes on it: the JSON
// API is a small, bounded, timeout-wrapped surface, while git transport streams
// unbounded data for as long as a clone takes. Keeping them apart means the two
// can have the timeouts each actually needs.
func cmdHTTP(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("http", flag.ExitOnError)
	configPath := fs.String("config", "/etc/agentic-git/repos.toml", "configuration file")
	tokensPath := fs.String("tokens", "/etc/agentic-git/tokens", "bearer token file")
	addr := fs.String("addr", "127.0.0.1:2225", "listen address")
	jsonLog := fs.Bool("json", false, "log in JSON")
	allowPush := fs.Bool("allow-push", false, "accept pushes to mirrors (native repos always accept them)")
	auditPath := fs.String("audit", "/var/lib/agentic-git/audit.jsonl", "append-only audit log for accepted writes")
	maxRequest := fs.Int64("max-request", githttp.DefaultMaxRequestBuffer,
		"maximum fetch negotiation request in bytes (does not limit push size)")
	_ = fs.Parse(args)

	log := newLogger(*jsonLog)
	cfg, err := loadConfig(*configPath)
	if err != nil {
		return err
	}

	tokens, err := api.LoadTokens(*tokensPath)
	if err != nil {
		return fmt.Errorf("tokens %s: %w", *tokensPath, err)
	}
	if len(tokens) == 0 {
		return fmt.Errorf("tokens %s: no tokens configured", *tokensPath)
	}

	git := &gitcmd.Runner{}
	if err := git.Available(); err != nil {
		return err
	}

	serveCfg := githttp.Config{
		DataDir:          cfg.DataDir,
		Tokens:           tokens,
		Git:              git,
		Logger:           log,
		AllowPush:        *allowPush,
		MaxRequestBuffer: *maxRequest,
	}

	natives := nativeNames(cfg)
	if len(natives) > 0 {
		serveCfg.IsNative = nativeLookup(cfg)
	}
	if *allowPush || len(natives) > 0 {
		auditLog, err := audit.Open(*auditPath)
		if err != nil {
			return fmt.Errorf("audit log: %w", err)
		}
		defer auditLog.Close()
		serveCfg.Audit = auditLog
	}

	srv, err := githttp.New(serveCfg)
	if err != nil {
		return err
	}

	httpSrv := &http.Server{
		Addr:              *addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutdownCtx)
	}()

	switch {
	case *allowPush:
		log.Warn("serving git over http; pushes are ENABLED for all repositories", "addr", *addr)
	case len(natives) > 0:
		log.Info("serving git over http; pushes enabled for native repos",
			"addr", *addr, "native", strings.Join(natives, ","))
	default:
		log.Info("serving git over http (read-only)", "addr", *addr)
	}

	if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		return err
	}
	return nil
}

// cmdToken mints a bearer token and prints the line to add to the token file.
//
// The token authenticates both the JSON read API and git over smart HTTP, so a
// write grant here is meaningful: it is what lets a keyless client push.
//
// The plaintext is shown once and never stored: the file keeps only the digest,
// so a leaked token file is not a set of working credentials.
func cmdToken(args []string) error {
	fs := flag.NewFlagSet("token", flag.ExitOnError)
	_ = fs.Parse(args)

	grant := strings.Join(fs.Args(), " ")
	if grant == "" {
		return fmt.Errorf("usage: agentic-git token NAME:read=REPOS[,write=REPOS]  (e.g. watch:read=* or worker:write=scratch)")
	}
	// Validate before minting so a typo does not produce a token that silently
	// grants nothing.
	if _, err := authz.ParseGrant(grant); err != nil {
		return fmt.Errorf("invalid grant: %w", err)
	}

	token, hash, err := api.GenerateToken()
	if err != nil {
		return err
	}
	fmt.Printf("Token (shown once, store it in the agent's secret store):\n\n  %s\n\n", token)
	fmt.Printf("Add this line to the token file (it holds only the digest):\n\n  %s %s\n\n", hash, grant)
	return nil
}
