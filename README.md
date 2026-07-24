# agentic-git

A git mirror and git server, built for agents rather than people.

It keeps bare mirrors of upstream repositories, verifies they are actually
restorable, and serves them over SSH with a per-agent key and an explicit
per-repository scope.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/architecture-dark.svg">
  <img alt="GitHub is fetched into a mirror that verifies every clone and stores bare mirrors on disk. Those are served two ways: git over SSH on port 2223, and a JSON read API on port 2224. Each agent connects with its own key or token, scoped to specific repositories." src="docs/architecture.svg" width="100%">
</picture>

## Why this exists

Two problems, one tool:

1. **Derisking a single upstream.** If GitHub is unreachable — outage, account
   issue, a repository removed — you want a complete local copy that you can
   clone from and push elsewhere. A mirror is that copy.
2. **Giving agents scoped git access.** An agent should read the repositories it
   needs and nothing else, with a credential that is its own and can be revoked
   without touching anyone else's.

GitHub stays the source of truth. This never writes upstream, and nothing here
competes with it for authority — so there is no second write path and no
split-brain.

## What it deliberately does not do

- **It does not reimplement git.** Transport and pack negotiation are handled by
  the system `git` binary. Reimplementing them is a large, security-sensitive
  surface whose failure mode is corrupting or losing repositories.
- **It does not accept pushes unless told to.** Serving is read-only by default.
  Writes need `-allow-push` on the server *and* a `write=` grant on the
  identity, and the server refuses to start with pushes enabled but no audit
  log.
- **It does not discover repositories.** What gets mirrored is an explicit list,
  reviewable in a diff.

## Install

```bash
# Build a static binary (no CGO, no runtime dependency but git itself)
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -o agentic-git ./cmd/agentic-git
scp agentic-git server:/usr/local/bin/agentic-git
```

On the server:

```bash
sudo useradd --system --home-dir /var/lib/agentic-git --shell /usr/sbin/nologin agentic-git
sudo install -d -o agentic-git -g agentic-git -m 0750 /var/lib/agentic-git
sudo install -d -m 0755 /etc/agentic-git

sudo cp deploy/repos.toml.example       /etc/agentic-git/repos.toml
sudo cp deploy/authorized_keys.example  /etc/agentic-git/authorized_keys
sudo cp deploy/tokens.example           /etc/agentic-git/tokens
sudo cp deploy/*.service deploy/*.timer /etc/systemd/system/

# Host key for the SSH server
sudo -u agentic-git agentic-git keygen

# Bind the tailnet address, not 0.0.0.0
echo "AGENTIC_GIT_ADDR=$(tailscale ip -4):2223"     | sudo tee /etc/agentic-git/serve.env
echo "AGENTIC_GIT_API_ADDR=$(tailscale ip -4):2224" | sudo tee /etc/agentic-git/api.env

sudo systemctl enable --now agentic-git-mirror.timer
sudo systemctl enable --now agentic-git-serve.service
sudo systemctl enable --now agentic-git-api.service
```

If the upstreams are private, give the service user a deploy key at
`/var/lib/agentic-git/id_ed25519` and add its public half to GitHub.

## Use

```bash
agentic-git mirror                 # sync every configured repo once
agentic-git mirror -once=false     # or run as a loop instead of a timer
agentic-git status                 # human-readable freshness table
agentic-git status -json           # same thing, for an agent
agentic-git verify                 # re-check integrity, no network
agentic-git serve -addr HOST:2223  # read-only SSH server
agentic-git serve -allow-push ...  # accept writes (see below)
agentic-git audit                  # who changed which ref, and from what
agentic-git api -addr HOST:2224    # JSON read API for agents
agentic-git token watch:read='*'   # mint a bearer token
```

`status` and `verify` exit non-zero when anything needs attention, so either can
be a monitoring check with no wrapper script.

Clone through it:

```bash
git clone ssh://git@<tailscale-host>:2223/infra.git
```

## Accepting pushes

Off by default. Turning it on takes two independent decisions, because either
one alone is a mistake waiting to happen:

```bash
# 1. the server must be willing to accept writes at all
agentic-git serve -allow-push -audit /var/lib/agentic-git/audit.jsonl ...

# 2. the identity must hold a write grant on that repository
#    (in authorized_keys)
ssh-ed25519 AAAAC3Nz... deployer:write=infra
```

Enabling `-allow-push` without an audit log is refused at startup. An accepted
write that nobody recorded is exactly the failure this is meant to prevent.

Every accepted ref update is recorded with the identity, repository, ref, both
SHAs, and the client address:

```
$ agentic-git audit
TIME                 IDENTITY     REPO       REF                  CHANGE
2026-07-24 03:26:36  deployer     odin       refs/heads/main      update 7fd1a60b -> e7dd5f9a
2026-07-24 03:26:47  deployer     odin       refs/heads/main      force  e7dd5f9a -> 5c49ed65
2026-07-24 03:26:47  deployer     odin       refs/heads/feature   create (none) -> 5c49ed65
```

`-kind force` filters to the events that discarded history; those are also
logged at warn level, so they surface in the journal without reading the log.

**How changes are captured:** `git-receive-pack` does not tell its parent which
refs it moved, so every push is bracketed by a full ref snapshot and the two are
diffed. The alternative — installing an update hook into each mirror — would
mean writing executable files into repositories this program otherwise only
reads, and a hook that silently fails to install produces unaudited writes.
Diffing cannot silently skip a ref.

## The read API

The point of this endpoint is that an agent can answer "what changed in
infra this week" without cloning 500MB and shelling out to git.

```bash
agentic-git token watch:read='*'      # prints the token once + a digest line
# paste the digest line into /etc/agentic-git/tokens
agentic-git api -addr "$(tailscale ip -4):2224"
```

```
GET /v1/health                        no auth; liveness only
GET /v1/repos                         mirrors this token may read, with freshness
GET /v1/repos/{repo}/refs             branches and tags
GET /v1/repos/{repo}/log              ?ref= &limit= &path= &since=
GET /v1/repos/{repo}/tree             ?ref= &path=
GET /v1/repos/{repo}/blob             ?ref= &path=
GET /v1/repos/{repo}/diff             ?from= &to= &patch=true
GET /v1/repos/{repo}/search           ?q= &ref= &limit=
```

```console
$ curl -sH "Authorization: Bearer $TOKEN" \
    "$API/v1/repos/demo/diff?from=main~1&to=main"
{
  "from": "main~1", "to": "main",
  "files": [{"path": "src/app.go", "status": "modified",
             "additions": 1, "deletions": 0}],
  "additions": 1, "deletions": 0
}
```

Design notes that matter for an agent consumer:

- **Every response is JSON, including errors.** A client never has to
  distinguish a parseable body from an HTML error page.
- **Results are bounded.** Limits are clamped rather than rejected, blobs and
  patches are truncated with an explicit flag, and binary files report
  `"binary": true` instead of returning bytes no model can use.
- **Empty results are `[]`, not `null`,** so a client can iterate without a nil
  check.
- **Search is fixed-string, not regex.** An agent-supplied pattern is untrusted,
  and a pathological regex over a large repository is a denial of service.
- **A missing ref is 404, not 500.** "You asked for something absent" and "this
  service is broken" must be distinguishable.

Tokens are stored as SHA-256 digests, never plaintext, so the token file is not
a set of working credentials. Scope is the same model as SSH: an ungranted
repository returns the same "not found" as one that does not exist.

## Odin integration

The `maint` profile has a `git-inspect` skill that uses this API, so the agent
can answer "what changed in the infra repo this week" from Telegram without
cloning anything.

```bash
# on the base node, after agentic-git is installed
SCOPE='read=infra' ./scripts/setup-odin-git-access.sh
sudo systemctl restart agentic-git-api odin@maint
```

The script mints a token, writes only its digest to the token file, and puts
the plaintext in the profile's env file. Re-running rotates — the previous
token for that profile is revoked. The skill itself is in
`odin-profiles/profiles/maint/skills/git-inspect.md`; it forbids cloning or
reading the mirror directories directly, because those routes bypass the token
scope.

## Configuration

`repos.toml` lists what to mirror; `authorized_keys` lists who may read it. Both
have annotated examples under `deploy/`.

```toml
data_dir = "/var/lib/agentic-git/repos"
default_interval = "6h"

[[repo]]
name = "infra"
source = "git@github.com:acme/infra.git"
interval = "1h"
```

```
ssh-ed25519 AAAAC3Nz... watch:read=*
ssh-ed25519 AAAAC3Nz... builder:read=odin
```

## What "verified" means here

`git remote update` exiting 0 does not mean the mirror is usable. After every
sync, and on demand via `verify`, each mirror is checked for:

- object-store consistency (`git fsck --connectivity-only`)
- a `HEAD` that resolves to a real commit
- at least one ref

State tracks **last attempt and last success separately**. A mirror that has
been failing for a week still has plausible-looking files on disk; only the
recorded last-success reveals it is stale. That distinction is the difference
between a backup and the belief in one.

## Security model

- **Identity is the key, not the username.** The SSH username is ignored; the
  offered public key selects the identity, and an unlisted key is rejected.
- **Repositories are opaque unless granted.** An unauthorized repo and a
  nonexistent one produce the same "not found", so probing cannot enumerate
  what exists.
- **Two commands are reachable, at most.** `git-upload-pack` always;
  `git-receive-pack` only with `-allow-push` *and* a write grant. Shell requests
  and every other command are refused.
- **Repository names are validated three times** — parsed, checked against the
  same rules the config uses, then confirmed to resolve inside the data
  directory. This is the one input that arrives from a remote client.
- **git is never invoked through a shell.** All execution goes through
  `internal/gitcmd`, which passes arguments as a slice, replaces the
  environment rather than inheriting it, and bounds every call with a timeout.

- **Writes are gated twice and always recorded.** `-allow-push` on the server
  and a `write=` grant on the identity are both required, and the server will
  not start with pushes enabled but no audit log.

The unit files run the service unprivileged with `ProtectSystem=strict`. The
serving unit ships with `ReadOnlyPaths` on the data directory since it does not
write by default; enabling `-allow-push` requires swapping that for
`ReadWritePaths`.

## Testing

```bash
go test ./...
```

The SSH tests are genuine end-to-end: they start the server, connect a real
`git` client over a real SSH connection, and assert both that authorized clones
succeed and that unauthorized ones fail. Two real bugs — a deadlock streaming
stdin from an SSH channel, and an invalid `upload-pack` flag — were only visible
through those tests, not through unit tests of the parsing.

## Status

All four planned phases are implemented:

1. mirroring with real verification and staleness tracking
2. read-only SSH serving with per-agent scopes
3. push support, gated twice and fully audited
4. a JSON read API for log, tree, blob, diff, and search

Odin integration is wired: the `maint` profile's `git-inspect` skill reads
history through the API with a scoped token.

Not yet done: running any of this on Linux. It has only been exercised on
macOS, so the four systemd units are written but unproven.
