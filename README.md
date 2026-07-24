# agentic-git

A git mirror and git server, built for agents rather than people.

It keeps bare mirrors of upstream repositories, verifies they are actually
restorable, and hosts repositories of its own — served over SSH or HTTP with a
per-agent credential and an explicit per-repository scope.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/architecture-dark.svg">
  <img alt="GitHub is fetched into a mirror that verifies every clone and stores bare repositories on disk. Those are served three ways: git over SSH on port 2223, git over smart HTTP on port 2225, and a JSON read API on port 2224. Each agent connects with its own key or token, scoped to specific repositories. Pushing to a mirror needs -allow-push plus a write grant; a native repository needs only the write grant." src="docs/architecture.svg" width="100%">
</picture>

## Why this exists

Three problems, one tool:

1. **Derisking a single upstream.** If GitHub is unreachable — outage, account
   issue, a repository removed — you want a complete local copy that you can
   clone from and push elsewhere. A mirror is that copy.
2. **Giving agents scoped git access.** An agent should read the repositories it
   needs and nothing else, with a credential that is its own and can be revoked
   without touching anyone else's.
3. **Somewhere for an agent to put things.** Work an agent produces needs a home
   that is not a mirror of anything — a repository this server owns outright.
   Those are *native* repositories, and they behave like a normal git remote.

For mirrors, GitHub stays the source of truth: this never writes upstream, and
nothing here competes with it for authority, so there is no second write path
and no split-brain. Native repositories have no upstream to conflict with —
this server is their origin.

## What it deliberately does not do

- **It does not reimplement git.** Transport and pack negotiation are handled by
  the system `git` binary. Reimplementing them is a large, security-sensitive
  surface whose failure mode is corrupting or losing repositories.
- **It does not accept pushes to a mirror unless told to.** A mirror's authority
  lives upstream, so writing to it would silently diverge it; that needs
  `-allow-push` on the server *and* a `write=` grant on the identity. Native
  repositories accept writes without the flag, because this server is their
  origin and refusing would leave them with no way to be written at all. Either
  way the `write=` grant is required, and any configuration that can accept a
  write refuses to start without an audit log.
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
echo "AGENTIC_GIT_ADDR=$(tailscale ip -4):2223"      | sudo tee /etc/agentic-git/serve.env
echo "AGENTIC_GIT_API_ADDR=$(tailscale ip -4):2224"  | sudo tee /etc/agentic-git/api.env
echo "AGENTIC_GIT_HTTP_ADDR=$(tailscale ip -4):2225" | sudo tee /etc/agentic-git/http.env

sudo systemctl enable --now agentic-git-mirror.timer
sudo systemctl enable --now agentic-git-serve.service
sudo systemctl enable --now agentic-git-api.service
sudo systemctl enable --now agentic-git-http.service   # only if you want HTTP

# Native repos are declared in repos.toml but created explicitly:
sudo -u agentic-git agentic-git init scratch
```

If the upstreams are private, give the service user a deploy key at
`/var/lib/agentic-git/id_ed25519` and add its public half to GitHub.

## Use

```bash
agentic-git mirror                 # sync every configured repo once
agentic-git mirror -once=false     # or run as a loop instead of a timer
agentic-git init scratch           # create a native repo (one with no upstream)
agentic-git status                 # human-readable freshness table
agentic-git status -json           # same thing, for an agent
agentic-git verify                 # re-check integrity, no network
agentic-git serve -addr HOST:2223  # git over SSH
agentic-git http  -addr HOST:2225  # git over smart HTTP
agentic-git audit                  # who changed which ref, and from what
agentic-git api -addr HOST:2224    # JSON read API for agents
agentic-git token watch:read='*'   # mint a bearer token
```

`status` and `verify` exit non-zero when anything needs attention, so either can
be a monitoring check with no wrapper script.

Clone through it, over SSH with a key:

```bash
git clone ssh://git@<tailscale-host>:2223/infra.git
```

or over HTTP with a token, for anything without a key — CI runners, containers,
short-lived agents:

```bash
git clone http://git:$TOKEN@<tailscale-host>:2225/infra.git
```

Both doors lead to the same rules: the same identities, the same per-repository
grants, and the same audit log.

The token goes in the password half, which is what a `user:token@host` URL
produces and what most credential helpers store; the username is ignored. A
token in the *username* half with an empty password also works, matching the
other common convention, so a stock helper configured either way will
authenticate.

**Protocol conformance.** Both transports negotiate git's wire protocol v2 —
requested by clients by default since git 2.26 — and fall back to v0 when the
client does not ask for it. v2 is what keeps a fetch from having to receive the
server's entire ref advertisement first, so a server that ignores the request
silently makes every client slower. Transport and pack negotiation are run by
the system `git` binary in `--stateless-rpc` mode, the same mechanism
`git-http-backend` uses.

## Repositories with no upstream

A repo entry with no `source` is *native*: it has no upstream, and this server
is its origin. It is the place to put work that is not a copy of anything.

```toml
[[repo]]
name = "scratch"
```

```bash
agentic-git init scratch    # create it once; declaring it does not create it
```

From there it behaves like a normal git remote:

```bash
git clone http://git:$TOKEN@<host>:2225/scratch.git
cd scratch && git commit --allow-empty -m "work" && git push
```

Native repos differ from mirrors in exactly the ways that follow from having no
upstream, and nowhere else:

- **Nothing syncs them.** `mirror` skips them entirely — there is nothing to
  fetch, and a re-clone would destroy the only copy that exists.
- **`status` does not track freshness for them.** There is nothing to be fresh
  with respect to, so they report `native` rather than being permanently stale.
  A declared repo that was never created reports `MISSING` and says how to fix
  it.
- **They accept pushes without `-allow-push`.** A repository whose only copy
  lives here is useless read-only. The `write=` grant on the identity is still
  required, so this widens *which repositories* accept writes, never *who* may
  write them.
- **`verify` tolerates them being empty**, since a repo created but not yet
  pushed to is a legitimate state rather than a broken mirror.

On the first push, if `HEAD` still points at a branch that does not exist —
`init` creates it pointing at git's default name, which may not be the branch
you push — it adopts the pushed branch. Without that, every later clone
succeeds but checks out nothing.

## Accepting pushes

Whether a repository accepts a write depends on what it is. A native repo has no
upstream, so it accepts pushes from any identity holding a `write=` grant. A
mirror's authority lives upstream, so writing to it would diverge it from the
thing it reproduces — that takes a second, deliberate decision:

```bash
# 1. the server must be willing to write to mirrors at all
agentic-git serve -allow-push -audit /var/lib/agentic-git/audit.jsonl ...

# 2. the identity must hold a write grant on that repository
#    (in authorized_keys, or in the token file for HTTP)
ssh-ed25519 AAAAC3Nz... deployer:write=infra
```

The grant is required in both cases. `-allow-push` only widens which
repositories are eligible; it never grants anyone access they did not already
have.

Any configuration that can accept a write is refused at startup without an audit
log — whether that is `-allow-push` or simply having a native repo configured.
An accepted write that nobody recorded is exactly the failure this is meant to
prevent.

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
diffed. The alternative — installing an update hook into each repository — would
mean writing executable files into repositories this program otherwise only
reads, and a hook that silently fails to install produces unaudited writes.
Diffing cannot silently skip a ref.

Both transports run the same capture code, so a push produces the same record
whether it arrived over SSH or HTTP. An audit trail whose contents depend on
which port the client used is not one you can reason about.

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

`repos.toml` lists the repositories; `authorized_keys` lists who may reach them.
Both have annotated examples under `deploy/`.

```toml
data_dir = "/var/lib/agentic-git/repos"
default_interval = "6h"

# A mirror: source is upstream, refreshed on a timer.
[[repo]]
name = "infra"
source = "git@github.com:acme/infra.git"
interval = "1h"

# A native repo: no source, so this server is its origin.
[[repo]]
name = "scratch"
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

`status` reports that as one label per repository:

| Label | Meaning |
| --- | --- |
| `ok` | Synced, verified, and within the staleness window. |
| `STALE` | Succeeded once, but not recently enough — it has aged out. |
| `NEVER` | Has never produced a usable copy. Waiting will not fix it. |
| `FAILING` | Failing since its last success; `DETAIL` carries the error. |
| `native` | No upstream, so freshness does not apply. |
| `MISSING` | Declared in the config but never created (run `init`). |

`STALE` and `NEVER` are deliberately separate: both mean the copy is not
current, but only the first describes a mirror that has ever actually worked.

## Security model

- **Identity is the credential, not the username.** Over SSH the username is
  ignored and the offered public key selects the identity; over HTTP it is the
  token. An unlisted key or unknown token is rejected.
- **Authorization resolves on the key, not the name.** A session's grants come
  from the fingerprint the handshake proved, so a name can never stand in for a
  credential. Identity names must also be unique — two keys sharing one is
  refused at startup, since an audit record naming `worker` has to mean exactly
  one key. The token file holds the same line: a token can push over HTTP and
  lands in the same audit log, so two tokens answering to one name would make a
  recorded write impossible to attribute to a single revocable credential.
- **Repositories are opaque unless granted.** An unauthorized repo and a
  nonexistent one produce the same "not found", so probing cannot enumerate
  what exists. This holds on both transports.
- **Two commands are reachable, at most.** `git-upload-pack` always;
  `git-receive-pack` only with a write grant, and additionally `-allow-push`
  when the target is a mirror. Shell requests and every other command are
  refused.
- **Only the smart HTTP protocol is served.** The dumb transport would expose
  the object database over static paths, so a request without a service
  parameter is refused rather than falling back to it.
- **The RPC content type is enforced.** A POST that is not
  `application/x-git-*-request` is rejected with 415. Beyond matching
  `git-http-backend`, this is a cheap CSRF defence: a browser form cannot send
  that content type, so a cross-origin POST cannot reach the git RPC using a
  victim's cached credentials.
- **Fetch negotiation is size-bounded.** An upload-pack request body is capped
  at 10 MiB by default (`-max-request`), the same default as git's
  `GIT_HTTP_MAX_REQUEST_BUFFER`, and the limit is applied *after* decompression
  so a gzip bomb cannot bypass it. Oversized requests get 413. The cap does not
  apply to pushes: there the body is the pack itself, so a byte limit would be a
  limit on repository size.
- **A session's preamble is bounded.** The connection deadline is cleared after
  authentication so a large clone can take as long as it needs, so the requests
  a client may send before `exec` are capped instead. Otherwise an
  authenticated peer could hold a goroutine open indefinitely by sending `env`
  requests and never running a command.
- **The subprocess environment is built from nothing.** `GIT_PROTOCOL` is the
  only client-supplied variable that reaches git, and only after being validated
  against an allowlist of the exact values the protocol negotiates. Every other
  SSH `env` request is ignored — honouring an arbitrary one would let a remote
  peer set `GIT_DIR` and redirect the repository out from under every path
  check.
- **Repository names are validated three times** — parsed, checked against the
  same rules the config uses, then confirmed to resolve inside the data
  directory. This is the one input that arrives from a remote client.
- **git is never invoked through a shell.** All execution goes through
  `internal/gitcmd`, which passes arguments as a slice, replaces the
  environment rather than inheriting it, and bounds every call with a timeout.

- **Writes always need a grant, and are always recorded.** A `write=` grant on
  the identity is required in every case; writing to a *mirror* additionally
  requires `-allow-push`. Any configuration that can accept a write — the flag,
  or simply a native repo being configured — refuses to start without an audit
  log.

The unit files run the service unprivileged with `ProtectSystem=strict`. The API
unit ships with `ReadOnlyPaths` on the data directory because it only ever
reads. The HTTP unit uses `ReadWritePaths`, since a push updates refs and
appends to the audit log; the SSH unit needs the same swap when you enable
`-allow-push`.

## Testing

```bash
go test ./...
```

The transport tests are genuine end-to-end: they start the server, drive a real
`git` client over a real SSH connection or a real HTTP listener, and assert both
that authorized clones and pushes succeed and that unauthorized ones fail.
Several real bugs were only visible through them — a deadlock streaming stdin
from an SSH channel, an invalid `upload-pack` flag, and a freshly created repo
whose `HEAD` pointed at a branch the first push never created, so every clone
silently checked out nothing.

## Status

All five planned phases are implemented:

1. mirroring with real verification and staleness tracking
2. read-only SSH serving with per-agent scopes
3. push support, gated twice and fully audited
4. a JSON read API for log, tree, blob, diff, and search
5. native repositories and a smart HTTP transport, so it works as an ordinary
   git remote as well as a mirror

Odin integration is wired: the `maint` profile's `git-inspect` skill reads
history through the API with a scoped token.

Not yet done: running any of this on Linux. It has only been exercised on
macOS, so the four systemd units are written but unproven.
