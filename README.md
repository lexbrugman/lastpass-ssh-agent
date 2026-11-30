# lastpass-ssh-agent

An SSH agent backed by the LastPass CLI. Your SSH private keys live only in
your LastPass vault ("SSH Key" items) — never in `~/.ssh`, never on disk.
Every signature fetches the key from `lpass`, asks you to confirm, signs in
memory, and discards the key material.

```
ssh ──(SSH agent protocol)──▶ lastpass-ssh-agent ──(spawns)──▶ lpass ──▶ LastPass vault
```

## Security model

- **No filesystem persistence, no caching.** The private key is fetched from
  `lpass` over a pipe for each signature, used in memory, and zeroized.
- **User-visible signing.** By default every signature asks first, naming the
  key and the requesting process. A denial, a timeout and a prompt that
  cannot be shown all mean no.
- **The host is named, and forwarding is visible.** For a client that binds
  its session (OpenSSH 8.9 and later), the prompt names the host a request is
  for and says when it arrived over a forwarded agent. Over a forward, a host
  the request itself does not name is marked **unverified destination**: the
  forwarded side supplied it, and the session may be with another server.
- **Read-only agent.** `ssh-add` cannot add, remove or lock anything.

What it cannot guarantee: the key does leave LastPass. `lpass` hands the
agent the actual private-key bytes, so an attacker who can read this
process's memory, or who owns your user account, wins regardless. The agent
also holds your master password in memory while the vault is unlocked.

Read [the full security model](docs/security.md) before relying on this.

## Install

```sh
brew install lexbrugman/tap/lastpass-ssh-agent
```

That pulls a prebuilt binary from the GitHub release for your platform
(macOS arm64/x86_64, Linux arm64/x86_64) and brings in `lastpass-cli`. The
Linux builds are musl-linked, so they do not depend on the host's glibc
version.

Without Homebrew, take the archive for your platform straight from the
[latest release](https://github.com/lexbrugman/lastpass-ssh-agent/releases/latest)
— and install `lastpass-cli` yourself, since nothing here does it for you:

```sh
target=x86_64-unknown-linux-musl   # or aarch64-unknown-linux-musl, *-apple-darwin
curl -fsSLO "https://github.com/lexbrugman/lastpass-ssh-agent/releases/latest/download/lastpass-ssh-agent-${target}.tar.xz"
gh attestation verify "lastpass-ssh-agent-${target}.tar.xz" \
    --repo lexbrugman/lastpass-ssh-agent \
    --source-ref refs/heads/master \
    --signer-workflow lexbrugman/lastpass-ssh-agent/.github/workflows/publish-release.yml
tar -xJf "lastpass-ssh-agent-${target}.tar.xz"
install -m 755 lastpass-ssh-agent /usr/local/bin/
```

The `gh attestation verify` line is the check worth making. Every archive is
attested by the workflow that built it, and verifying the attestation proves
the file came out of this repository's release pipeline, from the commit it
names, unmodified — something a checksum downloaded from beside the archive
cannot, since whoever could replace the one could replace the other. The
last two flags are what make it the *release* pipeline: without them any
workflow on any branch of the repository would do, and a branch can carry a
workflow of its own. (The `.sha256` beside each archive is there for the
Homebrew formula and for spotting a corrupt download; it is not a defence
against a substituted one.)

Homebrew does not check the attestation: it verifies attestations only for
its own core bottles, and for a tap it holds a download to the `sha256` in
the formula. What stands behind that hash is the tap itself, which only a
release from `master` can write to.

> The tap is populated by the release pipeline. If `brew install` cannot find
> the formula, the tap does not exist yet — build from source.

Or build it yourself:

```sh
brew install lastpass-cli
cargo build --release        # needs rustup; the release Cargo.toml names as rust-version
cp target/release/lastpass-ssh-agent /usr/local/bin/  # or anywhere on PATH
```

Versions are CalVer — `YYYY.MMDD.PATCH`, so `2026.810.0` is the first
release on 10 August 2026 and `2026.810.1` a same-day fix. `--version`
spells it out along with the exact commit:

```
$ lastpass-ssh-agent --version
lastpass-ssh-agent 2026.810.0 (2026-08-10, commit 4f2a9c1e77b3)
```

A build that is not a release says so, by naming the release it follows and
how far past it the build is — five commits, here — so a dev install can
never be mistaken for a published one:

```
$ lastpass-ssh-agent --version
lastpass-ssh-agent 2026.810.0-5-g4f2a9c1e77b3 (2026-08-10, commit 4f2a9c1e77b3)
```

To track the `dev` branch instead of releases, see [Following the dev
branch](docs/running.md#following-the-dev-branch).

## Setup

No config file is needed. The agent auto-discovers every **SSH Key** item
in your vault (one `lpass ls` plus a `NoteType` metadata probe per item —
no secret fields are touched during discovery).

1. Store your key in LastPass as an **SSH Key** item (it has dedicated
   Private Key / Public Key / Passphrase fields).
2. Log in: `lpass login you@example.com`
3. Check everything: `lastpass-ssh-agent doctor` (add `--test-confirm` to
   try the confirmation dialog once — first use may trigger a macOS
   automation permission prompt for System Events).
   `lastpass-ssh-agent search` finds SSH Key items in the vault and prints
   pin-ready snippets; `lastpass-ssh-agent list` prints the keys the agent
   would actually serve, with fingerprints.

[Configuration](docs/configuration.md) covers the optional config file:
pinning keys, where passphrases and the master password come from, and how
signatures are confirmed.

## Run

```sh
lastpass-ssh-agent start
# it logs where it is listening, then serves until stopped
```

In another shell (`start` runs until stopped, so its output is a log rather
than something to evaluate — `env` is what a shell reads):

```sh
eval "$(lastpass-ssh-agent env)"
ssh-add -l          # lists your LastPass-backed keys
ssh github.com      # pops the confirmation dialog, then signs
```

If you log out of LastPass while the agent runs, signatures fail with a
clear log message; `lpass login` in any terminal and retry — the agent does
not need a restart. A vault that is merely locked
[prompts you](docs/configuration.md#being-asked-for-the-master-password) instead of failing.

To start it at login, and to start it without the vault open, see [Running
the agent](docs/running.md).

## Documentation

A release archive carries this file alone; the guides it links to are at
<https://github.com/lexbrugman/lastpass-ssh-agent/tree/master/docs>.

- [Security model](docs/security.md) — what is guaranteed, and what is not
- [Configuration](docs/configuration.md) — every setting, and the reasoning
  behind the ones that trade safety for convenience
- [Running the agent](docs/running.md) — as a service, without the vault, and
  from the `dev` branch
- [Notes & limitations](docs/limitations.md)
- [Maintaining](docs/maintaining.md) — releasing, dependencies, development
