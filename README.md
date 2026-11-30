# lastpass-ssh-agent

An SSH agent backed by the LastPass CLI. Your SSH private keys live only in
your LastPass vault ("SSH Key" items) — never in `~/.ssh`, never on disk.
Every signature fetches the key from `lpass`, asks you to confirm, signs in
memory, and discards the key material.

```
ssh ──(SSH agent protocol)──▶ lastpass-ssh-agent ──(spawns)──▶ lpass ──▶ LastPass vault
```

## Security model — read this first

What this agent **guarantees**:

- **No filesystem persistence.** The private key is fetched from `lpass`
  over a pipe, parsed in memory, used for one signature, and zeroized. It is
  never written to disk, never passed through a shell, argv, or environment.
- **No caching.** There is deliberately no private-key cache. Each signature
  is a fresh fetch. (Public keys and item metadata are written down beside the
  socket between starts — they are not secrets; see [Starting without the
  vault](#starting-without-the-vault).)
- **User-visible signing.** By default every signature asks first — a native
  dialog on macOS, a `/dev/tty` prompt on Linux — naming the key, the
  requesting process and what it was started from (its parent processes up to
  the terminal or app, so a push from your editor reads as such), with *Deny*
  as the default and cancel button. Timeouts, missing GUI sessions and helper
  failures all fail closed to Deny. The prompt leads with the decision in one
  line — *Sign in to github.com as git?*, or *Sign data for "git"?* for a
  signature that is no login, such as a commit signed with an SSH key — and
  says so when the client did not state where it is signing in. A warning comes ahead of that line, and on macOS
  only a request with one wears the caution icon.
- **The host is named, and forwarding is visible.** The agent implements
  `session-bind@openssh.com`, so the prompt names the host each request is for
  — by hostname where `known_hosts` records one for that key, by fingerprint
  otherwise — and each hop proved possession of its host key. It names the
  account being logged in to as well, taken from what is being signed, so a
  request for `root` does not read like one for `deploy`. A host whose
  key is a certificate is bound like any other and shown by the fingerprint
  of the key inside it; nothing else of the certificate is read, so one that
  never expires binds as well as one that does. When the request
  arrived over a connection you forwarded with `ssh -A` it says so and warns
  that it may have originated there rather than on your machine; without that,
  a relayed request looks identical to one you made yourself. Bindings whose
  signature does not verify are refused and never displayed. A refusal is not
  the end of it: `ssh` carries on regardless, so a host you forward to could
  otherwise present a key the agent refuses and have its requests read as
  local ones. So the first binding a connection sends decides: when it is
  refused and was for a forwarded connection, nothing is signed over that
  connection at all. (One refused after another was accepted changes nothing:
  the connection stays bound where it was.) When it was for your own login — a
  host with an RSA key under 2048 or over 4096 bits, say, which the agent
  cannot check — the request is signed as one that names no host, the prompt
  says its destination is unknown because that key could not be checked, its approval is not remembered,
  and nothing binds afterwards. On a bound
  connection only a user-authentication request for the session bound last is
  signed — a binding is a host's signature over a session id and nothing else,
  replayable by anyone who has connected to that host, so what is signed has
  to say which session it is for. Nothing binds after the destination, and a
  binding seen before changes nothing. Over a forward, the last host is
  verified only when the request names its server, as `ssh` does for a
  server offering host-bound authentication (OpenSSH 8.9 and later, GitHub).
  For any other the prompt says **unverified destination**: the forwarded
  side supplied that host, the session being signed for may be with a
  different server, and such an approval is not remembered unless you ask
  for that. With a client that forwards without binding none of this applies
  — a local `ssh` older than 8.9, or anything else relaying the socket: no
  binding arrives, so a forwarded request cannot be told from a local one.
- **Read-only agent.** `ssh-add` (add/remove/lock/unlock) is refused. The
  agent serves every usable SSH Key item the account can see, shared folders
  included — what you can use in the vault, you can use here, for the key
  types listed under [Notes & limitations](#notes--limitations) — or, with
  `[[keys]]` pinned in the config, exactly those and nothing else.

What it **cannot** guarantee:

- **The key does leave LastPass.** `lpass` hands the agent the actual
  private-key bytes; this is not an HSM-style `sign(key_id, data)` API.
  During a signature, plaintext key material exists briefly in `lpass`, the
  pipe, and this agent's memory. An attacker who can read this process's
  memory — or who owns your user account — wins regardless.
- What **is** done cheaply: no other process of yours may attach a debugger
  to the agent or read its memory (`PR_SET_DUMPABLE=0` on Linux,
  `PT_DENY_ATTACH` on macOS — root excepted, as with ssh-agent; and this
  process only: `lpass` runs as an ordinary child for the few hundred
  milliseconds of each call, where on Linux Yama's `ptrace_scope` is what
  stands between it and your other processes), the held
  master password is pinned in RAM and excluded from dumps (`mlock`, and
  `MADV_DONTDUMP` on Linux), core dumps disabled (`RLIMIT_CORE=0`),
  `umask 077`, socket directory forced to `0700`/owner-only with symlink
  refusal, socket `0600`, lpass environment allowlisted, `ssh_agent_lib` debug
  logging capped (its request dumps could contain a private key a client tried
  to add), requests bounded in length and clients in number. Key material itself is not pinned: it lives milliseconds per
  signature.
- **Your master password** is handled by this agent: asked for when the
  vault is locked, held in memory while it is unlocked, and forgotten when
  the screen locks, when it has gone unused for `master_password_idle_secs`,
  and when the agent stops.
  Each `lpass` call is fed it over a pipe and told not to start `lpass`'s own
  agent, so nothing this agent does leaves the vault open machine-wide — see
  [How the vault is opened](#how-the-vault-is-opened). It lives in a
  zeroizing buffer, is never logged, never written, and never placed in argv
  or the environment.
  [`"touchid"`](#keeping-it-behind-touch-id) keeps it past a lock, still in
  memory only: encrypted to a key that never leaves the Mac's Secure Enclave
  and that macOS will not use without your fingerprint, so a lock costs a
  fingerprint rather than typing. It is not written to disk in any form, and
  the first unlock after each start is typed. (Key *passphrases* are a
  separate setting with a store of their own — see
  [`passphrase_fallback`](#keeping-the-passphrase-out-of-the-vault).)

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

### Following the dev branch

The formula carries a `head` spec, so the same formula serves both tracks:

```sh
brew install --HEAD lexbrugman/tap/lastpass-ssh-agent   # dev, from scratch
brew upgrade --fetch-HEAD lastpass-ssh-agent            # move it forward
```

Switching an existing install between the tracks is always uninstall then
install, in both directions — `brew reinstall` has no `--HEAD` option and
cannot move one across:

```sh
brew uninstall lastpass-ssh-agent && brew install --HEAD lastpass-ssh-agent
brew uninstall lastpass-ssh-agent && brew install lastpass-ssh-agent
```

Two things are easy to trip over. A HEAD install builds from source, so
Homebrew installs a Rust toolchain as a build dependency and every update
recompiles, where a release install unpacks a prebuilt binary. And
`--fetch-HEAD` is not optional: without it Homebrew only re-examines the branch
when a new version is released, so a plain `brew upgrade` leaves a dev install
sitting on the commit it was built from.

On macOS a HEAD build also compiles a small Swift file — the part of
`master_password = "touchid"` that only CryptoKit can do. Apple's Command Line
Tools are enough for it; Xcode is not required. `xcode-select --install` if
`swiftc` is missing. A release install compiles nothing, so none of this
applies there, and Linux has no Swift in the build at all.

`brew list --versions` shows `HEAD-<sha>` for a dev install, and `--version`
reports the real commit either way, so it is always clear what is running.
Switching tracks replaces the binary but not the running agent, so restart the
service afterwards; saved passphrases are keyed by key fingerprint and are
unaffected. A config using a dev-only setting will stop an older release
from starting at all, since unknown values are rejected rather than ignored.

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

### Optional config

`~/.config/lastpass-ssh-agent/config.toml` — for pinning specific items
(the strictest mode: only listed ids are ever served, and startup skips the
vault scan) or tuning behavior. It names programs the agent runs, one of which
is fed your master password, so it is held to the rule `ssh` holds its own
config to: owned by you or by root, and writable by nobody else. One that is
not is refused at startup, before it is read, and the message says what to do
about it:

```toml
# confirm = "osascript"        # default on macOS; tty | askpass | off
# askpass = "/usr/bin/ssh-askpass"   # required when confirm = "askpass"
# confirm_timeout_secs = 30
# socket = "~/Library/Application Support/lastpass-ssh-agent/agent.sock"
# lpass_path = "/opt/homebrew/bin/lpass"

# Where an encrypted key's passphrase comes from when the item's own
# Passphrase field is empty. "prompt" (default) asks you every time;
# "keychain" (macOS) and "secretservice" (Linux) ask once and remember;
# "error" refuses to sign.
# passphrase_fallback = "prompt"

# How long the agent keeps the master password once it has asked for it,
# counted from the last signature that used it. Unset is an hour; 0 keeps
# it until the screen locks or the agent stops.
# master_password_idle_secs = 3600

# Where the master password comes from when the vault is locked. "prompt"
# (default) asks you, any platform; "touchid" (macOS) asks once after each
# start and releases it on Touch ID from then on, falling back to asking.
# master_password = "prompt"

# Forget the master password when the screen locks, not just the display.
# On by default; macOS and Linux (through logind's LockedHint).
# lock_on_screen_lock = true

# Once you approve a signature, approve the same key for the same requester
# and hosts without asking, until the vault locks. Off by default.
# remember_approvals = false

# With remember_approvals: also remember an approval whose destination is
# unverified (a forwarded request that does not name its server). Off by
# default; see "Remembering approvals".
# remember_unverified_destinations = false

# Pin items (disables auto-discovery); `search` prints these snippets.
[[keys]]
id = "7482913650418273946"     # stable LastPass item id (names are ambiguous)
name = "github"
# confirm = false              # per-key override
# passphrase_fallback = "error"  # per-key override
```

### Keeping the passphrase out of the vault

A populated `Passphrase` field is always used, and nothing else is consulted.
Leave that field **empty** and the agent asks you for the passphrase instead,
which is what separates the two secrets:

```text
encrypted private key -> LastPass
passphrase            -> only ever in your head, typed per session
```

Whoever steals the vault then holds a key they cannot use. The prompt appears
on the same channel as your confirmations (`osascript`, `tty` or `askpass`);
with `confirm = "off"` it uses the platform default, since silencing approval
prompts does not mean you cannot be reached. Set
`passphrase_fallback = "error"` if an encrypted key with an empty `Passphrase`
field should simply refuse to sign instead.

The agent can also remember the answer, so the separation costs one prompt per
key rather than one per session. Each platform has its own store, and each name
is accepted only where it works — rejected at startup elsewhere, rather than
silently doing nothing:

```toml
passphrase_fallback = "keychain"       # macOS: the login keychain
passphrase_fallback = "secretservice"  # Linux: gnome-keyring, KWallet, KeePassXC
```

Neither store then holds both halves, so compromising one alone yields nothing
usable. Each key gets its own entry under the service `lastpass-ssh-agent`,
keyed by the key's SHA-256 fingerprint — so renaming or recreating the vault item
still finds the passphrase, several keys are remembered independently, and
deleting one entry in Keychain Access or Seahorse revokes just that key.

A passphrase is stored only *after* it has decrypted the key, so a typo never
becomes a stored credential, and one that stops working prompts for a
correction rather than locking the key. The entry takes the surrounding store's
ordinary protection — the login keychain's, or the desktop collection's —
deliberately without a per-signature authorization dialog on top of the agent's
own confirmation.

On Linux this speaks `org.freedesktop.secrets`, so whichever of gnome-keyring,
KWallet or KeePassXC is running will answer; the secret is encrypted for the
session rather than crossing the bus in the clear. It needs a session bus and a
collection that can be unlocked, which a headless `ssh` login has neither of —
there the agent simply asks you for the passphrase instead, the same as it does
when a store cannot be read for any other reason.

Two properties are what stop a local prompt from becoming a way around the
vault:

- A **wrong** `Passphrase` field fails the signature. Fallback happens when
  the field is *absent*, never when it is present and does not work —
  otherwise anything able to draw a dialog could override a passphrase you
  pinned in the vault.
- Nothing is cached, in any mode. Each signature fetches the key, resolves the
  passphrase, decrypts, signs, and wipes both. These are passphrase stores, not
  key stores.

### How the vault is opened

`lpass` derives a key from your master password and, left to itself, parks it
in an agent process of its own for an hour — where anything running as you can
use it to read the **whole vault**, not just the SSH keys. This agent never
lets that happen on its account. Every `lpass` call it makes is told not to
start that agent (`LPASS_AGENT_DISABLE`), is fed the master password over a
pipe, derives the key, uses it and exits. Between calls the only thing kept is
the password itself, in this process.

Each call is first tried without a password, because a vault you unlocked
yourself in a shell answers it: `lpass` still reads an agent that is already
running, and this agent uses it as it finds it and never locks it. Only a
locked vault costs a prompt, and the answer is then held until one of the
things below forgets it.

One way of opening the vault is outside all of this: `lpass login
--plaintext-key` writes the vault's key to disk, where it never expires and
every process running as you can use it. Nothing below can close a vault
opened that way, so `doctor` fails when it finds that file.

### Locking the vault with the screen

```toml
lock_on_screen_lock = true       # the default
```

The agent watches the screen and forgets the master password the moment it
locks, so walking away shuts the vault and not just the display. The LastPass
*session* survives, so the way back is your master password, not a fresh login
with a second factor — and you are not asked for it on unlock, only when a
signature actually needs the vault again.

Reading the screen's lock state is the one part of this a platform has to
provide, and two do: macOS through its window server, Linux through logind's
`LockedHint`. Elsewhere the setting is refused at startup rather than ignored,
and the default is off.

The Linux side is only as good as the desktop's reporting: GNOME and KDE both
set `LockedHint` when they lock, but a session that never sets it looks
permanently unlocked and nothing here can tell that apart from a screen nobody
has locked. There is also nothing to read without logind — a container, or a
plain `ssh` login — and the agent then logs that it is not watching instead of
pretending to; the idle time below still applies.

Once the watch is running, a state that stops being readable is not taken for
an unlocked screen. A reading or two lost to logind restarting is waited out;
after three in a row the master password is forgotten as it is for a lock,
and the watch carries on for when the state can be read again.

### Being asked for the master password

```toml
master_password = "prompt"     # the default; or "touchid" on macOS
```

When a signature finds the vault locked, the agent asks you for the master
password itself — through whatever `confirm` already selects, so the prompt
looks like every other one this agent shows — and holds the answer until the
screen locks, the idle time passes or the agent stops. A dismissed prompt fails
that signature and nothing else.

There is no way to switch this off: an agent that could not open the vault
would fail every signature after a screen lock, and any other value for
`master_password` is refused at startup.

### Keeping it behind Touch ID

```toml
master_password = "touchid"      # macOS only
```

The first time the vault needs opening after the agent starts, you type the
master password as with `"prompt"`. From then on a locked vault — the screen
locked, the idle time passed — costs a fingerprint instead.

What makes that possible is a copy of the password encrypted to a key
generated inside your Mac's **Secure Enclave**, which never leaves it and which
macOS will not use until the fingerprint sensor says so. The enforcement is the
system's, not this agent's: something able to trigger signatures can make the
prompt appear, but cannot answer it.

That copy lives in the agent's memory and nowhere else. It is deliberately
not written to disk, which is why each start begins with a typed password: a
file holding it could be loaded by any program running as you, which could
then put the same Touch ID sheet in front of you under a name of its choosing
— and a signing request is enough to make a sheet expected. Held in memory it
is out of reach of your other processes, as the password itself is, and it is
gone when the agent stops. An `agent.sock.master` file left by a release that
did keep it on disk is removed at the next start.

The Touch ID sheet says what it is for — *unlock your LastPass vault*.

The key is bound to the fingerprints enrolled when the password was typed.
Adding or removing one invalidates it by design, and the agent says so and
asks for the password again, as it does when `lpass` rejects the one it was
keeping — you changed it, say. Either way the newly typed one takes its place.

Two things it does not change. The confirmation dialog still runs, separately
and unchanged, naming the key, fingerprint, requester and host — Touch ID
authorises opening the vault, never a signature. And on a Mac with no Secure
Enclave, or whenever the fingerprint is declined, it behaves exactly like
`"prompt"`.

A dialog asking you to *type* the master password is a different matter in
every mode: anything running as you can draw one that looks the same, and no
setting here changes that.

### How long the master password is held

```toml
master_password_idle_secs = 3600     # the default; 0 means until lock or exit
```

Counted from the last signature that used it, not from when it was typed, so a
busy hour never asks and a quiet one does. `0` keeps it until the screen locks
or the agent stops — a deliberate footgun rather than one to forbid. Shorter
values make each idle stretch cost a prompt; there is no reason to match it to
anything `lpass` does, because nothing `lpass` does here outlives a call.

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
[prompts you](#being-asked-for-the-master-password) instead of failing.

### Starting without the vault

The agent writes the identities it serves — item ids, names and public keys,
nothing secret — to `agent.sock.identities` beside the socket. The next start
reads that instead of the vault, so it binds at once whether the vault is open
or not, and the vault is opened only when a signature needs it. So only the
very first start reads the vault, and every start after it asks for nothing:
nothing but signing touches the vault. A first start that finds the vault
locked asks for the master password like a signature would; one that cannot
ask — no prompt it can show, or no login — fails and says so. Under a service
manager that would be a restart loop, so run `list` once with the vault open
before enabling the service: it writes the same file.

After a signature succeeds the agent refreshes its set and the file in the
background, at most once an hour — so a key added to the vault appears on the
first signature that falls outside that hour, without a restart. A start does
the same if the vault is open at the time. A new key cannot announce itself, so
if nothing is signing with an existing key and the vault is locked: unlock it,
run `list`, which rewrites the file, and restart. A running agent keeps its own
set until its next refresh. A signature that finds the vault contradicting the file — a key
rotated inside its item, or the item gone — discards it, and the next start reads
the vault again. `doctor` reports what is written down.

### Start automatically

Installed via Homebrew, one command covers both platforms — it writes a
launchd user agent on macOS and a systemd `--user` unit on Linux:

```sh
brew services start lastpass-ssh-agent
```

Do **not** use `sudo brew services`: as a system daemon the agent has no GUI
session, so every confirmation prompt fails closed and nothing is ever
signed. On Linux a background service also has no terminal, so the default
`tty` confirmation cannot work — set `confirm = "askpass"` with a helper such
as `/usr/bin/ssh-askpass` before starting it. And before the first start as
a service, run `lastpass-ssh-agent list` once with the vault open: that
writes the identities down, so the service never has to read the vault at
startup (see [Starting without the vault](#starting-without-the-vault)).

<details>
<summary>Managing launchd yourself instead</summary>

`~/Library/LaunchAgents/com.lastpass-ssh-agent.plist`:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN"
  "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>com.lastpass-ssh-agent</string>
  <key>ProgramArguments</key>
  <array>
    <string>/usr/local/bin/lastpass-ssh-agent</string>
    <string>start</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>EnvironmentVariables</key>
  <dict>
    <!-- launchd's default PATH has no Homebrew dirs; without this the agent
         cannot find lpass (alternatively set `lpass_path` in the config) -->
    <key>PATH</key>
    <string>/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin</string>
  </dict>
  <!-- your own directory, not /tmp: a log in a shared directory can be
       pre-created by another user, and the agent's names what you sign with -->
  <key>StandardErrorPath</key>
  <string>/Users/you/Library/Logs/lastpass-ssh-agent.log</string>
</dict>
</plist>
```

```sh
launchctl load ~/Library/LaunchAgents/com.lastpass-ssh-agent.plist
```

</details>

Then set `SSH_AUTH_SOCK` in your shell profile via
`eval "$(lastpass-ssh-agent env)"`, or per host in `~/.ssh/config`:

```
Host github.com
    IdentityAgent "~/Library/Application Support/lastpass-ssh-agent/agent.sock"
```

Note that `IdentityAgent` **overrides `SSH_AUTH_SOCK`**, so once it is set,
pointing `SSH_AUTH_SOCK` at a different agent has no effect for those hosts
— use `ssh -F /dev/null` (or a different `Host` block) when you want to test
another agent.

## Confirmation modes

| mode | behavior |
|---|---|
| `osascript` (macOS default) | Native dialog: the bound host and the account being logged in to, the key name, what the request was started from, and under *Details* — scrolled to when the request is a long one — the requesting process (path, and pid/uid via the socket's peer credentials), the item id and the key's fingerprint. Deny is default + cancel; expiry = Deny; no GUI session = Deny. Vault-sourced strings are passed as AppleScript *arguments*, never spliced into code. |
| `tty` (Linux default) | Prompt on the agent's own `/dev/tty`; type `yes` to approve. |
| `askpass` | Runs the program in `askpass` with the prompt as its argument; exit 0 approves. `SSH_ASKPASS_PROMPT=confirm` is set, so OpenSSH-compatible helpers show a yes/no dialog rather than their password prompt — without it, clicking OK would approve whatever was typed. |
| `off` | No confirmation (socket permissions are then your only guard, as with stock ssh-agent). |

### Remembering approvals

```toml
remember_approvals = true
```

With this on, approving a signature answers the same question the next time
it is asked — the same key, for the same process started from the same chain,
bound to the same hosts, logging in as the same user (where the client says
which session it is for: one that sends no binding, such as OpenSSH before
8.9, names no hosts and no user to the agent) — until the vault locks: the screen locks, the master
password goes unused for `master_password_idle_secs`, the agent has to ask for
it again for any reason, or the agent stops. (A vault your shell unlocked
expires without telling the agent; approvals end with the request that finds
it locked, which is asked again before it asks for the master password — a no
leaves the vault shut.) A
`git push` from your editor then costs one prompt per unlock rather than one
per push. The prompt says when its answer will be kept: *Allow is remembered
until the vault locks.*

Off by default, because the trade is real: while an approval stands, anything
able to drive that application can sign with that key unasked — and what a
request "was started from" is what the kernel reports about a process running
as you, which a process running as you can arrange. So is the application
itself: the agent knows a client by its process id, and a process can become
another program without changing its id, leaving a connection it opened in
other hands. The "From" line is therefore a description, not a proof, in the
prompt as much as in what is remembered. The prompt itself is
unchanged, and a request that differs in any of the words it shows — another
key, another host, another place it was started from — asks again.

A forwarded request with an **unverified destination** — one that does not
name its server, as for a host without host-bound authentication (GitLab.com
and Bitbucket among them) — is asked every time regardless, because the host
on the prompt is then only the forwarded machine's word:

```toml
remember_approvals = true
remember_unverified_destinations = true
```

remembers those too. That is for forwarding to a machine you work on that
talks to such servers, and it means that machine can reuse one approval for a
session with any server it presents under the same host.

One limit: a vault your shell keeps open is outside the agent's view. It sees
that vault lock only when a request of its own has to ask for the master
password, so a shell that locks and reopens the vault between two requests
does not end approvals given before it. If that matters, let the agent do the
unlocking — do not run `lpass` yourself — and every lock is one it sees.

## Notes & limitations

- **Passphrase-protected keys** work: the agent reads the item's
  `Passphrase` field and decrypts in memory. Storing key + passphrase in the
  same vault item means the passphrase adds nothing against a vault
  compromise — it only protects the key blob in transit/backups. Leaving that
  field empty is what buys the separation; see [Keeping the passphrase out of
  the vault](#keeping-the-passphrase-out-of-the-vault).
- **Secret prompts share `confirm_timeout_secs`** (30s by default) — the key
  passphrase and the master password. Generous for pressing a button, tight for
  typing a long secret; raise it if entry keeps timing out.
- **Suspending a `tty` passphrase prompt leaves the terminal with echo off.**
  Ctrl-Z skips the cleanup a timeout or cancellation runs, so the shell comes
  back not showing what you type and anything half-typed stays queued for it.
  `stty sane` restores it; finishing or cancelling the prompt avoids it.
- **`HashKnownHosts` means the prompt shows fingerprints, not hostnames.** A
  hashed entry stores the name as a salted MAC, which can only be tested
  against a name you already have — and the binding supplies only the key.
  Hashing is per entry, so plain entries in the same file still resolve.
  (Upstream OpenSSH defaults this off; Debian and Ubuntu ship it on.)
- **User certificates** are not served; plain keys only. (A *host* whose key
  is a certificate is bound and named like any other — see the security
  model.)
- Destination constraints (`ssh-add -h`) are not applicable: this agent
  refuses key addition, and its key set comes from the vault.
- **RSA**: SHA-1 (`ssh-rsa`) signature requests are refused; every OpenSSH
  since 7.2 asks for `rsa-sha2-*`. Supported key types: ed25519, RSA,
  ECDSA p256/p384. An RSA key wider than 16384 bits is not served — the
  widest `ssh` itself uses.
- **An encrypted key declaring more than 1024 KDF rounds** is refused when
  it is asked to sign. The count is the vault item's to state, and deriving
  the key holds up every other request meanwhile. `ssh-keygen -p -a 100`
  re-encrypts one.
- **A log file the agent is started with has its mode set to owner-only**
  when it is the agent's own, since it names the keys and when each one
  signs. That is the mode bits and no more: it does not close a log somebody
  already has open, one an ACL shares, or one in a directory others can
  replace it in. Keep it in a directory of your own.
- The `socket` path must be absolute (SSH clients resolve `SSH_AUTH_SOCK`
  from their own working directory), and macOS limits Unix socket paths to
  ~104 bytes (`SUN_LEN`), so keep it short.
- **At most 64 clients are served at once, and a request is at most
  256 KiB** — the length OpenSSH's agent stops at. A client past the 64th
  waits its turn rather than being refused, and a longer request ends its
  connection. Running out of file descriptors makes the agent wait for some
  to be freed, not stop: it holds the master password, and stopping would be
  something whoever opened the connections could do to it.
- `ssh-agent-lib`'s own logging is capped at INFO even under
  `RUST_LOG=debug`: its debug output Debug-formats whole requests, and an
  `AddIdentity` request carries the client's private key. Routine refusals do
  not reach it at all — this agent answers them itself, so a probe or a Deny
  is never logged as a fault.
- Each signature costs an `lpass show` (~100–500 ms against the local vault
  cache). That is the price of the no-caching design.
- Item lookups use the LastPass **item id**, not the name, so renames are
  safe and duplicate names are ambiguity-free. If the vault item's key is
  edited while the agent runs, the agent notices the public-key mismatch and
  refuses to sign with it; the next refresh, or a restart, serves the new
  key.
- In auto-discovery mode, an SSH Key item added to the vault — or shared with
  you — is served after the next refresh (see [Starting without the
  vault](#starting-without-the-vault)). Pin `[[keys]]` if you want new vault
  items to require an explicit opt-in instead.
- **More than six keys can fail against a server.** `ssh` offers every
  identity the agent has, in turn, and `sshd` refuses after `MaxAuthTries`
  failed attempts — six by default — with *Too many authentication
  failures*. So a host whose key is offered seventh or later is refused,
  while one whose key comes up earlier works, and which is which depends on
  the order the agent lists them in. Pin a few in `[[keys]]`, or tell `ssh`
  which key a host takes with `IdentitiesOnly yes` and an `IdentityFile`
  pointing at its public key in `ssh_config`. `doctor` says so when the set
  is that large.
- The vault is asked for the master password by the first signature that
  needs it, and stays open to this agent until the next screen lock or
  `master_password_idle_secs` of disuse — the lock bounds exposure, it does not
  make each signature cost a password. A shell where you ran `lpass` yourself
  keeps the vault open machine-wide for the hour `lpass` gives it; this agent
  neither extends nor cuts that.
- Auto-discovery costs one `lpass` call per vault item, eight at a time:
  `lpass ls` reports names and ids but not the note type, so every item has to
  be asked. A few hundred items are quick; a few thousand are most of a minute
  on the first start, before the socket exists — later starts bind from what
  that one wrote down and scan in the background. The agent logs how many it
  is about to probe. **Pinning `[[keys]]` skips discovery entirely** and is
  worth it on a large vault — `lastpass-ssh-agent search` prints the
  snippets.
- `tests/fixtures/` contains throwaway SSH keypairs used by the test suite
  only. They protect nothing and must never be authorized anywhere.

## Releasing

Releases are automatic: **every push to `master` that passes the gate
publishes one**, and nothing has to be tagged by hand. The next version comes
from the date (`2026.810.0`, then `2026.810.1` for a second release the same
day — so every build gets a unique number without anyone choosing it). Pushes
to any other branch, such as `dev`, only run the tests.

**Nothing is ever committed to release.** The version lives in the git tag and
nowhere else: `[package] version` in `Cargo.toml` is a permanent `0.0.0`
placeholder, and `build.rs` stamps the real one into the binary at build time.
That is what keeps `master` and `dev` from drifting apart — there is no release
commit on `master` for `dev` to be perpetually behind by.

One push to `master` is one CI run, and the release is the tail of it:

```
ci.yml                          on: push, branches only
├── resolve-release.yml         master → the next CalVer; anything else → ""
├── checks.yml                  the gate, on every branch
├── build-release.yml           the four targets, packaged and checksummed
├── publish-release.yml         draft → assets → publish (this creates the tag)
└── publish-homebrew-formula.yml
```

Whether a push releases is decided in one place, `resolve-release.yml`, and
every job downstream keys off its output rather than testing the branch. The
gate is a dependency of the build, so a release cannot start without it, and
there is no way to trigger one by hand that skips it.

The release is created as a draft, filled with the archives, and only then
published — which is the moment GitHub creates the tag. A run that dies partway
therefore leaves a discardable draft rather than a tag pointing at a release
that was never finished, and because `resolve-release.yml` counts drafts too,
the abandoned number is not handed out again.

Before the draft is created, the publish job attests the archives with
`actions/attest-build-provenance`: a signed statement, recorded by GitHub
against each archive's digest, that this repository's workflow built it from
this commit. That is what `gh attestation verify` checks at install time, and
it is the one thing in the pipeline that a checksum cannot replace — the
`.sha256` files are produced by the same job that produces the archives, so
anything able to swap one can swap the other. The attestation is signed with
a short-lived certificate issued to the workflow run itself (`id-token:
write`), so there is no key to keep.

`publish-homebrew-formula.yml` runs last, once the release is published: it
generates the formula with `packaging/homebrew/generate-formula.sh` from the
checksums attached to the release, and those URLs do not resolve while the
release is still a draft.

To publish to a tap, create a `homebrew-tap` repository and give the release
a deploy key for it:

```sh
ssh-keygen -t ed25519 -N "" -C "lastpass-ssh-agent tap" -f tap-deploy-key
```

- public half → `homebrew-tap` → Settings → Deploy keys, with **Allow write
  access** ticked
- private half → this repository → Settings → Environments → **`release`** →
  add secret `TAP_DEPLOY_KEY`, and set that environment's deployment branch
  policy to `master`

This is the pipeline's only credential — everything else runs on the built-in
`GITHUB_TOKEN` and the run's own OIDC identity, and the tap needs a key of its
own solely because it is a different repository, which that token cannot write
to.

A deploy key rather than a personal access token because it is bound to that
one repository, belongs to no user account, and does not expire. An
*environment* secret rather than a repository secret because anything able
to write the tap can ship a formula to everyone who installs: repository
secrets are readable from every branch, while the `release` environment can
be restricted to `master`. GitHub creates the environment on first use, but
the branch restriction only applies once you set it.

Without the secret the formula is simply attached to each release instead.

## Dependencies

Updates come from [Renovate](https://docs.renovatebot.com); install the app
on the repository and `renovate.json` governs it. Everything carrying a
version is tracked as precisely as its own format allows:

- **Crates** keep caret ranges in `Cargo.toml`, and `Cargo.lock` is
  committed. Cargo's default range strategy resolves to `update-lockfile`,
  so an in-range release changes only the lock file and the manifest stays
  permissive. Those arrive grouped into one pull request rather than one per
  crate — they are accepted on the strength of the gate, not read one by one
  — while a major keeps a pull request of its own, since those are read. A
  crate still on `0.x` counts as a major at every minor, as cargo's caret
  does, and is never grouped.
- **The rest of the locked tree** — the transitive crates with no manifest
  entry of their own — is refreshed by `lockFileMaintenance`, weekly. Direct
  dependencies are a small fraction of what actually gets compiled, and
  without this nothing would ever move them.
- **Actions are pinned to exact releases** (`actions/checkout@v7.0.1`, not
  `@v7`), which is what makes a patch release show up as a pull request at
  all; a floating major tag stays silent until the next major. Digests are
  deliberately not pinned (`"pinDigests": false`) — an exact tag is specific
  enough to track and stays readable.
- **The stable toolchain is one version in three places**: `rust:<version>-slim`
  in the Dockerfile, `dtolnay/rust-toolchain@<version>` in the workflows, and
  `rust-version` in `Cargo.toml`. Renovate moves all three in a single pull
  request (a regex manager in `renovate.json` reads the latter two against the
  `rust` image tags), so the local gate and CI always run the same compiler, a
  new release's lints arrive as a reviewed change rather than as a red build,
  and the minimum version the crate claims is the one that is actually built.

Two things are deliberately not tracked, because a version is the wrong
thing to pin:

- **`dtolnay/rust-toolchain@nightly`** is a branch reference, not a version.
  It only runs the coverage build, and the point is to instrument with
  whatever nightly is today.
- **The `tool:` inputs to `taiki-e/install-action`** name `cargo-audit` and
  `cargo-llvm-cov` without versions, matching how the dev container fetches
  them. Pinning one side only would let CI and the container drift apart.

Three packages are held back together: **`ssh-key`, `signature` and
`rand_core`**, majors and minors off. One chain pins all of them —
`ssh-agent-lib` depends on `ssh-key ^0.6`, which is built on `signature` 2 and
`rand_core` 0.6. The latter two are declared directly here only to import the
traits those crates implement and to guarantee the `getrandom` feature `OsRng`
needs, so their versions are not ours to choose: bumping one alone puts two
incompatible copies of a crate in one binary, and cargo either fails to resolve
or compiles against the wrong traits. They lift together, once `ssh-agent-lib`
ships on `ssh-key` 0.7+ — which is also what would retire the `rsa` advisory
below, since `rsa` 0.10 arrives with the same wave.

**`zbus` tracks `secret-service`** for the same kind of reason, on Linux only.
`secret-service` is the passphrase store and depends on `zbus ^5`; `zbus` is
declared directly on top of it purely to read one property off logind. Two zbus
majors in one binary would each open a bus connection of their own, so the two
entries move as a pair.

Renovate targets `dev` (`"baseBranchPatterns"`), not `master`. That matters
here: every merge to `master` publishes a release, so pointing it at `master`
would ship a release per dependency bump. Updates instead accumulate on
`dev` and go out when you promote it.

Renovate only proposes upgrades, so it is silent about a vulnerability with
no fixed version — the one case where you most want to know. `cargo audit`
covers that gap from the other side: CI checks the locked tree against the
[RustSec](https://rustsec.org) database, and a release cannot go out under
an advisory nobody has looked at. Accepted advisories live in
`.cargo/audit.toml`, each with the reasoning for accepting it; anything not
listed there fails.

One of them is **RUSTSEC-2023-0071**, a timing sidechannel in the private-key
operation of `rsa` before 0.10. Signatures are made with `rsa` 0.10, which
fixes it. The older release is still in the dependency tree, because `ssh-key`
builds on it, and is reached only to verify an RSA host key's signature — a
public-key operation with no secret for timing to reveal — so the advisory is
accepted for as long as that dependency carries it.

## Development

The dev environment lives in Docker Compose, so the host needs Docker and
nothing else — no local Rust toolchain, no cargo plugins:

```sh
docker compose run --rm check   # the full local gate (what CI enforces)
docker compose run --rm test    # just the instrumented test suite
docker compose run --rm audit   # cargo audit (fetches the advisory db)
docker compose run --rm shell   # interactive shell in the dev image
```

The container runs unprivileged, because root bypasses the file permissions
several tests assert on. The gate only reads the mounted checkout, so its ids
need not match yours — on macOS they never do. If you do need them to line up,
build with `DEV_UID=$(id -u) DEV_GID=$(id -g) docker compose build`, and
`docker compose down -v` first if any service has already run: the cache
volumes keep the ownership they were created with.

The first run builds the dev image. Toolchains are baked in, so refresh them
occasionally with `docker compose build --pull --no-cache` — `--pull` alone
only re-fetches the base image, and when nightly or a cargo plugin advances
without that tag moving, the cached layers keep older tooling than CI
installs.

If you work in a linked git worktree, export the commit so the `--version`
stamp survives — `.git` there points at metadata outside the mount, which the
container cannot follow:

```sh
export LASTPASS_SSH_AGENT_COMMIT=$(git rev-parse --short=12 HEAD)
```

The gate itself is `./scripts/check.sh` (which the `check` service runs),
and CI enforces the same on every push: `cargo fmt --check`, `cargo clippy`
with the pedantic and nursery groups and `-D warnings`, the archive and
formula-generator checks, and the test suite on macOS and Linux
(`./scripts/test.sh`). If you do have the toolchain installed, the scripts run
directly on the host too.

CI adds one check the gate does not: `cargo audit` (see
[Dependencies](#dependencies)). It is deliberately not in `check.sh`, which
stays offline and hermetic — its result depends on a database fetched over
the network and changes without the code changing, so a local run could fail
for reasons that have nothing to do with your edit. The `audit` compose
service runs it on demand.

Tests always run instrumented, so "the tests pass" means every test passed
*and* every line and branch of production code was covered — anything less
fails. That needs a nightly toolchain for branch instrumentation
(`cargo +nightly llvm-cov --branch`).

Test modules themselves and a handful of provably-unreachable error edges
(e.g. `setrlimit(0,0)` failing) are excluded via
`#[cfg_attr(coverage_nightly, coverage(off))]`, each with a comment
justifying why it cannot be exercised.
