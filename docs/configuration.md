# Configuration

No config file is needed; this is for pinning specific items or tuning
behaviour.

## The config file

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

## Keeping the passphrase out of the vault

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

## How the vault is opened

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

## Locking the vault with the screen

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

## Being asked for the master password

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

## Keeping it behind Touch ID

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

## How long the master password is held

```toml
master_password_idle_secs = 3600     # the default; 0 means until lock or exit
```

Counted from the last signature that used it, not from when it was typed, so a
busy hour never asks and a quiet one does. `0` keeps it until the screen locks
or the agent stops — a deliberate footgun rather than one to forbid. Shorter
values make each idle stretch cost a prompt; there is no reason to match it to
anything `lpass` does, because nothing `lpass` does here outlives a call.

## Confirmation modes

| mode | behavior |
|---|---|
| `osascript` (macOS default) | Native dialog: the bound host and the account being logged in to, the key name, what the request was started from, and under *Details* — scrolled to when the request is a long one — the requesting process (path, and pid/uid via the socket's peer credentials), the item id and the key's fingerprint. Deny is default + cancel; expiry = Deny; no GUI session = Deny. Vault-sourced strings are passed as AppleScript *arguments*, never spliced into code. |
| `tty` (Linux default) | Prompt on the agent's own `/dev/tty`; type `yes` to approve. |
| `askpass` | Runs the program in `askpass` with the prompt as its argument; exit 0 approves. `SSH_ASKPASS_PROMPT=confirm` is set, so OpenSSH-compatible helpers show a yes/no dialog rather than their password prompt — without it, clicking OK would approve whatever was typed. |
| `off` | No confirmation (socket permissions are then your only guard, as with stock ssh-agent). |

## Remembering approvals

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
