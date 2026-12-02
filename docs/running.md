# Running the agent

## Starting without the vault

The agent writes the identities it serves — item ids, names and public keys,
nothing secret — to `agent.sock.identities` beside the socket. The next start
reads that instead of the vault, so it binds at once whether the vault is open
or not, and the vault is opened only when a signature needs it. A first start
that finds the vault locked asks for the master password like a signature
would; one that cannot ask — no prompt it can show, or no login — fails and
says so. Under a service manager that would be a restart loop, so run `list`
once with the vault open before enabling the service: it writes the same file.

After a signature succeeds the agent refreshes its set and the file in the
background, at most once an hour — so a key added to the vault appears on the
first signature that falls outside that hour, without a restart. A start does
the same if the vault is open at the time. A new key cannot announce itself, so
if nothing is signing with an existing key and the vault is locked: unlock it,
run `list`, which rewrites the file, and restart. A signature that finds the
vault contradicting the file — a key rotated inside its item, or the item
gone — discards it, and the next start reads the vault again. `doctor` reports
what is written down.

## Start automatically

Installed via Homebrew, one command covers both platforms — it writes a
launchd user agent on macOS and a systemd `--user` unit on Linux:

```sh
brew services start lastpass-ssh-agent
```

Do **not** use `sudo brew services`: as a system daemon the agent has no GUI
session, so every confirmation prompt fails closed and nothing is ever
signed. On Linux a background service also has no terminal, so the default
`tty` confirmation cannot work — set `confirm = "askpass"` with a helper such
as `/usr/bin/ssh-askpass` before starting it. And run `lastpass-ssh-agent
list` once with the vault open before the first start as a service (see
[Starting without the vault](#starting-without-the-vault)).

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

## Following the dev branch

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
