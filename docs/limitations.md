# Notes & limitations

- **Passphrase-protected keys** work: the agent reads the item's
  `Passphrase` field and decrypts in memory. A passphrase stored beside its
  key adds nothing against a vault compromise; leaving the field empty is
  what buys the separation — see [Keeping the passphrase out of the
  vault](configuration.md#keeping-the-passphrase-out-of-the-vault).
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
- Each signature costs an `lpass show` (~100–500 ms against the local vault
  cache). That is the price of the no-caching design.
- Item lookups use the LastPass **item id**, not the name, so renames are
  safe and duplicate names are ambiguity-free. If the vault item's key is
  edited while the agent runs, the agent notices the public-key mismatch and
  refuses to sign with it; the next refresh, or a restart, serves the new
  key.
- In auto-discovery mode, an SSH Key item added to the vault — or shared with
  you — is served after the next refresh (see [Starting without the
  vault](running.md#starting-without-the-vault)). Pin `[[keys]]` if you want new vault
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
