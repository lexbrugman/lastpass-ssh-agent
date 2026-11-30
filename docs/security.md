# Security model

What this agent **guarantees**:

- **No filesystem persistence.** The private key is fetched from `lpass`
  over a pipe, parsed in memory, used for one signature, and zeroized. It is
  never written to disk, never passed through a shell, argv, or environment.
- **No caching.** There is deliberately no private-key cache. Each signature
  is a fresh fetch. (Public keys and item metadata are written down beside the
  socket between starts — they are not secrets; see [Starting without the
  vault](running.md#starting-without-the-vault).)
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
  otherwise — and the account being logged in to, taken from what is being
  signed. A request that arrived over a connection you forwarded with
  `ssh -A` says so, and warns that it may have originated there rather than
  on your machine. The rules behind that:
  - Each hop proved possession of its host key: a binding whose signature
    does not verify is refused and never displayed. A host whose key is a
    certificate is bound like any other and shown by the fingerprint of the
    key inside it; nothing else of the certificate is read.
  - The first binding a connection sends decides what a refusal means,
    because `ssh` carries on after one. Refused on a forwarded connection,
    nothing is signed over that connection at all — otherwise a host you
    forward to could present a key the agent refuses and have its requests
    read as local ones. Refused on your own login — a host with an RSA key
    under 2048 or over 4096 bits, say, which the agent cannot check — the
    request is signed as one that names no host: the prompt says its
    destination is unknown because that key could not be checked, its
    approval is not remembered, and nothing binds afterwards. A binding
    refused after another was accepted changes nothing.
  - On a bound connection only a user-authentication request for the session
    bound last is signed. A binding is a host's signature over a session id
    and nothing else, replayable by anyone who has connected to that host, so
    what is signed has to say which session it is for. Nothing binds after
    the destination, and a binding seen before changes nothing.
  - Over a forward, the last host is verified only when the request names its
    server, as `ssh` does for a server offering host-bound authentication
    (OpenSSH 8.9 and later, GitHub). For any other the prompt says
    **unverified destination**: the forwarded side supplied that host, the
    session being signed for may be with a different server, and such an
    approval is not remembered unless you ask for that.
  - A client that forwards without binding — a local `ssh` older than 8.9, or
    anything else relaying the socket — sends nothing to go on, so its
    forwarded requests cannot be told from local ones.
- **Read-only agent.** `ssh-add` (add/remove/lock/unlock) is refused. The
  agent serves every usable SSH Key item the account can see, shared folders
  included — what you can use in the vault, you can use here, for the key
  types listed under [Notes & limitations](limitations.md) — or, with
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
  [How the vault is opened](configuration.md#how-the-vault-is-opened). It lives in a
  zeroizing buffer, is never logged, never written, and never placed in argv
  or the environment.
  [`"touchid"`](configuration.md#keeping-it-behind-touch-id) keeps it past a lock, still in
  memory only: encrypted to a key that never leaves the Mac's Secure Enclave
  and that macOS will not use without your fingerprint, so a lock costs a
  fingerprint rather than typing. It is not written to disk in any form, and
  the first unlock after each start is typed. (Key *passphrases* are a
  separate setting with a store of their own — see
  [`passphrase_fallback`](configuration.md#keeping-the-passphrase-out-of-the-vault).)
