# Maintaining

## Releasing

Releases are automatic: **every push to `master` that passes the gate
publishes one**, versioned from the date, and nothing is tagged or committed
by hand. Pushes to any other branch, such as `dev`, only run the tests.
`AGENTS.md` describes the pipeline and the invariants that hold it together.

Publishing to a tap needs the pipeline's one credential. Create a
`homebrew-tap` repository and give the release a deploy key for it:

```sh
ssh-keygen -t ed25519 -N "" -C "lastpass-ssh-agent tap" -f tap-deploy-key
```

- public half → `homebrew-tap` → Settings → Deploy keys, with **Allow write
  access** ticked
- private half → this repository → Settings → Environments → **`release`** →
  add secret `TAP_DEPLOY_KEY`, and set that environment's deployment branch
  policy to `master`

A deploy key rather than a personal access token because it is bound to that
one repository, belongs to no user account, and does not expire. An
*environment* secret rather than a repository secret because anything able
to write the tap can ship a formula to everyone who installs: repository
secrets are readable from every branch, while the `release` environment can
be restricted to `master`. GitHub creates the environment on first use, but
the branch restriction only applies once you set it.

Without the secret the formula is simply attached to each release instead.

## Dependencies

Updates come from [Renovate](https://docs.renovatebot.com), which targets
`dev`: every merge to `master` publishes a release, so pointing it at
`master` would ship one per dependency bump. `renovate.json` holds the rules
and the reason for each, including the packages that are held back together.

Two things are deliberately unversioned: the nightly toolchain, which only
runs the coverage build, and the `tool:` inputs to `taiki-e/install-action`,
which match how the dev container fetches the same tools — pinning one side
only would let CI and the container drift apart.

Renovate only proposes upgrades, so it is silent about a vulnerability with
no fixed version. `cargo audit` covers that gap in CI: a release cannot go
out under an advisory nobody has looked at. Accepted advisories live in
`.cargo/audit.toml`, each with the reasoning for accepting it; anything not
listed there fails.

## Development

The dev environment lives in Docker Compose, so the host needs Docker and
nothing else — no local Rust toolchain, no cargo plugins:

```sh
docker compose run --rm check   # the full local gate (what CI enforces)
docker compose run --rm test    # just the instrumented test suite
docker compose run --rm audit   # cargo audit (fetches the advisory db)
docker compose run --rm shell   # interactive shell in the dev image
```

`AGENTS.md` holds the working agreements: what the gate requires — every line
and branch of production code covered — how tests are written, and how
secrets are handled. `cargo audit` runs in CI but not in the gate, which
stays offline.

Three things about the container:

- It runs unprivileged, and its ids need not match yours. If you need them to
  line up, build with `DEV_UID=$(id -u) DEV_GID=$(id -g) docker compose build`,
  and `docker compose down -v` first if any service has already run: the
  cache volumes keep the ownership they were created with.
- Toolchains are baked into the image, so refresh them occasionally with
  `docker compose build --pull --no-cache` — `--pull` alone only re-fetches
  the base image.
- In a linked git worktree, export the commit so the `--version` stamp
  survives — `.git` there points at metadata outside the mount:

  ```sh
  export LASTPASS_SSH_AGENT_COMMIT=$(git rev-parse --short=12 HEAD)
  ```
