# Contributing to backdrill

Thanks for helping. Bug reports, fixes, docs and new checks or backends are
all welcome. For anything larger than a small fix, open an issue first so we
can agree on the approach before you write the code.

Security problems: please follow [SECURITY.md](SECURITY.md) instead of
opening an issue.

## Getting the code

This repository uses **SHA-256 object IDs**, not SHA-1. Git has supported
SHA-256 repositories since 2.29; with a current git it clones normally:

```bash
git clone https://github.com/rootbid/backdrill.git
git rev-parse --show-object-format   # sha256
```

Some tools still assume SHA-1:

- `git stash` can fail with "Cannot save the current status" (seen with
  git 2.43). Commit to a temporary branch instead.
- `actions/checkout` cannot fetch SHA-256 commits, so the workflows check out
  by hand (see the first step of [ci.yml](.github/workflows/ci.yml)). Copy
  that step into any new workflow.
- Commit IDs are 64 hex characters. Tools that validate a 40-character ID
  will reject them.

## Building and testing

You need Rust 1.89 or newer (`rust-version` in `Cargo.toml`).

```bash
cargo build
cargo test
```

The end-to-end tests drive the real backup engines. Without them they print
`skipping` and pass, so install them to test properly:

- `restic` and `borg` (`apt install restic borgbackup` on Debian/Ubuntu);
- `kopia` (release binary from <https://kopia.io/docs/installation/>);
- for the Postgres tests, PostgreSQL server binaries (`initdb`, `pg_ctl`,
  `psql`, `pg_restore`).

CI sets `BACKDRILL_REQUIRE_ENGINES=1`, which turns a missing engine into a
failure. The Postgres tests need root, because the check drops privileges
with `runuser` exactly as it does on a real host:

```bash
sudo -E env "PATH=$PATH" BACKDRILL_REQUIRE_ENGINES=1 cargo test
```

Running tests as root leaves root-owned files in `target/` and in the
engines' caches. Afterwards, give them back to your user:

```bash
sudo chown -R "$USER": target ~/.cache ~/.config
```

## Before you open a pull request

CI runs all of these, and so should you:

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo deny check            # advisories, licenses, sources (cargo install cargo-deny)
```

Also:

- **Tests**: a fix comes with a test that fails without it. New checks and
  backends need end-to-end tests against the real engine.
- **Docs**: update `README.md`, `docs/install.md` and
  `examples/policy.toml` when behaviour or configuration changes.
- **Changelog**: add a line under `[Unreleased]` in
  [CHANGELOG.md](CHANGELOG.md).
- **Evidence format**: never change the meaning of an existing field in the
  in-toto predicates ([docs/predicate-*.md](docs/)) or the `predicateType`
  strings. Old evidence must keep verifying. New fields must be optional,
  and documented in the predicate spec.
- **Dependencies**: think twice before adding one. Every dependency ends up
  in a binary that holds backup credentials. `cargo deny check` must pass.
- **Workflows**: pin every action to a full commit SHA with the version in a
  comment, give each job the least `permissions` it needs, and never put
  `${{ }}` expressions from untrusted input straight into `run:` scripts. CI
  runs [zizmor](https://github.com/zizmorcore/zizmor) on the workflows.

Keep pull requests focused: one change per PR, with a description of what
changed and why, and how you tested it.

## Releases

Maintainers release by bumping the version in `Cargo.toml`, moving the
`[Unreleased]` changelog entries under the new version, merging, and pushing
a `vX.Y.Z` tag. The release workflow builds, signs and publishes the GitHub
release. For a stable tag it then publishes the crate to crates.io, once a
reviewer approves the `crates-io` environment.

Try a release with a pre-release tag first (`vX.Y.Z-rc.1`, with the same
version in `Cargo.toml`): it is built, signed and published to GitHub as a
pre-release, but never to crates.io, which cannot take a version back (it
can only be yanked). `cargo package --locked` runs in CI to catch packaging
mistakes early.

## License

By contributing, you agree that your contributions are licensed under the
[Apache License 2.0](LICENSE), the license of this project.
