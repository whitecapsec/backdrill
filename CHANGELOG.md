# Changelog

All notable changes to backdrill are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/). Before 1.0, a minor version may
change the policy format or the CLI; the evidence format (the in-toto
predicates) only changes in a backwards-compatible way, so old evidence keeps
verifying.

## [Unreleased]

## [0.5.0] - 2026-12-18

### Added

- `backdrill manifest DIR` and the `manifest` check: per-file SHA-256 digests
  recorded at backup time and verified on every restore. Changed bytes with
  an unchanged size and mtime fail the drill as corruption.
- `[asset.drill.runner]`: restore and check on another host or in a fresh
  container (`ssh`, `docker run`, `kubectl exec`) through a hidden
  `agent-drill` subcommand. The evidence records the runner's host
  (`drills[].runner`), and `doctor` checks that the runner answers.
- Scheduled clean-point watch: `cleanpoint` over all assets,
  `--record [always|suspicious]` keeps signed reports with the evidence,
  `[cleanpoint] alert_command` runs once per onset, per-asset metrics, and
  `backdrill-cleanpoint.service`/`.timer` units.
- The audit report lists incidents (recorded clean-point analyses) and
  whether each clean point was drilled.
- Captioned demo videos in `examples/videos/`.
- `SECURITY.md`, `CONTRIBUTING.md` and this changelog.
- Releases are signed with cosign (keyless, GitHub OIDC) and ship a
  CycloneDX SBOM per target. See [docs/install.md](docs/install.md).
- Published to crates.io (`cargo install backdrill --locked`), by trusted
  publishing from the release workflow, after the signed GitHub release.
- CI: CodeQL, OpenSSF Scorecard, cargo-deny (advisories, licenses, sources),
  zizmor (workflow security), and Dependabot for Cargo and GitHub Actions.

### Changed

- Repository renamed from `rootbid/fix-bt` to `rootbid/backdrill`.
- New evidence uses stable identifiers on whitecapsec.com:
  `https://whitecapsec.com/attestations/restore-drill/v1`,
  `https://whitecapsec.com/attestations/clean-point/v1` and
  `https://whitecapsec.com/attestations/rekor-receipt/v1`. The earlier
  `github.com/rootbid/fix-bt/...` identifiers name the same formats and are
  still accepted, so existing evidence keeps verifying.
- Every GitHub Action and the container base images are pinned (commit SHA / digest).
- The OpenSSF Scorecard workflow runs the pinned CLI instead of scorecard-action (which only runs on the default branch and fails with this repository's token).

### Security

- serde_json 1.0.157: fixes RUSTSEC-2026-0650 (stack overflow parsing deeply
  nested untrusted JSON), RUSTSEC-2026-0649 and RUSTSEC-2026-0659.
- ed25519-dalek 3 / curve25519-dalek 5.1: fixes RUSTSEC-2026-0620 (AVX-512
  backend arithmetic bug; only nightly builds were affected, release builds
  use stable). Evidence signed by earlier versions verifies unchanged.

### Fixed

- `backdrill run | head` no longer panics, and a closed stdout can no longer
  stop a run before its evidence and anchor are written.

## [0.4.0] - 2026-12-13

### Added

- Anchoring ledger heads in a Rekor v2 transparency log, with offline receipt
  verification (`verify --rekor-key --rekor-origin`).
- RFC 3161 timestamps on Rekor receipts, verified against a pinned TSA chain.
- `backdrill cleanpoint`: finds the newest snapshot taken before a
  ransomware-like change (ransom notes, mass renames, entropy jumps, churn
  spikes, mass deletion). `--sign` writes a signed in-toto statement.
- `[asset.cleanpoint]` defaults per asset.
- `run --snapshot ID`: pinned drills of a chosen snapshot, recorded as
  `pinned` and never counted towards compliance.

## [0.3.0] - 2026-12-13

### Added

- Kopia and Borg 1.x backends, with read-only access (`--readonly`
  connections, `--bypass-lock`).
- Subject digests named after each engine's ID scheme (`sha256`,
  `kopia-manifest-id`, `borg-archive-id`).

### Fixed

- Borg's write probe honours the policy's password source instead of an
  inherited `BORG_PASSPHRASE`.
- Lock-failure messages report the line that explains the failure.

## [0.2.0] - 2026-12-08

### Added

- `backdrill doctor` pre-flight checks.
- Anchoring ledger heads to write-once storage (`[evidence.anchor]`), with
  anchor status in `status` and `report`.
- Release workflow with static musl binaries for x86_64 and aarch64,
  systemd units, Kubernetes manifests, install guide and a demo audit pack.

## [0.1.0] - 2026-12-05

First version (untagged): restore drills for restic with canary, size,
entropy, SHA-256, Postgres and command checks; Ed25519-signed, hash-chained
in-toto evidence; `status`, `report` and `verify`.

[Unreleased]: https://github.com/rootbid/backdrill/compare/v0.5.0...HEAD
[0.5.0]: https://github.com/rootbid/backdrill/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/rootbid/backdrill/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/rootbid/backdrill/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/rootbid/backdrill/releases/tag/v0.2.0
