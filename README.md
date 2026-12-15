# backdrill

**Restore CI for backups.** Backing up is solved; proving recovery is not.
backdrill restores real snapshots on a schedule, checks that the data is
actually usable, measures how long it took, and writes signed, hash-chained
evidence that an auditor can verify without trusting anyone's dashboard.

Why this exists, with sources: [docs/market-research.md](docs/market-research.md)
(fact-check log: [docs/fact-check.md](docs/fact-check.md)).

## What a drill does

1. Lists snapshots (restic, Kopia or Borg), and fails the RPO if the newest is too old.
2. Picks the **latest** snapshot plus a **seeded random** older one (seed recorded).
3. Restores each into a private `0700` scratch dir with `--no-lock`, so the
   runner works with **read-only** storage credentials.
4. Runs checks against the restored tree:

   | Check | Catches |
   | --- | --- |
   | `canary` | Backup ran but captured stale data (dump step silently failed) |
   | `manifest` | Any file whose restored bytes differ from what was on disk at backup time (per-file SHA-256 from `backdrill manifest`) |
   | `exists`, `sha256`, `size` | Missing files, corruption, truncated backups |
   | `entropy` | Ransomware-encrypted files that were faithfully backed up |
   | `postgres` | Dump that does not load; SQL assertions on row counts etc. (throwaway cluster, no TCP listener) |
   | `command` | Anything else: your app's own smoke test |

5. Times restore + checks against the RTO (full restores only; sampled
   restores are marked `partial` and never claim an RTO).
6. Appends an [in-toto](https://in-toto.io) statement in a DSSE envelope,
   Ed25519-signed and hash-chained per asset ([format spec](docs/predicate-restore-drill-v1.md)).
7. Writes Prometheus textfile metrics.

Infrastructure errors (wrong password, repo unreachable, empty repo) are
recorded as **failed drills with evidence**, not swallowed.

Restores can run on **another host or a fresh container** instead of the
signing host (`[asset.drill.runner]`, e.g. `ssh dr-host backdrill` or
`docker run --rm -i ...`): the realistic disaster-recovery case, where the
engine, password and tools must come from somewhere else. The evidence names
the host the data was restored on. See
[the install guide](docs/install.md#9-restoring-on-a-fresh-host).

## Demo videos

Three short recordings of backdrill running against real repositories, with
English captions burned in. Click a picture to open the video in GitHub's
player. Each video has a matching subtitle file (`.en.srt`) in
[examples/videos](examples/videos/).

[![Restore drills and tamper-evident evidence](examples/videos/posters/01-restore-drills.jpg)](examples/videos/01-restore-drills.mp4)

**1. Restore drills and tamper-evident evidence** (1:49). The policy and its
checks, `doctor`, a drill that restores the latest and a random older snapshot,
`status`, the Markdown audit report, and independent verification. The last
part deletes the newest run and shows verification failing against the
write-once anchor.

[![Ransomware clean point](examples/videos/posters/02-ransomware-clean-point.jpg)](examples/videos/02-ransomware-clean-point.mp4)

**2. Finding the clean point after ransomware** (1:31). Six nightly snapshots,
one of them taken during an attack. `cleanpoint` finds the onset (the same ransom
note in three folders, files renamed to `.locked`, readable text turned into
random bytes), names the last clean snapshot, signs the finding, and drills
that snapshot with `run --snapshot`.

[![Transparency log and RFC 3161 timestamps](examples/videos/posters/03-transparency-log-timestamps.jpg)](examples/videos/03-transparency-log-timestamps.mp4)

**3. Transparency log and trusted timestamps** (1:35). Each drill is anchored
in a Rekor v2 log and timestamped by an RFC 3161 authority. Verification is
offline, with the runner's public key, the log's key and the pinned TSA chain.
Finally, a receipt is altered to backdate a run, and verification rejects it.

## Quick start

Prebuilt static Linux binaries, systemd units and Kubernetes manifests: see
[docs/install.md](docs/install.md). To see what the evidence looks like, read
the [demo audit pack](examples/demo/) built from real drills. To watch it
work, see the [demo videos](#demo-videos) below.

From source:

```bash
cargo install --path .
```

```bash
backdrill keygen --out /etc/backdrill/runner.key
```

```bash
backdrill init > /etc/backdrill/backdrill.toml   # then edit
```

```bash
backdrill validate -c /etc/backdrill/backdrill.toml
```

In the backup job, write a canary before the dump and a content manifest
right before the backup:

```bash
backdrill canary /var/backups/orders/.canary \
  && pg_dump -Fc orders > /var/backups/orders/orders.dump \
  && backdrill manifest /var/backups/orders \
  && restic backup /var/backups/orders
```

Then schedule the drill (cron, systemd timer, Kubernetes CronJob) and alert on
`status`:

```bash
backdrill run -c /etc/backdrill/backdrill.toml
```

```bash
backdrill status -c /etc/backdrill/backdrill.toml   # exit 1 = not compliant
```

```bash
backdrill report -c /etc/backdrill/backdrill.toml --since 90d -o recovery-evidence.md
```

Before the first drill, check the setup (keys, directories, repository
access, read-only credentials, scratch space, Postgres prerequisites):

```bash
backdrill doctor -c /etc/backdrill/backdrill.toml
```

Auditors verify independently with only the public key and a copy of the
anchor store (add `--rekor-key` and `--rekor-origin` to check Rekor receipts):

```bash
backdrill verify --pubkey runner.pub --ledger /var/lib/backdrill/evidence --anchors ./anchors
```

During a ransomware incident, find the newest snapshot taken before the
encryption started (the clean point) instead of guessing:

```bash
backdrill cleanpoint -c /etc/backdrill/backdrill.toml --asset orders
```

It compares consecutive snapshots' file listings (ransom notes, mass renames
to one new extension, churn spikes, mass deletions) and restores a sample of
changed files from both sides to see whether readable content turned into
random bytes. It reports the onset, the clean point and the tainted
snapshots; `--json` for tooling, `--sign FILE` for a signed record. It is a
heuristic that narrows the search, not a verdict, so drill the clean point
before restoring from it:

```bash
backdrill run -c /etc/backdrill/backdrill.toml --asset orders --snapshot f4b9938b
```

Run it on a schedule (`cleanpoint --record suspicious`, systemd timer
included) to be alerted through `[cleanpoint] alert_command` and metrics when
a backup captures an attack, and `report` lists each incident with its clean
point and whether that clean point was drilled. See
[the install guide](docs/install.md#8-incident-response-finding-a-clean-point).

Exit codes: `0` all good; `1` a drill failed, an asset is not compliant,
evidence does not verify, or `cleanpoint` found a suspicious change (`run`,
`status`, `report`, `verify`, `cleanpoint`); `2` usage or configuration
error. Runs of the same asset never overlap: a second run
fails fast while the first holds the asset's ledger lock.

## Metrics

`backdrill_last_run_success`, `backdrill_last_success_timestamp_seconds`,
`backdrill_ledger_valid`, `backdrill_snapshot_age_seconds`,
`backdrill_restore_duration_seconds`, `backdrill_checks_failed`,
`backdrill_chain_sequence`, … all labelled `asset`. Suggested alerts:
`backdrill_last_run_success == 0`, `backdrill_ledger_valid == 0`,
`time() - backdrill_last_success_timestamp_seconds > <test interval>`.

## Security model

- **Read-only credentials.** Backups are the attacker's first target; the
  drill runner must not become a way to delete them. `no_lock = true` (the
  default) lets restic and Borg restore with read-only storage access. Kopia
  is connected once with `kopia repository connect --readonly`.
- **Secrets** travel only through the child environment; remote repository
  locations are reduced to backend + host plus a fingerprint before they are
  logged or signed.
- **Restored data** lands in a `0700` directory that is deleted after each
  drill. `command` checks run your shell command with that data as the
  working directory: only put trusted commands in the policy.
- **Postgres** runs with `listen_addresses=''` (Unix socket in the private
  scratch dir only), with an empty environment, as the required `run_as`
  OS user. Loading a dump runs its SQL as a database superuser, which can
  run OS commands as that user (`COPY ... TO PROGRAM`), so use a dedicated
  unprivileged account, not the `postgres` account of a production host.
- **Restored data is untrusted.** Checks refuse to follow symlinks inside the
  restored tree and only read regular files, so a snapshot cannot point a
  check at a host file (or at the live copy of a file it should have
  backed up). `command` checks get a minimal environment (no secrets).
- **Timeouts kill process groups**, including background processes a check
  leaves behind; a full restore is stopped at the RTO.
- **Evidence** limits: a signature proves who said it, not that it is true.
  The hash chain catches removed or edited past runs; deleting the *newest*
  runs is caught only with `[evidence.anchor]`, which publishes every ledger
  head to write-once storage and, optionally, to a Rekor transparency log
  with offline-verifiable receipts and RFC 3161 trusted timestamps (see
  [install](docs/install.md#transparency-log-rekor)
  and the [format spec](docs/predicate-restore-drill-v1.md#chain-semantics-and-limits)).

## Status

v0.4: restic, Kopia and Borg 1.x backends; local checks and local Postgres;
`doctor` pre-flight; anchoring to write-once storage and to a Rekor v2
transparency log with RFC 3161 timestamps; clean-point detection with signed
reports and pinned drills; release binaries, systemd and Kubernetes
packaging. Next, driven by the pilot: Borg 2 and pgBackRest backends;
container sandboxes; Sigstore keyless signing.

## Development

```bash
cargo test
```

The end-to-end tests run real `restic`, `borg`, `kopia` and Postgres 16 when
installed and skip otherwise. Set `BACKDRILL_REQUIRE_ENGINES=1` to make a
missing engine a failure instead (CI does this).

License: Apache-2.0.
