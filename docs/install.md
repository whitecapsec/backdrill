# Installing backdrill

From download to a scheduled, alerting restore drill in about ten minutes.
Linux hosts use the static binary plus a systemd timer; clusters use the
Kubernetes CronJob in [`deploy/kubernetes/`](../deploy/kubernetes).

You need the engine your backups use on the drill host (`restic`, `borg` 1.x,
or `kopia`), read-only credentials for the backup repository, and its password. For `postgres` checks you also need the
Postgres server binaries (same major version as the dumps, or newer) and to
run backdrill as root.

## 1. Download and verify

Pick the release and your architecture (`x86_64` or `aarch64`):

```bash
VERSION=v0.5.0   # the release you want, e.g. the latest
```

```bash
TARGET="$(uname -m)-unknown-linux-musl"
```

```bash
curl -fLO "https://github.com/rootbid/backdrill/releases/download/${VERSION}/backdrill-${VERSION}-${TARGET}.tar.gz"
```

```bash
curl -fLO "https://github.com/rootbid/backdrill/releases/download/${VERSION}/SHA256SUMS"
```

```bash
sha256sum --ignore-missing -c SHA256SUMS
```

**Check the signature** (releases after v0.4.0). The release workflow signs
`SHA256SUMS`, each archive and each SBOM with
[cosign](https://docs.sigstore.dev/cosign/system_config/installation/)
keyless signing: the certificate says which workflow, repository and tag
produced the file, and the signature is logged in Sigstore's public
transparency log. Verifying `SHA256SUMS` covers everything it lists:

```bash
curl -fLO "https://github.com/rootbid/backdrill/releases/download/${VERSION}/SHA256SUMS.sigstore.json"
```

```bash
cosign verify-blob SHA256SUMS --bundle SHA256SUMS.sigstore.json \
  --certificate-identity "https://github.com/rootbid/backdrill/.github/workflows/release.yml@refs/tags/${VERSION}" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

It prints `Verified OK`. Anything else means the file was not produced by
this repository's release workflow for that tag: do not install it.

Each release also has a CycloneDX SBOM per architecture,
`backdrill-${VERSION}-${TARGET}.cdx.json`: every crate compiled into the
binary, with versions, licenses and checksums from `Cargo.lock`. Feed it to
your vulnerability scanner (`grype sbom:...`, `trivy sbom ...`, Dependency-Track).

```bash
tar -xzf "backdrill-${VERSION}-${TARGET}.tar.gz"
```

The archive holds the binary, `LICENSE`, `README.md`,
`examples/policy.toml` and `deploy/` (systemd units, Kubernetes manifests,
Dockerfile).

## 2. Install

```bash
sudo install -m 0755 "backdrill-${VERSION}-${TARGET}/backdrill" /usr/local/bin/backdrill
```

Or build it from [crates.io](https://crates.io/crates/backdrill) with a Rust
toolchain (1.89 or newer). Crates are not signed, so prefer the verified
archive above where you can:

```bash
cargo install backdrill --locked --root /usr/local
```

```bash
sudo apt-get install -y restic      # or: borgbackup (1.x)
```

Kopia is not in the Debian archive: install a release from
https://kopia.io/docs/installation/ and check `kopia --version`. Then connect
the drill host read-only, once, as the runner user:

```bash
KOPIA_PASSWORD='...' kopia repository connect s3 --bucket=acme-backups --prefix=orders/ --readonly
```

Kopia writes the connection to a config file; point the policy's
`config_file` at it (the file is named in kopia's connect output). Connect with `--readonly` only:
backdrill cannot test storage credentials without writing, so it trusts the
connection flag.

```bash
sudo install -d -m 0700 /etc/backdrill
```

## 3. Signing key

Writes `runner.key` (secret, 0600) and `runner.pub` (give this to auditors):

```bash
sudo backdrill keygen --out /etc/backdrill/runner.key
```

Anyone holding the secret key can forge evidence; keep it off the backup
host if you can and back it up separately.

## 4. Policy and secrets

```bash
backdrill init | sudo tee /etc/backdrill/backdrill.toml > /dev/null
```

```bash
sudoedit /etc/backdrill/backdrill.toml
```

One `[[asset]]` per thing you must be able to restore; set the repository,
SLOs (`rpo`, `rto`, `test_interval`) and checks. The annotated example
explains every field.

Secrets go in an environment file read by the systemd unit
(`RESTIC_PASSWORD=...`, and **read-only** storage credentials such as
`AWS_ACCESS_KEY_ID=...` / `AWS_SECRET_ACCESS_KEY=...`, one per line):

```bash
sudo install -m 0600 /dev/null /etc/backdrill/env
```

```bash
sudoedit /etc/backdrill/env
```

### Content verification

`backdrill manifest DIR` records the SHA-256, size and modification time of
every regular file under `DIR` in `DIR/.backdrill-manifest`. Run it in the
backup job right before the backup, so the manifest is backed up with the
data:

```bash
backdrill manifest /var/backups/orders && restic backup /var/backups/orders
```

and add the check:

```toml
[[asset.check]]
type = "manifest"
path = "/var/backups/orders/.backdrill-manifest"
# max_missing = 0   # listed files allowed to be absent (deleted before the backup)
```

Every drill then hashes each restored file and compares:

- same digest: verified;
- different digest, but the same size and mtime as recorded: **corrupted**
  (the bytes changed without a write: bit rot, a faulty disk, backend or
  restore). The drill fails;
- different digest and a different size or mtime: the application wrote the
  file after the manifest. Reported, not failed; run the manifest as close to
  the backup as possible (or on a file-system snapshot) to keep this at zero;
- missing: the drill fails beyond `max_missing`.

The manifest ends with a trailer, so a truncated one fails the check, and
entries that point outside `DIR` or through symlinks are refused. It travels
inside the backup, so it proves the backup restores what was on disk when
the job ran; it is not tamper-proof against someone who can rewrite both
data and manifest. For that, keep the digest that `backdrill manifest` prints
(`sha256 ...`) in your backup job's log. Hashing reads every restored file,
so large assets take longer to drill.

For `postgres` checks, create the dedicated unprivileged `run_as` user
(never the `postgres` account of a production host):

```bash
sudo useradd --system --no-create-home --shell /usr/sbin/nologin backdrill-pg
```

### Anchor store (strongly recommended)

The evidence chain catches edited or removed *past* runs. To also catch
someone deleting the *newest* runs (say, to hide last night's failure), give
`[evidence.anchor]` storage this host cannot rewrite. For S3, create a bucket
with Object Lock in compliance mode and a default retention, and give the
drill host credentials that can only `s3:PutObject` into it (no delete, no
retention changes). These are separate from the read-only repository
credentials. Then set:

```toml
[evidence.anchor]
command = "aws s3 cp \"$BACKDRILL_ANCHOR_FILE\" \"s3://acme-backdrill-anchors/$BACKDRILL_ASSET/$BACKDRILL_SEQUENCE.json\""
```

Auditors sync the bucket down and check the ledger against it:

```bash
aws s3 sync s3://acme-backdrill-anchors ./anchors
```

```bash
backdrill verify --pubkey runner.pub --ledger /var/lib/backdrill/evidence --anchors ./anchors
```

With `dir = "/mnt/worm/backdrill-anchors"` (a write-once mount) instead of
`command`, `backdrill status` and `backdrill report` check the anchors
automatically.

### Transparency log (Rekor)

backdrill can also log every ledger head in a [Rekor v2](https://github.com/sigstore/rekor-tiles)
transparency log, alone or next to `dir`/`command`. After each drill it signs
the anchor record with the runner key (Ed25519ph) and sends the log three
things: the record's SHA-512 digest, that signature and the runner's public
key. Nothing readable about the asset leaves the host. The log answers with
an inclusion proof against a checkpoint it signed; backdrill verifies it on
the spot and keeps it as `<seq>-<run>.rekor.json` next to the ledger entry.

```toml
[evidence.anchor.rekor]
url = "https://log2025-1.rekor.sigstore.dev"
log_public_key = "/etc/backdrill/rekor-log.pub"   # the log's checkpoint key (PEM, Ed25519)
# origin = "log2025-1.rekor.sigstore.dev"         # checkpoint origin; defaults to the URL's host
```

There is no default URL: publishing to a public log is your decision. The
public Sigstore log rotates to a new URL about every six months; take the
current Rekor v2 URL and its key from Sigstore's
[trusted root](https://github.com/sigstore/root-signing/tree/main/targets)
(`signing_config` and `trusted_root.json`), or run your own rekor-tiles
instance. A run fails if the entry cannot be logged or its receipt does not
verify.

Auditors check the receipts offline with the runner's public key and the
log's key; `status` and `report` do it automatically when the policy
configures Rekor:

```bash
backdrill verify --pubkey runner.pub --ledger /var/lib/backdrill/evidence \
  --rekor-key rekor-log.pub --rekor-origin log2025-1.rekor.sigstore.dev
```

What a receipt proves: the log committed to exactly this run's anchor,
signed by this runner, so rewriting the run later (even with a stolen key)
is detectable by anyone holding the receipt or watching the log. What it does
not prove on its own: when (Rekor v2 entries carry no timestamp; see trusted
timestamps below), and that no newer run existed. Rekor v2 has no search, so deleting the newest run *together with
its receipt* is caught only by a write-once `dir` anchor, by watching the
log for the runner's key (for example with
[rekor-monitor](https://github.com/sigstore/rekor-monitor)), or by alerting
when `backdrill_anchor_rekor_log_index` goes backwards in your metrics
history. `backdrill doctor` warns when Rekor is configured without `dir`.

#### Trusted timestamps (RFC 3161)

To also prove *when* each run was logged, add a timestamp authority. After
logging, backdrill asks the TSA for an RFC 3161 token over the logged
signature and stores it in the receipt. Only that SHA-256 hash is sent.

```toml
[evidence.anchor.rekor.tsa]
url = "https://timestamp.sigstore.dev/api/v1/timestamp"
cert_chain = "/etc/backdrill/tsa-chain.pem"   # pinned chain, PEM, leaf first, root last
```

Pin the chain rather than trusting whatever a token carries. For Sigstore's
public TSA, take it from the trusted root's `timestampAuthorities`, or once
from `https://timestamp.sigstore.dev/api/v1/timestamp/certchain` and check it
against the trusted root. Any RFC 3161 TSA works (ECDSA P-256/P-384, RSA or
Ed25519 signers).

backdrill checks each token offline against the pinned chain: the TSA's
signature, the signed attributes, that it covers this receipt's signature,
the leaf's `timeStamping` usage, the chain's signatures, and that the time
lies within each certificate's validity. Revocation is not checked. Later
runs may not carry earlier times. If the TSA is unreachable, the receipt is
still kept without a token and the run fails, so you hear about it.

```bash
backdrill verify --pubkey runner.pub --ledger /var/lib/backdrill/evidence \
  --rekor-key rekor-log.pub --rekor-origin log2025-1.rekor.sigstore.dev \
  --tsa-chain tsa-chain.pem
```

`verify` prints how many receipts are timestamped and the newest trusted
time; `status` and `report` check tokens when the policy configures a TSA.
Tokens are standard, so a third party can also check one with
`openssl ts -verify -token_in -in token.der -data signature.bin -CAfile root.pem -untrusted tsa-and-intermediates.pem`.

## 5. Validate and pre-flight

```bash
sudo backdrill validate -c /etc/backdrill/backdrill.toml
```

`backdrill doctor` checks everything a drill depends on before the first
run: that the storage credentials are read-only, signing key permissions,
`run_as` safety, scratch space for the largest restore, and that `restic` and
the Postgres binaries are present. Run it with the same environment file the
service uses:

```bash
sudo sh -c 'set -a; . /etc/backdrill/env; exec backdrill doctor -c /etc/backdrill/backdrill.toml'
```

Fix every `FAIL`; `--strict` also fails on warnings.

## 6. Schedule with systemd

```bash
sudo install -m 0644 "backdrill-${VERSION}-${TARGET}"/deploy/systemd/backdrill* /etc/systemd/system/
```

```bash
sudo systemctl daemon-reload
```

```bash
sudo systemctl enable --now backdrill.timer
```

Run the first drill now and watch it (blocks until the drill finishes):

```bash
sudo systemctl start backdrill.service
```

```bash
journalctl -u backdrill.service -e
```

The timer runs daily at 04:00 plus up to 2h random delay, and catches up
after downtime. Change it with `sudo systemctl edit backdrill.timer`.

The service is sandboxed (`ProtectSystem=strict`, private `/tmp`, read-only
`/home`). It may write only to `/var/lib/backdrill` (evidence) and
`/var/lib/node_exporter/textfile_collector` (metrics); restores land in its
private `/tmp` unless `scratch_dir` is set. If you change `evidence.dir`,
`metrics_dir` or `scratch_dir`, add the paths with
`sudo systemctl edit backdrill.service`:

```ini
[Service]
ReadWritePaths=/srv/backdrill-scratch
```

## 7. Alerting

**Exit code.** `backdrill status` verifies the signed evidence and exits 1
when any asset is not compliant (no passing drill within `test_interval`,
RPO missed, broken chain). The optional hourly `backdrill-status.timer` runs
it, so a unit failure is your alert:

```bash
sudo systemctl enable --now backdrill-status.timer
```

Route failures to your pager with a drop-in
(`sudo systemctl edit backdrill-status.service`, and the same for
`backdrill.service` to hear about each failed drill), where
`notify@.service` is your own unit that sends mail, a Slack webhook or a
PagerDuty event:

```ini
[Unit]
OnFailure=notify@%n.service
```

Check by hand at any time:

```bash
sudo backdrill status -c /etc/backdrill/backdrill.toml
```

**Prometheus.** With `metrics_dir` pointing at node_exporter's textfile
collector, every run updates per-asset metrics. Suggested rules:

```yaml
groups:
  - name: backdrill
    rules:
      - alert: BackdrillDrillFailed
        expr: backdrill_last_run_success == 0
      - alert: BackdrillEvidenceInvalid
        expr: backdrill_ledger_valid == 0
      - alert: BackdrillNoRecentPass
        expr: time() - backdrill_last_success_timestamp_seconds > 7 * 86400  # your test_interval
```

Also alert if the metrics go stale (the timer stopped running), e.g.
`absent(backdrill_last_run_success)` or node_exporter's
`node_textfile_mtime_seconds`.

## 8. Incident response: finding a clean point

When a host has been hit by ransomware, the newest snapshot is often already
encrypted, and so may be the last few. `backdrill cleanpoint` finds the
newest snapshot taken before the change began. Defaults can be set per asset
(command-line flags override them):

```toml
[asset.cleanpoint]
limit = 30              # newest snapshots to examine
samples = 20            # changed files to restore and measure per pair; 0 = listings only
threshold_bits = 7.5    # entropy at or above which content counts as encrypted
ignore = ["/var/lib/app/cache/**", "**/*.tmp"]   # paths that churn by design
```

```bash
sudo backdrill cleanpoint -c /etc/backdrill/backdrill.toml --asset orders
```

```text
asset orders: 6 snapshot(s) examined
  2026-12-09 03:00  422fb85fffb5  baseline
  2026-12-10 03:00  b297c8b56a64  +0 ~1 -0 of 31  clean
  2026-12-11 03:00  3db50fbfc869  +0 ~1 -0 of 31  clean
  2026-12-12 03:00  f4b9938bd216  +0 ~1 -0 of 31  clean
  2026-12-13 03:00  57e722d729a5  +32 ~0 -30 of 31  SUSPICIOUS
      ! ransom-note-like file "README_DECRYPT.txt" added in 2 place(s) (...)
      ! 30 file(s) renamed to *.enc_x (...)
      ! 20/20 sampled changed files turned high-entropy (...)
  2026-12-14 03:00  cb97afc0cd85  +0 ~0 -0 of 33  clean
onset:       57e722d729a5…
clean point: f4b9938bd216…
tainted:     2 snapshot(s) from the onset on
```

How it decides, for each pair of consecutive snapshots:

- **From the listings** (metadata only, nothing restored): files added,
  modified and removed. Strong signals: the same ransom-note-like file name
  added in two or more places; many files renamed to one new extension
  (`a.doc` → `a.doc.locked`), or replaced by files with an extension the
  snapshot never had. Weak signals: the share of files rewritten in place
  jumps far above the series' own median; more than half the files deleted.
- **From content**: up to `--samples` (default 20) changed files that were
  readable before are restored from both snapshots. Files that went from
  normal text to at least `--threshold-bits` (default 7.5 bits/byte) of
  entropy are a strong signal. Formats that are compressed by design (zip,
  jpg, …) are not sampled.

One strong or two weak signals make a snapshot suspicious. The **onset** is
the earliest suspicious snapshot, the **clean point** the one before it, and
every snapshot from the onset on is **tainted**, even when it looks calm: an
unchanged snapshot after the attack still holds the encrypted files.

Things to know:

- Only one series is compared: snapshots with the same host and paths as the
  newest one. Narrow the asset's source filters (`host`, `paths`, `tags`) if
  the repository holds several.
- `--limit` (default 30) bounds how far back it looks. The oldest snapshot
  examined is the baseline and is never judged itself. If the onset is the
  first transition, raise `--limit` to be sure the attack did not start
  earlier.
- It uses the same read-only access as drills (`--no-lock` for restic,
  `--bypass-lock` for borg when configured). Listings cost one engine call
  per snapshot. Content samples restore a handful of files into
  `scratch_dir` (mode 0700) and delete them afterwards. `--samples 0`
  judges on listings alone.
- Kopia lists content IDs, so it sees content changes even when size and
  time are unchanged; restic and borg compare size and modification time.
- It is a heuristic. It catches typical encryption and rename patterns, not
  slow or partial tampering (e.g. a database whose rows were altered), so
  check the clean point before trusting it.

Exit code `1` means a suspicious change was found; `--json` prints the full
report for incident tooling.

**Keep a signed record.** `--sign FILE` signs the report with the policy's
signing key as an in-toto statement
([format](predicate-clean-point-v1.md)); `backdrill verify --pubkey
runner.pub FILE` checks it later, for the incident record or an insurer.

**Drill the clean point.** Prove it actually restores and passes the asset's
checks, with evidence:

```bash
sudo backdrill run -c /etc/backdrill/backdrill.toml --asset orders --snapshot f4b9938b
```

`--snapshot` takes a full ID or a unique prefix of 8+ characters. The run is
signed and chained like any other, with the pick recorded as `pinned`, but
it does not count towards compliance either way: drilling an old snapshot
says nothing about today's backups.

The audit report (`backdrill report`) lists both under **Incidents and
clean points**: each recorded analysis that found an onset, its clean point,
and whether that clean point was drilled and passed.

### Watching on a schedule

Run the analysis after each backup so an attack is noticed while the clean
point is still within retention. Tell backdrill how to raise the alarm in the
policy:

```toml
[cleanpoint]
# Run with sh -c when a suspicious change is found, once per onset.
alert_command = "/usr/local/bin/notify-oncall"
alert_timeout = "60s"
```

The command gets `BACKDRILL_ASSET`, `BACKDRILL_ONSET`,
`BACKDRILL_ONSET_TIME`, `BACKDRILL_CLEAN_POINT`,
`BACKDRILL_CLEAN_POINT_TIME` (unset if no clean point is in range),
`BACKDRILL_REPORT_FILE` (the text report, deleted afterwards) and
`BACKDRILL_RECORD` (the signed record, with `--record`). It does not run
again for the same onset unless it failed; once an analysis is clean again,
the next onset alerts afresh.

```bash
sudo systemctl enable --now backdrill-cleanpoint.timer
```

The timer runs `backdrill cleanpoint --record suspicious` every 6 hours for
every asset. `--record suspicious` keeps a signed report under
`<evidence.dir>/<asset>/cleanpoint/` whenever something is found
(`--record` alone keeps every analysis), which `report` picks up. The unit
also fails (exit 1) so `OnFailure=` works, and with `metrics_dir` set it
writes `backdrill-cleanpoint-<asset>.prom`:

```yaml
      - alert: BackdrillSuspiciousChange
        expr: backdrill_cleanpoint_suspicious == 1
      - alert: BackdrillCleanpointFailing
        expr: backdrill_cleanpoint_success == 0
```

Other gauges: `backdrill_cleanpoint_last_run_timestamp_seconds`,
`backdrill_cleanpoint_snapshots_examined`,
`backdrill_cleanpoint_onset_timestamp_seconds`,
`backdrill_cleanpoint_clean_point_timestamp_seconds`.

## 9. Restoring on a fresh host

A restore on the backup host itself proves less than it seems: the engine,
the password, the Postgres binaries and the disk are all already there. In a
real disaster they are not. With a drill runner, backdrill keeps listing,
picking, signing and anchoring on this host but sends each restore and its
checks to another machine or a throwaway container:

```toml
[asset.drill.runner]
# A command prefix that runs `backdrill` there; `agent-drill` is appended.
command = ["ssh", "-T", "-o", "BatchMode=yes", "backdrill@dr-host", "backdrill"]
# Local variables handed to the runner, e.g. read-only storage credentials.
env = ["AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"]
scratch_dir = "/srv/drill"   # on the runner; default its temp directory
timeout = "12h"              # connection + restore + checks; default 24h
```

A fresh container per drill (nothing survives between drills):

```toml
command = ["docker", "run", "--rm", "-i", "--network=host",
           "-v", "/usr/local/bin/backdrill:/usr/local/bin/backdrill:ro",
           "registry.example.com/dr-image:latest", "backdrill"]
```

`kubectl exec -i <pod> -- backdrill` or `kubectl run --rm -i ...` work the
same way.

How it works:

- For each picked snapshot backdrill runs the command with `agent-drill`
  appended, writes one JSON request to its stdin (the asset's source and
  checks, the snapshot, and the variables) and reads one JSON result back.
  Use `ssh -T` with a key and no `SendEnv`, so nothing else leaks.
- The repository password is resolved **here** (`password_env`,
  `password_file` or `password_command`) and sent in the request, never on
  a command line. The runner needs no secret store of its own, only the
  `backdrill` binary, the backup engine and whatever the checks use
  (`psql`, `initdb`, ...).
- Paths in `[asset.source]` (`binary`, Kopia's `config_file` and
  `cache_dir`) and `scratch_dir` refer to the runner.
- Restore time, check time and so the RTO are measured on the runner. The
  evidence names it: each drill carries `runner.host`, `run` prints
  `on <host>`, and the report says `restored on <host>`.
- This host still decides the verdict from its own policy, and checks that
  the runner drilled the requested snapshot with the policy's checks. The
  runner is trusted to report honestly, as this host is; run it under an
  account that can do nothing but drills.
- An unreachable runner, a crash or a timeout is a failed drill on record.
- `backdrill doctor` checks that the runner answers and runs the same
  backdrill version. Keep both on the same release.

## Kubernetes

Manifests are in [`deploy/kubernetes/`](../deploy/kubernetes): namespace,
Secrets, ConfigMap (the policy), a PVC for the evidence ledger, and a daily
CronJob (`concurrencyPolicy: Forbid`; backdrill also refuses overlapping
runs per asset).

Build and push the image (release builds publish binaries only); add
`--build-arg WITH_POSTGRES=true --build-arg PG_MAJOR=17` for `postgres`
checks:

```bash
docker build -f deploy/container/Dockerfile -t ghcr.io/OWNER/backdrill:TAG .
```

```bash
docker push ghcr.io/OWNER/backdrill:TAG
```

Replace `ghcr.io/OWNER/backdrill:TAG` in the CronJob, edit the policy in
`configmap.yaml`, then create the secrets from files rather than committing
them:

```bash
backdrill keygen --out runner.key
```

```bash
kubectl apply -f deploy/kubernetes/namespace.yaml
```

```bash
kubectl -n backdrill create secret generic backdrill-signing-key --from-file=runner.key --from-file=runner.pub
```

```bash
kubectl -n backdrill create secret generic backdrill-env --from-literal=RESTIC_PASSWORD='...' --from-literal=AWS_ACCESS_KEY_ID='...' --from-literal=AWS_SECRET_ACCESS_KEY='...'
```

```bash
kubectl apply -f deploy/kubernetes/configmap.yaml -f deploy/kubernetes/pvc.yaml -f deploy/kubernetes/cronjob.yaml
```

Trigger a first drill and read its log:

```bash
kubectl -n backdrill create job --from=cronjob/backdrill backdrill-first
```

```bash
kubectl -n backdrill logs -f job/backdrill-first
```

Security context:

- `cronjob.yaml` runs as uid 10001 with a read-only root filesystem, all
  capabilities dropped and no privilege escalation (Pod Security
  "restricted"). An init container copies the signing key to a 0400 file
  owned by that uid, because `fsGroup` makes Secret files group-readable and
  backdrill refuses a group-readable key.
- `cronjob-postgres.yaml` (use instead, not in addition) is for `postgres`
  checks: the throwaway cluster runs as the unprivileged `run_as` user via
  `runuser`, so backdrill must run as root. It keeps the read-only root
  filesystem and a small capability set, and needs Pod Security "baseline"
  on the namespace.
- Restores land in an `emptyDir` with a `sizeLimit`; size it for your largest
  restore (exceeding it evicts the pod, which fails the Job).

Alert on Job outcomes with kube-state-metrics, for example
`kube_job_status_failed{namespace="backdrill"} > 0` and
`time() - kube_cronjob_status_last_successful_time{cronjob="backdrill"} > 7 * 86400`.
