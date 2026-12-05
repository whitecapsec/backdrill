#!/usr/bin/env bash
# Build a demo recovery-evidence pack from real restic repositories and real
# drills: three assets, three outcomes, mapped to DORA / CIS / ISO controls.
#
#   orders-db       healthy: passes every check
#   payments-files  ransomware encrypted the files before the last backup
#   hr-share        the export job silently failed; the backup copied stale data
#
# Needs `restic` and `backdrill` on PATH. Writes everything under WORKDIR
# (default: a new temp dir) and prints the report path.
set -euo pipefail

WORK="$(realpath -m "${1:-$(mktemp -d -t backdrill-demo-XXXXXX)}")"
mkdir -p "$WORK"
cd "$WORK"
export RESTIC_PASSWORD="demo-only-password"

make_asset() { # name
  mkdir -p "src/$1"
  restic init -q -r "repos/$1" >/dev/null
}
backup() { # name
  restic -q -r "repos/$1" backup "$WORK/src/$1" >/dev/null
}
text_files() { # dir count
  for i in $(seq 1 "$2"); do
    printf 'record %s\n%.0s' "$i" $(seq 1 200) > "$1/doc$i.txt"
  done
}

# orders-db: two healthy backups.
make_asset orders-db
text_files src/orders-db 12
for _ in 1 2; do backdrill canary src/orders-db/.canary; backup orders-db; done

# payments-files: a clean backup, then files encrypted in place, then the
# nightly backup runs and reports success.
make_asset payments-files
text_files src/payments-files 12
backdrill canary src/payments-files/.canary; backup payments-files
for f in src/payments-files/doc*.txt; do head -c 4096 /dev/urandom > "$f"; done
backdrill canary src/payments-files/.canary; backup payments-files

# hr-share: the canary (written by the export step) is two days old because
# the export failed, but the backup job still ran.
make_asset hr-share
text_files src/hr-share 12
date -u -d '2 days ago' +%Y-%m-%dT%H:%M:%SZ > src/hr-share/.canary
backup hr-share

backdrill keygen --out runner.key >/dev/null

{
  cat <<TOML
[evidence]
dir = "$WORK/evidence"
signing_key = "$WORK/runner.key"
metrics_dir = "$WORK/metrics"

[evidence.anchor]
dir = "$WORK/anchors"
TOML
  for a in orders-db payments-files hr-share; do
    cat <<TOML

[[asset]]
name = "$a"
owner = "platform-sre"
controls = ["DORA:Art.12", "DORA:Art.11", "CIS:11.5", "ISO27001:A.8.13", "NIST:CP-9(1)"]
[asset.slo]
rpo = "26h"
rto = "15m"
test_interval = "7d"
[asset.source]
type = "restic"
repository = "$WORK/repos/$a"
password_env = "RESTIC_PASSWORD"
[asset.drill]
pick = ["latest", "random"]
[[asset.check]]
type = "canary"
path = "$WORK/src/$a/.canary"
max_lag = "2h"
[[asset.check]]
type = "size"
min_files = 10
[[asset.check]]
type = "entropy"
max_ratio = 0.2
TOML
  done
} > backdrill.toml

backdrill doctor -c backdrill.toml || true
backdrill run -c backdrill.toml || true
backdrill verify --pubkey runner.pub --ledger evidence --anchors anchors || true
backdrill report -c backdrill.toml -o recovery-evidence-report.md || true
echo
echo "report: $WORK/recovery-evidence-report.md"
