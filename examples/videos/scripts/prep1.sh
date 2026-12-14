#!/bin/bash
# Demo 1 scene: a restic repo with three nightly backups of an invoices share.
set -euo pipefail
D="${DEMO_WORK:-$PWD/work}/d1"; rm -rf "$D"; mkdir -p "$D"; cd "$D"
export RESTIC_REPOSITORY=$D/repo RESTIC_PASSWORD=demo-password
mkdir -p /srv/demo/invoices 2>/dev/null || sudo mkdir -p /srv/demo/invoices
sudo chown -R "$USER" /srv/demo; rm -rf /srv/demo/invoices/*
restic -q init
for day in 11 12 13; do
  for i in $(seq 1 12); do
    printf 'Invoice %04d\nCustomer: ACME-%02d\nAmount: %d.00 EUR\nIssued: 2026-12-%s\n' $((day*100+i)) $i $((i*137)) $day > /tmp/inv; for r in $(seq 1 12); do cat /tmp/inv; done > /srv/demo/invoices/inv-$i.txt
  done
  echo "2026-12-${day}T01:59:30+00:00" > /srv/demo/invoices/.canary
  restic -q backup --host files-01 --time "2026-12-$day 02:00:00" /srv/demo/invoices
done
# Make the newest snapshot recent, like a real nightly job.
backdrill canary /srv/demo/invoices/.canary
restic -q backup --host files-01 /srv/demo/invoices
restic -q forget --keep-last 3 --prune >/dev/null
cat > backdrill.toml <<P
[evidence]
dir = "$D/evidence"
signing_key = "$D/runner.key"
scratch_dir = "$D/scratch"

[evidence.anchor]
dir = "$D/worm-anchors"   # write-once storage in production

[[asset]]
name = "invoices"
controls = ["ISO27001:A.8.13", "CIS:11.5"]
[asset.slo]
rpo = "26h"
rto = "5m"
test_interval = "7d"
[asset.source]
type = "restic"
repository = "$D/repo"
password_env = "RESTIC_PASSWORD"
[asset.drill]
pick = ["latest", "random"]
[[asset.check]]
type = "canary"
path = "/srv/demo/invoices/.canary"
max_lag = "10m"
[[asset.check]]
type = "size"
min_files = 10
[[asset.check]]
type = "entropy"
max_ratio = 0.2

P
