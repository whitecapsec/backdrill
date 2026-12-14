#!/bin/bash
# Demo 2 scene: six nightly snapshots of a file share; ransomware runs on Dec 13.
set -euo pipefail
D="${DEMO_WORK:-$PWD/work}/d2"; rm -rf "$D"; mkdir -p "$D"; cd "$D"
export RESTIC_REPOSITORY=$D/repo RESTIC_PASSWORD=demo-password
S=/srv/demo/share; rm -rf "$S"; mkdir -p "$S"/{finance,hr,projects}
restic -q init
backdrill keygen --out runner.key >/dev/null
doc() { for r in $(seq 1 30); do echo "$1 line $r: quarterly figures, notes and minutes (rev $2)"; done > "$3"; }
for d in finance hr projects; do for i in $(seq 1 12); do doc "$d/$i" 0 "$S/$d/doc$i.txt"; done; done
for day in 09 10 11 12 13 14; do
  if [ "$day" = 13 ]; then
    for f in "$S"/*/*.txt; do head -c $(( $(stat -c %s "$f") + 32 )) /dev/urandom > "$f.locked"; rm "$f"; done
    for d in finance hr projects; do printf 'Your files are encrypted.\nPay 2 BTC to recover them.\n' > "$S/$d/HOW_TO_DECRYPT.txt"; done
  elif [ "$day" != 14 ]; then
    for d in finance hr projects; do doc "$d/edit" "$day" "$S/$d/doc$((10#$day % 12 + 1)).txt"; done
  fi
  restic -q backup --host files-01 --time "2026-12-$day 03:00:00" "$S"
done
cat > backdrill.toml <<P
[evidence]
dir = "$D/evidence"
signing_key = "$D/runner.key"
scratch_dir = "$D/scratch"
[[asset]]
name = "share"
[asset.slo]
rpo = "26h"
test_interval = "7d"
[asset.source]
type = "restic"
repository = "$D/repo"
password_env = "RESTIC_PASSWORD"
[asset.cleanpoint]
samples = 12
[[asset.check]]
type = "size"
min_files = 30
P
restic snapshots --json | jq -r ".[3].short_id" > clean.id
