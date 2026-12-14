#!/bin/bash
# Demo 3 scene: drills anchored in a local Rekor v2 log with RFC 3161 timestamps
# from a local Sigstore timestamp-server.
set -euo pipefail
D="${DEMO_WORK:-$PWD/work}/d3"; rm -rf "$D"; mkdir -p "$D"; cd "$D"
export RESTIC_REPOSITORY=$D/repo RESTIC_PASSWORD=demo-password
S=/srv/demo/files; rm -rf "$S"; mkdir -p "$S"
for i in $(seq 1 8); do for r in $(seq 1 30); do echo "record $i/$r"; done > "$S/f$i.txt"; done
restic -q init; restic -q backup --host files-01 "$S"
backdrill keygen --out runner.key >/dev/null
cp "${REKOR_TILES:?set REKOR_TILES to a rekor-tiles checkout}"/tests/testdata/pki/ed25519-pub-key.pem rekor-log.pub
curl -sf localhost:3004/api/v1/timestamp/certchain > tsa-chain.pem
cat > backdrill.toml <<P
[evidence]
dir = "$D/evidence"
signing_key = "$D/runner.key"
scratch_dir = "$D/scratch"

[evidence.anchor.rekor]
url = "http://localhost:3003"       # a local rekor-tiles log
log_public_key = "rekor-log.pub"
origin = "rekor-local"

[evidence.anchor.rekor.tsa]
url = "http://localhost:3004/api/v1/timestamp"
cert_chain = "tsa-chain.pem"        # pinned TSA chain

[[asset]]
name = "files"
[asset.slo]
rpo = "1h"
test_interval = "7d"
[asset.source]
type = "restic"
repository = "$D/repo"
password_env = "RESTIC_PASSWORD"
P
