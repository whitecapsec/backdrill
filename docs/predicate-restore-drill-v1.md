# Restore-drill predicate, v1

`predicateType`: `https://github.com/rootbid/fix-bt/blob/main/docs/predicate-restore-drill-v1.md`

An open, machine-verifiable record that **a specific backup snapshot was
restored and checked, at a specific time, with a specific outcome**. Any tool
can emit it; any in-toto/DSSE verifier can check the signature. backdrill is
one producer.

## Envelope

- Outer layer: [DSSE](https://github.com/secure-systems-lab/dsse) envelope,
  `payloadType: application/vnd.in-toto+json`, Ed25519 signature over
  `PAE(payloadType, payload)`. `keyid` = first 8 bytes of SHA-256(public key), hex.
- Payload: [in-toto Statement v1](https://github.com/in-toto/attestation/blob/main/spec/v1/statement.md).
- `subject`: one entry per drilled snapshot.
  `name` = `<backend>:<redacted-location>#<snapshot-id>`,
  `digest.sha256` = the snapshot ID (restic snapshot IDs are SHA-256 of the
  snapshot object, so this is a real content digest). A run that drilled
  nothing (e.g. the repository could not be opened) has a single subject
  `backdrill-asset:<name>` so the failure is still recorded.

## Predicate fields

| Field | Meaning |
| --- | --- |
| `asset`, `owner`, `controls[]` | What was tested, who owns it, which control IDs it evidences |
| `runId`, `startedAt`, `finishedAt` | Run identity and wall-clock window (UTC, RFC 3339) |
| `runner` | `{tool, version, host}` |
| `backend` | `{kind, version, location}`; credentials stripped from `location` |
| `slo` | `{rpoSeconds, rtoSeconds?, testIntervalSeconds}` declared by policy |
| `selection` | `{seed, candidates, candidatesDigest}`: the random pick is reproducible from `seed` over the sorted candidate IDs, so a verifier can confirm nobody cherry-picked a known-good snapshot |
| `rpo` | `{latestSnapshotTime, ageSeconds, met}`: age of the newest snapshot at drill time |
| `drills[]` | One per restored snapshot, see below |
| `verdict` | `pass` only if RPO was met, at least one snapshot was drilled, and every drill passed |
| `failures[]` | Human-readable reasons for a `fail` |
| `chain` | `{sequence, previous}`; `previous` = `sha256:<hex>` of the previous envelope file for this asset |

`drills[]` entries:

| Field | Meaning |
| --- | --- |
| `pick` | `latest`, `random` or `oldest` |
| `snapshot` | `{id, time, hostname, paths, tags}` |
| `scope` | `full` or `partial`. Only `full` drills may claim an RTO |
| `restore` | `{ok, durationMs, files, bytes, error?}` |
| `checks[]` | `{type, passed, detail, durationMs}` |
| `totalMs` | restore + checks wall time |
| `rtoMet` | `true`/`false` for full drills with an RTO, else `null` |
| `passed` | restore ok, every check passed, RTO not missed |

## Chain semantics and limits

Each asset has an append-only ledger. A verifier walks it oldest-first and
requires `sequence` to increase by one and `previous` to equal the digest of
the prior file. Removing, editing or reordering a past run breaks the chain.

Limits, stated plainly:

1. The signature proves **the key holder** made the statement, not that it is
   true. Keep the signing key off the host that holds backup credentials when
   you can, and treat the drill host as part of your trusted computing base.
2. Dropping the **newest** runs is not detectable from the chain alone. Anchor
   the head digest (`backdrill verify --ledger` prints it) somewhere the runner
   cannot rewrite: a ticket, a WORM bucket, a transparency log.
3. A future version will support Sigstore keyless signing and SCITT
   transparency receipts; the predicate is designed to carry over unchanged.
