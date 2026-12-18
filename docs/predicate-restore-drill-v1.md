# Restore-drill predicate, v1

`predicateType`: `https://whitecapsec.com/attestations/restore-drill/v1`

Statements written before backdrill 0.5 use the earlier identifier
`https://github.com/rootbid/fix-bt/blob/main/docs/predicate-restore-drill-v1.md`.
It names the same predicate, and verifiers accept both.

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
  `digest` is keyed by the engine's ID scheme. For restic, `sha256`: restic
  snapshot IDs are the SHA-256 of the snapshot object, a real content digest.
  For Kopia, `kopia-manifest-id`; for Borg, `borg-archive-id` (Borg's IDs are
  keyed HMACs, so an outside verifier cannot recompute them). Only the
  `sha256` key promises a recomputable digest. A run that drilled
  nothing (e.g. the repository could not be opened) has a single subject
  `backdrill-asset:<name>` so the failure is still recorded.

## Predicate fields

| Field | Meaning |
| --- | --- |
| `asset`, `owner`, `controls[]` | What was tested, who owns it, which control IDs it evidences |
| `runId`, `startedAt`, `finishedAt` | Run identity and wall-clock window (UTC, RFC 3339) |
| `runner` | `{tool, version, host}` |
| `backend` | `{kind, version, location}`. For remote repositories `location` keeps only the backend prefix and host, then `sha256:<16 hex>` of the full repository string: userinfo, path, query and fragment can all carry tokens, so none are recorded. Local paths are kept |
| `slo` | `{rpoSeconds, rtoSeconds?, testIntervalSeconds}` declared by policy |
| `selection` | `{seed, candidates, candidateIds, candidatesDigest}`. `candidateIds` lists every candidate snapshot oldest-first (ties by ID); `candidatesDigest` = SHA-256 of those IDs joined by `\n`. The seed is not chosen by the runner: `seed` = first 8 bytes, big-endian, of SHA-256(`"backdrill-seed-v1\n" + asset + "\n" + (chain.previous or "genesis") + "\n" + candidatesDigest`). The `random` pick is ChaCha20 seeded with it over `candidateIds`, so a verifier can recompute every pick from the statement alone, and re-running until a good snapshot comes up leaves the discarded runs in the chain |
| `rpo` | `{latestSnapshotTime, ageSeconds, met}`: age of the newest snapshot at drill time. A snapshot dated more than 5 minutes in the future makes `met` false |
| `drills[]` | One per restored snapshot, see below |
| `verdict` | `pass` only if RPO was met, at least one snapshot was drilled, and every drill passed |
| `failures[]` | Human-readable reasons for a `fail` |
| `chain` | `{sequence, previous}`; `previous` = `sha256:<hex>` of the previous envelope file for this asset |

`drills[]` entries:

| Field | Meaning |
| --- | --- |
| `pick` | `latest`, `random`, `oldest`, or `pinned`: one snapshot named by the operator (`run --snapshot`). A run with a `pinned` drill is in the chain like any other but does not count towards compliance |
| `snapshot` | `{id, time, hostname, paths, tags}` |
| `scope` | `full` or `partial`. Only `full` drills may claim an RTO |
| `restore` | `{ok, durationMs, files, bytes, error?}` |
| `checks[]` | `{type, passed, detail, durationMs}` |
| `totalMs` | restore + checks wall time |
| `rtoMet` | `true`/`false` for full drills with an RTO, else `null` |
| `passed` | restore ok, every check passed, RTO not missed |
| `runner` | optional `{tool, version, host}`: present when restore and checks ran on a separate drill runner (`[asset.drill.runner]`), naming that host; absent when they ran on the signing host (`predicate.runner`). Restore and check times were measured there |

## Chain semantics and limits

Each asset has an append-only ledger. Runs of one asset are serialized by a
lock file in its ledger directory, and entries are written to a temp file and
hard-linked into place, so overlapping runs and crashes cannot fork or
truncate the chain. A verifier walks it oldest-first and
requires `sequence` to increase by one and `previous` to equal the digest of
the prior file. Removing, editing or reordering a past run breaks the chain.

Limits, stated plainly:

1. The signature proves **the key holder** made the statement, not that it is
   true. Keep the signing key off the host that holds backup credentials when
   you can, and treat the drill host as part of your trusted computing base.
2. Dropping the **newest** runs (or rebuilding the whole chain with a stolen
   key) is not detectable from the chain alone. Configure `[evidence.anchor]`:
   after every run backdrill writes an anchor record, `{asset, sequence,
   digest, finishedAt, verdict, keyid}`, to `<store>/<asset>/<sequence>.json`
   on storage the runner cannot rewrite (a write-once mount, or an S3 bucket
   with Object Lock via `command`). `backdrill verify --anchors <store>` and
   `backdrill status` then fail if the ledger ends before the newest anchor or
   if an anchored entry's digest changed. Anchors are unsigned: their trust is
   the storage's refusal to rewrite.
3. With `[evidence.anchor.rekor]`, the same anchor record is also logged in a
   Rekor v2 transparency log as a `hashedrekord` entry: its SHA-512 digest
   and an Ed25519ph signature by the runner key (`PKIX_ED25519_PH`). The
   receipt, `<sequence>-<run>.rekor.json` beside the ledger entry, holds the
   exact anchor bytes and the log's `TransparencyLogEntry`. A verifier
   rebuilds the log leaf from the anchor (RFC 8785 canonical entry, RFC 6962
   leaf hash), checks the runner's signature, the inclusion proof and the
   log's signed checkpoint, then applies the same truncation and rewrite
   checks as for an anchor store. Because Rekor v2 has no search, deleting
   the newest run together with its receipt is detected only by watching the
   log or by a write-once anchor store.
4. Rekor entries carry no time. With `[evidence.anchor.rekor.tsa]`, each
   receipt also holds an RFC 3161 `TimeStampToken` (base64 DER, field
   `timestamp`) over the logged signature bytes (message imprint SHA-256).
   Verifiers check it against a pinned TSA chain; times must not decrease
   with sequence. A receipt without a token is still valid, but proves no time.
5. A future version may add Sigstore keyless signing; the predicate is
   designed to carry over unchanged.
