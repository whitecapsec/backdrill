# Clean-point report predicate, v1

`predicateType`: `https://whitecapsec.com/attestations/clean-point/v1`

Statements written before backdrill 0.5 use the earlier identifier
`https://github.com/rootbid/fix-bt/blob/main/docs/predicate-clean-point-v1.md`.
It names the same predicate, and verifiers accept both.

`backdrill cleanpoint --sign FILE` writes a DSSE envelope (payload type
`application/vnd.in-toto+json`, Ed25519 signature by the policy's signing
key) holding an in-toto Statement v1 with this predicate. It records what the
clean-point analysis found, so the decision "restore from snapshot X" can be
shown later with the evidence behind it. Check it with
`backdrill verify --pubkey runner.pub FILE`.

Unlike drill statements, clean-point reports are standalone files, not part
of an asset's hash chain.

## Subject

The clean-point snapshot and, when there is one, the onset snapshot, named
`<engine>:<redacted location>#<snapshot id>` with the digest under the
engine's ID scheme (as in drill statements: `sha256` for restic,
`kopia-manifest-id`, `borg-archive-id`). The predicate says which is which.
With neither (fewer than two snapshots), the subject is
`backdrill-asset:<asset>` with the SHA-256 of the asset name.

## Predicate

| Field | Meaning |
|---|---|
| `asset` | Asset name from the policy |
| `generatedAt` | When the report was signed (RFC 3339, UTC) |
| `runner` | `{tool, version, host}` |
| `backend` | `{kind, version, location}`; the location is redacted as in drill statements |
| `settings` | `{limit, samples, thresholdBits, ignore}` used for the analysis |
| `report` | The analysis, as printed by `cleanpoint --json` (below) |

`report`:

| Field | Meaning |
|---|---|
| `asset` | Same as the predicate's `asset` (verifiers check they match) |
| `examined` | Snapshots examined, oldest first |
| `baseline` | `{id, time}` of the oldest examined snapshot; never judged itself |
| `transitions` | One per later snapshot: `snapshot`, `previous`, `files` (regular files in `previous`), `added`, `modified`, `removed`, `churn` (modified / files), `signals`, `suspicious`, and `sample_error` when content sampling failed |
| `onset` | Earliest suspicious snapshot, or null |
| `clean_point` | Snapshot just before the onset; the newest examined one when nothing is suspicious |
| `tainted` | IDs of the onset and every later examined snapshot |
| `notes` | Caveats, e.g. that the clean point is the baseline |

Signals (`kind`): `ransom_note` `{name, copies, examples}` (strong with 2+
copies), `mass_rename` `{extension, count, examples}` (strong),
`turned_high_entropy` `{sampled, high, examples}` (strong with 3+ sampled and
at least half high), `churn_spike` `{churn, baseline}` (weak),
`mass_deletion` `{removed, of}` (weak). A transition is suspicious with one
strong or two weak signals.

## Limits

The analysis is a heuristic over engine metadata and a sample of file
content; the signature proves who produced the report and that it is
unaltered, not that the clean point is truly clean. Drill it
(`backdrill run --snapshot`) before relying on it.
