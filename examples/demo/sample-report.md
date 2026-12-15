# Recovery evidence report

- **Generated:** 2026-12-05T06:49:54Z
- **Reporting window:** 2026-09-06T06:49:54Z → 2026-12-05T06:49:54Z (90d)
- **Tool:** backdrill 0.2.0
- **Result:** 1 of 3 asset(s) compliant

## About this evidence

Each restore drill produces one in-toto Statement v1 (predicate type `https://github.com/rootbid/backdrill/blob/main/docs/predicate-restore-drill-v1.md`) recording which snapshots were restored, how they were chosen (with the random seed), the checks run and their results, the measured restore time and the verdict. The statement is wrapped in a DSSE envelope and signed with Ed25519. Each run also records the SHA-256 of the previous run's envelope and a sequence number, so every asset has a hash chain of runs: deleting, editing or reordering a past run (for example to hide a failure) breaks the chain. Every signature and chain link was verified against the trusted public key(s) before this report was written; an asset whose ledger failed verification is reported as broken and none of its runs are counted. Limits: a valid signature proves only that the holder of the signing key made the statement, so the key should be kept off the backup host. Removing the newest runs (truncation), or rebuilding a chain with a stolen key, does not break the chain; it is detectable only for assets whose ledger was checked against an anchor store (write-once storage holding every published chain head), shown as "anchored" in the Ledger integrity column. For other assets, compare the head digests below with any copies kept elsewhere.

## Summary

Compliant means a passing drill finished within the asset's test interval AND the latest drill passed. Restore times are restore plus checks, wall clock; only full (non-sampled) restores are compared with the RTO.

| Asset | Owner | Compliant | Drills in window | Pass rate | Last pass | RPO met (latest run) | Worst full restore vs RTO | Ledger integrity |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| orders-db | platform-sre | yes | 1 | 1/1 (100%) | 2026-12-05 06:49 UTC | yes (newest snapshot 13s old; RPO 26h) | 477ms vs RTO 15m: met | OK (1 runs; anchored through #1) |
| payments-files | platform-sre | **NO**: latest drill (#1) failed; no passing drill within test interval 7d | 1 | 0/1 (0%) | never | yes (newest snapshot 10s old; RPO 26h) | 508ms vs RTO 15m: met | OK (1 runs; anchored through #1) |
| hr-share | platform-sre | **NO**: latest drill (#1) failed; no passing drill within test interval 7d | 1 | 0/1 (0%) | never | yes (newest snapshot 8s old; RPO 26h) | 458ms vs RTO 15m: met | OK (1 runs; anchored through #1) |

### Chain heads

Compare these with the externally anchored heads to detect truncation of the newest runs.

| Asset | Runs | Head sequence | Head finished | Head digest |
| --- | --- | --- | --- | --- |
| orders-db | 1 | 1 | 2026-12-05 06:49 UTC | `sha256:bfe7bbcdbe390bd6093f12f903e57a35777eac5499daf7d83857b4379e4fcfdd` |
| payments-files | 1 | 1 | 2026-12-05 06:49 UTC | `sha256:31525c8f1445d51208e4297368f3b8324bd5d4061a322507cca0a68657ddd6b3` |
| hr-share | 1 | 1 | 2026-12-05 06:49 UTC | `sha256:6bb983d2274b87da9426ccdfe2677c53520c055144dd054c6ca85cd703759828` |

## Control mapping

Cadence is checked against the full verified ledger as of the report time, not only the runs inside the reporting window. Where the control sets no interval, the asset's own policy test interval is used.

- **`CIS:11.5`** CIS Controls v8 11.5 (Test Data Recovery): Test backup recovery quarterly or more often for a sampling of in-scope assets (IG2/IG3).
  - `orders-db`: met: passing drill #1 on 2026-12-05 06:49 UTC (within 90d required); 1 drill(s) in window, 1 passed
  - `payments-files`: **NOT MET**: no passing drill within 90d required; 1 drill(s) in window, 0 passed
  - `hr-share`: **NOT MET**: no passing drill within 90d required; 1 drill(s) in window, 0 passed
- **`DORA:Art.11`** EU DORA (Reg. 2022/2554) Art. 11(6)(a): Test ICT business continuity and response/recovery plans at least yearly (a restore drill is part of, not all of, that test).
  - `orders-db`: met: passing drill #1 on 2026-12-05 06:49 UTC (within 365d required); 1 drill(s) in window, 1 passed
  - `payments-files`: **NOT MET**: no passing drill within 365d required; 1 drill(s) in window, 0 passed
  - `hr-share`: **NOT MET**: no passing drill within 365d required; 1 drill(s) in window, 0 passed
- **`DORA:Art.12`** EU DORA (Reg. 2022/2554) Art. 12(2): Periodic testing of backup and restoration procedures (no interval in the text; frequency follows the backup policy).
  - `orders-db`: met: passing drill #1 on 2026-12-05 06:49 UTC (within policy test interval 7d); 1 drill(s) in window, 1 passed
  - `payments-files`: **NOT MET**: no passing drill within policy test interval 7d; 1 drill(s) in window, 0 passed
  - `hr-share`: **NOT MET**: no passing drill within policy test interval 7d; 1 drill(s) in window, 0 passed
- **`ISO27001:A.8.13`** ISO/IEC 27001:2022 Annex A 8.13 (Information backup): Backup copies of information, software and systems maintained and regularly tested per the agreed topic-specific backup policy.
  - `orders-db`: met: passing drill #1 on 2026-12-05 06:49 UTC (within policy test interval 7d); 1 drill(s) in window, 1 passed
  - `payments-files`: **NOT MET**: no passing drill within policy test interval 7d; 1 drill(s) in window, 0 passed
  - `hr-share`: **NOT MET**: no passing drill within policy test interval 7d; 1 drill(s) in window, 0 passed
- **`NIST:CP-9(1)`** NIST SP 800-53 CP-9(1) (Testing for Reliability and Integrity): Test backup information for media reliability and information integrity at a defined frequency.
  - `orders-db`: met: passing drill #1 on 2026-12-05 06:49 UTC (within policy test interval 7d); 1 drill(s) in window, 1 passed
  - `payments-files`: **NOT MET**: no passing drill within policy test interval 7d; 1 drill(s) in window, 0 passed
  - `hr-share`: **NOT MET**: no passing drill within policy test interval 7d; 1 drill(s) in window, 0 passed

## Assets

### orders-db

- **Owner:** platform-sre
- **Controls:** `DORA:Art.12`, `DORA:Art.11`, `CIS:11.5`, `ISO27001:A.8.13`, `NIST:CP-9(1)`
- **SLOs:** RPO 26h · RTO 15m · test interval 7d
- **Ledger:** verified, 1 run(s), head #1 `sha256:bfe7bbcdbe390bd6093f12f903e57a35777eac5499daf7d83857b4379e4fcfdd`
- **Backend (latest run):** restic 0.16.4 compiled with go1.22.2 on linux/amd64 at `/srv/demo/repos/orders-db`; runner backdrill 0.2.0 on drill-01
- **Compliant:** yes

#### Runs in window

| # | Finished | Verdict | Snapshots drilled | Scope | Restore time | Failed checks |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | 2026-12-05 06:49 UTC | PASS | latest `9196368c` (age 13s); random `92003328` (age 14s) | full | 476ms (total 477ms), RTO met; 454ms (total 455ms), RTO met | - |

#### Failures

No failures recorded in this window.

### payments-files

- **Owner:** platform-sre
- **Controls:** `DORA:Art.12`, `DORA:Art.11`, `CIS:11.5`, `ISO27001:A.8.13`, `NIST:CP-9(1)`
- **SLOs:** RPO 26h · RTO 15m · test interval 7d
- **Ledger:** verified, 1 run(s), head #1 `sha256:31525c8f1445d51208e4297368f3b8324bd5d4061a322507cca0a68657ddd6b3`
- **Backend (latest run):** restic 0.16.4 compiled with go1.22.2 on linux/amd64 at `/srv/demo/repos/payments-files`; runner backdrill 0.2.0 on drill-01
- **Compliant:** **NO**: latest drill (#1) failed; no passing drill within test interval 7d

#### Runs in window

| # | Finished | Verdict | Snapshots drilled | Scope | Restore time | Failed checks |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | 2026-12-05 06:49 UTC | **FAIL** | latest `1a848534` (age 10s); random `b0977acc` (age 11s) | full | 507ms (total 508ms), RTO met; 503ms (total 503ms), RTO met | latest: entropy |

#### Failures

**Run #1** · 2026-12-05 06:49 UTC · run id `4bf2f319bc3ddd11`

```text
- snapshot 1a848534 (Latest) failed: entropy: possible encrypted content: 12/12 sampled files above 7.5 bits/byte (ratio 1.000, max 0.2); examples: srv/demo/src/payments-files/doc1.txt, srv/demo/src/payments-files/doc10.txt, srv/demo/src/payments-files/doc11.txt, srv/demo/src/payments-files/doc12.txt, srv/demo/src/payments-files/doc2.txt
```

### hr-share

- **Owner:** platform-sre
- **Controls:** `DORA:Art.12`, `DORA:Art.11`, `CIS:11.5`, `ISO27001:A.8.13`, `NIST:CP-9(1)`
- **SLOs:** RPO 26h · RTO 15m · test interval 7d
- **Ledger:** verified, 1 run(s), head #1 `sha256:6bb983d2274b87da9426ccdfe2677c53520c055144dd054c6ca85cd703759828`
- **Backend (latest run):** restic 0.16.4 compiled with go1.22.2 on linux/amd64 at `/srv/demo/repos/hr-share`; runner backdrill 0.2.0 on drill-01
- **Compliant:** **NO**: latest drill (#1) failed; no passing drill within test interval 7d

#### Runs in window

| # | Finished | Verdict | Snapshots drilled | Scope | Restore time | Failed checks |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | 2026-12-05 06:49 UTC | **FAIL** | latest `0e71408a` (age 8s) | full | 458ms (total 458ms), RTO met | canary |

#### Failures

**Run #1** · 2026-12-05 06:49 UTC · run id `e8a5329315c16526`

```text
- snapshot 0e71408a (Latest) failed: canary: canary /srv/demo/src/hr-share/.canary is 2days older than the snapshot (max 2h): the backup captured stale data
```

