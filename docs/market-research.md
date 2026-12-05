# Backup Tooling Market Research

Dec 4, 2026 · @Deepansh S

Last fact-checked: 2026-12-04 (change log: [fact-check.md](fact-check.md))

## TL;DR

Backing up is solved; proving recovery is not. Restore *testing* is now a crowded market. Open, portable *evidence* that a restore worked is not.

- **Confidence is fiction.** 90% of orgs say they can recover; only 28% of ransomware-hit orgs fully recovered (different bases). Arcserve: 65% claim 48h ransomware recovery, 35% actually met RPO/RTO in testing. In Keepit's own telemetry, 72% of its SMB SaaS-backup customers ran zero restore jobs in 2025.
- **Backups are target #1.** Veeam puts backup repositories in 96% (2024 report) and 89% (2025 report) of attacks. Different samples, not a trend, but immutability and isolation are now baseline, not premium.
- **Commercial is a consolidated oligopoly.** Veeam, Cohesity (+Veritas NetBackup), Commvault and Rubrik lead and are buying their way into data security and AI (Veeam paid $1.725B for Securiti AI, closed Dec 2025).
- **OSS engines are excellent and commoditised.** restic, Kopia, Borg handle dedup, encryption and integrity checks. Everything around them (scheduling, alerting, restore tests, evidence) is mostly DIY glue; borgmatic's `spot` checks are the closest thing OSS has to restore testing.
- **Verification is a ladder; most stop at "job succeeded".** Checksums and `check --read-data` prove integrity, not recoverability. Automated restore/boot testing is a mature commercial category (SureBackup, AWS restore testing, Unitrends, Datto, Cove, Rubrik, Cohesity, Commvault), and cross-vendor players already exist (Cristie, Elastio). OSS has single-tool scripts.
- **No lifecycle standard exists**, just overlapping controls (ISO 27001 A.8.13, NIST CP-9, CIS 11, DORA Art. 11–12). Only CIS (quarterly, IG2/IG3) and the still-pending HIPAA rule (monthly) set an explicit restore-test cadence; DORA requires yearly plan tests, and DORA Art. 12 and NIS2 require periodic testing with no interval.
- **White space:** an *open*, machine-verifiable recovery-evidence format (in-toto predicate, SCITT-compatible later) that several tools emit, tied to declarative restore-test policy run like CI across commodity OSS engines (restic, Kopia, Borg, pgBackRest, Velero). Early IETF drafts and Elastio's attestation framework mean the window is open but closing; speed matters.
- **Caveat:** nearly every statistic here is vendor-sponsored. Treat them as directional.

## 1. Problems people actually hit

The core problem is not taking backups, it is proving they restore: 90% of all respondents say they can recover from a cyber incident, yet only 28% of the ransomware-hit orgs fully recovered their data (different bases; [Veeam Data Trust & Resilience 2026](https://www.veeam.com/company/press-release/veeam-report-reveals-a-market-wide-shift-from-recovery-confidence-to-proven-data-resilience-amid-ransomware-threats-and-ai-adoption.html), Apr 14 2026, 900+ leaders). Arcserve sees the same gap from another angle: 65% claim they can recover from ransomware within 48h, but only 35% met their RPO/RTO in testing ([Arcserve](https://www.arcserve.com/press-releases/new-arcserve-market-research-65-of-organizations-overestimate-ransomware-recovery-readiness)).

Nearly every statistic in this doc is vendor-sponsored, often from a vendor that sells the fix. Treat them as directional, not as market measurements.

| Problem | Who feels it | Evidence |
| --- | --- | --- |
| Confidence ≠ capability. Restores are rarely exercised, so failure is discovered during the incident. | Everyone | Among ransomware-hit orgs: avg. 72% of affected data recovered; 44% got back <75% ([Veeam 2026](https://www.veeam.com/company/press-release/veeam-report-reveals-a-market-wide-shift-from-recovery-confidence-to-proven-data-resilience-amid-ransomware-threats-and-ai-adoption.html)). 65% claim 48h recovery, 35% met RPO/RTO in testing ([Arcserve 2026](https://www.arcserve.com/press-releases/new-arcserve-market-research-65-of-organizations-overestimate-ransomware-recovery-readiness)) |
| Little or no restore activity. | SMBs most | Keepit's own 2025 telemetry of its SaaS-backup customers (M365, identity, CRM), not a market survey: 72% of SMBs ran zero restore jobs; \~78% ran no bulk restore; identity systems tested 4x less than productivity apps. Zero restore jobs ≠ never tested ([Keepit via Business Wire](https://www.businesswire.com/news/home/20260325818248/en/); [Channel Insider](https://www.channelinsider.com/security/keepit-annual-data-report-2026/)) |
| Backups are the attacker's first target. Same credentials, same domain, same blast radius. | Businesses | Backup repositories targeted in 96% of attacks ([Veeam Ransomware Trends 2024](https://www.veeam.com/wp-2024-ransomware-trends-report.html)); 89% in the 2025 report, base ambiguous (attacks vs orgs) and a different sample, so not a trend ([Computer Weekly](https://www.computerweekly.com/news/366628213/Data-resilience-critical-as-ransomware-attacks-target-backups)). The often-quoted "a third modified or deleted" is a spoken remark at VeeamOn Tour Sydney 2025, not a report figure |
| Finding a clean point to restore from. Dwell time means recent snapshots may be infected. | Businesses | Only 14% can identify a clean recovery point within minutes; 8% can recover multiple TB in under an hour. Vendor-sponsored (Everpure + Rubrik, Aug 28 2026), no sample size published ([2026 State of Cyber Recovery](https://www.bankinfosecurity.com/whitepapers/2026-state-cyber-recovery-closing-gaps-between-storage-data-w-16722?rf=RAM_SeeAlso)) |
| RTOs set by IT, not the business. | Businesses | 90% confident in meeting RTOs; only 69% say those RTOs match continuity goals ([Veeam 2026](https://www.veeam.com/company/press-release/veeam-report-reveals-a-market-wide-shift-from-recovery-confidence-to-proven-data-resilience-amid-ransomware-threats-and-ai-adoption.html)) |
| Green dashboards that lie. Job "success" ≠ recoverable; config complexity drives silent failure. | MSPs, large tenants | Failure rate hits 39.78% at tenant nesting depth 12, vs 4.81–9.50% at depths 7–11 (9.29% at depth 4). An October 2025 example within H2 2025 telemetry ([Acronis TRU](https://www.acronis.com/en/tru/posts/backup-operations-at-scale-turning-green-indicators-into-recovery-readiness.md)) |
| SaaS shared-responsibility gap. "It's in the cloud" is treated as a backup. | Individuals, SMBs | 48% of US adults lost data; of those, only 19% could restore it (81% started over). n=1,087, Researchscape, published Jan 29 2025, so \~2 years old ([Veeam consumer survey](https://www.veeam.com/blog/state-of-data-backup.html)) |
| Tool sprawl and coverage holes across VMs, K8s, DBs, SaaS, identity. | Mid-market, enterprise | 19.0% have no SaaS backup; only 63.1% back up M365; 88.7% run 2+ backup tools. Vendor-sponsored, Jun 1 2026, 200+ respondents ([Arcserve 2026](https://www.arcserve.com/resources/2026-state-of-data-resilience-report); [press release](https://www.arcserve.com/press-releases/new-arcserve-market-research-65-of-organizations-overestimate-ransomware-recovery-readiness)) |

For individuals the pain is simpler: no backup, a single copy on a synced drive (sync propagates deletion and encryption), and no idea how to restore. For engineers using OSS tools, the pain is the glue: scheduling, alerting on missed runs, retention pruning, periodic `check`, and secret management are all DIY scripts.

Widely quoted figures like "50% of restores fail" or "93% of firms go bankrupt after 10 days of data loss" trace back to old, vendor-sourced or untraceable studies; treat them as folklore, not data ([BetaNews](https://betanews.com/2015/12/09/myths-and-facts-about-backup-restore-and-disaster-recovery/); [InformationWeek](https://www.informationweek.com/it-leadership/do-most-restores-really-fail-)).

## 2. The landscape

The commercial market is a consolidated four-horse race (Veeam, Cohesity, Commvault, Rubrik) pivoting from "backup" to "cyber resilience + AI data security"; OSS is strong on the engine (dedup, encryption, integrity checks) and weak on everything around it.

### Commercial

Gartner's 2026 Magic Quadrant for Backup and Data Protection Platforms (published Jun 29 2026) evaluated 11 vendors; Cohesity, Commvault, Rubrik and Veeam sit close together with Veeam slightly ahead. Blocks & Files does not call Druva or Dell Leaders: Druva ranks fifth (and calls itself a Leader), Dell sits near the Leader/Challenger border. Unitrends dropped out ([Blocks & Files](https://www.blocksandfiles.com/data-protection/2026/07/03/veeam-leads-2026-gartner-backup-mq-by-a-whisker/5266085)).

| Vendor | Position | Recent moves | Where it wins |
| --- | --- | --- | --- |
| [Veeam](https://www.veeam.com/company/press-release/not-just-protected-but-trusted-veeam-marks-a-decade-as-a-leader-in-the-2026-gartner-magic-quadrant-for-backup-and-data-protection-platforms.html) | MQ Leader 10 yrs running; highest Ability to Execute for the 7th straight year; 550k+ customers | Bought [Securiti AI](https://www.veeam.com/news/veeam-acquires-securiti-ai.html) (DSPM) for $1.725B: announced Oct 21 2025, closed Dec 11 2025; hardened Linux appliance; Entra ID backup | VMware/Hyper-V shops, mid-market to enterprise; Kasten for K8s |
| [Cohesity](https://www.cohesity.com/cohesity-named-a-leader-in-gartner-magic-quadrant-for-data-center-backup-and-recovery-solutions/) | MQ Leader; largest by revenue after merger | Absorbed Veritas NetBackup Dec 2024: deal \~$3B, combined company valued \~$7B, 12k+ customers; Arctera took Backup Exec, InfoScale and Data Compliance ([TechCrunch](https://techcrunch.com/2024/12/10/cohesity-completes-its-merger-with-veritas-heres-how-theyll-integrate)) | Large enterprise, NetBackup estates |
| [Commvault](https://www.commvault.com/news/commvault-leader-15-time-in-2026-gartner-magic-quadrant) | MQ Leader 15 times | Commvault Cloud "Unity" platform; identity resilience; Cleanroom Recovery | Broadest workload coverage, regulated enterprise |
| [Rubrik](https://www.barchart.com/story/news/3101262/rubrik-is-named-a-leader-in-the-2026-gartner-magic-quadrant) | MQ Leader, furthest on Vision; public (RBRK) | Describes itself as a "Security and AI Operations" company | Security-led buyers, immutable-by-design appliances |
| Druva | Ranked 5th in 2026 MQ; self-described Leader | SaaS-only delivery | Cloud/SaaS-first orgs, endpoints, M365 |
| Dell PowerProtect | Near the Leader/Challenger border | Storage-direct backup to Data Domain ([Dell](https://www.dell.com/en-us/blog/empowering-innovation-with-dell-cyber-resilience)) | Dell storage estates |
| AWS Backup / Azure Backup / GCP Backup & DR | Hyperscaler-native | AWS: Vault Lock (WORM), logically air-gapped vaults, Audit Manager, restore testing | Single-cloud workloads; cheap to start, weak cross-cloud |
| Acronis, Bacula, Kaseya (Datto/Unitrends), Synology, Arcserve, HYCU, IBM, OpenText | Outside or lower in MQ | Gartner lists Acronis, Bacula, Kaseya, Synology as noteworthy outside the MQ | MSPs, SMB, NAS, niche workloads |
| SaaS backup specialists (Keepit, etc.) | Separate category | Native M365/Google/Salesforce/Entra coverage | Filling the SaaS shared-responsibility gap |

Gartner's forecasts signal where buyers are being pushed. 2025 MQ: embedded cyberthreat detection in 95% of products by 2029 (55% in 2025), and 30% of enterprises using backup copies as an analytics/AI inference source by 2029 (<5% in 2025) ([Virtualization Review](https://virtualizationreview.com/articles/2025/07/01/rubrik-veeam-among-leaders-in-changing-backup-data-protection-market.aspx)). 2026 MQ: 90% of products integrate GenAI by 2029; 70% of organisations prioritise identity-system recoverability by 2030; 70% shift cloud backup to IT operations by 2029 (from the paywalled 2026 report as relayed in vendor and trade coverage; no public primary link).

### Open source

| Tool | Scope | Model | Built-in verification | Notes |
| --- | --- | --- | --- | --- |
| [restic](https://wz-it.com/en/blog/restic-borg-kopia-backup-comparison/) | Files | Go, BSD-2; \~37.7k GitHub stars; v0.20.0 (Nov 19 2026). Target = dumb storage (S3, B2, SFTP, ...) | `restic check`, `--read-data` / `--read-data-subset` ([man](https://dyn.manpages.debian.org/testing/restic/restic-check.1.en.html)) | De facto default. Locks on repo, but `--no-lock` works for `restore`/`snapshots`, so drills can run with read-only storage credentials; no native GUI |
| [Kopia](https://wz-it.com/en/blog/restic-borg-kopia-backup-comparison/) | Files | Go, Apache-2.0; \~15.0k stars; v0.23.1 (Jun 2026); CLI + first-party GUI | `kopia snapshot verify` (metadata only by default; content needs `--verify-files-percent`), maintenance | Lock-free concurrency, server mode |
| [BorgBackup](https://techfuelhq.com/homelab/restic-vs-borg-vs-kopia-2026/) | Files | Python/C, BSD-3; stable 1.4.5 (Jul 18 2026); 2.0 still beta (b25, Sep 27 2026). 1.4 needs Borg on the server side, no object storage; Borg 2's borgstore adds sftp/rclone/S3/B2/REST | `borg check --verify-data` (decrypt + decompress everything) ([man](https://dyn.manpages.debian.org/testing/borgbackup/borg-check.1.en.html)) | Best compression; append-only repos |
| [rustic](https://rustic.cli.rs/docs/comparison-restic.html) | Files | Rust reimplementation of the restic repo format; Apache-2.0/MIT; v0.12.0 (Nov 17 2026), pre-1.0 | Same repo checks as restic | Lock-free; config profiles, append-only, cold-storage warm-up; less mature than restic |
| [borgmatic](https://torsion.org/borgmatic/) | Orchestration | YAML wrapper for Borg | Schedules `check`; `extract` dry-run and `spot` checks (closest OSS thing to restore testing); no full restore to a target | Native Healthchecks, Uptime Kuma and other monitors |
| [Backrest](https://github.com/garethgeorge/backrest) | Orchestration | Web UI for restic | Schedules `check`/`prune`; no restore tests | Healthchecks notifications; no native Uptime Kuma |
| Bacula / Bareos | Enterprise network backup | Director/storage daemon, tape-friendly | Verify jobs (catalog vs volume) | Old-school, powerful, steep |
| [Velero](https://devopsboys.com/blog/velero-vs-kasten-k10-kubernetes-backup-2026) | Kubernetes | Apache-2.0; K8s objects + PVs to object storage | Restore = only real check | PeerSpot "mindshare" favours Kasten, but it measures page engagement, varies by page, and Velero has no reviews there: weak signal ([PeerSpot](https://origin.peerspot.com/products/comparisons/veeam-kasten-for-kubernetes_vs_velero)) |
| pgBackRest, Barman, WAL-G, Percona XtraBackup | Databases | Native PITR via WAL/binlog | Page checksums, `verify` commands | DB-consistent backups that file tools can't give you |
| Proxmox Backup Server, UrBackup, Duplicati | Homelab / SMB | Appliance-style or GUI | Scheduled verify jobs (PBS) | Good UX, limited enterprise reach |

The OSS pattern: engines are excellent and largely commoditised; scheduling, alerting, retention governance, restore testing and audit evidence are bolted on via wrappers, cron and Healthchecks.

## 3. How backup verification works

Verification is a ladder: each rung proves something the rung below cannot, and most organisations stop at rung 1 or 2. A backup can pass every checksum and still be useless (crash-inconsistent DB, already-encrypted files, missing dependency, stale dump).

1. **Job status.** Exit code / "success" in the console. Proves bytes moved. Proves nothing about restorability; this is the "green dashboard" in section 1.
2. **Storage-level checksums.** Per-segment CRC, object-store checksums/ETags. Catches bit rot and truncated uploads. Borg's repository check reads every object and checks size + CRC ([borg check](https://dyn.manpages.debian.org/testing/borgbackup/borg-check.1.en.html)).
3. **Structural consistency.** Index ↔ data agreement; every chunk referenced by every snapshot exists. Default `restic check` verifies snapshots, trees and pack files ([restic check](https://dyn.manpages.debian.org/testing/restic/restic-check.1.en.html)).
4. **Full cryptographic read.** Download, decrypt, decompress and re-hash every chunk: `restic check --read-data`, `borg check --verify-data`, `kopia snapshot verify --verify-files-percent=100` (without the flag Kopia checks metadata only). Strong, but slow and egress-expensive on cloud storage; the practical pattern is `--read-data-subset` rotating through the repo over a month.
5. **Restore test.** Actually restore (sample files or whole datasets) to scratch and compare. Comparing against live source hashes doesn't work: the source has changed since the backup. Use hash manifests for static files and canary files written just before each backup (timestamp inside), then assert canary-to-snapshot lag; that catches "backup ran but captured yesterday's stale dump", the classic silent failure. This is what ISO 27001 auditors want to see evidence of ([Watchdog](https://watchdogsecurity.io/iso-27001/information-backup)).
6. **Recoverability (boot) test.** Run the workload from the backup in isolation. Veeam SureBackup starts VMs read-only inside an isolated "virtual lab" with their dependent app group, runs heartbeat/ping/application tests, then discards changes ([Veeam docs](https://helpcenter.veeam.com/docs/backup/hyperv/surebackup_hiw.html?ver=110)). AWS Backup restore testing (GA Nov 27 2023) schedules restores, measures duration, hands the restored resource to your own Lambda validator, which reports `FAILED`, `SUCCESSFUL`, `TIMED_OUT` or `VALIDATING` via `PutRestoreValidationResult`, then deletes it ([AWS docs](https://docs.aws.amazon.com/aws-backup/latest/devguide/restore-testing-validation.html)).
7. **Application-level validation + measured RTO.** DB opens, queries return expected row counts, the app passes smoke tests, and restore time is compared to the business RTO. Only a full restore can claim RTO; a sampled restore gives throughput, so record scope (full vs partial) alongside time. Almost always custom scripts.
8. **Cleanliness.** Malware/YARA scans and anomaly detection on backup content to pick a clean restore point. SureBackup can scan with AV plus YARA rules before booting, and also has a "backup verification and content scan only" mode with no virtual lab; a detection marks that restore point and later ones Infected ([Veeam docs](https://helpcenter.veeam.com/docs/vbr/userguide/surebackup_hiw_hv.html)). This is the rung ransomware made mandatory.

Two checks sit beside the ladder rather than on it:

- **Tamper-resistance:** is the copy actually immutable? S3 Object Lock, AWS Backup Vault Lock, Azure immutable vaults, Borg append-only repos. Verify the lock config, not just its existence.
- **Coverage:** is every asset in a policy at all? AWS Backup Audit Manager evaluates controls such as resources protected by a backup plan, minimum frequency/retention, cross-account/cross-region copy, Vault Lock, vault prevents manual deletion, recovery points encrypted, last recovery point created, restore time meets target, and resources in a logically air-gapped vault ([AWS](https://docs.aws.amazon.com/prescriptive-guidance/latest/security-best-practices/audit.html)). Outside a single cloud, only commercial posture tools attempt it (Eon, Continuity StorageGuard, Bocada reporting), and none prove restores.

The industry shorthand for "climb the ladder" is the "0" in **3-2-1-1-0**: 3 copies, 2 media, 1 offsite, 1 immutable/air-gapped, 0 errors on verified recovery. It is a Veeam-popularised convention, not a formal standard ([Veeam](https://www.veeam.com/blog/what-is-3-2-1-backup-rule.html); [Scality](https://www.artesca.scality.com/en/glossary/3-2-1-1-0-backup-rule)).

## 4. Standards and lifecycle tooling

There is no single "backup lifecycle management" standard. There is a stack of control frameworks, storage-security guidance and sector regulations that each require the same loop: policy → backup → protect → test → retain → expire → prove. Most say "test regularly"; only CIS (IG2/IG3) and the HIPAA proposal put a number on restore testing, and DORA puts one on plan testing.

| Source | Type | What it demands | Test cadence |
| --- | --- | --- | --- |
| [ISO/IEC 27001:2022 A.8.13](https://hightable.io/iso-27001-annex-a-8-13-information-backup) | Certifiable control | Backups of information, software and systems, maintained and regularly tested against a topic-specific backup policy | "Regularly"; auditors want restore-test tickets as evidence |
| [NIST SP 800-53 CP-9](https://www.upguard.com/compliance/nist-sp-800-53/cp/cp-9) (+ CP-9(1) testing) | US federal control catalogue | Back up user data, system software and docs at defined intervals; protect backups; test for reliability and integrity | Org-defined |
| NIST CSF 2.0 PR.DS-11 | Framework outcome | Backups created, protected, maintained and tested | Unspecified |
| [CIS Controls v8 – Control 11](https://cas8.docs.cisecurity.org/en/latest/source/Controls11/) | Prescriptive safeguards | 11.1 recovery process, 11.2 automated backups (weekly or more), 11.3 protect recovery data, 11.4 isolated instance, 11.5 test recovery | 11.5 (IG2/IG3 only, not IG1): sampled restore at least quarterly, or the safeguard scores 0 ([CIS 11.5](https://controls-assessment-specification.readthedocs.io/en/latest/control-11/control-11.5.html)). v8.1 keeps the cadences |
| [NIST SP 800-209](https://csrc.nist.gov/pubs/sp/800/209/r1/ipd) | Storage-security guidance | Data protection, isolation, restoration assurance, encryption for storage infra. r1 initial public draft Jul 22 2026 (comments closed Sep 8 2026) consolidates 9 control families into 7; still a draft | n/a |
| ISO/IEC 27040 | Storage-security standard | Storage and backup security techniques; the closest thing to a storage-lifecycle ISO | n/a |
| [EU DORA Art. 11–12](https://www.springlex.eu/en/packages/dora/dora-regulation/article-12/) | Regulation (EU finance) | Art. 12: documented backup policy with scope and minimum frequency by criticality; 12(2) periodic testing of backup and restoration procedures; 12(3) restore onto segregated systems | Art. 11(6)(a): continuity and response/recovery plans tested at least yearly, including cyberattack scenarios ([Elastio](https://elastio.com/blog/elastio/doracompliance)). Art. 12 itself: periodic, no interval |
| [HIPAA Security Rule NPRM](https://www.reedsmith.com/articles/industry-compliance-stringent-proposed-hipaa-security-rule/) (90 FR 898, Jan 6 2025) | Proposed US rule (health) | Proposed §164.312(i): ePHI backups no older than 48h, real-time backup failure alerts. §164.308(a)(13)(ii)(D): restore critical systems within 72h | Test restores monthly (§164.312(i)); system backup tests every 6 months (§164.312(j)); contingency plan test every 12 months. Still proposed as of Dec 2026; Unified Agenda targets a final rule in July 2027 ([Alston & Bird](https://www.alston.com/en/insights/publications/2026/07/hhs-delays-hipaa-security-rule-2027); [Compliancy Group](https://compliancy-group.com/proposed-hipaa-security-rule-update-2026/)) |
| NIS2 Art. 21 + Implementing Reg. (EU) 2024/2690 | Regulation (EU) | Backup management as a required measure; the implementing regulation's Annex (4.2.3, 4.2.6) spells out backup and testing measures | "Regular" / "periodic", no interval |
| PCI DSS v4.0.1 | Industry standard (payments) | 12.10.2 incident response plan tested; 9.4.1.2 offline backup locations reviewed | 12-monthly for both; no restore-test cadence |
| SEC 17a-4 | Sector reg (US broker-dealers) | WORM or audit-trail retention for records | n/a |
| 3-2-1-1-0, GFS retention | Industry conventions | Copy topology and immutability; grandfather-father-son daily/weekly/monthly retention tiers | "0 errors" implies continuous |

### Does convenient lifecycle tooling exist?

Mostly inside walled gardens, with a closed cross-vendor layer on top.

- **Hyperscaler-native is the most complete.** AWS Backup covers policy (backup plans via Organizations), immutability (Vault Lock, logically air-gapped vaults), verification (restore testing) and evidence (Audit Manager controls for coverage, frequency, retention, encryption, deletion protection, copies, restore time; daily reports) ([AWS](https://docs.aws.amazon.com/aws-backup/latest/devguide/aws-backup-audit-manager.html)). It stops at the edge of AWS.
- **Enterprise suites** (Veeam, Commvault, Rubrik, Cohesity) bundle SLA/retention policies, immutability, recovery testing and compliance reports for the workloads they back up. Lifecycle is tied to the vendor's catalogue; switching vendors means losing history.
- **Cross-vendor commercial tools exist but are closed.** Cristie and Elastio run restore/recovery checks across vendors; Bocada reports across 25–40+ products; Continuity StorageGuard and Eon do posture and policy-ish checks; Index Engines CyberSense scans content. None publish an open evidence format.
- **OSS has engines, not lifecycle.** restic/Borg/Kopia handle retention (`forget --keep-*`, `prune`) and integrity checks; borgmatic and Backrest add scheduling, DB dumps and monitor pings, and borgmatic adds `spot` checks. Single-tool restore testers exist (pgbackrest_auto, restickler, PBS restore-test scripts, a Velero operator). Nobody ships cross-engine policy-as-code with restore-test scheduling, app-level assertions and signed audit evidence.
- **GRC/compliance platforms** check that backups are *configured* via cloud APIs; they do not prove restorability.

Still missing: an open, vendor-neutral way to express "asset X must have RPO ≤ 4h, 1 immutable copy, a restore test every 30 days, 7-year retention" and continuously prove it with evidence any auditor can verify.

## 5. Gaps and opportunities

The white space is not another backup engine, and it is not "restore testing" either: that is a crowded, mature category. It is *open recovery evidence*: a machine-verifiable format several tools emit, driven by declarative restore-test policy run like CI across commodity OSS engines.

**Who already does restore testing.** Single-platform: Veeam SureBackup and Recovery Orchestrator, AWS Backup restore testing, Unitrends Recovery Assurance, Datto screenshot verification, Acronis validation, N-able Cove Recovery Testing, Zerto, Rubrik Cyber Recovery simulation, Cohesity RecoveryAgent, Commvault Cleanroom Recovery. Cross-vendor: Cristie Continuous Recovery Assurance (clean-room restores from Rubrik, Cohesity, Dell, IBM; [Blocks & Files](https://www.blocksandfiles.com/data-protection/2025/07/02/cristie-verifies-backup-recoverability-in-clean-room-for-major-platforms/1607504)); Elastio (AWS Backup, Veeam, Azure), which published a "recovery attestation" framework in Jul 2026 with no schema or signing. OSS, single-tool: [pgbackrest_auto](https://github.com/vitabaks/pgbackrest_auto), restickler (restic wrapper with restore tests), PBS restore-test tools, Kymaros (Velero restore-testing operator; repo unconfirmed).

**Who already does evidence.** Cloud-PBS ships signed PDF reports. Two individual IETF drafts touch the idea: [draft-nikolaichuk-scitt-continuity-receipts](https://datatracker.ietf.org/doc/draft-nikolaichuk-scitt-continuity-receipts/) (-01, Sep 2026, with a patent disclosure) and [draft-reilly-resilience-protocol](https://datatracker.ietf.org/doc/draft-reilly-resilience-protocol/). No in-toto/SLSA predicate for restores exists.

| Opportunity | Why it's open | Who pays | Risk |
| --- | --- | --- | --- |
| **Restore CI**: scheduled random restores from OSS backends (restic, Kopia, Borg, pgBackRest, Velero) with user-defined assertions (SQL, HTTP probes, file hashes, canaries) and measured restore time | Commercial cross-vendor (Cristie, Elastio) targets enterprise suites, not OSS engines; OSS has only single-tool scripts. Not open in general, open for OSS-native, policy-driven, CI-style | Platform/SRE teams on OSS engines; MSPs | Each backend adapter is real work; crowded commercial neighbours |
| **Backup policy-as-code + evidence**: declare per-asset SLOs (RPO, copies, immutability, test interval, retention), reconcile against live inventory, emit audit packs mapped to ISO 8.13, CIS 11.5, DORA 11/12 | AWS Audit Manager does it inside AWS; Eon and Bocada do it partially across vendors, closed. GRC tools check config, not restorability | Regulated mid-market (fintech under DORA, health if the HIPAA rule lands in 2027) | Sales cycle runs through compliance, not engineering |
| **Signed restore attestations**: an in-toto predicate for restores ("snapshot S restored and passed assertions A at time T, signed by runner R"), SCITT-compatible later | No open, signed format yet; early IETF drafts and Elastio's unsigned framework mean the window is open but closing | Auditors, cyber insurers, boards | Needs adoption by more than one tool; a competing draft may win first. Speed matters |
| **Clean-point detection for OSS repos**: content-addressed repos make cross-snapshot entropy and churn analysis cheap; flag the snapshot where encryption started | Commercial suites sell this; OSS users have zero tooling | Self-hosters, SMBs, MSPs on restic/Kopia | Precision; false positives on legit bulk changes |
| **Identity and SaaS-config recovery** (Entra, Okta, GitHub org settings, IaC state) | Identity tested 4x less than productivity apps (Keepit telemetry); Gartner expects 70% to prioritise identity recoverability by 2030 | Security teams | Crowding in fast from Veeam, Commvault |

### Flaws in the product thinking, and fixes

1. **A signature only proves the key holder said it.** If the signing key sits on the drill host, whoever owns that host can forge passes. Keep keys off the backup host, hash-chain every run per asset so deleting a failed run is detectable, and anchor the chain head externally (later: Sigstore/Rekor or a SCITT transparency log).
2. **The drill runner is a new path into backups**, and backups are target #1. It must use read-only storage credentials; restic `--no-lock` makes that possible for `restore` and `snapshots`.
3. **"Diff against source hashes" has no reference**: source data has changed since the backup. Use canary files written just before each backup (timestamp inside) and assert canary-to-snapshot lag; add hash manifests for static files.
4. **Sampled restore time is not RTO.** Record restore scope (full vs partial) and throughput; only full restores can claim RTO.
5. **Finding a broken backup proves pain, not willingness to pay.** The test needs an adopt/pay signal (below).
6. **Random snapshot choice must be reproducible.** Record the seed so an auditor can check you didn't cherry-pick.
7. **"Cross-vendor" alone doesn't differentiate.** Cristie and Elastio already sell it to enterprise; lead with the open evidence format plus OSS coverage.

**Don't build:** another restic/Borg GUI (Backrest and Kopia own it), another dedup engine (commoditised), a head-on VMware backup suite (Veeam's home turf), or a closed cross-vendor restore-testing product (Cristie, Elastio).

**Smallest test against reality:** a restore runner for restic + Postgres that weekly restores the latest and a seeded-random snapshot with read-only credentials, runs canary, hash and SQL assertions, writes Prometheus metrics and a signed, hash-chained attestation. Hand it to 5 SRE teams. Pain signal: at least 1 finds a broken, stale or slow-to-restore backup in month one. Product signal: at least 2 keep it running in CI after month one, and at least 1 would hand the evidence to an auditor.

### Packaging: community vs enterprise

Open-core fits if the line is drawn at **evidence and estate**: the community edition proves one restore works; the enterprise edition proves the whole estate is recoverable to an auditor.

|  | Community (platform/SRE) | Enterprise (backup admins) |
| --- | --- | --- |
| Core job | Restore CI: random restore, assertions, measured restore time | Same engine, run across the whole estate |
| Backends | OSS: restic, Kopia, Borg, pgBackRest, WAL-G, Velero | + Veeam, Commvault, Rubrik, Cohesity, AWS/Azure Backup APIs |
| Sandboxes | Scratch dirs, containers, K8s namespaces | + VMware/Hyper-V isolated labs, cloud accounts, network fencing |
| Policy | Per-asset TOML | Estate-wide policy-as-code reconciled against inventory (CMDB, cloud, SaaS) |
| Evidence | Prometheus metrics, signed hash-chained in-toto attestation per run | Audit packs mapped to ISO 8.13, CIS 11.5, DORA 11/12, HIPAA; evidence retention; transparency-log anchoring |
| Security | Single user, read-only storage creds | RBAC, SSO, separation of duties, keys in KMS/HSM, multi-tenant for MSPs |
| Extras | n/a | Clean-point detection, identity/SaaS recovery tests, RTO trend reporting |

Open format, paid aggregation: publish the restore-attestation format openly so community adoption makes it the default, and charge for collecting, mapping and keeping it across the estate.

The risk: these are different people. Platform teams adopting the free tier rarely turn into backup-admin purchases in the same company, because the backup admin's budget and approval run through the CISO and compliance. Plan two motions: bottom-up for community, top-down for enterprise. Cristie and Elastio already sell cross-vendor recovery assurance to enterprise, and Veeam shops already have SureBackup, so the enterprise pitch leads with the open, verifiable evidence format plus OSS coverage, not "cross-vendor" alone.

**Second leg of the test:** show 3 enterprise backup admins a mocked audit pack (Veeam + AWS Backup + a restic repo, mapped to DORA Art. 11/12) built on the open format, and ask how it compares with what Cristie or Elastio give them. If 2 of 3 say their CISO would pay for it, the enterprise tier is real.

## 6. Product decision

We build **`backdrill`** (Rust, Apache-2.0) in this repo: a restore-drill runner. restic is the first backend, behind a trait so Kopia, Borg and pgBackRest follow.

- **Policy:** TOML per asset: RPO, RTO, test interval, control mapping.
- **Drill:** picks the latest plus a seeded-random snapshot (seed recorded), restores with read-only storage credentials into a 0700 scratch dir, and measures restore time.
- **Checks:** exists, sha256, size, canary lag, entropy ransomware heuristic, command, ephemeral Postgres with SQL assertions.
- **Evidence:** Prometheus textfile metrics, plus an in-toto Statement v1 in a DSSE envelope signed with Ed25519, hash-chained per asset.
- **`backdrill status`** fails when an asset has no passing drill inside its test interval, when its latest drill failed, or when its evidence chain does not verify. **`backdrill report`** renders an audit summary mapped to ISO 27001 A.8.13, CIS 11.5, DORA Art. 11/12, NIST CP-9(1).
- **Out of scope for v0.1:** VM boot tests, container sandboxes, non-restic backends, transparency-log anchoring.
