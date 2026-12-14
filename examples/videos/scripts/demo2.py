import os
import pathlib
WORK = pathlib.Path(os.environ.get("DEMO_WORK", "work")).resolve()
CLEAN = (WORK / "d2" / "clean.id").read_text().strip()
DEMO = {
    "name": "02-ransomware-clean-point",
    "steps": [
        {"say": "Ransomware hit this file server at some point. The repository holds six nightly snapshots. Which one is safe to restore?",
         "cmd": "restic snapshots --compact", "wait": 8},
        {"say": "cleanpoint compares each snapshot with the one before, and restores a sample of changed files to measure their content.",
         "cmd": "backdrill cleanpoint -c backdrill.toml --asset share 2>/dev/null", "wait": 15},
        {"say": "On Dec 13: the same ransom note in three folders, 36 files renamed to .locked, and readable text turned into random bytes.",
         "wait": 9},
        {"say": "So the clean point is the Dec 12 snapshot. Everything from Dec 13 on is tainted, even the calm-looking Dec 14 one.",
         "wait": 8},
        {"say": "Sign the finding for the incident record. Anyone with the public key can verify it later.",
         "cmd": "backdrill cleanpoint -c backdrill.toml --asset share --sign cleanpoint.dsse.json >/dev/null 2>&1; backdrill verify --pubkey runner.pub cleanpoint.dsse.json",
         "wait": 15},
        {"say": "Before restoring, drill the clean point itself: restore it, run the checks, and record signed evidence.",
         "cmd": f"backdrill run -c backdrill.toml --asset share --snapshot {CLEAN}", "wait": 9},
        {"say": "The drill is in the signed ledger, but a pinned drill never counts towards compliance: today's backups are still unproven.",
         "cmd": "backdrill status -c backdrill.toml", "wait": 9},
        {"say": "backdrill cleanpoint: find the last good backup before an attack, and prove it restores.", "wait": 3},
    ],
}
