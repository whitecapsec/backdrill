# Demo recovery-evidence pack

[`sample-report.md`](sample-report.md) is what `backdrill report` produced
from **real restic repositories and real drills**, built by
[`run-demo.sh`](run-demo.sh). Three assets, three outcomes, all mapped to
DORA Art. 11/12, CIS 11.5, ISO 27001 A.8.13 and NIST CP-9(1):

| Asset | What happened | What the drill caught |
| --- | --- | --- |
| `orders-db` | Healthy backups | Passes every check |
| `payments-files` | Ransomware encrypted the files, then the nightly backup ran and reported success | `entropy`: 12 of 12 restored files look encrypted |
| `hr-share` | The export step failed silently, so the backup copied two-day-old data | `canary`: data is 2 days older than the snapshot |

In all three cases the backup job itself exited 0. A "job succeeded"
dashboard would be green for all of them.

Reproduce it (needs `restic` and `backdrill` on PATH):

```bash
examples/demo/run-demo.sh /tmp/backdrill-demo
```

The script also runs `doctor`, `run` and `verify --anchors`, so you can see
the whole flow. In the committed sample, the temporary working directory was
replaced with `/srv/demo` and the host name with `drill-01`; nothing else
was edited.

This pack shows restic only. The research's enterprise test calls for a
mixed estate (e.g. Veeam + AWS Backup + restic); those backends do not exist
yet, so any such pack would have to be a mock-up.
