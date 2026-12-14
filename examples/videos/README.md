# Demo videos

Short terminal recordings of backdrill v0.4 at work, with English captions
burned in. Every command on screen was run for real against the repositories
the `scripts/prep*.sh` scripts build. Each video has a matching `.en.srt`
subtitle file.

| Video | Length | Shows |
| --- | --- | --- |
| [01-restore-drills.mp4](01-restore-drills.mp4) | 1:49 | The policy, `keygen`, `doctor`, `run` (latest plus a seeded random snapshot), `status`, the Markdown audit report, independent `verify`, and an anchor catching a deleted run |
| [02-ransomware-clean-point.mp4](02-ransomware-clean-point.mp4) | 1:31 | `cleanpoint` finds the onset of a ransomware attack and the last clean snapshot, signs the finding, and drills the clean point with `run --snapshot` |
| [03-transparency-log-timestamps.mp4](03-transparency-log-timestamps.mp4) | 1:35 | Anchoring runs in a Rekor v2 transparency log with RFC 3161 timestamps, offline verification, and a backdated receipt being rejected |

## Re-recording

Each demo is a scene script (`prepN.sh`) and a caption spec (`demoN.py`).
`make_demo.py` turns the spec into a [VHS](https://github.com/charmbracelet/vhs)
tape and an SRT file from the same step list, records the terminal, then uses
ffmpeg to burn the captions into a bar below it.

Requirements: `backdrill`, `restic` and `jq` on `PATH`; `vhs` (with `ttyd`);
`ffmpeg` built with libass; the Liberation Mono and Noto Sans fonts. The
scenes write sample data under `/srv/demo` (created with `sudo` if needed),
because those paths appear in the snapshots and on screen.

```bash
cd examples/videos/scripts
export DEMO_WORK=$PWD/work          # scratch for repositories and evidence
./prep1.sh && ./make_demo.py demo1.py "$DEMO_WORK/d1" ..
./prep2.sh && ./make_demo.py demo2.py "$DEMO_WORK/d2" ..
```

Demo 3 also needs a local Rekor v2 log on port 3003 (origin `rekor-local`;
a [rekor-tiles](https://github.com/sigstore/rekor-tiles) checkout started with
its POSIX compose file) and Sigstore's
[timestamp-server](https://github.com/sigstore/timestamp-authority) on port
3004:

```bash
REKOR_TILES=/path/to/rekor-tiles ./prep3.sh && ./make_demo.py demo3.py "$DEMO_WORK/d3" ..
```

`make_demo.py` also writes the generated `.tape` next to each video.
