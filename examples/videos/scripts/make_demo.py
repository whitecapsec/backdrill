#!/usr/bin/env python3
"""Render a scripted terminal demo with English captions.

A demo is a list of steps. Each step shows one caption while it optionally
types a command, then waits. The same list produces the VHS tape and the
SRT, so captions line up with what is on screen. The final MP4 has the
terminal on top and the captions burned into a bar underneath.

usage: make_demo.py SPEC.py WORKDIR OUTDIR
"""
import json
import pathlib
import runpy
import subprocess
import sys

TYPING = 0.045      # seconds per typed character
W, TERM_H, BAR_H = 1280, 600, 120


def srt_time(t):
    ms = int(round(t * 1000))
    h, ms = divmod(ms, 3600_000)
    m, ms = divmod(ms, 60_000)
    s, ms = divmod(ms, 1000)
    return f"{h:02}:{m:02}:{s:02},{ms:03}"


def tape_str(s):
    # VHS strings: backtick-quoted avoids escaping " and '.
    assert "`" not in s, s
    return f"`{s}`"


def build(spec, workdir, outdir):
    name = spec["name"]
    raw = outdir / f"{name}.raw.mp4"
    tape = [
        f'Output "{raw}"',
        'Set Shell "bash"',
        'Set FontFamily "Liberation Mono"',
        "Set FontSize 17",
        f"Set Width {W}",
        f"Set Height {TERM_H}",
        "Set Padding 24",
        f"Set TypingSpeed {int(TYPING * 1000)}ms",
        'Set Theme "Builtin Dark"',
        "Hide",
        f"Type {tape_str(f'export PS1={chr(39)}$ {chr(39)}; cd {workdir}; clear')}",
        "Enter",
        "Sleep 500ms",
        "Show",
    ]
    cues, t = [], 0.0
    for step in spec["steps"]:
        caption, cmd, wait = step["say"], step.get("cmd"), step["wait"]
        if step.get("clear", True) and cmd:
            tape += ["Hide", "Type `clear`", "Enter", "Sleep 300ms", "Show"]
        start = t
        if cmd:
            tape += [f"Type {tape_str(cmd)}", "Sleep 400ms", "Enter"]
            t += len(cmd) * TYPING + 0.4
        tape.append(f"Sleep {int(wait * 1000)}ms")
        t += wait
        cues.append((start, t, caption))
    tape.append("Sleep 1s")
    (outdir / f"{name}.tape").write_text("\n".join(tape) + "\n")
    subprocess.run(["vhs", str(outdir / f"{name}.tape")], check=True, cwd=workdir,
                   stdout=subprocess.DEVNULL)

    # Calibrate: scale cue times to the real recording length.
    real = float(subprocess.check_output(
        ["ffprobe", "-v", "error", "-show_entries", "format=duration", "-of", "csv=p=0", str(raw)]))
    scale = (real - 1.0) / t
    srt = []
    for i, (a, b, text) in enumerate(cues, 1):
        srt.append(f"{i}\n{srt_time(a * scale)} --> {srt_time(b * scale - 0.05)}\n{text}\n")
    srt_path = outdir / f"{name}.en.srt"
    srt_path.write_text("\n".join(srt))
    print(f"{name}: planned {t:.1f}s, recorded {real:.1f}s (scale {scale:.3f})")

    style = ("FontName=Noto Sans,FontSize=13,PrimaryColour=&H00FFFFFF,BorderStyle=1,Outline=0,Shadow=0,"
             "Alignment=2,MarginV=14,MarginL=40,MarginR=40")
    vf = (f"pad={W}:{TERM_H + BAR_H}:0:0:color=0x111111,"
          f"subtitles={srt_path}:original_size={W}x{TERM_H + BAR_H}:force_style='{style}'")
    out = outdir / f"{name}.mp4"
    subprocess.run(["ffmpeg", "-v", "error", "-y", "-i", str(raw), "-vf", vf, "-c:v", "libx264",
                    "-pix_fmt", "yuv420p", "-crf", "20", "-movflags", "+faststart", str(out)], check=True)
    raw.unlink()
    return out


if __name__ == "__main__":
    spec = runpy.run_path(sys.argv[1])["DEMO"]
    print(build(spec, pathlib.Path(sys.argv[2]).resolve(), pathlib.Path(sys.argv[3]).resolve()))
