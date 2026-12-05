"""Replay docs/test-runs/swarm-run.txt as docs/demo.gif, a terminal scrolling the real captured output.

    python scripts/make_demo_gif.py        # needs Pillow, which the Rust crates do not use

Nothing is drawn that is not in the captured file. The first frame already shows the
run's header (name, info hash, size, seeds), so the picture reads before it moves.
"""

from __future__ import annotations

import textwrap
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parents[1]
FONT = ImageFont.truetype("C:/Windows/Fonts/consola.ttf", 15)
W, H, COLS, ROWS, LINE = 1000, 580, 112, 28, 19
BG, FG, DIM, ALERT, TITLE = (16, 21, 26), (231, 237, 243), (140, 160, 178), (255, 138, 128), (76, 194, 125)
COMMAND = "$ peerloom swarm-demo --size-mb 48 --seed 42"


def wrapped(lines: list[str]) -> list[str]:
    out: list[str] = []
    for line in lines:
        if not line.strip():
            out.append("")
            continue
        indent = len(line) - len(line.lstrip())
        out += textwrap.wrap(line, COLS, subsequent_indent=" " * (indent + 2), replace_whitespace=False) or [""]
    return out


def colour(line: str):
    if line.startswith("=="):
        return TITLE
    s = line.strip()
    if "exit 3" in s or "INCOMPLETE" in s or s.startswith("seedBad ") or " yes " in line:
        return ALERT
    if s.startswith(("seedA:", "seedB:", "seedC:", "seedBad:", "seedDrop:")):
        return DIM
    return FG


def frame(visible: list[str]) -> Image.Image:
    img = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(img)
    d.text((14, 8), COMMAND, font=FONT, fill=DIM)
    for i, line in enumerate(visible[-ROWS:]):
        d.text((14, 36 + i * LINE), line, font=FONT, fill=colour(line))
    return img


def main() -> None:
    lines = wrapped((ROOT / "docs" / "test-runs" / "swarm-run.txt").read_text(encoding="utf-8").splitlines())
    frames, durations = [], []
    first, step = 14, 3
    cuts = [first] + list(range(first + step, len(lines) + step, step))
    for n in cuts:
        n = min(n, len(lines))
        frames.append(frame(lines[:n]))
        durations.append(1100 if lines[n - 1].startswith("==") else 550)
    durations[0] = 1800
    durations[-1] = 4500
    out = ROOT / "docs" / "demo.gif"
    frames[0].save(out, save_all=True, append_images=frames[1:], duration=durations, loop=0, optimize=True)
    print(f"wrote {out} with {len(frames)} frames, {out.stat().st_size // 1024} KB")


if __name__ == "__main__":
    main()
