"""Draws the pictures in the README: which parts are in which language, and how fast it is.

    python scripts/charts.py languages <folder>    counts the code (the build does this on each push)
    python scripts/charts.py speed docs            after changing the measurements below
"""

import re
import sys
from html import escape
from math import ceil
from pathlib import Path

TOP = Path(__file__).resolve().parents[1]
WIDTH = 830
FONT = "-apple-system, BlinkMacSystemFont, 'Segoe UI', 'Noto Sans', Helvetica, Arial, sans-serif"

# The backgrounds are those of GitHub. The three languages can also be told apart by people who
# are colour-blind, in both.
THEMES = {
    "light": {
        "text": "#1f2328", "quiet": "#59636e", "line": "#d1d9e0", "other": "#afb8c1",
        "Rust": "#f47230", "Java": "#257de0", "C++": "#00b894",
    },
    "dark": {
        "text": "#f0f6fc", "quiet": "#9198a1", "line": "#3d444d", "other": "#656c76",
        "Rust": "#e76624", "Java": "#338ced", "C++": "#00a888",
    },
}  # fmt: skip

# The modules of Ghidra 12.2 that are in the packages. Lines that are not empty, without tests. The Java
# includes Ghidra's own windows, which RustGhidra never opens.
ENGINE = [("Loading, analysis, file formats", "Java", 1_788_371), ("Decompiler", "C++", 173_433)]

# Seconds, measured on December 29, 2026 on Windows 11 with 12 cores, on a 240 MB program with 4,817
# functions. First Ghidra 12.2 as it comes, with 8 GB of memory, then ours. Import and analysis are
# the average of two rounds. For all functions, 8 at a time, Ghidra had its usual limit of 30 seconds
# for each. Single functions had 300 seconds. Ghidra did the last two at the same time, on idle cores.
SPEED = [
    ("The whole program", [
        ("Import", 17.6, "", 6.0),
        ("Analysis", 131.4, "", 80.8),
        ("Decompiling all 4,817 functions", 45.2, "45 s, but 6 have no code", 51.1),
    ]),
    ("Decompiling a single large function", [
        ("15 KB", 7.4, "", 2.6),
        ("67 KB", 162, "fails after 162 s", 4.4),
        ("74 KB", 300, "not done after 300 s", 16.1),
    ]),
]  # fmt: skip


class Picture:
    def __init__(self, title: str) -> None:
        self.title = title
        self.parts: list[str] = []

    def text(self, x: float, y: float, words: str, size: int = 12, **more: str) -> None:
        kind = {"fill": "quiet", "weight": "400", "anchor": "start"} | more
        self.parts.append(
            f'<text x="{x:g}" y="{y:g}" font-size="{size}" font-weight="{kind["weight"]}" '
            f'text-anchor="{kind["anchor"]}" fill="{{{kind["fill"]}}}">{escape(words)}</text>'
        )

    def box(self, x: float, y: float, size: float, color: str) -> None:
        self.parts.append(
            f'<rect x="{x:g}" y="{y:g}" width="{size}" height="{size}" rx="2" fill="{{{color}}}"/>'
        )

    def bar(self, x: float, y: float, width: float, height: float, color: str) -> None:
        """Square where it starts and round where it ends."""
        width = max(width, 2)
        r = min(4, width / 2)
        self.parts.append(
            f'<path d="M{x:g} {y:g}h{width - r:g}a{r:g} {r:g} 0 0 1 {r:g} {r:g}v{height - 2 * r:g}'
            f'a{r:g} {r:g} 0 0 1 -{r:g} {r:g}h-{width - r:g}z" fill="{{{color}}}"/>'
        )

    def save(self, folder: Path, name: str, height: float) -> None:
        folder.mkdir(parents=True, exist_ok=True)
        for theme, colors in THEMES.items():
            body = "\n".join(self.parts)
            for color, value in colors.items():
                body = body.replace(f"{{{color}}}", value)
            (folder / f"{name}-{theme}.svg").write_text(
                f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {WIDTH} {height:g}" '
                f'width="{WIDTH}" height="{height:g}" role="img" font-family="{FONT}">\n'
                f"<title>{escape(self.title)}</title>\n{body}\n</svg>\n",
                encoding="utf-8",
                newline="\n",
            )


def count(lines: list[str]) -> int:
    return sum(1 for line in lines if line.strip())


def code_in(folder: str, *endings: str) -> int:
    files = [f for f in (TOP / folder).rglob("*") if f.suffix in endings]
    return sum(count(file.read_text(encoding="utf-8").splitlines()) for file in files)


def patched_lines() -> int:
    """What our patches add to the C++ of the decompiler."""
    total, wanted = 0, False
    for patch in (TOP / "decompiler").glob("*.patch"):
        for line in patch.read_text(encoding="utf-8").splitlines():
            if line.startswith("+++ "):
                wanted = line.endswith((".cc", ".hh"))
            elif wanted and line.startswith("+"):
                total += count([line[1:]])
    return total


def grid(picture: Picture, y: float, parts: list[tuple[str, str, int]], lines: int) -> None:
    """Squares in columns of seven, like the contributions on a GitHub profile."""
    size, step, x = 11, 14, 0.0
    for name, language, total in parts:
        squares = max(1, ceil(total / lines))
        picture.text(x, y, name, 12, fill="text")
        picture.text(x, y + 16, f"{total:,}" if total < 100_000 else f"{total / 1e6:.2f} million")
        for square in range(squares):
            picture.box(x + square // 7 * step, y + 26 + square % 7 * step, size, language)
        x += max(ceil(squares / 7) * step, 6.4 * len(name)) + 16


def languages(folder: Path) -> None:
    ours = [
        ("Window", "Rust", code_in("crates/app", ".rs") + code_in("crates/updater", ".rs")),
        ("Debugger", "Rust", code_in("crates/debugger", ".rs")),
        ("Agent server", "Rust", code_in("crates/mcp", ".rs")),
        ("Engine link", "Rust", code_in("crates/engine", ".rs")),
        ("Bridge to the engine", "Java", code_in("bridge", ".java")),
        ("Decompiler", "C++", code_in("decompiler", ".cc", ".hh") + patched_lines()),
    ]
    total = sum(lines for _, _, lines in ours)
    share = {
        name: round(100 * sum(n for _, language, n in ours if language == name) / total)
        for name in ["Rust", "Java", "C++"]
    }
    says = ", ".join(f"{name} {percent}%" for name, percent in share.items())
    picture = Picture(f"The code of RustGhidra by language: {says}")
    picture.text(0, 16, "Written for RustGhidra", 15, fill="text", weight="600")
    picture.text(0, 36, f"{total:,} lines of code. One square is 50 lines.")
    x = WIDTH - 236
    for name, percent in share.items():
        picture.box(x, 6, 11, name)
        picture.text(x + 17, 16, f"{name} {percent}%", 12, fill="text")
        x += 84
    grid(picture, 66, ours, 50)
    picture.text(0, 232, "Ghidra's engine, which works behind it", 15, fill="text", weight="600")
    picture.text(0, 252, f"{sum(n for *_, n in ENGINE) / 1e6:.2f} million lines. One square is 10,000 lines.")
    grid(picture, 282, ENGINE, 10_000)
    picture.save(folder, "languages", 410)
    print(says)


def seconds(value: float) -> str:
    return f"{value:.0f} s" if value >= 20 else f"{value:.1f} s"


def speed(folder: Path) -> None:
    picture = Picture("Seconds that Ghidra 12.2 and RustGhidra take for the same work")
    picture.text(0, 16, "Seconds, shorter is better", 15, fill="text", weight="600")
    x = WIDTH - 216
    for name, color in [("Ghidra 12.2", "other"), ("RustGhidra", "Rust")]:
        picture.box(x, 6, 11, color)
        picture.text(x + 17, 16, name, 12, fill="text")
        x += 112
    left, thick, y = 250, 12, 34.0
    scale = (WIDTH - left - 140) / max(row[1] for _, rows in SPEED for row in rows)
    for heading, rows in SPEED:
        y += 22
        picture.text(0, y, heading, 12, weight="600")
        picture.parts.append(
            f'<line x1="0" x2="{WIDTH}" y1="{y + 8:g}" y2="{y + 8:g}" stroke="{{line}}"/>'
        )
        y += 20
        for name, before, note, after in rows:
            picture.text(0, y + thick + 5, name, 13, fill="text")
            for value, says, color in [(before, note, "other"), (after, "", "Rust")]:
                picture.bar(left, y, scale * value, thick, color)
                says = says or seconds(value)
                picture.text(left + scale * value + 8, y + thick - 2, says, 12, fill="text")
                y += thick + 2
            y += 12
    picture.save(folder, "speed", y)


def main() -> None:
    pictures = {"languages": languages, "speed": speed}
    if len(sys.argv) != 3 or sys.argv[1] not in pictures:
        sys.exit(__doc__)
    pictures[sys.argv[1]](Path(sys.argv[2]))


if __name__ == "__main__":
    main()
