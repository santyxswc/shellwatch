# @file render.py
# @brief Makes an animated picture of a recording of the demo: the attacker on the left, the sensor on the right.
#        The text is that of the recording. Only line breaks and colours are added.
# @author Santiago Caicedo
#
# Usage: render.py recording.json picture.svg

import html
import json
import re
import sys

COLUMNS = {"attacker": 48, "sensor": 82}
TITLES = {"attacker": "the attacker", "sensor": "the machine under attack"}
CHAR, LINE, TOP, PAD, GAP = 7.25, 19, 58, 16, 14
HOLD = 9.0  # seconds that the last frame stays


def lines_of(recording: list[dict], pane: str) -> list[tuple[float, str]]:
    """Return the lines of a terminal, each with the time of its first character."""
    lines: list[tuple[float, str]] = []
    at, line = 0.0, ""
    for piece in recording:
        if piece["pane"] != pane:
            continue
        for part in piece["text"].splitlines(True):
            if not line.strip():
                at = piece["at"]
            # What is typed after a prompt comes later than the prompt.
            elif line.endswith("$ "):
                lines.append((at, line))
                at, line = piece["at"], "\0" + " " * len(line)
            line += part.rstrip("\n")
            if part.endswith("\n"):
                lines.append((at, line))
                line = ""
    if line.strip():
        lines.append((at, line))
    return lines


def wrap(line: str, width: int) -> list[str]:
    """Break a line at its spaces, with the rest indented."""
    rows, row = [], ""
    for word in re.findall(r"\S+\s*", line):
        if row and len(row) + len(word.rstrip()) > width:
            rows.append(row.rstrip())
            row = "  "
        row += word
        while len(row.rstrip()) > width:
            rows.append(row[:width])
            row = "  " + row[width:]
    return [*rows, row.rstrip()]


def colour(row: str) -> str:
    """Return a row as markup, with what matters in it marked."""
    if row.startswith("#"):
        return f'<tspan class="c">{html.escape(row)}</tspan>'
    marked = html.escape(row, quote=False)
    marked = re.sub(r"(severity=critical)", r'<tspan class="r">\1</tspan>', marked)
    return re.sub(r"\b(rule|name|peer|lineage|why)=", r'<tspan class="k">\1=</tspan>', marked)


def main() -> None:
    """Read the recording and write the picture."""
    source, target = sys.argv[1:]
    with open(source, encoding="utf-8") as file:
        recording = json.load(file)
    total = recording[-1]["at"] + HOLD
    body, styles, times = [], [], {}
    left, tallest = PAD, 0
    for pane, columns in COLUMNS.items():
        width = columns * CHAR + 2 * PAD
        rows = 0
        texts = []
        for at, line in lines_of(recording, pane):
            typed = line.startswith("\0")
            pieces = [line[1:]] if typed else wrap(line, columns)
            if typed:
                rows -= 1
            name = times.setdefault(at, f"t{len(times)}")
            for piece in pieces:
                y = TOP + 26 + rows * LINE
                texts.append(f'<text class="{name}" x="{left + PAD:.1f}" y="{y}">{colour(piece)}</text>')
                rows += 1
        body.append((left, width, TITLES[pane], texts))
        left += width + GAP
        tallest = max(tallest, rows)
    height = TOP + 26 + tallest * LINE + PAD
    for at, name in times.items():
        begin = 100 * at / total
        if begin > 0:
            styles.append(f"@keyframes {name}{{0%,{begin:.2f}%{{opacity:0}}{begin + 0.01:.2f}%,100%{{opacity:1}}}}"
                          f".{name}{{animation:{name} {total:.1f}s infinite}}")
    out = [
        "<!-- Made by test/demo/render.py from test/demo/recording.json. -->",
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {left - GAP + PAD:.0f} {height + PAD}" role="img">',
        "<title>A reverse shell on the left, and the alert of shellwatch on the right</title>",
        "<style>text{font:12px ui-monospace,SFMono-Regular,Menlo,Consolas,'DejaVu Sans Mono',monospace;fill:#d6deeb;"
        "white-space:pre}.h{fill:#8b98a9}.c{fill:#8b98a9}.k{fill:#7fdbca}.r{fill:#ff6b6b;font-weight:bold}",
        *styles,
        "@media (prefers-reduced-motion:reduce){text{animation:none!important}}</style>",
        '<rect width="100%" height="100%" rx="10" fill="#0b1220"/>',
    ]
    for x, width, title, texts in body:
        out.append(f'<rect x="{x:.1f}" y="{PAD}" width="{width:.1f}" height="{height - PAD}" rx="8" fill="#111b2e"/>')
        out.append(f'<text class="h" x="{x + PAD:.1f}" y="{PAD + 25}">{title}</text>')
        out.extend(texts)
    out.append("</svg>")
    with open(target, "w", encoding="utf-8") as file:
        file.write("\n".join(out) + "\n")


main()
