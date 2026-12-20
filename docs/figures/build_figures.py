#!/usr/bin/env python3
"""Build the README figure (light and dark SVG) from one description.

Run from anywhere:  python3 docs/figures/build_figures.py
The SVGs are committed; rerun this after changing the wording or layout.

Style: a plain technical flowchart in the manner of journal figures. Black and white,
1 px lines, unfilled standard shapes (terminator, decision diamond, process box),
regular-weight serif text and a "Fig. 1." caption.

Why SVG and not Mermaid: the GitHub mobile app shows Mermaid blocks as source code
and ignores theme-specific <picture> sources, so the README embeds these files with
<picture> and falls back to the light file, which carries its own white background.
"""

from __future__ import annotations

from pathlib import Path
from xml.sax.saxutils import escape

OUT = Path(__file__).resolve().parent

FONT = "'Times New Roman', Times, 'Liberation Serif', 'Nimbus Roman', serif"

THEMES = {
    "light": {"bg": "#ffffff", "ink": "#000000", "soft": "#444444"},
    "dark": {"bg": "#0d0d0d", "ink": "#ececec", "soft": "#b4b4b4"},
}

W = 640
CX = 188                 # x of the main column
SIDE_L = 380             # left edge of the right-hand outcomes
SIDE_W = 196
SW = 1                   # every line and border
FS = 15                  # body text size
LH = 18                  # line height


class Fig:
    def __init__(self, t: dict[str, str]) -> None:
        self.t = t
        self.p: list[str] = []

    def add(self, s: str) -> None:
        self.p.append(s)

    def text(self, x, y, rows, size=FS, anchor="middle", fill=None, style=""):
        fill = fill or self.t["ink"]
        rows = [rows] if isinstance(rows, str) else rows
        y0 = y - (len(rows) - 1) * LH / 2          # rows centred on y
        for i, r in enumerate(rows):
            st = f' font-style="{style}"' if style else ""
            self.add(f'<text x="{x}" y="{y0 + i * LH + size * 0.34:.1f}" font-size="{size}" '
                     f'text-anchor="{anchor}" fill="{fill}"{st}>{escape(r)}</text>')

    def shape(self, d: str, dash: str | None = None) -> None:
        da = f' stroke-dasharray="{dash}"' if dash else ""
        self.add(f'<path d="{d}" fill="none" stroke="{self.t["ink"]}" stroke-width="{SW}"{da}/>')

    def arrow(self, pts, dash=None, label=None, at=None, anchor="start"):
        d = "M " + " L ".join(f"{x} {y}" for x, y in pts)
        da = f' stroke-dasharray="{dash}"' if dash else ""
        self.add(f'<path d="{d}" fill="none" stroke="{self.t["ink"]}" stroke-width="{SW}"{da} '
                 f'marker-end="url(#a)"/>')
        if label:
            self.text(at[0], at[1], label, 13, anchor, self.t["soft"], "italic")

    # Standard flowchart symbols --------------------------------------------------------
    def terminator(self, cx, cy, w, rows):
        h = 22 + LH * len(rows)
        r = h / 2
        x0, x1, y0, y1 = cx - w / 2, cx + w / 2, cy - h / 2, cy + h / 2
        self.shape(f"M {x0 + r} {y0} H {x1 - r} A {r} {r} 0 0 1 {x1 - r} {y1} "
                   f"H {x0 + r} A {r} {r} 0 0 1 {x0 + r} {y0} Z")
        self.text(cx, cy, rows)
        return h

    def process(self, cx, cy, w, rows):
        h = 22 + LH * len(rows)
        self.shape(f"M {cx - w / 2} {cy - h / 2} h {w} v {h} h {-w} Z")
        self.text(cx, cy, rows)
        return h

    def decision(self, cx, cy, w, h, rows):
        self.shape(f"M {cx} {cy - h / 2} L {cx + w / 2} {cy} L {cx} {cy + h / 2} "
                   f"L {cx - w / 2} {cy} Z")
        self.text(cx, cy, rows)


def build(theme: str) -> str:
    t = THEMES[theme]
    f = Fig(t)
    G = 26                       # vertical gap between symbols
    DW, DH = 250, 96             # decision diamond size
    y = 34

    # Start
    h = f.terminator(CX, y + 20, 220, ["Device opens a connection"])
    y += h
    f.arrow([(CX, y), (CX, y + G)])
    y += G

    # Three inline checks, each with a "yes" exit to the right
    checks = [
        (["Domain on a", "DNS block list?"], ["Blocked by DNS", "(\u201cdoes not exist\u201d)"]),
        (["Address banned, in a", "feed or on your list?"], ["Dropped by", "the firewall"]),
        (["Suricata rule", "matches? (OPNsense)"], ["Dropped by", "Suricata"]),
    ]
    for rows, outcome in checks:
        cy = y + DH / 2
        f.decision(CX, cy, DW, DH, rows)
        f.arrow([(CX + DW / 2, cy), (SIDE_L, cy)], label="yes",
                at=((CX + DW / 2 + SIDE_L) / 2, cy - 11), anchor="middle")
        f.terminator(SIDE_L + SIDE_W / 2, cy, SIDE_W, outcome)
        y += DH
        f.arrow([(CX, y), (CX, y + G)], label="no", at=(CX + 8, y + G / 2))
        y += G

    # Allowed
    h = f.process(CX, y + 20, 250, ["Connection allowed at full speed"])
    y += h
    f.arrow([(CX, y), (CX, y + G + 14)], dash="4 3", label="copy of traffic and events",
            at=(CX + 8, y + (G + 14) / 2))
    y += G + 14

    # Background checks
    rows = ["Background checks: behaviour,", "app detection, anomaly model,",
            "file scanning (scored)"]
    h = f.process(CX, y + (22 + LH * 3) / 2, 250, rows)
    y += h
    f.arrow([(CX, y), (CX, y + G)])
    y += G

    # Zone mode
    ZW, ZH = 170, 74
    cy = y + ZH / 2
    f.decision(CX, cy, ZW, ZH, ["Zone mode?"])
    f.arrow([(CX + ZW / 2, cy), (SIDE_L, cy)], label="Enforce",
            at=((CX + ZW / 2 + SIDE_L) / 2, cy - 11), anchor="middle")
    f.terminator(SIDE_L + SIDE_W / 2, cy, SIDE_W, ["Connection cut or", "address banned"])
    y += ZH
    f.arrow([(CX, y), (CX, y + G)], label="Monitor (default)", at=(CX + 8, y + G / 2))
    y += G
    h = f.terminator(CX, y + 20, 220, ["Logged only"])
    y += h

    # Note and caption
    y += 34
    f.text(W / 2, y, "Protected addresses (the firewall, its DNS servers and gateways, "
           "marked networks) are never banned.", 13, fill=t["soft"])
    y += 30
    f.add(f'<text x="{W / 2}" y="{y}" font-size="14" text-anchor="middle" fill="{t["ink"]}">'
          'Fig. 1. How Karamazov checks a connection.</text>')
    y += 26

    height = int(y)
    head = (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{height}" '
        f'viewBox="0 0 {W} {height}" role="img" aria-labelledby="t d" '
        f'font-family="{FONT}" font-weight="400">'
        '<title id="t">Fig. 1. How Karamazov checks a connection</title>'
        '<desc id="d">Flowchart. A connection passes three checks in order: a DNS block list, '
        'the firewall block lists (bans, threat feeds and your own list) and, on OPNsense, '
        'Suricata. A match at any check blocks or drops it. Otherwise it is allowed at full '
        'speed while a copy goes to background checks (behaviour, app detection, anomaly '
        'model, file scanning). In Enforce mode a scored finding cuts the connection or bans '
        'the address; in Monitor mode, the default, it is only logged. Protected addresses '
        'are never banned.</desc>'
        f'<defs><marker id="a" viewBox="0 0 10 10" refX="10" refY="5" markerWidth="7" '
        f'markerHeight="7" markerUnits="userSpaceOnUse" orient="auto">'
        f'<path d="M0,1.5 L10,5 L0,8.5 z" fill="{t["ink"]}"/></marker></defs>'
        f'<rect width="{W}" height="{height}" fill="{t["bg"]}"/>'
    )
    return head + "".join(f.p) + "</svg>\n"


def main() -> None:
    for theme in THEMES:
        path = OUT / f"connection-flow-{theme}.svg"
        path.write_text(build(theme), encoding="utf-8")
        print(f"wrote {path.relative_to(OUT.parent.parent)}")


if __name__ == "__main__":
    main()
