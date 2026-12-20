#!/usr/bin/env python3
"""Build the README figures (light and dark SVG) from one description.

Run from anywhere:  python3 docs/figures/build_figures.py
The SVGs are committed; rerun this after changing the wording or layout.

Why hand-made SVG and not Mermaid: the GitHub mobile app shows Mermaid blocks as
source code and ignores theme-specific <picture> sources, so the README embeds
these files with <picture> and falls back to the light file, which draws its own
background and reads on both themes. Colours follow GitHub's Primer palette.
"""

from __future__ import annotations

from pathlib import Path
from xml.sax.saxutils import escape

OUT = Path(__file__).resolve().parent

FONT = ("-apple-system, BlinkMacSystemFont, 'Segoe UI', 'Noto Sans', Helvetica, Arial, "
        "sans-serif")

THEMES = {
    "light": {
        "bg": "#ffffff", "frame": "#d1d9e0", "text": "#1f2328", "muted": "#59636e",
        "card": "#f6f8fa", "line": "#818b98",
        "blue": "#0969da", "blue_bg": "#ddf4ff",
        "red": "#cf222e", "red_bg": "#ffebe9", "red_line": "#ff8182",
        "green": "#1a7f37", "green_bg": "#dafbe1", "green_line": "#4ac26b",
        "purple": "#8250df", "purple_bg": "#fbefff", "purple_line": "#c297ff",
        "amber": "#9a6700", "amber_bg": "#fff8c5", "amber_line": "#d4a72c",
        "badge_text": "#ffffff",
    },
    "dark": {
        "bg": "#0d1117", "frame": "#3d444d", "text": "#f0f6fc", "muted": "#9198a1",
        "card": "#151b23", "line": "#656c76",
        "blue": "#4493f8", "blue_bg": "#121d2f",
        "red": "#ff7b72", "red_bg": "#25171c", "red_line": "#8e1519",
        "green": "#3fb950", "green_bg": "#12261e", "green_line": "#196c2e",
        "purple": "#ab7df8", "purple_bg": "#1c1a33", "purple_line": "#553098",
        "amber": "#d29922", "amber_bg": "#272115", "amber_line": "#6c4400",
        "badge_text": "#0d1117",
    },
}

W = 680          # canvas width: narrow enough to stay readable when a phone scales it down
PAD = 24         # outer padding
GAP = 18         # gap between the main column and the side exits
MAIN_W = 404     # main column width
SIDE_X = PAD + MAIN_W + GAP + 22   # side column starts after a short arrow
SIDE_W = W - PAD - SIDE_X
FULL_W = W - 2 * PAD
ARROW = 30       # vertical arrow length between stages


class Svg:
    def __init__(self, t: dict[str, str]) -> None:
        self.t = t
        self.parts: list[str] = []
        self.heads: set[str] = set()

    def head(self, color: str) -> str:
        self.heads.add(color)
        return f"url(#head-{color.lstrip('#')})"

    def add(self, s: str) -> None:
        self.parts.append(s)

    def rect(self, x, y, w, h, fill, stroke=None, r=10, dash=None, sw=1.5):
        st = f' stroke="{stroke}" stroke-width="{sw}"' if stroke else ""
        da = f' stroke-dasharray="{dash}"' if dash else ""
        self.add(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{r}" fill="{fill}"{st}{da}/>')

    def text(self, x, y, s, size=15, fill=None, weight=400, anchor="start"):
        fill = fill or self.t["text"]
        self.add(f'<text x="{x}" y="{y}" font-size="{size}" font-weight="{weight}" '
                 f'fill="{fill}" text-anchor="{anchor}">{escape(s)}</text>')

    def lines(self, x, y, rows, size=14, fill=None, weight=400, lh=19):
        for i, row in enumerate(rows):
            self.text(x, y + i * lh, row, size, fill, weight)

    def arrow(self, x1, y1, x2, y2, color, dash=None, label=None, label_side="right"):
        da = f' stroke-dasharray="{dash}"' if dash else ""
        self.add(f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="{color}" '
                 f'stroke-width="2"{da} marker-end="{self.head(color)}"/>')
        if label:
            if x1 == x2:   # vertical
                lx = x1 + 10 if label_side == "right" else x1 - 10
                anchor = "start" if label_side == "right" else "end"
                self.text(lx, (y1 + y2) / 2 + 5, label, 13, self.t["muted"], 500, anchor)
            else:          # horizontal
                self.text((x1 + x2) / 2, y1 - 8, label, 13, self.t["muted"], 500, "middle")

    def badge(self, cx, cy, n, color):
        self.add(f'<circle cx="{cx}" cy="{cy}" r="13" fill="{color}"/>')
        self.text(cx, cy + 5, str(n), 14, self.t["badge_text"], 700, "middle")


def stage(s: Svg, y: int, n, title: str, sub: list[str], tone: str = "blue",
          tag: str | None = None, width: int = MAIN_W) -> int:
    """A numbered step in the main column. Returns its height."""
    t = s.t
    h = 36 + 21 * len(sub) + 12
    fill = t["card"] if tone == "blue" else t[f"{tone}_bg"]
    stroke = t["frame"] if tone == "blue" else t[f"{tone}_line"]
    s.rect(PAD, y, width, h, fill, stroke)
    if n is not None:
        s.badge(PAD + 30, y + 28, n, t[tone] if tone != "blue" else t["blue"])
        tx = PAD + 56
    else:
        tx = PAD + 20
    s.text(tx, y + 34, title, 18, t["text"], 650)
    if tag:
        s.rect(PAD + width - 124, y + 15, 108, 24, t["bg"], t["frame"], r=12, sw=1)
        s.text(PAD + width - 70, y + 32, tag, 12.5, t["muted"], 600, "middle")
    s.lines(tx, y + 59, sub, 15, t["muted"], lh=21)
    return h


def exit_card(s: Svg, y: int, h: int, word: str, rows: list[str]) -> None:
    """A red 'stopped here' card to the right of a stage, vertically centred on it."""
    t = s.t
    ch = 30 + 20 * len(rows) + 10
    cy = y + (h - ch) / 2
    s.arrow(PAD + MAIN_W, y + h / 2, SIDE_X - 4, y + h / 2, t["red"], label="yes")
    s.rect(SIDE_X, cy, SIDE_W, ch, t["red_bg"], t["red_line"])
    s.text(SIDE_X + 14, cy + 27, word, 16, t["red"], 700)
    s.lines(SIDE_X + 14, cy + 49, rows, 14, t["text"], lh=20)


def build(theme: str) -> str:
    t = THEMES[theme]
    s = Svg(t)
    cx = PAD + MAIN_W / 2
    y = PAD

    # Start
    s.rect(PAD, y, MAIN_W, 46, t["bg"], t["line"], r=23)
    s.text(cx, y + 29, "A device on your network opens a connection", 15.5, t["text"], 600,
           "middle")
    y += 46
    s.arrow(cx, y, cx, y + ARROW - 4, t["line"])
    y += ARROW

    # 1 DNS
    h = stage(s, y, 1, "DNS check", ["Is the domain on a block list?"])
    exit_card(s, y, h, "Blocked", ["The answer is", "\u201cdoes not exist\u201d"])
    y += h
    s.arrow(cx, y, cx, y + ARROW - 4, t["line"], label="no")
    y += ARROW

    # 2 Firewall
    h = stage(s, y, 2, "Firewall check",
              ["Banned address, in a threat feed", "or on your own list?"])
    exit_card(s, y, h, "Dropped", ["Before any of your", "own firewall rules"])
    y += h
    s.arrow(cx, y, cx, y + ARROW - 4, t["line"], label="no")
    y += ARROW

    # 3 Suricata
    h = stage(s, y, 3, "Suricata inline", ["Does a feed or custom rule match?"],
              tag="OPNsense only")
    exit_card(s, y, h, "Dropped", ["By the matching rule"])
    y += h
    s.arrow(cx, y, cx, y + ARROW - 4, t["line"], label="no")
    y += ARROW

    # Goes through
    h = stage(s, y, None, "The connection goes through",
              ["At full speed: nothing below makes it wait"], tone="green")
    y += h
    s.arrow(cx, y, cx, y + ARROW + 6, t["purple"], dash="5 5",
            label="a copy of the traffic and events")
    y += ARROW + 10

    # 4 Background checks: full width, 2 x 2 grid
    box_h = 50 + 2 * 78 + 32
    s.rect(PAD, y, FULL_W, box_h, t["purple_bg"], t["purple_line"])
    s.badge(PAD + 30, y + 28, 4, t["purple"])
    s.text(PAD + 56, y + 34, "Background checks", 18, t["text"], 650)
    items = [
        ("Behaviour", ["Beaconing, scans, DNS tunnels,", "data theft"]),
        ("App detection", ["nDPI recognises apps,", "even on unusual ports"]),
        ("Anomaly model", ["Can learn what normal", "looks like on your network"]),
        ("File scanning", ["Hash lists, YARA, ClamAV", "(OPNsense)"]),
    ]
    gw = (FULL_W - 20 * 2 - 14) / 2
    for i, (name, rows) in enumerate(items):
        gx = PAD + 20 + (i % 2) * (gw + 14)
        gy = y + 52 + (i // 2) * 78
        s.rect(gx, gy, gw, 68, t["bg"], t["purple_line"], r=8, sw=1)
        s.text(gx + 14, gy + 23, name, 15, t["purple"], 650)
        s.lines(gx + 14, gy + 43, rows, 13.5, t["muted"], lh=17)
    s.text(PAD + 20, y + box_h - 13, "On OPNsense, Suricata alerts are checked too.", 13.5,
           t["muted"])
    y += box_h
    s.arrow(cx, y, cx, y + ARROW - 4, t["line"])
    y += ARROW

    # 5 Response: full width, then two outcomes side by side
    h = stage(s, y, 5, "Score and zone mode", ["Each zone is set to Monitor or Enforce"],
              width=FULL_W)
    y += h
    col_w = (FULL_W - GAP) / 2
    lx, rx = PAD, PAD + col_w + GAP
    lcx, rcx = lx + col_w / 2, rx + col_w / 2
    s.arrow(lcx, y, lcx, y + ARROW + 2, t["amber"], label="Monitor", label_side="left")
    s.arrow(rcx, y, rcx, y + ARROW + 2, t["red"], label="Enforce", label_side="right")
    y += ARROW + 6
    out_h = 118
    s.rect(lx, y, col_w, out_h, t["amber_bg"], t["amber_line"])
    s.text(lx + 16, y + 29, "Recorded", 16, t["amber"], 700)
    s.rect(lx + col_w - 100, y + 12, 86, 24, t["bg"], t["amber_line"], r=12, sw=1)
    s.text(lx + col_w - 57, y + 29, "the default", 12.5, t["amber"], 600, "middle")
    s.lines(lx + 16, y + 54, ["Nothing is blocked. The", "dashboard shows what it",
                              "would have done."], 14, t["text"], lh=20)
    s.rect(rx, y, col_w, out_h, t["red_bg"], t["red_line"])
    s.text(rx + 16, y + 29, "Stopped", 16, t["red"], 700)
    s.lines(rx + 16, y + 54, ["The connection is cut or", "the remote address is",
                              "banned for a while."], 14, t["text"], lh=20)
    y += out_h

    # Footnote
    y += 30
    s.text(PAD, y, "Protected addresses (the firewall itself, its DNS servers and gateways,",
           13.5, t["muted"])
    s.text(PAD, y + 19, "networks you mark) are never banned, whatever a feed, rule or model says.",
           13.5, t["muted"])
    y += 19 + PAD

    height = int(y)
    head = (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{height}" '
        f'viewBox="0 0 {W} {height}" role="img" aria-labelledby="t d" '
        f'font-family="{FONT}">'
        '<title id="t">How Karamazov checks a connection</title>'
        '<desc id="d">A connection is checked in order: 1 DNS block lists, 2 firewall block '
        'lists (bans, threat feeds and your own list), 3 Suricata on OPNsense. A match at any '
        'of these stops it. Otherwise it goes through at full speed while 4 background checks '
        '(behaviour, app detection, anomaly model, file scanning) look at a copy. 5 Their score '
        'and the zone mode decide the response: Monitor records only, Enforce cuts the '
        'connection or bans the remote address. Protected addresses are never banned.</desc>'
        + "<defs>" + "".join(
            f'<marker id="head-{c.lstrip("#")}" viewBox="0 0 10 10" refX="8" refY="5" '
            f'markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" '
            f'fill="{c}"/></marker>' for c in sorted(s.heads)) + "</defs>"
        f'<rect x="0.75" y="0.75" width="{W - 1.5}" height="{height - 1.5}" rx="16" '
        f'fill="{t["bg"]}" stroke="{t["frame"]}" stroke-width="1.5"/>'
    )
    return head + "".join(s.parts) + "</svg>\n"


def main() -> None:
    for theme in THEMES:
        path = OUT / f"connection-flow-{theme}.svg"
        path.write_text(build(theme), encoding="utf-8")
        print(f"wrote {path.relative_to(OUT.parent.parent)}")


if __name__ == "__main__":
    main()
