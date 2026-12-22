#!/usr/bin/env python3
"""Build the README figures (SVG) from one description.

Run from anywhere:  python3 docs/figures/build_figures.py
The SVGs are committed; a test fails when they differ from what this script writes.

Rules for these figures:
  * No version number in a picture, so a release never has to redraw one.
  * The opening board carries its own dark ground and serves both GitHub themes. The other
    figures come in a light and a dark file for <picture>. The GitHub mobile app ignores
    theme-specific sources and shows the light file, which has its own ground.
  * Canvases are narrow (720 to 880 units) and essential text is 20 units or more, so the
    figures can still be read on a phone.
  * Plain shapes and system fonts only: no scripts, no outside resources, no filters.
  * Red means stopped and blue means passed, everywhere.
"""

from __future__ import annotations

from pathlib import Path
from xml.sax.saxutils import escape

OUT = Path(__file__).resolve().parent

SANS = "-apple-system, BlinkMacSystemFont, 'Segoe UI', 'Noto Sans', 'Liberation Sans', Helvetica, Arial, sans-serif"

HERO = {"bg": "#161B3D", "panel": "#212852", "ink": "#FFFFFF", "soft": "#B9C2EA", "line": "#4A5488",
        "pass": "#8FB2FF", "stop": "#FF6B4A", "on_stop": "#161B3D"}
THEMES = {
    "light": {"bg": "#F5F7FD", "panel": "#FFFFFF", "ink": "#161B3D", "soft": "#4C5580", "line": "#C3CBE8",
              "pass": "#2F5BD0", "stop": "#C93A1B", "on_stop": "#FFFFFF"},
    "dark": {"bg": "#12162F", "panel": "#1D2347", "ink": "#F2F4FF", "soft": "#B0B9E0", "line": "#48528A",
             "pass": "#8FB2FF", "stop": "#FF6B4A", "on_stop": "#12162F"},
}


class Fig:
    """A small SVG writer: every helper adds one group of plain shapes."""

    def __init__(self, width: int, height: int, theme: dict[str, str], title: str, desc: str) -> None:
        self.w, self.h, self.t, self.title, self.desc = width, height, theme, title, desc
        self.parts: list[str] = []

    def add(self, markup: str) -> None:
        self.parts.append(markup)

    def text(self, x: float, y: float, words: str, size: int = 21, color: str = "ink", weight: int = 400,
             anchor: str = "start") -> None:
        self.add(f'<text x="{x}" y="{y}" font-size="{size}" font-weight="{weight}" text-anchor="{anchor}" '
                 f'fill="{self.t[color]}">{escape(words)}</text>')

    def lines(self, x: float, y: float, rows: list[str], leading: int = 28, **style) -> None:
        for i, row in enumerate(rows):
            self.text(x, y + i * leading, row, **style)

    def box(self, x: float, y: float, w: float, h: float, fill: str = "panel", stroke: str = "line",
            radius: int = 10) -> None:
        self.add(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{radius}" fill="{self.t[fill]}" '
                 f'stroke="{self.t[stroke]}" stroke-width="2"/>')

    def path(self, d: str, color: str = "pass", width: int = 5, dash: str = "") -> None:
        dashed = f' stroke-dasharray="{dash}"' if dash else ""
        self.add(f'<path d="{d}" fill="none" stroke="{self.t[color]}" stroke-width="{width}" '
                 f'stroke-linecap="round" stroke-linejoin="round"{dashed}/>')

    def arrow_head(self, x: float, y: float, towards: str, color: str = "pass") -> None:
        d = {"right": f"M {x - 11} {y - 9} L {x} {y} L {x - 11} {y + 9}",
             "down": f"M {x - 9} {y - 11} L {x} {y} L {x + 9} {y - 11}"}[towards]
        self.path(d, color)

    def stop_mark(self, x: float, y: float) -> None:
        self.add(f'<circle cx="{x}" cy="{y}" r="17" fill="{self.t["stop"]}"/>')
        self.path(f"M {x - 6} {y - 6} L {x + 6} {y + 6} M {x + 6} {y - 6} L {x - 6} {y + 6}", "on_stop", 4)

    def svg(self) -> str:
        return (f'<svg xmlns="http://www.w3.org/2000/svg" width="{self.w}" height="{self.h}" '
                f'viewBox="0 0 {self.w} {self.h}" role="img" aria-labelledby="t d" font-family="{SANS}">\n'
                f'<title id="t">{escape(self.title)}</title>\n<desc id="d">{escape(self.desc)}</desc>\n'
                f'<rect width="{self.w}" height="{self.h}" rx="18" fill="{self.t["bg"]}"/>\n'
                + "\n".join(self.parts) + "\n</svg>\n")


def hero() -> str:
    """Name, promise, and four kinds of traffic meeting the three places where Karamazov acts."""
    f = Fig(880, 520, HERO, "Karamazov",
            "Next-generation firewall features for OPNsense and OpenWrt. Four kinds of traffic meet three "
            "checks: a phishing domain stops at DNS, a known botnet address stops at the firewall, regular "
            "calls to a new server pass and are reported, and everyday traffic passes.")
    f.text(48, 104, "Karamazov", size=84, weight=800)
    f.text(50, 152, "Next-generation firewall features for OPNsense and OpenWrt.", size=26, color="soft")

    gates = ((436, "DNS"), (554, "Firewall"), (680, "Watch"))
    top, step = 262, 62
    for x, name in gates:
        f.text(x, top - 44, name, size=21, weight=700, anchor="middle")
        f.add(f'<rect x="{x - 7}" y="{top - 28}" width="14" height="{step * 3 + 56}" rx="7" fill="{HERO["line"]}"/>')
    lanes = (("Phishing domain", 436, "stopped"), ("Known botnet address", 554, "stopped"),
             ("Regular calls, new server", 0, "reported"), ("Everyday traffic", 0, "passes"))
    for i, (label, stop_at, result) in enumerate(lanes):
        y = top + i * step
        f.text(48, y + 7, label, size=22, weight=600)
        if stop_at:
            f.path(f"M 350 {y} H {stop_at - 22}", "stop")
            f.stop_mark(stop_at, y)
        else:
            f.path(f"M 350 {y} H 728", "pass")
            f.arrow_head(730, y, "right")
        if result == "reported":
            f.add(f'<circle cx="680" cy="{y}" r="14" fill="{HERO["bg"]}" stroke="{HERO["pass"]}" stroke-width="5"/>')
        f.text(748, y + 7, result, size=22, weight=600, color="stop" if stop_at else "pass")
    return f.svg()


def connection_flow(theme: str) -> str:
    """The order of the checks, top to bottom, with every way out on the right."""
    f = Fig(720, 960, THEMES[theme], "How Karamazov checks a connection",
            "A connection passes three checks in order: a DNS block list, the firewall block lists (bans, "
            "threat feeds and your own list) and, on OPNsense, Suricata. A match stops it. Otherwise it goes "
            "through at full speed while a copy goes to the background checks: behaviour rules, app "
            "detection, the models and file scanning. In Monitor mode, the default, findings are only "
            "recorded. In Enforce mode the connection can be cut or the address banned.")
    x = 72
    f.text(40, 52, "A device opens a connection", size=24, weight=700)
    f.path(f"M {x} 72 V 502")
    checks = ((130, "1  DNS block list", "optional", "no such name"),
              (244, "2  Firewall block lists", "bans, threat feeds, your own list", "dropped"),
              (358, "3  Suricata", "OPNsense only", "dropped"))
    for y, name, note, outcome in checks:
        f.box(40, y - 38, 400, 80)
        f.text(62, y - 3, name, size=23, weight=700)
        f.text(62, y + 26, note, size=20, color="soft")
        f.path(f"M 442 {y + 2} H 474", "stop")
        f.stop_mark(494, y + 2)
        f.text(522, y + 9, outcome, size=20, color="stop", weight=600)
    f.text(96, 440, "no match", size=20, color="soft")
    f.arrow_head(x, 502, "down")
    f.text(40, 540, "It goes through at full speed", size=24, weight=700, color="pass")
    f.path(f"M {x} 562 V 610", dash="3 12")
    f.arrow_head(x, 614, "down")
    f.text(96, 596, "a copy, so checks never slow it down", size=20, color="soft")
    f.box(40, 630, 640, 118)
    f.text(62, 667, "4  Background checks", size=23, weight=700)
    f.lines(62, 699, ["behaviour rules, device and connection models,", "app detection, file scanning on OPNsense"],
            size=20, color="soft")
    f.path(f"M {x + 128} 750 V 792 M 520 750 V 792")
    f.arrow_head(x + 128, 794, "down")
    f.arrow_head(520, 794, "down")
    f.box(40, 808, 312, 112)
    f.text(62, 846, "Monitor (default)", size=23, weight=700)
    f.lines(62, 876, ["record the finding,", "block nothing"], leading=27, size=20, color="soft")
    f.box(368, 808, 312, 112, stroke="stop")
    f.text(390, 846, "Enforce", size=23, weight=700, color="stop")
    f.lines(390, 876, ["cut the connection or ban,", "if the evidence is enough"], leading=27, size=20, color="soft")
    return f.svg()


def evidence(theme: str) -> str:
    """Why unusual behaviour alone never blocks: a block needs two kinds of evidence."""
    f = Fig(720, 404, THEMES[theme], "What an automatic block needs",
            "An automatic block needs two kinds of evidence about the same outside address within 24 hours. "
            "One must be a threat list, an exact virus match or a severe intrusion rule. The other must be "
            "of a different kind, for example unusual behaviour. One kind alone is only reported.")
    f.text(40, 54, "A block needs both, on one address, within 24 hours", size=24, weight=700)
    f.box(40, 84, 296, 152)
    f.text(62, 122, "A known threat", size=23, weight=700)
    f.lines(62, 156, ["threat list,", "exact virus match or", "severe intrusion rule"], size=21, color="soft")
    f.text(360, 176, "+", size=46, weight=700, anchor="middle")
    f.box(384, 84, 296, 152)
    f.text(406, 122, "Another kind", size=23, weight=700)
    f.lines(406, 156, ["for example a device", "that starts calling it", "on a regular timer"], size=21, color="soft")
    f.path("M 188 238 V 266 H 532 V 238 M 360 266 V 290", "stop")
    f.arrow_head(360, 294, "down", "stop")
    f.box(210, 308, 300, 58, fill="stop", stroke="stop")
    f.text(360, 345, "Blocked, in Enforce mode", size=22, weight=700, color="on_stop", anchor="middle")
    return f.svg()


def figures() -> dict[str, str]:
    """File name to SVG text, for everything this script writes."""
    out = {"hero.svg": hero()}
    for theme in THEMES:
        out[f"connection-flow-{theme}.svg"] = connection_flow(theme)
        out[f"evidence-{theme}.svg"] = evidence(theme)
    return out


def main() -> None:
    for name, svg in figures().items():
        (OUT / name).write_text(svg, encoding="utf-8")
        print(f"wrote docs/figures/{name}")


if __name__ == "__main__":
    main()
