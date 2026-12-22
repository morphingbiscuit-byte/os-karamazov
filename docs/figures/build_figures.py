#!/usr/bin/env python3
"""Build the README figures (SVG).

Run from anywhere:  python3 docs/figures/build_figures.py
The SVGs are committed; a test fails when they differ from what this script writes.

The figures follow the look of IEEE papers:
  * Black lines and text on white, in both GitHub themes. No grey, no colour, no shadows.
  * Thin lines. Dashes, markers and shapes carry the meaning that colour would carry elsewhere.
  * A serif font. The caption ("Fig. 1. ...") is text in the README, not part of the picture.
  * No version number in a picture, so a release never has to redraw one.
  * The canvas is 720 units wide and text is 20 units, so a phone can still show it. Boxes leave
    room for the wider serif fonts some phones use.
  * Plain shapes only: no scripts, no outside resources, no filters.
"""

from __future__ import annotations

import math
from pathlib import Path
from xml.sax.saxutils import escape

OUT = Path(__file__).resolve().parent
FONT = "'Times New Roman', Times, 'Liberation Serif', 'Nimbus Roman', serif"
WIDTH, SIZE, THIN = 720, 20, 1.2


class Fig:
    """A small SVG writer: every helper adds plain shapes."""

    def __init__(self, height: int, title: str, desc: str) -> None:
        self.h, self.title, self.desc = height, title, desc
        self.parts: list[str] = []

    def text(self, x: float, y: float, words: str, anchor: str = "middle", italic: bool = False) -> None:
        style = ' font-style="italic"' if italic else ""
        self.parts.append(f'<text x="{x:g}" y="{y:g}" text-anchor="{anchor}"{style}>{escape(words)}</text>')

    def middle(self, x: float, y: float, rows: tuple[str, ...]) -> None:
        """Rows of text centred on a point."""
        for i, row in enumerate(rows):
            self.text(x, y + 7 + (i - (len(rows) - 1) / 2) * 23, row)

    def path(self, d: str, dash: bool = False, fill: str = "none") -> None:
        dashed = ' stroke-dasharray="6 4"' if dash else ""
        self.parts.append(f'<path d="{d}" fill="{fill}"{dashed}/>')

    def box(self, x: float, y: float, w: float, h: float, *rows: str, dash: bool = False, radius: float = 0) -> None:
        dashed = ' stroke-dasharray="6 4"' if dash else ""
        self.parts.append(f'<rect x="{x:g}" y="{y:g}" width="{w:g}" height="{h:g}" rx="{radius:g}"{dashed}/>')
        self.middle(x + w / 2, y + h / 2, rows)

    def diamond(self, x: float, y: float, half_w: float, half_h: float, *rows: str) -> None:
        self.path(f"M {x:g} {y - half_h:g} L {x + half_w:g} {y:g} L {x:g} {y + half_h:g} L {x - half_w:g} {y:g} Z")
        self.middle(x, y, rows)

    def dot(self, x: float, y: float, r: float = 3, fill: str = "#000") -> None:
        self.parts.append(f'<circle cx="{x:g}" cy="{y:g}" r="{r:g}" fill="{fill}"/>')

    def arrow(self, *points: tuple[float, float], dash: bool = False) -> None:
        """A thin line through the points with a small solid head at the end."""
        self.path("M " + " L ".join(f"{x:g} {y:g}" for x, y in points), dash)
        (x0, y0), (x1, y1) = points[-2:]
        a = math.atan2(y1 - y0, x1 - x0)
        wing = [(x1 - 10 * math.cos(a + s), y1 - 10 * math.sin(a + s)) for s in (0.32, -0.32)]
        self.path(f"M {x1:g} {y1:g} L {wing[0][0]:.1f} {wing[0][1]:.1f} L {wing[1][0]:.1f} {wing[1][1]:.1f} Z",
                  fill="#000")

    def svg(self) -> str:
        shapes = "\n".join(p for p in self.parts if not p.startswith("<text"))
        words = "\n".join(p for p in self.parts if p.startswith("<text"))
        # Attributes on the root reach every shape; text turns the outline off again.
        words = words.replace("<text ", '<text stroke="none" fill="#000" ')
        return (f'<svg xmlns="http://www.w3.org/2000/svg" width="{WIDTH}" height="{self.h}" '
                f'viewBox="0 0 {WIDTH} {self.h}" role="img" aria-labelledby="t d" font-family="{FONT}" '
                f'font-size="{SIZE}" fill="#FFF" stroke="#000" stroke-width="{THIN}">\n'
                f'<title id="t">{escape(self.title)}</title>\n<desc id="d">{escape(self.desc)}</desc>\n'
                f'<rect width="{WIDTH}" height="{self.h}" stroke="none"/>\n{shapes}\n{words}\n</svg>\n')


def system() -> str:
    """Where Karamazov sits: checks in the path, and a second path that works on copies."""
    f = Fig(424, "Where Karamazov sits in the network",
            "Connections from your devices pass DNS lists, firewall lists and Suricata inside the firewall or "
            "router before they reach the internet. A copy goes to the background checks. Their findings are "
            "joined into one incident per device, which is reported to you. In Enforce mode the enforcer can "
            "add an address to the firewall lists.")
    f.box(134, 20, 452, 292, dash=True)
    f.text(360, 50, "Firewall or router", italic=True)
    f.box(8, 86, 96, 64, "Your", "devices")
    f.box(616, 86, 96, 64, "Internet")
    for x, rows in ((160, ("DNS", "lists")), (300, ("Firewall", "lists")), (440, ("Suricata",))):
        f.box(x, 86, 104, 64, *rows)
    for x0, x1 in ((104, 160), (264, 300), (404, 440), (544, 616)):
        f.arrow((x0, 118), (x1, 118))
    f.dot(566, 118)
    f.arrow((566, 118), (566, 222), dash=True)
    f.text(556, 192, "copy", "end", italic=True)
    f.box(440, 222, 134, 64, "Background", "checks")
    f.box(300, 222, 104, 64, "Incident", "record")
    f.box(160, 222, 104, 64, "Enforcer")
    f.arrow((440, 254), (404, 254))
    f.arrow((300, 254), (264, 254))
    f.arrow((212, 222), (212, 186), (352, 186), (352, 150))
    f.text(282, 178, "ban", italic=True)
    f.arrow((352, 286), (352, 348))
    f.box(272, 348, 160, 50, "Report to you")
    return f.svg()


def connection_flow() -> str:
    """The order of the checks as a flow chart."""
    f = Fig(1010, "How a connection is checked",
            "Flow chart. A connection on a DNS block list is answered with name not found. One on a firewall "
            "block list is dropped, and so is one that matches a Suricata rule. Everything else passes at full "
            "speed, and a copy goes to the background checks. A finding is only reported, unless the evidence "
            "is enough and Enforce mode is on: then the connection is cut or the address is banned.")
    x, right = 230, 500
    f.box(110, 16, 240, 46, "Connection opened", radius=23)
    steps = ((150, ("On a DNS", "block list?"), ("Name", "not found")),
             (306, ("On a firewall", "block list?"), ("Dropped",)),
             (462, ("Suricata", "rule matches?"), ("Dropped",)))
    above = 62
    for y, question, outcome in steps:
        f.arrow((x, above), (x, y - 58))
        f.diamond(x, y, 170, 58, *question)
        f.arrow((x + 170, y), (right, y))
        f.text(450, y - 9, "yes", italic=True)
        f.box(right, y - 32, 190, 64, *outcome)
        f.text(x + 12, y + 82, "no", "start", italic=True)
        above = y + 58
    f.arrow((x, above), (x, 560))
    f.box(90, 560, 280, 50, "Passes at full speed")
    f.arrow((x, 610), (x, 668), dash=True)
    f.text(x + 12, 645, "copy", "start", italic=True)
    f.box(90, 668, 280, 50, "Background checks")
    f.arrow((x, 718), (x, 762))
    f.diamond(x, 836, 200, 74, "Enough evidence,", "and Enforce mode?")
    f.arrow((x + 200, 836), (right, 836))
    f.text(464, 827, "yes", italic=True)
    f.box(right, 804, 190, 64, "Connection cut", "or IP banned")
    f.arrow((x, 910), (x, 950))
    f.text(x + 12, 936, "no", "start", italic=True)
    f.box(110, 950, 240, 46, "Reported only", radius=23)
    return f.svg()


def evidence() -> str:
    """The conditions for an automatic block, as a logic diagram."""
    f = Fig(392, "What an automatic block needs",
            "Logic diagram. An automatic block needs all of these: a known threat, which is a threat list, an "
            "exact virus match or a severe intrusion rule; a different kind of evidence about the same address "
            "within 24 hours; an address that is neither protected nor long in use; and Enforce mode.")
    for y, words in ((44, "Threat list"), (84, "Exact virus match"), (124, "Severe intrusion rule")):
        f.text(222, y + 7, words, "end")
        f.path(f"M 234 {y} H {316 if y == 84 else 309}")
    # OR gate: curved back, pointed front.
    f.path("M 300 24 Q 332 84 300 144 Q 372 144 408 84 Q 372 24 300 24 Z")
    f.text(350, 91, "OR")
    f.path("M 408 84 H 456 V 176 H 500")
    for y, rows in ((222, ("Another kind of evidence,", "same address, within 24 h")),
                    (290, ("Address neither protected", "nor long in use")), (350, ("Enforce mode",))):
        for i, row in enumerate(rows):
            f.text(284, y + 7 + (i - (len(rows) - 1) / 2) * 23, row, "end")
    f.path("M 296 222 H 500 M 296 290 H 476 V 256 H 500 M 296 350 H 488 V 290 H 500")
    # AND gate: flat back, round front.
    f.path("M 500 156 H 536 A 77 77 0 0 1 536 310 H 500 Z")
    f.text(552, 240, "AND")
    f.arrow((613, 233), (656, 233))
    f.text(686, 240, "Block")
    return f.svg()


def ban_length() -> str:
    """How long an address stays banned each time it comes back: four times longer, 30 days at most."""
    f = Fig(452, "Length of a ban",
            "Plot with a logarithmic time axis. For a finding with a score from 70 to 89 the first ban lasts 15 "
            "minutes and each return multiplies it by four: 1 hour, 4 hours, 16 hours, then 64 hours, about "
            "11 days and at most 30 days. From a score of 90 it starts at 1 day: then 4 days, 16 days and 30 days.")
    left, right, top, bottom = 118, 700, 20, 372
    lo, hi = math.log10(10), math.log10(100000)

    def px(n: float) -> float:
        return left + (n - 0.5) / 7 * (right - left)

    def py(minutes: float) -> float:
        return round(bottom - (math.log10(minutes) - lo) / (hi - lo) * (bottom - top), 1)

    f.box(left, top, right - left, bottom - top)
    for minutes, label in ((15, "15 min"), (60, "1 h"), (240, "4 h"), (1440, "1 day"), (5760, "4 days"), (43200, "30 days")):
        y = py(minutes)
        f.path(f"M {left} {y:g} h 8 M {right} {y:g} h -8")
        f.text(left - 10, y + 7, label, "end")
    for n in range(1, 8):
        f.path(f"M {px(n):.1f} {bottom} v -8 M {px(n):.1f} {top} v 8")
        f.text(round(px(n), 1), bottom + 26, str(n))
    f.text((left + right) / 2, bottom + 62, "Number of times the same address was banned")
    for start, dash in ((15, False), (1440, True)):
        pts = [(round(px(n), 1), py(min(43200, start * 4 ** (n - 1)))) for n in range(1, 8)]
        f.path("M " + " L ".join(f"{x:g} {y:g}" for x, y in pts), dash)
        for x, y in pts:
            if dash:
                f.box(x - 5, y - 5, 10, 10)
            else:
                f.dot(x, y, 5, "#FFF")
    f.box(436, 282, 250, 74)
    f.path("M 450 304 h 44")
    f.dot(472, 304, 5, "#FFF")
    f.path("M 450 334 h 44", True)
    f.box(467, 329, 10, 10)
    f.text(504, 311, "Score 70 to 89", "start")
    f.text(504, 341, "Score 90 or more", "start")
    return f.svg()


def figures() -> dict[str, str]:
    """File name to SVG text, for everything this script writes."""
    return {"system.svg": system(), "connection-flow.svg": connection_flow(), "evidence.svg": evidence(),
            "ban-length.svg": ban_length()}


def main() -> None:
    for name, svg in figures().items():
        (OUT / name).write_text(svg, encoding="utf-8")
        print(f"wrote docs/figures/{name}")


if __name__ == "__main__":
    main()
