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

import json
import math
from pathlib import Path
from statistics import median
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


def detection() -> str:
    """Three ways to notice something, one incident per device, and two ways it can end."""
    f = Fig(330, "How something is detected",
            "Block diagram. Three sources feed one incident per device: known bad things from lists, signatures and "
            "virus scans; heuristic rules with fixed limits; and the device model, which compares a device with its "
            "own past. An incident is reported to you. It leads to a block only under strict conditions.")
    for y, rows in ((20, ("Known bad", "lists, signatures, viruses")), (130, ("Heuristic rules", "fixed limits")),
                    (240, ("Device model", "the device's own past"))):
        f.box(8, y, 250, 70, *rows)
    f.box(330, 130, 150, 70, "One incident", "per device")
    f.arrow((258, 55), (405, 55), (405, 130))
    f.arrow((258, 165), (330, 165))
    f.arrow((258, 275), (405, 275), (405, 200))
    f.box(562, 65, 150, 70, "Report", "to you")
    f.box(562, 195, 150, 70, "Block", "if proven", dash=True)
    f.arrow((480, 150), (520, 150), (520, 100), (562, 100))
    f.arrow((480, 180), (520, 180), (520, 230), (562, 230), dash=True)
    return f.svg()


def _gaps(minutes: tuple[float, ...]) -> tuple[float, float]:
    """The middle gap between calls, and how far gaps usually are from it: the test in flow_rules.py."""
    gaps = [b - a for a, b in zip(minutes, minutes[1:])]
    mid = median(gaps)
    return mid, median(abs(g - mid) for g in gaps) / mid


def beacon() -> str:
    """The best known rule: calls at even intervals against calls of a person."""
    timer = (2, 7.1, 11.8, 17, 22.3, 27.1, 32, 37.2, 41.9, 47, 52.2, 57)
    person = (3, 3.8, 5, 11, 15, 16, 27, 28, 34, 41, 43, 51)
    (mid_a, off_a), (mid_b, off_b) = _gaps(timer), _gaps(person)
    verdict_a, verdict_b = ("reported" if off < 0.35 else "ignored" for off in (off_a, off_b))
    f = Fig(356, "Regular calls and irregular calls",
            f"Two time lines of one hour with twelve connections each. A program on a timer calls about every "
            f"{mid_a:.0f} minutes; the gaps differ from that by {100 * off_a:.0f} percent, so it is {verdict_a}. A person "
            f"browsing connects in bursts; the gaps differ by {100 * off_b:.0f} percent, so it is {verdict_b}.")
    left, right = 20, 700

    def px(minute: float) -> float:
        return round(left + minute / 60 * (right - left), 1)

    for top, name, calls, off, verdict in ((20, "Program on a timer", timer, off_a, verdict_a),
                                           (156, "Person browsing", person, off_b, verdict_b)):
        f.text(left, top + 18, name, "start")
        f.text(right, top + 18, f"spread {100 * off:.0f}%: {verdict}", "end")
        f.path(f"M {left} {top + 100} H {right}")
        for m in calls:
            f.path(f"M {px(m)} {top + 100} v -48")
            f.dot(px(m), top + 52, 4, "#000" if verdict == "reported" else "#FFF")
    for m in range(0, 61, 10):
        f.path(f"M {px(m)} 290 v -8")
        f.text(px(m), 314, str(m), "start" if m == 0 else "end" if m == 60 else "middle")
    f.path(f"M {left} 290 H {right}")
    f.text((left + right) / 2, 344, "Time (minutes)")
    return f.svg()


def windows() -> str:
    """How far back every check looks, from a flood to the memory of confirmed attacks."""
    rows = (("Flood", 1, "1 min", True), ("Repeated logins", 10, "10 min", True), ("Device model, short", 10, "10 min", False),
            ("Large upload", 60, "1 h", True), ("Address sweep", 60, "1 h", True), ("Port scan", 120, "2 h", True),
            ("Device model, long", 120, "2 h", False), ("Lasting contact", 180, "3 h", True),
            ("Regular calls", 1440, "1 day", True), ("Quiet contacts", 10080, "7 days", True),
            ("Attack memory", 259200, "180 days", True))
    f = Fig(478, "How far back each check looks",
            "Chart with a logarithmic time axis. " + "; ".join(f"{name}: {label}" for name, _, label, _ in rows) + ".")
    left, right, top, bottom = 206, 700, 16, 412

    def px(minutes: float) -> float:
        return round(left + 14 + math.log10(minutes) / 5.42 * (right - left - 110), 1)

    f.box(left, top, right - left, bottom - top)
    for i, (name, minutes, label, rule) in enumerate(rows):
        y = top + 24 + i * 35
        f.text(left - 12, y + 7, name, "end")
        f.path(f"M {left} {y} H {px(minutes)}", dash=not rule)
        f.dot(px(minutes), y, 5, "#000" if rule else "#FFF")
        f.text(px(minutes) + 14, y + 7, label, "start")
    f.dot(256, 452, 5)
    f.text(270, 459, "Heuristic rule", "start")
    f.dot(476, 452, 5, "#FFF")
    f.text(490, 459, "Device model", "start")
    return f.svg()


def model() -> str:
    """What the device model does with one device."""
    f = Fig(604, "How the device model works",
            "Flow chart. The connections and name lookups of one device become 25 numbers for the last 10 minutes and "
            "the last 2 hours. Each number is compared with the device's own past, or with the network's average while "
            "the device is new. The rarity of each distance is looked up and the two rarest kinds are added to one "
            "score. Under the cut-off nothing is shown. Above it there is a hint, which becomes a finding after a "
            "second sign. Every window teaches the past a little.")
    a, b, c, w = 8, 260, 512, 200
    f.box(c, 16, w, 70, "Memory: own past,", "or network average", dash=True)
    f.box(a, 136, w, 70, "Events of", "one device")
    f.box(b, 136, w, 70, "25 numbers,", "10 min and 2 h")
    f.box(c, 136, w, 70, "Distance from", "what is usual")
    f.arrow((a + w, 171), (b, 171))
    f.arrow((b + w, 171), (c, 171))
    f.arrow((c + 100, 86), (c + 100, 136))
    f.arrow((b + 100, 136), (b + 100, 51), (c, 51), dash=True)
    f.text(b + 176, 41, "learns", italic=True)
    f.box(c, 256, w, 70, "How rare is", "each distance?")
    f.box(b, 256, w, 70, "Add the two", "rarest kinds")
    f.box(a, 256, w, 70, "Score")
    f.arrow((c + 100, 206), (c + 100, 256))
    f.arrow((c, 291), (b + w, 291))
    f.arrow((b, 291), (a + w, 291))
    f.arrow((a + 100, 326), (a + 100, 376))
    f.diamond(a + 100, 440, 100, 64, "Above the", "cut-off?")
    f.arrow((a + w, 440), (b, 440))
    f.text(234, 431, "yes", italic=True)
    f.box(b, 405, w, 70, "Hint", "(no alarm)")
    f.arrow((b + w, 440), (c, 440))
    f.box(c, 405, w, 70, "Finding, after", "a second sign")
    f.arrow((a + 100, 504), (a + 100, 548))
    f.text(a + 112, 533, "no", "start", italic=True)
    f.box(a, 548, w, 44, "Nothing shown")
    return f.svg()


def model_score() -> str:
    """The score of one simulated device before and during an attack; the data is from tests/trace_model_score.py."""
    data = json.loads((OUT / "model-score.json").read_text(encoding="utf-8"))
    rows = data["windows"]
    f = Fig(430, "Score of one device over a day",
            "Line plot. In ordinary hours the score of a simulated phone stays between 0 and 7, below a cut-off near 9. When it "
            "starts to try its neighbours at hour 72, the score jumps to 16 within an hour and again to 15.")
    left, right, top, bottom, most = 66, 700, 16, 346, 20

    def px(hour: float) -> float:
        return round(left + (hour - 60) / 24 * (right - left), 1)

    def py(score: float) -> float:
        return round(bottom - score / most * (bottom - top), 1)

    f.box(left, top, right - left, bottom - top)
    for score in range(0, most + 1, 5):
        f.path(f"M {left} {py(score)} h 8 M {right} {py(score)} h -8")
        f.text(left - 10, py(score) + 7, str(score), "end")
    for hour in range(60, 85, 4):
        f.path(f"M {px(hour)} {bottom} v -8 M {px(hour)} {top} v 8")
        f.text(px(hour), bottom + 26, str(hour), "end" if hour == 84 else "middle")
    f.text((left + right) / 2, bottom + 62, "Hours since the start")
    f.text(left + 14, top + 30, "Score", "start", italic=True)
    f.path("M " + " L ".join(f"{px(t)} {py(cut)}" for t, _, cut in rows), dash=True)
    f.path("M " + " L ".join(f"{px(t)} {py(score)}" for t, score, _ in rows))
    for t, score, cut in rows:
        if score > cut:
            f.dot(px(t), py(score), 5)
    f.text(px(66), py(9.3) - 14, "cut-off")
    start = px(data["attack_from_hour"])
    f.path(f"M {start} {top} V {bottom}", dash=True)
    f.text(start - 10, top + 30, "attack begins", "end")
    f.text(px(74.1), py(15.6) + 7, "above the cut-off", "start")
    return f.svg()


def figures() -> dict[str, str]:
    """File name to SVG text, for everything this script writes."""
    return {"system.svg": system(), "detection.svg": detection(), "beacon.svg": beacon(), "windows.svg": windows(),
            "model.svg": model(), "model-score.svg": model_score(), "evidence.svg": evidence(),
            "connection-flow.svg": connection_flow(), "ban-length.svg": ban_length()}


def main() -> None:
    for name, svg in figures().items():
        (OUT / name).write_text(svg, encoding="utf-8")
        print(f"wrote docs/figures/{name}")


if __name__ == "__main__":
    main()
