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
    f = Fig(520, "Where Karamazov sits in the network",
            "Two rows inside the firewall or router. In the upper row every connection from your devices to the "
            "internet passes DNS lists, IP lists and Suricata, which stop bad names, bad addresses and known attacks. "
            "In the lower row a copy is searched by the rules and the model. What they find becomes one incident per "
            "device, which is reported to you. In Enforce mode the enforcer can ban an address, which adds it to the IP lists.")
    f.box(104, 16, 512, 406, dash=True)
    f.text(120, 46, "In the path: stops what is known to be bad", "start", italic=True)
    f.box(4, 66, 80, 70, "Your", "devices")
    f.box(636, 66, 80, 70, "Internet")
    for x, rows in ((120, ("DNS lists", "bad names")), (266, ("IP lists", "bad addresses")),
                    (412, ("Suricata", "known attacks"))):
        f.box(x, 66, 128, 70, *rows)
    for x0, x1 in ((84, 120), (248, 266), (394, 412), (540, 636)):
        f.arrow((x0, 101), (x1, 101))
    f.dot(578, 101)
    f.arrow((578, 101), (578, 355), (540, 355), dash=True)
    f.text(568, 200, "copy", "end", italic=True)
    f.text(204, 292, "On a copy: looks for what no list knows", "start", italic=True)
    f.box(412, 320, 128, 70, "Rules", "and model")
    f.box(266, 320, 128, 70, "Incident", "per device")
    f.box(120, 320, 128, 70, "Enforcer", "bans")
    f.arrow((412, 355), (394, 355))
    f.arrow((266, 355), (248, 355), dash=True)
    f.arrow((184, 320), (184, 216), (330, 216), (330, 136), dash=True)
    f.text(196, 204, "Enforce mode", "start", italic=True)
    f.arrow((330, 390), (330, 452))
    f.box(250, 452, 160, 50, "Report to you")
    return f.svg()


def connection_flow() -> str:
    """The order of the checks as a flow chart. The numbers are those of the list under it in the README."""
    f = Fig(958, "How a connection is checked",
            "Flow chart in five steps. 1: if the name is on a block list, the answer is that it does not exist. 2: if the "
            "address is on a block list, the connection is dropped. 3: if a Suricata rule matches, it is dropped. Everything "
            "else passes at full speed. 4: the rules and the model search a copy. 5: if there is proof and Enforce mode "
            "is on, the connection is cut or the address banned. Otherwise the finding is only reported.")
    x, right = 230, 500
    f.box(110, 16, 240, 46, "A device connects", radius=23)
    steps = ((150, ("1. Is the name", "on a block list?"), ("Name", "not found")),
             (306, ("2. Is the address", "on a block list?"), ("Dropped",)),
             (462, ("3. Does a Suricata", "rule match?"), ("Dropped",)))
    above = 62
    for y, question, outcome in steps:
        f.arrow((x, above), (x, y - 60))
        f.diamond(x, y, 190, 60, *question)
        f.arrow((x + 190, y), (right, y))
        f.text(458, y - 9, "yes", italic=True)
        f.box(right, y - 32, 190, 64, *outcome)
        f.text(x + 12, y + 84, "no", "start", italic=True)
        above = y + 60
    f.arrow((x, above), (x, 560))
    f.box(90, 560, 280, 50, "Passes at full speed")
    f.arrow((x, 610), (x, 664), dash=True)
    f.text(x + 12, 643, "copy", "start", italic=True)
    f.box(90, 664, 280, 70, "4. Rules and model", "search the copy")
    f.arrow((x, 734), (x, 768))
    f.diamond(x, 832, 190, 64, "5. Proof, and", "Enforce mode?")
    f.arrow((x + 190, 832), (right, 832))
    f.text(458, 823, "yes", italic=True)
    f.box(right, 797, 190, 70, "Connection cut", "or address banned")
    f.path(f"M {x} 896 V 920")
    f.text(x + 12, 914, "no", "start", italic=True)
    f.arrow((x, 920), (500, 920))
    f.box(500, 897, 190, 46, "Reported only", radius=23)
    return f.svg()


def evidence() -> str:
    """The conditions for an automatic block, as four questions."""
    f = Fig(478, "What an automatic block needs",
            "Four questions, one under the other. 1: is it a known threat, that is on a threat list, an exact virus match or a "
            "severe intrusion rule? 2: did a different kind of check report the same address within 24 hours? 3: is the address "
            "neither protected nor in use for more than a day? 4: is Enforce mode on? Only four times yes leads to a block. "
            "Any no means that it is only reported.")
    steps = (("1. Is it a known threat?", "threat list, exact virus match or severe intrusion rule"),
             ("2. Does a different kind of check agree?", "about the same address, within 24 hours"),
             ("3. Is it safe to block the address?", "not protected, and not in use for over a day"),
             ("4. Is Enforce mode on?", "you decide this"))
    f.box(596, 16, 116, 370, "Report", "only", radius=0)
    for i, rows in enumerate(steps):
        y = 16 + i * 100
        f.box(8, y, 500, 70, *rows)
        f.arrow((508, y + 35), (596, y + 35))
        f.text(548, y + 26, "no", italic=True)
        f.arrow((258, y + 70), (258, y + (100 if i < 3 else 102)))
        f.text(270, y + 93, "yes", "start", italic=True)
    f.box(158, 418, 200, 46, "Block", radius=23)
    return f.svg()


def ban_length() -> str:
    """How long an address stays banned each time it comes back: four times longer, 30 days at most."""
    f = Fig(440, "Length of a ban",
            "Plot with a logarithmic time axis. For a finding with a score from 70 to 89 the first ban lasts 15 "
            "minutes and each return multiplies it by four: 1 hour, 4 hours, 16 hours, then 64 hours, about "
            "11 days and at most 30 days. From a score of 90 it starts at 1 day: then 4 days, 16 days and 30 days.")
    left, right, top, bottom = 90, 700, 20, 360
    lo, hi = math.log10(4), math.log10(150000)
    names = {15: "15 min", 60: "1 h", 240: "4 h", 960: "16 h", 3840: "2.7 days", 15360: "11 days", 43200: "30 days",
             1440: "1 day", 5760: "4 days", 23040: "16 days"}

    def px(n: float) -> float:
        return round(left + (n - 0.5) / 7 * (right - left), 1)

    def py(minutes: float) -> float:
        return round(bottom - (math.log10(minutes) - lo) / (hi - lo) * (bottom - top), 1)

    f.path(f"M {left} {top} V {bottom} H {right}")
    f.text(left - 12, top + 14, "longer", "end", italic=True)
    f.text(left - 12, bottom - 2, "shorter", "end", italic=True)
    for n in range(1, 8):
        f.path(f"M {px(n)} {bottom} v 8")
        f.text(px(n), bottom + 30, str(n))
    f.text((left + right) / 2, bottom + 66, "How many times the address was banned")
    for start, dash in ((15, False), (1440, True)):
        lengths = [min(43200, start * 4 ** (n - 1)) for n in range(1, 8)]
        pts = [(px(n), py(m)) for n, m in enumerate(lengths, 1)]
        f.path("M " + " L ".join(f"{x:g} {y:g}" for x, y in pts), dash)
        for i, ((x, y), m) in enumerate(zip(pts, lengths)):
            if dash:
                f.box(x - 5, y - 5, 10, 10)
            else:
                f.dot(x, y, 5, "#FFF")
            if dash and i < 4:
                f.text(x - 10 if i < 3 else x, y - 18, names[m])
            elif not dash and i < 6:
                f.text(x + 10, y + 24, names[m], "start")
    f.text(px(1) - 20, py(1440) + 36, "score 90 or more", "start", italic=True)
    f.text(right, py(240) + 60, "score 70 to 89: four times longer each time", "end", italic=True)
    return f.svg()


def detection() -> str:
    """Three questions with an example each, one incident per device, and two ways it can end."""
    f = Fig(402, "How something is detected",
            "Block diagram. Three checks ask one question each. Lists and signatures: is it known to be bad, such as an "
            "address on a threat list? Heuristic rules: does it look like an attack, such as a call every 5 minutes? Device "
            "model: is it unusual for this device, such as a camera that contacts 40 addresses? The answers become one "
            "incident per device. It is always reported to you, and leads to a block only with proof.")
    for y, name, question, example in (
            (16, "Lists and signatures", "Is it known to be bad?", "an address on a threat list"),
            (146, "Heuristic rules", "Does it look like an attack?", "a call every 5 minutes"),
            (276, "Device model", "Is it unusual for this device?", "a camera contacts 40 addresses")):
        f.box(8, y, 280, 110)
        f.text(148, y + 32, name)
        f.text(148, y + 60, question)
        f.text(148, y + 88, example, italic=True)
    f.box(350, 166, 130, 70, "One incident", "per device")
    f.arrow((288, 71), (415, 71), (415, 166))
    f.arrow((288, 201), (350, 201))
    f.arrow((288, 331), (415, 331), (415, 236))
    f.box(592, 76, 120, 70, "Report", "to you")
    f.box(592, 256, 120, 70, "Block", dash=True)
    f.arrow((480, 188), (500, 188), (500, 111), (592, 111))
    f.text(542, 102, "always", italic=True)
    f.arrow((480, 214), (500, 214), (500, 291), (592, 291), dash=True)
    f.middle(542, 316, ("only with", "proof"))
    return f.svg()


def _gaps(minutes: tuple[float, ...]) -> tuple[float, float]:
    """The middle gap between calls, and how far gaps usually are from it: the test in flow_rules.py."""
    gaps = [b - a for a, b in zip(minutes, minutes[1:])]
    mid = median(gaps)
    return mid, median(abs(g - mid) for g in gaps) / mid


def beacon() -> str:
    """The best known rule: calls at even intervals against calls of a person."""
    timer = (2, 7.1, 11.8, 17, 22.3, 27.1, 32, 37.2, 41.9, 47, 52.2, 57)
    person = (3, 5, 7, 13, 17, 19, 29, 31, 38, 44, 46, 55)
    (mid_a, off_a), (mid_b, off_b) = _gaps(timer), _gaps(person)
    verdict_a, verdict_b = ("reported" if off < 0.35 else "ignored" for off in (off_a, off_b))
    f = Fig(400, "Regular calls and irregular calls",
            f"Two time lines of one hour with twelve connections each, and the minutes between them. A program on a timer "
            f"calls about every {mid_a:.0f} minutes; the gaps stray from that by {100 * off_a:.0f} percent, so it is "
            f"{verdict_a}. For a person browsing the gaps are between 2 and 10 minutes and stray by {100 * off_b:.0f} percent, "
            f"so it is {verdict_b}.")
    left, right = 20, 700

    def px(minute: float) -> float:
        return round(left + minute / 60 * (right - left), 1)

    for top, name, calls, off, verdict in ((16, "Program on a timer: even gaps", timer, off_a, verdict_a),
                                           (176, "Person browsing: uneven gaps", person, off_b, verdict_b)):
        f.text(left, top + 18, name, "start")
        f.text(right, top + 18, f"stray {100 * off:.0f}%: {verdict}", "end")
        f.path(f"M {left} {top + 90} H {right}")
        for m in calls:
            f.path(f"M {px(m)} {top + 90} v -42")
            f.dot(px(m), top + 48, 4, "#000" if verdict == "reported" else "#FFF")
        for a, b in zip(calls, calls[1:]):
            f.text(px((a + b) / 2), top + 114, f"{b - a:.0f}")
    for m in range(0, 61, 10):
        f.path(f"M {px(m)} 334 v -8")
        f.text(px(m), 358, str(m), "start" if m == 0 else "end" if m == 60 else "middle")
    f.path(f"M {left} 334 H {right}")
    f.text((left + right) / 2, 388, "Time (minutes). Numbers under the lines: minutes between two calls")
    return f.svg()


def windows() -> str:
    """How far back every check looks, from a flood to the memory of confirmed attacks."""
    groups = (("Fast attacks", (("Flood", 1, "1 min", True), ("Repeated logins", 10, "10 min", True),
                                ("Device model, short", 10, "10 min", False))),
              ("Within hours", (("Large upload", 60, "1 h", True), ("Address sweep", 60, "1 h", True),
                                ("Port scan", 120, "2 h", True), ("Device model, long", 120, "2 h", False),
                                ("Lasting contact", 180, "3 h", True))),
              ("Patient attacks", (("Regular calls", 1440, "1 day", True), ("Quiet contacts", 10080, "7 days", True),
                                   ("Attack memory", 259200, "180 days", True))))
    f = Fig(536, "How far back each check looks",
            "Chart of the time each check looks back, on a logarithmic scale that starts now. " + ". ".join(
                title + ": " + ", ".join(f"{name} {label}" for name, _, label, _ in rows) for title, rows in groups) + ".")
    left, right, y = 206, 700, 62

    def px(minutes: float) -> float:
        return round(left + 26 + math.log10(minutes) / 5.42 * (right - left - 122), 1)

    f.text(left, 28, "now", italic=True)
    f.arrow((left + 26, 21), (right, 21))
    f.text(right, 48, "looks further back", "end", italic=True)
    for title, rows in groups:
        first = y
        for name, minutes, label, rule in rows:
            f.text(left - 12, y + 7, name, "end")
            f.path(f"M {left} {y} H {px(minutes)}", dash=not rule)
            f.dot(px(minutes), y, 5, "#000" if rule else "#FFF")
            f.text(px(minutes) + 14, y + 7, label, "start")
            y += 34
        if title != groups[-1][0]:
            f.path(f"M 8 {y - 4} H {right}", dash=True)
            f.text(right, first + 41, title, "end", italic=True)
        else:
            f.text(right, first + 7, title, "end", italic=True)
        y += 26
    f.path(f"M {left} 40 V {y - 42}")
    f.dot(216, 519, 5)
    f.text(230, 526, "Heuristic rule", "start")
    f.dot(436, 519, 5, "#FFF")
    f.text(450, 526, "Device model", "start")
    return f.svg()


def model() -> str:
    """The five steps of the device model beside a real calculation, from tests/trace_model_score.py."""
    peak = json.loads((OUT / "model-score.json").read_text(encoding="utf-8"))["peak"]
    words = {"local_unanswered": ("unanswered calls", "to neighbours"), "admin_targets": ("neighbours tried", "for file shares")}
    one, two = peak["parts"]
    # Another attack peaks in other numbers: those are shown by their name in adaptive_model.py.
    for part in (one, two):
        words.setdefault(part["name"], (part["name"].replace("_", " "), "in 10 minutes"))
    counted = " and ".join(f"{part['now']:.0f} {' '.join(words[part['name']])}" for part in (one, two))
    total, cutoff = f"{peak['score']:.1f}", f"{peak['cutoff']:.1f}"
    f = Fig(604, "How the device model works, with an example",
            f"Five steps on the left, an example on the right: one phone in 10 minutes. 1, count: {counted}. "
            f"2, compare with its own past: usually {one['usual']:.0f} and {two['usual']:.0f}. 3, rate how rare that is "
            f"from 0 to 8: {one['evidence']:.1f} and {two['evidence']:.1f}. 4, add the two rarest: {total}. 5, decide: "
            f"{total} is above the cut-off of {cutoff}, so there is a hint.")
    steps = (("1. Count", "25 numbers in 10 minutes"), ("2. Compare", "with the device's own past"),
             ("3. Rate", "how rare is it, from 0 to 8?"), ("4. Add", "the two rarest kinds"),
             ("5. Decide", "is it above the cut-off?"))
    f.text(133, 30, "What the model does", italic=True)
    f.text(502, 30, "Example: one phone, two of its numbers", italic=True)
    for i, rows in enumerate(steps):
        y = 50 + i * 112
        f.box(8, y, 250, 80, *rows)
        if i < 4:
            f.arrow((133, y + 80), (133, y + 112))
    for x, part in ((394, one), (610, two)):
        f.box(x - 102, 50, 204, 80, f"{part['now']:.0f} {words[part['name']][0]}", words[part["name"]][1])
        f.box(x - 102, 162, 204, 80, f"usually {part['usual']:.0f}")
        f.box(x - 102, 274, 204, 80, f"rarity {part['evidence']:.1f}")
        f.arrow((x, 130), (x, 162))
        f.arrow((x, 242), (x, 274))
        f.arrow((x, 354), (x, 386))
    f.box(292, 386, 420, 80, f"{one['evidence']:.1f} + {two['evidence']:.1f} = {total}")
    f.arrow((502, 466), (502, 498))
    f.box(292, 498, 420, 80, f"{total} is above {cutoff}: a hint for you", "(under it, nothing is shown)")
    return f.svg()


def model_score() -> str:
    """The score of one simulated device before and during an attack; the data is from tests/trace_model_score.py."""
    data = json.loads((OUT / "model-score.json").read_text(encoding="utf-8"))
    rows, begin, hours = data["windows"], data["attack_from_hour"], data["attack_hours"]
    f = Fig(470, "Score of one device over a day",
            "Line plot from 12 hours before to 12 hours after the start of an attack. In ordinary hours the score of a simulated "
            "phone stays between 0 and 7, below a cut-off near 9. When it starts to try its neighbours, the score jumps to "
            "16 within an hour, which gives a hint, and again to 15.")
    left, right, top, bottom, most = 66, 700, 50, 386, 20

    def px(hour: float) -> float:
        return round(left + (hour - begin + 12) / 24 * (right - left), 1)

    def py(score: float) -> float:
        return round(bottom - score / most * (bottom - top), 1)

    f.text(8, 28, "Score: how unusual the last 10 minutes were", "start")
    f.box(left, top, right - left, bottom - top)
    for score in range(0, most + 1, 5):
        f.path(f"M {left} {py(score)} h 8 M {right} {py(score)} h -8")
        f.text(left - 10, py(score) + 7, str(score), "end")
    for hour in range(-12, 13, 4):
        x = px(begin + hour)
        f.path(f"M {x} {bottom} v -8 M {x} {top} v 8")
        f.text(x, bottom + 26, str(hour).replace("-", "\u2212"), "end" if hour == 12 else "middle")
    f.text((left + right) / 2, bottom + 62, "Hours before and after the attack begins")
    f.path("M " + " L ".join(f"{px(t)} {py(cut)}" for t, _, cut in rows), dash=True)
    f.path("M " + " L ".join(f"{px(t)} {py(score)}" for t, score, _ in rows))
    high = [(px(t), py(score)) for t, score, cut in rows if score > cut]
    for x, y in high:
        f.dot(x, y, 5)
    f.text(px(begin - 11.4), py(9.4) - 12, "cut-off: ordinary hours stay below", "start")
    f.text(px(begin - 6), py(13), "ordinary hours", italic=True)
    f.path(f"M {px(begin)} {top} V {bottom} M {px(begin + hours)} {top} V {bottom}", dash=True)
    f.text(px(begin + hours / 2), top + 28, "attack", italic=True)
    for x, y in high[:1]:  # a quiet attack may never cross the cut-off
        f.text(x + 12, y - 4, "hint", "start")
    f.text(px(begin + hours + 3), py(13), "quiet again", italic=True)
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
