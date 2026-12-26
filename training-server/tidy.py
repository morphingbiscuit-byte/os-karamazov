#!/usr/bin/env python3
"""Apply the users' deletions to your copy of the archive, and remove days older than a year: tidy.py FOLDER

What prepare.py made of these rows is removed as well, so run it again before you train.
When many routers are to be deleted at once, nothing of them is touched until you add --confirm-deletions.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import os
from pathlib import Path
import struct
import sys
from typing import Iterator

HEAD = struct.Struct(">IBI16s")  # length of the rest, kind, day, router
FEW = 5  # as fewDeletions in main.go: more than this and a tenth of all routers needs a yes
SETS = ".sets"  # in the archive: the folders that prepare.py wrote. fetch.sh takes no file of this name from the server.
SET_FILES = ("known.npz", "open.npz", "summary.json")


def records(raw: bytes) -> Iterator[tuple[bytes, bytes]]:
    at = 0
    while at + HEAD.size <= len(raw):
        size, _, _, router = HEAD.unpack_from(raw, at)
        yield router, raw[at:at + 4 + size]
        at += 4 + size


def deleted(folder: Path) -> set[str]:
    """The numbers in the list of the server. Newer ones have the day behind the number."""
    listed = folder / "deleted"
    return {line.split()[0] for line in listed.read_text().splitlines() if line.strip()} if listed.exists() else set()


def forget_sets(folder: Path) -> None:
    listed = folder / SETS
    for out in listed.read_text().splitlines() if listed.exists() else ():
        for name in SET_FILES:
            (Path(out) / name).unlink(missing_ok=True)
    listed.unlink(missing_ok=True)


def main(folder: Path, confirmed: bool = False) -> int:
    gone = {bytes.fromhex(n) for n in deleted(folder)}
    oldest = (datetime.now(timezone.utc) - timedelta(days=365)).strftime("%Y-%m-%d")
    removed, days = 0, []
    for path in sorted(folder.glob("2*")):
        if path.name[:10] < oldest:
            forget_sets(folder)
            path.unlink()
        else:
            days.append(path)
    here = {router for path in days for router, _ in records(path.read_bytes())}
    many = len(here & gone) > max(FEW, len(here) // 10) and not confirmed
    if here & gone and not many:
        forget_sets(folder)
    for path in days if not many else ():
        raw, kept = path.read_bytes(), []
        for router, record in records(raw):
            if router in gone:
                removed += 1
            else:
                kept.append(record)
        if (data := b"".join(kept)) != raw:
            new = path.with_name("." + path.name)
            new.write_bytes(data)
            os.replace(new, path)
    if many:
        raise SystemExit(f"DELETIONS HELD: the server lists {len(here & gone)} of the {len(here)} routers in your copy as deleted. Nothing of them "
                         "was removed. If that is right and nobody broke into the server, run this again with --confirm-deletions.")
    return removed


if __name__ == "__main__":
    words = [a for a in sys.argv[1:] if a != "--confirm-deletions"]
    if len(words) != 1:
        raise SystemExit(__doc__)
    if (held := Path(words[0]) / "held").exists() and held.stat().st_size:
        print("Deletions are held on the server until you confirm them there, see README.md.", file=sys.stderr)
    print(f"{main(Path(words[0]), len(words) < len(sys.argv) - 1)} records of deleted routers removed")
