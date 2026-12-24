#!/usr/bin/env python3
"""Apply the users' deletions to your copy of the archive, and remove days older than a year: tidy.py FOLDER"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import os
from pathlib import Path
import struct
import sys

HEAD = struct.Struct(">IBI16s")  # length of the rest, kind, day, router


def main(folder: Path) -> int:
    listed = folder / "deleted"
    gone = {bytes.fromhex(line) for line in listed.read_text().split()} if listed.exists() else set()
    oldest = (datetime.now(timezone.utc) - timedelta(days=365)).strftime("%Y-%m-%d")
    removed = 0
    for path in sorted(folder.glob("2*")):
        if path.name[:10] < oldest:
            path.unlink()
            continue
        raw, kept, at = path.read_bytes(), [], 0
        while at + HEAD.size <= len(raw):
            size, _, _, router = HEAD.unpack_from(raw, at)
            end = at + 4 + size
            if router in gone:
                removed += 1
            else:
                kept.append(raw[at:end])
            at = end
        if (data := b"".join(kept)) != raw:
            new = path.with_name("." + path.name)
            new.write_bytes(data)
            os.replace(new, path)
    return removed


if __name__ == "__main__":
    print(f"{main(Path(sys.argv[1]))} records of deleted routers removed")
