"""Reading the append-only JSONL logs that agents write locally."""
from __future__ import annotations

import json
import time
from datetime import datetime
from pathlib import Path

BACKFILL_AGE = 24 * 3600
BACKFILL_BYTES = 4_000_000


def parse_ts(value) -> float:
    try:
        return datetime.fromisoformat(value).timestamp()
    except (TypeError, ValueError):
        return time.time()


class Tailer:
    """Reads complete new lines from append-only JSONL files and remembers its place across restarts."""

    def __init__(self, engine, root: Path, pattern: str):
        self.e, self.root, self.pattern = engine, root, pattern
        self.offsets = {r["path"]: r["offset"] for r in engine.store.query("SELECT * FROM tails")}
        self.files: list[Path] = []
        self.scanned = 0.0

    def lines(self):
        now = time.time()
        if now - self.scanned > 5:
            self.files, self.scanned = [], now
            for f in self.root.glob(self.pattern) if self.root.is_dir() else []:
                try:
                    if now - f.stat().st_mtime < BACKFILL_AGE:
                        self.files.append(f)
                except OSError:
                    continue
        for f in self.files:
            key = str(f)
            try:
                size = f.stat().st_size
                start = self.offsets.get(key)
                skip_partial = False
                if start is None or start > size:
                    start = max(0, size - BACKFILL_BYTES)
                    skip_partial = start > 0
                if start == size:
                    continue
                with open(f, "rb") as fh:
                    fh.seek(start)
                    data = fh.read(16_000_000)
            except OSError:
                continue
            end = data.rfind(b"\n") + 1
            if not end:
                continue
            chunk = data[:end].split(b"\n")
            for raw in chunk[1:] if skip_partial else chunk:
                if raw.strip():
                    try:
                        obj = json.loads(raw)
                    except ValueError:
                        continue
                    if isinstance(obj, dict):
                        yield f, obj
            self.offsets[key] = start + end
            self.e.store.upsert("tails", "path", {"path": key, "offset": start + end})


INPUT_KEYS = ("command", "file_path", "notebook_path", "url", "pattern", "query", "skill", "description", "path")


def describe_input(data) -> tuple[str, str | None]:
    """The one field that says what a call does. Contents such as file bodies are never read."""
    if not isinstance(data, dict):
        return "", None
    detail = next((str(data[k]) for k in INPUT_KEYS if isinstance(data.get(k), str)), "")
    path = data.get("file_path") or data.get("notebook_path")
    return detail, path if isinstance(path, str) else None
