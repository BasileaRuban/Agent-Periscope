"""Reading the append-only JSONL logs that agents write locally."""
from __future__ import annotations

import json
import re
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


class Changed:
    """Tells whether a file is new or different since the last time it was asked about."""

    def __init__(self):
        self.seen: dict[Path, float] = {}

    def __call__(self, path: Path) -> bool:
        try:
            stamp = path.stat().st_mtime
        except OSError:
            return False
        if self.seen.get(path) == stamp:
            return False
        self.seen[path] = stamp
        return True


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


INPUT_KEYS = ("command", "file_path", "filePath", "notebook_path", "url", "pattern", "query", "skill", "description", "path", "directoryPath")
PATH_KEYS = ("file_path", "filePath", "notebook_path", "path")


def patch_files(text: str, escaped: bool = False) -> list[str]:
    """The file names in a patch, without its contents. `escaped` is for a patch inside a script string."""
    name = r"((?:\\\\|(?!\\n)[^\n])+)" if escaped else r"([^\n]+)"
    found = re.findall(r"\*\*\* (?:Add|Update|Delete) File: " + name, text)
    # A name that the script puts together while it runs is not known here.
    return [(n.replace("\\\\", "\\") if escaped else n).strip() for n in found if not (escaped and re.search(r"""['"`]\s*\+|\$\{""", n))]


def describe_input(data) -> tuple[str, str | None]:
    """The one field that says what a call does. Contents such as file bodies are never read."""
    if not isinstance(data, dict):
        return "", None
    detail = next((data[k] for k in INPUT_KEYS if isinstance(data.get(k), str)), "")
    path = next((data[k] for k in PATH_KEYS if isinstance(data.get(k), str)), None)
    if not detail and isinstance(data.get("urls"), list):
        detail = ", ".join(map(str, data["urls"][:5]))
    if not path and isinstance(data.get("replacements"), list):
        files = [r["filePath"] for r in data["replacements"] if isinstance(r, dict) and isinstance(r.get("filePath"), str)]
        path, detail = files[0] if files else None, ", ".join(dict.fromkeys(files))[:600] or detail
    if "*** Begin Patch" in str(data.get("input")):
        files = patch_files(str(data["input"]))
        path, detail = files[0] if files else None, ("patch " + ", ".join(files))[:600]
    return detail, path
