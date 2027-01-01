"""Applies newer masking rules once to history that was stored with older ones."""
from __future__ import annotations

import json

from .redact import redact

VERSION = 2
COLUMNS = {"processes": ("piid", ["cmdline"]), "tool_calls": ("id", ["detail", "error"]), "events": ("seq", ["summary", "attrs"]),
           "alerts": ("id", ["title", "facts"]), "control": ("id", ["reason"]), "agent_sessions": ("id", ["name"])}


def _deep(value):
    if isinstance(value, str):
        return redact(value)[0]
    if isinstance(value, dict):
        return {k: _deep(v) for k, v in value.items()}
    return [_deep(v) for v in value] if isinstance(value, list) else value


def remask(store) -> int:
    """Return how many stored values were changed. Runs before monitoring starts."""
    if store.get_setting("mask_version", 1) >= VERSION:
        return 0
    changed = 0
    for table, (key, columns) in COLUMNS.items():
        for column in columns:
            updates = []
            for row in store.query(f"SELECT {key} k, {column} v FROM {table} WHERE {column} IS NOT NULL"):
                old = row["v"]
                if column in ("attrs", "facts"):  # Stored as JSON, so mask the texts inside it.
                    try:
                        data = json.loads(old)
                    except ValueError:
                        continue
                    new = _deep(data)
                    if new != data:
                        updates.append((json.dumps(new), row["k"]))
                elif (new := redact(old)[0]) != old:
                    updates.append((new, row["k"]))
            store.write_many(f"UPDATE {table} SET {column}=? WHERE {key}=?", updates)
            changed += len(updates)
    # Rebuild the file once, so that text deleted or replaced earlier is really gone.
    store.write("PRAGMA wal_checkpoint(TRUNCATE)")
    store.write("VACUUM")
    store.write("PRAGMA wal_checkpoint(TRUNCATE)")
    store.set_setting("mask_version", VERSION)
    return changed
