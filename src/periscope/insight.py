"""Plain-language session summaries. Deterministic: every sentence is computed from stored records."""
from __future__ import annotations

import os
import time
from collections import Counter

EDITS = {"edit", "write", "multiedit", "notebookedit", "apply_patch"}


def _n(count: int, one: str, many: str | None = None) -> str:
    return f"{count} {one if count == 1 else many or one + 's'}"


def summarise(store, sid: str) -> dict | None:
    s = store.one("SELECT * FROM agent_sessions WHERE id=?", (sid,))
    if not s:
        return None
    calls = store.query("SELECT * FROM tool_calls WHERE session_id=? ORDER BY start", (sid,))
    tools = Counter(c["tool"] for c in calls)
    edited = Counter(c["path"] for c in calls if c["path"] and c["tool"].lower() in EDITS)
    failed = [c for c in calls if c["status"] == "failed"]
    denied = sum(c["status"] == "denied" for c in calls)
    dests = store.query("SELECT COALESCE(domain,raddr) d, COUNT(*) n FROM connections WHERE session_id=? AND scope='public' GROUP BY d ORDER BY n DESC", (sid,))
    alerts = store.query("SELECT id, title, severity FROM alerts WHERE session_id=? ORDER BY last DESC", (sid,))
    subs = store.scalar("SELECT COUNT(*) FROM agent_sessions WHERE parent_id=?", (sid,))
    facts = []
    if calls:
        top = ", ".join(f"{t} ({n})" for t, n in tools.most_common(4))
        facts.append(f"Made {_n(len(calls), 'tool call')}: {top}.")
    if edited:
        names = ", ".join(os.path.basename(p) for p, _ in edited.most_common(3))
        facts.append(f"Changed {_n(len(edited), 'file')}, most often {names}.")
    if failed or denied:
        parts = [_n(len(failed), "call") + " failed"] if failed else []
        parts += [_n(denied, "call") + (" was" if denied == 1 else " were") + " denied"] if denied else []
        facts.append(" and ".join(parts) + ".")
    if subs:
        facts.append(f"Delegated work to {_n(subs, 'sub-agent')}.")
    if dests:
        facts.append(f"Its processes reached {_n(len(dests), 'public destination')}, mainly {', '.join(d['d'] for d in dests[:3])}.")
    if alerts:
        facts.append(f"{_n(len(alerts), 'alert')} raised.")
    inferences = []
    total = len(calls) or 1
    reads = sum(n for t, n in tools.items() if t.lower() in ("read", "grep", "glob", "ls", "websearch", "webfetch"))
    writes = sum(n for t, n in tools.items() if t.lower() in EDITS)
    if len(calls) >= 5:
        if writes / total > 0.35:
            inferences.append("Mostly editing files.")
        elif reads / total > 0.5:
            inferences.append("Mostly reading and searching.")
        elif sum(n for t, n in tools.items() if t.lower() in ("bash", "powershell", "exec")) / total > 0.5:
            inferences.append("Mostly running commands.")
    recent = [c for c in calls[-10:] if c["status"] == "failed"]
    if len(recent) >= 5:
        inferences.append(f"May be struggling: {len(recent)} of its last 10 calls failed.")
    return {"session": s, "facts": facts or ["No tool activity recorded yet."], "inferences": inferences, "tools": tools.most_common(12),
            "files": [{"path": p, "count": n} for p, n in edited.most_common(20)], "destinations": dests[:20], "alerts": alerts,
            "failures": [{"tool": c["tool"], "error": c["error"], "ts": c["start"]} for c in failed[-10:]], "method": "deterministic summary v1",
            "assessed": time.time()}
