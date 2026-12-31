"""Queries shared by several routes."""
from __future__ import annotations

import time

from shared.schemas.events import event_json

AGENT_FIELDS = ("SELECT s.*, (SELECT COUNT(*) FROM tool_calls t WHERE t.session_id=s.id) calls, "
                "(SELECT COUNT(*) FROM tool_calls t WHERE t.session_id=s.id AND t.status='failed') failures, "
                "(SELECT COUNT(*) FROM tool_calls t WHERE t.session_id=s.id AND t.status='running') running, "
                "(SELECT COUNT(*) FROM agent_sessions c WHERE c.parent_id=s.id) subagents FROM agent_sessions s ")



def like(q: str) -> str:
    return "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


def find_events(db, q, types, piid, session, severity, before, limit):
    where, args = ["ts<?"], [before or time.time() + 60]
    if types:
        names = types.split(",")
        where.append("(" + " OR ".join(["type LIKE ? ESCAPE '\\'"] * len(names)) + ")")
        args += [n.replace("_", "\\_").replace("*", "%") for n in names]
    for col, value in (("piid", piid), ("session_id", session), ("severity", severity)):
        if value:
            where.append(f"{col}=?")
            args.append(value)
    if q:
        where.append("(summary LIKE ? ESCAPE '\\' OR attrs LIKE ? ESCAPE '\\')")
        args += [like(q), like(q.replace("\\", "\\\\"))]
    return [event_json(r) for r in db.query(f"SELECT * FROM events WHERE {' AND '.join(where)} ORDER BY ts DESC LIMIT ?", (*args, limit))]
