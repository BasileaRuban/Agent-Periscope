"""Recorded events and export."""
from __future__ import annotations

import csv
import io
import json
import time

from fastapi import APIRouter
from fastapi.responses import Response

from shared.schemas.events import event_json

from ..queries import find_events



def router(engine) -> APIRouter:
    api, db = APIRouter(prefix="/api/v1"), engine.store

    @api.get("/events")
    def events(q: str = "", types: str = "", piid: str = "", session: str = "", severity: str = "", before: float | None = None, limit: int = 100):
        return find_events(db, q, types, piid, session, severity, before, max(1, min(limit, 1000)))

    @api.get("/events/export")
    def export(format: str = "json", q: str = "", types: str = "", limit: int = 20000):
        rows = find_events(db, q, types, "", "", "", None, max(1, min(limit, 100000)))
        name = f"periscope-events-{time.strftime('%Y%m%d-%H%M%S')}"
        if format == "csv":
            buf = io.StringIO()
            cols = ["event_time_utc", "event_type", "severity", "summary", "process_instance_id", "agent_id", "agent_session_id", "attribution_confidence", "source_provider"]
            w = csv.writer(buf)
            w.writerow(cols + ["attributes"])
            for r in rows:
                cells = [str(r[c] if r[c] is not None else "") for c in cols] + [json.dumps(r["attributes"])]
                # A leading = + - @ or control character would run as a formula when the file is opened in Excel.
                w.writerow(["'" + c if c[:1] in "=+-@\t\r\n" and c else c for c in cells])
            return Response("\ufeff" + buf.getvalue(), media_type="text/csv", headers={"Content-Disposition": f"attachment; filename={name}.csv"})
        return Response(json.dumps(rows, indent=1), media_type="application/json", headers={"Content-Disposition": f"attachment; filename={name}.json"})

    @api.get("/events/{eid}")
    def event(eid: str):
        row = db.one("SELECT * FROM events WHERE event_id=?", (eid,))
        if not row:
            raise KeyError(eid)
        return event_json(row)

    return api
