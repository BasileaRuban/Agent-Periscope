"""System status, health, settings and resource history."""
from __future__ import annotations

import json
import time
from pathlib import Path

from fastapi import APIRouter, Body

from engine.process_tracker.process import live_agents
from native import system_api
from shared.schemas.events import event_json
from shared.version import __version__



def router(engine) -> APIRouter:
    api, db = APIRouter(prefix="/api/v1"), engine.store

    @api.get("/system")
    def system():
        return {"version": __version__, "machine_id": engine.machine_id, "started": engine.started, "now": time.time(), "mode": engine.settings["mode"],
                "system": engine.system, "agents": live_agents(engine), "platform": system_api.NAME,
                "alerts": db.query("SELECT severity, COUNT(*) n FROM alerts WHERE status='open' GROUP BY severity"),
                "pending": db.scalar("SELECT COUNT(*) FROM control WHERE status='pending'"), "health": list(engine.health.values())}

    @api.get("/system/health")
    def health():
        size = sum(f.stat().st_size for f in Path(db.path).parent.glob("periscope.db*"))
        return {"collectors": list(engine.health.values()), "queue": engine.queue.qsize(), "queue_max": engine.queue.maxsize, "dropped": engine.dropped,
                "received": engine.received, "rate": list(engine.rate), "db_path": db.path, "db_bytes": size, "events": db.scalar("SELECT COUNT(*) FROM events"),
                "oldest": db.scalar("SELECT MIN(ts) FROM events"), "watched": engine.watched, "uptime": time.time() - engine.started,
                "failed_watches": engine.file_collector.failed if engine.file_collector else {}, "limits": system_api.LIMITS,
                "by_type": db.query("SELECT type, COUNT(*) n FROM events GROUP BY type ORDER BY n DESC"),
                "gaps": [event_json(r) for r in db.query("SELECT * FROM events WHERE type='TELEMETRY_GAP' ORDER BY ts DESC LIMIT 10")]}

    @api.get("/settings")
    def settings():
        return engine.settings

    @api.patch("/settings")
    def set_settings(patch: dict = Body(...)):
        before = engine.settings
        after = engine.update_settings(patch)
        for k in patch:
            if before[k] != after[k]:
                db.audit("user", f"change setting {k}", "Periscope", "saved", json.dumps(after[k])[:300])
        engine.hub.publish("settings", after)
        return after

    @api.get("/resources")
    def resources(minutes: float = 10):
        minutes = max(1, min(minutes, 7 * 1440))
        step = max(2, minutes * 60 / 300)
        return db.query("SELECT MAX(ts) ts, AVG(cpu) cpu, AVG(mem) mem, AVG(gpu) gpu, AVG(disk_r) disk_r, AVG(disk_w) disk_w, AVG(net_s) net_s, "
                        "AVG(net_r) net_r FROM samples WHERE ts>? GROUP BY CAST(ts/? AS INTEGER) ORDER BY ts", (time.time() - minutes * 60, step))

    return api
