"""The execution graph and behaviour analysis."""
from __future__ import annotations

import time

from fastapi import APIRouter

from engine.analytics import summary
from engine.execution_graph import graph



def router(engine) -> APIRouter:
    api, db = APIRouter(prefix="/api/v1"), engine.store

    @api.get("/graph")
    def execution_graph(root: str, minutes: float = 60):
        out = graph.build(db, root, max(1, min(minutes, 7 * 1440)))
        if not out:
            raise KeyError(root)
        return out

    @api.get("/behaviour")
    def behaviour():
        base, rows = engine.baselines, []
        heaviest: dict[str, object] = {}
        for p in list(engine.procs.values()):
            if p.pid > 4 and (p.name not in heaviest or p.cpu > heaviest[p.name].cpu):
                heaviest[p.name] = p
        for name, (n, cpu, mem, score) in list(engine.programs.items()):
            b = base.get(name)
            if b and name in heaviest and (cpu > 0.3 or (score or 0) > 1):
                rows.append({"piid": heaviest[name].piid, "name": name, "count": n, "cpu": cpu, "mem": mem, "score": score,
                             "base_cpu": b[1], "base_mem": b[3], "samples": b[0]})
        recent = db.query("SELECT id FROM agent_sessions WHERE parent_id IS NULL ORDER BY (status='active') DESC, last DESC LIMIT 6")
        return {"processes": sorted(rows, key=lambda r: (-(r["score"] or 0), -r["cpu"]))[:60], "programs": len(base), "ready": sum(b[0] >= 300 for b in list(base.values())),
                "sessions": [summary.summarise(db, r["id"]) for r in recent],
                "hours": db.query("SELECT CAST(ts/3600 AS INTEGER)*3600 hour, CASE WHEN type LIKE 'FILE%' THEN 'files' WHEN type LIKE 'NETWORK%' THEN 'network' WHEN type LIKE 'AGENT%' "
                                  "THEN 'agents' WHEN type LIKE 'PROCESS%' THEN 'processes' END grp, COUNT(*) n FROM events WHERE ts>? AND grp IS NOT NULL GROUP BY hour, grp ORDER BY hour",
                                  (time.time() - 86400,))}

    @api.get("/models")
    def models():
        return {"models": [], "note": "No AI model is used. Detection and summaries are deterministic."}

    return api
