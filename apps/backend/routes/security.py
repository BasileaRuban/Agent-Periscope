"""Alerts, policies, approvals, control and audit."""
from __future__ import annotations

from fastapi import APIRouter, Body

from native.control_broker import broker
from shared.schemas.events import event_json



def router(engine) -> APIRouter:
    api, db = APIRouter(prefix="/api/v1"), engine.store

    @api.get("/alerts")
    def alerts(status: str = "", severity: str = "", limit: int = 200):
        where, args = ["1"], []
        for col, value in (("status", status), ("severity", severity)):
            if value:
                where.append(f"{col}=?")
                args.append(value)
        return db.query(f"SELECT * FROM alerts WHERE {' AND '.join(where)} ORDER BY last DESC LIMIT ?", (*args, max(1, min(limit, 1000))))

    @api.get("/alerts/{aid}")
    def alert(aid: str):
        row = db.one("SELECT * FROM alerts WHERE id=?", (aid,))
        if not row:
            raise KeyError(aid)
        ids = row["evidence"][:50]
        rows = db.query(f"SELECT * FROM events WHERE event_id IN ({','.join('?' * len(ids))}) ORDER BY ts", ids) if ids else []
        return {**row, "events": [event_json(r) for r in rows]}

    @api.patch("/alerts/{aid}")
    def update_alert(aid: str, body: dict = Body(...)):
        row = db.one("SELECT * FROM alerts WHERE id=?", (aid,))
        if not row:
            raise KeyError(aid)
        status, label = body.get("status", row["status"]), body.get("label", row["label"])
        if status not in ("open", "acknowledged", "resolved") or label not in (None, "expected", "real_problem", "false_alarm"):
            raise ValueError("Unknown status or label")
        db.write("UPDATE alerts SET status=?, label=?, note=? WHERE id=?", (status, label, str(body.get("note", row["note"]) or "")[:2000], aid))
        db.audit("user", f"alert {status}", row["title"], "saved", label or "")
        engine.hub.publish("alert", {"id": aid})
        return alert(aid)

    @api.get("/policies")
    def policies():
        hits = {r["rule_id"]: r["n"] for r in db.query("SELECT rule_id, SUM(count) n FROM alerts GROUP BY rule_id")}
        return [{**p, "hits": hits.get(p["id"], 0)} for p in engine.policies.items.values()]

    @api.get("/policies/{pid}/history")
    def policy_history(pid: str):
        return engine.policies.history(pid)

    @api.patch("/policies/{pid}")
    def policy_update(pid: str, patch: dict = Body(...)):
        out = engine.policies.update(pid, patch)
        db.audit("user", "change policy", out["name"], f"version {out['version']}", ", ".join(patch))
        return out

    @api.post("/policies/{pid}/rollback/{version}")
    def policy_rollback(pid: str, version: int):
        out = engine.policies.rollback(pid, version)
        db.audit("user", "roll back policy", out["name"], f"version {out['version']}", f"restored version {version}")
        return out

    @api.get("/approvals")
    def approvals(status: str = ""):
        return db.query("SELECT * FROM control" + (" WHERE status=?" if status else "") + " ORDER BY created DESC LIMIT 200", (status,) if status else ())

    @api.post("/control")
    def control_request(body: dict = Body(...)):
        return broker.request_action(engine, str(body.get("action")), str(body.get("piid")), str(body.get("reason") or ""), idem=body.get("idempotency_key"))

    @api.post("/approvals/{cid}/{decision}")
    def approve(cid: str, decision: str):
        if decision not in ("approve", "reject"):
            raise ValueError("Decision must be approve or reject")
        return broker.decide(engine, cid, decision == "approve")

    @api.get("/audit")
    def audit(limit: int = 200):
        return db.query("SELECT * FROM audit ORDER BY id DESC LIMIT ?", (max(1, min(limit, 1000)),))

    return api
