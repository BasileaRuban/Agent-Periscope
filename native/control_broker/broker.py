"""Allowlisted process actions: request, human approval, identity re-check, action, audit."""
from __future__ import annotations

import json
import os
import time
import uuid

from native import system_api

ACTIONS = ("terminate", "suspend", "resume")
PROTECTED = {
    "system", "registry", "secure system", "memory compression", "system idle process", "smss", "csrss", "wininit", "winlogon",
    "services", "lsass", "lsaiso", "svchost", "dwm", "fontdrvhost", "explorer", "sihost", "ctfmon", "msmpeng", "nissrv",
    "securityhealthservice", "mssense", "logonui", "spoolsv", "audiodg", "conhost",
}


def is_protected(name: str, pid: int) -> bool:
    return pid <= system_api.LAST_KERNEL_PID or name.lower().removesuffix(".exe") in PROTECTED


def _own_chain(engine) -> set[str]:
    out, p = set(), engine.by_pid.get(os.getpid())
    while p and p.piid not in out:
        out.add(p.piid)
        p = engine.procs.get(p.ppiid) if p.ppiid else None
    return out


def _live_target(engine, piid: str):
    p = engine.procs.get(piid)
    if not p:
        raise LookupError("That process has already exited.")
    if is_protected(p.name, p.pid):
        raise PermissionError(f"{p.name} is a protected Windows process.")
    if p.piid in _own_chain(engine):
        raise PermissionError("Periscope will not act on itself or the programs that started it.")
    return p


def request_action(engine, action: str, piid: str, reason: str, origin: str = "user", idem: str | None = None) -> dict:
    if action not in ACTIONS:
        raise ValueError("Unsupported action")
    idem = idem or str(uuid.uuid4())
    old = engine.store.one("SELECT * FROM control WHERE idem=?", (idem,))
    if old:
        return old
    try:
        p = _live_target(engine, piid)
    except (LookupError, PermissionError) as exc:
        engine.store.audit(origin, f"request {action}", piid, "refused", str(exc))
        raise
    cid = str(uuid.uuid4())
    engine.store.upsert("control", "id", dict(
        id=cid, idem=idem, action=action, piid=piid, target=json.dumps({"name": p.name, "pid": p.pid, "ctime": p.ctime}),
        reason=reason[:500], origin=origin, status="pending", created=time.time()))
    engine.store.audit(origin, f"request {action}", f"{p.name} ({p.pid})", "waiting for approval", reason[:500])
    engine.emit("CONTROL_REQUEST", "control", f"Asked to {action} {p.name} (PID {p.pid})", proc=p,
                attribution_confidence="confirmed", attributes={"control_id": cid, "action": action, "origin": origin})
    return engine.store.one("SELECT * FROM control WHERE id=?", (cid,))


def decide(engine, cid: str, approve: bool) -> dict:
    row = engine.store.one("SELECT * FROM control WHERE id=?", (cid,))
    if not row:
        raise KeyError(cid)
    # Claim the request atomically so that two approvals cannot both act.
    if not engine.store.write("UPDATE control SET status='deciding', decided=? WHERE id=? AND status='pending'", (time.time(), cid)):
        raise ValueError(f"This request was already handled ({row['status']}).")
    target = row["target"]
    label = f"{target['name']} ({target['pid']})"
    if not approve:
        status, message = "rejected", "Rejected. Nothing was done."
    elif engine.settings["mode"] != "control":
        status, message = "simulated", "Observe mode is on, so nothing was done. Switch to control mode to act."
    elif time.time() - row["created"] > 900:
        status, message = "expired", "The request was more than 15 minutes old. Make a new one."
    else:
        try:
            _live_target(engine, row["piid"])
            system_api.control_process(target["pid"], target["ctime"], row["action"])
            status, message = "succeeded", f"{row['action'].capitalize()} succeeded."
        except Exception as exc:
            status, message = "failed", str(exc)
    engine.store.write("UPDATE control SET status=?, result=? WHERE id=?", (status, json.dumps(message), cid))
    engine.store.audit("user", f"{'approve' if approve else 'reject'} {row['action']}", label, status, message)
    engine.emit("POLICY_DECISION", "control", f"{'Approved' if approve else 'Rejected'}: {row['action']} {label}",
                process_instance_id=row["piid"], attribution_confidence="confirmed", attributes={"control_id": cid, "approved": approve})
    if approve:
        engine.emit("CONTROL_RESULT", "control", f"{row['action'].capitalize()} {label}: {status}", process_instance_id=row["piid"],
                    attribution_confidence="confirmed", severity="medium" if status == "succeeded" else "info",
                    attributes={"control_id": cid, "status": status, "message": message})
    return engine.store.one("SELECT * FROM control WHERE id=?", (cid,))
