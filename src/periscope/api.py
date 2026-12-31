"""Local HTTP and WebSocket API.

Loopback only. The Host header is checked to stop DNS rebinding, and anything that changes state needs the per-install
token, so a web page open in the browser cannot drive Periscope.
"""
from __future__ import annotations

import asyncio
import csv
import io
import json
import secrets
import time
from pathlib import Path

from fastapi import APIRouter, Body, FastAPI, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles

from . import __version__, control, graph, insight
from .collectors.agent_logs import IngestAdapter
from .engine import Engine
from .schema import IngestEvent
from .store import event_json

WEB = Path(__file__).parent / "web"
LOCAL_HOSTS = {"127.0.0.1", "localhost"}
CSP = ("default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self' ws://127.0.0.1:* ws://localhost:*; "
       "object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
AGENT_FIELDS = ("SELECT s.*, (SELECT COUNT(*) FROM tool_calls t WHERE t.session_id=s.id) calls, "
                "(SELECT COUNT(*) FROM tool_calls t WHERE t.session_id=s.id AND t.status='failed') failures, "
                "(SELECT COUNT(*) FROM tool_calls t WHERE t.session_id=s.id AND t.status='running') running, "
                "(SELECT COUNT(*) FROM agent_sessions c WHERE c.parent_id=s.id) subagents FROM agent_sessions s ")


def local_host(value: str | None) -> bool:
    return (value or "").rsplit(":", 1)[0].lower() in LOCAL_HOSTS


def like(q: str) -> str:
    return "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


def create_app(engine: Engine, token: str) -> FastAPI:
    app = FastAPI(title="Agent Periscope", version=__version__, docs_url=None, redoc_url=None, openapi_url="/api/v1/openapi.json")
    api = APIRouter(prefix="/api/v1")
    db = engine.store
    ingest = IngestAdapter(engine)

    @app.middleware("http")
    async def guard(request: Request, call_next):
        if not local_host(request.headers.get("host")):
            return JSONResponse({"detail": "Periscope only answers on this computer."}, 403)
        if request.method not in ("GET", "HEAD") and not secrets.compare_digest(
                request.headers.get("x-periscope-token", "").encode(), token.encode()):
            return JSONResponse({"detail": "Missing or wrong Periscope token."}, 401)
        response = await call_next(request)
        response.headers.update({"Content-Security-Policy": CSP, "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer",
                                 "Cache-Control": "no-cache" if request.url.path.startswith("/static") else "no-store"})
        return response

    @app.exception_handler(ValueError)
    async def bad_value(_, exc):
        return JSONResponse({"detail": str(exc)}, 400)

    @app.exception_handler(LookupError)
    async def missing(_, exc):
        return JSONResponse({"detail": exc.args[0] if exc.args and isinstance(exc, LookupError) and not isinstance(exc, KeyError) else "Not found"}, 404)

    @app.exception_handler(PermissionError)
    async def refused(_, exc):
        return JSONResponse({"detail": str(exc)}, 403)

    @app.get("/", response_class=HTMLResponse)
    def index():
        return (WEB / "index.html").read_text("utf-8").replace("{{TOKEN}}", token)

    app.mount("/static", StaticFiles(directory=WEB), name="static")

    # ---- system -------------------------------------------------------
    @api.get("/system")
    def system():
        roots: dict[str, dict] = {}
        for p in list(engine.procs.values()):
            if not p.agent_root:
                continue
            r = roots.setdefault(p.agent_root, {"piid": p.agent_root, "cpu": 0, "mem": 0, "procs": 0, "name": p.agent["name"], "agent_id": p.agent["id"],
                                                "session_id": p.session_id, "confidence": p.agent["confidence"], "start": p.start, "pid": p.pid})
            r["cpu"] += p.cpu
            r["mem"] += p.private
            r["procs"] += 1
            if p.piid == p.agent_root:
                r.update(confidence=p.agent["confidence"], start=p.start, pid=p.pid, evidence=p.agent["evidence"], cwd=p.cwd)
        return {"version": __version__, "machine_id": engine.machine_id, "started": engine.started, "now": time.time(), "mode": engine.settings["mode"],
                "system": engine.system, "agents": sorted(roots.values(), key=lambda r: (-RANKED.get(r["confidence"], 0), -r["mem"])),
                "alerts": db.query("SELECT severity, COUNT(*) n FROM alerts WHERE status='open' GROUP BY severity"),
                "pending": db.scalar("SELECT COUNT(*) FROM control WHERE status='pending'"), "health": list(engine.health.values())}

    @api.get("/system/health")
    def health():
        size = sum(f.stat().st_size for f in Path(db.path).parent.glob("periscope.db*"))
        return {"collectors": list(engine.health.values()), "queue": engine.queue.qsize(), "queue_max": engine.queue.maxsize, "dropped": engine.dropped,
                "received": engine.received, "rate": list(engine.rate), "db_path": db.path, "db_bytes": size, "events": db.scalar("SELECT COUNT(*) FROM events"),
                "oldest": db.scalar("SELECT MIN(ts) FROM events"), "watched": engine.watched, "uptime": time.time() - engine.started,
                "failed_watches": getattr(getattr(engine, "file_collector", None), "failed", {}),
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

    # ---- resources ------------------------------------------------------
    @api.get("/resources")
    def resources(minutes: float = 10):
        minutes = max(1, min(minutes, 7 * 1440))
        step = max(2, minutes * 60 / 300)
        return db.query("SELECT MAX(ts) ts, AVG(cpu) cpu, AVG(mem) mem, AVG(gpu) gpu, AVG(disk_r) disk_r, AVG(disk_w) disk_w, AVG(net_s) net_s, "
                        "AVG(net_r) net_r FROM samples WHERE ts>? GROUP BY CAST(ts/? AS INTEGER) ORDER BY ts", (time.time() - minutes * 60, step))

    # ---- processes ------------------------------------------------------
    @api.get("/processes")
    def processes():
        return [p.public() for p in list(engine.procs.values()) if p.pid != 0]

    @api.get("/processes/{piid}")
    def process(piid: str):
        live = engine.procs.get(piid)
        row = live.public() if live else db.one("SELECT * FROM processes WHERE piid=?", (piid,))
        if not row:
            raise KeyError(piid)
        chain, parent = [], row["ppiid"]
        while parent and len(chain) < 12:
            up = db.one("SELECT piid, ppiid, pid, name, end FROM processes WHERE piid=?", (parent,))
            if not up:
                break
            chain.append(up)
            parent = up["ppiid"]
        b = engine.baselines.get(row["name"])
        return {**row, "history": list(live.hist) if live else [], "ancestors": chain,
                "children": db.query("SELECT piid, pid, name, start, end, exit_code FROM processes WHERE ppiid=? ORDER BY start DESC LIMIT 50", (piid,)),
                "connections": db.query("SELECT * FROM connections WHERE piid=? ORDER BY last DESC LIMIT 50", (piid,)),
                "alerts": db.query("SELECT id, title, severity, last FROM alerts WHERE piid=? ORDER BY last DESC LIMIT 20", (piid,)),
                "tool": db.one("SELECT id, tool, detail, session_id, link_conf FROM tool_calls WHERE piid=?", (piid,)),
                "baseline": b and {"samples": b[0], "cpu": b[1], "mem": b[3]}}

    # ---- commands -------------------------------------------------------
    @api.get("/commands")
    def commands(q: str = "", kind: str = "all", agent: bool = False, before: float | None = None, limit: int = 150):
        """Process launches and semantic tool calls stay separate records, told apart by `record`."""
        limit = max(1, min(limit, 500))
        before = before or time.time() + 60
        out = []
        if kind in ("all", "process"):
            where, args = ["preexisting=0", "p.start<?", "p.name!='conhost.exe'"], [before]
            if q:
                where.append("(p.cmdline LIKE ? ESCAPE '\\' OR p.name LIKE ? ESCAPE '\\')")
                args += [like(q)] * 2
            if agent:
                where.append("p.agent_id IS NOT NULL")
            out += db.query("SELECT 'process' record, p.piid id, p.piid, p.name title, p.cmdline detail, p.cwd, p.start, p.end, p.exit_code, p.agent_name, p.agent_conf, "
                            "p.session_id, p.kind, (SELECT name FROM processes x WHERE x.piid=p.ppiid) parent, NULL status, NULL error FROM processes p WHERE "
                            + " AND ".join(where) + " ORDER BY p.start DESC LIMIT ?", (*args, limit))
        if kind in ("all", "tool"):
            where, args = ["t.start<?"], [before]
            if q:
                where.append("(t.detail LIKE ? ESCAPE '\\' OR t.tool LIKE ? ESCAPE '\\')")
                args += [like(q)] * 2
            out += db.query("SELECT 'tool' record, t.id, t.piid, t.tool title, t.detail, s.cwd, t.start, t.end, NULL exit_code, s.agent_name, 'confirmed' agent_conf, "
                            "t.session_id, 'tool' kind, COALESCE(s.name, s.agent_name) parent, t.status, t.error FROM tool_calls t JOIN agent_sessions s ON s.id=t.session_id WHERE "
                            + " AND ".join(where) + " ORDER BY t.start DESC LIMIT ?", (*args, limit))
        return sorted(out, key=lambda r: -r["start"])[:limit]

    # ---- agents ---------------------------------------------------------
    @api.get("/agents")
    def agents():
        return system()["agents"]

    @api.get("/agent-sessions")
    def sessions(limit: int = 100):
        return db.query(AGENT_FIELDS + "WHERE s.parent_id IS NULL ORDER BY (s.status='active') DESC, s.last DESC LIMIT ?", (max(1, min(limit, 500)),))

    @api.get("/agent-sessions/{sid:path}")
    def session(sid: str):
        out = insight.summarise(db, sid)
        if not out:
            raise KeyError(sid)
        calls = db.query("SELECT * FROM tool_calls WHERE session_id=? ORDER BY start DESC LIMIT 200", (sid,))
        procs = [p for p in list(engine.procs.values()) if p.session_id == sid]
        return {**out, "calls": calls, "subagents": db.query(AGENT_FIELDS + "WHERE s.parent_id=? ORDER BY s.last DESC", (sid,)),
                "resources": {"cpu": sum(p.cpu for p in procs), "mem": sum(p.private for p in procs), "procs": len(procs)}}

    @api.get("/execution-sessions")
    def executions(limit: int = 100):
        return db.query("SELECT exec_id, MIN(ts) start, MAX(ts) last, COUNT(*) events, MAX(agent_id) agent_id FROM events WHERE exec_id IS NOT NULL "
                        "GROUP BY exec_id ORDER BY last DESC LIMIT ?", (max(1, min(limit, 500)),))

    # ---- events ---------------------------------------------------------
    def find_events(q, types, piid, session, severity, before, limit):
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

    @api.get("/events")
    def events(q: str = "", types: str = "", piid: str = "", session: str = "", severity: str = "", before: float | None = None, limit: int = 100):
        return find_events(q, types, piid, session, severity, before, max(1, min(limit, 1000)))

    @api.get("/events/export")
    def export(format: str = "json", q: str = "", types: str = "", limit: int = 20000):
        rows = find_events(q, types, "", "", "", None, max(1, min(limit, 100000)))
        name = f"periscope-events-{time.strftime('%Y%m%d-%H%M%S')}"
        if format == "csv":
            buf = io.StringIO()
            cols = ["event_time_utc", "event_type", "severity", "summary", "process_instance_id", "agent_id", "agent_session_id", "attribution_confidence", "source_provider"]
            w = csv.writer(buf)
            w.writerow(cols + ["attributes"])
            for r in rows:
                cells = [str(r[c] if r[c] is not None else "") for c in cols] + [json.dumps(r["attributes"])]
                # A leading = + - @ would run as a formula when the file is opened in Excel.
                w.writerow(["'" + c if c[:1] in "=+-@" and c else c for c in cells])
            return Response("\ufeff" + buf.getvalue(), media_type="text/csv", headers={"Content-Disposition": f"attachment; filename={name}.csv"})
        return Response(json.dumps(rows, indent=1), media_type="application/json", headers={"Content-Disposition": f"attachment; filename={name}.json"})

    @api.get("/events/{eid}")
    def event(eid: str):
        row = db.one("SELECT * FROM events WHERE event_id=?", (eid,))
        if not row:
            raise KeyError(eid)
        return event_json(row)

    @api.post("/events", status_code=202)
    def post_events(body: list[IngestEvent] | IngestEvent):
        items = body if isinstance(body, list) else [body]
        if len(items) > 1000:
            raise ValueError("Send at most 1000 events at a time")
        for item in items:
            ingest.handle(item)
        return {"accepted": len(items)}

    @app.post("/v1/traces")
    async def otlp(request: Request):
        """OpenTelemetry traces (OTLP over HTTP, JSON encoding) that follow the GenAI conventions."""
        if "json" not in request.headers.get("content-type", ""):
            raise HTTPException(415, "Set OTEL_EXPORTER_OTLP_PROTOCOL=http/json. Protobuf is not supported.")
        try:
            items = otlp_events(await request.json())
        except (ValueError, TypeError, AttributeError) as exc:
            raise HTTPException(400, "Not a valid OTLP JSON body") from exc
        await asyncio.to_thread(lambda: [ingest.handle(i, "opentelemetry") for i in items])
        return {"partialSuccess": {}}

    # ---- files and network ------------------------------------------------
    @api.get("/files")
    def files(q: str = "", kind: str = "", sensitive: bool = False, before: float | None = None, limit: int = 200):
        rows = find_events(q, f"FILE_{kind}" if kind else "FILE_*", "", "", "", before, 2000 if sensitive else max(1, min(limit, 1000)))
        rows = [r for r in rows if not sensitive or r["attributes"].get("sensitive")][:limit]
        return {"events": rows, "watched": engine.watched}

    @api.get("/network")
    def network(q: str = "", scope: str = "", direction: str = "", open: bool = False, limit: int = 300):
        where, args = ["1"], []
        for col, value in (("scope", scope), ("direction", direction)):
            if value:
                where.append(f"{col}=?")
                args.append(value)
        if open:
            where.append("closed=0")
        if q:
            where.append("(name LIKE ? ESCAPE '\\' OR domain LIKE ? ESCAPE '\\' OR raddr LIKE ? ESCAPE '\\' OR agent_name LIKE ? ESCAPE '\\')")
            args += [like(q)] * 4
        return {"connections": db.query(f"SELECT * FROM connections WHERE {' AND '.join(where)} ORDER BY closed, first DESC LIMIT ?", (*args, max(1, min(limit, 1000)))),
                "listeners": engine.listeners,
                "top": db.query("SELECT COALESCE(domain, raddr) dest, COUNT(*) n, COUNT(DISTINCT name) programs, MAX(last) last FROM connections WHERE scope='public' AND last>? "
                                "GROUP BY dest ORDER BY n DESC LIMIT 8", (time.time() - 86400,))}

    # ---- alerts ----------------------------------------------------------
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

    # ---- graph and behaviour ----------------------------------------------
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
                "sessions": [insight.summarise(db, r["id"]) for r in recent],
                "hours": db.query("SELECT CAST(ts/3600 AS INTEGER)*3600 hour, CASE WHEN type LIKE 'FILE%' THEN 'files' WHEN type LIKE 'NETWORK%' THEN 'network' WHEN type LIKE 'AGENT%' "
                                  "THEN 'agents' WHEN type LIKE 'PROCESS%' THEN 'processes' END grp, COUNT(*) n FROM events WHERE ts>? AND grp IS NOT NULL GROUP BY hour, grp ORDER BY hour",
                                  (time.time() - 86400,))}

    @api.get("/models")
    def models():
        return {"models": [], "note": "No AI model is used. Detection and summaries are deterministic."}

    # ---- policies ----------------------------------------------------------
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

    # ---- control ------------------------------------------------------------
    @api.get("/approvals")
    def approvals(status: str = ""):
        return db.query("SELECT * FROM control" + (" WHERE status=?" if status else "") + " ORDER BY created DESC LIMIT 200", (status,) if status else ())

    @api.post("/control")
    def control_request(body: dict = Body(...)):
        return control.request_action(engine, str(body.get("action")), str(body.get("piid")), str(body.get("reason") or ""), idem=body.get("idempotency_key"))

    @api.post("/approvals/{cid}/{decision}")
    def approve(cid: str, decision: str):
        if decision not in ("approve", "reject"):
            raise ValueError("Decision must be approve or reject")
        return control.decide(engine, cid, decision == "approve")

    @api.get("/audit")
    def audit(limit: int = 200):
        return db.query("SELECT * FROM audit ORDER BY id DESC LIMIT ?", (max(1, min(limit, 1000)),))

    # ---- live stream -----------------------------------------------------------
    @api.websocket("/stream")
    async def stream(ws: WebSocket):
        origin = ws.headers.get("origin", "")
        if not local_host(ws.headers.get("host")) or origin != f"http://{ws.headers.get('host')}":
            await ws.close(1008)
            return
        await ws.accept()
        q: asyncio.Queue = asyncio.Queue(maxsize=200)
        engine.hub.loop = asyncio.get_running_loop()
        engine.hub.clients.add(q)

        async def send():
            while True:
                await ws.send_text(await q.get())

        sender = asyncio.create_task(send())
        try:
            while True:
                await ws.receive_text()
        except (WebSocketDisconnect, RuntimeError):
            pass
        finally:
            sender.cancel()
            engine.hub.clients.discard(q)

    app.include_router(api)
    return app


RANKED = {"unknown": 0, "suspected": 1, "strong": 2, "confirmed": 3}


def otlp_events(body: dict) -> list[IngestEvent]:
    def attrs(items):
        return {a["key"]: next(iter(a.get("value", {}).values()), None) for a in items or []}

    out = []
    for rs in body.get("resourceSpans", []):
        res = attrs(rs.get("resource", {}).get("attributes"))
        for scope in rs.get("scopeSpans", []):
            for span in scope.get("spans", []):
                a = attrs(span.get("attributes"))
                op = a.get("gen_ai.operation.name")
                if op not in ("execute_tool", "invoke_agent", "create_agent"):
                    continue
                agent = str(a.get("gen_ai.agent.name") or res.get("service.name") or "OpenTelemetry agent")[:80]
                sid = str(a.get("gen_ai.conversation.id") or span.get("traceId") or "trace")[:120]
                pid = res.get("process.pid")
                common = dict(agent=agent, session_id=sid, pid=int(pid) if pid else None)
                start, end = int(span["startTimeUnixNano"]) / 1e9, int(span.get("endTimeUnixNano") or 0) / 1e9
                failed = (span.get("status") or {}).get("code") in (2, "STATUS_CODE_ERROR")
                if op == "execute_tool":
                    call = str(a.get("gen_ai.tool.call.id") or span.get("spanId"))[:120]
                    tool = str(a.get("gen_ai.tool.name") or span.get("name") or "tool")[:120]
                    out.append(IngestEvent(event_type="AGENT_TOOL_CALL", call_id=call, tool=tool, status="running", ts=start, **common))
                    if end:
                        out.append(IngestEvent(event_type="AGENT_TOOL_CALL", call_id=call, tool=tool, status="failed" if failed else "completed", ts=end, **common))
                else:
                    out.append(IngestEvent(event_type="AGENT_SESSION_START", ts=start, **common))
                    if end:
                        out.append(IngestEvent(event_type="AGENT_SESSION_END", status="failed" if failed else "completed", ts=end, **common))
    return sorted(out, key=lambda e: e.ts or 0)
