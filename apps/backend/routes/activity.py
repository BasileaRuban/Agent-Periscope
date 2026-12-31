"""Processes, commands, agents, files and network."""
from __future__ import annotations

import time

from fastapi import APIRouter

from engine.analytics import summary
from engine.process_tracker.process import live_agents

from ..queries import AGENT_FIELDS, find_events, like



def router(engine) -> APIRouter:
    api, db = APIRouter(prefix="/api/v1"), engine.store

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

    @api.get("/agents")
    def agents():
        return live_agents(engine)

    @api.get("/agent-sessions")
    def sessions(limit: int = 100):
        return db.query(AGENT_FIELDS + "WHERE s.parent_id IS NULL ORDER BY (s.status='active') DESC, s.last DESC LIMIT ?", (max(1, min(limit, 500)),))

    @api.get("/agent-sessions/{sid:path}")
    def session(sid: str):
        out = summary.summarise(db, sid)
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

    @api.get("/files")
    def files(q: str = "", kind: str = "", sensitive: bool = False, before: float | None = None, limit: int = 200):
        rows = find_events(db, q, f"FILE_{kind}" if kind else "FILE_*", "", "", "", before, 2000 if sensitive else max(1, min(limit, 1000)))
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

    return api
