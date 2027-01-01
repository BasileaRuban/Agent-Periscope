"""Agent sessions and tool calls, and their links to processes and files."""
from __future__ import annotations

import os
import re
import time
import uuid

from engine.event_normalizer.redact import redact
from engine.policy_engine.detector import SHELL_TOOLS
from shared.paths import norm

NAMESPACE = uuid.UUID("7b7c4b8e-61a5-4c0c-9b1c-0a4f3b0f6a11")


READ_TOOLS = {"read", "grep", "glob", "ls", "view", "read_file", "list_dir", "grep_search", "file_search", "view_image", "read_notebook_cell_output",
              "copilot_getnotebooksummary", "notebook_list_packages", "run_notebook_cell", "memory"}


def letters(text: str) -> str:
    return re.sub(r"[^a-z0-9]", "", text.lower())


class SessionSink:
    """Shared handling of sessions and tool calls for every agent integration."""

    def __init__(self, engine):
        self.e = engine
        self.known: dict[str, dict] = {}

    def session(self, sid: str, agent_id: str, agent_name: str, ts: float, source: str, **kw) -> dict:
        s = self.known.get(sid)
        store = self.e.store
        if s is None:
            s = store.one("SELECT * FROM agent_sessions WHERE id=?", (sid,))
            if s is None:
                s = {"id": sid, "agent_id": agent_id, "agent_name": agent_name, "start": ts, "last": ts, "status": "idle",
                     "source": source, "name": None, "cwd": None, "piid": None, "assoc_conf": "unknown", "model": None,
                     "version": None, "tokens_in": 0, "tokens_out": 0, "parent_id": None, "end": None}
                store.upsert("agent_sessions", "id", s)
                self.e.emit("AGENT_SESSION_START", source, f"{agent_name} session started", ts=ts, agent_id=agent_id, agent_session_id=sid,
                            event_id=str(uuid.uuid5(NAMESPACE, sid + ":start")), attribution_confidence="confirmed",
                            attributes={"cwd": kw.get("cwd"), "parent_session": kw.get("parent_id")})
            self.known[sid] = s
        patch = {k: v for k, v in kw.items() if v is not None and s.get(k) != v}
        if ts > (s["last"] or 0):
            patch["last"] = ts
        if patch:
            s.update(patch)
            store.upsert("agent_sessions", "id", {"id": sid, **patch})
        return s

    def stored(self, agent_id: str) -> dict[str, str | None]:
        """Every session of an agent in the history, with its name."""
        return {r["id"]: r["name"] for r in self.e.store.query("SELECT id, name FROM agent_sessions WHERE agent_id=?", (agent_id,))}

    def rename(self, sid: str, title) -> None:
        """Use the title that the agent itself shows for a session."""
        title = " ".join(title.split())[:80] if isinstance(title, str) else ""
        name = redact(title)[0]
        if not name or self.e.store.scalar("SELECT name FROM agent_sessions WHERE id=?", (sid,)) == name:
            return
        self.e.store.write("UPDATE agent_sessions SET name=? WHERE id=?", (name, sid))
        if sid in self.known:
            self.known[sid]["name"] = name

    def end_session(self, sid: str, ts: float, source: str, status: str = "ended") -> None:
        s = self.known.get(sid) or self.e.store.one("SELECT * FROM agent_sessions WHERE id=?", (sid,))
        if not s or s["status"] in ("ended", "failed"):
            return
        s["status"] = status
        self.known[sid] = s
        self.e.store.upsert("agent_sessions", "id", {"id": sid, "status": status, "end": ts})
        self.e.emit("AGENT_SESSION_END", source, f"{s['agent_name']} session {status}", ts=ts, agent_id=s["agent_id"], agent_session_id=sid,
                    process_instance_id=s["piid"], attribution_confidence="confirmed", attributes={"status": status})

    def tool_start(self, s: dict, call_id: str, tool: str, detail: str | None, path: str | None, ts: float, source: str,
                   status: str = "running") -> None:
        detail, secrets = redact(detail)
        detail = (detail or "")[:1500]
        self.e.store.write("INSERT OR IGNORE INTO tool_calls(id,session_id,tool,detail,path,start,status) VALUES(?,?,?,?,?,?,?)",
                           (call_id, s["id"], tool, detail, path, ts, status))
        ev = self.e.emit("AGENT_TOOL_CALL", source, f"{tool}: {' '.join(detail.split())[:160]}" if detail else tool, ts=ts,
                         event_id=str(uuid.uuid5(NAMESPACE, call_id + ":start")), agent_id=s["agent_id"], agent_session_id=s["id"],
                         process_instance_id=s["piid"], attribution_confidence="confirmed",
                         attributes={"tool": tool, "detail": detail, "status": status, "call_id": call_id, "path": path, "secrets": secrets})
        if path and tool.lower() not in READ_TOOLS:
            calls = self.e.file_calls
            calls[norm(path)] = (ts, call_id, s["id"], s["agent_id"], s["piid"])
            if len(calls) > 2000:
                for k in list(calls)[:1000]:
                    del calls[k]
            # The file event may already be stored, because logs can be written after the change itself.
            self.e.store.write(
                "UPDATE events SET session_id=?, agent_id=?, confidence='strong', piid=?, "
                "attrs=json_set(attrs,'$.attribution','An agent tool call named this file at the same time','$.tool_call_id',?) "
                "WHERE type LIKE 'FILE_%' AND ts BETWEEN ? AND ? AND session_id IS NULL AND lower(json_extract(attrs,'$.path'))=lower(?)",
                (s["id"], s["agent_id"], s["piid"], call_id, ts - 5, ts + 15, os.path.normpath(path)))
        return ev

    def tool_end(self, s: dict, call_id: str, status: str, ts: float, source: str, error: str | None = None) -> None:
        error = (redact(error)[0] or "")[:400] or None
        row = self.e.store.one("SELECT tool, start, detail FROM tool_calls WHERE id=?", (call_id,))
        if not row:
            return
        self.e.store.write("UPDATE tool_calls SET end=?, status=?, error=? WHERE id=?", (ts, status, error, call_id))
        self.e.emit("AGENT_TOOL_CALL", source, f"{row['tool']} {status}", ts=ts, event_id=str(uuid.uuid5(NAMESPACE, call_id + ":end")),
                    agent_id=s["agent_id"], agent_session_id=s["id"], process_instance_id=s["piid"], attribution_confidence="confirmed",
                    severity="low" if status == "failed" else "info",
                    attributes={"tool": row["tool"], "status": status, "call_id": call_id, "error": error,
                                "duration": round(max(0, ts - row["start"]), 2)})

    def is_shell_call(self, call_id: str) -> bool:
        return (self.e.store.scalar("SELECT tool FROM tool_calls WHERE id=?", (call_id,)) or "").lower() in SHELL_TOOLS

    def bind_processes(self, evidence: str) -> None:
        """Attach agent processes to their sessions. One process can hold several, so new commands go to the latest one."""
        latest: dict[str, dict] = {}
        for s in self.known.values():
            if s["piid"] in self.e.procs and s["assoc_conf"] == "confirmed" and s["status"] not in ("ended", "failed") and not s["parent_id"]:
                if s["piid"] not in latest or (s["last"] or 0) > (latest[s["piid"]]["last"] or 0):
                    latest[s["piid"]] = s
        for piid, s in latest.items():
            p = self.e.procs.get(piid)
            if not p or p.session_id == s["id"]:
                continue
            agent = {"id": s["agent_id"], "name": s["agent_name"], "confidence": "confirmed", "evidence": f"{evidence} (PID {p.pid})"}
            if p.session_id is None:
                self.e.bind_session(p, s["id"], agent)
            else:  # Commands that are already running belong to the earlier session.
                p.agent, p.session_id = agent, s["id"]
                self.e.save_proc(p)

    def handoff(self, s: dict, target: str, call_id: str, ts: float, source: str, detail: str | None = None) -> None:
        self.e.emit("AGENT_HANDOFF", source, f"{s['agent_name']} delegated to {target}", ts=ts, agent_id=s["agent_id"],
                    event_id=str(uuid.uuid5(NAMESPACE, call_id + ":handoff")), agent_session_id=s["id"], process_instance_id=s["piid"],
                    attribution_confidence="confirmed", attributes={"target": target, "call_id": call_id, "detail": redact(detail)[0]})

    def link_processes(self, agent_id: str) -> None:
        """Match shell tool calls to the OS process they started, using time, ancestry and command text."""
        now = time.time()
        calls = self.e.store.query(
            "SELECT t.id, t.session_id, t.tool, t.detail, t.start, t.end, s.piid, s.parent_id FROM tool_calls t JOIN agent_sessions s ON s.id=t.session_id "
            "WHERE t.piid IS NULL AND t.start>? AND s.agent_id=?", (max(self.e.started, now - 90), agent_id))
        for c in calls:
            root = c["piid"]
            if not root and c["parent_id"]:
                root = self.e.store.scalar("SELECT piid FROM agent_sessions WHERE id=?", (c["parent_id"],))
            if c["tool"].lower() not in SHELL_TOOLS or not root:
                continue
            kids = self.e.store.query(
                "SELECT piid, cmdline, name FROM processes WHERE agent_root=? AND kind='shell' AND start BETWEEN ? AND ? "
                "AND piid NOT IN (SELECT piid FROM tool_calls WHERE piid IS NOT NULL) ORDER BY start",
                (root, c["start"] - 1, (c["end"] or c["start"] + 20) + 1))
            want = letters(c["detail"])[:50]
            match = next((k for k in kids if len(want) > 5 and want in letters(k["cmdline"] or "")), None)
            conf = "strong"
            if not match and len(kids) == 1:
                match, conf = kids[0], "suspected"
            if match:
                self.e.store.write("UPDATE tool_calls SET piid=?, link_conf=? WHERE id=?", (match["piid"], conf, c["id"]))
                p = self.e.procs.get(match["piid"])
                if conf == "strong" and p and p.session_id != c["session_id"] and not c["parent_id"]:
                    p.session_id = c["session_id"]
                    self.e.save_proc(p)
