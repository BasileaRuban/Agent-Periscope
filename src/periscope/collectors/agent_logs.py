"""Semantic agent activity read from the session logs that Claude Code and Codex already write locally.

Kept: tool names, a redacted one-line input, status, timing, model, token counts.
Never kept: prompts, replies, file contents, tool output.
"""
from __future__ import annotations

import json
import os
import re
import time
import uuid
from datetime import datetime
from pathlib import Path

from ..detect import SHELL_TOOLS
from ..engine import Engine
from ..redact import redact
from .files import norm

NAMESPACE = uuid.UUID("7b7c4b8e-61a5-4c0c-9b1c-0a4f3b0f6a11")
BACKFILL_AGE = 24 * 3600
BACKFILL_BYTES = 4_000_000


def parse_ts(value) -> float:
    try:
        return datetime.fromisoformat(value).timestamp()
    except (TypeError, ValueError):
        return time.time()


def letters(text: str) -> str:
    return re.sub(r"[^a-z0-9]", "", text.lower())


class Tailer:
    """Reads complete new lines from append-only JSONL files and remembers its place across restarts."""

    def __init__(self, engine: Engine, root: Path, pattern: str):
        self.e, self.root, self.pattern = engine, root, pattern
        self.offsets = {r["path"]: r["offset"] for r in engine.store.query("SELECT * FROM tails")}
        self.files: list[Path] = []
        self.scanned = 0.0

    def lines(self):
        now = time.time()
        if now - self.scanned > 5:
            self.files, self.scanned = [], now
            for f in self.root.glob(self.pattern) if self.root.is_dir() else []:
                try:
                    if now - f.stat().st_mtime < BACKFILL_AGE:
                        self.files.append(f)
                except OSError:
                    continue
        for f in self.files:
            key = str(f)
            try:
                size = f.stat().st_size
                start = self.offsets.get(key)
                skip_partial = False
                if start is None or start > size:
                    start = max(0, size - BACKFILL_BYTES)
                    skip_partial = start > 0
                if start == size:
                    continue
                with open(f, "rb") as fh:
                    fh.seek(start)
                    data = fh.read(16_000_000)
            except OSError:
                continue
            end = data.rfind(b"\n") + 1
            if not end:
                continue
            chunk = data[:end].split(b"\n")
            for raw in chunk[1:] if skip_partial else chunk:
                if raw.strip():
                    try:
                        obj = json.loads(raw)
                    except ValueError:
                        continue
                    if isinstance(obj, dict):
                        yield f, obj
            self.offsets[key] = start + end
            self.e.store.upsert("tails", "path", {"path": key, "offset": start + end})


class SessionSink:
    """Shared handling of sessions and tool calls for every agent integration."""

    def __init__(self, engine: Engine):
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
        if path and tool.lower() not in ("read", "grep", "glob", "ls"):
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

    def handoff(self, s: dict, target: str, call_id: str, ts: float, source: str, detail: str | None = None) -> None:
        self.e.emit("AGENT_HANDOFF", source, f"{s['agent_name']} delegated to {target}", ts=ts, agent_id=s["agent_id"],
                    event_id=str(uuid.uuid5(NAMESPACE, call_id + ":handoff")), agent_session_id=s["id"], process_instance_id=s["piid"],
                    attribution_confidence="confirmed", attributes={"target": target, "call_id": call_id, "detail": redact(detail)[0]})

    def link_processes(self, agent_id: str) -> None:
        """Match shell tool calls to the OS process they started, using time, ancestry and command text."""
        now = time.time()
        calls = self.e.store.query(
            "SELECT t.id, t.tool, t.detail, t.start, t.end, s.piid, s.parent_id FROM tool_calls t JOIN agent_sessions s ON s.id=t.session_id "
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


INPUT_KEYS = ("command", "file_path", "notebook_path", "url", "pattern", "query", "skill", "description", "path")


def describe_input(data) -> tuple[str, str | None]:
    """The one field that says what a call does. Contents such as file bodies are never read."""
    if not isinstance(data, dict):
        return "", None
    detail = next((str(data[k]) for k in INPUT_KEYS if isinstance(data.get(k), str)), "")
    path = data.get("file_path") or data.get("notebook_path")
    return detail, path if isinstance(path, str) else None


class ClaudeAdapter:
    SOURCE = "claude-code-log"

    def __init__(self, engine: Engine):
        self.e = engine
        self.sink = SessionSink(engine)
        self.home = Path(os.environ.get("CLAUDE_CONFIG_DIR", Path.home() / ".claude"))
        self.tail = Tailer(engine, self.home / "projects", "**/*.jsonl")
        self.live: dict[str, str] = {}
        self.last_message: dict[str, str] = {}
        self.open_calls: set[str] = set()

    def tick(self) -> str:
        if not self.home.is_dir():
            return "Claude Code is not installed"
        live = self._sessions()
        for f, o in self.tail.lines():
            self._entry(f, o)
        for sid in self.live.keys() - live.keys():
            self.sink.end_session(sid, time.time(), self.SOURCE)
        self.live = live
        now = time.time()
        for sid, s in list(self.sink.known.items()):
            # Logs without a matching live process belong to a session that is over.
            if s["status"] != "ended" and sid.split("/")[0] not in live and now - (s["last"] or 0) > 120:
                self.sink.end_session(sid, s["last"] or now, self.SOURCE)
        self.sink.link_processes("claude-code")
        return f"{len(live)} live sessions"

    def _sessions(self) -> dict[str, str]:
        live = {}
        folder = self.home / "sessions"
        for f in folder.glob("*.json") if folder.is_dir() else []:
            try:
                d = json.loads(f.read_text("utf-8"))
                pid, sid = int(d["pid"]), d["sessionId"]
            except (OSError, ValueError, KeyError, TypeError):
                continue
            p = self.e.by_pid.get(pid)
            # Same PID and same creation time means the same process. This is the only confirmed link.
            if not p or str(p.ctime) != str(d.get("procStart")):
                continue
            agent = {"id": "claude-code", "name": "Claude Code", "confidence": "confirmed",
                     "evidence": f"Claude Code's own session file names PID {pid} with this exact start time"}
            self.sink.session(sid, "claude-code", "Claude Code", (d.get("startedAt") or 0) / 1000 or time.time(), self.SOURCE,
                              cwd=d.get("cwd"), piid=p.piid, assoc_conf="confirmed", version=d.get("version"), name=redact(d.get("name"))[0],
                              status="active" if d.get("status") == "busy" else "idle")
            self.e.bind_session(p, sid, agent)
            live[sid] = p.piid
        return live

    def _entry(self, f: Path, o: dict) -> None:
        kind, sid = o.get("type"), o.get("sessionId")
        msg = o.get("message")
        if kind not in ("assistant", "user") or not sid or not isinstance(msg, dict):
            return
        ts, parent = parse_ts(o.get("timestamp")), None
        name = None
        if o.get("agentId"):
            parent, sid = sid, f"{sid}/{o['agentId']}"
            name = "Sub-agent"
        s = self.sink.session(sid, "claude-code", "Claude Code", ts, self.SOURCE, cwd=o.get("cwd"), version=o.get("version"), parent_id=parent)
        if name and not s["name"]:
            self.sink.session(sid, "claude-code", "Claude Code", ts, self.SOURCE, name=name)
        content = msg.get("content")
        if kind == "assistant":
            self._usage(s, msg, ts)
        for part in content if isinstance(content, list) else []:
            if not isinstance(part, dict):
                continue
            if part.get("type") == "tool_use" and part.get("id"):
                detail, path = describe_input(part.get("input"))
                self.sink.tool_start(s, part["id"], str(part.get("name")), detail, path, ts, self.SOURCE)
                if part.get("name") in ("Task", "Agent"):
                    target = (part.get("input") or {}).get("subagent_type") or "sub-agent"
                    self.sink.handoff(s, str(target), part["id"], ts, self.SOURCE, (part.get("input") or {}).get("description"))
            elif part.get("type") == "tool_result" and part.get("tool_use_id"):
                status, error = "completed", None
                extra = o.get("toolUseResult")
                if part.get("is_error"):
                    text = part.get("content")
                    text = text if isinstance(text, str) else " ".join(x.get("text", "") for x in text or [] if isinstance(x, dict))
                    denied = re.search(r"doesn't want to proceed|permission .{0,40}denied|was rejected", text)
                    status, error = ("denied" if denied else "failed"), text.strip().split("\n")[0][:200]
                elif isinstance(extra, dict) and extra.get("interrupted"):
                    status = "cancelled"
                self.sink.tool_end(s, part["tool_use_id"], status, ts, self.SOURCE, error)

    def _usage(self, s: dict, msg: dict, ts: float) -> None:
        # One reply is logged once per content block with the same usage, so count each message id once.
        u, mid = msg.get("usage"), msg.get("id")
        if not isinstance(u, dict) or self.last_message.get(s["id"]) == mid:
            return
        self.last_message[s["id"]] = mid
        tokens_in = sum(u.get(k) or 0 for k in ("input_tokens", "cache_creation_input_tokens", "cache_read_input_tokens"))
        self.sink.session(s["id"], "claude-code", "Claude Code", ts, self.SOURCE, model=msg.get("model"),
                          tokens_in=(s["tokens_in"] or 0) + tokens_in, tokens_out=(s["tokens_out"] or 0) + (u.get("output_tokens") or 0))


class CodexAdapter:
    SOURCE = "codex-log"

    def __init__(self, engine: Engine):
        self.e = engine
        self.sink = SessionSink(engine)
        self.home = Path(os.environ.get("CODEX_HOME", Path.home() / ".codex"))
        self.tail = Tailer(engine, self.home / "sessions", "**/*.jsonl")

    def tick(self) -> str:
        if not self.home.is_dir():
            return "Codex is not installed"
        for f, o in self.tail.lines():
            self._entry(f, o)
        self._status()
        self.sink.link_processes("codex")
        return f"{sum(s['status'] == 'active' for s in self.sink.known.values())} active sessions"

    def _status(self) -> None:
        now = time.time()
        roots = [p for p in list(self.e.procs.values()) if p.agent and p.agent["id"] == "codex" and p.agent_root == p.piid]
        for sid, s in list(self.sink.known.items()):
            quiet = now - (s["last"] or 0)
            if s["status"] in ("ended", "failed"):
                if quiet < 60:
                    self.sink.session(sid, "codex", "Codex", s["last"], self.SOURCE, status="active")
                continue
            if quiet > 1800 or (not roots and quiet > 30):
                self.sink.end_session(sid, s["last"] or now, self.SOURCE)
            else:
                # Codex logs carry no PID. With a single running Codex the link is likely, never certain.
                link = {"piid": roots[0].piid, "assoc_conf": "suspected"} if len(roots) == 1 and not s["piid"] else {}
                self.sink.session(sid, "codex", "Codex", s["last"], self.SOURCE, status="active" if quiet < 60 else "idle", **link)

    def _entry(self, f: Path, o: dict) -> None:
        p = o.get("payload")
        if not isinstance(p, dict):
            return
        ts, sid = parse_ts(o.get("timestamp")), f"codex-{f.stem[-36:]}"
        s = self.sink.session(sid, "codex", "Codex", ts, self.SOURCE)
        kind, sub = o.get("type"), p.get("type")
        put = lambda **kw: self.sink.session(sid, "codex", "Codex", ts, self.SOURCE, **kw)
        if kind == "session_meta":
            put(cwd=p.get("cwd"), version=p.get("cli_version"))
        elif kind == "turn_context":
            put(model=p.get("model"), cwd=p.get("cwd"))
        elif kind == "event_msg" and sub == "token_count":
            total = (p.get("info") or {}).get("total_token_usage") or {}
            put(tokens_in=total.get("input_tokens"), tokens_out=total.get("output_tokens"))
        elif kind == "response_item" and sub in ("function_call", "custom_tool_call", "local_shell_call") and p.get("call_id"):
            raw = p.get("arguments") or p.get("input") or p.get("action") or ""
            try:
                data = json.loads(raw) if isinstance(raw, str) else raw
            except ValueError:
                data = None
            path = None
            if isinstance(data, dict):
                cmd = data.get("command") or data.get("cmd")
                detail = " ".join(map(str, cmd)) if isinstance(cmd, list) else str(cmd or describe_input(data)[0])
            elif "*** Begin Patch" in str(raw):
                # Keep the file names from a patch, not its contents.
                names = re.findall(r"\*\*\* (?:Add|Update|Delete) File: ([^\n\\]+)", str(raw))
                detail = ("patch " + ", ".join(names))[:600]
                if names:
                    path = os.path.join(s.get("cwd") or "", names[0].strip())
            else:
                detail = str(raw)
            self.sink.tool_start(s, p["call_id"], str(p.get("name") or "local_shell"), detail, path, ts, self.SOURCE)
        elif kind == "response_item" and sub in ("function_call_output", "custom_tool_call_output") and p.get("call_id"):
            out = p.get("output")
            text = out if isinstance(out, str) else json.dumps(out)[:6000]
            m = re.search(r"(?i)exit(?:ed with)?[ _]code\\?[\"']?\s*[:=]?\s*(-?\d+)", text[:6000])
            failed = bool(m and int(m[1]) != 0)
            self.sink.tool_end(s, p["call_id"], "failed" if failed else "completed", ts, self.SOURCE, f"Exit code {m[1]}" if failed else None)


class IngestAdapter:
    """Events sent by the SDK, the REST API or OpenTelemetry."""

    def __init__(self, engine: Engine):
        self.e = engine
        self.sink = SessionSink(engine)

    def handle(self, ev, source: str = "agent-sdk") -> None:
        ts = ev.ts or time.time()
        aid = re.sub(r"\W+", "-", ev.agent.lower()).strip("-") or "custom"
        sid = f"{aid}:{ev.session_id}"
        proc = self.e.by_pid.get(ev.pid) if ev.pid else None
        s = self.sink.session(sid, aid, ev.agent, ts, source, cwd=ev.cwd, model=ev.model, piid=proc and proc.piid,
                              assoc_conf="strong" if proc else None)
        if proc:
            self.e.bind_session(proc, sid, {"id": aid, "name": ev.agent, "confidence": "strong", "evidence": f"The integration reported PID {ev.pid}"})
        if ev.event_type == "AGENT_SESSION_START":
            self.sink.session(sid, aid, ev.agent, ts, source, status="active")
        elif ev.event_type == "AGENT_SESSION_END":
            self.sink.end_session(sid, ts, source, "failed" if ev.status == "failed" else "ended")
        elif ev.event_type == "AGENT_HANDOFF":
            self.sink.handoff(s, ev.target_agent or "unknown agent", ev.call_id or str(uuid.uuid4()), ts, source, ev.detail)
        else:
            call = f"{sid}:{ev.call_id or uuid.uuid4()}"
            tool = ev.tool or "command"
            done = ev.event_type == "COMMAND_RESULT" or ev.status in ("completed", "failed", "denied", "cancelled")
            if not self.e.store.one("SELECT id FROM tool_calls WHERE id=?", (call,)):
                self.sink.tool_start(s, call, tool, ev.detail, None, ts, source, "running" if done else ev.status or "running")
            if done:
                failed = ev.status == "failed" or bool(ev.exit_code)
                self.sink.tool_end(s, call, ev.status if ev.status not in (None, "running", "requested") else "failed" if failed else "completed",
                                   ts, source, ev.error)
