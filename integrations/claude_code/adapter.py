"""Claude Code activity, read from the session logs it already writes locally.

Kept: tool names, a redacted one-line input, status, timing, model, token counts.
Never kept: prompts, replies, file contents, tool output.
"""
from __future__ import annotations

import json
import os
import re
import time
from pathlib import Path

from engine.correlation.sessions import SessionSink
from engine.event_normalizer.redact import redact
from integrations.log_tail import Tailer, describe_input, parse_ts


class ClaudeAdapter:
    SOURCE = "claude-code-log"

    def __init__(self, engine):
        self.e = engine
        self.sink = SessionSink(engine)
        self.home = Path(os.environ.get("CLAUDE_CONFIG_DIR", Path.home() / ".claude"))
        self.tail = Tailer(engine, self.home / "projects", "**/*.jsonl")
        self.live: dict[str, str] = {}
        self.last_message: dict[str, str] = {}
        self.open_calls: set[str] = set()
        self.first = True

    def tick(self) -> str:
        if not self.home.is_dir():
            return "Claude Code is not installed"
        live = self._sessions()
        for f, o in self.tail.lines():
            self._entry(f, o)
        if self.first:
            self._old_names()
            self.first = False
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

    def _old_names(self) -> None:
        """Titles of sessions that were read before Periscope looked for titles."""
        for sid, name in self.sink.stored("claude-code").items():
            if name or "/" in sid or sid in self.live:
                continue
            for f in (self.home / "projects").glob(f"*/{sid}.jsonl"):
                title = None
                try:
                    with open(f, "rb") as fh:
                        for line in fh:
                            if b'-title"' in line[:200]:
                                title = self._title(json.loads(line)) or title
                except (OSError, ValueError):
                    pass
                self.sink.rename(sid, title)

    @staticmethod
    def _title(o: dict) -> str | None:
        return {"ai-title": o.get("aiTitle"), "custom-title": o.get("customTitle")}.get(o.get("type"))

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
        if sid and sid not in self.live and (title := self._title(o)):
            self.sink.rename(sid, title)  # A running session gives its current name in its session file.
            return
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
