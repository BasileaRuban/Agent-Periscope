"""Codex activity, read from the session logs it already writes locally.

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
from integrations.log_tail import Tailer, describe_input, parse_ts


class CodexAdapter:
    SOURCE = "codex-log"

    def __init__(self, engine):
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
