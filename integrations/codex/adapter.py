"""Codex activity, read from the session logs it already writes locally.

Kept: tool names, a redacted one-line input, status, timing, model, token counts.
Never kept: prompts, replies, file contents, tool output.
"""
from __future__ import annotations

import json
import os
import re
import sqlite3
import time
from pathlib import Path

from engine.correlation.sessions import SessionSink
from integrations.log_tail import Changed, Tailer, describe_input, parse_ts, patch_files

THREAD = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
SCRIPT_COMMAND = re.compile(r"""["']?\bcmd["']?\s*:\s*("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|`(?:[^`\\]|\\.)*`)""", re.S)


def describe_script(text: str) -> tuple[str, str, str | None]:
    """Newer Codex versions call tools from a short script. Returns the tool, its commands and the changed file."""
    used = list(dict.fromkeys(re.findall(r"\btools\.(\w+)", text)))
    parts = []
    for raw in SCRIPT_COMMAND.findall(text):
        try:
            parts.append(json.loads(raw))
        except ValueError:
            parts.append(re.sub(r"\\(.)", lambda m: {"n": "\n", "t": "\t"}.get(m[1], m[1]), raw[1:-1], flags=re.S))
    files = patch_files(text, escaped="\\n" in text) if "*** Begin Patch" in text else []
    if files:
        parts.append(("patch " + ", ".join(files))[:600])
    # The rest of the script can hold file contents, so only the tool names are kept from it.
    return used[0] if len(used) == 1 else "exec", "\n".join(parts) or ", ".join(used), files[0] if files else None


class CodexAdapter:
    SOURCE = "codex-log"

    def __init__(self, engine):
        self.e = engine
        self.sink = SessionSink(engine)
        self.home = Path(os.environ.get("CODEX_HOME", Path.home() / ".codex"))
        self.tail = Tailer(engine, self.home / "sessions", "**/*.jsonl")
        self.threads: dict[str, list[str]] = {}
        self.asked: dict[str, float] = {}
        self.changed = Changed()
        self.titles: dict[str, str] = {}
        self.named = 0.0

    def tick(self) -> str:
        if not self.home.is_dir():
            return "Codex is not installed"
        for f, o in self.tail.lines():
            self._entry(f, o)
        self._status()
        self._names()
        self.sink.link_processes("codex")
        return f"{sum(s['status'] == 'active' for s in self.sink.known.values())} active sessions"

    def _names(self) -> None:
        """Codex keeps the titles of its conversations in one file. The last line for a conversation is the current title."""
        if time.time() - self.named < 5:
            return
        self.named = time.time()
        index = self.home / "session_index.jsonl"
        if self.changed(index):
            for line in index.read_text("utf-8", "replace").splitlines():
                try:
                    o = json.loads(line)
                    self.titles[o["id"]] = o["thread_name"]
                except (ValueError, KeyError, TypeError):
                    continue
        for sid in self.sink.stored("codex"):
            ids = [*self.threads.get(sid, []), sid.removeprefix("codex-")]
            self.sink.rename(sid, next((self.titles[i] for i in ids if i in self.titles), None))

    def _process(self, sid: str):
        """Codex writes its process number next to the conversation id in its own diagnostic log."""
        now = time.time()
        if now - self.asked.get(sid, 0) < 5:
            return None
        self.asked[sid] = now
        ids = self.threads.get(sid) or [sid.removeprefix("codex-")]
        for db in sorted(self.home.glob("logs_*.sqlite"), reverse=True):
            try:
                con = sqlite3.connect(f"{db.as_uri()}?mode=ro", uri=True, timeout=0.5)
                try:
                    row = con.execute(f"SELECT process_uuid, ts FROM logs WHERE thread_id IN ({','.join('?' * len(ids))}) AND process_uuid LIKE 'pid:%' "
                                      "ORDER BY ts DESC LIMIT 1", ids).fetchone()
                finally:
                    con.close()
            except sqlite3.Error:
                continue
            pid = row[0].split(":")[1] if row else ""
            p = self.e.by_pid.get(int(pid)) if pid.isdigit() else None
            # A process that started after the entry only has the same number.
            if p and p.agent and p.agent["id"] == "codex" and p.start <= row[1] + 1:
                return p
        return None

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
                link = {}
                if s["piid"] not in self.e.procs or s["assoc_conf"] != "confirmed":
                    if p := self._process(sid):
                        link = {"piid": p.piid, "assoc_conf": "confirmed"}
                    elif len(roots) == 1 and not s["piid"]:
                        # Without that entry, a single running Codex is likely the right one, never certain.
                        link = {"piid": roots[0].piid, "assoc_conf": "suspected"}
                self.sink.session(sid, "codex", "Codex", s["last"], self.SOURCE, status="active" if quiet < 60 else "idle", **link)
        self.sink.bind_processes("Codex's own log names this process")

    def _entry(self, f: Path, o: dict) -> None:
        p = o.get("payload")
        if not isinstance(p, dict):
            return
        ts, sid = parse_ts(o.get("timestamp")), f"codex-{f.stem[-36:]}"
        self.threads[sid] = THREAD.findall(f.stem)
        s = self.sink.session(sid, "codex", "Codex", ts, self.SOURCE)
        kind, sub = o.get("type"), p.get("type")
        put = lambda **kw: self.sink.session(sid, "codex", "Codex", ts, self.SOURCE, **kw)
        if kind == "session_meta":
            put(cwd=p.get("cwd"), version=p.get("cli_version"))
            if p.get("thread_source") not in (None, "user") and p.get("session_id") not in (None, p.get("id")):
                put(parent_id=f"codex-{p['session_id']}", name="Sub-agent")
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
            path, tool = None, str(p.get("name") or "local_shell")
            if data is None and sub == "custom_tool_call" and tool == "exec":
                tool, detail, path = describe_script(str(raw))
            elif isinstance(data, dict):
                cmd = data.get("command") or data.get("cmd")
                detail = " ".join(map(str, cmd)) if isinstance(cmd, list) else str(cmd or describe_input(data)[0])
            elif "*** Begin Patch" in str(raw):
                # Keep the file names from a patch, not its contents.
                names = patch_files(str(raw))
                detail, path = ("patch " + ", ".join(names))[:600], names[0] if names else None
            else:
                detail = str(raw)
            path = os.path.join(s.get("cwd") or "", path) if path else None
            self.sink.tool_start(s, p["call_id"], tool, detail, path, ts, self.SOURCE)
        elif kind == "response_item" and sub in ("function_call_output", "custom_tool_call_output") and p.get("call_id"):
            out = p.get("output")
            text = out if isinstance(out, str) else json.dumps(out)[:6000]
            codes = re.findall(r'\\"exit_code\\":\s*(-?\d+)', text) or re.findall(r"(?i)exit(?:ed with)?[ _]code\\?[\"']?\s*[:=]?\s*(-?\d+)", text[:6000])[:1]
            bad = next((c for c in codes if int(c)), None)
            self.sink.tool_end(s, p["call_id"], "failed" if bad else "completed", ts, self.SOURCE, f"Exit code {bad}" if bad else None)
