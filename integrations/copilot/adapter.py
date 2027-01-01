"""GitHub Copilot activity, read from the session logs it already writes locally.

Copilot CLI and the agent in newer VS Code versions write to ~/.copilot. Copilot Chat in earlier VS Code versions writes
a transcript in the workspace storage of the editor.

Kept: tool names, a redacted one-line input, status, timing, model, token counts.
Never kept: prompts, replies, file contents, tool output.
"""
from __future__ import annotations

import json
import os
import re
import time
from pathlib import Path
from urllib.parse import unquote, urlparse

from engine.correlation.sessions import SessionSink
from integrations.log_tail import Changed, Tailer, describe_input, parse_ts

EDITORS = ("Code", "Code - Insiders", "VSCodium")
SUBAGENT_TOOLS = {"task", "runsubagent", "execution_subagent", "explore_subagent", "search_subagent"}
EXIT_CODE = re.compile(r"(?i)exit(?:ed)?(?: with)?(?: exit)? code:? (-?\d+)")


class CopilotAdapter:
    SOURCE = "copilot-log"

    def __init__(self, engine):
        self.e = engine
        self.sink = SessionSink(engine)
        self.home = Path(os.environ.get("COPILOT_HOME", Path.home() / ".copilot"))
        roaming = Path(os.environ.get("APPDATA", Path.home()))
        self.storages = [roaming / name / "User" / "workspaceStorage" for name in EDITORS]
        self.tails = [Tailer(engine, self.home / "session-state", "*/events.jsonl"),
                      *(Tailer(engine, s, "*/GitHub.copilot-chat/transcripts/*.jsonl") for s in self.storages)]
        self.folders: dict[Path, str | None] = {}
        self.changed = Changed()
        self.named = 0.0

    def tick(self) -> str:
        if not self.home.is_dir() and not any(s.is_dir() for s in self.storages):
            return "GitHub Copilot is not installed"
        for tail in self.tails:
            for f, o in tail.lines():
                self._entry(f, o)
        self._status()
        self._names()
        self.sink.link_processes("copilot")
        return f"{sum(s['status'] == 'active' for s in self.sink.known.values())} active sessions"

    def _names(self) -> None:
        if time.time() - self.named < 10:
            return
        self.named = time.time()
        for sid in self.sink.stored("copilot"):
            key = sid.removeprefix("copilot-")
            info = self.home / "session-state" / key / "workspace.yaml"
            if self.changed(info):
                found = re.search(r"^name:[ \t]*(?:[|>][-+]?[ \t]*\r?\n[ \t]+)?(\S.*)$", info.read_text("utf-8", "replace"), re.M)
                title = found[1].strip() if found else ""
                if title[:1] in "\"'":
                    title = title[1:].rstrip(title[:1])
                self.sink.rename(sid, title)
            for storage in self.storages:
                for chat in storage.glob(f"*/chatSessions/{key}.jsonl"):
                    if self.changed(chat):
                        self.sink.rename(sid, self._chat_title(chat))

    @staticmethod
    def _chat_title(chat: Path) -> str | None:
        """The title from the editor's chat file: a first full record, then one line for each change."""
        title = None
        try:
            with open(chat, "rb") as f:
                for line in f:
                    if b'"customTitle"' not in line:
                        continue
                    try:
                        o = json.loads(line)
                    except ValueError:
                        continue
                    if o.get("kind") == 0 and isinstance(o.get("v"), dict):
                        title = o["v"].get("customTitle") or title
                    elif o.get("k") == ["customTitle"]:
                        title = o.get("v")
        except OSError:
            pass
        return title

    def _put(self, sid: str, ts: float, **kw) -> dict:
        return self.sink.session(sid, "copilot", "GitHub Copilot", ts, self.SOURCE, **kw)

    def _process(self, sid: str):
        """Copilot marks a session it has open with a file that is named after its process."""
        for lock in (self.home / "session-state" / sid.removeprefix("copilot-")).glob("inuse.*.lock"):
            pid = lock.name.split(".")[1]
            p = self.e.by_pid.get(int(pid)) if pid.isdigit() else None
            try:
                # A lock older than the process was left behind by an earlier process with the same number.
                if p and p.agent and p.agent["id"] == "copilot" and lock.stat().st_mtime >= p.start - 2:
                    return p
            except OSError:
                continue
        return None

    def _status(self) -> None:
        now = time.time()
        for sid, s in list(self.sink.known.items()):
            quiet = now - (s["last"] or 0)
            if s["status"] in ("ended", "failed"):
                if quiet < 60:
                    self._put(sid, s["last"], status="active")
                continue
            p = self._process(sid)
            if quiet > 1800 or (not p and s["piid"] and quiet > 30):
                self.sink.end_session(sid, s["last"] or now, self.SOURCE)
                continue
            link = {"piid": p.piid, "assoc_conf": "confirmed"} if p else {}
            self._put(sid, s["last"], status="active" if quiet < 60 else "idle", **link)
        self.sink.bind_processes("Copilot's own session folder names this process")

    def _folder(self, f: Path) -> str | None:
        """The folder that was open in the editor."""
        home = f.parents[2]
        if home not in self.folders:
            try:
                uri = json.loads((home / "workspace.json").read_text("utf-8")).get("folder") or ""
            except (OSError, ValueError, AttributeError):
                uri = ""
            path = unquote(urlparse(uri).path).lstrip("/") if uri.startswith("file:///") else ""
            self.folders[home] = os.path.normpath(path) if path else None
        return self.folders[home]

    def _entry(self, f: Path, o: dict) -> None:
        d, kind = o.get("data"), o.get("type")
        if not isinstance(d, dict) or not isinstance(kind, str) or not kind.startswith(("session.", "assistant.", "user.", "tool.")):
            return
        ts = parse_ts(o.get("timestamp"))
        editor = f.parent.name == "transcripts"
        sid = f"copilot-{f.stem if editor else f.parent.name}"
        s = self._put(sid, ts, cwd=self._folder(f) if editor else None)
        if kind == "session.start":
            self._put(sid, ts, cwd=(d.get("context") or {}).get("cwd"), version=d.get("copilotVersion"), model=d.get("selectedModel"))
        elif kind == "session.auto_mode_resolved":
            self._put(sid, ts, model=d.get("chosenModel"))
        elif kind == "session.usage_record":
            u = d.get("usage") or {}
            self._put(sid, ts, model=u.get("model"), tokens_in=(s["tokens_in"] or 0) + (u.get("inputTokens") or 0),
                      tokens_out=(s["tokens_out"] or 0) + (u.get("outputTokens") or 0))
        elif kind == "tool.execution_start" and d.get("toolCallId"):
            args, tool = d.get("arguments"), str(d.get("toolName") or "tool")
            if isinstance(args, str):
                try:
                    args = json.loads(args)
                except ValueError:
                    args = {"input": args}
            detail, path = describe_input(args)
            if path and s.get("cwd"):
                path = os.path.join(s["cwd"], path)
            self.sink.tool_start(s, d["toolCallId"], tool, detail, path, ts, self.SOURCE)
            if tool.lower() in SUBAGENT_TOOLS and isinstance(args, dict):
                target = args.get("agent_type") or args.get("agentName") or "sub-agent"
                self.sink.handoff(s, str(target), d["toolCallId"], ts, self.SOURCE, args.get("description"))
        elif kind == "tool.execution_complete" and d.get("toolCallId"):
            status, error = "completed", None
            if not d.get("success", True):
                e = d.get("error") if isinstance(d.get("error"), dict) else {}
                status = "denied" if re.search(r"denied|reject", str(e.get("code")), re.I) else "failed"
                error = str(e.get("message") or "").strip().split("\n")[0][:200] or None
            else:
                # A command that fails is still a successful tool call for Copilot. The result ends with the exit code.
                text = (d.get("result") or {}).get("content") if isinstance(d.get("result"), dict) else None
                code = EXIT_CODE.search(text[-120:]) if isinstance(text, str) else None
                if code and int(code[1]) and self.sink.is_shell_call(d["toolCallId"]):
                    status, error = "failed", f"Exit code {code[1]}"
            self.sink.tool_end(s, d["toolCallId"], status, ts, self.SOURCE, error)
