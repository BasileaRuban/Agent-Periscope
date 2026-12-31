"""Report a custom agent's activity to a running Periscope. Standard library only.

    from periscope.sdk import Agent

    with Agent("invoice-bot").session() as s:
        with s.tool("search", "unpaid invoices"):
            ...
        s.handoff("email-bot")

If Periscope is not running, calls do nothing. Your agent never fails because of monitoring.
"""
from __future__ import annotations

import json
import os
import time
import urllib.request
import uuid
from contextlib import contextmanager
from pathlib import Path


def _endpoint() -> tuple[str, str] | None:
    base = os.environ.get("PERISCOPE_HOME") or os.path.join(os.environ.get("LOCALAPPDATA", str(Path.home())), "AgentPeriscope")
    try:
        data = json.loads((Path(base) / "endpoint.json").read_text("utf-8"))
        return f"http://127.0.0.1:{int(data['port'])}/api/v1/events", data["token"]
    except (OSError, ValueError, KeyError):
        return None


class Agent:
    def __init__(self, name: str, model: str | None = None):
        self.name, self.model = name, model

    def send(self, event_type: str, session_id: str, **fields) -> bool:
        target = _endpoint()
        if not target:
            return False
        body = {"event_type": event_type, "agent": self.name, "session_id": session_id, "ts": time.time(), "pid": os.getpid(), "cwd": os.getcwd(),
                "model": self.model, **fields}
        req = urllib.request.Request(target[0], json.dumps(body).encode(), {"Content-Type": "application/json", "X-Periscope-Token": target[1]})
        try:
            # Ignore proxy settings: this must never leave the computer.
            with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=1.5):
                return True
        except OSError:
            return False

    @contextmanager
    def session(self, session_id: str | None = None):
        s = Session(self, session_id or str(uuid.uuid4()))
        self.send("AGENT_SESSION_START", s.id)
        try:
            yield s
        except BaseException:
            self.send("AGENT_SESSION_END", s.id, status="failed")
            raise
        self.send("AGENT_SESSION_END", s.id, status="completed")


class Session:
    def __init__(self, agent: Agent, id: str):
        self.agent, self.id = agent, id

    @contextmanager
    def tool(self, name: str, detail: str = ""):
        call = str(uuid.uuid4())
        self.agent.send("AGENT_TOOL_CALL", self.id, call_id=call, tool=name, detail=detail[:8000], status="running")
        try:
            yield
        except BaseException as exc:
            self.agent.send("AGENT_TOOL_CALL", self.id, call_id=call, tool=name, status="failed", error=f"{type(exc).__name__}: {exc}"[:4000])
            raise
        self.agent.send("AGENT_TOOL_CALL", self.id, call_id=call, tool=name, status="completed")

    def handoff(self, target_agent: str, detail: str = "") -> None:
        self.agent.send("AGENT_HANDOFF", self.id, target_agent=target_agent, detail=detail)
