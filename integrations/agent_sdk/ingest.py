"""Receives events from the SDK, the REST API and OpenTelemetry."""
from __future__ import annotations

import re
import time
import uuid

from engine.correlation.sessions import SessionSink


class IngestAdapter:
    """Events sent by the SDK, the REST API or OpenTelemetry."""

    def __init__(self, engine):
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
