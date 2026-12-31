"""Canonical event envelope (README section 6)."""
from __future__ import annotations

import time
import uuid
from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, Field

EventType = Literal[
    "PROCESS_START", "PROCESS_EXIT", "COMMAND_START", "COMMAND_RESULT",
    "AGENT_SESSION_START", "AGENT_SESSION_END", "AGENT_TOOL_CALL", "AGENT_HANDOFF",
    "FILE_CREATE", "FILE_MODIFY", "FILE_RENAME", "FILE_DELETE", "FILE_ACL_CHANGE",
    "NETWORK_CONNECT", "NETWORK_DISCONNECT", "NETWORK_COUNTER", "RESOURCE_SAMPLE",
    "SECURITY_ALERT", "POLICY_MATCH", "POLICY_DECISION",
    "CONTROL_REQUEST", "CONTROL_RESULT", "COLLECTOR_HEALTH", "TELEMETRY_GAP",
]
Severity = Literal["info", "low", "medium", "high", "critical"]
Confidence = Literal["confirmed", "strong", "suspected", "unknown"]


def iso(ts: float | None) -> str | None:
    if ts is None:
        return None
    return datetime.fromtimestamp(ts, timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


class Event(BaseModel):
    event_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    schema_version: str = "1.0"
    event_type: EventType
    ts: float = Field(default_factory=time.time)
    observed: float = Field(default_factory=time.time)
    source_provider: str
    process_instance_id: str | None = None
    parent_process_instance_id: str | None = None
    execution_session_id: str | None = None
    agent_id: str | None = None
    agent_session_id: str | None = None
    summary: str = ""
    attributes: dict[str, Any] = Field(default_factory=dict)
    attribution_confidence: Confidence = "unknown"
    evidence_references: list[str] = Field(default_factory=list)
    severity: Severity = "info"


class IngestEvent(BaseModel):
    """What an integration may send. Everything else is filled in by Periscope."""
    event_type: Literal[
        "AGENT_SESSION_START", "AGENT_SESSION_END", "AGENT_TOOL_CALL", "AGENT_HANDOFF",
        "COMMAND_START", "COMMAND_RESULT",
    ]
    agent: str = Field(min_length=1, max_length=80)
    session_id: str = Field(min_length=1, max_length=120)
    ts: float | None = None
    pid: int | None = None
    cwd: str | None = Field(default=None, max_length=1000)
    model: str | None = Field(default=None, max_length=120)
    call_id: str | None = Field(default=None, max_length=120)
    tool: str | None = Field(default=None, max_length=120)
    status: Literal["requested", "running", "completed", "failed", "denied", "cancelled"] | None = None
    detail: str | None = Field(default=None, max_length=8000)
    error: str | None = Field(default=None, max_length=4000)
    exit_code: int | None = None
    target_agent: str | None = Field(default=None, max_length=120)
