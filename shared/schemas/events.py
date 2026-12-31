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


def event_json(row: dict) -> dict:
    """Database row to the canonical envelope."""
    return {
        "event_id": row["event_id"], "schema_version": "1.0", "event_type": row["type"], "ts": row["ts"],
        "event_time_utc": iso(row["ts"]), "observed_time_utc": iso(row["observed"]),
        "source_provider": row["source"], "process_instance_id": row["piid"],
        "parent_process_instance_id": row["ppiid"], "execution_session_id": row["exec_id"],
        "agent_id": row["agent_id"], "agent_session_id": row["session_id"], "severity": row["severity"],
        "attribution_confidence": row["confidence"], "summary": row["summary"], "attributes": row["attrs"],
        "evidence_references": row["evidence"],
    }
