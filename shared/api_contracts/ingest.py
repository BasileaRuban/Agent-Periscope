"""The event contract for agent integrations."""
from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field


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
