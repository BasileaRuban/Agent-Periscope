"""OpenTelemetry spans that follow the GenAI conventions, as Periscope events."""
from __future__ import annotations

from shared.api_contracts.ingest import IngestEvent


def otlp_events(body: dict) -> list[IngestEvent]:
    def attrs(items):
        return {a["key"]: next(iter(a.get("value", {}).values()), None) for a in items or []}

    out = []
    for rs in body.get("resourceSpans", []):
        res = attrs(rs.get("resource", {}).get("attributes"))
        for scope in rs.get("scopeSpans", []):
            for span in scope.get("spans", []):
                a = attrs(span.get("attributes"))
                op = a.get("gen_ai.operation.name")
                if op not in ("execute_tool", "invoke_agent", "create_agent"):
                    continue
                agent = str(a.get("gen_ai.agent.name") or res.get("service.name") or "OpenTelemetry agent")[:80]
                sid = str(a.get("gen_ai.conversation.id") or span.get("traceId") or "trace")[:120]
                pid = res.get("process.pid")
                common = dict(agent=agent, session_id=sid, pid=int(pid) if pid else None)
                start, end = int(span["startTimeUnixNano"]) / 1e9, int(span.get("endTimeUnixNano") or 0) / 1e9
                failed = (span.get("status") or {}).get("code") in (2, "STATUS_CODE_ERROR")
                if op == "execute_tool":
                    call = str(a.get("gen_ai.tool.call.id") or span.get("spanId"))[:120]
                    tool = str(a.get("gen_ai.tool.name") or span.get("name") or "tool")[:120]
                    out.append(IngestEvent(event_type="AGENT_TOOL_CALL", call_id=call, tool=tool, status="running", ts=start, **common))
                    if end:
                        out.append(IngestEvent(event_type="AGENT_TOOL_CALL", call_id=call, tool=tool, status="failed" if failed else "completed", ts=end, **common))
                else:
                    out.append(IngestEvent(event_type="AGENT_SESSION_START", ts=start, **common))
                    if end:
                        out.append(IngestEvent(event_type="AGENT_SESSION_END", status="failed" if failed else "completed", ts=end, **common))
    return sorted(out, key=lambda e: e.ts or 0)
