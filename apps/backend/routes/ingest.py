"""Events sent in by agents."""
from __future__ import annotations

import asyncio

from fastapi import APIRouter, HTTPException, Request

from integrations.agent_sdk.ingest import IngestAdapter
from integrations.opentelemetry.adapter import otlp_events
from shared.api_contracts.ingest import IngestEvent



def router(engine) -> APIRouter:
    api = APIRouter()
    ingest = IngestAdapter(engine)

    @api.post("/api/v1/events", status_code=202)
    def post_events(body: list[IngestEvent] | IngestEvent):
        items = body if isinstance(body, list) else [body]
        if len(items) > 1000:
            raise ValueError("Send at most 1000 events at a time")
        for item in items:
            ingest.handle(item)
        return {"accepted": len(items)}

    @api.post("/v1/traces")
    async def otlp(request: Request):
        """OpenTelemetry traces (OTLP over HTTP, JSON encoding) that follow the GenAI conventions."""
        if "json" not in request.headers.get("content-type", ""):
            raise HTTPException(415, "Set OTEL_EXPORTER_OTLP_PROTOCOL=http/json. Protobuf is not supported.")
        try:
            items = otlp_events(await request.json())
        except (ValueError, TypeError, AttributeError) as exc:
            raise HTTPException(400, "Not a valid OTLP JSON body") from exc
        await asyncio.to_thread(lambda: [ingest.handle(i, "opentelemetry") for i in items])
        return {"partialSuccess": {}}

    return api
