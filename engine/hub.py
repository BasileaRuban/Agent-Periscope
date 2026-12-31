"""Live updates to open browser tabs."""
from __future__ import annotations

import asyncio
import json


class Hub:
    """Fan-out to WebSocket clients. A slow client loses its oldest messages rather than slowing collection."""

    def __init__(self):
        self.loop: asyncio.AbstractEventLoop | None = None
        self.clients: set[asyncio.Queue] = set()

    def publish(self, kind: str, data) -> None:
        if self.loop and self.clients:
            try:
                self.loop.call_soon_threadsafe(self._send, json.dumps({"kind": kind, "data": data}, default=str))
            except RuntimeError:
                pass  # loop is shutting down

    def _send(self, text: str) -> None:
        for q in self.clients:
            if q.full():
                q.get_nowait()
            q.put_nowait(text)
