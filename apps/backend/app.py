"""Local HTTP and WebSocket API.

Loopback only. The Host header is checked to stop DNS rebinding, and anything that changes state needs the per-install
token, so a web page open in the browser cannot drive Periscope.
"""
from __future__ import annotations

import asyncio
import secrets
from pathlib import Path

from fastapi import FastAPI, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from engine.runtime import Engine
from shared.version import __version__

from .routes import activity, events, ingest, insight, security, system

WEB = Path(__file__).parents[1] / "desktop"
LOCAL_HOSTS = {"127.0.0.1", "localhost"}
CSP = ("default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self' ws://127.0.0.1:* ws://localhost:*; "
       "object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")


def local_host(value: str | None) -> bool:
    return (value or "").rsplit(":", 1)[0].lower() in LOCAL_HOSTS


def create_app(engine: Engine, token: str) -> FastAPI:
    app = FastAPI(title="Agent Periscope", version=__version__, docs_url=None, redoc_url=None, openapi_url="/api/v1/openapi.json")

    @app.middleware("http")
    async def guard(request: Request, call_next):
        if not local_host(request.headers.get("host")):
            return JSONResponse({"detail": "Periscope only answers on this computer."}, 403)
        if request.method not in ("GET", "HEAD") and not secrets.compare_digest(
                request.headers.get("x-periscope-token", "").encode(), token.encode()):
            return JSONResponse({"detail": "Missing or wrong Periscope token."}, 401)
        response = await call_next(request)
        response.headers.update({"Content-Security-Policy": CSP, "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer",
                                 "Cache-Control": "no-cache" if request.url.path.startswith("/static") else "no-store"})
        return response

    @app.exception_handler(ValueError)
    async def bad_value(_, exc):
        return JSONResponse({"detail": str(exc)}, 400)

    @app.exception_handler(LookupError)
    async def missing(_, exc):
        return JSONResponse({"detail": exc.args[0] if exc.args and isinstance(exc, LookupError) and not isinstance(exc, KeyError) else "Not found"}, 404)

    @app.exception_handler(PermissionError)
    async def refused(_, exc):
        return JSONResponse({"detail": str(exc)}, 403)

    @app.get("/", response_class=HTMLResponse)
    def index():
        return (WEB / "index.html").read_text("utf-8").replace("{{TOKEN}}", token)

    @app.post("/api/v1/shutdown")
    def shutdown():
        stop = getattr(app.state, "stop", None)
        if not stop:
            raise LookupError("Stopping is not available here.")
        stop()
        return {"stopping": True}

    app.mount("/static", StaticFiles(directory=WEB), name="static")

    for module in (system, activity, events, ingest, security, insight):
        app.include_router(module.router(engine))

    @app.websocket("/api/v1/stream")
    async def stream(ws: WebSocket):
        origin = ws.headers.get("origin", "")
        if not local_host(ws.headers.get("host")) or origin != f"http://{ws.headers.get('host')}":
            await ws.close(1008)
            return
        await ws.accept()
        q: asyncio.Queue = asyncio.Queue(maxsize=200)
        engine.hub.loop = asyncio.get_running_loop()
        engine.hub.clients.add(q)

        async def send():
            while True:
                await ws.send_text(await q.get())

        sender = asyncio.create_task(send())
        try:
            while True:
                await ws.receive_text()
        except (WebSocketDisconnect, RuntimeError):
            pass
        finally:
            sender.cancel()
            engine.hub.clients.discard(q)

    return app
