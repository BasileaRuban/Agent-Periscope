"""Local HTTP and WebSocket API.

Loopback only. The Host header is checked to stop DNS rebinding. Everything except the empty page itself needs the
per-install key, so neither a web page nor another Windows user on this computer can read or drive Periscope.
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

from .routes import activity, encryption, events, ingest, insight, security, system

WEB = Path(__file__).parents[1] / "desktop"
PUBLIC = {"/", "/api/v1/models"}  # The page without data, and the check whether Periscope is running.
MAX_BODY = 8_000_000
LOCAL_HOSTS = {"127.0.0.1", "localhost"}
CSP = ("default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self' ws://127.0.0.1:* ws://localhost:*; "
       "object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")


def local_host(value: str | None) -> bool:
    return (value or "").rsplit(":", 1)[0].lower() in LOCAL_HOSTS


def create_app(engine: Engine, token: str, vault=None) -> FastAPI:
    app = FastAPI(title="Agent Periscope", version=__version__, docs_url=None, redoc_url=None, openapi_url="/api/v1/openapi.json")

    @app.middleware("http")
    async def guard(request: Request, call_next):
        if not local_host(request.headers.get("host")):
            return JSONResponse({"detail": "Periscope only answers on this computer."}, 403)
        path, reading = request.url.path, request.method in ("GET", "HEAD")
        if not (reading and (path in PUBLIC or path.startswith("/static/"))) and not secrets.compare_digest(
                request.headers.get("x-periscope-token", "").encode(), token.encode()):
            return JSONResponse({"detail": "Missing or wrong Periscope token."}, 401)
        if not reading:
            size = request.headers.get("content-length", "0")
            if "transfer-encoding" in request.headers or not size.isdigit() or int(size) > MAX_BODY:
                return JSONResponse({"detail": "The request is too large, or does not say how large it is."}, 413)
        response = await call_next(request)
        response.headers.update({"Content-Security-Policy": CSP, "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer", "Cross-Origin-Resource-Policy": "same-origin",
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
        return (WEB / "index.html").read_text("utf-8")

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
    if vault:
        app.include_router(encryption.router(engine, vault))

    @app.websocket("/api/v1/stream")
    async def stream(ws: WebSocket):
        origin = ws.headers.get("origin", "")
        if not local_host(ws.headers.get("host")) or origin != f"http://{ws.headers.get('host')}":
            await ws.close(1008)
            return
        # A browser cannot add a header to a WebSocket, so the key travels as a subprotocol.
        offered = [x.strip() for x in ws.headers.get("sec-websocket-protocol", "").split(",")]
        if not any(secrets.compare_digest(x.encode(), token.encode()) for x in offered):
            await ws.close(1008)
            return
        await ws.accept(subprotocol="periscope")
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
