"""`uv run periscope`: start monitoring and open the interface."""
from __future__ import annotations

import argparse
import json
import logging
import os
import secrets
import socket
import subprocess
import sys
import threading
import time
import urllib.request
import webbrowser

HOST = "127.0.0.1"
DEFAULT_PORT = 7717


def _running(port: int) -> bool:
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(f"http://{HOST}:{port}/api/v1/models", timeout=1) as r:
            return r.status == 200 and "deterministic" in r.read().decode()
    except OSError:
        return False


def _bind(port: int, fixed: bool) -> socket.socket:
    for candidate in [port] if fixed else [*range(port, port + 20), 0]:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        try:
            s.bind((HOST, candidate))
            return s
        except OSError:
            s.close()
    sys.exit(f"Port {port} is already in use. Try another with --port.")


def _open(url: str, window: bool) -> None:
    if window:
        for base in ("ProgramFiles(x86)", "ProgramFiles"):
            edge = os.path.join(os.environ.get(base, ""), "Microsoft", "Edge", "Application", "msedge.exe")
            if os.path.exists(edge):
                subprocess.Popen([edge, f"--app={url}", "--window-size=1440,920"])
                return
    webbrowser.open(url)


def main() -> None:
    ap = argparse.ArgumentParser(prog="periscope", description="See what AI agents and programs do on this computer. Everything stays local.")
    ap.add_argument("--port", type=int, help=f"local port (default {DEFAULT_PORT}, or the next free one)")
    ap.add_argument("--no-browser", action="store_true", help="do not open the interface")
    ap.add_argument("--window", action="store_true", help="open in its own app window (Microsoft Edge)")
    args = ap.parse_args()
    if sys.platform != "win32":
        sys.exit("Agent Periscope currently supports Windows only.")

    import uvicorn

    from .api import create_app
    from .config import data_dir
    from .engine import Engine
    from .store import Store

    logging.basicConfig(level=logging.WARNING, format="%(asctime)s %(levelname)s %(message)s")
    # Windows' event loop logs a harmless traceback whenever a browser tab closes its socket abruptly.
    logging.getLogger("asyncio").addFilter(lambda r: not (r.exc_info and isinstance(r.exc_info[1], ConnectionResetError)))
    home = data_dir()
    endpoint = home / "endpoint.json"
    try:
        old = json.loads(endpoint.read_text("utf-8"))
    except (OSError, ValueError):
        old = {}
    if old.get("port") and _running(old["port"]):
        url = f"http://{HOST}:{old['port']}"
        print(f"Agent Periscope is already running at {url}")
        if not args.no_browser:
            _open(url, args.window)
        return

    sock = _bind(args.port or DEFAULT_PORT, args.port is not None)
    port = sock.getsockname()[1]
    token = old.get("token") or secrets.token_urlsafe(32)
    endpoint.write_text(json.dumps({"port": port, "token": token}), "utf-8")
    engine = Engine(Store(home / "periscope.db"))
    server = uvicorn.Server(uvicorn.Config(create_app(engine, token), log_level="warning", access_log=False, ws_max_size=65536,
                                           timeout_graceful_shutdown=2))
    engine.start()
    url = f"http://{HOST}:{port}"
    print(f"\n  Agent Periscope is watching.\n\n  Open  {url}\n  Data  {home}\n\n  Press Ctrl+C to stop.\n", flush=True)

    def opener():
        while not server.started:
            time.sleep(0.1)
        _open(url, args.window)

    if not args.no_browser:
        threading.Thread(target=opener, daemon=True).start()
    try:
        server.run(sockets=[sock])
    except KeyboardInterrupt:
        pass
    finally:
        print("  Stopping…", flush=True)
        engine.shutdown()
