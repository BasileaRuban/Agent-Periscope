"""`uv run periscope`: start monitoring and open the interface."""
from __future__ import annotations

import argparse
import getpass
import json
import logging
import os
import secrets
import socket
import sys
import threading
import time
import urllib.request
import webbrowser

from shared.version import __version__

HOST = "127.0.0.1"
DEFAULT_PORT = 7717
SUPPORT_URL = "https://buymeacoffee.com/basilearuban"


def _running(port: int) -> bool:
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(f"http://{HOST}:{port}/api/v1/models", timeout=1) as r:
            return r.status == 200 and "deterministic" in r.read().decode()
    except OSError:
        return False


def _stop(endpoint: dict) -> int:
    port = endpoint.get("port")
    if not port or not _running(port):
        print("  Agent Periscope is not running.")
        return 0
    request = urllib.request.Request(f"http://{HOST}:{port}/api/v1/shutdown", method="POST", headers={"X-Periscope-Token": endpoint.get("token", "")})
    try:
        urllib.request.build_opener(urllib.request.ProxyHandler({})).open(request, timeout=5).close()
    except OSError as error:
        print(f"  Agent Periscope could not be stopped ({error}). Press Ctrl+C in the terminal where it runs.")
        return 1
    for _ in range(60):
        if not _running(port):
            print("  Agent Periscope stopped.")
            return 0
        time.sleep(0.25)
    print("  Agent Periscope is still closing. Wait a moment and try again.")
    return 1


def _bind(port: int, fixed: bool) -> socket.socket:
    from native import system_api

    for candidate in [port] if fixed else [*range(port, port + 20), 0]:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        system_api.prepare_socket(s)
        try:
            s.bind((HOST, candidate))
            return s
        except OSError:
            s.close()
    sys.exit(f"Port {port} is already in use. Try another with --port.")


def _open(url: str, window: bool) -> None:
    from native import system_api

    if window and system_api.app_window(url):
        return
    webbrowser.open(url)


def _support_note(encoding: str | None, colour: bool) -> str:
    lines = ["", "Enjoying Agent Periscope?", "",
             "If it helps you feel safe and secure while AI agents", "work on your computer, you can support the project", "with a coffee.", "",
             SUPPORT_URL, "", "Thank you!", ""]
    tl, tr, bl, br, h, v = "╭╮╰╯─│"
    try:
        "╭╮╰╯─│".encode(encoding or "ascii")
    except (UnicodeEncodeError, LookupError):  # Output sent to a file or an older console.
        tl, tr, bl, br, h, v = "++++-|"
    amber, bold, off = ("\x1b[33m", "\x1b[1m", "\x1b[0m") if colour else ("", "", "")
    width = max(map(len, lines)) + 6
    out = [f"  {amber}{tl}{h * width}{tr}{off}"]
    for line in lines:
        text = f"   {line}".ljust(width)
        if line == lines[1]:
            text = f"{bold}{text}{off}"
        elif line == SUPPORT_URL:
            text = f"{amber}{text}{off}"
        out.append(f"  {amber}{v}{off}{text}{amber}{v}{off}")
    out.append(f"  {amber}{bl}{h * width}{br}{off}")
    return "\n".join(out)


def _print_support() -> None:
    from native import system_api

    colour = sys.stdout.isatty() and "NO_COLOR" not in os.environ and system_api.enable_colour()
    print(_support_note(sys.stdout.encoding, colour) + "\n", flush=True)


def main() -> None:
    ap = argparse.ArgumentParser(prog="periscope", description="See what AI agents and programs do on this computer. Everything stays local.")
    ap.add_argument("action", nargs="?", choices=("start", "stop"), default="start", help="start (default) or stop Periscope")
    ap.add_argument("--port", type=int, help=f"local port (default {DEFAULT_PORT}, or the next free one)")
    ap.add_argument("--no-browser", action="store_true", help="do not open the interface")
    ap.add_argument("--no-notifications", action="store_true", help="no Windows notifications and no icon near the clock")
    ap.add_argument("--window", action="store_true", help="open in its own app window (Microsoft Edge)")
    ap.add_argument("--version", action="version", version=f"Agent Periscope {__version__}")
    args = ap.parse_args()

    if sys.platform != "win32":
        sys.exit("Agent Periscope runs on Windows only.")

    import uvicorn

    from engine.event_normalizer.remask import remask
    from engine.runtime import Engine
    from shared.paths import data_dir

    from .app import create_app
    from .monitor import start_collectors
    from .store import Store
    from .vault import Locked, Vault, starting

    logging.basicConfig(level=logging.WARNING, format="%(asctime)s %(levelname)s %(message)s")
    # The Windows event loop logs a harmless traceback whenever a browser tab closes its socket abruptly.
    logging.getLogger("asyncio").addFilter(lambda r: not (r.exc_info and isinstance(r.exc_info[1], ConnectionResetError)))
    home = data_dir()
    endpoint = home / "endpoint.json"
    try:
        old = json.loads(endpoint.read_text("utf-8"))
    except (OSError, ValueError):
        old = {}
    if args.action == "stop":
        sys.exit(_stop(old))
    if old.get("port") and _running(old["port"]):
        url = f"http://{HOST}:{old['port']}"
        url += f"/#key={old.get('token', '')}"
        print(f"\n  Agent Periscope {__version__} is already running.\n\n  Open  {url}\n")
        _print_support()
        if not args.no_browser:
            _open(url, args.window)
        return

    vault = Vault(home)
    try:
        with starting(home):
            vault.unlock(lambda prompt: getpass.getpass("  " + prompt), lambda text: print("  " + text, flush=True))
    except Locked as exc:
        sys.exit(f"  {exc}")
    except (EOFError, KeyboardInterrupt):
        sys.exit("\n  Cancelled. The history stays locked.")
    sock = _bind(args.port or DEFAULT_PORT, args.port is not None)
    port = sock.getsockname()[1]
    token = old.get("token") or secrets.token_urlsafe(32)
    endpoint.write_text(json.dumps({"port": port, "token": token}), "utf-8")
    store = Store(vault.db, vault.key)
    if remask(store):
        print("  Hidden more passwords and keys in the stored history.", flush=True)
    engine = Engine(store)
    app = create_app(engine, token, vault)
    server = uvicorn.Server(uvicorn.Config(app, log_level="warning", access_log=False, ws_max_size=65536,
                                           timeout_graceful_shutdown=2))
    app.state.stop = lambda: setattr(server, "should_exit", True)
    engine.start()
    start_collectors(engine)
    url = f"http://{HOST}:{port}"
    page = f"{url}/#key={token}"
    print(f"\n  Agent Periscope {__version__} is watching.\n\n  Open  {page}\n  Data  {home}\n\n  Press Ctrl+C to stop.\n", flush=True)
    if not vault.status()["recovery"]:
        print("  Your history is encrypted. Make a recovery key under System Health, in case Windows is ever reset.\n", flush=True)
    _print_support()

    tray = None
    if not args.no_notifications:
        from native.notifications.tray import Tray

        tray = Tray(page, app.state.stop).start()
        engine.notifier = tray.notify

    def opener():
        while not server.started:
            time.sleep(0.1)
        _open(page, args.window)

    if not args.no_browser:
        threading.Thread(target=opener, daemon=True).start()
    try:
        server.run(sockets=[sock])
    except KeyboardInterrupt:
        pass
    finally:
        print("  Stopping…", flush=True)
        engine.notifier = None
        if tray:
            tray.close()
        engine.shutdown()


if __name__ == "__main__":
    main()
