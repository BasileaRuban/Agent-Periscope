"""File changes through ReadDirectoryChangesW, plus a baseline check of sensitive paths.

Windows does not say which process made a change. A change is attributed only when an agent's tool call named the
same file at about the same time. Otherwise it is reported as unknown.
"""
from __future__ import annotations

import fnmatch
import os
import threading
import time
from pathlib import Path

from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

from .. import config, winapi
from ..engine import Engine

SOURCE = "windows-directory-changes"
SECRET_NAMES = [".env", ".env.*", "*.pem", "*.pfx", "*.p12", "id_rsa*", "id_ed25519*", "*.kdbx", "credentials.json", ".npmrc", ".pypirc"]
HARMLESS = {".env.example", ".env.sample", ".env.template"}
NOISE = ("*.tmp", "~$*", "*.swp", "*.crdownload", "*.partial", "*.tmp.*", "*.db-wal", "*.db-shm", "*.sqlite-wal", "*.sqlite-shm")


def norm(path: str) -> str:
    return os.path.normcase(os.path.normpath(path))


def looks_secret(path: str) -> str | None:
    name = os.path.basename(path).lower()
    if name in HARMLESS or name.endswith(".pub"):
        return None
    hit = next((p for p in SECRET_NAMES if fnmatch.fnmatch(name, p)), None)
    return f"file name matches {hit}" if hit else None


class Handler(FileSystemEventHandler):
    def __init__(self, owner: "FileCollector", root: str):
        self.o, self.root = owner, root

    def on_any_event(self, ev) -> None:
        kind = {"created": "FILE_CREATE", "modified": "FILE_MODIFY", "deleted": "FILE_DELETE", "moved": "FILE_RENAME"}.get(ev.event_type)
        if kind and not (ev.is_directory and kind == "FILE_MODIFY"):
            self.o.change(kind, str(ev.src_path), str(ev.dest_path) if ev.dest_path else None, self.root, ev.is_directory)


class FileCollector:
    def __init__(self, engine: Engine):
        self.e = engine
        self.observer = Observer()
        self.observer.start()
        self.watches: dict[str, object] = {}
        self.failed: dict[str, str] = {}
        self.recent: dict[tuple, float] = {}
        self.lock = threading.Lock()
        self.baseline: dict[str, tuple] | None = None
        self.baseline_paths: list[str] = []
        self.own = norm(str(config.data_dir()))

    def close(self) -> None:
        self.observer.stop()
        self.observer.join(timeout=3)

    # ---- change events --------------------------------------------------
    def change(self, kind: str, path: str, dest: str | None, root: str, is_dir: bool) -> None:
        final = dest or path
        parts = Path(final).parts
        excluded = self.e.settings["exclude_names"]
        name = os.path.basename(final)
        if norm(final).startswith(self.own) or any(x in parts for x in excluded):
            return
        secret = looks_secret(final) or (looks_secret(path) if dest else None)
        if not secret and any(fnmatch.fnmatch(name.lower(), n) for n in NOISE):
            return
        now = time.time()
        with self.lock:
            # One save often raises several notifications.
            if kind == "FILE_MODIFY" and (now - self.recent.get(("FILE_MODIFY", final), 0) < 1.5
                                          or now - self.recent.get(("FILE_CREATE", final), 0) < 1.5):
                return
            self.recent[(kind, final)] = now
            if len(self.recent) > 4000:
                self.recent = {k: v for k, v in self.recent.items() if now - v < 5}
        self.emit(kind, final, path if dest else None, root, is_dir, secret, now)

    def emit(self, kind, path, old, root, is_dir, sensitive, now, source=SOURCE) -> None:
        verb = {"FILE_CREATE": "created", "FILE_MODIFY": "modified", "FILE_DELETE": "deleted", "FILE_RENAME": "renamed"}[kind]
        attrs = {"path": path, "old_path": old, "root": root, "directory": is_dir, "volume": os.path.splitdrive(path)[0],
                 "sensitive": sensitive, "attribution": "Windows does not report the responsible process"}
        kw = {}
        call = self.e.file_calls.get(norm(path))
        if call and abs(now - call[0]) < 15:
            attrs["attribution"] = "An agent tool call named this file at the same time"
            attrs["tool_call_id"] = call[1]
            kw = {"agent_session_id": call[2], "agent_id": call[3], "attribution_confidence": "strong", "process_instance_id": call[4]}
        self.e.emit(kind, source, f"{os.path.basename(path)} {verb}", ts=now, attributes=attrs,
                    severity="medium" if sensitive else "info", **kw)

    # ---- watched folders --------------------------------------------------
    def _wanted(self) -> list[str]:
        paths = list(self.e.settings["watch_paths"])
        if self.e.settings["auto_watch_agents"]:
            paths += [p.cwd for p in list(self.e.procs.values()) if p.cwd and p.agent_root == p.piid]
        home, windir = norm(str(Path.home())), norm(os.environ.get("SystemRoot", r"C:\Windows"))
        out: list[str] = []
        for path in sorted({norm(p): p for p in paths}.values(), key=len):
            n = norm(path)
            explicit = path in self.e.settings["watch_paths"]
            too_broad = n == home or home.startswith(n) or n.startswith(windir) or "\\appdata\\" in n or "\\program files" in n
            if (too_broad and not explicit) or not os.path.isdir(path):
                continue
            if not any(n == norm(o) or n.startswith(norm(o) + os.sep) for o in out):
                out.append(path)
        return out

    def tick(self) -> str:
        wanted = {norm(p): p for p in self._wanted()}
        for key in [k for k in self.watches if k not in wanted]:
            self.observer.unschedule(self.watches.pop(key))
        for key, path in wanted.items():
            if key not in self.watches:
                try:
                    self.watches[key] = self.observer.schedule(Handler(self, path), path, recursive=True)
                    self.failed.pop(key, None)
                except OSError as exc:
                    self.failed[key] = str(exc)
        self.e.watched = [wanted[k] for k in self.watches]
        self._check_sensitive()
        return f"{len(self.watches)} folders watched" + (f", {len(self.failed)} could not be opened" if self.failed else "")

    # ---- sensitive baseline -------------------------------------------------
    def _scan(self, roots: list[str]) -> dict[str, tuple]:
        """path -> (mtime, size, owner and ACL). Metadata only: contents are never opened."""
        out = {}
        for root in roots:
            entries = [root]
            if os.path.isdir(root):
                try:
                    entries += [x.path for x in list(os.scandir(root))[:200] if x.is_file(follow_symlinks=False)]
                except OSError:
                    pass
            for path in entries:
                try:
                    st = os.stat(path)
                except OSError:
                    continue
                is_dir = os.path.isdir(path)
                out[path] = (0 if is_dir else st.st_mtime_ns, 0 if is_dir else st.st_size, winapi.security_descriptor(path))
        return out

    def _check_sensitive(self) -> None:
        roots = list(self.e.settings["sensitive_paths"])
        now, scan = time.time(), self._scan(roots)
        if self.baseline is None or roots != self.baseline_paths:
            self.baseline, self.baseline_paths = scan, roots
            return
        why, source = "on your sensitive list", "sensitive-baseline"
        for path in scan.keys() | self.baseline.keys():
            old, new = self.baseline.get(path), scan.get(path)
            if old == new:
                continue
            root = os.path.dirname(path)
            if old is None:
                self.emit("FILE_CREATE", path, None, root, os.path.isdir(path), why, now, source)
            elif new is None:
                self.emit("FILE_DELETE", path, None, root, False, why, now, source)
            else:
                if old[:2] != new[:2]:
                    self.emit("FILE_MODIFY", path, None, root, False, why, now, source)
                if old[2] != new[2]:
                    self.e.emit("FILE_ACL_CHANGE", source, f"Permissions or owner changed on {os.path.basename(path)}", severity="high",
                                attributes={"path": path, "before": old[2], "after": new[2], "sensitive": why})
        self.baseline = scan
