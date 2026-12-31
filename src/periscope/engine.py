"""Event pipeline and live state: collectors -> queue -> detection -> storage -> live stream."""
from __future__ import annotations

import asyncio
import json
import logging
import queue
import threading
import time
import uuid
from collections import deque
from dataclasses import dataclass, field

from . import config, winapi
from .agents import process_kind
from .policies import Policies
from .schema import Event
from .store import Store, event_json

log = logging.getLogger("periscope")
RANK = {"unknown": 0, "suspected": 1, "strong": 2, "confirmed": 3}


@dataclass(slots=True, eq=False)
class Proc:
    pid: int
    piid: str
    ppid: int
    name: str
    ctime: int
    start: float
    ppiid: str | None = None
    exe: str | None = None
    cmdline: str | None = None
    cwd: str | None = None
    user: str | None = None
    kind: str = "app"
    elevated: bool | None = None
    handle: int | None = None
    agent: dict | None = None
    agent_root: str | None = None
    session_id: str | None = None
    exec_id: str | None = None
    secrets: list = field(default_factory=list)
    preexisting: bool = False
    is_self: bool = False
    threads: int = 0
    handles: int = 0
    ws: int = 0
    private: int = 0
    cpu: float = 0.0
    gpu: float | None = None
    read_rate: float = 0.0
    write_rate: float = 0.0
    last_cpu: int = 0
    last_io: tuple = (0, 0)
    last_t: float = 0.0
    hist: deque = field(default_factory=lambda: deque(maxlen=150))
    score: float | None = None
    hot_since: float | None = None
    odd_count: int = 0

    def public(self) -> dict:
        return {
            "piid": self.piid, "ppiid": self.ppiid, "pid": self.pid, "ppid": self.ppid, "name": self.name, "exe": self.exe,
            "cmdline": self.cmdline, "cwd": self.cwd, "user": self.user, "start": self.start, "end": None, "exit_code": None,
            "kind": self.kind, "elevated": self.elevated, "agent_id": self.agent and self.agent["id"],
            "agent_name": self.agent and self.agent["name"], "agent_conf": self.agent and self.agent["confidence"],
            "agent_evidence": self.agent and self.agent["evidence"], "agent_root": self.agent_root,
            "session_id": self.session_id, "threads": self.threads, "handles": self.handles, "ws": self.ws,
            "private": self.private, "cpu": round(self.cpu, 2), "gpu": self.gpu, "read_rate": self.read_rate,
            "write_rate": self.write_rate, "score": self.score, "running": True, "is_self": self.is_self,
            "protected": self.kind == "system" or self.is_self,
        }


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


class Engine:
    def __init__(self, store: Store):
        from .detect import Detector

        self.store = store
        self.started = time.time()
        self.settings = {**config.default_settings(), **(store.get_setting("settings", {}))}
        self.machine_id = store.get_setting("machine_id") or str(uuid.uuid4())
        store.set_setting("machine_id", self.machine_id)
        self.queue: queue.Queue[Event] = queue.Queue(maxsize=20000)
        self.dropped = 0
        self._dropped_reported = 0
        self.received = 0
        self.rate = deque(maxlen=60)
        self.stop = threading.Event()
        self.hub = Hub()
        self.procs: dict[str, Proc] = {}
        self.by_pid: dict[int, Proc] = {}
        self.health: dict[str, dict] = {}
        self.system: dict = {}
        self.sys_hist: deque = deque(maxlen=900)
        self.listeners: list[dict] = []
        self.baselines: dict[str, list] = {}
        self.programs: dict[str, tuple] = {}  # name -> (processes, cpu, memory, score)
        self.watched: list[str] = []
        self.file_calls: dict[str, tuple] = {}  # path -> (time, tool id, session id)
        self.policies = Policies(store)
        self.detector = Detector(self)
        self.threads: list[threading.Thread] = []

    # ---- events -------------------------------------------------------
    def emit(self, event_type: str, source: str, summary: str = "", proc: Proc | None = None, **kw) -> Event:
        if proc:
            kw.setdefault("process_instance_id", proc.piid)
            kw.setdefault("parent_process_instance_id", proc.ppiid)
            kw.setdefault("execution_session_id", proc.exec_id)
            kw.setdefault("agent_id", proc.agent and proc.agent["id"])
            kw.setdefault("agent_session_id", proc.session_id)
        event = Event(event_type=event_type, source_provider=source, summary=summary[:500], **kw)
        try:
            self.queue.put_nowait(event)
        except queue.Full:
            self.dropped += 1
        return event

    def pump(self, wait: float = 0.5) -> int:
        """Process one batch from the queue."""
        batch = []
        try:
            batch.append(self.queue.get(timeout=wait))
            while len(batch) < 500:
                batch.append(self.queue.get_nowait())
        except queue.Empty:
            pass
        if not batch:
            return 0
        fresh = self.store.add_events(batch)
        self.received += len(fresh)
        new = [e for e in batch if e.event_id in fresh]
        live = [e for e in new if e.ts > self.started - 5]
        if live:
            self.hub.publish("events", [self.envelope(e) for e in live[-200:]])
        for e in live:
            try:
                self.detector.on_event(e)
            except Exception:
                log.exception("Detection failed for %s", e.event_type)
        return len(batch)

    @staticmethod
    def envelope(e: Event) -> dict:
        return event_json({
            "event_id": e.event_id, "type": e.event_type, "ts": e.ts, "observed": e.observed, "source": e.source_provider,
            "piid": e.process_instance_id, "ppiid": e.parent_process_instance_id, "exec_id": e.execution_session_id,
            "agent_id": e.agent_id, "session_id": e.agent_session_id, "severity": e.severity,
            "confidence": e.attribution_confidence, "summary": e.summary, "attrs": e.attributes,
            "evidence": e.evidence_references})

    def _pipeline(self) -> None:
        last_rate, last_count, last_prune = time.time(), 0, 0.0
        while not self.stop.is_set():
            try:
                self.pump()
                now = time.time()
                if now - last_rate >= 2:
                    self.rate.append(round((self.received - last_count) / (now - last_rate), 1))
                    last_rate, last_count = now, self.received
                    if self.dropped > self._dropped_reported:
                        n, self._dropped_reported = self.dropped - self._dropped_reported, self.dropped
                        self.emit("TELEMETRY_GAP", "pipeline", f"{n} events were dropped because the queue was full",
                                  severity="medium", attributes={"dropped": n})
                if now - last_prune > 3600:
                    self.store.prune(self.settings["retention_days"])
                    last_prune = now
            except Exception:
                log.exception("Pipeline error")
                time.sleep(0.5)
        while self.pump(0.05):
            pass

    # ---- state --------------------------------------------------------
    def set_health(self, name: str, status: str, detail: str = "", **extra) -> None:
        old = self.health.get(name, {})
        self.health[name] = {"name": name, "status": status, "detail": detail, "last": time.time(),
                             "errors": old.get("errors", 0) + (status == "error"), **extra}
        if old.get("status") != status:
            self.emit("COLLECTOR_HEALTH", name, f"{name} collector: {status}{' — ' + detail if detail else ''}",
                      severity="medium" if status == "error" else "info", attributes={"collector": name, "status": status})

    def save_proc(self, p: Proc) -> None:
        self.store.upsert("processes", "piid", {
            "piid": p.piid, "ppiid": p.ppiid, "pid": p.pid, "ppid": p.ppid, "name": p.name, "exe": p.exe,
            "cmdline": p.cmdline, "cwd": p.cwd, "user": p.user, "start": p.start, "end": None, "kind": p.kind,
            "elevated": None if p.elevated is None else int(p.elevated), "agent_id": p.agent and p.agent["id"],
            "agent_name": p.agent and p.agent["name"], "agent_conf": p.agent and p.agent["confidence"],
            "agent_root": p.agent_root, "session_id": p.session_id, "preexisting": int(p.preexisting)})

    def bind_session(self, p: Proc, session_id: str, agent: dict) -> None:
        """Attach a semantic session to an agent process and everything beneath it."""
        if p.session_id == session_id and p.agent and p.agent["confidence"] == agent["confidence"]:
            return
        p.agent, p.agent_root, p.session_id, p.exec_id = agent, p.piid, session_id, f"exec-{p.piid}"
        kids: dict[str, list[Proc]] = {}
        for q in list(self.procs.values()):
            if q.ppiid:
                kids.setdefault(q.ppiid, []).append(q)
        inherited = {**agent, "confidence": "strong", "evidence": f"Descends from {p.name} (PID {p.pid})"}
        todo, changed = [p], []
        while todo:
            cur = todo.pop()
            changed.append(cur)
            if cur is not p:
                cur.agent, cur.agent_root, cur.session_id, cur.exec_id = inherited, p.piid, session_id, p.exec_id
            todo.extend(kids.get(cur.piid, []))
        for cur in changed:
            self.save_proc(cur)

    def update_settings(self, patch: dict) -> dict:
        self.settings = config.validate_settings(patch, self.settings)
        self.store.set_setting("settings", self.settings)
        return self.settings

    # ---- lifecycle ----------------------------------------------------
    def run_collector(self, name: str, tick, interval) -> None:
        """Run tick() forever. A failure is reported as degraded health and never kills the thread."""
        def loop():
            while not self.stop.is_set():
                t0 = time.perf_counter()
                try:
                    detail = tick() or ""
                    self.set_health(name, "ok", detail, ms=round((time.perf_counter() - t0) * 1000, 1))
                except Exception as exc:
                    log.exception("%s collector failed", name)
                    self.set_health(name, "error", f"{type(exc).__name__}: {exc}"[:200])
                    self.stop.wait(2)
                self.stop.wait(max(0.05, interval() - (time.perf_counter() - t0)))
        t = threading.Thread(target=loop, name=name, daemon=True)
        self.threads.append(t)
        t.start()

    def start(self) -> None:
        from .collectors import agent_logs, files, network, process, resources

        t = threading.Thread(target=self._pipeline, name="pipeline", daemon=True)
        self.threads.append(t)
        t.start()
        last = self.store.scalar("SELECT MAX(ts) FROM samples")
        if last and time.time() - last > 15:
            self.emit("TELEMETRY_GAP", "periscope", "Periscope was not running for a period, so nothing was recorded",
                      severity="low", attributes={"from": last, "to": self.started})
        s = self.settings
        proc = process.ProcessCollector(self)
        self.run_collector("process", proc.tick, lambda: self.settings["process_interval"])
        self.run_collector("resource", resources.ResourceCollector(self).tick, lambda: self.settings["resource_interval"])
        self.run_collector("network", network.NetworkCollector(self).tick, lambda: self.settings["network_interval"])
        self.file_collector = files.FileCollector(self)
        self.run_collector("filesystem", self.file_collector.tick, lambda: 5)
        self.run_collector("claude-code", agent_logs.ClaudeAdapter(self).tick, lambda: 1.5)
        self.run_collector("codex", agent_logs.CodexAdapter(self).tick, lambda: 2)
        log.info("Monitoring started (mode: %s)", s["mode"])

    def shutdown(self) -> None:
        self.stop.set()
        if getattr(self, "file_collector", None):
            self.file_collector.close()
        for t in self.threads:
            t.join(timeout=4)
        for p in self.procs.values():
            winapi.close(p.handle)
        self.store.close()


def new_proc(s: winapi.Snap) -> Proc:
    return Proc(pid=s.pid, piid=f"{s.pid}-{s.ctime:x}", ppid=s.ppid, name=s.name, ctime=s.ctime,
                start=winapi.filetime_to_epoch(s.ctime) if s.ctime else 0.0, kind=process_kind(s.name))
