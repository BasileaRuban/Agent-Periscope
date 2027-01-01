"""Event pipeline and live state: collectors -> queue -> detection -> storage -> live stream."""
from __future__ import annotations

import logging
import queue
import threading
import time
import uuid
from collections import deque

from native import system_api
from shared import config
from shared.schemas.events import Event, event_json

from .hub import Hub
from .policy_engine.detector import Detector
from .policy_engine.policies import Policies
from .process_tracker.process import Proc

log = logging.getLogger("periscope")


class Engine:
    def __init__(self, store):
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
        self.file_collector = None
        self.notifier = None  # notify(title, text, link), set by the program that has a notification area
        self.notified: deque = deque(maxlen=3)
        self.held_back = 0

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
                self.notify_rest(now)
                if now - last_prune > 3600:
                    self.store.prune(self.settings["retention_days"])
                    last_prune = now
            except Exception:
                log.exception("Pipeline error")
                time.sleep(0.5)
        while self.pump(0.05):
            pass

    # ---- notifications --------------------------------------------------
    def notify(self, title: str, text: str, link: str = "") -> None:
        """Show a Windows notification. After three in a minute the rest are counted and announced together."""
        if not self.notifier or not self.settings["notifications"]:
            return
        now = time.time()
        if self.held_back or (len(self.notified) == self.notified.maxlen and now - self.notified[0] < 60):
            self.held_back += 1
            return
        self.notified.append(now)
        self._show(title, text, link)

    def notify_rest(self, now: float) -> None:
        if self.held_back and now - self.notified[0] >= 60:
            n, self.held_back = self.held_back, 0
            self.notified.append(now)
            if self.notifier and self.settings["notifications"]:
                self._show("Agent Periscope", f"{n} more high or critical {'alert' if n == 1 else 'alerts'}. Open the Security Centre to see them.", "security")

    def _show(self, *what) -> None:
        try:
            self.notifier(*what)
        except Exception:
            log.exception("Notification failed")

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
            # Another agent that was started from this one keeps its own identity.
            todo.extend(q for q in kids.get(cur.piid, []) if not (q.agent and q.agent_root == q.piid and q.agent["id"] != agent["id"]))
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
        """Start the event pipeline. The backend then adds the collectors."""
        t = threading.Thread(target=self._pipeline, name="pipeline", daemon=True)
        self.threads.append(t)
        t.start()
        last = self.store.scalar("SELECT MAX(ts) FROM samples")
        if last and time.time() - last > 15:
            self.emit("TELEMETRY_GAP", "periscope", "Periscope was not running for a period, so nothing was recorded",
                      severity="low", attributes={"from": last, "to": self.started})

    def shutdown(self) -> None:
        self.stop.set()
        if self.file_collector:
            self.file_collector.close()
        for t in self.threads:
            t.join(timeout=4)
        for p in self.procs.values():
            system_api.close(p.handle)
        self.store.close()
