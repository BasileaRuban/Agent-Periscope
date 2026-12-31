"""Process lifecycle by diffing fast native snapshots.

A process that starts and ends between two snapshots is missed. Seeing those needs event tracing and administrator rights.
"""
from __future__ import annotations

import os
import subprocess
import time

import psutil

from engine.event_normalizer.redact import redact
from engine.process_tracker.process import Proc, new_proc
from engine.runtime import Engine
from integrations.signatures import identify
from native import system_api

SOURCE = system_api.PROCESS_SOURCE
ROOT_PARENTS = {"explorer.exe", "services.exe", "svchost.exe", "winlogon.exe", "wininit.exe", "userinit.exe", "system"}


class ProcessCollector:
    def __init__(self, engine: Engine):
        self.e = engine
        self.first = True

    def _details(self, p: Proc) -> None:
        try:
            ps = psutil.Process(p.pid)
        except psutil.Error:
            return
        for attr, getter in (("exe", ps.exe), ("args", ps.cmdline), ("cwd", ps.cwd), ("user", ps.username)):
            try:
                value = getter()
            except (psutil.Error, OSError):
                continue
            if attr == "args":
                text, p.secrets = redact(subprocess.list2cmdline(value)[:6000])
                p.cmdline = text[:4000] or None
            else:
                setattr(p, attr, value or None)

    def _attribute(self, p: Proc) -> None:
        parent = self.e.by_pid.get(p.ppid)
        # A parent must be older than its child. Otherwise the PID was reused and the real parent is unknown.
        if parent and parent.pid != p.pid and parent.ctime <= p.ctime:
            p.ppiid = parent.piid
            p.is_self = parent.is_self
        else:
            parent = None
        if p.pid == os.getpid():
            p.is_self = True
        found = identify(p.name, p.exe, p.cmdline, self.e.settings["custom_agents"])
        inherited = parent.agent if parent else None
        if found and not (inherited and inherited["id"] == found["id"]):
            p.agent, p.agent_root = found, p.piid
        elif inherited:
            p.agent = {**inherited, "confidence": "suspected" if inherited["confidence"] == "suspected" else "strong",
                       "evidence": f"Descends from {parent.name} (PID {parent.pid})"}
            p.agent_root, p.session_id = parent.agent_root, parent.session_id
        if p.agent_root:
            p.exec_id = f"exec-{p.agent_root}"
        elif parent and parent.exec_id and parent.name.lower() not in ROOT_PARENTS:
            p.exec_id = parent.exec_id
        else:
            p.exec_id = f"exec-{p.piid}"

    def tick(self) -> str:
        e, now = self.e, time.time()
        snaps = system_api.snapshot()
        seen = {}
        fresh = []
        for s in snaps:
            piid = f"{s.pid}-{s.ctime:x}"
            seen[piid] = s
            if piid not in e.procs:
                fresh.append(s)

        for piid in [k for k in e.procs if k not in seen]:
            self._ended(e.procs[piid], now)

        cores = os.cpu_count() or 1
        for s in sorted(fresh, key=lambda x: x.ctime):
            p = new_proc(s)
            p.preexisting = self.first
            if p.pid > system_api.LAST_KERNEL_PID:
                p.handle = system_api.open_process(p.pid)
                p.elevated = system_api.is_elevated(p.pid, p.handle)
                self._details(p)
            p.last_cpu, p.last_t, p.last_io = s.cpu_time, now, (s.read_bytes, s.write_bytes)
            self._attribute(p)
            p.threads, p.handles, p.ws, p.private = s.threads, s.handles, s.working_set, s.private
            e.procs[p.piid] = e.by_pid[p.pid] = p
            if not self.first:
                e.save_proc(p)
                if not p.is_self:
                    self._started(p)
        if self.first:
            self._baseline(now)
            self.first = False

        # Rates over at least a second, so short intervals do not produce noise.
        for piid, s in seen.items():
            p = e.procs.get(piid)
            if not p:
                continue
            p.threads, p.handles, p.ws, p.private = s.threads, s.handles, s.working_set, s.private
            dt = now - p.last_t
            if dt >= 1.0:
                p.cpu = max(0.0, min(100.0, (s.cpu_time - p.last_cpu) / 1e7 / dt / cores * 100))
                p.read_rate = max(0, s.read_bytes - p.last_io[0]) / dt
                p.write_rate = max(0, s.write_bytes - p.last_io[1]) / dt
                p.last_cpu, p.last_t, p.last_io = s.cpu_time, now, (s.read_bytes, s.write_bytes)
        return f"{len(seen)} processes"

    def _baseline(self, now: float) -> None:
        """Store what was already running, and close records left open by an earlier run."""
        with self.e.store.tx():
            for p in self.e.procs.values():
                self.e.save_proc(p)
        open_rows = self.e.store.query("SELECT piid FROM processes WHERE end IS NULL")
        gone = [r["piid"] for r in open_rows if r["piid"] not in self.e.procs]
        self.e.store.write_many("UPDATE processes SET end=?, end_note='Ended while Periscope was not running' WHERE piid=?",
                                [(now, g) for g in gone])

    def _started(self, p: Proc) -> None:
        parent = self.e.procs.get(p.ppiid) if p.ppiid else None
        show_args = self.e.settings["capture_arguments"]
        if not show_args:
            p.cmdline = None
            self.e.save_proc(p)
        self.e.emit("PROCESS_START", SOURCE, f"{p.name} started" + (f" by {parent.name}" if parent else ""), proc=p, ts=p.start,
                    attribution_confidence="confirmed",
                    attributes={"name": p.name, "pid": p.pid, "exe": p.exe, "cmdline": p.cmdline, "cwd": p.cwd, "user": p.user,
                                "kind": p.kind, "elevated": p.elevated, "parent_name": parent.name if parent else None,
                                "secrets": p.secrets, "agent_evidence": p.agent and p.agent["evidence"]})

    def _ended(self, p: Proc, now: float) -> None:
        code, end = None, now
        if p.handle:
            code, ended = system_api.exit_status(p.handle)
            end = ended or now
            system_api.close(p.handle)
            p.handle = None
        self.e.procs.pop(p.piid, None)
        if self.e.by_pid.get(p.pid) is p:
            del self.e.by_pid[p.pid]
        self.e.store.write("UPDATE processes SET end=?, exit_code=?, end_note=? WHERE piid=?",
                           (end, code, None if code is not None else "The system did not report an exit code", p.piid))
        if not p.is_self:
            shown = "unknown exit code" if code is None else f"exit code {code if code < 0x80000000 else hex(code)}"
            self.e.emit("PROCESS_EXIT", SOURCE, f"{p.name} ended with {shown} after {end - p.start:.1f} s", proc=p, ts=end,
                        attribution_confidence="confirmed",
                        attributes={"name": p.name, "pid": p.pid, "exit_code": code, "duration": round(end - p.start, 3)})
