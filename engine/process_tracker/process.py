"""One running process, as Periscope knows it."""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field

from integrations.signatures import process_kind
from native import system_api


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


def new_proc(s: system_api.Snap) -> Proc:
    return Proc(pid=s.pid, piid=f"{s.pid}-{s.ctime:x}", ppid=s.ppid, name=s.name, ctime=s.ctime,
                start=system_api.start_time(s.ctime), kind=process_kind(s.name))


RANK = {"unknown": 0, "suspected": 1, "strong": 2, "confirmed": 3}


def live_agents(engine) -> list[dict]:
    """Running agents with the resources of everything beneath them."""
    roots: dict[str, dict] = {}
    for p in list(engine.procs.values()):
        if not p.agent_root:
            continue
        r = roots.setdefault(p.agent_root, {
            "piid": p.agent_root, "cpu": 0, "mem": 0, "procs": 0, "name": p.agent["name"], "agent_id": p.agent["id"],
            "session_id": p.session_id, "confidence": p.agent["confidence"], "start": p.start, "pid": p.pid})
        r["cpu"] += p.cpu
        r["mem"] += p.private
        r["procs"] += 1
        if p.piid == p.agent_root:
            r.update(confidence=p.agent["confidence"], start=p.start, pid=p.pid, evidence=p.agent["evidence"], cwd=p.cwd)
    return sorted(roots.values(), key=lambda r: (-RANK.get(r["confidence"], 0), -r["mem"]))
