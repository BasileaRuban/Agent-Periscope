"""System and per-process resource sampling, plus per-program baselines."""
from __future__ import annotations

import math
import time

import psutil

from engine.runtime import Engine
from native import system_api


class ResourceCollector:
    ALPHA = 0.01

    def __init__(self, engine: Engine):
        self.e = engine
        self.gpu = None
        self.gpu_error = None
        self.last = None
        self.last_save = time.time()
        self.base = {r["name"]: [r["n"], r["cpu_m"], r["cpu_v"], r["mem_m"], r["mem_v"]]
                     for r in engine.store.query("SELECT * FROM baselines")}
        engine.baselines = self.base
        psutil.cpu_percent()

    def _gpu(self):
        if self.gpu is None and self.gpu_error is None:
            try:
                self.gpu = system_api.GpuCounters()
            except OSError as exc:
                self.gpu_error = str(exc)
        return self.gpu.sample() if self.gpu else (None, {})

    def _score(self, name: str, cpu: float, mem: float) -> float | None:
        b = self.base.setdefault(name, [0, cpu, 0.0, mem, 0.0])
        score = None
        if b[0] >= 300:
            # Floors stop tiny wobbles in very steady programs from looking dramatic.
            score = max((cpu - b[1]) / max(math.sqrt(b[2]), 1.5), (mem - b[3]) / max(math.sqrt(b[4]), 80e6), 0)
        a = max(self.ALPHA, 1 / (b[0] + 1))
        for i, x in ((1, cpu), (3, mem)):
            d = x - b[i]
            b[i] += a * d
            b[i + 1] = (1 - a) * (b[i + 1] + a * d * d)
        b[0] += 1
        return score

    def tick(self) -> str:
        e, now = self.e, time.time()
        gpu, gpu_pids = self._gpu()
        vm, disk, net = psutil.virtual_memory(), psutil.disk_io_counters(), psutil.net_io_counters()
        totals = (now, disk.read_bytes if disk else 0, disk.write_bytes if disk else 0, net.bytes_sent, net.bytes_recv)
        rates = [0.0] * 4
        if self.last:
            dt = max(now - self.last[0], 0.001)
            rates = [max(0, b - a) / dt for a, b in zip(self.last[1:], totals[1:])]
        first, self.last = self.last is None, totals
        cpu = psutil.cpu_percent()
        programs: dict[str, list] = {}
        totals_now: dict[str, tuple] = {}
        for p in list(e.procs.values()):
            if p.pid == 0:
                continue
            p.gpu = None if gpu is None else round(gpu_pids.get(p.pid, 0.0), 1)
            p.hist.append((now, round(p.cpu, 1), p.private))
            programs.setdefault(p.name, []).append(p)
        # Baselines describe a whole program. One of many browser processes being larger than the others is normal.
        for name, group in programs.items():
            cpu_sum, mem_sum = sum(p.cpu for p in group), sum(p.private for p in group)
            score = self._score(name, cpu_sum, mem_sum)
            for p in group:
                p.score = None
            max(group, key=lambda p: (p.cpu, p.private)).score = score
            totals_now[name] = (len(group), cpu_sum, mem_sum, score)
        e.programs = totals_now
        sample = {"ts": now, "cpu": cpu, "mem": vm.percent, "gpu": gpu, "disk_r": rates[0], "disk_w": rates[1],
                  "net_s": rates[2], "net_r": rates[3]}
        e.system = {**sample, "mem_used": vm.total - vm.available, "mem_total": vm.total, "processes": len(e.procs),
                    "gpu_note": self.gpu_error, "threads": sum(p.threads for p in list(e.procs.values())),
                    "handles": sum(p.handles for p in list(e.procs.values()))}
        if not first:
            e.sys_hist.append(sample)
            e.store.write("INSERT OR REPLACE INTO samples VALUES(?,?,?,?,?,?,?,?)", tuple(sample.values()))
        e.detector.on_sample(now, vm.percent)
        roots = {p.agent_root for p in list(e.procs.values()) if p.agent_root in e.procs}
        e.hub.publish("system", {**e.system, "agents": len(roots), "rate": e.rate[-1] if e.rate else 0})
        if now - self.last_save > 60:
            self.save()
            self.last_save = now
        return "GPU counters unavailable" if gpu is None else ""

    def save(self) -> None:
        self.e.store.write_many("INSERT OR REPLACE INTO baselines VALUES(?,?,?,?,?,?)", [(k, *v) for k, v in list(self.base.items())])
