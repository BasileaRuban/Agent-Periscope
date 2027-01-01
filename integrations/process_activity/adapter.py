"""Sessions for every recognised agent that has no log Periscope can read.

The running process is the session, and each shell command it starts is a tool call. This needs no knowledge of the
agent, so it works for any tool that runs commands. What it cannot show: prompts, models, tokens and tool calls that
do not start a command.
"""
from __future__ import annotations

import os
import time
from pathlib import Path

from engine.correlation.sessions import SessionSink
from integrations.signatures import identify
from shared.paths import norm

OWN_LOG = {"claude-code", "codex", "copilot"}


def is_project(cwd: str | None, exe: str | None) -> bool:
    """Whether a working folder says what the agent works on. Program and system folders do not."""
    if not cwd:
        return False
    folder = norm(cwd).rstrip("\\")
    programs = [os.environ.get(k) for k in ("SystemRoot", "ProgramFiles", "ProgramFiles(x86)", "ProgramData", "APPDATA", "LOCALAPPDATA")]
    if exe:
        programs.append(os.path.dirname(exe))
    inside = any(folder == n or folder.startswith(n + "\\") for n in (norm(x).rstrip("\\") for x in programs if x))
    return not inside and folder != norm(str(Path.home())).rstrip("\\") and len(folder) > 2


class ProcessActivityAdapter:
    SOURCE = "process-activity"

    def __init__(self, engine):
        self.e = engine
        self.sink = SessionSink(engine)
        self.roots: dict[str, str] = {}       # root process -> session
        self.seen: set[str] = set()           # shell processes already looked at
        self.open: dict[str, str] = {}        # running command -> root process
        self.first = True

    def tick(self) -> str:
        e, now = self.e, time.time()
        if not e.procs:
            return "Waiting for the process list"
        if self.first:
            self._close_old(now)
            self.first = False
        for p in list(e.procs.values()):
            if p.agent and p.agent_root == p.piid and p.agent["id"] not in OWN_LOG and not p.is_self:
                self._root(p)
        for piid in [r for r in self.roots if r not in e.procs]:
            self._commands({piid})
            self._results()
            self.sink.end_session(self.roots.pop(piid), now, self.SOURCE)
        self._commands(set(self.roots))
        self._results()
        for piid, sid in self.roots.items():
            s = self.sink.known[sid]
            self.sink.session(sid, s["agent_id"], s["agent_name"], s["last"], self.SOURCE, status="active" if now - s["last"] < 60 else "idle")
        self.seen = {x for x in self.seen if x in e.procs or x in self.open} if len(self.seen) > 5000 else self.seen
        return f"{len(self.roots)} agents"

    def _close_old(self, now: float) -> None:
        for s in self.e.store.query("SELECT id, piid, last FROM agent_sessions WHERE source=? AND status NOT IN ('ended','failed')", (self.SOURCE,)):
            if s["piid"] not in self.e.procs:
                self.sink.end_session(s["id"], s["last"] or now, self.SOURCE)

    def _root(self, p) -> None:
        sid = f"{p.agent['id']}:{p.piid}"
        if p.session_id and p.session_id != sid:
            # The agent reports its own session through the SDK or OpenTelemetry, which says more than this can.
            if self.roots.pop(p.piid, None):
                self.sink.end_session(sid, time.time(), self.SOURCE)
            return
        if p.piid not in self.roots:
            self.roots[p.piid] = sid
            self.sink.session(sid, p.agent["id"], p.agent["name"], p.start, self.SOURCE, cwd=p.cwd, piid=p.piid, assoc_conf=p.agent["confidence"],
                              name=None if is_project(p.cwd, p.exe) else p.agent["name"])
        if p.session_id != sid:
            self.e.bind_session(p, sid, p.agent)

    def _commands(self, roots: set[str]) -> None:
        if not roots:
            return
        marks = ",".join("?" * len(roots))
        rows = self.e.store.query(f"SELECT piid, ppiid, agent_root, agent_id, name, exe, cmdline, start, kind FROM processes WHERE agent_root IN ({marks}) "
                                  "ORDER BY start", tuple(roots))
        by_id = {r["piid"]: r for r in rows}
        for r in rows:
            if r["kind"] != "shell" or r["piid"] in self.seen or r["piid"] == r["agent_root"]:
                continue
            self.seen.add(r["piid"])
            if self._inside_command(r, by_id) or identify(r["name"], r["exe"], r["cmdline"], self.e.settings["custom_agents"]):
                continue
            s = self.sink.known[self.roots[r["agent_root"]]]
            call = f"{s['id']}:{r['piid']}"
            self.sink.session(s["id"], s["agent_id"], s["agent_name"], r["start"], self.SOURCE)
            self.sink.tool_start(s, call, r["name"], r["cmdline"], None, r["start"], self.SOURCE)
            self.e.store.write("UPDATE tool_calls SET piid=?, link_conf='confirmed' WHERE id=?", (r["piid"], call))
            self.open[r["piid"]] = r["agent_root"]

    @staticmethod
    def _inside_command(r: dict, by_id: dict) -> bool:
        """A shell started by another shell is part of the same command."""
        parent, steps = by_id.get(r["ppiid"]), 0
        while parent and parent["piid"] != r["agent_root"] and steps < 50:
            if parent["kind"] == "shell":
                return True
            parent, steps = by_id.get(parent["ppiid"]), steps + 1
        return False

    def _results(self) -> None:
        for piid in [x for x in self.open if x not in self.e.procs]:
            row = self.e.store.one("SELECT end, exit_code FROM processes WHERE piid=?", (piid,))
            if row and row["end"] is None:
                continue  # Stored as running until the process collector has written the result.
            s = self.sink.known.get(self.roots.get(self.open.pop(piid), ""))
            if row and s:
                code = row["exit_code"]
                self.sink.session(s["id"], s["agent_id"], s["agent_name"], row["end"], self.SOURCE)
                self.sink.tool_end(s, f"{s['id']}:{piid}", "failed" if code else "completed", row["end"], self.SOURCE, f"Exit code {code}" if code else None)
