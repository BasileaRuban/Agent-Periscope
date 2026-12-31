"""Execution graph built from stored evidence. Every edge says where it came from and how certain it is."""
from __future__ import annotations

import os
import time


class Graph:
    def __init__(self, store, since: float, limit: int = 260):
        self.db, self.since, self.limit = store, since, limit
        self.nodes: dict[str, dict] = {}
        self.edges: dict[tuple, dict] = {}
        self.omitted = 0

    def node(self, id: str, kind: str, label: str, sub: str = "", **kw) -> bool:
        if id in self.nodes:
            return True
        if len(self.nodes) >= self.limit:
            self.omitted += 1
            return False
        self.nodes[id] = {"id": id, "kind": kind, "label": label[:90], "sub": sub[:120], **kw}
        return True

    def edge(self, a: str, b: str, rel: str, confidence: str, source: str) -> None:
        if a in self.nodes and b in self.nodes and a != b:
            self.edges.setdefault((a, b), {"from": a, "to": b, "rel": rel, "confidence": confidence, "source": source})

    def proc_node(self, r: dict) -> bool:
        return self.node(r["piid"], "process", r["name"], " ".join((r["cmdline"] or r["exe"] or "").split()), piid=r["piid"], pid=r["pid"],
                         running=r["end"] is None, exit_code=r["exit_code"], ts=r["start"])

    def session(self, sid: str) -> None:
        s = self.db.one("SELECT * FROM agent_sessions WHERE id=?", (sid,))
        if not s:
            return
        agent = f"agent:{s['agent_id']}"
        self.node(agent, "agent", s["agent_name"], "Agent")
        self.node(sid, "session", s["name"] or os.path.basename(s["cwd"] or "") or "Session", s["cwd"] or "", session_id=sid, ts=s["start"],
                  running=s["status"] == "active")
        self.edge(agent, sid, "ran session", "confirmed", s["source"])
        calls = self.db.query("SELECT * FROM tool_calls WHERE session_id=? AND start>? ORDER BY start DESC LIMIT 60", (sid, self.since))
        total = self.db.scalar("SELECT COUNT(*) FROM tool_calls WHERE session_id=? AND start>?", (sid, self.since))
        self.omitted += max(0, total - len(calls))
        linked = set()
        for c in reversed(calls):
            if not self.node(c["id"], "tool", c["tool"], " ".join((c["detail"] or "").split()), status=c["status"], ts=c["start"], session_id=sid):
                continue
            self.edge(sid, c["id"], "called", "confirmed", s["source"])
            if c["piid"]:
                row = self.db.one("SELECT * FROM processes WHERE piid=?", (c["piid"],))
                if row and self.proc_node(row):
                    linked.add(c["piid"])
                    self.edge(c["id"], c["piid"], "started", c["link_conf"], "time, ancestry and command text")
                    self.descend(c["piid"])
            if c["path"]:
                changes = c["tool"].lower() not in ("read", "grep", "glob", "ls")
                fid = f"file:{c['path'].lower()}"
                self.node(fid, "file", os.path.basename(c["path"]), c["path"])
                self.edge(c["id"], fid, "changed" if changes else "read", "strong", "tool call input")
        for h in self.db.query("SELECT * FROM agent_sessions WHERE parent_id=? AND last>?", (sid, self.since)):
            self.session(h["id"])
            self.edge(sid, h["id"], "delegated to", "confirmed", h["source"])
        if s["piid"]:
            row = self.db.one("SELECT * FROM processes WHERE piid=?", (s["piid"],))
            if row and self.proc_node(row):
                self.edge(sid, s["piid"], "runs in", s["assoc_conf"], "session file" if s["assoc_conf"] == "confirmed" else "only running candidate")
                self.descend(s["piid"], skip=linked)
        self.alerts("session_id=?", sid, sid)

    def process(self, piid: str) -> None:
        row = self.db.one("SELECT * FROM processes WHERE piid=?", (piid,))
        if not row:
            return
        chain, cur = [row], row
        while cur["ppiid"] and len(chain) < 12:
            up = self.db.one("SELECT * FROM processes WHERE piid=?", (cur["ppiid"],))
            if not up:
                break
            chain.append(up)
            cur = up
        top = chain[-1]
        if top["pid"] > 4 and not top["ppiid"]:
            self.node(f"unknown:{top['piid']}", "unknown", "Unknown parent", f"PID {top['ppid']} had already exited")
        for r in reversed(chain):
            self.proc_node(r)
        self.edge(f"unknown:{top['piid']}", top["piid"], "spawned", "unknown", "parent not observed")
        for child, parent in zip(chain, chain[1:]):
            self.edge(parent["piid"], child["piid"], "spawned", "confirmed", "process snapshot")
        self.descend(piid)

    def descend(self, piid: str, depth: int = 0, skip: set = frozenset()) -> None:
        self.connections(piid)
        for f in self.db.query("SELECT DISTINCT json_extract(attrs,'$.path') path, type, confidence, source FROM events WHERE piid=? AND type LIKE 'FILE_%' "
                               "AND ts>? LIMIT 20", (piid, self.since)):
            fid = f"file:{f['path'].lower()}"
            if fid not in self.nodes:
                self.node(fid, "file", os.path.basename(f["path"]), f["path"])
                self.edge(piid, fid, {"FILE_CREATE": "created", "FILE_DELETE": "deleted", "FILE_RENAME": "renamed"}.get(f["type"], "modified"), f["confidence"], f["source"])
        self.alerts("piid=? AND session_id IS NULL", piid, piid)
        if depth > 8:
            return
        kids = self.db.query("SELECT * FROM processes WHERE ppiid=? AND (end IS NULL OR end>?) AND name!='conhost.exe' ORDER BY start DESC LIMIT 40", (piid, self.since))
        for k in kids:
            if k["piid"] in skip or k["piid"] in self.nodes:
                continue
            if self.proc_node(k):
                self.edge(piid, k["piid"], "spawned", "confirmed", "process snapshot")
                self.descend(k["piid"], depth + 1, skip)

    def connections(self, piid: str) -> None:
        rows = self.db.query("SELECT COALESCE(domain,raddr) dest, rport, direction, COUNT(*) n, MAX(domain) domain, GROUP_CONCAT(DISTINCT raddr) ips FROM connections "
                             "WHERE piid=? AND scope!='loopback' AND last>? GROUP BY dest, rport, direction ORDER BY n DESC LIMIT 12", (piid, self.since))
        for c in rows:
            nid = f"net:{c['dest']}:{c['rport']}"
            self.node(nid, "network", f"{c['dest']}:{c['rport']}", ("name from DNS cache, " if c["domain"] else "") + c["ips"], count=c["n"])
            self.edge(piid, nid, "accepted from" if c["direction"] == "inbound" else "connected to", "confirmed", "TCP table")

    def alerts(self, where: str, value: str, owner: str) -> None:
        for a in self.db.query(f"SELECT * FROM alerts WHERE {where} AND last>? ORDER BY last DESC LIMIT 6", (value, self.since)):
            self.node(f"alert:{a['id']}", "alert", a["title"], a["severity"], alert_id=a["id"], severity=a["severity"])
            anchor = a["piid"] if a["piid"] in self.nodes else owner
            self.edge(anchor, f"alert:{a['id']}", "raised", a["confidence"], f"policy {a['rule_id']}")

    def result(self) -> dict:
        return {"nodes": list(self.nodes.values()), "edges": list(self.edges.values()), "omitted": self.omitted}


def build(store, root: str, minutes: float) -> dict | None:
    g = Graph(store, time.time() - minutes * 60)
    if store.one("SELECT id FROM agent_sessions WHERE id=?", (root,)):
        g.session(root)
    else:
        g.process(root)
    return g.result() if g.nodes else None
