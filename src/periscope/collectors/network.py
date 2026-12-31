"""TCP connection lifecycle per process, with domain names taken from the local DNS cache."""
from __future__ import annotations

import ipaddress
import json
import subprocess
import threading
import time
import uuid

import psutil

from ..engine import Engine

SOURCE = "windows-tcp-table"
LIVE = {psutil.CONN_ESTABLISHED, psutil.CONN_SYN_SENT, psutil.CONN_CLOSE_WAIT, psutil.CONN_SYN_RECV}


def scope_of(ip: str) -> str:
    a = ipaddress.ip_address(ip.split("%")[0])
    a = getattr(a, "ipv4_mapped", None) or a
    if a.is_loopback:
        return "loopback"
    return "public" if a.is_global else "private"


class DnsCache:
    """Maps addresses to names already in the Windows DNS cache. Never sends a DNS query."""

    COMMAND = ("Get-DnsClientCache -Type A,AAAA,CNAME -ErrorAction SilentlyContinue | "
               "Select-Object Entry,Name,Data,@{n='T';e={[int]$_.Type}} | ConvertTo-Json -Compress")

    def __init__(self):
        self.names: dict[str, str] = {}
        self.last = 0.0
        self.busy = False
        self.error = ""

    def refresh(self, min_age: float) -> None:
        # Every read starts PowerShell, so back off when Windows gives nothing.
        if self.busy or time.time() - self.last < (600 if self.error else min_age):
            return
        self.busy, self.last = True, time.time()
        threading.Thread(target=self._load, daemon=True).start()

    def _load(self) -> None:
        try:
            out = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", self.COMMAND], capture_output=True,
                                 timeout=30, creationflags=subprocess.CREATE_NO_WINDOW).stdout
            rows = json.loads(out.decode("utf-8", "replace") or "[]")
            for r in rows if isinstance(rows, list) else [rows]:
                if r.get("T") in (1, 28) and r.get("Data") and r.get("Entry"):
                    # "Entry" is the name that was asked for; "Name" may be the CDN alias it resolved to.
                    self.names[r["Data"]] = r["Entry"].rstrip(".")
            if len(self.names) > 20000:
                self.names = dict(list(self.names.items())[-10000:])
            self.error = "" if rows else "domain names unavailable, reading the DNS cache may need administrator rights"
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            self.error = f"DNS cache unavailable ({type(exc).__name__})"
        finally:
            self.busy = False


class NetworkCollector:
    def __init__(self, engine: Engine):
        self.e = engine
        self.open: dict[tuple, dict] = {}
        self.dns = DnsCache()
        self.first = True
        self.saved = time.time()
        engine.store.write("UPDATE connections SET closed=1 WHERE closed=0")

    def tick(self) -> str:
        e, now = self.e, time.time()
        self.dns.refresh(60)
        conns = psutil.net_connections("tcp")
        listening = {(c.pid, c.laddr.port) for c in conns if c.status == psutil.CONN_LISTEN}
        e.listeners = sorted(
            ({"pid": c.pid, "name": e.by_pid[c.pid].name if c.pid in e.by_pid else "unknown", "addr": c.laddr.ip, "port": c.laddr.port,
              "piid": e.by_pid[c.pid].piid if c.pid in e.by_pid else None,
              "exposed": c.laddr.ip in ("0.0.0.0", "::") or scope_of(c.laddr.ip) != "loopback"}
             for c in conns if c.status == psutil.CONN_LISTEN), key=lambda x: x["port"])
        seen, touched, unresolved = set(), [], False
        for c in conns:
            if not c.raddr or c.status not in LIVE or not c.pid:
                continue
            p = e.by_pid.get(c.pid)
            if p and p.is_self:
                continue
            key = (c.pid, c.laddr.ip, c.laddr.port, c.raddr.ip, c.raddr.port)
            seen.add(key)
            row = self.open.get(key)
            if row:
                row["last"] = now
                if not row["domain"] and (name := self.dns.names.get(row["raddr"])):
                    row["domain"] = name
                    touched.append(row)
                continue
            raddr = c.raddr.ip.removeprefix("::ffff:")
            row = dict(
                id=str(uuid.uuid4()), piid=p and p.piid, pid=c.pid, name=p.name if p else "unknown", proto="TCP", laddr=c.laddr.ip,
                lport=c.laddr.port, raddr=raddr, rport=c.raddr.port, scope=scope_of(raddr), first=now, last=now, closed=0,
                direction="inbound" if (c.pid, c.laddr.port) in listening else "outbound", domain=self.dns.names.get(raddr),
                agent_id=p and p.agent and p.agent["id"], agent_name=p and p.agent and p.agent["name"], session_id=p and p.session_id)
            self.open[key] = row
            touched.append(row)
            unresolved |= row["scope"] == "public" and not row["domain"]
            if row["scope"] != "loopback" and not self.first:
                arrow = "from" if row["direction"] == "inbound" else "to"
                e.emit("NETWORK_CONNECT", SOURCE, f"{row['name']} connected {arrow} {row['domain'] or raddr}:{row['rport']}", proc=p,
                       attribution_confidence="confirmed" if p else "unknown",
                       attributes={k: row[k] for k in ("name", "laddr", "lport", "raddr", "rport", "direction", "scope", "domain", "proto")}
                       | {"connection_id": row["id"], "enforcement": "observed", "bytes": None})
        for row in touched:
            e.store.upsert("connections", "id", row)
        closed = [k for k in self.open if k not in seen]
        for k in closed:
            row = self.open.pop(k)
            e.store.write("UPDATE connections SET last=?, closed=1 WHERE id=?", (row["last"], row["id"]))
            if row["scope"] != "loopback":
                e.emit("NETWORK_DISCONNECT", SOURCE, f"{row['name']} disconnected from {row['domain'] or row['raddr']}:{row['rport']}",
                       process_instance_id=row["piid"], agent_id=row["agent_id"], agent_session_id=row["session_id"],
                       attribution_confidence="confirmed" if row["piid"] else "unknown",
                       attributes={"name": row["name"], "raddr": row["raddr"], "rport": row["rport"], "domain": row["domain"],
                                   "duration": round(row["last"] - row["first"], 1), "connection_id": row["id"]})
        if unresolved:
            self.dns.refresh(15)
        self.first = False
        if now - self.saved > 30:
            # Keep long-lived connections current, so history filters and clean-up treat them as recent.
            e.store.write_many("UPDATE connections SET last=? WHERE id=?", [(r["last"], r["id"]) for r in self.open.values()])
            self.saved = now
        return f"{len(self.open)} open connections" + (f", {self.dns.error}" if self.dns.error else "")
