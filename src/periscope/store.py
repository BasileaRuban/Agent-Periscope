"""SQLite (WAL) persistence. One locked writer, one read connection per thread."""
from __future__ import annotations

import json
import sqlite3
import threading
import time
from contextlib import contextmanager
from pathlib import Path

from .schema import Event, iso

SCHEMA = """
CREATE TABLE IF NOT EXISTS events(
  seq INTEGER PRIMARY KEY AUTOINCREMENT, event_id TEXT UNIQUE, type TEXT, ts REAL, observed REAL,
  source TEXT, piid TEXT, ppiid TEXT, exec_id TEXT, agent_id TEXT, session_id TEXT,
  severity TEXT, confidence TEXT, summary TEXT, attrs TEXT, evidence TEXT);
CREATE INDEX IF NOT EXISTS ev_type ON events(type, ts);
CREATE INDEX IF NOT EXISTS ev_ts ON events(ts);
CREATE INDEX IF NOT EXISTS ev_piid ON events(piid, ts);
CREATE INDEX IF NOT EXISTS ev_session ON events(session_id, ts);
CREATE TABLE IF NOT EXISTS processes(
  piid TEXT PRIMARY KEY, ppiid TEXT, pid INTEGER, ppid INTEGER, name TEXT, exe TEXT, cmdline TEXT, cwd TEXT,
  user TEXT, start REAL, end REAL, exit_code INTEGER, kind TEXT, elevated INTEGER,
  agent_id TEXT, agent_name TEXT, agent_conf TEXT, agent_root TEXT, session_id TEXT, preexisting INTEGER, end_note TEXT);
CREATE INDEX IF NOT EXISTS pr_parent ON processes(ppiid);
CREATE INDEX IF NOT EXISTS pr_start ON processes(start);
CREATE INDEX IF NOT EXISTS pr_root ON processes(agent_root);
CREATE TABLE IF NOT EXISTS connections(
  id TEXT PRIMARY KEY, piid TEXT, pid INTEGER, name TEXT, proto TEXT, laddr TEXT, lport INTEGER, raddr TEXT,
  rport INTEGER, direction TEXT, scope TEXT, first REAL, last REAL, closed INTEGER DEFAULT 0,
  domain TEXT, agent_id TEXT, agent_name TEXT, session_id TEXT);
CREATE INDEX IF NOT EXISTS co_piid ON connections(piid);
CREATE INDEX IF NOT EXISTS co_last ON connections(last);
CREATE TABLE IF NOT EXISTS agent_sessions(
  id TEXT PRIMARY KEY, agent_id TEXT, agent_name TEXT, name TEXT, cwd TEXT, piid TEXT, assoc_conf TEXT, start REAL,
  last REAL, end REAL, status TEXT, model TEXT, version TEXT, tokens_in INTEGER DEFAULT 0, tokens_out INTEGER DEFAULT 0,
  source TEXT, parent_id TEXT);
CREATE TABLE IF NOT EXISTS tool_calls(
  id TEXT PRIMARY KEY, session_id TEXT, tool TEXT, detail TEXT, path TEXT, start REAL, end REAL, status TEXT,
  error TEXT, piid TEXT, link_conf TEXT);
CREATE INDEX IF NOT EXISTS tc_session ON tool_calls(session_id, start);
CREATE INDEX IF NOT EXISTS tc_start ON tool_calls(start);
CREATE TABLE IF NOT EXISTS alerts(
  id TEXT PRIMARY KEY, dedup TEXT, rule_id TEXT, rule_version INTEGER, ts REAL, last REAL, count INTEGER,
  severity TEXT, status TEXT, title TEXT, subject TEXT, facts TEXT, inference TEXT, confidence TEXT,
  recommendation TEXT, evidence TEXT, piid TEXT, session_id TEXT, enforcement TEXT, label TEXT, note TEXT);
CREATE INDEX IF NOT EXISTS al_dedup ON alerts(dedup, last);
CREATE TABLE IF NOT EXISTS policies(id TEXT PRIMARY KEY, version INTEGER, body TEXT);
CREATE TABLE IF NOT EXISTS policy_history(id TEXT, version INTEGER, ts REAL, body TEXT, PRIMARY KEY(id, version));
CREATE TABLE IF NOT EXISTS control(
  id TEXT PRIMARY KEY, idem TEXT UNIQUE, action TEXT, piid TEXT, target TEXT, reason TEXT, origin TEXT, status TEXT,
  created REAL, decided REAL, result TEXT);
CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, actor TEXT, action TEXT, target TEXT,
  outcome TEXT, detail TEXT);
CREATE TABLE IF NOT EXISTS samples(ts REAL PRIMARY KEY, cpu REAL, mem REAL, gpu REAL, disk_r REAL, disk_w REAL,
  net_s REAL, net_r REAL);
CREATE TABLE IF NOT EXISTS baselines(name TEXT PRIMARY KEY, n INTEGER, cpu_m REAL, cpu_v REAL, mem_m REAL, mem_v REAL);
CREATE TABLE IF NOT EXISTS destinations(name TEXT, dest TEXT, first REAL, PRIMARY KEY(name, dest));
CREATE TABLE IF NOT EXISTS tails(path TEXT PRIMARY KEY, offset INTEGER);
CREATE TABLE IF NOT EXISTS settings(k TEXT PRIMARY KEY, v TEXT);
"""
JSON_COLUMNS = {"attrs", "evidence", "facts", "body", "result", "target"}


class Store:
    def __init__(self, path: Path | str):
        self.path = str(path)
        self._lock = threading.RLock()
        self._local = threading.local()
        self._w = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None, timeout=15)
        self._w.execute("PRAGMA journal_mode=WAL")
        self._w.execute("PRAGMA synchronous=NORMAL")
        self._w.executescript(SCHEMA)

    @contextmanager
    def tx(self):
        with self._lock:
            self._w.execute("BEGIN IMMEDIATE")
            try:
                yield self._w
            except BaseException:
                self._w.execute("ROLLBACK")
                raise
            self._w.execute("COMMIT")

    def write(self, sql: str, params=()) -> int:
        with self._lock:
            return self._w.execute(sql, params).rowcount

    def write_many(self, sql: str, rows) -> None:
        rows = list(rows)
        if rows:
            with self.tx() as c:
                c.executemany(sql, rows)

    def query(self, sql: str, params=()) -> list[dict]:
        conn = getattr(self._local, "conn", None)
        if conn is None:
            conn = sqlite3.connect(self.path, timeout=15, isolation_level=None, check_same_thread=False)
            conn.execute("PRAGMA query_only=1")
            conn.row_factory = sqlite3.Row
            self._local.conn = conn
        out = []
        for row in conn.execute(sql, params).fetchall():
            item = dict(row)
            for key in JSON_COLUMNS & item.keys():
                if isinstance(item[key], str):
                    try:
                        item[key] = json.loads(item[key])
                    except ValueError:
                        pass
            out.append(item)
        return out

    def one(self, sql: str, params=()) -> dict | None:
        rows = self.query(sql, params)
        return rows[0] if rows else None

    def scalar(self, sql: str, params=()):
        row = self.one(sql, params)
        return next(iter(row.values())) if row else None

    def add_events(self, events: list[Event]) -> set[str]:
        """Insert events, returning the ids that were new (duplicates are ignored)."""
        fresh = set()
        with self.tx() as c:
            for e in events:
                cur = c.execute(
                    "INSERT OR IGNORE INTO events(event_id,type,ts,observed,source,piid,ppiid,exec_id,agent_id,session_id,"
                    "severity,confidence,summary,attrs,evidence) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (e.event_id, e.event_type, e.ts, e.observed, e.source_provider, e.process_instance_id,
                     e.parent_process_instance_id, e.execution_session_id, e.agent_id, e.agent_session_id, e.severity,
                     e.attribution_confidence, e.summary, json.dumps(e.attributes, default=str),
                     json.dumps(e.evidence_references)))
                if cur.rowcount:
                    fresh.add(e.event_id)
        return fresh

    def upsert(self, table: str, key: str, row: dict) -> None:
        """Insert or update only the provided columns. Column names are internal constants, never user input."""
        cols = list(row)
        updates = ",".join(f"{c}=excluded.{c}" for c in cols if c != key) or f"{key}={key}"
        self.write(
            f"INSERT INTO {table}({','.join(cols)}) VALUES({','.join('?' * len(cols))}) "
            f"ON CONFLICT({key}) DO UPDATE SET {updates}", [row[c] for c in cols])

    def get_setting(self, key: str, default=None):
        value = self.scalar("SELECT v FROM settings WHERE k=?", (key,))
        return default if value is None else json.loads(value)

    def set_setting(self, key: str, value) -> None:
        self.upsert("settings", "k", {"k": key, "v": json.dumps(value)})

    def audit(self, actor: str, action: str, target: str, outcome: str, detail: str = "") -> None:
        self.write("INSERT INTO audit(ts,actor,action,target,outcome,detail) VALUES(?,?,?,?,?,?)",
                   (time.time(), actor, action, target, outcome, detail))

    def prune(self, days: float) -> None:
        cut = time.time() - days * 86400
        with self.tx() as c:
            c.execute("DELETE FROM events WHERE ts<?", (cut,))
            c.execute("DELETE FROM samples WHERE ts<?", (cut,))
            c.execute("DELETE FROM connections WHERE last<?", (cut,))
            c.execute("DELETE FROM tool_calls WHERE start<?", (cut,))
            c.execute("DELETE FROM agent_sessions WHERE last<?", (cut,))
            c.execute("DELETE FROM processes WHERE end IS NOT NULL AND end<?", (cut,))

    def close(self) -> None:
        with self._lock:
            self._w.close()


def event_json(row: dict) -> dict:
    """Database row to the canonical envelope."""
    return {
        "event_id": row["event_id"], "schema_version": "1.0", "event_type": row["type"], "ts": row["ts"],
        "event_time_utc": iso(row["ts"]), "observed_time_utc": iso(row["observed"]),
        "source_provider": row["source"], "process_instance_id": row["piid"],
        "parent_process_instance_id": row["ppiid"], "execution_session_id": row["exec_id"],
        "agent_id": row["agent_id"], "agent_session_id": row["session_id"], "severity": row["severity"],
        "attribution_confidence": row["confidence"], "summary": row["summary"], "attributes": row["attrs"],
        "evidence_references": row["evidence"],
    }
