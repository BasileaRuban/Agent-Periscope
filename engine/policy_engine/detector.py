"""Deterministic detection. Works on events as they pass through the pipeline."""
from __future__ import annotations

import ipaddress
import json
import time
import uuid
from collections import defaultdict, deque

from integrations.signatures import process_kind

from .policies import Policies

CRASH_CODES = {
    0xC0000005: "access violation", 0xC00000FD: "stack overflow", 0xC0000409: "stack buffer overrun or fast-fail",
    0xC0000374: "heap corruption", 0xC000001D: "illegal instruction", 0xC0000094: "divide by zero",
    0x80000003: "breakpoint", 0xE0434352: "unhandled .NET exception",
}
# Windows programs that end with this code as part of normal work. Any other code still counts.
NORMAL_EXITS = {("backgroundtaskhost.exe", 1)}
SHELL_TOOLS = {"bash", "powershell", "exec", "shell", "shell_command", "exec_command", "local_shell", "command", "run_in_terminal", "send_to_terminal"}


def snippet(text: str, start: int, end: int, pad: int = 60) -> str:
    a, b = max(0, start - pad), min(len(text), end + pad)
    return ("…" if a else "") + " ".join(text[a:b].split()) + ("…" if b < len(text) else "")


class Detector:
    def __init__(self, engine):
        self.e = engine
        self.windows: dict[tuple, deque] = defaultdict(deque)
        self.mem_since: float | None = None

    # ---- alert creation -----------------------------------------------
    def alert(self, policy: dict, key: str, title: str, subject: str, facts: list[str], inference: str,
              confidence: str = "strong", evidence: list[str] = (), piid=None, session_id=None, agent_id=None) -> None:
        now, store = time.time(), self.e.store
        dedup = f"{policy['id']}|{key}"
        severity = policy["severity"]
        if policy["params"].get("low_for_others") and not agent_id:
            severity = "low"
            dedup += "|other"  # Never merge an agent's alert into a lower one.
        old = store.one("SELECT * FROM alerts WHERE dedup=? AND last>? AND status!='resolved' ORDER BY last DESC LIMIT 1",
                        (dedup, now - 600))
        if old:
            merged = list(dict.fromkeys([*old["evidence"], *evidence]))[-50:]
            store.write("UPDATE alerts SET last=?, count=count+1, evidence=? WHERE id=?", (now, json.dumps(merged), old["id"]))
            self.e.hub.publish("alert", {"id": old["id"], "repeat": True})
            return
        aid = str(uuid.uuid4())
        outcome = "observed only"
        proposing = policy["response"] != "alert" and piid
        if proposing:
            outcome = f"{policy['response'].removeprefix('propose_')} proposed, waiting for approval"
        store.upsert("alerts", "id", dict(
            id=aid, dedup=dedup, rule_id=policy["id"], rule_version=policy["version"], ts=now, last=now, count=1,
            severity=severity, status="open", title=title, subject=subject, facts=json.dumps(facts),
            inference=inference, confidence=confidence, recommendation=policy["recommendation"],
            evidence=json.dumps(list(evidence)), piid=piid, session_id=session_id, enforcement=outcome))
        self.e.emit("SECURITY_ALERT", "policy-engine", title, severity=severity, process_instance_id=piid,
                    agent_session_id=session_id, agent_id=agent_id, attribution_confidence=confidence,
                    evidence_references=list(evidence),
                    attributes={"alert_id": aid, "policy": policy["id"], "policy_version": policy["version"], "subject": subject})
        if severity in ("high", "critical"):
            self.e.notify(f"{severity.capitalize()} alert: {policy['name']}", title, "security")
        if proposing:
            from native.control_broker.broker import request_action
            try:
                request_action(self.e, policy["response"].removeprefix("propose_"), piid, f"Policy: {policy['name']}",
                               origin=f"policy:{policy['id']}", idem=f"alert-{aid}")
            except (LookupError, PermissionError) as exc:
                store.write("UPDATE alerts SET enforcement=? WHERE id=?", (f"no action possible: {exc}", aid))

    def _hit(self, key: tuple, seconds: float, item) -> deque:
        """Sliding window; returns the items still inside it."""
        now, w = time.time(), self.windows[key]
        w.append((now, item))
        while w and w[0][0] < now - seconds:
            w.popleft()
        if len(self.windows) > 5000:
            for k in [k for k, v in self.windows.items() if not v or v[-1][0] < now - 900]:
                del self.windows[k]
        return w

    # ---- event dispatch -----------------------------------------------
    def on_event(self, ev) -> None:
        t = ev.event_type
        if t == "PROCESS_START":
            self._process(ev)
        elif t == "PROCESS_EXIT":
            self._exit(ev)
        elif t == "AGENT_TOOL_CALL":
            self._tool(ev)
        elif t.startswith("FILE_"):
            self._file(ev)
        elif t == "NETWORK_CONNECT":
            self._network(ev)

    def _command(self, text: str | None, secrets: list, subject: str, key: str, ev, is_agent: bool) -> None:
        common = dict(evidence=[ev.event_id], piid=ev.process_instance_id, session_id=ev.agent_session_id, agent_id=ev.agent_id)
        for p in self.e.policies.active("command"):
            if not text or (p["params"].get("agents_only") and not is_agent) or Policies.excepted(p, text, subject):
                continue
            for rx in self.e.policies.patterns(p):
                m = rx.search(text)
                if m:
                    self.alert(p, f"{key}|{m[0][:60]}", f"{p['name']}: {subject}", subject,
                               [f"Command contained: {snippet(text, *m.span())}"], p["description"], **common)
                    break
        if secrets:
            for p in self.e.policies.active("secret"):
                if not Policies.excepted(p, text, subject):
                    self.alert(p, f"{key}|{','.join(secrets)}", f"Possible secret in a command: {subject}", subject,
                               [f"Pattern matched: {', '.join(secrets)}"],
                               "Other programs can read command lines. This shows exposure risk, not that it was leaked.",
                               "suspected", **common)

    def _process(self, ev) -> None:
        a = ev.attributes
        name, parent = a.get("name", ""), a.get("parent_name") or ""
        key = ev.agent_session_id or ev.execution_session_id or name
        self._command(a.get("cmdline"), a.get("secrets") or [], name, key, ev, bool(ev.agent_id))
        for p in self.e.policies.active("chain"):
            if parent.lower() in p["params"]["parents"] and name.lower() in p["params"]["children"] \
                    and not Policies.excepted(p, a.get("cmdline"), name, parent):
                self.alert(p, f"{parent}|{name}", f"{parent} started {name}", name,
                           [f"Parent process: {parent}", f"Command: {(a.get('cmdline') or 'not available')[:300]}"],
                           p["description"], evidence=[ev.event_id], piid=ev.process_instance_id)
        if a.get("elevated"):
            for p in self.e.policies.active("elevated"):
                if not Policies.excepted(p, a.get("cmdline"), name):
                    self.alert(p, f"{key if ev.agent_id else ''}|{name}", f"{name} started with administrator rights", name,
                               ["Process token is elevated", f"Parent process: {parent or 'unknown'}"], p["description"],
                               evidence=[ev.event_id], piid=ev.process_instance_id, session_id=ev.agent_session_id, agent_id=ev.agent_id)

    def _exit(self, ev) -> None:
        a, name = ev.attributes, ev.attributes.get("name", "")
        code = a.get("exit_code")
        if code in CRASH_CODES:
            for p in self.e.policies.active("crash"):
                if not Policies.excepted(p, name):
                    self.alert(p, name, f"{name} crashed", name, [f"Exit code 0x{code:08X} ({CRASH_CODES[code]})"],
                               p["description"], "confirmed", [ev.event_id], ev.process_instance_id, ev.agent_session_id)
        if code and (name.lower(), code) not in NORMAL_EXITS:
            for p in self.e.policies.active("restart"):
                row = self.e.store.one("SELECT cmdline FROM processes WHERE piid=?", (ev.process_instance_id,))
                w = self._hit(("restart", name, ev.parent_process_instance_id), p["params"]["seconds"],
                              (ev.event_id, code, row and row["cmdline"]))
                if len(w) >= p["params"]["count"] and not Policies.excepted(p, name):
                    commands, parent = {x[2] for _, x in w}, self.e.procs.get(ev.parent_process_instance_id)
                    if len(commands) > 1:
                        kind, title = "commands", f"{len(w)} {name} commands failed close together"
                    elif process_kind(name) == "shell":
                        kind, title = "same", f"The same {name} command keeps failing"
                    else:
                        kind, title = "restart", f"{name} keeps failing and restarting"
                    facts = [f"{len(w)} ended with an error within {p['params']['seconds']} seconds",
                             f"Exit codes: {', '.join(str(c) for c in sorted({x[1] for _, x in w}))}", f"Started by: {parent.name if parent else 'unknown'}"]
                    shown = next((c for c in commands if c), None)
                    if shown:
                        facts.append(f"{'For example' if len(commands) > 1 else 'Command'}: {shown[:200]}")
                    self.alert(p, f"{name}|{kind}", title, name, facts, p["description"],
                               evidence=[x[0] for _, x in w], session_id=ev.agent_session_id, agent_id=ev.agent_id)

    def _tool(self, ev) -> None:
        a, sid = ev.attributes, ev.agent_session_id
        tool, detail, status = a.get("tool") or "tool", a.get("detail") or "", a.get("status")
        common = dict(session_id=sid, agent_id=ev.agent_id, piid=ev.process_instance_id)
        if status in ("running", "requested"):
            if tool.lower() in SHELL_TOOLS:
                self._command(detail, a.get("secrets") or [], tool, sid, ev, True)
            for p in self.e.policies.active("loop"):
                w = self._hit(("loop", sid, tool, detail[:400]), p["params"]["seconds"], ev.event_id)
                if len(w) >= p["params"]["count"] and not Policies.excepted(p, tool, detail):
                    self.alert(p, f"{sid}|{tool}|{detail[:80]}", f"Same {tool} call repeated {len(w)} times", tool,
                               [f"{len(w)} identical calls in {p['params']['seconds']} seconds", f"Input: {detail[:200] or 'none'}"],
                               "The agent may be stuck in a loop.", "suspected", [i for _, i in w], **common)
            for p in self.e.policies.active("runaway"):
                w = self._hit(("runaway", sid), p["params"]["seconds"], ev.event_id)
                if len(w) >= p["params"]["count"]:
                    self.alert(p, str(sid), f"{len(w)} tool calls in {p['params']['seconds']} seconds", ev.agent_id or "agent",
                               [f"Threshold is {p['params']['count']}"], p["description"], evidence=[i for _, i in list(w)[-20:]], **common)
        elif status == "failed":
            for p in self.e.policies.active("failures"):
                w = self._hit(("failures", sid), p["params"]["seconds"], ev.event_id)
                if len(w) >= p["params"]["count"]:
                    self.alert(p, str(sid), f"{len(w)} tool calls failed in one session", ev.agent_id or "agent",
                               [f"Within {p['params']['seconds']} seconds", f"Most recent: {tool}"], p["description"],
                               "confirmed", [i for _, i in w], **common)

    def _file(self, ev) -> None:
        a = ev.attributes
        path = a.get("path", "")
        common = dict(evidence=[ev.event_id], piid=ev.process_instance_id, session_id=ev.agent_session_id, agent_id=ev.agent_id)
        if ev.event_type == "FILE_ACL_CHANGE":
            for p in self.e.policies.active("acl"):
                if not Policies.excepted(p, path):
                    self.alert(p, path, f"Permissions changed: {path}", path, [f"Before: {a.get('before')}", f"After: {a.get('after')}"],
                               p["description"], "confirmed", **common)
            return
        if a.get("sensitive"):
            for p in self.e.policies.active("sensitive"):
                if not Policies.excepted(p, path):
                    self.alert(p, path, f"Sensitive file {ev.event_type[5:].lower()}: {path}", path,
                               [ev.summary, f"Why it is sensitive: {a['sensitive']}"],
                               "The responsible process is " + ("linked to an agent tool call." if ev.agent_session_id else "not known."),
                               "confirmed", **common)
        for p in self.e.policies.active("bulk"):
            if p["params"]["event"] != ev.event_type or Policies.excepted(p, path):
                continue
            root = a.get("root") or ""
            w = self._hit(("bulk", p["id"], root), p["params"]["seconds"], (ev.event_id, path))
            if len(w) >= p["params"]["count"]:
                self.alert(p, root, f"{p['name']}: {len(w)} files in {root}", root,
                           [f"{len(w)} files within {p['params']['seconds']} seconds", f"For example: {', '.join(x[1] for _, x in list(w)[:3])}"],
                           p["description"], "strong", [x[0] for _, x in list(w)[-20:]], session_id=ev.agent_session_id)

    def _network(self, ev) -> None:
        a = ev.attributes
        ip, port, name, domain = a["raddr"], a["rport"], a.get("name", ""), a.get("domain")
        dest = f"{domain or ip}:{port}"
        common = dict(evidence=[ev.event_id], piid=ev.process_instance_id, session_id=ev.agent_session_id, agent_id=ev.agent_id)
        for p in self.e.policies.active("net_deny"):
            rule = next((d for d in p["params"]["deny"] if matches_destination(d, ip, domain)), None)
            if rule and not Policies.excepted(p, name, dest):
                self.alert(p, f"{name}|{dest}", f"{name} connected to denied destination {domain or ip}", dest,
                           [f"Deny entry: {rule}", f"Connection: {dest}", "Not blocked by Periscope"], p["description"], "confirmed", **common)
        if a.get("scope") != "public":
            return
        if a.get("direction") == "inbound":
            for p in self.e.policies.active("net_inbound"):
                if not Policies.excepted(p, name, dest):
                    self.alert(p, f"{name}|{a['lport']}", f"{ip} connected to {name} on port {a['lport']}", name,
                               [f"Local port {a['lport']} was listening"], p["description"], "strong", **common)
        else:
            for p in self.e.policies.active("net_port"):
                if port not in p["params"]["ports"] and not Policies.excepted(p, name, dest):
                    self.alert(p, f"{name}|{dest}|{ev.agent_id}", f"{name} connected to {dest}", dest,
                               [f"Port {port} is not in the expected list"], p["description"], "strong", **common)

    # ---- sampled conditions -------------------------------------------
    def on_sample(self, now: float, mem_percent: float) -> None:
        """Called by the resource collector after process rates are updated."""
        for p in self.e.policies.active("memory"):
            if mem_percent >= p["params"]["percent"]:
                self.mem_since = self.mem_since or now
                if now - self.mem_since >= p["params"]["seconds"]:
                    top = sorted(list(self.e.procs.values()), key=lambda x: -x.private)[:3]
                    self.alert(p, "system", f"Memory is {mem_percent:.0f}% full", "This computer",
                               ["Largest: " + ", ".join(f"{x.name} ({x.private / 1e9:.1f} GB)" for x in top)], p["description"], "confirmed")
            else:
                self.mem_since = None
        cpu_rules, odd_rules = self.e.policies.active("cpu"), self.e.policies.active("anomaly")
        for q in list(self.e.procs.values()):
            if q.pid == 0 or q.is_self:
                continue
            for p in cpu_rules:
                if q.cpu >= p["params"]["percent"]:
                    q.hot_since = q.hot_since or now
                    if now - q.hot_since >= p["params"]["seconds"] and not Policies.excepted(p, q.name, q.cmdline):
                        self.alert(p, q.piid, f"{q.name} has used {q.cpu:.0f}% CPU for over {int(now - q.hot_since)} seconds", q.name,
                                   [f"Threshold is {p['params']['percent']}% for {p['params']['seconds']} seconds"], p["description"],
                                   "confirmed", piid=q.piid, session_id=q.session_id)
                else:
                    q.hot_since = None
            for p in odd_rules:
                if q.score is not None and q.score >= p["params"]["z"] and q.cpu > 10:
                    q.odd_count += 1
                    if q.odd_count == 5 and not Policies.excepted(p, q.name, q.cmdline):
                        self.alert(p, q.name, f"{q.name} is far above its usual resource use", q.name,
                                   [f"{q.score:.0f} standard deviations from baseline", f"CPU now {q.cpu:.0f}%"],
                                   p["description"], "suspected", piid=q.piid, session_id=q.session_id)
                else:
                    q.odd_count = 0


def matches_destination(rule: str, ip: str, domain: str | None) -> bool:
    """A rule is an IP, a CIDR range, or a domain that also covers its subdomains."""
    rule = rule.strip().lower().removeprefix("*.")
    try:
        return ipaddress.ip_address(ip) in ipaddress.ip_network(rule, strict=False)
    except ValueError:
        return bool(domain) and (domain.lower() == rule or domain.lower().endswith("." + rule))
