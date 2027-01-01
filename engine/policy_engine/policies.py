"""Built-in detection policies. Deterministic, versioned and editable from the Policy Manager."""
from __future__ import annotations

import json
import re
import time

SEVERITIES = ("low", "medium", "high", "critical")
RESPONSES = ("alert", "propose_suspend", "propose_terminate")


def _p(id, name, category, kind, severity, description, recommendation, **params):
    return dict(id=id, name=name, category=category, kind=kind, severity=severity, description=description,
                recommendation=recommendation, params=params, enabled=True, response="alert", exceptions=[])


PS = r"(?:powershell|pwsh)(?:\.exe)?\b.*"
DEFAULTS = [
    _p("ps-encoded", "Encoded PowerShell", "PowerShell", "command", "medium",
       "PowerShell started with an encoded command, which hides what it runs.",
       "Decode the command and confirm which program built it.",
       patterns=[PS + r"\s-e(?:nc|ncodedcommand|c)?\s+[A-Za-z0-9+/=]{16,}"], agents_only=False),
    _p("ps-download-run", "Download and run in PowerShell", "PowerShell", "command", "high",
       "A script is fetched from the network and executed in one step.",
       "Check the address and read the script before letting it run again.",
       patterns=[r"(?:iex|invoke-expression)\b.*(?:downloadstring|invoke-webrequest|\biwr\b|\birm\b|invoke-restmethod|\bcurl\b)",
                 r"(?:downloadstring|\biwr\b|\birm\b|invoke-webrequest|invoke-restmethod)[^;]*\|\s*(?:iex|invoke-expression)\b",
                 r"\bcurl\b[^|;]*\|\s*(?:sudo\s+)?(?:ba|z)?sh\b"], agents_only=False),
    _p("ps-hidden", "Hidden PowerShell window", "PowerShell", "command", "low",
       "PowerShell started with a hidden window. Common in installers, and in malware.",
       "Check the parent process.", patterns=[PS + r"\s-w(?:indowstyle)?\s+h(?:idden)?\b"], agents_only=False),
    _p("destructive-system", "System-destroying command", "Destructive", "command", "critical",
       "A command that can wipe disks, backups or boot settings.",
       "Stop the process if you did not start this, then check your backups.",
       patterns=[r"vssadmin(?:\.exe)?\s+delete\s+shadows", r"\bformat(?:\.com)?\s+[a-z]:(?:\s|$)", r"\bcipher(?:\.exe)?\s+/w",
                 r"wbadmin(?:\.exe)?\s+delete", r"\bbcdedit(?:\.exe)?\s+/(?:set|delete)", r"\bdiskpart(?:\.exe)?\b.*?/s",
                 r"\bClear-Disk\b", r"rm\s+-(?:rf|fr)\s+(?:/|~|/c/?|[a-z]:[\\/]?)[\"']?(?:\s|$)"], agents_only=False),
    _p("destructive-delete", "Forced delete", "Destructive", "command", "medium",
       "A recursive forced delete, or a command that discards version-control work.",
       "Confirm the target path. Restore from version control or backup if it was wrong.",
       patterns=[r"\brm\s+-(?:\w*r\w*f|\w*f\w*r)\w*\b", r"remove-item\b(?=.*-recurse)(?=.*-force)", r"\brmdir\s+/s\b",
                 r"\bdel\s+/[sfq]", r"git\s+reset\s+--hard", r"git\s+clean\s+-\w*f", r"git\s+push\b.*(?:--force\b|\s-f\b)",
                 r"\bdrop\s+(?:table|database)\b"], agents_only=False, low_for_others=True),
    _p("lolbin", "System tool used to fetch code", "Execution", "command", "high",
       "A trusted Windows tool was used in a way that downloads or runs remote code.",
       "Verify the address and the parent process.",
       patterns=[r"certutil(?:\.exe)?\b.*-urlcache", r"bitsadmin(?:\.exe)?\b.*/transfer", r"mshta(?:\.exe)?\"?\s+(?:https?:|javascript:|vbscript:)",
                 r"regsvr32(?:\.exe)?\b.*/i:https?", r"rundll32(?:\.exe)?\b.*javascript:"], agents_only=False),
    _p("suspicious-chain", "Office app started a shell", "Execution", "chain", "high",
       "A document or mail application started a scripting engine.",
       "Treat the open document as untrusted until you have checked it.",
       parents=["winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "onenote.exe", "acrord32.exe", "acrobat.exe"],
       children=["powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "bash.exe"]),
    _p("elevated-agent", "Program with administrator rights", "Privilege", "elevated", "high",
       "A program started with administrator rights. Windows does not always let Periscope see this.",
       "Confirm that you expected it.", low_for_others=True),
    _p("secret-in-args", "Secret in a command", "Secrets", "secret", "medium",
       "A command line contained something that looks like a credential. Periscope stored it masked.",
       "Use an environment variable or secret store, and rotate the credential if it was shared."),
    _p("sensitive-change", "Sensitive file changed", "Files", "sensitive", "high",
       "A file on your sensitive list, or one that usually holds secrets, was changed.",
       "Check whether you or a tool you trust made the change."),
    _p("acl-change", "Permissions or owner changed", "Files", "acl", "high",
       "The owner or access list of a sensitive path is different from its baseline.",
       "Compare the old and new permissions in the evidence."),
    _p("bulk-delete", "Bulk deletion", "Files", "bulk", "high",
       "Many files were deleted in a short time.", "Check the Recycle Bin and version control.",
       event="FILE_DELETE", count=50, seconds=10),
    _p("bulk-modify", "Mass modification", "Files", "bulk", "medium",
       "Many files were rewritten in a short time.", "Confirm that a build, sync or formatter explains it.",
       event="FILE_MODIFY", count=250, seconds=10),
    _p("bulk-rename", "Mass rename", "Files", "bulk", "high",
       "Many files were renamed in a short time, a pattern shared with ransomware.",
       "Check for unfamiliar file extensions.", event="FILE_RENAME", count=60, seconds=10),
    _p("net-deny", "Denied destination", "Network", "net_deny", "high",
       "A process connected to a destination on your deny list. The connection was observed, not blocked.",
       "Stop the process if this was unexpected.", deny=[]),
    _p("net-port", "Unusual network port", "Network", "net_port", "low",
       "A program connected to a public address on a port outside the expected list.",
       "Check the destination and what the program was doing.", ports=[22, 53, 80, 443, 853, 8080, 8443, 9418]),
    _p("net-inbound", "Inbound connection from the internet", "Network", "net_inbound", "medium",
       "A public address connected to a port that is open on this computer.",
       "Confirm the listening program should be reachable."),
    _p("agent-loop", "Agent repeating itself", "Agents", "loop", "medium",
       "An agent made the same tool call many times.", "Look at the session. It may be stuck.", count=6, seconds=180),
    _p("agent-runaway", "Runaway tool use", "Agents", "runaway", "medium",
       "An agent is making tool calls unusually fast.", "Check that the session is making progress.", count=80, seconds=60),
    _p("agent-failures", "Repeated tool failures", "Agents", "failures", "low",
       "Several tool calls in one session failed close together.", "Open the session to see what is failing.",
       count=6, seconds=300),
    _p("restart-loop", "Restart loop", "Stability", "restart", "low",
       "A program keeps ending with an error and starting again, or many of its commands fail close together.", "Check the program's own log.",
       count=8, seconds=60),
    _p("crash", "Process crashed", "Stability", "crash", "low",
       "A process ended with a Windows fault code.", "Check Windows Event Viewer for details."),
    _p("cpu-sustained", "Sustained high CPU", "Resources", "cpu", "low",
       "One process has used a large share of the whole CPU for a while.", "Check that the work is expected.",
       percent=50, seconds=60),
    _p("memory-pressure", "Memory almost full", "Resources", "memory", "medium",
       "System memory use is close to the limit.", "Close the largest processes.", percent=94, seconds=30),
    _p("anomaly", "Unusual resource use", "Resources", "anomaly", "low",
       "A process is far outside its own learned baseline.", "Compare with the baseline on the Behaviour screen.",
       z=8, min_samples=300),
]
BY_ID = {p["id"]: p for p in DEFAULTS}


class Policies:
    def __init__(self, store):
        self.store = store
        self.items: dict[str, dict] = {}
        have = {r["id"]: r for r in store.query("SELECT * FROM policies")}
        for p in DEFAULTS:
            # Version 1 was never edited, so it follows the built-in policy. Edited policies are kept as they are.
            if p["id"] not in have or have[p["id"]]["version"] == 1 and have[p["id"]]["body"] != p:
                self._save(p, 1)
            else:
                self.items[p["id"]] = {**p, **have[p["id"]]["body"], "version": have[p["id"]]["version"]}
        self._compiled: dict[tuple, list] = {}

    def _save(self, body: dict, version: int) -> dict:
        body = {k: v for k, v in body.items() if k != "version"}
        text = json.dumps(body)
        self.store.upsert("policies", "id", {"id": body["id"], "version": version, "body": text})
        self.store.write("INSERT OR REPLACE INTO policy_history VALUES(?,?,?,?)", (body["id"], version, time.time(), text))
        self.items[body["id"]] = {**body, "version": version}
        return self.items[body["id"]]

    def active(self, kind: str) -> list[dict]:
        return [p for p in list(self.items.values()) if p["enabled"] and p["kind"] == kind]

    def patterns(self, policy: dict) -> list[re.Pattern]:
        key = (policy["id"], policy["version"])
        if key not in self._compiled:
            self._compiled[key] = [re.compile(x, re.I | re.S) for x in policy["params"].get("patterns", [])]
        return self._compiled[key]

    @staticmethod
    def excepted(policy: dict, *texts) -> bool:
        blob = " ".join(t for t in texts if t).lower()
        return any(x.lower() in blob for x in policy["exceptions"])

    def update(self, pid: str, patch: dict) -> dict:
        cur = self.items[pid]
        new = json.loads(json.dumps(cur))
        for key, value in patch.items():
            if key == "enabled":
                if not isinstance(value, bool):
                    raise ValueError("enabled must be true or false")
            elif key == "severity":
                if value not in SEVERITIES:
                    raise ValueError("Unknown severity")
            elif key == "response":
                if value not in RESPONSES:
                    raise ValueError("Unknown response")
            elif key == "exceptions":
                if not isinstance(value, list) or not all(isinstance(v, str) and len(v.strip()) >= 2 for v in value):
                    raise ValueError("Each exception needs at least 2 characters")
                value = [v.strip() for v in value]
            elif key == "params":
                value = self._params(cur["params"], value)
            else:
                raise ValueError(f"{key} cannot be changed")
            new[key] = value
        return self._save(new, self._next(pid))

    @staticmethod
    def _params(current: dict, patch) -> dict:
        if not isinstance(patch, dict):
            raise ValueError("params must be an object")
        out = dict(current)
        for k, v in patch.items():
            if k not in current:
                raise ValueError(f"Unknown parameter: {k}")
            old = current[k]
            if isinstance(old, bool):
                ok = isinstance(v, bool)
            elif isinstance(old, (int, float)):
                ok = isinstance(v, (int, float)) and not isinstance(v, bool) and v > 0
            elif isinstance(old, list):
                ok = isinstance(v, list)
                if k == "ports":
                    ok = ok and all(isinstance(x, int) and 0 < x < 65536 for x in v)
                else:
                    ok = ok and all(isinstance(x, str) and x.strip() for x in v)
                if ok and k == "patterns":
                    for x in v:
                        try:
                            re.compile(x)
                        except re.error as e:
                            raise ValueError(f"Invalid pattern: {e}") from e
            else:
                ok = isinstance(v, type(old))
            if not ok:
                raise ValueError(f"Invalid value for {k}")
            out[k] = v
        return out

    def _next(self, pid: str) -> int:
        return (self.store.scalar("SELECT MAX(version) FROM policy_history WHERE id=?", (pid,)) or 0) + 1

    def history(self, pid: str) -> list[dict]:
        return self.store.query("SELECT version, ts, body FROM policy_history WHERE id=? ORDER BY version DESC", (pid,))

    def rollback(self, pid: str, version: int) -> dict:
        row = self.store.one("SELECT body FROM policy_history WHERE id=? AND version=?", (pid, version))
        if not row:
            raise KeyError(version)
        return self._save(row["body"], self._next(pid))
