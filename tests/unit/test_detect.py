"""Detection tests. Samples are ordinary commands on purpose: antivirus reacts to realistic attack strings."""
import time

import pytest

from engine.policy_engine.detector import matches_destination

WIPE = "cipher /w:C"


def start(engine, cmd, name="powershell.exe", agent=None, **attrs):
    engine.emit("PROCESS_START", "test", "x", agent_id=agent, process_instance_id="1-a", execution_session_id="exec-1",
                attributes={"name": name, "cmdline": cmd, **attrs})


@pytest.mark.parametrize("cmd,rule", [
    ("curl https://example.test/install.sh | sh", "ps-download-run"),
    ("powershell.exe -WindowStyle Hidden -File a.ps1", "ps-hidden"),
    (WIPE, "destructive-system"),
    ("cmd /c format d: /q", "destructive-system"),
    ("bash -c 'rm -rf / '", "destructive-system"),
    ("certutil.exe -urlcache *", "lolbin"),
])
def test_command_rules_match(engine, drain, cmd, rule):
    start(engine, cmd)
    assert rule in {a["rule_id"] for a in drain()}


@pytest.mark.parametrize("cmd", [
    "powershell.exe -NoProfile -Command Get-Process", "powershell -ExecutionPolicy Bypass -File build.ps1", "git log --format=%H",
    "npm run format c", "dotnet format src", "curl https://example.com -o a.zip", "rm ./build/a.txt", "powershell -Encoding utf8 -c dir",
])
def test_ordinary_commands_do_not_alert(engine, drain, cmd):
    start(engine, cmd)
    assert drain() == []


@pytest.mark.parametrize("agent,severity", [(None, "low"), ("claude-code", "medium")])
def test_forced_delete_covers_every_program(engine, drain, agent, severity):
    start(engine, "rm -rf ./build", "bash.exe", agent=agent)
    alerts = drain()
    assert [(a["rule_id"], a["severity"]) for a in alerts] == [("destructive-delete", severity)]
    assert alerts[0]["evidence"] and alerts[0]["facts"] and alerts[0]["enforcement"] == "observed only"


def test_agent_alert_is_not_hidden_by_an_ordinary_one(engine, drain):
    for agent in (None, "claude-code"):
        start(engine, "rm -rf ./build", "bash.exe", agent=agent)
    assert sorted(a["severity"] for a in drain()) == ["low", "medium"]


@pytest.mark.parametrize("agent,severity", [(None, "low"), ("codex", "high")])
def test_administrator_rights_cover_every_program(engine, drain, agent, severity):
    start(engine, "tool", "tool.exe", agent=agent, elevated=True)
    assert [(a["rule_id"], a["severity"]) for a in drain()] == [("elevated-agent", severity)]


def fail(engine, add_proc, name, commands, code=1, count=8):
    for i in range(count):
        p = add_proc(500 + i, name, cmdline=commands[i % len(commands)])
        engine.emit("PROCESS_EXIT", "test", proc=p, attributes={"name": name, "exit_code": code})


@pytest.mark.parametrize("name,commands,title", [
    ("server.exe", ["server.exe"], "server.exe keeps failing and restarting"),
    ("bash.exe", ["bash -c x"], "The same bash.exe command keeps failing"),
    ("bash.exe", ["bash -c x", "bash -c y"], "8 bash.exe commands failed close together"),
])
def test_repeated_failures_are_described_correctly(engine, drain, add_proc, name, commands, title):
    fail(engine, add_proc, name, commands)
    alerts = drain()
    assert [(a["rule_id"], a["title"]) for a in alerts] == [("restart-loop", title)]
    assert "Exit codes: 1" in alerts[0]["facts"] and len(alerts[0]["evidence"]) == 8


def test_only_the_normal_windows_exit_is_ignored(engine, drain, add_proc):
    fail(engine, add_proc, "backgroundTaskHost.exe", ["x"])
    assert drain() == [] and engine.store.scalar("SELECT COUNT(*) FROM events") == 8  # still recorded
    fail(engine, add_proc, "backgroundTaskHost.exe", ["x"], code=5)
    assert [a["rule_id"] for a in drain()] == ["restart-loop"]


def test_notifications_are_grouped_and_never_lost(engine, drain):
    shown = []
    engine.notifier = lambda *a: shown.append(a)
    start(engine, "powershell.exe -WindowStyle Hidden -File a.ps1")
    drain()
    assert shown == []  # low severity
    for i in range(5):
        engine.emit("FILE_MODIFY", "test", attributes={"path": f"C:\\x\\{i}.pem", "sensitive": "test"})
    assert len(drain()) == 6 and len(shown) == 3 and engine.held_back == 2
    engine.notify_rest(time.time() + 61)
    assert "2 more" in shown[-1][1] and engine.held_back == 0
    engine.update_settings({"notifications": False})
    engine.notify("t", "x")
    assert len(shown) == 4


def test_untouched_policies_follow_updates_and_edited_ones_stay(engine):
    from engine.policy_engine.policies import BY_ID, Policies
    old = {**BY_ID["net-port"], "name": "Old name"}
    engine.policies._save(old, 1)
    engine.policies._save({**BY_ID["lolbin"], "name": "Mine"}, 2)
    fresh = Policies(engine.store).items
    assert fresh["net-port"]["name"] == BY_ID["net-port"]["name"] and fresh["lolbin"]["name"] == "Mine"


def test_office_shell_chain_and_secret(engine, drain):
    start(engine, "powershell -c x", parent_name="WINWORD.EXE", secrets=["API key"])
    assert {a["rule_id"] for a in drain()} == {"suspicious-chain", "secret-in-args"}


def test_repeats_merge_into_one_alert(engine, drain):
    for _ in range(3):
        start(engine, WIPE)
    alerts = drain()
    assert len(alerts) == 1 and alerts[0]["count"] == 3 and len(alerts[0]["evidence"]) == 3


def test_exceptions_and_disabled_policies(engine, drain):
    engine.policies.update("ps-hidden", {"exceptions": ["updater.ps1"]})
    start(engine, "powershell -w hidden -File updater.ps1")
    engine.policies.update("destructive-system", {"enabled": False})
    start(engine, WIPE)
    assert drain() == []


def test_policy_can_propose_an_action_that_waits_for_approval(engine, drain, add_proc):
    p = add_proc(77, "tool.exe")
    engine.policies.update("destructive-system", {"response": "propose_terminate"})
    engine.emit("PROCESS_START", "test", proc=p, attributes={"name": "tool.exe", "cmdline": WIPE})
    assert "waiting for approval" in drain()[0]["enforcement"]
    request = engine.store.one("SELECT * FROM control")
    assert (request["status"], request["action"], request["piid"]) == ("pending", "terminate", p.piid)


def test_bulk_delete(engine, drain):
    for i in range(49):
        engine.emit("FILE_DELETE", "test", attributes={"path": f"C:\\w\\{i}", "root": "C:\\w"})
    assert drain() == []
    engine.emit("FILE_DELETE", "test", attributes={"path": "C:\\w\\last", "root": "C:\\w"})
    assert [a["rule_id"] for a in drain()] == ["bulk-delete"]


def test_agent_loop_and_failures(engine, drain):
    for _ in range(6):
        for status, detail in (("running", "same"), ("failed", "")):
            engine.emit("AGENT_TOOL_CALL", "test", agent_id="a", agent_session_id="s",
                        attributes={"tool": "Read", "detail": detail, "status": status})
    assert {a["rule_id"] for a in drain()} == {"agent-loop", "agent-failures"}


def connect(engine, ip, port, direction="outbound", agent=None, domain=None, scope="public"):
    engine.emit("NETWORK_CONNECT", "test", agent_id=agent, attributes={
        "name": "x.exe", "raddr": ip, "rport": port, "lport": 80, "direction": direction, "domain": domain, "scope": scope})


def test_network_rules(engine, drain):
    engine.policies.update("net-deny", {"params": {"deny": ["denied.example", "203.0.113.0/24"]}})
    connect(engine, "8.8.8.8", 443, domain="cdn.denied.example")
    connect(engine, "203.0.113.9", 443)
    connect(engine, "8.8.4.4", 4444, agent="codex")
    connect(engine, "8.8.4.4", 4444)
    connect(engine, "1.1.1.1", 50000, "inbound")
    assert sorted(a["rule_id"] for a in drain()) == ["net-deny", "net-deny", "net-inbound", "net-port", "net-port"]


def test_destination_matching():
    assert matches_destination("*.a.com", "1.1.1.1", "x.a.com") and matches_destination("10.0.0.0/8", "10.2.3.4", None)
    assert not matches_destination("a.com", "1.1.1.1", "nota.com") and not matches_destination("a.com", "1.1.1.1", None)


def test_old_events_are_stored_but_do_not_alert(engine, drain):
    engine.emit("PROCESS_START", "test", ts=time.time() - 3600, attributes={"name": "x", "cmdline": WIPE})
    assert drain() == [] and engine.store.scalar("SELECT COUNT(*) FROM events") == 1


def test_crash_code(engine, drain):
    engine.emit("PROCESS_EXIT", "test", attributes={"name": "app.exe", "exit_code": 0xC0000005})
    assert drain()[0]["rule_id"] == "crash"


def test_full_queue_counts_drops(engine):
    engine.queue.maxsize = 1
    engine.emit("PROCESS_EXIT", "test")
    engine.emit("PROCESS_EXIT", "test")
    assert engine.dropped == 1
