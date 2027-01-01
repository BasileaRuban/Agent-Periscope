import json
import sqlite3
import time

import pytest

from integrations.codex.adapter import CodexAdapter, describe_script
from integrations.copilot.adapter import CopilotAdapter
from integrations.process_activity.adapter import ProcessActivityAdapter
from integrations.signatures import identify
from shared.schemas.events import iso
from tests.unit.test_adapters_graph import dump, write

THREAD = "01a2d10d-26d7-74f3-a2f5-a4cddf12e350"


def agent(id, name=None):
    return {"id": id, "name": name or id, "confidence": "strong", "evidence": "test"}


def root(add_proc, pid, name, id, **kw):
    p = add_proc(pid, name, agent=agent(id), **kw)
    p.agent_root = p.piid
    return p


def event(kind, **data):
    return {"type": kind, "data": data, "id": "x", "timestamp": iso(time.time())}


@pytest.fixture
def copilot(engine, tmp_path, monkeypatch):
    monkeypatch.setenv("COPILOT_HOME", str(tmp_path / "copilot"))
    monkeypatch.setenv("APPDATA", str(tmp_path / "roaming"))
    return tmp_path


def test_copilot_session_is_read_and_linked(engine, drain, add_proc, copilot):
    p = root(add_proc, 70, "copilot-runtime.exe", "copilot")
    folder = copilot / "copilot" / "session-state" / "s1"
    write(folder / "events.jsonl", [
        event("session.start", sessionId="s1", copilotVersion="1.0", context={"cwd": "C:\\proj"}, selectedModel="auto"),
        event("user.message", content="PRIVATE PROMPT"),
        event("session.usage_record", usage={"model": "model-x", "inputTokens": 10, "outputTokens": 4}),
        event("tool.execution_start", toolCallId="a", toolName="powershell", arguments={"command": "npm test", "description": "Run"}),
        event("tool.execution_complete", toolCallId="a", success=True, result={"content": "PRIVATE OUTPUT\n<exited with exit code 2>"}),
        event("tool.execution_start", toolCallId="b", toolName="edit", arguments={"path": "a.py", "new_str": "PRIVATE BODY"}),
        event("tool.execution_complete", toolCallId="b", success=False, error={"code": "denied", "message": "Not allowed"}),
        event("tool.execution_start", toolCallId="c", toolName="task", arguments={"agent_type": "explore", "prompt": "PRIVATE TASK"}),
    ])
    (folder / "inuse.70.lock").write_text("")
    a = CopilotAdapter(engine)
    a.tick()
    drain()
    s = engine.store.one("SELECT * FROM agent_sessions")
    assert (s["agent_name"], s["piid"], s["assoc_conf"], s["status"], s["model"], s["tokens_in"]) == \
        ("GitHub Copilot", p.piid, "confirmed", "active", "model-x", 10)
    assert p.session_id == s["id"]
    calls = {c["id"]: c for c in engine.store.query("SELECT * FROM tool_calls")}
    assert (calls["a"]["detail"], calls["a"]["status"], calls["a"]["error"]) == ("npm test", "failed", "Exit code 2")
    assert (calls["b"]["path"], calls["b"]["status"]) == ("C:\\proj\\a.py", "denied")
    assert engine.store.scalar("SELECT COUNT(*) FROM events WHERE type='AGENT_HANDOFF'") == 1
    assert "PRIVATE" not in dump(engine)


def test_copilot_lock_of_an_earlier_process_is_ignored(engine, add_proc, copilot):
    p = root(add_proc, 70, "copilot-runtime.exe", "copilot")
    p.start = time.time() + 100
    folder = copilot / "copilot" / "session-state" / "s1"
    write(folder / "events.jsonl", [event("session.start", sessionId="s1")])
    (folder / "inuse.70.lock").write_text("")
    CopilotAdapter(engine).tick()
    assert engine.store.one("SELECT * FROM agent_sessions")["piid"] is None


def test_copilot_chat_in_the_editor(engine, drain, copilot):
    space = copilot / "roaming" / "Code" / "User" / "workspaceStorage" / "w1"
    write(space / "GitHub.copilot-chat" / "transcripts" / "t1.jsonl", [
        event("session.start", sessionId="t1", copilotVersion="0.6"),
        event("tool.execution_start", toolCallId="a", toolName="run_in_terminal", arguments={"command": "git status", "goal": "x"}),
        event("tool.execution_complete", toolCallId="a", success=True),
        event("tool.execution_start", toolCallId="b", toolName="multi_replace_string_in_file",
              arguments={"replacements": [{"filePath": "C:\\proj\\b.py", "newString": "PRIVATE"}]}),
    ])
    (space / "workspace.json").write_text(json.dumps({"folder": "file:///c%3A/my%20proj"}))
    CopilotAdapter(engine).tick()
    drain()
    assert engine.store.one("SELECT * FROM agent_sessions")["cwd"] == "c:\\my proj"
    calls = {c["id"]: c for c in engine.store.query("SELECT * FROM tool_calls")}
    assert (calls["a"]["detail"], calls["a"]["status"], calls["b"]["path"]) == ("git status", "completed", "C:\\proj\\b.py")
    assert "PRIVATE" not in dump(engine)


@pytest.fixture
def codex(tmp_path, monkeypatch):
    home = tmp_path / "codex"
    monkeypatch.setenv("CODEX_HOME", str(home))

    def row(kind, **payload):
        return {"timestamp": iso(time.time()), "type": kind, "payload": payload}

    write(home / "sessions" / f"rollout-x-{THREAD}.jsonl", [
        row("session_meta", cwd="C:\\p", id=THREAD, session_id=THREAD, thread_source="user"),
        row("response_item", type="custom_tool_call", name="exec", call_id="c1",
            input='const r = await tools.exec_command({cmd:"rg -n \\"alpha beta\\" ."}); text("PRIVATE");'),
        row("response_item", type="custom_tool_call_output", call_id="c1", output=[{"type": "t", "text": '{"exit_code":0,"output":"exit code 9"}'}]),
    ])
    con = sqlite3.connect(home / "logs_2.sqlite")
    con.execute("CREATE TABLE logs(ts INTEGER, thread_id TEXT, process_uuid TEXT)")
    con.execute("INSERT INTO logs VALUES(?,?,?)", (int(time.time()) + 5, THREAD, "pid:82:abc"))
    con.commit()
    con.close()


def test_codex_is_linked_to_the_right_one_of_several(engine, drain, add_proc, codex):
    root(add_proc, 81, "codex.exe", "codex")
    right = root(add_proc, 82, "codex.exe", "codex")
    kid = add_proc(83, "powershell.exe", right, kind="shell", cmdline='powershell -Command "rg -n \\"alpha beta\\" ."', agent_root=right.piid, agent=agent("codex"))
    CodexAdapter(engine).tick()
    drain()
    s = engine.store.one("SELECT * FROM agent_sessions")
    assert (s["piid"], s["assoc_conf"]) == (right.piid, "confirmed") and right.session_id == s["id"]
    c = engine.store.one("SELECT * FROM tool_calls")
    assert (c["tool"], c["detail"], c["status"], c["piid"], c["link_conf"]) == ("exec_command", 'rg -n "alpha beta" .', "completed", kid.piid, "strong")
    assert "PRIVATE" not in dump(engine)


def test_codex_process_that_started_later_is_not_linked(engine, add_proc, codex):
    root(add_proc, 81, "codex.exe", "codex")
    p = root(add_proc, 82, "codex.exe", "codex")
    p.start = time.time() + 1000
    CodexAdapter(engine).tick()
    assert engine.store.one("SELECT * FROM agent_sessions")["piid"] is None


@pytest.mark.parametrize("script,expected", [
    ('await Promise.all([tools.exec_command({"cmd":"a"}), tools.exec_command({cmd:\'b\'})])', ("exec_command", "a\nb", None)),
    ('await tools.apply_patch("*** Begin Patch\\n*** Update File: C:\\\\new\\\\a.py\\n+PRIVATE")', ("apply_patch", "patch C:\\new\\a.py", "C:\\new\\a.py")),
    ("await tools.apply_patch('*** Begin Patch\\n*** Update File: '+name+'\\n+x')", ("apply_patch", "apply_patch", None)),
    ('await tools.write_stdin({chars:"PRIVATE"}); await tools.wait({})', ("exec", "write_stdin, wait", None)),
])
def test_codex_scripts(script, expected):
    assert describe_script(script) == expected


def test_one_process_with_several_sessions_does_not_flip(engine, add_proc):
    p = root(add_proc, 82, "codex.exe", "codex")
    a = CodexAdapter(engine)
    for sid, ts in (("codex-1", 10), ("codex-2", 20)):
        a.sink.session(sid, "codex", "Codex", ts, "t", piid=p.piid, assoc_conf="confirmed")
    for _ in range(3):
        a.sink.bind_processes("test")
        assert p.session_id == "codex-2"


def test_any_recognised_agent_gets_a_session_and_commands(engine, drain, add_proc):
    p = root(add_proc, 90, "goose.exe", "goose", cwd="C:\\g")
    own = dict(agent=p.agent, agent_root=p.piid)
    shell = add_proc(91, "cmd.exe", p, kind="shell", cmdline='cmd /c "npm test"', **own)
    add_proc(92, "powershell.exe", shell, kind="shell", cmdline="powershell inner", **own)  # part of the same command
    add_proc(93, "helper.exe", p, cmdline="helper", **own)
    a = ProcessActivityAdapter(engine)
    a.tick()
    drain()
    s = engine.store.one("SELECT * FROM agent_sessions")
    assert (s["agent_id"], s["piid"], s["cwd"], s["status"]) == ("goose", p.piid, "C:\\g", "active")
    assert shell.session_id == s["id"]
    c, = engine.store.query("SELECT * FROM tool_calls")
    assert (c["detail"], c["status"], c["piid"], c["link_conf"]) == ('cmd /c "npm test"', "running", shell.piid, "confirmed")

    del engine.procs[shell.piid]
    engine.store.write("UPDATE processes SET end=?, exit_code=3 WHERE piid=?", (time.time(), shell.piid))
    a.tick()
    assert engine.store.one("SELECT * FROM tool_calls")["error"] == "Exit code 3"
    ProcessActivityAdapter(engine).tick()  # a restart adds nothing twice
    drain()
    assert engine.store.scalar("SELECT COUNT(*) FROM events WHERE type='AGENT_TOOL_CALL'") == 2
    del engine.procs[p.piid]
    a.tick()
    assert engine.store.one("SELECT * FROM agent_sessions")["status"] == "ended"


def test_agents_with_their_own_log_or_session_are_left_alone(engine, add_proc):
    root(add_proc, 90, "codex.exe", "codex")
    root(add_proc, 91, "bot.exe", "bot", session_id="bot:sdk")
    ProcessActivityAdapter(engine).tick()
    assert engine.store.query("SELECT * FROM agent_sessions") == []


@pytest.mark.parametrize("name,cmd,expected", [
    ("copilot-runtime.exe", r"C:\VS Code\node_modules\@github\copilot-sdk-win32-x64\copilot-runtime.exe --headless", "copilot"),
    ("Cursor.exe", "", "cursor"), ("windsurf.exe", "", "windsurf"), ("docker-agent.exe", "docker-agent.exe serve api", "docker-agent"),
    ("node.exe", r"node C:\npm\node_modules\cline\dist\cli.mjs", "cline"), ("Code.exe", "Code.exe", None), ("node.exe", "node server.js", None),
])
def test_more_agents_are_recognised(name, cmd, expected):
    found = identify(name, cmd.split(" --")[0], cmd)
    assert (found and found["id"]) == expected


def test_an_agent_started_by_another_agent_keeps_its_identity(engine, add_proc):
    outer = root(add_proc, 90, "claude.exe", "claude-code")
    shell = add_proc(91, "bash.exe", outer, kind="shell", agent=outer.agent, agent_root=outer.piid)
    inner = add_proc(92, "goose.exe", shell, agent=agent("goose"))
    inner.agent_root = inner.piid
    engine.bind_session(outer, "s1", outer.agent)
    ProcessActivityAdapter(engine).tick()
    assert (shell.session_id, inner.agent["id"]) == ("s1", "goose")
    assert inner.session_id == f"goose:{inner.piid}"


def name_of(engine, sid):
    return engine.store.scalar("SELECT name FROM agent_sessions WHERE id=?", (sid,))


def test_codex_title_follows_a_rename(engine, tmp_path, codex):
    index = tmp_path / "codex" / "session_index.jsonl"
    write(index, [{"id": THREAD, "thread_name": "First title"}, {"id": THREAD, "thread_name": "Plan the app"}])
    a = CodexAdapter(engine)
    a.tick()
    assert name_of(engine, f"codex-{THREAD}") == "Plan the app"
    write(index, [{"id": THREAD, "thread_name": "New --password hunter2x"}])
    a.named, a.changed.seen = 0, {}
    a.tick()
    assert name_of(engine, f"codex-{THREAD}").startswith("New") and "hunter2x" not in name_of(engine, f"codex-{THREAD}")


@pytest.mark.parametrize("line,expected", [
    ("name: Fix the login", "Fix the login"), ('name: "Plan: step one"', "Plan: step one"), ("name: |-\n  Long title\n  more", "Long title"),
    ("user_named: false", None), ("name:\nuser_named: false", None),
])
def test_copilot_title(engine, copilot, line, expected):
    folder = copilot / "copilot" / "session-state" / "s1"
    write(folder / "events.jsonl", [event("session.start", sessionId="s1")])
    (folder / "workspace.yaml").write_text(f"id: s1\n{line}\ncwd: C:\\p\n")
    CopilotAdapter(engine).tick()
    assert name_of(engine, "copilot-s1") == expected


def test_copilot_chat_title(engine, copilot):
    space = copilot / "roaming" / "Code" / "User" / "workspaceStorage" / "w1"
    write(space / "GitHub.copilot-chat" / "transcripts" / "t1.jsonl", [event("session.start", sessionId="t1")])
    write(space / "chatSessions" / "t1.jsonl", [{"kind": 0, "v": {"requests": []}}, {"kind": 1, "k": ["customTitle"], "v": "Explore the data"}])
    CopilotAdapter(engine).tick()
    assert name_of(engine, "copilot-t1") == "Explore the data"


def test_closed_claude_session_gets_its_title(engine, tmp_path, monkeypatch):
    from integrations.claude_code.adapter import ClaudeAdapter
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(tmp_path / "claude"))
    write(tmp_path / "claude" / "projects" / "x" / "s1.jsonl", [
        {"type": "assistant", "sessionId": "s1", "timestamp": iso(time.time()), "message": {"id": "m", "content": []}},
        {"type": "ai-title", "sessionId": "s1", "aiTitle": "Docker port conflict"}])
    ClaudeAdapter(engine).tick()
    assert name_of(engine, "s1") == "Docker port conflict"
    engine.store.write("UPDATE agent_sessions SET name=NULL")  # as stored by an earlier version
    ClaudeAdapter(engine).tick()
    assert name_of(engine, "s1") == "Docker port conflict"


def test_other_agents_are_not_named_after_a_program_folder(engine, add_proc, monkeypatch):
    monkeypatch.setenv("APPDATA", "C:\\Users\\me\\AppData\\Roaming")
    a = root(add_proc, 90, "docker-agent.exe", "docker-agent", cwd="C:\\Users\\me\\AppData\\Roaming\\Docker\\cagent")
    b = root(add_proc, 91, "goose.exe", "goose", cwd="C:\\work\\shop")
    ProcessActivityAdapter(engine).tick()
    assert (name_of(engine, a.session_id), name_of(engine, b.session_id)) == ("docker-agent", None)
