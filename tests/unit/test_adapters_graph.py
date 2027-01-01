import json
import time

import pytest

from engine.analytics import summary
from engine.execution_graph import graph
from integrations.agent_sdk.ingest import IngestAdapter
from integrations.claude_code.adapter import ClaudeAdapter
from integrations.codex.adapter import CodexAdapter
from shared.api_contracts.ingest import IngestEvent
from shared.schemas.events import iso


def write(path, rows):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a", encoding="utf8") as f:
        f.writelines(json.dumps(r) + "\n" for r in rows)


def dump(engine):
    tables = [r["name"] for r in engine.store.query("SELECT name FROM sqlite_master WHERE type='table'")]
    return "\n".join(str(engine.store.query(f'SELECT * FROM "{t}"')) for t in tables)


@pytest.fixture
def claude(engine, tmp_path, monkeypatch):
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(tmp_path / "claude"))
    return ClaudeAdapter(engine), tmp_path / "claude"


def entry(kind, content, sid="s1", usage=None, mid="m1", **kw):
    msg = {"role": kind, "content": content, "id": mid, "model": "claude-test"}
    if usage:
        msg["usage"] = usage
    return {"type": kind, "sessionId": sid, "timestamp": iso(time.time()), "cwd": "C:\\proj", "message": msg, **kw}


def use(id, name, **data):
    return [{"type": "tool_use", "id": id, "name": name, "input": data}]


def result(id, text, error=False):
    return [{"type": "tool_result", "tool_use_id": id, "content": text, "is_error": error}]


def test_claude_session_tools_and_privacy(engine, drain, add_proc, claude):
    adapter, home = claude
    p = add_proc(500, "claude.exe")
    child = add_proc(501, "bash.exe", p, kind="shell", cmdline="bash -c 'npm run build:all'")
    (home / "sessions").mkdir(parents=True)
    (home / "sessions" / "500.json").write_text(json.dumps(
        {"pid": 500, "sessionId": "s1", "procStart": str(p.ctime), "status": "busy", "cwd": "C:\\proj"}))
    usage = {"input_tokens": 10, "output_tokens": 5}
    write(home / "projects" / "x" / "s1.jsonl", [
        entry("user", "PRIVATE PROMPT"),
        entry("assistant", use("t1", "Bash", command="npm run build:all"), usage=usage),
        entry("assistant", use("t2", "Write", file_path="C:\\proj\\a.py", content="PRIVATE BODY"), usage=usage),
        entry("user", result("t1", "PRIVATE OUTPUT")),
        entry("user", result("t2", "The user doesn't want to proceed with this", True)),
        entry("assistant", use("t3", "Agent", subagent_type="Explore", prompt="PRIVATE TASK"), mid="m2"),
    ])
    adapter.tick()
    drain()
    s = engine.store.one("SELECT * FROM agent_sessions WHERE id='s1'")
    assert (s["piid"], s["assoc_conf"], s["status"], s["tokens_in"]) == (p.piid, "confirmed", "active", 10)
    calls = {c["id"]: c for c in engine.store.query("SELECT * FROM tool_calls")}
    assert calls["t1"]["status"] == "completed" and calls["t2"]["status"] == "denied"
    assert (calls["t1"]["piid"], calls["t1"]["link_conf"]) == (child.piid, "strong")
    assert engine.procs[child.piid].session_id == "s1"
    assert engine.store.scalar("SELECT COUNT(*) FROM events WHERE type='AGENT_HANDOFF'") == 1
    assert "PRIVATE" not in dump(engine)

    before = engine.store.scalar("SELECT COUNT(*) FROM events")
    ClaudeAdapter(engine).tick()  # A restart must not count anything twice
    drain()
    assert engine.store.scalar("SELECT COUNT(*) FROM events") == before
    assert engine.store.scalar("SELECT tokens_in FROM agent_sessions") == 10


def test_reused_pid_is_not_linked(engine, add_proc, claude):
    adapter, home = claude
    add_proc(500, "claude.exe")
    (home / "sessions").mkdir(parents=True)
    (home / "sessions" / "500.json").write_text(json.dumps({"pid": 500, "sessionId": "s1", "procStart": "999"}))
    adapter.tick()
    assert engine.store.query("SELECT * FROM agent_sessions") == []


def test_partial_line_waits_for_the_rest(engine, claude):
    adapter, home = claude
    f = home / "projects" / "x" / "s.jsonl"
    f.parent.mkdir(parents=True)
    line = json.dumps(entry("assistant", use("t9", "Read")))
    f.write_text(line[:40])
    adapter.tick()
    with open(f, "a") as fh:
        fh.write(line[40:] + "\n")
    adapter.tick()
    assert engine.store.scalar("SELECT COUNT(*) FROM tool_calls") == 1


def test_codex_log(engine, drain, tmp_path, monkeypatch):
    monkeypatch.setenv("CODEX_HOME", str(tmp_path / "codex"))

    def row(kind, **payload):
        return {"timestamp": iso(time.time()), "type": kind, "payload": payload}

    write(tmp_path / "codex" / "sessions" / "2026" / ("rollout-" + "a" * 36 + ".jsonl"), [
        row("session_meta", cwd="C:\\p", cli_version="1.2"),
        row("turn_context", model="gpt-x"),
        row("response_item", type="function_call", name="shell", arguments='{"command":["git","status"]}', call_id="c1"),
        row("response_item", type="function_call_output", call_id="c1", output="Exit code: 2\nboom"),
        row("response_item", type="custom_tool_call", name="apply_patch", call_id="c2",
            input="*** Begin Patch\n*** Update File: a.py\n+PRIVATE"),
        row("event_msg", type="token_count", info={"total_token_usage": {"input_tokens": 7, "output_tokens": 3}}),
    ])
    CodexAdapter(engine).tick()
    drain()
    calls = {c["id"]: c for c in engine.store.query("SELECT * FROM tool_calls")}
    assert (calls["c1"]["detail"], calls["c1"]["status"]) == ("git status", "failed")
    assert calls["c2"]["path"].endswith("a.py")
    assert engine.store.one("SELECT * FROM agent_sessions")["model"] == "gpt-x"
    assert "PRIVATE" not in dump(engine)


def test_file_change_is_attributed_when_the_log_arrives_later(engine, drain):
    a = IngestAdapter(engine)
    s = a.sink.session("s1", "claude-code", "Claude Code", time.time(), "test")
    engine.emit("FILE_MODIFY", "test", attributes={"path": "C:\\proj\\a.py"})
    drain()
    a.sink.tool_start(s, "t1", "Edit", "", "C:\\proj\\A.py", time.time(), "test")
    row = engine.store.one("SELECT * FROM events WHERE type='FILE_MODIFY'")
    assert (row["session_id"], row["confidence"]) == ("s1", "strong")


def test_graph_and_summary(engine, drain, add_proc):
    root = add_proc(10, "bot.exe")
    kid = add_proc(11, "cmd.exe", root)
    a = IngestAdapter(engine)
    common = dict(agent="My Bot", session_id="1")
    a.handle(IngestEvent(event_type="AGENT_SESSION_START", pid=10, **common))
    for n in range(3):
        a.handle(IngestEvent(event_type="AGENT_TOOL_CALL", tool="search", call_id=str(n), status="completed", **common))
    now = time.time()
    engine.store.upsert("connections", "id", dict(id="c", piid=kid.piid, pid=11, name="cmd.exe", raddr="1.2.3.4", rport=443,
                                                 direction="outbound", scope="public", first=now, last=now, session_id="my-bot:1"))
    drain()
    g = graph.build(engine.store, "my-bot:1", 60)
    kinds = [n["kind"] for n in g["nodes"]]
    assert kinds.count("tool") == 3 and kinds.count("process") == 2 and "network" in kinds
    ids = {n["id"] for n in g["nodes"]}
    assert all(e["from"] in ids and e["to"] in ids and e["source"] and e["confidence"] for e in g["edges"])
    assert graph.build(engine.store, "nope", 60) is None
    # The root's parent was never seen, and the graph says so instead of guessing.
    assert any(n["kind"] == "unknown" for n in graph.build(engine.store, kid.piid, 60)["nodes"])
    facts = " ".join(summary.summarise(engine.store, "my-bot:1")["facts"])
    assert "3 tool calls" in facts and "1.2.3.4" in facts
