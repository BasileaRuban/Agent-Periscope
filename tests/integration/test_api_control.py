import json
import subprocess
import sys
import time

import psutil
import pytest
from fastapi.testclient import TestClient

from apps.backend.app import create_app
from native import system_api
from native.collectors.process.collector import ProcessCollector

H = {"X-Periscope-Token": "tok"}
READS = [
    "system", "system/health", "settings", "resources", "processes", "commands?q=a%25&agent=true", "agents", "agent-sessions",
    "execution-sessions", "events?q=x&types=FILE_*", "files?kind=CREATE&sensitive=true", "network?q=a&open=true", "alerts?status=open",
    "behaviour", "models", "policies", "policies/lolbin/history", "approvals", "audit", "events/export?format=csv",
]


@pytest.fixture
def client(engine):
    return TestClient(create_app(engine, "tok"), base_url="http://127.0.0.1:7717", headers=H)


def test_only_local_hosts_and_token(client):
    assert client.get("/api/v1/system").status_code == 200
    for host in ("evil.com", "127.0.0.1.evil.com", ""):
        assert client.get("/api/v1/system", headers={"Host": host}).status_code == 403
    assert client.patch("/api/v1/settings", json={"mode": "control"}, headers={"X-Periscope-Token": "wrong"}).status_code == 401
    assert client.patch("/api/v1/settings", json={"mode": "control"}, headers=H).json()["mode"] == "control"
    assert "default-src 'self'" in client.get("/").headers["content-security-policy"]


def test_shutdown_needs_the_token(engine):
    app = create_app(engine, "tok")
    stopped = []
    app.state.stop = lambda: stopped.append(1)
    client = TestClient(app, base_url="http://127.0.0.1:7717")
    assert client.post("/api/v1/shutdown").status_code == 401 and not stopped
    assert client.post("/api/v1/shutdown", headers=H).status_code == 200 and stopped


def test_nothing_can_be_read_without_the_key(client):
    for path in [r for r in READS if r != "models"] + ["events/export?format=json", "openapi.json"]:
        for key in ("", "wrong"):
            assert client.get("/api/v1/" + path, headers={"X-Periscope-Token": key}).status_code == 401, path
    page = client.get("/", headers={"X-Periscope-Token": ""})
    assert page.status_code == 200 and "tok\"" not in page.text


def test_encryption_settings(engine, tmp_path):
    from apps.backend.vault import Vault
    (tmp_path / "v").mkdir()
    vault = Vault(tmp_path / "v")
    vault.unlock(None, print)
    c = TestClient(create_app(engine, "tok", vault), base_url="http://127.0.0.1:7717", headers=H)

    def post(path, **body):
        return c.post("/api/v1/encryption" + path, json=body)
    assert c.get("/api/v1/encryption").json()["recovery"] is False
    assert c.get("/api/v1/encryption", headers={"X-Periscope-Token": ""}).status_code == 401
    assert post("/password", new="long enough one").status_code == 400
    code = post("/recovery").json()["recovery_key"]
    assert post("/password", new="long enough one").json()["password"] is True
    assert post("/password/remove", current="wrong").status_code == 403
    assert post("/password/remove", current="long enough one").json()["password"] is False
    kept = json.dumps(engine.store.query("SELECT * FROM audit"))
    assert "refused" in kept and code not in kept and "long enough" not in kept


def test_large_or_unsized_requests_are_refused(client):
    assert client.post("/v1/traces", content=b"x" * 8_000_001, headers={"Content-Type": "application/json"}).status_code == 413
    assert client.post("/v1/traces", content=iter([b"{}"]), headers={"Content-Type": "application/json"}).status_code == 413


def test_websocket_rejects_other_origins(client):
    def connect(origin, key="tok"):
        return client.websocket_connect("/api/v1/stream", subprotocols=["periscope", key], headers={"Origin": origin, "Host": "127.0.0.1:7717"})

    with pytest.raises(Exception):
        with connect("http://127.0.0.1:7717", "wrong") as ws:
            ws.receive_text()

    with pytest.raises(Exception):
        with connect("http://evil.com") as ws:
            ws.receive_text()
    with connect("http://127.0.0.1:7717"):
        pass


@pytest.mark.parametrize("url", READS)
def test_every_read_endpoint(client, url):
    assert client.get("/api/v1/" + url).status_code == 200


@pytest.mark.parametrize("path,body", [
    ("settings", {"mode": "x"}), ("settings", {"nope": 1}), ("settings", {"process_interval": 0}),
    ("policies/lolbin", {"params": {"patterns": ["("]}}), ("policies/lolbin", {"id": "x"}),
])
def test_bad_input_is_refused(client, path, body):
    assert client.patch("/api/v1/" + path, json=body, headers=H).status_code == 400


def test_missing_records(client):
    assert client.get("/api/v1/processes/nope").status_code == 404
    assert client.patch("/api/v1/policies/nope", json={"enabled": True}, headers=H).status_code == 404


def test_policy_versions_and_rollback(client):
    assert client.patch("/api/v1/policies/lolbin", json={"severity": "low"}, headers=H).json()["version"] == 2
    out = client.post("/api/v1/policies/lolbin/rollback/1", headers=H).json()
    assert out["severity"] == "high" and out["version"] == 3


def test_ingest_and_otel(client, engine, drain):
    event = {"event_type": "AGENT_TOOL_CALL", "agent": "bot", "session_id": "1", "tool": "x", "detail": "--password hunter2x",
             "status": "failed"}
    assert client.post("/api/v1/events", json=event, headers=H).status_code == 202

    def attr(k, v):
        return {"key": k, "value": {"stringValue": v}}

    span = {"traceId": "t", "spanId": "s", "startTimeUnixNano": str(time.time_ns()), "endTimeUnixNano": str(time.time_ns()),
            "attributes": [attr("gen_ai.operation.name", "execute_tool"), attr("gen_ai.tool.name", "lookup"),
                           attr("gen_ai.agent.name", "otel-bot")]}
    assert client.post("/v1/traces", json={"resourceSpans": [{"scopeSpans": [{"spans": [span]}]}]}, headers=H).status_code == 200
    assert client.post("/v1/traces", content=b"x", headers={**H, "Content-Type": "application/x-protobuf"}).status_code == 415
    drain()
    rows = engine.store.query("SELECT tool, status, detail FROM tool_calls ORDER BY tool")
    assert [(r["tool"], r["status"]) for r in rows] == [("lookup", "completed"), ("x", "failed")]
    assert "hunter2x" not in rows[1]["detail"]


def test_csv_export_neutralises_formulas(client, engine, drain):
    engine.emit("PROCESS_START", "test", "=1+1")
    drain()
    assert "'=1+1" in client.get("/api/v1/events/export?format=csv").text


@pytest.fixture
def victim(engine):
    """A real, harmless process that belongs to this test."""
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    collector = ProcessCollector(engine)
    collector.tick()
    yield child, collector
    child.kill()
    child.wait()


def ask(client, piid, action="terminate", **kw):
    return client.post("/api/v1/control", json={"action": action, "piid": piid, **kw}, headers=H)


def approve(client, cid):
    return client.post(f"/api/v1/approvals/{cid}/approve", headers=H)


def test_control_flow_on_a_real_process(client, engine, victim, drain):
    child, collector = victim
    piid = engine.by_pid[child.pid].piid
    first = ask(client, piid, idempotency_key="k").json()
    assert ask(client, piid, idempotency_key="k").json()["id"] == first["id"]
    assert approve(client, first["id"]).json()["status"] == "simulated"
    assert child.poll() is None  # observe mode never acts
    assert approve(client, first["id"]).status_code == 400  # a request is decided once

    client.patch("/api/v1/settings", json={"mode": "control"}, headers=H)
    for action, state in (("suspend", psutil.STATUS_STOPPED), ("resume", psutil.STATUS_RUNNING)):
        assert approve(client, ask(client, piid, action).json()["id"]).json()["status"] == "succeeded"
        assert psutil.Process(child.pid).status() == state
    assert approve(client, ask(client, piid).json()["id"]).json()["status"] == "succeeded"
    child.wait(5)
    collector.tick()
    drain()
    ended = client.get(f"/api/v1/processes/{piid}").json()
    assert ended["end"] and ended["exit_code"] == 1
    assert ask(client, piid).status_code == 404
    assert len(client.get("/api/v1/audit").json()) >= 8


def test_protected_and_reused_pids(client, engine, victim):
    child, _ = victim
    client.patch("/api/v1/settings", json={"mode": "control"}, headers=H)
    protected = next(p for p in engine.procs.values() if p.name.lower() == "services.exe")
    me = engine.by_pid[psutil.Process().pid]
    assert ask(client, protected.piid).status_code == 403
    assert ask(client, me.piid).status_code == 403
    with pytest.raises(LookupError):
        system_api.control_process(child.pid, 12345, "terminate")  # same PID, different start time
    assert child.poll() is None


def test_live_process_lifecycle(engine, victim, drain):
    _, collector = victim
    collector._attribute, original = lambda p: (original(p), setattr(p, "is_self", False)), collector._attribute
    child = subprocess.Popen([sys.executable, "-c", "import time,sys; time.sleep(1); sys.exit(7)", "periscope-self-test", "--password", "hunter2x"])
    time.sleep(0.4)
    collector.tick()
    child.wait(5)
    collector.tick()
    drain()
    ev = engine.store.query("SELECT * FROM events WHERE json_extract(attrs,'$.pid')=? ORDER BY ts", (child.pid,))
    assert [e["type"] for e in ev] == ["PROCESS_START", "PROCESS_EXIT"] and ev[1]["attrs"]["exit_code"] == 7
    assert "hunter2x" not in json.dumps(ev)
