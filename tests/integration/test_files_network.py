import os
import subprocess
import time

from native.collectors.filesystem import collector as files
from native.collectors.network import collector as network


def wait_for(engine, drain, test, seconds=6):
    end, rows = time.time() + seconds, []
    while time.time() < end:
        drain()
        rows = engine.store.query("SELECT * FROM events WHERE type LIKE 'FILE_%' ORDER BY ts")
        if test(rows):
            return rows
        time.sleep(0.05)
    raise AssertionError([(r["type"], r["attrs"]["path"]) for r in rows])


def test_real_file_changes(engine, drain, tmp_path):
    root = tmp_path / "w"
    (root / "node_modules").mkdir(parents=True)
    engine.settings.update(watch_paths=[str(root)], sensitive_paths=[], auto_watch_agents=False)
    c = files.FileCollector(engine)
    try:
        c.tick()
        (root / "node_modules" / "skip.js").write_text("x")
        (root / ".env").write_text("x")
        (root / "a.txt").write_text("x")
        os.rename(root / "a.txt", root / "b.txt")
        os.remove(root / "b.txt")
        rows = wait_for(engine, drain, lambda r: any(x["type"] == "FILE_DELETE" for x in r))
    finally:
        c.close()
    seen = {(r["type"], os.path.basename(r["attrs"]["path"])) for r in rows}
    assert {("FILE_CREATE", ".env"), ("FILE_CREATE", "a.txt"), ("FILE_RENAME", "b.txt"), ("FILE_DELETE", "b.txt")} <= seen
    assert not any("node_modules" in r["attrs"]["path"] for r in rows)
    assert all(r["confidence"] == "unknown" for r in rows)  # never invent a responsible process
    assert "sensitive-change" in {a["rule_id"] for a in drain()}


def test_sensitive_baseline_and_permissions(engine, drain, tmp_path):
    f = tmp_path / "config"
    f.write_text("a")
    engine.settings.update(watch_paths=[], sensitive_paths=[str(f)], auto_watch_agents=False)
    c = files.FileCollector(engine)
    try:
        c.tick()
        f.write_text("changed")
        c.tick()
        subprocess.run(["icacls", str(f), "/grant", "*S-1-1-0:R"], check=True, capture_output=True)
        c.tick()
    finally:
        c.close()
    assert {a["rule_id"] for a in drain()} == {"sensitive-change", "acl-change"}


def test_scopes_and_secret_names():
    ips = ("127.0.0.1", "::1", "10.1.1.1", "8.8.8.8", "::ffff:8.8.8.8")
    assert [network.scope_of(i) for i in ips] == ["loopback", "loopback", "private", "public", "public"]
    assert files.looks_secret("C:\\x\\.env") and files.looks_secret("C:\\x\\id_rsa")
    assert not files.looks_secret("C:\\x\\.env.example") and not files.looks_secret("C:\\x\\id_rsa.pub")
