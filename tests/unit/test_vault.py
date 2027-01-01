"""History encryption. Every way in, and every way it can go wrong, without losing history."""
import json
import os
import sqlite3

import pytest

from apps.backend import vault as v
from apps.backend.store import Store
from native import system_api

GOOD = "correct horse battery"


@pytest.fixture(autouse=True)
def quick(monkeypatch):
    monkeypatch.setattr(v, "COST", 2 ** 10)


def unlock(home, *typed):
    lines, said = list(typed), []
    box = v.Vault(home)
    box.unlock(lambda prompt: lines.pop(0), said.append)
    assert not lines
    return box, said


def old_history(home, rows=50):
    """A readable database, as earlier versions made it."""
    c = sqlite3.connect(home / "periscope.db")
    c.execute("PRAGMA journal_mode=WAL")
    c.execute("CREATE TABLE audit(id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, actor TEXT, action TEXT, target TEXT, outcome TEXT, detail TEXT)")
    c.executemany("INSERT INTO audit(actor,detail) VALUES('me',?)", [(f"readable-{i}",) for i in range(rows)])
    c.commit()
    c.close()


def count(box):
    s = Store(box.db, box.key)
    n = s.scalar("SELECT COUNT(*) FROM audit WHERE detail LIKE 'readable-%'")
    s.close()
    return n


def readable(home):
    return [f.name for f in home.iterdir() if b"readable-" in f.read_bytes()]


def test_new_history_is_encrypted_and_opens_by_itself(tmp_path):
    box, _ = unlock(tmp_path)
    s = Store(box.db, box.key)
    s.audit("me", "x", "y", "z", "readable-1")
    assert not readable(tmp_path)
    s.close()
    again, _ = unlock(tmp_path)
    assert again.key == box.key and count(again) == 1 and box.key.hex() not in box.file.read_text()


def test_old_history_is_encrypted_completely(tmp_path):
    old_history(tmp_path)
    box, said = unlock(tmp_path)
    assert count(box) == 50 and not readable(tmp_path) and "once" in said[0]
    assert sorted(f.name for f in tmp_path.iterdir()) == ["database.key", "periscope.db"]
    assert unlock(tmp_path)[1] == []


@pytest.mark.parametrize("fails_at", [1, 2])
def test_a_crash_while_encrypting_loses_nothing(tmp_path, monkeypatch, fails_at):
    old_history(tmp_path)
    unlock_key = v.Vault(tmp_path)
    calls, real = [], os.replace

    def crash(a, b):
        if "periscope" in str(a):
            calls.append(a)
            if len(calls) == fails_at:
                raise OSError("power cut")
        real(a, b)
    monkeypatch.setattr(v.os, "replace", crash)
    with pytest.raises(v.Locked):
        unlock_key.unlock(None, lambda _: None)
    monkeypatch.setattr(v.os, "replace", real)
    box, _ = unlock(tmp_path)
    assert count(box) == 50 and not readable(tmp_path)


def test_a_damaged_copy_is_never_used(tmp_path, monkeypatch):
    old_history(tmp_path)
    monkeypatch.setattr(v.Vault, "_counts", staticmethod(lambda conn, schema, n=[0]: n.__setitem__(0, n[0] + 1) or {"audit": n[0]}))
    with pytest.raises(v.Locked, match="left as it was"):
        unlock(tmp_path)
    assert sqlite3.connect(tmp_path / "periscope.db").execute("SELECT COUNT(*) FROM audit").fetchone() == (50,)


def test_history_in_use_is_left_alone(tmp_path):
    old_history(tmp_path)
    other = sqlite3.connect(tmp_path / "periscope.db")
    other.execute("BEGIN")
    other.execute("SELECT * FROM audit").fetchone()
    real, v_connect = v.connect, None
    try:
        v.connect = lambda p, k, **kw: (c := real(p, k), c.execute("PRAGMA busy_timeout=100"))[0]
        with pytest.raises(v.Locked):
            unlock(tmp_path)
    finally:
        v.connect = real
        other.close()
    assert v_connect is None and count(unlock(tmp_path)[0]) == 50


def test_password_life_cycle(tmp_path):
    old_history(tmp_path)
    box, _ = unlock(tmp_path)
    with pytest.raises(ValueError, match="recovery key first"):
        box.set_password("", GOOD)
    code = box.new_recovery_key("")
    with pytest.raises(ValueError, match="at least"):
        box.set_password("", "short")
    box.set_password("", GOOD)
    saved = json.loads(box.file.read_text())
    assert saved["windows"] is None and GOOD not in str(saved) and code not in str(saved)

    assert count(unlock(tmp_path, "wrong", GOOD)[0]) == 50
    with pytest.raises(v.Locked, match="recovery key"):
        unlock(tmp_path, "a", "b", "c")
    with pytest.raises(PermissionError):
        box.set_password("wrong", "another good one")
    with pytest.raises(PermissionError):
        box.new_recovery_key("wrong")
    box.set_password(GOOD, "another good one")
    with pytest.raises(v.Locked):
        unlock(tmp_path, GOOD, GOOD, GOOD)
    box.remove_password("another good one")
    assert count(unlock(tmp_path)[0]) == 50


def test_forgotten_password_and_recovery_key(tmp_path):
    old_history(tmp_path)
    box, _ = unlock(tmp_path)
    code = box.new_recovery_key("")
    box.set_password("", GOOD)
    spoken = code.lower().replace("-", " ")
    again, _ = unlock(tmp_path, spoken, "short", "a brand new one", "typo", "a brand new one", "a brand new one")
    assert count(again) == 50 and count(unlock(tmp_path, "a brand new one")[0]) == 50
    unlock(tmp_path, code, "")  # no new password
    assert count(unlock(tmp_path)[0]) == 50
    newer = unlock(tmp_path)[0].new_recovery_key("")
    box = unlock(tmp_path)[0]
    box.set_password("", GOOD)
    with pytest.raises(v.Locked):
        unlock(tmp_path, code, code, code)  # replaced
    assert count(unlock(tmp_path, newer, "")[0]) == 50


def test_windows_reset(tmp_path, monkeypatch):
    old_history(tmp_path)
    box, _ = unlock(tmp_path)

    def broken(_):
        raise OSError("other account")
    real = system_api.unprotect
    monkeypatch.setattr(system_api, "unprotect", broken)
    with pytest.raises(v.Locked, match="no recovery key"):
        unlock(tmp_path)
    monkeypatch.setattr(system_api, "unprotect", real)
    code = box.new_recovery_key("")
    monkeypatch.setattr(system_api, "unprotect", broken)
    assert count(unlock(tmp_path, code)[0]) == 50
    monkeypatch.setattr(system_api, "unprotect", real)
    assert count(unlock(tmp_path)[0]) == 50  # Windows opens it again


def test_missing_or_damaged_key_file_never_replaces_history(tmp_path):
    box, _ = unlock(tmp_path)
    Store(box.db, box.key).close()
    before, text = box.db.read_bytes(), box.file.read_text()
    box.file.write_text("{")
    with pytest.raises(v.Locked, match="cannot be read"):
        unlock(tmp_path)
    box.file.unlink()
    with pytest.raises(v.Locked, match="missing"):
        unlock(tmp_path)
    assert box.db.read_bytes() == before and not box.file.exists()
    box.file.write_text(text)
    unlock(tmp_path)


def test_windows_account_lock():
    locked = system_api.protect(b"key")
    assert b"key" not in locked and system_api.unprotect(locked) == b"key"
    with pytest.raises(OSError):
        system_api.unprotect(locked[:-1] + bytes([locked[-1] ^ 1]))
