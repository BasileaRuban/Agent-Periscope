import os
import tempfile

os.environ["PERISCOPE_HOME"] = tempfile.mkdtemp(prefix="periscope-test-")

import pytest

from apps.backend.store import Store
from engine.process_tracker.process import Proc
from engine.runtime import Engine


@pytest.fixture
def engine(tmp_path):
    """An engine with no collectors running. Tests push events and drain the queue themselves."""
    e = Engine(Store(tmp_path / "periscope.db"))
    yield e
    e.store.close()


@pytest.fixture
def drain(engine):
    def run():
        while engine.pump(0.01):
            pass
        return engine.store.query("SELECT * FROM alerts ORDER BY ts")
    return run


@pytest.fixture
def add_proc(engine):
    def make(pid, name="python.exe", parent=None, **kw):
        p = Proc(pid=pid, piid=f"{pid}-abc", ppid=parent.pid if parent else 0, name=name, ctime=1000 + pid, start=engine.started + 1,
                 ppiid=parent and parent.piid, exec_id=f"exec-{pid}", **kw)
        engine.procs[p.piid] = engine.by_pid[pid] = p
        engine.save_proc(p)
        return p
    return make
