#!/usr/bin/env python3
import os
import queue
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from orchestrator import Orchestrator, load_runtime, single_instance
from state_db import StateDB


class StubClassifier:
    def classify(self, cmds, login_ts=None, tty_records=None):
        return {"verdict": "Uncertain", "p_human": None, "model": None, "n_lines": 0, "reason": "stub"}


def orch():
    db = StateDB(os.path.join(tempfile.mkdtemp(prefix="acdf_int_"), "t.db"))
    rt = load_runtime(None)
    rt["mode"] = "log_only"
    out = []
    return Orchestrator(StubClassifier(), db, rt, out=out.append), out


def test_broken_events_are_logged_and_the_loop_goes_on():
    o, out = orch()
    q, stop = queue.Queue(), threading.Event()
    for item in [("COWRIE_EVENT", 1.0, {"no": "session"}), ("ZEEK_FAST", 2.0, None),
                 ("COWRIE_EVENT", 3.0, {"session": "abc"})]:
        q.put(item)
    threading.Timer(1.5, stop.set).start()
    o.run(q, stop)
    assert sum(1 for x in out if x.startswith("[error]")) == 3, out
    assert o.stats["cowrie_events"] == 2 and o.stats["zeek_fast"] == 1 and o.fatal is None


def test_a_dead_reader_stops_the_loop_with_a_fatal_mark():
    o, out = orch()
    dead = threading.Thread(target=lambda: None, name="cowrie-reader")
    dead.start()
    dead.join()
    alive = threading.Thread(target=time.sleep, args=(5,), name="zeek-reader", daemon=True)
    alive.start()
    stop, t0 = threading.Event(), time.time()
    o.run(queue.Queue(), stop, watch=[dead, alive], check_s=0.2)
    assert o.fatal == "cowrie-reader" and stop.is_set() and time.time() - t0 < 3
    assert any(x.startswith("[fatal]") for x in out)


def test_only_one_orchestrator_at_a_time():
    path = os.path.join(tempfile.mkdtemp(prefix="acdf_lock_"), ".orchestrator.lock")
    first = single_instance(path)
    assert first is not None and single_instance(path) is None
    first.close()
    again = single_instance(path)
    assert again is not None
    again.close()


if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for t in tests:
        t()
        print(f"  PASS {t.__name__}")
    print(f"[+] {len(tests)} tests passed")
