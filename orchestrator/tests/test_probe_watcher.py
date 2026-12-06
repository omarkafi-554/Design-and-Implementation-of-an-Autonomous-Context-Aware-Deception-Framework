#!/usr/bin/env python3
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from probe_watcher import ProbeWatcher

HOST, KALI = "192.168.71.128", "192.168.71.129"


def rec(ts=100.0, src=KALI, dst=HOST, port=3306, state="REJ", proto="tcp"):
    return {"ts": ts, "uid": "C1", "id.orig_h": src, "id.orig_p": 50000, "id.resp_h": dst,
            "id.resp_p": port, "proto": proto, "conn_state": state}


def w():
    return ProbeWatcher(HOST, [3306, 5432, 6379, 8080], ("REJ", "S0"), 60)


def test_rej_and_s0_on_watched_port_are_probes():
    p = w().check(rec())
    assert p == {"ip": KALI, "port": 3306, "ts": 100.0, "state": "REJ", "uid": "C1"}
    assert w().check(rec(state="S0"))["state"] == "S0"


def test_filters():
    x = w()
    assert x.check(rec(port=22)) is None
    assert x.check(rec(state="SF")) is None
    assert x.check(rec(dst="192.168.71.2")) is None
    assert x.check(rec(proto="udp")) is None
    assert x.check(rec(src=HOST)) is None
    assert x.check(rec(src="172.30.0.5")) is None
    assert x.n_probes == 0


def test_one_probe_per_window():
    x = w()
    assert x.check(rec(ts=100.0)) is not None
    assert x.check(rec(ts=101.0)) is None
    assert x.check(rec(ts=159.0)) is None
    assert x.check(rec(ts=161.0)) is not None
    assert x.check(rec(ts=102.0, port=8080)) is not None
    assert x.check(rec(ts=103.0, src="192.168.71.130")) is not None
    assert (x.n_probes, x.n_dup) == (4, 2)


def frec(ts=100.0, src=KALI, dst=HOST, port=3306, stage="syn"):
    return {"ts": ts, "uid": "F1", "id.orig_h": src, "id.orig_p": 50000, "id.resp_h": dst,
            "id.resp_p": port, "stage": stage}


def test_fast_events_filtered_and_deduplicated_per_stage():
    x = w()
    assert x.check_fast(frec()) == {"ip": KALI, "port": 3306, "ts": 100.0, "stage": "syn", "uid": "F1"}
    assert x.check_fast(frec(ts=100.2)) is None
    assert x.check_fast(frec(ts=100.01, stage="established"))["stage"] == "established"
    assert x.check_fast(frec(stage="other")) is None
    assert x.check_fast(frec(port=22)) is None
    assert x.check_fast(frec(src="172.30.0.250")) is None
    assert x.check_fast(frec(dst="192.168.71.2")) is None
    assert x.check(rec(ts=100.5)) is not None
    assert (x.n_probes, x.n_dup) == (3, 1)


if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for t in tests:
        t()
        print(f"  PASS {t.__name__}")
    print(f"[+] {len(tests)} tests passed")
