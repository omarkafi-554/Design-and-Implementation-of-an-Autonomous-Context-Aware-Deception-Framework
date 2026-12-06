#!/usr/bin/env python3
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_actions import setup, drain, KALI


class APIError(Exception):
    pass


def test_docker_error_frees_the_slot_and_the_next_verdict_deploys():
    out = []
    ex, dm, db = setup()
    ex.out = out.append
    real = dm.deploy
    calls = {"n": 0}

    def flaky(*a, **k):
        calls["n"] += 1
        if calls["n"] == 1:
            raise APIError('unable to find user t_bot_mimic: no matching entries in passwd file')
        return real(*a, **k)
    dm.deploy = flaky
    ex.request_deploy(KALI, "ssh", "p", logins=[{"user": "t_bot_mimic", "password": "x"}], trigger={"id": 1})
    drain(ex)
    _, has, total = ex.counts(KALI, "ssh")
    assert not has and total == 0, (has, total, out)
    assert any("failed" in x for x in out), out
    ex.request_deploy(KALI, "ssh", "p", logins=[{"user": "t_bot_mimic", "password": "x"}], trigger={"id": 2})
    drain(ex)
    _, has, total = ex.counts(KALI, "ssh")
    assert has and total == 1, (has, total, out)
    ex.stop(retire=True)


if __name__ == "__main__":
    fails = 0
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            try:
                fn()
                print(f"  PASS {name}")
            except Exception as e:
                fails += 1
                print(f"  FAIL {name}: {e!r}")
    print(f"[+] 1 tests passed" if not fails else f"[-] {fails} failed")
    sys.exit(1 if fails else 0)
