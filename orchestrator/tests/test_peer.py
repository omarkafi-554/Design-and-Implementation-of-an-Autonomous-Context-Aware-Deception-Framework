#!/usr/bin/env python3
import os
import sys
import types

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_actions import setup, drain, KALI
from peer_guard import PeerGuard

OTHER = "192.168.71.200"
SHARED = {"sql": {"port": 3306, "addr": "172.30.0.250"}, "web": {"port": 8080, "addr": "172.30.0.251"}}


class FakePeer:
    active = True
    def __init__(self):
        self.calls = []
    def init(self):
        self.calls.append(("init",))
    def link(self, did, addr, own, shared):
        self.calls.append(("link", did, addr, tuple(own), tuple(shared)))
        return 2 * len(own) + len(shared)
    def remove(self, did):
        self.calls.append(("remove", did))


def links(p):
    return {c[1]: c for c in p.calls if c[0] == "link"}


def test_same_attacker_linked_other_attacker_not():
    p = FakePeer()
    ex, dm, db = setup(peer=p, shared=SHARED)
    ex.request_deploy(KALI, "sql", "p", trigger={"id": 1})
    drain(ex)
    ex.request_deploy(OTHER, "sql", "p", trigger={"id": 2})
    drain(ex)
    ex.request_deploy(KALI, "ssh", "p", logins=[{"user": "test", "password": "x"}], trigger={"id": 3})
    drain(ex)
    L = links(p)
    kali_sql, other_sql, kali_ssh = "sql-0001", "sql-0002", "ssh-0003"
    assert L[kali_sql][3] == () and set(L[kali_sql][4]) == {"172.30.0.250", "172.30.0.251"}
    assert L[other_sql][3] == ()
    assert [d for d, _ in L[kali_ssh][3]] == [kali_sql]
    ex.stop(retire=True)
    assert ("remove", kali_ssh) in p.calls and ("remove", other_sql) in p.calls


def test_cleanup_creates_a_fresh_table():
    p = FakePeer()
    ex, dm, db = setup(peer=p)
    drain(ex)
    ex.stop(retire=False)
    assert p.calls and p.calls[0] == ("init",)


def test_guard_issues_one_direction_per_rule_and_both_for_own_pairs():
    sent = []
    g = PeerGuard(run=lambda a: (sent.append(a), types.SimpleNamespace(returncode=0, stdout="", stderr=""))[1])
    n = g.link("ssh-00b4531d", "172.30.0.2", [("sql-2f8469ee", "172.30.0.3")], ["172.30.0.250"])
    assert n == 3
    assert ["allow", "172.30.0.2", "172.30.0.3", "ssh-00b4531d:sql-2f8469ee"] in sent
    assert ["allow", "172.30.0.3", "172.30.0.2", "ssh-00b4531d:sql-2f8469ee"] in sent
    assert ["allow", "172.30.0.2", "172.30.0.250", "ssh-00b4531d:shared"] in sent
    g.remove("ssh-00b4531d")
    assert sent[-1] == ["remove", "ssh-00b4531d"]


def test_helper_failure_is_reported_not_fatal():
    class Bad(FakePeer):
        def link(self, *a):
            raise RuntimeError("nft missing")
    out = []
    ex, dm, db = setup(peer=Bad())
    ex.out = out.append
    ex.request_deploy(KALI, "sql", "p", trigger={"id": 1})
    drain(ex)
    assert any("[isolate] link failed" in x for x in out) and dm.deployed
    ex.stop(retire=True)


def test_a_dead_decoy_is_retired_with_its_rules():
    p = FakePeer()
    ex, dm, db = setup(peer=p, shared=SHARED)
    ex.request_deploy(KALI, "sql", "p", trigger={"id": 1})
    drain(ex)
    did = dm.deployed[0][0]
    dm.status = lambda d: "exited" if d == did else "running"
    ex.q.put(("EXPIRE",))
    drain(ex)
    assert (did, "retired") in dm.retired and ("remove", did) in p.calls
    ex.stop(retire=True)


if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for t in tests:
        t()
        print(f"  PASS {t.__name__}")
    print(f"[+] {len(tests)} tests passed")
