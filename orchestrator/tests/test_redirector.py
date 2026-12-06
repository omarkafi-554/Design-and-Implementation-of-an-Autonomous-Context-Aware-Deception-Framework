#!/usr/bin/env python3
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import redirector as R
from state_db import StateDB

HOST, KALI = "192.168.71.128", "192.168.71.129"


def make(allow_lines=("192.168.71.1", "10.9.0.0/24"), conns_out="0"):
    d = tempfile.mkdtemp(prefix="acdf_rdr_")
    al = os.path.join(d, "allowlist.txt")
    open(al, "w").write("\n".join(allow_lines) + "\n")
    db = StateDB(os.path.join(d, "t.db"))
    r = R.Redirector(db=db, host_ip=HOST, allowlist_path=al, sudo=False)
    calls = []

    def fake(*args, check=True):
        calls.append(list(args))
        if args[0] == "conns":
            return 0, conns_out + "\n"
        if args[0] == "check-baseline":
            return 0, "[+] baseline OK\n"
        return 0, "ok\n"
    r._run = fake
    def decoy(did, svc="ssh"):
        db.add_decoy(did, svc, addr="172.30.0.3", port=22, attacker_ip=KALI)
    return r, db, calls, decoy


def test_add_installs_rule_and_records_db():
    r, db, calls, decoy = make()
    decoy("ssh-abc123")
    assert r.add(KALI, 22, "172.30.0.3", 22, "ssh-abc123") is True
    assert ["add", KALI, "22", "172.30.0.3", "22", "ssh-abc123"] in calls
    rules = db.open_rules()
    assert len(rules) == 1
    row = rules[0]
    assert (row["src_ip"], row["dport"], row["target"], row["comment"]) == \
           (KALI, 22, "172.30.0.3:22", "acdf:rdr:ssh-abc123")
    dec = [d for d in db.recent_decisions(10)] if hasattr(db, "recent_decisions") else None
    assert dec is None or any(x["action"] == "ADDED" for x in dec)


def test_allowlisted_and_special_addresses_are_refused():
    r, db, calls, decoy = make()
    for ip, _why in [("192.168.71.1", "allow"), ("10.9.0.7", "allow-cidr"), (HOST, "host"),
                     ("127.0.0.1", "loopback"), ("172.30.0.9", "decoy")]:
        assert r.add(ip, 22, "172.30.0.3", 22, "ssh-x") is False
    assert not any(c[0] == "add" for c in calls)
    assert db.open_rules() == []


def test_remove_and_flush_close_rules():
    r, db, calls, decoy = make()
    decoy("ssh-1"); decoy("sql-2", "sql")
    r.add(KALI, 22, "172.30.0.3", 22, "ssh-1")
    r.add("203.0.113.5", 3306, "172.30.0.4", 3306, "sql-2")
    assert len(db.open_rules()) == 2
    r.remove("ssh-1")
    assert ["remove", "ssh-1"] in calls
    assert [x["comment"] for x in db.open_rules()] == ["acdf:rdr:sql-2"]
    r.flush()
    assert ["flush"] in calls and db.open_rules() == []


def test_active_conns_parses_the_count():
    r, _, _, _ = make(conns_out="3")
    assert r.active_conns("172.30.0.3") == 3
    r2, _, _, _ = make(conns_out="")
    assert r2.active_conns("172.30.0.3") == 0


def test_protected_reasons():
    r, _, _, _ = make()
    assert r.protected(KALI) is None
    assert "host" in r.protected(HOST)
    assert "allow" in r.protected("192.168.71.1")
    assert "decoy" in r.protected("172.30.0.2")
    assert r.protected("not.an.ip") == "not an address"


def test_noredirector_is_inert():
    n = R.NoRedirector()
    assert n.add(KALI, 22, "172.30.0.3", 22, "x") is False
    assert n.check_baseline() is None and n.active_conns("172.30.0.3") == 0


def test_week6_hide_and_mtd_ports():
    r, db, calls, decoy = make()
    decoy("sql-9")
    assert r.hide(KALI, 3308, "sql-9") is True
    assert ["hide", KALI, "3308", "sql-9"] in calls
    assert [(x["dport"], x["target"]) for x in db.open_rules()] == [(3308, "RETURN")]
    assert r.hide("192.168.71.1", 3308, "sql-9") is False
    r.mtd_open(3307, "172.30.0.250", 3306); r.mtd_close(3307); r.mtd_flush()
    assert ["mtd-open", "3307", "172.30.0.250", "3306"] in calls and ["mtd-close", "3307"] in calls
    assert ["mtd-flush"] in calls
    r.remove("sql-9")
    assert db.open_rules() == []


if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for t in tests:
        t()
        print(f"  PASS {t.__name__}")
    print(f"[+] {len(tests)} tests passed")
