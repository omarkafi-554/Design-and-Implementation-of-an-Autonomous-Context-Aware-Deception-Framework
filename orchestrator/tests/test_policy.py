#!/usr/bin/env python3
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import policy as P

W = {3306: "sql", 8080: "web", 5432: None, 6379: None}


def test_bot_and_uncertain_stay_in_cowrie():
    for v in ("Bot", "Uncertain"):
        d = P.decide(v, 0.0, "E", has_decoy=False)
        assert d["action"] == P.KEEP and d["svc"] is None


def test_human_gets_ssh_decoy_with_reason():
    d = P.decide("Human", 2 / 3, "E", has_decoy=False)
    assert (d["action"], d["svc"]) == (P.DEPLOY, "ssh")
    r = d["reason"]
    assert r["verdict"] == "Human" and r["p_human"] == 2 / 3 and r["model"] == "E" and r["rho"] == "HIGH"


def test_profile_rich_or_default():
    assert P.decide("Human", 1.0, "E", False, rho="LOW")["profile"] == "rich"
    assert P.decide("Human", 2 / 3, "E", False, rho="LOW")["profile"] == "default"
    assert P.decide("Human", 2 / 3, "E", False, rho="HIGH")["profile"] == "rich"


def test_human_with_decoy_reuses_it():
    assert P.decide("Human", 1.0, "E", has_decoy=True)["action"] == P.REUSE


def probe(port, real=(), n_ip=0, has=False, active=0):
    return P.decide_probe("192.168.71.129", port, W, set(real), n_ip, has, active, 2, 3)


def test_probe_mapping():
    assert (probe(3306)["action"], probe(3306)["svc"]) == (P.DEPLOY, "sql")
    assert (probe(8080)["action"], probe(8080)["svc"]) == (P.DEPLOY, "web")
    assert probe(5432)["action"] == P.LOG_PROBE and probe(6379)["action"] == P.LOG_PROBE
    assert probe(9999)["action"] == P.IGNORE


def test_probe_never_shadows_a_real_service():
    d = probe(8080, real={22, 8080})
    assert d["action"] == P.IGNORE and "real service" in d["reason"]["why"]


def test_probe_caps_and_reuse():
    assert probe(3306, has=True, n_ip=1)["action"] == P.REUSE
    assert probe(3306, n_ip=2)["action"] == P.IGNORE
    assert probe(3306, active=3)["action"] == P.IGNORE


def fast(stage, port, real=(), n_ip=0, has=False, active=0, shared=(3306, 8080)):
    return P.decide_fast(stage, "192.168.71.129", port, W, set(shared), set(real), n_ip, has, active, 2, 3)


def test_fast_syn_is_recorded_only():
    assert (fast("syn", 3306)["action"], fast("syn", 3306)["svc"]) == (P.SHARED, "sql")
    assert fast("syn", 5432)["action"] == P.LOG_PROBE
    assert fast("syn", 9999)["action"] == P.IGNORE
    assert fast("syn", 8080, real={8080})["action"] == P.IGNORE


def test_fast_handshake_is_first_contact():
    d = fast("established", 3306)
    assert (d["action"], d["svc"], d["profile"]) == (P.DEPLOY, "sql", "default")
    assert d["reason"]["stage"] == "established" and "first real contact" in d["reason"]["why"]
    assert fast("established", 3306, has=True, n_ip=1)["action"] == P.REUSE
    assert fast("established", 3306, n_ip=2)["action"] == P.IGNORE
    assert fast("established", 3306, active=3)["action"] == P.IGNORE
    assert fast("established", 3306, shared=())["action"] == P.LOG_PROBE


def test_refused_on_a_shared_port_is_shared_down():
    d = P.decide_probe("192.168.71.129", 3306, W, set(), 0, False, 0, 2, 3, shared_ports={3306})
    assert d["action"] == P.SHARED_DOWN
    assert probe(5432)["action"] == P.LOG_PROBE


def test_risk_tiers():
    assert (P.risk("ssh"), P.risk("http"), P.risk("mysql")) == ("HIGH", "MEDIUM", "LOW")


if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for t in tests:
        t()
        print(f"  PASS {t.__name__}")
    print(f"[+] {len(tests)} tests passed")
