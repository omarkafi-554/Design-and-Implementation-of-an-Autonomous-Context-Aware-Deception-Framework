#!/usr/bin/env python3
import datetime
import io
import json
import os
import random
import re
import sys
import tarfile
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import mtd as M
from orchestrator import Orchestrator, load_runtime
from state_db import StateDB

KALI, OTHER = "192.168.71.129", "203.0.113.7"
DAY = datetime.date(2026, 11, 20)


class Clock:
    def __init__(self, t=1000.0):
        self.t = t

    def __call__(self):
        return self.t


def personas():
    return M.Personas(M.load_profiles(), org="ACME Corp", llm_dir="/nonexistent")


def make(seed=1, **kw):
    clk = Clock()
    m = M.Mtd(personas(), rng=random.Random(seed), clock=clk, idle_s=600, max_defer_s=3600, **kw)
    return m, clk


def test_profiles_have_at_least_five_personas_with_distinct_databases():
    P = personas()
    assert len(P.names) >= 5
    dbs = [P.cfg["personas"][n]["db"] for n in P.names]
    accts = [P.cfg["personas"][n]["account"]["user"] for n in P.names]
    assert len(set(dbs)) == len(dbs) and len(set(accts)) == len(accts)


def test_sql_is_deterministic_and_switches_cleanly():
    P = personas()
    for n in P.names:
        a, b = P.sql(n, DAY), P.sql(n, DAY)
        assert a == b
        assert a.startswith("-- persona content\nSET SESSION sql_log_off = 1;")
        db = P.cfg["personas"][n]["db"]
        assert f"CREATE DATABASE `{db}`" in a
        for o in P.names:
            if o != n:
                assert f"DROP DATABASE IF EXISTS `{P.cfg['personas'][o]['db']}`;" in a
        assert "'app_rw'@'%' IDENTIFIED BY 'Spring2024!'" in a
        assert f"'{P.cfg['personas'][n]['account']['user']}'@'%'" in a
    assert P.sql("billing", DAY) != P.sql("billing", DAY + datetime.timedelta(days=1))


def test_row_counts_and_foreign_keys():
    P = personas()
    rows = P.rows("crm", DAY)
    assert len(rows["leads"]) == 65 and len(rows["deals"]) == 120
    assert all(1 <= r["lead_id"] <= 65 for r in rows["deals"])
    assert all(r["created_at"] <= DAY.isoformat() for r in rows["leads"])
    assert all(r["email"].endswith("@example.com") for r in rows["leads"])


def test_base_database_and_its_accounts_are_never_touched():
    P = personas()
    assert P.base_db == "customers"
    for n in P.names:
        a = P.sql(n, DAY)
        assert "`customers`;" not in a and "'backup'" not in a
        assert "GRANT SELECT, INSERT, UPDATE, DELETE ON `customers`.* TO 'app_rw'@'%';" in a


def test_web_files_are_consistent_with_the_sql_persona():
    P = personas()
    for n in P.names:
        per = P.cfg["personas"][n]
        f = P.web_files(n, DAY)
        assert {"index.html", "admin/index.html", "robots.txt", ".env", "backup/config.php.bak"} <= set(f)
        assert f"DB_DATABASE={per['db']}" in f[".env"] and "DB_USERNAME=app_rw" in f[".env"]
        assert f"$db_user = '{per['account']['user']}';" in f["backup/config.php.bak"]
        assert f"ACME Corp - {per['app']}" in f["index.html"]
        tar = tarfile.open(fileobj=io.BytesIO(P.web_tar(n, DAY)))
        assert sorted(tar.getnames()) == sorted(f)


def test_no_giveaways_in_content():
    P = personas()
    bad = re.compile(r"decoy|honeypot|acdf|cowrie|persona|fake", re.I)
    for n in P.names:
        sql_body = P.sql(n, DAY).split("\n", 1)[1]
        assert not bad.search(sql_body), n
        for path, text in P.web_files(n, DAY).items():
            assert not bad.search(text), (n, path)


def test_plan_changes_persona_and_ports_within_the_pool():
    m, _ = make()
    seen = set()
    for _ in range(20):
        ep = m.plan()
        if m.epoch is not None:
            assert ep["persona"] != m.epoch["persona"]
            assert ep["view"] != m.epoch["view"]
        for svc, ports in ep["view"].items():
            assert set(ports) <= set(M.DEFAULT_POOL[svc])
        m.commit(ep)
        seen.add(ep["persona"])
    assert len(seen) >= 4


def test_no_persona_within_three_consecutive_epochs():
    m, _ = make(seed=7)
    seq = []
    for _ in range(60):
        ep = m.plan(); m.commit(ep); seq.append(ep["persona"])
    assert all(len({seq[i], seq[i + 1], seq[i + 2]}) == 3 for i in range(len(seq) - 2)), seq
    assert len(set(seq)) == 5


def test_real_ports_never_in_the_pool():
    m, _ = make(real_ports=(8000,))
    assert 8000 not in m.alias_ports()


def test_next_delay_is_random_within_the_jitter():
    m, _ = make(persona_period_s=7 * 86400, persona_jitter_s=86400, tick_s=1800, tick_jitter_s=600)
    d = [m.next_delay() for _ in range(200)]
    assert min(d) >= 6 * 86400 and max(d) <= 8 * 86400 and len({round(x) for x in d}) > 50
    t = [m.next_tick_delay() for _ in range(200)]
    assert min(t) >= 1200 and max(t) <= 2400 and len({round(x) for x in t}) > 50


def test_pin_keeps_the_view_after_a_rotation():
    m, clk = make()
    e1 = m.plan(); m.commit(e1)
    pn = m.pin(KALI)
    assert pn["persona"] == e1["persona"] and pn["epoch"] == 1
    e2 = m.plan(); m.commit(e2)
    assert m.pin(KALI)["persona"] == e1["persona"]
    assert m.open_ports(KALI) == {p: s for s, v in e1["view"].items() for p in v}
    assert m.open_ports(OTHER) == {p: s for s, v in e2["view"].items() for p in v}
    assert m.pin(OTHER)["persona"] == e2["persona"]


def test_pins_expire_only_without_decoy_and_after_idle():
    m, clk = make()
    m.commit(m.plan())
    m.pin(KALI)
    clk.t += 700
    assert m.expire_pins({KALI}) == []
    assert m.expire_pins(set()) == [KALI] and m.engaged() == []
    m.pin(KALI); clk.t += 300; m.touch(KALI); clk.t += 400
    assert m.expire_pins(set()) == []


def test_rotation_is_deferred_then_forced():
    m, clk = make()
    m.commit(m.plan())
    assert m.may_rotate([]) == (True, False)
    assert m.may_rotate(["pinned x"]) == (False, False)
    clk.t += 3599
    assert m.may_rotate(["pinned x"]) == (False, False)
    clk.t += 2
    assert m.may_rotate(["pinned x"]) == (True, True)
    m.commit(m.plan())
    assert m.deferred_since is None


def test_closed_ports_are_remembered_for_stale_hits():
    m, clk = make()
    m.commit({"id": 1, "persona": "billing", "view": {"sql": [3307], "web": [8000]}, "started": None})
    clk.t += 50
    m.commit({"id": 2, "persona": "hr", "view": {"sql": [3308], "web": [8000]}, "started": None})
    assert m.stale_since(3307) == 1050 and m.stale_since(8000) is None and m.stale_since(8888) is None
    assert m.port_diff({"view": {"sql": [3307], "web": []}}) == ({3307: "sql"}, {3308: "sql", 8000: "web"})


def test_orchestrator_records_stale_hits_and_never_self_morphs_alias_ports():
    m, clk = make()
    m.commit({"id": 1, "persona": "billing", "view": {"sql": [3307], "web": []}, "started": None})
    m.commit({"id": 2, "persona": "hr", "view": {"sql": [3308], "web": []}, "started": None})
    db = StateDB(os.path.join(tempfile.mkdtemp(prefix="acdf_mtd_"), "t.db"))
    rt = load_runtime(None)
    rt["mode"] = "log_only"
    o = Orchestrator(None, db, rt, None, (), out=lambda *_: None, mtd=m)
    assert o.rt["probe"]["watched"][3307] == "sql" and o.rt["probe"]["watched"][8888] == "web"
    assert 3308 in o.open_for(KALI) and 3307 not in o.open_for(KALI)
    base = {"id.orig_h": KALI, "id.resp_h": rt["host_ip"], "ts": clk.t}
    o.on_fast(clk.t, dict(base, **{"id.resp_p": 3307, "stage": "syn", "uid": "a"}))
    o.on_fast(clk.t, dict(base, **{"id.resp_p": 8888, "stage": "syn", "uid": "b"}))
    o.on_fast(clk.t, dict(base, **{"id.resp_p": 3308, "stage": "syn", "uid": "c"}))
    o.on_zeek(clk.t, dict(base, proto="tcp", conn_state="REJ", **{"id.resp_p": 3307}))
    acts = [(r[0], json.loads(r[1])["probe"]["port"]) for r in db.db.execute(
        "SELECT action, reason_json FROM decisions ORDER BY id")]
    assert acts == [("MTD_STALE", 3307), ("LOG_PROBE", 8888), ("SHARED_ANSWER", 3308)], acts
    assert o.stats["mtd_stale"] == 1


T0 = 1_790_000_000.0


def test_tick_rows_are_deterministic_and_dated_today():
    P = personas()
    a = P.tick_rows("billing", 3, 1, T0)
    assert a == P.tick_rows("billing", 3, 1, T0) and 2 <= len(a) <= 6
    assert a != P.tick_rows("billing", 3, 2, T0)
    day = datetime.date.fromtimestamp(T0).isoformat()
    assert all(r["paid_at"] == day for r in a) and all(1 <= r["account_id"] <= 45 for r in a)


def test_tick_sql_and_full_payload_on_real_shape():
    P = personas()
    ticks = [[1, T0 + 1800], [2, T0 + 3600]]
    sql = P.tick_sql("hr", 5, ticks)
    assert sql.count("INSERT INTO `hr`.`leave_requests`") == 2 and "`id`" not in sql
    full = P.payload("sql", "hr", {"epoch": 5, "started": T0, "ticks": ticks}).decode()
    assert full.startswith("-- persona content") and full.endswith(sql)


def test_app_log_grows_with_ticks_and_is_ordered():
    P = personas()
    base = P.app_log("helpdesk", 2, T0, [])
    more = P.app_log("helpdesk", 2, T0, [[1, T0 + 1800], [2, T0 + 3600]])
    a, b = base.strip().splitlines(), more.strip().splitlines()
    assert len(a) == 18 and len(b) > len(a) and set(a) <= set(b)
    assert b == sorted(b)
    assert all(re.match(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} (INFO  |WARN  )\[", x) for x in b)
    assert not re.search(r"decoy|honeypot|acdf|cowrie|persona|fake", more, re.I)
    tar = tarfile.open(fileobj=io.BytesIO(P.web_tar("helpdesk", None, {"epoch": 2, "started": T0,
                                                                        "ticks": [[1, T0 + 1800]]})))
    assert "logs/app.log" in tar.getnames()


def test_same_persona_for_a_returning_attacker_within_the_epoch():
    m, clk = make()
    m.commit(m.plan())
    first = m.epoch["persona"]
    clk.t += 2 * 3600
    m.add_tick(); m.add_tick()
    assert m.epoch["persona"] == first and len(m.epoch["ticks"]) == 2
    assert m.ctx()["ticks"][-1][1] == clk.t


def test_pin_keeps_its_snapshot_of_ticks():
    m, clk = make()
    m.commit(m.plan())
    m.add_tick()
    pn = m.pin(KALI)
    clk.t += 60
    m.add_tick()
    assert len(m.ctx(pn)["ticks"]) == 1 and len(m.ctx()["ticks"]) == 2


def test_state_is_saved_and_resumed_until_the_epoch_ends():
    path = os.path.join(tempfile.mkdtemp(prefix="acdf_mtdst_"), "mtd_state.json")
    m, clk = make(state_path=path)
    m.commit({"id": 4, "persona": "crm", "view": {"sql": [3307], "web": []}, "started": None, "ticks": []})
    m.add_tick()
    m2, clk2 = make(state_path=path)
    clk2.t = clk.t + 3600
    assert m2.load() is True and m2.epoch["persona"] == "crm" and len(m2.epoch["ticks"]) == 1
    assert m2.plan()["id"] == 5
    m3, clk3 = make(state_path=path)
    clk3.t = m.epoch["rotate_at"] + 1
    assert m3.load() is False and m3.epoch is None and m3.stale_since(3307) == m.epoch["rotate_at"]
    assert m3.plan()["id"] == 5


if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for t in tests:
        t()
        print(f"  PASS {t.__name__}")
    print(f"[+] {len(tests)} tests passed")
