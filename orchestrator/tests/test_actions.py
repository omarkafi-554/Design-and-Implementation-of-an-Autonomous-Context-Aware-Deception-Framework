#!/usr/bin/env python3
import json
import os
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from actions import Executor
from decoy_manager import DecoyError
from state_db import StateDB

KALI = "192.168.71.129"


class FakeDM:
    def __init__(self, fail=False, delay=0.0):
        self.n, self.fail, self.delay = 0, fail, delay
        self.logins, self.retired, self.deployed, self.seeded = [], [], [], []

    def deploy(self, svc, attacker_ip=None, profile=None, logins=None):
        time.sleep(self.delay)
        if self.fail:
            raise DecoyError("simulated failure")
        self.n += 1
        did = f"{svc}-{self.n:04d}"
        self.deployed.append((did, attacker_ip, logins))
        seeded = [self.prepare_account(did, x) for x in (logins or [])]
        return {"decoy_id": did, "svc": svc, "addr": f"172.30.0.{10 + self.n}", "port": 3306,
                "ready_s": 0.1, "attacker_ip": attacker_ip, "seeded": seeded}

    def add_login(self, decoy_id, user, password=None, keys=()):
        self.logins.append((decoy_id, user, password))

    def prepare_account(self, decoy_id, login):
        self.add_login(decoy_id, login["user"], login.get("password"), login.get("keys", ()))
        self.seeded.append((decoy_id, login["user"], len(login.get("history", ()))))
        return {"user": login["user"], "keys": len(login.get("keys", ())),
                "history": len(login.get("history", ())), "files": 0, "skipped": []}

    def retire(self, decoy_id, status="retired"):
        self.retired.append((decoy_id, status))
        return f"evidence/{decoy_id}"

    def list(self):
        return []

    content_fail = False
    def apply_content(self, decoy_id, svc, data):
        if self.content_fail:
            raise DecoyError("simulated content failure")
        self.__dict__.setdefault("content", []).append((decoy_id, svc, data[:40]))
        return 0.05

    def put_file(self, decoy_id, path, data, user):
        self.__dict__.setdefault("files", []).append((decoy_id, path, user, data))

    def shared_ids(self, shared=None):
        return {"sql": ("sql-shared-aa", "172.30.0.250", "t0"), "web": ("web-shared-bb", "172.30.0.251", "t0")}


class FakeRedirector:
    def __init__(self, conns=0):
        self.added, self.removed, self.flushed, self.conns = [], [], 0, conns
    def add(self, ip, dport, dip, dport2, did):
        self.added.append((ip, dport, dip, dport2, did)); return True
    def remove(self, did):
        self.removed.append(did)
    def flush(self):
        self.flushed += 1
    def active_conns(self, dip):
        return self.conns
    def hide(self, ip, dport, did):
        self.__dict__.setdefault("hidden", []).append((ip, dport, did)); return True
    def mtd_open(self, port, dip, dport2):
        self.__dict__.setdefault("opened", []).append((port, dip, dport2))
    def mtd_close(self, port):
        self.__dict__.setdefault("closed", []).append(port)
    def mtd_flush(self):
        self.__dict__["mtd_flushed"] = self.__dict__.get("mtd_flushed", 0) + 1


def setup(**kw):
    db = StateDB(os.path.join(tempfile.mkdtemp(prefix="acdf_act_"), "t.db"))
    dm = FakeDM(**{k: kw.pop(k) for k in ("fail", "delay") if k in kw})
    ex = Executor(dm, db, out=lambda *_: None, **kw).start()
    return ex, dm, db


def drain(ex):
    t0 = time.time()
    while not ex.q.empty() and time.time() - t0 < 5:
        time.sleep(0.02)
    time.sleep(0.15)


def rows(db, action):
    return [json.loads(r[0]) for r in db.db.execute(
        "SELECT reason_json FROM decisions WHERE action = ? ORDER BY id", (action,))]


def test_cold_start_with_logins_and_reason():
    ex, dm, db = setup()
    ex.request_deploy(KALI, "ssh", "rich", [{"user": "root", "password": "x"}, {"user": "Bad User!"}],
                      trigger={"id": 7, "ts": time.time()})
    drain(ex)
    did, ip, logins = dm.deployed[0]
    assert ip == KALI and logins == [{"user": "root", "password": "x"}]
    r = rows(db, "DEPLOYED")[0]
    assert r["decoy_id"] == did and r["standby"] is False and r["trigger_id"] == 7
    assert r["logins"] == ["root"] and r["logins_skipped"] == ["Bad User!"]
    assert "password" not in json.dumps(r)
    assert ex.counts(KALI, "ssh") == (1, True, 1) and ex.ssh_decoy_of(KALI) == did
    ex.stop(retire=True)
    assert (did, "retired") in dm.retired


def test_standby_is_handed_over_and_refilled():
    ex, dm, db = setup(standby=("sql",))
    drain(ex)
    assert len(dm.deployed) == 1 and dm.deployed[0][1] is None
    sb = dm.deployed[0][0]
    ex.request_deploy(KALI, "sql", "default", trigger={"id": 1, "ts": time.time()})
    drain(ex)
    r = rows(db, "DEPLOYED")[0]
    assert r["standby"] is True and r["decoy_id"] == sb
    assert len(dm.deployed) == 2 and ex.standby["sql"]["decoy_id"] != sb
    st = db.db.execute("SELECT attacker_ip, status FROM decoys WHERE decoy_id = ?", (sb,)).fetchone()
    assert st is None or tuple(st) == (KALI, "running")
    ex.stop(retire=True)
    assert len(dm.retired) == 2


def test_handover_state_goes_with_the_account():
    ex, dm, db = setup(standby=("ssh",))
    drain(ex)
    sb = dm.deployed[0][0]
    ex.request_deploy(KALI, "ssh", "rich", [{"user": "test", "password": "pw", "history": ["ls", "id"],
                                             "keys": ["ssh-rsa AAAA x"], "files": []}],
                      trigger={"id": 5, "ts": time.time()})
    drain(ex)
    r = rows(db, "DEPLOYED")[0]
    assert dm.seeded == [(sb, "test", 2)] and r["seeded"][0]["history"] == 2 and r["seeded"][0]["keys"] == 1
    assert "ssh-rsa" not in json.dumps(r) and '"ls"' not in json.dumps(r)
    ex.add_logins(sb, [{"user": "test", "password": "pw", "history": ["ls", "id", "w"], "files": []}])
    drain(ex)
    assert rows(db, "LOGIN_ADDED")[0]["seeded"][0]["user"] == "test"
    ex.stop(retire=False)


def test_ssh_standby_gets_the_attackers_account():
    ex, dm, db = setup(standby=("ssh",))
    drain(ex)
    sb = dm.deployed[0][0]
    ex.request_deploy(KALI, "ssh", "rich", [{"user": "root", "password": "123"}],
                      trigger={"id": 2, "ts": time.time()})
    drain(ex)
    assert dm.logins == [(sb, "root", "123")]
    ex.add_logins(sb, [{"user": "admin2", "password": "pw"}])
    drain(ex)
    assert dm.logins[-1] == (sb, "admin2", "pw") and rows(db, "LOGIN_ADDED")[0]["logins"] == ["admin2"]
    ex.stop(retire=False)


def test_queued_job_counts_for_the_caps():
    ex, dm, db = setup(delay=0.4)
    ex.request_deploy(KALI, "sql", "default", trigger={"id": 1, "ts": time.time()})
    assert ex.counts(KALI, "sql") == (1, True, 1)
    drain(ex)
    time.sleep(0.5)
    assert ex.counts(KALI, "sql") == (1, True, 1)
    ex.stop(retire=False)


def test_failure_is_recorded_and_slot_released():
    ex, dm, db = setup(fail=True)
    ex.request_deploy(KALI, "web", "default", trigger={"id": 3, "ts": time.time()})
    drain(ex)
    r = rows(db, "DEPLOY_FAILED")[0]
    assert r["svc"] == "web" and "simulated" in r["error"] and r["trigger_id"] == 3
    assert ex.counts(KALI, "web") == (0, False, 0)
    ex.stop(retire=False)


def test_test_retire_frees_the_address():
    ex, dm, db = setup(test_retire_after_s=0.3)
    ex.request_deploy(KALI, "sql", "default", trigger={"id": 4, "ts": time.time()})
    drain(ex)
    time.sleep(0.6)
    drain(ex)
    assert rows(db, "RETIRED")[0]["why"] == "test" and ex.counts(KALI, "sql") == (0, False, 0)
    ex.stop(retire=False)


def test_redirect_added_on_deploy_and_removed_on_retire():
    rd = FakeRedirector()
    ex, dm, db = setup(redirector=rd)
    ex.request_deploy(KALI, "ssh", "rich", [{"user": "root", "password": "x"}], trigger={"id": 1, "ts": time.time()})
    drain(ex)
    did = dm.deployed[0][0]
    assert rd.added == [(KALI, 3306, f"172.30.0.11", 3306, did)], rd.added
    assert rd.flushed == 1
    ex.stop(retire=True)
    assert did in rd.removed


def mtd_setup(**kw):
    import random
    import mtd as M
    clk = [1000.0]
    m = M.Mtd(M.Personas(M.load_profiles(), llm_dir="/nonexistent"), rng=random.Random(3), clock=lambda: clk[0],
              idle_s=600, max_defer_s=3600, persona_period_s=7 * 86400, persona_jitter_s=86400,
              tick_s=1800, tick_jitter_s=600, state_path=kw.pop("state_path", None))
    rd = FakeRedirector()
    shared = {"sql": {"port": 3306, "addr": "172.30.0.250"}, "web": {"port": 8080, "addr": "172.30.0.251"}}
    ex, dm, db = setup(redirector=rd, mtd=m, shared=shared, **kw)
    drain(ex)
    return ex, dm, db, rd, m, clk


def test_mtd_first_epoch_applies_shared_content_and_opens_ports():
    ex, dm, db, rd, m, clk = mtd_setup()
    assert m.epoch is not None and m.epoch["id"] == 1
    assert {c[0] for c in dm.content} == {"sql-shared-aa", "web-shared-bb"}
    want = sorted((p, "172.30.0.250" if s == "sql" else "172.30.0.251", 3306 if s == "sql" else 8080)
                  for s, v in m.epoch["view"].items() for p in v)
    assert sorted(rd.opened) == want
    assert rd.mtd_flushed == 1
    r = rows(db, "MTD_ROTATED")[0]
    assert r["epoch"] == 1 and r["persona"] == m.epoch["persona"] and not r["forced"]
    ex.stop(retire=True)
    assert rd.mtd_flushed == 2


def test_mtd_dedicated_decoy_gets_pinned_persona_and_view_before_redirect():
    ex, dm, db, rd, m, clk = mtd_setup()
    m.epoch["view"] = {"sql": [3307], "web": []}
    ex.request_deploy(KALI, "sql", "default", trigger={"id": 1, "ts": time.time()})
    drain(ex)
    did = dm.deployed[0][0]
    assert dm.content[-1][0] == did and dm.content[-1][1] == "sql"
    assert dm.content[-1][2] == m.p.payload("sql", m.epoch["persona"], m.ctx())[:40]
    assert (KALI, 3306, "172.30.0.11", 3306, did) in rd.added
    assert (KALI, 3307, "172.30.0.11", 3306, did) in rd.added
    assert rd.hidden == [(KALI, 3308, did)]
    assert rows(db, "DEPLOYED")[0]["persona"] == m.epoch["persona"]
    ex.stop(retire=False)


def test_mtd_content_failure_retires_without_redirect():
    ex, dm, db, rd, m, clk = mtd_setup()
    dm.content_fail = True
    ex.request_deploy(KALI, "web", "default", trigger={"id": 1, "ts": time.time()})
    drain(ex)
    assert rd.added == [] and dm.retired[-1][1] == "failed"
    assert "content" in rows(db, "DEPLOY_FAILED")[0]["error"]
    assert ex.counts(KALI, "web") == (0, False, 0)
    ex.stop(retire=False)


def test_mtd_rotation_deferred_while_engaged_then_rotates():
    ex, dm, db, rd, m, clk = mtd_setup()
    ex.request_deploy(KALI, "sql", "default", trigger={"id": 1, "ts": time.time()})
    drain(ex)
    first = m.epoch["persona"]
    ex.q.put(("MTD_ROTATE", False)); drain(ex)
    assert m.epoch["id"] == 1 and rows(db, "MTD_DEFERRED")
    did = dm.deployed[0][0]
    ex.q.put(("RETIRE", did, "test")); drain(ex)
    clk[0] += 700
    ex.q.put(("EXPIRE",)); drain(ex)
    assert rows(db, "MTD_UNPINNED")[0]["why"].startswith("no decoy")
    n_content = len(dm.content)
    ex.q.put(("MTD_ROTATE", False)); drain(ex)
    assert m.epoch["id"] == 2 and m.epoch["persona"] != first
    assert len(dm.content) == n_content + 2
    ex.stop(retire=False)


def test_mtd_forced_after_max_defer():
    ex, dm, db, rd, m, clk = mtd_setup()
    ex.request_deploy(KALI, "sql", "default", trigger={"id": 1, "ts": time.time()})
    drain(ex)
    ex.q.put(("MTD_ROTATE", False)); drain(ex)
    clk[0] += 3700
    ex.q.put(("MTD_ROTATE", False)); drain(ex)
    r = [x for x in rows(db, "MTD_ROTATED") if x["epoch"] == 2][0]
    assert r["forced"] is True and any("pinned" in b for b in r["busy"])
    ex.stop(retire=False)


def test_mtd_tick_adds_rows_and_log_on_the_shared_decoys():
    ex, dm, db, rd, m, clk = mtd_setup()
    n = len(dm.content)
    ex.q.put(("MTD_TICK",)); drain(ex)
    assert len(m.epoch["ticks"]) == 1
    assert dm.content[n][0] == "sql-shared-aa" and dm.content[n][2].startswith(b"SET SESSION sql_log_off")
    assert dm.files[-1][:3] == ("web-shared-bb", "/tmp/www/logs/app.log", "nginx")
    r = rows(db, "MTD_TICK")[0]
    assert r["tick"] == 1 and r["persona"] == m.epoch["persona"] and r["rows"] >= 1
    ex.stop(retire=False)


def test_mtd_resumes_a_saved_epoch_on_start():
    path = os.path.join(tempfile.mkdtemp(prefix="acdf_res_"), "mtd_state.json")
    ex, dm, db, rd, m, clk = mtd_setup(state_path=path)
    first = dict(m.epoch)
    ex.q.put(("MTD_TICK",)); drain(ex)
    ex.stop(retire=False)
    ex2, dm2, db2, rd2, m2, clk2 = mtd_setup(state_path=path)
    assert m2.epoch["id"] == first["id"] and m2.epoch["persona"] == first["persona"]
    assert len(m2.epoch["ticks"]) == 1 and rows(db2, "MTD_RESUMED") and not rows(db2, "MTD_ROTATED")
    want = sorted(p for v in first["view"].values() for p in v)
    assert sorted(x[0] for x in rd2.opened) == want
    ex2.stop(retire=False)


def test_idle_time_per_service():
    rd = FakeRedirector(conns=0)
    ex, dm, db = setup(redirector=rd, idle_s=600, idle_by_svc={"ssh": 1800})
    ex.request_deploy(KALI, "ssh", "rich", [{"user": "root", "password": "x"}], trigger={"id": 1, "ts": time.time()})
    ex.request_deploy(KALI, "sql", "default", trigger={"id": 2, "ts": time.time()})
    drain(ex)
    with ex.lock:
        for a in ex.assigned.values():
            a["last_active"] -= 900
    ex.q.put(("EXPIRE",)); drain(ex)
    left = {a["svc"] for a in ex.assigned.values()}
    assert left == {"ssh"}, left
    ex.stop(retire=False)


if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for t in tests:
        t()
        print(f"  PASS {t.__name__}")
    print(f"[+] {len(tests)} tests passed")
