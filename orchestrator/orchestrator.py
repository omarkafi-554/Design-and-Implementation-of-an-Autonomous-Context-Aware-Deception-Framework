#!/usr/bin/env python3
import argparse
import csv
import os
import queue
import signal
import sys
import threading
import time

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
from live_classify import Classifier, fv2
from state_db import StateDB
import policy
import handover
from probe_watcher import ProbeWatcher

DEFAULT_RUNTIME = {
    "host_ip": "192.168.71.128",
    "mode": "log_only",
    "asa_report": "docs/asa_report.csv",
    "probe": {"watched": {3306: "sql", 8080: "web", 5432: None, 6379: None},
              "states": ["REJ", "S0"], "window_s": 60},
    "policy": {"theta_high": 1.0, "per_ip_cap": 2, "max_decoys": 3},
    "decoys": {"standby": [], "test_retire_after_s": 0},
    "redirect": {"idle_s": 600, "max_s": 3600, "monitor_s": 60, "idle_by_svc": {"ssh": 1800}},
    "mtd": {"enabled": True, "persona_period_s": 7 * 86400, "persona_jitter_s": 86400,
            "tick_s": 1800, "tick_jitter_s": 600, "max_defer_s": 3600,
            "pool": {"sql": [3307, 3308], "web": [8000, 8081, 8888]}, "state": "mtd_state.json"},
    "shared": {"sql": {"port": 3306, "addr": "172.30.0.250"}, "web": {"port": 8080, "addr": "172.30.0.251"}},
}


def load_runtime(path):
    cfg = {k: (dict(v) if isinstance(v, dict) else v) for k, v in DEFAULT_RUNTIME.items()}
    if path and os.path.exists(path):
        user = yaml.safe_load(open(path)) or {}
        for k, v in user.items():
            if isinstance(v, dict) and isinstance(cfg.get(k), dict):
                cfg[k].update(v)
            else:
                cfg[k] = v
    cfg["probe"]["watched"] = {int(p): (s or None) for p, s in cfg["probe"]["watched"].items()}
    cfg["shared"] = {s: {"port": int(c["port"]), "addr": c["addr"]} for s, c in (cfg.get("shared") or {}).items()}
    return cfg


def shared_ports(rt):
    w = rt["probe"]["watched"]
    return {c["port"] for s, c in rt["shared"].items() if w.get(c["port"]) == s}


def load_asa(path):
    path = path if os.path.isabs(path) else os.path.join(ROOT, path)
    if not os.path.exists(path):
        return None, set()
    with open(path, newline="") as f:
        rows = list(csv.DictReader(f))
    real = {int(r["port"].split("/")[0]) for r in rows
            if r.get("risk") != "HONEYPOT" and r["port"].endswith("/tcp")}
    return rows, real


def _size(path):
    try:
        return os.path.getsize(path)
    except OSError:
        return None


class Session:
    __slots__ = ("sid", "src_ip", "username", "login_ts", "started", "cmds", "verdict", "closed")

    def __init__(self, sid, t):
        self.sid, self.started = sid, t
        self.src_ip = self.username = self.login_ts = self.verdict = None
        self.cmds, self.closed = [], False


class NoExecutor:
    def counts(self, ip, svc):
        return 0, False, 0

    def ssh_decoy_of(self, ip):
        return None

    def request_deploy(self, *a, **k):
        return None

    def add_logins(self, *a, **k):
        return None


class Orchestrator:
    def __init__(self, classifier, db, runtime=None, executor=None, real_ports=(), out=print, mtd=None):
        self.clf, self.db, self.out = classifier, db, out
        self.rt = runtime or load_runtime(None)
        self.mtd = mtd
        if mtd is not None:
            for p, svc in mtd.alias_ports().items():
                self.rt["probe"]["watched"].setdefault(p, svc)
        self.mode = self.rt["mode"]
        self.ex = executor if (executor is not None and self.mode == "deploy") else NoExecutor()
        self.real_ports = set(real_ports)
        pr = self.rt["probe"]
        self.watcher = ProbeWatcher(self.rt["host_ip"], pr["watched"], pr["states"], pr["window_s"])
        self.shared_ports = shared_ports(self.rt) - self.real_ports
        self.ctx = {}
        self.logins = {}
        self.hs = handover.HandoverState()
        self.stats = {"cowrie_events": 0, "zeek_conns": 0, "zeek_fast": 0, "probes": 0, "decisions": 0,
                      "deploy_requests": 0, "sessions_closed": 0, "mtd_stale": 0}

    def open_for(self, ip):
        if self.mtd is None:
            return set(self.shared_ports)
        return set(self.shared_ports) | (set(self.mtd.open_ports(ip)) - self.real_ports)

    def closed_alias(self, ip, port):
        return (self.mtd is not None and port in self.mtd.alias_ports()
                and port not in self.mtd.open_ports(ip))

    def handle(self, item):
        kind, t, ev = item
        if kind == "COWRIE_EVENT":
            self.stats["cowrie_events"] += 1
            self.on_cowrie(t, ev)
        elif kind == "ZEEK_CONN":
            self.stats["zeek_conns"] += 1
            self.on_zeek(t, ev)
        elif kind == "ZEEK_FAST":
            self.stats["zeek_fast"] += 1
            self.on_fast(t, ev)

    def on_cowrie(self, t, ev):
        sid, eid = ev["session"], ev["eventid"]
        s = self.ctx.get(sid)
        if s is None:
            s = self.ctx[sid] = Session(sid, t)
        s.src_ip = s.src_ip or ev.get("src_ip")
        if eid == "cowrie.login.success":
            if s.login_ts is None:
                s.username, s.login_ts = ev.get("username"), t
            self.hs.on_login(sid, s.src_ip, ev.get("username"))
            self.remember_login(s.src_ip, ev.get("username"), ev.get("password"))
        elif eid == "cowrie.command.input":
            s.cmds.append((t, ev.get("input")))
            self.hs.on_command(sid, ev.get("input"))
            if s.verdict is None:
                self.try_classify(s, t)
        elif eid in ("cowrie.session.file_download", "cowrie.session.file_upload"):
            self.hs.on_file(sid, ev)
        elif eid == "cowrie.session.closed":
            did = self.ex.ssh_decoy_of(s.src_ip) if s.src_ip else None
            if did and s.username:
                self.ex.add_logins(did, self.logins_of(s.src_ip))
            self.hs.on_close(sid)
            self.close(s, t)

    def remember_login(self, ip, user, password):
        if not ip or not user:
            return
        known = self.logins.setdefault(ip, {})
        new = known.get(user) != password
        known[user] = password
        did = self.ex.ssh_decoy_of(ip)
        if new and did:
            self.ex.add_logins(did, [x for x in self.logins_of(ip) if x["user"] == user])

    def logins_of(self, ip):
        return [{"user": u, "password": p, **self.hs.export(ip, u, _size)}
                for u, p in self.logins.get(ip, {}).items()]

    def try_classify(self, s, t):
        t0 = time.perf_counter()
        r = self.clf.classify(s.cmds, s.login_ts)
        if r["reason"].startswith("pending:"):
            return
        s.verdict = r["verdict"]
        _, has, _ = self.ex.counts(s.src_ip, "ssh")
        d = policy.decide(r["verdict"], r["p_human"], r["model"], has,
                          theta_high=self.rt["policy"]["theta_high"])
        latency_ms = (time.perf_counter() - t0) * 1000.0
        reason = {"verdict": r["verdict"], "p_human": r["p_human"], "model": r["model"],
                  "n_lines": r["n_lines"], "why": r["reason"], "policy": d["reason"],
                  "profile": d["profile"], "mode": self.mode,
                  "lag_s": round(time.time() - t, 3)}
        did = self.db.log_decision("COWRIE_EVENT", d["action"], s.src_ip, s.sid, reason,
                                   round(latency_ms, 3), ts=t,
                                   session={"src_ip": s.src_ip, "username": s.username,
                                            "started": s.started, "n_lines": r["n_lines"],
                                            "verdict": r["verdict"], "p_human": r["p_human"],
                                            "model_name": r["model"],
                                            "features_json": r.get("features")})
        self.stats["decisions"] += 1
        self.out(f"[decision] {s.sid} {s.src_ip} user={s.username} -> {r['verdict']} "
                 f"(p={r['p_human']}) -> {d['action']} ({latency_ms:.1f} ms)")
        if d["action"] == policy.DEPLOY and self.mode == "deploy":
            self.ex.request_deploy(s.src_ip, "ssh", d["profile"], self.logins_of(s.src_ip),
                                   trigger={"id": did, "ts": t})
            self.stats["deploy_requests"] += 1

    def on_zeek(self, t, rec):
        p = self.watcher.check(rec)
        if p is None or self.closed_alias(p["ip"], p["port"]):
            return
        self.stats["probes"] += 1
        svc = self.rt["probe"]["watched"].get(p["port"])
        n_ip, has, total = self.ex.counts(p["ip"], svc)
        pol = self.rt["policy"]
        d = policy.decide_probe(p["ip"], p["port"], self.rt["probe"]["watched"], self.real_ports,
                                n_ip, has, total, pol["per_ip_cap"], pol["max_decoys"], self.open_for(p["ip"]))
        reason = {"probe": p, "policy": d["reason"], "mode": self.mode,
                  "lag_s": round(time.time() - p["ts"], 3)}
        did = self.db.log_decision("PROBE", d["action"], p["ip"], None, reason, None, ts=p["ts"])
        self.stats["decisions"] += 1
        self.out(f"[probe]    {p['ip']} -> port {p['port']} ({p['state']}) -> {d['action']}"
                 f" (Zeek lag {reason['lag_s']} s)")
        if d["action"] == policy.DEPLOY and self.mode == "deploy":
            self.ex.request_deploy(p["ip"], d["svc"], d["profile"], trigger={"id": did, "ts": p["ts"]})
            self.stats["deploy_requests"] += 1

    def on_fast(self, t, rec):
        p = self.watcher.check_fast(rec)
        if p is None:
            return
        if self.closed_alias(p["ip"], p["port"]):
            if p["stage"] == "syn":
                self.on_closed_alias(p)
            return
        open_ = self.open_for(p["ip"])
        if p["port"] not in open_:
            return
        self.stats["probes"] += 1
        w = self.rt["probe"]["watched"]
        n_ip, has, total = self.ex.counts(p["ip"], w.get(p["port"]))
        pol = self.rt["policy"]
        d = policy.decide_fast(p["stage"], p["ip"], p["port"], w, open_, self.real_ports,
                               n_ip, has, total, pol["per_ip_cap"], pol["max_decoys"])
        reason = {"probe": p, "policy": d["reason"], "mode": self.mode,
                  "lag_s": round(time.time() - p["ts"], 3)}
        did = self.db.log_decision("PROBE_FAST", d["action"], p["ip"], None, reason, None, ts=p["ts"])
        self.stats["decisions"] += 1
        self.out(f"[fast]     {p['ip']} -> port {p['port']} ({p['stage']}) -> {d['action']}"
                 f" (Zeek lag {reason['lag_s']} s)")
        if d["action"] == policy.DEPLOY and self.mode == "deploy":
            self.ex.request_deploy(p["ip"], d["svc"], d["profile"], trigger={"id": did, "ts": p["ts"]})
            self.stats["deploy_requests"] += 1

    def on_closed_alias(self, p):
        since = self.mtd.stale_since(p["port"])
        ep = self.mtd.epoch or {}
        action = "MTD_STALE" if since is not None else policy.LOG_PROBE
        reason = {"probe": p, "epoch": ep.get("id"), "mode": self.mode,
                  "why": (f"alias port closed {round(p['ts'] - since)} s ago: re-used scan" if since is not None
                          else "alias port closed in this epoch")}
        self.db.log_decision("PROBE_FAST", action, p["ip"], None, reason, None, ts=p["ts"])
        self.stats["decisions"] += 1
        if since is not None:
            self.stats["mtd_stale"] += 1
        self.out(f"[mtd]      {p['ip']} -> port {p['port']} (closed alias) -> {action}")

    def close(self, s, t):
        lines, _, _ = fv2.input_lines(s.cmds)
        self.db.upsert_session(s.sid, src_ip=s.src_ip, username=s.username, started=s.started,
                               ended=t, n_lines=len(lines))
        self.stats["sessions_closed"] += 1
        self.out(f"[closed]   {s.sid} {s.src_ip} lines={len(lines)} verdict={s.verdict}")
        del self.ctx[s.sid]

    def run(self, q, stop, watch=(), check_s=5.0):
        self.fatal, next_check = None, time.time() + check_s
        while not stop.is_set():
            if watch and time.time() >= next_check:
                next_check = time.time() + check_s
                dead = [t.name for t in watch if not t.is_alive()]
                if dead:
                    self.fatal = ", ".join(dead)
                    self.out(f"[fatal] thread stopped: {self.fatal}; exiting so the service restarts it")
                    stop.set()
                    break
            try:
                item = q.get(timeout=0.5)
            except queue.Empty:
                continue
            try:
                self.handle(item)
            except Exception as e:
                self.out(f"[error] {type(e).__name__}: {e} on {item[0]}")


def single_instance(path):
    import fcntl
    f = open(path, "a+")
    try:
        fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        f.close()
        return None
    f.seek(0)
    f.truncate()
    f.write(str(os.getpid()))
    f.flush()
    return f


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", default=os.path.join(HERE, "config.yaml"))
    ap.add_argument("--runtime", default=os.path.join(HERE, "runtime.yaml"))
    ap.add_argument("--mode", choices=("log_only", "deploy"), help="overrides runtime.yaml")
    a = ap.parse_args()
    lock = single_instance(os.path.join(HERE, ".orchestrator.lock"))
    if lock is None:
        sys.exit("[-] another orchestrator is running (the acdf-orchestrator service or a manual run): "
                 "stop it first (acdf stop)")
    if a.runtime and not os.path.exists(a.runtime):
        print(f"[!] runtime file {a.runtime} not found: using the built-in defaults")
    cfg = yaml.safe_load(open(a.config))
    rt = load_runtime(a.runtime)
    if a.mode:
        rt["mode"] = a.mode
    paths = cfg.get("paths", {})
    from ingest_cowrie import CowrieReader, DEFAULT_PATH as COWRIE
    from ingest_zeek import ZeekConnReader, ProbeFastReader, DEFAULT_PATH as ZEEK, FAST_PATH

    clf = Classifier(a.config)
    db = StateDB(os.path.expanduser(paths.get("db", os.path.join(HERE, "acdf.db"))))
    services, real = load_asa(rt["asa_report"])
    if services is None:
        print(f"[!] attack surface report {rt['asa_report']} not found: no real service is protected "
              f"from shadowing. Run the scan first (runbook step 2).")
    else:
        db.log_scan(services)
        print(f"[+] attack surface: real TCP services on {sorted(real) or 'none'}")
    executor, mtd = None, None
    if rt["mode"] == "deploy":
        from decoy_manager import DecoyManager
        from actions import Executor
        from redirector import Redirector
        dm = DecoyManager(db)
        problems = dm.preflight()
        if problems:
            sys.exit("[-] isolation not ready, refusing deploy mode: " + "; ".join(problems))
        rd = Redirector(db=db, host_ip=rt["host_ip"])
        prob = rd.check_baseline()
        if prob:
            print(f"[!] redirector baseline: {prob}\n    (run: sudo /usr/local/sbin/acdf-redirect check-baseline). "
                  "Deploying decoys but NOT moving traffic.")
            rd = __import__("redirector").NoRedirector()
        rexp = rt.get("redirect", {})
        m = rt.get("mtd") or {}
        if m.get("enabled", True):
            from mtd import Mtd, Personas, load_profiles
            from decoy_manager import CATALOG
            personas = Personas(load_profiles(), org=CATALOG["web"]["env"].get("DECOY_ORG", "ACME Corp"))
            if "period_s" in m and "persona_period_s" not in m:
                print("[!] runtime mtd.period_s is the Week 6 key; Week 6b uses persona_period_s and tick_s")
            state = m.get("state", "mtd_state.json")
            mtd = Mtd(personas, m.get("pool"), real, m.get("persona_period_s", 7 * 86400),
                      m.get("persona_jitter_s", 86400), m.get("tick_s", 1800), m.get("tick_jitter_s", 600),
                      rexp.get("idle_s", 600), m.get("max_defer_s", 3600),
                      state_path=state if os.path.isabs(state) else os.path.join(HERE, state))
            print(f"[+] MTD: {len(personas.names)} personas, alias ports {sorted(mtd.alias_ports())}, "
                  f"persona every {m.get('persona_period_s', 7 * 86400)} +- {m.get('persona_jitter_s', 86400)} s, "
                  f"tick every {m.get('tick_s', 1800)} +- {m.get('tick_jitter_s', 600)} s")
        from peer_guard import PeerGuard, HELPER as PEER_HELPER
        if not os.path.exists(PEER_HELPER):
            sys.exit(f"[-] {PEER_HELPER} missing: decoys on decoynet could reach each other, refusing deploy mode")
        peer = PeerGuard()
        executor = Executor(dm, db, rt["decoys"]["standby"], rt["decoys"]["test_retire_after_s"],
                            redirector=rd, idle_s=rexp.get("idle_s", 600),
                            max_s=rexp.get("max_s", 3600), monitor_s=rexp.get("monitor_s", 60),
                            mtd=mtd, shared=rt["shared"], idle_by_svc=rexp.get("idle_by_svc"),
                            peer=peer).start()
        for svc, st in dm.shared_status(rt["shared"]).items():
            if st["state"] == "up":
                print(f"[+] shared {svc}: {st['decoy_id']} at {st['addr']} answers host port {st['host_port']}")
            else:
                print(f"[!] shared {svc} is {st['state']}: run  python3 orchestrator/decoy_manager.py shared up")
    sp = shared_ports(rt)
    if sp & real:
        print(f"[!] shared ports {sorted(sp & real)} are served by a real service: never shadowed, ignored")

    q, stop = queue.Queue(), threading.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: stop.set())
    watch = [CowrieReader(q, os.path.expanduser(paths.get("cowrie_json", COWRIE))).start(stop),
             ZeekConnReader(q, paths.get("zeek_conn", ZEEK)).start(stop),
             ProbeFastReader(q, paths.get("zeek_fast", FAST_PATH)).start(stop)]
    if executor is not None:
        watch.append(executor.thread)
    d = clf.describe()
    print(f"[+] orchestrator up: model {list(d['models'])}, k = {d['k']}, theta = {d['theta']}, "
          f"mode = {rt['mode']}, standby = {rt['decoys']['standby']}, db = {db.path}")
    orch = Orchestrator(clf, db, rt, executor, real, mtd=mtd)
    orch.run(q, stop, watch=watch)
    if executor is not None:
        print("[+] stopping: retiring decoys (evidence first) ...")
        executor.stop(retire=True)
    print(f"\n[+] stopped: {orch.stats}, open sessions {len(orch.ctx)}")
    db.close()
    if orch.fatal:
        sys.exit(3)


if __name__ == "__main__":
    main()
