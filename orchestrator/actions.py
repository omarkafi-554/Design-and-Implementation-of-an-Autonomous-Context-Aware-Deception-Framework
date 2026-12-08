#!/usr/bin/env python3
import queue
import threading
import time

from decoy_manager import LOGIN_RE, DecoyError
from redirector import NoRedirector

STOP = object()


def valid_logins(logins):
    ok, skipped = [], []
    for x in logins or []:
        (ok if LOGIN_RE.match(x.get("user") or "") else skipped).append(x)
    return ok, [x.get("user") for x in skipped]


class Executor:
    def __init__(self, dm, db, standby=(), test_retire_after_s=0, out=print, redirector=None,
                 idle_s=600, max_s=3600, monitor_s=60, mtd=None, shared=None, idle_by_svc=None, peer=None):
        self.dm, self.db, self.out = dm, db, out
        from peer_guard import NoPeerGuard
        self.peer = peer if peer is not None else NoPeerGuard()
        self.mtd, self.shared = mtd, dict(shared or {})
        self.shared_seen = {}
        self.standby_svcs = tuple(standby)
        self.test_retire = float(test_retire_after_s or 0)
        self.redir = redirector if redirector is not None else NoRedirector()
        self.idle_s, self.max_s, self.monitor_s = float(idle_s), float(max_s), float(monitor_s)
        self.idle_by_svc = {k: float(v) for k, v in (idle_by_svc or {}).items()}
        self.q = queue.Queue()
        self.lock = threading.Lock()
        self.assigned = {}
        self.pending = {}
        self.standby = {}
        self.timers = []
        self.thread = threading.Thread(target=self._run, name="executor", daemon=True)

    def start(self):
        self.thread.start()
        self.q.put(("CLEANUP",))
        if self.mtd is not None:
            self.q.put(("MTD_START",))
        for svc in self.standby_svcs:
            self.q.put(("REFILL", svc))
        self._arm_monitor()
        return self

    def _arm_monitor(self):
        self._later(self.monitor_s, ("EXPIRE",))

    def _later(self, delay, job):
        t = threading.Timer(delay, lambda: self.q.put(job))
        t.daemon = True
        t.start()
        self.timers.append(t)
        self.timers = [x for x in self.timers if x.is_alive()]

    def counts(self, ip, svc):
        with self.lock:
            mine = [a for a in self.assigned.values() if a["ip"] == ip]
            pend_ip = sum(n for (i, _), n in self.pending.items() if i == ip)
            has = any(a["svc"] == svc for a in mine) or self.pending.get((ip, svc), 0) > 0
            total = len(self.assigned) + sum(self.pending.values())
            return len(mine) + pend_ip, has, total

    def request_deploy(self, ip, svc, profile, logins=None, trigger=None):
        with self.lock:
            self.pending[(ip, svc)] = self.pending.get((ip, svc), 0) + 1
        self.q.put(("DEPLOY", ip, svc, profile, list(logins or []), dict(trigger or {})))

    def ssh_decoy_of(self, ip):
        with self.lock:
            for did, a in self.assigned.items():
                if a["ip"] == ip and a["svc"] == "ssh":
                    return did
        return None

    def add_logins(self, decoy_id, logins):
        self.q.put(("LOGIN", decoy_id, list(logins)))

    def stop(self, retire=True):
        for t in self.timers:
            t.cancel()
        self.q.put((STOP, retire))
        self.thread.join(timeout=120)

    def _run(self):
        while True:
            job = self.q.get()
            if job[0] is STOP:
                if job[1]:
                    self._retire_everything()
                return
            try:
                getattr(self, "_job_" + job[0].lower())(*job[1:])
            except Exception as e:
                self.out(f"[executor] {job[0]} failed: {type(e).__name__}: {e}")

    def _log(self, action, ip, reason):
        self.db.log_decision("DECOY", action, ip, None, reason, None)

    def _release(self, ip, svc):
        with self.lock:
            n = self.pending.get((ip, svc), 0) - 1
            if n > 0:
                self.pending[(ip, svc)] = n
            else:
                self.pending.pop((ip, svc), None)

    def _job_deploy(self, ip, svc, profile, logins, trigger):
        t0 = time.time()
        why = getattr(self.redir, "protected", lambda _ip: None)(ip)
        if why is not None:
            self._release(ip, svc)
            self._log("DEPLOY_SKIPPED", ip, {"svc": svc, "why": f"address is protected: {why}",
                                             "trigger_id": trigger.get("id")})
            self.out(f"[executor] no {svc} decoy for {ip}: {why}")
            return
        logins, skipped = valid_logins(logins) if svc == "ssh" else ([], [])
        sb = self.standby.pop(svc, None)
        try:
            seeded = []
            if sb is not None:
                for x in logins:
                    seeded.append(self.dm.prepare_account(sb["decoy_id"], x))
                self.db.assign_decoy(sb["decoy_id"], ip, profile={"name": profile, "standby": True,
                                                                 "logins": [x["user"] for x in logins]})
                info = dict(sb, attacker_ip=ip)
            else:
                info = self.dm.deploy(svc, attacker_ip=ip, profile={"name": profile},
                                      logins=logins or None)
                seeded = info.get("seeded", [])
        except Exception as e:
            self._release(ip, svc)
            if sb is not None:
                try:
                    self.dm.retire(sb["decoy_id"], status="failed")
                except Exception:
                    pass
            self._log("DEPLOY_FAILED", ip, {"svc": svc, "error": str(e), "trigger_id": trigger.get("id"),
                                            "standby": sb is not None})
            self.out(f"[executor] deploy {svc} for {ip} failed: {e}")
            if svc in self.standby_svcs:
                self.q.put(("REFILL", svc))
            return
        pin, content_s = None, None
        if self.mtd is not None:
            pin = self.mtd.pin(ip)
            if pin is not None and svc in self.mtd.pool:
                try:
                    content_s = self.dm.apply_content(info["decoy_id"], svc,
                                                      self.mtd.p.payload(svc, pin["persona"], self.mtd.ctx(pin)))
                except Exception as e:
                    self._release(ip, svc)
                    self.dm.retire(info["decoy_id"], status="failed")
                    self._log("DEPLOY_FAILED", ip, {"svc": svc, "error": f"content: {e}",
                                                    "trigger_id": trigger.get("id")})
                    self.out(f"[executor] {info['decoy_id']}: persona not applied, retired: {e}")
                    return
        done = time.time()
        now = done
        with self.lock:
            self.assigned[info["decoy_id"]] = {"ip": ip, "svc": svc, "info": info,
                                               "deployed_at": now, "last_active": now}
        self._release(ip, svc)
        reason = {"decoy_id": info["decoy_id"], "svc": svc, "addr": info["addr"], "port": info["port"],
                  "standby": sb is not None, "profile": profile,
                  "logins": [x["user"] for x in logins], "logins_skipped": skipped, "seeded": seeded,
                  "deploy_s": round(done - t0, 3), "container_ready_s": info.get("ready_s"),
                  "trigger_id": trigger.get("id"),
                  "persona": pin["persona"] if pin else None, "content_s": content_s,
                  "trigger_to_ready_s": round(done - trigger["ts"], 3) if trigger.get("ts") else None}
        self._log("DEPLOYED", ip, reason)
        try:
            self.redir.add(ip, info["port"], info["addr"], info["port"], info["decoy_id"])
        except Exception as e:
            self.out(f"[redirect] add failed for {info['decoy_id']}: {type(e).__name__}: {e}")
            self._log("REDIRECT_FAILED", ip, {"decoy_id": info["decoy_id"], "svc": svc, "error": str(e)})
            self._job_retire(info["decoy_id"], f"redirect failed: {e}")
            if svc in self.standby_svcs:
                self.q.put(("REFILL", svc))
            return
        try:
            if pin is not None and svc in self.mtd.pool:
                mine = set(pin["view"].get(svc, []))
                for p in self.mtd.pool[svc]:
                    if p in mine:
                        self.redir.add(ip, p, info["addr"], info["port"], info["decoy_id"])
                    else:
                        self.redir.hide(ip, p, info["decoy_id"])
        except Exception as e:
            self.out(f"[redirect] alias ports failed for {info['decoy_id']}: {type(e).__name__}: {e}")
        self._peer_link(info["decoy_id"], ip, info.get("addr"))
        self.out(f"[executor] {info['decoy_id']} for {ip} ready "
                 f"({'standby' if sb else 'cold start'}, {reason['deploy_s']} s; "
                 f"trigger -> ready {reason['trigger_to_ready_s']} s)")
        if self.test_retire > 0:
            t = threading.Timer(self.test_retire, lambda d=info["decoy_id"]: self.q.put(("RETIRE", d, "test")))
            t.daemon = True
            t.start()
            self.timers.append(t)
        if svc in self.standby_svcs:
            self.q.put(("REFILL", svc))

    def _peer_link(self, decoy_id, ip, addr):
        if not self.peer.active or not addr:
            return
        with self.lock:
            own = [(d, a["info"].get("addr")) for d, a in self.assigned.items()
                   if a["ip"] == ip and d != decoy_id and a["info"].get("addr")]
        shared = [v["addr"] for v in self.shared.values() if v.get("addr")]
        try:
            n = self.peer.link(decoy_id, addr, own, shared)
            self.out(f"[isolate] {decoy_id}: {n} allow rule(s) (own decoys {len(own)}, shared {len(shared)})")
        except Exception as e:
            self.out(f"[isolate] link failed for {decoy_id}: {type(e).__name__}: {e}")

    def _job_cleanup(self):
        try:
            self.peer.init()
        except Exception as e:
            self.out(f"[isolate] init failed: {type(e).__name__}: {e}")
        try:
            self.redir.flush()
            self.redir.mtd_flush()
        except Exception as e:
            self.out(f"[redirect] flush failed: {type(e).__name__}: {e}")
        try:
            left = self.dm.list()
            for d in left:
                self.dm.retire(d["decoy_id"], status="stale")
            if left:
                self.out(f"[executor] cleaned up {len(left)} leftover decoy(s)")
        except Exception as e:
            self.out(f"[executor] cleanup failed: {type(e).__name__}: {e}")

    def _job_expire(self):
        now = time.time()
        with self.lock:
            items = [(did, dict(a)) for did, a in self.assigned.items()]
        status = getattr(self.dm, "status", None)
        for did, a in items:
            addr = a["info"].get("addr")
            age = now - a.get("deployed_at", now)
            why = None
            try:
                st = status(did) if status else None
            except Exception:
                st = None
            if st and st != "running":
                why = f"container {st}"
            elif age > self.max_s:
                why = f"max age {int(self.max_s)}s"
            else:
                active = self.redir.active_conns(addr) if addr else 0
                if active > 0:
                    if self.mtd is not None:
                        self.mtd.touch(a["ip"])
                    with self.lock:
                        if did in self.assigned:
                            self.assigned[did]["last_active"] = now
                elif now - a.get("last_active", now) > self.idle_by_svc.get(a["svc"], self.idle_s):
                    why = f"idle {int(self.idle_by_svc.get(a['svc'], self.idle_s))}s"
            if why:
                self.out(f"[executor] expiring {did}: {why}")
                self._job_retire(did, why)
        if self.mtd is not None:
            with self.lock:
                ips = {a["ip"] for a in self.assigned.values()}
            for ip in self.mtd.expire_pins(ips):
                self._log("MTD_UNPINNED", ip, {"why": f"no decoy and idle {int(self.mtd.idle)}s"})
            self._check_shared()
        self._arm_monitor()

    def _shared_busy(self):
        busy = []
        for svc, c in self.shared.items():
            if svc in self.mtd.pool and self.redir.active_conns(c["addr"]) > 0:
                busy.append(f"shared {svc} has an open connection")
        return busy

    def _apply_shared(self, persona, ctx=None):
        ids, done = self.dm.shared_ids(self.shared), {}
        for svc in self.mtd.pool:
            if svc in ids:
                did, _addr, started = ids[svc]
                done[svc] = self.dm.apply_content(did, svc, self.mtd.p.payload(svc, persona, ctx))
                self.shared_seen[svc] = (did, started)
        return done

    def _snapshot_shared(self, old):
        snap = getattr(self.dm, "snapshot_sql", None)
        if old is None or snap is None or "sql" not in self.mtd.pool:
            return
        ids = self.dm.shared_ids(self.shared)
        if "sql" not in ids:
            return
        tag = f"epoch{old['id']}-{old['persona']}"
        try:
            path = snap(ids["sql"][0], tag)
            self._log("MTD_SNAPSHOT", None, {"decoy_id": ids["sql"][0], "epoch": old["id"], "file": path})
        except Exception as e:
            self.out(f"[mtd] shared sql not saved before epoch {old['id']} ended: {type(e).__name__}: {e}")
            self._log("MTD_SNAPSHOT_FAILED", None, {"decoy_id": ids["sql"][0], "epoch": old["id"],
                                                    "error": str(e)})

    def _job_mtd_rotate(self, first=False):
        busy = [] if first else [f"pinned {ip}" for ip in self.mtd.engaged()] + self._shared_busy()
        go, forced = self.mtd.may_rotate(busy)
        if not go:
            if self.mtd.deferred_since is not None and not getattr(self, "_defer_logged", False):
                self._log("MTD_DEFERRED", None, {"busy": busy[:10]})
                self.out(f"[mtd] rotation deferred: {', '.join(busy[:3])}")
                self._defer_logged = True
            self._later(self.monitor_s, ("MTD_ROTATE", False))
            return
        self._defer_logged = False
        ep = self.mtd.plan()
        old = self.mtd.epoch
        self._snapshot_shared(old)
        t0 = time.time()
        ep["started"] = self.mtd.clock()
        try:
            content = self._apply_shared(ep["persona"], {"epoch": ep["id"], "started": ep["started"], "ticks": []})
        except Exception as e:
            self.out(f"[mtd] epoch {ep['id']} not applied: {e}")
            self._log("MTD_FAILED", None, {"epoch": ep["id"], "persona": ep["persona"], "error": str(e)})
            if old is not None:
                try:
                    self._apply_shared(old["persona"], self.mtd.ctx())
                except Exception:
                    pass
            self._later(self.monitor_s, ("MTD_ROTATE", first))
            return
        opened, closed = self.mtd.port_diff(ep)
        for p, svc in sorted(opened.items()):
            try:
                self.redir.mtd_open(p, self.shared[svc]["addr"], self.shared[svc]["port"])
            except Exception as e:
                ep["view"][svc] = [x for x in ep["view"][svc] if x != p]
                self.out(f"[mtd] port {p} not opened: {e}")
        for p in sorted(closed):
            try:
                self.redir.mtd_close(p)
            except Exception as e:
                self.out(f"[mtd] port {p} not closed: {e}")
        self.mtd.commit(ep)
        delay = max(60.0, self.mtd.epoch["rotate_at"] - self.mtd.clock())
        self._log("MTD_ROTATED", None, {"epoch": ep["id"], "persona": ep["persona"], "view": ep["view"],
                                         "opened": sorted(opened), "closed": sorted(closed),
                                         "content_s": content, "forced": forced, "busy": busy[:10],
                                         "apply_s": round(time.time() - t0, 3), "next_in_s": round(delay)})
        self.out(f"[mtd] epoch {ep['id']}: persona {ep['persona']}, alias ports "
                 f"{sorted(p for v in ep['view'].values() for p in v) or 'none'}"
                 f"{' (forced)' if forced else ''}; next in {round(delay)} s")
        self._later(delay, ("MTD_ROTATE", False))

    def _job_mtd_start(self):
        if not self.mtd.load():
            self._job_mtd_rotate(True)
        else:
            ep = self.mtd.epoch
            try:
                content = self._apply_shared(ep["persona"], self.mtd.ctx())
            except Exception as e:
                content = {"error": str(e)}
                self.out(f"[mtd] resume: content not applied: {e}")
            for svc, ports in ep["view"].items():
                for p in ports:
                    try:
                        self.redir.mtd_open(p, self.shared[svc]["addr"], self.shared[svc]["port"])
                    except Exception as e:
                        self.out(f"[mtd] port {p} not opened: {e}")
            delay = max(60.0, ep["rotate_at"] - self.mtd.clock())
            self._log("MTD_RESUMED", None, {"epoch": ep["id"], "persona": ep["persona"], "view": ep["view"],
                                             "ticks": len(ep["ticks"]), "content_s": content,
                                             "next_in_s": round(delay)})
            self.out(f"[mtd] resumed epoch {ep['id']}: persona {ep['persona']}, {len(ep['ticks'])} ticks, "
                     f"alias ports {sorted(p for v in ep['view'].values() for p in v) or 'none'}; "
                     f"next persona in {round(delay)} s")
            self._later(delay, ("MTD_ROTATE", False))
        self._later(self.mtd.next_tick_delay(), ("MTD_TICK",))

    def _job_mtd_tick(self):
        try:
            if self.mtd.epoch is None:
                return
            persona, one, full = self.mtd.add_tick()
            ids = self.dm.shared_ids(self.shared)
            p = self.mtd.p
            rows = len(p.tick_rows(persona, one["epoch"], *one["ticks"][0]))
            if "sql" in ids and "sql" in self.mtd.pool:
                sql = p.tick_sql(persona, one["epoch"], one["ticks"])
                if sql:
                    self.dm.apply_content(ids["sql"][0], "sql", ("SET SESSION sql_log_off = 1;\n" + sql).encode())
            if "web" in ids and "web" in self.mtd.pool:
                log = p.app_log(persona, full["epoch"], full["started"], full["ticks"])
                self.dm.put_file(ids["web"][0], "/tmp/www/logs/app.log", log.encode(), "nginx")
            self._log("MTD_TICK", None, {"epoch": one["epoch"], "tick": one["ticks"][0][0], "persona": persona,
                                          "rows": rows})
            self.out(f"[mtd] tick {one['ticks'][0][0]} (epoch {one['epoch']}, {persona}): +{rows} rows, log updated")
        except Exception as e:
            self.out(f"[mtd] tick failed: {type(e).__name__}: {e}")
        finally:
            self._later(self.mtd.next_tick_delay(), ("MTD_TICK",))

    def _check_shared(self):
        if self.mtd.epoch is None:
            return
        for svc, (did, _addr, started) in self.dm.shared_ids(self.shared).items():
            if svc in self.mtd.pool and self.shared_seen.get(svc) != (did, started):
                try:
                    self.dm.apply_content(did, svc, self.mtd.p.payload(svc, self.mtd.epoch["persona"], self.mtd.ctx()))
                    self.shared_seen[svc] = (did, started)
                    self._log("MTD_REAPPLIED", None, {"svc": svc, "decoy_id": did,
                                                       "persona": self.mtd.epoch["persona"]})
                except Exception as e:
                    self.out(f"[mtd] shared {svc}: persona not re-applied: {e}")

    def _job_refill(self, svc):
        if svc in self.standby:
            return
        try:
            info = self.dm.deploy(svc, attacker_ip=None, profile={"name": "default", "standby": True})
        except Exception as e:
            self.out(f"[executor] standby {svc} failed, retry in {int(self.monitor_s)} s: {type(e).__name__}: {e}")
            self._log("STANDBY_FAILED", None, {"svc": svc, "error": str(e), "retry_s": self.monitor_s})
            self._later(self.monitor_s, ("REFILL", svc))
            return
        self.db.set_decoy_status(info["decoy_id"], "standby")
        self.standby[svc] = info
        self.out(f"[executor] standby {svc} ready: {info['decoy_id']}")

    def _job_login(self, decoy_id, logins):
        with self.lock:
            a = self.assigned.get(decoy_id)
        if a is None:
            return
        logins, skipped = valid_logins(logins)
        seeded = [self.dm.prepare_account(decoy_id, x) for x in logins]
        self._log("LOGIN_ADDED", a["ip"], {"decoy_id": decoy_id, "logins": [x["user"] for x in logins],
                                           "logins_skipped": skipped, "seeded": seeded})

    def _job_retire(self, decoy_id, why):
        with self.lock:
            a = self.assigned.pop(decoy_id, None)
        if a is None:
            return
        try:
            self.redir.remove(decoy_id)
        except Exception as e:
            self.out(f"[redirect] remove failed for {decoy_id}: {type(e).__name__}: {e}")
        try:
            self.peer.remove(decoy_id)
        except Exception as e:
            self.out(f"[isolate] remove failed for {decoy_id}: {type(e).__name__}: {e}")
        ev = self.dm.retire(decoy_id)
        self._log("RETIRED", a["ip"], {"decoy_id": decoy_id, "svc": a["svc"], "why": why, "evidence": ev})

    def _retire_everything(self):
        with self.lock:
            ids = list(self.assigned)
        for d in ids:
            self._job_retire(d, "shutdown")
        for svc, info in list(self.standby.items()):
            self.dm.retire(info["decoy_id"])
            self.standby.pop(svc, None)
        if self.mtd is not None:
            try:
                self.redir.mtd_flush()
            except Exception as e:
                self.out(f"[mtd] flush failed: {e}")
