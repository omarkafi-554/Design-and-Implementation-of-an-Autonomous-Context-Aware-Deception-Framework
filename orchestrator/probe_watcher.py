#!/usr/bin/env python3
import ipaddress

DECOYNET = ipaddress.ip_network("172.30.0.0/24")


class ProbeWatcher:
    def __init__(self, host_ip, watched_ports, states=("REJ", "S0"), window_s=60.0, max_keys=10000):
        self.host_ip = host_ip
        self.ports = {int(p) for p in watched_ports}
        self.states, self.window = set(states), float(window_s)
        self.max_keys = int(max_keys)
        self.last = {}
        self.n_probes = self.n_dup = 0

    def _seen(self, key, ts):
        if key in self.last and abs(ts - self.last[key]) < self.window:
            self.n_dup += 1
            return True
        self.last[key] = ts
        if len(self.last) > self.max_keys:
            self.last = {k: v for k, v in self.last.items() if ts - v < self.window}
        return False

    def _ours(self, rec):
        if rec.get("id.resp_h") != self.host_ip:
            return None
        port, src = rec.get("id.resp_p"), rec.get("id.orig_h")
        if port not in self.ports or not src:
            return None
        try:
            if src == self.host_ip or ipaddress.ip_address(src) in DECOYNET:
                return None
        except ValueError:
            return None
        return src, port

    def check_fast(self, rec):
        stage = rec.get("stage")
        hit = self._ours(rec) if stage in ("syn", "established") else None
        if hit is None:
            return None
        ts = rec.get("ts")
        if self._seen((hit[0], hit[1], stage), ts):
            return None
        self.n_probes += 1
        return {"ip": hit[0], "port": hit[1], "ts": ts, "stage": stage, "uid": rec.get("uid")}

    def check(self, rec):
        if rec.get("proto") != "tcp" or rec.get("conn_state") not in self.states:
            return None
        hit = self._ours(rec)
        if hit is None:
            return None
        (src, port), ts = hit, rec.get("ts")
        if self._seen((src, port), ts):
            return None
        self.n_probes += 1
        return {"ip": src, "port": port, "ts": ts, "state": rec.get("conn_state"),
                "uid": rec.get("uid")}
