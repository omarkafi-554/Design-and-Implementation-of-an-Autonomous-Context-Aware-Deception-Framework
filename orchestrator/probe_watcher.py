#!/usr/bin/env python3
import ipaddress

DECOYNET = ipaddress.ip_network("172.30.0.0/24")


class ProbeWatcher:
    def __init__(self, host_ip, watched_ports, states=("REJ", "S0"), window_s=60.0):
        self.host_ip = host_ip
        self.ports = {int(p) for p in watched_ports}
        self.states, self.window = set(states), float(window_s)
        self.last = {}
        self.n_probes = self.n_dup = 0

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
        key, ts = (hit[0], hit[1], stage), rec.get("ts")
        if key in self.last and abs(ts - self.last[key]) < self.window:
            self.n_dup += 1
            return None
        self.last[key] = ts
        self.n_probes += 1
        return {"ip": hit[0], "port": hit[1], "ts": ts, "stage": stage, "uid": rec.get("uid")}

    def check(self, rec):
        if rec.get("proto") != "tcp" or rec.get("id.resp_h") != self.host_ip:
            return None
        port, src, ts = rec.get("id.resp_p"), rec.get("id.orig_h"), rec.get("ts")
        if port not in self.ports or rec.get("conn_state") not in self.states or not src:
            return None
        try:
            if src == self.host_ip or ipaddress.ip_address(src) in DECOYNET:
                return None
        except ValueError:
            return None
        key = (src, port)
        if key in self.last and abs(ts - self.last[key]) < self.window:
            self.n_dup += 1
            return None
        self.last[key] = ts
        self.n_probes += 1
        return {"ip": src, "port": port, "ts": ts, "state": rec.get("conn_state"),
                "uid": rec.get("uid")}
