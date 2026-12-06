#!/usr/bin/env python3
import ipaddress
import os
import subprocess

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
HELPER = "/usr/local/sbin/acdf-redirect"
ALLOWLIST = os.path.join(ROOT, "decoys", "net", "allowlist.txt")


def load_allowlist(path=ALLOWLIST):
    nets = []
    try:
        with open(path) as f:
            for line in f:
                line = line.split("#", 1)[0].strip()
                if line:
                    try:
                        nets.append(ipaddress.ip_network(line, strict=False))
                    except ValueError:
                        pass
    except OSError:
        pass
    return nets


class RedirectError(RuntimeError):
    pass


class Redirector:
    def __init__(self, db=None, host_ip=None, helper=HELPER, allowlist_path=ALLOWLIST,
                 sudo=True, out=print):
        self.db, self.host_ip, self.helper, self.out = db, host_ip, helper, out
        self.sudo = sudo
        self.allow = load_allowlist(allowlist_path)
        self.decoynet = ipaddress.ip_network("172.30.0.0/24")

    def _run(self, *args, check=True):
        cmd = (["sudo", "-n", self.helper] if self.sudo else [self.helper]) + list(args)
        p = subprocess.run(cmd, capture_output=True, text=True, start_new_session=True)
        if check and p.returncode != 0:
            raise RedirectError(f"{' '.join(args)}: {(p.stderr or p.stdout).strip()}")
        return p.returncode, (p.stdout or "") + (p.stderr or "")

    def protected(self, ip):
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return "not an address"
        if self.host_ip and ip == self.host_ip:
            return "the defended host itself"
        if a.is_loopback:
            return "loopback"
        if a in self.decoynet:
            return "a decoy address"
        for net in self.allow:
            if a in net:
                return f"allow-listed ({net})"
        return None

    def check_baseline(self):
        rc, out = self._run("check-baseline", check=False)
        return out.strip() if rc != 0 else None

    def add(self, ip, dport, decoy_ip, decoy_port, decoy_id):
        why = self.protected(ip)
        if why is not None:
            self.out(f"[redirect] refused {ip}:{dport} -> {decoy_id}: {why}")
            if self.db is not None:
                self.db.log_decision("REDIRECT", "REFUSED", ip, None,
                                     {"decoy_id": decoy_id, "dport": dport, "why": why}, None)
            return False
        self._run("add", ip, str(dport), decoy_ip, str(decoy_port), decoy_id)
        comment = f"acdf:rdr:{decoy_id}"
        if self.db is not None:
            self.db.add_rule(decoy_id, ip, int(dport), f"{decoy_ip}:{decoy_port}", comment)
            self.db.log_decision("REDIRECT", "ADDED", ip, None,
                                 {"decoy_id": decoy_id, "dport": dport,
                                  "target": f"{decoy_ip}:{decoy_port}"}, None)
        self.out(f"[redirect] {ip}:{dport} -> {decoy_ip}:{decoy_port} ({comment})")
        return True

    def remove(self, decoy_id):
        self._run("remove", decoy_id)
        if self.db is not None:
            self.db.close_rule(f"acdf:rdr:{decoy_id}")

    def flush(self):
        self._run("flush", check=False)
        if self.db is not None:
            for r in self.db.open_rules():
                if str(r.get("comment", "")).startswith("acdf:rdr:"):
                    self.db.close_rule(r["comment"])

    def hide(self, ip, dport, decoy_id):
        if self.protected(ip) is not None:
            return False
        self._run("hide", ip, str(dport), decoy_id)
        if self.db is not None:
            self.db.add_rule(decoy_id, ip, int(dport), "RETURN", f"acdf:rdr:{decoy_id}")
        return True

    def mtd_open(self, port, decoy_ip, decoy_port):
        self._run("mtd-open", str(port), decoy_ip, str(decoy_port))

    def mtd_close(self, port):
        self._run("mtd-close", str(port))

    def mtd_flush(self):
        self._run("mtd-flush", check=False)

    def active_conns(self, decoy_ip):
        rc, out = self._run("conns", decoy_ip, check=False)
        try:
            return int(out.strip().splitlines()[-1])
        except (ValueError, IndexError):
            return 0


class NoRedirector:
    def check_baseline(self): return None
    def add(self, *a, **k): return False
    def remove(self, *a, **k): pass
    def flush(self): pass
    def active_conns(self, *a, **k): return 0
    def hide(self, *a, **k): return False
    def mtd_open(self, *a, **k): pass
    def mtd_close(self, *a, **k): pass
    def mtd_flush(self): pass


if __name__ == "__main__":
    import sys
    r = Redirector(sudo="--no-sudo" not in sys.argv)
    b = r.check_baseline()
    print("[-] baseline:", b) if b else print("[+] baseline OK")
    print("allow-list:", [str(n) for n in r.allow])
