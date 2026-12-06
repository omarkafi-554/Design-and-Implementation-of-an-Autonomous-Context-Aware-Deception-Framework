#!/usr/bin/env python3
import argparse
import json
import os
import re
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(ROOT, "orchestrator"))
from decoy_manager import DecoyManager

results = []


def check(name, ok, detail=""):
    results.append({"check": name, "ok": bool(ok), "detail": str(detail)[:400]})
    print(f"{'PASS' if ok else 'FAIL'}  {name}" + (f"   ({detail})" if detail and not ok else ""))
    return ok


def sudo(*cmd):
    return subprocess.run(["sudo", *cmd], capture_output=True, text=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--kali-ip", default="192.168.71.129")
    ap.add_argument("--ext-if", default="ens33")
    ap.add_argument("--user", default="test")
    ap.add_argument("--password", default="Cont-e2e-1")
    a = ap.parse_args()
    host_ip = re.search(r"inet (\S+)/", subprocess.run(["ip", "-4", "addr", "show", a.ext_if],
                                                        capture_output=True, text=True).stdout).group(1)
    dm = DecoyManager(out=print)
    rule = None
    d = None
    try:
        if subprocess.run(["sudo", "-v"]).returncode != 0:
            sys.exit("[-] sudo is needed for the temporary DNAT rule")
        p = dm.preflight()
        filt = sudo("iptables", "-S").stdout
        nat = sudo("iptables", "-t", "nat", "-S", "PREROUTING").stdout
        need = {"acdf:cowrie-redirect": nat, "acdf:cowrie-direct": filt, "acdf:fwd-dnat-in": filt}
        miss = [k for k, txt in need.items() if k not in txt]
        if not check("0 preflight: images, decoynet and firewall rules", not p and not miss, (p, miss)):
            return
        print(f"\n>>> On Kali:  python3 test_continuity.py --host {host_ip} --phase A "
              f"--user {a.user} --password '{a.password}'")
        input(">>> press Enter here when phase A has finished ... ")

        d = dm.deploy("ssh", attacker_ip=a.kali_ip, logins=[{"user": a.user, "password": a.password}])
        rule = ["-i", a.ext_if, "-s", f"{a.kali_ip}/32", "-p", "tcp", "--dport", "22", "-m", "comment",
                "--comment", "acdf:e2e-dnat", "-j", "DNAT", "--to-destination", f"{d['addr']}:22"]
        r = sudo("iptables", "-t", "nat", "-I", "PREROUTING", "1", *rule)
        check("2 decoy with the same account deployed; temporary DNAT added",
              r.returncode == 0 and d["logins"] == [a.user], (d["decoy_id"], d["addr"], r.stderr.strip()))
        print(f"\n>>> On Kali:  python3 test_continuity.py --host {host_ip} --phase B "
              f"--user {a.user} --password '{a.password}'")
        input(">>> press Enter here when phase B has finished ... ")
        time.sleep(1)
        cont = dm._container(d["decoy_id"])
        logs = cont.logs(stdout=True, stderr=True).decode(errors="replace")
        acc = f"Accepted password for {a.user} from {a.kali_ip}" in logs
        marker = re.search(r"e2e-marker-\d+", logs)
        check("4 the decoy saw Kali's real address and the login", acc,
              [l for l in logs.splitlines() if "Accepted" in l][-2:])
        check("4b the marker command Kali typed is in the decoy's log", bool(marker),
              marker.group(0) if marker else "no marker")
    finally:
        if rule:
            r = sudo("iptables", "-t", "nat", "-D", "PREROUTING", *rule)
            check("5 temporary DNAT removed", r.returncode == 0, r.stderr.strip())
        if d:
            ev = dm.retire(d["decoy_id"])
            check("5b decoy retired with evidence", ev and os.path.exists(os.path.join(ev, "SHA256SUMS")), ev)
        rep = {"kali_ip": a.kali_ip, "host_ip": host_ip, "user": a.user, "decoy": d and d["decoy_id"],
               "checks": results, "passed": sum(r["ok"] for r in results),
               "failed": sum(not r["ok"] for r in results)}
        json.dump(rep, open(os.path.join(HERE, "e2e_report.json"), "w"), indent=1)
        print(f"{rep['passed']} passed, {rep['failed']} failed (host side; Kali prints its own list)")


if __name__ == "__main__":
    main()
