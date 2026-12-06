#!/usr/bin/env python3
import argparse
import csv
import json
import os
import sqlite3
import statistics
import time

HERE = os.path.dirname(os.path.abspath(__file__))


def rows(db, since):
    c = sqlite3.connect(db)
    c.row_factory = sqlite3.Row
    probes = {r["id"]: r for r in c.execute(
        "SELECT * FROM decisions WHERE event_type = 'PROBE' AND action = 'DEPLOY' AND ts >= ?", (since,))}
    out = []
    for r in c.execute("SELECT * FROM decisions WHERE event_type = 'DECOY' AND ts >= ? "
                       "AND action IN ('DEPLOYED', 'DEPLOY_FAILED') ORDER BY id", (since,)):
        x = json.loads(r["reason_json"] or "{}")
        p = probes.get(x.get("trigger_id"))
        if p is None:
            continue
        pr = json.loads(p["reason_json"] or "{}")
        out.append({"time": time.strftime("%H:%M:%S", time.localtime(p["ts"])), "ip": p["src_ip"],
                    "port": pr["probe"]["port"], "result": r["action"],
                    "standby": x.get("standby"), "zeek_lag_s": pr.get("lag_s"),
                    "deploy_s": x.get("deploy_s"), "total_s": x.get("trigger_to_ready_s")})
    return out


def summary(vals):
    vals = [v for v in vals if v is not None]
    if not vals:
        return "-"
    return f"median {statistics.median(vals):.2f} s, max {max(vals):.2f} s (n = {len(vals)})"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", default=os.path.join(HERE, "acdf.db"))
    ap.add_argument("--since", type=float, default=60, help="minutes back")
    ap.add_argument("--csv")
    a = ap.parse_args()
    data = rows(a.db, time.time() - a.since * 60)
    if not data:
        print("[-] no PROBE -> DEPLOY pairs in this window")
        return
    print(f"{'time':8}  {'ip':15} {'port':5} {'result':13} {'standby':7} {'zeek_lag':>8} {'deploy':>7} {'total':>7}")
    for d in data:
        f = lambda v: "-" if v is None else f"{v:.2f}"
        print(f"{d['time']:8}  {d['ip']:15} {d['port']:<5} {d['result']:13} {str(d['standby']):7} "
              f"{f(d['zeek_lag_s']):>8} {f(d['deploy_s']):>7} {f(d['total_s']):>7}")
    for label, sel in (("standby", True), ("cold start", False)):
        part = [d for d in data if d["result"] == "DEPLOYED" and d["standby"] is sel]
        if part:
            print(f"\n[{label}]")
            print("  zeek_lag :", summary([d["zeek_lag_s"] for d in part]))
            print("  deploy   :", summary([d["deploy_s"] for d in part]))
            print("  total    :", summary([d["total_s"] for d in part]))
    failed = sum(d["result"] != "DEPLOYED" for d in data)
    if failed:
        print(f"\n[!] {failed} deploy(s) failed")
    if a.csv:
        os.makedirs(os.path.dirname(os.path.abspath(a.csv)), exist_ok=True)
        with open(a.csv, "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=list(data[0]))
            w.writeheader()
            w.writerows(data)
        print(f"\n[+] {a.csv}")


if __name__ == "__main__":
    main()
