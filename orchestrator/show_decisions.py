#!/usr/bin/env python3
import argparse
import json
import os
import sqlite3
import time

HERE = os.path.dirname(os.path.abspath(__file__))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", default=os.path.join(HERE, "acdf.db"))
    ap.add_argument("--since", type=float, default=0, help="minutes back (0 = everything)")
    ap.add_argument("--last", type=int, default=15)
    a = ap.parse_args()
    c = sqlite3.connect(a.db)
    since = time.time() - a.since * 60 if a.since else 0
    print(f"{'event_type':13} {'action':15} count")
    for et, act, n in c.execute("SELECT event_type, action, COUNT(*) FROM decisions WHERE ts >= ? "
                                "GROUP BY 1, 2 ORDER BY 1, 2", (since,)):
        print(f"{et:13} {act:15} {n}")
    print()
    rows = c.execute("SELECT id, ts, event_type, action, src_ip, reason_json FROM decisions "
                     "WHERE ts >= ? ORDER BY id DESC LIMIT ?", (since, a.last)).fetchall()
    for i, ts, et, act, ip, rj in reversed(rows):
        r = json.loads(rj or "{}")
        why = (r.get("policy") or {}).get("why") or r.get("why") or r.get("error") or ""
        extra = r.get("verdict") or (r.get("probe") or {}).get("port") or r.get("decoy_id") or ""
        print(f"{i:5} {time.strftime('%H:%M:%S', time.localtime(ts))} {et:12} {act:15} "
              f"{ip or '-':15} {extra!s:14} {why}")


if __name__ == "__main__":
    main()
