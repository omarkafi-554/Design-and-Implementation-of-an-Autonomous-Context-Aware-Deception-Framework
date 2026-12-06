#!/usr/bin/env python3
import json
import os
import statistics
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import decoy_manager as dmm
from bench_decoys import app_ok

N = 10
IMAGES = ["acdf/ssh:0.1", "acdf/ssh:0.2"]


def one(dm, image):
    dmm.CATALOG["ssh"]["image"] = image
    d = dm.deploy("ssh")
    t = time.monotonic()
    while not app_ok("ssh", d["addr"], d["port"]):
        if time.monotonic() - t > 10:
            raise RuntimeError(f"{image}: no banner")
        time.sleep(0.02)
    ready = round(d["ready_s"] + time.monotonic() - t, 3)
    dm.retire(d["decoy_id"])
    return ready


def main():
    dm = dmm.DecoyManager(evidence_dir=tempfile.mkdtemp(), out=lambda *_: None)
    res = {i: [] for i in IMAGES}
    try:
        for i in IMAGES:
            one(dm, i)
        for r in range(N):
            for i in (IMAGES if r % 2 == 0 else IMAGES[::-1]):
                res[i].append(one(dm, i))
    finally:
        dmm.CATALOG["ssh"]["image"] = "acdf/ssh:0.2"
        dm.retire_all()
    out = {i: {"n": len(v), "median_s": statistics.median(v), "max_s": max(v), "min_s": min(v),
               "all_s": v} for i, v in res.items()}
    os.makedirs("reports/gp1", exist_ok=True)
    json.dump({"utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "results": out},
              open("reports/gp1/ssh_ab_ready.json", "w"), indent=1)
    for i, s in out.items():
        print(f"{i}  median {s['median_s']}  min {s['min_s']}  max {s['max_s']}  all {s['all_s']}")


if __name__ == "__main__":
    main()
