#!/usr/bin/env python3
import csv
import os
import re
import subprocess
import time

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "out", "stats.csv")
UNIT = {"B": 1 / 2**20, "KiB": 1 / 1024, "MiB": 1, "GiB": 1024, "kB": 1e3 / 2**20, "MB": 1e6 / 2**20, "GB": 1e9 / 2**20}


def mib(s):
    m = re.match(r"([\d.]+)\s*([A-Za-z]+)", s.strip())
    return float(m.group(1)) * UNIT.get(m.group(2), 1) if m else None


def main():
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    new = not os.path.exists(OUT)
    with open(OUT, "a", newline="") as f:
        w = csv.writer(f)
        if new:
            w.writerow(["ts", "name", "cpu_pct", "mem_mib", "pids"])
        n = 0
        try:
            while True:
                p = subprocess.run(["docker", "stats", "--no-stream", "--format",
                                    "{{.Name}}\t{{.CPUPerc}}\t{{.MemUsage}}\t{{.PIDs}}"],
                                   capture_output=True, text=True, timeout=30)
                ts = time.time()
                for line in p.stdout.splitlines():
                    name, cpu, mem, pids = (line.split("\t") + ["", "", "", ""])[:4]
                    if name.startswith("acdf-"):
                        w.writerow([round(ts, 2), name, cpu.rstrip("%"), round(mib(mem.split("/")[0]) or 0, 2), pids])
                        n += 1
                f.flush()
        except KeyboardInterrupt:
            print(f"\n[+] {n} samples in {OUT}")


if __name__ == "__main__":
    main()
