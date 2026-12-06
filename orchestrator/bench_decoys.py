#!/usr/bin/env python3
import csv
import json
import os
import platform
import socket
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
from decoy_manager import CATALOG, DecoyManager
from state_db import StateDB

N_RUNS, WARMUP = 10, 1
SERVICES = ("ssh", "web", "sql")
OUT = os.path.join(ROOT, "reports", "gp1")


def app_ok(svc, addr, port):
    try:
        if svc == "web":
            with urllib.request.urlopen(f"http://{addr}:{port}/", timeout=1) as r:
                return r.status == 200
        with socket.create_connection((addr, port), timeout=1) as s:
            s.settimeout(1)
            data = s.recv(128)
        return data.startswith(b"SSH-2.0-") if svc == "ssh" else (len(data) > 5 and data[4] == 10)
    except (OSError, urllib.error.URLError):
        return False


def docker_stats(name):
    p = subprocess.run(["docker", "stats", "--no-stream", "--format", "{{.CPUPerc}}|{{.MemUsage}}", name],
                       capture_output=True, text=True)
    try:
        cpu, mem = p.stdout.strip().split("|")
        used = mem.split("/")[0].strip()
        unit = {"KiB": 1 / 1024, "MiB": 1.0, "GiB": 1024.0}
        mib = float(used[:-3]) * unit.get(used[-3:], 1.0)
        return float(cpu.rstrip("%")), round(mib, 1)
    except ValueError:
        return None, None


def load(svc, d):
    addr, port = d["addr"], d["port"]
    if svc == "ssh":
        import paramiko
        for _ in range(10):
            c = paramiko.SSHClient()
            c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            c.connect(addr, port=port, username="admin", password="admin123", timeout=5,
                      allow_agent=False, look_for_keys=False)
            _, o, _ = c.exec_command("ls -la ~; cat ~/notes/todo.txt")
            o.read()
            c.close()
    elif svc == "web":
        for _ in range(200):
            urllib.request.urlopen(f"http://{addr}:{port}/", timeout=3).read()
        for _ in range(20):
            try:
                urllib.request.urlopen(urllib.request.Request(f"http://{addr}:{port}/admin/login",
                                                              data=b"username=a&password=b"), timeout=3)
            except urllib.error.HTTPError:
                pass
    else:
        script = ('for i in $(seq 1 100); do mariadb --skip-ssl -h %s -u app_rw -pSpring2024! -N -e '
                  '"SELECT full_name FROM customers.customers WHERE id=$(( i %% 50 + 1 ))" > /dev/null; done' % addr)
        subprocess.run(["docker", "run", "--rm", "--network", "decoynet", "--dns", "192.0.2.1",
                        "--entrypoint", "sh", CATALOG["sql"]["image"], "-c", script],
                       capture_output=True, text=True, check=True)


def measure_load(svc, d, name):
    peak = {"cpu": 0.0, "mem": 0.0}
    done = threading.Event()

    def sampler():
        while not done.is_set():
            cpu, mem = docker_stats(name)
            if cpu is not None:
                peak["cpu"], peak["mem"] = max(peak["cpu"], cpu), max(peak["mem"], mem)
    th = threading.Thread(target=sampler, daemon=True)
    th.start()
    t0, reps = time.monotonic(), 0
    while True:
        load(svc, d)
        reps += 1
        if time.monotonic() - t0 >= 8:
            break
    dur = time.monotonic() - t0
    done.set()
    th.join()
    return {"load_s": round(dur, 2), "load_reps": reps, "peak_cpu_pct": peak["cpu"],
            "peak_mem_mib": peak["mem"]}


def main():
    tmp = tempfile.mkdtemp(prefix="acdf_bench_")
    dm = DecoyManager(StateDB(os.path.join(tmp, "bench.db")), evidence_dir=os.path.join(tmp, "evidence"),
                      out=lambda *_: None)
    p = dm.preflight()
    if p:
        sys.exit("[-] preflight: " + "; ".join(p))
    rows, summary = [], {}
    try:
        for svc in SERVICES:
            tcp, app = [], []
            for i in range(WARMUP + N_RUNS):
                d = dm.deploy(svc)
                t_ret = time.monotonic()
                while not app_ok(svc, d["addr"], d["port"]):
                    if time.monotonic() - t_ret > 10:
                        raise RuntimeError(f"{svc}: no application answer 10 s after TCP ready")
                    time.sleep(0.02)
                t_app = round(d["ready_s"] + (time.monotonic() - t_ret), 3)
                rec = {"svc": svc, "run": i - WARMUP + 1 if i >= WARMUP else 0, "warmup": i < WARMUP,
                       "tcp_ready_s": d["ready_s"], "app_ready_s": t_app}
                rows.append(rec)
                if i == WARMUP:
                    name = f"acdf-{d['decoy_id']}"
                    time.sleep(3)
                    cpu, mem = docker_stats(name)
                    summary.setdefault(svc, {}).update({"idle_cpu_pct": cpu, "idle_mem_mib": mem})
                    summary[svc].update(measure_load(svc, d, name))
                dm.retire(d["decoy_id"])
                print(f"  {svc} run {rec['run']:>2}{' (warm-up)' if rec['warmup'] else ''}: "
                      f"app ready {rec['app_ready_s']} s")
                if i >= WARMUP:
                    app.append(t_app)
            summary[svc].update({"n": len(app), "app_ready_median_s": round(statistics.median(app), 3),
                                 "app_ready_max_s": max(app), "app_ready_min_s": min(app),
                                 "app_ready_all_s": app})
    finally:
        dm.retire_all()
    imgs = {svc: dm.client.images.get(c["image"]).id for svc, c in CATALOG.items()}
    env = {"cpus": os.cpu_count(), "kernel": platform.release(),
           "docker": dm.client.version()["Version"], "images": imgs,
           "limits": {"memory": "256m", "cpus": 0.5}, "runs": N_RUNS, "warmup": WARMUP,
           "utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    os.makedirs(OUT, exist_ok=True)
    json.dump({"environment": env, "summary": summary, "runs": rows},
              open(os.path.join(OUT, "decoy_bench.json"), "w"), indent=1)
    with open(os.path.join(OUT, "decoy_bench.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    print("\nsvc   ready median / max (s)   idle cpu% / MiB   load: s (reps), peak cpu%, peak MiB")
    for svc, s in summary.items():
        print(f"{svc:5} {s['app_ready_median_s']:>8} / {s['app_ready_max_s']:<8}      "
              f"{s['idle_cpu_pct']:>5} / {s['idle_mem_mib']:<7}   {s['load_s']} ({s['load_reps']}), "
              f"{s['peak_cpu_pct']}, {s['peak_mem_mib']}")
    print(f"[+] {OUT}/decoy_bench.json  decoy_bench.csv")


if __name__ == "__main__":
    main()
