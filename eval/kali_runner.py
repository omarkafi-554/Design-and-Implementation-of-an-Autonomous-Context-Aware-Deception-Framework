#!/usr/bin/env python3
import argparse
import json
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "out")
MANIFEST = os.path.join(OUT, "manifest.jsonl")
sys.path.insert(0, HERE)

PASSWORDS = ["123456", "password", "admin", "root", "toor", "12345678", "qwerty", "letmein",
             "welcome", "changeme", "P@ssw0rd", "dragon", "monkey", "111111", "abc123",
             "server", "ubuntu", "test123", "master", "secret"]


def sh(cmd, timeout=120, check=False):
    p = subprocess.run(cmd, shell=isinstance(cmd, str), capture_output=True, text=True, timeout=timeout)
    if check and p.returncode != 0:
        raise SystemExit(f"[-] {cmd}: {p.stderr.strip()}")
    return p.returncode, (p.stdout + p.stderr).strip()


def used_ips(path):
    if not os.path.exists(path):
        return set()
    with open(path) as f:
        return {json.loads(l)["src_ip"] for l in f if l.strip()}


class Alias:
    def __init__(self, ip, vm, dev):
        self.ip, self.vm, self.dev = ip, vm, dev

    def __enter__(self):
        sh(f"ip addr add {self.ip}/24 dev {self.dev}")
        sh(f"ip route replace {self.vm}/32 dev {self.dev} src {self.ip}", check=True)
        time.sleep(0.5)
        return self

    def __exit__(self, *a):
        sh(f"ip route del {self.vm}/32")
        sh(f"ip addr del {self.ip}/24 dev {self.dev}")


def s1(a, run, ip, note):
    rc, out = sh(f"nmap -Pn -sS -e {a.dev} -S {ip} -p 3306,8080,5432 {a.vm}", 60)
    note["nmap"] = " ".join(l for l in out.splitlines() if "/tcp" in l)
    note["nc_rc"], _ = sh(f"nc -z -w 3 {a.vm} 3306", 10)
    time.sleep(a.wait)
    rc, out = sh(f"mysql -h {a.vm} -P 3306 -u app_rw -p'Spring2024!' --skip-ssl --connect-timeout=10 "
                 f"-N -e \"select 'EVAL-{run}'\"", 30)
    note["login_rc"], note["login_out"] = rc, out[-200:]


def s2(a, run, ip, note):
    note["get1"] = sh(f"curl -s -o /dev/null -w '%{{http_code}}' -m 5 http://{a.vm}:8080/", 10)[1]
    time.sleep(a.wait)
    note["get2"] = sh(f"curl -s -o /dev/null -w '%{{http_code}}' -m 5 'http://{a.vm}:8080/?EVAL-{run}'", 10)[1]


def s3(a, run, ip, note):
    pw = os.path.join(OUT, "pw20.txt")
    with open(pw, "w") as f:
        f.write("\n".join(PASSWORDS) + "\n")
    rc, out = sh(f"hydra -l root -P {pw} -t 4 -W 1 -I ssh://{a.vm}", 180)
    note["hydra"] = " | ".join(l for l in out.splitlines() if "host:" in l or "valid password" in l)[:300]
    time.sleep(20)


def _second_login(a, run, user, password, note):
    from playbook import run_playbook
    time.sleep(a.wait)
    try:
        r = run_playbook(a.vm, user, password, mark=f"EVAL-{run}")
    except Exception as e:
        note["playbook_error"] = repr(e)[:300]
        return
    with open(os.path.join(OUT, f"playbook_{run}.json"), "w") as f:
        json.dump(r, f, indent=1)
    note["R1"], note["R2"], note["R3"], note["n_cmds"] = r["R1_realistic"], r["R2_giveaway_cmds"], r["R3_rc0"], r["n"]
    note["conn_errors"] = r["errors"]


def s4(a, run, ip, note):
    print(f"\n    >>> Run {run}: in ANOTHER Kali terminal now:  ssh test@{a.vm}   (password test)")
    print("        type at least 5 ordinary commands by hand, a few seconds apart, then: exit")
    input("        press Enter here when you have logged out ... ")
    _second_login(a, run, "test", "test", note)


def s5(a, run, ip, note):
    rc, out = sh(f"python3 {a.bot} --host {a.vm} --cls bot_mimic --sessions 1 --seed {a.seed + int(run.split('-')[-1])}", 600)
    note["bot"] = out.splitlines()[-1][:200] if out else ""
    _second_login(a, run, "t_bot_mimic", "botpass", note)


def b1(a, run, ip, note):
    a.wait = 0
    _second_login(a, run, "test", "test", note)


SCEN = {"S1": s1, "S2": s2, "S3": s3, "S4": s4, "S5": s5, "B1": b1}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--scenario", required=True, choices=sorted(SCEN))
    ap.add_argument("--reps", type=int, default=10)
    ap.add_argument("--first", type=int, required=True, help="last octet of the first address (30-99)")
    ap.add_argument("--vm", default="192.168.71.128")
    ap.add_argument("--dev", default="eth0")
    ap.add_argument("--wait", type=float, default=10.0, help="s between trigger and the second contact")
    ap.add_argument("--gap", type=float, default=15.0, help="s between runs")
    ap.add_argument("--bot", default=os.path.expanduser("~omar/bots_v2/test_bot.py"))
    ap.add_argument("--seed", type=int, default=100)
    ap.add_argument("--start-rep", type=int, default=1, help="number of the first run (continue a scenario)")
    ap.add_argument("--pilot", action="store_true",
                    help="try-out run: addresses .20-29, eval/out/pilot.jsonl, run ids P<scenario>-NN (never analysed)")
    a = ap.parse_args()
    manifest = os.path.join(OUT, "pilot.jsonl") if a.pilot else MANIFEST
    lo, hi = (20, 29) if a.pilot else (30, 99)
    if os.geteuid() != 0:
        raise SystemExit("[-] run with sudo (addresses and routes)")
    ips = [f"192.168.71.{a.first + i}" for i in range(a.reps)]
    if not all(lo <= a.first + i <= hi for i in range(a.reps)):
        raise SystemExit(f"[-] addresses must stay in 192.168.71.{lo}-{hi}")
    clash = used_ips(os.path.join(OUT, "pilot.jsonl")) | used_ips(MANIFEST)
    clash &= set(ips)
    done_ids = set()
    for path in (MANIFEST, os.path.join(OUT, "pilot.jsonl")):
        if os.path.exists(path):
            done_ids |= {json.loads(l)["run_id"] for l in open(path) if l.strip()}
    want = {f"{'P' if a.pilot else ''}{a.scenario}-{a.start_rep + i:02d}" for i in range(a.reps)}
    if want & done_ids:
        raise SystemExit(f"[-] run ids already in the manifest: {sorted(want & done_ids)}")
    if clash:
        raise SystemExit(f"[-] already used in the manifest: {sorted(clash)}")
    if a.scenario == "B1":
        input("[?] B1 needs the orchestrator STOPPED on the VM (acdf stop). Enter to continue ... ")
    os.makedirs(OUT, exist_ok=True)
    for i, ip in enumerate(ips, 1):
        rep = a.start_rep + i - 1
        run = f"{'P' if a.pilot else ''}{a.scenario}-{rep:02d}"
        note = {}
        t0 = time.time()
        with Alias(ip, a.vm, a.dev):
            try:
                SCEN[a.scenario](a, run, ip, note)
            except Exception as e:
                note["error"] = repr(e)[:300]
        t1 = time.time()
        line = {"run_id": run, "scenario": a.scenario, "rep": rep, "src_ip": ip,
                "t_start": t0, "t_end": t1, "note": note}
        with open(manifest, "a") as f:
            f.write(json.dumps(line) + "\n")
        print(f"[{run}] {ip} {t1 - t0:.1f} s {json.dumps(note)[:160]}")
        if i < len(ips):
            time.sleep(a.gap)
    print(f"[+] {a.reps} runs in {manifest}")


if __name__ == "__main__":
    main()
