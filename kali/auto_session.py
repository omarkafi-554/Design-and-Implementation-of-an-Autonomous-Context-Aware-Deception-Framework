#!/usr/bin/env python3
import argparse
import csv
import datetime
import os
import random
import time

import paramiko

LAB_TARGET = "192.168.71.128"
RECON_COMMANDS = [
    "id", "whoami", "uname -a", "hostname",
    "cat /etc/passwd", "ps aux", "netstat -an", "ls -la /root", "exit",
]
PROFILES = {
    "fast":   (0.1, 0.4),
    "medium": (0.8, 2.0),
    "slow":   (3.0, 9.0),
    "burst":  (0.02, 0.02),
}
PROV_CSV = os.path.expanduser("~/provenance.csv")


def run(user, profile, target, password):
    lo, hi = PROFILES[profile]
    start = datetime.datetime.now(datetime.timezone.utc).isoformat()
    cli = paramiko.SSHClient()
    cli.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    cli.connect(target, port=22, username=user, password=password,
                timeout=10, banner_timeout=10, auth_timeout=10,
                allow_agent=False, look_for_keys=False)
    chan = cli.invoke_shell()
    time.sleep(1.0)
    for cmd in RECON_COMMANDS:
        chan.send(cmd + "\n")
        time.sleep(random.uniform(lo, hi))
        while chan.recv_ready():
            chan.recv(65535)
    time.sleep(1.0)
    chan.close()
    cli.close()
    end = datetime.datetime.now(datetime.timezone.utc).isoformat()
    new = not os.path.exists(PROV_CSV)
    with open(PROV_CSV, "a", newline="") as f:
        w = csv.writer(f)
        if new:
            w.writerow(["username", "class", "profile", "tool", "start_utc", "end_utc"])
        w.writerow([user, "bot", profile, "auto_session", start, end])
    print(f"[+] session done: user={user} profile={profile} "
          f"commands={len(RECON_COMMANDS)}  logged to {PROV_CSV}")


def main():
    ap = argparse.ArgumentParser(description="Lab Bot-class SSH session generator")
    ap.add_argument("--user", required=True)
    ap.add_argument("--profile", required=True, choices=list(PROFILES))
    ap.add_argument("--target", default=LAB_TARGET)
    ap.add_argument("--password", default="x")
    a = ap.parse_args()
    try:
        run(a.user, a.profile, a.target, a.password)
    except Exception as e:
        print(f"[!] error: {e}")


if __name__ == "__main__":
    main()
