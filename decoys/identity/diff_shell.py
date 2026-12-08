#!/usr/bin/env python3
import argparse
import json
import os
import re
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from test_identity import HARDEN, IDENT, cowrie_uid, login, require_local, sh, version_line

CMDS = [
    "uname -a", "uname -m", "uname -o", "hostname", "whoami", "id", "w", "who", "uptime", "date",
    "cat /proc/cpuinfo | grep name | wc -l", "cat /proc/cpuinfo | grep 'model name' | head -1", "nproc",
    "free -m", "free -h", "cat /proc/meminfo | head -3", "df -h", "lscpu | head -8",
    "ls -la /", "ls -la ~", "ls -la /tmp", "ls -l /etc/passwd", "ls /etc | head -20",
    "ls -la /var/tmp", "ls -la /dev/shm",
    "ps aux | head -15", "ps -ef | head -8", "top -bn1 | head -5",
    "ifconfig", "ip a", "ip route", "netstat -tlnp", "ss -tlnp", "cat /etc/resolv.conf",
    "cat /etc/issue", "cat /etc/shells", "cat /etc/hosts", "echo $SHELL", "echo $PATH", "echo $HOME",
    "env | sort", "which wget curl python3 perl nc", "crontab -l", "last | head -3", "mount | head -5",
    "cat /proc/uptime", "cat /proc/loadavg", "dmesg | tail -2", "history | tail -2", "busybox",
    "locale", "ulimit -a | head -3", "cat /etc/os-release | head -2", "ls -la /home",
]
PROMPT = re.compile(r"^\S+@\S+:.*[$#] ")
VOLATILE = [
    (re.compile(r"\b\d{2}:\d{2}:\d{2}\b"), "<HH:MM:SS>"),
    (re.compile(r"\bup\s+(\d+ days?,\s+)?(\d+ min|\s*\d+:\d{2})"), "up <UPTIME>"),
    (re.compile(r"load average: [\d.]+, [\d.]+, [\d.]+"), "load average: <LOAD>"),
    (re.compile(r"\b\d+\.\d{2}s\b"), "<SEC>s"),
    (re.compile(r"\b\d{2}:\d{2}\b"), "<HH:MM>"),
    (re.compile(r"^[\d.]+ [\d.]+$", re.M), "<PROC-UPTIME>"),
    (re.compile(r"^[\d.]+ [\d.]+ [\d.]+ \d+/\d+ \d+$", re.M), "<PROC-LOADAVG>"),
]


def norm(text):
    for rx, rep in VOLATILE:
        text = rx.sub(rep, text or "")
    return text


def run(port, user, pw, cmds, wait):
    c = login(port, user, pw)
    ch = c.invoke_shell(width=200, height=60)
    time.sleep(1.5)
    for i, cmd in enumerate(cmds):
        ch.send(f'echo "@@"c{i}\n')
        time.sleep(0.3)
        ch.send(cmd + "\n")
        time.sleep(wait)
    ch.send('echo "@@"end\nexit\n')
    out, t0 = b"", time.monotonic()
    while time.monotonic() - t0 < 15:
        while ch.recv_ready():
            out += ch.recv(65536)
        if b"@@end" in out.replace(b'"@@"end', b""):
            break
        time.sleep(0.1)
    c.close()
    text = re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", out.decode(errors="replace")).replace("\r", "")
    res, cur, buf = {}, None, []
    for ln in text.split("\n"):
        m = re.fullmatch(r"@@(c\d+|end)", ln.strip())
        if m:
            if cur is not None:
                res[cur] = "\n".join(buf).strip("\n")
            cur, buf = m.group(1), []
            continue
        if cur is not None and not PROMPT.match(ln):
            buf.append(ln.rstrip())
    return {cmds[int(k[1:])]: v for k, v in res.items() if k != "end"}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cowrie-port", type=int, default=2222)
    ap.add_argument("--user", default="test")
    ap.add_argument("--password", default="Cont1nuity-check")
    ap.add_argument("--wait", type=float, default=0.8, help="seconds per command")
    a = ap.parse_args()
    require_local(a.cowrie_port)
    name = "acdf-diff-shell"
    out = {}
    try:
        sh("docker", "rm", "-f", name, check_rc=False)
        sh("docker", "run", "-d", "--name", name, "--hostname", IDENT["hostname"],
           "-p", "127.0.0.1:2299:22", *HARDEN, IDENT["image"])
        t0 = time.monotonic()
        while time.monotonic() - t0 < 10:
            try:
                if version_line(2299).startswith("SSH-"):
                    break
            except OSError:
                time.sleep(0.2)
        h = sh("openssl", "passwd", "-6", "-stdin", inp=a.password + "\n").strip()
        sh("docker", "exec", name, "/usr/local/sbin/provision-user", "-u", str(cowrie_uid(a.user)), a.user, h)
        out["cowrie"] = run(a.cowrie_port, a.user, a.password, CMDS, a.wait)
        out["decoy"] = run(2299, a.user, a.password, CMDS, a.wait)
    finally:
        sh("docker", "rm", "-f", name, check_rc=False)
    rows, same = [], 0
    for cmd in CMDS:
        cw, dc = out["cowrie"].get(cmd), out["decoy"].get(cmd)
        eq = norm(cw) == norm(dc)
        same += eq
        rows.append({"cmd": cmd, "equal": eq, "cowrie": cw, "decoy": dc})
    json.dump({"identity": IDENT.get("identity_inputs_sha256"), "rows": rows}, indent=1,
              fp=open(os.path.join(HERE, "diff_shell_report.json"), "w"))
    with open(os.path.join(HERE, "diff_shell_report.txt"), "w") as f:
        f.write(f"diff_shell: {same}/{len(CMDS)} commands identical\n")
        for r in rows:
            if r["equal"]:
                continue
            f.write(f"\n===== $ {r['cmd']}\n--- cowrie\n{r['cowrie']}\n--- decoy\n{r['decoy']}\n")
    print(f"[+] {same}/{len(CMDS)} commands identical; differences in "
          f"decoys/identity/diff_shell_report.txt")


if __name__ == "__main__":
    main()
