#!/usr/bin/env python3
import argparse
import base64
import hashlib
import json
import os
import re
import socket
import subprocess
import sys
import time

import logging

import paramiko

logging.getLogger("paramiko").setLevel(logging.CRITICAL)

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from cowrie_identity import cowrie_uid
IDENT = json.load(open(os.path.join(HERE, "identity.json")))
BASE_UIDS = {"root": 0, "admin": 1000, "deploy": 1001}
CAPS = ["CHOWN", "SETUID", "SETGID", "SYS_CHROOT", "NET_BIND_SERVICE", "KILL", "AUDIT_WRITE"]
TMPFS = ["--tmpfs", "/etc:rw,nosuid,nodev,noexec,size=16m", "--tmpfs", "/root:rw,nosuid,nodev,noexec,size=16m",
         "--tmpfs", "/run:rw,nosuid,nodev,size=8m", "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=32m",
         "--tmpfs", "/home:rw,noexec,nosuid,nodev,size=32m", "--tmpfs", "/var/spool/cron:rw,noexec,nosuid,nodev,size=1m"]
HARDEN = (["--read-only", "--cap-drop", "ALL"] + sum((["--cap-add", c] for c in CAPS), [])
          + ["--security-opt", "no-new-privileges", "--memory", "256m", "--cpus", "0.5", "--pids-limit", "128"]
          + TMPFS + ["--label", "acdf=1", "--label", "acdf.test=1"])
_RESOLV = os.path.join(HERE, "build", "resolv.conf")
HARDEN += (["--add-host", "db01.internal:172.30.0.250"]
           + (["-v", f"{_RESOLV}:/etc/resolv.conf:ro"] if os.path.exists(_RESOLV) else []))
PROBES = [("host", "hostname"), ("rel", "uname -r"), ("ver", "uname -v"), ("osr", "cat /etc/os-release"),
          ("pub", "cat /etc/ssh/ssh_host_ed25519_key.pub"), ("passwd", "cat /etc/passwd"),
          ("home", "ls /home"), ("sshv", "ssh -V"), ("proc", "cat /proc/version"),
          ("mk1", "mkdir /tmp; mkdir /x/y; mkdir; mkdir -z"),
          ("mk2", "mkdir -pv /tmp/acdf_mk/a; mkdir /tmp/acdf_mk/b /tmp/acdf_mk/c; ls /tmp/acdf_mk"),
          ("mk3", "mkdir -m 700 /tmp/acdf_m; ls -ld /tmp/acdf_m"), ("mkv", "mkdir --version")]
KTYPES = (("ed25519", ["ssh-ed25519"]), ("ecdsa", ["ecdsa-sha2-nistp256"]), ("rsa", ["rsa-sha2-512", "ssh-rsa"]))
results = []


def check(name, ok, detail=""):
    results.append({"check": name, "ok": bool(ok), "detail": str(detail)[:400]})
    print(f"{'PASS' if ok else 'FAIL'}  {name}" + (f"   ({detail})" if detail and not ok else ""))
    return ok


def fp_blob(blob):
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")


def version_line(port):
    with socket.create_connection(("127.0.0.1", port), timeout=3) as s:
        s.settimeout(3)
        return s.recv(256).decode(errors="replace").strip()


def host_keys(port):
    out = {}
    for name, kts in KTYPES:
        for kt in kts:
            t = paramiko.Transport(("127.0.0.1", port))
            try:
                t.get_security_options().key_types = [kt]
                t.start_client(timeout=6)
                out[name] = fp_blob(t.get_remote_server_key().asbytes())
                break
            except Exception as e:
                out[name] = f"error {type(e).__name__}"
            finally:
                t.close()
    if out["rsa"].startswith("error"):
        try:
            ks = subprocess.run(["ssh-keyscan", "-p", str(port), "-t", "rsa", "127.0.0.1"],
                                capture_output=True, text=True, timeout=15).stdout.split()
            if "ssh-rsa" in ks:
                out["rsa"] = fp_blob(base64.b64decode(ks[ks.index("ssh-rsa") + 1]))
        except (OSError, subprocess.SubprocessError, ValueError, IndexError):
            pass
    return out


def login(port, user, pw):
    c = paramiko.SSHClient()
    c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    c.connect("127.0.0.1", port=port, username=user, password=pw, timeout=8, banner_timeout=8,
              auth_timeout=8, allow_agent=False, look_for_keys=False)
    return c


def probe(port, user, pw):
    c = login(port, user, pw)
    pre = c.get_transport().get_banner()
    ch = c.invoke_shell(width=250)
    time.sleep(1.5)
    for key, cmd in PROBES + [("id", "id"), ("pwl", f"grep '^{user}:' /etc/passwd"),
                              ("grl", f"grep '^{user}:' /etc/group"), ("hls", "ls -la ~")]:
        ch.send(f'echo "@@"{key}\n')
        time.sleep(0.4)
        ch.send(cmd + "\n")
        time.sleep(0.6)
    ch.send('echo "@@"end\nexit\n')
    out, t0 = b"", time.monotonic()
    while time.monotonic() - t0 < 8:
        while ch.recv_ready():
            out += ch.recv(65536)
        if b"@@end" in out.replace(b'"@@"end', b""):
            break
        time.sleep(0.1)
    c.close()
    text = re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", out.decode(errors="replace")).replace("\r", "")
    lines = text.split("\n")
    first = next((i for i, l in enumerate(lines) if l.strip() == "@@host"), len(lines))
    res = {"motd": "\n".join(lines[:first]), "prebanner": pre}
    cur, buf = None, []
    prompt = re.compile(r"^\S+@\S+:.*[$#] ")
    for l in lines[first:]:
        m = re.fullmatch(r"@@(\w+)", l.strip())
        if m:
            if cur:
                res[cur] = "\n".join(buf).strip()
            cur, buf = m.group(1), []
            continue
        if cur and not prompt.match(l):
            buf.append(l)
    return res


def norm(res):
    osr = dict(l.split("=", 1) for l in res.get("osr", "").splitlines() if "=" in l)
    users = {l.split(":")[0] for l in res.get("passwd", "").splitlines() if l.count(":") >= 6}
    pub = re.search(r"ssh-ed25519\s+(AAAAC3NzaC1lZDI1NTE5[A-Za-z0-9+/]{48})", res.get("pub", ""))
    return {"hostname": res.get("host", ""), "uname -r": res.get("rel", ""), "uname -v": res.get("ver", ""),
            "PRETTY_NAME": osr.get("PRETTY_NAME", "").strip('"'), "ssh -V": res.get("sshv", ""),
            "/proc/version": res.get("proc", "").splitlines()[0] if res.get("proc") else "",
            "pub fp": fp_blob(base64.b64decode(pub.group(1))) if pub else "",
            "home": " ".join(sorted(res.get("home", "").split())), "users": users,
            "id": res.get("id", "").strip(), "pwline": res.get("pwl", "").strip(), "grline": res.get("grl", "").strip(),
            "homedir": next((" ".join(l.split()[i] for i in (0, 2, 3)) for l in res.get("hls", "").splitlines()
                             if l.rstrip().endswith(" .") and len(l.split()) > 3), "")}


def sh(*cmd, inp=None, check_rc=True):
    p = subprocess.run(cmd, capture_output=True, text=True, input=inp)
    if check_rc and p.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd)}: {p.stderr.strip()}")
    return p.stdout


def require_local(port):
    try:
        socket.create_connection(("127.0.0.1", port), timeout=3).close()
    except ConnectionRefusedError:
        rule = f"INPUT -i lo -p tcp --dport {port} -m comment --comment acdf:test-local -j ACCEPT"
        sys.exit(f"[-] 127.0.0.1:{port} refused: the host firewall (/etc/iptables/rules.v4) lets this port in "
                 f"only through the 22 redirect. Open it on loopback for the test only:\n"
                 f"    sudo iptables -I {rule.replace('INPUT', 'INPUT 1', 1)}\n"
                 f"    (run the test again)\n"
                 f"    sudo iptables -D {rule}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cowrie-port", type=int, default=2222)
    ap.add_argument("--user", default="test", help="an account Cowrie accepts (userdb.txt)")
    ap.add_argument("--password", default="Cont1nuity-check")
    ap.add_argument("--cowrie-only", action="store_true")
    a = ap.parse_args()
    require_local(a.cowrie_port)
    want_keys = IDENT.get("host_key_fingerprints", {})
    kernel = (IDENT["kernel_release"], IDENT["kernel_version"])
    name = "acdf-identity-test"
    sides = {}
    try:
        sides["cowrie"] = {"port": a.cowrie_port}
        if not a.cowrie_only:
            sh("docker", "rm", "-f", name, check_rc=False)
            sh("docker", "run", "-d", "--name", name, "--hostname", IDENT["hostname"],
               "-p", "127.0.0.1:2298:22", *HARDEN, IDENT["image"])
            t0 = time.monotonic()
            while time.monotonic() - t0 < 10:
                try:
                    if version_line(2298).startswith("SSH-"):
                        break
                except OSError:
                    time.sleep(0.2)
            h = sh("openssl", "passwd", "-6", "-stdin", inp=a.password + "\n").strip()
            sh("docker", "exec", name, "/usr/local/sbin/provision-user", "-u", str(cowrie_uid(a.user)), a.user, h)
            sides["decoy"] = {"port": 2298}

        for side, d in sides.items():
            d["version"] = version_line(d["port"])
            d["keys"] = host_keys(d["port"])
            d["raw"] = probe(d["port"], a.user, a.password)
            d["n"] = norm(d["raw"])

        vs = {s: d["version"] for s, d in sides.items()}
        check("1 version string = identity on all sides", all(v == IDENT["ssh_banner"] for v in vs.values()), vs)
        pb = {s: d["raw"]["prebanner"] for s, d in sides.items()}
        check("2 no pre-login banner", not any(pb.values()), pb)
        ks = {s: d["keys"] for s, d in sides.items()}
        ok3 = all(ks[s][k] == want_keys.get(k) for s in ks for k in ("ed25519", "ecdsa")) and all(
            ks[s]["rsa"] == want_keys.get("rsa") or ks[s]["rsa"].startswith("error") for s in ks)
        rsa_seen = [s for s in ks if not ks[s]["rsa"].startswith("error")]
        check("3 host keys = identity on all sides", ok3 and (rsa_seen or "decoy" not in sides),
              (ks, want_keys, "rsa checked on: " + ",".join(rsa_seen)))
        if "decoy" in sides:
            wrong = False
            try:
                login(2298, a.user, a.password + "x").close()
            except paramiko.AuthenticationException:
                wrong = True
            check("4 same account works on the decoy, a wrong password does not", wrong)
        motd_line = IDENT["motd"].splitlines()[0]
        check("5 MOTD at login (release + host kernel)",
              all(motd_line in d["raw"]["motd"] for d in sides.values()),
              {s: d["raw"]["motd"][-200:] for s, d in sides.items()})
        for field, want in (("hostname", IDENT["hostname"]), ("uname -r", kernel[0]), ("uname -v", kernel[1]),
                            ("PRETTY_NAME", IDENT["pretty_name"]), ("ssh -V", IDENT["ssh_version"]),
                            ("/proc/version", open("/proc/version").read().strip())):
            got = {s: d["n"][field] for s, d in sides.items()}
            check(f"6 {field} equal and as expected", all(v.strip() == want.strip() for v in got.values()), (got, want))
        got = {s: (d["n"]["pub fp"], d["n"]["home"]) for s, d in sides.items()}
        pre = {x["user"] for x in IDENT.get("accounts", [])}
        homes = " ".join(sorted({"admin", "deploy"} | pre | ({a.user} if a.user != "root" else set())))
        check("7 host key file = presented key; /home = admin, deploy, accounts (+ the login user)",
              all(v == (want_keys.get("ed25519"), homes) for v in got.values()), (got, homes))
        extra = set() if a.user in ("root", "admin", "deploy") else {a.user}
        us = {s: d["n"]["users"] - extra for s, d in sides.items()}
        check("7b /etc/passwd: decoy accounts, no Cowrie default user",
              all({"root", "admin", "deploy"} <= u and "phil" not in u for u in us.values())
              and len({frozenset(u) for u in us.values()}) == 1,
              {s: sorted(u)[:12] for s, u in us.items()})
        u = BASE_UIDS.get(a.user, cowrie_uid(a.user))
        want = {"id": f"uid={u}({a.user}) gid={u}({a.user}) groups={u}({a.user})"}
        if a.user not in BASE_UIDS:
            want.update(pwline=f"{a.user}:x:{u}:{u}::/home/{a.user}:/bin/bash", grline=f"{a.user}:x:{u}:",
                        homedir=f"drwx------ {a.user} {a.user}")
        for k, v in want.items():
            got = {s: d["n"][k] for s, d in sides.items()}
            check(f"8 {k} of the login account equal and as expected", all(x == v for x in got.values()), (got, v))
        def login_text(raw):
            keep = [ln.rstrip() for ln in raw["motd"].splitlines() if "@@" not in ln]
            while keep and not keep[-1]:
                keep.pop()
            while keep and not keep[0]:
                keep.pop(0)
            return keep
        lt = {s: login_text(d["raw"]) for s, d in sides.items()}
        def mk(raw):
            m3 = raw.get("mk3", "").split()
            return (raw.get("mk1", ""), " ".join(raw.get("mk2", "").split()), tuple(m3[:1] + m3[2:4]), raw.get("mkv", ""))
        mks = {s: mk(d["raw"]) for s, d in sides.items()}
        check("10 mkdir behaves and answers the same (GNU coreutils)", len(set(mks.values())) == 1
              and "-p" not in mks.get("cowrie", ("", "", "", ""))[1], mks)
        check("9 login text (MOTD, no Last login) identical", len({tuple(v) for v in lt.values()}) == 1
              and lt and not any(ln.startswith("Last login") for v in lt.values() for ln in v),
              {s: v[-4:] for s, v in lt.items()})
    except Exception as err:
        check("0 no unexpected error", False, f"{type(err).__name__}: {err}")
    finally:
        if not a.cowrie_only:
            sh("docker", "rm", "-f", name, check_rc=False)
        rep = {"identity": IDENT.get("identity_inputs_sha256"), "checks": results,
               "sides": {s: {k: v for k, v in d.items() if k != "raw"} for s, d in sides.items()},
               "passed": sum(r["ok"] for r in results), "failed": sum(not r["ok"] for r in results)}
        json.dump(rep, open(os.path.join(HERE, "test_identity_report.json"), "w"), indent=1, default=sorted)
        print(f"{rep['passed']} passed, {rep['failed']} failed")
        sys.exit(1 if rep["failed"] or not results else 0)


if __name__ == "__main__":
    main()
