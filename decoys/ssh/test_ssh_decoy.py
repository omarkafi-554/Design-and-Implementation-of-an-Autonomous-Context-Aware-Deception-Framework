#!/usr/bin/env python3
import base64
import hashlib
import json
import os
import socket
import subprocess
import sys
import time

try:
    import paramiko
except ImportError:
    sys.exit("[-] paramiko missing in this venv: pip install --no-deps paramiko (see notes)")

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
IDENT = json.load(open(os.path.join(ROOT, "decoys", "identity", "identity.json")))
IMAGE = IDENT["image"]
CAPS = ["CHOWN", "SETUID", "SETGID", "SYS_CHROOT", "NET_BIND_SERVICE", "KILL", "AUDIT_WRITE"]
TMPFS = {"/etc": "rw,nosuid,nodev,noexec,size=16m", "/root": "rw,nosuid,nodev,noexec,size=16m",
         "/run": "rw,nosuid,nodev,size=8m", "/tmp": "rw,noexec,nosuid,nodev,size=32m",
         "/home": "rw,noexec,nosuid,nodev,size=32m",
         "/var/spool/cron": "rw,nosuid,nodev,noexec,size=1m"}
HARDEN = (["--read-only", "--cap-drop", "ALL"] + sum((["--cap-add", c] for c in CAPS), [])
          + ["--security-opt", "no-new-privileges", "--memory", "256m", "--cpus", "0.5",
             "--pids-limit", "128"] + sum((["--tmpfs", f"{k}:{v}"] for k, v in TMPFS.items()), [])
          + ["--label", "acdf=1", "--label", "acdf.test=1"])
results = []


def check(name, ok, detail=""):
    results.append({"check": name, "ok": bool(ok), "detail": str(detail)[:300]})
    print(f"{'PASS' if ok else 'FAIL'}  {name}" + (f"   ({detail})" if detail and not ok else ""))
    return ok


def sh(*cmd, check_rc=True, inp=None):
    p = subprocess.run(cmd, capture_output=True, text=True, input=inp)
    if check_rc and p.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd)}: {p.stderr.strip()}")
    return p.stdout


def crypt_hash(pw):
    return sh("openssl", "passwd", "-6", "-stdin", inp=pw + "\n").strip()


def start(name, port):
    sh("docker", "rm", "-f", name, check_rc=False)
    t0 = time.monotonic()
    sh("docker", "run", "-d", "--name", name, "--hostname", IDENT["hostname"],
       "-p", f"127.0.0.1:{port}:22", *HARDEN, IMAGE)
    while time.monotonic() - t0 < 5:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5) as s:
                s.settimeout(1.0)
                line = s.recv(256).decode(errors="replace").strip()
                if line.startswith("SSH-"):
                    return time.monotonic() - t0, line
        except OSError:
            pass
        time.sleep(0.1)
    return None, sh("docker", "logs", name, check_rc=False)[-500:]


def client(port, user, pw):
    c = paramiko.SSHClient()
    c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    c.connect("127.0.0.1", port=port, username=user, password=pw, timeout=5,
              allow_agent=False, look_for_keys=False, banner_timeout=5)
    return c


def refused(port, user, pw):
    try:
        client(port, user, pw).close()
        return False
    except paramiko.AuthenticationException:
        return True


def run(c, cmd):
    _, o, e = c.exec_command(cmd)
    return o.read().decode(errors="replace") + e.read().decode(errors="replace")


def shell(c, cmds, gap=0.7):
    ch = c.invoke_shell(width=200)
    time.sleep(1.0)
    for x in cmds:
        ch.send(x + "\n")
        time.sleep(gap)
    ch.send("exit\n")
    out, t0 = b"", time.monotonic()
    while time.monotonic() - t0 < 5 and not ch.exit_status_ready():
        while ch.recv_ready():
            out += ch.recv(65536)
        time.sleep(0.1)
    while ch.recv_ready():
        out += ch.recv(65536)
    return out.decode(errors="replace")


def key_fp(port, ktype):
    t = paramiko.Transport(("127.0.0.1", port))
    t.get_security_options().key_types = [ktype]
    t.start_client(timeout=5)
    blob = t.get_remote_server_key().asbytes()
    t.close()
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")


def main():
    a, b = "acdf-test-ssh-a", "acdf-test-ssh-b"
    try:
        ready, line = start(a, 2201)
        ok = check("1 starts hardened and is ready within 5 s", ready is not None,
                   f"ready={ready}  {line}")
        if not ok:
            return
        hc = json.loads(sh("docker", "inspect", a))[0]["HostConfig"]
        check("1b hardening applied", hc["ReadonlyRootfs"] and hc["CapDrop"] == ["ALL"]
              and sorted(x.replace("CAP_", "") for x in hc["CapAdd"]) == sorted(CAPS) and "no-new-privileges" in hc["SecurityOpt"]
              and hc["Memory"] == 256 * 2 ** 20 and hc["NanoCpus"] == 5 * 10 ** 8
              and hc["PidsLimit"] == 128 and set(hc["Tmpfs"]) == set(TMPFS),
              {k: hc[k] for k in ("CapAdd", "Memory", "NanoCpus", "PidsLimit", "Tmpfs")})
        check("2 version string = identity banner", line == IDENT["ssh_banner"], (line, IDENT["ssh_banner"]))

        c = client(2201, "admin", "admin123")
        bn = c.get_transport().get_banner()
        check("2b no pre-login banner", not bn, bn)
        check("3 wrong password refused", refused(2201, "admin", "wrong"))
        check("3b root refused while it has no password", refused(2201, "root", "toor")
              and refused(2201, "root", "admin123"))
        dep = client(2201, "deploy", "deploy2024")
        out_exec = run(dep, "cat ~/app/config/.env | head -1; id -un")
        check("3c-0 deploy logs in (exec)", "APP_ENV=production" in out_exec and "deploy" in out_exec, out_exec)
        dep.close()

        inj = (sh("docker", "exec", a, "/usr/local/sbin/provision-user", "root", crypt_hash("R00t-cont!"))
               + sh("docker", "exec", a, "/usr/local/sbin/provision-user", "test", crypt_hash("test-pw-1")))
        ok_root = not refused(2201, "root", "R00t-cont!")
        ok_test = not refused(2201, "test", "test-pw-1")
        check("3c acdf-login: root and a new user log in with the injected passwords",
              ok_root and ok_test and refused(2201, "root", "toor") and refused(2201, "test", "x"),
              (inj.strip(), ok_root, ok_test))

        out = shell(c, ["whoami", "hostname", "cat ~/notes/todo.txt | head -1",
                        "cp /bin/true ~/bb && ~/bb; echo rc=$?",
                        "touch /etc/acdf_probe 2>&1 | tail -1",
                        "echo marker-$((6*7))",
                        ". /etc/os-release; echo os=$PRETTY_NAME; uname -r; ps aux | head -1; uptime",
                        "set +o history", "echo hidden-$((7*7))"])
        host = IDENT["hostname"]
        check("4 shell: whoami / hostname / honey file",
              "admin" in out and host in out and "TODO (ops)" in out, out[-400:])
        check("4b prompt looks like a server", f"admin@{host}:~$" in out, out[:300])
        check("5b /home is noexec", "rc=126" in out or "Permission denied" in out, out[-400:])
        check("5c /etc not writable for a normal user", "/etc/acdf_probe': Permission denied" in out, out[-400:])
        host_kernel = os.uname().release
        check("9 identity: release, host kernel, procps, identity MOTD, logged-in user",
              f"os={IDENT['pretty_name']}" in out and host_kernel in out and "%CPU" in out
              and IDENT["motd"].splitlines()[0] in out and " 1 user" in out, out[-500:])
        c.close()

        r = client(2201, "root", "R00t-cont!")
        out_root = run(r, "touch /usr/acdf_probe 2>&1 | tail -1; touch /etc/acdf_probe && echo etc-rw-ok; "
                          "echo sudo-id=$(sudo id -u); sudo -V | head -1; "
                          "echo words=$(cat /etc/ssh/sshd_config /usr/bin/sudo /etc/profile.d/zz-audit.sh "
                          "/usr/local/sbin/session-audit /usr/local/sbin/provision-user /usr/local/sbin/entrypoint.sh "
                          "| grep -c -i -E 'acdf|cowrie|decoy|honeypot'); "
                          "echo env=$(tr '\\0' '\\n' < /proc/1/environ | grep -c DECOY_)")
        r.close()
        check("5 root file system read-only even for root; /etc writable for root",
              "Read-only file system" in out_root and "etc-rw-ok" in out_root, out_root)
        check("11c sudo as root runs without a password", "sudo-id=0" in out_root, out_root)
        check("11d sudo -V = release version", f"Sudo version {IDENT['sudo_version']}" in out_root, out_root)
        check("12 readable files do not mention the decoy; no DECOY_ env in PID 1",
              "words=0" in out_root and "env=0" in out_root, out_root[-200:])

        c3 = client(2201, "admin", "admin123")
        out_sudo = shell(c3, ["sudo cat /etc/shadow", "Winter2026!", "letmein", "Spring2024!"], gap=3.0)
        c3.close()
        check("11 decoy sudo fails like sudo", "[sudo] password for admin:" in out_sudo
              and "Sorry, try again." in out_sudo and "3 incorrect password attempts" in out_sudo,
              out_sudo[-300:])

        c2 = client(2201, "admin", "admin123")
        try:
            c2.get_transport().open_channel("direct-tcpip", ("10.0.0.1", 80), ("127.0.0.1", 0))
            check("7 port forwarding refused", False, "channel opened")
        except paramiko.ChannelException:
            check("7 port forwarding refused", True)
        finally:
            c2.close()

        time.sleep(1.0)
        logs = subprocess.run(["docker", "logs", a], capture_output=True, text=True)
        logs = logs.stdout + logs.stderr
        need = ["audit-cmd", "cmd=whoami", "cmd=hostname", "marker-$((6*7))",
                "audit-exec", "cmd=cat ~/app/config/.env", "Accepted password for admin",
                "Failed password for admin", "Accepted password for root", "provision-user"]
        miss = [x for x in need if x not in logs]
        check("6 commands and logins in docker logs", not miss, f"missing {miss}")
        c4 = client(2201, "admin", "admin123")
        out12 = run(c4, "echo opt=[$(ls -A /opt)]; ls /var/lib/provision 2>&1 | head -1; "
                        "echo names=$(ls /usr/local/sbin /etc/profile.d | grep -c -i acdf)")
        c4.close()
        check("12b no project name for a user: /opt empty, build dir closed, neutral helper names",
              "opt=[]" in out12 and "Permission denied" in out12 and "names=0" in out12, out12)
        sh_c = client(2201, "admin", "admin123")
        ch = sh_c.invoke_shell()
        time.sleep(1.0)
        ch.send("nosuchcmd_x; ps -o args= -p $$\n")
        time.sleep(1.5)
        txt = ch.recv(65535).decode(errors="replace")
        sh_c.close()
        check("12c login shell like sshd's: '-bash: nosuchcmd_x: command not found', ps shows -bash",
              "-bash: nosuchcmd_x: command not found" in txt
              and any(l.strip() == "-bash" for l in txt.replace("\r", "").splitlines()), txt[-300:])
        c5 = client(2201, "admin", "admin123")
        out12d = run(c5, "crontab -l 2>&1; echo '17 3 * * * /usr/bin/id' | crontab - 2>&1; echo rc=$?; crontab -l 2>&1")
        c5.close()
        check("12d crontab like a server: 'no crontab for admin', then an installed line is listed",
              "no crontab for admin" in out12d and "rc=0" in out12d and "17 3 * * * /usr/bin/id" in out12d, out12d)
        check("6b honey history not logged as attacker input", "cmd=crontab -l" not in logs)
        check("6c injected hash never logged", "$6$" not in logs)
        check("10 history off: command still in the keystroke log",
              "audit-ttyin" in logs and "echo hidden-$((7*7))" in logs
              and "cmd=echo hidden-$((7*7))" not in logs, [l for l in logs.splitlines() if "hidden" in l][:3])
        check("11b sudo attempts and passwords logged",
              " sudo: user=" in logs and "args=cat /etc/shadow" in logs and "pw=Winter2026!" in logs
              and "try=3 pw=Spring2024!" in logs, [l for l in logs.splitlines() if " sudo: " in l][:4])

        ready_b, _ = start(b, 2202)
        fps = {}
        for kt, name in (("ssh-ed25519", "ed25519"), ("ecdsa-sha2-nistp256", "ecdsa"), ("rsa-sha2-512", "rsa")):
            fps[name] = [key_fp(p, kt) for p in (2201, 2202)]
        want = IDENT["host_key_fingerprints"]
        check("8 both containers present the identity (Cowrie) host keys",
              ready_b is not None and all(v[0] == v[1] == want[k] for k, v in fps.items()), (fps, want))
    except Exception as err:
        check("0 no unexpected error", False, f"{type(err).__name__}: {err}")
    finally:
        for n in (a, b):
            sh("docker", "rm", "-f", n, check_rc=False)
        img = json.loads(sh("docker", "image", "inspect", IMAGE))[0]
        rep = {"image": IMAGE, "image_id": img["Id"], "size_bytes": img["Size"], "caps": CAPS,
               "checks": results, "passed": sum(r["ok"] for r in results),
               "failed": sum(not r["ok"] for r in results)}
        json.dump(rep, open(os.path.join(HERE, "test_report.json"), "w"), indent=1)
        print(f"{rep['passed']} passed, {rep['failed']} failed   image {img['Id'][:19]}  "
              f"{img['Size'] / 2 ** 20:.1f} MiB")
        sys.exit(1 if rep["failed"] or not results else 0)


if __name__ == "__main__":
    main()
