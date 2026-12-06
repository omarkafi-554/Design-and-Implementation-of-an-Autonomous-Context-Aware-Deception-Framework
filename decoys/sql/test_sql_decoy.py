#!/usr/bin/env python3
import json
import os
import socket
import subprocess
import sys
import time

IMAGE, NAME, PORT = "acdf/sql:0.1", "acdf-test-sql", 3307
HARDEN = ["--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
          "--memory", "256m", "--cpus", "0.5", "--pids-limit", "64",
          "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=96m",
          "--label", "acdf=1", "--label", "acdf.test=1"]
HERE = os.path.dirname(os.path.abspath(__file__))
results = []


def check(name, ok, detail=""):
    results.append({"check": name, "ok": bool(ok), "detail": str(detail)[:300]})
    print(f"{'PASS' if ok else 'FAIL'}  {name}" + (f"   ({detail})" if detail and not ok else ""))
    return ok


def run(*cmd):
    return subprocess.run(cmd, capture_output=True, text=True)


def sh(*cmd, check_rc=True):
    p = run(*cmd)
    if check_rc and p.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd)}: {p.stderr.strip()}")
    return p.stdout + p.stderr


def sql(user, pw, query):
    args = ["docker", "run", "--rm", "--network", "host", "--userns", "host", "--entrypoint", "mariadb", IMAGE,
            "-h", "127.0.0.1", "-P", str(PORT), "-u", user, "-N", "-B", "-e", query]
    if pw is not None:
        args.insert(args.index("-N"), f"-p{pw}")
    p = run(*args)
    return p.returncode, p.stdout.strip(), p.stderr.strip()


def greeting(timeout_s=5.0):
    t0 = time.monotonic()
    while time.monotonic() - t0 < timeout_s:
        try:
            with socket.create_connection(("127.0.0.1", PORT), timeout=0.5) as s:
                s.settimeout(1.0)
                pkt = s.recv(256)
                if len(pkt) > 5 and pkt[4] == 10:
                    return time.monotonic() - t0, pkt[5:pkt.index(b"\0", 5)].decode()
        except OSError:
            pass
        time.sleep(0.1)
    return None, ""


def main():
    sh("docker", "rm", "-f", NAME, check_rc=False)
    try:
        sh("docker", "run", "-d", "--name", NAME, "--hostname", "db01", "-p", f"127.0.0.1:{PORT}:3306",
           *HARDEN, IMAGE)
        ready, version = greeting()
        if not check("1 MariaDB greets within 5 s", ready is not None,
                     sh("docker", "logs", NAME, check_rc=False)[-400:]):
            return
        ins = json.loads(sh("docker", "inspect", NAME))[0]
        hc = ins["HostConfig"]
        check("1b hardening: no capability at all, user mysql",
              hc["ReadonlyRootfs"] and hc["CapDrop"] == ["ALL"] and not hc["CapAdd"]
              and "no-new-privileges" in hc["SecurityOpt"] and hc["Memory"] == 256 * 2 ** 20
              and hc["NanoCpus"] == 5 * 10 ** 8 and hc["PidsLimit"] == 64
              and ins["Config"]["User"] == "mysql", {"CapAdd": hc["CapAdd"], "User": ins["Config"]["User"]})
        check("2 greeting announces MariaDB", "MariaDB" in version, version)
        print(f"      ready after {ready:.2f} s, server version {version}")

        rc, out, err = sql("app_rw", "Spring2024!",
                           "SELECT COUNT(*) FROM customers.customers; SELECT COUNT(*) FROM customers.invoices")
        check("3 app_rw sees the fictitious data", rc == 0 and out.split() == ["50", "120"], (out, err))
        rc_w, _, out_w = sql("app_rw", "wrong", "SELECT 1")
        rc_r, _, out_r = sql("root", None, "SELECT 1")
        check("4 wrong password and remote root refused",
              rc_w != 0 and "Access denied" in out_w and rc_r != 0 and "Access denied" in out_r, (out_w, out_r))
        rc_b, _, out_b = sql("backup", "backup123", "DELETE FROM customers.invoices")
        check("4b backup cannot DELETE", rc_b != 0 and "DELETE command denied" in out_b, out_b)

        time.sleep(1.0)
        logs = sh("docker", "logs", NAME)
        need = ["Connect\tapp_rw@", "SELECT COUNT(*) FROM customers.customers",
                "Access denied for user 'app_rw'", "Access denied for user 'root'", "DELETE FROM customers.invoices"]
        miss = [x for x in need if x not in logs]
        check("5 connections, queries and refused logins in docker logs", not miss, f"missing {miss}")

        ps = sh("docker", "exec", NAME, "ps", "-o", "user,args")
        users = {ln.split()[0] for ln in ps.splitlines()[1:] if "mariadbd" in ln}
        check("6 mariadbd runs as mysql", users == {"mysql"}, ps)
        ro = run("docker", "exec", "-u", "0", NAME, "touch", "/etc/acdf_probe")
        check("6b root fs read-only", ro.returncode != 0 and "Read-only" in ro.stderr, ro.stderr)

        mem = sh("docker", "stats", "--no-stream", "--format", "{{.MemUsage}}", NAME).strip()
        used = mem.split("/")[0].strip()
        mib = float(used[:-3]) * {"KiB": 1 / 1024, "MiB": 1, "GiB": 1024}.get(used[-3:], 1)
        check("7 memory below the 256 MB limit", mib < 256, mem)
        print(f"      memory in use: {mem}")

        sql("app_rw", "Spring2024!", "UPDATE customers.customers SET full_name='CHANGED' WHERE id=1")
        sh("docker", "restart", "-t", "5", NAME)
        greeting()
        rc, out, err = sql("app_rw", "Spring2024!", "SELECT full_name FROM customers.customers WHERE id=1")
        check("8 restart restores the original data", rc == 0 and out == "Maya Walker", (out, err))
    except Exception as err:
        check("0 no unexpected error", False, f"{type(err).__name__}: {err}")
    finally:
        sh("docker", "rm", "-f", NAME, check_rc=False)
        img = json.loads(sh("docker", "image", "inspect", IMAGE))[0]
        rep = {"image": IMAGE, "image_id": img["Id"], "size_bytes": img["Size"], "checks": results,
               "passed": sum(r["ok"] for r in results), "failed": sum(not r["ok"] for r in results)}
        json.dump(rep, open(os.path.join(HERE, "test_report.json"), "w"), indent=1)
        print(f"{rep['passed']} passed, {rep['failed']} failed   image {img['Id'][:19]}  "
              f"{img['Size'] / 2 ** 20:.1f} MiB")
        sys.exit(1 if rep["failed"] or not results else 0)


if __name__ == "__main__":
    main()
