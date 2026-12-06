#!/usr/bin/env python3
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request

IMAGE, NAME, PORT = "acdf/web:0.1", "acdf-test-web", 8088
HARDEN = ["--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
          "--memory", "256m", "--cpus", "0.5", "--pids-limit", "64",
          "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=32m",
          "--label", "acdf=1", "--label", "acdf.test=1"]
ORG_IN, ORG_OUT = "Contoso Ltd<script>", "Contoso Ltdscript"
HERE = os.path.dirname(os.path.abspath(__file__))
results = []


def check(name, ok, detail=""):
    results.append({"check": name, "ok": bool(ok), "detail": str(detail)[:300]})
    print(f"{'PASS' if ok else 'FAIL'}  {name}" + (f"   ({detail})" if detail and not ok else ""))
    return ok


def sh(*cmd, check_rc=True):
    p = subprocess.run(cmd, capture_output=True, text=True)
    if check_rc and p.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd)}: {p.stderr.strip()}")
    return p.stdout + p.stderr


def http(path, data=None):
    req = urllib.request.Request(f"http://127.0.0.1:{PORT}{path}", data=data,
                                 headers={"User-Agent": "acdf-test/0.1"})
    try:
        with urllib.request.urlopen(req, timeout=3) as r:
            return r.status, dict(r.headers), r.read().decode(errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read().decode(errors="replace")


def main():
    sh("docker", "rm", "-f", NAME, check_rc=False)
    try:
        t0 = time.monotonic()
        sh("docker", "run", "-d", "--name", NAME, "--hostname", "portal", "-e", f"DECOY_ORG={ORG_IN}",
           "-p", f"127.0.0.1:{PORT}:8080", *HARDEN, IMAGE)
        ready = None
        while time.monotonic() - t0 < 5:
            try:
                if http("/")[0] == 200:
                    ready = time.monotonic() - t0
                    break
            except OSError:
                time.sleep(0.1)
        if not check("1 ready within 5 s", ready is not None, sh("docker", "logs", NAME, check_rc=False)[-400:]):
            return
        ins = json.loads(sh("docker", "inspect", NAME))[0]
        hc = ins["HostConfig"]
        check("1b hardening: no capability at all, user nginx",
              hc["ReadonlyRootfs"] and hc["CapDrop"] == ["ALL"] and not hc["CapAdd"]
              and "no-new-privileges" in hc["SecurityOpt"] and hc["Memory"] == 256 * 2 ** 20
              and hc["NanoCpus"] == 5 * 10 ** 8 and hc["PidsLimit"] == 64
              and ins["Config"]["User"] == "nginx",
              {k: hc[k] for k in ("CapAdd", "Memory", "NanoCpus", "PidsLimit")} | {"User": ins["Config"]["User"]})

        st, hd, body = http("/")
        check("2 Server header hides the version", hd.get("Server") == "nginx", hd.get("Server"))
        _, _, admin = http("/admin/")
        check("3 pages carry DECOY_ORG", ORG_OUT in body and ORG_OUT in admin and "__ORG__" not in admin)
        check("3b unsafe characters removed", "<script>" not in body + admin)

        st, _, page = http("/admin/login", b"username=admin&password=Winter2026%21")
        check("4 login POST -> 401 Invalid", st == 401 and "Invalid username or password" in page, st)
        check("4b login GET -> 405", http("/admin/login")[0] == 405)

        st_env, _, env = http("/.env")
        st_rb, _, rb = http("/robots.txt")
        st_bk, _, bk = http("/backup/config.php.bak")
        check("5 honey files served", st_env == 200 and "DB_PASSWORD=" in env and st_rb == 200
              and "/backup/" in rb and st_bk == 200 and "db01.internal" in bk, (st_env, st_rb, st_bk))
        check("5b unknown path -> 404", http("/wp-login.php")[0] == 404)

        time.sleep(1.0)
        lines = []
        for ln in sh("docker", "logs", NAME).splitlines():
            if ln.startswith("{"):
                try:
                    lines.append(json.loads(ln))
                except json.JSONDecodeError:
                    pass
        posts = [x for x in lines if x["method"] == "POST" and x["uri"] == "/admin/login"]
        check("6 every request logged as JSON", len(lines) >= 8, len(lines))
        check("6b login form captured", posts and "username=admin" in posts[0]["body"]
              and posts[0]["status"] == 401 and posts[0]["ua"] == "acdf-test/0.1", posts[:1])

        ps = sh("docker", "exec", NAME, "ps", "-o", "user,args")
        users = {ln.split()[0] for ln in ps.splitlines()[1:] if "nginx" in ln}
        check("7 nginx processes run as nginx", users == {"nginx"}, ps)
        ro = subprocess.run(["docker", "exec", "-u", "0", NAME, "touch", "/etc/acdf_probe"], capture_output=True, text=True)
        check("7b root fs read-only", ro.returncode != 0 and "Read-only" in ro.stderr, ro.stderr)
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
