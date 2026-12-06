#!/usr/bin/env python3
import argparse
import json
import os
import subprocess
import sys
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
HARDEN = ["--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
          "--memory", "128m", "--pids-limit", "64", "--tmpfs", "/tmp:rw,noexec,nosuid,size=16m",
          "--label", "acdf=1", "--label", "acdf.test=1"]
DECOY_DNS = ["--dns", "192.0.2.1"]
results = []


def check(name, ok, detail=""):
    results.append({"check": name, "ok": bool(ok), "detail": str(detail)[:300]})
    print(f"{'PASS' if ok else 'FAIL'}  {name}   [{detail}]")
    return ok


def sh(*cmd, check_rc=True):
    p = subprocess.run(cmd, capture_output=True, text=True)
    if check_rc and p.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd)}: {p.stderr.strip()}")
    return p.stdout.strip()


def ip_of(name, net):
    return sh("docker", "inspect", name, "--format",
              "{{(index .NetworkSettings.Networks \"%s\").IPAddress}}" % net)


def probe(host, port, wait=3):
    t0 = time.monotonic()
    p = subprocess.run(["docker", "exec", "acdf-test-probe", "nc", "-w", str(wait), host, str(port)],
                       stdin=subprocess.DEVNULL, capture_output=True, text=True)
    dt = time.monotonic() - t0
    err = p.stderr.lower()
    if p.returncode == 0:
        return "open", dt
    if "refused" in err or "unreachable" in err:
        return "refused", dt
    return ("dropped" if dt >= wait - 0.5 else "error:" + err.strip()[:60]), dt


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host-ip", required=True)
    ap.add_argument("--kali-ip", required=True)
    ap.add_argument("--kali-port", type=int, default=80)
    ap.add_argument("--host-port", type=int, default=2222, help="a port the host listens on (Cowrie)")
    ap.add_argument("--probe-image", default="acdf/ssh:0.1")
    ap.add_argument("--target-image", default="acdf/web:0.1")
    ap.add_argument("--target-cmd", default="", help="command for the target (empty = image default)")
    ap.add_argument("--target-port", type=int, default=8080)
    a = ap.parse_args()
    names = ["acdf-test-probe", "acdf-test-target", "acdf-test-outside"]
    for n in names:
        sh("docker", "rm", "-f", n, check_rc=False)
    try:
        net = json.loads(sh("docker", "network", "inspect", "decoynet"))[0]
        opt = net["Options"]
        check("1 decoynet 172.30.0.0/24, br-acdf, no masquerade",
              net["IPAM"]["Config"][0]["Subnet"] == "172.30.0.0/24"
              and opt.get("com.docker.network.bridge.name") == "br-acdf"
              and opt.get("com.docker.network.bridge.enable_ip_masquerade") == "false", opt)

        tcmd = a.target_cmd.split() if a.target_cmd else []
        tentry = ["--entrypoint", tcmd[0]] if tcmd else []
        sh("docker", "run", "-d", "--name", "acdf-test-target", "--network", "decoynet", *HARDEN, *DECOY_DNS,
           *tentry, a.target_image, *tcmd[1:])
        sh("docker", "run", "-d", "--name", "acdf-test-outside", *HARDEN, *tentry, a.target_image, *tcmd[1:])
        sh("docker", "run", "-d", "--name", "acdf-test-probe", "--network", "decoynet", *HARDEN, *DECOY_DNS,
           "--entrypoint", "sleep", a.probe_image, "600")
        time.sleep(2.0)
        t_in, t_out = ip_of("acdf-test-target", "decoynet"), ip_of("acdf-test-outside", "bridge")
        print(f"      target in decoynet {t_in}, outside container {t_out}")

        r = probe(t_in, a.target_port)
        check("2 decoy -> decoy in the subnet is open", r[0] == "open", r)
        for label, host, port in [("3 decoy -> container outside decoynet", t_out, a.target_port),
                                  ("4 decoy -> host via gateway", "172.30.0.1", a.host_port),
                                  ("5 decoy -> host LAN address", a.host_ip, 22),
                                  ("6 decoy -> Kali", a.kali_ip, a.kali_port),
                                  ("7 decoy -> internet", "1.1.1.1", 443)]:
            r = probe(host, port)
            check(f"{label} is dropped", r[0] == "dropped", f"{host}:{port} {r[0]} {r[1]:.1f}s")

        t0 = time.monotonic()
        p = subprocess.run(["docker", "exec", "acdf-test-probe", "timeout", "8", "nslookup", "example.com"],
                           capture_output=True, text=True)
        resolved = p.returncode == 0 and "Address" in p.stdout.split("Name:")[-1]
        check("8 DNS for an outside name fails", not resolved,
              f"rc={p.returncode} {time.monotonic() - t0:.1f}s {(p.stdout + p.stderr).strip()[-80:]}")
        p = subprocess.run(["docker", "exec", "acdf-test-probe", "getent", "hosts", "acdf-test-target"],
                           capture_output=True, text=True)
        check("8b name of another decoy resolves", t_in in p.stdout, (p.stdout + p.stderr).strip()[-80:])

        try:
            with urllib.request.urlopen(f"http://{t_in}:{a.target_port}/", timeout=3) as resp:
                st = resp.status
        except Exception as e:
            st = repr(e)
        check("9 host -> decoy (inbound) is open", st == 200, st)
    except Exception as err:
        check("0 no unexpected error", False, f"{type(err).__name__}: {err}")
    finally:
        for n in names:
            sh("docker", "rm", "-f", n, check_rc=False)
        rep = {"checks": results, "passed": sum(r["ok"] for r in results),
               "failed": sum(not r["ok"] for r in results)}
        json.dump(rep, open(os.path.join(HERE, "test_report.json"), "w"), indent=1)
        print(f"{rep['passed']} passed, {rep['failed']} failed")
        sys.exit(1 if rep["failed"] or not results else 0)


if __name__ == "__main__":
    main()
