#!/usr/bin/env python3
import hashlib
import sqlite3
import io
import os
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "orchestrator"))
from decoy_manager import CATALOG, DNS, HOSTNAME, DecoyError, DecoyManager, cowrie_uid
from state_db import StateDB

ATTACKER = "192.168.71.129"
LOGINS = [{"user": "root", "password": "Cont-root-1"}, {"user": "test", "password": "Cont-test-1"},
          {"user": "acdfnew", "password": "Cont-new-1",
           "history": ["ls -la", "cat /etc/passwd"]}]
failures = []


def check(name, ok, detail=""):
    print(f"  {'PASS' if ok else 'FAIL'} {name}" + (f"   ({detail})" if detail and not ok else ""))
    if not ok:
        failures.append(name)


def row(path, decoy_id):
    c = sqlite3.connect(path)
    c.row_factory = sqlite3.Row
    r = c.execute("SELECT * FROM decoys WHERE decoy_id = ?", (decoy_id,)).fetchone()
    c.close()
    return dict(r) if r is not None else None


def main():
    tmp = tempfile.mkdtemp(prefix="acdf_dm_")
    dbp = os.path.join(tmp, "test.db")
    db = StateDB(dbp)
    dm = DecoyManager(db, evidence_dir=os.path.join(tmp, "evidence"), out=lambda *_: None)
    deployed = []
    try:
        p = dm.preflight()
        check("1 preflight", not p, p)
        if p:
            return

        seed_src = os.path.join(tmp, "seed.txt")
        with open(seed_src, "w") as f:
            f.write("payload from cowrie\n")
        import paramiko
        test_key = paramiko.RSAKey.generate(2048)
        LOGINS[1].update(keys=[f"ssh-rsa {test_key.get_base64()} acdf-test"])
        LOGINS[1].update(history=["uname -a", "cat /etc/passwd"],
                         files=[{"path": "/home/test/tools/notes.txt", "src": seed_src}])
        for svc in ("ssh", "web", "sql"):
            d = dm.deploy(svc, attacker_ip=ATTACKER, logins=LOGINS if svc == "ssh" else None)
            deployed.append(d)
        check("2 three decoys ready within 5 s", all(d["ready_s"] is not None and d["ready_s"] <= 5 for d in deployed),
              [(d["svc"], d["ready_s"]) for d in deployed])
        check("2b addresses in decoynet", all(d["addr"].startswith("172.30.0.") for d in deployed),
              [d["addr"] for d in deployed])
        print("      ready (s): " + ", ".join(f"{d['svc']} {d['ready_s']}" for d in deployed))

        bad = []
        for d in deployed:
            c = dm.client.containers.get(d["container_id"])
            hc, cat = c.attrs["HostConfig"], CATALOG[d["svc"]]
            ok = (hc["ReadonlyRootfs"] and hc["CapDrop"] == ["ALL"]
                  and sorted(x.replace("CAP_", "") for x in (hc["CapAdd"] or [])) == sorted(cat["caps"])
                  and "no-new-privileges" in hc["SecurityOpt"] and hc["Memory"] == 256 * 2 ** 20
                  and hc["MemorySwap"] == 256 * 2 ** 20 and hc["NanoCpus"] == 5 * 10 ** 8
                  and hc["PidsLimit"] == cat["pids"] and hc["Dns"] == DNS
                  and set(hc["Tmpfs"]) == set(cat["tmpfs"]) and not hc["PortBindings"]
                  and list(c.attrs["NetworkSettings"]["Networks"]) == ["decoynet"])
            if not ok:
                bad.append(d["svc"])
        check("3 full hardening, no published port", not bad, bad)

        rows = [row(dbp, d["decoy_id"]) for d in deployed]
        check("4 database rows", all(r and r["status"] == "running" and r["container_id"] == d["container_id"]
                                     and r["addr"] == d["addr"] and r["port"] == d["port"]
                                     and r["attacker_ip"] == ATTACKER for r, d in zip(rows, deployed)), rows)

        listed = {x["decoy_id"] for x in dm.list()}
        check("5 list() shows the three decoys", {d["decoy_id"] for d in deployed} <= listed, listed)

        ssh, web = deployed[0], deployed[1]
        import paramiko
        c = paramiko.SSHClient()
        c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        c.connect(ssh["addr"], port=22, username="admin", password="admin123", timeout=5,
                  allow_agent=False, look_for_keys=False)
        _, o, _ = c.exec_command("echo dropped-by-test > /tmp/x.sh; echo note > ~/loot.txt; hostname")
        host = o.read().decode().strip()
        c.close()
        cont_ok = []
        for x in LOGINS:
            cc = paramiko.SSHClient()
            cc.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            try:
                cc.connect(ssh["addr"], port=22, username=x["user"], password=x["password"], timeout=5,
                           allow_agent=False, look_for_keys=False)
                _, o2, _ = cc.exec_command("id -un; id -u; echo left > ~/cont.txt")
                want_uid = 0 if x["user"] == "root" else cowrie_uid(x["user"])
                cont_ok.append(o2.read().decode().split() == [x["user"], str(want_uid)])
            except paramiko.AuthenticationException:
                cont_ok.append(False)
            finally:
                cc.close()
        prof = row(dbp, ssh["decoy_id"])["profile_json"] or ""
        check("6c continuity: injected accounts log in; profile has names, not passwords",
              all(cont_ok) and '"root"' in prof and '"test"' in prof and '"acdfnew"' in prof
              and not any(x["password"] in prof for x in LOGINS), (cont_ok, prof))
        sc = dm.client.containers.get(ssh["container_id"])
        _, hist = sc.exec_run(["cat", "/home/test/.bash_history"], user="test")
        _, st = sc.exec_run(["stat", "-c", "%U %a", "/home/test/tools/notes.txt", "/home/test/.bash_history"], user="test")
        _, body = sc.exec_run(["cat", "/home/test/tools/notes.txt"], user="test")
        check("6d hand-over state: history and file in place, owned by the account",
              hist.decode().startswith("uname -a\ncat /etc/passwd\n") and st.decode().split("\n")[:2] == ["test 644", "test 600"]
              and body == b"payload from cowrie\n", (hist[:80], st, body[:40]))
        kc = paramiko.SSHClient()
        kc.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        try:
            kc.connect(ssh["addr"], port=22, username="test", pkey=test_key, timeout=5,
                       allow_agent=False, look_for_keys=False)
            _, o3, _ = kc.exec_command("id -un")
            key_ok = o3.read().decode().strip() == "test"
        except paramiko.SSHException as e:
            key_ok = f"{type(e).__name__}: {e}"
        finally:
            kc.close()
        check("6e planted key: the attacker's key logs in to the decoy", key_ok is True, key_ok)
        hosts = {d["svc"]: dm.client.containers.get(d["container_id"]).attrs["Config"]["Hostname"] for d in deployed}
        check("6b every decoy carries the identity host name", set(hosts.values()) == {HOSTNAME}, hosts)
        try:
            urllib.request.urlopen(urllib.request.Request(f"http://{web['addr']}:8080/admin/login",
                                                          data=b"username=root&password=toor"), timeout=3)
            st = 200
        except urllib.error.HTTPError as e:
            st = e.code
        check("6 interaction (ssh hostname = identity, web login 401)", host == HOSTNAME and st == 401, (host, st))

        ev = dm.retire(ssh["decoy_id"])
        files = sorted(os.listdir(ev))
        sums_ok = True
        for line in open(os.path.join(ev, "SHA256SUMS")):
            h, name = line.split()
            sums_ok &= hashlib.sha256(open(os.path.join(ev, name), "rb").read()).hexdigest() == h
        with tarfile.open(os.path.join(ev, "files_tmp.tgz")) as t:
            tmp_names = t.getnames()
        with tarfile.open(os.path.join(ev, "files_home_admin.tgz")) as t:
            home_names = t.getnames()
        log = open(os.path.join(ev, "docker.log"), errors="replace").read()
        check("7 evidence files with valid SHA-256 list",
              {"docker.log", "inspect.json", "SHA256SUMS", "files_tmp.tgz", "files_home_admin.tgz",
               "files_root.tgz", "files_home_test.tgz"} <= set(files)
              and sums_ok, files)
        check("7b evidence content: attacker files and commands",
              "tmp/x.sh" in tmp_names and "admin/loot.txt" in home_names and "audit-exec" in log,
              (tmp_names, home_names[:5]))
        r = row(dbp, ssh["decoy_id"])
        gone = not dm.client.containers.list(all=True, filters={"label": f"acdf.decoy_id={ssh['decoy_id']}"})
        check("7c container removed, row retired with stop time", gone and r["status"] == "retired" and r["stopped"], r)

        try:
            dm.deploy("web", ready_timeout=0)
            check("8 not-ready decoy raises", False, "no error")
        except DecoyError as e:
            fid = str(e).split(":")[0]
            r = row(dbp, fid)
            left = dm.client.containers.list(all=True, filters={"label": f"acdf.decoy_id={fid}"})
            check("8 not-ready decoy removed, logs kept, row failed",
                  not left and r and r["status"] == "failed"
                  and os.path.exists(os.path.join(tmp, "evidence", fid, "docker.log")), r)

        try:
            DecoyManager(db, network="acdf-no-such-net", out=lambda *_: None).deploy("web")
            check("9 refuses without the isolated network", False, "started")
        except DecoyError as e:
            check("9 refuses without the isolated network", "isolation not ready" in str(e), e)

        sh = dm.ensure_shared("sql", "172.30.0.249", slot="t-sql")
        c = dm.client.containers.get(sh["container_id"])
        c.reload()
        hc, nets = c.attrs["HostConfig"], c.attrs["NetworkSettings"]["Networks"]
        check("10 shared decoy: fixed address, hardening, restart policy, no published port",
              sh["started_now"] and nets.get("decoynet", {}).get("IPAddress") == "172.30.0.249"
              and hc["ReadonlyRootfs"] and hc["CapDrop"] == ["ALL"] and "no-new-privileges" in (hc["SecurityOpt"] or [])
              and hc["RestartPolicy"]["Name"] == "unless-stopped" and not hc.get("PortBindings")
              and hc["Dns"] == DNS and c.labels.get("acdf.role") == "shared",
              (nets.get("decoynet", {}).get("IPAddress"), hc["RestartPolicy"], hc["CapDrop"], hc.get("PortBindings")))
        again = dm.ensure_shared("sql", "172.30.0.249", slot="t-sql")
        check("10b ensure_shared is idempotent; list() leaves shared decoys out",
              again["decoy_id"] == sh["decoy_id"] and not again["started_now"]
              and all(d["decoy_id"] != sh["decoy_id"] for d in dm.list()), again)
        ev = dm.retire_shared("t-sql")
        r = row(dbp, sh["decoy_id"])
        check("10c shared decoy retired with evidence, row closed",
              ev is not None and os.path.exists(os.path.join(ev, "docker.log"))
              and dm._shared_container("t-sql") is None and r and r["status"] == "retired", r)
    finally:
        dm.retire_all()
        if dm._shared_container("t-sql") is not None:
            dm.retire_shared("t-sql")
        left = [c for c in dm.client.containers.list(all=True, filters={"label": "acdf.decoy_id"})
                if c.labels.get("acdf.role") != "shared"]
        check("cleanup: no decoy left", not left, [c.name for c in left])
    if failures:
        print(f"[-] {len(failures)} failed: {failures}")
        sys.exit(1)
    print("[+] decoy manager: all checks passed")


if __name__ == "__main__":
    main()
