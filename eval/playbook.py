#!/usr/bin/env python3
import argparse
import json
import os
import re
import sys
import time

import paramiko

HERE = os.path.dirname(os.path.abspath(__file__))
PLAYBOOK = os.path.join(HERE, "playbook.json")


def load(path=PLAYBOOK):
    with open(path) as f:
        return json.load(f)


def _exec(client, cmd, limit):
    t0 = time.time()
    chan = client.get_transport().open_session()
    chan.settimeout(0.5)
    try:
        chan.exec_command(cmd)
    except paramiko.SSHException:
        pass
    out, err, hang = b"", b"", False
    while True:
        try:
            while chan.recv_ready():
                out += chan.recv(65535)
            while chan.recv_stderr_ready():
                err += chan.recv_stderr(65535)
        except Exception:
            pass
        if (chan.exit_status_ready() or chan.closed) and not chan.recv_ready() and not chan.recv_stderr_ready():
            break
        if time.time() - t0 > limit:
            hang = True
            break
        time.sleep(0.05)
    rc = chan.exit_status if (not hang and chan.exit_status_ready()) else None
    chan.close()
    return {"out": out.decode(errors="replace"), "err": err.decode(errors="replace"),
            "rc": rc, "hang": hang, "secs": round(time.time() - t0, 3)}


def score(pb, results):
    gv = {k: re.compile(v, re.M) for k, v in pb["giveaways"].items() if k != "hang"}
    rows = []
    for c in pb["commands"]:
        r = results[c["id"]]
        text = (r["out"] + r["err"]).replace("\r", "")
        gives = ["hang"] if r["hang"] else [k for k, rx in gv.items() if rx.search(text)]
        ok = bool(re.search(c["ok"], text, re.M)) and not gives
        if r.get("error"):
            ok = False
        rows.append({"id": c["id"], "cmd": c["cmd"], "realistic": ok, "giveaways": gives, "error": bool(r.get("error")),
                     "rc": r["rc"], "hang": r["hang"], "secs": r["secs"], "text": text[:400]})
    n = len(rows)
    return {"n": n,
            "R1_realistic": sum(r["realistic"] for r in rows),
            "R2_giveaway_cmds": sum(bool(r["giveaways"]) for r in rows),
            "R3_rc0": sum(r["rc"] == 0 for r in rows),
            "errors": sum(r["error"] for r in rows),
            "rows": rows}


def _one(host, port, user, password, cmd, limit):
    c = paramiko.SSHClient()
    c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        c.connect(host, port=port, username=user, password=password, timeout=15, banner_timeout=15,
                  auth_timeout=15, allow_agent=False, look_for_keys=False)
        return _exec(c, cmd, limit)
    except Exception as e:
        return {"out": "", "err": f"<connection error: {e!r}>"[:300], "rc": None, "hang": False,
                "secs": None, "error": True}
    finally:
        c.close()


def run_playbook(host, user, password, port=22, mark=None, pb=None):
    pb = pb or load()
    res = {}
    if mark:
        res["_mark"] = _one(host, port, user, password, f"echo {mark}", pb["time_limit_s"])
        if res["_mark"].get("error"):
            raise RuntimeError(f"login failed: {res['_mark']['err']}")
    for cmd in pb["commands"]:
        res[cmd["id"]] = _one(host, port, user, password, cmd["cmd"], pb["time_limit_s"])
    out = score(pb, res)
    out.update({"host": host, "user": user, "mark": mark, "ts": time.time()})
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", required=True)
    ap.add_argument("--port", type=int, default=22)
    ap.add_argument("--user", default="test")
    ap.add_argument("--password", default="test")
    ap.add_argument("--mark")
    ap.add_argument("--out")
    a = ap.parse_args()
    r = run_playbook(a.host, a.user, a.password, a.port, a.mark)
    for row in r["rows"]:
        flag = "OK " if row["realistic"] else "BAD"
        print(f"  {flag} {row['id']:<9} rc={row['rc']!s:<4} {','.join(row['giveaways']):<14} {row['text'][:70]!r}")
    print(f"[+] R1 realistic {r['R1_realistic']}/{r['n']}  R2 give-away commands {r['R2_giveaway_cmds']}  R3 rc=0 {r['R3_rc0']}")
    if a.out:
        with open(a.out, "w") as f:
            json.dump(r, f, indent=1)
    sys.exit(0)


if __name__ == "__main__":
    main()
