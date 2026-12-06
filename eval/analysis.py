#!/usr/bin/env python3
import argparse
import glob
import json
import math
import os
import sqlite3
import statistics as st
import subprocess

import pandas as pd

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
OUT = os.path.join(HERE, "out")
DEPLOY_SCEN = {"S1": "sql", "S2": "web", "S4": "ssh", "S5": "ssh"}


def wilson(k, n, z=1.96):
    if n == 0:
        return (float("nan"), float("nan"))
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, round(c - h, 3)), min(1.0, round(c + h, 3)))


def text_of(path):
    try:
        with open(path, errors="replace") as f:
            return f.read()
    except OSError:
        return ""


def shared_logs():
    out = ""
    for name in ("acdf-shared-sql", "acdf-shared-web"):
        try:
            p = subprocess.run(["docker", "logs", name], capture_output=True, text=True, timeout=60)
            out += p.stdout + p.stderr
        except (OSError, subprocess.SubprocessError):
            pass
    return out


def peer_table():
    try:
        return subprocess.run(["sudo", "-n", "/usr/local/sbin/acdf-peer", "list"], capture_output=True,
                              text=True, timeout=30).stdout
    except (OSError, subprocess.SubprocessError):
        return ""


def run_rows(man, db, cowrie, shared, peers, stats):
    rows = []
    for m in man:
        ip, run, sc = m["src_ip"], m["run_id"], m["scenario"]
        dec = [dict(r) for r in db.execute("SELECT * FROM decisions WHERE src_ip = ? ORDER BY ts, id", (ip,))]
        for d in dec:
            d["reason"] = json.loads(d["reason_json"] or "{}")
        trig = next((d for d in dec if d["action"] == "DEPLOY"), None)
        deployed = [d for d in dec if d["event_type"] == "DECOY" and d["action"] == "DEPLOYED"]
        failed = [d for d in dec if d["action"] == "DEPLOY_FAILED"]
        added = [d for d in dec if d["event_type"] == "REDIRECT" and d["action"] == "ADDED"]
        retired = {d["reason"].get("decoy_id") for d in dec if d["action"] == "RETIRED"}
        cow = [d for d in dec if d["event_type"] == "COWRIE_EVENT"]
        r = {"run_id": run, "scenario": sc, "src_ip": ip, "n_decisions": len(dec),
             "trigger": trig["action"] + "/" + trig["event_type"] if trig else None,
             "M1_decision_ms": trig["latency_ms"] if trig else None,
             "M2_lag_s": trig["reason"].get("lag_s") if trig else None,
             "deploy_failed": len(failed)}
        if cow:
            c = cow[0]
            r.update({"M9_verdict": c["reason"].get("verdict"), "M9_p_human": c["reason"].get("p_human"),
                      "M9_k_lines": c["reason"].get("n_lines"), "cowrie_actions": ",".join(x["action"] for x in cow)})
        decoy = deployed[0]["reason"] if deployed else {}
        did = decoy.get("decoy_id")
        r.update({"decoy_id": did, "svc": decoy.get("svc"),
                  "M3_trigger_to_ready_s": decoy.get("trigger_to_ready_s"),
                  "M3_deploy_s": decoy.get("deploy_s"), "M3_container_ready_s": decoy.get("container_ready_s"),
                  "redirects": len(added)})
        mark = f"EVAL-{run}"
        ev = text_of(os.path.join(ROOT, "evidence", did, "docker.log")) if did else ""
        r["M4_in_decoy"] = (mark in ev) if (did and added) else None
        leak_src = cowrie if sc in ("S4", "S5") else shared
        r["M5_leak"] = (mark in leak_src) if added else None
        want = DEPLOY_SCEN.get(sc)
        if sc == "S3":
            r["M6_correct"] = not trig and not deployed
        elif sc == "S5":
            r["M6_correct"] = (bool(trig and deployed and added) if r.get("M9_verdict") == "Human"
                               else not deployed)
        elif want:
            r["M6_correct"] = bool(trig and deployed and added and decoy.get("svc") == want)
        if did:
            rules = db.execute("SELECT COUNT(*), SUM(removed IS NULL) FROM rules WHERE decoy_id = ?", (did,)).fetchone()
            r["M7_retired"] = did in retired
            r["M7_rules_open"] = int(rules[1] or 0)
            r["M7_peer_rules_left"] = sum(1 for l in peers.splitlines() if did in l)
            r["M7_evidence_sums"] = os.path.exists(os.path.join(ROOT, "evidence", did, "SHA256SUMS"))
            r["M7_clean"] = bool(r["M7_retired"] and r["M7_rules_open"] == 0 and r["M7_peer_rules_left"] == 0
                                 and r["M7_evidence_sums"])
            s = stats[stats["name"] == f"acdf-{did}"] if stats is not None else None
            if s is not None and len(s):
                r.update({"M8_cpu_med": round(s["cpu_pct"].median(), 2), "M8_cpu_peak": round(s["cpu_pct"].max(), 2),
                          "M8_mem_med_mib": round(s["mem_mib"].median(), 1), "M8_mem_peak_mib": round(s["mem_mib"].max(), 1),
                          "M8_samples": len(s)})
        note = m.get("note", {})
        for k in ("R1", "R2", "R3", "n_cmds", "error", "playbook_error"):
            if k in note:
                r[k] = note[k]
        rows.append(r)
    return pd.DataFrame(rows)


def overlaps(man):
    out = {}
    for m in man:
        hit = [o["run_id"] for o in man if o is not m
               and o["t_start"] < m["t_end"] and m["t_start"] < o["t_end"]]
        if hit:
            out[m["run_id"]] = "ran at the same time as " + ",".join(hit)
    return out


def at_cap(man, db, max_decoys=3):
    out = {}
    own = {m["src_ip"] for m in man}
    for m in man:
        n = db.execute("SELECT COUNT(*) FROM decoys WHERE attacker_ip IS NOT NULL AND attacker_ip != ? "
                       "AND attacker_ip IN (%s) AND started < ? AND (stopped IS NULL OR stopped > ?)"
                       % ",".join("?" * len(own)), (m["src_ip"], *own, m["t_start"], m["t_start"])).fetchone()[0]
        if n >= max_decoys:
            out[m["run_id"]] = f"{n} decoys of other runs alive at its start (cap {max_decoys})"
    return out


def r3_match(man):
    ref_p = os.path.join(OUT, "playbook_reference.json")
    if not os.path.exists(ref_p):
        return {}
    ref = {row["id"]: row["rc"] for row in json.load(open(ref_p))["rows"]}
    out = {}
    for m in man:
        p = os.path.join(OUT, f"playbook_{m['run_id']}.json")
        if os.path.exists(p):
            rows = json.load(open(p))["rows"]
            out[m["run_id"]] = sum(1 for row in rows if row["rc"] is not None and row["rc"] == ref.get(row["id"]))
    return out


def describe(x):
    x = [v for v in x if v is not None and not (isinstance(v, float) and math.isnan(v))]
    if not x:
        return {"n": 0}
    q = st.quantiles(x, n=4) if len(x) > 1 else [x[0]] * 3
    return {"n": len(x), "median": round(st.median(x), 3), "q1": round(q[0], 3), "q3": round(q[2], 3),
            "min": round(min(x), 3), "max": round(max(x), 3)}


def summary(df):
    out = []
    for sc, g in df.groupby("scenario"):
        for col in ("M1_decision_ms", "M2_lag_s", "M3_trigger_to_ready_s", "M3_deploy_s",
                    "M8_cpu_peak", "M8_mem_peak_mib", "R1", "R2", "R3_match_ref"):
            if col in g:
                ds = describe(list(g[col]))
                if ds["n"]:
                    out.append({"scenario": sc, "metric": col, **ds})
        for col in ("M4_in_decoy", "M5_leak", "M6_correct", "M7_clean"):
            if col in g:
                v = [bool(b) for b in g[col] if b is not None and not (isinstance(b, float) and math.isnan(b))]
                if not v:
                    continue
                lo, hi = wilson(sum(v), len(v))
                out.append({"scenario": sc, "metric": col, "n": len(v), "k": sum(v),
                            "rate": round(sum(v) / len(v), 3) if v else None, "ci_low": lo, "ci_high": hi})
        if "M9_verdict" in g:
            v = [x for x in g["M9_verdict"] if isinstance(x, str)]
            if v:
                lo, hi = wilson(v.count("Human"), len(v))
                out.append({"scenario": sc, "metric": "M9_human", "n": len(v), "k": v.count("Human"),
                            "rate": round(v.count("Human") / len(v), 3), "ci_low": lo, "ci_high": hi})
    return pd.DataFrame(out)


def realism(man, excluded=()):
    rows = []
    for m in man:
        if m["run_id"] in excluded:
            continue
        if m["scenario"] not in ("B1", "S4"):
            continue
        p = os.path.join(OUT, f"playbook_{m['run_id']}.json")
        if not os.path.exists(p):
            continue
        cond = "B1 Cowrie alone" if m["scenario"] == "B1" else "B2 adaptive (decoy)"
        for row in json.load(open(p))["rows"]:
            rows.append({"condition": cond, "run_id": m["run_id"], "id": row["id"], "cmd": row["cmd"],
                         "realistic": row["realistic"], "giveaway": ",".join(row["giveaways"])})
    return pd.DataFrame(rows)


def figures(df, rl):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    NAVY, ORANGE, GRID = "#1f3a5f", "#c8661c", "#d9dee5"
    plt.rcParams.update({"font.size": 9, "axes.spines.top": False, "axes.spines.right": False,
                         "axes.edgecolor": "#8a94a1", "axes.grid": True, "grid.color": GRID, "grid.linewidth": 0.6})
    d = df[df["M3_trigger_to_ready_s"].notna()]
    if len(d):
        fig, ax = plt.subplots(figsize=(6, 3))
        order = [s for s in ("S1", "S2", "S4", "S5") if s in set(d["scenario"])]
        for i, sc in enumerate(order):
            v = d[d["scenario"] == sc]["M3_trigger_to_ready_s"].astype(float)
            ax.scatter([i] * len(v), v, s=22, color=NAVY, alpha=0.75, zorder=3)
            ax.hlines(v.median(), i - 0.25, i + 0.25, color=ORANGE, linewidth=2, zorder=4)
        ax.set_xticks(range(len(order)), [f"{s} ({DEPLOY_SCEN[s]})" for s in order])
        ax.set_ylabel("decision → decoy ready (s)")
        ax.set_title("M3 deployment time per run (line = median)", loc="left")
        fig.tight_layout(); fig.savefig(os.path.join(OUT, "fig_m3_deploy.png"), dpi=200); plt.close(fig)
    d = df[df.get("M8_mem_peak_mib", pd.Series(dtype=float)).notna()] if "M8_mem_peak_mib" in df else []
    if len(d):
        fig, ax = plt.subplots(figsize=(6, 3))
        svcs = sorted(set(d["svc"]))
        for i, s in enumerate(svcs):
            v = d[d["svc"] == s]["M8_mem_peak_mib"].astype(float)
            ax.scatter([i] * len(v), v, s=22, color=NAVY, alpha=0.75, zorder=3)
            ax.hlines(v.median(), i - 0.25, i + 0.25, color=ORANGE, linewidth=2, zorder=4)
        ax.axhline(256, color="#8a94a1", linestyle="--", linewidth=1)
        ax.text(len(svcs) - 0.5, 250, "limit 256 MiB", ha="right", va="top", fontsize=8, color="#5b6573")
        ax.set_xticks(range(len(svcs)), svcs)
        ax.set_ylabel("peak memory per decoy (MiB)")
        ax.set_title("M8 memory per decoy (line = median)", loc="left")
        fig.tight_layout(); fig.savefig(os.path.join(OUT, "fig_m8_memory.png"), dpi=200); plt.close(fig)
    if len(rl):
        share = rl.groupby(["condition", "id"])["realistic"].mean().unstack(0)
        share = share.reindex(sorted(share.index, key=lambda k: (share.loc[k].min(), k)))
        fig, ax = plt.subplots(figsize=(6, 0.22 * len(share) + 1))
        y = range(len(share))
        conds = list(share.columns)
        for j, (c, col) in enumerate(zip(conds, (ORANGE, NAVY))):
            ax.barh([i + (j - 0.5) * 0.38 for i in y], share[c], height=0.36, color=col, label=c)
        ax.set_yticks(list(y), share.index)
        ax.set_xlim(0, 1); ax.set_xlabel("share of runs with a realistic answer")
        ax.legend(loc="lower right", frameon=False, fontsize=8)
        ax.set_title("Part B: realistic answer per command", loc="left")
        fig.tight_layout(); fig.savefig(os.path.join(OUT, "fig_b_realism.png"), dpi=200); plt.close(fig)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cowrie-logs", default=os.path.expanduser("~/cowrie/var/log/cowrie"))
    a = ap.parse_args()
    man = [json.loads(l) for l in open(os.path.join(OUT, "manifest.jsonl")) if l.strip()]
    db = sqlite3.connect(f"file:{os.path.join(ROOT, 'orchestrator', 'acdf.db')}?mode=ro", uri=True)
    db.row_factory = sqlite3.Row
    cowrie = "".join(text_of(p) for p in glob.glob(os.path.join(a.cowrie_logs, "cowrie.json*")))
    sp = os.path.join(OUT, "stats.csv")
    stats = pd.read_csv(sp) if os.path.exists(sp) else None
    df = run_rows(man, db, cowrie, shared_logs(), peer_table(), stats)
    ex = overlaps(man)
    for k, v in at_cap(man, db).items():
        ex[k] = ex[k] + "; " + v if k in ex else v
    mp = os.path.join(OUT, "manual_exclusions.csv")
    if os.path.exists(mp):
        for row in pd.read_csv(mp).to_dict("records"):
            ex[row["run_id"]] = (ex[row["run_id"]] + "; " if row["run_id"] in ex else "") + row["reason"]
    df["excluded"] = df["run_id"].map(ex)
    df["R3_match_ref"] = df["run_id"].map(r3_match(man))
    df.to_csv(os.path.join(OUT, "runs.csv"), index=False)
    pd.DataFrame([{"run_id": k, "reason": v} for k, v in sorted(ex.items())]).to_csv(
        os.path.join(OUT, "exclusions.csv"), index=False)
    print(f"[i] excluded (operator fault): {sorted(ex) or 'none'}")
    df = df[df["excluded"].isna()]
    valid = df.groupby("scenario").size().to_dict()
    print(f"[i] valid runs per scenario: {valid}")
    sm = summary(df)
    sm.to_csv(os.path.join(OUT, "summary.csv"), index=False)
    rl = realism(man, set(ex))
    if len(rl):
        rl.to_csv(os.path.join(OUT, "realism.csv"), index=False)
    figures(df, rl)
    pd.set_option("display.width", 200, "display.max_columns", 20)
    print(sm.to_string(index=False))
    if len(rl):
        print(rl.groupby("condition")["realistic"].agg(["mean", "count"]).round(3).to_string())
    print(f"[+] {len(df)} runs -> eval/out/runs.csv, summary.csv" + (", realism.csv" if len(rl) else "") + ", fig_*.png")


if __name__ == "__main__":
    main()
