#!/usr/bin/env python3
"""deferral_replay.py - choose the decision policy around the frozen Model E on TRAINING data only
(GP1 Week 4b, task 2.2; PREREG_AMENDMENT_3).

Stages (run from ~/deception-framework, in this order):
  freeze  writes reports/gp1/AMENDMENT_3_SHA256.txt: SHA-256 of the amendment, of this script, of
          policy/deferral.py and of its test, with the UTC time. Refuses to overwrite.
  case    the frozen Model E (models/model_E_v2.joblib, SHA checked) on the windows of the Week 4
          session 9b61257cb690 (hand-typed human, Bot at line 3), under every candidate policy.
          Descriptive only: this session is not used to choose anything.
  tune    refuses to run unless the freeze file matches the files. Population = the dev sessions
          Model E was trained on (16_ensemble_v2.a3_population: same checks, stops on any
          difference). Leave-one-group-out (group = participant / bot class): for each held-out
          group the frozen CONFIGURATION (16_ensemble_v2.make_vote) is refitted on the other
          groups' rows, and the held-out sessions are scored on every window k = 3..10 they
          reach (member votes). Every candidate of deferral.candidates() is applied, the metrics
          of PREREG_AMENDMENT_3 §5 are computed, and the policy is chosen with the rule of §6.
          Nothing else is tuned. Writes reports/gp1/policy/{tune.json, tune_table.csv,
          sessions.csv, selection.json}.

    python3 policy/deferral_replay.py freeze
    python3 policy/deferral_replay.py case
    python3 policy/deferral_replay.py tune
"""
import argparse
import datetime
import hashlib
import importlib.util
import json
import os
import statistics
import sys

import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import matthews_corrcoef

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(ROOT, "scripts"))
import deferral as P  # noqa: E402
import fv2  # noqa: E402

A3 = ["log_gap_median", "gap_cv", "log_max_rate"]
OUT = os.path.join(ROOT, "reports", "gp1", "policy")
FREEZE = os.path.join(ROOT, "reports", "gp1", "AMENDMENT_3_SHA256.txt")
FROZEN_FILES = ["docs/PREREG_AMENDMENT_3_POLICY.md", "policy/deferral.py", "policy/deferral_replay.py",
                "policy/tests/test_deferral.py"]
MODEL_E_SHA = "cfa7b15ef201ca20c49e0b2a4baf4f5a11fd7334b8af4f7d302ef37dcf414c22"
E1_LIMIT = 0.10                     # bot -> Human limit of PREREG_AMENDMENT_2 (E1), reused in §6
MAX_K = 10


def module(name):
    spec = importlib.util.spec_from_file_location(name.replace(".py", ""), os.path.join(ROOT, "scripts", name))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


# ------------------------------------------------------------------ windows and votes
def window_rows(lines, max_k=MAX_K):
    """[(k, [A3 features of lines k-2..k])] for every window the session reaches."""
    out = []
    for k, a, b in P.window_slices(len(lines), max_k):
        f = fv2.json_prefix_features(lines[a:b], None, 3)
        out.append((k, [f[c] for c in A3]))
    return out


def member_votes(clf, X):
    """Member labels per row (1 = Human), as 16_ensemble_v2.vote_share computes them."""
    X = np.asarray(X, dtype=float)
    return [tuple(int(v) for v in row) for row in clf.classes_[clf.transform(X)]]


# ------------------------------------------------------------------ metrics (§5)
def metrics(df, col, m11=None):
    y = df.is_human.values
    v = df[col].values
    pred = (v == "Human").astype(int)
    hum, bot = y == 1, y == 0
    lines = [x for x in df[col + "_line"].values if x == x and x is not None]
    out = {
        "n": int(len(df)), "humans": int(hum.sum()), "bots": int(bot.sum()),
        "human_to_human": int(((v == "Human") & hum).sum()),
        "human_to_bot": int(((v == "Bot") & hum).sum()),
        "human_undecided": int(((v == "Undecided") & hum).sum()),
        "bot_to_bot": int(((v == "Bot") & bot).sum()),
        "bot_to_human": int(((v == "Human") & bot).sum()),
        "bot_undecided": int(((v == "Undecided") & bot).sum()),
        "revised": int(df[col + "_revised"].sum()),
    }
    out["human_loss_rate"] = round((out["human_to_bot"] + out["human_undecided"]) / max(out["humans"], 1), 4)
    out["bot_to_human_rate"] = round(out["bot_to_human"] / max(out["bots"], 1), 4)
    out["coverage"] = round(float((v != "Undecided").mean()), 4)
    out["median_decision_line"] = statistics.median(lines) if lines else None
    out["MCC_operational"] = round(float(matthews_corrcoef(y, pred)), 4)
    if m11 is not None:
        out["MCC_95CI"] = m11.group_bootstrap(df.group.values, y, pred)
    return out


def select(table):
    """§6: among the B candidates with bot->Human <= E1_LIMIT, the lowest human-loss rate; ties
    -> smaller k_max, then unanimous, then no revision. Chosen only if strictly better than A."""
    a = next(r for r in table if r["name"] == "A")
    ok = [r for r in table if r["name"] != "A" and r["bot_to_human_rate"] <= E1_LIMIT]
    if not ok:
        return {"chosen": "A", "why": "no B candidate keeps bot->Human within the limit", "rule_A": a}
    best = min(ok, key=lambda r: (r["human_loss_rate"], r["k_max"], r["agree"] != P.UNANIMOUS,
                                  r["revise_to"] != r["k_max"]))
    if best["human_loss_rate"] >= a["human_loss_rate"]:
        return {"chosen": "A", "why": "no B candidate loses fewer humans than A", "best_B": best, "rule_A": a}
    return {"chosen": best["name"], "why": "lowest human loss within the bot->Human limit (§6)",
            "policy": {k: best[k] for k in ("k_max", "agree", "revise_to")}, "best": best, "rule_A": a}


def apply_all(df):
    """Add verdict / line / revised columns for every candidate."""
    for c in P.candidates():
        res = [P.decide(w, c["k_max"], c["agree"], c["revise_to"]) for w in df.windows]
        df[c["name"]] = [r["verdict"] for r in res]
        df[c["name"] + "_line"] = [r["line"] for r in res]
        df[c["name"] + "_revised"] = [r["revised"] for r in res]
    return df


def run_logo(d, S, make_vote):
    """d: population (session, group, is_human, A3 at k=3). Returns one row per session with the
    member votes of every window, from the model fitted without the session's group."""
    rows = []
    for g in sorted(d.group.unique()):
        tr, te = d[d.group != g], d[d.group == g]
        clf = make_vote().fit(tr[A3].values, tr.is_human.values)
        for _, r in te.iterrows():
            lines, _, _ = fv2.input_lines(S[r.session]["cmds"])
            wr = window_rows(lines)
            if not np.allclose(wr[0][1], r[A3].values.astype(float), atol=1e-9, equal_nan=True):
                sys.exit(f"[-] window 3 of {r.session} differs from the population row - stop")
            votes = member_votes(clf, [x for _, x in wr])
            rows.append({"session": r.session, "group": r.group, "is_human": int(r.is_human),
                         "n_lines": len(lines), "windows": votes,
                         "votes": " ".join(f"k{k}:{''.join(map(str, v))}" for (k, _), v in zip(wr, votes))})
    return pd.DataFrame(rows)


# ------------------------------------------------------------------ stages
def freeze(a):
    if os.path.exists(FREEZE):
        sys.exit(f"[-] {FREEZE} exists: the policy is already frozen")
    missing = [f for f in FROZEN_FILES if not os.path.exists(os.path.join(ROOT, f))]
    if missing:
        sys.exit(f"[-] missing: {missing}")
    os.makedirs(os.path.dirname(FREEZE), exist_ok=True)
    now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    with open(FREEZE, "w") as f:
        f.write(f"frozen_utc {now}\n")
        for rel in FROZEN_FILES:
            f.write(f"{sha256(os.path.join(ROOT, rel))}  {rel}\n")
        f.write(f"{MODEL_E_SHA}  models/model_E_v2.joblib\n")
    print(open(FREEZE).read())
    print(f"[+] {FREEZE}")


def check_freeze():
    if not os.path.exists(FREEZE):
        sys.exit("[-] run the freeze stage first (the selection rule must be fixed before the replay)")
    for line in open(FREEZE):
        if line.startswith("frozen_utc"):
            continue
        h, rel = line.split()
        if sha256(os.path.join(ROOT, rel)) != h:
            sys.exit(f"[-] {rel} changed after the freeze - stop")


def case(a):
    path = os.path.join(ROOT, "models", "model_E_v2.joblib")
    if sha256(path) != MODEL_E_SHA:
        sys.exit("[-] models/model_E_v2.joblib is not the frozen Model E - stop")
    clf = joblib.load(path)["clf"]
    S, _ = module("10_build_lab_v2.py").load(a.cowrie)
    if a.session not in S:
        sys.exit(f"[-] session {a.session} not in {a.cowrie}")
    lines, _, _ = fv2.input_lines(S[a.session]["cmds"])
    wr = window_rows(lines)
    votes = member_votes(clf, [x for _, x in wr])
    out = {"session": a.session, "n_lines": len(lines), "model_E_sha256": MODEL_E_SHA,
           "lines": [{"t": round(t - lines[0][0], 2), "input": s} for t, s in lines],
           "windows": [{"k": k, "features": dict(zip(A3, map(float, x))), "member_votes_human": list(v)}
                       for (k, x), v in zip(wr, votes)],
           "policies": {c["name"]: P.decide(votes, c["k_max"], c["agree"], c["revise_to"]) for c in P.candidates()},
           "note": "descriptive case study (Week 4 failure); not used to choose the policy"}
    os.makedirs(OUT, exist_ok=True)
    json.dump(out, open(os.path.join(OUT, f"case_{a.session}.json"), "w"), indent=1)
    for w in out["windows"]:
        print(f"  k={w['k']}  votes(Human)={w['member_votes_human']}")
    for n, r in out["policies"].items():
        print(f"  {n:10} {r['verdict']:9} line={r['line']}" + ("  (revised)" if r["revised"] else ""))
    print(f"[+] {OUT}/case_{a.session}.json")


def tune(a):
    check_freeze()
    m16, m11 = module("16_ensemble_v2.py"), module("11_eval_v2.py")
    d, k, checks, _ = m16.a3_population(a)
    if k != P.K0:
        sys.exit(f"[-] Model E's k is {k}, the policy assumes {P.K0} - stop")
    S, _ = module("10_build_lab_v2.py").load(a.cowrie)
    df = apply_all(run_logo(d, S, m16.make_vote))
    table = []
    for c in P.candidates():
        m = metrics(df, c["name"], m11)
        table.append({**c, **m})
        print(f"  {c['name']:10} human_loss {m['human_loss_rate']:.3f}  bot->H {m['bot_to_human_rate']:.3f}  "
              f"coverage {m['coverage']:.3f}  median line {m['median_decision_line']}  MCC {m['MCC_operational']}")
    sel = select(table)
    reach = {f"sessions_reaching_line_{x}": int((df.n_lines >= x).sum()) for x in (3, 4, 5)}
    out = {"stage": "tune", "amendment": "PREREG_AMENDMENT_3", "population": {
               "sessions": int(len(df)), "humans": int(df.is_human.sum()), "bots": int((df.is_human == 0).sum()),
               "groups": int(df.group.nunique()), **reach},
           "data_checks": checks, "freeze": open(FREEZE).read(), "candidates": table, "selection": sel,
           "versions": m16.versions(),
           "note": "LOGO on the dev sessions only; the frozen Model E itself is not used here"}
    os.makedirs(OUT, exist_ok=True)
    json.dump(out, open(os.path.join(OUT, "tune.json"), "w"), indent=1, default=str)
    pd.DataFrame([{k2: v for k2, v in r.items() if k2 != "MCC_95CI"} for r in table]).to_csv(
        os.path.join(OUT, "tune_table.csv"), index=False)
    df.drop(columns=["windows"]).to_csv(os.path.join(OUT, "sessions.csv"), index=False)
    json.dump(sel, open(os.path.join(OUT, "selection.json"), "w"), indent=1, default=str)
    print(json.dumps(out["population"], indent=1))
    print(f"[+] chosen: {sel['chosen']}  ({sel['why']})")
    print(f"[+] {OUT}/tune.json, tune_table.csv, sessions.csv, selection.json")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("stage", choices=["freeze", "case", "tune"])
    ap.add_argument("--features", default="data/processed/lab_v2_features.csv")
    ap.add_argument("--cowrie", default=os.path.expanduser("~/cowrie/var/log/cowrie"))
    ap.add_argument("--model-a", dest="model_a", default="models/model_A_v2.joblib")
    ap.add_argument("--model-a3", dest="model_a3", default="models/model_A3_v2.joblib")
    ap.add_argument("--session", default="9b61257cb690")
    a = ap.parse_args()
    {"freeze": freeze, "case": case, "tune": tune}[a.stage](a)


if __name__ == "__main__":
    main()
