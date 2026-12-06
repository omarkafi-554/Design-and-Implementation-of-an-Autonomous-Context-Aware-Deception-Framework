#!/usr/bin/env python3
"""compare.py - the pre-registered model comparison (GP1 Week 7, task 1; rule: llm/SELECTION_RULE.md).

  .venv-llm/bin/python llm/compare.py run              # all models, one subprocess each (clean RSS)
  .venv-llm/bin/python llm/compare.py run --model X    # one model only
  .venv-llm/bin/python llm/compare.py blind            # build the blind rating set (after run)

run: every model x 5 personas x 3 artifacts x SEEDS, the same prompts and settings; first attempt
only (no retries: the validity rate is measured, not repaired). Per model: reports/gp1/llm/<model>.json
(load time, peak RSS of its own process, SHA-256 of the GGUF, per item: VALID result and problems,
seconds, tokens, tokens/s) and every raw output in reports/gp1/llm/raw/<model>/ (also the rejected).
blind: one item per (persona, artifact) per condition - the 3 models (first VALID output among the
seeds) and the TEMPLATE baseline - shuffled with a fixed seed, written as blind/R###.txt with a
neutral header; the key (which condition is which code) goes to blind_key.json: raters do not open it."""
import argparse
import datetime
import json
import os
import random
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import honeyfiles as H  # noqa: E402

ROOT = os.path.dirname(HERE)
OUT = os.path.join(ROOT, "reports", "gp1", "llm")
SEEDS = (1001, 2002)
DAY_FILE = os.path.join(OUT, "comparison_day.txt")


def comparison_day():
    """One fixed 'today' for the whole comparison (prompts and VALID date ranges)."""
    os.makedirs(OUT, exist_ok=True)
    if not os.path.exists(DAY_FILE):
        open(DAY_FILE, "w").write(datetime.date.today().isoformat())
    return datetime.date.fromisoformat(open(DAY_FILE).read().strip())


def run_one(name):
    from backend import Backend, SETTINGS, peak_rss_mib
    b = Backend(name)
    P, day = H.personas(), comparison_day()
    raw_dir = os.path.join(OUT, "raw", name)
    os.makedirs(raw_dir, exist_ok=True)
    res = {"model": name, "sha256": b.sha, "llama_cpp_python": b.version, "settings": SETTINGS,
           "load_s": b.load_s, "day": day.isoformat(), "items": []}
    print(f"[+] {name}: loaded in {b.load_s} s, rss {peak_rss_mib()} MiB", flush=True)
    for pn in P.names:
        F = H.facts(P, pn, day)
        for art in H.ARTIFACTS:
            for seed in SEEDS:
                r = b.generate(H.prompt(art, F), H.MAX_TOKENS[art], seed, H.AUDIT_SCHEMA if art == "audit" else None)
                ok, problems, norm = H.validate(art, r["text"], F)
                base = f"{pn}.{art}.{seed}"
                open(os.path.join(raw_dir, base + ".raw.txt"), "w").write(r["text"])
                if ok:
                    open(os.path.join(raw_dir, base + ".valid.txt"), "w").write(norm)
                res["items"].append({"persona": pn, "artifact": art, "seed": seed, "ok": ok, "problems": problems,
                                     **{k: r[k] for k in ("seconds", "tokens", "tok_s", "finish")}})
                print(f"    {pn:9} {art:6} seed {seed}: {'OK ' if ok else 'BAD'} {r['seconds']:6.1f} s "
                      f"{r['tok_s']} tok/s {'; '.join(problems[:2])}", flush=True)
    res["peak_rss_mib"] = peak_rss_mib()
    n_ok = sum(i["ok"] for i in res["items"])
    res["validity"] = round(n_ok / len(res["items"]), 3)
    json.dump(res, open(os.path.join(OUT, f"{name}.json"), "w"), indent=1)
    print(f"[+] {name}: validity {n_ok}/{len(res['items'])}, peak RSS {res['peak_rss_mib']} MiB", flush=True)


def run_all(models):
    for m in models:          # a fresh process per model: its own peak RSS, no memory carried over
        rc = subprocess.call([sys.executable, os.path.abspath(__file__), "run", "--model", m])
        if rc:
            print(f"[-] {m}: failed (exit {rc}); recorded as not eligible", flush=True)
            json.dump({"model": m, "failed": rc}, open(os.path.join(OUT, f"{m}.json"), "w"))


def blind(models):
    P, day = H.personas(), comparison_day()
    rng = random.Random(20261102)
    items = []
    for pn in P.names:
        for art in H.ARTIFACTS:
            items.append(("TEMPLATE", pn, art, H.template(art, P, pn, day)))
            for m in models:
                text = None
                for seed in SEEDS:
                    f = os.path.join(OUT, "raw", m, f"{pn}.{art}.{seed}.valid.txt")
                    if os.path.exists(f):
                        text = open(f).read()
                        break
                items.append((m, pn, art, text))
    rng.shuffle(items)
    bdir = os.path.join(OUT, "blind")
    os.makedirs(bdir, exist_ok=True)
    key, sheet = {}, ["code,realism,consistency,enticement"]
    label = {"readme": "docs/README.md (web server)", "applog": "/logs/app.log (web server)",
             "audit": "audit_log table rows (database)"}
    k = 0
    for cond, pn, art, text in items:
        if text is None:                                   # no valid output for this cell
            key[f"MISSING-{cond}-{pn}-{art}"] = {"condition": cond, "persona": pn, "artifact": art, "missing": True}
            continue
        k += 1
        code = f"R{k:03d}"
        app = P.cfg["personas"][pn]["app"]
        open(os.path.join(bdir, code + ".txt"), "w").write(
            f"### {code} | ACME Corp - {app} | {label[art]}\n\n{text}")
        key[code] = {"condition": cond, "persona": pn, "artifact": art}
        sheet.append(f"{code},,,")
    json.dump(key, open(os.path.join(OUT, "blind_key.json"), "w"), indent=1)
    open(os.path.join(OUT, "ratings_TEMPLATE.csv"), "w").write("\n".join(sheet) + "\n")
    print(f"[+] {k} items in {bdir}; sheet ratings_TEMPLATE.csv (copy it to ratings_<rater>.csv)")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=("run", "blind"))
    ap.add_argument("--model")
    a = ap.parse_args()
    sys.path.insert(0, HERE)
    from backend import MODELS
    if a.cmd == "run":
        run_one(a.model) if a.model else run_all(list(MODELS))
    else:
        blind(list(MODELS))
