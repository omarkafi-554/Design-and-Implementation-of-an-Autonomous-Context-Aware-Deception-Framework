#!/usr/bin/env python3
"""compare7b.py - GP1 Week 7b comparison (rule: llm/SELECTION_RULE_7b.md). Same design as compare.py
(Week 7, kept unchanged with its results); the only factor that changes is in exp7b.py.

  .venv-llm/bin/python llm/compare7b.py pilot --model X   # technical check, NOT counted (seed 999, crm)
  .venv-llm/bin/python llm/compare7b.py run               # all models, one subprocess each
  .venv-llm/bin/python llm/compare7b.py blind             # blind rating set (only if a model is eligible)

run: model x 5 personas x 3 artifacts x seeds (1001, 2002). PRIMARY = first attempt (as in Week 7).
SECONDARY (declared before the run): when the first attempt fails, up to 2 more attempts with seeds
seed+100 and seed+200 -> validity@3 and attempts-to-valid. Only first-attempt outputs enter the
blind set. Output: reports/gp1/llm7b/<model>.json and raw/<model>/ (every output, also rejected)."""
import argparse
import datetime
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import exp7b as X  # noqa: E402  (applies the declared validator fix)
import honeyfiles as H  # noqa: E402
import compare as C  # noqa: E402  (blind() reused with OUT switched to Week 7b)

ROOT = os.path.dirname(HERE)
OUT = os.path.join(ROOT, "reports", "gp1", "llm7b")
SEEDS = (1001, 2002)
RETRY = (100, 200)


def comparison_day():
    os.makedirs(OUT, exist_ok=True)
    f = os.path.join(OUT, "comparison_day.txt")
    if not os.path.exists(f):
        open(f, "w").write(datetime.date.today().isoformat())
    return datetime.date.fromisoformat(open(f).read().strip())


def _one(b, art, F, seed):
    r = b.generate(X.prompt(art, F), X.MAX_TOKENS[art], seed, X.schema(art, F))
    shown = X.finish(art, r["text"])
    ok, problems, norm = H.validate(art, shown, F)
    return r, shown, ok, problems, norm


def run_one(name):
    from backend import Backend, SETTINGS, peak_rss_mib
    b = Backend(name)
    P, day = H.personas(), comparison_day()
    raw_dir = os.path.join(OUT, "raw", name)
    os.makedirs(raw_dir, exist_ok=True)
    res = {"model": name, "experiment": "7b", "sha256": b.sha, "llama_cpp_python": b.version,
           "settings": SETTINGS, "max_tokens": X.MAX_TOKENS, "load_s": b.load_s, "day": day.isoformat(),
           "items": []}
    print(f"[+] {name}: loaded in {b.load_s} s, rss {peak_rss_mib()} MiB", flush=True)
    for pn in P.names:
        F = X.facts(P, pn, day)
        for art in H.ARTIFACTS:
            for seed in SEEDS:
                base = f"{pn}.{art}.{seed}"
                r, shown, ok, problems, norm = _one(b, art, F, seed)
                open(os.path.join(raw_dir, base + ".raw.txt"), "w").write(r["text"])
                if art == "applog":
                    open(os.path.join(raw_dir, base + ".rendered.txt"), "w").write(shown)
                if ok:
                    open(os.path.join(raw_dir, base + ".valid.txt"), "w").write(norm)
                item = {"persona": pn, "artifact": art, "seed": seed, "ok": ok, "problems": problems,
                        **{k: r[k] for k in ("seconds", "tokens", "tok_s", "finish")}, "retries": []}
                tag = "OK " if ok else "BAD"
                if not ok:                                   # secondary: up to 2 more attempts
                    for k, off in enumerate(RETRY, 2):
                        r2, shown2, ok2, pr2, norm2 = _one(b, art, F, seed + off)
                        open(os.path.join(raw_dir, f"{base}.a{k}.raw.txt"), "w").write(r2["text"])
                        if ok2:
                            open(os.path.join(raw_dir, f"{base}.a{k}.ok.txt"), "w").write(norm2)
                        item["retries"].append({"seed": seed + off, "ok": ok2, "problems": pr2,
                                                "seconds": r2["seconds"], "finish": r2["finish"]})
                        if ok2:
                            break
                    tag += f" (retries {'->'.join('ok' if x['ok'] else 'bad' for x in item['retries'])})"
                res["items"].append(item)
                print(f"    {pn:9} {art:6} seed {seed}: {tag} {r['seconds']:6.1f} s {r['tok_s']} tok/s "
                      f"{'; '.join(problems[:2])}", flush=True)
    items = res["items"]
    res["peak_rss_mib"] = peak_rss_mib()
    res["validity"] = round(sum(i["ok"] for i in items) / len(items), 3)
    res["validity_at3"] = round(sum(i["ok"] or any(x["ok"] for x in i["retries"]) for i in items) / len(items), 3)
    att = [1 if i["ok"] else next((k for k, x in enumerate(i["retries"], 2) if x["ok"]), None) for i in items]
    res["mean_attempts_to_valid"] = round(sum(a for a in att if a) / max(1, sum(1 for a in att if a)), 2)
    json.dump(res, open(os.path.join(OUT, f"{name}.json"), "w"), indent=1)
    print(f"[+] {name}: validity {sum(i['ok'] for i in items)}/{len(items)}, validity@3 {res['validity_at3']}, "
          f"peak RSS {res['peak_rss_mib']} MiB", flush=True)


def pilot(name):
    """Technical check of the grammar on one model (persona crm, seed 999): not part of the result."""
    from backend import Backend
    b = Backend(name)
    P = H.personas()
    F = X.facts(P, "crm", datetime.date.today())
    r, shown, ok, problems, _ = _one(b, "applog", F, 999)
    print(shown[:900])
    print(f"[pilot] {name}: finish={r['finish']} tokens={r['tokens']} {r['seconds']} s, VALID={ok} {problems[:3]}")


def run_all(models):
    for m in models:
        rc = subprocess.call([sys.executable, os.path.abspath(__file__), "run", "--model", m])
        if rc:
            print(f"[-] {m}: failed (exit {rc}); recorded as not eligible", flush=True)
            json.dump({"model": m, "failed": rc}, open(os.path.join(OUT, f"{m}.json"), "w"))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=("pilot", "run", "blind"))
    ap.add_argument("--model")
    a = ap.parse_args()
    from backend import MODELS
    if a.cmd == "pilot":
        pilot(a.model or "gemma4-e2b")
    elif a.cmd == "run":
        run_one(a.model) if a.model else run_all(list(MODELS))
    else:
        C.OUT, C.DAY_FILE = OUT, os.path.join(OUT, "comparison_day.txt")
        elig = []
        for m in MODELS:
            f = os.path.join(OUT, f"{m}.json")
            d = json.load(open(f)) if os.path.exists(f) else {}
            if d.get("validity", 0) >= 0.80 and d.get("peak_rss_mib", 1e9) <= 5120:
                elig.append(m)
        print(f"[+] eligible: {elig or 'none (no blind rating: TEMPLATE ships)'}")
        if not elig:
            sys.exit(0)
        C.blind(elig)                       # eligible models + TEMPLATE only, first-attempt outputs
