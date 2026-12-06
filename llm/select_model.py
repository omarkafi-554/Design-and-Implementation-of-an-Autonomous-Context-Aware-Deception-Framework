#!/usr/bin/env python3
"""select_model.py - apply the frozen rule (llm/SELECTION_RULE.md) to the comparison and the blind
ratings (GP1 Week 7). Pure Python + optional scipy (Wilcoxon). Writes reports/gp1/llm/selection.json
and selection.md.   Run:  python3 llm/select_model.py   (ratings_<rater>.csv must be filled)"""
import csv
import glob
import json
import os
import statistics as st
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import honeyfiles as H  # noqa: E402

OUT = os.path.join(os.path.dirname(HERE), "reports", "gp1", "llm")
RULE = {"min_validity": 0.80, "max_rss_mib": 5 * 1024, "tie": 0.25}
DIMS = ("realism", "consistency", "enticement")


def krippendorff_ordinal(units, cats=(1, 2, 3, 4, 5)):
    """alpha for ordinal data; units = list of lists of the values given to one item."""
    from itertools import permutations
    o = {(c, k): 0.0 for c in cats for k in cats}
    for vals in units:
        m = len(vals)
        if m < 2:
            continue
        for i, j in permutations(range(m), 2):
            o[(vals[i], vals[j])] += 1.0 / (m - 1)
    n_c = {c: sum(o[(c, k)] for k in cats) for c in cats}
    n = sum(n_c.values())
    if n <= 1:
        return None

    def d2(c, k):
        lo, hi = sorted((c, k))
        s = sum(n_c[g] for g in cats if lo <= g <= hi) - (n_c[c] + n_c[k]) / 2
        return s * s
    do = sum(o[(c, k)] * d2(c, k) for c in cats for k in cats)
    de = sum(n_c[c] * n_c[k] * d2(c, k) for c in cats for k in cats) / (n - 1)
    return round(1 - do / de, 3) if de else None


def quad_kappa(a, b, cats=(1, 2, 3, 4, 5)):
    k = len(cats)
    idx = {c: i for i, c in enumerate(cats)}
    O = [[0] * k for _ in range(k)]
    for x, y in zip(a, b):
        O[idx[x]][idx[y]] += 1
    n = len(a)
    if not n:
        return None
    ra = [sum(r) for r in O]
    cb = [sum(O[i][j] for i in range(k)) for j in range(k)]
    num = den = 0.0
    for i in range(k):
        for j in range(k):
            w = (i - j) ** 2 / (k - 1) ** 2
            num += w * O[i][j]
            den += w * ra[i] * cb[j] / n
    return round(1 - num / den, 3) if den else None


def load():
    models = {}
    for f in glob.glob(os.path.join(OUT, "*.json")):
        d = json.load(open(f))
        if "model" in d and ("items" in d or "failed" in d):
            models[d["model"]] = d
    key = json.load(open(os.path.join(OUT, "blind_key.json")))
    raters = {}
    for f in sorted(glob.glob(os.path.join(OUT, "ratings_*.csv"))):
        r = os.path.basename(f)[8:-4]
        if r == "TEMPLATE":
            continue
        rows = {}
        for row in csv.DictReader(open(f)):
            if row.get("realism", "").strip():
                rows[row["code"]] = {d: int(row[d]) for d in DIMS if row.get(d, "").strip()}
        raters[r] = rows
    return models, key, raters


def main():
    models, key, raters = load()
    if len(raters) < 2:
        sys.exit("[-] at least two filled ratings_<rater>.csv files are needed")
    codes = [c for c in key if not key[c].get("missing")]
    per_item = {}                               # code -> mean of the raters, per dimension
    for c in codes:
        per_item[c] = {d: st.mean([raters[r][c][d] for r in raters if c in raters[r] and d in raters[r][c]])
                       for d in DIMS if any(c in raters[r] for r in raters)}
    conds = sorted({key[c]["condition"] for c in codes})
    summary = {}
    for cond in conds:
        cs = [c for c in codes if key[c]["condition"] == cond and per_item.get(c)]
        summary[cond] = {d: round(st.mean(per_item[c][d] for c in cs), 3) for d in DIMS}
        summary[cond]["n_items"] = len(cs)
        summary[cond]["missing_cells"] = sum(1 for k, v in key.items() if v.get("missing") and v["condition"] == cond)
    agree = {"alpha_realism": krippendorff_ordinal([[raters[r][c]["realism"] for r in raters if c in raters[r]]
                                                    for c in codes])}
    names = sorted(raters)
    for i in range(len(names)):
        for j in range(i + 1, len(names)):
            common = [c for c in codes if c in raters[names[i]] and c in raters[names[j]]]
            agree[f"kappa_{names[i]}_{names[j]}"] = quad_kappa([raters[names[i]][c]["realism"] for c in common],
                                                                [raters[names[j]][c]["realism"] for c in common])
    eligible, table = [], {}
    for m, d in sorted(models.items()):
        if d.get("failed"):
            table[m] = {"eligible": False, "why": f"failed (exit {d['failed']})"}
            continue
        secs = st.median(i["seconds"] for i in d["items"])
        why = []
        if d["validity"] < RULE["min_validity"]:
            why.append(f"validity {d['validity']} < {RULE['min_validity']}")
        if d["peak_rss_mib"] > RULE["max_rss_mib"]:
            why.append(f"peak RSS {d['peak_rss_mib']} MiB > {RULE['max_rss_mib']}")
        texts = [open(f).read() for f in glob.glob(os.path.join(OUT, "raw", m, "*.valid.txt"))]
        table[m] = {"eligible": not why, "why": why, "validity": d["validity"], "peak_rss_mib": d["peak_rss_mib"],
                    "median_s": round(secs, 1), "load_s": d["load_s"], "sha256": d["sha256"],
                    "realism": summary.get(m, {}).get("realism"), "distinct2": round(H.distinct2(texts), 3)}
        if not why and m in summary:
            eligible.append(m)
    ranked = sorted(eligible, key=lambda m: -table[m]["realism"])
    choice = ranked[0] if ranked else None
    if len(ranked) > 1 and abs(table[ranked[0]]["realism"] - table[ranked[1]]["realism"]) <= RULE["tie"]:
        tied = [m for m in ranked if table[ranked[0]]["realism"] - table[m]["realism"] <= RULE["tie"]]
        choice = sorted(tied, key=lambda m: (-table[m]["validity"], table[m]["median_s"]))[0]
    tpl = summary.get("TEMPLATE", {}).get("realism")
    beats = choice is not None and tpl is not None and table[choice]["realism"] > tpl
    wil = None
    if choice:
        pairs = {}
        for c in codes:
            k = (key[c]["persona"], key[c]["artifact"])
            pairs.setdefault(k, {})[key[c]["condition"]] = per_item[c]["realism"]
        x = [(v[choice], v["TEMPLATE"]) for v in pairs.values() if choice in v and "TEMPLATE" in v]
        try:
            from scipy.stats import wilcoxon
            res = wilcoxon([a for a, _ in x], [b for _, b in x])
            wil = {"n": len(x), "statistic": float(res.statistic), "p": round(float(res.pvalue), 4)}
        except Exception as e:                  # scipy missing or all differences zero
            wil = {"n": len(x), "error": str(e)[:80]}
    decision = {"rule": RULE, "models": table, "ratings": summary, "agreement": agree, "selected": choice,
                "template_realism": tpl, "selected_beats_template": beats, "wilcoxon_vs_template": wil,
                "ships": choice if beats else "TEMPLATE"}
    json.dump(decision, open(os.path.join(OUT, "selection.json"), "w"), indent=1)
    print(json.dumps(decision, indent=1))


if __name__ == "__main__":
    main()
