import json, re, sys, glob, datetime, statistics as st
sys.path.insert(0, "llm")
import honeyfiles as H
from select_model import RULE
EXP7B = "--exp" in sys.argv and sys.argv[-1] == "7b"
OUT = "reports/gp1/llm7b" if EXP7B else "reports/gp1/llm"
if EXP7B:
    import exp7b
day = datetime.date.fromisoformat(open(f"{OUT}/comparison_day.txt").read().strip())
P = H.personas()
frozen = H.GIVEAWAY
fixed = frozen if EXP7B else re.compile(frozen.pattern.replace("persona", r"\bpersonas?\b"), frozen.flags)
table = {}
for f in sorted(glob.glob(f"{OUT}/*.json")):
    d = json.load(open(f))
    if "items" not in d or "model" not in d:
        continue
    m = d["model"]
    why = [f"validity {d['validity']} < {RULE['min_validity']}"] if d["validity"] < RULE["min_validity"] else []
    if d["peak_rss_mib"] > RULE["max_rss_mib"]:
        why.append(f"peak RSS {d['peak_rss_mib']} MiB > {RULE['max_rss_mib']}")
    H.GIVEAWAY = fixed
    per_art = {a: 0 for a in H.ARTIFACTS}
    for i in d["items"]:
        t = open(f"{OUT}/raw/{m}/{i['persona']}.{i['artifact']}.{i['seed']}.raw.txt").read()
        if EXP7B:
            t = exp7b.finish(i["artifact"], t)
            F = exp7b.facts(P, i["persona"], day)
        else:
            F = H.facts(P, i["persona"], day)
        per_art[i["artifact"]] += H.validate(i["artifact"], t, F)[0]
    H.GIVEAWAY = frozen
    table[m] = {"eligible": not why, "why": why, "validity": d["validity"],
                "validity_by_artifact": {a: sum(i["ok"] for i in d["items"] if i["artifact"] == a) for a in H.ARTIFACTS},
                "peak_rss_mib": d["peak_rss_mib"], "load_s": d["load_s"],
                "median_s": round(st.median(i["seconds"] for i in d["items"]), 1),
                "median_tok_s": round(st.median(i["tok_s"] for i in d["items"]), 2),
                "secondary_validity_word_fix": round(sum(per_art.values()) / len(d["items"]), 3),
                "secondary_by_artifact": per_art}
eligible = [m for m in table if table[m]["eligible"]]
if eligible:
    sys.exit("[!] an eligible model exists: use compare7b.py blind + select_model7b.py" if EXP7B else "[!] an eligible model exists: use compare.py blind + select_model.py instead")
dec = {"rule": RULE, "models": table, "eligible": [], "ships": "TEMPLATE",
       "blind_rating": "not run: no eligible model (rule step 2 ranks eligible models only)",
       "deviation": "Week 7b: the validator word fix was declared before the run (llm/exp7b.py); the secondary re-check equals the primary." if EXP7B else "VALID() matched 'persona' inside 'personal'; secondary validity re-checks the saved raw "
                    "outputs with a whole-word match. The decision uses the frozen VALID() only.",
       "date_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
json.dump(dec, open(f"{OUT}/selection.json", "w"), indent=1)
for m, v in table.items():
    print(f"{m:11} valid {v['validity']:.2f} {v['validity_by_artifact']} | word-fix {v['secondary_validity_word_fix']:.2f} "
          f"{v['secondary_by_artifact']} | RSS {v['peak_rss_mib']} | {v['median_s']} s, {v['median_tok_s']} tok/s")
print("ships:", dec["ships"])
