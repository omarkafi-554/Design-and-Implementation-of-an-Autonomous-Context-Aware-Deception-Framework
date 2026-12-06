#!/usr/bin/env python3
import argparse
import datetime
import hashlib
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import honeyfiles as H

ROOT = os.path.dirname(HERE)
OUT = os.path.join(ROOT, "content", "llm")
FNAME = {"readme": "readme.md", "applog": "applog.log", "audit": "audit.json"}


def generate_all(backend, P, day, out_dir=OUT, seed0=7000, log=print, exp=None):
    os.makedirs(os.path.join(out_dir, "raw"), exist_ok=True)
    man = {"model": backend.name if backend else "TEMPLATE", "model_sha256": getattr(backend, "sha", None),
           "llama_cpp_python": getattr(backend, "version", None),
           "settings": getattr(sys.modules.get("backend"), "SETTINGS", {}), "generated_day": day.isoformat(),
           "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "items": [],
           "experiment": "7b" if exp else "7"}
    for name in P.names:
        F = exp.facts(P, name, day) if exp else H.facts(P, name, day)
        os.makedirs(os.path.join(out_dir, name), exist_ok=True)
        for k, art in enumerate(H.ARTIFACTS):
            pr = exp.prompt(art, F) if exp else H.prompt(art, F)
            mt = (exp.MAX_TOKENS if exp else H.MAX_TOKENS)[art]
            sch = exp.schema(art, F) if exp else (H.AUDIT_SCHEMA if art == "audit" else None)
            item = {"persona": name, "artifact": art, "prompt_sha256": hashlib.sha256(pr.encode()).hexdigest(),
                    "attempts": [], "source": None}
            final = None
            for a in range(H.MAX_ATTEMPTS if backend else 0):
                seed = seed0 + 100 * P.names.index(name) + 10 * k + a
                r = backend.generate(pr, mt, seed, sch)
                ok, problems, norm = H.validate(art, exp.finish(art, r["text"]) if exp else r["text"], F)
                raw = os.path.join(out_dir, "raw", f"{name}.{art}.{a}.txt")
                open(raw, "w").write(r["text"])
                item["attempts"].append({"seed": seed, "ok": ok, "problems": problems, "seconds": r["seconds"],
                                         "tokens": r["tokens"], "finish": r["finish"]})
                log(f"[gen] {name:9} {art:6} attempt {a + 1}: {'OK' if ok else 'rejected ' + '; '.join(problems[:3])}"
                    f" ({r['seconds']} s)")
                if ok:
                    final, item["source"] = norm, "llm"
                    break
            if final is None:
                final, item["source"] = H.template(art, P, name, day), "template"
            path = os.path.join(out_dir, name, FNAME[art])
            open(path, "w").write(final)
            item["sha256"] = hashlib.sha256(final.encode()).hexdigest()
            man["items"].append(item)
    man["fallback_rate"] = round(sum(i["source"] == "template" for i in man["items"]) / len(man["items"]), 3)
    json.dump(man, open(os.path.join(out_dir, "manifest.json"), "w"), indent=1)
    return man


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", required=True)
    ap.add_argument("--seed", type=int, default=7000)
    ap.add_argument("--exp", choices=("7", "7b"), default="7")
    a = ap.parse_args()
    b = None
    if a.model != "TEMPLATE":
        from backend import Backend
        b = Backend(a.model)
        print(f"[+] {a.model} loaded in {b.load_s} s (sha {b.sha[:16]})")
    exp = None
    if a.exp == "7b":
        import exp7b as exp
    m = generate_all(b, H.personas(), datetime.date.today(), seed0=a.seed, exp=exp)
    print(f"[+] {len(m['items'])} files, fallback rate {m['fallback_rate']}; manifest {OUT}/manifest.json")
