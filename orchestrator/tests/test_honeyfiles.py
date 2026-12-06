#!/usr/bin/env python3
import datetime
import io
import json
import os
import re
import sys
import tarfile
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "orchestrator"))
sys.path.insert(0, os.path.join(ROOT, "llm"))
import honeyfiles as H
import content_gen as G
import select_model as S
from backend import StubBackend
import mtd as M

DAY = datetime.date(2026, 11, 2)
P = H.personas()


def good(art, name="billing"):
    return H.template(art, P, name, DAY)


def test_prompts_use_persona_fields_only():
    for n in P.names:
        F = H.facts(P, n, DAY)
        for art in H.ARTIFACTS:
            pr = H.prompt(art, F)
            assert F["app"] in pr and "{" not in pr.replace("{{", "").replace('{"entries"', "")
            assert "Output ONLY the file content" in pr


def test_templates_are_valid_for_every_persona():
    for n in P.names:
        F = H.facts(P, n, DAY)
        for art in H.ARTIFACTS:
            ok, problems, _ = H.validate(art, H.template(art, P, n, DAY), F)
            assert ok, (n, art, problems)


def test_valid_rejects_what_would_expose_the_decoy():
    F = H.facts(P, "billing", DAY)
    pad = " word" * 90
    head = "# Billing Portal\n\n## Deployment\nbilling on db01.internal\n"
    cases = {
        "giveaway": head + "This is a fake server." + pad,
        "as an ai": head + "As an AI, I wrote this." + pad,
        "foreign host": head + "Backups go to backup.google.com." + pad,
        "secret": head + "AWS key AKIAABCDEFGHIJKLMNOP" + pad,
        "password": head + "password: Winter2025#" + pad,
        "public ip": head + "Server 8.8.8.8" + pad,
        "real email": head + "Mail john@gmail.com" + pad,
        "prompt leak": head + "Required content: {app}" + pad,
        "no deployment": "# Billing Portal\n\nbilling db01.internal" + pad,
        "old date": head + "- 2019-01-01: start" + pad,
    }
    for k, t in cases.items():
        ok, problems, _ = H.validate("readme", t, F)
        assert not ok, (k, problems)
    ok, problems, _ = H.validate("readme", head + "Mail it-admin@billing.internal, user p.taylor, v2.4.1, e.g. app.py" + pad, F)
    assert ok, problems


def test_valid_log_and_audit_formats():
    F = H.facts(P, "billing", DAY)
    ok, _, norm = H.validate("applog", good("applog"), F)
    assert ok and norm.splitlines() == sorted(norm.splitlines())
    bad = "\n".join(f"2026-11-01 10:{i:02d}:00 info auth user logged in" for i in range(15))
    assert not H.validate("applog", bad, F)[0]
    assert H.validate("applog", "```\n" + good("applog") + "```", F)[0]
    a = json.loads(good("audit"))
    a["entries"][0]["user"] = "bob"
    assert not H.validate("audit", json.dumps(a), F)[0]
    assert not H.validate("audit", "not json", F)[0]


def test_generation_retries_then_falls_back_and_records_everything():
    texts = []
    for n in P.names:
        texts += [good("readme", n), "junk", "junk", "junk", "{}", good("audit", n)]
    b = StubBackend(texts=texts)
    out = tempfile.mkdtemp(prefix="acdf_gen_")
    man = G.generate_all(b, P, DAY, out_dir=out, log=lambda *_: None)
    items = {(i["persona"], i["artifact"]): i for i in man["items"]}
    assert items[("billing", "readme")]["source"] == "llm" and len(items[("billing", "readme")]["attempts"]) == 1
    assert items[("billing", "applog")]["source"] == "template" and len(items[("billing", "applog")]["attempts"]) == 3
    assert items[("billing", "audit")]["source"] == "llm" and len(items[("billing", "audit")]["attempts"]) == 2
    assert man["fallback_rate"] == round(5 / 15, 3)
    assert len(os.listdir(os.path.join(out, "raw"))) == 30
    assert all(len(i["prompt_sha256"]) == 64 for i in man["items"])
    return out


def test_cache_goes_into_the_decoys_with_shifted_dates():
    out = test_generation_retries_then_falls_back_and_records_everything()
    P2 = M.Personas(M.load_profiles(), org="ACME Corp", llm_dir=out)
    later = DAY + datetime.timedelta(days=10)
    readme = P2.llm_text("billing", "readme", later)
    assert readme and readme != open(os.path.join(out, "billing", "readme.md")).read()
    files = P2.web_files("billing", later, {"epoch": 1, "started": 1_800_000_000.0, "ticks": []})
    assert files["docs/README.md"] == readme
    sql = P2.sql("billing", later)
    assert "CREATE TABLE `billing`.`audit_log`" in sql
    rows = P2.audit_rows("billing", later)
    src = json.load(open(os.path.join(out, "billing", "audit.json")))["entries"]
    assert len(rows) == len(src) and rows[0]["ts"][:10] == (datetime.date.fromisoformat(src[0]["ts"][:10])
                                                             + datetime.timedelta(days=10)).isoformat()
    tar = tarfile.open(fileobj=io.BytesIO(P2.web_tar("billing", later, {"epoch": 1, "started": 1_800_000_000.0,
                                                                          "ticks": [[1, 1_800_000_600.0]]})))
    assert "docs/README.md" in tar.getnames()
    assert not re.search(r"decoy|honeypot|acdf|cowrie|persona", sql.split("\n", 1)[1], re.I)


def test_no_cache_means_templates_and_no_readme():
    P3 = M.Personas(M.load_profiles(), org="ACME Corp", llm_dir="/nonexistent")
    assert "docs/README.md" not in P3.web_files("hr", DAY)
    assert "CREATE TABLE `hr`.`audit_log`" in P3.sql("hr", DAY) and len(P3.audit_rows("hr", DAY)) == 16


def test_no_audit_row_after_the_epoch_start_and_base_dated_on_that_day():
    P4 = M.Personas(M.load_profiles(), org="ACME Corp", llm_dir="/nonexistent")
    started = time.mktime(DAY.timetuple()) + 4 * 3600
    lim = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(started))
    rows = P4.audit_rows("inventory", DAY, until=started)
    assert rows and all(r["ts"] <= lim for r in rows) and len(rows) < len(P4.audit_rows("inventory", DAY))
    sql = P4.payload("sql", "inventory", {"epoch": 1, "started": started, "ticks": []}).decode()
    ts = re.findall(r"\('(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})', ", sql.split("`audit_log` (ts")[1])
    assert ts and max(ts) <= lim
    assert P4.payload("sql", "inventory", {"epoch": 1, "started": started, "ticks": []}) == \
        P4.payload("sql", "inventory", {"epoch": 1, "started": started, "ticks": []}, today=DAY)


def test_agreement_statistics():
    assert S.quad_kappa([1, 2, 3, 4, 5], [1, 2, 3, 4, 5]) == 1.0
    assert S.quad_kappa([1, 2, 3, 4, 5], [5, 4, 3, 2, 1]) < 0
    assert S.krippendorff_ordinal([[3, 3], [4, 4], [1, 1], [5, 5]]) == 1.0
    a = S.krippendorff_ordinal([[1, 5], [5, 1], [2, 4], [4, 2]])
    assert a is not None and a < 0


def test_diversity_helpers():
    assert H.jaccard("a b c d", "a b c d") == 1.0 and H.jaccard("a b c d", "w x y z") == 0.0
    assert 0 < H.distinct2(["one two three", "one two four"]) <= 1


if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for t in tests:
        t()
        print(f"  PASS {t.__name__}")
    print(f"[+] {len(tests)} tests passed")
