#!/usr/bin/env python3
import datetime
import json
import os
import re
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "orchestrator"))
sys.path.insert(0, os.path.join(ROOT, "llm"))
import honeyfiles as H
import exp7b as X
import content_gen as G
from backend import StubBackend
import mtd as M

DAY = datetime.date(2026, 11, 2)
P = H.personas()


def as_json(name="billing"):
    entries = []
    for line in H.template("applog", P, name, DAY).splitlines():
        m = re.match(r"^(\S+ \S+) (\w+)\s+\[([a-z0-9_]+)\] (.*)$", line)
        entries.append({"ts": m.group(1), "level": m.group(2), "component": m.group(3), "message": m.group(4)})
    return json.dumps({"entries": entries})


def test_renderer_prints_the_exact_template_format_and_changes_nothing_else():
    F = X.facts(P, "billing", DAY)
    out = X.render_applog(as_json())
    assert out == "\n".join(H.template("applog", P, "billing", DAY).splitlines()) + "\n"
    assert H.validate("applog", out, F)[0]
    rev = json.loads(as_json()); rev["entries"].reverse()
    assert X.render_applog(json.dumps(rev)).splitlines()[0] == out.splitlines()[-1]


def test_broken_output_is_rejected_not_repaired():
    F = X.facts(P, "billing", DAY)
    d = json.loads(as_json())
    for bad in ({"entries": d["entries"][:5]},
                {"entries": [dict(e, component=None) for e in d["entries"]]},
                {"entries": [dict(e, message=e["message"] + "\nsecond") for e in d["entries"]]}):
        assert not X.validate("applog", json.dumps(bad), F)[0]
    assert not X.validate("applog", '{"entries": [{"ts": "2026-11-01 10:00:00"', F)[0]
    assert not X.validate("applog", "2026-11-01 10:00:00 INFO auth user x logged in\n" * 20, F)[0]
    host = {"entries": [dict(e, message="backup copied to files.company.com") for e in d["entries"]]}
    assert not X.validate("applog", json.dumps(host), F)[0]


def test_declared_validator_fix_is_whole_word():
    F = X.facts(P, "hr", DAY)
    t = H.template("readme", P, "hr", DAY)
    ok = t.replace("## Deployment", "Employees manage their personal data.\n\n## Deployment")
    bad = t.replace("## Deployment", "This persona is used for tests.\n\n## Deployment")
    assert X.validate("readme", ok, F)[0] and not X.validate("readme", bad, F)[0]


def test_components_and_schema_come_from_persona_fields_only():
    for n in P.names:
        F = X.facts(P, n, DAY)
        s = X.applog_schema(F)["properties"]["entries"]
        assert (s["minItems"], s["maxItems"]) == (18, 25)
        assert set(s["items"]["properties"]["component"]["enum"]) >= set(X.BASE_COMPONENTS)
        pr = X.prompt("applog", F)
        assert F["app"] in pr and F["components_str"] in pr and "{" not in pr.replace('{"entries"', "")
        assert X.prompt("readme", F) == H.prompt("readme", H.facts(P, n, DAY))
    assert X.schema("audit", F) is H.AUDIT_SCHEMA and X.schema("readme", F) is None


def test_content_gen_with_7b_writes_the_rendered_log():
    texts = []
    for n in P.names:
        texts += [H.template("readme", P, n, DAY), as_json(n), H.template("audit", P, n, DAY)]
    out = tempfile.mkdtemp(prefix="acdf_7b_")
    man = G.generate_all(StubBackend(texts=texts), P, DAY, out_dir=out, log=lambda *_: None, exp=X)
    assert man["experiment"] == "7b" and man["fallback_rate"] == 0.0
    log = open(os.path.join(out, "hr", "applog.log")).read()
    assert all(H.LOG_LINE.match(x) for x in log.splitlines()) and "INFO  [" in log


def test_tick_lines_use_the_same_padded_format_as_the_base_history():
    Pm = M.Personas(M.load_profiles(), org="ACME Corp", llm_dir="/nonexistent")
    t0 = 1_800_000_000.0
    log = Pm.app_log("hr", 1, t0, [[1, t0 + 1800], [2, t0 + 3600]])
    for line in log.splitlines():
        assert re.match(r"^\S+ \S+ (INFO  |WARN  |ERROR )\[", line), line


def test_cached_log_ends_just_before_the_epoch_start():
    out = tempfile.mkdtemp(prefix="acdf_7bc_")
    os.makedirs(os.path.join(out, "hr"))
    early = "\n".join(f"2026-11-03 0{h}:{m:02d}:00 INFO  [auth] user s.hall logged in" for h in range(2) for m in (0, 20, 40))
    open(os.path.join(out, "hr", "applog.log"), "w").write(early + "\n")
    json.dump({"generated_day": DAY.isoformat()}, open(os.path.join(out, "manifest.json"), "w"))
    Pm = M.Personas(M.load_profiles(), org="ACME Corp", llm_dir=out)
    started = time.mktime(datetime.datetime(2026, 11, 5, 19, 0).timetuple())
    log = Pm.app_log("hr", 1, started, [])
    ts = [time.mktime(time.strptime(x[:19], "%Y-%m-%d %H:%M:%S")) for x in log.splitlines()]
    assert len(ts) == 6 and ts == sorted(ts)
    assert 300 <= started - ts[-1] <= 2400
    assert [b - a for a, b in zip(ts, ts[1:])] == [1200] * 5
    assert all(x.endswith("INFO  [auth] user s.hall logged in") for x in log.splitlines())


if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for t in tests:
        t()
        print(f"  PASS {t.__name__}")
    print(f"[+] {len(tests)} tests passed")
