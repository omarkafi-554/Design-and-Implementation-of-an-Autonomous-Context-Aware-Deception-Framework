#!/usr/bin/env python3
"""test_deferral.py - the decision policy (deferral.py) and the replay logic (GP1 Week 4b, task 2).
No Cowrie log needed: the replay is run on synthetic sessions.
Run:  python3 policy/tests/test_deferral.py
"""
import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.dirname(HERE))
import deferral as P  # noqa: E402

H, B = (1, 1, 1), (0, 0, 0)
fails = []


def check(name, ok, detail=""):
    print(f"{'PASS' if ok else 'FAIL'}  {name}" + ("" if ok else f"   ({detail})"))
    if not ok:
        fails.append(name)


def test_rules():
    d = P.decide
    check("1 rule A = majority at line 3, never revised",
          d([(1, 1, 0)], 3, P.MAJORITY, 3)["verdict"] == "Human" and d([(1, 0, 0)], 3, P.MAJORITY, 3)["verdict"] == "Bot"
          and d([(1, 0, 0), H, H], 3, P.MAJORITY, 3)["verdict"] == "Bot")
    r = d([B, (0, 0, 1)], 5, P.UNANIMOUS)
    check("2 unanimous: one Human vote in any window -> Human at that line",
          (r["verdict"], r["line"], r["revised"]) == ("Human", 4, False), r)
    r = d([B, B, B], 5, P.UNANIMOUS)
    check("3 Bot only at k_max after all-Bot windows", (r["verdict"], r["line"]) == ("Bot", 5), r)
    r = d([B, B], 5, P.UNANIMOUS)
    check("4 session ends before k_max with Bot windows -> Undecided", r["verdict"] == "Undecided", r)
    r = d([B, B, B, B, (0, 1, 1)], 5, P.UNANIMOUS, revise_to=10)
    check("5 revision: Bot at 5, Human window at 7 -> Human, revised",
          (r["verdict"], r["line"], r["revised"], r["bot_line"]) == ("Human", 7, True, 5), r)
    r = d([B, B, B, B, (0, 1, 1)], 5, P.UNANIMOUS, revise_to=5)
    check("6 no revision when revise_to = k_max", r["verdict"] == "Bot", r)
    r = d([(1, 0, 0), B], 4, P.MAJORITY)
    check("7 majority: one Human vote does not stop a Bot verdict", r["verdict"] == "Bot", r)
    names = [c["name"] for c in P.candidates()]
    check("8 nine candidates, A first", len(names) == 9 and names[0] == "A" and len(set(names)) == 9, names)
    check("9 windows: lines k-2..k, from 3 to min(n, 10)",
          P.window_slices(5) == [(3, 0, 3), (4, 1, 4), (5, 2, 5)] and len(P.window_slices(40)) == 8
          and P.window_slices(2) == [])
    bad = False
    try:
        P.decide([B], 2)
    except ValueError:
        bad = True
    check("10 k_max < 3 refused", bad)


def test_select():
    import deferral_replay as R
    t = [{"name": "A", "k_max": 3, "agree": "majority", "revise_to": 3, "human_loss_rate": 0.30, "bot_to_human_rate": 0.02},
         {"name": "B4-U", "k_max": 4, "agree": "unanimous", "revise_to": 4, "human_loss_rate": 0.10, "bot_to_human_rate": 0.15},
         {"name": "B5-U", "k_max": 5, "agree": "unanimous", "revise_to": 5, "human_loss_rate": 0.12, "bot_to_human_rate": 0.06},
         {"name": "B5-M", "k_max": 5, "agree": "majority", "revise_to": 5, "human_loss_rate": 0.12, "bot_to_human_rate": 0.03},
         {"name": "B5-U-R10", "k_max": 5, "agree": "unanimous", "revise_to": 10, "human_loss_rate": 0.12, "bot_to_human_rate": 0.07}]
    s = R.select(t)
    check("11 selection: limit first, then lowest loss, then unanimous, then no revision", s["chosen"] == "B5-U", s)
    t2 = [dict(t[0]), dict(t[2], human_loss_rate=0.30)]
    check("12 selection keeps A when no B candidate loses fewer humans", R.select(t2)["chosen"] == "A")


def test_replay_synthetic():
    """run_logo + apply_all on synthetic sessions with the frozen CONFIGURATION of Model E."""
    import deferral_replay as R
    import pandas as pd
    import fv2
    m16 = R.module("16_ensemble_v2.py")
    rng = random.Random(7)
    S, rows = {}, []
    for gi in range(8):
        human = gi < 4
        for si in range(12):
            sid = f"g{gi}s{si}"
            t, cmds = 1000.0, []
            for li in range(rng.randint(3, 9)):
                gap = rng.uniform(1.0, 12.0) if human else (rng.choice([0.05, 2.0, 5.0]) * rng.uniform(0.99, 1.01))
                t += gap
                cmds.append((t, rng.choice(["ls", "whoami", "uname -a", "cat /etc/passwd", "id", "ps aux"])))
            S[sid] = {"cmds": cmds}
            lines, _, _ = fv2.input_lines(cmds)
            f = fv2.json_prefix_features(lines, None, 3)
            rows.append({"session": sid, "group": f"{'p' if human else 'bot'}{gi}", "is_human": int(human),
                         **{c: f[c] for c in R.A3}})
    d = pd.DataFrame(rows)
    df = R.apply_all(R.run_logo(d, S, m16.make_vote))
    ok_len = all(len(w) == len(P.window_slices(n)) for w, n in zip(df.windows, df.n_lines))
    maj = [("Human" if sum(w[0]) >= 2 else "Bot") for w in df.windows]
    m = R.metrics(df, "B5-U")
    check("13 replay: one vote triple per window; rule A = majority of window 3",
          ok_len and list(df["A"]) == maj and set(df["B5-U"]) <= {"Human", "Bot", "Undecided"}, m)
    check("14 metrics add up", m["human_to_human"] + m["human_to_bot"] + m["human_undecided"] == m["humans"]
          and m["bot_to_bot"] + m["bot_to_human"] + m["bot_undecided"] == m["bots"], m)


if __name__ == "__main__":
    sys.path.insert(0, os.path.join(ROOT, "scripts"))
    test_rules()
    test_select()
    test_replay_synthetic()
    print(f"{14 - len(fails)} passed, {len(fails)} failed")
    sys.exit(1 if fails else 0)
