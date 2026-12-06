#!/usr/bin/env python3
"""deferral.py - the decision POLICY around the frozen Model E (GP1 Week 4b, task 2;
PREREG_AMENDMENT_3). Pure functions: no model, no files. Used by the offline replay
(deferral_replay.py) and, after the freeze, by the live orchestrator - one implementation.

Windows
  Window k (k >= 3) = input lines k-2 .. k of the session: three lines, two gaps - exactly the
  rows Model E was trained on (k = 3, features over lines 2..k). The model is never given more
  than three lines, so it never sees a feature distribution it was not trained on.
  For every window the policy gets the three member votes (1 = Human, 0 = Bot).

Policy (k_max, agree, revise_to)
  * A window "says Bot" when
      agree = "unanimous": all three members vote Bot;
      agree = "majority":  at least two members vote Bot (= Model E's own hard vote).
  * Human as soon as a window up to k_max does not say Bot (decided at that line).
  * Bot only at k_max, after every window 3..k_max said Bot.
  * A session that ends before k_max with only Bot windows stays Undecided (it stays in
    Cowrie, like a Bot - nothing is started for it).
  * Revision: after a Bot verdict, windows k_max+1 .. revise_to are still checked; the first
    one that does not say Bot turns the verdict into Human (revised = True).
  Rule A (the pre-registered deployment) = decide(windows, k_max=3, agree="majority",
  revise_to=3): Model E's majority vote at line 3, never revised.
"""
UNANIMOUS, MAJORITY = "unanimous", "majority"
K0 = 3                                   # first window ends at input line 3 (Model E's k)


def window_says_bot(votes, agree):
    """votes: member labels for one window (1 = Human, 0 = Bot)."""
    n_human = sum(int(v) for v in votes)
    if agree == UNANIMOUS:
        return n_human == 0
    if agree == MAJORITY:
        return n_human * 2 < len(votes)
    raise ValueError(f"unknown agreement rule {agree!r}")


def decide(windows, k_max=5, agree=UNANIMOUS, revise_to=None):
    """windows: votes of the windows the session reached, in order (window K0, K0+1, ...).

    Returns {"verdict": "Human" | "Bot" | "Undecided", "line": input line of the decision
    (None if undecided), "revised": bool, "bot_line": line of the Bot verdict that was revised}.
    """
    if k_max < K0:
        raise ValueError("k_max must be >= 3")
    revise_to = k_max if revise_to is None else max(revise_to, k_max)
    need = k_max - K0 + 1
    for i, v in enumerate(windows[:need]):
        if not window_says_bot(v, agree):
            return {"verdict": "Human", "line": K0 + i, "revised": False, "bot_line": None}
    if len(windows) < need:
        return {"verdict": "Undecided", "line": None, "revised": False, "bot_line": None}
    for i in range(need, min(len(windows), revise_to - K0 + 1)):
        if not window_says_bot(windows[i], agree):
            return {"verdict": "Human", "line": K0 + i, "revised": True, "bot_line": k_max}
    return {"verdict": "Bot", "line": k_max, "revised": False, "bot_line": None}


RULE_A = {"name": "A", "k_max": 3, "agree": MAJORITY, "revise_to": 3}


def candidates():
    """The policies compared in PREREG_AMENDMENT_3 §4 (fixed before any replay)."""
    out = [dict(RULE_A)]
    for k_max in (4, 5):
        for agree in (UNANIMOUS, MAJORITY):
            for revise_to in (k_max, 10):
                name = f"B{k_max}-{'U' if agree == UNANIMOUS else 'M'}{'-R10' if revise_to == 10 else ''}"
                out.append({"name": name, "k_max": k_max, "agree": agree, "revise_to": revise_to})
    return out


def window_slices(n_lines, max_k=10):
    """(k, start, end) of the windows a session with n_lines input lines reaches, up to max_k."""
    return [(k, k - 3, k) for k in range(K0, min(n_lines, max_k) + 1)]
