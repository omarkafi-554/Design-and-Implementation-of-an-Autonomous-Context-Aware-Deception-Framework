#!/usr/bin/env python3
UNANIMOUS, MAJORITY = "unanimous", "majority"
K0 = 3


def window_says_bot(votes, agree):
    n_human = sum(int(v) for v in votes)
    if agree == UNANIMOUS:
        return n_human == 0
    if agree == MAJORITY:
        return n_human * 2 < len(votes)
    raise ValueError(f"unknown agreement rule {agree!r}")


def decide(windows, k_max=5, agree=UNANIMOUS, revise_to=None):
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
    out = [dict(RULE_A)]
    for k_max in (4, 5):
        for agree in (UNANIMOUS, MAJORITY):
            for revise_to in (k_max, 10):
                name = f"B{k_max}-{'U' if agree == UNANIMOUS else 'M'}{'-R10' if revise_to == 10 else ''}"
                out.append({"name": name, "k_max": k_max, "agree": agree, "revise_to": revise_to})
    return out


def window_slices(n_lines, max_k=10):
    return [(k, k - 3, k) for k in range(K0, min(n_lines, max_k) + 1)]
