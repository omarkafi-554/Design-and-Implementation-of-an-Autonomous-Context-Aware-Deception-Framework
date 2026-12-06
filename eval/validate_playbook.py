#!/usr/bin/env python3
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "orchestrator"))
sys.path.insert(0, HERE)
from decoy_manager import DecoyManager
from playbook import run_playbook


def main():
    dm = DecoyManager()
    info = dm.deploy("ssh", logins=[{"user": "test", "password": "test"}])
    try:
        r = run_playbook(info["addr"], "test", "test", mark="EVAL-reference")
    finally:
        dm.retire(info["decoy_id"], status="test")
    os.makedirs(os.path.join(HERE, "out"), exist_ok=True)
    with open(os.path.join(HERE, "out", "playbook_reference.json"), "w") as f:
        json.dump(r, f, indent=1)
    bad = [row for row in r["rows"] if not row["realistic"] or row["giveaways"]]
    for row in r["rows"]:
        flag = "OK " if row["realistic"] and not row["giveaways"] else "BAD"
        print(f"  {flag} {row['id']:<9} rc={row['rc']!s:<4} {row['text'][:80]!r}")
    print(f"[{'+' if not bad else '-'}] reference decoy {info['decoy_id']}: {r['R1_realistic']}/{r['n']} rules met"
          + ("" if not bad else f"; wrong rules: {[b['id'] for b in bad]}"))
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
