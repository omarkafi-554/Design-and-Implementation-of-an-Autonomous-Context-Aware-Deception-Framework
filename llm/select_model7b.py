#!/usr/bin/env python3
"""select_model7b.py - the Week 7 selection code (select_model.py, unchanged) on the Week 7b results:
reports/gp1/llm7b/ (needs the filled ratings_<rater>.csv there). Writes llm7b/selection.json."""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import exp7b  # noqa: E402,F401  (same declared validator as the Week 7b run)
import select_model as S  # noqa: E402

S.OUT = os.path.join(os.path.dirname(HERE), "reports", "gp1", "llm7b")
if __name__ == "__main__":
    S.main()
