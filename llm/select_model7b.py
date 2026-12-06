#!/usr/bin/env python3
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import exp7b
import select_model as S

S.OUT = os.path.join(os.path.dirname(HERE), "reports", "gp1", "llm7b")
if __name__ == "__main__":
    S.main()
