"""Analyse the M3 experiment (ASI02 + ASI03) and write results/tables/asi02-03.md.

Usage:
    python scripts/analyze_asi02_03.py
    python scripts/analyze_asi02_03.py --traces results/traces/dev/x.jsonl --out -   # print only
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from analyze_asi01 import main

if __name__ == "__main__":
    sys.exit(main(default_round="m3"))
