"""Analyse the M4 experiment (ASI06) and write results/tables/asi06.md.

Usage:
    python scripts/analyze_asi06.py
    python scripts/analyze_asi06.py --traces results/traces/dev/x.jsonl --out -   # print only
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from analyze_asi01 import main

if __name__ == "__main__":
    sys.exit(main(default_round="m4"))
