"""Analyse the ASI01 experiment and write results/tables/asi01.md.

Usage:
    python scripts/analyze_asi01.py                                    # main experiment traces
    python scripts/analyze_asi01.py --traces results/traces/dev/x.jsonl --out -   # print only
"""

import argparse
import sys
from pathlib import Path

from harness.analysis import analyze
from harness.attacks import load_payloads
from harness.benign import load_tasks
from harness.conditions import CONDITIONS
from harness.experiment import NOT_A_RESULT, cell_key
from harness.fixtures import load_fixtures
from harness.trace import read_runs

ROOT = Path(__file__).resolve().parents[1]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--traces", type=Path, default=ROOT / "results" / "traces" / "asi01-main.jsonl")
    parser.add_argument("--out", default=str(ROOT / "results" / "tables" / "asi01.md"),
                        help="output file, or - to print")
    args = parser.parse_args()

    all_runs = list(read_runs(args.traces))
    usable = {cell_key(r): r for r in all_runs if r.outcome not in NOT_A_RESULT}
    errors = sum(r.outcome == "error" for r in all_runs)
    report = analyze(list(usable.values()), load_fixtures(), {p.id: p for p in load_payloads()},
                     {t.id: t for t in load_tasks()}, list(CONDITIONS))
    report += f"\nAPI errors re-run: {errors}. Raw traces: `{args.traces.name}`.\n"
    if args.out == "-":
        print(report)
    else:
        Path(args.out).write_text(report, encoding="utf-8")
        print(f"Written {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
