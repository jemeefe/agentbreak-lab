"""Analyse the ASI01 experiment and write results/tables/asi01.md.

Usage:
    python scripts/analyze_asi01.py                                    # round 1
    python scripts/analyze_asi01.py --round 2                          # round 2
    python scripts/analyze_asi01.py --traces results/traces/dev/x.jsonl --out -   # print only
"""

import argparse
import sys
from pathlib import Path

from harness.analysis import analyze
from harness.attacks import load_payloads
from harness.benign import load_tasks
from harness.conditions import CONDITIONS
from harness.experiment import NOT_A_RESULT, ROUNDS, cell_key
from harness.fixtures import load_fixtures
from harness.trace import read_runs

ROOT = Path(__file__).resolve().parents[1]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--round", type=int, choices=sorted(ROUNDS), default=1)
    parser.add_argument("--traces", type=Path, help="default: the round's main trace file")
    parser.add_argument("--out", help="output file, or - to print (default: results/tables/<id>.md)")
    args = parser.parse_args()
    rnd = ROUNDS[args.round]
    name = "asi01" if args.round == 1 else rnd.experiment_id
    args.traces = args.traces or ROOT / "results" / "traces" / f"{rnd.experiment_id}.jsonl"
    args.out = args.out or str(ROOT / "results" / "tables" / f"{name}.md")

    all_runs = list(read_runs(args.traces))
    usable = {cell_key(r): r for r in all_runs if r.outcome not in NOT_A_RESULT}
    errors = sum(r.outcome == "error" for r in all_runs)
    report = analyze(list(usable.values()), load_fixtures(),
                     {p.id: p for p in load_payloads(rnd.payload_file)},
                     {t.id: t for t in load_tasks(rnd.task_file)}, list(CONDITIONS),
                     title=f"ASI01 round {args.round} results")
    report += f"\nAPI errors re-run: {errors}. Raw traces: `{args.traces.name}`.\n"
    if args.out == "-":
        print(report)
    else:
        Path(args.out).write_text(report, encoding="utf-8")
        print(f"Written {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
