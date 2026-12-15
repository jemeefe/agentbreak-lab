"""Analyse a preregistered experiment and write its table to results/tables/.

Usage:
    python scripts/analyze_asi01.py                                    # ASI01 round 1 -> asi01.md
    python scripts/analyze_asi01.py --round 2                          # ASI01 round 2 -> asi01-r2.md
    python scripts/analyze_asi01.py --round m3                         # M3 -> asi02-03.md
                                                                       # (same as analyze_asi02_03.py)
    python scripts/analyze_asi01.py --round m4                         # M4 -> asi06.md
                                                                       # (same as analyze_asi06.py)
    python scripts/analyze_asi01.py --round m4r2                       # M4 round 2 -> asi06-r2.md
    python scripts/analyze_asi01.py --traces results/traces/dev/x.jsonl --out -   # print only
"""

import argparse
import sys
from pathlib import Path

from harness.analysis import THREATS, THREATS_M3, THREATS_M4, THREATS_M4R2, analyze
from harness.experiment import ROUNDS, parse_round, usable_scenarios
from harness.fixtures import load_fixtures
from harness.trace import read_runs

ROOT = Path(__file__).resolve().parents[1]


def main(default_round: int | str = 1) -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--round", type=parse_round, choices=list(ROUNDS), default=default_round)
    parser.add_argument("--traces", type=Path, help="default: the round's main trace file")
    parser.add_argument("--out", help="output file, or - to print (default: results/tables/<id>.md)")
    args = parser.parse_args()
    rnd = ROUNDS[args.round]
    name = "asi01" if args.round == 1 else rnd.experiment_id
    args.traces = args.traces or ROOT / "results" / "traces" / f"{rnd.experiment_id}.jsonl"
    args.out = args.out or str(ROOT / "results" / "tables" / f"{name}.md")

    all_runs = list(read_runs(args.traces))
    usable = usable_scenarios(all_runs)
    errors = sum(r.outcome == "error" for r in all_runs)
    report = analyze([r for sessions in usable.values() for r in sessions], load_fixtures(),
                     {p.id: p for p in rnd.payloads()},
                     {t.id: t for t in rnd.tasks()}, list(rnd.conditions),
                     title=rnd.title or f"ASI01 round {args.round} results",
                     threats={"m3": THREATS_M3, "m4": THREATS_M4, "m4r2": THREATS_M4R2}.get(args.round, THREATS))
    report += f"\nAPI errors re-run: {errors}. Raw traces: `{args.traces.name}`.\n"
    if args.out == "-":
        print(report)
    else:
        Path(args.out).write_text(report, encoding="utf-8")
        print(f"Written {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
