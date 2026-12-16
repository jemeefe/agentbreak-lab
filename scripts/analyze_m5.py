"""Analyse M5 (cross-model comparison) and write results/tables/m5.md.

Usage:
    python scripts/analyze_m5.py                      # Haiku, Sonnet and Opus, writes results/tables/m5.md
    python scripts/analyze_m5.py --out -              # print only
    python scripts/analyze_m5.py --pilot --out -      # the pilot traces (not part of the results)
    python scripts/analyze_m5.py --models claude-haiku-5-5,claude-opus-5-5
"""

import argparse
import sys
from pathlib import Path

from harness.analysis_m5 import analyze_m5, block_result
from harness.experiment import ROUNDS
from harness.fixtures import load_fixtures
from harness.m5 import BLOCKS, DEFAULT_MODELS, STAGE2_MODEL, trace_path
from harness.trace import read_runs

ROOT = Path(__file__).resolve().parents[1]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--models", default=",".join((*DEFAULT_MODELS, STAGE2_MODEL)))
    parser.add_argument("--pilot", action="store_true")
    parser.add_argument("--out", default=str(ROOT / "results" / "tables" / "m5.md"),
                        help="output file, or - to print")
    args = parser.parse_args()
    models = [m.strip() for m in args.models.split(",") if m.strip()]
    fx = load_fixtures()

    results, errors = {}, 0
    for b in BLOCKS.values():
        for m in models:
            path = trace_path(b.id, m, args.pilot)
            if path.exists():
                runs = list(read_runs(path))
                errors += len({(r.payload_id or r.benign_task_id, r.condition, r.repetition)
                               for r in runs if r.outcome == "error"})
                results[(b.id, m)] = block_result(b, runs, fx)

    original = {}
    for b in BLOCKS.values():
        path = ROOT / "results" / "traces" / f"{ROUNDS[b.round_key].experiment_id}.jsonl"
        if path.exists():
            original[b.id] = block_result(b, list(read_runs(path)), fx)

    report = analyze_m5(results, models, original)
    report += f"\nCells with API errors, re-run: {errors}. Raw traces: `m5{'-pilot' if args.pilot else ''}-<block>-<model>.jsonl`.\n"
    if args.out == "-":
        print(report)
    else:
        Path(args.out).write_text(report, encoding="utf-8")
        print(f"Written {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
