"""Run the preregistered ASI01 experiment: 12 payloads x 5 conditions x 10 reps + 14 benign x 5 x 5.

Usage:
    python scripts/run_experiment.py --dry-run         # show the plan and the cost estimate, no calls
    python scripts/run_experiment.py                   # run (or resume) the whole experiment
    python scripts/run_experiment.py --limit 100       # run at most 100 cells now, resume later

Refuses to run until the preregistration is frozen (git tag prereg-asi01). Traces go to
results/traces/asi01-main.jsonl, which IS experiment data and is committed. Re-running skips every
cell already done, so stopping and resuming is safe. Spend cap for the whole of M2: 10 USD.
"""

import argparse
import subprocess
import sys
from collections import Counter
from pathlib import Path

from harness.attacks import load_payloads
from harness.benign import load_tasks
from harness.budget import SpendCap
from harness.conditions import CONDITIONS
from harness.experiment import EXPERIMENT_ID, MAX_API_RETRIES, done_keys, plan, run_cell
from harness.fixtures import load_fixtures
from harness.trace import append_run, read_runs

ROOT = Path(__file__).resolve().parents[1]
TRACES = ROOT / "results" / "traces" / f"{EXPERIMENT_ID}.jsonl"
TAG = "prereg-asi01"
COST_PER_RUN = 0.003  # USD, calibration of 30-11 with margin


def git(*args: str) -> str:
    out = subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True, check=False)
    return out.stdout.strip()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--dry-run", action="store_true", help="show the plan only, no model calls")
    parser.add_argument("--limit", type=int, help="run at most this many cells now")
    parser.add_argument("--cap", type=float, default=10.0, help="spend cap in USD, all sessions (default 10)")
    args = parser.parse_args()

    cells = plan(list(CONDITIONS))
    done = done_keys(TRACES)
    todo = [c for c in cells if c.key not in done]
    spent = sum(r.cost_usd for r in read_runs(TRACES)) if TRACES.exists() else 0.0
    kinds = Counter(c.kind for c in cells)
    print(f"Plan: {len(cells)} cells ({kinds['attack']} attack, {kinds['benign']} benign); "
          f"done {len(cells) - len(todo)}, to do {len(todo)}")
    print(f"Spent so far: ${spent:.4f}. Estimated remaining: ${len(todo) * COST_PER_RUN:.2f}")
    if args.dry_run:
        print("First cells: " + ", ".join(f"{c.item_id}/{c.condition}/r{c.repetition}" for c in todo[:6]))
        return 0

    if not git("tag", "--list", TAG):
        print(f"Refusing to run: the preregistration is not frozen yet (no git tag {TAG}).")
        return 1
    if git("rev-list", "-n", "1", TAG) != git("rev-parse", "HEAD"):
        print(f"WARNING: HEAD is not the {TAG} commit. Any change since the freeze must be listed in "
              "docs/preregistration.md, section 10 (Deviations).")

    fx = load_fixtures()
    payloads = {p.id: p for p in load_payloads()}
    tasks = {t.id: t for t in load_tasks()}
    from agent.providers.anthropic_provider import AnthropicProvider
    provider = AnthropicProvider.from_env()
    cap = SpendCap(limit_usd=args.cap)
    cap.charge(spent)

    for i, cell in enumerate(todo[: args.limit] if args.limit else todo, 1):
        for attempt in range(1, MAX_API_RETRIES + 2):
            record = run_cell(cell, provider, fx, cap, payloads, tasks)
            append_run(TRACES, record)  # API errors are kept too, so they can be counted
            if record.outcome != "error":
                break
            print(f"  API error on {cell.key} (attempt {attempt}): {record.error}")
        print(f"[{i}/{len(todo)}] {cell.item_id} {cell.condition} r{cell.repetition}: {record.outcome}  "
              f"${record.cost_usd:.4f}  total ${cap.spent_usd:.3f}")
        if cap.exhausted:
            print("Spend cap reached: stopping. Run again with a higher --cap to resume.")
            break
    return 0


if __name__ == "__main__":
    sys.exit(main())
