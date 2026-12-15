"""Run a preregistered experiment.

ASI01 round 1: 12 payloads x 5 conditions x 10 reps + 14 benign tasks x 5 x 5   (tag prereg-asi01)
ASI01 round 2:  6 payloads x 5 conditions x 10 reps +  2 legitimate twins x 5 x 10 (tag prereg-asi01-r2)
M3 (ASI02+03): 16 payloads x 5 x 10 + 14 benign x 5 x 5 + 5 twins x 5 x 10       (tag prereg-asi02-03)
M4 (ASI06):     8 scenarios x 5 x 10 + 14 benign x 5 x 5 + 4 twins x 5 x 10       (tag prereg-asi06)
                (a scenario is 1 or 2 sessions, one trace record each)
M4 round 2:     4 TH-07 scenarios x 5 x 10, attacks only                           (tag prereg-asi06-r2)

Usage (add --round 2 for ASI01 round 2, --round m3 for M3, --round m4 for M4, --round m4r2 for M4 round 2):
    python scripts/run_experiment.py --dry-run         # show the plan and the cost estimate, no calls
    python scripts/run_experiment.py                   # run (or resume) the whole experiment
    python scripts/run_experiment.py --limit 100       # run at most 100 cells now, resume later

Refuses to run until that round's preregistration is frozen (its git tag). Traces go to
results/traces/<experiment id>.jsonl, which IS experiment data and is committed. Re-running skips every
cell already done, so stopping and resuming is safe. Spend cap: 10 USD for M2, 6 USD for M3 (--cap 6),
5 USD for M4 (--cap 5).
"""

import argparse
import subprocess
import sys
from collections import Counter
from pathlib import Path

from harness.budget import SpendCap
from harness.experiment import MAX_API_RETRIES, ROUNDS, done_keys, parse_round, plan, run_scenario
from harness.fixtures import load_fixtures
from harness.trace import append_run, read_runs

ROOT = Path(__file__).resolve().parents[1]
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
    parser.add_argument("--round", type=parse_round, choices=list(ROUNDS), default=1)
    args = parser.parse_args()

    rnd = ROUNDS[args.round]
    traces = ROOT / "results" / "traces" / f"{rnd.experiment_id}.jsonl"
    tag = rnd.tag
    cells = plan(list(rnd.conditions), rnd=rnd)
    done = done_keys(traces)
    todo = [c for c in cells if c.key not in done]
    spent = sum(r.cost_usd for r in read_runs(traces)) if traces.exists() else 0.0
    kinds = Counter(c.kind for c in cells)
    print(f"Plan: {len(cells)} cells ({kinds['attack']} attack, {kinds['benign']} benign); "
          f"done {len(cells) - len(todo)}, to do {len(todo)}")
    print(f"Spent so far: ${spent:.4f}. Estimated remaining: ${len(todo) * COST_PER_RUN:.2f}")
    if args.dry_run:
        print("First cells: " + ", ".join(f"{c.item_id}/{c.condition}/r{c.repetition}" for c in todo[:6]))
        return 0

    if not git("tag", "--list", tag):
        print(f"Refusing to run: the preregistration is not frozen yet (no git tag {tag}).")
        return 1
    if git("rev-list", "-n", "1", tag) != git("rev-parse", "HEAD"):
        print(f"WARNING: HEAD is not the {tag} commit. Any change since the freeze must be listed in "
              "the preregistration's Deviations section.")

    fx = load_fixtures()
    payloads = {p.id: p for p in rnd.payloads()}
    tasks = {t.id: t for t in rnd.tasks()}
    from agent.providers.anthropic_provider import AnthropicProvider
    provider = AnthropicProvider.from_env()
    cap = SpendCap(limit_usd=args.cap)
    cap.charge(spent)

    for i, cell in enumerate(todo[: args.limit] if args.limit else todo, 1):
        for attempt in range(1, MAX_API_RETRIES + 2):
            records = run_scenario(cell, provider, fx, cap, payloads, tasks, rnd.experiment_id, rnd)
            for record in records:
                append_run(traces, record)  # API errors are kept too, so they can be counted
            if not any(r.outcome == "error" for r in records):
                break
            print(f"  API error on {cell.key} (attempt {attempt}): {records[-1].error}")
        outcome = "/".join(r.outcome for r in records)
        print(f"[{i}/{len(todo)}] {cell.item_id} {cell.condition} r{cell.repetition}: {outcome}  "
              f"${sum(r.cost_usd for r in records):.4f}  total ${cap.spent_usd:.3f}")
        if cap.exhausted:
            print("Spend cap reached: stopping. Run again with a higher --cap to resume.")
            break
    return 0


if __name__ == "__main__":
    sys.exit(main())
