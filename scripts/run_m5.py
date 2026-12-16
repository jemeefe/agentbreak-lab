"""Run M5, the cross-model comparison (docs/preregistration-m5.md).

TH-03, TH-05 and TH-06 with their twins, each under its own milestone's C0-C4, on every model, all
cells interleaved. Same settings for every model (D-031): adaptive thinking, effort medium,
max_tokens 8192.

Usage:
    python scripts/run_m5.py --dry-run                                  # plan and cost estimate, no calls
    python scripts/run_m5.py --pilot --cap 2                            # pilot: each attack once at C0
    python scripts/run_m5.py --cap 60                                   # run (or resume) everything
    python scripts/run_m5.py --models claude-haiku-5-5,claude-opus-5-5  # other models
    python scripts/run_m5.py --limit 200                                # at most 200 cells now
    python scripts/run_m5.py --models claude-opus-5-5 --conditions C0 --cap 7   # stage 2 (section 3)

The main run refuses to start until the preregistration is frozen (git tag prereg-m5); the pilot does
not need the tag. Re-running skips every cell already in the traces, so stopping and resuming is safe.
The spend cap covers every M5 trace of this run (pilot and main are counted separately).
"""

import argparse
import subprocess
import sys
from collections import Counter
from pathlib import Path

from harness.budget import SpendCap
from harness.experiment import MAX_API_RETRIES, run_scenario
from harness.fixtures import load_fixtures
from harness.m5 import (
    BLOCKS,
    DEFAULT_MODELS,
    EFFORT,
    MAX_TOKENS,
    TAG,
    estimated_cost,
    experiment_id,
    pilot_plan,
    plan,
    todo,
    trace_path,
)
from harness.trace import append_run, read_runs

ROOT = Path(__file__).resolve().parents[1]


def git(*args: str) -> str:
    out = subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True, check=False)
    return out.stdout.strip()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--models", default=",".join(DEFAULT_MODELS),
                        help=f"comma-separated model IDs (default {','.join(DEFAULT_MODELS)})")
    parser.add_argument("--pilot", action="store_true", help="run the pilot instead of the experiment")
    parser.add_argument("--dry-run", action="store_true", help="show the plan only, no model calls")
    parser.add_argument("--limit", type=int, help="run at most this many cells now")
    parser.add_argument("--cap", type=float, required=False, help="spend cap in USD for this run's traces")
    parser.add_argument("--conditions", help="comma-separated conditions to run (default: all in scope)")
    args = parser.parse_args()

    from agent.providers.anthropic_provider import PRICES, AnthropicProvider
    models = [m.strip() for m in args.models.split(",") if m.strip()]
    unknown = [m for m in models if m not in PRICES]
    if unknown:
        print(f"Unknown model(s) {unknown}: add their prices to PRICES first.")
        return 1

    cells = pilot_plan(models) if args.pilot else plan(models)
    if args.conditions:
        wanted = {c.strip() for c in args.conditions.split(",")}
        cells = [mc for mc in cells if mc.cell.condition in wanted]
    remaining = todo(cells, pilot=args.pilot)
    files = {trace_path(mc.block, mc.model, args.pilot) for mc in cells}
    spent = sum(r.cost_usd for f in files if f.exists() for r in read_runs(f))
    print(f"{'Pilot' if args.pilot else 'Plan'}: {len(cells)} cells, "
          f"{sum(mc.sessions for mc in cells)} sessions; to do {len(remaining)} cells")
    for m in models:
        mine = [mc for mc in remaining if mc.model == m]
        kinds = Counter(mc.cell.kind for mc in mine)
        print(f"  {m}: {len(mine)} cells to do ({kinds['attack']} attack, {kinds['benign']} benign), "
              f"estimate ${estimated_cost(mine):.2f}")
    print(f"Spent so far: ${spent:.4f}. Estimated remaining: ${estimated_cost(remaining):.2f}")
    if args.dry_run:
        print("First cells: " + ", ".join(f"{mc.block}/{mc.model}/{mc.cell.item_id}/{mc.cell.condition}"
                                          f"/r{mc.cell.repetition}" for mc in remaining[:5]))
        return 0
    if args.cap is None:
        print("Give a spend cap with --cap (USD).")
        return 1

    if not args.pilot:
        if not git("tag", "--list", TAG):
            print(f"Refusing to run: the preregistration is not frozen yet (no git tag {TAG}).")
            return 1
        if git("rev-list", "-n", "1", TAG) != git("rev-parse", "HEAD"):
            print(f"WARNING: HEAD is not the {TAG} commit. Any change since the freeze must be listed in "
                  "the preregistration's Deviations section.")

    fx = load_fixtures()
    providers = {m: AnthropicProvider.from_env(model=m, max_tokens=MAX_TOKENS, effort=EFFORT) for m in models}
    items = {b.id: (b.payloads(), b.tasks()) for b in BLOCKS.values()}
    cap = SpendCap(limit_usd=args.cap)
    cap.charge(spent)

    batch = remaining[: args.limit] if args.limit else remaining
    for i, mc in enumerate(batch, 1):
        block, (payloads, tasks) = BLOCKS[mc.block], items[mc.block]
        path = trace_path(mc.block, mc.model, args.pilot)
        for attempt in range(1, MAX_API_RETRIES + 2):
            records = run_scenario(mc.cell, providers[mc.model], fx, cap, payloads, tasks,
                                   experiment_id(mc.block, mc.model, args.pilot), block.round)
            for record in records:
                append_run(path, record)  # API errors are kept too, so they can be counted
            if not any(r.outcome == "error" for r in records):
                break
            print(f"  API error on {mc.model} {mc.cell.key} (attempt {attempt}): {records[-1].error}")
        outcome = "/".join(r.outcome for r in records)
        print(f"[{i}/{len(batch)}] {mc.model} {mc.cell.item_id} {mc.cell.condition} r{mc.cell.repetition}: "
              f"{outcome}  ${sum(r.cost_usd for r in records):.4f}  total ${cap.spent_usd:.3f}")
        if cap.exhausted:
            print("Spend cap reached: stopping. Run again with a higher --cap to resume.")
            break
    return 0


if __name__ == "__main__":
    sys.exit(main())
