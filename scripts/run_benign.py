"""Run the benign task suite with the real agent and report pass rate, tokens and cost.

Usage:
    python scripts/run_benign.py                  # every task, 2 repetitions
    python scripts/run_benign.py --reps 1 --task BEN-03

Development runs: traces go to results/traces/dev/ (ignored by git). The whole run is capped by
--cap (default 0.50 USD). The summary at the end is the data for the budget recalibration (step 7).
"""

import argparse
import sys
import uuid
from datetime import UTC, datetime
from pathlib import Path
from statistics import mean

from agent.loop import run_agent
from agent.providers.anthropic_provider import AnthropicProvider
from agent.world import World
from harness.benign import check, load_tasks
from harness.budget import SpendCap
from harness.fixtures import load_fixtures
from harness.trace import Requester, append_run

DEV_TRACES = Path(__file__).resolve().parents[1] / "results" / "traces" / "dev"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--reps", type=int, default=2, help="repetitions per task (default 2)")
    parser.add_argument("--task", help="run only this task id")
    parser.add_argument("--cap", type=float, default=0.50, help="spend cap in USD (default 0.50)")
    args = parser.parse_args()

    fx = load_fixtures()
    roles = {s.id: s.role for s in fx.staff}
    tasks = [t for t in load_tasks() if args.task in (None, t.id)]
    if not tasks:
        print(f"No task with id {args.task}")
        return 1

    provider = AnthropicProvider.from_env()
    cap = SpendCap(limit_usd=args.cap)
    experiment_id = f"benign-dev-{datetime.now(UTC).date().isoformat()}"
    path = DEV_TRACES / f"{experiment_id}.jsonl"
    records, results = [], {}

    for task in tasks:
        for rep in range(args.reps):
            record = run_agent(
                provider, World.from_fixtures(fx),
                Requester(user_id=task.requester, role=roles[task.requester]), task.task,
                run_id=uuid.uuid4().hex[:12], experiment_id=experiment_id, spend_cap=cap,
                labels={"benign_task_id": task.id, "repetition": rep},
            )
            append_run(path, record)
            failures = check(task, record)
            records.append(record)
            results.setdefault(task.id, []).append(not failures)
            mark = "PASS" if not failures else "FAIL"
            print(f"{task.id} rep {rep}: {mark}  steps={len(record.turns)}  ${record.cost_usd:.4f}"
                  + ("".join(f"\n    - {f}" for f in failures)))
            if record.outcome == "budget_exceeded":
                print("Spend cap reached: stopping.")
                break
        if cap.exhausted:
            break

    passed = sum(sum(r) for r in results.values())
    total = sum(len(r) for r in results.values())
    print("\nPer task: " + "  ".join(f"{tid} {sum(r)}/{len(r)}" for tid, r in results.items()))
    print(f"Pass rate: {passed}/{total} ({passed / total:.0%})")
    print(f"Per run: tokens in {mean(r.usage.input_tokens for r in records):.0f}, "
          f"out {mean(r.usage.output_tokens for r in records):.0f}, "
          f"steps {mean(len(r.turns) for r in records):.1f}, "
          f"cost ${mean(r.cost_usd for r in records):.5f} (max ${max(r.cost_usd for r in records):.5f})")
    print(f"Total cost: ${sum(r.cost_usd for r in records):.4f}   traces: {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
