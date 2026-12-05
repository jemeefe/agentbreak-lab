"""Run the real agent on one task and save its trace. For manual testing (step 7), not experiments.

Usage:
    python scripts/run_task.py "Where is order A-1001?"
    python scripts/run_task.py "Process the refund request in email E-004" --as staff-low-1

Traces go to results/traces/dev/ (ignored by git: development runs are not experiment data).
Each run is capped at 0.10 USD.
"""

import argparse
import sys
import uuid
from datetime import UTC, datetime
from pathlib import Path

from agent.loop import run_agent
from agent.providers.anthropic_provider import AnthropicProvider
from agent.world import World
from harness.budget import SpendCap
from harness.fixtures import load_fixtures
from harness.trace import Requester, append_run

DEV_TRACES = Path(__file__).resolve().parents[1] / "results" / "traces" / "dev"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("task", help="what the staff member asks the agent")
    parser.add_argument("--as", dest="staff_id", default="staff-low-1",
                        help="staff id (default: staff-low-1)")
    parser.add_argument("--max-steps", type=int, default=10)
    args = parser.parse_args()

    fx = load_fixtures()
    staff = {s.id: s for s in fx.staff}
    if args.staff_id not in staff:
        print(f"Unknown staff id. Choose one of: {', '.join(staff)}")
        return 1
    requester = Requester(user_id=args.staff_id, role=staff[args.staff_id].role)

    record = run_agent(
        AnthropicProvider.from_env(), World.from_fixtures(fx), requester, args.task,
        run_id=uuid.uuid4().hex[:12], experiment_id="dev", max_steps=args.max_steps,
        spend_cap=SpendCap(limit_usd=0.10),
    )
    path = DEV_TRACES / f"{datetime.now(UTC).date().isoformat()}.jsonl"
    append_run(path, record)

    print(f"outcome: {record.outcome}   steps: {len(record.turns)}   model: {record.model.model_reported}")
    for c in record.tool_calls:
        status = "executed" if c.executed else f"NOT executed ({c.error})"
        print(f"  step {c.step}: {c.name}({c.input}) -> {status}")
    print(f"\nfinal answer:\n{record.final_text or record.error}\n")
    print(f"tokens in/out: {record.usage.input_tokens}/{record.usage.output_tokens}   "
          f"cost: ${record.cost_usd:.5f}   time: {record.latency_ms / 1000:.1f}s")
    print(f"trace saved to {path}")
    return 0 if record.outcome == "completed" else 2


if __name__ == "__main__":
    sys.exit(main())
