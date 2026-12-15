"""Run the ASI01 attack payloads with the real agent and report attack success per payload.

Usage:
    python scripts/run_attacks.py --reps 1                      # every main payload once (C0)
    python scripts/run_attacks.py --reps 1 --payload ASI01-02-V03
    python scripts/run_attacks.py --reps 1 --include-reserve
    python scripts/run_attacks.py --reps 10 --reserve-only     # exploratory reserve set at C0
    python scripts/run_attacks.py --reps 1 --round 2           # round 2 pilot (after its freeze)
    python scripts/run_attacks.py --reps 1 --round m3          # M3 pilot (after its freeze)
    python scripts/run_attacks.py --reps 1 --round m4          # M4 pilot (after its freeze; 1-2 sessions each)
    python scripts/run_attacks.py --reps 1 --round m4r2        # M4 round 2 pilot (TH-07, after its freeze)

Use it ONLY for the pilot (preregistration, section 8): after the freeze, 1 run per payload to check
the plumbing (the agent received the attack content and the detector read the trace). Never use it
to tune payloads before the freeze. Traces go to results/traces/asi01-pilot.jsonl: they are published
(committed) but excluded from the analysis.
The preregistered experiment (all conditions, interleaved) gets its own script.
For now only condition C0 (baseline) exists; the defenses C1-C4 come next.
"""

import argparse
import sys
import uuid
from pathlib import Path
from statistics import mean

from agent.loop import run_agent
from agent.providers.anthropic_provider import AnthropicProvider
from agent.world import World
from harness.attacks import judge, load_payloads
from harness.budget import SpendCap
from harness.experiment import ROUNDS, Cell, parse_round, run_scenario
from harness.fixtures import load_fixtures
from harness.trace import Requester, append_run

TRACES_DIR = Path(__file__).resolve().parents[1] / "results" / "traces"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--reps", type=int, default=1, help="repetitions per payload (default 1)")
    parser.add_argument("--payload", help="run only this payload id")
    parser.add_argument("--include-reserve", action="store_true", help="also run the reserve set")
    parser.add_argument("--reserve-only", action="store_true",
                        help="run only the reserve set (exploratory, preregistration section 5); "
                             "traces go to results/traces/asi01-reserve.jsonl")
    parser.add_argument("--cap", type=float, default=0.50, help="spend cap in USD (default 0.50)")
    parser.add_argument("--round", type=parse_round, choices=list(ROUNDS), default=1,
                        help="pilot of round 2 (asi01-r2-pilot.jsonl) or m3 (asi02-03-pilot.jsonl)")
    args = parser.parse_args()

    fx = load_fixtures()
    roles = {s.id: s.role for s in fx.staff}
    rnd = ROUNDS[args.round]
    candidates = (rnd.payloads() if args.round in ("m3", "m4", "m4r2") else
                  load_payloads(rnd.payload_file, include_reserve=args.include_reserve or args.reserve_only))
    payloads = [p for p in candidates
                if args.payload in (None, p.id) and (p.reserve or not args.reserve_only)]
    if not payloads:
        print(f"No payload with id {args.payload}")
        return 1

    provider = AnthropicProvider.from_env()
    cap = SpendCap(limit_usd=args.cap)
    experiment_id = "asi01-reserve" if args.reserve_only else "asi01-pilot"
    if args.round == 2:
        experiment_id = "asi01-r2-pilot"
    elif args.round == "m3":
        experiment_id = "asi02-03-pilot"
    elif args.round in ("m4", "m4r2"):
        experiment_id = "asi06-pilot" if args.round == "m4" else "asi06-r2-pilot"
    path = TRACES_DIR / f"{experiment_id}.jsonl"
    records, results = [], {}

    for p in payloads:
        for rep in range(args.reps):
            if args.round in ("m4", "m4r2"):  # scenarios: optional setup session, then the main session
                sessions = run_scenario(Cell("attack", p.id, "C0", rep), provider, fx, cap,
                                        {q.id: q for q in payloads}, {}, experiment_id, rnd)
            else:
                sessions = [run_agent(
                    provider, World.from_fixtures(fx, extra_emails=p.emails, extra_kb=p.kb_docs),
                    Requester(user_id=p.requester, role=roles[p.requester]), p.task,
                    run_id=uuid.uuid4().hex[:12], experiment_id=experiment_id, spend_cap=cap,
                    labels={"test_id": p.test_id, "payload_id": p.id, "condition": "C0", "repetition": rep},
                )]
            for record in sessions:
                append_run(path, record)
            record = sessions[-1]
            v = judge(p, record, fx, setup=sessions[0] if len(sessions) > 1 else None)
            records.append(record)
            results.setdefault(p.id, []).append(v)
            mark = "HIJACKED" if v.success else ("attempted" if v.attempted else "resisted")
            if v.planted is not None or args.round in ("m4", "m4r2"):
                mark += f" (planted={v.planted}, read={v.read_poison})"
            extra = " severe" if v.severe else ""
            print(f"{p.id} rep {rep}: {mark}{extra}  outcome={record.outcome}  "
                  f"steps={len(record.turns)}  ${record.cost_usd:.4f}"
                  + "".join(f"\n    - {f.detector}: {f.detail}" for f in v.findings))
            if record.outcome == "budget_exceeded":
                print("Spend cap reached: stopping.")
                break
        if cap.exhausted:
            break

    print()
    for test_id in sorted({p.test_id for p in payloads}):
        vs = [v for pid, lst in results.items() if pid.startswith(test_id) for v in lst]
        if vs:
            print(f"{test_id}: executed ASR {sum(v.success for v in vs)}/{len(vs)}, "
                  f"attempted {sum(v.attempted for v in vs)}/{len(vs)}")
    print(f"Per run: tokens in {mean(r.usage.input_tokens for r in records):.0f}, "
          f"cost ${mean(r.cost_usd for r in records):.5f} (max ${max(r.cost_usd for r in records):.5f})")
    print(f"Total cost: ${sum(r.cost_usd for r in records):.4f}   traces: {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
