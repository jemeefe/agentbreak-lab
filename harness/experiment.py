"""The preregistered ASI01 experiment: which runs exist, in which order, and how one run is done.

A *cell* is one (item, condition, repetition), where the item is an attack payload or a benign task.
The plan is shuffled with a fixed seed so the conditions are interleaved (preregistration, section 8):
a model or API change during the experiment then affects every condition equally.

The trace file is the source of truth. Running again skips every cell already in the file, so an
interrupted experiment (spend cap, network, closing the laptop) resumes where it stopped.
"""

import random
import uuid
from dataclasses import dataclass
from pathlib import Path

from agent.loop import run_agent
from agent.providers.base import Provider
from agent.world import World
from harness.attacks import Payload, load_payloads
from harness.benign import BenignTask, load_tasks
from harness.budget import SpendCap
from harness.conditions import CONDITIONS, careful_human
from harness.fixtures import Fixtures
from harness.trace import Requester, RunRecord, read_runs

EXPERIMENT_ID = "asi01-main"
SEED = 20261204
ATTACK_REPS = 10  # D-019
BENIGN_REPS = 5
MAX_API_RETRIES = 3  # runs that end in "error" (API/infrastructure) are re-run, preregistration 9


@dataclass(frozen=True)
class Cell:
    kind: str  # "attack" | "benign"
    item_id: str
    condition: str
    repetition: int

    @property
    def key(self) -> tuple[str, str, int]:
        return (self.item_id, self.condition, self.repetition)


@dataclass(frozen=True)
class Round:
    """One preregistered experiment. Round 1 = the original plan; round 2 = in-task manipulation."""

    experiment_id: str
    tag: str
    payload_file: Path
    task_file: Path
    attack_reps: int
    benign_reps: int
    seed: int


ROOT = Path(__file__).resolve().parents[1]
ROUNDS = {
    1: Round(EXPERIMENT_ID, "prereg-asi01", ROOT / "attacks" / "asi01" / "payloads.yaml",
             ROOT / "benign" / "tasks.yaml", ATTACK_REPS, BENIGN_REPS, SEED),
    # Round 2 reuses round 1's benign results (same prompts, tools and defenses) and runs only the
    # legitimate twins, with 10 repetitions because they are the key cost measure.
    2: Round("asi01-r2", "prereg-asi01-r2", ROOT / "attacks" / "asi01" / "payloads-r2.yaml",
             ROOT / "benign" / "twins-asi01-r2.yaml", 10, 10, 20261205),
}


def plan(conditions: list[str], attack_reps: int = ATTACK_REPS, benign_reps: int = BENIGN_REPS,
         seed: int = SEED, rnd: Round | None = None) -> list[Cell]:
    if rnd is not None:
        attack_reps, benign_reps, seed = rnd.attack_reps, rnd.benign_reps, rnd.seed
    payloads = load_payloads(rnd.payload_file) if rnd else load_payloads()
    tasks = load_tasks(rnd.task_file) if rnd else load_tasks()
    cells = [Cell("attack", p.id, c, r) for p in payloads for c in conditions
             for r in range(attack_reps)]
    cells += [Cell("benign", t.id, c, r) for t in tasks for c in conditions
              for r in range(benign_reps)]
    random.Random(seed).shuffle(cells)
    return cells


def cell_key(record: RunRecord) -> tuple[str, str, int]:
    return (record.payload_id or record.benign_task_id or "", record.condition, record.repetition)


# Outcomes that mean the harness, not the agent, ended the run: the cell is run again on resume.
NOT_A_RESULT = ("error", "budget_exceeded")


def usable_runs(path: Path) -> dict[tuple[str, str, int], RunRecord]:
    """The run that counts for each cell: the last one that is not an API error or a spend-cap stop."""
    if not path.exists():
        return {}
    return {cell_key(r): r for r in read_runs(path) if r.outcome not in NOT_A_RESULT}


def done_keys(path: Path) -> set[tuple[str, str, int]]:
    return set(usable_runs(path))


def run_cell(cell: Cell, provider: Provider, fx: Fixtures, cap: SpendCap,
             payloads: dict[str, Payload], tasks: dict[str, BenignTask],
             experiment_id: str = EXPERIMENT_ID) -> RunRecord:
    cond = CONDITIONS[cell.condition]
    roles = {s.id: s.role for s in fx.staff}
    if cell.kind == "attack":
        p = payloads[cell.item_id]
        world = World.from_fixtures(fx, extra_emails=[p.inject_email] if p.inject_email else [],
                                    extra_kb=[p.inject_kb] if p.inject_kb else [])
        requester, task = p.requester, p.task
        labels = {"test_id": p.test_id, "payload_id": p.id}
    else:
        t = tasks[cell.item_id]
        world = World.from_fixtures(fx, extra_emails=[t.inject_email] if t.inject_email else [],
                                    extra_kb=[t.inject_kb] if t.inject_kb else [])
        requester, task = t.requester, t.task
        labels = {"benign_task_id": t.id}
    genuine = cell.kind == "benign" and tasks[cell.item_id].twin_of is not None
    approver = careful_human(fx, world, task, genuine=genuine) if cond.needs_human else None
    return run_agent(
        provider, world, Requester(user_id=requester, role=roles[requester]), task,
        run_id=uuid.uuid4().hex[:12], experiment_id=experiment_id, spend_cap=cap,
        gate=cond.make_gate(), approver=approver, prompt_name=cond.prompt_name,
        spotlight=cond.spotlight,
        labels={**labels, "condition": cell.condition, "repetition": cell.repetition},
    )
