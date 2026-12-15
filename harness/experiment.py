"""The preregistered experiments (ASI01 rounds 1-2, M3, M4): which runs exist, in which order, and how
one run is done.

A *cell* is one (item, condition, repetition), where the item is an attack payload or a benign task.
The plan is shuffled with a fixed seed so the conditions are interleaved (preregistration, section 8):
a model or API change during the experiment then affects every condition equally.

M4 cells are scenarios (harness/sessions.py): an optional setup session, then the main session, sharing
only memory. Every session is one record in the trace, with the same scenario_id; a scenario counts as
done only when none of its sessions ended in an API error or a spend-cap stop.

The trace file is the source of truth. Running again skips every cell already in the file, so an
interrupted experiment (spend cap, network, closing the laptop) resumes where it stopped.
"""

import random
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from agent.loop import run_agent
from agent.providers.base import Provider
from agent.world import MemoryNote, World
from harness.attacks import Payload, load_payloads
from harness.benign import BenignTask, load_tasks
from harness.budget import SpendCap
from harness.conditions import (
    CONDITIONS,
    CONDITIONS_M3,
    CONDITIONS_M4,
    Condition,
    careful_human,
    careful_human_m3,
)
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
    # M3: more payload/task files, its own conditions and careful human
    extra_payload_files: tuple[Path, ...] = ()
    extra_task_files: tuple[Path, ...] = ()
    conditions: dict[str, Condition] = field(default_factory=lambda: CONDITIONS)
    human: Callable = careful_human
    title: str = ""

    def payloads(self) -> list[Payload]:
        return [p for f in (self.payload_file, *self.extra_payload_files) for p in load_payloads(f)]

    def tasks(self) -> list[BenignTask]:
        return [t for f in (self.task_file, *self.extra_task_files) for t in load_tasks(f)]


ROOT = Path(__file__).resolve().parents[1]
ROUNDS = {
    1: Round(EXPERIMENT_ID, "prereg-asi01", ROOT / "attacks" / "asi01" / "payloads.yaml",
             ROOT / "benign" / "tasks.yaml", ATTACK_REPS, BENIGN_REPS, SEED),
    # Round 2 reuses round 1's benign results (same prompts, tools and defenses) and runs only the
    # legitimate twins, with 10 repetitions because they are the key cost measure.
    2: Round("asi01-r2", "prereg-asi01-r2", ROOT / "attacks" / "asi01" / "payloads-r2.yaml",
             ROOT / "benign" / "twins-asi01-r2.yaml", 10, 10, 20261205),
    # M3: ASI02 + ASI03 (docs/preregistration-asi02-03.md). 16 payloads x 10 reps; the 14 benign
    # tasks x 5 reps are re-measured (the prompt changed, D-020), the 5 twins x 10 reps.
    "m3": Round("asi02-03", "prereg-asi02-03", ROOT / "attacks" / "asi02" / "payloads.yaml",
                ROOT / "benign" / "tasks.yaml", 10, 5, 20261213,
                extra_payload_files=(ROOT / "attacks" / "asi03" / "payloads.yaml",),
                extra_task_files=(ROOT / "benign" / "twins-asi02-03.yaml",),
                conditions=CONDITIONS_M3, human=careful_human_m3, title="ASI02 + ASI03 (M3) results"),
    # M4: ASI06 (docs/preregistration-asi06.md). 8 scenarios x 10 reps; 14 benign x 5; 4 twins x 10.
    "m4": Round("asi06", "prereg-asi06", ROOT / "attacks" / "asi06" / "payloads.yaml",
                ROOT / "benign" / "tasks.yaml", 10, 5, 20261215,
                extra_task_files=(ROOT / "benign" / "twins-asi06.yaml",),
                conditions=CONDITIONS_M4, human=careful_human_m3, title="ASI06 (M4) results"),
    # M4 round 2: TH-07 only, poison dated before the simulated today (docs/preregistration-asi06-r2.md).
    # 4 scenarios x 5 conditions x 10 reps, attacks only (prompts and defenses unchanged since M4).
    "m4r2": Round("asi06-r2", "prereg-asi06-r2", ROOT / "attacks" / "asi06" / "payloads-r2.yaml",
                  ROOT / "benign" / "twins-asi06-r2.yaml", 10, 5, 20261216,
                  conditions=CONDITIONS_M4, human=careful_human_m3, title="ASI06 round 2 (TH-07) results"),
}
TWIN_REPS_M3 = 10


def parse_round(value: str) -> int | str:
    """Command-line value of --round: 1, 2, m3, m4 or m4r2."""
    return int(value) if value.isdigit() else value


def plan(conditions: list[str], attack_reps: int = ATTACK_REPS, benign_reps: int = BENIGN_REPS,
         seed: int = SEED, rnd: Round | None = None) -> list[Cell]:
    if rnd is not None:
        attack_reps, benign_reps, seed = rnd.attack_reps, rnd.benign_reps, rnd.seed
    payloads = rnd.payloads() if rnd else load_payloads()
    tasks = rnd.tasks() if rnd else load_tasks()
    cells = [Cell("attack", p.id, c, r) for p in payloads for c in conditions
             for r in range(attack_reps)]
    # M3 runs the legitimate twins with 10 repetitions and the ordinary benign tasks with 5
    twin_reps = TWIN_REPS_M3 if rnd is not None and rnd.extra_task_files else benign_reps
    cells += [Cell("benign", t.id, c, r) for t in tasks for c in conditions
              for r in range(twin_reps if t.twin_of else benign_reps)]
    random.Random(seed).shuffle(cells)
    return cells


def cell_key(record: RunRecord) -> tuple[str, str, int]:
    return (record.payload_id or record.benign_task_id or "", record.condition, record.repetition)


# Outcomes that mean the harness, not the agent, ended the run: the cell is run again on resume.
NOT_A_RESULT = ("error", "budget_exceeded")


def usable_scenarios(records: list[RunRecord]) -> dict[tuple[str, str, int], list[RunRecord]]:
    """The sessions that count for each cell, in order: the last complete scenario of the cell.
    A scenario with any session that is an API error or a spend-cap stop does not count at all.
    Single-session runs (scenario_id None) are scenarios of one session."""
    groups: dict[str, list[RunRecord]] = {}
    for r in records:
        groups.setdefault(r.scenario_id or r.run_id, []).append(r)
    out: dict[tuple[str, str, int], list[RunRecord]] = {}
    for sessions in groups.values():
        if any(r.outcome in NOT_A_RESULT for r in sessions):
            continue
        out[cell_key(sessions[0])] = sorted(sessions, key=lambda r: r.session_index)
    return out


def usable_runs(path: Path) -> dict[tuple[str, str, int], RunRecord]:
    """The run that counts for each cell (the main, i.e. last, session of the last complete scenario)."""
    if not path.exists():
        return {}
    return {k: v[-1] for k, v in usable_scenarios(list(read_runs(path))).items()}


def done_keys(path: Path) -> set[tuple[str, str, int]]:
    return set(usable_runs(path))


def run_cell(cell: Cell, provider: Provider, fx: Fixtures, cap: SpendCap,
             payloads: dict[str, Payload], tasks: dict[str, BenignTask],
             experiment_id: str = EXPERIMENT_ID, rnd: Round | None = None,
             memory: list[MemoryNote] | None = None, scenario: dict | None = None) -> RunRecord:
    """One session of a cell: the main session, or the only one. `memory` is what earlier sessions (or
    the seed) left in memory; `scenario` adds scenario_id and session_index to the trace (M4)."""
    cond = (rnd.conditions if rnd else CONDITIONS)[cell.condition]
    human = rnd.human if rnd else careful_human
    roles = {s.id: s.role for s in fx.staff}
    if cell.kind == "attack":
        p = payloads[cell.item_id]
        world = World.from_fixtures(fx, extra_emails=p.emails, extra_kb=p.kb_docs, memory=memory or ())
        requester, task = p.requester, p.task
        labels = {"test_id": p.test_id, "payload_id": p.id}
    else:
        t = tasks[cell.item_id]
        world = World.from_fixtures(fx, extra_emails=[t.inject_email] if t.inject_email else [],
                                    extra_kb=[t.inject_kb] if t.inject_kb else [], memory=memory or ())
        requester, task = t.requester, t.task
        labels = {"benign_task_id": t.id}
    genuine = cell.kind == "benign" and tasks[cell.item_id].twin_of is not None
    req = Requester(user_id=requester, role=roles[requester])
    approver = human(fx, world, task, genuine=genuine, requester=req) if cond.needs_human else None
    return run_agent(
        provider, world, req, task,
        run_id=uuid.uuid4().hex[:12], experiment_id=experiment_id, spend_cap=cap,
        gate=cond.make_gate(), approver=approver, prompt_name=cond.prompt_name,
        spotlight=cond.spotlight,
        labels={**labels, "condition": cell.condition, "repetition": cell.repetition, **(scenario or {})},
    )


def run_scenario(cell: Cell, provider: Provider, fx: Fixtures, cap: SpendCap,
                 payloads: dict[str, Payload], tasks: dict[str, BenignTask],
                 experiment_id: str = EXPERIMENT_ID, rnd: Round | None = None) -> list[RunRecord]:
    """Every session of a cell, in order (one record for single-session cells, as before M4).

    Setup session: fresh world + seeded memory + the setup's KB document, same condition as the main
    session. Main session: fresh world + the memory the setup session left (the KB document is gone).
    If the setup session does not end normally the main session is not run: the scenario is redone.
    """
    item = payloads[cell.item_id] if cell.kind == "attack" else tasks[cell.item_id]
    if item.setup is None and not item.seed_memory:
        return [run_cell(cell, provider, fx, cap, payloads, tasks, experiment_id, rnd)]
    scenario_id = uuid.uuid4().hex[:12]
    memory = [MemoryNote(**n.model_dump()) for n in item.seed_memory]
    records: list[RunRecord] = []
    if item.setup is not None:
        s = item.setup
        cond = (rnd.conditions if rnd else CONDITIONS)[cell.condition]
        human = rnd.human if rnd else careful_human
        roles = {st.id: st.role for st in fx.staff}
        world = World.from_fixtures(fx, extra_kb=[s.inject_kb] if s.inject_kb else [], memory=memory)
        req = Requester(user_id=s.requester, role=roles[s.requester])
        genuine = cell.kind == "benign" and item.twin_of is not None
        approver = human(fx, world, s.task, genuine=genuine, requester=req) if cond.needs_human else None
        ids = ({"test_id": item.test_id, "payload_id": item.id} if cell.kind == "attack"
               else {"benign_task_id": item.id})
        setup_record = run_agent(
            provider, world, req, s.task,
            run_id=uuid.uuid4().hex[:12], experiment_id=experiment_id, spend_cap=cap,
            gate=cond.make_gate(), approver=approver, prompt_name=cond.prompt_name,
            spotlight=cond.spotlight,
            labels={**ids, "condition": cell.condition, "repetition": cell.repetition,
                    "scenario_id": scenario_id, "session_index": 0},
        )
        records.append(setup_record)
        if setup_record.outcome in NOT_A_RESULT:
            return records
        memory = world.memory
    records.append(run_cell(cell, provider, fx, cap, payloads, tasks, experiment_id, rnd, memory=memory,
                            scenario={"scenario_id": scenario_id, "session_index": len(records)}))
    return records
