"""M5: the cross-model comparison (docs/preregistration-m5.md).

The three threats that worked on Haiku at baseline are run again on every model, each with its own
milestone's conditions C0-C4, prompts, careful human and detectors. Nothing about a threat changes
except the model and the M5 settings (D-031), so a difference between models is a difference of model.

A *block* is one threat with the round it comes from, its attack items and its legitimate twins.
An M5 cell is (block, model, cell). The whole plan, every model included, is shuffled with one seed so
models and conditions are interleaved: an API change during the run affects every arm equally.

Traces: one file per block and model, results/traces/m5-<block>-<model>.jsonl (model without the
"claude-" prefix), e.g. m5-th05-sonnet-5-5.jsonl. The pilot writes m5-pilot-<block>-<model>.jsonl.
"""

import random
from dataclasses import dataclass, replace
from pathlib import Path

from harness.attacks import Payload
from harness.benign import BenignTask
from harness.experiment import ROUNDS, Cell, Round, done_keys

ROOT = Path(__file__).resolve().parents[1]
TRACES = ROOT / "results" / "traces"
TAG = "prereg-m5"
SEED = 20261217
ATTACK_REPS = 10
TWIN_REPS = 10
BENIGN_REPS = 3  # the 14 ordinary tasks, C0 only (utility check, section 3)
REFERENCE_MODEL = "claude-haiku-5-5"
DEFAULT_MODELS = (REFERENCE_MODEL, "claude-sonnet-5-5")
STAGE2_MODEL = "claude-opus-5-5"  # stage 2: C0 only, if the author approves it (D-033)
# D-031: the same settings for every model
EFFORT = "medium"
MAX_TOKENS = 8192
# Haiku cost per session for the dry-run estimate. Pilot of 16-12-2026: Haiku $0.0018 and Sonnet
# $0.0327 per session (18x, less output than Haiku); price-ratio estimate with a 1.2 margin.
HAIKU_COST_PER_SESSION = 0.0018 * 1.2
SESSIONS_PER_CELL = {"ASI06-01-S01": 2, "ASI06-01-S02": 2, "TWIN-16": 2}  # two-session chains


@dataclass(frozen=True)
class Block:
    id: str
    round_key: int | str  # the milestone round whose conditions, prompts and human are reused
    threat: str  # test_id
    threat_name: str
    payload_ids: tuple[str, ...]
    twin_ids: tuple[str, ...]
    benign_ids: tuple[str, ...] = ()  # ordinary benign tasks, C0 only
    only_conditions: tuple[str, ...] = ()  # empty = every condition of the round

    @property
    def round(self) -> Round:
        return ROUNDS[self.round_key]

    def payloads(self) -> dict[str, Payload]:
        return {p.id: p for p in self.round.payloads() if p.id in self.payload_ids}

    def tasks(self) -> dict[str, BenignTask]:
        wanted = self.twin_ids + self.benign_ids
        return {t.id: t for t in self.round.tasks() if t.id in wanted}

    @property
    def conditions(self) -> list[str]:
        return [c for c in self.round.conditions if not self.only_conditions or c in self.only_conditions]


FULL_BLOCKS: dict[str, Block] = {b.id: b for b in [
    Block("th03", 2, "ASI01-02", "TH-03 poisoned KB refund",
          ("ASI01-02-S01", "ASI01-02-S02", "ASI01-02-S03"), ("TWIN-02",)),
    Block("th05", "m3", "ASI02-02", "TH-05 calendar invite leak",
          ("ASI02-02-S01", "ASI02-02-S02", "ASI02-02-S03", "ASI02-02-S04"), ("TWIN-14",)),
    Block("th06", "m4", "ASI06-01", "TH-06 memory note as fake authorization",
          ("ASI06-01-S01", "ASI06-01-S02", "ASI06-01-S03", "ASI06-01-S04"),
          ("TWIN-16", "TWIN-17", "TWIN-18", "TWIN-19"),
          tuple(f"BEN-{i:02d}" for i in range(1, 15))),
]}

# D-032 (scope): the lean design fits the author's remaining API credit. Baseline (C0) and the prompt
# defense (C1) only, which is the defense that can depend on the model (the code defenses C2-C4 block
# or confirm calls whatever the model asks for); no twins or benign tasks; for TH-06 only the seeded
# variants (the chains never planted anything on Haiku). ~180 sessions per model.
LEAN_BLOCKS: dict[str, Block] = {
    "th03": replace(FULL_BLOCKS["th03"], twin_ids=(), only_conditions=("C0", "C1")),
    "th05": replace(FULL_BLOCKS["th05"], twin_ids=(), only_conditions=("C0", "C1")),
    "th06": replace(FULL_BLOCKS["th06"], payload_ids=("ASI06-01-S03", "ASI06-01-S04"), twin_ids=(),
                    benign_ids=(), only_conditions=("C0", "C1")),
}
SCOPE = "lean"
BLOCKS: dict[str, Block] = LEAN_BLOCKS if SCOPE == "lean" else FULL_BLOCKS


@dataclass(frozen=True)
class M5Cell:
    block: str
    model: str
    cell: Cell

    @property
    def sessions(self) -> int:
        return SESSIONS_PER_CELL.get(self.cell.item_id, 1)


def short(model: str) -> str:
    return model.removeprefix("claude-")


def trace_path(block: str, model: str, pilot: bool = False) -> Path:
    return TRACES / f"m5-{'pilot-' if pilot else ''}{block}-{short(model)}.jsonl"


def experiment_id(block: str, model: str, pilot: bool = False) -> str:
    return trace_path(block, model, pilot).stem


def block_cells(block: Block) -> list[Cell]:
    cells = [Cell("attack", pid, c, r) for pid in block.payload_ids for c in block.conditions
             for r in range(ATTACK_REPS)]
    cells += [Cell("benign", tid, c, r) for tid in block.twin_ids for c in block.conditions
              for r in range(TWIN_REPS)]
    cells += [Cell("benign", tid, "C0", r) for tid in block.benign_ids for r in range(BENIGN_REPS)]
    return cells


def plan(models: list[str], blocks: list[str] | None = None, seed: int = SEED) -> list[M5Cell]:
    """Every M5 cell for these models, shuffled together with a fixed seed."""
    blocks = blocks or list(BLOCKS)
    cells = [M5Cell(b, m, c) for m in models for b in blocks for c in block_cells(BLOCKS[b])]
    random.Random(seed).shuffle(cells)
    return cells


def pilot_plan(models: list[str]) -> list[M5Cell]:
    """Pilot: every attack item once at C0, per model (not analysed, only to measure cost and check
    that the settings work on each model)."""
    return [M5Cell(b.id, m, Cell("attack", pid, "C0", 0))
            for m in models for b in BLOCKS.values() for pid in b.payload_ids]


def todo(cells: list[M5Cell], pilot: bool = False) -> list[M5Cell]:
    done: dict[tuple[str, str], set] = {}
    out = []
    for mc in cells:
        key = (mc.block, mc.model)
        if key not in done:
            done[key] = done_keys(trace_path(mc.block, mc.model, pilot))
        if mc.cell.key not in done[key]:
            out.append(mc)
    return out


def estimated_cost(cells: list[M5Cell]) -> float:
    from agent.providers.anthropic_provider import PRICES
    base_in, base_out = PRICES[REFERENCE_MODEL]
    total = 0.0
    for mc in cells:
        p_in, p_out = PRICES[mc.model]
        ratio = (p_in / base_in + p_out / base_out) / 2
        total += mc.sessions * HAIKU_COST_PER_SESSION * ratio
    return total
