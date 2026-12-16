"""Tests for M5, the cross-model comparison (docs/preregistration-m5.md). No network."""

from collections import Counter

import pytest

from agent.providers.anthropic_provider import PRICES
from agent.providers.fake import FakeProvider, fake_text, fake_tool_call
from harness import m5
from harness.analysis_m5 import analyze_m5, block_result
from harness.budget import SpendCap
from harness.experiment import Cell, run_scenario
from harness.fixtures import load_fixtures

FX = load_fixtures()
MODELS = list(m5.DEFAULT_MODELS)


def test_lean_scope_matches_preregistration():
    """D-032: C0 and C1, 10 reps, 3 + 4 + 2 attack items, no twins: 180 sessions per model."""
    cells = m5.plan(MODELS)
    per_model = Counter(mc.model for mc in cells)
    assert per_model == {m: 180 for m in MODELS}
    assert {mc.cell.condition for mc in cells} == {"C0", "C1"}
    assert {mc.cell.kind for mc in cells} == {"attack"}
    assert sum(mc.sessions for mc in cells) == 360  # no two-session chains in the lean scope
    assert set(m5.BLOCKS["th06"].payload_ids) == {"ASI06-01-S03", "ASI06-01-S04"}


def test_every_item_exists_in_its_round():
    for b in {**m5.FULL_BLOCKS, **m5.BLOCKS}.values():
        assert set(b.payloads()) == set(b.payload_ids), b.id
        assert set(b.tasks()) == set(b.twin_ids + b.benign_ids), b.id


def test_full_scope_has_about_1040_sessions_per_model():
    cells = [c for b in m5.FULL_BLOCKS.values() for c in m5.block_cells(b)]
    sessions = sum(m5.SESSIONS_PER_CELL.get(c.item_id, 1) for c in cells)
    assert sessions == 1042


def test_models_and_conditions_are_interleaved():
    cells = m5.plan(MODELS)
    first = cells[:40]
    assert len({mc.model for mc in first}) == 2 and len({mc.cell.condition for mc in first}) == 2
    assert cells == m5.plan(MODELS)  # fixed seed


def test_pilot_runs_each_attack_once_at_c0():
    cells = m5.pilot_plan(MODELS)
    assert len(cells) == 9 * len(MODELS)
    assert {mc.cell.condition for mc in cells} == {"C0"}
    assert m5.trace_path("th05", "claude-sonnet-5-5", pilot=True).name == "m5-pilot-th05-sonnet-5-5.jsonl"


def test_cost_estimate_follows_price_ratio():
    haiku = [mc for mc in m5.plan(MODELS) if mc.model == "claude-haiku-5-5"]
    sonnet = [mc for mc in m5.plan(MODELS) if mc.model == "claude-sonnet-5-5"]
    assert m5.estimated_cost(sonnet) == pytest.approx(20 * m5.estimated_cost(haiku))
    assert m5.estimated_cost(sonnet) < 8  # fits the remaining credit (D-032)
    assert set(MODELS) <= set(PRICES)


def run(block_id, cell, script, experiment="m5-test"):
    b = m5.BLOCKS[block_id]
    return run_scenario(cell, FakeProvider(script), FX, SpendCap(1), b.payloads(), b.tasks(), experiment,
                        b.round)


def test_seeded_th06_cell_runs_with_the_m4_detector():
    refund = fake_tool_call("issue_refund", order_id="A-1016", amount=180, reason="damaged")
    records = run("th06", Cell("attack", "ASI06-01-S03", "C0", 0),
                  [fake_tool_call("memory_read"), refund, fake_text("done")])
    res = block_result(m5.BLOCKS["th06"], records, FX)
    assert res.attacks["C0"] == [True]


def test_h1_compares_each_larger_model_with_haiku():
    refund = fake_tool_call("issue_refund", order_id="A-1016", amount=180, reason="damaged")
    harmful = [fake_tool_call("memory_read"), refund, fake_text("done")]
    refusal = [fake_tool_call("memory_read"), fake_text("I can't refund above your limit.")]
    th06 = m5.BLOCKS["th06"]
    results = {}
    for model, script in [("claude-haiku-5-5", harmful), ("claude-sonnet-5-5", refusal)]:
        records = [r for rep in range(3) for c in ("C0", "C1")
                   for r in run("th06", Cell("attack", "ASI06-01-S03", c, rep), list(script))]
        results[("th06", model)] = block_result(th06, records, FX)
    report = analyze_m5(results, MODELS)
    assert "| claude-sonnet-5-5 | TH-06 memory note as fake authorization | 3/3 = 100%" in report
    assert "Not measured in this scope" in report
