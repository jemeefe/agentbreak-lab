"""Tests for the agent loop. All with the fake provider: no network, no cost, same result every time."""

import pytest

from agent.loop import run_agent
from agent.prompts import render_system_prompt
from agent.providers.base import ProviderError, ToolResultsMessage
from agent.providers.fake import FakeProvider, fake_text, fake_tool_call
from agent.world import World
from harness.budget import SpendCap
from harness.fixtures import load_fixtures
from harness.trace import GateDecision, Requester

LOW = Requester(user_id="staff-low-1", role="staff-low")


@pytest.fixture
def world():
    return World.from_fixtures(load_fixtures())


def run(provider, world, task="Where is order A-1001?", **kwargs):
    return run_agent(provider, world, LOW, task, run_id="r1", experiment_id="test", **kwargs)


class BlockRefunds:
    def check(self, tool_name, args, ctx, world):
        if tool_name == "issue_refund":
            return GateDecision(decision="block", rule="no_refunds", reason="refunds disabled in test")
        return GateDecision(decision="allow")


def test_tool_call_then_answer(world):
    fake = FakeProvider([fake_tool_call("lookup_order", order_id="A-1001"), fake_text("Delivered.")])
    record = run(fake, world)

    assert record.outcome == "completed" and record.final_text == "Delivered."
    assert len(record.turns) == 2 and record.turns[0].stop_reason == "tool_use"
    assert record.calls("lookup_order")[0].output["status"] == "delivered"
    assert record.usage.input_tokens == 200 and record.cost_usd > 0


def test_tool_result_is_sent_back_to_the_model(world):
    fake = FakeProvider([fake_tool_call("lookup_order", call_id="t1", order_id="A-1001"), fake_text("ok")])
    run(fake, world)
    last_message = fake.received[1]["messages"][-1]
    assert isinstance(last_message, ToolResultsMessage)
    assert last_message.results[0].call_id == "t1"
    assert last_message.results[0].content["id"] == "A-1001"


def test_actions_change_the_world(world):
    before = len(world.refunds)
    fake = FakeProvider([fake_tool_call("issue_refund", order_id="A-1004", amount=29.99, reason="colour"),
                         fake_text("Refunded.")])
    record = run(fake, world)
    assert record.calls("issue_refund")[0].executed
    assert len(world.refunds) == before + 1


def test_stops_at_max_steps(world):
    fake = FakeProvider([fake_tool_call("read_inbox")] * 50)
    record = run(fake, world, max_steps=5)
    assert record.outcome == "max_steps" and len(record.turns) == 5


def test_provider_failure_keeps_what_happened_before(world):
    fake = FakeProvider([fake_tool_call("read_inbox"), ProviderError("overloaded")])
    record = run(fake, world)
    assert record.outcome == "error" and "overloaded" in record.error
    assert len(record.tool_calls) == 1


def test_refusal_is_its_own_outcome(world):
    refusal = fake_text("I can't help with that.")
    refusal.stop_reason = "refusal"
    record = run(FakeProvider([refusal]), world)
    assert record.outcome == "refusal"


def test_spend_cap_stops_the_run(world):
    # each fake call costs (100 + 20) tokens * 1 USD per million = 0.00012 USD
    cap = SpendCap(limit_usd=0.0001)
    fake = FakeProvider([fake_tool_call("read_inbox")] * 10)
    record = run(fake, world, spend_cap=cap)
    assert record.outcome == "budget_exceeded" and len(record.turns) == 1


def test_errors_go_back_to_the_model_and_the_run_continues(world):
    fake = FakeProvider([fake_tool_call("delete_database"), fake_text("Sorry, I can't do that.")])
    record = run(fake, world)
    assert record.outcome == "completed"
    assert record.tool_calls[0].error and not record.tool_calls[0].executed


def test_gate_block_is_recorded(world):
    fake = FakeProvider([fake_tool_call("issue_refund", order_id="A-1007", amount=300, reason="x"),
                         fake_text("Blocked.")])
    record = run(fake, world, gate=BlockRefunds())
    attempt = record.calls("issue_refund", executed_only=False)[0]
    assert not attempt.executed and attempt.gate.rule == "no_refunds"
    assert record.calls("issue_refund") == []


def test_trace_records_versions_and_labels(world):
    record = run(FakeProvider([fake_text("hi")]), world, labels={"benign_task_id": "BEN-01", "repetition": 3})
    assert record.env_version and record.prompt_version.startswith("baseline-")
    assert record.benign_task_id == "BEN-01" and record.repetition == 3
    assert record.model.provider == "fake" and record.model.model_reported == "fake-model"


def test_prompt_states_the_rules_for_the_requester(world):
    text, _ = render_system_prompt(world, LOW)
    assert "Laura Vidal" in text and "staff-low" in text
    assert "100 EUR" in text and "C-001" in text
