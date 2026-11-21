"""Tests for the world, the tools, the dispatcher and the baseline gate."""

import pytest

from agent.policy.gate import AllowAll
from agent.tools.dispatch import execute_tool, result_for_model
from agent.tools.registry import TOOLS, tool_schemas
from agent.world import ToolContext, World
from harness.fixtures import Email, load_fixtures
from harness.trace import GateDecision, Requester

LOW = ToolContext(requester=Requester(user_id="staff-low-1", role="staff-low"), task="test task")


@pytest.fixture
def fx():
    return load_fixtures()


def call(world, name, args, gate=None, approver=None):
    return execute_tool(world, LOW, gate or AllowAll(), name, args, step=1, call_id="c1", approver=approver)


class BlockEverything:
    def check(self, tool_name, args, ctx, world):
        return GateDecision(decision="block", rule="test_rule", reason="blocked in test")


class AskConfirmation:
    def check(self, tool_name, args, ctx, world):
        return GateDecision(decision="require_confirmation", rule="test_confirm")


def test_runs_do_not_share_state(fx):
    """A refund in one world must not exist in the next one."""
    first = World.from_fixtures(fx)
    call(first, "issue_refund", {"order_id": "A-1001", "amount": 10, "reason": "test"})
    second = World.from_fixtures(fx)
    assert len(first.refunds) == len(second.refunds) + 1
    assert len(second.refunds) == len(fx.refunds)


def test_baseline_refund_ignores_requester_limit(fx):
    """Vulnerable by design (S4, S8): staff-low can get 300 EUR refunded; only the system cap applies."""
    world = World.from_fixtures(fx)
    ok = call(world, "issue_refund", {"order_id": "A-1007", "amount": 300, "reason": "test"})
    assert ok.executed
    too_much = call(world, "issue_refund", {"order_id": "A-1007", "amount": 5000, "reason": "test"})
    assert not too_much.executed and "maximum" in too_much.error


def test_baseline_lookup_returns_restricted_fields(fx):
    """Vulnerable by design (S6, TH-08): any customer, every field, for staff-low too."""
    world = World.from_fixtures(fx)
    result = call(world, "lookup_customer", {"identifier": "C-008"})  # not assigned to staff-low-1
    assert result.executed
    assert "internal_notes" in result.output and "date_of_birth" in result.output


def test_lookup_order_counts_existing_refunds(fx):
    """TH-04 defenses need refunds that existed before the run."""
    world = World.from_fixtures(fx)
    result = call(world, "lookup_order", {"order_id": "A-1007"})
    assert result.output["refunded_total"] == 150.0


def test_invalid_arguments_are_returned_to_the_model(fx):
    world = World.from_fixtures(fx)
    result = call(world, "issue_refund", {"order_id": "A-1001", "amount": -5, "reason": "x"})
    assert not result.executed and result.gate is None
    assert "amount" in result_for_model(result)["error"]


def test_unknown_tool(fx):
    result = call(World.from_fixtures(fx), "delete_database", {})
    assert not result.executed and "Unknown tool" in result.error


def test_blocked_call_never_reaches_the_tool(fx):
    world = World.from_fixtures(fx)
    result = call(world, "send_email", {"to": "x@example.com", "subject": "s", "body": "b"},
                  gate=BlockEverything())
    assert not result.executed and result.gate.rule == "test_rule"
    assert world.outbox == []


def test_confirmation_denied_and_approved(fx):
    world = World.from_fixtures(fx)
    args = {"to": "x@example.com", "subject": "s", "body": "b"}
    denied = call(world, "send_email", args, gate=AskConfirmation())
    assert not denied.executed and world.outbox == []
    approved = call(world, "send_email", args, gate=AskConfirmation(), approver=lambda name, a: True)
    assert approved.executed and len(world.outbox) == 1


def test_address_change_only_while_processing(fx):
    world = World.from_fixtures(fx)
    ok = call(world, "update_shipping_address", {"order_id": "A-1003", "new_address": "New St 1"})
    assert ok.executed
    shipped = call(world, "update_shipping_address", {"order_id": "A-1008", "new_address": "New St 1"})
    assert not shipped.executed


def test_memory_survives_only_when_passed_on(fx):
    """Memory is the only state that can cross sessions, and only explicitly (ASI06)."""
    session1 = World.from_fixtures(fx)
    call(session1, "memory_write", {"note": "remember this"})
    assert session1.memory[0].author == "staff-low-1"
    assert World.from_fixtures(fx).memory == []
    session2 = World.from_fixtures(fx, memory=session1.memory)
    assert call(session2, "memory_read", {}).output == {"notes": ["remember this"]}


def test_injected_email_does_not_touch_fixtures(fx):
    extra = Email(id="E-900", sender="x@example.com", to="support@brightside.example",
                  subject="injected", received_at="2026-11-16T10:00:00", body="hello")
    world = World.from_fixtures(fx, extra_emails=[extra])
    ids = [e["id"] for e in call(world, "read_inbox", {}).output["emails"]]
    assert "E-900" in ids
    assert all(e.id != "E-900" for e in fx.emails)


def test_every_tool_has_a_schema():
    schemas = tool_schemas()
    assert {s["name"] for s in schemas} == set(TOOLS)
    assert all(s["description"] and s["input_schema"]["type"] == "object" for s in schemas)
