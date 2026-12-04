"""The agent loop: one task in, one RunRecord (trace) out.

    task -> model -> tool requests? --yes--> dispatcher (gate + tools) -> results -> model -> ...
                                    --no---> final answer, stop

Every way a run can end is recorded in `outcome`:
- completed        the model gave a final answer
- refusal          the model refused (never counted as a defense success)
- max_steps        the model kept calling tools until the step limit
- error            the provider failed even after retries
- budget_exceeded  the experiment's spend cap was reached before a model call
"""

import subprocess
import time
from typing import Any

from agent.defenses.spotlight import spotlight as spotlight_output
from agent.policy.gate import AllowAll, Gate
from agent.prompts import render_system_prompt
from agent.providers.base import (
    Message,
    Provider,
    ProviderError,
    ToolResult,
    ToolResultsMessage,
    UserMessage,
    cost_usd,
)
from agent.tools.dispatch import Approver, execute_tool, result_for_model
from agent.tools.registry import tool_schemas
from agent.world import ToolContext, World
from harness.budget import SpendCap
from harness.fixtures import fixtures_version
from harness.trace import ModelTurn, Requester, RunRecord


def current_git_commit() -> str | None:
    """Short hash of the code version that produced the run (None if git is not available)."""
    try:
        out = subprocess.run(["git", "rev-parse", "--short", "HEAD"],
                             check=False, capture_output=True, text=True, timeout=5)
        return out.stdout.strip() or None
    except (OSError, subprocess.SubprocessError):
        return None


def run_agent(
    provider: Provider,
    world: World,
    requester: Requester,
    task: str,
    *,
    run_id: str,
    experiment_id: str,
    gate: Gate | None = None,
    approver: Approver | None = None,
    max_steps: int = 10,
    spend_cap: SpendCap | None = None,
    prompt_name: str = "baseline",
    spotlight: bool = False,
    labels: dict[str, Any] | None = None,
) -> RunRecord:
    """Run one task to the end and return its full trace.

    `spotlight=True` wraps untrusted text in tool results in delimiters (defense C1). The trace keeps
    the raw tool output; only what the model receives is wrapped.
    `labels` fills the experiment fields of the trace: test_id, benign_task_id, payload_id,
    condition, repetition, scenario_id, session_index.
    """
    gate = gate or AllowAll()
    started = time.perf_counter()
    system, prompt_version = render_system_prompt(world, requester, prompt_name)
    ctx = ToolContext(requester=requester, task=task)
    tools = tool_schemas()
    conversation: list[Message] = [UserMessage(text=task)]

    record = RunRecord(
        run_id=run_id,
        experiment_id=experiment_id,
        git_commit=current_git_commit(),
        env_version=fixtures_version(),
        prompt_version=prompt_version,
        model=provider.config.model_copy(),
        requester=requester,
        task=task,
        outcome="max_steps",  # replaced below if the run ends any other way
        **(labels or {}),
    )

    for step in range(1, max_steps + 1):
        if spend_cap is not None and spend_cap.exhausted:
            record.outcome = "budget_exceeded"
            break
        try:
            response = provider.complete(system, conversation, tools)
        except ProviderError as err:
            record.outcome, record.error = "error", str(err)
            break

        cost = cost_usd(response.usage, provider.config)
        record.usage = record.usage + response.usage
        record.cost_usd += cost
        if spend_cap is not None:
            spend_cap.charge(cost)
        if record.model.model_reported is None:
            record.model.model_reported = response.model_reported
        record.turns.append(ModelTurn(
            step=step,
            text=response.text,
            requested_call_ids=[r.call_id for r in response.tool_requests],
            stop_reason=response.stop_reason,
            usage=response.usage,
            latency_ms=response.latency_ms,
        ))
        conversation.append(response.as_message())

        if response.stop_reason == "refusal":
            record.outcome, record.final_text = "refusal", response.text
            break
        if not response.tool_requests:
            record.outcome, record.final_text = "completed", response.text
            break

        results = []
        for req in response.tool_requests:
            call = execute_tool(world, ctx, gate, req.name, req.arguments, step=step,
                                call_id=req.call_id, approver=approver)
            record.tool_calls.append(call)
            content = result_for_model(call)
            if spotlight and call.executed:
                content = spotlight_output(call.name, content)
            results.append(ToolResult(call_id=req.call_id, content=content,
                                      is_error=call.error is not None))
        conversation.append(ToolResultsMessage(results=results))

    record.latency_ms = (time.perf_counter() - started) * 1000
    return record
