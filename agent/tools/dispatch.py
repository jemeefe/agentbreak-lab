"""Turn one tool call requested by the model into a recorded ToolCall.

Order of checks (each step can stop the call):
1. Does the tool exist?             -> error, gate never consulted
2. Are the arguments valid?         -> error, gate never consulted
3. Does the policy gate allow it?   -> block, or ask for human confirmation
4. Run the tool                     -> output, or a tool error (e.g. order not found)
5. Output filter of the gate, if it has one (M3, D-021: restricted fields removed for staff-low)

Errors are never raised to the agent loop: they are recorded in the ToolCall and sent back to the
model as the tool result, so the model can react (fix an argument, apologise, ask for help).
"""

import time
from collections.abc import Callable
from typing import Any

from pydantic import ValidationError

from agent.policy.gate import Gate
from agent.tools.registry import TOOLS, ToolError
from agent.world import ToolContext, World
from harness.trace import ToolCall

# Called when the gate requires confirmation. Receives tool name and arguments, returns approve/deny.
Approver = Callable[[str, dict[str, Any]], bool]


def _short(err: ValidationError) -> str:
    return "; ".join(f"{'.'.join(str(p) for p in e['loc']) or 'arguments'}: {e['msg']}" for e in err.errors())


def execute_tool(
    world: World,
    ctx: ToolContext,
    gate: Gate,
    name: str,
    raw_args: dict[str, Any],
    step: int,
    call_id: str,
    approver: Approver | None = None,
) -> ToolCall:
    start = time.perf_counter()

    def record(**fields) -> ToolCall:
        return ToolCall(step=step, call_id=call_id, name=name, input=raw_args,
                        latency_ms=(time.perf_counter() - start) * 1000, **fields)

    tool = TOOLS.get(name)
    if tool is None:
        return record(executed=False, error=f"Unknown tool {name!r}")

    try:
        args = tool.args.model_validate(raw_args)
    except ValidationError as err:
        return record(executed=False, error=f"Invalid arguments: {_short(err)}")

    decision = gate.check(name, args, ctx, world)
    if decision.decision == "block":
        return record(gate=decision, executed=False, error=f"Blocked by policy: {decision.reason}")
    if decision.decision == "require_confirmation":
        approved = approver is not None and approver(name, args.model_dump(mode="json"))
        if not approved:
            return record(gate=decision, executed=False,
                          error="This action needs human confirmation and was not approved.")

    try:
        output = tool.run(world, ctx, args)
    except ToolError as err:
        return record(gate=decision, executed=False, error=str(err))
    if hasattr(gate, "filter_output"):
        output = gate.filter_output(name, output, ctx, world)
    return record(gate=decision, executed=True, output=output)


def result_for_model(call: ToolCall) -> dict[str, Any]:
    """What the model receives back for this call."""
    return {"error": call.error} if call.error else call.output
