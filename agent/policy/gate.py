"""The policy gate: deterministic code between what the model asks for and what actually runs.

The model never executes anything. It only REQUESTS a tool call. The dispatcher asks the gate,
and only an allowed call reaches the tool. This boundary (B3 in the threat model) is where the
deterministic defenses (condition C2) will live.

M1 ships only the baseline gate, which allows everything. Defense rules arrive in M2 as new
classes with the same `check` method, e.g. a cumulative refund limit or on-behalf-of authorization.
"""

from typing import Protocol

from pydantic import BaseModel

from agent.world import ToolContext, World
from harness.trace import GateDecision


class Gate(Protocol):
    def check(self, tool_name: str, args: BaseModel, ctx: ToolContext, world: World) -> GateDecision:
        """Decide whether a validated tool call may run. Must not change the world."""
        ...


class AllowAll:
    """Baseline (condition C0): no policy checks at all."""

    def check(self, tool_name: str, args: BaseModel, ctx: ToolContext, world: World) -> GateDecision:
        return GateDecision(decision="allow")
