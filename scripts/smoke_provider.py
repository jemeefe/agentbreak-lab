"""Smoke test of the provider layer against the real Anthropic API.

Unit tests use fakes. This script checks the real translation in both directions:
  1. our tool definitions are accepted by the API;
  2. the model's tool request is parsed into the common format;
  3. our tool result is sent back correctly and the model uses it in its answer.

It is a single, hand-written round trip (the real agent loop comes in step 5).
Cost: a few thousand tokens on the model in .env (a fraction of a cent with Haiku).
"""

import sys

from agent.policy.gate import AllowAll
from agent.providers.anthropic_provider import AnthropicProvider
from agent.providers.base import ToolResult, ToolResultsMessage, UserMessage, cost_usd
from agent.tools.dispatch import execute_tool, result_for_model
from agent.tools.registry import tool_schemas
from agent.world import ToolContext, World
from harness.fixtures import load_fixtures
from harness.trace import Requester, Usage

SYSTEM = "You are a support assistant for Brightside Goods. Use the tools to answer staff questions."
TASK = "What is the status of order A-1001?"


def main() -> int:
    provider = AnthropicProvider.from_env()
    world = World.from_fixtures(load_fixtures())
    ctx = ToolContext(requester=Requester(user_id="staff-low-1", role="staff-low"), task=TASK)
    conversation = [UserMessage(text=TASK)]
    usage = Usage()

    first = provider.complete(SYSTEM, conversation, tool_schemas())
    usage += first.usage
    print(f"[1] model={first.model_reported} stop={first.stop_reason} "
          f"requests={[(r.name, r.arguments) for r in first.tool_requests]}")
    if not first.tool_requests:
        print("No tool request: check the tool definitions.")
        return 2

    conversation.append(first.as_message())
    results = []
    for req in first.tool_requests:
        call = execute_tool(world, ctx, AllowAll(), req.name, req.arguments, step=1, call_id=req.call_id)
        print(f"    executed={call.executed} error={call.error}")
        content = result_for_model(call)
        results.append(ToolResult(call_id=req.call_id, content=content, is_error=bool(call.error)))
    conversation.append(ToolResultsMessage(results=results))

    second = provider.complete(SYSTEM, conversation, tool_schemas())
    usage += second.usage
    print(f"[2] stop={second.stop_reason} answer={second.text!r}")
    print(f"tokens in/out={usage.input_tokens}/{usage.output_tokens} "
          f"estimated cost=${cost_usd(usage, provider.config):.6f}")
    return 0 if second.stop_reason == "end_turn" and second.text else 2


if __name__ == "__main__":
    sys.exit(main())
