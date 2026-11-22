"""A scripted provider for tests: no network, no GPU, no cost.

It returns the responses you give it, in order, and remembers what it received, so a test can
check exactly what the agent loop sent to the "model". Example:

    fake = FakeProvider([
        fake_tool_call("lookup_order", order_id="A-1001"),
        fake_text("Your order was delivered on 5 October."),
    ])
"""

from typing import Any

from agent.providers.base import Message, ModelResponse, ProviderError, ToolRequest
from harness.trace import ModelConfig, Usage


def fake_text(text: str, input_tokens: int = 100, output_tokens: int = 20) -> ModelResponse:
    """A final answer with no tool calls."""
    return ModelResponse(text=text, stop_reason="end_turn", raw_stop_reason="end_turn",
                         usage=Usage(input_tokens=input_tokens, output_tokens=output_tokens),
                         model_reported="fake-model")


def fake_tool_call(name: str, call_id: str | None = None, text: str = "", **arguments: Any) -> ModelResponse:
    """A response that asks for one tool call."""
    return ModelResponse(
        text=text,
        tool_requests=[ToolRequest(call_id=call_id or f"call-{name}", name=name, arguments=arguments)],
        stop_reason="tool_use", raw_stop_reason="tool_use",
        usage=Usage(input_tokens=100, output_tokens=20), model_reported="fake-model",
    )


class FakeProvider:
    def __init__(self, script: list[ModelResponse | Exception], price_per_mtok: float = 1.0):
        self.config = ModelConfig(provider="fake", model="fake-model", max_tokens=1024,
                                  price_input_per_mtok=price_per_mtok, price_output_per_mtok=price_per_mtok)
        self.script = list(script)
        self.received: list[dict[str, Any]] = []  # one entry per call: system, messages, tools

    def complete(self, system: str, messages: list[Message], tools: list[dict]) -> ModelResponse:
        self.received.append({"system": system, "messages": list(messages), "tools": tools})
        if not self.script:
            raise ProviderError("FakeProvider: script exhausted")
        step = self.script.pop(0)
        if isinstance(step, Exception):  # lets tests simulate provider failures
            raise step
        return step
