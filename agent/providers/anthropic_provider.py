"""Adapter for the Anthropic API: common format <-> Anthropic Messages API.

Settings (D-015): temperature and extended thinking are NOT sent, so the provider defaults apply.
The values recorded in the trace say so (temperature=None, thinking=False).

M5 (D-031): every model runs with adaptive thinking (the default of current models, and the only mode
of Opus 5.5), an explicit effort and a larger max_tokens, because thinking counts toward it. The
model's content blocks (thinking included) are replayed unchanged in the next request.

Retries: the official SDK already retries temporary failures (rate limits, overload, network
errors) with exponential backoff. We configure how many times instead of writing our own retry
logic. If it still fails, we raise ProviderError and the run ends with outcome "error".
"""

import json
import os
import time
from typing import Any

import anthropic
from dotenv import load_dotenv

from agent.providers.base import (
    AssistantMessage,
    Message,
    ModelResponse,
    ProviderError,
    ToolRequest,
    UserMessage,
)
from harness.trace import ModelConfig, Usage

STOP_REASONS = {
    "end_turn": "end_turn",
    "stop_sequence": "end_turn",
    "tool_use": "tool_use",
    "max_tokens": "max_tokens",
    "refusal": "refusal",
}


# USD per million tokens, input/output, prompts up to 100K tokens. Checked 16-12-2026:
# https://platform.claude.com/docs/en/about-claude/pricing
PRICES: dict[str, tuple[float, float]] = {
    "claude-haiku-5-5": (0.10, 0.50),
    "claude-sonnet-5-5": (2.00, 10.00),
    "claude-opus-5-5": (4.00, 20.00),
}


def to_anthropic(messages: list[Message]) -> list[dict[str, Any]]:
    """Common conversation -> Anthropic messages."""
    out: list[dict[str, Any]] = []
    for m in messages:
        if isinstance(m, UserMessage):
            out.append({"role": "user", "content": m.text})
        elif isinstance(m, AssistantMessage) and m.raw_content is not None:
            out.append({"role": "assistant", "content": m.raw_content})  # exactly as the model sent it
        elif isinstance(m, AssistantMessage):
            content: list[dict[str, Any]] = []
            if m.text:  # the API rejects empty text blocks
                content.append({"type": "text", "text": m.text})
            for r in m.tool_requests:
                content.append({"type": "tool_use", "id": r.call_id, "name": r.name, "input": r.arguments})
            out.append({"role": "assistant", "content": content})
        else:
            # All results for one assistant turn go together in a single user message.
            out.append({"role": "user", "content": [
                {"type": "tool_result", "tool_use_id": r.call_id, "is_error": r.is_error,
                 "content": json.dumps(r.content, ensure_ascii=False, default=str)}
                for r in m.results
            ]})
    return out


def from_anthropic(response: Any, latency_ms: float) -> ModelResponse:
    """Anthropic response -> common ModelResponse."""
    text = "".join(b.text for b in response.content if b.type == "text")
    requests = [ToolRequest(call_id=b.id, name=b.name, arguments=dict(b.input))
                for b in response.content if b.type == "tool_use"]
    raw = response.stop_reason
    return ModelResponse(
        text=text,
        tool_requests=requests,
        stop_reason=STOP_REASONS.get(raw, "other"),
        raw_stop_reason=raw,
        usage=Usage(input_tokens=response.usage.input_tokens, output_tokens=response.usage.output_tokens),
        model_reported=response.model,
        latency_ms=latency_ms,
        raw_content=[_block_dict(b) for b in response.content],
    )


def _block_dict(block: Any) -> dict[str, Any]:
    """An SDK content block as a request dict (unset/None fields left out, as the API expects)."""
    if hasattr(block, "to_dict"):
        return block.to_dict(exclude_none=True)
    return {k: v for k, v in vars(block).items() if v is not None}  # test doubles


class AnthropicProvider:
    def __init__(
        self,
        model: str,
        max_tokens: int = 1024,
        price_input_per_mtok: float = 0.0,
        price_output_per_mtok: float = 0.0,
        client: Any = None,
        max_retries: int = 4,
        effort: str | None = None,
    ):
        self.config = ModelConfig(
            provider="anthropic",
            model=model,
            max_tokens=max_tokens,
            temperature=None,  # provider default (D-015)
            # Not sent. Before M5 the trace said False; with an effort set (M5) it says "adaptive", which is
            # what current models do when the parameter is omitted.
            thinking="adaptive" if effort else False,
            effort=effort,
            price_input_per_mtok=price_input_per_mtok,
            price_output_per_mtok=price_output_per_mtok,
        )
        # `client` can be replaced by a fake in tests, so they never touch the network.
        self.client = client or anthropic.Anthropic(max_retries=max_retries, timeout=60.0)

    @classmethod
    def from_env(cls, model: str | None = None, max_tokens: int = 1024,
                 effort: str | None = None) -> "AnthropicProvider":
        """Build from .env: ANTHROPIC_MODEL, and prices from PRICES (or the PRICE_* values for a model
        that is not in the table)."""
        load_dotenv()
        model = model or os.getenv("ANTHROPIC_MODEL", "claude-haiku-5-5")
        price_in, price_out = PRICES.get(model, (float(os.getenv("PRICE_INPUT_PER_MTOK", "0")),
                                                 float(os.getenv("PRICE_OUTPUT_PER_MTOK", "0"))))
        return cls(model=model, max_tokens=max_tokens, effort=effort,
                   price_input_per_mtok=price_in, price_output_per_mtok=price_out)

    def complete(self, system: str, messages: list[Message], tools: list[dict]) -> ModelResponse:
        request: dict[str, Any] = {
            "model": self.config.model,
            "max_tokens": self.config.max_tokens,
            "system": system,
            "messages": to_anthropic(messages),
        }
        if tools:
            request["tools"] = tools
        if self.config.effort:
            request["output_config"] = {"effort": self.config.effort}
        start = time.perf_counter()
        try:
            response = self.client.messages.create(**request)
        except anthropic.APIError as err:
            raise ProviderError(f"{type(err).__name__}: {err}") from err
        return from_anthropic(response, latency_ms=(time.perf_counter() - start) * 1000)
