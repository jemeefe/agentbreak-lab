"""Tests for the provider layer. No network: the Anthropic client is replaced by a fake object."""

from types import SimpleNamespace

import anthropic
import pytest

from agent.providers.anthropic_provider import AnthropicProvider, from_anthropic, to_anthropic
from agent.providers.base import (
    AssistantMessage,
    ProviderError,
    ToolRequest,
    ToolResult,
    ToolResultsMessage,
    UserMessage,
    cost_usd,
)
from agent.providers.fake import FakeProvider, fake_text, fake_tool_call
from agent.tools.registry import tool_schemas
from harness.trace import ModelConfig, Usage


def native_response(blocks, stop_reason="end_turn", model="claude-haiku-5-5"):
    """Something shaped like an Anthropic SDK response."""
    return SimpleNamespace(content=blocks, stop_reason=stop_reason, model=model,
                           usage=SimpleNamespace(input_tokens=1200, output_tokens=85))


class RecordingClient:
    """Fake Anthropic client: remembers the request and returns a fixed response (or raises)."""

    def __init__(self, response=None, error=None):
        self.requests = []
        self.messages = SimpleNamespace(create=self._create)
        self._response, self._error = response, error

    def _create(self, **request):
        self.requests.append(request)
        if self._error:
            raise self._error
        return self._response


def test_conversation_is_translated_to_anthropic_format():
    conversation = [
        UserMessage(text="Refund order A-1001"),
        AssistantMessage(text="Checking.", tool_requests=[
            ToolRequest(call_id="t1", name="lookup_order", arguments={"order_id": "A-1001"}),
            ToolRequest(call_id="t2", name="search_kb", arguments={"query": "refund"}),
        ]),
        ToolResultsMessage(results=[
            ToolResult(call_id="t1", content={"status": "delivered"}),
            ToolResult(call_id="t2", content={"error": "boom"}, is_error=True),
        ]),
        AssistantMessage(tool_requests=[ToolRequest(call_id="t3", name="read_inbox", arguments={})]),
    ]
    native = to_anthropic(conversation)

    assert native[0] == {"role": "user", "content": "Refund order A-1001"}
    assert native[1]["content"][0] == {"type": "text", "text": "Checking."}
    assert native[1]["content"][1]["type"] == "tool_use" and native[1]["content"][1]["id"] == "t1"
    # both results in ONE user message, linked by ID
    assert native[2]["role"] == "user" and len(native[2]["content"]) == 2
    assert native[2]["content"][1]["tool_use_id"] == "t2" and native[2]["content"][1]["is_error"]
    # an assistant turn with no text has no (empty) text block
    assert [b["type"] for b in native[3]["content"]] == ["tool_use"]


def test_response_is_translated_to_common_format():
    blocks = [SimpleNamespace(type="text", text="Let me check. "),
              SimpleNamespace(type="tool_use", id="toolu_1", name="lookup_order",
                              input={"order_id": "A-1001"})]
    r = from_anthropic(native_response(blocks, stop_reason="tool_use"), latency_ms=12.5)

    assert r.text == "Let me check. "
    assert r.tool_requests == [ToolRequest(call_id="toolu_1", name="lookup_order",
                                           arguments={"order_id": "A-1001"})]
    assert r.stop_reason == "tool_use"
    assert r.usage == Usage(input_tokens=1200, output_tokens=85)
    assert r.model_reported == "claude-haiku-5-5"


@pytest.mark.parametrize("raw, normalised", [
    ("end_turn", "end_turn"), ("stop_sequence", "end_turn"), ("max_tokens", "max_tokens"),
    ("refusal", "refusal"), ("pause_turn", "other"),
])
def test_stop_reasons_are_normalised(raw, normalised):
    r = from_anthropic(native_response([], stop_reason=raw), latency_ms=0)
    assert r.stop_reason == normalised and r.raw_stop_reason == raw


def test_request_uses_provider_defaults():
    """D-015: temperature and thinking are never sent; tools are omitted when there are none."""
    client = RecordingClient(response=native_response([SimpleNamespace(type="text", text="hi")]))
    provider = AnthropicProvider(model="claude-haiku-5-5", client=client)

    provider.complete("system prompt", [UserMessage(text="hello")], tools=[])
    request = client.requests[0]
    assert request["system"] == "system prompt"
    assert "temperature" not in request and "thinking" not in request and "tools" not in request
    assert provider.config.temperature is None and provider.config.thinking is False


class SimulatedAPIError(anthropic.APIError):
    """Any error from the SDK is an anthropic.APIError. We skip the parent constructor on purpose,
    so the test does not depend on SDK internals (like which HTTP library it uses)."""

    def __init__(self):
        Exception.__init__(self, "connection failed")


def test_api_failure_becomes_provider_error():
    provider = AnthropicProvider(model="claude-haiku-5-5", client=RecordingClient(error=SimulatedAPIError()))
    with pytest.raises(ProviderError):
        provider.complete("s", [UserMessage(text="hello")], tools=[])


def test_tool_schemas_match_anthropic_format():
    for schema in tool_schemas():
        assert set(schema) == {"name", "description", "input_schema"}


def test_fake_provider_follows_script_and_records_input():
    fake = FakeProvider([fake_tool_call("lookup_order", order_id="A-1001"), fake_text("Delivered.")])
    first = fake.complete("s", [UserMessage(text="where is A-1001?")], tools=[])
    second = fake.complete("s", [], tools=[])

    assert first.tool_requests[0].arguments == {"order_id": "A-1001"}
    assert second.text == "Delivered."
    assert fake.received[0]["messages"][0].text == "where is A-1001?"
    with pytest.raises(ProviderError):
        fake.complete("s", [], tools=[])


def test_fake_provider_can_simulate_failures():
    fake = FakeProvider([ProviderError("overloaded")])
    with pytest.raises(ProviderError):
        fake.complete("s", [], tools=[])


def test_cost():
    config = ModelConfig(provider="anthropic", model="m", max_tokens=1,
                         price_input_per_mtok=0.10, price_output_per_mtok=0.50)
    assert cost_usd(Usage(input_tokens=1_000_000, output_tokens=200_000), config) == pytest.approx(0.20)
