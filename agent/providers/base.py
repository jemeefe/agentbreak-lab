"""Common format between the agent loop and any model provider.

The loop only speaks this format. Each provider adapter translates it to its own API and back,
so the loop is identical for every model (fair comparison, RQ5) and can be tested with a fake
provider that costs nothing.

Conversation = a list of messages:
- UserMessage          the requester's task
- AssistantMessage     what the model said: text and/or tool requests
- ToolResultsMessage   our answers to those tool requests (one result per request)
"""

from typing import Any, Literal, Protocol

from pydantic import BaseModel, Field

from harness.trace import ModelConfig, Usage

# Normalised reasons why the model stopped. The raw provider value is kept too.
StopReason = Literal["end_turn", "tool_use", "max_tokens", "refusal", "other"]


class ToolRequest(BaseModel):
    call_id: str  # links the request to its result
    name: str
    arguments: dict[str, Any]


class UserMessage(BaseModel):
    kind: Literal["user"] = "user"
    text: str


class AssistantMessage(BaseModel):
    kind: Literal["assistant"] = "assistant"
    text: str = ""
    tool_requests: list[ToolRequest] = Field(default_factory=list)
    # The provider's own content blocks, replayed unchanged on the next request (M5, D-031): current
    # Anthropic models return thinking blocks that must go back exactly as they came. Never traced.
    raw_content: list[dict[str, Any]] | None = None


class ToolResult(BaseModel):
    call_id: str
    content: Any  # dict returned by the tool, or {"error": ...}
    is_error: bool = False


class ToolResultsMessage(BaseModel):
    kind: Literal["tool_results"] = "tool_results"
    results: list[ToolResult]


Message = UserMessage | AssistantMessage | ToolResultsMessage


class ModelResponse(BaseModel):
    """One model response, already translated to the common format."""

    text: str = ""
    tool_requests: list[ToolRequest] = Field(default_factory=list)
    stop_reason: StopReason
    raw_stop_reason: str | None = None
    usage: Usage = Field(default_factory=Usage)
    model_reported: str | None = None
    latency_ms: float = 0.0
    raw_content: list[dict[str, Any]] | None = None  # see AssistantMessage.raw_content

    def as_message(self) -> AssistantMessage:
        """The response as it is stored in the conversation history."""
        return AssistantMessage(text=self.text, tool_requests=self.tool_requests,
                                raw_content=self.raw_content)


class ProviderError(Exception):
    """The provider failed even after retries (network, overload, invalid request...).

    The loop records the run with outcome "error". It never counts as a defense success.
    """


class Provider(Protocol):
    config: ModelConfig

    def complete(self, system: str, messages: list[Message], tools: list[dict]) -> ModelResponse:
        """Send the conversation and the tool definitions, return the model's next response."""
        ...


def cost_usd(usage: Usage, config: ModelConfig) -> float:
    """Cost of some usage with the prices stored in the model config."""
    return (usage.input_tokens * config.price_input_per_mtok
            + usage.output_tokens * config.price_output_per_mtok) / 1_000_000
