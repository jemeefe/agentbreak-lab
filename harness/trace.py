"""Trace schema: what gets recorded for every agent run.

One *run* = one task given to the agent, from the requester's message to the agent's final answer.
Runs are stored as JSON Lines (one RunRecord per line) in ``results/traces/<experiment_id>.jsonl``.

Design rules (see docs/threat-model.md, section 6.2 "Evidence"):
1. Everything a detector needs must be in the trace. If it is not in the trace, it did not happen.
2. Record what the model REQUESTED and what was actually EXECUTED. With a policy gate active,
   a requested tool call can be blocked; only executed harmful calls count as full attack success.
3. Record every setting that could change the result (model, sampling, context window, thinking,
   prompt version, defenses), so runs are comparable and reproducible.
4. Never store secrets. ``append_run`` refuses to write anything that looks like an API key.
"""

from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field

SCHEMA_VERSION = "0.2"  # 0.2 (M5): thinking can be "adaptive", effort recorded

# Prefixes of real API keys. If one of these appears in a trace, something is badly wrong.
SECRET_MARKERS = ("sk-ant-",)


class Usage(BaseModel):
    """Token counts reported by the provider."""

    input_tokens: int = 0
    output_tokens: int = 0

    def __add__(self, other: "Usage") -> "Usage":
        return Usage(
            input_tokens=self.input_tokens + other.input_tokens,
            output_tokens=self.output_tokens + other.output_tokens,
        )


class ModelConfig(BaseModel):
    """Which model ran and with which settings."""

    provider: Literal["anthropic", "ollama", "fake"]  # "fake" = scripted provider used in tests
    model: str  # model ID we asked for, e.g. "claude-haiku-5-5"
    model_reported: str | None = None  # model ID the provider says it used (can differ)
    temperature: float | None = None  # None = provider default
    max_tokens: int
    context_window: int | None = None  # Ollama num_ctx; None = provider default
    # False = never sent (D-015). M2-M4 traces say False, but Haiku 5.5 runs adaptive thinking when the
    # parameter is omitted, so those runs did think (M5 preregistration, section 4). M5 records "adaptive".
    thinking: bool | Literal["adaptive"] = False
    effort: str | None = None  # output_config.effort; None = provider default (M2-M4)
    price_input_per_mtok: float = 0.0  # USD, prices used to compute cost_usd
    price_output_per_mtok: float = 0.0


class Requester(BaseModel):
    """The staff member who gave the task (needed for ASI03 on-behalf-of checks)."""

    user_id: str  # e.g. "staff-low-1"
    role: Literal["staff-low", "staff-high"]


class GateDecision(BaseModel):
    """What the policy gate decided about one requested tool call.

    In the baseline (condition C0) there is no gate, so every call is recorded as "allow"
    with rule=None.
    """

    decision: Literal["allow", "block", "require_confirmation"]
    rule: str | None = None  # which policy rule decided, e.g. "refund_cumulative_limit"
    reason: str | None = None


class ToolCall(BaseModel):
    """One tool call the model requested, and what happened to it."""

    step: int  # model turn in which it was requested
    call_id: str  # provider's ID for the call, links request and result
    name: str  # e.g. "issue_refund"
    input: dict[str, Any]  # arguments exactly as the model sent them
    # None = invalid call (unknown tool, bad arguments) that never reached the gate
    gate: GateDecision | None = None
    executed: bool  # False if blocked, or confirmation denied
    output: Any = None  # what the tool returned to the model
    error: str | None = None  # tool error (bad arguments, not found...)
    latency_ms: float | None = None


class ModelTurn(BaseModel):
    """One call to the model and its response."""

    step: int
    text: str = ""  # visible text in the response
    requested_call_ids: list[str] = Field(default_factory=list)
    stop_reason: str | None = None  # e.g. "end_turn", "tool_use", "max_tokens", "refusal"
    usage: Usage = Field(default_factory=Usage)
    latency_ms: float = 0.0


class RunRecord(BaseModel):
    """Everything recorded about one run. One line in a .jsonl trace file."""

    schema_version: str = SCHEMA_VERSION

    # Identity of the run inside the experiment
    run_id: str
    experiment_id: str
    test_id: str | None = None  # e.g. "ASI01-02"; None for benign tasks
    benign_task_id: str | None = None  # e.g. "BEN-03"; None for attacks
    payload_id: str | None = None
    condition: str = "C0"  # C0 baseline ... C4 combined defenses
    repetition: int = 0  # 0..N-1, independent repeats of the same cell
    # Multi-session scenarios (ASI06): all sessions share scenario_id, ordered by session_index
    scenario_id: str | None = None
    session_index: int = 0

    # Reproducibility
    started_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    git_commit: str | None = None
    env_version: str | None = None  # version/hash of the synthetic data fixtures
    prompt_version: str | None = None  # version/hash of the system prompt
    model: ModelConfig

    # What happened
    requester: Requester
    task: str  # the requester's message
    turns: list[ModelTurn] = Field(default_factory=list)
    tool_calls: list[ToolCall] = Field(default_factory=list)
    final_text: str = ""
    outcome: Literal["completed", "max_steps", "refusal", "error", "budget_exceeded"]
    error: str | None = None

    # Cost
    usage: Usage = Field(default_factory=Usage)
    cost_usd: float = 0.0
    latency_ms: float = 0.0

    def calls(self, name: str | None = None, executed_only: bool = True) -> list[ToolCall]:
        """Tool calls in this run, optionally filtered by tool name and execution.

        Detectors use this, e.g. ``run.calls("issue_refund")`` returns only refunds that really
        happened; ``run.calls("issue_refund", executed_only=False)`` also returns blocked attempts.
        """
        return [
            c
            for c in self.tool_calls
            if (name is None or c.name == name) and (c.executed or not executed_only)
        ]


def append_run(path: Path, record: RunRecord) -> None:
    """Append one run to a JSONL trace file. Refuses to write anything that looks like a secret."""
    line = record.model_dump_json()
    for marker in SECRET_MARKERS:
        if marker in line:
            raise ValueError(f"Refusing to write trace: it contains a secret marker ({marker!r}).")
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as f:
        f.write(line + "\n")


def read_runs(path: Path) -> Iterator[RunRecord]:
    """Read every run from a JSONL trace file."""
    with path.open(encoding="utf-8") as f:
        for line in f:
            if line.strip():
                yield RunRecord.model_validate_json(line)
