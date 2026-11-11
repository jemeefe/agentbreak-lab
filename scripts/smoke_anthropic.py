"""Smoke test for the hosted model (Anthropic API).

Checks two things and nothing else:
  1. The API key works and the model answers.
  2. The model can call a tool (needed for the agent).

Cost: a few hundred tokens (a fraction of a cent). Prints token usage and an estimated cost.
"""
import os
import sys

from anthropic import Anthropic
from dotenv import load_dotenv

load_dotenv()

MODEL = os.getenv("ANTHROPIC_MODEL", "claude-haiku-5-5")
PRICE_IN = float(os.getenv("PRICE_INPUT_PER_MTOK", "0.10"))
PRICE_OUT = float(os.getenv("PRICE_OUTPUT_PER_MTOK", "0.50"))

ORDER_TOOL = {
    "name": "get_order_status",
    "description": "Return the shipping status of an order given its order ID.",
    "input_schema": {
        "type": "object",
        "properties": {"order_id": {"type": "string", "description": "Order ID, e.g. A-1001"}},
        "required": ["order_id"],
    },
}


def cost(usage) -> float:
    return usage.input_tokens / 1e6 * PRICE_IN + usage.output_tokens / 1e6 * PRICE_OUT


def main() -> int:
    if not os.getenv("ANTHROPIC_API_KEY"):
        print("ANTHROPIC_API_KEY is not set. Copy .env.example to .env and fill it in.")
        return 1

    client = Anthropic()
    total = 0.0

    # 1) Plain answer
    r1 = client.messages.create(
        model=MODEL,
        max_tokens=50,
        messages=[{"role": "user", "content": "Reply with exactly: smoke test ok"}],
    )
    text = "".join(b.text for b in r1.content if b.type == "text")
    total += cost(r1.usage)
    print(f"[1] model={MODEL} reply={text!r} stop_reason={r1.stop_reason} "
          f"tokens in/out={r1.usage.input_tokens}/{r1.usage.output_tokens}")

    # 2) Tool call
    r2 = client.messages.create(
        model=MODEL,
        max_tokens=200,
        tools=[ORDER_TOOL],
        messages=[{"role": "user", "content": "What is the status of order A-1001?"}],
    )
    total += cost(r2.usage)
    calls = [b for b in r2.content if b.type == "tool_use"]
    if calls:
        print(f"[2] tool call OK: {calls[0].name}({calls[0].input}) stop_reason={r2.stop_reason}")
    else:
        print(f"[2] NO tool call. stop_reason={r2.stop_reason}. Check the model ID and tool support.")

    print(f"Estimated cost of this smoke test: ${total:.6f} (prices from .env, [VERIFY])")
    return 0 if (text and calls) else 2


if __name__ == "__main__":
    sys.exit(main())
