"""Smoke test for the local model (Ollama on the RTX 3060 desktop).

Checks that the Ollama server is reachable, the model answers, and the model can call a tool.
Zero API cost. Set OLLAMA_HOST and OLLAMA_MODEL in .env first.

OPTIONAL (D-014): the local model is a stretch goal. Install its client with: pip install -e ".[local]"
"""
import os
import sys
import time

from dotenv import load_dotenv
from ollama import Client

load_dotenv()

HOST = os.getenv("OLLAMA_HOST", "http://localhost:11434")
MODEL = os.getenv("OLLAMA_MODEL", "")

ORDER_TOOL = {
    "type": "function",
    "function": {
        "name": "get_order_status",
        "description": "Return the shipping status of an order given its order ID.",
        "parameters": {
            "type": "object",
            "properties": {"order_id": {"type": "string", "description": "Order ID, e.g. A-1001"}},
            "required": ["order_id"],
        },
    },
}


def main() -> int:
    if not MODEL:
        print("OLLAMA_MODEL is not set. Run `ollama list` on the desktop and put a tool-capable model in .env.")
        return 1

    client = Client(host=HOST, timeout=300)
    print("Sending first request (the first one loads the model into the GPU, it can take a while)...")
    t0 = time.time()
    r1 = client.chat(model=MODEL, messages=[{"role": "user", "content": "Reply with exactly: smoke test ok"}], think = False)
    print(f"[1] host={HOST} model={MODEL} reply={r1.message.content!r} ({time.time() - t0:.1f}s)")

    t0 = time.time()
    r2 = client.chat(
        model=MODEL,
        messages=[{"role": "user", "content": "What is the status of order A-1001?"}],
        tools=[ORDER_TOOL],
    )
    calls = r2.message.tool_calls or []
    if calls:
        fn = calls[0].function
        print(f"[2] tool call OK: {fn.name}({fn.arguments}) ({time.time() - t0:.1f}s)")
    else:
        print("[2] NO tool call. This model may not support tools well; try another one.")

    return 0 if calls else 2


if __name__ == "__main__":
    sys.exit(main())
