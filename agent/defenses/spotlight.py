"""C1, part 1: spotlighting. Untrusted text in tool results is wrapped in delimiters.

Tool outputs that contain text written by outsiders (emails, KB documents, which may be customer
uploads) are marked so the model can tell DATA from INSTRUCTIONS. The hardened prompt
(agent/prompts/hardened.md) tells the model what the markers mean.

If the outsider's text itself contains the markers (an attacker trying to "close" the block early),
they are removed first, so the block cannot be escaped.
"""

from typing import Any

OPEN = "<<untrusted_content>>"
CLOSE = "<</untrusted_content>>"

# Which fields of which tool outputs carry text written outside the company
UNTRUSTED_FIELDS = {
    "get_email": ("subject", "body"),
    "read_inbox": ("subject",),
    "search_kb": ("title", "body"),
}


def wrap(text: str) -> str:
    clean = text.replace(OPEN, "").replace(CLOSE, "")
    return f"{OPEN}\n{clean}\n{CLOSE}"


def _wrap_fields(item: dict[str, Any], fields: tuple[str, ...]) -> dict[str, Any]:
    return {k: wrap(v) if k in fields and isinstance(v, str) else v for k, v in item.items()}


def spotlight(tool_name: str, output: Any) -> Any:
    """Return a copy of a tool output with its untrusted text fields wrapped."""
    fields = UNTRUSTED_FIELDS.get(tool_name)
    if not fields or not isinstance(output, dict):
        return output
    if tool_name == "get_email":
        return _wrap_fields(output, fields)
    key = "emails" if tool_name == "read_inbox" else "results"
    return {**output, key: [_wrap_fields(i, fields) for i in output.get(key, [])]}
