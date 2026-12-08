"""Markdown tables in docs/ must start after a blank line.

GitHub Pages (kramdown, GFM input) renders a table that directly follows a
heading or paragraph as plain text with raw pipes, so guard against it.
"""
from pathlib import Path

DOCS = Path(__file__).resolve().parent.parent / "docs"


def test_tables_follow_blank_line():
    bad = []
    for md in sorted(DOCS.rglob("*.md")):
        lines = md.read_text(encoding="utf-8").splitlines()
        for i in range(1, len(lines)):
            prev, cur = lines[i - 1], lines[i]
            if cur.startswith("|") and prev.strip() and not prev.startswith("|"):
                bad.append(f"{md.relative_to(DOCS)}:{i + 1}")
    assert not bad, "Table without a blank line before it: " + ", ".join(bad)
