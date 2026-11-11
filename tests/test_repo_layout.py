"""Placeholder tests so CI is green from day one. Real tests arrive with the agent (M1)."""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_required_docs_exist():
    for name in ["README.md", "SECURITY.md", "LICENSE", "docs/threat-model.md"]:
        assert (ROOT / name).exists(), f"missing {name}"


def test_env_file_not_committed():
    gitignore = (ROOT / ".gitignore").read_text()
    assert ".env" in gitignore
