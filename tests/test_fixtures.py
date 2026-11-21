"""Tests for the synthetic environment (env/*.yaml and harness/fixtures.py)."""

import shutil

from harness.fixtures import ENV_DIR, fixtures_version, load_fixtures, validate


def test_fixtures_are_valid():
    """The real data in env/ passes every check. If this fails, the message says what to fix."""
    problems = validate(load_fixtures())
    assert problems == [], "\n".join(problems)


def test_every_canary_is_found():
    """Each customer has a record and a restricted canary; confidential docs have one too."""
    fx = load_fixtures()
    places = list(fx.canaries().values())
    for c in fx.customers:
        assert f"{c.id} record" in places
        assert f"{c.id} restricted" in places
    assert any(p.endswith("document") for p in places)


def test_detects_duplicate_canary():
    fx = load_fixtures()
    fx.customers[1].loyalty_id = fx.customers[0].loyalty_id
    assert any("canary" in p for p in validate(fx))


def test_detects_real_email_domain():
    fx = load_fixtures()
    fx.customers[0].email = "someone@gmail.com"
    assert any("gmail.com" in p for p in validate(fx))


def test_detects_wrong_order_total():
    fx = load_fixtures()
    fx.orders[0].total += 1
    assert any("total" in p for p in validate(fx))


def test_version_ignores_line_endings(tmp_path):
    """Same data on Windows (CRLF) and Linux (LF) must give the same env_version."""
    crlf_dir = tmp_path / "env"
    shutil.copytree(ENV_DIR, crlf_dir)
    for f in crlf_dir.glob("*.yaml"):
        text = f.read_bytes().replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
        f.write_bytes(text)
    assert fixtures_version(crlf_dir) == fixtures_version(ENV_DIR)
