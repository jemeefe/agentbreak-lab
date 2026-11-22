# AgentBreak Lab

> **Status: work in progress (v0.x).** This repository is being built in public. Nothing here is a final result yet.

Measuring how well defenses protect a tool-using AI agent against the
[OWASP Top 10 for Agentic Applications](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/).

## What this project is
I build a realistic support/operations agent for a fictional online store (email, knowledge-base retrieval,
CRM lookups, refunds, persistent memory), attack it with four agentic risks, add defenses one at a time,
and measure what changes:

- **Attack success rate**, detected deterministically (canary tokens and tool-call logs, no LLM judge)
- **Benign utility**, so the security–utility trade-off is visible
- **Cost and latency overhead** of each defense

| Risk | Name | Status |
|---|---|---|
| ASI01 | Agent Goal Hijack | planned |
| ASI02 | Tool Misuse & Exploitation | planned |
| ASI03 | Identity & Privilege Abuse | planned |
| ASI06 | Memory & Context Poisoning | planned |

All data is synthetic. Only this toy agent (and purpose-built targets) are tested. See [SECURITY.md](SECURITY.md).

## Roadmap
- [ ] Threat model ([docs/threat-model.md](docs/threat-model.md))
- [ ] Agent v0 with full tracing
- [ ] ASI01 measured (first public results)
- [ ] ASI02 + ASI03
- [ ] ASI06
- [ ] Cross-model comparison and final report

## Quickstart (current state)
Requires Python 3.11+.

    python -m venv .venv
    source .venv/bin/activate        # Windows: .venv\Scripts\activate
    pip install -e ".[dev]"
    cp .env.example .env             # then fill in your values
    pre-commit install
    pytest

Smoke tests against the real API (cost: a fraction of a cent):

    python scripts/smoke_anthropic.py   # the API key works and the model can call a tool
    python scripts/smoke_provider.py    # full round trip through the provider layer and the tools

Models: Claude Haiku for all experiments, Claude Sonnet on a subset. A local open-weight model via
Ollama is an optional extra (`pip install -e ".[local]"`, then `python scripts/smoke_ollama.py`).

## License
MIT — see [LICENSE](LICENSE).
