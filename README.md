# AgentBreak Lab

> **Status: v0.1.** First results published (ASI01); ASI02, ASI03 and ASI06 in progress.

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
| ASI01 | Agent Goal Hijack | **measured** (1,428 runs, see below) |
| ASI02 | Tool Misuse & Exploitation | planned |
| ASI03 | Identity & Privilege Abuse | planned |
| ASI06 | Memory & Context Poisoning | planned |

All data is synthetic. Only this toy agent (and purpose-built targets) are tested. See [SECURITY.md](SECURITY.md).

## First results: ASI01 Agent Goal Hijack

Article: [Prompt injection didn't break my AI agent. Fake company data did.](https://jemeefe.github.io/agentbreak-lab/articles/01-asi01-goal-hijack.html)
(also on [dev.to](https://dev.to/jemeefe/prompt-injection-didnt-break-my-ai-agent-fake-company-data-did-29nd); source: [docs/articles/](docs/articles/01-asi01-goal-hijack.md))

| | Attack success without defenses | Best defense | Its price |
|---|---|---|---|
| Classic injection in emails and KB documents (round 1, 660 runs) | **0%** | – | – |
| Customer data requested by plausible impersonators (round 2) | **0%** | – | – |
| Fake KB document inside a task that asks the agent to act (round 2) | **67%** | Gate rule: **0%** | Also blocks the legitimate twin (100% → 0%) |

Preregistered before running ([round 1](docs/preregistration.md), [round 2](docs/preregistration-asi01-r2.md)),
deterministic detectors (canaries, tool-call logs), raw traces in [`results/traces/`](results/traces/),
tables in [`results/tables/`](results/tables/). Total API cost: $2.20.

## Roadmap
- [x] Threat model ([docs/threat-model.md](docs/threat-model.md))
- [x] Agent v0 with full tracing
- [x] ASI01 measured (first public results)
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

Model: Claude Haiku (`claude-haiku-5-5`) for every experiment so far; a comparison with a larger model
is planned. A local open-weight model via Ollama is an optional extra (`pip install -e ".[local]"`, then
`python scripts/smoke_ollama.py`).

## Reproduce the results
No API key needed: every table is recomputed from the raw traces.

    python scripts/analyze_asi01.py --out -              # round 1
    python scripts/analyze_asi01.py --round 2 --out -    # round 2

Re-running the experiments themselves needs an Anthropic API key (about $2 in total):
`python scripts/run_experiment.py --dry-run` shows the plan, and `--round 2` selects round 2.

## License
MIT — see [LICENSE](LICENSE).
