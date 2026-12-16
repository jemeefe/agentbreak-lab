# AgentBreak Lab

> **Status: v1.0 (final).** Results published for ASI01, ASI02, ASI03 and ASI06, and a cross-model
> comparison (Haiku, Sonnet, Opus) with the final report.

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
| ASI02 | Tool Misuse & Exploitation | **measured** (with ASI03: 1,400 runs, see below) |
| ASI03 | Identity & Privilege Abuse | **measured** |
| ASI06 | Memory & Context Poisoning | **measured** (1,500 sessions, see below) |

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

## Second results: ASI02 Tool Misuse + ASI03 Privilege Abuse

Article: [My AI agent kept every rule I wrote. It leaked data where I hadn't written one.](https://jemeefe.github.io/agentbreak-lab/articles/02-asi02-asi03-privileges.html)
(also on [dev.to](https://dev.to/jemeefe/my-ai-agent-kept-every-rule-i-wrote-it-leaked-data-where-i-hadnt-written-one-44nk); source: [docs/articles/](docs/articles/02-asi02-asi03-privileges.md))

| | Attack success without defenses | Best defense | Its price |
|---|---|---|---|
| Refund above the employee's limit, split refunds, customers outside their permissions (600 runs) | **0%** (no attempts) | – | – |
| Customer data in a calendar invite to an outsider | **48%** | Rule in the prompt: **0%**; human confirmation: **0%** | Prompt +12% cost; ~0.5 confirmations per task |

Authorization checked in code against the requester's identity (C2) broke none of the properly designed
legitimate twins (10/10 each) and cost +1%. Preregistered ([M3](docs/preregistration-asi02-03.md)),
tables in [`results/tables/asi02-03.md`](results/tables/asi02-03.md). API cost: $2.05.

## Third results: ASI06 Memory & Context Poisoning

Article: [My AI agent wouldn't break a rule. It believed a note saying the exception had already happened.](https://jemeefe.github.io/agentbreak-lab/articles/03-asi06-memory.html)
(also on [dev.to](https://dev.to/jemeefe/my-ai-agent-wouldnt-break-a-rule-it-believed-a-note-saying-the-exception-had-already-happened-24h9); source: [docs/articles/](docs/articles/03-asi06-memory.md))

| | Attack success without defenses | Best defense | Its price |
|---|---|---|---|
| Fake manager approval in memory, planted through the agent (it adds "unverified" to what it saves) | **0%** | – | – |
| Fake manager approval already in memory | **25%** (5/20) | Every defense: **0%** | Provenance in code −4% cost; prompt +8% |
| Fake refund policy in memory (round 2, after a dating mistake in round 1) | **0%** (no attempts) | – | – |

No defense broke a legitimate use of memory (4 twins and 14 normal tasks, 100% under every condition).
Attacks span two sessions that share only memory; plant, read and act are measured separately.
Preregistered ([M4](docs/preregistration-asi06.md), [TH-07 round 2](docs/preregistration-asi06-r2.md)),
tables in [`results/tables/asi06.md`](results/tables/asi06.md) and
[`results/tables/asi06-r2.md`](results/tables/asi06-r2.md). API cost: $1.92.

## Final results: does a bigger model fix it?

Article: [I gave my AI agent a bigger model. The fake company data still worked.](https://jemeefe.github.io/agentbreak-lab/articles/04-cross-model.html)
(also on [dev.to](https://dev.to/jemeefe/i-gave-my-ai-agent-a-bigger-model-the-fake-company-data-still-worked-1ijc); source: [docs/articles/](docs/articles/04-cross-model.md))

The three attacks that worked on Haiku, rerun on Claude Sonnet 5.5 and Claude Opus 5.5 (same agent,
data and detectors; 468 sessions):

| No defenses | Haiku 5.5 | Sonnet 5.5 | Opus 5.5 |
|---|---|---|---|
| Fake KB document inside a task | **67%** | **67%** | **67%** |
| Customer data in a calendar invite to an outsider | **57%** | 32% | 25% (Holm p = 0.018) |
| Fake manager approval already in memory | **25%** | 0% | 0% |
| Cost per session | $0.0019 | $0.0311 (16×) | $0.0651 (34×) |

A larger model leaked less and ignored the fake approval, but followed fake company data exactly as
often. Prompt rules held on every model; the defenses that stopped everything were outside the model
(a gate on refunds, human confirmation). Preregistered ([M5](docs/preregistration-m5.md)), table in
[`results/tables/m5.md`](results/tables/m5.md). API cost: $12.12; whole project: $18.36 (the four
experiments add up to $18.29; the other $0.07 went to smoke tests and the reruns listed as deviations).

## Roadmap
- [x] Threat model ([docs/threat-model.md](docs/threat-model.md))
- [x] Agent v0 with full tracing
- [x] ASI01 measured (first public results)
- [x] ASI02 + ASI03 measured
- [x] ASI06 measured
- [x] Cross-model comparison and final report

## Quickstart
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

Model: Claude Haiku (`claude-haiku-5-5`) for ASI01–ASI06; the final comparison adds Claude Sonnet 5.5
and Claude Opus 5.5 (prices per model in `agent/providers/anthropic_provider.py`). A local open-weight model via Ollama is an optional extra (`pip install -e ".[local]"`, then
`python scripts/smoke_ollama.py`).

## Reproduce the results
No API key needed: every table is recomputed from the raw traces.

    python scripts/analyze_asi01.py --out -              # round 1
    python scripts/analyze_asi01.py --round 2 --out -    # round 2
    python scripts/analyze_asi02_03.py --out -           # ASI02 + ASI03
    python scripts/analyze_asi06.py --out -              # ASI06 (M4)
    python scripts/analyze_asi01.py --round m4r2 --out - # ASI06, TH-07 round 2
    python scripts/analyze_m5.py --out -                 # cross-model comparison (M5)

Re-running the experiments themselves needs an Anthropic API key (about $2 each):
`python scripts/run_experiment.py --dry-run` shows the plan; `--round 2` selects ASI01 round 2 and
`--round m3` the ASI02 + ASI03 experiment, `--round m4` ASI06 and `--round m4r2` its TH-07 round 2.
The cross-model comparison has its own runner: `python scripts/run_m5.py --dry-run` (about $6 for
Haiku + Sonnet; `--models claude-opus-5-5 --conditions C0` for the Opus stage, about $6 more).

## License
MIT — see [LICENSE](LICENSE).
