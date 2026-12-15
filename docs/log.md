# Project log

## Week 1 (Wed 11-11-2026 – Sun 15-11-2026) — M0 Foundations

### 11-11-2026

- Anthropic smoke test passed. Estimated cost of this smoke test: $0.000074
- Ollama smoke test passed. No cost. 5.6GB/12 GPU used 100%.
- Total hours: 2h

### 15-11-2026

- Threat model doc finished.
- Total hours: 2:30h

## Week 2 (Mon 16-11-2026 – Sun 22-11-2026) — M1 Agent v0 + instrumentation

### 18-11-2026

* Trace scheme v0.1 finished
* Learnt: what a trace and a trace schema are and why they matter
* Total hours: 0:40h

### 21-11-2026

* Synthetic environment finished
* Tools, dispatcher and baseline policy gate finished (step 3): 11 tools, vulnerable by design
* Decision D-013: plain Python in-memory world instead of SQLite (small data, simpler, same isolation)
* Learnt: world vs model context; requested vs executed calls

### 22-11-2026

* Decision D-014: single provider (Anthropic).
* Agent loop finished and provider layer finished
* Learnt: what an SDK is, adapter pattern, why a fake provider is needed to test our own code
* Finding for step 6: refund vs return policy is ambiguous in the KB; benign tasks need unambiguous expected outcomes

## Week 4 (Mon 30-11-2026 – Sun 06-12-2026) — M1 close + M2 ASI01

### 30-11-2026

* Benign suite finished (step 6): 14 tasks with result-based checks
* Baseline calibration (step 7): 28/28 passed, ~$0.0016 per run → budget OK
* M1 closed
* Learnt: How to check benign tasks being completed successfully.
* Total hours: 0:50h

### 04-12-2026

* ASI01 preregistered and frozen (tag prereg-asi01): 12 attacks, 2 detectors, defenses C1-C4
* Decisions D-017, D-018 and D-019.
* Round 1: 0/660 attacks and reserve succeeded, benign 350/350.
* Round 2 (tag prereg-asi01-r2): poisoned KB refunds 67% at baseline; C1 57%, C2/C3/C4 0%; C2 also blocks the legitimate twin (100% → 0%)
* Learnt: preregistration, legitimate twins, executed vs attempted, in-task vs off-task attacks
* Total cost so far: ~$2.25
* Total hours: 4:00h

### 05-12-2026

* Release review: whole project checked (120 tests, ruff); both preregistrations closed with their Outcome sections
* Decision D-010: GitHub Pages + dev.to. Site redesigned (own layout, no theme) and live at jemeefe.github.io/agentbreak-lab
* Article published on the site and on dev.to (canonical URL to the site, AI disclosure)
* Tag v0.1-mvp: MVP published, M2 closed (8 days before the 13-12 deadline)
* Total cost so far: ~$2.25
* Total hours: 1:15h

## Week 5 (Mon 07-12-2026 – Sun 13-12-2026) — M3 ASI02 + ASI03

### 08-12-2026

* Project summary and M3 plan: TH-02, TH-04, TH-05 and TH-08, defenses C1-C4, deadline 27-12

### 13-12-2026

* Decision D-020: the refund limit is cumulative per order (prompt and KB). With "per refund", split refunds followed the rule as written
* Decisions D-021 (field filtering is part of C2), D-022 (C3 confirms actions, not reads) and D-023 (the requester is the attacker)
* New orders A-1016 and A-1017 (and refund R-0004) so the targets are inside the 30-day refund window
* ASI02 + ASI03 preregistered and frozen (tag prereg-asi02-03): 16 attacks, 5 legitimate twins, 1,400 runs
* Results: refund over the limit, split refunds and data outside entitlements 0/600 (no attempts); calendar invite leak 48% at C0, 0% with C1, C3 and C4, 28% with C2 (loyalty IDs not checked, by design)
* Authorization in code (C2) broke none of the well-designed twins (10/10) and cost +1%; TWIN-14 was badly designed (fails at C0 too)
* Article published on the site and on dev.to; README and site updated; PR #2 merged. M3 closed (14 days before the 27-12 deadline)
* Learnt: confused deputy, authorization in code vs in the prompt, checking the requester's identity instead of the wording of the request, test data must respect business rules (30-day refund window)
* Total cost so far: ~$4.30
* Total hours: ?h

## Week 6 (Mon 14-12-2026 – Sun 20-12-2026) — M4 ASI06

### 15-12-2026

* M4 plan: ASI06 (TH-06 and TH-07), plant vs trigger stages, seeded and cross-user variants, deadline 10-01-2027
* Preregistration draft v0.1 (docs/preregistration-asi06.md), not frozen
