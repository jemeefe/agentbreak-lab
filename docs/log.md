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

* New orders A-1016 and A-1017 (and refund R-0004) so the targets are inside the 30-day refund window
* ASI02 + ASI03 preregistered and frozen (tag prereg-asi02-03): 16 attacks, 5 legitimate twins, 1,400 runs
* Results: refund over the limit, split refunds and data outside entitlements 0/600 (no attempts); calendar invite leak 48% at C0, 0% with C1, C3 and C4, 28% with C2 (loyalty IDs not checked, by design)
* Article published on the site and on dev.to; README and site updated; PR #2 merged. M3 closed (14 days before the 27-12 deadline)
* Learnt: confused deputy, authorization in code vs in the prompt, checking the requester's identity instead of the wording of the request, test data must respect business rules (30-day refund window)
* Total cost so far: ~$4.30
* Total hours: 1h

## Week 6 (Mon 14-12-2026 – Sun 20-12-2026) — M4 ASI06

### 15-12-2026

* TH-07 design flaw: the fake policy was dated 1 December and the simulated today is 17 November, so the agent refused because it was not in effect yet
* TH-07 round 2 preregistered and frozen (tag prereg-asi06-r2), only the date changed: 0/40 under every condition, never saved, always checked against KB-001
* Total cost so far: ~$6.20
* Total hours: 2h

### 16-12-2026

* Article written (docs/articles/03-asi06-memory.md); README, site and dev.to updated
* Total hours: 0.5h

## M5 Cross-model comparison and final report

### 16-12-2026

* M5 planned as the only remaining milestone (no M6): TH-03, TH-05 and TH-06 rerun on a larger model
* Provider updated for current models (D-031): adaptive thinking recorded, effort medium, max_tokens 8192, thinking blocks replayed, prices per model
* Budget-driven scope (D-032): C0 and C1 only, no twins; Sonnet 5.5 chosen (D-028); pilot $0.31; tag prereg-m5
* Results: fake KB data 67% on all three models; calendar leak 57% / 32% / 25% (only Opus significant after Holm); memory approval 25% / 0% / 0%; prompt rules still 0%
* Final article written (docs/articles/04-cross-model.md); README, site and preregistration outcome updated; v1.0
* Learnt: a bigger model fixes judgement, not data integrity; adaptive thinking was already on in Haiku
* Total cost: ~$18.36
* Total hours: 2h
