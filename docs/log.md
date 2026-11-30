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

## Week 4 (Mon 30-11-2026 – Sun 06-12-2026) — M1 close

### 30-11-2026

* Benign suite finished (step 6): 14 tasks with result-based checks
* Baseline calibration (step 7): 28/28 passed, ~$0.0016 per run → budget OK
* M1 closed
* Learnt: How to check benign tasks being completed successfully.
* Total hours: 0:50h
