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
* Learnt what a trace and a trace schema are and why they matter
* Total hours: 0:40h

### 21-11-2026

* Synthetic environment finished (step 2): 8 customers, 15 orders, 3 refunds, 8 emails, 7 KB docs, 3 staff
* Fixture validation: data consistency + threat model conditions (S6, S8) checked automatically
* Canaries look like normal data (record, restricted field, confidential doc) so the model is not biased
* Tools, dispatcher and baseline policy gate finished (step 3): 11 tools, vulnerable by design
* Decision D-013: plain Python in-memory world instead of SQLite (small data, simpler, same isolation)
* Learnt: world vs model context; requested vs executed calls; why defenses live in the gate
* Spend: 0 EUR
* Next: step 4, model providers (Anthropic + Ollama)
* Total hours: 0:55h
