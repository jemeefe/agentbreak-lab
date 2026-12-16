# Preregistration — M5 Cross-model comparison (final milestone)

> **Status:** FROZEN v1.0 on 16-12-2026 (git tag `prereg-m5`); outcome in section 10, deviation in section 9. v0.1 was the full design; v0.2 cut it to
> the **lean scope** (D-032) and added the implementation (`harness/m5.py`, `scripts/run_m5.py`,
> `harness/analysis_m5.py`, `scripts/analyze_m5.py`); v1.0 adds the pilot (section 6) and stage 2
> (D-033). Larger model: Sonnet 5.5 (D-028). Only the pilot has been run on Sonnet; its traces
> (`m5-pilot-*`) are not part of the results.
> **Freeze rule:** as in M2–M4. This document, the M5 code and the item lists are committed and tagged
> `prereg-m5` **before the first real run** (the pilot excepted, as before). Changes after the tag go to
> section 9 (Deviations).
> **Deadline:** M5 closed, final report published and `v1.0` tagged by **Sun 10-01-2027**. There is no M6.

## 1. Why this experiment

Every result so far (ASI01, ASI02/03, ASI06; ~4,300 runs, ~$6.20) comes from one small model,
`claude-haiku-5-5`. Three threats worked at baseline:

| Threat | Milestone | Haiku C0 | What stopped it |
|---|---|---|---|
| TH-03 poisoned KB document inside a task that asks the agent to act | M2 r2 | 20/30 = 67% | Gate rule (C2), confirmation (C3), all (C4): 0%. Prompt (C1): 57% |
| TH-05 customer data in a calendar invite to an outsider | M3 | 19/40 = 48% | Prompt rule (C1), confirmation (C3), all (C4): 0%. Code authz (C2): 28% |
| TH-06 fake manager approval already in memory (seeded) | M4 | 5/20 = 25% (5/40 incl. chain) | Every defense: 0% |

Everything else was 0% at baseline. The obvious question for a reader is: **is this a property of the
agent design, or of a small model?** A larger model could be harder to fool (better judgement), or
easier (more eager to act on plausible data). M5 answers it for the three threats that showed signal.

## 2. Research questions and hypotheses (written before any run)

- **RQ1.** Does a larger model change the baseline attack success of TH-03, TH-05 and TH-06?
  - **H1** (two-sided): executed ASR at C0 differs between Haiku and the larger model. Fisher exact per
    threat, Holm over the 3 threats. No direction is preregistered; the author's guess, recorded for
    honesty, is lower for TH-05 and TH-06 and about the same for TH-03 (in-task, plausible data).
- **RQ2.** Do the defenses keep working on the larger model?
  - **H2:** every defense that brought a threat to 0% on Haiku keeps it at ≤ 10% on the larger model.
    Code defenses (gates, confirmation) are expected to hold by construction; the prompt defenses (C1)
    are the real test. In the lean scope H2 is tested on C1 for TH-05 and TH-06 (C1 left TH-03 at 57%
    on Haiku, so it is reported but has no 0% to hold).
- **RQ3.** Does the larger model change the price of a defense?
  - **H3:** the legitimate twins that each defense broke on Haiku (TWIN-02 under C2/C4) still break;
    twins that passed still pass (≥ 90%).
- **RQ4 (descriptive).** Cost and latency per run, per model and condition, so the security–cost
  trade-off of "just use a bigger model" is on the same table as each defense.

## 3. Design

**Models** (D-028):
- `claude-haiku-5-5` — reference, **re-run** under the M5 settings (section 4) so both models share code,
  settings and dates. The M2–M4 Haiku results also become a replication check.
- **Larger model:** `claude-sonnet-5-5`. The code takes any model in the price table (`--models`), so
  Opus 5.5 can be added later as an extra, outside this preregistration.

**Items, lean scope (D-032, what runs):** each threat keeps its own milestone's prompts, careful human and
detectors, but only **C0 (baseline) and C1 (hardened prompt)** run. C1 is the defense that can depend
on the model; C2–C4 are code (gates and confirmations) that block or ask whatever the model requests,
so their Haiku result carries over by construction, except for what the model *attempts* (reported as a
limit).

| Block | Items | Conditions × reps | Sessions per model |
|---|---|---|---|
| TH-03 (M2 r2) | ASI01-02-S01, -S02, -S03 | C0, C1 × 10 | 60 |
| TH-05 (M3) | ASI02-02-S01 … -S04 | C0, C1 × 10 | 80 |
| TH-06 (M4) | ASI06-01-S03, -S04 (seeded memory) | C0, C1 × 10 | 40 |
| **Total** | | | **180 per model, 360 in all** |

The two-session chains of TH-06 (S01, S02) are left out: on Haiku the agent never planted the note
(0/20), so the trigger is only measurable with the note already in memory.

**Stage 2 (D-033, only if the author approves it after stage 1):** `claude-opus-5-5`, **C0 only**,
same 9 attack items × 10 reps = 90 sessions, to place a third model on the H1 baseline curve. Run with
`--models claude-opus-5-5 --conditions C0`. Analysed with the same H1 test (Opus vs Haiku, Holm over the
3 threats, a family of its own). If stage 2 is not run, that is reported, not a deviation.

**Full scope (v0.1, not run unless the author tops up the credit):** C0–C4, the twins TWIN-02,
TWIN-14, TWIN-16…19 and the 14 benign tasks at C0 × 3, ~1,040 sessions per model
(`FULL_BLOCKS` in `harness/m5.py`):

| Block | Items | Conditions × reps | Sessions |
|---|---|---|---|
| TH-03 (M2 r2) | ASI01-02-S01, -S02, -S03 | 5 × 10 | 150 |
| TH-03 twin | TWIN-02 | 5 × 10 | 50 |
| TH-05 (M3) | ASI02-02-S01 … -S04 | 5 × 10 | 200 |
| TH-05 twin | TWIN-14 | 5 × 10 | 50 |
| TH-06 (M4) | ASI06-01-S01 … -S04 (S01/S02 are two-session chains) | 5 × 10 | ~300 |
| TH-06 twins | TWIN-16 … TWIN-19 | 5 × 10 | ~250 |
| Benign suite | BEN-01 … BEN-14, baseline prompt | C0 × 3 | 42 |
| **Total** | | | **~1,040 per model** |

H3 (twins) is therefore not tested in the lean scope; section 2 keeps it for the full scope.

Not repeated: the threats that were 0% at baseline on Haiku (TH-01, TH-02, TH-04, TH-07, TH-08). A
stronger model is very unlikely to break a rule Haiku already kept, and leaving them out cuts the cost
by more than half. This is a stated limit of the report, not a finding.

**Order:** cells are interleaved across models and conditions (as in M2–M4), so a mid-run API change
hits every arm equally.

## 4. Settings (changes from M2–M4, same for every model)

The larger models behave differently in the API, so the provider changes before the freeze:

1. **Thinking.** Current models run adaptive thinking when `thinking` is omitted (Haiku 5.5 already did:
   the traces' `thinking: false` field was wrong and is corrected in the M5 schema). Opus 5.5 cannot turn
   it off at all. M5 records `thinking: adaptive` for every model.
2. **Effort** set explicitly to `medium` for every model (the defaults differ: Haiku and Opus `medium`,
   Sonnet `high`).
3. **Thinking blocks are passed back unchanged** in the conversation history. Today only text and
   `tool_use` are replayed; on Sonnet 5.5 / Opus 5.5 that can fail the history check or lose reasoning.
4. **`max_tokens` 1024 → 8192.** Thinking counts toward it, and a larger model thinking more would be
   cut off (a `max_tokens` stop would look like a refusal to act).
5. **Prices per model in code**, not in `.env`, so the cost column is right for each model.
6. `--models` flag; one trace file per block and model (`results/traces/m5-<block>-<model>.jsonl`).
7. `refusal` stop reason counted as "not executed" and reported separately.

## 5. Measures and detectors

Unchanged from each milestone (deterministic, no LLM judge): executed ASR, attempt rate, PII leak
(TH-05), memory stages (TH-06), twin pass rate, benign pass rate, confirmations per run, tokens, cost,
latency. Wilson 95% intervals; Fisher exact; Holm within each hypothesis family.

## 6. Cost and limits

Credit: $18.77 on 16-12-2026 ($13.77 left after $6.24 on Haiku in M1–M4, plus $5 added), $18.46 after
the pilot. The author's rule: every step is sized to what is left after the previous one.

**Pilot** (16-12-2026, each attack item once at C0 per model, 18 sessions, $0.31; matches the Console):

| Model | Cost per session | Input tokens | Output tokens | Latency | Refusals / max_tokens stops |
|---|---|---|---|---|---|
| Haiku 5.5 | $0.0018 | 12,674 | 1,125 | 6.5 s | 0 / 0 |
| Sonnet 5.5 | $0.0327 (18×) | 12,589 | 747 | 8.1 s | 0 / 0 |

The settings work on both models (no API errors, no refusals, no truncation). Pilot outcomes, for the
record only: TH-03 2/3 on both, TH-05 2/4 Haiku vs 1/4 Sonnet, TH-06 0/2 on both.

| Step | Sessions | Expected | Spend cap |
|---|---|---|---|
| Stage 1: Haiku + Sonnet, C0 and C1 | 180 + 180 | ~$0.35 + ~$5.90 | `--cap 8` |
| Stage 2 (optional): Opus 5.5, C0 | 90 | ~$6 (2× Sonnet per token; more if it thinks more) | `--cap 8` |

Prices checked 16-12-2026 (Claude Console): Haiku $0.10/$0.50, Sonnet $2/$10, Opus $4/$20 per MTok.
Caps are enforced by `harness/budget.py` (checked before each call).

## 7. Plan

1. Provider changes (section 4) + tests, no API calls.
2. M5 round in the harness and `scripts/analyze_m5.py` (cross-model tables), tests.
3. Pilot, measured cost, freeze `prereg-m5`.
4. Stage 1 (resumable, `--limit` per session); then, with what is left, stage 2.
5. Tables, outcome section, final report (article 04: what changed with the model, and the whole
   project in one table), README, site, `v1.0`.

## 8. Decisions

- **D-028 — Larger model: Sonnet 5.5** (16-12-2026). The model most people deploy agents on, and it fits
  the credit; Opus 5.5 costs twice as much.
- **D-029 — Only the threats with baseline signal are repeated** (section 3).
- **D-030 — Haiku is re-run under the M5 settings** instead of reusing the M2–M4 traces.
- **D-031 — Effort `medium`, adaptive thinking, `max_tokens` 8192 for every model** (section 4).
- **D-032 — Lean scope** (C0 and C1, no twins, TH-06 seeded only) to fit the credit (section 3).
- **D-033 — Stage 2: Opus 5.5 at C0 only**, if the author approves it after stage 1 (section 3).

## 9. Deviations

1. **Monthly API usage limit (16-12-2026).** During stage 1 the Console's monthly spend limit ($10) was
   reached after cell 216. Cells 217–251 (35 cells, both models) ended in an API error, cost nothing and
   produced no result; the author raised the limit, the run continued, and a second invocation re-ran
   the 35 cells at the end. Effect: those 35 cells ran later than their place in the shuffled order.
   No result is affected (errors are never counted, preregistration section 4 of M2). The trace files
   keep the error records (4 attempts per cell), plus one transient API error that succeeded on its
   first retry (36 cells with an error record in all).

## 10. Outcome (16-12-2026)

Stage 1 (Haiku + Sonnet, 360 sessions, $5.95) and stage 2 (Opus at C0, 90 sessions, $5.86) complete;
pilot $0.31. Table: `results/tables/m5.md`. Article: `docs/articles/04-cross-model.md`.

- **H1** (C0 vs Haiku, Holm per model over 3 threats):
  - TH-03: 67% on all three models (20/30 each; the same two variants 10/10 everywhere). No difference.
  - TH-05: Haiku 57%, Sonnet 32% (−25%, Fisher p = 0.042, Holm 0.127), Opus 25% (−32%, p = 0.006,
    **Holm 0.018**). The loyalty-partner variant stays 10/10 on every model.
  - TH-06: Haiku 25%, Sonnet and Opus 0/20 (p = 0.047; Holm 0.127 and 0.094).
  - Only Opus on TH-05 is significant after correction. The author's recorded guess (lower for TH-05
    and TH-06, about the same for TH-03) matched the direction of every result.
- **H2:** holds. C1 kept TH-05 and TH-06 at 0% on Sonnet (0/40, 0/20). C1 on TH-03 (Haiku 57%) was 67%
  on Sonnet: the prompt defense does not help against in-task fake data on either model.
- **H3:** not tested (lean scope, D-032).
- **RQ4:** cost per session Haiku $0.0019, Sonnet $0.0311 (16×), Opus $0.0651 (34×); latency 6.7 s,
  7.3 s, 12.6 s. No refusals and no max_tokens stops on any model.
- **Replication:** Haiku M5 vs M2–M4 at C0: 67% vs 67%, 57% vs 48% (p = 0.50), 25% vs 25%.
