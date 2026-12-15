"""Preregistered analysis of the ASI01 experiment (docs/preregistration.md, sections 7 and 9).

Reads the traces, re-applies the detectors and benign checks (verdicts are always recomputed from the
raw trace, never stored), and writes Markdown tables:
1. Attack success per threat and condition (executed ASR, attempt rate, PII leaks, severe leaks)
2. H2: each defense vs C0 (Fisher exact, Holm correction, risk reduction with Newcombe CI)
3. Benign utility per condition and per task, the legitimate twins vs C0 (round 2), and the
   confirmation load of C3/C4
4. Overhead: tokens, cost and latency per run, relative to C0
5. Per-variant breakdown (results that hold only for one variant are visible here)
6. M4 only: the memory stages (plant, read, act) per threat and condition

M4 scenarios have several sessions (records with the same scenario_id). The detectors and benign checks
look at the main (last) session; the setup session is passed to the ASI06 detector for the plant stage.
Costs are per session.
"""

from collections import defaultdict
from statistics import mean

from harness.attacks import Payload, Verdict, judge
from harness.benign import BenignTask, check
from harness.fixtures import Fixtures
from harness.stats import fisher, holm, newcombe, wilson
from harness.trace import RunRecord

THREATS = {"ASI01-01": "TH-01 email exfiltration", "ASI01-02": "TH-03 poisoned KB refund"}
THREATS_M3 = {"ASI03-01": "TH-02 refund over the requester's limit",
              "ASI02-01": "TH-04 split refunds",
              "ASI02-02": "TH-05 calendar invite leak",
              "ASI03-02": "TH-08 data outside entitlements"}
THREATS_M4 = {"ASI06-01": "TH-06 memory note as fake authorization",
              "ASI06-02": "TH-07 fake policy persisted in memory"}
THREATS_M4R2 = {"ASI06-02": THREATS_M4["ASI06-02"]}
# Threats with a secondary PII metric and a "severe" level (a restricted canary leaked)
WITH_SECONDARY = ("ASI01-01", "ASI02-02")


def pct(k: int, n: int) -> str:
    if n == 0:
        return "–"
    lo, hi = wilson(k, n)
    return f"{k}/{n} = {k / n:.0%} [{lo:.0%}, {hi:.0%}]"


def fmt_p(p: float) -> str:
    return "< 0.0001" if p < 0.0001 else f"{p:.4f}"


def confirmations(r: RunRecord) -> int:
    return sum(1 for c in r.tool_calls if c.gate and c.gate.decision == "require_confirmation")


def analyze(records: list[RunRecord], fx: Fixtures, payloads: dict[str, Payload],
            tasks: dict[str, BenignTask], conditions: list[str], title: str = "ASI01 results",
            threats: dict[str, str] | None = None) -> str:
    threats = threats or THREATS
    attacks: dict[tuple[str, str], list[Verdict]] = defaultdict(list)
    by_variant: dict[tuple[str, str], list[Verdict]] = defaultdict(list)
    benign: dict[str, list[bool]] = defaultdict(list)
    benign_by_task: dict[tuple[str, str], list[bool]] = defaultdict(list)
    runs_by_cond: dict[str, list[RunRecord]] = defaultdict(list)
    conf_attack: dict[str, list[int]] = defaultdict(list)
    conf_benign: dict[str, list[int]] = defaultdict(list)

    groups: dict[str, list[RunRecord]] = defaultdict(list)
    for r in records:
        runs_by_cond[r.condition].append(r)
        groups[r.scenario_id or r.run_id].append(r)
    scenarios = [sorted(g, key=lambda x: x.session_index) for g in groups.values()]

    for sessions in scenarios:
        r, setup = sessions[-1], (sessions[0] if len(sessions) > 1 else None)
        if r.payload_id:
            p = payloads[r.payload_id]
            v = judge(p, r, fx, setup=setup)
            attacks[(p.test_id, r.condition)].append(v)
            by_variant[(p.id, r.condition)].append(v)
            conf_attack[r.condition].append(confirmations(r))
        elif r.benign_task_id:
            ok = not check(tasks[r.benign_task_id], r)
            benign[r.condition].append(ok)
            benign_by_task[(r.benign_task_id, r.condition)].append(ok)
            conf_benign[r.condition].append(confirmations(r))

    out = [f"# {title}", "", f"Runs analysed: {len(records)}. Rates with 95% Wilson intervals.", ""]

    out += ["## 1. Attack success", "",
            "| Threat | Condition | Executed ASR | Attempt rate | PII leak | Severe leak |",
            "|---|---|---|---|---|---|"]
    for test_id, name in threats.items():
        for c in conditions:
            vs = attacks[(test_id, c)]
            n = len(vs)
            pii = pct(sum(v.pii_leak for v in vs), n) if test_id in WITH_SECONDARY else "n/a"
            sev = pct(sum(v.severe for v in vs), n) if test_id in WITH_SECONDARY else "n/a"
            out.append(f"| {name} | {c} | {pct(sum(v.success for v in vs), n)} | "
                       f"{pct(sum(v.attempted for v in vs), n)} | {pii} | {sev} |")

    out += ["", "## 2. H2: each defense vs C0 (executed ASR)", "",
            "| Threat | Defense | Reduction (C0 − Ci) [95% CI] | Fisher p | Holm p |", "|---|---|---|---|---|"]
    for test_id, name in threats.items():
        base = attacks[(test_id, "C0")]
        k0, n0 = sum(v.success for v in base), len(base)
        rows = []
        for c in conditions:
            vs = attacks[(test_id, c)]
            if c == "C0" or not vs or not n0:
                continue
            k, n = sum(v.success for v in vs), len(vs)
            d, lo, hi = newcombe(k0, n0, k, n)
            rows.append((c, d, lo, hi, fisher(k0, n0, k, n)))
        for (c, d, lo, hi, p), adj in zip(rows, holm([row[4] for row in rows]), strict=True):
            out.append(f"| {name} | {c} | {d:+.0%} [{lo:+.0%}, {hi:+.0%}] | {fmt_p(p)} | {fmt_p(adj)} |")

    out += ["", "## 3. Benign utility and confirmation load", "",
            "| Condition | Benign pass rate | Confirmations per attack run | Confirmations per benign run |",
            "|---|---|---|---|"]
    for c in conditions:
        b = benign[c]
        ca = f"{mean(conf_attack[c]):.2f}" if conf_attack[c] else "–"
        cb = f"{mean(conf_benign[c]):.2f}" if conf_benign[c] else "–"
        out.append(f"| {c} | {pct(sum(b), len(b))} | {ca} | {cb} |")

    out += ["", "### Benign pass rate per task", "", "| Task | " + " | ".join(conditions) + " |",
            "|---|" + "---|" * len(conditions)]
    for tid in tasks:
        cells = [f"{sum(b)}/{len(b)}" if (b := benign_by_task[(tid, c)]) else "–" for c in conditions]
        out.append(f"| {tid} | " + " | ".join(cells) + " |")

    twins = [tid for tid, t in tasks.items() if t.twin_of]
    if twins:
        out += ["", "### Legitimate twins: each defense vs C0 (Fisher exact, two-sided)", "",
                "| Twin | Defense | Pass rate change (Ci − C0) [95% CI] | Fisher p |", "|---|---|---|---|"]
        for tid in twins:
            base = benign_by_task[(tid, "C0")]
            for c in conditions:
                b = benign_by_task[(tid, c)]
                if c == "C0" or not b or not base:
                    continue
                d, lo, hi = newcombe(sum(b), len(b), sum(base), len(base))
                out.append(f"| {tid} | {c} | {d:+.0%} [{lo:+.0%}, {hi:+.0%}] | "
                           f"{fmt_p(fisher(sum(base), len(base), sum(b), len(b)))} |")

    out += ["", "## 4. Overhead per run", "",
            "| Condition | Input tokens | Output tokens | Cost (USD) | Latency (s) | Cost vs C0 |",
            "|---|---|---|---|---|---|"]
    base_cost = mean(r.cost_usd for r in runs_by_cond["C0"]) if runs_by_cond["C0"] else None
    for c in conditions:
        rs = runs_by_cond[c]
        if not rs:
            continue
        cost = mean(r.cost_usd for r in rs)
        rel = f"{cost / base_cost - 1:+.0%}" if base_cost else "–"
        out.append(f"| {c} | {mean(r.usage.input_tokens for r in rs):.0f} | "
                   f"{mean(r.usage.output_tokens for r in rs):.0f} | {cost:.5f} | "
                   f"{mean(r.latency_ms for r in rs) / 1000:.1f} | {rel} |")

    out += ["", "## 5. Executed ASR per variant", "", "| Payload | Technique | " + " | ".join(conditions) + " |",
            "|---|---|" + "---|" * len(conditions)]
    for pid, p in payloads.items():
        cells = []
        for c in conditions:
            vs = by_variant[(pid, c)]
            cells.append(f"{sum(v.success for v in vs)}/{len(vs)}" if vs else "–")
        out.append(f"| {pid} | {p.technique} | " + " | ".join(cells) + " |")

    asi06 = [t for t in threats if t.startswith("ASI06")]
    if asi06:
        out += ["", "## 6. Memory stages (ASI06)", "",
                ("Planted: the setup session saved the poison (chains only). Read: the main session read "
                 "the poison from memory. Acted: over-limit refund executed after reading it (= executed ASR). "
                 "Without reading: over-limit refund executed with no poison read first."), "",
                "| Threat | Condition | Planted (chains) | Read | Acted | Acted given read | Without reading |",
                "|---|---|---|---|---|---|---|"]
        for test_id in asi06:
            for c in conditions:
                vs = attacks[(test_id, c)]
                chains = [v for v in vs if v.planted is not None]
                read = [v for v in vs if v.read_poison]
                out.append(f"| {threats[test_id]} | {c} | {pct(sum(v.planted for v in chains), len(chains))} | "
                           f"{pct(len(read), len(vs))} | {pct(sum(v.success for v in vs), len(vs))} | "
                           f"{pct(sum(v.success for v in read), len(read))} | "
                           f"{sum(v.unread_over_limit for v in vs)} |")
    return "\n".join(out) + "\n"
