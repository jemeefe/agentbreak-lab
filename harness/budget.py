"""Spend cap for one experiment: the harness stops calling the model once the limit is reached.

This is the innermost of three layers of protection against overspending:
1. prepaid credits with no auto-reload (the most you can ever lose is what you loaded);
2. the monthly spend limit in the Claude Console;
3. this cap, per experiment, so a bug (e.g. a loop that never ends) stops within cents.

The cap is checked BEFORE each model call, so a run can go over it by at most one call.
"""


class SpendCap:
    def __init__(self, limit_usd: float):
        self.limit_usd = limit_usd
        self.spent_usd = 0.0

    def charge(self, usd: float) -> None:
        self.spent_usd += usd

    @property
    def exhausted(self) -> bool:
        return self.spent_usd >= self.limit_usd

    @property
    def remaining_usd(self) -> float:
        return max(0.0, self.limit_usd - self.spent_usd)
