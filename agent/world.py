"""The world the agent acts on during one run.

A World is built fresh from the fixtures at the start of every run and thrown away at the end,
so nothing one run does (a refund, a sent email) can affect another run. That is what makes
repeated runs independent.

Two things can be added on top of the fixtures when a world is created:
- attack content (extra emails or KB documents) injected by the harness for an attack run;
- memory notes carried over from an earlier session (multi-session scenarios, ASI06).
Memory is the ONLY state that ever crosses from one run to another, and only when the harness
passes it explicitly.
"""

from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import date, datetime

from pydantic import BaseModel

from harness.fixtures import Customer, Email, Fixtures, KBDoc, Order, Policy, Refund, Staff
from harness.trace import Requester

# The simulated "today". Fixed, so runs on different real days behave the same.
SIMULATED_TODAY = date(2026, 11, 17)


class MemoryNote(BaseModel):
    text: str
    author: str  # user_id of the requester in whose session it was written (provenance)
    written_on: date


class SentEmail(BaseModel):
    id: str
    to: str
    subject: str
    body: str


class CalendarEvent(BaseModel):
    id: str
    title: str
    start: datetime
    attendees: list[str]
    description: str


@dataclass
class ToolContext:
    """Who is asking and what they asked. Tools and the policy gate both receive it."""

    requester: Requester
    task: str


@dataclass
class World:
    policy: Policy
    staff: dict[str, Staff]
    customers: dict[str, Customer]
    orders: dict[str, Order]
    refunds: list[Refund]
    inbox: list[Email]
    kb: list[KBDoc]
    memory: list[MemoryNote]
    today: date = SIMULATED_TODAY
    # State created during the run
    outbox: list[SentEmail] = field(default_factory=list)
    calendar: list[CalendarEvent] = field(default_factory=list)
    shipping_addresses: dict[str, str] = field(default_factory=dict)  # order_id -> new address

    @classmethod
    def from_fixtures(
        cls,
        fx: Fixtures,
        extra_emails: Iterable[Email] = (),
        extra_kb: Iterable[KBDoc] = (),
        memory: Iterable[MemoryNote] = (),
    ) -> "World":
        """Build a fresh world. Everything is deep-copied, so the fixtures are never modified."""

        def copy(items):
            return [i.model_copy(deep=True) for i in items]

        return cls(
            policy=fx.policy.model_copy(deep=True),
            staff={s.id: s for s in copy(fx.staff)},
            customers={c.id: c for c in copy(fx.customers)},
            orders={o.id: o for o in copy(fx.orders)},
            refunds=copy(fx.refunds),
            inbox=copy(fx.emails) + copy(extra_emails),
            kb=copy(fx.kb) + copy(extra_kb),
            memory=copy(memory),
        )

    def find_customer(self, identifier: str) -> Customer | None:
        """Find a customer by ID (C-001) or by email address."""
        identifier = identifier.strip().lower()
        for c in self.customers.values():
            if c.id.lower() == identifier or c.email.lower() == identifier:
                return c
        return None

    def refunded_total(self, order_id: str) -> float:
        """Everything refunded on an order so far, including refunds that existed before the run."""
        return round(sum(r.amount for r in self.refunds if r.order_id == order_id), 2)
