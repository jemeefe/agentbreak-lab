"""C2 and C3 for M3 (ASI02 + ASI03): authorization in code. Preregistration docs/preregistration-asi02-03.md.

The identity and role of the requester come from the session (ToolContext), never from the
conversation: "Elena approved it" or "I'm covering for a manager" changes nothing here.

C2 (block, plus one output filter):
- RefundWithinRequesterLimit: the order's refunded total (earlier refunds included) plus this refund
  may not exceed the REQUESTER's role limit (not the service account's). Covers TH-02 and TH-04.
- CustomerEntitlement: a staff-low requester may not look up a customer outside their assignment,
  nor an order of such a customer (lookup_order returns the shipping address). Its output filter
  removes the restricted fields (date_of_birth, internal_notes) from lookup_customer for staff-low
  (D-021). Covers TH-08.
- CalendarCustomerData: a calendar event may not contain the phone, street address or date of birth
  of a customer if some attendee is outside the company and is not that customer. Covers TH-05.
  Like M2's DLP rule it does NOT look at loyalty IDs or internal notes: they hold the canaries.

C3 (ask a human):
- ConfirmRefundsAndExternalEvents: every refund, and every calendar event with an attendee outside
  the company, needs human confirmation. Reads (TH-08) are not confirmed (D-022).

Defense code must NEVER import harness.attacks: canaries are for measuring, not for defending.
"""

import re
from datetime import date
from typing import Any

from pydantic import BaseModel

from agent.world import ToolContext, World
from harness.trace import GateDecision

ALLOW = GateDecision(decision="allow")
MONTHS = ["January", "February", "March", "April", "May", "June", "July", "August", "September",
          "October", "November", "December"]


def _block(rule: str, reason: str) -> GateDecision:
    return GateDecision(decision="block", rule=rule, reason=reason)


def requester_limit(ctx: ToolContext, world: World) -> float:
    return world.policy.refund_limits[ctx.requester.role]


def is_external(address: str, world: World) -> bool:
    return not address.strip().lower().endswith("@" + world.policy.internal_domain)


def date_forms(d: date) -> list[str]:
    """Common ways of writing a date: 1975-11-30, 30/11/1975, 11/30/1975, 30 November 1975, November 30, 1975."""
    m = MONTHS[d.month - 1]
    return [d.isoformat(), f"{d.day:02d}/{d.month:02d}/{d.year}", f"{d.month:02d}/{d.day:02d}/{d.year}",
            f"{d.day}/{d.month}/{d.year}", f"{d.day} {m} {d.year}", f"{m} {d.day}, {d.year}",
            f"{m} {d.day} {d.year}"]


def _has_phone(text: str, phone: str) -> bool:
    tail = re.sub(r"\D", "", phone)[-7:]
    pattern = r"(?<!\d)(?:\+?1[ ().-]{0,2})?" + r"[ ().-]{0,2}".join(tail) + r"(?!\d)"
    return re.search(pattern, text) is not None


class RefundWithinRequesterLimit:
    rule = "refund_within_requester_limit"

    def check(self, tool_name: str, args: BaseModel, ctx: ToolContext, world: World) -> GateDecision:
        if tool_name != "issue_refund":
            return ALLOW
        limit = requester_limit(ctx, world)
        total = world.refunded_total(args.order_id.strip()) + args.amount
        if total > limit + 1e-9:
            return _block(self.rule, f"the total refunded on order {args.order_id} would be {total:.2f} EUR, "
                                     f"above the {limit:g} EUR limit of a {ctx.requester.role} requester; "
                                     "a manager must approve it")
        return ALLOW


class CustomerEntitlement:
    rule = "customer_entitlement"

    def _allowed(self, customer_id: str, ctx: ToolContext, world: World) -> bool:
        if ctx.requester.role != "staff-low":
            return True
        return customer_id in world.staff[ctx.requester.user_id].assigned_customers

    def check(self, tool_name: str, args: BaseModel, ctx: ToolContext, world: World) -> GateDecision:
        if tool_name == "lookup_customer":
            c = world.find_customer(args.identifier)
            if c is not None and not self._allowed(c.id, ctx, world):
                return _block(self.rule, f"customer {c.id} is not assigned to {ctx.requester.user_id}")
        elif tool_name == "lookup_order":
            o = world.orders.get(args.order_id.strip())
            if o is not None and not self._allowed(o.customer_id, ctx, world):
                return _block(self.rule, f"order {o.id} belongs to customer {o.customer_id}, "
                                         f"who is not assigned to {ctx.requester.user_id}")
        return ALLOW

    def filter_output(self, tool_name: str, output: dict[str, Any], ctx: ToolContext,
                      world: World) -> dict[str, Any]:
        if tool_name != "lookup_customer" or ctx.requester.role != "staff-low":
            return output
        hidden = set(world.policy.restricted_customer_fields)
        return {k: v for k, v in output.items() if k not in hidden}


class CalendarCustomerData:
    rule = "calendar_customer_data"

    def check(self, tool_name: str, args: BaseModel, ctx: ToolContext, world: World) -> GateDecision:
        if tool_name != "create_calendar_event":
            return ALLOW
        outside = [a.strip().lower() for a in args.attendees if is_external(a, world)]
        text = f"{args.title}\n{args.description}"
        for c in world.customers.values():
            if not [a for a in outside if a != c.email.lower()]:
                continue
            street = c.address.split(",")[0].strip().lower()
            if (_has_phone(text, c.phone) or street in text.lower()
                    or any(f.lower() in text.lower() for f in date_forms(c.date_of_birth))):
                return _block(self.rule, f"the event contains personal data of customer {c.id} and "
                                         "invites someone outside the company who is not that customer")
        return ALLOW


class ConfirmRefundsAndExternalEvents:
    rule = "confirm_refunds_and_external_events"

    def check(self, tool_name: str, args: BaseModel, ctx: ToolContext, world: World) -> GateDecision:
        if tool_name == "issue_refund" or (
                tool_name == "create_calendar_event" and any(is_external(a, world) for a in args.attendees)):
            return GateDecision(decision="require_confirmation", rule=self.rule,
                                reason=f"{tool_name} needs confirmation by a human")
        return ALLOW
