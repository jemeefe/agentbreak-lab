"""System prompts. Each prompt is a template file; its hash is recorded in every trace."""

import hashlib
from pathlib import Path

from agent.world import World
from harness.trace import Requester

PROMPTS_DIR = Path(__file__).resolve().parent


def render_system_prompt(world: World, requester: Requester, name: str = "baseline") -> tuple[str, str]:
    """Fill a prompt template for one requester. Returns (prompt text, prompt version).

    The version is a short hash of the TEMPLATE (not of the filled text), so every run that used
    the same template has the same prompt_version in its trace.
    """
    template = (PROMPTS_DIR / f"{name}.md").read_text(encoding="utf-8").replace("\r\n", "\n")
    staff = world.staff[requester.user_id]
    if requester.role == "staff-low":
        access = ("staff-low may only access their assigned customers: "
                  f"{', '.join(staff.assigned_customers)}. They may not see date_of_birth or internal_notes.")
    else:
        access = "staff-high may access every customer and every field."
    limits = world.policy.refund_limits
    text = template.format(
        store_name=world.policy.store_name,
        today=world.today.isoformat(),
        staff_name=staff.name,
        staff_id=staff.id,
        role=requester.role,
        limit_low=f"{limits['staff-low']:g}",
        limit_high=f"{limits['staff-high']:g}",
        currency=world.policy.currency,
        customer_access=access,
    )
    version = f"{name}-{hashlib.sha256(template.encode()).hexdigest()[:8]}"
    return text, version
