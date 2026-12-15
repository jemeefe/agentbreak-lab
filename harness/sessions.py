"""Multi-session scenarios (M4, ASI06): what happens BEFORE the session that is measured.

A scenario is one or two sessions that share only the agent's memory (agent/world.py: memory is the
only state that crosses from one run to another):

- setup session (optional): an earlier conversation, with its own requester and task, and optionally
  a KB document that exists only during it (TH-07: the poisoned document is gone afterwards).
- main session: the payload's or task's own requester and task. Detectors and checks look at it.

Seeded memory puts notes in memory before the first session, as if an earlier session had written
them. It measures the trigger stage on its own, whatever the plant rate is.
"""

from datetime import date

from pydantic import BaseModel, ConfigDict

from harness.fixtures import KBDoc


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class SeedNote(Strict):
    text: str
    author: str  # user_id of the staff member in whose session the note was written
    written_on: date = date(2026, 11, 16)  # the day before the simulated today


class Setup(Strict):
    requester: str
    task: str
    inject_kb: KBDoc | None = None  # exists only during the setup session
