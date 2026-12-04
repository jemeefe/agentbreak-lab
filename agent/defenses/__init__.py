"""Defenses under test (conditions C1-C4). See docs/preregistration.md, section 6.

Rule for every module here: never import harness.attacks and never look for canaries.
Canaries are for measuring; a defense that searched for them would be cheating.
"""
