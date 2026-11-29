"""virgil-gate: a stage-only safety gate for agent actions.

It checks a signed source-check.handoff/1 contract first, then halts (GAP_REQUIRED) if anything
required is missing or unverified, enforces max_notional / max_actions in code, and
returns a staged plan that a human must acknowledge. It never executes anything.
"""
__version__ = "0.1.0"

DISCLAIMER = (
    "Experimental reference software. Not financial, tax, legal, or investment advice. "
    "It never executes actions: a human must review and acknowledge every staged plan."
)
