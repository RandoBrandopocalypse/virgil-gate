"""virgil-gate: a stage-only safety gate for agent actions.

It checks a signed source-check.handoff/1 contract first, then halts (GAP_REQUIRED) if anything
required is missing or unverified, enforces max_notional / max_actions in code, and
returns a staged plan that a human must acknowledge. It never executes that plan.

The install checker fingerprints a download, looks for obvious traps, and (only inside a
sandbox you choose) may run a copy. A pass only stages an approval. It never installs.
"""
__version__ = "1.2.0"

DISCLAIMER = (
    "Experimental reference software. Not financial, tax, legal, or investment advice. "
    "Staged plans are never executed. The install checker never installs; a human must agree. "
    "A sandbox you select may run a copy of the artifact. That is not an install."
)
