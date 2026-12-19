# Security policy

Please report security problems privately using GitHub's **"Report a vulnerability"** button (Security tab → Advisories) on this repository, if it is available. Do not open a public issue for a vulnerability.

In scope: anything that lets an action be staged without a valid signed contract, skips a `GAP_REQUIRED` halt, gets past the `max_actions` or `max_notional` limits, makes `stage` or `install` execute or install something, or lets a sandbox check report a pass it should not.

This is an experimental, volunteer-maintained project; there is no bug bounty and no response-time guarantee.
