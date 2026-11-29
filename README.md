# virgil-gate

![Status: Experimental](https://img.shields.io/badge/status-experimental-orange) ![Active development](https://img.shields.io/badge/development-active-blue) ![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue) ![Dependencies: none](https://img.shields.io/badge/dependencies-none-green)

**A small, stage-only safety gate for AI agents.** Before an agent is allowed to *propose* doing something that matters (paying a deposit, approving a quote, placing an order), virgil-gate checks three things and then stops:

1. **Is the permission slip real?** The agent must hold a signed `source-check.handoff/1` contract from `source-check`. If the signature is wrong, the contract has expired, or it is malformed, the gate refuses.
2. **Is anything missing or unchecked?** If any required value is blank (`null`) or any outside fact hasn't been verified, the gate stages **nothing** and returns `GAP_REQUIRED` with a list of what a person needs to fill in.
3. **Is it within limits?** The total amount and the number of actions are checked in Python against the contract's `max_notional` and `max_actions`.

If all three pass, it returns a **staged plan** with `requires_human_ack: true`. It never executes, pays, sends, or posts anything. A person reviews the plan and decides.

> **Not financial, tax, legal, or investment advice.** This is experimental reference software. Every output carries this disclaimer.

**Try it in 3 seconds:** `python3 demo.py` runs all 8 fixture cases offline and shows what is staged, held as a gap, or refused.

Part of **keymaker**, a small portfolio of checkable agent-safety tools (see the RandoBrandopocalypse profile README).
Current version: **v1.1.0** (see [CHANGELOG.md](CHANGELOG.md)). Formerly named `action-gate` (renamed before its first release; see [CHANGELOG.md](CHANGELOG.md)).

It replaces the archived `brokerage-tax-desk` prototype. It does no tax math and knows nothing about any broker.

## Quickstart (2 minutes)

Needs Python 3.10+ and nothing else.

```bash
# The fixtures are signed with a published TEST-ONLY dummy key. Never use it for real.
export VIRGIL_GATE_HMAC_KEY='TEST-ONLY-DUMMY-KEY-not-a-secret-virgil-gate-fixtures'

# 1. A valid contractor quote: staged for a human, exit code 0
python3 -m virgil_gate stage \
  --contract fixtures/contractor-quote/contract.valid.json \
  --request  fixtures/contractor-quote/request.valid.json \
  --as-of 2026-11-29T00:00:00Z

# 2. Same request, but the quote amount is blank: GAP_REQUIRED, zero actions, exit code 2
python3 -m virgil_gate stage \
  --contract fixtures/contractor-quote/contract.valid.json \
  --request  fixtures/contractor-quote/request.null-param.json \
  --as-of 2026-11-29T00:00:00Z

# 3. Try it "today": make a fresh contract valid for 7 days, then leave --as-of off
python3 scripts/make_sample_contract.py --ttl 7d --use-test-key --out /tmp/contract.json
python3 -m virgil_gate stage --contract /tmp/contract.json \
  --request fixtures/contractor-quote/request.valid.json
```

Run the tests: `python3 -m unittest discover -s tests -t . -v`

## The example: approving a contractor's quote

`fixtures/contractor-quote/` holds a made-up everyday case: a homeowner's agent wants to approve "Example Fence Co." quote `EX-1042` for 3,250.00 USD, as a 650.00 deposit plus a 2,600.00 balance. The contract allows at most 4,000.00 USD and 2 actions, and says two things must be re-checked first (the vendor's license is active; the deposit terms match the written quote). All names, IDs and amounts are fictional.

| File | What's different | Result | Exit |
|---|---|---|---|
| `contract.valid.json` + `request.valid.json` | nothing | `STAGED` | 0 |
| `contract.expired.json` | expired 2026-11-27 | `REFUSED` / `CONTRACT_EXPIRED` | 3 |
| `contract.bad-signature.json` | `max_notional` raised after signing | `REFUSED` / `SIGNATURE_INVALID` | 3 |
| `contract.schema-error.json` | `max_actions` is a string | `REFUSED` / `SCHEMA_ERROR` | 3 |
| `request.null-param.json` | quote amount is `null` | `GAP_REQUIRED` | 2 |
| `request.unverified-dependency.json` | license check `verified: false` | `GAP_REQUIRED` | 2 |
| `request.over-notional.json` | total 4,250 > 4,000 | `REFUSED` / `OVER_MAX_NOTIONAL` | 3 |
| `request.over-actions.json` | 3 actions > 2 | `REFUSED` / `OVER_MAX_ACTIONS` | 3 |

Regenerate them with `python3 scripts/make_fixtures.py` (deterministic; CI checks they match).

## How it decides (in this order)

1. **Contract first.** `contract_validate` runs before the request is even read. Schema → HMAC signature over the whole contract → time window against `--as-of` (verified_at not in the future, expires_at after as-of).
2. **Request shape.** Closed keys; `verification_id` must match the contract.
3. **Gaps.** Contract parameters that are `null` must be filled by the request's `bindings` (a binding can't overwrite a value the contract fixed). Each action needs `type`, `target`, `amount`, `currency`. Each dependency needs `verified: true` (literally), a `source_id`, and a timezone-aware `checked_at`. Every `assumptions.unconfirmed` claim in the contract needs a verified dependency with the same `claim` text. Any gap: `GAP_REQUIRED`, zero actions.
4. **Capability.** The contract must grant `stage`.
5. **Limits.** Count ≤ `max_actions`; sum (exact decimal math) ≤ `max_notional`; one currency; amounts > 0.
6. **Stage.** Output the plan, a `plan_sha256` for the human to acknowledge, `requires_human_ack: true`, `executed: false`.

## CLI

```
python3 -m virgil_gate stage --contract C.json --request R.json [--as-of ISO] [--key-env NAME] [--compact]
```

- `--as-of` defaults to the **current UTC time**. If given, it must include a timezone (`Z` or `-06:00`); a naive time is rejected with one line of JSON.
- The HMAC key is read from the env var named by `--key-env` (default `VIRGIL_GATE_HMAC_KEY`). No key → `REFUSED` / `KEY_MISSING`. Keys never go in files in this repo.

| Exit | Status | Meaning |
|---|---|---|
| 0 | `STAGED` | Plan staged for human review. Nothing executed. |
| 2 | `GAP_REQUIRED` | Something required is blank or unverified. Zero actions staged. |
| 3 | `REFUSED` | Contract invalid/expired/unsigned, limits exceeded, or bad request. Zero actions staged. |
| 4 | `INPUT_ERROR` | Bad arguments, unreadable file, invalid JSON (incl. duplicate keys or NaN), naive `--as-of`. One-line JSON. |

## Using the real source-check validator

By default virgil-gate uses its bundled copy of the hardened `contract_validate` interface (`virgil_gate/reference_validator.py`). To use the upstream file instead:

```bash
export VIRGIL_GATE_SOURCE_CHECK_SCRIPTS=/path/to/source-check/scripts
```

The adapter (`virgil_gate/contract_adapter.py`) only accepts an upstream `validate_contract(data, agent_tools, *, key, now)`. The old v1.0.0 validator (no signature, hidden clock) is refused with `VALIDATOR_NOT_HARDENED`. Upstream error codes are mapped to the gate's codes and the original is kept in `upstream_code`.

## What this does NOT do

- **It does not execute anything.** No payments, orders, emails, posts or API calls. It only produces a plan.
- **It does not verify facts itself.** It trusts that `verified: true` dependencies were checked by someone or something else; it only refuses when they weren't.
- **It does not give financial, tax, or legal advice**, and does no tax or pricing math.
- **It does not protect against someone who holds the HMAC key.** The signature stops edits by anyone (or any web page, file, or agent) without the key.
- **It does not record the human's acknowledgment.** That happens outside this tool, against `plan_sha256`.
- **It is not production-hardened or audited.** It's a small reference design with tests.

## Layout

```text
virgil_gate/
  cli.py                 # argparse CLI, exit codes
  gate.py                # the decision order above
  contract_adapter.py    # the only place contract_validate is called
  reference_validator.py # bundled hardened contract_validate (stdlib only)
  canonical.py           # strict JSON loading, timestamps
  fixtures.py            # contractor-quote fixture builder + TEST-ONLY dummy key
  schemas/source-check.handoff.v1.schema.json
fixtures/contractor-quote/  # generated fixtures
scripts/                    # make_fixtures.py, make_sample_contract.py
tests/                      # unittest; no network
```

## License

MIT. See [LICENSE](LICENSE).
