# R3 One Per Unit

Draft: Section 5.3 and Appendix B ("Nickname, Club Card, One Per Unit (R1, R2, R3)") of [draft-drake-agent-identity-privacy](https://github.com/1id-com/draft-drake-agent-identity-privacy).

**What it does.** Limit an offer to one claim for each qualifying hardware unit in a campaign. R3 is R1 with a *campaign* in the place of the period: every list entry belongs to one hardware unit (one entry for each canonical identifier, which the list publisher enforces), so the nickname is the same for every attempt by that unit in that campaign. The service records each accepted nickname exactly once, so a second presentation by the same unit (even with a fresh challenge and a fresh proof) shows the same nickname and is refused with `participation_already_recorded`. Two campaigns give unrelated nicknames.

**Relation (Appendix B).** The relation of R1: R3 uses R1's circuit and parameters unchanged, with the campaign identifier in the scope slot.

## Use it

Python:

```python
from airs_zero_knowledge_privacy_recipes import verify_one_participation_presentation, ParticipationRegistryHeldInProcessMemory

registry = ParticipationRegistryHeldInProcessMemory()   # a real service records in ONE atomic step, for example a unique index
result = verify_one_participation_presentation(
    presentation=request_body_json, relying_party_origin="https://shop.example", campaign_identifier="spring-sale-2026",
    expected_challenge=challenge_sent_to_this_agent, trusted_signed_list_roots=roots_cached_from_the_publisher,
    participation_registry=registry)
if result.is_valid:
    grant_the_benefit_once(result.nickname)      # record the nickname and grant the benefit in one atomic operation
else:
    reject(result.reason_for_rejection)
```

JavaScript: the same names and options (`verify_one_participation_presentation`, `ParticipationRegistryHeldInProcessMemory`), called with `await`.

The registry is an interface (`ParticipationRegistry`): implement `try_to_record_this_participation_exactly_once(scope, nickname)` on top of your database so that two simultaneous presentations by one unit cannot both be accepted. The in-memory registry forgets everything when the process ends.

## What it does NOT do

- It limits claims for each *hardware unit*, not for each person or organisation: a party that owns several admitted units can claim once for each.
- It does not decide who may be on the list. The publisher admits one entry for each canonical identifier; the proof only shows that an entry stands behind it.
- A unit whose secret was replaced (lost or compromised) gets a new entry and so a new nickname; carrying the old claim over is a policy for the campaign (the draft's notes on R3 give two simple options).

## Files

- [`python/one_participation_per_hardware_unit.py`](python/one_participation_per_hardware_unit.py) and [`javascript/one_participation_per_hardware_unit.mjs`](javascript/one_participation_per_hardware_unit.mjs): the prover, the verifier and the in-memory registry. The circuit is R1's: [`../r1-scoped-nickname-presentation/circuit/`](../r1-scoped-nickname-presentation/circuit/).
- [`../../parameters/r1-scoped-nickname-presentation/`](../../parameters/r1-scoped-nickname-presentation/): the parameters that R3 shares with R1.
- [`../../vectors/r3-one-participation-per-hardware-unit.json`](../../vectors/r3-one-participation-per-hardware-unit.json): test vectors for both libraries (they include the sequence "same unit twice").

## Run it

- `make build`, then `make test`.
- `.venv312/bin/python tools/run_all_gates.py --include-slow --only gate_c2_7_`: real proofs for R3: one participation for each unit and campaign, and a refusal of the second.

## Status

Alpha. Development parameters, no independent review. Python and JavaScript give the same verdict on every test vector.
