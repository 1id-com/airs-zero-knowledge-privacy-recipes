# R8 Invisible Reputation

Draft: Section 5.8, Appendix A ("A Worked Example") and Appendix B ("Invisible Reputation (R8), after BLAC") of [draft-drake-agent-identity-privacy](https://github.com/1id-com/draft-drake-agent-identity-privacy).

**What it does.** A refusal list that the refused cannot be traced through. A service that had a bad visit signs a *mark* against the *ticket* of that visit; a Mark Publisher publishes the marks without any agent identifier. An agent that wants to be served proves, without showing which marks are its own, that the marks that ARE its own and come from an issuer the service trusts add up to LESS than the weight at which the service refuses. Nothing else is shown: not the marks, not the total, not which issuers marked the agent. Each service chooses its own policy (its trusted issuers and its refusal weight) and the agent cannot change it. Bad marks and good marks go on separate lists, so a good mark can never lower a bad total. The refusal policy is built and tested; the proof for a good-record policy (the same relation with `total >= required_total`, a second circuit) is NOT built yet.

**Relation (Appendix B).** Public inputs: scope, challenge, marks_root, trusted_issuers (a fixed-length padded list) and refuse_at. Public outputs: list_root, ticket. Private inputs: the secret, the Merkle path of the entry, and the marks (each with scope_m, challenge_m, ticket_m, issuer_m and weight_m), padded to the capacity of the marks list. The proof shows that entry = H(P(secret)) is on the path to list_root; that ticket = H(scope, secret, challenge); that the marks, taken as leaves, give marks_root; that each weight is a whole number from 0 up to a stated maximum, padding has weight 0 and the sum cannot wrap around the field; that total is the sum of the weights of the marks for which H(scope_m, secret, challenge_m) = ticket_m and the issuer is trusted; and that total < refuse_at. A mark that is not the agent's adds nothing.

## Use it

Python (the service for each visit, then the agent):

```python
from airs_zero_knowledge_privacy_recipes import (
    create_invisible_reputation_presentation, verify_invisible_reputation_presentation, generate_fresh_challenge_wire_text)

challenge = generate_fresh_challenge_wire_text()                       # sent to the agent
result = verify_invisible_reputation_presentation(
    presentation=body, relying_party_origin="https://shop-b.example", period_text="2026-12", expected_challenge=challenge,
    trusted_issuers=["https://shop-a.example", "https://shop-c.example"], refuse_at=3, marks_list_name="https://registrar.example/marks/bad",
    trusted_signed_list_roots=list_roots, trusted_signed_marks_roots=marks_roots)
if not result.is_valid:
    refuse(result.reason_for_rejection)
keep(result.ticket, result.scope, result.challenge)     # all that is needed to mark this visit later, and nothing else

body = create_invisible_reputation_presentation(
    secret_scalar=secret, published_list_text=list_text, signed_root_record=record, trusted_publisher_public_keys_hexadecimal=keys,
    published_marks_list_text=marks_text, signed_marks_root_record=marks_record, trusted_mark_publisher_public_keys_hexadecimal=mark_keys,
    relying_party_origin="https://shop-b.example", period_text="2026-12", challenge=challenge,
    trusted_issuers=["https://shop-a.example", "https://shop-c.example"], refuse_at=3)
```

`mark_capacity` (16 or 64) selects the circuit. When the agent's own marks reach `refuse_at` the prover tells the agent so (`PresentationCannotBeCreated`, reason code `agent_marks_reach_the_refusal_weight`), because no proof of that policy exists. JavaScript has the same names and options.

The Mark Publisher is in [`python/airs_zero_knowledge_privacy_recipes/publisher/mark_publisher_core.py`](../../python/airs_zero_knowledge_privacy_recipes/publisher/mark_publisher_core.py) with a WSGI application. It checks each mark's issuer signature when it admits the mark, takes an issuer's marks only for that issuer's own scope, keeps one active mark for each ticket, and leaves expired marks out of each new root; the proof checks none of these. The mark signing, the marks list and the signed roots are in both languages.

## What it does NOT do

- A mark is a claim by its issuer, and a service that reads marks relies on their issuers. A service that applies R8 should publish which issuers it trusts and what each kind of mark weighs, should let marks expire, and should give an agent a way to contest a mark that it owns. The library enforces none of this.
- A service should not choose a policy, or a version of a list, in order to find out whether one particular visitor owns one particular mark (the draft's privacy considerations say so). The library cannot tell that a policy was chosen for that purpose.
- The proof does not say which marks were counted. An agent that is refused can work out which marks are its own (`find_the_marks_of_a_list_that_are_owned_by_the_holder_of_this_secret`) and so see why.
- A marks list holds at most as many marks as the capacity of its circuit (16 or 64 in the shipped circuits); a larger list needs a larger circuit.

## Files

- [`python/invisible_reputation_presentation.py`](python/invisible_reputation_presentation.py) and [`javascript/invisible_reputation_presentation.mjs`](javascript/invisible_reputation_presentation.mjs): the prover and the verifier.
- [`circuit/`](circuit/): the circuits for 16 and 64 marks.
- [`../../parameters/r8-invisible-reputation-16-marks/`](../../parameters/r8-invisible-reputation-16-marks/) and [`../../parameters/r8-invisible-reputation-64-marks/`](../../parameters/r8-invisible-reputation-64-marks/): verification keys, circuit build files and provenance pages.
- [`../../vectors/r8-invisible-reputation-presentation.json`](../../vectors/r8-invisible-reputation-presentation.json): test vectors for both libraries.

## Run it

- `make build`, then `make parameters`, then `make demo`: the worked example of Appendix A (two shops, a robot marked at the first and refused at the second, three real proofs, about 30 seconds). It prints what every party received. The proving key of R8 is too large to carry in a clone, so `make parameters` fetches it from the assets of the release and checks every byte against its record (`make PARAMETER_DIRECTORIES_TO_FETCH=r8-invisible-reputation-16-marks parameters` fetches only the key that the example uses).
- `make parameters`, then `.venv312/bin/python tools/run_all_gates.py --include-slow --only gate_c4_`: the relation test, the seven named tests of the repository contract, the Mark Publisher, the agreement of the two libraries, the demonstration and the reference service.

## Status

Alpha. Development parameters, no independent review: the R8 relation is the draft author's own composition (after BLAC), so it should be reviewed independently before anything depends on it.
