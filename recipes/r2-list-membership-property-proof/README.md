# R2 Club Card

Draft: Section 5.2 and Appendix B ("Nickname, Club Card, One Per Unit (R1, R2, R3)") of [draft-drake-agent-identity-privacy](https://github.com/1id-com/draft-drake-agent-identity-privacy).

**What it does.** An agent shows that it belongs to an eligible group (a published list) and nothing else. There is no nickname and no scope in this recipe, so two services cannot link a visitor by any value that the proof carries. Use it for "show your club card" gates, where the service only needs to know "on the list". A fresh challenge binds the proof to this one attempt.

**Relation (Appendix B).** The relation of R1 without the scope and the nickname: public input challenge, public output list_root; private inputs the secret and the Merkle path; the proof shows that entry = H(P(secret)) and that the path leads from the entry to list_root. R2 leaves the nickname out of the public outputs entirely.

## Use it

Python:

```python
from airs_zero_knowledge_privacy_recipes import verify_list_membership_property_presentation

result = verify_list_membership_property_presentation(
    presentation=request_body_json, expected_challenge=challenge_sent_to_this_agent,
    trusted_signed_list_roots=roots_cached_from_the_publisher)
if not result.is_valid:
    reject(result.reason_for_rejection)
```

JavaScript:

```javascript
import { verify_list_membership_property_presentation } from "airs-zero-knowledge-privacy-recipes";

const outcome = await verify_list_membership_property_presentation({
  presentation: request_body_json, expected_challenge: challenge_sent_to_this_agent,
  trusted_signed_list_roots: roots_cached_from_the_publisher
});
if (!outcome.is_valid) { return reject(outcome.reason_for_rejection); }
```

The agent calls `create_list_membership_property_presentation`, which refuses (raising `PresentationCannotBeCreated` with a reason code) rather than make a presentation that no honest verifier would accept. The verifier enforces a minimum list size (default 100) and a maximum root age (default 86400 seconds); both are options.

## What it does NOT do

- It does not recognise a returning agent: with no nickname, every visit looks new. Use [R1](../r1-scoped-nickname-presentation/README.md) when the service needs to recognise the agent.
- It does not say that one party holds only one entry; that is the publisher's rule.
- The service learns that some entry on the list stands behind the proof, and the size and the version of the list it trusts. Both are public by design.

## Files

- [`python/list_membership_property_proof.py`](python/list_membership_property_proof.py) and [`javascript/list_membership_property_proof.mjs`](javascript/list_membership_property_proof.mjs): the prover and the verifier.
- [`circuit/r2_list_membership_property_proof_tree_depth_20.circom`](circuit/r2_list_membership_property_proof_tree_depth_20.circom): the circuit.
- [`../../parameters/r2-list-membership-property-proof/`](../../parameters/r2-list-membership-property-proof/): verification key, circuit build files and provenance page.
- [`../../vectors/r2-list-membership-property-proof.json`](../../vectors/r2-list-membership-property-proof.json): test vectors for both libraries.

## Run it

- `make build`, then `make test`.
- `.venv312/bin/python tools/run_all_gates.py --include-slow --only gate_c2_7_`: real proofs for R2 (and R3), including the check that R2 shows no nickname.
- `.venv312/bin/python tools/run_all_gates.py --include-slow --only gate_c2_1_`: the relation test against the compiled circuit.

## Status

Alpha. Development parameters (one local setup contribution), no independent review. Python and JavaScript give the same verdict on every test vector.
