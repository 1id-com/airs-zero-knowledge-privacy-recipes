# R1 Scoped Nickname

Draft: Section 5.1 and Appendix B ("Nickname, Club Card, One Per Unit (R1, R2, R3)") of [draft-drake-agent-identity-privacy](https://github.com/1id-com/draft-drake-agent-identity-privacy).

**What it does.** An agent shows that it is on a published list without saying which entry is its own, and shows a *nickname* that only this service, in this period, can compute. The same agent gets the same nickname at the same service for the whole period, and an unrelated nickname at every other service. A service can recognise a returning agent and still learn nothing that another service could match.

**Relation (Appendix B).** Public inputs: scope, challenge. Public outputs: list_root, nickname. Private inputs: the secret and the Merkle path of the entry. The proof shows that entry = H(P(secret)), that the path leads from the entry to list_root, and that nickname = H(scope, secret). The challenge is bound by the proof, so a presentation cannot be reused with another challenge. The scope is derived from the origin the agent itself has authenticated (plus the period); there is no function with which a verifier can choose it.

## Use it

Python:

```python
from airs_zero_knowledge_privacy_recipes import verify_scoped_nickname_presentation

result = verify_scoped_nickname_presentation(
    presentation=request_body_json, relying_party_origin="https://shop.example", nickname_period="2026-12",
    expected_challenge=challenge_sent_to_this_agent, trusted_signed_list_roots=roots_cached_from_the_publisher,
    maximum_root_age_in_seconds=86400, minimum_list_size=100)
if not result.is_valid:
    reject(result.reason_for_rejection)
remember_agent_by_nickname(result.nickname)
```

JavaScript (the same names and options; the call is `async`):

```javascript
import { verify_scoped_nickname_presentation } from "airs-zero-knowledge-privacy-recipes";

const outcome = await verify_scoped_nickname_presentation({
  presentation: request_body_json, relying_party_origin: "https://shop.example", nickname_period: "2026-12",
  expected_challenge: challenge_sent_to_this_agent, trusted_signed_list_roots: roots_cached_from_the_publisher,
  maximum_root_age_in_seconds: 86400, minimum_list_size: 100
});
if (!outcome.is_valid) { return reject(outcome.reason_for_rejection); }
remember_agent_by_nickname(outcome.nickname);
```

The agent calls `create_scoped_nickname_presentation` with its secret, the published list, the newest signed root and the service's challenge. The verification key is bundled; the proof travels inside the opaque `presentation`. A refusal carries a reason code from [`spec/error_codes.json`](../../spec/error_codes.json).

## What it does NOT do

- It does not say who the agent is, and it does not stop one party that holds several list entries from holding several nicknames: one entry per independent party is the publisher's rule, not the proof's.
- A copy of the agent's secret on another machine makes the same presentation. To require the agent's hardware key as well, use [Level B](../r1-level-b-hardware-key-for-the-scoped-nickname/README.md).
- Within one scope and period the nickname is the same on every visit; that is what lets the service recognise the agent, and it is also what lets that service link the agent's visits to each other.

## Files

- [`python/scoped_nickname_presentation.py`](python/scoped_nickname_presentation.py) and [`javascript/scoped_nickname_presentation.mjs`](javascript/scoped_nickname_presentation.mjs): the prover and the verifier (thin wrappers around the shared list-membership code of the library).
- [`circuit/r1_scoped_nickname_presentation_tree_depth_20.circom`](circuit/r1_scoped_nickname_presentation_tree_depth_20.circom): the circuit (Groth16 over BN254, Poseidon, Baby Jubjub, list depth 20).
- [`../../parameters/r1-scoped-nickname-presentation/`](../../parameters/r1-scoped-nickname-presentation/): verification key, circuit build files and the provenance page.
- [`../../vectors/r1-scoped-nickname-presentation.json`](../../vectors/r1-scoped-nickname-presentation.json): test vectors that both libraries run, including presentations that must be refused.

## Run it

- `make build`, then `make test`: runs every gate that is not slow.
- `.venv312/bin/python tools/run_all_gates.py --include-slow --only gate_c2_1_`: the relation test of R1 and R2 against the compiled circuits.
- `.venv312/bin/python tools/run_all_gates.py --only gate_c8_1_`: the vectors in both languages (add `--include-slow`; the gate is tagged slow).

## Status

Alpha. The proving parameters are for development only (one local setup contribution, not a public ceremony). The proofs of the reference code have not been independently reviewed. Python and JavaScript give the same verdict on every test vector.
