# R5 Break-Glass Seal (experimental)

Draft: Section 5.5 and Appendix B ("Break-Glass Seal (R5)") of [draft-drake-agent-identity-privacy](https://github.com/1id-com/draft-drake-agent-identity-privacy).

**EXPERIMENTAL.** The box construction of R5 has not been independently reviewed, and the proving parameters are for development only. Do not use R5 to protect anything real.

**What it does.** The agent proves, as in R1, that it is on a published list under a scoped nickname, and adds a *box* in which its canonical identifier is sealed for the Disclosure Agent that the service's published policy names. The service and everybody else see only the nickname and a box that they cannot open. The Disclosure Agent opens a box only if the conditions it has published are met, and records each opening. Most services do not need this recipe: R8 turns away a harmful agent without anyone learning who it is. Use R5 only where a law or a contract requires a way to reach the party behind an agent.

**Relation (Appendix B).** As R1, with entry = H(H(P(secret)), v), where v is the canonical identifier encoded as a number below the size of the field; the list publisher computes the entry from the commitment and the identifier it has authenticated. The proof adds a public input pk (the Disclosure Agent's public key, which the service checks against its own published policy) and a public output box, and shows that box = Enc(pk, v; r) for fresh private randomness r (Diffie-Hellman on Baby Jubjub followed by a Poseidon-based stream cipher).

## Use it

Python (the service reads the Disclosure Agent's key from its OWN published policy, never from the presentation):

```python
from airs_zero_knowledge_privacy_recipes import create_sealed_identifier_presentation, verify_sealed_identifier_presentation

result = verify_sealed_identifier_presentation(
    presentation=body, relying_party_origin="https://shop.example", nickname_period="2026-12", expected_challenge=challenge,
    disclosure_agent_public_key=POLICY_KEY, trusted_signed_list_roots=roots)
if not result.is_valid:
    reject(result.reason_for_rejection)
keep(result.nickname, result.box)      # the box goes to the Disclosure Agent only on a request that the agent's rules allow
```

The agent calls `create_sealed_identifier_presentation` with its secret, its canonical identifier (`urn:aid:...`), a list whose entries the publisher made as sealed-identifier entries, and the same options. JavaScript has the same names.

The Disclosure Agent's secret key is held in shares (Shamir), so that no single party can open a box. The library has the share arithmetic, the partial openings, a test-grade Disclosure Agent and its hash-chained request log. The demonstration `make demo-r5` runs the whole story for real: two robots visit a shop; the key exists only as five shares held by five parties, and three must answer for a box to open; the shop asks the Disclosure Agent four times (refused without a court order; the conditions are met but only two of the five holders can be reached, so the box does not open; opened when three answer; refused for the box of the other robot, which the order does not name), an outsider with a copy of the order asks once (refused: not on the list of accepted requesters), and all five requests are in the log (about 35 seconds, 3 real proofs).

## What it does NOT do

- The conditions of a real Disclosure Agent, and the check that a court order is genuine, are not in the library: the demonstration uses a plain text for the order, and says so on the screen.
- The seal is only as separate as the roles are: a party that is both the service and the Disclosure Agent, or that colludes with it, can open its own boxes.
- The key of the Disclosure Agent exists only for this recipe. It is not an escrow or succession key of the registry and must never be one.
- The seal gives no party any ability to read or alter communications.

## Files

- [`python/sealed_identifier_for_disclosure_agent.py`](python/sealed_identifier_for_disclosure_agent.py) and [`javascript/sealed_identifier_for_disclosure_agent.mjs`](javascript/sealed_identifier_for_disclosure_agent.mjs): the prover and the verifier.
- [`circuit/r5_sealed_identifier_for_disclosure_agent_tree_depth_20.circom`](circuit/r5_sealed_identifier_for_disclosure_agent_tree_depth_20.circom): the circuit.
- [`../../parameters/r5-sealed-identifier-for-disclosure-agent/`](../../parameters/r5-sealed-identifier-for-disclosure-agent/): verification key, circuit build files and provenance page.
- [`../../vectors/r5-sealed-identifier-for-disclosure-agent.json`](../../vectors/r5-sealed-identifier-for-disclosure-agent.json): test vectors for both libraries.

## Run it

- `make build`, then `make demo-r5`: the worked example.
- `.venv312/bin/python tools/run_all_gates.py --include-slow --only gate_c5_`: the relation test, the named tests, the publisher's sealed lists, the agreement of the two libraries and the demonstration.

## Status

Experimental (see above). Development parameters, no independent review. Python and JavaScript give the same verdict on every test vector.
