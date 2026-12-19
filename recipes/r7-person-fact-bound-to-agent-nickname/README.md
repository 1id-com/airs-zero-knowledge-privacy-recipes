# R7 Bound Fact

Draft: Section 5.7 and Appendix B ("Bound Fact (R7)") of [draft-drake-agent-identity-privacy](https://github.com/1id-com/draft-drake-agent-identity-privacy).

**What it does.** Bind a fact that a person's wallet has verified (for example "over 18", from a credential) to this purchase and to this agent's nickname at this shop. The binding is SHA-256(challenge || nickname), each value encoded as 32 octets. The wallet places the binding in the verifier nonce of its presentation (for SD-JWT, the nonce of the key binding JWT); the shop recomputes the binding and compares.

**Relation (Appendix B).** binding = SHA-256(challenge || nickname), with each value encoded as 32 octets. The shop makes the challenge for one purchase and accepts it once, and it checks the audience and the holder proof that the credential format carries.

## Use it

Python:

```python
from airs_zero_knowledge_privacy_recipes import compute_bound_fact_binding_hexadecimal, is_bound_fact_binding_correct_for_challenge_and_nickname

binding = compute_bound_fact_binding_hexadecimal(challenge, nickname)                  # the wallet, with the challenge of this purchase and the agent's nickname
ok = is_bound_fact_binding_correct_for_challenge_and_nickname(binding_from_the_nonce, challenge, nickname)   # the shop
```

Both values are field elements (integers below the BN254 scalar field prime); anything else is refused. JavaScript has the same three functions (`compute_bound_fact_binding_octets`, `compute_bound_fact_binding_hexadecimal`, `is_bound_fact_binding_correct_for_challenge_and_nickname`).

## What it does NOT do

- The recipe adds the binding and nothing more. It does not verify the credential, the person or the wallet: the credential format's own checks (signature, audience, holder proof) stay the shop's job.
- How well the person's own credential resists comparison across shops depends on its format. A format whose presentations repeat a value everywhere carries the very correlator that R1 removes.
- Whether the person has authorized this agent to act is a separate question: see R10 and R15.
- The shop must make a fresh challenge for each purchase and accept it once; the recipe does not keep that record.

## Files

- [`python/bound_fact_binding.py`](python/bound_fact_binding.py) and [`javascript/bound_fact_binding.mjs`](javascript/bound_fact_binding.mjs): the binding and its constant-time check.
- [`../../vectors/r7-person-fact-bound-to-agent-nickname.json`](../../vectors/r7-person-fact-bound-to-agent-nickname.json): test vectors for both libraries.

## Run it

- `make build`, then `make test` (the gate for R7 is not slow).
- `.venv312/bin/python tools/run_all_gates.py --only gate_c1_6_`: the binding in both languages.

## Status

Alpha. This recipe has no proof and no parameters. Python and JavaScript give the same verdict on every test vector.
