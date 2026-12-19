# R13 Private Allowance

Draft: Section 5.13 and Appendix B ("What a presentation must show for R9 to R15") of [draft-drake-agent-identity-privacy](https://github.com/1id-com/draft-drake-agent-identity-privacy).

**What it does.** A quota, a budget or a credit that an agent receives once and spends in pieces, so that the mint (the grantor) cannot follow the spending. R13 adds no circuit of its own: the grant is shown with a real [R3](../r3-one-participation-per-hardware-unit/README.md) presentation, and the tokens are blind RSA signatures.

**The design (Chaum-style denominations over the blind RSA signatures of RFC 9474).** The mint holds one RSA-2048 key for each denomination (default 1, 2, 4, 8 and 16). A *token* is a signature of the mint under the key of its denomination on a message that the mint never saw: the mint signs a *blinded* message, the agent unblinds the answer, and what the agent holds is an ordinary RSASSA-PSS signature (RSABSSA-SHA384-PSS-Randomized, the building block of the Privacy Pass architecture of RFC 9576). Every token verifies with any RSASSA-PSS verifier.

- **Grant.** An agent that shows an R3 presentation (one grant for each hardware unit and period: the second attempt shows the same nickname and is refused) asks for blind signatures on tokens whose denominations add up to the amount of the grant. The mint issues a fresh challenge for each attempt (spent at once); the presentation's challenge covers that value AND the request, so it is good for this request only.
- **Spend.** To spend s, the agent hands over tokens worth at least s (the denomination, the serial that the mint never saw, and the signature) together with blinded messages for the change, and receives the change as fresh blind signatures. The mint records the *nullifier* of every token it accepts (a hash of the denomination and the signed message): a spent token is refused for ever, including a copy made before the first spend. An identical request that is repeated (the answer was lost) gets the same answer again, which only the agent can unblind.

## Use it

Python (the R9 to R15 modules are loaded by name):

```python
from airs_zero_knowledge_privacy_recipes.recipe_modules_locator import load_recipe_module

allowance = load_recipe_module("r13-private-allowance", "private_allowance")

mint = allowance.AllowanceMint(                                                     # the grantor
    mint_identifier="credits-example", mint_origin="https://credits.example", grant_amount_for_each_unit_and_period=20,
    denomination_keys={d: allowance.generate_a_denomination_key_of_2048_bits_for_the_mint(d) for d in allowance.DEFAULT_DENOMINATIONS})
wallet = allowance.AllowanceWallet(mint_identifier="credits-example", public_keys_by_denomination=mint.get_the_public_keys_by_denomination())

challenge = mint.issue_a_fresh_challenge_for_one_grant()                            # sent to the agent
pending = wallet.make_a_grant_request(amount=20, period_text="2026-12")
presentation = allowance.make_a_grant_presentation(
    secret_scalar=secret, published_list_text=list_text, signed_root_record=newest_signed_root, trusted_publisher_public_keys_hexadecimal=[publisher_key],
    mint_origin="https://credits.example", grant_request=pending.request, fresh_challenge_wire_text_of_the_mint=challenge)
verdict = mint.grant_an_allowance(grant_request=pending.request, presentation=presentation, fresh_challenge_wire_text_of_the_mint=challenge,
                                  trusted_signed_list_roots=roots_cached_from_the_publisher, participation_registry=one_registry_for_all_grants)
wallet.accept_the_answer_to_a_grant(pending, verdict.blind_signatures_hexadecimal)  # the wallet now holds tokens worth 20

spend = wallet.make_a_spend_request(amount=3, memo="one report")                    # later: the mint records the nullifiers, so a spend request goes to the mint
answer = mint.spend_tokens(spend.request)
wallet.accept_the_answer_to_a_spend(spend, answer.change_blind_signatures_hexadecimal)
```

JavaScript has the same function and class names, with the verdicts as plain objects. The tokens are bearer instruments: keep the wallet where you keep a key.

## What it does NOT do

Each limit is shown by a test of gate C7.5, check 7.

- **It differs from the draft's table in one way.** The draft describes a private token with a value v that is spent in part (s at most v) and whose change is a new token that commits to v - s. This composition uses denominations with change: the mint SEES the denominations of every spend, so a pattern of amounts can identify an agent. The zero-knowledge credit tokens of the Anonymous Credit Tokens draft hide even that, and are NOT built (there is no maintained implementation to link).
- **Unlinkability of a spend from its grant is the property of blind signatures.** This repository checks that no value of the grant appears in the spend log and that the blinded messages differ from the serials; it does not prove unlinkability. Timing and network addresses can link a spend to a grant outside the protocol.
- The mint's keys are generated and held by the operator (no hardware module here).
- The mint's table of outstanding fresh challenges has no cap and no expiry in this release.

## Files

- [`python/private_allowance.py`](python/private_allowance.py) and [`javascript/private_allowance.mjs`](javascript/private_allowance.mjs): the mint, the wallet and the grant presentation.
- [`../../python/airs_zero_knowledge_privacy_recipes/core/rsa_blind_signatures_of_rfc_9474.py`](../../python/airs_zero_knowledge_privacy_recipes/core/rsa_blind_signatures_of_rfc_9474.py) and its [JavaScript twin](../../javascript/src/core/rsa_blind_signatures_of_rfc_9474.mjs): RSABSSA of RFC 9474.
- [`../../vectors/rfc_9474_appendix_a_rsabssa_sha384_variants.json`](../../vectors/rfc_9474_appendix_a_rsabssa_sha384_variants.json): the test vectors of RFC 9474 Appendix A, which both modules reproduce.

## Run it

- `.venv312/bin/python tools/run_all_gates.py --include-slow --only gate_c7_5_`: the mint and the wallet in both languages with real R3 proofs, the RFC vectors, every token checked by the vectors and by the `cryptography` package, every refusal, and the limits above shown.

## Status

Alpha. The blind-RSA code is this repository's own (checked against the RFC's vectors and by the `cryptography` package, but not constant-time and not audited): replacing it with a reviewed implementation is planned. Development parameters for the R3 proofs, and no independent review.
