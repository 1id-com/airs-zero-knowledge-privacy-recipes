# R15 Private Delegation

Draft: Section 5.15 and Appendix B ("What a presentation must show for R9 to R15") of [draft-drake-agent-identity-privacy](https://github.com/1id-com/draft-drake-agent-identity-privacy).

**What it does.** An *authority* delegates a permission to a party, who may pass it on to others. The service that finally checks the permission learns the authority at the top and what the list permits, and NOT the parties in between. R15 adds no circuit of its own: the service verifies a real [R2](../r2-list-membership-property-proof/README.md) list-membership proof.

**How it works.**

- A *link* is a credential from a delegator to a delegate: ECDSA P-256 with SHA-256 (keys are JSON Web Keys, as in Level B) over the delegate's key, the permitted actions, an expiry, a serial and a flag that says whether the delegate may pass the permission on. A *chain* starts at the authority's key.
- The authority's *registrar* checks a chain: the signatures, that each delegate is the next delegator, that every link except the last may be passed on, expiry, revocation, that the INTERSECTION of the permitted actions covers the requested action (a link that lists more than the link above it adds nothing), and a maximum depth. When the final delegate proves that it holds the key of the last link (it signs the enrolment request), the registrar puts the final delegate's list entry (the entry of its AIRS secret, as for any list) into the *capability list* of that action, and publishes a new signed root.
- The *service* then verifies only an R2 membership proof for that list, tied to the request by a challenge that covers the action and the request text. It sees no link, no key of a party in the middle and no serial.

## Use it

Python (the R9 to R15 modules are loaded by name):

```python
from airs_zero_knowledge_privacy_recipes.recipe_modules_locator import load_recipe_module

delegation = load_recipe_module("r15-private-delegation", "private_delegation")

authority_private_key, authority_public_jwk = delegation.generate_a_p256_key_pair_for_a_party_of_a_delegation()
registrar = delegation.DelegationRegistrar(authority_public_jwk=authority_public_jwk)               # the authority's registrar

link = delegation.create_a_delegation_link(                                                         # authority to a first delegate
    delegator_private_key_pem_text=authority_private_key, delegate_public_jwk=first_delegates_public_jwk,
    permitted_actions=["sign-purchase-orders"], not_after_unix_seconds=expiry, may_be_passed_on=True)
# ... the first delegate makes a link to the next in the same way; the last delegate enrols with the whole chain:
request = delegation.make_an_enrolment_request(delegate_private_key_pem_text=last_delegates_private_key, chain=[link, next_link],
                                               requested_action="sign-purchase-orders", list_entry_wire_text=entry_of_the_delegates_airs_secret)
verdict = registrar.enrol_the_final_delegate(request)                                              # on the capability list now: verdict.is_enrolled

list_text, signed_root_record = registrar.get_the_capability_list("sign-purchase-orders")          # published; the service trusts its signed roots
presentation = delegation.create_the_presentation_for_a_delegated_request(                          # the delegate, at the service
    secret_scalar=secret, published_list_text=list_text, signed_root_record=signed_root_record,
    list_publisher_public_key_hexadecimal=registrar.list_publisher_public_key_hexadecimal, requested_action="sign-purchase-orders",
    request_text="PO 8812", fresh_challenge_wire_text_of_the_service=challenge)
accepted = delegation.verify_a_delegated_request(                                                   # the service
    requested_action="sign-purchase-orders", request_text="PO 8812", presentation=presentation, fresh_challenge_wire_text_of_the_service=challenge,
    trusted_signed_list_roots=roots_of_the_capability_list)
```

`registrar.revoke_a_link(serial)` and `registrar.remove_the_delegates_whose_links_have_expired()` take effect when the service trusts the new signed root and no older one. JavaScript has the same function and class names, with the verdicts as plain objects.

## What it does NOT do

Each limit is shown by a test of gate C7.7, check 7.

- **The registrar learns the whole chain** (every key and every link). A chain that stays hidden even from the verifier of the delegation needs a circuit that checks the links in zero knowledge; that is not built. The draft's table describes the chain as checked inside the presentation; here the registrar checks it, and the service checks only the capability list.
- **The capability list is only as private as it is large.** The service's minimum list size (default 100) is what keeps the delegate among many.
- A removal (revocation or expiry) takes effect only when the service trusts the new signed root and no older one.
- The registrar's state is held in memory (a deployment keeps it in a database: that is a different component), and the library does not hold a private key of any party.

## Files

- [`python/private_delegation.py`](python/private_delegation.py) and [`javascript/private_delegation.mjs`](javascript/private_delegation.mjs): the links, the chain, the registrar, and the presentation and verification of a delegated request.
- It uses the R2 parameters in [`../../parameters/r2-list-membership-property-proof/`](../../parameters/r2-list-membership-property-proof/).

## Run it

- `.venv312/bin/python tools/run_all_gates.py --include-slow --only gate_c7_7_`: chains of P-256 links checked by an independent oracle, the registrar enrolling a delegate, the service seeing only an R2 proof, every refusal, and the limits above shown.

## Status

Alpha. Development parameters for the R2 proofs, and no independent review.
