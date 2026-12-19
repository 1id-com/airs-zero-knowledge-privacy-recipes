# R10 Same Subject (Python only)

Draft: Section 5.10 and Appendix B ("What a presentation must show for R9 to R15") of [draft-drake-agent-identity-privacy](https://github.com/1id-com/draft-drake-agent-identity-privacy).

**What it does.** Credentials from DIFFERENT issuers (for example an insurer and a regulator) are shown to be about ONE subject, without saying who. The credentials are AnonCreds credentials (the `anoncreds` 0.2.3 library, behind the interface of [R9](../r9-hidden-qualification/README.md)), and the agent is a member of an AIRS list and proves it with a real R1 or R2 presentation, as in R9.

**The binding.** Every AnonCreds credential is issued to a commitment to the wallet's *link secret*; a presentation that shows several credentials proves, in ONE proof, knowledge of one link secret behind all of them. A service that accepts a presentation of an insurer's credential and a regulator's credential therefore knows that one holder of one link secret is behind both. A wallet that holds credentials of two different subjects (two link secrets) cannot make that proof for a mixture: the library says the proof is invalid (`credential_proof_invalid`).

**Issuance is bound to an AIRS presentation.** The issuer's offer carries a nonce. The wallet makes its credential request (which commits to its link secret) and then a REAL R1 presentation whose challenge covers the offer's nonce and the digest of the request. The issuer verifies that presentation (the requester is a member of the agents' list, and its nickname at the issuer's scope is the same however often it asks) and issues only then, and only once for each nickname and credential definition (the issuer's rule "one credential per agent"). A request other than the one covered, a replayed presentation, an unlisted agent and a second request of the same nickname are each refused.

## Use it

Python (install the package with the `anoncreds` extra; the R9 to R15 modules are loaded by name):

```python
from airs_zero_knowledge_privacy_recipes.recipe_modules_locator import load_recipe_module

same_subject = load_recipe_module("r10-same-subject", "same_subject")

requirement = same_subject.make_the_requirement_of_two_credentials_about_one_subject(
    first_slot=insurance_slot, second_slot=licence_slot, maximum_age_of_a_status_list_in_seconds=86400)   # slots as in R9

# the wallet, with ONE link secret behind both credentials:
presentation = same_subject.create_a_same_subject_presentation(requirement=requirement, **arguments_of_r9_for_the_wallet)
# the service:
verdict = same_subject.verify_a_same_subject_presentation(requirement=requirement, **arguments_of_r9_for_the_verifier)
```

The arguments are those of `create_a_hidden_qualification_presentation` and `verify_a_hidden_qualification_presentation` of R9, and the verdict is the verdict of R9. For issuance, the issuer is an `IssuerThatBindsIssuanceToAnAgentsListPresentation`; the wallet calls `create_the_request_and_the_presentation_that_ask_for_a_credential` and, when the credential arrives, `process_an_issued_credential_in_the_wallet`.

## What it does NOT do

- **It does not deliver "all in one proof".** The draft's table for R10 says that every credential shown commits to the same hidden binding and that the AIRS entry is on the path, all in one proof. Here there are two proofs (a Camenisch-Lysyanskaya proof of AnonCreds and a Groth16 proof of this repository), and the only tie between an AIRS agent and a link secret is the issuer's rule that a credential is issued to the agent whose presentation covered the request. After issuance NOTHING ties the link secret to the AIRS secret: a lender that holds credentials and their link secret can answer a borrower's challenge with a valid AnonCreds proof, and a borrower with its own AIRS membership then passes. Only a proof that ties the link secret to the AIRS secret in one proof (Longfellow-style) would stop that; it is not built. Gate C7.2, check 6, shows the limit with a test.
- The issuer learns the nickname of the agent at its own scope, and the service learns which issuers' credentials it asked for.
- It inherits every limit of [R9](../r9-hidden-qualification/README.md#what-it-does-not-do), including the laxness of the AnonCreds library about predicate values (the module reads what the proof really proves).
- Python only in release 0.1, as R9.

## Files

- [`python/same_subject.py`](python/same_subject.py): the two-slot requirement, the presentation, and the issuance bound to an AIRS presentation. It reaches the credential library only through the interface of R9.
- [`LINKED_LIBRARIES.json`](LINKED_LIBRARIES.json): the library that R10 links, its version and its licence.

## Run it

- `.venv312/bin/python tools/run_all_gates.py --include-slow --only gate_c7_2_`: R10 with real AnonCreds credentials of two issuers and real R1 proofs: the issuance bound to an AIRS presentation (and its refusals), the same-subject presentation, the mixture of two subjects (refused), and the lender limit shown.

## Status

Alpha. Development parameters for the R1 proofs, and no independent review of the composition.
