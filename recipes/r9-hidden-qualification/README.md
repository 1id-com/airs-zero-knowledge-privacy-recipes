# R9 Hidden Qualification (Python only)

Draft: Section 5.9 and Appendix B ("What a presentation must show for R9 to R15") of [draft-drake-agent-identity-privacy](https://github.com/1id-com/draft-drake-agent-identity-privacy).

**What it does.** An agent shows that it holds a credential that meets a stated requirement (for example "insured for at least 4,000,000, the policy not expired, not revoked, from a trusted issuer") WITHOUT showing the credential, its values or any identifier of it. The credential is an AnonCreds credential, made and checked by the `anoncreds` 0.2.3 library (Apache-2.0) behind a small interface of our own, and the agent is a member of an AIRS list and proves that with a real R1 (scoped nickname) or R2 (list membership) presentation of this repository. R9 adds no circuit.

**The flow.** The service sends a fresh challenge and its requirement. The agent works out its R1 nickname at the service (locally), builds the AnonCreds presentation request that the requirement dictates (predicates "attribute >= minimum", "expiry date >= today", non-revocation, restricted to the trusted credential definitions) with a nonce derived from the challenge, the nickname and a digest of the request, and answers it. Then it makes the R1 (or R2) presentation, whose challenge covers the digest of the request and the digest of the credential presentation. The service checks, cheapest first: the request that the agent says it answered is byte for byte the one the service makes itself; the credential presentation claims exactly the predicates asked, from a trusted issuer, for a status list that the service holds and that is young enough; the R1 or R2 presentation; that the nickname named is the nickname proved; and last the AnonCreds library's own verification, with the nonce recomputed from the verified nickname.

## Use it

Install the package with the `anoncreds` extra (R9 and R10 need the AnonCreds library; nothing else does). The R9 to R15 modules are loaded by name:

```python
from airs_zero_knowledge_privacy_recipes.recipe_modules_locator import load_recipe_module

hidden_qualification = load_recipe_module("r9-hidden-qualification", "hidden_qualification")

requirement = hidden_qualification.QualificationRequirement(
    slots=(hidden_qualification.CredentialSlotRequirement(
        slot_name="insurance", trusted_credential_definition_identifiers=(insurer_credential_definition_identifier,),
        minimum_integer_value_for_each_attribute=(("coverage_amount", 4000000),), attribute_name_of_the_expiry_date="policy_expiry_date",
        requires_non_revocation_proof=True),),
    maximum_age_of_a_status_list_in_seconds=86400)

verifier = hidden_qualification.HiddenQualificationVerifier(                      # the service
    requirement=requirement, issuer_public_records=records_of_the_trusted_issuers, verifier_origin="https://shop.example",
    trusted_signed_list_roots=roots_cached_from_the_publisher)
challenge = verifier.issue_a_fresh_challenge_for_one_request()                    # sent to the agent, works once

presentation = hidden_qualification.create_a_hidden_qualification_presentation(   # the wallet of the agent
    requirement=requirement, issuer_public_records=records_of_the_trusted_issuers, credential_texts_of_the_wallet=[credential_text],
    link_secret_text=link_secret_text, fresh_challenge_wire_text_of_the_verifier=challenge, form_of_the_agent_presentation="scoped-nickname",
    secret_scalar=secret, published_list_text=list_text, signed_root_record=newest_signed_root,
    trusted_publisher_public_keys_hexadecimal=[publisher_key], verifier_origin="https://shop.example")

verdict = verifier.verify_a_presentation(presentation=presentation, fresh_challenge_wire_text=challenge)
if not verdict.is_accepted:
    reject(verdict.reason_code)
```

`form_of_the_agent_presentation` is `"scoped-nickname"` (R1) or `"list-membership"` (R2). A reason code names the FIRST check that failed. A wallet that cannot meet the requirement refuses with its own code (`qualification_not_met`, `credential_expired`, `credential_revoked`, `issuer_not_trusted`, `status_list_too_old`); a cheating wallet cannot make a presentation that shows these facts, so the service sees a different code (for example `predicate_does_not_match_the_request` for a smaller threshold than asked).

## What it does NOT do

- **Nothing proves that the agent that made the credential proof is the one that made the AIRS proof.** The nonce ties the credential proof to this service's challenge and this nickname, and the challenge ties the AIRS proof to the credential proof, but a person who lends a credential and its link secret to another agent lets that agent pass: the lender can answer for the borrower. Only one proof that ties the link secret to the AIRS secret (Longfellow-style) would stop that; it is not built. Gate C7.1, check 7, shows this limit with a test.
- The service learns what it asked for, who the AnonCreds issuer is (the credential definition), and whether a nickname repeats.
- The AnonCreds library does not compare the values of the predicates that a proof proves with the values in the service's request: a proof of "coverage_amount >= 1" is accepted for a request of ">= 4000000". This module reads what the proof really proves and refuses anything that is not exactly what was asked (`predicate_does_not_match_the_request`); gate C7.1 shows that too. A nonce of the library is an 80-bit number, so the tie between a credential proof and a challenge is as strong as 80 bits.
- Python only in release 0.1: R9 links the `anoncreds` package (a Python wrapper around a Rust library), and R9 and R10 are the two recipes that have no JavaScript module.

## Files

- [`python/hidden_qualification.py`](python/hidden_qualification.py): the requirement, the wallet side, the verifier side.
- [`python/anoncreds_credential_library_behind_our_own_interface.py`](python/anoncreds_credential_library_behind_our_own_interface.py): the one place that imports `anoncreds`, behind an interface of this repository, so that a newer AnonCreds (or the AnonCreds v2 of the same project) can replace it.
- [`LINKED_LIBRARIES.json`](LINKED_LIBRARIES.json): the library that R9 links, its version and its licence.

## Run it

- `.venv312/bin/python tools/run_all_gates.py --include-slow --only gate_c7_1_`: R9 with real AnonCreds credentials and real R1 proofs: the honest wallet is accepted; the wallet that cannot meet the requirement and the cheating wallet are each refused with their own reason; the limit above (a lent credential) is shown by a test.

## Status

Alpha. Development parameters for the R1 and R2 proofs, and no independent review of the composition. R9 is a worked composition with a test, as the draft describes.
