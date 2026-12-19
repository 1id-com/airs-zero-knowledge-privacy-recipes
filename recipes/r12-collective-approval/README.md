# R12 Collective Approval

Draft: Section 5.12 and Appendix B ("What a presentation must show for R9 to R15") of [draft-drake-agent-identity-privacy](https://github.com/1id-com/draft-drake-agent-identity-privacy).

**What it does.** An action needs approval from N of M independent parties, or from a stated combination of roles. The service learns that the rule was met, not who approved. R12 adds no circuit of its own. It has two forms, as in the draft.

**Form 1: counted nicknames.** Each approver shows an [R3](../r3-one-participation-per-hardware-unit/README.md) presentation for the approvers' list *of its role*, with the campaign of the exact action (the campaign is made from a digest of the action's text), so its nickname at this service for this action is the same however often it tries. An `ApprovalCollector` counts each nickname ONCE, across all roles, and says when the rule is met (for example 2 approvals from role `finance` and 1 from role `security`). Everyone who sees the proofs sees nicknames, never which list entry is whose.

**Form 2: one threshold signature.** The approvers' group holds an Ed25519 key that a trusted dealer shared with FROST (RFC 9591). Any t of the n approvers jointly make ONE ordinary Ed25519 signature that does not say who signed. The signed message names the action, the service, an expiry and the nickname of the agent that may use the approval. The agent shows the approval together with an [R1](../r1-scoped-nickname-presentation/README.md) presentation (a real zero-knowledge proof) whose challenge covers the action and the signature. The service checks the signature with the standard Ed25519 verification of the `cryptography` package (in JavaScript, Node's own `crypto`); nothing in the service knows FROST.

## Use it

Python (the R9 to R15 modules are loaded by name). Form 1:

```python
from airs_zero_knowledge_privacy_recipes.recipe_modules_locator import load_recipe_module

collective_approval = load_recipe_module("r12-collective-approval", "collective_approval")

collector = collective_approval.ApprovalCollector(                                   # the service, for one action
    action_text="pay invoice 4711 to supplier 12", required_approvals_by_role={"finance": 2, "security": 1},
    verifier_origin="https://pay.example", trusted_signed_list_roots_by_role=roots_of_each_roles_approvers_list)
challenge = collector.issue_a_fresh_challenge_for_one_approver()                     # sent to one approver

presentation = collective_approval.create_an_approval_presentation(                   # the approver
    secret_scalar=secret, published_list_text=list_text, signed_root_record=newest_signed_root, trusted_publisher_public_keys_hexadecimal=[publisher_key],
    verifier_origin="https://pay.example", action_text="pay invoice 4711 to supplier 12", role_name="finance", fresh_challenge_wire_text_of_the_collector=challenge)
verdict = collector.submit_an_approval(role_name="finance", fresh_challenge_wire_text=challenge, presentation=presentation)
if collector.is_the_rule_met():
    do_the_action()
```

Form 2: the approvers make the signature (`make_the_message_that_the_approvers_sign`, then the FROST rounds of [`core/frost_ed25519_sha512_threshold_signatures_of_rfc_9591.py`](../../python/airs_zero_knowledge_privacy_recipes/core/frost_ed25519_sha512_threshold_signatures_of_rfc_9591.py); `sign_a_message_with_the_given_signers_in_one_process` runs all the signers in one process, for tests and demonstrations). The agent calls `create_the_presentation_that_uses_an_approval`, and the service calls `verify_the_use_of_a_threshold_approval(group_public_key_octets=..., action_text=..., approval_signature_octets=..., claimed_agent_nickname_wire_text=..., service_origin=..., not_after_unix_seconds=..., presentation=..., fresh_challenge_wire_text_of_the_service=..., trusted_signed_list_roots=...)`.

JavaScript has the same function and class names, with the verdicts as plain objects.

## What it does NOT do

Each limit is shown by a test of gate C7.4 (check 3 for the first, check 7 for the others).

- **One party with several list entries counts several times and can approve alone.** The publisher admits one entry for each independent party; nothing in these proofs can tell that two entries have one owner.
- **FROST key generation here is a dealer's:** the dealer sees the group secret key for a moment (no distributed key generation), and the FROST arithmetic here is not constant-time.
- **The approvers of form 2 are known to the coordinator** who collects their shares (by identifier); only a reader of the finished signature cannot tell them apart. The library does not authenticate the participants' messages: the channel is the application's (RFC 9591, Section 5).

## Files

- [`python/collective_approval.py`](python/collective_approval.py) and [`javascript/collective_approval.mjs`](javascript/collective_approval.mjs): both forms.
- [`../../python/airs_zero_knowledge_privacy_recipes/core/frost_ed25519_sha512_threshold_signatures_of_rfc_9591.py`](../../python/airs_zero_knowledge_privacy_recipes/core/frost_ed25519_sha512_threshold_signatures_of_rfc_9591.py) and its [JavaScript twin](../../javascript/src/core/frost_ed25519_sha512_threshold_signatures_of_rfc_9591.mjs): FROST(Ed25519, SHA-512).
- [`../../vectors/rfc_9591_appendix_e1_frost_ed25519_sha512.json`](../../vectors/rfc_9591_appendix_e1_frost_ed25519_sha512.json): the test vectors of RFC 9591 Appendix E.1, which both FROST modules reproduce.

## Run it

- `.venv312/bin/python tools/run_all_gates.py --include-slow --only gate_c7_4_`: both forms in both languages with real R3 and R1 proofs, FROST against the RFC vectors, the finished signature checked by two standard Ed25519 verifiers, every refusal, and the limits above shown.

## Status

Alpha. The FROST code is this repository's own (checked against the RFC's vectors and standard verifiers, but not constant-time and not audited): replacing it with a reviewed implementation is planned. Development parameters for the R1 and R3 proofs, and no independent review.
