# R14 Sealed Evidence

Draft: Section 5.14 and Appendix B ("What a presentation must show for R9 to R15") of [draft-drake-agent-identity-privacy](https://github.com/1id-com/draft-drake-agent-identity-privacy).

**What it does.** Commit to a record without publishing it, have a public log witness the commitment, and later disclose chosen claims of the record. The verifier learns the chosen claims, that the record existed no later than the log's tree head, and that the party that logged it is the party that is disclosing it. R14 adds no circuit of its own: the party shows real [R1](../r1-scoped-nickname-presentation/README.md) presentations, and the log and the disclosures follow RFC 9162 and RFC 9901.

**The flow.**

1. **Commit.** The party writes a record of claims (name to text value). Every claim gets its own fresh 32-octet salt and becomes a *disclosure* in the form of RFC 9901 Section 4.2.1: base64url of the UTF-8 JSON array `["<salt>", "<claim name>", "<value>"]`; its digest is the base64url SHA-256 of the disclosure text (Section 4.2.3). The record's commitment is the tree hash (RFC 9162) of the claims' digests, sorted so that the order of the claims is not visible. Nobody can test a guess at a claim against the commitment: every guess needs the claim's salt.
2. **Log.** The party shows an R1 presentation (it belongs to one entry of the agents' list and shows the nickname at the log's scope) whose challenge covers the record commitment. The log checks it and appends the entry (nickname, commitment, claim count) to an append-only log in the form of RFC 9162: a Merkle tree with signed tree heads (Ed25519), inclusion proofs and consistency proofs.
3. **Disclose.** Later the party sends the disclosures of the claims it chooses (with their paths in the record's tree), the log entry with its inclusion proof and tree head, and a NEW R1 presentation (the same nickname, because the nickname at the log's scope is a fixed function of the party's secret) whose challenge covers the disclosure.

## Use it

Python (the R9 to R15 modules are loaded by name):

```python
from airs_zero_knowledge_privacy_recipes.recipe_modules_locator import load_recipe_module

sealed_evidence = load_recipe_module("r14-sealed-evidence", "sealed_evidence")

log = sealed_evidence.SealedEvidenceLog("evidence-log-example", signing_seed_octets_of_the_operator)       # the log operator
record = sealed_evidence.seal_a_record_of_claims({"inspection": "passed", "date": "2026-12-01", "site": "plant 4"})   # the party

# 1. commit and log: the log sends a fresh challenge; the presentation covers this commitment
challenge = sealed_evidence.make_the_challenge_that_covers_a_record_commitment(fresh_challenge_of_the_log, record.record_commitment_octets, record.claim_count)
presentation = sealed_evidence.create_the_presentation_that_goes_with_a_challenge(
    secret_scalar=secret, published_list_text=list_text, signed_root_record=newest_signed_root, trusted_publisher_public_keys_hexadecimal=[publisher_key],
    log_origin="https://log.example", challenge_wire_text=challenge)
verdict = sealed_evidence.verify_a_submission_and_append_it_to_the_log(                                    # the log operator
    log=log, presentation=presentation, record_commitment_octets=record.record_commitment_octets, claim_count=record.claim_count,
    fresh_challenge_wire_text_of_the_log=fresh_challenge_of_the_log, log_origin="https://log.example", trusted_signed_list_roots=roots)

# 3. later: disclose only the chosen claims; the verifier calls
bundle = record.make_a_disclosure_bundle_for_chosen_claims(["inspection"])
# verify_a_disclosure_of_sealed_evidence(disclosure_bundle=bundle, disclosure_presentation=..., entry_octets=..., entry_index=..., inclusion_path_hexadecimal_texts=...,
#   tree_head=..., trusted_log_identifier=..., trusted_log_public_key_hexadecimal=..., fresh_challenge_wire_text_of_the_verifier=..., log_origin=..., trusted_signed_list_roots=...)
```

`log.sign_a_tree_head_for_the_current_tree()`, `log.make_an_inclusion_proof_as_hexadecimal_texts(...)` and `log.make_a_consistency_proof_as_hexadecimal_texts(...)` give a monitor and a verifier what they need; `verify_that_a_later_tree_head_extends_an_earlier_one_or_refuse` is how a monitor compares tree heads. JavaScript has the same function and class names, with the verdicts as plain objects.

## What it does NOT do

Each limit is shown by a test of gate C7.6, check 7.

- **It differs from the draft's table in one way.** The draft says that a stated predicate holds of the record. This composition discloses claims exactly or not at all: it cannot prove a statement ABOUT a hidden value (a range, an order, "at least"). That needs a zero-knowledge range-proof system (the draft names Longfellow ZK) and is not built.
- The number of claims of a record is visible (the tree size); there are no decoy digests.
- **The log's time is its own word** (a signed timestamp). Monitors that compare tree heads (consistency proofs) cross-check it; one log operator can lie about time to a verifier that never compares tree heads.
- The signed tree head is a simplified format of this repository (Ed25519 over a fixed text), NOT the wire format of RFC 9162 Section 4.10.
- Claim values are TEXT (a caller writes a number as text).

## Files

- [`python/sealed_evidence.py`](python/sealed_evidence.py) and [`javascript/sealed_evidence.mjs`](javascript/sealed_evidence.mjs): the record, the log, the submission and the disclosure.
- [`../../python/airs_zero_knowledge_privacy_recipes/core/merkle_tree_hash_and_proofs_of_rfc_9162.py`](../../python/airs_zero_knowledge_privacy_recipes/core/merkle_tree_hash_and_proofs_of_rfc_9162.py) and its [JavaScript twin](../../javascript/src/core/merkle_tree_hash_and_proofs_of_rfc_9162.mjs): the tree hash and the inclusion and consistency proofs of RFC 9162.

## Run it

- `.venv312/bin/python tools/run_all_gates.py --include-slow --only gate_c7_6_`: the log checked against an independent recursive oracle, disclosures of RFC 9901 and real R1 presentations in both languages, every refusal, and the limits above shown.

## Status

Alpha. The tree code is this repository's own, checked against an oracle that the gate writes separately. Development parameters for the R1 proofs, and no independent review.
