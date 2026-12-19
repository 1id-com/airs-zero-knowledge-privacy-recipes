# Test vectors for the recipes R1 to R8 and for Level B (the hardware key)

These JSON files are the shared test vectors of the Python library and the JavaScript library
(contract RC-04 of the draft "draft-drake-agent-identity-privacy-00"). A third library in
another language can use them too: it needs no code of this repository, only the files and
the verification keys in `parameters/`.

Format name: `airs-zkpr-test-vectors-v1`. One file per recipe, named after the recipe's directory (Level B has two files, named
after its two parameter directories):

| file | recipe | holds |
|------|--------|-------|
| `r1-scoped-nickname-presentation.json` | R1 Scoped Nickname | function and presentation vectors |
| `r2-list-membership-property-proof.json` | R2 List Membership Property | function and presentation vectors |
| `r3-one-participation-per-hardware-unit.json` | R3 One Participation | function and presentation vectors |
| `r4-speed-limit-numbered-tickets.json` | R4 Speed Limit | function and presentation vectors |
| `r5-sealed-identifier-for-disclosure-agent.json` | R5 Sealed Identifier | function and presentation vectors |
| `r6-rotating-presence-tags.json` | R6 Rotating Presence Tags | function vectors only (no proof) |
| `r7-person-fact-bound-to-agent-nickname.json` | R7 Bound Fact | function vectors only (no proof) |
| `r8-invisible-reputation-presentation.json` | R8 Invisible Reputation | function and presentation vectors |
| `r1-level-b-rsa-2048-hardware-key.json` | Level B for R1, RSA-2048 hardware key (EXPERIMENTAL) | function and presentation vectors |
| `r1-level-b-p256-hardware-key.json` | Level B for R1, P-256 hardware key (EXPERIMENTAL) | function and presentation vectors |

Six other files in this folder are not test vectors of this format. Four are snapshots: `frozen_specification_snapshot_for_release_0_1_0.json`
(the frozen specification of release 0.1.0), `draft_appendix_a_examples_as_of_draft_00_2026_12_15.json` (the examples of the draft's Appendix A),
`draft_section_6_2_code_block_snapshot.json` (the code block of Section 6.2 of the draft, kept with the hash of the draft's XML that it was taken from, so
that gate C2.4 can check the API against it when the draft's XML is not beside the repository) and `draft_appendix_c_application_directory_snapshot.json`
(the 31-row application directory of Appendix C, from which the README's directory is written and against which gate C8.2 checks it). Two are the
published test vectors of two RFCs, extracted by `tools/extract_the_test_vectors_of_rfc_9591_and_rfc_9474_into_json_files.py` for the checks of R12 and R13:
`rfc_9591_appendix_e1_frost_ed25519_sha512.json` (FROST) and `rfc_9474_appendix_a_rsabssa_sha384_variants.json` (RSA blind signatures). The runners refuse
all six (exit status 2), so name the ten vector files by their pattern `r[1-8]-*.json` (or `r[0-9]*.json`, which is what the CI workflow uses).

## How to run them

From the root of the repository:

    python tools/run_test_vectors_with_the_python_library.py vectors/r[1-8]-*.json
    node tools/run_test_vectors_with_the_javascript_library.mjs vectors/r[1-8]-*.json

Each runner prints one line per case (`PASS` or `FAIL`) and a last line of the form
`VECTORS (Python library): <number> cases, 0 mismatches`. The exit status is 0 when every case
matches its expectation, 1 when at least one does not, and 2 when a file or the command line is
wrong. Both runners accept `--report-file PATH`, which writes every case with the expected and the
found verdict to a JSON file (gates C8.1 and C6.6 compare the two reports case by case).

## What a file holds

Members of a file: `vector_file_format`, `recipe_directory`, `recipe_name`, `description`,
`test_data_warning`, `parameters_directory`, `verification_key_sha256_hexadecimal` (the SHA-256 of the
`verification_key.json` that the proofs of this file belong to; `null` for R6 and R7, which have no
proof), `function_vectors` and, only for the recipes that have a proof, `presentation_vectors`.

FUNCTION vectors (small operations): `{name, batch_command, operation, expected}`. The batch commands
are the ones of `tools/cross_language_parity_tools.py` (`encoding_batch`, `hash_use_batch`,
`rotating_tag_batch`, `bound_fact_batch`, `speed_limit_arithmetic_batch`, `level_b_batch`) and `r5_core_operations`
(identifier numbers, sealed boxes, key shares). An outcome is `{"ok": true, "value": ...}` or
`{"ok": false}`; a refused operation is written as `{"ok": false}` (the kind of error is not compared
across languages, because the two languages name their errors differently). The readers of Level B (a JSON Web Key, an ECDSA
or RSA signature) are the exception: their refusal is the VALUE `{"refused_with_reason": "<code>"}`, so that the reason code is compared too.

PRESENTATION vectors: a `verifier_world` and a list of `sequences`.

- `verifier_world` is everything that the verifier knows: the keys of the publishers that it
  trusts, the signed root records that it holds, and its own `options` (the origin, the period, the limits and
  its clock `now_unix_seconds`). The world is fixed; a case can change one part of it (`options_override`,
  `roots_override`, `marks_roots_override`).
- A SEQUENCE is a list of cases that share ONE fresh challenge registry (R3 also one participation
  registry; R4 also one seen-ticket registry): the order of the cases matters, because a verifier that
  accepted a challenge must refuse it the second time (`challenge_already_used`). Each sequence starts
  with registries that are empty.
- A CASE is `{name, presentation, expected_challenge, expected}`: the presentation as the verifier received it,
  the challenge that this verifier had sent, and the EXPECTED verdict: `is_valid`, `reason_for_rejection`
  (a code of `spec/error_codes.json`, or `null` when the presentation is accepted) and, for an accepted
  presentation, what the verdict carries (nickname, ticket, scope, challenge, box ...). A member that
  is not named in `expected` is not compared.

## The two Level B files

Level B (the hardware key, RC-24; EXPERIMENTAL) adds to R1 a proof that the signature of a hardware key over the verifier's challenge is
valid and that the key is the one on the list entry. Both files name the SAME recipe directory,
`r1-level-b-hardware-key-for-the-scoped-nickname`, and tell the two key types apart by `recipe_name` (`scoped-nickname-with-rsa-2048-hardware-key-presentation`
or `scoped-nickname-with-p256-hardware-key-presentation`) and by `verifier_world.options.hardware_key_type_name` (`rsa_2048` or `p256`), which the verify function
takes as an argument. The name of every sequence and of every function vector begins with `[rsa_2048] ` or `[p256] `, so that the runners' reports never hold the same case twice.

The cases of each file hold: the common refusals of a list membership presentation (members missing, malformed, a proof of
another challenge, a root that is not trusted, too old, in the future, a list that is too small, a replay, a scope of another origin or period), the Level B refusals
(a presentation that names the other key type's recipe or the plain R1 recipe: `presentation_wrong_recipe`; a verifier configured for the other key type), accepted
presentations whose proofs the Python library made and whose proof the JavaScript library made, and function vectors for the limbs, the signed message, its SHA-256
digest, the six digest limbs, the key hashes, the list leaf, the readers of keys and signatures and the signature verdicts (including RSA-PSS and a P-256 signature as the DER form).
The proofs of Level B use DEVELOPMENT-ONLY parameters (not a ceremony); the Level B proving keys are too large for the repository and are fetched by `make parameters` (every byte is checked against the repository's record), but the verification keys are in the repository.

## Where the expectations come from (the oracle)

The expected verdict of every case was written BY HAND in the maker
(`tools/generate_test_vectors_for_recipes_r1_to_r8.py`, for Level B `tools/generate_test_vectors_for_level_b.py`) from the meaning of the codes in
`spec/error_codes.json`; it was never copied from the output of either library. The first failing check
decides the reason, in the order of `verification_order` in that file. Function values are computed
with the standard library (`hashlib`, `hmac`), taken from RFC 4231 known answers, worked out with plain
integer arithmetic (key recovery of R4, key shares of R5), computed by the `cryptography` package (the signature verdicts and the encodings of Level B keys and
signatures), or are anchored by a Groth16 proof that was accepted (the circuit is then the oracle: for example the ticket of R8 or the box of R5). Gate C6.6
also verifies every accepted Level B proof with `snarkjs groth16 verify`, a third implementation, for nine public signals that it works out itself.

Groth16 proofs are random, so the makers are run by hand and the files are then FROZEN: re-running a maker
makes new proofs and replaces the files. Run it only when a recipe, a circuit or a verification key changes, and run gate
C8.1 (R1 to R8) or C6.6 (Level B) afterwards.

## Test data warning

Every secret in these files (agent secrets, seeds, scalars, key shares, signing seeds of test publishers) is a
TEST value made for these files; the private keys behind the test hardware keys of Level B are derived from public seed texts by the maker and are not in the files. Never use one of them for anything real.
