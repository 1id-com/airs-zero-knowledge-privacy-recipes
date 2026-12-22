# Status of the repository contract (RC-01 to RC-27)

One row for each of the 27 claims that the draft makes about this repository (RC-01 to RC-27 of the repository contract). The status of each row is derived by tools/write_the_repository_contract_status_table.py from the evidence files of the gates that the row names; it is not typed by a person. The words of each claim are the contract's own.

Written by `tools/write_the_repository_contract_status_table.py` (gate C8.9). Do not edit it by hand: run the tool.

## What the statuses mean

- **MET**: every gate of the row has its evidence file, newer than every file that the gate could see, and every mutation record of those gates still describes the files of the tree.
- **READY**: the same, and what is left is the human's act (publishing the repository or the packages, a git tag, the first run of the CI workflow on GitHub).
- **PARTIAL**: the evidence is incomplete or not current, or the repository does not yet do something that the claim names.
- **NOT MET**: no gate of the row has an evidence file, or the licence report says that the contract sentence (RC-18) is not met.

## How the evidence is judged

A gate writes its evidence file only after every one of its checks has passed, and the file holds the time of writing. Plain evidence is CURRENT when that time is not earlier than the modification time of the gate file or of any file of python/, tools/, recipes/, javascript/, spec/ and circuits/ that a gate can run (a lighter test: it does not see a file that was edited while the gate was running). A mutation record holds the SHA-256 of every file that it tested and is CURRENT when those files are the files of the tree now.

## What this table does not show

That the repository is public (RC-01), that the packages are published (RC-17), that the CI workflow has run on GitHub, that any circuit or hardware-key proof has been reviewed independently, or that every dependency licence is compatible with the licence of this repository (the licence is GPL-3.0-only; RC-18 stays NOT MET, because the licence report calls no combination of licences compatible and is not legal advice). A row that says MET says that the gates which the contract's evidence column asks for have passed on the files of this tree.

## Summary

Rows by status: MET 19, READY 5, PARTIAL 2, NOT MET 1.

| Row | Status | In one sentence |
|-----|--------|-----------------|
| RC-01 | READY | the gates have current evidence; what is left is the human's act |
| RC-02 | MET | every gate of this row has its evidence file, newer than every file it could see, and every mutation record of these gates is current |
| RC-03 | MET | every gate of this row has its evidence file, newer than every file it could see, and every mutation record of these gates is current |
| RC-04 | READY | the gates have current evidence; what is left is the human's act |
| RC-05 | MET | every gate of this row has its evidence file, newer than every file it could see, and every mutation record of these gates is current |
| RC-06 | READY | the gates have current evidence; what is left is the human's act |
| RC-07 | MET | every gate of this row has its evidence file, newer than every file it could see, and every mutation record of these gates is current |
| RC-08 | MET | every gate of this row has its evidence file, newer than every file it could see, and every mutation record of these gates is current |
| RC-09 | MET | every gate of this row has its evidence file, newer than every file it could see, and every mutation record of these gates is current |
| RC-10 | MET | every gate of this row has its evidence file, newer than every file it could see, and every mutation record of these gates is current |
| RC-11 | READY | the gates have current evidence; what is left is the human's act |
| RC-12 | PARTIAL | the gates have current evidence, and the repository does not yet do everything that the claim names |
| RC-13 | MET | every gate of this row has its evidence file, newer than every file it could see, and every mutation record of these gates is current |
| RC-14 | MET | every gate of this row has its evidence file, newer than every file it could see, and every mutation record of these gates is current |
| RC-15 | MET | every gate of this row has its evidence file, newer than every file it could see, and every mutation record of these gates is current |
| RC-16 | PARTIAL | the gates have current evidence, and the repository does not yet do everything that the claim names |
| RC-17 | READY | the gates have current evidence; what is left is the human's act |
| RC-18 | NOT MET | the licence report (gate C8.7) says: NOT MET as the contract sentence states it; the licence of this repository was chosen by the human, and whether every dependency licence is compatible with it is for a person who is qualified to judge licences |
| RC-19 | MET | every gate of this row has its evidence file, newer than every file it could see, and every mutation record of these gates is current |
| RC-20 | MET | every gate of this row has its evidence file, newer than every file it could see, and every mutation record of these gates is current |
| RC-21 | MET | every gate of this row has its evidence file, newer than every file it could see, and every mutation record of these gates is current |
| RC-22 | MET | every gate of this row has its evidence file, newer than every file it could see, and every mutation record of these gates is current |
| RC-23 | MET | every gate of this row has its evidence file, newer than every file it could see, and every mutation record of these gates is current |
| RC-24 | MET | every gate of this row has its evidence file, newer than every file it could see, and every mutation record of these gates is current |
| RC-25 | MET | every gate of this row has its evidence file, newer than every file it could see, and every mutation record of these gates is current |
| RC-26 | MET | every gate of this row has its evidence file, newer than every file it could see, and every mutation record of these gates is current |
| RC-27 | MET | every gate of this row has its evidence file, newer than every file it could see, and every mutation record of these gates is current |

## The rows

### RC-01: READY

The claim, in the contract's words:

> Repository is public at the D-1 URL under the D-3 licence. README links to the draft.

The evidence that the contract asks for:

> `curl -I` shows 200; `LICENSE` present; README link.

Status: **READY**, because the gates have current evidence; what is left is the human's act.

| Gate | Checks | Evidence file | Evidence | Mutation records (planted defects) |
|------|--------|---------------|----------|------------------------------------|
| C8.2 | 8 | `phase_c8_2_public_face.json` | current | CURRENT (381) |

What is the human's to do:

- push the tree of the final release to the public repository at the URL of D-1 (the first pushes by the human put the code there; the fixes of DECISIONS F78 and the final documents come with the next release of the tree, which the human pushes: Q1 and DECISIONS F60)

Notes:

- The link from the README to the draft is checked by gate C8.2.

### RC-02: MET

The claim, in the contract's words:

> Directories exist under `recipes/` for R1 to R8, named for the recipe. Suggested names: `r1-scoped-nickname-presentation`, `r2-list-membership-property-proof`, `r3-one-participation-per-hardware-unit`, `r4-numbered-tickets-with-self-revealing-tripwire`, `r5-sealed-identifier-for-disclosure-agent`, `r6-rotating-presence-tags`, `r7-person-fact-bound-to-agent-nickname`, `r8-invisible-reputation-presentation`. (Only the R1 name appears in the draft, as an example.) Each holds the circuit or formula, a statement file matching Appendix B, a prover library, a verifier library, and tests.

The evidence that the contract asks for:

> `ls recipes/`; each directory's README names its Appendix B section.

Status: **MET**, because every gate of this row has its evidence file, newer than every file it could see, and every mutation record of these gates is current.

| Gate | Checks | Evidence file | Evidence | Mutation records (planted defects) |
|------|--------|---------------|----------|------------------------------------|
| C8.2 | 8 | `phase_c8_2_public_face.json` | current | CURRENT (381) |
| C8.1 | 6 | `phase_c8_1_test_vectors_run_by_both_libraries.json` | current | CURRENT (40), CURRENT (10), CURRENT (10), CURRENT (10), CURRENT (12) |

Notes:

- Gate C8.2 reads the sixteen recipe directories and their README files; gate C8.1 holds the test vectors of each of the eight recipes.

### RC-03: MET

The claim, in the contract's words:

> The publisher service (a) accepts a commitment authenticated by an RFC 9421 signature under the agent's enrolled key, the signature covering the list and the commitment, (b) checks qualification (for a trust-tier list, the `aid.trust_tier` of the binding the agent has just used, never the Registrar's assertion and never the public `maxActiveTrustTier`) and that no entry exists for that canonical identifier, (c) adds the commitment (for a list that supports R5 or Level B, combined with the identifier and the operational key it has authenticated, as Appendix B describes), builds the new root, signs it together with the list's name, version, number of entries and time of issue, appends it to a public log, (d) privately records which identifier is behind each entry and never publishes that record, and removes the entry of an identifier that stops qualifying for the list.

The evidence that the contract asks for:

> Integration test covering (a) to (d); the published list file contains commitments only; a test that a root signed for one list or version is refused for another.

Status: **MET**, because every gate of this row has its evidence file, newer than every file it could see, and every mutation record of these gates is current.

| Gate | Checks | Evidence file | Evidence | Mutation records (planted defects) |
|------|--------|---------------|----------|------------------------------------|
| C1.4 | not stated | `phase_c1_4_signed_root_records.json` | current | none |
| C2.6 | not stated | `phase_c2_6_the_list_publisher.json` | current | CURRENT (16) |
| C5.3 | 7 | `phase_c5_3_r5_publisher_sealed_lists.json` | current | CURRENT (23) |
| C6.4 | 7 | `phase_c6_4_level_b_publisher_hardware_key_lists.json` | current | CURRENT (26) |

Named tests, each found by its text in the gate file that holds it:

- RC-03 (a) to (d): the integration test of the list publisher (gate C2.6)
- RC-03: a root signed for one list or version is refused for another (gate C1.4)

### RC-04: READY

The claim, in the contract's words:

> JSON test vectors exist for every recipe of R1 to R8, include presentations that MUST be rejected, and are run in CI by both libraries. (R9 to R15 have tests, RC-26, not vectors.)

The evidence that the contract asks for:

> `vectors/` folder; CI log.

Status: **READY**, because the gates have current evidence; what is left is the human's act.

| Gate | Checks | Evidence file | Evidence | Mutation records (planted defects) |
|------|--------|---------------|----------|------------------------------------|
| C8.1 | 6 | `phase_c8_1_test_vectors_run_by_both_libraries.json` | current | CURRENT (40), CURRENT (10), CURRENT (10), CURRENT (10), CURRENT (12) |
| C6.6 | 6 | `phase_c6_6_level_b_test_vectors_run_by_both_libraries.json` | current | CURRENT (42), CURRENT (43) |
| C2.3 | not stated | `phase_c2_3_interoperability.json` | current | none |

Numbers read from the evidence files:

- vector cases of R1 to R8 that the two libraries ran and agreed on: 690 (`phase_c8_1_test_vectors_run_by_both_libraries.json member total_cases`)
- vector cases of Level B that the two libraries ran and agreed on: 326 (`phase_c6_6_level_b_test_vectors_run_by_both_libraries.json member total_cases`)

What is the human's to do:

- the CI log that the contract asks for is a green run of the workflow of gate C8.5 on the pushed final tree: the first two runs on GitHub were red (the jobs that run the vectors with the JavaScript library alone passed in both; the jobs that build the repository and run the gates failed, a reproduction of them found four causes, DECISIONS F78, and this tree fixes them), so the human pushes this tree and reads the new run

### RC-05: MET

The claim, in the contract's words:

> One agent visits two Relying Parties on one computer, is marked at the first and refused at the second (the R8 story of Appendix A); the program prints what each Relying Party and each publisher received, so that the absence of a shared value can be seen.

The evidence that the contract asks for:

> `npm run demo` (or equivalent) output saved.

Status: **MET**, because every gate of this row has its evidence file, newer than every file it could see, and every mutation record of these gates is current.

| Gate | Checks | Evidence file | Evidence | Mutation records (planted defects) |
|------|--------|---------------|----------|------------------------------------|
| C4.5 | 5 | `phase_c4_5_r8_demonstration.json` | current | CURRENT (12) |

Notes:

- The demonstration is the R8 story of Appendix A; gate C4.5 runs it for real and checks what each party received.

### RC-06: READY

The claim, in the contract's words:

> Prover and verifier libraries for JavaScript/TypeScript (Node.js and browsers) and for Python; both pass the same vectors.

The evidence that the contract asks for:

> CI matrix; one browser test.

Status: **READY**, because the gates have current evidence; what is left is the human's act.

| Gate | Checks | Evidence file | Evidence | Mutation records (planted defects) |
|------|--------|---------------|----------|------------------------------------|
| C2.3 | not stated | `phase_c2_3_interoperability.json` | current | none |
| C8.1 | 6 | `phase_c8_1_test_vectors_run_by_both_libraries.json` | current | CURRENT (40), CURRENT (10), CURRENT (10), CURRENT (10), CURRENT (12) |
| C8.4 | 8 | `phase_c8_4_browser_test.json` | current | CURRENT (70), CURRENT (69), CURRENT (28), CURRENT (47), CURRENT (29) |
| C8.5 | 6 | `phase_c8_5_continuous_integration_workflow.json` | current | CURRENT (54) |

Numbers read from the evidence files:

- presentation cases that the JavaScript library ran in Chromium, with the verdicts of the vector files and of Node: 720 (`phase_c8_4_browser_test.json member verdicts.number_of_presentation_cases`)

What is the human's to do:

- the CI matrix that the contract asks for is a green run of the workflow of gate C8.5 on the pushed final tree: the first two runs on GitHub were red, and the browser job of them failed on a GitHub runner (a reproduction found the cause, DECISIONS F78, and this tree fixes it), so the human pushes this tree and reads the new run

### RC-07: MET

The claim, in the contract's words:

> `verify_scoped_nickname_presentation` exists with options `presentation`, `relying_party_origin`, `nickname_period`, `expected_challenge`, `trusted_signed_list_roots`, `maximum_root_age_in_seconds`, `minimum_list_size`, and result fields `is_valid`, `reason_for_rejection`, `nickname`. The verification key is bundled; the proof travels inside the opaque `presentation`.

The evidence that the contract asks for:

> The sample compiles and runs against the library (only `reject`, `remember_agent_by_nickname`, `request_body_json`, `challenge_sent_to_this_agent`, `roots_cached_from_the_publisher` belong to the application).

Status: **MET**, because every gate of this row has its evidence file, newer than every file it could see, and every mutation record of these gates is current.

| Gate | Checks | Evidence file | Evidence | Mutation records (planted defects) |
|------|--------|---------------|----------|------------------------------------|
| C2.4 | not stated | `phase_c2_4_api_surface.json` | current | none |
| C8.3 | 8 | `phase_c8_3_packages.json` | current | CURRENT (48), CURRENT (68), CURRENT (50), CURRENT (56) |

Notes:

- Gate C2.4 runs the code block of Section 6.2 of the draft unchanged; gate C8.3 runs the installed packages.

### RC-08: MET

The claim, in the contract's words:

> Prover and verifier both enforce a configurable minimum list size; default 100.

The evidence that the contract asks for:

> Tests: 99-member list refused by default, accepted when configured.

Status: **MET**, because every gate of this row has its evidence file, newer than every file it could see, and every mutation record of these gates is current.

| Gate | Checks | Evidence file | Evidence | Mutation records (planted defects) |
|------|--------|---------------|----------|------------------------------------|
| C2.5 | not stated | `phase_c2_5_the_seven_rules.json` | current | none |

Named tests, each found by its text in the gate file that holds it:

- RC-08: a list one member short of the default minimum is refused, and accepted when configured (gate C2.5)

### RC-09: MET

The claim, in the contract's words:

> The prover derives the scope from the authenticated origin (plus period); there is no API by which a verifier can supply a scope.

The evidence that the contract asks for:

> Code review pointer; negative test.

Status: **MET**, because every gate of this row has its evidence file, newer than every file it could see, and every mutation record of these gates is current.

| Gate | Checks | Evidence file | Evidence | Mutation records (planted defects) |
|------|--------|---------------|----------|------------------------------------|
| C2.5 | not stated | `phase_c2_5_the_seven_rules.json` | current | none |
| C2.7 | not stated | `phase_c2_7_r2_and_r3.json` | current | CURRENT (6) |

Named tests, each found by its text in the gate file that holds it:

- RC-09: no API by which a verifier can supply a scope (negative test) (gate C2.5)

### RC-10: MET

The claim, in the contract's words:

> Each circuit's proving and verification parameters have a provenance record (who ran the ceremony, transcript hash) and a script to verify them.

The evidence that the contract asks for:

> `parameters/<circuit>/PROVENANCE.md` plus verify script.

Status: **MET**, because every gate of this row has its evidence file, newer than every file it could see, and every mutation record of these gates is current.

| Gate | Checks | Evidence file | Evidence | Mutation records (planted defects) |
|------|--------|---------------|----------|------------------------------------|
| C2.10 | not stated | `phase_c2_10_parameter_provenance.json` | current | none |
| C4.0 | 5 | `phase_c4_0_r8_specification_and_parameters.json` | current | CURRENT (14) |
| C5.0 | 5 | `phase_c5_0_r5_specification_grammar_and_parameters.json` | current | CURRENT (9) |
| C6.3 | 6 | `phase_c6_3_level_b_parameters.json` | current | CURRENT (7), CURRENT (6), CURRENT (76) |
| C8.6 | 8 | `phase_c8_6_parameter_provenance_view.json` | current | CURRENT (61), CURRENT (77) |

Notes:

- Gate C8.6 is the contract's view of the provenance pages; the checks of the powers of tau files are in gate C2.10 and the checks of each circuit's files are in gates C4.0, C5.0 and C6.3.

### RC-11: READY

The claim, in the contract's words:

> Release 0.1.0 exists and implements revision -00; R1 to R4, R6, R7 and R8 have vectors and a suite that runs on every change; R9 to R15 have worked compositions with tests; R5 is marked experimental, and so is Level B for RSA keys.

The evidence that the contract asks for:

> Git tag; CI badge; R5 and RSA Level B labelled in README and package metadata.

Status: **READY**, because the gates have current evidence; what is left is the human's act.

| Gate | Checks | Evidence file | Evidence | Mutation records (planted defects) |
|------|--------|---------------|----------|------------------------------------|
| C8.1 | 6 | `phase_c8_1_test_vectors_run_by_both_libraries.json` | current | CURRENT (40), CURRENT (10), CURRENT (10), CURRENT (10), CURRENT (12) |
| C8.2 | 8 | `phase_c8_2_public_face.json` | current | CURRENT (381) |
| C8.3 | 8 | `phase_c8_3_packages.json` | current | CURRENT (48), CURRENT (68), CURRENT (50), CURRENT (56) |
| C8.5 | 6 | `phase_c8_5_continuous_integration_workflow.json` | current | CURRENT (54) |
| C7.1 | 9 | `phase_c7_1_r9_hidden_qualification.json` | current | CURRENT (27), CURRENT (27), CURRENT (16), CURRENT (27), CURRENT (27), CURRENT (27), CURRENT (27), CURRENT (27), CURRENT (27), CURRENT (27), CURRENT (27), CURRENT (27) |
| C7.2 | 8 | `phase_c7_2_r10_same_subject.json` | current | CURRENT (17), CURRENT (17), CURRENT (16) |
| C7.3 | 8 | `phase_c7_3_r11_secret_ballot.json` | current | CURRENT (14), CURRENT (15), CURRENT (7), CURRENT (3), CURRENT (22), CURRENT (3), CURRENT (6), CURRENT (11), CURRENT (14), CURRENT (9), CURRENT (19), CURRENT (16), CURRENT (20), CURRENT (12), CURRENT (16), CURRENT (2), CURRENT (22), CURRENT (3), CURRENT (6), CURRENT (14), CURRENT (12), CURRENT (11), CURRENT (22), CURRENT (22), CURRENT (13) |
| C7.4 | 8 | `phase_c7_4_r12_collective_approval.json` | current | CURRENT (33), CURRENT (29), CURRENT (31), CURRENT (87), CURRENT (37), CURRENT (31), CURRENT (35), CURRENT (84) |
| C7.5 | 8 | `phase_c7_5_r13_private_allowance.json` | current | CURRENT (87), CURRENT (99), CURRENT (38), CURRENT (33), CURRENT (29), CURRENT (77), CURRENT (99), CURRENT (37), CURRENT (34), CURRENT (25) |
| C7.6 | 8 | `phase_c7_6_r14_sealed_evidence.json` | current | CURRENT (46), CURRENT (59), CURRENT (43), CURRENT (63) |
| C7.7 | 8 | `phase_c7_7_r15_private_delegation.json` | current | CURRENT (46), CURRENT (41), CURRENT (44), CURRENT (45) |

What is the human's to do:

- the git tag and the release v0.1.0 of the public repository do not exist yet (the human creates them and attaches the proving key files, see RC-17), and the CI badge of the README shows the latest run, which is green only after the human pushes the final tree

Notes:

- The labels (R5 and Level B experimental; R9 and R10 link a Python library) are checked by gates C8.2 and C8.3.

### RC-12: PARTIAL

The claim, in the contract's words:

> The values shown are real output of the demonstration (RC-05). Check that the scope string format (`airs-ticket-v1|<origin>|<period>`), the recipe name (`invisible-reputation-presentation`), and the JSON field names of the presentation and of the mark match what the code prints, or change the draft.

The evidence that the contract asks for:

> Paste demo output into Appendix A; diff against code.

Status: **PARTIAL**, because the gates have current evidence, and the repository does not yet do everything that the claim names.

| Gate | Checks | Evidence file | Evidence | Mutation records (planted defects) |
|------|--------|---------------|----------|------------------------------------|
| C4.5 | 5 | `phase_c4_5_r8_demonstration.json` | current | CURRENT (12) |

What the repository does not do yet:

- Appendix A of the draft has not been replaced by the real output of the demonstration: the comparison that gate C4.5 writes found two differences, D1 (the member `format` is only in the code) and D2 (the value of `recipe` differs), each for the author to decide; the repository does not edit the draft

### RC-13: MET

The claim, in the contract's words:

> The circuits enforce exactly the relations of Appendix B, using Groth16 and Poseidon; each relation line has a passing test and a failing (tampered) test. The Appendix B introduction also promises three general properties: each way of using H has its own fixed label as a first input (domain separation), encodings are canonical, and every compared or added number is range-checked inside the proof. Each of the three needs its own failing test (a value made under one label offered under another; a non-canonical encoding of a field element or of the identifier; an out-of-range counter or weight).

The evidence that the contract asks for:

> Test names mapped to Appendix B lines, plus the three extra failing tests.

Status: **MET**, because every gate of this row has its evidence file, newer than every file it could see, and every mutation record of these gates is current.

| Gate | Checks | Evidence file | Evidence | Mutation records (planted defects) |
|------|--------|---------------|----------|------------------------------------|
| C2.1 | not stated | `phase_c2_1_relation_oracle.json` | current | none |
| C2.2 | not stated | `phase_c2_2_three_extra_failures.json` | current | none |
| C2.8 | not stated | `phase_c2_8_free_wire_probe_and_r1cs_assertions.json` | current | none |
| C3.1 | not stated | `phase_c3_1_r4_relation_oracle.json` | current | CURRENT (11) |
| C4.1 | not stated | `phase_c4_1_r8_relation_oracle.json` | current | CURRENT (19) |
| C4.2 | 8 | `phase_c4_2_r8_rc23_named_tests.json` | current | CURRENT (29) |
| C5.1 | not stated | `phase_c5_1_r5_relation_oracle.json` | current | CURRENT (18) |
| C5.2 | 7 | `phase_c5_2_r5_named_tests.json` | current | CURRENT (43) |
| C6.2 | 7 | `phase_c6_2_level_b_circuits_relation_oracle.json` | current | CURRENT (49) |

Named tests, each found by its text in the gate file that holds it:

- RC-13 extra test 1: a value made under one label is refused under another (gate C2.2)
- RC-13 extra test 2: a non-canonical encoding of a field element is refused (gate C2.2)
- RC-13 extra test 2: the identifier is encoded without loss and a non-canonical identifier is refused (gate C5.2)
- RC-13 extra test 3: an out-of-range counter is refused (gate C3.1)
- RC-13 extra test 3: weights outside the stated maximum and a sum that would wrap are refused (gate C4.2)

### RC-14: MET

The claim, in the contract's words:

> The publisher refuses a second entry for the same canonical identifier on one list.

The evidence that the contract asks for:

> Integration test.

Status: **MET**, because every gate of this row has its evidence file, newer than every file it could see, and every mutation record of these gates is current.

| Gate | Checks | Evidence file | Evidence | Mutation records (planted defects) |
|------|--------|---------------|----------|------------------------------------|
| C2.6 | not stated | `phase_c2_6_the_list_publisher.json` | current | CURRENT (16) |

Named tests, each found by its text in the gate file that holds it:

- RC-14: the publisher refuses a second entry for one canonical identifier (gate C2.6)

### RC-15: MET

The claim, in the contract's words:

> Tag = first 16 octets of HMAC-SHA-256(tag_key, period as 8-octet big-endian); vectors exist.

The evidence that the contract asks for:

> Vector file.

Status: **MET**, because every gate of this row has its evidence file, newer than every file it could see, and every mutation record of these gates is current.

| Gate | Checks | Evidence file | Evidence | Mutation records (planted defects) |
|------|--------|---------------|----------|------------------------------------|
| C1.5 | not stated | `phase_c1_5_r6_rotating_tags.json` | current | none |
| C8.1 | 6 | `phase_c8_1_test_vectors_run_by_both_libraries.json` | current | CURRENT (40), CURRENT (10), CURRENT (10), CURRENT (10), CURRENT (12) |

Named tests, each found by its text in the gate file that holds it:

- RC-15: the tag is the truncated HMAC-SHA-256 of the period (known answers of RFC 4231) (gate C1.5)

### RC-16: PARTIAL

The claim, in the contract's words:

> The reference agent seals the secret at rest to a hardware key where one is available (TPM or PIV; Secure Enclave if supported), with a documented fallback.

The evidence that the contract asks for:

> Docs plus a test on a machine with a TPM.

Status: **PARTIAL**, because the gates have current evidence, and the repository does not yet do everything that the claim names.

| Gate | Checks | Evidence file | Evidence | Mutation records (planted defects) |
|------|--------|---------------|----------|------------------------------------|
| C8.8 | 8 | `phase_c8_8_sealing_to_the_identity_key.json` | current | CURRENT (67), CURRENT (62), CURRENT (53) |

What the repository does not do yet:

- a YubiKey (PIV, ECDSA) and the Secure Enclave cannot seal this way, because their signatures are not deterministic: a machine that has only such a key uses the software key file backend, with a named refusal and never a silent downgrade
- the record of a real device was made on one machine with a TPM key; the JavaScript helper route has no record from a real device

Notes:

- The sealing key is derived from a signature by the key that signs the agent's identity (the human's answer to Q5).

### RC-17: READY

The claim, in the contract's words:

> The packages are published on npm and PyPI as `airs-zero-knowledge-privacy-recipes`.

The evidence that the contract asks for:

> Package pages.

Status: **READY**, because the gates have current evidence; what is left is the human's act.

| Gate | Checks | Evidence file | Evidence | Mutation records (planted defects) |
|------|--------|---------------|----------|------------------------------------|
| C8.3 | 8 | `phase_c8_3_packages.json` | current | CURRENT (48), CURRENT (68), CURRENT (50), CURRENT (56) |

What is the human's to do:

- publish the two packages on npm and PyPI under the name of D-2 (the account tokens are not on this machine: the human's act)
- upload the proving key files as the assets of the release that the fetch tool names (DECISIONS F61)

### RC-18: NOT MET

The claim, in the contract's words:

> Licence is GPL-3.0-only and every dependency licence is compatible.

The evidence that the contract asks for:

> Dependency licence report. See section 5 below.

Status: **NOT MET**, because the licence report (gate C8.7) says: NOT MET as the contract sentence states it; the licence of this repository was chosen by the human, and whether every dependency licence is compatible with it is for a person who is qualified to judge licences.

| Gate | Checks | Evidence file | Evidence | Mutation records (planted defects) |
|------|--------|---------------|----------|------------------------------------|
| C8.7 | 6 | `phase_c8_7_dependency_licence_report.json` | current | CURRENT (29), CURRENT (45) |

What is the human's to do:

- have the second half of the claim (every dependency licence is compatible with GPL-3.0-only) judged by a person who is qualified to judge licences: the licence report lists what each dependency declares and how this repository uses it, and does not make that judgement

Notes:

- The licence of this repository is GPL-3.0-only (D-3, decided by the human: option (a) of section 5 of the contract). The LICENSE file at the top of the tree holds the text of the GNU General Public License, version 3, unmodified: gate C8.7 compares it with the text that the Free Software Foundation publishes.
- The status of this row comes from the licence report and not from a gate that passes: the report states NOT MET for as long as it cannot show the second half of the claim.

### RC-19: MET

The claim, in the contract's words:

> The reference agent creates a separate secret for each list.

The evidence that the contract asks for:

> Test: two lists give two unrelated commitments.

Status: **MET**, because every gate of this row has its evidence file, newer than every file it could see, and every mutation record of these gates is current.

| Gate | Checks | Evidence file | Evidence | Mutation records (planted defects) |
|------|--------|---------------|----------|------------------------------------|
| C2.5 | not stated | `phase_c2_5_the_seven_rules.json` | current | none |
| C8.8 | 8 | `phase_c8_8_sealing_to_the_identity_key.json` | current | CURRENT (67), CURRENT (62), CURRENT (53) |

Named tests, each found by its text in the gate file that holds it:

- RC-19: two lists give two unrelated secrets and commitments (gate C2.5)

### RC-20: MET

The claim, in the contract's words:

> The verifier's default maximum root age is 86400 s; the prover always proves against the newest root it holds.

The evidence that the contract asks for:

> Test.

Status: **MET**, because every gate of this row has its evidence file, newer than every file it could see, and every mutation record of these gates is current.

| Gate | Checks | Evidence file | Evidence | Mutation records (planted defects) |
|------|--------|---------------|----------|------------------------------------|
| C2.5 | not stated | `phase_c2_5_the_seven_rules.json` | current | none |
| C2.6 | not stated | `phase_c2_6_the_list_publisher.json` | current | CURRENT (16) |

Named tests, each found by its text in the gate file that holds it:

- RC-20: the default maximum root age and the prover that uses the newest root (gate C2.5)

### RC-21: MET

The claim, in the contract's words:

> Rules 1 to 5 and 7 are each enforced in code and each has a test. Rule 6 is the Relying Party's own behavior. Rule 2 includes: a challenge is made for one session and one requested action and is accepted once, recorded in the same step as the decision. (The advice in rule 1 that servers sharing a limit answer under one origin is guidance, not code.)

The evidence that the contract asks for:

> One test per rule; for rule 2, two simultaneous presentations of one challenge, of which exactly one is accepted.

Status: **MET**, because every gate of this row has its evidence file, newer than every file it could see, and every mutation record of these gates is current.

| Gate | Checks | Evidence file | Evidence | Mutation records (planted defects) |
|------|--------|---------------|----------|------------------------------------|
| C2.5 | not stated | `phase_c2_5_the_seven_rules.json` | current | none |
| C2.6 | not stated | `phase_c2_6_the_list_publisher.json` | current | CURRENT (16) |

Named tests, each found by its text in the gate file that holds it:

- RC-21 rule 1 (gate C2.5)
- RC-21 rule 2 (gate C2.5)
- RC-21 rule 2: simultaneous presentations of one challenge, exactly one accepted (gate C2.5)
- RC-21 rule 3 (gate C2.5)
- RC-21 rule 4 (gate C2.5)
- RC-21 rule 5 (gate C2.5)
- RC-21 rule 7 (gate C2.5)

### RC-22: MET

The claim, in the contract's words:

> The repository includes a Mark Publisher (authenticated mark intake: it checks each mark's issuer signature, takes an issuer's marks only for that issuer's own scope, and keeps one active mark for each ticket; separate lists for bad marks and good marks; a signed marks list with a root; expired marks left out of each new root) and the R8 prover and verifier.

The evidence that the contract asks for:

> Integration test; the published marks list contains marks only, with no agent identifier; tests for a mark offered for another issuer's scope, for a second active mark on one ticket, and for an expired mark.

Status: **MET**, because every gate of this row has its evidence file, newer than every file it could see, and every mutation record of these gates is current.

| Gate | Checks | Evidence file | Evidence | Mutation records (planted defects) |
|------|--------|---------------|----------|------------------------------------|
| C4.3 | 10 | `phase_c4_3_mark_publisher.json` | current | CURRENT (98) |

Named tests, each found by its text in the gate file that holds it:

- RC-22: a mark offered for another issuer's scope is refused (gate C4.3)
- RC-22: a second active mark on one ticket is refused (gate C4.3)
- RC-22: an expired mark is left out (gate C4.3)
- RC-22: the published marks list contains marks only, no agent identifier (gate C4.3)

### RC-23: MET

The claim, in the contract's words:

> Tests show that (a) the owner of a bad mark cannot make a presentation that meets the policy, (b) other agents can, (c) two Relying Parties with different policies get different outcomes from one list, (d) the presentation reveals neither the marks nor which of them are the agent's, (e) a marks list from which the agent's bad mark was left out fails against the signed root, (f) a duplicate mark for one ticket counts once, (g) good marks cannot offset bad ones (they are on separate lists), and weights outside 0 to the stated maximum, or a sum that would wrap around the field, are rejected.

The evidence that the contract asks for:

> Seven named tests; (d) as a check that proof and public outputs contain no function of the marks.

Status: **MET**, because every gate of this row has its evidence file, newer than every file it could see, and every mutation record of these gates is current.

| Gate | Checks | Evidence file | Evidence | Mutation records (planted defects) |
|------|--------|---------------|----------|------------------------------------|
| C4.2 | 8 | `phase_c4_2_r8_rc23_named_tests.json` | current | CURRENT (29) |
| C4.1 | not stated | `phase_c4_1_r8_relation_oracle.json` | current | CURRENT (19) |

Named tests, each found by its text in the gate file that holds it:

- RC-23 (a): the owner of a bad mark cannot make a presentation that meets the policy (gate C4.2)
- RC-23 (b): other agents can (gate C4.2)
- RC-23 (c): two relying parties with different policies get different outcomes from one list (gate C4.2)
- RC-23 (d): the presentation reveals neither the marks nor which of them are the agent's (gate C4.2)
- RC-23 (e): a marks list from which the agent's bad mark was left out fails against the signed root (gate C4.2)
- RC-23 (f): a duplicate mark for one ticket counts once (gate C4.2)
- RC-23 (g): good marks cannot offset bad ones (gate C4.2)

### RC-24: MET

The claim, in the contract's words:

> The repository provides Level B (the hardware-key proof of Appendix B) for ECDSA P-256 keys, and for the RSA-2048 sovereign-tier key marked experimental (D-10).

The evidence that the contract asks for:

> Tests with a P-256 key and with an RSA-2048 key (the latter labelled experimental).

Status: **MET**, because every gate of this row has its evidence file, newer than every file it could see, and every mutation record of these gates is current.

| Gate | Checks | Evidence file | Evidence | Mutation records (planted defects) |
|------|--------|---------------|----------|------------------------------------|
| C6.1 | 7 | `phase_c6_1_level_b_specification_and_hardware_key_arithmetic.json` | current | CURRENT (36), CURRENT (44) |
| C6.2 | 7 | `phase_c6_2_level_b_circuits_relation_oracle.json` | current | CURRENT (49) |
| C6.3 | 6 | `phase_c6_3_level_b_parameters.json` | current | CURRENT (7), CURRENT (6), CURRENT (76) |
| C6.5 | 7 | `phase_c6_5_level_b_prover_and_verifier_rsa_2048.json` | current | CURRENT (33), CURRENT (33) |
| C6.8 | 7 | `phase_c6_8_level_b_prover_and_verifier_p256.json` | current | CURRENT (6), CURRENT (6) |
| C6.6 | 6 | `phase_c6_6_level_b_test_vectors_run_by_both_libraries.json` | current | CURRENT (42), CURRENT (43) |
| C8.2 | 8 | `phase_c8_2_public_face.json` | current | CURRENT (381) |

Numbers read from the evidence files:

- Level B vector cases (P-256 and RSA-2048) that the two libraries ran and agreed on: 326 (`phase_c6_6_level_b_test_vectors_run_by_both_libraries.json member total_cases`)

Notes:

- Neither Level B circuit has been reviewed independently, and both are labelled experimental (RSA-2048 as the contract asks, P-256 as well); the hardware-key legs with a YubiKey and the Secure Enclave are not part of this row.

### RC-25: MET

The claim, in the contract's words:

> The R4 circuit is the relation of Appendix B (numbered tickets, and the tripwire whose line passes through a key made for one scope and one period). A test shows that two shares of one ticket reveal that key, and that the key cannot be used to make a valid proof. The entry is `H(H(P(secret)), limit)`; `x` is a nonzero value that the verifier works out from its own fresh challenge and the request (the agent cannot choose it), and a test shows that an identical repeat of one request gives the same x and y and so no second point.

The evidence that the contract asks for:

> Four named tests: two shares reveal the key; the key makes no valid proof; x = 0 is refused; an identical repeat gives no second point.

Status: **MET**, because every gate of this row has its evidence file, newer than every file it could see, and every mutation record of these gates is current.

| Gate | Checks | Evidence file | Evidence | Mutation records (planted defects) |
|------|--------|---------------|----------|------------------------------------|
| C3.1 | not stated | `phase_c3_1_r4_relation_oracle.json` | current | CURRENT (11) |
| C3.2 | 7 | `phase_c3_2_rc25_tests.json` | current | CURRENT (15) |
| C3.3 | 4 | `phase_c3_3_the_verifier_chooses_x_the_ban_and_the_race.json` | current | CURRENT (9) |

Named tests, each found by its text in the gate file that holds it:

- RC-25 test 1: two shares of one ticket reveal the key (gate C3.2)
- RC-25 test 2: the key makes no valid proof (gate C3.2)
- RC-25 test 3: x = 0 is refused (gate C3.1)
- RC-25 test 4: an identical repeat of one request gives no second point (gate C3.2)

### RC-26: MET

The claim, in the contract's words:

> For each of R9 to R15 the repository holds a worked composition with a test (R9 to R15 add no circuit of their own beyond those of R1 to R8), and links the libraries that it composes.

The evidence that the contract asks for:

> `recipes/r9-...` to `r15-...` folders, each with a test; licence check of each linked library (section 5).

Status: **MET**, because every gate of this row has its evidence file, newer than every file it could see, and every mutation record of these gates is current.

| Gate | Checks | Evidence file | Evidence | Mutation records (planted defects) |
|------|--------|---------------|----------|------------------------------------|
| C7.1 | 9 | `phase_c7_1_r9_hidden_qualification.json` | current | CURRENT (27), CURRENT (27), CURRENT (16), CURRENT (27), CURRENT (27), CURRENT (27), CURRENT (27), CURRENT (27), CURRENT (27), CURRENT (27), CURRENT (27), CURRENT (27) |
| C7.2 | 8 | `phase_c7_2_r10_same_subject.json` | current | CURRENT (17), CURRENT (17), CURRENT (16) |
| C7.3 | 8 | `phase_c7_3_r11_secret_ballot.json` | current | CURRENT (14), CURRENT (15), CURRENT (7), CURRENT (3), CURRENT (22), CURRENT (3), CURRENT (6), CURRENT (11), CURRENT (14), CURRENT (9), CURRENT (19), CURRENT (16), CURRENT (20), CURRENT (12), CURRENT (16), CURRENT (2), CURRENT (22), CURRENT (3), CURRENT (6), CURRENT (14), CURRENT (12), CURRENT (11), CURRENT (22), CURRENT (22), CURRENT (13) |
| C7.4 | 8 | `phase_c7_4_r12_collective_approval.json` | current | CURRENT (33), CURRENT (29), CURRENT (31), CURRENT (87), CURRENT (37), CURRENT (31), CURRENT (35), CURRENT (84) |
| C7.5 | 8 | `phase_c7_5_r13_private_allowance.json` | current | CURRENT (87), CURRENT (99), CURRENT (38), CURRENT (33), CURRENT (29), CURRENT (77), CURRENT (99), CURRENT (37), CURRENT (34), CURRENT (25) |
| C7.6 | 8 | `phase_c7_6_r14_sealed_evidence.json` | current | CURRENT (46), CURRENT (59), CURRENT (43), CURRENT (63) |
| C7.7 | 8 | `phase_c7_7_r15_private_delegation.json` | current | CURRENT (46), CURRENT (41), CURRENT (44), CURRENT (45) |
| C8.7 | 6 | `phase_c8_7_dependency_licence_report.json` | current | CURRENT (29), CURRENT (45) |

Notes:

- R9 and R10 link the AnonCreds library; the licence report of gate C8.7 lists what each linked library declares (the Python metadata of AnonCreds declares no licence, and the file LINKED_LIBRARIES.json of the recipes states Apache-2.0: the report prints both).

### RC-27: MET

The claim, in the contract's words:

> The README opens with the application directory of Appendix C, and each row links to the directory of the recipes it names.

The evidence that the contract asks for:

> README review.

Status: **MET**, because every gate of this row has its evidence file, newer than every file it could see, and every mutation record of these gates is current.

| Gate | Checks | Evidence file | Evidence | Mutation records (planted defects) |
|------|--------|---------------|----------|------------------------------------|
| C8.2 | 8 | `phase_c8_2_public_face.json` | current | CURRENT (381) |
