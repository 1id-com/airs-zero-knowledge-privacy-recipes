"""Meta-test of the Phase 7 gates (the compositions R9 to R15): do they have teeth? (Methodology: a gate that has never been seen to fail is not yet evidence.)

It is the same method, and the same machinery, as tools/mutation_checks_of_the_phase_2_gates.py (read the description there): each mutation deliberately breaks ONE behaviour of a private copy of
the project and the checks of the gate are run against that copy; the gate must FAIL, and in the check that is named for that mutation. A mutation that survives means that the gate cannot see that
kind of defect: the gate must then be strengthened, never the mutation weakened. The copy WITHOUT any mutation (the baseline) must pass first. The real project is never touched.
The definitions are plain data in modules next to this tool (mutation_definitions_of_gate_c7_<n>_*.py); their docstrings list the equivalent mutants that were looked at and are NOT planted.
The driver that runs the checks against a copy (tools/mutation_definitions_support_for_the_phase_7_gates.py) fits the shape of the Phase 7 gates: a check that takes (libraries, evidence) gets the
Python library and the Node session that drives the JavaScript library, a check that takes (evidence) gets only the evidence, and the Node session is always closed.

ENTRY c7_6_r14_python_part_1, c7_6_r14_python_part_2, c7_6_r14_javascript_part_1 and c7_6_r14_javascript_part_2: gate C7.6 (R14 sealed evidence, in both languages, with the two cores that it
stands on: the RFC 9162 Merkle tree and the challenge that covers the message of a composition, which R11 to R15 share). The defects planted are those of the labels and the octets that are hashed or
signed (disclosure digest, bundle digest, log entry, tree head, challenges), of the RFC 9162 tree (prefixes, the split, the proofs and their verification steps, hash comparison), of the form and the
limits of a disclosure, a bundle, an entry and a tree head, of every refusal of the disclosure verifier and of the monitor (with its reason code), of the salts and of what a printed record or log may show.

ENTRY c7_7_r15_python_part_1, c7_7_r15_python_part_2, c7_7_r15_javascript_part_1 and c7_7_r15_javascript_part_2: gate C7.7 (R15 private delegation, in both languages). The defects planted are those of
the octets that are signed (labels, serial, keys, expiry, flag, actions; the enrolment message; the digest of a request and the covering challenge), of the form of a link and a key (sorted actions,
limits, canonical text, the point on the curve), of every check of a chain one by one, of the enrolment (the signature, the entry zero, the duplicate, the ORDER in which the checks are made), of the lists
and the versions (name, count, zero for a removal, root time), of revocation and of the sweep (by the EARLIEST expiry of the chain), and of the service (the roots of the requested action only, the challenge
that the service makes, the minimum list size, the registry, the clock, the limits of a request). A run of the gate takes about 50 seconds; a defect that is seen in check 1 costs a second or two.

ENTRY c7_4_r12_python_part_1 to part_4 and c7_4_r12_javascript_part_1 to part_4: gate C7.4 (R12 collective approval, in both languages, with the two cores that it stands on: the challenge that covers the message
of a composition and FROST(Ed25519, SHA-512) of RFC 9591). Part 1: the challenge core, the labels, the limits, the action, the role, the digest, the campaign and the challenge of an approval. Part 2: form 1 (the
approver's presentation, the rule, the counts, the collector's challenges and every check of an approval). Part 3: form 2 (the nickname, the message that the approvers sign, the expiry, the signature, the use
of an approval). Part 4: the FROST core (group arithmetic and encodings, the hashes, the dealer, round one and two, the commitment list, the share check, the aggregate, the cofactored equation) and what a printed
share or nonce may show. A run of the gate takes about 90 seconds; a defect that is seen in check 1 costs a second or two.

ENTRY c7_5_r13_python_part_1 to part_5 and c7_5_r13_javascript_part_1 to part_5: gate C7.5 (R13 private allowance, in both languages, with the two cores that it stands on: the challenge that covers the
message of a composition and the RSA blind signatures of RFC 9474). Part 1 the two cores, part 2 the labels, the limits, the key and the pure functions, part 3 the mint and its grant, part 4 the spend,
part 5 the wallet. A run of the gate takes about 130 seconds.

ENTRY c7_3_r11_python_part_1 to part_12 and c7_3_r11_javascript_part_1 to part_13: gate C7.3 (R11 secret ballot, in both languages, with the two cores that it stands on: the exponential ElGamal with its
proofs on Baby Jubjub and the challenge that covers the message of a composition). The defects planted are those of the labels and the octets that are hashed (proofs, contexts, digests, the covering
challenge), of the group arithmetic and the encodings, of the proofs (every branch, every hash input, the randomness of the prover), of the patterns and the limits of an election, a choice and a share, of
the dealer and its checks, of the ballot (its shape, its proofs, its randomness), of the box (the fresh challenges, closing, the presentation, the copies), of the tally, the decryption shares and their
combination, of the audit (every refusal, in the order of its checks, with its own registries), and of what a printed dealing may show. The checks run in this order: 1 oracles, 2 the box, 3 the tally and
the audit (on a small election of two voters), 4 negative controls and limits, 5 and 6 the honest elections in both languages, 7 the limits shown, 8 nothing private and freshness. A run of the gate takes
about 20 to 25 minutes; a defect that is seen in check 1 costs seconds, in check 2 a minute or two, in check 3 or 4 several minutes, and one that is seen in check 8 costs the whole gate.

ENTRY c7_1_r9_python_part_1 to part_12 and c7_2_r10_python_part_1 to part_3: gates C7.1 (R9 hidden qualification, with its interface to the AnonCreds library) and C7.2 (R10 same subject). Python only (the
AnonCreds library has no JavaScript binding in this repository). The definitions of these two gates were GENERATED by operator (see tools/generate_operator_mutations_of_python_recipe_files_for_the_mutation_meta_test.py
and the docstrings of the definitions modules; C7.2 has 17 more that were written by hand), cut every 26 (C7.1) or 17 (C7.2) definitions in the order of the scanned files, and the check in which each must fail was
measured by a calibration run (never typed for the generated ones).

Usage:  .venv312/bin/python tools/mutation_checks_of_the_phase_7_gates.py --gate c7_1_r9_python_part_1 to c7_1_r9_python_part_12|c7_2_r10_python_part_1 to c7_2_r10_python_part_3|c7_6_r14_python_part_1|c7_6_r14_python_part_2|c7_6_r14_javascript_part_1|c7_6_r14_javascript_part_2|
                                                                           c7_7_r15_python_part_1|c7_7_r15_python_part_2|c7_7_r15_javascript_part_1|c7_7_r15_javascript_part_2|
                                                                           c7_4_r12_python_part_1|c7_4_r12_python_part_2|c7_4_r12_python_part_3|c7_4_r12_python_part_4|
                                                                           c7_4_r12_javascript_part_1|c7_4_r12_javascript_part_2|c7_4_r12_javascript_part_3|c7_4_r12_javascript_part_4|
                                                                           c7_5_r13_python_part_1 to c7_5_r13_python_part_5|c7_5_r13_javascript_part_1 to c7_5_r13_javascript_part_5|
                                                                           c7_3_r11_python_part_1 to c7_3_r11_python_part_12|c7_3_r11_javascript_part_1 to c7_3_r11_javascript_part_13 [--only NAME ...]
        .venv312/bin/python tools/mutation_checks_of_the_phase_7_gates.py --check-the-mutation-texts-only
Writes evidence/phase_c7_<n>_<entry>_gate_mutation_checks.json (only when every mutation of the entry was selected and all were caught as expected).
A run takes ONE frozen snapshot of python/ tools/ recipes/ javascript/ spec/ circuits/ and of the gate when it starts: an edit of any of them, or of the gate, after a run started makes the
evidence of that run NOT CURRENT (tools/report_which_mutation_evidence_still_describes_the_current_files.py).
"""
from __future__ import annotations

import subprocess
import sys
import tempfile
from pathlib import Path
from typing import List, Tuple

TOOLS_DIRECTORY = Path(__file__).resolve().parent
sys.path.insert(0, str(TOOLS_DIRECTORY))
import mutation_checks_of_the_phase_2_gates as machinery  # noqa: E402  (the machinery of the phase 2 tool is reused as it is)
import mutation_definitions_support_for_the_phase_7_gates as support_for_the_definitions  # noqa: E402,F401  (importing it makes the machinery use the driver of the Phase 7 gates)
from mutation_definitions_of_gate_c7_1_r9_python import MUTATIONS as GENERATED_DEFINITIONS_OF_R9_PYTHON  # noqa: E402
from mutation_definitions_of_gate_c7_1_r9_python_written_by_hand import MUTATIONS as DEFINITIONS_OF_R9_PYTHON_WRITTEN_BY_HAND  # noqa: E402
from mutation_definitions_of_gate_c7_2_r10_python import MUTATIONS as GENERATED_DEFINITIONS_OF_R10_PYTHON  # noqa: E402
from mutation_definitions_of_gate_c7_2_r10_python_written_by_hand import MUTATIONS as DEFINITIONS_OF_R10_PYTHON_WRITTEN_BY_HAND  # noqa: E402
from mutation_definitions_of_gate_c7_3_r11_javascript import DEFINITIONS_OF_R11_JAVASCRIPT  # noqa: E402
from mutation_definitions_of_gate_c7_3_r11_python import DEFINITIONS_OF_R11_PYTHON  # noqa: E402
from mutation_definitions_of_gate_c7_4_r12_javascript import DEFINITIONS_OF_R12_JAVASCRIPT  # noqa: E402
from mutation_definitions_of_gate_c7_4_r12_python import DEFINITIONS_OF_R12_PYTHON  # noqa: E402
from mutation_definitions_of_gate_c7_5_r13_javascript import DEFINITIONS_OF_R13_JAVASCRIPT  # noqa: E402
from mutation_definitions_of_gate_c7_5_r13_python import DEFINITIONS_OF_R13_PYTHON  # noqa: E402
from mutation_definitions_of_gate_c7_6_r14_javascript import DEFINITIONS_OF_R14_JAVASCRIPT  # noqa: E402
from mutation_definitions_of_gate_c7_6_r14_python import DEFINITIONS_OF_R14_PYTHON  # noqa: E402
from mutation_definitions_of_gate_c7_7_r15_javascript import DEFINITIONS_OF_R15_JAVASCRIPT  # noqa: E402
from mutation_definitions_of_gate_c7_7_r15_python import DEFINITIONS_OF_R15_PYTHON  # noqa: E402

Mutation = machinery.Mutation
GateUnderMutationTesting = machinery.GateUnderMutationTesting

NUMBER_OF_CHECKS_OF_GATE_C7_1 = 9
NUMBER_OF_CHECKS_OF_GATE_C7_2 = 8
NUMBER_OF_CHECKS_OF_GATE_C7_3 = 8
NUMBER_OF_CHECKS_OF_GATE_C7_4 = 8
NUMBER_OF_CHECKS_OF_GATE_C7_5 = 8
NUMBER_OF_CHECKS_OF_GATE_C7_6 = 8
NUMBER_OF_CHECKS_OF_GATE_C7_7 = 8


def find_the_gate_file_name_that_starts_with(gate_file_name_prefix: str) -> str:
  matches = sorted(path.name for path in (machinery.PROJECT_ROOT / "gates").glob(gate_file_name_prefix + "*.py"))
  if len(matches) != 1:
    raise SystemExit(f"expected exactly one gate file in gates/ that starts with {gate_file_name_prefix}, found {len(matches)}")
  return matches[0]


def split_definitions_in_two_before_the_definition_with_this_name(definitions: List[Mutation], name_of_the_first_definition_of_the_second_part: str) -> Tuple[List[Mutation], List[Mutation]]:
  names_of_the_definitions = [definition.name for definition in definitions]
  number_of_definitions_with_that_name = names_of_the_definitions.count(name_of_the_first_definition_of_the_second_part)
  if number_of_definitions_with_that_name != 1:
    raise SystemExit(f"the split of the definitions needs a definition named {name_of_the_first_definition_of_the_second_part} exactly once, it was found {number_of_definitions_with_that_name} times")
  position_of_the_first_definition_of_the_second_part = names_of_the_definitions.index(name_of_the_first_definition_of_the_second_part)
  return definitions[:position_of_the_first_definition_of_the_second_part], definitions[position_of_the_first_definition_of_the_second_part:]


def split_definitions_into_parts_that_start_at_the_definitions_with_these_names(definitions: List[Mutation], names_of_the_first_definitions_of_the_parts_after_the_first: List[str]) -> List[List[Mutation]]:
  """The definitions are cut before each named definition (each must exist exactly once, in the order given): the parts can run side by side, the mutants of one part run one after the other."""
  names_of_the_definitions = [definition.name for definition in definitions]
  positions_of_the_cuts: List[int] = []
  for name in names_of_the_first_definitions_of_the_parts_after_the_first:
    if names_of_the_definitions.count(name) != 1:
      raise SystemExit(f"the split of the definitions needs a definition named {name} exactly once, it was found {names_of_the_definitions.count(name)} times")
    positions_of_the_cuts.append(names_of_the_definitions.index(name))
  if positions_of_the_cuts != sorted(set(positions_of_the_cuts)):
    raise SystemExit("the cuts of the definitions are not in the order of the definitions")
  boundaries = [0] + positions_of_the_cuts + [len(definitions)]
  return [definitions[boundaries[index]:boundaries[index + 1]] for index in range(len(boundaries) - 1)]


def split_a_generated_list_into_parts_of_about_this_many_definitions(definitions: List[Mutation], number_of_definitions_in_a_part: int) -> List[List[Mutation]]:
  """The lists of gates C7.1 and C7.2 were GENERATED (tools/generate_operator_mutations_of_python_recipe_files_for_the_mutation_meta_test.py) and have no groups that a person made: they are cut every
  `number_of_definitions_in_a_part` definitions, in the order of the files that were scanned and of the lines in each file (so a part is a stretch of one file)."""
  names_of_the_first_definitions_of_the_parts_after_the_first = [definition.name for definition in definitions[number_of_definitions_in_a_part::number_of_definitions_in_a_part]]
  return split_definitions_into_parts_that_start_at_the_definitions_with_these_names(definitions, names_of_the_first_definitions_of_the_parts_after_the_first)


# ----- gates C7.1 (R9 and its interface to the AnonCreds library, 309 generated mutations and 4 written by hand) and C7.2 (R10, 33 generated mutations and 17 written by hand): a mutant costs the checks that run before the first failing check
NUMBER_OF_GENERATED_DEFINITIONS_IN_ONE_PART_OF_GATE_C7_1 = 27  # was 26 for the 309 generated definitions; with the 4 written by hand (313 in all) 27 keeps the 12 entries of gate C7.1
NUMBER_OF_GENERATED_DEFINITIONS_IN_ONE_PART_OF_GATE_C7_2 = 17
# the definitions of gates C7.1 and C7.2 are the generated ones and the ones that were written by hand (what is not an operator: a constant, a statement moved out of a lock, a dropped call, a copy not made)
DEFINITIONS_OF_R9_PYTHON = GENERATED_DEFINITIONS_OF_R9_PYTHON + DEFINITIONS_OF_R9_PYTHON_WRITTEN_BY_HAND
DEFINITIONS_OF_R10_PYTHON = GENERATED_DEFINITIONS_OF_R10_PYTHON + DEFINITIONS_OF_R10_PYTHON_WRITTEN_BY_HAND
MUTATIONS_OF_ENTRIES_C7_1_R9_PYTHON = split_a_generated_list_into_parts_of_about_this_many_definitions(DEFINITIONS_OF_R9_PYTHON, NUMBER_OF_GENERATED_DEFINITIONS_IN_ONE_PART_OF_GATE_C7_1)
MUTATIONS_OF_ENTRIES_C7_2_R10_PYTHON = split_a_generated_list_into_parts_of_about_this_many_definitions(DEFINITIONS_OF_R10_PYTHON, NUMBER_OF_GENERATED_DEFINITIONS_IN_ONE_PART_OF_GATE_C7_2)

# ----- gate C7.3 (R11 and its two cores): about 150 mutants per language, and a mutant that is caught in check 3 or 4 costs several minutes (the small election is counted first) and one that is caught in
# check 8 costs the whole gate (about 20 minutes), so the definitions are cut into 12 entries (Python) and 13 entries (JavaScript) of about an hour each, in the order of the definitions: the two cores
# (check 1, seconds each), the mutants of the randomness of the provers (check 8, the whole gate each), the patterns and the limits (check 4), the structures, the keys, the labels and the ballot
# (checks 1, 3 and 4), the ballot shape and the box (check 2), the tally and the shares (check 3), the audit (check 3), and at the end the text forms of a dealing (check 8, the whole gate each).
# A long limit for "hung": the honest gate takes 20 to 30 minutes on a quiet machine, and the machine is shared.
SECONDS_AFTER_WHICH_A_RUN_AGAINST_ONE_COPY_OF_GATE_C7_3_IS_CALLED_HUNG = 5400
NAMES_OF_THE_FIRST_DEFINITIONS_OF_THE_PARTS_2_TO_12_OF_R11_PYTHON = [
  "core_the_simulated_challenge_is_a_constant", "core_the_nonce_of_an_equality_proof_is_a_constant", "an_election_identifier_may_have_41_characters", "an_election_may_have_33_choices",
  "a_choice_name_may_hold_a_lone_surrogate", "an_object_may_have_a_field_that_is_not_expected", "a_ballot_of_another_election_is_not_recognised",
  "the_tally_starts_from_a_point_that_is_not_the_neutral_element", "the_shares_are_not_checked_when_they_are_combined", "the_audit_accepts_a_fresh_challenge_twice",
  "the_text_form_of_a_dealing_shows_the_tally_key"]
MUTATIONS_OF_ENTRIES_C7_3_R11_PYTHON = split_definitions_into_parts_that_start_at_the_definitions_with_these_names(
  DEFINITIONS_OF_R11_PYTHON, [f"r11_python_{name}" for name in NAMES_OF_THE_FIRST_DEFINITIONS_OF_THE_PARTS_2_TO_12_OF_R11_PYTHON])
NAMES_OF_THE_FIRST_DEFINITIONS_OF_THE_PARTS_2_TO_13_OF_R11_JAVASCRIPT = [
  "core_the_simulated_challenge_is_a_constant", "core_the_nonce_of_an_equality_proof_is_a_constant", "an_election_identifier_may_have_41_characters", "a_scalar_may_be_followed_by_other_characters",
  "a_choice_name_may_be_empty", "a_threshold_of_zero_is_accepted", "a_malformed_fresh_challenge_raises_instead_of_being_refused", "the_campaign_of_an_election_does_not_name_the_election",
  "an_authority_of_another_election_is_not_recognised", "the_audit_accepts_a_result_with_another_shape", "the_comparison_of_the_tallies_ignores_the_number_of_components",
  "the_text_form_of_a_dealing_shows_the_tally_key"]
MUTATIONS_OF_ENTRIES_C7_3_R11_JAVASCRIPT = split_definitions_into_parts_that_start_at_the_definitions_with_these_names(
  DEFINITIONS_OF_R11_JAVASCRIPT, [f"r11_javascript_{name}" for name in NAMES_OF_THE_FIRST_DEFINITIONS_OF_THE_PARTS_2_TO_13_OF_R11_JAVASCRIPT])

# ----- gate C7.4 (R12 and its two cores), gate C7.6 (R14 and its two cores) and gate C7.7 (R15): the definitions are cut into entries that can run side by side (the machinery runs the mutants of one entry one after the other)
NAMES_OF_THE_FIRST_DEFINITIONS_OF_THE_PARTS_2_3_AND_4_OF_R12 = ["an_approver_uses_one_campaign_for_every_action", "the_nickname_ignores_the_period", "a_share_shows_its_scalar_when_printed"]
MUTATIONS_OF_ENTRIES_C7_4_R12_PYTHON = split_definitions_into_parts_that_start_at_the_definitions_with_these_names(
  DEFINITIONS_OF_R12_PYTHON, [f"r12_python_{name}" for name in NAMES_OF_THE_FIRST_DEFINITIONS_OF_THE_PARTS_2_3_AND_4_OF_R12])
# (the JavaScript list is cut at the same places; what a printed share shows is "inspected" there: JavaScript has an inspection of an object as well as a text form)
NAMES_OF_THE_FIRST_DEFINITIONS_OF_THE_PARTS_2_3_AND_4_OF_R12_JAVASCRIPT = ["an_approver_uses_one_campaign_for_every_action", "the_nickname_ignores_the_period", "a_share_shows_its_scalar_when_inspected"]
MUTATIONS_OF_ENTRIES_C7_4_R12_JAVASCRIPT = split_definitions_into_parts_that_start_at_the_definitions_with_these_names(
  DEFINITIONS_OF_R12_JAVASCRIPT, [f"r12_javascript_{name}" for name in NAMES_OF_THE_FIRST_DEFINITIONS_OF_THE_PARTS_2_3_AND_4_OF_R12_JAVASCRIPT])
# gate C7.5 (R13 and its two cores): part 1 the two cores (every defect is seen in check 1, a second or two each), part 2 the labels, the limits, the key and the pure functions, part 3 the mint and its grant,
# part 4 the spend, part 5 the wallet
NAMES_OF_THE_FIRST_DEFINITIONS_OF_THE_PARTS_2_TO_5_OF_R13 = ["the_composition_name_is_changed", "a_mint_identifier_may_be_a_number", "the_answer_of_an_earlier_request_is_not_repeated", "a_wallet_does_not_know_its_balance"]
MUTATIONS_OF_ENTRIES_C7_5_R13_PYTHON = split_definitions_into_parts_that_start_at_the_definitions_with_these_names(
  DEFINITIONS_OF_R13_PYTHON, [f"r13_python_{name}" for name in NAMES_OF_THE_FIRST_DEFINITIONS_OF_THE_PARTS_2_TO_5_OF_R13])
MUTATIONS_OF_ENTRIES_C7_5_R13_JAVASCRIPT = split_definitions_into_parts_that_start_at_the_definitions_with_these_names(
  DEFINITIONS_OF_R13_JAVASCRIPT, [f"r13_javascript_{name}" for name in NAMES_OF_THE_FIRST_DEFINITIONS_OF_THE_PARTS_2_TO_5_OF_R13])
MUTATIONS_OF_ENTRY_C7_6_R14_PYTHON_PART_1, MUTATIONS_OF_ENTRY_C7_6_R14_PYTHON_PART_2 = split_definitions_in_two_before_the_definition_with_this_name(
  DEFINITIONS_OF_R14_PYTHON, "r14_python_the_claims_are_sorted_by_name")
MUTATIONS_OF_ENTRY_C7_6_R14_JAVASCRIPT_PART_1, MUTATIONS_OF_ENTRY_C7_6_R14_JAVASCRIPT_PART_2 = split_definitions_in_two_before_the_definition_with_this_name(
  DEFINITIONS_OF_R14_JAVASCRIPT, "r14_javascript_the_claims_are_sorted_by_name")
MUTATIONS_OF_ENTRY_C7_7_R15_PYTHON_PART_1, MUTATIONS_OF_ENTRY_C7_7_R15_PYTHON_PART_2 = split_definitions_in_two_before_the_definition_with_this_name(
  DEFINITIONS_OF_R15_PYTHON, "r15_python_the_signature_of_an_enrolment_is_not_verified")
MUTATIONS_OF_ENTRY_C7_7_R15_JAVASCRIPT_PART_1, MUTATIONS_OF_ENTRY_C7_7_R15_JAVASCRIPT_PART_2 = split_definitions_in_two_before_the_definition_with_this_name(
  DEFINITIONS_OF_R15_JAVASCRIPT, "r15_javascript_the_signature_of_an_enrolment_is_not_verified")

machinery.GATES.clear()  # the earlier phases have their own tools; this tool offers the entries of the Phase 7 gates
machinery.GATES.update({
  **{f"c7_1_r9_python_part_{part_number}": GateUnderMutationTesting(find_the_gate_file_name_that_starts_with("gate_c7_1_"), NUMBER_OF_CHECKS_OF_GATE_C7_1,
                                                                     f"phase_c7_1_r9_python_part_{part_number}_gate_mutation_checks", mutations_of_the_part)
     for part_number, mutations_of_the_part in enumerate(MUTATIONS_OF_ENTRIES_C7_1_R9_PYTHON, start=1)},
  **{f"c7_2_r10_python_part_{part_number}": GateUnderMutationTesting(find_the_gate_file_name_that_starts_with("gate_c7_2_"), NUMBER_OF_CHECKS_OF_GATE_C7_2,
                                                                      f"phase_c7_2_r10_python_part_{part_number}_gate_mutation_checks", mutations_of_the_part)
     for part_number, mutations_of_the_part in enumerate(MUTATIONS_OF_ENTRIES_C7_2_R10_PYTHON, start=1)},
  **{f"c7_3_r11_python_part_{part_number}": GateUnderMutationTesting(find_the_gate_file_name_that_starts_with("gate_c7_3_"), NUMBER_OF_CHECKS_OF_GATE_C7_3,
                                                                      f"phase_c7_3_r11_python_part_{part_number}_gate_mutation_checks", mutations_of_the_part,
                                                                      seconds_after_which_a_run_against_one_copy_of_this_gate_is_called_hung=SECONDS_AFTER_WHICH_A_RUN_AGAINST_ONE_COPY_OF_GATE_C7_3_IS_CALLED_HUNG)
     for part_number, mutations_of_the_part in enumerate(MUTATIONS_OF_ENTRIES_C7_3_R11_PYTHON, start=1)},
  **{f"c7_3_r11_javascript_part_{part_number}": GateUnderMutationTesting(find_the_gate_file_name_that_starts_with("gate_c7_3_"), NUMBER_OF_CHECKS_OF_GATE_C7_3,
                                                                          f"phase_c7_3_r11_javascript_part_{part_number}_gate_mutation_checks", mutations_of_the_part,
                                                                          seconds_after_which_a_run_against_one_copy_of_this_gate_is_called_hung=SECONDS_AFTER_WHICH_A_RUN_AGAINST_ONE_COPY_OF_GATE_C7_3_IS_CALLED_HUNG)
     for part_number, mutations_of_the_part in enumerate(MUTATIONS_OF_ENTRIES_C7_3_R11_JAVASCRIPT, start=1)},
  **{f"c7_4_r12_python_part_{part_number}": GateUnderMutationTesting(find_the_gate_file_name_that_starts_with("gate_c7_4_"), NUMBER_OF_CHECKS_OF_GATE_C7_4,
                                                                      f"phase_c7_4_r12_python_part_{part_number}_gate_mutation_checks", mutations_of_the_part)
     for part_number, mutations_of_the_part in enumerate(MUTATIONS_OF_ENTRIES_C7_4_R12_PYTHON, start=1)},
  **{f"c7_4_r12_javascript_part_{part_number}": GateUnderMutationTesting(find_the_gate_file_name_that_starts_with("gate_c7_4_"), NUMBER_OF_CHECKS_OF_GATE_C7_4,
                                                                          f"phase_c7_4_r12_javascript_part_{part_number}_gate_mutation_checks", mutations_of_the_part)
     for part_number, mutations_of_the_part in enumerate(MUTATIONS_OF_ENTRIES_C7_4_R12_JAVASCRIPT, start=1)},
  **{f"c7_5_r13_python_part_{part_number}": GateUnderMutationTesting(find_the_gate_file_name_that_starts_with("gate_c7_5_"), NUMBER_OF_CHECKS_OF_GATE_C7_5,
                                                                      f"phase_c7_5_r13_python_part_{part_number}_gate_mutation_checks", mutations_of_the_part)
     for part_number, mutations_of_the_part in enumerate(MUTATIONS_OF_ENTRIES_C7_5_R13_PYTHON, start=1)},
  **{f"c7_5_r13_javascript_part_{part_number}": GateUnderMutationTesting(find_the_gate_file_name_that_starts_with("gate_c7_5_"), NUMBER_OF_CHECKS_OF_GATE_C7_5,
                                                                          f"phase_c7_5_r13_javascript_part_{part_number}_gate_mutation_checks", mutations_of_the_part)
     for part_number, mutations_of_the_part in enumerate(MUTATIONS_OF_ENTRIES_C7_5_R13_JAVASCRIPT, start=1)},
  "c7_6_r14_python_part_1": GateUnderMutationTesting(find_the_gate_file_name_that_starts_with("gate_c7_6_"), NUMBER_OF_CHECKS_OF_GATE_C7_6, "phase_c7_6_r14_python_part_1_gate_mutation_checks",
                                                     MUTATIONS_OF_ENTRY_C7_6_R14_PYTHON_PART_1),
  "c7_6_r14_python_part_2": GateUnderMutationTesting(find_the_gate_file_name_that_starts_with("gate_c7_6_"), NUMBER_OF_CHECKS_OF_GATE_C7_6, "phase_c7_6_r14_python_part_2_gate_mutation_checks",
                                                     MUTATIONS_OF_ENTRY_C7_6_R14_PYTHON_PART_2),
  "c7_6_r14_javascript_part_1": GateUnderMutationTesting(find_the_gate_file_name_that_starts_with("gate_c7_6_"), NUMBER_OF_CHECKS_OF_GATE_C7_6, "phase_c7_6_r14_javascript_part_1_gate_mutation_checks",
                                                         MUTATIONS_OF_ENTRY_C7_6_R14_JAVASCRIPT_PART_1),
  "c7_6_r14_javascript_part_2": GateUnderMutationTesting(find_the_gate_file_name_that_starts_with("gate_c7_6_"), NUMBER_OF_CHECKS_OF_GATE_C7_6, "phase_c7_6_r14_javascript_part_2_gate_mutation_checks",
                                                         MUTATIONS_OF_ENTRY_C7_6_R14_JAVASCRIPT_PART_2),
  "c7_7_r15_python_part_1": GateUnderMutationTesting(find_the_gate_file_name_that_starts_with("gate_c7_7_"), NUMBER_OF_CHECKS_OF_GATE_C7_7, "phase_c7_7_r15_python_part_1_gate_mutation_checks",
                                                     MUTATIONS_OF_ENTRY_C7_7_R15_PYTHON_PART_1),
  "c7_7_r15_python_part_2": GateUnderMutationTesting(find_the_gate_file_name_that_starts_with("gate_c7_7_"), NUMBER_OF_CHECKS_OF_GATE_C7_7, "phase_c7_7_r15_python_part_2_gate_mutation_checks",
                                                     MUTATIONS_OF_ENTRY_C7_7_R15_PYTHON_PART_2),
  "c7_7_r15_javascript_part_1": GateUnderMutationTesting(find_the_gate_file_name_that_starts_with("gate_c7_7_"), NUMBER_OF_CHECKS_OF_GATE_C7_7, "phase_c7_7_r15_javascript_part_1_gate_mutation_checks",
                                                         MUTATIONS_OF_ENTRY_C7_7_R15_JAVASCRIPT_PART_1),
  "c7_7_r15_javascript_part_2": GateUnderMutationTesting(find_the_gate_file_name_that_starts_with("gate_c7_7_"), NUMBER_OF_CHECKS_OF_GATE_C7_7, "phase_c7_7_r15_javascript_part_2_gate_mutation_checks",
                                                         MUTATIONS_OF_ENTRY_C7_7_R15_JAVASCRIPT_PART_2)})
machinery.__doc__ = __doc__  # the command line description


def check_that_every_old_text_appears_once_and_that_every_mutated_file_still_compiles() -> int:
  """No run: for every mutation of every entry, the old text appears exactly once in its file (as the machinery requires), the new text differs from it, and the mutated file is still a program
  (Python: compile; JavaScript: `node --check`; JSON: parse). Names are unique over all entries. Returns the number of problems."""
  problems: List[str] = []
  names_seen: set = set()
  number_of_mutations = 0
  for entry_name, gate in machinery.GATES.items():
    for mutation in gate.mutations:
      number_of_mutations += 1
      if mutation.name in names_seen:
        problems.append(f"{entry_name}/{mutation.name}: the name is used twice")
      names_seen.add(mutation.name)
      if not mutation.checks_in_which_the_gate_must_fail or not all(1 <= number <= gate.number_of_checks_to_run_against_each_copy for number in mutation.checks_in_which_the_gate_must_fail):
        problems.append(f"{entry_name}/{mutation.name}: the expected failing checks {sorted(mutation.checks_in_which_the_gate_must_fail)} are not among the checks that are run")
      path = machinery.PROJECT_ROOT / mutation.file_relative_to_the_project_root
      if not path.is_file():
        problems.append(f"{entry_name}/{mutation.name}: no file {mutation.file_relative_to_the_project_root}")
        continue
      mutated_text = path.read_text(encoding="utf-8")
      for old_text, new_text in ((mutation.exact_old_text_that_appears_once, mutation.new_text), *mutation.additional_replacements_in_the_same_file):
        occurrences = mutated_text.count(old_text)
        if occurrences != 1:
          problems.append(f"{entry_name}/{mutation.name}: the old text appears {occurrences} times in {mutation.file_relative_to_the_project_root}, it must appear exactly once")
          break
        if new_text == old_text:
          problems.append(f"{entry_name}/{mutation.name}: the new text equals the old text")
        mutated_text = mutated_text.replace(old_text, new_text, 1)
      else:
        if path.suffix == ".py":
          try:
            compile(mutated_text, str(path), "exec")
          except SyntaxError as problem:
            problems.append(f"{entry_name}/{mutation.name}: the mutated Python file does not compile: {problem}")
        elif path.suffix == ".json":
          import json
          try:
            json.loads(mutated_text)
          except ValueError as problem:
            problems.append(f"{entry_name}/{mutation.name}: the mutated JSON file does not parse: {problem}")
        elif path.suffix == ".mjs":
          with tempfile.TemporaryDirectory(prefix="airs_zkpr_mutated_text_check_") as scratch_directory:
            mutated_path = Path(scratch_directory) / path.name
            mutated_path.write_text(mutated_text, encoding="utf-8")
            outcome = subprocess.run([machinery.toolchain.NODE_EXECUTABLE, "--check", str(mutated_path)], capture_output=True, text=True, timeout=60)
            if outcome.returncode != 0:
              problems.append(f"{entry_name}/{mutation.name}: the mutated JavaScript file does not pass `node --check`: {outcome.stderr[-300:]}")
  for problem in problems:
    print("PROBLEM: " + problem)
  print(f"{number_of_mutations} mutations in {len(machinery.GATES)} entries looked at; {len(problems)} problems")
  return len(problems)


if __name__ == "__main__":
  if "--check-the-mutation-texts-only" in sys.argv:
    sys.exit(1 if check_that_every_old_text_appears_once_and_that_every_mutated_file_still_compiles() > 0 else 0)
  machinery.main()
