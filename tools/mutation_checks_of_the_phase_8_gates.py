"""Meta-test of the Phase 8 gate C8.1 (the test vectors for R1 to R8, run by the Python library and by the JavaScript library): do the vectors, the two runners and the gate have teeth?
(Methodology: a gate that has never been seen to fail is not yet evidence.)

It is the same method, and the same machinery, as tools/mutation_checks_of_the_phase_2_gates.py (read the description there): each mutation deliberately breaks ONE behaviour of a private
copy of a library (or of a runner) and the checks of the gate are run against that copy; the gate must FAIL, and in the check that is named for that mutation. A mutation that survives
means that the vector files cannot see that kind of defect: the vectors must then be strengthened (the maker tools/generate_test_vectors_for_recipes_r1_to_r8.py), never the mutation
weakened. The copy WITHOUT any mutation (the baseline) must pass first. The real project is never touched.

WHAT THE MUTATIONS ARE. The point of test vectors is that a library that is wrong in a place that the vectors name is found by the vectors, in the language of that library. The defects planted
here are those of the RC-04 contract row: the edges of the root age, of the clock skew and of the list size (and the same for the marks roots of R8), a depth that is not compared, members
that are tolerated, a scope, a challenge, a period, a Disclosure Agent key, trusted issuers, a refuse-at value and a marks list that are not compared, a proof that is not verified, a replay that
is not refused (challenges, participations, tickets), an agent whose key was recovered that is not refused, the R6 tag (cut short; a window that is not clipped; an upper-case spelling), the R7
binding (parts swapped; any spelling accepted; a challenge that is not canonical), the numbering of identifiers of R5, and the encodings (the field prime accepted, the default port kept, a period
with a bar). Every one of them is planted in BOTH libraries, in the Python library for the entries c8_1_python_1 to c8_1_python_4 and in the JavaScript library for c8_1_javascript.
The runners and the gate themselves are mutated too: a runner that does not compare the reason, that always exits with status 0, that skips the last case of every sequence, that shares one set
of registries between sequences, that ignores the options of a case, that tells the verifier to expect the challenge that the presentation names, or that does not run the function vectors.

THE CHECKS (see gates/gate_c8_1_...py): 1 the files are well formed, 2 coverage, 3 the JAVASCRIPT runner, 4 the PYTHON runner, 5 the two runners agree, 6 negative controls. A defect in the
JavaScript library is therefore found in check 3 after about 11 s, a defect in the Python library in check 4 after about 110 s (the pure-Python verification of every real proof), and a defect
in a runner that makes it too lenient (the reason not compared, exit status 0) only in check 6 (about 170 s), because every check before it agrees with a lenient runner.

FIVE ENTRIES, so that the long ones can run as parallel jobs, each with its own evidence file (the report tool globs evidence/phase_*_gate_mutation_checks.json):
  c8_1_javascript  the defects planted in the JavaScript library and in the JavaScript runner     about 20 minutes
  c8_1_python_1    ... python_4   the defects planted in the Python library and in the Python runner   about 20 to 25 minutes each

Usage:  .venv312/bin/python tools/mutation_checks_of_the_phase_8_gates.py --gate c8_1_javascript|c8_1_python_1|c8_1_python_2|c8_1_python_3|c8_1_python_4 [--only NAME ...]
        .venv312/bin/python tools/mutation_checks_of_the_phase_8_gates.py --check-the-mutation-texts-only
          (no run: shows that every old text appears exactly once in its file and that every mutated file still compiles; takes seconds)
A run takes ONE frozen snapshot of python/ tools/ recipes/ javascript/ spec/ circuits/ and of the gate when it starts: an edit of any of them, or of the gate, after a run started makes the
evidence of that run NOT CURRENT (tools/report_which_mutation_evidence_still_describes_the_current_files.py). Do not edit them while the five runs are in progress.
Writes evidence/phase_c8_1_<entry>_gate_mutation_checks.json (only when every mutation of the entry was selected and all were caught as expected).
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

Mutation = machinery.Mutation
GateUnderMutationTesting = machinery.GateUnderMutationTesting

NUMBER_OF_THE_CHECK_OF_THE_JAVASCRIPT_RUNNER = 3
NUMBER_OF_THE_CHECK_OF_THE_PYTHON_RUNNER = 4
NUMBER_OF_THE_CHECK_OF_THE_NEGATIVE_CONTROLS = 6
CHECKS_THAT_FIND_A_DEFECT_OF_THE_JAVASCRIPT_LIBRARY = {NUMBER_OF_THE_CHECK_OF_THE_JAVASCRIPT_RUNNER}
CHECKS_THAT_FIND_A_DEFECT_OF_THE_PYTHON_LIBRARY = {NUMBER_OF_THE_CHECK_OF_THE_PYTHON_RUNNER}
CHECKS_THAT_FIND_A_RUNNER_THAT_IS_TOO_LENIENT = {NUMBER_OF_THE_CHECK_OF_THE_NEGATIVE_CONTROLS}

PYTHON_LIBRARY = "python/airs_zero_knowledge_privacy_recipes/"
JAVASCRIPT_LIBRARY = "javascript/src/"
PYTHON_RUNNER_FILE = "tools/run_test_vectors_with_the_python_library.py"
JAVASCRIPT_RUNNER_FILE = "tools/run_test_vectors_with_the_javascript_library.mjs"

PYTHON_COMMON_STEPS_FILE = PYTHON_LIBRARY + "presentations/common_presentation_verification_steps.py"
PYTHON_LIST_MEMBERSHIP_FILE = PYTHON_LIBRARY + "presentations/list_membership_presentations.py"
PYTHON_SPEED_LIMIT_FILE = PYTHON_LIBRARY + "presentations/speed_limit_presentations.py"
PYTHON_SEALED_PRESENTATIONS_FILE = PYTHON_LIBRARY + "presentations/sealed_identifier_presentations.py"
PYTHON_REPUTATION_FILE = PYTHON_LIBRARY + "presentations/invisible_reputation_presentations.py"
PYTHON_CHALLENGE_REGISTRY_FILE = PYTHON_LIBRARY + "core/single_use_challenge_registry.py"
PYTHON_SEALED_CORE_FILE = PYTHON_LIBRARY + "core/sealed_identifiers_and_boxes_for_the_disclosure_agent.py"
PYTHON_ENCODINGS_FILE = PYTHON_LIBRARY + "core/protocol_conventions_and_encodings.py"
PYTHON_R3_FILE = "recipes/r3-one-participation-per-hardware-unit/python/one_participation_per_hardware_unit.py"
PYTHON_R6_FILE = "recipes/r6-rotating-presence-tags/python/rotating_presence_tags.py"
PYTHON_R7_FILE = "recipes/r7-person-fact-bound-to-agent-nickname/python/bound_fact_binding.py"

JAVASCRIPT_COMMON_STEPS_FILE = JAVASCRIPT_LIBRARY + "presentations/common_presentation_verification_steps.mjs"
JAVASCRIPT_LIST_MEMBERSHIP_FILE = JAVASCRIPT_LIBRARY + "presentations/list_membership_presentations.mjs"
JAVASCRIPT_SPEED_LIMIT_FILE = JAVASCRIPT_LIBRARY + "presentations/speed_limit_presentations.mjs"
JAVASCRIPT_SEALED_PRESENTATIONS_FILE = JAVASCRIPT_LIBRARY + "presentations/sealed_identifier_presentations.mjs"
JAVASCRIPT_REPUTATION_FILE = JAVASCRIPT_LIBRARY + "presentations/invisible_reputation_presentations.mjs"
JAVASCRIPT_CHALLENGE_REGISTRY_FILE = JAVASCRIPT_LIBRARY + "core/single_use_challenge_registry.mjs"
JAVASCRIPT_SEALED_CORE_FILE = JAVASCRIPT_LIBRARY + "core/sealed_identifiers_and_boxes_for_the_disclosure_agent.mjs"
JAVASCRIPT_ENCODINGS_FILE = JAVASCRIPT_LIBRARY + "core/protocol_conventions_and_encodings.mjs"
JAVASCRIPT_R3_FILE = "recipes/r3-one-participation-per-hardware-unit/javascript/one_participation_per_hardware_unit.mjs"
JAVASCRIPT_R6_FILE = "recipes/r6-rotating-presence-tags/javascript/rotating_presence_tags.mjs"
JAVASCRIPT_R7_FILE = "recipes/r7-person-fact-bound-to-agent-nickname/javascript/bound_fact_binding.mjs"


# ================================================================================================================================================ helpers that build the new texts

def split_the_indentation_off_the_first_line(text: str) -> Tuple[str, str]:
  first_line = text.split("\n", 1)[0]
  stripped_first_line = first_line.lstrip(" ")
  return first_line[:len(first_line) - len(stripped_first_line)], stripped_first_line


def a_python_condition_that_is_never_true(old_condition_line_with_line_feed: str) -> str:
  """The line `if <condition>:` (or `elif`) becomes `if False:`; the block under it stays, and never runs."""
  indentation, stripped_line = split_the_indentation_off_the_first_line(old_condition_line_with_line_feed)
  keyword = "elif" if stripped_line.startswith("elif ") else "if"
  return f"{indentation}{keyword} False:  # MUTATION: this condition is never true, so what it guards never happens\n"


def a_javascript_condition_that_is_never_true(old_if_line_with_line_feed: str) -> str:
  """The line `if (<condition>) ...` becomes `if (false) ...`, with the text after the condition unchanged (a block that never runs, or a statement that never happens)."""
  indentation, stripped_line = split_the_indentation_off_the_first_line(old_if_line_with_line_feed)
  if not stripped_line.startswith("if ("):
    raise SystemExit(f"not a line that starts with `if (`: {old_if_line_with_line_feed!r}")
  depth_of_open_parentheses = 0
  for position, character in enumerate(stripped_line):
    if character == "(":
      depth_of_open_parentheses += 1
    elif character == ")":
      depth_of_open_parentheses -= 1
      if depth_of_open_parentheses == 0:
        text_after_the_condition = stripped_line[position + 1:].rstrip("\n")
        return f"{indentation}if (false){text_after_the_condition}  // MUTATION: this condition is never true, so what it guards never happens\n"
  raise SystemExit(f"the parentheses of this condition do not close: {old_if_line_with_line_feed!r}")


def a_line_with_one_part_changed(old_line_with_line_feed: str, old_part: str, new_part: str, comment_marker: str, comment: str) -> str:
  """The same line with one part (that appears once in it) replaced, and a comment that says what the mutation is."""
  if old_line_with_line_feed.count(old_part) != 1:
    raise SystemExit(f"the part {old_part!r} does not appear exactly once in the line {old_line_with_line_feed!r}")
  return old_line_with_line_feed.rstrip("\n").replace(old_part, new_part, 1) + f"  {comment_marker} MUTATION: {comment}\n"


def a_python_line_with_one_part_changed(old_line_with_line_feed: str, old_part: str, new_part: str, comment: str) -> str:
  return a_line_with_one_part_changed(old_line_with_line_feed, old_part, new_part, "#", comment)


def a_javascript_line_with_one_part_changed(old_line_with_line_feed: str, old_part: str, new_part: str, comment: str) -> str:
  return a_line_with_one_part_changed(old_line_with_line_feed, old_part, new_part, "//", comment)


def make_a_mutation(definition: Tuple, checks_in_which_the_gate_must_fail: set) -> Mutation:
  name, what_real_defect_it_stands_for, file_relative_to_the_project_root, old_text, new_text = definition
  return Mutation(name, what_real_defect_it_stands_for, file_relative_to_the_project_root, old_text, new_text, checks_in_which_the_gate_must_fail)


def make_the_mutations_of_a_library_from_the_definitions(definitions: List[Tuple], checks_in_which_the_gate_must_fail: set) -> List[Mutation]:
  return [make_a_mutation(definition, checks_in_which_the_gate_must_fail) for definition in definitions]


# ================================================================================================================================================ the exact old texts: Python library
# (every old text must appear exactly once in its file: the machinery refuses a mutation otherwise; --check-the-mutation-texts-only looks at all of them, and at whether the mutated file still compiles)

PY_ROOT_AGE_LINE = "  if now_unix_seconds - newest_matching_root.issued_at > maximum_root_age_in_seconds:\n"
PY_ROOT_FUTURE_LINE = "  if newest_matching_root.issued_at - now_unix_seconds > ALLOWED_CLOCK_SKEW_IN_SECONDS:\n"
PY_LIST_SIZE_LINE = "  if newest_matching_root.entry_count < minimum_list_size:\n"
PY_ROOT_DEPTH_LINE = "  if any(item.tree_depth != expected_tree_depth for item in newest_matching_roots):\n"
PY_EXTRA_MEMBERS_LINE = '  if set(presentation.keys()) != set(recipe_definition.presentation_member_names) or presentation["format"] != PRESENTATION_FORMAT_TEXT:\n'
PY_WRONG_RECIPE_LINE = '  if presentation.get("recipe") != recipe_definition.recipe_name:\n'
PY_LIST_MEMBERSHIP_SCOPE_LINE = '  if has_scope and presentation["scope"] != expected_scope_text:\n'
PY_LIST_MEMBERSHIP_CHALLENGE_LINE = "  if presented_challenge != expected_challenge_field_element:\n"
PY_LIST_MEMBERSHIP_PROOF_CALL = (
  "  reject_unless_groth16_proof_verifies(\n"
  "    get_default_groth16_verification_engine() if groth16_verification_engine is None else groth16_verification_engine, load_bundled_verification_key(recipe_definition), proof,\n"
  "    build_public_signal_decimal_texts_in_circuit_order(recipe_definition, public_values))\n")
PY_LIST_MEMBERSHIP_REPLAY_LINE = "  if not registry.try_to_record_this_challenge_as_accepted_exactly_once(encode_field_element_as_wire_text(expected_challenge_field_element)):\n"
PY_CHALLENGE_REGISTRY_SEEN_LINE = "      if challenge_value in self._forget_at_unix_seconds_by_accepted_challenge:\n"
PY_R3_REPLAY_LINE = "  if not registry.try_to_record_this_participation_exactly_once(scope_text, verified.nickname_wire_text):\n"
PY_R4_TICKET_REUSE_LINE = "  if recording_outcome.outcome_name != OUTCOME_FIRST_USE_OF_THIS_TICKET_WAS_RECORDED:\n"
PY_R4_PERIOD_LINE = '  if presentation["period"] != period_text:\n'
PY_R4_BANNED_LINE = ("  if seen_tickets.presentation_belongs_to_an_agent_whose_key_was_recovered(expected_epoch.epoch_field_element, presented_ticket, expected_line_point, presented_line_value):\n")
PY_R5_KEY_LINE = "  if tuple(presented_disclosure_agent_public_key) != policy_key:\n"
PY_R5_REPLAY_LINE = "  if not registry.try_to_record_this_challenge_as_accepted_exactly_once(encode_field_element_as_wire_text(expected_challenge_field_element)):\n"
PY_R5_CONSONANT_NUMBER_LINE = "    consonant_number = consonant_number * len(CONSONANT_ALPHABET) + CONSONANT_ALPHABET.index(consonant)\n"
PY_R8_ISSUERS_LINE = "  if presented_trusted_issuers != list(trusted_issuers):\n"
PY_R8_REFUSE_AT_LINE = "  if presented_refuse_at != refuse_at:\n"
PY_R8_MARKS_LIST_LINE = "  if presented_marks_list_name != marks_list_name:\n"
PY_R8_MARKS_ROOT_AGE_LINE = "  if now_unix_seconds - newest_matching_root.issued_at > maximum_root_age_in_seconds:\n"
PY_R8_MARKS_ROOT_FUTURE_LINE = "  if newest_matching_root.issued_at - now_unix_seconds > ALLOWED_CLOCK_SKEW_IN_SECONDS:\n"
PY_R8_MARKS_ROOT_DEPTH_LINE = "  if any(item.tree_depth != expected_marks_tree_depth for item in newest_matching_roots):\n"
PY_R8_REPLAY_LINE = "  if not challenges.try_to_record_this_challenge_as_accepted_exactly_once(encode_field_element_as_wire_text(expected_challenge_field_element)):\n"
PY_R6_TAG_LINE = '  return compute_hmac_sha256_octets(bytes(tag_key_octets), period_number.to_bytes(8, "big"))[:ROTATING_TAG_OCTET_COUNT]\n'
PY_R6_FIRST_PERIOD_LINE = "  first_period = max(0, current_period_number - accepted_periods_before_current)\n"
PY_R6_LAST_PERIOD_LINE = "  last_period = min(MAXIMUM_PERIOD_NUMBER, current_period_number + accepted_periods_after_current)\n"
PY_R6_SPELLING_LINE = "  if observed_tag_hexadecimal != observed_tag_octets.hex():\n"
PY_R7_BINDING_LINE = '  return hashlib.sha256(challenge.to_bytes(32, "big") + nickname.to_bytes(32, "big")).digest()\n'
PY_R7_COMPARISON_LINE = '  return hmac.compare_digest(binding_hexadecimal.encode("utf-8", "replace"), expected.encode("ascii"))\n'
PY_R7_CHALLENGE_CHECK_LINE = '  _require_canonical_field_element(challenge, "challenge")\n'
PY_ENCODINGS_PRIME_LINE = "  if value >= BN254_SCALAR_FIELD_PRIME:\n"
PY_ENCODINGS_DEFAULT_PORT_LINE = "    if port == _DEFAULT_PORT_BY_SCHEME[scheme]:\n"
PY_ENCODINGS_BAR_LINE = '  if "|" in period_text or any(ord(character) < 0x20 or ord(character) == 0x7F for character in period_text):\n'

PYTHON_MUTATIONS_OF_THE_COMMON_STEPS_AND_OF_R1_TO_R3 = [
  ("python_a_root_exactly_as_old_as_the_maximum_is_refused", "an off-by-one at the edge of the root age: a root that is exactly 86400 s old is refused (the maximum is inclusive)",
   PYTHON_COMMON_STEPS_FILE, PY_ROOT_AGE_LINE, a_python_line_with_one_part_changed(PY_ROOT_AGE_LINE, " > maximum_root_age_in_seconds", " >= maximum_root_age_in_seconds", "the edge is refused")),
  ("python_a_root_exactly_300_seconds_in_the_future_is_refused", "an off-by-one at the edge of the clock skew: a root issued exactly 300 s ahead is refused (the skew is inclusive)",
   PYTHON_COMMON_STEPS_FILE, PY_ROOT_FUTURE_LINE, a_python_line_with_one_part_changed(PY_ROOT_FUTURE_LINE, " > ALLOWED_CLOCK_SKEW_IN_SECONDS", " >= ALLOWED_CLOCK_SKEW_IN_SECONDS", "the edge is refused")),
  ("python_a_list_of_exactly_the_minimum_size_is_refused", "an off-by-one at the edge of the list size: a list with exactly the minimum number of entries is refused",
   PYTHON_COMMON_STEPS_FILE, PY_LIST_SIZE_LINE, a_python_line_with_one_part_changed(PY_LIST_SIZE_LINE, " < minimum_list_size", " <= minimum_list_size", "the edge is refused")),
  ("python_the_depth_of_the_signed_root_is_not_compared", "a signed root of a tree of another depth is accepted (the proof then cannot verify, or does, against a lying record)",
   PYTHON_COMMON_STEPS_FILE, PY_ROOT_DEPTH_LINE, a_python_condition_that_is_never_true(PY_ROOT_DEPTH_LINE)),
  ("python_members_that_the_recipe_does_not_define_are_tolerated", "a presentation with an extra member is accepted (a place to hide a tracking value)",
   PYTHON_COMMON_STEPS_FILE, PY_EXTRA_MEMBERS_LINE, '  if presentation["format"] != PRESENTATION_FORMAT_TEXT:  # MUTATION: members that the recipe does not define are tolerated\n'),
  ("python_a_presentation_of_another_recipe_is_not_noticed", "the recipe name of a presentation is not compared",
   PYTHON_COMMON_STEPS_FILE, PY_WRONG_RECIPE_LINE, a_python_condition_that_is_never_true(PY_WRONG_RECIPE_LINE)),
  ("python_the_scope_is_not_compared", "a presentation made for another relying party (scope) is accepted: a nickname is replayed across sites",
   PYTHON_LIST_MEMBERSHIP_FILE, PY_LIST_MEMBERSHIP_SCOPE_LINE, a_python_condition_that_is_never_true(PY_LIST_MEMBERSHIP_SCOPE_LINE)),
  ("python_the_challenge_is_not_compared", "a presentation that answers another challenge is accepted: a recorded presentation is replayed",
   PYTHON_LIST_MEMBERSHIP_FILE, PY_LIST_MEMBERSHIP_CHALLENGE_LINE, a_python_condition_that_is_never_true(PY_LIST_MEMBERSHIP_CHALLENGE_LINE)),
  ("python_the_proof_is_not_verified", "a verifier that never calls the Groth16 verification: any bytes that have the shape of a proof are accepted",
   PYTHON_LIST_MEMBERSHIP_FILE, PY_LIST_MEMBERSHIP_PROOF_CALL, "  pass  # MUTATION: the proof is not verified\n"),
  ("python_a_replayed_challenge_is_not_refused_by_the_verifier", "the verifier does not record the challenge: the same presentation is accepted twice",
   PYTHON_LIST_MEMBERSHIP_FILE, PY_LIST_MEMBERSHIP_REPLAY_LINE, a_python_condition_that_is_never_true(PY_LIST_MEMBERSHIP_REPLAY_LINE)),
]

PYTHON_MUTATIONS_OF_THE_REGISTRIES_AND_OF_R3_AND_R4_AND_R5 = [
  ("python_the_challenge_registry_forgets_what_it_recorded", "a registry that never reports a repeat: every challenge is new",
   PYTHON_CHALLENGE_REGISTRY_FILE, PY_CHALLENGE_REGISTRY_SEEN_LINE, a_python_condition_that_is_never_true(PY_CHALLENGE_REGISTRY_SEEN_LINE)),
  ("python_a_second_participation_of_one_unit_is_not_refused", "R3: one hardware unit takes part twice in one campaign",
   PYTHON_R3_FILE, PY_R3_REPLAY_LINE, a_python_condition_that_is_never_true(PY_R3_REPLAY_LINE)),
  ("python_a_second_use_of_one_ticket_is_not_refused", "R4: the same numbered ticket is accepted twice (the speed limit is no limit)",
   PYTHON_SPEED_LIMIT_FILE, PY_R4_TICKET_REUSE_LINE, a_python_condition_that_is_never_true(PY_R4_TICKET_REUSE_LINE)),
  ("python_the_period_of_a_speed_limit_presentation_is_not_compared", "R4: a presentation made for another period is accepted",
   PYTHON_SPEED_LIMIT_FILE, PY_R4_PERIOD_LINE, a_python_condition_that_is_never_true(PY_R4_PERIOD_LINE)),
  ("python_an_agent_whose_key_was_recovered_is_not_refused", "R4: an agent that used a ticket twice (and so lost its key for the period) is still accepted",
   PYTHON_SPEED_LIMIT_FILE, PY_R4_BANNED_LINE, a_python_condition_that_is_never_true(PY_R4_BANNED_LINE)),
  ("python_the_key_of_the_disclosure_agent_is_not_compared", "R5: an identifier sealed to ANOTHER Disclosure Agent's key is accepted (it could be opened by a party that the relying party does not trust)",
   PYTHON_SEALED_PRESENTATIONS_FILE, PY_R5_KEY_LINE, a_python_condition_that_is_never_true(PY_R5_KEY_LINE)),
  ("python_a_replayed_sealed_presentation_is_accepted", "R5: the sealed presentation is accepted again",
   PYTHON_SEALED_PRESENTATIONS_FILE, PY_R5_REPLAY_LINE, a_python_condition_that_is_never_true(PY_R5_REPLAY_LINE)),
  ("python_the_number_of_an_identifier_is_computed_in_base_21", "R5: the letters of an identifier are numbered in a base that is not the 19 consonants",
   PYTHON_SEALED_CORE_FILE, PY_R5_CONSONANT_NUMBER_LINE, a_python_line_with_one_part_changed(PY_R5_CONSONANT_NUMBER_LINE, "* len(CONSONANT_ALPHABET) +", "* (len(CONSONANT_ALPHABET) + 1) +", "base 20")),
]

PYTHON_MUTATIONS_OF_R8 = [
  ("python_the_trusted_issuers_are_not_compared", "R8: a presentation that counts the marks of other issuers than the verifier trusts is accepted",
   PYTHON_REPUTATION_FILE, PY_R8_ISSUERS_LINE, a_python_condition_that_is_never_true(PY_R8_ISSUERS_LINE)),
  ("python_the_refuse_at_value_is_not_compared", "R8: a presentation that was made for a looser threshold is accepted",
   PYTHON_REPUTATION_FILE, PY_R8_REFUSE_AT_LINE, a_python_condition_that_is_never_true(PY_R8_REFUSE_AT_LINE)),
  ("python_the_marks_list_is_not_compared", "R8: a presentation that was made against another marks list is accepted",
   PYTHON_REPUTATION_FILE, PY_R8_MARKS_LIST_LINE, a_python_condition_that_is_never_true(PY_R8_MARKS_LIST_LINE)),
  ("python_a_marks_root_exactly_as_old_as_the_maximum_is_refused", "R8: an off-by-one at the edge of the age of a marks root",
   PYTHON_REPUTATION_FILE, PY_R8_MARKS_ROOT_AGE_LINE, a_python_line_with_one_part_changed(PY_R8_MARKS_ROOT_AGE_LINE, " > maximum_root_age_in_seconds", " >= maximum_root_age_in_seconds", "the edge is refused")),
  ("python_a_marks_root_exactly_300_seconds_in_the_future_is_refused", "R8: an off-by-one at the edge of the clock skew of a marks root",
   PYTHON_REPUTATION_FILE, PY_R8_MARKS_ROOT_FUTURE_LINE,
   a_python_line_with_one_part_changed(PY_R8_MARKS_ROOT_FUTURE_LINE, " > ALLOWED_CLOCK_SKEW_IN_SECONDS", " >= ALLOWED_CLOCK_SKEW_IN_SECONDS", "the edge is refused")),
  ("python_the_depth_of_the_marks_root_is_not_compared", "R8: a marks root of a list of another capacity is accepted",
   PYTHON_REPUTATION_FILE, PY_R8_MARKS_ROOT_DEPTH_LINE, a_python_condition_that_is_never_true(PY_R8_MARKS_ROOT_DEPTH_LINE)),
  ("python_a_replayed_reputation_presentation_is_accepted", "R8: the reputation presentation is accepted again",
   PYTHON_REPUTATION_FILE, PY_R8_REPLAY_LINE, a_python_condition_that_is_never_true(PY_R8_REPLAY_LINE)),
]

PYTHON_MUTATIONS_OF_R6_AND_R7_AND_THE_ENCODINGS = [
  ("python_the_rotating_tag_is_cut_at_15_octets", "R6: the tag has 15 octets, not 16",
   PYTHON_R6_FILE, PY_R6_TAG_LINE, a_python_line_with_one_part_changed(PY_R6_TAG_LINE, "[:ROTATING_TAG_OCTET_COUNT]", "[:ROTATING_TAG_OCTET_COUNT - 1]", "15 octets")),
  ("python_the_recognition_window_is_not_clipped_at_period_0", "R6: the window reaches below period 0 (the recognition fails instead of recognising)",
   PYTHON_R6_FILE, PY_R6_FIRST_PERIOD_LINE, a_python_line_with_one_part_changed(PY_R6_FIRST_PERIOD_LINE, "max(0, current_period_number - accepted_periods_before_current)",
                                                                                "current_period_number - accepted_periods_before_current", "no clip at 0")),
  ("python_the_recognition_window_is_not_clipped_at_the_largest_period", "R6: the window reaches above 2^64 - 1",
   PYTHON_R6_FILE, PY_R6_LAST_PERIOD_LINE, a_python_line_with_one_part_changed(PY_R6_LAST_PERIOD_LINE, "min(MAXIMUM_PERIOD_NUMBER, current_period_number + accepted_periods_after_current)",
                                                                               "current_period_number + accepted_periods_after_current", "no clip at the top")),
  ("python_an_upper_case_tag_is_recognised", "R6: a tag in upper case is recognised (a second spelling of one tag)",
   PYTHON_R6_FILE, PY_R6_SPELLING_LINE, a_python_condition_that_is_never_true(PY_R6_SPELLING_LINE)),
  ("python_the_binding_takes_the_nickname_before_the_challenge", "R7: the two parts of the binding are in the other order",
   PYTHON_R7_FILE, PY_R7_BINDING_LINE, a_python_line_with_one_part_changed(PY_R7_BINDING_LINE, 'challenge.to_bytes(32, "big") + nickname.to_bytes(32, "big")',
                                                                           'nickname.to_bytes(32, "big") + challenge.to_bytes(32, "big")', "swapped")),
  ("python_the_binding_is_accepted_in_any_spelling", "R7: a binding in upper case is accepted (a second spelling of one binding)",
   PYTHON_R7_FILE, PY_R7_COMPARISON_LINE, a_python_line_with_one_part_changed(PY_R7_COMPARISON_LINE, "binding_hexadecimal.encode(", "binding_hexadecimal.lower().encode(", "any spelling")),
  ("python_the_challenge_of_the_binding_need_not_be_a_field_element", "R7: a challenge that is the field prime (or larger) is used",
   PYTHON_R7_FILE, PY_R7_CHALLENGE_CHECK_LINE, "  pass  # MUTATION: the challenge is not checked\n"),
  ("python_a_wire_text_equal_to_the_field_prime_is_accepted", "the encodings: 0x30644e72...0001 (the prime) is read as a field element",
   PYTHON_ENCODINGS_FILE, PY_ENCODINGS_PRIME_LINE, a_python_line_with_one_part_changed(PY_ENCODINGS_PRIME_LINE, "value >= BN254", "value > BN254", "the prime is accepted")),
  ("python_the_default_port_of_an_origin_is_kept", "the encodings: https://shop.example:443 and https://shop.example are two scopes",
   PYTHON_ENCODINGS_FILE, PY_ENCODINGS_DEFAULT_PORT_LINE, a_python_condition_that_is_never_true(PY_ENCODINGS_DEFAULT_PORT_LINE)),
  ("python_a_period_with_the_bar_character_is_accepted", "the encodings: a period that contains | changes the meaning of the scope string",
   PYTHON_ENCODINGS_FILE, PY_ENCODINGS_BAR_LINE, a_python_line_with_one_part_changed(PY_ENCODINGS_BAR_LINE, '"|" in period_text or ', "", "the bar is accepted")),
]


# ================================================================================================================================================ the exact old texts: JavaScript library

JS_ROOT_AGE_LINE = '  if (now_unix_seconds - newest_matching_root.issued_at > maximum_root_age_in_seconds) { throw new PresentationRejectedWithReasonCode("root_too_old"); }\n'
JS_ROOT_FUTURE_LINE = '  if (newest_matching_root.issued_at - now_unix_seconds > ALLOWED_CLOCK_SKEW_IN_SECONDS) { throw new PresentationRejectedWithReasonCode("root_issued_in_the_future"); }\n'
JS_LIST_SIZE_LINE = '  if (newest_matching_root.entry_count < minimum_list_size) { throw new PresentationRejectedWithReasonCode("list_too_small"); }\n'
JS_ROOT_DEPTH_LINE = '  if (newest_matching_roots.some((item) => item.tree_depth !== expected_tree_depth)) { throw new PresentationRejectedWithReasonCode("root_depth_mismatch"); }\n'
JS_EXTRA_MEMBERS_LINE = "  if (Object.keys(presentation).length !== recipe_definition.presentation_member_names.length || presentation.format !== PRESENTATION_FORMAT_TEXT) {\n"
JS_WRONG_RECIPE_LINE = '  if (!Object.prototype.hasOwnProperty.call(presentation, "recipe") || presentation.recipe !== recipe_definition.recipe_name) {\n'
JS_LIST_MEMBERSHIP_SCOPE_LINE = '  if (has_scope && presentation.scope !== expected_scope_text) { throw new PresentationRejectedWithReasonCode("scope_mismatch"); }\n'
JS_LIST_MEMBERSHIP_CHALLENGE_LINE = '  if (presented_challenge !== expected_challenge_field_element) { throw new PresentationRejectedWithReasonCode("challenge_mismatch"); }\n'
JS_LIST_MEMBERSHIP_PROOF_CALL = (
  "  await reject_unless_groth16_proof_verifies(\n"
  "    groth16_verification_engine ?? get_default_groth16_verification_engine(), load_bundled_verification_key(recipe_definition), proof,\n"
  "    build_public_signal_decimal_texts_in_circuit_order(recipe_definition, public_values));\n")
JS_LIST_MEMBERSHIP_REPLAY_LINE = "  if (!(await registry.try_to_record_this_challenge_as_accepted_exactly_once(encode_field_element_as_wire_text(expected_challenge_field_element)))) {\n"
JS_CHALLENGE_REGISTRY_SEEN_LINE = "    if (this._forget_at_unix_seconds_by_accepted_challenge.has(challenge_value)) { return false; }\n"
JS_R3_REPLAY_LINE = "  if (!(await registry.try_to_record_this_participation_exactly_once(scope_text, verified.nickname_wire_text))) {\n"
JS_R4_TICKET_REUSE_LINE = "  if (recording_outcome.outcome_name !== OUTCOME_FIRST_USE_OF_THIS_TICKET_WAS_RECORDED) {\n"
JS_R4_PERIOD_LINE = '  if (presentation.period !== period_text) { throw new PresentationRejectedWithReasonCode("speed_limit_period_mismatch"); }\n'
JS_R4_BANNED_LINE = ("  if (await seen_tickets.presentation_belongs_to_an_agent_whose_key_was_recovered(expected_epoch.epoch_field_element, presented_ticket, expected_line_point, "
                     "presented_line_value)) {\n")
JS_R5_KEY_LINE = ('  if (presented_disclosure_agent_public_key[0] !== policy_key[0] || presented_disclosure_agent_public_key[1] !== policy_key[1]) '
                  '{ throw new PresentationRejectedWithReasonCode("disclosure_agent_key_mismatch"); }\n')
JS_R5_REPLAY_LINE = "  if (!(await registry.try_to_record_this_challenge_as_accepted_exactly_once(encode_field_element_as_wire_text(expected_challenge_field_element)))) {\n"
JS_R5_CONSONANT_NUMBER_LINE = "    consonant_number = consonant_number * NUMBER_OF_CONSONANTS_IN_THE_ALPHABET + BigInt(CONSONANT_ALPHABET.indexOf(consonant));\n"
JS_R8_ISSUERS_LINE = "  if (presented_trusted_issuers.length !== trusted_issuers.length || presented_trusted_issuers.some((item, index) => item !== trusted_issuers[index])) {\n"
JS_R8_REFUSE_AT_LINE = '  if (presented_refuse_at !== refuse_at) { throw new PresentationRejectedWithReasonCode("refuse_at_mismatch"); }\n'
JS_R8_MARKS_LIST_LINE = '  if (presented_marks_list_name !== marks_list_name) { throw new PresentationRejectedWithReasonCode("marks_list_mismatch"); }\n'
JS_R8_MARKS_ROOT_AGE_LINE = '  if (now_unix_seconds - newest_matching_root.issued_at > maximum_root_age_in_seconds) { throw new PresentationRejectedWithReasonCode("marks_root_too_old"); }\n'
JS_R8_MARKS_ROOT_FUTURE_LINE = ('  if (newest_matching_root.issued_at - now_unix_seconds > ALLOWED_CLOCK_SKEW_IN_SECONDS) '
                                '{ throw new PresentationRejectedWithReasonCode("marks_root_issued_in_the_future"); }\n')
JS_R8_MARKS_ROOT_DEPTH_LINE = ('  if (newest_matching_roots.some((item) => item.tree_depth !== expected_marks_tree_depth)) '
                               '{ throw new PresentationRejectedWithReasonCode("marks_root_depth_mismatch"); }\n')
JS_R8_REPLAY_LINE = "  if (!(await challenges.try_to_record_this_challenge_as_accepted_exactly_once(encode_field_element_as_wire_text(expected_challenge_field_element)))) {\n"
JS_R6_TAG_LINE = "  return compute_hmac_sha256_octets(tag_key_octets, period_number_as_eight_octets_big_endian(period)).slice(0, ROTATING_TAG_OCTET_COUNT);\n"
JS_R6_FIRST_PERIOD_LINE = "  const first_period = current_period - BigInt(accepted_periods_before_current) < 0n ? 0n : current_period - BigInt(accepted_periods_before_current);\n"
JS_R6_LAST_PERIOD_LINE = ("  const last_period = current_period + BigInt(accepted_periods_after_current) > MAXIMUM_PERIOD_NUMBER ? MAXIMUM_PERIOD_NUMBER "
                          ": current_period + BigInt(accepted_periods_after_current);\n")
JS_R6_SPELLING_LINE = ('  if (typeof observed_tag_hexadecimal !== "string" || !new RegExp(`^[0-9a-f]{${2 * ROTATING_TAG_OCTET_COUNT}}$`).test(observed_tag_hexadecimal)) '
                       '{ return null; }\n')
JS_R7_BINDING_LINE = "    .update(field_element_as_thirty_two_octets_big_endian(challenge)).update(field_element_as_thirty_two_octets_big_endian(nickname)).digest());\n"
JS_R7_COMPARISON_LINE = '  const offered = Buffer.from(binding_hexadecimal, "utf8");\n'
JS_R7_CHALLENGE_CHECK_LINE = '  require_canonical_field_element(challenge, "challenge");\n'
JS_ENCODINGS_PRIME_LINE = "  if (value >= BN254_SCALAR_FIELD_PRIME) { throw new RangeError(`${description_of_the_value} is not below the field prime`); }\n"
JS_ENCODINGS_DEFAULT_PORT_LINE = "    if (port === DEFAULT_PORT_BY_SCHEME[scheme]) { port_text = undefined; }\n"
JS_ENCODINGS_BAR_LINE = ('  if (period_text.includes("|") || [...period_text].some((character) => character.codePointAt(0) < 0x20 || character.codePointAt(0) === 0x7f)) {\n')

JAVASCRIPT_LIBRARY_MUTATION_DEFINITIONS = [
  ("javascript_a_root_exactly_as_old_as_the_maximum_is_refused", "an off-by-one at the edge of the root age (the same defect as the Python entry, in the JavaScript library only)",
   JAVASCRIPT_COMMON_STEPS_FILE, JS_ROOT_AGE_LINE, a_javascript_line_with_one_part_changed(JS_ROOT_AGE_LINE, " > maximum_root_age_in_seconds", " >= maximum_root_age_in_seconds", "the edge is refused")),
  ("javascript_a_root_exactly_300_seconds_in_the_future_is_refused", "an off-by-one at the edge of the clock skew",
   JAVASCRIPT_COMMON_STEPS_FILE, JS_ROOT_FUTURE_LINE, a_javascript_line_with_one_part_changed(JS_ROOT_FUTURE_LINE, " > ALLOWED_CLOCK_SKEW_IN_SECONDS", " >= ALLOWED_CLOCK_SKEW_IN_SECONDS", "the edge is refused")),
  ("javascript_a_list_of_exactly_the_minimum_size_is_refused", "an off-by-one at the edge of the list size",
   JAVASCRIPT_COMMON_STEPS_FILE, JS_LIST_SIZE_LINE, a_javascript_line_with_one_part_changed(JS_LIST_SIZE_LINE, " < minimum_list_size", " <= minimum_list_size", "the edge is refused")),
  ("javascript_the_depth_of_the_signed_root_is_not_compared", "a signed root of a tree of another depth is accepted",
   JAVASCRIPT_COMMON_STEPS_FILE, JS_ROOT_DEPTH_LINE, a_javascript_condition_that_is_never_true(JS_ROOT_DEPTH_LINE)),
  ("javascript_members_that_the_recipe_does_not_define_are_tolerated", "a presentation with an extra member is accepted",
   JAVASCRIPT_COMMON_STEPS_FILE, JS_EXTRA_MEMBERS_LINE, "  if (presentation.format !== PRESENTATION_FORMAT_TEXT) {  // MUTATION: members that the recipe does not define are tolerated\n"),
  ("javascript_a_presentation_of_another_recipe_is_not_noticed", "the recipe name of a presentation is not compared",
   JAVASCRIPT_COMMON_STEPS_FILE, JS_WRONG_RECIPE_LINE, a_javascript_condition_that_is_never_true(JS_WRONG_RECIPE_LINE)),
  ("javascript_the_scope_is_not_compared", "a presentation made for another relying party (scope) is accepted",
   JAVASCRIPT_LIST_MEMBERSHIP_FILE, JS_LIST_MEMBERSHIP_SCOPE_LINE, a_javascript_condition_that_is_never_true(JS_LIST_MEMBERSHIP_SCOPE_LINE)),
  ("javascript_the_challenge_is_not_compared", "a presentation that answers another challenge is accepted",
   JAVASCRIPT_LIST_MEMBERSHIP_FILE, JS_LIST_MEMBERSHIP_CHALLENGE_LINE, a_javascript_condition_that_is_never_true(JS_LIST_MEMBERSHIP_CHALLENGE_LINE)),
  ("javascript_the_proof_is_not_verified", "a verifier that never calls the Groth16 verification",
   JAVASCRIPT_LIST_MEMBERSHIP_FILE, JS_LIST_MEMBERSHIP_PROOF_CALL, "  // MUTATION: the proof is not verified\n"),
  ("javascript_a_replayed_challenge_is_not_refused_by_the_verifier", "the verifier does not record the challenge",
   JAVASCRIPT_LIST_MEMBERSHIP_FILE, JS_LIST_MEMBERSHIP_REPLAY_LINE, a_javascript_condition_that_is_never_true(JS_LIST_MEMBERSHIP_REPLAY_LINE)),
  ("javascript_the_challenge_registry_forgets_what_it_recorded", "a registry that never reports a repeat",
   JAVASCRIPT_CHALLENGE_REGISTRY_FILE, JS_CHALLENGE_REGISTRY_SEEN_LINE, a_javascript_condition_that_is_never_true(JS_CHALLENGE_REGISTRY_SEEN_LINE)),
  ("javascript_a_second_participation_of_one_unit_is_not_refused", "R3: one hardware unit takes part twice in one campaign",
   JAVASCRIPT_R3_FILE, JS_R3_REPLAY_LINE, a_javascript_condition_that_is_never_true(JS_R3_REPLAY_LINE)),
  ("javascript_a_second_use_of_one_ticket_is_not_refused", "R4: the same numbered ticket is accepted twice",
   JAVASCRIPT_SPEED_LIMIT_FILE, JS_R4_TICKET_REUSE_LINE, a_javascript_condition_that_is_never_true(JS_R4_TICKET_REUSE_LINE)),
  ("javascript_the_period_of_a_speed_limit_presentation_is_not_compared", "R4: a presentation made for another period is accepted",
   JAVASCRIPT_SPEED_LIMIT_FILE, JS_R4_PERIOD_LINE, a_javascript_condition_that_is_never_true(JS_R4_PERIOD_LINE)),
  ("javascript_an_agent_whose_key_was_recovered_is_not_refused", "R4: an agent that lost its key for the period is still accepted",
   JAVASCRIPT_SPEED_LIMIT_FILE, JS_R4_BANNED_LINE, a_javascript_condition_that_is_never_true(JS_R4_BANNED_LINE)),
  ("javascript_the_key_of_the_disclosure_agent_is_not_compared", "R5: an identifier sealed to another Disclosure Agent's key is accepted",
   JAVASCRIPT_SEALED_PRESENTATIONS_FILE, JS_R5_KEY_LINE, a_javascript_condition_that_is_never_true(JS_R5_KEY_LINE)),
  ("javascript_a_replayed_sealed_presentation_is_accepted", "R5: the sealed presentation is accepted again",
   JAVASCRIPT_SEALED_PRESENTATIONS_FILE, JS_R5_REPLAY_LINE, a_javascript_condition_that_is_never_true(JS_R5_REPLAY_LINE)),
  ("javascript_the_number_of_an_identifier_is_computed_in_base_20", "R5: the letters of an identifier are numbered in a base that is not the 19 consonants",
   JAVASCRIPT_SEALED_CORE_FILE, JS_R5_CONSONANT_NUMBER_LINE, a_javascript_line_with_one_part_changed(JS_R5_CONSONANT_NUMBER_LINE, "* NUMBER_OF_CONSONANTS_IN_THE_ALPHABET +",
                                                                                                     "* (NUMBER_OF_CONSONANTS_IN_THE_ALPHABET + 1n) +", "base 20")),
  ("javascript_the_trusted_issuers_are_not_compared", "R8: a presentation that counts the marks of other issuers than the verifier trusts is accepted",
   JAVASCRIPT_REPUTATION_FILE, JS_R8_ISSUERS_LINE, a_javascript_condition_that_is_never_true(JS_R8_ISSUERS_LINE)),
  ("javascript_the_refuse_at_value_is_not_compared", "R8: a presentation made for a looser threshold is accepted",
   JAVASCRIPT_REPUTATION_FILE, JS_R8_REFUSE_AT_LINE, a_javascript_condition_that_is_never_true(JS_R8_REFUSE_AT_LINE)),
  ("javascript_the_marks_list_is_not_compared", "R8: a presentation made against another marks list is accepted",
   JAVASCRIPT_REPUTATION_FILE, JS_R8_MARKS_LIST_LINE, a_javascript_condition_that_is_never_true(JS_R8_MARKS_LIST_LINE)),
  ("javascript_a_marks_root_exactly_as_old_as_the_maximum_is_refused", "R8: an off-by-one at the edge of the age of a marks root",
   JAVASCRIPT_REPUTATION_FILE, JS_R8_MARKS_ROOT_AGE_LINE,
   a_javascript_line_with_one_part_changed(JS_R8_MARKS_ROOT_AGE_LINE, " > maximum_root_age_in_seconds", " >= maximum_root_age_in_seconds", "the edge is refused")),
  ("javascript_a_marks_root_exactly_300_seconds_in_the_future_is_refused", "R8: an off-by-one at the edge of the clock skew of a marks root",
   JAVASCRIPT_REPUTATION_FILE, JS_R8_MARKS_ROOT_FUTURE_LINE,
   a_javascript_line_with_one_part_changed(JS_R8_MARKS_ROOT_FUTURE_LINE, " > ALLOWED_CLOCK_SKEW_IN_SECONDS", " >= ALLOWED_CLOCK_SKEW_IN_SECONDS", "the edge is refused")),
  ("javascript_the_depth_of_the_marks_root_is_not_compared", "R8: a marks root of a list of another capacity is accepted",
   JAVASCRIPT_REPUTATION_FILE, JS_R8_MARKS_ROOT_DEPTH_LINE, a_javascript_condition_that_is_never_true(JS_R8_MARKS_ROOT_DEPTH_LINE)),
  ("javascript_a_replayed_reputation_presentation_is_accepted", "R8: the reputation presentation is accepted again",
   JAVASCRIPT_REPUTATION_FILE, JS_R8_REPLAY_LINE, a_javascript_condition_that_is_never_true(JS_R8_REPLAY_LINE)),
  ("javascript_the_rotating_tag_is_cut_at_15_octets", "R6: the tag has 15 octets, not 16",
   JAVASCRIPT_R6_FILE, JS_R6_TAG_LINE, a_javascript_line_with_one_part_changed(JS_R6_TAG_LINE, "slice(0, ROTATING_TAG_OCTET_COUNT)", "slice(0, ROTATING_TAG_OCTET_COUNT - 1)", "15 octets")),
  ("javascript_the_recognition_window_is_not_clipped_at_period_0", "R6: the window reaches below period 0",
   JAVASCRIPT_R6_FILE, JS_R6_FIRST_PERIOD_LINE, "  const first_period = current_period - BigInt(accepted_periods_before_current);  // MUTATION: no clip at 0\n"),
  ("javascript_the_recognition_window_is_not_clipped_at_the_largest_period", "R6: the window reaches above 2^64 - 1",
   JAVASCRIPT_R6_FILE, JS_R6_LAST_PERIOD_LINE, "  const last_period = current_period + BigInt(accepted_periods_after_current);  // MUTATION: no clip at the top\n"),
  ("javascript_an_upper_case_tag_is_recognised", "R6: a tag in upper case is recognised",
   JAVASCRIPT_R6_FILE, JS_R6_SPELLING_LINE, a_javascript_line_with_one_part_changed(JS_R6_SPELLING_LINE, "}$`)", "}$`, \"i\")", "any spelling")),
  ("javascript_the_binding_takes_the_nickname_before_the_challenge", "R7: the two parts of the binding are in the other order",
   JAVASCRIPT_R7_FILE, JS_R7_BINDING_LINE, "    .update(field_element_as_thirty_two_octets_big_endian(nickname)).update(field_element_as_thirty_two_octets_big_endian(challenge)).digest());  // MUTATION: swapped\n"),
  ("javascript_the_binding_is_accepted_in_any_spelling", "R7: a binding in upper case is accepted",
   JAVASCRIPT_R7_FILE, JS_R7_COMPARISON_LINE, a_javascript_line_with_one_part_changed(JS_R7_COMPARISON_LINE, "Buffer.from(binding_hexadecimal,", "Buffer.from(binding_hexadecimal.toLowerCase(),", "any spelling")),
  ("javascript_the_challenge_of_the_binding_need_not_be_a_field_element", "R7: a challenge that is the field prime (or larger) is used",
   JAVASCRIPT_R7_FILE, JS_R7_CHALLENGE_CHECK_LINE, "  // MUTATION: the challenge is not checked\n"),
  ("javascript_a_wire_text_equal_to_the_field_prime_is_accepted", "the encodings: the prime is read as a field element",
   JAVASCRIPT_ENCODINGS_FILE, JS_ENCODINGS_PRIME_LINE, a_javascript_line_with_one_part_changed(JS_ENCODINGS_PRIME_LINE, "value >= BN254", "value > BN254", "the prime is accepted")),
  ("javascript_the_default_port_of_an_origin_is_kept", "the encodings: https://shop.example:443 and https://shop.example are two scopes",
   JAVASCRIPT_ENCODINGS_FILE, JS_ENCODINGS_DEFAULT_PORT_LINE, a_javascript_condition_that_is_never_true(JS_ENCODINGS_DEFAULT_PORT_LINE)),
  ("javascript_a_period_with_the_bar_character_is_accepted", "the encodings: a period that contains | changes the meaning of the scope string",
   JAVASCRIPT_ENCODINGS_FILE, JS_ENCODINGS_BAR_LINE, a_javascript_line_with_one_part_changed(JS_ENCODINGS_BAR_LINE, 'period_text.includes("|") || ', "", "the bar is accepted")),
]


# ================================================================================================================================================ the runners

PY_RUNNER_COMPARISON_LINE = "  return [member_name for member_name, expected_value in expected.items() if member_name not in verdict or verdict[member_name] != expected_value]\n"
PY_RUNNER_EXIT_LINE = "  return 0 if number_of_mismatches == 0 else 1\n"
PY_RUNNER_CASE_LOOP_LINE = '    for case in sequence["cases"]:\n'
PY_RUNNER_REGISTRIES_LINE = "    registries_of_the_sequence = make_the_fresh_registries_of_one_sequence(recipe_directory, recipe_module)\n"
PY_RUNNER_OPTIONS_OVERRIDE_LINE = '  options.update(case.get("options_override", {}))\n'
PY_RUNNER_EXPECTED_CHALLENGE_LINE = '  options["expected_challenge"] = case["expected_challenge"]\n'
PY_RUNNER_FUNCTION_VECTORS_LINE = "      run_the_function_vectors_of_one_file(document, case_reports)\n"

PYTHON_RUNNER_MUTATION_DEFINITIONS_THAT_THE_COUNTING_OR_THE_COMPARISON_OF_CHECK_4_FINDS = [
  ("python_runner_skips_the_last_case_of_every_sequence", "a runner that silently runs fewer cases than the files hold",
   PYTHON_RUNNER_FILE, PY_RUNNER_CASE_LOOP_LINE, '    for case in sequence["cases"][:-1]:  # MUTATION: the last case of every sequence is not run\n'),
  ("python_runner_shares_one_set_of_registries_between_all_sequences", "a runner whose sequences are not independent (a replay in one sequence is seen in the next)",
   PYTHON_RUNNER_FILE, PY_RUNNER_REGISTRIES_LINE,
   '    registries_of_the_sequence = globals().setdefault("registries_shared_by_all_sequences_in_the_mutant", '
   "make_the_fresh_registries_of_one_sequence(recipe_directory, recipe_module))  # MUTATION: one set of registries for every sequence\n"),
  ("python_runner_ignores_the_options_that_a_case_overrides", "a runner that gives every case the options of the verifier world (the clock, the limits)",
   PYTHON_RUNNER_FILE, PY_RUNNER_OPTIONS_OVERRIDE_LINE, "  pass  # MUTATION: the options that a case overrides are ignored\n"),
  ("python_runner_tells_the_verifier_to_expect_the_challenge_that_the_presentation_names", "a runner that cannot make the challenge mismatch (it answers every challenge test with the right challenge)",
   PYTHON_RUNNER_FILE, PY_RUNNER_EXPECTED_CHALLENGE_LINE,
   '  options["expected_challenge"] = case["presentation"].get("challenge", case["expected_challenge"]) if isinstance(case["presentation"], dict) else case["expected_challenge"]'
   "  # MUTATION: the verifier is told to expect the challenge that the presentation names\n"),
  ("python_runner_does_not_run_the_function_vectors", "a runner that leaves the encodings, hashes and R5 operations untested",
   PYTHON_RUNNER_FILE, PY_RUNNER_FUNCTION_VECTORS_LINE, "      pass  # MUTATION: the function vectors are not run\n"),
]

PYTHON_RUNNER_MUTATION_DEFINITIONS_THAT_ONLY_THE_NEGATIVE_CONTROLS_FIND = [
  ("python_runner_does_not_compare_the_reason_for_rejection", "a runner that reports a case as matching although the library refused it for another reason",
   PYTHON_RUNNER_FILE, PY_RUNNER_COMPARISON_LINE,
   '  return [member_name for member_name, expected_value in expected.items() if member_name != "reason_for_rejection" and (member_name not in verdict or verdict[member_name] != expected_value)]'
   "  # MUTATION: the reason is never compared\n"),
  ("python_runner_exits_with_status_0_whatever_it_found", "a runner that reports mismatches in its text but whose exit status says success",
   PYTHON_RUNNER_FILE, PY_RUNNER_EXIT_LINE, "  return 0  # MUTATION: exit status 0 whatever was found\n"),
]

JS_RUNNER_COMPARISON_LINE = "  return Object.keys(expected).filter((member_name) => !(member_name in verdict) || !json_values_are_equal(verdict[member_name], expected[member_name]));\n"
JS_RUNNER_EXIT_LINE = "  return number_of_mismatches === 0 ? 0 : 1;\n"
JS_RUNNER_CASE_LOOP_LINE = "    for (const one_case of sequence.cases) {\n"
JS_RUNNER_REGISTRIES_LINE = "    const registries_of_the_sequence = make_the_fresh_registries_of_one_sequence(recipe_directory, recipe_module);\n"
JS_RUNNER_OPTIONS_LINE = "  const options = { ...(world.options || {}), ...(one_case.options_override || {}) };\n"

JAVASCRIPT_RUNNER_MUTATION_DEFINITIONS_THAT_THE_COUNTING_OR_THE_COMPARISON_OF_CHECK_3_FINDS = [
  ("javascript_runner_skips_the_last_case_of_every_sequence", "a runner that silently runs fewer cases than the files hold",
   JAVASCRIPT_RUNNER_FILE, JS_RUNNER_CASE_LOOP_LINE, "    for (const one_case of sequence.cases.slice(0, -1)) {  // MUTATION: the last case of every sequence is not run\n"),
  ("javascript_runner_shares_one_set_of_registries_between_all_sequences", "a runner whose sequences are not independent",
   JAVASCRIPT_RUNNER_FILE, JS_RUNNER_REGISTRIES_LINE,
   "    globalThis.registries_shared_by_all_sequences_in_the_mutant ??= make_the_fresh_registries_of_one_sequence(recipe_directory, recipe_module);  // MUTATION: one set for every sequence\n"
   "    const registries_of_the_sequence = globalThis.registries_shared_by_all_sequences_in_the_mutant;\n"),
  ("javascript_runner_ignores_the_options_that_a_case_overrides", "a runner that gives every case the options of the verifier world",
   JAVASCRIPT_RUNNER_FILE, JS_RUNNER_OPTIONS_LINE, "  const options = { ...(world.options || {}) };  // MUTATION: the options that a case overrides are ignored\n"),
]

JAVASCRIPT_RUNNER_MUTATION_DEFINITIONS_THAT_ONLY_THE_NEGATIVE_CONTROLS_FIND = [
  ("javascript_runner_does_not_compare_the_reason_for_rejection", "a runner that reports a case as matching although the library refused it for another reason",
   JAVASCRIPT_RUNNER_FILE, JS_RUNNER_COMPARISON_LINE,
   '  return Object.keys(expected).filter((member_name) => member_name !== "reason_for_rejection" && (!(member_name in verdict) || !json_values_are_equal(verdict[member_name], expected[member_name])));'
   "  // MUTATION: the reason is never compared\n"),
  ("javascript_runner_exits_with_status_0_whatever_it_found", "a runner that reports mismatches in its text but whose exit status says success",
   JAVASCRIPT_RUNNER_FILE, JS_RUNNER_EXIT_LINE, "  return 0;  // MUTATION: exit status 0 whatever was found\n"),
]


# ================================================================================================================================================ the five entries

def find_the_gate_file_name_that_starts_with(prefix: str) -> str:
  matches = sorted(path.name for path in (machinery.PROJECT_ROOT / "gates").glob(prefix + "*.py"))
  if len(matches) != 1:
    raise SystemExit(f"expected exactly one gate file that starts with {prefix}, found {matches}")
  return matches[0]


MUTATIONS_OF_ENTRY_C8_1_JAVASCRIPT: List[Mutation] = (
  make_the_mutations_of_a_library_from_the_definitions(JAVASCRIPT_LIBRARY_MUTATION_DEFINITIONS, CHECKS_THAT_FIND_A_DEFECT_OF_THE_JAVASCRIPT_LIBRARY)
  + make_the_mutations_of_a_library_from_the_definitions(JAVASCRIPT_RUNNER_MUTATION_DEFINITIONS_THAT_THE_COUNTING_OR_THE_COMPARISON_OF_CHECK_3_FINDS, CHECKS_THAT_FIND_A_DEFECT_OF_THE_JAVASCRIPT_LIBRARY)
  + make_the_mutations_of_a_library_from_the_definitions(JAVASCRIPT_RUNNER_MUTATION_DEFINITIONS_THAT_ONLY_THE_NEGATIVE_CONTROLS_FIND, CHECKS_THAT_FIND_A_RUNNER_THAT_IS_TOO_LENIENT))

# The Python mutations are shared out so that the four entries take about the same time: the heavy ones (those that are found only in check 6) are shared one or two to an entry.
MUTATIONS_OF_ENTRY_C8_1_PYTHON_1: List[Mutation] = (
  make_the_mutations_of_a_library_from_the_definitions(PYTHON_MUTATIONS_OF_THE_COMMON_STEPS_AND_OF_R1_TO_R3[:8], CHECKS_THAT_FIND_A_DEFECT_OF_THE_PYTHON_LIBRARY)
  + make_the_mutations_of_a_library_from_the_definitions(PYTHON_RUNNER_MUTATION_DEFINITIONS_THAT_ONLY_THE_NEGATIVE_CONTROLS_FIND, CHECKS_THAT_FIND_A_RUNNER_THAT_IS_TOO_LENIENT))
MUTATIONS_OF_ENTRY_C8_1_PYTHON_2: List[Mutation] = (
  make_the_mutations_of_a_library_from_the_definitions(PYTHON_MUTATIONS_OF_THE_COMMON_STEPS_AND_OF_R1_TO_R3[8:] + PYTHON_MUTATIONS_OF_THE_REGISTRIES_AND_OF_R3_AND_R4_AND_R5[:6],
                                                       CHECKS_THAT_FIND_A_DEFECT_OF_THE_PYTHON_LIBRARY)
  + make_the_mutations_of_a_library_from_the_definitions(PYTHON_RUNNER_MUTATION_DEFINITIONS_THAT_THE_COUNTING_OR_THE_COMPARISON_OF_CHECK_4_FINDS[:2], CHECKS_THAT_FIND_A_DEFECT_OF_THE_PYTHON_LIBRARY))
MUTATIONS_OF_ENTRY_C8_1_PYTHON_3: List[Mutation] = (
  make_the_mutations_of_a_library_from_the_definitions(PYTHON_MUTATIONS_OF_THE_REGISTRIES_AND_OF_R3_AND_R4_AND_R5[6:] + PYTHON_MUTATIONS_OF_R8[:6], CHECKS_THAT_FIND_A_DEFECT_OF_THE_PYTHON_LIBRARY)
  + make_the_mutations_of_a_library_from_the_definitions(PYTHON_RUNNER_MUTATION_DEFINITIONS_THAT_THE_COUNTING_OR_THE_COMPARISON_OF_CHECK_4_FINDS[2:4], CHECKS_THAT_FIND_A_DEFECT_OF_THE_PYTHON_LIBRARY))
MUTATIONS_OF_ENTRY_C8_1_PYTHON_4: List[Mutation] = (
  make_the_mutations_of_a_library_from_the_definitions(PYTHON_MUTATIONS_OF_R8[6:] + PYTHON_MUTATIONS_OF_R6_AND_R7_AND_THE_ENCODINGS, CHECKS_THAT_FIND_A_DEFECT_OF_THE_PYTHON_LIBRARY)
  + make_the_mutations_of_a_library_from_the_definitions(PYTHON_RUNNER_MUTATION_DEFINITIONS_THAT_THE_COUNTING_OR_THE_COMPARISON_OF_CHECK_4_FINDS[4:], CHECKS_THAT_FIND_A_DEFECT_OF_THE_PYTHON_LIBRARY))

NUMBER_OF_CHECKS_THAT_EVERY_ENTRY_RUNS_AGAINST_EACH_COPY = 6

machinery.GATES.clear()  # the earlier phases have their own tools; this tool offers the five entries of gate C8.1
machinery.GATES.update({
  "c8_1_javascript": GateUnderMutationTesting(find_the_gate_file_name_that_starts_with("gate_c8_1_"), NUMBER_OF_CHECKS_THAT_EVERY_ENTRY_RUNS_AGAINST_EACH_COPY,
                                              "phase_c8_1_javascript_gate_mutation_checks", MUTATIONS_OF_ENTRY_C8_1_JAVASCRIPT),
  "c8_1_python_1": GateUnderMutationTesting(find_the_gate_file_name_that_starts_with("gate_c8_1_"), NUMBER_OF_CHECKS_THAT_EVERY_ENTRY_RUNS_AGAINST_EACH_COPY,
                                            "phase_c8_1_python_1_gate_mutation_checks", MUTATIONS_OF_ENTRY_C8_1_PYTHON_1),
  "c8_1_python_2": GateUnderMutationTesting(find_the_gate_file_name_that_starts_with("gate_c8_1_"), NUMBER_OF_CHECKS_THAT_EVERY_ENTRY_RUNS_AGAINST_EACH_COPY,
                                            "phase_c8_1_python_2_gate_mutation_checks", MUTATIONS_OF_ENTRY_C8_1_PYTHON_2),
  "c8_1_python_3": GateUnderMutationTesting(find_the_gate_file_name_that_starts_with("gate_c8_1_"), NUMBER_OF_CHECKS_THAT_EVERY_ENTRY_RUNS_AGAINST_EACH_COPY,
                                            "phase_c8_1_python_3_gate_mutation_checks", MUTATIONS_OF_ENTRY_C8_1_PYTHON_3),
  "c8_1_python_4": GateUnderMutationTesting(find_the_gate_file_name_that_starts_with("gate_c8_1_"), NUMBER_OF_CHECKS_THAT_EVERY_ENTRY_RUNS_AGAINST_EACH_COPY,
                                            "phase_c8_1_python_4_gate_mutation_checks", MUTATIONS_OF_ENTRY_C8_1_PYTHON_4)})
machinery.__doc__ = __doc__  # the command line description


# ================================================================================================================================================ the look at the texts, without a run

def check_that_every_old_text_appears_once_and_that_every_mutated_file_still_compiles() -> int:
  """No run: for every mutation of every entry, the old text appears exactly once in its file (as the machinery requires), the new text differs from it, and the mutated file is still a program
  (Python: compile; JavaScript: `node --check`). Names are unique over all entries. Returns the number of problems."""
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
