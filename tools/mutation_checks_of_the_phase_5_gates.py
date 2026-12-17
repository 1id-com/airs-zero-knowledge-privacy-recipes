"""Meta-test of the Phase 5 gates C5.0 (the specification files, the grammar of the draft, the frozen snapshot and the parameters of recipe R5) and C5.2 (the named tests (a)-(h) of
recipe R5 with real proofs: the identifier number, the box, the keys outside the prime-order subgroup, the Disclosure Agent and its hash-chained log, the key shares): do they have teeth?
(Methodology: a gate that has never been seen to fail is not yet evidence.)

It is the same method, and the same machinery, as tools/mutation_checks_of_the_phase_2_gates.py (read the description there): each mutation deliberately breaks ONE behaviour of a private
copy of the library and the checks of a gate are run against that copy; the gate must FAIL, and in the check that is named for that mutation; a mutation that survives means the gate
cannot see that kind of defect and the gate must be strengthened (never the mutation weakened). The copy WITHOUT any mutation (the baseline) must pass first. The real project is never
touched. A mutation may be several coordinated changes in one file (`additional_replacements_in_the_same_file`).

The circuit itself (gate C5.1) has its own mutation tool: tools/mutation_checks_of_the_r5_circuit_for_gate_c5_1.py.

Gates C5.3 (the List Publisher makes sealed entries from the identifier it authenticated) and C5.4 (the Python and JavaScript libraries are one library) are covered by this tool too. The mutations of
C5.4 break the JavaScript mirror (a mutation of a .mjs file is a text change in the private copy, exactly like one of a .py file) and, for the edges of the age, size and clock rules, both libraries.
Gate C5.4 makes its first real proofs in check 4, so a mutant that is caught in check 4, 5 or 6 costs one to three minutes (about 25 seconds when it is caught in check 1, 2 or 3).

Gate C5.5 (the R5 demonstration program runs for real and what each party received is checked by others) runs the program once per mutant, as a child process, about 33 s and three real proofs:
every mutant costs about 45 s (more when it is caught in check 2 or later). Its mutations change a copy of the program (its policy, its records, its prints, its key ceremony) or the library.

Usage:  .venv312/bin/python tools/mutation_checks_of_the_phase_5_gates.py --gate c5_0|c5_2|c5_3|c5_4|c5_5 [--only NAME ...]
Gate C5.0 check 5 recompiles the circuit of R5 and verifies its parameters, so a run of this gate compiles in a copy of the circuits tree without links out of it; DO NOT run it at the same time as
another run of a gate that uses build/circuits_for_parameter_verification of the same project.
Gate C5.2 makes real proofs (about 3 s each) in checks 2, 3 and 4 before it reaches checks 5 and 6, so a mutant that is caught in check 5 or 6 costs about two minutes.
Writes evidence/phase_<gate>_gate_mutation_checks.json (only when every mutation of the gate was selected and all were caught as expected).
"""
from __future__ import annotations

import sys
from pathlib import Path
from typing import Tuple

TOOLS_DIRECTORY = Path(__file__).resolve().parent
sys.path.insert(0, str(TOOLS_DIRECTORY))
import mutation_checks_of_the_phase_2_gates as machinery  # noqa: E402  (the machinery of the phase 2 tool is reused as it is)

Mutation = machinery.Mutation
GateUnderMutationTesting = machinery.GateUnderMutationTesting

PYTHON_LIBRARY = "python/airs_zero_knowledge_privacy_recipes/"
SPECIFICATION_DIRECTORY = "spec/"
SEALED_CORE_FILE = PYTHON_LIBRARY + "core/sealed_identifiers_and_boxes_for_the_disclosure_agent.py"
SHAMIR_FILE = PYTHON_LIBRARY + "disclosure/shamir_shares_of_the_disclosure_agent_secret_with_partial_box_openings.py"
DISCLOSURE_AGENT_FILE = PYTHON_LIBRARY + "disclosure/disclosure_agent_that_opens_sealed_boxes_and_records_every_request_in_a_hash_chain.py"
PRESENTATIONS_FILE = PYTHON_LIBRARY + "presentations/sealed_identifier_presentations.py"
PUBLIC_LOG_CHAIN_FILE = PYTHON_LIBRARY + "core/public_log_chain.py"
FREEZE_SNAPSHOT_TOOL_FILE = "tools/freeze_specification_snapshot.py"
CONVENTIONS_FILE = SPECIFICATION_DIRECTORY + "protocol_conventions.json"
RECIPES_FILE = SPECIFICATION_DIRECTORY + "recipes_circuits_and_presentation_formats.json"
LABELS_FILE = SPECIFICATION_DIRECTORY + "hash_domain_separation_labels.json"
ERROR_CODES_FILE = SPECIFICATION_DIRECTORY + "error_codes.json"
DRAFT_TEXT_FILE_NAME = "draft-drake-agent-identity-registry-06.txt"


def make_a_mutation(definition: Tuple, checks_in_which_the_gate_must_fail: set, additional_replacements: Tuple[Tuple[str, str], ...] = ()) -> Mutation:
  name, what_real_defect_it_stands_for, file_relative_to_the_project_root, old_text, new_text = definition
  return Mutation(name, what_real_defect_it_stands_for, file_relative_to_the_project_root, old_text, new_text, checks_in_which_the_gate_must_fail, additional_replacements)


def split_the_indentation_off_the_first_line(text: str) -> Tuple[str, str]:
  first_line = text.split("\n", 1)[0]
  stripped_first_line = first_line.lstrip(" ")
  return first_line[:len(first_line) - len(stripped_first_line)], stripped_first_line


def a_python_condition_that_is_never_true(old_condition_line_with_line_feed: str) -> str:
  """The line `if <condition>:` (or `elif`) becomes `if False:`; the block under it stays, and never runs."""
  indentation, stripped_line = split_the_indentation_off_the_first_line(old_condition_line_with_line_feed)
  keyword = "elif" if stripped_line.startswith("elif ") else "if"
  return f"{indentation}{keyword} False:  # MUTATION: this condition is never true, so what it guards never happens\n"


# ================================================================================================================================================ the exact texts of the library
# (every old text must appear exactly once in its file: the machinery refuses a mutation otherwise; a scratch script looks at all of them, and at whether the mutated file still compiles, before a run)

# ---- the identifier number and the grammar (sealed core)
SEALED_CORE_CONSONANT_NUMBER_LINE = "    consonant_number = consonant_number * len(CONSONANT_ALPHABET) + CONSONANT_ALPHABET.index(consonant)\n"
SEALED_CORE_NAMESPACE_CODE_ADDED_LINE = "  return NUMBER_OF_NAMESPACE_CODES_RESERVED_IN_THE_LOW_BITS * consonant_number + NAMESPACE_CODE_BY_NAMESPACE_NAME[namespace_name]\n"
SEALED_CORE_RESERVED_CODE_RULE = (
  "  if namespace_code not in NAMESPACE_NAME_BY_NAMESPACE_CODE:\n"
  '    raise ValueError("not an identifier number: reserved namespace code")\n')
SEALED_CORE_UPPER_BOUND_RULE_LINE = "  if not (0 <= identifier_number < EXCLUSIVE_UPPER_BOUND_OF_AN_IDENTIFIER_NUMBER):\n"
SEALED_CORE_TYPE_RULE = (
  "  if type(identifier_number) is not int:\n"
  '    raise ValueError("an identifier number is an int")\n')
SEALED_CORE_ENCODER_LOOP_LINE = '  for consonant in identifier_body[len("id-"):].replace("-", ""):\n'

# ---- keys and boxes outside the prime-order subgroup (sealed core, Shamir, presentations)
SEALED_CORE_SUBGROUP_RULE = (
  "  if multiply_baby_jubjub_point_by_unreduced_scalar(point, BABY_JUBJUB_PRIME_SUBGROUP_ORDER_L) != BABY_JUBJUB_NEUTRAL_POINT:\n"
  '    raise ValueError(f"{description_of_the_point} is not in the prime-order subgroup (its order is not l)")\n')
SEALED_CORE_X_ZERO_RULE = (
  "  if point[0] == 0:\n"
  '    raise ValueError(f"{description_of_the_point} has x = 0 (the neutral point or the point of order 2)")\n')
SEALED_CORE_CANONICAL_COORDINATES_RULE = (
  "  if not (isinstance(point, tuple) and len(point) == 2 and all(type(coordinate) is int and 0 <= coordinate < BN254_SCALAR_FIELD_PRIME for coordinate in point)):\n"
  '    raise ValueError(f"{description_of_the_point} must be a pair of canonical field elements")\n')
SEALED_CORE_KEY_CHECK_BEFORE_SEALING = (
  "  raise_unless_disclosure_agent_public_key_is_acceptable_for_sealing(disclosure_agent_public_key)\n"
  "  if type(identifier_number) is not int or not (0 <= identifier_number < BN254_SCALAR_FIELD_PRIME):\n")
SEALED_CORE_ONE_KEY_OPENER_END = (
  "  raise_unless_the_box_is_a_box_that_could_come_from_a_verified_proof(box)\n"
  "  return open_the_box_from_the_shared_point_of_the_disclosure_agent(box, multiply_baby_jubjub_point_by_unreduced_scalar(box.ephemeral_public_key, disclosure_agent_secret_scalar))\n")
SEALED_CORE_BOX_CHECK_CALL_AND_HANDLER = (
  "    raise_unless_box_ephemeral_public_key_is_acceptable_for_opening(box.ephemeral_public_key)\n"
  "  except ValueError as problem:\n")
SHAMIR_PARTIAL_OPENING_END = (
  "  raise_unless_box_ephemeral_public_key_is_acceptable_for_opening(box_ephemeral_public_key)\n"
  "  return PartialOpeningPointOfOneKeyShare(share.index, multiply_baby_jubjub_point_by_unreduced_scalar(box_ephemeral_public_key, share.share_scalar))\n")
PRESENTATIONS_KEY_COMPARISON_RULE = (
  "  if tuple(presented_disclosure_agent_public_key) != policy_key:\n"
  '    raise PresentationRejectedWithReasonCode("disclosure_agent_key_mismatch")\n')
PRESENTATIONS_VERIFIER_PUBLIC_KEY_SIGNALS_LINE = '    "disclosure_agent_public_key_x": policy_key[0], "disclosure_agent_public_key_y": policy_key[1]}\n'
PRESENTATIONS_VERIFIER_POLICY_KEY_CHECK_LINE = "  raise_unless_disclosure_agent_public_key_is_acceptable_for_sealing(policy_key)  # type: ignore[arg-type]\n"
PRESENTATIONS_PROVER_KEY_CHECK_LINE = "    raise_unless_disclosure_agent_public_key_is_acceptable_for_sealing(disclosure_agent_public_key)  # type: ignore[arg-type]\n"
PRESENTATIONS_PROVER_OUTPUT_COMPARISON_LINE = "  if [str(text) for text in proof_and_public_signals.public_signals_as_decimal_strings] != expected_public_signal_texts:\n"
PRESENTATIONS_REPLAY_RULE_LINE = "  if not registry.try_to_record_this_challenge_as_accepted_exactly_once(encode_field_element_as_wire_text(expected_challenge_field_element)):\n"
PRESENTATIONS_VERIFIER_BOX_MASK_LINE = '    "box_masked_identifier": presented_box[2], "scope": expected_scope_field_element, "challenge": expected_challenge_field_element,\n'
PRESENTATIONS_PROVER_RANDOMNESS_LINE = "    ephemeral_secret_scalar = secrets.randbelow(BABY_JUBJUB_PRIME_SUBGROUP_ORDER_L - 1) + 1  # 1 <= r <= l - 1, fresh for every presentation\n"

# ---- the box arithmetic (sealed core)
SEALED_CORE_OPENER_THREE_LINES = (
  "  box_key = poseidon_hash_of_field_elements([LABEL_FOR_SEAL_KEY, shared_point[0], shared_point[1]])\n"
  "  stream_mask = poseidon_hash_of_field_elements([LABEL_FOR_SEAL_STREAM, box_key])\n"
  "  identifier_number = (box.masked_identifier_number - stream_mask) % BN254_SCALAR_FIELD_PRIME\n")
SEALED_CORE_OPENER_SUBTRACTION_LINE = "  identifier_number = (box.masked_identifier_number - stream_mask) % BN254_SCALAR_FIELD_PRIME\n"
SEALED_CORE_SEALING_MASK_AND_RETURN = (
  "  stream_mask = poseidon_hash_of_field_elements([LABEL_FOR_SEAL_STREAM, box_key])\n"
  "  return SealedIdentifierBox(")

# ---- the Disclosure Agent and its log
DISCLOSURE_AGENT_REFUSED_BY_THE_POLICY_LINE = "        return self._record_and_return(record_base, DECISION_REFUSED, decision.reason_text, None)\n"
DISCLOSURE_AGENT_POLICY_RAISED_LINE = '        return self._record_and_return(record_base, DECISION_REFUSED, f"the policy raised {type(problem).__name__}: refused", None)\n'
DISCLOSURE_AGENT_POLICY_ANSWER_RULE = (
  "        if not (isinstance(decision, DisclosureDecision) and type(decision.may_open) is bool):\n"
  '          raise TypeError("the policy did not return a DisclosureDecision")\n')
DISCLOSURE_AGENT_PREVIOUS_HASH_LINE = '      previous_hash = self._entries[-1]["entry_hash"] if self._entries else EMPTY_LOG_HASH_HEXADECIMAL\n'
DISCLOSURE_AGENT_TIME_RULE_LINE = '    if previous_time is not None and record["request_time"] < previous_time:\n'
DISCLOSURE_AGENT_DECISION_RULE_LINE = '  if record["decision"] not in _DECISIONS:\n'
DISCLOSURE_AGENT_REFUSED_HOLDS_NO_IDENTIFIER_RULE_LINE = '  elif record["identifier"] is not None:\n'
DISCLOSURE_AGENT_GRANTED_RECORD_IDENTIFIER_RULE = (
  '      convert_canonical_identifier_text_to_identifier_number(record["identifier"])\n'
  "    except (ValueError, TypeError):\n")
DISCLOSURE_AGENT_RECOMPUTED_HASH_RULE_LINE = '    if entry["entry_hash"] != recomputed:\n'
DISCLOSURE_AGENT_SEQUENCE_NUMBER_RULE_LINE = '    if type(entry["sequence_number"]) is not int or entry["sequence_number"] != expected_sequence_number:\n'
DISCLOSURE_AGENT_PREVIOUS_HASH_FIELD_RULE_LINE = '    if entry["previous_entry_hash"] != previous_hash:\n'
DISCLOSURE_AGENT_SHORT_TEXT_LINE = "  return str(text)[:MAXIMUM_CHARACTERS_OF_REQUESTER_AND_REASON_TEXTS]\n"
DISCLOSURE_AGENT_SHAMIR_IMPORT_LINE_END = "combine_partial_openings_into_the_shared_point_of_the_box,\n"

# ---- the key shares (Shamir)
SHAMIR_DENOMINATOR_LINE = "        denominator = denominator * (index_of_another_party - index_of_this_party) % _ORDER\n"
SHAMIR_POLYNOMIAL_LINE = "  polynomial_coefficients = [secret_scalar] + [random_scalar_below_the_order(_ORDER) % _ORDER for _ in range(threshold - 1)]\n"

# ---- the hash of a log entry (shared by every publisher log and by the Disclosure Agent log)
LOG_ENTRY_HASH_LINE = '  return hashlib.sha256(bytes.fromhex(previous_entry_hash_hexadecimal) + sequence_number.to_bytes(8, "big") + canonical_record_octets).hexdigest()\n'
LOG_ENTRY_CANONICAL_JSON_TEXT = 'json.dumps(signed_root_record, sort_keys=True, separators=(",", ":"), ensure_ascii=True)'


MUTATIONS_OF_GATE_C5_2 = [
  # ---- check 1: the identifier number is lossless (the encoding of the draft's grammar)
  make_a_mutation(("the_base_of_the_consonant_number_is_one_too_large", "the identifier number is not the base-19 number of the draft's grammar, so identifiers collide or do not open back",
                   SEALED_CORE_FILE, SEALED_CORE_CONSONANT_NUMBER_LINE,
                   "    consonant_number = consonant_number * (len(CONSONANT_ALPHABET) + 1) + CONSONANT_ALPHABET.index(consonant)  # MUTATION: base 20 instead of base 19\n"), {1}),
  make_a_mutation(("the_namespace_code_is_not_added_to_the_identifier_number", "a global and a test identifier with the same consonants get the same number: the namespace is lost",
                   SEALED_CORE_FILE, SEALED_CORE_NAMESPACE_CODE_ADDED_LINE,
                   "  return NUMBER_OF_NAMESPACE_CODES_RESERVED_IN_THE_LOW_BITS * consonant_number  # MUTATION: the namespace code is not added\n"), {1}),
  make_a_mutation(("a_reserved_namespace_code_is_not_refused_by_the_decoder", "a number with a reserved namespace code is read as if a namespace were defined for it",
                   SEALED_CORE_FILE, SEALED_CORE_RESERVED_CODE_RULE,
                   "  if False:  # MUTATION: a reserved namespace code is not refused here\n"
                   '    raise ValueError("not an identifier number: reserved namespace code")\n'), {1}),
  make_a_mutation(("the_upper_bound_of_an_identifier_number_is_inclusive", "a number one above the largest identifier number is decoded (to the identifier of number zero): the decoder is not injective",
                   SEALED_CORE_FILE, SEALED_CORE_UPPER_BOUND_RULE_LINE, "  if not (0 <= identifier_number <= EXCLUSIVE_UPPER_BOUND_OF_AN_IDENTIFIER_NUMBER):  # MUTATION: the bound is inclusive\n"), {1}),
  make_a_mutation(("a_bool_is_accepted_as_an_identifier_number", "True is read as the number 1 (an isinstance check instead of an exact type check)",
                   SEALED_CORE_FILE, SEALED_CORE_TYPE_RULE,
                   "  if not isinstance(identifier_number, int):  # MUTATION: a bool is an int\n"
                   '    raise ValueError("an identifier number is an int")\n'), {1}),
  make_a_mutation(("the_encoder_reads_the_consonants_from_the_other_end", "the first consonant is the least significant in the encoder and the most significant in the decoder: identifiers do not open back to themselves",
                   SEALED_CORE_FILE, SEALED_CORE_ENCODER_LOOP_LINE, '  for consonant in reversed(identifier_body[len("id-"):].replace("-", "")):  # MUTATION: the other end first\n'), {1}),

  # ---- check 3: keys and box keys outside the prime-order subgroup
  make_a_mutation(("a_key_is_not_checked_for_the_prime_order_subgroup", "a key with a part of small order is accepted by the prover, the verifier and the openers",
                   SEALED_CORE_FILE, SEALED_CORE_SUBGROUP_RULE, "  pass  # MUTATION: the multiplication by the group order is not done, so the subgroup is not checked\n"), {3}),
  make_a_mutation(("the_neutral_point_is_accepted_as_a_key", "the neutral point passes the subgroup check: a box sealed to it opens for anybody (the shared point is the published R)",
                   SEALED_CORE_FILE, SEALED_CORE_X_ZERO_RULE, "  pass  # MUTATION: x = 0 is not refused\n"), {3}),
  make_a_mutation(("a_point_with_non_canonical_coordinates_is_accepted", "the honest key written with coordinates that are not below the field prime is accepted (it names the same point in a second form)",
                   SEALED_CORE_FILE, SEALED_CORE_CANONICAL_COORDINATES_RULE, "  pass  # MUTATION: the coordinates are not required to be canonical field elements\n"), {3}),
  make_a_mutation(("the_sealing_function_does_not_check_the_key", "a box is made for a key that nothing can open safely (the prover's own check is the only guard)",
                   SEALED_CORE_FILE, SEALED_CORE_KEY_CHECK_BEFORE_SEALING,
                   "  if type(identifier_number) is not int or not (0 <= identifier_number < BN254_SCALAR_FIELD_PRIME):  # MUTATION: the key is not checked before sealing\n"), {3}),
  make_a_mutation(("the_one_key_opener_does_not_check_r", "the Disclosure Agent multiplies the R of a crafted box by its secret and leaks the secret modulo a small order",
                   SEALED_CORE_FILE, SEALED_CORE_ONE_KEY_OPENER_END,
                   "  return open_the_box_from_the_shared_point_of_the_disclosure_agent(box, multiply_baby_jubjub_point_by_unreduced_scalar(box.ephemeral_public_key, disclosure_agent_secret_scalar))\n"), {3}),
  make_a_mutation(("the_one_key_opener_checks_r_for_the_curve_and_x_but_not_for_the_subgroup", "a weaker check of R than the subgroup check: garbage boxes are still refused, crafted boxes are not (this is the defect that only crafted boxes show)",
                   SEALED_CORE_FILE, SEALED_CORE_BOX_CHECK_CALL_AND_HANDLER,
                   "    if not (is_point_on_baby_jubjub_curve(box.ephemeral_public_key) and box.ephemeral_public_key[0] != 0):  # MUTATION: R is checked for the curve and x only\n"
                   '      raise ValueError("R is not acceptable")\n'
                   "  except ValueError as problem:\n"), {3}),
  make_a_mutation(("the_key_share_opener_does_not_check_r", "a key share holder multiplies the R of a crafted box by its share and leaks the share modulo a small order",
                   SHAMIR_FILE, SHAMIR_PARTIAL_OPENING_END,
                   "  return PartialOpeningPointOfOneKeyShare(share.index, multiply_baby_jubjub_point_by_unreduced_scalar(box_ephemeral_public_key, share.share_scalar))\n"), {3}),
  make_a_mutation(("the_verifier_does_not_check_its_own_policy_key", "a verifier configured with a weak key goes on to judge presentations",
                   PRESENTATIONS_FILE, PRESENTATIONS_VERIFIER_POLICY_KEY_CHECK_LINE, "  pass  # MUTATION: the verifier's own policy key is not checked\n"), {3}),
  make_a_mutation(("the_prover_does_not_check_the_key_before_it_proves", "an agent seals to a key that a Relying Party chose to be weak, and the engine is reached with it",
                   PRESENTATIONS_FILE, PRESENTATIONS_PROVER_KEY_CHECK_LINE, "    pass  # MUTATION: the key is not checked before the proof\n"), {3}),
  make_a_mutation(("the_prover_does_not_compare_the_proof_signals_with_the_relation", "a proof whose public signals differ from what the library computed is handed out as a presentation",
                   PRESENTATIONS_FILE, PRESENTATIONS_PROVER_OUTPUT_COMPARISON_LINE, a_python_condition_that_is_never_true(PRESENTATIONS_PROVER_OUTPUT_COMPARISON_LINE)), {3}),
  make_a_mutation(("the_verifier_does_not_compare_the_disclosure_agent_key_with_its_policy", "a presentation sealed to another key is judged by its proof, not refused for its key",
                   PRESENTATIONS_FILE, PRESENTATIONS_KEY_COMPARISON_RULE,
                   "  if False:  # MUTATION: the key of the presentation is not compared with the key of the policy\n"
                   '    raise PresentationRejectedWithReasonCode("disclosure_agent_key_mismatch")\n'), {3}),
  make_a_mutation(("the_verifier_takes_the_disclosure_agent_key_from_the_presentation", "the verifier trusts the key that the presentation names: any key makes an acceptable presentation",
                   PRESENTATIONS_FILE, PRESENTATIONS_KEY_COMPARISON_RULE,
                   "  if False:  # MUTATION: the key of the presentation is not compared with the key of the policy\n"
                   '    raise PresentationRejectedWithReasonCode("disclosure_agent_key_mismatch")\n'), {3},
                  ((PRESENTATIONS_VERIFIER_PUBLIC_KEY_SIGNALS_LINE,
                    '    "disclosure_agent_public_key_x": presented_disclosure_agent_public_key[0], "disclosure_agent_public_key_y": presented_disclosure_agent_public_key[1]}'
                    "  # MUTATION\n"),)),

  # ---- check 2: the real presentations and the opening
  make_a_mutation(("a_replayed_presentation_is_not_recorded_as_used", "the same presentation is accepted a second time at the same relying party",
                   PRESENTATIONS_FILE, PRESENTATIONS_REPLAY_RULE_LINE, a_python_condition_that_is_never_true(PRESENTATIONS_REPLAY_RULE_LINE)), {2}),
  make_a_mutation(("the_verifier_uses_the_wrong_member_of_the_box_as_the_masked_identifier", "the public signal for the masked identifier is built from the wrong member of the box: no honest presentation verifies",
                   PRESENTATIONS_FILE, PRESENTATIONS_VERIFIER_BOX_MASK_LINE,
                   '    "box_masked_identifier": presented_box[1], "scope": expected_scope_field_element, "challenge": expected_challenge_field_element,  # MUTATION\n'), {2}),
  make_a_mutation(("the_opener_uses_the_wrong_label_for_the_box_key", "the Disclosure Agent derives the box key with the label of the stream: no real box opens",
                   SEALED_CORE_FILE, SEALED_CORE_OPENER_THREE_LINES,
                   "  box_key = poseidon_hash_of_field_elements([LABEL_FOR_SEAL_STREAM, shared_point[0], shared_point[1]])  # MUTATION: the wrong label\n"
                   "  stream_mask = poseidon_hash_of_field_elements([LABEL_FOR_SEAL_STREAM, box_key])\n"
                   "  identifier_number = (box.masked_identifier_number - stream_mask) % BN254_SCALAR_FIELD_PRIME\n"), {2}),
  make_a_mutation(("the_opener_adds_the_mask_instead_of_subtracting_it", "the Disclosure Agent works out c + mask instead of c - mask: no real box opens",
                   SEALED_CORE_FILE, SEALED_CORE_OPENER_SUBTRACTION_LINE, "  identifier_number = (box.masked_identifier_number + stream_mask) % BN254_SCALAR_FIELD_PRIME  # MUTATION\n"), {2}),
  make_a_mutation(("the_sealing_function_uses_the_wrong_label_for_the_mask", "the library computes another box than the circuit: the prover refuses every proof",
                   SEALED_CORE_FILE, SEALED_CORE_SEALING_MASK_AND_RETURN,
                   "  stream_mask = poseidon_hash_of_field_elements([LABEL_FOR_SEAL_KEY, box_key])  # MUTATION: the wrong label\n"
                   "  return SealedIdentifierBox("), {2}),

  # ---- check 4: the box randomness is fresh for every presentation
  make_a_mutation(("the_box_randomness_is_the_same_for_every_presentation", "two boxes of one agent are equal: they link its presentations and reuse the one-time key",
                   PRESENTATIONS_FILE, PRESENTATIONS_PROVER_RANDOMNESS_LINE, "    ephemeral_secret_scalar = 123456789  # MUTATION: the same r for every presentation\n"), {4}),

  # ---- check 5: the Disclosure Agent and its log
  make_a_mutation(("a_request_that_the_policy_refuses_is_not_recorded", "a refused request leaves no trace in the log",
                   DISCLOSURE_AGENT_FILE, DISCLOSURE_AGENT_REFUSED_BY_THE_POLICY_LINE,
                   "        return DisclosureOutcome(False, None, decision.reason_text, 0)  # MUTATION: a refused request is not recorded\n"), {5}),
  make_a_mutation(("a_policy_that_raises_grants_the_request", "the Disclosure Agent fails open: a broken policy opens the box",
                   DISCLOSURE_AGENT_FILE, DISCLOSURE_AGENT_POLICY_RAISED_LINE,
                   '        decision = DisclosureDecision(True, "the policy raised: opened")  # MUTATION: a policy that breaks grants the request\n'), {5}),
  make_a_mutation(("an_answer_that_is_not_a_decision_is_trusted", "a policy that answers with something else than a DisclosureDecision with a bool is not noticed",
                   DISCLOSURE_AGENT_FILE, DISCLOSURE_AGENT_POLICY_ANSWER_RULE, "        pass  # MUTATION: the answer of the policy is not checked\n"), {5}),
  make_a_mutation(("the_log_does_not_chain_to_the_previous_entry", "every entry starts a new chain: the log can be cut or reordered without notice",
                   DISCLOSURE_AGENT_FILE, DISCLOSURE_AGENT_PREVIOUS_HASH_LINE, "      previous_hash = EMPTY_LOG_HASH_HEXADECIMAL  # MUTATION: no chaining\n"), {5}),
  make_a_mutation(("the_chain_verifier_accepts_a_request_time_that_goes_backwards", "a log with entries out of time order is accepted",
                   DISCLOSURE_AGENT_FILE, DISCLOSURE_AGENT_TIME_RULE_LINE, a_python_condition_that_is_never_true(DISCLOSURE_AGENT_TIME_RULE_LINE)), {5}),
  make_a_mutation(("the_chain_verifier_accepts_an_unknown_decision", "a record with a decision that the agent never writes is accepted",
                   DISCLOSURE_AGENT_FILE, DISCLOSURE_AGENT_DECISION_RULE_LINE, a_python_condition_that_is_never_true(DISCLOSURE_AGENT_DECISION_RULE_LINE)), {5}),
  make_a_mutation(("the_chain_verifier_accepts_an_identifier_in_a_record_that_did_not_open", "a refused record that holds an identifier is accepted: the log would then be a leak that looks valid",
                   DISCLOSURE_AGENT_FILE, DISCLOSURE_AGENT_REFUSED_HOLDS_NO_IDENTIFIER_RULE_LINE, a_python_condition_that_is_never_true(DISCLOSURE_AGENT_REFUSED_HOLDS_NO_IDENTIFIER_RULE_LINE)), {5}),
  make_a_mutation(("the_chain_verifier_accepts_a_granted_record_without_a_canonical_identifier", "a granted record that holds a handle or garbage is accepted",
                   DISCLOSURE_AGENT_FILE, DISCLOSURE_AGENT_GRANTED_RECORD_IDENTIFIER_RULE,
                   "      pass  # MUTATION: the identifier of a granted record is not checked\n"
                   "    except (ValueError, TypeError):\n"), {5}),
  make_a_mutation(("the_chain_verifier_does_not_recompute_the_entry_hash", "an entry whose content was changed (with its old hash) is accepted",
                   DISCLOSURE_AGENT_FILE, DISCLOSURE_AGENT_RECOMPUTED_HASH_RULE_LINE, a_python_condition_that_is_never_true(DISCLOSURE_AGENT_RECOMPUTED_HASH_RULE_LINE)), {5}),
  make_a_mutation(("the_chain_verifier_does_not_check_the_type_of_the_sequence_number", "a sequence number written as true (equal to 1) is accepted",
                   DISCLOSURE_AGENT_FILE, DISCLOSURE_AGENT_SEQUENCE_NUMBER_RULE_LINE,
                   '    if entry["sequence_number"] != expected_sequence_number:  # MUTATION: the type of the sequence number is not checked\n'), {5}),
  make_a_mutation(("the_chain_verifier_does_not_compare_the_sequence_number", "an entry with another sequence number than its place is accepted when its hash was made for its place",
                   DISCLOSURE_AGENT_FILE, DISCLOSURE_AGENT_SEQUENCE_NUMBER_RULE_LINE,
                   '    if type(entry["sequence_number"]) is not int:  # MUTATION: the sequence number is not compared with its place\n'), {5}),
  make_a_mutation(("the_chain_verifier_does_not_compare_the_previous_hash_field", "an entry whose previous_entry_hash field was changed is accepted because the hash is recomputed from the expected previous hash",
                   DISCLOSURE_AGENT_FILE, DISCLOSURE_AGENT_PREVIOUS_HASH_FIELD_RULE_LINE, a_python_condition_that_is_never_true(DISCLOSURE_AGENT_PREVIOUS_HASH_FIELD_RULE_LINE)), {5}),
  make_a_mutation(("a_requester_or_reason_text_is_recorded_in_full", "a very long text of a requester makes the record one that the chain verifier itself refuses (or is a way to fill the log)",
                   DISCLOSURE_AGENT_FILE, DISCLOSURE_AGENT_SHORT_TEXT_LINE, "  return str(text)  # MUTATION: no limit on the length\n"), {5}),
  make_a_mutation(("the_hash_of_a_log_entry_does_not_include_the_sequence_number", "two entries with the same record and the same previous hash have the same hash: a repeated or reordered entry is not noticed",
                   PUBLIC_LOG_CHAIN_FILE, LOG_ENTRY_HASH_LINE,
                   '  return hashlib.sha256(bytes.fromhex(previous_entry_hash_hexadecimal) + canonical_record_octets).hexdigest()  # MUTATION: the sequence number is not hashed\n'), {5}),
  make_a_mutation(("the_hash_of_a_log_entry_is_made_from_an_unsorted_record", "the hash depends on the order of the members of the record: the same record has two hashes",
                   PUBLIC_LOG_CHAIN_FILE, LOG_ENTRY_CANONICAL_JSON_TEXT, 'json.dumps(signed_root_record, sort_keys=False, separators=(",", ":"), ensure_ascii=True)'), {5}),

  # ---- check 6: the key shares
  make_a_mutation(("the_lagrange_coefficient_has_the_wrong_sign", "the shares are combined with wrong coefficients: no set of key share holders opens a box",
                   SHAMIR_FILE, SHAMIR_DENOMINATOR_LINE, "        denominator = denominator * (index_of_this_party - index_of_another_party) % _ORDER  # MUTATION: the other sign\n"), {6}),
  make_a_mutation(("the_polynomial_of_the_shares_has_no_random_coefficients", "every share equals the secret: one holder alone opens every box, so t - 1 holders open it too",
                   SHAMIR_FILE, SHAMIR_POLYNOMIAL_LINE, "  polynomial_coefficients = [secret_scalar] + [0 for _ in range(threshold - 1)]  # MUTATION: no random coefficients\n"), {6}),
  make_a_mutation(("a_partial_opening_is_made_with_the_index_instead_of_the_share", "a key share holder multiplies by its party index: the combined point is wrong",
                   SHAMIR_FILE, SHAMIR_PARTIAL_OPENING_END,
                   "  raise_unless_box_ephemeral_public_key_is_acceptable_for_opening(box_ephemeral_public_key)\n"
                   "  return PartialOpeningPointOfOneKeyShare(share.index, multiply_baby_jubjub_point_by_unreduced_scalar(box_ephemeral_public_key, share.index))  # MUTATION\n"), {6}),
  make_a_mutation(("the_disclosure_agent_module_uses_the_function_that_rebuilds_the_secret", "the Disclosure Agent can rebuild the secret in one place: the shares no longer protect it",
                   DISCLOSURE_AGENT_FILE, DISCLOSURE_AGENT_SHAMIR_IMPORT_LINE_END,
                   "combine_partial_openings_into_the_shared_point_of_the_box, combine_shamir_shares_into_the_secret_for_the_key_ceremony_or_tests_only,\n"), {6}),
]


# ================================================================================================================================================ the exact texts of the specification files
MUTATIONS_OF_GATE_C5_0 = [
  make_a_mutation(("the_number_of_groups_of_an_identifier_is_three", "the specification says three groups of consonants where the draft's grammar has four",
                   CONVENTIONS_FILE, '    "number_of_groups": 4,\n', '    "number_of_groups": 3,\n'), {1}),
  make_a_mutation(("the_number_of_consonants_in_a_group_is_four", "the specification says four consonants in a group where the draft's grammar has five",
                   CONVENTIONS_FILE, '    "consonants_per_group": 5,\n', '    "consonants_per_group": 4,\n'), {1}),
  make_a_mutation(("the_consonant_alphabet_has_a_vowel", "the alphabet of the identifier grammar differs from the draft's 19 consonants",
                   CONVENTIONS_FILE, '    "consonant_alphabet": "bcdfghjkmnpqrstvwxz",\n', '    "consonant_alphabet": "abcdfghjkmnpqrstvwxz",\n'), {1}),
  make_a_mutation(("the_namespace_code_of_test_is_two", "the namespace code of test differs from the one the identifier number is built with",
                   CONVENTIONS_FILE, '    "namespace_codes": {"global": 0, "test": 1},\n', '    "namespace_codes": {"global": 0, "test": 2},\n'), {1}),
  make_a_mutation(("the_experimental_status_of_r5_is_taken_out", "the specification no longer says that R5 is experimental (the draft and the contract say it is)",
                   CONVENTIONS_FILE, '"status": "experimental (draft Section 6.3):', '"status": "stable (draft Section 6.3):'), {1}),
  make_a_mutation(("the_label_of_the_box_key_has_another_text", "a label text of R5 differs from the frozen one: every box and entry would change",
                   LABELS_FILE, '"label_text": "airs-zkpr-v1/seal-key"', '"label_text": "airs-zkpr-v1/seal-keys"'), {1}),
  make_a_mutation(("the_key_mismatch_check_comes_before_the_challenge_check", "the order of the verifier's checks differs from the one the library and the draft's examples assume",
                   ERROR_CODES_FILE, '"challenge_mismatch", "disclosure_agent_key_mismatch", "trusted_issuers_mismatch"', '"disclosure_agent_key_mismatch", "challenge_mismatch", "trusted_issuers_mismatch"'), {1}),
  make_a_mutation(("the_snapshot_tool_does_not_report_a_changed_convention", "a changed convention of the specification passes the frozen-snapshot check",
                   FREEZE_SNAPSHOT_TOOL_FILE, '    elif current["protocol_conventions_leaves_by_path"][path] != value:\n',
                   a_python_condition_that_is_never_true('    elif current["protocol_conventions_leaves_by_path"][path] != value:\n')), {3}),
  make_a_mutation(("the_snapshot_tool_does_not_report_a_removed_recipe_leaf", "a removed part of a recipe passes the frozen-snapshot check",
                   FREEZE_SNAPSHOT_TOOL_FILE, '    if path not in current["recipes_formats_leaves_by_path"]:\n',
                   a_python_condition_that_is_never_true('    if path not in current["recipes_formats_leaves_by_path"]:\n')), {3}),
]


# ================================================================================================================================================ gate C5.3: the List Publisher and sealed lists
PUBLISHER_CORE_FILE = PYTHON_LIBRARY + "publisher/list_publisher_core.py"
PUBLISHER_WSGI_FILE = PYTHON_LIBRARY + "publisher/list_publisher_wsgi_application.py"
HASH_USES_FILE = PYTHON_LIBRARY + "core/hash_uses_with_domain_separation_labels.py"
LIST_MEMBERSHIP_PRESENTATIONS_FILE = PYTHON_LIBRARY + "presentations/list_membership_presentations.py"

PUBLISHER_CORE_SEALED_LEAF_EXPRESSION = 'compute_sealed_list_entry_from_enrollment_commitment_and_identifier_number(commitment, convert_canonical_identifier_text_to_identifier_number(row["canonical_identifier"]))'
# (updated 2026-12-16: Level B put a hardware key branch in front of the sealed branch, so this line is now an `elif`; the defect is unchanged)
PUBLISHER_CORE_LEAF_IS_SEALED_CONDITION_LINE = "      elif commitment != 0 and list_is_sealed:\n"
PUBLISHER_CORE_LIST_IS_SEALED_LINE = '    list_is_sealed = bool(list_row["sealed_identifiers"])\n'
PUBLISHER_CORE_IS_LIVE_LINE = '      is_live = row["removed_in_version"] is None or row["removed_in_version"] > list_version\n'
PUBLISHER_CORE_SEALED_ENROLLMENT_CONDITION_LINE = "      if definition.sealed_identifiers:\n"
PUBLISHER_CORE_SEALED_REFUSAL_START = 'EnrollmentRefused("identifier_cannot_be_sealed", "this list seals'
PUBLISHER_CORE_TIER_RULE_LINE = "      if credential.trust_tier not in definition.qualifying_trust_tiers:\n"
PUBLISHER_CORE_ONE_KIND_RULE_LINE = "    if definition.sealed_identifiers and definition.ticket_limit_per_period is not None:\n"
PUBLISHER_CORE_FLAG_TYPE_RULE_LINE = "    if type(definition.sealed_identifiers) is not bool:\n"
PUBLISHER_CORE_LIST_EXISTS_RULE_LINE = '      if connection.execute("SELECT 1 FROM lists WHERE list_name = ?", (definition.list_name,)).fetchone() is not None:\n'
PUBLISHER_CORE_INSERT_LIST_START = 'connection.execute("INSERT INTO lists (list_name, '
PUBLISHER_CORE_SEALED_COLUMN_MIGRATION_RULE_LINE = '      if "sealed_identifiers" not in existing_column_names:  # the same for a database made before sealed lists existed (NULL = not sealed)\n'
PUBLISHER_CORE_RATE_COLUMN_MIGRATION_RULE_LINE = '      if "ticket_limit_per_period" not in existing_column_names:\n'
PUBLISHER_CORE_ADD_SEALED_COLUMN_STATEMENT = 'connection.execute("ALTER TABLE lists ADD COLUMN sealed_identifiers INTEGER")'
PUBLISHER_CORE_ADD_RATE_COLUMN_STATEMENT = 'connection.execute("ALTER TABLE lists ADD COLUMN ticket_limit_per_period INTEGER")'
# (updated 2026-12-16: Level B added the hardware key type name as one more stored value; the defect is unchanged: the sealed flag is stored as 0)
PUBLISHER_CORE_SEALED_VALUE_STORED_TEXT = "definition.ticket_limit_per_period, 1 if definition.sealed_identifiers else 0, definition.hardware_key_type_name))"
PUBLISHER_CORE_SEALED_VALUE_STORED_AS_NOT_SEALED_TEXT = "definition.ticket_limit_per_period, 0, definition.hardware_key_type_name))"
HASH_USES_SEALED_ENTRY_LINE = "  return poseidon_hash_of_field_elements([LABEL_FOR_SEALED_ENTRY, enrollment_commitment, identifier_number])\n"
PUBLISHER_WSGI_SUMMARY_SEALED_RULE_LINE = "    if summary.sealed_identifiers:\n"
# (updated 2026-12-16: Level B added the refusal reasons of hardware key lists after this entry of the table, so the entry no longer ends the table; the defect is unchanged: status 409 instead of 403)
PUBLISHER_WSGI_REFUSAL_STATUS_TEXT = '"identifier_cannot_be_sealed": 403,'
PUBLISHER_WSGI_REFUSAL_STATUS_TEXT_WITH_ANOTHER_STATUS = '"identifier_cannot_be_sealed": 409,'
PUBLISHER_WSGI_ENROLLMENT_ANSWER_END = '"signed_root_record": outcome.signed_root_record}, False)'
SEALED_PRESENTATIONS_ENTRY_NOT_ON_THE_LIST_RULE = (
  "  if position is None:\n"
  '    raise PresentationCannotBeCreated("entry_not_on_the_list", "this secret\'s sealed entry (for this identifier) is not on the list")\n')
LIST_MEMBERSHIP_PRESENTATIONS_ENTRY_NOT_ON_THE_LIST_RULE = (
  "  if position is None:\n"
  '    raise PresentationCannotBeCreated("entry_not_on_the_list", "this secret\'s entry is not on the list")\n')

MUTATIONS_OF_GATE_C5_3 = [
  # ---- check 1: the leaf of a sealed list
  make_a_mutation(("the_sealed_leaf_is_made_without_the_identifier_number", "the publisher seals the number 0 for every agent: the entry no longer says whose identifier a box must open to",
                   PUBLISHER_CORE_FILE, PUBLISHER_CORE_SEALED_LEAF_EXPRESSION,
                   "compute_sealed_list_entry_from_enrollment_commitment_and_identifier_number(commitment, 0)"), {1}),
  make_a_mutation(("the_publisher_publishes_the_plain_commitment_of_a_sealed_list", "a sealed list holds the plain commitments: the list is an ordinary list and no identifier is bound",
                   PUBLISHER_CORE_FILE, PUBLISHER_CORE_LEAF_IS_SEALED_CONDITION_LINE, a_python_condition_that_is_never_true(PUBLISHER_CORE_LEAF_IS_SEALED_CONDITION_LINE)), {1}),
  make_a_mutation(("the_flag_of_the_list_is_not_read_when_the_leaves_are_made", "the leaves of a sealed list are made as for an ordinary list",
                   PUBLISHER_CORE_FILE, PUBLISHER_CORE_LIST_IS_SEALED_LINE, "    list_is_sealed = False  # MUTATION: the flag of the list is not read\n"), {1}),
  make_a_mutation(("a_removed_entry_is_live_in_every_version", "removing an agent leaves its leaf in the next version: a removed agent can still prove membership",
                   PUBLISHER_CORE_FILE, PUBLISHER_CORE_IS_LIVE_LINE, "      is_live = True  # MUTATION: an entry that was removed is still live in every version\n"), {1}),
  make_a_mutation(("the_flag_of_a_new_list_is_stored_as_not_sealed", "a list made as sealed is stored as an ordinary list",
                   PUBLISHER_CORE_FILE, PUBLISHER_CORE_SEALED_VALUE_STORED_TEXT, PUBLISHER_CORE_SEALED_VALUE_STORED_AS_NOT_SEALED_TEXT), {1}),
  make_a_mutation(("the_sealed_entry_is_made_with_the_label_of_the_plain_list_entry", "the domain separation of the sealed entry is lost: it is a hash of the plain list entry's kind",
                   HASH_USES_FILE, HASH_USES_SEALED_ENTRY_LINE,
                   "  return poseidon_hash_of_field_elements([LABEL_FOR_LIST_ENTRY, enrollment_commitment, identifier_number])  # MUTATION: the label of the plain list entry\n"), {1}),
  make_a_mutation(("the_sealed_entry_swaps_its_commitment_and_its_identifier_number", "the order of the inputs of the sealed entry differs from the specification",
                   HASH_USES_FILE, HASH_USES_SEALED_ENTRY_LINE,
                   "  return poseidon_hash_of_field_elements([LABEL_FOR_SEALED_ENTRY, identifier_number, enrollment_commitment])  # MUTATION: the two inputs are swapped\n"), {1}),
  # ---- check 2: what a sealed list makes public
  make_a_mutation(("the_listing_does_not_say_that_a_list_is_sealed", "a verifier or an agent cannot tell a sealed list from an ordinary one",
                   PUBLISHER_WSGI_FILE, PUBLISHER_WSGI_SUMMARY_SEALED_RULE_LINE, a_python_condition_that_is_never_true(PUBLISHER_WSGI_SUMMARY_SEALED_RULE_LINE)), {2}),
  make_a_mutation(("the_listing_says_that_every_list_is_sealed", "the answer for an ordinary list has a member it never had: clients that expect the old answer break",
                   PUBLISHER_WSGI_FILE, PUBLISHER_WSGI_SUMMARY_SEALED_RULE_LINE, "    if True:  # MUTATION: every list says that it is sealed\n"), {2}),
  make_a_mutation(("the_enrollment_answer_names_the_identifier", "the 201 answer of the publisher repeats the identifier of the agent: it reaches logs, proxies and caches",
                   PUBLISHER_WSGI_FILE, PUBLISHER_WSGI_ENROLLMENT_ANSWER_END,
                   '"signed_root_record": outcome.signed_root_record, "agent": authenticated.credential.canonical_identifier}, False)'), {2}),
  # ---- check 3: the refusals
  make_a_mutation(("a_sealed_list_does_not_check_the_identifier_at_enrollment", "an identifier that cannot be sealed is enrolled (and the leaf cannot be made later)",
                   PUBLISHER_CORE_FILE, PUBLISHER_CORE_SEALED_ENROLLMENT_CONDITION_LINE, a_python_condition_that_is_never_true(PUBLISHER_CORE_SEALED_ENROLLMENT_CONDITION_LINE)), {3}),
  make_a_mutation(("the_refusal_of_an_identifier_that_cannot_be_sealed_has_another_reason", "the agent is told it does not qualify where the truth is that its identifier cannot be sealed",
                   PUBLISHER_CORE_FILE, PUBLISHER_CORE_SEALED_REFUSAL_START, 'EnrollmentRefused("agent_does_not_qualify", "this list seals'), {3}),
  make_a_mutation(("a_sealed_list_does_not_check_the_tier", "an agent whose tier does not qualify is let into a sealed list",
                   PUBLISHER_CORE_FILE, PUBLISHER_CORE_TIER_RULE_LINE,
                   "      if credential.trust_tier not in definition.qualifying_trust_tiers and not definition.sealed_identifiers:  # MUTATION: a sealed list does not check the tier\n"), {3}),
  make_a_mutation(("the_refusal_of_an_identifier_that_cannot_be_sealed_has_another_http_status", "the HTTP status of the refusal is not the one the API documents",
                   PUBLISHER_WSGI_FILE, PUBLISHER_WSGI_REFUSAL_STATUS_TEXT, PUBLISHER_WSGI_REFUSAL_STATUS_TEXT_WITH_ANOTHER_STATUS), {3}),
  # ---- check 4: a list is at most one kind
  make_a_mutation(("a_list_can_be_a_rate_list_and_a_sealed_list_at_once", "two kinds of leaf for one list: the formula of the entry is ambiguous",
                   PUBLISHER_CORE_FILE, PUBLISHER_CORE_ONE_KIND_RULE_LINE, a_python_condition_that_is_never_true(PUBLISHER_CORE_ONE_KIND_RULE_LINE)), {4}),
  make_a_mutation(("the_sealed_flag_is_not_checked_to_be_a_bool", "any truthy value makes a sealed list: a text such as no makes a sealed list",
                   PUBLISHER_CORE_FILE, PUBLISHER_CORE_FLAG_TYPE_RULE_LINE, a_python_condition_that_is_never_true(PUBLISHER_CORE_FLAG_TYPE_RULE_LINE)), {4}),
  make_a_mutation(("a_second_definition_replaces_an_existing_list", "creating a list that exists changes its kind (and its leaves) under the agents that are on it",
                   PUBLISHER_CORE_FILE, PUBLISHER_CORE_LIST_EXISTS_RULE_LINE, a_python_condition_that_is_never_true(PUBLISHER_CORE_LIST_EXISTS_RULE_LINE)), {4},
                  ((PUBLISHER_CORE_INSERT_LIST_START, 'connection.execute("INSERT OR REPLACE INTO lists (list_name, '),)),
  # ---- check 5: an old database
  make_a_mutation(("the_migration_does_not_add_the_sealed_column", "a database made before sealed lists existed cannot be opened by the new library",
                   PUBLISHER_CORE_FILE, PUBLISHER_CORE_SEALED_COLUMN_MIGRATION_RULE_LINE, a_python_condition_that_is_never_true(PUBLISHER_CORE_SEALED_COLUMN_MIGRATION_RULE_LINE)), {5}),
  make_a_mutation(("the_migration_does_not_add_the_rate_column", "a database made before rate lists existed cannot be opened by the library",
                   PUBLISHER_CORE_FILE, PUBLISHER_CORE_RATE_COLUMN_MIGRATION_RULE_LINE, a_python_condition_that_is_never_true(PUBLISHER_CORE_RATE_COLUMN_MIGRATION_RULE_LINE)), {5}),
  make_a_mutation(("the_migration_makes_every_old_list_a_sealed_list", "the leaves of every list of an old database change at the first opening: no agent on it can prove membership any more",
                   PUBLISHER_CORE_FILE, PUBLISHER_CORE_ADD_SEALED_COLUMN_STATEMENT, 'connection.execute("ALTER TABLE lists ADD COLUMN sealed_identifiers INTEGER DEFAULT 1")'), {5}),
  make_a_mutation(("the_migration_makes_every_old_list_a_rate_list", "the leaves of every list of an old database change at the first opening: no agent on it can prove membership any more",
                   PUBLISHER_CORE_FILE, PUBLISHER_CORE_ADD_RATE_COLUMN_STATEMENT, 'connection.execute("ALTER TABLE lists ADD COLUMN ticket_limit_per_period INTEGER DEFAULT 5")'), {5}),
  # ---- check 6: end to end with a real proof
  make_a_mutation(("the_prover_of_r5_does_not_refuse_an_entry_that_is_not_on_the_list", "an agent can start a proof for an identifier that the publisher did not bind (it fails late, or worse)",
                   PRESENTATIONS_FILE, SEALED_PRESENTATIONS_ENTRY_NOT_ON_THE_LIST_RULE, "  if position is None:\n    position = 0  # MUTATION: no refusal when the entry is not on the list\n"), {6}),
  make_a_mutation(("the_prover_of_r1_does_not_refuse_an_entry_that_is_not_on_the_list", "an agent can start an R1 proof against a list that does not hold its commitment (a sealed list)",
                   LIST_MEMBERSHIP_PRESENTATIONS_FILE, LIST_MEMBERSHIP_PRESENTATIONS_ENTRY_NOT_ON_THE_LIST_RULE,
                   "  if position is None:\n    position = 0  # MUTATION: no refusal when the entry is not on the list\n"), {6}),
]


# ================================================================================================================================================ gate C5.4: the two libraries are one library
# The mutations of this gate break the JAVASCRIPT mirror (most of them: the gate exists to find a mirror that differs from the contract) and a few lines of the Python library (the gate must also
# see a Python defect that nothing else sees: a comparison that is one off at its edge). A JavaScript mutation is a text change in a copy of the file, as a Python one is.
JAVASCRIPT_LIBRARY = "javascript/src/"
JS_SEALED_CORE_FILE = JAVASCRIPT_LIBRARY + "core/sealed_identifiers_and_boxes_for_the_disclosure_agent.mjs"
JS_HASH_USES_FILE = JAVASCRIPT_LIBRARY + "core/hash_uses_with_domain_separation_labels.mjs"
JS_SHAMIR_FILE = JAVASCRIPT_LIBRARY + "disclosure/shamir_shares_of_the_disclosure_agent_secret_with_partial_box_openings.mjs"
JS_PRESENTATIONS_FILE = JAVASCRIPT_LIBRARY + "presentations/sealed_identifier_presentations.mjs"
JS_COMMON_VERIFICATION_STEPS_FILE = JAVASCRIPT_LIBRARY + "presentations/common_presentation_verification_steps.mjs"
PYTHON_COMMON_VERIFICATION_STEPS_FILE = PYTHON_LIBRARY + "presentations/common_presentation_verification_steps.py"

# ---- the identifier number and the grammar (JavaScript sealed core)
JS_SEALED_CORE_CONSONANT_NUMBER_LINE = "    consonant_number = consonant_number * NUMBER_OF_CONSONANTS_IN_THE_ALPHABET + BigInt(CONSONANT_ALPHABET.indexOf(consonant));\n"
JS_SEALED_CORE_NAMESPACE_CODE_ADDED_LINE = "  return NUMBER_OF_NAMESPACE_CODES_RESERVED_IN_THE_LOW_BITS * consonant_number + NAMESPACE_CODE_BY_NAMESPACE_NAME[namespace_name];\n"
JS_SEALED_CORE_RESERVED_CODE_RULE_LINE = '  if (!NAMESPACE_NAME_BY_NAMESPACE_CODE.has(namespace_code)) { throw new RangeError("not an identifier number: reserved namespace code"); }\n'
JS_SEALED_CORE_UPPER_BOUND_RULE_LINE = (
  '  if (!(identifier_number >= 0n && identifier_number < EXCLUSIVE_UPPER_BOUND_OF_AN_IDENTIFIER_NUMBER)) { throw new RangeError("not an identifier number: out of range"); }\n')
JS_SEALED_CORE_GRAMMAR_END_LINE = (
  '  + ("-[" + CONSONANT_ALPHABET + "]{" + String(NUMBER_OF_CONSONANTS_IN_EACH_GROUP) + "}").repeat(NUMBER_OF_GROUPS_IN_AN_IDENTIFIER) + "$");\n')
JS_HASH_USES_SEALED_ENTRY_LINE = "  return poseidon_hash_of_field_elements([LABEL_FOR_SEALED_ENTRY, enrollment_commitment, identifier_number]);\n"
# The explicit check of the identifier number in the JavaScript sealed entry (line 138 of hash_uses_with_domain_separation_labels.mjs) is NOT mutated on its own: Poseidon refuses a
# non-canonical input by the same function (poseidon_hash_over_bn254_scalar_field.mjs, `input_field_elements.forEach(... raise_unless_canonical_field_element ...)`), so removing the explicit
# line changes nothing that a caller can see except the wording of the message (mutation run of 2026-12-15: that mutant SURVIVED; it was an EQUIVALENT mutant, not a weakness of the gate).
# The defect that matters is the one in the shared function that both guards call; it is mutated below.
JS_POSEIDON_FILE = JAVASCRIPT_LIBRARY + "core/poseidon_hash_over_bn254_scalar_field.mjs"
JS_CANONICAL_FIELD_ELEMENT_UPPER_BOUND_RULE_LINE = "  if (value < 0n || value >= BN254_SCALAR_FIELD_PRIME) {\n"
JS_CANONICAL_FIELD_ELEMENT_UPPER_BOUND_RULE_LINE_THAT_LETS_THE_PRIME_THROUGH = "  if (value < 0n || value > BN254_SCALAR_FIELD_PRIME) {  // MUTATION: the prime itself counts as a canonical field element\n"

# ---- keys and boxes (JavaScript sealed core)
JS_SEALED_CORE_X_ZERO_RULE_LINE = "  if (point[0] === 0n) { throw new RangeError(`${description_of_the_point} has x = 0 (the neutral point or the point of order 2)`); }\n"
JS_SEALED_CORE_CANONICAL_COORDINATES_RULE_LINE = (
  '  if (!(Array.isArray(point) && point.length === 2 && point.every((coordinate) => typeof coordinate === "bigint" && coordinate >= 0n && coordinate < BN254_SCALAR_FIELD_PRIME))) {\n')
JS_SEALED_CORE_SUBGROUP_RULE_LINE = "  if (point_times_the_order[0] !== BABY_JUBJUB_NEUTRAL_POINT[0] || point_times_the_order[1] !== BABY_JUBJUB_NEUTRAL_POINT[1]) {\n"
JS_SEALED_CORE_SEALING_LAST_THREE_LINES = (
  "  const box_key = poseidon_hash_of_field_elements([LABEL_FOR_SEAL_KEY, shared_point[0], shared_point[1]]);\n"
  "  const stream_mask = poseidon_hash_of_field_elements([LABEL_FOR_SEAL_STREAM, box_key]);\n"
  "  return new SealedIdentifierBox(ephemeral_public_key, (identifier_number + stream_mask) % BN254_SCALAR_FIELD_PRIME);\n")
JS_SEALED_CORE_EPHEMERAL_PUBLIC_KEY_LINE = (
  "  const ephemeral_public_key = derive_public_key_point_from_canonical_secret_scalar(ephemeral_secret_scalar); // refuses a non-canonical r (0 or l and above)\n")
JS_SEALED_CORE_CONSTANTS_IMPORT_LINE = 'import { BABY_JUBJUB_NEUTRAL_POINT, BABY_JUBJUB_PRIME_SUBGROUP_ORDER_L, BN254_SCALAR_FIELD_PRIME } from "./bn254_field_and_baby_jubjub_constants.mjs";\n'
JS_SEALED_CORE_OPENER_SUBTRACTION_LINE = (
  "  const identifier_number = (((box.masked_identifier_number - stream_mask) % BN254_SCALAR_FIELD_PRIME) + BN254_SCALAR_FIELD_PRIME) % BN254_SCALAR_FIELD_PRIME;\n")
JS_SEALED_CORE_BOX_MEMBERS_RULE_LINE = (
  '    if (!(box instanceof SealedIdentifierBox && typeof box.masked_identifier_number === "bigint" && box.masked_identifier_number >= 0n && box.masked_identifier_number < BN254_SCALAR_FIELD_PRIME)) {\n')
JS_SEALED_CORE_BOX_R_CHECK_LINE = "    raise_unless_box_ephemeral_public_key_is_acceptable_for_opening(box.ephemeral_public_key);\n"
JS_SEALED_CORE_SECRET_RANGE_RULE_LINE = (
  '  if (typeof disclosure_agent_secret_scalar !== "bigint" || !(disclosure_agent_secret_scalar >= 1n && disclosure_agent_secret_scalar < BABY_JUBJUB_PRIME_SUBGROUP_ORDER_L)) {\n')
JS_SEALED_CORE_BOX_TO_WIRE_LINE = (
  "  return [encode_field_element_as_wire_text(box.ephemeral_public_key[0]), encode_field_element_as_wire_text(box.ephemeral_public_key[1]), encode_field_element_as_wire_text(box.masked_identifier_number)];\n")
JS_SEALED_CORE_WIRE_LENGTH_RULE_LINE = '  if (!(Array.isArray(box_wire_texts) && box_wire_texts.length === 3)) { throw new RangeError("a box is three wire texts: R x, R y and c"); }\n'

# ---- the key shares (JavaScript Shamir)
JS_SHAMIR_DENOMINATOR_LINE = "        denominator = ((((denominator * (index_of_another_party - index_of_this_party)) % ORDER) + ORDER) % ORDER);\n"
JS_SHAMIR_POLYNOMIAL_EVALUATION_LINE = "      value_of_the_polynomial = (value_of_the_polynomial * party_index + polynomial_coefficients[coefficient_position]) % ORDER;\n"
JS_SHAMIR_THRESHOLD_RULE_LINE = (
  '  if (!(threshold >= 1 && threshold <= number_of_parties && number_of_parties <= 1000)) { throw new RangeError("need 1 <= threshold <= number_of_parties <= 1000"); }\n')
JS_SHAMIR_DISTINCT_INDEXES_CONDITION_END = "|| new Set(party_indexes).size !== party_indexes.length\n"
JS_SHAMIR_TO_STRING_LINE = "  toString() { return `ShamirShareOfTheDisclosureAgentSecret(index=${this.index}, share_scalar=<secret>)`; }\n"
JS_SHAMIR_TO_JSON_LINE = '  toJSON() { return { index: String(this.index), share_scalar: "<secret>" }; }\n'
JS_SHAMIR_INSPECT_LINE = '  [Symbol.for("nodejs.util.inspect.custom")]() { return this.toString(); }\n'
JS_SHAMIR_PARTIAL_OPENING_R_CHECK_LINE = "  raise_unless_box_ephemeral_public_key_is_acceptable_for_opening(box_ephemeral_public_key);\n"
JS_SHAMIR_PARTIAL_CURVE_CHECK_LINE = '    if (!is_point_on_baby_jubjub_curve(partial.partial_opening_point)) { throw new RangeError("a partial opening is not a point of the curve"); }\n'

# ---- the prover and the verifier (JavaScript presentations)
JS_PRESENTATIONS_PROVER_OPTIONS_START = (
  '  require_non_negative_integer_option("minimum_list_size", minimum_list_size, 1);\n'
  '  require_non_negative_integer_option("maximum_root_age_in_seconds", maximum_root_age_in_seconds, 0);\n'
  "  const now = current_unix_seconds_or_the_given_value(now_unix_seconds);\n"
  "\n"
  "  let scope_text;\n")
JS_PRESENTATIONS_VERIFIER_OPTIONS_START = (
  '  require_non_negative_integer_option("minimum_list_size", minimum_list_size, 1);\n'
  '  require_non_negative_integer_option("maximum_root_age_in_seconds", maximum_root_age_in_seconds, 0);\n'
  "  const now = current_unix_seconds_or_the_given_value(now_unix_seconds);\n"
  "  if (!Array.isArray(disclosure_agent_public_key_of_this_verifiers_policy)) {")
JS_PRESENTATIONS_PROVER_KEY_CHECK_LINE = "    raise_unless_disclosure_agent_public_key_is_acceptable_for_sealing(disclosure_agent_public_key);\n"
JS_PRESENTATIONS_PROVER_KEY_BLOCK_THEN_IDENTIFIER_BLOCK = (
  "  try {\n"
  "    raise_unless_disclosure_agent_public_key_is_acceptable_for_sealing(disclosure_agent_public_key);\n"
  "  } catch (problem) {\n"
  '    throw new PresentationCannotBeCreated("disclosure_agent_key_not_acceptable", "the Disclosure Agent key is not a point of the prime-order subgroup of the curve (or has x = 0): nothing can be sealed to it");\n'
  "  }\n"
  "  let identifier_number;\n"
  "  try {\n"
  "    identifier_number = convert_canonical_identifier_text_to_identifier_number(canonical_identifier_text);\n"
  "  } catch (problem) {\n"
  '    throw new PresentationCannotBeCreated("identifier_not_canonical", "the identifier is not a canonical AIRS identifier (a handle cannot be sealed)");\n'
  "  }\n")
JS_PRESENTATIONS_PROVER_IDENTIFIER_BLOCK_THEN_KEY_BLOCK = (
  "  let identifier_number;\n"
  "  try {\n"
  "    identifier_number = convert_canonical_identifier_text_to_identifier_number(canonical_identifier_text);\n"
  "  } catch (problem) {\n"
  '    throw new PresentationCannotBeCreated("identifier_not_canonical", "the identifier is not a canonical AIRS identifier (a handle cannot be sealed)");\n'
  "  }\n"
  "  try {\n"
  "    raise_unless_disclosure_agent_public_key_is_acceptable_for_sealing(disclosure_agent_public_key);\n"
  "  } catch (problem) {\n"
  '    throw new PresentationCannotBeCreated("disclosure_agent_key_not_acceptable", "the Disclosure Agent key is not a point of the prime-order subgroup of the curve (or has x = 0): nothing can be sealed to it");\n'
  "  }\n")
JS_PRESENTATIONS_PROVER_AGE_LINE = (
  '  if (now - trusted_root.issued_at > maximum_root_age_in_seconds) { throw new PresentationCannotBeCreated("signed_root_too_old", "the signed root is older than the maximum root age; fetch the publisher\'s newest root"); }\n')
JS_PRESENTATIONS_PROVER_LIST_SIZE_LINE = (
  '  if (trusted_root.entry_count < minimum_list_size) { throw new PresentationCannotBeCreated("list_too_small", "the list has fewer entries than minimum_list_size: too few members to hide among"); }\n')
JS_PRESENTATIONS_PROVER_ROOT_FROM_THE_LIST_LINE = (
  '  if (tree.root !== trusted_root.root) { throw new PresentationCannotBeCreated("published_list_does_not_match_signed_root", "the root computed from the list differs from the signed root"); }\n')
JS_PRESENTATIONS_PROVER_ENTRY_NOT_ON_THE_LIST_LINE = (
  '  if (position === null) { throw new PresentationCannotBeCreated("entry_not_on_the_list", "this secret\'s sealed entry (for this identifier) is not on the list"); }\n')
JS_PRESENTATIONS_PROVER_OUTPUT_COMPARISON_LINE = (
  "  if (given_public_signal_texts.length !== expected_public_signal_texts.length || given_public_signal_texts.some((text, index) => text !== expected_public_signal_texts[index])) {\n")
JS_PRESENTATIONS_VERIFIER_POLICY_KEY_CHECK_LINE = "  raise_unless_disclosure_agent_public_key_is_acceptable_for_sealing(policy_key);\n"
JS_PRESENTATIONS_VERIFIER_CHALLENGE_DECODE_THEN_SCOPE_COMPARISON = (
  "  const expected_challenge_field_element = decode_expected_challenge_or_reject(expected_challenge);\n"
  '  if (presentation.scope !== expected_scope_text) { throw new PresentationRejectedWithReasonCode("scope_mismatch"); }\n')
JS_PRESENTATIONS_VERIFIER_SCOPE_COMPARISON_THEN_CHALLENGE_DECODE = (
  '  if (presentation.scope !== expected_scope_text) { throw new PresentationRejectedWithReasonCode("scope_mismatch"); }\n'
  "  const expected_challenge_field_element = decode_expected_challenge_or_reject(expected_challenge);\n")
JS_PRESENTATIONS_VERIFIER_KEY_COMPARISON_LINE = (
  '  if (presented_disclosure_agent_public_key[0] !== policy_key[0] || presented_disclosure_agent_public_key[1] !== policy_key[1]) { throw new PresentationRejectedWithReasonCode("disclosure_agent_key_mismatch"); }\n')
JS_PRESENTATIONS_VERIFIER_ROOT_SELECTION_STATEMENT = (
  "  const trusted_root = select_newest_trusted_root_of_the_presented_list_or_reject(\n"
  "    presentation.list, presented_list_root, trusted_signed_list_roots, maximum_root_age_in_seconds, minimum_list_size, recipe_definition.tree_depth, now);\n")
JS_PRESENTATIONS_VERIFIER_BOX_MASK_LINE = "    box_masked_identifier: presented_box[2], scope: expected_scope_field_element, challenge: expected_challenge_field_element,\n"
JS_PRESENTATIONS_VERIFIER_REPLAY_LINE = "  if (!(await registry.try_to_record_this_challenge_as_accepted_exactly_once(encode_field_element_as_wire_text(expected_challenge_field_element)))) {\n"

# ---- the edges of the age, size and clock rules (the verifier steps shared by every recipe, in both languages, and the prover of R5 in both)
JS_COMMON_AGE_RULE_LINE = '  if (now_unix_seconds - newest_matching_root.issued_at > maximum_root_age_in_seconds) { throw new PresentationRejectedWithReasonCode("root_too_old"); }\n'
JS_COMMON_CLOCK_SKEW_RULE_LINE = (
  '  if (newest_matching_root.issued_at - now_unix_seconds > ALLOWED_CLOCK_SKEW_IN_SECONDS) { throw new PresentationRejectedWithReasonCode("root_issued_in_the_future"); }\n')
JS_COMMON_LIST_SIZE_RULE_LINE = '  if (newest_matching_root.entry_count < minimum_list_size) { throw new PresentationRejectedWithReasonCode("list_too_small"); }\n'
PYTHON_COMMON_AGE_RULE_LINE = "  if now_unix_seconds - newest_matching_root.issued_at > maximum_root_age_in_seconds:\n"
PYTHON_COMMON_CLOCK_SKEW_RULE_LINE = "  if newest_matching_root.issued_at - now_unix_seconds > ALLOWED_CLOCK_SKEW_IN_SECONDS:\n"
PYTHON_COMMON_LIST_SIZE_RULE_LINE = "  if newest_matching_root.entry_count < minimum_list_size:\n"
PYTHON_PRESENTATIONS_PROVER_AGE_RULE_LINE = "  if now - trusted_root.issued_at > maximum_root_age_in_seconds:\n"
PYTHON_PRESENTATIONS_PROVER_LIST_SIZE_RULE_LINE = "  if trusted_root.entry_count < minimum_list_size:\n"

MUTATIONS_OF_GATE_C5_4 = [
  # ---- check 1: the identifier numbers and the sealed entries, JavaScript
  make_a_mutation(("js_the_base_of_the_consonant_number_is_one_too_large", "the JavaScript identifier number is not the base-19 number of the draft's grammar: the two libraries give other numbers",
                   JS_SEALED_CORE_FILE, JS_SEALED_CORE_CONSONANT_NUMBER_LINE,
                   "    consonant_number = consonant_number * (NUMBER_OF_CONSONANTS_IN_THE_ALPHABET + 1n) + BigInt(CONSONANT_ALPHABET.indexOf(consonant)); // MUTATION: base 20 instead of base 19\n"), {1}),
  make_a_mutation(("js_the_namespace_code_is_not_added_to_the_identifier_number", "the JavaScript number of a global and a test identifier with the same consonants is the same: the namespace is lost",
                   JS_SEALED_CORE_FILE, JS_SEALED_CORE_NAMESPACE_CODE_ADDED_LINE,
                   "  return NUMBER_OF_NAMESPACE_CODES_RESERVED_IN_THE_LOW_BITS * consonant_number; // MUTATION: the namespace code is not added\n"), {1}),
  make_a_mutation(("js_a_reserved_namespace_code_is_not_refused_by_the_decoder", "the JavaScript decoder reads a number with a reserved namespace code as if a namespace were defined for it",
                   JS_SEALED_CORE_FILE, JS_SEALED_CORE_RESERVED_CODE_RULE_LINE,
                   '  if (false) { throw new RangeError("not an identifier number: reserved namespace code"); } // MUTATION: a reserved namespace code is not refused\n'), {1}),
  make_a_mutation(("js_the_upper_bound_of_an_identifier_number_is_inclusive", "the JavaScript decoder decodes the number one above the largest identifier number (to the identifier of number zero): it is not injective",
                   JS_SEALED_CORE_FILE, JS_SEALED_CORE_UPPER_BOUND_RULE_LINE,
                   '  if (!(identifier_number >= 0n && identifier_number <= EXCLUSIVE_UPPER_BOUND_OF_AN_IDENTIFIER_NUMBER)) { throw new RangeError("not an identifier number: out of range"); } // MUTATION: inclusive\n'), {1}),
  make_a_mutation(("js_the_grammar_accepts_a_line_feed_at_the_end", "the JavaScript grammar uses the m flag, so ^ and $ match at a line feed: an identifier with a trailing line feed is accepted (a second form of the same identifier)",
                   JS_SEALED_CORE_FILE, JS_SEALED_CORE_GRAMMAR_END_LINE,
                   '  + ("-[" + CONSONANT_ALPHABET + "]{" + String(NUMBER_OF_CONSONANTS_IN_EACH_GROUP) + "}").repeat(NUMBER_OF_GROUPS_IN_AN_IDENTIFIER) + "$", "m"); // MUTATION: the m flag\n'), {1}),
  make_a_mutation(("js_the_sealed_entry_is_made_with_the_label_of_the_plain_list_entry", "the JavaScript list publisher side loses the domain separation of the sealed entry: another entry than the circuit's and Python's",
                   JS_HASH_USES_FILE, JS_HASH_USES_SEALED_ENTRY_LINE,
                   "  return poseidon_hash_of_field_elements([LABEL_FOR_LIST_ENTRY, enrollment_commitment, identifier_number]); // MUTATION: the label of the plain list entry\n"), {1}),
  make_a_mutation(("js_the_sealed_entry_swaps_its_commitment_and_its_identifier_number", "the order of the inputs of the JavaScript sealed entry differs from the specification",
                   JS_HASH_USES_FILE, JS_HASH_USES_SEALED_ENTRY_LINE,
                   "  return poseidon_hash_of_field_elements([LABEL_FOR_SEALED_ENTRY, identifier_number, enrollment_commitment]); // MUTATION: the two inputs are swapped\n"), {1}),
  make_a_mutation(("js_the_canonical_field_element_check_lets_the_prime_through", "the JavaScript check of canonical field elements (called by the sealed entry and by Poseidon) accepts the prime itself: "
                   "the prime and 0 make one entry, so two commitments or two identifier numbers make one entry",
                   JS_POSEIDON_FILE, JS_CANONICAL_FIELD_ELEMENT_UPPER_BOUND_RULE_LINE, JS_CANONICAL_FIELD_ELEMENT_UPPER_BOUND_RULE_LINE_THAT_LETS_THE_PRIME_THROUGH), {1}),
  make_a_mutation(("python_the_sealed_entry_is_made_with_the_label_of_the_plain_list_entry", "the Python side of the same defect as the JavaScript one: the libraries disagree",
                   HASH_USES_FILE, HASH_USES_SEALED_ENTRY_LINE,
                   "  return poseidon_hash_of_field_elements([LABEL_FOR_LIST_ENTRY, enrollment_commitment, identifier_number])  # MUTATION: the label of the plain list entry\n"), {1}),

  # ---- check 2: the boxes, the keys and the openings, JavaScript (and a Python opener)
  make_a_mutation(("js_the_sealing_function_uses_the_wrong_label_for_the_mask", "the JavaScript library computes another box than the circuit and Python: the prover would refuse every proof",
                   JS_SEALED_CORE_FILE, JS_SEALED_CORE_SEALING_LAST_THREE_LINES,
                   "  const box_key = poseidon_hash_of_field_elements([LABEL_FOR_SEAL_KEY, shared_point[0], shared_point[1]]);\n"
                   "  const stream_mask = poseidon_hash_of_field_elements([LABEL_FOR_SEAL_KEY, box_key]); // MUTATION: the wrong label\n"
                   "  return new SealedIdentifierBox(ephemeral_public_key, (identifier_number + stream_mask) % BN254_SCALAR_FIELD_PRIME);\n"), {2}),
  make_a_mutation(("js_the_opener_adds_the_mask_instead_of_subtracting_it", "the JavaScript Disclosure Agent works out c + mask instead of c - mask: no box made by Python or by JavaScript opens",
                   JS_SEALED_CORE_FILE, JS_SEALED_CORE_OPENER_SUBTRACTION_LINE,
                   "  const identifier_number = (((box.masked_identifier_number + stream_mask) % BN254_SCALAR_FIELD_PRIME) + BN254_SCALAR_FIELD_PRIME) % BN254_SCALAR_FIELD_PRIME; // MUTATION\n"), {2}),
  make_a_mutation(("python_the_opener_adds_the_mask_instead_of_subtracting_it", "the Python side of the same defect: the libraries disagree about every opening",
                   SEALED_CORE_FILE, SEALED_CORE_OPENER_SUBTRACTION_LINE, "  identifier_number = (box.masked_identifier_number + stream_mask) % BN254_SCALAR_FIELD_PRIME  # MUTATION\n"), {2}),
  make_a_mutation(("js_a_key_is_not_checked_for_the_prime_order_subgroup", "a JavaScript key or box with a part of small order is accepted by the prover, the verifier and the openers",
                   JS_SEALED_CORE_FILE, JS_SEALED_CORE_SUBGROUP_RULE_LINE, "  if (false) { // MUTATION: the multiplication by the group order is compared with nothing, so the subgroup is not checked\n"), {2}),
  make_a_mutation(("js_the_neutral_point_is_accepted_as_a_key", "the JavaScript library accepts the neutral point (x = 0) as a key: a box sealed to it opens for anybody",
                   JS_SEALED_CORE_FILE, JS_SEALED_CORE_X_ZERO_RULE_LINE, "  // MUTATION: x = 0 is not refused\n"), {2}),
  make_a_mutation(("js_a_point_with_non_canonical_coordinates_is_accepted", "the JavaScript library accepts the honest key written with a coordinate that is not below the field prime (a second form of the same point)",
                   JS_SEALED_CORE_FILE, JS_SEALED_CORE_CANONICAL_COORDINATES_RULE_LINE,
                   '  if (!(Array.isArray(point) && point.length === 2 && point.every((coordinate) => typeof coordinate === "bigint" && coordinate >= 0n))) { // MUTATION: no upper bound\n'), {2}),
  make_a_mutation(("js_the_box_opener_does_not_check_r", "the JavaScript Disclosure Agent multiplies the R of a crafted box by its secret and leaks the secret modulo a small order (the crafted boxes of the gate would open)",
                   JS_SEALED_CORE_FILE, JS_SEALED_CORE_BOX_R_CHECK_LINE, "    // MUTATION: R is not checked when a box is opened\n"), {2}),
  make_a_mutation(("js_the_opener_does_not_check_the_range_of_the_secret", "the JavaScript Disclosure Agent opens a box with a secret that is not below l (d + l opens like d): two secrets for one key",
                   JS_SEALED_CORE_FILE, JS_SEALED_CORE_SECRET_RANGE_RULE_LINE,
                   '  if (typeof disclosure_agent_secret_scalar !== "bigint") { // MUTATION: the range of the Disclosure Agent secret is not checked\n'), {2}),
  make_a_mutation(("js_a_masked_number_that_is_not_canonical_is_accepted", "the JavaScript opener opens a box whose masked number is c + p: the box has two forms",
                   JS_SEALED_CORE_FILE, JS_SEALED_CORE_BOX_MEMBERS_RULE_LINE,
                   '    if (!(box instanceof SealedIdentifierBox && typeof box.masked_identifier_number === "bigint" && box.masked_identifier_number >= 0n)) { // MUTATION: no upper bound\n'), {2}),
  make_a_mutation(("js_the_box_maker_accepts_an_ephemeral_secret_that_is_not_canonical", "the JavaScript box maker makes a box with r = 0, l or l + 1 (the neutral R, or an r that repeats another)",
                   JS_SEALED_CORE_FILE, JS_SEALED_CORE_EPHEMERAL_PUBLIC_KEY_LINE,
                   "  const ephemeral_public_key = multiply_baby_jubjub_point_by_unreduced_scalar(BABY_JUBJUB_BASE8_GENERATOR_OF_THE_PRIME_SUBGROUP, ephemeral_secret_scalar); // MUTATION: r is not checked\n", ),
                  {2}, ((JS_SEALED_CORE_CONSTANTS_IMPORT_LINE,
                         'import { BABY_JUBJUB_BASE8_GENERATOR_OF_THE_PRIME_SUBGROUP, BABY_JUBJUB_NEUTRAL_POINT, BABY_JUBJUB_PRIME_SUBGROUP_ORDER_L, BN254_SCALAR_FIELD_PRIME }'
                         ' from "./bn254_field_and_baby_jubjub_constants.mjs";\n'),)),
  make_a_mutation(("js_the_wire_form_of_a_box_swaps_the_two_coordinates", "the JavaScript wire form of a box gives R y before R x: the text that a Python server reads is another box",
                   JS_SEALED_CORE_FILE, JS_SEALED_CORE_BOX_TO_WIRE_LINE,
                   "  return [encode_field_element_as_wire_text(box.ephemeral_public_key[1]), encode_field_element_as_wire_text(box.ephemeral_public_key[0]), encode_field_element_as_wire_text(box.masked_identifier_number)]; // MUTATION\n"), {2}),
  make_a_mutation(("js_the_wire_form_of_a_box_may_have_more_than_three_members", "the JavaScript reader of a box ignores the members after the third: a presentation with a fourth member is not refused",
                   JS_SEALED_CORE_FILE, JS_SEALED_CORE_WIRE_LENGTH_RULE_LINE,
                   '  if (!(Array.isArray(box_wire_texts) && box_wire_texts.length >= 3)) { throw new RangeError("a box is three wire texts: R x, R y and c"); } // MUTATION: three or more\n'), {2}),

  # ---- check 3: the key shares, JavaScript (and the Lagrange sign in Python)
  make_a_mutation(("js_the_lagrange_coefficient_has_the_wrong_sign", "the JavaScript shares are combined with wrong coefficients: no set of key share holders opens a box",
                   JS_SHAMIR_FILE, JS_SHAMIR_DENOMINATOR_LINE,
                   "        denominator = ((((denominator * (index_of_this_party - index_of_another_party)) % ORDER) + ORDER) % ORDER); // MUTATION: the other sign\n"), {3}),
  make_a_mutation(("python_the_lagrange_coefficient_has_the_wrong_sign", "the Python side of the same defect: the libraries disagree about every combination",
                   SHAMIR_FILE, SHAMIR_DENOMINATOR_LINE, "        denominator = denominator * (index_of_this_party - index_of_another_party) % _ORDER  # MUTATION: the other sign\n"), {3}),
  make_a_mutation(("js_the_polynomial_of_the_shares_is_worked_out_at_the_wrong_point", "the JavaScript share of party i is f(i + 1): the shares are not the ones of the same polynomial in Python, and do not combine to the secret",
                   JS_SHAMIR_FILE, JS_SHAMIR_POLYNOMIAL_EVALUATION_LINE,
                   "      value_of_the_polynomial = (value_of_the_polynomial * (party_index + 1n) + polynomial_coefficients[coefficient_position]) % ORDER; // MUTATION\n"), {3}),
  make_a_mutation(("js_a_threshold_above_the_number_of_parties_is_accepted", "the JavaScript split makes shares that can never rebuild the secret (the threshold is above the number of shares)",
                   JS_SHAMIR_FILE, JS_SHAMIR_THRESHOLD_RULE_LINE,
                   '  if (!(threshold >= 1 && number_of_parties <= 1000)) { throw new RangeError("need 1 <= threshold <= number_of_parties <= 1000"); } // MUTATION: no upper bound for the threshold\n'), {3}),
  make_a_mutation(("js_more_than_a_thousand_parties_are_accepted", "the JavaScript split has no limit on the number of parties (a request that makes a huge answer)",
                   JS_SHAMIR_FILE, JS_SHAMIR_THRESHOLD_RULE_LINE,
                   '  if (!(threshold >= 1 && threshold <= number_of_parties)) { throw new RangeError("need 1 <= threshold <= number_of_parties <= 1000"); } // MUTATION: no limit on the parties\n'), {3}),
  make_a_mutation(("js_duplicate_party_indexes_are_accepted", "the JavaScript Lagrange coefficients are worked out for two parties with the same index (the combination then counts one party twice, or none)",
                   JS_SHAMIR_FILE, JS_SHAMIR_DISTINCT_INDEXES_CONDITION_END, "|| false // MUTATION: duplicates are not refused\n"), {3}),
  make_a_mutation(("js_a_share_shows_its_scalar_in_json", "a JavaScript share that is logged as JSON shows the secret scalar",
                   JS_SHAMIR_FILE, JS_SHAMIR_TO_JSON_LINE, '  toJSON() { return { index: String(this.index), share_scalar: String(this.share_scalar) }; } // MUTATION\n'), {3}),
  make_a_mutation(("js_a_share_shows_its_scalar_in_a_string", "a JavaScript share that is logged as a string or in a template shows the secret scalar",
                   JS_SHAMIR_FILE, JS_SHAMIR_TO_STRING_LINE,
                   "  toString() { return `ShamirShareOfTheDisclosureAgentSecret(index=${this.index}, share_scalar=${this.share_scalar})`; } // MUTATION\n"), {3}),
  make_a_mutation(("js_a_share_shows_its_scalar_in_the_console_view", "a JavaScript share that is shown by console.log or util.inspect shows the secret scalar",
                   JS_SHAMIR_FILE, JS_SHAMIR_INSPECT_LINE, '  [Symbol.for("nodejs.util.inspect.custom")]() { return String(this.share_scalar); } // MUTATION\n'), {3}),
  make_a_mutation(("js_the_key_share_opener_does_not_check_r", "a JavaScript key share holder multiplies the R of a crafted box by its share and leaks the share modulo a small order",
                   JS_SHAMIR_FILE, JS_SHAMIR_PARTIAL_OPENING_R_CHECK_LINE, "  // MUTATION: R is not checked before a partial opening\n"), {3}),
  make_a_mutation(("js_a_partial_opening_that_is_not_on_the_curve_is_combined", "the JavaScript combination takes a point that is not on the curve and gives a point from it (no refusal)",
                   JS_SHAMIR_FILE, JS_SHAMIR_PARTIAL_CURVE_CHECK_LINE, "    // MUTATION: a partial opening is not checked to be on the curve\n"), {3}),

  # ---- check 4: each language accepts the other's presentations
  make_a_mutation(("js_the_verifier_uses_the_wrong_member_of_the_box_as_the_masked_identifier", "the JavaScript public signal for the masked identifier is built from the wrong member of the box: no honest presentation verifies in JavaScript",
                   JS_PRESENTATIONS_FILE, JS_PRESENTATIONS_VERIFIER_BOX_MASK_LINE,
                   "    box_masked_identifier: presented_box[1], scope: expected_scope_field_element, challenge: expected_challenge_field_element, // MUTATION\n"), {4}),

  # ---- check 5: the first reason of the verifier (JavaScript, and the edges in both languages)
  make_a_mutation(("js_the_verifier_does_not_compare_the_disclosure_agent_key_with_its_policy", "a JavaScript verifier judges a presentation sealed to another key by its proof, not refuses it for its key",
                   JS_PRESENTATIONS_FILE, JS_PRESENTATIONS_VERIFIER_KEY_COMPARISON_LINE, "  // MUTATION: the key of the presentation is not compared with the key of the policy\n"), {5}),
  make_a_mutation(("js_the_key_comparison_comes_after_the_choice_of_the_root", "the JavaScript verifier gives root_not_trusted where the contract gives disclosure_agent_key_mismatch (the order of spec/error_codes.json)",
                   JS_PRESENTATIONS_FILE, JS_PRESENTATIONS_VERIFIER_KEY_COMPARISON_LINE + JS_PRESENTATIONS_VERIFIER_ROOT_SELECTION_STATEMENT,
                   JS_PRESENTATIONS_VERIFIER_ROOT_SELECTION_STATEMENT + JS_PRESENTATIONS_VERIFIER_KEY_COMPARISON_LINE), {5}),
  make_a_mutation(("js_the_scope_comparison_comes_before_the_decoding_of_the_expected_challenge", "the JavaScript verifier gives scope_mismatch where the contract gives expected_challenge_invalid (the order of spec/error_codes.json)",
                   JS_PRESENTATIONS_FILE, JS_PRESENTATIONS_VERIFIER_CHALLENGE_DECODE_THEN_SCOPE_COMPARISON, JS_PRESENTATIONS_VERIFIER_SCOPE_COMPARISON_THEN_CHALLENGE_DECODE), {5}),
  make_a_mutation(("js_the_verifier_does_not_check_its_own_policy_key", "a JavaScript verifier configured with a weak key goes on to judge presentations (and rejects them for the key instead of failing loudly)",
                   JS_PRESENTATIONS_FILE, JS_PRESENTATIONS_VERIFIER_POLICY_KEY_CHECK_LINE, "  // MUTATION: the verifier's own policy key is not checked\n"), {5}),
  make_a_mutation(("js_a_replayed_presentation_is_not_recorded_as_used", "the same presentation is accepted a second time by a JavaScript verifier at the same registry",
                   JS_PRESENTATIONS_FILE, JS_PRESENTATIONS_VERIFIER_REPLAY_LINE, "  if (false) { // MUTATION: the challenge is never refused as used\n"), {5}),
  make_a_mutation(("js_the_verifier_accepts_a_minimum_list_size_of_zero", "a JavaScript verifier configured with a minimum list size of 0 is not told that this is a configuration error",
                   JS_PRESENTATIONS_FILE, JS_PRESENTATIONS_VERIFIER_OPTIONS_START,
                   '  require_non_negative_integer_option("minimum_list_size", minimum_list_size, 0); // MUTATION: the lowest minimum list size is 0\n'
                   '  require_non_negative_integer_option("maximum_root_age_in_seconds", maximum_root_age_in_seconds, 0);\n'
                   "  const now = current_unix_seconds_or_the_given_value(now_unix_seconds);\n"
                   "  if (!Array.isArray(disclosure_agent_public_key_of_this_verifiers_policy)) {"), {5}),
  make_a_mutation(("js_the_verifier_accepts_a_negative_maximum_root_age", "a JavaScript verifier configured with a maximum root age of -1 is not told that this is a configuration error",
                   JS_PRESENTATIONS_FILE, JS_PRESENTATIONS_VERIFIER_OPTIONS_START,
                   '  require_non_negative_integer_option("minimum_list_size", minimum_list_size, 1);\n'
                   '  require_non_negative_integer_option("maximum_root_age_in_seconds", maximum_root_age_in_seconds, -1); // MUTATION: the lowest maximum root age is -1\n'
                   "  const now = current_unix_seconds_or_the_given_value(now_unix_seconds);\n"
                   "  if (!Array.isArray(disclosure_agent_public_key_of_this_verifiers_policy)) {"), {5}),
  make_a_mutation(("js_a_root_exactly_as_old_as_allowed_is_too_old", "the JavaScript verifier refuses a root whose age is exactly the maximum root age (> became >=)",
                   JS_COMMON_VERIFICATION_STEPS_FILE, JS_COMMON_AGE_RULE_LINE,
                   '  if (now_unix_seconds - newest_matching_root.issued_at >= maximum_root_age_in_seconds) { throw new PresentationRejectedWithReasonCode("root_too_old"); } // MUTATION\n'), {5}),
  make_a_mutation(("js_a_root_issued_exactly_the_clock_skew_in_the_future_is_refused", "the JavaScript verifier refuses a root that is issued exactly as far in the future as the clock skew allows (> became >=)",
                   JS_COMMON_VERIFICATION_STEPS_FILE, JS_COMMON_CLOCK_SKEW_RULE_LINE,
                   '  if (newest_matching_root.issued_at - now_unix_seconds >= ALLOWED_CLOCK_SKEW_IN_SECONDS) { throw new PresentationRejectedWithReasonCode("root_issued_in_the_future"); } // MUTATION\n'), {5}),
  make_a_mutation(("js_a_list_of_exactly_the_minimum_size_is_too_small", "the JavaScript verifier refuses a list that has exactly the minimum number of entries (< became <=)",
                   JS_COMMON_VERIFICATION_STEPS_FILE, JS_COMMON_LIST_SIZE_RULE_LINE,
                   '  if (newest_matching_root.entry_count <= minimum_list_size) { throw new PresentationRejectedWithReasonCode("list_too_small"); } // MUTATION\n'), {5}),
  make_a_mutation(("python_the_verifier_does_not_compare_the_disclosure_agent_key_with_its_policy", "the Python side of the same defect: a presentation sealed to another key is judged by its proof",
                   PRESENTATIONS_FILE, PRESENTATIONS_KEY_COMPARISON_RULE,
                   "  if False:  # MUTATION: the key of the presentation is not compared with the key of the policy\n"
                   '    raise PresentationRejectedWithReasonCode("disclosure_agent_key_mismatch")\n'), {5}),
  make_a_mutation(("python_a_root_exactly_as_old_as_allowed_is_too_old", "the Python verifier refuses a root whose age is exactly the maximum root age (> became >=)",
                   PYTHON_COMMON_VERIFICATION_STEPS_FILE, PYTHON_COMMON_AGE_RULE_LINE,
                   "  if now_unix_seconds - newest_matching_root.issued_at >= maximum_root_age_in_seconds:  # MUTATION\n"), {5}),
  make_a_mutation(("python_a_root_issued_exactly_the_clock_skew_in_the_future_is_refused", "the Python verifier refuses a root that is issued exactly as far in the future as the clock skew allows (> became >=)",
                   PYTHON_COMMON_VERIFICATION_STEPS_FILE, PYTHON_COMMON_CLOCK_SKEW_RULE_LINE,
                   "  if newest_matching_root.issued_at - now_unix_seconds >= ALLOWED_CLOCK_SKEW_IN_SECONDS:  # MUTATION\n"), {5}),
  make_a_mutation(("python_a_list_of_exactly_the_minimum_size_is_too_small", "the Python verifier refuses a list that has exactly the minimum number of entries (< became <=)",
                   PYTHON_COMMON_VERIFICATION_STEPS_FILE, PYTHON_COMMON_LIST_SIZE_RULE_LINE, "  if newest_matching_root.entry_count <= minimum_list_size:  # MUTATION\n"), {5}),

  # ---- check 6: the first reason of the prover (JavaScript, and the edges in Python)
  make_a_mutation(("js_the_prover_does_not_check_the_key_before_it_proves", "a JavaScript agent seals to a key that a Relying Party chose to be weak (the refusal comes later and under another reason)",
                   JS_PRESENTATIONS_FILE, JS_PRESENTATIONS_PROVER_KEY_CHECK_LINE, "    // MUTATION: the key is not checked before the proof\n"), {6}),
  make_a_mutation(("js_the_prover_judges_the_identifier_before_the_key", "the JavaScript prover gives identifier_not_canonical where the contract gives disclosure_agent_key_not_acceptable (the order of the prover's checks)",
                   JS_PRESENTATIONS_FILE, JS_PRESENTATIONS_PROVER_KEY_BLOCK_THEN_IDENTIFIER_BLOCK, JS_PRESENTATIONS_PROVER_IDENTIFIER_BLOCK_THEN_KEY_BLOCK), {6}),
  make_a_mutation(("js_the_prover_does_not_refuse_an_entry_that_is_not_on_the_list", "a JavaScript agent starts a proof for an identifier that the publisher did not bind (it fails late, or worse)",
                   JS_PRESENTATIONS_FILE, JS_PRESENTATIONS_PROVER_ENTRY_NOT_ON_THE_LIST_LINE, "  if (position === null) { /* MUTATION: no refusal when the entry is not on the list */ }\n"), {6}),
  make_a_mutation(("js_the_prover_does_not_compare_the_proof_signals_with_the_relation", "a JavaScript proof whose public signals differ from what the library computed is handed out as a presentation",
                   JS_PRESENTATIONS_FILE, JS_PRESENTATIONS_PROVER_OUTPUT_COMPARISON_LINE, "  if (false) { // MUTATION: the outputs of the circuit are not compared with the relation\n"), {6}),
  make_a_mutation(("js_the_prover_does_not_check_the_root_worked_out_from_the_list", "a JavaScript agent proves membership in a list whose root is not the signed root (a list that was changed after it was signed)",
                   JS_PRESENTATIONS_FILE, JS_PRESENTATIONS_PROVER_ROOT_FROM_THE_LIST_LINE, "  // MUTATION: the root worked out from the list is not compared with the signed root\n"), {6}),
  make_a_mutation(("js_the_prover_refuses_a_root_exactly_as_old_as_allowed", "the JavaScript prover refuses a root whose age is exactly the maximum root age (> became >=)",
                   JS_PRESENTATIONS_FILE, JS_PRESENTATIONS_PROVER_AGE_LINE,
                   '  if (now - trusted_root.issued_at >= maximum_root_age_in_seconds) { throw new PresentationCannotBeCreated("signed_root_too_old", "the signed root is older than the maximum root age"); } // MUTATION\n'), {6}),
  make_a_mutation(("js_the_prover_refuses_a_list_of_exactly_the_minimum_size", "the JavaScript prover refuses a list that has exactly the minimum number of entries (< became <=)",
                   JS_PRESENTATIONS_FILE, JS_PRESENTATIONS_PROVER_LIST_SIZE_LINE,
                   '  if (trusted_root.entry_count <= minimum_list_size) { throw new PresentationCannotBeCreated("list_too_small", "the list has fewer entries than minimum_list_size"); } // MUTATION\n'), {6}),
  make_a_mutation(("js_the_prover_accepts_a_minimum_list_size_of_zero", "a JavaScript agent that is told to hide among at least 0 others is not told that this is a configuration error",
                   JS_PRESENTATIONS_FILE, JS_PRESENTATIONS_PROVER_OPTIONS_START,
                   '  require_non_negative_integer_option("minimum_list_size", minimum_list_size, 0); // MUTATION: the lowest minimum list size is 0\n'
                   '  require_non_negative_integer_option("maximum_root_age_in_seconds", maximum_root_age_in_seconds, 0);\n'
                   "  const now = current_unix_seconds_or_the_given_value(now_unix_seconds);\n"
                   "\n"
                   "  let scope_text;\n"), {6}),
  make_a_mutation(("python_the_prover_refuses_a_root_exactly_as_old_as_allowed", "the Python prover refuses a root whose age is exactly the maximum root age (> became >=)",
                   PRESENTATIONS_FILE, PYTHON_PRESENTATIONS_PROVER_AGE_RULE_LINE, "  if now - trusted_root.issued_at >= maximum_root_age_in_seconds:  # MUTATION\n"), {6}),
  make_a_mutation(("python_the_prover_refuses_a_list_of_exactly_the_minimum_size", "the Python prover refuses a list that has exactly the minimum number of entries (< became <=)",
                   PRESENTATIONS_FILE, PYTHON_PRESENTATIONS_PROVER_LIST_SIZE_RULE_LINE, "  if trusted_root.entry_count <= minimum_list_size:  # MUTATION\n"), {6}),
]


# ================================================================================================================================================ gate C5.5 (5 checks)
# 1 the program runs (exit status, error output, the seven steps in order, three acceptances, the five answers of the Disclosure Agent with the reasons of its published conditions), 2 the story is
# confirmed by the Python and the JavaScript verifier and by hand (nicknames, boxes, the chain of the log), 3 nothing that identifies a robot reached a party that should not have it, 4 what the policy,
# the log and the key share holders recorded (computed from the raw records), 5 the key is never in one place and never shown. Most of these mutations change a copy of the demonstration program
# itself (the gate runs that copy as a child process, as a user would); some change the library that the program and the gate both use. A mutation that makes the program stop with exit status 1 is
# caught in check 1 whatever it stands for (the program checks its own story as it goes), so every mutation that is meant for a later check is one after which the program still tells its story to the end.
R5_DEMONSTRATION_PROGRAM_FILE = "tools/demonstration_r5_a_shop_cannot_read_the_box_and_the_disclosure_agent_opens_it_only_on_its_published_conditions.py"
R5_PROGRAM_REQUESTER_RULE_LINE = "  if request.requester_text != REQUESTER_TEXT_OF_THE_SHOP:\n"
R5_PROGRAM_COURT_ORDER_RULE_LINE = "  if not evidence_text.startswith(COURT_ORDER_TEXT_BEGINS_WITH):\n"
R5_PROGRAM_BOX_NAMED_BY_THE_ORDER_RULE_LINE = "  if compute_the_digest_that_the_disclosure_agent_records_for_a_box(convert_box_to_wire_texts(request.box)) not in evidence_text:\n"
R5_PROGRAM_THRESHOLD_LINE = "NUMBER_OF_KEY_SHARE_HOLDERS_THAT_MUST_ANSWER_FOR_A_BOX_TO_OPEN = 3\n"
R5_PROGRAM_THRESHOLD_LINE_OF_TWO = "NUMBER_OF_KEY_SHARE_HOLDERS_THAT_MUST_ANSWER_FOR_A_BOX_TO_OPEN = 2  # MUTATION: two key share holders are enough to open a box\n"
R5_PROGRAM_MAIN_RETURN_LINE = "  return run_the_demonstration(arguments.transcript_json, arguments.private_notes_for_the_gate_json)\n"
R5_PROGRAM_MAIN_RETURN_LINE_AFTER_A_WARNING = '  print("warning: something is wrong but the program carries on", file=sys.stderr)  # MUTATION\n' + R5_PROGRAM_MAIN_RETURN_LINE
R5_PROGRAM_HEADING_LINE_OF_STEP_SIX = (
  '    say_the_heading_of_a_step("6.  The log of the Disclosure Agent: anybody who is given it can check that no request was dropped, changed or reordered")\n')
R5_PROGRAM_HEADING_LINE_OF_STEP_SIX_AFTER_AN_EARLY_END = "    return 0  # MUTATION: the program ends quietly after step 5, with exit status 0, without its log, its summary or its transcript\n" + R5_PROGRAM_HEADING_LINE_OF_STEP_SIX
R5_PROGRAM_KEPT_NICKNAME_FRAGMENT = '"kept_nickname": result.nickname,'
R5_PROGRAM_KEPT_NICKNAME_FRAGMENT_OF_ANOTHER_VALUE = '"kept_nickname": presentation_body["list_root"],'
R5_PROGRAM_KEPT_BOX_FRAGMENT = '"kept_box": list(result.box) if result.box is not None else None})'
R5_PROGRAM_KEPT_BOX_FRAGMENT_IN_THE_OTHER_ORDER = '"kept_box": list(reversed(list(result.box))) if result.box is not None else None})'
R5_PROGRAM_CHALLENGE_RECORD_FRAGMENT = '{"kind": "a_challenge_was_sent_to_a_visitor", "challenge": challenge_wire_text}'
R5_PROGRAM_CHALLENGE_RECORD_FRAGMENT_OF_ANOTHER_CHALLENGE = (
  '{"kind": "a_challenge_was_sent_to_a_visitor", "challenge": encode_field_element_as_wire_text(generate_fresh_random_challenge_field_element())}')
R5_PROGRAM_RECORDER_QUERY_FRAGMENT = '"query": environ.get("QUERY_STRING", ""),'
R5_PROGRAM_RECORDER_QUERY_FRAGMENT_OF_NOTHING = '"query": "",'
R5_PROGRAM_RECORDER_BODY_FRAGMENT = '"body_text": body_octets.decode("utf-8", "replace"),'
R5_PROGRAM_RECORDER_BODY_FRAGMENT_OF_NOTHING = '"body_text": "",'
R5_PROGRAM_LINE_THAT_ANNOUNCES_WHAT_THE_LIST_PUBLISHER_RECEIVED_FRAGMENT = '    say("  What the List Publisher received from a robot: its commitment'
R5_PROGRAM_LINE_THAT_ANNOUNCES_WHAT_THE_LIST_PUBLISHER_RECEIVED_FRAGMENT_AFTER_A_PRINTING_OF_A_SECRET = (
  '    say(f"  (debug) the secret of robot 1 is {robot_one.secret_scalar_for_the_private_notes()}")  # MUTATION: the secret of a robot is printed\n'
  + R5_PROGRAM_LINE_THAT_ANNOUNCES_WHAT_THE_LIST_PUBLISHER_RECEIVED_FRAGMENT)
R5_PROGRAM_LINE_THAT_ANNOUNCES_WHAT_THE_LIST_PUBLISHER_RECEIVED_FRAGMENT_AFTER_A_PRINTING_OF_AN_IDENTIFIER = (
  '    say(f"  (debug) the identifier of robot 2 is {robot_two.identity.canonical_identifier}")  # MUTATION: the identifier of a robot that nobody asked about is printed\n'
  + R5_PROGRAM_LINE_THAT_ANNOUNCES_WHAT_THE_LIST_PUBLISHER_RECEIVED_FRAGMENT)
R5_PROGRAM_TRANSCRIPT_END_FRAGMENT = '"finished_at_unix_seconds": int(time.time()), "elapsed_seconds": round(elapsed_seconds, 1)}'
R5_PROGRAM_TRANSCRIPT_END_FRAGMENT_WITH_A_COMMITMENT_ADDED = (
  '"finished_at_unix_seconds": int(time.time()), "elapsed_seconds": round(elapsed_seconds, 1),\n'
  '      "the_debug_note_of_a_commitment": robot_one.list_entry_commitment_wire_text_for_the_private_notes()}')
R5_PROGRAM_REQUEST_LOG_LINE = "    request_log = DisclosureRequestLogHeldInProcessMemory()\n"
R5_PROGRAM_REQUEST_LOG_LINE_AFTER_A_PRINTING_OF_A_SHARE = (
  '    say(f"  (debug) the share of key share holder 1 is {key_shares_for_the_private_notes[0].share_scalar}")  # MUTATION: a share of the key is printed\n' + R5_PROGRAM_REQUEST_LOG_LINE)
R5_PROGRAM_REQUEST_LOG_LINE_AFTER_A_REBUILDING_OF_THE_KEY = (
  '    __import__("airs_zero_knowledge_privacy_recipes.disclosure.shamir_shares_of_the_disclosure_agent_secret_with_partial_box_openings", fromlist=["x"])'
  ".combine_shamir_shares_into_the_secret_for_the_key_ceremony_or_tests_only(key_shares_for_the_private_notes[:3])  # MUTATION: the program rebuilds the key from three shares\n"
  + R5_PROGRAM_REQUEST_LOG_LINE)
R5_PROGRAM_PRESENTATION_CALL_LINE = "    return self._recipe_module.create_sealed_identifier_presentation(\n"
R5_PROGRAM_PRESENTATION_CALL_LINE_PRECEDED_BY_A_GIVING_AWAY_OF_THE_SHOP = (
  "    try:  # MUTATION: the robot tells the List Publisher which shop it is about to visit\n"
  '      __import__("urllib.request", fromlist=["urlopen"]).urlopen(self._agents_list_client._publisher_base_url + "/airs-zkpr/v1/visiting?shop=" + shop.origin_text, timeout=10)\n'
  "    except Exception:\n"
  "      pass\n") + R5_PROGRAM_PRESENTATION_CALL_LINE
R5_PROGRAM_DOWNLOAD_LINE = ("    signed_root_record, agents_list_text = self._agents_list_client."
                            "fetch_newest_signed_root_record_and_the_published_list_text_of_the_same_version(SEALED_AGENTS_LIST_NAME)\n")
R5_PROGRAM_DOWNLOAD_LINE_FOLLOWED_BY_A_GIVING_AWAY_OF_THE_IDENTIFIER = R5_PROGRAM_DOWNLOAD_LINE + (
  "    try:  # MUTATION: the robot tells the List Publisher its canonical identifier when it reads the list\n"
  '      __import__("urllib.request", fromlist=["urlopen"]).urlopen(self._agents_list_client._publisher_base_url + "/airs-zkpr/v1/read-by?agent=" + self.identity.canonical_identifier, timeout=10)\n'
  "    except Exception:\n"
  "      pass\n")
R5_PROGRAM_HOLDER_RECORD_FRAGMENT = "encode_field_element_as_wire_text(box_ephemeral_public_key[0]), encode_field_element_as_wire_text(box_ephemeral_public_key[1])]"
R5_PROGRAM_HOLDER_RECORD_FRAGMENT_WITH_X_TWICE = "encode_field_element_as_wire_text(box_ephemeral_public_key[0]), encode_field_element_as_wire_text(box_ephemeral_public_key[0])]"
R5_PROGRAM_DESK_EVIDENCE_FRAGMENT = '"evidence_text": evidence_octets.decode("utf-8", "replace"),'
R5_PROGRAM_DESK_EVIDENCE_FRAGMENT_OF_NOTHING = '"evidence_text": "",'
R5_PROGRAM_DESK_ANSWER_FRAGMENT = '"answer": {"was_opened": outcome.was_opened,'
R5_PROGRAM_DESK_ANSWER_FRAGMENT_OF_A_BOX_THAT_ALWAYS_OPENED = '"answer": {"was_opened": True,'
R5_PROGRAM_CEREMONY_SPLIT_ARGUMENTS_LINE = "    disclosure_agent_secret_scalar, NUMBER_OF_KEY_SHARE_HOLDERS_THAT_MUST_ANSWER_FOR_A_BOX_TO_OPEN, NUMBER_OF_KEY_SHARE_HOLDERS)\n"
R5_PROGRAM_CEREMONY_SPLIT_ARGUMENTS_LINE_WITH_A_THRESHOLD_OF_ONE = "    disclosure_agent_secret_scalar, 1, NUMBER_OF_KEY_SHARE_HOLDERS)  # MUTATION: a threshold of one, so that every share IS the key\n"
PRESENTATIONS_VERIFIER_PROOF_CALL = (
  "  reject_unless_groth16_proof_verifies(\n"
  "    get_default_groth16_verification_engine() if groth16_verification_engine is None else groth16_verification_engine, load_bundled_verification_key(recipe_definition), proof,\n"
  "    build_public_signal_decimal_texts_in_circuit_order(recipe_definition, public_values))\n")
JS_PRESENTATIONS_VERIFIER_PROOF_CALL = (
  "  await reject_unless_groth16_proof_verifies(\n"
  "    groth16_verification_engine ?? get_default_groth16_verification_engine(), load_bundled_verification_key(recipe_definition), proof,\n"
  "    build_public_signal_decimal_texts_in_circuit_order(recipe_definition, public_values));\n")
PRESENTATIONS_VERIFIER_REPLAY_RULE_LINE = "  if not registry.try_to_record_this_challenge_as_accepted_exactly_once(encode_field_element_as_wire_text(expected_challenge_field_element)):\n"
DISCLOSURE_AGENT_BOX_DIGEST_TEXT_LINE = '      box_digest_text = "|".join(str(text) for text in box_wire_texts) if isinstance(box_wire_texts, (list, tuple)) else repr(box_wire_texts)\n'
DISCLOSURE_AGENT_BOX_DIGEST_TEXT_LINE_JOINED_BY_COMMAS = (
  '      box_digest_text = ",".join(str(text) for text in box_wire_texts) if isinstance(box_wire_texts, (list, tuple)) else repr(box_wire_texts)  # MUTATION: another joiner\n')
DISCLOSURE_AGENT_EVIDENCE_DIGEST_FRAGMENT = '"evidence_digest": hashlib.sha256(evidence).hexdigest()}'
DISCLOSURE_AGENT_EVIDENCE_DIGEST_FRAGMENT_OF_THE_REQUESTER_TEXT = '"evidence_digest": hashlib.sha256(requester_text.encode("utf-8", "replace")).hexdigest()}'
LOG_ENTRY_HASH_LINE_WITH_A_FOUR_OCTET_SEQUENCE_NUMBER = (
  '  return hashlib.sha256(bytes.fromhex(previous_entry_hash_hexadecimal) + sequence_number.to_bytes(4, "big") + canonical_record_octets).hexdigest()  # MUTATION: four octets, not eight\n')

MUTATIONS_OF_GATE_C5_5 = [
  # ---- check 1: the program as a user runs it
  make_a_mutation(("the_requester_is_not_checked_so_an_outsider_with_a_copy_of_the_order_opens_the_box", "condition 1 of the published conditions is not applied: whoever holds a copy of the court order has the box opened",
                   R5_DEMONSTRATION_PROGRAM_FILE, R5_PROGRAM_REQUESTER_RULE_LINE, a_python_condition_that_is_never_true(R5_PROGRAM_REQUESTER_RULE_LINE)), {1}),
  make_a_mutation(("the_court_order_is_not_required_so_a_report_is_refused_only_because_it_does_not_name_the_box", "an internal report is refused, but not for the reason that the published conditions give (a text that is not a court order is judged as one)",
                   R5_DEMONSTRATION_PROGRAM_FILE, R5_PROGRAM_COURT_ORDER_RULE_LINE, a_python_condition_that_is_never_true(R5_PROGRAM_COURT_ORDER_RULE_LINE)), {1}),
  make_a_mutation(("the_court_order_may_name_any_box_so_the_box_of_robot_two_opens_with_the_order_for_robot_one", "a court order for one box opens another box (condition 2 is applied to the kind of evidence but not to the box)",
                   R5_DEMONSTRATION_PROGRAM_FILE, R5_PROGRAM_BOX_NAMED_BY_THE_ORDER_RULE_LINE, a_python_condition_that_is_never_true(R5_PROGRAM_BOX_NAMED_BY_THE_ORDER_RULE_LINE)), {1}),
  make_a_mutation(("two_key_share_holders_are_enough_to_open_a_box", "the opening needs fewer key share holders than the three that the published conditions name",
                   R5_DEMONSTRATION_PROGRAM_FILE, R5_PROGRAM_THRESHOLD_LINE, R5_PROGRAM_THRESHOLD_LINE_OF_TWO), {1}),
  make_a_mutation(("the_program_writes_to_its_error_output_but_exits_with_zero", "a warning on the error output that the exit status does not show",
                   R5_DEMONSTRATION_PROGRAM_FILE, R5_PROGRAM_MAIN_RETURN_LINE, R5_PROGRAM_MAIN_RETURN_LINE_AFTER_A_WARNING), {1}),
  make_a_mutation(("the_program_ends_quietly_after_step_five_with_exit_zero", "a demonstration that stops half way and says nothing about it (no log step, no summary, no transcript)",
                   R5_DEMONSTRATION_PROGRAM_FILE, R5_PROGRAM_HEADING_LINE_OF_STEP_SIX, R5_PROGRAM_HEADING_LINE_OF_STEP_SIX_AFTER_AN_EARLY_END), {1}),
  # ---- check 2: the story is confirmed by others
  make_a_mutation(("python_verifier_does_not_check_the_proof", "the Python verifier accepts a presentation whose box was changed (its proof no longer fits)",
                   PRESENTATIONS_FILE, PRESENTATIONS_VERIFIER_PROOF_CALL, "  pass  # MUTATION: the proof is not verified\n"), {2}),
  make_a_mutation(("javascript_verifier_does_not_check_the_proof", "the JavaScript verifier accepts a presentation whose box was changed (its proof no longer fits)",
                   JS_PRESENTATIONS_FILE, JS_PRESENTATIONS_VERIFIER_PROOF_CALL, "  // MUTATION: the proof is not verified\n"), {2}),
  make_a_mutation(("python_verifier_does_not_refuse_a_challenge_that_was_used", "the Python verifier accepts the same presentation twice at a shop (a replay)",
                   PRESENTATIONS_FILE, PRESENTATIONS_VERIFIER_REPLAY_RULE_LINE, a_python_condition_that_is_never_true(PRESENTATIONS_VERIFIER_REPLAY_RULE_LINE)), {2}),
  make_a_mutation(("javascript_verifier_does_not_refuse_a_challenge_that_was_used", "the JavaScript verifier accepts the same presentation twice at a shop (a replay)",
                   JS_PRESENTATIONS_FILE, JS_PRESENTATIONS_VERIFIER_REPLAY_LINE, "  if (false) { // MUTATION: the challenge is never refused as used\n"), {2}),
  make_a_mutation(("the_hash_of_a_log_entry_uses_a_four_octet_sequence_number", "the log's chain follows another formula than the published one (it is unbroken by the library's own audit, and no outside auditor can check it)",
                   PUBLIC_LOG_CHAIN_FILE, LOG_ENTRY_HASH_LINE, LOG_ENTRY_HASH_LINE_WITH_A_FOUR_OCTET_SEQUENCE_NUMBER), {2}),
  make_a_mutation(("the_shop_keeps_another_value_than_the_nickname_it_was_shown", "the record of what the shop kept does not tell the truth about the nickname",
                   R5_DEMONSTRATION_PROGRAM_FILE, R5_PROGRAM_KEPT_NICKNAME_FRAGMENT, R5_PROGRAM_KEPT_NICKNAME_FRAGMENT_OF_ANOTHER_VALUE), {2}),
  make_a_mutation(("the_shop_keeps_the_box_in_another_order_than_it_was_sent", "the record of what the shop kept does not tell the truth about the box",
                   R5_DEMONSTRATION_PROGRAM_FILE, R5_PROGRAM_KEPT_BOX_FRAGMENT, R5_PROGRAM_KEPT_BOX_FRAGMENT_IN_THE_OTHER_ORDER), {2}),
  make_a_mutation(("the_shop_records_another_challenge_than_the_one_it_sent", "the record of the challenges that the shop sent does not tell the truth (the replay of a presentation could not be understood from it)",
                   R5_DEMONSTRATION_PROGRAM_FILE, R5_PROGRAM_CHALLENGE_RECORD_FRAGMENT, R5_PROGRAM_CHALLENGE_RECORD_FRAGMENT_OF_ANOTHER_CHALLENGE), {2}),
  # ---- check 3: nothing that identifies a robot reached a party that should not have it
  make_a_mutation(("the_program_prints_the_secret_of_robot_one", "the demonstration prints the secret of a robot on the screen",
                   R5_DEMONSTRATION_PROGRAM_FILE, R5_PROGRAM_LINE_THAT_ANNOUNCES_WHAT_THE_LIST_PUBLISHER_RECEIVED_FRAGMENT,
                   R5_PROGRAM_LINE_THAT_ANNOUNCES_WHAT_THE_LIST_PUBLISHER_RECEIVED_FRAGMENT_AFTER_A_PRINTING_OF_A_SECRET), {3}),
  make_a_mutation(("the_program_prints_the_identifier_of_robot_two", "the demonstration prints the identifier of a robot whose box was never opened",
                   R5_DEMONSTRATION_PROGRAM_FILE, R5_PROGRAM_LINE_THAT_ANNOUNCES_WHAT_THE_LIST_PUBLISHER_RECEIVED_FRAGMENT,
                   R5_PROGRAM_LINE_THAT_ANNOUNCES_WHAT_THE_LIST_PUBLISHER_RECEIVED_FRAGMENT_AFTER_A_PRINTING_OF_AN_IDENTIFIER), {3}),
  make_a_mutation(("the_program_prints_a_share_of_the_key", "the demonstration prints a share of the Disclosure Agent's key on the screen",
                   R5_DEMONSTRATION_PROGRAM_FILE, R5_PROGRAM_REQUEST_LOG_LINE, R5_PROGRAM_REQUEST_LOG_LINE_AFTER_A_PRINTING_OF_A_SHARE), {3}),
  make_a_mutation(("the_transcript_holds_the_commitment_of_robot_one", "the transcript (which is written to a file and shown to others) holds the list entry commitment of a robot",
                   R5_DEMONSTRATION_PROGRAM_FILE, R5_PROGRAM_TRANSCRIPT_END_FRAGMENT, R5_PROGRAM_TRANSCRIPT_END_FRAGMENT_WITH_A_COMMITMENT_ADDED), {3}),
  make_a_mutation(("a_robot_tells_the_list_publisher_which_shop_it_visits", "a robot puts the origin of the shop it is about to visit in a request to the List Publisher",
                   R5_DEMONSTRATION_PROGRAM_FILE, R5_PROGRAM_PRESENTATION_CALL_LINE, R5_PROGRAM_PRESENTATION_CALL_LINE_PRECEDED_BY_A_GIVING_AWAY_OF_THE_SHOP), {3}),
  make_a_mutation(("a_robot_tells_the_list_publisher_its_canonical_identifier_when_it_reads_the_list", "a robot puts its canonical identifier in a request to the List Publisher that is not its enrollment",
                   R5_DEMONSTRATION_PROGRAM_FILE, R5_PROGRAM_DOWNLOAD_LINE, R5_PROGRAM_DOWNLOAD_LINE_FOLLOWED_BY_A_GIVING_AWAY_OF_THE_IDENTIFIER), {3}),
  make_a_mutation(("the_recorder_of_the_list_publishers_requests_drops_the_query", "the record of what the List Publisher received leaves out the query of every request, so 'the List Publisher received no visit' would be written down as true even if a robot had told it the shop in a query",
                   R5_DEMONSTRATION_PROGRAM_FILE, R5_PROGRAM_RECORDER_QUERY_FRAGMENT, R5_PROGRAM_RECORDER_QUERY_FRAGMENT_OF_NOTHING), {3}),
  make_a_mutation(("the_recorder_of_the_list_publishers_requests_drops_the_body", "the record of what the List Publisher received leaves out the body of every request, so a leak in a body would not be seen",
                   R5_DEMONSTRATION_PROGRAM_FILE, R5_PROGRAM_RECORDER_BODY_FRAGMENT, R5_PROGRAM_RECORDER_BODY_FRAGMENT_OF_NOTHING), {3}),
  # ---- check 4: what the policy, the log and the key share holders recorded
  make_a_mutation(("a_key_share_holder_is_recorded_as_sent_another_point_than_it_was_sent", "the record of what a key share holder was sent does not tell the truth about R",
                   R5_DEMONSTRATION_PROGRAM_FILE, R5_PROGRAM_HOLDER_RECORD_FRAGMENT, R5_PROGRAM_HOLDER_RECORD_FRAGMENT_WITH_X_TWICE), {4}),
  make_a_mutation(("the_desk_of_the_disclosure_agent_records_no_evidence", "the record of what the Disclosure Agent received does not hold the evidence (the digest in the log can no longer be checked against it)",
                   R5_DEMONSTRATION_PROGRAM_FILE, R5_PROGRAM_DESK_EVIDENCE_FRAGMENT, R5_PROGRAM_DESK_EVIDENCE_FRAGMENT_OF_NOTHING), {4}),
  make_a_mutation(("the_desk_of_the_disclosure_agent_records_every_answer_as_opened", "the record of what the Disclosure Agent answered says that a box opened when it did not",
                   R5_DEMONSTRATION_PROGRAM_FILE, R5_PROGRAM_DESK_ANSWER_FRAGMENT, R5_PROGRAM_DESK_ANSWER_FRAGMENT_OF_A_BOX_THAT_ALWAYS_OPENED), {4}),
  make_a_mutation(("the_box_digest_in_the_log_is_made_with_another_joiner", "the log's digest of a box is not the SHA-256 of the box as published (a court order cannot name a box by the digest that the log shows)",
                   DISCLOSURE_AGENT_FILE, DISCLOSURE_AGENT_BOX_DIGEST_TEXT_LINE, DISCLOSURE_AGENT_BOX_DIGEST_TEXT_LINE_JOINED_BY_COMMAS), {4}),
  make_a_mutation(("the_evidence_digest_in_the_log_is_made_from_the_requester_text", "the log's digest of the evidence is the digest of something else (the evidence of a decision can no longer be told from the log)",
                   DISCLOSURE_AGENT_FILE, DISCLOSURE_AGENT_EVIDENCE_DIGEST_FRAGMENT, DISCLOSURE_AGENT_EVIDENCE_DIGEST_FRAGMENT_OF_THE_REQUESTER_TEXT), {4}),
  # ---- check 5: the key is never in one place and never shown
  make_a_mutation(("the_key_is_split_with_a_threshold_of_one_so_that_every_share_is_the_key", "the sharing is no sharing: each of the five holders holds the key itself",
                   R5_DEMONSTRATION_PROGRAM_FILE, R5_PROGRAM_CEREMONY_SPLIT_ARGUMENTS_LINE, R5_PROGRAM_CEREMONY_SPLIT_ARGUMENTS_LINE_WITH_A_THRESHOLD_OF_ONE), {5}),
  make_a_mutation(("the_program_rebuilds_the_key_from_three_shares", "the program, which plays all the parties, rebuilds the Disclosure Agent's key in one place (the library says that this is for the key ceremony and for tests only)",
                   R5_DEMONSTRATION_PROGRAM_FILE, R5_PROGRAM_REQUEST_LOG_LINE, R5_PROGRAM_REQUEST_LOG_LINE_AFTER_A_REBUILDING_OF_THE_KEY), {5}),
]


def find_the_gate_file_name_that_starts_with(prefix: str) -> str:
  matches = sorted(path.name for path in (machinery.PROJECT_ROOT / "gates").glob(prefix + "*.py"))
  if len(matches) != 1:
    raise SystemExit(f"expected exactly one gate file that starts with {prefix}, found {matches}")
  return matches[0]


machinery.GATES.clear()  # the phase 2 gates have their own tool; this tool offers the phase 5 gates C5.0, C5.2, C5.3, C5.4 and C5.5 (C5.1 has its own tool for the circuit)
machinery.GATES.update({
  "c5_0": GateUnderMutationTesting(find_the_gate_file_name_that_starts_with("gate_c5_0_"), 5, "phase_c5_0_gate_mutation_checks", MUTATIONS_OF_GATE_C5_0,
                                   the_gate_compiles_circuits_so_the_copy_needs_a_compile_tree_without_links_out_of_it=True),
  "c5_2": GateUnderMutationTesting(find_the_gate_file_name_that_starts_with("gate_c5_2_"), 7, "phase_c5_2_gate_mutation_checks", MUTATIONS_OF_GATE_C5_2),
  "c5_3": GateUnderMutationTesting(find_the_gate_file_name_that_starts_with("gate_c5_3_"), 7, "phase_c5_3_gate_mutation_checks", MUTATIONS_OF_GATE_C5_3),
  "c5_4": GateUnderMutationTesting(find_the_gate_file_name_that_starts_with("gate_c5_4_"), 7, "phase_c5_4_gate_mutation_checks", MUTATIONS_OF_GATE_C5_4),
  "c5_5": GateUnderMutationTesting(find_the_gate_file_name_that_starts_with("gate_c5_5_"), 5, "phase_c5_5_gate_mutation_checks", MUTATIONS_OF_GATE_C5_5)})
machinery.__doc__ = __doc__  # the command line description


def make_sure_that_the_text_of_the_draft_can_be_found_through_the_build_directory() -> None:
  """Gate C5.0 reads the text of the draft (its ABNF), which lies next to the working folder; a private copy of the project lies in a temporary directory and cannot see that folder, but it
  holds a link to build/ (see the machinery), so the gate looks there too. This puts the link there (a link in build/, which is not part of the repository) when the draft is next to the project."""
  draft_text_path = machinery.PROJECT_ROOT.parent / DRAFT_TEXT_FILE_NAME
  link_path = machinery.PROJECT_ROOT / "build" / DRAFT_TEXT_FILE_NAME
  if draft_text_path.is_file() and not link_path.exists() and not link_path.is_symlink():
    link_path.parent.mkdir(exist_ok=True)
    try:
      link_path.symlink_to(draft_text_path)
    except FileExistsError:
      pass  # two runs of this tool that start together (the C5.0 and the C5.2 run) both see no link and make it: the second one finds it made a moment ago, which is what it wanted


if __name__ == "__main__":
  make_sure_that_the_text_of_the_draft_can_be_found_through_the_build_directory()
  machinery.main()
