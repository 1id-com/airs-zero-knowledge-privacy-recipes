"""The prover and verifier cores of recipe R8 "Invisible Reputation" (draft Section 5.8, Appendix A and B; contracts RC-22, RC-23; decisions F40 to F43).

The recipe module in recipes/r8-invisible-reputation-presentation/ is a thin wrapper around these two functions (it names the options and the result).

WHAT IS PROVED. The agent proves, over the WHOLE marks list (the circuit recomputes the root of all its leaves, so no mark can be left out), that the marks which are its own (their ticket is
H(scope_m, secret, challenge_m)) and come from an issuer on the verifier's list add up to LESS than the weight at which the verifier refuses; it also gives a fresh ticket for this visit.
Nothing else leaves the agent: not the marks, not which of them are its own, not the total.

PROVER (agent side). Rule 1: the scope is derived HERE from the origin the agent has authenticated and a period text; nothing accepts it from the party that asks for the proof.
Rules 3 and 4 for the agent list as in presentations/list_membership_presentations.py; the marks list has the same window (a signed marks root older than `maximum_root_age_in_seconds`
is refused). The agent works out its own total BEFORE proving; if the total is not below `refuse_at` it says so (`agent_marks_reach_the_refusal_weight`) instead of letting the circuit fail:
"the agent can work out which marks are its own, so it can see why it is being refused" (draft). The agent's own marks are found by `find_the_marks_of_a_list_that_are_owned_by_the_holder_of_this_secret`.

VERIFIER (relying party side). The policy is the verifier's OWN: its list of trusted issuers, its `refuse_at`, its marks list, its origin and period, its own challenge, the signed list roots
and the signed marks roots it trusts. The public signals that the proof is checked against are built from those values, never from the presentation; the presentation's `trusted_issuers` and
`refuse_at` must merely agree with them (they are in it so that it describes itself). The order of the checks is spec/error_codes.json "verification_order".

This file keeps its own copy of the sequence "decode members, check origin and period, select the newest trusted root, verify the proof" (as presentations/speed_limit_presentations.py does, F39).
"""
from __future__ import annotations

import time
from typing import Any, Dict, List, NamedTuple, Optional, Sequence

from ..core.baby_jubjub_embedded_curve_arithmetic import derive_public_key_point_from_canonical_secret_scalar
from ..core.hash_uses_with_domain_separation_labels import compute_interaction_ticket, compute_list_entry_from_public_key_point
from ..core.protocol_conventions_and_encodings import (build_scope_string_from_origin_and_period_text, canonicalize_origin_text, convert_text_to_field_element_by_purpose,
                                                       decode_challenge_from_wire_text, encode_field_element_as_wire_text)
from ..core.published_list_files import PublishedList, PublishedListError, parse_published_list_text
from ..core.recipe_definitions_and_circuit_parameter_files import (ALLOWED_CLOCK_SKEW_IN_SECONDS, PRESENTATION_FORMAT_TEXT, RecipeDefinition, load_bundled_verification_key,
                                                                   locate_proving_artifact_paths)
from ..core.reputation_marks_and_published_marks_lists import (MARKS_LIST_NAME_PATTERN, NUMBER_OF_TRUSTED_ISSUER_SLOTS_OF_THE_CIRCUIT, PADDING_MARK_NUMBERS, MarkError,
                                                               MarkNumbersAsTheCircuitReadsThem, PublishedMarksList, compute_root_of_the_marks_tree_of_marks,
                                                               compute_the_largest_refuse_at_that_the_circuit_accepts, compute_total_weight_of_the_marks_that_count,
                                                               convert_mark_to_the_numbers_the_circuit_reads,
                                                               convert_trusted_issuer_origins_to_the_padded_issuer_numbers_of_the_circuit, parse_published_marks_list_text)
from ..core.signed_marks_root_records import SignedMarksRootRecordError, TrustedSignedMarksRoot, trust_signed_marks_root
from ..core.signed_root_records import SignedRootRecordError, TrustedSignedListRoot, trust_signed_list_root
from ..core.single_use_challenge_registry import DEFAULT_SINGLE_USE_CHALLENGE_REGISTRY_FOR_THIS_PROCESS, SingleUseChallengeRegistry
from ..proving.proof_engine_interfaces import CircuitArtifactPaths, Groth16ProofGenerationEngine, Groth16ProofVerificationEngine
from .common_presentation_verification_steps import (PresentationRejectedWithReasonCode, build_public_signal_decimal_texts_in_circuit_order, decode_expected_challenge_or_reject,
                                                     decode_proof_text_into_snarkjs_proof_object_or_reject, decode_wire_field_element_member_or_reject,
                                                     encode_snarkjs_proof_object_as_presentation_proof_text, reject_unless_groth16_proof_verifies,
                                                     reject_unless_presentation_is_an_object_of_this_recipe_with_exactly_its_members,
                                                     select_newest_trusted_root_of_the_presented_list_or_reject)
from .list_membership_presentations import (PresentationCannotBeCreated, get_default_groth16_generation_engine, get_default_groth16_verification_engine,
                                            require_non_negative_integer_option)


class VerifiedInvisibleReputationPresentation(NamedTuple):
  """What a successful verification yields: what the relying party must keep to be able to mark this visit later (and nothing else, rule 6)."""
  ticket_wire_text: str
  scope_text: str
  challenge_wire_text: str


def _require_whole_number_policy_option(option_name: str, value: Any, smallest: int, largest: int) -> int:
  if isinstance(value, bool) or not isinstance(value, int):
    raise TypeError(f"{option_name} must be an int")
  if not (smallest <= value <= largest):
    raise ValueError(f"{option_name} must be an integer from {smallest} to {largest}")
  return value


def _check_marks_list_name_or_raise(marks_list_name: Any) -> str:
  if not isinstance(marks_list_name, str):
    raise TypeError("marks_list must be a text")
  if MARKS_LIST_NAME_PATTERN.match(marks_list_name) is None:
    raise ValueError("marks_list does not match the list name pattern of the specification")
  return marks_list_name


# ----------------------------------------------------------------------------------------------------------------------------------------------- prover

def create_invisible_reputation_presentation(
    recipe_definition: RecipeDefinition, *, secret_scalar: int, published_list_text: str, signed_root_record: Dict[str, Any], trusted_publisher_public_keys_hexadecimal: Sequence[str],
    published_marks_list_text: str, signed_marks_root_record: Dict[str, Any], trusted_mark_publisher_public_keys_hexadecimal: Sequence[str], relying_party_origin: str,
    period_text: str, challenge: str, trusted_issuers: Sequence[str], refuse_at: int, minimum_list_size: int, maximum_root_age_in_seconds: int, now_unix_seconds: Optional[int],
    groth16_proof_generation_engine: Optional[Groth16ProofGenerationEngine]) -> Dict[str, Any]:
  require_non_negative_integer_option("minimum_list_size", minimum_list_size, 1)
  require_non_negative_integer_option("maximum_root_age_in_seconds", maximum_root_age_in_seconds, 0)
  now = int(time.time()) if now_unix_seconds is None else require_non_negative_integer_option("now_unix_seconds", now_unix_seconds, 0)
  marks_tree_depth = recipe_definition.marks_tree_depth
  largest_refuse_at = compute_the_largest_refuse_at_that_the_circuit_accepts(marks_tree_depth)
  try:
    padded_issuer_numbers = convert_trusted_issuer_origins_to_the_padded_issuer_numbers_of_the_circuit(trusted_issuers)
  except (ValueError, TypeError) as problem:
    raise PresentationCannotBeCreated("reputation_policy_invalid", f"the list of trusted issuers is not usable: {problem}") from None
  if isinstance(refuse_at, bool) or not isinstance(refuse_at, int) or not (1 <= refuse_at <= largest_refuse_at):
    raise PresentationCannotBeCreated("reputation_policy_invalid", f"refuse_at must be a whole number from 1 to {largest_refuse_at} for this marks capacity")

  try:
    canonical_origin = canonicalize_origin_text(relying_party_origin)
    scope_text = build_scope_string_from_origin_and_period_text(canonical_origin, period_text)
  except (ValueError, TypeError):
    raise PresentationCannotBeCreated("scope_inputs_invalid", "the relying party origin or the period text does not satisfy the scope rules") from None
  scope_field_element = convert_text_to_field_element_by_purpose("scope", scope_text)
  try:
    challenge_field_element = decode_challenge_from_wire_text(challenge)
  except (ValueError, TypeError):
    raise PresentationCannotBeCreated("challenge_invalid", "the challenge is not a canonical nonzero field element in wire form") from None

  # the agent list: signed root, depth, age, file, size, tree, the agent's entry and path (the same checks as list_membership_presentations, rules 3 and 4)
  try:
    trusted_root = trust_signed_list_root(dict(signed_root_record), trusted_publisher_public_keys_hexadecimal)
  except (SignedRootRecordError, TypeError, ValueError, KeyError):
    raise PresentationCannotBeCreated("signed_root_not_trusted", "the signed root record is malformed or not signed by a publisher key that this agent trusts") from None
  if trusted_root.tree_depth != recipe_definition.tree_depth:
    raise PresentationCannotBeCreated("root_depth_mismatch", "the signed root record is for a tree of a different depth than this recipe's circuit")
  if now - trusted_root.issued_at > maximum_root_age_in_seconds:
    raise PresentationCannotBeCreated("signed_root_too_old", "the signed root is older than the maximum root age; fetch the publisher's newest root")
  try:
    published_list: PublishedList = parse_published_list_text(published_list_text)
  except PublishedListError as problem:
    raise PresentationCannotBeCreated("published_list_malformed", str(problem)) from None
  if published_list.list_name != trusted_root.list_name or published_list.list_version != trusted_root.list_version:
    raise PresentationCannotBeCreated("published_list_does_not_match_signed_root", "the list name or version differs from the signed root's")
  if published_list.number_of_live_entries != trusted_root.entry_count:
    raise PresentationCannotBeCreated("published_list_does_not_match_signed_root", "the number of live entries differs from the signed root's entry count")
  if trusted_root.entry_count < minimum_list_size:
    raise PresentationCannotBeCreated("list_too_small", "the list has fewer entries than minimum_list_size: too few members to hide among")
  tree = published_list.build_merkle_tree(recipe_definition.tree_depth)
  if tree.root != trusted_root.root:
    raise PresentationCannotBeCreated("published_list_does_not_match_signed_root", "the root computed from the list differs from the signed root")
  try:
    entry = compute_list_entry_from_public_key_point(derive_public_key_point_from_canonical_secret_scalar(secret_scalar))
  except (ValueError, TypeError):
    raise PresentationCannotBeCreated("secret_not_canonical", "the secret is not an integer from 1 to l - 1") from None
  position = published_list.position_of_entry_or_none(entry)
  if position is None:
    raise PresentationCannotBeCreated("entry_not_on_the_list", "this secret's entry is not on the list")
  path = tree.authentication_path_for_leaf_index(position)

  # the marks list: signed marks root, depth, age, file, root; the agent's own total
  try:
    trusted_marks_root = trust_signed_marks_root(dict(signed_marks_root_record), trusted_mark_publisher_public_keys_hexadecimal)
  except (SignedMarksRootRecordError, TypeError, ValueError, KeyError):
    raise PresentationCannotBeCreated("signed_marks_root_not_trusted", "the signed marks root record is malformed or not signed by a mark publisher key that this agent trusts") from None
  if trusted_marks_root.tree_depth != marks_tree_depth:
    raise PresentationCannotBeCreated("marks_root_depth_mismatch", "the signed marks root is for a marks list of another capacity than this recipe's circuit")
  if now - trusted_marks_root.issued_at > maximum_root_age_in_seconds:
    raise PresentationCannotBeCreated("signed_marks_root_too_old", "the signed marks root is older than the maximum root age; fetch the mark publisher's newest root")
  try:
    published_marks_list: PublishedMarksList = parse_published_marks_list_text(published_marks_list_text)
  except MarkError as problem:
    raise PresentationCannotBeCreated("published_marks_list_malformed", str(problem)) from None
  if published_marks_list.list_name != trusted_marks_root.list_name or published_marks_list.list_version != trusted_marks_root.list_version:
    raise PresentationCannotBeCreated("published_marks_list_does_not_match_signed_root", "the marks list name or version differs from the signed marks root's")
  if len(published_marks_list.marks) != trusted_marks_root.mark_count:
    raise PresentationCannotBeCreated("published_marks_list_does_not_match_signed_root", "the number of marks differs from the signed marks root's mark count")
  try:
    computed_marks_root = compute_root_of_the_marks_tree_of_marks(published_marks_list.marks, marks_tree_depth)
  except MarkError as problem:
    raise PresentationCannotBeCreated("published_marks_list_malformed", str(problem)) from None
  if computed_marks_root != trusted_marks_root.root:
    raise PresentationCannotBeCreated("published_marks_list_does_not_match_signed_root", "the root computed from the marks differs from the signed marks root")
  marks_numbers: List[MarkNumbersAsTheCircuitReadsThem] = [convert_mark_to_the_numbers_the_circuit_reads(mark) for mark in published_marks_list.marks]
  total_weight_that_counts = compute_total_weight_of_the_marks_that_count(marks_numbers, secret_scalar, padded_issuer_numbers)
  if total_weight_that_counts >= refuse_at:
    raise PresentationCannotBeCreated(
      "agent_marks_reach_the_refusal_weight",
      f"the marks of the trusted issuers that are this agent's add up to {total_weight_that_counts}, which is not below refuse_at ({refuse_at}): no proof of this policy exists")

  numbers_in_every_place_of_the_tree = marks_numbers + [PADDING_MARK_NUMBERS] * ((1 << marks_tree_depth) - len(marks_numbers))
  ticket = compute_interaction_ticket(scope_field_element, secret_scalar, challenge_field_element)
  circuit_input: Dict[str, Any] = {
    "scope": str(scope_field_element), "challenge": str(challenge_field_element), "marks_root": str(trusted_marks_root.root),
    "trusted_issuers": [str(number) for number in padded_issuer_numbers], "refuse_at": str(refuse_at), "secret": str(secret_scalar),
    "list_sibling_hashes": [str(value) for value in path.sibling_hashes_from_leaf_level_upwards],
    "list_leaf_index_bits": [str(bit) for bit in path.leaf_index_bits_from_leaf_level_upwards],
    "mark_scope": [str(numbers.scope_field_element) for numbers in numbers_in_every_place_of_the_tree],
    "mark_challenge": [str(numbers.challenge_field_element) for numbers in numbers_in_every_place_of_the_tree],
    "mark_ticket": [str(numbers.ticket_field_element) for numbers in numbers_in_every_place_of_the_tree],
    "mark_issuer": [str(numbers.issuer_field_element) for numbers in numbers_in_every_place_of_the_tree],
    "mark_weight": [str(numbers.weight) for numbers in numbers_in_every_place_of_the_tree]}
  expected_public_values: Dict[str, int] = {"list_root": trusted_root.root, "ticket": ticket, "scope": scope_field_element, "challenge": challenge_field_element,
                                            "marks_root": trusted_marks_root.root, "refuse_at": refuse_at}
  for slot_number, issuer_number in enumerate(padded_issuer_numbers):
    expected_public_values[f"trusted_issuer_{slot_number}"] = issuer_number
  wasm_path, zkey_path = locate_proving_artifact_paths(recipe_definition)
  engine = get_default_groth16_generation_engine() if groth16_proof_generation_engine is None else groth16_proof_generation_engine  # `is None`, never truthiness (F30)
  proof_and_public_signals = engine.generate_groth16_proof_from_circuit_input(CircuitArtifactPaths(wasm_path, zkey_path), circuit_input)
  expected_public_signal_texts = build_public_signal_decimal_texts_in_circuit_order(recipe_definition, expected_public_values)
  if [str(text) for text in proof_and_public_signals.public_signals_as_decimal_strings] != expected_public_signal_texts:
    raise PresentationCannotBeCreated("circuit_outputs_differ_from_the_relation", "the proof's public signals differ from the values computed by the library")

  presentation: Dict[str, Any] = {
    "format": PRESENTATION_FORMAT_TEXT, "recipe": recipe_definition.recipe_name, "list": trusted_root.list_name, "list_root": encode_field_element_as_wire_text(trusted_root.root),
    "marks_list": trusted_marks_root.list_name, "marks_root": encode_field_element_as_wire_text(trusted_marks_root.root), "trusted_issuers": list(trusted_issuers),
    "refuse_at": refuse_at, "scope": scope_text, "challenge": encode_field_element_as_wire_text(challenge_field_element), "ticket": encode_field_element_as_wire_text(ticket),
    "proof": encode_snarkjs_proof_object_as_presentation_proof_text(proof_and_public_signals.proof_in_snarkjs_json_form)}
  return {member_name: presentation[member_name] for member_name in recipe_definition.presentation_member_names}


# -------------------------------------------------------------------------------------------------------------------------------------------- verifier

def select_newest_trusted_marks_root_of_the_presented_marks_list_or_reject(
    presented_marks_list_name: str, presented_marks_root: int, trusted_signed_marks_roots: Any, maximum_root_age_in_seconds: int, expected_marks_tree_depth: int,
    now_unix_seconds: int) -> TrustedSignedMarksRoot:
  """The marks counterpart of select_newest_trusted_root_of_the_presented_list_or_reject: the same window (rule 4), no minimum size (an empty marks list is the normal case)."""
  if not isinstance(trusted_signed_marks_roots, (list, tuple)) or not all(isinstance(item, TrustedSignedMarksRoot) for item in trusted_signed_marks_roots):
    raise PresentationRejectedWithReasonCode("marks_roots_not_verified")
  matching_roots = [item for item in trusted_signed_marks_roots if item.list_name == presented_marks_list_name and item.root == presented_marks_root]
  if not matching_roots:
    raise PresentationRejectedWithReasonCode("marks_root_not_trusted")
  # as in F25: every matching record of the newest issue time is judged, so that the outcome never depends on the order in which the trusted set is held
  newest_issued_at = max(item.issued_at for item in matching_roots)
  newest_matching_roots = [item for item in matching_roots if item.issued_at == newest_issued_at]
  newest_matching_root = min(newest_matching_roots, key=lambda item: (item.mark_count, item.list_version, item.publisher_public_key_hexadecimal))
  if now_unix_seconds - newest_matching_root.issued_at > maximum_root_age_in_seconds:
    raise PresentationRejectedWithReasonCode("marks_root_too_old")
  if newest_matching_root.issued_at - now_unix_seconds > ALLOWED_CLOCK_SKEW_IN_SECONDS:
    raise PresentationRejectedWithReasonCode("marks_root_issued_in_the_future")
  if any(item.tree_depth != expected_marks_tree_depth for item in newest_matching_roots):
    raise PresentationRejectedWithReasonCode("marks_root_depth_mismatch")
  return newest_matching_root


def verify_invisible_reputation_presentation_or_reject(
    recipe_definition: RecipeDefinition, *, presentation: Any, relying_party_origin: Any, period_text: Any, expected_challenge: Any, trusted_issuers: Sequence[str], refuse_at: int,
    marks_list_name: str, trusted_signed_list_roots: Any, trusted_signed_marks_roots: Any, maximum_root_age_in_seconds: int, minimum_list_size: int,
    challenge_registry: Optional[SingleUseChallengeRegistry], now_unix_seconds: Optional[int],
    groth16_verification_engine: Optional[Groth16ProofVerificationEngine]) -> VerifiedInvisibleReputationPresentation:
  """Raises PresentationRejectedWithReasonCode (the first failing check of spec/error_codes.json "verification_order") or returns what the relying party keeps of the visit."""
  require_non_negative_integer_option("minimum_list_size", minimum_list_size, 1)
  require_non_negative_integer_option("maximum_root_age_in_seconds", maximum_root_age_in_seconds, 0)
  now = int(time.time()) if now_unix_seconds is None else require_non_negative_integer_option("now_unix_seconds", now_unix_seconds, 0)
  marks_tree_depth = recipe_definition.marks_tree_depth
  # the policy is the verifier's own: a mistake in it is a mistake of the operator and raises (it is not something a presenter can cause)
  padded_issuer_numbers = convert_trusted_issuer_origins_to_the_padded_issuer_numbers_of_the_circuit(trusted_issuers)
  _require_whole_number_policy_option("refuse_at", refuse_at, 1, compute_the_largest_refuse_at_that_the_circuit_accepts(marks_tree_depth))
  _check_marks_list_name_or_raise(marks_list_name)

  reject_unless_presentation_is_an_object_of_this_recipe_with_exactly_its_members(presentation, recipe_definition)
  presented_marks_list_name = presentation["marks_list"]
  presented_trusted_issuers = presentation["trusted_issuers"]
  presented_refuse_at = presentation["refuse_at"]
  if not (isinstance(presented_marks_list_name, str) and MARKS_LIST_NAME_PATTERN.match(presented_marks_list_name) is not None):
    raise PresentationRejectedWithReasonCode("presentation_field_malformed")
  if not (isinstance(presented_trusted_issuers, list) and len(presented_trusted_issuers) <= NUMBER_OF_TRUSTED_ISSUER_SLOTS_OF_THE_CIRCUIT
          and all(isinstance(item, str) for item in presented_trusted_issuers)):
    raise PresentationRejectedWithReasonCode("presentation_field_malformed")
  if isinstance(presented_refuse_at, bool) or not isinstance(presented_refuse_at, (int, float)) or (isinstance(presented_refuse_at, float) and not presented_refuse_at.is_integer()):
    raise PresentationRejectedWithReasonCode("presentation_field_malformed")
  presented_refuse_at = int(presented_refuse_at)
  presented_list_root = decode_wire_field_element_member_or_reject(presentation, "list_root")
  presented_marks_root = decode_wire_field_element_member_or_reject(presentation, "marks_root")
  presented_challenge = decode_wire_field_element_member_or_reject(presentation, "challenge")
  presented_ticket = decode_wire_field_element_member_or_reject(presentation, "ticket")

  try:
    canonical_origin = canonicalize_origin_text(relying_party_origin)
  except (ValueError, TypeError):
    raise PresentationRejectedWithReasonCode("relying_party_origin_invalid") from None
  try:
    expected_scope_text = build_scope_string_from_origin_and_period_text(canonical_origin, period_text)
  except (ValueError, TypeError):
    raise PresentationRejectedWithReasonCode("reputation_period_invalid") from None
  expected_challenge_field_element = decode_expected_challenge_or_reject(expected_challenge)
  if presentation["scope"] != expected_scope_text:
    raise PresentationRejectedWithReasonCode("scope_mismatch")
  if presented_challenge != expected_challenge_field_element:
    raise PresentationRejectedWithReasonCode("challenge_mismatch")
  if presented_trusted_issuers != list(trusted_issuers):
    raise PresentationRejectedWithReasonCode("trusted_issuers_mismatch")
  if presented_refuse_at != refuse_at:
    raise PresentationRejectedWithReasonCode("refuse_at_mismatch")
  if presented_marks_list_name != marks_list_name:
    raise PresentationRejectedWithReasonCode("marks_list_mismatch")
  trusted_root: TrustedSignedListRoot = select_newest_trusted_root_of_the_presented_list_or_reject(
    presentation["list"], presented_list_root, trusted_signed_list_roots, maximum_root_age_in_seconds, minimum_list_size, recipe_definition.tree_depth, now)
  trusted_marks_root = select_newest_trusted_marks_root_of_the_presented_marks_list_or_reject(
    presented_marks_list_name, presented_marks_root, trusted_signed_marks_roots, maximum_root_age_in_seconds, marks_tree_depth, now)
  proof = decode_proof_text_into_snarkjs_proof_object_or_reject(presentation["proof"])
  public_values: Dict[str, int] = {"list_root": trusted_root.root, "ticket": presented_ticket, "scope": convert_text_to_field_element_by_purpose("scope", expected_scope_text),
                                   "challenge": expected_challenge_field_element, "marks_root": trusted_marks_root.root, "refuse_at": refuse_at}
  for slot_number, issuer_number in enumerate(padded_issuer_numbers):
    public_values[f"trusted_issuer_{slot_number}"] = issuer_number
  reject_unless_groth16_proof_verifies(
    get_default_groth16_verification_engine() if groth16_verification_engine is None else groth16_verification_engine, load_bundled_verification_key(recipe_definition), proof,
    build_public_signal_decimal_texts_in_circuit_order(recipe_definition, public_values))
  challenges = DEFAULT_SINGLE_USE_CHALLENGE_REGISTRY_FOR_THIS_PROCESS if challenge_registry is None else challenge_registry  # `is None`: an empty custom registry is still the caller's
  if not challenges.try_to_record_this_challenge_as_accepted_exactly_once(encode_field_element_as_wire_text(expected_challenge_field_element)):
    raise PresentationRejectedWithReasonCode("challenge_already_used")
  return VerifiedInvisibleReputationPresentation(encode_field_element_as_wire_text(presented_ticket), expected_scope_text, encode_field_element_as_wire_text(expected_challenge_field_element))
