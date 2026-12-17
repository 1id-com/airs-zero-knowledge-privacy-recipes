"""The prover and verifier core of R5 "Break-Glass Seal" (EXPERIMENTAL; draft Section 5.5 and Appendix B): the agent proves, as in R1, that it is on a published list under a nickname
that only this service can compute, and adds a box in which its canonical identifier is sealed for the Disclosure Agent that the verifier's own policy names. Nobody else, the
verifier included, learns the identifier from a presentation; the box is opened only by the Disclosure Agent, on a request that its own rules allow and that it logs.

PROVER (agent side). The rules of list_membership_presentations.py hold (the scope is derived here, a small list is refused, only a trusted fresh signed root is used), and: the Disclosure
Agent key is the one the agent is GIVEN as the relying party's policy (rule 1: the verifier compares it with its own); a key the circuit cannot judge (a point outside the prime-order
subgroup) is refused here, before the proof; the ephemeral secret r is drawn here from the operating system's randomness for every presentation (never reused).
VERIFIER (relying party side): the order of the checks is spec/error_codes.json "verification_order" (after challenge_mismatch comes disclosure_agent_key_mismatch); the public signals are
built from the verifier's OWN values: its scope, its challenge, its root, and its Disclosure Agent key. The box and the nickname are outputs of the proof and come from the presentation.
"""
from __future__ import annotations

import secrets
import time
from typing import Any, Dict, List, Mapping, NamedTuple, Optional, Sequence, Tuple

from ..core.baby_jubjub_embedded_curve_arithmetic import derive_public_key_point_from_canonical_secret_scalar
from ..core.bn254_field_and_baby_jubjub_constants import BABY_JUBJUB_PRIME_SUBGROUP_ORDER_L
from ..core.hash_uses_with_domain_separation_labels import (compute_list_entry_from_public_key_point, compute_scoped_nickname,
                                                            compute_sealed_list_entry_from_enrollment_commitment_and_identifier_number)
from ..core.protocol_conventions_and_encodings import (build_scope_string_from_origin_and_period_text, convert_text_to_field_element_by_purpose, decode_challenge_from_wire_text,
                                                       decode_field_element_from_wire_text, encode_field_element_as_wire_text)
from ..core.published_list_files import PublishedList, PublishedListError, parse_published_list_text
from ..core.recipe_definitions_and_circuit_parameter_files import PRESENTATION_FORMAT_TEXT, RecipeDefinition, load_bundled_verification_key, locate_proving_artifact_paths
from ..core.sealed_identifiers_and_boxes_for_the_disclosure_agent import (compute_the_box_that_seals_an_identifier_number_to_the_disclosure_agent_key,
                                                                          convert_box_to_wire_texts, convert_canonical_identifier_text_to_identifier_number,
                                                                          raise_unless_disclosure_agent_public_key_is_acceptable_for_sealing)
from ..core.signed_root_records import SignedRootRecordError, TrustedSignedListRoot, trust_signed_list_root
from ..core.single_use_challenge_registry import DEFAULT_SINGLE_USE_CHALLENGE_REGISTRY_FOR_THIS_PROCESS, SingleUseChallengeRegistry
from ..proving.proof_engine_interfaces import CircuitArtifactPaths, Groth16ProofGenerationEngine, Groth16ProofVerificationEngine
from .common_presentation_verification_steps import (PresentationRejectedWithReasonCode, build_public_signal_decimal_texts_in_circuit_order, decode_expected_challenge_or_reject,
                                                     decode_proof_text_into_snarkjs_proof_object_or_reject, decode_wire_field_element_member_or_reject,
                                                     derive_expected_scope_text_and_field_element_or_reject, encode_snarkjs_proof_object_as_presentation_proof_text,
                                                     reject_unless_groth16_proof_verifies, reject_unless_presentation_is_an_object_of_this_recipe_with_exactly_its_members,
                                                     select_newest_trusted_root_of_the_presented_list_or_reject)
from .list_membership_presentations import (PresentationCannotBeCreated, get_default_groth16_generation_engine, get_default_groth16_verification_engine,
                                            require_non_negative_integer_option)


class VerifiedSealedIdentifierPresentation(NamedTuple):
  """What a successful verification yields: the nickname in wire form, and the box in wire form (R x, R y, c) that the relying party keeps with its record of this interaction
  and can hand to the Disclosure Agent on a request that the agent's own rules allow."""
  nickname_wire_text: str
  box_wire_texts: Tuple[str, str, str]


# ----------------------------------------------------------------------------------------------------------------------------------------------- prover

def create_sealed_identifier_presentation(
    recipe_definition: RecipeDefinition, *, secret_scalar: int, canonical_identifier_text: str, published_list_text: str, signed_root_record: Mapping[str, Any],
    trusted_publisher_public_keys_hexadecimal: Sequence[str], relying_party_origin: Optional[str], nickname_period: str, challenge: str,
    disclosure_agent_public_key: Tuple[int, int], minimum_list_size: int, maximum_root_age_in_seconds: int, now_unix_seconds: Optional[int],
    groth16_proof_generation_engine: Optional[Groth16ProofGenerationEngine], ephemeral_secret_scalar_for_tests_only: Optional[int] = None) -> Dict[str, Any]:
  require_non_negative_integer_option("minimum_list_size", minimum_list_size, 1)
  require_non_negative_integer_option("maximum_root_age_in_seconds", maximum_root_age_in_seconds, 0)
  now = int(time.time()) if now_unix_seconds is None else require_non_negative_integer_option("now_unix_seconds", now_unix_seconds, 0)

  try:
    scope_text = build_scope_string_from_origin_and_period_text(relying_party_origin, nickname_period)
    scope_field_element = convert_text_to_field_element_by_purpose("scope", scope_text)
  except (ValueError, TypeError):
    raise PresentationCannotBeCreated("scope_inputs_invalid", "the relying party origin or the period text does not satisfy the scope rules") from None
  try:
    challenge_field_element = decode_challenge_from_wire_text(challenge)
  except (ValueError, TypeError):
    raise PresentationCannotBeCreated("challenge_invalid", "the challenge is not a canonical nonzero field element in wire form") from None
  try:
    disclosure_agent_public_key = tuple(disclosure_agent_public_key)
    raise_unless_disclosure_agent_public_key_is_acceptable_for_sealing(disclosure_agent_public_key)  # type: ignore[arg-type]
  except (ValueError, TypeError):
    raise PresentationCannotBeCreated("disclosure_agent_key_not_acceptable",
                                      "the Disclosure Agent key is not a point of the prime-order subgroup of the curve (or has x = 0): nothing can be sealed to it") from None
  try:
    identifier_number = convert_canonical_identifier_text_to_identifier_number(canonical_identifier_text)
  except (ValueError, TypeError):
    raise PresentationCannotBeCreated("identifier_not_canonical", "the identifier is not a canonical AIRS identifier (a handle cannot be sealed)") from None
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
    enrollment_commitment = compute_list_entry_from_public_key_point(derive_public_key_point_from_canonical_secret_scalar(secret_scalar))
  except (ValueError, TypeError):
    raise PresentationCannotBeCreated("secret_not_canonical", "the secret is not an integer from 1 to l - 1") from None
  sealed_entry = compute_sealed_list_entry_from_enrollment_commitment_and_identifier_number(enrollment_commitment, identifier_number)
  position = published_list.position_of_entry_or_none(sealed_entry)
  if position is None:
    raise PresentationCannotBeCreated("entry_not_on_the_list", "this secret's sealed entry (for this identifier) is not on the list")
  path = tree.authentication_path_for_leaf_index(position)

  if ephemeral_secret_scalar_for_tests_only is None:
    ephemeral_secret_scalar = secrets.randbelow(BABY_JUBJUB_PRIME_SUBGROUP_ORDER_L - 1) + 1  # 1 <= r <= l - 1, fresh for every presentation
  else:
    ephemeral_secret_scalar = ephemeral_secret_scalar_for_tests_only
  try:
    box = compute_the_box_that_seals_an_identifier_number_to_the_disclosure_agent_key(identifier_number, disclosure_agent_public_key, ephemeral_secret_scalar)  # type: ignore[arg-type]
  except (ValueError, TypeError):
    raise PresentationCannotBeCreated("ephemeral_secret_not_canonical", "the ephemeral secret is not an integer from 1 to l - 1") from None
  nickname = compute_scoped_nickname(scope_field_element, secret_scalar)

  circuit_input: Dict[str, Any] = {
    "scope": str(scope_field_element), "challenge": str(challenge_field_element),
    "disclosure_agent_public_key_x": str(disclosure_agent_public_key[0]), "disclosure_agent_public_key_y": str(disclosure_agent_public_key[1]),
    "secret": str(secret_scalar), "identifier_as_field_element": str(identifier_number), "ephemeral_secret": str(ephemeral_secret_scalar),
    "sibling_hashes": [str(value) for value in path.sibling_hashes_from_leaf_level_upwards],
    "leaf_index_bits": [str(bit) for bit in path.leaf_index_bits_from_leaf_level_upwards]}
  expected_public_values: Dict[str, int] = {
    "list_root": trusted_root.root, "nickname": nickname, "box_ephemeral_public_key_x": box.ephemeral_public_key[0], "box_ephemeral_public_key_y": box.ephemeral_public_key[1],
    "box_masked_identifier": box.masked_identifier_number, "scope": scope_field_element, "challenge": challenge_field_element,
    "disclosure_agent_public_key_x": disclosure_agent_public_key[0], "disclosure_agent_public_key_y": disclosure_agent_public_key[1]}

  wasm_path, zkey_path = locate_proving_artifact_paths(recipe_definition)
  # `is None`, never truthiness: an engine the caller passes in must be used even if its class happens to be falsy
  engine = get_default_groth16_generation_engine() if groth16_proof_generation_engine is None else groth16_proof_generation_engine
  proof_and_public_signals = engine.generate_groth16_proof_from_circuit_input(CircuitArtifactPaths(wasm_path, zkey_path), circuit_input)
  expected_public_signal_texts = build_public_signal_decimal_texts_in_circuit_order(recipe_definition, expected_public_values)
  if [str(text) for text in proof_and_public_signals.public_signals_as_decimal_strings] != expected_public_signal_texts:
    # The circuit and this library disagree about the relation (the box, the nickname or the root): a bug or mismatched parameters. Never hand out such a presentation.
    raise PresentationCannotBeCreated("circuit_outputs_differ_from_the_relation", "the proof's public signals differ from the values computed by the library")

  presentation: Dict[str, Any] = {
    "format": PRESENTATION_FORMAT_TEXT, "recipe": recipe_definition.recipe_name, "list": trusted_root.list_name, "list_root": encode_field_element_as_wire_text(trusted_root.root),
    "scope": scope_text, "challenge": encode_field_element_as_wire_text(challenge_field_element), "nickname": encode_field_element_as_wire_text(nickname),
    "disclosure_agent_public_key": [encode_field_element_as_wire_text(disclosure_agent_public_key[0]), encode_field_element_as_wire_text(disclosure_agent_public_key[1])],
    "box": list(convert_box_to_wire_texts(box)),
    "proof": encode_snarkjs_proof_object_as_presentation_proof_text(proof_and_public_signals.proof_in_snarkjs_json_form)}
  return {member_name: presentation[member_name] for member_name in recipe_definition.presentation_member_names}


# -------------------------------------------------------------------------------------------------------------------------------------------- verifier

def decode_wire_field_element_array_member_or_reject(presentation: Mapping[str, Any], member_name: str, expected_number_of_elements: int) -> List[int]:
  member_value = presentation[member_name]
  if not (isinstance(member_value, list) and len(member_value) == expected_number_of_elements):
    raise PresentationRejectedWithReasonCode("presentation_field_malformed")
  try:
    return [decode_field_element_from_wire_text(element, member_name) for element in member_value]
  except (ValueError, TypeError):
    raise PresentationRejectedWithReasonCode("presentation_field_malformed") from None


def verify_sealed_identifier_presentation_or_reject(
    recipe_definition: RecipeDefinition, *, presentation: Any, relying_party_origin: Any, nickname_period: Any, expected_challenge: Any,
    disclosure_agent_public_key_of_this_verifiers_policy: Tuple[int, int], trusted_signed_list_roots: Any, maximum_root_age_in_seconds: int, minimum_list_size: int,
    challenge_registry: Optional[SingleUseChallengeRegistry], now_unix_seconds: Optional[int],
    groth16_verification_engine: Optional[Groth16ProofVerificationEngine]) -> VerifiedSealedIdentifierPresentation:
  """Raises PresentationRejectedWithReasonCode (the first failing check of spec/error_codes.json "verification_order") or returns what the proof established. A policy key that is
  not acceptable (raise_unless_disclosure_agent_public_key_is_acceptable_for_sealing) is the verifier's own configuration error and raises ValueError, never a rejection."""
  require_non_negative_integer_option("minimum_list_size", minimum_list_size, 1)
  require_non_negative_integer_option("maximum_root_age_in_seconds", maximum_root_age_in_seconds, 0)
  now = int(time.time()) if now_unix_seconds is None else require_non_negative_integer_option("now_unix_seconds", now_unix_seconds, 0)
  policy_key = tuple(disclosure_agent_public_key_of_this_verifiers_policy)
  raise_unless_disclosure_agent_public_key_is_acceptable_for_sealing(policy_key)  # type: ignore[arg-type]

  reject_unless_presentation_is_an_object_of_this_recipe_with_exactly_its_members(presentation, recipe_definition)
  presented_list_root = decode_wire_field_element_member_or_reject(presentation, "list_root")
  presented_challenge = decode_wire_field_element_member_or_reject(presentation, "challenge")
  presented_nickname = decode_wire_field_element_member_or_reject(presentation, "nickname")
  presented_disclosure_agent_public_key = decode_wire_field_element_array_member_or_reject(presentation, "disclosure_agent_public_key", 2)
  presented_box = decode_wire_field_element_array_member_or_reject(presentation, "box", 3)

  expected_scope_text, expected_scope_field_element = derive_expected_scope_text_and_field_element_or_reject(relying_party_origin, nickname_period)
  expected_challenge_field_element = decode_expected_challenge_or_reject(expected_challenge)
  if presentation["scope"] != expected_scope_text:
    raise PresentationRejectedWithReasonCode("scope_mismatch")
  if presented_challenge != expected_challenge_field_element:
    raise PresentationRejectedWithReasonCode("challenge_mismatch")
  if tuple(presented_disclosure_agent_public_key) != policy_key:
    raise PresentationRejectedWithReasonCode("disclosure_agent_key_mismatch")
  trusted_root: TrustedSignedListRoot = select_newest_trusted_root_of_the_presented_list_or_reject(
    presentation["list"], presented_list_root, trusted_signed_list_roots, maximum_root_age_in_seconds, minimum_list_size, recipe_definition.tree_depth, now)
  proof = decode_proof_text_into_snarkjs_proof_object_or_reject(presentation["proof"])
  public_values: Dict[str, int] = {
    "list_root": trusted_root.root, "nickname": presented_nickname, "box_ephemeral_public_key_x": presented_box[0], "box_ephemeral_public_key_y": presented_box[1],
    "box_masked_identifier": presented_box[2], "scope": expected_scope_field_element, "challenge": expected_challenge_field_element,
    "disclosure_agent_public_key_x": policy_key[0], "disclosure_agent_public_key_y": policy_key[1]}
  reject_unless_groth16_proof_verifies(
    get_default_groth16_verification_engine() if groth16_verification_engine is None else groth16_verification_engine, load_bundled_verification_key(recipe_definition), proof,
    build_public_signal_decimal_texts_in_circuit_order(recipe_definition, public_values))
  registry = DEFAULT_SINGLE_USE_CHALLENGE_REGISTRY_FOR_THIS_PROCESS if challenge_registry is None else challenge_registry  # `is None`: an empty custom registry is still the caller's
  if not registry.try_to_record_this_challenge_as_accepted_exactly_once(encode_field_element_as_wire_text(expected_challenge_field_element)):
    raise PresentationRejectedWithReasonCode("challenge_already_used")
  # The box is re-encoded from the decoded numbers (the same canonical texts that the proof was verified against), never passed through as received.
  return VerifiedSealedIdentifierPresentation(encode_field_element_as_wire_text(presented_nickname), (encode_field_element_as_wire_text(presented_box[0]),
                                              encode_field_element_as_wire_text(presented_box[1]), encode_field_element_as_wire_text(presented_box[2])))
