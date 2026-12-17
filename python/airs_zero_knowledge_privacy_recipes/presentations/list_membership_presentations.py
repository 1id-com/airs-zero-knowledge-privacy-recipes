"""The prover and verifier cores that R1 (nickname), R2 (club card) and R3 (one per unit) share: proof of membership of a published list, bound to a challenge and (for R1 and R3)
to a scope. The recipe modules in recipes/ are thin wrappers around these functions (they name the options and the result, as the draft's Section 6.2 shows).

PROVER (agent side). Rule 1: the scope is derived HERE from the origin the agent has authenticated and a period text; nothing in this module accepts a scope from the party that
asks for the proof. Rule 3: a list smaller than `minimum_list_size` is refused. Rule 4: the agent proves against the single signed root record it is given (its newest) and refuses one older
than `maximum_root_age_in_seconds`. The secret never leaves the process except through the proof engine's standard input.
VERIFIER (relying party side): the order of the checks is spec/error_codes.json "verification_order"; the public signals are built from the verifier's own values.
"""
from __future__ import annotations

import time
from typing import Any, Dict, List, Mapping, NamedTuple, Optional, Sequence

from ..core.baby_jubjub_embedded_curve_arithmetic import derive_public_key_point_from_canonical_secret_scalar
from ..core.hash_uses_with_domain_separation_labels import compute_list_entry_from_public_key_point, compute_scoped_nickname
from ..core.protocol_conventions_and_encodings import (build_scope_string_from_origin_and_period_text, convert_text_to_field_element_by_purpose,
                                                       decode_challenge_from_wire_text, encode_field_element_as_wire_text)
from ..core.published_list_files import PublishedList, PublishedListError, parse_published_list_text
from ..core.recipe_definitions_and_circuit_parameter_files import (PRESENTATION_FORMAT_TEXT, RecipeDefinition, load_bundled_verification_key,
                                                                   locate_proving_artifact_paths)
from ..core.single_use_challenge_registry import DEFAULT_SINGLE_USE_CHALLENGE_REGISTRY_FOR_THIS_PROCESS, SingleUseChallengeRegistry
from ..core.signed_root_records import SignedRootRecordError, TrustedSignedListRoot, trust_signed_list_root
from ..proving.proof_engine_interfaces import CircuitArtifactPaths, Groth16ProofGenerationEngine, Groth16ProofVerificationEngine
from .common_presentation_verification_steps import (PresentationRejectedWithReasonCode, build_public_signal_decimal_texts_in_circuit_order,
                                                     decode_expected_challenge_or_reject, decode_proof_text_into_snarkjs_proof_object_or_reject,
                                                     decode_wire_field_element_member_or_reject, derive_expected_scope_text_and_field_element_or_reject,
                                                     encode_snarkjs_proof_object_as_presentation_proof_text,
                                                     reject_unless_groth16_proof_verifies,
                                                     reject_unless_presentation_is_an_object_of_this_recipe_with_exactly_its_members,
                                                     select_newest_trusted_root_of_the_presented_list_or_reject)


class PresentationCannotBeCreated(Exception):
  """The prover refuses to make a presentation. `reason_code` is a short stable word; the message never contains the secret."""

  def __init__(self, reason_code: str, safe_message: str):
    super().__init__(f"{reason_code}: {safe_message}")
    self.reason_code = reason_code
    self.safe_message = safe_message


class VerifiedListMembershipPresentation(NamedTuple):
  """What a successful verification yields: the nickname in wire form (None for R2, which has none)."""
  nickname_wire_text: Optional[str]


_cached_default_verification_engine: Optional[Groth16ProofVerificationEngine] = None
_cached_default_generation_engine: Optional[Groth16ProofGenerationEngine] = None


def get_default_groth16_verification_engine() -> Groth16ProofVerificationEngine:
  global _cached_default_verification_engine
  if _cached_default_verification_engine is None:
    from ..proving.groth16_proof_verifier_in_pure_python_using_py_ecc import PurePythonGroth16ProofVerifierUsingPyEcc
    _cached_default_verification_engine = PurePythonGroth16ProofVerifierUsingPyEcc()
  return _cached_default_verification_engine


def get_default_groth16_generation_engine() -> Groth16ProofGenerationEngine:
  global _cached_default_generation_engine
  if _cached_default_generation_engine is None:
    from ..proving.groth16_prover_through_a_local_node_snarkjs_worker import NodeSnarkjsGroth16ProverWorkerClient
    _cached_default_generation_engine = NodeSnarkjsGroth16ProverWorkerClient()
  return _cached_default_generation_engine


def require_non_negative_integer_option(option_name: str, option_value: Any, minimum_allowed: int) -> int:
  """Options are the application's own configuration: a wrong type is a programming error and raises (it is not a reason to reject a presentation)."""
  if type(option_value) is not int:
    raise TypeError(f"{option_name} must be an integer")
  if option_value < minimum_allowed:
    raise ValueError(f"{option_name} must be at least {minimum_allowed}")
  return option_value


# ----------------------------------------------------------------------------------------------------------------------------------------------- prover

def create_list_membership_presentation(
    recipe_definition: RecipeDefinition, *, secret_scalar: int, published_list_text: str, signed_root_record: Mapping[str, Any],
    trusted_publisher_public_keys_hexadecimal: Sequence[str], relying_party_origin: Optional[str], nickname_period: str, challenge: str,
    minimum_list_size: int, maximum_root_age_in_seconds: int, now_unix_seconds: Optional[int],
    groth16_proof_generation_engine: Optional[Groth16ProofGenerationEngine]) -> Dict[str, Any]:
  has_scope = "scope" in recipe_definition.public_signal_order
  has_nickname = "nickname" in recipe_definition.public_signal_order
  require_non_negative_integer_option("minimum_list_size", minimum_list_size, 1)
  require_non_negative_integer_option("maximum_root_age_in_seconds", maximum_root_age_in_seconds, 0)
  now = int(time.time()) if now_unix_seconds is None else require_non_negative_integer_option("now_unix_seconds", now_unix_seconds, 0)

  scope_text = scope_field_element = None
  if has_scope:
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

  circuit_input: Dict[str, Any] = {
    "challenge": str(challenge_field_element), "secret": str(secret_scalar),
    "sibling_hashes": [str(value) for value in path.sibling_hashes_from_leaf_level_upwards],
    "leaf_index_bits": [str(bit) for bit in path.leaf_index_bits_from_leaf_level_upwards]}
  expected_public_values: Dict[str, int] = {"list_root": trusted_root.root, "challenge": challenge_field_element}
  nickname = None
  if has_scope:
    circuit_input["scope"] = str(scope_field_element)
    expected_public_values["scope"] = scope_field_element
  if has_nickname:
    nickname = compute_scoped_nickname(scope_field_element, secret_scalar)
    expected_public_values["nickname"] = nickname

  wasm_path, zkey_path = locate_proving_artifact_paths(recipe_definition)
  # `is None`, never truthiness: an engine or registry the caller passes in must be used even if its class happens to be falsy (for example one that defines __len__ and is empty)
  engine = get_default_groth16_generation_engine() if groth16_proof_generation_engine is None else groth16_proof_generation_engine
  proof_and_public_signals = engine.generate_groth16_proof_from_circuit_input(CircuitArtifactPaths(wasm_path, zkey_path), circuit_input)
  expected_public_signal_texts = build_public_signal_decimal_texts_in_circuit_order(recipe_definition, expected_public_values)
  if [str(text) for text in proof_and_public_signals.public_signals_as_decimal_strings] != expected_public_signal_texts:
    # The circuit and this library disagree about the relation: a bug or mismatched parameters. Never hand out such a presentation.
    raise PresentationCannotBeCreated("circuit_outputs_differ_from_the_relation", "the proof's public signals differ from the values computed by the library")

  presentation: Dict[str, Any] = {"format": PRESENTATION_FORMAT_TEXT, "recipe": recipe_definition.recipe_name, "list": trusted_root.list_name,
                                  "list_root": encode_field_element_as_wire_text(trusted_root.root)}
  if has_scope:
    presentation["scope"] = scope_text
  presentation["challenge"] = encode_field_element_as_wire_text(challenge_field_element)
  if has_nickname:
    presentation["nickname"] = encode_field_element_as_wire_text(nickname)
  presentation["proof"] = encode_snarkjs_proof_object_as_presentation_proof_text(proof_and_public_signals.proof_in_snarkjs_json_form)
  return {member_name: presentation[member_name] for member_name in recipe_definition.presentation_member_names}


# -------------------------------------------------------------------------------------------------------------------------------------------- verifier

def verify_list_membership_presentation_or_reject(
    recipe_definition: RecipeDefinition, *, presentation: Any, relying_party_origin: Any, nickname_period: Any, expected_challenge: Any,
    trusted_signed_list_roots: Any, maximum_root_age_in_seconds: int, minimum_list_size: int, challenge_registry: Optional[SingleUseChallengeRegistry],
    now_unix_seconds: Optional[int], groth16_verification_engine: Optional[Groth16ProofVerificationEngine]) -> VerifiedListMembershipPresentation:
  """Raises PresentationRejectedWithReasonCode (the first failing check of spec/error_codes.json "verification_order") or returns what the proof established."""
  has_scope = "scope" in recipe_definition.public_signal_order
  has_nickname = "nickname" in recipe_definition.public_signal_order
  require_non_negative_integer_option("minimum_list_size", minimum_list_size, 1)
  require_non_negative_integer_option("maximum_root_age_in_seconds", maximum_root_age_in_seconds, 0)
  now = int(time.time()) if now_unix_seconds is None else require_non_negative_integer_option("now_unix_seconds", now_unix_seconds, 0)

  reject_unless_presentation_is_an_object_of_this_recipe_with_exactly_its_members(presentation, recipe_definition)
  presented_list_root = decode_wire_field_element_member_or_reject(presentation, "list_root")
  presented_challenge = decode_wire_field_element_member_or_reject(presentation, "challenge")
  presented_nickname = decode_wire_field_element_member_or_reject(presentation, "nickname") if has_nickname else None
  expected_scope_text = expected_scope_field_element = None
  if has_scope:
    expected_scope_text, expected_scope_field_element = derive_expected_scope_text_and_field_element_or_reject(relying_party_origin, nickname_period)
  expected_challenge_field_element = decode_expected_challenge_or_reject(expected_challenge)
  if has_scope and presentation["scope"] != expected_scope_text:
    raise PresentationRejectedWithReasonCode("scope_mismatch")
  if presented_challenge != expected_challenge_field_element:
    raise PresentationRejectedWithReasonCode("challenge_mismatch")
  trusted_root: TrustedSignedListRoot = select_newest_trusted_root_of_the_presented_list_or_reject(
    presentation["list"], presented_list_root, trusted_signed_list_roots, maximum_root_age_in_seconds, minimum_list_size, recipe_definition.tree_depth, now)
  proof = decode_proof_text_into_snarkjs_proof_object_or_reject(presentation["proof"])
  public_values: Dict[str, int] = {"list_root": trusted_root.root, "challenge": expected_challenge_field_element}
  if has_scope:
    public_values["scope"] = expected_scope_field_element
  if has_nickname:
    public_values["nickname"] = presented_nickname
  reject_unless_groth16_proof_verifies(
    get_default_groth16_verification_engine() if groth16_verification_engine is None else groth16_verification_engine, load_bundled_verification_key(recipe_definition), proof,
    build_public_signal_decimal_texts_in_circuit_order(recipe_definition, public_values))
  registry = DEFAULT_SINGLE_USE_CHALLENGE_REGISTRY_FOR_THIS_PROCESS if challenge_registry is None else challenge_registry  # `is None`: an empty custom registry is still the caller's registry
  if not registry.try_to_record_this_challenge_as_accepted_exactly_once(encode_field_element_as_wire_text(expected_challenge_field_element)):
    raise PresentationRejectedWithReasonCode("challenge_already_used")
  return VerifiedListMembershipPresentation(encode_field_element_as_wire_text(presented_nickname) if has_nickname else None)
