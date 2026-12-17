"""Level B ("hardware key") for R1: the prover and verifier cores of the two recipes `scoped-nickname-with-p256-hardware-key-presentation` and
`scoped-nickname-with-rsa-2048-hardware-key-presentation` (draft Section 3.1 and Appendix B, "The hardware key (Level B), for any recipe built on a secret"; EXPERIMENTAL).

What is added to R1: the list entry is bound to a hardware key (leaf = H(hardware_entry, entry, H(pk))), and the proof also shows a signature BY THAT KEY on the verifier's challenge, so a
copy of the agent's secret on another machine cannot make a presentation. The agent does not hold the private key: a SIGNER is passed in (a function from the 32-octet digest of the signed
message to the device's signature octets), so that a TPM, a YubiKey or a platform authenticator can be the signer. See core/hardware_key_arithmetic_for_level_b.py for the signed message,
the digest and the signature forms.

PROVER (agent side). Same rules as presentations/list_membership_presentations.py (scope derived here from the authenticated origin, minimum list size, one signed root that is not too old),
and in addition, in this order: every cheap refusal first (so that the device is not asked for a PIN or a touch for a presentation that cannot be made), then the signer is called ONCE, then
the signature is checked here, BEFORE any proof is started, against the enrolled key (`hardware_signature_does_not_verify`). The key that is passed must be the one the list entry was made
from: no entry of the list made from this secret and this key means `hardware_key_does_not_match_the_entry` (this is also what "two valid but mismatched keys" gives).
VERIFIER (relying party side): the same order of checks as R1 (spec/error_codes.json "verification_order"); the public signals are built from the verifier's own values, and the six digest
limbs from the verifier's OWN challenge (the presentation's `challenge` is compared with it first, exactly as in R1).
"""
from __future__ import annotations

import time
from typing import Any, Callable, Dict, Mapping, NamedTuple, Optional, Sequence

from ..core.baby_jubjub_embedded_curve_arithmetic import derive_public_key_point_from_canonical_secret_scalar
from ..core.hardware_key_arithmetic_for_level_b import (BITS_PER_P256_COORDINATE_LIMB, BITS_PER_RSA_LIMB, HardwareKeyRefused,
                                                        HardwarePublicKeyForLevelB, NAME_OF_THE_P256_HARDWARE_KEY_TYPE, NAME_OF_THE_RSA_2048_HARDWARE_KEY_TYPE,
                                                        NUMBER_OF_CHALLENGE_DIGEST_LIMBS, NUMBER_OF_P256_COORDINATE_LIMBS, NUMBER_OF_RSA_LIMBS,
                                                        compute_the_hardware_bound_list_leaf, compute_the_hardware_key_hash_of_a_key, compute_the_level_b_challenge_digest_octets,
                                                        compute_the_six_challenge_digest_limbs, read_an_ecdsa_p256_signature_from_octets_or_refuse,
                                                        read_an_rsa_2048_signature_from_octets_or_refuse, split_integer_into_little_endian_limbs,
                                                        verify_a_hardware_signature_over_the_challenge_digest)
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
                                                     encode_snarkjs_proof_object_as_presentation_proof_text, reject_unless_groth16_proof_verifies,
                                                     reject_unless_presentation_is_an_object_of_this_recipe_with_exactly_its_members,
                                                     select_newest_trusted_root_of_the_presented_list_or_reject)
from .list_membership_presentations import (PresentationCannotBeCreated, get_default_groth16_verification_engine, require_non_negative_integer_option)

# The engine that makes Level B proofs: a witness of the P-256 circuit takes about three minutes and the proof about one more, and snarkjs needs a large Node heap for its 1.26 GB proving key
# (measured: DECISIONS F50). A caller with another machine passes its own engine.
SECONDS_THAT_THE_DEFAULT_LEVEL_B_PROOF_ENGINE_WAITS_FOR_ONE_PROOF = 3600.0
NODE_HEAP_MEGABYTES_OF_THE_DEFAULT_LEVEL_B_PROOF_ENGINE = 12000

_cached_default_level_b_generation_engine: Optional[Groth16ProofGenerationEngine] = None


def get_default_groth16_generation_engine_for_level_b() -> Groth16ProofGenerationEngine:
  global _cached_default_level_b_generation_engine
  if _cached_default_level_b_generation_engine is None:
    from ..proving.groth16_prover_through_a_local_node_snarkjs_worker import NodeSnarkjsGroth16ProverWorkerClient
    _cached_default_level_b_generation_engine = NodeSnarkjsGroth16ProverWorkerClient(
      timeout_seconds=SECONDS_THAT_THE_DEFAULT_LEVEL_B_PROOF_ENGINE_WAITS_FOR_ONE_PROOF, maximum_node_heap_megabytes=NODE_HEAP_MEGABYTES_OF_THE_DEFAULT_LEVEL_B_PROOF_ENGINE)
  return _cached_default_level_b_generation_engine


class VerifiedHardwareKeyPresentation(NamedTuple):
  """What a successful verification yields: the nickname in wire form."""
  nickname_wire_text: str


NAMES_OF_THE_CHALLENGE_DIGEST_LIMB_SIGNALS = tuple(f"challenge_digest_limb_{limb_position}" for limb_position in range(NUMBER_OF_CHALLENGE_DIGEST_LIMBS))


def read_the_hardware_key_type_name_of_a_level_b_recipe(recipe_definition: RecipeDefinition) -> str:
  if recipe_definition.level_b_hardware_key_type not in (NAME_OF_THE_P256_HARDWARE_KEY_TYPE, NAME_OF_THE_RSA_2048_HARDWARE_KEY_TYPE):
    raise ValueError(f"the recipe {recipe_definition.recipe_name!r} is not a Level B hardware key recipe")
  return recipe_definition.level_b_hardware_key_type


def build_the_hardware_key_part_of_the_circuit_input(
    hardware_public_key: HardwarePublicKeyForLevelB, signature_octets: Any) -> Dict[str, Any]:
  """The private circuit input members that carry the key and the signature, in the shape of the circuit (see circuits/level_b). Raises HardwareKeyRefused for a malformed signature."""
  if hardware_public_key.key_type_name == NAME_OF_THE_P256_HARDWARE_KEY_TYPE:
    signature_r, signature_s = read_an_ecdsa_p256_signature_from_octets_or_refuse(signature_octets)
    return {
      "hardware_public_key_limbs": [
        [str(limb) for limb in split_integer_into_little_endian_limbs(coordinate, BITS_PER_P256_COORDINATE_LIMB, NUMBER_OF_P256_COORDINATE_LIMBS)]
        for coordinate in (hardware_public_key.p256_public_point_x, hardware_public_key.p256_public_point_y)],
      "signature_r_limbs": [str(limb) for limb in split_integer_into_little_endian_limbs(signature_r, BITS_PER_P256_COORDINATE_LIMB, NUMBER_OF_P256_COORDINATE_LIMBS)],
      "signature_s_limbs": [str(limb) for limb in split_integer_into_little_endian_limbs(signature_s, BITS_PER_P256_COORDINATE_LIMB, NUMBER_OF_P256_COORDINATE_LIMBS)]}
  signature_integer = read_an_rsa_2048_signature_from_octets_or_refuse(signature_octets)
  return {
    "hardware_public_key_modulus_limbs": [str(limb) for limb in split_integer_into_little_endian_limbs(hardware_public_key.rsa_modulus, BITS_PER_RSA_LIMB, NUMBER_OF_RSA_LIMBS)],
    "signature_limbs": [str(limb) for limb in split_integer_into_little_endian_limbs(signature_integer, BITS_PER_RSA_LIMB, NUMBER_OF_RSA_LIMBS)]}


# ----------------------------------------------------------------------------------------------------------------------------------------------- prover

def create_hardware_key_presentation(
    recipe_definition: RecipeDefinition, *, secret_scalar: int, hardware_public_key: HardwarePublicKeyForLevelB, hardware_signer: Callable[[bytes], Any],
    published_list_text: str, signed_root_record: Mapping[str, Any], trusted_publisher_public_keys_hexadecimal: Sequence[str], relying_party_origin: Optional[str],
    nickname_period: str, challenge: str, minimum_list_size: int, maximum_root_age_in_seconds: int, now_unix_seconds: Optional[int],
    groth16_proof_generation_engine: Optional[Groth16ProofGenerationEngine]) -> Dict[str, Any]:
  key_type_name = read_the_hardware_key_type_name_of_a_level_b_recipe(recipe_definition)
  require_non_negative_integer_option("minimum_list_size", minimum_list_size, 1)
  require_non_negative_integer_option("maximum_root_age_in_seconds", maximum_root_age_in_seconds, 0)
  now = int(time.time()) if now_unix_seconds is None else require_non_negative_integer_option("now_unix_seconds", now_unix_seconds, 0)
  if not callable(hardware_signer):
    raise TypeError("hardware_signer must be a function from the 32-octet digest to the signature octets")
  if not isinstance(hardware_public_key, HardwarePublicKeyForLevelB):
    raise PresentationCannotBeCreated("hardware_key_malformed", "the hardware public key is not a HardwarePublicKeyForLevelB (read it from a JSON Web Key with read_a_hardware_public_key_from_a_json_web_key_or_refuse)")
  if hardware_public_key.key_type_name != key_type_name:
    raise PresentationCannotBeCreated("hardware_key_wrong_type", "the hardware key is not of the key type of this recipe")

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
  hardware_bound_leaf = compute_the_hardware_bound_list_leaf(entry, compute_the_hardware_key_hash_of_a_key(hardware_public_key))
  position = published_list.position_of_entry_or_none(hardware_bound_leaf)
  if position is None:
    raise PresentationCannotBeCreated("hardware_key_does_not_match_the_entry", "the list has no entry made from this secret and this hardware key")
  path = tree.authentication_path_for_leaf_index(position)

  # Every refusal that needs no device is behind us: now (and only now) the device is asked, once.
  challenge_digest_octets = compute_the_level_b_challenge_digest_octets(challenge_field_element)
  try:
    signature_octets = hardware_signer(challenge_digest_octets)
  except Exception as problem:  # the signer is the application's or the device's code; its message could name a PIN prompt or a path, so only the class name is kept
    raise PresentationCannotBeCreated("hardware_signer_failed", f"the hardware signer raised {type(problem).__name__}") from None
  if isinstance(signature_octets, (bytearray, memoryview)):
    signature_octets = bytes(signature_octets)  # some device libraries return a mutable buffer; the arithmetic module reads `bytes` only (JavaScript accepts any Uint8Array)
  # First the signature is READ (a form that this key type cannot have is hardware_signature_malformed), then it is VERIFIED here, before any proof is started.
  try:
    hardware_key_part_of_the_circuit_input = build_the_hardware_key_part_of_the_circuit_input(hardware_public_key, signature_octets)
  except HardwareKeyRefused:
    raise PresentationCannotBeCreated("hardware_signature_malformed", "the signature that the hardware signer returned is not in the form of this key type") from None
  if not verify_a_hardware_signature_over_the_challenge_digest(hardware_public_key, challenge_digest_octets, signature_octets):
    raise PresentationCannotBeCreated("hardware_signature_does_not_verify", "the signature that the hardware signer returned is not a valid signature by the enrolled key on this challenge")

  digest_limbs = compute_the_six_challenge_digest_limbs(challenge_field_element)
  circuit_input: Dict[str, Any] = {
    "scope": str(scope_field_element), "challenge_digest_limbs": [str(limb) for limb in digest_limbs], "secret": str(secret_scalar),
    "sibling_hashes": [str(value) for value in path.sibling_hashes_from_leaf_level_upwards],
    "leaf_index_bits": [str(bit) for bit in path.leaf_index_bits_from_leaf_level_upwards]}
  circuit_input.update(hardware_key_part_of_the_circuit_input)
  nickname = compute_scoped_nickname(scope_field_element, secret_scalar)
  expected_public_values: Dict[str, int] = {"list_root": trusted_root.root, "nickname": nickname, "scope": scope_field_element}
  for limb_position, limb in enumerate(digest_limbs):
    expected_public_values[NAMES_OF_THE_CHALLENGE_DIGEST_LIMB_SIGNALS[limb_position]] = limb

  wasm_path, zkey_path = locate_proving_artifact_paths(recipe_definition)
  # `is None`, never truthiness: an engine the caller passes in must be used even if its class happens to be falsy
  engine = get_default_groth16_generation_engine_for_level_b() if groth16_proof_generation_engine is None else groth16_proof_generation_engine
  proof_and_public_signals = engine.generate_groth16_proof_from_circuit_input(CircuitArtifactPaths(wasm_path, zkey_path), circuit_input)
  expected_public_signal_texts = build_public_signal_decimal_texts_in_circuit_order(recipe_definition, expected_public_values)
  if [str(text) for text in proof_and_public_signals.public_signals_as_decimal_strings] != expected_public_signal_texts:
    # The circuit and this library disagree about the relation: a bug or mismatched parameters. Never hand out such a presentation.
    raise PresentationCannotBeCreated("circuit_outputs_differ_from_the_relation", "the proof's public signals differ from the values computed by the library")

  presentation: Dict[str, Any] = {
    "format": PRESENTATION_FORMAT_TEXT, "recipe": recipe_definition.recipe_name, "list": trusted_root.list_name, "list_root": encode_field_element_as_wire_text(trusted_root.root),
    "scope": scope_text, "challenge": encode_field_element_as_wire_text(challenge_field_element), "nickname": encode_field_element_as_wire_text(nickname),
    "proof": encode_snarkjs_proof_object_as_presentation_proof_text(proof_and_public_signals.proof_in_snarkjs_json_form)}
  return {member_name: presentation[member_name] for member_name in recipe_definition.presentation_member_names}


# -------------------------------------------------------------------------------------------------------------------------------------------- verifier

def verify_hardware_key_presentation_or_reject(
    recipe_definition: RecipeDefinition, *, presentation: Any, relying_party_origin: Any, nickname_period: Any, expected_challenge: Any,
    trusted_signed_list_roots: Any, maximum_root_age_in_seconds: int, minimum_list_size: int, challenge_registry: Optional[SingleUseChallengeRegistry],
    now_unix_seconds: Optional[int], groth16_verification_engine: Optional[Groth16ProofVerificationEngine]) -> VerifiedHardwareKeyPresentation:
  """Raises PresentationRejectedWithReasonCode (the first failing check of spec/error_codes.json "verification_order") or returns what the proof established."""
  read_the_hardware_key_type_name_of_a_level_b_recipe(recipe_definition)
  require_non_negative_integer_option("minimum_list_size", minimum_list_size, 1)
  require_non_negative_integer_option("maximum_root_age_in_seconds", maximum_root_age_in_seconds, 0)
  now = int(time.time()) if now_unix_seconds is None else require_non_negative_integer_option("now_unix_seconds", now_unix_seconds, 0)

  reject_unless_presentation_is_an_object_of_this_recipe_with_exactly_its_members(presentation, recipe_definition)
  presented_list_root = decode_wire_field_element_member_or_reject(presentation, "list_root")
  presented_challenge = decode_wire_field_element_member_or_reject(presentation, "challenge")
  presented_nickname = decode_wire_field_element_member_or_reject(presentation, "nickname")
  expected_scope_text, expected_scope_field_element = derive_expected_scope_text_and_field_element_or_reject(relying_party_origin, nickname_period)
  expected_challenge_field_element = decode_expected_challenge_or_reject(expected_challenge)
  if presentation["scope"] != expected_scope_text:
    raise PresentationRejectedWithReasonCode("scope_mismatch")
  if presented_challenge != expected_challenge_field_element:
    raise PresentationRejectedWithReasonCode("challenge_mismatch")
  trusted_root: TrustedSignedListRoot = select_newest_trusted_root_of_the_presented_list_or_reject(
    presentation["list"], presented_list_root, trusted_signed_list_roots, maximum_root_age_in_seconds, minimum_list_size, recipe_definition.tree_depth, now)
  proof = decode_proof_text_into_snarkjs_proof_object_or_reject(presentation["proof"])
  public_values: Dict[str, int] = {"list_root": trusted_root.root, "nickname": presented_nickname, "scope": expected_scope_field_element}
  # The digest limbs come from the verifier's OWN challenge: a proof for the digest of any other challenge fails the check below (proof_invalid).
  for limb_position, limb in enumerate(compute_the_six_challenge_digest_limbs(expected_challenge_field_element)):
    public_values[NAMES_OF_THE_CHALLENGE_DIGEST_LIMB_SIGNALS[limb_position]] = limb
  reject_unless_groth16_proof_verifies(
    get_default_groth16_verification_engine() if groth16_verification_engine is None else groth16_verification_engine, load_bundled_verification_key(recipe_definition), proof,
    build_public_signal_decimal_texts_in_circuit_order(recipe_definition, public_values))
  registry = DEFAULT_SINGLE_USE_CHALLENGE_REGISTRY_FOR_THIS_PROCESS if challenge_registry is None else challenge_registry  # `is None`: an empty custom registry is still the caller's registry
  if not registry.try_to_record_this_challenge_as_accepted_exactly_once(encode_field_element_as_wire_text(expected_challenge_field_element)):
    raise PresentationRejectedWithReasonCode("challenge_already_used")
  return VerifiedHardwareKeyPresentation(encode_field_element_as_wire_text(presented_nickname))
