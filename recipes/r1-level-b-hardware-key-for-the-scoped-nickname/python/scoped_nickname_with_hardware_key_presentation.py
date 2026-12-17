"""R1 Scoped Nickname Presentation with a hardware key (Level B; draft Section 3.1 and Appendix B, "The hardware key (Level B), for any recipe built on a secret"). EXPERIMENTAL.

The same presentation as R1 (a nickname that only this service and period can compute, shown without revealing which list entry is the agent's), and in addition the agent proves that
the entry on the list is bound to a HARDWARE KEY and that this key has just signed the service's challenge. A copy of the agent's secret on another machine cannot make a presentation:
it has no way to make the device sign. Two key types: `p256` (a TPM, a YubiKey, a platform authenticator or any P-256 signer) and `rsa_2048` (devices and smart cards with RSA-2048).

    # agent side: the signer is the application's or the device's function from the 32-octet digest to the signature octets
    presentation = create_scoped_nickname_with_hardware_key_presentation(
      hardware_key_type_name="p256", secret_scalar=secret, hardware_public_key=public_key, hardware_signer=device_signs_this_digest, published_list_text=list_text,
      signed_root_record=newest_signed_root, trusted_publisher_public_keys_hexadecimal=[publisher_key], relying_party_origin="https://shop.example", challenge=challenge)
    # relying party side
    result = verify_scoped_nickname_with_hardware_key_presentation(
      hardware_key_type_name="p256", presentation=body, relying_party_origin="https://shop.example", nickname_period="2026-12", expected_challenge=challenge_sent_to_this_agent,
      trusted_signed_list_roots=roots)
    if not result.is_valid: refuse(result.reason_for_rejection)

The signer, the signed message and the signature forms are described in core/hardware_key_arithmetic_for_level_b.py. The two functions are thin wrappers around
presentations/hardware_key_presentations.py; this file names the options and the result. The proof needs the Level B development parameters (`make parameters`): the P-256 proving key is
1.26 GB, and in the step 3 prototype (DECISIONS F50) its witness took 162 s and its proof 69 s with 4.9 GB of memory; an RSA-2048 proof took about twelve seconds.
"""
from __future__ import annotations

from typing import Any, Callable, Dict, NamedTuple, Optional, Sequence

from airs_zero_knowledge_privacy_recipes.core.hardware_key_arithmetic_for_level_b import HardwarePublicKeyForLevelB, NAME_OF_THE_P256_HARDWARE_KEY_TYPE, NAME_OF_THE_RSA_2048_HARDWARE_KEY_TYPE
from airs_zero_knowledge_privacy_recipes.core.protocol_conventions_and_encodings import DEFAULT_MAXIMUM_ROOT_AGE_IN_SECONDS, DEFAULT_MINIMUM_LIST_SIZE
from airs_zero_knowledge_privacy_recipes.core.recipe_definitions_and_circuit_parameter_files import RecipeDefinition, get_recipe_definition
from airs_zero_knowledge_privacy_recipes.presentations.common_presentation_verification_steps import PresentationRejectedWithReasonCode
from airs_zero_knowledge_privacy_recipes.presentations.hardware_key_presentations import create_hardware_key_presentation, verify_hardware_key_presentation_or_reject
from airs_zero_knowledge_privacy_recipes.presentations.list_membership_presentations import PresentationCannotBeCreated

RECIPE_DEFINITIONS_BY_HARDWARE_KEY_TYPE_NAME: Dict[str, RecipeDefinition] = {
  NAME_OF_THE_P256_HARDWARE_KEY_TYPE: get_recipe_definition("scoped-nickname-with-p256-hardware-key-presentation"),
  NAME_OF_THE_RSA_2048_HARDWARE_KEY_TYPE: get_recipe_definition("scoped-nickname-with-rsa-2048-hardware-key-presentation"),
}


def read_the_recipe_definition_of_a_hardware_key_type_name(hardware_key_type_name: str) -> RecipeDefinition:
  # An unknown name is the application's own configuration error, not something a presentation can cause: it raises instead of rejecting.
  if hardware_key_type_name not in RECIPE_DEFINITIONS_BY_HARDWARE_KEY_TYPE_NAME:
    raise ValueError(f"hardware_key_type_name must be one of {sorted(RECIPE_DEFINITIONS_BY_HARDWARE_KEY_TYPE_NAME)}")
  return RECIPE_DEFINITIONS_BY_HARDWARE_KEY_TYPE_NAME[hardware_key_type_name]


class ScopedNicknameWithHardwareKeyVerificationResult(NamedTuple):
  """is_valid: True only when every check passed (and the challenge has now been spent). reason_for_rejection: a code of spec/error_codes.json when is_valid is False, else None.
  nickname: the wire text of the agent's nickname at this service and period, only when is_valid (never from a rejected presentation)."""
  is_valid: bool
  reason_for_rejection: Optional[str]
  nickname: Optional[str]


def create_scoped_nickname_with_hardware_key_presentation(
    *, hardware_key_type_name: str, secret_scalar: int, hardware_public_key: HardwarePublicKeyForLevelB, hardware_signer: Callable[[bytes], Any], published_list_text: str,
    signed_root_record: Dict[str, Any], trusted_publisher_public_keys_hexadecimal: Sequence[str], relying_party_origin: str, nickname_period: str = "", challenge: str,
    minimum_list_size: int = DEFAULT_MINIMUM_LIST_SIZE, maximum_root_age_in_seconds: int = DEFAULT_MAXIMUM_ROOT_AGE_IN_SECONDS, now_unix_seconds: Optional[int] = None,
    groth16_proof_generation_engine: Any = None) -> Dict[str, Any]:
  """Agent side. `relying_party_origin` must be the origin the agent itself has authenticated (rule 1); `challenge` is the wire text the service sent for this attempt.
  `hardware_signer(digest_octets)` is called once, after every refusal that needs no device, and returns the signature octets (P-256: 64 octets r||s or a DER signature; RSA-2048:
  256 octets, PKCS#1 v1.5 over the SHA-256 digest). Raises PresentationCannotBeCreated (with a reason_code) rather than produce a presentation that no honest verifier would accept."""
  return create_hardware_key_presentation(
    read_the_recipe_definition_of_a_hardware_key_type_name(hardware_key_type_name), secret_scalar=secret_scalar, hardware_public_key=hardware_public_key,
    hardware_signer=hardware_signer, published_list_text=published_list_text, signed_root_record=signed_root_record,
    trusted_publisher_public_keys_hexadecimal=trusted_publisher_public_keys_hexadecimal, relying_party_origin=relying_party_origin, nickname_period=nickname_period,
    challenge=challenge, minimum_list_size=minimum_list_size, maximum_root_age_in_seconds=maximum_root_age_in_seconds, now_unix_seconds=now_unix_seconds,
    groth16_proof_generation_engine=groth16_proof_generation_engine)


def verify_scoped_nickname_with_hardware_key_presentation(
    *, hardware_key_type_name: str, presentation: Any, relying_party_origin: Any, nickname_period: Any = "", expected_challenge: Any, trusted_signed_list_roots: Any,
    maximum_root_age_in_seconds: int = DEFAULT_MAXIMUM_ROOT_AGE_IN_SECONDS, minimum_list_size: int = DEFAULT_MINIMUM_LIST_SIZE, challenge_registry: Any = None,
    now_unix_seconds: Optional[int] = None, groth16_verification_engine: Any = None) -> ScopedNicknameWithHardwareKeyVerificationResult:
  """Relying party side. `hardware_key_type_name` is the key type of the lists that this service accepts (a presentation of the other recipe is rejected). `relying_party_origin` and
  `nickname_period` are the service's OWN values (rule 1: a scope is never taken from the presentation or the presenter). `trusted_signed_list_roots` are values produced by
  trust_signed_list_root(s) (rules 4 and 5). The first failing check decides the reason (spec/error_codes.json)."""
  try:
    verified = verify_hardware_key_presentation_or_reject(
      read_the_recipe_definition_of_a_hardware_key_type_name(hardware_key_type_name), presentation=presentation, relying_party_origin=relying_party_origin,
      nickname_period=nickname_period, expected_challenge=expected_challenge, trusted_signed_list_roots=trusted_signed_list_roots,
      maximum_root_age_in_seconds=maximum_root_age_in_seconds, minimum_list_size=minimum_list_size, challenge_registry=challenge_registry, now_unix_seconds=now_unix_seconds,
      groth16_verification_engine=groth16_verification_engine)
  except PresentationRejectedWithReasonCode as rejection:
    return ScopedNicknameWithHardwareKeyVerificationResult(False, rejection.reason_code, None)
  return ScopedNicknameWithHardwareKeyVerificationResult(True, None, verified.nickname_wire_text)


__all__ = ["PresentationCannotBeCreated", "RECIPE_DEFINITIONS_BY_HARDWARE_KEY_TYPE_NAME", "ScopedNicknameWithHardwareKeyVerificationResult",
           "create_scoped_nickname_with_hardware_key_presentation", "verify_scoped_nickname_with_hardware_key_presentation"]
