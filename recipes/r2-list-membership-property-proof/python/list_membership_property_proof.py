"""R2 List Membership Property Proof (draft Section 5.2, Appendix B "List Membership (R2)").

The agent proves that its secret belongs to one entry of a published list, and nothing else: there is NO nickname and NO scope in this recipe, so two services cannot even link a
visitor by a nickname. A fresh challenge binds the proof to this one attempt. Use it for "show your club card" gates, where the service only needs to know "on the list".

The two functions are thin wrappers around presentations/list_membership_presentations.py (shared with R1 and R3); this file names the options and the result.
"""
from __future__ import annotations

from typing import Any, Dict, NamedTuple, Optional, Sequence

from airs_zero_knowledge_privacy_recipes.core.protocol_conventions_and_encodings import DEFAULT_MAXIMUM_ROOT_AGE_IN_SECONDS, DEFAULT_MINIMUM_LIST_SIZE
from airs_zero_knowledge_privacy_recipes.core.recipe_definitions_and_circuit_parameter_files import get_recipe_definition
from airs_zero_knowledge_privacy_recipes.presentations.common_presentation_verification_steps import PresentationRejectedWithReasonCode
from airs_zero_knowledge_privacy_recipes.presentations.list_membership_presentations import (PresentationCannotBeCreated,
                                                                                            create_list_membership_presentation,
                                                                                            verify_list_membership_presentation_or_reject)

RECIPE_DEFINITION = get_recipe_definition("list-membership-property-proof")


class ListMembershipVerificationResult(NamedTuple):
  """is_valid: True only when every check passed (and the challenge has now been spent). reason_for_rejection: a code of spec/error_codes.json when is_valid is False, else None."""
  is_valid: bool
  reason_for_rejection: Optional[str]


def create_list_membership_property_presentation(
    *, secret_scalar: int, published_list_text: str, signed_root_record: Dict[str, Any], trusted_publisher_public_keys_hexadecimal: Sequence[str],
    challenge: str, minimum_list_size: int = DEFAULT_MINIMUM_LIST_SIZE, maximum_root_age_in_seconds: int = DEFAULT_MAXIMUM_ROOT_AGE_IN_SECONDS,
    now_unix_seconds: Optional[int] = None, groth16_proof_generation_engine: Any = None) -> Dict[str, Any]:
  """Agent side. Raises PresentationCannotBeCreated (with a reason_code) rather than produce a presentation that no honest verifier would accept."""
  return create_list_membership_presentation(
    RECIPE_DEFINITION, secret_scalar=secret_scalar, published_list_text=published_list_text, signed_root_record=signed_root_record,
    trusted_publisher_public_keys_hexadecimal=trusted_publisher_public_keys_hexadecimal, relying_party_origin=None, nickname_period="", challenge=challenge,
    minimum_list_size=minimum_list_size, maximum_root_age_in_seconds=maximum_root_age_in_seconds, now_unix_seconds=now_unix_seconds,
    groth16_proof_generation_engine=groth16_proof_generation_engine)


def verify_list_membership_property_presentation(
    *, presentation: Any, expected_challenge: Any, trusted_signed_list_roots: Any, maximum_root_age_in_seconds: int = DEFAULT_MAXIMUM_ROOT_AGE_IN_SECONDS,
    minimum_list_size: int = DEFAULT_MINIMUM_LIST_SIZE, challenge_registry: Any = None, now_unix_seconds: Optional[int] = None,
    groth16_verification_engine: Any = None) -> ListMembershipVerificationResult:
  """Relying party side. The first failing check decides the reason (spec/error_codes.json)."""
  try:
    verify_list_membership_presentation_or_reject(
      RECIPE_DEFINITION, presentation=presentation, relying_party_origin=None, nickname_period="", expected_challenge=expected_challenge,
      trusted_signed_list_roots=trusted_signed_list_roots, maximum_root_age_in_seconds=maximum_root_age_in_seconds, minimum_list_size=minimum_list_size,
      challenge_registry=challenge_registry, now_unix_seconds=now_unix_seconds, groth16_verification_engine=groth16_verification_engine)
  except PresentationRejectedWithReasonCode as rejection:
    return ListMembershipVerificationResult(False, rejection.reason_code)
  return ListMembershipVerificationResult(True, None)
