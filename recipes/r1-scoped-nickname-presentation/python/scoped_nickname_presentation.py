"""R1 Scoped Nickname Presentation (draft Section 5.1, Appendix B "Scoped Nickname (R1)").

The agent proves, without revealing which entry is its own, that its secret belongs to one entry of a published list, and shows a nickname that only this service (and period) can
compute: nickname = H(label_scoped_nickname, scope, secret). The same agent gets the same nickname from the same service in the same period and an unrelated one elsewhere.

    result = verify_scoped_nickname_presentation(presentation=body, relying_party_origin="https://shop.example", nickname_period="2026-12",
                                                 expected_challenge=challenge_sent_to_this_agent, trusted_signed_list_roots=roots)
    if not result.is_valid: refuse(result.reason_for_rejection)
    remember_agent_by_nickname(result.nickname)

The two functions are thin wrappers around presentations/list_membership_presentations.py (shared with R2 and R3); this file names the options and the result.
"""
from __future__ import annotations

from typing import Any, Dict, NamedTuple, Optional, Sequence

from airs_zero_knowledge_privacy_recipes.core.protocol_conventions_and_encodings import DEFAULT_MAXIMUM_ROOT_AGE_IN_SECONDS, DEFAULT_MINIMUM_LIST_SIZE
from airs_zero_knowledge_privacy_recipes.core.recipe_definitions_and_circuit_parameter_files import get_recipe_definition
from airs_zero_knowledge_privacy_recipes.presentations.common_presentation_verification_steps import PresentationRejectedWithReasonCode
from airs_zero_knowledge_privacy_recipes.presentations.list_membership_presentations import (PresentationCannotBeCreated,
                                                                                            create_list_membership_presentation,
                                                                                            verify_list_membership_presentation_or_reject)

RECIPE_DEFINITION = get_recipe_definition("scoped-nickname-presentation")


class ScopedNicknameVerificationResult(NamedTuple):
  """is_valid: True only when every check passed (and the challenge has now been spent). reason_for_rejection: a code of spec/error_codes.json when is_valid is False, else None.
  nickname: the wire text of the agent's nickname at this service and period, only when is_valid (never from a rejected presentation)."""
  is_valid: bool
  reason_for_rejection: Optional[str]
  nickname: Optional[str]


def create_scoped_nickname_presentation(
    *, secret_scalar: int, published_list_text: str, signed_root_record: Dict[str, Any], trusted_publisher_public_keys_hexadecimal: Sequence[str],
    relying_party_origin: str, nickname_period: str = "", challenge: str, minimum_list_size: int = DEFAULT_MINIMUM_LIST_SIZE,
    maximum_root_age_in_seconds: int = DEFAULT_MAXIMUM_ROOT_AGE_IN_SECONDS, now_unix_seconds: Optional[int] = None,
    groth16_proof_generation_engine: Any = None) -> Dict[str, Any]:
  """Agent side. `relying_party_origin` must be the origin the agent itself has authenticated (rule 1); `challenge` is the wire text the service sent for this attempt.
  Raises PresentationCannotBeCreated (with a reason_code) rather than produce a presentation that no honest verifier would accept."""
  return create_list_membership_presentation(
    RECIPE_DEFINITION, secret_scalar=secret_scalar, published_list_text=published_list_text, signed_root_record=signed_root_record,
    trusted_publisher_public_keys_hexadecimal=trusted_publisher_public_keys_hexadecimal, relying_party_origin=relying_party_origin, nickname_period=nickname_period,
    challenge=challenge, minimum_list_size=minimum_list_size, maximum_root_age_in_seconds=maximum_root_age_in_seconds, now_unix_seconds=now_unix_seconds,
    groth16_proof_generation_engine=groth16_proof_generation_engine)


def verify_scoped_nickname_presentation(
    *, presentation: Any, relying_party_origin: Any, nickname_period: Any = "", expected_challenge: Any, trusted_signed_list_roots: Any,
    maximum_root_age_in_seconds: int = DEFAULT_MAXIMUM_ROOT_AGE_IN_SECONDS, minimum_list_size: int = DEFAULT_MINIMUM_LIST_SIZE, challenge_registry: Any = None,
    now_unix_seconds: Optional[int] = None, groth16_verification_engine: Any = None) -> ScopedNicknameVerificationResult:
  """Relying party side. `relying_party_origin` and `nickname_period` are the service's OWN values (rule 1: a scope is never taken from the presentation or the presenter).
  `trusted_signed_list_roots` are values produced by trust_signed_list_root(s) (rule 4 and 5). The first failing check decides the reason (spec/error_codes.json)."""
  try:
    verified = verify_list_membership_presentation_or_reject(
      RECIPE_DEFINITION, presentation=presentation, relying_party_origin=relying_party_origin, nickname_period=nickname_period, expected_challenge=expected_challenge,
      trusted_signed_list_roots=trusted_signed_list_roots, maximum_root_age_in_seconds=maximum_root_age_in_seconds, minimum_list_size=minimum_list_size,
      challenge_registry=challenge_registry, now_unix_seconds=now_unix_seconds, groth16_verification_engine=groth16_verification_engine)
  except PresentationRejectedWithReasonCode as rejection:
    return ScopedNicknameVerificationResult(False, rejection.reason_code, None)
  return ScopedNicknameVerificationResult(True, None, verified.nickname_wire_text)
