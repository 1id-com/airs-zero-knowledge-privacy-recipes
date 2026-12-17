"""R3 One Participation Per Hardware Unit (draft Section 5.3).

R3 is R1 with a campaign in the scope slot: every list entry belongs to one hardware unit (one per canonical identifier, enforced by the list publisher), so the nickname
H(label_scoped_nickname, scope, secret) is the same for every attempt by that unit in that campaign. The relying party records each accepted nickname EXACTLY ONCE: a second
presentation by the same unit (even with a fresh challenge and a fresh proof) shows the same nickname and is refused. Two different campaigns give unrelated nicknames.

R3 uses R1's circuit and parameters unchanged. The two functions are thin wrappers around presentations/list_membership_presentations.py; this file adds the registry.
"""
from __future__ import annotations

import abc
import threading
from typing import Any, Dict, NamedTuple, Optional, Sequence, Set, Tuple

from airs_zero_knowledge_privacy_recipes.core.protocol_conventions_and_encodings import (DEFAULT_MAXIMUM_ROOT_AGE_IN_SECONDS, DEFAULT_MINIMUM_LIST_SIZE,
                                                                                         build_scope_string_from_origin_and_period_text)
from airs_zero_knowledge_privacy_recipes.core.recipe_definitions_and_circuit_parameter_files import get_recipe_definition
from airs_zero_knowledge_privacy_recipes.presentations.common_presentation_verification_steps import PresentationRejectedWithReasonCode
from airs_zero_knowledge_privacy_recipes.presentations.list_membership_presentations import (PresentationCannotBeCreated,
                                                                                            create_list_membership_presentation,
                                                                                            verify_list_membership_presentation_or_reject)

RECIPE_DEFINITION = get_recipe_definition("one-participation-per-hardware-unit")


class ParticipationRegistry(abc.ABC):
  """Where a relying party remembers which nicknames have already taken part in a campaign. An implementation backed by a database must make the check and the
  recording ONE atomic step (for example a unique index): two simultaneous presentations by the same unit must not both be accepted."""

  @abc.abstractmethod
  def try_to_record_this_participation_exactly_once(self, scope_text: str, nickname_wire_text: str) -> bool:
    """True if this (campaign scope, nickname) was NOT recorded before and is now recorded; False if it was recorded before."""


class ParticipationRegistryHeldInProcessMemory(ParticipationRegistry):
  """For tests, demonstrations and single-process services. Forgets everything when the process ends."""

  def __init__(self) -> None:
    self._lock = threading.Lock()
    self._recorded_participations: Set[Tuple[str, str]] = set()

  def try_to_record_this_participation_exactly_once(self, scope_text: str, nickname_wire_text: str) -> bool:
    with self._lock:
      key = (scope_text, nickname_wire_text)
      if key in self._recorded_participations:
        return False
      self._recorded_participations.add(key)
      return True

  def number_of_participations_currently_recorded(self) -> int:
    with self._lock:
      return len(self._recorded_participations)


DEFAULT_PARTICIPATION_REGISTRY_FOR_THIS_PROCESS = ParticipationRegistryHeldInProcessMemory()


class OneParticipationVerificationResult(NamedTuple):
  """is_valid: True only when every check passed, the challenge has been spent and this unit's participation has been recorded (for the first time).
  reason_for_rejection: a code of spec/error_codes.json when is_valid is False (`participation_already_recorded` for a second participation), else None."""
  is_valid: bool
  reason_for_rejection: Optional[str]
  nickname: Optional[str]


def create_one_participation_presentation(
    *, secret_scalar: int, published_list_text: str, signed_root_record: Dict[str, Any], trusted_publisher_public_keys_hexadecimal: Sequence[str],
    relying_party_origin: str, campaign_identifier: str, challenge: str, minimum_list_size: int = DEFAULT_MINIMUM_LIST_SIZE,
    maximum_root_age_in_seconds: int = DEFAULT_MAXIMUM_ROOT_AGE_IN_SECONDS, now_unix_seconds: Optional[int] = None,
    groth16_proof_generation_engine: Any = None) -> Dict[str, Any]:
  """Agent side. The campaign identifier takes the place of R1's period text (it must not contain | or control characters)."""
  return create_list_membership_presentation(
    RECIPE_DEFINITION, secret_scalar=secret_scalar, published_list_text=published_list_text, signed_root_record=signed_root_record,
    trusted_publisher_public_keys_hexadecimal=trusted_publisher_public_keys_hexadecimal, relying_party_origin=relying_party_origin, nickname_period=campaign_identifier,
    challenge=challenge, minimum_list_size=minimum_list_size, maximum_root_age_in_seconds=maximum_root_age_in_seconds, now_unix_seconds=now_unix_seconds,
    groth16_proof_generation_engine=groth16_proof_generation_engine)


def verify_one_participation_presentation(
    *, presentation: Any, relying_party_origin: Any, campaign_identifier: Any, expected_challenge: Any, trusted_signed_list_roots: Any,
    maximum_root_age_in_seconds: int = DEFAULT_MAXIMUM_ROOT_AGE_IN_SECONDS, minimum_list_size: int = DEFAULT_MINIMUM_LIST_SIZE, challenge_registry: Any = None,
    participation_registry: Optional[ParticipationRegistry] = None, now_unix_seconds: Optional[int] = None,
    groth16_verification_engine: Any = None) -> OneParticipationVerificationResult:
  """Relying party side. On success the unit's participation in this campaign is recorded: a second presentation by the same unit is refused with
  `participation_already_recorded`."""
  try:
    verified = verify_list_membership_presentation_or_reject(
      RECIPE_DEFINITION, presentation=presentation, relying_party_origin=relying_party_origin, nickname_period=campaign_identifier, expected_challenge=expected_challenge,
      trusted_signed_list_roots=trusted_signed_list_roots, maximum_root_age_in_seconds=maximum_root_age_in_seconds, minimum_list_size=minimum_list_size,
      challenge_registry=challenge_registry, now_unix_seconds=now_unix_seconds, groth16_verification_engine=groth16_verification_engine)
  except PresentationRejectedWithReasonCode as rejection:
    return OneParticipationVerificationResult(False, rejection.reason_code, None)
  registry = DEFAULT_PARTICIPATION_REGISTRY_FOR_THIS_PROCESS if participation_registry is None else participation_registry  # `is None`: an empty custom registry is still the caller's registry
  scope_text = build_scope_string_from_origin_and_period_text(relying_party_origin, campaign_identifier)  # valid: the verification above derived the same scope
  if not registry.try_to_record_this_participation_exactly_once(scope_text, verified.nickname_wire_text):
    return OneParticipationVerificationResult(False, "participation_already_recorded", None)
  return OneParticipationVerificationResult(True, None, verified.nickname_wire_text)
