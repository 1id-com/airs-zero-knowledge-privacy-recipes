"""R5 Break-Glass Seal (EXPERIMENTAL; draft Section 5.5, Appendix B "Break-Glass Seal (R5)").

The agent proves, as in R1, that it is on a published list under a scoped nickname, and adds a BOX in which its canonical identifier is sealed for the Disclosure Agent named by the
relying party's published policy. The relying party and everybody else see only the nickname and a box that they cannot open; a Disclosure Agent that is built to open a box only on a
request that its own rules allow (a court order, a safety rule), and to log every request in a chain, can open it. R5 is EXPERIMENTAL: the box construction is not independently reviewed.

    # the relying party, for each attempt (the key is the one in its OWN published policy; it is never read from the presentation):
    result = verify_sealed_identifier_presentation(presentation=body, relying_party_origin="https://shop.example", nickname_period="2026-12", expected_challenge=challenge,
                                                   disclosure_agent_public_key=POLICY_KEY, trusted_signed_list_roots=roots)
    if not result.is_valid: refuse(result.reason_for_rejection)
    keep(result.nickname, result.box)          # the box goes to the Disclosure Agent only on a request that the agent's rules allow

    # the agent (the list is a sealed-identifier list: its entries were made by the publisher from the commitment and the agent's canonical identifier):
    body = create_sealed_identifier_presentation(secret_scalar=secret, canonical_identifier_text="urn:aid:global:id-...", published_list_text=list_text, signed_root_record=record,
                                                 trusted_publisher_public_keys_hexadecimal=keys, relying_party_origin="https://shop.example", nickname_period="2026-12",
                                                 challenge=challenge, disclosure_agent_public_key=POLICY_KEY)

The two functions are thin wrappers around presentations/sealed_identifier_presentations.py; this file names the options and the result.
"""
from __future__ import annotations

from typing import Any, Dict, NamedTuple, Optional, Sequence, Tuple

from airs_zero_knowledge_privacy_recipes.core.protocol_conventions_and_encodings import DEFAULT_MAXIMUM_ROOT_AGE_IN_SECONDS, DEFAULT_MINIMUM_LIST_SIZE
from airs_zero_knowledge_privacy_recipes.core.recipe_definitions_and_circuit_parameter_files import get_recipe_definition
from airs_zero_knowledge_privacy_recipes.presentations.common_presentation_verification_steps import PresentationRejectedWithReasonCode
from airs_zero_knowledge_privacy_recipes.presentations.list_membership_presentations import PresentationCannotBeCreated as PresentationCannotBeCreated
from airs_zero_knowledge_privacy_recipes.presentations.sealed_identifier_presentations import (create_sealed_identifier_presentation as _create_core,
                                                                                               verify_sealed_identifier_presentation_or_reject)

RECIPE_DEFINITION = get_recipe_definition("sealed-identifier-for-disclosure-agent")


class SealedIdentifierVerificationResult(NamedTuple):
  """is_valid: True only when every check passed (and the challenge has now been spent). reason_for_rejection: a code of spec/error_codes.json when is_valid is False, else None.
  nickname: the wire text of the agent's nickname at this service and period, only when is_valid. box: (R x, R y, c) in wire form, only when is_valid: what the Disclosure Agent opens."""
  is_valid: bool
  reason_for_rejection: Optional[str]
  nickname: Optional[str]
  box: Optional[Tuple[str, str, str]]


def create_sealed_identifier_presentation(
    *, secret_scalar: int, canonical_identifier_text: str, published_list_text: str, signed_root_record: Dict[str, Any], trusted_publisher_public_keys_hexadecimal: Sequence[str],
    relying_party_origin: str, nickname_period: str = "", challenge: str, disclosure_agent_public_key: Tuple[int, int], minimum_list_size: int = DEFAULT_MINIMUM_LIST_SIZE,
    maximum_root_age_in_seconds: int = DEFAULT_MAXIMUM_ROOT_AGE_IN_SECONDS, now_unix_seconds: Optional[int] = None, groth16_proof_generation_engine: Any = None,
    ephemeral_secret_scalar_for_tests_only: Optional[int] = None) -> Dict[str, Any]:
  """Agent side. `relying_party_origin` must be the origin the agent itself has authenticated (rule 1); `challenge` is the wire text the service sent for this attempt;
  `disclosure_agent_public_key` is the (x, y) of the key in the relying party's policy (the verifier compares it with its own copy); `canonical_identifier_text` is the agent's own
  identifier (the one the list publisher bound into the agent's entry). The box randomness is drawn afresh for every presentation; `ephemeral_secret_scalar_for_tests_only` exists for
  tests and must never be given in production. Raises PresentationCannotBeCreated (with a reason_code) rather than produce a presentation that no honest verifier would accept."""
  return _create_core(
    RECIPE_DEFINITION, secret_scalar=secret_scalar, canonical_identifier_text=canonical_identifier_text, published_list_text=published_list_text, signed_root_record=signed_root_record,
    trusted_publisher_public_keys_hexadecimal=trusted_publisher_public_keys_hexadecimal, relying_party_origin=relying_party_origin, nickname_period=nickname_period,
    challenge=challenge, disclosure_agent_public_key=disclosure_agent_public_key, minimum_list_size=minimum_list_size, maximum_root_age_in_seconds=maximum_root_age_in_seconds,
    now_unix_seconds=now_unix_seconds, groth16_proof_generation_engine=groth16_proof_generation_engine, ephemeral_secret_scalar_for_tests_only=ephemeral_secret_scalar_for_tests_only)


def verify_sealed_identifier_presentation(
    *, presentation: Any, relying_party_origin: Any, nickname_period: Any = "", expected_challenge: Any, disclosure_agent_public_key: Tuple[int, int],
    trusted_signed_list_roots: Any, maximum_root_age_in_seconds: int = DEFAULT_MAXIMUM_ROOT_AGE_IN_SECONDS, minimum_list_size: int = DEFAULT_MINIMUM_LIST_SIZE,
    challenge_registry: Any = None, now_unix_seconds: Optional[int] = None, groth16_verification_engine: Any = None) -> SealedIdentifierVerificationResult:
  """Relying party side. `relying_party_origin`, `nickname_period`, `expected_challenge` and `disclosure_agent_public_key` are the service's OWN values (rule 1: nothing the presenter
  says decides them; a box made for another key is `disclosure_agent_key_mismatch`). `trusted_signed_list_roots` are values produced by trust_signed_list_root(s) (rules 4 and 5).
  The first failing check decides the reason (spec/error_codes.json). A `disclosure_agent_public_key` that is not acceptable raises ValueError (your configuration error)."""
  try:
    verified = verify_sealed_identifier_presentation_or_reject(
      RECIPE_DEFINITION, presentation=presentation, relying_party_origin=relying_party_origin, nickname_period=nickname_period, expected_challenge=expected_challenge,
      disclosure_agent_public_key_of_this_verifiers_policy=disclosure_agent_public_key, trusted_signed_list_roots=trusted_signed_list_roots,
      maximum_root_age_in_seconds=maximum_root_age_in_seconds, minimum_list_size=minimum_list_size, challenge_registry=challenge_registry, now_unix_seconds=now_unix_seconds,
      groth16_verification_engine=groth16_verification_engine)
  except PresentationRejectedWithReasonCode as rejection:
    return SealedIdentifierVerificationResult(False, rejection.reason_code, None, None)
  return SealedIdentifierVerificationResult(True, None, verified.nickname_wire_text, verified.box_wire_texts)
