"""R8 Invisible Reputation: a refusal list that the refused cannot be traced through (draft Section 5.8, Appendix A and B).

Relying parties (the issuers) leave signed MARKS against the tickets of visits that went wrong; a Mark Publisher publishes them without any agent identifier. An agent that wants to be
served proves, without showing which marks are its own, that the marks which ARE its own and come from an issuer the service trusts add up to LESS than the weight at which the service
refuses. Nothing else is shown: not the marks, not the total, not which issuers marked the agent. The service decides its own policy (its trusted issuers and its refusal weight) and the
agent cannot change it.

    # the relying party, for each visit (the draft's step 4: shop B):
    challenge = generate_fresh_challenge_wire_text()                       # sent to the agent
    result = verify_invisible_reputation_presentation(
        presentation=body, relying_party_origin="https://shop-b.example", period_text="2026-12", expected_challenge=challenge,
        trusted_issuers=["https://shop-a.example", "https://shop-c.example"], refuse_at=3, marks_list_name="https://registrar.example/marks/bad",
        trusted_signed_list_roots=list_roots, trusted_signed_marks_roots=marks_roots)
    if not result.is_valid: refuse(result.reason_for_rejection)
    keep(result.ticket, result.scope, result.challenge)                    # all that is needed to mark this visit later (rule 6: and nothing else)

    # the agent:
    body = create_invisible_reputation_presentation(
        secret_scalar=secret, published_list_text=list_text, signed_root_record=record, trusted_publisher_public_keys_hexadecimal=keys,
        published_marks_list_text=marks_text, signed_marks_root_record=marks_record, trusted_mark_publisher_public_keys_hexadecimal=mark_keys,
        relying_party_origin="https://shop-b.example", period_text="2026-12", challenge=challenge,
        trusted_issuers=["https://shop-a.example", "https://shop-c.example"], refuse_at=3)

`mark_capacity` (16 or 64) selects the circuit: the marks list of a Mark Publisher holds at most that many marks (16 by default). When the agent's own marks reach `refuse_at` it is
told so (`PresentationCannotBeCreated`, reason_code `agent_marks_reach_the_refusal_weight`), because no proof of that policy exists; the marks that are its own are found with
`find_the_marks_of_a_list_that_are_owned_by_the_holder_of_this_secret`. The two functions are thin wrappers around presentations/invisible_reputation_presentations.py; this file names
the options and the result.
"""
from __future__ import annotations

from typing import Any, Dict, NamedTuple, Optional, Sequence

from airs_zero_knowledge_privacy_recipes.core.protocol_conventions_and_encodings import DEFAULT_MAXIMUM_ROOT_AGE_IN_SECONDS, DEFAULT_MINIMUM_LIST_SIZE
from airs_zero_knowledge_privacy_recipes.core.recipe_definitions_and_circuit_parameter_files import RecipeDefinition, get_recipe_definition
from airs_zero_knowledge_privacy_recipes.presentations.common_presentation_verification_steps import PresentationRejectedWithReasonCode
from airs_zero_knowledge_privacy_recipes.presentations.invisible_reputation_presentations import (create_invisible_reputation_presentation as _create_core,
                                                                                                  verify_invisible_reputation_presentation_or_reject)
from airs_zero_knowledge_privacy_recipes.presentations.list_membership_presentations import PresentationCannotBeCreated as PresentationCannotBeCreated

_RECIPE_DEFINITIONS_BY_MARK_CAPACITY: Dict[int, RecipeDefinition] = {
  16: get_recipe_definition("invisible-reputation-16-marks"),
  64: get_recipe_definition("invisible-reputation-64-marks")}
DEFAULT_MARK_CAPACITY = 16


class InvisibleReputationVerificationResult(NamedTuple):
  """is_valid: True only when every check passed and the challenge has been spent.
  reason_for_rejection: a code of spec/error_codes.json when is_valid is False, else None.
  ticket, scope, challenge: in wire form (the scope as its text), only when is_valid: what the relying party keeps of this visit so that it can leave a mark against it later."""
  is_valid: bool
  reason_for_rejection: Optional[str]
  ticket: Optional[str]
  scope: Optional[str]
  challenge: Optional[str]


def _recipe_definition_of_this_mark_capacity(mark_capacity: int) -> RecipeDefinition:
  if isinstance(mark_capacity, bool) or not isinstance(mark_capacity, int) or mark_capacity not in _RECIPE_DEFINITIONS_BY_MARK_CAPACITY:
    raise ValueError("mark_capacity must be one of " + ", ".join(str(capacity) for capacity in sorted(_RECIPE_DEFINITIONS_BY_MARK_CAPACITY)))
  return _RECIPE_DEFINITIONS_BY_MARK_CAPACITY[mark_capacity]


def create_invisible_reputation_presentation(
    *, secret_scalar: int, published_list_text: str, signed_root_record: Dict[str, Any], trusted_publisher_public_keys_hexadecimal: Sequence[str], published_marks_list_text: str,
    signed_marks_root_record: Dict[str, Any], trusted_mark_publisher_public_keys_hexadecimal: Sequence[str], relying_party_origin: str, period_text: str = "", challenge: str,
    trusted_issuers: Sequence[str], refuse_at: int, mark_capacity: int = DEFAULT_MARK_CAPACITY, minimum_list_size: int = DEFAULT_MINIMUM_LIST_SIZE,
    maximum_root_age_in_seconds: int = DEFAULT_MAXIMUM_ROOT_AGE_IN_SECONDS, now_unix_seconds: Optional[int] = None, groth16_proof_generation_engine: Any = None) -> Dict[str, Any]:
  """Agent side. `relying_party_origin` must be the origin the agent itself has authenticated (rule 1); `challenge` is the wire text the service sent for this visit; `trusted_issuers`
  (at most 8 canonical origins) and `refuse_at` are the service's policy (it publishes them, and checks that the presentation repeats them). Raises PresentationCannotBeCreated (with a
  reason_code) rather than produce a presentation that no honest verifier would accept."""
  return _create_core(
    _recipe_definition_of_this_mark_capacity(mark_capacity), secret_scalar=secret_scalar, published_list_text=published_list_text, signed_root_record=signed_root_record,
    trusted_publisher_public_keys_hexadecimal=trusted_publisher_public_keys_hexadecimal, published_marks_list_text=published_marks_list_text,
    signed_marks_root_record=signed_marks_root_record, trusted_mark_publisher_public_keys_hexadecimal=trusted_mark_publisher_public_keys_hexadecimal,
    relying_party_origin=relying_party_origin, period_text=period_text, challenge=challenge, trusted_issuers=trusted_issuers, refuse_at=refuse_at,
    minimum_list_size=minimum_list_size, maximum_root_age_in_seconds=maximum_root_age_in_seconds, now_unix_seconds=now_unix_seconds,
    groth16_proof_generation_engine=groth16_proof_generation_engine)


def verify_invisible_reputation_presentation(
    *, presentation: Any, relying_party_origin: Any, period_text: Any = "", expected_challenge: Any, trusted_issuers: Sequence[str], refuse_at: int, marks_list_name: str,
    trusted_signed_list_roots: Any, trusted_signed_marks_roots: Any, mark_capacity: int = DEFAULT_MARK_CAPACITY, maximum_root_age_in_seconds: int = DEFAULT_MAXIMUM_ROOT_AGE_IN_SECONDS,
    minimum_list_size: int = DEFAULT_MINIMUM_LIST_SIZE, challenge_registry: Any = None, now_unix_seconds: Optional[int] = None,
    groth16_verification_engine: Any = None) -> InvisibleReputationVerificationResult:
  """Relying party side. `relying_party_origin`, `period_text`, `expected_challenge`, `trusted_issuers`, `refuse_at` and `marks_list_name` are the service's OWN values (rule 1: nothing the
  presenter says decides them). `trusted_signed_list_roots` come from trust_signed_list_root(s) and `trusted_signed_marks_roots` from trust_signed_marks_root(s) (rules 4 and 5). The first
  failing check decides the reason (spec/error_codes.json). On success the challenge is spent (single use) and the ticket, scope and challenge of the visit are returned."""
  try:
    verified = verify_invisible_reputation_presentation_or_reject(
      _recipe_definition_of_this_mark_capacity(mark_capacity), presentation=presentation, relying_party_origin=relying_party_origin, period_text=period_text,
      expected_challenge=expected_challenge, trusted_issuers=trusted_issuers, refuse_at=refuse_at, marks_list_name=marks_list_name, trusted_signed_list_roots=trusted_signed_list_roots,
      trusted_signed_marks_roots=trusted_signed_marks_roots, maximum_root_age_in_seconds=maximum_root_age_in_seconds, minimum_list_size=minimum_list_size,
      challenge_registry=challenge_registry, now_unix_seconds=now_unix_seconds, groth16_verification_engine=groth16_verification_engine)
  except PresentationRejectedWithReasonCode as rejection:
    return InvisibleReputationVerificationResult(False, rejection.reason_code, None, None, None)
  return InvisibleReputationVerificationResult(True, None, verified.ticket_wire_text, verified.scope_text, verified.challenge_wire_text)
