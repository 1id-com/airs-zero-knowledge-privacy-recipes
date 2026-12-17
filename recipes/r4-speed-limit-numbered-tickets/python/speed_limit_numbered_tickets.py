"""R4 Speed Limit: numbered tickets with a self-revealing tripwire (draft Section 5.4, Appendix B "Speed Limit (R4)").

A relying party gives each agent on a list a fixed number of uses (`ticket_limit_per_period`) for each period, for example 100 requests a day, without learning which agent on the list is
using them. The agent proves, with one ticket of its book of numbered tickets (numbers 0 to limit - 1), that it is on the list and that this ticket belongs to its book; the ticket value is
the same every time the same numbered ticket is used, and unrelated for another service or another period. Using a ticket twice is worse than useless: each use also gives the
relying party one point of a line that only the agent knows the key of, and a second point of the same ticket reveals the agent's key for this service and period. From then on every ticket
of that agent for that period is refused (`speed_limit_agent_banned_for_this_period`) by every relying party that has the key, and nobody else is affected.

    # the relying party, for each request:
    challenge = generate_fresh_challenge_wire_text()                       # sent to the agent
    result = verify_speed_limit_presentation(presentation=body, relying_party_origin="https://api.example", period_text="2026-12-15", request_text="GET /search",
                                             expected_challenge=challenge, ticket_limit_per_period=100, trusted_signed_list_roots=roots,
                                             seen_ticket_registry=registry)
    if not result.is_valid: refuse(result.reason_for_rejection)

    # the agent:
    body = create_speed_limit_presentation(secret_scalar=secret, published_list_text=list_text, signed_root_record=record, trusted_publisher_public_keys_hexadecimal=keys,
                                           relying_party_origin="https://api.example", period_text="2026-12-15", request_text="GET /search", challenge=challenge,
                                           ticket_limit_per_period=100, ticket_book=book)

The agent keeps a durable `ticket_book` (SpeedLimitTicketBookStoredInSqliteDatabase): a place is reserved before the proof is made and is used with one request only; a failed attempt has
used its place up, and only an exact repeat of the same request (same challenge, so the same line point) may take the same place again with `ticket_place_of_an_earlier_attempt_to_repeat_exactly`.
The two functions are thin wrappers around presentations/speed_limit_presentations.py; this file names the options and the result.
"""
from __future__ import annotations

from typing import Any, Dict, NamedTuple, Optional, Sequence

from airs_zero_knowledge_privacy_recipes.agent.speed_limit_ticket_books_that_reserve_each_place_before_proving import (SpeedLimitTicketBook as SpeedLimitTicketBook,
                                                                                                                       SpeedLimitTicketBookHeldInProcessMemory as SpeedLimitTicketBookHeldInProcessMemory,
                                                                                                                       SpeedLimitTicketBookStoredInSqliteDatabase as SpeedLimitTicketBookStoredInSqliteDatabase)
from airs_zero_knowledge_privacy_recipes.core.protocol_conventions_and_encodings import DEFAULT_MAXIMUM_ROOT_AGE_IN_SECONDS, DEFAULT_MINIMUM_LIST_SIZE, encode_field_element_as_wire_text
from airs_zero_knowledge_privacy_recipes.core.recipe_definitions_and_circuit_parameter_files import get_recipe_definition
from airs_zero_knowledge_privacy_recipes.core.speed_limit_seen_ticket_registries_of_the_relying_party import (SeenTicketRegistry as SeenTicketRegistry,
                                                                                                              SeenTicketRegistryHeldInProcessMemory as SeenTicketRegistryHeldInProcessMemory,
                                                                                                              SeenTicketRegistryStoredInSqliteDatabase as SeenTicketRegistryStoredInSqliteDatabase)
from airs_zero_knowledge_privacy_recipes.presentations.common_presentation_verification_steps import PresentationRejectedWithReasonCode
from airs_zero_knowledge_privacy_recipes.presentations.list_membership_presentations import PresentationCannotBeCreated as PresentationCannotBeCreated
from airs_zero_knowledge_privacy_recipes.presentations.speed_limit_presentations import (SpeedLimitPresentationRejected, create_speed_limit_presentation as _create_core,
                                                                                         verify_speed_limit_presentation_or_reject)

RECIPE_DEFINITION = get_recipe_definition("speed-limit-numbered-tickets")


class SpeedLimitVerificationResult(NamedTuple):
  """is_valid: True only when every check passed, the challenge has been spent and the ticket has been recorded as used (for the first time).
  reason_for_rejection: a code of spec/error_codes.json when is_valid is False (`speed_limit_ticket_already_used` for a second use of a ticket), else None.
  ticket: the wire text of the ticket, only when is_valid.
  agent_key_recovered_by_this_presentation: the wire text of the agent's key for this scope and period when this refusal was the SECOND point of one ticket (the tripwire went off):
    the relying party now recognises every ticket of that agent for this period, and may share the key with its other servers; None in every other case."""
  is_valid: bool
  reason_for_rejection: Optional[str]
  ticket: Optional[str]
  agent_key_recovered_by_this_presentation: Optional[str]


def create_speed_limit_presentation(
    *, secret_scalar: int, published_list_text: str, signed_root_record: Dict[str, Any], trusted_publisher_public_keys_hexadecimal: Sequence[str], relying_party_origin: str,
    period_text: str = "", request_text: str, challenge: str, ticket_limit_per_period: int, ticket_book: SpeedLimitTicketBook,
    ticket_place_of_an_earlier_attempt_to_repeat_exactly: Optional[int] = None, minimum_list_size: int = DEFAULT_MINIMUM_LIST_SIZE,
    maximum_root_age_in_seconds: int = DEFAULT_MAXIMUM_ROOT_AGE_IN_SECONDS, now_unix_seconds: Optional[int] = None, groth16_proof_generation_engine: Any = None) -> Dict[str, Any]:
  """Agent side. `relying_party_origin` must be the origin the agent itself has authenticated (rule 1); `challenge` is the wire text the service sent for this request, and
  `request_text` names the request (the service works out the same line point from both). `ticket_limit_per_period` is the limit of the list (the list publisher shows it in its list
  summary). The place of the ticket is reserved in `ticket_book` first. Raises PresentationCannotBeCreated (with a reason_code) rather than produce a presentation that no honest verifier
  would accept; after the reservation a failure leaves the place used up."""
  return _create_core(
    RECIPE_DEFINITION, secret_scalar=secret_scalar, published_list_text=published_list_text, signed_root_record=signed_root_record,
    trusted_publisher_public_keys_hexadecimal=trusted_publisher_public_keys_hexadecimal, relying_party_origin=relying_party_origin, period_text=period_text,
    request_text=request_text, challenge=challenge, ticket_limit_per_period=ticket_limit_per_period, ticket_book=ticket_book,
    ticket_place_of_an_earlier_attempt_to_repeat_exactly=ticket_place_of_an_earlier_attempt_to_repeat_exactly, minimum_list_size=minimum_list_size,
    maximum_root_age_in_seconds=maximum_root_age_in_seconds, now_unix_seconds=now_unix_seconds, groth16_proof_generation_engine=groth16_proof_generation_engine)


def verify_speed_limit_presentation(
    *, presentation: Any, relying_party_origin: Any, period_text: Any = "", request_text: Any, expected_challenge: Any, ticket_limit_per_period: int, trusted_signed_list_roots: Any,
    maximum_root_age_in_seconds: int = DEFAULT_MAXIMUM_ROOT_AGE_IN_SECONDS, minimum_list_size: int = DEFAULT_MINIMUM_LIST_SIZE, challenge_registry: Any = None,
    seen_ticket_registry: Optional[SeenTicketRegistry] = None, now_unix_seconds: Optional[int] = None, groth16_verification_engine: Any = None) -> SpeedLimitVerificationResult:
  """Relying party side. `relying_party_origin`, `period_text`, `request_text`, `expected_challenge` and `ticket_limit_per_period` are the service's OWN values (rule 1: nothing the
  presenter says decides them). `trusted_signed_list_roots` are values produced by trust_signed_list_root(s) (rule 4 and 5). The first failing check decides the reason
  (spec/error_codes.json). On success the ticket is recorded as used in `seen_ticket_registry`: a second use is refused with `speed_limit_ticket_already_used`, and when it
  is a second point of the ticket the result carries the key that it recovered."""
  try:
    verified = verify_speed_limit_presentation_or_reject(
      RECIPE_DEFINITION, presentation=presentation, relying_party_origin=relying_party_origin, period_text=period_text, request_text=request_text, expected_challenge=expected_challenge,
      ticket_limit_per_period=ticket_limit_per_period, trusted_signed_list_roots=trusted_signed_list_roots, maximum_root_age_in_seconds=maximum_root_age_in_seconds,
      minimum_list_size=minimum_list_size, challenge_registry=challenge_registry, seen_ticket_registry=seen_ticket_registry, now_unix_seconds=now_unix_seconds,
      groth16_verification_engine=groth16_verification_engine)
  except SpeedLimitPresentationRejected as rejection:
    recovered_text = None if rejection.recovered_agent_key is None else encode_field_element_as_wire_text(rejection.recovered_agent_key)
    return SpeedLimitVerificationResult(False, rejection.reason_code, None, recovered_text)
  except PresentationRejectedWithReasonCode as rejection:
    return SpeedLimitVerificationResult(False, rejection.reason_code, None, None)
  return SpeedLimitVerificationResult(True, None, verified.ticket_wire_text, None)
