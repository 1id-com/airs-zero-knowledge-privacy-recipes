"""Recipe R4 "Speed Limit" (draft Section 5.4 and Appendix B): the conventions that lie OUTSIDE the circuit, and the arithmetic of the tripwire.
Everything here follows spec/protocol_conventions.json, section `speed_limit`; the JavaScript module of the same name implements the same rules and gate C3.1 compares the two.

The book of numbered tickets: for one scope and one period the agent has the key k = H(secret, e). Ticket number n of the book is ticket = H(a1) where a1 = H(k, n), for n = 0 .. limit - 1.
With every use it also gives one point (x, y) of the line y = k + a1 * x, where x is worked out by the VERIFIER from its own fresh challenge and the request. One point reveals nothing about k
(a1 is unknown); two points of the SAME ticket with different x give a1 = (y1 - y2) / (x1 - x2) and then k = y1 - a1 * x1.
"""
from __future__ import annotations

from typing import List, NamedTuple, Tuple

from .bn254_field_and_baby_jubjub_constants import BN254_SCALAR_FIELD_PRIME
from .hash_uses_with_domain_separation_labels import (compute_speed_limit_agent_key_for_one_epoch, compute_speed_limit_epoch_from_scope_and_period,
                                                      compute_speed_limit_line_point_from_challenge_and_request, compute_speed_limit_line_value,
                                                      compute_speed_limit_slope_of_one_ticket, compute_speed_limit_ticket_from_slope)
from .poseidon_hash_over_bn254_scalar_field import raise_unless_canonical_field_element
from .protocol_conventions_and_encodings import build_scope_string_from_origin_and_period_text, convert_text_to_field_element_by_purpose

NUMBER_OF_BITS_OF_THE_SPEED_LIMIT_AND_OF_THE_TICKET_PLACE = 32
MAXIMUM_SPEED_LIMIT_PER_PERIOD = (1 << NUMBER_OF_BITS_OF_THE_SPEED_LIMIT_AND_OF_THE_TICKET_PLACE) - 1


class SpeedLimitLinePointIsZero(ValueError):
  """x = H(challenge, request) came out as 0 (chance about 1 in 2^253). At x = 0 the line would give y = k, so no proof may use it: use another challenge."""


class TwoPointsDoNotRevealTheKeyOfOneTicket(ValueError):
  """The two points cannot be used to recover a key: they have the same x (an identical repeat gives no second point) or they do not lie on one line of this ticket."""


class SpeedLimitEpoch(NamedTuple):
  """Everything that names one scope and one period of one relying party: the scope text and its field element, the period field element and e."""
  scope_text: str
  scope_field_element: int
  period_field_element: int
  epoch_field_element: int


class RecoveredAgentKey(NamedTuple):
  agent_key: int
  slope_of_the_ticket: int


def raise_unless_valid_speed_limit(limit: int) -> int:
  """The limit is an integer from 1 to 2^32 - 1 (an option of the application: a wrong value is a programming error and raises, it is not a reason to refuse a presentation)."""
  if type(limit) is not int:
    raise TypeError("the speed limit must be an integer")
  if not (1 <= limit <= MAXIMUM_SPEED_LIMIT_PER_PERIOD):
    raise ValueError(f"the speed limit must be an integer from 1 to {MAXIMUM_SPEED_LIMIT_PER_PERIOD}")
  return limit


def raise_unless_valid_ticket_place(ticket_place: int) -> int:
  """The place of a ticket in a book is an integer from 0 to 2^32 - 1 (the circuit range-checks it with 32 bits; the JavaScript module has the same function)."""
  if type(ticket_place) is not int:
    raise TypeError("the ticket place must be an integer")
  if not (0 <= ticket_place <= MAXIMUM_SPEED_LIMIT_PER_PERIOD):
    raise ValueError(f"the ticket place must be an integer from 0 to {MAXIMUM_SPEED_LIMIT_PER_PERIOD}")
  return ticket_place


def derive_speed_limit_epoch_from_origin_and_period_text(relying_party_origin: str, period_text: str) -> SpeedLimitEpoch:
  """scope = string_to_field(scope, "airs-ticket-v1|<canonical origin>|") (an EMPTY period part), period = string_to_field(period, period text), e = H(rate_epoch, scope, period).
  Raises ValueError or TypeError when the origin or the period text breaks the rules of the scope string."""
  build_scope_string_from_origin_and_period_text(relying_party_origin, period_text)  # validates the origin and the period text (the result is not used)
  scope_text = build_scope_string_from_origin_and_period_text(relying_party_origin, "")
  scope_field_element = convert_text_to_field_element_by_purpose("scope", scope_text)
  period_field_element = convert_text_to_field_element_by_purpose("period", period_text)
  return SpeedLimitEpoch(scope_text, scope_field_element, period_field_element, compute_speed_limit_epoch_from_scope_and_period(scope_field_element, period_field_element))


def derive_speed_limit_line_point_from_challenge_and_request_text(challenge_field_element: int, request_text: str) -> int:
  """x = H(rate_x, challenge, string_to_field(request, request text)). Raises SpeedLimitLinePointIsZero for x = 0, and ValueError or TypeError for a request text that is not well-formed Unicode."""
  request_field_element = convert_text_to_field_element_by_purpose("request", request_text)
  line_point = compute_speed_limit_line_point_from_challenge_and_request(challenge_field_element, request_field_element)
  if line_point == 0:
    raise SpeedLimitLinePointIsZero("the line point came out as 0: use another challenge")
  return line_point


def compute_speed_limit_ticket_and_line_value_of_one_use(secret_scalar: int, epoch_field_element: int, ticket_place: int, line_point: int) -> Tuple[int, int]:
  """The relation of the circuit as plain arithmetic: returns (ticket, y) for the place n of the book, k = H(secret, e), a1 = H(k, n), ticket = H(a1), y = k + a1 * x."""
  raise_unless_valid_ticket_place(ticket_place)
  agent_key = compute_speed_limit_agent_key_for_one_epoch(secret_scalar, epoch_field_element)
  slope = compute_speed_limit_slope_of_one_ticket(agent_key, ticket_place)
  return compute_speed_limit_ticket_from_slope(slope), compute_speed_limit_line_value(agent_key, slope, line_point)


def compute_the_book_identity_of_an_agent_for_one_epoch(secret_scalar: int, epoch_field_element: int) -> int:
  """The identity of a ticket book is its ticket number 0 (a value that the relying party sees as soon as the first ticket is used, and that tells nothing about the secret
  beforehand). Two lists that an agent joined with the SAME secret therefore share one book and one counter, so that no place is ever used for both."""
  agent_key = compute_speed_limit_agent_key_for_one_epoch(secret_scalar, epoch_field_element)
  return compute_speed_limit_ticket_from_slope(compute_speed_limit_slope_of_one_ticket(agent_key, 0))


def recover_the_agent_key_from_two_points_of_one_ticket(ticket: int, first_point: Tuple[int, int], second_point: Tuple[int, int]) -> RecoveredAgentKey:
  """a1 = (y1 - y2) / (x1 - x2) and k = y1 - a1 * x1. Accepted only when x1 differs from x2 and H(rate_ticket, a1) equals the ticket (so two points of two different tickets
  can never produce a 'key')."""
  prime = BN254_SCALAR_FIELD_PRIME
  first_line_point, first_line_value = first_point
  second_line_point, second_line_value = second_point
  for description_of_the_value, value in (("ticket", ticket), ("first x", first_line_point), ("first y", first_line_value), ("second x", second_line_point), ("second y", second_line_value)):
    raise_unless_canonical_field_element(value, description_of_the_value)
  if first_line_point == second_line_point:
    raise TwoPointsDoNotRevealTheKeyOfOneTicket("both points have the same x: an identical repeat of one request gives no second point")
  slope = ((first_line_value - second_line_value) * pow((first_line_point - second_line_point) % prime, -1, prime)) % prime
  if compute_speed_limit_ticket_from_slope(slope) != ticket:
    raise TwoPointsDoNotRevealTheKeyOfOneTicket("the two points do not lie on one line of this ticket")
  return RecoveredAgentKey((first_line_value - slope * first_line_point) % prime, slope)


def presentation_was_made_with_this_recovered_agent_key(recovered_agent_key: int, ticket: int, line_point: int, line_value: int) -> bool:
  """True exactly when H(rate_ticket, (y - kb) / x) equals the ticket: the presentation (ticket, x, y) is one of the tickets of the agent whose key kb was recovered. It costs one
  hash for each recovered key and needs no list of tickets."""
  for description_of_the_value, value in (("recovered key", recovered_agent_key), ("ticket", ticket), ("x", line_point), ("y", line_value)):
    raise_unless_canonical_field_element(value, description_of_the_value)
  if line_point == 0:
    return False
  prime = BN254_SCALAR_FIELD_PRIME
  slope = ((line_value - recovered_agent_key) * pow(line_point, -1, prime)) % prime
  return compute_speed_limit_ticket_from_slope(slope) == ticket


def list_every_ticket_that_an_agent_key_can_make(agent_key: int, limit: int) -> List[int]:
  """The tickets numbered 0 .. limit - 1 of the book of this key (for explanations, tests and operators; the verifier itself uses `presentation_was_made_with_this_recovered_agent_key`)."""
  raise_unless_valid_speed_limit(limit)
  return [compute_speed_limit_ticket_from_slope(compute_speed_limit_slope_of_one_ticket(agent_key, ticket_place)) for ticket_place in range(limit)]
