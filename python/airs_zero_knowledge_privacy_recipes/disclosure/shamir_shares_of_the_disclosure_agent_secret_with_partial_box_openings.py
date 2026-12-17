"""Opening a sealed box (R5) by several parties, so that the Disclosure Agent's secret d is never held, or rebuilt, in one place.

d (pk = d * Base8) is split with Shamir's scheme over the integers modulo l, the order of the prime-order subgroup of Baby Jubjub (the scalars of that group): a random polynomial f of
degree threshold - 1 with f(0) = d, and the share of party i is (i, f(i)) for the distinct indexes i = 1, 2, .... To open a box with the ephemeral public key R, each party i works out the PARTIAL
OPENING S_i = f(i) * R and hands out only that point. With the indexes of `threshold` parties, S = d * R = the sum of lambda_i * S_i, with the Lagrange coefficients lambda_i at 0 (modulo l).
Fewer than `threshold` partial openings give a point that has nothing to do with S (information-theoretically, as the shares of Shamir's scheme are); the box then does not open to a
valid identifier number. A partial opening that is wrong makes the combined point wrong, and the box then does not open (it is not caught earlier: the scheme has no verifiable shares).
The functions that make or rebuild d (split, combine_into_secret) are for the key ceremony and for tests; the point of the design is that the opening never needs them.
"""
from __future__ import annotations

import secrets
from typing import Callable, List, NamedTuple, Sequence

from ..core.baby_jubjub_embedded_curve_arithmetic import CurvePoint, add_two_baby_jubjub_points, is_point_on_baby_jubjub_curve, multiply_baby_jubjub_point_by_unreduced_scalar
from ..core.bn254_field_and_baby_jubjub_constants import BABY_JUBJUB_NEUTRAL_POINT, BABY_JUBJUB_PRIME_SUBGROUP_ORDER_L
from ..core.sealed_identifiers_and_boxes_for_the_disclosure_agent import raise_unless_box_ephemeral_public_key_is_acceptable_for_opening

_ORDER = BABY_JUBJUB_PRIME_SUBGROUP_ORDER_L


class ShamirShareOfTheDisclosureAgentSecret(NamedTuple):
  """index: the party's index (1 or more, below l). share_scalar: f(index) modulo l: SECRET, never printed or logged."""
  index: int
  share_scalar: int

  def __repr__(self) -> str:  # a share must not appear in a log line or a traceback by accident
    return f"ShamirShareOfTheDisclosureAgentSecret(index={self.index}, share_scalar=<secret>)"


class PartialOpeningPointOfOneKeyShare(NamedTuple):
  index: int
  partial_opening_point: CurvePoint


def split_the_secret_into_shamir_shares_for_a_threshold_of_parties(
    secret_scalar: int, threshold: int, number_of_parties: int, random_scalar_below_the_order: Callable[[int], int] = secrets.randbelow) -> List[ShamirShareOfTheDisclosureAgentSecret]:
  """A threshold of 1 to number_of_parties; the secret is an integer from 1 to l - 1. `random_scalar_below_the_order(n)` returns a random integer from 0 to n - 1 (tests may pass a seeded one)."""
  for name, value in (("secret_scalar", secret_scalar), ("threshold", threshold), ("number_of_parties", number_of_parties)):
    if type(value) is not int:
      raise TypeError(f"{name} must be an int")
  if not (1 <= secret_scalar < _ORDER):
    raise ValueError("the secret must be an integer from 1 to l - 1")
  if not (1 <= threshold <= number_of_parties <= 1000):
    raise ValueError("need 1 <= threshold <= number_of_parties <= 1000")
  polynomial_coefficients = [secret_scalar] + [random_scalar_below_the_order(_ORDER) % _ORDER for _ in range(threshold - 1)]
  shares = []
  for party_index in range(1, number_of_parties + 1):
    value_of_the_polynomial = 0
    for coefficient in reversed(polynomial_coefficients):  # Horner's rule, modulo l
      value_of_the_polynomial = (value_of_the_polynomial * party_index + coefficient) % _ORDER
    shares.append(ShamirShareOfTheDisclosureAgentSecret(party_index, value_of_the_polynomial))
  return shares


def compute_lagrange_coefficients_at_zero_modulo_the_order(party_indexes: Sequence[int]) -> List[int]:
  if len(party_indexes) == 0 or len(set(party_indexes)) != len(party_indexes) or any(type(index) is not int or not (1 <= index < _ORDER) for index in party_indexes):
    raise ValueError("the party indexes must be distinct integers from 1 to l - 1, and at least one")
  coefficients = []
  for index_of_this_party in party_indexes:
    numerator = denominator = 1
    for index_of_another_party in party_indexes:
      if index_of_another_party != index_of_this_party:
        numerator = numerator * index_of_another_party % _ORDER
        denominator = denominator * (index_of_another_party - index_of_this_party) % _ORDER
    coefficients.append(numerator * pow(denominator, -1, _ORDER) % _ORDER)
  return coefficients


def combine_shamir_shares_into_the_secret_for_the_key_ceremony_or_tests_only(shares: Sequence[ShamirShareOfTheDisclosureAgentSecret]) -> int:
  coefficients = compute_lagrange_coefficients_at_zero_modulo_the_order([share.index for share in shares])
  return sum(coefficient * share.share_scalar for coefficient, share in zip(coefficients, shares)) % _ORDER


def compute_the_partial_opening_of_a_box_with_one_key_share(box_ephemeral_public_key: CurvePoint, share: ShamirShareOfTheDisclosureAgentSecret) -> PartialOpeningPointOfOneKeyShare:
  """S_i = f(i) * R. A party never multiplies a point that a genuine box cannot have (a point outside the prime-order subgroup would leak a part of the share: ValueError)."""
  raise_unless_box_ephemeral_public_key_is_acceptable_for_opening(box_ephemeral_public_key)
  return PartialOpeningPointOfOneKeyShare(share.index, multiply_baby_jubjub_point_by_unreduced_scalar(box_ephemeral_public_key, share.share_scalar))


def combine_partial_openings_into_the_shared_point_of_the_box(partial_openings: Sequence[PartialOpeningPointOfOneKeyShare]) -> CurvePoint:
  """S = the sum of lambda_i * S_i over the given parties. Whether they are enough is not known here: with fewer than `threshold` of them the point is wrong and the box will not open."""
  coefficients = compute_lagrange_coefficients_at_zero_modulo_the_order([partial.index for partial in partial_openings])
  combined = BABY_JUBJUB_NEUTRAL_POINT
  for coefficient, partial in zip(coefficients, partial_openings):
    if not is_point_on_baby_jubjub_curve(partial.partial_opening_point):
      raise ValueError("a partial opening is not a point of the curve")
    combined = add_two_baby_jubjub_points(combined, multiply_baby_jubjub_point_by_unreduced_scalar(partial.partial_opening_point, coefficient))
  return combined
