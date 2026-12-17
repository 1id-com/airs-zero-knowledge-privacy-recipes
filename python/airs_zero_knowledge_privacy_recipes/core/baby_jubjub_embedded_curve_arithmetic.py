"""Baby Jubjub (twisted Edwards, embedded in the BN254 scalar field) arithmetic and the key map P(secret).

P(secret) = secret * Base8 is "the public key that the proof system's embedded curve derives from the secret"
(draft Appendix B). Affine formulas, independent of circomlibjs's arrangement of the same addition law
(checked against circomlibjs in gate P-1.3).
"""
from __future__ import annotations

from typing import Tuple

from .bn254_field_and_baby_jubjub_constants import (
  BABY_JUBJUB_BASE8_GENERATOR_OF_THE_PRIME_SUBGROUP, BABY_JUBJUB_COEFFICIENT_A, BABY_JUBJUB_COEFFICIENT_D,
  BABY_JUBJUB_NEUTRAL_POINT, BABY_JUBJUB_PRIME_SUBGROUP_ORDER_L, BN254_SCALAR_FIELD_PRIME)

CurvePoint = Tuple[int, int]


def is_point_on_baby_jubjub_curve(point: CurvePoint) -> bool:
  prime = BN254_SCALAR_FIELD_PRIME
  x_squared = point[0] * point[0] % prime
  y_squared = point[1] * point[1] % prime
  left_side = (BABY_JUBJUB_COEFFICIENT_A * x_squared + y_squared) % prime
  right_side = (1 + BABY_JUBJUB_COEFFICIENT_D * x_squared % prime * y_squared) % prime
  return left_side == right_side


def add_two_baby_jubjub_points(first: CurvePoint, second: CurvePoint) -> CurvePoint:
  prime = BN254_SCALAR_FIELD_PRIME
  x_product = first[0] * second[0] % prime
  y_product = first[1] * second[1] % prime
  d_times_all_four = BABY_JUBJUB_COEFFICIENT_D * x_product % prime * y_product % prime
  numerator_x = (first[0] * second[1] + first[1] * second[0]) % prime
  numerator_y = (y_product - BABY_JUBJUB_COEFFICIENT_A * x_product) % prime
  denominator_x = (1 + d_times_all_four) % prime
  denominator_y = (1 - d_times_all_four) % prime
  return (numerator_x * pow(denominator_x, -1, prime) % prime, numerator_y * pow(denominator_y, -1, prime) % prime)


def multiply_baby_jubjub_point_by_unreduced_scalar(point: CurvePoint, scalar: int) -> CurvePoint:
  """Double-and-add with the scalar used exactly as given (no reduction): for the parity and hazard tests."""
  if scalar < 0:
    raise ValueError("scalar must not be negative")
  result = BABY_JUBJUB_NEUTRAL_POINT
  addend = point
  remaining = scalar
  while remaining:
    if remaining & 1:
      result = add_two_baby_jubjub_points(result, addend)
    addend = add_two_baby_jubjub_points(addend, addend)
    remaining >>= 1
  return result


def derive_public_key_point_from_canonical_secret_scalar(secret_scalar: int) -> CurvePoint:
  """P(secret): refuses any secret that is not canonical, i.e. not in [1, l-1] (secret and secret + l give the same point)."""
  if not isinstance(secret_scalar, int) or isinstance(secret_scalar, bool):
    raise TypeError("secret must be an int")
  if not (1 <= secret_scalar < BABY_JUBJUB_PRIME_SUBGROUP_ORDER_L):
    raise ValueError("secret is not canonical: it must satisfy 1 <= secret < l (the Baby Jubjub prime subgroup order)")
  return multiply_baby_jubjub_point_by_unreduced_scalar(BABY_JUBJUB_BASE8_GENERATOR_OF_THE_PRIME_SUBGROUP, secret_scalar)
