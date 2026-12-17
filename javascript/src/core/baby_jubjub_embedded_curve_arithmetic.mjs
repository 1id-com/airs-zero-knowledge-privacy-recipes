// Baby Jubjub (twisted Edwards, embedded in the BN254 scalar field) arithmetic and the key map P(secret).
// P(secret) = secret * Base8 is "the public key that the proof system's embedded curve derives from the secret" (draft Appendix B).
// Affine formulas, mirror of the Python module and independent of circomlibjs's arrangement of the same addition law (gate C1.2).
import {
  BABY_JUBJUB_BASE8_GENERATOR_OF_THE_PRIME_SUBGROUP, BABY_JUBJUB_COEFFICIENT_A, BABY_JUBJUB_COEFFICIENT_D, BABY_JUBJUB_NEUTRAL_POINT,
  BABY_JUBJUB_PRIME_SUBGROUP_ORDER_L, BN254_SCALAR_FIELD_PRIME } from "./bn254_field_and_baby_jubjub_constants.mjs";

export function modular_inverse_of_nonzero_field_element(value) {
  // Extended Euclid on BigInt; value is a nonzero element below the prime.
  const prime = BN254_SCALAR_FIELD_PRIME;
  let [old_remainder, remainder] = [((value % prime) + prime) % prime, prime];
  let [old_coefficient, coefficient] = [1n, 0n];
  while (remainder !== 0n) {
    const quotient = old_remainder / remainder;
    [old_remainder, remainder] = [remainder, old_remainder - quotient * remainder];
    [old_coefficient, coefficient] = [coefficient, old_coefficient - quotient * coefficient];
  }
  if (old_remainder !== 1n) { throw new RangeError("value has no modular inverse"); }
  return ((old_coefficient % prime) + prime) % prime;
}

export function is_point_on_baby_jubjub_curve(point) {
  const prime = BN254_SCALAR_FIELD_PRIME;
  const x_squared = (point[0] * point[0]) % prime;
  const y_squared = (point[1] * point[1]) % prime;
  const left_side = (BABY_JUBJUB_COEFFICIENT_A * x_squared + y_squared) % prime;
  const right_side = (1n + ((BABY_JUBJUB_COEFFICIENT_D * x_squared) % prime) * y_squared) % prime;
  return left_side === right_side;
}

export function add_two_baby_jubjub_points(first, second) {
  const prime = BN254_SCALAR_FIELD_PRIME;
  const x_product = (first[0] * second[0]) % prime;
  const y_product = (first[1] * second[1]) % prime;
  const d_times_all_four = (((BABY_JUBJUB_COEFFICIENT_D * x_product) % prime) * y_product) % prime;
  const numerator_x = (first[0] * second[1] + first[1] * second[0]) % prime;
  const numerator_y = (((y_product - BABY_JUBJUB_COEFFICIENT_A * x_product) % prime) + prime) % prime;
  const denominator_x = (1n + d_times_all_four) % prime;
  const denominator_y = (((1n - d_times_all_four) % prime) + prime) % prime;
  return [
    (numerator_x * modular_inverse_of_nonzero_field_element(denominator_x)) % prime,
    (numerator_y * modular_inverse_of_nonzero_field_element(denominator_y)) % prime];
}

export function multiply_baby_jubjub_point_by_unreduced_scalar(point, scalar) {
  // Double-and-add with the scalar used exactly as given (no reduction): for the parity and hazard tests.
  if (typeof scalar !== "bigint") { throw new TypeError("scalar must be a bigint"); }
  if (scalar < 0n) { throw new RangeError("scalar must not be negative"); }
  let result = BABY_JUBJUB_NEUTRAL_POINT;
  let addend = point;
  let remaining = scalar;
  while (remaining > 0n) {
    if ((remaining & 1n) === 1n) { result = add_two_baby_jubjub_points(result, addend); }
    addend = add_two_baby_jubjub_points(addend, addend);
    remaining >>= 1n;
  }
  return result;
}

export function derive_public_key_point_from_canonical_secret_scalar(secret_scalar) {
  // P(secret): refuses any secret that is not canonical, i.e. not in [1, l-1] (secret and secret + l give the same point).
  if (typeof secret_scalar !== "bigint") { throw new TypeError("secret must be a bigint"); }
  if (!(secret_scalar >= 1n && secret_scalar < BABY_JUBJUB_PRIME_SUBGROUP_ORDER_L)) {
    throw new RangeError("secret is not canonical: it must satisfy 1 <= secret < l (the Baby Jubjub prime subgroup order)");
  }
  return multiply_baby_jubjub_point_by_unreduced_scalar(BABY_JUBJUB_BASE8_GENERATOR_OF_THE_PRIME_SUBGROUP, secret_scalar);
}
