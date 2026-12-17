// Opening a sealed box (R5) by several parties, so that the Disclosure Agent's secret d is never held, or rebuilt, in one place.
// Mirror of the Python module of the same name (read its description there): d (pk = d * Base8) is split with Shamir's scheme over the integers modulo l, the order of the prime-order
// subgroup of Baby Jubjub; the share of party i is (i, f(i)); the PARTIAL OPENING of party i for a box with the ephemeral public key R is S_i = f(i) * R; with the indexes of `threshold` parties
// S = d * R = the sum of lambda_i * S_i (the Lagrange coefficients at 0, modulo l). Fewer partial openings give a wrong point and the box does not open; the scheme has no verifiable shares.
// The functions that make or rebuild d (split, combine into the secret) are for the key ceremony and for tests; the point of the design is that the opening never needs them.
//
// Where the Python module raises ValueError this one throws RangeError, and TypeError where it raises TypeError. Indexes, shares and the secret are bigints.
import { randomBytes } from "node:crypto";
import { add_two_baby_jubjub_points, is_point_on_baby_jubjub_curve, multiply_baby_jubjub_point_by_unreduced_scalar } from "../core/baby_jubjub_embedded_curve_arithmetic.mjs";
import { BABY_JUBJUB_NEUTRAL_POINT, BABY_JUBJUB_PRIME_SUBGROUP_ORDER_L } from "../core/bn254_field_and_baby_jubjub_constants.mjs";
import { raise_unless_box_ephemeral_public_key_is_acceptable_for_opening } from "../core/sealed_identifiers_and_boxes_for_the_disclosure_agent.mjs";

const ORDER = BABY_JUBJUB_PRIME_SUBGROUP_ORDER_L;

export class ShamirShareOfTheDisclosureAgentSecret {
  // index: the party's index (1 or more, below l). share_scalar: f(index) modulo l: SECRET, never printed or logged (toString, JSON and the console show it as <secret>).
  constructor(index, share_scalar) {
    this.index = index;
    this.share_scalar = share_scalar;
    Object.freeze(this);
  }

  toString() { return `ShamirShareOfTheDisclosureAgentSecret(index=${this.index}, share_scalar=<secret>)`; }

  toJSON() { return { index: String(this.index), share_scalar: "<secret>" }; }

  [Symbol.for("nodejs.util.inspect.custom")]() { return this.toString(); }
}

export class PartialOpeningPointOfOneKeyShare {
  constructor(index, partial_opening_point) {
    this.index = index;
    this.partial_opening_point = partial_opening_point;
    Object.freeze(this);
  }
}

export function generate_uniformly_random_integer_below(exclusive_upper_bound) {
  // Uniform in [0, exclusive_upper_bound) by rejection sampling on random octets from the operating system (no modulo bias); the counterpart of Python's secrets.randbelow.
  if (typeof exclusive_upper_bound !== "bigint" || exclusive_upper_bound < 1n) { throw new RangeError("the bound must be a bigint of at least 1"); }
  const number_of_bits = exclusive_upper_bound.toString(2).length;
  const number_of_octets = Math.ceil(number_of_bits / 8);
  const number_of_surplus_bits = BigInt(number_of_octets * 8 - number_of_bits);
  for (;;) {
    const candidate = BigInt("0x" + randomBytes(number_of_octets).toString("hex")) >> number_of_surplus_bits;
    if (candidate < exclusive_upper_bound) { return candidate; }
  }
}

function modular_inverse_modulo_the_order(value_that_is_not_a_multiple_of_the_order) {
  // The order is prime, so Fermat's little theorem gives the inverse: value^(l - 2) modulo l, by square and multiply.
  let result = 1n;
  let base = value_that_is_not_a_multiple_of_the_order % ORDER;
  let exponent = ORDER - 2n;
  while (exponent > 0n) {
    if ((exponent & 1n) === 1n) { result = (result * base) % ORDER; }
    base = (base * base) % ORDER;
    exponent >>= 1n;
  }
  return result;
}

export function split_the_secret_into_shamir_shares_for_a_threshold_of_parties(secret_scalar, threshold, number_of_parties, random_scalar_below_the_order = generate_uniformly_random_integer_below) {
  // A threshold of 1 to number_of_parties; the secret is an integer from 1 to l - 1 (a bigint; the two counts are integers). `random_scalar_below_the_order(n)` returns a random bigint from 0 to n - 1.
  if (typeof secret_scalar !== "bigint") { throw new TypeError("secret_scalar must be a bigint"); }
  for (const [name, value] of [["threshold", threshold], ["number_of_parties", number_of_parties]]) {
    if (!Number.isInteger(value)) { throw new TypeError(`${name} must be an integer`); }
  }
  if (!(secret_scalar >= 1n && secret_scalar < ORDER)) { throw new RangeError("the secret must be an integer from 1 to l - 1"); }
  if (!(threshold >= 1 && threshold <= number_of_parties && number_of_parties <= 1000)) { throw new RangeError("need 1 <= threshold <= number_of_parties <= 1000"); }
  const polynomial_coefficients = [secret_scalar];
  for (let coefficient_number = 1; coefficient_number < threshold; coefficient_number += 1) { polynomial_coefficients.push(random_scalar_below_the_order(ORDER) % ORDER); }
  const shares = [];
  for (let party_number = 1; party_number <= number_of_parties; party_number += 1) {
    const party_index = BigInt(party_number);
    let value_of_the_polynomial = 0n;
    for (let coefficient_position = polynomial_coefficients.length - 1; coefficient_position >= 0; coefficient_position -= 1) { // Horner's rule, modulo l
      value_of_the_polynomial = (value_of_the_polynomial * party_index + polynomial_coefficients[coefficient_position]) % ORDER;
    }
    shares.push(new ShamirShareOfTheDisclosureAgentSecret(party_index, value_of_the_polynomial));
  }
  return shares;
}

export function compute_lagrange_coefficients_at_zero_modulo_the_order(party_indexes) {
  if (!Array.isArray(party_indexes) || party_indexes.length === 0 || new Set(party_indexes).size !== party_indexes.length
      || party_indexes.some((index) => typeof index !== "bigint" || !(index >= 1n && index < ORDER))) {
    throw new RangeError("the party indexes must be distinct integers from 1 to l - 1, and at least one");
  }
  const coefficients = [];
  for (const index_of_this_party of party_indexes) {
    let numerator = 1n;
    let denominator = 1n;
    for (const index_of_another_party of party_indexes) {
      if (index_of_another_party !== index_of_this_party) {
        numerator = (numerator * index_of_another_party) % ORDER;
        denominator = ((((denominator * (index_of_another_party - index_of_this_party)) % ORDER) + ORDER) % ORDER);
      }
    }
    coefficients.push((numerator * modular_inverse_modulo_the_order(denominator)) % ORDER);
  }
  return coefficients;
}

export function combine_shamir_shares_into_the_secret_for_the_key_ceremony_or_tests_only(shares) {
  const coefficients = compute_lagrange_coefficients_at_zero_modulo_the_order(shares.map((share) => share.index));
  let sum = 0n;
  for (let position = 0; position < shares.length; position += 1) { sum = (sum + coefficients[position] * shares[position].share_scalar) % ORDER; }
  return sum;
}

export function compute_the_partial_opening_of_a_box_with_one_key_share(box_ephemeral_public_key, share) {
  // S_i = f(i) * R. A party never multiplies a point that a genuine box cannot have (a point outside the prime-order subgroup would leak a part of the share: RangeError).
  raise_unless_box_ephemeral_public_key_is_acceptable_for_opening(box_ephemeral_public_key);
  return new PartialOpeningPointOfOneKeyShare(share.index, multiply_baby_jubjub_point_by_unreduced_scalar(box_ephemeral_public_key, share.share_scalar));
}

export function combine_partial_openings_into_the_shared_point_of_the_box(partial_openings) {
  // S = the sum of lambda_i * S_i over the given parties. Whether they are enough is not known here: with fewer than `threshold` of them the point is wrong and the box will not open.
  const coefficients = compute_lagrange_coefficients_at_zero_modulo_the_order(partial_openings.map((partial) => partial.index));
  let combined = BABY_JUBJUB_NEUTRAL_POINT;
  for (let position = 0; position < partial_openings.length; position += 1) {
    const partial = partial_openings[position];
    if (!is_point_on_baby_jubjub_curve(partial.partial_opening_point)) { throw new RangeError("a partial opening is not a point of the curve"); }
    combined = add_two_baby_jubjub_points(combined, multiply_baby_jubjub_point_by_unreduced_scalar(partial.partial_opening_point, coefficients[position]));
  }
  return combined;
}
