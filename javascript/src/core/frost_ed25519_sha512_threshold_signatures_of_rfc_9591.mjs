// FROST(Ed25519, SHA-512), the two-round threshold Schnorr signature of RFC 9591 (Section 5 and 6.1), with a trusted dealer's key generation (RFC 9591 Appendix C).
// Mirror of the Python module of the same name; see it for the full explanation. In short: t of n approvers jointly make ONE ordinary Ed25519 signature (RFC 8032) that a standard verifier
// accepts under the group public key and that does not say which of them signed (recipe R12, second form). The group arithmetic is plain BigInt arithmetic of RFC 8032 and is NOT constant-time
// (a proof of concept: DECISIONS F57); key generation is by a TRUSTED DEALER, not distributed. Oracles: the test vectors of RFC 9591 Appendix E.1 and Node's own Ed25519 verification (gate C7.4).
import { createHash, randomBytes } from "node:crypto";

export const EDWARDS25519_FIELD_PRIME = (1n << 255n) - 19n;
export const EDWARDS25519_PRIME_SUBGROUP_ORDER = (1n << 252n) + 27742317777372353535851937790883648493n;
const FIELD_PRIME = EDWARDS25519_FIELD_PRIME;
const GROUP_ORDER = EDWARDS25519_PRIME_SUBGROUP_ORDER;
export const FROST_ED25519_SHA512_CONTEXT_STRING = Buffer.from("FROST-ED25519-SHA512-v1", "ascii");
export const NUMBER_OF_OCTETS_OF_AN_ENCODED_ELEMENT_OR_SCALAR = 32;
// RFC 9591 allows any identifier below the group order; this library keeps them below 2^32 so that the two languages (this one holds them as numbers) cannot disagree about one
export const MAXIMUM_IDENTIFIER_OF_A_PARTICIPANT = 4294967295;

export class FrostRefused extends Error {
  // A FROST input was refused. `reason_code` is a short stable word (never contains a secret); the same words are used by the Python module.
  constructor(reason_code, safe_message) {
    super(`${reason_code}: ${safe_message}`);
    this.name = "FrostRefused";
    this.reason_code = reason_code;
    this.safe_message = safe_message;
  }
}

function modular_power(base, exponent, modulus) {
  let result = 1n;
  let current_square = ((base % modulus) + modulus) % modulus;
  let remaining_exponent = exponent;
  while (remaining_exponent > 0n) {
    if (remaining_exponent & 1n) { result = (result * current_square) % modulus; }
    current_square = (current_square * current_square) % modulus;
    remaining_exponent >>= 1n;
  }
  return result;
}

function modulo(value, modulus) {
  return ((value % modulus) + modulus) % modulus;
}

const CURVE_CONSTANT_D = modulo(-121665n * modular_power(121666n, FIELD_PRIME - 2n, FIELD_PRIME), FIELD_PRIME);
const SQUARE_ROOT_OF_MINUS_ONE = modular_power(2n, (FIELD_PRIME - 1n) / 4n, FIELD_PRIME);

// A point in extended coordinates [X, Y, Z, T]: x = X / Z, y = Y / Z, X * Y = Z * T (RFC 8032 Section 5.1.4).
export const EDWARDS25519_IDENTITY_POINT = Object.freeze([0n, 1n, 1n, 0n]);

// ------------------------------------------------------------------------------------------------------------------------------------------ group arithmetic (RFC 8032)

export function add_two_edwards25519_points(first_point, second_point) {
  const [x1, y1, z1, t1] = first_point;
  const [x2, y2, z2, t2] = second_point;
  const a = modulo((y1 - x1) * (y2 - x2), FIELD_PRIME);
  const b = modulo((y1 + x1) * (y2 + x2), FIELD_PRIME);
  const c = modulo(t1 * 2n * CURVE_CONSTANT_D * t2, FIELD_PRIME);
  const d = modulo(z1 * 2n * z2, FIELD_PRIME);
  const e = b - a;
  const f = d - c;
  const g = d + c;
  const h = b + a;
  return [modulo(e * f, FIELD_PRIME), modulo(g * h, FIELD_PRIME), modulo(f * g, FIELD_PRIME), modulo(e * h, FIELD_PRIME)];
}

export function multiply_an_edwards25519_point_by_a_scalar(point, scalar) {
  // Double-and-add from the most significant bit. NOT constant-time. The scalar may be any non-negative integer (the cofactor check needs 8 and L).
  if (typeof scalar !== "bigint" || scalar < 0n) { throw new TypeError("the scalar must be a non-negative BigInt"); }
  let result = EDWARDS25519_IDENTITY_POINT;
  for (let bit_position = scalar.toString(2).length - 1; bit_position >= 0; bit_position -= 1) {
    result = add_two_edwards25519_points(result, result);
    if ((scalar >> BigInt(bit_position)) & 1n) { result = add_two_edwards25519_points(result, point); }
  }
  return result;
}

export function are_two_edwards25519_points_equal(first_point, second_point) {
  return modulo(first_point[0] * second_point[2] - second_point[0] * first_point[2], FIELD_PRIME) === 0n &&
    modulo(first_point[1] * second_point[2] - second_point[1] * first_point[2], FIELD_PRIME) === 0n;
}

function recover_the_x_coordinate_or_null(y_coordinate, sign_bit_of_x) {
  if (y_coordinate >= FIELD_PRIME) { return null; }
  const x_squared = modulo((y_coordinate * y_coordinate - 1n) * modular_power(CURVE_CONSTANT_D * y_coordinate * y_coordinate + 1n, FIELD_PRIME - 2n, FIELD_PRIME), FIELD_PRIME);
  if (x_squared === 0n) { return sign_bit_of_x ? null : 0n; }
  let x_coordinate = modular_power(x_squared, (FIELD_PRIME + 3n) / 8n, FIELD_PRIME);
  if (modulo(x_coordinate * x_coordinate - x_squared, FIELD_PRIME) !== 0n) { x_coordinate = modulo(x_coordinate * SQUARE_ROOT_OF_MINUS_ONE, FIELD_PRIME); }
  if (modulo(x_coordinate * x_coordinate - x_squared, FIELD_PRIME) !== 0n) { return null; }
  if (Number(x_coordinate & 1n) !== sign_bit_of_x) { x_coordinate = FIELD_PRIME - x_coordinate; }
  return x_coordinate;
}

function build_the_base_point() {
  const y_coordinate = modulo(4n * modular_power(5n, FIELD_PRIME - 2n, FIELD_PRIME), FIELD_PRIME);
  const x_coordinate = recover_the_x_coordinate_or_null(y_coordinate, 0);
  return Object.freeze([x_coordinate, y_coordinate, 1n, modulo(x_coordinate * y_coordinate, FIELD_PRIME)]);
}

export const EDWARDS25519_BASE_POINT = build_the_base_point();

export function multiply_the_edwards25519_base_point_by_a_scalar(scalar) {
  return multiply_an_edwards25519_point_by_a_scalar(EDWARDS25519_BASE_POINT, scalar);
}

function convert_a_non_negative_bigint_to_little_endian_octets(value, octet_count) {
  const octets = Buffer.alloc(octet_count);
  let remaining = value;
  for (let position = 0; position < octet_count; position += 1) {
    octets[position] = Number(remaining & 255n);
    remaining >>= 8n;
  }
  if (remaining !== 0n) { throw new RangeError("the value does not fit in the given number of octets"); }
  return octets;
}

function convert_little_endian_octets_to_a_bigint(octets) {
  let value = 0n;
  for (let position = octets.length - 1; position >= 0; position -= 1) { value = (value << 8n) | BigInt(octets[position]); }
  return value;
}

export function encode_an_edwards25519_point_as_32_octets(point) {
  // RFC 8032 Section 5.1.2: the y coordinate, little-endian, with the low bit of x in the top bit.
  const z_inverse = modular_power(point[2], FIELD_PRIME - 2n, FIELD_PRIME);
  const x_coordinate = modulo(point[0] * z_inverse, FIELD_PRIME);
  const y_coordinate = modulo(point[1] * z_inverse, FIELD_PRIME);
  return convert_a_non_negative_bigint_to_little_endian_octets(y_coordinate | ((x_coordinate & 1n) << 255n), 32);
}

export function decode_32_octets_as_an_edwards25519_point_or_refuse(encoded_octets) {
  // RFC 8032 Section 5.1.3 only (a point of the curve, y below the field prime). The subgroup and identity checks of FROST are in decode_32_octets_as_a_frost_group_element_or_refuse.
  if (!(encoded_octets instanceof Uint8Array) || encoded_octets.length !== 32) { throw new FrostRefused("point_encoding_invalid", "an encoded point is exactly 32 octets"); }
  const as_integer = convert_little_endian_octets_to_a_bigint(encoded_octets);
  const sign_bit_of_x = Number(as_integer >> 255n);
  const y_coordinate = as_integer & ((1n << 255n) - 1n);
  const x_coordinate = recover_the_x_coordinate_or_null(y_coordinate, sign_bit_of_x);
  if (x_coordinate === null) { throw new FrostRefused("point_encoding_invalid", "the octets do not encode a point of edwards25519"); }
  return [x_coordinate, y_coordinate, 1n, modulo(x_coordinate * y_coordinate, FIELD_PRIME)];
}

export function is_an_edwards25519_point_in_the_prime_order_subgroup(point) {
  return are_two_edwards25519_points_equal(multiply_an_edwards25519_point_by_a_scalar(point, GROUP_ORDER), EDWARDS25519_IDENTITY_POINT);
}

export function decode_32_octets_as_a_frost_group_element_or_refuse(encoded_octets) {
  // DeserializeElement of RFC 9591 Section 6.1: a point of the curve that is NOT the identity and lies in the prime-order subgroup.
  const point = decode_32_octets_as_an_edwards25519_point_or_refuse(encoded_octets);
  if (are_two_edwards25519_points_equal(point, EDWARDS25519_IDENTITY_POINT)) { throw new FrostRefused("group_element_is_the_identity", "the identity element is not a valid FROST group element"); }
  if (!is_an_edwards25519_point_in_the_prime_order_subgroup(point)) { throw new FrostRefused("group_element_not_in_the_prime_order_subgroup", "the point is not in the prime-order subgroup"); }
  return point;
}

export function encode_a_frost_group_element_or_refuse_the_identity(point) {
  // SerializeElement of RFC 9591 Section 6.1 (it refuses the identity element).
  if (are_two_edwards25519_points_equal(point, EDWARDS25519_IDENTITY_POINT)) { throw new FrostRefused("group_element_is_the_identity", "the identity element is not serialized by FROST"); }
  return encode_an_edwards25519_point_as_32_octets(point);
}

export function encode_a_scalar_as_32_little_endian_octets(scalar) {
  if (typeof scalar !== "bigint" || scalar < 0n || scalar >= GROUP_ORDER) { throw new FrostRefused("scalar_not_canonical", "a scalar is an integer from 0 to the group order minus 1"); }
  return convert_a_non_negative_bigint_to_little_endian_octets(scalar, 32);
}

export function decode_32_little_endian_octets_as_a_canonical_scalar_or_refuse(encoded_octets) {
  if (!(encoded_octets instanceof Uint8Array) || encoded_octets.length !== 32) { throw new FrostRefused("scalar_not_canonical", "an encoded scalar is exactly 32 octets"); }
  const scalar = convert_little_endian_octets_to_a_bigint(encoded_octets);
  if (scalar >= GROUP_ORDER) { throw new FrostRefused("scalar_not_canonical", "the scalar is not below the group order"); }
  return scalar;
}

// ------------------------------------------------------------------------------------------------------------------------------------------ hash functions of the ciphersuite

function sha512_of_octets(...octet_pieces) {
  const hash = createHash("sha512");
  for (const piece of octet_pieces) { hash.update(piece); }
  return hash.digest();
}

function reduce_a_little_endian_digest_modulo_the_group_order(digest_octets) {
  return convert_little_endian_octets_to_a_bigint(digest_octets) % GROUP_ORDER;
}

export function hash_to_scalar_h1_binding_factor(input_octets) {
  return reduce_a_little_endian_digest_modulo_the_group_order(sha512_of_octets(FROST_ED25519_SHA512_CONTEXT_STRING, Buffer.from("rho", "ascii"), input_octets));
}

export function hash_to_scalar_h2_signature_challenge(input_octets) {
  // No domain separator, so that the signature is an Ed25519 signature of RFC 8032 (RFC 9591 Section 6.1).
  return reduce_a_little_endian_digest_modulo_the_group_order(sha512_of_octets(input_octets));
}

export function hash_to_scalar_h3_nonce(input_octets) {
  return reduce_a_little_endian_digest_modulo_the_group_order(sha512_of_octets(FROST_ED25519_SHA512_CONTEXT_STRING, Buffer.from("nonce", "ascii"), input_octets));
}

export function hash_h4_message(input_octets) {
  return sha512_of_octets(FROST_ED25519_SHA512_CONTEXT_STRING, Buffer.from("msg", "ascii"), input_octets);
}

export function hash_h5_commitment_list(input_octets) {
  return sha512_of_octets(FROST_ED25519_SHA512_CONTEXT_STRING, Buffer.from("com", "ascii"), input_octets);
}

// ------------------------------------------------------------------------------------------------------------------------------------------ the participants' data

export function make_a_frost_signing_share(identifier, secret_share_scalar) {
  // identifier: 1 to maximum_participants. secret_share_scalar: f(identifier) of the dealer's polynomial; SECRET, never printed or logged (the object prints without it).
  const share = { identifier, secret_share_scalar };
  Object.defineProperty(share, "secret_share_scalar", { value: secret_share_scalar, enumerable: false });
  share.toJSON = () => ({ identifier, secret_share_scalar: "<secret>" });
  return share;
}

export class FrostRoundOneSecretNonces {
  // The two secret nonces of round one. They MUST be used for ONE signing only (RFC 9591 Section 5.1 and 5.2: reuse reveals the secret share), so they can be taken exactly once.
  #hiding_nonce_scalar;
  #binding_nonce_scalar;

  constructor(hiding_nonce_scalar, binding_nonce_scalar) {
    this.#hiding_nonce_scalar = hiding_nonce_scalar;
    this.#binding_nonce_scalar = binding_nonce_scalar;
  }

  toJSON() { return "FrostRoundOneSecretNonces(<secret>)"; }

  compute_the_commitment_octets_of_these_nonces_without_using_them_up() {
    // (hiding commitment, binding commitment): lets round two check the coordinator's list BEFORE the nonces are used; a refusal before any share is output reveals nothing.
    if (this.#hiding_nonce_scalar === null || this.#binding_nonce_scalar === null) {
      throw new FrostRefused("nonces_already_used", "these nonces were already used for a signature share; a participant makes fresh nonces for every signing");
    }
    return [encode_an_edwards25519_point_as_32_octets(multiply_the_edwards25519_base_point_by_a_scalar(this.#hiding_nonce_scalar)),
      encode_an_edwards25519_point_as_32_octets(multiply_the_edwards25519_base_point_by_a_scalar(this.#binding_nonce_scalar))];
  }

  take_both_nonces_for_exactly_one_signing_or_refuse() {
    if (this.#hiding_nonce_scalar === null || this.#binding_nonce_scalar === null) {
      throw new FrostRefused("nonces_already_used", "these nonces were already used for a signature share; a participant makes fresh nonces for every signing");
    }
    const taken = [this.#hiding_nonce_scalar, this.#binding_nonce_scalar];
    this.#hiding_nonce_scalar = null;
    this.#binding_nonce_scalar = null;
    return taken;
  }
}

function is_a_valid_participant_identifier(identifier) {
  return Number.isSafeInteger(identifier) && identifier >= 1 && identifier <= MAXIMUM_IDENTIFIER_OF_A_PARTICIPANT;
}

function pick_a_uniformly_random_bigint_below(exclusive_upper_bound) {
  // rejection sampling on 32 random octets (the bound is just under 2^253, so about one in eight draws is rejected after masking to 253 bits)
  for (;;) {
    const candidate = convert_little_endian_octets_to_a_bigint(randomBytes(32)) & ((1n << 253n) - 1n);
    if (candidate < exclusive_upper_bound) { return candidate; }
  }
}

// ------------------------------------------------------------------------------------------------------------------------------------------ key generation by a trusted dealer

export function derive_the_interpolating_value_of_one_participant(participant_identifiers, identifier) {
  // derive_interpolating_value of RFC 9591 Section 4.2: the Lagrange coefficient at 0 for `identifier` among the given distinct identifiers.
  if (!participant_identifiers.includes(identifier)) { throw new FrostRefused("identifier_not_among_the_participants", "the identifier is not in the list of participants"); }
  if (new Set(participant_identifiers).size !== participant_identifiers.length) { throw new FrostRefused("participants_not_distinct", "an identifier appears more than once in the list of participants"); }
  let numerator = 1n;
  let denominator = 1n;
  for (const other_identifier of participant_identifiers) {
    if (other_identifier === identifier) { continue; }
    numerator = modulo(numerator * BigInt(other_identifier), GROUP_ORDER);
    denominator = modulo(denominator * BigInt(other_identifier - identifier), GROUP_ORDER);
  }
  return modulo(numerator * modular_power(denominator, GROUP_ORDER - 2n, GROUP_ORDER), GROUP_ORDER);
}

export function deal_signing_shares_with_a_trusted_dealer({ minimum_participants, maximum_participants, group_secret_key_scalar = null, higher_polynomial_coefficients = null }) {
  // RFC 9591 Appendix C.1 (trusted_dealer_keygen). The two optional arguments exist so that a test can reproduce the vectors of RFC 9591 Appendix E.1; production use leaves both out.
  if (!Number.isSafeInteger(minimum_participants) || !Number.isSafeInteger(maximum_participants)) { throw new TypeError("the numbers of participants must be integers"); }
  if (minimum_participants < 2) { throw new FrostRefused("threshold_below_two", "a threshold of 1 is not a threshold: every participant would hold the group secret key"); }
  if (maximum_participants < minimum_participants) { throw new FrostRefused("maximum_below_minimum", "maximum_participants is below minimum_participants"); }
  if (maximum_participants > MAXIMUM_IDENTIFIER_OF_A_PARTICIPANT) { throw new FrostRefused("too_many_participants", "maximum_participants must be at most 2^32 - 1"); }
  let secret_key = group_secret_key_scalar;
  if (secret_key === null) { secret_key = 1n + pick_a_uniformly_random_bigint_below(GROUP_ORDER - 1n); }
  if (typeof secret_key !== "bigint" || secret_key < 1n || secret_key >= GROUP_ORDER) { throw new FrostRefused("scalar_not_canonical", "the group secret key is a non-zero scalar"); }
  let coefficients_above_the_constant = higher_polynomial_coefficients;
  if (coefficients_above_the_constant === null) {
    coefficients_above_the_constant = [];
    for (let position = 0; position < minimum_participants - 1; position += 1) { coefficients_above_the_constant.push(pick_a_uniformly_random_bigint_below(GROUP_ORDER)); }
  }
  if (coefficients_above_the_constant.length !== minimum_participants - 1 || coefficients_above_the_constant.some((coefficient) => typeof coefficient !== "bigint" || coefficient < 0n || coefficient >= GROUP_ORDER)) {
    throw new FrostRefused("polynomial_coefficients_invalid", "the polynomial needs minimum_participants - 1 canonical coefficients above the constant term");
  }
  const coefficients = [secret_key, ...coefficients_above_the_constant];
  const evaluate_the_polynomial = (at_identifier) => {
    let value = 0n;
    for (let position = coefficients.length - 1; position >= 0; position -= 1) { value = modulo(value * BigInt(at_identifier) + coefficients[position], GROUP_ORDER); }
    return value;
  };
  const shares = [];
  const public_keys = new Map();
  for (let identifier = 1; identifier <= maximum_participants; identifier += 1) {
    const share = make_a_frost_signing_share(identifier, evaluate_the_polynomial(identifier));
    shares.push(share);
    public_keys.set(identifier, encode_a_frost_group_element_or_refuse_the_identity(multiply_the_edwards25519_base_point_by_a_scalar(share.secret_share_scalar)));
  }
  const group_information = {
    minimum_participants, maximum_participants, group_public_key_octets: encode_a_frost_group_element_or_refuse_the_identity(multiply_the_edwards25519_base_point_by_a_scalar(secret_key)),
    public_key_octets_of_each_participant_by_identifier: public_keys };
  return [group_information, shares];
}

// ------------------------------------------------------------------------------------------------------------------------------------------ round one

function generate_one_nonce_from_randomness_and_the_secret_share(randomness_octets, secret_share_scalar) {
  // nonce_generate of RFC 9591 Section 4.1: H3(random_bytes(32) || SerializeScalar(secret)).
  return hash_to_scalar_h3_nonce(Buffer.concat([randomness_octets, encode_a_scalar_as_32_little_endian_octets(secret_share_scalar)]));
}

export function make_round_one_secret_nonces_and_public_commitment({ identifier, secret_share_scalar, hiding_nonce_randomness_octets = null, binding_nonce_randomness_octets = null }) {
  // commit of RFC 9591 Section 5.1. The two optional randomness arguments exist for the vectors of Appendix E.1; production use leaves them out (32 fresh random octets each).
  if (!is_a_valid_participant_identifier(identifier)) { throw new FrostRefused("identifier_invalid", "an identifier is an integer from 1 to 2^32 - 1"); }
  const hiding_randomness = hiding_nonce_randomness_octets === null ? randomBytes(32) : hiding_nonce_randomness_octets;
  const binding_randomness = binding_nonce_randomness_octets === null ? randomBytes(32) : binding_nonce_randomness_octets;
  if (hiding_randomness.length !== 32 || binding_randomness.length !== 32) { throw new FrostRefused("nonce_randomness_invalid", "the randomness of a nonce is exactly 32 octets"); }
  const hiding_nonce = generate_one_nonce_from_randomness_and_the_secret_share(hiding_randomness, secret_share_scalar);
  const binding_nonce = generate_one_nonce_from_randomness_and_the_secret_share(binding_randomness, secret_share_scalar);
  const commitment = {
    identifier, hiding_nonce_commitment_octets: encode_a_frost_group_element_or_refuse_the_identity(multiply_the_edwards25519_base_point_by_a_scalar(hiding_nonce)),
    binding_nonce_commitment_octets: encode_a_frost_group_element_or_refuse_the_identity(multiply_the_edwards25519_base_point_by_a_scalar(binding_nonce)) };
  return [new FrostRoundOneSecretNonces(hiding_nonce, binding_nonce), commitment];
}

// ------------------------------------------------------------------------------------------------------------------------------------------ helpers shared by rounds two and aggregation

export function check_and_decode_the_commitment_list_or_refuse(commitments, minimum_participants) {
  // (exported so that gate C7.4 can compute the binding factors of RFC 9591 Appendix E.1 on their own and compare them with the vector; the Python module's private function of the same name serves the same gate)
  // The list MUST be sorted in ascending order by identifier (RFC 9591 Section 4.3); here it must also have distinct identifiers, valid elements, and at least the threshold's number of entries.
  if (!Array.isArray(commitments) || commitments.length === 0) { throw new FrostRefused("commitment_list_empty", "the list of commitments is empty"); }
  const identifiers_in_order = commitments.map((commitment) => commitment.identifier);
  for (const identifier of identifiers_in_order) {
    if (!is_a_valid_participant_identifier(identifier)) { throw new FrostRefused("identifier_invalid", "an identifier is an integer from 1 to 2^32 - 1"); }
  }
  if (new Set(identifiers_in_order).size !== identifiers_in_order.length) { throw new FrostRefused("participants_not_distinct", "an identifier appears more than once in the list of commitments"); }
  for (let position = 1; position < identifiers_in_order.length; position += 1) {
    if (identifiers_in_order[position - 1] > identifiers_in_order[position]) {
      throw new FrostRefused("commitment_list_not_sorted_by_identifier", "the list of commitments must be sorted in ascending order by identifier");
    }
  }
  if (minimum_participants !== null && commitments.length < minimum_participants) {
    throw new FrostRefused("fewer_participants_than_the_threshold", "fewer commitments than the threshold: no valid signature can result");
  }
  const hiding_points_by_identifier = new Map();
  const binding_points_by_identifier = new Map();
  const encoded_pieces = [];
  for (const commitment of commitments) {
    hiding_points_by_identifier.set(commitment.identifier, decode_32_octets_as_a_frost_group_element_or_refuse(commitment.hiding_nonce_commitment_octets));
    binding_points_by_identifier.set(commitment.identifier, decode_32_octets_as_a_frost_group_element_or_refuse(commitment.binding_nonce_commitment_octets));
    encoded_pieces.push(Buffer.concat([encode_a_scalar_as_32_little_endian_octets(BigInt(commitment.identifier)), commitment.hiding_nonce_commitment_octets, commitment.binding_nonce_commitment_octets]));
  }
  return { identifiers_in_order, hiding_points_by_identifier, binding_points_by_identifier, encoded_list_octets: Buffer.concat(encoded_pieces) };
}

export function compute_the_binding_factor_of_each_participant(group_public_key_octets, checked_commitment_list, message_octets) {
  // compute_binding_factors of RFC 9591 Section 4.4.
  const input_prefix = Buffer.concat([group_public_key_octets, hash_h4_message(message_octets), hash_h5_commitment_list(checked_commitment_list.encoded_list_octets)]);
  const binding_factors = new Map();
  for (const identifier of checked_commitment_list.identifiers_in_order) {
    binding_factors.set(identifier, hash_to_scalar_h1_binding_factor(Buffer.concat([input_prefix, encode_a_scalar_as_32_little_endian_octets(BigInt(identifier))])));
  }
  return binding_factors;
}

export function compute_the_group_commitment(checked_commitment_list, binding_factors_by_identifier) {
  // compute_group_commitment of RFC 9591 Section 4.5.
  let group_commitment = EDWARDS25519_IDENTITY_POINT;
  for (const identifier of checked_commitment_list.identifiers_in_order) {
    const scaled_binding_point = multiply_an_edwards25519_point_by_a_scalar(checked_commitment_list.binding_points_by_identifier.get(identifier), binding_factors_by_identifier.get(identifier));
    group_commitment = add_two_edwards25519_points(add_two_edwards25519_points(group_commitment, checked_commitment_list.hiding_points_by_identifier.get(identifier)), scaled_binding_point);
  }
  return group_commitment;
}

export function compute_the_signature_challenge(group_commitment_octets, group_public_key_octets, message_octets) {
  // compute_challenge of RFC 9591 Section 4.6.
  return hash_to_scalar_h2_signature_challenge(Buffer.concat([group_commitment_octets, group_public_key_octets, message_octets]));
}

function prepare_everything_that_rounds_two_and_aggregation_share(group_public_key_octets, commitments, message_octets, minimum_participants) {
  decode_32_octets_as_a_frost_group_element_or_refuse(group_public_key_octets);
  if (!(message_octets instanceof Uint8Array)) { throw new TypeError("the message must be bytes"); }
  const checked_list = check_and_decode_the_commitment_list_or_refuse(commitments, minimum_participants);
  const binding_factors = compute_the_binding_factor_of_each_participant(group_public_key_octets, checked_list, message_octets);
  const group_commitment_octets = encode_a_frost_group_element_or_refuse_the_identity(compute_the_group_commitment(checked_list, binding_factors));
  const challenge = compute_the_signature_challenge(group_commitment_octets, group_public_key_octets, message_octets);
  return [checked_list, binding_factors, group_commitment_octets, challenge];
}

// ------------------------------------------------------------------------------------------------------------------------------------------ round two

export function make_round_two_signature_share({ identifier, secret_share_scalar, group_public_key_octets, secret_nonces, message_octets, commitments, minimum_participants = null }) {
  // sign of RFC 9591 Section 5.2: z_i = hiding_nonce + binding_nonce * binding_factor + lambda_i * sk_i * challenge. Every refusal happens BEFORE the nonces are used up: the commitment list must be
  // valid and must hold this participant's own commitment exactly as its nonces make it (RFC 9591 Section 5.2).
  const [checked_list, binding_factors, , challenge] = prepare_everything_that_rounds_two_and_aggregation_share(group_public_key_octets, commitments, message_octets, minimum_participants);
  if (!checked_list.identifiers_in_order.includes(identifier)) { throw new FrostRefused("own_commitment_missing", "this participant's identifier is not in the list of commitments"); }
  const own_entry = commitments[checked_list.identifiers_in_order.indexOf(identifier)];
  const [own_hiding_octets, own_binding_octets] = secret_nonces.compute_the_commitment_octets_of_these_nonces_without_using_them_up();
  if (!Buffer.from(own_entry.hiding_nonce_commitment_octets).equals(own_hiding_octets) || !Buffer.from(own_entry.binding_nonce_commitment_octets).equals(own_binding_octets)) {
    throw new FrostRefused("own_commitment_differs", "the commitment listed for this participant is not the one its nonces make");
  }
  const [hiding_nonce_scalar, binding_nonce_scalar] = secret_nonces.take_both_nonces_for_exactly_one_signing_or_refuse();
  const interpolating_value = derive_the_interpolating_value_of_one_participant(checked_list.identifiers_in_order, identifier);
  return modulo(hiding_nonce_scalar + binding_nonce_scalar * binding_factors.get(identifier) + modulo(interpolating_value * secret_share_scalar, GROUP_ORDER) * challenge, GROUP_ORDER);
}

// ------------------------------------------------------------------------------------------------------------------------------------------ the coordinator

export function verify_one_signature_share({ identifier, public_key_octets_of_this_participant, signature_share_scalar, commitments, group_public_key_octets, message_octets }) {
  // verify_signature_share of RFC 9591 Section 5.3: g^z_i == comm_share + PK_i^(challenge * lambda_i). false for a wrong share; it throws only for malformed inputs.
  const [checked_list, binding_factors, , challenge] = prepare_everything_that_rounds_two_and_aggregation_share(group_public_key_octets, commitments, message_octets, null);
  if (!checked_list.identifiers_in_order.includes(identifier)) { throw new FrostRefused("identifier_not_among_the_participants", "the identifier is not in the list of commitments"); }
  if (typeof signature_share_scalar !== "bigint" || signature_share_scalar < 0n || signature_share_scalar >= GROUP_ORDER) { return false; }
  const public_point = decode_32_octets_as_a_frost_group_element_or_refuse(public_key_octets_of_this_participant);
  const commitment_share = add_two_edwards25519_points(checked_list.hiding_points_by_identifier.get(identifier),
    multiply_an_edwards25519_point_by_a_scalar(checked_list.binding_points_by_identifier.get(identifier), binding_factors.get(identifier)));
  const interpolating_value = derive_the_interpolating_value_of_one_participant(checked_list.identifiers_in_order, identifier);
  const left_side = multiply_the_edwards25519_base_point_by_a_scalar(signature_share_scalar);
  const right_side = add_two_edwards25519_points(commitment_share, multiply_an_edwards25519_point_by_a_scalar(public_point, modulo(challenge * interpolating_value, GROUP_ORDER)));
  return are_two_edwards25519_points_equal(left_side, right_side);
}

export function find_the_identifiers_whose_signature_shares_are_invalid({ group_information, commitments, message_octets, signature_shares_by_identifier }) {
  // The identifiable abort of RFC 9591 Section 5.4: checks every share on its own and names the participants whose share is wrong (the application decides what to do with them).
  const identifiers = [...signature_shares_by_identifier.keys()].sort((first, second) => first - second);
  return identifiers.filter((identifier) => !verify_one_signature_share({
    identifier, public_key_octets_of_this_participant: group_information.public_key_octets_of_each_participant_by_identifier.get(identifier),
    signature_share_scalar: signature_shares_by_identifier.get(identifier), commitments, group_public_key_octets: group_information.group_public_key_octets, message_octets }));
}

export function aggregate_signature_shares_into_an_ed25519_signature({ group_information, commitments, message_octets, signature_shares_by_identifier }) {
  // aggregate of RFC 9591 Section 5.3, followed by the check the RFC asks the coordinator to make ("SHOULD verify this signature using the group public key before publishing"):
  // a signature that does not verify is never returned (FrostRefused `aggregate_signature_does_not_verify`).
  const [checked_list, , group_commitment_octets] = prepare_everything_that_rounds_two_and_aggregation_share(
    group_information.group_public_key_octets, commitments, message_octets, group_information.minimum_participants);
  const given_identifiers = [...signature_shares_by_identifier.keys()].sort((first, second) => first - second);
  if (given_identifiers.length !== checked_list.identifiers_in_order.length || given_identifiers.some((identifier, position) => identifier !== checked_list.identifiers_in_order[position])) {
    throw new FrostRefused("shares_do_not_match_the_participants", "there must be exactly one signature share for each participant in the list of commitments");
  }
  let total = 0n;
  for (const identifier of checked_list.identifiers_in_order) {
    const share = signature_shares_by_identifier.get(identifier);
    if (typeof share !== "bigint" || share < 0n || share >= GROUP_ORDER) { throw new FrostRefused("scalar_not_canonical", "a signature share is not a canonical scalar"); }
    total = modulo(total + share, GROUP_ORDER);
  }
  const signature_octets = Buffer.concat([group_commitment_octets, encode_a_scalar_as_32_little_endian_octets(total)]);
  if (!verify_an_ed25519_signature_with_the_cofactored_equation_of_rfc_9591(group_information.group_public_key_octets, message_octets, signature_octets)) {
    throw new FrostRefused("aggregate_signature_does_not_verify", "at least one signature share is wrong");
  }
  return signature_octets;
}

export function verify_an_ed25519_signature_with_the_cofactored_equation_of_rfc_9591(public_key_octets, message_octets, signature_octets) {
  // RFC 8032 Section 5.1.7 with the group equation [8][z]B = [8]R + [8][c]PK that RFC 9591 Section 6.1 requires. Returns false (never throws) for anything malformed.
  try {
    if (signature_octets.length !== 64 || public_key_octets.length !== 32) { return false; }
    const commitment_point = decode_32_octets_as_an_edwards25519_point_or_refuse(Buffer.from(signature_octets.subarray(0, 32)));
    const public_point = decode_32_octets_as_an_edwards25519_point_or_refuse(Buffer.from(public_key_octets));
    const response = convert_little_endian_octets_to_a_bigint(Buffer.from(signature_octets.subarray(32)));
    if (response >= GROUP_ORDER) { return false; }
    const challenge = hash_to_scalar_h2_signature_challenge(Buffer.concat([Buffer.from(signature_octets.subarray(0, 32)), Buffer.from(public_key_octets), Buffer.from(message_octets)]));
    const left_side = multiply_an_edwards25519_point_by_a_scalar(multiply_the_edwards25519_base_point_by_a_scalar(response), 8n);
    const right_side = multiply_an_edwards25519_point_by_a_scalar(add_two_edwards25519_points(commitment_point, multiply_an_edwards25519_point_by_a_scalar(public_point, challenge)), 8n);
    return are_two_edwards25519_points_equal(left_side, right_side);
  } catch (problem) {
    if (problem instanceof FrostRefused) { return false; }
    throw problem;
  }
}
