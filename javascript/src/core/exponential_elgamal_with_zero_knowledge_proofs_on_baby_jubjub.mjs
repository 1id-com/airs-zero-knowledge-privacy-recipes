// Exponential ElGamal over the prime-order subgroup of Baby Jubjub, and the zero-knowledge proofs that a secret ballot (R11) needs. Mirror of the Python module of the same name: read its description
// there (the group, the encryption, the zero-or-one proof of Cramer, Damgard and Schoenmakers, the equality-of-discrete-logarithms proof of Chaum and Pedersen, the transcript hash, the limits).
// Differences of form only: points are arrays [x, y] of BigInt, scalars and messages are BigInt (a message may also be given as an integer Number), octet strings are Buffers, functions with several
// named inputs take one options object, and a proof is a frozen plain object with the same four (or two) field names as the Python tuple. The verify functions return false for malformed input.
import { createHash, randomBytes } from "node:crypto";
import { add_two_baby_jubjub_points, is_point_on_baby_jubjub_curve, multiply_baby_jubjub_point_by_unreduced_scalar } from "./baby_jubjub_embedded_curve_arithmetic.mjs";
import {
  BABY_JUBJUB_BASE8_GENERATOR_OF_THE_PRIME_SUBGROUP, BABY_JUBJUB_NEUTRAL_POINT, BABY_JUBJUB_PRIME_SUBGROUP_ORDER_L, BN254_SCALAR_FIELD_PRIME } from "./bn254_field_and_baby_jubjub_constants.mjs";

export const GROUP_ORDER_L = BABY_JUBJUB_PRIME_SUBGROUP_ORDER_L;
export const GENERATOR_POINT_G = BABY_JUBJUB_BASE8_GENERATOR_OF_THE_PRIME_SUBGROUP;
export const NEUTRAL_POINT = BABY_JUBJUB_NEUTRAL_POINT;
export const ZERO_OR_ONE_PROOF_LABEL_TEXT = "airs-zkpr-v1/elgamal-zero-or-one-proof";
export const EQUALITY_OF_DISCRETE_LOGARITHMS_PROOF_LABEL_TEXT = "airs-zkpr-v1/elgamal-equality-of-discrete-logarithms-proof";
export const OCTETS_OF_AN_ENCODED_POINT = 64;
export const OCTETS_OF_AN_ENCODED_SCALAR = 32;

export class ElGamalRefused extends Error {
  // An input is malformed (a point outside the group, a scalar that is not canonical, a message out of range). `reason_code` is a short stable word (the same words as in Python); no secret in a message.
  constructor(reason_code, safe_message) {
    super(`${reason_code}: ${safe_message}`);
    this.name = "ElGamalRefused";
    this.reason_code = reason_code;
    this.safe_message = safe_message;
  }
}

// ------------------------------------------------------------------------------------------------------------------------------------------ group helpers

export function are_two_points_equal(first_point, second_point) {
  return first_point[0] === second_point[0] && first_point[1] === second_point[1];
}

export function negate_a_point(point) {
  return [(BN254_SCALAR_FIELD_PRIME - point[0]) % BN254_SCALAR_FIELD_PRIME, point[1]];
}

export function subtract_one_point_from_another(minuend, subtrahend) {
  return add_two_baby_jubjub_points(minuend, negate_a_point(subtrahend));
}

export function multiply_a_point_by_a_scalar_modulo_the_group_order(point, scalar) {
  return multiply_baby_jubjub_point_by_unreduced_scalar(point, ((scalar % GROUP_ORDER_L) + GROUP_ORDER_L) % GROUP_ORDER_L);
}

export function pick_a_uniformly_random_scalar_from_one_to_the_order_minus_one() {
  // Rejection sampling on random octets from the operating system (no modulo bias), the counterpart of Python's 1 + secrets.randbelow(l - 1).
  const exclusive_upper_bound = GROUP_ORDER_L - 1n;
  const number_of_bits = exclusive_upper_bound.toString(2).length;
  const number_of_octets = Math.ceil(number_of_bits / 8);
  const number_of_surplus_bits = BigInt(number_of_octets * 8 - number_of_bits);
  for (;;) {
    const candidate = BigInt("0x" + randomBytes(number_of_octets).toString("hex")) >> number_of_surplus_bits;
    if (candidate < exclusive_upper_bound) { return 1n + candidate; }
  }
}

export function is_a_point_of_the_prime_order_subgroup(point) {
  // On the curve, coordinates below the field prime, and l times the point is the neutral element (the neutral element itself passes).
  if (!(Array.isArray(point) && point.length === 2 && point.every((coordinate) => typeof coordinate === "bigint" && coordinate >= 0n && coordinate < BN254_SCALAR_FIELD_PRIME))) { return false; }
  if (!is_point_on_baby_jubjub_curve(point)) { return false; }
  return are_two_points_equal(multiply_baby_jubjub_point_by_unreduced_scalar(point, GROUP_ORDER_L), NEUTRAL_POINT);
}

function write_a_bigint_as_32_octets(value) {
  return Buffer.from(value.toString(16).padStart(64, "0"), "hex");
}

export function encode_a_point_as_64_octets(point) {
  return Buffer.concat([write_a_bigint_as_32_octets(point[0]), write_a_bigint_as_32_octets(point[1])]);
}

export function decode_64_octets_as_a_group_point_or_refuse(octets, may_be_the_neutral_element = false) {
  if (!(octets instanceof Uint8Array) || octets.length !== OCTETS_OF_AN_ENCODED_POINT) { throw new ElGamalRefused("point_malformed", "a point is 64 octets"); }
  const buffer = Buffer.from(octets);
  const point = [BigInt("0x" + buffer.subarray(0, 32).toString("hex")), BigInt("0x" + buffer.subarray(32).toString("hex"))];
  if (!is_a_point_of_the_prime_order_subgroup(point)) { throw new ElGamalRefused("point_not_in_the_group", "a point must be on the curve and in the prime-order subgroup"); }
  if (are_two_points_equal(point, NEUTRAL_POINT) && !may_be_the_neutral_element) { throw new ElGamalRefused("point_is_the_neutral_element", "the neutral element is not accepted here"); }
  return point;
}

export function encode_a_scalar_as_32_octets(scalar) {
  if (!(typeof scalar === "bigint" && scalar >= 0n && scalar < GROUP_ORDER_L)) { throw new ElGamalRefused("scalar_not_canonical", "a scalar is an integer from 0 to l - 1"); }
  return write_a_bigint_as_32_octets(scalar);
}

export function decode_32_octets_as_a_canonical_scalar_or_refuse(octets) {
  if (!(octets instanceof Uint8Array) || octets.length !== OCTETS_OF_AN_ENCODED_SCALAR) { throw new ElGamalRefused("scalar_malformed", "a scalar is 32 octets"); }
  const scalar = BigInt("0x" + Buffer.from(octets).toString("hex"));
  if (scalar >= GROUP_ORDER_L) { throw new ElGamalRefused("scalar_not_canonical", "a scalar is below l"); }
  return scalar;
}

export function hash_the_transcript_to_a_scalar(label_text, items) {
  // Two SHA-256 values over the length-prefixed items (prefix octet 0x01 and 0x02), read as one 512-bit number, reduced modulo l.
  const pieces = [Buffer.from(label_text, "ascii"), Buffer.from([0])];
  for (const item of items) {
    const length_prefix = Buffer.alloc(4);
    length_prefix.writeUInt32BE(item.length);
    pieces.push(length_prefix, Buffer.from(item));
  }
  const transcript = Buffer.concat(pieces);
  const first_digest = createHash("sha256").update(Buffer.concat([Buffer.from([1]), transcript])).digest();
  const second_digest = createHash("sha256").update(Buffer.concat([Buffer.from([2]), transcript])).digest();
  return BigInt("0x" + Buffer.concat([first_digest, second_digest]).toString("hex")) % GROUP_ORDER_L;
}

// ------------------------------------------------------------------------------------------------------------------------------------------ exponential ElGamal

export function derive_the_public_key_of_a_tally_secret_key(secret_key_scalar) {
  if (!(typeof secret_key_scalar === "bigint" && secret_key_scalar >= 1n && secret_key_scalar < GROUP_ORDER_L)) { throw new ElGamalRefused("scalar_not_canonical", "a secret key is an integer from 1 to l - 1"); }
  return multiply_baby_jubjub_point_by_unreduced_scalar(GENERATOR_POINT_G, secret_key_scalar);
}

export function encrypt_a_small_message_with_given_randomness(tally_public_key, message, randomness_scalar) {
  // (r G, m G + r H). The randomness is a secret of the encryptor: whoever learns it learns m (a receipt; see the limits of R11). The message is a BigInt or an integer Number.
  const message_as_bigint = typeof message === "number" && Number.isInteger(message) ? BigInt(message) : message;
  if (!(typeof message_as_bigint === "bigint" && message_as_bigint >= 0n && message_as_bigint < GROUP_ORDER_L)) { throw new ElGamalRefused("message_out_of_range", "a message is a whole number from 0 to l - 1"); }
  if (!(typeof randomness_scalar === "bigint" && randomness_scalar >= 1n && randomness_scalar < GROUP_ORDER_L)) { throw new ElGamalRefused("scalar_not_canonical", "the randomness is an integer from 1 to l - 1"); }
  const message_point = multiply_baby_jubjub_point_by_unreduced_scalar(GENERATOR_POINT_G, message_as_bigint);
  return Object.freeze({
    c1: multiply_baby_jubjub_point_by_unreduced_scalar(GENERATOR_POINT_G, randomness_scalar),
    c2: add_two_baby_jubjub_points(message_point, multiply_baby_jubjub_point_by_unreduced_scalar(tally_public_key, randomness_scalar))});
}

export function add_two_ciphertexts(first, second) {
  return Object.freeze({ c1: add_two_baby_jubjub_points(first.c1, second.c1), c2: add_two_baby_jubjub_points(first.c2, second.c2) });
}

export function sum_the_ciphertexts(ciphertexts) {
  let total = Object.freeze({ c1: NEUTRAL_POINT, c2: NEUTRAL_POINT });
  for (const ciphertext of ciphertexts) { total = add_two_ciphertexts(total, ciphertext); }
  return total;
}

export function find_the_small_message_that_a_point_encodes(message_point, largest_message_to_try) {
  // The m (an integer Number) from 0 to `largest_message_to_try` with m G == message_point, or null. Linear search: a tally never needs more than the number of ballots.
  let candidate = NEUTRAL_POINT;
  for (let message = 0; message <= largest_message_to_try; message += 1) {
    if (are_two_points_equal(candidate, message_point)) { return message; }
    candidate = add_two_baby_jubjub_points(candidate, GENERATOR_POINT_G);
  }
  return null;
}

export function decrypt_a_ciphertext_with_the_secret_key_to_a_message_point(secret_key_scalar, ciphertext) {
  // m G = C2 - x C1 (for a tally authority's NEVER-assembled key use the threshold decryption of the R11 recipe instead).
  return subtract_one_point_from_another(ciphertext.c2, multiply_a_point_by_a_scalar_modulo_the_group_order(ciphertext.c1, secret_key_scalar));
}

// ------------------------------------------------------------------------------------------------------------------------------------------ proof that a ciphertext encrypts 0 or 1

function compute_the_challenge_hash_of_a_zero_or_one_proof(tally_public_key, ciphertext, commitments, context_octets) {
  return hash_the_transcript_to_a_scalar(ZERO_OR_ONE_PROOF_LABEL_TEXT, [
    context_octets, encode_a_point_as_64_octets(tally_public_key), encode_a_point_as_64_octets(ciphertext.c1), encode_a_point_as_64_octets(ciphertext.c2),
    ...commitments.map((commitment) => encode_a_point_as_64_octets(commitment))]);
}

function compute_the_second_point_of_one_branch(ciphertext, branch_bit) {
  // C2 - b G: for the right branch this is r H.
  return branch_bit === 0 ? ciphertext.c2 : subtract_one_point_from_another(ciphertext.c2, GENERATOR_POINT_G);
}

export function prove_that_a_ciphertext_encrypts_zero_or_one({ tally_public_key, ciphertext, message_bit, randomness_scalar, context_octets }) {
  // The prover knows the bit and the randomness of `ciphertext` = encrypt(message_bit, randomness). The true branch gets a fresh commitment, the other branch is simulated.
  const bit = message_bit === 0n ? 0 : (message_bit === 1n ? 1 : message_bit);
  if (bit !== 0 && bit !== 1) { throw new ElGamalRefused("message_out_of_range", "only a 0 or a 1 can be proved to be a 0 or a 1"); }
  const true_branch = bit;
  const false_branch = 1 - bit;
  const simulated_challenge = pick_a_uniformly_random_scalar_from_one_to_the_order_minus_one();
  const simulated_response = pick_a_uniformly_random_scalar_from_one_to_the_order_minus_one();
  const commitment_nonce = pick_a_uniformly_random_scalar_from_one_to_the_order_minus_one();
  const commitments_by_branch = [null, null];
  // the simulated branch: a1 = z G - e C1, a2 = z H - e (C2 - b G)
  commitments_by_branch[false_branch] = [
    subtract_one_point_from_another(multiply_a_point_by_a_scalar_modulo_the_group_order(GENERATOR_POINT_G, simulated_response), multiply_a_point_by_a_scalar_modulo_the_group_order(ciphertext.c1, simulated_challenge)),
    subtract_one_point_from_another(multiply_a_point_by_a_scalar_modulo_the_group_order(tally_public_key, simulated_response),
                                    multiply_a_point_by_a_scalar_modulo_the_group_order(compute_the_second_point_of_one_branch(ciphertext, false_branch), simulated_challenge))];
  // the true branch: a1 = w G, a2 = w H
  commitments_by_branch[true_branch] = [multiply_a_point_by_a_scalar_modulo_the_group_order(GENERATOR_POINT_G, commitment_nonce), multiply_a_point_by_a_scalar_modulo_the_group_order(tally_public_key, commitment_nonce)];
  const total_challenge = compute_the_challenge_hash_of_a_zero_or_one_proof(
    tally_public_key, ciphertext, [commitments_by_branch[0][0], commitments_by_branch[0][1], commitments_by_branch[1][0], commitments_by_branch[1][1]], context_octets);
  const true_challenge = (((total_challenge - simulated_challenge) % GROUP_ORDER_L) + GROUP_ORDER_L) % GROUP_ORDER_L;
  const true_response = (commitment_nonce + true_challenge * randomness_scalar) % GROUP_ORDER_L;
  const challenges = [null, null];
  const responses = [null, null];
  challenges[true_branch] = true_challenge;
  challenges[false_branch] = simulated_challenge;
  responses[true_branch] = true_response;
  responses[false_branch] = simulated_response;
  return Object.freeze({
    challenge_of_the_branch_for_zero: challenges[0], challenge_of_the_branch_for_one: challenges[1], response_of_the_branch_for_zero: responses[0], response_of_the_branch_for_one: responses[1]});
}

export function verify_that_a_ciphertext_encrypts_zero_or_one({ tally_public_key, ciphertext, proof, context_octets }) {
  // True only for a proof made for exactly this key, ciphertext and context. Never throws for malformed input: it is false.
  try {
    const scalars = [proof.challenge_of_the_branch_for_zero, proof.challenge_of_the_branch_for_one, proof.response_of_the_branch_for_zero, proof.response_of_the_branch_for_one];
    if (!scalars.every((value) => typeof value === "bigint" && value >= 0n && value < GROUP_ORDER_L)) { return false; }
    const scalars_by_branch = [[scalars[0], scalars[2]], [scalars[1], scalars[3]]];
    const commitments = [];
    for (const branch_bit of [0, 1]) {
      const [challenge, response] = scalars_by_branch[branch_bit];
      commitments.push(subtract_one_point_from_another(multiply_a_point_by_a_scalar_modulo_the_group_order(GENERATOR_POINT_G, response), multiply_a_point_by_a_scalar_modulo_the_group_order(ciphertext.c1, challenge)));
      commitments.push(subtract_one_point_from_another(multiply_a_point_by_a_scalar_modulo_the_group_order(tally_public_key, response),
                                                       multiply_a_point_by_a_scalar_modulo_the_group_order(compute_the_second_point_of_one_branch(ciphertext, branch_bit), challenge)));
    }
    const expected_total_challenge = compute_the_challenge_hash_of_a_zero_or_one_proof(tally_public_key, ciphertext, commitments, context_octets);
    return (scalars[0] + scalars[1]) % GROUP_ORDER_L === expected_total_challenge;
  } catch (error) {
    if (error instanceof ElGamalRefused || error instanceof TypeError || error instanceof RangeError) { return false; }
    throw error;
  }
}

// ------------------------------------------------------------------------------------------------------------------------------------------ proof of equality of discrete logarithms

function compute_the_challenge_hash_of_an_equality_proof(first_base, second_base, first_image, second_image, first_commitment, second_commitment, context_octets) {
  return hash_the_transcript_to_a_scalar(EQUALITY_OF_DISCRETE_LOGARITHMS_PROOF_LABEL_TEXT, [
    context_octets, ...[first_base, second_base, first_image, second_image, first_commitment, second_commitment].map((point) => encode_a_point_as_64_octets(point))]);
}

export function prove_equality_of_discrete_logarithms({ first_base, second_base, first_image, second_image, witness_scalar, context_octets }) {
  // The prover knows w with first_image = w first_base and second_image = w second_base.
  const nonce = pick_a_uniformly_random_scalar_from_one_to_the_order_minus_one();
  const first_commitment = multiply_a_point_by_a_scalar_modulo_the_group_order(first_base, nonce);
  const second_commitment = multiply_a_point_by_a_scalar_modulo_the_group_order(second_base, nonce);
  const challenge = compute_the_challenge_hash_of_an_equality_proof(first_base, second_base, first_image, second_image, first_commitment, second_commitment, context_octets);
  return Object.freeze({ challenge, response: (nonce + challenge * witness_scalar) % GROUP_ORDER_L });
}

export function verify_equality_of_discrete_logarithms({ first_base, second_base, first_image, second_image, proof, context_octets }) {
  try {
    if (!([proof.challenge, proof.response].every((value) => typeof value === "bigint" && value >= 0n && value < GROUP_ORDER_L))) { return false; }
    const first_commitment = subtract_one_point_from_another(multiply_a_point_by_a_scalar_modulo_the_group_order(first_base, proof.response), multiply_a_point_by_a_scalar_modulo_the_group_order(first_image, proof.challenge));
    const second_commitment = subtract_one_point_from_another(multiply_a_point_by_a_scalar_modulo_the_group_order(second_base, proof.response), multiply_a_point_by_a_scalar_modulo_the_group_order(second_image, proof.challenge));
    return proof.challenge === compute_the_challenge_hash_of_an_equality_proof(first_base, second_base, first_image, second_image, first_commitment, second_commitment, context_octets);
  } catch (error) {
    if (error instanceof ElGamalRefused || error instanceof TypeError || error instanceof RangeError) { return false; }
    throw error;
  }
}
