// RSA Blind Signatures, the four RSABSSA-SHA384-... variants of RFC 9474 (Section 4 and 5), over the RSASSA-PSS encoding of RFC 8017 (Section 9.1: EMSA-PSS with SHA-384 and MGF1(SHA-384)).
// Mirror of the Python module of the same name; see it for the full explanation (recipe R13). In short: a mint signs a message that it never sees; the finished token is an ordinary
// RSASSA-PSS signature that any standard verifier accepts (Node's `crypto` is the independent check in gate C7.5). Oracles: the four test vectors of RFC 9474 Appendix A.
// emBits is modBits - 1 (RFC 8017), see the note of the Python module. NOT constant-time (a proof of concept: DECISIONS F57).
import { createHash, randomBytes, timingSafeEqual } from "node:crypto";

export const HASH_OCTET_COUNT = 48; // SHA-384
export const PREFIX_OCTET_COUNT_OF_A_RANDOMIZED_MESSAGE = 32;

export class BlindSignatureRefused extends Error {
  // A blind signature input was refused. `reason_code` is a short stable word (never contains a secret); the same words are used by the Python module.
  constructor(reason_code, safe_message) {
    super(`${reason_code}: ${safe_message}`);
    this.name = "BlindSignatureRefused";
    this.reason_code = reason_code;
    this.safe_message = safe_message;
  }
}

export const RSABSSA_VARIANTS_BY_NAME = Object.freeze({
  "RSABSSA-SHA384-PSS-Randomized": Object.freeze({ variant_name: "RSABSSA-SHA384-PSS-Randomized", salt_length_in_octets: 48, message_is_randomized_with_a_32_octet_prefix: true }),
  "RSABSSA-SHA384-PSSZERO-Randomized": Object.freeze({ variant_name: "RSABSSA-SHA384-PSSZERO-Randomized", salt_length_in_octets: 0, message_is_randomized_with_a_32_octet_prefix: true }),
  "RSABSSA-SHA384-PSS-Deterministic": Object.freeze({ variant_name: "RSABSSA-SHA384-PSS-Deterministic", salt_length_in_octets: 48, message_is_randomized_with_a_32_octet_prefix: false }),
  "RSABSSA-SHA384-PSSZERO-Deterministic": Object.freeze({ variant_name: "RSABSSA-SHA384-PSSZERO-Deterministic", salt_length_in_octets: 0, message_is_randomized_with_a_32_octet_prefix: false }) });

export function look_up_a_rsabssa_variant_or_refuse(variant_name) {
  if (typeof variant_name !== "string" || !Object.prototype.hasOwnProperty.call(RSABSSA_VARIANTS_BY_NAME, variant_name)) {
    throw new BlindSignatureRefused("variant_unknown", "the variant is not one of the four RSABSSA-SHA384 variants of RFC 9474");
  }
  return RSABSSA_VARIANTS_BY_NAME[variant_name];
}

// ------------------------------------------------------------------------------------------------------------------------------------------ integers

function modulo(value, modulus) {
  return ((value % modulus) + modulus) % modulus;
}

export function modular_power(base, exponent, modulus) {
  let result = 1n;
  let current_square = modulo(base, modulus);
  let remaining_exponent = exponent;
  while (remaining_exponent > 0n) {
    if (remaining_exponent & 1n) { result = (result * current_square) % modulus; }
    current_square = (current_square * current_square) % modulus;
    remaining_exponent >>= 1n;
  }
  return result;
}

function greatest_common_divisor(first_value, second_value) {
  let a = first_value < 0n ? -first_value : first_value;
  let b = second_value < 0n ? -second_value : second_value;
  while (b !== 0n) { [a, b] = [b, a % b]; }
  return a;
}

function modular_inverse_or_null(value, modulus) {
  // extended Euclid; null when value and modulus are not coprime
  let [old_remainder, remainder] = [modulo(value, modulus), modulus];
  let [old_coefficient, coefficient] = [1n, 0n];
  while (remainder !== 0n) {
    const quotient = old_remainder / remainder;
    [old_remainder, remainder] = [remainder, old_remainder - quotient * remainder];
    [old_coefficient, coefficient] = [coefficient, old_coefficient - quotient * coefficient];
  }
  return old_remainder === 1n ? modulo(old_coefficient, modulus) : null;
}

function bit_length_of(value) {
  return value === 0n ? 0 : value.toString(2).length;
}

export function convert_octets_to_a_big_endian_integer(octets) {
  // OS2IP
  return octets.length === 0 ? 0n : BigInt("0x" + Buffer.from(octets).toString("hex"));
}

export function convert_an_integer_to_big_endian_octets_of_a_given_length(value, octet_count) {
  // I2OSP
  if (value < 0n || value >= (1n << BigInt(8 * octet_count))) { throw new BlindSignatureRefused("integer_too_large", "the integer does not fit in the given number of octets"); }
  return Buffer.from(value.toString(16).padStart(2 * octet_count, "0"), "hex");
}

function pick_a_uniformly_random_bigint_in_one_to_below(exclusive_upper_bound) {
  const bit_count = bit_length_of(exclusive_upper_bound);
  const octet_count = Math.ceil(bit_count / 8);
  for (;;) {
    const candidate = convert_octets_to_a_big_endian_integer(randomBytes(octet_count)) & ((1n << BigInt(bit_count)) - 1n);
    if (candidate >= 1n && candidate < exclusive_upper_bound) { return candidate; }
  }
}

// ------------------------------------------------------------------------------------------------------------------------------------------ RFC 8017 pieces

function sha384_of_octets(...octet_pieces) {
  const hash = createHash("sha384");
  for (const piece of octet_pieces) { hash.update(piece); }
  return hash.digest();
}

export function generate_a_mask_with_mgf1_of_sha384(seed_octets, mask_octet_count) {
  const pieces = [];
  for (let counter = 0; counter < Math.ceil(mask_octet_count / HASH_OCTET_COUNT); counter += 1) {
    const counter_octets = Buffer.alloc(4);
    counter_octets.writeUInt32BE(counter, 0);
    pieces.push(sha384_of_octets(seed_octets, counter_octets));
  }
  return Buffer.concat(pieces).subarray(0, mask_octet_count);
}

export function encode_a_message_with_emsa_pss_of_sha384(message_octets, encoded_message_bit_length, salt_octets) {
  // EMSA-PSS-ENCODE of RFC 8017 Section 9.1.1 with Hash = SHA-384, MGF = MGF1(SHA-384); the salt is given (random for the variants with a 48-octet salt).
  const encoded_message_octet_count = Math.ceil(encoded_message_bit_length / 8);
  if (encoded_message_octet_count < HASH_OCTET_COUNT + salt_octets.length + 2) { throw new BlindSignatureRefused("encoding_error", "the modulus is too short for this hash and salt length"); }
  const message_hash = sha384_of_octets(message_octets);
  const hash_of_the_padded_message = sha384_of_octets(Buffer.alloc(8), message_hash, salt_octets);
  const data_block = Buffer.concat([Buffer.alloc(encoded_message_octet_count - salt_octets.length - HASH_OCTET_COUNT - 2), Buffer.from([1]), salt_octets]);
  const mask = generate_a_mask_with_mgf1_of_sha384(hash_of_the_padded_message, encoded_message_octet_count - HASH_OCTET_COUNT - 1);
  const masked_data_block = Buffer.alloc(data_block.length);
  for (let position = 0; position < data_block.length; position += 1) { masked_data_block[position] = data_block[position] ^ mask[position]; }
  masked_data_block[0] &= 0xFF >> (8 * encoded_message_octet_count - encoded_message_bit_length);
  return Buffer.concat([masked_data_block, hash_of_the_padded_message, Buffer.from([0xbc])]);
}

export function verify_an_emsa_pss_encoded_message_of_sha384(message_octets, encoded_message_octets, encoded_message_bit_length, salt_length_in_octets) {
  // EMSA-PSS-VERIFY of RFC 8017 Section 9.1.2. Returns false (never throws) for an inconsistent encoding.
  const encoded_message_octet_count = Math.ceil(encoded_message_bit_length / 8);
  if (encoded_message_octets.length !== encoded_message_octet_count || encoded_message_octet_count < HASH_OCTET_COUNT + salt_length_in_octets + 2) { return false; }
  if (encoded_message_octets[encoded_message_octets.length - 1] !== 0xbc) { return false; }
  const masked_data_block = encoded_message_octets.subarray(0, encoded_message_octet_count - HASH_OCTET_COUNT - 1);
  const hash_of_the_padded_message = encoded_message_octets.subarray(encoded_message_octet_count - HASH_OCTET_COUNT - 1, encoded_message_octets.length - 1);
  const cleared_bit_count = 8 * encoded_message_octet_count - encoded_message_bit_length;
  if (cleared_bit_count > 0 && (masked_data_block[0] >> (8 - cleared_bit_count)) !== 0) { return false; }
  const mask = generate_a_mask_with_mgf1_of_sha384(hash_of_the_padded_message, masked_data_block.length);
  const data_block = Buffer.alloc(masked_data_block.length);
  for (let position = 0; position < data_block.length; position += 1) { data_block[position] = masked_data_block[position] ^ mask[position]; }
  data_block[0] &= 0xFF >> cleared_bit_count;
  const padding_length = encoded_message_octet_count - HASH_OCTET_COUNT - salt_length_in_octets - 2;
  for (let position = 0; position < padding_length; position += 1) { if (data_block[position] !== 0) { return false; } }
  if (data_block[padding_length] !== 1) { return false; }
  const salt_octets = salt_length_in_octets > 0 ? data_block.subarray(data_block.length - salt_length_in_octets) : Buffer.alloc(0);
  const expected_hash = sha384_of_octets(Buffer.alloc(8), sha384_of_octets(message_octets), salt_octets);
  return expected_hash.length === hash_of_the_padded_message.length && timingSafeEqual(expected_hash, hash_of_the_padded_message);
}

// ------------------------------------------------------------------------------------------------------------------------------------------ the protocol (RFC 9474 Section 4)

export function prepare_a_message_for_blind_signing(variant, message_octets, message_prefix_octets = null) {
  // Prepare of Section 4.1: the identity for the Deterministic variants; for the Randomized variants a random 32-octet prefix is put in front (the optional argument is for test vectors).
  if (!variant.message_is_randomized_with_a_32_octet_prefix) { return Buffer.from(message_octets); }
  const prefix = message_prefix_octets === null ? randomBytes(PREFIX_OCTET_COUNT_OF_A_RANDOMIZED_MESSAGE) : message_prefix_octets;
  if (prefix.length !== PREFIX_OCTET_COUNT_OF_A_RANDOMIZED_MESSAGE) { throw new BlindSignatureRefused("message_prefix_invalid", "the message prefix is exactly 32 octets"); }
  return Buffer.concat([Buffer.from(prefix), Buffer.from(message_octets)]);
}

export function check_the_public_key_of_a_blind_signature_or_refuse(modulus_n, public_exponent_e) {
  if (typeof modulus_n !== "bigint" || typeof public_exponent_e !== "bigint") { throw new TypeError("the modulus and the public exponent must be BigInt values"); }
  if (modulus_n < (1n << 1023n) || modulus_n % 2n === 0n) { throw new BlindSignatureRefused("public_key_invalid", "the modulus must be odd and at least 1024 bits long"); }
  if (public_exponent_e < 3n || public_exponent_e % 2n === 0n || public_exponent_e >= modulus_n) { throw new BlindSignatureRefused("public_key_invalid", "the public exponent must be odd, at least 3 and below the modulus"); }
}

export function blind_a_prepared_message_for_the_mint({ modulus_n, public_exponent_e, variant, prepared_message_octets, salt_octets = null, inverse_of_the_blinding_factor_for_test_vectors_only = null }) {
  // Blind of Section 4.2. The two optional arguments exist so that a test can reproduce the vectors of RFC 9474 Appendix A; production use leaves both out (fresh random salt and blinding factor).
  // Returns { blinded_message_octets, inverse_of_the_blinding_factor } (the inverse is the client's SECRET; it does not print).
  check_the_public_key_of_a_blind_signature_or_refuse(modulus_n, public_exponent_e);
  const modulus_bit_length = bit_length_of(modulus_n);
  const modulus_octet_count = Math.ceil(modulus_bit_length / 8);
  const salt = salt_octets === null ? randomBytes(variant.salt_length_in_octets) : salt_octets;
  if (salt.length !== variant.salt_length_in_octets) { throw new BlindSignatureRefused("salt_length_wrong", "the salt does not have the length of the variant"); }
  const encoded_message = encode_a_message_with_emsa_pss_of_sha384(prepared_message_octets, modulus_bit_length - 1, salt);
  const encoded_message_integer = convert_octets_to_a_big_endian_integer(encoded_message);
  if (greatest_common_divisor(encoded_message_integer, modulus_n) !== 1n) { throw new BlindSignatureRefused("invalid_input", "the encoded message is not coprime with the modulus"); }
  let blinding_factor;
  let inverse;
  if (inverse_of_the_blinding_factor_for_test_vectors_only === null) {
    for (;;) {
      blinding_factor = pick_a_uniformly_random_bigint_in_one_to_below(modulus_n);
      inverse = modular_inverse_or_null(blinding_factor, modulus_n);
      if (inverse !== null) { break; }
    }
  } else {
    inverse = inverse_of_the_blinding_factor_for_test_vectors_only;
    blinding_factor = modular_inverse_or_null(inverse, modulus_n);
  }
  const blinded_integer = modulo(encoded_message_integer * modular_power(blinding_factor, public_exponent_e, modulus_n), modulus_n);
  const result = { blinded_message_octets: convert_an_integer_to_big_endian_octets_of_a_given_length(blinded_integer, modulus_octet_count), inverse_of_the_blinding_factor: inverse };
  Object.defineProperty(result, "inverse_of_the_blinding_factor", { value: inverse, enumerable: false });
  result.toJSON = () => ({ blinded_message_octets: result.blinded_message_octets.toString("hex"), inverse_of_the_blinding_factor: "<secret>" });
  return result;
}

export function sign_a_blinded_message_with_the_mint_key({ modulus_n, public_exponent_e, private_exponent_d, blinded_message_octets }) {
  // BlindSign of Section 4.3, with the check that the signature raises back to the blinded message (a faulty computation is never released: RFC 9474 Section 7.1).
  check_the_public_key_of_a_blind_signature_or_refuse(modulus_n, public_exponent_e);
  const modulus_octet_count = Math.ceil(bit_length_of(modulus_n) / 8);
  if (blinded_message_octets.length !== modulus_octet_count) { throw new BlindSignatureRefused("unexpected_input_size", "the blinded message has the length of the modulus"); }
  const blinded_integer = convert_octets_to_a_big_endian_integer(blinded_message_octets);
  if (blinded_integer >= modulus_n) { throw new BlindSignatureRefused("message_representative_out_of_range", "the blinded message is not below the modulus"); }
  const signature_integer = modular_power(blinded_integer, private_exponent_d, modulus_n);
  if (modular_power(signature_integer, public_exponent_e, modulus_n) !== blinded_integer) { throw new BlindSignatureRefused("signing_failure", "the signature does not raise back to the blinded message"); }
  return convert_an_integer_to_big_endian_octets_of_a_given_length(signature_integer, modulus_octet_count);
}

export function verify_a_finished_rsabssa_signature({ modulus_n, public_exponent_e, variant, prepared_message_octets, signature_octets }) {
  // RSASSA-PSS-VERIFY of RFC 8017 Section 8.1.2 with SHA-384, MGF1(SHA-384) and the variant's salt length. false (never throws) for anything wrong.
  try {
    check_the_public_key_of_a_blind_signature_or_refuse(modulus_n, public_exponent_e);
  } catch (problem) {
    if (problem instanceof BlindSignatureRefused) { return false; }
    throw problem;
  }
  const modulus_bit_length = bit_length_of(modulus_n);
  const modulus_octet_count = Math.ceil(modulus_bit_length / 8);
  if (signature_octets.length !== modulus_octet_count) { return false; }
  const signature_integer = convert_octets_to_a_big_endian_integer(signature_octets);
  if (signature_integer >= modulus_n) { return false; }
  const encoded_bit_length = modulus_bit_length - 1;
  const encoded_octet_count = Math.ceil(encoded_bit_length / 8);
  const encoded_integer = modular_power(signature_integer, public_exponent_e, modulus_n);
  if (encoded_integer >= (1n << BigInt(8 * encoded_octet_count))) { return false; }
  return verify_an_emsa_pss_encoded_message_of_sha384(prepared_message_octets, convert_an_integer_to_big_endian_octets_of_a_given_length(encoded_integer, encoded_octet_count), encoded_bit_length, variant.salt_length_in_octets);
}

export function finalize_a_blind_signature_or_refuse({ modulus_n, public_exponent_e, variant, prepared_message_octets, blind_signature_octets, inverse_of_the_blinding_factor }) {
  // Finalize of Section 4.4: unblinds, then verifies the result as an RSASSA-PSS signature before returning it (a signature that does not verify is never returned).
  check_the_public_key_of_a_blind_signature_or_refuse(modulus_n, public_exponent_e);
  const modulus_octet_count = Math.ceil(bit_length_of(modulus_n) / 8);
  if (blind_signature_octets.length !== modulus_octet_count) { throw new BlindSignatureRefused("unexpected_input_size", "the blind signature has the length of the modulus"); }
  const signature_octets = convert_an_integer_to_big_endian_octets_of_a_given_length(modulo(convert_octets_to_a_big_endian_integer(blind_signature_octets) * inverse_of_the_blinding_factor, modulus_n), modulus_octet_count);
  if (!verify_a_finished_rsabssa_signature({ modulus_n, public_exponent_e, variant, prepared_message_octets, signature_octets })) {
    throw new BlindSignatureRefused("invalid_signature", "the unblinded signature does not verify: the mint's answer is wrong or belongs to another key or message");
  }
  return signature_octets;
}
