// Level B (the hardware key; EXPERIMENTAL): the arithmetic that the library needs AROUND the zero-knowledge proof (spec/protocol_conventions.json `level_b`; draft Section 3.1 and Appendix B).
// Mirror of the Python module of the same name; see it for the full explanation. In short: the limb functions of the circuits, the signed message of a challenge, its SHA-256 digest and the six public
// inputs that the VERIFIER works out from its own challenge; the keys (a JSON Web Key is read strictly, and a valid P-256 point or a valid RSA-2048 key is decided HERE because the circuits do not decide
// it: DECISIONS F50 hazard (a) and F55 (6)); the pure verification of an ECDSA P-256 signature and of an RSASSA-PKCS1-v1_5 signature; the key hashes and the leaf of a Level B list.
// No private key is here: a signature is made by a SIGNER outside the library. Gate C6.1 compares this module with the Python one and checks both against the `cryptography` package and Node's crypto.
import { createHash } from "node:crypto";
import { LABEL_FIELD_ELEMENTS_BY_NAME } from "./hash_uses_with_domain_separation_labels.mjs";
import { poseidon_hash_of_field_elements, raise_unless_canonical_field_element } from "./poseidon_hash_over_bn254_scalar_field.mjs";
import { PROTOCOL_CONVENTIONS } from "./protocol_conventions_and_encodings.mjs";

const LEVEL_B_SPECIFICATION = PROTOCOL_CONVENTIONS.level_b;

export const NAME_OF_THE_P256_HARDWARE_KEY_TYPE = "p256";
export const NAME_OF_THE_RSA_2048_HARDWARE_KEY_TYPE = "rsa_2048";
export const NAMES_OF_THE_HARDWARE_KEY_TYPES = Object.freeze([NAME_OF_THE_P256_HARDWARE_KEY_TYPE, NAME_OF_THE_RSA_2048_HARDWARE_KEY_TYPE]);

const SIGNED_MESSAGE_PREFIX_OCTETS_FOLLOWED_BY_ONE_ZERO_OCTET = Buffer.concat([Buffer.from(LEVEL_B_SPECIFICATION.signed_message_prefix_text, "ascii"), Buffer.from([0])]);
export const BITS_PER_CHALLENGE_DIGEST_LIMB = Number(LEVEL_B_SPECIFICATION.digest_limbs.bits_per_limb);
export const NUMBER_OF_CHALLENGE_DIGEST_LIMBS = Number(LEVEL_B_SPECIFICATION.digest_limbs.number_of_limbs);
export const CHALLENGE_DIGEST_OCTET_COUNT = 32;

const P256_SPECIFICATION = LEVEL_B_SPECIFICATION.p256;
export const P256_FIELD_PRIME_P = BigInt("0x" + P256_SPECIFICATION.field_prime_p_hexadecimal);
export const P256_GROUP_ORDER_N = BigInt("0x" + P256_SPECIFICATION.group_order_n_hexadecimal);
export const P256_CURVE_A = BigInt("0x" + P256_SPECIFICATION.curve_a_hexadecimal);
export const P256_CURVE_B = BigInt("0x" + P256_SPECIFICATION.curve_b_hexadecimal);
export const P256_GENERATOR_POINT = Object.freeze([BigInt("0x" + P256_SPECIFICATION.generator_x_hexadecimal), BigInt("0x" + P256_SPECIFICATION.generator_y_hexadecimal)]);
export const BITS_PER_P256_COORDINATE_LIMB = Number(P256_SPECIFICATION.coordinate_limbs.bits_per_limb);
export const NUMBER_OF_P256_COORDINATE_LIMBS = Number(P256_SPECIFICATION.coordinate_limbs.number_of_limbs);

const RSA_SPECIFICATION = LEVEL_B_SPECIFICATION.rsa_2048;
export const RSA_MODULUS_BIT_LENGTH = Number(RSA_SPECIFICATION.modulus_bit_length);
export const RSA_PUBLIC_EXPONENT = BigInt(RSA_SPECIFICATION.public_exponent);
export const BITS_PER_RSA_LIMB = Number(RSA_SPECIFICATION.limbs.bits_per_limb);
export const NUMBER_OF_RSA_LIMBS = Number(RSA_SPECIFICATION.limbs.number_of_limbs);
export const RSA_SIGNATURE_OCTET_COUNT = RSA_MODULUS_BIT_LENGTH / 8;
const SHA256_DIGEST_INFO_PREFIX_OCTETS = Buffer.from(RSA_SPECIFICATION.digest_info_prefix_hexadecimal, "hex");
if (SHA256_DIGEST_INFO_PREFIX_OCTETS.length !== 19) { throw new Error("specification error: the DigestInfo prefix of SHA-256 has 19 octets"); }

export const LABEL_FOR_HARDWARE_ENTRY = LABEL_FIELD_ELEMENTS_BY_NAME.hardware_entry;
export const LABEL_FOR_HARDWARE_KEY = LABEL_FIELD_ELEMENTS_BY_NAME.hardware_key;
export const LABEL_FOR_HARDWARE_KEY_RSA = LABEL_FIELD_ELEMENTS_BY_NAME.hardware_key_rsa;

const BASE64_URL_TEXT_OF_32_OCTETS_PATTERN = /^[A-Za-z0-9_-]{43}$/;
const BASE64_URL_TEXT_OF_256_OCTETS_PATTERN = /^[A-Za-z0-9_-]{342}$/;
const BASE64_URL_CHARACTERS_ONLY_PATTERN = /^[A-Za-z0-9_-]+$/;
export const PRIVATE_KEY_MEMBER_NAMES_OF_A_JSON_WEB_KEY = Object.freeze(["d", "p", "q", "dp", "dq", "qi", "oth", "k"]);

export class HardwareKeyRefused extends Error {
  // A key or a signature is not acceptable for Level B. `reason_code` is a short stable word; the message never contains key material.
  constructor(reason_code, safe_message) {
    super(`${reason_code}: ${safe_message}`);
    this.name = "HardwareKeyRefused";
    this.reason_code = reason_code;
    this.safe_message = safe_message;
  }
}

function make_a_hardware_public_key_object(key_type_name, p256_public_point_x, p256_public_point_y, rsa_modulus) {
  return Object.freeze({ key_type_name, p256_public_point_x, p256_public_point_y, rsa_modulus });
}

export function bit_length_of_a_non_negative_bigint(value) {
  return value === 0n ? 0 : value.toString(2).length;
}

// ------------------------------------------------------------------------------------------------------------------------------------------------ limbs

export function split_integer_into_little_endian_limbs(value, bits_per_limb, number_of_limbs) {
  // The limbs of the circuits: lowest limb first. Refuses a value that is not a bigint, is negative or does not fit.
  if (typeof value !== "bigint") { throw new TypeError("the value to split into limbs must be a bigint"); }
  if (value < 0n || value >= (1n << BigInt(bits_per_limb * number_of_limbs))) { throw new RangeError(`the value does not fit in ${number_of_limbs} limbs of ${bits_per_limb} bits`); }
  const mask = (1n << BigInt(bits_per_limb)) - 1n;
  const limbs = [];
  for (let position = 0; position < number_of_limbs; position++) { limbs.push((value >> BigInt(bits_per_limb * position)) & mask); }
  return limbs;
}

export function join_little_endian_limbs_into_integer(limbs, bits_per_limb) {
  let total = 0n;
  for (let position = 0; position < limbs.length; position++) {
    const limb = limbs[position];
    if (typeof limb !== "bigint" || limb < 0n || limb >= (1n << BigInt(bits_per_limb))) { throw new RangeError("a limb is not a bigint below 2^bits_per_limb"); }
    total |= limb << BigInt(bits_per_limb * position);
  }
  return total;
}

function convert_octets_to_a_bigint(octets) {
  return octets.length === 0 ? 0n : BigInt("0x" + Buffer.from(octets).toString("hex"));
}

function convert_a_bigint_to_octets_of_an_exact_length(value, octet_count) {
  return Buffer.from(value.toString(16).padStart(octet_count * 2, "0"), "hex");
}

// ----------------------------------------------------------------------------------------------------------------------------------- the signed message

export function compute_the_level_b_signed_message_octets(challenge_field_element) {
  // prefix text, one 0x00 octet, then the challenge as 32 octets big-endian (protocol_conventions.json level_b.signed_message).
  raise_unless_canonical_field_element(challenge_field_element, "challenge");
  return Buffer.concat([SIGNED_MESSAGE_PREFIX_OCTETS_FOLLOWED_BY_ONE_ZERO_OCTET, convert_a_bigint_to_octets_of_an_exact_length(challenge_field_element, 32)]);
}

export function compute_the_level_b_challenge_digest_octets(challenge_field_element) {
  // The SHA-256 digest of the signed message: what the signer is given and what the signature is over.
  return createHash("sha256").update(compute_the_level_b_signed_message_octets(challenge_field_element)).digest();
}

export function compute_the_six_challenge_digest_limbs(challenge_field_element) {
  // The six public inputs `challenge_digest_limb_0 .. 5` of a Level B circuit: the digest as a 256-bit big-endian number, in limbs of 43 bits, lowest first.
  const digest_as_number = convert_octets_to_a_bigint(compute_the_level_b_challenge_digest_octets(challenge_field_element));
  return split_integer_into_little_endian_limbs(digest_as_number, BITS_PER_CHALLENGE_DIGEST_LIMB, NUMBER_OF_CHALLENGE_DIGEST_LIMBS);
}

// ------------------------------------------------------------------------------------------------------------------------------------- JSON Web Keys

function decode_unpadded_base64url_text_of_a_fixed_length_or_refuse(text, pattern, octet_count, member_name) {
  if (typeof text !== "string" || !pattern.test(text)) {
    throw new HardwareKeyRefused("hardware_key_malformed", `the JSON Web Key member ${member_name} is not the unpadded base64url text of exactly ${octet_count} octets`);
  }
  const octets = Buffer.from(text, "base64url");
  if (octets.length !== octet_count || octets.toString("base64url") !== text) {
    throw new HardwareKeyRefused("hardware_key_malformed", `the JSON Web Key member ${member_name} is not the canonical base64url text of ${octet_count} octets`);
  }
  return octets;
}

function refuse_a_json_web_key_that_carries_private_members(json_web_key) {
  for (const member_name of PRIVATE_KEY_MEMBER_NAMES_OF_A_JSON_WEB_KEY) {
    if (Object.prototype.hasOwnProperty.call(json_web_key, member_name)) { throw new HardwareKeyRefused("hardware_key_malformed", "the JSON Web Key carries a private member"); }
  }
}

export function is_a_valid_p256_public_key_point(public_point_x, public_point_y) {
  // Two integers below p, not (0, 0), on the curve y^2 = x^3 + a x + b. The group of P-256 has cofactor 1, so every such point is in the group.
  if (typeof public_point_x !== "bigint" || typeof public_point_y !== "bigint") { return false; }
  if (!(public_point_x >= 0n && public_point_x < P256_FIELD_PRIME_P && public_point_y >= 0n && public_point_y < P256_FIELD_PRIME_P)) { return false; }
  if (public_point_x === 0n && public_point_y === 0n) { return false; }
  const difference = public_point_y * public_point_y - (public_point_x * public_point_x * public_point_x + P256_CURVE_A * public_point_x + P256_CURVE_B);
  return ((difference % P256_FIELD_PRIME_P) + P256_FIELD_PRIME_P) % P256_FIELD_PRIME_P === 0n;
}

export function is_a_valid_rsa_2048_public_key(modulus, public_exponent) {
  // A modulus of exactly 2048 bits (top bit set) that is odd, and the exponent 65537. (The circuit accepts any modulus that fits its limbs: DECISIONS F55 (6).)
  if (typeof modulus !== "bigint" || typeof public_exponent !== "bigint") { return false; }
  return modulus > 0n && bit_length_of_a_non_negative_bigint(modulus) === RSA_MODULUS_BIT_LENGTH && modulus % 2n === 1n && public_exponent === RSA_PUBLIC_EXPONENT;
}

export function make_a_p256_hardware_public_key_or_refuse(public_point_x, public_point_y) {
  if (!is_a_valid_p256_public_key_point(public_point_x, public_point_y)) {
    throw new HardwareKeyRefused("hardware_key_not_a_valid_p256_point", "the two numbers are not the coordinates of a point of the curve P-256");
  }
  return make_a_hardware_public_key_object(NAME_OF_THE_P256_HARDWARE_KEY_TYPE, public_point_x, public_point_y, 0n);
}

export function make_an_rsa_2048_hardware_public_key_or_refuse(modulus, public_exponent = RSA_PUBLIC_EXPONENT) {
  if (!is_a_valid_rsa_2048_public_key(modulus, public_exponent)) {
    throw new HardwareKeyRefused("hardware_key_not_a_valid_rsa_2048_key", "the key is not an RSA modulus of exactly 2048 bits (odd) with the public exponent 65537");
  }
  return make_a_hardware_public_key_object(NAME_OF_THE_RSA_2048_HARDWARE_KEY_TYPE, 0n, 0n, modulus);
}

function decode_the_text_of_an_rsa_modulus_or_refuse(text) {
  // An RSA modulus of another size has another length of text: that is a key that is not acceptable, not a malformed text.
  if (typeof text === "string" && BASE64_URL_CHARACTERS_ONLY_PATTERN.test(text) && text.length !== 342) {
    throw new HardwareKeyRefused("hardware_key_not_a_valid_rsa_2048_key", "the modulus does not have the 256 octets of an RSA-2048 key");
  }
  return decode_unpadded_base64url_text_of_a_fixed_length_or_refuse(text, BASE64_URL_TEXT_OF_256_OCTETS_PATTERN, RSA_SIGNATURE_OCTET_COUNT, "n");
}

export function read_a_hardware_public_key_from_a_json_web_key_or_refuse(json_web_key, key_type_name) {
  // Reads the key of a `cnf.jwk` for the list kind `key_type_name`. Reasons: hardware_key_wrong_type (another kind of key), hardware_key_malformed (the text is not the one canonical form),
  // hardware_key_not_a_valid_p256_point and hardware_key_not_a_valid_rsa_2048_key (the key is well formed but not acceptable).
  if (!NAMES_OF_THE_HARDWARE_KEY_TYPES.includes(key_type_name)) { throw new RangeError("unknown hardware key type name"); }
  if (typeof json_web_key !== "object" || json_web_key === null || Array.isArray(json_web_key)) { throw new HardwareKeyRefused("hardware_key_malformed", "the JSON Web Key is not an object"); }
  refuse_a_json_web_key_that_carries_private_members(json_web_key);
  if (key_type_name === NAME_OF_THE_P256_HARDWARE_KEY_TYPE) {
    if (json_web_key.kty !== "EC" || json_web_key.crv !== "P-256") { throw new HardwareKeyRefused("hardware_key_wrong_type", "the key is not an EC key of the curve P-256"); }
    const coordinate_x = convert_octets_to_a_bigint(decode_unpadded_base64url_text_of_a_fixed_length_or_refuse(json_web_key.x, BASE64_URL_TEXT_OF_32_OCTETS_PATTERN, 32, "x"));
    const coordinate_y = convert_octets_to_a_bigint(decode_unpadded_base64url_text_of_a_fixed_length_or_refuse(json_web_key.y, BASE64_URL_TEXT_OF_32_OCTETS_PATTERN, 32, "y"));
    return make_a_p256_hardware_public_key_or_refuse(coordinate_x, coordinate_y);
  }
  if (json_web_key.kty !== "RSA") { throw new HardwareKeyRefused("hardware_key_wrong_type", "the key is not an RSA key"); }
  if (json_web_key.e !== "AQAB") { throw new HardwareKeyRefused("hardware_key_not_a_valid_rsa_2048_key", "the public exponent is not 65537"); }
  return make_an_rsa_2048_hardware_public_key_or_refuse(convert_octets_to_a_bigint(decode_the_text_of_an_rsa_modulus_or_refuse(json_web_key.n)));
}

export function encode_a_hardware_public_key_as_a_json_web_key(key) {
  // The public JSON Web Key of a key (for tests, demonstrations and the publisher's own records).
  if (key.key_type_name === NAME_OF_THE_P256_HARDWARE_KEY_TYPE) {
    return {
      kty: "EC", crv: "P-256", x: convert_a_bigint_to_octets_of_an_exact_length(key.p256_public_point_x, 32).toString("base64url"),
      y: convert_a_bigint_to_octets_of_an_exact_length(key.p256_public_point_y, 32).toString("base64url") };
  }
  return { kty: "RSA", n: convert_a_bigint_to_octets_of_an_exact_length(key.rsa_modulus, RSA_SIGNATURE_OCTET_COUNT).toString("base64url"), e: "AQAB" };
}

// ---------------------------------------------------------------------------------------------------------------------------------- key hashes, leaf

export function compute_the_p256_hardware_key_hash(public_point_x, public_point_y) {
  // key_hash = H(label hardware_key, the 6 limbs of x, the 6 limbs of y), limbs of 43 bits, lowest first.
  if (!is_a_valid_p256_public_key_point(public_point_x, public_point_y)) {
    throw new HardwareKeyRefused("hardware_key_not_a_valid_p256_point", "the two numbers are not the coordinates of a point of the curve P-256");
  }
  return poseidon_hash_of_field_elements([LABEL_FOR_HARDWARE_KEY]
    .concat(split_integer_into_little_endian_limbs(public_point_x, BITS_PER_P256_COORDINATE_LIMB, NUMBER_OF_P256_COORDINATE_LIMBS))
    .concat(split_integer_into_little_endian_limbs(public_point_y, BITS_PER_P256_COORDINATE_LIMB, NUMBER_OF_P256_COORDINATE_LIMBS)));
}

export function compute_the_rsa_2048_hardware_key_hash(modulus) {
  // key_hash = H(label hardware_key_rsa, H(label hardware_key_rsa, limbs 0 to 14), limb 15, limb 16), limbs of 121 bits, lowest first (Poseidon takes at most 16 inputs).
  if (!is_a_valid_rsa_2048_public_key(modulus, RSA_PUBLIC_EXPONENT)) {
    throw new HardwareKeyRefused("hardware_key_not_a_valid_rsa_2048_key", "the key is not an RSA modulus of exactly 2048 bits (odd) with the public exponent 65537");
  }
  const limbs = split_integer_into_little_endian_limbs(modulus, BITS_PER_RSA_LIMB, NUMBER_OF_RSA_LIMBS);
  const hash_of_the_first_fifteen_limbs = poseidon_hash_of_field_elements([LABEL_FOR_HARDWARE_KEY_RSA].concat(limbs.slice(0, 15)));
  return poseidon_hash_of_field_elements([LABEL_FOR_HARDWARE_KEY_RSA, hash_of_the_first_fifteen_limbs, limbs[15], limbs[16]]);
}

export function compute_the_hardware_key_hash_of_a_key(key) {
  if (key.key_type_name === NAME_OF_THE_P256_HARDWARE_KEY_TYPE) { return compute_the_p256_hardware_key_hash(key.p256_public_point_x, key.p256_public_point_y); }
  if (key.key_type_name === NAME_OF_THE_RSA_2048_HARDWARE_KEY_TYPE) { return compute_the_rsa_2048_hardware_key_hash(key.rsa_modulus); }
  throw new RangeError("unknown hardware key type name");
}

export function compute_the_hardware_bound_list_leaf(entry, hardware_key_hash) {
  // leaf = H(label hardware_entry, entry, key_hash): what the publisher puts on a Level B list (entry is the leaf that R1 would have).
  raise_unless_canonical_field_element(entry, "entry");
  raise_unless_canonical_field_element(hardware_key_hash, "key hash");
  return poseidon_hash_of_field_elements([LABEL_FOR_HARDWARE_ENTRY, entry, hardware_key_hash]);
}

// ------------------------------------------------------------------------------------------------------------------------------------- P-256 and ECDSA

function inverse_of_a_number_modulo(value, modulus) {
  // Extended Euclid; value must be coprime to modulus (callers pass a non-zero number below a prime).
  let old_remainder = ((value % modulus) + modulus) % modulus;
  let remainder = modulus;
  let old_coefficient = 1n;
  let coefficient = 0n;
  while (remainder !== 0n) {
    const quotient = old_remainder / remainder;
    [old_remainder, remainder] = [remainder, old_remainder - quotient * remainder];
    [old_coefficient, coefficient] = [coefficient, old_coefficient - quotient * coefficient];
  }
  if (old_remainder !== 1n) { throw new RangeError("the number has no inverse modulo the modulus"); }
  return ((old_coefficient % modulus) + modulus) % modulus;
}

function reduce_into_the_field(value) {
  return ((value % P256_FIELD_PRIME_P) + P256_FIELD_PRIME_P) % P256_FIELD_PRIME_P;
}

function add_two_p256_points(first_point, second_point) {
  // Affine addition on P-256; null is the point at infinity.
  if (first_point === null) { return second_point; }
  if (second_point === null) { return first_point; }
  const [first_x, first_y] = first_point;
  const [second_x, second_y] = second_point;
  let slope;
  if (first_x === second_x) {
    if (reduce_into_the_field(first_y + second_y) === 0n) { return null; }
    slope = reduce_into_the_field((3n * first_x * first_x + P256_CURVE_A) * inverse_of_a_number_modulo(2n * first_y, P256_FIELD_PRIME_P));
  } else {
    slope = reduce_into_the_field((second_y - first_y) * inverse_of_a_number_modulo(second_x - first_x, P256_FIELD_PRIME_P));
  }
  const result_x = reduce_into_the_field(slope * slope - first_x - second_x);
  return [result_x, reduce_into_the_field(slope * (first_x - result_x) - first_y)];
}

function multiply_a_p256_point(scalar, point) {
  let result = null;
  let addend = point;
  let remaining_scalar = scalar;
  while (remaining_scalar > 0n) {
    if ((remaining_scalar & 1n) === 1n) { result = add_two_p256_points(result, addend); }
    addend = add_two_p256_points(addend, addend);
    remaining_scalar >>= 1n;
  }
  return result;
}

export function verify_a_p256_ecdsa_signature_over_a_digest(public_point_x, public_point_y, digest_octets, signature_r, signature_s) {
  // ECDSA verification (FIPS 186-4 6.4) of (r, s) over the 32-octet digest read as a number, under a valid P-256 key. Never throws for a bad input: it returns false. A high s is valid.
  if (!(digest_octets instanceof Uint8Array) || digest_octets.length !== CHALLENGE_DIGEST_OCTET_COUNT) { return false; }
  if (typeof signature_r !== "bigint" || typeof signature_s !== "bigint") { return false; }
  if (!is_a_valid_p256_public_key_point(public_point_x, public_point_y)) { return false; }
  if (!(signature_r >= 1n && signature_r < P256_GROUP_ORDER_N && signature_s >= 1n && signature_s < P256_GROUP_ORDER_N)) { return false; }
  const digest_as_number = convert_octets_to_a_bigint(digest_octets);
  const inverse_of_s = inverse_of_a_number_modulo(signature_s, P256_GROUP_ORDER_N);
  const first_scalar = (digest_as_number * inverse_of_s) % P256_GROUP_ORDER_N;
  const second_scalar = (signature_r * inverse_of_s) % P256_GROUP_ORDER_N;
  // (a scalar of 0 gives the point at infinity, null, which the addition handles)
  const recovered_point = add_two_p256_points(multiply_a_p256_point(first_scalar, P256_GENERATOR_POINT), multiply_a_p256_point(second_scalar, [public_point_x, public_point_y]));
  if (recovered_point === null) { return false; }
  return recovered_point[0] % P256_GROUP_ORDER_N === signature_r;
}

export function read_an_ecdsa_p256_signature_from_octets_or_refuse(signature_octets) {
  // Accepts what devices return: 64 octets (r then s, 32 octets each, IEEE P1363) or the strict DER of a SEQUENCE of two minimal INTEGERs. Anything else is refused
  // (hardware_signature_malformed); the VALUES are not checked here (r and s must be in [1, n - 1] for verification). Returns [r, s].
  if (!(signature_octets instanceof Uint8Array)) { throw new HardwareKeyRefused("hardware_signature_malformed", "the signature is not a bytes value"); }
  if (signature_octets.length === 64) {
    return [convert_octets_to_a_bigint(signature_octets.subarray(0, 32)), convert_octets_to_a_bigint(signature_octets.subarray(32))];
  }
  if (signature_octets.length < 8 || signature_octets[0] !== 0x30 || signature_octets[1] !== signature_octets.length - 2 || signature_octets[1] >= 0x80) {
    throw new HardwareKeyRefused("hardware_signature_malformed", "the signature is neither 64 octets nor a short-form DER sequence");
  }
  let position = 2;
  const integers = [];
  for (let integer_number = 0; integer_number < 2; integer_number++) {
    if (position + 2 > signature_octets.length || signature_octets[position] !== 0x02) { throw new HardwareKeyRefused("hardware_signature_malformed", "the DER signature does not hold two INTEGERs"); }
    const length = signature_octets[position + 1];
    const content = signature_octets.subarray(position + 2, position + 2 + length);
    if (length === 0 || length >= 0x80 || content.length !== length || (content[0] & 0x80) !== 0 || (length > 1 && content[0] === 0 && (content[1] & 0x80) === 0)) {
      throw new HardwareKeyRefused("hardware_signature_malformed", "an INTEGER of the DER signature is not minimal and non-negative");
    }
    integers.push(convert_octets_to_a_bigint(content));
    position += 2 + length;
  }
  if (position !== signature_octets.length) { throw new HardwareKeyRefused("hardware_signature_malformed", "the DER signature has trailing octets"); }
  return [integers[0], integers[1]];
}

// ---------------------------------------------------------------------------------------------------------------------------------------------- RSA

function raise_a_number_to_a_power_modulo(base, exponent, modulus) {
  let result = 1n;
  let remaining_exponent = exponent;
  let square = base % modulus;
  while (remaining_exponent > 0n) {
    if ((remaining_exponent & 1n) === 1n) { result = (result * square) % modulus; }
    square = (square * square) % modulus;
    remaining_exponent >>= 1n;
  }
  return result;
}

export function verify_an_rsassa_pkcs1_v1_5_sha256_signature_over_a_digest(modulus, digest_octets, signature_integer) {
  // RSASSA-PKCS1-v1_5 verification (RFC 8017 8.2.2) with SHA-256 over the 32-octet digest, public exponent 65537, under a valid RSA-2048 key. Never throws for a bad input: it returns false.
  if (!(digest_octets instanceof Uint8Array) || digest_octets.length !== CHALLENGE_DIGEST_OCTET_COUNT || typeof signature_integer !== "bigint") { return false; }
  if (!is_a_valid_rsa_2048_public_key(modulus, RSA_PUBLIC_EXPONENT)) { return false; }
  if (!(signature_integer >= 0n && signature_integer < modulus)) { return false; }
  const padding_octet_count = RSA_SIGNATURE_OCTET_COUNT - 3 - SHA256_DIGEST_INFO_PREFIX_OCTETS.length - CHALLENGE_DIGEST_OCTET_COUNT;
  const expected_encoded_message = Buffer.concat([Buffer.from([0, 1]), Buffer.alloc(padding_octet_count, 0xff), Buffer.from([0]), SHA256_DIGEST_INFO_PREFIX_OCTETS, Buffer.from(digest_octets)]);
  const recovered_message = raise_a_number_to_a_power_modulo(signature_integer, RSA_PUBLIC_EXPONENT, modulus);
  return convert_a_bigint_to_octets_of_an_exact_length(recovered_message, RSA_SIGNATURE_OCTET_COUNT).equals(expected_encoded_message);
}

export function read_an_rsa_2048_signature_from_octets_or_refuse(signature_octets) {
  // Exactly 256 octets, big-endian (RFC 8017 I2OSP); the value is checked against the modulus by the verification.
  if (!(signature_octets instanceof Uint8Array) || signature_octets.length !== RSA_SIGNATURE_OCTET_COUNT) { throw new HardwareKeyRefused("hardware_signature_malformed", "an RSA-2048 signature has exactly 256 octets"); }
  return convert_octets_to_a_bigint(signature_octets);
}

// --------------------------------------------------------------------------------------------------------------------------------------- both key types

export function verify_a_hardware_signature_over_the_challenge_digest(key, digest_octets, signature_octets) {
  // True when `signature_octets` (as a device returns them) is a valid signature over the digest under the key. A signature that cannot even be read is not valid (false).
  try {
    if (key.key_type_name === NAME_OF_THE_P256_HARDWARE_KEY_TYPE) {
      const [signature_r, signature_s] = read_an_ecdsa_p256_signature_from_octets_or_refuse(signature_octets);
      return verify_a_p256_ecdsa_signature_over_a_digest(key.p256_public_point_x, key.p256_public_point_y, digest_octets, signature_r, signature_s);
    }
    if (key.key_type_name === NAME_OF_THE_RSA_2048_HARDWARE_KEY_TYPE) {
      return verify_an_rsassa_pkcs1_v1_5_sha256_signature_over_a_digest(key.rsa_modulus, digest_octets, read_an_rsa_2048_signature_from_octets_or_refuse(signature_octets));
    }
  } catch (problem) {
    if (problem instanceof HardwareKeyRefused) { return false; }
    throw problem;
  }
  throw new RangeError("unknown hardware key type name");
}
