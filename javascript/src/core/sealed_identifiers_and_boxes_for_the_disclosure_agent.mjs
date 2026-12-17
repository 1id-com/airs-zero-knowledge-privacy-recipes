// R5 "Break-Glass Seal" (draft Section 5.5 and Appendix B; EXPERIMENTAL): the canonical identifier as a number, and the box that only the Disclosure Agent can open.
// Mirror of the Python module of the same name (read its description there); everything follows spec/protocol_conventions.json, "sealed_identifier".
//
// THE NUMBER. A canonical AIRS identifier `urn:aid:<namespace>:id-ccccc-ccccc-ccccc-ccccc` (namespace global or test, each c one of the 19 consonants b c d f g h j k m n p q r s t v w x z) is
// v = 8 * N + code of the namespace, with N the 20 consonants read as a base-19 number (first one most significant). v is below 2^88; the conversion is lossless in both directions.
// THE BOX. Enc(pk, v; r) = (R, c) with R = r * Base8, S = r * pk, k = H(label seal_key, Sx, Sy), c = v + H(label seal_stream, k) in the field. The Disclosure Agent with the secret d (pk = d * Base8)
// works out S = d * R and so the same k. There is no authentication tag: the proof binds the box. This construction has NOT been independently reviewed (DECISIONS F49).
//
// Errors: where the Python module raises ValueError this one throws RangeError (a value that is refused) or TypeError (a value of the wrong kind); the gates compare whether a call was refused.
import {
  derive_public_key_point_from_canonical_secret_scalar, is_point_on_baby_jubjub_curve, multiply_baby_jubjub_point_by_unreduced_scalar } from "./baby_jubjub_embedded_curve_arithmetic.mjs";
import { BABY_JUBJUB_NEUTRAL_POINT, BABY_JUBJUB_PRIME_SUBGROUP_ORDER_L, BN254_SCALAR_FIELD_PRIME } from "./bn254_field_and_baby_jubjub_constants.mjs";
import { LABEL_FOR_SEAL_KEY, LABEL_FOR_SEAL_STREAM } from "./hash_uses_with_domain_separation_labels.mjs";
import { poseidon_hash_of_field_elements } from "./poseidon_hash_over_bn254_scalar_field.mjs";
import { decode_field_element_from_wire_text, encode_field_element_as_wire_text } from "./protocol_conventions_and_encodings.mjs";
import { load_specification_json_file } from "./specification_files_locator.mjs";

const SEALED_IDENTIFIER_CONVENTIONS = load_specification_json_file("protocol_conventions.json").sealed_identifier;
export const CONSONANT_ALPHABET = SEALED_IDENTIFIER_CONVENTIONS.consonant_alphabet;
export const NUMBER_OF_GROUPS_IN_AN_IDENTIFIER = Number(SEALED_IDENTIFIER_CONVENTIONS.number_of_groups);
export const NUMBER_OF_CONSONANTS_IN_EACH_GROUP = Number(SEALED_IDENTIFIER_CONVENTIONS.consonants_per_group);
export const NUMBER_OF_CONSONANTS_IN_AN_IDENTIFIER = NUMBER_OF_GROUPS_IN_AN_IDENTIFIER * NUMBER_OF_CONSONANTS_IN_EACH_GROUP;
export const NAMESPACE_CODE_BY_NAMESPACE_NAME = Object.freeze(Object.fromEntries(Object.entries(SEALED_IDENTIFIER_CONVENTIONS.namespace_codes).map(([name, code]) => [name, BigInt(code)])));
const NAMESPACE_NAME_BY_NAMESPACE_CODE = new Map(Object.entries(NAMESPACE_CODE_BY_NAMESPACE_NAME).map(([name, code]) => [code, name]));
export const NUMBER_OF_NAMESPACE_CODES_RESERVED_IN_THE_LOW_BITS = 8n; // v = 8 * N + code: the codes 0 to 7 (2 to 7 are reserved)
const NUMBER_OF_CONSONANTS_IN_THE_ALPHABET = BigInt(CONSONANT_ALPHABET.length);
export const EXCLUSIVE_UPPER_BOUND_OF_THE_CONSONANT_NUMBER = NUMBER_OF_CONSONANTS_IN_THE_ALPHABET ** BigInt(NUMBER_OF_CONSONANTS_IN_AN_IDENTIFIER);
export const EXCLUSIVE_UPPER_BOUND_OF_AN_IDENTIFIER_NUMBER = NUMBER_OF_NAMESPACE_CODES_RESERVED_IN_THE_LOW_BITS * EXCLUSIVE_UPPER_BOUND_OF_THE_CONSONANT_NUMBER;

function escape_text_for_use_in_a_regular_expression(text) {
  return text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

// `^` and `$` without the m flag match only at the very start and end of the text (a trailing line feed does not match), so this is a full match.
const CANONICAL_IDENTIFIER_GRAMMAR = new RegExp(
  "^urn:aid:(" + Object.keys(NAMESPACE_CODE_BY_NAMESPACE_NAME).map(escape_text_for_use_in_a_regular_expression).join("|") + "):id"
  + ("-[" + CONSONANT_ALPHABET + "]{" + String(NUMBER_OF_CONSONANTS_IN_EACH_GROUP) + "}").repeat(NUMBER_OF_GROUPS_IN_AN_IDENTIFIER) + "$");

if (!(NUMBER_OF_NAMESPACE_CODES_RESERVED_IN_THE_LOW_BITS > [...NAMESPACE_NAME_BY_NAMESPACE_CODE.keys()].reduce((largest, code) => (code > largest ? code : largest), 0n)
      && EXCLUSIVE_UPPER_BOUND_OF_AN_IDENTIFIER_NUMBER < BN254_SCALAR_FIELD_PRIME)) {
  throw new Error("specification error: the identifier numbers do not fit the field or the namespace codes do not fit in three bits");
}

export class SealedIdentifierBox {
  // The box of R5: the ephemeral public key R = [x, y] and the masked identifier number c (all canonical field elements, as bigints). Whether a box is acceptable is judged when it is opened.
  constructor(ephemeral_public_key, masked_identifier_number) {
    this.ephemeral_public_key = ephemeral_public_key;
    this.masked_identifier_number = masked_identifier_number;
    Object.freeze(this);
  }
}

export class SealedBoxDoesNotOpenToAValidIdentifierNumber extends RangeError {
  // The number that the opening produced is not a valid identifier number: the box was made for another key, or was altered, or is not a box.
  constructor(message) {
    super(message);
    this.name = "SealedBoxDoesNotOpenToAValidIdentifierNumber";
  }
}

export function convert_canonical_identifier_text_to_identifier_number(canonical_identifier_text) {
  // Lossless: only the grammar of draft-drake-agent-identity-registry section 3.1 is accepted (a handle, another namespace or an upper-case letter is refused).
  if (typeof canonical_identifier_text !== "string" || !CANONICAL_IDENTIFIER_GRAMMAR.test(canonical_identifier_text)) {
    throw new RangeError("not a canonical AIRS identifier: urn:aid:<global|test>:id-ccccc-ccccc-ccccc-ccccc with consonants only");
  }
  const [, , namespace_name, identifier_body] = canonical_identifier_text.split(":");
  let consonant_number = 0n;
  for (const consonant of identifier_body.slice("id-".length).replaceAll("-", "")) {
    consonant_number = consonant_number * NUMBER_OF_CONSONANTS_IN_THE_ALPHABET + BigInt(CONSONANT_ALPHABET.indexOf(consonant));
  }
  return NUMBER_OF_NAMESPACE_CODES_RESERVED_IN_THE_LOW_BITS * consonant_number + NAMESPACE_CODE_BY_NAMESPACE_NAME[namespace_name];
}

export function convert_identifier_number_to_canonical_identifier_text(identifier_number) {
  // The inverse of the function above; a number that is not exactly one of its results (a reserved namespace code, or too large) is refused.
  if (typeof identifier_number !== "bigint") { throw new TypeError("an identifier number is a bigint"); }
  if (!(identifier_number >= 0n && identifier_number < EXCLUSIVE_UPPER_BOUND_OF_AN_IDENTIFIER_NUMBER)) { throw new RangeError("not an identifier number: out of range"); }
  const namespace_code = identifier_number % NUMBER_OF_NAMESPACE_CODES_RESERVED_IN_THE_LOW_BITS;
  if (!NAMESPACE_NAME_BY_NAMESPACE_CODE.has(namespace_code)) { throw new RangeError("not an identifier number: reserved namespace code"); }
  let remaining_consonant_number = identifier_number / NUMBER_OF_NAMESPACE_CODES_RESERVED_IN_THE_LOW_BITS;
  const consonants_from_least_significant = [];
  for (let position = 0; position < NUMBER_OF_CONSONANTS_IN_AN_IDENTIFIER; position += 1) {
    consonants_from_least_significant.push(CONSONANT_ALPHABET[Number(remaining_consonant_number % NUMBER_OF_CONSONANTS_IN_THE_ALPHABET)]);
    remaining_consonant_number /= NUMBER_OF_CONSONANTS_IN_THE_ALPHABET;
  }
  const consonants = consonants_from_least_significant.reverse().join("");
  const groups = [];
  for (let position = 0; position < NUMBER_OF_CONSONANTS_IN_AN_IDENTIFIER; position += NUMBER_OF_CONSONANTS_IN_EACH_GROUP) { groups.push(consonants.slice(position, position + NUMBER_OF_CONSONANTS_IN_EACH_GROUP)); }
  return `urn:aid:${NAMESPACE_NAME_BY_NAMESPACE_CODE.get(namespace_code)}:id-` + groups.join("-");
}

export function raise_unless_point_is_a_non_neutral_point_of_the_prime_order_subgroup(point, description_of_the_point) {
  // A point of Baby Jubjub in the prime-order subgroup whose x is not 0 (so not the neutral point and not the point of order 2). The circuit cannot check the subgroup (circomlib's
  // EscalarMulAny assumes it), so everything that multiplies such a point refuses one outside it first.
  if (!(Array.isArray(point) && point.length === 2 && point.every((coordinate) => typeof coordinate === "bigint" && coordinate >= 0n && coordinate < BN254_SCALAR_FIELD_PRIME))) {
    throw new RangeError(`${description_of_the_point} must be a pair of canonical field elements`);
  }
  if (!is_point_on_baby_jubjub_curve(point)) { throw new RangeError(`${description_of_the_point} is not a point of the curve`); }
  if (point[0] === 0n) { throw new RangeError(`${description_of_the_point} has x = 0 (the neutral point or the point of order 2)`); }
  const point_times_the_order = multiply_baby_jubjub_point_by_unreduced_scalar(point, BABY_JUBJUB_PRIME_SUBGROUP_ORDER_L);
  if (point_times_the_order[0] !== BABY_JUBJUB_NEUTRAL_POINT[0] || point_times_the_order[1] !== BABY_JUBJUB_NEUTRAL_POINT[1]) {
    throw new RangeError(`${description_of_the_point} is not in the prime-order subgroup (its order is not l)`);
  }
}

export function raise_unless_disclosure_agent_public_key_is_acceptable_for_sealing(disclosure_agent_public_key) {
  // A key to seal to must be a non-neutral point of the prime-order subgroup (with x = 0 a box could be opened by anybody: the neutral point makes the shared point R itself, which is published).
  raise_unless_point_is_a_non_neutral_point_of_the_prime_order_subgroup(disclosure_agent_public_key, "the Disclosure Agent key");
}

export function raise_unless_box_ephemeral_public_key_is_acceptable_for_opening(box_ephemeral_public_key) {
  // The Disclosure Agent multiplies R by its secret. An R with a part of small order would give the party that made the box a way to learn d modulo the cofactor (from whether the opening
  // succeeds), and R = (0, 1) a shared point that is not secret; a genuine box (from a verified proof) has R = r * Base8, so every opening refuses anything else.
  raise_unless_point_is_a_non_neutral_point_of_the_prime_order_subgroup(box_ephemeral_public_key, "the ephemeral public key of the box");
}

export function compute_the_box_that_seals_an_identifier_number_to_the_disclosure_agent_key(identifier_number, disclosure_agent_public_key, ephemeral_secret_scalar) {
  // The same arithmetic as the circuit, from the agent's side (the prover uses it to know what the proof must output, and refuses to hand out a proof whose outputs differ).
  raise_unless_disclosure_agent_public_key_is_acceptable_for_sealing(disclosure_agent_public_key);
  if (typeof identifier_number !== "bigint" || !(identifier_number >= 0n && identifier_number < BN254_SCALAR_FIELD_PRIME)) { throw new RangeError("the identifier number must be a canonical field element"); }
  const ephemeral_public_key = derive_public_key_point_from_canonical_secret_scalar(ephemeral_secret_scalar); // refuses a non-canonical r (0 or l and above)
  const shared_point = multiply_baby_jubjub_point_by_unreduced_scalar(disclosure_agent_public_key, ephemeral_secret_scalar);
  const box_key = poseidon_hash_of_field_elements([LABEL_FOR_SEAL_KEY, shared_point[0], shared_point[1]]);
  const stream_mask = poseidon_hash_of_field_elements([LABEL_FOR_SEAL_STREAM, box_key]);
  return new SealedIdentifierBox(ephemeral_public_key, (identifier_number + stream_mask) % BN254_SCALAR_FIELD_PRIME);
}

export function open_the_box_from_the_shared_point_of_the_disclosure_agent(box, shared_point) {
  // The last step of every opening (one key, or a threshold of key shares): from S = d * R to v. Throws SealedBoxDoesNotOpenToAValidIdentifierNumber unless v is an identifier number.
  const box_key = poseidon_hash_of_field_elements([LABEL_FOR_SEAL_KEY, shared_point[0], shared_point[1]]);
  const stream_mask = poseidon_hash_of_field_elements([LABEL_FOR_SEAL_STREAM, box_key]);
  const identifier_number = (((box.masked_identifier_number - stream_mask) % BN254_SCALAR_FIELD_PRIME) + BN254_SCALAR_FIELD_PRIME) % BN254_SCALAR_FIELD_PRIME;
  try {
    convert_identifier_number_to_canonical_identifier_text(identifier_number);
  } catch (problem) {
    // Only a refusal of the number (a RangeError, the counterpart of the Python ValueError) means "does not open"; anything else is a defect and is not turned into that answer.
    if (!(problem instanceof RangeError)) { throw problem; }
    throw new SealedBoxDoesNotOpenToAValidIdentifierNumber("the box does not open to an identifier number with this key");
  }
  return identifier_number;
}

export function raise_unless_the_box_is_a_box_that_could_come_from_a_verified_proof(box) {
  // What can be checked about a box without the proof: it is a SealedIdentifierBox of canonical field elements whose R is acceptable for opening (SealedBoxDoesNotOpenToAValidIdentifierNumber).
  try {
    if (!(box instanceof SealedIdentifierBox && typeof box.masked_identifier_number === "bigint" && box.masked_identifier_number >= 0n && box.masked_identifier_number < BN254_SCALAR_FIELD_PRIME)) {
      throw new RangeError("not a box");
    }
    raise_unless_box_ephemeral_public_key_is_acceptable_for_opening(box.ephemeral_public_key);
  } catch (problem) {
    if (!(problem instanceof RangeError)) { throw problem; } // as in the Python module only the refusals (ValueError there) are turned into this answer
    throw new SealedBoxDoesNotOpenToAValidIdentifierNumber(`the box is not a box that could come from a verified proof (${problem.message})`);
  }
}

export function open_the_box_with_the_disclosure_agent_secret_scalar(box, disclosure_agent_secret_scalar) {
  // The whole Disclosure Agent in one function: S = d * R, then the same steps as above.
  if (typeof disclosure_agent_secret_scalar !== "bigint" || !(disclosure_agent_secret_scalar >= 1n && disclosure_agent_secret_scalar < BABY_JUBJUB_PRIME_SUBGROUP_ORDER_L)) {
    throw new RangeError("the Disclosure Agent secret must be an integer from 1 to l - 1");
  }
  raise_unless_the_box_is_a_box_that_could_come_from_a_verified_proof(box);
  return open_the_box_from_the_shared_point_of_the_disclosure_agent(box, multiply_baby_jubjub_point_by_unreduced_scalar(box.ephemeral_public_key, disclosure_agent_secret_scalar));
}

export function convert_box_to_wire_texts(box) {
  // The presentation's `box` member: R x, R y and c, each as the wire text of a canonical field element.
  return [encode_field_element_as_wire_text(box.ephemeral_public_key[0]), encode_field_element_as_wire_text(box.ephemeral_public_key[1]), encode_field_element_as_wire_text(box.masked_identifier_number)];
}

export function convert_wire_texts_to_box(box_wire_texts) {
  // The inverse; refused unless there are exactly three canonical field elements (whether R is acceptable is judged when the box is opened).
  if (!(Array.isArray(box_wire_texts) && box_wire_texts.length === 3)) { throw new RangeError("a box is three wire texts: R x, R y and c"); }
  const [ephemeral_x, ephemeral_y, masked_identifier_number] = box_wire_texts.map((text) => decode_field_element_from_wire_text(text, "box member"));
  return new SealedIdentifierBox([ephemeral_x, ephemeral_y], masked_identifier_number);
}
