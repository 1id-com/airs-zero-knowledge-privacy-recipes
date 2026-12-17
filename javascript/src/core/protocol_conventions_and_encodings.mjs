// The encodings and conventions of the recipes (spec/protocol_conventions.json): field element wire form, challenges, string_to_field,
// origins and scope strings, strict hexadecimal. The Python module of the same name implements the same rules; gates C1.2 and H0.4
// compare the two.
//
// Every decoder is STRICT: it accepts exactly one textual form per value (no uppercase digits, no missing padding, no trailing newline,
// no value at or above the field prime), because a verifier that accepts two spellings of one value can be made to disagree with another one.
import { createHash, randomBytes } from "node:crypto";
import { BN254_SCALAR_FIELD_PRIME } from "./bn254_field_and_baby_jubjub_constants.mjs";
import { load_specification_json_file } from "./specification_files_locator.mjs";

export const PROTOCOL_CONVENTIONS = load_specification_json_file("protocol_conventions.json");
export const PROTOCOL_IDENTIFIER = PROTOCOL_CONVENTIONS.protocol_identifier;

export const CHALLENGE_RANDOM_OCTETS = Number(PROTOCOL_CONVENTIONS.challenge.random_octets);
export const STRING_TO_FIELD_PREFIX_TEXT = PROTOCOL_CONVENTIONS.string_to_field.prefix_text;
export const STRING_TO_FIELD_ALLOWED_PURPOSES = Object.freeze([...PROTOCOL_CONVENTIONS.string_to_field.allowed_purposes]);
export const STRING_TO_FIELD_KEPT_OCTETS = Number(PROTOCOL_CONVENTIONS.string_to_field.kept_octets);
export const SCOPE_STRING_PREFIX = "airs-ticket-v1";
export const SCOPE_PERIOD_TEXT_MAXIMUM_OCTETS = Number(PROTOCOL_CONVENTIONS.scope.period_text_maximum_octets);
export const DEFAULT_MINIMUM_LIST_SIZE = Number(PROTOCOL_CONVENTIONS.defaults.minimum_list_size);
export const DEFAULT_MAXIMUM_ROOT_AGE_IN_SECONDS = Number(PROTOCOL_CONVENTIONS.defaults.maximum_root_age_in_seconds);
export const DEFAULT_MERKLE_TREE_DEPTH = Number(PROTOCOL_CONVENTIONS.merkle_tree.default_depth);

const FIELD_ELEMENT_WIRE_PATTERN = /^0x[0-9a-f]{64}$/;
const MAXIMUM_ORIGIN_OCTETS = 253;
const HOST_LABEL = "[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?";
const ORIGIN_PATTERN = new RegExp(`^(?<scheme>[A-Za-z]+)://(?<host>${HOST_LABEL}(?:\\.${HOST_LABEL})*)(?::(?<port>[1-9][0-9]{0,4}))?$`);
const DEFAULT_PORT_BY_SCHEME = { http: 80, https: 443 };
const UTF8_ENCODER = new TextEncoder();

function utf8_octets_of_well_formed_text(text, description_of_the_text) {
  if (typeof text !== "string") { throw new TypeError(`${description_of_the_text} must be a string`); }
  if (!text.isWellFormed()) { throw new RangeError(`${description_of_the_text} is not well-formed Unicode (it contains a lone surrogate)`); }
  return UTF8_ENCODER.encode(text);
}

export function encode_field_element_as_wire_text(field_element) {
  if (typeof field_element !== "bigint") { throw new TypeError("a field element must be a bigint"); }
  if (field_element < 0n || field_element >= BN254_SCALAR_FIELD_PRIME) { throw new RangeError("not a canonical field element (0 <= x < p)"); }
  return "0x" + field_element.toString(16).padStart(64, "0");
}

export function decode_field_element_from_wire_text(wire_text, description_of_the_value = "field element") {
  if (typeof wire_text !== "string" || !FIELD_ELEMENT_WIRE_PATTERN.test(wire_text)) {
    throw new RangeError(`${description_of_the_value} is not 0x followed by exactly 64 lowercase hexadecimal digits`);
  }
  const value = BigInt(wire_text);
  if (value >= BN254_SCALAR_FIELD_PRIME) { throw new RangeError(`${description_of_the_value} is not below the field prime`); }
  return value;
}

export function encode_octets_as_lowercase_hexadecimal_text(octets) {
  return Buffer.from(octets).toString("hex");
}

export function decode_lowercase_hexadecimal_text_of_exact_octet_count(text, exact_octet_count, description_of_the_value) {
  if (typeof text !== "string" || !new RegExp(`^[0-9a-f]{${2 * exact_octet_count}}$`).test(text)) {
    throw new RangeError(`${description_of_the_value} is not exactly ${2 * exact_octet_count} lowercase hexadecimal digits`);
  }
  return new Uint8Array(Buffer.from(text, "hex"));
}

export function convert_text_to_field_element_by_purpose(purpose, text) {
  // string_to_field: the first 31 octets of SHA-256("airs-zkpr-v1/string-to-field/" purpose 0x00 UTF-8(text)), big-endian.
  if (!STRING_TO_FIELD_ALLOWED_PURPOSES.includes(purpose)) { throw new RangeError(`unknown string_to_field purpose ${JSON.stringify(purpose)}`); }
  const text_octets = utf8_octets_of_well_formed_text(text, "text");
  const digest = createHash("sha256")
    .update(Buffer.from(STRING_TO_FIELD_PREFIX_TEXT + purpose, "ascii")).update(Buffer.from([0])).update(text_octets).digest();
  return BigInt("0x" + digest.subarray(0, STRING_TO_FIELD_KEPT_OCTETS).toString("hex"));
}

export function canonicalize_origin_text(origin_text) {
  // Returns the canonical origin (lowercase scheme and host, default port dropped) or throws (see the origin rules of the spec).
  if (typeof origin_text !== "string" || !origin_text.isWellFormed() || UTF8_ENCODER.encode(origin_text).length > MAXIMUM_ORIGIN_OCTETS) {
    throw new RangeError("origin is not a text of at most 253 octets");
  }
  const match = ORIGIN_PATTERN.exec(origin_text);
  if (match === null) {
    throw new RangeError("origin must be scheme://host[:port] with an http or https scheme, an ASCII host and no userinfo, path, query or fragment");
  }
  const scheme = match.groups.scheme.toLowerCase();
  if (!Object.prototype.hasOwnProperty.call(DEFAULT_PORT_BY_SCHEME, scheme)) { throw new RangeError("origin scheme must be http or https"); }
  const host = match.groups.host.toLowerCase();
  let port_text = match.groups.port;
  if (port_text !== undefined) {
    const port = Number(port_text);
    if (!(port >= 1 && port <= 65535)) { throw new RangeError("origin port must be 1..65535"); }
    if (port === DEFAULT_PORT_BY_SCHEME[scheme]) { port_text = undefined; }
  }
  return `${scheme}://${host}` + (port_text !== undefined ? `:${port_text}` : "");
}

export function build_scope_string_from_origin_and_period_text(origin_text, period_text) {
  // airs-ticket-v1|<canonical origin>|<period text>; the period text may be empty and may not contain | or control characters.
  if (typeof period_text !== "string") { throw new TypeError("period text must be a string"); }
  if (period_text.includes("|") || [...period_text].some((character) => character.codePointAt(0) < 0x20 || character.codePointAt(0) === 0x7f)) {
    throw new RangeError("period text must not contain | or control characters");
  }
  const period_octets = utf8_octets_of_well_formed_text(period_text, "period text");
  if (period_octets.length > SCOPE_PERIOD_TEXT_MAXIMUM_OCTETS) { throw new RangeError(`period text is longer than ${SCOPE_PERIOD_TEXT_MAXIMUM_OCTETS} octets`); }
  return `${SCOPE_STRING_PREFIX}|${canonicalize_origin_text(origin_text)}|${period_text}`;
}

export function convert_origin_and_period_text_to_scope_field_element(origin_text, period_text) {
  return convert_text_to_field_element_by_purpose("scope", build_scope_string_from_origin_and_period_text(origin_text, period_text));
}

export function generate_fresh_random_challenge_field_element() {
  for (;;) {
    const challenge = BigInt("0x" + randomBytes(CHALLENGE_RANDOM_OCTETS).toString("hex"));
    if (challenge !== 0n) { return challenge; }
  }
}

// One step for a relying party: a fresh random challenge in the wire form that is sent to the agent and later passed to the verifier as `expected_challenge`.
export function generate_fresh_challenge_wire_text() {
  return encode_field_element_as_wire_text(generate_fresh_random_challenge_field_element());
}

export function decode_challenge_from_wire_text(wire_text) {
  const challenge = decode_field_element_from_wire_text(wire_text, "challenge");
  if (challenge === 0n) { throw new RangeError("challenge must not be zero"); }
  return challenge;
}

export function split_scope_string_into_prefix_origin_and_period(scope_string) {
  const parts = scope_string.split("|");
  if (parts.length !== 3) { throw new RangeError("a scope string has exactly three parts separated by |"); }
  return parts;
}
