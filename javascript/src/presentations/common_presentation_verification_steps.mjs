// The verification steps that every list-membership recipe (R1, R2, R3, and later R4, R5, R8) shares, in the order of spec/error_codes.json "verification_order".
// Mirror of the Python module of the same name: the same steps in the same order, so both languages return the same reason for the same input.
//
// A step that fails throws `PresentationRejectedWithReasonCode`; the recipe's verifier function catches it and returns the machine-readable reason. Steps never trust a value
// that the presenter merely claims: the public signals that the proof is checked against are built from the verifier's OWN values (its origin and period, its own challenge,
// the root from its own trusted set).
import { BN254_SCALAR_FIELD_PRIME } from "../core/bn254_field_and_baby_jubjub_constants.mjs";
import {
  PROTOCOL_CONVENTIONS, build_scope_string_from_origin_and_period_text, canonicalize_origin_text, convert_text_to_field_element_by_purpose, decode_challenge_from_wire_text,
  decode_field_element_from_wire_text } from "../core/protocol_conventions_and_encodings.mjs";
import {
  ALLOWED_CLOCK_SKEW_IN_SECONDS, BN254_BASE_FIELD_PRIME_Q, MAXIMUM_PROOF_TEXT_LENGTH_IN_CHARACTERS, PRESENTATION_FORMAT_TEXT } from "../core/recipe_definitions_and_circuit_parameter_files.mjs";
import { TrustedSignedListRoot } from "../core/signed_root_records.mjs";
import { load_specification_json_file } from "../core/specification_files_locator.mjs";

const KNOWN_REASON_CODES = new Set(load_specification_json_file("error_codes.json").codes.map((entry) => entry.code));
const LIST_NAME_PATTERN = new RegExp(PROTOCOL_CONVENTIONS.signed_root_record.list_name_pattern);
const CANONICAL_DECIMAL_TEXT_PATTERN = /^(0|[1-9][0-9]{0,76})$/; // at most 77 digits: the base field prime has 77
const PROOF_OBJECT_MEMBER_NAMES = ["pi_a", "pi_b", "pi_c", "protocol", "curve"];
const CANONICAL_BASE64_PATTERN = /^[A-Za-z0-9+/]*={0,2}$/;

export class PresentationRejectedWithReasonCode extends Error {
  constructor(reason_code) {
    if (!KNOWN_REASON_CODES.has(reason_code)) { throw new Error(`programming error: ${JSON.stringify(reason_code)} is not in spec/error_codes.json`); }
    super(reason_code);
    this.name = "PresentationRejectedWithReasonCode";
    this.reason_code = reason_code;
  }
}

function is_plain_object(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

export function reject_unless_presentation_is_an_object_of_this_recipe_with_exactly_its_members(presentation, recipe_definition) {
  if (!is_plain_object(presentation)) { throw new PresentationRejectedWithReasonCode("presentation_not_an_object"); }
  if (!Object.prototype.hasOwnProperty.call(presentation, "recipe") || presentation.recipe !== recipe_definition.recipe_name) {
    throw new PresentationRejectedWithReasonCode("presentation_wrong_recipe");
  }
  if (recipe_definition.presentation_member_names.some((member_name) => !Object.prototype.hasOwnProperty.call(presentation, member_name))) {
    throw new PresentationRejectedWithReasonCode("presentation_field_missing");
  }
  if (Object.keys(presentation).length !== recipe_definition.presentation_member_names.length || presentation.format !== PRESENTATION_FORMAT_TEXT) {
    throw new PresentationRejectedWithReasonCode("presentation_field_malformed");
  }
  const text_member_names = ["list", "proof"];
  if (Object.prototype.hasOwnProperty.call(presentation, "scope")) { text_member_names.push("scope"); }
  for (const member_name of text_member_names) {
    if (typeof presentation[member_name] !== "string") { throw new PresentationRejectedWithReasonCode("presentation_field_malformed"); }
  }
  if (!LIST_NAME_PATTERN.test(presentation.list)) { throw new PresentationRejectedWithReasonCode("presentation_field_malformed"); }
  return presentation;
}

export function decode_wire_field_element_member_or_reject(presentation, member_name) {
  try {
    return decode_field_element_from_wire_text(presentation[member_name], member_name);
  } catch (problem) {
    throw new PresentationRejectedWithReasonCode("presentation_field_malformed");
  }
}

export function derive_expected_scope_text_and_field_element_or_reject(relying_party_origin, nickname_period) {
  let canonical_origin;
  try {
    canonical_origin = canonicalize_origin_text(relying_party_origin);
  } catch (problem) {
    throw new PresentationRejectedWithReasonCode("relying_party_origin_invalid");
  }
  let scope_text;
  try {
    scope_text = build_scope_string_from_origin_and_period_text(canonical_origin, nickname_period);
  } catch (problem) {
    throw new PresentationRejectedWithReasonCode("nickname_period_invalid");
  }
  return [scope_text, convert_text_to_field_element_by_purpose("scope", scope_text)];
}

export function decode_expected_challenge_or_reject(expected_challenge) {
  try {
    return decode_challenge_from_wire_text(expected_challenge);
  } catch (problem) {
    throw new PresentationRejectedWithReasonCode("expected_challenge_invalid");
  }
}

export function select_newest_trusted_root_of_the_presented_list_or_reject(
  presented_list_name, presented_list_root, trusted_signed_list_roots, maximum_root_age_in_seconds, minimum_list_size, expected_tree_depth, now_unix_seconds) {
  if (!Array.isArray(trusted_signed_list_roots) || !trusted_signed_list_roots.every((item) => item instanceof TrustedSignedListRoot)) {
    throw new PresentationRejectedWithReasonCode("roots_not_verified");
  }
  const matching_roots = trusted_signed_list_roots.filter((item) => item.list_name === presented_list_name && item.root === presented_list_root);
  if (matching_roots.length === 0) { throw new PresentationRejectedWithReasonCode("root_not_trusted"); }
  // DECISIONS F25 (gate C2.9 check 4): EVERY matching record of the newest issue time is judged, not the first one that is met, so that the outcome never depends on the order in which
  // the trusted set is held (the same rule as the Python verifier's). Two valid signatures over one root and one second that differ in tree depth or entry count are the publisher
  // contradicting itself: one wrong depth refuses, and the smaller entry count is the one that the list size is judged by. (All of them have the same `root`, the only member used after this.)
  const newest_issued_at = matching_roots.reduce((newest, item) => { return item.issued_at > newest ? item.issued_at : newest; }, matching_roots[0].issued_at);
  const newest_matching_roots = matching_roots.filter((item) => item.issued_at === newest_issued_at);
  const newest_matching_root = newest_matching_roots.reduce((smallest, item) => {
    return compare_trusted_roots_by_entry_count_then_list_version_then_publisher_key(item, smallest) < 0 ? item : smallest;
  });
  if (now_unix_seconds - newest_matching_root.issued_at > maximum_root_age_in_seconds) { throw new PresentationRejectedWithReasonCode("root_too_old"); }
  if (newest_matching_root.issued_at - now_unix_seconds > ALLOWED_CLOCK_SKEW_IN_SECONDS) { throw new PresentationRejectedWithReasonCode("root_issued_in_the_future"); }
  if (newest_matching_roots.some((item) => item.tree_depth !== expected_tree_depth)) { throw new PresentationRejectedWithReasonCode("root_depth_mismatch"); }
  if (newest_matching_root.entry_count < minimum_list_size) { throw new PresentationRejectedWithReasonCode("list_too_small"); }
  return newest_matching_root;
}

function compare_trusted_roots_by_entry_count_then_list_version_then_publisher_key(left, right) {
  // The same order as the Python verifier's `min` key (entry_count, list_version, publisher key as lowercase hexadecimal text, which compares the same in both languages).
  if (left.entry_count !== right.entry_count) { return left.entry_count < right.entry_count ? -1 : 1; }
  if (left.list_version !== right.list_version) { return left.list_version < right.list_version ? -1 : 1; }
  if (left.publisher_public_key_hexadecimal !== right.publisher_public_key_hexadecimal) { return left.publisher_public_key_hexadecimal < right.publisher_public_key_hexadecimal ? -1 : 1; }
  return 0;
}

function reject_unless_canonical_decimal_text_below(value, exclusive_upper_bound) {
  if (!(typeof value === "string" && CANONICAL_DECIMAL_TEXT_PATTERN.test(value) && BigInt(value) < exclusive_upper_bound)) {
    throw new PresentationRejectedWithReasonCode("proof_malformed");
  }
}

export function decode_proof_text_into_snarkjs_proof_object_or_reject(proof_text) {
  // base64 (standard alphabet, padded, canonical) of the UTF-8 JSON text of the snarkjs proof; then the shape rules (exactly the five members; canonical decimal coordinates
  // below the base field prime; affine form). Anything else is `proof_malformed` (whether the proof is VALID is decided later by the engine).
  if (proof_text.length > MAXIMUM_PROOF_TEXT_LENGTH_IN_CHARACTERS) { throw new PresentationRejectedWithReasonCode("proof_malformed"); }
  if (proof_text.length % 4 !== 0 || !CANONICAL_BASE64_PATTERN.test(proof_text)) { throw new PresentationRejectedWithReasonCode("proof_malformed"); }
  const proof_octets = Buffer.from(proof_text, "base64");
  if (proof_octets.toString("base64") !== proof_text) { throw new PresentationRejectedWithReasonCode("proof_malformed"); } // rejects non-zero padding bits
  let proof;
  try {
    // ignoreBOM: true keeps a byte order mark in the text, so that JSON.parse refuses it exactly as Python's json.loads does.
    // A repeated member name takes the last value in both languages (spec: proof_text_encoding).
    proof = JSON.parse(new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(proof_octets));
  } catch (problem) {
    throw new PresentationRejectedWithReasonCode("proof_malformed");
  }
  if (!is_plain_object(proof)) { throw new PresentationRejectedWithReasonCode("proof_malformed"); }
  const member_names = Object.keys(proof);
  if (member_names.length !== PROOF_OBJECT_MEMBER_NAMES.length || !PROOF_OBJECT_MEMBER_NAMES.every((name) => member_names.includes(name))) {
    throw new PresentationRejectedWithReasonCode("proof_malformed");
  }
  if (proof.protocol !== "groth16" || proof.curve !== "bn128") { throw new PresentationRejectedWithReasonCode("proof_malformed"); }
  for (const point_member_name of ["pi_a", "pi_c"]) {
    const point = proof[point_member_name];
    if (!(Array.isArray(point) && point.length === 3)) { throw new PresentationRejectedWithReasonCode("proof_malformed"); }
    for (const coordinate of point) { reject_unless_canonical_decimal_text_below(coordinate, BN254_BASE_FIELD_PRIME_Q); }
    if (point[2] !== "1") { throw new PresentationRejectedWithReasonCode("proof_malformed"); }
  }
  const point_in_g2 = proof.pi_b;
  if (!(Array.isArray(point_in_g2) && point_in_g2.length === 3 && point_in_g2.every((pair) => Array.isArray(pair) && pair.length === 2))) {
    throw new PresentationRejectedWithReasonCode("proof_malformed");
  }
  for (const pair of point_in_g2) {
    for (const coordinate of pair) { reject_unless_canonical_decimal_text_below(coordinate, BN254_BASE_FIELD_PRIME_Q); }
  }
  if (point_in_g2[2][0] !== "1" || point_in_g2[2][1] !== "0") { throw new PresentationRejectedWithReasonCode("proof_malformed"); }
  return proof;
}

export function encode_snarkjs_proof_object_as_presentation_proof_text(proof) {
  return Buffer.from(JSON.stringify(proof), "utf8").toString("base64");
}

export function build_public_signal_decimal_texts_in_circuit_order(recipe_definition, public_values_by_signal_name) {
  const given_names = Object.keys(public_values_by_signal_name);
  if (given_names.length !== recipe_definition.public_signal_order.length || !recipe_definition.public_signal_order.every((name) => given_names.includes(name))) {
    throw new Error("programming error: the public values do not match the recipe's public signal order");
  }
  return recipe_definition.public_signal_order.map((signal_name) => {
    const value = public_values_by_signal_name[signal_name];
    if (!(typeof value === "bigint" && value >= 0n && value < BN254_SCALAR_FIELD_PRIME)) { throw new Error("programming error: a public signal is not a canonical field element"); }
    return value.toString();
  });
}

export async function reject_unless_groth16_proof_verifies(groth16_verification_engine, verification_key, proof, public_signal_texts) {
  const outcome = await groth16_verification_engine.verify_groth16_proof_given_in_snarkjs_json_form(verification_key, proof, [...public_signal_texts]);
  if (outcome.proof_is_valid_for_this_verification_key_and_these_public_signals !== true) { throw new PresentationRejectedWithReasonCode("proof_invalid"); }
}
