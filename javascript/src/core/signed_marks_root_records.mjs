// Signed marks root records of the Mark Publisher (draft Section 5.8 "signs a new root", decision F42), and the trust step that a relying party and an agent apply to them.
// Mirror of the Python module of the same name; see it for the design. The signed text starts with a format line that differs from the one of a list root (`airs-zkpr-signed-marks-root-v1`
// against `airs-zkpr-signed-root-v1`), so a signature made on a list root can never be offered as a marks root, and the reverse, even when one key signs both.
// Ed25519 comes from the two small functions of signed_root_records.mjs (node:crypto).
import {
  derive_public_key_hexadecimal_from_signing_seed_hexadecimal, ed25519_sign_message_octets_with_seed_octets, ed25519_verify_signature_octets } from "./signed_root_records.mjs";
import {
  PROTOCOL_CONVENTIONS, decode_field_element_from_wire_text, decode_lowercase_hexadecimal_text_of_exact_octet_count, encode_field_element_as_wire_text } from "./protocol_conventions_and_encodings.mjs";

const SPECIFICATION = PROTOCOL_CONVENTIONS.signed_marks_root_record;
export const SIGNED_MARKS_ROOT_FORMAT_TEXT = SPECIFICATION.format_text;
export const SIGNED_MARKS_ROOT_FIELDS_IN_SIGNED_ORDER = Object.freeze([...SPECIFICATION.fields_in_signed_order]);
export const SIGNED_MARKS_ROOT_RECORD_KEYS = Object.freeze(["format", ...SIGNED_MARKS_ROOT_FIELDS_IN_SIGNED_ORDER, "signature"]);
const LIST_NAME_PATTERN = new RegExp(PROTOCOL_CONVENTIONS.signed_root_record.list_name_pattern);
const MAXIMUM_SAFE_INTEGER = 9007199254740991;
const MAXIMUM_TREE_DEPTH = Number(PROTOCOL_CONVENTIONS.merkle_tree.maximum_supported_depth);
const INTEGER_FIELD_NAMES = ["list_version", "mark_count", "issued_at", "tree_depth"];

export class SignedMarksRootRecordError extends Error {
  // A signed marks root record is malformed, untrusted or has a bad signature; the message says which.
  constructor(message) {
    super(message);
    this.name = "SignedMarksRootRecordError";
  }
}

function require_integer_field(record, field_name) {
  // A JSON number such as 3.0 reads as 3 here (as in the Python module); the signature covers the decimal text of the value.
  const value = record[field_name];
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0 || value > MAXIMUM_SAFE_INTEGER) {
    throw new SignedMarksRootRecordError(`${field_name} must be an integer from 0 to ${MAXIMUM_SAFE_INTEGER}`);
  }
  return value;
}

export function compute_signed_text_octets_of_marks_root_record_fields(record) {
  // The exact octets that are signed. Validates every field; throws SignedMarksRootRecordError on anything non-canonical.
  if (record === null || typeof record !== "object" || Array.isArray(record)) { throw new SignedMarksRootRecordError("a signed marks root record must be an object"); }
  for (const field_name of SIGNED_MARKS_ROOT_FIELDS_IN_SIGNED_ORDER) {
    if (!Object.prototype.hasOwnProperty.call(record, field_name)) { throw new SignedMarksRootRecordError(`field ${field_name} is missing`); }
  }
  if (typeof record.list_name !== "string" || !LIST_NAME_PATTERN.test(record.list_name)) { throw new SignedMarksRootRecordError("list_name does not match the allowed pattern"); }
  const integer_values = {};
  for (const field_name of INTEGER_FIELD_NAMES) { integer_values[field_name] = require_integer_field(record, field_name); }
  if (!(integer_values.tree_depth >= 1 && integer_values.tree_depth <= MAXIMUM_TREE_DEPTH)) { throw new SignedMarksRootRecordError("tree_depth is out of range"); }
  if (BigInt(integer_values.mark_count) > (1n << BigInt(integer_values.tree_depth))) { throw new SignedMarksRootRecordError("mark_count exceeds the capacity of the tree"); }
  try {
    decode_field_element_from_wire_text(record.root, "root");
    decode_lowercase_hexadecimal_text_of_exact_octet_count(record.publisher_public_key, 32, "publisher_public_key");
  } catch (problem) {
    throw new SignedMarksRootRecordError(problem.message);
  }
  const lines = [SIGNED_MARKS_ROOT_FORMAT_TEXT, ...SIGNED_MARKS_ROOT_FIELDS_IN_SIGNED_ORDER.map((field_name) => {
    return `${field_name}=${Object.prototype.hasOwnProperty.call(integer_values, field_name) ? integer_values[field_name] : record[field_name]}`;
  })];
  return new Uint8Array(Buffer.from(lines.join("\n") + "\n", "utf8"));
}

export function create_signed_marks_root_record(signing_seed_hexadecimal, list_name, list_version, mark_count, issued_at, tree_depth, root) {
  const seed = decode_lowercase_hexadecimal_text_of_exact_octet_count(signing_seed_hexadecimal, 32, "signing seed");
  const record = {
    format: SIGNED_MARKS_ROOT_FORMAT_TEXT, list_name, list_version, mark_count, issued_at, tree_depth, root: encode_field_element_as_wire_text(root),
    publisher_public_key: derive_public_key_hexadecimal_from_signing_seed_hexadecimal(signing_seed_hexadecimal) };
  record.signature = Buffer.from(ed25519_sign_message_octets_with_seed_octets(seed, compute_signed_text_octets_of_marks_root_record_fields(record))).toString("hex");
  return record;
}

export function verify_signed_marks_root_record_against_trusted_publisher_keys(record, trusted_publisher_public_keys_hexadecimal) {
  // Throws SignedMarksRootRecordError unless the record is canonical, signed by one of the trusted keys, and the signature verifies.
  if (record === null || typeof record !== "object" || Array.isArray(record)) { throw new SignedMarksRootRecordError("the record must be an object with exactly the fields of a signed marks root record"); }
  const present_keys = Object.keys(record);
  if (present_keys.length !== SIGNED_MARKS_ROOT_RECORD_KEYS.length || !SIGNED_MARKS_ROOT_RECORD_KEYS.every((key) => present_keys.includes(key))) {
    throw new SignedMarksRootRecordError("the record must be an object with exactly the fields of a signed marks root record");
  }
  if (record.format !== SIGNED_MARKS_ROOT_FORMAT_TEXT) { throw new SignedMarksRootRecordError("unknown record format"); }
  const signed_text = compute_signed_text_octets_of_marks_root_record_fields(record);
  const trusted_keys = new Set(trusted_publisher_public_keys_hexadecimal);
  if (!trusted_keys.has(record.publisher_public_key)) { throw new SignedMarksRootRecordError("the publisher key is not one of the trusted keys"); }
  let signature;
  try {
    signature = decode_lowercase_hexadecimal_text_of_exact_octet_count(record.signature, 64, "signature");
  } catch (problem) {
    throw new SignedMarksRootRecordError(problem.message);
  }
  const public_key_octets = Buffer.from(record.publisher_public_key, "hex");
  if (!ed25519_verify_signature_octets(public_key_octets, signed_text, signature)) { throw new SignedMarksRootRecordError("the signature does not verify"); }
}

const TRUST_TOKEN = Symbol("trust_token_only_trust_signed_marks_root_has");

export class TrustedSignedMarksRoot {
  // A marks root record whose signature was checked against a trusted publisher key. Only trust_signed_marks_root makes these.
  constructor(trust_token, list_name, list_version, mark_count, issued_at, tree_depth, root, publisher_public_key_hexadecimal) {
    if (trust_token !== TRUST_TOKEN) { throw new TypeError("TrustedSignedMarksRoot objects are made only by trust_signed_marks_root"); }
    this.list_name = list_name;
    this.list_version = list_version;
    this.mark_count = mark_count;
    this.issued_at = issued_at;
    this.tree_depth = tree_depth;
    this.root = root;
    this.publisher_public_key_hexadecimal = publisher_public_key_hexadecimal;
    Object.freeze(this);
  }
}

export function trust_signed_marks_root(record, trusted_publisher_public_keys_hexadecimal) {
  verify_signed_marks_root_record_against_trusted_publisher_keys(record, trusted_publisher_public_keys_hexadecimal);
  return new TrustedSignedMarksRoot(
    TRUST_TOKEN, record.list_name, record.list_version, record.mark_count, record.issued_at, record.tree_depth, decode_field_element_from_wire_text(record.root, "root"), record.publisher_public_key);
}

export function trust_signed_marks_roots(records, trusted_publisher_public_keys_hexadecimal) {
  // Fail closed: the first record that does not verify throws SignedMarksRootRecordError (nothing is partly trusted).
  const trusted_keys = [...trusted_publisher_public_keys_hexadecimal];
  return records.map((record) => trust_signed_marks_root(record, trusted_keys));
}

export function select_newest_signed_marks_root_record_of_a_marks_list(records, list_name, trusted_publisher_public_keys_hexadecimal) {
  // The agent's side of rule 4 for marks: among the records of this marks list that verify against a trusted publisher key, the one with the greatest issued_at (ties: the greater
  // list_version, then the greater mark_count). A record that does not verify is ignored, never preferred. Returns the record itself, or null when no record qualifies.
  const trusted_keys = [...trusted_publisher_public_keys_hexadecimal];
  let best_record = null;
  let best_rank = null;
  for (const record of records) {
    let trusted_root;
    try { trusted_root = trust_signed_marks_root(record, trusted_keys); } catch (_problem) { continue; }
    if (trusted_root.list_name !== list_name) { continue; }
    const rank = [trusted_root.issued_at, trusted_root.list_version, trusted_root.mark_count];
    const is_newer = best_rank === null || rank[0] > best_rank[0] || (rank[0] === best_rank[0] && (rank[1] > best_rank[1] || (rank[1] === best_rank[1] && rank[2] > best_rank[2])));
    if (is_newer) { best_rank = rank; best_record = record; }
  }
  return best_record;
}
