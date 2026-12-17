// Signed root records of the publishers' lists (draft Section 4.2 step 2, RC-03), and the trust step that a Relying Party applies to them.
// Mirror of the Python module of the same name; see it for the design. Ed25519 comes from node:crypto behind the two small functions
// below (swap them for a browser implementation without touching the rest).
import { createPrivateKey, createPublicKey, generateKeyPairSync, sign as node_sign, verify as node_verify } from "node:crypto";
import {
  PROTOCOL_CONVENTIONS, decode_field_element_from_wire_text, decode_lowercase_hexadecimal_text_of_exact_octet_count, encode_field_element_as_wire_text }
  from "./protocol_conventions_and_encodings.mjs";

const SPECIFICATION = PROTOCOL_CONVENTIONS.signed_root_record;
export const SIGNED_ROOT_FORMAT_TEXT = SPECIFICATION.format_text;
export const SIGNED_ROOT_FIELDS_IN_SIGNED_ORDER = Object.freeze([...SPECIFICATION.fields_in_signed_order]);
export const SIGNED_ROOT_RECORD_KEYS = Object.freeze(["format", ...SIGNED_ROOT_FIELDS_IN_SIGNED_ORDER, "signature"]);
const LIST_NAME_PATTERN = new RegExp(SPECIFICATION.list_name_pattern);
const MAXIMUM_SAFE_INTEGER = 9007199254740991;
const MAXIMUM_TREE_DEPTH = Number(PROTOCOL_CONVENTIONS.merkle_tree.maximum_supported_depth);
const INTEGER_FIELD_NAMES = ["list_version", "entry_count", "issued_at", "tree_depth"];
const PKCS8_ED25519_SEED_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
const SPKI_ED25519_PUBLIC_KEY_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

export class SignedRootRecordError extends Error {
  constructor(message) {
    super(message);
    this.name = "SignedRootRecordError";
  }
}

export function ed25519_sign_message_octets_with_seed_octets(seed_octets, message_octets) {
  const private_key = createPrivateKey({ key: Buffer.concat([PKCS8_ED25519_SEED_PREFIX, Buffer.from(seed_octets)]), format: "der", type: "pkcs8" });
  return new Uint8Array(node_sign(null, Buffer.from(message_octets), private_key));
}

export function ed25519_verify_signature_octets(public_key_octets, message_octets, signature_octets) {
  const public_key = createPublicKey({ key: Buffer.concat([SPKI_ED25519_PUBLIC_KEY_PREFIX, Buffer.from(public_key_octets)]), format: "der", type: "spki" });
  return node_verify(null, Buffer.from(message_octets), public_key, Buffer.from(signature_octets));
}

function require_integer_field(record, field_name) {
  // A JSON number such as 3.0 reads as 3 here (as in Python's module, which accepts an integral float); the signature covers the decimal text of the value.
  const value = record[field_name];
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0 || value > MAXIMUM_SAFE_INTEGER) {
    throw new SignedRootRecordError(`${field_name} must be an integer from 0 to ${MAXIMUM_SAFE_INTEGER}`);
  }
  return value;
}

export function compute_signed_text_octets_of_root_record_fields(record) {
  // The exact octets that are signed. Validates every field; throws SignedRootRecordError on anything non-canonical.
  if (record === null || typeof record !== "object" || Array.isArray(record)) { throw new SignedRootRecordError("a signed root record must be an object"); }
  for (const field_name of SIGNED_ROOT_FIELDS_IN_SIGNED_ORDER) {
    if (!Object.prototype.hasOwnProperty.call(record, field_name)) { throw new SignedRootRecordError(`field ${field_name} is missing`); }
  }
  if (typeof record.list_name !== "string" || !LIST_NAME_PATTERN.test(record.list_name)) { throw new SignedRootRecordError("list_name does not match the allowed pattern"); }
  const integer_values = {};
  for (const field_name of INTEGER_FIELD_NAMES) { integer_values[field_name] = require_integer_field(record, field_name); }
  if (!(integer_values.tree_depth >= 1 && integer_values.tree_depth <= MAXIMUM_TREE_DEPTH)) { throw new SignedRootRecordError("tree_depth is out of range"); }
  if (BigInt(integer_values.entry_count) > (1n << BigInt(integer_values.tree_depth))) { throw new SignedRootRecordError("entry_count exceeds the capacity of the tree"); }
  try {
    decode_field_element_from_wire_text(record.root, "root");
    decode_lowercase_hexadecimal_text_of_exact_octet_count(record.publisher_public_key, 32, "publisher_public_key");
  } catch (problem) {
    throw new SignedRootRecordError(problem.message);
  }
  const lines = [SIGNED_ROOT_FORMAT_TEXT, ...SIGNED_ROOT_FIELDS_IN_SIGNED_ORDER.map((field_name) => {
    return `${field_name}=${Object.prototype.hasOwnProperty.call(integer_values, field_name) ? integer_values[field_name] : record[field_name]}`;
  })];
  return new Uint8Array(Buffer.from(lines.join("\n") + "\n", "utf8"));
}

export function generate_publisher_signing_seed_and_public_key_hexadecimal() {
  // Development helper: a fresh Ed25519 key. Returns [private seed hex, public key hex]. Keep the seed secret.
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const seed = privateKey.export({ format: "der", type: "pkcs8" }).subarray(PKCS8_ED25519_SEED_PREFIX.length);
  const public_key = publicKey.export({ format: "der", type: "spki" }).subarray(SPKI_ED25519_PUBLIC_KEY_PREFIX.length);
  return [Buffer.from(seed).toString("hex"), Buffer.from(public_key).toString("hex")];
}

export function derive_public_key_hexadecimal_from_signing_seed_hexadecimal(signing_seed_hexadecimal) {
  const seed = decode_lowercase_hexadecimal_text_of_exact_octet_count(signing_seed_hexadecimal, 32, "signing seed");
  const private_key = createPrivateKey({ key: Buffer.concat([PKCS8_ED25519_SEED_PREFIX, Buffer.from(seed)]), format: "der", type: "pkcs8" });
  return Buffer.from(createPublicKey(private_key).export({ format: "der", type: "spki" }).subarray(SPKI_ED25519_PUBLIC_KEY_PREFIX.length)).toString("hex");
}

export function create_signed_root_record(signing_seed_hexadecimal, list_name, list_version, entry_count, issued_at, tree_depth, root) {
  const seed = decode_lowercase_hexadecimal_text_of_exact_octet_count(signing_seed_hexadecimal, 32, "signing seed");
  const record = {
    format: SIGNED_ROOT_FORMAT_TEXT, list_name, list_version, entry_count, issued_at, tree_depth, root: encode_field_element_as_wire_text(root),
    publisher_public_key: derive_public_key_hexadecimal_from_signing_seed_hexadecimal(signing_seed_hexadecimal) };
  record.signature = Buffer.from(ed25519_sign_message_octets_with_seed_octets(seed, compute_signed_text_octets_of_root_record_fields(record))).toString("hex");
  return record;
}

export function verify_signed_root_record_against_trusted_publisher_keys(record, trusted_publisher_public_keys_hexadecimal) {
  // Throws SignedRootRecordError unless the record is canonical, signed by one of the trusted keys, and the signature verifies.
  if (record === null || typeof record !== "object" || Array.isArray(record)) { throw new SignedRootRecordError("the record must be an object with exactly the fields of a signed root record"); }
  const present_keys = Object.keys(record);
  if (present_keys.length !== SIGNED_ROOT_RECORD_KEYS.length || !SIGNED_ROOT_RECORD_KEYS.every((key) => present_keys.includes(key))) {
    throw new SignedRootRecordError("the record must be an object with exactly the fields of a signed root record");
  }
  if (record.format !== SIGNED_ROOT_FORMAT_TEXT) { throw new SignedRootRecordError("unknown record format"); }
  const signed_text = compute_signed_text_octets_of_root_record_fields(record);
  const trusted_keys = new Set(trusted_publisher_public_keys_hexadecimal);
  if (!trusted_keys.has(record.publisher_public_key)) { throw new SignedRootRecordError("the publisher key is not one of the trusted keys"); }
  let signature;
  try {
    signature = decode_lowercase_hexadecimal_text_of_exact_octet_count(record.signature, 64, "signature");
  } catch (problem) {
    throw new SignedRootRecordError(problem.message);
  }
  const public_key_octets = Buffer.from(record.publisher_public_key, "hex");
  if (!ed25519_verify_signature_octets(public_key_octets, signed_text, signature)) { throw new SignedRootRecordError("the signature does not verify"); }
}

const TRUST_TOKEN = Symbol("trust_token_only_trust_signed_list_root_has");

export class TrustedSignedListRoot {
  // A root record whose signature was checked against a trusted publisher key. Only trust_signed_list_root makes these.
  constructor(trust_token, list_name, list_version, entry_count, issued_at, tree_depth, root, publisher_public_key_hexadecimal) {
    if (trust_token !== TRUST_TOKEN) { throw new TypeError("TrustedSignedListRoot objects are made only by trust_signed_list_root"); }
    this.list_name = list_name;
    this.list_version = list_version;
    this.entry_count = entry_count;
    this.issued_at = issued_at;
    this.tree_depth = tree_depth;
    this.root = root;
    this.publisher_public_key_hexadecimal = publisher_public_key_hexadecimal;
    Object.freeze(this);
  }
}

export function trust_signed_list_root(record, trusted_publisher_public_keys_hexadecimal) {
  verify_signed_root_record_against_trusted_publisher_keys(record, trusted_publisher_public_keys_hexadecimal);
  return new TrustedSignedListRoot(
    TRUST_TOKEN, record.list_name, record.list_version, record.entry_count, record.issued_at, record.tree_depth,
    decode_field_element_from_wire_text(record.root, "root"), record.publisher_public_key);
}

export function trust_signed_list_roots(records, trusted_publisher_public_keys_hexadecimal) {
  // Fail closed: the first record that does not verify throws SignedRootRecordError (nothing is partly trusted).
  const trusted_keys = [...trusted_publisher_public_keys_hexadecimal];
  return records.map((record) => trust_signed_list_root(record, trusted_keys));
}

export function select_newest_signed_root_record_of_a_list(records, list_name, trusted_publisher_public_keys_hexadecimal) {
  // The agent's side of rule 4 ("use the newest root"): among the records that belong to this list AND verify against a trusted publisher key, the one with the greatest issued_at
  // (ties: the greater list_version, then the greater entry_count). A record that does not verify is ignored, never preferred, so a forged "newer" record changes nothing.
  // Returns the record itself (the object that was passed in), or null when no record qualifies.
  const trusted_keys = [...trusted_publisher_public_keys_hexadecimal];
  let best_record = null;
  let best_rank = null;
  for (const record of records) {
    let trusted_root;
    try { trusted_root = trust_signed_list_root(record, trusted_keys); } catch (_problem) { continue; }
    if (trusted_root.list_name !== list_name) { continue; }
    const rank = [trusted_root.issued_at, trusted_root.list_version, trusted_root.entry_count];
    const is_newer = best_rank === null || rank[0] > best_rank[0] || (rank[0] === best_rank[0] && (rank[1] > best_rank[1] || (rank[1] === best_rank[1] && rank[2] > best_rank[2])));
    if (is_newer) { best_rank = rank; best_record = record; }
  }
  return best_record;
}
