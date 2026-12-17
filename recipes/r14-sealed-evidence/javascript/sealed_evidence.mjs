// R14 Sealed Evidence (draft Section 5.14). Mirror of the Python module of the same name; see it for the flow (commit, log, disclose), what the composition does NOT do, and the order of the
// checks. Differences of form only: hashes and octet strings are Buffers (hexadecimal texts at the interfaces), tree sizes and timestamps are JavaScript numbers (safe integers, the same
// limit as in Python), the two presentation steps are async, and a JSON number such as 1.0 reads as the integer 1 here (JavaScript cannot tell them apart; Python refuses 1.0): the wire
// format of this recipe writes integers without a decimal point.
import { createHash, createPrivateKey, createPublicKey, randomBytes, sign as node_sign, verify as node_verify } from "node:crypto";
import { derive_a_challenge_wire_text_that_covers_the_message_of_a_composition } from "../../../javascript/src/core/challenges_that_cover_the_message_of_a_composition.mjs";
import {
  AppendOnlyRfc9162MerkleTreeKeepingEveryLeafHash, Rfc9162TreeRefused, hash_the_data_of_one_leaf_of_an_rfc_9162_tree, verify_a_consistency_proof_of_rfc_9162,
  verify_an_inclusion_proof_of_rfc_9162 } from "../../../javascript/src/core/merkle_tree_hash_and_proofs_of_rfc_9162.mjs";
import { decode_lowercase_hexadecimal_text_of_exact_octet_count } from "../../../javascript/src/core/protocol_conventions_and_encodings.mjs";
import {
  create_scoped_nickname_presentation, verify_scoped_nickname_presentation } from "../../r1-scoped-nickname-presentation/javascript/scoped_nickname_presentation.mjs";

export const COMPOSITION_NAME_FOR_CHALLENGES = "sealed-evidence";
export const LOG_ENTRY_LABEL_TEXT = "airs-zkpr-v1/sealed-evidence-entry";
export const TREE_HEAD_LABEL_TEXT = "airs-zkpr-v1/sealed-evidence-tree-head";
export const DISCLOSURE_BUNDLE_LABEL_TEXT = "airs-zkpr-v1/sealed-evidence-disclosure-bundle";
export const DEFAULT_NICKNAME_PERIOD_OF_A_SEALED_EVIDENCE_LOG = "sealed-evidence-log";
export const SALT_OCTET_COUNT_OF_A_CLAIM = 32;
export const MAXIMUM_CLAIMS_IN_A_RECORD = 4096;
export const MAXIMUM_OCTETS_OF_A_CLAIM_NAME_OR_VALUE = 4096;
export const MAXIMUM_CLOCK_SKEW_IN_SECONDS = 300;
export const MAXIMUM_SAFE_INTEGER_OF_BOTH_LANGUAGES = 9007199254740991;
export const LOG_ENTRY_OCTET_COUNT = LOG_ENTRY_LABEL_TEXT.length + 1 + 32 + 32 + 4;
const LOG_IDENTIFIER_PATTERN = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;
const BASE64_URL_TEXT_PATTERN = /^[A-Za-z0-9_-]*$/;
const NICKNAME_WIRE_TEXT_PATTERN = /^0x[0-9a-f]{64}$/;
const PKCS8_ED25519_SEED_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
const SPKI_ED25519_PUBLIC_KEY_PREFIX = Buffer.from("302a300506032b6570032100", "hex");
const STRICT_UTF8_DECODER = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

export class SealedEvidenceRefused extends Error {
  // An input of the composition is malformed or an operation was refused. `reason_code` is a short stable word (the same words as in Python); messages never contain a salt or a claim value.
  constructor(reason_code, safe_message) {
    super(`${reason_code}: ${safe_message}`);
    this.name = "SealedEvidenceRefused";
    this.reason_code = reason_code;
    this.safe_message = safe_message;
  }
}

function is_a_whole_number(value) {
  return typeof value === "number" && Number.isSafeInteger(value);
}

function has_exactly_these_property_names(value, expected_names) {
  if (typeof value !== "object" || value === null || Array.isArray(value)) { return false; }
  const actual = Object.keys(value).sort();
  const wanted = [...expected_names].sort();
  return actual.length === wanted.length && actual.every((name, index) => name === wanted[index]);
}

// ------------------------------------------------------------------------------------------------------------------------------------------ disclosures (RFC 9901 Section 4.2)

export function encode_octets_as_base64url_text_without_padding(octets) {
  return Buffer.from(octets).toString("base64url");
}

export function decode_base64url_text_without_padding_or_refuse(text) {
  // Strict: only the characters of the base64url alphabet, no padding, and the canonical form (the text must be what encoding the decoded octets gives).
  if (typeof text !== "string" || !BASE64_URL_TEXT_PATTERN.test(text) || text.length % 4 === 1) { throw new SealedEvidenceRefused("disclosure_malformed", "the text is not base64url without padding"); }
  const decoded = Buffer.from(text, "base64url");
  if (encode_octets_as_base64url_text_without_padding(decoded) !== text) { throw new SealedEvidenceRefused("disclosure_malformed", "the base64url text is not in canonical form"); }
  return decoded;
}

function require_well_formed_text(text, description) {
  if (typeof text !== "string") { throw new SealedEvidenceRefused("claim_malformed", `${description} must be text`); }
  if (!text.isWellFormed()) { throw new SealedEvidenceRefused("claim_malformed", `${description} is not well-formed Unicode`); }
  if (Buffer.byteLength(text, "utf8") > MAXIMUM_OCTETS_OF_A_CLAIM_NAME_OR_VALUE) {
    throw new SealedEvidenceRefused("claim_malformed", `${description} is longer than ${MAXIMUM_OCTETS_OF_A_CLAIM_NAME_OR_VALUE} octets`);
  }
  return text;
}

export function make_the_disclosure_text_of_one_claim(claim_name, claim_value, salt_text = null) {
  // RFC 9901 Section 4.2.1: base64url(UTF-8 of the JSON array [salt, name, value]) written with ", " between the elements (the form of the RFC's own example).
  const name = require_well_formed_text(claim_name, "the claim name");
  const value = require_well_formed_text(claim_value, "the claim value");
  const salt = salt_text === null ? encode_octets_as_base64url_text_without_padding(randomBytes(SALT_OCTET_COUNT_OF_A_CLAIM)) : require_well_formed_text(salt_text, "the salt");
  const array_text = "[" + [salt, name, value].map((element) => JSON.stringify(element)).join(", ") + "]";
  return encode_octets_as_base64url_text_without_padding(Buffer.from(array_text, "utf8"));
}

export function compute_the_digest_octets_of_a_disclosure(disclosure_text) {
  if (typeof disclosure_text !== "string" || !BASE64_URL_TEXT_PATTERN.test(disclosure_text)) { throw new SealedEvidenceRefused("disclosure_malformed", "a disclosure is base64url text"); }
  return createHash("sha256").update(Buffer.from(disclosure_text, "ascii")).digest();
}

export function compute_the_digest_text_of_a_disclosure(disclosure_text) {
  // RFC 9901 Section 4.2.3: base64url(SHA-256(the US-ASCII bytes of the base64url disclosure)).
  return encode_octets_as_base64url_text_without_padding(compute_the_digest_octets_of_a_disclosure(disclosure_text));
}

export function parse_a_disclosure_text_or_refuse(disclosure_text) {
  // Returns [salt, claim name, claim value]. Refuses (disclosure_malformed) anything but a JSON array of exactly three texts.
  const decoded = decode_base64url_text_without_padding_or_refuse(disclosure_text);
  let array;
  try {
    array = JSON.parse(STRICT_UTF8_DECODER.decode(decoded));
  } catch (problem) {
    throw new SealedEvidenceRefused("disclosure_malformed", "the disclosure is not UTF-8 text of a JSON array");
  }
  if (!(Array.isArray(array) && array.length === 3 && array.every((element) => typeof element === "string"))) {
    throw new SealedEvidenceRefused("disclosure_malformed", "the disclosure is not an array of a salt, a claim name and a claim value, all texts");
  }
  if (!array.every((element) => element.isWellFormed())) { throw new SealedEvidenceRefused("disclosure_malformed", "the disclosure holds a text that is not well-formed Unicode"); }
  return array;
}

// ------------------------------------------------------------------------------------------------------------------------------------------ the record and its commitment

export class SealedRecord {
  // The party's secret copy of a committed record: the disclosures (which hold the salts), kept in the order of the sorted digests, and the tree over the digests. Never print it or send it
  // anywhere whole: `make_a_disclosure_bundle_for_chosen_claims` makes what is shown for chosen claims. toJSON and the inspect text show no salt and no value.
  #disclosure_texts;
  #claim_names;
  #tree;

  constructor(disclosure_texts_in_the_order_of_their_sorted_digests, claim_names_in_the_same_order) {
    this.#disclosure_texts = [...disclosure_texts_in_the_order_of_their_sorted_digests];
    this.#claim_names = [...claim_names_in_the_same_order];
    this.#tree = new AppendOnlyRfc9162MerkleTreeKeepingEveryLeafHash();
    for (const disclosure_text of this.#disclosure_texts) { this.#tree.append_the_data_of_one_leaf_and_return_its_index(compute_the_digest_octets_of_a_disclosure(disclosure_text)); }
  }

  toJSON() { return { claim_count: this.claim_count, record_commitment_hexadecimal: this.record_commitment_octets.toString("hex") }; }

  get claim_count() { return this.#disclosure_texts.length; }

  get record_commitment_octets() { return this.#tree.compute_the_tree_hash_of_the_first_leaves(this.#disclosure_texts.length); }

  get claim_names() { return [...this.#claim_names]; }

  make_a_disclosure_bundle_for_chosen_claims(chosen_claim_names) {
    // The disclosures of the chosen claims, each with its position in the record's tree and the path to the record commitment. Refuses a name that is not in the record.
    const items = [];
    for (const chosen_name of chosen_claim_names) {
      const position = this.#claim_names.indexOf(chosen_name);
      if (position < 0) { throw new SealedEvidenceRefused("claim_not_in_the_record", "the record has no claim of this name"); }
      const path = this.#tree.make_an_inclusion_proof_for_a_leaf_in_a_tree_of_a_given_size(position, this.#disclosure_texts.length);
      items.push({ disclosure: this.#disclosure_texts[position], leaf_index: position, inclusion_path: path.map((one_hash) => one_hash.toString("hex")) });
    }
    return { claim_count: this.#disclosure_texts.length, items };
  }
}

export function seal_a_record_of_claims(claims, salt_texts_by_claim_name_for_test_vectors = null) {
  // Makes the disclosure of every claim with its own fresh salt and the commitment over their sorted digests. `claims` is a Map or a plain object of name -> text.
  const entries = claims instanceof Map ? [...claims.entries()] : (typeof claims === "object" && claims !== null && !Array.isArray(claims) ? Object.entries(claims) : null);
  if (entries === null || !(entries.length >= 1 && entries.length <= MAXIMUM_CLAIMS_IN_A_RECORD)) { throw new SealedEvidenceRefused("record_malformed", `a record has from 1 to ${MAXIMUM_CLAIMS_IN_A_RECORD} claims`); }
  const made = [];
  for (const [claim_name, claim_value] of entries) {
    const salt_text = salt_texts_by_claim_name_for_test_vectors === null ? null : (salt_texts_by_claim_name_for_test_vectors[claim_name] ?? null);
    const disclosure_text = make_the_disclosure_text_of_one_claim(claim_name, claim_value, salt_text);
    made.push({ digest: compute_the_digest_octets_of_a_disclosure(disclosure_text), disclosure_text, claim_name });
  }
  made.sort((first, second) => Buffer.compare(first.digest, second.digest));
  return new SealedRecord(made.map((item) => item.disclosure_text), made.map((item) => item.claim_name));
}

export function validate_a_disclosure_bundle_or_refuse(bundle) {
  if (!has_exactly_these_property_names(bundle, ["claim_count", "items"])) { throw new SealedEvidenceRefused("bundle_malformed", "a disclosure bundle has exactly the fields claim_count and items"); }
  const { claim_count, items } = bundle;
  if (!(is_a_whole_number(claim_count) && claim_count >= 1 && claim_count <= MAXIMUM_CLAIMS_IN_A_RECORD)) { throw new SealedEvidenceRefused("bundle_malformed", "claim_count is a whole number from 1 to the maximum"); }
  if (!(Array.isArray(items) && items.length >= 1 && items.length <= claim_count)) { throw new SealedEvidenceRefused("bundle_malformed", "items is a list of from 1 to claim_count disclosures"); }
  for (const item of items) {
    if (!has_exactly_these_property_names(item, ["disclosure", "leaf_index", "inclusion_path"])) { throw new SealedEvidenceRefused("bundle_malformed", "an item has exactly the fields disclosure, leaf_index and inclusion_path"); }
    if (!(typeof item.disclosure === "string" && item.disclosure.length <= 4 * MAXIMUM_OCTETS_OF_A_CLAIM_NAME_OR_VALUE)) { throw new SealedEvidenceRefused("bundle_malformed", "a disclosure is a text of limited length"); }
    if (!(is_a_whole_number(item.leaf_index) && item.leaf_index >= 0 && item.leaf_index < claim_count)) { throw new SealedEvidenceRefused("bundle_malformed", "leaf_index is a whole number below claim_count"); }
    if (!(Array.isArray(item.inclusion_path) && item.inclusion_path.length <= 32)) { throw new SealedEvidenceRefused("bundle_malformed", "inclusion_path is a list of at most 32 hashes"); }
    for (const path_hash of item.inclusion_path) {
      try {
        decode_lowercase_hexadecimal_text_of_exact_octet_count(path_hash, 32, "a path hash");
      } catch (problem) {
        throw new SealedEvidenceRefused("bundle_malformed", "a path hash is 64 lowercase hexadecimal digits");
      }
    }
  }
}

function pack_an_unsigned_integer(value, octet_count) {
  const octets = Buffer.alloc(octet_count);
  if (octet_count === 8) { octets.writeBigUInt64BE(BigInt(value)); } else if (octet_count === 4) { octets.writeUInt32BE(value); } else { octets.writeUInt8(value); }
  return octets;
}

export function compute_the_digest_octets_of_a_disclosure_bundle(bundle) {
  // What the disclosure presentation's challenge covers: SHA-256 over the label, the claim count and, for each item in the order given, the disclosure text, the leaf index and the path.
  validate_a_disclosure_bundle_or_refuse(bundle);
  const pieces = [Buffer.from(DISCLOSURE_BUNDLE_LABEL_TEXT, "ascii"), Buffer.from([0]), pack_an_unsigned_integer(bundle.claim_count, 4)];
  for (const item of bundle.items) {
    const disclosure_octets = Buffer.from(item.disclosure, "utf8");
    pieces.push(pack_an_unsigned_integer(disclosure_octets.length, 4), disclosure_octets, pack_an_unsigned_integer(item.leaf_index, 4), pack_an_unsigned_integer(item.inclusion_path.length, 1));
    for (const path_hash of item.inclusion_path) { pieces.push(Buffer.from(path_hash, "hex")); }
  }
  return createHash("sha256").update(Buffer.concat(pieces)).digest();
}

export function verify_the_disclosed_claims_against_a_record_commitment_or_refuse(bundle, record_commitment_octets, claim_count) {
  // For every item: the disclosure parses, its digest is a leaf of the tree whose root is the commitment (RFC 9162 Section 2.1.3.2), no name repeats. Returns a Map of the claims. Refuses with
  // `bundle_malformed`, `disclosure_malformed`, `claim_not_in_the_record` or `claim_name_repeated`.
  validate_a_disclosure_bundle_or_refuse(bundle);
  if (bundle.claim_count !== claim_count) { throw new SealedEvidenceRefused("claim_not_in_the_record", "the bundle describes a record of another size than the log entry"); }
  const claims = new Map();
  for (const item of bundle.items) {
    const [, claim_name, claim_value] = parse_a_disclosure_text_or_refuse(item.disclosure);
    const leaf_hash = hash_the_data_of_one_leaf_of_an_rfc_9162_tree(compute_the_digest_octets_of_a_disclosure(item.disclosure));
    if (!verify_an_inclusion_proof_of_rfc_9162(leaf_hash, item.leaf_index, claim_count, item.inclusion_path.map((path_hash) => Buffer.from(path_hash, "hex")), Buffer.from(record_commitment_octets))) {
      throw new SealedEvidenceRefused("claim_not_in_the_record", "the disclosure is not a leaf of the committed record");
    }
    if (claims.has(claim_name)) { throw new SealedEvidenceRefused("claim_name_repeated", "the same claim name is disclosed twice"); }
    claims.set(claim_name, claim_value);
  }
  return claims;
}

// ------------------------------------------------------------------------------------------------------------------------------------------ log entries and signed tree heads

export function make_the_log_entry_octets(committer_nickname_wire_text, record_commitment_octets, claim_count) {
  // label || 0x00 || nickname (32 octets, big-endian) || record commitment (32 octets) || claim count (4 octets, big-endian); LOG_ENTRY_OCTET_COUNT octets in all.
  if (typeof committer_nickname_wire_text !== "string" || !NICKNAME_WIRE_TEXT_PATTERN.test(committer_nickname_wire_text)) { throw new SealedEvidenceRefused("log_entry_malformed", "the nickname is a field element wire text"); }
  if (!(record_commitment_octets instanceof Uint8Array && record_commitment_octets.length === 32)) { throw new SealedEvidenceRefused("log_entry_malformed", "a record commitment is 32 octets"); }
  if (!(is_a_whole_number(claim_count) && claim_count >= 1 && claim_count <= MAXIMUM_CLAIMS_IN_A_RECORD)) { throw new SealedEvidenceRefused("log_entry_malformed", "the claim count is a whole number from 1 to the maximum"); }
  return Buffer.concat([Buffer.from(LOG_ENTRY_LABEL_TEXT, "ascii"), Buffer.from([0]), Buffer.from(committer_nickname_wire_text.slice(2), "hex"), Buffer.from(record_commitment_octets), pack_an_unsigned_integer(claim_count, 4)]);
}

export function parse_the_log_entry_octets_or_refuse(entry_octets) {
  // Returns { nickname_wire_text, record_commitment_octets, claim_count }.
  const label_octets = Buffer.concat([Buffer.from(LOG_ENTRY_LABEL_TEXT, "ascii"), Buffer.from([0])]);
  if (!(entry_octets instanceof Uint8Array && entry_octets.length === LOG_ENTRY_OCTET_COUNT && Buffer.from(entry_octets.subarray(0, label_octets.length)).equals(label_octets))) {
    throw new SealedEvidenceRefused("log_entry_malformed", "the entry is not a sealed-evidence log entry");
  }
  const entry = Buffer.from(entry_octets);
  const position = label_octets.length;
  const claim_count = entry.readUInt32BE(position + 64);
  if (!(claim_count >= 1 && claim_count <= MAXIMUM_CLAIMS_IN_A_RECORD)) { throw new SealedEvidenceRefused("log_entry_malformed", "the claim count of the entry is out of range"); }
  return { nickname_wire_text: "0x" + entry.subarray(position, position + 32).toString("hex"), record_commitment_octets: entry.subarray(position + 32, position + 64), claim_count };
}

export function compute_the_signed_text_octets_of_a_tree_head(log_identifier, tree_size, timestamp_unix_seconds, root_hash_octets) {
  // label || 0x00 || length of the identifier (1 octet) || the identifier (ASCII) || tree size (8 octets, big-endian) || timestamp in seconds (8 octets, big-endian) || root hash (32 octets).
  if (typeof log_identifier !== "string" || log_identifier.length > 64 || !LOG_IDENTIFIER_PATTERN.test(log_identifier)) { throw new SealedEvidenceRefused("tree_head_malformed", "the log identifier is lowercase words joined by hyphens, at most 64 characters"); }
  for (const number of [tree_size, timestamp_unix_seconds]) {
    if (!(is_a_whole_number(number) && number >= 0 && number <= MAXIMUM_SAFE_INTEGER_OF_BOTH_LANGUAGES)) {
      throw new SealedEvidenceRefused("tree_head_malformed", "the tree size and the timestamp are whole numbers up to 2^53 - 1 (the largest that JavaScript keeps exactly)");
    }
  }
  if (!(root_hash_octets instanceof Uint8Array && root_hash_octets.length === 32)) { throw new SealedEvidenceRefused("tree_head_malformed", "a root hash is 32 octets"); }
  return Buffer.concat([Buffer.from(TREE_HEAD_LABEL_TEXT, "ascii"), Buffer.from([0]), pack_an_unsigned_integer(log_identifier.length, 1), Buffer.from(log_identifier, "ascii"),
                        pack_an_unsigned_integer(tree_size, 8), pack_an_unsigned_integer(timestamp_unix_seconds, 8), Buffer.from(root_hash_octets)]);
}

const TREE_HEAD_FIELD_NAMES = ["log_identifier", "tree_size", "timestamp_unix_seconds", "root_hash_hexadecimal", "signature_hexadecimal"];

export function verify_a_signed_tree_head_or_refuse(tree_head, trusted_log_identifier, trusted_log_public_key_hexadecimal, now_unix_seconds = undefined) {
  // Returns { tree_size, timestamp_unix_seconds, root_hash_octets }. Refuses with `tree_head_malformed`, `tree_head_from_another_log`, `tree_head_signature_invalid` or `tree_head_from_the_future`.
  if (!has_exactly_these_property_names(tree_head, TREE_HEAD_FIELD_NAMES)) { throw new SealedEvidenceRefused("tree_head_malformed", "a tree head has exactly the fields of a signed tree head"); }
  let root_hash;
  let signature;
  let public_key_octets;
  try {
    root_hash = decode_lowercase_hexadecimal_text_of_exact_octet_count(tree_head.root_hash_hexadecimal, 32, "the root hash");
    signature = decode_lowercase_hexadecimal_text_of_exact_octet_count(tree_head.signature_hexadecimal, 64, "the signature");
    public_key_octets = decode_lowercase_hexadecimal_text_of_exact_octet_count(trusted_log_public_key_hexadecimal, 32, "the trusted log key");
  } catch (problem) {
    throw new SealedEvidenceRefused("tree_head_malformed", "a hash, a signature or a key is not lowercase hexadecimal of the right length");
  }
  const signed_text = compute_the_signed_text_octets_of_a_tree_head(tree_head.log_identifier, tree_head.tree_size, tree_head.timestamp_unix_seconds, root_hash);
  if (tree_head.log_identifier !== trusted_log_identifier) { throw new SealedEvidenceRefused("tree_head_from_another_log", "the tree head names another log than the trusted one"); }
  const public_key = createPublicKey({ key: Buffer.concat([SPKI_ED25519_PUBLIC_KEY_PREFIX, Buffer.from(public_key_octets)]), format: "der", type: "spki" });
  if (!node_verify(null, signed_text, public_key, Buffer.from(signature))) { throw new SealedEvidenceRefused("tree_head_signature_invalid", "the signature of the tree head does not verify under the trusted key"); }
  const current_time = now_unix_seconds === undefined || now_unix_seconds === null ? Math.floor(Date.now() / 1000) : now_unix_seconds;
  if (tree_head.timestamp_unix_seconds > current_time + MAXIMUM_CLOCK_SKEW_IN_SECONDS) { throw new SealedEvidenceRefused("tree_head_from_the_future", "the timestamp of the tree head is later than now plus the allowed clock skew"); }
  return { tree_size: tree_head.tree_size, timestamp_unix_seconds: tree_head.timestamp_unix_seconds, root_hash_octets: root_hash };
}

export class SealedEvidenceLog {
  // The log operator's side: an append-only RFC 9162 tree of entries, signed tree heads, proofs for any earlier size. The signing seed is the operator's secret: it never appears in toJSON,
  // in a tree head or in a message.
  #private_key;
  #tree;
  #entries;

  constructor(log_identifier, signing_seed_octets) {
    if (typeof log_identifier !== "string" || log_identifier.length > 64 || !LOG_IDENTIFIER_PATTERN.test(log_identifier)) { throw new SealedEvidenceRefused("log_malformed", "the log identifier is lowercase words joined by hyphens, at most 64 characters"); }
    if (!(signing_seed_octets instanceof Uint8Array && signing_seed_octets.length === 32)) { throw new SealedEvidenceRefused("log_malformed", "the signing seed is 32 octets"); }
    this.log_identifier = log_identifier;
    this.#private_key = createPrivateKey({ key: Buffer.concat([PKCS8_ED25519_SEED_PREFIX, Buffer.from(signing_seed_octets)]), format: "der", type: "pkcs8" });
    this.log_public_key_hexadecimal = createPublicKey(this.#private_key).export({ format: "der", type: "spki" }).subarray(SPKI_ED25519_PUBLIC_KEY_PREFIX.length).toString("hex");
    this.#tree = new AppendOnlyRfc9162MerkleTreeKeepingEveryLeafHash();
    this.#entries = [];
  }

  toJSON() { return { log_identifier: this.log_identifier, entry_count: this.#entries.length }; }

  get entry_count() { return this.#entries.length; }

  append_the_entry_of_a_committer_and_return_its_index(committer_nickname_wire_text, record_commitment_octets, claim_count) {
    const entry_octets = make_the_log_entry_octets(committer_nickname_wire_text, record_commitment_octets, claim_count);
    this.#entries.push(entry_octets);
    return this.#tree.append_the_data_of_one_leaf_and_return_its_index(entry_octets);
  }

  get_the_entry_octets(entry_index) {
    if (!(is_a_whole_number(entry_index) && entry_index >= 0 && entry_index < this.#entries.length)) { throw new SealedEvidenceRefused("entry_not_in_the_log", "the log has no entry at this index"); }
    // A COPY: a Buffer can be changed, and a caller that changed the octets that it was handed would change the entry that the log holds (the Python twin hands out `bytes`, which cannot be changed). Found by
    // reading the accessors of the JavaScript recipes for the class of defect that the mutation calibration of R11 had shown (a library that hands out or keeps its own object); gate C7.6 check 5 has the row.
    return Buffer.from(this.#entries[entry_index]);
  }

  sign_a_tree_head_for_the_current_tree(timestamp_unix_seconds = null) {
    const tree_size = this.#entries.length;
    const root_hash = this.#tree.compute_the_tree_hash_of_the_first_leaves(tree_size);
    const timestamp = timestamp_unix_seconds === null ? Math.floor(Date.now() / 1000) : timestamp_unix_seconds;
    const signed_text = compute_the_signed_text_octets_of_a_tree_head(this.log_identifier, tree_size, timestamp, root_hash);
    return { log_identifier: this.log_identifier, tree_size, timestamp_unix_seconds: timestamp, root_hash_hexadecimal: root_hash.toString("hex"), signature_hexadecimal: node_sign(null, signed_text, this.#private_key).toString("hex") };
  }

  make_an_inclusion_proof_as_hexadecimal_texts(entry_index, tree_size) {
    try {
      return this.#tree.make_an_inclusion_proof_for_a_leaf_in_a_tree_of_a_given_size(entry_index, tree_size).map((one_hash) => one_hash.toString("hex"));
    } catch (problem) {
      if (problem instanceof Rfc9162TreeRefused) { throw new SealedEvidenceRefused("entry_not_in_the_log", "the log cannot prove this entry for this tree size"); }
      throw problem;
    }
  }

  make_a_consistency_proof_as_hexadecimal_texts(first_tree_size, second_tree_size) {
    try {
      return this.#tree.make_a_consistency_proof_between_two_tree_sizes(first_tree_size, second_tree_size).map((one_hash) => one_hash.toString("hex"));
    } catch (problem) {
      if (problem instanceof Rfc9162TreeRefused) { throw new SealedEvidenceRefused("tree_sizes_invalid", "the log cannot prove consistency between these sizes"); }
      throw problem;
    }
  }
}

function decode_a_list_of_path_hashes_or_refuse(hexadecimal_texts, reason_code, safe_message) {
  if (!Array.isArray(hexadecimal_texts)) { throw new SealedEvidenceRefused(reason_code, safe_message); }
  try {
    return hexadecimal_texts.map((path_hash) => decode_lowercase_hexadecimal_text_of_exact_octet_count(path_hash, 32, "a path hash"));
  } catch (problem) {
    throw new SealedEvidenceRefused(reason_code, safe_message);
  }
}

export function verify_that_an_entry_is_in_a_signed_tree_head_or_refuse(entry_octets, entry_index, inclusion_path_hexadecimal_texts, tree_size, root_hash_octets) {
  // Refuses with `entry_not_in_the_log` unless the entry is leaf `entry_index` of the tree that the signed head describes (checked with RFC 9162 Section 2.1.3.2).
  const path = decode_a_list_of_path_hashes_or_refuse(inclusion_path_hexadecimal_texts, "entry_not_in_the_log", "an inclusion proof is a list of 64-digit lowercase hexadecimal hashes");
  if (!verify_an_inclusion_proof_of_rfc_9162(hash_the_data_of_one_leaf_of_an_rfc_9162_tree(entry_octets), entry_index, tree_size, path, root_hash_octets)) {
    throw new SealedEvidenceRefused("entry_not_in_the_log", "the inclusion proof does not lead from this entry to the root of the tree head");
  }
}

export function verify_that_a_later_tree_head_extends_an_earlier_one_or_refuse(earlier_tree_head, later_tree_head, consistency_path_hexadecimal_texts, trusted_log_identifier, trusted_log_public_key_hexadecimal, now_unix_seconds = undefined) {
  // What a monitor does: both heads verify under the trusted key and the later tree contains the earlier one (RFC 9162 Section 2.1.4.2). Refuses with the tree head reasons, or
  // `log_is_not_append_only` when the proof fails, or `tree_heads_out_of_order` when the later head is not later.
  const first = verify_a_signed_tree_head_or_refuse(earlier_tree_head, trusted_log_identifier, trusted_log_public_key_hexadecimal, now_unix_seconds);
  const second = verify_a_signed_tree_head_or_refuse(later_tree_head, trusted_log_identifier, trusted_log_public_key_hexadecimal, now_unix_seconds);
  if (second.tree_size < first.tree_size || second.timestamp_unix_seconds < first.timestamp_unix_seconds) { throw new SealedEvidenceRefused("tree_heads_out_of_order", "the later tree head is smaller or older than the earlier one"); }
  const path = decode_a_list_of_path_hashes_or_refuse(consistency_path_hexadecimal_texts, "log_is_not_append_only", "a consistency proof is a list of 64-digit lowercase hexadecimal hashes");
  if (first.tree_size === 0) { // the empty tree is a prefix of every tree (RFC 9162 defines no proof for it): the proof must be empty
    if (path.length !== 0) { throw new SealedEvidenceRefused("log_is_not_append_only", "a proof from the empty tree is empty"); }
    return;
  }
  if (!verify_a_consistency_proof_of_rfc_9162(first.tree_size, second.tree_size, first.root_hash_octets, second.root_hash_octets, path)) {
    throw new SealedEvidenceRefused("log_is_not_append_only", "the consistency proof does not show that the later tree extends the earlier one");
  }
}

// ------------------------------------------------------------------------------------------------------------------------------------------ the R1 tie

export function make_the_challenge_that_covers_a_record_commitment(fresh_challenge_wire_text_of_the_log, record_commitment_octets, claim_count) {
  // The challenge of the R1 presentation that goes with a submission to the log.
  return derive_a_challenge_wire_text_that_covers_the_message_of_a_composition(
    COMPOSITION_NAME_FOR_CHALLENGES, fresh_challenge_wire_text_of_the_log, Buffer.concat([Buffer.from("submission\u0000", "ascii"), Buffer.from(record_commitment_octets), pack_an_unsigned_integer(claim_count, 4)]));
}

export function make_the_challenge_that_covers_a_disclosure(fresh_challenge_wire_text_of_the_verifier, entry_index, disclosure_bundle) {
  // The challenge of the R1 presentation that goes with a disclosure: it covers the bundle (every disclosure and path) and the log position of the entry.
  return derive_a_challenge_wire_text_that_covers_the_message_of_a_composition(
    COMPOSITION_NAME_FOR_CHALLENGES, fresh_challenge_wire_text_of_the_verifier,
    Buffer.concat([Buffer.from("disclosure\u0000", "ascii"), pack_an_unsigned_integer(entry_index, 8), compute_the_digest_octets_of_a_disclosure_bundle(disclosure_bundle)]));
}

export async function create_the_presentation_that_goes_with_a_challenge({
  secret_scalar, published_list_text, signed_root_record, trusted_publisher_public_keys_hexadecimal, log_origin, challenge_wire_text,
  nickname_period = DEFAULT_NICKNAME_PERIOD_OF_A_SEALED_EVIDENCE_LOG, now_unix_seconds = undefined, groth16_proof_generation_engine = undefined }) {
  // Agent side: a real R1 presentation (nickname at the log's scope) that answers the given challenge.
  return create_scoped_nickname_presentation({
    secret_scalar, published_list_text, signed_root_record, trusted_publisher_public_keys_hexadecimal, relying_party_origin: log_origin, nickname_period, challenge: challenge_wire_text,
    now_unix_seconds, groth16_proof_generation_engine });
}

async function verify_the_presentation_and_return_the_nickname_or_the_reason(presentation, log_origin, nickname_period, challenge_wire_text, trusted_signed_list_roots, challenge_registry, now_unix_seconds, groth16_verification_engine) {
  const result = await verify_scoped_nickname_presentation({
    presentation, relying_party_origin: log_origin, nickname_period, expected_challenge: challenge_wire_text, trusted_signed_list_roots, challenge_registry, now_unix_seconds, groth16_verification_engine });
  return result.is_valid ? { nickname: result.nickname, reason: null } : { nickname: null, reason: result.reason_for_rejection };
}

export async function verify_a_submission_and_append_it_to_the_log({
  log, presentation, record_commitment_octets, claim_count, fresh_challenge_wire_text_of_the_log, log_origin, trusted_signed_list_roots, challenge_registry = undefined,
  nickname_period = DEFAULT_NICKNAME_PERIOD_OF_A_SEALED_EVIDENCE_LOG, now_unix_seconds = undefined, groth16_verification_engine = undefined }) {
  // Log operator side: the R1 presentation must answer the challenge that covers THIS commitment and count; only then is the entry (nickname, commitment, count) appended.
  // Returns { is_accepted, reason_code, entry_index }.
  const expected_challenge = make_the_challenge_that_covers_a_record_commitment(fresh_challenge_wire_text_of_the_log, record_commitment_octets, claim_count);
  const { nickname, reason } = await verify_the_presentation_and_return_the_nickname_or_the_reason(presentation, log_origin, nickname_period, expected_challenge, trusted_signed_list_roots, challenge_registry, now_unix_seconds, groth16_verification_engine);
  if (nickname === null) { return { is_accepted: false, reason_code: reason, entry_index: null }; }
  return { is_accepted: true, reason_code: null, entry_index: log.append_the_entry_of_a_committer_and_return_its_index(nickname, record_commitment_octets, claim_count) };
}

export async function verify_a_disclosure_of_sealed_evidence({
  disclosure_bundle, disclosure_presentation, entry_octets, entry_index, inclusion_path_hexadecimal_texts, tree_head, trusted_log_identifier, trusted_log_public_key_hexadecimal,
  fresh_challenge_wire_text_of_the_verifier, log_origin, trusted_signed_list_roots, challenge_registry = undefined, nickname_period = DEFAULT_NICKNAME_PERIOD_OF_A_SEALED_EVIDENCE_LOG,
  must_have_been_logged_no_later_than_unix_seconds = null, now_unix_seconds = undefined, groth16_verification_engine = undefined }) {
  // The verifier's side. Order of the checks (the first failure decides): the tree head (signature, log, time), the entry inside it, the time limit, the disclosed claims inside the record, and
  // last the zero-knowledge presentation: it must answer the challenge that covers the bundle and the entry's position, and its nickname must be the entry's.
  // Returns { is_accepted, reason_code, disclosed_claims (a Map or null), committer_nickname_wire_text, logged_no_later_than_unix_seconds }.
  const refused = (reason_code) => ({ is_accepted: false, reason_code, disclosed_claims: null, committer_nickname_wire_text: null, logged_no_later_than_unix_seconds: null });
  let tree_timestamp;
  let entry_nickname;
  let disclosed_claims;
  let expected_challenge;
  try {
    const head = verify_a_signed_tree_head_or_refuse(tree_head, trusted_log_identifier, trusted_log_public_key_hexadecimal, now_unix_seconds);
    tree_timestamp = head.timestamp_unix_seconds;
    const parsed_entry = parse_the_log_entry_octets_or_refuse(entry_octets);
    entry_nickname = parsed_entry.nickname_wire_text;
    verify_that_an_entry_is_in_a_signed_tree_head_or_refuse(entry_octets, entry_index, inclusion_path_hexadecimal_texts, head.tree_size, head.root_hash_octets);
    if (must_have_been_logged_no_later_than_unix_seconds !== null && tree_timestamp > must_have_been_logged_no_later_than_unix_seconds) { return refused("logged_too_late"); }
    disclosed_claims = verify_the_disclosed_claims_against_a_record_commitment_or_refuse(disclosure_bundle, parsed_entry.record_commitment_octets, parsed_entry.claim_count);
    expected_challenge = make_the_challenge_that_covers_a_disclosure(fresh_challenge_wire_text_of_the_verifier, entry_index, disclosure_bundle);
  } catch (problem) {
    if (problem instanceof SealedEvidenceRefused) { return refused(problem.reason_code); }
    throw problem;
  }
  const { nickname, reason } = await verify_the_presentation_and_return_the_nickname_or_the_reason(disclosure_presentation, log_origin, nickname_period, expected_challenge, trusted_signed_list_roots, challenge_registry, now_unix_seconds, groth16_verification_engine);
  if (nickname === null) { return refused(reason ?? "presentation_rejected"); }
  if (nickname !== entry_nickname) { return refused("discloser_is_not_the_committer"); }
  return { is_accepted: true, reason_code: null, disclosed_claims, committer_nickname_wire_text: nickname, logged_no_later_than_unix_seconds: tree_timestamp };
}
