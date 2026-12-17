// The published list file: what a List Publisher publishes and an agent downloads (contract RC-03: "the published list file contains commitments only").
// Mirror of the Python module of the same name.
//
// Format (UTF-8 JSON object with exactly these four members):
//   {"format": "airs-zkpr-published-list-v1", "list_name": "<list name>", "list_version": <integer>, "entries": ["0x<64 hex>", ...]}
// `entries` are the leaves of the Merkle tree in position order; a removed entry is the leaf 0 (convention F18) and later entries keep their positions. A published list never
// holds the same non-zero entry twice. The signed root record (signed_root_records.mjs) travels separately and covers the root of this list.
import { BN254_SCALAR_FIELD_PRIME } from "./bn254_field_and_baby_jubjub_constants.mjs";
import { PoseidonMerkleTreeWithFixedDepth } from "./poseidon_merkle_tree_with_fixed_depth.mjs";
import { DEFAULT_MERKLE_TREE_DEPTH, PROTOCOL_CONVENTIONS, decode_field_element_from_wire_text, encode_field_element_as_wire_text } from "./protocol_conventions_and_encodings.mjs";

export const PUBLISHED_LIST_FORMAT_TEXT = "airs-zkpr-published-list-v1";
const LIST_NAME_PATTERN = new RegExp(PROTOCOL_CONVENTIONS.signed_root_record.list_name_pattern);
const MAXIMUM_SAFE_INTEGER = 9007199254740991;
const PUBLISHED_LIST_MEMBER_NAMES = ["format", "list_name", "list_version", "entries"];

export class PublishedListError extends Error {
  // The published list file or its contents are not acceptable (the message says why; it never contains secrets).
  constructor(message) {
    super(message);
    this.name = "PublishedListError";
  }
}

export class PublishedList {
  // An immutable list: name, version and the leaves in position order (0n marks a removed entry).
  constructor(list_name, list_version, entries) {
    if (!(typeof list_name === "string" && LIST_NAME_PATTERN.test(list_name))) { throw new PublishedListError("list_name does not match the list name pattern of the specification"); }
    if (!(Number.isSafeInteger(list_version) && list_version >= 0)) { throw new PublishedListError("list_version must be an integer from 0 to 9007199254740991"); }
    const entry_array = Array.from(entries);
    const seen_nonzero_entries = new Set();
    entry_array.forEach((entry, position) => {
      if (!(typeof entry === "bigint" && entry >= 0n && entry < BN254_SCALAR_FIELD_PRIME)) { throw new PublishedListError(`entry at position ${position} is not an integer below the field prime`); }
      if (entry !== 0n) {
        if (seen_nonzero_entries.has(entry)) { throw new PublishedListError(`entry at position ${position} is a duplicate of an earlier entry`); }
        seen_nonzero_entries.add(entry);
      }
    });
    this.list_name = list_name;
    this.list_version = list_version;
    this.entries = Object.freeze(entry_array);
    Object.freeze(this);
  }

  get number_of_live_entries() {
    return this.entries.filter((entry) => entry !== 0n).length;
  }

  position_of_entry_or_none(entry) {
    if (entry === 0n) { return null; }
    const position = this.entries.indexOf(entry);
    return position === -1 ? null : position;
  }

  build_merkle_tree(tree_depth = DEFAULT_MERKLE_TREE_DEPTH) {
    if (BigInt(this.entries.length) > (1n << BigInt(tree_depth))) { throw new PublishedListError("the list has more positions than a tree of this depth can hold"); }
    return new PoseidonMerkleTreeWithFixedDepth(tree_depth, [...this.entries]);
  }
}

export function render_published_list_text(published_list) {
  // The file text a publisher serves: compact JSON, members in the order of the format description, entries in wire form.
  const document = {
    format: PUBLISHED_LIST_FORMAT_TEXT, list_name: published_list.list_name, list_version: published_list.list_version,
    entries: published_list.entries.map((entry) => encode_field_element_as_wire_text(entry)) };
  return JSON.stringify(document) + "\n";
}

export function parse_published_list_text(text) {
  if (typeof text !== "string") { throw new PublishedListError("the published list must be given as text"); }
  let document;
  try {
    document = JSON.parse(text);
  } catch (problem) {
    throw new PublishedListError("the published list is not valid JSON");
  }
  if (document === null || typeof document !== "object" || Array.isArray(document)) {
    throw new PublishedListError("the published list must be a JSON object with exactly the members format, list_name, list_version and entries");
  }
  const member_names = Object.keys(document);
  if (member_names.length !== PUBLISHED_LIST_MEMBER_NAMES.length || !PUBLISHED_LIST_MEMBER_NAMES.every((name) => member_names.includes(name))) {
    throw new PublishedListError("the published list must be a JSON object with exactly the members format, list_name, list_version and entries");
  }
  if (document.format !== PUBLISHED_LIST_FORMAT_TEXT) { throw new PublishedListError("the published list has an unknown format text"); }
  if (!Array.isArray(document.entries)) { throw new PublishedListError("entries must be a list"); }
  let entries;
  try {
    entries = document.entries.map((entry, position) => decode_field_element_from_wire_text(entry, `entries[${position}]`));
  } catch (problem) {
    throw new PublishedListError(problem.message);
  }
  return new PublishedList(document.list_name, document.list_version, entries);
}
