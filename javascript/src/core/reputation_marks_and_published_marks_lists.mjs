// Marks and marks lists of recipe R8 "Invisible Reputation" (draft Section 5.8 and Appendix A and B; contracts RC-22 and RC-23; decisions F40 to F43).
// Mirror of the Python module of the same name; see it for the full explanation. In short: a MARK is the signed note that an issuer (a relying party) sends to the Mark Publisher about one
// of its own visits (members: ticket, scope, challenge, weight, reason, issuer, expires, signature); a MARKS LIST is what the Mark Publisher publishes (the marks as received, nothing else),
// and its Merkle tree has exactly 2^marks_tree_depth leaves: the leaf of each mark in list order, then padding leaves (the leaf of the padding mark whose five numbers are all 0).
// Everything here is pure computation: no clock is read (callers pass `now_unix_seconds`), no file or network is touched.
import { createHash } from "node:crypto";
import {
  compute_interaction_ticket, compute_merkle_tree_node_from_children, compute_reputation_mark_leaf } from "./hash_uses_with_domain_separation_labels.mjs";
import {
  PROTOCOL_CONVENTIONS, build_scope_string_from_origin_and_period_text, canonicalize_origin_text, convert_text_to_field_element_by_purpose, decode_field_element_from_wire_text,
  encode_field_element_as_wire_text, split_scope_string_into_prefix_origin_and_period } from "./protocol_conventions_and_encodings.mjs";

const REPUTATION_SPECIFICATION = PROTOCOL_CONVENTIONS.reputation;
const MARK_SPECIFICATION = PROTOCOL_CONVENTIONS.mark;
const MARKS_LIST_SPECIFICATION = PROTOCOL_CONVENTIONS.marks_list;

export const NUMBER_OF_TRUSTED_ISSUER_SLOTS_OF_THE_CIRCUIT = Number(REPUTATION_SPECIFICATION.number_of_trusted_issuer_slots);
export const WEIGHT_BIT_COUNT_OF_THE_CIRCUIT = Number(REPUTATION_SPECIFICATION.weight_bit_count);
export const MAXIMUM_WEIGHT_OF_ONE_MARK = (1 << WEIGHT_BIT_COUNT_OF_THE_CIRCUIT) - 1;
export const MARK_SIGNED_TEXT_FORMAT_TEXT = MARK_SPECIFICATION.signed_text_format_text;
export const MARK_MEMBER_NAMES_IN_PRESENTATION_ORDER = Object.freeze([...MARK_SPECIFICATION.member_names]);
export const MARK_MEMBER_NAMES_THAT_THE_SIGNATURE_COVERS_IN_SIGNED_ORDER = Object.freeze(MARK_MEMBER_NAMES_IN_PRESENTATION_ORDER.filter((name) => name !== "signature"));
export const REASONS_OF_MARKS_ON_THE_BAD_LIST = Object.freeze([...MARK_SPECIFICATION.reason_catalogue.bad]);
export const REASONS_OF_MARKS_ON_THE_GOOD_LIST = Object.freeze([...MARK_SPECIFICATION.reason_catalogue.good]);
export const PUBLISHED_MARKS_LIST_FORMAT_TEXT = MARKS_LIST_SPECIFICATION.format_text;
export const PUBLISHED_MARKS_LIST_MEMBER_NAMES = Object.freeze([...MARKS_LIST_SPECIFICATION.member_names]);
export const MARKS_LIST_NAME_PATTERN = new RegExp(PROTOCOL_CONVENTIONS.signed_root_record.list_name_pattern);

export const LIST_KIND_BAD = "bad";
export const LIST_KIND_GOOD = "good";
const MAXIMUM_SAFE_INTEGER = 9007199254740991;
const EXPIRES_DATE_PATTERN = /^([0-9]{4})-([0-9]{2})-([0-9]{2})$/;
const BASE64_STANDARD_WITH_PADDING_PATTERN = /^[A-Za-z0-9+/]+={0,2}$/;
const MAXIMUM_DER_SIGNATURE_OCTETS_OF_ECDSA_P256 = 72;
const REASON_PATTERN = /^[a-z][a-z0-9-]{0,39}$/;

export class MarkError extends Error {
  // A mark, a withdrawal or a marks list is not acceptable (the message says why; it never contains a secret).
  constructor(message) {
    super(message);
    this.name = "MarkError";
  }
}

export class ReputationMark {
  // One mark exactly as it travels and is published. `ticket` and `challenge` are field elements (bigint); `weight` is a number from 0 to 255; the texts are already canonical.
  constructor(ticket, scope_text, challenge, weight, reason, issuer_text, expires_date_text, signature_base64_text) {
    this.ticket = ticket;
    this.scope_text = scope_text;
    this.challenge = challenge;
    this.weight = weight;
    this.reason = reason;
    this.issuer_text = issuer_text;
    this.expires_date_text = expires_date_text;
    this.signature_base64_text = signature_base64_text;
    Object.freeze(this);
  }

  with_another_signature(signature_base64_text) {
    return new ReputationMark(this.ticket, this.scope_text, this.challenge, this.weight, this.reason, this.issuer_text, this.expires_date_text, signature_base64_text);
  }
}

// ----------------------------------------------------------------------------------------------------------------------------------------------------- reasons and the list of a reason

export function decide_which_list_a_reason_belongs_to(reason) {
  // "bad" or "good" according to the catalogue; throws MarkError for a reason that is in neither.
  if (REASONS_OF_MARKS_ON_THE_BAD_LIST.includes(reason)) { return LIST_KIND_BAD; }
  if (REASONS_OF_MARKS_ON_THE_GOOD_LIST.includes(reason)) { return LIST_KIND_GOOD; }
  throw new MarkError("the reason is not in the catalogue of reasons");
}

// ----------------------------------------------------------------------------------------------------------------------------------------------------- expiry

export function convert_expires_date_text_to_unix_seconds_of_midnight_utc(expires_date_text) {
  // The instant at which a mark with this `expires` date stops counting: 00:00:00 UTC of that date. Throws MarkError for anything that is not a real date from 1970-01-01 to 9999-12-31.
  const match = typeof expires_date_text === "string" ? EXPIRES_DATE_PATTERN.exec(expires_date_text) : null;
  if (match === null) { throw new MarkError("expires must be a date written YYYY-MM-DD"); }
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  if (year < 1970) { throw new MarkError("expires must not be before 1970-01-01"); }
  const milliseconds = Date.UTC(year, month - 1, day);
  const calendar_date = new Date(milliseconds);
  if (month < 1 || month > 12 || day < 1 || calendar_date.getUTCFullYear() !== year || calendar_date.getUTCMonth() !== month - 1 || calendar_date.getUTCDate() !== day) {
    throw new MarkError("expires is not a real calendar date");
  }
  return milliseconds / 1000;
}

export function mark_counts_at_this_moment(mark, now_unix_seconds) {
  // True while now is strictly before the start of the `expires` date (UTC): "expires": "2027-12-16" counts until 2027-12-15T23:59:59Z.
  return now_unix_seconds < convert_expires_date_text_to_unix_seconds_of_midnight_utc(mark.expires_date_text);
}

// ----------------------------------------------------------------------------------------------------------------------------------------------------- the signed text and the identity

export function signed_text_of_a_mark(mark) {
  // The octets that the issuer signs: the format line, then one line `name=value` for every member except the signature, in the fixed order of the specification, each line ended by a line feed.
  const member_values = {
    ticket: encode_field_element_as_wire_text(mark.ticket), scope: mark.scope_text, challenge: encode_field_element_as_wire_text(mark.challenge), weight: String(mark.weight),
    reason: mark.reason, issuer: mark.issuer_text, expires: mark.expires_date_text };
  const lines = [MARK_SIGNED_TEXT_FORMAT_TEXT, ...MARK_MEMBER_NAMES_THAT_THE_SIGNATURE_COVERS_IN_SIGNED_ORDER.map((name) => `${name}=${member_values[name]}`)];
  return new Uint8Array(Buffer.from(lines.join("\n") + "\n", "utf8"));
}

export function compute_identity_of_a_mark_as_sha256_hexadecimal_of_its_signed_text(mark) {
  // The digest of what was SIGNED, never of the signature bytes: an ECDSA signature can be replaced by another valid one without the issuer's help, the signed text cannot.
  return createHash("sha256").update(signed_text_of_a_mark(mark)).digest("hex");
}

// ----------------------------------------------------------------------------------------------------------------------------------------------------- strict reading of a mark

function require_whole_number_member(member_value, member_name, smallest, largest) {
  // A JSON number such as 3.0 reads as 3 here (as in Python's module, which accepts an integral float).
  if (typeof member_value !== "number" || !Number.isInteger(member_value)) { throw new MarkError(`${member_name} must be a whole number`); }
  if (member_value < smallest || member_value > largest) { throw new MarkError(`${member_name} must be a whole number from ${smallest} to ${largest}`); }
  return member_value;
}

export function check_that_text_is_a_canonical_scope_string_and_return_its_origin(scope_text) {
  // The scope text must be exactly what `build_scope_string_from_origin_and_period_text` makes (canonical origin, allowed period); returns the origin it names.
  if (typeof scope_text !== "string") { throw new MarkError("scope must be a text"); }
  let origin_text;
  try {
    let period_text;
    [, origin_text, period_text] = split_scope_string_into_prefix_origin_and_period(scope_text);
    if (build_scope_string_from_origin_and_period_text(origin_text, period_text) !== scope_text) { throw new RangeError("the scope string is not in canonical form"); }
  } catch (problem) {
    throw new MarkError("scope is not a canonical scope string (airs-ticket-v1|<canonical origin>|<period>)");
  }
  return origin_text;
}

function is_plain_object(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

export function parse_one_reputation_mark_from_a_json_value_strictly(json_value) {
  // Exactly the eight members of the draft's Appendix A, each in canonical form, and nothing else. Does NOT check the signature and does not apply any publisher policy
  // (weight of at least 1, expiry in the future, issuer is the scope's origin): those belong to the Mark Publisher and to the audit.
  if (!is_plain_object(json_value)) { throw new MarkError("a mark must be an object with exactly the members " + MARK_MEMBER_NAMES_IN_PRESENTATION_ORDER.join(", ")); }
  const present_names = Object.keys(json_value);
  if (present_names.length !== MARK_MEMBER_NAMES_IN_PRESENTATION_ORDER.length || !MARK_MEMBER_NAMES_IN_PRESENTATION_ORDER.every((name) => present_names.includes(name))) {
    throw new MarkError("a mark must be an object with exactly the members " + MARK_MEMBER_NAMES_IN_PRESENTATION_ORDER.join(", "));
  }
  let ticket;
  let challenge;
  try {
    ticket = decode_field_element_from_wire_text(json_value.ticket, "ticket");
    challenge = decode_field_element_from_wire_text(json_value.challenge, "challenge");
  } catch (problem) {
    throw new MarkError(problem.message);
  }
  if (ticket === 0n || challenge === 0n) { throw new MarkError("ticket and challenge must not be 0 (0 is the value of a padding mark)"); }
  check_that_text_is_a_canonical_scope_string_and_return_its_origin(json_value.scope);
  const weight = require_whole_number_member(json_value.weight, "weight", 0, MAXIMUM_WEIGHT_OF_ONE_MARK);
  const reason = json_value.reason;
  if (typeof reason !== "string" || !REASON_PATTERN.test(reason)) { throw new MarkError("reason must be a short lowercase word with hyphens"); }
  decide_which_list_a_reason_belongs_to(reason);
  const issuer_text = json_value.issuer;
  try {
    if (typeof issuer_text !== "string" || canonicalize_origin_text(issuer_text) !== issuer_text) { throw new RangeError("not canonical"); }
  } catch (problem) {
    throw new MarkError("issuer must be a canonical origin (scheme://host[:port], lowercase)");
  }
  const expires_date_text = json_value.expires;
  convert_expires_date_text_to_unix_seconds_of_midnight_utc(expires_date_text);
  const signature_base64_text = json_value.signature;
  if (typeof signature_base64_text !== "string" || signature_base64_text.length > Math.floor(4 * MAXIMUM_DER_SIGNATURE_OCTETS_OF_ECDSA_P256 / 3) + 4
      || !BASE64_STANDARD_WITH_PADDING_PATTERN.test(signature_base64_text)) {
    throw new MarkError("signature must be standard base64 text with padding");
  }
  const signature_octets = Buffer.from(signature_base64_text, "base64");
  if (signature_octets.length < 8 || signature_octets.length > MAXIMUM_DER_SIGNATURE_OCTETS_OF_ECDSA_P256 || signature_octets.toString("base64") !== signature_base64_text) {
    throw new MarkError("signature is not a DER-encoded ECDSA P-256 signature of a plausible length in canonical base64");
  }
  return new ReputationMark(ticket, json_value.scope, challenge, weight, reason, issuer_text, expires_date_text, signature_base64_text);
}

export function render_one_reputation_mark_as_a_json_object(mark) {
  // The members in the order of the draft's Appendix A.
  const member_values = {
    ticket: encode_field_element_as_wire_text(mark.ticket), scope: mark.scope_text, challenge: encode_field_element_as_wire_text(mark.challenge), weight: mark.weight, reason: mark.reason,
    issuer: mark.issuer_text, expires: mark.expires_date_text, signature: mark.signature_base64_text };
  const rendered = {};
  for (const name of MARK_MEMBER_NAMES_IN_PRESENTATION_ORDER) { rendered[name] = member_values[name]; }
  return rendered;
}

// ----------------------------------------------------------------------------------------------------------------------------------------------------- the numbers of a mark in the circuit

export class MarkNumbersAsTheCircuitReadsThem {
  constructor(scope_field_element, challenge_field_element, ticket_field_element, issuer_field_element, weight) {
    this.scope_field_element = scope_field_element;
    this.challenge_field_element = challenge_field_element;
    this.ticket_field_element = ticket_field_element;
    this.issuer_field_element = issuer_field_element;
    this.weight = weight; // a bigint here (a field element), unlike the number of ReputationMark
    Object.freeze(this);
  }
}

export function convert_issuer_origin_text_to_issuer_field_element(issuer_origin_text) {
  // issuer number = string_to_field(purpose issuer, the canonical origin of the issuer). 0 is never an issuer (decisions F17 and F40).
  const issuer_field_element = convert_text_to_field_element_by_purpose("issuer", issuer_origin_text);
  if (issuer_field_element === 0n) { throw new MarkError("an issuer cannot have the number 0 (the value of padding)"); }
  return issuer_field_element;
}

export function convert_mark_to_the_numbers_the_circuit_reads(mark) {
  return new MarkNumbersAsTheCircuitReadsThem(
    convert_text_to_field_element_by_purpose("scope", mark.scope_text), mark.challenge, mark.ticket, convert_issuer_origin_text_to_issuer_field_element(mark.issuer_text), BigInt(mark.weight));
}

export const PADDING_MARK_NUMBERS = new MarkNumbersAsTheCircuitReadsThem(0n, 0n, 0n, 0n, 0n);

export function compute_leaf_of_the_numbers_of_a_mark(numbers) {
  return compute_reputation_mark_leaf(numbers.scope_field_element, numbers.challenge_field_element, numbers.ticket_field_element, numbers.issuer_field_element, numbers.weight);
}

export function compute_leaf_of_a_mark(mark) {
  return compute_leaf_of_the_numbers_of_a_mark(convert_mark_to_the_numbers_the_circuit_reads(mark));
}

export function compute_the_padding_leaf() {
  // The leaf of every unused position of a marks tree: the leaf of the padding mark (all five numbers 0). It is NOT 0 (a tree whose empty positions were 0 would be a different tree).
  return compute_leaf_of_the_numbers_of_a_mark(PADDING_MARK_NUMBERS);
}

// ----------------------------------------------------------------------------------------------------------------------------------------------------- the marks tree

export function compute_root_of_a_complete_marks_tree_from_its_leaves(leaves, marks_tree_depth) {
  // The root of the tree of exactly 2^marks_tree_depth leaves given in list order; node = H(label tree_node, left, right).
  if (!(Number.isInteger(marks_tree_depth) && marks_tree_depth >= 1 && marks_tree_depth <= 20)) { throw new RangeError("marks_tree_depth must be an integer from 1 to 20"); }
  if (leaves.length !== 2 ** marks_tree_depth) { throw new RangeError("a marks tree needs exactly 2^marks_tree_depth leaves"); }
  let level = [...leaves];
  while (level.length > 1) {
    const next_level = [];
    for (let position = 0; position < level.length; position += 2) { next_level.push(compute_merkle_tree_node_from_children(level[position], level[position + 1])); }
    level = next_level;
  }
  return level[0];
}

export function build_the_leaves_of_a_marks_tree_with_padding(marks, marks_tree_depth) {
  // The leaf of each mark in list order, then padding leaves; throws MarkError when there are more marks than the tree has places.
  const capacity = 2 ** marks_tree_depth;
  if (marks.length > capacity) { throw new MarkError(`the list holds ${marks.length} marks, more than the ${capacity} places of a tree of depth ${marks_tree_depth}`); }
  const padding_leaf = compute_the_padding_leaf();
  return [...marks.map((mark) => compute_leaf_of_a_mark(mark)), ...new Array(capacity - marks.length).fill(padding_leaf)];
}

export function compute_root_of_the_marks_tree_of_marks(marks, marks_tree_depth) {
  return compute_root_of_a_complete_marks_tree_from_its_leaves(build_the_leaves_of_a_marks_tree_with_padding(marks, marks_tree_depth), marks_tree_depth);
}

// ----------------------------------------------------------------------------------------------------------------------------------------------------- the published marks list file

export class PublishedMarksList {
  // An immutable published marks list: the name, the version and the marks in list order.
  constructor(list_name, list_version, marks) {
    if (!(typeof list_name === "string" && MARKS_LIST_NAME_PATTERN.test(list_name))) { throw new MarkError("list_name does not match the list name pattern of the specification"); }
    if (!(Number.isSafeInteger(list_version) && list_version >= 0 && list_version <= MAXIMUM_SAFE_INTEGER)) { throw new MarkError("list_version must be an integer from 0 to 9007199254740991"); }
    this.list_name = list_name;
    this.list_version = list_version;
    this.marks = Object.freeze([...marks]);
    Object.freeze(this);
  }
}

export function render_published_marks_list_text(published_marks_list) {
  // The file text the Mark Publisher serves: compact JSON, the members in the order of the format description, one object per mark in the order of Appendix A.
  const document = {
    format: PUBLISHED_MARKS_LIST_FORMAT_TEXT, list_name: published_marks_list.list_name, list_version: published_marks_list.list_version,
    marks: published_marks_list.marks.map((mark) => render_one_reputation_mark_as_a_json_object(mark)) };
  return JSON.stringify(document) + "\n";
}

export function parse_published_marks_list_text(text) {
  if (typeof text !== "string") { throw new MarkError("the published marks list must be given as text"); }
  let document;
  try {
    document = JSON.parse(text);
  } catch (problem) {
    throw new MarkError("the published marks list is not valid JSON");
  }
  if (!is_plain_object(document)) { throw new MarkError("the published marks list must be a JSON object with exactly the members " + PUBLISHED_MARKS_LIST_MEMBER_NAMES.join(", ")); }
  const present_names = Object.keys(document);
  if (present_names.length !== PUBLISHED_MARKS_LIST_MEMBER_NAMES.length || !PUBLISHED_MARKS_LIST_MEMBER_NAMES.every((name) => present_names.includes(name))) {
    throw new MarkError("the published marks list must be a JSON object with exactly the members " + PUBLISHED_MARKS_LIST_MEMBER_NAMES.join(", "));
  }
  if (document.format !== PUBLISHED_MARKS_LIST_FORMAT_TEXT) { throw new MarkError("the published marks list has an unknown format text"); }
  if (!Array.isArray(document.marks)) { throw new MarkError("marks must be a list"); }
  return new PublishedMarksList(document.list_name, document.list_version, document.marks.map((item) => parse_one_reputation_mark_from_a_json_value_strictly(item)));
}

// ----------------------------------------------------------------------------------------------------------------------------------------------------- the agent's side: which marks are mine

export function convert_trusted_issuer_origins_to_the_padded_issuer_numbers_of_the_circuit(trusted_issuer_origin_texts) {
  // The verifier's own list of trusted issuers as the public input of the circuit: canonical origins turned into issuer numbers, then 0n for every unused slot. More issuers than slots,
  // a repeated issuer, a text that is not a canonical origin and an issuer number of 0 are errors because they are mistakes of the one who sets the policy.
  if (!Array.isArray(trusted_issuer_origin_texts)) { throw new TypeError("trusted issuers must be a list of origins"); }
  if (trusted_issuer_origin_texts.length > NUMBER_OF_TRUSTED_ISSUER_SLOTS_OF_THE_CIRCUIT) { throw new RangeError(`at most ${NUMBER_OF_TRUSTED_ISSUER_SLOTS_OF_THE_CIRCUIT} trusted issuers fit in the circuit`); }
  const issuer_numbers = [];
  for (const origin_text of trusted_issuer_origin_texts) {
    if (typeof origin_text !== "string") { throw new TypeError("each trusted issuer must be a text"); }
    const canonical_origin_text = canonicalize_origin_text(origin_text);
    if (canonical_origin_text !== origin_text) { throw new RangeError(`trusted issuer ${JSON.stringify(origin_text)} is not in canonical form (expected ${JSON.stringify(canonical_origin_text)})`); }
    const issuer_number = convert_text_to_field_element_by_purpose("issuer", canonical_origin_text);
    if (issuer_number === 0n || issuer_numbers.includes(issuer_number)) { throw new RangeError("a trusted issuer must not repeat and its number must not be 0"); }
    issuer_numbers.push(issuer_number);
  }
  while (issuer_numbers.length < NUMBER_OF_TRUSTED_ISSUER_SLOTS_OF_THE_CIRCUIT) { issuer_numbers.push(0n); }
  return issuer_numbers;
}

export function mark_is_owned_by_the_holder_of_this_secret(numbers, secret_scalar) {
  // H(label ticket, scope_m, secret, challenge_m) = ticket_m: only the holder of the secret can tell which marks are its own.
  if (numbers.ticket_field_element === 0n) { return false; }
  return compute_interaction_ticket(numbers.scope_field_element, secret_scalar, numbers.challenge_field_element) === numbers.ticket_field_element;
}

export function mark_counts_for_the_holder_of_this_secret_under_this_policy(numbers, secret_scalar, padded_issuer_numbers) {
  // The relation of Appendix B for one mark: it is the agent's AND its issuer is a real issuer (not 0) AND the issuer is one of the trusted issuers.
  return numbers.issuer_field_element !== 0n && padded_issuer_numbers.includes(numbers.issuer_field_element) && mark_is_owned_by_the_holder_of_this_secret(numbers, secret_scalar);
}

export function compute_total_weight_of_the_marks_that_count(marks_numbers, secret_scalar, padded_issuer_numbers) {
  let total = 0n;
  for (const numbers of marks_numbers) {
    if (mark_counts_for_the_holder_of_this_secret_under_this_policy(numbers, secret_scalar, padded_issuer_numbers)) { total += numbers.weight; }
  }
  return total;
}

export function find_the_marks_of_a_list_that_are_owned_by_the_holder_of_this_secret(published_marks_list, secret_scalar) {
  // The agent's own marks on a list (whatever their issuer): "the agent can work out which marks are its own, so it can see why it is being refused".
  return published_marks_list.marks.filter((mark) => mark_is_owned_by_the_holder_of_this_secret(convert_mark_to_the_numbers_the_circuit_reads(mark), secret_scalar));
}

export function compute_the_largest_refuse_at_that_the_circuit_accepts(marks_tree_depth) {
  // refuse_at is range-checked to weight_bit_count + marks_tree_depth + 1 bits and the total is below 2^(weight_bit_count + marks_tree_depth); the policy range is 1 up to this value.
  // Exponentiation, not a shift: `1 << n` in JavaScript works on 32 bits (it gave 0 at a depth of 24 and a negative number at 23; found by gate C4.4 check 2). The deepest tree that the protocol
  // supports is 32 (spec/protocol_conventions.json, merkle_tree.maximum_supported_depth), so 8 + depth is at most 40 and 2 ** (8 + depth) is exact (below 2 ** 53) for every depth that can occur.
  return 2 ** (WEIGHT_BIT_COUNT_OF_THE_CIRCUIT + marks_tree_depth) - 1;
}
