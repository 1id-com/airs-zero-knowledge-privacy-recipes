// R15 Private Delegation (draft Section 5.15). Mirror of the Python module of the same name; see it for the design (links signed with ECDSA P-256 and SHA-256, a registrar that checks chains and
// keeps the capability lists, a service that verifies only an R2 membership proof), what the composition does NOT do (the registrar learns the whole chain), and the order of the checks.
// Differences of form only: options objects, list entries are BigInt values, the steps that make or verify a zero-knowledge presentation are async.
import { createHash, createPrivateKey, randomBytes, sign as node_sign, verify as node_verify } from "node:crypto";
import { derive_a_challenge_wire_text_that_covers_the_message_of_a_composition } from "../../../javascript/src/core/challenges_that_cover_the_message_of_a_composition.mjs";
import {
  IssuerSignatureError, derive_public_jwk_from_private_key_pkcs8_pem_text, generate_issuer_signing_key_as_pkcs8_pem_text_and_public_jwk, load_public_key_from_jwk } from "../../../javascript/src/core/mark_signatures_and_issuer_key_directories.mjs";
import { DEFAULT_MINIMUM_LIST_SIZE, decode_field_element_from_wire_text } from "../../../javascript/src/core/protocol_conventions_and_encodings.mjs";
import { PublishedList, render_published_list_text } from "../../../javascript/src/core/published_list_files.mjs";
import {
  TrustedSignedListRoot, create_signed_root_record, derive_public_key_hexadecimal_from_signing_seed_hexadecimal, generate_publisher_signing_seed_and_public_key_hexadecimal } from "../../../javascript/src/core/signed_root_records.mjs";
import {
  create_list_membership_property_presentation, verify_list_membership_property_presentation } from "../../r2-list-membership-property-proof/javascript/list_membership_property_proof.mjs";

export const COMPOSITION_NAME_FOR_CHALLENGES = "private-delegation";
export const LINK_LABEL_TEXT = "airs-zkpr-v1/delegation-link";
export const ENROLMENT_LABEL_TEXT = "airs-zkpr-v1/delegation-enrolment";
export const REQUEST_LABEL_TEXT = "airs-zkpr-v1/delegated-request";
export const SERIAL_OCTET_COUNT = 16;
export const MAXIMUM_ACTIONS_OF_ONE_LINK = 32;
export const DEFAULT_MAXIMUM_CHAIN_DEPTH = 4;
export const MAXIMUM_OCTETS_OF_A_REQUEST_TEXT = 4096;
export const CAPABILITY_LIST_TREE_DEPTH = 20;
const ACTION_NAME_PATTERN = /^[a-z0-9-]{1,40}$/;
const SERIAL_PATTERN = /^[0-9a-f]{32}$/;
const LINK_MEMBER_NAMES = ["delegate_public_jwk", "delegator_public_jwk", "may_be_passed_on", "not_after_unix_seconds", "permitted_actions", "serial_hexadecimal", "signature_der_base64"];
const JWK_MEMBER_NAMES = ["crv", "kty", "x", "y"];
const BASE64URL_COORDINATE_PATTERN = /^[A-Za-z0-9_-]{43}$/;
const STANDARD_BASE64_PATTERN = /^[A-Za-z0-9+/]*={0,2}$/;

export class DelegationRefused extends Error {
  // An input is malformed or an operation was refused. `reason_code` is a short stable word (the same words as in Python); messages never contain a private key.
  constructor(reason_code, safe_message) {
    super(`${reason_code}: ${safe_message}`);
    this.name = "DelegationRefused";
    this.reason_code = reason_code;
    this.safe_message = safe_message;
  }
}

function is_a_plain_object(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function has_exactly_these_member_names(value, sorted_member_names) {
  const names = Object.keys(value).sort();
  return names.length === sorted_member_names.length && names.every((name, position) => name === sorted_member_names[position]);
}

export function generate_a_p256_key_pair_for_a_party_of_a_delegation() {
  // [private key as PKCS#8 PEM text, public key as a JWK]. The private key is secret: keep it, never print it.
  return generate_issuer_signing_key_as_pkcs8_pem_text_and_public_jwk();
}

function read_a_canonical_jwk_as_octets_or_refuse(public_jwk, reason_code_when_bad) {
  // Strict and the same in both languages: exactly the members kty, crv, x, y; EC and P-256; each coordinate 43 characters of CANONICAL base64url; the point is on the curve. Returns x || y (64 octets).
  if (!is_a_plain_object(public_jwk) || !has_exactly_these_member_names(public_jwk, JWK_MEMBER_NAMES)) { throw new DelegationRefused(reason_code_when_bad, "a public key is a JWK with exactly the members kty, crv, x and y"); }
  if (public_jwk.kty !== "EC" || public_jwk.crv !== "P-256") { throw new DelegationRefused(reason_code_when_bad, "a public key is an EC key on the curve P-256"); }
  const coordinate_pieces = [];
  for (const member_name of ["x", "y"]) {
    const text = public_jwk[member_name];
    if (typeof text !== "string" || !BASE64URL_COORDINATE_PATTERN.test(text)) { throw new DelegationRefused(reason_code_when_bad, "a coordinate is 43 characters of base64url text"); }
    const octets = Buffer.from(text, "base64url");
    if (octets.length !== 32 || octets.toString("base64url") !== text) { throw new DelegationRefused(reason_code_when_bad, "a coordinate is not in canonical base64url form"); }
    coordinate_pieces.push(octets);
  }
  try {
    load_public_key_from_jwk({ kty: "EC", crv: "P-256", x: public_jwk.x, y: public_jwk.y });
  } catch (problem) {
    if (problem instanceof IssuerSignatureError) { throw new DelegationRefused(reason_code_when_bad, "the public key is not a point on the curve P-256"); }
    throw problem;
  }
  return Buffer.concat(coordinate_pieces);
}

function decode_canonical_standard_base64_or_null(text) {
  // Standard base64 with padding, CANONICAL (encoding the octets again gives the very same text), so that both languages accept exactly the same texts.
  if (typeof text !== "string" || text.length % 4 !== 0 || !STANDARD_BASE64_PATTERN.test(text)) { return null; }
  const octets = Buffer.from(text, "base64");
  return octets.toString("base64") === text ? octets : null;
}

function require_a_well_formed_action_name(action_name, reason_code_when_bad) {
  if (typeof action_name !== "string" || !ACTION_NAME_PATTERN.test(action_name)) { throw new DelegationRefused(reason_code_when_bad, "an action is 1 to 40 lowercase ASCII letters, digits and hyphens"); }
  return action_name;
}

export function parse_a_link_or_refuse(link) {
  // Strict: exactly the members of a link, each of the right form, the actions sorted and distinct. Returns a copy. Does not check the signature (see check_a_chain).
  if (!is_a_plain_object(link) || !has_exactly_these_member_names(link, LINK_MEMBER_NAMES)) {
    throw new DelegationRefused("link_malformed", "a link has exactly the members serial_hexadecimal, delegator_public_jwk, delegate_public_jwk, permitted_actions, not_after_unix_seconds, may_be_passed_on and signature_der_base64");
  }
  if (typeof link.serial_hexadecimal !== "string" || !SERIAL_PATTERN.test(link.serial_hexadecimal)) { throw new DelegationRefused("link_malformed", "a serial is 32 lowercase hexadecimal digits"); }
  read_a_canonical_jwk_as_octets_or_refuse(link.delegator_public_jwk, "link_malformed");
  read_a_canonical_jwk_as_octets_or_refuse(link.delegate_public_jwk, "link_malformed");
  const actions = link.permitted_actions;
  if (!Array.isArray(actions) || actions.length < 1 || actions.length > MAXIMUM_ACTIONS_OF_ONE_LINK) { throw new DelegationRefused("link_malformed", `a link permits 1 to ${MAXIMUM_ACTIONS_OF_ONE_LINK} actions`); }
  for (const action_name of actions) { require_a_well_formed_action_name(action_name, "link_malformed"); }
  const sorted_distinct_actions = [...new Set(actions)].sort();
  if (sorted_distinct_actions.length !== actions.length || sorted_distinct_actions.some((action_name, position) => action_name !== actions[position])) { throw new DelegationRefused("link_malformed", "the permitted actions are sorted and distinct"); }
  if (!(Number.isSafeInteger(link.not_after_unix_seconds) && link.not_after_unix_seconds >= 0)) { throw new DelegationRefused("link_malformed", "the expiry is a whole number of seconds from 0 to 2^53 - 1"); }
  if (typeof link.may_be_passed_on !== "boolean") { throw new DelegationRefused("link_malformed", "may_be_passed_on is true or false"); }
  const signature_text = link.signature_der_base64;
  if (typeof signature_text !== "string" || signature_text.length < 1 || signature_text.length > 200 || decode_canonical_standard_base64_or_null(signature_text) === null) {
    throw new DelegationRefused("link_malformed", "the signature is canonical base64 text of a DER signature");
  }
  return {
    serial_hexadecimal: link.serial_hexadecimal, delegator_public_jwk: { ...link.delegator_public_jwk }, delegate_public_jwk: { ...link.delegate_public_jwk }, permitted_actions: [...actions],
    not_after_unix_seconds: link.not_after_unix_seconds, may_be_passed_on: link.may_be_passed_on, signature_der_base64: signature_text };
}

export function compute_the_signed_octets_of_a_link(link) {
  // label || 0x00 || serial (16) || delegator key x||y (64) || delegate key x||y (64) || expiry (8, big-endian) || may-be-passed-on (1) || number of actions (1) ||
  // for each action in sorted order: length (1) and the ASCII text. A binary layout, so that both languages sign and check the very same octets.
  const parsed = parse_a_link_or_refuse(link);
  const expiry_octets = Buffer.alloc(8);
  expiry_octets.writeBigUInt64BE(BigInt(parsed.not_after_unix_seconds));
  const pieces = [Buffer.from(LINK_LABEL_TEXT, "ascii"), Buffer.from([0]), Buffer.from(parsed.serial_hexadecimal, "hex"),
    read_a_canonical_jwk_as_octets_or_refuse(parsed.delegator_public_jwk, "link_malformed"), read_a_canonical_jwk_as_octets_or_refuse(parsed.delegate_public_jwk, "link_malformed"),
    expiry_octets, Buffer.from([parsed.may_be_passed_on ? 1 : 0]), Buffer.from([parsed.permitted_actions.length])];
  for (const action_name of parsed.permitted_actions) { pieces.push(Buffer.from([action_name.length]), Buffer.from(action_name, "ascii")); }
  return Buffer.concat(pieces);
}

function load_the_private_key_or_refuse(private_key_pem_text, reason_code_when_bad) {
  let private_key;
  try {
    private_key = createPrivateKey({ key: private_key_pem_text, format: "pem" });
  } catch (problem) {
    throw new DelegationRefused(reason_code_when_bad, "the private key is not an unencrypted PKCS#8 PEM of an ECDSA P-256 key");
  }
  if (private_key.asymmetricKeyType !== "ec" || private_key.asymmetricKeyDetails.namedCurve !== "prime256v1") { throw new DelegationRefused(reason_code_when_bad, "the private key is not an ECDSA P-256 key"); }
  return private_key;
}

export function create_a_delegation_link({ delegator_private_key_pem_text, delegate_public_jwk, permitted_actions, not_after_unix_seconds, may_be_passed_on, serial_hexadecimal = undefined }) {
  // Delegator side: signs a link to the delegate. The delegator's public key is derived from its private key, so a link always names the key that signed it.
  const private_key = load_the_private_key_or_refuse(delegator_private_key_pem_text, "key_malformed");
  const link_without_signature = {
    serial_hexadecimal: serial_hexadecimal === undefined ? randomBytes(SERIAL_OCTET_COUNT).toString("hex") : serial_hexadecimal,
    delegator_public_jwk: derive_public_jwk_from_private_key_pkcs8_pem_text(delegator_private_key_pem_text), delegate_public_jwk: { ...delegate_public_jwk },
    permitted_actions: [...new Set(permitted_actions)].sort(), not_after_unix_seconds, may_be_passed_on, signature_der_base64: "AA==" };
  const signed_octets = compute_the_signed_octets_of_a_link(link_without_signature);
  link_without_signature.signature_der_base64 = node_sign("sha256", signed_octets, { key: private_key, dsaEncoding: "der" }).toString("base64");
  return parse_a_link_or_refuse(link_without_signature);
}

function signature_of_this_link_verifies(link) {
  try {
    const signature_octets = decode_canonical_standard_base64_or_null(link.signature_der_base64);
    if (signature_octets === null) { return false; }
    return node_verify("sha256", compute_the_signed_octets_of_a_link(link), { key: load_public_key_from_jwk(link.delegator_public_jwk), dsaEncoding: "der" }, signature_octets);
  } catch (problem) {
    return false;
  }
}

export function compute_the_enrolment_message_octets(list_entry_wire_text, requested_action, serial_of_the_last_link_hexadecimal) {
  // label || 0x00 || the list entry (32 octets, big-endian) || action length (1) || the action (ASCII) || the serial of the last link (16).
  let entry_octets;
  try {
    entry_octets = Buffer.from(decode_field_element_from_wire_text(list_entry_wire_text, "the list entry").toString(16).padStart(64, "0"), "hex");
  } catch (problem) {
    throw new DelegationRefused("enrolment_malformed", "the list entry is a field element wire text");
  }
  require_a_well_formed_action_name(requested_action, "enrolment_malformed");
  if (typeof serial_of_the_last_link_hexadecimal !== "string" || !SERIAL_PATTERN.test(serial_of_the_last_link_hexadecimal)) { throw new DelegationRefused("enrolment_malformed", "a serial is 32 lowercase hexadecimal digits"); }
  return Buffer.concat([Buffer.from(ENROLMENT_LABEL_TEXT, "ascii"), Buffer.from([0]), entry_octets, Buffer.from([requested_action.length]), Buffer.from(requested_action, "ascii"),
    Buffer.from(serial_of_the_last_link_hexadecimal, "hex")]);
}

export function make_an_enrolment_request({ delegate_private_key_pem_text, chain, requested_action, list_entry_wire_text }) {
  // Final delegate side: the chain, the action and the delegate's list entry (the entry of its AIRS secret), signed with the key that the last link names (proof that the delegate holds it).
  if (!Array.isArray(chain) || chain.length === 0) { throw new DelegationRefused("chain_empty", "a chain has at least one link"); }
  const private_key = load_the_private_key_or_refuse(delegate_private_key_pem_text, "key_malformed");
  const message_octets = compute_the_enrolment_message_octets(list_entry_wire_text, requested_action, chain[chain.length - 1].serial_hexadecimal);
  return { chain: chain.map((link) => ({ ...link })), requested_action, list_entry_wire_text, signature_der_base64: node_sign("sha256", message_octets, { key: private_key, dsaEncoding: "der" }).toString("base64") };
}

class EntryOfACapabilityList {
  constructor(entry, serials_of_the_chain_hexadecimal, earliest_expiry_of_the_chain_unix_seconds) {
    this.entry = entry;
    this.serials_of_the_chain_hexadecimal = serials_of_the_chain_hexadecimal;
    this.earliest_expiry_of_the_chain_unix_seconds = earliest_expiry_of_the_chain_unix_seconds;
  }
}

class CapabilityList {
  // The state of one action's list: entries in position order (null marks a removed entry), the chain data of every live entry, and the version.
  positions = [];
  version = 0;
  signed_root_record = null;
  published_list_text = null;
}

export class DelegationRegistrar {
  // The authority's registrar: checks chains, enrols final delegates into the capability lists, revokes links, removes expired delegates, and signs the roots of the lists.
  // The state is held in memory (a deployment keeps it in a database: that is a different component); it never holds a private key of a party.
  #authority_key_octets;
  #signing_seed_hexadecimal;
  #clock;
  #capability_lists_by_action = new Map();
  #revoked_serials_hexadecimal = new Set();

  constructor({ authority_public_jwk, list_publisher_signing_seed_hexadecimal = undefined, maximum_chain_depth = DEFAULT_MAXIMUM_CHAIN_DEPTH, clock_returning_unix_seconds = () => Date.now() / 1000 }) {
    this.#authority_key_octets = read_a_canonical_jwk_as_octets_or_refuse(authority_public_jwk, "authority_key_malformed");
    if (!(Number.isSafeInteger(maximum_chain_depth) && maximum_chain_depth >= 1 && maximum_chain_depth <= 16)) { throw new DelegationRefused("depth_malformed", "the maximum depth of a chain is a whole number from 1 to 16"); }
    this.#signing_seed_hexadecimal = list_publisher_signing_seed_hexadecimal === undefined ? generate_publisher_signing_seed_and_public_key_hexadecimal()[0] : list_publisher_signing_seed_hexadecimal;
    this.list_publisher_public_key_hexadecimal = derive_public_key_hexadecimal_from_signing_seed_hexadecimal(this.#signing_seed_hexadecimal);
    this.maximum_chain_depth = maximum_chain_depth;
    this.#clock = clock_returning_unix_seconds;
  }

  toJSON() { return { actions: [...this.#capability_lists_by_action.keys()].sort(), revoked_links: this.#revoked_serials_hexadecimal.size }; }

  #current_time(now_unix_seconds) { return now_unix_seconds === undefined ? Math.floor(this.#clock()) : now_unix_seconds; }

  check_a_chain(chain, requested_action, now_unix_seconds = undefined) {
    // null when the chain is valid for the action, else the reason code of the FIRST failed check (the order is in the Python module's docstring).
    const current_time = this.#current_time(now_unix_seconds);
    if (!Array.isArray(chain) || chain.length === 0) { return "chain_empty"; }
    if (chain.length > this.maximum_chain_depth) { return "chain_too_deep"; }
    let links;
    try {
      require_a_well_formed_action_name(requested_action, "action_malformed");
      links = chain.map((link) => parse_a_link_or_refuse(link));
    } catch (problem) {
      if (problem instanceof DelegationRefused) { return problem.reason_code; }
      throw problem;
    }
    const delegator_key_octets = links.map((link) => read_a_canonical_jwk_as_octets_or_refuse(link.delegator_public_jwk, "link_malformed"));
    const delegate_key_octets = links.map((link) => read_a_canonical_jwk_as_octets_or_refuse(link.delegate_public_jwk, "link_malformed"));
    if (!delegator_key_octets[0].equals(this.#authority_key_octets)) { return "chain_of_another_authority"; }
    for (let position = 1; position < links.length; position += 1) {
      if (!delegator_key_octets[position].equals(delegate_key_octets[position - 1])) { return "link_does_not_follow_the_previous_one"; }
    }
    for (let position = 0; position < links.length - 1; position += 1) {
      if (!links[position].may_be_passed_on) { return "link_may_not_be_passed_on"; }
    }
    for (const link of links) {
      if (!signature_of_this_link_verifies(link)) { return "link_signature_invalid"; }
    }
    for (const link of links) {
      if (current_time > link.not_after_unix_seconds) { return "link_expired"; }
    }
    for (const link of links) {
      if (this.#revoked_serials_hexadecimal.has(link.serial_hexadecimal)) { return "link_revoked"; }
    }
    let permitted_by_every_link = new Set(links[0].permitted_actions);
    for (const link of links.slice(1)) {
      const these_actions = new Set(link.permitted_actions);
      permitted_by_every_link = new Set([...permitted_by_every_link].filter((action_name) => these_actions.has(action_name)));
    }
    if (!permitted_by_every_link.has(requested_action)) { return "action_not_permitted"; }
    return null;
  }

  enrol_the_final_delegate(enrolment_request, now_unix_seconds = undefined) {
    // Order of the checks: the request is well formed; the chain (check_a_chain); the delegate holds the key of the last link (it signed the request); the entry is not on the list already.
    // Then the entry is appended to the capability list of the action and a new signed root is published. Returns { is_enrolled, reason_code, list_version }.
    const current_time = this.#current_time(now_unix_seconds);
    const refused = (reason_code) => ({ is_enrolled: false, reason_code, list_version: null });
    if (!is_a_plain_object(enrolment_request) || !has_exactly_these_member_names(enrolment_request, ["chain", "list_entry_wire_text", "requested_action", "signature_der_base64"])) { return refused("enrolment_malformed"); }
    const chain = enrolment_request.chain;
    const reason_of_the_chain = this.check_a_chain(chain, enrolment_request.requested_action, current_time);
    if (reason_of_the_chain !== null) { return refused(reason_of_the_chain); }
    let entry;
    try {
      const message_octets = compute_the_enrolment_message_octets(enrolment_request.list_entry_wire_text, enrolment_request.requested_action, chain[chain.length - 1].serial_hexadecimal);
      entry = decode_field_element_from_wire_text(enrolment_request.list_entry_wire_text, "the list entry");
      if (entry === 0n) { return refused("enrolment_malformed"); }
      const signature_octets = decode_canonical_standard_base64_or_null(enrolment_request.signature_der_base64);
      if (signature_octets === null) { return refused("enrolment_signature_invalid"); }
      let signature_verifies;
      try {
        signature_verifies = node_verify("sha256", message_octets, { key: load_public_key_from_jwk(chain[chain.length - 1].delegate_public_jwk), dsaEncoding: "der" }, signature_octets);
      } catch (problem) {
        signature_verifies = false; // a signature that OpenSSL cannot even read as DER does not verify
      }
      if (!signature_verifies) { return refused("enrolment_signature_invalid"); }
    } catch (problem) {
      if (problem instanceof DelegationRefused || problem instanceof IssuerSignatureError) { return refused("enrolment_malformed"); }
      throw problem;
    }
    const action = enrolment_request.requested_action;
    if (!this.#capability_lists_by_action.has(action)) { this.#capability_lists_by_action.set(action, new CapabilityList()); }
    const capability_list = this.#capability_lists_by_action.get(action);
    if (capability_list.positions.some((position) => position !== null && position.entry === entry)) { return refused("entry_already_on_the_list"); }
    capability_list.positions.push(new EntryOfACapabilityList(entry, chain.map((link) => link.serial_hexadecimal), Math.min(...chain.map((link) => link.not_after_unix_seconds))));
    this.#publish_the_next_version_of_a_list(action, capability_list, current_time);
    return { is_enrolled: true, reason_code: null, list_version: capability_list.version };
  }

  #publish_the_next_version_of_a_list(action, capability_list, now_unix_seconds) {
    capability_list.version += 1;
    const published_list = new PublishedList(DelegationRegistrar.get_the_list_name_of_an_action(action), capability_list.version, capability_list.positions.map((position) => (position === null ? 0n : position.entry)));
    const tree = published_list.build_merkle_tree(CAPABILITY_LIST_TREE_DEPTH);
    capability_list.published_list_text = render_published_list_text(published_list);
    capability_list.signed_root_record = create_signed_root_record(
      this.#signing_seed_hexadecimal, published_list.list_name, published_list.list_version, published_list.number_of_live_entries, now_unix_seconds, CAPABILITY_LIST_TREE_DEPTH, tree.root);
  }

  static get_the_list_name_of_an_action(action) {
    return `capability-${require_a_well_formed_action_name(action, "action_malformed")}`;
  }

  #remove_entries_where(should_be_removed, now_unix_seconds) {
    let removed_total = 0;
    for (const [action, capability_list] of this.#capability_lists_by_action) {
      let removed_here = 0;
      capability_list.positions.forEach((held, position) => {
        if (held !== null && should_be_removed(held)) {
          capability_list.positions[position] = null;
          removed_here += 1;
        }
      });
      if (removed_here > 0) {
        this.#publish_the_next_version_of_a_list(action, capability_list, now_unix_seconds);
        removed_total += removed_here;
      }
    }
    return removed_total;
  }

  revoke_a_link(serial_hexadecimal, now_unix_seconds = undefined) {
    // The authority (or any delegator in the chain, through the authority) revokes a link: from now on every chain that holds the serial is refused, and every enrolled delegate whose chain holds
    // it is removed from its lists (new signed roots). Returns the number of removed entries.
    if (typeof serial_hexadecimal !== "string" || !SERIAL_PATTERN.test(serial_hexadecimal)) { throw new DelegationRefused("serial_malformed", "a serial is 32 lowercase hexadecimal digits"); }
    const current_time = this.#current_time(now_unix_seconds);
    this.#revoked_serials_hexadecimal.add(serial_hexadecimal);
    return this.#remove_entries_where((held) => held.serials_of_the_chain_hexadecimal.includes(serial_hexadecimal), current_time);
  }

  remove_the_delegates_whose_links_have_expired(now_unix_seconds = undefined) {
    // The sweep that a deployment runs from time to time: every entry whose chain has an expired link is removed (new signed roots). Returns the number of removed entries.
    const current_time = this.#current_time(now_unix_seconds);
    return this.#remove_entries_where((held) => current_time > held.earliest_expiry_of_the_chain_unix_seconds, current_time);
  }

  get_the_capability_list(action) {
    // { published_list_text, signed_root_record } of the action's capability list, or null when nobody was enrolled for the action.
    const capability_list = this.#capability_lists_by_action.get(require_a_well_formed_action_name(action, "action_malformed"));
    if (capability_list === undefined || capability_list.signed_root_record === null) { return null; }
    return { published_list_text: capability_list.published_list_text, signed_root_record: { ...capability_list.signed_root_record } };
  }
}

// ------------------------------------------------------------------------------------------------------------------------------------------ the service's side

export function compute_the_digest_octets_of_a_delegated_request(requested_action, request_text) {
  // SHA-256 of label || 0x00 || action length (1) || the action (ASCII) || the UTF-8 octets of the request text.
  require_a_well_formed_action_name(requested_action, "request_malformed");
  if (typeof request_text !== "string" || request_text.length === 0) { throw new DelegationRefused("request_malformed", "a request is a non-empty text"); }
  if (!request_text.isWellFormed()) { throw new DelegationRefused("request_malformed", "a request is well-formed Unicode"); }
  const request_octets = Buffer.from(request_text, "utf8");
  if (request_octets.length > MAXIMUM_OCTETS_OF_A_REQUEST_TEXT) { throw new DelegationRefused("request_malformed", `a request is at most ${MAXIMUM_OCTETS_OF_A_REQUEST_TEXT} octets`); }
  return createHash("sha256").update(Buffer.concat([Buffer.from(REQUEST_LABEL_TEXT, "ascii"), Buffer.from([0]), Buffer.from([requested_action.length]), Buffer.from(requested_action, "ascii"), request_octets])).digest();
}

export function make_the_challenge_that_covers_a_delegated_request(fresh_challenge_wire_text_of_the_service, requested_action, request_text) {
  return derive_a_challenge_wire_text_that_covers_the_message_of_a_composition(
    COMPOSITION_NAME_FOR_CHALLENGES, fresh_challenge_wire_text_of_the_service, compute_the_digest_octets_of_a_delegated_request(requested_action, request_text));
}

export async function create_the_presentation_for_a_delegated_request({
  secret_scalar, published_list_text, signed_root_record, list_publisher_public_key_hexadecimal, requested_action, request_text, fresh_challenge_wire_text_of_the_service,
  minimum_list_size = DEFAULT_MINIMUM_LIST_SIZE, now_unix_seconds = undefined, groth16_proof_generation_engine = undefined }) {
  // Delegate side: a real R2 list-membership proof for the capability list of the action, answering the challenge that covers the action and the request text.
  return create_list_membership_property_presentation({
    secret_scalar, published_list_text, signed_root_record, trusted_publisher_public_keys_hexadecimal: [list_publisher_public_key_hexadecimal],
    challenge: make_the_challenge_that_covers_a_delegated_request(fresh_challenge_wire_text_of_the_service, requested_action, request_text), minimum_list_size, now_unix_seconds, groth16_proof_generation_engine });
}

export async function verify_a_delegated_request({
  requested_action, request_text, presentation, fresh_challenge_wire_text_of_the_service, trusted_signed_list_roots, minimum_list_size = DEFAULT_MINIMUM_LIST_SIZE, challenge_registry = undefined,
  now_unix_seconds = undefined, groth16_verification_engine = undefined }) {
  // Service side: ONLY an R2 membership proof. The roots it trusts are those of the capability list of the action under the registrar's list-publisher key; the challenge covers the action and the
  // request text. The service never sees a link, a key of a party or a serial. Returns { is_accepted, reason_code }.
  // Only the roots of THE CAPABILITY LIST OF THE REQUESTED ACTION count, whatever else `trusted_signed_list_roots` holds (found by gate C7.7: a service that offers several actions holds the roots of
  // several capability lists, and the prover chooses what the covering challenge covers, because the service tells every caller which action and request it is about to check; without this filter a
  // proof for the list of one action, made under a challenge that covers another action, would be accepted for that other action). A proof that names another list is `root_not_trusted`.
  let expected_challenge;
  try {
    expected_challenge = make_the_challenge_that_covers_a_delegated_request(fresh_challenge_wire_text_of_the_service, requested_action, request_text);
  } catch (problem) {
    if (problem instanceof DelegationRefused) { return { is_accepted: false, reason_code: problem.reason_code }; }
    throw problem;
  }
  let roots_of_the_capability_list_of_the_requested_action = trusted_signed_list_roots;
  if (Array.isArray(trusted_signed_list_roots) && trusted_signed_list_roots.every((item) => item instanceof TrustedSignedListRoot)) {
    // the requested action is well formed here (the challenge above was made); anything else that is passed in is left for the R2 check to refuse (roots_not_verified)
    const list_name_of_the_requested_action = DelegationRegistrar.get_the_list_name_of_an_action(requested_action);
    roots_of_the_capability_list_of_the_requested_action = trusted_signed_list_roots.filter((item) => item.list_name === list_name_of_the_requested_action);
  }
  const result = await verify_list_membership_property_presentation({
    presentation, expected_challenge, trusted_signed_list_roots: roots_of_the_capability_list_of_the_requested_action, minimum_list_size, challenge_registry, now_unix_seconds, groth16_verification_engine });
  if (!result.is_valid) { return { is_accepted: false, reason_code: result.reason_for_rejection }; }
  return { is_accepted: true, reason_code: null };
}
