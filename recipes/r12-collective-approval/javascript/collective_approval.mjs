// R12 Collective Approval (draft Section 5.12). Mirror of the Python module of the same name; see it for the design (form 1: nicknames counted for the exact action and role; form 2: one FROST
// threshold signature that an agent uses together with an R1 presentation), what the composition does NOT do, and the order of the checks. Differences of form only: options objects, octet strings
// are Buffers, shares and scalars are BigInt values, role maps are plain objects (read into Maps), and the steps that make or verify a zero-knowledge presentation are async.
import { createHash, createPublicKey, verify as verify_with_node_crypto } from "node:crypto";
import { derive_a_challenge_wire_text_that_covers_the_message_of_a_composition } from "../../../javascript/src/core/challenges_that_cover_the_message_of_a_composition.mjs";
import {
  aggregate_signature_shares_into_an_ed25519_signature, make_round_one_secret_nonces_and_public_commitment, make_round_two_signature_share } from "../../../javascript/src/core/frost_ed25519_sha512_threshold_signatures_of_rfc_9591.mjs";
import { compute_scoped_nickname } from "../../../javascript/src/core/hash_uses_with_domain_separation_labels.mjs";
import {
  canonicalize_origin_text, convert_origin_and_period_text_to_scope_field_element, decode_field_element_from_wire_text, encode_field_element_as_wire_text,
  generate_fresh_random_challenge_field_element } from "../../../javascript/src/core/protocol_conventions_and_encodings.mjs";
import {
  ParticipationRegistryHeldInProcessMemory, create_one_participation_presentation, verify_one_participation_presentation } from "../../r3-one-participation-per-hardware-unit/javascript/one_participation_per_hardware_unit.mjs";
import { create_scoped_nickname_presentation, verify_scoped_nickname_presentation } from "../../r1-scoped-nickname-presentation/javascript/scoped_nickname_presentation.mjs";

export const COMPOSITION_NAME_FOR_COUNTED_APPROVALS = "collective-approval";
export const COMPOSITION_NAME_FOR_THRESHOLD_APPROVALS = "threshold-approval";
export const ACTION_DIGEST_LABEL_TEXT = "airs-zkpr-v1/collective-approval-action";
export const THRESHOLD_MESSAGE_LABEL_TEXT = "airs-zkpr-v1/threshold-approval-message";
export const DEFAULT_NICKNAME_PERIOD_OF_A_THRESHOLD_APPROVAL = "threshold-approval";
export const MAXIMUM_OCTETS_OF_AN_ACTION_TEXT = 8192;
export const MAXIMUM_OCTETS_OF_A_ROLE_NAME = 40;
export const MAXIMUM_SAFE_INTEGER_OF_BOTH_LANGUAGES = 9007199254740991;
const DER_PREFIX_OF_AN_ED25519_PUBLIC_KEY = Buffer.from("302a300506032b6570032100", "hex");

export class CollectiveApprovalRefused extends Error {
  // An input is malformed or an operation was refused. `reason_code` is a short stable word (the same words as in Python); messages never contain a key, a share or a nonce.
  constructor(reason_code, safe_message) {
    super(`${reason_code}: ${safe_message}`);
    this.name = "CollectiveApprovalRefused";
    this.reason_code = reason_code;
    this.safe_message = safe_message;
  }
}

function require_a_well_formed_action_text(action_text) {
  if (typeof action_text !== "string" || action_text.length === 0) { throw new CollectiveApprovalRefused("action_malformed", "an action is a non-empty text"); }
  if (!action_text.isWellFormed()) { throw new CollectiveApprovalRefused("action_malformed", "an action is well-formed Unicode"); }
  const octets = Buffer.from(action_text, "utf8");
  if (octets.length > MAXIMUM_OCTETS_OF_AN_ACTION_TEXT) { throw new CollectiveApprovalRefused("action_malformed", `an action is at most ${MAXIMUM_OCTETS_OF_AN_ACTION_TEXT} octets`); }
  return octets;
}

function require_a_well_formed_role_name(role_name) {
  if (typeof role_name !== "string" || !/^[a-z0-9-]{1,40}$/.test(role_name)) { throw new CollectiveApprovalRefused("role_malformed", "a role is 1 to 40 lowercase ASCII letters, digits and hyphens"); }
  return role_name;
}

export function compute_the_action_digest_octets(action_text) {
  // SHA-256 of label || 0x00 || the UTF-8 octets of the exact action text: the scope of every approval of this action derives from it.
  return createHash("sha256").update(Buffer.concat([Buffer.from(ACTION_DIGEST_LABEL_TEXT, "ascii"), Buffer.from([0]), require_a_well_formed_action_text(action_text)])).digest();
}

export function make_the_campaign_identifier_of_an_action(action_text) {
  // The R3 campaign of an action: "approval-" plus the whole digest in base64url (52 characters; the campaign text may not exceed 64 octets or contain |).
  return "approval-" + compute_the_action_digest_octets(action_text).toString("base64url");
}

export function make_the_challenge_that_covers_an_approval(fresh_challenge_wire_text_of_the_collector, action_text, role_name) {
  const role_octets = Buffer.from(require_a_well_formed_role_name(role_name), "ascii");
  return derive_a_challenge_wire_text_that_covers_the_message_of_a_composition(
    COMPOSITION_NAME_FOR_COUNTED_APPROVALS, fresh_challenge_wire_text_of_the_collector,
    Buffer.concat([Buffer.from("approval\u0000", "ascii"), compute_the_action_digest_octets(action_text), Buffer.from([role_octets.length]), role_octets]));
}

export async function create_an_approval_presentation({
  secret_scalar, published_list_text, signed_root_record, trusted_publisher_public_keys_hexadecimal, verifier_origin, action_text, role_name, fresh_challenge_wire_text_of_the_collector,
  now_unix_seconds = undefined, groth16_proof_generation_engine = undefined }) {
  // Approver side (form 1): a real R3 presentation for the approvers' list of the role, with the campaign of this action, answering the challenge that covers the action and the role.
  return create_one_participation_presentation({
    secret_scalar, published_list_text, signed_root_record, trusted_publisher_public_keys_hexadecimal, relying_party_origin: verifier_origin,
    campaign_identifier: make_the_campaign_identifier_of_an_action(action_text),
    challenge: make_the_challenge_that_covers_an_approval(fresh_challenge_wire_text_of_the_collector, action_text, role_name), now_unix_seconds, groth16_proof_generation_engine });
}

function read_a_map_of_roles_from_an_object(role_map_or_object) {
  return role_map_or_object instanceof Map ? new Map(role_map_or_object) : new Map(Object.entries(role_map_or_object ?? {}));
}

export class ApprovalCollector {
  // Form 1: counts the approvals of ONE action. A nickname is counted once whatever the role (the participation registry is shared by the roles).
  #required_approvals_by_role;
  #trusted_signed_list_roots_by_role;
  #participation_registry = new ParticipationRegistryHeldInProcessMemory();
  #counts_by_role = new Map();
  #outstanding_fresh_challenges = new Set();

  constructor({ action_text, required_approvals_by_role, verifier_origin, trusted_signed_list_roots_by_role }) {
    require_a_well_formed_action_text(action_text);
    const required_map = read_a_map_of_roles_from_an_object(required_approvals_by_role);
    const roots_map = read_a_map_of_roles_from_an_object(trusted_signed_list_roots_by_role);
    if (required_map.size === 0) { throw new CollectiveApprovalRefused("rule_malformed", "a rule names at least one role"); }
    for (const [role_name, required_count] of required_map) {
      require_a_well_formed_role_name(role_name);
      if (!(Number.isSafeInteger(required_count) && required_count >= 1 && required_count <= 1000)) { throw new CollectiveApprovalRefused("rule_malformed", "each role needs a whole number of approvals from 1 to 1000"); }
      if (!roots_map.has(role_name)) { throw new CollectiveApprovalRefused("rule_malformed", "each role needs the trusted roots of its approvers' list"); }
    }
    this.action_text = action_text;
    this.verifier_origin = verifier_origin;
    this.#required_approvals_by_role = required_map;
    this.#trusted_signed_list_roots_by_role = new Map([...required_map.keys()].map((role_name) => [role_name, roots_map.get(role_name)]));
    for (const role_name of required_map.keys()) { this.#counts_by_role.set(role_name, 0); }
  }

  toJSON() { return { counts: Object.fromEntries(this.#counts_by_role), required: Object.fromEntries(this.#required_approvals_by_role) }; }

  issue_a_fresh_challenge_for_one_approver() {
    // One fresh challenge for each approver and attempt (it is remembered and works once).
    const fresh_challenge = encode_field_element_as_wire_text(generate_fresh_random_challenge_field_element());
    this.#outstanding_fresh_challenges.add(fresh_challenge);
    return fresh_challenge;
  }

  get_the_counts_by_role() { return Object.fromEntries(this.#counts_by_role); }

  is_the_rule_met() {
    for (const [role_name, required] of this.#required_approvals_by_role) {
      if (this.#counts_by_role.get(role_name) < required) { return false; }
    }
    return true;
  }

  async submit_an_approval({ role_name, fresh_challenge_wire_text, presentation, challenge_registry = undefined, now_unix_seconds = undefined, groth16_verification_engine = undefined }) {
    // Order of the checks: the role is part of the rule; the fresh challenge was issued by this collector and is unused (it is spent now); then the R3 presentation for the approvers' list of
    // the role (the challenge covers THIS action and role; the same nickname is counted once). Returns { is_counted, reason_code, number_counted_for_the_role, is_the_rule_met }.
    if (typeof role_name !== "string" || !this.#required_approvals_by_role.has(role_name)) { return { is_counted: false, reason_code: "role_unknown", number_counted_for_the_role: null, is_the_rule_met: this.is_the_rule_met() }; }
    const challenge_was_issued = this.#outstanding_fresh_challenges.has(fresh_challenge_wire_text);
    this.#outstanding_fresh_challenges.delete(fresh_challenge_wire_text);
    if (!challenge_was_issued) { return { is_counted: false, reason_code: "fresh_challenge_unknown", number_counted_for_the_role: null, is_the_rule_met: this.is_the_rule_met() }; }
    const expected_challenge = make_the_challenge_that_covers_an_approval(fresh_challenge_wire_text, this.action_text, role_name);
    const result = await verify_one_participation_presentation({
      presentation, relying_party_origin: this.verifier_origin, campaign_identifier: make_the_campaign_identifier_of_an_action(this.action_text), expected_challenge,
      trusted_signed_list_roots: this.#trusted_signed_list_roots_by_role.get(role_name), challenge_registry, participation_registry: this.#participation_registry, now_unix_seconds,
      groth16_verification_engine });
    if (!result.is_valid) { return { is_counted: false, reason_code: result.reason_for_rejection, number_counted_for_the_role: null, is_the_rule_met: this.is_the_rule_met() }; }
    this.#counts_by_role.set(role_name, this.#counts_by_role.get(role_name) + 1);
    return { is_counted: true, reason_code: null, number_counted_for_the_role: this.#counts_by_role.get(role_name), is_the_rule_met: this.is_the_rule_met() };
  }
}

// ------------------------------------------------------------------------------------------------------------------------------------------ form 2: a threshold signature that an agent uses

export function compute_the_nickname_of_an_agent_at_a_service({ secret_scalar, service_origin, nickname_period = DEFAULT_NICKNAME_PERIOD_OF_A_THRESHOLD_APPROVAL }) {
  // What the agent tells the approvers before they sign: its own R1 nickname at the service (the same value that its R1 presentation will show). Computed locally, no proof is needed.
  const scope_field_element = convert_origin_and_period_text_to_scope_field_element(service_origin, nickname_period);
  return encode_field_element_as_wire_text(compute_scoped_nickname(scope_field_element, secret_scalar));
}

export function make_the_message_that_the_approvers_sign({ action_text, agent_nickname_wire_text, service_origin, not_after_unix_seconds }) {
  // label || 0x00 || length of the canonical service origin (1) || the origin (ASCII) || the agent's nickname (32 octets, big-endian) || the expiry in seconds (8, big-endian) || the action digest (32).
  let origin_octets;
  try {
    const canonical_origin_text = canonicalize_origin_text(service_origin);
    if (!/^[\x00-\x7f]+$/.test(canonical_origin_text)) { throw new Error("not ASCII"); }
    origin_octets = Buffer.from(canonical_origin_text, "ascii");
  } catch (problem) {
    throw new CollectiveApprovalRefused("approval_message_malformed", "the service origin is a canonical ASCII origin of at most 253 octets");
  }
  let nickname_octets;
  try { nickname_octets = Buffer.from(decode_field_element_from_wire_text(agent_nickname_wire_text, "the agent's nickname").toString(16).padStart(64, "0"), "hex"); } catch (problem) {
    throw new CollectiveApprovalRefused("approval_message_malformed", "the nickname is a field element wire text");
  }
  if (!(Number.isSafeInteger(not_after_unix_seconds) && not_after_unix_seconds >= 0)) { throw new CollectiveApprovalRefused("approval_message_malformed", "the expiry is a whole number of seconds up to 2^53 - 1"); }
  const expiry_octets = Buffer.alloc(8);
  expiry_octets.writeBigUInt64BE(BigInt(not_after_unix_seconds));
  return Buffer.concat([Buffer.from(THRESHOLD_MESSAGE_LABEL_TEXT, "ascii"), Buffer.from([0]), Buffer.from([origin_octets.length]), origin_octets, nickname_octets, expiry_octets,
    compute_the_action_digest_octets(action_text)]);
}

export function sign_a_message_with_the_given_signers_in_one_process({ group_information, signing_shares_of_the_signers, message_octets }) {
  // Both rounds of FROST (RFC 9591 Section 5) run in one process, for demonstrations and tests: each signer makes its nonces and commitment, the coordinator lists the commitments sorted by
  // identifier, each signer makes its signature share, and the coordinator aggregates (and verifies) them. Throws FrostRefused (`fewer_participants_than_the_threshold` when fewer than t
  // signers, `aggregate_signature_does_not_verify` when a share is wrong). A real deployment runs the signers on separate machines.
  const ordered_shares = [...signing_shares_of_the_signers].sort((first, second) => first.identifier - second.identifier);
  const nonces_and_commitments = new Map(ordered_shares.map((share) => [share.identifier, make_round_one_secret_nonces_and_public_commitment({ identifier: share.identifier, secret_share_scalar: share.secret_share_scalar })]));
  const commitments = ordered_shares.map((share) => nonces_and_commitments.get(share.identifier)[1]);
  const signature_shares = new Map(ordered_shares.map((share) => [share.identifier, make_round_two_signature_share({
    identifier: share.identifier, secret_share_scalar: share.secret_share_scalar, group_public_key_octets: group_information.group_public_key_octets,
    secret_nonces: nonces_and_commitments.get(share.identifier)[0], message_octets, commitments, minimum_participants: group_information.minimum_participants })]));
  return aggregate_signature_shares_into_an_ed25519_signature({ group_information, commitments, message_octets, signature_shares_by_identifier: signature_shares });
}

export function make_the_challenge_that_covers_the_use_of_an_approval(fresh_challenge_wire_text_of_the_service, action_text, approval_signature_octets) {
  // The challenge of the R1 presentation with which an agent uses an approval: it covers the action and the signature.
  return derive_a_challenge_wire_text_that_covers_the_message_of_a_composition(
    COMPOSITION_NAME_FOR_THRESHOLD_APPROVALS, fresh_challenge_wire_text_of_the_service,
    Buffer.concat([Buffer.from("use\u0000", "ascii"), compute_the_action_digest_octets(action_text), Buffer.from(approval_signature_octets)]));
}

export async function create_the_presentation_that_uses_an_approval({
  secret_scalar, published_list_text, signed_root_record, trusted_publisher_public_keys_hexadecimal, service_origin, action_text, approval_signature_octets,
  fresh_challenge_wire_text_of_the_service, nickname_period = DEFAULT_NICKNAME_PERIOD_OF_A_THRESHOLD_APPROVAL, now_unix_seconds = undefined, groth16_proof_generation_engine = undefined }) {
  // Agent side (form 2): a real R1 presentation (the nickname the approvers named) that answers the challenge covering the action and the signature.
  return create_scoped_nickname_presentation({
    secret_scalar, published_list_text, signed_root_record, trusted_publisher_public_keys_hexadecimal, relying_party_origin: service_origin, nickname_period,
    challenge: make_the_challenge_that_covers_the_use_of_an_approval(fresh_challenge_wire_text_of_the_service, action_text, approval_signature_octets), now_unix_seconds, groth16_proof_generation_engine });
}

function verify_an_ed25519_signature_with_the_standard_library_of_node(public_key_octets, message_octets, signature_octets) {
  try {
    const public_key = createPublicKey({ key: Buffer.concat([DER_PREFIX_OF_AN_ED25519_PUBLIC_KEY, Buffer.from(public_key_octets)]), format: "der", type: "spki" });
    return verify_with_node_crypto(null, message_octets, public_key, Buffer.from(signature_octets));
  } catch (problem) {
    return false;
  }
}

export async function verify_the_use_of_a_threshold_approval({
  group_public_key_octets, action_text, approval_signature_octets, claimed_agent_nickname_wire_text, service_origin, not_after_unix_seconds, presentation, fresh_challenge_wire_text_of_the_service,
  trusted_signed_list_roots, nickname_period = DEFAULT_NICKNAME_PERIOD_OF_A_THRESHOLD_APPROVAL, challenge_registry = undefined, now_unix_seconds = undefined, groth16_verification_engine = undefined }) {
  // Service side (form 2). Order of the checks: the approval has not expired; the signature is a valid Ed25519 signature (the standard verification of Node's crypto module) of the group key over
  // the message that names THIS action, THIS service, the expiry and the claimed nickname; then the R1 presentation: it must answer the challenge that covers the action and the signature, and
  // its nickname must be the claimed one. Returns { is_accepted, reason_code, agent_nickname_wire_text }.
  const current_time = now_unix_seconds === undefined ? Math.floor(Date.now() / 1000) : now_unix_seconds;
  let expected_challenge;
  try {
    if (!(Number.isSafeInteger(not_after_unix_seconds) && not_after_unix_seconds >= 0)) { return { is_accepted: false, reason_code: "approval_message_malformed", agent_nickname_wire_text: null }; }
    if (current_time > not_after_unix_seconds) { return { is_accepted: false, reason_code: "approval_expired", agent_nickname_wire_text: null }; }
    const message_octets = make_the_message_that_the_approvers_sign({ action_text, agent_nickname_wire_text: claimed_agent_nickname_wire_text, service_origin, not_after_unix_seconds });
    if (!(approval_signature_octets instanceof Uint8Array && approval_signature_octets.length === 64 && group_public_key_octets instanceof Uint8Array && group_public_key_octets.length === 32)) {
      return { is_accepted: false, reason_code: "approval_signature_invalid", agent_nickname_wire_text: null };
    }
    if (!verify_an_ed25519_signature_with_the_standard_library_of_node(group_public_key_octets, message_octets, approval_signature_octets)) {
      return { is_accepted: false, reason_code: "approval_signature_invalid", agent_nickname_wire_text: null };
    }
    expected_challenge = make_the_challenge_that_covers_the_use_of_an_approval(fresh_challenge_wire_text_of_the_service, action_text, approval_signature_octets);
  } catch (problem) {
    if (problem instanceof CollectiveApprovalRefused) { return { is_accepted: false, reason_code: problem.reason_code, agent_nickname_wire_text: null }; }
    throw problem;
  }
  const result = await verify_scoped_nickname_presentation({
    presentation, relying_party_origin: service_origin, nickname_period, expected_challenge, trusted_signed_list_roots, challenge_registry, now_unix_seconds, groth16_verification_engine });
  if (!result.is_valid) { return { is_accepted: false, reason_code: result.reason_for_rejection, agent_nickname_wire_text: null }; }
  if (result.nickname !== claimed_agent_nickname_wire_text) { return { is_accepted: false, reason_code: "agent_is_not_the_one_approved", agent_nickname_wire_text: null }; }
  return { is_accepted: true, reason_code: null, agent_nickname_wire_text: result.nickname };
}
