// The prover and verifier cores that R1 (nickname), R2 (club card) and R3 (one per unit) share: proof of membership of a published list, bound to a challenge and (for R1 and R3)
// to a scope. Mirror of the Python module of the same name; the recipe modules in recipes/ are thin wrappers around these functions (they name the options and the result).
//
// PROVER (agent side). Rule 1: the scope is derived HERE from the origin the agent has authenticated and a period text; nothing in this module accepts a scope from the party that
// asks for the proof. Rule 3: a list smaller than `minimum_list_size` is refused. Rule 4: the agent proves against the single signed root record it is given (its newest) and refuses
// one older than `maximum_root_age_in_seconds`. The secret never leaves the process except into the proof engine.
// VERIFIER (relying party side): the order of the checks is spec/error_codes.json "verification_order"; the public signals are built from the verifier's own values.
import { derive_public_key_point_from_canonical_secret_scalar } from "../core/baby_jubjub_embedded_curve_arithmetic.mjs";
import { compute_list_entry_from_public_key_point, compute_scoped_nickname } from "../core/hash_uses_with_domain_separation_labels.mjs";
import {
  build_scope_string_from_origin_and_period_text, convert_text_to_field_element_by_purpose, decode_challenge_from_wire_text, encode_field_element_as_wire_text }
  from "../core/protocol_conventions_and_encodings.mjs";
import { PublishedListError, parse_published_list_text } from "../core/published_list_files.mjs";
import { PRESENTATION_FORMAT_TEXT, load_bundled_verification_key, locate_proving_artifact_paths } from "../core/recipe_definitions_and_circuit_parameter_files.mjs";
import { DEFAULT_SINGLE_USE_CHALLENGE_REGISTRY_FOR_THIS_PROCESS } from "../core/single_use_challenge_registry.mjs";
import { trust_signed_list_root } from "../core/signed_root_records.mjs";
import { SnarkjsGroth16ProofGenerationEngineInThisProcess, SnarkjsGroth16ProofVerificationEngine } from "../engines/snarkjs_groth16_engines.mjs";
import {
  PresentationRejectedWithReasonCode, build_public_signal_decimal_texts_in_circuit_order, decode_expected_challenge_or_reject, decode_proof_text_into_snarkjs_proof_object_or_reject,
  decode_wire_field_element_member_or_reject, derive_expected_scope_text_and_field_element_or_reject, encode_snarkjs_proof_object_as_presentation_proof_text,
  reject_unless_groth16_proof_verifies, reject_unless_presentation_is_an_object_of_this_recipe_with_exactly_its_members, select_newest_trusted_root_of_the_presented_list_or_reject }
  from "./common_presentation_verification_steps.mjs";

export class PresentationCannotBeCreated extends Error {
  // The prover refuses to make a presentation. `reason_code` is a short stable word; the message never contains the secret.
  constructor(reason_code, safe_message) {
    super(`${reason_code}: ${safe_message}`);
    this.name = "PresentationCannotBeCreated";
    this.reason_code = reason_code;
    this.safe_message = safe_message;
  }
}

let cached_default_verification_engine = null;
let cached_default_generation_engine = null;

export function get_default_groth16_verification_engine() {
  if (cached_default_verification_engine === null) { cached_default_verification_engine = new SnarkjsGroth16ProofVerificationEngine(); }
  return cached_default_verification_engine;
}

export function get_default_groth16_generation_engine() {
  if (cached_default_generation_engine === null) { cached_default_generation_engine = new SnarkjsGroth16ProofGenerationEngineInThisProcess(); }
  return cached_default_generation_engine;
}

export function require_non_negative_integer_option(option_name, option_value, minimum_allowed) {
  // Options are the application's own configuration: a wrong type is a programming error and throws (it is not a reason to reject a presentation).
  if (!Number.isSafeInteger(option_value)) { throw new TypeError(`${option_name} must be an integer`); }
  if (option_value < minimum_allowed) { throw new RangeError(`${option_name} must be at least ${minimum_allowed}`); }
  return option_value;
}

function current_unix_seconds_or_the_given_value(now_unix_seconds) {
  return now_unix_seconds === undefined || now_unix_seconds === null ? Math.floor(Date.now() / 1000) : require_non_negative_integer_option("now_unix_seconds", now_unix_seconds, 0);
}

// ----------------------------------------------------------------------------------------------------------------------------------------------- prover

export async function create_list_membership_presentation(recipe_definition, {
  secret_scalar, published_list_text, signed_root_record, trusted_publisher_public_keys_hexadecimal, relying_party_origin, nickname_period, challenge,
  minimum_list_size, maximum_root_age_in_seconds, now_unix_seconds, groth16_proof_generation_engine }) {
  const has_scope = recipe_definition.public_signal_order.includes("scope");
  const has_nickname = recipe_definition.public_signal_order.includes("nickname");
  require_non_negative_integer_option("minimum_list_size", minimum_list_size, 1);
  require_non_negative_integer_option("maximum_root_age_in_seconds", maximum_root_age_in_seconds, 0);
  const now = current_unix_seconds_or_the_given_value(now_unix_seconds);

  let scope_text = null;
  let scope_field_element = null;
  if (has_scope) {
    try {
      scope_text = build_scope_string_from_origin_and_period_text(relying_party_origin, nickname_period);
      scope_field_element = convert_text_to_field_element_by_purpose("scope", scope_text);
    } catch (problem) {
      throw new PresentationCannotBeCreated("scope_inputs_invalid", "the relying party origin or the period text does not satisfy the scope rules");
    }
  }
  let challenge_field_element;
  try {
    challenge_field_element = decode_challenge_from_wire_text(challenge);
  } catch (problem) {
    throw new PresentationCannotBeCreated("challenge_invalid", "the challenge is not a canonical nonzero field element in wire form");
  }
  let trusted_root;
  try {
    trusted_root = trust_signed_list_root(signed_root_record, trusted_publisher_public_keys_hexadecimal);
  } catch (problem) {
    throw new PresentationCannotBeCreated("signed_root_not_trusted", "the signed root record is malformed or not signed by a publisher key that this agent trusts");
  }
  if (trusted_root.tree_depth !== recipe_definition.tree_depth) { throw new PresentationCannotBeCreated("root_depth_mismatch", "the signed root record is for a tree of a different depth than this recipe's circuit"); }
  if (now - trusted_root.issued_at > maximum_root_age_in_seconds) { throw new PresentationCannotBeCreated("signed_root_too_old", "the signed root is older than the maximum root age; fetch the publisher's newest root"); }
  let published_list;
  try {
    published_list = parse_published_list_text(published_list_text);
  } catch (problem) {
    if (problem instanceof PublishedListError) { throw new PresentationCannotBeCreated("published_list_malformed", problem.message); }
    throw problem;
  }
  if (published_list.list_name !== trusted_root.list_name || published_list.list_version !== trusted_root.list_version) {
    throw new PresentationCannotBeCreated("published_list_does_not_match_signed_root", "the list name or version differs from the signed root's");
  }
  if (published_list.number_of_live_entries !== trusted_root.entry_count) {
    throw new PresentationCannotBeCreated("published_list_does_not_match_signed_root", "the number of live entries differs from the signed root's entry count");
  }
  if (trusted_root.entry_count < minimum_list_size) { throw new PresentationCannotBeCreated("list_too_small", "the list has fewer entries than minimum_list_size: too few members to hide among"); }
  const tree = published_list.build_merkle_tree(recipe_definition.tree_depth);
  if (tree.root !== trusted_root.root) { throw new PresentationCannotBeCreated("published_list_does_not_match_signed_root", "the root computed from the list differs from the signed root"); }
  let entry;
  try {
    entry = compute_list_entry_from_public_key_point(derive_public_key_point_from_canonical_secret_scalar(secret_scalar));
  } catch (problem) {
    throw new PresentationCannotBeCreated("secret_not_canonical", "the secret is not an integer from 1 to l - 1");
  }
  const position = published_list.position_of_entry_or_none(entry);
  if (position === null) { throw new PresentationCannotBeCreated("entry_not_on_the_list", "this secret's entry is not on the list"); }
  const path = tree.authentication_path_for_leaf_index(position);

  const circuit_input = {
    challenge: challenge_field_element.toString(), secret: secret_scalar.toString(),
    sibling_hashes: path.sibling_hashes_from_leaf_level_upwards.map((value) => value.toString()),
    leaf_index_bits: path.leaf_index_bits_from_leaf_level_upwards.map((bit) => String(bit)) };
  const expected_public_values = { list_root: trusted_root.root, challenge: challenge_field_element };
  let nickname = null;
  if (has_scope) {
    circuit_input.scope = scope_field_element.toString();
    expected_public_values.scope = scope_field_element;
  }
  if (has_nickname) {
    nickname = compute_scoped_nickname(scope_field_element, secret_scalar);
    expected_public_values.nickname = nickname;
  }

  // `??`, not `||`: only a missing value (undefined or null) selects the default; a wrong value such as 0 or false fails loudly instead of being replaced by the default
  const engine = groth16_proof_generation_engine ?? get_default_groth16_generation_engine();
  const proof_and_public_signals = await engine.generate_groth16_proof_from_circuit_input(locate_proving_artifact_paths(recipe_definition), circuit_input);
  const expected_public_signal_texts = build_public_signal_decimal_texts_in_circuit_order(recipe_definition, expected_public_values);
  const given_public_signal_texts = proof_and_public_signals.public_signals_as_decimal_strings.map((text) => String(text));
  if (given_public_signal_texts.length !== expected_public_signal_texts.length || given_public_signal_texts.some((text, index) => text !== expected_public_signal_texts[index])) {
    // The circuit and this library disagree about the relation: a bug or mismatched parameters. Never hand out such a presentation.
    throw new PresentationCannotBeCreated("circuit_outputs_differ_from_the_relation", "the proof's public signals differ from the values computed by the library");
  }

  const presentation_members_by_name = {
    format: PRESENTATION_FORMAT_TEXT, recipe: recipe_definition.recipe_name, list: trusted_root.list_name, list_root: encode_field_element_as_wire_text(trusted_root.root),
    scope: scope_text, challenge: encode_field_element_as_wire_text(challenge_field_element), nickname: has_nickname ? encode_field_element_as_wire_text(nickname) : null,
    proof: encode_snarkjs_proof_object_as_presentation_proof_text(proof_and_public_signals.proof_in_snarkjs_json_form) };
  const presentation = {};
  for (const member_name of recipe_definition.presentation_member_names) { presentation[member_name] = presentation_members_by_name[member_name]; }
  return presentation;
}

// -------------------------------------------------------------------------------------------------------------------------------------------- verifier

export async function verify_list_membership_presentation_or_reject(recipe_definition, {
  presentation, relying_party_origin, nickname_period, expected_challenge, trusted_signed_list_roots, maximum_root_age_in_seconds, minimum_list_size,
  challenge_registry, now_unix_seconds, groth16_verification_engine }) {
  // Throws PresentationRejectedWithReasonCode (the first failing check of spec/error_codes.json "verification_order") or returns what the proof established.
  const has_scope = recipe_definition.public_signal_order.includes("scope");
  const has_nickname = recipe_definition.public_signal_order.includes("nickname");
  require_non_negative_integer_option("minimum_list_size", minimum_list_size, 1);
  require_non_negative_integer_option("maximum_root_age_in_seconds", maximum_root_age_in_seconds, 0);
  const now = current_unix_seconds_or_the_given_value(now_unix_seconds);

  reject_unless_presentation_is_an_object_of_this_recipe_with_exactly_its_members(presentation, recipe_definition);
  const presented_list_root = decode_wire_field_element_member_or_reject(presentation, "list_root");
  const presented_challenge = decode_wire_field_element_member_or_reject(presentation, "challenge");
  const presented_nickname = has_nickname ? decode_wire_field_element_member_or_reject(presentation, "nickname") : null;
  let expected_scope_text = null;
  let expected_scope_field_element = null;
  if (has_scope) { [expected_scope_text, expected_scope_field_element] = derive_expected_scope_text_and_field_element_or_reject(relying_party_origin, nickname_period); }
  const expected_challenge_field_element = decode_expected_challenge_or_reject(expected_challenge);
  if (has_scope && presentation.scope !== expected_scope_text) { throw new PresentationRejectedWithReasonCode("scope_mismatch"); }
  if (presented_challenge !== expected_challenge_field_element) { throw new PresentationRejectedWithReasonCode("challenge_mismatch"); }
  const trusted_root = select_newest_trusted_root_of_the_presented_list_or_reject(
    presentation.list, presented_list_root, trusted_signed_list_roots, maximum_root_age_in_seconds, minimum_list_size, recipe_definition.tree_depth, now);
  const proof = decode_proof_text_into_snarkjs_proof_object_or_reject(presentation.proof);
  const public_values = { list_root: trusted_root.root, challenge: expected_challenge_field_element };
  if (has_scope) { public_values.scope = expected_scope_field_element; }
  if (has_nickname) { public_values.nickname = presented_nickname; }
  await reject_unless_groth16_proof_verifies(
    groth16_verification_engine ?? get_default_groth16_verification_engine(), load_bundled_verification_key(recipe_definition), proof,
    build_public_signal_decimal_texts_in_circuit_order(recipe_definition, public_values));
  const registry = challenge_registry ?? DEFAULT_SINGLE_USE_CHALLENGE_REGISTRY_FOR_THIS_PROCESS;
  if (!(await registry.try_to_record_this_challenge_as_accepted_exactly_once(encode_field_element_as_wire_text(expected_challenge_field_element)))) {
    throw new PresentationRejectedWithReasonCode("challenge_already_used");
  }
  return { nickname_wire_text: has_nickname ? encode_field_element_as_wire_text(presented_nickname) : null };
}
