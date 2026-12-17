// The prover and verifier core of R5 "Break-Glass Seal" (EXPERIMENTAL; draft Section 5.5 and Appendix B): the agent proves, as in R1, that it is on a published list under a nickname that only
// this service can compute, and adds a box in which its canonical identifier is sealed for the Disclosure Agent that the verifier's own policy names. Nobody else, the verifier included, learns
// the identifier from a presentation; the box is opened only by the Disclosure Agent, on a request that its own rules allow and that it logs.
// Mirror of the Python module of the same name (see there for the full explanation); the recipe module in recipes/r5-sealed-identifier-for-disclosure-agent/ is a thin wrapper around these
// two functions (it names the options and the result).
//
// PROVER (agent side). The rules of list_membership_presentations.mjs hold (the scope is derived here, a small list is refused, only a trusted fresh signed root is used), and: the Disclosure
// Agent key is the one the agent is GIVEN as the relying party's policy (the verifier compares it with its own); a key the circuit cannot judge (a point outside the prime-order subgroup) is
// refused here, before the proof; the ephemeral secret r is drawn here from the operating system's randomness for every presentation (never reused).
// VERIFIER (relying party side): the order of the checks is spec/error_codes.json "verification_order" (after challenge_mismatch comes disclosure_agent_key_mismatch); the public signals are
// built from the verifier's OWN values: its scope, its challenge, its root, and its Disclosure Agent key. The box and the nickname are outputs of the proof and come from the presentation.
import { generate_fresh_canonical_secret_scalar } from "../agent/per_list_secret_vault.mjs";
import { derive_public_key_point_from_canonical_secret_scalar } from "../core/baby_jubjub_embedded_curve_arithmetic.mjs";
import {
  compute_list_entry_from_public_key_point, compute_scoped_nickname, compute_sealed_list_entry_from_enrollment_commitment_and_identifier_number } from "../core/hash_uses_with_domain_separation_labels.mjs";
import {
  build_scope_string_from_origin_and_period_text, convert_text_to_field_element_by_purpose, decode_challenge_from_wire_text, decode_field_element_from_wire_text,
  encode_field_element_as_wire_text } from "../core/protocol_conventions_and_encodings.mjs";
import { PublishedListError, parse_published_list_text } from "../core/published_list_files.mjs";
import { PRESENTATION_FORMAT_TEXT, load_bundled_verification_key, locate_proving_artifact_paths } from "../core/recipe_definitions_and_circuit_parameter_files.mjs";
import {
  compute_the_box_that_seals_an_identifier_number_to_the_disclosure_agent_key, convert_box_to_wire_texts, convert_canonical_identifier_text_to_identifier_number,
  raise_unless_disclosure_agent_public_key_is_acceptable_for_sealing } from "../core/sealed_identifiers_and_boxes_for_the_disclosure_agent.mjs";
import { trust_signed_list_root } from "../core/signed_root_records.mjs";
import { DEFAULT_SINGLE_USE_CHALLENGE_REGISTRY_FOR_THIS_PROCESS } from "../core/single_use_challenge_registry.mjs";
import {
  PresentationRejectedWithReasonCode, build_public_signal_decimal_texts_in_circuit_order, decode_expected_challenge_or_reject, decode_proof_text_into_snarkjs_proof_object_or_reject,
  decode_wire_field_element_member_or_reject, derive_expected_scope_text_and_field_element_or_reject, encode_snarkjs_proof_object_as_presentation_proof_text,
  reject_unless_groth16_proof_verifies, reject_unless_presentation_is_an_object_of_this_recipe_with_exactly_its_members, select_newest_trusted_root_of_the_presented_list_or_reject }
  from "./common_presentation_verification_steps.mjs";
import {
  PresentationCannotBeCreated, get_default_groth16_generation_engine, get_default_groth16_verification_engine, require_non_negative_integer_option } from "./list_membership_presentations.mjs";

function current_unix_seconds_or_the_given_value(now_unix_seconds) {
  return now_unix_seconds === undefined || now_unix_seconds === null ? Math.floor(Date.now() / 1000) : require_non_negative_integer_option("now_unix_seconds", now_unix_seconds, 0);
}

// ----------------------------------------------------------------------------------------------------------------------------------------------- prover

export async function create_sealed_identifier_presentation(recipe_definition, {
  secret_scalar, canonical_identifier_text, published_list_text, signed_root_record, trusted_publisher_public_keys_hexadecimal, relying_party_origin, nickname_period, challenge,
  disclosure_agent_public_key, minimum_list_size, maximum_root_age_in_seconds, now_unix_seconds, groth16_proof_generation_engine, ephemeral_secret_scalar_for_tests_only }) {
  require_non_negative_integer_option("minimum_list_size", minimum_list_size, 1);
  require_non_negative_integer_option("maximum_root_age_in_seconds", maximum_root_age_in_seconds, 0);
  const now = current_unix_seconds_or_the_given_value(now_unix_seconds);

  let scope_text;
  let scope_field_element;
  try {
    scope_text = build_scope_string_from_origin_and_period_text(relying_party_origin, nickname_period);
    scope_field_element = convert_text_to_field_element_by_purpose("scope", scope_text);
  } catch (problem) {
    throw new PresentationCannotBeCreated("scope_inputs_invalid", "the relying party origin or the period text does not satisfy the scope rules");
  }
  let challenge_field_element;
  try {
    challenge_field_element = decode_challenge_from_wire_text(challenge);
  } catch (problem) {
    throw new PresentationCannotBeCreated("challenge_invalid", "the challenge is not a canonical nonzero field element in wire form");
  }
  try {
    raise_unless_disclosure_agent_public_key_is_acceptable_for_sealing(disclosure_agent_public_key);
  } catch (problem) {
    throw new PresentationCannotBeCreated("disclosure_agent_key_not_acceptable", "the Disclosure Agent key is not a point of the prime-order subgroup of the curve (or has x = 0): nothing can be sealed to it");
  }
  let identifier_number;
  try {
    identifier_number = convert_canonical_identifier_text_to_identifier_number(canonical_identifier_text);
  } catch (problem) {
    throw new PresentationCannotBeCreated("identifier_not_canonical", "the identifier is not a canonical AIRS identifier (a handle cannot be sealed)");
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
  let enrollment_commitment;
  try {
    enrollment_commitment = compute_list_entry_from_public_key_point(derive_public_key_point_from_canonical_secret_scalar(secret_scalar));
  } catch (problem) {
    throw new PresentationCannotBeCreated("secret_not_canonical", "the secret is not an integer from 1 to l - 1");
  }
  const sealed_entry = compute_sealed_list_entry_from_enrollment_commitment_and_identifier_number(enrollment_commitment, identifier_number);
  const position = published_list.position_of_entry_or_none(sealed_entry);
  if (position === null) { throw new PresentationCannotBeCreated("entry_not_on_the_list", "this secret's sealed entry (for this identifier) is not on the list"); }
  const path = tree.authentication_path_for_leaf_index(position);

  // 1 <= r <= l - 1, fresh for every presentation; a given value is for tests only (a fixed r makes the box repeatable and so comparable between the two languages)
  const ephemeral_secret_scalar = ephemeral_secret_scalar_for_tests_only === undefined || ephemeral_secret_scalar_for_tests_only === null
    ? generate_fresh_canonical_secret_scalar() : ephemeral_secret_scalar_for_tests_only;
  let box;
  try {
    box = compute_the_box_that_seals_an_identifier_number_to_the_disclosure_agent_key(identifier_number, disclosure_agent_public_key, ephemeral_secret_scalar);
  } catch (problem) {
    throw new PresentationCannotBeCreated("ephemeral_secret_not_canonical", "the ephemeral secret is not an integer from 1 to l - 1");
  }
  const nickname = compute_scoped_nickname(scope_field_element, secret_scalar);

  const circuit_input = {
    scope: scope_field_element.toString(), challenge: challenge_field_element.toString(),
    disclosure_agent_public_key_x: disclosure_agent_public_key[0].toString(), disclosure_agent_public_key_y: disclosure_agent_public_key[1].toString(),
    secret: secret_scalar.toString(), identifier_as_field_element: identifier_number.toString(), ephemeral_secret: ephemeral_secret_scalar.toString(),
    sibling_hashes: path.sibling_hashes_from_leaf_level_upwards.map((value) => value.toString()),
    leaf_index_bits: path.leaf_index_bits_from_leaf_level_upwards.map((bit) => String(bit)) };
  const expected_public_values = {
    list_root: trusted_root.root, nickname, box_ephemeral_public_key_x: box.ephemeral_public_key[0], box_ephemeral_public_key_y: box.ephemeral_public_key[1],
    box_masked_identifier: box.masked_identifier_number, scope: scope_field_element, challenge: challenge_field_element,
    disclosure_agent_public_key_x: disclosure_agent_public_key[0], disclosure_agent_public_key_y: disclosure_agent_public_key[1] };

  // `??`, not `||`: only a missing value (undefined or null) selects the default; a wrong value such as 0 or false fails loudly instead of being replaced by the default
  const engine = groth16_proof_generation_engine ?? get_default_groth16_generation_engine();
  const proof_and_public_signals = await engine.generate_groth16_proof_from_circuit_input(locate_proving_artifact_paths(recipe_definition), circuit_input);
  const expected_public_signal_texts = build_public_signal_decimal_texts_in_circuit_order(recipe_definition, expected_public_values);
  const given_public_signal_texts = proof_and_public_signals.public_signals_as_decimal_strings.map((text) => String(text));
  if (given_public_signal_texts.length !== expected_public_signal_texts.length || given_public_signal_texts.some((text, index) => text !== expected_public_signal_texts[index])) {
    // The circuit and this library disagree about the relation (the box, the nickname or the root): a bug or mismatched parameters. Never hand out such a presentation.
    throw new PresentationCannotBeCreated("circuit_outputs_differ_from_the_relation", "the proof's public signals differ from the values computed by the library");
  }

  const presentation_members_by_name = {
    format: PRESENTATION_FORMAT_TEXT, recipe: recipe_definition.recipe_name, list: trusted_root.list_name, list_root: encode_field_element_as_wire_text(trusted_root.root),
    scope: scope_text, challenge: encode_field_element_as_wire_text(challenge_field_element), nickname: encode_field_element_as_wire_text(nickname),
    disclosure_agent_public_key: [encode_field_element_as_wire_text(disclosure_agent_public_key[0]), encode_field_element_as_wire_text(disclosure_agent_public_key[1])],
    box: convert_box_to_wire_texts(box),
    proof: encode_snarkjs_proof_object_as_presentation_proof_text(proof_and_public_signals.proof_in_snarkjs_json_form) };
  const presentation = {};
  for (const member_name of recipe_definition.presentation_member_names) { presentation[member_name] = presentation_members_by_name[member_name]; }
  return presentation;
}

// -------------------------------------------------------------------------------------------------------------------------------------------- verifier

export function decode_wire_field_element_array_member_or_reject(presentation, member_name, expected_number_of_elements) {
  const member_value = presentation[member_name];
  if (!(Array.isArray(member_value) && member_value.length === expected_number_of_elements)) { throw new PresentationRejectedWithReasonCode("presentation_field_malformed"); }
  try {
    return member_value.map((element) => decode_field_element_from_wire_text(element, member_name));
  } catch (problem) {
    throw new PresentationRejectedWithReasonCode("presentation_field_malformed");
  }
}

export async function verify_sealed_identifier_presentation_or_reject(recipe_definition, {
  presentation, relying_party_origin, nickname_period, expected_challenge, disclosure_agent_public_key_of_this_verifiers_policy, trusted_signed_list_roots, maximum_root_age_in_seconds,
  minimum_list_size, challenge_registry, now_unix_seconds, groth16_verification_engine }) {
  // Throws PresentationRejectedWithReasonCode (the first failing check of spec/error_codes.json "verification_order") or returns what the proof established. A policy key that is not
  // acceptable (raise_unless_disclosure_agent_public_key_is_acceptable_for_sealing) is the verifier's own configuration error and throws a RangeError, never a rejection.
  require_non_negative_integer_option("minimum_list_size", minimum_list_size, 1);
  require_non_negative_integer_option("maximum_root_age_in_seconds", maximum_root_age_in_seconds, 0);
  const now = current_unix_seconds_or_the_given_value(now_unix_seconds);
  if (!Array.isArray(disclosure_agent_public_key_of_this_verifiers_policy)) { throw new TypeError("disclosure_agent_public_key_of_this_verifiers_policy must be an array [x, y] of bigints"); }
  const policy_key = disclosure_agent_public_key_of_this_verifiers_policy;
  raise_unless_disclosure_agent_public_key_is_acceptable_for_sealing(policy_key);

  reject_unless_presentation_is_an_object_of_this_recipe_with_exactly_its_members(presentation, recipe_definition);
  const presented_list_root = decode_wire_field_element_member_or_reject(presentation, "list_root");
  const presented_challenge = decode_wire_field_element_member_or_reject(presentation, "challenge");
  const presented_nickname = decode_wire_field_element_member_or_reject(presentation, "nickname");
  const presented_disclosure_agent_public_key = decode_wire_field_element_array_member_or_reject(presentation, "disclosure_agent_public_key", 2);
  const presented_box = decode_wire_field_element_array_member_or_reject(presentation, "box", 3);

  const [expected_scope_text, expected_scope_field_element] = derive_expected_scope_text_and_field_element_or_reject(relying_party_origin, nickname_period);
  const expected_challenge_field_element = decode_expected_challenge_or_reject(expected_challenge);
  if (presentation.scope !== expected_scope_text) { throw new PresentationRejectedWithReasonCode("scope_mismatch"); }
  if (presented_challenge !== expected_challenge_field_element) { throw new PresentationRejectedWithReasonCode("challenge_mismatch"); }
  if (presented_disclosure_agent_public_key[0] !== policy_key[0] || presented_disclosure_agent_public_key[1] !== policy_key[1]) { throw new PresentationRejectedWithReasonCode("disclosure_agent_key_mismatch"); }
  const trusted_root = select_newest_trusted_root_of_the_presented_list_or_reject(
    presentation.list, presented_list_root, trusted_signed_list_roots, maximum_root_age_in_seconds, minimum_list_size, recipe_definition.tree_depth, now);
  const proof = decode_proof_text_into_snarkjs_proof_object_or_reject(presentation.proof);
  const public_values = {
    list_root: trusted_root.root, nickname: presented_nickname, box_ephemeral_public_key_x: presented_box[0], box_ephemeral_public_key_y: presented_box[1],
    box_masked_identifier: presented_box[2], scope: expected_scope_field_element, challenge: expected_challenge_field_element,
    disclosure_agent_public_key_x: policy_key[0], disclosure_agent_public_key_y: policy_key[1] };
  await reject_unless_groth16_proof_verifies(
    groth16_verification_engine ?? get_default_groth16_verification_engine(), load_bundled_verification_key(recipe_definition), proof,
    build_public_signal_decimal_texts_in_circuit_order(recipe_definition, public_values));
  const registry = challenge_registry ?? DEFAULT_SINGLE_USE_CHALLENGE_REGISTRY_FOR_THIS_PROCESS; // `??`: an empty custom registry is still the caller's
  if (!(await registry.try_to_record_this_challenge_as_accepted_exactly_once(encode_field_element_as_wire_text(expected_challenge_field_element)))) {
    throw new PresentationRejectedWithReasonCode("challenge_already_used");
  }
  // The box is re-encoded from the decoded numbers (the same canonical texts that the proof was verified against), never passed through as received.
  return {
    nickname_wire_text: encode_field_element_as_wire_text(presented_nickname),
    box_wire_texts: [encode_field_element_as_wire_text(presented_box[0]), encode_field_element_as_wire_text(presented_box[1]), encode_field_element_as_wire_text(presented_box[2])] };
}
