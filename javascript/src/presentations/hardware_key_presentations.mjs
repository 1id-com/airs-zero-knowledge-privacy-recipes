// Level B ("hardware key") for R1: the prover and verifier cores of the two recipes `scoped-nickname-with-p256-hardware-key-presentation` and
// `scoped-nickname-with-rsa-2048-hardware-key-presentation` (draft Section 3.1 and Appendix B, "The hardware key (Level B), for any recipe built on a secret"; EXPERIMENTAL).
// Mirror of the Python module of the same name; see its header for the full description.
//
// What is added to R1: the list entry is bound to a hardware key (leaf = H(hardware_entry, entry, H(pk))), and the proof also shows a signature BY THAT KEY on the verifier's challenge.
// The agent does not hold the private key: a SIGNER is passed in (an async or plain function from the 32-octet digest of the signed message to the device's signature octets).
//
// PROVER: the same rules as presentations/list_membership_presentations.mjs, and in this order: every cheap refusal first (so that the device is not asked for a PIN or a touch for a
// presentation that cannot be made), then the signer is called ONCE, then the signature is read and checked here, BEFORE any proof is started, against the enrolled key. The key that is
// passed must be the one the list entry was made from: no entry made from this secret and this key means `hardware_key_does_not_match_the_entry`.
// VERIFIER: the same order of checks as R1 (spec/error_codes.json "verification_order"); the six digest limbs are built from the verifier's OWN challenge.
//
// A P-256 proof needs a Node process with a large heap (start it with --max-old-space-size=12000 or more); the default engine below proves in the calling process.
import { derive_public_key_point_from_canonical_secret_scalar } from "../core/baby_jubjub_embedded_curve_arithmetic.mjs";
import {
  BITS_PER_P256_COORDINATE_LIMB, BITS_PER_RSA_LIMB, HardwareKeyRefused, NAME_OF_THE_P256_HARDWARE_KEY_TYPE, NAMES_OF_THE_HARDWARE_KEY_TYPES, NUMBER_OF_CHALLENGE_DIGEST_LIMBS, NUMBER_OF_P256_COORDINATE_LIMBS, NUMBER_OF_RSA_LIMBS, compute_the_hardware_bound_list_leaf, compute_the_hardware_key_hash_of_a_key,
  compute_the_level_b_challenge_digest_octets, compute_the_six_challenge_digest_limbs, read_an_ecdsa_p256_signature_from_octets_or_refuse, read_an_rsa_2048_signature_from_octets_or_refuse,
  split_integer_into_little_endian_limbs, verify_a_hardware_signature_over_the_challenge_digest } from "../core/hardware_key_arithmetic_for_level_b.mjs";
import { compute_list_entry_from_public_key_point, compute_scoped_nickname } from "../core/hash_uses_with_domain_separation_labels.mjs";
import {
  build_scope_string_from_origin_and_period_text, convert_text_to_field_element_by_purpose, decode_challenge_from_wire_text, encode_field_element_as_wire_text }
  from "../core/protocol_conventions_and_encodings.mjs";
import { PublishedListError, parse_published_list_text } from "../core/published_list_files.mjs";
import { PRESENTATION_FORMAT_TEXT, load_bundled_verification_key, locate_proving_artifact_paths } from "../core/recipe_definitions_and_circuit_parameter_files.mjs";
import { DEFAULT_SINGLE_USE_CHALLENGE_REGISTRY_FOR_THIS_PROCESS } from "../core/single_use_challenge_registry.mjs";
import { trust_signed_list_root } from "../core/signed_root_records.mjs";
import {
  PresentationRejectedWithReasonCode, build_public_signal_decimal_texts_in_circuit_order, decode_expected_challenge_or_reject, decode_proof_text_into_snarkjs_proof_object_or_reject,
  decode_wire_field_element_member_or_reject, derive_expected_scope_text_and_field_element_or_reject, encode_snarkjs_proof_object_as_presentation_proof_text,
  reject_unless_groth16_proof_verifies, reject_unless_presentation_is_an_object_of_this_recipe_with_exactly_its_members, select_newest_trusted_root_of_the_presented_list_or_reject }
  from "./common_presentation_verification_steps.mjs";
import {
  PresentationCannotBeCreated, get_default_groth16_generation_engine, get_default_groth16_verification_engine, require_non_negative_integer_option } from "./list_membership_presentations.mjs";

export function get_default_groth16_generation_engine_for_level_b() {
  // The same in-process engine as for the other recipes (the Python library uses a worker process with a larger heap for Level B). A P-256 proof needs about 5 GB: the host process
  // must be started with a large heap, for example `node --max-old-space-size=12000`.
  return get_default_groth16_generation_engine();
}

export const NAMES_OF_THE_CHALLENGE_DIGEST_LIMB_SIGNALS = Object.freeze(Array.from({ length: NUMBER_OF_CHALLENGE_DIGEST_LIMBS }, (unused, limb_position) => `challenge_digest_limb_${limb_position}`));

function current_unix_seconds_or_the_given_value(now_unix_seconds) {
  return now_unix_seconds === undefined || now_unix_seconds === null ? Math.floor(Date.now() / 1000) : require_non_negative_integer_option("now_unix_seconds", now_unix_seconds, 0);
}

export function read_the_hardware_key_type_name_of_a_level_b_recipe(recipe_definition) {
  if (!NAMES_OF_THE_HARDWARE_KEY_TYPES.includes(recipe_definition.level_b_hardware_key_type)) {
    throw new RangeError(`the recipe ${JSON.stringify(recipe_definition.recipe_name)} is not a Level B hardware key recipe`);
  }
  return recipe_definition.level_b_hardware_key_type;
}

function is_a_hardware_public_key_object_of_the_library(candidate) {
  // The library's key objects are frozen plain objects made by make_a_p256_hardware_public_key_or_refuse, make_an_rsa_2048_hardware_public_key_or_refuse or the JSON Web Key reader.
  if (candidate === null || typeof candidate !== "object" || !NAMES_OF_THE_HARDWARE_KEY_TYPES.includes(candidate.key_type_name)) { return false; }
  if (candidate.key_type_name === NAME_OF_THE_P256_HARDWARE_KEY_TYPE) { return typeof candidate.p256_public_point_x === "bigint" && typeof candidate.p256_public_point_y === "bigint"; }
  return typeof candidate.rsa_modulus === "bigint";
}

export function build_the_hardware_key_part_of_the_circuit_input(hardware_public_key, signature_octets) {
  // The private circuit input members that carry the key and the signature, in the shape of the circuit (see circuits/level_b). Throws HardwareKeyRefused for a malformed signature.
  if (hardware_public_key.key_type_name === NAME_OF_THE_P256_HARDWARE_KEY_TYPE) {
    const [signature_r, signature_s] = read_an_ecdsa_p256_signature_from_octets_or_refuse(signature_octets);
    const limb_texts = (value) => split_integer_into_little_endian_limbs(value, BITS_PER_P256_COORDINATE_LIMB, NUMBER_OF_P256_COORDINATE_LIMBS).map((limb) => limb.toString());
    return {
      hardware_public_key_limbs: [limb_texts(hardware_public_key.p256_public_point_x), limb_texts(hardware_public_key.p256_public_point_y)],
      signature_r_limbs: limb_texts(signature_r), signature_s_limbs: limb_texts(signature_s) };
  }
  const signature_integer = read_an_rsa_2048_signature_from_octets_or_refuse(signature_octets);
  const limb_texts = (value) => split_integer_into_little_endian_limbs(value, BITS_PER_RSA_LIMB, NUMBER_OF_RSA_LIMBS).map((limb) => limb.toString());
  return { hardware_public_key_modulus_limbs: limb_texts(hardware_public_key.rsa_modulus), signature_limbs: limb_texts(signature_integer) };
}

// ----------------------------------------------------------------------------------------------------------------------------------------------- prover

export async function create_hardware_key_presentation(recipe_definition, {
  secret_scalar, hardware_public_key, hardware_signer, published_list_text, signed_root_record, trusted_publisher_public_keys_hexadecimal, relying_party_origin, nickname_period, challenge,
  minimum_list_size, maximum_root_age_in_seconds, now_unix_seconds, groth16_proof_generation_engine }) {
  const key_type_name = read_the_hardware_key_type_name_of_a_level_b_recipe(recipe_definition);
  require_non_negative_integer_option("minimum_list_size", minimum_list_size, 1);
  require_non_negative_integer_option("maximum_root_age_in_seconds", maximum_root_age_in_seconds, 0);
  const now = current_unix_seconds_or_the_given_value(now_unix_seconds);
  if (typeof hardware_signer !== "function") { throw new TypeError("hardware_signer must be a function from the 32-octet digest to the signature octets"); }
  if (!is_a_hardware_public_key_object_of_the_library(hardware_public_key)) {
    throw new PresentationCannotBeCreated("hardware_key_malformed", "the hardware public key is not a key object of this library (read it from a JSON Web Key with read_a_hardware_public_key_from_a_json_web_key_or_refuse)");
  }
  if (hardware_public_key.key_type_name !== key_type_name) { throw new PresentationCannotBeCreated("hardware_key_wrong_type", "the hardware key is not of the key type of this recipe"); }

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
  const hardware_bound_leaf = compute_the_hardware_bound_list_leaf(entry, compute_the_hardware_key_hash_of_a_key(hardware_public_key));
  const position = published_list.position_of_entry_or_none(hardware_bound_leaf);
  if (position === null) { throw new PresentationCannotBeCreated("hardware_key_does_not_match_the_entry", "the list has no entry made from this secret and this hardware key"); }
  const path = tree.authentication_path_for_leaf_index(position);

  // Every refusal that needs no device is behind us: now (and only now) the device is asked, once.
  const challenge_digest_octets = compute_the_level_b_challenge_digest_octets(challenge_field_element);
  let signature_octets;
  try {
    signature_octets = await hardware_signer(challenge_digest_octets);
  } catch (problem) {
    // the signer is the application's or the device's code; its message could name a PIN prompt or a path, so only the class name is kept
    throw new PresentationCannotBeCreated("hardware_signer_failed", `the hardware signer raised ${problem instanceof Error ? problem.name : typeof problem}`);
  }
  // First the signature is READ (a form that this key type cannot have is hardware_signature_malformed), then it is VERIFIED here, before any proof is started.
  let hardware_key_part_of_the_circuit_input;
  try {
    hardware_key_part_of_the_circuit_input = build_the_hardware_key_part_of_the_circuit_input(hardware_public_key, signature_octets);
  } catch (problem) {
    if (problem instanceof HardwareKeyRefused) { throw new PresentationCannotBeCreated("hardware_signature_malformed", "the signature that the hardware signer returned is not in the form of this key type"); }
    throw problem;
  }
  if (!verify_a_hardware_signature_over_the_challenge_digest(hardware_public_key, challenge_digest_octets, signature_octets)) {
    throw new PresentationCannotBeCreated("hardware_signature_does_not_verify", "the signature that the hardware signer returned is not a valid signature by the enrolled key on this challenge");
  }

  const digest_limbs = compute_the_six_challenge_digest_limbs(challenge_field_element);
  const circuit_input = {
    scope: scope_field_element.toString(), challenge_digest_limbs: digest_limbs.map((limb) => limb.toString()), secret: secret_scalar.toString(),
    sibling_hashes: path.sibling_hashes_from_leaf_level_upwards.map((value) => value.toString()),
    leaf_index_bits: path.leaf_index_bits_from_leaf_level_upwards.map((bit) => String(bit)),
    ...hardware_key_part_of_the_circuit_input };
  const nickname = compute_scoped_nickname(scope_field_element, secret_scalar);
  const expected_public_values = { list_root: trusted_root.root, nickname, scope: scope_field_element };
  digest_limbs.forEach((limb, limb_position) => { expected_public_values[NAMES_OF_THE_CHALLENGE_DIGEST_LIMB_SIGNALS[limb_position]] = limb; });

  // `??`, not `||`: only a missing value (undefined or null) selects the default; a wrong value such as 0 or false fails loudly instead of being replaced by the default
  const engine = groth16_proof_generation_engine ?? get_default_groth16_generation_engine_for_level_b();
  const proof_and_public_signals = await engine.generate_groth16_proof_from_circuit_input(locate_proving_artifact_paths(recipe_definition), circuit_input);
  const expected_public_signal_texts = build_public_signal_decimal_texts_in_circuit_order(recipe_definition, expected_public_values);
  const given_public_signal_texts = proof_and_public_signals.public_signals_as_decimal_strings.map((text) => String(text));
  if (given_public_signal_texts.length !== expected_public_signal_texts.length || given_public_signal_texts.some((text, index) => text !== expected_public_signal_texts[index])) {
    // The circuit and this library disagree about the relation: a bug or mismatched parameters. Never hand out such a presentation.
    throw new PresentationCannotBeCreated("circuit_outputs_differ_from_the_relation", "the proof's public signals differ from the values computed by the library");
  }

  const presentation_members_by_name = {
    format: PRESENTATION_FORMAT_TEXT, recipe: recipe_definition.recipe_name, list: trusted_root.list_name, list_root: encode_field_element_as_wire_text(trusted_root.root),
    scope: scope_text, challenge: encode_field_element_as_wire_text(challenge_field_element), nickname: encode_field_element_as_wire_text(nickname),
    proof: encode_snarkjs_proof_object_as_presentation_proof_text(proof_and_public_signals.proof_in_snarkjs_json_form) };
  const presentation = {};
  for (const member_name of recipe_definition.presentation_member_names) { presentation[member_name] = presentation_members_by_name[member_name]; }
  return presentation;
}

// -------------------------------------------------------------------------------------------------------------------------------------------- verifier

export async function verify_hardware_key_presentation_or_reject(recipe_definition, {
  presentation, relying_party_origin, nickname_period, expected_challenge, trusted_signed_list_roots, maximum_root_age_in_seconds, minimum_list_size,
  challenge_registry, now_unix_seconds, groth16_verification_engine }) {
  // Throws PresentationRejectedWithReasonCode (the first failing check of spec/error_codes.json "verification_order") or returns what the proof established.
  read_the_hardware_key_type_name_of_a_level_b_recipe(recipe_definition);
  require_non_negative_integer_option("minimum_list_size", minimum_list_size, 1);
  require_non_negative_integer_option("maximum_root_age_in_seconds", maximum_root_age_in_seconds, 0);
  const now = current_unix_seconds_or_the_given_value(now_unix_seconds);

  reject_unless_presentation_is_an_object_of_this_recipe_with_exactly_its_members(presentation, recipe_definition);
  const presented_list_root = decode_wire_field_element_member_or_reject(presentation, "list_root");
  const presented_challenge = decode_wire_field_element_member_or_reject(presentation, "challenge");
  const presented_nickname = decode_wire_field_element_member_or_reject(presentation, "nickname");
  const [expected_scope_text, expected_scope_field_element] = derive_expected_scope_text_and_field_element_or_reject(relying_party_origin, nickname_period);
  const expected_challenge_field_element = decode_expected_challenge_or_reject(expected_challenge);
  if (presentation.scope !== expected_scope_text) { throw new PresentationRejectedWithReasonCode("scope_mismatch"); }
  if (presented_challenge !== expected_challenge_field_element) { throw new PresentationRejectedWithReasonCode("challenge_mismatch"); }
  const trusted_root = select_newest_trusted_root_of_the_presented_list_or_reject(
    presentation.list, presented_list_root, trusted_signed_list_roots, maximum_root_age_in_seconds, minimum_list_size, recipe_definition.tree_depth, now);
  const proof = decode_proof_text_into_snarkjs_proof_object_or_reject(presentation.proof);
  const public_values = { list_root: trusted_root.root, nickname: presented_nickname, scope: expected_scope_field_element };
  // The digest limbs come from the verifier's OWN challenge: a proof for the digest of any other challenge fails the check below (proof_invalid).
  compute_the_six_challenge_digest_limbs(expected_challenge_field_element).forEach((limb, limb_position) => { public_values[NAMES_OF_THE_CHALLENGE_DIGEST_LIMB_SIGNALS[limb_position]] = limb; });
  await reject_unless_groth16_proof_verifies(
    groth16_verification_engine ?? get_default_groth16_verification_engine(), load_bundled_verification_key(recipe_definition), proof,
    build_public_signal_decimal_texts_in_circuit_order(recipe_definition, public_values));
  const registry = challenge_registry ?? DEFAULT_SINGLE_USE_CHALLENGE_REGISTRY_FOR_THIS_PROCESS;
  if (!(await registry.try_to_record_this_challenge_as_accepted_exactly_once(encode_field_element_as_wire_text(expected_challenge_field_element)))) {
    throw new PresentationRejectedWithReasonCode("challenge_already_used");
  }
  return { nickname_wire_text: encode_field_element_as_wire_text(presented_nickname) };
}
