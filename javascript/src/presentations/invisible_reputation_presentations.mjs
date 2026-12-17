// The prover and verifier cores of recipe R8 "Invisible Reputation" (draft Section 5.8, Appendix A and B; contracts RC-22, RC-23; decisions F40 to F43).
// Mirror of the Python module of the same name (see there for the full explanation); the recipe module in recipes/r8-invisible-reputation-presentation/ is a thin wrapper around these
// two functions (it names the options and the result).
//
// WHAT IS PROVED. The agent proves, over the WHOLE marks list (the circuit recomputes the root of all its leaves, so no mark can be left out), that the marks which are its own (their ticket is
// H(scope_m, secret, challenge_m)) and come from an issuer on the verifier's list add up to LESS than the weight at which the verifier refuses; it also gives a fresh ticket for this visit.
// Nothing else leaves the agent: not the marks, not which of them are its own, not the total.
//
// PROVER (agent side). Rule 1: the scope is derived HERE from the origin the agent has authenticated and a period text; nothing accepts it from the party that asks for the proof.
// The agent works out its own total BEFORE proving; if the total is not below `refuse_at` it says so (`agent_marks_reach_the_refusal_weight`) instead of letting the circuit fail.
// VERIFIER (relying party side). The policy is the verifier's OWN: its list of trusted issuers, its `refuse_at`, its marks list, its origin and period, its own challenge, the signed list roots
// and the signed marks roots it trusts. The public signals that the proof is checked against are built from those values, never from the presentation; the presentation's `trusted_issuers` and
// `refuse_at` must merely agree with them. The order of the checks is spec/error_codes.json "verification_order".
import { derive_public_key_point_from_canonical_secret_scalar } from "../core/baby_jubjub_embedded_curve_arithmetic.mjs";
import { compute_interaction_ticket, compute_list_entry_from_public_key_point } from "../core/hash_uses_with_domain_separation_labels.mjs";
import {
  build_scope_string_from_origin_and_period_text, canonicalize_origin_text, convert_text_to_field_element_by_purpose, decode_challenge_from_wire_text, encode_field_element_as_wire_text }
  from "../core/protocol_conventions_and_encodings.mjs";
import { PublishedListError, parse_published_list_text } from "../core/published_list_files.mjs";
import {
  ALLOWED_CLOCK_SKEW_IN_SECONDS, PRESENTATION_FORMAT_TEXT, load_bundled_verification_key, locate_proving_artifact_paths } from "../core/recipe_definitions_and_circuit_parameter_files.mjs";
import {
  MARKS_LIST_NAME_PATTERN, MarkError, NUMBER_OF_TRUSTED_ISSUER_SLOTS_OF_THE_CIRCUIT, PADDING_MARK_NUMBERS, compute_root_of_the_marks_tree_of_marks, compute_the_largest_refuse_at_that_the_circuit_accepts,
  compute_total_weight_of_the_marks_that_count, convert_mark_to_the_numbers_the_circuit_reads, convert_trusted_issuer_origins_to_the_padded_issuer_numbers_of_the_circuit, parse_published_marks_list_text }
  from "../core/reputation_marks_and_published_marks_lists.mjs";
import { TrustedSignedMarksRoot, trust_signed_marks_root } from "../core/signed_marks_root_records.mjs";
import { trust_signed_list_root } from "../core/signed_root_records.mjs";
import { DEFAULT_SINGLE_USE_CHALLENGE_REGISTRY_FOR_THIS_PROCESS } from "../core/single_use_challenge_registry.mjs";
import {
  PresentationRejectedWithReasonCode, build_public_signal_decimal_texts_in_circuit_order, decode_expected_challenge_or_reject, decode_proof_text_into_snarkjs_proof_object_or_reject,
  decode_wire_field_element_member_or_reject, encode_snarkjs_proof_object_as_presentation_proof_text, reject_unless_groth16_proof_verifies,
  reject_unless_presentation_is_an_object_of_this_recipe_with_exactly_its_members, select_newest_trusted_root_of_the_presented_list_or_reject } from "./common_presentation_verification_steps.mjs";
import {
  PresentationCannotBeCreated, get_default_groth16_generation_engine, get_default_groth16_verification_engine, require_non_negative_integer_option } from "./list_membership_presentations.mjs";

function current_unix_seconds_or_the_given_value(now_unix_seconds) {
  return now_unix_seconds === undefined || now_unix_seconds === null ? Math.floor(Date.now() / 1000) : require_non_negative_integer_option("now_unix_seconds", now_unix_seconds, 0);
}

function require_whole_number_policy_option(option_name, value, smallest, largest) {
  if (typeof value !== "number" || !Number.isInteger(value)) { throw new TypeError(`${option_name} must be an integer`); }
  if (value < smallest || value > largest) { throw new RangeError(`${option_name} must be an integer from ${smallest} to ${largest}`); }
  return value;
}

function check_marks_list_name_or_throw(marks_list_name) {
  if (typeof marks_list_name !== "string") { throw new TypeError("marks_list must be a text"); }
  if (!MARKS_LIST_NAME_PATTERN.test(marks_list_name)) { throw new RangeError("marks_list does not match the list name pattern of the specification"); }
  return marks_list_name;
}

// ----------------------------------------------------------------------------------------------------------------------------------------------- prover

export async function create_invisible_reputation_presentation(recipe_definition, {
  secret_scalar, published_list_text, signed_root_record, trusted_publisher_public_keys_hexadecimal, published_marks_list_text, signed_marks_root_record, trusted_mark_publisher_public_keys_hexadecimal,
  relying_party_origin, period_text, challenge, trusted_issuers, refuse_at, minimum_list_size, maximum_root_age_in_seconds, now_unix_seconds, groth16_proof_generation_engine }) {
  require_non_negative_integer_option("minimum_list_size", minimum_list_size, 1);
  require_non_negative_integer_option("maximum_root_age_in_seconds", maximum_root_age_in_seconds, 0);
  const now = current_unix_seconds_or_the_given_value(now_unix_seconds);
  const marks_tree_depth = recipe_definition.marks_tree_depth;
  const largest_refuse_at = compute_the_largest_refuse_at_that_the_circuit_accepts(marks_tree_depth);
  let padded_issuer_numbers;
  try {
    padded_issuer_numbers = convert_trusted_issuer_origins_to_the_padded_issuer_numbers_of_the_circuit(trusted_issuers);
  } catch (problem) {
    if (problem instanceof RangeError || problem instanceof TypeError) { throw new PresentationCannotBeCreated("reputation_policy_invalid", `the list of trusted issuers is not usable: ${problem.message}`); }
    throw problem;
  }
  if (typeof refuse_at !== "number" || !Number.isInteger(refuse_at) || !(refuse_at >= 1 && refuse_at <= largest_refuse_at)) {
    throw new PresentationCannotBeCreated("reputation_policy_invalid", `refuse_at must be a whole number from 1 to ${largest_refuse_at} for this marks capacity`);
  }

  let scope_text;
  try {
    scope_text = build_scope_string_from_origin_and_period_text(canonicalize_origin_text(relying_party_origin), period_text);
  } catch (problem) {
    throw new PresentationCannotBeCreated("scope_inputs_invalid", "the relying party origin or the period text does not satisfy the scope rules");
  }
  const scope_field_element = convert_text_to_field_element_by_purpose("scope", scope_text);
  let challenge_field_element;
  try {
    challenge_field_element = decode_challenge_from_wire_text(challenge);
  } catch (problem) {
    throw new PresentationCannotBeCreated("challenge_invalid", "the challenge is not a canonical nonzero field element in wire form");
  }

  // the agent list: signed root, depth, age, file, size, tree, the agent's entry and path (the same checks as list_membership_presentations, rules 3 and 4)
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

  // the marks list: signed marks root, depth, age, file, root; the agent's own total
  let trusted_marks_root;
  try {
    trusted_marks_root = trust_signed_marks_root(signed_marks_root_record, trusted_mark_publisher_public_keys_hexadecimal);
  } catch (problem) {
    throw new PresentationCannotBeCreated("signed_marks_root_not_trusted", "the signed marks root record is malformed or not signed by a mark publisher key that this agent trusts");
  }
  if (trusted_marks_root.tree_depth !== marks_tree_depth) {
    throw new PresentationCannotBeCreated("marks_root_depth_mismatch", "the signed marks root is for a marks list of another capacity than this recipe's circuit");
  }
  if (now - trusted_marks_root.issued_at > maximum_root_age_in_seconds) {
    throw new PresentationCannotBeCreated("signed_marks_root_too_old", "the signed marks root is older than the maximum root age; fetch the mark publisher's newest root");
  }
  let published_marks_list;
  try {
    published_marks_list = parse_published_marks_list_text(published_marks_list_text);
  } catch (problem) {
    if (problem instanceof MarkError) { throw new PresentationCannotBeCreated("published_marks_list_malformed", problem.message); }
    throw problem;
  }
  if (published_marks_list.list_name !== trusted_marks_root.list_name || published_marks_list.list_version !== trusted_marks_root.list_version) {
    throw new PresentationCannotBeCreated("published_marks_list_does_not_match_signed_root", "the marks list name or version differs from the signed marks root's");
  }
  if (published_marks_list.marks.length !== trusted_marks_root.mark_count) {
    throw new PresentationCannotBeCreated("published_marks_list_does_not_match_signed_root", "the number of marks differs from the signed marks root's mark count");
  }
  let computed_marks_root;
  try {
    computed_marks_root = compute_root_of_the_marks_tree_of_marks(published_marks_list.marks, marks_tree_depth);
  } catch (problem) {
    if (problem instanceof MarkError) { throw new PresentationCannotBeCreated("published_marks_list_malformed", problem.message); }
    throw problem;
  }
  if (computed_marks_root !== trusted_marks_root.root) {
    throw new PresentationCannotBeCreated("published_marks_list_does_not_match_signed_root", "the root computed from the marks differs from the signed marks root");
  }
  const marks_numbers = published_marks_list.marks.map((mark) => convert_mark_to_the_numbers_the_circuit_reads(mark));
  const total_weight_that_counts = compute_total_weight_of_the_marks_that_count(marks_numbers, secret_scalar, padded_issuer_numbers);
  if (total_weight_that_counts >= BigInt(refuse_at)) {
    throw new PresentationCannotBeCreated(
      "agent_marks_reach_the_refusal_weight",
      `the marks of the trusted issuers that are this agent's add up to ${total_weight_that_counts}, which is not below refuse_at (${refuse_at}): no proof of this policy exists`);
  }

  const numbers_in_every_place_of_the_tree = [...marks_numbers, ...new Array(2 ** marks_tree_depth - marks_numbers.length).fill(PADDING_MARK_NUMBERS)];
  const ticket = compute_interaction_ticket(scope_field_element, secret_scalar, challenge_field_element);
  const circuit_input = {
    scope: scope_field_element.toString(), challenge: challenge_field_element.toString(), marks_root: trusted_marks_root.root.toString(),
    trusted_issuers: padded_issuer_numbers.map((number) => number.toString()), refuse_at: String(refuse_at), secret: secret_scalar.toString(),
    list_sibling_hashes: path.sibling_hashes_from_leaf_level_upwards.map((value) => value.toString()),
    list_leaf_index_bits: path.leaf_index_bits_from_leaf_level_upwards.map((bit) => String(bit)),
    mark_scope: numbers_in_every_place_of_the_tree.map((numbers) => numbers.scope_field_element.toString()),
    mark_challenge: numbers_in_every_place_of_the_tree.map((numbers) => numbers.challenge_field_element.toString()),
    mark_ticket: numbers_in_every_place_of_the_tree.map((numbers) => numbers.ticket_field_element.toString()),
    mark_issuer: numbers_in_every_place_of_the_tree.map((numbers) => numbers.issuer_field_element.toString()),
    mark_weight: numbers_in_every_place_of_the_tree.map((numbers) => numbers.weight.toString()) };
  const expected_public_values = {
    list_root: trusted_root.root, ticket, scope: scope_field_element, challenge: challenge_field_element, marks_root: trusted_marks_root.root, refuse_at: BigInt(refuse_at) };
  padded_issuer_numbers.forEach((issuer_number, slot_number) => { expected_public_values[`trusted_issuer_${slot_number}`] = issuer_number; });
  // `??`, not `||`: only a missing value (undefined or null) selects the default; a wrong value such as 0 or false fails loudly instead of being replaced by the default
  const engine = groth16_proof_generation_engine ?? get_default_groth16_generation_engine();
  const proof_and_public_signals = await engine.generate_groth16_proof_from_circuit_input(locate_proving_artifact_paths(recipe_definition), circuit_input);
  const expected_public_signal_texts = build_public_signal_decimal_texts_in_circuit_order(recipe_definition, expected_public_values);
  const given_public_signal_texts = proof_and_public_signals.public_signals_as_decimal_strings.map((text) => String(text));
  if (given_public_signal_texts.length !== expected_public_signal_texts.length || given_public_signal_texts.some((text, index) => text !== expected_public_signal_texts[index])) {
    throw new PresentationCannotBeCreated("circuit_outputs_differ_from_the_relation", "the proof's public signals differ from the values computed by the library");
  }

  const presentation_members_by_name = {
    format: PRESENTATION_FORMAT_TEXT, recipe: recipe_definition.recipe_name, list: trusted_root.list_name, list_root: encode_field_element_as_wire_text(trusted_root.root),
    marks_list: trusted_marks_root.list_name, marks_root: encode_field_element_as_wire_text(trusted_marks_root.root), trusted_issuers: [...trusted_issuers],
    refuse_at, scope: scope_text, challenge: encode_field_element_as_wire_text(challenge_field_element), ticket: encode_field_element_as_wire_text(ticket),
    proof: encode_snarkjs_proof_object_as_presentation_proof_text(proof_and_public_signals.proof_in_snarkjs_json_form) };
  const presentation = {};
  for (const member_name of recipe_definition.presentation_member_names) { presentation[member_name] = presentation_members_by_name[member_name]; }
  return presentation;
}

// -------------------------------------------------------------------------------------------------------------------------------------------- verifier

function compare_trusted_marks_roots_by_mark_count_then_list_version_then_publisher_key(left, right) {
  // The same order as the Python verifier's `min` key (mark_count, list_version, publisher key as lowercase hexadecimal text, which compares the same in both languages).
  if (left.mark_count !== right.mark_count) { return left.mark_count < right.mark_count ? -1 : 1; }
  if (left.list_version !== right.list_version) { return left.list_version < right.list_version ? -1 : 1; }
  if (left.publisher_public_key_hexadecimal !== right.publisher_public_key_hexadecimal) { return left.publisher_public_key_hexadecimal < right.publisher_public_key_hexadecimal ? -1 : 1; }
  return 0;
}

export function select_newest_trusted_marks_root_of_the_presented_marks_list_or_reject(
  presented_marks_list_name, presented_marks_root, trusted_signed_marks_roots, maximum_root_age_in_seconds, expected_marks_tree_depth, now_unix_seconds) {
  // The marks counterpart of select_newest_trusted_root_of_the_presented_list_or_reject: the same window (rule 4), no minimum size (an empty marks list is the normal case).
  if (!Array.isArray(trusted_signed_marks_roots) || !trusted_signed_marks_roots.every((item) => item instanceof TrustedSignedMarksRoot)) {
    throw new PresentationRejectedWithReasonCode("marks_roots_not_verified");
  }
  const matching_roots = trusted_signed_marks_roots.filter((item) => item.list_name === presented_marks_list_name && item.root === presented_marks_root);
  if (matching_roots.length === 0) { throw new PresentationRejectedWithReasonCode("marks_root_not_trusted"); }
  // as in F25: every matching record of the newest issue time is judged, so that the outcome never depends on the order in which the trusted set is held
  const newest_issued_at = matching_roots.reduce((newest, item) => { return item.issued_at > newest ? item.issued_at : newest; }, matching_roots[0].issued_at);
  const newest_matching_roots = matching_roots.filter((item) => item.issued_at === newest_issued_at);
  const newest_matching_root = newest_matching_roots.reduce((smallest, item) => {
    return compare_trusted_marks_roots_by_mark_count_then_list_version_then_publisher_key(item, smallest) < 0 ? item : smallest;
  });
  if (now_unix_seconds - newest_matching_root.issued_at > maximum_root_age_in_seconds) { throw new PresentationRejectedWithReasonCode("marks_root_too_old"); }
  if (newest_matching_root.issued_at - now_unix_seconds > ALLOWED_CLOCK_SKEW_IN_SECONDS) { throw new PresentationRejectedWithReasonCode("marks_root_issued_in_the_future"); }
  if (newest_matching_roots.some((item) => item.tree_depth !== expected_marks_tree_depth)) { throw new PresentationRejectedWithReasonCode("marks_root_depth_mismatch"); }
  return newest_matching_root;
}

export async function verify_invisible_reputation_presentation_or_reject(recipe_definition, {
  presentation, relying_party_origin, period_text, expected_challenge, trusted_issuers, refuse_at, marks_list_name, trusted_signed_list_roots, trusted_signed_marks_roots,
  maximum_root_age_in_seconds, minimum_list_size, challenge_registry, now_unix_seconds, groth16_verification_engine }) {
  // Throws PresentationRejectedWithReasonCode (the first failing check of spec/error_codes.json "verification_order") or returns what the relying party keeps of the visit.
  require_non_negative_integer_option("minimum_list_size", minimum_list_size, 1);
  require_non_negative_integer_option("maximum_root_age_in_seconds", maximum_root_age_in_seconds, 0);
  const now = current_unix_seconds_or_the_given_value(now_unix_seconds);
  const marks_tree_depth = recipe_definition.marks_tree_depth;
  // the policy is the verifier's own: a mistake in it is a mistake of the operator and throws (it is not something a presenter can cause)
  const padded_issuer_numbers = convert_trusted_issuer_origins_to_the_padded_issuer_numbers_of_the_circuit(trusted_issuers);
  require_whole_number_policy_option("refuse_at", refuse_at, 1, compute_the_largest_refuse_at_that_the_circuit_accepts(marks_tree_depth));
  check_marks_list_name_or_throw(marks_list_name);

  reject_unless_presentation_is_an_object_of_this_recipe_with_exactly_its_members(presentation, recipe_definition);
  const presented_marks_list_name = presentation.marks_list;
  const presented_trusted_issuers = presentation.trusted_issuers;
  const presented_refuse_at = presentation.refuse_at;
  if (!(typeof presented_marks_list_name === "string" && MARKS_LIST_NAME_PATTERN.test(presented_marks_list_name))) { throw new PresentationRejectedWithReasonCode("presentation_field_malformed"); }
  if (!(Array.isArray(presented_trusted_issuers) && presented_trusted_issuers.length <= NUMBER_OF_TRUSTED_ISSUER_SLOTS_OF_THE_CIRCUIT && presented_trusted_issuers.every((item) => typeof item === "string"))) {
    throw new PresentationRejectedWithReasonCode("presentation_field_malformed");
  }
  if (typeof presented_refuse_at !== "number" || !Number.isInteger(presented_refuse_at)) { throw new PresentationRejectedWithReasonCode("presentation_field_malformed"); }
  const presented_list_root = decode_wire_field_element_member_or_reject(presentation, "list_root");
  const presented_marks_root = decode_wire_field_element_member_or_reject(presentation, "marks_root");
  const presented_challenge = decode_wire_field_element_member_or_reject(presentation, "challenge");
  const presented_ticket = decode_wire_field_element_member_or_reject(presentation, "ticket");

  let canonical_origin;
  try {
    canonical_origin = canonicalize_origin_text(relying_party_origin);
  } catch (problem) {
    throw new PresentationRejectedWithReasonCode("relying_party_origin_invalid");
  }
  let expected_scope_text;
  try {
    expected_scope_text = build_scope_string_from_origin_and_period_text(canonical_origin, period_text);
  } catch (problem) {
    throw new PresentationRejectedWithReasonCode("reputation_period_invalid");
  }
  const expected_challenge_field_element = decode_expected_challenge_or_reject(expected_challenge);
  if (presentation.scope !== expected_scope_text) { throw new PresentationRejectedWithReasonCode("scope_mismatch"); }
  if (presented_challenge !== expected_challenge_field_element) { throw new PresentationRejectedWithReasonCode("challenge_mismatch"); }
  if (presented_trusted_issuers.length !== trusted_issuers.length || presented_trusted_issuers.some((item, index) => item !== trusted_issuers[index])) {
    throw new PresentationRejectedWithReasonCode("trusted_issuers_mismatch");
  }
  if (presented_refuse_at !== refuse_at) { throw new PresentationRejectedWithReasonCode("refuse_at_mismatch"); }
  if (presented_marks_list_name !== marks_list_name) { throw new PresentationRejectedWithReasonCode("marks_list_mismatch"); }
  const trusted_root = select_newest_trusted_root_of_the_presented_list_or_reject(
    presentation.list, presented_list_root, trusted_signed_list_roots, maximum_root_age_in_seconds, minimum_list_size, recipe_definition.tree_depth, now);
  const trusted_marks_root = select_newest_trusted_marks_root_of_the_presented_marks_list_or_reject(
    presented_marks_list_name, presented_marks_root, trusted_signed_marks_roots, maximum_root_age_in_seconds, marks_tree_depth, now);
  const proof = decode_proof_text_into_snarkjs_proof_object_or_reject(presentation.proof);
  const public_values = {
    list_root: trusted_root.root, ticket: presented_ticket, scope: convert_text_to_field_element_by_purpose("scope", expected_scope_text), challenge: expected_challenge_field_element,
    marks_root: trusted_marks_root.root, refuse_at: BigInt(refuse_at) };
  padded_issuer_numbers.forEach((issuer_number, slot_number) => { public_values[`trusted_issuer_${slot_number}`] = issuer_number; });
  await reject_unless_groth16_proof_verifies(
    groth16_verification_engine ?? get_default_groth16_verification_engine(), load_bundled_verification_key(recipe_definition), proof,
    build_public_signal_decimal_texts_in_circuit_order(recipe_definition, public_values));
  const challenges = challenge_registry ?? DEFAULT_SINGLE_USE_CHALLENGE_REGISTRY_FOR_THIS_PROCESS; // `??`: an empty custom registry is still the caller's
  if (!(await challenges.try_to_record_this_challenge_as_accepted_exactly_once(encode_field_element_as_wire_text(expected_challenge_field_element)))) {
    throw new PresentationRejectedWithReasonCode("challenge_already_used");
  }
  return Object.freeze({
    ticket_wire_text: encode_field_element_as_wire_text(presented_ticket), scope_text: expected_scope_text, challenge_wire_text: encode_field_element_as_wire_text(expected_challenge_field_element) });
}
