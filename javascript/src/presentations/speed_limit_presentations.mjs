// The prover and verifier cores of recipe R4 "Speed Limit" (draft Section 5.4, Appendix B; contract RC-13 and RC-25): numbered tickets with a self-revealing tripwire.
// Mirror of the Python module of the same name (see there for the full explanation); the recipe module in recipes/r4-speed-limit-numbered-tickets/ is a thin wrapper around these
// two functions (it names the options and the result).
//
// PROVER (agent side). Rule 1: the scope and the epoch are derived HERE from the origin the agent has authenticated and a period text; nothing in this module accepts them from the party
// that asks for the proof. The line point x is worked out HERE from the relying party's challenge and the request text, exactly as the verifier works it out. The ticket place is RESERVED
// in the agent's ticket book BEFORE the proof is made (RC-25): a place that was used for one x is never used for another x, because two points of one ticket reveal the agent's key.
// An attempt that fails after the reservation has used its place up.
// VERIFIER (relying party side): the order of the checks is spec/error_codes.json "verification_order"; the public signals are built from the verifier's OWN values (its origin and period,
// its own challenge and request, its own limit and the root of its own trusted set). A presentation is accepted only when the proof is valid, the agent is not one whose key was recovered,
// the challenge is unused and the ticket was not used before (the last two are recorded in the same step as the decision).
//
// Like the Python module, this file keeps its own copy of the root-and-list checks of `create_list_membership_presentation`: R4 needs a different order of work (the ticket place must be
// reserved after the path is found and before the proof is made).
import {
  TicketBookIsUsedUp, TicketPlaceWasNeverReservedInThisBook, TicketPlaceWasReservedForAnotherLinePoint } from "../agent/speed_limit_ticket_books_that_reserve_each_place_before_proving.mjs";
import { derive_public_key_point_from_canonical_secret_scalar } from "../core/baby_jubjub_embedded_curve_arithmetic.mjs";
import { compute_list_entry_from_public_key_point, compute_speed_limit_list_entry_from_enrollment_commitment_and_limit } from "../core/hash_uses_with_domain_separation_labels.mjs";
import {
  build_scope_string_from_origin_and_period_text, canonicalize_origin_text, convert_text_to_field_element_by_purpose, decode_challenge_from_wire_text, encode_field_element_as_wire_text }
  from "../core/protocol_conventions_and_encodings.mjs";
import { PublishedListError, parse_published_list_text } from "../core/published_list_files.mjs";
import { PRESENTATION_FORMAT_TEXT, load_bundled_verification_key, locate_proving_artifact_paths } from "../core/recipe_definitions_and_circuit_parameter_files.mjs";
import { trust_signed_list_root } from "../core/signed_root_records.mjs";
import { DEFAULT_SINGLE_USE_CHALLENGE_REGISTRY_FOR_THIS_PROCESS } from "../core/single_use_challenge_registry.mjs";
import { DEFAULT_SEEN_TICKET_REGISTRY_FOR_THIS_PROCESS, OUTCOME_FIRST_USE_OF_THIS_TICKET_WAS_RECORDED } from "../core/speed_limit_seen_ticket_registries_of_the_relying_party.mjs";
import {
  SpeedLimitLinePointIsZero, compute_speed_limit_ticket_and_line_value_of_one_use, compute_the_book_identity_of_an_agent_for_one_epoch,
  derive_speed_limit_epoch_from_origin_and_period_text, derive_speed_limit_line_point_from_challenge_and_request_text, raise_unless_valid_speed_limit,
  raise_unless_valid_ticket_place } from "../core/speed_limit_tickets_and_the_tripwire.mjs";
import {
  PresentationRejectedWithReasonCode, build_public_signal_decimal_texts_in_circuit_order, decode_expected_challenge_or_reject, decode_proof_text_into_snarkjs_proof_object_or_reject,
  decode_wire_field_element_member_or_reject, encode_snarkjs_proof_object_as_presentation_proof_text, reject_unless_groth16_proof_verifies,
  reject_unless_presentation_is_an_object_of_this_recipe_with_exactly_its_members, select_newest_trusted_root_of_the_presented_list_or_reject } from "./common_presentation_verification_steps.mjs";
import {
  PresentationCannotBeCreated, get_default_groth16_generation_engine, get_default_groth16_verification_engine, require_non_negative_integer_option } from "./list_membership_presentations.mjs";

export class SpeedLimitPresentationRejected extends PresentationRejectedWithReasonCode {
  // A rejection of a speed-limit presentation. `recovered_agent_key` is set (a bigint) only for `speed_limit_ticket_already_used` when this very presentation was the second point of
  // one ticket and so recovered the key of the agent for this scope and period; it is null otherwise.
  constructor(reason_code, recovered_agent_key = null) {
    super(reason_code);
    this.name = "SpeedLimitPresentationRejected";
    this.recovered_agent_key = recovered_agent_key;
  }
}

function current_unix_seconds_or_the_given_value(now_unix_seconds) {
  return now_unix_seconds === undefined || now_unix_seconds === null ? Math.floor(Date.now() / 1000) : require_non_negative_integer_option("now_unix_seconds", now_unix_seconds, 0);
}

function raise_unless_ticket_book_has_the_three_methods(ticket_book) {
  const names_of_the_methods = ["reserve_the_next_ticket_place_for_one_line_point_before_proving", "confirm_that_this_ticket_place_was_reserved_for_this_same_line_point"];
  if (ticket_book === null || typeof ticket_book !== "object" || names_of_the_methods.some((name) => typeof ticket_book[name] !== "function")) {
    throw new TypeError("ticket_book must be a ticket book: the agent's durable record of the ticket places it has reserved (there is deliberately no default)");
  }
}

// ----------------------------------------------------------------------------------------------------------------------------------------------- prover

export async function create_speed_limit_presentation(recipe_definition, {
  secret_scalar, published_list_text, signed_root_record, trusted_publisher_public_keys_hexadecimal, relying_party_origin, period_text, request_text, challenge, ticket_limit_per_period,
  ticket_book, ticket_place_of_an_earlier_attempt_to_repeat_exactly, minimum_list_size, maximum_root_age_in_seconds, now_unix_seconds, groth16_proof_generation_engine }) {
  raise_unless_valid_speed_limit(ticket_limit_per_period);
  require_non_negative_integer_option("minimum_list_size", minimum_list_size, 1);
  require_non_negative_integer_option("maximum_root_age_in_seconds", maximum_root_age_in_seconds, 0);
  const now = current_unix_seconds_or_the_given_value(now_unix_seconds);
  raise_unless_ticket_book_has_the_three_methods(ticket_book);
  const place_to_repeat = ticket_place_of_an_earlier_attempt_to_repeat_exactly === undefined ? null : ticket_place_of_an_earlier_attempt_to_repeat_exactly;
  if (place_to_repeat !== null) { require_non_negative_integer_option("ticket_place_of_an_earlier_attempt_to_repeat_exactly", place_to_repeat, 0); }

  let epoch;
  try {
    epoch = derive_speed_limit_epoch_from_origin_and_period_text(relying_party_origin, period_text);
  } catch (problem) {
    throw new PresentationCannotBeCreated("scope_inputs_invalid", "the relying party origin or the period text does not satisfy the scope rules");
  }
  let challenge_field_element;
  try {
    challenge_field_element = decode_challenge_from_wire_text(challenge);
  } catch (problem) {
    throw new PresentationCannotBeCreated("challenge_invalid", "the challenge is not a canonical nonzero field element in wire form");
  }
  let line_point;
  try {
    line_point = derive_speed_limit_line_point_from_challenge_and_request_text(challenge_field_element, request_text);
  } catch (problem) {
    if (problem instanceof SpeedLimitLinePointIsZero) {
      throw new PresentationCannotBeCreated("line_point_is_zero", "the line point of this challenge and request is 0: the relying party must send another challenge");
    }
    throw new PresentationCannotBeCreated("request_text_invalid", "the request text is not well-formed Unicode text");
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
  const position = published_list.position_of_entry_or_none(compute_speed_limit_list_entry_from_enrollment_commitment_and_limit(enrollment_commitment, BigInt(ticket_limit_per_period)));
  if (position === null) {
    throw new PresentationCannotBeCreated("entry_not_on_the_list", "this secret's entry for this limit is not on the list (the agent is not on it, or the list was made for another limit)");
  }
  const path = tree.authentication_path_for_leaf_index(position);

  // RC-25: the place is reserved BEFORE anything is proved or sent, and a place is only ever used with the one line point that it was reserved for.
  const book_identity = compute_the_book_identity_of_an_agent_for_one_epoch(secret_scalar, epoch.epoch_field_element);
  let ticket_place;
  try {
    if (place_to_repeat === null) {
      ticket_place = await ticket_book.reserve_the_next_ticket_place_for_one_line_point_before_proving(book_identity, ticket_limit_per_period, line_point);
    } else {
      ticket_place = place_to_repeat;
      if (ticket_place >= ticket_limit_per_period) { throw new PresentationCannotBeCreated("ticket_place_outside_the_book", "the ticket place is not below the limit"); }
      await ticket_book.confirm_that_this_ticket_place_was_reserved_for_this_same_line_point(book_identity, ticket_place, line_point);
    }
  } catch (problem) {
    if (problem instanceof TicketBookIsUsedUp) { throw new PresentationCannotBeCreated("ticket_book_used_up", "every ticket of this book has been used or reserved for this scope and period"); }
    if (problem instanceof TicketPlaceWasReservedForAnotherLinePoint) {
      throw new PresentationCannotBeCreated("ticket_place_belongs_to_another_request", "that place was reserved for a request with another line point; using it again would reveal the agent's key");
    }
    if (problem instanceof TicketPlaceWasNeverReservedInThisBook) {
      throw new PresentationCannotBeCreated("ticket_place_was_never_reserved", "that place was not reserved by an earlier attempt, so there is nothing to repeat exactly");
    }
    throw problem;
  }
  raise_unless_valid_ticket_place(ticket_place);

  const [ticket, line_value] = compute_speed_limit_ticket_and_line_value_of_one_use(secret_scalar, epoch.epoch_field_element, ticket_place, line_point);
  const circuit_input = {
    epoch: epoch.epoch_field_element.toString(), line_point: line_point.toString(), limit: String(ticket_limit_per_period), secret: secret_scalar.toString(), ticket_place: String(ticket_place),
    sibling_hashes: path.sibling_hashes_from_leaf_level_upwards.map((value) => value.toString()),
    leaf_index_bits: path.leaf_index_bits_from_leaf_level_upwards.map((bit) => String(bit)) };
  const expected_public_values = { list_root: trusted_root.root, ticket, line_value, epoch: epoch.epoch_field_element, line_point, limit: BigInt(ticket_limit_per_period) };
  // `??`, not `||`: only a missing value (undefined or null) selects the default; a wrong value such as 0 or false fails loudly instead of being replaced by the default
  const engine = groth16_proof_generation_engine ?? get_default_groth16_generation_engine();
  const proof_and_public_signals = await engine.generate_groth16_proof_from_circuit_input(locate_proving_artifact_paths(recipe_definition), circuit_input);
  const expected_public_signal_texts = build_public_signal_decimal_texts_in_circuit_order(recipe_definition, expected_public_values);
  const given_public_signal_texts = proof_and_public_signals.public_signals_as_decimal_strings.map((text) => String(text));
  if (given_public_signal_texts.length !== expected_public_signal_texts.length || given_public_signal_texts.some((text, index) => text !== expected_public_signal_texts[index])) {
    // The circuit and this library disagree about the relation: a bug or mismatched parameters. Never hand out such a presentation (the reserved place stays used up).
    throw new PresentationCannotBeCreated("circuit_outputs_differ_from_the_relation", "the proof's public signals differ from the values computed by the library");
  }

  const presentation_members_by_name = {
    format: PRESENTATION_FORMAT_TEXT, recipe: recipe_definition.recipe_name, list: trusted_root.list_name, list_root: encode_field_element_as_wire_text(trusted_root.root),
    scope: epoch.scope_text, period: period_text, challenge: encode_field_element_as_wire_text(challenge_field_element), ticket: encode_field_element_as_wire_text(ticket),
    line_value: encode_field_element_as_wire_text(line_value), proof: encode_snarkjs_proof_object_as_presentation_proof_text(proof_and_public_signals.proof_in_snarkjs_json_form) };
  const presentation = {};
  for (const member_name of recipe_definition.presentation_member_names) { presentation[member_name] = presentation_members_by_name[member_name]; }
  return presentation;
}

// -------------------------------------------------------------------------------------------------------------------------------------------- verifier

export async function verify_speed_limit_presentation_or_reject(recipe_definition, {
  presentation, relying_party_origin, period_text, request_text, expected_challenge, ticket_limit_per_period, trusted_signed_list_roots, maximum_root_age_in_seconds, minimum_list_size,
  challenge_registry, seen_ticket_registry, now_unix_seconds, groth16_verification_engine }) {
  // Throws PresentationRejectedWithReasonCode (the first failing check of spec/error_codes.json "verification_order") or returns { ticket_wire_text }.
  raise_unless_valid_speed_limit(ticket_limit_per_period);
  require_non_negative_integer_option("minimum_list_size", minimum_list_size, 1);
  require_non_negative_integer_option("maximum_root_age_in_seconds", maximum_root_age_in_seconds, 0);
  const now = current_unix_seconds_or_the_given_value(now_unix_seconds);

  reject_unless_presentation_is_an_object_of_this_recipe_with_exactly_its_members(presentation, recipe_definition);
  if (typeof presentation.period !== "string") { throw new PresentationRejectedWithReasonCode("presentation_field_malformed"); }
  const presented_list_root = decode_wire_field_element_member_or_reject(presentation, "list_root");
  const presented_challenge = decode_wire_field_element_member_or_reject(presentation, "challenge");
  const presented_ticket = decode_wire_field_element_member_or_reject(presentation, "ticket");
  const presented_line_value = decode_wire_field_element_member_or_reject(presentation, "line_value");

  let canonical_origin;
  try {
    canonical_origin = canonicalize_origin_text(relying_party_origin);
  } catch (problem) {
    throw new PresentationRejectedWithReasonCode("relying_party_origin_invalid");
  }
  try {
    build_scope_string_from_origin_and_period_text(canonical_origin, period_text); // validates the period text (the result is not used here)
  } catch (problem) {
    throw new PresentationRejectedWithReasonCode("speed_limit_period_invalid");
  }
  try {
    convert_text_to_field_element_by_purpose("request", request_text); // validates the request text (the result is not used here)
  } catch (problem) {
    throw new PresentationRejectedWithReasonCode("speed_limit_request_invalid");
  }
  const expected_challenge_field_element = decode_expected_challenge_or_reject(expected_challenge);
  let expected_line_point;
  try {
    expected_line_point = derive_speed_limit_line_point_from_challenge_and_request_text(expected_challenge_field_element, request_text);
  } catch (problem) {
    if (problem instanceof SpeedLimitLinePointIsZero) { throw new PresentationRejectedWithReasonCode("speed_limit_line_point_is_zero"); }
    throw problem;
  }
  const expected_epoch = derive_speed_limit_epoch_from_origin_and_period_text(canonical_origin, period_text);
  if (presentation.scope !== expected_epoch.scope_text) { throw new PresentationRejectedWithReasonCode("scope_mismatch"); }
  if (presentation.period !== period_text) { throw new PresentationRejectedWithReasonCode("speed_limit_period_mismatch"); }
  if (presented_challenge !== expected_challenge_field_element) { throw new PresentationRejectedWithReasonCode("challenge_mismatch"); }
  const trusted_root = select_newest_trusted_root_of_the_presented_list_or_reject(
    presentation.list, presented_list_root, trusted_signed_list_roots, maximum_root_age_in_seconds, minimum_list_size, recipe_definition.tree_depth, now);
  const proof = decode_proof_text_into_snarkjs_proof_object_or_reject(presentation.proof);
  const public_values = { list_root: trusted_root.root, ticket: presented_ticket, line_value: presented_line_value, epoch: expected_epoch.epoch_field_element,
                          line_point: expected_line_point, limit: BigInt(ticket_limit_per_period) };
  await reject_unless_groth16_proof_verifies(
    groth16_verification_engine ?? get_default_groth16_verification_engine(), load_bundled_verification_key(recipe_definition), proof,
    build_public_signal_decimal_texts_in_circuit_order(recipe_definition, public_values));
  const seen_tickets = seen_ticket_registry ?? DEFAULT_SEEN_TICKET_REGISTRY_FOR_THIS_PROCESS; // `??`: an empty registry that the caller passes in is still the caller's
  if (await seen_tickets.presentation_belongs_to_an_agent_whose_key_was_recovered(expected_epoch.epoch_field_element, presented_ticket, expected_line_point, presented_line_value)) {
    throw new PresentationRejectedWithReasonCode("speed_limit_agent_banned_for_this_period");
  }
  const challenges = challenge_registry ?? DEFAULT_SINGLE_USE_CHALLENGE_REGISTRY_FOR_THIS_PROCESS;
  if (!(await challenges.try_to_record_this_challenge_as_accepted_exactly_once(encode_field_element_as_wire_text(expected_challenge_field_element)))) {
    throw new PresentationRejectedWithReasonCode("challenge_already_used");
  }
  const recording_outcome = await seen_tickets.record_the_use_of_a_ticket_in_one_atomic_step(expected_epoch.epoch_field_element, presented_ticket, expected_line_point, presented_line_value);
  if (recording_outcome.outcome_name !== OUTCOME_FIRST_USE_OF_THIS_TICKET_WAS_RECORDED) {
    throw new SpeedLimitPresentationRejected("speed_limit_ticket_already_used", recording_outcome.recovered_agent_key);
  }
  return { ticket_wire_text: encode_field_element_as_wire_text(presented_ticket) };
}
