// R4 Speed Limit: numbered tickets with a self-revealing tripwire (draft Section 5.4, Appendix B "Speed Limit (R4)"). Mirror of the Python module of the same name.
//
// A relying party gives each agent on a list a fixed number of uses (`ticket_limit_per_period`) for each period, for example 100 requests a day, without learning which agent on the list is
// using them. The agent proves, with one ticket of its book of numbered tickets (numbers 0 to limit - 1), that it is on the list and that this ticket belongs to its book; the ticket value is
// the same every time the same numbered ticket is used, and unrelated for another service or another period. Using a ticket twice is worse than useless: each use also gives the
// relying party one point of a line that only the agent knows the key of, and a second point of the same ticket reveals the agent's key for this service and period. From then on every ticket
// of that agent for that period is refused (`speed_limit_agent_banned_for_this_period`) by every relying party that has the key, and nobody else is affected.
//
//   // the relying party, for each request:
//   const challenge = generate_fresh_challenge_wire_text();                       // sent to the agent
//   const result = await verify_speed_limit_presentation({ presentation: body, relying_party_origin: "https://api.example", period_text: "2026-12-15", request_text: "GET /search",
//                                                          expected_challenge: challenge, ticket_limit_per_period: 100, trusted_signed_list_roots: roots, seen_ticket_registry: registry });
//   if (!result.is_valid) { refuse(result.reason_for_rejection); }
//
//   // the agent:
//   const body = await create_speed_limit_presentation({ secret_scalar, published_list_text, signed_root_record, trusted_publisher_public_keys_hexadecimal, relying_party_origin: "https://api.example",
//                                                        period_text: "2026-12-15", request_text: "GET /search", challenge, ticket_limit_per_period: 100, ticket_book });
//
// The agent keeps a durable `ticket_book`: a place is reserved before the proof is made and is used with one request only; a failed attempt has used its place up, and only an exact repeat of
// the same request (same challenge, so the same line point) may take the same place again with `ticket_place_of_an_earlier_attempt_to_repeat_exactly`. The class
// SpeedLimitTicketBookHeldInProcessMemory forgets everything when the process ends: an agent that must keep its tickets across restarts supplies its own durable object (see its file).
// The two functions are thin wrappers around javascript/src/presentations/speed_limit_presentations.mjs; this file names the options and the result.
import { SpeedLimitTicketBookHeldInProcessMemory } from "../../../javascript/src/agent/speed_limit_ticket_books_that_reserve_each_place_before_proving.mjs";
import {
  DEFAULT_MAXIMUM_ROOT_AGE_IN_SECONDS, DEFAULT_MINIMUM_LIST_SIZE, encode_field_element_as_wire_text } from "../../../javascript/src/core/protocol_conventions_and_encodings.mjs";
import { get_recipe_definition } from "../../../javascript/src/core/recipe_definitions_and_circuit_parameter_files.mjs";
import { SeenTicketRegistryHeldInProcessMemory } from "../../../javascript/src/core/speed_limit_seen_ticket_registries_of_the_relying_party.mjs";
import { PresentationRejectedWithReasonCode } from "../../../javascript/src/presentations/common_presentation_verification_steps.mjs";
import { PresentationCannotBeCreated } from "../../../javascript/src/presentations/list_membership_presentations.mjs";
import {
  SpeedLimitPresentationRejected, create_speed_limit_presentation as create_the_speed_limit_presentation_in_the_core, verify_speed_limit_presentation_or_reject }
  from "../../../javascript/src/presentations/speed_limit_presentations.mjs";

export { PresentationCannotBeCreated, SeenTicketRegistryHeldInProcessMemory, SpeedLimitTicketBookHeldInProcessMemory };
export const RECIPE_DEFINITION = get_recipe_definition("speed-limit-numbered-tickets");

export async function create_speed_limit_presentation({
  secret_scalar, published_list_text, signed_root_record, trusted_publisher_public_keys_hexadecimal, relying_party_origin, period_text = "", request_text, challenge, ticket_limit_per_period,
  ticket_book, ticket_place_of_an_earlier_attempt_to_repeat_exactly = undefined, minimum_list_size = DEFAULT_MINIMUM_LIST_SIZE, maximum_root_age_in_seconds = DEFAULT_MAXIMUM_ROOT_AGE_IN_SECONDS,
  now_unix_seconds = undefined, groth16_proof_generation_engine = undefined }) {
  // Agent side. `relying_party_origin` must be the origin the agent itself has authenticated (rule 1); `challenge` is the wire text the service sent for this request, and `request_text` names the
  // request (the service works out the same line point from both). `ticket_limit_per_period` is the limit of the list (the list publisher shows it in its list summary). The place of the
  // ticket is reserved in `ticket_book` first. Throws PresentationCannotBeCreated (with a reason_code) rather than produce a presentation that no honest verifier would accept; after the
  // reservation a failure leaves the place used up.
  return create_the_speed_limit_presentation_in_the_core(RECIPE_DEFINITION, {
    secret_scalar, published_list_text, signed_root_record, trusted_publisher_public_keys_hexadecimal, relying_party_origin, period_text, request_text, challenge, ticket_limit_per_period,
    ticket_book, ticket_place_of_an_earlier_attempt_to_repeat_exactly, minimum_list_size, maximum_root_age_in_seconds, now_unix_seconds, groth16_proof_generation_engine });
}

export async function verify_speed_limit_presentation({
  presentation, relying_party_origin, period_text = "", request_text, expected_challenge, ticket_limit_per_period, trusted_signed_list_roots,
  maximum_root_age_in_seconds = DEFAULT_MAXIMUM_ROOT_AGE_IN_SECONDS, minimum_list_size = DEFAULT_MINIMUM_LIST_SIZE, challenge_registry = undefined, seen_ticket_registry = undefined,
  now_unix_seconds = undefined, groth16_verification_engine = undefined }) {
  // Relying party side. `relying_party_origin`, `period_text`, `request_text`, `expected_challenge` and `ticket_limit_per_period` are the service's OWN values (rule 1: nothing the presenter
  // says decides them). `trusted_signed_list_roots` are values produced by trust_signed_list_root(s) (rule 4 and 5). The first failing check decides the reason (spec/error_codes.json).
  // Returns { is_valid, reason_for_rejection, ticket, agent_key_recovered_by_this_presentation }: on success the ticket is recorded as used in `seen_ticket_registry`; a second use is refused
  // with `speed_limit_ticket_already_used`, and when it is a second point of the ticket the result carries the wire text of the key that it recovered (otherwise null).
  let verified;
  try {
    verified = await verify_speed_limit_presentation_or_reject(RECIPE_DEFINITION, {
      presentation, relying_party_origin, period_text, request_text, expected_challenge, ticket_limit_per_period, trusted_signed_list_roots, maximum_root_age_in_seconds, minimum_list_size,
      challenge_registry, seen_ticket_registry, now_unix_seconds, groth16_verification_engine });
  } catch (problem) {
    if (problem instanceof SpeedLimitPresentationRejected) {
      const recovered_text = problem.recovered_agent_key === null ? null : encode_field_element_as_wire_text(problem.recovered_agent_key);
      return { is_valid: false, reason_for_rejection: problem.reason_code, ticket: null, agent_key_recovered_by_this_presentation: recovered_text };
    }
    if (problem instanceof PresentationRejectedWithReasonCode) {
      return { is_valid: false, reason_for_rejection: problem.reason_code, ticket: null, agent_key_recovered_by_this_presentation: null };
    }
    throw problem;
  }
  return { is_valid: true, reason_for_rejection: null, ticket: verified.ticket_wire_text, agent_key_recovered_by_this_presentation: null };
}
