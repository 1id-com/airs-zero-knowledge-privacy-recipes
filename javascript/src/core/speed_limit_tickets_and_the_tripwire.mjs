// Recipe R4 "Speed Limit" (draft Section 5.4 and Appendix B): the conventions that lie OUTSIDE the circuit, and the arithmetic of the tripwire.
// Mirror of the Python module of the same name (see there for the full explanation); both follow spec/protocol_conventions.json, section `speed_limit`, and gate C3.4 compares them.
//
// The book of numbered tickets: for one scope and one period the agent has the key k = H(secret, e). Ticket number n of the book is ticket = H(a1) where a1 = H(k, n), for n = 0 .. limit - 1.
// With every use it also gives one point (x, y) of the line y = k + a1 * x, where x is worked out by the VERIFIER from its own fresh challenge and the request. One point reveals nothing about k
// (a1 is unknown); two points of the SAME ticket with different x give a1 = (y1 - y2) / (x1 - x2) and then k = y1 - a1 * x1.
//
// Types: field elements and line points are bigint; the limit and the ticket place are plain numbers (safe integers from 1, and from 0, up to 2^32 - 1).
import { modular_inverse_of_nonzero_field_element } from "./baby_jubjub_embedded_curve_arithmetic.mjs";
import { BN254_SCALAR_FIELD_PRIME } from "./bn254_field_and_baby_jubjub_constants.mjs";
import {
  compute_speed_limit_agent_key_for_one_epoch, compute_speed_limit_epoch_from_scope_and_period, compute_speed_limit_line_point_from_challenge_and_request,
  compute_speed_limit_line_value, compute_speed_limit_slope_of_one_ticket, compute_speed_limit_ticket_from_slope } from "./hash_uses_with_domain_separation_labels.mjs";
import { raise_unless_canonical_field_element } from "./poseidon_hash_over_bn254_scalar_field.mjs";
import { build_scope_string_from_origin_and_period_text, convert_text_to_field_element_by_purpose } from "./protocol_conventions_and_encodings.mjs";

export const NUMBER_OF_BITS_OF_THE_SPEED_LIMIT_AND_OF_THE_TICKET_PLACE = 32;
export const MAXIMUM_SPEED_LIMIT_PER_PERIOD = 2 ** NUMBER_OF_BITS_OF_THE_SPEED_LIMIT_AND_OF_THE_TICKET_PLACE - 1;

export class SpeedLimitLinePointIsZero extends RangeError {
  // x = H(challenge, request) came out as 0 (chance about 1 in 2^253). At x = 0 the line would give y = k, so no proof may use it: use another challenge.
  constructor(message) {
    super(message);
    this.name = "SpeedLimitLinePointIsZero";
  }
}

export class TwoPointsDoNotRevealTheKeyOfOneTicket extends RangeError {
  // The two points cannot be used to recover a key: they have the same x (an identical repeat gives no second point) or they do not lie on one line of this ticket.
  constructor(message) {
    super(message);
    this.name = "TwoPointsDoNotRevealTheKeyOfOneTicket";
  }
}

export function raise_unless_valid_speed_limit(limit) {
  // The limit is an integer from 1 to 2^32 - 1 (an option of the application: a wrong value is a programming error and throws, it is not a reason to refuse a presentation).
  if (typeof limit !== "number" || !Number.isSafeInteger(limit)) { throw new TypeError("the speed limit must be an integer"); }
  if (!(limit >= 1 && limit <= MAXIMUM_SPEED_LIMIT_PER_PERIOD)) { throw new RangeError(`the speed limit must be an integer from 1 to ${MAXIMUM_SPEED_LIMIT_PER_PERIOD}`); }
  return limit;
}

export function raise_unless_valid_ticket_place(ticket_place) {
  if (typeof ticket_place !== "number" || !Number.isSafeInteger(ticket_place)) { throw new TypeError("the ticket place must be an integer"); }
  if (!(ticket_place >= 0 && ticket_place <= MAXIMUM_SPEED_LIMIT_PER_PERIOD)) { throw new RangeError(`the ticket place must be an integer from 0 to ${MAXIMUM_SPEED_LIMIT_PER_PERIOD}`); }
  return ticket_place;
}

export function derive_speed_limit_epoch_from_origin_and_period_text(relying_party_origin, period_text) {
  // scope = string_to_field(scope, "airs-ticket-v1|<canonical origin>|") (an EMPTY period part), period = string_to_field(period, period text), e = H(rate_epoch, scope, period).
  // Throws RangeError or TypeError when the origin or the period text breaks the rules of the scope string.
  build_scope_string_from_origin_and_period_text(relying_party_origin, period_text); // validates the origin and the period text (the result is not used)
  const scope_text = build_scope_string_from_origin_and_period_text(relying_party_origin, "");
  const scope_field_element = convert_text_to_field_element_by_purpose("scope", scope_text);
  const period_field_element = convert_text_to_field_element_by_purpose("period", period_text);
  return Object.freeze({ scope_text, scope_field_element, period_field_element, epoch_field_element: compute_speed_limit_epoch_from_scope_and_period(scope_field_element, period_field_element) });
}

export function derive_speed_limit_line_point_from_challenge_and_request_text(challenge_field_element, request_text) {
  // x = H(rate_x, challenge, string_to_field(request, request text)). Throws SpeedLimitLinePointIsZero for x = 0, and RangeError or TypeError for a request text that is not well-formed Unicode.
  const request_field_element = convert_text_to_field_element_by_purpose("request", request_text);
  const line_point = compute_speed_limit_line_point_from_challenge_and_request(challenge_field_element, request_field_element);
  if (line_point === 0n) { throw new SpeedLimitLinePointIsZero("the line point came out as 0: use another challenge"); }
  return line_point;
}

export function compute_speed_limit_ticket_and_line_value_of_one_use(secret_scalar, epoch_field_element, ticket_place, line_point) {
  // The relation of the circuit as plain arithmetic: returns [ticket, y] for the place n of the book, k = H(secret, e), a1 = H(k, n), ticket = H(a1), y = k + a1 * x.
  raise_unless_valid_ticket_place(ticket_place);
  const agent_key = compute_speed_limit_agent_key_for_one_epoch(secret_scalar, epoch_field_element);
  const slope = compute_speed_limit_slope_of_one_ticket(agent_key, BigInt(ticket_place));
  return [compute_speed_limit_ticket_from_slope(slope), compute_speed_limit_line_value(agent_key, slope, line_point)];
}

export function compute_the_book_identity_of_an_agent_for_one_epoch(secret_scalar, epoch_field_element) {
  // The identity of a ticket book is its ticket number 0 (a value that the relying party sees as soon as the first ticket is used, and that tells nothing about the secret
  // beforehand). Two lists that an agent joined with the SAME secret therefore share one book and one counter, so that no place is ever used for both.
  const agent_key = compute_speed_limit_agent_key_for_one_epoch(secret_scalar, epoch_field_element);
  return compute_speed_limit_ticket_from_slope(compute_speed_limit_slope_of_one_ticket(agent_key, 0n));
}

export function recover_the_agent_key_from_two_points_of_one_ticket(ticket, first_point, second_point) {
  // a1 = (y1 - y2) / (x1 - x2) and k = y1 - a1 * x1. Accepted only when x1 differs from x2 and H(rate_ticket, a1) equals the ticket (so two points of two different tickets can never produce a
  // 'key'). The points are [x, y] pairs of bigints. Returns { agent_key, slope_of_the_ticket }.
  const prime = BN254_SCALAR_FIELD_PRIME;
  const [first_line_point, first_line_value] = first_point;
  const [second_line_point, second_line_value] = second_point;
  [["ticket", ticket], ["first x", first_line_point], ["first y", first_line_value], ["second x", second_line_point], ["second y", second_line_value]].forEach(
    ([description_of_the_value, value]) => { raise_unless_canonical_field_element(value, description_of_the_value); });
  if (first_line_point === second_line_point) { throw new TwoPointsDoNotRevealTheKeyOfOneTicket("both points have the same x: an identical repeat of one request gives no second point"); }
  const slope = ((((first_line_value - second_line_value) % prime) + prime) % prime) * modular_inverse_of_nonzero_field_element(((first_line_point - second_line_point) % prime + prime) % prime) % prime;
  if (compute_speed_limit_ticket_from_slope(slope) !== ticket) { throw new TwoPointsDoNotRevealTheKeyOfOneTicket("the two points do not lie on one line of this ticket"); }
  return Object.freeze({ agent_key: (((first_line_value - slope * first_line_point) % prime) + prime) % prime, slope_of_the_ticket: slope });
}

export function presentation_was_made_with_this_recovered_agent_key(recovered_agent_key, ticket, line_point, line_value) {
  // True exactly when H(rate_ticket, (y - kb) / x) equals the ticket: the presentation (ticket, x, y) is one of the tickets of the agent whose key kb was recovered. It costs one
  // hash for each recovered key and needs no list of tickets.
  [["recovered key", recovered_agent_key], ["ticket", ticket], ["x", line_point], ["y", line_value]].forEach(
    ([description_of_the_value, value]) => { raise_unless_canonical_field_element(value, description_of_the_value); });
  if (line_point === 0n) { return false; }
  const prime = BN254_SCALAR_FIELD_PRIME;
  const slope = ((((line_value - recovered_agent_key) % prime) + prime) % prime) * modular_inverse_of_nonzero_field_element(line_point) % prime;
  return compute_speed_limit_ticket_from_slope(slope) === ticket;
}

export function list_every_ticket_that_an_agent_key_can_make(agent_key, limit) {
  // The tickets numbered 0 .. limit - 1 of the book of this key (for explanations, tests and operators; the verifier itself uses `presentation_was_made_with_this_recovered_agent_key`).
  raise_unless_valid_speed_limit(limit);
  const tickets = [];
  for (let ticket_place = 0; ticket_place < limit; ticket_place += 1) {
    tickets.push(compute_speed_limit_ticket_from_slope(compute_speed_limit_slope_of_one_ticket(agent_key, BigInt(ticket_place))));
  }
  return tickets;
}
