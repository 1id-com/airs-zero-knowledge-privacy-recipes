// The memory of a relying party for recipe R4 "Speed Limit" (draft Section 5.4, contract RC-25): which tickets it has seen in which period, and which agent keys it has recovered.
// Mirror of the Python module of the same name (see there for the full explanation).
//
// For each EPOCH (the number e of the relation: one scope, that is one origin, and one period) the registry keeps for each ticket that was accepted its first use, the point (x, y)
// of the line y = k + a1 * x that the use gave, and the keys that were recovered from an earlier reuse of a ticket. The use of a ticket is ONE atomic step: of any number of
// simultaneous callers with one ticket, exactly one gets `first_use_of_this_ticket_was_recorded` (the atomic spent set of gate C3.3).
// What a new use of an already seen ticket means:
//   - the same point (x, y): an IDENTICAL REPEAT of one request. It gives no second point, no key is recovered, and the use is refused (RC-25 test 4);
//   - another x: a SECOND POINT of one line. a1 = (y1 - y2) / (x1 - x2) and k = y1 - a1 * x1, accepted only when H(rate_ticket, a1) equals the ticket; the key is recorded as recovered,
//     so that every other ticket of that agent in that epoch is recognised from then on, and the use is refused;
//   - the same x with another y: the two uses cannot both come from valid proofs; the use is refused as inconsistent.
// Epochs, tickets, points and keys are bigint. The in-memory registry's methods are synchronous (no two callers can interleave inside one of them); a registry backed by a database
// supplies the same methods and may return Promises (the verifier awaits them), and must make `record_the_use_of_a_ticket_in_one_atomic_step` ONE atomic step across every process
// that serves the same relying party (a unique key and a transaction that takes the write lock first).
import { decode_field_element_from_wire_text, encode_field_element_as_wire_text } from "./protocol_conventions_and_encodings.mjs";
import {
  TwoPointsDoNotRevealTheKeyOfOneTicket, presentation_was_made_with_this_recovered_agent_key, recover_the_agent_key_from_two_points_of_one_ticket } from "./speed_limit_tickets_and_the_tripwire.mjs";

export const OUTCOME_FIRST_USE_OF_THIS_TICKET_WAS_RECORDED = "first_use_of_this_ticket_was_recorded";
export const OUTCOME_IDENTICAL_REPEAT_OF_AN_EARLIER_USE_GIVES_NO_SECOND_POINT = "identical_repeat_of_an_earlier_use_gives_no_second_point";
export const OUTCOME_SECOND_POINT_OF_ONE_TICKET_RECOVERED_THE_AGENT_KEY = "second_point_of_one_ticket_recovered_the_agent_key";
export const OUTCOME_SAME_LINE_POINT_WITH_ANOTHER_LINE_VALUE_IS_INCONSISTENT = "same_line_point_with_another_line_value_is_inconsistent";
export const ALL_OUTCOME_NAMES = Object.freeze([
  OUTCOME_FIRST_USE_OF_THIS_TICKET_WAS_RECORDED, OUTCOME_IDENTICAL_REPEAT_OF_AN_EARLIER_USE_GIVES_NO_SECOND_POINT,
  OUTCOME_SECOND_POINT_OF_ONE_TICKET_RECOVERED_THE_AGENT_KEY, OUTCOME_SAME_LINE_POINT_WITH_ANOTHER_LINE_VALUE_IS_INCONSISTENT]);

export function decide_what_a_use_of_a_ticket_means_given_its_first_recorded_use(ticket, line_point, line_value, first_recorded_use_as_point_and_value_or_null) {
  // The decision, written once for every storage: nothing here touches a store. The caller does the check and the record in one atomic step.
  // Returns { outcome_name, recovered_agent_key } (recovered_agent_key is a bigint only for the second-point outcome, else null).
  if (first_recorded_use_as_point_and_value_or_null === null) { return Object.freeze({ outcome_name: OUTCOME_FIRST_USE_OF_THIS_TICKET_WAS_RECORDED, recovered_agent_key: null }); }
  const [first_line_point, first_line_value] = first_recorded_use_as_point_and_value_or_null;
  if (first_line_point === line_point) {
    if (first_line_value === line_value) { return Object.freeze({ outcome_name: OUTCOME_IDENTICAL_REPEAT_OF_AN_EARLIER_USE_GIVES_NO_SECOND_POINT, recovered_agent_key: null }); }
    return Object.freeze({ outcome_name: OUTCOME_SAME_LINE_POINT_WITH_ANOTHER_LINE_VALUE_IS_INCONSISTENT, recovered_agent_key: null });
  }
  let recovered;
  try {
    recovered = recover_the_agent_key_from_two_points_of_one_ticket(ticket, [first_line_point, first_line_value], [line_point, line_value]);
  } catch (problem) {
    if (problem instanceof TwoPointsDoNotRevealTheKeyOfOneTicket) {
      // two valid proofs of one ticket always lie on one line of that ticket; points that do not are not both from valid proofs, so no key is recovered and the use is refused
      return Object.freeze({ outcome_name: OUTCOME_SAME_LINE_POINT_WITH_ANOTHER_LINE_VALUE_IS_INCONSISTENT, recovered_agent_key: null });
    }
    throw problem;
  }
  return Object.freeze({ outcome_name: OUTCOME_SECOND_POINT_OF_ONE_TICKET_RECOVERED_THE_AGENT_KEY, recovered_agent_key: recovered.agent_key });
}

export function parse_exported_records_of_a_seen_ticket_registry_or_throw(exported_records) {
  // Strict: exactly the two members, each a list of objects with exactly the expected members, every value the wire text of a canonical field element. Returns
  // { seen_tickets: [[epoch, ticket, line_point, line_value], ...], recovered_keys: [[epoch, agent_key], ...] }.
  const has_exactly_these_members = (value, member_names) => {
    return value !== null && typeof value === "object" && !Array.isArray(value) && Object.keys(value).length === member_names.length && member_names.every((name) => Object.prototype.hasOwnProperty.call(value, name));
  };
  if (!has_exactly_these_members(exported_records, ["seen_tickets", "recovered_agent_keys"])) {
    throw new RangeError("the records must be an object with exactly the members seen_tickets and recovered_agent_keys");
  }
  if (!(Array.isArray(exported_records.seen_tickets) && Array.isArray(exported_records.recovered_agent_keys))) { throw new RangeError("seen_tickets and recovered_agent_keys must be lists"); }
  const seen_tickets = exported_records.seen_tickets.map((record) => {
    if (!has_exactly_these_members(record, ["epoch", "ticket", "line_point", "line_value"])) { throw new RangeError("a seen ticket record must have exactly the members epoch, ticket, line_point and line_value"); }
    return [decode_field_element_from_wire_text(record.epoch, "epoch"), decode_field_element_from_wire_text(record.ticket, "ticket"),
            decode_field_element_from_wire_text(record.line_point, "line_point"), decode_field_element_from_wire_text(record.line_value, "line_value")];
  });
  const recovered_keys = exported_records.recovered_agent_keys.map((record) => {
    if (!has_exactly_these_members(record, ["epoch", "agent_key"])) { throw new RangeError("a recovered agent key record must have exactly the members epoch and agent_key"); }
    return [decode_field_element_from_wire_text(record.epoch, "epoch"), decode_field_element_from_wire_text(record.agent_key, "agent_key")];
  });
  return { seen_tickets, recovered_keys };
}

export class SeenTicketRegistryHeldInProcessMemory {
  // For tests, demonstrations and single-process services. Forgets everything when the process ends.
  constructor() {
    this._first_use_by_epoch_and_ticket = new Map();   // "epoch:ticket" (decimal) -> [line_point, line_value]
    this._recovered_keys_by_epoch = new Map();         // epoch (decimal) -> [agent_key, ...] in the order of recovery
  }

  record_the_use_of_a_ticket_in_one_atomic_step(epoch, ticket, line_point, line_value) {
    const map_key = `${epoch}:${ticket}`;
    const first_use = this._first_use_by_epoch_and_ticket.has(map_key) ? this._first_use_by_epoch_and_ticket.get(map_key) : null;
    const outcome = decide_what_a_use_of_a_ticket_means_given_its_first_recorded_use(ticket, line_point, line_value, first_use);
    if (outcome.outcome_name === OUTCOME_FIRST_USE_OF_THIS_TICKET_WAS_RECORDED) {
      this._first_use_by_epoch_and_ticket.set(map_key, [line_point, line_value]);
    } else if (outcome.recovered_agent_key !== null) {
      this._remember_the_recovered_key(epoch, outcome.recovered_agent_key);
    }
    return outcome;
  }

  _remember_the_recovered_key(epoch, agent_key) {
    const epoch_text = epoch.toString();
    if (!this._recovered_keys_by_epoch.has(epoch_text)) { this._recovered_keys_by_epoch.set(epoch_text, []); }
    const keys_of_the_epoch = this._recovered_keys_by_epoch.get(epoch_text);
    if (!keys_of_the_epoch.includes(agent_key)) { keys_of_the_epoch.push(agent_key); }
  }

  _every_recovered_key_in_order() {
    const pairs = [];
    for (const [epoch_text, keys] of this._recovered_keys_by_epoch) {
      for (const key of keys) { pairs.push([BigInt(epoch_text), key]); }
    }
    return pairs;
  }

  list_the_recovered_agent_keys_of_one_epoch(epoch) {
    return [...(this._recovered_keys_by_epoch.get(epoch.toString()) ?? [])];
  }

  presentation_belongs_to_an_agent_whose_key_was_recovered(epoch, ticket, line_point, line_value) {
    // RC-25 test (banned agent): true when one of the recovered keys of this epoch makes this ticket and this point: H(rate_ticket, (y - kb) / x) equals the ticket.
    return this.list_the_recovered_agent_keys_of_one_epoch(epoch).some((recovered_key) => presentation_was_made_with_this_recovered_agent_key(recovered_key, ticket, line_point, line_value));
  }

  export_every_record_for_comparison_with_another_registry() {
    const seen_tickets = [];
    for (const [map_key, [line_point, line_value]] of this._first_use_by_epoch_and_ticket) {
      const [epoch_text, ticket_text] = map_key.split(":");
      seen_tickets.push({ epoch: encode_field_element_as_wire_text(BigInt(epoch_text)), ticket: encode_field_element_as_wire_text(BigInt(ticket_text)),
                          line_point: encode_field_element_as_wire_text(line_point), line_value: encode_field_element_as_wire_text(line_value) });
    }
    return { seen_tickets, recovered_agent_keys: this._every_recovered_key_in_order().map(([epoch, key]) => ({ epoch: encode_field_element_as_wire_text(epoch), agent_key: encode_field_element_as_wire_text(key) })) };
  }

  import_the_records_of_another_registry_and_return_the_newly_recovered_keys(exported_records) {
    // Merges the records of another registry of the SAME relying party (one step). A seen ticket that this registry knew with another point recovers the key; keys of the other registry
    // are taken over as they are. Returns [epoch, agent_key] of every key that this registry did not have before.
    const { seen_tickets, recovered_keys } = parse_exported_records_of_a_seen_ticket_registry_or_throw(exported_records); // the whole input is checked before anything is changed
    const keys_known_before = new Set(this._every_recovered_key_in_order().map(([epoch, key]) => `${epoch}:${key}`));
    for (const [epoch, ticket, line_point, line_value] of seen_tickets) { this.record_the_use_of_a_ticket_in_one_atomic_step(epoch, ticket, line_point, line_value); }
    for (const [epoch, agent_key] of recovered_keys) { this._remember_the_recovered_key(epoch, agent_key); }
    return this._every_recovered_key_in_order().filter(([epoch, key]) => !keys_known_before.has(`${epoch}:${key}`));
  }

  forget_everything_about_one_epoch(epoch) {
    const epoch_text = epoch.toString();
    for (const map_key of [...this._first_use_by_epoch_and_ticket.keys()]) {
      if (map_key.startsWith(`${epoch_text}:`)) { this._first_use_by_epoch_and_ticket.delete(map_key); }
    }
    this._recovered_keys_by_epoch.delete(epoch_text);
  }

  number_of_tickets_currently_remembered() {
    return this._first_use_by_epoch_and_ticket.size;
  }
}

// One registry per process, used when a verifier is not given one.
export const DEFAULT_SEEN_TICKET_REGISTRY_FOR_THIS_PROCESS = new SeenTicketRegistryHeldInProcessMemory();
