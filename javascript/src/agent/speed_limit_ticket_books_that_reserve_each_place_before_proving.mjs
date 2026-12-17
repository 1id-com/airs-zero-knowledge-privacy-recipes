// The agent's ticket books for recipe R4 "Speed Limit" (draft Section 5.4, contract RC-25: "reserve slots before sending"). Mirror of the Python module of the same name.
//
// A BOOK holds the tickets numbered 0 .. limit - 1 of one agent secret for one scope and one period (the book identity is the ticket number 0, see
// core/speed_limit_tickets_and_the_tripwire.mjs). Every use of a ticket gives the relying party one point (x, y) of the line y = k + a1 * x; a SECOND point of the same ticket
// (another x) reveals the agent's key k for that scope and period. The book exists to make that impossible by accident:
//   - a ticket place is reserved, durably, BEFORE the proof is made, so that a crash, a lost network message or a retry never uses the same place with another x;
//   - a place is reserved together with the line point x of the request it is used for, and the book refuses to use that place with any other x;
//   - an attempt that failed after the reservation has used its place up (the agent cannot know whether the relying party saw the proof): the next attempt takes the next place;
//   - only the SAME request with the SAME challenge (the same x) may repeat a place: the identical repeat gives the relying party no second point.
// Two lists that an agent joined with the same secret share one book (the book identity does not depend on the list), so no place is ever used for both.
// The book holds no secret: the book identity, the place numbers and the points x are all things that a relying party sees anyway.
//
// The class below keeps the book in the memory of this process: it forgets every reservation when the process ends, and with it a restart would let the agent use place 0 again with a
// new x, which reveals its key. An agent that must keep its tickets across restarts supplies its own object with the same methods, backed by durable storage (for example a database
// table with a unique key on (book identity, place) and a write transaction that is committed BEFORE the method returns); the methods may return Promises (the prover awaits them).
// Types: the book identity and the line point are bigint; the limit and the ticket place are plain numbers.
import { BN254_SCALAR_FIELD_PRIME } from "../core/bn254_field_and_baby_jubjub_constants.mjs";
import { MAXIMUM_SPEED_LIMIT_PER_PERIOD } from "../core/speed_limit_tickets_and_the_tripwire.mjs";

export class TicketBookIsUsedUp extends Error {
  // Every place of the book, 0 .. limit - 1, has been reserved: the agent has no ticket left for this scope and period.
  constructor(message) {
    super(message);
    this.name = "TicketBookIsUsedUp";
  }
}

export class TicketPlaceWasReservedForAnotherLinePoint extends Error {
  // The place was reserved for a request with another line point x. Using it again would give the relying party a second point of one ticket and reveal the agent's key.
  constructor(message) {
    super(message);
    this.name = "TicketPlaceWasReservedForAnotherLinePoint";
  }
}

export class TicketPlaceWasNeverReservedInThisBook extends Error {
  // The place to repeat was not reserved by this book: there is no earlier attempt that it could exactly repeat.
  constructor(message) {
    super(message);
    this.name = "TicketPlaceWasNeverReservedInThisBook";
  }
}

export function raise_unless_valid_book_parameters(book_identity, limit, line_point) {
  // The parameters of a reservation are values that the library itself computed: a wrong one is a programming error, so it throws TypeError or RangeError.
  if (!(typeof book_identity === "bigint" && book_identity >= 0n && book_identity < BN254_SCALAR_FIELD_PRIME)) { throw new TypeError("the book identity must be a canonical field element"); }
  if (!(typeof limit === "number" && Number.isSafeInteger(limit) && limit >= 1 && limit <= MAXIMUM_SPEED_LIMIT_PER_PERIOD)) {
    throw new RangeError(`the limit must be an integer from 1 to ${MAXIMUM_SPEED_LIMIT_PER_PERIOD}`);
  }
  if (!(typeof line_point === "bigint" && line_point >= 1n && line_point < BN254_SCALAR_FIELD_PRIME)) { throw new RangeError("the line point must be a nonzero canonical field element"); }
}

export class SpeedLimitTicketBookHeldInProcessMemory {
  // For tests, demonstrations and short-lived agents. Its methods are synchronous (no two callers can interleave inside one of them).
  constructor() {
    this._line_points_by_place_by_book_identity = new Map(); // book identity (decimal text) -> [line point of place 0, line point of place 1, ...]
  }

  reserve_the_next_ticket_place_for_one_line_point_before_proving(book_identity, limit, line_point) {
    // Takes the lowest place of this book that is not reserved, records it together with the line point, and returns it (a number). Throws TicketBookIsUsedUp when the place would be
    // `limit` or more.
    raise_unless_valid_book_parameters(book_identity, limit, line_point);
    const identity_text = book_identity.toString();
    if (!this._line_points_by_place_by_book_identity.has(identity_text)) { this._line_points_by_place_by_book_identity.set(identity_text, []); }
    const line_points = this._line_points_by_place_by_book_identity.get(identity_text);
    if (line_points.length >= limit) { throw new TicketBookIsUsedUp(`all ${limit} places of this book are reserved`); }
    line_points.push(line_point);
    return line_points.length - 1;
  }

  confirm_that_this_ticket_place_was_reserved_for_this_same_line_point(book_identity, ticket_place, line_point) {
    // Returns when `ticket_place` was reserved with exactly this line point. Throws TicketPlaceWasNeverReservedInThisBook or TicketPlaceWasReservedForAnotherLinePoint.
    const line_points = this._line_points_by_place_by_book_identity.get(book_identity.toString()) ?? [];
    if (!(Number.isSafeInteger(ticket_place) && ticket_place >= 0 && ticket_place < line_points.length)) { throw new TicketPlaceWasNeverReservedInThisBook("this place is not reserved in this book"); }
    if (line_points[ticket_place] !== line_point) { throw new TicketPlaceWasReservedForAnotherLinePoint("this place was reserved for a request with another line point"); }
  }

  number_of_ticket_places_reserved_in_this_book(book_identity) {
    return (this._line_points_by_place_by_book_identity.get(book_identity.toString()) ?? []).length;
  }

  forget_this_book(book_identity) {
    // Removes the book (its period is over: a book is only ever used for the epoch that its identity names).
    this._line_points_by_place_by_book_identity.delete(book_identity.toString());
  }
}
