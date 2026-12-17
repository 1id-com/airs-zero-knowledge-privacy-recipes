"""The agent's ticket books for recipe R4 "Speed Limit" (draft Section 5.4, contract RC-25: "reserve slots before sending").

A BOOK holds the tickets numbered 0 .. limit - 1 of one agent secret for one scope and one period (the book identity is the ticket number 0, see
core/speed_limit_tickets_and_the_tripwire.py). Every use of a ticket gives the relying party one point (x, y) of the line y = k + a1 * x; a SECOND point of the same ticket (another x) reveals
the agent's key k for that scope and period. The book exists to make that impossible by accident:
  - a ticket place is reserved, durably, BEFORE the proof is made, so that a crash, a lost network message or a retry never uses the same place with another x;
  - a place is reserved together with the line point x of the request it is used for, and the book refuses to use that place with any other x;
  - an attempt that failed after the reservation has used its place up (the agent cannot know whether the relying party saw the proof): the next attempt takes the next place;
  - only the SAME request with the SAME challenge (the same x) may repeat a place: the identical repeat gives the relying party no second point.
Two lists that an agent joined with the same secret share one book (the book identity does not depend on the list), so no place is ever used for both.
The book holds no secret: the book identity, the place numbers and the points x are all things that a relying party sees anyway.
"""
from __future__ import annotations

import abc
import contextlib
import os
import sqlite3
import threading
import time
from pathlib import Path
from typing import Callable, Dict, Iterator, List, Union

from ..core.bn254_field_and_baby_jubjub_constants import BN254_SCALAR_FIELD_PRIME
from ..core.protocol_conventions_and_encodings import decode_field_element_from_wire_text, encode_field_element_as_wire_text
from ..core.speed_limit_tickets_and_the_tripwire import MAXIMUM_SPEED_LIMIT_PER_PERIOD


class TicketBookIsUsedUp(Exception):
  """Every place of the book, 0 .. limit - 1, has been reserved: the agent has no ticket left for this scope and period."""


class TicketPlaceWasReservedForAnotherLinePoint(Exception):
  """The place was reserved for a request with another line point x. Using it again would give the relying party a second point of one ticket and reveal the agent's key."""


class TicketPlaceWasNeverReservedInThisBook(Exception):
  """The place to repeat was not reserved by this book: there is no earlier attempt that it could exactly repeat."""


def raise_unless_valid_book_parameters(book_identity: int, limit: int, line_point: int) -> None:
  """The parameters of a reservation are values that the library itself computed: a wrong one is a programming error, so it raises TypeError or ValueError."""
  if type(book_identity) is not int or not (0 <= book_identity < BN254_SCALAR_FIELD_PRIME):
    raise TypeError("the book identity must be a canonical field element")
  if type(limit) is not int or not (1 <= limit <= MAXIMUM_SPEED_LIMIT_PER_PERIOD):
    raise ValueError(f"the limit must be an integer from 1 to {MAXIMUM_SPEED_LIMIT_PER_PERIOD}")
  if type(line_point) is not int or not (1 <= line_point < BN254_SCALAR_FIELD_PRIME):
    raise ValueError("the line point must be a nonzero canonical field element")


class SpeedLimitTicketBook(abc.ABC):
  """Where an agent remembers which places of its books it has reserved. A durable implementation must make each reservation ONE atomic step across every process of the agent
  (a unique key on the place and a transaction that takes the write lock first), and the reservation must survive a crash of the process that made it."""

  @abc.abstractmethod
  def reserve_the_next_ticket_place_for_one_line_point_before_proving(self, book_identity: int, limit: int, line_point: int) -> int:
    """Takes the lowest place of this book that is not reserved, records it together with the line point, and returns it. Raises TicketBookIsUsedUp when the place would be
    `limit` or more."""

  @abc.abstractmethod
  def confirm_that_this_ticket_place_was_reserved_for_this_same_line_point(self, book_identity: int, ticket_place: int, line_point: int) -> None:
    """Returns when `ticket_place` was reserved with exactly this line point. Raises TicketPlaceWasNeverReservedInThisBook or TicketPlaceWasReservedForAnotherLinePoint."""

  @abc.abstractmethod
  def number_of_ticket_places_reserved_in_this_book(self, book_identity: int) -> int:
    """How many places of the book are reserved (the places 0 .. n - 1)."""

  @abc.abstractmethod
  def forget_this_book(self, book_identity: int) -> None:
    """Removes the book (its period is over: a book is only ever used for the epoch that its identity names)."""


class SpeedLimitTicketBookHeldInProcessMemory(SpeedLimitTicketBook):
  """For tests, demonstrations and short-lived agents. Thread-safe. Forgets every reservation when the process ends: an agent that must keep its tickets across restarts uses
  `SpeedLimitTicketBookStoredInSqliteDatabase` (with this class a restart would let the agent use place 0 again with a new x, which reveals its key)."""

  def __init__(self) -> None:
    self._lock = threading.Lock()
    self._line_point_by_place_by_book_identity: Dict[int, List[int]] = {}

  def reserve_the_next_ticket_place_for_one_line_point_before_proving(self, book_identity: int, limit: int, line_point: int) -> int:
    raise_unless_valid_book_parameters(book_identity, limit, line_point)
    with self._lock:
      line_points = self._line_point_by_place_by_book_identity.setdefault(book_identity, [])
      if len(line_points) >= limit:
        raise TicketBookIsUsedUp(f"all {limit} places of this book are reserved")
      line_points.append(line_point)
      return len(line_points) - 1

  def confirm_that_this_ticket_place_was_reserved_for_this_same_line_point(self, book_identity: int, ticket_place: int, line_point: int) -> None:
    with self._lock:
      line_points = self._line_point_by_place_by_book_identity.get(book_identity, [])
      if not (type(ticket_place) is int and 0 <= ticket_place < len(line_points)):
        raise TicketPlaceWasNeverReservedInThisBook("this place is not reserved in this book")
      if line_points[ticket_place] != line_point:
        raise TicketPlaceWasReservedForAnotherLinePoint("this place was reserved for a request with another line point")

  def number_of_ticket_places_reserved_in_this_book(self, book_identity: int) -> int:
    with self._lock:
      return len(self._line_point_by_place_by_book_identity.get(book_identity, []))

  def forget_this_book(self, book_identity: int) -> None:
    with self._lock:
      self._line_point_by_place_by_book_identity.pop(book_identity, None)


class SpeedLimitTicketBookStoredInSqliteDatabase(SpeedLimitTicketBook):
  """One SQLite file (created readable by its owner only). Every reservation runs in one `BEGIN IMMEDIATE` transaction that is committed before the method returns, so the
  reservation is durable before any proof is made, and two threads or processes of one agent never get the same place."""

  def __init__(self, database_path: Union[str, "os.PathLike[str]"], clock_returning_unix_seconds: Callable[[], float] = time.time) -> None:
    self._database_path = Path(database_path).expanduser()
    self._database_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    self._clock = clock_returning_unix_seconds
    self._write_lock = threading.Lock()
    if not self._database_path.exists():
      os.close(os.open(str(self._database_path), os.O_WRONLY | os.O_CREAT, 0o600))
    with self._connection() as connection:
      connection.executescript("""
        CREATE TABLE IF NOT EXISTS reserved_ticket_places (
          book_identity TEXT NOT NULL, ticket_place INTEGER NOT NULL, line_point TEXT NOT NULL, reserved_at_unix_seconds INTEGER NOT NULL,
          PRIMARY KEY (book_identity, ticket_place));
      """)

  def __repr__(self) -> str:
    return f"SpeedLimitTicketBookStoredInSqliteDatabase(database_path={str(self._database_path)!r})"

  @contextlib.contextmanager
  def _connection(self) -> Iterator[sqlite3.Connection]:
    connection = sqlite3.connect(str(self._database_path), timeout=30.0, isolation_level=None)
    connection.row_factory = sqlite3.Row
    try:
      yield connection
    finally:
      connection.close()

  @contextlib.contextmanager
  def _write_transaction(self) -> Iterator[sqlite3.Connection]:
    with self._write_lock, self._connection() as connection:
      connection.execute("BEGIN IMMEDIATE")
      try:
        yield connection
      except BaseException:
        connection.execute("ROLLBACK")
        raise
      else:
        connection.execute("COMMIT")

  def reserve_the_next_ticket_place_for_one_line_point_before_proving(self, book_identity: int, limit: int, line_point: int) -> int:
    raise_unless_valid_book_parameters(book_identity, limit, line_point)
    book_identity_text = encode_field_element_as_wire_text(book_identity)
    with self._write_transaction() as connection:
      next_place = connection.execute("SELECT COALESCE(MAX(ticket_place) + 1, 0) FROM reserved_ticket_places WHERE book_identity = ?", (book_identity_text,)).fetchone()[0]
      if next_place >= limit:
        raise TicketBookIsUsedUp(f"all {limit} places of this book are reserved")
      connection.execute("INSERT INTO reserved_ticket_places (book_identity, ticket_place, line_point, reserved_at_unix_seconds) VALUES (?, ?, ?, ?)",
                         (book_identity_text, next_place, encode_field_element_as_wire_text(line_point), int(self._clock())))
      return next_place

  def confirm_that_this_ticket_place_was_reserved_for_this_same_line_point(self, book_identity: int, ticket_place: int, line_point: int) -> None:
    if not (type(ticket_place) is int and ticket_place >= 0):
      raise TicketPlaceWasNeverReservedInThisBook("this place is not reserved in this book")
    with self._connection() as connection:
      row = connection.execute("SELECT line_point FROM reserved_ticket_places WHERE book_identity = ? AND ticket_place = ?",
                               (encode_field_element_as_wire_text(book_identity), ticket_place)).fetchone()
    if row is None:
      raise TicketPlaceWasNeverReservedInThisBook("this place is not reserved in this book")
    if decode_field_element_from_wire_text(row["line_point"], "stored line point") != line_point:
      raise TicketPlaceWasReservedForAnotherLinePoint("this place was reserved for a request with another line point")

  def number_of_ticket_places_reserved_in_this_book(self, book_identity: int) -> int:
    with self._connection() as connection:
      return connection.execute("SELECT COUNT(*) FROM reserved_ticket_places WHERE book_identity = ?", (encode_field_element_as_wire_text(book_identity),)).fetchone()[0]

  def forget_this_book(self, book_identity: int) -> None:
    with self._write_transaction() as connection:
      connection.execute("DELETE FROM reserved_ticket_places WHERE book_identity = ?", (encode_field_element_as_wire_text(book_identity),))
