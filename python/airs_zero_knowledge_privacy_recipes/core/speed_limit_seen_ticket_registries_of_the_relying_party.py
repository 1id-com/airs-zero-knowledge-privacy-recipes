"""The memory of a relying party for recipe R4 "Speed Limit" (draft Section 5.4, contract RC-25): which tickets it has seen in which period, and which agent keys it has recovered.

For each EPOCH (the number e of the relation: one scope, that is one origin, and one period) the registry keeps
  - for each ticket that was accepted: its first use, the point (x, y) of the line y = k + a1 * x that the use gave;
  - the keys that were recovered from an earlier reuse of a ticket (the "recovered agent keys" of that epoch).
The use of a ticket is ONE atomic step: check whether the ticket was seen, and record it (a unique key in a database, a lock in memory). Of any number of simultaneous callers with one
ticket, exactly one gets `first_use_of_this_ticket_was_recorded`; this is the atomic spent set of gate C3.3.
What a new use of an already seen ticket means:
  - the same point (x, y): an IDENTICAL REPEAT of one request. It gives no second point, no key is recovered, and the use is refused (RC-25 test 4);
  - another x: a SECOND POINT of one line. a1 = (y1 - y2) / (x1 - x2) and k = y1 - a1 * x1, accepted only when H(rate_ticket, a1) equals the ticket; the key is recorded as recovered, so
    that every other ticket of that agent in that epoch is recognised from then on (one hash for each recovered key), and the use is refused;
  - the same x with another y: the two uses cannot both come from valid proofs (one ticket fixes the key and the slope); the use is refused as inconsistent.
Servers that cannot compare at once each hold their own registry; `export_every_record_for_comparison_with_another_registry` and
`import_the_records_of_another_registry_and_return_the_newly_recovered_keys` let them reconcile later, and the reconciliation recovers the key of an agent that used one ticket at two
servers (each of which accepted it, since each saw it for the first time).
Memory use is one record for each accepted ticket of an epoch; a relying party forgets an epoch when its period is over (`forget_everything_about_one_epoch`).
"""
from __future__ import annotations

import abc
import contextlib
import os
import sqlite3
import threading
from pathlib import Path
from typing import Any, Dict, Iterator, List, Mapping, NamedTuple, Optional, Tuple, Union

from .protocol_conventions_and_encodings import decode_field_element_from_wire_text, encode_field_element_as_wire_text
from .speed_limit_tickets_and_the_tripwire import (TwoPointsDoNotRevealTheKeyOfOneTicket, presentation_was_made_with_this_recovered_agent_key,
                                                   recover_the_agent_key_from_two_points_of_one_ticket)

OUTCOME_FIRST_USE_OF_THIS_TICKET_WAS_RECORDED = "first_use_of_this_ticket_was_recorded"
OUTCOME_IDENTICAL_REPEAT_OF_AN_EARLIER_USE_GIVES_NO_SECOND_POINT = "identical_repeat_of_an_earlier_use_gives_no_second_point"
OUTCOME_SECOND_POINT_OF_ONE_TICKET_RECOVERED_THE_AGENT_KEY = "second_point_of_one_ticket_recovered_the_agent_key"
OUTCOME_SAME_LINE_POINT_WITH_ANOTHER_LINE_VALUE_IS_INCONSISTENT = "same_line_point_with_another_line_value_is_inconsistent"
ALL_OUTCOME_NAMES = (OUTCOME_FIRST_USE_OF_THIS_TICKET_WAS_RECORDED, OUTCOME_IDENTICAL_REPEAT_OF_AN_EARLIER_USE_GIVES_NO_SECOND_POINT,
                     OUTCOME_SECOND_POINT_OF_ONE_TICKET_RECOVERED_THE_AGENT_KEY, OUTCOME_SAME_LINE_POINT_WITH_ANOTHER_LINE_VALUE_IS_INCONSISTENT)


class TicketUseRecordingOutcome(NamedTuple):
  """outcome_name: one of ALL_OUTCOME_NAMES. recovered_agent_key: the key (a field element) when, and only when, this use was a second point that recovered it (the key is
  recovered again, with the same value, by every further use of that ticket at another x)."""
  outcome_name: str
  recovered_agent_key: Optional[int]


def decide_what_a_use_of_a_ticket_means_given_its_first_recorded_use(
    ticket: int, line_point: int, line_value: int, first_recorded_use_as_point_and_value_or_none: Optional[Tuple[int, int]]) -> TicketUseRecordingOutcome:
  """The decision, written once for every storage: nothing here touches a store. The caller does the check and the record in one atomic step."""
  if first_recorded_use_as_point_and_value_or_none is None:
    return TicketUseRecordingOutcome(OUTCOME_FIRST_USE_OF_THIS_TICKET_WAS_RECORDED, None)
  first_line_point, first_line_value = first_recorded_use_as_point_and_value_or_none
  if first_line_point == line_point:
    if first_line_value == line_value:
      return TicketUseRecordingOutcome(OUTCOME_IDENTICAL_REPEAT_OF_AN_EARLIER_USE_GIVES_NO_SECOND_POINT, None)
    return TicketUseRecordingOutcome(OUTCOME_SAME_LINE_POINT_WITH_ANOTHER_LINE_VALUE_IS_INCONSISTENT, None)
  try:
    recovered = recover_the_agent_key_from_two_points_of_one_ticket(ticket, (first_line_point, first_line_value), (line_point, line_value))
  except TwoPointsDoNotRevealTheKeyOfOneTicket:
    # two valid proofs of one ticket always lie on one line of that ticket; points that do not are not both from valid proofs, so no key is recovered and the use is refused
    return TicketUseRecordingOutcome(OUTCOME_SAME_LINE_POINT_WITH_ANOTHER_LINE_VALUE_IS_INCONSISTENT, None)
  return TicketUseRecordingOutcome(OUTCOME_SECOND_POINT_OF_ONE_TICKET_RECOVERED_THE_AGENT_KEY, recovered.agent_key)


class SeenTicketRegistry(abc.ABC):
  """Where a relying party remembers the tickets of recipe R4. A database-backed implementation must make `record_the_use_of_a_ticket_in_one_atomic_step` ONE atomic step across
  every process that serves the same relying party (a unique key and a transaction that takes the write lock first)."""

  @abc.abstractmethod
  def record_the_use_of_a_ticket_in_one_atomic_step(self, epoch: int, ticket: int, line_point: int, line_value: int) -> TicketUseRecordingOutcome:
    """Looks the ticket up in this epoch and records the use according to `decide_what_a_use_of_a_ticket_means_given_its_first_recorded_use`; a recovered key is recorded as well."""

  @abc.abstractmethod
  def list_the_recovered_agent_keys_of_one_epoch(self, epoch: int) -> List[int]:
    """The keys recovered so far in this epoch, oldest first."""

  @abc.abstractmethod
  def export_every_record_for_comparison_with_another_registry(self) -> Dict[str, List[Dict[str, str]]]:
    """All records as JSON-ready dictionaries of wire texts: `seen_tickets` (epoch, ticket, line_point, line_value) and `recovered_agent_keys` (epoch, agent_key)."""

  @abc.abstractmethod
  def import_the_records_of_another_registry_and_return_the_newly_recovered_keys(self, exported_records: Mapping[str, Any]) -> List[Tuple[int, int]]:
    """Merges the records of another registry of the SAME relying party (one atomic step). A seen ticket that this registry knew with another point recovers the key; keys of the
    other registry are taken over as they are. Returns (epoch, agent_key) of every key that this registry did not have before."""

  @abc.abstractmethod
  def forget_everything_about_one_epoch(self, epoch: int) -> None:
    """Removes the seen tickets and the recovered keys of one epoch (its period is over)."""

  def presentation_belongs_to_an_agent_whose_key_was_recovered(self, epoch: int, ticket: int, line_point: int, line_value: int) -> bool:
    """RC-25 test (banned agent): True when one of the recovered keys of this epoch makes this ticket and this point: H(rate_ticket, (y - kb) / x) equals the ticket."""
    return any(presentation_was_made_with_this_recovered_agent_key(recovered_key, ticket, line_point, line_value) for recovered_key in self.list_the_recovered_agent_keys_of_one_epoch(epoch))


def parse_exported_records_of_a_seen_ticket_registry_or_raise(
    exported_records: Mapping[str, Any]) -> Tuple[List[Tuple[int, int, int, int]], List[Tuple[int, int]]]:
  """Strict: exactly the two members, each a list of dictionaries with exactly the expected members, every value the wire text of a canonical field element. Returns the seen
  tickets as (epoch, ticket, line_point, line_value) and the recovered keys as (epoch, agent_key)."""
  if not (isinstance(exported_records, Mapping) and set(exported_records.keys()) == {"seen_tickets", "recovered_agent_keys"}):
    raise ValueError("the records must be an object with exactly the members seen_tickets and recovered_agent_keys")
  seen_ticket_records = exported_records["seen_tickets"]
  recovered_key_records = exported_records["recovered_agent_keys"]
  if not (isinstance(seen_ticket_records, list) and isinstance(recovered_key_records, list)):
    raise ValueError("seen_tickets and recovered_agent_keys must be lists")
  seen_tickets: List[Tuple[int, int, int, int]] = []
  for record in seen_ticket_records:
    if not (isinstance(record, Mapping) and set(record.keys()) == {"epoch", "ticket", "line_point", "line_value"}):
      raise ValueError("a seen ticket record must have exactly the members epoch, ticket, line_point and line_value")
    seen_tickets.append((decode_field_element_from_wire_text(record["epoch"], "epoch"), decode_field_element_from_wire_text(record["ticket"], "ticket"),
                         decode_field_element_from_wire_text(record["line_point"], "line_point"), decode_field_element_from_wire_text(record["line_value"], "line_value")))
  recovered_keys: List[Tuple[int, int]] = []
  for record in recovered_key_records:
    if not (isinstance(record, Mapping) and set(record.keys()) == {"epoch", "agent_key"}):
      raise ValueError("a recovered agent key record must have exactly the members epoch and agent_key")
    recovered_keys.append((decode_field_element_from_wire_text(record["epoch"], "epoch"), decode_field_element_from_wire_text(record["agent_key"], "agent_key")))
  return seen_tickets, recovered_keys


class SeenTicketRegistryHeldInProcessMemory(SeenTicketRegistry):
  """For tests, demonstrations and single-process services. Thread-safe. Forgets everything when the process ends (a relying party that must not forget a recovered key keeps it
  in `SeenTicketRegistryStoredInSqliteDatabase`)."""

  def __init__(self) -> None:
    self._lock = threading.Lock()
    self._first_use_by_epoch_and_ticket: Dict[Tuple[int, int], Tuple[int, int]] = {}
    self._recovered_keys_by_epoch: Dict[int, List[int]] = {}

  def record_the_use_of_a_ticket_in_one_atomic_step(self, epoch: int, ticket: int, line_point: int, line_value: int) -> TicketUseRecordingOutcome:
    with self._lock:
      return self._record_while_holding_the_lock(epoch, ticket, line_point, line_value)

  def _record_while_holding_the_lock(self, epoch: int, ticket: int, line_point: int, line_value: int) -> TicketUseRecordingOutcome:
    outcome = decide_what_a_use_of_a_ticket_means_given_its_first_recorded_use(ticket, line_point, line_value, self._first_use_by_epoch_and_ticket.get((epoch, ticket)))
    if outcome.outcome_name == OUTCOME_FIRST_USE_OF_THIS_TICKET_WAS_RECORDED:
      self._first_use_by_epoch_and_ticket[(epoch, ticket)] = (line_point, line_value)
    elif outcome.recovered_agent_key is not None:
      self._remember_the_recovered_key_while_holding_the_lock(epoch, outcome.recovered_agent_key)
    return outcome

  def _remember_the_recovered_key_while_holding_the_lock(self, epoch: int, agent_key: int) -> None:
    keys_of_the_epoch = self._recovered_keys_by_epoch.setdefault(epoch, [])
    if agent_key not in keys_of_the_epoch:
      keys_of_the_epoch.append(agent_key)

  def _every_recovered_key_in_order_while_holding_the_lock(self) -> List[Tuple[int, int]]:
    return [(epoch, key) for epoch, keys in self._recovered_keys_by_epoch.items() for key in keys]

  def list_the_recovered_agent_keys_of_one_epoch(self, epoch: int) -> List[int]:
    with self._lock:
      return list(self._recovered_keys_by_epoch.get(epoch, []))

  def export_every_record_for_comparison_with_another_registry(self) -> Dict[str, List[Dict[str, str]]]:
    with self._lock:
      return {
        "seen_tickets": [{"epoch": encode_field_element_as_wire_text(epoch), "ticket": encode_field_element_as_wire_text(ticket), "line_point": encode_field_element_as_wire_text(point),
                          "line_value": encode_field_element_as_wire_text(value)} for (epoch, ticket), (point, value) in self._first_use_by_epoch_and_ticket.items()],
        "recovered_agent_keys": [{"epoch": encode_field_element_as_wire_text(epoch), "agent_key": encode_field_element_as_wire_text(key)}
                                 for epoch, key in self._every_recovered_key_in_order_while_holding_the_lock()]}

  def import_the_records_of_another_registry_and_return_the_newly_recovered_keys(self, exported_records: Mapping[str, Any]) -> List[Tuple[int, int]]:
    seen_tickets, recovered_keys = parse_exported_records_of_a_seen_ticket_registry_or_raise(exported_records)  # the whole input is checked before anything is changed
    with self._lock:
      keys_known_before = set(self._every_recovered_key_in_order_while_holding_the_lock())
      for epoch, ticket, line_point, line_value in seen_tickets:
        self._record_while_holding_the_lock(epoch, ticket, line_point, line_value)
      for epoch, agent_key in recovered_keys:
        self._remember_the_recovered_key_while_holding_the_lock(epoch, agent_key)
      return [pair for pair in self._every_recovered_key_in_order_while_holding_the_lock() if pair not in keys_known_before]

  def forget_everything_about_one_epoch(self, epoch: int) -> None:
    with self._lock:
      for key in [key for key in self._first_use_by_epoch_and_ticket if key[0] == epoch]:
        del self._first_use_by_epoch_and_ticket[key]
      self._recovered_keys_by_epoch.pop(epoch, None)

  def number_of_tickets_currently_remembered(self) -> int:
    with self._lock:
      return len(self._first_use_by_epoch_and_ticket)


class SeenTicketRegistryStoredInSqliteDatabase(SeenTicketRegistry):
  """One SQLite file (created readable by its owner only). Every change runs in one `BEGIN IMMEDIATE` transaction, so two simultaneous callers - threads of one process or separate
  processes - are decided one after the other and exactly one of them records the first use of a ticket. Values are stored as the wire texts of field elements."""

  def __init__(self, database_path: Union[str, "os.PathLike[str]"]) -> None:
    self._database_path = Path(database_path).expanduser()
    self._database_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    self._write_lock = threading.Lock()
    if not self._database_path.exists():
      os.close(os.open(str(self._database_path), os.O_WRONLY | os.O_CREAT, 0o600))
    with self._connection() as connection:
      connection.executescript("""
        CREATE TABLE IF NOT EXISTS seen_tickets (
          epoch TEXT NOT NULL, ticket TEXT NOT NULL, line_point TEXT NOT NULL, line_value TEXT NOT NULL,
          PRIMARY KEY (epoch, ticket));
        CREATE TABLE IF NOT EXISTS recovered_agent_keys (
          sequence_number INTEGER PRIMARY KEY AUTOINCREMENT, epoch TEXT NOT NULL, agent_key TEXT NOT NULL,
          UNIQUE (epoch, agent_key));
      """)

  def __repr__(self) -> str:
    return f"SeenTicketRegistryStoredInSqliteDatabase(database_path={str(self._database_path)!r})"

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

  def _record_inside_the_transaction(self, connection: sqlite3.Connection, epoch: int, ticket: int, line_point: int, line_value: int) -> TicketUseRecordingOutcome:
    epoch_text, ticket_text = encode_field_element_as_wire_text(epoch), encode_field_element_as_wire_text(ticket)
    row = connection.execute("SELECT line_point, line_value FROM seen_tickets WHERE epoch = ? AND ticket = ?", (epoch_text, ticket_text)).fetchone()
    first_use = None if row is None else (decode_field_element_from_wire_text(row["line_point"], "stored line point"), decode_field_element_from_wire_text(row["line_value"], "stored line value"))
    outcome = decide_what_a_use_of_a_ticket_means_given_its_first_recorded_use(ticket, line_point, line_value, first_use)
    if outcome.outcome_name == OUTCOME_FIRST_USE_OF_THIS_TICKET_WAS_RECORDED:
      connection.execute("INSERT INTO seen_tickets (epoch, ticket, line_point, line_value) VALUES (?, ?, ?, ?)",
                         (epoch_text, ticket_text, encode_field_element_as_wire_text(line_point), encode_field_element_as_wire_text(line_value)))
    elif outcome.recovered_agent_key is not None:
      self._remember_the_recovered_key_inside_the_transaction(connection, epoch, outcome.recovered_agent_key)
    return outcome

  def _remember_the_recovered_key_inside_the_transaction(self, connection: sqlite3.Connection, epoch: int, agent_key: int) -> None:
    connection.execute("INSERT OR IGNORE INTO recovered_agent_keys (epoch, agent_key) VALUES (?, ?)", (encode_field_element_as_wire_text(epoch), encode_field_element_as_wire_text(agent_key)))

  def _every_recovered_key_in_order_inside_the_transaction(self, connection: sqlite3.Connection) -> List[Tuple[int, int]]:
    return [(decode_field_element_from_wire_text(row["epoch"], "stored epoch"), decode_field_element_from_wire_text(row["agent_key"], "stored agent key"))
            for row in connection.execute("SELECT epoch, agent_key FROM recovered_agent_keys ORDER BY sequence_number").fetchall()]

  def record_the_use_of_a_ticket_in_one_atomic_step(self, epoch: int, ticket: int, line_point: int, line_value: int) -> TicketUseRecordingOutcome:
    with self._write_transaction() as connection:
      return self._record_inside_the_transaction(connection, epoch, ticket, line_point, line_value)

  def list_the_recovered_agent_keys_of_one_epoch(self, epoch: int) -> List[int]:
    with self._connection() as connection:
      rows = connection.execute("SELECT agent_key FROM recovered_agent_keys WHERE epoch = ? ORDER BY sequence_number", (encode_field_element_as_wire_text(epoch),)).fetchall()
    return [decode_field_element_from_wire_text(row["agent_key"], "stored agent key") for row in rows]

  def export_every_record_for_comparison_with_another_registry(self) -> Dict[str, List[Dict[str, str]]]:
    with self._connection() as connection:
      seen = connection.execute("SELECT epoch, ticket, line_point, line_value FROM seen_tickets ORDER BY epoch, ticket").fetchall()
      keys = connection.execute("SELECT epoch, agent_key FROM recovered_agent_keys ORDER BY sequence_number").fetchall()
    return {"seen_tickets": [{"epoch": row["epoch"], "ticket": row["ticket"], "line_point": row["line_point"], "line_value": row["line_value"]} for row in seen],
            "recovered_agent_keys": [{"epoch": row["epoch"], "agent_key": row["agent_key"]} for row in keys]}

  def import_the_records_of_another_registry_and_return_the_newly_recovered_keys(self, exported_records: Mapping[str, Any]) -> List[Tuple[int, int]]:
    seen_tickets, recovered_keys = parse_exported_records_of_a_seen_ticket_registry_or_raise(exported_records)  # the whole input is checked before anything is changed
    with self._write_transaction() as connection:
      keys_known_before = set(self._every_recovered_key_in_order_inside_the_transaction(connection))
      for epoch, ticket, line_point, line_value in seen_tickets:
        self._record_inside_the_transaction(connection, epoch, ticket, line_point, line_value)
      for epoch, agent_key in recovered_keys:
        self._remember_the_recovered_key_inside_the_transaction(connection, epoch, agent_key)
      return [pair for pair in self._every_recovered_key_in_order_inside_the_transaction(connection) if pair not in keys_known_before]

  def forget_everything_about_one_epoch(self, epoch: int) -> None:
    epoch_text = encode_field_element_as_wire_text(epoch)
    with self._write_transaction() as connection:
      connection.execute("DELETE FROM seen_tickets WHERE epoch = ?", (epoch_text,))
      connection.execute("DELETE FROM recovered_agent_keys WHERE epoch = ?", (epoch_text,))


# One registry per process, used when a verifier is not given one: a safety net, so that the default behaviour already refuses a reused ticket.
DEFAULT_SEEN_TICKET_REGISTRY_FOR_THIS_PROCESS = SeenTicketRegistryHeldInProcessMemory()
