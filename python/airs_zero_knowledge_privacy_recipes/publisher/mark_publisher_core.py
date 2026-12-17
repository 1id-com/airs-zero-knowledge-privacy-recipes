"""The reference Mark Publisher (draft Section 5.8 "Invisible Reputation"; contract RC-22; decision F42).

A Mark Publisher takes signed MARKS from relying parties (the issuers), keeps them in a list, and signs the root of the list. A mark is a note against a ticket number: the publisher
does not know whose ticket it is, and it never learns of any agent. This module is the whole service minus HTTP (mark_publisher_wsgi_application.py puts the HTTP face on it).

What it guarantees (each is tested by gate C4.3):
  - the AUTHENTICATION of a mark is its signature: a mark is taken only when it verifies under a public key that the issuer key directory holds for the issuer named in the mark;
  - an issuer's OWN scope only: the origin of the scope string is the issuer (an issuer cannot mark a visit to somebody else);
  - the reason decides the list: a list is a BAD list or a GOOD list, and takes only marks whose reason is in its catalogue (the reason is signed, so a bad mark cannot be replayed as praise);
  - ONE ACTIVE MARK PER TICKET: a different mark for a ticket that has an active mark is refused, so one misdeed counts once; the identical signed text again changes nothing;
  - a mark that is withdrawn (by the issuer's signed withdrawal) or that expired is never taken again (its digest is remembered), but the issuer may post a corrected mark;
  - every change (a mark added, withdrawn or expired) makes a new list version and a new signed marks root (Ed25519, own format text), appended to a hash-chained public log; re-signing
    the unchanged root later (`reissue_current_signed_marks_root`) keeps the version and only moves the time; `maintain_marks_list` does the sweep of expired marks and the re-signing;
  - the published list holds the marks as received and nothing else: no agent identifier, no account, no secret.

Expiry takes effect at the next signed root, not at the instant: a mark that has expired still counts while it is in the root that a relying party accepts, so an operator calls
`maintain_marks_list` at least as often as the relying parties' window (rule 4 of the draft; 24 hours by default; hourly is typical).

Storage is one SQLite file. Every change runs in one `BEGIN IMMEDIATE` transaction, so two simultaneous requests are decided one after the other, also across processes.
"""
from __future__ import annotations

import contextlib
import json
import os
import re
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, NamedTuple, Optional, Tuple, Union

from airs_zero_knowledge_privacy_recipes.core.mark_signatures_and_issuer_key_directories import (IssuerKeyDirectory, IssuerSignatureError,
                                                                                                 mark_is_signed_by_one_of_the_issuers_public_keys,
                                                                                                 parse_one_withdrawal_from_a_json_value_strictly,
                                                                                                 withdrawal_is_signed_by_one_of_the_issuers_public_keys)
from airs_zero_knowledge_privacy_recipes.core.protocol_conventions_and_encodings import PROTOCOL_CONVENTIONS, encode_field_element_as_wire_text
from airs_zero_knowledge_privacy_recipes.core.public_log_chain import EMPTY_LOG_HASH_HEXADECIMAL, compute_public_log_entry_hash_hexadecimal
from airs_zero_knowledge_privacy_recipes.core.recipe_definitions_and_circuit_parameter_files import ALLOWED_CLOCK_SKEW_IN_SECONDS
from airs_zero_knowledge_privacy_recipes.core.reputation_marks_and_published_marks_lists import (LIST_KIND_BAD, LIST_KIND_GOOD, MARKS_LIST_NAME_PATTERN,
                                                                                                  MAXIMUM_WEIGHT_OF_ONE_MARK, MarkError, PublishedMarksList, ReputationMark,
                                                                                                  check_that_text_is_a_canonical_scope_string_and_return_its_origin,
                                                                                                  compute_identity_of_a_mark_as_sha256_hexadecimal_of_its_signed_text,
                                                                                                  compute_root_of_the_marks_tree_of_marks,
                                                                                                  convert_expires_date_text_to_unix_seconds_of_midnight_utc,
                                                                                                  convert_issuer_origin_text_to_issuer_field_element,
                                                                                                  decide_which_list_a_reason_belongs_to,
                                                                                                  parse_one_reputation_mark_from_a_json_value_strictly,
                                                                                                  render_one_reputation_mark_as_a_json_object, render_published_marks_list_text)
from airs_zero_knowledge_privacy_recipes.core.signed_marks_root_records import create_signed_marks_root_record
from airs_zero_knowledge_privacy_recipes.core.signed_root_records import derive_public_key_hexadecimal_from_signing_seed_hexadecimal

SECONDS_PER_DAY = 86400
MARK_REFUSAL_REASON_CODES = ("list_unknown", "mark_malformed", "reason_not_for_this_list", "scope_is_not_the_issuers_own", "weight_not_allowed", "mark_already_expired",
                             "expiry_too_far_in_the_future", "issuer_unknown", "signature_invalid", "mark_was_withdrawn", "mark_ticket_already_has_an_active_mark",
                             "issuer_quota_reached", "marks_list_is_full")
WITHDRAWAL_REFUSAL_REASON_CODES = ("list_unknown", "withdrawal_malformed", "withdrawal_time_invalid", "mark_unknown", "issuer_unknown", "signature_invalid")
_SUPPORTED_MARKS_TREE_DEPTHS = tuple(int(entry["marks_tree_depth"]) for entry in PROTOCOL_CONVENTIONS["reputation"]["capacity_classes"])
_STATUS_ACTIVE = "active"
_STATUS_WITHDRAWN = "withdrawn"
_STATUS_EXPIRED = "expired"


class MarkPublisherKeyDoesNotMatchTheDatabase(Exception):
  """The database was created by a publisher with another signing key (see ListPublisher: a silent key change would split the history of every list)."""


class MarkRefused(Exception):
  """The publisher does not take the mark. `reason_code` is one of MARK_REFUSAL_REASON_CODES; the message names no secret."""

  def __init__(self, reason_code: str, message: str):
    super().__init__(f"{reason_code}: {message}")
    self.reason_code = reason_code
    self.message = message


class WithdrawalRefused(Exception):
  """The publisher does not take the withdrawal. `reason_code` is one of WITHDRAWAL_REFUSAL_REASON_CODES."""

  def __init__(self, reason_code: str, message: str):
    super().__init__(f"{reason_code}: {message}")
    self.reason_code = reason_code
    self.message = message


class MarksListDefinition(NamedTuple):
  """list_name: the public name (pattern of the specification). marks_tree_depth: 4 (up to 16 marks) or 6 (up to 64 marks), the capacity classes of the circuits. list_kind: "bad" or
  "good": the catalogue of reasons that the list takes. maximum_weight_of_one_mark: 1 to 255. maximum_mark_lifetime_in_days: the farthest expiry date that is taken.
  maximum_active_marks_per_issuer: None or a quota that stops one issuer from filling the list."""
  list_name: str
  marks_tree_depth: int
  list_kind: str
  maximum_weight_of_one_mark: int = MAXIMUM_WEIGHT_OF_ONE_MARK
  maximum_mark_lifetime_in_days: int = 400
  maximum_active_marks_per_issuer: Optional[int] = None
  description_text: str = ""


class MarksListSummary(NamedTuple):
  list_name: str
  list_version: int
  mark_count: int
  list_kind: str
  marks_tree_depth: int
  maximum_weight_of_one_mark: int
  description_text: str
  current_signed_root_issued_at: int


class MarkOutcome(NamedTuple):
  """The mark is on the list (`mark_was_new` False: it was already there and nothing changed). position: its place in the published list of this version."""
  mark_digest_hexadecimal: str
  mark_was_new: bool
  position: int
  list_version: int
  signed_marks_root_record: Dict[str, Any]


class WithdrawalOutcome(NamedTuple):
  """`withdrawal_changed_the_list` False: the mark was already gone (an earlier withdrawal or an expiry) and nothing changed."""
  withdrawal_changed_the_list: bool
  list_version: int
  signed_marks_root_record: Dict[str, Any]


def load_or_create_mark_publisher_signing_seed_from_key_file(key_file_path: Union[str, "os.PathLike[str]"]) -> str:
  """The Ed25519 signing seed of the mark publisher: 64 lowercase hexadecimal digits and a line feed in an owner-only file, created once (O_EXCL, mode 0600)."""
  path = Path(key_file_path).expanduser()
  if path.exists():
    if os.name == "posix" and (path.stat().st_mode & 0o077) != 0:
      raise PermissionError("the mark publisher key file can be read by other users: restrict it to its owner (chmod 600) and try again")
    text = path.read_text(encoding="ascii")
    if re.fullmatch(r"[0-9a-f]{64}\n", text) is None:
      raise ValueError("the mark publisher key file is not 64 lowercase hexadecimal digits and one line feed")
    return text.strip()
  path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
  seed = os.urandom(32).hex()
  descriptor = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
  with os.fdopen(descriptor, "w", encoding="ascii") as handle:
    handle.write(seed + "\n")
  return seed


class MarkPublisher:
  """The reference Mark Publisher. One instance per database file; safe to share between threads (and the database between processes)."""

  def __init__(self, database_path: Union[str, "os.PathLike[str]"], publisher_signing_seed_hexadecimal: str, issuer_key_directory: IssuerKeyDirectory,
               clock_returning_unix_seconds: Callable[[], float] = time.time):
    if not isinstance(issuer_key_directory, IssuerKeyDirectory):
      raise TypeError("issuer_key_directory must be an IssuerKeyDirectory: the publisher believes only the keys that it holds")
    self._database_path = Path(database_path).expanduser()
    self._database_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    self._signing_seed_hexadecimal = publisher_signing_seed_hexadecimal
    self.publisher_public_key_hexadecimal = derive_public_key_hexadecimal_from_signing_seed_hexadecimal(publisher_signing_seed_hexadecimal)
    self._issuer_key_directory = issuer_key_directory
    self._clock = clock_returning_unix_seconds
    self._write_lock = threading.Lock()
    if not self._database_path.exists():
      os.close(os.open(str(self._database_path), os.O_WRONLY | os.O_CREAT, 0o600))
    self._create_tables_if_absent()
    with self._write_transaction() as connection:
      stored_key_row = connection.execute("SELECT value FROM publisher_meta WHERE name = 'publisher_public_key'").fetchone()
      if stored_key_row is None:
        connection.execute("INSERT INTO publisher_meta (name, value) VALUES ('publisher_public_key', ?)", (self.publisher_public_key_hexadecimal,))
      elif stored_key_row["value"] != self.publisher_public_key_hexadecimal:
        raise MarkPublisherKeyDoesNotMatchTheDatabase("this database belongs to a mark publisher with another signing key")

  def __repr__(self) -> str:
    return f"MarkPublisher(database_path={str(self._database_path)!r}, publisher_public_key_hexadecimal={self.publisher_public_key_hexadecimal!r})"

  # ------------------------------------------------------------------ storage plumbing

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

  def _create_tables_if_absent(self) -> None:
    with self._connection() as connection:
      connection.executescript("""
        CREATE TABLE IF NOT EXISTS marks_lists (
          list_name TEXT PRIMARY KEY, marks_tree_depth INTEGER NOT NULL, list_kind TEXT NOT NULL, maximum_weight_of_one_mark INTEGER NOT NULL,
          maximum_mark_lifetime_in_days INTEGER NOT NULL, maximum_active_marks_per_issuer INTEGER, description_text TEXT NOT NULL, current_version INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS marks (
          list_name TEXT NOT NULL, mark_digest TEXT NOT NULL, ticket TEXT NOT NULL, scope TEXT NOT NULL, challenge TEXT NOT NULL, weight INTEGER NOT NULL, reason TEXT NOT NULL,
          issuer TEXT NOT NULL, expires TEXT NOT NULL, signature TEXT NOT NULL, status TEXT NOT NULL, accepted_sequence INTEGER NOT NULL,
          accepted_in_version INTEGER NOT NULL, ended_in_version INTEGER,
          PRIMARY KEY (list_name, mark_digest));
        CREATE UNIQUE INDEX IF NOT EXISTS one_active_mark_per_ticket ON marks (list_name, ticket) WHERE status = 'active';
        CREATE TABLE IF NOT EXISTS published_versions (list_name TEXT NOT NULL, list_version INTEGER NOT NULL, published_marks_list_text TEXT NOT NULL, PRIMARY KEY (list_name, list_version));
        CREATE TABLE IF NOT EXISTS signed_marks_root_log (
          list_name TEXT NOT NULL, sequence_number INTEGER NOT NULL, signed_marks_root_record_json TEXT NOT NULL, previous_entry_hash TEXT NOT NULL, entry_hash TEXT NOT NULL,
          PRIMARY KEY (list_name, sequence_number));
        CREATE TABLE IF NOT EXISTS publisher_meta (name TEXT PRIMARY KEY, value TEXT NOT NULL);
      """)

  # ------------------------------------------------------------------ lists

  def create_marks_list_if_absent(self, definition: MarksListDefinition) -> bool:
    """Creates the list at version 1 with no marks, signs its first root and logs it. Returns True when it was created, False when a list of that name exists (it is then NOT changed)."""
    if not (isinstance(definition.list_name, str) and MARKS_LIST_NAME_PATTERN.match(definition.list_name)):
      raise ValueError("the list name does not match the list name pattern of the specification")
    if definition.marks_tree_depth not in _SUPPORTED_MARKS_TREE_DEPTHS:
      raise ValueError(f"marks_tree_depth must be one of the capacity classes of the circuits: {_SUPPORTED_MARKS_TREE_DEPTHS}")
    if definition.list_kind not in (LIST_KIND_BAD, LIST_KIND_GOOD):
      raise ValueError("list_kind must be 'bad' or 'good'")
    if not (isinstance(definition.maximum_weight_of_one_mark, int) and not isinstance(definition.maximum_weight_of_one_mark, bool) and 1 <= definition.maximum_weight_of_one_mark <= MAXIMUM_WEIGHT_OF_ONE_MARK):
      raise ValueError(f"maximum_weight_of_one_mark must be an integer from 1 to {MAXIMUM_WEIGHT_OF_ONE_MARK}")
    if not (isinstance(definition.maximum_mark_lifetime_in_days, int) and not isinstance(definition.maximum_mark_lifetime_in_days, bool) and 1 <= definition.maximum_mark_lifetime_in_days <= 3660):
      raise ValueError("maximum_mark_lifetime_in_days must be an integer from 1 to 3660")
    quota = definition.maximum_active_marks_per_issuer
    if quota is not None and not (isinstance(quota, int) and not isinstance(quota, bool) and 1 <= quota <= (1 << definition.marks_tree_depth)):
      raise ValueError("maximum_active_marks_per_issuer must be None or an integer from 1 to the capacity of the list")
    with self._write_transaction() as connection:
      if connection.execute("SELECT 1 FROM marks_lists WHERE list_name = ?", (definition.list_name,)).fetchone() is not None:
        return False
      connection.execute("INSERT INTO marks_lists (list_name, marks_tree_depth, list_kind, maximum_weight_of_one_mark, maximum_mark_lifetime_in_days, maximum_active_marks_per_issuer, "
                         "description_text, current_version) VALUES (?, ?, ?, ?, ?, ?, ?, 1)",
                         (definition.list_name, definition.marks_tree_depth, definition.list_kind, definition.maximum_weight_of_one_mark, definition.maximum_mark_lifetime_in_days,
                          definition.maximum_active_marks_per_issuer, definition.description_text))
      self._publish_a_version_of_the_active_marks(connection, definition, 1)
      return True

  def _load_definition_and_version(self, connection: sqlite3.Connection, list_name: Any, refusal_class: type) -> Tuple[MarksListDefinition, int]:
    row = connection.execute("SELECT * FROM marks_lists WHERE list_name = ?", (list_name,)).fetchone() if isinstance(list_name, str) else None
    if row is None:
      raise refusal_class("list_unknown", "the publisher has no marks list of that name")
    return (MarksListDefinition(row["list_name"], row["marks_tree_depth"], row["list_kind"], row["maximum_weight_of_one_mark"], row["maximum_mark_lifetime_in_days"],
                                row["maximum_active_marks_per_issuer"], row["description_text"]), row["current_version"])

  @staticmethod
  def _marks_of_a_row_set(rows: List[sqlite3.Row]) -> List[ReputationMark]:
    return [parse_one_reputation_mark_from_a_json_value_strictly({
      "ticket": row["ticket"], "scope": row["scope"], "challenge": row["challenge"], "weight": row["weight"], "reason": row["reason"], "issuer": row["issuer"],
      "expires": row["expires"], "signature": row["signature"]}) for row in rows]

  def _publish_a_version_of_the_active_marks(self, connection: sqlite3.Connection, definition: MarksListDefinition, list_version: int) -> Dict[str, Any]:
    """Builds the list file of the active marks (in the order in which they were accepted), signs and logs its root, and keeps the file for this version."""
    rows = connection.execute("SELECT * FROM marks WHERE list_name = ? AND status = ? ORDER BY accepted_sequence", (definition.list_name, _STATUS_ACTIVE)).fetchall()
    marks = self._marks_of_a_row_set(rows)
    published_marks_list = PublishedMarksList(definition.list_name, list_version, marks)
    record = create_signed_marks_root_record(self._signing_seed_hexadecimal, definition.list_name, list_version, len(marks), int(self._clock()), definition.marks_tree_depth,
                                             compute_root_of_the_marks_tree_of_marks(marks, definition.marks_tree_depth))
    connection.execute("INSERT INTO published_versions (list_name, list_version, published_marks_list_text) VALUES (?, ?, ?)",
                       (definition.list_name, list_version, render_published_marks_list_text(published_marks_list)))
    self._append_to_the_log(connection, definition.list_name, record)
    return record

  def _append_to_the_log(self, connection: sqlite3.Connection, list_name: str, record: Dict[str, Any]) -> None:
    last = connection.execute("SELECT sequence_number, entry_hash FROM signed_marks_root_log WHERE list_name = ? ORDER BY sequence_number DESC LIMIT 1", (list_name,)).fetchone()
    sequence_number = 1 if last is None else last["sequence_number"] + 1
    previous_hash = EMPTY_LOG_HASH_HEXADECIMAL if last is None else last["entry_hash"]
    connection.execute("INSERT INTO signed_marks_root_log (list_name, sequence_number, signed_marks_root_record_json, previous_entry_hash, entry_hash) VALUES (?, ?, ?, ?, ?)",
                       (list_name, sequence_number, json.dumps(record, sort_keys=True, separators=(",", ":")), previous_hash,
                        compute_public_log_entry_hash_hexadecimal(previous_hash, sequence_number, record)))

  def _end_the_marks_that_have_expired(self, connection: sqlite3.Connection, definition: MarksListDefinition, ending_version: int, now: int) -> int:
    """Marks every active mark whose expiry has come as expired in `ending_version`. Returns how many there were."""
    number_ended = 0
    for row in connection.execute("SELECT mark_digest, expires FROM marks WHERE list_name = ? AND status = ?", (definition.list_name, _STATUS_ACTIVE)).fetchall():
      if convert_expires_date_text_to_unix_seconds_of_midnight_utc(row["expires"]) <= now:
        connection.execute("UPDATE marks SET status = ?, ended_in_version = ? WHERE list_name = ? AND mark_digest = ?", (_STATUS_EXPIRED, ending_version, definition.list_name, row["mark_digest"]))
        number_ended += 1
    return number_ended

  def _position_of_a_mark_in_the_list(self, connection: sqlite3.Connection, list_name: str, mark_digest: str) -> int:
    rows = connection.execute("SELECT mark_digest FROM marks WHERE list_name = ? AND status = ? ORDER BY accepted_sequence", (list_name, _STATUS_ACTIVE)).fetchall()
    return [row["mark_digest"] for row in rows].index(mark_digest)

  # ------------------------------------------------------------------ taking a mark

  def accept_mark(self, list_name: str, mark_as_json_value: Any) -> MarkOutcome:
    """The intake of F42, in this order (the first failing rule decides the refusal; every rule that needs the issuer's key comes after the cheap rules, and every rule that looks at what
    the list holds comes after the signature, so that nobody without a valid issuer signature can probe what the list holds)."""
    now = int(self._clock())
    with self._write_transaction() as connection:
      definition, current_version = self._load_definition_and_version(connection, list_name, MarkRefused)
      try:
        mark = parse_one_reputation_mark_from_a_json_value_strictly(mark_as_json_value)
        convert_issuer_origin_text_to_issuer_field_element(mark.issuer_text)  # issuer number 0 is the value of padding (F17, F40)
      except MarkError as problem:
        raise MarkRefused("mark_malformed", str(problem)) from None
      try:
        reason_belongs_to = decide_which_list_a_reason_belongs_to(mark.reason)
      except MarkError as problem:
        raise MarkRefused("mark_malformed", str(problem)) from None
      if reason_belongs_to != definition.list_kind:
        raise MarkRefused("reason_not_for_this_list", f"this is a {definition.list_kind} list and the reason belongs to a {reason_belongs_to} list")
      if check_that_text_is_a_canonical_scope_string_and_return_its_origin(mark.scope_text) != mark.issuer_text:
        raise MarkRefused("scope_is_not_the_issuers_own", "the origin of the scope is not the issuer: an issuer marks only visits to itself")
      if not (1 <= mark.weight <= definition.maximum_weight_of_one_mark):
        raise MarkRefused("weight_not_allowed", f"the weight of a mark on this list is from 1 to {definition.maximum_weight_of_one_mark}")
      expires_at = convert_expires_date_text_to_unix_seconds_of_midnight_utc(mark.expires_date_text)
      if expires_at <= now:
        raise MarkRefused("mark_already_expired", "the expiry date of the mark has come")
      if expires_at - now > definition.maximum_mark_lifetime_in_days * SECONDS_PER_DAY:
        raise MarkRefused("expiry_too_far_in_the_future", f"a mark of this list lasts at most {definition.maximum_mark_lifetime_in_days} days")
      issuer_public_jwks = list(self._issuer_key_directory.public_keys_of_this_issuer(mark.issuer_text))
      if not issuer_public_jwks:
        raise MarkRefused("issuer_unknown", "the publisher holds no key for this issuer")
      if not mark_is_signed_by_one_of_the_issuers_public_keys(mark, issuer_public_jwks):
        raise MarkRefused("signature_invalid", "the signature does not verify under any key of the issuer")
      mark_digest = compute_identity_of_a_mark_as_sha256_hexadecimal_of_its_signed_text(mark)
      # The very same signed mark again: when it is on the list nothing changes (idempotent); when it was withdrawn it is not taken again (its digest is remembered). A mark of the same
      # digest cannot have expired: its expiry is part of what the digest covers and was judged above.
      same_digest_row = connection.execute("SELECT status FROM marks WHERE list_name = ? AND mark_digest = ?", (definition.list_name, mark_digest)).fetchone()
      if same_digest_row is not None and same_digest_row["status"] == _STATUS_ACTIVE:
        return MarkOutcome(mark_digest, False, self._position_of_a_mark_in_the_list(connection, definition.list_name, mark_digest), current_version,
                           json.loads(connection.execute("SELECT signed_marks_root_record_json FROM signed_marks_root_log WHERE list_name = ? ORDER BY sequence_number DESC LIMIT 1",
                                                         (definition.list_name,)).fetchone()[0]))
      if same_digest_row is not None:
        raise MarkRefused("mark_was_withdrawn", "this exact mark was withdrawn, and is not taken again; an issuer that corrects a mark sends a new one")
      # Marks of the list whose expiry has come are taken out BEFORE the ticket, quota and capacity rules are judged, so that room that has already come free is used. The sweep is
      # part of this transaction: it is undone if the mark is refused afterwards (`maintain_marks_list` makes it permanent).
      new_version = current_version + 1
      self._end_the_marks_that_have_expired(connection, definition, new_version, now)
      if connection.execute("SELECT 1 FROM marks WHERE list_name = ? AND ticket = ? AND status = ?", (definition.list_name, encode_field_element_as_wire_text(mark.ticket), _STATUS_ACTIVE)).fetchone() is not None:
        raise MarkRefused("mark_ticket_already_has_an_active_mark", "this ticket already has an active mark: one misdeed counts once; withdraw it first to correct it")
      quota = definition.maximum_active_marks_per_issuer
      if quota is not None and connection.execute("SELECT COUNT(*) FROM marks WHERE list_name = ? AND issuer = ? AND status = ?", (definition.list_name, mark.issuer_text, _STATUS_ACTIVE)).fetchone()[0] >= quota:
        raise MarkRefused("issuer_quota_reached", "this issuer already has as many active marks on the list as it may have")
      if connection.execute("SELECT COUNT(*) FROM marks WHERE list_name = ? AND status = ?", (definition.list_name, _STATUS_ACTIVE)).fetchone()[0] >= (1 << definition.marks_tree_depth):
        raise MarkRefused("marks_list_is_full", "the list has no free place until a mark expires or is withdrawn")
      next_sequence = connection.execute("SELECT COALESCE(MAX(accepted_sequence), 0) + 1 FROM marks WHERE list_name = ?", (definition.list_name,)).fetchone()[0]
      mark_as_published = render_one_reputation_mark_as_a_json_object(mark)
      connection.execute("INSERT INTO marks (list_name, mark_digest, ticket, scope, challenge, weight, reason, issuer, expires, signature, status, accepted_sequence, accepted_in_version) "
                         "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                         (definition.list_name, mark_digest, mark_as_published["ticket"], mark.scope_text, mark_as_published["challenge"], mark.weight, mark.reason, mark.issuer_text,
                          mark.expires_date_text, mark.signature_base64_text, _STATUS_ACTIVE, next_sequence, new_version))
      connection.execute("UPDATE marks_lists SET current_version = ? WHERE list_name = ?", (new_version, definition.list_name))
      record = self._publish_a_version_of_the_active_marks(connection, definition, new_version)
      return MarkOutcome(mark_digest, True, self._position_of_a_mark_in_the_list(connection, definition.list_name, mark_digest), new_version, record)

  # ------------------------------------------------------------------ taking a mark back

  def withdraw_mark(self, list_name: str, withdrawal_as_json_value: Any) -> WithdrawalOutcome:
    """The issuer takes back one of ITS OWN marks (a correction). The withdrawal names the mark by its digest and is signed under a key of that mark's issuer."""
    now = int(self._clock())
    with self._write_transaction() as connection:
      definition, current_version = self._load_definition_and_version(connection, list_name, WithdrawalRefused)
      try:
        withdrawal = parse_one_withdrawal_from_a_json_value_strictly(withdrawal_as_json_value)
      except IssuerSignatureError as problem:
        raise WithdrawalRefused("withdrawal_malformed", str(problem)) from None
      if withdrawal.withdrawn_at_unix_seconds - now > ALLOWED_CLOCK_SKEW_IN_SECONDS:
        raise WithdrawalRefused("withdrawal_time_invalid", "the withdrawal is dated later than this publisher's clock allows")
      row = connection.execute("SELECT status, issuer FROM marks WHERE list_name = ? AND mark_digest = ?", (definition.list_name, withdrawal.mark_digest_hexadecimal)).fetchone()
      if row is None or row["issuer"] != withdrawal.issuer_text:
        raise WithdrawalRefused("mark_unknown", "the list holds no mark of that issuer with that digest")  # the same answer for 'no such mark' and 'a mark of another issuer'
      issuer_public_jwks = list(self._issuer_key_directory.public_keys_of_this_issuer(withdrawal.issuer_text))
      if not issuer_public_jwks:
        raise WithdrawalRefused("issuer_unknown", "the publisher holds no key for this issuer")
      if not withdrawal_is_signed_by_one_of_the_issuers_public_keys(withdrawal, issuer_public_jwks):
        raise WithdrawalRefused("signature_invalid", "the signature does not verify under any key of the issuer")
      latest_record = json.loads(connection.execute("SELECT signed_marks_root_record_json FROM signed_marks_root_log WHERE list_name = ? ORDER BY sequence_number DESC LIMIT 1",
                                                    (definition.list_name,)).fetchone()[0])
      if row["status"] != _STATUS_ACTIVE:
        return WithdrawalOutcome(False, current_version, latest_record)
      new_version = current_version + 1
      connection.execute("UPDATE marks SET status = ?, ended_in_version = ? WHERE list_name = ? AND mark_digest = ?", (_STATUS_WITHDRAWN, new_version, definition.list_name, withdrawal.mark_digest_hexadecimal))
      self._end_the_marks_that_have_expired(connection, definition, new_version, now)
      connection.execute("UPDATE marks_lists SET current_version = ? WHERE list_name = ?", (new_version, definition.list_name))
      return WithdrawalOutcome(True, new_version, self._publish_a_version_of_the_active_marks(connection, definition, new_version))

  # ------------------------------------------------------------------ upkeep

  def maintain_marks_list(self, list_name: str) -> Dict[str, Any]:
    """The regular upkeep: takes the marks whose expiry has come out of the list and signs a NEW version when there were any; otherwise signs the unchanged root again with the time of
    now (same version). Returns the new signed marks root record. Call it at least as often as the relying parties' window."""
    now = int(self._clock())
    with self._write_transaction() as connection:
      definition, current_version = self._load_definition_and_version(connection, list_name, MarkRefused)
      new_version = current_version + 1
      if self._end_the_marks_that_have_expired(connection, definition, new_version, now) > 0:
        connection.execute("UPDATE marks_lists SET current_version = ? WHERE list_name = ?", (new_version, definition.list_name))
        return self._publish_a_version_of_the_active_marks(connection, definition, new_version)
      return self._reissue_the_current_record(connection, definition, current_version, now)

  def reissue_current_signed_marks_root(self, list_name: str) -> Dict[str, Any]:
    """Signs the unchanged current root again with the time of now (same version, same root) and logs it."""
    now = int(self._clock())
    with self._write_transaction() as connection:
      definition, current_version = self._load_definition_and_version(connection, list_name, MarkRefused)
      return self._reissue_the_current_record(connection, definition, current_version, now)

  def _reissue_the_current_record(self, connection: sqlite3.Connection, definition: MarksListDefinition, current_version: int, now: int) -> Dict[str, Any]:
    latest_record = json.loads(connection.execute("SELECT signed_marks_root_record_json FROM signed_marks_root_log WHERE list_name = ? ORDER BY sequence_number DESC LIMIT 1",
                                                  (definition.list_name,)).fetchone()[0])
    record = create_signed_marks_root_record(self._signing_seed_hexadecimal, definition.list_name, current_version, latest_record["mark_count"], now, definition.marks_tree_depth,
                                             int(latest_record["root"], 16))
    self._append_to_the_log(connection, definition.list_name, record)
    return record

  # ------------------------------------------------------------------ the public side (no agent is ever mentioned: the publisher knows none)

  def list_summaries(self) -> List[MarksListSummary]:
    summaries = []
    with self._connection() as connection:
      for row in connection.execute("SELECT * FROM marks_lists ORDER BY list_name").fetchall():
        record = json.loads(connection.execute("SELECT signed_marks_root_record_json FROM signed_marks_root_log WHERE list_name = ? ORDER BY sequence_number DESC LIMIT 1",
                                               (row["list_name"],)).fetchone()[0])
        summaries.append(MarksListSummary(row["list_name"], row["current_version"], record["mark_count"], row["list_kind"], row["marks_tree_depth"], row["maximum_weight_of_one_mark"],
                                          row["description_text"], record["issued_at"]))
    return summaries

  def get_current_signed_marks_root_record(self, list_name: str) -> Optional[Dict[str, Any]]:
    with self._connection() as connection:
      row = connection.execute("SELECT signed_marks_root_record_json FROM signed_marks_root_log WHERE list_name = ? ORDER BY sequence_number DESC LIMIT 1", (list_name,)).fetchone()
    return None if row is None else json.loads(row[0])

  def get_signed_marks_root_records_issued_at_or_after(self, list_name: str, earliest_issued_at_unix_seconds: int, maximum_number_of_records: int = 1000) -> Optional[List[Dict[str, Any]]]:
    """The records of the public log with issued_at >= the given time, oldest first, at most `maximum_number_of_records` (the NEWEST ones if there are more). None for an unknown list."""
    with self._connection() as connection:
      if connection.execute("SELECT 1 FROM marks_lists WHERE list_name = ?", (list_name,)).fetchone() is None:
        return None
      rows = connection.execute("SELECT signed_marks_root_record_json FROM signed_marks_root_log WHERE list_name = ? ORDER BY sequence_number DESC", (list_name,)).fetchall()
    selected = []
    for row in rows:
      record = json.loads(row[0])
      if record["issued_at"] >= earliest_issued_at_unix_seconds:
        selected.append(record)
        if len(selected) >= maximum_number_of_records:
          break
    selected.reverse()
    return selected

  def get_published_marks_list_text(self, list_name: str, list_version: Optional[int] = None) -> Optional[str]:
    """The file an agent downloads: the marks of that version (the current one by default). None for an unknown list or a version that does not exist."""
    with self._connection() as connection:
      row = connection.execute("SELECT current_version FROM marks_lists WHERE list_name = ?", (list_name,)).fetchone()
      if row is None:
        return None
      requested_version = row["current_version"] if list_version is None else list_version
      if not (isinstance(requested_version, int) and 1 <= requested_version <= row["current_version"]):
        return None
      text_row = connection.execute("SELECT published_marks_list_text FROM published_versions WHERE list_name = ? AND list_version = ?", (list_name, requested_version)).fetchone()
      return None if text_row is None else text_row[0]

  def get_public_log_entries(self, list_name: str, after_sequence_number: int = 0, maximum_number_of_entries: int = 1000) -> Optional[List[Dict[str, Any]]]:
    """The hash-chained log of a marks list: dictionaries with sequence_number, previous_entry_hash, entry_hash and signed_marks_root_record. None for an unknown list."""
    with self._connection() as connection:
      if connection.execute("SELECT 1 FROM marks_lists WHERE list_name = ?", (list_name,)).fetchone() is None:
        return None
      rows = connection.execute("SELECT * FROM signed_marks_root_log WHERE list_name = ? AND sequence_number > ? ORDER BY sequence_number LIMIT ?",
                                (list_name, after_sequence_number, maximum_number_of_entries)).fetchall()
    return [{"sequence_number": row["sequence_number"], "previous_entry_hash": row["previous_entry_hash"], "entry_hash": row["entry_hash"],
             "signed_marks_root_record": json.loads(row["signed_marks_root_record_json"])} for row in rows]
