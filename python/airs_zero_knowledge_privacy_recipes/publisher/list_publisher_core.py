"""The reference List Publisher (draft Section 4.2 "Joining a List"; contract RC-03 and RC-14).

A List Publisher gathers commitments into lists, signs the root of each list, appends every signed root to a public log, and keeps a PRIVATE record of which identifier stands
behind each entry. This module is the whole service minus HTTP (list_publisher_wsgi_application.py puts the HTTP face on it) and minus the authentication of the request
(enrollment_request_authentication.py turns a signed HTTP request into a ValidatedAgentCredential and calls `enroll_commitment_for_authenticated_agent`).

What it guarantees (each is tested by gate C2.6):
  - qualification is decided by `credential.trust_tier`, the tier of the binding the agent has just used (never the Registrar's assertion, never `maxActiveTrustTier`);
  - one live entry per canonical identifier on a list (RC-14) and one live entry per commitment, enforced by unique indexes inside the same transaction that adds the entry;
  - every change (an entry added or removed) makes a new list version with a new root, signed together with the list's name, version, number of entries and time of issue, and
    appended to a hash-chained public log; re-signing the unchanged root later (`reissue_current_signed_root`) keeps the version and only moves the time;
  - the published list holds commitments only; the identifier of an entry exists only in the private table and is never returned by any public method of this class;
  - an identifier that stops qualifying has its entry removed: the position stays, its leaf becomes 0 (convention F18), and the version and root change.

Storage is one SQLite file (the private record, the entries of every version, the log, the nonces of the request signatures). Every change runs in one `BEGIN IMMEDIATE`
transaction, so two simultaneous requests are decided one after the other, also across processes. Scalability: the tree of a list is rebuilt for each new version (about
2N Poseidon hashes in pure Python, a fraction of a second for a hundred entries); a batch interface and incremental trees are possible later and are not needed for a reference.
"""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, NamedTuple, Optional, Sequence, Tuple, Union

from airs_zero_knowledge_privacy_recipes.core.hardware_key_arithmetic_for_level_b import (HardwareKeyRefused, NAMES_OF_THE_HARDWARE_KEY_TYPES,
                                                                                         compute_the_hardware_bound_list_leaf, compute_the_hardware_key_hash_of_a_key,
                                                                                         read_a_hardware_public_key_from_a_json_web_key_or_refuse)
from airs_zero_knowledge_privacy_recipes.core.hash_uses_with_domain_separation_labels import (compute_sealed_list_entry_from_enrollment_commitment_and_identifier_number,
                                                                                              compute_speed_limit_list_entry_from_enrollment_commitment_and_limit)
from airs_zero_knowledge_privacy_recipes.core.protocol_conventions_and_encodings import (DEFAULT_MERKLE_TREE_DEPTH, PROTOCOL_CONVENTIONS, decode_field_element_from_wire_text,
                                                                                         encode_field_element_as_wire_text)
from airs_zero_knowledge_privacy_recipes.core.published_list_files import PublishedList, render_published_list_text
from airs_zero_knowledge_privacy_recipes.core.sealed_identifiers_and_boxes_for_the_disclosure_agent import convert_canonical_identifier_text_to_identifier_number
from airs_zero_knowledge_privacy_recipes.core.speed_limit_tickets_and_the_tripwire import raise_unless_valid_speed_limit
from airs_zero_knowledge_privacy_recipes.core.public_log_chain import EMPTY_LOG_HASH_HEXADECIMAL, compute_public_log_entry_hash_hexadecimal  # the chain convention lives with its auditor
from airs_zero_knowledge_privacy_recipes.core.signed_root_records import create_signed_root_record, derive_public_key_hexadecimal_from_signing_seed_hexadecimal
from airs_zero_knowledge_privacy_recipes.publisher.agent_credential_validation import CANONICAL_IDENTIFIER_PATTERN, VALID_TRUST_TIERS, ValidatedAgentCredential

MAXIMUM_TREE_DEPTH = 32
# The last four are the refusals of a Level B (hardware key) list for a confirmation key that cannot be bound to an entry; they are the reason codes of spec level_b.refusal_reason_codes
# that apply at enrollment (the others of that list concern signatures, which exist only when a presentation is made).
ENROLLMENT_REFUSAL_REASON_CODES = ("list_unknown", "commitment_malformed", "agent_does_not_qualify", "identifier_already_has_an_entry", "commitment_already_on_the_list",
                                   "list_is_full", "identifier_cannot_be_sealed", "hardware_key_malformed", "hardware_key_wrong_type", "hardware_key_not_a_valid_p256_point",
                                   "hardware_key_not_a_valid_rsa_2048_key")
LIST_NAME_PATTERN = re.compile(PROTOCOL_CONVENTIONS["signed_root_record"]["list_name_pattern"].replace("^", "", 1).replace("$", "", 1) + r"\Z")


class PublisherKeyDoesNotMatchTheDatabase(Exception):
  """The database was created by a publisher with another signing key. Starting with this key would silently split the history of every list across two keys, which no verifier
  that pinned the first key could follow; a deliberate key change is an operator decision that needs its own migration, not a side effect of a wrong key file."""


class EnrollmentRefused(Exception):
  """The publisher refuses to add the commitment. `reason_code` is one of ENROLLMENT_REFUSAL_REASON_CODES; the message names no identifier."""

  def __init__(self, reason_code: str, message: str):
    super().__init__(f"{reason_code}: {message}")
    self.reason_code = reason_code
    self.message = message


class ListDefinition(NamedTuple):
  """list_name: the public name (pattern of the specification). qualifying_trust_tiers: the tiers whose agents may join (a "trust-tier list"). tree_depth: depth of the tree.
  ticket_limit_per_period: None for an ordinary list (R1 to R3: a leaf is the enrollment commitment the agent sent). A whole number from 1 to 2^32 - 1 makes a RATE LIST for recipe R4
  "Speed Limit": the list is for services that give each agent that many uses per period, and the leaf published for an entry is H(rate_entry, enrollment commitment, limit)
  (the enrollment protocol is unchanged: the agent sends the same commitment as for any list, and the private record keeps that commitment).
  sealed_identifiers: True makes a SEALED list for recipe R5 "Break-Glass Seal" (EXPERIMENTAL): the leaf published for an entry is H(sealed_entry, enrollment commitment, v) with v the
  number of the canonical identifier the publisher authenticated (the same commitment is sent as for any list; the publisher, not the agent, decides which identifier is sealed). An
  agent whose identifier is not a canonical AIRS identifier (a handle, say) cannot be enrolled in a sealed list.
  hardware_key_type_name: "" for a list whose entries are not bound to a key; "p256" or "rsa_2048" makes a HARDWARE KEY list for Level B (recipe R1 with a hardware key, EXPERIMENTAL): the
  leaf published for an entry is H(hardware_entry, enrollment commitment, H(pk)) with pk the key of the agent's confirmation key (`cnf.jwk` of the access token, the key that signed the
  enrollment request), which must be of that key type and acceptable (a point of P-256; an RSA modulus of exactly 2048 bits with the exponent 65537). The agent sends the same
  commitment as for any list. A list is at most one kind: ordinary, rate, sealed or hardware key."""
  list_name: str
  qualifying_trust_tiers: Tuple[str, ...]
  tree_depth: int = DEFAULT_MERKLE_TREE_DEPTH
  description_text: str = ""
  ticket_limit_per_period: Optional[int] = None
  sealed_identifiers: bool = False
  hardware_key_type_name: str = ""


class ListSummary(NamedTuple):
  list_name: str
  list_version: int
  live_entry_count: int
  qualifying_trust_tiers: Tuple[str, ...]
  tree_depth: int
  description_text: str
  current_signed_root_issued_at: int
  ticket_limit_per_period: Optional[int] = None
  sealed_identifiers: bool = False
  hardware_key_type_name: str = ""


class EnrollmentOutcome(NamedTuple):
  """position: the leaf position of the new entry (public: it is in the published list). The record is the new signed root that covers the entry."""
  position: int
  list_version: int
  signed_root_record: Dict[str, Any]


def load_or_create_publisher_signing_seed_from_key_file(key_file_path: Union[str, "os.PathLike[str]"]) -> str:
  """The Ed25519 signing seed of the publisher: 64 lowercase hexadecimal digits and a line feed in an owner-only file, created once (O_EXCL, mode 0600)."""
  path = Path(key_file_path).expanduser()
  if path.exists():
    if os.name == "posix" and (path.stat().st_mode & 0o077) != 0:
      raise PermissionError("the publisher key file can be read by other users: restrict it to its owner (chmod 600) and try again")
    text = path.read_text(encoding="ascii")
    if re.fullmatch(r"[0-9a-f]{64}\n", text) is None:
      raise ValueError("the publisher key file is not 64 lowercase hexadecimal digits and one line feed")
    return text.strip()
  path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
  seed = os.urandom(32).hex()
  descriptor = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
  with os.fdopen(descriptor, "w", encoding="ascii") as handle:
    handle.write(seed + "\n")
  return seed


class ListPublisher:
  """The reference List Publisher. One instance per database file; safe to share between threads (and the database between processes)."""

  def __init__(self, database_path: Union[str, "os.PathLike[str]"], publisher_signing_seed_hexadecimal: str, clock_returning_unix_seconds: Callable[[], float] = time.time):
    self._database_path = Path(database_path).expanduser()
    self._database_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    self._signing_seed_hexadecimal = publisher_signing_seed_hexadecimal
    self.publisher_public_key_hexadecimal = derive_public_key_hexadecimal_from_signing_seed_hexadecimal(publisher_signing_seed_hexadecimal)
    self._clock = clock_returning_unix_seconds
    self._write_lock = threading.Lock()
    if not self._database_path.exists():
      os.close(os.open(str(self._database_path), os.O_WRONLY | os.O_CREAT, 0o600))  # the private record must never be created world-readable
    self._create_tables_if_absent()
    with self._write_transaction() as connection:
      stored_key_row = connection.execute("SELECT value FROM publisher_meta WHERE name = 'publisher_public_key'").fetchone()
      if stored_key_row is None:
        connection.execute("INSERT INTO publisher_meta (name, value) VALUES ('publisher_public_key', ?)", (self.publisher_public_key_hexadecimal,))
      elif stored_key_row["value"] != self.publisher_public_key_hexadecimal:
        raise PublisherKeyDoesNotMatchTheDatabase("this database belongs to a publisher with another signing key")

  def __repr__(self) -> str:
    return f"ListPublisher(database_path={str(self._database_path)!r}, publisher_public_key_hexadecimal={self.publisher_public_key_hexadecimal!r})"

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
        CREATE TABLE IF NOT EXISTS lists (
          list_name TEXT PRIMARY KEY, tree_depth INTEGER NOT NULL, qualifying_trust_tiers_json TEXT NOT NULL, description_text TEXT NOT NULL, current_version INTEGER NOT NULL,
          ticket_limit_per_period INTEGER,                 -- NULL: an ordinary list; a number: a rate list for recipe R4 (see ListDefinition)
          sealed_identifiers INTEGER,                      -- NULL or 0: not sealed; 1: a sealed list for recipe R5 (see ListDefinition)
          hardware_key_type_name TEXT);                    -- NULL or '': not a hardware key list; 'p256' or 'rsa_2048': a hardware key list for Level B (see ListDefinition)
        CREATE TABLE IF NOT EXISTS entries (
          list_name TEXT NOT NULL, position INTEGER NOT NULL, commitment TEXT NOT NULL,
          canonical_identifier TEXT NOT NULL,            -- PRIVATE: never leaves this table through any public method
          hardware_key_hash TEXT,                        -- PRIVATE: only on a hardware key list: the wire text of H(pk) of the key the entry is bound to (the leaf is made from it)
          enrolled_in_version INTEGER NOT NULL, removed_in_version INTEGER, removal_reason TEXT,
          PRIMARY KEY (list_name, position));
        CREATE UNIQUE INDEX IF NOT EXISTS one_live_entry_per_identifier ON entries (list_name, canonical_identifier) WHERE removed_in_version IS NULL;
        CREATE UNIQUE INDEX IF NOT EXISTS one_live_entry_per_commitment ON entries (list_name, commitment) WHERE removed_in_version IS NULL;
        CREATE TABLE IF NOT EXISTS signed_root_log (
          list_name TEXT NOT NULL, sequence_number INTEGER NOT NULL, signed_root_record_json TEXT NOT NULL, previous_entry_hash TEXT NOT NULL, entry_hash TEXT NOT NULL,
          PRIMARY KEY (list_name, sequence_number));
        CREATE TABLE IF NOT EXISTS publisher_meta (name TEXT PRIMARY KEY, value TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS request_signature_nonces (nonce TEXT PRIMARY KEY, expires_at_unix_seconds INTEGER NOT NULL);
      """)
    # A database made before rate lists existed has no `ticket_limit_per_period` column: add it once (NULL = an ordinary list, which is what every list in such a database is).
    # The check and the change run in one write transaction, so two processes opening the same old database cannot both try to add it.
    with self._write_transaction() as connection:
      existing_column_names = [column_row["name"] for column_row in connection.execute("PRAGMA table_info(lists)").fetchall()]
      if "ticket_limit_per_period" not in existing_column_names:
        connection.execute("ALTER TABLE lists ADD COLUMN ticket_limit_per_period INTEGER")
      if "sealed_identifiers" not in existing_column_names:  # the same for a database made before sealed lists existed (NULL = not sealed)
        connection.execute("ALTER TABLE lists ADD COLUMN sealed_identifiers INTEGER")
      if "hardware_key_type_name" not in existing_column_names:  # and for a database made before hardware key lists existed (NULL = not a hardware key list)
        connection.execute("ALTER TABLE lists ADD COLUMN hardware_key_type_name TEXT")
      existing_entry_column_names = [column_row["name"] for column_row in connection.execute("PRAGMA table_info(entries)").fetchall()]
      if "hardware_key_hash" not in existing_entry_column_names:  # every entry of such a database is an entry of a list that is not a hardware key list (NULL)
        connection.execute("ALTER TABLE entries ADD COLUMN hardware_key_hash TEXT")

  # ------------------------------------------------------------------ lists

  def create_list_if_absent(self, definition: ListDefinition) -> bool:
    """Creates the list at version 1 with no entries, signs its first root and logs it. Returns True when it was created, False when a list of that name exists (it is
    then NOT changed, whatever the new definition says)."""
    if not LIST_NAME_PATTERN.match(definition.list_name):
      raise ValueError("the list name does not match the list name pattern of the specification")
    if not (isinstance(definition.tree_depth, int) and 1 <= definition.tree_depth <= MAXIMUM_TREE_DEPTH):
      raise ValueError(f"the tree depth must be an integer from 1 to {MAXIMUM_TREE_DEPTH}")
    if not definition.qualifying_trust_tiers or any(tier not in VALID_TRUST_TIERS for tier in definition.qualifying_trust_tiers) or len(set(definition.qualifying_trust_tiers)) != len(definition.qualifying_trust_tiers):
      raise ValueError("qualifying_trust_tiers must be a non-empty list of distinct tiers from " + ", ".join(VALID_TRUST_TIERS))
    if definition.ticket_limit_per_period is not None:
      raise_unless_valid_speed_limit(definition.ticket_limit_per_period)  # TypeError or ValueError: the limit of a rate list is an option of the operator, not user input
    if type(definition.sealed_identifiers) is not bool:
      raise TypeError("sealed_identifiers must be True or False")
    if definition.sealed_identifiers and definition.ticket_limit_per_period is not None:
      raise ValueError("a list is at most one kind: it cannot be both a rate list (R4) and a sealed list (R5)")
    if not isinstance(definition.hardware_key_type_name, str) or (definition.hardware_key_type_name != "" and definition.hardware_key_type_name not in NAMES_OF_THE_HARDWARE_KEY_TYPES):
      raise ValueError("hardware_key_type_name must be an empty text (not a hardware key list) or one of " + ", ".join(NAMES_OF_THE_HARDWARE_KEY_TYPES))
    if definition.hardware_key_type_name != "" and (definition.ticket_limit_per_period is not None or definition.sealed_identifiers):
      raise ValueError("a list is at most one kind: a hardware key list (Level B) cannot also be a rate list (R4) or a sealed list (R5)")
    with self._write_transaction() as connection:
      if connection.execute("SELECT 1 FROM lists WHERE list_name = ?", (definition.list_name,)).fetchone() is not None:
        return False
      connection.execute("INSERT INTO lists (list_name, tree_depth, qualifying_trust_tiers_json, description_text, current_version, ticket_limit_per_period, sealed_identifiers, "
                         "hardware_key_type_name) VALUES (?, ?, ?, ?, 1, ?, ?, ?)",
                         (definition.list_name, definition.tree_depth, json.dumps(list(definition.qualifying_trust_tiers)), definition.description_text,
                          definition.ticket_limit_per_period, 1 if definition.sealed_identifiers else 0, definition.hardware_key_type_name))
      self._sign_and_log_the_root_of_a_version(connection, definition.list_name, 1, definition.tree_depth)
      return True

  def _load_definition_and_version(self, connection: sqlite3.Connection, list_name: str) -> Tuple[ListDefinition, int]:
    row = connection.execute("SELECT * FROM lists WHERE list_name = ?", (list_name,)).fetchone() if isinstance(list_name, str) else None
    if row is None:
      raise EnrollmentRefused("list_unknown", "the publisher has no list of that name")
    return ListDefinition(row["list_name"], tuple(json.loads(row["qualifying_trust_tiers_json"])), row["tree_depth"], row["description_text"], row["ticket_limit_per_period"],
                          bool(row["sealed_identifiers"]), row["hardware_key_type_name"] or ""), row["current_version"]

  def _entries_of_a_version(self, connection: sqlite3.Connection, list_name: str, list_version: int) -> List[int]:
    """The leaves of the list as of `list_version`, in position order: the commitment of an entry that was live then (for a rate list: its rate entry H(rate_entry, commitment, limit)),
    0 for a removed one. For a sealed list (R5) the leaf is H(sealed_entry, commitment, v) with v the number of the entry's private canonical identifier: the identifier is used
    here only to make the leaf and is never returned. For a hardware key list (Level B) the leaf is H(hardware_entry, commitment, H(pk)) with the key hash that was stored when the entry
    was enrolled (the key itself is not kept)."""
    list_row = connection.execute("SELECT ticket_limit_per_period, sealed_identifiers, hardware_key_type_name FROM lists WHERE list_name = ?", (list_name,)).fetchone()
    ticket_limit_per_period = list_row["ticket_limit_per_period"]
    list_is_sealed = bool(list_row["sealed_identifiers"])
    list_is_a_hardware_key_list = bool(list_row["hardware_key_type_name"])
    leaves: List[int] = []
    for row in connection.execute("SELECT commitment, canonical_identifier, hardware_key_hash, removed_in_version FROM entries WHERE list_name = ? AND enrolled_in_version <= ? "
                                  "ORDER BY position", (list_name, list_version)):
      is_live = row["removed_in_version"] is None or row["removed_in_version"] > list_version
      commitment = decode_field_element_from_wire_text(row["commitment"], "stored commitment") if is_live else 0
      if commitment != 0 and list_is_a_hardware_key_list:
        if row["hardware_key_hash"] is None:
          raise RuntimeError("an entry of a hardware key list has no stored key hash: the private record is damaged")
        leaves.append(compute_the_hardware_bound_list_leaf(commitment, decode_field_element_from_wire_text(row["hardware_key_hash"], "stored hardware key hash")))
      elif commitment != 0 and list_is_sealed:
        leaves.append(compute_sealed_list_entry_from_enrollment_commitment_and_identifier_number(commitment, convert_canonical_identifier_text_to_identifier_number(row["canonical_identifier"])))
      else:
        leaves.append(commitment if (commitment == 0 or ticket_limit_per_period is None)
                      else compute_speed_limit_list_entry_from_enrollment_commitment_and_limit(commitment, ticket_limit_per_period))
    return leaves

  def _sign_and_log_the_root_of_a_version(self, connection: sqlite3.Connection, list_name: str, list_version: int, tree_depth: int) -> Dict[str, Any]:
    published_list = PublishedList(list_name, list_version, self._entries_of_a_version(connection, list_name, list_version))
    record = create_signed_root_record(self._signing_seed_hexadecimal, list_name, list_version, published_list.number_of_live_entries, int(self._clock()), tree_depth,
                                       published_list.build_merkle_tree(tree_depth).root)
    last = connection.execute("SELECT sequence_number, entry_hash FROM signed_root_log WHERE list_name = ? ORDER BY sequence_number DESC LIMIT 1", (list_name,)).fetchone()
    sequence_number = 1 if last is None else last["sequence_number"] + 1
    previous_hash = EMPTY_LOG_HASH_HEXADECIMAL if last is None else last["entry_hash"]
    connection.execute("INSERT INTO signed_root_log (list_name, sequence_number, signed_root_record_json, previous_entry_hash, entry_hash) VALUES (?, ?, ?, ?, ?)",
                       (list_name, sequence_number, json.dumps(record, sort_keys=True, separators=(",", ":")), previous_hash,
                        compute_public_log_entry_hash_hexadecimal(previous_hash, sequence_number, record)))
    return record

  # ------------------------------------------------------------------ joining

  def enroll_commitment_for_authenticated_agent(self, list_name: str, commitment_wire_text: str, credential: ValidatedAgentCredential) -> EnrollmentOutcome:
    """RC-03 (b) and (c): the agent has been authenticated (the request signature was verified under the key of the credential and covered the list and the commitment).
    Checks qualification by the credential's tier and that no live entry exists for the identifier or the commitment, then adds the entry, makes the new version, signs and logs
    its root. All of it is one transaction: two simultaneous requests for one identifier cannot both succeed."""
    if CANONICAL_IDENTIFIER_PATTERN.match(credential.canonical_identifier) is None:
      raise EnrollmentRefused("agent_does_not_qualify", "the credential has no canonical identifier")
    try:
      commitment = decode_field_element_from_wire_text(commitment_wire_text, "commitment")
    except (ValueError, TypeError):
      raise EnrollmentRefused("commitment_malformed", "the commitment is not the wire text of a field element") from None
    if commitment == 0:
      raise EnrollmentRefused("commitment_malformed", "the commitment 0 marks a removed entry and cannot be enrolled")
    with self._write_transaction() as connection:
      definition, current_version = self._load_definition_and_version(connection, list_name)
      if credential.trust_tier not in definition.qualifying_trust_tiers:
        raise EnrollmentRefused("agent_does_not_qualify", "the tier of the binding the agent used is not a tier this list accepts")
      if definition.sealed_identifiers:
        try:
          convert_canonical_identifier_text_to_identifier_number(credential.canonical_identifier)
        except ValueError:
          raise EnrollmentRefused("identifier_cannot_be_sealed", "this list seals the canonical identifier, and the identifier of this agent is not of the form urn:aid:<global|test>:id-ccccc-ccccc-ccccc-ccccc") from None
      hardware_key_hash_wire_text: Optional[str] = None
      if definition.hardware_key_type_name:
        # A hardware key list binds the entry to the key that signed this very request (`cnf.jwk` of the access token): the agent proved possession of it a moment ago. The key must
        # be of the list's key type and acceptable (a point of the curve; an RSA modulus of exactly 2048 bits with exponent 65537): the proof circuit does not check either.
        try:
          hardware_public_key = read_a_hardware_public_key_from_a_json_web_key_or_refuse(credential.confirmation_jwk, definition.hardware_key_type_name)
        except HardwareKeyRefused as refusal:
          raise EnrollmentRefused(refusal.reason_code, refusal.safe_message) from None
        hardware_key_hash_wire_text = encode_field_element_as_wire_text(compute_the_hardware_key_hash_of_a_key(hardware_public_key))
      if connection.execute("SELECT 1 FROM entries WHERE list_name = ? AND canonical_identifier = ? AND removed_in_version IS NULL",
                            (list_name, credential.canonical_identifier)).fetchone() is not None:
        raise EnrollmentRefused("identifier_already_has_an_entry", "this identifier already has an entry on this list")
      canonical_commitment_text = encode_field_element_as_wire_text(commitment)
      if connection.execute("SELECT 1 FROM entries WHERE list_name = ? AND commitment = ? AND removed_in_version IS NULL", (list_name, canonical_commitment_text)).fetchone() is not None:
        raise EnrollmentRefused("commitment_already_on_the_list", "this commitment is already on the list")
      position = connection.execute("SELECT COUNT(*) FROM entries WHERE list_name = ?", (list_name,)).fetchone()[0]
      if position >= (1 << definition.tree_depth):
        raise EnrollmentRefused("list_is_full", "the list has no free position")
      new_version = current_version + 1
      connection.execute("INSERT INTO entries (list_name, position, commitment, canonical_identifier, hardware_key_hash, enrolled_in_version) VALUES (?, ?, ?, ?, ?, ?)",
                         (list_name, position, canonical_commitment_text, credential.canonical_identifier, hardware_key_hash_wire_text, new_version))
      connection.execute("UPDATE lists SET current_version = ? WHERE list_name = ?", (new_version, list_name))
      record = self._sign_and_log_the_root_of_a_version(connection, list_name, new_version, definition.tree_depth)
      return EnrollmentOutcome(position, new_version, record)

  # ------------------------------------------------------------------ leaving and removal

  def remove_entry_of_identifier(self, list_name: str, canonical_identifier: str, reason_text: str) -> Optional[Dict[str, Any]]:
    """Removes the live entry of an identifier (operator action, or the agent leaving). Returns the new signed root, or None when the identifier had no live entry."""
    with self._write_transaction() as connection:
      definition, current_version = self._load_definition_and_version(connection, list_name)
      row = connection.execute("SELECT position FROM entries WHERE list_name = ? AND canonical_identifier = ? AND removed_in_version IS NULL", (list_name, canonical_identifier)).fetchone()
      if row is None:
        return None
      new_version = current_version + 1
      connection.execute("UPDATE entries SET removed_in_version = ?, removal_reason = ? WHERE list_name = ? AND position = ?", (new_version, reason_text, list_name, row["position"]))
      connection.execute("UPDATE lists SET current_version = ? WHERE list_name = ?", (new_version, list_name))
      return self._sign_and_log_the_root_of_a_version(connection, list_name, new_version, definition.tree_depth)

  def remove_entries_of_identifiers_that_no_longer_qualify(self, list_name: str, current_trust_tier_of_identifier_or_none_when_not_operational: Callable[[str], Optional[str]]) -> int:
    """RC-03 (d): asks the callable (AIRS resolution in a deployment) for the CURRENT tier of every identifier with a live entry, and removes those whose tier is no longer
    accepted by the list or that are no longer operational (None). One new version for all removals together. Returns the number of entries removed."""
    # The lookups may be slow (a network call per identifier): they run BEFORE the write transaction, which then removes only entries that are still live.
    with self._connection() as connection:
      definition, _ = self._load_definition_and_version(connection, list_name)
      identifiers_with_a_live_entry = [row["canonical_identifier"] for row in connection.execute(
        "SELECT canonical_identifier FROM entries WHERE list_name = ? AND removed_in_version IS NULL ORDER BY position", (list_name,)).fetchall()]
    identifiers_to_remove = [identifier for identifier in identifiers_with_a_live_entry
                             if current_trust_tier_of_identifier_or_none_when_not_operational(identifier) not in definition.qualifying_trust_tiers]
    if not identifiers_to_remove:
      return 0
    with self._write_transaction() as connection:
      _, current_version = self._load_definition_and_version(connection, list_name)
      new_version = current_version + 1
      number_removed = 0
      for identifier in identifiers_to_remove:
        number_removed += connection.execute("UPDATE entries SET removed_in_version = ?, removal_reason = ? WHERE list_name = ? AND canonical_identifier = ? AND removed_in_version IS NULL",
                                             (new_version, "no longer qualifies", list_name, identifier)).rowcount
      if number_removed == 0:
        return 0
      connection.execute("UPDATE lists SET current_version = ? WHERE list_name = ?", (new_version, list_name))
      self._sign_and_log_the_root_of_a_version(connection, list_name, new_version, definition.tree_depth)
      return number_removed

  def reissue_current_signed_root(self, list_name: str) -> Dict[str, Any]:
    """Signs the unchanged current root again with the time of now (same version, same root) and logs it. A publisher does this regularly (for example hourly) so that a
    verifier that accepts roots up to 24 hours old always finds a recent one although the list did not change."""
    with self._write_transaction() as connection:
      definition, current_version = self._load_definition_and_version(connection, list_name)
      return self._sign_and_log_the_root_of_a_version(connection, list_name, current_version, definition.tree_depth)

  # ------------------------------------------------------------------ the public side (no identifier is ever returned)

  def list_summaries(self) -> List[ListSummary]:
    summaries = []
    with self._connection() as connection:
      for row in connection.execute("SELECT * FROM lists ORDER BY list_name").fetchall():
        record = json.loads(connection.execute("SELECT signed_root_record_json FROM signed_root_log WHERE list_name = ? ORDER BY sequence_number DESC LIMIT 1", (row["list_name"],)).fetchone()[0])
        summaries.append(ListSummary(row["list_name"], row["current_version"], record["entry_count"], tuple(json.loads(row["qualifying_trust_tiers_json"])), row["tree_depth"],
                                     row["description_text"], record["issued_at"], row["ticket_limit_per_period"], bool(row["sealed_identifiers"]),
                                     row["hardware_key_type_name"] or ""))
    return summaries

  def get_current_signed_root_record(self, list_name: str) -> Optional[Dict[str, Any]]:
    with self._connection() as connection:
      row = connection.execute("SELECT signed_root_record_json FROM signed_root_log WHERE list_name = ? ORDER BY sequence_number DESC LIMIT 1", (list_name,)).fetchone()
    return None if row is None else json.loads(row[0])

  def get_signed_root_records_issued_at_or_after(self, list_name: str, earliest_issued_at_unix_seconds: int, maximum_number_of_records: int = 1000) -> Optional[List[Dict[str, Any]]]:
    """The records of the public log with issued_at >= the given time, oldest first, at most `maximum_number_of_records` (the NEWEST ones if there are more). None for an unknown list."""
    with self._connection() as connection:
      if connection.execute("SELECT 1 FROM lists WHERE list_name = ?", (list_name,)).fetchone() is None:
        return None
      rows = connection.execute("SELECT signed_root_record_json FROM signed_root_log WHERE list_name = ? ORDER BY sequence_number DESC", (list_name,)).fetchall()
    selected = []
    for row in rows:
      record = json.loads(row[0])
      if record["issued_at"] >= earliest_issued_at_unix_seconds:
        selected.append(record)
        if len(selected) >= maximum_number_of_records:
          break
    selected.reverse()
    return selected

  def get_published_list_text(self, list_name: str, list_version: Optional[int] = None) -> Optional[str]:
    """The file an agent downloads: commitments only. `list_version` None means the current version; any version from 1 to the current one can be rebuilt (entries are only
    ever added or marked removed). None for an unknown list or a version that does not exist."""
    with self._connection() as connection:
      row = connection.execute("SELECT current_version FROM lists WHERE list_name = ?", (list_name,)).fetchone()
      if row is None:
        return None
      requested_version = row["current_version"] if list_version is None else list_version
      if not (isinstance(requested_version, int) and 1 <= requested_version <= row["current_version"]):
        return None
      return render_published_list_text(PublishedList(list_name, requested_version, self._entries_of_a_version(connection, list_name, requested_version)))

  def get_public_log_entries(self, list_name: str, after_sequence_number: int = 0, maximum_number_of_entries: int = 1000) -> Optional[List[Dict[str, Any]]]:
    """The hash-chained log of a list: dictionaries with sequence_number, previous_entry_hash, entry_hash and signed_root_record. None for an unknown list."""
    with self._connection() as connection:
      if connection.execute("SELECT 1 FROM lists WHERE list_name = ?", (list_name,)).fetchone() is None:
        return None
      rows = connection.execute("SELECT * FROM signed_root_log WHERE list_name = ? AND sequence_number > ? ORDER BY sequence_number LIMIT ?",
                                (list_name, after_sequence_number, maximum_number_of_entries)).fetchall()
    return [{"sequence_number": row["sequence_number"], "previous_entry_hash": row["previous_entry_hash"], "entry_hash": row["entry_hash"],
             "signed_root_record": json.loads(row["signed_root_record_json"])} for row in rows]

  # ------------------------------------------------------------------ request signature nonces (used by the authentication of enrollment requests)

  def record_request_signature_nonce_and_report_if_already_seen(self, nonce: str, expires_at_unix_seconds: int) -> bool:
    """Atomic: True when the nonce was already recorded (a replay), False when it is recorded now. Expired nonces are forgotten on the way."""
    with self._write_transaction() as connection:
      connection.execute("DELETE FROM request_signature_nonces WHERE expires_at_unix_seconds < ?", (int(self._clock()),))
      try:
        connection.execute("INSERT INTO request_signature_nonces (nonce, expires_at_unix_seconds) VALUES (?, ?)", (nonce, expires_at_unix_seconds))
      except sqlite3.IntegrityError:
        return True
      return False
