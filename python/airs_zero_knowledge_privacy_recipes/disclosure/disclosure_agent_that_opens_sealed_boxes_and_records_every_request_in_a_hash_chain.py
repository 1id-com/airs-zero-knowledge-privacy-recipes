"""The Disclosure Agent of R5 (draft Section 5.5): the party that can open a sealed box, but only when its OWN published conditions are met, and that records EVERY request.
TEST-GRADE LIBRARY CLASS, not a service: it shows and tests the rules (decision DECISIONS F49 (5)); a real Disclosure Agent adds durable storage, its own authentication of
requesters and its own legal process, none of which a library can supply.

What the rules are, and where this code enforces them:
  - a request that the policy refuses is refused, and RECORDED (the record says who asked, the digest of the box and of the evidence, and why it was refused);
  - the record of a request is appended BEFORE the identifier leaves the agent: if the record cannot be appended (the log raises), the identifier is not returned (fail closed);
  - a policy that raises an error refuses (fail closed) and the refusal is recorded;
  - a box that does not open (made for another key, altered, or not a box) is recorded as such, whatever the policy said;
  - the records form a hash chain (the same chain formula as the publishers' signed-root log, core/public_log_chain.py: SHA-256 of the previous entry hash, an 8-octet sequence number
    and the canonical JSON of the record), so a record that is dropped, changed or reordered after the fact is detected by anybody that kept the last entry hash they saw
    (verify_disclosure_request_log_entries_form_an_unbroken_chain_or_raise). The chain cannot show that a request was never made, only that the entries seen are all the entries there were;
  - the evidence is NOT stored: only its SHA-256 digest (the requester keeps the evidence); a GRANTED record holds the opened canonical identifier, as the design says.
The key (one secret, or Shamir shares: shamir_shares_of_the_disclosure_agent_secret_with_partial_box_openings.py) is a Baby Jubjub key whose public part the relying parties name in their
policies. It is NOT an escrow or succession key of the AIRS registry: nothing in this library reads or writes such a key.
"""
from __future__ import annotations

import hashlib
import threading
import time
from typing import Any, Callable, Dict, List, NamedTuple, Optional, Sequence

from ..core.baby_jubjub_embedded_curve_arithmetic import CurvePoint
from ..core.public_log_chain import EMPTY_LOG_HASH_HEXADECIMAL, compute_public_log_entry_hash_hexadecimal
from ..core.sealed_identifiers_and_boxes_for_the_disclosure_agent import (SealedBoxDoesNotOpenToAValidIdentifierNumber, SealedIdentifierBox, convert_wire_texts_to_box,
                                                                          convert_identifier_number_to_canonical_identifier_text, convert_canonical_identifier_text_to_identifier_number,
                                                                          open_the_box_from_the_shared_point_of_the_disclosure_agent,
                                                                          open_the_box_with_the_disclosure_agent_secret_scalar,
                                                                          raise_unless_the_box_is_a_box_that_could_come_from_a_verified_proof)
from .shamir_shares_of_the_disclosure_agent_secret_with_partial_box_openings import (PartialOpeningPointOfOneKeyShare, ShamirShareOfTheDisclosureAgentSecret,
                                                                                    combine_partial_openings_into_the_shared_point_of_the_box,
                                                                                    compute_the_partial_opening_of_a_box_with_one_key_share)

RECORD_FORMAT_TEXT = "airs-zkpr-disclosure-request-record-v1"
DECISION_REFUSED = "refused"
DECISION_GRANTED_AND_OPENED = "granted_and_opened"
DECISION_GRANTED_BUT_THE_BOX_DID_NOT_OPEN = "granted_but_the_box_did_not_open"
_DECISIONS = (DECISION_REFUSED, DECISION_GRANTED_AND_OPENED, DECISION_GRANTED_BUT_THE_BOX_DID_NOT_OPEN)
_RECORD_MEMBER_NAMES = frozenset(("format", "request_time", "requester", "box_digest", "evidence_digest", "decision", "reason", "identifier"))
_ENTRY_MEMBER_NAMES = frozenset(("sequence_number", "previous_entry_hash", "entry_hash", "record"))
MAXIMUM_CHARACTERS_OF_REQUESTER_AND_REASON_TEXTS = 500


class DisclosureRequest(NamedTuple):
  box: SealedIdentifierBox
  evidence_octets: bytes
  requester_text: str
  request_time_unix_seconds: int


class DisclosureDecision(NamedTuple):
  """may_open: the answer of the Disclosure Agent's published conditions; reason_text: why (recorded in the log, so it must not hold anything secret)."""
  may_open: bool
  reason_text: str


class DisclosureOutcome(NamedTuple):
  """was_opened: True only when the policy granted the request, the box opened to a valid identifier and the record was appended. canonical_identifier_text: only then."""
  was_opened: bool
  canonical_identifier_text: Optional[str]
  reason_text: str
  log_sequence_number: int


class BoxCannotBeOpenedBecauseNotEnoughKeyShareHoldersAnswered(Exception):
  pass


class DisclosureRequestLogHeldInProcessMemory:
  """The append-only log of every request. In memory: a real agent stores it durably (and the same entries can be published or handed to an auditor)."""

  def __init__(self) -> None:
    self._entries: List[Dict[str, Any]] = []
    self._lock = threading.Lock()

  def append_record_and_return_the_new_entry(self, record: Dict[str, Any]) -> Dict[str, Any]:
    with self._lock:
      previous_hash = self._entries[-1]["entry_hash"] if self._entries else EMPTY_LOG_HASH_HEXADECIMAL
      sequence_number = len(self._entries) + 1
      entry = {"sequence_number": sequence_number, "previous_entry_hash": previous_hash,
               "entry_hash": compute_public_log_entry_hash_hexadecimal(previous_hash, sequence_number, record), "record": dict(record)}
      self._entries.append(entry)
      return dict(entry)

  def list_all_entries(self) -> List[Dict[str, Any]]:
    with self._lock:
      return [dict(entry, record=dict(entry["record"])) for entry in self._entries]


class DisclosureLogChainBroken(Exception):
  """The entries are not an unbroken chain of well-formed records. The message says which entry and why."""


def verify_disclosure_request_log_entries_form_an_unbroken_chain_or_raise(
    entries: Sequence[Dict[str, Any]], hash_of_the_entry_before_the_first_one: str = EMPTY_LOG_HASH_HEXADECIMAL, sequence_number_of_the_entry_before_the_first_one: int = 0) -> str:
  """Checks consecutive entries: sequence numbers continue the one given, each previous_entry_hash is the hash before it, each entry_hash is recomputed, each record has exactly the
  record members with the right kinds of values (a granted record holds a valid canonical identifier, every other record holds none), and times never go backwards. Returns the hash of
  the last entry, to start the next audit from (an auditor that kept it detects a log that was cut short: the entries it gets must continue from it). Raises DisclosureLogChainBroken."""
  previous_hash = hash_of_the_entry_before_the_first_one
  expected_sequence_number = sequence_number_of_the_entry_before_the_first_one + 1
  previous_time = None
  for entry in entries:
    if not isinstance(entry, dict) or set(entry.keys()) != _ENTRY_MEMBER_NAMES:
      raise DisclosureLogChainBroken(f"entry {expected_sequence_number}: not an object with exactly the four log entry members")
    if type(entry["sequence_number"]) is not int or entry["sequence_number"] != expected_sequence_number:
      raise DisclosureLogChainBroken(f"entry {expected_sequence_number}: the sequence number is {entry['sequence_number']!r} (an entry was dropped, repeated or reordered)")
    if entry["previous_entry_hash"] != previous_hash:
      raise DisclosureLogChainBroken(f"entry {expected_sequence_number}: previous_entry_hash does not equal the hash of the entry before it")
    record = entry["record"]
    _raise_unless_record_is_well_formed(record, expected_sequence_number)
    try:
      recomputed = compute_public_log_entry_hash_hexadecimal(previous_hash, expected_sequence_number, record)
    except (ValueError, TypeError):
      raise DisclosureLogChainBroken(f"entry {expected_sequence_number}: the previous hash is not 64 hexadecimal digits") from None
    if entry["entry_hash"] != recomputed:
      raise DisclosureLogChainBroken(f"entry {expected_sequence_number}: entry_hash is not the hash of the entry's content")
    if previous_time is not None and record["request_time"] < previous_time:
      raise DisclosureLogChainBroken(f"entry {expected_sequence_number}: the request time goes backwards")
    previous_time = record["request_time"]
    previous_hash = entry["entry_hash"]
    expected_sequence_number += 1
  return previous_hash


def _raise_unless_record_is_well_formed(record: Any, sequence_number: int) -> None:
  if not isinstance(record, dict) or set(record.keys()) != _RECORD_MEMBER_NAMES or record["format"] != RECORD_FORMAT_TEXT:
    raise DisclosureLogChainBroken(f"entry {sequence_number}: the record does not have exactly the members of {RECORD_FORMAT_TEXT}")
  if type(record["request_time"]) is not int or record["request_time"] < 0:
    raise DisclosureLogChainBroken(f"entry {sequence_number}: request_time is not a non-negative integer")
  for member_name in ("requester", "reason"):
    if not (isinstance(record[member_name], str) and len(record[member_name]) <= MAXIMUM_CHARACTERS_OF_REQUESTER_AND_REASON_TEXTS):
      raise DisclosureLogChainBroken(f"entry {sequence_number}: {member_name} is not a short text")
  for member_name in ("box_digest", "evidence_digest"):
    digest = record[member_name]
    if not (isinstance(digest, str) and len(digest) == 64 and all(character in "0123456789abcdef" for character in digest)):
      raise DisclosureLogChainBroken(f"entry {sequence_number}: {member_name} is not 64 lower-case hexadecimal digits")
  if record["decision"] not in _DECISIONS:
    raise DisclosureLogChainBroken(f"entry {sequence_number}: unknown decision")
  if record["decision"] == DECISION_GRANTED_AND_OPENED:
    try:
      convert_canonical_identifier_text_to_identifier_number(record["identifier"])
    except (ValueError, TypeError):
      raise DisclosureLogChainBroken(f"entry {sequence_number}: a granted record must hold a canonical identifier") from None
  elif record["identifier"] is not None:
    raise DisclosureLogChainBroken(f"entry {sequence_number}: a record that did not open must hold no identifier")


class BoxOpeningWithOneSecretKey:
  """The simplest opening: the agent holds d. (Use the shares below when d should never be in one place.)"""

  def __init__(self, disclosure_agent_secret_scalar: int) -> None:
    self._secret_scalar = disclosure_agent_secret_scalar

  def __repr__(self) -> str:
    return "BoxOpeningWithOneSecretKey(secret=<secret>)"

  def open_the_box_to_an_identifier_number(self, box: SealedIdentifierBox) -> int:
    return open_the_box_with_the_disclosure_agent_secret_scalar(box, self._secret_scalar)


class KeyShareHolderThatAnswersWithPartialOpenings:
  """One party of a threshold Disclosure Agent. It never sees the other shares and never returns its own: only S_i = f(i) * R."""

  def __init__(self, share: ShamirShareOfTheDisclosureAgentSecret) -> None:
    self._share = share

  def __repr__(self) -> str:
    return f"KeyShareHolderThatAnswersWithPartialOpenings(index={self._share.index})"

  def compute_partial_opening(self, box_ephemeral_public_key: CurvePoint) -> PartialOpeningPointOfOneKeyShare:
    return compute_the_partial_opening_of_a_box_with_one_key_share(box_ephemeral_public_key, self._share)


class BoxOpeningByCombiningPartialOpeningsOfKeyShareHolders:
  """Asks the holders in the order given, stops when `threshold` of them have answered (a holder that raises is skipped, as one that is away), combines, and opens."""

  def __init__(self, key_share_holders: Sequence[KeyShareHolderThatAnswersWithPartialOpenings], threshold: int) -> None:
    if type(threshold) is not int or threshold < 1:
      raise ValueError("the threshold must be a positive integer")
    self._holders = tuple(key_share_holders)
    self._threshold = threshold

  def open_the_box_to_an_identifier_number(self, box: SealedIdentifierBox) -> int:
    raise_unless_the_box_is_a_box_that_could_come_from_a_verified_proof(box)
    partial_openings: List[PartialOpeningPointOfOneKeyShare] = []
    for holder in self._holders:
      if len(partial_openings) == self._threshold:
        break
      try:
        partial_openings.append(holder.compute_partial_opening(box.ephemeral_public_key))
      except Exception:  # a holder that is away or refuses: the next one is asked (the box is not opened unless enough of them answer)
        continue
    if len(partial_openings) < self._threshold:
      raise BoxCannotBeOpenedBecauseNotEnoughKeyShareHoldersAnswered(f"{len(partial_openings)} of the {self._threshold} key share holders needed answered")
    return open_the_box_from_the_shared_point_of_the_disclosure_agent(box, combine_partial_openings_into_the_shared_point_of_the_box(partial_openings))


def _short_text_for_the_record(text: Any) -> str:
  return str(text)[:MAXIMUM_CHARACTERS_OF_REQUESTER_AND_REASON_TEXTS]


class DisclosureAgentThatOpensSealedBoxesOnlyWhenItsConditionsAreMetAndRecordsEveryRequest:
  def __init__(self, *, box_opening_method: Any, decide_whether_this_request_may_open_the_box: Callable[[DisclosureRequest], DisclosureDecision],
               request_log: DisclosureRequestLogHeldInProcessMemory, now_unix_seconds_function: Callable[[], int] = lambda: int(time.time())) -> None:
    self._box_opening_method = box_opening_method
    self._decide = decide_whether_this_request_may_open_the_box
    self._request_log = request_log
    self._now = now_unix_seconds_function
    self._one_request_at_a_time = threading.Lock()

  def handle_request_to_open_a_box(self, *, box_wire_texts: Sequence[str], evidence_octets: bytes, requester_text: str) -> DisclosureOutcome:
    """Decides, opens if granted, RECORDS, and only then returns. Never raises for a refusal or a box that does not open (those are outcomes); raises only when the record cannot be
    appended (then nothing is returned: the identifier stays unopened)."""
    with self._one_request_at_a_time:
      request_time = int(self._now())
      evidence = bytes(evidence_octets)
      box_digest_text = "|".join(str(text) for text in box_wire_texts) if isinstance(box_wire_texts, (list, tuple)) else repr(box_wire_texts)
      record_base = {"format": RECORD_FORMAT_TEXT, "request_time": request_time, "requester": _short_text_for_the_record(requester_text),
                     "box_digest": hashlib.sha256(box_digest_text.encode("utf-8", "replace")).hexdigest(), "evidence_digest": hashlib.sha256(evidence).hexdigest()}
      try:
        box = convert_wire_texts_to_box(box_wire_texts)
        request = DisclosureRequest(box, evidence, record_base["requester"], request_time)
      except (ValueError, TypeError) as problem:
        return self._record_and_return(record_base, DECISION_REFUSED, f"the box is malformed: {problem}", None)
      try:
        decision = self._decide(request)
        if not (isinstance(decision, DisclosureDecision) and type(decision.may_open) is bool):
          raise TypeError("the policy did not return a DisclosureDecision")
      except Exception as problem:  # fail closed: a policy that breaks refuses
        return self._record_and_return(record_base, DECISION_REFUSED, f"the policy raised {type(problem).__name__}: refused", None)
      if not decision.may_open:
        return self._record_and_return(record_base, DECISION_REFUSED, decision.reason_text, None)
      try:
        identifier_number = self._box_opening_method.open_the_box_to_an_identifier_number(box)
        identifier_text = convert_identifier_number_to_canonical_identifier_text(identifier_number)
      except (SealedBoxDoesNotOpenToAValidIdentifierNumber, BoxCannotBeOpenedBecauseNotEnoughKeyShareHoldersAnswered, ValueError) as problem:
        return self._record_and_return(record_base, DECISION_GRANTED_BUT_THE_BOX_DID_NOT_OPEN, f"{decision.reason_text}; the box did not open: {problem}", None)
      return self._record_and_return(record_base, DECISION_GRANTED_AND_OPENED, decision.reason_text, identifier_text)

  def _record_and_return(self, record_base: Dict[str, Any], decision_text: str, reason_text: str, identifier_text: Optional[str]) -> DisclosureOutcome:
    record = dict(record_base, decision=decision_text, reason=_short_text_for_the_record(reason_text), identifier=identifier_text)
    entry = self._request_log.append_record_and_return_the_new_entry(record)  # an exception here leaves the identifier unreturned (fail closed)
    was_opened = decision_text == DECISION_GRANTED_AND_OPENED
    return DisclosureOutcome(was_opened, identifier_text if was_opened else None, record["reason"], entry["sequence_number"])
