"""The public log of signed roots of a List Publisher, and the auditor that checks it (contract RC-03 (c): "appended to a hash-chained public log").

Every signed root a publisher issues for a list is appended to that list's log. An entry holds a sequence number (1, 2, 3, ...), the hash of the previous entry and its own hash
  entry_hash = SHA-256( previous_entry_hash (32 octets) || sequence_number (8 octets, big endian) || canonical JSON of the signed root record )
where the canonical JSON has its members sorted, no white space, ASCII only. Anyone who keeps the entries they saw can later check that the publisher did not drop, change or reorder
any of them: a publisher that tells different parties different histories is caught as soon as two of them compare their last entry hash (a gossip step outside this library).
What the log does NOT prove: that every list member was enrolled by an honest process, or that the entries of other lists are complete; it makes silent rewriting of ONE list's history
detectable and nothing more.
"""
from __future__ import annotations

import hashlib
import json
from typing import Any, Dict, Iterable, List, Sequence

from airs_zero_knowledge_privacy_recipes.core.signed_root_records import SignedRootRecordError, verify_signed_root_record_against_trusted_publisher_keys

EMPTY_LOG_HASH_HEXADECIMAL = "00" * 32
_ENTRY_MEMBER_NAMES = frozenset(("sequence_number", "previous_entry_hash", "entry_hash", "signed_root_record"))


class PublicLogChainBroken(Exception):
  """The entries are not an unbroken, correctly signed chain for the named list. The message says which entry and why; it never needs the entry's content."""


def compute_public_log_entry_hash_hexadecimal(previous_entry_hash_hexadecimal: str, sequence_number: int, signed_root_record: Dict[str, Any]) -> str:
  canonical_record_octets = json.dumps(signed_root_record, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
  return hashlib.sha256(bytes.fromhex(previous_entry_hash_hexadecimal) + sequence_number.to_bytes(8, "big") + canonical_record_octets).hexdigest()


def verify_public_log_entries_form_an_unbroken_chain_or_raise(
    entries: Sequence[Dict[str, Any]], trusted_publisher_public_keys_hexadecimal: Iterable[str], expected_list_name: str,
    hash_of_the_entry_before_the_first_one: str = EMPTY_LOG_HASH_HEXADECIMAL, sequence_number_of_the_entry_before_the_first_one: int = 0) -> str:
  """Checks consecutive entries: the sequence numbers continue the one given (0 for the start of the log), each previous_entry_hash equals the hash before it, each entry_hash
  is recomputed, each record is signed by a trusted publisher key and names `expected_list_name`, and the version and time of the records never go backwards (versions: equal when
  a root is re-issued, one more when the list changed; issue times: not earlier than the one before). Returns the hash of the last entry, to start the next audit from.
  Raises PublicLogChainBroken."""
  trusted_keys = tuple(trusted_publisher_public_keys_hexadecimal)
  previous_hash = hash_of_the_entry_before_the_first_one
  expected_sequence_number = sequence_number_of_the_entry_before_the_first_one + 1
  previous_record = None
  for entry in entries:
    if not isinstance(entry, dict) or set(entry.keys()) != _ENTRY_MEMBER_NAMES:
      raise PublicLogChainBroken(f"entry {expected_sequence_number}: not an object with exactly the four log entry members")
    if entry["sequence_number"] != expected_sequence_number or isinstance(entry["sequence_number"], bool):
      raise PublicLogChainBroken(f"entry {expected_sequence_number}: the sequence number is {entry['sequence_number']!r} (an entry was dropped, repeated or reordered)")
    if entry["previous_entry_hash"] != previous_hash:
      raise PublicLogChainBroken(f"entry {expected_sequence_number}: previous_entry_hash does not equal the hash of the entry before it")
    record = entry["signed_root_record"]
    try:
      verify_signed_root_record_against_trusted_publisher_keys(record, trusted_keys)
    except SignedRootRecordError as problem:
      raise PublicLogChainBroken(f"entry {expected_sequence_number}: the signed root record does not verify against the trusted keys ({problem})") from None
    if record["list_name"] != expected_list_name:
      raise PublicLogChainBroken(f"entry {expected_sequence_number}: the record names another list")
    try:
      recomputed = compute_public_log_entry_hash_hexadecimal(previous_hash, expected_sequence_number, record)
    except (ValueError, TypeError):
      raise PublicLogChainBroken(f"entry {expected_sequence_number}: the previous hash is not 64 hexadecimal digits") from None
    if entry["entry_hash"] != recomputed:
      raise PublicLogChainBroken(f"entry {expected_sequence_number}: entry_hash is not the hash of the entry's content")
    if previous_record is not None:
      if record["list_version"] not in (previous_record["list_version"], previous_record["list_version"] + 1):
        raise PublicLogChainBroken(f"entry {expected_sequence_number}: the list version jumps from {previous_record['list_version']} to {record['list_version']}")
      if record["list_version"] == previous_record["list_version"] and (record["root"] != previous_record["root"] or record["entry_count"] != previous_record["entry_count"]):
        raise PublicLogChainBroken(f"entry {expected_sequence_number}: a re-issued record changes the root or the entry count of the same version")
      if record["issued_at"] < previous_record["issued_at"]:
        raise PublicLogChainBroken(f"entry {expected_sequence_number}: the issue time goes backwards")
    previous_hash = entry["entry_hash"]
    previous_record = record
    expected_sequence_number += 1
  return previous_hash
