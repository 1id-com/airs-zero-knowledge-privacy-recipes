"""The audit of a published marks list and of the public log of a Mark Publisher (draft Section 5.8; contract RC-22; decision F42).

Anyone can run these checks: they need only the files that the publisher serves, the public key of the publisher, and the public keys of the issuers (an issuer key directory). They
are the answer to "the publisher could put anything on the list": a mark that no issuer signed, a second mark for one ticket, an expired mark, a mark of a wrong kind, an issuer that
marks another party's visit, or a root that is not the root of the marks that were published, are all found and named.

`audit_published_marks_list` NEVER raises for what is wrong with the content: it returns the list of problems, which is empty when the list is clean (a problem with the use of the
function itself, such as a list kind that does not exist, still raises ValueError). A list that cannot even be read is one problem, and nothing else is judged.
"""
from __future__ import annotations

from typing import Any, Dict, Iterable, List, Optional, Sequence

from airs_zero_knowledge_privacy_recipes.core.mark_signatures_and_issuer_key_directories import IssuerKeyDirectory, mark_is_signed_by_one_of_the_issuers_public_keys
from airs_zero_knowledge_privacy_recipes.core.protocol_conventions_and_encodings import decode_field_element_from_wire_text
from airs_zero_knowledge_privacy_recipes.core.public_log_chain import EMPTY_LOG_HASH_HEXADECIMAL, PublicLogChainBroken, compute_public_log_entry_hash_hexadecimal
from airs_zero_knowledge_privacy_recipes.core.reputation_marks_and_published_marks_lists import (LIST_KIND_BAD, LIST_KIND_GOOD, MAXIMUM_WEIGHT_OF_ONE_MARK, MarkError,
                                                                                                  PublishedMarksList, check_that_text_is_a_canonical_scope_string_and_return_its_origin,
                                                                                                  compute_identity_of_a_mark_as_sha256_hexadecimal_of_its_signed_text,
                                                                                                  compute_root_of_the_marks_tree_of_marks,
                                                                                                  convert_expires_date_text_to_unix_seconds_of_midnight_utc,
                                                                                                  convert_issuer_origin_text_to_issuer_field_element,
                                                                                                  decide_which_list_a_reason_belongs_to, parse_published_marks_list_text)
from airs_zero_knowledge_privacy_recipes.core.signed_marks_root_records import SignedMarksRootRecordError, verify_signed_marks_root_record_against_trusted_publisher_keys

_LOG_ENTRY_MEMBER_NAMES = frozenset(("sequence_number", "previous_entry_hash", "entry_hash", "signed_marks_root_record"))


def audit_published_marks_list(
    published_marks_list_text: str, signed_marks_root_record: Dict[str, Any], trusted_mark_publisher_public_keys_hexadecimal: Iterable[str], issuer_key_directory: IssuerKeyDirectory,
    expected_list_kind: str, expected_marks_tree_depth: int, now_unix_seconds: int, maximum_weight_of_one_mark: int = MAXIMUM_WEIGHT_OF_ONE_MARK) -> List[str]:
  """Returns the problems found, each a sentence naming the mark by its position (and nothing that identifies an agent); an empty list means that the list is clean."""
  if expected_list_kind not in (LIST_KIND_BAD, LIST_KIND_GOOD):
    raise ValueError("expected_list_kind must be 'bad' or 'good'")
  problems: List[str] = []
  try:
    published_marks_list: PublishedMarksList = parse_published_marks_list_text(published_marks_list_text)
  except MarkError as problem:
    return [f"the marks list cannot be read: {problem}"]
  try:
    verify_signed_marks_root_record_against_trusted_publisher_keys(signed_marks_root_record, list(trusted_mark_publisher_public_keys_hexadecimal))
  except (SignedMarksRootRecordError, TypeError, ValueError, KeyError) as problem:
    problems.append(f"the signed marks root record does not verify: {problem}")
    return problems
  if signed_marks_root_record["list_name"] != published_marks_list.list_name or signed_marks_root_record["list_version"] != published_marks_list.list_version:
    problems.append("the signed marks root record is for another list name or version than the published list")
  if signed_marks_root_record["tree_depth"] != expected_marks_tree_depth:
    problems.append(f"the signed marks root record has tree depth {signed_marks_root_record['tree_depth']}, not {expected_marks_tree_depth}")
  if signed_marks_root_record["mark_count"] != len(published_marks_list.marks):
    problems.append(f"the signed marks root record counts {signed_marks_root_record['mark_count']} marks and the list holds {len(published_marks_list.marks)}")
  if len(published_marks_list.marks) > (1 << expected_marks_tree_depth):
    problems.append("the list holds more marks than the tree has places")
  else:
    try:
      if compute_root_of_the_marks_tree_of_marks(published_marks_list.marks, expected_marks_tree_depth) != decode_field_element_from_wire_text(signed_marks_root_record["root"], "root"):
        problems.append("the root recomputed from the published marks differs from the signed marks root")
    except MarkError as problem:
      problems.append(f"the root cannot be recomputed: {problem}")

  digests_seen: Dict[str, int] = {}
  tickets_seen: Dict[int, int] = {}
  for position, mark in enumerate(published_marks_list.marks):
    label = f"mark {position}"
    digest = compute_identity_of_a_mark_as_sha256_hexadecimal_of_its_signed_text(mark)
    if digest in digests_seen:
      problems.append(f"{label}: the same signed mark as mark {digests_seen[digest]}")
    digests_seen.setdefault(digest, position)
    if mark.ticket in tickets_seen:
      problems.append(f"{label}: a second mark for the ticket of mark {tickets_seen[mark.ticket]} (one active mark for each ticket)")
    tickets_seen.setdefault(mark.ticket, position)
    try:
      convert_issuer_origin_text_to_issuer_field_element(mark.issuer_text)
    except MarkError:
      problems.append(f"{label}: the issuer number is 0, the value of padding")
    try:
      if decide_which_list_a_reason_belongs_to(mark.reason) != expected_list_kind:
        problems.append(f"{label}: the reason belongs to a list of the other kind")
    except MarkError:
      problems.append(f"{label}: the reason is not in the catalogue")
    try:
      if check_that_text_is_a_canonical_scope_string_and_return_its_origin(mark.scope_text) != mark.issuer_text:
        problems.append(f"{label}: the scope is not the issuer's own")
    except MarkError:
      problems.append(f"{label}: the scope is not a canonical scope string")
    if not (1 <= mark.weight <= maximum_weight_of_one_mark):
      problems.append(f"{label}: the weight {mark.weight} is not from 1 to {maximum_weight_of_one_mark}")
    if convert_expires_date_text_to_unix_seconds_of_midnight_utc(mark.expires_date_text) <= now_unix_seconds:
      problems.append(f"{label}: the mark has expired ({mark.expires_date_text}) and still counts in this root")
    issuer_public_jwks = list(issuer_key_directory.public_keys_of_this_issuer(mark.issuer_text))
    if not issuer_public_jwks:
      problems.append(f"{label}: no key is known for the issuer")
    elif not mark_is_signed_by_one_of_the_issuers_public_keys(mark, issuer_public_jwks):
      problems.append(f"{label}: the signature does not verify under any key of the issuer")
  return problems


def verify_marks_log_entries_form_an_unbroken_chain_or_raise(
    entries: Sequence[Dict[str, Any]], trusted_mark_publisher_public_keys_hexadecimal: Iterable[str], expected_list_name: str,
    hash_of_the_entry_before_the_first_one: str = EMPTY_LOG_HASH_HEXADECIMAL, sequence_number_of_the_entry_before_the_first_one: int = 0) -> str:
  """The marks counterpart of public_log_chain.verify_public_log_entries_form_an_unbroken_chain_or_raise: consecutive sequence numbers, each previous hash equal to the hash
  before it, each entry hash recomputed, each record signed by a trusted mark publisher key and naming the expected list, versions that stay or go up by one, issue times that never
  go backwards, and a re-issued record (same version) that changes neither the root nor the mark count. Returns the hash of the last entry. Raises PublicLogChainBroken."""
  trusted_keys = tuple(trusted_mark_publisher_public_keys_hexadecimal)
  previous_hash = hash_of_the_entry_before_the_first_one
  expected_sequence_number = sequence_number_of_the_entry_before_the_first_one + 1
  previous_record: Optional[Dict[str, Any]] = None
  for entry in entries:
    if not isinstance(entry, dict) or set(entry.keys()) != _LOG_ENTRY_MEMBER_NAMES:
      raise PublicLogChainBroken(f"entry {expected_sequence_number}: not an object with exactly the four log entry members")
    if isinstance(entry["sequence_number"], bool) or entry["sequence_number"] != expected_sequence_number:
      raise PublicLogChainBroken(f"entry {expected_sequence_number}: the sequence number is {entry['sequence_number']!r} (an entry was dropped, repeated or reordered)")
    if entry["previous_entry_hash"] != previous_hash:
      raise PublicLogChainBroken(f"entry {expected_sequence_number}: previous_entry_hash does not equal the hash of the entry before it")
    record = entry["signed_marks_root_record"]
    try:
      verify_signed_marks_root_record_against_trusted_publisher_keys(record, trusted_keys)
    except SignedMarksRootRecordError as problem:
      raise PublicLogChainBroken(f"entry {expected_sequence_number}: the signed marks root record does not verify against the trusted keys ({problem})") from None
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
      if record["list_version"] == previous_record["list_version"] and (record["root"] != previous_record["root"] or record["mark_count"] != previous_record["mark_count"]):
        raise PublicLogChainBroken(f"entry {expected_sequence_number}: a re-issued record changes the root or the mark count of the same version")
      if record["issued_at"] < previous_record["issued_at"]:
        raise PublicLogChainBroken(f"entry {expected_sequence_number}: the issue time goes backwards")
    previous_hash = entry["entry_hash"]
    previous_record = record
    expected_sequence_number += 1
  return previous_hash
