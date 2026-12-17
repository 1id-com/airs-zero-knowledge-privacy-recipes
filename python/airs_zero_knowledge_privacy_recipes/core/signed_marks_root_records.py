"""Signed marks root records of the Mark Publisher (draft Section 5.8 "signs a new root", decision F42), and the trust step that a relying party and an agent apply to them.

A Mark Publisher signs, with Ed25519, the text built from: the marks list name, the list version, the number of marks, the time of issue, the tree depth, the root and its own public
key (spec/protocol_conventions.json section `signed_marks_root_record`). The format line of the signed text is NOT the one of a list root (`airs-zkpr-signed-marks-root-v1` against
`airs-zkpr-signed-root-v1`), so a signature that a publisher made on a list root can never be offered as a marks root, and the reverse, even when one key signs both.

As for list roots, nobody hands a raw record to a verifier: `trust_signed_marks_root` checks the signature against the keys the caller has chosen to trust and returns a
`TrustedSignedMarksRoot`, which only that call can make.
"""
from __future__ import annotations

import re
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .protocol_conventions_and_encodings import (PROTOCOL_CONVENTIONS, decode_field_element_from_wire_text, decode_lowercase_hexadecimal_text_of_exact_octet_count,
                                                 encode_field_element_as_wire_text)

_SPECIFICATION = PROTOCOL_CONVENTIONS["signed_marks_root_record"]
SIGNED_MARKS_ROOT_FORMAT_TEXT: str = _SPECIFICATION["format_text"]
SIGNED_MARKS_ROOT_FIELDS_IN_SIGNED_ORDER: Tuple[str, ...] = tuple(_SPECIFICATION["fields_in_signed_order"])
SIGNED_MARKS_ROOT_RECORD_KEYS = frozenset(("format",) + SIGNED_MARKS_ROOT_FIELDS_IN_SIGNED_ORDER + ("signature",))
_LIST_NAME_PATTERN = re.compile(PROTOCOL_CONVENTIONS["signed_root_record"]["list_name_pattern"].replace("^", "", 1).replace("$", "", 1) + r"\Z")
_MAXIMUM_SAFE_INTEGER = 9007199254740991
_MAXIMUM_TREE_DEPTH = int(PROTOCOL_CONVENTIONS["merkle_tree"]["maximum_supported_depth"])
_INTEGER_FIELD_NAMES = ("list_version", "mark_count", "issued_at", "tree_depth")


class SignedMarksRootRecordError(Exception):
  """A signed marks root record is malformed, untrusted or has a bad signature; the message says which."""


def _require_integer_field(record: Dict[str, object], field_name: str) -> int:
  """The integer value. A JSON number such as 3.0 is accepted as 3 because JavaScript cannot tell 3.0 from 3 after parsing; the signature covers the decimal text of the VALUE."""
  value = record[field_name]
  if isinstance(value, bool) or not isinstance(value, (int, float)) or (isinstance(value, float) and not value.is_integer()):
    raise SignedMarksRootRecordError(f"{field_name} must be an integer from 0 to {_MAXIMUM_SAFE_INTEGER}")
  integer_value = int(value)
  if not (0 <= integer_value <= _MAXIMUM_SAFE_INTEGER):
    raise SignedMarksRootRecordError(f"{field_name} must be an integer from 0 to {_MAXIMUM_SAFE_INTEGER}")
  return integer_value


def compute_signed_text_octets_of_marks_root_record_fields(record: Dict[str, object]) -> bytes:
  """The exact octets that are signed. Validates every field; raises SignedMarksRootRecordError on anything non-canonical."""
  if not isinstance(record, dict):
    raise SignedMarksRootRecordError("a signed marks root record must be an object")
  for field_name in SIGNED_MARKS_ROOT_FIELDS_IN_SIGNED_ORDER:
    if field_name not in record:
      raise SignedMarksRootRecordError(f"field {field_name} is missing")
  list_name = record["list_name"]
  if not isinstance(list_name, str) or _LIST_NAME_PATTERN.match(list_name) is None:
    raise SignedMarksRootRecordError("list_name does not match the allowed pattern")
  integer_values = {field_name: _require_integer_field(record, field_name) for field_name in _INTEGER_FIELD_NAMES}
  if not (1 <= integer_values["tree_depth"] <= _MAXIMUM_TREE_DEPTH):
    raise SignedMarksRootRecordError("tree_depth is out of range")
  if integer_values["mark_count"] > (1 << integer_values["tree_depth"]):
    raise SignedMarksRootRecordError("mark_count exceeds the capacity of the tree")
  try:
    decode_field_element_from_wire_text(record["root"], "root")
    decode_lowercase_hexadecimal_text_of_exact_octet_count(record["publisher_public_key"], 32, "publisher_public_key")
  except ValueError as problem:
    raise SignedMarksRootRecordError(str(problem)) from problem
  lines = [SIGNED_MARKS_ROOT_FORMAT_TEXT] + [
    f"{field_name}={integer_values[field_name] if field_name in integer_values else record[field_name]}" for field_name in SIGNED_MARKS_ROOT_FIELDS_IN_SIGNED_ORDER]
  return ("\n".join(lines) + "\n").encode("utf-8")


def create_signed_marks_root_record(
    signing_seed_hexadecimal: str, list_name: str, list_version: int, mark_count: int, issued_at: int, tree_depth: int, root: int) -> Dict[str, object]:
  private_key = Ed25519PrivateKey.from_private_bytes(decode_lowercase_hexadecimal_text_of_exact_octet_count(signing_seed_hexadecimal, 32, "signing seed"))
  record: Dict[str, object] = {
    "format": SIGNED_MARKS_ROOT_FORMAT_TEXT, "list_name": list_name, "list_version": list_version, "mark_count": mark_count, "issued_at": issued_at,
    "tree_depth": tree_depth, "root": encode_field_element_as_wire_text(root),
    "publisher_public_key": private_key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()}
  record["signature"] = private_key.sign(compute_signed_text_octets_of_marks_root_record_fields(record)).hex()
  return record


def verify_signed_marks_root_record_against_trusted_publisher_keys(record: Dict[str, object], trusted_publisher_public_keys_hexadecimal: Iterable[str]) -> None:
  """Raises SignedMarksRootRecordError unless the record is canonical, signed by one of the trusted keys, and the signature verifies."""
  if not isinstance(record, dict) or set(record.keys()) != SIGNED_MARKS_ROOT_RECORD_KEYS:
    raise SignedMarksRootRecordError("the record must be an object with exactly the fields of a signed marks root record")
  if record["format"] != SIGNED_MARKS_ROOT_FORMAT_TEXT:
    raise SignedMarksRootRecordError("unknown record format")
  signed_text = compute_signed_text_octets_of_marks_root_record_fields(record)
  trusted_keys: Set[str] = set(trusted_publisher_public_keys_hexadecimal)
  if record["publisher_public_key"] not in trusted_keys:
    raise SignedMarksRootRecordError("the publisher key is not one of the trusted keys")
  try:
    signature = decode_lowercase_hexadecimal_text_of_exact_octet_count(record["signature"], 64, "signature")
  except ValueError as problem:
    raise SignedMarksRootRecordError(str(problem)) from problem
  public_key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(record["publisher_public_key"]))
  try:
    public_key.verify(signature, signed_text)
  except InvalidSignature as problem:
    raise SignedMarksRootRecordError("the signature does not verify") from problem


_TRUST_TOKEN = object()


class TrustedSignedMarksRoot:
  """A marks root record whose signature was checked against a trusted publisher key. Only trust_signed_marks_root makes these."""

  __slots__ = ("list_name", "list_version", "mark_count", "issued_at", "tree_depth", "root", "publisher_public_key_hexadecimal")

  def __init__(self, trust_token, list_name, list_version, mark_count, issued_at, tree_depth, root, publisher_public_key_hexadecimal):
    if trust_token is not _TRUST_TOKEN:
      raise TypeError("TrustedSignedMarksRoot objects are made only by trust_signed_marks_root")
    for name, value in (("list_name", list_name), ("list_version", list_version), ("mark_count", mark_count), ("issued_at", issued_at),
                        ("tree_depth", tree_depth), ("root", root), ("publisher_public_key_hexadecimal", publisher_public_key_hexadecimal)):
      object.__setattr__(self, name, value)

  def __setattr__(self, name, value):
    raise AttributeError("TrustedSignedMarksRoot is immutable")

  def __delattr__(self, name):
    raise AttributeError("TrustedSignedMarksRoot is immutable")

  def __repr__(self) -> str:
    return f"TrustedSignedMarksRoot(list_name={self.list_name!r}, list_version={self.list_version}, mark_count={self.mark_count}, issued_at={self.issued_at})"


def trust_signed_marks_root(record: Dict[str, object], trusted_publisher_public_keys_hexadecimal: Iterable[str]) -> TrustedSignedMarksRoot:
  verify_signed_marks_root_record_against_trusted_publisher_keys(record, trusted_publisher_public_keys_hexadecimal)
  return TrustedSignedMarksRoot(
    _TRUST_TOKEN, record["list_name"], _require_integer_field(record, "list_version"), _require_integer_field(record, "mark_count"), _require_integer_field(record, "issued_at"),
    _require_integer_field(record, "tree_depth"), decode_field_element_from_wire_text(record["root"], "root"), record["publisher_public_key"])


def trust_signed_marks_roots(records: Sequence[Dict[str, object]], trusted_publisher_public_keys_hexadecimal: Iterable[str]) -> List[TrustedSignedMarksRoot]:
  """Fail closed: the first record that does not verify raises SignedMarksRootRecordError (nothing is partly trusted)."""
  trusted_keys = list(trusted_publisher_public_keys_hexadecimal)
  return [trust_signed_marks_root(record, trusted_keys) for record in records]


def select_newest_signed_marks_root_record_of_a_marks_list(
    records: Sequence[Dict[str, object]], list_name: str, trusted_publisher_public_keys_hexadecimal: Iterable[str]) -> Optional[Dict[str, object]]:
  """The agent's side of rule 4 for marks: among the records of this marks list that verify against a trusted publisher key, the one with the greatest issued_at (ties: the greater
  list_version, then the greater mark_count). A record that does not verify is ignored, never preferred. Returns the record itself, or None when no record qualifies."""
  trusted_keys = list(trusted_publisher_public_keys_hexadecimal)
  best_record = None
  best_rank = None
  for record in records:
    try:
      trusted_root = trust_signed_marks_root(record, trusted_keys)
    except (SignedMarksRootRecordError, TypeError, ValueError, KeyError):
      continue
    if trusted_root.list_name != list_name:
      continue
    rank = (trusted_root.issued_at, trusted_root.list_version, trusted_root.mark_count)
    if best_rank is None or rank > best_rank:
      best_rank, best_record = rank, record
  return best_record
