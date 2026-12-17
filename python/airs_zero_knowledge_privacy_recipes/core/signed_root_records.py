"""Signed root records of the publishers' lists (draft Section 4.2 step 2, RC-03), and the trust step that a Relying Party applies to them.

A publisher signs, with Ed25519, the text built from: the list name, the list version, the number of entries, the time of issue, the tree
depth, the root and its own public key (spec/protocol_conventions.json "signed_root_record"). Changing any one of those values breaks the
signature, so a root signed for one list or version cannot be offered for another. The signed text is a fixed-order line format (not JSON), so
that no canonical-JSON rule can differ between languages.

A Relying Party never hands raw records to a verifier. It calls trust_signed_list_root (or trust_signed_list_roots) with the publisher keys
it has chosen to trust; that call checks the signature and returns TrustedSignedListRoot objects, which can only be made by that call.
"""
from __future__ import annotations

import re
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .bn254_field_and_baby_jubjub_constants import BN254_SCALAR_FIELD_PRIME
from .protocol_conventions_and_encodings import (
  PROTOCOL_CONVENTIONS, decode_field_element_from_wire_text, decode_lowercase_hexadecimal_text_of_exact_octet_count, encode_field_element_as_wire_text)

_SPECIFICATION = PROTOCOL_CONVENTIONS["signed_root_record"]
SIGNED_ROOT_FORMAT_TEXT = _SPECIFICATION["format_text"]
SIGNED_ROOT_FIELDS_IN_SIGNED_ORDER: Tuple[str, ...] = tuple(_SPECIFICATION["fields_in_signed_order"])
SIGNED_ROOT_RECORD_KEYS = frozenset(("format",) + SIGNED_ROOT_FIELDS_IN_SIGNED_ORDER + ("signature",))
_LIST_NAME_PATTERN = re.compile(_SPECIFICATION["list_name_pattern"].replace("^", "", 1).replace("$", "", 1) + r"\Z")
_MAXIMUM_SAFE_INTEGER = 9007199254740991
_MAXIMUM_TREE_DEPTH = int(PROTOCOL_CONVENTIONS["merkle_tree"]["maximum_supported_depth"])
_INTEGER_FIELD_NAMES = ("list_version", "entry_count", "issued_at", "tree_depth")


class SignedRootRecordError(Exception):
  """A signed root record is malformed, untrusted or has a bad signature; the message says which."""


def _require_integer_field(record: Dict[str, object], field_name: str) -> int:
  """Returns the integer value. A JSON number such as 3.0 is accepted as 3 because JavaScript cannot tell 3.0 from 3 after parsing; the
  signature covers the decimal text of the VALUE, so the spelling of the number in the JSON text has no effect on what is signed."""
  value = record[field_name]
  if isinstance(value, bool) or not isinstance(value, (int, float)) or (isinstance(value, float) and not value.is_integer()):
    raise SignedRootRecordError(f"{field_name} must be an integer from 0 to {_MAXIMUM_SAFE_INTEGER}")
  integer_value = int(value)
  if not (0 <= integer_value <= _MAXIMUM_SAFE_INTEGER):
    raise SignedRootRecordError(f"{field_name} must be an integer from 0 to {_MAXIMUM_SAFE_INTEGER}")
  return integer_value


def compute_signed_text_octets_of_root_record_fields(record: Dict[str, object]) -> bytes:
  """The exact octets that are signed. Validates every field; raises SignedRootRecordError on anything non-canonical."""
  if not isinstance(record, dict):
    raise SignedRootRecordError("a signed root record must be an object")
  for field_name in SIGNED_ROOT_FIELDS_IN_SIGNED_ORDER:
    if field_name not in record:
      raise SignedRootRecordError(f"field {field_name} is missing")
  list_name = record["list_name"]
  if not isinstance(list_name, str) or _LIST_NAME_PATTERN.match(list_name) is None:
    raise SignedRootRecordError("list_name does not match the allowed pattern")
  integer_values = {field_name: _require_integer_field(record, field_name) for field_name in _INTEGER_FIELD_NAMES}
  if not (1 <= integer_values["tree_depth"] <= _MAXIMUM_TREE_DEPTH):
    raise SignedRootRecordError("tree_depth is out of range")
  if integer_values["entry_count"] > (1 << integer_values["tree_depth"]):
    raise SignedRootRecordError("entry_count exceeds the capacity of the tree")
  try:
    decode_field_element_from_wire_text(record["root"], "root")
    decode_lowercase_hexadecimal_text_of_exact_octet_count(record["publisher_public_key"], 32, "publisher_public_key")
  except ValueError as problem:
    raise SignedRootRecordError(str(problem)) from problem
  lines = [SIGNED_ROOT_FORMAT_TEXT] + [
    f"{field_name}={integer_values[field_name] if field_name in integer_values else record[field_name]}" for field_name in SIGNED_ROOT_FIELDS_IN_SIGNED_ORDER]
  return ("\n".join(lines) + "\n").encode("utf-8")


def generate_publisher_signing_seed_and_public_key_hexadecimal() -> Tuple[str, str]:
  """Development helper: a fresh Ed25519 key. Returns (private seed hex, public key hex). Keep the seed secret."""
  private_key = Ed25519PrivateKey.generate()
  seed = private_key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
  public_key = private_key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
  return seed.hex(), public_key.hex()


def derive_public_key_hexadecimal_from_signing_seed_hexadecimal(signing_seed_hexadecimal: str) -> str:
  private_key = Ed25519PrivateKey.from_private_bytes(decode_lowercase_hexadecimal_text_of_exact_octet_count(signing_seed_hexadecimal, 32, "signing seed"))
  return private_key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()


def create_signed_root_record(
    signing_seed_hexadecimal: str, list_name: str, list_version: int, entry_count: int, issued_at: int, tree_depth: int, root: int) -> Dict[str, object]:
  private_key = Ed25519PrivateKey.from_private_bytes(decode_lowercase_hexadecimal_text_of_exact_octet_count(signing_seed_hexadecimal, 32, "signing seed"))
  record: Dict[str, object] = {
    "format": SIGNED_ROOT_FORMAT_TEXT, "list_name": list_name, "list_version": list_version, "entry_count": entry_count, "issued_at": issued_at,
    "tree_depth": tree_depth, "root": encode_field_element_as_wire_text(root),
    "publisher_public_key": private_key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()}
  record["signature"] = private_key.sign(compute_signed_text_octets_of_root_record_fields(record)).hex()
  return record


def verify_signed_root_record_against_trusted_publisher_keys(record: Dict[str, object], trusted_publisher_public_keys_hexadecimal: Iterable[str]) -> None:
  """Raises SignedRootRecordError unless the record is canonical, signed by one of the trusted keys, and the signature verifies."""
  if not isinstance(record, dict) or set(record.keys()) != SIGNED_ROOT_RECORD_KEYS:
    raise SignedRootRecordError("the record must be an object with exactly the fields of a signed root record")
  if record["format"] != SIGNED_ROOT_FORMAT_TEXT:
    raise SignedRootRecordError("unknown record format")
  signed_text = compute_signed_text_octets_of_root_record_fields(record)
  trusted_keys: Set[str] = set(trusted_publisher_public_keys_hexadecimal)
  if record["publisher_public_key"] not in trusted_keys:
    raise SignedRootRecordError("the publisher key is not one of the trusted keys")
  try:
    signature = decode_lowercase_hexadecimal_text_of_exact_octet_count(record["signature"], 64, "signature")
  except ValueError as problem:
    raise SignedRootRecordError(str(problem)) from problem
  public_key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(record["publisher_public_key"]))
  try:
    public_key.verify(signature, signed_text)
  except InvalidSignature as problem:
    raise SignedRootRecordError("the signature does not verify") from problem


_TRUST_TOKEN = object()


class TrustedSignedListRoot:
  """A root record whose signature was checked against a trusted publisher key. Only trust_signed_list_root makes these."""

  __slots__ = ("list_name", "list_version", "entry_count", "issued_at", "tree_depth", "root", "publisher_public_key_hexadecimal")

  def __init__(self, trust_token, list_name, list_version, entry_count, issued_at, tree_depth, root, publisher_public_key_hexadecimal):
    if trust_token is not _TRUST_TOKEN:
      raise TypeError("TrustedSignedListRoot objects are made only by trust_signed_list_root")
    for name, value in (("list_name", list_name), ("list_version", list_version), ("entry_count", entry_count), ("issued_at", issued_at),
                        ("tree_depth", tree_depth), ("root", root), ("publisher_public_key_hexadecimal", publisher_public_key_hexadecimal)):
      object.__setattr__(self, name, value)

  def __setattr__(self, name, value):
    raise AttributeError("TrustedSignedListRoot is immutable")

  def __delattr__(self, name):
    raise AttributeError("TrustedSignedListRoot is immutable")

  def __repr__(self) -> str:
    return f"TrustedSignedListRoot(list_name={self.list_name!r}, list_version={self.list_version}, entry_count={self.entry_count}, issued_at={self.issued_at})"


def trust_signed_list_root(record: Dict[str, object], trusted_publisher_public_keys_hexadecimal: Iterable[str]) -> TrustedSignedListRoot:
  verify_signed_root_record_against_trusted_publisher_keys(record, trusted_publisher_public_keys_hexadecimal)
  return TrustedSignedListRoot(
    _TRUST_TOKEN, record["list_name"], _require_integer_field(record, "list_version"), _require_integer_field(record, "entry_count"),
    _require_integer_field(record, "issued_at"), _require_integer_field(record, "tree_depth"),
    decode_field_element_from_wire_text(record["root"], "root"), record["publisher_public_key"])


def trust_signed_list_roots(records: Sequence[Dict[str, object]], trusted_publisher_public_keys_hexadecimal: Iterable[str]) -> List[TrustedSignedListRoot]:
  """Fail closed: the first record that does not verify raises SignedRootRecordError (nothing is partly trusted)."""
  trusted_keys = list(trusted_publisher_public_keys_hexadecimal)
  return [trust_signed_list_root(record, trusted_keys) for record in records]


def select_newest_signed_root_record_of_a_list(
    records: Sequence[Dict[str, object]], list_name: str, trusted_publisher_public_keys_hexadecimal: Iterable[str]) -> Optional[Dict[str, object]]:
  """The agent's side of rule 4 ("use the newest root"): among the records that belong to this list AND verify against a trusted publisher key, the one with the greatest
  issued_at (ties: the greater list_version, then the greater entry_count). A record that does not verify is ignored, never preferred, so a forged "newer" record changes nothing.
  Returns the record itself (the dictionary that was passed in), or None when no record qualifies."""
  trusted_keys = list(trusted_publisher_public_keys_hexadecimal)
  best_record = None
  best_rank = None
  for record in records:
    try:
      trusted_root = trust_signed_list_root(record, trusted_keys)
    except (SignedRootRecordError, TypeError, ValueError, KeyError):
      continue
    if trusted_root.list_name != list_name:
      continue
    rank = (trusted_root.issued_at, trusted_root.list_version, trusted_root.entry_count)
    if best_rank is None or rank > best_rank:
      best_rank, best_record = rank, record
  return best_record
