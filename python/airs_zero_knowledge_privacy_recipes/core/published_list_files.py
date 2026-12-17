"""The published list file: what a List Publisher publishes and an agent downloads (contract RC-03: "the published list file contains commitments only").

Format (UTF-8 JSON object with exactly these four members):
  {"format": "airs-zkpr-published-list-v1", "list_name": "<list name>", "list_version": <integer>, "entries": ["0x<64 hex>", ...]}
`entries` are the leaves of the Merkle tree in position order; a removed entry is the leaf 0 (convention F18) and later entries keep their positions. A published list never
holds the same non-zero entry twice. The signed root record (core/signed_root_records.py) travels separately and covers the root of this list.
"""
from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .bn254_field_and_baby_jubjub_constants import BN254_SCALAR_FIELD_PRIME
from .poseidon_merkle_tree_with_fixed_depth import PoseidonMerkleTreeWithFixedDepth
from .protocol_conventions_and_encodings import (DEFAULT_MERKLE_TREE_DEPTH, PROTOCOL_CONVENTIONS, decode_field_element_from_wire_text,
                                                 encode_field_element_as_wire_text)

PUBLISHED_LIST_FORMAT_TEXT = "airs-zkpr-published-list-v1"
_LIST_NAME_PATTERN = re.compile(PROTOCOL_CONVENTIONS["signed_root_record"]["list_name_pattern"].replace("^", "", 1).replace("$", "", 1) + r"\Z")
_MAXIMUM_SAFE_INTEGER = 9007199254740991
_PUBLISHED_LIST_MEMBER_NAMES = frozenset(("format", "list_name", "list_version", "entries"))


class PublishedListError(Exception):
  """The published list file or its contents are not acceptable (the message says why; it never contains secrets)."""


class PublishedList:
  """An immutable list: name, version and the leaves in position order (0 marks a removed entry)."""

  __slots__ = ("list_name", "list_version", "entries")

  def __init__(self, list_name: str, list_version: int, entries: Sequence[int]):
    if not (isinstance(list_name, str) and _LIST_NAME_PATTERN.match(list_name)):
      raise PublishedListError("list_name does not match the list name pattern of the specification")
    if not (type(list_version) is int and 0 <= list_version <= _MAXIMUM_SAFE_INTEGER):
      raise PublishedListError("list_version must be an integer from 0 to 9007199254740991")
    entry_tuple = tuple(entries)
    seen_nonzero_entries = set()
    for position, entry in enumerate(entry_tuple):
      if not (type(entry) is int and 0 <= entry < BN254_SCALAR_FIELD_PRIME):
        raise PublishedListError(f"entry at position {position} is not an integer below the field prime")
      if entry != 0:
        if entry in seen_nonzero_entries:
          raise PublishedListError(f"entry at position {position} is a duplicate of an earlier entry")
        seen_nonzero_entries.add(entry)
    object.__setattr__(self, "list_name", list_name)
    object.__setattr__(self, "list_version", list_version)
    object.__setattr__(self, "entries", entry_tuple)

  def __setattr__(self, name, value):
    raise AttributeError("a PublishedList cannot be changed")

  def __delattr__(self, name):
    raise AttributeError("a PublishedList cannot be changed")

  @property
  def number_of_live_entries(self) -> int:
    return sum(1 for entry in self.entries if entry != 0)

  def position_of_entry_or_none(self, entry: int) -> Optional[int]:
    if entry == 0:
      return None
    for position, candidate in enumerate(self.entries):
      if candidate == entry:
        return position
    return None

  def build_merkle_tree(self, tree_depth: int = DEFAULT_MERKLE_TREE_DEPTH) -> PoseidonMerkleTreeWithFixedDepth:
    if len(self.entries) > (1 << tree_depth):
      raise PublishedListError("the list has more positions than a tree of this depth can hold")
    return PoseidonMerkleTreeWithFixedDepth(tree_depth, list(self.entries))


def render_published_list_text(published_list: PublishedList) -> str:
  """The file text a publisher serves: compact JSON, members in the order of the format description, entries in wire form."""
  document = {"format": PUBLISHED_LIST_FORMAT_TEXT, "list_name": published_list.list_name, "list_version": published_list.list_version,
              "entries": [encode_field_element_as_wire_text(entry) for entry in published_list.entries]}
  return json.dumps(document, separators=(",", ":")) + "\n"


def parse_published_list_text(text: str) -> PublishedList:
  if not isinstance(text, str):
    raise PublishedListError("the published list must be given as text")
  try:
    document = json.loads(text)
  except ValueError:
    raise PublishedListError("the published list is not valid JSON") from None
  if not isinstance(document, dict) or set(document.keys()) != _PUBLISHED_LIST_MEMBER_NAMES:
    raise PublishedListError("the published list must be a JSON object with exactly the members format, list_name, list_version and entries")
  if document["format"] != PUBLISHED_LIST_FORMAT_TEXT:
    raise PublishedListError("the published list has an unknown format text")
  list_version = document["list_version"]
  if isinstance(list_version, float) and list_version.is_integer():
    list_version = int(list_version)
  if not isinstance(document["entries"], list):
    raise PublishedListError("entries must be a list")
  try:
    entries = [decode_field_element_from_wire_text(entry, f"entries[{position}]") for position, entry in enumerate(document["entries"])]
  except (ValueError, TypeError) as error:
    raise PublishedListError(str(error)) from None
  return PublishedList(document["list_name"], list_version, entries)
