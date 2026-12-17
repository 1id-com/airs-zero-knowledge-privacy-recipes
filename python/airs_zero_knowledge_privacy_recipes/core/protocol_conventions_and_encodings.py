"""The encodings and conventions of the recipes (spec/protocol_conventions.json): field element wire form, challenges, string_to_field,
origins and scope strings, strict hexadecimal. The JavaScript module of the same name implements the same rules; gates C1.2 and H0.4
compare the two.

Every decoder is STRICT: it accepts exactly one textual form per value (no uppercase digits, no missing padding, no trailing newline, no
value at or above the field prime), because a verifier that accepts two spellings of one value can be made to disagree with another one.
"""
from __future__ import annotations

import hashlib
import os
import re
from typing import Tuple

from .bn254_field_and_baby_jubjub_constants import BN254_SCALAR_FIELD_PRIME
from .specification_files_locator import load_specification_json_file

PROTOCOL_CONVENTIONS = load_specification_json_file("protocol_conventions.json")
PROTOCOL_IDENTIFIER = PROTOCOL_CONVENTIONS["protocol_identifier"]

CHALLENGE_RANDOM_OCTETS = int(PROTOCOL_CONVENTIONS["challenge"]["random_octets"])
STRING_TO_FIELD_PREFIX_TEXT = PROTOCOL_CONVENTIONS["string_to_field"]["prefix_text"]
STRING_TO_FIELD_ALLOWED_PURPOSES = tuple(PROTOCOL_CONVENTIONS["string_to_field"]["allowed_purposes"])
STRING_TO_FIELD_KEPT_OCTETS = int(PROTOCOL_CONVENTIONS["string_to_field"]["kept_octets"])
SCOPE_STRING_PREFIX = "airs-ticket-v1"
SCOPE_PERIOD_TEXT_MAXIMUM_OCTETS = int(PROTOCOL_CONVENTIONS["scope"]["period_text_maximum_octets"])
DEFAULT_MINIMUM_LIST_SIZE = int(PROTOCOL_CONVENTIONS["defaults"]["minimum_list_size"])
DEFAULT_MAXIMUM_ROOT_AGE_IN_SECONDS = int(PROTOCOL_CONVENTIONS["defaults"]["maximum_root_age_in_seconds"])
DEFAULT_MERKLE_TREE_DEPTH = int(PROTOCOL_CONVENTIONS["merkle_tree"]["default_depth"])

_FIELD_ELEMENT_WIRE_PATTERN = re.compile(r"0x[0-9a-f]{64}\Z")
_LOWERCASE_HEX_PATTERN_CACHE = {}
_MAXIMUM_ORIGIN_OCTETS = 253
_HOST_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
_ORIGIN_PATTERN = re.compile(rf"(?P<scheme>[A-Za-z]+)://(?P<host>{_HOST_LABEL}(?:\.{_HOST_LABEL})*)(?::(?P<port>[1-9][0-9]{{0,4}}))?\Z")
_DEFAULT_PORT_BY_SCHEME = {"http": 80, "https": 443}


def encode_field_element_as_wire_text(field_element: int) -> str:
  if not isinstance(field_element, int) or isinstance(field_element, bool):
    raise TypeError("a field element must be an int")
  if not (0 <= field_element < BN254_SCALAR_FIELD_PRIME):
    raise ValueError("not a canonical field element (0 <= x < p)")
  return "0x" + format(field_element, "064x")


def decode_field_element_from_wire_text(wire_text: str, description_of_the_value: str = "field element") -> int:
  if not isinstance(wire_text, str) or _FIELD_ELEMENT_WIRE_PATTERN.match(wire_text) is None:
    raise ValueError(f"{description_of_the_value} is not 0x followed by exactly 64 lowercase hexadecimal digits")
  value = int(wire_text[2:], 16)
  if value >= BN254_SCALAR_FIELD_PRIME:
    raise ValueError(f"{description_of_the_value} is not below the field prime")
  return value


def encode_octets_as_lowercase_hexadecimal_text(octets: bytes) -> str:
  return octets.hex()


def decode_lowercase_hexadecimal_text_of_exact_octet_count(text: str, exact_octet_count: int, description_of_the_value: str) -> bytes:
  pattern = _LOWERCASE_HEX_PATTERN_CACHE.setdefault(exact_octet_count, re.compile(rf"[0-9a-f]{{{2 * exact_octet_count}}}\Z"))
  if not isinstance(text, str) or pattern.match(text) is None:
    raise ValueError(f"{description_of_the_value} is not exactly {2 * exact_octet_count} lowercase hexadecimal digits")
  return bytes.fromhex(text)


def convert_text_to_field_element_by_purpose(purpose: str, text: str) -> int:
  """string_to_field: the first 31 octets of SHA-256("airs-zkpr-v1/string-to-field/" purpose 0x00 UTF-8(text)), big-endian."""
  if purpose not in STRING_TO_FIELD_ALLOWED_PURPOSES:
    raise ValueError(f"unknown string_to_field purpose {purpose!r}")
  if not isinstance(text, str):
    raise TypeError("text must be a str")
  try:
    text_octets = text.encode("utf-8")
  except UnicodeEncodeError as problem:
    raise ValueError("text is not well-formed Unicode (it contains a lone surrogate)") from problem
  digest = hashlib.sha256(STRING_TO_FIELD_PREFIX_TEXT.encode("ascii") + purpose.encode("ascii") + b"\x00" + text_octets).digest()
  return int.from_bytes(digest[:STRING_TO_FIELD_KEPT_OCTETS], "big")


def canonicalize_origin_text(origin_text: str) -> str:
  """Returns the canonical origin (lowercase scheme and host, default port dropped) or raises ValueError (see the origin rules of the spec)."""
  if not isinstance(origin_text, str) or len(origin_text.encode("utf-8", "replace")) > _MAXIMUM_ORIGIN_OCTETS:
    raise ValueError("origin is not a text of at most 253 octets")
  match = _ORIGIN_PATTERN.match(origin_text)
  if match is None:
    raise ValueError("origin must be scheme://host[:port] with an http or https scheme, an ASCII host and no userinfo, path, query or fragment")
  scheme = match.group("scheme").lower()
  if scheme not in _DEFAULT_PORT_BY_SCHEME:
    raise ValueError("origin scheme must be http or https")
  host = match.group("host").lower()
  port_text = match.group("port")
  if port_text is not None:
    port = int(port_text)
    if not (1 <= port <= 65535):
      raise ValueError("origin port must be 1..65535")
    if port == _DEFAULT_PORT_BY_SCHEME[scheme]:
      port_text = None
  return f"{scheme}://{host}" + (f":{port_text}" if port_text is not None else "")


def build_scope_string_from_origin_and_period_text(origin_text: str, period_text: str) -> str:
  """airs-ticket-v1|<canonical origin>|<period text>; the period text may be empty and may not contain | or control characters."""
  if not isinstance(period_text, str):
    raise TypeError("period text must be a str")
  if "|" in period_text or any(ord(character) < 0x20 or ord(character) == 0x7F for character in period_text):
    raise ValueError("period text must not contain | or control characters")
  try:
    period_octet_count = len(period_text.encode("utf-8"))
  except UnicodeEncodeError as problem:
    raise ValueError("period text is not well-formed Unicode") from problem
  if period_octet_count > SCOPE_PERIOD_TEXT_MAXIMUM_OCTETS:
    raise ValueError(f"period text is longer than {SCOPE_PERIOD_TEXT_MAXIMUM_OCTETS} octets")
  return f"{SCOPE_STRING_PREFIX}|{canonicalize_origin_text(origin_text)}|{period_text}"


def convert_origin_and_period_text_to_scope_field_element(origin_text: str, period_text: str) -> int:
  return convert_text_to_field_element_by_purpose("scope", build_scope_string_from_origin_and_period_text(origin_text, period_text))


def generate_fresh_random_challenge_field_element() -> int:
  while True:
    challenge = int.from_bytes(os.urandom(CHALLENGE_RANDOM_OCTETS), "big")
    if challenge != 0:
      return challenge


def generate_fresh_challenge_wire_text() -> str:
  """One step for a relying party: a fresh random challenge in the wire form that is sent to the agent and later passed to the verifier as `expected_challenge`."""
  return encode_field_element_as_wire_text(generate_fresh_random_challenge_field_element())


def decode_challenge_from_wire_text(wire_text: str) -> int:
  challenge = decode_field_element_from_wire_text(wire_text, "challenge")
  if challenge == 0:
    raise ValueError("challenge must not be zero")
  return challenge


def split_scope_string_into_prefix_origin_and_period(scope_string: str) -> Tuple[str, str, str]:
  parts = scope_string.split("|")
  if len(parts) != 3:
    raise ValueError("a scope string has exactly three parts separated by |")
  return parts[0], parts[1], parts[2]
