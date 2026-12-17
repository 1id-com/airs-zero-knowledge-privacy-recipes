"""R6 Rotating Tags (draft Section 5.6, Appendix B "Rotating Tags (R6)"): no proof, only HMAC-SHA-256.

tag(t) is the first 16 octets of HMAC-SHA-256(tag_key, t), where t is the period number as an 8-octet big-endian integer.
A robot broadcasts tag(t) for the current period t; an observer that holds the tag key recognises it, and an observer without the key
sees a value that changes every period and is unrelated to the previous one.
"""
from __future__ import annotations

import hashlib
import hmac
from typing import Optional

from airs_zero_knowledge_privacy_recipes.core.protocol_conventions_and_encodings import PROTOCOL_CONVENTIONS

_SPECIFICATION = PROTOCOL_CONVENTIONS["rotating_tag"]
ROTATING_TAG_OCTET_COUNT = int(_SPECIFICATION["tag_octets"])
MINIMUM_TAG_KEY_OCTET_COUNT = int(_SPECIFICATION["minimum_tag_key_octets"])
MAXIMUM_PERIOD_NUMBER = (1 << 64) - 1


def compute_hmac_sha256_octets(key_octets: bytes, message_octets: bytes) -> bytes:
  """The HMAC primitive used here, exposed so that its known answers (RFC 4231) can be checked directly."""
  return hmac.new(key_octets, message_octets, hashlib.sha256).digest()


def _require_valid_tag_key(tag_key_octets: bytes) -> None:
  if not isinstance(tag_key_octets, (bytes, bytearray)):
    raise TypeError("tag key must be bytes")
  if len(tag_key_octets) < MINIMUM_TAG_KEY_OCTET_COUNT:
    raise ValueError(f"tag key must be at least {MINIMUM_TAG_KEY_OCTET_COUNT} octets")


def _require_valid_period_number(period_number: int) -> None:
  if not isinstance(period_number, int) or isinstance(period_number, bool):
    raise TypeError("period number must be an int")
  if not (0 <= period_number <= MAXIMUM_PERIOD_NUMBER):
    raise ValueError("period number must be from 0 to 2^64 - 1")


def derive_rotating_presence_tag_octets(tag_key_octets: bytes, period_number: int) -> bytes:
  _require_valid_tag_key(tag_key_octets)
  _require_valid_period_number(period_number)
  return compute_hmac_sha256_octets(bytes(tag_key_octets), period_number.to_bytes(8, "big"))[:ROTATING_TAG_OCTET_COUNT]


def derive_rotating_presence_tag_hexadecimal(tag_key_octets: bytes, period_number: int) -> str:
  return derive_rotating_presence_tag_octets(tag_key_octets, period_number).hex()


def recognize_rotating_presence_tag_and_return_matching_period(
    observed_tag_hexadecimal: str, tag_key_octets: bytes, current_period_number: int,
    accepted_periods_before_current: int = 1, accepted_periods_after_current: int = 1) -> Optional[int]:
  """Returns the period (current, or a neighbour within the accepted window) whose tag equals the observed one, else None.

  The window allows for clock drift between robot and observer; it is clipped at period 0 and at 2^64 - 1 (no wrap-around).
  Every candidate is compared in constant time, and all candidates are always compared."""
  _require_valid_tag_key(tag_key_octets)
  _require_valid_period_number(current_period_number)
  if not (type(accepted_periods_before_current) is int and type(accepted_periods_after_current) is int  # exactly int: not bool, as in the JavaScript module
          and 0 <= accepted_periods_before_current <= 16 and 0 <= accepted_periods_after_current <= 16):
    raise ValueError("the accepted window must be 0..16 periods on each side")
  if not isinstance(observed_tag_hexadecimal, str) or len(observed_tag_hexadecimal) != 2 * ROTATING_TAG_OCTET_COUNT:
    return None
  try:
    observed_tag_octets = bytes.fromhex(observed_tag_hexadecimal)
  except ValueError:
    return None
  if observed_tag_hexadecimal != observed_tag_octets.hex():
    return None  # uppercase or otherwise non-canonical spelling
  matching_period: Optional[int] = None
  first_period = max(0, current_period_number - accepted_periods_before_current)
  last_period = min(MAXIMUM_PERIOD_NUMBER, current_period_number + accepted_periods_after_current)
  for candidate_period in range(first_period, last_period + 1):
    candidate_tag = derive_rotating_presence_tag_octets(tag_key_octets, candidate_period)
    if hmac.compare_digest(candidate_tag, observed_tag_octets) and matching_period is None:
      matching_period = candidate_period
  return matching_period
