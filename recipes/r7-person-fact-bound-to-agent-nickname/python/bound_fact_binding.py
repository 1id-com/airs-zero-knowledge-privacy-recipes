"""R7 Bound Fact (draft Section 5.7, Appendix B "Bound Fact (R7)"): binding = SHA-256(challenge || nickname), each value encoded as 32 octets
(big-endian). The person's wallet places the binding in the verifier nonce of its presentation; the Relying Party recomputes it and compares."""
from __future__ import annotations

import hashlib
import hmac

from airs_zero_knowledge_privacy_recipes.core.bn254_field_and_baby_jubjub_constants import BN254_SCALAR_FIELD_PRIME


def _require_canonical_field_element(value: int, description_of_the_value: str) -> None:
  if not isinstance(value, int) or isinstance(value, bool):
    raise TypeError(f"{description_of_the_value} must be an int")
  if not (0 <= value < BN254_SCALAR_FIELD_PRIME):
    raise ValueError(f"{description_of_the_value} is not a canonical field element")


def compute_bound_fact_binding_octets(challenge: int, nickname: int) -> bytes:
  _require_canonical_field_element(challenge, "challenge")
  _require_canonical_field_element(nickname, "nickname")
  return hashlib.sha256(challenge.to_bytes(32, "big") + nickname.to_bytes(32, "big")).digest()


def compute_bound_fact_binding_hexadecimal(challenge: int, nickname: int) -> str:
  return compute_bound_fact_binding_octets(challenge, nickname).hex()


def is_bound_fact_binding_correct_for_challenge_and_nickname(binding_hexadecimal: str, challenge: int, nickname: int) -> bool:
  """Recompute and compare in constant time. Any non-canonical spelling of the binding (uppercase, wrong length) is simply not equal."""
  expected = compute_bound_fact_binding_hexadecimal(challenge, nickname)
  if not isinstance(binding_hexadecimal, str) or len(binding_hexadecimal) != len(expected):
    return False
  return hmac.compare_digest(binding_hexadecimal.encode("utf-8", "replace"), expected.encode("ascii"))
