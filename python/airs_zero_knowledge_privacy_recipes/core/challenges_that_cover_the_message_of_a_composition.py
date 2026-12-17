"""The challenge that ties a presentation of recipe R1, R2 or R3 to the message of a composition (recipes R9 to R15, draft Section 6.1: each composition "shows it working with an R1 or R2
presentation").

A presentation answers ONE challenge (a field element). A composition has its own message (a ballot, an action text, a record commitment, a request for credit). If the presentation
answers a challenge that is computed from that message, then the presentation is good for that message only: the same presentation next to another message does not verify, because the
verifier computes the challenge again from the message it has in front of it. The relying party's own fresh random challenge goes into the computation too, so a presentation made for an
earlier session or earlier request is useless now.

    challenge = the first 31 octets of  SHA-256( "airs-zkpr-v1/composition-challenge/" || composition name (ASCII) || 0x00 || the fresh challenge (32 octets, big-endian)
                                                  || SHA-256(message) ),  read big-endian

31 octets are always below the field prime (the same rule as for random challenges, spec/protocol_conventions.json); zero is refused (it happens with probability 2^-248). This rule is a
convention of this repository's compositions, not part of the frozen protocol specification; both languages implement it and gate C7.x compares them.
"""
from __future__ import annotations

import hashlib
import re

from .protocol_conventions_and_encodings import CHALLENGE_RANDOM_OCTETS, decode_challenge_from_wire_text, encode_field_element_as_wire_text

COMPOSITION_CHALLENGE_PREFIX_TEXT = "airs-zkpr-v1/composition-challenge/"
_COMPOSITION_NAME_PATTERN = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*\Z")
MAXIMUM_OCTETS_OF_A_COMPOSITION_NAME = 40


def derive_a_challenge_wire_text_that_covers_the_message_of_a_composition(composition_name: str, fresh_challenge_wire_text_of_the_relying_party: str, message_octets: bytes) -> str:
  """Raises ValueError for a composition name that is not lowercase words joined by hyphens, a fresh challenge that is not a canonical non-zero wire text, or a message that is not bytes."""
  if not isinstance(composition_name, str) or len(composition_name) > MAXIMUM_OCTETS_OF_A_COMPOSITION_NAME or _COMPOSITION_NAME_PATTERN.match(composition_name) is None:
    raise ValueError("the composition name must be lowercase letters and digits in words joined by single hyphens, at most 40 characters")
  if not isinstance(message_octets, (bytes, bytearray)):
    raise TypeError("the message must be bytes")
  fresh_challenge_integer = decode_challenge_from_wire_text(fresh_challenge_wire_text_of_the_relying_party)
  digest = hashlib.sha256(COMPOSITION_CHALLENGE_PREFIX_TEXT.encode("ascii") + composition_name.encode("ascii") + b"\x00" + fresh_challenge_integer.to_bytes(32, "big") +
                          hashlib.sha256(bytes(message_octets)).digest()).digest()
  challenge_integer = int.from_bytes(digest[:CHALLENGE_RANDOM_OCTETS], "big")
  if challenge_integer == 0:
    raise ValueError("the derived challenge is zero (a probability of 2^-248 event): ask the relying party for another fresh challenge")
  return encode_field_element_as_wire_text(challenge_integer)
