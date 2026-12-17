"""R5 "Break-Glass Seal" (draft Section 5.5 and Appendix B; EXPERIMENTAL): the canonical identifier as a number, and the box that only the Disclosure Agent can open.

Everything here follows spec/protocol_conventions.json, "sealed_identifier"; the circuit (circuits/shared/airs_sealed_identifier_for_disclosure_agent.circom) proves that a box was made this way.

THE NUMBER. A canonical AIRS identifier `urn:aid:<namespace>:id-ccccc-ccccc-ccccc-ccccc` (namespace global or test, each c one of the 19 consonants b c d f g h j k m n p q r s t v w x z) is
v = 8 * N + code of the namespace, with N the 20 consonants read as a base-19 number (first one most significant). v is below 2^88, so one field element holds it, and the conversion is
lossless in both directions: the decoder refuses a number that is not 8 * N + a defined namespace code with N below 19^20.
THE BOX. Enc(pk, v; r) = (R, c) with R = r * Base8, S = r * pk, k = H(label seal_key, Sx, Sy), c = v + H(label seal_stream, k) in the field. The Disclosure Agent with the secret d (pk = d * Base8)
works out S = d * R and so the same k. There is no authentication tag: the proof binds the box, so a box that was altered no longer belongs to any proof. This construction has NOT been
independently reviewed (DECISIONS F49); R5 is marked experimental.
"""
from __future__ import annotations

import re
from typing import Mapping, NamedTuple, Sequence, Tuple

from .baby_jubjub_embedded_curve_arithmetic import (CurvePoint, derive_public_key_point_from_canonical_secret_scalar, is_point_on_baby_jubjub_curve,
                                                    multiply_baby_jubjub_point_by_unreduced_scalar)
from .bn254_field_and_baby_jubjub_constants import BABY_JUBJUB_NEUTRAL_POINT, BABY_JUBJUB_PRIME_SUBGROUP_ORDER_L, BN254_SCALAR_FIELD_PRIME
from .hash_uses_with_domain_separation_labels import LABEL_FOR_SEAL_KEY, LABEL_FOR_SEAL_STREAM
from .poseidon_hash_over_bn254_scalar_field import poseidon_hash_of_field_elements
from .protocol_conventions_and_encodings import decode_field_element_from_wire_text, encode_field_element_as_wire_text
from .specification_files_locator import load_specification_json_file

_SEALED_IDENTIFIER_CONVENTIONS = load_specification_json_file("protocol_conventions.json")["sealed_identifier"]
CONSONANT_ALPHABET: str = _SEALED_IDENTIFIER_CONVENTIONS["consonant_alphabet"]
NUMBER_OF_GROUPS_IN_AN_IDENTIFIER: int = int(_SEALED_IDENTIFIER_CONVENTIONS["number_of_groups"])
NUMBER_OF_CONSONANTS_IN_EACH_GROUP: int = int(_SEALED_IDENTIFIER_CONVENTIONS["consonants_per_group"])
NUMBER_OF_CONSONANTS_IN_AN_IDENTIFIER: int = NUMBER_OF_GROUPS_IN_AN_IDENTIFIER * NUMBER_OF_CONSONANTS_IN_EACH_GROUP
NAMESPACE_CODE_BY_NAMESPACE_NAME: Mapping[str, int] = {name: int(code) for name, code in _SEALED_IDENTIFIER_CONVENTIONS["namespace_codes"].items()}
NAMESPACE_NAME_BY_NAMESPACE_CODE: Mapping[int, str] = {code: name for name, code in NAMESPACE_CODE_BY_NAMESPACE_NAME.items()}
NUMBER_OF_NAMESPACE_CODES_RESERVED_IN_THE_LOW_BITS = 8  # v = 8 * N + code: the codes 0 to 7 (2 to 7 are reserved)
EXCLUSIVE_UPPER_BOUND_OF_THE_CONSONANT_NUMBER = len(CONSONANT_ALPHABET) ** NUMBER_OF_CONSONANTS_IN_AN_IDENTIFIER
EXCLUSIVE_UPPER_BOUND_OF_AN_IDENTIFIER_NUMBER = NUMBER_OF_NAMESPACE_CODES_RESERVED_IN_THE_LOW_BITS * EXCLUSIVE_UPPER_BOUND_OF_THE_CONSONANT_NUMBER

_CANONICAL_IDENTIFIER_GRAMMAR = re.compile(
  "urn:aid:(" + "|".join(re.escape(name) for name in NAMESPACE_CODE_BY_NAMESPACE_NAME) + "):id" + ("-[" + CONSONANT_ALPHABET + "]{" + str(NUMBER_OF_CONSONANTS_IN_EACH_GROUP) + "}")
  * NUMBER_OF_GROUPS_IN_AN_IDENTIFIER)

if not (NUMBER_OF_NAMESPACE_CODES_RESERVED_IN_THE_LOW_BITS > max(NAMESPACE_NAME_BY_NAMESPACE_CODE) and EXCLUSIVE_UPPER_BOUND_OF_AN_IDENTIFIER_NUMBER < BN254_SCALAR_FIELD_PRIME):
  raise AssertionError("specification error: the identifier numbers do not fit the field or the namespace codes do not fit in three bits")


class SealedIdentifierBox(NamedTuple):
  """The box of R5: the ephemeral public key R = (x, y) and the masked identifier number c (all canonical field elements)."""
  ephemeral_public_key: CurvePoint
  masked_identifier_number: int


class SealedBoxDoesNotOpenToAValidIdentifierNumber(ValueError):
  """The number that the opening produced is not a valid identifier number: the box was made for another key, or was altered, or is not a box."""


def convert_canonical_identifier_text_to_identifier_number(canonical_identifier_text: str) -> int:
  """Lossless: only the grammar of draft-drake-agent-identity-registry section 3.1 is accepted (a handle, another namespace or an upper-case letter is a ValueError)."""
  if not isinstance(canonical_identifier_text, str) or _CANONICAL_IDENTIFIER_GRAMMAR.fullmatch(canonical_identifier_text) is None:
    raise ValueError("not a canonical AIRS identifier: urn:aid:<global|test>:id-ccccc-ccccc-ccccc-ccccc with consonants only")
  _, _, namespace_name, identifier_body = canonical_identifier_text.split(":")
  consonant_number = 0
  for consonant in identifier_body[len("id-"):].replace("-", ""):
    consonant_number = consonant_number * len(CONSONANT_ALPHABET) + CONSONANT_ALPHABET.index(consonant)
  return NUMBER_OF_NAMESPACE_CODES_RESERVED_IN_THE_LOW_BITS * consonant_number + NAMESPACE_CODE_BY_NAMESPACE_NAME[namespace_name]


def convert_identifier_number_to_canonical_identifier_text(identifier_number: int) -> str:
  """The inverse of the function above; a number that is not exactly one of its results (a reserved namespace code, or too large) is a ValueError."""
  if type(identifier_number) is not int:
    raise ValueError("an identifier number is an int")
  if not (0 <= identifier_number < EXCLUSIVE_UPPER_BOUND_OF_AN_IDENTIFIER_NUMBER):
    raise ValueError("not an identifier number: out of range")
  namespace_code = identifier_number % NUMBER_OF_NAMESPACE_CODES_RESERVED_IN_THE_LOW_BITS
  if namespace_code not in NAMESPACE_NAME_BY_NAMESPACE_CODE:
    raise ValueError("not an identifier number: reserved namespace code")
  remaining_consonant_number = identifier_number // NUMBER_OF_NAMESPACE_CODES_RESERVED_IN_THE_LOW_BITS
  consonants_from_least_significant = []
  for _ in range(NUMBER_OF_CONSONANTS_IN_AN_IDENTIFIER):
    consonants_from_least_significant.append(CONSONANT_ALPHABET[remaining_consonant_number % len(CONSONANT_ALPHABET)])
    remaining_consonant_number //= len(CONSONANT_ALPHABET)
  consonants = "".join(reversed(consonants_from_least_significant))
  groups = [consonants[position:position + NUMBER_OF_CONSONANTS_IN_EACH_GROUP] for position in range(0, NUMBER_OF_CONSONANTS_IN_AN_IDENTIFIER, NUMBER_OF_CONSONANTS_IN_EACH_GROUP)]
  return f"urn:aid:{NAMESPACE_NAME_BY_NAMESPACE_CODE[namespace_code]}:id-" + "-".join(groups)


def raise_unless_point_is_a_non_neutral_point_of_the_prime_order_subgroup(point: CurvePoint, description_of_the_point: str) -> None:
  """A point of Baby Jubjub in the prime-order subgroup whose x is not 0 (so not the neutral point and not the point of order 2). The circuit cannot check the subgroup (circomlib's
  EscalarMulAny assumes it), so everything that multiplies such a point refuses one outside it first. ValueError (a point like this is configuration or an input to refuse, not a crash)."""
  if not (isinstance(point, tuple) and len(point) == 2 and all(type(coordinate) is int and 0 <= coordinate < BN254_SCALAR_FIELD_PRIME for coordinate in point)):
    raise ValueError(f"{description_of_the_point} must be a pair of canonical field elements")
  if not is_point_on_baby_jubjub_curve(point):
    raise ValueError(f"{description_of_the_point} is not a point of the curve")
  if point[0] == 0:
    raise ValueError(f"{description_of_the_point} has x = 0 (the neutral point or the point of order 2)")
  if multiply_baby_jubjub_point_by_unreduced_scalar(point, BABY_JUBJUB_PRIME_SUBGROUP_ORDER_L) != BABY_JUBJUB_NEUTRAL_POINT:
    raise ValueError(f"{description_of_the_point} is not in the prime-order subgroup (its order is not l)")


def raise_unless_disclosure_agent_public_key_is_acceptable_for_sealing(disclosure_agent_public_key: CurvePoint) -> None:
  """A key to seal to must be a non-neutral point of the prime-order subgroup (with x = 0 a box could be opened by anybody: the neutral point makes the shared point R itself, which is
  published). ValueError (a key is a configuration, not user input)."""
  raise_unless_point_is_a_non_neutral_point_of_the_prime_order_subgroup(disclosure_agent_public_key, "the Disclosure Agent key")


def raise_unless_box_ephemeral_public_key_is_acceptable_for_opening(box_ephemeral_public_key: CurvePoint) -> None:
  """The Disclosure Agent multiplies R by its secret. An R with a part of small order would give the party that made the box a way to learn d modulo the cofactor (from whether the opening
  succeeds), and R = (0, 1) a shared point that is not secret; a genuine box (from a verified proof) has R = r * Base8, so every opening refuses anything else. ValueError."""
  raise_unless_point_is_a_non_neutral_point_of_the_prime_order_subgroup(box_ephemeral_public_key, "the ephemeral public key of the box")


def compute_the_box_that_seals_an_identifier_number_to_the_disclosure_agent_key(
    identifier_number: int, disclosure_agent_public_key: CurvePoint, ephemeral_secret_scalar: int) -> SealedIdentifierBox:
  """The same arithmetic as the circuit, from the agent's side (the prover uses it to know what the proof must output, and refuses to hand out a proof whose outputs differ)."""
  raise_unless_disclosure_agent_public_key_is_acceptable_for_sealing(disclosure_agent_public_key)
  if type(identifier_number) is not int or not (0 <= identifier_number < BN254_SCALAR_FIELD_PRIME):
    raise ValueError("the identifier number must be a canonical field element")
  ephemeral_public_key = derive_public_key_point_from_canonical_secret_scalar(ephemeral_secret_scalar)  # refuses a non-canonical r (0 or l and above)
  shared_point = multiply_baby_jubjub_point_by_unreduced_scalar(disclosure_agent_public_key, ephemeral_secret_scalar)
  box_key = poseidon_hash_of_field_elements([LABEL_FOR_SEAL_KEY, shared_point[0], shared_point[1]])
  stream_mask = poseidon_hash_of_field_elements([LABEL_FOR_SEAL_STREAM, box_key])
  return SealedIdentifierBox(ephemeral_public_key, (identifier_number + stream_mask) % BN254_SCALAR_FIELD_PRIME)


def open_the_box_from_the_shared_point_of_the_disclosure_agent(box: SealedIdentifierBox, shared_point: CurvePoint) -> int:
  """The last step of every opening (one key, or a threshold of key shares): from S = d * R to v. Raises SealedBoxDoesNotOpenToAValidIdentifierNumber unless v is an identifier number."""
  box_key = poseidon_hash_of_field_elements([LABEL_FOR_SEAL_KEY, shared_point[0], shared_point[1]])
  stream_mask = poseidon_hash_of_field_elements([LABEL_FOR_SEAL_STREAM, box_key])
  identifier_number = (box.masked_identifier_number - stream_mask) % BN254_SCALAR_FIELD_PRIME
  try:
    convert_identifier_number_to_canonical_identifier_text(identifier_number)
  except ValueError:
    raise SealedBoxDoesNotOpenToAValidIdentifierNumber("the box does not open to an identifier number with this key") from None
  return identifier_number


def open_the_box_with_the_disclosure_agent_secret_scalar(box: SealedIdentifierBox, disclosure_agent_secret_scalar: int) -> int:
  """The whole Disclosure Agent in one function: S = d * R, then the same steps as above."""
  if type(disclosure_agent_secret_scalar) is not int or not (1 <= disclosure_agent_secret_scalar < BABY_JUBJUB_PRIME_SUBGROUP_ORDER_L):
    raise ValueError("the Disclosure Agent secret must be an integer from 1 to l - 1")
  raise_unless_the_box_is_a_box_that_could_come_from_a_verified_proof(box)
  return open_the_box_from_the_shared_point_of_the_disclosure_agent(box, multiply_baby_jubjub_point_by_unreduced_scalar(box.ephemeral_public_key, disclosure_agent_secret_scalar))


def raise_unless_the_box_is_a_box_that_could_come_from_a_verified_proof(box: SealedIdentifierBox) -> None:
  """What can be checked about a box without the proof: it is a SealedIdentifierBox of canonical field elements whose R is acceptable for opening (SealedBoxDoesNotOpenToAValidIdentifierNumber)."""
  try:
    if not (isinstance(box, SealedIdentifierBox) and type(box.masked_identifier_number) is int and 0 <= box.masked_identifier_number < BN254_SCALAR_FIELD_PRIME):
      raise ValueError("not a box")
    raise_unless_box_ephemeral_public_key_is_acceptable_for_opening(box.ephemeral_public_key)
  except ValueError as problem:
    raise SealedBoxDoesNotOpenToAValidIdentifierNumber(f"the box is not a box that could come from a verified proof ({problem})") from None


def convert_box_to_wire_texts(box: SealedIdentifierBox) -> Tuple[str, str, str]:
  """The presentation's `box` member: R x, R y and c, each as the wire text of a canonical field element."""
  return (encode_field_element_as_wire_text(box.ephemeral_public_key[0]), encode_field_element_as_wire_text(box.ephemeral_public_key[1]),
          encode_field_element_as_wire_text(box.masked_identifier_number))


def convert_wire_texts_to_box(box_wire_texts: Sequence[str]) -> SealedIdentifierBox:
  """The inverse; a ValueError unless there are exactly three canonical field elements (whether R is acceptable is judged when the box is opened)."""
  if not (isinstance(box_wire_texts, (list, tuple)) and len(box_wire_texts) == 3):
    raise ValueError("a box is three wire texts: R x, R y and c")
  ephemeral_x, ephemeral_y, masked_identifier_number = (decode_field_element_from_wire_text(text, "box member") for text in box_wire_texts)
  return SealedIdentifierBox((ephemeral_x, ephemeral_y), masked_identifier_number)
