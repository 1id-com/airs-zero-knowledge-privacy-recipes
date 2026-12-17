"""Exponential ElGamal over the prime-order subgroup of Baby Jubjub, and the zero-knowledge proofs that a secret ballot (R11) needs. Own code, for the reasons of DECISIONS F57.

THE GROUP. G = the generator Base8 of the prime-order subgroup (order l), the group the rest of this library already uses (the public key of a secret is secret * Base8). Every point that arrives from
outside is checked: on the curve, in the prime-order subgroup (l times the point is the neutral element), and (where a function says so) not the neutral element.

EXPONENTIAL ELGAMAL. The tally key is a scalar x with public key H = x G. A message m (a small whole number) is encrypted with a fresh random r as (C1, C2) = (r G, m G + r H). Two ciphertexts
add component by component and the messages add: that is the homomorphism a tally uses. The holder of x finds m G = C2 - x C1 and searches the small range for m.

THE PROOFS (Fiat-Shamir, challenges from SHA-256; each proof is bound to a CONTEXT, a byte string chosen by the caller, so that a proof made for one election, one voter session or one tally cannot be
used for another):
  - ZERO OR ONE (Cramer, Damgard, Schoenmakers 1994): a ciphertext encrypts 0 or 1. A disjunction of two Chaum-Pedersen statements, "(G, H, C1, C2 - b G) is a Diffie-Hellman tuple" for b = 0 and b = 1:
    the branch that is false is SIMULATED, the true branch is proved, and the two branch challenges add up to the hash.
  - EQUALITY OF DISCRETE LOGARITHMS (Chaum and Pedersen 1992): log_B1(I1) = log_B2(I2). A sum of ballot components is proved to encrypt 1 with it (bases G and H, images the summed C1 and the
    summed C2 - G, witness the summed randomness); a decryption share is proved correct with it (bases G and the ciphertext's C1, images the authority's public share key and the share).

THE TRANSCRIPT HASH. SHA-256 of the label, a zero octet, then every item with a four-octet big-endian length in front, once with the prefix octet 0x01 and once with 0x02: the 64 octets are read
big-endian and reduced modulo l (so the bias of the reduction is below 2^-250). Points are written as 64 octets (x then y, 32 octets each, big-endian), scalars as 32 octets big-endian.

NOT CONSTANT-TIME (Python integers): a deployment that cannot afford timing leaks in the prover needs a library with constant-time group arithmetic. Verification handles no secret.
"""
from __future__ import annotations

import hashlib
import secrets
from typing import List, NamedTuple, Optional, Sequence

from .baby_jubjub_embedded_curve_arithmetic import CurvePoint, add_two_baby_jubjub_points, is_point_on_baby_jubjub_curve, multiply_baby_jubjub_point_by_unreduced_scalar
from .bn254_field_and_baby_jubjub_constants import (
  BABY_JUBJUB_BASE8_GENERATOR_OF_THE_PRIME_SUBGROUP, BABY_JUBJUB_NEUTRAL_POINT, BABY_JUBJUB_PRIME_SUBGROUP_ORDER_L, BN254_SCALAR_FIELD_PRIME)

GROUP_ORDER_L = BABY_JUBJUB_PRIME_SUBGROUP_ORDER_L
GENERATOR_POINT_G: CurvePoint = BABY_JUBJUB_BASE8_GENERATOR_OF_THE_PRIME_SUBGROUP
NEUTRAL_POINT: CurvePoint = BABY_JUBJUB_NEUTRAL_POINT
ZERO_OR_ONE_PROOF_LABEL_TEXT = "airs-zkpr-v1/elgamal-zero-or-one-proof"
EQUALITY_OF_DISCRETE_LOGARITHMS_PROOF_LABEL_TEXT = "airs-zkpr-v1/elgamal-equality-of-discrete-logarithms-proof"
OCTETS_OF_AN_ENCODED_POINT = 64
OCTETS_OF_AN_ENCODED_SCALAR = 32


class ElGamalRefused(Exception):
  """An input is malformed (a point outside the group, a scalar that is not canonical, a message out of range). `reason_code` is a short stable word; the message never holds a secret."""

  def __init__(self, reason_code: str, safe_message: str) -> None:
    super().__init__(f"{reason_code}: {safe_message}")
    self.reason_code = reason_code
    self.safe_message = safe_message


# ------------------------------------------------------------------------------------------------------------------------------------------ group helpers

def negate_a_point(point: CurvePoint) -> CurvePoint:
  return ((-point[0]) % BN254_SCALAR_FIELD_PRIME, point[1])


def subtract_one_point_from_another(minuend: CurvePoint, subtrahend: CurvePoint) -> CurvePoint:
  return add_two_baby_jubjub_points(minuend, negate_a_point(subtrahend))


def multiply_a_point_by_a_scalar_modulo_the_group_order(point: CurvePoint, scalar: int) -> CurvePoint:
  return multiply_baby_jubjub_point_by_unreduced_scalar(point, scalar % GROUP_ORDER_L)


def pick_a_uniformly_random_scalar_from_one_to_the_order_minus_one() -> int:
  return 1 + secrets.randbelow(GROUP_ORDER_L - 1)


def is_a_point_of_the_prime_order_subgroup(point: CurvePoint) -> bool:
  """On the curve, coordinates below the field prime, and l times the point is the neutral element (the neutral element itself passes)."""
  if not (isinstance(point, tuple) and len(point) == 2 and all(type(coordinate) is int and 0 <= coordinate < BN254_SCALAR_FIELD_PRIME for coordinate in point)):
    return False
  if not is_point_on_baby_jubjub_curve(point):
    return False
  return multiply_baby_jubjub_point_by_unreduced_scalar(point, GROUP_ORDER_L) == NEUTRAL_POINT


def encode_a_point_as_64_octets(point: CurvePoint) -> bytes:
  return point[0].to_bytes(32, "big") + point[1].to_bytes(32, "big")


def decode_64_octets_as_a_group_point_or_refuse(octets: bytes, may_be_the_neutral_element: bool = False) -> CurvePoint:
  if not isinstance(octets, (bytes, bytearray)) or len(octets) != OCTETS_OF_AN_ENCODED_POINT:
    raise ElGamalRefused("point_malformed", "a point is 64 octets")
  point = (int.from_bytes(octets[:32], "big"), int.from_bytes(octets[32:], "big"))
  if not is_a_point_of_the_prime_order_subgroup(point):
    raise ElGamalRefused("point_not_in_the_group", "a point must be on the curve and in the prime-order subgroup")
  if point == NEUTRAL_POINT and not may_be_the_neutral_element:
    raise ElGamalRefused("point_is_the_neutral_element", "the neutral element is not accepted here")
  return point


def encode_a_scalar_as_32_octets(scalar: int) -> bytes:
  if not (type(scalar) is int and 0 <= scalar < GROUP_ORDER_L):
    raise ElGamalRefused("scalar_not_canonical", "a scalar is an integer from 0 to l - 1")
  return scalar.to_bytes(32, "big")


def decode_32_octets_as_a_canonical_scalar_or_refuse(octets: bytes) -> int:
  if not isinstance(octets, (bytes, bytearray)) or len(octets) != OCTETS_OF_AN_ENCODED_SCALAR:
    raise ElGamalRefused("scalar_malformed", "a scalar is 32 octets")
  scalar = int.from_bytes(octets, "big")
  if scalar >= GROUP_ORDER_L:
    raise ElGamalRefused("scalar_not_canonical", "a scalar is below l")
  return scalar


def hash_the_transcript_to_a_scalar(label_text: str, items: Sequence[bytes]) -> int:
  """See the module description: two SHA-256 values over the length-prefixed items, read as one 512-bit number, reduced modulo l."""
  transcript = label_text.encode("ascii") + b"\x00"
  for item in items:
    transcript += len(item).to_bytes(4, "big") + bytes(item)
  return int.from_bytes(hashlib.sha256(b"\x01" + transcript).digest() + hashlib.sha256(b"\x02" + transcript).digest(), "big") % GROUP_ORDER_L


# ------------------------------------------------------------------------------------------------------------------------------------------ exponential ElGamal

class ElGamalCiphertext(NamedTuple):
  c1: CurvePoint
  c2: CurvePoint


def derive_the_public_key_of_a_tally_secret_key(secret_key_scalar: int) -> CurvePoint:
  if not (type(secret_key_scalar) is int and 1 <= secret_key_scalar < GROUP_ORDER_L):
    raise ElGamalRefused("scalar_not_canonical", "a secret key is an integer from 1 to l - 1")
  return multiply_baby_jubjub_point_by_unreduced_scalar(GENERATOR_POINT_G, secret_key_scalar)


def encrypt_a_small_message_with_given_randomness(tally_public_key: CurvePoint, message: int, randomness_scalar: int) -> ElGamalCiphertext:
  """(r G, m G + r H). The randomness is a secret of the encryptor: whoever learns it learns m (a receipt; see the limits of R11)."""
  if not (type(message) is int and 0 <= message < GROUP_ORDER_L):
    raise ElGamalRefused("message_out_of_range", "a message is a whole number from 0 to l - 1")
  if not (type(randomness_scalar) is int and 1 <= randomness_scalar < GROUP_ORDER_L):
    raise ElGamalRefused("scalar_not_canonical", "the randomness is an integer from 1 to l - 1")
  message_point = multiply_baby_jubjub_point_by_unreduced_scalar(GENERATOR_POINT_G, message)
  return ElGamalCiphertext(multiply_baby_jubjub_point_by_unreduced_scalar(GENERATOR_POINT_G, randomness_scalar),
                           add_two_baby_jubjub_points(message_point, multiply_baby_jubjub_point_by_unreduced_scalar(tally_public_key, randomness_scalar)))


def add_two_ciphertexts(first: ElGamalCiphertext, second: ElGamalCiphertext) -> ElGamalCiphertext:
  return ElGamalCiphertext(add_two_baby_jubjub_points(first.c1, second.c1), add_two_baby_jubjub_points(first.c2, second.c2))


def sum_the_ciphertexts(ciphertexts: Sequence[ElGamalCiphertext]) -> ElGamalCiphertext:
  total = ElGamalCiphertext(NEUTRAL_POINT, NEUTRAL_POINT)
  for ciphertext in ciphertexts:
    total = add_two_ciphertexts(total, ciphertext)
  return total


def find_the_small_message_that_a_point_encodes(message_point: CurvePoint, largest_message_to_try: int) -> Optional[int]:
  """The m from 0 to `largest_message_to_try` with m G == message_point, or None. Linear search: a tally never needs more than the number of ballots."""
  candidate = NEUTRAL_POINT
  for message in range(largest_message_to_try + 1):
    if candidate == message_point:
      return message
    candidate = add_two_baby_jubjub_points(candidate, GENERATOR_POINT_G)
  return None


def decrypt_a_ciphertext_with_the_secret_key_to_a_message_point(secret_key_scalar: int, ciphertext: ElGamalCiphertext) -> CurvePoint:
  """m G = C2 - x C1 (for a tally authority's NEVER-assembled key use the threshold decryption of the R11 recipe instead)."""
  return subtract_one_point_from_another(ciphertext.c2, multiply_a_point_by_a_scalar_modulo_the_group_order(ciphertext.c1, secret_key_scalar))


# ------------------------------------------------------------------------------------------------------------------------------------------ proof that a ciphertext encrypts 0 or 1

class ZeroOrOneProof(NamedTuple):
  challenge_of_the_branch_for_zero: int
  challenge_of_the_branch_for_one: int
  response_of_the_branch_for_zero: int
  response_of_the_branch_for_one: int


def _compute_the_challenge_hash_of_a_zero_or_one_proof(tally_public_key: CurvePoint, ciphertext: ElGamalCiphertext, commitments: Sequence[CurvePoint], context_octets: bytes) -> int:
  return hash_the_transcript_to_a_scalar(
    ZERO_OR_ONE_PROOF_LABEL_TEXT, [context_octets, encode_a_point_as_64_octets(tally_public_key), encode_a_point_as_64_octets(ciphertext.c1), encode_a_point_as_64_octets(ciphertext.c2)] +
    [encode_a_point_as_64_octets(commitment) for commitment in commitments])


def _compute_the_second_point_of_one_branch(ciphertext: ElGamalCiphertext, branch_bit: int) -> CurvePoint:
  """C2 - b G: for the right branch this is r H."""
  return ciphertext.c2 if branch_bit == 0 else subtract_one_point_from_another(ciphertext.c2, GENERATOR_POINT_G)


def prove_that_a_ciphertext_encrypts_zero_or_one(*, tally_public_key: CurvePoint, ciphertext: ElGamalCiphertext, message_bit: int, randomness_scalar: int, context_octets: bytes) -> ZeroOrOneProof:
  """The prover knows the bit and the randomness of `ciphertext` = encrypt(message_bit, randomness). The true branch gets a fresh commitment, the other branch is simulated."""
  if message_bit not in (0, 1) or type(message_bit) is bool:
    raise ElGamalRefused("message_out_of_range", "only a 0 or a 1 can be proved to be a 0 or a 1")
  true_branch = message_bit
  false_branch = 1 - message_bit
  simulated_challenge = pick_a_uniformly_random_scalar_from_one_to_the_order_minus_one()
  simulated_response = pick_a_uniformly_random_scalar_from_one_to_the_order_minus_one()
  commitment_nonce = pick_a_uniformly_random_scalar_from_one_to_the_order_minus_one()
  commitments_by_branch = {}
  # the simulated branch: a1 = z G - e C1, a2 = z H - e (C2 - b G)
  commitments_by_branch[false_branch] = (
    subtract_one_point_from_another(multiply_a_point_by_a_scalar_modulo_the_group_order(GENERATOR_POINT_G, simulated_response), multiply_a_point_by_a_scalar_modulo_the_group_order(ciphertext.c1, simulated_challenge)),
    subtract_one_point_from_another(multiply_a_point_by_a_scalar_modulo_the_group_order(tally_public_key, simulated_response),
                                    multiply_a_point_by_a_scalar_modulo_the_group_order(_compute_the_second_point_of_one_branch(ciphertext, false_branch), simulated_challenge)))
  # the true branch: a1 = w G, a2 = w H
  commitments_by_branch[true_branch] = (multiply_a_point_by_a_scalar_modulo_the_group_order(GENERATOR_POINT_G, commitment_nonce), multiply_a_point_by_a_scalar_modulo_the_group_order(tally_public_key, commitment_nonce))
  total_challenge = _compute_the_challenge_hash_of_a_zero_or_one_proof(
    tally_public_key, ciphertext, [commitments_by_branch[0][0], commitments_by_branch[0][1], commitments_by_branch[1][0], commitments_by_branch[1][1]], context_octets)
  true_challenge = (total_challenge - simulated_challenge) % GROUP_ORDER_L
  true_response = (commitment_nonce + true_challenge * randomness_scalar) % GROUP_ORDER_L
  challenges = {true_branch: true_challenge, false_branch: simulated_challenge}
  responses = {true_branch: true_response, false_branch: simulated_response}
  return ZeroOrOneProof(challenges[0], challenges[1], responses[0], responses[1])


def verify_that_a_ciphertext_encrypts_zero_or_one(*, tally_public_key: CurvePoint, ciphertext: ElGamalCiphertext, proof: ZeroOrOneProof, context_octets: bytes) -> bool:
  """True only for a proof made for exactly this key, ciphertext and context. Never raises for malformed input: it is False."""
  try:
    if not all(type(value) is int and 0 <= value < GROUP_ORDER_L for value in proof):
      return False
    scalars_by_branch = {0: (proof.challenge_of_the_branch_for_zero, proof.response_of_the_branch_for_zero), 1: (proof.challenge_of_the_branch_for_one, proof.response_of_the_branch_for_one)}
    commitments: List[CurvePoint] = []
    for branch_bit in (0, 1):
      challenge, response = scalars_by_branch[branch_bit]
      commitments.append(subtract_one_point_from_another(multiply_a_point_by_a_scalar_modulo_the_group_order(GENERATOR_POINT_G, response), multiply_a_point_by_a_scalar_modulo_the_group_order(ciphertext.c1, challenge)))
      commitments.append(subtract_one_point_from_another(multiply_a_point_by_a_scalar_modulo_the_group_order(tally_public_key, response),
                                                         multiply_a_point_by_a_scalar_modulo_the_group_order(_compute_the_second_point_of_one_branch(ciphertext, branch_bit), challenge)))
    expected_total_challenge = _compute_the_challenge_hash_of_a_zero_or_one_proof(tally_public_key, ciphertext, commitments, context_octets)
    return (proof.challenge_of_the_branch_for_zero + proof.challenge_of_the_branch_for_one) % GROUP_ORDER_L == expected_total_challenge
  except (ElGamalRefused, TypeError, ValueError, AttributeError):
    return False


# ------------------------------------------------------------------------------------------------------------------------------------------ proof of equality of discrete logarithms

class EqualityOfDiscreteLogarithmsProof(NamedTuple):
  challenge: int
  response: int


def _compute_the_challenge_hash_of_an_equality_proof(first_base: CurvePoint, second_base: CurvePoint, first_image: CurvePoint, second_image: CurvePoint, first_commitment: CurvePoint,
                                                      second_commitment: CurvePoint, context_octets: bytes) -> int:
  return hash_the_transcript_to_a_scalar(
    EQUALITY_OF_DISCRETE_LOGARITHMS_PROOF_LABEL_TEXT, [context_octets] + [encode_a_point_as_64_octets(point) for point in (first_base, second_base, first_image, second_image, first_commitment, second_commitment)])


def prove_equality_of_discrete_logarithms(*, first_base: CurvePoint, second_base: CurvePoint, first_image: CurvePoint, second_image: CurvePoint, witness_scalar: int, context_octets: bytes) -> EqualityOfDiscreteLogarithmsProof:
  """The prover knows w with first_image = w first_base and second_image = w second_base."""
  nonce = pick_a_uniformly_random_scalar_from_one_to_the_order_minus_one()
  first_commitment = multiply_a_point_by_a_scalar_modulo_the_group_order(first_base, nonce)
  second_commitment = multiply_a_point_by_a_scalar_modulo_the_group_order(second_base, nonce)
  challenge = _compute_the_challenge_hash_of_an_equality_proof(first_base, second_base, first_image, second_image, first_commitment, second_commitment, context_octets)
  return EqualityOfDiscreteLogarithmsProof(challenge, (nonce + challenge * witness_scalar) % GROUP_ORDER_L)


def verify_equality_of_discrete_logarithms(*, first_base: CurvePoint, second_base: CurvePoint, first_image: CurvePoint, second_image: CurvePoint, proof: EqualityOfDiscreteLogarithmsProof,
                                           context_octets: bytes) -> bool:
  try:
    if not all(type(value) is int and 0 <= value < GROUP_ORDER_L for value in proof):
      return False
    first_commitment = subtract_one_point_from_another(multiply_a_point_by_a_scalar_modulo_the_group_order(first_base, proof.response), multiply_a_point_by_a_scalar_modulo_the_group_order(first_image, proof.challenge))
    second_commitment = subtract_one_point_from_another(multiply_a_point_by_a_scalar_modulo_the_group_order(second_base, proof.response), multiply_a_point_by_a_scalar_modulo_the_group_order(second_image, proof.challenge))
    return proof.challenge == _compute_the_challenge_hash_of_an_equality_proof(first_base, second_base, first_image, second_image, first_commitment, second_commitment, context_octets)
  except (ElGamalRefused, TypeError, ValueError, AttributeError):
    return False
