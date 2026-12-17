"""FROST(Ed25519, SHA-512), the two-round threshold Schnorr signature of RFC 9591 (Section 5 and 6.1), with a trusted dealer's key generation (RFC 9591 Appendix C).

WHAT THIS IS FOR (recipe R12, "collective approval", second form): t of n approvers jointly make ONE ordinary Ed25519 signature (RFC 8032) that any standard verifier accepts under the
group public key and that does not say which of the approvers signed. The signature is the output of `aggregate_signature_shares_into_an_ed25519_signature`; the standard verification
(for example the `cryptography` package's Ed25519 verification, or the `crypto` module of Node) is the independent check.

WHAT THIS IS NOT: the group arithmetic here is plain Python big-integer arithmetic of RFC 8032 and is NOT constant-time (a proof of concept: DECISIONS F57; the replacement by a reviewed
constant-time implementation is a Phase 9 item); key generation is by a TRUSTED DEALER (one party sees the group secret key when it makes the shares), not distributed; the library does not
authenticate the participants' messages (RFC 9591 Section 5: the channel is the application's).

ORACLES: the test vectors of RFC 9591 Appendix E.1 (vectors/rfc_9591_appendix_e1_frost_ed25519_sha512.json, extracted from the RFC text by a tool) are reproduced by this module and by its
JavaScript twin (javascript/src/core/frost_ed25519_sha512_threshold_signatures_of_rfc_9591.mjs); the aggregate signature is checked by `cryptography`'s Ed25519 verification (gate C7.4).
"""
from __future__ import annotations

import hashlib
import secrets
from typing import Dict, List, NamedTuple, Optional, Sequence, Tuple

EDWARDS25519_FIELD_PRIME = 2 ** 255 - 19
EDWARDS25519_PRIME_SUBGROUP_ORDER = 2 ** 252 + 27742317777372353535851937790883648493
_FIELD_PRIME = EDWARDS25519_FIELD_PRIME
_GROUP_ORDER = EDWARDS25519_PRIME_SUBGROUP_ORDER
_CURVE_CONSTANT_D = (-121665 * pow(121666, _FIELD_PRIME - 2, _FIELD_PRIME)) % _FIELD_PRIME
_SQUARE_ROOT_OF_MINUS_ONE = pow(2, (_FIELD_PRIME - 1) // 4, _FIELD_PRIME)
FROST_ED25519_SHA512_CONTEXT_STRING = b"FROST-ED25519-SHA512-v1"
NUMBER_OF_OCTETS_OF_AN_ENCODED_ELEMENT_OR_SCALAR = 32
# RFC 9591 allows any identifier below the group order; this library keeps them below 2^32 so that the two languages (the JavaScript twin holds them as numbers) cannot disagree about one
MAXIMUM_IDENTIFIER_OF_A_PARTICIPANT = 2 ** 32 - 1

# A point in extended coordinates (X, Y, Z, T): x = X / Z, y = Y / Z, X * Y = Z * T (RFC 8032 Section 5.1.4).
EdwardsPoint = Tuple[int, int, int, int]
EDWARDS25519_IDENTITY_POINT: EdwardsPoint = (0, 1, 1, 0)


class FrostRefused(Exception):
  """A FROST input was refused. `reason_code` is a short stable word (never contains a secret); the same words are used by the JavaScript twin."""

  def __init__(self, reason_code: str, safe_message: str):
    super().__init__(f"{reason_code}: {safe_message}")
    self.reason_code = reason_code
    self.safe_message = safe_message


# ------------------------------------------------------------------------------------------------------------------------------------------ group arithmetic (RFC 8032)

def add_two_edwards25519_points(first_point: EdwardsPoint, second_point: EdwardsPoint) -> EdwardsPoint:
  """The unified (complete) addition formulas of RFC 8032 Section 5.1.4; also correct for doubling and for the identity."""
  x1, y1, z1, t1 = first_point
  x2, y2, z2, t2 = second_point
  prime = _FIELD_PRIME
  a = (y1 - x1) * (y2 - x2) % prime
  b = (y1 + x1) * (y2 + x2) % prime
  c = t1 * 2 * _CURVE_CONSTANT_D * t2 % prime
  d = z1 * 2 * z2 % prime
  e, f, g, h = b - a, d - c, d + c, b + a
  return (e * f % prime, g * h % prime, f * g % prime, e * h % prime)


def multiply_an_edwards25519_point_by_a_scalar(point: EdwardsPoint, scalar: int) -> EdwardsPoint:
  """Double-and-add from the most significant bit. NOT constant-time (see the module text). The scalar may be any non-negative integer (it is not reduced here: the cofactor check needs 8 and L)."""
  if scalar < 0:
    raise ValueError("the scalar must not be negative")
  result = EDWARDS25519_IDENTITY_POINT
  for bit_position in range(scalar.bit_length() - 1, -1, -1):
    result = add_two_edwards25519_points(result, result)
    if (scalar >> bit_position) & 1:
      result = add_two_edwards25519_points(result, point)
  return result


def are_two_edwards25519_points_equal(first_point: EdwardsPoint, second_point: EdwardsPoint) -> bool:
  prime = _FIELD_PRIME
  return (first_point[0] * second_point[2] - second_point[0] * first_point[2]) % prime == 0 and (first_point[1] * second_point[2] - second_point[1] * first_point[2]) % prime == 0


def _recover_the_x_coordinate_or_none(y_coordinate: int, sign_bit_of_x: int) -> Optional[int]:
  prime = _FIELD_PRIME
  if y_coordinate >= prime:
    return None
  x_squared = (y_coordinate * y_coordinate - 1) * pow(_CURVE_CONSTANT_D * y_coordinate * y_coordinate + 1, prime - 2, prime) % prime
  if x_squared == 0:
    return None if sign_bit_of_x else 0
  x_coordinate = pow(x_squared, (prime + 3) // 8, prime)
  if (x_coordinate * x_coordinate - x_squared) % prime != 0:
    x_coordinate = x_coordinate * _SQUARE_ROOT_OF_MINUS_ONE % prime
  if (x_coordinate * x_coordinate - x_squared) % prime != 0:
    return None
  if (x_coordinate & 1) != sign_bit_of_x:
    x_coordinate = prime - x_coordinate
  return x_coordinate


def _build_the_base_point() -> EdwardsPoint:
  y_coordinate = 4 * pow(5, _FIELD_PRIME - 2, _FIELD_PRIME) % _FIELD_PRIME
  x_coordinate = _recover_the_x_coordinate_or_none(y_coordinate, 0)
  return (x_coordinate, y_coordinate, 1, x_coordinate * y_coordinate % _FIELD_PRIME)


EDWARDS25519_BASE_POINT: EdwardsPoint = _build_the_base_point()


def multiply_the_edwards25519_base_point_by_a_scalar(scalar: int) -> EdwardsPoint:
  return multiply_an_edwards25519_point_by_a_scalar(EDWARDS25519_BASE_POINT, scalar)


def encode_an_edwards25519_point_as_32_octets(point: EdwardsPoint) -> bytes:
  """RFC 8032 Section 5.1.2: the y coordinate, little-endian, with the low bit of x in the top bit."""
  z_inverse = pow(point[2], _FIELD_PRIME - 2, _FIELD_PRIME)
  x_coordinate = point[0] * z_inverse % _FIELD_PRIME
  y_coordinate = point[1] * z_inverse % _FIELD_PRIME
  return (y_coordinate | ((x_coordinate & 1) << 255)).to_bytes(32, "little")


def decode_32_octets_as_an_edwards25519_point_or_refuse(encoded_octets: bytes) -> EdwardsPoint:
  """RFC 8032 Section 5.1.3 only (a point of the curve, y below the field prime). The subgroup and identity checks of FROST are in decode_32_octets_as_a_frost_group_element_or_refuse."""
  if not isinstance(encoded_octets, (bytes, bytearray)) or len(encoded_octets) != 32:
    raise FrostRefused("point_encoding_invalid", "an encoded point is exactly 32 octets")
  as_integer = int.from_bytes(bytes(encoded_octets), "little")
  sign_bit_of_x = as_integer >> 255
  y_coordinate = as_integer & ((1 << 255) - 1)
  x_coordinate = _recover_the_x_coordinate_or_none(y_coordinate, sign_bit_of_x)
  if x_coordinate is None:
    raise FrostRefused("point_encoding_invalid", "the octets do not encode a point of edwards25519")
  return (x_coordinate, y_coordinate, 1, x_coordinate * y_coordinate % _FIELD_PRIME)


def is_an_edwards25519_point_in_the_prime_order_subgroup(point: EdwardsPoint) -> bool:
  return are_two_edwards25519_points_equal(multiply_an_edwards25519_point_by_a_scalar(point, _GROUP_ORDER), EDWARDS25519_IDENTITY_POINT)


def decode_32_octets_as_a_frost_group_element_or_refuse(encoded_octets: bytes) -> EdwardsPoint:
  """DeserializeElement of RFC 9591 Section 6.1: a point of the curve that is NOT the identity and lies in the prime-order subgroup."""
  point = decode_32_octets_as_an_edwards25519_point_or_refuse(encoded_octets)
  if are_two_edwards25519_points_equal(point, EDWARDS25519_IDENTITY_POINT):
    raise FrostRefused("group_element_is_the_identity", "the identity element is not a valid FROST group element")
  if not is_an_edwards25519_point_in_the_prime_order_subgroup(point):
    raise FrostRefused("group_element_not_in_the_prime_order_subgroup", "the point is not in the prime-order subgroup")
  return point


def encode_a_frost_group_element_or_refuse_the_identity(point: EdwardsPoint) -> bytes:
  """SerializeElement of RFC 9591 Section 6.1 (it refuses the identity element)."""
  if are_two_edwards25519_points_equal(point, EDWARDS25519_IDENTITY_POINT):
    raise FrostRefused("group_element_is_the_identity", "the identity element is not serialized by FROST")
  return encode_an_edwards25519_point_as_32_octets(point)


def encode_a_scalar_as_32_little_endian_octets(scalar: int) -> bytes:
  if not (0 <= scalar < _GROUP_ORDER):
    raise FrostRefused("scalar_not_canonical", "a scalar is an integer from 0 to the group order minus 1")
  return scalar.to_bytes(32, "little")


def decode_32_little_endian_octets_as_a_canonical_scalar_or_refuse(encoded_octets: bytes) -> int:
  if not isinstance(encoded_octets, (bytes, bytearray)) or len(encoded_octets) != 32:
    raise FrostRefused("scalar_not_canonical", "an encoded scalar is exactly 32 octets")
  scalar = int.from_bytes(bytes(encoded_octets), "little")
  if scalar >= _GROUP_ORDER:
    raise FrostRefused("scalar_not_canonical", "the scalar is not below the group order")
  return scalar


# ------------------------------------------------------------------------------------------------------------------------------------------ hash functions of the ciphersuite

def _reduce_a_little_endian_digest_modulo_the_group_order(digest_octets: bytes) -> int:
  return int.from_bytes(digest_octets, "little") % _GROUP_ORDER


def hash_to_scalar_h1_binding_factor(input_octets: bytes) -> int:
  return _reduce_a_little_endian_digest_modulo_the_group_order(hashlib.sha512(FROST_ED25519_SHA512_CONTEXT_STRING + b"rho" + input_octets).digest())


def hash_to_scalar_h2_signature_challenge(input_octets: bytes) -> int:
  """No domain separator, so that the signature is an Ed25519 signature of RFC 8032 (RFC 9591 Section 6.1)."""
  return _reduce_a_little_endian_digest_modulo_the_group_order(hashlib.sha512(input_octets).digest())


def hash_to_scalar_h3_nonce(input_octets: bytes) -> int:
  return _reduce_a_little_endian_digest_modulo_the_group_order(hashlib.sha512(FROST_ED25519_SHA512_CONTEXT_STRING + b"nonce" + input_octets).digest())


def hash_h4_message(input_octets: bytes) -> bytes:
  return hashlib.sha512(FROST_ED25519_SHA512_CONTEXT_STRING + b"msg" + input_octets).digest()


def hash_h5_commitment_list(input_octets: bytes) -> bytes:
  return hashlib.sha512(FROST_ED25519_SHA512_CONTEXT_STRING + b"com" + input_octets).digest()


# ------------------------------------------------------------------------------------------------------------------------------------------ the participants' data

class FrostSigningShare(NamedTuple):
  """identifier: 1 to maximum_participants. secret_share_scalar: f(identifier) of the dealer's polynomial; SECRET, never printed or logged."""
  identifier: int
  secret_share_scalar: int

  def __repr__(self) -> str:
    return f"FrostSigningShare(identifier={self.identifier}, secret_share_scalar=<secret>)"


class FrostGroupInformation(NamedTuple):
  """What the coordinator and every participant know (RFC 9591 Section 5): the group public key PK and the public key PK_i of every participant."""
  minimum_participants: int
  maximum_participants: int
  group_public_key_octets: bytes
  public_key_octets_of_each_participant_by_identifier: Dict[int, bytes]


class FrostRoundOneCommitment(NamedTuple):
  identifier: int
  hiding_nonce_commitment_octets: bytes
  binding_nonce_commitment_octets: bytes


class FrostRoundOneSecretNonces:
  """The two secret nonces of round one. They MUST be used for ONE signing only (RFC 9591 Section 5.1 and 5.2: reuse reveals the secret share), so they can be taken exactly once."""

  def __init__(self, hiding_nonce_scalar: int, binding_nonce_scalar: int):
    self._hiding_nonce_scalar: Optional[int] = hiding_nonce_scalar
    self._binding_nonce_scalar: Optional[int] = binding_nonce_scalar

  def __repr__(self) -> str:
    return "FrostRoundOneSecretNonces(<secret>)"

  def compute_the_commitment_octets_of_these_nonces_without_using_them_up(self) -> Tuple[bytes, bytes]:
    """(hiding commitment, binding commitment): lets round two check the coordinator's list BEFORE the nonces are used; a refusal before any share is output reveals nothing, so the same nonces may then be used for a corrected list."""
    if self._hiding_nonce_scalar is None or self._binding_nonce_scalar is None:
      raise FrostRefused("nonces_already_used", "these nonces were already used for a signature share; a participant makes fresh nonces for every signing")
    return (encode_an_edwards25519_point_as_32_octets(multiply_the_edwards25519_base_point_by_a_scalar(self._hiding_nonce_scalar)),
            encode_an_edwards25519_point_as_32_octets(multiply_the_edwards25519_base_point_by_a_scalar(self._binding_nonce_scalar)))

  def take_both_nonces_for_exactly_one_signing_or_refuse(self) -> Tuple[int, int]:
    if self._hiding_nonce_scalar is None or self._binding_nonce_scalar is None:
      raise FrostRefused("nonces_already_used", "these nonces were already used for a signature share; a participant makes fresh nonces for every signing")
    taken = (self._hiding_nonce_scalar, self._binding_nonce_scalar)
    self._hiding_nonce_scalar = None
    self._binding_nonce_scalar = None
    return taken


# ------------------------------------------------------------------------------------------------------------------------------------------ key generation by a trusted dealer

def derive_the_interpolating_value_of_one_participant(participant_identifiers: Sequence[int], identifier: int) -> int:
  """derive_interpolating_value of RFC 9591 Section 4.2: the Lagrange coefficient at 0 for `identifier` among the given distinct identifiers."""
  if identifier not in participant_identifiers:
    raise FrostRefused("identifier_not_among_the_participants", "the identifier is not in the list of participants")
  if len(set(participant_identifiers)) != len(participant_identifiers):
    raise FrostRefused("participants_not_distinct", "an identifier appears more than once in the list of participants")
  numerator = 1
  denominator = 1
  for other_identifier in participant_identifiers:
    if other_identifier == identifier:
      continue
    numerator = numerator * other_identifier % _GROUP_ORDER
    denominator = denominator * (other_identifier - identifier) % _GROUP_ORDER
  return numerator * pow(denominator, _GROUP_ORDER - 2, _GROUP_ORDER) % _GROUP_ORDER


def deal_signing_shares_with_a_trusted_dealer(*, minimum_participants: int, maximum_participants: int, group_secret_key_scalar: Optional[int] = None,
                                              higher_polynomial_coefficients: Optional[Sequence[int]] = None) -> Tuple[FrostGroupInformation, List[FrostSigningShare]]:
  """RFC 9591 Appendix C.1 (trusted_dealer_keygen): f(x) = s + a_1 x + ... + a_(t-1) x^(t-1) with the group secret key s = f(0); the share of participant i is f(i), i = 1 .. n.
  The two optional arguments exist so that a test can reproduce the vectors of RFC 9591 Appendix E.1; production use leaves both out (fresh random values)."""
  if type(minimum_participants) is not int or type(maximum_participants) is not int:
    raise TypeError("the numbers of participants must be integers")
  if minimum_participants < 2:
    raise FrostRefused("threshold_below_two", "a threshold of 1 is not a threshold: every participant would hold the group secret key")
  if maximum_participants < minimum_participants:
    raise FrostRefused("maximum_below_minimum", "maximum_participants is below minimum_participants")
  if maximum_participants > MAXIMUM_IDENTIFIER_OF_A_PARTICIPANT:
    raise FrostRefused("too_many_participants", "maximum_participants must be at most 2^32 - 1")
  if group_secret_key_scalar is None:
    group_secret_key_scalar = 1 + secrets.randbelow(_GROUP_ORDER - 1)
  if not (1 <= group_secret_key_scalar < _GROUP_ORDER):
    raise FrostRefused("scalar_not_canonical", "the group secret key is a non-zero scalar")
  if higher_polynomial_coefficients is None:
    higher_polynomial_coefficients = [secrets.randbelow(_GROUP_ORDER) for _ in range(minimum_participants - 1)]
  if len(higher_polynomial_coefficients) != minimum_participants - 1 or any(not (0 <= coefficient < _GROUP_ORDER) for coefficient in higher_polynomial_coefficients):
    raise FrostRefused("polynomial_coefficients_invalid", "the polynomial needs minimum_participants - 1 canonical coefficients above the constant term")
  coefficients = [group_secret_key_scalar] + list(higher_polynomial_coefficients)

  def evaluate_the_polynomial(at_identifier: int) -> int:
    value = 0
    for coefficient in reversed(coefficients):  # Horner
      value = (value * at_identifier + coefficient) % _GROUP_ORDER
    return value

  shares = [FrostSigningShare(identifier, evaluate_the_polynomial(identifier)) for identifier in range(1, maximum_participants + 1)]
  group_information = FrostGroupInformation(
    minimum_participants, maximum_participants, encode_a_frost_group_element_or_refuse_the_identity(multiply_the_edwards25519_base_point_by_a_scalar(group_secret_key_scalar)),
    {share.identifier: encode_a_frost_group_element_or_refuse_the_identity(multiply_the_edwards25519_base_point_by_a_scalar(share.secret_share_scalar)) for share in shares})
  return group_information, shares


# ------------------------------------------------------------------------------------------------------------------------------------------ round one

def _generate_one_nonce_from_randomness_and_the_secret_share(randomness_octets: bytes, secret_share_scalar: int) -> int:
  """nonce_generate of RFC 9591 Section 4.1: H3(random_bytes(32) || SerializeScalar(secret))."""
  return hash_to_scalar_h3_nonce(randomness_octets + encode_a_scalar_as_32_little_endian_octets(secret_share_scalar))


def make_round_one_secret_nonces_and_public_commitment(*, identifier: int, secret_share_scalar: int, hiding_nonce_randomness_octets: Optional[bytes] = None,
                                                       binding_nonce_randomness_octets: Optional[bytes] = None) -> Tuple[FrostRoundOneSecretNonces, FrostRoundOneCommitment]:
  """commit of RFC 9591 Section 5.1. The two optional randomness arguments exist for the vectors of Appendix E.1; production use leaves them out (32 fresh random octets each)."""
  if type(identifier) is not int or identifier < 1 or identifier > MAXIMUM_IDENTIFIER_OF_A_PARTICIPANT:
    raise FrostRefused("identifier_invalid", "an identifier is an integer from 1 to 2^32 - 1")
  hiding_randomness = secrets.token_bytes(32) if hiding_nonce_randomness_octets is None else hiding_nonce_randomness_octets
  binding_randomness = secrets.token_bytes(32) if binding_nonce_randomness_octets is None else binding_nonce_randomness_octets
  if len(hiding_randomness) != 32 or len(binding_randomness) != 32:
    raise FrostRefused("nonce_randomness_invalid", "the randomness of a nonce is exactly 32 octets")
  hiding_nonce = _generate_one_nonce_from_randomness_and_the_secret_share(hiding_randomness, secret_share_scalar)
  binding_nonce = _generate_one_nonce_from_randomness_and_the_secret_share(binding_randomness, secret_share_scalar)
  commitment = FrostRoundOneCommitment(
    identifier, encode_a_frost_group_element_or_refuse_the_identity(multiply_the_edwards25519_base_point_by_a_scalar(hiding_nonce)),
    encode_a_frost_group_element_or_refuse_the_identity(multiply_the_edwards25519_base_point_by_a_scalar(binding_nonce)))
  return FrostRoundOneSecretNonces(hiding_nonce, binding_nonce), commitment


# ------------------------------------------------------------------------------------------------------------------------------------------ helpers shared by rounds two and aggregation

class _CheckedCommitmentList(NamedTuple):
  identifiers_in_order: List[int]
  hiding_points_by_identifier: Dict[int, EdwardsPoint]
  binding_points_by_identifier: Dict[int, EdwardsPoint]
  encoded_list_octets: bytes


def _check_and_decode_the_commitment_list_or_refuse(commitments: Sequence[FrostRoundOneCommitment], minimum_participants: Optional[int]) -> _CheckedCommitmentList:
  """The list MUST be sorted in ascending order by identifier (RFC 9591 Section 4.3); here it must also have distinct identifiers, valid elements, and at least the threshold's number of entries."""
  if len(commitments) == 0:
    raise FrostRefused("commitment_list_empty", "the list of commitments is empty")
  identifiers_in_order = [commitment.identifier for commitment in commitments]
  for identifier in identifiers_in_order:
    if type(identifier) is not int or identifier < 1 or identifier > MAXIMUM_IDENTIFIER_OF_A_PARTICIPANT:
      raise FrostRefused("identifier_invalid", "an identifier is an integer from 1 to 2^32 - 1")
  if len(set(identifiers_in_order)) != len(identifiers_in_order):
    raise FrostRefused("participants_not_distinct", "an identifier appears more than once in the list of commitments")
  if identifiers_in_order != sorted(identifiers_in_order):
    raise FrostRefused("commitment_list_not_sorted_by_identifier", "the list of commitments must be sorted in ascending order by identifier")
  if minimum_participants is not None and len(commitments) < minimum_participants:
    raise FrostRefused("fewer_participants_than_the_threshold", "fewer commitments than the threshold: no valid signature can result")
  hiding_points: Dict[int, EdwardsPoint] = {}
  binding_points: Dict[int, EdwardsPoint] = {}
  encoded_pieces: List[bytes] = []
  for commitment in commitments:
    hiding_points[commitment.identifier] = decode_32_octets_as_a_frost_group_element_or_refuse(commitment.hiding_nonce_commitment_octets)
    binding_points[commitment.identifier] = decode_32_octets_as_a_frost_group_element_or_refuse(commitment.binding_nonce_commitment_octets)
    encoded_pieces.append(encode_a_scalar_as_32_little_endian_octets(commitment.identifier) + commitment.hiding_nonce_commitment_octets + commitment.binding_nonce_commitment_octets)
  return _CheckedCommitmentList(identifiers_in_order, hiding_points, binding_points, b"".join(encoded_pieces))


def compute_the_binding_factor_of_each_participant(group_public_key_octets: bytes, checked_commitment_list: _CheckedCommitmentList, message_octets: bytes) -> Dict[int, int]:
  """compute_binding_factors of RFC 9591 Section 4.4."""
  input_prefix = group_public_key_octets + hash_h4_message(message_octets) + hash_h5_commitment_list(checked_commitment_list.encoded_list_octets)
  return {identifier: hash_to_scalar_h1_binding_factor(input_prefix + encode_a_scalar_as_32_little_endian_octets(identifier)) for identifier in checked_commitment_list.identifiers_in_order}


def compute_the_group_commitment(checked_commitment_list: _CheckedCommitmentList, binding_factors_by_identifier: Dict[int, int]) -> EdwardsPoint:
  """compute_group_commitment of RFC 9591 Section 4.5."""
  group_commitment = EDWARDS25519_IDENTITY_POINT
  for identifier in checked_commitment_list.identifiers_in_order:
    scaled_binding_point = multiply_an_edwards25519_point_by_a_scalar(checked_commitment_list.binding_points_by_identifier[identifier], binding_factors_by_identifier[identifier])
    group_commitment = add_two_edwards25519_points(add_two_edwards25519_points(group_commitment, checked_commitment_list.hiding_points_by_identifier[identifier]), scaled_binding_point)
  return group_commitment


def compute_the_signature_challenge(group_commitment_octets: bytes, group_public_key_octets: bytes, message_octets: bytes) -> int:
  """compute_challenge of RFC 9591 Section 4.6."""
  return hash_to_scalar_h2_signature_challenge(group_commitment_octets + group_public_key_octets + message_octets)


def _prepare_everything_that_rounds_two_and_aggregation_share(group_public_key_octets: bytes, commitments: Sequence[FrostRoundOneCommitment], message_octets: bytes,
                                                              minimum_participants: Optional[int]) -> Tuple[_CheckedCommitmentList, Dict[int, int], bytes, int]:
  decode_32_octets_as_a_frost_group_element_or_refuse(group_public_key_octets)
  if not isinstance(message_octets, (bytes, bytearray)):
    raise TypeError("the message must be bytes")
  checked_list = _check_and_decode_the_commitment_list_or_refuse(commitments, minimum_participants)
  binding_factors = compute_the_binding_factor_of_each_participant(group_public_key_octets, checked_list, bytes(message_octets))
  group_commitment_octets = encode_a_frost_group_element_or_refuse_the_identity(compute_the_group_commitment(checked_list, binding_factors))
  challenge = compute_the_signature_challenge(group_commitment_octets, group_public_key_octets, bytes(message_octets))
  return checked_list, binding_factors, group_commitment_octets, challenge


# ------------------------------------------------------------------------------------------------------------------------------------------ round two

def make_round_two_signature_share(*, identifier: int, secret_share_scalar: int, group_public_key_octets: bytes, secret_nonces: FrostRoundOneSecretNonces, message_octets: bytes,
                                   commitments: Sequence[FrostRoundOneCommitment], minimum_participants: Optional[int] = None) -> int:
  """sign of RFC 9591 Section 5.2: z_i = hiding_nonce + binding_nonce * binding_factor + lambda_i * sk_i * challenge. Every refusal happens BEFORE the nonces are used up: the commitment list must be
  valid and must hold this participant's own commitment exactly as its nonces make it (RFC 9591 Section 5.2: "each participant MUST ensure that its identifier and commitments appear in commitment_list")."""
  checked_list, binding_factors, group_commitment_octets, challenge = _prepare_everything_that_rounds_two_and_aggregation_share(
    group_public_key_octets, commitments, message_octets, minimum_participants)
  if identifier not in checked_list.identifiers_in_order:
    raise FrostRefused("own_commitment_missing", "this participant's identifier is not in the list of commitments")
  own_entry = commitments[checked_list.identifiers_in_order.index(identifier)]
  if (own_entry.hiding_nonce_commitment_octets, own_entry.binding_nonce_commitment_octets) != secret_nonces.compute_the_commitment_octets_of_these_nonces_without_using_them_up():
    raise FrostRefused("own_commitment_differs", "the commitment listed for this participant is not the one its nonces make")
  hiding_nonce_scalar, binding_nonce_scalar = secret_nonces.take_both_nonces_for_exactly_one_signing_or_refuse()
  interpolating_value = derive_the_interpolating_value_of_one_participant(checked_list.identifiers_in_order, identifier)
  return (hiding_nonce_scalar + binding_nonce_scalar * binding_factors[identifier] + interpolating_value * secret_share_scalar % _GROUP_ORDER * challenge) % _GROUP_ORDER


# ------------------------------------------------------------------------------------------------------------------------------------------ the coordinator

def verify_one_signature_share(*, identifier: int, public_key_octets_of_this_participant: bytes, signature_share_scalar: int, commitments: Sequence[FrostRoundOneCommitment],
                               group_public_key_octets: bytes, message_octets: bytes) -> bool:
  """verify_signature_share of RFC 9591 Section 5.3: g^z_i == comm_share + PK_i^(challenge * lambda_i). False for a wrong share; it raises only for malformed inputs."""
  checked_list, binding_factors, group_commitment_octets, challenge = _prepare_everything_that_rounds_two_and_aggregation_share(group_public_key_octets, commitments, message_octets, None)
  if identifier not in checked_list.identifiers_in_order:
    raise FrostRefused("identifier_not_among_the_participants", "the identifier is not in the list of commitments")
  if not (0 <= signature_share_scalar < _GROUP_ORDER):
    return False
  public_point = decode_32_octets_as_a_frost_group_element_or_refuse(public_key_octets_of_this_participant)
  commitment_share = add_two_edwards25519_points(checked_list.hiding_points_by_identifier[identifier],
                                                 multiply_an_edwards25519_point_by_a_scalar(checked_list.binding_points_by_identifier[identifier], binding_factors[identifier]))
  interpolating_value = derive_the_interpolating_value_of_one_participant(checked_list.identifiers_in_order, identifier)
  left_side = multiply_the_edwards25519_base_point_by_a_scalar(signature_share_scalar)
  right_side = add_two_edwards25519_points(commitment_share, multiply_an_edwards25519_point_by_a_scalar(public_point, challenge * interpolating_value % _GROUP_ORDER))
  return are_two_edwards25519_points_equal(left_side, right_side)


def find_the_identifiers_whose_signature_shares_are_invalid(*, group_information: FrostGroupInformation, commitments: Sequence[FrostRoundOneCommitment], message_octets: bytes,
                                                            signature_shares_by_identifier: Dict[int, int]) -> List[int]:
  """The identifiable abort of RFC 9591 Section 5.4: checks every share on its own and names the participants whose share is wrong (the application decides what to do with them)."""
  return [identifier for identifier in sorted(signature_shares_by_identifier)
          if not verify_one_signature_share(identifier=identifier, public_key_octets_of_this_participant=group_information.public_key_octets_of_each_participant_by_identifier[identifier],
                                            signature_share_scalar=signature_shares_by_identifier[identifier], commitments=commitments,
                                            group_public_key_octets=group_information.group_public_key_octets, message_octets=message_octets)]


def aggregate_signature_shares_into_an_ed25519_signature(*, group_information: FrostGroupInformation, commitments: Sequence[FrostRoundOneCommitment], message_octets: bytes,
                                                         signature_shares_by_identifier: Dict[int, int]) -> bytes:
  """aggregate of RFC 9591 Section 5.3, followed by the check the RFC asks the coordinator to make ("SHOULD verify this signature using the group public key before publishing"):
  a signature that does not verify is never returned (FrostRefused `aggregate_signature_does_not_verify`; use find_the_identifiers_whose_signature_shares_are_invalid to name the culprit)."""
  checked_list, binding_factors, group_commitment_octets, challenge = _prepare_everything_that_rounds_two_and_aggregation_share(
    group_information.group_public_key_octets, commitments, message_octets, group_information.minimum_participants)
  if sorted(signature_shares_by_identifier) != checked_list.identifiers_in_order:
    raise FrostRefused("shares_do_not_match_the_participants", "there must be exactly one signature share for each participant in the list of commitments")
  total = 0
  for identifier in checked_list.identifiers_in_order:
    share = signature_shares_by_identifier[identifier]
    if type(share) is not int or not (0 <= share < _GROUP_ORDER):
      raise FrostRefused("scalar_not_canonical", "a signature share is not a canonical scalar")
    total = (total + share) % _GROUP_ORDER
  signature_octets = group_commitment_octets + encode_a_scalar_as_32_little_endian_octets(total)
  if not verify_an_ed25519_signature_with_the_cofactored_equation_of_rfc_9591(group_information.group_public_key_octets, bytes(message_octets), signature_octets):
    raise FrostRefused("aggregate_signature_does_not_verify", "at least one signature share is wrong")
  return signature_octets


def verify_an_ed25519_signature_with_the_cofactored_equation_of_rfc_9591(public_key_octets: bytes, message_octets: bytes, signature_octets: bytes) -> bool:
  """RFC 8032 Section 5.1.7 with the group equation [8][z]B = [8]R + [8][c]PK that RFC 9591 Section 6.1 requires. Returns False (never raises) for anything malformed."""
  try:
    if len(signature_octets) != 64 or len(public_key_octets) != 32:
      return False
    commitment_point = decode_32_octets_as_an_edwards25519_point_or_refuse(bytes(signature_octets[:32]))
    public_point = decode_32_octets_as_an_edwards25519_point_or_refuse(bytes(public_key_octets))
    response = int.from_bytes(bytes(signature_octets[32:]), "little")
    if response >= _GROUP_ORDER:
      return False
    challenge = hash_to_scalar_h2_signature_challenge(bytes(signature_octets[:32]) + bytes(public_key_octets) + bytes(message_octets))
    left_side = multiply_an_edwards25519_point_by_a_scalar(multiply_the_edwards25519_base_point_by_a_scalar(response), 8)
    right_side = multiply_an_edwards25519_point_by_a_scalar(add_two_edwards25519_points(commitment_point, multiply_an_edwards25519_point_by_a_scalar(public_point, challenge)), 8)
    return are_two_edwards25519_points_equal(left_side, right_side)
  except FrostRefused:
    return False
