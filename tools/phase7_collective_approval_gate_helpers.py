"""Development tool (NOT released): what the Phase 7 gate of R12 (C7.4, collective approval) needs and the gate must not take from the library it tests.

1. THE ORACLES THE GATE WRITES ITSELF. The action digest, the campaign of an action, the challenges that cover an approval and the use of an approval, and the message that the approvers sign are written here
   from the definitions in the documents of the recipe (DECISIONS F57; the module text of the recipe says the same) with `hashlib` and `base64`; nothing of them is taken from the library. The Ed25519
   signatures are checked by two standard verifiers that this repository did not write: the `cryptography` package (Python) and the `crypto.verify` of Node (through
   tools/node_verify_ed25519_signatures_with_the_standard_crypto_module_of_node.mjs). The vector of RFC 9591 Appendix E.1 is the oracle of the FROST arithmetic.
2. THE TWO LIBRARIES BEHIND ONE ADAPTER. `FrostCoreInPython` and `FrostCoreInJavascript` offer the same methods on the FROST core (dealer, round one, binding factors, round two, share check, aggregation,
   the cofactored verification) with plain Python values (dicts, integers, bytes). `CollectiveApprovalInPython` and `CollectiveApprovalInJavascript` offer the same methods on the recipe: form 1 (the collector
   that counts approvals by role) and form 2 (the threshold approval and its use with an R1 presentation). The JavaScript side is driven through the Node session (tools/phase7_node_session.py). A refusal
   of a library becomes `LibraryRefusal(reason_code)`.

No secret of a real person is involved: every secret here is TEST DATA derived from a public seed text, and the shares of the FROST dealer are test values.
"""
from __future__ import annotations

import base64
import hashlib
import json
import subprocess
from typing import Any, Dict, List, NamedTuple, Optional, Sequence, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

import dev_toolchain as toolchain
from airs_zero_knowledge_privacy_recipes.core import frost_ed25519_sha512_threshold_signatures_of_rfc_9591 as frost_core_of_python
from airs_zero_knowledge_privacy_recipes.core.signed_root_records import trust_signed_list_roots
from airs_zero_knowledge_privacy_recipes.core.single_use_challenge_registry import SingleUseChallengeRegistryHeldInProcessMemory
from airs_zero_knowledge_privacy_recipes.presentations.list_membership_presentations import PresentationCannotBeCreated
from airs_zero_knowledge_privacy_recipes.recipe_modules_locator import load_recipe_module

from phase7_gate_helpers import oracle_composition_challenge_wire_text
from phase7_node_session import AsBigInt, AsDoubleNumber, AsMap, JavascriptCallRefused, NodeSessionDrivingTheJavascriptRecipes  # noqa: F401  (AsDoubleNumber is used by the gate through this module)

PROJECT_ROOT = toolchain.PROJECT_ROOT
NODE_PROGRAM_THAT_VERIFIES_ED25519_SIGNATURES = PROJECT_ROOT / "tools" / "node_verify_ed25519_signatures_with_the_standard_crypto_module_of_node.mjs"

# ------------------------------------------------------------------------------------------------------------------------------------------ the oracles written here


def oracle_action_digest_octets(action_text: str) -> bytes:
  """SHA-256 of "airs-zkpr-v1/collective-approval-action" || 0x00 || the UTF-8 octets of the exact action text."""
  return hashlib.sha256(b"airs-zkpr-v1/collective-approval-action" + b"\x00" + action_text.encode("utf-8")).digest()


def oracle_campaign_identifier_of_an_action(action_text: str) -> str:
  """"approval-" and the 32-octet digest in base64url without padding (43 characters)."""
  return "approval-" + base64.urlsafe_b64encode(oracle_action_digest_octets(action_text)).decode("ascii").rstrip("=")


def oracle_scope_text_of_an_approval(verifier_origin: str, action_text: str) -> str:
  """The scope text that every R3 presentation shows: airs-ticket-v1|<canonical origin>|<campaign of the action> (the origin of the gate is already canonical)."""
  return f"airs-ticket-v1|{verifier_origin}|{oracle_campaign_identifier_of_an_action(action_text)}"


def oracle_challenge_that_covers_an_approval(fresh_challenge_wire_text: str, action_text: str, role_name: str) -> str:
  role_octets = role_name.encode("ascii")
  return oracle_composition_challenge_wire_text("collective-approval", fresh_challenge_wire_text, b"approval\x00" + oracle_action_digest_octets(action_text) + bytes([len(role_octets)]) + role_octets)


def oracle_challenge_that_covers_the_use_of_an_approval(fresh_challenge_wire_text: str, action_text: str, approval_signature_octets: bytes) -> str:
  return oracle_composition_challenge_wire_text("threshold-approval", fresh_challenge_wire_text, b"use\x00" + oracle_action_digest_octets(action_text) + bytes(approval_signature_octets))


def oracle_message_that_the_approvers_sign(action_text: str, agent_nickname_wire_text: str, service_origin: str, not_after_unix_seconds: int) -> bytes:
  """label || 0x00 || length of the origin (1 octet) || the origin (ASCII) || the nickname (32 octets, big-endian) || the expiry (8 octets, big-endian) || the action digest (32 octets)."""
  origin_octets = service_origin.encode("ascii")
  nickname_octets = int(agent_nickname_wire_text[2:], 16).to_bytes(32, "big")
  return (b"airs-zkpr-v1/threshold-approval-message" + b"\x00" + bytes([len(origin_octets)]) + origin_octets + nickname_octets + not_after_unix_seconds.to_bytes(8, "big")
          + oracle_action_digest_octets(action_text))


def verify_an_ed25519_signature_with_the_cryptography_package(public_key_octets: bytes, message_octets: bytes, signature_octets: bytes) -> bool:
  """The first standard verifier: the `cryptography` package (OpenSSL)."""
  try:
    Ed25519PublicKey.from_public_bytes(bytes(public_key_octets)).verify(bytes(signature_octets), bytes(message_octets))
    return True
  except (InvalidSignature, ValueError):
    return False


def verify_ed25519_signatures_with_the_standard_crypto_module_of_node(cases: Sequence[Tuple[bytes, bytes, bytes]]) -> List[bool]:
  """The second standard verifier: `crypto.verify` of Node, run in a process of its own that uses nothing of this repository. cases: (public key, message, signature) of each case."""
  request = {"cases": [{"public_key_hex": bytes(public_key).hex(), "message_hex": bytes(message).hex(), "signature_hex": bytes(signature).hex()} for public_key, message, signature in cases]}
  finished = subprocess.run([toolchain.NODE_EXECUTABLE, str(NODE_PROGRAM_THAT_VERIFIES_ED25519_SIGNATURES)], input=json.dumps(request), capture_output=True, text=True, timeout=120, check=False)
  if finished.returncode != 0:
    raise AssertionError(f"the Node verifier of Ed25519 signatures failed with exit code {finished.returncode}: {finished.stderr[-400:]}")
  return list(json.loads(finished.stdout)["results"])


# ------------------------------------------------------------------------------------------------------------------------------------------ the oracle of the curve (written here, never taken from the library)

# An independent edwards25519 in AFFINE coordinates with plain integers, written from RFC 8032 Section 5.1. The gate needs it for what it must build ITSELF: the group elements that FROST must
# refuse (the identity, points of small order, a point of mixed order, encodings that are not canonical), the public key of a dealt secret, and a signature that only the cofactored equation
# accepts. The library multiplies from the most significant bit in extended coordinates; this oracle adds from the least significant bit in affine coordinates, so the two cannot share one slip.
ORACLE_EDWARDS25519_FIELD_PRIME = 2 ** 255 - 19
ORACLE_EDWARDS25519_GROUP_ORDER = 2 ** 252 + 27742317777372353535851937790883648493
ORACLE_EDWARDS25519_CURVE_CONSTANT_D = (-121665 * pow(121666, ORACLE_EDWARDS25519_FIELD_PRIME - 2, ORACLE_EDWARDS25519_FIELD_PRIME)) % ORACLE_EDWARDS25519_FIELD_PRIME
ORACLE_EDWARDS25519_IDENTITY: Tuple[int, int] = (0, 1)


def oracle_edwards25519_add_two_affine_points(first_point: Tuple[int, int], second_point: Tuple[int, int]) -> Tuple[int, int]:
  """x3 = (x1 y2 + y1 x2) / (1 + d x1 x2 y1 y2) and y3 = (y1 y2 + x1 x2) / (1 - d x1 x2 y1 y2) (the curve -x^2 + y^2 = 1 + d x^2 y^2 of RFC 8032)."""
  prime = ORACLE_EDWARDS25519_FIELD_PRIME
  first_x, first_y = first_point
  second_x, second_y = second_point
  product_term = ORACLE_EDWARDS25519_CURVE_CONSTANT_D * first_x * second_x * first_y * second_y % prime
  new_x = (first_x * second_y + second_x * first_y) * pow(1 + product_term, prime - 2, prime) % prime
  new_y = (first_y * second_y + first_x * second_x) * pow(1 - product_term, prime - 2, prime) % prime
  return (new_x, new_y)


def oracle_edwards25519_multiply_an_affine_point(point: Tuple[int, int], scalar: int) -> Tuple[int, int]:
  """Adds the doubled point at every set bit, from the least significant bit up."""
  result = ORACLE_EDWARDS25519_IDENTITY
  doubled_point = point
  remaining_scalar = scalar
  while remaining_scalar > 0:
    if remaining_scalar & 1:
      result = oracle_edwards25519_add_two_affine_points(result, doubled_point)
    doubled_point = oracle_edwards25519_add_two_affine_points(doubled_point, doubled_point)
    remaining_scalar >>= 1
  return result


def oracle_edwards25519_encode_an_affine_point(point: Tuple[int, int]) -> bytes:
  """RFC 8032 Section 5.1.2: the y coordinate, little-endian, with the low bit of x in the top bit."""
  return (point[1] | ((point[0] & 1) << 255)).to_bytes(32, "little")


def oracle_edwards25519_decode_octets_or_none(encoded_octets: bytes) -> Optional[Tuple[int, int]]:
  """RFC 8032 Section 5.1.3: None when the octets are not 32, the y coordinate is not below the prime, no x fits it, or x = 0 comes with a sign bit."""
  prime = ORACLE_EDWARDS25519_FIELD_PRIME
  if len(encoded_octets) != 32:
    return None
  as_integer = int.from_bytes(encoded_octets, "little")
  sign_bit_of_x = as_integer >> 255
  y_coordinate = as_integer & ((1 << 255) - 1)
  if y_coordinate >= prime:
    return None
  x_squared = (y_coordinate * y_coordinate - 1) * pow(ORACLE_EDWARDS25519_CURVE_CONSTANT_D * y_coordinate * y_coordinate + 1, prime - 2, prime) % prime
  if x_squared == 0:
    return None if sign_bit_of_x else (0, y_coordinate)
  x_coordinate = pow(x_squared, (prime + 3) // 8, prime)
  if (x_coordinate * x_coordinate - x_squared) % prime != 0:
    x_coordinate = x_coordinate * pow(2, (prime - 1) // 4, prime) % prime
  if (x_coordinate * x_coordinate - x_squared) % prime != 0:
    return None
  if (x_coordinate & 1) != sign_bit_of_x:
    x_coordinate = prime - x_coordinate
  return (x_coordinate, y_coordinate)


# the base point as RFC 8032 Section 5.1 writes it (its encoding), not derived from 4/5 as the library does
ORACLE_EDWARDS25519_BASE_POINT: Tuple[int, int] = oracle_edwards25519_decode_octets_or_none(bytes.fromhex("5866666666666666666666666666666666666666666666666666666666666666"))  # type: ignore[assignment]


def oracle_edwards25519_find_a_point_of_order_eight() -> Tuple[int, int]:
  """[L]P of any point P of the curve lies in the group of order 8; the first one that [4] does not send to the identity has order exactly 8."""
  for y_coordinate in range(2, 400):
    point = oracle_edwards25519_decode_octets_or_none(y_coordinate.to_bytes(32, "little"))
    if point is None:
      continue
    torsion_part = oracle_edwards25519_multiply_an_affine_point(point, ORACLE_EDWARDS25519_GROUP_ORDER)
    if oracle_edwards25519_multiply_an_affine_point(torsion_part, 4) != ORACLE_EDWARDS25519_IDENTITY:
      return torsion_part
  raise AssertionError("no point of order 8 was found among the first y coordinates: the search of this oracle is wrong")


def oracle_edwards25519_find_a_y_coordinate_that_has_no_x_on_the_curve() -> int:
  for y_coordinate in range(2, 400):
    if oracle_edwards25519_decode_octets_or_none(y_coordinate.to_bytes(32, "little")) is None:
      return y_coordinate
  raise AssertionError("every one of the first y coordinates has an x: the search of this oracle is wrong")


class GroupElementEncodingThatFrostMustRefuse(NamedTuple):
  what_it_is: str
  encoded_octets: bytes
  reason_code_of_the_refusal: str


def oracle_group_element_encodings_that_frost_must_refuse() -> List[GroupElementEncodingThatFrostMustRefuse]:
  """The 32-octet encodings (and the other lengths) that DeserializeElement of RFC 9591 Section 6.1 must refuse, each with the reason code that both libraries give: the identity element; the points
  of order 2, 4 and 8; the base point plus a point of order 2 or 8 (a point of MIXED order: on the curve, not in the prime-order subgroup, so that a test of 'is it killed by 8' would let it pass);
  encodings that are not canonical (y not below the prime, the identity or the order-2 point with a sign bit); a y coordinate with no x; and encodings of the wrong length."""
  prime = ORACLE_EDWARDS25519_FIELD_PRIME
  encode = oracle_edwards25519_encode_an_affine_point
  order_two_point = (0, prime - 1)
  order_four_point = oracle_edwards25519_decode_octets_or_none(bytes(32))
  order_eight_point = oracle_edwards25519_find_a_point_of_order_eight()
  assert order_four_point is not None
  outside_the_subgroup = "group_element_not_in_the_prime_order_subgroup"
  not_a_point = "point_encoding_invalid"
  base_octets = encode(ORACLE_EDWARDS25519_BASE_POINT)
  return [
    GroupElementEncodingThatFrostMustRefuse("the identity element", encode(ORACLE_EDWARDS25519_IDENTITY), "group_element_is_the_identity"),
    GroupElementEncodingThatFrostMustRefuse("a point of order 2", encode(order_two_point), outside_the_subgroup),
    GroupElementEncodingThatFrostMustRefuse("a point of order 4", encode(order_four_point), outside_the_subgroup),
    GroupElementEncodingThatFrostMustRefuse("a point of order 8", encode(order_eight_point), outside_the_subgroup),
    GroupElementEncodingThatFrostMustRefuse("the base point plus a point of order 2 (mixed order)", encode(oracle_edwards25519_add_two_affine_points(ORACLE_EDWARDS25519_BASE_POINT, order_two_point)), outside_the_subgroup),
    GroupElementEncodingThatFrostMustRefuse("the base point plus a point of order 8 (mixed order)", encode(oracle_edwards25519_add_two_affine_points(ORACLE_EDWARDS25519_BASE_POINT, order_eight_point)), outside_the_subgroup),
    GroupElementEncodingThatFrostMustRefuse("a y coordinate equal to the field prime (not canonical)", prime.to_bytes(32, "little"), not_a_point),
    GroupElementEncodingThatFrostMustRefuse("the identity written with y = prime + 1 (not canonical)", (prime + 1).to_bytes(32, "little"), not_a_point),
    GroupElementEncodingThatFrostMustRefuse("the identity with its sign bit set (x = 0 has no negative)", (1 | (1 << 255)).to_bytes(32, "little"), not_a_point),
    GroupElementEncodingThatFrostMustRefuse("a point of order 2 with its sign bit set", ((prime - 1) | (1 << 255)).to_bytes(32, "little"), not_a_point),
    GroupElementEncodingThatFrostMustRefuse("a y coordinate that has no x on the curve", oracle_edwards25519_find_a_y_coordinate_that_has_no_x_on_the_curve().to_bytes(32, "little"), not_a_point),
    GroupElementEncodingThatFrostMustRefuse("31 octets", base_octets[:31], not_a_point),
    GroupElementEncodingThatFrostMustRefuse("33 octets", base_octets + b"\x00", not_a_point),
    GroupElementEncodingThatFrostMustRefuse("no octets", b"", not_a_point)]


def oracle_make_an_ed25519_signature_whose_commitment_has_a_component_of_order_eight(secret_scalar: int, nonce_scalar: int, message_octets: bytes) -> Tuple[bytes, bytes]:
  """(public key octets, signature octets) of a signature with R = [r]B + T where T has order 8, S = r + k a and k = SHA-512(R || A || message) mod L. Then [S]B = R + [k]A - T: the equation of RFC 8032
  without the cofactor (every standard verifier) refuses it, and the cofactored equation [8][S]B = [8]R + [8][k]A (RFC 9591 Section 6.1; both libraries' `verify_..._cofactored_equation`) accepts it."""
  group_order = ORACLE_EDWARDS25519_GROUP_ORDER
  public_key_octets = oracle_edwards25519_encode_an_affine_point(oracle_edwards25519_multiply_an_affine_point(ORACLE_EDWARDS25519_BASE_POINT, secret_scalar))
  commitment_point = oracle_edwards25519_add_two_affine_points(oracle_edwards25519_multiply_an_affine_point(ORACLE_EDWARDS25519_BASE_POINT, nonce_scalar), oracle_edwards25519_find_a_point_of_order_eight())
  commitment_octets = oracle_edwards25519_encode_an_affine_point(commitment_point)
  challenge = int.from_bytes(hashlib.sha512(commitment_octets + public_key_octets + message_octets).digest(), "little") % group_order
  response = (nonce_scalar + challenge * secret_scalar) % group_order
  return public_key_octets, commitment_octets + response.to_bytes(32, "little")


# ------------------------------------------------------------------------------------------------------------------------------------------ what both adapters return


class LibraryRefusal(Exception):
  """A library (the FROST core, the R12 recipe, or the R3 or R1 recipe under it) refused with a reason code, in either language."""

  def __init__(self, reason_code: str, error_name: str) -> None:
    super().__init__(f"{error_name}: {reason_code}")
    self.reason_code = reason_code
    self.error_name = error_name


class GroupInformation(NamedTuple):
  """What the dealer publishes (no secret): the thresholds, the group public key and the public key of every participant."""
  minimum_participants: int
  maximum_participants: int
  group_public_key_octets: bytes
  public_key_octets_of_each_participant_by_identifier: Dict[int, bytes]


class RoundOneCommitment(NamedTuple):
  identifier: int
  hiding_nonce_commitment_octets: bytes
  binding_nonce_commitment_octets: bytes


class ApprovalVerdictOfOneLanguage(NamedTuple):
  is_counted: bool
  reason_code: Optional[str]
  number_counted_for_the_role: Optional[int]
  is_the_rule_met: bool


class UseOfAnApprovalVerdictOfOneLanguage(NamedTuple):
  is_accepted: bool
  reason_code: Optional[str]
  agent_nickname_wire_text: Optional[str]


class CollectorHandle(NamedTuple):
  """A collector of one language and the single-use challenge registry that its presentations are checked with (a registry of its own)."""
  collector: Any
  challenge_registry: Any


def _group_information_from_the_library_object(group_information: Any) -> GroupInformation:
  return GroupInformation(group_information.minimum_participants, group_information.maximum_participants, bytes(group_information.group_public_key_octets),
                          {int(identifier): bytes(octets) for identifier, octets in group_information.public_key_octets_of_each_participant_by_identifier.items()})


# ------------------------------------------------------------------------------------------------------------------------------------------ the FROST core in Python


class FrostCoreInPython:
  language_name = "python"

  def __init__(self) -> None:
    self.core = frost_core_of_python

  def _translating_refusals(self, function: Any, *arguments: Any, **options: Any) -> Any:
    try:
      return function(*arguments, **options)
    except self.core.FrostRefused as refusal:
      raise LibraryRefusal(refusal.reason_code, type(refusal).__name__) from refusal

  def _commitments_as_library_objects(self, commitments: Sequence[RoundOneCommitment]) -> List[Any]:
    return [self.core.FrostRoundOneCommitment(commitment.identifier, commitment.hiding_nonce_commitment_octets, commitment.binding_nonce_commitment_octets) for commitment in commitments]

  def _group_information_as_library_object(self, group_information: GroupInformation) -> Any:
    return self.core.FrostGroupInformation(group_information.minimum_participants, group_information.maximum_participants, group_information.group_public_key_octets,
                                           dict(group_information.public_key_octets_of_each_participant_by_identifier))

  def deal(self, minimum_participants: int, maximum_participants: int, group_secret_key_scalar: Optional[int] = None,
           higher_polynomial_coefficients: Optional[Sequence[int]] = None) -> Tuple[GroupInformation, Dict[int, int]]:
    group_information, shares = self._translating_refusals(
      self.core.deal_signing_shares_with_a_trusted_dealer, minimum_participants=minimum_participants, maximum_participants=maximum_participants, group_secret_key_scalar=group_secret_key_scalar,
      higher_polynomial_coefficients=None if higher_polynomial_coefficients is None else list(higher_polynomial_coefficients))
    return _group_information_from_the_library_object(group_information), {share.identifier: share.secret_share_scalar for share in shares}

  def nonce_from_randomness_and_share(self, randomness_octets: bytes, secret_share_scalar: int) -> int:
    """nonce_generate of RFC 9591 Section 4.1: H3(random_bytes(32) || SerializeScalar(secret)), computed with the library's own hash function H3."""
    return self.core.hash_to_scalar_h3_nonce(randomness_octets + self.core.encode_a_scalar_as_32_little_endian_octets(secret_share_scalar))

  def make_round_one(self, identifier: int, secret_share_scalar: int, hiding_randomness_octets: Optional[bytes] = None, binding_randomness_octets: Optional[bytes] = None) -> Tuple[Any, RoundOneCommitment]:
    nonces, commitment = self._translating_refusals(
      self.core.make_round_one_secret_nonces_and_public_commitment, identifier=identifier, secret_share_scalar=secret_share_scalar, hiding_nonce_randomness_octets=hiding_randomness_octets,
      binding_nonce_randomness_octets=binding_randomness_octets)
    return nonces, RoundOneCommitment(commitment.identifier, bytes(commitment.hiding_nonce_commitment_octets), bytes(commitment.binding_nonce_commitment_octets))

  def compute_the_binding_factors(self, group_public_key_octets: bytes, commitments: Sequence[RoundOneCommitment], message_octets: bytes, minimum_participants: Optional[int]) -> Dict[int, int]:
    # `_check_and_decode_the_commitment_list_or_refuse` is the module's private function that makes the checked list; the JavaScript module exports its twin for the same purpose: gate C7.4 compares the
    # binding factors of RFC 9591 Appendix E.1 on their own, and the checked list is the only input that the public function of the binding factors accepts.
    checked_list = self._translating_refusals(self.core._check_and_decode_the_commitment_list_or_refuse, self._commitments_as_library_objects(commitments), minimum_participants)
    return dict(self.core.compute_the_binding_factor_of_each_participant(group_public_key_octets, checked_list, message_octets))

  def make_round_two_signature_share(self, identifier: int, secret_share_scalar: int, group_public_key_octets: bytes, secret_nonces: Any, message_octets: bytes,
                                     commitments: Sequence[RoundOneCommitment], minimum_participants: Optional[int] = None) -> int:
    return self._translating_refusals(
      self.core.make_round_two_signature_share, identifier=identifier, secret_share_scalar=secret_share_scalar, group_public_key_octets=group_public_key_octets, secret_nonces=secret_nonces,
      message_octets=message_octets, commitments=self._commitments_as_library_objects(commitments), minimum_participants=minimum_participants)

  def verify_one_signature_share(self, identifier: int, public_key_octets_of_this_participant: bytes, signature_share_scalar: int, commitments: Sequence[RoundOneCommitment],
                                 group_public_key_octets: bytes, message_octets: bytes) -> bool:
    return self._translating_refusals(
      self.core.verify_one_signature_share, identifier=identifier, public_key_octets_of_this_participant=public_key_octets_of_this_participant, signature_share_scalar=signature_share_scalar,
      commitments=self._commitments_as_library_objects(commitments), group_public_key_octets=group_public_key_octets, message_octets=message_octets)

  def find_the_identifiers_whose_signature_shares_are_invalid(self, group_information: GroupInformation, commitments: Sequence[RoundOneCommitment], message_octets: bytes,
                                                              signature_shares_by_identifier: Dict[int, int]) -> List[int]:
    return list(self._translating_refusals(
      self.core.find_the_identifiers_whose_signature_shares_are_invalid, group_information=self._group_information_as_library_object(group_information),
      commitments=self._commitments_as_library_objects(commitments), message_octets=message_octets, signature_shares_by_identifier=dict(signature_shares_by_identifier)))

  def aggregate(self, group_information: GroupInformation, commitments: Sequence[RoundOneCommitment], message_octets: bytes, signature_shares_by_identifier: Dict[int, int]) -> bytes:
    return bytes(self._translating_refusals(
      self.core.aggregate_signature_shares_into_an_ed25519_signature, group_information=self._group_information_as_library_object(group_information),
      commitments=self._commitments_as_library_objects(commitments), message_octets=message_octets, signature_shares_by_identifier=dict(signature_shares_by_identifier)))

  def verify_with_the_cofactored_equation(self, public_key_octets: bytes, message_octets: bytes, signature_octets: bytes) -> bool:
    return bool(self.core.verify_an_ed25519_signature_with_the_cofactored_equation_of_rfc_9591(public_key_octets, message_octets, signature_octets))


# ------------------------------------------------------------------------------------------------------------------------------------------ the FROST core in JavaScript


class FrostCoreInJavascript:
  language_name = "javascript"

  def __init__(self, session: NodeSessionDrivingTheJavascriptRecipes) -> None:
    """The session must have imported the alias "frost" (MODULE_PATHS_OF_THE_JAVASCRIPT_SESSION_OF_R12)."""
    self.session = session

  def _call(self, function_name: str, options: Any = None, arguments: Optional[List[Any]] = None, keep_as_reference: bool = False) -> Any:
    try:
      return self.session.call("frost", function_name, options=options, arguments=arguments, keep_the_object_result_in_node_and_return_its_reference=keep_as_reference)
    except JavascriptCallRefused as refusal:
      if refusal.reason_code is None:
        raise
      raise LibraryRefusal(refusal.reason_code, refusal.error_name) from refusal

  @staticmethod
  def _commitments_for_javascript(commitments: Sequence[RoundOneCommitment]) -> List[Dict[str, Any]]:
    return [{"identifier": commitment.identifier, "hiding_nonce_commitment_octets": commitment.hiding_nonce_commitment_octets,
             "binding_nonce_commitment_octets": commitment.binding_nonce_commitment_octets} for commitment in commitments]

  @staticmethod
  def group_information_for_javascript(group_information: GroupInformation) -> Dict[str, Any]:
    return {"minimum_participants": group_information.minimum_participants, "maximum_participants": group_information.maximum_participants,
            "group_public_key_octets": group_information.group_public_key_octets,
            "public_key_octets_of_each_participant_by_identifier": AsMap(dict(group_information.public_key_octets_of_each_participant_by_identifier))}

  def deal(self, minimum_participants: int, maximum_participants: int, group_secret_key_scalar: Optional[int] = None,
           higher_polynomial_coefficients: Optional[Sequence[int]] = None) -> Tuple[GroupInformation, Dict[int, int]]:
    options: Dict[str, Any] = {"minimum_participants": minimum_participants, "maximum_participants": maximum_participants}
    if group_secret_key_scalar is not None:
      options["group_secret_key_scalar"] = AsBigInt(group_secret_key_scalar)
    if higher_polynomial_coefficients is not None:
      options["higher_polynomial_coefficients"] = [AsBigInt(coefficient) for coefficient in higher_polynomial_coefficients]
    dealing = self._call("deal_signing_shares_with_a_trusted_dealer", options=options, keep_as_reference=True)
    group_information = self.session.get(dealing, "0")
    shares_reference = self.session.get(dealing, "1", keep_the_object_result_in_node_and_return_its_reference=True)
    shares: Dict[int, int] = {}
    for position in range(int(self.session.get(shares_reference, "length"))):
      share_reference = self.session.get(shares_reference, str(position), keep_the_object_result_in_node_and_return_its_reference=True)
      shares[int(self.session.get(share_reference, "identifier"))] = self.session.get(share_reference, "secret_share_scalar")
      self.session.release([share_reference])
    self.session.release([dealing, shares_reference])
    return GroupInformation(group_information["minimum_participants"], group_information["maximum_participants"], group_information["group_public_key_octets"],
                            {int(identifier): bytes(octets) for identifier, octets in group_information["public_key_octets_of_each_participant_by_identifier"].items()}), shares

  def nonce_from_randomness_and_share(self, randomness_octets: bytes, secret_share_scalar: int) -> int:
    scalar_octets = self._call("encode_a_scalar_as_32_little_endian_octets", arguments=[AsBigInt(secret_share_scalar)])
    return self._call("hash_to_scalar_h3_nonce", arguments=[randomness_octets + scalar_octets])

  def make_round_one(self, identifier: int, secret_share_scalar: int, hiding_randomness_octets: Optional[bytes] = None, binding_randomness_octets: Optional[bytes] = None) -> Tuple[Any, RoundOneCommitment]:
    options: Dict[str, Any] = {"identifier": identifier, "secret_share_scalar": AsBigInt(secret_share_scalar)}
    if hiding_randomness_octets is not None:
      options["hiding_nonce_randomness_octets"] = hiding_randomness_octets
    if binding_randomness_octets is not None:
      options["binding_nonce_randomness_octets"] = binding_randomness_octets
    result = self._call("make_round_one_secret_nonces_and_public_commitment", options=options, keep_as_reference=True)
    nonces = self.session.get(result, "0")
    commitment = self.session.get(result, "1")
    self.session.release([result])
    return nonces, RoundOneCommitment(commitment["identifier"], bytes(commitment["hiding_nonce_commitment_octets"]), bytes(commitment["binding_nonce_commitment_octets"]))

  def compute_the_binding_factors(self, group_public_key_octets: bytes, commitments: Sequence[RoundOneCommitment], message_octets: bytes, minimum_participants: Optional[int]) -> Dict[int, int]:
    checked_list = self._call("check_and_decode_the_commitment_list_or_refuse", arguments=[self._commitments_for_javascript(commitments), minimum_participants], keep_as_reference=True)
    try:
      return dict(self._call("compute_the_binding_factor_of_each_participant", arguments=[group_public_key_octets, checked_list, message_octets]))
    finally:
      self.session.release([checked_list])

  def make_round_two_signature_share(self, identifier: int, secret_share_scalar: int, group_public_key_octets: bytes, secret_nonces: Any, message_octets: bytes,
                                     commitments: Sequence[RoundOneCommitment], minimum_participants: Optional[int] = None) -> int:
    return self._call("make_round_two_signature_share", options={
      "identifier": identifier, "secret_share_scalar": AsBigInt(secret_share_scalar), "group_public_key_octets": group_public_key_octets, "secret_nonces": secret_nonces,
      "message_octets": message_octets, "commitments": self._commitments_for_javascript(commitments), "minimum_participants": minimum_participants})

  def verify_one_signature_share(self, identifier: int, public_key_octets_of_this_participant: bytes, signature_share_scalar: int, commitments: Sequence[RoundOneCommitment],
                                 group_public_key_octets: bytes, message_octets: bytes) -> bool:
    return self._call("verify_one_signature_share", options={
      "identifier": identifier, "public_key_octets_of_this_participant": public_key_octets_of_this_participant, "signature_share_scalar": AsBigInt(signature_share_scalar),
      "commitments": self._commitments_for_javascript(commitments), "group_public_key_octets": group_public_key_octets, "message_octets": message_octets})

  def find_the_identifiers_whose_signature_shares_are_invalid(self, group_information: GroupInformation, commitments: Sequence[RoundOneCommitment], message_octets: bytes,
                                                              signature_shares_by_identifier: Dict[int, int]) -> List[int]:
    return [int(identifier) for identifier in self._call("find_the_identifiers_whose_signature_shares_are_invalid", options={
      "group_information": self.group_information_for_javascript(group_information), "commitments": self._commitments_for_javascript(commitments), "message_octets": message_octets,
      "signature_shares_by_identifier": AsMap({identifier: AsBigInt(share) for identifier, share in signature_shares_by_identifier.items()})})]

  def aggregate(self, group_information: GroupInformation, commitments: Sequence[RoundOneCommitment], message_octets: bytes, signature_shares_by_identifier: Dict[int, int]) -> bytes:
    return bytes(self._call("aggregate_signature_shares_into_an_ed25519_signature", options={
      "group_information": self.group_information_for_javascript(group_information), "commitments": self._commitments_for_javascript(commitments), "message_octets": message_octets,
      "signature_shares_by_identifier": AsMap({identifier: AsBigInt(share) for identifier, share in signature_shares_by_identifier.items()})}))

  def verify_with_the_cofactored_equation(self, public_key_octets: bytes, message_octets: bytes, signature_octets: bytes) -> bool:
    return bool(self._call("verify_an_ed25519_signature_with_the_cofactored_equation_of_rfc_9591", arguments=[public_key_octets, message_octets, signature_octets]))


# ------------------------------------------------------------------------------------------------------------------------------------------ the R12 recipe in Python


class CollectiveApprovalInPython:
  language_name = "python"

  def __init__(self) -> None:
    self.recipe = load_recipe_module("r12-collective-approval", "collective_approval")
    self._roots_by_world_name: Dict[str, Any] = {}

  def trusted_roots_of(self, world: Any) -> Any:
    if world.world_name not in self._roots_by_world_name:
      self._roots_by_world_name[world.world_name] = trust_signed_list_roots([world.signed_root_record], [world.publisher_public_key_hexadecimal])
    return self._roots_by_world_name[world.world_name]

  def _translating_refusals(self, function: Any, *arguments: Any, **options: Any) -> Any:
    try:
      return function(*arguments, **options)
    except (self.recipe.CollectiveApprovalRefused, PresentationCannotBeCreated, frost_core_of_python.FrostRefused) as refusal:
      raise LibraryRefusal(refusal.reason_code, type(refusal).__name__) from refusal

  def make_a_challenge_registry(self) -> Any:
    return SingleUseChallengeRegistryHeldInProcessMemory()

  def record_a_challenge_in_a_registry(self, challenge_registry: Any, challenge_wire_text: str) -> bool:
    """What a verifier does when it accepts a presentation: True if the registry had not seen the challenge (it has now), False if it already held it. The gate uses it to see whether the registry that
    it gave to a collector is the one that the collector's verifier used."""
    return bool(challenge_registry.try_to_record_this_challenge_as_accepted_exactly_once(challenge_wire_text))

  def number_of_challenges_in_a_registry(self, challenge_registry: Any) -> int:
    return int(challenge_registry.number_of_challenges_currently_remembered())

  # ---- form 1: the collector

  def compute_the_action_digest_octets(self, action_text: str) -> bytes:
    return bytes(self._translating_refusals(self.recipe.compute_the_action_digest_octets, action_text))

  def make_the_campaign_identifier_of_an_action(self, action_text: str) -> str:
    return self._translating_refusals(self.recipe.make_the_campaign_identifier_of_an_action, action_text)

  def make_the_challenge_that_covers_an_approval(self, fresh_challenge_wire_text: str, action_text: str, role_name: str) -> str:
    return self._translating_refusals(self.recipe.make_the_challenge_that_covers_an_approval, fresh_challenge_wire_text, action_text, role_name)

  def new_collector(self, action_text: str, required_approvals_by_role: Dict[str, Any], verifier_origin: str, worlds_by_role: Dict[str, Any]) -> CollectorHandle:
    collector = self._translating_refusals(
      self.recipe.ApprovalCollector, action_text=action_text, required_approvals_by_role=dict(required_approvals_by_role), verifier_origin=verifier_origin,
      trusted_signed_list_roots_by_role={role_name: self.trusted_roots_of(world) for role_name, world in worlds_by_role.items()})
    return CollectorHandle(collector, self.make_a_challenge_registry())

  def issue_a_fresh_challenge_for_one_approver(self, handle: CollectorHandle) -> str:
    return handle.collector.issue_a_fresh_challenge_for_one_approver()

  def create_an_approval_presentation(self, world: Any, secret_scalar: int, verifier_origin: str, action_text: str, role_name: str, fresh_challenge_wire_text: str,
                                      now_unix_seconds: int) -> Dict[str, Any]:
    return self._translating_refusals(
      self.recipe.create_an_approval_presentation, secret_scalar=secret_scalar, published_list_text=world.published_list_text, signed_root_record=world.signed_root_record,
      trusted_publisher_public_keys_hexadecimal=[world.publisher_public_key_hexadecimal], verifier_origin=verifier_origin, action_text=action_text, role_name=role_name,
      fresh_challenge_wire_text_of_the_collector=fresh_challenge_wire_text, now_unix_seconds=now_unix_seconds)

  def submit_an_approval(self, handle: CollectorHandle, role_name: Any, fresh_challenge_wire_text: str, presentation: Any, now_unix_seconds: int) -> ApprovalVerdictOfOneLanguage:
    verdict = handle.collector.submit_an_approval(role_name=role_name, fresh_challenge_wire_text=fresh_challenge_wire_text, presentation=presentation, challenge_registry=handle.challenge_registry,
                                                  now_unix_seconds=now_unix_seconds)
    return ApprovalVerdictOfOneLanguage(verdict.is_counted, verdict.reason_code, verdict.number_counted_for_the_role, verdict.is_the_rule_met)

  def get_the_counts_by_role(self, handle: CollectorHandle) -> Dict[str, int]:
    return dict(handle.collector.get_the_counts_by_role())

  def damage_the_counts_that_the_collector_handed_out(self, handle: CollectorHandle, role_names: Sequence[str]) -> None:
    """Changes, in place, the very counts that the collector handed out (ENVIRONMENT T49 (ag)): the count of every given role is set to 1000 and a role that the rule does not have is added. A collector that
    hands out the counts that it also holds has then changed its own counts, and met its own rule."""
    counts_handed_out = handle.collector.get_the_counts_by_role()
    for role_name in role_names:
      counts_handed_out[role_name] = 1000
    counts_handed_out["a role that the rule does not have"] = 1000

  def is_the_rule_met(self, handle: CollectorHandle) -> bool:
    return bool(handle.collector.is_the_rule_met())

  # ---- form 2: the threshold approval and its use

  def compute_the_nickname_of_an_agent_at_a_service(self, secret_scalar: int, service_origin: str, nickname_period: Optional[str] = None) -> str:
    optional_period = {} if nickname_period is None else {"nickname_period": nickname_period}  # None: the library's own default period
    return self._translating_refusals(self.recipe.compute_the_nickname_of_an_agent_at_a_service, secret_scalar=secret_scalar, service_origin=service_origin, **optional_period)

  def make_the_message_that_the_approvers_sign(self, action_text: str, agent_nickname_wire_text: str, service_origin: str, not_after_unix_seconds: int) -> bytes:
    return bytes(self._translating_refusals(self.recipe.make_the_message_that_the_approvers_sign, action_text=action_text, agent_nickname_wire_text=agent_nickname_wire_text,
                                            service_origin=service_origin, not_after_unix_seconds=not_after_unix_seconds))

  def sign_a_message_with_the_given_signers_in_one_process(self, group_information: GroupInformation, shares_by_identifier: Dict[int, int], signer_identifiers: Sequence[int],
                                                          message_octets: bytes) -> bytes:
    core = frost_core_of_python
    library_group_information = core.FrostGroupInformation(group_information.minimum_participants, group_information.maximum_participants, group_information.group_public_key_octets,
                                                           dict(group_information.public_key_octets_of_each_participant_by_identifier))
    signing_shares = [core.FrostSigningShare(identifier, shares_by_identifier[identifier]) for identifier in signer_identifiers]
    return bytes(self._translating_refusals(self.recipe.sign_a_message_with_the_given_signers_in_one_process, group_information=library_group_information,
                                            signing_shares_of_the_signers=signing_shares, message_octets=message_octets))

  def make_the_challenge_that_covers_the_use_of_an_approval(self, fresh_challenge_wire_text: str, action_text: str, approval_signature_octets: bytes) -> str:
    return self._translating_refusals(self.recipe.make_the_challenge_that_covers_the_use_of_an_approval, fresh_challenge_wire_text, action_text, approval_signature_octets)

  def create_the_presentation_that_uses_an_approval(self, world: Any, secret_scalar: int, service_origin: str, action_text: str, approval_signature_octets: bytes,
                                                   fresh_challenge_wire_text_of_the_service: str, now_unix_seconds: int, nickname_period: Optional[str] = None) -> Dict[str, Any]:
    optional_period = {} if nickname_period is None else {"nickname_period": nickname_period}  # None: the library's own default period
    return self._translating_refusals(
      self.recipe.create_the_presentation_that_uses_an_approval, secret_scalar=secret_scalar, published_list_text=world.published_list_text, signed_root_record=world.signed_root_record,
      trusted_publisher_public_keys_hexadecimal=[world.publisher_public_key_hexadecimal], service_origin=service_origin, action_text=action_text,
      approval_signature_octets=approval_signature_octets, fresh_challenge_wire_text_of_the_service=fresh_challenge_wire_text_of_the_service, now_unix_seconds=now_unix_seconds,
      **optional_period)

  def verify_the_use_of_a_threshold_approval(self, challenge_registry: Any, world_of_the_agents: Any, group_public_key_octets: bytes, action_text: str, approval_signature_octets: bytes,
                                             claimed_agent_nickname_wire_text: str, service_origin: str, not_after_unix_seconds: int, presentation: Any,
                                             fresh_challenge_wire_text_of_the_service: str, now_unix_seconds: int, nickname_period: Optional[str] = None) -> UseOfAnApprovalVerdictOfOneLanguage:
    optional_period = {} if nickname_period is None else {"nickname_period": nickname_period}  # None: the library's own default period
    verdict = self._translating_refusals(
      self.recipe.verify_the_use_of_a_threshold_approval, group_public_key_octets=group_public_key_octets, action_text=action_text, approval_signature_octets=approval_signature_octets,
      claimed_agent_nickname_wire_text=claimed_agent_nickname_wire_text, service_origin=service_origin, not_after_unix_seconds=not_after_unix_seconds, presentation=presentation,
      fresh_challenge_wire_text_of_the_service=fresh_challenge_wire_text_of_the_service, trusted_signed_list_roots=self.trusted_roots_of(world_of_the_agents),
      challenge_registry=challenge_registry, now_unix_seconds=now_unix_seconds, **optional_period)
    return UseOfAnApprovalVerdictOfOneLanguage(verdict.is_accepted, verdict.reason_code, verdict.agent_nickname_wire_text)


# ------------------------------------------------------------------------------------------------------------------------------------------ the R12 recipe in JavaScript

MODULE_PATHS_OF_THE_JAVASCRIPT_SESSION_OF_R12 = {
  "r12": "recipes/r12-collective-approval/javascript/collective_approval.mjs",
  "frost": "javascript/src/core/frost_ed25519_sha512_threshold_signatures_of_rfc_9591.mjs",
  "signed_roots": "javascript/src/core/signed_root_records.mjs",
  "registries": "javascript/src/core/single_use_challenge_registry.mjs"}


def _make_an_expiry_travel_to_javascript(not_after_unix_seconds: Any) -> Any:
  """A whole number above 2^53 - 1 cannot travel as a JSON number; it goes as a BigInt, which the JavaScript library refuses just as the Python library refuses the integer (the same reason code)."""
  if type(not_after_unix_seconds) is int and abs(not_after_unix_seconds) > 2 ** 53 - 1:
    return AsBigInt(not_after_unix_seconds)
  return not_after_unix_seconds


class CollectiveApprovalInJavascript:
  language_name = "javascript"

  def __init__(self, session: NodeSessionDrivingTheJavascriptRecipes) -> None:
    """The session must have imported the aliases of MODULE_PATHS_OF_THE_JAVASCRIPT_SESSION_OF_R12."""
    self.session = session
    self._roots_by_world_name: Dict[str, Any] = {}

  def trusted_roots_of(self, world: Any) -> Any:
    if world.world_name not in self._roots_by_world_name:
      self._roots_by_world_name[world.world_name] = self.session.call("signed_roots", "trust_signed_list_roots", arguments=[[world.signed_root_record], [world.publisher_public_key_hexadecimal]])
    return self._roots_by_world_name[world.world_name]

  def _translating_refusals(self, function: Any, *arguments: Any, **options: Any) -> Any:
    try:
      return function(*arguments, **options)
    except JavascriptCallRefused as refusal:
      if refusal.reason_code is None:
        raise
      raise LibraryRefusal(refusal.reason_code, refusal.error_name) from refusal

  def _call(self, function_name: str, options: Any = None, arguments: Optional[List[Any]] = None) -> Any:
    return self._translating_refusals(self.session.call, "r12", function_name, options=options, arguments=arguments)

  def make_a_challenge_registry(self) -> Any:
    return self.session.new("registries", "SingleUseChallengeRegistryHeldInProcessMemory", arguments=[])

  def record_a_challenge_in_a_registry(self, challenge_registry: Any, challenge_wire_text: str) -> bool:
    """The same as in Python: True if the registry had not seen the challenge (it has now), False if it already held it."""
    return bool(self.session.method(challenge_registry, "try_to_record_this_challenge_as_accepted_exactly_once", arguments=[challenge_wire_text]))

  def number_of_challenges_in_a_registry(self, challenge_registry: Any) -> int:
    return int(self.session.method(challenge_registry, "number_of_challenges_currently_remembered", arguments=[]))

  # ---- form 1: the collector

  def compute_the_action_digest_octets(self, action_text: str) -> bytes:
    return bytes(self._call("compute_the_action_digest_octets", arguments=[action_text]))

  def make_the_campaign_identifier_of_an_action(self, action_text: str) -> str:
    return self._call("make_the_campaign_identifier_of_an_action", arguments=[action_text])

  def make_the_challenge_that_covers_an_approval(self, fresh_challenge_wire_text: str, action_text: str, role_name: str) -> str:
    return self._call("make_the_challenge_that_covers_an_approval", arguments=[fresh_challenge_wire_text, action_text, role_name])

  def new_collector(self, action_text: str, required_approvals_by_role: Dict[str, Any], verifier_origin: str, worlds_by_role: Dict[str, Any]) -> CollectorHandle:
    required_by_role: Any = dict(required_approvals_by_role)
    roots_by_role: Any = {role_name: self.trusted_roots_of(world) for role_name, world in worlds_by_role.items()}
    if any(not isinstance(role_name, str) for role_name in list(required_by_role) + list(roots_by_role)):
      # the keys of an object that is sent to JavaScript are texts; a role that is a NUMBER can only be asked of the recipe (which also takes a Map) as a Map. Found by reading the gate while the
      # mutation definitions of JavaScript were written (not by a run): the test `typeof role_name !== "string"` of the role check had no case in JavaScript, because the gate could only ask Python
      required_by_role = AsMap(required_by_role)
      roots_by_role = AsMap(roots_by_role)
    collector = self._translating_refusals(
      self.session.new, "r12", "ApprovalCollector", options={
        "action_text": action_text, "required_approvals_by_role": required_by_role, "verifier_origin": verifier_origin, "trusted_signed_list_roots_by_role": roots_by_role})
    return CollectorHandle(collector, self.make_a_challenge_registry())

  def issue_a_fresh_challenge_for_one_approver(self, handle: CollectorHandle) -> str:
    return self.session.method(handle.collector, "issue_a_fresh_challenge_for_one_approver", arguments=[])

  def create_an_approval_presentation(self, world: Any, secret_scalar: int, verifier_origin: str, action_text: str, role_name: str, fresh_challenge_wire_text: str,
                                      now_unix_seconds: int) -> Dict[str, Any]:
    return self._call("create_an_approval_presentation", options={
      "secret_scalar": AsBigInt(secret_scalar), "published_list_text": world.published_list_text, "signed_root_record": world.signed_root_record,
      "trusted_publisher_public_keys_hexadecimal": [world.publisher_public_key_hexadecimal], "verifier_origin": verifier_origin, "action_text": action_text, "role_name": role_name,
      "fresh_challenge_wire_text_of_the_collector": fresh_challenge_wire_text, "now_unix_seconds": now_unix_seconds})

  def submit_an_approval(self, handle: CollectorHandle, role_name: Any, fresh_challenge_wire_text: str, presentation: Any, now_unix_seconds: int) -> ApprovalVerdictOfOneLanguage:
    verdict = self.session.method(handle.collector, "submit_an_approval", options={
      "role_name": role_name, "fresh_challenge_wire_text": fresh_challenge_wire_text, "presentation": presentation, "challenge_registry": handle.challenge_registry,
      "now_unix_seconds": now_unix_seconds})
    return ApprovalVerdictOfOneLanguage(verdict["is_counted"], verdict["reason_code"], verdict["number_counted_for_the_role"], verdict["is_the_rule_met"])

  def get_the_counts_by_role(self, handle: CollectorHandle) -> Dict[str, int]:
    return dict(self.session.method(handle.collector, "get_the_counts_by_role", arguments=[]))

  def damage_the_counts_that_the_collector_handed_out(self, handle: CollectorHandle, role_names: Sequence[str]) -> None:
    """Changes, in place and inside the Node process, the very counts that the collector handed out (see the Python adapter). The collector hands out a plain object, which is changed by assigning properties;
    a collector that handed out the Map that it holds would be changed through the method `set`, so the gate looks at the class of what it was given."""
    counts_reference = self.session.method(handle.collector, "get_the_counts_by_role", arguments=[], keep_the_object_result_in_node_and_return_its_reference=True)
    for role_name in list(role_names) + ["a role that the rule does not have"]:
      if counts_reference.class_name == "Map":
        self.session.method(counts_reference, "set", arguments=[role_name, 1000])
      else:
        self.session.assign_a_property_of_an_object_kept_in_node(counts_reference, role_name, 1000)

  def is_the_rule_met(self, handle: CollectorHandle) -> bool:
    return bool(self.session.method(handle.collector, "is_the_rule_met", arguments=[]))

  # ---- form 2: the threshold approval and its use

  def compute_the_nickname_of_an_agent_at_a_service(self, secret_scalar: int, service_origin: str, nickname_period: Optional[str] = None) -> str:
    options: Dict[str, Any] = {"secret_scalar": AsBigInt(secret_scalar), "service_origin": service_origin}
    if nickname_period is not None:  # left out: the library's own default period (a null would not trigger the default of a JavaScript parameter)
      options["nickname_period"] = nickname_period
    return self._call("compute_the_nickname_of_an_agent_at_a_service", options=options)

  def make_the_message_that_the_approvers_sign(self, action_text: str, agent_nickname_wire_text: str, service_origin: str, not_after_unix_seconds: int) -> bytes:
    return bytes(self._call("make_the_message_that_the_approvers_sign", options={
      "action_text": action_text, "agent_nickname_wire_text": agent_nickname_wire_text, "service_origin": service_origin,
      "not_after_unix_seconds": _make_an_expiry_travel_to_javascript(not_after_unix_seconds)}))

  def sign_a_message_with_the_given_signers_in_one_process(self, group_information: GroupInformation, shares_by_identifier: Dict[int, int], signer_identifiers: Sequence[int],
                                                          message_octets: bytes) -> bytes:
    share_references = [self.session.call("frost", "make_a_frost_signing_share", arguments=[identifier, AsBigInt(shares_by_identifier[identifier])],
                                          keep_the_object_result_in_node_and_return_its_reference=True) for identifier in signer_identifiers]
    try:
      return bytes(self._call("sign_a_message_with_the_given_signers_in_one_process", options={
        "group_information": FrostCoreInJavascript.group_information_for_javascript(group_information), "signing_shares_of_the_signers": share_references, "message_octets": message_octets}))
    finally:
      self.session.release(share_references)

  def make_the_challenge_that_covers_the_use_of_an_approval(self, fresh_challenge_wire_text: str, action_text: str, approval_signature_octets: bytes) -> str:
    return self._call("make_the_challenge_that_covers_the_use_of_an_approval", arguments=[fresh_challenge_wire_text, action_text, approval_signature_octets])

  def create_the_presentation_that_uses_an_approval(self, world: Any, secret_scalar: int, service_origin: str, action_text: str, approval_signature_octets: bytes,
                                                   fresh_challenge_wire_text_of_the_service: str, now_unix_seconds: int, nickname_period: Optional[str] = None) -> Dict[str, Any]:
    options: Dict[str, Any] = {
      "secret_scalar": AsBigInt(secret_scalar), "published_list_text": world.published_list_text, "signed_root_record": world.signed_root_record,
      "trusted_publisher_public_keys_hexadecimal": [world.publisher_public_key_hexadecimal], "service_origin": service_origin, "action_text": action_text,
      "approval_signature_octets": approval_signature_octets, "fresh_challenge_wire_text_of_the_service": fresh_challenge_wire_text_of_the_service, "now_unix_seconds": now_unix_seconds}
    if nickname_period is not None:  # left out: the library's own default period
      options["nickname_period"] = nickname_period
    return self._call("create_the_presentation_that_uses_an_approval", options=options)

  def verify_the_use_of_a_threshold_approval(self, challenge_registry: Any, world_of_the_agents: Any, group_public_key_octets: bytes, action_text: str, approval_signature_octets: bytes,
                                             claimed_agent_nickname_wire_text: str, service_origin: str, not_after_unix_seconds: int, presentation: Any,
                                             fresh_challenge_wire_text_of_the_service: str, now_unix_seconds: int, nickname_period: Optional[str] = None) -> UseOfAnApprovalVerdictOfOneLanguage:
    options: Dict[str, Any] = {
      "group_public_key_octets": group_public_key_octets, "action_text": action_text, "approval_signature_octets": approval_signature_octets,
      "claimed_agent_nickname_wire_text": claimed_agent_nickname_wire_text, "service_origin": service_origin, "not_after_unix_seconds": _make_an_expiry_travel_to_javascript(not_after_unix_seconds),
      "presentation": presentation, "fresh_challenge_wire_text_of_the_service": fresh_challenge_wire_text_of_the_service, "trusted_signed_list_roots": self.trusted_roots_of(world_of_the_agents),
      "challenge_registry": challenge_registry, "now_unix_seconds": now_unix_seconds}
    if nickname_period is not None:  # left out: the library's own default period
      options["nickname_period"] = nickname_period
    verdict = self._call("verify_the_use_of_a_threshold_approval", options=options)
    return UseOfAnApprovalVerdictOfOneLanguage(verdict["is_accepted"], verdict["reason_code"], verdict["agent_nickname_wire_text"])
