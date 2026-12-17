"""R11 Secret Ballot (draft Section 5.11): each eligible voting right casts one encrypted ballot; the box learns that a ballot is valid and from a right that has not voted, never which choice it holds; the
tally is decrypted only by a threshold of authorities and only as a SUM, and anyone can check the whole count from the public board.

HOW IT WORKS (every group operation is on the prime-order subgroup of Baby Jubjub, see core/exponential_elgamal_with_zero_knowledge_proofs_on_baby_jubjub.py)
  KEY. A dealer makes the tally key x, publishes H = x G, shares x among n authorities with Shamir's scheme (the code of R5) and publishes each authority's public share key X_i = x_i G.
  BALLOT. For k choices a ballot is k exponential-ElGamal ciphertexts: a 1 in the component of the chosen choice, a 0 in every other. It carries, for every component, a zero-knowledge proof that it
  holds a 0 or a 1, and one proof that the components add up to exactly 1: so it is a vote for exactly one existing choice, and nothing more is learnt. All proofs are bound to the election and to the fresh
  challenge of the box for THIS casting, so a ballot copied to another election or another casting fails.
  CASTING. The voter asks the box for a fresh challenge, makes the ballot, and shows an R3 presentation (a real zero-knowledge proof, repository recipe R3) for the voting-rights list: its campaign is
  `ballot-<election identifier>`, so a voting right has ONE nickname in this election; the challenge of the presentation covers a digest of the whole ballot. The box checks, cheapest first: the challenge is
  one it issued and not yet used (spent now), the ballot and its proofs, then the presentation (which records the nickname: a second ballot of the same right is refused `participation_already_recorded`).
  A ballot refused before the presentation is checked never uses up the voting right.
  TALLY. Anyone adds the ballots component by component (the homomorphism). Each authority publishes, for every choice, its partial decryption x_i * (sum of the C1) with a Chaum-Pedersen proof that it used
  its own key share; any t partial decryptions combine (Lagrange at zero) into the plaintext sums m_j G, and the small numbers m_j are found by search. Nothing but the sums is ever decrypted.
  AUDIT. `audit_the_published_result` recomputes everything from the public bulletin board: every ballot's proofs and (with the trusted roots) every presentation, the sum, every decryption proof and the counts.

WHAT THIS COMPOSITION DOES NOT DO (draft Section 5.11 and Table 3; each limit is shown by a test of gate C7.3)
  - It is not receipt-free: a voter who keeps the randomness of the ciphertexts can prove to a buyer or a coercer how they voted, and a coercer who watches the casting sees everything.
  - It does not know PEOPLE: the voting-rights list holds hardware units (R3); a person with two admitted units votes twice, and nothing here can tell.
  - The tally key is made by a DEALER who sees it (no distributed key generation), and one party who knows the whole key and sees the board can read every ballot.
  - It does not stop a box from silently dropping a ballot: there is no signed receipt, and an audit of a board that lacks a ballot passes (the voter can see the omission, not prove it).
  - Who voted is public (the nickname of each ballot), and in a small or unanimous election the totals themselves reveal votes.
  - One choice among k only (no ranking, no write-ins); not constant-time; no formal proof of ballot privacy is claimed, and no indistinguishability test is run.

A reason code names the FIRST check that failed.
"""
from __future__ import annotations

import copy
import hashlib
import re
import struct
import threading
import unicodedata
from typing import Any, Dict, List, Mapping, NamedTuple, Optional, Sequence, Set, Tuple

from airs_zero_knowledge_privacy_recipes.core import exponential_elgamal_with_zero_knowledge_proofs_on_baby_jubjub as elgamal
from airs_zero_knowledge_privacy_recipes.core.challenges_that_cover_the_message_of_a_composition import derive_a_challenge_wire_text_that_covers_the_message_of_a_composition
from airs_zero_knowledge_privacy_recipes.core.protocol_conventions_and_encodings import (
  DEFAULT_MAXIMUM_ROOT_AGE_IN_SECONDS, DEFAULT_MINIMUM_LIST_SIZE, decode_challenge_from_wire_text, generate_fresh_challenge_wire_text)
from airs_zero_knowledge_privacy_recipes.core.single_use_challenge_registry import SingleUseChallengeRegistryHeldInProcessMemory
from airs_zero_knowledge_privacy_recipes.disclosure.shamir_shares_of_the_disclosure_agent_secret_with_partial_box_openings import (
  ShamirShareOfTheDisclosureAgentSecret, compute_lagrange_coefficients_at_zero_modulo_the_order, split_the_secret_into_shamir_shares_for_a_threshold_of_parties)
from airs_zero_knowledge_privacy_recipes.recipe_modules_locator import load_recipe_module

ONE_PARTICIPATION_RECIPE = load_recipe_module("r3-one-participation-per-hardware-unit", "one_participation_per_hardware_unit")

COMPOSITION_NAME_FOR_SECRET_BALLOTS = "secret-ballot"
CAMPAIGN_PREFIX_OF_A_BALLOT = "ballot-"
BALLOT_PROOF_CONTEXT_LABEL_TEXT = "airs-zkpr-v1/ballot-proof-context"
BALLOT_DIGEST_LABEL_TEXT = "airs-zkpr-v1/ballot"
ENCRYPTED_TALLY_DIGEST_LABEL_TEXT = "airs-zkpr-v1/ballot-encrypted-tally"
DECRYPTION_PROOF_CONTEXT_LABEL_TEXT = "airs-zkpr-v1/ballot-decryption-proof-context"
MINIMUM_NUMBER_OF_CHOICES = 2
MAXIMUM_NUMBER_OF_CHOICES = 32
MAXIMUM_NUMBER_OF_AUTHORITIES = 32
MAXIMUM_CHARACTERS_OF_A_CHOICE_NAME = 80
ELECTION_IDENTIFIER_PATTERN = re.compile(r"[a-z0-9][a-z0-9-]{0,39}\Z")
_LOWERCASE_HEXADECIMAL_POINT_PATTERN = re.compile(r"[0-9a-f]{128}\Z")
_LOWERCASE_HEXADECIMAL_SCALAR_PATTERN = re.compile(r"[0-9a-f]{64}\Z")
_CANONICAL_AUTHORITY_INDEX_PATTERN = re.compile(r"[1-9][0-9]{0,2}\Z")


class SecretBallotRefused(Exception):
  """An input is malformed or an operation was refused. `reason_code` is a short stable word; messages never contain a key, a share or a randomness."""

  def __init__(self, reason_code: str, safe_message: str) -> None:
    super().__init__(f"{reason_code}: {safe_message}")
    self.reason_code = reason_code
    self.safe_message = safe_message


def _refuse(reason_code: str, safe_message: str) -> SecretBallotRefused:
  return SecretBallotRefused(reason_code, safe_message)


# ------------------------------------------------------------------------------------------------------------------------------------------ wire forms

def _convert_a_point_to_wire_text(point: Tuple[int, int]) -> str:
  return elgamal.encode_a_point_as_64_octets(point).hex()


def _convert_a_scalar_to_wire_text(scalar: int) -> str:
  return elgamal.encode_a_scalar_as_32_octets(scalar).hex()


def _decode_a_point_from_wire_text_or_refuse(wire_text: Any, reason_code: str, may_be_the_neutral_element: bool = False) -> Tuple[int, int]:
  if not isinstance(wire_text, str) or _LOWERCASE_HEXADECIMAL_POINT_PATTERN.match(wire_text) is None:
    raise _refuse(reason_code, "a point is 128 lowercase hexadecimal digits")
  try:
    return elgamal.decode_64_octets_as_a_group_point_or_refuse(bytes.fromhex(wire_text), may_be_the_neutral_element)
  except elgamal.ElGamalRefused as problem:
    raise _refuse(reason_code, "a point is not a point of the prime-order group") from problem


def _decode_a_scalar_from_wire_text_or_refuse(wire_text: Any, reason_code: str) -> int:
  if not isinstance(wire_text, str) or _LOWERCASE_HEXADECIMAL_SCALAR_PATTERN.match(wire_text) is None:
    raise _refuse(reason_code, "a scalar is 64 lowercase hexadecimal digits")
  try:
    return elgamal.decode_32_octets_as_a_canonical_scalar_or_refuse(bytes.fromhex(wire_text))
  except elgamal.ElGamalRefused as problem:
    raise _refuse(reason_code, "a scalar is not below the group order") from problem


def _require_a_mapping_with_exactly_these_keys(value: Any, expected_keys: Set[str], reason_code: str, description: str) -> Mapping[str, Any]:
  if not isinstance(value, Mapping) or set(value.keys()) != expected_keys or not all(isinstance(key, str) for key in value.keys()):
    raise _refuse(reason_code, f"{description} is an object with exactly the fields {sorted(expected_keys)}")
  return value


# ------------------------------------------------------------------------------------------------------------------------------------------ the public parameters of an election

class _ElectionParametersParsed(NamedTuple):
  election_identifier: str
  choice_names: Tuple[str, ...]
  tally_public_key: Tuple[int, int]
  threshold: int
  authority_public_share_keys_by_index: Dict[int, Tuple[int, int]]


def _parse_the_election_parameters_or_refuse(election_parameters: Any) -> _ElectionParametersParsed:
  reason_code = "election_parameters_malformed"
  _require_a_mapping_with_exactly_these_keys(election_parameters, {"election_identifier", "choice_names", "tally_public_key", "threshold", "authority_public_share_keys"}, reason_code, "the election parameters")
  election_identifier = election_parameters["election_identifier"]
  if not isinstance(election_identifier, str) or ELECTION_IDENTIFIER_PATTERN.match(election_identifier) is None:
    raise _refuse(reason_code, "an election identifier is 1 to 40 lowercase letters, digits and hyphens, not starting with a hyphen")
  choice_names = election_parameters["choice_names"]
  if not isinstance(choice_names, list) or not (MINIMUM_NUMBER_OF_CHOICES <= len(choice_names) <= MAXIMUM_NUMBER_OF_CHOICES):
    raise _refuse(reason_code, f"an election has {MINIMUM_NUMBER_OF_CHOICES} to {MAXIMUM_NUMBER_OF_CHOICES} choices")
  for choice_name in choice_names:
    if not isinstance(choice_name, str) or not (1 <= len(choice_name) <= MAXIMUM_CHARACTERS_OF_A_CHOICE_NAME) or any(unicodedata.category(character) == "Cc" for character in choice_name):
      raise _refuse(reason_code, "a choice name is 1 to 80 characters without control characters")
    try:
      choice_name.encode("utf-8")
    except UnicodeEncodeError as problem:
      raise _refuse(reason_code, "a choice name is well-formed Unicode") from problem
  if len(set(choice_names)) != len(choice_names):
    raise _refuse(reason_code, "the choice names are all different")
  tally_public_key = _decode_a_point_from_wire_text_or_refuse(election_parameters["tally_public_key"], reason_code)
  authority_public_share_keys = election_parameters["authority_public_share_keys"]
  if not isinstance(authority_public_share_keys, Mapping) or not (1 <= len(authority_public_share_keys) <= MAXIMUM_NUMBER_OF_AUTHORITIES):
    raise _refuse(reason_code, f"1 to {MAXIMUM_NUMBER_OF_AUTHORITIES} authorities hold the tally key")
  keys_by_index: Dict[int, Tuple[int, int]] = {}
  for index_text, key_text in authority_public_share_keys.items():
    if not isinstance(index_text, str) or _CANONICAL_AUTHORITY_INDEX_PATTERN.match(index_text) is None:
      raise _refuse(reason_code, "an authority index is a canonical decimal number from 1")
    keys_by_index[int(index_text)] = _decode_a_point_from_wire_text_or_refuse(key_text, reason_code)
  if sorted(keys_by_index.keys()) != list(range(1, len(keys_by_index) + 1)):
    raise _refuse(reason_code, "the authority indexes are exactly 1 to n")
  threshold = election_parameters["threshold"]
  if not (type(threshold) is int and 1 <= threshold <= len(keys_by_index)):
    raise _refuse(reason_code, "the threshold is a whole number from 1 to the number of authorities")
  return _ElectionParametersParsed(election_identifier, tuple(choice_names), tally_public_key, threshold, keys_by_index)


def check_the_election_parameters(election_parameters: Any) -> Optional[str]:
  """None when the parameters are well formed AND the tally public key is what the lowest t public share keys give back (Lagrange at zero); else a reason code. A dealer that publishes keys that do not
  belong together is found here, before any ballot is cast. (That every other subset of t authorities gives the same key is the trust that is placed in the dealer.)"""
  try:
    parsed = _parse_the_election_parameters_or_refuse(election_parameters)
  except SecretBallotRefused as refusal:
    return refusal.reason_code
  indexes = sorted(parsed.authority_public_share_keys_by_index.keys())[:parsed.threshold]
  coefficients = compute_lagrange_coefficients_at_zero_modulo_the_order(indexes)
  rebuilt_key = elgamal.NEUTRAL_POINT
  for index, coefficient in zip(indexes, coefficients):
    rebuilt_key = elgamal.add_two_baby_jubjub_points(rebuilt_key, elgamal.multiply_a_point_by_a_scalar_modulo_the_group_order(parsed.authority_public_share_keys_by_index[index], coefficient))
  return None if rebuilt_key == parsed.tally_public_key else "election_parameters_inconsistent"


class TallyKeyDealing:
  """The result of the key ceremony. `election_parameters` is public. `key_shares_of_the_authorities` are SECRET, one for each authority. `secret_tally_key_scalar_that_the_dealer_saw` is the whole key:
  it exists here because this ceremony is a DEALER's (the limit is shown by a test); a deployment that cannot trust a dealer needs distributed key generation, which this library does not have."""

  def __init__(self, election_parameters: Dict[str, Any], key_shares_of_the_authorities: List[ShamirShareOfTheDisclosureAgentSecret], secret_tally_key_scalar_that_the_dealer_saw: int) -> None:
    self.election_parameters = election_parameters
    self.key_shares_of_the_authorities = key_shares_of_the_authorities
    self.secret_tally_key_scalar_that_the_dealer_saw = secret_tally_key_scalar_that_the_dealer_saw

  def __repr__(self) -> str:  # never shows a key or a share
    return f"TallyKeyDealing(election_identifier={self.election_parameters['election_identifier']!r}, shares=<secret>, tally_key=<secret>)"


def deal_the_tally_key_to_the_authorities(*, election_identifier: str, choice_names: Sequence[str], threshold: int, number_of_authorities: int) -> TallyKeyDealing:
  """The key ceremony of a DEALER: a random tally key x, shared among `number_of_authorities` with a threshold of `threshold` (authority indexes 1 to n). The parameters it returns are checked here."""
  secret_tally_key_scalar = elgamal.pick_a_uniformly_random_scalar_from_one_to_the_order_minus_one()
  if not (type(threshold) is int and type(number_of_authorities) is int and 1 <= threshold <= number_of_authorities <= MAXIMUM_NUMBER_OF_AUTHORITIES):
    raise _refuse("election_parameters_malformed", f"1 <= threshold <= number of authorities <= {MAXIMUM_NUMBER_OF_AUTHORITIES}")
  shares = split_the_secret_into_shamir_shares_for_a_threshold_of_parties(secret_tally_key_scalar, threshold, number_of_authorities)
  election_parameters = {
    "election_identifier": election_identifier, "choice_names": list(choice_names), "tally_public_key": _convert_a_point_to_wire_text(elgamal.derive_the_public_key_of_a_tally_secret_key(secret_tally_key_scalar)),
    "threshold": threshold,
    "authority_public_share_keys": {str(share.index): _convert_a_point_to_wire_text(elgamal.derive_the_public_key_of_a_tally_secret_key(share.share_scalar)) for share in shares}}
  problem = check_the_election_parameters(election_parameters)
  if problem is not None:
    raise _refuse(problem, "the parameters that were dealt are not usable")
  return TallyKeyDealing(election_parameters, list(shares), secret_tally_key_scalar)


# ------------------------------------------------------------------------------------------------------------------------------------------ a ballot

class _BallotParsed(NamedTuple):
  ciphertexts: Tuple[elgamal.ElGamalCiphertext, ...]
  zero_or_one_proofs: Tuple[elgamal.ZeroOrOneProof, ...]
  sum_proof: elgamal.EqualityOfDiscreteLogarithmsProof


def _parse_a_ballot_or_refuse(parsed_parameters: _ElectionParametersParsed, ballot: Any) -> _BallotParsed:
  reason_code = "ballot_malformed"
  _require_a_mapping_with_exactly_these_keys(ballot, {"election_identifier", "ciphertexts", "zero_or_one_proofs", "sum_proof"}, reason_code, "a ballot")
  if ballot["election_identifier"] != parsed_parameters.election_identifier:
    raise _refuse("ballot_for_another_election", "the ballot names another election")
  number_of_choices = len(parsed_parameters.choice_names)
  if not (isinstance(ballot["ciphertexts"], list) and len(ballot["ciphertexts"]) == number_of_choices and isinstance(ballot["zero_or_one_proofs"], list) and len(ballot["zero_or_one_proofs"]) == number_of_choices):
    raise _refuse(reason_code, "a ballot has one ciphertext and one proof for every choice")
  ciphertexts = []
  for wire_ciphertext in ballot["ciphertexts"]:
    _require_a_mapping_with_exactly_these_keys(wire_ciphertext, {"c1", "c2"}, reason_code, "a ciphertext")
    ciphertexts.append(elgamal.ElGamalCiphertext(_decode_a_point_from_wire_text_or_refuse(wire_ciphertext["c1"], reason_code), _decode_a_point_from_wire_text_or_refuse(wire_ciphertext["c2"], reason_code)))
  proofs = []
  for wire_proof in ballot["zero_or_one_proofs"]:
    _require_a_mapping_with_exactly_these_keys(
      wire_proof, {"challenge_of_the_branch_for_zero", "challenge_of_the_branch_for_one", "response_of_the_branch_for_zero", "response_of_the_branch_for_one"}, reason_code, "a zero-or-one proof")
    proofs.append(elgamal.ZeroOrOneProof(
      _decode_a_scalar_from_wire_text_or_refuse(wire_proof["challenge_of_the_branch_for_zero"], reason_code), _decode_a_scalar_from_wire_text_or_refuse(wire_proof["challenge_of_the_branch_for_one"], reason_code),
      _decode_a_scalar_from_wire_text_or_refuse(wire_proof["response_of_the_branch_for_zero"], reason_code), _decode_a_scalar_from_wire_text_or_refuse(wire_proof["response_of_the_branch_for_one"], reason_code)))
  wire_sum_proof = _require_a_mapping_with_exactly_these_keys(ballot["sum_proof"], {"challenge", "response"}, reason_code, "the sum proof")
  sum_proof = elgamal.EqualityOfDiscreteLogarithmsProof(
    _decode_a_scalar_from_wire_text_or_refuse(wire_sum_proof["challenge"], reason_code), _decode_a_scalar_from_wire_text_or_refuse(wire_sum_proof["response"], reason_code))
  return _BallotParsed(tuple(ciphertexts), tuple(proofs), sum_proof)


def _compute_the_octets_of_a_parsed_ballot(election_identifier: str, parsed_ballot: _BallotParsed) -> bytes:
  octets = struct.pack(">B", len(election_identifier)) + election_identifier.encode("ascii") + struct.pack(">B", len(parsed_ballot.ciphertexts))
  for ciphertext, proof in zip(parsed_ballot.ciphertexts, parsed_ballot.zero_or_one_proofs):
    octets += elgamal.encode_a_point_as_64_octets(ciphertext.c1) + elgamal.encode_a_point_as_64_octets(ciphertext.c2)
    octets += b"".join(elgamal.encode_a_scalar_as_32_octets(value) for value in proof)
  return octets + elgamal.encode_a_scalar_as_32_octets(parsed_ballot.sum_proof.challenge) + elgamal.encode_a_scalar_as_32_octets(parsed_ballot.sum_proof.response)


def compute_the_digest_octets_of_a_ballot(election_parameters: Any, ballot: Any) -> bytes:
  """SHA-256 of label || 0x00 || the canonical octets of the ballot: election identifier (length and ASCII), the number of choices, then for every choice c1, c2 (64 octets each) and the four scalars of its
  proof (32 each), then the two scalars of the sum proof. A ballot that is not well formed has no digest (SecretBallotRefused)."""
  parsed_parameters = _parse_the_election_parameters_or_refuse(election_parameters)
  parsed_ballot = _parse_a_ballot_or_refuse(parsed_parameters, ballot)
  return hashlib.sha256(BALLOT_DIGEST_LABEL_TEXT.encode("ascii") + b"\x00" + _compute_the_octets_of_a_parsed_ballot(parsed_parameters.election_identifier, parsed_ballot)).digest()


def make_the_challenge_that_covers_a_ballot(election_parameters: Any, fresh_challenge_wire_text_of_the_ballot_box: str, ballot: Any) -> str:
  """The challenge of the R3 presentation of a voter: it covers the whole ballot (through its digest), so the presentation cannot be moved to another ballot."""
  return derive_a_challenge_wire_text_that_covers_the_message_of_a_composition(
    COMPOSITION_NAME_FOR_SECRET_BALLOTS, fresh_challenge_wire_text_of_the_ballot_box, b"ballot\x00" + compute_the_digest_octets_of_a_ballot(election_parameters, ballot))


def make_the_campaign_identifier_of_an_election(election_identifier: str) -> str:
  return CAMPAIGN_PREFIX_OF_A_BALLOT + election_identifier


def _compute_the_proof_context_octets_of_a_ballot(election_identifier: str, fresh_challenge_wire_text: str) -> bytes:
  """Binds every proof of a ballot to the election and to the casting: SHA-256 of label || 0x00 || identifier length (1) || identifier || the fresh challenge (32 octets, big-endian)."""
  try:
    fresh_challenge_octets = decode_challenge_from_wire_text(fresh_challenge_wire_text).to_bytes(32, "big")
  except (ValueError, TypeError) as problem:
    raise _refuse("fresh_challenge_malformed", "a challenge is 0x followed by 64 lowercase hexadecimal digits, not zero") from problem
  return hashlib.sha256(BALLOT_PROOF_CONTEXT_LABEL_TEXT.encode("ascii") + b"\x00" + struct.pack(">B", len(election_identifier)) + election_identifier.encode("ascii") + fresh_challenge_octets).digest()


def _sum_the_components_of_a_ballot_for_the_sum_proof(ciphertexts: Sequence[elgamal.ElGamalCiphertext]) -> Tuple[Tuple[int, int], Tuple[int, int]]:
  """(sum of the C1, sum of the C2 minus G): if the components add up to the number 1, these two are r G and r H for r = the sum of the randomness (same exponent for bases G and H)."""
  total = elgamal.sum_the_ciphertexts(ciphertexts)
  return total.c1, elgamal.subtract_one_point_from_another(total.c2, elgamal.GENERATOR_POINT_G)


def create_a_ballot(*, election_parameters: Any, choice_index: int, fresh_challenge_wire_text_of_the_ballot_box: str, randomness_scalars_of_the_ciphertexts: Optional[Sequence[int]] = None) -> Dict[str, Any]:
  """Voter side. The ballot for choice number `choice_index` (from 0), with its proofs bound to this election and this fresh challenge. `randomness_scalars_of_the_ciphertexts` (one scalar from 1 to l - 1
  for every choice) is for tests and for the demonstration of a receipt; a voter normally leaves it out and the randomness is made here and forgotten."""
  parsed_parameters = _parse_the_election_parameters_or_refuse(election_parameters)
  number_of_choices = len(parsed_parameters.choice_names)
  if not (type(choice_index) is int and 0 <= choice_index < number_of_choices):
    raise _refuse("choice_unknown", "the choice is a whole number from 0 to the number of choices minus 1")
  context_octets = _compute_the_proof_context_octets_of_a_ballot(parsed_parameters.election_identifier, fresh_challenge_wire_text_of_the_ballot_box)
  if randomness_scalars_of_the_ciphertexts is None:
    randomness_scalars = [elgamal.pick_a_uniformly_random_scalar_from_one_to_the_order_minus_one() for _ in range(number_of_choices)]
  else:
    randomness_scalars = list(randomness_scalars_of_the_ciphertexts)
    if len(randomness_scalars) != number_of_choices or not all(type(value) is int and 1 <= value < elgamal.GROUP_ORDER_L for value in randomness_scalars):
      raise _refuse("randomness_malformed", "one randomness scalar from 1 to l - 1 for every choice")
  ciphertexts = []
  wire_proofs = []
  for component_number in range(number_of_choices):
    message_bit = 1 if component_number == choice_index else 0
    ciphertext = elgamal.encrypt_a_small_message_with_given_randomness(parsed_parameters.tally_public_key, message_bit, randomness_scalars[component_number])
    proof = elgamal.prove_that_a_ciphertext_encrypts_zero_or_one(
      tally_public_key=parsed_parameters.tally_public_key, ciphertext=ciphertext, message_bit=message_bit, randomness_scalar=randomness_scalars[component_number], context_octets=context_octets)
    ciphertexts.append(ciphertext)
    wire_proofs.append({
      "challenge_of_the_branch_for_zero": _convert_a_scalar_to_wire_text(proof.challenge_of_the_branch_for_zero), "challenge_of_the_branch_for_one": _convert_a_scalar_to_wire_text(proof.challenge_of_the_branch_for_one),
      "response_of_the_branch_for_zero": _convert_a_scalar_to_wire_text(proof.response_of_the_branch_for_zero), "response_of_the_branch_for_one": _convert_a_scalar_to_wire_text(proof.response_of_the_branch_for_one)})
  summed_c1, summed_c2_minus_g = _sum_the_components_of_a_ballot_for_the_sum_proof(ciphertexts)
  sum_proof = elgamal.prove_equality_of_discrete_logarithms(
    first_base=elgamal.GENERATOR_POINT_G, second_base=parsed_parameters.tally_public_key, first_image=summed_c1, second_image=summed_c2_minus_g,
    witness_scalar=sum(randomness_scalars) % elgamal.GROUP_ORDER_L, context_octets=context_octets)
  return {
    "election_identifier": parsed_parameters.election_identifier,
    "ciphertexts": [{"c1": _convert_a_point_to_wire_text(ciphertext.c1), "c2": _convert_a_point_to_wire_text(ciphertext.c2)} for ciphertext in ciphertexts],
    "zero_or_one_proofs": wire_proofs,
    "sum_proof": {"challenge": _convert_a_scalar_to_wire_text(sum_proof.challenge), "response": _convert_a_scalar_to_wire_text(sum_proof.response)}}


def check_the_proofs_of_a_ballot(*, election_parameters: Any, ballot: Any, fresh_challenge_wire_text: str) -> Optional[str]:
  """None when the ballot is well formed and every proof holds for this election and this fresh challenge; else a reason code: `ballot_for_another_election`, `ballot_malformed`, `fresh_challenge_malformed`
  or `ballot_proof_invalid`. Needs no secret: the box and every auditor run it."""
  try:
    parsed_parameters = _parse_the_election_parameters_or_refuse(election_parameters)
    parsed_ballot = _parse_a_ballot_or_refuse(parsed_parameters, ballot)
    context_octets = _compute_the_proof_context_octets_of_a_ballot(parsed_parameters.election_identifier, fresh_challenge_wire_text)
  except SecretBallotRefused as refusal:
    return refusal.reason_code
  for ciphertext, proof in zip(parsed_ballot.ciphertexts, parsed_ballot.zero_or_one_proofs):
    if not elgamal.verify_that_a_ciphertext_encrypts_zero_or_one(tally_public_key=parsed_parameters.tally_public_key, ciphertext=ciphertext, proof=proof, context_octets=context_octets):
      return "ballot_proof_invalid"
  summed_c1, summed_c2_minus_g = _sum_the_components_of_a_ballot_for_the_sum_proof(parsed_ballot.ciphertexts)
  if not elgamal.verify_equality_of_discrete_logarithms(
      first_base=elgamal.GENERATOR_POINT_G, second_base=parsed_parameters.tally_public_key, first_image=summed_c1, second_image=summed_c2_minus_g, proof=parsed_ballot.sum_proof, context_octets=context_octets):
    return "ballot_proof_invalid"
  return None


def create_the_presentation_that_casts_a_ballot(
    *, secret_scalar: int, published_list_text: str, signed_root_record: Dict[str, Any], trusted_publisher_public_keys_hexadecimal: Sequence[str], verifier_origin: str, election_parameters: Any,
    ballot: Any, fresh_challenge_wire_text_of_the_ballot_box: str, minimum_list_size: int = DEFAULT_MINIMUM_LIST_SIZE, now_unix_seconds: Optional[int] = None,
    groth16_proof_generation_engine: Any = None) -> Dict[str, Any]:
  """Voter side: a real R3 presentation for the voting-rights list, with the campaign of this election, answering the challenge that covers this ballot."""
  parsed_parameters = _parse_the_election_parameters_or_refuse(election_parameters)
  return ONE_PARTICIPATION_RECIPE.create_one_participation_presentation(
    secret_scalar=secret_scalar, published_list_text=published_list_text, signed_root_record=signed_root_record, trusted_publisher_public_keys_hexadecimal=trusted_publisher_public_keys_hexadecimal,
    relying_party_origin=verifier_origin, campaign_identifier=make_the_campaign_identifier_of_an_election(parsed_parameters.election_identifier),
    challenge=make_the_challenge_that_covers_a_ballot(election_parameters, fresh_challenge_wire_text_of_the_ballot_box, ballot), minimum_list_size=minimum_list_size, now_unix_seconds=now_unix_seconds,
    groth16_proof_generation_engine=groth16_proof_generation_engine)


# ------------------------------------------------------------------------------------------------------------------------------------------ the ballot box

class BallotVerdict(NamedTuple):
  """is_accepted: the ballot was accepted and is on the board. reason_code: None, else the first failed check (a reason of this module or of the R3 verifier). number_of_ballots_accepted: after this call."""
  is_accepted: bool
  reason_code: Optional[str]
  number_of_ballots_accepted: int


class BallotBox:
  """Collects the ballots of ONE election. Thread-safe. The parameters must be consistent (`check_the_election_parameters`)."""

  def __init__(self, *, election_parameters: Any, verifier_origin: str, trusted_signed_list_roots: Any, minimum_list_size: int = DEFAULT_MINIMUM_LIST_SIZE,
               maximum_root_age_in_seconds: int = DEFAULT_MAXIMUM_ROOT_AGE_IN_SECONDS) -> None:
    problem = check_the_election_parameters(election_parameters)
    if problem is not None:
      raise _refuse(problem, "the election parameters are not usable")
    self._election_parameters = copy.deepcopy(election_parameters)
    self._election_identifier = election_parameters["election_identifier"]
    self.verifier_origin = verifier_origin
    self._trusted_signed_list_roots = trusted_signed_list_roots
    self._minimum_list_size = minimum_list_size
    self._maximum_root_age_in_seconds = maximum_root_age_in_seconds
    self._participation_registry = ONE_PARTICIPATION_RECIPE.ParticipationRegistryHeldInProcessMemory()
    self._outstanding_fresh_challenges: Set[str] = set()
    self._bulletin_entries: List[Dict[str, Any]] = []
    self._voting_is_closed = False
    self._lock = threading.Lock()

  def __repr__(self) -> str:
    return f"BallotBox(election={self._election_identifier!r}, ballots_accepted={len(self._bulletin_entries)}, voting_is_closed={self._voting_is_closed})"

  def issue_a_fresh_challenge_for_one_voter(self) -> str:
    """One fresh challenge for each voter and attempt (it is remembered and works once)."""
    fresh_challenge = generate_fresh_challenge_wire_text()
    with self._lock:
      self._outstanding_fresh_challenges.add(fresh_challenge)
    return fresh_challenge

  def close_the_voting(self) -> None:
    with self._lock:
      self._voting_is_closed = True

  def get_the_bulletin_board(self) -> List[Dict[str, Any]]:
    """The public board: for every accepted ballot, in order, {nickname, fresh_challenge_wire_text, ballot, presentation}. Copies: changing them does not change the box."""
    with self._lock:
      return copy.deepcopy(self._bulletin_entries)

  def accept_a_ballot(self, *, ballot: Any, presentation: Any, fresh_challenge_wire_text: str, challenge_registry: Any = None, now_unix_seconds: Optional[int] = None,
                      groth16_verification_engine: Any = None) -> BallotVerdict:
    """Order of the checks: voting is open; the fresh challenge was issued by this box and is unused (it is spent now); the ballot is well formed and every proof holds; then the R3 presentation for the
    voting-rights list (the challenge covers THIS ballot; the right's nickname is recorded and works once)."""
    with self._lock:
      if self._voting_is_closed:
        return BallotVerdict(False, "voting_is_closed", len(self._bulletin_entries))
      challenge_was_issued = fresh_challenge_wire_text in self._outstanding_fresh_challenges
      self._outstanding_fresh_challenges.discard(fresh_challenge_wire_text)
    if not challenge_was_issued:
      return BallotVerdict(False, "fresh_challenge_unknown", self._count_the_accepted_ballots())
    problem = check_the_proofs_of_a_ballot(election_parameters=self._election_parameters, ballot=ballot, fresh_challenge_wire_text=fresh_challenge_wire_text)
    if problem is not None:
      return BallotVerdict(False, problem, self._count_the_accepted_ballots())
    result = ONE_PARTICIPATION_RECIPE.verify_one_participation_presentation(
      presentation=presentation, relying_party_origin=self.verifier_origin, campaign_identifier=make_the_campaign_identifier_of_an_election(self._election_identifier),
      expected_challenge=make_the_challenge_that_covers_a_ballot(self._election_parameters, fresh_challenge_wire_text, ballot), trusted_signed_list_roots=self._trusted_signed_list_roots,
      maximum_root_age_in_seconds=self._maximum_root_age_in_seconds, minimum_list_size=self._minimum_list_size, challenge_registry=challenge_registry,
      participation_registry=self._participation_registry, now_unix_seconds=now_unix_seconds, groth16_verification_engine=groth16_verification_engine)
    if not result.is_valid:
      return BallotVerdict(False, result.reason_for_rejection, self._count_the_accepted_ballots())
    with self._lock:
      self._bulletin_entries.append({"nickname": result.nickname, "fresh_challenge_wire_text": fresh_challenge_wire_text, "ballot": copy.deepcopy(ballot), "presentation": copy.deepcopy(presentation)})
      return BallotVerdict(True, None, len(self._bulletin_entries))

  def _count_the_accepted_ballots(self) -> int:
    with self._lock:
      return len(self._bulletin_entries)


# ------------------------------------------------------------------------------------------------------------------------------------------ the tally

def _parse_the_encrypted_tally_or_refuse(parsed_parameters: _ElectionParametersParsed, encrypted_tally: Any) -> Tuple[elgamal.ElGamalCiphertext, ...]:
  reason_code = "encrypted_tally_malformed"
  if not isinstance(encrypted_tally, list) or len(encrypted_tally) != len(parsed_parameters.choice_names):
    raise _refuse(reason_code, "the encrypted tally has one ciphertext for every choice")
  components = []
  for wire_component in encrypted_tally:
    _require_a_mapping_with_exactly_these_keys(wire_component, {"c1", "c2"}, reason_code, "a tally ciphertext")
    components.append(elgamal.ElGamalCiphertext(_decode_a_point_from_wire_text_or_refuse(wire_component["c1"], reason_code, True), _decode_a_point_from_wire_text_or_refuse(wire_component["c2"], reason_code, True)))
  return tuple(components)


def _compute_the_digest_octets_of_an_encrypted_tally(components: Sequence[elgamal.ElGamalCiphertext]) -> bytes:
  octets = struct.pack(">B", len(components))
  for component in components:
    octets += elgamal.encode_a_point_as_64_octets(component.c1) + elgamal.encode_a_point_as_64_octets(component.c2)
  return hashlib.sha256(ENCRYPTED_TALLY_DIGEST_LABEL_TEXT.encode("ascii") + b"\x00" + octets).digest()


def compute_the_encrypted_tally(*, election_parameters: Any, ballots: Sequence[Any]) -> List[Dict[str, str]]:
  """The component-by-component sum of the ballots (the homomorphism); every ballot must be well formed. For no ballots every component is the neutral element."""
  parsed_parameters = _parse_the_election_parameters_or_refuse(election_parameters)
  totals = [elgamal.ElGamalCiphertext(elgamal.NEUTRAL_POINT, elgamal.NEUTRAL_POINT) for _ in parsed_parameters.choice_names]
  for ballot in ballots:
    parsed_ballot = _parse_a_ballot_or_refuse(parsed_parameters, ballot)
    totals = [elgamal.add_two_ciphertexts(total, ciphertext) for total, ciphertext in zip(totals, parsed_ballot.ciphertexts)]
  return [{"c1": _convert_a_point_to_wire_text(total.c1), "c2": _convert_a_point_to_wire_text(total.c2)} for total in totals]


def _compute_the_decryption_proof_context_octets(election_identifier: str, authority_index: int, digest_octets_of_the_encrypted_tally: bytes) -> bytes:
  return hashlib.sha256(DECRYPTION_PROOF_CONTEXT_LABEL_TEXT.encode("ascii") + b"\x00" + struct.pack(">B", len(election_identifier)) + election_identifier.encode("ascii") +
                        struct.pack(">I", authority_index) + digest_octets_of_the_encrypted_tally).digest()


def make_the_decryption_share_of_one_authority(*, election_parameters: Any, key_share: ShamirShareOfTheDisclosureAgentSecret, encrypted_tally: Any) -> Dict[str, Any]:
  """One authority: for every choice, the partial decryption x_i * C1 of the tally with a proof (Chaum-Pedersen) that it used the key share whose public key is published. Only valid group points are
  multiplied by the secret share (a point outside the prime-order subgroup would leak a part of the share)."""
  parsed_parameters = _parse_the_election_parameters_or_refuse(election_parameters)
  components = _parse_the_encrypted_tally_or_refuse(parsed_parameters, encrypted_tally)
  if key_share.index not in parsed_parameters.authority_public_share_keys_by_index:
    raise _refuse("authority_unknown", "this key share belongs to no authority of the election")
  public_share_key = parsed_parameters.authority_public_share_keys_by_index[key_share.index]
  if elgamal.multiply_a_point_by_a_scalar_modulo_the_group_order(elgamal.GENERATOR_POINT_G, key_share.share_scalar) != public_share_key:
    raise _refuse("key_share_does_not_match_the_election", "the public key of this key share is not the one published for the authority")
  context_octets = _compute_the_decryption_proof_context_octets(parsed_parameters.election_identifier, key_share.index, _compute_the_digest_octets_of_an_encrypted_tally(components))
  partial_decryptions = []
  for component in components:
    partial_point = elgamal.multiply_a_point_by_a_scalar_modulo_the_group_order(component.c1, key_share.share_scalar)
    proof = elgamal.prove_equality_of_discrete_logarithms(
      first_base=elgamal.GENERATOR_POINT_G, second_base=component.c1, first_image=public_share_key, second_image=partial_point, witness_scalar=key_share.share_scalar, context_octets=context_octets)
    partial_decryptions.append({"point": _convert_a_point_to_wire_text(partial_point), "challenge": _convert_a_scalar_to_wire_text(proof.challenge), "response": _convert_a_scalar_to_wire_text(proof.response)})
  return {"authority_index": key_share.index, "partial_decryptions": partial_decryptions}


def _parse_a_decryption_share_or_refuse(parsed_parameters: _ElectionParametersParsed, decryption_share: Any) -> Tuple[int, List[Tuple[Tuple[int, int], elgamal.EqualityOfDiscreteLogarithmsProof]]]:
  reason_code = "decryption_share_malformed"
  _require_a_mapping_with_exactly_these_keys(decryption_share, {"authority_index", "partial_decryptions"}, reason_code, "a decryption share")
  authority_index = decryption_share["authority_index"]
  if not (type(authority_index) is int and authority_index in parsed_parameters.authority_public_share_keys_by_index):
    raise _refuse("authority_unknown", "the decryption share names no authority of the election")
  partial_decryptions = decryption_share["partial_decryptions"]
  if not isinstance(partial_decryptions, list) or len(partial_decryptions) != len(parsed_parameters.choice_names):
    raise _refuse(reason_code, "a decryption share has one partial decryption for every choice")
  parsed_partials = []
  for wire_partial in partial_decryptions:
    _require_a_mapping_with_exactly_these_keys(wire_partial, {"point", "challenge", "response"}, reason_code, "a partial decryption")
    parsed_partials.append((_decode_a_point_from_wire_text_or_refuse(wire_partial["point"], reason_code, True),
                            elgamal.EqualityOfDiscreteLogarithmsProof(_decode_a_scalar_from_wire_text_or_refuse(wire_partial["challenge"], reason_code), _decode_a_scalar_from_wire_text_or_refuse(wire_partial["response"], reason_code))))
  return authority_index, parsed_partials


def check_a_decryption_share(*, election_parameters: Any, encrypted_tally: Any, decryption_share: Any) -> Optional[str]:
  """None when the share is well formed and every proof holds (it was made with the key share whose public key is published, for this tally); else `decryption_share_malformed`, `authority_unknown`,
  `encrypted_tally_malformed` or `decryption_share_proof_invalid`."""
  try:
    parsed_parameters = _parse_the_election_parameters_or_refuse(election_parameters)
    components = _parse_the_encrypted_tally_or_refuse(parsed_parameters, encrypted_tally)
    authority_index, parsed_partials = _parse_a_decryption_share_or_refuse(parsed_parameters, decryption_share)
  except SecretBallotRefused as refusal:
    return refusal.reason_code
  context_octets = _compute_the_decryption_proof_context_octets(parsed_parameters.election_identifier, authority_index, _compute_the_digest_octets_of_an_encrypted_tally(components))
  public_share_key = parsed_parameters.authority_public_share_keys_by_index[authority_index]
  for component, (partial_point, proof) in zip(components, parsed_partials):
    if not elgamal.verify_equality_of_discrete_logarithms(
        first_base=elgamal.GENERATOR_POINT_G, second_base=component.c1, first_image=public_share_key, second_image=partial_point, proof=proof, context_octets=context_octets):
      return "decryption_share_proof_invalid"
  return None


def combine_the_decryption_shares_into_the_counts(*, election_parameters: Any, encrypted_tally: Any, decryption_shares: Sequence[Any], largest_possible_count: int) -> List[int]:
  """Checks every share (SecretBallotRefused with the reason of the first bad one), needs at least `threshold` shares of different authorities, combines the `threshold` shares with the lowest authority
  indexes (Lagrange at zero) and finds the count of every choice from 0 to `largest_possible_count`. `count_out_of_range` means that a plaintext sum is not a count in that range: the tally is not a sum of valid ballots."""
  parsed_parameters = _parse_the_election_parameters_or_refuse(election_parameters)
  components = _parse_the_encrypted_tally_or_refuse(parsed_parameters, encrypted_tally)
  shares_by_authority_index: Dict[int, List[Tuple[Tuple[int, int], elgamal.EqualityOfDiscreteLogarithmsProof]]] = {}
  for decryption_share in decryption_shares:
    problem = check_a_decryption_share(election_parameters=election_parameters, encrypted_tally=encrypted_tally, decryption_share=decryption_share)
    if problem is not None:
      raise _refuse(problem, "a decryption share is not acceptable")
    authority_index, parsed_partials = _parse_a_decryption_share_or_refuse(parsed_parameters, decryption_share)
    if authority_index in shares_by_authority_index:
      raise _refuse("decryption_share_repeated", "two decryption shares of the same authority")
    shares_by_authority_index[authority_index] = parsed_partials
  if len(shares_by_authority_index) < parsed_parameters.threshold:
    raise _refuse("too_few_decryption_shares", "fewer decryption shares than the threshold")
  chosen_indexes = sorted(shares_by_authority_index.keys())[:parsed_parameters.threshold]
  coefficients = compute_lagrange_coefficients_at_zero_modulo_the_order(chosen_indexes)
  counts = []
  for component_number, component in enumerate(components):
    combined_point = elgamal.NEUTRAL_POINT
    for authority_index, coefficient in zip(chosen_indexes, coefficients):
      combined_point = elgamal.add_two_baby_jubjub_points(combined_point, elgamal.multiply_a_point_by_a_scalar_modulo_the_group_order(shares_by_authority_index[authority_index][component_number][0], coefficient))
    count = elgamal.find_the_small_message_that_a_point_encodes(elgamal.subtract_one_point_from_another(component.c2, combined_point), largest_possible_count)
    if count is None:
      raise _refuse("count_out_of_range", "a plaintext sum is not a whole number in the range of the ballots")
    counts.append(count)
  return counts


def publish_the_result(*, election_parameters: Any, bulletin_entries: Sequence[Mapping[str, Any]], decryption_shares: Sequence[Any]) -> Dict[str, Any]:
  """What the election authority publishes after the voting: the number of ballots, the encrypted tally (the sum of the board's ballots), the decryption shares and the counts they give."""
  ballots = [entry["ballot"] for entry in bulletin_entries]
  encrypted_tally = compute_the_encrypted_tally(election_parameters=election_parameters, ballots=ballots)
  counts = combine_the_decryption_shares_into_the_counts(election_parameters=election_parameters, encrypted_tally=encrypted_tally, decryption_shares=decryption_shares, largest_possible_count=len(ballots))
  return {"election_identifier": election_parameters["election_identifier"], "number_of_ballots": len(ballots), "encrypted_tally": encrypted_tally,
          "decryption_shares": copy.deepcopy(list(decryption_shares)), "counts": counts}


class AuditVerdict(NamedTuple):
  """is_correct: every check held. reason_code: None, else the first failed check. counts: the audited counts (None when not correct)."""
  is_correct: bool
  reason_code: Optional[str]
  counts: Optional[List[int]]


def audit_the_published_result(*, election_parameters: Any, bulletin_entries: Sequence[Any], published_result: Any, trusted_signed_list_roots: Any = None, verifier_origin: Optional[str] = None,
                               now_unix_seconds: Optional[int] = None, minimum_list_size: int = DEFAULT_MINIMUM_LIST_SIZE, maximum_root_age_in_seconds: int = DEFAULT_MAXIMUM_ROOT_AGE_IN_SECONDS,
                               groth16_verification_engine: Any = None) -> AuditVerdict:
  """Anyone's check of an election from public data only. Order: the parameters; the shape of the result; for every board entry (distinct nicknames and fresh challenges, ballot proofs and, when
  `trusted_signed_list_roots` and `verifier_origin` are given, the R3 presentation again, with a registry of its own); the number of ballots; the encrypted tally against the sum of the ballots; every decryption share;
  the counts against the combination of the shares; and that the counts add up to the number of ballots. It cannot see a ballot that the box dropped."""
  problem = check_the_election_parameters(election_parameters)
  if problem is not None:
    return AuditVerdict(False, problem, None)
  parsed_parameters = _parse_the_election_parameters_or_refuse(election_parameters)
  if not isinstance(published_result, Mapping) or set(published_result.keys()) != {"election_identifier", "number_of_ballots", "encrypted_tally", "decryption_shares", "counts"}:
    return AuditVerdict(False, "published_result_malformed", None)
  if published_result["election_identifier"] != parsed_parameters.election_identifier:
    return AuditVerdict(False, "published_result_malformed", None)
  seen_nicknames: Set[str] = set()
  seen_fresh_challenges: Set[str] = set()
  verifying_registry = ONE_PARTICIPATION_RECIPE.ParticipationRegistryHeldInProcessMemory()
  verifying_challenge_registry = SingleUseChallengeRegistryHeldInProcessMemory()  # the audit's own: the process-wide default registry has already seen these challenges when the box accepted the ballots
  ballots = []
  for entry in bulletin_entries:
    if not isinstance(entry, Mapping) or set(entry.keys()) != {"nickname", "fresh_challenge_wire_text", "ballot", "presentation"}:
      return AuditVerdict(False, "bulletin_entry_malformed", None)
    if entry["nickname"] in seen_nicknames:
      return AuditVerdict(False, "two_ballots_with_the_same_nickname", None)
    if entry["fresh_challenge_wire_text"] in seen_fresh_challenges:
      return AuditVerdict(False, "fresh_challenge_used_twice", None)
    seen_nicknames.add(entry["nickname"])
    seen_fresh_challenges.add(entry["fresh_challenge_wire_text"])
    problem = check_the_proofs_of_a_ballot(election_parameters=election_parameters, ballot=entry["ballot"], fresh_challenge_wire_text=entry["fresh_challenge_wire_text"])
    if problem is not None:
      return AuditVerdict(False, problem, None)
    if trusted_signed_list_roots is not None and verifier_origin is not None:
      result = ONE_PARTICIPATION_RECIPE.verify_one_participation_presentation(
        presentation=entry["presentation"], relying_party_origin=verifier_origin, campaign_identifier=make_the_campaign_identifier_of_an_election(parsed_parameters.election_identifier),
        expected_challenge=make_the_challenge_that_covers_a_ballot(election_parameters, entry["fresh_challenge_wire_text"], entry["ballot"]), trusted_signed_list_roots=trusted_signed_list_roots,
        maximum_root_age_in_seconds=maximum_root_age_in_seconds, minimum_list_size=minimum_list_size, challenge_registry=verifying_challenge_registry, participation_registry=verifying_registry,
        now_unix_seconds=now_unix_seconds, groth16_verification_engine=groth16_verification_engine)
      if not result.is_valid:
        return AuditVerdict(False, result.reason_for_rejection, None)
      if result.nickname != entry["nickname"]:
        return AuditVerdict(False, "nickname_of_the_entry_is_not_the_one_proved", None)
    ballots.append(entry["ballot"])
  if published_result["number_of_ballots"] != len(ballots) or type(published_result["number_of_ballots"]) is not int:
    return AuditVerdict(False, "number_of_ballots_wrong", None)
  try:
    recomputed_tally = compute_the_encrypted_tally(election_parameters=election_parameters, ballots=ballots)
  except SecretBallotRefused as refusal:
    return AuditVerdict(False, refusal.reason_code, None)
  if published_result["encrypted_tally"] != recomputed_tally:
    return AuditVerdict(False, "encrypted_tally_does_not_match_the_ballots", None)
  try:
    recomputed_counts = combine_the_decryption_shares_into_the_counts(
      election_parameters=election_parameters, encrypted_tally=recomputed_tally, decryption_shares=published_result["decryption_shares"] if isinstance(published_result["decryption_shares"], list) else [None],
      largest_possible_count=len(ballots))
  except SecretBallotRefused as refusal:
    return AuditVerdict(False, refusal.reason_code, None)
  counts = published_result["counts"]
  if not (isinstance(counts, list) and all(type(count) is int for count in counts)) or counts != recomputed_counts:
    return AuditVerdict(False, "count_does_not_match_the_decryption", None)
  if sum(counts) != len(ballots):
    return AuditVerdict(False, "counts_do_not_add_up_to_the_ballots", None)
  return AuditVerdict(True, None, recomputed_counts)
