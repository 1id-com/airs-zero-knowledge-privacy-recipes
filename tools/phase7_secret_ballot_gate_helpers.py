"""Development tool (NOT released): what the Phase 7 gate of R11 (C7.3) needs and the gate must not take from the library it tests.

1. THE ORACLE. A small Baby Jubjub implementation that this file writes itself (twisted Edwards addition and double-and-add, with the constants typed here and compared with the library's by the gate),
   and from it independent verifiers of what the R11 documents say: the exponential-ElGamal ciphertext (rG, mG + rH), the zero-or-one proof of Cramer, Damgard and Schoenmakers, the Chaum-Pedersen proof,
   the context of the proofs of a ballot, the digest of a ballot, the digest of an encrypted tally and the context of a decryption share. The formulas follow the description in the header of
   `exponential_elgamal_with_zero_knowledge_proofs_on_baby_jubjub.py` and the docstrings of the recipe; nothing is imported from the library except the frozen constants that the gate compares.
2. THE TWO LIBRARIES BEHIND ONE ADAPTER. `SecretBallotInPython` and `SecretBallotInJavascript` offer the same methods with plain Python values (dicts, texts, integers), so that a gate can run one scenario
   against both languages and compare the verdicts. The JavaScript side is driven through the Node session (tools/phase7_node_session.py). A refusal of the recipe becomes `LibraryRefusal(reason_code)`.
3. A CHEATING VOTER, who knows the protocol and builds a ballot by hand from the core functions (a ballot for nobody, for two choices, with a 2 in one component), as a test of the box.

No secret of a real person is involved: every secret here is TEST DATA derived from a public seed text.
"""
from __future__ import annotations

import hashlib
import json
from typing import Any, Dict, List, NamedTuple, Optional, Sequence, Tuple

from airs_zero_knowledge_privacy_recipes.core import exponential_elgamal_with_zero_knowledge_proofs_on_baby_jubjub as elgamal
from airs_zero_knowledge_privacy_recipes.core.bn254_field_and_baby_jubjub_constants import (
  BABY_JUBJUB_BASE8_GENERATOR_OF_THE_PRIME_SUBGROUP, BABY_JUBJUB_COEFFICIENT_A, BABY_JUBJUB_COEFFICIENT_D, BABY_JUBJUB_PRIME_SUBGROUP_ORDER_L, BN254_SCALAR_FIELD_PRIME)
from airs_zero_knowledge_privacy_recipes.core.signed_root_records import trust_signed_list_roots
from airs_zero_knowledge_privacy_recipes.core.single_use_challenge_registry import SingleUseChallengeRegistryHeldInProcessMemory
from airs_zero_knowledge_privacy_recipes.presentations.list_membership_presentations import PresentationCannotBeCreated
from airs_zero_knowledge_privacy_recipes.recipe_modules_locator import load_recipe_module

from phase7_node_session import AsBigInt, JavascriptCallRefused, JavascriptReference, NodeSessionDrivingTheJavascriptRecipes

# ------------------------------------------------------------------------------------------------------------------------------------------ the oracle (this file's own arithmetic)

# The constants of Baby Jubjub as circomlib and the draft give them. The gate compares every one with the library's frozen constants (so a typing error here, or a drift there, is found).
ORACLE_FIELD_PRIME = 21888242871839275222246405745257275088548364400416034343698204186575808495617
ORACLE_CURVE_COEFFICIENT_A = 168700
ORACLE_CURVE_COEFFICIENT_D = 168696
ORACLE_GENERATOR_BASE8 = (5299619240641551281634865583518297030282874472190772894086521144482721001553, 16950150798460657717958625567821834550301663161624707787222815936182638968203)
ORACLE_PRIME_SUBGROUP_ORDER_L = 2736030358979909402780800718157159386076813972158567259200215660948447373041
ORACLE_NEUTRAL_POINT = (0, 1)


def oracle_constants_differ_from_the_libraries_constants() -> List[str]:
  differences = []
  if ORACLE_FIELD_PRIME != BN254_SCALAR_FIELD_PRIME:
    differences.append("field prime")
  if ORACLE_CURVE_COEFFICIENT_A != BABY_JUBJUB_COEFFICIENT_A or ORACLE_CURVE_COEFFICIENT_D != BABY_JUBJUB_COEFFICIENT_D:
    differences.append("curve coefficients")
  if ORACLE_GENERATOR_BASE8 != tuple(BABY_JUBJUB_BASE8_GENERATOR_OF_THE_PRIME_SUBGROUP):
    differences.append("generator Base8")
  if ORACLE_PRIME_SUBGROUP_ORDER_L != BABY_JUBJUB_PRIME_SUBGROUP_ORDER_L:
    differences.append("prime subgroup order l")
  return differences


def oracle_add_two_points(first: Tuple[int, int], second: Tuple[int, int]) -> Tuple[int, int]:
  x1, y1 = first
  x2, y2 = second
  product_of_the_four_coordinates_times_d = ORACLE_CURVE_COEFFICIENT_D * x1 % ORACLE_FIELD_PRIME * x2 % ORACLE_FIELD_PRIME * y1 % ORACLE_FIELD_PRIME * y2 % ORACLE_FIELD_PRIME
  x3 = (x1 * y2 + y1 * x2) % ORACLE_FIELD_PRIME * pow((1 + product_of_the_four_coordinates_times_d) % ORACLE_FIELD_PRIME, -1, ORACLE_FIELD_PRIME) % ORACLE_FIELD_PRIME
  y3 = (y1 * y2 - ORACLE_CURVE_COEFFICIENT_A * x1 * x2) % ORACLE_FIELD_PRIME * pow((1 - product_of_the_four_coordinates_times_d) % ORACLE_FIELD_PRIME, -1, ORACLE_FIELD_PRIME) % ORACLE_FIELD_PRIME
  return (x3, y3)


def oracle_negate_a_point(point: Tuple[int, int]) -> Tuple[int, int]:
  return ((-point[0]) % ORACLE_FIELD_PRIME, point[1])


def oracle_multiply_a_point_of_the_prime_order_subgroup(point: Tuple[int, int], scalar: int) -> Tuple[int, int]:
  """Double and add (not constant time: this is a test oracle). Only for points of the prime-order subgroup: the scalar is reduced modulo l."""
  remaining_scalar = scalar % ORACLE_PRIME_SUBGROUP_ORDER_L
  result = ORACLE_NEUTRAL_POINT
  addend = point
  while remaining_scalar:
    if remaining_scalar & 1:
      result = oracle_add_two_points(result, addend)
    addend = oracle_add_two_points(addend, addend)
    remaining_scalar >>= 1
  return result


def oracle_encode_a_point(point: Tuple[int, int]) -> bytes:
  return point[0].to_bytes(32, "big") + point[1].to_bytes(32, "big")


def oracle_decode_a_point_from_wire_text(wire_text: str) -> Tuple[int, int]:
  octets = bytes.fromhex(wire_text)
  return (int.from_bytes(octets[:32], "big"), int.from_bytes(octets[32:], "big"))


def oracle_hash_a_transcript_to_a_scalar(label_text: str, items: Sequence[bytes]) -> int:
  """The documented transcript: SHA-256 of 0x01 (and again of 0x02) followed by the label, a zero octet and every item behind a four-octet big-endian length; the 64 octets are read big-endian and reduced modulo l."""
  transcript = label_text.encode("ascii") + b"\x00"
  for item in items:
    transcript += len(item).to_bytes(4, "big") + item
  return int.from_bytes(hashlib.sha256(b"\x01" + transcript).digest() + hashlib.sha256(b"\x02" + transcript).digest(), "big") % ORACLE_PRIME_SUBGROUP_ORDER_L


def oracle_encrypt_a_small_message(tally_public_key: Tuple[int, int], message: int, randomness_scalar: int) -> Tuple[Tuple[int, int], Tuple[int, int]]:
  """(r G, m G + r H)."""
  return (oracle_multiply_a_point_of_the_prime_order_subgroup(ORACLE_GENERATOR_BASE8, randomness_scalar),
          oracle_add_two_points(oracle_multiply_a_point_of_the_prime_order_subgroup(ORACLE_GENERATOR_BASE8, message), oracle_multiply_a_point_of_the_prime_order_subgroup(tally_public_key, randomness_scalar)))


def oracle_the_commitments_that_a_proof_of_equality_of_logarithms_recomputes(
    first_base: Tuple[int, int], second_base: Tuple[int, int], first_image: Tuple[int, int], second_image: Tuple[int, int], challenge: int, response: int) -> Tuple[Tuple[int, int], Tuple[int, int]]:
  """The two commitments z B - e I of a Chaum-Pedersen proof, recomputed from the proof (in an honest proof they are the prover's fresh nonce times each base: a repeated one means a repeated nonce)."""
  first_commitment = oracle_add_two_points(oracle_multiply_a_point_of_the_prime_order_subgroup(first_base, response), oracle_negate_a_point(oracle_multiply_a_point_of_the_prime_order_subgroup(first_image, challenge)))
  second_commitment = oracle_add_two_points(oracle_multiply_a_point_of_the_prime_order_subgroup(second_base, response), oracle_negate_a_point(oracle_multiply_a_point_of_the_prime_order_subgroup(second_image, challenge)))
  return first_commitment, second_commitment


def oracle_the_proof_of_equality_of_logarithms_holds(
    first_base: Tuple[int, int], second_base: Tuple[int, int], first_image: Tuple[int, int], second_image: Tuple[int, int], challenge: int, response: int, context_octets: bytes) -> bool:
  """Chaum-Pedersen: commitments z B - e I for both pairs, and e must equal the transcript hash."""
  first_commitment, second_commitment = oracle_the_commitments_that_a_proof_of_equality_of_logarithms_recomputes(first_base, second_base, first_image, second_image, challenge, response)
  return challenge == oracle_hash_a_transcript_to_a_scalar(
    "airs-zkpr-v1/elgamal-equality-of-discrete-logarithms-proof", [context_octets] + [oracle_encode_a_point(point) for point in (first_base, second_base, first_image, second_image, first_commitment, second_commitment)])


def oracle_the_commitments_that_a_zero_or_one_proof_recomputes(
    tally_public_key: Tuple[int, int], c1: Tuple[int, int], c2: Tuple[int, int], challenge_zero: int, challenge_one: int, response_zero: int, response_one: int) -> List[Tuple[int, int]]:
  """The four commitments of a CDS proof: for each branch b (z G - e C1, z H - e (C2 - b G)). In an honest proof the commitments of the true branch are a fresh nonce times G and H, and those of the simulated
  branch are fresh because the simulated challenge and response are: a repeated commitment means a repeated random value."""
  commitments: List[Tuple[int, int]] = []
  for branch_bit, challenge, response in ((0, challenge_zero, response_zero), (1, challenge_one, response_one)):
    second_point = c2 if branch_bit == 0 else oracle_add_two_points(c2, oracle_negate_a_point(ORACLE_GENERATOR_BASE8))
    commitments.append(oracle_add_two_points(oracle_multiply_a_point_of_the_prime_order_subgroup(ORACLE_GENERATOR_BASE8, response), oracle_negate_a_point(oracle_multiply_a_point_of_the_prime_order_subgroup(c1, challenge))))
    commitments.append(oracle_add_two_points(oracle_multiply_a_point_of_the_prime_order_subgroup(tally_public_key, response), oracle_negate_a_point(oracle_multiply_a_point_of_the_prime_order_subgroup(second_point, challenge))))
  return commitments


def oracle_the_zero_or_one_proof_holds(
    tally_public_key: Tuple[int, int], c1: Tuple[int, int], c2: Tuple[int, int], challenge_zero: int, challenge_one: int, response_zero: int, response_one: int, context_octets: bytes) -> bool:
  """CDS: for each branch b the commitments (z G - e C1, z H - e (C2 - b G)); the two branch challenges must add up to the transcript hash."""
  commitments = oracle_the_commitments_that_a_zero_or_one_proof_recomputes(tally_public_key, c1, c2, challenge_zero, challenge_one, response_zero, response_one)
  return (challenge_zero + challenge_one) % ORACLE_PRIME_SUBGROUP_ORDER_L == oracle_hash_a_transcript_to_a_scalar(
    "airs-zkpr-v1/elgamal-zero-or-one-proof", [context_octets, oracle_encode_a_point(tally_public_key), oracle_encode_a_point(c1), oracle_encode_a_point(c2)] + [oracle_encode_a_point(point) for point in commitments])


def oracle_context_octets_of_the_proofs_of_a_ballot(election_identifier: str, fresh_challenge_wire_text: str) -> bytes:
  """SHA-256 of label || 0x00 || length of the identifier (1 octet) || identifier || the fresh challenge as 32 octets big-endian."""
  return hashlib.sha256(b"airs-zkpr-v1/ballot-proof-context\x00" + bytes([len(election_identifier)]) + election_identifier.encode("ascii") + int(fresh_challenge_wire_text, 16).to_bytes(32, "big")).digest()


def oracle_every_proof_of_a_ballot_holds(election_parameters: Dict[str, Any], ballot: Dict[str, Any], fresh_challenge_wire_text: str) -> bool:
  """The ballot's zero-or-one proofs for every component and the sum proof, recomputed from the wire texts with this file's own arithmetic (the shape is assumed to be right)."""
  tally_public_key = oracle_decode_a_point_from_wire_text(election_parameters["tally_public_key"])
  context_octets = oracle_context_octets_of_the_proofs_of_a_ballot(election_parameters["election_identifier"], fresh_challenge_wire_text)
  summed_c1 = ORACLE_NEUTRAL_POINT
  summed_c2 = ORACLE_NEUTRAL_POINT
  for wire_ciphertext, wire_proof in zip(ballot["ciphertexts"], ballot["zero_or_one_proofs"]):
    c1 = oracle_decode_a_point_from_wire_text(wire_ciphertext["c1"])
    c2 = oracle_decode_a_point_from_wire_text(wire_ciphertext["c2"])
    summed_c1 = oracle_add_two_points(summed_c1, c1)
    summed_c2 = oracle_add_two_points(summed_c2, c2)
    if not oracle_the_zero_or_one_proof_holds(tally_public_key, c1, c2, int(wire_proof["challenge_of_the_branch_for_zero"], 16), int(wire_proof["challenge_of_the_branch_for_one"], 16),
                                              int(wire_proof["response_of_the_branch_for_zero"], 16), int(wire_proof["response_of_the_branch_for_one"], 16), context_octets):
      return False
  summed_c2_minus_g = oracle_add_two_points(summed_c2, oracle_negate_a_point(ORACLE_GENERATOR_BASE8))
  return oracle_the_proof_of_equality_of_logarithms_holds(
    ORACLE_GENERATOR_BASE8, tally_public_key, summed_c1, summed_c2_minus_g, int(ballot["sum_proof"]["challenge"], 16), int(ballot["sum_proof"]["response"], 16), context_octets)


def oracle_digest_octets_of_a_ballot(election_parameters: Dict[str, Any], ballot: Dict[str, Any]) -> bytes:
  """SHA-256 of label || 0x00 || (identifier length, identifier, number of choices, then for every choice c1, c2, the four scalars of its proof, then the two scalars of the sum proof)."""
  identifier = election_parameters["election_identifier"]
  octets = bytes([len(identifier)]) + identifier.encode("ascii") + bytes([len(ballot["ciphertexts"])])
  for wire_ciphertext, wire_proof in zip(ballot["ciphertexts"], ballot["zero_or_one_proofs"]):
    octets += bytes.fromhex(wire_ciphertext["c1"]) + bytes.fromhex(wire_ciphertext["c2"])
    octets += b"".join(bytes.fromhex(wire_proof[name]) for name in (
      "challenge_of_the_branch_for_zero", "challenge_of_the_branch_for_one", "response_of_the_branch_for_zero", "response_of_the_branch_for_one"))
  octets += bytes.fromhex(ballot["sum_proof"]["challenge"]) + bytes.fromhex(ballot["sum_proof"]["response"])
  return hashlib.sha256(b"airs-zkpr-v1/ballot\x00" + octets).digest()


def oracle_digest_octets_of_an_encrypted_tally(encrypted_tally: Sequence[Dict[str, str]]) -> bytes:
  octets = bytes([len(encrypted_tally)]) + b"".join(bytes.fromhex(component["c1"]) + bytes.fromhex(component["c2"]) for component in encrypted_tally)
  return hashlib.sha256(b"airs-zkpr-v1/ballot-encrypted-tally\x00" + octets).digest()


def oracle_context_octets_of_a_decryption_share(election_identifier: str, authority_index: int, encrypted_tally: Sequence[Dict[str, str]]) -> bytes:
  return hashlib.sha256(b"airs-zkpr-v1/ballot-decryption-proof-context\x00" + bytes([len(election_identifier)]) + election_identifier.encode("ascii") + authority_index.to_bytes(4, "big") +
                        oracle_digest_octets_of_an_encrypted_tally(encrypted_tally)).digest()


def oracle_a_decryption_share_holds(election_parameters: Dict[str, Any], encrypted_tally: Sequence[Dict[str, str]], decryption_share: Dict[str, Any]) -> bool:
  """Every partial decryption of the share is proved by Chaum-Pedersen: log_G(the authority's public share key) = log_(C1 of the choice)(the partial decryption)."""
  authority_index = decryption_share["authority_index"]
  public_share_key = oracle_decode_a_point_from_wire_text(election_parameters["authority_public_share_keys"][str(authority_index)])
  context_octets = oracle_context_octets_of_a_decryption_share(election_parameters["election_identifier"], authority_index, encrypted_tally)
  for component, partial in zip(encrypted_tally, decryption_share["partial_decryptions"]):
    if not oracle_the_proof_of_equality_of_logarithms_holds(
        ORACLE_GENERATOR_BASE8, oracle_decode_a_point_from_wire_text(component["c1"]), public_share_key, oracle_decode_a_point_from_wire_text(partial["point"]),
        int(partial["challenge"], 16), int(partial["response"], 16), context_octets):
      return False
  return True


def oracle_the_values_that_the_prover_of_a_ballot_chose_at_random(election_parameters: Dict[str, Any], ballot: Dict[str, Any]) -> Dict[str, List[Any]]:
  """For the freshness scan of check 7. "scalars": the four scalars of every zero-or-one proof and the two of the sum proof (the nonce, the simulated challenge and the simulated response, and what is made
  from them); "commitments": the commitments that the verification equations recompute for every proof. In honest proofs every one of them is fresh: no two are equal, in one ballot or between ballots."""
  tally_public_key = oracle_decode_a_point_from_wire_text(election_parameters["tally_public_key"])
  scalars: List[int] = []
  commitments: List[Tuple[int, int]] = []
  summed_c1 = ORACLE_NEUTRAL_POINT
  summed_c2 = ORACLE_NEUTRAL_POINT
  for wire_ciphertext, wire_proof in zip(ballot["ciphertexts"], ballot["zero_or_one_proofs"]):
    c1 = oracle_decode_a_point_from_wire_text(wire_ciphertext["c1"])
    c2 = oracle_decode_a_point_from_wire_text(wire_ciphertext["c2"])
    summed_c1 = oracle_add_two_points(summed_c1, c1)
    summed_c2 = oracle_add_two_points(summed_c2, c2)
    four_scalars = [int(wire_proof[name], 16) for name in ("challenge_of_the_branch_for_zero", "challenge_of_the_branch_for_one", "response_of_the_branch_for_zero", "response_of_the_branch_for_one")]
    scalars.extend(four_scalars)
    commitments.extend(oracle_the_commitments_that_a_zero_or_one_proof_recomputes(tally_public_key, c1, c2, four_scalars[0], four_scalars[1], four_scalars[2], four_scalars[3]))
  summed_c2_minus_g = oracle_add_two_points(summed_c2, oracle_negate_a_point(ORACLE_GENERATOR_BASE8))
  sum_challenge = int(ballot["sum_proof"]["challenge"], 16)
  sum_response = int(ballot["sum_proof"]["response"], 16)
  scalars.extend([sum_challenge, sum_response])
  commitments.extend(oracle_the_commitments_that_a_proof_of_equality_of_logarithms_recomputes(ORACLE_GENERATOR_BASE8, tally_public_key, summed_c1, summed_c2_minus_g, sum_challenge, sum_response))
  return {"scalars": scalars, "commitments": commitments}


def oracle_the_values_that_an_authority_chose_at_random_in_a_decryption_share(
    election_parameters: Dict[str, Any], encrypted_tally: Sequence[Dict[str, str]], decryption_share: Dict[str, Any]) -> Dict[str, List[Any]]:
  """The same for a decryption share: the challenge and the response of every partial decryption, and the two commitments that its Chaum-Pedersen proof recomputes (a repeated commitment is a repeated
  nonce, and two proofs with one nonce and two challenges give the key share away)."""
  public_share_key = oracle_decode_a_point_from_wire_text(election_parameters["authority_public_share_keys"][str(decryption_share["authority_index"])])
  scalars: List[int] = []
  commitments: List[Tuple[int, int]] = []
  for component, partial in zip(encrypted_tally, decryption_share["partial_decryptions"]):
    challenge = int(partial["challenge"], 16)
    response = int(partial["response"], 16)
    scalars.extend([challenge, response])
    commitments.extend(oracle_the_commitments_that_a_proof_of_equality_of_logarithms_recomputes(
      ORACLE_GENERATOR_BASE8, oracle_decode_a_point_from_wire_text(component["c1"]), public_share_key, oracle_decode_a_point_from_wire_text(partial["point"]), challenge, response))
  return {"scalars": scalars, "commitments": commitments}


def oracle_lagrange_coefficients_at_zero(indexes: Sequence[int]) -> List[int]:
  coefficients = []
  for own_index in indexes:
    numerator = 1
    denominator = 1
    for other_index in indexes:
      if other_index != own_index:
        numerator = numerator * other_index % ORACLE_PRIME_SUBGROUP_ORDER_L
        denominator = denominator * (other_index - own_index) % ORACLE_PRIME_SUBGROUP_ORDER_L
    coefficients.append(numerator * pow(denominator, -1, ORACLE_PRIME_SUBGROUP_ORDER_L) % ORACLE_PRIME_SUBGROUP_ORDER_L)
  return coefficients


def oracle_find_a_small_count(message_point: Tuple[int, int], largest_count_to_try: int) -> Optional[int]:
  candidate = ORACLE_NEUTRAL_POINT
  for count in range(largest_count_to_try + 1):
    if candidate == message_point:
      return count
    candidate = oracle_add_two_points(candidate, ORACLE_GENERATOR_BASE8)
  return None


def oracle_decrypt_a_tally_from_public_data(encrypted_tally: Sequence[Dict[str, str]], decryption_shares: Sequence[Dict[str, Any]], threshold: int, largest_count_to_try: int) -> List[Optional[int]]:
  """Counts from the published encrypted tally and the `threshold` shares with the lowest authority indexes (Lagrange at zero), with this file's arithmetic only."""
  chosen_shares = sorted(decryption_shares, key=lambda share: share["authority_index"])[:threshold]
  coefficients = oracle_lagrange_coefficients_at_zero([share["authority_index"] for share in chosen_shares])
  counts: List[Optional[int]] = []
  for component_number, component in enumerate(encrypted_tally):
    combined = ORACLE_NEUTRAL_POINT
    for share, coefficient in zip(chosen_shares, coefficients):
      combined = oracle_add_two_points(combined, oracle_multiply_a_point_of_the_prime_order_subgroup(oracle_decode_a_point_from_wire_text(share["partial_decryptions"][component_number]["point"]), coefficient))
    counts.append(oracle_find_a_small_count(oracle_add_two_points(oracle_decode_a_point_from_wire_text(component["c2"]), oracle_negate_a_point(combined)), largest_count_to_try))
  return counts


def oracle_choice_of_a_ballot_read_with_the_whole_tally_key(election_parameters: Dict[str, Any], ballot: Dict[str, Any], secret_tally_key_scalar: int) -> int:
  """What the DEALER (who saw the key) or anybody who got the key can do to ONE ballot on the public board: m G = C2 - x C1 for every component; the choice is the component that holds 1."""
  choices_found = []
  for choice_index, wire_ciphertext in enumerate(ballot["ciphertexts"]):
    c1 = oracle_decode_a_point_from_wire_text(wire_ciphertext["c1"])
    c2 = oracle_decode_a_point_from_wire_text(wire_ciphertext["c2"])
    message_point = oracle_add_two_points(c2, oracle_negate_a_point(oracle_multiply_a_point_of_the_prime_order_subgroup(c1, secret_tally_key_scalar)))
    if message_point == ORACLE_GENERATOR_BASE8:
      choices_found.append(choice_index)
  assert len(choices_found) == 1, "a valid ballot holds exactly one 1"
  return choices_found[0]


# ------------------------------------------------------------------------------------------------------------------------------------------ a cheating voter

def make_a_ballot_by_hand_with_given_messages(election_parameters: Dict[str, Any], messages_of_the_components: Sequence[int], fresh_challenge_wire_text: str, randomness_scalars: Sequence[int]) -> Dict[str, Any]:
  """A voter who knows the protocol and does NOT follow it: component j encrypts `messages_of_the_components[j]` (any whole number). A component that holds 0 or 1 gets an honest zero-or-one proof; a component
  that holds anything else gets the proof of the branch for 1 (a false statement: the proof exists but does not verify); the sum proof is made with the true sum of the randomness (a false statement
  unless the messages add up to 1). The ballot has the shape and the context of an honest one: only the proofs can tell."""
  tally_public_key = elgamal.decode_64_octets_as_a_group_point_or_refuse(bytes.fromhex(election_parameters["tally_public_key"]))
  context_octets = oracle_context_octets_of_the_proofs_of_a_ballot(election_parameters["election_identifier"], fresh_challenge_wire_text)
  ciphertexts = []
  wire_ciphertexts = []
  wire_proofs = []
  for message, randomness in zip(messages_of_the_components, randomness_scalars):
    ciphertext = elgamal.encrypt_a_small_message_with_given_randomness(tally_public_key, message, randomness)
    proof = elgamal.prove_that_a_ciphertext_encrypts_zero_or_one(
      tally_public_key=tally_public_key, ciphertext=ciphertext, message_bit=message if message in (0, 1) else 1, randomness_scalar=randomness, context_octets=context_octets)
    ciphertexts.append(ciphertext)
    wire_ciphertexts.append({"c1": elgamal.encode_a_point_as_64_octets(ciphertext.c1).hex(), "c2": elgamal.encode_a_point_as_64_octets(ciphertext.c2).hex()})
    wire_proofs.append({
      "challenge_of_the_branch_for_zero": elgamal.encode_a_scalar_as_32_octets(proof.challenge_of_the_branch_for_zero).hex(),
      "challenge_of_the_branch_for_one": elgamal.encode_a_scalar_as_32_octets(proof.challenge_of_the_branch_for_one).hex(),
      "response_of_the_branch_for_zero": elgamal.encode_a_scalar_as_32_octets(proof.response_of_the_branch_for_zero).hex(),
      "response_of_the_branch_for_one": elgamal.encode_a_scalar_as_32_octets(proof.response_of_the_branch_for_one).hex()})
  total = elgamal.sum_the_ciphertexts(ciphertexts)
  sum_proof = elgamal.prove_equality_of_discrete_logarithms(
    first_base=elgamal.GENERATOR_POINT_G, second_base=tally_public_key, first_image=total.c1, second_image=elgamal.subtract_one_point_from_another(total.c2, elgamal.GENERATOR_POINT_G),
    witness_scalar=sum(randomness_scalars) % elgamal.GROUP_ORDER_L, context_octets=context_octets)
  return {"election_identifier": election_parameters["election_identifier"], "ciphertexts": wire_ciphertexts, "zero_or_one_proofs": wire_proofs,
          "sum_proof": {"challenge": elgamal.encode_a_scalar_as_32_octets(sum_proof.challenge).hex(), "response": elgamal.encode_a_scalar_as_32_octets(sum_proof.response).hex()}}


# ------------------------------------------------------------------------------------------------------------------------------------------ the two libraries behind one adapter

class KeyShare(NamedTuple):
  """One authority's secret share of the tally key (TEST DATA here). The scalar is never shown."""
  index: int
  share_scalar: int

  def __repr__(self) -> str:
    return f"KeyShare(index={self.index}, share_scalar=<secret>)"


class DealtKey(NamedTuple):
  election_parameters: Dict[str, Any]
  key_shares: List[KeyShare]
  secret_tally_key_scalar_that_the_dealer_saw: int

  def __repr__(self) -> str:
    return f"DealtKey(election={self.election_parameters['election_identifier']!r}, key_shares=<secret>, tally_key=<secret>)"


class LibraryRefusal(Exception):
  """The recipe (or the R3 recipe under it) refused with a reason code, in either language."""

  def __init__(self, reason_code: str, error_name: str) -> None:
    super().__init__(f"{error_name}: {reason_code}")
    self.reason_code = reason_code
    self.error_name = error_name


class BoxVerdictOfOneLanguage(NamedTuple):
  is_accepted: bool
  reason_code: Optional[str]
  number_of_ballots_accepted: int


class AuditVerdictOfOneLanguage(NamedTuple):
  is_correct: bool
  reason_code: Optional[str]
  counts: Optional[List[int]]


class BoxHandle(NamedTuple):
  """A ballot box of one language and the single-use challenge registry that its presentations are checked with (a registry of its own)."""
  box: Any
  challenge_registry: Any


class SecretBallotInPython:
  language_name = "python"

  def __init__(self) -> None:
    self.recipe = load_recipe_module("r11-secret-ballot", "secret_ballot")
    self._roots_by_world_name: Dict[str, Any] = {}

  def trusted_roots_of(self, world: Any) -> Any:
    if world.world_name not in self._roots_by_world_name:
      self._roots_by_world_name[world.world_name] = trust_signed_list_roots([world.signed_root_record], [world.publisher_public_key_hexadecimal])
    return self._roots_by_world_name[world.world_name]

  def _translating_refusals(self, function: Any, *arguments: Any, **options: Any) -> Any:
    try:
      return function(*arguments, **options)
    except (self.recipe.SecretBallotRefused, PresentationCannotBeCreated) as refusal:
      raise LibraryRefusal(refusal.reason_code, type(refusal).__name__) from refusal

  def deal_the_tally_key(self, election_identifier: str, choice_names: Sequence[str], threshold: int, number_of_authorities: int) -> DealtKey:
    dealing = self._translating_refusals(self.recipe.deal_the_tally_key_to_the_authorities, election_identifier=election_identifier, choice_names=list(choice_names), threshold=threshold,
                                         number_of_authorities=number_of_authorities)
    return DealtKey(dealing.election_parameters, [KeyShare(share.index, share.share_scalar) for share in dealing.key_shares_of_the_authorities], dealing.secret_tally_key_scalar_that_the_dealer_saw)

  def check_the_election_parameters(self, election_parameters: Any) -> Optional[str]:
    return self.recipe.check_the_election_parameters(election_parameters)

  def create_a_ballot(self, election_parameters: Any, choice_index: Any, fresh_challenge_wire_text: str, randomness_scalars: Optional[Sequence[int]] = None) -> Dict[str, Any]:
    return self._translating_refusals(self.recipe.create_a_ballot, election_parameters=election_parameters, choice_index=choice_index, fresh_challenge_wire_text_of_the_ballot_box=fresh_challenge_wire_text,
                                      randomness_scalars_of_the_ciphertexts=None if randomness_scalars is None else list(randomness_scalars))

  def check_the_proofs_of_a_ballot(self, election_parameters: Any, ballot: Any, fresh_challenge_wire_text: str) -> Optional[str]:
    return self.recipe.check_the_proofs_of_a_ballot(election_parameters=election_parameters, ballot=ballot, fresh_challenge_wire_text=fresh_challenge_wire_text)

  def compute_the_digest_octets_of_a_ballot(self, election_parameters: Any, ballot: Any) -> bytes:
    return self._translating_refusals(self.recipe.compute_the_digest_octets_of_a_ballot, election_parameters, ballot)

  def make_the_challenge_that_covers_a_ballot(self, election_parameters: Any, fresh_challenge_wire_text: str, ballot: Any) -> str:
    return self._translating_refusals(self.recipe.make_the_challenge_that_covers_a_ballot, election_parameters, fresh_challenge_wire_text, ballot)

  def create_the_presentation_that_casts_a_ballot(self, world: Any, secret_scalar: int, verifier_origin: str, election_parameters: Any, ballot: Any, fresh_challenge_wire_text: str, now_unix_seconds: int) -> Dict[str, Any]:
    return self._translating_refusals(
      self.recipe.create_the_presentation_that_casts_a_ballot, secret_scalar=secret_scalar, published_list_text=world.published_list_text, signed_root_record=world.signed_root_record,
      trusted_publisher_public_keys_hexadecimal=[world.publisher_public_key_hexadecimal], verifier_origin=verifier_origin, election_parameters=election_parameters, ballot=ballot,
      fresh_challenge_wire_text_of_the_ballot_box=fresh_challenge_wire_text, now_unix_seconds=now_unix_seconds)

  def new_ballot_box(self, election_parameters: Any, verifier_origin: str, world_of_the_voting_rights: Any, minimum_list_size: Optional[int] = None, maximum_root_age_in_seconds: Optional[int] = None) -> BoxHandle:
    """The two limits are given to the box only when the caller names them (so that a gate can see that the box passes them on to the R3 verifier); otherwise the box uses its own defaults."""
    limits = {} if minimum_list_size is None else {"minimum_list_size": minimum_list_size}
    if maximum_root_age_in_seconds is not None:
      limits["maximum_root_age_in_seconds"] = maximum_root_age_in_seconds
    box = self._translating_refusals(
      self.recipe.BallotBox, election_parameters=election_parameters, verifier_origin=verifier_origin, trusted_signed_list_roots=self.trusted_roots_of(world_of_the_voting_rights), **limits)
    return BoxHandle(box, SingleUseChallengeRegistryHeldInProcessMemory())

  def issue_a_fresh_challenge_for_one_voter(self, handle: BoxHandle) -> str:
    return handle.box.issue_a_fresh_challenge_for_one_voter()

  def accept_a_ballot(self, handle: BoxHandle, ballot: Any, presentation: Any, fresh_challenge_wire_text: str, now_unix_seconds: int) -> BoxVerdictOfOneLanguage:
    verdict = handle.box.accept_a_ballot(ballot=ballot, presentation=presentation, fresh_challenge_wire_text=fresh_challenge_wire_text, challenge_registry=handle.challenge_registry, now_unix_seconds=now_unix_seconds)
    return BoxVerdictOfOneLanguage(verdict.is_accepted, verdict.reason_code, verdict.number_of_ballots_accepted)

  def close_the_voting(self, handle: BoxHandle) -> None:
    handle.box.close_the_voting()

  def get_the_bulletin_board(self, handle: BoxHandle, keep_the_board_so_that_the_gate_can_alter_it_afterwards: bool = False) -> List[Dict[str, Any]]:
    """The flag changes nothing in Python (the list that the box hands out is already an object that the gate holds); it exists so that the gate calls both languages alike."""
    return handle.box.get_the_bulletin_board()

  # The four methods below let a gate hand a library an object, alter that same object afterwards, and see whether the library had kept its own copy (the JavaScript twins keep the object in the Node
  # process, because a value that travels through the pipe is a copy and altering the Python object would change nothing there).
  def keep_a_value_so_that_it_can_be_altered_after_a_library_took_it(self, value: Any) -> Any:
    return value

  def alter_a_property_of_a_kept_value(self, kept_value: Any, path_to_the_property: Sequence[Any], new_value: Any) -> None:
    holder_of_the_property = kept_value
    for step in path_to_the_property[:-1]:
      holder_of_the_property = holder_of_the_property[step]
    holder_of_the_property[path_to_the_property[-1]] = new_value

  def append_to_a_list_of_a_kept_value(self, kept_value: Any, path_to_the_list: Sequence[Any], new_item: Any) -> None:
    list_to_append_to = kept_value
    for step in path_to_the_list:
      list_to_append_to = list_to_append_to[step]
    list_to_append_to.append(new_item)

  def read_a_kept_value_as_json_text(self, kept_value: Any) -> str:
    return json.dumps(kept_value, sort_keys=True)

  def compute_the_encrypted_tally(self, election_parameters: Any, ballots: Sequence[Any]) -> List[Dict[str, str]]:
    return self._translating_refusals(self.recipe.compute_the_encrypted_tally, election_parameters=election_parameters, ballots=list(ballots))

  def make_the_decryption_share_of_one_authority(self, election_parameters: Any, key_share: KeyShare, encrypted_tally: Any) -> Dict[str, Any]:
    native_share = self.recipe.ShamirShareOfTheDisclosureAgentSecret(key_share.index, key_share.share_scalar)
    return self._translating_refusals(self.recipe.make_the_decryption_share_of_one_authority, election_parameters=election_parameters, key_share=native_share, encrypted_tally=encrypted_tally)

  def check_a_decryption_share(self, election_parameters: Any, encrypted_tally: Any, decryption_share: Any) -> Optional[str]:
    return self.recipe.check_a_decryption_share(election_parameters=election_parameters, encrypted_tally=encrypted_tally, decryption_share=decryption_share)

  def combine_the_decryption_shares_into_the_counts(self, election_parameters: Any, encrypted_tally: Any, decryption_shares: Sequence[Any], largest_possible_count: int) -> List[int]:
    return self._translating_refusals(self.recipe.combine_the_decryption_shares_into_the_counts, election_parameters=election_parameters, encrypted_tally=encrypted_tally,
                                      decryption_shares=list(decryption_shares), largest_possible_count=largest_possible_count)

  def publish_the_result(self, election_parameters: Any, bulletin_entries: Sequence[Any], decryption_shares: Sequence[Any], keep_the_result_so_that_the_gate_can_read_it_after_altering_the_shares: bool = False) -> Dict[str, Any]:
    """The flag changes nothing in Python (the result is already an object that the gate holds); it exists so that the gate calls both languages alike."""
    return self._translating_refusals(self.recipe.publish_the_result, election_parameters=election_parameters, bulletin_entries=list(bulletin_entries), decryption_shares=list(decryption_shares))

  def audit_the_published_result(self, election_parameters: Any, bulletin_entries: Sequence[Any], published_result: Any, world_of_the_voting_rights: Any = None, verifier_origin: Optional[str] = None,
                                 now_unix_seconds: Optional[int] = None, minimum_list_size: Optional[int] = None, maximum_root_age_in_seconds: Optional[int] = None) -> AuditVerdictOfOneLanguage:
    """The two limits are given to the audit only when the caller names them (so that a gate can see that the audit passes them on to the R3 verifier)."""
    limits = {} if minimum_list_size is None else {"minimum_list_size": minimum_list_size}
    if maximum_root_age_in_seconds is not None:
      limits["maximum_root_age_in_seconds"] = maximum_root_age_in_seconds
    verdict = self.recipe.audit_the_published_result(
      election_parameters=election_parameters, bulletin_entries=list(bulletin_entries), published_result=published_result,
      trusted_signed_list_roots=None if world_of_the_voting_rights is None else self.trusted_roots_of(world_of_the_voting_rights), verifier_origin=verifier_origin, now_unix_seconds=now_unix_seconds, **limits)
    return AuditVerdictOfOneLanguage(verdict.is_correct, verdict.reason_code, verdict.counts)


class SecretBallotInJavascript:
  language_name = "javascript"

  def __init__(self, session: NodeSessionDrivingTheJavascriptRecipes) -> None:
    """The session must have imported the aliases of MODULE_PATHS_OF_THE_JAVASCRIPT_SESSION."""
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

  def _call(self, function_name: str, options: Any = None, arguments: Optional[List[Any]] = None, keep_the_object_result_in_node_and_return_its_reference: bool = False) -> Any:
    return self._translating_refusals(self.session.call, "r11", function_name, options=options, arguments=arguments,
                                      keep_the_object_result_in_node_and_return_its_reference=keep_the_object_result_in_node_and_return_its_reference)

  def deal_the_tally_key(self, election_identifier: str, choice_names: Sequence[str], threshold: int, number_of_authorities: int) -> DealtKey:
    dealing = self._call("deal_the_tally_key_to_the_authorities", options={"election_identifier": election_identifier, "choice_names": list(choice_names), "threshold": threshold, "number_of_authorities": number_of_authorities})
    shares = [KeyShare(int(self.session.get(reference, "index")), self.session.get(reference, "share_scalar")) for reference in self.session.get(dealing, "key_shares_of_the_authorities")]
    return DealtKey(self.session.get(dealing, "election_parameters"), shares, self.session.get(dealing, "secret_tally_key_scalar_that_the_dealer_saw"))

  def check_the_election_parameters(self, election_parameters: Any) -> Optional[str]:
    return self._call("check_the_election_parameters", arguments=[election_parameters])

  def create_a_ballot(self, election_parameters: Any, choice_index: Any, fresh_challenge_wire_text: str, randomness_scalars: Optional[Sequence[int]] = None) -> Dict[str, Any]:
    options: Dict[str, Any] = {"election_parameters": election_parameters, "choice_index": choice_index, "fresh_challenge_wire_text_of_the_ballot_box": fresh_challenge_wire_text}
    if randomness_scalars is not None:
      options["randomness_scalars_of_the_ciphertexts"] = [AsBigInt(value) for value in randomness_scalars]
    return self._call("create_a_ballot", options=options)

  def check_the_proofs_of_a_ballot(self, election_parameters: Any, ballot: Any, fresh_challenge_wire_text: str) -> Optional[str]:
    return self._call("check_the_proofs_of_a_ballot", options={"election_parameters": election_parameters, "ballot": ballot, "fresh_challenge_wire_text": fresh_challenge_wire_text})

  def compute_the_digest_octets_of_a_ballot(self, election_parameters: Any, ballot: Any) -> bytes:
    return self._call("compute_the_digest_octets_of_a_ballot", arguments=[election_parameters, ballot])

  def make_the_challenge_that_covers_a_ballot(self, election_parameters: Any, fresh_challenge_wire_text: str, ballot: Any) -> str:
    return self._call("make_the_challenge_that_covers_a_ballot", arguments=[election_parameters, fresh_challenge_wire_text, ballot])

  def create_the_presentation_that_casts_a_ballot(self, world: Any, secret_scalar: int, verifier_origin: str, election_parameters: Any, ballot: Any, fresh_challenge_wire_text: str, now_unix_seconds: int) -> Dict[str, Any]:
    return self._call("create_the_presentation_that_casts_a_ballot", options={
      "secret_scalar": AsBigInt(secret_scalar), "published_list_text": world.published_list_text, "signed_root_record": world.signed_root_record,
      "trusted_publisher_public_keys_hexadecimal": [world.publisher_public_key_hexadecimal], "verifier_origin": verifier_origin, "election_parameters": election_parameters, "ballot": ballot,
      "fresh_challenge_wire_text_of_the_ballot_box": fresh_challenge_wire_text, "now_unix_seconds": now_unix_seconds})

  def new_ballot_box(self, election_parameters: Any, verifier_origin: str, world_of_the_voting_rights: Any, minimum_list_size: Optional[int] = None, maximum_root_age_in_seconds: Optional[int] = None) -> BoxHandle:
    """The two limits are given to the box only when the caller names them (so that a gate can see that the box passes them on to the R3 verifier); otherwise the box uses its own defaults."""
    options: Dict[str, Any] = {"election_parameters": election_parameters, "verifier_origin": verifier_origin, "trusted_signed_list_roots": self.trusted_roots_of(world_of_the_voting_rights)}
    if minimum_list_size is not None:
      options["minimum_list_size"] = minimum_list_size
    if maximum_root_age_in_seconds is not None:
      options["maximum_root_age_in_seconds"] = maximum_root_age_in_seconds
    box = self._translating_refusals(self.session.new, "r11", "BallotBox", options=options)
    return BoxHandle(box, self.session.new("registries", "SingleUseChallengeRegistryHeldInProcessMemory", arguments=[]))

  def issue_a_fresh_challenge_for_one_voter(self, handle: BoxHandle) -> str:
    return self.session.method(handle.box, "issue_a_fresh_challenge_for_one_voter", arguments=[])

  def accept_a_ballot(self, handle: BoxHandle, ballot: Any, presentation: Any, fresh_challenge_wire_text: str, now_unix_seconds: int) -> BoxVerdictOfOneLanguage:
    verdict = self.session.method(handle.box, "accept_a_ballot", options={
      "ballot": ballot, "presentation": presentation, "fresh_challenge_wire_text": fresh_challenge_wire_text, "challenge_registry": handle.challenge_registry, "now_unix_seconds": now_unix_seconds})
    return BoxVerdictOfOneLanguage(verdict["is_accepted"], verdict["reason_code"], verdict["number_of_ballots_accepted"])

  def close_the_voting(self, handle: BoxHandle) -> None:
    self.session.method(handle.box, "close_the_voting", arguments=[])

  def get_the_bulletin_board(self, handle: BoxHandle, keep_the_board_so_that_the_gate_can_alter_it_afterwards: bool = False) -> Any:
    """With the flag the board stays in the Node process and the gate receives a reference to it (alter it with `alter_a_property_of_a_kept_value`); without it the gate receives a copy, as usual."""
    return self.session.method(handle.box, "get_the_bulletin_board", arguments=[], keep_the_object_result_in_node_and_return_its_reference=keep_the_board_so_that_the_gate_can_alter_it_afterwards)

  # The four methods below are the twins of those of the Python class (see there): the object stays in the Node process, so the gate alters the very object that the library was given.
  def keep_a_value_so_that_it_can_be_altered_after_a_library_took_it(self, value: Any) -> JavascriptReference:
    return self.session.keep_a_value_in_node_and_return_its_reference(value)

  def _find_the_object_at_the_end_of_a_path_in_a_kept_value(self, kept_value: JavascriptReference, path: Sequence[Any]) -> JavascriptReference:
    object_found = kept_value
    for step in path:
      object_found = self.session.get(object_found, str(step), keep_the_object_result_in_node_and_return_its_reference=True)
    return object_found

  def alter_a_property_of_a_kept_value(self, kept_value: JavascriptReference, path_to_the_property: Sequence[Any], new_value: Any) -> None:
    holder_of_the_property = self._find_the_object_at_the_end_of_a_path_in_a_kept_value(kept_value, path_to_the_property[:-1])
    self.session.assign_a_property_of_an_object_kept_in_node(holder_of_the_property, str(path_to_the_property[-1]), new_value)

  def append_to_a_list_of_a_kept_value(self, kept_value: JavascriptReference, path_to_the_list: Sequence[Any], new_item: Any) -> None:
    self.session.append_to_an_array_kept_in_node(self._find_the_object_at_the_end_of_a_path_in_a_kept_value(kept_value, path_to_the_list), new_item)

  def read_a_kept_value_as_json_text(self, kept_value: JavascriptReference) -> str:
    return self.session.show(kept_value)["json_text"]

  def compute_the_encrypted_tally(self, election_parameters: Any, ballots: Sequence[Any]) -> List[Dict[str, str]]:
    return self._call("compute_the_encrypted_tally", options={"election_parameters": election_parameters, "ballots": list(ballots)})

  def make_the_decryption_share_of_one_authority(self, election_parameters: Any, key_share: KeyShare, encrypted_tally: Any) -> Dict[str, Any]:
    native_share = self.session.new("shamir", "ShamirShareOfTheDisclosureAgentSecret", arguments=[AsBigInt(key_share.index), AsBigInt(key_share.share_scalar)])
    try:
      return self._call("make_the_decryption_share_of_one_authority", options={"election_parameters": election_parameters, "key_share": native_share, "encrypted_tally": encrypted_tally})
    finally:
      self.session.release([native_share])

  def check_a_decryption_share(self, election_parameters: Any, encrypted_tally: Any, decryption_share: Any) -> Optional[str]:
    return self._call("check_a_decryption_share", options={"election_parameters": election_parameters, "encrypted_tally": encrypted_tally, "decryption_share": decryption_share})

  def combine_the_decryption_shares_into_the_counts(self, election_parameters: Any, encrypted_tally: Any, decryption_shares: Sequence[Any], largest_possible_count: int) -> List[int]:
    return self._call("combine_the_decryption_shares_into_the_counts", options={
      "election_parameters": election_parameters, "encrypted_tally": encrypted_tally, "decryption_shares": list(decryption_shares), "largest_possible_count": largest_possible_count})

  def publish_the_result(self, election_parameters: Any, bulletin_entries: Sequence[Any], decryption_shares: Sequence[Any], keep_the_result_so_that_the_gate_can_read_it_after_altering_the_shares: bool = False) -> Any:
    """With the flag the result stays in the Node process and the gate receives a reference to it (read it with `read_a_kept_value_as_json_text`); without it the gate receives a copy, as usual.
    The shares may be references to objects kept in Node (a list of them), which the gate alters after the call."""
    return self._call("publish_the_result", options={"election_parameters": election_parameters, "bulletin_entries": list(bulletin_entries), "decryption_shares": list(decryption_shares)},
                      keep_the_object_result_in_node_and_return_its_reference=keep_the_result_so_that_the_gate_can_read_it_after_altering_the_shares)

  def audit_the_published_result(self, election_parameters: Any, bulletin_entries: Sequence[Any], published_result: Any, world_of_the_voting_rights: Any = None, verifier_origin: Optional[str] = None,
                                 now_unix_seconds: Optional[int] = None, minimum_list_size: Optional[int] = None, maximum_root_age_in_seconds: Optional[int] = None) -> AuditVerdictOfOneLanguage:
    """The two limits are given to the audit only when the caller names them (so that a gate can see that the audit passes them on to the R3 verifier)."""
    options: Dict[str, Any] = {"election_parameters": election_parameters, "bulletin_entries": list(bulletin_entries), "published_result": published_result}
    if world_of_the_voting_rights is not None:
      options["trusted_signed_list_roots"] = self.trusted_roots_of(world_of_the_voting_rights)
      options["verifier_origin"] = verifier_origin
      options["now_unix_seconds"] = now_unix_seconds
    if minimum_list_size is not None:
      options["minimum_list_size"] = minimum_list_size
    if maximum_root_age_in_seconds is not None:
      options["maximum_root_age_in_seconds"] = maximum_root_age_in_seconds
    verdict = self._call("audit_the_published_result", options=options)
    return AuditVerdictOfOneLanguage(verdict["is_correct"], verdict["reason_code"], verdict["counts"])


MODULE_PATHS_OF_THE_JAVASCRIPT_SESSION = {
  "r11": "recipes/r11-secret-ballot/javascript/secret_ballot.mjs",
  "signed_roots": "javascript/src/core/signed_root_records.mjs",
  "registries": "javascript/src/core/single_use_challenge_registry.mjs",
  "shamir": "javascript/src/disclosure/shamir_shares_of_the_disclosure_agent_secret_with_partial_box_openings.mjs"}
