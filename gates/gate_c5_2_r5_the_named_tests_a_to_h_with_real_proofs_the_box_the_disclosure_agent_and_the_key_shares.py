"""Phase 5 gate C5.2 THE EIGHT NAMED TESTS OF R5 "Break-Glass Seal" (DECISIONS F49 (5)), each run through the library's own public functions with REAL Groth16 proofs where a proof is part of
the test: (a) the identifier number is lossless, (b) the Disclosure Agent opens a box to the sealed identifier, (c) the relying party cannot, (d) another key opens it to nothing, (e) a key
that is not in the prime-order subgroup is refused by the prover, the verifier and every opener, (f) two boxes of one agent differ and the library never reuses the box randomness, (g) every
request to the Disclosure Agent is recorded in a hash chain whose tampering is detected and a refused request does not open the box, (h) t of n key share holders open a box, t - 1 of them do
not, and the secret is never rebuilt.
RUN PRECONDITIONS: `npm ci` done; project virtualenv python (.venv312/bin/python); parameters built (`make parameters`: parameters/r5-sealed-identifier-for-disclosure-agent). No network.

The world is made with the REAL List Publisher (a sealed list; the entries are made by the publisher from the enrollment commitment and the identifier of the credential), the agents' presentations
are made by the recipe's own public create function and judged by its own public verify function, and the boxes are opened by the library's own Disclosure Agent class. What this file writes
itself (never taken from the library it tests): the identifier encoding (from the grammar of draft-drake-agent-identity-registry-06 section 3.1, with its own copy of the consonants), the curve
arithmetic that makes the bad points (tools/phase5_gate_helpers.py), the Lagrange interpolation that checks the shares, and the hash chain formula that checks the log (core/public_log_chain.py doc string).

Checks -- GATED vs REPORTED:
  1. (a) the identifier number is lossless: GATED -- the longest identifier of the grammar (41 characters), the first and the last of both namespaces, 10,000 random identifiers and the
     neighbourhood of every carry boundary give the number of this file's own encoding and come back as the same text; every number the library refuses (reserved namespace code, too large,
     negative, bool, float, text, None) and every text it refuses (handles, other namespaces, upper case, vowels, wrong group sizes, trailing white space, look-alike letters) is a ValueError.
  2. (b) (c) (d) three REAL presentations (the longest global identifier, the longest test identifier, a random one): each verifies, its box opens in the Disclosure Agent to exactly the sealed
     identifier; the relying party's result has no identifier member and none of the forms of the identifier is in the presentation or the result; 56 other keys (50 random, d + 1, d - 1, 1,
     l - 1, d xor 1, 2 d) open the box to nothing (SealedBoxDoesNotOpenToAValidIdentifierNumber); the same presentation presented a second time is rejected as challenge_already_used.
  3. (e) 17 kinds of bad points (the neutral point, the point of order 2, six points of order 4 or 8, seven mixed points, a point off the curve, a point with a non-canonical coordinate), each
     checked here by this file's own arithmetic: as the key of the Disclosure Agent the prover refuses before the engine is called, the verifier raises ValueError (its configuration), the sealing
     function refuses; as the ephemeral key R of a box every opener (one key, a key share, the Disclosure Agent) refuses; THE SMALL-SUBGROUP ATTACK: 85 boxes in 15 families are crafted (one box
     for each shared point that a small-order R could lead to; this file's own copy of the box relation), and the control shows that in each family exactly one box WOULD open in an opener that
     does not check R, while the real openers open none; a REAL presentation made for another key is rejected as disclosure_agent_key_mismatch, and with the policy key written into its key
     member it is rejected as proof_invalid (the proof binds the key); a REAL proof whose public signal was changed after proving (a circuit and a library that disagree) is refused by the
     prover as circuit_outputs_differ_from_the_relation.
  4. (f) 200 presentations made with an engine that records the circuit input and then crashes: 200 different ephemeral secrets, each in [1, l - 1]; two REAL presentations of one agent have
     different boxes, the same nickname and the same opened identifier; two REAL presentations made with the same ephemeral secret have the same box (the library never reuses r by itself, and
     an agent that did would be linkable); r = 0, l, l + 1, -1 and 2^253 are refused before proving.
  5. (g) the Disclosure Agent's rules, 9 requests: granted and opened, refused (no evidence), the policy raises, the policy returns the wrong type, malformed box, box for another key, box
     with a bad R, a second real box, and a log that cannot be appended to (nothing is returned and nothing is added); every one but the last is in the log with the right decision, the
     opener is called only for the granted ones, the log verifies as an unbroken chain whose hashes equal this file's own formula, and 27 tamperings (changed field, dropped, swapped, repeated,
     one entry re-hashed, cut back and continued, dropped with new hashes so only the gap shows, backwards time, extra or missing member of a record and of an entry, a sequence number
     written as true or as another number with nothing else changed, a previous_entry_hash member changed alone, a granted record without an identifier, a refused record with one, a wrong
     first hash, and seven breaches of the format of one member) are each detected; a rewrite
     of the last entries with correct hashes passes the chain check and is detected only by the hash that an auditor kept (the documented limit); a request with a requester text of 5000
     characters and a policy reason of 5000 characters is recorded with both cut to 500 characters and the whole log still verifies (a mutation run found this untested).
  6. (h) the key share holders: for (t, n) = (2, 3), (3, 5) and (4, 7) every set of t holders opens a REAL box to the sealed identifier, every set of t - 1 holders with the threshold t does
     not open it (and with the threshold lowered to t - 1 the box still does not open), the shares are what this file's own Lagrange interpolation rebuilds from any t of them and not from
     t - 1, the partial openings equal this file's own multiplication, no share appears in a repr, and nothing in the library but the function for the key ceremony and for tests rebuilds the secret.
  7. negative controls: GATED -- the scanner for the forms of an identifier finds a planted identifier, a planted number and nothing in clean text; the hash formula of this file is sensitive
     to the record; the counting double is counted; the number of subsets enumerated is the binomial coefficient.

Artifact: evidence/phase_c5_2_r5_named_tests.json
Approximate runtime: 4-6 minutes (about 12 real proofs of about 3 s each, about 9 real verifications of about 1.4 s each).
"""
import atexit
import copy
import hashlib
import inspect
import itertools
import json
import math
import random
import re
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, NamedTuple, Sequence, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "python"))
sys.path.insert(0, str(PROJECT_ROOT / "tools"))
import dev_toolchain as toolchain  # noqa: E402
import phase2_test_world_builder as world_builder  # noqa: E402
import phase5_gate_helpers as helpers  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.baby_jubjub_embedded_curve_arithmetic import derive_public_key_point_from_canonical_secret_scalar  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.bn254_field_and_baby_jubjub_constants import BABY_JUBJUB_PRIME_SUBGROUP_ORDER_L, BN254_SCALAR_FIELD_PRIME  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.poseidon_hash_over_bn254_scalar_field import poseidon_hash_of_field_elements  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.protocol_conventions_and_encodings import encode_field_element_as_wire_text  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.sealed_identifiers_and_boxes_for_the_disclosure_agent import (  # noqa: E402
  EXCLUSIVE_UPPER_BOUND_OF_AN_IDENTIFIER_NUMBER, SealedBoxDoesNotOpenToAValidIdentifierNumber, SealedIdentifierBox, compute_the_box_that_seals_an_identifier_number_to_the_disclosure_agent_key,
  convert_box_to_wire_texts, convert_canonical_identifier_text_to_identifier_number, convert_identifier_number_to_canonical_identifier_text, convert_wire_texts_to_box,
  open_the_box_with_the_disclosure_agent_secret_scalar)
from airs_zero_knowledge_privacy_recipes.core.single_use_challenge_registry import SingleUseChallengeRegistryHeldInProcessMemory  # noqa: E402
from airs_zero_knowledge_privacy_recipes.disclosure.disclosure_agent_that_opens_sealed_boxes_and_records_every_request_in_a_hash_chain import (  # noqa: E402
  BoxCannotBeOpenedBecauseNotEnoughKeyShareHoldersAnswered, BoxOpeningByCombiningPartialOpeningsOfKeyShareHolders, BoxOpeningWithOneSecretKey,
  DisclosureAgentThatOpensSealedBoxesOnlyWhenItsConditionsAreMetAndRecordsEveryRequest, DisclosureDecision, DisclosureLogChainBroken, DisclosureRequestLogHeldInProcessMemory,
  KeyShareHolderThatAnswersWithPartialOpenings, RECORD_FORMAT_TEXT, verify_disclosure_request_log_entries_form_an_unbroken_chain_or_raise)
from airs_zero_knowledge_privacy_recipes.disclosure.shamir_shares_of_the_disclosure_agent_secret_with_partial_box_openings import (  # noqa: E402
  ShamirShareOfTheDisclosureAgentSecret, compute_the_partial_opening_of_a_box_with_one_key_share, split_the_secret_into_shamir_shares_for_a_threshold_of_parties)
from airs_zero_knowledge_privacy_recipes.presentations.list_membership_presentations import PresentationCannotBeCreated, get_default_groth16_generation_engine  # noqa: E402
from airs_zero_knowledge_privacy_recipes.proving.proof_engine_interfaces import Groth16ProofAndPublicSignals, Groth16ProofGenerationEngine  # noqa: E402

RANDOM_SEED = 20261223
P = BN254_SCALAR_FIELD_PRIME
L = BABY_JUBJUB_PRIME_SUBGROUP_ORDER_L
THE_GATES_OWN_COPY_OF_THE_CONSONANTS = helpers.THIS_GATES_OWN_COPY_OF_THE_CONSONANTS_OF_THE_IDENTIFIER_GRAMMAR
THE_GATES_OWN_NAMESPACE_CODES = {"global": 0, "test": 1}
_CONSONANT_CLASS = "[" + THE_GATES_OWN_COPY_OF_THE_CONSONANTS + "]"
THE_GATES_OWN_PATTERN_OF_A_CANONICAL_IDENTIFIER = re.compile("urn:aid:(global|test):id-(" + _CONSONANT_CLASS + "{5})-(" + _CONSONANT_CLASS + "{5})-(" + _CONSONANT_CLASS + "{5})-(" + _CONSONANT_CLASS + "{5})")
CONTEXT_OF_THE_RUN: Dict[str, Any] = {}  # what a check makes for the checks after it (the world and the real presentations are made once)
NUMBER_OF_RANDOM_IDENTIFIERS_IN_CHECK_1 = 10_000
NUMBER_OF_PRESENTATIONS_THAT_ONLY_RECORD_THE_CIRCUIT_INPUT = 200
THRESHOLD_AND_NUMBER_OF_PARTIES_OF_THE_KEY_SHARE_SETS = ((2, 3), (3, 5), (4, 7))
NAME_OF_THE_FUNCTION_THAT_REBUILDS_THE_SECRET = "combine_shamir_shares_into_the_secret_for_the_key_ceremony_or_tests_only"
CHECK_INDEX_OF_THE_CHECK_THAT_IS_RUNNING_NOW = 0
# the label texts of the box relation (DECISIONS F49), read from the specification file as gate C5.1 reads them; the mask of a shared point S is H(label seal_stream, H(label seal_key, Sx, Sy))
THE_GATES_OWN_LABEL_TEXT_BY_NAME = {entry["name"]: entry["label_text"] for entry in json.loads((PROJECT_ROOT / "spec" / "hash_domain_separation_labels.json").read_text(encoding="utf-8"))["labels"]}
THE_GATES_OWN_LABEL_NUMBER_OF_SEAL_KEY = int.from_bytes(THE_GATES_OWN_LABEL_TEXT_BY_NAME["seal_key"].encode("ascii"), "big")
THE_GATES_OWN_LABEL_NUMBER_OF_SEAL_STREAM = int.from_bytes(THE_GATES_OWN_LABEL_TEXT_BY_NAME["seal_stream"].encode("ascii"), "big")


def print_check_banner(check_index, check_count, description):
  global CHECK_INDEX_OF_THE_CHECK_THAT_IS_RUNNING_NOW
  CHECK_INDEX_OF_THE_CHECK_THAT_IS_RUNNING_NOW = check_index
  print(f"[{check_index}/{check_count}] {description} ...")


# ------------------------------------------------------------------------------------------------------------------------------------------------ what this file writes itself
def compute_the_identifier_number_from_the_grammar_with_this_gates_own_encoding(canonical_identifier_text: str) -> int:
  match = THE_GATES_OWN_PATTERN_OF_A_CANONICAL_IDENTIFIER.fullmatch(canonical_identifier_text)
  if match is None:
    raise AssertionError(f"this gate's own pattern does not accept {canonical_identifier_text!r}")
  consonant_number = 0
  for consonant in "".join(match.group(group_number) for group_number in (2, 3, 4, 5)):
    consonant_number = consonant_number * 19 + THE_GATES_OWN_COPY_OF_THE_CONSONANTS.index(consonant)
  return 8 * consonant_number + THE_GATES_OWN_NAMESPACE_CODES[match.group(1)]


def make_the_text_of_an_identifier(namespace: str, twenty_consonants: str) -> str:
  return helpers.make_canonical_identifier_text_from_namespace_and_twenty_consonants(namespace, twenty_consonants)


def require_a_value_error_from(description: str, function_to_call, *arguments) -> None:
  try:
    function_to_call(*arguments)
  except ValueError:
    return
  except Exception as other_problem:  # noqa: BLE001 -- anything but ValueError is a defect of what is tested
    raise AssertionError(f"{description}: expected ValueError, got {type(other_problem).__name__}: {other_problem}")
  raise AssertionError(f"{description}: expected ValueError, but the call returned")


def make_every_form_of_an_identifier_that_must_not_reach_a_relying_party(canonical_identifier_text: str) -> List[str]:
  """The forms by which an identifier could be read out of what a relying party holds: the text, its twenty consonants, the identifier number in decimal, in lower and upper case hexadecimal
  and as the library's wire text of a field element. Forms shorter than 16 characters are left out (the number 0 of the first global identifier would be found in any text)."""
  number = compute_the_identifier_number_from_the_grammar_with_this_gates_own_encoding(canonical_identifier_text)
  consonants = canonical_identifier_text.split(":id-")[1].replace("-", "")
  every_form = [canonical_identifier_text, consonants, str(number), format(number, "x"), format(number, "X"), format(number, "064x"), encode_field_element_as_wire_text(number)]
  return [form for form in every_form if len(form) >= 16]


def find_the_forms_of_an_identifier_in_a_text(canonical_identifier_text: str, text_that_a_relying_party_holds: str) -> List[str]:
  return [form for form in make_every_form_of_an_identifier_that_must_not_reach_a_relying_party(canonical_identifier_text) if form in text_that_a_relying_party_holds]


def compute_the_lagrange_coefficients_at_zero_with_this_gates_own_arithmetic(party_indexes: Sequence[int]) -> List[int]:
  coefficients = []
  for index in party_indexes:
    numerator, denominator = 1, 1
    for other_index in party_indexes:
      if other_index != index:
        numerator = numerator * (0 - other_index) % L
        denominator = denominator * (index - other_index) % L
    coefficients.append(numerator * pow(denominator, L - 2, L) % L)
  return coefficients


def interpolate_at_zero_with_this_gates_own_arithmetic(shares: Sequence[ShamirShareOfTheDisclosureAgentSecret]) -> int:
  coefficients = compute_the_lagrange_coefficients_at_zero_with_this_gates_own_arithmetic([share.index for share in shares])
  return sum(coefficient * share.share_scalar for coefficient, share in zip(coefficients, shares)) % L


def compute_the_entry_hash_with_this_gates_own_formula(previous_entry_hash_hexadecimal: str, sequence_number: int, record: Dict[str, Any]) -> str:
  """core/public_log_chain.py doc string: SHA-256( previous hash (32 octets) || sequence number (8 octets, big endian) || canonical JSON of the record: members sorted, no white space, ASCII )."""
  canonical_record_octets = json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
  return hashlib.sha256(bytes.fromhex(previous_entry_hash_hexadecimal) + sequence_number.to_bytes(8, "big") + canonical_record_octets).hexdigest()


def rehash_the_entries_from_this_one_on(entries: List[Dict[str, Any]], first_position_to_rehash: int, empty_log_hash: str = "00" * 32) -> None:
  """What an attacker does who changed the entry at `first_position_to_rehash` and wants the chain to look whole: the hashes of that entry and of every entry after it are made again."""
  for position in range(first_position_to_rehash, len(entries)):
    entry = entries[position]
    entry["previous_entry_hash"] = empty_log_hash if position == 0 else entries[position - 1]["entry_hash"]
    entry["entry_hash"] = compute_the_entry_hash_with_this_gates_own_formula(entry["previous_entry_hash"], entry["sequence_number"], entry["record"])


class BoxOpeningMethodThatCountsHowOftenItIsCalled:
  """A double AROUND the opening method that a Disclosure Agent is given (the agent is the component under test): it counts the calls and passes every one on."""

  def __init__(self, real_opening_method: Any) -> None:
    self._real_opening_method = real_opening_method
    self.number_of_calls = 0

  def open_the_box_to_an_identifier_number(self, box: SealedIdentifierBox) -> int:
    self.number_of_calls += 1
    return self._real_opening_method.open_the_box_to_an_identifier_number(box)


class RequestLogThatCanBeToldToFailWhenAppending(DisclosureRequestLogHeldInProcessMemory):
  """A double AROUND the log that a Disclosure Agent is given: the real in-memory log, except that appending raises while `appending_fails` is True."""

  def __init__(self) -> None:
    super().__init__()
    self.appending_fails = False

  def append_record_and_return_the_new_entry(self, record: Dict[str, Any]) -> Dict[str, Any]:
    if self.appending_fails:
      raise OSError("simulated: the log's storage is full")
    return super().append_record_and_return_the_new_entry(record)


class KeyShareHolderThatIsAway:
  """A holder that cannot be reached (a double for the parties of a threshold Disclosure Agent): asking it for a partial opening raises."""

  def compute_partial_opening(self, box_ephemeral_public_key: Any) -> Any:
    raise ConnectionError("simulated: this key share holder is away")


# ------------------------------------------------------------------------------------------------------------------------------------------------------ the world and the real proofs
def make_the_world_and_the_real_presentations_once() -> Dict[str, Any]:
  if "world" in CONTEXT_OF_THE_RUN:
    return CONTEXT_OF_THE_RUN
  world = helpers.build_sealed_world("c5-2-the-named-tests")
  atexit.register(helpers.remove_the_world, world)  # the mutation meta-test imports this file and never calls main(): the directory is removed however the process ends
  CONTEXT_OF_THE_RUN["world"] = world
  registry = SingleUseChallengeRegistryHeldInProcessMemory()
  CONTEXT_OF_THE_RUN["challenge_registry"] = registry
  real_presentations = []
  for agent_index in (0, 2, 4):
    agent = world.agents[agent_index]
    challenge = helpers.make_fresh_challenge_wire_text()
    started = time.time()
    presentation = helpers.create_presentation_with_the_recipe_function(world, agent, challenge)
    seconds_to_create = time.time() - started
    started = time.time()
    result = helpers.verify_presentation_with_the_recipe_function(world, presentation, challenge, challenge_registry=registry)
    seconds_to_verify = time.time() - started
    real_presentations.append({"agent": agent, "challenge": challenge, "presentation": presentation, "result": result, "seconds_to_create": seconds_to_create,
                               "seconds_to_verify": seconds_to_verify})
  CONTEXT_OF_THE_RUN["real_presentations"] = real_presentations
  return CONTEXT_OF_THE_RUN


def get_the_real_box_of_a_real_presentation_and_the_number_it_must_open_to(real_presentation_number: int) -> Tuple[SealedIdentifierBox, int, str]:
  context = make_the_world_and_the_real_presentations_once()
  real = context["real_presentations"][real_presentation_number]
  return (convert_wire_texts_to_box(real["result"].box), compute_the_identifier_number_from_the_grammar_with_this_gates_own_encoding(real["agent"].canonical_identifier_text),
          real["agent"].canonical_identifier_text)


def compute_the_mask_of_a_shared_point_with_this_gates_own_relation(shared_point: Tuple[int, int]) -> int:
  box_key = poseidon_hash_of_field_elements([THE_GATES_OWN_LABEL_NUMBER_OF_SEAL_KEY, shared_point[0], shared_point[1]])
  return poseidon_hash_of_field_elements([THE_GATES_OWN_LABEL_NUMBER_OF_SEAL_STREAM, box_key])


class BoxesCraftedForOneEphemeralKeyOfSmallOrderPartOneForEachSharedPointItCouldMake(NamedTuple):
  description: str
  ephemeral_public_key: Tuple[int, int]
  boxes_one_for_each_possible_shared_point: List[SealedIdentifierBox]
  shared_point_that_the_secret_of_the_disclosure_agent_makes_of_it: Tuple[int, int]
  number_of_these_boxes_that_an_opener_without_any_check_of_r_opens_to_the_identifier: int


def craft_the_boxes_of_the_small_subgroup_attack(honest_key: Tuple[int, int], disclosure_agent_secret_scalar: int, identifier_number: int) -> List[BoxesCraftedForOneEphemeralKeyOfSmallOrderPartOneForEachSharedPointItCouldMake]:
  """THE ATTACK ON AN OPENER THAT DOES NOT CHECK R. Whoever makes a box chooses its ephemeral key R. If R has a part of small order (order 2, 4 or 8, or R is the neutral point), the shared point
  S = d * R depends on the secret d of the Disclosure Agent only modulo that order, and the maker of the box can write one box for each shared point that S could be: exactly one of them opens,
  and which one it is tells the maker d modulo the order (for the neutral point: nothing leaks, but the box opens for ANY key: nobody can tell who could read it). Each box here is crafted that
  way, with this gate's own copy of the relation. The openers of the library must refuse every one of them, and this function proves that the attack WORKS against an opener that does not check R
  (it computes d * R with this gate's own arithmetic and counts the boxes that then open to the identifier: exactly one per ephemeral key)."""
  points_by_order = helpers.find_the_eight_points_of_the_small_order_subgroup_grouped_by_their_order(L)
  crafted: List[BoxesCraftedForOneEphemeralKeyOfSmallOrderPartOneForEachSharedPointItCouldMake] = []

  def make_the_boxes_for_these_possible_shared_points(description: str, ephemeral_public_key: Tuple[int, int], possible_shared_points: List[Tuple[int, int]]) -> None:
    true_shared_point = helpers.multiply_a_point_by_a_non_negative_integer_by_double_and_add(ephemeral_public_key, disclosure_agent_secret_scalar)
    if true_shared_point not in possible_shared_points:
      raise AssertionError(f"the shared point of '{description}' is not among the shared points that the boxes were crafted for")
    if len(set(possible_shared_points)) != len(possible_shared_points):
      raise AssertionError(f"'{description}': two of the possible shared points are the same")
    boxes = [SealedIdentifierBox(ephemeral_public_key, (identifier_number + compute_the_mask_of_a_shared_point_with_this_gates_own_relation(point)) % P) for point in possible_shared_points]
    mask_of_the_true_shared_point = compute_the_mask_of_a_shared_point_with_this_gates_own_relation(true_shared_point)
    number_opened_by_an_opener_without_a_check = sum(1 for box in boxes if (box.masked_identifier_number - mask_of_the_true_shared_point) % P == identifier_number)
    crafted.append(BoxesCraftedForOneEphemeralKeyOfSmallOrderPartOneForEachSharedPointItCouldMake(description, ephemeral_public_key, boxes, true_shared_point, number_opened_by_an_opener_without_a_check))

  for order in (1, 2, 4, 8):
    for index_within_order, small_order_point in enumerate(points_by_order[order]):
      multiples_of_the_point = [helpers.multiply_a_point_by_a_non_negative_integer_by_double_and_add(small_order_point, multiplier) for multiplier in range(order)]
      make_the_boxes_for_these_possible_shared_points(f"R is a point of order {order} (number {index_within_order + 1} of {len(points_by_order[order])})", small_order_point, multiples_of_the_point)
  # R = r * Base8 + T: the shared point d * R = r * K + (d mod order of T) * T, and the maker of the box knows r and the key K
  ephemeral_secret_of_the_attacker = 0x5ca1ab1e0ddba11 % L
  ephemeral_key_of_the_attacker = derive_public_key_point_from_canonical_secret_scalar(ephemeral_secret_of_the_attacker)
  shared_point_of_the_honest_part = helpers.multiply_a_point_by_a_non_negative_integer_by_double_and_add(honest_key, ephemeral_secret_of_the_attacker)
  for order in (2, 4, 8):
    for index_within_order, small_order_point in enumerate(points_by_order[order]):
      mixed_ephemeral_key = helpers.add_two_points_by_the_twisted_edwards_group_law(ephemeral_key_of_the_attacker, small_order_point)
      possible_shared_points = [helpers.add_two_points_by_the_twisted_edwards_group_law(
        shared_point_of_the_honest_part, helpers.multiply_a_point_by_a_non_negative_integer_by_double_and_add(small_order_point, multiplier)) for multiplier in range(order)]
      make_the_boxes_for_these_possible_shared_points(f"R is an honest ephemeral key plus a point of order {order} (number {index_within_order + 1} of {len(points_by_order[order])})",
                                                      mixed_ephemeral_key, possible_shared_points)
  return crafted


class EngineThatChangesOnePublicSignalOfTheRealProof(Groth16ProofGenerationEngine):
  """Wraps the real proof engine and returns its proof with ONE public signal changed: a circuit and a library that disagree about the relation. The prover must never hand such a presentation out."""

  def __init__(self, index_of_the_public_signal_to_change: int) -> None:
    self._real_engine = get_default_groth16_generation_engine()
    self._index_of_the_public_signal_to_change = index_of_the_public_signal_to_change
    self.number_of_calls = 0

  def generate_groth16_proof_from_circuit_input(self, circuit_artifact_paths, circuit_input) -> Groth16ProofAndPublicSignals:
    self.number_of_calls += 1
    real_result = self._real_engine.generate_groth16_proof_from_circuit_input(circuit_artifact_paths, circuit_input)
    public_signal_texts = [str(text) for text in real_result.public_signals_as_decimal_strings]
    public_signal_texts[self._index_of_the_public_signal_to_change] = str((int(public_signal_texts[self._index_of_the_public_signal_to_change]) + 1) % P)
    return Groth16ProofAndPublicSignals(real_result.proof_in_snarkjs_json_form, public_signal_texts)


# ================================================================================================================================================================== check 1 (a)
def run_check_1_the_identifier_number_is_lossless(evidence: Dict[str, Any], check_count: int) -> None:
  print_check_banner(1, check_count, "(a) the identifier number is lossless; what is not an identifier number or an identifier text is a ValueError")
  alphabet = THE_GATES_OWN_COPY_OF_THE_CONSONANTS
  first_consonants, last_consonants = alphabet[0] * 20, alphabet[-1] * 20
  extremes = {}
  for namespace in ("global", "test"):
    for name, consonants in (("first", first_consonants), ("last", last_consonants)):
      text = make_the_text_of_an_identifier(namespace, consonants)
      expected_number = 8 * (0 if name == "first" else 19 ** 20 - 1) + THE_GATES_OWN_NAMESPACE_CODES[namespace]
      if compute_the_identifier_number_from_the_grammar_with_this_gates_own_encoding(text) != expected_number:
        raise AssertionError(f"this gate's own encoding of the {name} {namespace} identifier is not {expected_number}")
      if convert_canonical_identifier_text_to_identifier_number(text) != expected_number:
        raise AssertionError(f"the library's number of the {name} {namespace} identifier {text} is not {expected_number}")
      if convert_identifier_number_to_canonical_identifier_text(expected_number) != text:
        raise AssertionError(f"the library does not turn the number of the {name} {namespace} identifier back into {text}")
      if not expected_number < 2 ** 88 < P:
        raise AssertionError("an identifier number must be below 2^88 and so below the field prime")
      extremes[f"{name}_{namespace}"] = {"text": text, "number": expected_number}
  longest_text = extremes["last_global"]["text"]
  if len(longest_text) != 41 or len(extremes["last_test"]["text"]) != 39:
    raise AssertionError("the longest identifier of the grammar must have 41 characters (global) and the longest test identifier 39")
  if len(str(extremes["last_global"]["number"])) > 27:
    raise AssertionError("an identifier number has at most 27 decimal digits")
  print(f"      first and last identifier of both namespaces round-trip; the longest identifier has {len(longest_text)} characters and the number {extremes['last_global']['number']}")

  random_source = random.Random(RANDOM_SEED)
  seen_numbers = set()
  for _ in range(NUMBER_OF_RANDOM_IDENTIFIERS_IN_CHECK_1):
    text = make_the_text_of_an_identifier(random_source.choice(("global", "test")), "".join(random_source.choice(alphabet) for _ in range(20)))
    expected_number = compute_the_identifier_number_from_the_grammar_with_this_gates_own_encoding(text)
    if convert_canonical_identifier_text_to_identifier_number(text) != expected_number or convert_identifier_number_to_canonical_identifier_text(expected_number) != text:
      raise AssertionError(f"the library's encoding of {text} differs from this gate's own encoding {expected_number}, or does not round-trip")
    seen_numbers.add(expected_number)
  print(f"      {NUMBER_OF_RANDOM_IDENTIFIERS_IN_CHECK_1} random identifiers (both namespaces) equal this gate's own numbers and round-trip; {len(seen_numbers)} different numbers")

  carry_boundaries_tested = 0
  for exponent in range(0, 21):
    for offset in (-2, -1, 0, 1, 2):
      consonant_number = 19 ** exponent + offset
      if not 0 <= consonant_number < 19 ** 20:
        continue
      for namespace_code in (0, 1):
        number = 8 * consonant_number + namespace_code
        text = convert_identifier_number_to_canonical_identifier_text(number)
        if compute_the_identifier_number_from_the_grammar_with_this_gates_own_encoding(text) != number or convert_canonical_identifier_text_to_identifier_number(text) != number:
          raise AssertionError(f"the number {number} (around 19^{exponent}) does not round-trip")
        carry_boundaries_tested += 1
  print(f"      {carry_boundaries_tested} numbers around the carry boundaries 19^0 ... 19^20 round-trip")

  numbers_that_the_library_must_refuse: List[Tuple[str, Any]] = [
    ("the exclusive bound of the identifier numbers", EXCLUSIVE_UPPER_BOUND_OF_AN_IDENTIFIER_NUMBER), ("the bound plus one", EXCLUSIVE_UPPER_BOUND_OF_AN_IDENTIFIER_NUMBER + 1),
    ("2^88", 2 ** 88), ("the field prime minus one", P - 1), ("the field prime", P), ("minus one", -1), ("True (a bool is not an identifier number)", True),
    ("False (a bool is not an identifier number)", False), ("a float", 5.0), ("a text", "5"), ("None", None), ("a list", [5])]
  for namespace_code in range(2, 8):
    for consonant_number in (0, 1, 19 ** 20 - 1, 123456789123456789):
      numbers_that_the_library_must_refuse.append((f"a number with the reserved namespace code {namespace_code}", 8 * consonant_number + namespace_code))
  for description, value in numbers_that_the_library_must_refuse:
    require_a_value_error_from(f"the number refused: {description}", convert_identifier_number_to_canonical_identifier_text, value)
  print(f"      {len(numbers_that_the_library_must_refuse)} numbers that are not identifier numbers are each a ValueError")

  four_groups = "-".join(["bcdfg"] * 4)
  three_groups_and = lambda last_group: "-".join(["bcdfg"] * 3 + [last_group])  # noqa: E731
  texts_that_the_library_must_refuse: List[Tuple[str, Any]] = [
    ("a handle", "urn:aid:global:alice"), ("a handle with the prefix id- but one group", "urn:aid:global:id-bcdfg"), ("another namespace", f"urn:aid:prod:id-{four_groups}"),
    ("no namespace", f"urn:aid::id-{four_groups}"), ("upper-case letters", f"urn:aid:global:id-{'-'.join(['BCDFG'] * 4)}"), ("an upper-case namespace", f"urn:aid:GLOBAL:id-{four_groups}"),
    ("three groups", f"urn:aid:global:id-{'-'.join(['bcdfg'] * 3)}"), ("five groups", f"urn:aid:global:id-{'-'.join(['bcdfg'] * 5)}"),
    ("a group of four", f"urn:aid:global:id-{three_groups_and('bcdf')}"), ("a group of six", f"urn:aid:global:id-{three_groups_and('bcdfgh')}"),
    ("a vowel", f"urn:aid:global:id-{three_groups_and('bcdfa')}"), ("the letter l (not in the alphabet)", f"urn:aid:global:id-{three_groups_and('bcdfl')}"),
    ("the letter y (not in the alphabet)", f"urn:aid:global:id-{three_groups_and('bcdfy')}"), ("a digit", f"urn:aid:global:id-{three_groups_and('bcdf5')}"),
    ("a trailing line feed", f"urn:aid:global:id-{four_groups}\n"), ("a leading space", f" urn:aid:global:id-{four_groups}"), ("a trailing space", f"urn:aid:global:id-{four_groups} "),
    ("a Cyrillic look-alike of c", f"urn:aid:global:id-{three_groups_and('b' + chr(0x0441) + 'dfg')}"), ("a Unicode hyphen after id", f"urn:aid:global:id{chr(0x2010)}{four_groups}"),
    ("no id- prefix", f"urn:aid:global:{four_groups}"), ("the scheme in upper case", f"URN:AID:global:id-{four_groups}"), ("without dashes between the groups", f"urn:aid:global:id-{'bcdfg' * 4}"),
    ("the empty text", ""), ("None", None), ("bytes", f"urn:aid:global:id-{four_groups}".encode()), ("an int", 17)]
  for description, value in texts_that_the_library_must_refuse:
    require_a_value_error_from(f"the text refused: {description}", convert_canonical_identifier_text_to_identifier_number, value)
  print(f"      {len(texts_that_the_library_must_refuse)} texts that are not canonical identifiers are each a ValueError")
  evidence["check_1_identifier_number"] = {"extremes": extremes, "random_identifiers": NUMBER_OF_RANDOM_IDENTIFIERS_IN_CHECK_1, "different_numbers_among_them": len(seen_numbers),
                                            "numbers_around_carry_boundaries": carry_boundaries_tested, "numbers_refused": len(numbers_that_the_library_must_refuse),
                                            "texts_refused": len(texts_that_the_library_must_refuse)}
  print("      PASS")


# ======================================================================================================================================================= check 2 (b) (c) (d)
def run_check_2_the_disclosure_agent_opens_the_relying_party_cannot_and_another_key_opens_nothing(evidence: Dict[str, Any], check_count: int) -> None:
  print_check_banner(2, check_count, "(b) (c) (d) three REAL presentations: the Disclosure Agent opens each box to the sealed identifier, the relying party cannot, another key opens nothing")
  context = make_the_world_and_the_real_presentations_once()
  world = context["world"]
  disclosure_agent_secret = world.disclosure_agent_secret_scalar
  random_source = random.Random(RANDOM_SEED + 2)
  per_presentation_evidence = []
  nicknames = []
  for real in context["real_presentations"]:
    agent, presentation, result = real["agent"], real["presentation"], real["result"]
    if sorted(presentation.keys()) != sorted(["format", "recipe", "list", "list_root", "scope", "challenge", "nickname", "disclosure_agent_public_key", "box", "proof"]):
      raise AssertionError(f"the presentation does not have exactly the ten members of the recipe: {sorted(presentation.keys())}")
    if result.is_valid is not True or result.reason_for_rejection is not None or result.nickname is None or result.box is None:
      raise AssertionError(f"the real presentation of {agent.canonical_identifier_text} was not accepted: {result}")
    nicknames.append(result.nickname)
    expected_number = compute_the_identifier_number_from_the_grammar_with_this_gates_own_encoding(agent.canonical_identifier_text)
    # (b) the Disclosure Agent opens the box to exactly the identifier that was sealed
    opening_method = BoxOpeningMethodThatCountsHowOftenItIsCalled(BoxOpeningWithOneSecretKey(disclosure_agent_secret))
    disclosure_agent = DisclosureAgentThatOpensSealedBoxesOnlyWhenItsConditionsAreMetAndRecordsEveryRequest(
      box_opening_method=opening_method, decide_whether_this_request_may_open_the_box=lambda request: DisclosureDecision(True, "gate C5.2 (b): granted"),
      request_log=DisclosureRequestLogHeldInProcessMemory(), now_unix_seconds_function=lambda: helpers.WORLD_CLOCK_UNIX_SECONDS + 200)
    outcome = disclosure_agent.handle_request_to_open_a_box(box_wire_texts=result.box, evidence_octets=b"gate C5.2 evidence", requester_text="gate C5.2 (b)")
    if outcome.was_opened is not True or outcome.canonical_identifier_text != agent.canonical_identifier_text:
      raise AssertionError(f"(b) the Disclosure Agent did not open the box of {agent.canonical_identifier_text} to it: {outcome}")
    box = convert_wire_texts_to_box(result.box)
    if open_the_box_with_the_disclosure_agent_secret_scalar(box, disclosure_agent_secret) != expected_number:
      raise AssertionError("(b) the opened number is not this gate's own number of the identifier")
    # (c) what the relying party holds
    if result._fields != ("is_valid", "reason_for_rejection", "nickname", "box"):
      raise AssertionError(f"(c) the result of the verification has other members than the four documented ones: {result._fields}")
    text_that_the_relying_party_holds = json.dumps(presentation, sort_keys=True) + "\n" + repr(result)
    forms_found = find_the_forms_of_an_identifier_in_a_text(agent.canonical_identifier_text, text_that_the_relying_party_holds)
    if forms_found:
      raise AssertionError(f"(c) the relying party's presentation or result contains a form of the identifier {agent.canonical_identifier_text}: {forms_found}")
    scanned_forms = make_every_form_of_an_identifier_that_must_not_reach_a_relying_party(agent.canonical_identifier_text)
    if len(scanned_forms) < 5:
      raise AssertionError(f"(c) the scan looked for only {len(scanned_forms)} forms")
    # (d) another key opens the box to nothing
    other_secrets = [random_source.randrange(1, L) for _ in range(50)] + [disclosure_agent_secret + 1, disclosure_agent_secret - 1, 1, L - 1, disclosure_agent_secret ^ 1,
                                                                            2 * disclosure_agent_secret % L]
    other_secrets = [secret for secret in other_secrets if secret != disclosure_agent_secret and 1 <= secret < L]
    for other_secret in other_secrets:
      try:
        opened = open_the_box_with_the_disclosure_agent_secret_scalar(box, other_secret)
      except SealedBoxDoesNotOpenToAValidIdentifierNumber:
        continue
      raise AssertionError(f"(d) a key that is not the Disclosure Agent's opened the box of {agent.canonical_identifier_text} to the number {opened}")
    per_presentation_evidence.append({"identifier": agent.canonical_identifier_text, "seconds_to_create_a_real_proof_and_presentation": round(real["seconds_to_create"], 2),
                                      "seconds_to_verify_it_in_pure_python": round(real["seconds_to_verify"], 2), "forms_of_the_identifier_scanned_for": len(scanned_forms),
                                      "other_keys_tried": len(other_secrets), "opener_calls": opening_method.number_of_calls})
    print(f"      {agent.canonical_identifier_text}: created in {real['seconds_to_create']:.1f} s, verified in {real['seconds_to_verify']:.1f} s; the Disclosure Agent opens it; "
          f"{len(scanned_forms)} forms of it are not in what the relying party holds; {len(other_secrets)} other keys open nothing")
  if len(set(nicknames)) != len(nicknames):
    raise AssertionError("(c) two different agents have the same nickname at this service and period")
  parameter_names_of_the_verify_function = list(inspect.signature(helpers.load_python_r5_module().verify_sealed_identifier_presentation).parameters.keys())
  if any("secret" in name or "share" in name for name in parameter_names_of_the_verify_function):
    raise AssertionError(f"(c) the verify function of the relying party takes a secret or a share: {parameter_names_of_the_verify_function}")
  print(f"      the relying party's verify function takes no secret and no share: {parameter_names_of_the_verify_function}")
  # a presentation that is presented a second time (the same challenge) is rejected: its first verification used the challenge up
  first_real_presentation = context["real_presentations"][0]
  verdict_for_the_second_presentation = helpers.verify_presentation_with_the_recipe_function(
    world, first_real_presentation["presentation"], first_real_presentation["challenge"], challenge_registry=context["challenge_registry"])
  if verdict_for_the_second_presentation.is_valid or verdict_for_the_second_presentation.reason_for_rejection != "challenge_already_used":
    raise AssertionError(f"(c) a presentation that was presented a second time was not rejected as challenge_already_used: {verdict_for_the_second_presentation}")
  print("      the same presentation presented a second time to the same relying party is rejected as challenge_already_used")
  evidence["check_2_the_three_real_presentations"] = {"presentations": per_presentation_evidence, "verify_parameters": parameter_names_of_the_verify_function}
  print("      PASS")


# ============================================================================================================================================================ check 3 (e)
def run_check_3_keys_and_boxes_outside_the_prime_order_subgroup_are_refused_everywhere(evidence: Dict[str, Any], check_count: int) -> None:
  print_check_banner(3, check_count, "(e) a key or a box key outside the prime-order subgroup is refused by the prover, the verifier and every opener; a key other than the policy's is rejected")
  context = make_the_world_and_the_real_presentations_once()
  world = context["world"]
  honest_key = world.disclosure_agent_public_key
  bad_points = helpers.make_the_points_that_no_key_and_no_box_may_be(honest_key, L)
  number_of_mixed_points = sum(1 for bad_point in bad_points if bad_point.the_circuit_would_accept_it_as_a_key)
  if len(bad_points) != 17 or number_of_mixed_points != 7:
    raise AssertionError(f"expected 17 bad points of which 7 mixed ones are accepted by the circuit, got {len(bad_points)} and {number_of_mixed_points}")
  honest_agent = world.agents[0]
  first_real = context["real_presentations"][0]
  engine_that_must_never_be_called = helpers.ProofEngineThatRecordsEveryCallAndCanBeToldToFail()
  an_identifier_number = compute_the_identifier_number_from_the_grammar_with_this_gates_own_encoding(honest_agent.canonical_identifier_text)
  a_share = ShamirShareOfTheDisclosureAgentSecret(1, 123456789)
  for bad in bad_points:
    # the prover refuses BEFORE the engine is called
    try:
      helpers.create_presentation_with_the_recipe_function(world, honest_agent, helpers.make_fresh_challenge_wire_text(), engine=engine_that_must_never_be_called,
                                                           disclosure_agent_public_key=bad.point)
    except PresentationCannotBeCreated as refusal:
      if refusal.reason_code != "disclosure_agent_key_not_acceptable":
        raise AssertionError(f"(e) the prover refused the key '{bad.description}' for another reason: {refusal.reason_code}")
    else:
      raise AssertionError(f"(e) the prover made a presentation for the key '{bad.description}'")
    if engine_that_must_never_be_called.number_of_calls != 0:
      raise AssertionError(f"(e) the prover reached the proof engine with the key '{bad.description}'")
    # the verifier's own policy key must be acceptable: a configuration error is a ValueError, never a verdict on a presentation
    require_a_value_error_from(f"(e) the verifier with the policy key '{bad.description}'", lambda key: helpers.verify_presentation_with_the_recipe_function(
      world, first_real["presentation"], first_real["challenge"], challenge_registry=SingleUseChallengeRegistryHeldInProcessMemory(), disclosure_agent_public_key=key), bad.point)
    # the sealing function refuses
    require_a_value_error_from(f"(e) the sealing function with the key '{bad.description}'", compute_the_box_that_seals_an_identifier_number_to_the_disclosure_agent_key,
                               an_identifier_number, bad.point, 12345)
    # as the R of a box, every opener refuses it (a point that a genuine box cannot have)
    try:
      open_the_box_with_the_disclosure_agent_secret_scalar(SealedIdentifierBox(bad.point, 777), world.disclosure_agent_secret_scalar)
    except SealedBoxDoesNotOpenToAValidIdentifierNumber:
      pass
    else:
      raise AssertionError(f"(e) the one-key opener opened a box whose R is '{bad.description}'")
    require_a_value_error_from(f"(e) the key share opener with R = '{bad.description}'", compute_the_partial_opening_of_a_box_with_one_key_share, bad.point, a_share)
  print(f"      {len(bad_points)} bad points: the prover refuses each before the engine is called ({engine_that_must_never_be_called.number_of_calls} engine calls), the verifier raises ValueError "
        "for each as its policy key, the sealing function refuses each, and the one-key opener and the key share opener refuse each as the R of a box")

  # a Disclosure Agent that is given a box with a bad R records that it did not open, the policy having granted the request
  number_of_boxes_given_to_the_agent = 0
  for bad in bad_points:
    if not all(coordinate < P for coordinate in bad.point):
      continue  # a coordinate that is not a field element cannot even be written as the wire text of a box
    disclosure_agent = DisclosureAgentThatOpensSealedBoxesOnlyWhenItsConditionsAreMetAndRecordsEveryRequest(
      box_opening_method=BoxOpeningWithOneSecretKey(world.disclosure_agent_secret_scalar), decide_whether_this_request_may_open_the_box=lambda request: DisclosureDecision(True, "granted"),
      request_log=DisclosureRequestLogHeldInProcessMemory(), now_unix_seconds_function=lambda: helpers.WORLD_CLOCK_UNIX_SECONDS + 300)
    outcome = disclosure_agent.handle_request_to_open_a_box(box_wire_texts=convert_box_to_wire_texts(SealedIdentifierBox(bad.point, 777)), evidence_octets=b"e", requester_text="gate C5.2 (e)")
    number_of_boxes_given_to_the_agent += 1
    if outcome.was_opened or outcome.canonical_identifier_text is not None:
      raise AssertionError(f"(e) the Disclosure Agent opened a box whose R is '{bad.description}'")
  print(f"      the Disclosure Agent does not open any of {number_of_boxes_given_to_the_agent} boxes with a bad R, although its policy grants them")

  # THE SMALL-SUBGROUP ATTACK on the openers: a box is crafted for every shared point that a small-order R could lead to (see craft_the_boxes_of_the_small_subgroup_attack). With no check of R,
  # exactly one box of each family opens (that is the control: the attack works); with the check, none does.
  crafted_families = craft_the_boxes_of_the_small_subgroup_attack(honest_key, world.disclosure_agent_secret_scalar, an_identifier_number)
  number_of_crafted_boxes = sum(len(family.boxes_one_for_each_possible_shared_point) for family in crafted_families)
  if len(crafted_families) != 15 or number_of_crafted_boxes != 85:
    raise AssertionError(f"expected 15 families of crafted boxes with 85 boxes, got {len(crafted_families)} families and {number_of_crafted_boxes} boxes")
  for family in crafted_families:
    if family.number_of_these_boxes_that_an_opener_without_any_check_of_r_opens_to_the_identifier != 1:
      raise AssertionError(f"(e) the control of the attack failed: '{family.description}': {family.number_of_these_boxes_that_an_opener_without_any_check_of_r_opens_to_the_identifier} of its boxes "
                           "would open to the identifier in an opener that does not check R (it must be exactly one, or the attack is not what this check says it is)")
    require_a_value_error_from(f"(e) the key share opener with the R of the crafted boxes '{family.description}'", compute_the_partial_opening_of_a_box_with_one_key_share,
                               family.ephemeral_public_key, a_share)
    mask_of_the_true_shared_point = compute_the_mask_of_a_shared_point_with_this_gates_own_relation(family.shared_point_that_the_secret_of_the_disclosure_agent_makes_of_it)
    the_box_that_would_open = [box for box in family.boxes_one_for_each_possible_shared_point if (box.masked_identifier_number - mask_of_the_true_shared_point) % P == an_identifier_number]
    for box in family.boxes_one_for_each_possible_shared_point:
      try:
        opened_number = open_the_box_with_the_disclosure_agent_secret_scalar(box, world.disclosure_agent_secret_scalar)
      except SealedBoxDoesNotOpenToAValidIdentifierNumber:
        continue
      raise AssertionError(f"(e) the one-key opener opened a box crafted for '{family.description}' to the number {opened_number}: it leaks the secret of the Disclosure Agent modulo a small order")
    disclosure_agent = DisclosureAgentThatOpensSealedBoxesOnlyWhenItsConditionsAreMetAndRecordsEveryRequest(
      box_opening_method=BoxOpeningWithOneSecretKey(world.disclosure_agent_secret_scalar), decide_whether_this_request_may_open_the_box=lambda request: DisclosureDecision(True, "granted"),
      request_log=DisclosureRequestLogHeldInProcessMemory(), now_unix_seconds_function=lambda: helpers.WORLD_CLOCK_UNIX_SECONDS + 350)
    outcome = disclosure_agent.handle_request_to_open_a_box(box_wire_texts=convert_box_to_wire_texts(the_box_that_would_open[0]), evidence_octets=b"e", requester_text="gate C5.2 (e) attack")
    if outcome.was_opened or outcome.canonical_identifier_text is not None:
      raise AssertionError(f"(e) the Disclosure Agent opened the crafted box that is the one that opens without a check of R: '{family.description}'")
  print(f"      THE SMALL-SUBGROUP ATTACK: {len(crafted_families)} families of crafted boxes ({number_of_crafted_boxes} boxes): in each family exactly one box would open to the identifier in an opener "
        "that does not check R (the control); the one-key opener opens none of them, the key share opener refuses the R of every family, and the Disclosure Agent records the one that would "
        "have opened as not opened")

  # a presentation made for ANOTHER key is not accepted by a verifier whose policy names the honest key
  other_secret = world_builder.derive_test_secret_from_seed_text_and_index("c5-2-the-named-tests|another-disclosure-agent", 0)
  other_key = derive_public_key_point_from_canonical_secret_scalar(other_secret)
  if other_key == honest_key:
    raise AssertionError("the other key is the honest key")
  challenge_for_the_other_key = helpers.make_fresh_challenge_wire_text()
  started = time.time()
  presentation_for_the_other_key = helpers.create_presentation_with_the_recipe_function(world, honest_agent, challenge_for_the_other_key, disclosure_agent_public_key=other_key)
  seconds_to_create = time.time() - started
  registry = SingleUseChallengeRegistryHeldInProcessMemory()
  verdict_for_the_other_key = helpers.verify_presentation_with_the_recipe_function(world, presentation_for_the_other_key, challenge_for_the_other_key, challenge_registry=registry)
  if verdict_for_the_other_key.is_valid or verdict_for_the_other_key.reason_for_rejection != "disclosure_agent_key_mismatch":
    raise AssertionError(f"(e) a presentation sealed to another key was not rejected as disclosure_agent_key_mismatch: {verdict_for_the_other_key}")
  verdict_with_the_other_keys_own_policy = helpers.verify_presentation_with_the_recipe_function(world, presentation_for_the_other_key, challenge_for_the_other_key, challenge_registry=registry,
                                                                                                   disclosure_agent_public_key=other_key)
  if verdict_with_the_other_keys_own_policy.is_valid is not True:
    raise AssertionError(f"(e) the presentation for the other key is not valid for a verifier whose policy names the other key (the control of the mismatch): {verdict_with_the_other_keys_own_policy}")
  relabelled_presentation = copy.deepcopy(presentation_for_the_other_key)
  relabelled_presentation["disclosure_agent_public_key"] = [encode_field_element_as_wire_text(honest_key[0]), encode_field_element_as_wire_text(honest_key[1])]
  verdict_for_the_relabelled_presentation = helpers.verify_presentation_with_the_recipe_function(
    world, relabelled_presentation, challenge_for_the_other_key, challenge_registry=SingleUseChallengeRegistryHeldInProcessMemory())
  if verdict_for_the_relabelled_presentation.is_valid or verdict_for_the_relabelled_presentation.reason_for_rejection != "proof_invalid":
    raise AssertionError(f"(e) a presentation sealed to another key with the policy key written into its key member was not rejected as proof_invalid: {verdict_for_the_relabelled_presentation}")
  print(f"      a REAL presentation sealed to another key (made in {seconds_to_create:.1f} s): rejected as disclosure_agent_key_mismatch by the policy of the honest key, accepted by the policy "
        "of its own key; with the honest key written into its key member: rejected as proof_invalid")
  # a circuit and a library that disagree about the relation (here: a proof whose public signal was changed after proving): the prover never hands out the presentation
  for index_of_the_changed_public_signal in (0, 8):
    engine_that_changes_one_signal = EngineThatChangesOnePublicSignalOfTheRealProof(index_of_the_changed_public_signal)
    try:
      helpers.create_presentation_with_the_recipe_function(world, honest_agent, helpers.make_fresh_challenge_wire_text(), engine=engine_that_changes_one_signal)
    except PresentationCannotBeCreated as refusal:
      if refusal.reason_code != "circuit_outputs_differ_from_the_relation":
        raise AssertionError(f"(e) the prover refused a proof with a changed public signal number {index_of_the_changed_public_signal} for another reason: {refusal.reason_code}")
    else:
      raise AssertionError(f"(e) the prover made a presentation from a proof whose public signal number {index_of_the_changed_public_signal} was changed")
    if engine_that_changes_one_signal.number_of_calls != 1:
      raise AssertionError("(e) the real proof engine was not reached once by the prover (the control of this test)")
  print("      a REAL proof whose public signal number 0 (or number 8) was changed after proving: the prover refuses it as circuit_outputs_differ_from_the_relation")
  evidence["check_3_bad_points"] = {"bad_points": [{"description": bad.description, "the_circuit_would_accept_it_as_a_key": bad.the_circuit_would_accept_it_as_a_key} for bad in bad_points],
                                    "families_of_crafted_boxes_of_the_small_subgroup_attack": len(crafted_families), "crafted_boxes_of_the_small_subgroup_attack": number_of_crafted_boxes,
                                    "engine_calls_by_the_prover_with_a_bad_key": engine_that_must_never_be_called.number_of_calls,
                                    "boxes_with_a_bad_r_given_to_the_disclosure_agent": number_of_boxes_given_to_the_agent,
                                    "reasons_of_the_real_presentation_for_another_key": [verdict_for_the_other_key.reason_for_rejection, verdict_for_the_relabelled_presentation.reason_for_rejection]}
  print("      PASS")


# ============================================================================================================================================================ check 4 (f)
def run_check_4_the_box_randomness_is_fresh_for_every_presentation(evidence: Dict[str, Any], check_count: int) -> None:
  print_check_banner(4, check_count, "(f) two boxes of one agent differ; the library never reuses the box randomness; the same randomness twice gives the same box")
  context = make_the_world_and_the_real_presentations_once()
  world = context["world"]
  agent = world.agents[0]
  recording_engine = helpers.ProofEngineThatRecordsEveryCallAndCanBeToldToFail(numbers_of_the_calls_that_crash=range(1, NUMBER_OF_PRESENTATIONS_THAT_ONLY_RECORD_THE_CIRCUIT_INPUT + 1))
  started = time.time()
  for _ in range(NUMBER_OF_PRESENTATIONS_THAT_ONLY_RECORD_THE_CIRCUIT_INPUT):
    try:
      helpers.create_presentation_with_the_recipe_function(world, agent, helpers.make_fresh_challenge_wire_text(), engine=recording_engine)
    except RuntimeError as crash:
      if "simulated crash while proving" not in str(crash):
        raise
    else:
      raise AssertionError("a presentation was returned by an engine that was told to crash")
  ephemeral_secrets = [int(circuit_input["ephemeral_secret"]) for circuit_input in recording_engine.circuit_inputs_of_every_call]
  if len(ephemeral_secrets) != NUMBER_OF_PRESENTATIONS_THAT_ONLY_RECORD_THE_CIRCUIT_INPUT:
    raise AssertionError(f"(f) the engine recorded {len(ephemeral_secrets)} circuit inputs instead of {NUMBER_OF_PRESENTATIONS_THAT_ONLY_RECORD_THE_CIRCUIT_INPUT}")
  if len(set(ephemeral_secrets)) != len(ephemeral_secrets):
    raise AssertionError("(f) the library used the same ephemeral secret for two presentations")
  if not all(1 <= value < L for value in ephemeral_secrets):
    raise AssertionError("(f) the library drew an ephemeral secret outside 1 .. l - 1")
  if max(ephemeral_secrets) < L // 2 or min(ephemeral_secrets) > L // 2:
    raise AssertionError("(f) the 200 ephemeral secrets are all in one half of the range: not drawn from the whole range")
  print(f"      {len(ephemeral_secrets)} presentations made with an engine that records the circuit input and crashes ({time.time() - started:.1f} s): {len(set(ephemeral_secrets))} different "
        "ephemeral secrets, all in [1, l - 1], both halves of the range used")

  engine_that_must_not_be_reached = helpers.ProofEngineThatRecordsEveryCallAndCanBeToldToFail()
  refused_ephemeral_secrets = (0, L, L + 1, -1, 2 ** 253)
  for bad_ephemeral_secret in refused_ephemeral_secrets:
    try:
      helpers.create_presentation_with_the_recipe_function(world, agent, helpers.make_fresh_challenge_wire_text(), engine=engine_that_must_not_be_reached,
                                                           ephemeral_secret_scalar_for_tests_only=bad_ephemeral_secret)
    except PresentationCannotBeCreated as refusal:
      if refusal.reason_code != "ephemeral_secret_not_canonical":
        raise AssertionError(f"(f) the ephemeral secret {bad_ephemeral_secret} was refused for another reason: {refusal.reason_code}")
    else:
      raise AssertionError(f"(f) a presentation was made with the ephemeral secret {bad_ephemeral_secret}")
  if engine_that_must_not_be_reached.number_of_calls != 0:
    raise AssertionError("(f) the prover reached the proof engine with an ephemeral secret that is not canonical")
  print("      the ephemeral secrets 0, l, l + 1, -1 and 2^253 are refused before proving (ephemeral_secret_not_canonical)")

  registry = context["challenge_registry"]
  fresh_results = []
  for _ in range(2):
    challenge = helpers.make_fresh_challenge_wire_text()
    presentation = helpers.create_presentation_with_the_recipe_function(world, agent, challenge)
    result = helpers.verify_presentation_with_the_recipe_function(world, presentation, challenge, challenge_registry=registry)
    if not result.is_valid:
      raise AssertionError(f"(f) a real presentation was rejected: {result}")
    fresh_results.append(result)
  first_result, second_result = fresh_results
  if first_result.box[0] == second_result.box[0] or first_result.box[2] == second_result.box[2]:
    raise AssertionError("(f) two presentations of one agent have the same R or the same masked identifier: the boxes are linkable")
  if first_result.nickname != second_result.nickname:
    raise AssertionError("(f) the nickname of one agent at one service and period differs between two presentations")
  opened_numbers = {open_the_box_with_the_disclosure_agent_secret_scalar(convert_wire_texts_to_box(result.box), world.disclosure_agent_secret_scalar) for result in fresh_results}
  if opened_numbers != {compute_the_identifier_number_from_the_grammar_with_this_gates_own_encoding(agent.canonical_identifier_text)}:
    raise AssertionError("(f) the two boxes of one agent do not open to the same identifier")
  print("      two REAL presentations of one agent: R and the masked identifier differ, the nickname is the same, both boxes open to the same identifier")

  chosen_ephemeral_secret = 0x1234567890ABCDEF1234567890ABCDEF % L
  same_randomness_results = []
  for _ in range(2):
    challenge = helpers.make_fresh_challenge_wire_text()
    presentation = helpers.create_presentation_with_the_recipe_function(world, agent, challenge, ephemeral_secret_scalar_for_tests_only=chosen_ephemeral_secret)
    result = helpers.verify_presentation_with_the_recipe_function(world, presentation, challenge, challenge_registry=registry)
    if not result.is_valid:
      raise AssertionError(f"(f) a real presentation with a chosen ephemeral secret was rejected: {result}")
    same_randomness_results.append(result)
  if same_randomness_results[0].box != same_randomness_results[1].box:
    raise AssertionError("(f) two presentations with the same ephemeral secret have different boxes")
  if same_randomness_results[0].box in (first_result.box, second_result.box):
    raise AssertionError("(f) the box made with a chosen ephemeral secret equals one made with a random one")
  print("      two REAL presentations made with the same ephemeral secret have the same box (so a library that reused r by itself would make an agent linkable)")
  evidence["check_4_fresh_randomness"] = {"presentations_that_only_recorded_the_circuit_input": len(ephemeral_secrets), "different_ephemeral_secrets": len(set(ephemeral_secrets)),
                                          "refused_ephemeral_secrets": len(refused_ephemeral_secrets), "real_presentations_with_fresh_randomness": 2,
                                          "real_presentations_with_the_same_randomness": 2}
  print("      PASS")


# ============================================================================================================================================================ check 5 (g)
# Texts far longer than a record may hold (the library cuts the requester and the reason to 500 characters; the chain check refuses a record with a longer one, so an entry that kept a long
# text in full would make the whole log impossible to audit). This gate writes the limit itself: 500 (the library's MAXIMUM_CHARACTERS_OF_REQUESTER_AND_REASON_TEXTS, in
# disclosure/disclosure_agent_that_opens_sealed_boxes_and_records_every_request_in_a_hash_chain.py).
THE_MAXIMUM_CHARACTERS_OF_A_REQUESTER_OR_A_REASON_IN_A_RECORD_BY_THIS_GATES_OWN_COPY = 500
THE_LONG_REQUESTER_TEXT_THAT_A_REQUESTER_MAY_GIVE = "gate C5.2 (g): a long requester text " + "q" * 5000
THE_LONG_REASON_THAT_A_POLICY_MAY_GIVE = "a long reason of the policy " + "w" * 5000


def make_the_tamperings_of_the_log_that_each_must_be_detected(entries: List[Dict[str, Any]], another_valid_identifier_text: str) -> List[Tuple[str, List[Dict[str, Any]], bool]]:
  """Returns (description, the tampered entries, whether the entries are those a kept-hash audit continues from entry 8 on) for each tampering; every one is a deep copy."""
  tamperings: List[Tuple[str, List[Dict[str, Any]], bool]] = []

  def fresh_copy() -> List[Dict[str, Any]]:
    return copy.deepcopy(entries)

  copy_1 = fresh_copy()
  copy_1[1]["record"]["reason"] = "a reason that was written afterwards"
  tamperings.append(("the reason of entry 2 is changed", copy_1, False))
  copy_2 = fresh_copy()
  copy_2[0]["record"]["identifier"] = another_valid_identifier_text
  tamperings.append(("the identifier of the granted entry 1 is changed to another valid identifier", copy_2, False))
  copy_3 = fresh_copy()
  del copy_3[1]
  tamperings.append(("entry 2 is dropped", copy_3, False))
  copy_4 = fresh_copy()
  copy_4[1], copy_4[2] = copy_4[2], copy_4[1]
  tamperings.append(("entries 2 and 3 are swapped", copy_4, False))
  copy_5 = fresh_copy()
  copy_5.insert(2, copy.deepcopy(copy_5[1]))
  tamperings.append(("entry 2 is repeated", copy_5, False))
  copy_6 = fresh_copy()
  copy_6[2]["record"]["reason"] = "changed, and only this entry's own hash is made again"
  copy_6[2]["entry_hash"] = compute_the_entry_hash_with_this_gates_own_formula(copy_6[2]["previous_entry_hash"], copy_6[2]["sequence_number"], copy_6[2]["record"])
  tamperings.append(("entry 3 is changed and its own hash is made again, the entries after it are not", copy_6, False))
  copy_7 = fresh_copy()[:7]
  for new_sequence_number in (8, 9):
    new_record = dict(copy_7[0]["record"], decision="refused", identifier=None, reason="a request that the log now shows instead of the one it forgot", request_time=copy_7[-1]["record"]["request_time"] + 1)
    copy_7.append({"sequence_number": new_sequence_number, "previous_entry_hash": copy_7[-1]["entry_hash"], "entry_hash": "", "record": new_record})
    rehash_the_entries_from_this_one_on(copy_7, len(copy_7) - 1)
  tamperings.append(("the last entry is cut off and the log is continued with two new entries (audited from the hash and the number that an auditor kept)", copy_7[7:], True))
  copy_8 = fresh_copy()
  copy_8[4]["record"]["request_time"] = copy_8[3]["record"]["request_time"] - 1
  rehash_the_entries_from_this_one_on(copy_8, 4)
  tamperings.append(("the time of entry 5 goes backwards and the hashes are made again from there", copy_8, False))
  copy_9 = fresh_copy()
  copy_9[3]["record"]["extra_member"] = "x"
  rehash_the_entries_from_this_one_on(copy_9, 3)
  tamperings.append(("a record has a member that the format does not have (hashes made again)", copy_9, False))
  copy_10 = fresh_copy()
  del copy_10[3]["record"]["evidence_digest"]
  rehash_the_entries_from_this_one_on(copy_10, 3)
  tamperings.append(("a record lacks a member of the format (hashes made again)", copy_10, False))
  copy_11 = fresh_copy()
  copy_11[0]["record"]["identifier"] = None
  rehash_the_entries_from_this_one_on(copy_11, 0)
  tamperings.append(("a granted record has no identifier (hashes made again)", copy_11, False))
  copy_12 = fresh_copy()
  copy_12[1]["record"]["identifier"] = another_valid_identifier_text
  rehash_the_entries_from_this_one_on(copy_12, 1)
  tamperings.append(("a refused record holds an identifier (hashes made again)", copy_12, False))
  copy_13 = fresh_copy()
  copy_13[0]["previous_entry_hash"] = "11" * 32
  rehash_the_entries_from_this_one_on(copy_13[:1], 0, empty_log_hash="11" * 32)
  rehash_the_entries_from_this_one_on(copy_13, 1)
  tamperings.append(("the first entry follows a hash that is not the empty log hash (hashes made again)", copy_13, False))
  copy_14 = fresh_copy()
  del copy_14[1]
  rehash_the_entries_from_this_one_on(copy_14, 1)
  tamperings.append(("entry 2 is dropped and the entries after it are given new hashes, so only the gap in the sequence numbers shows it", copy_14, False))
  copy_15 = fresh_copy()
  copy_15[2]["extra_member_of_the_entry"] = 1
  tamperings.append(("an entry has a member that the format does not have", copy_15, False))
  copy_16 = fresh_copy()
  del copy_16[4]["previous_entry_hash"]
  tamperings.append(("an entry lacks a member of the format", copy_16, False))
  copy_17 = fresh_copy()
  copy_17[0]["sequence_number"] = True  # True == 1 and has the same eight octets: only the type check sees it
  tamperings.append(("the sequence number of entry 1 is written as true (the same hash)", copy_17, False))
  copy_18 = fresh_copy()
  copy_18[2]["previous_entry_hash"] = "ab" * 32
  tamperings.append(("the previous_entry_hash member of entry 3 is changed and its entry_hash is not (the hash still fits the true previous entry)", copy_18, False))
  # The verifier works out the hash of an entry from its POSITION, not from the sequence_number member, so the member is checked by one thing only: its comparison with the position. A member
  # that is changed alone (a mutation run found that no tampering here did that) leaves every hash valid; only the comparison sees it.
  copy_19 = fresh_copy()
  copy_19[2]["sequence_number"] = 7
  tamperings.append(("the sequence number of entry 3 is written as 7 (a number, nothing else changed: every hash is still valid)", copy_19, False))
  copy_20 = fresh_copy()
  copy_20[2]["sequence_number"] = 2
  tamperings.append(("the sequence number of entry 3 is written as 2, the number of entry 2 (nothing else changed: every hash is still valid)", copy_20, False))
  # (description, the change of the record, the position of the entry): a negative time is put in the FIRST entry, where no earlier time exists, so that only the rule "a time is not negative"
  # (and not the rule "times never go backwards") can see it
  changes_of_one_member_of_a_record = [
    ("the request time is negative", {"request_time": -5}, 0), ("the requester is longer than 500 characters", {"requester": "r" * 501}, 3), ("the reason is not a text", {"reason": 5}, 3),
    ("the box digest has upper-case digits", {"box_digest": "A" * 64}, 3), ("the evidence digest is one digit short", {"evidence_digest": "a" * 63}, 3),
    ("the decision is not one of the three", {"decision": "maybe"}, 3), ("the format names another version", {"format": RECORD_FORMAT_TEXT + "-and-more"}, 3)]
  for description_of_the_change, change, position_of_the_entry in changes_of_one_member_of_a_record:
    changed_copy = fresh_copy()
    changed_copy[position_of_the_entry]["record"].update(change)
    rehash_the_entries_from_this_one_on(changed_copy, position_of_the_entry)
    tamperings.append((f"{description_of_the_change} in entry {position_of_the_entry + 1} (hashes made again)", changed_copy, False))
  return tamperings


def run_check_5_every_request_is_recorded_in_a_chain_and_a_refused_request_does_not_open(evidence: Dict[str, Any], check_count: int) -> None:
  print_check_banner(5, check_count, "(g) every request to the Disclosure Agent is recorded in a hash chain whose tampering is detected; a refused request does not open the box")
  context = make_the_world_and_the_real_presentations_once()
  world = context["world"]
  real_box_texts_of_agent_a = tuple(context["real_presentations"][0]["result"].box)
  real_box_texts_of_agent_b = tuple(context["real_presentations"][1]["result"].box)
  identifier_a = context["real_presentations"][0]["agent"].canonical_identifier_text
  identifier_b = context["real_presentations"][1]["agent"].canonical_identifier_text
  number_of_agent_a = compute_the_identifier_number_from_the_grammar_with_this_gates_own_encoding(identifier_a)
  other_secret = world_builder.derive_test_secret_from_seed_text_and_index("c5-2-the-named-tests|another-disclosure-agent", 0)
  box_for_another_key_texts = convert_box_to_wire_texts(compute_the_box_that_seals_an_identifier_number_to_the_disclosure_agent_key(
    number_of_agent_a, derive_public_key_point_from_canonical_secret_scalar(other_secret), 424242))
  bad_points = helpers.make_the_points_that_no_key_and_no_box_may_be(world.disclosure_agent_public_key, L)
  point_of_order_8_with_canonical_coordinates = [bad.point for bad in bad_points if "order 8" in bad.description and not bad.the_circuit_would_accept_it_as_a_key][0]
  box_with_a_bad_r_texts = convert_box_to_wire_texts(SealedIdentifierBox(point_of_order_8_with_canonical_coordinates, 777))
  malformed_box_texts = real_box_texts_of_agent_a[:2]

  policy_mode = {"value": "by_evidence"}
  # The evidence text shares no words with the reasons that the policy gives (a reason IS recorded, the evidence must not be): a first run of this gate chose "court order 17" for both and the
  # check "the evidence is not in the log" found the policy's own reason "court order 17 accepted": the premise of the test was wrong, not the library.
  evidence_of_a_valid_request = b"evidence document 7c1e5a3b: signed order number 17 of a judge (this text must never reach the log)"

  def policy_of_the_disclosure_agent(request: Any) -> Any:
    if policy_mode["value"] == "raise":
      raise RuntimeError("the policy is broken")
    if policy_mode["value"] == "wrong_type":
      return None
    if policy_mode["value"] == "long_reason":
      return DisclosureDecision(False, THE_LONG_REASON_THAT_A_POLICY_MAY_GIVE)
    if request.evidence_octets == evidence_of_a_valid_request:
      return DisclosureDecision(True, "the rules of this agent allow this request")
    return DisclosureDecision(False, "no valid evidence")

  clock = itertools.count(helpers.WORLD_CLOCK_UNIX_SECONDS + 1000)
  opening_method = BoxOpeningMethodThatCountsHowOftenItIsCalled(BoxOpeningWithOneSecretKey(world.disclosure_agent_secret_scalar))
  request_log = RequestLogThatCanBeToldToFailWhenAppending()
  disclosure_agent = DisclosureAgentThatOpensSealedBoxesOnlyWhenItsConditionsAreMetAndRecordsEveryRequest(
    box_opening_method=opening_method, decide_whether_this_request_may_open_the_box=policy_of_the_disclosure_agent, request_log=request_log, now_unix_seconds_function=lambda: next(clock))
  # (description, box texts, evidence, policy mode, expected decision, expected identifier, opener calls after the request)
  requests: List[Tuple[str, Sequence[str], bytes, str, str, Any, int]] = [
    ("a granted request for the real box of agent A", real_box_texts_of_agent_a, evidence_of_a_valid_request, "by_evidence", "granted_and_opened", identifier_a, 1),
    ("a request without evidence", real_box_texts_of_agent_a, b"a request without evidence", "by_evidence", "refused", None, 1),
    ("the policy raises an error", real_box_texts_of_agent_a, evidence_of_a_valid_request, "raise", "refused", None, 1),
    ("the policy returns something that is not a decision", real_box_texts_of_agent_a, evidence_of_a_valid_request, "wrong_type", "refused", None, 1),
    ("a malformed box (two texts)", malformed_box_texts, evidence_of_a_valid_request, "by_evidence", "refused", None, 1),
    ("a box made for another key", box_for_another_key_texts, evidence_of_a_valid_request, "by_evidence", "granted_but_the_box_did_not_open", None, 2),
    ("a box whose R is a point of order 8", box_with_a_bad_r_texts, evidence_of_a_valid_request, "by_evidence", "granted_but_the_box_did_not_open", None, 3),
    ("a granted request for the real box of agent B", real_box_texts_of_agent_b, evidence_of_a_valid_request, "by_evidence", "granted_and_opened", identifier_b, 4)]
  for description, box_texts, evidence_octets, mode, expected_decision, expected_identifier, expected_opener_calls in requests:
    policy_mode["value"] = mode
    outcome = disclosure_agent.handle_request_to_open_a_box(box_wire_texts=box_texts, evidence_octets=evidence_octets, requester_text=f"gate C5.2 (g): {description}")
    if outcome.canonical_identifier_text != expected_identifier or outcome.was_opened != (expected_identifier is not None):
      raise AssertionError(f"(g) {description}: the outcome is {outcome}, expected the identifier {expected_identifier!r}")
    if opening_method.number_of_calls != expected_opener_calls:
      raise AssertionError(f"(g) {description}: the opener was called {opening_method.number_of_calls} times in all, expected {expected_opener_calls} (a refused request must not reach the opener)")
    if len(request_log.list_all_entries()) != outcome.log_sequence_number:
      raise AssertionError(f"(g) {description}: the outcome names the log entry {outcome.log_sequence_number} but the log has {len(request_log.list_all_entries())} entries")
  policy_mode["value"] = "by_evidence"
  entries_before_the_failing_request = request_log.list_all_entries()
  request_log.appending_fails = True
  try:
    disclosure_agent.handle_request_to_open_a_box(box_wire_texts=real_box_texts_of_agent_a, evidence_octets=evidence_of_a_valid_request, requester_text="gate C5.2 (g): the log cannot be appended to")
  except OSError:
    pass
  else:
    raise AssertionError("(g) a request whose record could not be appended returned an outcome: the identifier left the agent without a record")
  request_log.appending_fails = False
  if request_log.list_all_entries() != entries_before_the_failing_request:
    raise AssertionError("(g) a request whose record could not be appended changed the log")
  print(f"      {len(requests)} requests handled with the right outcome (opener called {opening_method.number_of_calls} times: only for the granted ones, once more by the failing request); "
        "a request whose record cannot be appended returns nothing and adds nothing")

  entries = request_log.list_all_entries()
  expected_decisions = [expected_decision for _, _, _, _, expected_decision, _, _ in requests]
  if [entry["record"]["decision"] for entry in entries] != expected_decisions or [entry["sequence_number"] for entry in entries] != list(range(1, len(requests) + 1)):
    raise AssertionError(f"(g) the log does not hold the {len(requests)} requests in order with their decisions: {[entry['record']['decision'] for entry in entries]}")
  for entry, (description, box_texts, evidence_octets, _, _, expected_identifier, _) in zip(entries, requests):
    record = entry["record"]
    if set(record.keys()) != {"format", "request_time", "requester", "box_digest", "evidence_digest", "decision", "reason", "identifier"} or record["format"] != RECORD_FORMAT_TEXT:
      raise AssertionError(f"(g) {description}: the record has other members than the format's")
    if record["identifier"] != expected_identifier:
      raise AssertionError(f"(g) {description}: the record holds the identifier {record['identifier']!r}, expected {expected_identifier!r}")
    if record["evidence_digest"] != hashlib.sha256(evidence_octets).hexdigest():
      raise AssertionError(f"(g) {description}: the evidence digest is not the SHA-256 of the evidence")
    if record["box_digest"] != hashlib.sha256("|".join(box_texts).encode("utf-8")).hexdigest():
      raise AssertionError(f"(g) {description}: the box digest is not the SHA-256 of the box texts joined by |")
    if not record["requester"].startswith("gate C5.2 (g):"):
      raise AssertionError(f"(g) {description}: the requester is not recorded")
  text_of_the_log = json.dumps(entries, sort_keys=True)
  for form_of_the_evidence in (evidence_of_a_valid_request.decode(), evidence_of_a_valid_request.hex(), "signed order number 17", "7c1e5a3b"):
    if form_of_the_evidence in text_of_the_log:
      raise AssertionError(f"(g) the evidence itself is in the log (only its digest may be): {form_of_the_evidence!r}")
  print("      the log has the 8 records in order with the right decisions, no identifier in any record that did not open, the digests of the evidence and of the box, and not the evidence itself")

  kept_hash_of_the_last_entry = verify_disclosure_request_log_entries_form_an_unbroken_chain_or_raise(entries)
  previous_hash = "00" * 32
  for entry in entries:
    if entry["previous_entry_hash"] != previous_hash or entry["entry_hash"] != compute_the_entry_hash_with_this_gates_own_formula(previous_hash, entry["sequence_number"], entry["record"]):
      raise AssertionError(f"(g) entry {entry['sequence_number']}: the hashes are not those of this gate's own formula")
    previous_hash = entry["entry_hash"]
  if kept_hash_of_the_last_entry != entries[-1]["entry_hash"] or kept_hash_of_the_last_entry != previous_hash:
    raise AssertionError("(g) the verification does not return the hash of the last entry")
  print(f"      the log verifies as an unbroken chain whose 8 hashes equal this gate's own formula; the hash of the last entry is {kept_hash_of_the_last_entry[:16]}...")

  tamperings = make_the_tamperings_of_the_log_that_each_must_be_detected(entries, identifier_b)
  for description, tampered_entries, audited_from_the_kept_point in tamperings:
    # compared by the JSON text, not by Python equality: True == 1 in Python, and the tampering "written as true" changes the log although the two lists compare equal
    if not audited_from_the_kept_point and json.dumps(tampered_entries, sort_keys=True) == json.dumps(entries, sort_keys=True):
      raise AssertionError(f"(g) the tampering '{description}' did not change the log: the test would prove nothing")
    try:
      if audited_from_the_kept_point:
        verify_disclosure_request_log_entries_form_an_unbroken_chain_or_raise(tampered_entries, kept_hash_of_the_last_entry, len(entries))
      else:
        verify_disclosure_request_log_entries_form_an_unbroken_chain_or_raise(tampered_entries)
    except DisclosureLogChainBroken:
      continue
    raise AssertionError(f"(g) the tampering '{description}' was not detected")
  print(f"      {len(tamperings)} tamperings are each detected (DisclosureLogChainBroken)")

  rewritten_log = copy.deepcopy(entries)
  rewritten_log[-1]["record"]["reason"] = "the last entry was rewritten and its hash made again"
  rehash_the_entries_from_this_one_on(rewritten_log, len(rewritten_log) - 1)
  hash_of_the_rewritten_log = verify_disclosure_request_log_entries_form_an_unbroken_chain_or_raise(rewritten_log)
  if hash_of_the_rewritten_log == kept_hash_of_the_last_entry:
    raise AssertionError("(g) a rewritten last entry has the hash that the auditor kept")
  print("      DOCUMENTED LIMIT: a rewrite of the LAST entry with its hash made again passes the chain check, and is shown only by the hash that an auditor kept before "
        f"({hash_of_the_rewritten_log[:16]}... instead of {kept_hash_of_the_last_entry[:16]}...)")

  policy_mode["value"] = "by_evidence"
  disclosure_agent.handle_request_to_open_a_box(box_wire_texts=real_box_texts_of_agent_a, evidence_octets=b"later request one", requester_text="gate C5.2 (g): later request one")
  disclosure_agent.handle_request_to_open_a_box(box_wire_texts=real_box_texts_of_agent_b, evidence_octets=b"later request two", requester_text="gate C5.2 (g): later request two")
  all_entries_now = request_log.list_all_entries()
  hash_after_the_later_requests = verify_disclosure_request_log_entries_form_an_unbroken_chain_or_raise(all_entries_now[len(entries):], kept_hash_of_the_last_entry, len(entries))
  if hash_after_the_later_requests != all_entries_now[-1]["entry_hash"] or len(all_entries_now) != len(entries) + 2:
    raise AssertionError("(g) the auditor's continued audit from the kept hash did not work on the entries that came later")
  print("      an auditor that kept the hash and number of entry 8 verifies the two later entries from there")

  # A request whose requester text and whose policy reason are far longer than a record may hold: the agent cuts both to the limit when it WRITES the record, so the log stays auditable (the
  # chain check above refuses a record with a longer text: an entry that kept a long text in full would make every audit of the log fail from then on)
  limit_of_a_text_in_a_record = THE_MAXIMUM_CHARACTERS_OF_A_REQUESTER_OR_A_REASON_IN_A_RECORD_BY_THIS_GATES_OWN_COPY
  policy_mode["value"] = "long_reason"
  outcome_of_the_long_request = disclosure_agent.handle_request_to_open_a_box(box_wire_texts=real_box_texts_of_agent_a, evidence_octets=b"a request with long texts",
                                                                              requester_text=THE_LONG_REQUESTER_TEXT_THAT_A_REQUESTER_MAY_GIVE)
  policy_mode["value"] = "by_evidence"
  entries_with_the_long_request = request_log.list_all_entries()
  record_of_the_long_request = entries_with_the_long_request[-1]["record"]
  if len(entries_with_the_long_request) != len(all_entries_now) + 1 or record_of_the_long_request["decision"] != "refused":
    raise AssertionError("(g) the request with long texts was not recorded as one more refused request")
  if record_of_the_long_request["requester"] != THE_LONG_REQUESTER_TEXT_THAT_A_REQUESTER_MAY_GIVE[:limit_of_a_text_in_a_record] or len(record_of_the_long_request["requester"]) != limit_of_a_text_in_a_record:
    raise AssertionError(f"(g) the long requester text was not recorded cut to {limit_of_a_text_in_a_record} characters: {len(record_of_the_long_request['requester'])} characters")
  if record_of_the_long_request["reason"] != THE_LONG_REASON_THAT_A_POLICY_MAY_GIVE[:limit_of_a_text_in_a_record] or outcome_of_the_long_request.reason_text != record_of_the_long_request["reason"]:
    raise AssertionError(f"(g) the long reason was not recorded cut to {limit_of_a_text_in_a_record} characters (and returned as recorded): {len(record_of_the_long_request['reason'])} characters")
  try:
    verify_disclosure_request_log_entries_form_an_unbroken_chain_or_raise(entries_with_the_long_request)
  except DisclosureLogChainBroken as problem:
    raise AssertionError(f"(g) a request with long texts made a log that no longer verifies: {problem}") from None
  print(f"      a request with a requester text of {len(THE_LONG_REQUESTER_TEXT_THAT_A_REQUESTER_MAY_GIVE)} characters and a policy reason of {len(THE_LONG_REASON_THAT_A_POLICY_MAY_GIVE)} characters "
        f"is recorded with both cut to {limit_of_a_text_in_a_record}, and the whole log of {len(entries_with_the_long_request)} entries still verifies")
  evidence["check_5_the_disclosure_agent_and_its_log"] = {
    "requests": [{"description": description, "decision": expected_decision} for description, _, _, _, expected_decision, _, _ in requests],
    "opener_calls_for_the_8_requests": 4, "tamperings_detected": [description for description, _, _ in tamperings], "kept_hash_of_the_last_entry": kept_hash_of_the_last_entry}
  print("      PASS")


# ============================================================================================================================================================ check 6 (h)
def read_the_python_library_files_that_name_the_function_that_rebuilds_the_secret() -> List[str]:
  library_directory = PROJECT_ROOT / "python" / "airs_zero_knowledge_privacy_recipes"
  return sorted(str(path.relative_to(PROJECT_ROOT)) for path in library_directory.rglob("*.py") if NAME_OF_THE_FUNCTION_THAT_REBUILDS_THE_SECRET in path.read_text(encoding="utf-8"))


def run_check_6_t_of_n_key_share_holders_open_the_box_and_t_minus_one_do_not(evidence: Dict[str, Any], check_count: int) -> None:
  print_check_banner(6, check_count, "(h) t of n key share holders open a REAL box, t - 1 of them do not, and the secret is never rebuilt")
  context = make_the_world_and_the_real_presentations_once()
  world = context["world"]
  disclosure_agent_secret = world.disclosure_agent_secret_scalar
  box_of_agent_a, number_of_agent_a, identifier_a = get_the_real_box_of_a_real_presentation_and_the_number_it_must_open_to(0)
  box_of_agent_b, number_of_agent_b, identifier_b = get_the_real_box_of_a_real_presentation_and_the_number_it_must_open_to(1)
  random_source = random.Random(RANDOM_SEED + 6)
  sets_tried = {"t_of_n_that_open": 0, "t_minus_one_with_threshold_t": 0, "t_minus_one_with_the_threshold_lowered": 0}
  for threshold, number_of_parties in THRESHOLD_AND_NUMBER_OF_PARTIES_OF_THE_KEY_SHARE_SETS:
    shares = split_the_secret_into_shamir_shares_for_a_threshold_of_parties(disclosure_agent_secret, threshold, number_of_parties, lambda bound: random_source.randrange(bound))
    if [share.index for share in shares] != list(range(1, number_of_parties + 1)):
      raise AssertionError("(h) the shares do not have the indexes 1 .. n")
    holders_by_index = {share.index: KeyShareHolderThatAnswersWithPartialOpenings(share) for share in shares}
    for share in shares:
      if str(share.share_scalar) in repr(share) or format(share.share_scalar, "x") in repr(share) or str(share.share_scalar) in repr(holders_by_index[share.index]):
        raise AssertionError("(h) a share appears in a repr")
    for box, number, identifier in ((box_of_agent_a, number_of_agent_a, identifier_a), (box_of_agent_b, number_of_agent_b, identifier_b)):
      for chosen_shares in itertools.combinations(shares, threshold):
        if interpolate_at_zero_with_this_gates_own_arithmetic(chosen_shares) != disclosure_agent_secret:
          raise AssertionError(f"(h) the shares {[share.index for share in chosen_shares]} of ({threshold}, {number_of_parties}) do not give the secret by this gate's own interpolation")
        opener = BoxOpeningByCombiningPartialOpeningsOfKeyShareHolders([holders_by_index[share.index] for share in chosen_shares], threshold)
        if opener.open_the_box_to_an_identifier_number(box) != number:
          raise AssertionError(f"(h) {threshold} of {number_of_parties} holders {[share.index for share in chosen_shares]} did not open the box of {identifier}")
        sets_tried["t_of_n_that_open"] += 1
      for chosen_shares in itertools.combinations(shares, threshold - 1):
        if threshold - 1 >= 1 and interpolate_at_zero_with_this_gates_own_arithmetic(chosen_shares) == disclosure_agent_secret:
          raise AssertionError(f"(h) {threshold - 1} shares rebuilt the secret of ({threshold}, {number_of_parties}) by this gate's own interpolation")
        holders = [holders_by_index[share.index] for share in chosen_shares]
        try:
          BoxOpeningByCombiningPartialOpeningsOfKeyShareHolders(holders, threshold).open_the_box_to_an_identifier_number(box)
        except BoxCannotBeOpenedBecauseNotEnoughKeyShareHoldersAnswered:
          sets_tried["t_minus_one_with_threshold_t"] += 1
        else:
          raise AssertionError(f"(h) {threshold - 1} of the {threshold} holders needed opened a box")
        if threshold - 1 >= 1:
          try:
            opened = BoxOpeningByCombiningPartialOpeningsOfKeyShareHolders(holders, threshold - 1).open_the_box_to_an_identifier_number(box)
          except SealedBoxDoesNotOpenToAValidIdentifierNumber:
            sets_tried["t_minus_one_with_the_threshold_lowered"] += 1
          else:
            raise AssertionError(f"(h) {threshold - 1} holders with the threshold lowered to {threshold - 1} opened a box to the number {opened}")
    # the partial openings are f(i) * R by this gate's own multiplication, and a holder that is away is skipped
    for share in shares:
      reply = holders_by_index[share.index].compute_partial_opening(box_of_agent_a.ephemeral_public_key)
      expected_point = helpers.multiply_a_point_by_a_non_negative_integer_by_double_and_add(box_of_agent_a.ephemeral_public_key, share.share_scalar)
      if reply.index != share.index or reply.partial_opening_point != expected_point:
        raise AssertionError(f"(h) the partial opening of holder {share.index} is not f(i) * R by this gate's own arithmetic")
    holders_with_the_first_ones_away = [KeyShareHolderThatIsAway() for _ in range(number_of_parties - threshold)] + [holders_by_index[share.index] for share in shares[number_of_parties - threshold:]]
    opener_with_holders_away = BoxOpeningByCombiningPartialOpeningsOfKeyShareHolders(holders_with_the_first_ones_away, threshold)
    if opener_with_holders_away.open_the_box_to_an_identifier_number(box_of_agent_a) != number_of_agent_a:
      raise AssertionError(f"(h) with {number_of_parties - threshold} of the {number_of_parties} holders away, the other {threshold} did not open the box")
    print(f"      ({threshold}, {number_of_parties}): every set of {threshold} holders opens the two real boxes, every set of {threshold - 1} does not (threshold {threshold}: not enough answered; threshold lowered: "
          "the box does not open), the shares agree with this gate's own interpolation, and holders that are away are skipped")

  # a Disclosure Agent that opens with shares: the identifier comes out, and the log records it
  shares_of_three_of_five = split_the_secret_into_shamir_shares_for_a_threshold_of_parties(disclosure_agent_secret, 3, 5, lambda bound: random_source.randrange(bound))
  agent_with_shares = DisclosureAgentThatOpensSealedBoxesOnlyWhenItsConditionsAreMetAndRecordsEveryRequest(
    box_opening_method=BoxOpeningByCombiningPartialOpeningsOfKeyShareHolders([KeyShareHolderThatAnswersWithPartialOpenings(share) for share in shares_of_three_of_five], 3),
    decide_whether_this_request_may_open_the_box=lambda request: DisclosureDecision(True, "granted"), request_log=DisclosureRequestLogHeldInProcessMemory(),
    now_unix_seconds_function=lambda: helpers.WORLD_CLOCK_UNIX_SECONDS + 500)
  outcome = agent_with_shares.handle_request_to_open_a_box(box_wire_texts=convert_box_to_wire_texts(box_of_agent_b), evidence_octets=b"e", requester_text="gate C5.2 (h)")
  if outcome.canonical_identifier_text != identifier_b:
    raise AssertionError(f"(h) the Disclosure Agent that holds only shares did not open the box of {identifier_b}: {outcome}")
  agent_with_too_few = DisclosureAgentThatOpensSealedBoxesOnlyWhenItsConditionsAreMetAndRecordsEveryRequest(
    box_opening_method=BoxOpeningByCombiningPartialOpeningsOfKeyShareHolders([KeyShareHolderThatAnswersWithPartialOpenings(share) for share in shares_of_three_of_five[:2]], 3),
    decide_whether_this_request_may_open_the_box=lambda request: DisclosureDecision(True, "granted"), request_log=DisclosureRequestLogHeldInProcessMemory(),
    now_unix_seconds_function=lambda: helpers.WORLD_CLOCK_UNIX_SECONDS + 500)
  outcome_with_too_few = agent_with_too_few.handle_request_to_open_a_box(box_wire_texts=convert_box_to_wire_texts(box_of_agent_b), evidence_octets=b"e", requester_text="gate C5.2 (h)")
  if outcome_with_too_few.was_opened or outcome_with_too_few.canonical_identifier_text is not None:
    raise AssertionError("(h) a Disclosure Agent with only 2 of the 3 holders needed opened a box")
  print("      a Disclosure Agent that holds only key share holders opens the real box with 3 of 5 and does not with 2 of 5 (the request is recorded as granted but not opened)")

  files_that_name_the_function = read_the_python_library_files_that_name_the_function_that_rebuilds_the_secret()
  expected_files = ["python/airs_zero_knowledge_privacy_recipes/disclosure/shamir_shares_of_the_disclosure_agent_secret_with_partial_box_openings.py"]
  if files_that_name_the_function != expected_files:
    raise AssertionError(f"(h) the function that rebuilds the secret ({NAME_OF_THE_FUNCTION_THAT_REBUILDS_THE_SECRET}) is named in {files_that_name_the_function}, only {expected_files} may name it")
  print(f"      the function that rebuilds the secret is named only in its own module: {files_that_name_the_function}")
  evidence["check_6_key_shares"] = {"threshold_and_number_of_parties": [list(pair) for pair in THRESHOLD_AND_NUMBER_OF_PARTIES_OF_THE_KEY_SHARE_SETS], "sets_tried": sets_tried,
                                    "files_that_name_the_function_that_rebuilds_the_secret": files_that_name_the_function}
  print("      PASS")


# ================================================================================================================================================================== check 7
def run_check_7_negative_controls(evidence: Dict[str, Any], check_count: int) -> None:
  print_check_banner(7, check_count, "negative controls: the scanner, the hash formula, the counting double and the subsets are themselves checked")
  context = make_the_world_and_the_real_presentations_once()
  identifier = context["real_presentations"][0]["agent"].canonical_identifier_text
  number = compute_the_identifier_number_from_the_grammar_with_this_gates_own_encoding(identifier)
  if not find_the_forms_of_an_identifier_in_a_text(identifier, "xx " + identifier + " yy"):
    raise AssertionError("negative control failed: the scanner did not find a planted identifier")
  if not find_the_forms_of_an_identifier_in_a_text(identifier, '{"number": ' + str(number) + "}"):
    raise AssertionError("negative control failed: the scanner did not find a planted identifier number")
  if not find_the_forms_of_an_identifier_in_a_text(identifier, "a" * 10 + format(number, "x") + "a" * 10):
    raise AssertionError("negative control failed: the scanner did not find a planted hexadecimal number")
  if find_the_forms_of_an_identifier_in_a_text(identifier, "nothing of that identifier is here: " + "0123456789" * 20):
    raise AssertionError("negative control failed: the scanner found a form in clean text")
  print("      the scanner finds a planted identifier, a planted number and a planted hexadecimal number, and nothing in clean text")
  record = {"format": RECORD_FORMAT_TEXT, "request_time": 1, "requester": "r", "box_digest": "0" * 64, "evidence_digest": "1" * 64, "decision": "refused", "reason": "x", "identifier": None}
  hash_of_the_record = compute_the_entry_hash_with_this_gates_own_formula("00" * 32, 1, record)
  if hash_of_the_record == compute_the_entry_hash_with_this_gates_own_formula("00" * 32, 1, dict(record, reason="y")) or hash_of_the_record == compute_the_entry_hash_with_this_gates_own_formula(
      "00" * 32, 2, record) or hash_of_the_record == compute_the_entry_hash_with_this_gates_own_formula("11" * 32, 1, record):
    raise AssertionError("negative control failed: this gate's hash formula is not sensitive to the record, the sequence number and the previous hash")
  print("      this gate's own hash formula changes with the record, the sequence number and the previous hash")
  counting_double = BoxOpeningMethodThatCountsHowOftenItIsCalled(BoxOpeningWithOneSecretKey(context["world"].disclosure_agent_secret_scalar))
  counting_double.open_the_box_to_an_identifier_number(convert_wire_texts_to_box(context["real_presentations"][0]["result"].box))
  if counting_double.number_of_calls != 1:
    raise AssertionError("negative control failed: the counting double did not count a call")
  print("      the counting double counts a call it passes on")
  for threshold, number_of_parties in THRESHOLD_AND_NUMBER_OF_PARTIES_OF_THE_KEY_SHARE_SETS:
    shares = split_the_secret_into_shamir_shares_for_a_threshold_of_parties(context["world"].disclosure_agent_secret_scalar, threshold, number_of_parties)
    if len(list(itertools.combinations(shares, threshold))) != math.comb(number_of_parties, threshold):
      raise AssertionError("negative control failed: the number of subsets enumerated is not the binomial coefficient")
  print("      the subsets enumerated are as many as the binomial coefficients")
  evidence["check_7_negative_controls"] = {"scanner_finds_planted_forms": 3, "scanner_finds_nothing_in_clean_text": True, "hash_formula_is_sensitive": True}
  print("      PASS")


NUMBER_OF_CHECKS = 7
# The checks, in order, as the mutation meta-test (tools/mutation_checks_of_the_phase_5_gates.py through tools/mutation_checks_of_the_phase_2_gates.py) runs them: each is called with the
# evidence dictionary only (the world and the real proofs are made once, by the first check that needs them, and removed when the process ends).
CHECKS = [
  ("(a) the identifier number is lossless", lambda evidence: run_check_1_the_identifier_number_is_lossless(evidence, NUMBER_OF_CHECKS)),
  ("(b) (c) (d) the Disclosure Agent opens, the relying party cannot, another key opens nothing",
   lambda evidence: run_check_2_the_disclosure_agent_opens_the_relying_party_cannot_and_another_key_opens_nothing(evidence, NUMBER_OF_CHECKS)),
  ("(e) keys and box keys outside the prime-order subgroup are refused everywhere", lambda evidence: run_check_3_keys_and_boxes_outside_the_prime_order_subgroup_are_refused_everywhere(evidence, NUMBER_OF_CHECKS)),
  ("(f) the box randomness is fresh for every presentation", lambda evidence: run_check_4_the_box_randomness_is_fresh_for_every_presentation(evidence, NUMBER_OF_CHECKS)),
  ("(g) every request is recorded in a chain and a refused request does not open", lambda evidence: run_check_5_every_request_is_recorded_in_a_chain_and_a_refused_request_does_not_open(evidence, NUMBER_OF_CHECKS)),
  ("(h) t of n key share holders open the box and t - 1 do not", lambda evidence: run_check_6_t_of_n_key_share_holders_open_the_box_and_t_minus_one_do_not(evidence, NUMBER_OF_CHECKS)),
  ("negative controls", lambda evidence: run_check_7_negative_controls(evidence, NUMBER_OF_CHECKS))]
if len(CHECKS) != NUMBER_OF_CHECKS:
  raise AssertionError("NUMBER_OF_CHECKS must be the number of checks in CHECKS")


def main():
  evidence: Dict[str, Any] = {"random_seed": RANDOM_SEED, "written_by_gate": "gate_c5_2_r5_the_named_tests_a_to_h_with_real_proofs_the_box_the_disclosure_agent_and_the_key_shares"}
  started_at = time.time()
  for _description, check in CHECKS:
    check(evidence)
  evidence["seconds_for_the_whole_run"] = round(time.time() - started_at, 1)
  artifact_path = toolchain.write_evidence_json("phase_c5_2_r5_named_tests", evidence)
  if not (artifact_path.is_file() and artifact_path.stat().st_size > 0):
    raise AssertionError(f"evidence artifact missing or empty: {artifact_path}")
  print(f"      wrote {artifact_path}")
  print()
  print("=== ALL PHASE 5 R5 NAMED TESTS (C5.2) CHECKS PASS ===")


if __name__ == "__main__":
  main()
