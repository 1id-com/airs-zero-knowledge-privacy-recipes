"""Phase 5 gate C5.4 R5 "BREAK-GLASS SEAL" -- the Python library and the JavaScript library are one library: the identifier numbers, the entries of a sealed list, the boxes, the openings, the key
shares, each other's presentations, the first reason of every refusal -- by the prover and by the verifier. (The project releases the interpreted Python library and its JavaScript mirror
together -- DECISIONS, the human's direction "a mirror version in TypeScript/JavaScript is built and released simultaneously" -- and gates C1.5, C2.4, C2.5, C3.4 and C4.4 do the same for the
earlier recipes.)
RUN PRECONDITIONS: `npm ci` done; project virtualenv python (.venv312/bin/python); parameters built (`make parameters`: parameters/r5-sealed-identifier-for-disclosure-agent). Localhost files
only; no network. A real List Publisher (SQLite file in a temporary directory) makes the sealed world.

What is under test is the REAL libraries: both public APIs (real Groth16 proofs made by the Node snarkjs worker and checked by the pure-Python verifier or by Node), driven through
tools/phase5_cross_language_helpers.py and tools/node_sealed_identifier_driver_for_the_javascript_gates.mjs, which only carry text to the public functions. The expectations are written HERE,
by hand, from the contract (the grammar of the draft, the box relation of DECISIONS F49, Shamir's scheme, the order of spec/error_codes.json "verification_order" and of the prover): a
disagreement between the libraries and an agreement on a wrong value both fail.

Checks -- GATED vs REPORTED:
   1. the identifier numbers and the entries of a sealed list are the same in both languages: GATED -- 326 canonical identifiers (the edges of the grammar and random ones) give the
      number that THIS file works out from the grammar, in both libraries, and back to the same text; 65 texts and values that are not canonical identifiers (a handle, vowels, the letters l and
      y, a look-alike letter, a trailing line feed, wrong group sizes, non-text JSON values) and 28 numbers that are not identifier numbers (reserved namespace codes, the bound, negative,
      non-canonical decimal forms) are refused by both; 111 sealed entries H(label sealed_entry, commitment, v) equal THIS file's formula in both; non-canonical field elements are refused by both.
   2. the boxes are the same in both languages: GATED -- 42 boxes (random identifier, key and ephemeral secret, and the edges r = 1 and r = l - 1) equal THIS file's formula in both libraries
      and open to the identifier in both (with the secret, and from the shared point); a box opened with another secret opens nothing in both; the 17 keys and 17 ephemeral public keys that
      no key and no box may be are refused by both (as a key to seal to, as a key in a box, and by the prover of the box), and so are 15 boxes whose R is such a point and whose c is made with the
      secret of the Disclosure Agent so that the box WOULD open to the identifier if R were not refused (the small-subgroup attack, with its control); the ephemeral secrets that are not canonical,
      the Disclosure Agent secrets that are not canonical (d + l and d + 2l among them, which would open the honest box), a masked number that is not canonical (c + p, which would open the honest
      box if it were reduced) and the numbers that are not field elements are refused by both; the wire form of a box is the same text in both and the 14 malformed wire forms are refused by both exactly where THIS file's rule refuses them.
   3. the key shares are the same in both languages: GATED -- for the sets (t, n) = (1,1), (1,3), (2,3), (3,5), (4,7): the shares that a given polynomial gives are the same in both and equal THIS
      file's own evaluation; the Lagrange coefficients equal; every subset of t shares gives the secret in both, a subset of t - 1 does not (and gives the same wrong value in both); the partial
      openings of the same box by the same shares are the same in both; partial openings made by BOTH languages in turn combine, in each language, to the shared point d * R and open the box; t - 1
      of them combine to the same wrong point in both and open nothing; 18 malformed requests (duplicate or zero or too large indexes, bad thresholds, bad points) are refused by both; a share does
      not show its scalar in the text of a log line, a string or JSON (JavaScript) or in repr, str and format (Python).
   4. each language accepts the other's presentations and opens the other's boxes: GATED -- the same agent with the same box randomness makes, in Python and in JavaScript (REAL proofs), the same
      nickname and the same box as THIS file's formula; a Python server accepts the JavaScript presentation and a JavaScript server the Python one (and each its own); the Python Disclosure Agent
      opens the box of the JavaScript presentation to the agent's identifier and the JavaScript opener opens the Python one; three key share holders, one answering in JavaScript and two in
      Python, open the box of a presentation at a threshold of 3 of 5, and two of them do not.
   5. both verifiers refuse for the same first reason: GATED -- 101 variations of the honest presentations (one thing changed, and several with two things wrong at once so that the ORDER of the
      checks shows, and the exact edges of the age, size and clock rules, which are accepted) are judged by both verifiers, each at a fresh challenge registry; both give the reason that THIS file
      lists by hand (the first failing check of spec/error_codes.json "verification_order"), the accepted ones give the same nickname and box, a policy key or an option that is not acceptable
      is a configuration error (an exception) in both, and a replay is refused as challenge_already_used by both.
   6. both provers refuse for the same first reason: GATED -- 76 variations of the agent's inputs (every kind of key that must be refused, a handle, an identifier that is not the agent's, a
      secret that is not canonical, a list that does not match its signed root in each of the three ways, a root that is too old or too small or not trusted, a bad ephemeral secret, option
      errors; several with two things wrong at once; and the honest agent and the exact edges of the age, size and clock rules as controls) are judged by both provers; both give the reason that
      THIS file lists by hand; each prover is given an engine that stops it when it is called, so no proof is started for an input that must be refused, and the controls end exactly at the engine
      (the verdict TheProofWasStartedAfterEveryCheckBeforeItPassed); a REAL proof whose public signal number 0, 4 or 8 was changed after proving is refused by both as
      circuit_outputs_differ_from_the_relation.
   7. negative controls: GATED -- the comparison reports a planted difference; THIS file's own formulas change with every input; the sharing test would fail if a subset of t - 1 shares were
      enough; the lists of variations expect EVERY reason that the verifier can give (the hand list follows spec/error_codes.json "verification_order") and EVERY reason that the prover can
      give (the hand list equals the reason codes that the Python prover module raises), so a verifier or a prover that always gave one reason could not pass; a failure of the JavaScript
      driver is a failure of the gate.

Artifact: evidence/phase_c5_4_python_and_javascript_agree.json
Approximate runtime: 2 minutes (10 real proofs, 5 made by Python and 5 by JavaScript: 2 + 3 each, and about 190 judged presentations; most refusals are decided before any proof).
"""
import atexit
import json
import random
import re
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, NamedTuple, Optional, Sequence, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "python"))
sys.path.insert(0, str(PROJECT_ROOT / "tools"))
import cross_language_parity_tools as parity  # noqa: E402
import dev_toolchain as toolchain  # noqa: E402
import phase2_test_world_builder as world_builder  # noqa: E402
import phase5_cross_language_helpers as cross  # noqa: E402
import phase5_gate_helpers as helpers  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.baby_jubjub_embedded_curve_arithmetic import derive_public_key_point_from_canonical_secret_scalar  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.bn254_field_and_baby_jubjub_constants import (  # noqa: E402
  BABY_JUBJUB_BASE8_GENERATOR_OF_THE_PRIME_SUBGROUP, BABY_JUBJUB_PRIME_SUBGROUP_ORDER_L, BN254_SCALAR_FIELD_PRIME)
from airs_zero_knowledge_privacy_recipes.core.poseidon_hash_over_bn254_scalar_field import poseidon_hash_of_field_elements  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.protocol_conventions_and_encodings import (  # noqa: E402
  build_scope_string_from_origin_and_period_text, encode_field_element_as_wire_text, generate_fresh_challenge_wire_text)
from airs_zero_knowledge_privacy_recipes.core.sealed_identifiers_and_boxes_for_the_disclosure_agent import (  # noqa: E402
  SealedIdentifierBox, convert_box_to_wire_texts, open_the_box_with_the_disclosure_agent_secret_scalar)
from airs_zero_knowledge_privacy_recipes.core.signed_root_records import create_signed_root_record, trust_signed_list_roots  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.single_use_challenge_registry import SingleUseChallengeRegistryHeldInProcessMemory  # noqa: E402
from airs_zero_knowledge_privacy_recipes.disclosure.shamir_shares_of_the_disclosure_agent_secret_with_partial_box_openings import ShamirShareOfTheDisclosureAgentSecret  # noqa: E402
from airs_zero_knowledge_privacy_recipes.presentations.list_membership_presentations import PresentationCannotBeCreated, get_default_groth16_generation_engine  # noqa: E402
from airs_zero_knowledge_privacy_recipes.proving.proof_engine_interfaces import Groth16ProofAndPublicSignals, Groth16ProofGenerationEngine  # noqa: E402

RANDOM_SEED = 20261225
NUMBER_OF_CHECKS = 7
P = BN254_SCALAR_FIELD_PRIME
L = BABY_JUBJUB_PRIME_SUBGROUP_ORDER_L
THE_GATES_OWN_BASE_POINT = tuple(BABY_JUBJUB_BASE8_GENERATOR_OF_THE_PRIME_SUBGROUP)
THE_GATES_OWN_COPY_OF_THE_CONSONANTS = helpers.THIS_GATES_OWN_COPY_OF_THE_CONSONANTS_OF_THE_IDENTIFIER_GRAMMAR
THE_GATES_OWN_NAMESPACE_CODES = {"global": 0, "test": 1}
_CONSONANT_CLASS = "[" + THE_GATES_OWN_COPY_OF_THE_CONSONANTS + "]"
THE_GATES_OWN_PATTERN_OF_A_CANONICAL_IDENTIFIER = re.compile("urn:aid:(global|test):id-(" + _CONSONANT_CLASS + "{5})-(" + _CONSONANT_CLASS + "{5})-(" + _CONSONANT_CLASS + "{5})-("
                                                             + _CONSONANT_CLASS + "{5})")
THE_GATES_OWN_LABEL_TEXT_BY_NAME = {entry["name"]: entry["label_text"] for entry in json.loads((PROJECT_ROOT / "spec" / "hash_domain_separation_labels.json").read_text(encoding="utf-8"))["labels"]}
THE_GATES_OWN_LABEL_NUMBER_BY_NAME = {name: int.from_bytes(text.encode("ascii"), "big") for name, text in THE_GATES_OWN_LABEL_TEXT_BY_NAME.items()}
WORLD_CLOCK = helpers.WORLD_CLOCK_UNIX_SECONDS
THE_VERIFIERS_CLOCK = WORLD_CLOCK + 100
THE_CLOCK_SKEW_THAT_A_VERIFIER_ALLOWS_IN_SECONDS = 300  # presentations/common_presentation_verification_steps.py ALLOWED_CLOCK_SKEW_IN_SECONDS (a number of the contract, listed here by hand)
A_REFUSAL = object()  # an expectation: "the call must be refused" (a sentinel, so that no value can be mistaken for it)
THE_JAVASCRIPT_NAMES_FOR_THE_PYTHON_EXCEPTION_KINDS = {"RangeError": "ValueError", "TypeError": "TypeError"}
# Every reason that the R5 verifier can give, in the order of spec/error_codes.json "verification_order" (listed here by hand; check 7 compares the list with the specification and with what
# checks 5 lists), and every reason that the R5 prover can give (the order of the prover is DECISIONS F49; the codes are PresentationCannotBeCreated reason codes).
THE_REASONS_THAT_THE_R5_VERIFIER_CAN_GIVE_IN_THE_ORDER_OF_THE_SPECIFICATION = [
  "presentation_not_an_object", "presentation_wrong_recipe", "presentation_field_missing", "presentation_field_malformed", "relying_party_origin_invalid", "nickname_period_invalid",
  "expected_challenge_invalid", "scope_mismatch", "challenge_mismatch", "disclosure_agent_key_mismatch", "roots_not_verified", "root_not_trusted", "root_too_old", "root_issued_in_the_future",
  "root_depth_mismatch", "list_too_small", "proof_malformed", "proof_invalid", "challenge_already_used"]
THE_REASONS_THAT_THE_R5_PROVER_CAN_GIVE_IN_THE_ORDER_OF_ITS_CHECKS = [
  "scope_inputs_invalid", "challenge_invalid", "disclosure_agent_key_not_acceptable", "identifier_not_canonical", "signed_root_not_trusted", "root_depth_mismatch", "signed_root_too_old",
  "published_list_malformed", "published_list_does_not_match_signed_root", "list_too_small", "secret_not_canonical", "entry_not_on_the_list", "ephemeral_secret_not_canonical",
  "circuit_outputs_differ_from_the_relation"]


def require_that(condition: Any, description_of_what_must_hold: str, details: str = "") -> None:
  if not condition:
    raise AssertionError(f"{description_of_what_must_hold}" + (f": {details}" if details else ""))


def print_check_banner(check_index: int, check_count: int, description: str) -> None:
  print(f"[{check_index}/{check_count}] {description} ...")


# ------------------------------------------------------------------------------------------------------------------------------------------------ what this file writes itself

def the_identifier_number_by_this_gates_own_encoding(canonical_identifier_text: str) -> int:
  match = THE_GATES_OWN_PATTERN_OF_A_CANONICAL_IDENTIFIER.fullmatch(canonical_identifier_text)
  require_that(match is not None, "this gate's own pattern does not accept", repr(canonical_identifier_text))
  consonant_number = 0
  for consonant in "".join(match.group(group_number) for group_number in (2, 3, 4, 5)):
    consonant_number = consonant_number * 19 + THE_GATES_OWN_COPY_OF_THE_CONSONANTS.index(consonant)
  return 8 * consonant_number + THE_GATES_OWN_NAMESPACE_CODES[match.group(1)]


def the_identifier_text_by_this_gates_own_decoding(identifier_number: int) -> str:
  namespace_name = {code: name for name, code in THE_GATES_OWN_NAMESPACE_CODES.items()}[identifier_number % 8]
  remaining = identifier_number // 8
  consonants = ""
  for _ in range(20):
    consonants = THE_GATES_OWN_COPY_OF_THE_CONSONANTS[remaining % 19] + consonants
    remaining //= 19
  return f"urn:aid:{namespace_name}:id-" + "-".join(consonants[position:position + 5] for position in range(0, 20, 5))


def the_sealed_entry_by_this_gates_own_formula(commitment: int, identifier_number: int) -> int:
  return poseidon_hash_of_field_elements([THE_GATES_OWN_LABEL_NUMBER_BY_NAME["sealed_entry"], commitment, identifier_number])


def multiply(point: Tuple[int, int], multiplier: int) -> Tuple[int, int]:
  return helpers.multiply_a_point_by_a_non_negative_integer_by_double_and_add(point, multiplier)


def the_box_by_this_gates_own_formula(identifier_number: int, key_point: Tuple[int, int], ephemeral_secret: int) -> Tuple[int, int, int]:
  """R = r * Base8, S = r * pk, k = H(label seal_key, Sx, Sy), c = v + H(label seal_stream, k) modulo the field prime (DECISIONS F49)."""
  ephemeral_public_key = multiply(THE_GATES_OWN_BASE_POINT, ephemeral_secret)
  shared_point = multiply(key_point, ephemeral_secret)
  box_key = poseidon_hash_of_field_elements([THE_GATES_OWN_LABEL_NUMBER_BY_NAME["seal_key"], shared_point[0], shared_point[1]])
  stream_mask = poseidon_hash_of_field_elements([THE_GATES_OWN_LABEL_NUMBER_BY_NAME["seal_stream"], box_key])
  return ephemeral_public_key[0], ephemeral_public_key[1], (identifier_number + stream_mask) % P


def the_box_that_would_open_if_r_were_not_checked_by_this_gates_own_formula(identifier_number: int, crafted_ephemeral_public_key: Tuple[int, int], secret_of_the_disclosure_agent: int) -> Tuple[int, int, int]:
  """The box (R', c') for a crafted R' (a point of small order, or a mixed point): c' is made from S' = d * R' with the secret d, so that an opener that multiplies R' by d WITHOUT first
  refusing R' would open the box to the identifier (the control of the small-subgroup attack; the libraries must refuse it)."""
  shared_point = multiply(crafted_ephemeral_public_key, secret_of_the_disclosure_agent)
  box_key = poseidon_hash_of_field_elements([THE_GATES_OWN_LABEL_NUMBER_BY_NAME["seal_key"], shared_point[0], shared_point[1]])
  stream_mask = poseidon_hash_of_field_elements([THE_GATES_OWN_LABEL_NUMBER_BY_NAME["seal_stream"], box_key])
  return crafted_ephemeral_public_key[0], crafted_ephemeral_public_key[1], (identifier_number + stream_mask) % P


def decimal_texts_of(numbers: Sequence[int]) -> List[str]:
  return [str(number) for number in numbers]


def the_wire_text_by_this_gates_own_rule(number: int) -> str:
  return "0x" + format(number, "064x")


def this_gates_own_rule_accepts_these_wire_texts_as_a_box(raw_value: Any) -> bool:
  if not (isinstance(raw_value, list) and len(raw_value) == 3):
    return False
  return all(isinstance(text, str) and re.fullmatch(r"0x[0-9a-f]{64}", text) is not None and int(text, 16) < P for text in raw_value)


def the_polynomial_value_by_this_gates_own_evaluation(secret: int, coefficients_above_the_constant_term: Sequence[int], party_index: int) -> int:
  value = secret % L
  for power, coefficient in enumerate(coefficients_above_the_constant_term, start=1):
    value = (value + (coefficient % L) * pow(party_index, power, L)) % L
  return value


def the_lagrange_coefficients_by_this_gates_own_arithmetic(party_indexes: Sequence[int]) -> List[int]:
  coefficients = []
  for index in party_indexes:
    numerator, denominator = 1, 1
    for other_index in party_indexes:
      if other_index != index:
        numerator = numerator * (0 - other_index) % L
        denominator = denominator * (index - other_index) % L
    coefficients.append(numerator * pow(denominator, L - 2, L) % L)
  return coefficients


def the_secret_by_this_gates_own_interpolation(shares: Sequence[Tuple[int, int]]) -> int:
  coefficients = the_lagrange_coefficients_by_this_gates_own_arithmetic([index for index, _ in shares])
  return sum(coefficient * scalar for coefficient, (_, scalar) in zip(coefficients, shares)) % L


# ------------------------------------------------------------------------------------------------------------------------------------------------ the shared material

class Material:
  """The sealed world (a real publisher with five agents and one sealed list), the random source, the numbers of real proofs and judgements of both languages, and what a later check reuses."""

  def __init__(self) -> None:
    self.world = helpers.build_sealed_world("c5-4-world")
    atexit.register(lambda: helpers.remove_the_world(self.world))
    self.random_source = random.Random(RANDOM_SEED)
    self.proofs_made_by_python = 0
    self.proofs_made_by_javascript = 0
    self.presentations_judged_by_python = 0
    self.presentations_judged_by_javascript = 0
    self.what_a_later_check_reuses: Dict[str, Any] = {}

  def python_creates(self, agent_index: int, challenge: str, ephemeral_secret: Optional[int]) -> Dict[str, Any]:
    presentation = helpers.create_presentation_with_the_recipe_function(self.world, self.world.agents[agent_index], challenge, ephemeral_secret_scalar_for_tests_only=ephemeral_secret)
    self.proofs_made_by_python += 1
    return presentation


def the_key_of_another_disclosure_agent(material: Material) -> Tuple[int, int]:
  return derive_public_key_point_from_canonical_secret_scalar(world_builder.derive_test_secret_from_seed_text_and_index("c5-4-world|another-disclosure-agent", 0))


# ------------------------------------------------------------------------------------------------------------------------------------------------ comparing the two libraries

def require_both_libraries_to_give_the_expected_outcomes(description: str, operations: List[Dict[str, Any]], expectations: List[Any]) -> Dict[str, Any]:
  """Runs the operations through both libraries; the outcomes must agree with each other (accepting, and the value) AND with `expectations` (a value written by hand, or A_REFUSAL)."""
  require_that(len(operations) == len(expectations), f"{description}: the operations and the expectations are different in number")
  python_outcomes = cross.run_the_core_operations_in_python(operations)
  javascript_outcomes = cross.run_the_core_operations_in_javascript(operations)
  comparison = parity.compare_outcome_lists(python_outcomes, javascript_outcomes)
  require_that(comparison["disagreement_count"] == 0, f"{description}: the two libraries disagree", json.dumps(comparison["first_disagreements"])[:1800])
  not_as_expected = []
  for position, (operation, expected, outcome) in enumerate(zip(operations, expectations, python_outcomes)):
    as_expected = (not outcome["ok"]) if expected is A_REFUSAL else (outcome["ok"] and outcome["value"] == expected)
    if not as_expected:
      not_as_expected.append({"position": position, "operation": operation, "expected": expected if expected is not A_REFUSAL else "a refusal", "both_libraries_gave": outcome})
  require_that(not not_as_expected, f"{description}: both libraries differ from what this gate worked out by hand ({len(not_as_expected)} of {len(operations)})", json.dumps(not_as_expected[:3])[:1800])
  return {"operations": len(operations), "accepted_by_both": comparison["both_accepted"], "refused_by_both": comparison["both_refused"], "python_outcomes": python_outcomes}


# ====================================================================================================================================================================================
# 1. the identifier numbers and the entries of a sealed list

THE_TEXTS_AND_VALUES_THAT_ARE_NOT_CANONICAL_IDENTIFIERS = [
  "", "alice", "urn:aid:global", "urn:aid:global:id-", "x" * 5000,
  "urn:aid:global:id-bbbbb-bbbbb-bbbbb-bbbbb\n", " urn:aid:global:id-bbbbb-bbbbb-bbbbb-bbbbb", "urn:aid:global:id-bbbbb-bbbbb-bbbbb-bbbbb ", "urn:aid:global:id-bbbbb-bbbbb-bbbbb-bbbbb\u0000",
  "urn:aid:global:id-bbbbb-bbbbb-bbbbb-bbbbb\u2028", "urn:aid:global:id-bbbbb-bbbbb-bbbbb-bbbbb\r\n",
  "URN:AID:GLOBAL:ID-BBBBB-BBBBB-BBBBB-BBBBB", "urn:aid:Global:id-bbbbb-bbbbb-bbbbb-bbbbb", "urn:aid:global:id-Bbbbb-bbbbb-bbbbb-bbbbb", "urn:aid:global:ID-bbbbb-bbbbb-bbbbb-bbbbb",
  "urn:aid:other:id-bbbbb-bbbbb-bbbbb-bbbbb", "urn:aid:glob4l:id-bbbbb-bbbbb-bbbbb-bbbbb", "urn:aid::id-bbbbb-bbbbb-bbbbb-bbbbb", "urn:aid:global-test:id-bbbbb-bbbbb-bbbbb-bbbbb",
  "urn:aid:global:id-bbbb-bbbbb-bbbbb-bbbbb", "urn:aid:global:id-bbbbbb-bbbbb-bbbbb-bbbbb", "urn:aid:global:id-bbbbb-bbbbb-bbbbb", "urn:aid:global:id-bbbbb-bbbbb-bbbbb-bbbbb-bbbbb",
  "urn:aid:global:id-bbbbbbbbbbbbbbbbbbbb", "urn:aid:global:bbbbb-bbbbb-bbbbb-bbbbb", "urn:aid:global:id-bbbbb_bbbbb_bbbbb_bbbbb", "urn:aid:global:id-bbbbb bbbbb bbbbb bbbbb",
  "urn:aid:global:id-abbbb-bbbbb-bbbbb-bbbbb", "urn:aid:global:id-ebbbb-bbbbb-bbbbb-bbbbb", "urn:aid:global:id-ibbbb-bbbbb-bbbbb-bbbbb", "urn:aid:global:id-obbbb-bbbbb-bbbbb-bbbbb",
  "urn:aid:global:id-ubbbb-bbbbb-bbbbb-bbbbb", "urn:aid:global:id-lbbbb-bbbbb-bbbbb-bbbbb", "urn:aid:global:id-ybbbb-bbbbb-bbbbb-bbbbb", "urn:aid:test:id-bbbbb-bbbbb-bbbbb-bbbby",
  "urn:aid:global:id-b1bbb-bbbbb-bbbbb-bbbbb", "urn:aid:global:id-bbbbb-bbbbb-bbbbb-bbbb0", "urn:aid:global:id-bbbbb-bbbbb-bbbbb-bbbb-",
  "urn:aid:global:id-\u0441bbbb-bbbbb-bbbbb-bbbbb", "urn:aid:global:id-\uff42bbbb-bbbbb-bbbbb-bbbbb", "urn:aid:global:id-b\u200bbbb-bbbbb-bbbbb-bbbbb", "urn:aid:global:id-bbbbb-bbbbb-bbbbb-bbbbb\u00e9",
  "urn:aid:global:id-bbbbb-bbbbb-bbbbb-bbbbb;", "urn:aid:global:id-bbbbb-bbbbb-bbbbb-bbbbb/", "urn:aid:global:id-bbbbb-bbbbb-bbbbb-bbbbb?x=1", "urn:aid:global:id-bbbbb-bbbbb-bbbbb-bbbbb#f",
  "urn:aid:global:id-bbbbb-bbbbb-bbbbb-bbbbb:extra", "/urn:aid:global:id-bbbbb-bbbbb-bbbbb-bbbbb", "agent:urn:aid:global:id-bbbbb-bbbbb-bbbbb-bbbbb", "id-bbbbb-bbbbb-bbbbb-bbbbb",
  "urn:aid:global:id-bbbbb-bbbbb-bbbbb-bbbbb" * 2, "urn:aid:global:id--bbbbb-bbbbb-bbbbb-bbbbb", "urn:aid:global:id-bbbbb--bbbbb-bbbbb-bbbbb", "urn:aid:global:id-bbbbb-bbbbb-bbbbb-bbbbb-",
  "urn:aid:test:id-bbbbb-bbbbb-bbbbb-bbbbb:", "urn:aid:test:id-bbbbb-bbbbb-bbbbb-bbbbb\t", "\turn:aid:test:id-bbbbb-bbbbb-bbbbb-bbbbb", "urn:aid:test : id-bbbbb-bbbbb-bbbbb-bbbbb",
  5, None, True, [], {}, ["urn:aid:global:id-bbbbb-bbbbb-bbbbb-bbbbb"], 1.5]

THE_NUMBERS_THAT_ARE_NOT_IDENTIFIER_NUMBERS_AS_DECIMAL_TEXTS = (
  [str(8 * 19 ** 20), str(8 * 19 ** 20 + 1), str(8 * 19 ** 20 + 7), str(2 ** 88), str(P - 1), str(P), "-1", "-5"]   # 8 * 19^20 is the bound: the longest identifier is 8 * 19^20 - 8
  + [str(8 * consonant_number + reserved_code) for consonant_number in (0, 1, 12345, 19 ** 20 - 1) for reserved_code in (2, 3, 7)]
  + ["007", "+5", " 5", "5 ", "0x5", "", "5.0", "1e3"])


def check_1_the_identifier_numbers_and_the_entries_of_a_sealed_list_are_the_same_in_both_languages(evidence: Dict[str, Any], material: Material) -> None:
  random_source = material.random_source
  alphabet = THE_GATES_OWN_COPY_OF_THE_CONSONANTS
  valid_texts = list(helpers.make_the_identifiers_of_the_standard_sealed_world("c5-4-identifiers"))
  for namespace in ("global", "test"):
    for consonants in (alphabet[0] * 20, alphabet[-1] * 20, (alphabet[0] * 5 + alphabet[-1] * 5) * 2, alphabet[9] * 20, (alphabet[0] + alphabet[-1]) * 10):
      valid_texts.append(helpers.make_canonical_identifier_text_from_namespace_and_twenty_consonants(namespace, consonants))
  while len(valid_texts) < 330:
    valid_texts.append(helpers.make_canonical_identifier_text_from_namespace_and_twenty_consonants(
      random_source.choice(("global", "test")), "".join(random_source.choice(alphabet) for _ in range(20))))
  valid_texts = list(dict.fromkeys(valid_texts))
  numbers = [the_identifier_number_by_this_gates_own_encoding(text) for text in valid_texts]
  require_that(all(the_identifier_text_by_this_gates_own_decoding(number) == text for number, text in zip(numbers, valid_texts)), "this gate's own encoding and decoding are not inverse")
  require_that(len(set(numbers)) == len(numbers), "this gate's own encoding gave the same number to two identifiers")

  operations = [{"op": "identifier_to_number", "text": text} for text in valid_texts] + [{"op": "number_to_identifier", "number": str(number)} for number in numbers]
  expectations: List[Any] = [str(number) for number in numbers] + list(valid_texts)
  statistics = require_both_libraries_to_give_the_expected_outcomes("identifiers to numbers and back", operations, expectations)
  print(f"      {len(valid_texts)} canonical identifiers: both libraries give the number of this gate's own encoding and the same text back")
  evidence["identifiers_converted_both_ways"] = len(valid_texts)

  refused_operations = ([{"op": "identifier_to_number", "text": text} for text in THE_TEXTS_AND_VALUES_THAT_ARE_NOT_CANONICAL_IDENTIFIERS]
                        + [{"op": "number_to_identifier", "number": number_text} for number_text in THE_NUMBERS_THAT_ARE_NOT_IDENTIFIER_NUMBERS_AS_DECIMAL_TEXTS])
  require_both_libraries_to_give_the_expected_outcomes("what is not an identifier or an identifier number", refused_operations, [A_REFUSAL] * len(refused_operations))
  # the claim "reserved namespace codes are refused" must not be vacuous: this file's own decoding also knows only the codes 0 and 1
  require_that(all(8 * consonant_number + code not in numbers for consonant_number in (0, 1) for code in (2, 3, 7)), "a reserved number is among the valid ones")
  print(f"      {len(THE_TEXTS_AND_VALUES_THAT_ARE_NOT_CANONICAL_IDENTIFIERS)} texts and values that are not canonical identifiers and "
        f"{len(THE_NUMBERS_THAT_ARE_NOT_IDENTIFIER_NUMBERS_AS_DECIMAL_TEXTS)} numbers that are not identifier numbers: refused by both")
  evidence["texts_and_numbers_refused_by_both"] = len(refused_operations)

  entry_operations: List[Dict[str, Any]] = []
  entry_expectations: List[Any] = []
  for _ in range(100):
    commitment = random_source.randrange(P)
    number = random_source.choice(numbers) if random_source.random() < 0.8 else random_source.randrange(P)
    entry_operations.append({"op": "sealed_entry", "commitment": str(commitment), "number": str(number)})
    entry_expectations.append(str(the_sealed_entry_by_this_gates_own_formula(commitment, number)))
  for commitment, number in ((0, 0), (P - 1, P - 1), (0, P - 1), (P - 1, 0), (1, numbers[0])):
    entry_operations.append({"op": "sealed_entry", "commitment": str(commitment), "number": str(number)})
    entry_expectations.append(str(the_sealed_entry_by_this_gates_own_formula(commitment, number)))
  for commitment, number in ((P, 1), (1, P), (-1, 1), (1, -1), (2 ** 256, 1)):
    entry_operations.append({"op": "sealed_entry", "commitment": str(commitment), "number": str(number)})
    entry_expectations.append(A_REFUSAL)
  entry_operations.append({"op": "sealed_entry", "commitment": "007", "number": "1"})
  entry_expectations.append(A_REFUSAL)
  require_both_libraries_to_give_the_expected_outcomes("the entries of a sealed list", entry_operations, entry_expectations)
  print(f"      {len(entry_operations)} sealed entries H(label sealed_entry, commitment, v): equal to this gate's own formula in both libraries; non-canonical field elements refused by both")
  evidence["sealed_entries_compared"] = len(entry_operations)
  material.what_a_later_check_reuses["valid_identifier_numbers"] = numbers


# ====================================================================================================================================================================================
# 2. the boxes

def check_2_the_boxes_are_the_same_in_both_languages(evidence: Dict[str, Any], material: Material) -> None:
  random_source = material.random_source
  numbers = material.what_a_later_check_reuses["valid_identifier_numbers"]
  honest_secret = world_builder.derive_test_secret_from_seed_text_and_index("c5-4-world|check-2", 0)
  honest_point = multiply(THE_GATES_OWN_BASE_POINT, honest_secret)
  boxes_made: List[Tuple[int, int, Tuple[int, int, int], Tuple[int, int]]] = []   # (disclosure agent secret, identifier number, box, shared point)
  operations: List[Dict[str, Any]] = []
  expectations: List[Any] = []
  for position in range(42):
    secret = random_source.randrange(1, L)
    key_point = multiply(THE_GATES_OWN_BASE_POINT, secret)
    number = random_source.choice(numbers)
    ephemeral_secret = {0: 1, 1: L - 1}.get(position, None) or random_source.randrange(1, L)
    box = the_box_by_this_gates_own_formula(number, key_point, ephemeral_secret)
    shared_point = multiply((box[0], box[1]), secret)
    boxes_made.append((secret, number, box, shared_point))
    operations.append({"op": "seal_box", "number": str(number), "key": decimal_texts_of(key_point), "ephemeral": str(ephemeral_secret)})
    expectations.append(decimal_texts_of(box))
    operations.append({"op": "open_box_with_secret", "box": decimal_texts_of(box), "secret": str(secret)})
    expectations.append(str(number))
    operations.append({"op": "open_box_from_shared_point", "box": decimal_texts_of(box), "shared_point": decimal_texts_of(shared_point)})
    expectations.append(str(number))
    other_secret = (secret + 1 + random_source.randrange(L - 2)) % L or 1
    require_that(other_secret != secret, "the other secret of check 2 is the secret (a one in 2^250 event: change RANDOM_SEED)")
    operations.append({"op": "open_box_with_secret", "box": decimal_texts_of(box), "secret": str(other_secret)})
    expectations.append(A_REFUSAL)
    wrong_shared_point = multiply((box[0], box[1]), other_secret)
    operations.append({"op": "open_box_from_shared_point", "box": decimal_texts_of(box), "shared_point": decimal_texts_of(wrong_shared_point)})
    expectations.append(A_REFUSAL)
    operations.append({"op": "box_to_wire", "box": decimal_texts_of(box)})
    expectations.append([the_wire_text_by_this_gates_own_rule(part) for part in box])
    operations.append({"op": "wire_to_box", "raw_value": [the_wire_text_by_this_gates_own_rule(part) for part in box]})
    expectations.append(decimal_texts_of(box))
  require_both_libraries_to_give_the_expected_outcomes("42 boxes, their openings and their wire forms", operations, expectations)
  print("      42 boxes (random identifier, key and ephemeral secret; r = 1 and r = l - 1 among them): equal to this gate's own formula in both libraries; they open to the identifier with the secret and "
        "from the shared point; another secret opens nothing; the wire form is the same text and reads back the same box")
  evidence["boxes_compared"] = 42

  bad_points = helpers.make_the_points_that_no_key_and_no_box_may_be(honest_point, L)
  require_that(len(bad_points) == 17, "expected 17 kinds of point that no key and no box may be", str(len(bad_points)))
  point_operations: List[Dict[str, Any]] = []
  point_expectations: List[Any] = []
  honest_number = numbers[0]
  honest_box = the_box_by_this_gates_own_formula(honest_number, honest_point, 12345)
  number_of_crafted_boxes_that_would_open_if_r_were_not_checked = 0
  for bad_point in bad_points:
    point_text = decimal_texts_of(bad_point.point)
    point_operations += [{"op": "accepts_key_for_sealing", "point": point_text}, {"op": "accepts_ephemeral_key_for_opening", "point": point_text},
                         {"op": "seal_box", "number": str(honest_number), "key": point_text, "ephemeral": "12345"},
                         {"op": "open_box_with_secret", "box": [point_text[0], point_text[1], str(honest_box[2])], "secret": str(honest_secret)}]
    point_expectations += [A_REFUSAL] * 4
    if bad_point.point[0] < P and bad_point.point[1] < P and helpers.is_on_the_curve_by_the_equation_a_x2_plus_y2_equals_1_plus_d_x2_y2(bad_point.point):
      # The control of the small-subgroup attack: the opening above is refused even by a library that does not look at R (the honest c does not fit a crafted R, so the opening is garbage). This box
      # has the c that fits: made from S' = d * R' with the secret d, it WOULD open to the identifier if the opener multiplied R' by d without refusing R' first.
      crafted_box = the_box_that_would_open_if_r_were_not_checked_by_this_gates_own_formula(honest_number, bad_point.point, honest_secret)
      point_operations.append({"op": "open_box_with_secret", "box": decimal_texts_of(crafted_box), "secret": str(honest_secret)})
      point_expectations.append(A_REFUSAL)
      number_of_crafted_boxes_that_would_open_if_r_were_not_checked += 1
  require_that(number_of_crafted_boxes_that_would_open_if_r_were_not_checked == 15, "expected 15 crafted boxes (the 17 kinds of point less the one off the curve and the one that is not canonical)",
               str(number_of_crafted_boxes_that_would_open_if_r_were_not_checked))
  honest_point_text = decimal_texts_of(honest_point)
  point_operations += [{"op": "accepts_key_for_sealing", "point": honest_point_text}, {"op": "accepts_ephemeral_key_for_opening", "point": honest_point_text}]
  point_expectations += [True, True]
  for text_of_a_point in (["1"], ["1", "2", "3"], ["0", "007"], ["x", "1"], [str(P), "1"], ["-1", "1"]):
    point_operations += [{"op": "accepts_key_for_sealing", "point": text_of_a_point}, {"op": "accepts_ephemeral_key_for_opening", "point": text_of_a_point}]
    point_expectations += [A_REFUSAL, A_REFUSAL]
  require_both_libraries_to_give_the_expected_outcomes("keys and ephemeral keys that must be refused", point_operations, point_expectations)
  print(f"      the {len(bad_points)} kinds of point that no key and no box may be (the neutral point, the points of order 2, 4 and 8, the seven mixed points, off the curve, not canonical): refused "
        "by both as a key to seal to, as the key of a box, by the box maker and by the box opener; the honest point is accepted by both; and each of the 15 canonical points on the curve as the R of a "
        "box whose c is made so that it WOULD open to the identifier if R were not refused: refused by both")
  evidence["bad_points_refused_by_both"] = len(bad_points)
  evidence["crafted_boxes_that_would_open_if_r_were_not_checked_refused_by_both"] = number_of_crafted_boxes_that_would_open_if_r_were_not_checked

  scalar_operations: List[Dict[str, Any]] = []
  scalar_expectations: List[Any] = []
  for ephemeral_secret in (0, L, L + 1, -1, 2 ** 256, P):
    scalar_operations.append({"op": "seal_box", "number": str(honest_number), "key": honest_point_text, "ephemeral": str(ephemeral_secret)})
    scalar_expectations.append(A_REFUSAL)
  for identifier_number_that_is_not_a_field_element in (P, P + 1, -1):
    scalar_operations.append({"op": "seal_box", "number": str(identifier_number_that_is_not_a_field_element), "key": honest_point_text, "ephemeral": "5"})
    scalar_expectations.append(A_REFUSAL)
  scalar_operations.append({"op": "seal_box", "number": str(P - 1), "key": honest_point_text, "ephemeral": "5"})
  scalar_expectations.append(decimal_texts_of(the_box_by_this_gates_own_formula(P - 1, honest_point, 5)))
  # d + l and d + 2l are NOT canonical although they are the secret of the honest key modulo l: an opener that did not check the range would open the honest box with them (so a refusal here
  # is the range rule, not a garbage opening: 0, l, l + 1 and -1 would be refused as garbage openings even without the rule)
  for secret_that_is_not_canonical in (0, L, L + 1, -1, honest_secret + L, honest_secret + 2 * L):
    scalar_operations.append({"op": "open_box_with_secret", "box": decimal_texts_of(honest_box), "secret": str(secret_that_is_not_canonical)})
    scalar_expectations.append(A_REFUSAL)
  scalar_operations.append({"op": "open_box_with_secret", "box": [decimal_texts_of(honest_box)[0], decimal_texts_of(honest_box)[1], str(P)], "secret": str(honest_secret)})
  scalar_expectations.append(A_REFUSAL)
  # c + p is the masked number of the honest box modulo p (so a library that reduced a masked number instead of refusing one that is not canonical would open the honest box with it, and the
  # opening would not be garbage: the control of the canonical-form rule); the masked number p alone is refused as a garbage opening even without the rule
  scalar_operations.append({"op": "open_box_with_secret", "box": [decimal_texts_of(honest_box)[0], decimal_texts_of(honest_box)[1], str(honest_box[2] + P)], "secret": str(honest_secret)})
  scalar_expectations.append(A_REFUSAL)
  require_both_libraries_to_give_the_expected_outcomes("ephemeral secrets, numbers and secrets that are not canonical", scalar_operations, scalar_expectations)
  print("      ephemeral secrets 0, l, l + 1, -1, 2^256 and p; identifier numbers p, p + 1 and -1; Disclosure Agent secrets 0, l, l + 1, -1, d + l and d + 2l (the last two would open the box if the "
        "range were not checked); a masked number p: refused by both; "
        "the number p - 1 (a field element that no identifier maps to) is boxed identically by both")

  honest_wire = [the_wire_text_by_this_gates_own_rule(part) for part in honest_box]
  malformed_wire_values: List[Any] = [
    [honest_wire[0].upper().replace("0X", "0x"), honest_wire[1], honest_wire[2]], [honest_wire[0][2:], honest_wire[1], honest_wire[2]], [honest_wire[0][:-1], honest_wire[1], honest_wire[2]],
    [honest_wire[0] + "0", honest_wire[1], honest_wire[2]], [the_wire_text_by_this_gates_own_rule(P), honest_wire[1], honest_wire[2]], [honest_wire[0], honest_wire[1]],
    honest_wire + [honest_wire[0]], honest_wire[0], {"x": honest_wire[0]}, None, 5, [honest_wire[0], 5, honest_wire[2]], [honest_wire[0], honest_wire[1], honest_wire[2] + "\n"],
    [honest_wire[0], honest_wire[1], "0x" + "g" * 64]]
  require_that(len(malformed_wire_values) == 14, "expected 14 malformed wire forms", str(len(malformed_wire_values)))
  require_that(not any(this_gates_own_rule_accepts_these_wire_texts_as_a_box(value) for value in malformed_wire_values), "this gate's own rule accepts a form that was meant to be malformed")
  require_both_libraries_to_give_the_expected_outcomes(
    "malformed wire forms of a box", [{"op": "wire_to_box", "raw_value": value} for value in malformed_wire_values], [A_REFUSAL] * len(malformed_wire_values))
  print("      14 malformed wire forms of a box (upper case, no 0x, 63 and 65 digits, p, two and four members, not a list, a trailing line feed, ...): refused by both, where this gate's own rule refuses them")
  evidence["malformed_wire_forms_refused_by_both"] = len(malformed_wire_values)


# ====================================================================================================================================================================================
# 3. the key shares

THE_SETS_OF_THE_KEY_SHARES_AS_THRESHOLD_AND_NUMBER_OF_PARTIES = ((1, 1), (1, 3), (2, 3), (3, 5), (4, 7))


def every_subset_of_this_size(party_numbers: Sequence[int], subset_size: int, maximum_number_of_subsets: int, random_source: random.Random) -> List[Tuple[int, ...]]:
  import itertools
  every_subset = list(itertools.combinations(party_numbers, subset_size))
  if len(every_subset) <= maximum_number_of_subsets:
    return every_subset
  return random_source.sample(every_subset, maximum_number_of_subsets)


def check_3_the_key_shares_are_the_same_in_both_languages(evidence: Dict[str, Any], material: Material) -> None:
  random_source = material.random_source
  numbers = material.what_a_later_check_reuses["valid_identifier_numbers"]
  statistics_by_set: Dict[str, Any] = {}
  for threshold, number_of_parties in THE_SETS_OF_THE_KEY_SHARES_AS_THRESHOLD_AND_NUMBER_OF_PARTIES:
    secret = random_source.randrange(1, L)
    coefficients = [random_source.randrange(L) for _ in range(threshold - 1)]
    if threshold >= 3:
      coefficients[0] = L + 5  # the library reduces what its random source returns modulo l: 5
    expected_shares = [(party_index, the_polynomial_value_by_this_gates_own_evaluation(secret, coefficients, party_index)) for party_index in range(1, number_of_parties + 1)]
    split_operation = {"op": "shamir_split", "secret": str(secret), "threshold": threshold, "parties": number_of_parties, "coefficients": decimal_texts_of(coefficients)}
    require_both_libraries_to_give_the_expected_outcomes(f"the shares of the set ({threshold}, {number_of_parties})", [split_operation], [[decimal_texts_of(share) for share in expected_shares]])
    require_that(the_secret_by_this_gates_own_interpolation(expected_shares[:threshold]) == secret, "this gate's own sharing does not rebuild the secret", f"({threshold}, {number_of_parties})")

    party_numbers = list(range(1, number_of_parties + 1))
    subsets_at_the_threshold = every_subset_of_this_size(party_numbers, threshold, 12, random_source)
    subsets_below_the_threshold = every_subset_of_this_size(party_numbers, threshold - 1, 6, random_source) if threshold >= 2 else []
    operations: List[Dict[str, Any]] = []
    expectations: List[Any] = []
    for subset in list(subsets_at_the_threshold) + list(subsets_below_the_threshold) + ([tuple(party_numbers)] if number_of_parties > threshold else []):
      subset_shares = [expected_shares[party_number - 1] for party_number in subset]
      operations.append({"op": "lagrange", "indexes": [str(index) for index, _ in subset_shares]})
      expectations.append(decimal_texts_of(the_lagrange_coefficients_by_this_gates_own_arithmetic([index for index, _ in subset_shares])))
      operations.append({"op": "shamir_combine", "shares": [decimal_texts_of(share) for share in subset_shares]})
      expectations.append(str(the_secret_by_this_gates_own_interpolation(subset_shares)))
      if len(subset) >= threshold:
        require_that(the_secret_by_this_gates_own_interpolation(subset_shares) == secret, "a subset at the threshold did not give the secret by this gate's own arithmetic")
      else:
        require_that(the_secret_by_this_gates_own_interpolation(subset_shares) != secret, "a subset below the threshold gave the secret by this gate's own arithmetic")
    require_both_libraries_to_give_the_expected_outcomes(f"the Lagrange coefficients and the secrets of subsets of the set ({threshold}, {number_of_parties})", operations, expectations)

    # the partial openings of a real box, made by both languages in turn
    disclosure_key_point = multiply(THE_GATES_OWN_BASE_POINT, secret)
    number = random_source.choice(numbers)
    ephemeral_secret = random_source.randrange(1, L)
    box = the_box_by_this_gates_own_formula(number, disclosure_key_point, ephemeral_secret)
    ephemeral_public_key_text = [str(box[0]), str(box[1])]
    shared_point = multiply((box[0], box[1]), secret)
    partial_operations = [{"op": "partial_opening", "ephemeral_public_key": ephemeral_public_key_text, "share": decimal_texts_of(share)} for share in expected_shares]
    outcomes_of_the_partial_openings_in_python = cross.run_the_core_operations_in_python(partial_operations)
    outcomes_of_the_partial_openings_in_javascript = cross.run_the_core_operations_in_javascript(partial_operations)
    require_that(all(outcome["ok"] for outcome in outcomes_of_the_partial_openings_in_python + outcomes_of_the_partial_openings_in_javascript),
                 f"a partial opening of the set ({threshold}, {number_of_parties}) was refused")
    partials_by_python = [outcome["value"] for outcome in outcomes_of_the_partial_openings_in_python]
    partials_by_javascript = [outcome["value"] for outcome in outcomes_of_the_partial_openings_in_javascript]
    require_that(partials_by_python == partials_by_javascript, f"the partial openings of the set ({threshold}, {number_of_parties}) differ between the languages")
    require_that(all(partial[1] == decimal_texts_of(multiply((box[0], box[1]), share[1])) for partial, share in zip(partials_by_python, expected_shares)),
                 "a partial opening differs from f(i) * R worked out by this gate")
    chosen_party_numbers = list(subsets_at_the_threshold[0])
    mixed_partials = [partials_by_python[party_number - 1] if position % 2 == 0 else partials_by_javascript[party_number - 1] for position, party_number in enumerate(chosen_party_numbers)]
    combine_operations: List[Dict[str, Any]] = [{"op": "combine_partials", "partials": mixed_partials}, {"op": "open_box_from_shared_point", "box": decimal_texts_of(box), "shared_point": decimal_texts_of(shared_point)}]
    expectations = [decimal_texts_of(shared_point), str(number)]
    if threshold >= 2:
      fewer_partials = mixed_partials[:-1]
      shares_of_the_fewer = [expected_shares[party_number - 1] for party_number in chosen_party_numbers[:-1]]
      wrong_point = multiply((box[0], box[1]), the_secret_by_this_gates_own_interpolation(shares_of_the_fewer))
      require_that(wrong_point != shared_point, "t - 1 partial openings gave the shared point by this gate's own arithmetic")
      combine_operations += [{"op": "combine_partials", "partials": fewer_partials}, {"op": "open_box_from_shared_point", "box": decimal_texts_of(box), "shared_point": decimal_texts_of(wrong_point)}]
      expectations += [decimal_texts_of(wrong_point), A_REFUSAL]
    require_both_libraries_to_give_the_expected_outcomes(f"combining partial openings of the set ({threshold}, {number_of_parties})", combine_operations, expectations)
    statistics_by_set[f"{threshold}_of_{number_of_parties}"] = {"subsets_checked": len(operations) // 2}
    print(f"      the set {threshold} of {number_of_parties}: shares, Lagrange coefficients, secrets of {len(operations) // 2} subsets, {len(partial_operations)} partial openings made by both languages equal this gate's own "
          "values; partial openings of both languages in turn give d * R and open the box; one fewer than the threshold gives the same wrong point in both and opens nothing")
  evidence["key_share_sets"] = statistics_by_set

  honest_point = multiply(THE_GATES_OWN_BASE_POINT, 7)
  one_share = ["1", "5"]
  bad_operations = [
    {"op": "lagrange", "indexes": []}, {"op": "lagrange", "indexes": ["0"]}, {"op": "lagrange", "indexes": ["1", "1"]}, {"op": "lagrange", "indexes": [str(L)]}, {"op": "lagrange", "indexes": ["-1"]},
    {"op": "lagrange", "indexes": ["1", "2", "1"]},
    {"op": "shamir_split", "secret": "0", "threshold": 1, "parties": 1, "coefficients": []}, {"op": "shamir_split", "secret": str(L), "threshold": 1, "parties": 1, "coefficients": []},
    {"op": "shamir_split", "secret": "5", "threshold": 0, "parties": 3, "coefficients": []}, {"op": "shamir_split", "secret": "5", "threshold": 4, "parties": 3, "coefficients": ["1", "2", "3"]},
    {"op": "shamir_split", "secret": "5", "threshold": 2, "parties": 1001, "coefficients": ["1"]}, {"op": "shamir_split", "secret": "5", "threshold": 1.5, "parties": 3, "coefficients": []},
    {"op": "shamir_split", "secret": "5", "threshold": "2", "parties": 3, "coefficients": ["1"]}, {"op": "shamir_split", "secret": "5", "threshold": True, "parties": 3, "coefficients": []},
    {"op": "partial_opening", "ephemeral_public_key": ["0", "1"], "share": one_share}, {"op": "combine_partials", "partials": [["1", ["1", "1"]]]},
    {"op": "combine_partials", "partials": [["1", decimal_texts_of(honest_point)], ["1", decimal_texts_of(honest_point)]]}, {"op": "combine_partials", "partials": []}]
  require_both_libraries_to_give_the_expected_outcomes("malformed requests about key shares", bad_operations, [A_REFUSAL] * len(bad_operations))
  require_that(len(bad_operations) == 18, "expected 18 malformed requests", str(len(bad_operations)))
  print("      18 malformed requests (no or duplicate or zero or too large or negative indexes, a secret that is not canonical, thresholds that are not 1 to n, 1001 parties, a threshold that is not an integer, "
        "the neutral point as R, an off-curve partial opening, no partial opening): refused by both")
  evidence["malformed_key_share_requests_refused_by_both"] = len(bad_operations)

  scalar_text = "123456789123456789123456789"
  javascript_shows = cross.run_the_javascript_driver_for_r5({"command": "core_operations", "operations": [{"op": "share_as_shown_to_a_log", "index": "1", "scalar": scalar_text}]})[0]
  require_that(javascript_shows["ok"], "the JavaScript driver could not show a share")
  require_that(len(javascript_shows["value"]) == 6 and all(scalar_text not in text and "<secret>" in text for text in javascript_shows["value"]),
               "a JavaScript share shows its scalar in a string, a template, JSON or the console view (util.inspect of the share, of an object that holds it and of an array that holds it)", str(javascript_shows))
  python_share = ShamirShareOfTheDisclosureAgentSecret(1, int(scalar_text))
  require_that(all(scalar_text not in text and "<secret>" in text for text in (repr(python_share), str(python_share), f"{python_share}")), "a Python share shows its scalar in repr, str or format")
  print("      a share does not show its scalar in a log line: JavaScript (string, template, JSON, and the console view of the share, of an object and of an array that hold it) and Python "
        "(repr, str, format) show <secret>")


# ====================================================================================================================================================================================
# 4. each other's presentations

def make_the_options_for_the_javascript_prover(python_options: Dict[str, Any], **options_of_the_driver_only: Any) -> Dict[str, Any]:
  """The options of the Python recipe function (integers for numbers) as the JavaScript driver wants them (decimal texts); `options_of_the_driver_only` (the engines of the gates) are added as given."""
  options: Dict[str, Any] = dict(options_of_the_driver_only)
  for name, value in python_options.items():
    if name == "secret_scalar":
      options["secret_scalar_decimal_text"] = str(value)
    elif name == "disclosure_agent_public_key":
      options["disclosure_agent_public_key_decimal_texts"] = [str(part) for part in value]
    elif name == "ephemeral_secret_scalar_for_tests_only":
      if value is not None:
        options["ephemeral_secret_scalar_decimal_text"] = str(value)
    elif name == "groth16_proof_generation_engine":
      continue
    elif value is not None:
      options[name] = value
  return options


def make_the_options_for_the_python_prover(world: helpers.SealedWorld, agent: Any, the_challenge_unless_overridden: str, **overrides: Any) -> Dict[str, Any]:
  """The options of an honest agent of the world; every keyword of `overrides` (any option of the recipe function, `challenge` included) replaces the honest value."""
  options: Dict[str, Any] = dict(
    secret_scalar=agent.secret_scalar, canonical_identifier_text=agent.canonical_identifier_text, published_list_text=world.published_list_text, signed_root_record=world.signed_root_record,
    trusted_publisher_public_keys_hexadecimal=[world.publisher_public_key_hexadecimal], relying_party_origin=world.relying_party_origin, nickname_period=world.period_text,
    challenge=the_challenge_unless_overridden,
    disclosure_agent_public_key=world.disclosure_agent_public_key, minimum_list_size=helpers.SMALL_MINIMUM_LIST_SIZE_FOR_THE_SMALL_WORLD, now_unix_seconds=THE_VERIFIERS_CLOCK,
    ephemeral_secret_scalar_for_tests_only=None)
  options.update(overrides)
  return options


def make_a_javascript_verification_case(world: helpers.SealedWorld, case_name: str, presentation: Any, expected_challenge: Any, overrides: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
  overrides = overrides or {}
  key = overrides.get("disclosure_agent_public_key", world.disclosure_agent_public_key)
  options: Dict[str, Any] = {
    "relying_party_origin": overrides.get("relying_party_origin", world.relying_party_origin), "nickname_period": overrides.get("nickname_period", world.period_text),
    "expected_challenge": expected_challenge, "disclosure_agent_public_key_decimal_texts": [str(part) for part in key],
    "minimum_list_size": overrides.get("minimum_list_size", helpers.SMALL_MINIMUM_LIST_SIZE_FOR_THE_SMALL_WORLD), "now_unix_seconds": overrides.get("now_unix_seconds", THE_VERIFIERS_CLOCK)}
  if "maximum_root_age_in_seconds" in overrides:
    options["maximum_root_age_in_seconds"] = overrides["maximum_root_age_in_seconds"]
  if "trusted_signed_list_root_records" in overrides:
    options["trusted_signed_list_root_records"] = overrides["trusted_signed_list_root_records"]
  if "registry_name" in overrides:
    options["registry_name"] = overrides["registry_name"]
  if overrides.get("the_verifier_passes_the_raw_records_as_its_trusted_roots") is True:
    options["roots_are_records_that_were_not_made_by_trust_signed_list_roots"] = True
  return {"name": case_name, "presentation": presentation, "options": options}


def judge_in_python(world: helpers.SealedWorld, presentation: Any, expected_challenge: Any, overrides: Optional[Dict[str, Any]] = None, registry: Any = None) -> Tuple[Any, ...]:
  """The verdict of the Python library in the common form: ("accepted", nickname, box), ("rejected", reason) or ("exception", kind)."""
  overrides = dict(overrides or {})
  keyword_overrides: Dict[str, Any] = {}
  for name in ("disclosure_agent_public_key", "relying_party_origin", "nickname_period", "minimum_list_size", "now_unix_seconds", "maximum_root_age_in_seconds"):
    if name in overrides:
      keyword_overrides[name] = overrides[name]
  if "trusted_signed_list_root_records" in overrides:
    keyword_overrides["trusted_signed_list_roots"] = trust_signed_list_roots(overrides["trusted_signed_list_root_records"], [world.publisher_public_key_hexadecimal])
  if overrides.get("the_verifier_passes_the_raw_records_as_its_trusted_roots") is True:
    keyword_overrides["trusted_signed_list_roots"] = [world.signed_root_record]   # plain records, not what trust_signed_list_roots makes: reason roots_not_verified
  try:
    result = helpers.verify_presentation_with_the_recipe_function(
      world, presentation, expected_challenge, challenge_registry=SingleUseChallengeRegistryHeldInProcessMemory() if registry is None else registry, **keyword_overrides)
  except Exception as problem:  # noqa: BLE001 -- an exception is a verdict to compare (a configuration error is not a rejection)
    return ("exception", type(problem).__name__)
  if result.is_valid:
    return ("accepted", result.nickname, list(result.box))
  return ("rejected", result.reason_for_rejection)


def the_verdict_of_the_javascript_library_in_the_common_form(outcome: Dict[str, Any]) -> Tuple[Any, ...]:
  if outcome["ok"]:
    result = outcome["result"]
    if result["is_valid"]:
      return ("accepted", result["nickname"], list(result["box"]))
    return ("rejected", result["reason_for_rejection"])
  return ("exception", THE_JAVASCRIPT_NAMES_FOR_THE_PYTHON_EXCEPTION_KINDS.get(outcome["error_name"], outcome["error_name"]))


def check_4_each_language_accepts_the_others_presentations_and_opens_the_others_boxes(evidence: Dict[str, Any], material: Material) -> None:
  world = material.world
  agents = world.agents
  random_source = material.random_source
  numbers_of_the_agents = [the_identifier_number_by_this_gates_own_encoding(agent.canonical_identifier_text) for agent in agents[:2]]
  ephemeral_secrets = [random_source.randrange(1, L), random_source.randrange(1, L)]
  challenges = [generate_fresh_challenge_wire_text() for _ in range(8)]
  started = time.monotonic()
  python_presentations = [material.python_creates(0, challenges[0], ephemeral_secrets[0]), material.python_creates(1, challenges[2], ephemeral_secrets[1])]
  seconds_python = time.monotonic() - started
  started = time.monotonic()
  javascript_outcomes = cross.create_presentations_in_javascript([
    {"name": "agent_0", "options": make_the_options_for_the_javascript_prover(make_the_options_for_the_python_prover(world, agents[0], challenges[1], ephemeral_secret_scalar_for_tests_only=ephemeral_secrets[0]))},
    {"name": "agent_1", "options": make_the_options_for_the_javascript_prover(make_the_options_for_the_python_prover(world, agents[1], challenges[3], ephemeral_secret_scalar_for_tests_only=ephemeral_secrets[1]))}])
  seconds_javascript = time.monotonic() - started
  for outcome in javascript_outcomes:
    require_that(outcome["ok"], f"the JavaScript library could not make the presentation {outcome['name']}", json.dumps(outcome)[:600])
  material.proofs_made_by_javascript += 2
  javascript_presentations = [outcome["presentation"] for outcome in javascript_outcomes]
  print(f"      4 real presentations (Python {seconds_python / 2:.1f} s each, JavaScript {seconds_javascript / 2:.1f} s each): agent 0 and agent 1, with the same box randomness in both languages")

  for index in (0, 1):
    expected_box = the_box_by_this_gates_own_formula(numbers_of_the_agents[index], world.disclosure_agent_public_key, ephemeral_secrets[index])
    for language_name, presentation in (("Python", python_presentations[index]), ("JavaScript", javascript_presentations[index])):
      require_that([int(text, 16) for text in presentation["box"]] == list(expected_box), f"the box of the {language_name} presentation of agent {index} differs from this gate's own formula")
    require_that(python_presentations[index]["nickname"] == javascript_presentations[index]["nickname"], f"the two languages gave agent {index} different nicknames at one service")
    require_that(python_presentations[index]["box"] == javascript_presentations[index]["box"], f"the two languages gave agent {index} different boxes for one randomness")
    require_that(python_presentations[index]["disclosure_agent_public_key"] == javascript_presentations[index]["disclosure_agent_public_key"], "the key members differ")
  require_that(python_presentations[0]["nickname"] != python_presentations[1]["nickname"] and python_presentations[0]["box"] != python_presentations[1]["box"], "two agents gave one nickname or one box")
  require_that(list(python_presentations[0].keys()) == list(javascript_presentations[0].keys()), "the members of the two presentations are not the same, in the same order")
  print("      the same agent makes the same nickname and the same box in both languages, and the box equals this gate's own formula (the proofs differ: they are random)")

  presentations_and_challenges = [(python_presentations[0], challenges[0]), (javascript_presentations[0], challenges[1]), (python_presentations[1], challenges[2]), (javascript_presentations[1], challenges[3])]
  python_verdicts = [judge_in_python(world, presentation, challenge) for presentation, challenge in presentations_and_challenges]
  material.presentations_judged_by_python += len(presentations_and_challenges)
  javascript_verdicts = [the_verdict_of_the_javascript_library_in_the_common_form(outcome) for outcome in cross.verify_presentations_in_javascript(
    [world.signed_root_record], [world.publisher_public_key_hexadecimal],
    [make_a_javascript_verification_case(world, f"judge_{position}", presentation, challenge) for position, (presentation, challenge) in enumerate(presentations_and_challenges)])]
  material.presentations_judged_by_javascript += len(presentations_and_challenges)
  for position, (presentation, _) in enumerate(presentations_and_challenges):
    expected_verdict = ("accepted", presentation["nickname"], presentation["box"])
    require_that(python_verdicts[position] == expected_verdict, f"the Python verifier did not accept presentation {position} as expected", str(python_verdicts[position])[:300])
    require_that(javascript_verdicts[position] == expected_verdict, f"the JavaScript verifier did not accept presentation {position} as expected", str(javascript_verdicts[position])[:300])
  print("      the Python verifier accepts the JavaScript presentations and the JavaScript verifier the Python ones (and each its own), with the same nickname and box")

  # opening: the Python Disclosure Agent opens the JavaScript box and the JavaScript opener the Python box
  disclosure_agent_secret = world.disclosure_agent_secret_scalar
  for index in (0, 1):
    for language_name, presentation in (("Python", python_presentations[index]), ("JavaScript", javascript_presentations[index])):
      box_as_integers = [int(text, 16) for text in presentation["box"]]
      opened_in_python = open_the_box_with_the_disclosure_agent_secret_scalar(SealedIdentifierBox((box_as_integers[0], box_as_integers[1]), box_as_integers[2]), disclosure_agent_secret)
      require_that(opened_in_python == numbers_of_the_agents[index], f"the Python opener did not open the {language_name} box of agent {index} to the identifier number")
      opened_in_javascript = cross.run_the_core_operations_in_javascript([{"op": "open_box_with_secret", "box": decimal_texts_of(box_as_integers), "secret": str(disclosure_agent_secret)}])[0]
      require_that(opened_in_javascript["ok"] and opened_in_javascript["value"] == str(numbers_of_the_agents[index]), f"the JavaScript opener did not open the {language_name} box of agent {index}", str(opened_in_javascript))
      other_opening = cross.run_the_core_operations_in_javascript([{"op": "open_box_with_secret", "box": decimal_texts_of(box_as_integers), "secret": str(disclosure_agent_secret + 1)}])[0]
      require_that(not other_opening["ok"], "the JavaScript opener opened a box with another secret")
  print("      the Python Disclosure Agent opens the JavaScript boxes and the JavaScript opener the Python boxes, each to the identifier of the agent; another secret opens nothing in either language")

  # three key share holders, one answering in JavaScript and two in Python: a threshold of 3 of 5
  shares = cross.run_the_core_operations_in_python([{"op": "shamir_split", "secret": str(disclosure_agent_secret), "threshold": 3, "parties": 5,
                                                      "coefficients": decimal_texts_of([random_source.randrange(L), random_source.randrange(L)])}])[0]["value"]
  box_as_integers = [int(text, 16) for text in javascript_presentations[0]["box"]]
  ephemeral_public_key_text = decimal_texts_of(box_as_integers[:2])
  answers_of_the_holders = {
    1: cross.run_the_core_operations_in_python([{"op": "partial_opening", "ephemeral_public_key": ephemeral_public_key_text, "share": shares[0]}])[0]["value"],
    3: cross.run_the_core_operations_in_javascript([{"op": "partial_opening", "ephemeral_public_key": ephemeral_public_key_text, "share": shares[2]}])[0]["value"],
    5: cross.run_the_core_operations_in_python([{"op": "partial_opening", "ephemeral_public_key": ephemeral_public_key_text, "share": shares[4]}])[0]["value"]}
  shared_point_expected = decimal_texts_of(multiply((box_as_integers[0], box_as_integers[1]), disclosure_agent_secret))
  for language_name, run in (("Python", cross.run_the_core_operations_in_python), ("JavaScript", cross.run_the_core_operations_in_javascript)):
    three = run([{"op": "combine_partials", "partials": [answers_of_the_holders[1], answers_of_the_holders[3], answers_of_the_holders[5]]}])[0]
    require_that(three["ok"] and three["value"] == shared_point_expected, f"{language_name}: three partial openings did not combine to d * R", str(three))
    opened = run([{"op": "open_box_from_shared_point", "box": decimal_texts_of(box_as_integers), "shared_point": three["value"]}])[0]
    require_that(opened["ok"] and opened["value"] == str(numbers_of_the_agents[0]), f"{language_name}: the combined point did not open the box")
    two = run([{"op": "combine_partials", "partials": [answers_of_the_holders[1], answers_of_the_holders[5]]}])[0]
    require_that(two["ok"] and two["value"] != shared_point_expected, f"{language_name}: two partial openings gave d * R at a threshold of 3")
    not_opened = run([{"op": "open_box_from_shared_point", "box": decimal_texts_of(box_as_integers), "shared_point": two["value"]}])[0]
    require_that(not not_opened["ok"], f"{language_name}: two partial openings opened the box at a threshold of 3")
  print("      key share holders 1 and 5 answering in Python and holder 3 in JavaScript open the box of a JavaScript presentation at 3 of 5 (combined in each language); two of them open nothing")
  material.what_a_later_check_reuses["python_presentations"] = python_presentations
  material.what_a_later_check_reuses["javascript_presentations"] = javascript_presentations
  material.what_a_later_check_reuses["challenges"] = challenges
  evidence["real_presentations_compared"] = {"made_by_python": 2, "made_by_javascript": 2, "judged_by_python": 4, "judged_by_javascript": 4,
                                             "seconds_per_python_proof": round(seconds_python / 2, 1), "seconds_per_javascript_proof": round(seconds_javascript / 2, 1)}


# ====================================================================================================================================================================================
# 5. both verifiers refuse for the same first reason

class VerifierVariation(NamedTuple):
  name: str
  which_honest_presentation: str            # "python" (agent 0, challenge 0) or "javascript" (agent 0, challenge 1)
  change_to_the_presentation: Any           # function(presentation dict) -> what is presented, or None for no change
  overrides_of_the_verifier: Dict[str, Any]
  expected_verdict_by_hand: str             # "accepted", a reason of spec/error_codes.json, or "exception:ValueError" (a configuration error)
  expected_challenge_override: Optional[str] = None


def changed(**members: Any):
  def apply(presentation: Dict[str, Any]) -> Dict[str, Any]:
    copy = json.loads(json.dumps(presentation))
    for name, value in members.items():
      if value is _REMOVE:
        del copy[name]
      else:
        copy[name] = value
    return copy
  return apply


_REMOVE = object()


def make_the_verifier_variations(material: Material) -> List[VerifierVariation]:
  world = material.world
  presentations = material.what_a_later_check_reuses["python_presentations"][0]
  another_key = the_key_of_another_disclosure_agent(material)
  another_key_wire = [the_wire_text_by_this_gates_own_rule(part) for part in another_key]
  honest_box = presentations["box"]
  other_origin_scope = build_scope_string_from_origin_and_period_text("https://other.example", world.period_text)
  another_list_root = the_wire_text_by_this_gates_own_rule(123456789)
  neutral_point = (0, 1)
  list_name = world.sealed_list_name
  record = world.signed_root_record
  record_of_another_depth = create_signed_root_record(world.publisher_signing_seed_hexadecimal, list_name, record["list_version"], record["entry_count"], record["issued_at"] + 50, 10, int(record["root"], 16))
  record_for_another_list = create_signed_root_record(world.publisher_signing_seed_hexadecimal, "another-list", 1, 5, record["issued_at"], 20, int(record["root"], 16))
  honest_proof = presentations["proof"]
  proof_of_the_javascript_presentation = material.what_a_later_check_reuses["javascript_presentations"][0]["proof"]
  variations: List[VerifierVariation] = []

  def add(name: str, change: Any, expected: str, which: str = "python", overrides: Optional[Dict[str, Any]] = None, expected_challenge: Optional[str] = None) -> None:
    variations.append(VerifierVariation(name, which, change, overrides or {}, expected, expected_challenge))

  add("the honest Python presentation", None, "accepted")
  add("the honest JavaScript presentation", None, "accepted", which="javascript")
  for kind_name, not_an_object in (("a JSON array", []), ("a text", "presentation"), ("null", None), ("a number", 5), ("true", True)):
    add(f"the presentation is {kind_name}", (lambda value: lambda presentation: value)(not_an_object), "presentation_not_an_object")
  add("another recipe", changed(recipe="scoped-nickname-presentation"), "presentation_wrong_recipe")
  add("no recipe member", changed(recipe=_REMOVE), "presentation_wrong_recipe")
  for member_name in ("format", "list", "list_root", "scope", "challenge", "nickname", "disclosure_agent_public_key", "box", "proof"):
    add(f"the member {member_name} is missing", changed(**{member_name: _REMOVE}), "presentation_field_missing")
  add("an extra member", changed(extra="x"), "presentation_field_malformed")
  add("another format text", changed(format="airs-zkpr-presentation-v0"), "presentation_field_malformed")
  add("the list is a number", changed(list=5), "presentation_field_malformed")
  add("the list name is not a list name", changed(list="Bad Name"), "presentation_field_malformed")
  add("the proof is a number", changed(proof=5), "presentation_field_malformed")
  add("the scope is a number", changed(scope=5), "presentation_field_malformed")
  add("the list root in upper case", changed(list_root=presentations["list_root"].upper().replace("0X", "0x")), "presentation_field_malformed")
  add("the list root is short", changed(list_root=presentations["list_root"][:-2]), "presentation_field_malformed")
  add("the list root is p", changed(list_root=the_wire_text_by_this_gates_own_rule(P)), "presentation_field_malformed")
  add("the list root is a number", changed(list_root=5), "presentation_field_malformed")
  add("the challenge is malformed", changed(challenge="0x00"), "presentation_field_malformed")
  add("the nickname is empty text", changed(nickname=""), "presentation_field_malformed")
  add("the key member is a text", changed(disclosure_agent_public_key=another_key_wire[0]), "presentation_field_malformed")
  add("the key member has one element", changed(disclosure_agent_public_key=another_key_wire[:1]), "presentation_field_malformed")
  add("the key member has three elements", changed(disclosure_agent_public_key=another_key_wire + another_key_wire[:1]), "presentation_field_malformed")
  add("a key element in upper case", changed(disclosure_agent_public_key=[another_key_wire[0].upper().replace("0X", "0x"), another_key_wire[1]]), "presentation_field_malformed")
  add("a key element is a number", changed(disclosure_agent_public_key=[5, another_key_wire[1]]), "presentation_field_malformed")
  add("the box has two elements", changed(box=honest_box[:2]), "presentation_field_malformed")
  add("the box has four elements", changed(box=honest_box + honest_box[:1]), "presentation_field_malformed")
  add("a box element is malformed", changed(box=[honest_box[0], "0xnothex", honest_box[2]]), "presentation_field_malformed")
  add("the box is a text", changed(box=honest_box[0]), "presentation_field_malformed")
  add("the origin of the verifier is not an origin", None, "relying_party_origin_invalid", overrides={"relying_party_origin": "shop.example"})
  add("the origin of the verifier is a number", None, "relying_party_origin_invalid", overrides={"relying_party_origin": 5})
  add("the period of the verifier has a bar", None, "nickname_period_invalid", overrides={"nickname_period": "a|b"})
  add("the expected challenge is zero", None, "expected_challenge_invalid", expected_challenge="0x" + "00" * 32)
  add("the expected challenge is in upper case", None, "expected_challenge_invalid", expected_challenge=material.what_a_later_check_reuses["challenges"][0].upper().replace("0X", "0x"))
  add("the expected challenge is a number", None, "expected_challenge_invalid", expected_challenge=5)
  add("the scope of another origin in the presentation", changed(scope=other_origin_scope), "scope_mismatch")
  add("the verifier is another origin", None, "scope_mismatch", overrides={"relying_party_origin": "https://other.example"})
  add("the verifier is another period", None, "scope_mismatch", overrides={"nickname_period": "2027-01"})
  add("another challenge expected", None, "challenge_mismatch", expected_challenge=generate_fresh_challenge_wire_text())
  add("another challenge in the presentation", changed(challenge=the_wire_text_by_this_gates_own_rule(99)), "challenge_mismatch")
  add("the verifier's policy names another key", None, "disclosure_agent_key_mismatch", overrides={"disclosure_agent_public_key": another_key})
  add("the presentation names another key", changed(disclosure_agent_public_key=another_key_wire), "disclosure_agent_key_mismatch")
  raw_records_as_roots = {"the_verifier_passes_the_raw_records_as_its_trusted_roots": True}
  add("the verifier passes the raw records as its trusted roots", None, "roots_not_verified", overrides=dict(raw_records_as_roots))
  add("no trusted roots", None, "root_not_trusted", overrides={"trusted_signed_list_root_records": []})
  add("the list root is another root", changed(list_root=another_list_root), "root_not_trusted")
  add("the list is another list", changed(list="another-list"), "root_not_trusted")
  add("only a root of another list is trusted", None, "root_not_trusted", overrides={"trusted_signed_list_root_records": [record_for_another_list]})
  add("the root is too old", None, "root_too_old", overrides={"maximum_root_age_in_seconds": 1})
  add("the root is from the future", None, "root_issued_in_the_future", overrides={"now_unix_seconds": record["issued_at"] - THE_CLOCK_SKEW_THAT_A_VERIFIER_ALLOWS_IN_SECONDS - 1})
  add("the newest trusted root has another depth", None, "root_depth_mismatch", overrides={"trusted_signed_list_root_records": [record, record_of_another_depth]})
  add("the list is too small", None, "list_too_small", overrides={"minimum_list_size": 6})
  # the edges of the three numeric rules (an operator that is one comparison off, such as < for <=, is judged differently only exactly on the edge)
  the_age_of_the_root_at_the_verifiers_clock = THE_VERIFIERS_CLOCK - record["issued_at"]
  require_that(the_age_of_the_root_at_the_verifiers_clock >= 1, "the root of the world must be at least one second old at the verifier's clock", str(the_age_of_the_root_at_the_verifiers_clock))
  add("the list has exactly the minimum size", None, "accepted", overrides={"minimum_list_size": record["entry_count"]})
  add("the root is exactly as old as the verifier allows", None, "accepted", overrides={"maximum_root_age_in_seconds": the_age_of_the_root_at_the_verifiers_clock})
  add("the root is one second older than the verifier allows", None, "root_too_old", overrides={"maximum_root_age_in_seconds": the_age_of_the_root_at_the_verifiers_clock - 1})
  add("the root is issued exactly as far in the future as the clock skew allows", None, "accepted",
      overrides={"now_unix_seconds": record["issued_at"] - THE_CLOCK_SKEW_THAT_A_VERIFIER_ALLOWS_IN_SECONDS})
  add("the verifier allows no age at all and the root is issued at its clock", None, "accepted", overrides={"maximum_root_age_in_seconds": 0, "now_unix_seconds": record["issued_at"]})
  add("the minimum list size of the verifier is 1", None, "accepted", overrides={"minimum_list_size": 1})
  # the options of the verifier that are wrong are a configuration error (an exception), as they are for the prover (check 6)
  add("the minimum list size of the verifier is 0", None, "exception:ValueError", overrides={"minimum_list_size": 0})
  add("the minimum list size of the verifier is text", None, "exception:TypeError", overrides={"minimum_list_size": "2"})
  add("the maximum root age of the verifier is negative", None, "exception:ValueError", overrides={"maximum_root_age_in_seconds": -1})
  add("the clock of the verifier is negative", None, "exception:ValueError", overrides={"now_unix_seconds": -5})
  add("the clock of the verifier is a fraction", None, "exception:TypeError", overrides={"now_unix_seconds": 1.5})
  add("the proof is not a proof", changed(proof="garbage"), "proof_malformed")
  add("the proof is empty", changed(proof=""), "proof_malformed")
  add("the proof of another presentation", changed(proof=proof_of_the_javascript_presentation), "proof_invalid")
  add("another nickname", changed(nickname=the_wire_text_by_this_gates_own_rule(77)), "proof_invalid")
  add("another masked number in the box", changed(box=[honest_box[0], honest_box[1], the_wire_text_by_this_gates_own_rule((int(honest_box[2], 16) + 1) % P)]), "proof_invalid")
  add("another ephemeral key in the box", changed(box=[the_wire_text_by_this_gates_own_rule(part) for part in multiply((int(honest_box[0], 16), int(honest_box[1], 16)), 2)] + [honest_box[2]]), "proof_invalid")
  add("the box of agent 1", changed(box=material.what_a_later_check_reuses["python_presentations"][1]["box"]), "proof_invalid")
  add("another key in both the presentation and the policy", changed(disclosure_agent_public_key=another_key_wire), "proof_invalid", overrides={"disclosure_agent_public_key": another_key})
  add("the policy key is the neutral point", None, "exception:ValueError", overrides={"disclosure_agent_public_key": neutral_point})
  add("the policy key is a point of order 4", None, "exception:ValueError",
      overrides={"disclosure_agent_public_key": helpers.make_the_points_that_no_key_and_no_box_may_be(world.disclosure_agent_public_key, L)[3].point})
  add("the policy key is not acceptable and the presentation is not an object", (lambda presentation: 5), "exception:ValueError", overrides={"disclosure_agent_public_key": neutral_point})
  # two things wrong at once: the ORDER of the checks
  add("malformed nickname and a bad origin", changed(nickname=""), "presentation_field_malformed", overrides={"relying_party_origin": "shop.example"})
  add("a missing member and a malformed list root", changed(box=_REMOVE, list_root="0x00"), "presentation_field_missing")
  add("a bad origin and an expected challenge that is zero", None, "relying_party_origin_invalid", overrides={"relying_party_origin": "shop.example"}, expected_challenge="0x" + "00" * 32)
  add("an expected challenge that is zero and another scope", changed(scope=other_origin_scope), "expected_challenge_invalid", expected_challenge="0x" + "00" * 32)
  add("another scope and another challenge", changed(scope=other_origin_scope), "scope_mismatch", expected_challenge=generate_fresh_challenge_wire_text())
  add("another challenge and another key", None, "challenge_mismatch", overrides={"disclosure_agent_public_key": another_key}, expected_challenge=generate_fresh_challenge_wire_text())
  add("another key and an untrusted list root", changed(list_root=another_list_root), "disclosure_agent_key_mismatch", overrides={"disclosure_agent_public_key": another_key})
  add("another key and the raw records as roots", None, "disclosure_agent_key_mismatch", overrides={"disclosure_agent_public_key": another_key, **raw_records_as_roots})
  add("the raw records as roots and an untrusted list root", changed(list_root=another_list_root), "roots_not_verified", overrides=dict(raw_records_as_roots))
  add("an untrusted root and a proof that is garbage", changed(list_root=another_list_root, proof="garbage"), "root_not_trusted")
  add("a root that is too old and a list that is too small", None, "root_too_old", overrides={"maximum_root_age_in_seconds": 1, "minimum_list_size": 6})
  add("a root of another depth and a list that is too small", None, "root_depth_mismatch", overrides={"trusted_signed_list_root_records": [record, record_of_another_depth], "minimum_list_size": 6})
  add("a list that is too small and a proof that is garbage", changed(proof="garbage"), "list_too_small", overrides={"minimum_list_size": 6})
  add("a proof that is garbage and a nickname that is changed", changed(proof="garbage", nickname=the_wire_text_by_this_gates_own_rule(77)), "proof_malformed")
  add("the key of the policy is another key and so is the presentation's, with a changed nickname", changed(nickname=the_wire_text_by_this_gates_own_rule(77), disclosure_agent_public_key=another_key_wire),
      "proof_invalid", overrides={"disclosure_agent_public_key": another_key})
  add("the JavaScript presentation, another scope and another origin of the verifier", changed(scope=other_origin_scope), "scope_mismatch", which="javascript", overrides={"relying_party_origin": "https://elsewhere.example"})
  add("the JavaScript presentation with a changed box", changed(box=[honest_box[0], honest_box[1], the_wire_text_by_this_gates_own_rule(5)]), "proof_invalid", which="javascript")
  add("the JavaScript presentation, the policy names another key", None, "disclosure_agent_key_mismatch", which="javascript", overrides={"disclosure_agent_public_key": another_key})
  return variations


def check_5_both_verifiers_refuse_for_the_same_first_reason(evidence: Dict[str, Any], material: Material) -> None:
  world = material.world
  presentations_by_name = {"python": material.what_a_later_check_reuses["python_presentations"][0], "javascript": material.what_a_later_check_reuses["javascript_presentations"][0]}
  challenges = material.what_a_later_check_reuses["challenges"]
  challenge_by_name = {"python": challenges[0], "javascript": challenges[1]}
  variations = make_the_verifier_variations(material)
  require_that(len({variation.name for variation in variations}) == len(variations), "two variations have the same name")
  python_verdicts: List[Tuple[Any, ...]] = []
  javascript_cases: List[Dict[str, Any]] = []
  presented_by_variation: List[Any] = []
  for position, variation in enumerate(variations):
    honest = presentations_by_name[variation.which_honest_presentation]
    presented = honest if variation.change_to_the_presentation is None else variation.change_to_the_presentation(honest)
    presented_by_variation.append(presented)
    expected_challenge = challenge_by_name[variation.which_honest_presentation] if variation.expected_challenge_override is None else variation.expected_challenge_override
    python_verdicts.append(judge_in_python(world, presented, expected_challenge, variation.overrides_of_the_verifier))
    javascript_cases.append(make_a_javascript_verification_case(world, f"variation_{position}", presented, expected_challenge, variation.overrides_of_the_verifier))
  material.presentations_judged_by_python += len(variations)
  javascript_verdicts = [the_verdict_of_the_javascript_library_in_the_common_form(outcome) for outcome in cross.verify_presentations_in_javascript(
    [world.signed_root_record], [world.publisher_public_key_hexadecimal], javascript_cases)]
  material.presentations_judged_by_javascript += len(variations)
  disagreements = []
  for variation, python_verdict, javascript_verdict, presented in zip(variations, python_verdicts, javascript_verdicts, presented_by_variation):
    if variation.expected_verdict_by_hand == "accepted":
      expected_verdict: Tuple[Any, ...] = ("accepted", presentations_by_name[variation.which_honest_presentation]["nickname"], presentations_by_name[variation.which_honest_presentation]["box"])
    elif variation.expected_verdict_by_hand.startswith("exception:"):
      expected_verdict = ("exception", variation.expected_verdict_by_hand.split(":")[1])
    else:
      expected_verdict = ("rejected", variation.expected_verdict_by_hand)
    if not (python_verdict == javascript_verdict == expected_verdict):
      disagreements.append({"variation": variation.name, "expected_by_hand": expected_verdict, "python": python_verdict, "javascript": javascript_verdict})
  require_that(not disagreements, f"{len(disagreements)} of {len(variations)} variations were judged differently from what this gate lists, or differently by the two libraries",
               json.dumps(disagreements[:4], default=str)[:2400])
  reasons_listed = sorted({variation.expected_verdict_by_hand for variation in variations})
  print(f"      {len(variations)} variations of the honest presentations (one thing changed, and several with two things wrong at once): judged by both verifiers, each at a fresh registry; both give the reason "
        f"this gate lists by hand ({len(reasons_listed)} different outcomes), and the accepted ones give the same nickname and box")

  # a replay: the same presentation twice at one registry, in each language
  replay_cases = [make_a_javascript_verification_case(world, f"replay_{number}", presentations_by_name["python"], challenge_by_name["python"], {"registry_name": "one_registry"}) for number in (1, 2)]
  javascript_replay = [the_verdict_of_the_javascript_library_in_the_common_form(outcome) for outcome in cross.verify_presentations_in_javascript(
    [world.signed_root_record], [world.publisher_public_key_hexadecimal], replay_cases)]
  one_python_registry = SingleUseChallengeRegistryHeldInProcessMemory()
  python_replay = [judge_in_python(world, presentations_by_name["python"], challenge_by_name["python"], registry=one_python_registry) for _ in (1, 2)]
  material.presentations_judged_by_python += 2
  material.presentations_judged_by_javascript += 2
  expected_replay = [("accepted", presentations_by_name["python"]["nickname"], presentations_by_name["python"]["box"]), ("rejected", "challenge_already_used")]
  require_that(python_replay == expected_replay and javascript_replay == expected_replay, "a replay at one registry was not accepted once and then refused as challenge_already_used by both", f"python {python_replay}, javascript {javascript_replay}")
  print("      one presentation judged twice at one registry: accepted once and then challenge_already_used, by both")
  evidence["verifier_variations"] = {"count": len(variations), "different_outcomes": reasons_listed}
  material.what_a_later_check_reuses["verifier_reasons_listed"] = reasons_listed


# ====================================================================================================================================================================================
# 6. both provers refuse for the same first reason

class ProverVariation(NamedTuple):
  name: str
  overrides_of_the_prover: Dict[str, Any]       # the options of the Python recipe function that differ from the world's (integers for numbers)
  expected_by_hand: str                         # a reason_code of PresentationCannotBeCreated, or "exception:ValueError" / "exception:TypeError" (a wrong option)


class TheProofWasStartedAfterEveryCheckBeforeItPassed(Exception):
  """What the engine below raises: the prover reached the proof, so every check before the proof passed. The NAME of this class is the verdict that check 6 lists by hand for its honest control
  and for the edges of the rules (the JavaScript driver's engine throws an error of the same name, so that the two verdicts are comparable)."""


class EngineThatMustNeverBeCalled:
  """Every refusal of check 6 must come before any proof is started: an engine that stops the prover with TheProofWasStartedAfterEveryCheckBeforeItPassed when it is called, so that a prover
  that reaches it for an input that must be refused gives another verdict than the reason that this gate lists, and a prover that reaches it for an input that must pass every check gives
  the verdict that this gate lists for it."""

  def generate_groth16_proof_from_circuit_input(self, artifact_paths: Any, circuit_input: Any) -> Any:
    raise TheProofWasStartedAfterEveryCheckBeforeItPassed("a proof was started for an input that the prover must refuse")


def make_the_prover_variations(material: Material) -> List[ProverVariation]:
  world = material.world
  agents = world.agents
  record = world.signed_root_record
  fresh_challenge = generate_fresh_challenge_wire_text()
  bad_points = helpers.make_the_points_that_no_key_and_no_box_may_be(world.disclosure_agent_public_key, L)
  other_agents_secret = agents[1].secret_scalar
  unknown_secret = world_builder.derive_test_secret_from_seed_text_and_index("c5-4-world|an-agent-that-never-enrolled", 0)
  ordinary_list_text = world.publisher.get_published_list_text(world.ordinary_list_name)
  record_of_another_depth = create_signed_root_record(world.publisher_signing_seed_hexadecimal, world.sealed_list_name, record["list_version"], record["entry_count"], record["issued_at"], 10, int(record["root"], 16))
  record_with_a_changed_signature = dict(record, signature=("0" if record["signature"][0] != "0" else "1") + record["signature"][1:])
  variations: List[ProverVariation] = []

  def add(name: str, expected: str, **overrides: Any) -> None:
    variations.append(ProverVariation(name, overrides, expected))

  add("a relying party origin with a path", "scope_inputs_invalid", relying_party_origin="https://shop.example/path")
  add("a relying party origin that is a number", "scope_inputs_invalid", relying_party_origin=5)
  add("a period with a bar", "scope_inputs_invalid", nickname_period="a|b")
  add("a challenge in upper case", "challenge_invalid", challenge=fresh_challenge.upper().replace("0X", "0x"))
  add("a challenge that is zero", "challenge_invalid", challenge="0x" + "00" * 32)
  add("a challenge that is a number", "challenge_invalid", challenge=5)
  for bad_point in bad_points:
    add(f"the key is {bad_point.description}", "disclosure_agent_key_not_acceptable", disclosure_agent_public_key=bad_point.point)
  add("a key with one element", "disclosure_agent_key_not_acceptable", disclosure_agent_public_key=(world.disclosure_agent_public_key[0],))
  add("a key with three elements", "disclosure_agent_key_not_acceptable", disclosure_agent_public_key=world.disclosure_agent_public_key + (1,))
  add("a handle for an identifier", "identifier_not_canonical", canonical_identifier_text="alice")
  add("an identifier in upper case", "identifier_not_canonical", canonical_identifier_text=agents[0].canonical_identifier_text.upper())
  add("an identifier of another namespace", "identifier_not_canonical", canonical_identifier_text="urn:aid:other:id-bbbbb-bbbbb-bbbbb-bbbbb")
  add("an identifier with a trailing line feed", "identifier_not_canonical", canonical_identifier_text=agents[0].canonical_identifier_text + "\n")
  add("an identifier that is a number", "identifier_not_canonical", canonical_identifier_text=5)
  add("an identifier with a vowel", "identifier_not_canonical", canonical_identifier_text="urn:aid:global:id-abbbb-bbbbb-bbbbb-bbbbb")
  add("a publisher key that the agent does not trust", "signed_root_not_trusted", trusted_publisher_public_keys_hexadecimal=["11" * 32])
  add("a signed root with a changed signature", "signed_root_not_trusted", signed_root_record=record_with_a_changed_signature)
  add("a signed root of another depth", "root_depth_mismatch", signed_root_record=record_of_another_depth)
  add("a root that is too old", "signed_root_too_old", maximum_root_age_in_seconds=1)
  add("a list file that is garbage", "published_list_malformed", published_list_text="not a list file")
  add("the list file of another list", "published_list_does_not_match_signed_root", published_list_text=ordinary_list_text)
  # the three ways in which a list file can fail to match its signed root (the name or version, the number of entries, the root worked out from the entries)
  list_object_of_the_world = json.loads(world.published_list_text)
  list_with_another_version = dict(list_object_of_the_world, list_version=list_object_of_the_world["list_version"] + 1)
  list_with_one_entry_fewer = dict(list_object_of_the_world, entries=list_object_of_the_world["entries"][:-1])
  list_with_the_last_entry_changed = dict(list_object_of_the_world, entries=list_object_of_the_world["entries"][:-1] + [encode_field_element_as_wire_text(int(list_object_of_the_world["entries"][-1], 16) + 1)])
  for description, list_object in (("another version", list_with_another_version), ("one entry fewer", list_with_one_entry_fewer), ("the last entry changed by one", list_with_the_last_entry_changed)):
    add(f"a list file with {description}", "published_list_does_not_match_signed_root", published_list_text=json.dumps(list_object, separators=(",", ":")))
  add("a list that is too small", "list_too_small", minimum_list_size=6)
  add("a secret that is zero", "secret_not_canonical", secret_scalar=0)
  add("a secret that is l", "secret_not_canonical", secret_scalar=L)
  add("a secret that is negative", "secret_not_canonical", secret_scalar=-1)
  add("another agent's identifier", "entry_not_on_the_list", canonical_identifier_text=agents[1].canonical_identifier_text)
  add("another agent's secret", "entry_not_on_the_list", secret_scalar=other_agents_secret)
  add("an agent that never enrolled", "entry_not_on_the_list", secret_scalar=unknown_secret)
  add("an identifier of the test namespace instead of the global one", "entry_not_on_the_list",
      canonical_identifier_text=helpers.make_canonical_identifier_text_from_namespace_and_twenty_consonants("test", agents[0].canonical_identifier_text.split(":id-")[1].replace("-", "")))
  for ephemeral_secret in (0, L, L + 1, -1):
    add(f"an ephemeral secret that is {ephemeral_secret}", "ephemeral_secret_not_canonical", ephemeral_secret_scalar_for_tests_only=ephemeral_secret)
  add("a minimum list size of 0", "exception:ValueError", minimum_list_size=0)
  add("a minimum list size that is text", "exception:TypeError", minimum_list_size="2")
  add("a maximum root age that is negative", "exception:ValueError", maximum_root_age_in_seconds=-1)
  add("a clock that is negative", "exception:ValueError", now_unix_seconds=-5)
  add("a clock that is a fraction", "exception:TypeError", now_unix_seconds=1.5)
  # The control and the edges of the rules. An input that passes EVERY check before the proof ends at the engine of this check, whose error has a name of its own: that name is the verdict listed
  # for it. Each edge is one comparison away from a refusal listed above (a prover whose comparison is one off, such as < for <=, differs only exactly on the edge).
  verdict_of_an_input_that_passes_every_check_before_the_proof = "exception:TheProofWasStartedAfterEveryCheckBeforeItPassed"
  the_age_of_the_root_at_the_provers_clock = THE_VERIFIERS_CLOCK - record["issued_at"]
  require_that(the_age_of_the_root_at_the_provers_clock >= 1, "the root of the world must be at least one second old at the prover's clock", str(the_age_of_the_root_at_the_provers_clock))
  add("the honest agent (the control: no check refuses, so the proof is started)", verdict_of_an_input_that_passes_every_check_before_the_proof)
  add("a list of exactly the minimum size", verdict_of_an_input_that_passes_every_check_before_the_proof, minimum_list_size=record["entry_count"])
  add("a minimum list size of 1", verdict_of_an_input_that_passes_every_check_before_the_proof, minimum_list_size=1)
  add("a root exactly as old as the agent allows", verdict_of_an_input_that_passes_every_check_before_the_proof, maximum_root_age_in_seconds=the_age_of_the_root_at_the_provers_clock)
  add("a root one second older than the agent allows", "signed_root_too_old", maximum_root_age_in_seconds=the_age_of_the_root_at_the_provers_clock - 1)
  add("a maximum root age of 0 at the moment the root was issued", verdict_of_an_input_that_passes_every_check_before_the_proof, maximum_root_age_in_seconds=0, now_unix_seconds=record["issued_at"])
  add("a clock of 0", verdict_of_an_input_that_passes_every_check_before_the_proof, now_unix_seconds=0)
  # two things wrong at once: the ORDER of the checks of the prover
  add("a bad key and a handle", "disclosure_agent_key_not_acceptable", disclosure_agent_public_key=(0, 1), canonical_identifier_text="alice")
  add("a bad challenge and a bad key", "challenge_invalid", challenge="0x00", disclosure_agent_public_key=(0, 1))
  add("a bad origin and a bad challenge", "scope_inputs_invalid", relying_party_origin="shop.example", challenge="0x00")
  add("a handle and an untrusted publisher", "identifier_not_canonical", canonical_identifier_text="alice", trusted_publisher_public_keys_hexadecimal=["11" * 32])
  add("an untrusted publisher and a list that is too small", "signed_root_not_trusted", trusted_publisher_public_keys_hexadecimal=["11" * 32], minimum_list_size=6)
  add("a root that is too old and a list that is too small", "signed_root_too_old", maximum_root_age_in_seconds=1, minimum_list_size=6)
  add("a list file that is garbage and a list that is too small", "published_list_malformed", published_list_text="not a list file", minimum_list_size=6)
  add("a list that is too small and a secret that is zero", "list_too_small", minimum_list_size=6, secret_scalar=0)
  add("a secret that is zero and another agent's identifier", "secret_not_canonical", secret_scalar=0, canonical_identifier_text=agents[1].canonical_identifier_text)
  add("another agent's identifier and an ephemeral secret that is zero", "entry_not_on_the_list", canonical_identifier_text=agents[1].canonical_identifier_text, ephemeral_secret_scalar_for_tests_only=0)
  add("a minimum list size of 0 and a bad challenge", "exception:ValueError", minimum_list_size=0, challenge="0x00")
  add("a text clock and a minimum list size of 0", "exception:ValueError", minimum_list_size=0, now_unix_seconds="x")
  return variations


def judge_the_prover_in_python(world: helpers.SealedWorld, agent: Any, variation: ProverVariation, challenge: str) -> Tuple[Any, ...]:
  module = helpers.load_python_r5_module()
  options = make_the_options_for_the_python_prover(world, agent, challenge, **variation.overrides_of_the_prover)
  options["groth16_proof_generation_engine"] = EngineThatMustNeverBeCalled()
  try:
    module.create_sealed_identifier_presentation(**options)
  except PresentationCannotBeCreated as refusal:
    return ("reason", refusal.reason_code)
  except Exception as problem:  # noqa: BLE001 -- an exception is a verdict to compare
    return ("exception", type(problem).__name__)
  return ("created",)


def the_verdict_of_the_javascript_prover_in_the_common_form(outcome: Dict[str, Any]) -> Tuple[Any, ...]:
  if outcome["ok"]:
    return ("created",)
  if outcome["reason_code"] is not None:
    return ("reason", outcome["reason_code"])
  return ("exception", THE_JAVASCRIPT_NAMES_FOR_THE_PYTHON_EXCEPTION_KINDS.get(outcome["error_name"], outcome["error_name"]))


class EngineThatChangesOnePublicSignalOfTheRealProof(Groth16ProofGenerationEngine):
  """Wraps the real proof engine and returns its proof with ONE public signal changed by one: a circuit and a library that disagree about the relation (the JavaScript driver has the same
  engine). The prover must never hand such a presentation out."""

  def __init__(self, index_of_the_public_signal_to_change: int) -> None:
    self._real_engine = get_default_groth16_generation_engine()
    self._index_of_the_public_signal_to_change = index_of_the_public_signal_to_change
    self.number_of_calls = 0

  def generate_groth16_proof_from_circuit_input(self, circuit_artifact_paths: Any, circuit_input: Any) -> Groth16ProofAndPublicSignals:
    self.number_of_calls += 1
    real_result = self._real_engine.generate_groth16_proof_from_circuit_input(circuit_artifact_paths, circuit_input)
    public_signal_texts = [str(text) for text in real_result.public_signals_as_decimal_strings]
    public_signal_texts[self._index_of_the_public_signal_to_change] = str((int(public_signal_texts[self._index_of_the_public_signal_to_change]) + 1) % P)
    return Groth16ProofAndPublicSignals(real_result.proof_in_snarkjs_json_form, public_signal_texts)


def check_6_both_provers_refuse_for_the_same_first_reason(evidence: Dict[str, Any], material: Material) -> None:
  world = material.world
  agent = world.agents[0]
  challenge = generate_fresh_challenge_wire_text()
  variations = make_the_prover_variations(material)
  require_that(len({variation.name for variation in variations}) == len(variations), "two prover variations have the same name")
  python_verdicts = [judge_the_prover_in_python(world, agent, variation, challenge) for variation in variations]
  javascript_cases = [{"name": f"prover_variation_{position}",
                       "options": make_the_options_for_the_javascript_prover(make_the_options_for_the_python_prover(world, agent, challenge, **variation.overrides_of_the_prover), engine_that_must_never_be_called=True)}
                      for position, variation in enumerate(variations)]
  javascript_verdicts = [the_verdict_of_the_javascript_prover_in_the_common_form(outcome) for outcome in cross.create_presentations_in_javascript(javascript_cases)]
  disagreements = []
  for variation, python_verdict, javascript_verdict in zip(variations, python_verdicts, javascript_verdicts):
    expected_verdict = ("exception", variation.expected_by_hand.split(":")[1]) if variation.expected_by_hand.startswith("exception:") else ("reason", variation.expected_by_hand)
    if not (python_verdict == javascript_verdict == expected_verdict):
      disagreements.append({"variation": variation.name, "expected_by_hand": expected_verdict, "python": python_verdict, "javascript": javascript_verdict})
  require_that(not disagreements, f"{len(disagreements)} of {len(variations)} prover variations were judged differently from what this gate lists, or differently by the two libraries",
               json.dumps(disagreements[:4], default=str)[:2400])
  reasons_listed = sorted({variation.expected_by_hand for variation in variations})
  print(f"      {len(variations)} variations of the agent's inputs (every kind of key that must be refused among them, and several with two things wrong at once so that the order shows): both provers "
        f"give the reason that this gate lists by hand ({len(reasons_listed)} different outcomes): no proof was started for any input that must be refused, and the honest control and the edges of the "
        "rules ended exactly at the engine (each prover was given an engine that stops it when it is called)")
  evidence["prover_variations"] = {"count": len(variations), "different_outcomes": reasons_listed}
  material.what_a_later_check_reuses["prover_reasons_listed"] = reasons_listed

  # a circuit and a library that disagree about the relation: a REAL proof with one public signal changed by one after proving: the prover must refuse it in both languages as
  # circuit_outputs_differ_from_the_relation and must never hand the presentation out. The signals (spec/recipes_circuits_and_presentation_formats.json, public_signal_order of R5): number 0 is
  # list_root, number 4 is box_masked_identifier (the sealed identifier: the one that matters most), number 8 is disclosure_agent_public_key_y (the last of the public inputs)
  indexes_of_the_changed_signals = (0, 4, 8)
  verdicts_of_the_tampered_proofs_in_python: List[Tuple[Any, ...]] = []
  for index_of_the_changed_signal in indexes_of_the_changed_signals:
    engine_that_changes_one_signal = EngineThatChangesOnePublicSignalOfTheRealProof(index_of_the_changed_signal)
    try:
      helpers.create_presentation_with_the_recipe_function(world, agent, generate_fresh_challenge_wire_text(), engine=engine_that_changes_one_signal)
      verdicts_of_the_tampered_proofs_in_python.append(("created",))
    except PresentationCannotBeCreated as refusal:
      verdicts_of_the_tampered_proofs_in_python.append(("reason", refusal.reason_code))
    require_that(engine_that_changes_one_signal.number_of_calls == 1, "the real proof engine was not reached once by the Python prover (the control of the tampered proof test)")
  material.proofs_made_by_python += len(indexes_of_the_changed_signals)
  verdicts_of_the_tampered_proofs_in_javascript = [the_verdict_of_the_javascript_prover_in_the_common_form(outcome) for outcome in cross.create_presentations_in_javascript([
    {"name": f"tampered_signal_{index_of_the_changed_signal}",
     "options": make_the_options_for_the_javascript_prover(make_the_options_for_the_python_prover(world, agent, generate_fresh_challenge_wire_text()), tamper_with_public_signal_number=index_of_the_changed_signal)}
    for index_of_the_changed_signal in indexes_of_the_changed_signals])]
  material.proofs_made_by_javascript += len(indexes_of_the_changed_signals)
  expected_for_the_tampered_proofs = [("reason", "circuit_outputs_differ_from_the_relation")] * len(indexes_of_the_changed_signals)
  require_that(verdicts_of_the_tampered_proofs_in_python == expected_for_the_tampered_proofs and verdicts_of_the_tampered_proofs_in_javascript == expected_for_the_tampered_proofs,
               "a real proof with a changed public signal was not refused as circuit_outputs_differ_from_the_relation by both provers",
               f"python {verdicts_of_the_tampered_proofs_in_python}, javascript {verdicts_of_the_tampered_proofs_in_javascript}")
  print("      a REAL proof with public signal number 0 (list_root), 4 (the masked identifier of the box) or 8 (the y of the Disclosure Agent key) changed after proving: both provers refuse each as "
        "circuit_outputs_differ_from_the_relation (the engine was reached once, as the control)")
  evidence["tampered_proofs_refused_by_both"] = len(indexes_of_the_changed_signals)
  material.what_a_later_check_reuses["prover_reasons_listed"] = sorted(set(reasons_listed) | {"circuit_outputs_differ_from_the_relation"})


# ====================================================================================================================================================================================
# 7. negative controls

def check_7_negative_controls(evidence: Dict[str, Any], material: Material) -> None:
  honest = [{"ok": True, "value": "5"}, {"ok": False, "error_kind": "ValueError"}]
  require_that(parity.compare_outcome_lists(honest, [{"ok": True, "value": "5"}, {"ok": False, "error_kind": "RangeError"}])["disagreement_count"] == 0, "the comparison reports a difference of error names (it compares whether a call was refused)")
  require_that(parity.compare_outcome_lists(honest, [{"ok": True, "value": "6"}, {"ok": False, "error_kind": "ValueError"}])["disagreement_count"] == 1, "the comparison did not report a planted difference of value")
  require_that(parity.compare_outcome_lists(honest, [{"ok": True, "value": "5"}, {"ok": True, "value": "5"}])["disagreement_count"] == 1, "the comparison did not report a planted difference between refusing and accepting")
  print("      the comparison reports a planted difference of a value and a planted difference between accepting and refusing")

  secret = 424242
  key_point = multiply(THE_GATES_OWN_BASE_POINT, secret)
  number = the_identifier_number_by_this_gates_own_encoding(material.world.agents[0].canonical_identifier_text)
  reference_box = the_box_by_this_gates_own_formula(number, key_point, 777)
  require_that(the_box_by_this_gates_own_formula(number + 8, key_point, 777) != reference_box, "this gate's own box does not depend on the identifier")
  require_that(the_box_by_this_gates_own_formula(number, multiply(THE_GATES_OWN_BASE_POINT, secret + 1), 777) != reference_box, "this gate's own box does not depend on the key")
  require_that(the_box_by_this_gates_own_formula(number, key_point, 778) != reference_box, "this gate's own box does not depend on the ephemeral secret")
  reference_entry = the_sealed_entry_by_this_gates_own_formula(1, number)
  require_that(the_sealed_entry_by_this_gates_own_formula(2, number) != reference_entry and the_sealed_entry_by_this_gates_own_formula(1, number + 8) != reference_entry,
               "this gate's own entry does not depend on its inputs")
  require_that(the_identifier_number_by_this_gates_own_encoding("urn:aid:test:id-bbbbb-bbbbb-bbbbb-bbbbb") != the_identifier_number_by_this_gates_own_encoding("urn:aid:global:id-bbbbb-bbbbb-bbbbb-bbbbb"),
               "this gate's own encoding does not tell the namespaces apart")
  shares = [(index, the_polynomial_value_by_this_gates_own_evaluation(secret, [11, 22], index)) for index in range(1, 6)]
  require_that(the_secret_by_this_gates_own_interpolation(shares[:3]) == secret and the_secret_by_this_gates_own_interpolation(shares[:2]) != secret,
               "this gate's own sharing: three shares must rebuild the secret and two must not")
  print("      this gate's own formulas (the box, the entry, the identifier number, the sharing) change with every input; two shares of a polynomial of degree 2 do not rebuild the secret")

  # COVERAGE of the lists of variations: every reason that the verifier can give is expected by hand somewhere (challenge_already_used in the replay of check 5), and the hand list follows the
  # order of the specification; every reason that the prover can give is expected by hand somewhere
  hand_list_of_the_verifier = THE_REASONS_THAT_THE_R5_VERIFIER_CAN_GIVE_IN_THE_ORDER_OF_THE_SPECIFICATION
  order_of_the_specification = json.loads((PROJECT_ROOT / "spec" / "error_codes.json").read_text(encoding="utf-8"))["verification_order"]
  require_that([code for code in order_of_the_specification if code in set(hand_list_of_the_verifier)] == hand_list_of_the_verifier,
               "the hand list of the verifier's reasons is not what spec/error_codes.json lists, in the order of its verification_order")
  verifier_reasons_expected_in_check_5 = {outcome for outcome in material.what_a_later_check_reuses["verifier_reasons_listed"] if outcome != "accepted" and not outcome.startswith("exception:")}
  require_that(verifier_reasons_expected_in_check_5 | {"challenge_already_used"} == set(hand_list_of_the_verifier),
               "the verifier variations do not expect exactly the reasons that the R5 verifier can give",
               f"missing: {sorted(set(hand_list_of_the_verifier) - verifier_reasons_expected_in_check_5 - {'challenge_already_used'})}; unknown: {sorted(verifier_reasons_expected_in_check_5 - set(hand_list_of_the_verifier))}")
  prover_reasons_expected_in_check_6 = {outcome for outcome in material.what_a_later_check_reuses["prover_reasons_listed"] if not outcome.startswith("exception:")}
  require_that(prover_reasons_expected_in_check_6 == set(THE_REASONS_THAT_THE_R5_PROVER_CAN_GIVE_IN_THE_ORDER_OF_ITS_CHECKS),
               "the prover variations do not expect exactly the reasons that the R5 prover can give",
               f"missing: {sorted(set(THE_REASONS_THAT_THE_R5_PROVER_CAN_GIVE_IN_THE_ORDER_OF_ITS_CHECKS) - prover_reasons_expected_in_check_6)}; unknown: {sorted(prover_reasons_expected_in_check_6 - set(THE_REASONS_THAT_THE_R5_PROVER_CAN_GIVE_IN_THE_ORDER_OF_ITS_CHECKS))}")
  print(f"      the lists of variations expect every one of the {len(hand_list_of_the_verifier)} reasons of the verifier (in the order of spec/error_codes.json) and every one of the "
        f"{len(THE_REASONS_THAT_THE_R5_PROVER_CAN_GIVE_IN_THE_ORDER_OF_ITS_CHECKS)} reasons of the prover: a verifier or a prover that always gave one reason could not pass")
  # the hand lists are not decoration: they are what the libraries' own code raises (a reason that the code raises and no list has would be a reason that nothing here compares)
  prover_source_text = (PROJECT_ROOT / "python" / "airs_zero_knowledge_privacy_recipes" / "presentations" / "sealed_identifier_presentations.py").read_text(encoding="utf-8")
  reasons_that_the_python_prover_code_raises = set(re.findall(r'PresentationCannotBeCreated\("([a-z_]+)"', prover_source_text))
  require_that(reasons_that_the_python_prover_code_raises == set(THE_REASONS_THAT_THE_R5_PROVER_CAN_GIVE_IN_THE_ORDER_OF_ITS_CHECKS),
               "the reason codes that the Python prover code raises are not the hand list of this gate", f"code: {sorted(reasons_that_the_python_prover_code_raises)}")
  print("      the hand list of the prover's reasons equals the reason codes that the Python prover code raises")

  try:
    cross.run_the_javascript_driver_for_r5({"command": "core_operations", "operations": [{"op": "an_operation_that_does_not_exist"}]})
  except AssertionError:
    print("      a failure of the JavaScript driver (an unknown operation) is a failure of the gate (AssertionError)")
  else:
    raise AssertionError("a failure of the JavaScript driver was swallowed")


# ====================================================================================================================================================================================

CHECKS = [
  ("the identifier numbers and the entries of a sealed list are the same in both languages and equal this gate's own values",
   lambda evidence, material: check_1_the_identifier_numbers_and_the_entries_of_a_sealed_list_are_the_same_in_both_languages(evidence, material)),
  ("the boxes, their openings, the keys that must be refused and the wire forms are the same in both languages", lambda evidence, material: check_2_the_boxes_are_the_same_in_both_languages(evidence, material)),
  ("the key shares, the partial openings and their combination are the same in both languages", lambda evidence, material: check_3_the_key_shares_are_the_same_in_both_languages(evidence, material)),
  ("each language accepts the other's presentations and opens the other's boxes",
   lambda evidence, material: check_4_each_language_accepts_the_others_presentations_and_opens_the_others_boxes(evidence, material)),
  ("both verifiers refuse for the same first reason", lambda evidence, material: check_5_both_verifiers_refuse_for_the_same_first_reason(evidence, material)),
  ("both provers refuse for the same first reason", lambda evidence, material: check_6_both_provers_refuse_for_the_same_first_reason(evidence, material)),
  ("negative controls", lambda evidence, material: check_7_negative_controls(evidence, material))]
if len(CHECKS) != NUMBER_OF_CHECKS:
  raise AssertionError("the list of checks and NUMBER_OF_CHECKS disagree")


def build_shared_material() -> Material:
  return Material()


def main() -> None:
  evidence: Dict[str, Any] = {"gate": "C5.4", "random_seed": RANDOM_SEED}
  started = time.monotonic()
  material = build_shared_material()
  for check_index, (description, check) in enumerate(CHECKS, start=1):
    print_check_banner(check_index, NUMBER_OF_CHECKS, description)
    check(evidence, material)
    print("      PASS")
  evidence["totals"] = {"real_proofs_made_by_python": material.proofs_made_by_python, "real_proofs_made_by_javascript": material.proofs_made_by_javascript,
                        "presentations_judged_by_python": material.presentations_judged_by_python, "presentations_judged_by_javascript": material.presentations_judged_by_javascript,
                        "seconds_whole_gate": round(time.monotonic() - started, 1)}
  evidence_path = toolchain.write_evidence_json("phase_c5_4_python_and_javascript_agree", evidence)
  print(f"      real proofs: Python {material.proofs_made_by_python}, JavaScript {material.proofs_made_by_javascript}; presentations judged: Python {material.presentations_judged_by_python}, "
        f"JavaScript {material.presentations_judged_by_javascript}; whole gate {time.monotonic() - started:.0f} s")
  print(f"      wrote {evidence_path}")
  print("\n=== ALL PHASE 5 R5 PYTHON AND JAVASCRIPT AGREEMENT (C5.4) CHECKS PASS ===")


if __name__ == "__main__":
  main()
