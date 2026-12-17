"""Helpers shared by the Phase 5 gates (C5.x, recipe R5 "Break-Glass Seal"): a small TEST WORLD made with the REAL List Publisher (a SEALED list: the entry of each agent is made by the
publisher from the agent's enrollment commitment and the identifier of its validated credential), the test key of a Disclosure Agent, and the doubles that sit AROUND the components under
test (the proof engine that records and can fail comes from tools/phase3_gate_helpers.py). Nothing here re-implements a part of the library that a gate tests: the agents' presentations are
made by the recipe's own public create function and judged by its own public verify function (methodology rule: never bypass the component in its tests).

Development tooling, not part of the released library.
"""
from __future__ import annotations

import random
import shutil
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, NamedTuple, Optional, Sequence, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "python"))
sys.path.insert(0, str(PROJECT_ROOT / "tools"))

import phase2_test_world_builder as world_builder  # noqa: E402
from phase3_gate_helpers import ProofEngineThatRecordsEveryCallAndCanBeToldToFail, make_fresh_challenge_wire_text  # noqa: E402,F401  (re-exported for the Phase 5 gates)
from airs_zero_knowledge_privacy_recipes.core.baby_jubjub_embedded_curve_arithmetic import derive_public_key_point_from_canonical_secret_scalar  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.hash_uses_with_domain_separation_labels import compute_list_entry_from_public_key_point  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.protocol_conventions_and_encodings import encode_field_element_as_wire_text  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.signed_root_records import TrustedSignedListRoot, trust_signed_list_roots  # noqa: E402
from airs_zero_knowledge_privacy_recipes.publisher.agent_credential_validation import ValidatedAgentCredential  # noqa: E402
from airs_zero_knowledge_privacy_recipes.publisher.list_publisher_core import ListDefinition, ListPublisher  # noqa: E402
from airs_zero_knowledge_privacy_recipes.recipe_modules_locator import load_recipe_module  # noqa: E402

R5_RECIPE_DIRECTORY_NAME = "r5-sealed-identifier-for-disclosure-agent"
R5_RECIPE_MODULE_FILE_STEM = "sealed_identifier_for_disclosure_agent"
WORLD_CLOCK_UNIX_SECONDS = 1_800_000_000          # the clock of the publisher and the verifiers of the world (a fixed time, so that every run is the same)
SMALL_MINIMUM_LIST_SIZE_FOR_THE_SMALL_WORLD = 2   # the world has a handful of agents, far fewer than the default minimum list size of the specification
THIS_GATES_OWN_COPY_OF_THE_CONSONANTS_OF_THE_IDENTIFIER_GRAMMAR = "bcdfghjkmnpqrstvwxz"  # draft-drake-agent-identity-registry-06 section 3.1 (gate C5.0 compares it with the draft and the specification)


def load_python_r5_module():
  return load_recipe_module(R5_RECIPE_DIRECTORY_NAME, R5_RECIPE_MODULE_FILE_STEM)


# ------------------------------------------------------------------------------------------------------------------------------------- the points that no key or box may be
# The arithmetic below is this file's OWN (the curve equation and the group law come from the specification of the curve, not from the library's checks that the gates test): the gates
# use these points to try the refusals of the library, so the points are not taken from the library's own idea of what is acceptable.
BABY_JUBJUB_FIELD_PRIME = 21888242871839275222246405745257275088548364400416034343698204186575808495617
BABY_JUBJUB_A = 168700
BABY_JUBJUB_D = 168696
BABY_JUBJUB_NEUTRAL = (0, 1)


def is_on_the_curve_by_the_equation_a_x2_plus_y2_equals_1_plus_d_x2_y2(point: Tuple[int, int]) -> bool:
  x_value, y_value = point
  prime = BABY_JUBJUB_FIELD_PRIME
  return (BABY_JUBJUB_A * x_value * x_value + y_value * y_value - 1 - BABY_JUBJUB_D * x_value * x_value * y_value * y_value) % prime == 0


def add_two_points_by_the_twisted_edwards_group_law(first: Tuple[int, int], second: Tuple[int, int]) -> Tuple[int, int]:
  prime = BABY_JUBJUB_FIELD_PRIME
  x1, y1 = first
  x2, y2 = second
  product_of_both = BABY_JUBJUB_D * x1 * x2 * y1 * y2 % prime
  new_x = (x1 * y2 + y1 * x2) * pow(1 + product_of_both, -1, prime) % prime
  new_y = (y1 * y2 - BABY_JUBJUB_A * x1 * x2) * pow(1 - product_of_both, -1, prime) % prime
  return (new_x, new_y)


def multiply_a_point_by_a_non_negative_integer_by_double_and_add(point: Tuple[int, int], multiplier: int) -> Tuple[int, int]:
  result = BABY_JUBJUB_NEUTRAL
  addend = point
  while multiplier > 0:
    if multiplier & 1:
      result = add_two_points_by_the_twisted_edwards_group_law(result, addend)
    addend = add_two_points_by_the_twisted_edwards_group_law(addend, addend)
    multiplier >>= 1
  return result


def compute_the_square_root_modulo_the_field_prime(value: int) -> int:
  prime = BABY_JUBJUB_FIELD_PRIME
  quotient, power_of_two = prime - 1, 0
  while quotient % 2 == 0:
    quotient //= 2
    power_of_two += 1
  non_residue = 2
  while pow(non_residue, (prime - 1) // 2, prime) != prime - 1:
    non_residue += 1
  current_exponent, current_root = power_of_two, pow(non_residue, quotient, prime)
  value_power = pow(value, quotient, prime)
  result = pow(value, (quotient + 1) // 2, prime)
  while value_power != 1:
    order_of_value_power, probe = 0, value_power
    while probe != 1:
      probe = probe * probe % prime
      order_of_value_power += 1
    adjustment = pow(current_root, 1 << (current_exponent - order_of_value_power - 1), prime)
    result = result * adjustment % prime
    current_root = adjustment * adjustment % prime
    value_power = value_power * current_root % prime
    current_exponent = order_of_value_power
  if result * result % prime != value:
    raise AssertionError("square root failed")
  return result


def find_the_eight_points_of_the_small_order_subgroup_grouped_by_their_order(order_of_the_prime_order_subgroup: int) -> Dict[int, List[Tuple[int, int]]]:
  """The points whose order divides 8 (the cofactor of Baby Jubjub): l times any curve point is one of them. Collected from curve points until all eight are found; the result must be
  exactly one point of order 1, one of order 2, two of order 4 and four of order 8 (a cyclic group of order 8). Returns {order: [points]}."""
  prime = BABY_JUBJUB_FIELD_PRIME
  small_order_points = set()
  y_value = 5
  while len(small_order_points) < 8:
    y_value += 1
    if y_value > 5000:
      raise AssertionError("could not find the eight points of the small order subgroup among the first 5000 y values")
    numerator = (1 - y_value * y_value) % prime
    denominator = (BABY_JUBJUB_A - BABY_JUBJUB_D * y_value * y_value) % prime
    if denominator == 0:
      continue
    x_squared = numerator * pow(denominator, -1, prime) % prime
    if pow(x_squared, (prime - 1) // 2, prime) != 1:
      continue
    x_value = compute_the_square_root_modulo_the_field_prime(x_squared)
    for candidate in ((x_value, y_value), ((prime - x_value) % prime, y_value)):
      if is_on_the_curve_by_the_equation_a_x2_plus_y2_equals_1_plus_d_x2_y2(candidate):
        small_order_points.add(multiply_a_point_by_a_non_negative_integer_by_double_and_add(candidate, order_of_the_prime_order_subgroup))
  points_by_order: Dict[int, List[Tuple[int, int]]] = {}
  for point in sorted(small_order_points):
    order = 1
    while multiply_a_point_by_a_non_negative_integer_by_double_and_add(point, order) != BABY_JUBJUB_NEUTRAL:
      order += 1
    points_by_order.setdefault(order, []).append(point)
  if sorted((order, len(points)) for order, points in points_by_order.items()) != [(1, 1), (2, 1), (4, 2), (8, 4)]:
    raise AssertionError(f"the small order subgroup found is not cyclic of order 8: {sorted((order, len(points)) for order, points in points_by_order.items())}")
  return points_by_order


class PointThatNoKeyAndNoBoxMayBeWithTheReasonItIsBad(NamedTuple):
  description: str
  point: Tuple[int, int]
  the_circuit_would_accept_it_as_a_key: bool  # True only for the keys that have a part in the prime-order subgroup and a part of small order (measured by gate C5.1)


def make_the_points_that_no_key_and_no_box_may_be(an_honest_point_of_the_prime_order_subgroup: Tuple[int, int], order_of_the_prime_order_subgroup: int) -> List[PointThatNoKeyAndNoBoxMayBeWithTheReasonItIsBad]:
  """Every kind of point that the library must refuse as the key of a Disclosure Agent and as the ephemeral key R of a box, each with the reason it is bad, and each CHECKED here by this
  file's own arithmetic to be what its description says: the neutral point, the point of order 2, the six points of order 4 or 8, the seven mixed points (the honest point plus a point of
  order 2, 4 or 8: a part in the prime-order subgroup and a part of small order), a point that is not on the curve, a point whose coordinate is not a canonical field element."""
  prime = BABY_JUBJUB_FIELD_PRIME
  points_by_order = find_the_eight_points_of_the_small_order_subgroup_grouped_by_their_order(order_of_the_prime_order_subgroup)
  bad_points: List[PointThatNoKeyAndNoBoxMayBeWithTheReasonItIsBad] = []
  if multiply_a_point_by_a_non_negative_integer_by_double_and_add(an_honest_point_of_the_prime_order_subgroup, order_of_the_prime_order_subgroup) != BABY_JUBJUB_NEUTRAL:
    raise AssertionError("the honest point given is not in the prime-order subgroup")
  for order in (1, 2, 4, 8):
    for index_within_order, point in enumerate(points_by_order[order]):
      if order == 1:
        description = "the neutral point (0, 1)"
      else:
        description = f"a point of order {order} (number {index_within_order + 1} of {len(points_by_order[order])}; no part in the prime-order subgroup)"
      bad_points.append(PointThatNoKeyAndNoBoxMayBeWithTheReasonItIsBad(description, point, False))
  for order in (2, 4, 8):
    for index_within_order, small_order_point in enumerate(points_by_order[order]):
      mixed_point = add_two_points_by_the_twisted_edwards_group_law(an_honest_point_of_the_prime_order_subgroup, small_order_point)
      if not is_on_the_curve_by_the_equation_a_x2_plus_y2_equals_1_plus_d_x2_y2(mixed_point) or mixed_point[0] == 0:
        raise AssertionError("a mixed point was not a point of the curve with x not 0")
      small_order_part_of_the_mixed_point = multiply_a_point_by_a_non_negative_integer_by_double_and_add(mixed_point, order_of_the_prime_order_subgroup)
      if small_order_part_of_the_mixed_point == BABY_JUBJUB_NEUTRAL or multiply_a_point_by_a_non_negative_integer_by_double_and_add(small_order_part_of_the_mixed_point, order) != BABY_JUBJUB_NEUTRAL:
        raise AssertionError("l times a mixed point must be a point of small order that is not the neutral point (the mixed point has a part outside the prime-order subgroup)")
      bad_points.append(PointThatNoKeyAndNoBoxMayBeWithTheReasonItIsBad(
        f"the honest point plus a point of order {order} (number {index_within_order + 1} of {len(points_by_order[order])}): a part in the prime-order subgroup and a part of small order",
        mixed_point, True))
  off_curve_point = (1, 1)
  if is_on_the_curve_by_the_equation_a_x2_plus_y2_equals_1_plus_d_x2_y2(off_curve_point):
    raise AssertionError("the point (1, 1) was meant to be off the curve")
  bad_points.append(PointThatNoKeyAndNoBoxMayBeWithTheReasonItIsBad("(1, 1): not a point of the curve", off_curve_point, False))
  non_canonical_point = (an_honest_point_of_the_prime_order_subgroup[0] + prime, an_honest_point_of_the_prime_order_subgroup[1])
  if not is_on_the_curve_by_the_equation_a_x2_plus_y2_equals_1_plus_d_x2_y2(non_canonical_point):
    raise AssertionError("the non-canonical point was meant to satisfy the curve equation")
  bad_points.append(PointThatNoKeyAndNoBoxMayBeWithTheReasonItIsBad("the honest point with x + p written for x: not canonical field elements", non_canonical_point, False))
  return bad_points


def make_canonical_identifier_text_from_namespace_and_twenty_consonants(namespace: str, twenty_consonants: str) -> str:
  if len(twenty_consonants) != 20:
    raise ValueError("an identifier has twenty consonants")
  groups = [twenty_consonants[position:position + 5] for position in range(0, 20, 5)]
  return f"urn:aid:{namespace}:id-" + "-".join(groups)


def make_the_identifiers_of_the_standard_sealed_world(world_seed_text: str) -> List[str]:
  """The longest identifier the grammar allows (global, all last letters), the first one (global, all first letters), the same two in the test namespace, and a random one."""
  alphabet = THIS_GATES_OWN_COPY_OF_THE_CONSONANTS_OF_THE_IDENTIFIER_GRAMMAR
  random_source = random.Random("sealed-world-identifiers|" + world_seed_text)
  random_consonants = "".join(random_source.choice(alphabet) for _ in range(20))
  return [make_canonical_identifier_text_from_namespace_and_twenty_consonants("global", alphabet[-1] * 20),
          make_canonical_identifier_text_from_namespace_and_twenty_consonants("global", alphabet[0] * 20),
          make_canonical_identifier_text_from_namespace_and_twenty_consonants("test", alphabet[-1] * 20),
          make_canonical_identifier_text_from_namespace_and_twenty_consonants("test", alphabet[0] * 20),
          make_canonical_identifier_text_from_namespace_and_twenty_consonants("global", random_consonants)]


class AgentOfTheSealedWorld(NamedTuple):
  index: int
  secret_scalar: int
  canonical_identifier_text: str
  enrollment_commitment: int


class SealedWorld(NamedTuple):
  """A publisher (real, SQLite file in a temporary directory) with one SEALED list that holds all the agents, the signed root and the list file as an agent holds them, the trusted set as a
  verifier holds it, and the (test-only) secret and public key of a Disclosure Agent. `remove_the_world` deletes the directory."""
  directory: Path
  publisher: ListPublisher
  publisher_signing_seed_hexadecimal: str
  sealed_list_name: str
  ordinary_list_name: str
  agents: Tuple[AgentOfTheSealedWorld, ...]
  published_list_text: str
  signed_root_record: Dict[str, Any]
  trusted_signed_list_roots: List[TrustedSignedListRoot]
  publisher_public_key_hexadecimal: str
  disclosure_agent_secret_scalar: int
  disclosure_agent_public_key: Tuple[int, int]
  relying_party_origin: str
  period_text: str


def build_sealed_world(world_seed_text: str, canonical_identifier_texts: Optional[Sequence[str]] = None, sealed_list_name: str = "sealed-demo-list",
                       relying_party_origin: str = "https://shop.example", period_text: str = "2026-12") -> SealedWorld:
  directory = Path(tempfile.mkdtemp(prefix="airs_zkpr_sealed_world_"))
  signing_seed = world_builder.derive_test_publisher_signing_seed_hexadecimal(world_seed_text)
  publisher = ListPublisher(directory / "publisher.sqlite", signing_seed, clock_returning_unix_seconds=lambda: WORLD_CLOCK_UNIX_SECONDS)
  ordinary_list_name = "ordinary-demo-list"
  publisher.create_list_if_absent(ListDefinition(sealed_list_name, ("sovereign",), 20, "a sealed list for recipe R5", None, True))
  publisher.create_list_if_absent(ListDefinition(ordinary_list_name, ("sovereign",), 20, "an ordinary list"))
  identifiers = list(make_the_identifiers_of_the_standard_sealed_world(world_seed_text) if canonical_identifier_texts is None else canonical_identifier_texts)
  agents: List[AgentOfTheSealedWorld] = []
  for index, identifier in enumerate(identifiers):
    secret = world_builder.derive_test_secret_from_seed_text_and_index(world_seed_text, index)
    commitment = compute_list_entry_from_public_key_point(derive_public_key_point_from_canonical_secret_scalar(secret))
    credential = ValidatedAgentCredential(identifier, "sovereign", {}, f"token-{index}", "https://issuer.example", WORLD_CLOCK_UNIX_SECONDS + 10 ** 6)
    publisher.enroll_commitment_for_authenticated_agent(sealed_list_name, encode_field_element_as_wire_text(commitment), credential)
    publisher.enroll_commitment_for_authenticated_agent(ordinary_list_name, encode_field_element_as_wire_text(commitment), credential)
    agents.append(AgentOfTheSealedWorld(index, secret, identifier, commitment))
  record = publisher.get_current_signed_root_record(sealed_list_name)
  disclosure_agent_secret = world_builder.derive_test_secret_from_seed_text_and_index(world_seed_text + "|disclosure-agent", 0)
  return SealedWorld(directory, publisher, signing_seed, sealed_list_name, ordinary_list_name, tuple(agents), publisher.get_published_list_text(sealed_list_name), record,
                     trust_signed_list_roots([record], [publisher.publisher_public_key_hexadecimal]), publisher.publisher_public_key_hexadecimal, disclosure_agent_secret,
                     derive_public_key_point_from_canonical_secret_scalar(disclosure_agent_secret), relying_party_origin, period_text)


def remove_the_world(world: SealedWorld) -> None:
  shutil.rmtree(world.directory, ignore_errors=True)


def create_presentation_with_the_recipe_function(world: SealedWorld, agent: AgentOfTheSealedWorld, challenge: str, engine: Any = None,
                                                 disclosure_agent_public_key: Optional[Tuple[int, int]] = None, ephemeral_secret_scalar_for_tests_only: Optional[int] = None,
                                                 canonical_identifier_text: Optional[str] = None, published_list_text: Optional[str] = None, signed_root_record: Optional[Dict[str, Any]] = None,
                                                 secret_scalar: Optional[int] = None, minimum_list_size: int = SMALL_MINIMUM_LIST_SIZE_FOR_THE_SMALL_WORLD) -> Dict[str, Any]:
  """The agent side, through the recipe's own public create function. Every option has the world's value unless a gate passes another one."""
  module = load_python_r5_module()
  return module.create_sealed_identifier_presentation(
    secret_scalar=agent.secret_scalar if secret_scalar is None else secret_scalar,
    canonical_identifier_text=agent.canonical_identifier_text if canonical_identifier_text is None else canonical_identifier_text,
    published_list_text=world.published_list_text if published_list_text is None else published_list_text,
    signed_root_record=world.signed_root_record if signed_root_record is None else signed_root_record,
    trusted_publisher_public_keys_hexadecimal=[world.publisher_public_key_hexadecimal], relying_party_origin=world.relying_party_origin, nickname_period=world.period_text,
    challenge=challenge, disclosure_agent_public_key=world.disclosure_agent_public_key if disclosure_agent_public_key is None else disclosure_agent_public_key,
    minimum_list_size=minimum_list_size, now_unix_seconds=WORLD_CLOCK_UNIX_SECONDS + 100, groth16_proof_generation_engine=engine,
    ephemeral_secret_scalar_for_tests_only=ephemeral_secret_scalar_for_tests_only)


def verify_presentation_with_the_recipe_function(world: SealedWorld, presentation: Any, expected_challenge: Any, challenge_registry: Any = None,
                                                 disclosure_agent_public_key: Optional[Tuple[int, int]] = None, relying_party_origin: Any = None, nickname_period: Any = None,
                                                 trusted_signed_list_roots: Any = None, minimum_list_size: Optional[int] = None, now_unix_seconds: Optional[int] = None,
                                                 maximum_root_age_in_seconds: Optional[int] = None) -> Any:
  """The relying party side, through the recipe's own public verify function. `challenge_registry=None` makes the library use ITS default registry of the process, which is shared by every
  call that passes None: gates that need a registry of their own pass one."""
  module = load_python_r5_module()
  options: Dict[str, Any] = {
    "presentation": presentation, "relying_party_origin": world.relying_party_origin if relying_party_origin is None else relying_party_origin,
    "nickname_period": world.period_text if nickname_period is None else nickname_period, "expected_challenge": expected_challenge,
    "disclosure_agent_public_key": world.disclosure_agent_public_key if disclosure_agent_public_key is None else disclosure_agent_public_key,
    "trusted_signed_list_roots": world.trusted_signed_list_roots if trusted_signed_list_roots is None else trusted_signed_list_roots,
    "minimum_list_size": SMALL_MINIMUM_LIST_SIZE_FOR_THE_SMALL_WORLD if minimum_list_size is None else minimum_list_size,
    "challenge_registry": challenge_registry, "now_unix_seconds": WORLD_CLOCK_UNIX_SECONDS + 100 if now_unix_seconds is None else now_unix_seconds}
  if maximum_root_age_in_seconds is not None:
    options["maximum_root_age_in_seconds"] = maximum_root_age_in_seconds
  return module.verify_sealed_identifier_presentation(**options)
