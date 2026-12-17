"""Helpers shared by the Phase 3 gates (C3.x, recipe R4 "Speed Limit"): a small TEST WORLD made with the REAL List Publisher (a rate list and an ordinary list, a few enrolled agents), and
small doubles that sit AROUND the components under test (a proof engine that records and can fail, a clock). Nothing here re-implements a part of the library that a gate tests: the
agents' presentations are made by the recipe's own public create function and judged by its own public verify function (methodology rule: never bypass the component in its tests).

Development tooling, not part of the released library.
"""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import threading
from pathlib import Path
from typing import Any, Callable, Dict, List, NamedTuple, Optional, Sequence, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "python"))
sys.path.insert(0, str(PROJECT_ROOT / "tools"))

import phase2_test_world_builder as world_builder  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.baby_jubjub_embedded_curve_arithmetic import derive_public_key_point_from_canonical_secret_scalar  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.hash_uses_with_domain_separation_labels import compute_list_entry_from_public_key_point  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.protocol_conventions_and_encodings import (encode_field_element_as_wire_text,  # noqa: E402
                                                                                         generate_fresh_random_challenge_field_element)
from airs_zero_knowledge_privacy_recipes.core.signed_root_records import TrustedSignedListRoot, trust_signed_list_roots  # noqa: E402
from airs_zero_knowledge_privacy_recipes.presentations.list_membership_presentations import get_default_groth16_generation_engine  # noqa: E402
from airs_zero_knowledge_privacy_recipes.proving.proof_engine_interfaces import (CircuitArtifactPaths, Groth16ProofAndPublicSignals,  # noqa: E402
                                                                                 Groth16ProofGenerationEngine)
from airs_zero_knowledge_privacy_recipes.publisher.agent_credential_validation import ValidatedAgentCredential  # noqa: E402
from airs_zero_knowledge_privacy_recipes.publisher.list_publisher_core import ListDefinition, ListPublisher  # noqa: E402
from airs_zero_knowledge_privacy_recipes.recipe_modules_locator import load_recipe_module  # noqa: E402

R4_RECIPE_DIRECTORY_NAME = "r4-speed-limit-numbered-tickets"
R4_RECIPE_MODULE_FILE_STEM = "speed_limit_numbered_tickets"
WORLD_CLOCK_UNIX_SECONDS = 1_800_000_000          # the clock of the publisher and the verifiers of the world (a fixed time, so that every run is the same)
SMALL_MINIMUM_LIST_SIZE_FOR_THE_SMALL_WORLD = 2   # the world has a handful of agents, far fewer than the default minimum list size of the specification


def load_python_r4_module():
  return load_recipe_module(R4_RECIPE_DIRECTORY_NAME, R4_RECIPE_MODULE_FILE_STEM)


class AgentOfTheRateWorld(NamedTuple):
  index: int
  secret_scalar: int
  canonical_identifier: str
  enrollment_commitment: int


class RateWorld(NamedTuple):
  """A publisher (real, SQLite file in a temporary directory) with two RATE lists (limits `ticket_limit_per_period` and `second_rate_list_ticket_limit_per_period`) and one ordinary
  list, all holding the same agents; the signed root, the list file and the trusted set of each rate list as a verifier holds them. `publisher_signing_seed_hexadecimal` is the
  (test-only) key of the publisher, for gates that must sign a record of their own."""
  directory: Path
  publisher: ListPublisher
  publisher_signing_seed_hexadecimal: str
  rate_list_name: str
  second_rate_list_name: str
  ordinary_list_name: str
  ticket_limit_per_period: int
  second_rate_list_ticket_limit_per_period: int
  agents: Tuple[AgentOfTheRateWorld, ...]
  published_list_text: str
  signed_root_record: Dict[str, Any]
  trusted_signed_list_roots: List[TrustedSignedListRoot]
  second_published_list_text: str
  second_signed_root_record: Dict[str, Any]
  second_trusted_signed_list_roots: List[TrustedSignedListRoot]
  publisher_public_key_hexadecimal: str
  relying_party_origin: str
  period_text: str


def build_rate_world(world_seed_text: str, number_of_agents: int = 6, ticket_limit_per_period: int = 3, second_rate_list_ticket_limit_per_period: int = 4,
                     rate_list_name: str = "rate-demo-list", second_rate_list_name: str = "rate-demo-list-two", relying_party_origin: str = "https://api.example",
                     period_text: str = "2026-12-15") -> RateWorld:
  directory = Path(tempfile.mkdtemp(prefix="airs_zkpr_rate_world_"))
  signing_seed = world_builder.derive_test_publisher_signing_seed_hexadecimal(world_seed_text)
  publisher = ListPublisher(directory / "publisher.sqlite", signing_seed, clock_returning_unix_seconds=lambda: WORLD_CLOCK_UNIX_SECONDS)
  ordinary_list_name = "ordinary-demo-list"
  publisher.create_list_if_absent(ListDefinition(rate_list_name, ("sovereign",), 20, "a rate list for recipe R4", ticket_limit_per_period))
  publisher.create_list_if_absent(ListDefinition(second_rate_list_name, ("sovereign",), 20, "a second rate list for recipe R4", second_rate_list_ticket_limit_per_period))
  publisher.create_list_if_absent(ListDefinition(ordinary_list_name, ("sovereign",), 20, "an ordinary list"))
  agents: List[AgentOfTheRateWorld] = []
  for index in range(number_of_agents):
    secret = world_builder.derive_test_secret_from_seed_text_and_index(world_seed_text, index)
    commitment = compute_list_entry_from_public_key_point(derive_public_key_point_from_canonical_secret_scalar(secret))
    identifier = "urn:aid:global:id-" + "-".join(chr(ord("a") + index) * 5 for _ in range(4))
    credential = ValidatedAgentCredential(identifier, "sovereign", {}, f"token-{index}", "https://issuer.example", WORLD_CLOCK_UNIX_SECONDS + 10 ** 6)
    for list_name in (rate_list_name, second_rate_list_name, ordinary_list_name):
      publisher.enroll_commitment_for_authenticated_agent(list_name, encode_field_element_as_wire_text(commitment), credential)
    agents.append(AgentOfTheRateWorld(index, secret, identifier, commitment))
  record = publisher.get_current_signed_root_record(rate_list_name)
  second_record = publisher.get_current_signed_root_record(second_rate_list_name)
  return RateWorld(directory, publisher, signing_seed, rate_list_name, second_rate_list_name, ordinary_list_name, ticket_limit_per_period, second_rate_list_ticket_limit_per_period,
                   tuple(agents), publisher.get_published_list_text(rate_list_name), record, trust_signed_list_roots([record], [publisher.publisher_public_key_hexadecimal]),
                   publisher.get_published_list_text(second_rate_list_name), second_record,
                   trust_signed_list_roots([second_record], [publisher.publisher_public_key_hexadecimal]), publisher.publisher_public_key_hexadecimal, relying_party_origin,
                   period_text)


def make_fresh_challenge_wire_text() -> str:
  return encode_field_element_as_wire_text(generate_fresh_random_challenge_field_element())


class ProofEngineThatRecordsEveryCallAndCanBeToldToFail(Groth16ProofGenerationEngine):
  """Wraps the real proof engine. Records the circuit input of each call, runs an optional observer BEFORE the real engine is called (to look at the state of the world at that
  moment), and raises RuntimeError at the calls whose 1-based numbers are in `numbers_of_the_calls_that_crash` (a crash while proving, before any proof exists)."""

  def __init__(self, numbers_of_the_calls_that_crash: Sequence[int] = (), observer_called_before_the_real_engine: Optional[Callable[[Dict[str, Any]], None]] = None) -> None:
    self._real_engine = get_default_groth16_generation_engine()
    self._numbers_of_the_calls_that_crash = set(numbers_of_the_calls_that_crash)
    self._observer = observer_called_before_the_real_engine
    self._lock = threading.Lock()
    self.circuit_inputs_of_every_call: List[Dict[str, Any]] = []

  @property
  def number_of_calls(self) -> int:
    return len(self.circuit_inputs_of_every_call)

  def generate_groth16_proof_from_circuit_input(self, circuit_artifact_paths: CircuitArtifactPaths, circuit_input) -> Groth16ProofAndPublicSignals:
    with self._lock:
      self.circuit_inputs_of_every_call.append(dict(circuit_input))
      call_number = len(self.circuit_inputs_of_every_call)
    if self._observer is not None:
      self._observer(dict(circuit_input))
    if call_number in self._numbers_of_the_calls_that_crash:
      raise RuntimeError("simulated crash while proving")
    return self._real_engine.generate_groth16_proof_from_circuit_input(circuit_artifact_paths, circuit_input)


def create_presentation_with_the_recipe_function(world: RateWorld, agent: AgentOfTheRateWorld, request_text: str, challenge: str, ticket_book: Any,
                                                 ticket_place_of_an_earlier_attempt_to_repeat_exactly: Optional[int] = None, engine: Any = None,
                                                 relying_party_origin: Optional[str] = None, period_text: Optional[str] = None, published_list_text: Optional[str] = None,
                                                 signed_root_record: Optional[Dict[str, Any]] = None, ticket_limit_per_period: Optional[int] = None,
                                                 minimum_list_size: int = SMALL_MINIMUM_LIST_SIZE_FOR_THE_SMALL_WORLD) -> Dict[str, Any]:
  """The agent side, through the recipe's own public create function. Every option has the world's value unless a gate passes another one."""
  module = load_python_r4_module()
  return module.create_speed_limit_presentation(
    secret_scalar=agent.secret_scalar, published_list_text=world.published_list_text if published_list_text is None else published_list_text,
    signed_root_record=world.signed_root_record if signed_root_record is None else signed_root_record,
    trusted_publisher_public_keys_hexadecimal=[world.publisher_public_key_hexadecimal],
    relying_party_origin=world.relying_party_origin if relying_party_origin is None else relying_party_origin,
    period_text=world.period_text if period_text is None else period_text, request_text=request_text, challenge=challenge,
    ticket_limit_per_period=world.ticket_limit_per_period if ticket_limit_per_period is None else ticket_limit_per_period, ticket_book=ticket_book,
    ticket_place_of_an_earlier_attempt_to_repeat_exactly=ticket_place_of_an_earlier_attempt_to_repeat_exactly, minimum_list_size=minimum_list_size,
    now_unix_seconds=WORLD_CLOCK_UNIX_SECONDS + 100, groth16_proof_generation_engine=engine)


def verify_presentation_with_the_recipe_function(world: RateWorld, presentation: Any, request_text: Any, expected_challenge: Any, seen_ticket_registry: Any,
                                                 challenge_registry: Any = None, relying_party_origin: Any = None, period_text: Any = None, ticket_limit_per_period: Any = None,
                                                 trusted_signed_list_roots: Any = None, minimum_list_size: Optional[int] = None, now_unix_seconds: Optional[int] = None,
                                                 maximum_root_age_in_seconds: Optional[int] = None) -> Any:
  """The relying party side, through the recipe's own public verify function. `challenge_registry=None` makes the library use ITS default registry of the process, which is
  shared by every call that passes None: gates that need a registry of their own pass one."""
  module = load_python_r4_module()
  options: Dict[str, Any] = {
    "presentation": presentation, "relying_party_origin": world.relying_party_origin if relying_party_origin is None else relying_party_origin,
    "period_text": world.period_text if period_text is None else period_text, "request_text": request_text, "expected_challenge": expected_challenge,
    "ticket_limit_per_period": world.ticket_limit_per_period if ticket_limit_per_period is None else ticket_limit_per_period,
    "trusted_signed_list_roots": world.trusted_signed_list_roots if trusted_signed_list_roots is None else trusted_signed_list_roots,
    "minimum_list_size": SMALL_MINIMUM_LIST_SIZE_FOR_THE_SMALL_WORLD if minimum_list_size is None else minimum_list_size,
    "challenge_registry": challenge_registry, "seen_ticket_registry": seen_ticket_registry, "now_unix_seconds": WORLD_CLOCK_UNIX_SECONDS + 100 if now_unix_seconds is None else now_unix_seconds}
  if maximum_root_age_in_seconds is not None:
    options["maximum_root_age_in_seconds"] = maximum_root_age_in_seconds
  return module.verify_speed_limit_presentation(**options)


# ------------------------------------------------------------------------------------------------------------------------------------- the JavaScript library, by scripted scenario

JAVASCRIPT_SPEED_LIMIT_SCENARIO_DRIVER_PATH = PROJECT_ROOT / "tools" / "node_speed_limit_scenario_driver_for_the_javascript_gates.mjs"


def run_speed_limit_scenario_in_javascript(world: RateWorld, steps: Sequence[Dict[str, Any]], trusted_signed_list_root_records: Optional[Sequence[Dict[str, Any]]] = None,
                                           timeout_seconds: int = 1800) -> List[Dict[str, Any]]:
  """Runs the steps IN ORDER inside ONE Node process (books and servers named in the steps keep their state from step to step) through the real public functions of the
  JavaScript library; see the header of tools/node_speed_limit_scenario_driver_for_the_javascript_gates.mjs. Returns one outcome dictionary per step. A step that the library
  refuses is an outcome (`ok` false); a failure of the driver itself raises AssertionError."""
  records = [world.signed_root_record] if trusted_signed_list_root_records is None else list(trusted_signed_list_root_records)
  request = {"trusted_signed_list_root_records": records, "trusted_publisher_public_keys_hexadecimal": [world.publisher_public_key_hexadecimal], "steps": list(steps)}
  completed = subprocess.run(["node", str(JAVASCRIPT_SPEED_LIMIT_SCENARIO_DRIVER_PATH)], input=json.dumps(request), capture_output=True, text=True, timeout=timeout_seconds, cwd=PROJECT_ROOT)
  if completed.returncode != 0 or not completed.stdout.strip():
    raise AssertionError(f"the JavaScript scenario driver failed (exit {completed.returncode}): stderr tail {completed.stderr[-800:]!r}")
  reply = json.loads(completed.stdout)
  if not reply.get("ok"):
    raise AssertionError(f"the JavaScript scenario driver refused the request: {reply}")
  if len(reply["steps"]) != len(steps):
    raise AssertionError("the JavaScript scenario driver returned a different number of step outcomes than steps")
  return reply["steps"]


def make_a_javascript_create_step(world: RateWorld, agent: AgentOfTheRateWorld, step_name: str, book_name: str, request_text: str, challenge: str,
                                  ticket_place_of_an_earlier_attempt_to_repeat_exactly: Optional[int] = None, engine_for_the_test: Optional[str] = None,
                                  relying_party_origin: Optional[str] = None, period_text: Optional[str] = None, ticket_limit_per_period: Optional[int] = None,
                                  published_list_text: Optional[str] = None, signed_root_record: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
  """One 'create' step for the JavaScript scenario driver, with the world's values unless a gate passes another one."""
  options: Dict[str, Any] = {
    "secret_scalar_decimal_text": str(agent.secret_scalar), "published_list_text": world.published_list_text if published_list_text is None else published_list_text,
    "signed_root_record": world.signed_root_record if signed_root_record is None else signed_root_record,
    "trusted_publisher_public_keys_hexadecimal": [world.publisher_public_key_hexadecimal],
    "relying_party_origin": world.relying_party_origin if relying_party_origin is None else relying_party_origin,
    "period_text": world.period_text if period_text is None else period_text, "request_text": request_text, "challenge": challenge,
    "ticket_limit_per_period": world.ticket_limit_per_period if ticket_limit_per_period is None else ticket_limit_per_period,
    "minimum_list_size": SMALL_MINIMUM_LIST_SIZE_FOR_THE_SMALL_WORLD, "now_unix_seconds": WORLD_CLOCK_UNIX_SECONDS + 100}
  if ticket_place_of_an_earlier_attempt_to_repeat_exactly is not None:
    options["ticket_place_of_an_earlier_attempt_to_repeat_exactly"] = ticket_place_of_an_earlier_attempt_to_repeat_exactly
  if engine_for_the_test is not None:
    options["engine_for_the_test"] = engine_for_the_test
  return {"name": step_name, "action": "create", "book": book_name, "options": options}


def make_a_javascript_verify_step(world: RateWorld, step_name: str, server_name: str, presentation: Any, request_text: Any, expected_challenge: Any,
                                  relying_party_origin: Any = None, period_text: Any = None, ticket_limit_per_period: Any = None) -> Dict[str, Any]:
  """One 'verify' step for the JavaScript scenario driver, with the world's values unless a gate passes another one."""
  return {"name": step_name, "action": "verify", "server": server_name, "presentation": presentation,
          "options": make_the_verify_options_of_a_javascript_step(world, request_text, expected_challenge, relying_party_origin, period_text, ticket_limit_per_period)}


def make_the_verify_options_of_a_javascript_step(world: RateWorld, request_text: Any, expected_challenge: Any, relying_party_origin: Any = None, period_text: Any = None,
                                                 ticket_limit_per_period: Any = None) -> Dict[str, Any]:
  return {"relying_party_origin": world.relying_party_origin if relying_party_origin is None else relying_party_origin,
          "period_text": world.period_text if period_text is None else period_text, "request_text": request_text, "expected_challenge": expected_challenge,
          "ticket_limit_per_period": world.ticket_limit_per_period if ticket_limit_per_period is None else ticket_limit_per_period,
          "minimum_list_size": SMALL_MINIMUM_LIST_SIZE_FOR_THE_SMALL_WORLD, "now_unix_seconds": WORLD_CLOCK_UNIX_SECONDS + 100}
