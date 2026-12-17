"""Helpers shared by the Phase 4 gates (C4.x, recipe R8 "Invisible Reputation" and the Mark Publisher): a small TEST WORLD made with the REAL Mark Publisher (issuers with throw-away P-256
keys, a bad marks list and a good marks list, marks left by real signed intake) next to the real List Publisher world of the earlier phases, plus small doubles that sit AROUND the
components under test (a clock; a proof engine that records what it was asked and what it answered). Nothing here re-implements a part of the library that a gate tests: the agents'
presentations are made by the recipe's own public create function and judged by its own public verify function, in Python and in JavaScript (methodology rule: never bypass the component
in its tests).

Development tooling, not part of the released library.
"""
from __future__ import annotations

import json
import socketserver
import subprocess
import sys
import tempfile
import threading
from pathlib import Path
from typing import Any, Dict, List, NamedTuple, Optional, Sequence, Tuple
from wsgiref.simple_server import WSGIRequestHandler, WSGIServer, make_server

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "python"))
sys.path.insert(0, str(PROJECT_ROOT / "tools"))

import phase2_test_world_builder as list_world_builder  # noqa: E402
from airs_zero_knowledge_privacy_recipes.clients.list_publisher_http_client import UrllibHttpTransport  # noqa: E402
from airs_zero_knowledge_privacy_recipes.clients.mark_publisher_http_client import MarkPublisherHttpClient  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.hash_uses_with_domain_separation_labels import compute_interaction_ticket  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.mark_signatures_and_issuer_key_directories import (StaticIssuerKeyDirectory,  # noqa: E402
                                                                                                 generate_issuer_signing_key_as_pkcs8_pem_text_and_public_jwk,
                                                                                                 sign_reputation_mark_of_one_visit_as_a_json_object)
from airs_zero_knowledge_privacy_recipes.core.protocol_conventions_and_encodings import (build_scope_string_from_origin_and_period_text,  # noqa: E402
                                                                                         convert_text_to_field_element_by_purpose, encode_field_element_as_wire_text,
                                                                                         generate_fresh_random_challenge_field_element)
from airs_zero_knowledge_privacy_recipes.core.reputation_marks_and_published_marks_lists import decide_which_list_a_reason_belongs_to  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.signed_marks_root_records import TrustedSignedMarksRoot, trust_signed_marks_roots  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.signed_root_records import TrustedSignedListRoot, trust_signed_list_roots  # noqa: E402
from airs_zero_knowledge_privacy_recipes.presentations.list_membership_presentations import get_default_groth16_generation_engine  # noqa: E402
from airs_zero_knowledge_privacy_recipes.proving.proof_engine_interfaces import (CircuitArtifactPaths, Groth16ProofAndPublicSignals,  # noqa: E402
                                                                                 Groth16ProofGenerationEngine)
from airs_zero_knowledge_privacy_recipes.publisher.mark_publisher_core import (MarkOutcome, MarkPublisher, MarksListDefinition,  # noqa: E402
                                                                               load_or_create_mark_publisher_signing_seed_from_key_file)
from airs_zero_knowledge_privacy_recipes.publisher.mark_publisher_wsgi_application import MarkPublisherWsgiApplication  # noqa: E402
from airs_zero_knowledge_privacy_recipes.recipe_modules_locator import load_recipe_module  # noqa: E402

R8_RECIPE_DIRECTORY_NAME = "r8-invisible-reputation-presentation"
R8_RECIPE_MODULE_FILE_STEM = "invisible_reputation_presentation"
WORLD_CLOCK_UNIX_SECONDS = 1_800_000_000          # 2027-01-15T08:00:00Z: the clock of the publishers and the verifiers of the world (fixed, so that every run is the same)
VERIFIERS_CLOCK_UNIX_SECONDS = WORLD_CLOCK_UNIX_SECONDS + 100
SMALL_MINIMUM_LIST_SIZE_FOR_THE_SMALL_WORLD = 1   # the world's list has a handful of agents, far fewer than the default minimum list size of the specification
PERIOD_TEXT_OF_THE_ISSUERS_EARLIER_VISITS = "2026-11"
PERIOD_TEXT_OF_THE_PRESENTATIONS = "2026-12"
EXPIRES_DATE_TEXT_OF_THE_TEST_MARKS = "2027-12-16"  # after the world's clock, within the 400 days that a list takes by default
ISSUER_ORIGIN_SHOP_A = "https://shop-a.example"
ISSUER_ORIGIN_SHOP_C = "https://shop-c.example"
ISSUER_ORIGIN_SHOP_Z = "https://shop-z.example"
ISSUER_ORIGIN_UNKNOWN_TO_THE_PUBLISHER = "https://shop-unknown.example"
VERIFIER_ORIGIN_SHOP_B = "https://shop-b.example"
VERIFIER_ORIGIN_SHOP_D = "https://shop-d.example"
VERIFIER_ORIGIN_SHOP_E = "https://shop-e.example"
BAD_MARKS_LIST_NAME = "https://registrar.example/marks/bad"
GOOD_MARKS_LIST_NAME = "https://registrar.example/marks/good"
MARK_CAPACITY_OF_THE_SMALL_WORLD = 16
MARKS_TREE_DEPTH_OF_THE_SMALL_WORLD = 4


def load_python_r8_module():
  return load_recipe_module(R8_RECIPE_DIRECTORY_NAME, R8_RECIPE_MODULE_FILE_STEM)


def make_fresh_challenge_wire_text() -> str:
  return encode_field_element_as_wire_text(generate_fresh_random_challenge_field_element())


class ManualClockOfTheWorld:
  """A clock that stands still until a gate moves it (the clock of the Mark Publisher)."""

  def __init__(self, unix_seconds: float) -> None:
    self._unix_seconds = float(unix_seconds)

  def __call__(self) -> float:
    return self._unix_seconds

  def move_to(self, unix_seconds: float) -> None:
    self._unix_seconds = float(unix_seconds)


class MarksSnapshot(NamedTuple):
  """What an agent downloads of one marks list at one moment: the published file and the signed root record that covers it."""
  published_marks_list_text: str
  signed_marks_root_record: Dict[str, Any]


class MarkMadeForTheTest(NamedTuple):
  """A signed mark, and the numbers that only its issuer and the agent know: the ticket and the challenge of the visit it is about."""
  mark_as_json: Dict[str, Any]
  ticket: int
  challenge: int


class ReputationWorld:
  """A real Mark Publisher (SQLite file in a temporary directory) with a BAD list and a GOOD list, three issuers with their own throw-away P-256 keys, and the list world of the earlier
  phases whose agents are the holders of the tickets. `agent_secrets[i]` is the secret of the agent at position i of the list. The publisher's clock is `clock`."""

  def __init__(self, world_seed_text: str, number_of_agents: int = 6, marks_tree_depth: int = MARKS_TREE_DEPTH_OF_THE_SMALL_WORLD) -> None:
    self.directory = Path(tempfile.mkdtemp(prefix="airs_zkpr_reputation_world_"))
    self.marks_tree_depth = marks_tree_depth
    self.list_world = list_world_builder.load_or_build_test_world(f"p4_{world_seed_text}", number_of_agents, f"airs-r8-{world_seed_text}-agents", 1, WORLD_CLOCK_UNIX_SECONDS, 20)
    self.agent_secrets: List[int] = list(self.list_world.secrets_by_position)
    self.issuer_private_key_pem_by_origin: Dict[str, str] = {}
    self.issuer_public_jwk_by_origin: Dict[str, Dict[str, str]] = {}
    for issuer_origin in (ISSUER_ORIGIN_SHOP_A, ISSUER_ORIGIN_SHOP_C, ISSUER_ORIGIN_SHOP_Z, ISSUER_ORIGIN_UNKNOWN_TO_THE_PUBLISHER):
      private_key_pem_text, public_jwk = generate_issuer_signing_key_as_pkcs8_pem_text_and_public_jwk()
      self.issuer_private_key_pem_by_origin[issuer_origin] = private_key_pem_text
      self.issuer_public_jwk_by_origin[issuer_origin] = public_jwk
    # the publisher knows three of the four issuers: the fourth signs validly with a key that the publisher has never heard of
    self.issuer_key_directory = StaticIssuerKeyDirectory({origin: [self.issuer_public_jwk_by_origin[origin]] for origin in (ISSUER_ORIGIN_SHOP_A, ISSUER_ORIGIN_SHOP_C, ISSUER_ORIGIN_SHOP_Z)})
    self.clock = ManualClockOfTheWorld(WORLD_CLOCK_UNIX_SECONDS)
    self.mark_publisher = self.make_another_mark_publisher_with_the_same_issuer_directory(f"publisher_of_{world_seed_text}")
    self.mark_publisher.create_marks_list_if_absent(MarksListDefinition(BAD_MARKS_LIST_NAME, marks_tree_depth, "bad"))
    self.mark_publisher.create_marks_list_if_absent(MarksListDefinition(GOOD_MARKS_LIST_NAME, marks_tree_depth, "good"))
    self.mark_publisher_public_key_hexadecimal: str = self.mark_publisher.publisher_public_key_hexadecimal
    # the signing seed of this test publisher, for gates that must sign a record of their own (a defective list whose root the publisher "signed", to see whether the audit finds the defect)
    self.mark_publisher_signing_seed_hexadecimal: str = load_or_create_mark_publisher_signing_seed_from_key_file(self.directory / f"publisher_of_{world_seed_text}.key")
    self.list_publisher_public_key_hexadecimal: str = self.list_world.publisher_public_key_hexadecimal

  def make_another_mark_publisher_with_the_same_issuer_directory(self, name_of_its_files: str) -> MarkPublisher:
    """A second, independent Mark Publisher (its own database and its own signing key) that knows the same issuers: for gates that need a publisher the verifier does NOT trust."""
    seed = load_or_create_mark_publisher_signing_seed_from_key_file(self.directory / f"{name_of_its_files}.key")
    return MarkPublisher(self.directory / f"{name_of_its_files}.sqlite", seed, self.issuer_key_directory, self.clock)

  # ----------------------------------------------------------------------------------------------------------------------------------------------------- marks

  def make_signed_mark(self, issuer_origin: str, holder_secret: int, weight: int, reason: str = "payment-fraud", period_text: str = PERIOD_TEXT_OF_THE_ISSUERS_EARLIER_VISITS,
                       expires_date_text: str = EXPIRES_DATE_TEXT_OF_THE_TEST_MARKS, challenge: Optional[int] = None, scope_text: Optional[str] = None,
                       ticket: Optional[int] = None) -> MarkMadeForTheTest:
    """What an issuer does after a visit that went wrong: it kept the scope and the challenge of the visit and the ticket that the agent gave; it signs a mark against that ticket. The
    ticket is H(scope, secret, challenge), made here from the holder's secret exactly as the agent's prover makes it (unless a gate passes another `ticket`)."""
    scope = build_scope_string_from_origin_and_period_text(issuer_origin, period_text) if scope_text is None else scope_text
    challenge_field_element = generate_fresh_random_challenge_field_element() if challenge is None else challenge
    ticket_field_element = (compute_interaction_ticket(convert_text_to_field_element_by_purpose("scope", scope), holder_secret, challenge_field_element) if ticket is None else ticket)
    mark_as_json = sign_reputation_mark_of_one_visit_as_a_json_object(
      self.issuer_private_key_pem_by_origin[issuer_origin], ticket_wire_text=encode_field_element_as_wire_text(ticket_field_element), scope_text=scope,
      challenge_wire_text=encode_field_element_as_wire_text(challenge_field_element), weight=weight, reason=reason, issuer_origin_text=issuer_origin, expires_date_text=expires_date_text)
    return MarkMadeForTheTest(mark_as_json, ticket_field_element, challenge_field_element)

  def leave_mark(self, issuer_origin: str, holder_secret: int, weight: int, reason: str = "payment-fraud", **options_of_make_signed_mark: Any) -> Tuple[MarkMadeForTheTest, MarkOutcome]:
    """make_signed_mark, then the real intake of the publisher on the list of the mark's reason (a refusal is raised: gates that test refusals call the publisher themselves)."""
    made = self.make_signed_mark(issuer_origin, holder_secret, weight, reason, **options_of_make_signed_mark)
    list_name = BAD_MARKS_LIST_NAME if decide_which_list_a_reason_belongs_to(reason) == "bad" else GOOD_MARKS_LIST_NAME
    return made, self.mark_publisher.accept_mark(list_name, made.mark_as_json)

  def snapshot_of(self, list_name: str, mark_publisher: Optional[MarkPublisher] = None) -> MarksSnapshot:
    """The published file and the newest signed root of a list after the publisher's maintenance (expired marks swept, root re-signed): what an agent downloads."""
    publisher = self.mark_publisher if mark_publisher is None else mark_publisher
    publisher.maintain_marks_list(list_name)
    return MarksSnapshot(publisher.get_published_marks_list_text(list_name), publisher.get_current_signed_marks_root_record(list_name))

  # ----------------------------------------------------------------------------------------------------------------------------------------------------- trusted roots

  def trusted_list_roots(self) -> List[TrustedSignedListRoot]:
    return trust_signed_list_roots([self.list_world.signed_root_record], [self.list_publisher_public_key_hexadecimal])

  def trusted_marks_roots_of(self, snapshots: Sequence[MarksSnapshot], trusted_mark_publisher_public_keys_hexadecimal: Optional[Sequence[str]] = None) -> List[TrustedSignedMarksRoot]:
    keys = [self.mark_publisher_public_key_hexadecimal] if trusted_mark_publisher_public_keys_hexadecimal is None else list(trusted_mark_publisher_public_keys_hexadecimal)
    return trust_signed_marks_roots([snapshot.signed_marks_root_record for snapshot in snapshots], keys)


# ----------------------------------------------------------------------------------------------------------------------------------------------------- the Python library

class ProofEngineThatRecordsWhatItWasAskedAndWhatItAnswered(Groth16ProofGenerationEngine):
  """Wraps the real proof engine and records, for each call, the circuit input and the public signals that came back (an observer around the component, not a replacement for it)."""

  def __init__(self) -> None:
    self._real_engine = get_default_groth16_generation_engine()
    self._lock = threading.Lock()
    self.circuit_inputs_of_every_call: List[Dict[str, Any]] = []
    self.public_signals_of_every_call: List[List[str]] = []

  def generate_groth16_proof_from_circuit_input(self, circuit_artifact_paths: CircuitArtifactPaths, circuit_input) -> Groth16ProofAndPublicSignals:
    answer = self._real_engine.generate_groth16_proof_from_circuit_input(circuit_artifact_paths, circuit_input)
    with self._lock:
      self.circuit_inputs_of_every_call.append(dict(circuit_input))
      self.public_signals_of_every_call.append([str(text) for text in answer.public_signals_as_decimal_strings])
    return answer


def make_the_options_of_a_python_prover_call(world: ReputationWorld, holder_secret: int, verifier_origin: str, trusted_issuers: Sequence[str], refuse_at: int, challenge: str,
                                             snapshot: MarksSnapshot, **replacements: Any) -> Dict[str, Any]:
  """The options of create_invisible_reputation_presentation with the world's values; `replacements` replace options by name (a gate that passes another value says so)."""
  options: Dict[str, Any] = {
    "secret_scalar": holder_secret, "published_list_text": world.list_world.published_list_text, "signed_root_record": world.list_world.signed_root_record,
    "trusted_publisher_public_keys_hexadecimal": [world.list_publisher_public_key_hexadecimal], "published_marks_list_text": snapshot.published_marks_list_text,
    "signed_marks_root_record": snapshot.signed_marks_root_record, "trusted_mark_publisher_public_keys_hexadecimal": [world.mark_publisher_public_key_hexadecimal],
    "relying_party_origin": verifier_origin, "period_text": PERIOD_TEXT_OF_THE_PRESENTATIONS, "challenge": challenge, "trusted_issuers": list(trusted_issuers), "refuse_at": refuse_at,
    "mark_capacity": MARK_CAPACITY_OF_THE_SMALL_WORLD, "minimum_list_size": SMALL_MINIMUM_LIST_SIZE_FOR_THE_SMALL_WORLD, "now_unix_seconds": VERIFIERS_CLOCK_UNIX_SECONDS}
  options.update(replacements)
  return options


def create_presentation_in_python(world: ReputationWorld, holder_secret: int, verifier_origin: str, trusted_issuers: Sequence[str], refuse_at: int, challenge: str,
                                  snapshot: MarksSnapshot, **replacements: Any) -> Dict[str, Any]:
  """The agent side, through the recipe's own public create function (raises PresentationCannotBeCreated when the library refuses)."""
  return load_python_r8_module().create_invisible_reputation_presentation(
    **make_the_options_of_a_python_prover_call(world, holder_secret, verifier_origin, trusted_issuers, refuse_at, challenge, snapshot, **replacements))


def make_the_options_of_a_python_verifier_call(world: ReputationWorld, presentation: Any, verifier_origin: Any, trusted_issuers: Sequence[str], refuse_at: int, expected_challenge: Any,
                                               trusted_signed_marks_roots: Sequence[TrustedSignedMarksRoot], **replacements: Any) -> Dict[str, Any]:
  options: Dict[str, Any] = {
    "presentation": presentation, "relying_party_origin": verifier_origin, "period_text": PERIOD_TEXT_OF_THE_PRESENTATIONS, "expected_challenge": expected_challenge,
    "trusted_issuers": list(trusted_issuers), "refuse_at": refuse_at, "marks_list_name": BAD_MARKS_LIST_NAME, "trusted_signed_list_roots": world.trusted_list_roots(),
    "trusted_signed_marks_roots": list(trusted_signed_marks_roots), "mark_capacity": MARK_CAPACITY_OF_THE_SMALL_WORLD, "minimum_list_size": SMALL_MINIMUM_LIST_SIZE_FOR_THE_SMALL_WORLD,
    "challenge_registry": None, "now_unix_seconds": VERIFIERS_CLOCK_UNIX_SECONDS}
  options.update(replacements)
  return options


def verify_presentation_in_python(world: ReputationWorld, presentation: Any, verifier_origin: Any, trusted_issuers: Sequence[str], refuse_at: int, expected_challenge: Any,
                                  trusted_signed_marks_roots: Sequence[TrustedSignedMarksRoot], **replacements: Any) -> Any:
  """The relying party side, through the recipe's own public verify function. `challenge_registry=None` makes the library use ITS default registry of the process, which is shared by every
  call that passes None: gates that need a registry of their own pass one (each presentation of a gate carries its own fresh challenge, so the shared one rarely matters)."""
  return load_python_r8_module().verify_invisible_reputation_presentation(
    **make_the_options_of_a_python_verifier_call(world, presentation, verifier_origin, trusted_issuers, refuse_at, expected_challenge, trusted_signed_marks_roots, **replacements))


# ----------------------------------------------------------------------------------------------------------------------------------------------------- the JavaScript library

JAVASCRIPT_REPUTATION_SCENARIO_DRIVER_PATH = PROJECT_ROOT / "tools" / "node_invisible_reputation_scenario_driver_for_the_javascript_gates.mjs"


def run_reputation_scenario_in_javascript(world: ReputationWorld, steps: Sequence[Dict[str, Any]], snapshots_that_the_verifiers_trust: Sequence[MarksSnapshot] = (),
                                          trusted_mark_publisher_public_keys_hexadecimal: Optional[Sequence[str]] = None, timeout_seconds: int = 1800) -> List[Dict[str, Any]]:
  """Runs the steps IN ORDER inside ONE Node process (servers named in the steps keep their challenge registries from step to step) through the real public functions of the JavaScript
  library; see the header of tools/node_invisible_reputation_scenario_driver_for_the_javascript_gates.mjs. Returns one outcome dictionary per step. A step that the library refuses
  is an outcome (`ok` false); a failure of the driver itself raises AssertionError."""
  mark_publisher_keys = [world.mark_publisher_public_key_hexadecimal] if trusted_mark_publisher_public_keys_hexadecimal is None else list(trusted_mark_publisher_public_keys_hexadecimal)
  request = {
    "trusted_list_publisher_public_keys_hexadecimal": [world.list_publisher_public_key_hexadecimal], "trusted_mark_publisher_public_keys_hexadecimal": mark_publisher_keys,
    "trusted_signed_list_root_records": [world.list_world.signed_root_record], "trusted_signed_marks_root_records": [snapshot.signed_marks_root_record for snapshot in snapshots_that_the_verifiers_trust],
    "steps": list(steps)}
  completed = subprocess.run(["node", str(JAVASCRIPT_REPUTATION_SCENARIO_DRIVER_PATH)], input=json.dumps(request), capture_output=True, text=True, timeout=timeout_seconds, cwd=PROJECT_ROOT)
  if completed.returncode != 0 or not completed.stdout.strip():
    raise AssertionError(f"the JavaScript scenario driver failed (exit {completed.returncode}): stderr tail {completed.stderr[-800:]!r}")
  reply = json.loads(completed.stdout)
  if not reply.get("ok"):
    raise AssertionError(f"the JavaScript scenario driver refused the request: {reply}")
  if len(reply["steps"]) != len(steps):
    raise AssertionError("the JavaScript scenario driver returned a different number of step outcomes than steps")
  return reply["steps"]


def make_a_javascript_create_step(world: ReputationWorld, step_name: str, holder_secret: int, verifier_origin: str, trusted_issuers: Sequence[str], refuse_at: int, challenge: str,
                                  snapshot: MarksSnapshot, **replacements: Any) -> Dict[str, Any]:
  """One 'create' step: the options of the Python prover call (see make_the_options_of_a_python_prover_call), with the secret as decimal text."""
  options = make_the_options_of_a_python_prover_call(world, holder_secret, verifier_origin, trusted_issuers, refuse_at, challenge, snapshot, **replacements)
  options["secret_scalar_decimal_text"] = str(options.pop("secret_scalar"))
  return {"name": step_name, "action": "create", "options": options}


def make_the_options_of_a_javascript_verifier_step(verifier_origin: Any, trusted_issuers: Sequence[str], refuse_at: int, expected_challenge: Any, **replacements: Any) -> Dict[str, Any]:
  options: Dict[str, Any] = {
    "relying_party_origin": verifier_origin, "period_text": PERIOD_TEXT_OF_THE_PRESENTATIONS, "expected_challenge": expected_challenge, "trusted_issuers": list(trusted_issuers),
    "refuse_at": refuse_at, "marks_list_name": BAD_MARKS_LIST_NAME, "mark_capacity": MARK_CAPACITY_OF_THE_SMALL_WORLD, "minimum_list_size": SMALL_MINIMUM_LIST_SIZE_FOR_THE_SMALL_WORLD,
    "now_unix_seconds": VERIFIERS_CLOCK_UNIX_SECONDS}
  options.update(replacements)
  return options


def make_a_javascript_verify_step(step_name: str, server_name: str, presentation: Any, verifier_origin: Any, trusted_issuers: Sequence[str], refuse_at: int, expected_challenge: Any,
                                  trusted_signed_marks_root_records: Optional[Sequence[Dict[str, Any]]] = None, **replacements: Any) -> Dict[str, Any]:
  """One 'verify' step. `trusted_signed_marks_root_records` (when given) replaces, for this step only, the marks roots that the scenario's verifiers trust: the driver reads it from the
  step itself, not from the verifier's options."""
  step: Dict[str, Any] = {"name": step_name, "action": "verify", "server": server_name, "presentation": presentation,
                          "options": make_the_options_of_a_javascript_verifier_step(verifier_origin, trusted_issuers, refuse_at, expected_challenge, **replacements)}
  if trusted_signed_marks_root_records is not None:
    step["trusted_signed_marks_root_records"] = list(trusted_signed_marks_root_records)
  return step


# ----------------------------------------------------------------------------------------------------------------------------------------------------- the HTTP interface of the Mark Publisher

class _ThreadingWsgiServerOfTheMarkPublisherTests(socketserver.ThreadingMixIn, WSGIServer):
  daemon_threads = True
  request_queue_size = 128


class _QuietWsgiRequestHandlerOfTheMarkPublisherTests(WSGIRequestHandler):
  def log_message(self, format: str, *arguments: Any) -> None:
    return None


class RunningMarkPublisherService:
  """The real Mark Publisher of a ReputationWorld behind its real WSGI application, on 127.0.0.1 and a free port (the tests use the standard library's wsgiref server on a real socket).
  Use as a context manager. `make_client` gives the library's own HTTP client for it; `base_url` is for the gates that send raw requests."""

  def __init__(self, reputation_world: ReputationWorld, unexpected_error_reporter: Any = None) -> None:
    self.reputation_world = reputation_world
    self._server = make_server("127.0.0.1", 0, None, server_class=_ThreadingWsgiServerOfTheMarkPublisherTests, handler_class=_QuietWsgiRequestHandlerOfTheMarkPublisherTests)
    self.base_url = f"http://127.0.0.1:{self._server.server_port}"
    self.application = MarkPublisherWsgiApplication(reputation_world.mark_publisher, clock_returning_unix_seconds=reputation_world.clock, unexpected_error_reporter=unexpected_error_reporter)
    self._server.set_app(self.application)
    self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

  def __enter__(self) -> "RunningMarkPublisherService":
    self._thread.start()
    return self

  def __exit__(self, *exception_information: Any) -> None:
    self.stop()

  def stop(self) -> None:
    self._server.shutdown()
    self._server.server_close()

  def make_client(self, trusted_publisher_public_keys_hexadecimal: Optional[Sequence[str]] = None, http_transport: Any = None) -> MarkPublisherHttpClient:
    keys = [self.reputation_world.mark_publisher_public_key_hexadecimal] if trusted_publisher_public_keys_hexadecimal is None else list(trusted_publisher_public_keys_hexadecimal)
    return MarkPublisherHttpClient(self.base_url, keys, http_transport if http_transport is not None else UrllibHttpTransport(allow_plain_http_for_testing=True))
