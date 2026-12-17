"""R8 "Invisible Reputation" -- the worked example of Appendix A of the draft, run for real (contract RC-05).

One robot visits shop A and is let in. Shop A then leaves a signed mark against the robot's ticket (payment fraud, weight 3). The robot later visits shop B, which refuses a visitor whose
marks from issuers it trusts add up to 3 or more: the robot cannot make a proof that its marks add up to less, so shop B receives no presentation and refuses. A second robot with no marks
visits both shops and is let in at both; the program then shows which values the two shops received from it, and that the only values they share are the two roots that every user of the
two lists shares.

Everything is real and everything is on this computer:
  * the Registrar's two publishers are the library's List Publisher and Mark Publisher, each behind its own HTTP server on 127.0.0.1 (the program records every request each one receives);
  * the Registrar's role as the issuer of AIRS access tokens is played by a small local simulator (a throw-away key; the same simulator the gates use);
  * the shops are small objects in this program that use the library's own clients, roots caches and verifier; each of them records everything it is sent;
  * the proofs are real Groth16 proofs (recipe `invisible-reputation-16-marks`), made by the library's prover and judged by the library's verifier.
Nothing leaves the computer. The values on the screen are shortened for display (`0x2f9c...e1`), the way the draft shows them; the transcript file holds them in full.

Usage (from the project root):
  .venv312/bin/python tools/demonstration_r8_a_robot_is_marked_at_shop_a_and_refused_at_shop_b.py
      [--transcript-json PATH]                      write what every party received, in full, as JSON (no secret is in it)
      [--private-notes-for-the-gate-json PATH]      write the throw-away secrets of the two robots (owner-only file) so that a gate can search the transcript for them
Exit status 0 only when every step of the story happened as the draft tells it; anything else prints what went wrong and exits 1.
"""
from __future__ import annotations

import argparse
import datetime
import io
import json
import os
import shutil
import socketserver
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple
from wsgiref.simple_server import WSGIRequestHandler, WSGIServer, make_server

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "python"))
sys.path.insert(0, str(PROJECT_ROOT / "tools"))

import publisher_test_support as registrar_simulator  # noqa: E402  (the local issuer of access tokens; the gates use the same one)
from airs_zero_knowledge_privacy_recipes.agent.per_list_secret_vault import PerListSecretVault, generate_fresh_canonical_secret_scalar  # noqa: E402
from airs_zero_knowledge_privacy_recipes.agent.secret_sealing_backends import SoftwareKeyFileSealingBackend  # noqa: E402
from airs_zero_knowledge_privacy_recipes.clients import ListPublisherHttpClient, MarkPublisherHttpClient, UrllibHttpTransport  # noqa: E402
from airs_zero_knowledge_privacy_recipes.clients.list_publisher_http_client import TrustedPublisherRootsCache  # noqa: E402
from airs_zero_knowledge_privacy_recipes.clients.mark_publisher_http_client import TrustedMarksRootsCache  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.baby_jubjub_embedded_curve_arithmetic import derive_public_key_point_from_canonical_secret_scalar  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.hash_uses_with_domain_separation_labels import compute_list_entry_from_public_key_point  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.mark_signatures_and_issuer_key_directories import (StaticIssuerKeyDirectory,  # noqa: E402
                                                                                                 generate_issuer_signing_key_as_pkcs8_pem_text_and_public_jwk,
                                                                                                 sign_reputation_mark_of_one_visit_as_a_json_object)
from airs_zero_knowledge_privacy_recipes.core.protocol_conventions_and_encodings import (encode_field_element_as_wire_text,  # noqa: E402
                                                                                         generate_fresh_random_challenge_field_element)
from airs_zero_knowledge_privacy_recipes.core.reputation_marks_and_published_marks_lists import (  # noqa: E402
    find_the_marks_of_a_list_that_are_owned_by_the_holder_of_this_secret, parse_published_marks_list_text)
from airs_zero_knowledge_privacy_recipes.core.single_use_challenge_registry import SingleUseChallengeRegistryHeldInProcessMemory  # noqa: E402
from airs_zero_knowledge_privacy_recipes.publisher.list_publisher_core import ListDefinition, ListPublisher, load_or_create_publisher_signing_seed_from_key_file  # noqa: E402
from airs_zero_knowledge_privacy_recipes.publisher.list_publisher_wsgi_application import ListPublisherWsgiApplication  # noqa: E402
from airs_zero_knowledge_privacy_recipes.publisher.mark_publisher_core import (MarkPublisher, MarksListDefinition,  # noqa: E402
                                                                               load_or_create_mark_publisher_signing_seed_from_key_file)
from airs_zero_knowledge_privacy_recipes.publisher.mark_publisher_wsgi_application import MarkPublisherWsgiApplication  # noqa: E402
from airs_zero_knowledge_privacy_recipes.recipe_modules_locator import load_recipe_module  # noqa: E402

TRANSCRIPT_FORMAT_TEXT = "airs-zkpr-demonstration-transcript-v1"
AGENTS_LIST_NAME = "https://registrar.example/lists/portable-or-better"
MARKS_LIST_NAME = "https://registrar.example/marks/shops"
REGISTRAR_ISSUER_ORIGIN = "https://registrar.example"
AUDIENCE_OF_THE_LIST_PUBLISHER = "registrar.example"
SHOP_A_ORIGIN = "https://shop-a.example"
SHOP_B_ORIGIN = "https://shop-b.example"
REFUSE_AT_WEIGHT_OF_BOTH_SHOPS = 3
WEIGHT_OF_THE_MARK_THAT_SHOP_A_LEAVES = 3
REASON_OF_THE_MARK_THAT_SHOP_A_LEAVES = "payment-fraud"
NUMBER_OF_AGENTS_ON_THE_LIST_IN_ALL = 100          # the default minimum list size of the specification (rule 3): a list smaller than that is refused by the agent and by the verifier
MARKS_LIST_CAPACITY_IN_MARKS = 16                  # the capacity class of the circuit that this demonstration proves with (tree depth 4)
MARKS_TREE_DEPTH_OF_THE_DEMONSTRATION = 4
LIFETIME_OF_THE_MARK_IN_DAYS = 365
TRUST_TIER_OF_THE_ROBOTS = "portable"
QUALIFYING_TRUST_TIERS_OF_THE_AGENTS_LIST = ("sovereign", "portable")   # "portable or better"
MEMBER_NAMES_WHOSE_VALUES_ARE_ELIDED_ON_THE_SCREEN_WITH_THIS_MANY_LEADING_CHARACTERS = {"proof": 12, "signature": 6}
HEADING_RULE_TEXT = "=" * 100


def a_demonstration_step_went_wrong(description_of_what_went_wrong: str) -> "DemonstrationStepWentWrong":
  return DemonstrationStepWentWrong(description_of_what_went_wrong)


class DemonstrationStepWentWrong(Exception):
  """The story of the draft did not happen at this step: the demonstration stops and exits with status 1."""


def require_that_the_story_went_as_told(condition_is_true: bool, description_of_what_went_wrong: str) -> None:
  if not condition_is_true:
    raise a_demonstration_step_went_wrong(description_of_what_went_wrong)


# ----------------------------------------------------------------------------------------------------------------------------------------------------- showing values

def shorten_one_value_for_display(member_name: str, value: Any) -> Any:
  """The draft's way of showing values: `0x2f9c...e1` for long field elements, `eyJwaV9hIjpb...(elided)` for proofs and signatures. Everything else is shown as it is. Objects and arrays
  are shortened member by member (an array takes the name of the member that holds it)."""
  if isinstance(value, dict):
    return {inner_member_name: shorten_one_value_for_display(inner_member_name, inner_value) for inner_member_name, inner_value in value.items()}
  if isinstance(value, list):
    return [shorten_one_value_for_display(member_name, item) for item in value]
  if isinstance(value, str):
    if member_name in MEMBER_NAMES_WHOSE_VALUES_ARE_ELIDED_ON_THE_SCREEN_WITH_THIS_MANY_LEADING_CHARACTERS:
      leading_characters = MEMBER_NAMES_WHOSE_VALUES_ARE_ELIDED_ON_THE_SCREEN_WITH_THIS_MANY_LEADING_CHARACTERS[member_name]
      return value[:leading_characters] + "...(elided)"
    if value.startswith("0x") and len(value) > 14:
      return value[:6] + "..." + value[-2:]
  return value


def render_a_json_document_for_display(document: Dict[str, Any]) -> str:
  rendered_lines = json.dumps(shorten_one_value_for_display("", document), indent=2, ensure_ascii=True).split("\n")
  return "\n".join("      " + line for line in rendered_lines)


def shorten_a_public_key_hexadecimal_text_for_display(public_key_hexadecimal: str) -> str:
  return public_key_hexadecimal[:8] + "..." + public_key_hexadecimal[-4:]


def say(text: str = "") -> None:
  print(text, flush=True)


def say_the_heading_of_a_step(step_number: int, step_title: str) -> None:
  say()
  say(HEADING_RULE_TEXT)
  say(f"STEP {step_number}.  {step_title}")
  say(HEADING_RULE_TEXT)


# ----------------------------------------------------------------------------------------------------------------------------------------------------- the two publishers over HTTP

class RecordingMiddlewareThatNotesEveryRequestThatTheWrappedPublisherReceives:
  """An observer around a publisher's WSGI application: it notes each request (method, path, query, the body as text, the answer's status) and passes it on unchanged. The publisher does not
  know it is there. It is how the demonstration shows 'what each publisher received'."""

  def __init__(self, wrapped_wsgi_application: Callable, name_of_the_receiving_party: str, list_that_collects_the_records: List[Dict[str, Any]]):
    self._wrapped_wsgi_application = wrapped_wsgi_application
    self._name_of_the_receiving_party = name_of_the_receiving_party
    self._list_that_collects_the_records = list_that_collects_the_records
    self._lock = threading.Lock()

  def __call__(self, environ, start_response):
    body_length = int(environ.get("CONTENT_LENGTH") or 0)
    body_octets = environ["wsgi.input"].read(body_length) if body_length > 0 else b""
    environ["wsgi.input"] = io.BytesIO(body_octets)
    record: Dict[str, Any] = {
      "method": environ.get("REQUEST_METHOD", ""), "path": environ.get("PATH_INFO", ""), "query": environ.get("QUERY_STRING", ""),
      "body_text": body_octets.decode("utf-8", "replace"), "header_names_that_were_sent": sorted(name[5:].replace("_", "-").lower() for name in environ if name.startswith("HTTP_"))}
    status_lines_seen: List[str] = []

    def start_response_that_notes_the_status(status, response_headers, exc_info=None):
      status_lines_seen.append(status)
      return start_response(status, response_headers, exc_info)

    answer_chunks = list(self._wrapped_wsgi_application(environ, start_response_that_notes_the_status))
    record["answer_status"] = status_lines_seen[0] if status_lines_seen else ""
    with self._lock:
      self._list_that_collects_the_records.append(record)
    return answer_chunks


class _ThreadingWsgiServerOnLoopback(socketserver.ThreadingMixIn, WSGIServer):
  daemon_threads = True
  request_queue_size = 128


class _QuietWsgiRequestHandler(WSGIRequestHandler):
  def log_message(self, format: str, *arguments: Any) -> None:
    return None


class WsgiServiceRunningOnLoopbackInAThread:
  """A server on 127.0.0.1 and a free port. The application can be set after the server exists, because a publisher has to be told its own address (its public base URL) first."""

  def __init__(self, wsgi_application: Optional[Callable]):
    self._server = make_server("127.0.0.1", 0, wsgi_application, server_class=_ThreadingWsgiServerOnLoopback, handler_class=_QuietWsgiRequestHandler)
    self.base_url = f"http://127.0.0.1:{self._server.server_port}"
    self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
    self._thread.start()

  def set_the_wsgi_application(self, wsgi_application: Callable) -> None:
    self._server.set_app(wsgi_application)

  def stop(self) -> None:
    self._server.shutdown()
    self._server.server_close()


# ----------------------------------------------------------------------------------------------------------------------------------------------------- the shops

class DemonstrationShop:
  """A relying party. It uses the library's clients, roots caches and verifier; its own policy (the issuers it trusts, the weight at which it refuses) is its own. `received` holds everything
  that was sent to it, in order; nothing else is known to it."""

  def __init__(self, display_name: str, origin_text: str, trusted_issuer_origin_texts: Sequence[str], refuse_at_weight: int, period_text: str,
               issuer_private_key_pem_text: str, agents_list_client: ListPublisherHttpClient, mark_publisher_client: MarkPublisherHttpClient,
               recipe_module: Any):
    self.display_name = display_name
    self.origin_text = origin_text
    self.trusted_issuer_origin_texts = list(trusted_issuer_origin_texts)
    self.refuse_at_weight = refuse_at_weight
    self.period_text = period_text
    self.received: List[Dict[str, Any]] = []
    self._issuer_private_key_pem_text = issuer_private_key_pem_text
    self._mark_publisher_client = mark_publisher_client
    self._recipe_module = recipe_module
    self._challenge_registry = SingleUseChallengeRegistryHeldInProcessMemory()
    # minimum_seconds_between_refreshes=0: the demonstration changes the marks list within seconds, so each decision reads the publishers' newest signed roots
    self._agents_list_roots_cache = TrustedPublisherRootsCache(agents_list_client, [AGENTS_LIST_NAME], minimum_seconds_between_refreshes=0)
    self._marks_roots_cache = TrustedMarksRootsCache(mark_publisher_client, [MARKS_LIST_NAME], minimum_seconds_between_refreshes=0)

  def send_a_fresh_challenge_to_a_visitor(self) -> str:
    challenge_wire_text = encode_field_element_as_wire_text(generate_fresh_random_challenge_field_element())
    self.received.append({"kind": "a_challenge_was_sent_to_a_visitor", "challenge": challenge_wire_text})
    return challenge_wire_text

  def judge_what_a_visitor_sent_for_the_challenge(self, challenge_wire_text: str, presentation_body: Dict[str, Any]) -> Any:
    result = self._recipe_module.verify_invisible_reputation_presentation(
      presentation=presentation_body, relying_party_origin=self.origin_text, period_text=self.period_text, expected_challenge=challenge_wire_text,
      trusted_issuers=self.trusted_issuer_origin_texts, refuse_at=self.refuse_at_weight, marks_list_name=MARKS_LIST_NAME,
      trusted_signed_list_roots=self._agents_list_roots_cache.get_trusted_signed_list_roots(), trusted_signed_marks_roots=self._marks_roots_cache.get_trusted_signed_marks_roots(),
      mark_capacity=MARKS_LIST_CAPACITY_IN_MARKS, challenge_registry=self._challenge_registry)
    self.received.append({"kind": "a_presentation_was_received", "challenge_it_answers": challenge_wire_text, "presentation": presentation_body,
                          "verdict_is_valid": result.is_valid, "verdict_reason_for_rejection": result.reason_for_rejection,
                          "kept_ticket": result.ticket, "kept_scope": result.scope, "kept_challenge": result.challenge})
    return result

  def leave_a_mark_against_the_ticket_of_an_earlier_visit(self, kept_ticket: str, kept_scope: str, kept_challenge: str, weight: int, reason: str, expires_date_text: str) -> Tuple[Dict[str, Any], Any]:
    mark_as_json = sign_reputation_mark_of_one_visit_as_a_json_object(
      self._issuer_private_key_pem_text, ticket_wire_text=kept_ticket, scope_text=kept_scope, challenge_wire_text=kept_challenge, weight=weight, reason=reason,
      issuer_origin_text=self.origin_text, expires_date_text=expires_date_text)
    receipt = self._mark_publisher_client.post_mark(MARKS_LIST_NAME, mark_as_json)
    return mark_as_json, receipt


# ----------------------------------------------------------------------------------------------------------------------------------------------------- the robots

class DemonstrationRobot:
  """An agent on its own machine: it makes its own secret (kept sealed in its own vault directory), sends only the commitment to the List Publisher, and makes proofs with the library."""

  def __init__(self, display_name: str, working_directory: Path, agents_list_client: ListPublisherHttpClient, mark_publisher_client: MarkPublisherHttpClient, recipe_module: Any):
    self.display_name = display_name
    self._agents_list_client = agents_list_client
    self._mark_publisher_client = mark_publisher_client
    self._recipe_module = recipe_module
    self.identity = registrar_simulator.TestAgentIdentity(f"airs-zkpr-demonstration-{display_name}")
    self._vault = PerListSecretVault(working_directory / "vault", SoftwareKeyFileSealingBackend(working_directory / "vault.key"))
    self.received_from_the_publishers_when_it_joined: Dict[str, Any] = {}

  def join_the_agents_list(self, registrar: registrar_simulator.LocalTestRegistrar) -> Any:
    commitment_wire_text = self._vault.get_commitment_wire_text_for_list(AGENTS_LIST_NAME)
    token_text = registrar.issue_token_text(self.identity, TRUST_TIER_OF_THE_ROBOTS, int(time.time()), audience=AUDIENCE_OF_THE_LIST_PUBLISHER)
    return self._agents_list_client.enroll_commitment_in_list(
      list_name=AGENTS_LIST_NAME, commitment_wire_text=commitment_wire_text, access_token_text=token_text, confirmation_jwk=self.identity.confirmation_jwk,
      sign_signature_base_with_confirmation_key=self.identity.sign_signature_base, now_unix_seconds_as_the_issuer_sees_it=int(time.time()))

  def list_entry_wire_text_for_the_private_notes(self) -> str:
    return self._vault.get_commitment_wire_text_for_list(AGENTS_LIST_NAME)

  def secret_scalar_for_the_private_notes(self) -> int:
    return self._vault.get_or_create_secret_scalar_for_list(AGENTS_LIST_NAME)

  def download_both_lists(self) -> Dict[str, Any]:
    signed_root_record, agents_list_text = self._agents_list_client.fetch_newest_signed_root_record_and_the_published_list_text_of_the_same_version(AGENTS_LIST_NAME)
    signed_marks_root_record, marks_list_text = self._mark_publisher_client.fetch_newest_signed_marks_root_record_and_the_published_marks_list_text_of_the_same_version(MARKS_LIST_NAME)
    return {"signed_root_record": signed_root_record, "agents_list_text": agents_list_text, "signed_marks_root_record": signed_marks_root_record, "marks_list_text": marks_list_text}

  def find_the_marks_of_this_robot_on_the_published_marks_list(self, marks_list_text: str) -> List[Any]:
    return find_the_marks_of_a_list_that_are_owned_by_the_holder_of_this_secret(parse_published_marks_list_text(marks_list_text), self._vault.get_or_create_secret_scalar_for_list(AGENTS_LIST_NAME))

  def make_a_presentation_for_a_shop(self, shop: DemonstrationShop, challenge_wire_text: str, downloaded_lists: Dict[str, Any]) -> Dict[str, Any]:
    return self._recipe_module.create_invisible_reputation_presentation(
      secret_scalar=self._vault.get_or_create_secret_scalar_for_list(AGENTS_LIST_NAME), published_list_text=downloaded_lists["agents_list_text"],
      signed_root_record=downloaded_lists["signed_root_record"], trusted_publisher_public_keys_hexadecimal=self._agents_list_client.trusted_publisher_public_keys_hexadecimal,
      published_marks_list_text=downloaded_lists["marks_list_text"], signed_marks_root_record=downloaded_lists["signed_marks_root_record"],
      trusted_mark_publisher_public_keys_hexadecimal=self._mark_publisher_client.trusted_publisher_public_keys_hexadecimal, relying_party_origin=shop.origin_text,
      period_text=shop.period_text, challenge=challenge_wire_text, trusted_issuers=shop.trusted_issuer_origin_texts, refuse_at=shop.refuse_at_weight,
      mark_capacity=MARKS_LIST_CAPACITY_IN_MARKS)


# ----------------------------------------------------------------------------------------------------------------------------------------------------- the story

def run_the_demonstration(transcript_json_path: Optional[Path], private_notes_json_path: Optional[Path]) -> int:
  started_at_monotonic_seconds = time.monotonic()
  working_directory = Path(tempfile.mkdtemp(prefix="airs_zkpr_demonstration_"))
  recipe_module = load_recipe_module("r8-invisible-reputation-presentation", "invisible_reputation_presentation")
  period_text = time.strftime("%Y-%m", time.gmtime())
  expires_date_text = (datetime.datetime.now(datetime.timezone.utc).date() + datetime.timedelta(days=LIFETIME_OF_THE_MARK_IN_DAYS)).isoformat()
  requests_received_by_the_list_publisher: List[Dict[str, Any]] = []
  requests_received_by_the_mark_publisher: List[Dict[str, Any]] = []
  running_services: List[WsgiServiceRunningOnLoopbackInAThread] = []
  story_facts: Dict[str, Any] = {}
  try:
    say(HEADING_RULE_TEXT)
    say('R8 "INVISIBLE REPUTATION" -- THE WORKED EXAMPLE OF APPENDIX A, RUN FOR REAL')
    say(HEADING_RULE_TEXT)
    say("A robot is marked at shop A and refused at shop B, and shop B never learns who it is. Real proofs (Groth16 over BN254); the two publishers answer over HTTP on this")
    say("computer only. Values are shortened for display (0x2f9c...e1); the transcript file, when asked for, holds them in full. No secret is ever printed.")
    say(f"Period of the scope: {period_text}.  Both shops trust the issuers {SHOP_A_ORIGIN} and {SHOP_B_ORIGIN} and refuse a visitor whose marks from them add up to {REFUSE_AT_WEIGHT_OF_BOTH_SHOPS} or more.")

    # ---------------------------------------------------------------- step 1: the Registrar
    say_the_heading_of_a_step(1, "The Registrar opens an agents list and a marks list (List Publisher and Mark Publisher)")
    registrar = registrar_simulator.LocalTestRegistrar(issuer=REGISTRAR_ISSUER_ORIGIN, key_identifier="demonstration-registrar-key-1")
    shop_a_private_key_pem_text, shop_a_public_jwk = generate_issuer_signing_key_as_pkcs8_pem_text_and_public_jwk()
    shop_b_private_key_pem_text, shop_b_public_jwk = generate_issuer_signing_key_as_pkcs8_pem_text_and_public_jwk()
    list_publisher_signing_seed = load_or_create_publisher_signing_seed_from_key_file(working_directory / "list_publisher.key")
    list_publisher = ListPublisher(working_directory / "list_publisher.sqlite", list_publisher_signing_seed, clock_returning_unix_seconds=time.time)
    list_publisher.create_list_if_absent(ListDefinition(AGENTS_LIST_NAME, QUALIFYING_TRUST_TIERS_OF_THE_AGENTS_LIST, 20, "agents at the portable tier or better"))
    mark_publisher_signing_seed = load_or_create_mark_publisher_signing_seed_from_key_file(working_directory / "mark_publisher.key")
    mark_publisher = MarkPublisher(working_directory / "mark_publisher.sqlite", mark_publisher_signing_seed,
                                   StaticIssuerKeyDirectory({SHOP_A_ORIGIN: [shop_a_public_jwk], SHOP_B_ORIGIN: [shop_b_public_jwk]}), time.time)
    mark_publisher.create_marks_list_if_absent(MarksListDefinition(MARKS_LIST_NAME, MARKS_TREE_DEPTH_OF_THE_DEMONSTRATION, "bad", description_text="marks left by shops against visits that went wrong"))
    list_publisher_service = WsgiServiceRunningOnLoopbackInAThread(None)  # the application is set below, once the service knows its own address
    running_services.append(list_publisher_service)
    list_publisher_application = ListPublisherWsgiApplication(
      list_publisher, public_base_url=list_publisher_service.base_url, expected_audience=AUDIENCE_OF_THE_LIST_PUBLISHER,
      issuer_authority_lookup=registrar.make_authority_lookup_for_every_identifier(), clock_returning_unix_seconds=time.time)
    list_publisher_service.set_the_wsgi_application(RecordingMiddlewareThatNotesEveryRequestThatTheWrappedPublisherReceives(
      list_publisher_application, "list publisher", requests_received_by_the_list_publisher))
    mark_publisher_service = WsgiServiceRunningOnLoopbackInAThread(RecordingMiddlewareThatNotesEveryRequestThatTheWrappedPublisherReceives(
      MarkPublisherWsgiApplication(mark_publisher, clock_returning_unix_seconds=time.time), "mark publisher", requests_received_by_the_mark_publisher))
    running_services.append(mark_publisher_service)
    transport_for_this_computer_only = UrllibHttpTransport(allow_plain_http_for_testing=True)
    agents_list_client = ListPublisherHttpClient(list_publisher_service.base_url, [list_publisher.publisher_public_key_hexadecimal], transport_for_this_computer_only)
    mark_publisher_client = MarkPublisherHttpClient(mark_publisher_service.base_url, [mark_publisher.publisher_public_key_hexadecimal], transport_for_this_computer_only)
    say(f"  agents list : {AGENTS_LIST_NAME}")
    say(f"                for agents of the tiers {', '.join(QUALIFYING_TRUST_TIERS_OF_THE_AGENTS_LIST)}; its List Publisher signs roots with the key {shorten_a_public_key_hexadecimal_text_for_display(list_publisher.publisher_public_key_hexadecimal)}")
    say(f"  marks list  : {MARKS_LIST_NAME}")
    say(f"                holds up to {MARKS_LIST_CAPACITY_IN_MARKS} signed marks (bad marks); its Mark Publisher signs marks roots with the key {shorten_a_public_key_hexadecimal_text_for_display(mark_publisher.publisher_public_key_hexadecimal)}")
    say(f"  shops       : {SHOP_A_ORIGIN} and {SHOP_B_ORIGIN}; each has its own key for signing marks, which the Mark Publisher knows")
    shop_a = DemonstrationShop("shop A", SHOP_A_ORIGIN, [SHOP_A_ORIGIN, SHOP_B_ORIGIN], REFUSE_AT_WEIGHT_OF_BOTH_SHOPS, period_text, shop_a_private_key_pem_text,
                               agents_list_client, mark_publisher_client, recipe_module)
    shop_b = DemonstrationShop("shop B", SHOP_B_ORIGIN, [SHOP_A_ORIGIN, SHOP_B_ORIGIN], REFUSE_AT_WEIGHT_OF_BOTH_SHOPS, period_text, shop_b_private_key_pem_text,
                               agents_list_client, mark_publisher_client, recipe_module)

    # ---------------------------------------------------------------- step 2: the agents join
    say_the_heading_of_a_step(2, "The robots make a secret on their own machines and send only the commitment to the List Publisher")
    robot_one = DemonstrationRobot("robot 1", working_directory / "robot_1", agents_list_client, mark_publisher_client, recipe_module)
    robot_two = DemonstrationRobot("robot 2", working_directory / "robot_2", agents_list_client, mark_publisher_client, recipe_module)
    receipt_of_robot_one = robot_one.join_the_agents_list(registrar)
    receipt_of_robot_two = robot_two.join_the_agents_list(registrar)
    number_of_other_agents = NUMBER_OF_AGENTS_ON_THE_LIST_IN_ALL - 2
    for other_agent_number in range(number_of_other_agents):
      other_identity = registrar_simulator.TestAgentIdentity(f"airs-zkpr-demonstration-other-agent-{other_agent_number}")
      other_secret = generate_fresh_canonical_secret_scalar()
      other_commitment_wire_text = encode_field_element_as_wire_text(compute_list_entry_from_public_key_point(derive_public_key_point_from_canonical_secret_scalar(other_secret)))
      agents_list_client.enroll_commitment_in_list(
        list_name=AGENTS_LIST_NAME, commitment_wire_text=other_commitment_wire_text,
        access_token_text=registrar.issue_token_text(other_identity, TRUST_TIER_OF_THE_ROBOTS, int(time.time()), audience=AUDIENCE_OF_THE_LIST_PUBLISHER),
        confirmation_jwk=other_identity.confirmation_jwk, sign_signature_base_with_confirmation_key=other_identity.sign_signature_base, now_unix_seconds_as_the_issuer_sees_it=int(time.time()))
    say(f"  robot 1 joined at place {receipt_of_robot_one.position}, robot 2 at place {receipt_of_robot_two.position}, and {number_of_other_agents} other agents joined too: the list holds {NUMBER_OF_AGENTS_ON_THE_LIST_IN_ALL} entries.")
    say("  The List Publisher signed a new root for each of them. Each robot downloads the list, checks the signature and finds its own entry; its secret never left its machine.")
    say("  What the List Publisher received from a robot: its commitment, a token from the Registrar and a signed request. Never a visit, a shop or a mark.")
    story_facts["agents_on_the_list"] = NUMBER_OF_AGENTS_ON_THE_LIST_IN_ALL

    # ---------------------------------------------------------------- step 3: robot 1 at shop A
    say_the_heading_of_a_step(3, "Shop A sends a fresh challenge. Robot 1 answers with a presentation. Shop A lets it in.")
    challenge_of_shop_a_for_robot_one = shop_a.send_a_fresh_challenge_to_a_visitor()
    say(f"  shop A -> robot 1: challenge {shorten_one_value_for_display('challenge', challenge_of_shop_a_for_robot_one)}")
    say("  robot 1 works out the scope from the origin it has authenticated, reads both lists, and makes a real proof (a few seconds) ...")
    lists_downloaded_by_robot_one_before_the_mark = robot_one.download_both_lists()
    presentation_of_robot_one_at_shop_a = robot_one.make_a_presentation_for_a_shop(shop_a, challenge_of_shop_a_for_robot_one, lists_downloaded_by_robot_one_before_the_mark)
    say("  robot 1 -> shop A, the presentation:")
    say(render_a_json_document_for_display(presentation_of_robot_one_at_shop_a))
    verdict_of_shop_a_on_robot_one = shop_a.judge_what_a_visitor_sent_for_the_challenge(challenge_of_shop_a_for_robot_one, presentation_of_robot_one_at_shop_a)
    require_that_the_story_went_as_told(verdict_of_shop_a_on_robot_one.is_valid, f"shop A did not accept robot 1: {verdict_of_shop_a_on_robot_one.reason_for_rejection}")
    say(f"  shop A's verdict: ACCEPTED. Shop A keeps the ticket {shorten_one_value_for_display('ticket', verdict_of_shop_a_on_robot_one.ticket)}, the scope and the challenge of this visit, and nothing else.")
    say("  Shop A does not know who the robot is: the proof showed only that some entry of the list stands behind this ticket and that the marks of that entry add up to less than 3.")

    # ---------------------------------------------------------------- step 4: the mark
    say_the_heading_of_a_step(4, "Robot 1 later commits payment fraud at shop A. Shop A leaves a signed mark against the ticket it holds.")
    mark_as_json, receipt_of_the_mark = shop_a.leave_a_mark_against_the_ticket_of_an_earlier_visit(
      verdict_of_shop_a_on_robot_one.ticket, verdict_of_shop_a_on_robot_one.scope, verdict_of_shop_a_on_robot_one.challenge, WEIGHT_OF_THE_MARK_THAT_SHOP_A_LEAVES,
      REASON_OF_THE_MARK_THAT_SHOP_A_LEAVES, expires_date_text)
    say("  shop A -> Mark Publisher, the mark (signed with shop A's own key):")
    say(render_a_json_document_for_display(mark_as_json))
    say(f"  The Mark Publisher checked the signature against shop A's key, put the mark at place {receipt_of_the_mark.position} of its marks list (version {receipt_of_the_mark.list_version}) and signed a new marks root"
        f" {shorten_one_value_for_display('root', receipt_of_the_mark.signed_marks_root_record['root'])}.")
    say("  The Mark Publisher holds a signed mark against a ticket number. It does not know whose ticket that is, and it was never told that a robot called at shop B.")
    require_that_the_story_went_as_told(receipt_of_the_mark.mark_was_new, "the Mark Publisher did not take the mark as new")

    # ---------------------------------------------------------------- step 5: robot 1 at shop B
    say_the_heading_of_a_step(5, "Robot 1 visits shop B. Its own marks add up to 3, so it cannot make the proof. Shop B receives nothing and refuses.")
    challenge_of_shop_b_for_robot_one = shop_b.send_a_fresh_challenge_to_a_visitor()
    say(f"  shop B -> robot 1: challenge {shorten_one_value_for_display('challenge', challenge_of_shop_b_for_robot_one)}")
    lists_downloaded_by_robot_one_after_the_mark = robot_one.download_both_lists()
    marks_of_robot_one = robot_one.find_the_marks_of_this_robot_on_the_published_marks_list(lists_downloaded_by_robot_one_after_the_mark["marks_list_text"])
    say(f"  robot 1 reads the marks list ({len(parse_published_marks_list_text(lists_downloaded_by_robot_one_after_the_mark['marks_list_text']).marks)} mark on it) and works out which marks are its own, so it can see why it is going to be refused:")
    for own_mark in marks_of_robot_one:
      say(f"    its own mark: weight {own_mark.weight}, reason {own_mark.reason}, issuer {own_mark.issuer_text}, expires {own_mark.expires_date_text}")
    reason_code_of_the_refusal_to_prove: Optional[str] = None
    try:
      robot_one.make_a_presentation_for_a_shop(shop_b, challenge_of_shop_b_for_robot_one, lists_downloaded_by_robot_one_after_the_mark)
    except recipe_module.PresentationCannotBeCreated as cannot_prove:
      reason_code_of_the_refusal_to_prove = cannot_prove.reason_code
      say(f"  robot 1 tries to make the presentation; the library refuses to make one that no honest verifier would accept: {cannot_prove.reason_code}")
      say(f"    ({cannot_prove})")
    require_that_the_story_went_as_told(reason_code_of_the_refusal_to_prove == "agent_marks_reach_the_refusal_weight",
                                        f"robot 1 should not have been able to prove at shop B (reason found: {reason_code_of_the_refusal_to_prove})")
    say("  Shop B receives no valid presentation and refuses the visit. Shop B holds nothing about robot 1: it does not know about shop A, the mark, or the ticket.")
    story_facts["robot_one_refused_to_prove_at_shop_b_with_reason"] = reason_code_of_the_refusal_to_prove

    # ---------------------------------------------------------------- step 6: robot 2 at both shops
    say_the_heading_of_a_step(6, "A robot with no marks makes the proof, as it would at either shop. Robot 2 visits shop B, and then shop A.")
    lists_downloaded_by_robot_two = robot_two.download_both_lists()
    verdicts_of_robot_two: Dict[str, Any] = {}
    presentations_of_robot_two: Dict[str, Dict[str, Any]] = {}
    for shop in (shop_b, shop_a):
      challenge_of_this_shop = shop.send_a_fresh_challenge_to_a_visitor()
      presentations_of_robot_two[shop.display_name] = robot_two.make_a_presentation_for_a_shop(shop, challenge_of_this_shop, lists_downloaded_by_robot_two)
      verdicts_of_robot_two[shop.display_name] = shop.judge_what_a_visitor_sent_for_the_challenge(challenge_of_this_shop, presentations_of_robot_two[shop.display_name])
      require_that_the_story_went_as_told(verdicts_of_robot_two[shop.display_name].is_valid, f"{shop.display_name} did not accept robot 2: {verdicts_of_robot_two[shop.display_name].reason_for_rejection}")
      say(f"  robot 2 -> {shop.display_name}: presentation made and ACCEPTED (ticket {shorten_one_value_for_display('ticket', verdicts_of_robot_two[shop.display_name].ticket)})")

    # ---------------------------------------------------------------- step 7: what is shared
    say_the_heading_of_a_step(7, "What each party received, and what the two shops could compare")
    say("  Robot 2's two presentations, member by member: what shop B received and what shop A received.")
    members_that_are_the_same_at_both_shops: List[str] = []
    members_that_differ_between_the_two_shops: List[str] = []
    for member_name in presentations_of_robot_two["shop B"].keys():
      is_the_same = presentations_of_robot_two["shop B"][member_name] == presentations_of_robot_two["shop A"][member_name]
      (members_that_are_the_same_at_both_shops if is_the_same else members_that_differ_between_the_two_shops).append(member_name)
    say("    The same at both shops:")
    for member_name in members_that_are_the_same_at_both_shops:
      say(f"      {member_name:<16}{json.dumps(shorten_one_value_for_display(member_name, presentations_of_robot_two['shop A'][member_name]))}")
    say("    Different at the two shops (each belongs to one visit):")
    for member_name in members_that_differ_between_the_two_shops:
      say(f"      {member_name:<16}shop B: {json.dumps(shorten_one_value_for_display(member_name, presentations_of_robot_two['shop B'][member_name]))}")
      say(f"      {'':<16}shop A: {json.dumps(shorten_one_value_for_display(member_name, presentations_of_robot_two['shop A'][member_name]))}")
    members_that_identify_a_visit = ["scope", "challenge", "ticket", "proof"]
    require_that_the_story_went_as_told(all(member_name in members_that_differ_between_the_two_shops for member_name in members_that_identify_a_visit),
                                        "a value that belongs to one visit (scope, challenge, ticket or proof) was the same at both shops")
    say()
    say("  Values that belong to one visit (scope, challenge, ticket, proof): the same at both shops? NO, every one of them differs.")
    say(f"  Values the two shops share: {', '.join(members_that_are_the_same_at_both_shops)}.")
    say("  Of these, the list root and the marks root are shared by every user of the two lists; the rest is the public policy of the two shops and of the recipe. Nothing in them is about robot 2.")
    say()
    number_of_presentations_that_shop_a_received = len([item for item in shop_a.received if item["kind"] == "a_presentation_was_received"])
    number_of_presentations_that_shop_b_received = len([item for item in shop_b.received if item["kind"] == "a_presentation_was_received"])
    number_of_enrollments_that_the_list_publisher_received = len([record for record in requests_received_by_the_list_publisher if record["method"] == "POST"])
    number_of_marks_that_the_mark_publisher_received = len([record for record in requests_received_by_the_mark_publisher if record["method"] == "POST"])
    require_that_the_story_went_as_told((number_of_presentations_that_shop_a_received, number_of_presentations_that_shop_b_received) == (2, 1),
                                        "shop A should have received 2 presentations (robots 1 and 2) and shop B 1 (robot 2)")
    require_that_the_story_went_as_told(number_of_enrollments_that_the_list_publisher_received == NUMBER_OF_AGENTS_ON_THE_LIST_IN_ALL, "the List Publisher did not receive exactly one enrollment per agent")
    require_that_the_story_went_as_told(number_of_marks_that_the_mark_publisher_received == 1, "the Mark Publisher did not receive exactly one mark")
    say("  What each party received:")
    say(f"    shop A          : {number_of_presentations_that_shop_a_received} presentations (from robot 1 and robot 2), each with its own ticket; it holds one ticket per visit and knows what robot 1 did at shop A.")
    say(f"    shop B          : {number_of_presentations_that_shop_b_received} presentation (from robot 2); from robot 1 it received nothing.")
    say(f"    List Publisher  : {len(requests_received_by_the_list_publisher)} requests: the {number_of_enrollments_that_the_list_publisher_received} enrollments (a commitment and a signed request each) and the reads of the public list; no visit, no shop, no mark.")
    say(f"    Mark Publisher  : {len(requests_received_by_the_mark_publisher)} requests: {number_of_marks_that_the_mark_publisher_received} mark (signed by shop A) and the reads of the public marks list; no agent identifier, no commitment, no secret.")
    say()
    say("  The marks list that the Mark Publisher published (everything it holds):")
    say(render_a_json_document_for_display(json.loads(lists_downloaded_by_robot_one_after_the_mark["marks_list_text"])))
    say()
    say(HEADING_RULE_TEXT)
    elapsed_seconds = time.monotonic() - started_at_monotonic_seconds
    say(f"RESULT: robot 1 was let in at shop A, marked there (weight {WEIGHT_OF_THE_MARK_THAT_SHOP_A_LEAVES}), and could not make a proof for shop B; robot 2, with no marks, was let in at both shops.")
    say(f"        The two shops share no value that belongs to a visit; the only values they have in common are the public ones. ({elapsed_seconds:.1f} s; 3 real proofs.)")
    say(HEADING_RULE_TEXT)

    transcript = {
      "format": TRANSCRIPT_FORMAT_TEXT, "period_text": period_text, "agents_list_name": AGENTS_LIST_NAME, "marks_list_name": MARKS_LIST_NAME,
      "list_publisher_public_key_hexadecimal": list_publisher.publisher_public_key_hexadecimal, "mark_publisher_public_key_hexadecimal": mark_publisher.publisher_public_key_hexadecimal,
      "shop_issuer_public_jwks": {SHOP_A_ORIGIN: shop_a_public_jwk, SHOP_B_ORIGIN: shop_b_public_jwk},
      "policy_of_both_shops": {"trusted_issuers": [SHOP_A_ORIGIN, SHOP_B_ORIGIN], "refuse_at": REFUSE_AT_WEIGHT_OF_BOTH_SHOPS, "mark_capacity": MARKS_LIST_CAPACITY_IN_MARKS,
                               "minimum_list_size": NUMBER_OF_AGENTS_ON_THE_LIST_IN_ALL},
      "received_by_shop_a": shop_a.received, "received_by_shop_b": shop_b.received,
      "received_by_the_list_publisher": requests_received_by_the_list_publisher, "received_by_the_mark_publisher": requests_received_by_the_mark_publisher,
      "the_mark_that_shop_a_left": mark_as_json, "reason_code_when_robot_1_tried_to_prove_for_shop_b": reason_code_of_the_refusal_to_prove,
      "members_that_are_the_same_at_both_shops": members_that_are_the_same_at_both_shops, "members_that_differ_between_the_two_shops": members_that_differ_between_the_two_shops,
      "the_marks_list_text_published_after_the_mark": lists_downloaded_by_robot_one_after_the_mark["marks_list_text"],
      "the_signed_marks_root_record_after_the_mark": lists_downloaded_by_robot_one_after_the_mark["signed_marks_root_record"],
      "the_marks_list_text_published_before_the_mark": lists_downloaded_by_robot_one_before_the_mark["marks_list_text"],
      "the_signed_marks_root_record_before_the_mark": lists_downloaded_by_robot_one_before_the_mark["signed_marks_root_record"],
      "finished_at_unix_seconds": int(time.time()),
      "the_signed_list_root_record_that_the_robots_used": lists_downloaded_by_robot_one_after_the_mark["signed_root_record"],
      "the_agents_list_text_that_the_robots_used": lists_downloaded_by_robot_one_after_the_mark["agents_list_text"], "elapsed_seconds": round(elapsed_seconds, 1)}
    if transcript_json_path is not None:
      # sort_keys stays False on purpose: the ORDER of the members of a presentation and of a mark is part of what gate C4.5 compares with Appendix A of the draft.
      transcript_json_path.write_text(json.dumps(transcript, indent=1, sort_keys=False) + "\n", encoding="utf-8")
      say(f"transcript written: {transcript_json_path}")
    if private_notes_json_path is not None:
      private_notes = {"format": "airs-zkpr-demonstration-private-notes-for-the-gate-v1", "robots": {}}
      for robot in (robot_one, robot_two):
        secret_scalar = robot.secret_scalar_for_the_private_notes()
        private_notes["robots"][robot.display_name] = {
          "secret_decimal_text": str(secret_scalar), "secret_hexadecimal_text": format(secret_scalar, "x"), "list_entry_and_commitment_wire_text": robot.list_entry_wire_text_for_the_private_notes(),
          "canonical_identifier_text": robot.identity.canonical_identifier}
      descriptor = os.open(str(private_notes_json_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
      with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        handle.write(json.dumps(private_notes, indent=1, sort_keys=True) + "\n")
    return 0
  except DemonstrationStepWentWrong as step_went_wrong:
    say()
    say(f"THE DEMONSTRATION STOPPED: {step_went_wrong}")
    return 1
  finally:
    for service in running_services:
      service.stop()
    shutil.rmtree(working_directory, ignore_errors=True)


def main() -> int:
  argument_parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
  argument_parser.add_argument("--transcript-json", type=Path, default=None)
  argument_parser.add_argument("--private-notes-for-the-gate-json", type=Path, default=None)
  arguments = argument_parser.parse_args()
  return run_the_demonstration(arguments.transcript_json, arguments.private_notes_for_the_gate_json)


if __name__ == "__main__":
  sys.exit(main())
