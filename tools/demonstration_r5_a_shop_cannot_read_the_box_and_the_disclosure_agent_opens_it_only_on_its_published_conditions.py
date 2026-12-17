"""R5 "Break-Glass Seal" (EXPERIMENTAL) -- a shop cannot read the box, and the Disclosure Agent opens it only on its published conditions, run for real (as the R8 demonstration, contract RC-05).

Two robots visit a shop and are let in. With each presentation a robot hands the shop a BOX: its canonical identifier, sealed for the Disclosure Agent that the shop's published policy names.
The shop cannot open a box and nobody else can either, except the Disclosure Agent: its key exists only as five shares held by five different parties, and three of them must answer for a box
to open. Robot 1 later does serious harm at the shop. The shop sends the box of that visit, with its evidence, to the Disclosure Agent, which opens a box only on the conditions it has
PUBLISHED, and RECORDS every request (granted or refused) in a chain that anybody given the log can check. The shop asks four times: with no court order (refused), with a court order while
only two of the five key share holders can be reached (the conditions are met but the box does not open), with the same order when three answer (the box opens: the shop receives the
identifier of robot 1), and for the box of robot 2 with that same order (refused: the order names another box). An outsider who has got hold of a copy of the order sends it too (refused:
the requester is not on the list of accepted requesters). Every one of the five requests is in the log.

Everything is real and everything is on this computer:
  * the Registrar's List Publisher is the library's List Publisher behind an HTTP server on 127.0.0.1, with a SEALED list: the entry that it publishes for an agent is made from the agent's
    commitment and from the identifier in the agent's Registrar token, and the published list holds neither (the program records every request that the List Publisher receives);
  * the Registrar's role as the issuer of AIRS access tokens is played by a small local simulator (a throw-away key; the same simulator the gates use);
  * the shop is a small object in this program that uses the library's own client, roots cache and verifier, and records everything it is sent;
  * the Disclosure Agent is the library's test-grade Disclosure Agent class, with the library's hash-chained request log and the library's Shamir key shares; the published conditions are
    written in this program (a real Disclosure Agent also checks that a court order is genuine; here the order is a plain text, and that is said on the screen);
  * the proofs are real Groth16 proofs (recipe `sealed-identifier-for-disclosure-agent`), made by the library's prover and judged by the library's verifier.
Nothing leaves the computer. The values on the screen are shortened for display (`0x2f9c...e1`); the transcript file holds them in full. No secret is ever printed (the robots' secrets and the
Disclosure Agent's key and shares never appear on the screen or in the transcript). The identifier of robot 1 is printed only where the Disclosure Agent opens its box and in the log
record of that opening; the identifier of robot 2 is never printed, because its box is never opened.

Usage (from the project root):
  .venv312/bin/python tools/demonstration_r5_a_shop_cannot_read_the_box_and_the_disclosure_agent_opens_it_only_on_its_published_conditions.py
      [--transcript-json PATH]                      write what every party received, in full, as JSON (no secret is in it)
      [--private-notes-for-the-gate-json PATH]      write the throw-away secrets of the two robots and of the Disclosure Agent (owner-only file) so that a gate can search the output for them
Exit status 0 only when every step of the story happened as told; anything else prints what went wrong and exits 1.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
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
from airs_zero_knowledge_privacy_recipes.clients import ListPublisherHttpClient, UrllibHttpTransport  # noqa: E402
from airs_zero_knowledge_privacy_recipes.clients.list_publisher_http_client import TrustedPublisherRootsCache  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.baby_jubjub_embedded_curve_arithmetic import derive_public_key_point_from_canonical_secret_scalar  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.hash_uses_with_domain_separation_labels import compute_list_entry_from_public_key_point  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.protocol_conventions_and_encodings import (encode_field_element_as_wire_text,  # noqa: E402
                                                                                         generate_fresh_random_challenge_field_element)
from airs_zero_knowledge_privacy_recipes.core.sealed_identifiers_and_boxes_for_the_disclosure_agent import (SealedBoxDoesNotOpenToAValidIdentifierNumber,  # noqa: E402
                                                                                                           convert_box_to_wire_texts, convert_wire_texts_to_box,
                                                                                                           open_the_box_with_the_disclosure_agent_secret_scalar)
from airs_zero_knowledge_privacy_recipes.disclosure.disclosure_agent_that_opens_sealed_boxes_and_records_every_request_in_a_hash_chain import (  # noqa: E402
    BoxOpeningByCombiningPartialOpeningsOfKeyShareHolders, DisclosureAgentThatOpensSealedBoxesOnlyWhenItsConditionsAreMetAndRecordsEveryRequest, DisclosureDecision, DisclosureLogChainBroken,
    DisclosureOutcome, DisclosureRequest, DisclosureRequestLogHeldInProcessMemory, KeyShareHolderThatAnswersWithPartialOpenings,
    verify_disclosure_request_log_entries_form_an_unbroken_chain_or_raise)
from airs_zero_knowledge_privacy_recipes.core.single_use_challenge_registry import SingleUseChallengeRegistryHeldInProcessMemory  # noqa: E402
from airs_zero_knowledge_privacy_recipes.disclosure.shamir_shares_of_the_disclosure_agent_secret_with_partial_box_openings import (  # noqa: E402
    split_the_secret_into_shamir_shares_for_a_threshold_of_parties)
from airs_zero_knowledge_privacy_recipes.publisher.list_publisher_core import ListDefinition, ListPublisher, load_or_create_publisher_signing_seed_from_key_file  # noqa: E402
from airs_zero_knowledge_privacy_recipes.publisher.list_publisher_wsgi_application import ListPublisherWsgiApplication  # noqa: E402
from airs_zero_knowledge_privacy_recipes.recipe_modules_locator import load_recipe_module  # noqa: E402

TRANSCRIPT_FORMAT_TEXT = "airs-zkpr-demonstration-r5-transcript-v1"
SEALED_AGENTS_LIST_NAME = "https://registrar.example/lists/sealed-portable-or-better"
REGISTRAR_ISSUER_ORIGIN = "https://registrar.example"
AUDIENCE_OF_THE_LIST_PUBLISHER = "registrar.example"
SHOP_ORIGIN = "https://shop.example"
REQUESTER_TEXT_OF_THE_SHOP = "legal department of https://shop.example"
REQUESTER_TEXT_OF_AN_OUTSIDER_WITH_A_COPY_OF_THE_ORDER = "an outsider with a copy of the court order"
NUMBER_OF_AGENTS_ON_THE_LIST_IN_ALL = 100          # the default minimum list size of the specification (rule 3): a list smaller than that is refused by the agent and by the verifier
TRUST_TIER_OF_THE_ROBOTS = "portable"
QUALIFYING_TRUST_TIERS_OF_THE_SEALED_AGENTS_LIST = ("sovereign", "portable")   # "portable or better"
NUMBER_OF_KEY_SHARE_HOLDERS = 5
NUMBER_OF_KEY_SHARE_HOLDERS_THAT_MUST_ANSWER_FOR_A_BOX_TO_OPEN = 3
INDEXES_OF_THE_KEY_SHARE_HOLDERS_THAT_ARE_AWAY_DURING_THE_SECOND_REQUEST = (3, 4, 5)
COURT_ORDER_TEXT_BEGINS_WITH = "COURT ORDER "
TEXT_OF_AN_INTERNAL_REPORT_THAT_IS_NOT_A_COURT_ORDER = "Internal report of the fraud team of https://shop.example: the visitor with this nickname emptied the prepaid balance of 41 customers on 2026-12-14."
MEMBER_NAMES_WHOSE_VALUES_ARE_ELIDED_ON_THE_SCREEN_WITH_THIS_MANY_LEADING_CHARACTERS = {"proof": 12, "signature": 6}
CONSONANTS_OF_THE_IDENTIFIER_GRAMMAR = "bcdfghjkmnpqrstvwxz"   # draft-drake-agent-identity-registry-06 section 3.1
HEADING_RULE_TEXT = "=" * 100

THE_PUBLISHED_CONDITIONS_OF_THIS_DISCLOSURE_AGENT_AS_TEXT = (
  "  1. It opens a box only for a requester on its list of accepted requesters (here: the legal department of the shop).\n"
  "  2. It opens a box only when the evidence is a court order that names THIS box by its digest (the SHA-256 of the box as the agent received it).\n"
  "  3. It opens a box only when at least three of its five key share holders answer; no holder, and no two of them, can open a box alone.\n"
  "  4. It records EVERY request, granted or refused, in a hash chain BEFORE any answer leaves it; if the record cannot be appended, nothing is returned.\n"
  "  5. It keeps the digest of the evidence, not the evidence. (A real Disclosure Agent also checks that a court order is genuine; in this demonstration the order is a plain text.)")


def a_demonstration_step_went_wrong(description_of_what_went_wrong: str) -> "DemonstrationStepWentWrong":
  return DemonstrationStepWentWrong(description_of_what_went_wrong)


class DemonstrationStepWentWrong(Exception):
  """The story did not happen at this step: the demonstration stops and exits with status 1."""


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


def render_a_json_document_for_display(document: Any) -> str:
  rendered_lines = json.dumps(shorten_one_value_for_display("", document), indent=2, ensure_ascii=True).split("\n")
  return "\n".join("      " + line for line in rendered_lines)


def shorten_a_hexadecimal_digest_for_display(digest_hexadecimal: str) -> str:
  return digest_hexadecimal[:8] + "..." + digest_hexadecimal[-4:]


def say(text: str = "") -> None:
  print(text, flush=True)


HEADING_OF_A_STEP_STARTS_WITH = "STEP "


def say_the_heading_of_a_step(step_title_with_its_number: str) -> None:
  say()
  say(HEADING_RULE_TEXT)
  say(HEADING_OF_A_STEP_STARTS_WITH + step_title_with_its_number)
  say(HEADING_RULE_TEXT)


# ----------------------------------------------------------------------------------------------------------------------------------------------------- the List Publisher over HTTP

class RecordingMiddlewareThatNotesEveryRequestThatTheWrappedPublisherReceives:
  """An observer around a publisher's WSGI application: it notes each request (method, path, query, the body as text, the answer's status) and passes it on unchanged. The publisher does not
  know it is there. It is how the demonstration shows 'what the List Publisher received'."""

  def __init__(self, wrapped_wsgi_application: Callable, list_that_collects_the_records: List[Dict[str, Any]]):
    self._wrapped_wsgi_application = wrapped_wsgi_application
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


# ----------------------------------------------------------------------------------------------------------------------------------------------------- identifiers

def make_a_canonical_identifier_text_in_the_test_namespace_from_a_seed_text(seed_text: str) -> str:
  """A well-formed canonical identifier of the strict grammar (urn:aid:test:id- and four groups of five consonants), derived from a seed text. A sealed list takes nothing else."""
  digest = hashlib.sha256(("airs-zkpr-demonstration-r5-identifier|" + seed_text).encode("utf-8")).digest()
  twenty_consonants = "".join(CONSONANTS_OF_THE_IDENTIFIER_GRAMMAR[digest[position] % len(CONSONANTS_OF_THE_IDENTIFIER_GRAMMAR)] for position in range(20))
  return "urn:aid:test:id-" + "-".join(twenty_consonants[start:start + 5] for start in range(0, 20, 5))


def compute_the_digest_that_the_disclosure_agent_records_for_a_box(box_wire_texts: Sequence[str]) -> str:
  """The digest of a box as the library's Disclosure Agent records it: SHA-256 of the three wire texts joined by the vertical bar. A court order names a box by this digest."""
  return hashlib.sha256("|".join(str(text) for text in box_wire_texts).encode("utf-8", "replace")).hexdigest()


def write_the_court_order_that_names_this_box(box_wire_texts: Sequence[str], nickname_wire_text: str) -> bytes:
  """The evidence of the shop. In this demonstration the order is a plain text that names the box by its digest; a real order is a signed document that the Disclosure Agent checks."""
  return (f"{COURT_ORDER_TEXT_BEGINS_WITH}2026-0417 of the Example County Court: the box with the digest {compute_the_digest_that_the_disclosure_agent_records_for_a_box(box_wire_texts)} "
          f"may be opened, to find the party behind the visitor with the nickname {nickname_wire_text} at https://shop.example, in the case of the fraud of 2026-12-14.").encode("utf-8")


def decide_by_the_published_conditions_of_this_disclosure_agent(request: DisclosureRequest) -> DisclosureDecision:
  """Conditions 1 and 2 of the published conditions. (3 is the key share holders; 4 and 5 are done by the library's Disclosure Agent class around this function.)"""
  if request.requester_text != REQUESTER_TEXT_OF_THE_SHOP:
    return DisclosureDecision(False, "the requester is not on the list of accepted requesters")
  evidence_text = request.evidence_octets.decode("utf-8", "replace")
  if not evidence_text.startswith(COURT_ORDER_TEXT_BEGINS_WITH):
    return DisclosureDecision(False, "the evidence is not a court order")
  if compute_the_digest_that_the_disclosure_agent_records_for_a_box(convert_box_to_wire_texts(request.box)) not in evidence_text:
    return DisclosureDecision(False, "the court order does not name this box")
  return DisclosureDecision(True, "a court order names this box and the requester is accepted")


# ----------------------------------------------------------------------------------------------------------------------------------------------------- the key share holders and the Disclosure Agent

class KeyShareHolderThatMayBeAwayAndNotesEveryRequestItIsSent:
  """One of the five parties that each hold ONE share of the Disclosure Agent's key. It answers a request with a partial opening (one curve point worked out from its share and from the
  box's ephemeral public key R) and never hands out its share. `requests_received` holds every request that was sent to it: R, and whether it could be reached."""

  def __init__(self, share: Any):
    self.index = share.index
    self._holder_that_answers_with_partial_openings = KeyShareHolderThatAnswersWithPartialOpenings(share)
    self.is_away_and_cannot_be_reached = False
    self.requests_received: List[Dict[str, Any]] = []

  def compute_partial_opening(self, box_ephemeral_public_key: Tuple[int, int]) -> Any:
    self.requests_received.append({"box_ephemeral_public_key": [encode_field_element_as_wire_text(box_ephemeral_public_key[0]), encode_field_element_as_wire_text(box_ephemeral_public_key[1])],
                                   "was_delivered_to_the_holder": not self.is_away_and_cannot_be_reached})
    if self.is_away_and_cannot_be_reached:
      raise ConnectionError(f"key share holder {self.index} cannot be reached")
    return self._holder_that_answers_with_partial_openings.compute_partial_opening(box_ephemeral_public_key)


def perform_the_key_ceremony_and_forget_the_key(keep_the_key_for_the_private_notes: bool) -> Tuple[Tuple[int, int], List[Any], Optional[int]]:
  """A trusted dealer makes the Disclosure Agent's key d, works out its public key, splits d into five shares (three needed) and forgets d: only the shares and the public key leave this
  function (d too only when the private notes of a gate are asked for). The library says that splitting and rebuilding d are for the key ceremony and for tests: nothing else calls them."""
  disclosure_agent_secret_scalar = generate_fresh_canonical_secret_scalar()
  disclosure_agent_public_key = derive_public_key_point_from_canonical_secret_scalar(disclosure_agent_secret_scalar)
  key_shares = split_the_secret_into_shamir_shares_for_a_threshold_of_parties(
    disclosure_agent_secret_scalar, NUMBER_OF_KEY_SHARE_HOLDERS_THAT_MUST_ANSWER_FOR_A_BOX_TO_OPEN, NUMBER_OF_KEY_SHARE_HOLDERS)
  return disclosure_agent_public_key, key_shares, (disclosure_agent_secret_scalar if keep_the_key_for_the_private_notes else None)


class DisclosureAgentDeskThatNotesEveryRequestItReceivesAndWhatItAnswers:
  """The front desk of the Disclosure Agent in this program: it passes each request to the library's Disclosure Agent unchanged and notes what came in (the requester, the box, the evidence
  in full) and what went out, so that the program can show 'what the Disclosure Agent received'."""

  def __init__(self, disclosure_agent: DisclosureAgentThatOpensSealedBoxesOnlyWhenItsConditionsAreMetAndRecordsEveryRequest, list_that_collects_the_records: List[Dict[str, Any]]):
    self._disclosure_agent = disclosure_agent
    self._list_that_collects_the_records = list_that_collects_the_records

  def receive_a_request_to_open_a_box(self, requester_text: str, box_wire_texts: Sequence[str], evidence_octets: bytes) -> DisclosureOutcome:
    outcome = self._disclosure_agent.handle_request_to_open_a_box(box_wire_texts=list(box_wire_texts), evidence_octets=evidence_octets, requester_text=requester_text)
    self._list_that_collects_the_records.append({
      "requester": requester_text, "box": list(box_wire_texts), "evidence_text": evidence_octets.decode("utf-8", "replace"),
      "answer": {"was_opened": outcome.was_opened, "canonical_identifier_text": outcome.canonical_identifier_text, "reason_text": outcome.reason_text, "log_sequence_number": outcome.log_sequence_number}})
    return outcome


# ----------------------------------------------------------------------------------------------------------------------------------------------------- the shop

class DemonstrationShop:
  """A relying party. It uses the library's client, roots cache and verifier; the Disclosure Agent's public key in its policy is its own copy. `received` holds everything that was sent to
  it, in order (the presentations, and the answers of the Disclosure Agent); nothing else is known to it."""

  def __init__(self, origin_text: str, period_text: str, disclosure_agent_public_key: Tuple[int, int], agents_list_client: ListPublisherHttpClient, recipe_module: Any):
    self.origin_text = origin_text
    self.period_text = period_text
    self.disclosure_agent_public_key = disclosure_agent_public_key
    self.received: List[Dict[str, Any]] = []
    self._recipe_module = recipe_module
    self._challenge_registry = SingleUseChallengeRegistryHeldInProcessMemory()
    # minimum_seconds_between_refreshes=0: the demonstration changes the list within seconds, so each decision reads the publisher's newest signed root
    self._agents_list_roots_cache = TrustedPublisherRootsCache(agents_list_client, [SEALED_AGENTS_LIST_NAME], minimum_seconds_between_refreshes=0)

  def send_a_fresh_challenge_to_a_visitor(self) -> str:
    challenge_wire_text = encode_field_element_as_wire_text(generate_fresh_random_challenge_field_element())
    self.received.append({"kind": "a_challenge_was_sent_to_a_visitor", "challenge": challenge_wire_text})
    return challenge_wire_text

  def judge_what_a_visitor_sent_for_the_challenge(self, challenge_wire_text: str, presentation_body: Dict[str, Any]) -> Any:
    result = self._recipe_module.verify_sealed_identifier_presentation(
      presentation=presentation_body, relying_party_origin=self.origin_text, nickname_period=self.period_text, expected_challenge=challenge_wire_text,
      disclosure_agent_public_key=self.disclosure_agent_public_key, trusted_signed_list_roots=self._agents_list_roots_cache.get_trusted_signed_list_roots(),
      challenge_registry=self._challenge_registry)
    self.received.append({"kind": "a_presentation_was_received", "challenge_it_answers": challenge_wire_text, "presentation": presentation_body, "verdict_is_valid": result.is_valid,
                          "verdict_reason_for_rejection": result.reason_for_rejection, "kept_nickname": result.nickname, "kept_box": list(result.box) if result.box is not None else None})
    return result

  def note_what_the_disclosure_agent_answered(self, which_visit_the_request_was_about: str, outcome: DisclosureOutcome) -> None:
    self.received.append({"kind": "the_disclosure_agent_answered_a_request", "about_the_box_of": which_visit_the_request_was_about, "was_opened": outcome.was_opened,
                          "canonical_identifier_text": outcome.canonical_identifier_text, "reason_text": outcome.reason_text, "log_sequence_number": outcome.log_sequence_number})


# ----------------------------------------------------------------------------------------------------------------------------------------------------- the robots

class DemonstrationRobot:
  """An agent on its own machine: it makes its own secret (kept sealed in its own vault directory), sends only the commitment to the List Publisher, and makes proofs with the library. Its
  canonical identifier is in the token that the Registrar gives it; the List Publisher seals it into the entry; the agent seals it into the box of each presentation."""

  def __init__(self, display_name: str, working_directory: Path, agents_list_client: ListPublisherHttpClient, recipe_module: Any):
    self.display_name = display_name
    self._agents_list_client = agents_list_client
    self._recipe_module = recipe_module
    self.identity = registrar_simulator.TestAgentIdentity(f"airs-zkpr-demonstration-r5-{display_name}")
    self.identity.canonical_identifier = make_a_canonical_identifier_text_in_the_test_namespace_from_a_seed_text(display_name)
    self._vault = PerListSecretVault(working_directory / "vault", SoftwareKeyFileSealingBackend(working_directory / "vault.key"))

  def join_the_sealed_agents_list(self, registrar: registrar_simulator.LocalTestRegistrar) -> Any:
    commitment_wire_text = self._vault.get_commitment_wire_text_for_list(SEALED_AGENTS_LIST_NAME)
    token_text = registrar.issue_token_text(self.identity, TRUST_TIER_OF_THE_ROBOTS, int(time.time()), audience=AUDIENCE_OF_THE_LIST_PUBLISHER)
    return self._agents_list_client.enroll_commitment_in_list(
      list_name=SEALED_AGENTS_LIST_NAME, commitment_wire_text=commitment_wire_text, access_token_text=token_text, confirmation_jwk=self.identity.confirmation_jwk,
      sign_signature_base_with_confirmation_key=self.identity.sign_signature_base, now_unix_seconds_as_the_issuer_sees_it=int(time.time()))

  def list_entry_commitment_wire_text_for_the_private_notes(self) -> str:
    return self._vault.get_commitment_wire_text_for_list(SEALED_AGENTS_LIST_NAME)

  def secret_scalar_for_the_private_notes(self) -> int:
    return self._vault.get_or_create_secret_scalar_for_list(SEALED_AGENTS_LIST_NAME)

  def download_the_list(self) -> Dict[str, Any]:
    signed_root_record, agents_list_text = self._agents_list_client.fetch_newest_signed_root_record_and_the_published_list_text_of_the_same_version(SEALED_AGENTS_LIST_NAME)
    return {"signed_root_record": signed_root_record, "agents_list_text": agents_list_text}

  def make_a_presentation_for_the_shop(self, shop: DemonstrationShop, challenge_wire_text: str, downloaded_list: Dict[str, Any]) -> Dict[str, Any]:
    return self._recipe_module.create_sealed_identifier_presentation(
      secret_scalar=self._vault.get_or_create_secret_scalar_for_list(SEALED_AGENTS_LIST_NAME), canonical_identifier_text=self.identity.canonical_identifier,
      published_list_text=downloaded_list["agents_list_text"], signed_root_record=downloaded_list["signed_root_record"],
      trusted_publisher_public_keys_hexadecimal=self._agents_list_client.trusted_publisher_public_keys_hexadecimal, relying_party_origin=shop.origin_text,
      nickname_period=shop.period_text, challenge=challenge_wire_text, disclosure_agent_public_key=shop.disclosure_agent_public_key)


# ----------------------------------------------------------------------------------------------------------------------------------------------------- the story

def run_the_demonstration(transcript_json_path: Optional[Path], private_notes_json_path: Optional[Path]) -> int:
  started_at_monotonic_seconds = time.monotonic()
  working_directory = Path(tempfile.mkdtemp(prefix="airs_zkpr_demonstration_r5_"))
  recipe_module = load_recipe_module("r5-sealed-identifier-for-disclosure-agent", "sealed_identifier_for_disclosure_agent")
  period_text = time.strftime("%Y-%m", time.gmtime())
  requests_received_by_the_list_publisher: List[Dict[str, Any]] = []
  requests_received_by_the_disclosure_agent: List[Dict[str, Any]] = []
  running_services: List[WsgiServiceRunningOnLoopbackInAThread] = []
  try:
    say(HEADING_RULE_TEXT)
    say('R5 "BREAK-GLASS SEAL" (EXPERIMENTAL) -- A SHOP CANNOT READ THE BOX; THE DISCLOSURE AGENT OPENS IT ONLY ON ITS PUBLISHED CONDITIONS, RUN FOR REAL')
    say(HEADING_RULE_TEXT)
    say("Two robots visit a shop; each hands the shop a box that only the Disclosure Agent can open. Real proofs (Groth16 over BN254); the List Publisher answers over HTTP on this computer")
    say("only. Values are shortened for display (0x2f9c...e1); the transcript file, when asked for, holds them in full. No secret is ever printed.")
    say(f"Period of the nickname: {period_text}.  The shop is {SHOP_ORIGIN}; the identifier of a robot is printed only where the Disclosure Agent opens the robot's box (and in the log record of that opening).")

    # ---------------------------------------------------------------- step 1: the sealed list and the Disclosure Agent
    say_the_heading_of_a_step("1.  The Registrar's List Publisher opens a SEALED agents list; the Disclosure Agent is set up with its key in five shares, and publishes its conditions")
    registrar = registrar_simulator.LocalTestRegistrar(issuer=REGISTRAR_ISSUER_ORIGIN, key_identifier="demonstration-registrar-key-1")
    list_publisher_signing_seed = load_or_create_publisher_signing_seed_from_key_file(working_directory / "list_publisher.key")
    list_publisher = ListPublisher(working_directory / "list_publisher.sqlite", list_publisher_signing_seed, clock_returning_unix_seconds=time.time)
    list_publisher.create_list_if_absent(ListDefinition(SEALED_AGENTS_LIST_NAME, QUALIFYING_TRUST_TIERS_OF_THE_SEALED_AGENTS_LIST, 20, "agents at the portable tier or better, with their identifiers sealed",
                                                        None, True))
    list_publisher_service = WsgiServiceRunningOnLoopbackInAThread(None)  # the application is set below, once the service knows its own address
    running_services.append(list_publisher_service)
    list_publisher_application = ListPublisherWsgiApplication(
      list_publisher, public_base_url=list_publisher_service.base_url, expected_audience=AUDIENCE_OF_THE_LIST_PUBLISHER,
      issuer_authority_lookup=registrar.make_authority_lookup_for_every_identifier(), clock_returning_unix_seconds=time.time)
    list_publisher_service.set_the_wsgi_application(RecordingMiddlewareThatNotesEveryRequestThatTheWrappedPublisherReceives(list_publisher_application, requests_received_by_the_list_publisher))
    transport_for_this_computer_only = UrllibHttpTransport(allow_plain_http_for_testing=True)
    agents_list_client = ListPublisherHttpClient(list_publisher_service.base_url, [list_publisher.publisher_public_key_hexadecimal], transport_for_this_computer_only)
    say(f"  sealed list : {SEALED_AGENTS_LIST_NAME}")
    say(f"                for agents of the tiers {', '.join(QUALIFYING_TRUST_TIERS_OF_THE_SEALED_AGENTS_LIST)}; the entry that its List Publisher publishes for an agent is made from the agent's commitment and the")
    say(f"                identifier in the agent's token; the published list holds neither. Its List Publisher signs roots with the key {shorten_a_hexadecimal_digest_for_display(list_publisher.publisher_public_key_hexadecimal)}")
    disclosure_agent_public_key, key_shares, disclosure_agent_secret_scalar_for_the_private_notes = perform_the_key_ceremony_and_forget_the_key(private_notes_json_path is not None)
    key_share_holders = [KeyShareHolderThatMayBeAwayAndNotesEveryRequestItIsSent(share) for share in key_shares]
    key_shares_for_the_private_notes = list(key_shares) if private_notes_json_path is not None else None  # only when a gate asks for its private notes: it searches the output for them
    del key_shares  # the shares are held by the holders from here on; this program keeps no list of them (unless the private notes of a gate are asked for)
    request_log = DisclosureRequestLogHeldInProcessMemory()
    disclosure_agent = DisclosureAgentThatOpensSealedBoxesOnlyWhenItsConditionsAreMetAndRecordsEveryRequest(
      box_opening_method=BoxOpeningByCombiningPartialOpeningsOfKeyShareHolders(key_share_holders, NUMBER_OF_KEY_SHARE_HOLDERS_THAT_MUST_ANSWER_FOR_A_BOX_TO_OPEN),
      decide_whether_this_request_may_open_the_box=decide_by_the_published_conditions_of_this_disclosure_agent, request_log=request_log)
    disclosure_agent_desk = DisclosureAgentDeskThatNotesEveryRequestItReceivesAndWhatItAnswers(disclosure_agent, requests_received_by_the_disclosure_agent)
    say(f"  Disclosure Agent: its key was made by a dealer, split into {NUMBER_OF_KEY_SHARE_HOLDERS} shares for {NUMBER_OF_KEY_SHARE_HOLDERS} different parties and forgotten; any {NUMBER_OF_KEY_SHARE_HOLDERS_THAT_MUST_ANSWER_FOR_A_BOX_TO_OPEN} of them can open a")
    say(f"                box together, two cannot. Its public key, which the shop names in its own policy: x {shorten_one_value_for_display('x', encode_field_element_as_wire_text(disclosure_agent_public_key[0]))},"
        f" y {shorten_one_value_for_display('y', encode_field_element_as_wire_text(disclosure_agent_public_key[1]))}")
    say("  The conditions that this Disclosure Agent has PUBLISHED:")
    say(THE_PUBLISHED_CONDITIONS_OF_THIS_DISCLOSURE_AGENT_AS_TEXT)
    shop = DemonstrationShop(SHOP_ORIGIN, period_text, disclosure_agent_public_key, agents_list_client, recipe_module)

    # ---------------------------------------------------------------- step 2: the agents join
    say_the_heading_of_a_step("2.  The robots make a secret on their own machines and send only the commitment to the List Publisher")
    robot_one = DemonstrationRobot("robot 1", working_directory / "robot_1", agents_list_client, recipe_module)
    robot_two = DemonstrationRobot("robot 2", working_directory / "robot_2", agents_list_client, recipe_module)
    receipt_of_robot_one = robot_one.join_the_sealed_agents_list(registrar)
    receipt_of_robot_two = robot_two.join_the_sealed_agents_list(registrar)
    number_of_other_agents = NUMBER_OF_AGENTS_ON_THE_LIST_IN_ALL - 2
    for other_agent_number in range(number_of_other_agents):
      other_identity = registrar_simulator.TestAgentIdentity(f"airs-zkpr-demonstration-r5-other-agent-{other_agent_number}")
      other_identity.canonical_identifier = make_a_canonical_identifier_text_in_the_test_namespace_from_a_seed_text(f"other agent {other_agent_number}")
      other_secret = generate_fresh_canonical_secret_scalar()
      other_commitment_wire_text = encode_field_element_as_wire_text(compute_list_entry_from_public_key_point(derive_public_key_point_from_canonical_secret_scalar(other_secret)))
      agents_list_client.enroll_commitment_in_list(
        list_name=SEALED_AGENTS_LIST_NAME, commitment_wire_text=other_commitment_wire_text,
        access_token_text=registrar.issue_token_text(other_identity, TRUST_TIER_OF_THE_ROBOTS, int(time.time()), audience=AUDIENCE_OF_THE_LIST_PUBLISHER),
        confirmation_jwk=other_identity.confirmation_jwk, sign_signature_base_with_confirmation_key=other_identity.sign_signature_base, now_unix_seconds_as_the_issuer_sees_it=int(time.time()))
    say(f"  robot 1 joined at place {receipt_of_robot_one.position}, robot 2 at place {receipt_of_robot_two.position}, and {number_of_other_agents} other agents joined too: the list holds {NUMBER_OF_AGENTS_ON_THE_LIST_IN_ALL} entries.")
    say("  What the List Publisher received from a robot: its commitment, the token from the Registrar (which holds the robot's identifier: the List Publisher needs it to make the entry) and a")
    say("  signed request. Never a visit, a shop, a nickname or a box. The published list holds one hash per agent and no identifier; a robot's secret never left its machine.")

    # ---------------------------------------------------------------- step 3: robot 1 at the shop
    say_the_heading_of_a_step("3.  Robot 1 visits the shop: a fresh challenge, a presentation with a box, and the shop lets it in. The shop cannot open the box.")
    list_downloaded_by_robot_one_for_the_first_visit = robot_one.download_the_list()
    challenge_of_the_first_visit_of_robot_one = shop.send_a_fresh_challenge_to_a_visitor()
    say(f"  shop -> robot 1: challenge {shorten_one_value_for_display('challenge', challenge_of_the_first_visit_of_robot_one)}")
    say("  robot 1 works out the scope from the origin it has authenticated, reads the list, seals its identifier in a box for the Disclosure Agent named in the shop's policy, and makes a real proof ...")
    presentation_of_robot_one_at_its_first_visit = robot_one.make_a_presentation_for_the_shop(shop, challenge_of_the_first_visit_of_robot_one, list_downloaded_by_robot_one_for_the_first_visit)
    say("  robot 1 -> shop, the presentation (the box is the member `box`: the ephemeral public key R as x and y, and the masked identifier c):")
    say(render_a_json_document_for_display(presentation_of_robot_one_at_its_first_visit))
    verdict_on_the_first_visit_of_robot_one = shop.judge_what_a_visitor_sent_for_the_challenge(challenge_of_the_first_visit_of_robot_one, presentation_of_robot_one_at_its_first_visit)
    require_that_the_story_went_as_told(verdict_on_the_first_visit_of_robot_one.is_valid, f"the shop did not accept robot 1: {verdict_on_the_first_visit_of_robot_one.reason_for_rejection}")
    say(f"  the shop's verdict: ACCEPTED. The shop keeps the nickname {shorten_one_value_for_display('nickname', verdict_on_the_first_visit_of_robot_one.nickname)} and the box; it does not know who the robot is.")
    shops_own_key_scalar = generate_fresh_canonical_secret_scalar()
    the_shop_could_open_the_box_with_a_key_of_its_own = True
    try:
      open_the_box_with_the_disclosure_agent_secret_scalar(convert_wire_texts_to_box(verdict_on_the_first_visit_of_robot_one.box), shops_own_key_scalar)
    except SealedBoxDoesNotOpenToAValidIdentifierNumber:
      the_shop_could_open_the_box_with_a_key_of_its_own = False
    del shops_own_key_scalar
    require_that_the_story_went_as_told(not the_shop_could_open_the_box_with_a_key_of_its_own, "the shop opened the box with a key of its own")
    say("  the shop tries to open the box with a key of its own: the box does not open to an identifier. Only the Disclosure Agent's key opens it.")

    # ---------------------------------------------------------------- step 4: robot 2, and robot 1 again
    say_the_heading_of_a_step("4.  Robot 2 visits the shop. Robot 1 visits again: the same nickname, and a different box.")
    list_downloaded_by_robot_two = robot_two.download_the_list()
    challenge_of_the_visit_of_robot_two = shop.send_a_fresh_challenge_to_a_visitor()
    presentation_of_robot_two = robot_two.make_a_presentation_for_the_shop(shop, challenge_of_the_visit_of_robot_two, list_downloaded_by_robot_two)
    verdict_on_the_visit_of_robot_two = shop.judge_what_a_visitor_sent_for_the_challenge(challenge_of_the_visit_of_robot_two, presentation_of_robot_two)
    require_that_the_story_went_as_told(verdict_on_the_visit_of_robot_two.is_valid, f"the shop did not accept robot 2: {verdict_on_the_visit_of_robot_two.reason_for_rejection}")
    say(f"  robot 2 -> shop: presentation made and ACCEPTED (nickname {shorten_one_value_for_display('nickname', verdict_on_the_visit_of_robot_two.nickname)}, box kept)")
    list_downloaded_by_robot_one_for_the_second_visit = robot_one.download_the_list()
    challenge_of_the_second_visit_of_robot_one = shop.send_a_fresh_challenge_to_a_visitor()
    presentation_of_robot_one_at_its_second_visit = robot_one.make_a_presentation_for_the_shop(shop, challenge_of_the_second_visit_of_robot_one, list_downloaded_by_robot_one_for_the_second_visit)
    verdict_on_the_second_visit_of_robot_one = shop.judge_what_a_visitor_sent_for_the_challenge(challenge_of_the_second_visit_of_robot_one, presentation_of_robot_one_at_its_second_visit)
    require_that_the_story_went_as_told(verdict_on_the_second_visit_of_robot_one.is_valid, f"the shop did not accept the second visit of robot 1: {verdict_on_the_second_visit_of_robot_one.reason_for_rejection}")
    say(f"  robot 1 -> shop (second visit): presentation made and ACCEPTED (nickname {shorten_one_value_for_display('nickname', verdict_on_the_second_visit_of_robot_one.nickname)})")
    require_that_the_story_went_as_told(verdict_on_the_first_visit_of_robot_one.nickname == verdict_on_the_second_visit_of_robot_one.nickname, "the nickname of robot 1 differs between its two visits")
    require_that_the_story_went_as_told(verdict_on_the_first_visit_of_robot_one.nickname != verdict_on_the_visit_of_robot_two.nickname, "robots 1 and 2 have the same nickname")
    require_that_the_story_went_as_told(tuple(verdict_on_the_first_visit_of_robot_one.box) != tuple(verdict_on_the_second_visit_of_robot_one.box), "the two boxes of robot 1 are the same")
    require_that_the_story_went_as_told(verdict_on_the_first_visit_of_robot_one.box[0] != verdict_on_the_second_visit_of_robot_one.box[0], "the two boxes of robot 1 have the same ephemeral key R")
    say("  The two visits of robot 1 show the same nickname (in one period a service can tell that the same visitor came back, as with R1), and two boxes that have nothing in common:")
    say(f"    box of the first visit : {json.dumps(shorten_one_value_for_display('box', list(verdict_on_the_first_visit_of_robot_one.box)))}")
    say(f"    box of the second visit: {json.dumps(shorten_one_value_for_display('box', list(verdict_on_the_second_visit_of_robot_one.box)))}")
    say("  Both open to the same identifier, but only for the Disclosure Agent; a box adds nothing that links one visit to another.")

    # ---------------------------------------------------------------- step 5: the requests
    say_the_heading_of_a_step("5.  Robot 1 does serious harm during its second visit. The shop asks the Disclosure Agent to open boxes, and an outsider tries too: five requests.")
    box_of_the_harmful_visit = list(verdict_on_the_second_visit_of_robot_one.box)
    box_of_the_visit_of_robot_two = list(verdict_on_the_visit_of_robot_two.box)
    court_order_for_the_box_of_the_harmful_visit = write_the_court_order_that_names_this_box(box_of_the_harmful_visit, verdict_on_the_second_visit_of_robot_one.nickname)
    say(f"  The box of the harmful visit has the digest {shorten_a_hexadecimal_digest_for_display(compute_the_digest_that_the_disclosure_agent_records_for_a_box(box_of_the_harmful_visit))}"
        f" (the Disclosure Agent records boxes and evidence by their digests).")

    say("  5a. The shop sends the box with its own internal report as evidence. There is no court order.")
    outcome_of_the_first_request = disclosure_agent_desk.receive_a_request_to_open_a_box(
      REQUESTER_TEXT_OF_THE_SHOP, box_of_the_harmful_visit, TEXT_OF_AN_INTERNAL_REPORT_THAT_IS_NOT_A_COURT_ORDER.encode("utf-8"))
    shop.note_what_the_disclosure_agent_answered("robot 1, second visit", outcome_of_the_first_request)
    say(f"      Disclosure Agent: REFUSED ({outcome_of_the_first_request.reason_text}); recorded as entry {outcome_of_the_first_request.log_sequence_number}. Nothing was opened, and no key share holder was asked.")
    require_that_the_story_went_as_told(not outcome_of_the_first_request.was_opened and outcome_of_the_first_request.canonical_identifier_text is None, "the request without a court order was not refused")

    say(f"  5b. The shop sends the box with a court order that names it. The key share holders {', '.join(str(index) for index in INDEXES_OF_THE_KEY_SHARE_HOLDERS_THAT_ARE_AWAY_DURING_THE_SECOND_REQUEST)} cannot be reached just now.")
    say(f"      The court order, as the shop sends it: {court_order_for_the_box_of_the_harmful_visit.decode('utf-8')}")
    for key_share_holder in key_share_holders:
      key_share_holder.is_away_and_cannot_be_reached = key_share_holder.index in INDEXES_OF_THE_KEY_SHARE_HOLDERS_THAT_ARE_AWAY_DURING_THE_SECOND_REQUEST
    outcome_of_the_second_request = disclosure_agent_desk.receive_a_request_to_open_a_box(REQUESTER_TEXT_OF_THE_SHOP, box_of_the_harmful_visit, court_order_for_the_box_of_the_harmful_visit)
    shop.note_what_the_disclosure_agent_answered("robot 1, second visit", outcome_of_the_second_request)
    number_of_holders_that_answered_the_second_request = sum(1 for holder in key_share_holders for request_record in holder.requests_received if request_record["was_delivered_to_the_holder"])
    require_that_the_story_went_as_told(number_of_holders_that_answered_the_second_request == NUMBER_OF_KEY_SHARE_HOLDERS - len(INDEXES_OF_THE_KEY_SHARE_HOLDERS_THAT_ARE_AWAY_DURING_THE_SECOND_REQUEST),
                                        f"{number_of_holders_that_answered_the_second_request} holders answered the second request, not the two that were reachable")
    say(f"      Disclosure Agent: the conditions are met, but only {number_of_holders_that_answered_the_second_request} of the {NUMBER_OF_KEY_SHARE_HOLDERS_THAT_MUST_ANSWER_FOR_A_BOX_TO_OPEN} holders needed answered, "
        f"so the box did NOT open; recorded as entry {outcome_of_the_second_request.log_sequence_number}.")
    say(f"      ({outcome_of_the_second_request.reason_text})")
    require_that_the_story_went_as_told(not outcome_of_the_second_request.was_opened and outcome_of_the_second_request.canonical_identifier_text is None, "the box opened although two key share holders were away")
    require_that_the_story_went_as_told("did not open" in outcome_of_the_second_request.reason_text, "the record of the second request does not say that the box did not open")

    say("  5c. The holders are reachable again. The shop sends the same box with the same court order.")
    for key_share_holder in key_share_holders:
      key_share_holder.is_away_and_cannot_be_reached = False
    outcome_of_the_third_request = disclosure_agent_desk.receive_a_request_to_open_a_box(REQUESTER_TEXT_OF_THE_SHOP, box_of_the_harmful_visit, court_order_for_the_box_of_the_harmful_visit)
    shop.note_what_the_disclosure_agent_answered("robot 1, second visit", outcome_of_the_third_request)
    require_that_the_story_went_as_told(outcome_of_the_third_request.was_opened, f"the box did not open although the conditions were met and three holders answered: {outcome_of_the_third_request.reason_text}")
    require_that_the_story_went_as_told(outcome_of_the_third_request.canonical_identifier_text == robot_one.identity.canonical_identifier, "the box opened to an identifier that is not robot 1's")
    number_of_holders_that_answered_the_third_request = sum(1 for holder in key_share_holders for request_record in holder.requests_received
                                                            if request_record["was_delivered_to_the_holder"]) - number_of_holders_that_answered_the_second_request
    require_that_the_story_went_as_told(number_of_holders_that_answered_the_third_request == NUMBER_OF_KEY_SHARE_HOLDERS_THAT_MUST_ANSWER_FOR_A_BOX_TO_OPEN,
                                        f"{number_of_holders_that_answered_the_third_request} holders were asked for the third request, not exactly the three that are needed")
    say(f"      Disclosure Agent: GRANTED ({outcome_of_the_third_request.reason_text}); {number_of_holders_that_answered_the_third_request} key share holders answered (the others were not asked);"
        f" recorded as entry {outcome_of_the_third_request.log_sequence_number}.")
    say(f"      The box opened. The shop receives the identifier of the party behind the nickname: {outcome_of_the_third_request.canonical_identifier_text}")
    say("      From the identifier the shop can go, by AIRS resolution, to the agent's current Registrar and to the process that Registrar publishes for reports of abuse.")

    say("  5d. The shop also sends the box of robot 2's visit, with the same court order (it names the other box).")
    outcome_of_the_fourth_request = disclosure_agent_desk.receive_a_request_to_open_a_box(REQUESTER_TEXT_OF_THE_SHOP, box_of_the_visit_of_robot_two, court_order_for_the_box_of_the_harmful_visit)
    shop.note_what_the_disclosure_agent_answered("robot 2", outcome_of_the_fourth_request)
    say(f"      Disclosure Agent: REFUSED ({outcome_of_the_fourth_request.reason_text}); recorded as entry {outcome_of_the_fourth_request.log_sequence_number}. Robot 2's box stays closed.")
    require_that_the_story_went_as_told(not outcome_of_the_fourth_request.was_opened and outcome_of_the_fourth_request.canonical_identifier_text is None, "the box of robot 2 was opened")
    say("  5e. An outsider, who is not on the list of accepted requesters, has got hold of a copy of the court order and sends it with the box of the harmful visit.")
    outcome_of_the_fifth_request = disclosure_agent_desk.receive_a_request_to_open_a_box(REQUESTER_TEXT_OF_AN_OUTSIDER_WITH_A_COPY_OF_THE_ORDER, box_of_the_harmful_visit,
                                                                                         court_order_for_the_box_of_the_harmful_visit)
    say(f"      Disclosure Agent: REFUSED ({outcome_of_the_fifth_request.reason_text}); recorded as entry {outcome_of_the_fifth_request.log_sequence_number}. The order is not enough on its own: the requester counts too.")
    require_that_the_story_went_as_told(not outcome_of_the_fifth_request.was_opened and outcome_of_the_fifth_request.canonical_identifier_text is None, "the request of the outsider opened a box")
    number_of_requests_that_the_key_share_holders_received_in_all = sum(len(holder.requests_received) for holder in key_share_holders)
    say(f"  The key share holders were sent {number_of_requests_that_the_key_share_holders_received_in_all} requests in all (5b and 5c); each request holds only R, the first half of a box. A holder never receives c or an identifier, and hands out"
        " only a partial opening, never its share.")

    # ---------------------------------------------------------------- step 6: the log
    say_the_heading_of_a_step("6.  The log of the Disclosure Agent: anybody who is given it can check that no request was dropped, changed or reordered")
    entries_of_the_log = request_log.list_all_entries()
    last_entry_hash_that_an_auditor_kept = verify_disclosure_request_log_entries_form_an_unbroken_chain_or_raise(entries_of_the_log)
    require_that_the_story_went_as_told(len(entries_of_the_log) == 5, f"the log holds {len(entries_of_the_log)} entries, not 5")
    say(f"  The log holds {len(entries_of_the_log)} entries and forms an unbroken chain (the last entry hash is {shorten_a_hexadecimal_digest_for_display(last_entry_hash_that_an_auditor_kept)}):")
    for entry in entries_of_the_log:
      record = entry["record"]
      say(f"    entry {entry['sequence_number']}  {record['decision']:<34}box {shorten_a_hexadecimal_digest_for_display(record['box_digest'])}  evidence {shorten_a_hexadecimal_digest_for_display(record['evidence_digest'])}"
          f"  identifier {record['identifier'] if record['identifier'] is not None else '-'}")
      say(f"             requester: {record['requester']}; reason: {record['reason']}")
    say("  What the log cannot show: that a request was never made. It shows that the entries seen are all the entries there were, from the last hash an auditor kept.")
    entries_with_one_reason_changed = copy.deepcopy(entries_of_the_log)
    entries_with_one_reason_changed[0]["record"]["reason"] = "the request was granted"
    entries_with_one_entry_dropped = copy.deepcopy(entries_of_the_log)
    del entries_with_one_entry_dropped[1]
    entries_cut_short = copy.deepcopy(entries_of_the_log)[:-1]
    answers_of_the_audit_of_the_damaged_copies: Dict[str, str] = {}
    for name_of_the_damage, damaged_entries in (("one reason was changed", entries_with_one_reason_changed), ("one entry was dropped", entries_with_one_entry_dropped)):
      try:
        verify_disclosure_request_log_entries_form_an_unbroken_chain_or_raise(damaged_entries)
        answers_of_the_audit_of_the_damaged_copies[name_of_the_damage] = ""
      except DisclosureLogChainBroken as chain_is_broken:
        answers_of_the_audit_of_the_damaged_copies[name_of_the_damage] = str(chain_is_broken)
      require_that_the_story_went_as_told(answers_of_the_audit_of_the_damaged_copies[name_of_the_damage] != "", f"the audit did not find the damage '{name_of_the_damage}'")
      say(f"  audit of a copy in which {name_of_the_damage}: BROKEN ({answers_of_the_audit_of_the_damaged_copies[name_of_the_damage]})")
    hash_at_the_end_of_the_cut_log = verify_disclosure_request_log_entries_form_an_unbroken_chain_or_raise(entries_cut_short)
    require_that_the_story_went_as_told(hash_at_the_end_of_the_cut_log != last_entry_hash_that_an_auditor_kept, "a log cut short ends at the same hash as the whole log")
    say(f"  audit of a copy that was cut short: its chain is unbroken, but it ends at {shorten_a_hexadecimal_digest_for_display(hash_at_the_end_of_the_cut_log)}, not at the hash {shorten_a_hexadecimal_digest_for_display(last_entry_hash_that_an_auditor_kept)}"
        " that the auditor kept: the cut is seen.")

    # ---------------------------------------------------------------- step 7: what each party received
    say_the_heading_of_a_step("7.  What each party received")
    number_of_presentations_that_the_shop_received = len([item for item in shop.received if item["kind"] == "a_presentation_was_received"])
    number_of_enrollments_that_the_list_publisher_received = len([record for record in requests_received_by_the_list_publisher if record["method"] == "POST"])
    require_that_the_story_went_as_told(number_of_presentations_that_the_shop_received == 3, "the shop should have received 3 presentations")
    require_that_the_story_went_as_told(number_of_enrollments_that_the_list_publisher_received == NUMBER_OF_AGENTS_ON_THE_LIST_IN_ALL, "the List Publisher did not receive exactly one enrollment per agent")
    require_that_the_story_went_as_told(len(requests_received_by_the_disclosure_agent) == 5, "the Disclosure Agent should have received 5 requests")
    say("    the shop              : 3 presentations (robot 1 twice, robot 2 once), each with a nickname and a box it cannot open; and the answers of the Disclosure Agent to its 4 requests: 3 times nothing")
    say("                            opened and ONE identifier, the identifier of robot 1, which it received only after the court order and the three key share holders. It never held a secret,")
    say("                            a commitment, or robot 2's identifier.")
    say(f"    List Publisher        : {len(requests_received_by_the_list_publisher)} requests: the {number_of_enrollments_that_the_list_publisher_received} enrollments (a commitment, a token and a signed request each) and the reads of the public list; no visit, no shop, no box.")
    say("    Disclosure Agent      : 5 requests (4 from the shop, 1 from an outsider), each with a requester, a box and evidence; it keeps the digests of the box and of the evidence, and the identifier")
    say("                            only in the one record that opened a box.")
    say(f"    key share holders     : {number_of_requests_that_the_key_share_holders_received_in_all} requests in all, each with R only; no holder was asked to hand out its share, and no program step rebuilt the key.")
    say("    the robots' secrets   : nowhere but on each robot's own machine.")
    say()
    say(HEADING_RULE_TEXT)
    elapsed_seconds = time.monotonic() - started_at_monotonic_seconds
    say("RESULT: the shop accepted two robots and could read neither box. Asked without a court order it was refused; with an order but only two key share holders it was told the box did not open;")
    say("        with the order and three holders the box of robot 1 opened and the shop received its identifier; the box of robot 2 stayed closed, and so did every box for an outsider.")
    say("        All five requests are in the log.")
    say(f"        ({elapsed_seconds:.1f} s; 3 real proofs.)")
    say(HEADING_RULE_TEXT)

    transcript = {
      "format": TRANSCRIPT_FORMAT_TEXT, "period_text": period_text, "sealed_agents_list_name": SEALED_AGENTS_LIST_NAME, "shop_origin": SHOP_ORIGIN, "requester_text_of_the_shop": REQUESTER_TEXT_OF_THE_SHOP,
      "list_publisher_public_key_hexadecimal": list_publisher.publisher_public_key_hexadecimal,
      "disclosure_agent_public_key_wire_texts": [encode_field_element_as_wire_text(disclosure_agent_public_key[0]), encode_field_element_as_wire_text(disclosure_agent_public_key[1])],
      "policy_of_the_shop": {"minimum_list_size": NUMBER_OF_AGENTS_ON_THE_LIST_IN_ALL},
      "published_conditions_of_the_disclosure_agent_as_text": THE_PUBLISHED_CONDITIONS_OF_THIS_DISCLOSURE_AGENT_AS_TEXT,
      "number_of_key_share_holders": NUMBER_OF_KEY_SHARE_HOLDERS, "number_of_key_share_holders_that_must_answer": NUMBER_OF_KEY_SHARE_HOLDERS_THAT_MUST_ANSWER_FOR_A_BOX_TO_OPEN,
      "received_by_the_shop": shop.received, "received_by_the_list_publisher": requests_received_by_the_list_publisher,
      "received_by_the_disclosure_agent": requests_received_by_the_disclosure_agent,
      "received_by_each_key_share_holder": {str(holder.index): holder.requests_received for holder in key_share_holders},
      "the_log_entries_of_the_disclosure_agent": entries_of_the_log, "the_last_entry_hash_that_an_auditor_kept": last_entry_hash_that_an_auditor_kept,
      "answers_of_the_audit_of_the_damaged_copies": answers_of_the_audit_of_the_damaged_copies, "hash_at_the_end_of_the_log_cut_short": hash_at_the_end_of_the_cut_log,
      "the_visits": {"robot 1, first visit": {"nickname": verdict_on_the_first_visit_of_robot_one.nickname, "box": list(verdict_on_the_first_visit_of_robot_one.box)},
                     "robot 2": {"nickname": verdict_on_the_visit_of_robot_two.nickname, "box": list(verdict_on_the_visit_of_robot_two.box)},
                     "robot 1, second visit": {"nickname": verdict_on_the_second_visit_of_robot_one.nickname, "box": list(verdict_on_the_second_visit_of_robot_one.box)}},
      "the_court_order_text_for_the_box_of_the_harmful_visit": court_order_for_the_box_of_the_harmful_visit.decode("utf-8"),
      "the_signed_list_root_record_that_the_robots_used": list_downloaded_by_robot_one_for_the_second_visit["signed_root_record"],
      "the_sealed_list_text_that_the_robots_used": list_downloaded_by_robot_one_for_the_second_visit["agents_list_text"],
      "finished_at_unix_seconds": int(time.time()), "elapsed_seconds": round(elapsed_seconds, 1)}
    if transcript_json_path is not None:
      transcript_json_path.write_text(json.dumps(transcript, indent=1, sort_keys=False) + "\n", encoding="utf-8")
      say(f"transcript written: {transcript_json_path}")
    if private_notes_json_path is not None:
      private_notes: Dict[str, Any] = {"format": "airs-zkpr-demonstration-r5-private-notes-for-the-gate-v1", "robots": {}, "disclosure_agent_secret_decimal_text": str(disclosure_agent_secret_scalar_for_the_private_notes),
                                       "disclosure_agent_key_shares": [{"index": share.index, "share_scalar_decimal_text": str(share.share_scalar)} for share in key_shares_for_the_private_notes]}
      for robot in (robot_one, robot_two):
        secret_scalar = robot.secret_scalar_for_the_private_notes()
        private_notes["robots"][robot.display_name] = {
          "secret_decimal_text": str(secret_scalar), "secret_hexadecimal_text": format(secret_scalar, "x"), "commitment_wire_text": robot.list_entry_commitment_wire_text_for_the_private_notes(),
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
