"""Builds the reference service from a data directory and serves it (decision F48; the command that the system service of the reference deployment runs, tested by gate C4.6).

    python3 -m airs_zero_knowledge_privacy_recipes.reference_service.run_the_reference_service --data-directory DIR --public-base-url https://rep-u-tation.com [--port 8300]

What it does at start, in this order: creates the data directory (owner only), creates the signing seeds of the two publishers on the FIRST start (64 hexadecimal digits in files that only their owner
can read; never printed), opens the databases, opens the sandbox's lists if they do not exist, enrolls the demonstration agents if the agents list holds fewer than it should, starts the
upkeep thread (expired marks leave the marks lists and every list's signed root is signed again, so that no root grows older than a relying party's window) and then serves. The line
`LISTENING <url>` on the standard output tells a supervisor that the service answers.

The data directory holds everything that must survive a restart and nothing that may be public: the two seeds, the three SQLite files. The service never writes anywhere else.
The sandbox's lists: ONE agents list (every tier but "declared") and TWO bad-marks lists (the capacity classes of recipe R8: 16 and 64 marks).
"""
from __future__ import annotations

import argparse
import hashlib
import os
import signal
import socketserver
import sys
import threading
import traceback
import urllib.parse
from pathlib import Path
from typing import Any, Mapping, Optional, Sequence
from wsgiref.simple_server import WSGIRequestHandler, WSGIServer, make_server

from airs_zero_knowledge_privacy_recipes import __version__ as LIBRARY_VERSION_TEXT
from airs_zero_knowledge_privacy_recipes.core.baby_jubjub_embedded_curve_arithmetic import derive_public_key_point_from_canonical_secret_scalar
from airs_zero_knowledge_privacy_recipes.core.bn254_field_and_baby_jubjub_constants import BABY_JUBJUB_PRIME_SUBGROUP_ORDER_L
from airs_zero_knowledge_privacy_recipes.core.hash_uses_with_domain_separation_labels import compute_list_entry_from_public_key_point
from airs_zero_knowledge_privacy_recipes.core.protocol_conventions_and_encodings import encode_field_element_as_wire_text
from airs_zero_knowledge_privacy_recipes.publisher.agent_credential_validation import ValidatedAgentCredential
from airs_zero_knowledge_privacy_recipes.publisher.list_publisher_core import (EnrollmentRefused, ListDefinition, ListPublisher,
                                                                               load_or_create_publisher_signing_seed_from_key_file)
from airs_zero_knowledge_privacy_recipes.publisher.list_publisher_wsgi_application import ListPublisherWsgiApplication
from airs_zero_knowledge_privacy_recipes.publisher.mark_publisher_core import (MarkPublisher, MarksListDefinition,
                                                                               load_or_create_mark_publisher_signing_seed_from_key_file)
from airs_zero_knowledge_privacy_recipes.publisher.mark_publisher_wsgi_application import MarkPublisherWsgiApplication
from airs_zero_knowledge_privacy_recipes.reference_service.reference_service_wsgi_application import (API_PATH_PREFIX, PATH_OF_THE_ISSUER_KEY_REGISTRATION,
                                                                                                      ReferenceServiceWsgiApplication)
from airs_zero_knowledge_privacy_recipes.reference_service.request_limits_for_a_public_sandbox import (BoundOnRequestsBeingHandledAtTheSameMoment,
                                                                                                      SlidingWindowCounterOfRequestsPerClientAddress)
from airs_zero_knowledge_privacy_recipes.reference_service.sandbox_issuer_key_directory_in_sqlite import SandboxIssuerKeyDirectoryInSqlite
from airs_zero_knowledge_privacy_recipes.reference_service.sandbox_registrar_with_a_published_signing_key import (
  PUBLISHED_PHRASE_FROM_WHICH_THE_SANDBOX_REGISTRAR_KEY_IS_DERIVED, SANDBOX_REGISTRAR_KEY_IDENTIFIER, SandboxRegistrar)

NAME_OF_THE_SANDBOX_AGENTS_LIST = "airs-zkpr-sandbox-agents"
NAME_OF_THE_SANDBOX_BAD_MARKS_LIST_OF_THE_CLASS_OF_16_MARKS = "airs-zkpr-sandbox-bad-marks-16"
NAME_OF_THE_SANDBOX_BAD_MARKS_LIST_OF_THE_CLASS_OF_64_MARKS = "airs-zkpr-sandbox-bad-marks-64"
TRUST_TIERS_THAT_THE_SANDBOX_AGENTS_LIST_TAKES = ("sovereign", "portable", "enclave", "virtual")
TRUST_TIER_OF_THE_DEMONSTRATION_AGENTS = "portable"
TREE_DEPTH_OF_AN_AGENTS_LIST = 20  # fixed by the circuits of the recipes R1 to R4 and R8
DEFAULT_NUMBER_OF_DEMONSTRATION_AGENTS = 128  # more than the minimum list size of the specification (100), so that a proof against the list is accepted by a verifier that applies it
PUBLISHED_PHRASE_FROM_WHICH_THE_SECRETS_OF_THE_DEMONSTRATION_AGENTS_ARE_DERIVED = (
  "airs-zero-knowledge-privacy-recipes sandbox demonstration agents, version 1: the secret of agent number K is SHA-256 of this phrase, a vertical bar and K in decimal, reduced into 1 .. L-1 "
  "(L is the order of the prime subgroup of Baby Jubjub); this phrase is PUBLIC on purpose: these agents are crowd for the sandbox lists, they hide nobody")
DEFAULT_MAXIMUM_LIVE_ENTRIES_IN_ALL_AGENT_LISTS = 512  # every enrollment makes the publisher rebuild the tree of its list in pure Python: this keeps one enrollment well below a request's patience
DEFAULT_MAINTENANCE_INTERVAL_IN_SECONDS = 3600
DEFAULT_PORT = 8300  # the first port of the range reserved for rep-u-tation.com (ports.md)
DEFAULT_MAXIMUM_READING_REQUESTS_PER_ADDRESS_PER_MINUTE = 300
DEFAULT_MAXIMUM_WRITING_REQUESTS_PER_ADDRESS_PER_MINUTE = 30
DEFAULT_MAXIMUM_REQUESTS_IN_FLIGHT = 32
SECONDS_PER_THE_WINDOW_OF_THE_REQUEST_COUNTS = 60.0
SECONDS_AFTER_WHICH_A_CONNECTION_THAT_SAYS_NOTHING_IS_CLOSED = 30.0
FAR_FUTURE_UNIX_SECONDS = 4102444800  # 2100-01-01: the expiry of the synthetic credentials of the demonstration agents (they are never used as tokens)
EXPLANATION_OF_THE_SANDBOX_FOR_THE_SERVICE_DESCRIPTION = (
  "This is a SANDBOX for developers. Its Registrar issues tokens to anybody (its key is public), its issuers register their own keys, its lists may be emptied at any time and every entry and mark on it "
  "is a test. A verifier that trusts these lists learns nothing about any agent. Nothing here is a reputation of any real agent.")


def derive_the_secret_of_one_demonstration_agent(agent_number: int) -> int:
  digest = hashlib.sha256((PUBLISHED_PHRASE_FROM_WHICH_THE_SECRETS_OF_THE_DEMONSTRATION_AGENTS_ARE_DERIVED + "|" + str(agent_number)).encode("utf-8")).digest()
  return 1 + int.from_bytes(digest, "big") % (BABY_JUBJUB_PRIME_SUBGROUP_ORDER_L - 1)


def derive_the_canonical_identifier_of_one_demonstration_agent(agent_number: int) -> str:
  digest = hashlib.sha256(f"airs-zkpr sandbox demonstration agent identifier|{agent_number}".encode("utf-8")).digest()
  groups = ["".join(chr(ord("a") + digest[group_index * 5 + letter_index] % 26) for letter_index in range(5)) for group_index in range(4)]
  return "urn:aid:global:id-" + "-".join(groups)


def number_of_live_entries_in_the_list_of_this_name(list_publisher: ListPublisher, list_name: str) -> int:
  for summary in list_publisher.list_summaries():
    if summary.list_name == list_name:
      return summary.live_entry_count
  return 0


def enroll_the_demonstration_agents_that_the_sandbox_agents_list_lacks(list_publisher: ListPublisher, number_of_demonstration_agents: int, issuer_text: str) -> int:
  """Idempotent: an agent that is already on the list is skipped (the refusal comes before any signing), so a restart does nothing and a half-finished first start is completed.
  Returns the number of agents that were enrolled now."""
  enrolled_now = 0
  for agent_number in range(number_of_demonstration_agents):
    commitment_wire_text = encode_field_element_as_wire_text(compute_list_entry_from_public_key_point(
      derive_public_key_point_from_canonical_secret_scalar(derive_the_secret_of_one_demonstration_agent(agent_number))))
    credential = ValidatedAgentCredential(derive_the_canonical_identifier_of_one_demonstration_agent(agent_number), TRUST_TIER_OF_THE_DEMONSTRATION_AGENTS, {},
                                          f"sandbox-demonstration-agent-{agent_number}", issuer_text, FAR_FUTURE_UNIX_SECONDS)
    try:
      list_publisher.enroll_commitment_for_authenticated_agent(NAME_OF_THE_SANDBOX_AGENTS_LIST, commitment_wire_text, credential)
      enrolled_now += 1
    except EnrollmentRefused as refusal:
      if refusal.reason_code not in ("identifier_already_has_an_entry", "commitment_already_on_the_list"):
        raise
  return enrolled_now


class _ThreadingWsgiServerThatBoundsTheLifeOfAConnection(socketserver.ThreadingMixIn, WSGIServer):
  daemon_threads = True
  request_queue_size = 64


class _QuietRequestHandlerThatClosesIdleConnections(WSGIRequestHandler):
  def setup(self) -> None:
    super().setup()
    self.request.settimeout(SECONDS_AFTER_WHICH_A_CONNECTION_THAT_SAYS_NOTHING_IS_CLOSED)

  def log_message(self, format: str, *arguments: Any) -> None:  # nginx keeps the access log; this service never writes a request, a header or a body anywhere
    return None


def report_an_unexpected_error_on_the_error_output_without_its_message(unexpected_problem: BaseException) -> None:
  """The class of the error and the places in the code where it happened; never the message (it may hold part of a request)."""
  frames = traceback.extract_tb(unexpected_problem.__traceback__)
  places = " <- ".join(f"{Path(frame.filename).name}:{frame.lineno} {frame.name}" for frame in reversed(frames[-6:]))
  print(f"unexpected error {type(unexpected_problem).__name__} at {places}", file=sys.stderr, flush=True)


class ReferenceServiceThatIsReadyToServe:
  """Everything the service is made of; `serve_until_stopped` blocks. `make_the_service` builds one; the gate and the command line both use it."""

  def __init__(self, *, data_directory: Path, public_base_url: str, audience_text: str, number_of_demonstration_agents: int, maximum_live_entries_in_all_agent_lists: int,
               maintenance_interval_in_seconds: float, maximum_reading_requests_per_address_per_minute: int, maximum_writing_requests_per_address_per_minute: int,
               maximum_requests_in_flight: int, host_text: str, port: int):
    data_directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(data_directory, 0o700)  # mkdir's mode does not change a directory that already exists (an installer or an operator may have made it readable by others)
    # The port is taken FIRST: a service whose port is in use must fail at once, not after the seeding of the demonstration agents (which takes a minute). Nothing is served until
    # serve_until_stopped() is called, which is after this constructor has built the application: a connection that arrives earlier waits in the queue of the socket.
    self._server = make_server(host_text, port, self._answer_with_the_application_that_is_built_by_the_end_of_the_constructor,
                               server_class=_ThreadingWsgiServerThatBoundsTheLifeOfAConnection, handler_class=_QuietRequestHandlerThatClosesIdleConnections)
    self.listening_base_url = f"http://{host_text}:{self._server.server_port}"
    self.public_base_url = public_base_url
    self.audience_text = audience_text
    self.maintenance_interval_in_seconds = maintenance_interval_in_seconds
    self.sandbox_registrar = SandboxRegistrar(public_base_url)
    self.list_publisher = ListPublisher(data_directory / "list_publisher.sqlite", load_or_create_publisher_signing_seed_from_key_file(data_directory / "list_publisher.key"))
    self.sandbox_issuer_key_directory = SandboxIssuerKeyDirectoryInSqlite(data_directory / "sandbox_issuers.sqlite")
    self.mark_publisher = MarkPublisher(data_directory / "mark_publisher.sqlite", load_or_create_mark_publisher_signing_seed_from_key_file(data_directory / "mark_publisher.key"),
                                        self.sandbox_issuer_key_directory)
    self.list_publisher.create_list_if_absent(ListDefinition(NAME_OF_THE_SANDBOX_AGENTS_LIST, TRUST_TIERS_THAT_THE_SANDBOX_AGENTS_LIST_TAKES, TREE_DEPTH_OF_AN_AGENTS_LIST,
                                                             "sandbox agents: test agents only, the secrets of the first demonstration agents are public"))
    self.mark_publisher.create_marks_list_if_absent(MarksListDefinition(
      NAME_OF_THE_SANDBOX_BAD_MARKS_LIST_OF_THE_CLASS_OF_16_MARKS, 4, "bad", maximum_weight_of_one_mark=10, maximum_mark_lifetime_in_days=2, maximum_active_marks_per_issuer=4,
      description_text="sandbox bad marks, up to 16, each valid for at most two days"))
    self.mark_publisher.create_marks_list_if_absent(MarksListDefinition(
      NAME_OF_THE_SANDBOX_BAD_MARKS_LIST_OF_THE_CLASS_OF_64_MARKS, 6, "bad", maximum_weight_of_one_mark=10, maximum_mark_lifetime_in_days=2, maximum_active_marks_per_issuer=16,
      description_text="sandbox bad marks, up to 64, each valid for at most two days"))
    self.number_of_demonstration_agents_enrolled_at_this_start = enroll_the_demonstration_agents_that_the_sandbox_agents_list_lacks(
      self.list_publisher, number_of_demonstration_agents, self.sandbox_registrar.issuer)
    self._maximum_live_entries_in_all_agent_lists = maximum_live_entries_in_all_agent_lists
    self._number_of_demonstration_agents = number_of_demonstration_agents
    list_application = ListPublisherWsgiApplication(
      self.list_publisher, public_base_url=public_base_url, expected_audience=audience_text, issuer_authority_lookup=self.sandbox_registrar.make_authority_lookup_for_every_identifier(),
      unexpected_error_reporter=report_an_unexpected_error_on_the_error_output_without_its_message)
    mark_application = MarkPublisherWsgiApplication(self.mark_publisher, unexpected_error_reporter=report_an_unexpected_error_on_the_error_output_without_its_message)
    self.application = ReferenceServiceWsgiApplication(
      list_publisher_application=list_application, mark_publisher_application=mark_application, sandbox_issuer_key_directory=self.sandbox_issuer_key_directory,
      describe_this_service=self.describe_this_service, number_of_live_entries_in_all_agent_lists=self._count_the_live_entries_in_all_agent_lists,
      maximum_live_entries_in_all_agent_lists=maximum_live_entries_in_all_agent_lists,
      counter_of_reading_requests=SlidingWindowCounterOfRequestsPerClientAddress(maximum_reading_requests_per_address_per_minute, SECONDS_PER_THE_WINDOW_OF_THE_REQUEST_COUNTS),
      counter_of_writing_requests=SlidingWindowCounterOfRequestsPerClientAddress(maximum_writing_requests_per_address_per_minute, SECONDS_PER_THE_WINDOW_OF_THE_REQUEST_COUNTS),
      bound_on_requests_in_flight=BoundOnRequestsBeingHandledAtTheSameMoment(maximum_requests_in_flight),
      unexpected_error_reporter=report_an_unexpected_error_on_the_error_output_without_its_message)
    self._upkeep_has_been_asked_to_stop = threading.Event()
    self._upkeep_thread = threading.Thread(target=self._do_the_upkeep_until_asked_to_stop, name="upkeep", daemon=True)

  def _answer_with_the_application_that_is_built_by_the_end_of_the_constructor(self, environ: Mapping[str, Any], start_response: Any) -> Any:
    return self.application(environ, start_response)

  def _count_the_live_entries_in_all_agent_lists(self) -> int:
    return sum(summary.live_entry_count for summary in self.list_publisher.list_summaries())

  def describe_this_service(self) -> Mapping[str, Any]:
    registrar_public_jwk = dict(self.sandbox_registrar.json_web_key_set["keys"][0])
    return {
      "service": "airs-zero-knowledge-privacy-recipes reference service (SANDBOX)", "library_version": LIBRARY_VERSION_TEXT, "sandbox": True,
      "notice": EXPLANATION_OF_THE_SANDBOX_FOR_THE_SERVICE_DESCRIPTION, "public_base_url": self.public_base_url, "api_path_prefix": API_PATH_PREFIX,
      "list_publisher_public_key": self.list_publisher.publisher_public_key_hexadecimal, "mark_publisher_public_key": self.mark_publisher.publisher_public_key_hexadecimal,
      "agent_list_names": [summary.list_name for summary in self.list_publisher.list_summaries()],
      "marks_list_names": [summary.list_name for summary in self.mark_publisher.list_summaries()],
      "sandbox_registrar": {"issuer": self.sandbox_registrar.issuer, "audience_of_the_list_publisher": self.audience_text, "key_identifier": SANDBOX_REGISTRAR_KEY_IDENTIFIER,
                            "public_key": registrar_public_jwk, "key_derivation_phrase": PUBLISHED_PHRASE_FROM_WHICH_THE_SANDBOX_REGISTRAR_KEY_IS_DERIVED,
                            "trust_tiers_taken_by_the_agents_list": list(TRUST_TIERS_THAT_THE_SANDBOX_AGENTS_LIST_TAKES)},
      "demonstration_agents": {"number": self._number_of_demonstration_agents, "secret_derivation_phrase": PUBLISHED_PHRASE_FROM_WHICH_THE_SECRETS_OF_THE_DEMONSTRATION_AGENTS_ARE_DERIVED,
                               "tier": TRUST_TIER_OF_THE_DEMONSTRATION_AGENTS},
      "issuer_key_registration": {"path": PATH_OF_THE_ISSUER_KEY_REGISTRATION, "number_of_issuers_registered": self.sandbox_issuer_key_directory.number_of_registered_issuers()},
      "limits": {"maximum_live_entries_in_all_agent_lists": self._maximum_live_entries_in_all_agent_lists}}

  def _do_the_upkeep_until_asked_to_stop(self) -> None:
    """Every interval: expired marks leave the marks lists and every root is signed again with the time of now (the two publishers' own methods). A failure is reported and the upkeep goes on."""
    while not self._upkeep_has_been_asked_to_stop.wait(self.maintenance_interval_in_seconds):
      for summary in self.mark_publisher.list_summaries():
        try:
          self.mark_publisher.maintain_marks_list(summary.list_name)
        except Exception as problem:  # noqa: BLE001
          report_an_unexpected_error_on_the_error_output_without_its_message(problem)
      for summary in self.list_publisher.list_summaries():
        try:
          self.list_publisher.reissue_current_signed_root(summary.list_name)
        except Exception as problem:  # noqa: BLE001
          report_an_unexpected_error_on_the_error_output_without_its_message(problem)

  def serve_until_stopped(self) -> None:
    self._upkeep_thread.start()
    try:
      self._server.serve_forever()
    finally:
      self._upkeep_has_been_asked_to_stop.set()
      self._server.server_close()

  def ask_to_stop(self) -> None:
    """Safe to call from another thread or a signal handler's helper thread: makes `serve_until_stopped` return."""
    self._server.shutdown()


def make_the_command_line_parser() -> argparse.ArgumentParser:
  parser = argparse.ArgumentParser(description="Serve the reference service (a SANDBOX): both publishers, the sandbox Registrar's lists and the issuer key registration.")
  parser.add_argument("--data-directory", required=True, help="where the seeds and the databases live (created, owner only); outside any directory that a deployment overwrites")
  parser.add_argument("--public-base-url", required=True, help="the URL the service is reached under from outside, without a trailing slash, for example https://rep-u-tation.com")
  parser.add_argument("--audience", default="", help="the audience of the sandbox tokens (default: the host name of the public base URL)")
  parser.add_argument("--host", default="127.0.0.1", help="the address to listen on (default 127.0.0.1: only the nginx on this computer)")
  parser.add_argument("--port", type=int, default=DEFAULT_PORT, help=f"the port to listen on (default {DEFAULT_PORT}; 0 chooses a free one and the LISTENING line tells which)")
  parser.add_argument("--number-of-demonstration-agents", type=int, default=DEFAULT_NUMBER_OF_DEMONSTRATION_AGENTS)
  parser.add_argument("--maximum-live-entries-in-all-agent-lists", type=int, default=DEFAULT_MAXIMUM_LIVE_ENTRIES_IN_ALL_AGENT_LISTS)
  parser.add_argument("--maintenance-interval-seconds", type=float, default=DEFAULT_MAINTENANCE_INTERVAL_IN_SECONDS)
  parser.add_argument("--maximum-reading-requests-per-address-per-minute", type=int, default=DEFAULT_MAXIMUM_READING_REQUESTS_PER_ADDRESS_PER_MINUTE)
  parser.add_argument("--maximum-writing-requests-per-address-per-minute", type=int, default=DEFAULT_MAXIMUM_WRITING_REQUESTS_PER_ADDRESS_PER_MINUTE)
  parser.add_argument("--maximum-requests-in-flight", type=int, default=DEFAULT_MAXIMUM_REQUESTS_IN_FLIGHT)
  return parser


def main(command_line_arguments: Optional[Sequence[str]] = None) -> int:
  arguments = make_the_command_line_parser().parse_args(command_line_arguments)
  audience_text = arguments.audience or urllib.parse.urlsplit(arguments.public_base_url).hostname or ""
  if not audience_text:
    print("the public base URL has no host name and no --audience was given", file=sys.stderr)
    return 2
  service = ReferenceServiceThatIsReadyToServe(
    data_directory=Path(arguments.data_directory).expanduser(), public_base_url=arguments.public_base_url, audience_text=audience_text,
    number_of_demonstration_agents=arguments.number_of_demonstration_agents, maximum_live_entries_in_all_agent_lists=arguments.maximum_live_entries_in_all_agent_lists,
    maintenance_interval_in_seconds=arguments.maintenance_interval_seconds, maximum_reading_requests_per_address_per_minute=arguments.maximum_reading_requests_per_address_per_minute,
    maximum_writing_requests_per_address_per_minute=arguments.maximum_writing_requests_per_address_per_minute, maximum_requests_in_flight=arguments.maximum_requests_in_flight,
    host_text=arguments.host, port=arguments.port)

  def stop_on_signal(_signal_number: int, _frame: Any) -> None:
    threading.Thread(target=service.ask_to_stop, daemon=True).start()  # shutdown() must not be called from the thread that serves

  signal.signal(signal.SIGTERM, stop_on_signal)
  signal.signal(signal.SIGINT, stop_on_signal)
  print(f"LISTENING {service.listening_base_url} (public {arguments.public_base_url}); demonstration agents enrolled at this start: {service.number_of_demonstration_agents_enrolled_at_this_start}", flush=True)
  service.serve_until_stopped()
  print("STOPPED", flush=True)
  return 0


if __name__ == "__main__":
  sys.exit(main())
