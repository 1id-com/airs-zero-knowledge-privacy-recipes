"""The ONE WSGI application of the reference service (decision F48): both publishers, the sandbox's issuer registration and the description of the service behind one origin.

  everything of the List Publisher     GET /airs-zkpr/v1/lists | signed-roots | published-list | log     POST /airs-zkpr/v1/enrollments
  everything of the Mark Publisher     GET /airs-zkpr/v1/marks-lists | signed-marks-roots | published-marks-list | marks-log     POST /airs-zkpr/v1/marks | mark-withdrawals
  GET  /airs-zkpr/v1/service-info      -> what this service is, its public keys, its lists, its limits and the (public) key of its sandbox Registrar
  GET  /airs-zkpr/v1/health            -> {"status": "ok", "unix_time": N}   (never counted against a client's limits)
  POST /airs-zkpr/sandbox/v1/issuer-keys   body {"issuer": "<canonical origin>", "public_key": {"kty": "EC", "crv": "P-256", "x": "...", "y": "..."}}
                                       -> 201 {"issuer": ..., "registered": true} | 200 {"issuer": ..., "registered": false} (the same key was there) | 400 | 409

What this module adds to the two applications, and nothing else: the limits (a bound on requests in flight, a count of requests per client address for reads and for writes, a ceiling on the
entries of the agent lists, so that a stranger cannot make the signing of a root take longer than a request may), the route for the issuer keys, the service description, and ONE place
where an unexpected error is reported. It never logs a body, a token or a header: the two applications and the nginx in front of them are the only things that see those.
"""
from __future__ import annotations

import json
import time
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Tuple

from airs_zero_knowledge_privacy_recipes.publisher.mark_publisher_wsgi_application import MARKS_PATHS
from airs_zero_knowledge_privacy_recipes.reference_service.request_limits_for_a_public_sandbox import (BoundOnRequestsBeingHandledAtTheSameMoment,
                                                                                                      SlidingWindowCounterOfRequestsPerClientAddress,
                                                                                                      find_the_client_address_of_a_request)
from airs_zero_knowledge_privacy_recipes.reference_service.sandbox_issuer_key_directory_in_sqlite import SandboxIssuerKeyDirectoryInSqlite, SandboxIssuerRegistrationRefused

API_PATH_PREFIX = "/airs-zkpr/v1"
SANDBOX_API_PATH_PREFIX = "/airs-zkpr/sandbox/v1"
PATH_OF_THE_SERVICE_DESCRIPTION = API_PATH_PREFIX + "/service-info"
PATH_OF_THE_HEALTH_REPORT = API_PATH_PREFIX + "/health"
PATH_OF_THE_ENROLLMENT_OF_THE_LIST_PUBLISHER = API_PATH_PREFIX + "/enrollments"
PATH_OF_THE_ISSUER_KEY_REGISTRATION = SANDBOX_API_PATH_PREFIX + "/issuer-keys"
MAXIMUM_OCTETS_OF_AN_ISSUER_KEY_REGISTRATION_BODY = 2048
MAXIMUM_OCTETS_OF_A_REFUSED_REQUEST_BODY_THAT_THE_SERVICE_READS_AND_DISCARDS = 1024 * 1024  # an unread body makes the server's close reset the connection, and the client then loses the refusal
HTTP_STATUS_LINE_BY_CODE = {200: "200 OK", 201: "201 Created", 400: "400 Bad Request", 404: "404 Not Found", 405: "405 Method Not Allowed", 409: "409 Conflict", 411: "411 Length Required",
                            413: "413 Payload Too Large", 415: "415 Unsupported Media Type", 429: "429 Too Many Requests", 500: "500 Internal Server Error", 503: "503 Service Unavailable"}
HTTP_STATUS_CODE_BY_ISSUER_REGISTRATION_REFUSAL_REASON = {"issuer_origin_malformed": 400, "public_key_malformed": 400, "issuer_already_registered_with_another_key": 409,
                                                          "sandbox_issuer_capacity_reached": 409}


class _DuplicateMemberNameInJson(ValueError):
  pass


def _reject_duplicate_member_names_in_a_json_object(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
  names = [name for name, _value in pairs]
  if len(names) != len(set(names)):
    raise _DuplicateMemberNameInJson("an object has the same member name twice")
  return dict(pairs)


class ReferenceServiceWsgiApplication:
  def __init__(self, *, list_publisher_application: Callable[..., Iterable[bytes]], mark_publisher_application: Callable[..., Iterable[bytes]],
               sandbox_issuer_key_directory: SandboxIssuerKeyDirectoryInSqlite, describe_this_service: Callable[[], Mapping[str, Any]],
               number_of_live_entries_in_all_agent_lists: Callable[[], int], maximum_live_entries_in_all_agent_lists: int,
               counter_of_reading_requests: SlidingWindowCounterOfRequestsPerClientAddress, counter_of_writing_requests: SlidingWindowCounterOfRequestsPerClientAddress,
               bound_on_requests_in_flight: BoundOnRequestsBeingHandledAtTheSameMoment, unexpected_error_reporter: Optional[Callable[[BaseException], None]] = None,
               clock_returning_unix_seconds: Callable[[], float] = time.time):
    self._list_publisher_application = list_publisher_application
    self._mark_publisher_application = mark_publisher_application
    self._sandbox_issuer_key_directory = sandbox_issuer_key_directory
    self._describe_this_service = describe_this_service
    self._number_of_live_entries_in_all_agent_lists = number_of_live_entries_in_all_agent_lists
    self._maximum_live_entries_in_all_agent_lists = maximum_live_entries_in_all_agent_lists
    self._counter_of_reading_requests = counter_of_reading_requests
    self._counter_of_writing_requests = counter_of_writing_requests
    self._bound_on_requests_in_flight = bound_on_requests_in_flight
    self._unexpected_error_reporter = unexpected_error_reporter
    self._clock = clock_returning_unix_seconds

  # ------------------------------------------------------------------ plumbing

  @staticmethod
  def _answer(start_response, status_code: int, body_octets: bytes, content_type: str, extra_headers: Iterable[Tuple[str, str]] = ()) -> List[bytes]:
    headers = [("Content-Type", content_type), ("Content-Length", str(len(body_octets))), ("X-Content-Type-Options", "nosniff")] + list(extra_headers)
    start_response(HTTP_STATUS_LINE_BY_CODE[status_code], headers)
    return [body_octets]

  def _json_answer(self, start_response, status_code: int, document: Mapping[str, Any], is_public_read: bool) -> List[bytes]:
    extra_headers = [("Access-Control-Allow-Origin", "*"), ("Cache-Control", "public, max-age=30")] if is_public_read else [("Cache-Control", "no-store")]
    return self._answer(start_response, status_code, json.dumps(document, separators=(",", ":")).encode("utf-8"), "application/json", extra_headers)

  def _error_answer(self, start_response, status_code: int, reason_code: str, message: str, extra_headers: Iterable[Tuple[str, str]] = ()) -> List[bytes]:
    return self._answer(start_response, status_code, json.dumps({"error": reason_code, "message": message}, separators=(",", ":")).encode("utf-8"), "application/json",
                        [("Cache-Control", "no-store")] + list(extra_headers))

  @staticmethod
  def _read_the_declared_body_up_to(environ: Mapping[str, Any], maximum_octets_to_read: int) -> Tuple[Optional[int], bytes]:
    """(declared length, octets read): the length is None when absent and -1 when malformed. At most `maximum_octets_to_read` octets are read."""
    declared_text = environ.get("CONTENT_LENGTH", "")
    if declared_text == "":
      return None, b""
    if not (declared_text.isascii() and declared_text.isdigit() and len(declared_text) <= 15):
      return -1, b""
    declared_length = int(declared_text)
    return declared_length, environ["wsgi.input"].read(min(declared_length, maximum_octets_to_read))

  def _report_the_unexpected_error(self, unexpected_problem: BaseException) -> None:
    if self._unexpected_error_reporter is not None:
      try:
        self._unexpected_error_reporter(unexpected_problem)
      except Exception:  # noqa: BLE001 -- a broken reporter must not turn an answer into a crash
        pass

  # ------------------------------------------------------------------ the application

  def __call__(self, environ: Mapping[str, Any], start_response) -> Iterable[bytes]:
    if not self._bound_on_requests_in_flight.try_to_enter():
      return self._error_answer(start_response, 503, "service_busy", "the service is handling as many requests as it takes; try again in a moment", [("Retry-After", "2")])
    try:
      return self._handle_one_request_that_is_within_the_bound(environ, start_response)
    except Exception as unexpected_problem:  # noqa: BLE001 -- a client must get JSON and never a trace; the operator gets the exception through the reporter
      self._report_the_unexpected_error(unexpected_problem)
      return self._error_answer(start_response, 500, "internal_error", "the service could not handle the request")
    finally:
      self._bound_on_requests_in_flight.leave()

  def _handle_one_request_that_is_within_the_bound(self, environ: Mapping[str, Any], start_response) -> Iterable[bytes]:
    method = environ.get("REQUEST_METHOD", "")
    path = environ.get("PATH_INFO", "")
    if path != PATH_OF_THE_HEALTH_REPORT:
      counter = self._counter_of_writing_requests if method == "POST" else self._counter_of_reading_requests
      if not counter.this_request_is_allowed_and_is_counted(find_the_client_address_of_a_request(environ)):
        self._read_the_declared_body_up_to(environ, MAXIMUM_OCTETS_OF_A_REFUSED_REQUEST_BODY_THAT_THE_SERVICE_READS_AND_DISCARDS)
        return self._error_answer(start_response, 429, "too_many_requests", "this address has made as many requests as the sandbox allows in this period; wait a minute", [("Retry-After", "60")])
    if method == "OPTIONS" and path in (PATH_OF_THE_SERVICE_DESCRIPTION, PATH_OF_THE_HEALTH_REPORT):
      return self._list_publisher_application(environ, start_response)  # it answers the preflight of every GET path below the API prefix
    if path == PATH_OF_THE_SERVICE_DESCRIPTION:
      return self._answer_a_get_only_path(method, start_response, lambda: self._json_answer(start_response, 200, self._describe_this_service(), True))
    if path == PATH_OF_THE_HEALTH_REPORT:
      return self._answer_a_get_only_path(method, start_response, lambda: self._json_answer(start_response, 200, {"status": "ok", "unix_time": int(self._clock())}, False))
    if path == PATH_OF_THE_ISSUER_KEY_REGISTRATION:
      return self._register_the_public_key_of_an_issuer(environ, start_response, method)
    if method == "POST" and path == PATH_OF_THE_ENROLLMENT_OF_THE_LIST_PUBLISHER:
      if self._number_of_live_entries_in_all_agent_lists() >= self._maximum_live_entries_in_all_agent_lists:
        self._read_the_declared_body_up_to(environ, MAXIMUM_OCTETS_OF_A_REFUSED_REQUEST_BODY_THAT_THE_SERVICE_READS_AND_DISCARDS)
        return self._error_answer(start_response, 409, "sandbox_is_full", "the agent lists of the sandbox hold as many entries as the sandbox takes")
      return self._list_publisher_application(environ, start_response)
    if path in MARKS_PATHS:
      return self._mark_publisher_application(environ, start_response)
    if path.startswith(API_PATH_PREFIX + "/"):
      return self._list_publisher_application(environ, start_response)  # its own answers for the paths it knows, and its own 404 for the others
    self._read_the_declared_body_up_to(environ, MAXIMUM_OCTETS_OF_A_REFUSED_REQUEST_BODY_THAT_THE_SERVICE_READS_AND_DISCARDS)
    return self._error_answer(start_response, 404, "path_unknown", "no such path")

  def _answer_a_get_only_path(self, method: str, start_response, answer_the_get: Callable[[], List[bytes]]) -> List[bytes]:
    if method != "GET":
      return self._error_answer(start_response, 405, "method_not_allowed", "use GET", [("Allow", "GET")])
    return answer_the_get()

  def _register_the_public_key_of_an_issuer(self, environ: Mapping[str, Any], start_response, method: str) -> List[bytes]:
    declared_length, body_octets = self._read_the_declared_body_up_to(environ, MAXIMUM_OCTETS_OF_A_REFUSED_REQUEST_BODY_THAT_THE_SERVICE_READS_AND_DISCARDS)
    if method != "POST":
      return self._error_answer(start_response, 405, "method_not_allowed", "use POST", [("Allow", "POST")])
    if declared_length is None:
      return self._error_answer(start_response, 411, "length_required", "send a Content-Length")
    if declared_length < 0 or declared_length > MAXIMUM_OCTETS_OF_AN_ISSUER_KEY_REGISTRATION_BODY:
      return self._error_answer(start_response, 413, "body_too_large", f"the body may hold at most {MAXIMUM_OCTETS_OF_AN_ISSUER_KEY_REGISTRATION_BODY} octets")
    if str(environ.get("CONTENT_TYPE", "")).split(";", 1)[0].strip().lower() != "application/json":
      return self._error_answer(start_response, 415, "content_type_not_accepted", "send Content-Type: application/json")
    try:
      document = json.loads(body_octets.decode("utf-8"), object_pairs_hook=_reject_duplicate_member_names_in_a_json_object)
    except (UnicodeDecodeError, ValueError):  # the duplicate-member error is a ValueError too
      return self._error_answer(start_response, 400, "body_malformed", "the body is not one JSON object with distinct member names")
    if not isinstance(document, dict) or set(document.keys()) != {"issuer", "public_key"}:
      return self._error_answer(start_response, 400, "body_malformed", 'the body must be an object with exactly the members "issuer" and "public_key"')
    try:
      issuer_is_new = self._sandbox_issuer_key_directory.register_the_public_key_of_a_sandbox_issuer(document["issuer"], document["public_key"])
    except SandboxIssuerRegistrationRefused as refusal:
      return self._error_answer(start_response, HTTP_STATUS_CODE_BY_ISSUER_REGISTRATION_REFUSAL_REASON[refusal.reason_code], refusal.reason_code, refusal.message)
    return self._json_answer(start_response, 201 if issuer_is_new else 200, {"issuer": document["issuer"], "registered": issuer_is_new}, False)
