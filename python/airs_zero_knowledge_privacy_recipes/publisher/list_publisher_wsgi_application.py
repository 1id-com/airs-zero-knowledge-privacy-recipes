"""The HTTP face of the reference List Publisher: one WSGI application (any WSGI server runs it; the tests use the standard library's wsgiref on a real socket).

Interface (version 1; every list is named in the QUERY STRING, never in the path, because list names may contain "/", ":" and "@", which servers decode inconsistently in paths):

  GET  /airs-zkpr/v1/lists                                  -> {"publisher_public_key": "<64 hex>", "lists": [ {list_name, list_version, live_entry_count, ...}, ... ]}
  GET  /airs-zkpr/v1/signed-roots?list=NAME[&issued_after=UNIX_SECONDS]
                                                            -> {"list": NAME, "signed_root_records": [ ... oldest first ... ]}   (only the current record without issued_after)
  GET  /airs-zkpr/v1/published-list?list=NAME[&version=N]   -> the published list file (commitments only) of that version (the current one by default)
  GET  /airs-zkpr/v1/log?list=NAME[&after=SEQUENCE]         -> {"list": NAME, "entries": [ {sequence_number, previous_entry_hash, entry_hash, signed_root_record}, ... ]}
  POST /airs-zkpr/v1/enrollments                            -> 201 {"list": NAME, "position": N, "list_version": V, "signed_root_record": {...}}
        body {"list": NAME, "commitment": "0x..."}; authenticated by `Authorization: Bearer <AIRS access token>` and an RFC 9421 signature that covers the target URI, the
        Authorization field, the Content-Digest of the body and the Content-Type (see enrollment_request_authentication.py).

Errors are JSON {"error": "<reason code>", "message": "..."}: 400 malformed, 401 not authenticated, 403 does not qualify, 404 unknown list or path, 405 wrong method, 409 already enrolled,
413 body too large. The GET answers are public and carry `Access-Control-Allow-Origin: *`. No answer ever contains an identifier, a token or a signature nonce.

`public_base_url` is the absolute URL under which this application is reachable from outside (for example "https://rep-u-tation.com"); the target URI that the signature covers is
built from it and the request path, never from the Host header (a proxy may rewrite that), so it must be configured exactly as the agent addresses the service.
"""
from __future__ import annotations

import json
import time
import urllib.parse
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Tuple

from airs_zero_knowledge_privacy_recipes.publisher.agent_credential_validation import AgentCredentialRejected, IssuerAuthorityLookup
from airs_zero_knowledge_privacy_recipes.publisher.enrollment_request_authentication import (MAXIMUM_ENROLLMENT_REQUEST_BODY_OCTETS, EnrollmentRequestRejected,
                                                                                             authenticate_enrollment_request_or_raise)
from airs_zero_knowledge_privacy_recipes.publisher.list_publisher_core import EnrollmentRefused, ListPublisher

API_PATH_PREFIX = "/airs-zkpr/v1"
HTTP_STATUS_LINE_BY_CODE = {200: "200 OK", 201: "201 Created", 400: "400 Bad Request", 401: "401 Unauthorized", 403: "403 Forbidden", 404: "404 Not Found", 405: "405 Method Not Allowed",
                            409: "409 Conflict", 411: "411 Length Required", 413: "413 Payload Too Large", 415: "415 Unsupported Media Type", 500: "500 Internal Server Error"}
HTTP_STATUS_CODE_BY_ENROLLMENT_REFUSAL_REASON = {"list_unknown": 404, "commitment_malformed": 400, "agent_does_not_qualify": 403, "identifier_already_has_an_entry": 409,
                                                 "commitment_already_on_the_list": 409, "list_is_full": 409, "identifier_cannot_be_sealed": 403,
                                                 # a hardware key list (Level B) and a confirmation key that cannot be bound to an entry: the credential is not suitable for this list
                                                 "hardware_key_malformed": 403, "hardware_key_wrong_type": 403, "hardware_key_not_a_valid_p256_point": 403,
                                                 "hardware_key_not_a_valid_rsa_2048_key": 403}
MAXIMUM_SIGNED_ROOT_RECORDS_PER_ANSWER = 1000
MAXIMUM_OCTETS_OF_A_REFUSED_REQUEST_BODY_THAT_THE_SERVER_READS_AND_DISCARDS = 1024 * 1024  # an unread body makes the server's close reset the connection, and the client then loses the refusal


class _RequestNotUnderstood(Exception):
  def __init__(self, status_code: int, reason_code: str, message: str):
    super().__init__(message)
    self.status_code = status_code
    self.reason_code = reason_code
    self.message = message


class ListPublisherWsgiApplication:
  def __init__(self, list_publisher: ListPublisher, *, public_base_url: str, expected_audience: str, issuer_authority_lookup: IssuerAuthorityLookup,
               clock_returning_unix_seconds: Callable[[], float] = time.time, unexpected_error_reporter: Optional[Callable[[BaseException], None]] = None):
    if not (isinstance(public_base_url, str) and public_base_url.startswith(("https://", "http://")) and not public_base_url.endswith("/")):
      raise ValueError("public_base_url must be an absolute http(s) URL without a trailing slash")
    self._list_publisher = list_publisher
    self._public_base_url = public_base_url
    self._expected_audience = expected_audience
    self._issuer_authority_lookup = issuer_authority_lookup
    self._clock = clock_returning_unix_seconds
    self._unexpected_error_reporter = unexpected_error_reporter  # the deployment decides where an unexpected error is written (this library never logs)

  # ------------------------------------------------------------------ plumbing

  @staticmethod
  def _answer(start_response, status_code: int, body_octets: bytes, content_type: str, extra_headers: Iterable[Tuple[str, str]] = ()) -> List[bytes]:
    headers = [("Content-Type", content_type), ("Content-Length", str(len(body_octets))), ("X-Content-Type-Options", "nosniff")] + list(extra_headers)
    start_response(HTTP_STATUS_LINE_BY_CODE[status_code], headers)
    return [body_octets]

  def _json_answer(self, start_response, status_code: int, document: Mapping[str, Any], is_public_read: bool) -> List[bytes]:
    extra = [("Access-Control-Allow-Origin", "*"), ("Cache-Control", "public, max-age=30")] if is_public_read else [("Cache-Control", "no-store")]
    return self._answer(start_response, status_code, json.dumps(document, separators=(",", ":")).encode("utf-8"), "application/json", extra)

  def _error_answer(self, start_response, status_code: int, reason_code: str, message: str, extra_headers: Iterable[Tuple[str, str]] = ()) -> List[bytes]:
    return self._answer(start_response, status_code, json.dumps({"error": reason_code, "message": message}, separators=(",", ":")).encode("utf-8"), "application/json",
                        [("Cache-Control", "no-store")] + list(extra_headers))

  @staticmethod
  def _parse_query_or_raise(query_string: str, allowed_names: Tuple[str, ...], required_names: Tuple[str, ...]) -> Dict[str, str]:
    try:
      parsed = urllib.parse.parse_qs(query_string, keep_blank_values=True, strict_parsing=bool(query_string), max_num_fields=len(allowed_names) + 1, errors="strict") if query_string else {}
    except ValueError:
      raise _RequestNotUnderstood(400, "query_malformed", "the query string is malformed") from None
    values: Dict[str, str] = {}
    for name, value_list in parsed.items():
      if name not in allowed_names or len(value_list) != 1:
        raise _RequestNotUnderstood(400, "query_malformed", "unknown or repeated query parameter")
      values[name] = value_list[0]
    for name in required_names:
      if name not in values or values[name] == "":
        raise _RequestNotUnderstood(400, "query_malformed", f"the query parameter {name} is required")
    return values

  @staticmethod
  def _parse_non_negative_integer_or_raise(text: str, parameter_name: str) -> int:
    if not (text.isascii() and text.isdigit() and len(text) <= 15 and (text == "0" or not text.startswith("0"))):
      raise _RequestNotUnderstood(400, "query_malformed", f"the query parameter {parameter_name} must be a plain non-negative integer")
    return int(text)

  # ------------------------------------------------------------------ the application

  def __call__(self, environ: Mapping[str, Any], start_response) -> List[bytes]:
    try:
      return self._dispatch(environ, start_response)
    except _RequestNotUnderstood as problem:
      return self._error_answer(start_response, problem.status_code, problem.reason_code, problem.message)
    except Exception as unexpected_problem:  # noqa: BLE001 -- a client must get JSON and never a trace; the operator gets the exception through the reporter
      if self._unexpected_error_reporter is not None:
        try:
          self._unexpected_error_reporter(unexpected_problem)
        except Exception:  # noqa: BLE001 -- a broken reporter must not turn an answer into a crash
          pass
      return self._error_answer(start_response, 500, "internal_error", "the publisher could not handle the request")

  @staticmethod
  def _read_the_declared_body_up_to_the_drain_limit(environ: Mapping[str, Any]) -> Tuple[Optional[int], bytes]:
    """Returns (declared length or None when absent or -1 when malformed, the octets read). The body is read BEFORE any decision, so that a refusal is delivered on a connection
    whose request has been consumed (closing a connection with unread request octets resets it and the client may never see the refusal). At most the drain limit is read."""
    declared_text = environ.get("CONTENT_LENGTH", "")
    if declared_text == "":
      return None, b""
    if not (declared_text.isascii() and declared_text.isdigit() and len(declared_text) <= 15):
      return -1, b""
    declared_length = int(declared_text)
    return declared_length, environ["wsgi.input"].read(min(declared_length, MAXIMUM_OCTETS_OF_A_REFUSED_REQUEST_BODY_THAT_THE_SERVER_READS_AND_DISCARDS))

  def _dispatch(self, environ: Mapping[str, Any], start_response) -> List[bytes]:
    method = environ.get("REQUEST_METHOD", "")
    path = environ.get("PATH_INFO", "")
    query_string = environ.get("QUERY_STRING", "")
    declared_content_length, body_octets = self._read_the_declared_body_up_to_the_drain_limit(environ)
    if method == "OPTIONS" and path.startswith(API_PATH_PREFIX + "/") and path != API_PATH_PREFIX + "/enrollments":
      return self._answer(start_response, 200, b"", "text/plain", [("Access-Control-Allow-Origin", "*"), ("Access-Control-Allow-Methods", "GET, OPTIONS"),
                                                                    ("Access-Control-Max-Age", "600")])
    routes_by_path = {API_PATH_PREFIX + "/lists": ("GET", self._handle_lists), API_PATH_PREFIX + "/signed-roots": ("GET", self._handle_signed_roots),
                      API_PATH_PREFIX + "/published-list": ("GET", self._handle_published_list), API_PATH_PREFIX + "/log": ("GET", self._handle_log),
                      API_PATH_PREFIX + "/enrollments": ("POST", self._handle_enrollment)}
    if path not in routes_by_path:
      return self._error_answer(start_response, 404, "path_unknown", "no such path")
    required_method, handler = routes_by_path[path]
    if method != required_method:
      return self._error_answer(start_response, 405, "method_not_allowed", f"use {required_method}", [("Allow", required_method)])
    return handler(environ, start_response, query_string, declared_content_length, body_octets)

  def _handle_lists(self, environ, start_response, query_string: str, declared_content_length: Optional[int], body_octets: bytes) -> List[bytes]:
    self._parse_query_or_raise(query_string, (), ())
    return self._json_answer(start_response, 200, {"publisher_public_key": self._list_publisher.publisher_public_key_hexadecimal, "lists": [
      self._list_summary_as_public_json_object(summary) for summary in self._list_publisher.list_summaries()]}, True)

  @staticmethod
  def _list_summary_as_public_json_object(summary) -> Dict[str, Any]:
    public_object: Dict[str, Any] = {
      "list_name": summary.list_name, "list_version": summary.list_version, "live_entry_count": summary.live_entry_count, "qualifying_trust_tiers": list(summary.qualifying_trust_tiers),
      "tree_depth": summary.tree_depth, "description": summary.description_text, "current_signed_root_issued_at": summary.current_signed_root_issued_at}
    if summary.ticket_limit_per_period is not None:
      public_object["ticket_limit_per_period"] = summary.ticket_limit_per_period  # only a rate list (recipe R4) has one: an ordinary list's answer is unchanged
    if summary.sealed_identifiers:
      public_object["sealed_identifiers"] = True  # only a sealed list (recipe R5) says so: the answer for any other list is unchanged
    if summary.hardware_key_type_name:
      public_object["hardware_key_type"] = summary.hardware_key_type_name  # only a hardware key list (Level B) says so: the answer for any other list is unchanged
    return public_object

  def _handle_signed_roots(self, environ, start_response, query_string: str, declared_content_length: Optional[int], body_octets: bytes) -> List[bytes]:
    query = self._parse_query_or_raise(query_string, ("list", "issued_after"), ("list",))
    if "issued_after" in query:
      records = self._list_publisher.get_signed_root_records_issued_at_or_after(query["list"], self._parse_non_negative_integer_or_raise(query["issued_after"], "issued_after"),
                                                                                MAXIMUM_SIGNED_ROOT_RECORDS_PER_ANSWER)
    else:
      current = self._list_publisher.get_current_signed_root_record(query["list"])
      records = None if current is None else [current]
    if records is None:
      return self._error_answer(start_response, 404, "list_unknown", "the publisher has no list of that name")
    return self._json_answer(start_response, 200, {"list": query["list"], "signed_root_records": records}, True)

  def _handle_published_list(self, environ, start_response, query_string: str, declared_content_length: Optional[int], body_octets: bytes) -> List[bytes]:
    query = self._parse_query_or_raise(query_string, ("list", "version"), ("list",))
    version = self._parse_non_negative_integer_or_raise(query["version"], "version") if "version" in query else None
    text = self._list_publisher.get_published_list_text(query["list"], version)
    if text is None:
      return self._error_answer(start_response, 404, "list_or_version_unknown", "the publisher has no such list or version")
    return self._answer(start_response, 200, text.encode("utf-8"), "application/json", [("Access-Control-Allow-Origin", "*"), ("Cache-Control", "public, max-age=30")])

  def _handle_log(self, environ, start_response, query_string: str, declared_content_length: Optional[int], body_octets: bytes) -> List[bytes]:
    query = self._parse_query_or_raise(query_string, ("list", "after"), ("list",))
    entries = self._list_publisher.get_public_log_entries(query["list"], self._parse_non_negative_integer_or_raise(query["after"], "after") if "after" in query else 0,
                                                          MAXIMUM_SIGNED_ROOT_RECORDS_PER_ANSWER)
    if entries is None:
      return self._error_answer(start_response, 404, "list_unknown", "the publisher has no list of that name")
    return self._json_answer(start_response, 200, {"list": query["list"], "entries": entries}, True)

  def _handle_enrollment(self, environ, start_response, query_string: str, declared_content_length: Optional[int], body_octets: bytes) -> List[bytes]:
    if query_string:
      raise _RequestNotUnderstood(400, "query_malformed", "this path takes no query parameters")
    content_type = environ.get("CONTENT_TYPE", "")
    if content_type.split(";")[0].strip().lower() != "application/json":
      raise _RequestNotUnderstood(415, "content_type_not_json", "the body must be application/json")
    if declared_content_length is None:
      raise _RequestNotUnderstood(411, "content_length_required", "the request needs a Content-Length")
    if declared_content_length == -1:
      raise _RequestNotUnderstood(400, "content_length_malformed", "Content-Length must be a plain non-negative integer")
    if declared_content_length > MAXIMUM_ENROLLMENT_REQUEST_BODY_OCTETS:
      raise _RequestNotUnderstood(413, "body_too_large", f"the body may be at most {MAXIMUM_ENROLLMENT_REQUEST_BODY_OCTETS} octets")
    headers = {key[5:].replace("_", "-").lower(): value for key, value in environ.items() if key.startswith("HTTP_")}
    headers["content-type"] = content_type
    absolute_target_uri = self._public_base_url + environ.get("PATH_INFO", "")
    try:
      authenticated = authenticate_enrollment_request_or_raise(
        method="POST", absolute_target_uri=absolute_target_uri, headers=headers, body_octets=body_octets, expected_audience=self._expected_audience,
        issuer_authority_lookup=self._issuer_authority_lookup, record_signature_nonce_and_report_if_already_seen=self._list_publisher.record_request_signature_nonce_and_report_if_already_seen,
        now_unix_seconds=int(self._clock()))
    except AgentCredentialRejected as problem:
      return self._error_answer(start_response, 401, problem.reason_code, problem.message, [("WWW-Authenticate", 'Bearer error="invalid_token"')])
    except EnrollmentRequestRejected as problem:
      status_code = 400 if problem.reason_code == "request_body_not_acceptable" else 401
      return self._error_answer(start_response, status_code, problem.reason_code, problem.message, [] if status_code == 400 else [("WWW-Authenticate", "Bearer")])
    try:
      outcome = self._list_publisher.enroll_commitment_for_authenticated_agent(authenticated.list_name, authenticated.commitment_wire_text, authenticated.credential)
    except EnrollmentRefused as refusal:
      return self._error_answer(start_response, HTTP_STATUS_CODE_BY_ENROLLMENT_REFUSAL_REASON[refusal.reason_code], refusal.reason_code, refusal.message)
    return self._json_answer(start_response, 201, {"list": authenticated.list_name, "position": outcome.position, "list_version": outcome.list_version,
                                                   "signed_root_record": outcome.signed_root_record}, False)
