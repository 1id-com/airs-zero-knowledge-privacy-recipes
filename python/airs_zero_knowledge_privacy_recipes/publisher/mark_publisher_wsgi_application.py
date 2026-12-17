"""The HTTP face of the reference Mark Publisher: one WSGI application (any WSGI server runs it; the tests use the standard library's wsgiref on a real socket).

Interface (version 1, the same prefix and style as the List Publisher; every marks list is named in the QUERY STRING, never in the path, because list names may contain "/", ":" and "@"):

  GET  /airs-zkpr/v1/marks-lists                      -> {"publisher_public_key": "<64 hex>", "marks_lists": [ {list_name, list_version, mark_count, list_kind, marks_tree_depth, ...}, ... ]}
  GET  /airs-zkpr/v1/signed-marks-roots?list=NAME[&issued_after=UNIX_SECONDS]
                                                      -> {"list": NAME, "signed_marks_root_records": [ ... oldest first ... ]}   (only the current record without issued_after)
  GET  /airs-zkpr/v1/published-marks-list?list=NAME[&version=N]
                                                      -> the published marks list file (the marks as received, nothing else) of that version (the current one by default)
  GET  /airs-zkpr/v1/marks-log?list=NAME[&after=SEQUENCE]
                                                      -> {"list": NAME, "entries": [ {sequence_number, previous_entry_hash, entry_hash, signed_marks_root_record}, ... ]}
  POST /airs-zkpr/v1/marks                            -> 201 (a new mark) or 200 (the same mark again): {"list": NAME, "mark_digest": "<64 hex>", "position": N, "list_version": V,
        body {"list": NAME, "mark": {...the eight members of a mark...}}                   "signed_marks_root_record": {...}}
  POST /airs-zkpr/v1/mark-withdrawals                 -> 200 {"list": NAME, "withdrawal_changed_the_list": true|false, "list_version": V, "signed_marks_root_record": {...}}
        body {"list": NAME, "withdrawal": {mark_digest, issuer, withdrawn_at, signature}}

A POST needs no token: the request is authenticated by the issuer's signature INSIDE the mark or the withdrawal, which the publisher checks against the keys of its issuer key directory.
Errors are JSON {"error": "<reason code>", "message": "..."}: 400 malformed or not acceptable, 401 the signature does not verify, 403 the issuer is not accepted, 404 unknown list, mark or
path, 405 wrong method, 409 conflicts with what the list holds, 411/413/415 about the body. The GET answers are public and carry `Access-Control-Allow-Origin: *`. No answer mentions
an agent: the publisher knows none.
"""
from __future__ import annotations

import json
import time
import urllib.parse
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Tuple

from airs_zero_knowledge_privacy_recipes.publisher.mark_publisher_core import MarkPublisher, MarkRefused, WithdrawalRefused

API_PATH_PREFIX = "/airs-zkpr/v1"
MARKS_PATHS = (API_PATH_PREFIX + "/marks-lists", API_PATH_PREFIX + "/signed-marks-roots", API_PATH_PREFIX + "/published-marks-list", API_PATH_PREFIX + "/marks-log",
               API_PATH_PREFIX + "/marks", API_PATH_PREFIX + "/mark-withdrawals")
MAXIMUM_REQUEST_BODY_OCTETS = 8192
MAXIMUM_SIGNED_MARKS_ROOT_RECORDS_PER_ANSWER = 1000
MAXIMUM_OCTETS_OF_A_REFUSED_REQUEST_BODY_THAT_THE_SERVER_READS_AND_DISCARDS = 1024 * 1024
HTTP_STATUS_LINE_BY_CODE = {200: "200 OK", 201: "201 Created", 400: "400 Bad Request", 401: "401 Unauthorized", 403: "403 Forbidden", 404: "404 Not Found", 405: "405 Method Not Allowed",
                            409: "409 Conflict", 411: "411 Length Required", 413: "413 Payload Too Large", 415: "415 Unsupported Media Type", 500: "500 Internal Server Error"}
HTTP_STATUS_CODE_BY_MARK_REFUSAL_REASON = {
  "list_unknown": 404, "mark_malformed": 400, "reason_not_for_this_list": 400, "scope_is_not_the_issuers_own": 403, "weight_not_allowed": 400, "mark_already_expired": 400,
  "expiry_too_far_in_the_future": 400, "issuer_unknown": 403, "signature_invalid": 401, "mark_was_withdrawn": 409, "mark_ticket_already_has_an_active_mark": 409,
  "issuer_quota_reached": 403, "marks_list_is_full": 409}
HTTP_STATUS_CODE_BY_WITHDRAWAL_REFUSAL_REASON = {"list_unknown": 404, "withdrawal_malformed": 400, "withdrawal_time_invalid": 400, "mark_unknown": 404, "issuer_unknown": 403,
                                                 "signature_invalid": 401}


class _RequestNotUnderstood(Exception):
  def __init__(self, status_code: int, reason_code: str, message: str):
    super().__init__(message)
    self.status_code = status_code
    self.reason_code = reason_code
    self.message = message


class MarkPublisherWsgiApplication:
  def __init__(self, mark_publisher: MarkPublisher, *, clock_returning_unix_seconds: Callable[[], float] = time.time,
               unexpected_error_reporter: Optional[Callable[[BaseException], None]] = None):
    self._mark_publisher = mark_publisher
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

  @staticmethod
  def _read_the_declared_body_up_to_the_drain_limit(environ: Mapping[str, Any]) -> Tuple[Optional[int], bytes]:
    """Returns (declared length, or None when absent, or -1 when malformed; the octets read). The body is read BEFORE any decision so that a refusal reaches a client whose request has
    been consumed (closing a connection with unread request octets resets it). At most the drain limit is read."""
    declared_text = environ.get("CONTENT_LENGTH", "")
    if declared_text == "":
      return None, b""
    if not (declared_text.isascii() and declared_text.isdigit() and len(declared_text) <= 15):
      return -1, b""
    declared_length = int(declared_text)
    return declared_length, environ["wsgi.input"].read(min(declared_length, MAXIMUM_OCTETS_OF_A_REFUSED_REQUEST_BODY_THAT_THE_SERVER_READS_AND_DISCARDS))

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

  def _dispatch(self, environ: Mapping[str, Any], start_response) -> List[bytes]:
    method = environ.get("REQUEST_METHOD", "")
    path = environ.get("PATH_INFO", "")
    query_string = environ.get("QUERY_STRING", "")
    declared_content_length, body_octets = self._read_the_declared_body_up_to_the_drain_limit(environ)
    if method == "OPTIONS" and path in MARKS_PATHS and path not in (API_PATH_PREFIX + "/marks", API_PATH_PREFIX + "/mark-withdrawals"):
      return self._answer(start_response, 200, b"", "text/plain", [("Access-Control-Allow-Origin", "*"), ("Access-Control-Allow-Methods", "GET, OPTIONS"), ("Access-Control-Max-Age", "600")])
    routes_by_path = {API_PATH_PREFIX + "/marks-lists": ("GET", self._handle_marks_lists), API_PATH_PREFIX + "/signed-marks-roots": ("GET", self._handle_signed_marks_roots),
                      API_PATH_PREFIX + "/published-marks-list": ("GET", self._handle_published_marks_list), API_PATH_PREFIX + "/marks-log": ("GET", self._handle_marks_log),
                      API_PATH_PREFIX + "/marks": ("POST", self._handle_mark), API_PATH_PREFIX + "/mark-withdrawals": ("POST", self._handle_withdrawal)}
    if path not in routes_by_path:
      return self._error_answer(start_response, 404, "path_unknown", "no such path")
    required_method, handler = routes_by_path[path]
    if method != required_method:
      return self._error_answer(start_response, 405, "method_not_allowed", f"use {required_method}", [("Allow", required_method)])
    return handler(environ, start_response, query_string, declared_content_length, body_octets)

  def _handle_marks_lists(self, environ, start_response, query_string: str, declared_content_length: Optional[int], body_octets: bytes) -> List[bytes]:
    self._parse_query_or_raise(query_string, (), ())
    return self._json_answer(start_response, 200, {"publisher_public_key": self._mark_publisher.publisher_public_key_hexadecimal, "marks_lists": [
      {"list_name": summary.list_name, "list_version": summary.list_version, "mark_count": summary.mark_count, "list_kind": summary.list_kind,
       "marks_tree_depth": summary.marks_tree_depth, "maximum_weight_of_one_mark": summary.maximum_weight_of_one_mark, "description": summary.description_text,
       "current_signed_marks_root_issued_at": summary.current_signed_root_issued_at} for summary in self._mark_publisher.list_summaries()]}, True)

  def _handle_signed_marks_roots(self, environ, start_response, query_string: str, declared_content_length: Optional[int], body_octets: bytes) -> List[bytes]:
    query = self._parse_query_or_raise(query_string, ("list", "issued_after"), ("list",))
    if "issued_after" in query:
      records = self._mark_publisher.get_signed_marks_root_records_issued_at_or_after(
        query["list"], self._parse_non_negative_integer_or_raise(query["issued_after"], "issued_after"), MAXIMUM_SIGNED_MARKS_ROOT_RECORDS_PER_ANSWER)
    else:
      current = self._mark_publisher.get_current_signed_marks_root_record(query["list"])
      records = None if current is None else [current]
    if records is None:
      return self._error_answer(start_response, 404, "list_unknown", "the publisher has no marks list of that name")
    return self._json_answer(start_response, 200, {"list": query["list"], "signed_marks_root_records": records}, True)

  def _handle_published_marks_list(self, environ, start_response, query_string: str, declared_content_length: Optional[int], body_octets: bytes) -> List[bytes]:
    query = self._parse_query_or_raise(query_string, ("list", "version"), ("list",))
    version = self._parse_non_negative_integer_or_raise(query["version"], "version") if "version" in query else None
    text = self._mark_publisher.get_published_marks_list_text(query["list"], version)
    if text is None:
      return self._error_answer(start_response, 404, "list_or_version_unknown", "the publisher has no such marks list or version")
    return self._answer(start_response, 200, text.encode("utf-8"), "application/json", [("Access-Control-Allow-Origin", "*"), ("Cache-Control", "public, max-age=30")])

  def _handle_marks_log(self, environ, start_response, query_string: str, declared_content_length: Optional[int], body_octets: bytes) -> List[bytes]:
    query = self._parse_query_or_raise(query_string, ("list", "after"), ("list",))
    entries = self._mark_publisher.get_public_log_entries(query["list"], self._parse_non_negative_integer_or_raise(query["after"], "after") if "after" in query else 0,
                                                          MAXIMUM_SIGNED_MARKS_ROOT_RECORDS_PER_ANSWER)
    if entries is None:
      return self._error_answer(start_response, 404, "list_unknown", "the publisher has no marks list of that name")
    return self._json_answer(start_response, 200, {"list": query["list"], "entries": entries}, True)

  def _read_the_json_body_of_a_post_or_raise(self, environ, query_string: str, declared_content_length: Optional[int], body_octets: bytes, member_name: str) -> Tuple[Any, Any]:
    if query_string:
      raise _RequestNotUnderstood(400, "query_malformed", "this path takes no query parameters")
    if environ.get("CONTENT_TYPE", "").split(";")[0].strip().lower() != "application/json":
      raise _RequestNotUnderstood(415, "content_type_not_json", "the body must be application/json")
    if declared_content_length is None:
      raise _RequestNotUnderstood(411, "content_length_required", "the request needs a Content-Length")
    if declared_content_length == -1:
      raise _RequestNotUnderstood(400, "content_length_malformed", "Content-Length must be a plain non-negative integer")
    if declared_content_length > MAXIMUM_REQUEST_BODY_OCTETS:
      raise _RequestNotUnderstood(413, "body_too_large", f"the body may be at most {MAXIMUM_REQUEST_BODY_OCTETS} octets")
    try:
      document = json.loads(body_octets.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
      raise _RequestNotUnderstood(400, "body_not_json", "the body is not a JSON document in UTF-8") from None
    if not isinstance(document, dict) or set(document.keys()) != {"list", member_name} or not isinstance(document["list"], str):
      raise _RequestNotUnderstood(400, "body_malformed", f"the body must be an object with exactly the members list and {member_name}")
    return document["list"], document[member_name]

  def _handle_mark(self, environ, start_response, query_string: str, declared_content_length: Optional[int], body_octets: bytes) -> List[bytes]:
    list_name, mark_as_json_value = self._read_the_json_body_of_a_post_or_raise(environ, query_string, declared_content_length, body_octets, "mark")
    try:
      outcome = self._mark_publisher.accept_mark(list_name, mark_as_json_value)
    except MarkRefused as refusal:
      return self._error_answer(start_response, HTTP_STATUS_CODE_BY_MARK_REFUSAL_REASON[refusal.reason_code], refusal.reason_code, refusal.message)
    return self._json_answer(start_response, 201 if outcome.mark_was_new else 200,
                             {"list": list_name, "mark_digest": outcome.mark_digest_hexadecimal, "position": outcome.position, "list_version": outcome.list_version,
                              "signed_marks_root_record": outcome.signed_marks_root_record}, False)

  def _handle_withdrawal(self, environ, start_response, query_string: str, declared_content_length: Optional[int], body_octets: bytes) -> List[bytes]:
    list_name, withdrawal_as_json_value = self._read_the_json_body_of_a_post_or_raise(environ, query_string, declared_content_length, body_octets, "withdrawal")
    try:
      outcome = self._mark_publisher.withdraw_mark(list_name, withdrawal_as_json_value)
    except WithdrawalRefused as refusal:
      return self._error_answer(start_response, HTTP_STATUS_CODE_BY_WITHDRAWAL_REFUSAL_REASON[refusal.reason_code], refusal.reason_code, refusal.message)
    return self._json_answer(start_response, 200, {"list": list_name, "withdrawal_changed_the_list": outcome.withdrawal_changed_the_list, "list_version": outcome.list_version,
                                                   "signed_marks_root_record": outcome.signed_marks_root_record}, False)
