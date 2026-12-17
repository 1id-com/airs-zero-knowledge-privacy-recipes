"""Client of the reference Mark Publisher HTTP interface (see publisher/mark_publisher_wsgi_application.py for the interface). For ISSUERS (post a mark, take it back), for AGENTS (fetch
the newest signed marks root and the published marks list of exactly that version) and for RELYING PARTIES (keep a set of trusted, recent signed marks roots).

Trust model: the same as the List Publisher client. The client is configured with the Mark Publisher's public key(s) from a channel the operator trusts. EVERY signed marks root record
it receives is verified against those keys and must name the marks list that was asked for; an answer that fails either check raises MarkPublisherAnswerNotTrusted. The published marks
list file needs no signature of its own: whoever uses it (prove_*) checks that it rebuilds exactly the signed marks root.

The network is reached only through the HttpTransport of list_publisher_http_client.py (never follows redirects, refuses plain http unless allowed for tests, caps the answer size).
"""
from __future__ import annotations

import json
import time
import urllib.parse
from typing import Any, Callable, Dict, List, Mapping, NamedTuple, Optional, Sequence, Tuple

from airs_zero_knowledge_privacy_recipes.clients.list_publisher_http_client import API_PATH_PREFIX, HttpResponse, HttpTransport, UrllibHttpTransport
from airs_zero_knowledge_privacy_recipes.core.signed_marks_root_records import (SignedMarksRootRecordError, TrustedSignedMarksRoot, trust_signed_marks_root,
                                                                                 verify_signed_marks_root_record_against_trusted_publisher_keys)


class MarkPublisherAnswerNotTrusted(Exception):
  """The Mark Publisher's answer is not usable: a bad signature, an untrusted key, a record for another list, an unexpected status, or text that is not the promised JSON."""


class MarkPublisherRefusedRequest(Exception):
  """The Mark Publisher answered with an error; `reason_code` is its `error` code (for example mark_ticket_already_has_an_active_mark or signature_invalid)."""

  def __init__(self, status_code: int, reason_code: str, message: str):
    super().__init__(f"{status_code} {reason_code}: {message}")
    self.status_code = status_code
    self.reason_code = reason_code
    self.message = message


class MarkReceipt(NamedTuple):
  mark_digest_hexadecimal: str
  mark_was_new: bool
  position: int
  list_version: int
  signed_marks_root_record: Dict[str, Any]


class WithdrawalReceipt(NamedTuple):
  withdrawal_changed_the_list: bool
  list_version: int
  signed_marks_root_record: Dict[str, Any]


class MarkPublisherHttpClient:
  def __init__(self, publisher_base_url: str, trusted_publisher_public_keys_hexadecimal: Sequence[str], http_transport: Optional[HttpTransport] = None):
    if publisher_base_url.endswith("/"):
      raise ValueError("publisher_base_url must not end with a slash")
    if not trusted_publisher_public_keys_hexadecimal:
      raise ValueError("at least one trusted publisher public key is required")
    self._publisher_base_url = publisher_base_url
    self._trusted_publisher_public_keys_hexadecimal = tuple(trusted_publisher_public_keys_hexadecimal)
    self._http_transport = http_transport if http_transport is not None else UrllibHttpTransport()

  @property
  def trusted_publisher_public_keys_hexadecimal(self) -> Tuple[str, ...]:
    return self._trusted_publisher_public_keys_hexadecimal

  # ------------------------------------------------------------------ plumbing

  @staticmethod
  def _raise_refusal(response: HttpResponse) -> None:
    try:
      document = json.loads(response.body_octets.decode("utf-8"))
      reason_code, message = str(document["error"]), str(document.get("message", ""))
    except (ValueError, UnicodeDecodeError, KeyError, TypeError, AttributeError):
      raise MarkPublisherAnswerNotTrusted(f"unexpected HTTP status {response.status_code} with a body that is not a Mark Publisher error") from None
    raise MarkPublisherRefusedRequest(response.status_code, reason_code, message)

  def _send_and_read_json_object_or_raise(self, method: str, path: str, query: Mapping[str, str], json_body: Optional[Mapping[str, Any]], expected_status_codes: Tuple[int, ...]) -> Tuple[int, Dict[str, Any]]:
    url = self._publisher_base_url + path + ("?" + urllib.parse.urlencode(query, quote_via=urllib.parse.quote) if query else "")
    body_octets = None if json_body is None else json.dumps(json_body, separators=(",", ":")).encode("utf-8")
    headers = {"Accept": "application/json"}
    if body_octets is not None:
      headers["Content-Type"] = "application/json"
    response = self._http_transport.send_request(method, url, headers, body_octets)
    if response.status_code not in expected_status_codes:
      self._raise_refusal(response)
    try:
      document = json.loads(response.body_octets.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
      raise MarkPublisherAnswerNotTrusted("the answer is not UTF-8 JSON") from None
    if not isinstance(document, dict):
      raise MarkPublisherAnswerNotTrusted("the answer is not a JSON object")
    return response.status_code, document

  def _check_signed_marks_root_record_or_raise(self, record: Any, expected_list_name: str) -> Dict[str, Any]:
    if not isinstance(record, dict):
      raise MarkPublisherAnswerNotTrusted("a signed marks root record is not a JSON object")
    try:
      verify_signed_marks_root_record_against_trusted_publisher_keys(record, self._trusted_publisher_public_keys_hexadecimal)
    except SignedMarksRootRecordError as problem:
      raise MarkPublisherAnswerNotTrusted(f"a signed marks root record does not verify against the trusted publisher keys: {problem}") from None
    if record.get("list_name") != expected_list_name:
      raise MarkPublisherAnswerNotTrusted("a signed marks root record names another marks list than the one asked for")
    return record

  # ------------------------------------------------------------------ reading

  def fetch_marks_lists_listing(self) -> Dict[str, Any]:
    """The summary of the publisher's marks lists. NOT trusted for anything but display: keys that matter come from your own configuration."""
    _, document = self._send_and_read_json_object_or_raise("GET", API_PATH_PREFIX + "/marks-lists", {}, None, (200,))
    if not isinstance(document.get("marks_lists"), list):
      raise MarkPublisherAnswerNotTrusted("the listing is not the expected object")
    return document

  def fetch_signed_marks_root_records(self, list_name: str, issued_after_unix_seconds: Optional[int] = None) -> List[Dict[str, Any]]:
    query = {"list": list_name}
    if issued_after_unix_seconds is not None:
      query["issued_after"] = str(int(issued_after_unix_seconds))
    _, document = self._send_and_read_json_object_or_raise("GET", API_PATH_PREFIX + "/signed-marks-roots", query, None, (200,))
    if not isinstance(document.get("signed_marks_root_records"), list):
      raise MarkPublisherAnswerNotTrusted("the answer has no signed_marks_root_records list")
    return [self._check_signed_marks_root_record_or_raise(record, list_name) for record in document["signed_marks_root_records"]]

  def fetch_published_marks_list_text(self, list_name: str, list_version: Optional[int] = None) -> str:
    query = {"list": list_name}
    if list_version is not None:
      query["version"] = str(int(list_version))
    url = self._publisher_base_url + API_PATH_PREFIX + "/published-marks-list?" + urllib.parse.urlencode(query, quote_via=urllib.parse.quote)
    response = self._http_transport.send_request("GET", url, {"Accept": "application/json"}, None)
    if response.status_code != 200:
      self._raise_refusal(response)
    try:
      return response.body_octets.decode("utf-8")
    except UnicodeDecodeError:
      raise MarkPublisherAnswerNotTrusted("the published marks list is not UTF-8 text") from None

  def fetch_public_log_entries(self, list_name: str, after_sequence_number: int = 0) -> List[Dict[str, Any]]:
    _, document = self._send_and_read_json_object_or_raise("GET", API_PATH_PREFIX + "/marks-log", {"list": list_name, "after": str(int(after_sequence_number))}, None, (200,))
    if not isinstance(document.get("entries"), list):
      raise MarkPublisherAnswerNotTrusted("the answer has no entries list")
    return document["entries"]

  def fetch_newest_signed_marks_root_record_and_the_published_marks_list_text_of_the_same_version(self, list_name: str) -> Tuple[Dict[str, Any], str]:
    """What an agent needs to prove against the newest marks root (rule 4): the current signed record and the list file of exactly that version."""
    records = self.fetch_signed_marks_root_records(list_name)
    if len(records) != 1:
      raise MarkPublisherAnswerNotTrusted("the publisher did not answer with exactly the current signed marks root record")
    return records[0], self.fetch_published_marks_list_text(list_name, records[0]["list_version"])

  # ------------------------------------------------------------------ issuers

  def post_mark(self, list_name: str, mark_as_json_value: Mapping[str, Any]) -> MarkReceipt:
    """Raises MarkPublisherRefusedRequest with the publisher's reason code when the mark is not taken. The receipt's signed marks root is verified like every other one."""
    status_code, document = self._send_and_read_json_object_or_raise("POST", API_PATH_PREFIX + "/marks", {}, {"list": list_name, "mark": mark_as_json_value}, (200, 201))
    try:
      digest, position, list_version, record = str(document["mark_digest"]), int(document["position"]), int(document["list_version"]), document["signed_marks_root_record"]
    except (KeyError, TypeError, ValueError):
      raise MarkPublisherAnswerNotTrusted("the answer to a posted mark is not the expected object") from None
    self._check_signed_marks_root_record_or_raise(record, list_name)
    if record["list_version"] != list_version:
      raise MarkPublisherAnswerNotTrusted("the answer names one list version and signs another")
    return MarkReceipt(digest, status_code == 201, position, list_version, record)

  def post_withdrawal(self, list_name: str, withdrawal_as_json_value: Mapping[str, Any]) -> WithdrawalReceipt:
    _, document = self._send_and_read_json_object_or_raise("POST", API_PATH_PREFIX + "/mark-withdrawals", {}, {"list": list_name, "withdrawal": withdrawal_as_json_value}, (200,))
    try:
      changed, list_version, record = document["withdrawal_changed_the_list"], int(document["list_version"]), document["signed_marks_root_record"]
    except (KeyError, TypeError, ValueError):
      raise MarkPublisherAnswerNotTrusted("the answer to a withdrawal is not the expected object") from None
    if not isinstance(changed, bool):
      raise MarkPublisherAnswerNotTrusted("withdrawal_changed_the_list is not a boolean")
    self._check_signed_marks_root_record_or_raise(record, list_name)
    if record["list_version"] != list_version:
      raise MarkPublisherAnswerNotTrusted("the answer names one list version and signs another")
    return WithdrawalReceipt(changed, list_version, record)


class TrustedMarksRootsCache:
  """For a relying party: the signed marks roots that the verifier may trust right now (feed `get_trusted_signed_marks_roots()` to verify_*). A root older than
  `maximum_root_age_in_seconds` is dropped; the verifier enforces the age again at the moment of every decision (rule 4), so a stale cache can only make it refuse, not accept."""

  def __init__(self, publisher_client: MarkPublisherHttpClient, list_names: Sequence[str], maximum_root_age_in_seconds: int = 86400, minimum_seconds_between_refreshes: int = 60,
               clock_returning_unix_seconds: Callable[[], float] = time.time):
    self._publisher_client = publisher_client
    self._list_names = tuple(list_names)
    self._maximum_root_age_in_seconds = maximum_root_age_in_seconds
    self._minimum_seconds_between_refreshes = minimum_seconds_between_refreshes
    self._clock = clock_returning_unix_seconds
    self._trusted_roots_by_list_name_and_version: Dict[Tuple[str, int], TrustedSignedMarksRoot] = {}
    self._last_refresh_at: Optional[float] = None
    self.last_refresh_failure_text: Optional[str] = None

  def refresh(self) -> None:
    now = int(self._clock())
    fetched: Dict[Tuple[str, int], TrustedSignedMarksRoot] = {}
    for list_name in self._list_names:
      for record in self._publisher_client.fetch_signed_marks_root_records(list_name, now - self._maximum_root_age_in_seconds):
        trusted = trust_signed_marks_root(record, self._publisher_client.trusted_publisher_public_keys_hexadecimal)
        key = (trusted.list_name, trusted.list_version)
        if key not in fetched or fetched[key].issued_at < trusted.issued_at:
          fetched[key] = trusted
    self._trusted_roots_by_list_name_and_version = fetched
    self._last_refresh_at = self._clock()
    self.last_refresh_failure_text = None  # the publisher answered and every record was trusted: an earlier failure no longer describes this cache (gate C4.3 check 10 asserts it)

  def get_trusted_signed_marks_roots(self) -> List[TrustedSignedMarksRoot]:
    if self._last_refresh_at is None or self._clock() - self._last_refresh_at >= self._minimum_seconds_between_refreshes:
      try:
        self.refresh()
      except (MarkPublisherAnswerNotTrusted, MarkPublisherRefusedRequest, OSError, ValueError) as problem:
        if self._last_refresh_at is None:
          raise  # nothing fetched yet: there is nothing to serve
        self.last_refresh_failure_text = f"{type(problem).__name__}: {problem}"  # the older roots keep being served; the verifier refuses any that has aged out
        self._last_refresh_at = self._clock()  # do not hammer a publisher that is down
    return list(self._trusted_roots_by_list_name_and_version.values())
