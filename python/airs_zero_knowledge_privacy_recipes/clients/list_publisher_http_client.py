"""Client of the reference List Publisher HTTP interface (see publisher/list_publisher_wsgi_application.py for the interface).

Trust model: the client is configured with the publisher's public key(s) from a channel the operator trusts (the list's documentation, a pinned configuration). EVERY signed root record
it receives is verified against those keys and must name the list that was asked for; an answer that fails either check raises ListPublisherAnswerNotTrusted (it is never skipped
quietly, because a publisher that sends a bad signature is misbehaving, and the caller should know). The published list file needs no signature of its own: whoever uses it
(prove_*) checks that it rebuilds exactly the signed root.

The network is reached only through HttpTransport. UrllibHttpTransport never follows redirects (a redirect could carry the Authorization field to another host), refuses plain http
unless explicitly allowed (tests on localhost), and caps the size of an answer.
"""
from __future__ import annotations

import abc
import json
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable, Dict, List, Mapping, NamedTuple, Optional, Sequence, Tuple

from airs_zero_knowledge_privacy_recipes.core.signed_root_records import (SignedRootRecordError, TrustedSignedListRoot, trust_signed_list_root,
                                                                           verify_signed_root_record_against_trusted_publisher_keys)
from airs_zero_knowledge_privacy_recipes.publisher import vendored_oneid_airs_http_message_signatures as vendored_request_signature_profile

API_PATH_PREFIX = "/airs-zkpr/v1"
DEFAULT_MAXIMUM_RESPONSE_OCTETS = 64 * 1024 * 1024


class HttpResponse(NamedTuple):
  status_code: int
  headers: Dict[str, str]
  body_octets: bytes


class HttpTransport(abc.ABC):
  """The one door to the network. A test, or an environment with its own HTTP stack, supplies another implementation."""

  @abc.abstractmethod
  def send_request(self, method: str, absolute_url: str, headers: Mapping[str, str], body_octets: Optional[bytes]) -> HttpResponse:
    raise NotImplementedError


class _RefuseToFollowRedirects(urllib.request.HTTPRedirectHandler):
  def redirect_request(self, req, fp, code, msg, headers, newurl):
    return None


class UrllibHttpTransport(HttpTransport):
  def __init__(self, timeout_seconds: float = 15.0, maximum_response_octets: int = DEFAULT_MAXIMUM_RESPONSE_OCTETS, allow_plain_http_for_testing: bool = False):
    self._timeout_seconds = timeout_seconds
    self._maximum_response_octets = maximum_response_octets
    self._allow_plain_http_for_testing = allow_plain_http_for_testing
    self._opener = urllib.request.build_opener(_RefuseToFollowRedirects)

  def send_request(self, method: str, absolute_url: str, headers: Mapping[str, str], body_octets: Optional[bytes]) -> HttpResponse:
    scheme = urllib.parse.urlsplit(absolute_url).scheme
    if scheme != "https" and not (scheme == "http" and self._allow_plain_http_for_testing):
      raise ValueError("only https URLs are used (plain http only when allow_plain_http_for_testing was set)")
    request = urllib.request.Request(absolute_url, data=body_octets, method=method, headers=dict(headers))
    try:
      response = self._opener.open(request, timeout=self._timeout_seconds)
    except urllib.error.HTTPError as problem:
      response = problem
    with response:
      body = response.read(self._maximum_response_octets + 1)
      if len(body) > self._maximum_response_octets:
        raise ValueError("the answer is larger than the configured maximum")
      return HttpResponse(response.status if hasattr(response, "status") else response.code, {name.lower(): value for name, value in response.headers.items()}, body)


class ListPublisherAnswerNotTrusted(Exception):
  """The publisher's answer is not usable: a bad signature, an untrusted key, a record for another list, an unexpected status, or text that is not the promised JSON."""


class ListPublisherRefusedRequest(Exception):
  """The publisher answered with an error (the refusal reason is the publisher's `error` code, for example agent_does_not_qualify)."""

  def __init__(self, status_code: int, reason_code: str, message: str):
    super().__init__(f"{status_code} {reason_code}: {message}")
    self.status_code = status_code
    self.reason_code = reason_code
    self.message = message


class EnrollmentReceipt(NamedTuple):
  position: int
  list_version: int
  signed_root_record: Dict[str, Any]


class ListPublisherHttpClient:
  def __init__(self, publisher_base_url: str, trusted_publisher_public_keys_hexadecimal: Sequence[str], http_transport: Optional[HttpTransport] = None):
    if publisher_base_url.endswith("/"):
      raise ValueError("publisher_base_url must not end with a slash (the signature covers the exact URL)")
    if not trusted_publisher_public_keys_hexadecimal:
      raise ValueError("at least one trusted publisher public key is required")
    self._publisher_base_url = publisher_base_url
    self._trusted_publisher_public_keys_hexadecimal = tuple(trusted_publisher_public_keys_hexadecimal)
    self._http_transport = http_transport if http_transport is not None else UrllibHttpTransport()

  @property
  def trusted_publisher_public_keys_hexadecimal(self) -> Tuple[str, ...]:
    return self._trusted_publisher_public_keys_hexadecimal

  # ------------------------------------------------------------------ reading

  def _get_json_document(self, path: str, query: Mapping[str, str]) -> Any:
    url = self._publisher_base_url + path + ("?" + urllib.parse.urlencode(query, quote_via=urllib.parse.quote) if query else "")
    response = self._http_transport.send_request("GET", url, {"Accept": "application/json"}, None)
    if response.status_code != 200:
      self._raise_refusal(response)
    try:
      return json.loads(response.body_octets.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
      raise ListPublisherAnswerNotTrusted("the answer is not UTF-8 JSON") from None

  @staticmethod
  def _raise_refusal(response: HttpResponse) -> None:
    try:
      document = json.loads(response.body_octets.decode("utf-8"))
      reason_code, message = str(document["error"]), str(document.get("message", ""))
    except (ValueError, UnicodeDecodeError, KeyError, TypeError):
      raise ListPublisherAnswerNotTrusted(f"unexpected HTTP status {response.status_code} with a body that is not a publisher error") from None
    raise ListPublisherRefusedRequest(response.status_code, reason_code, message)

  def _check_signed_root_record_or_raise(self, record: Any, expected_list_name: str) -> Dict[str, Any]:
    if not isinstance(record, dict):
      raise ListPublisherAnswerNotTrusted("a signed root record is not a JSON object")
    try:
      verify_signed_root_record_against_trusted_publisher_keys(record, self._trusted_publisher_public_keys_hexadecimal)
    except SignedRootRecordError as problem:
      raise ListPublisherAnswerNotTrusted(f"a signed root record does not verify against the trusted publisher keys: {problem}") from None
    if record.get("list_name") != expected_list_name:
      raise ListPublisherAnswerNotTrusted("a signed root record names another list than the one asked for")
    return record

  def fetch_publisher_listing(self) -> Dict[str, Any]:
    """The summary of the publisher's lists. NOT trusted for anything but display: keys that matter come from your own configuration."""
    document = self._get_json_document(API_PATH_PREFIX + "/lists", {})
    if not isinstance(document, dict) or not isinstance(document.get("lists"), list):
      raise ListPublisherAnswerNotTrusted("the listing is not the expected object")
    return document

  def fetch_signed_root_records(self, list_name: str, issued_after_unix_seconds: Optional[int] = None) -> List[Dict[str, Any]]:
    query = {"list": list_name}
    if issued_after_unix_seconds is not None:
      query["issued_after"] = str(int(issued_after_unix_seconds))
    document = self._get_json_document(API_PATH_PREFIX + "/signed-roots", query)
    if not isinstance(document, dict) or not isinstance(document.get("signed_root_records"), list):
      raise ListPublisherAnswerNotTrusted("the answer has no signed_root_records list")
    return [self._check_signed_root_record_or_raise(record, list_name) for record in document["signed_root_records"]]

  def fetch_published_list_text(self, list_name: str, list_version: Optional[int] = None) -> str:
    query = {"list": list_name}
    if list_version is not None:
      query["version"] = str(int(list_version))
    url = self._publisher_base_url + API_PATH_PREFIX + "/published-list?" + urllib.parse.urlencode(query, quote_via=urllib.parse.quote)
    response = self._http_transport.send_request("GET", url, {"Accept": "application/json"}, None)
    if response.status_code != 200:
      self._raise_refusal(response)
    try:
      return response.body_octets.decode("utf-8")
    except UnicodeDecodeError:
      raise ListPublisherAnswerNotTrusted("the published list is not UTF-8 text") from None

  def fetch_public_log_entries(self, list_name: str, after_sequence_number: int = 0) -> List[Dict[str, Any]]:
    document = self._get_json_document(API_PATH_PREFIX + "/log", {"list": list_name, "after": str(int(after_sequence_number))})
    if not isinstance(document, dict) or not isinstance(document.get("entries"), list):
      raise ListPublisherAnswerNotTrusted("the answer has no entries list")
    return document["entries"]

  def fetch_newest_signed_root_record_and_the_published_list_text_of_the_same_version(self, list_name: str) -> Tuple[Dict[str, Any], str]:
    """What an agent needs to prove membership against the newest root (rule 4): the current signed record and the list file of exactly that version."""
    records = self.fetch_signed_root_records(list_name)
    if len(records) != 1:
      raise ListPublisherAnswerNotTrusted("the publisher did not answer with exactly the current signed root record")
    return records[0], self.fetch_published_list_text(list_name, records[0]["list_version"])

  # ------------------------------------------------------------------ enrolling

  def enroll_commitment_in_list(self, *, list_name: str, commitment_wire_text: str, access_token_text: str, confirmation_jwk: Mapping[str, object],
                                sign_signature_base_with_confirmation_key: Callable[[bytes], bytes],
                                now_unix_seconds_as_the_issuer_sees_it: Optional[int] = None) -> EnrollmentReceipt:
    """Joins `list_name` with the commitment from PerListSecretVault.get_commitment_wire_text_for_list. The access token proves who the agent is; the RFC 9421 signature made with
    the token's confirmation key (the callable returns the raw signature octets) covers the target URI and the body, so the list and the commitment cannot be changed in flight."""
    target_uri = self._publisher_base_url + API_PATH_PREFIX + "/enrollments"
    body_octets = json.dumps({"list": list_name, "commitment": commitment_wire_text}, separators=(",", ":")).encode("utf-8")
    headers_to_protect = {"Authorization": "Bearer " + access_token_text, "Content-Type": "application/json"}
    signature_headers = vendored_request_signature_profile.sign_request(
      "POST", target_uri, headers_to_protect, body_octets, sign_signature_base_with_confirmation_key, created=now_unix_seconds_as_the_issuer_sees_it, confirmation_jwk=confirmation_jwk)
    response = self._http_transport.send_request("POST", target_uri, {**headers_to_protect, **signature_headers, "Accept": "application/json"}, body_octets)
    if response.status_code != 201:
      self._raise_refusal(response)
    try:
      document = json.loads(response.body_octets.decode("utf-8"))
      position, list_version, record = int(document["position"]), int(document["list_version"]), document["signed_root_record"]
    except (ValueError, UnicodeDecodeError, KeyError, TypeError):
      raise ListPublisherAnswerNotTrusted("the enrollment answer is not the expected object") from None
    self._check_signed_root_record_or_raise(record, list_name)
    if record["list_version"] != list_version:
      raise ListPublisherAnswerNotTrusted("the enrollment answer names one list version and signs another")
    return EnrollmentReceipt(position, list_version, record)


class TrustedPublisherRootsCache:
  """For a relying party: the signed roots that the verifier may trust right now (feed `get_trusted_signed_list_roots()` to verify_*). A root older than
  `maximum_root_age_in_seconds` is dropped; the verifier enforces the age again at the moment of every decision (rule 4), so a stale cache can only make it refuse, not accept."""

  def __init__(self, publisher_client: ListPublisherHttpClient, list_names: Sequence[str], maximum_root_age_in_seconds: int = 86400, minimum_seconds_between_refreshes: int = 60,
               clock_returning_unix_seconds: Callable[[], float] = time.time):
    self._publisher_client = publisher_client
    self._list_names = tuple(list_names)
    self._maximum_root_age_in_seconds = maximum_root_age_in_seconds
    self._minimum_seconds_between_refreshes = minimum_seconds_between_refreshes
    self._clock = clock_returning_unix_seconds
    self._trusted_roots_by_list_name_and_version: Dict[Tuple[str, int], TrustedSignedListRoot] = {}
    self._last_refresh_at: Optional[float] = None
    self.last_refresh_failure_text: Optional[str] = None

  def refresh(self) -> None:
    now = int(self._clock())
    fetched: Dict[Tuple[str, int], TrustedSignedListRoot] = {}
    for list_name in self._list_names:
      for record in self._publisher_client.fetch_signed_root_records(list_name, now - self._maximum_root_age_in_seconds):
        trusted = trust_signed_list_root(record, self._publisher_client.trusted_publisher_public_keys_hexadecimal)
        key = (trusted.list_name, trusted.list_version)
        if key not in fetched or fetched[key].issued_at < trusted.issued_at:
          fetched[key] = trusted
    self._trusted_roots_by_list_name_and_version = fetched
    self._last_refresh_at = self._clock()
    self.last_refresh_failure_text = None  # the publisher answered and every record was trusted: an earlier failure no longer describes this cache (gate C2.6 check 11 asserts it)

  def get_trusted_signed_list_roots(self) -> List[TrustedSignedListRoot]:
    if self._last_refresh_at is None or self._clock() - self._last_refresh_at >= self._minimum_seconds_between_refreshes:
      try:
        self.refresh()
      except (ListPublisherAnswerNotTrusted, ListPublisherRefusedRequest, OSError, ValueError) as problem:
        if self._last_refresh_at is None:
          raise  # nothing fetched yet: there is nothing to serve
        self.last_refresh_failure_text = f"{type(problem).__name__}: {problem}"  # the older roots keep being served; the verifier refuses any that has aged out
        self._last_refresh_at = self._clock()  # do not hammer a publisher that is down
    return list(self._trusted_roots_by_list_name_and_version.values())
