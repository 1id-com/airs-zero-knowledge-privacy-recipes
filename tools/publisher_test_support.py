"""Test support for the List Publisher gates (C2.6 and later): a local test Registrar that issues AIRS access tokens, test agents with their own proof-of-possession keys, a manual
clock, and a List Publisher service running on a real localhost socket (a threading WSGI server, so simultaneous requests really are simultaneous).

Everything here is for TESTS ONLY (the keys are throw-away, the Registrar exists nowhere else): it never stands in for the component under test. The publisher, the WSGI application,
the clients and the request signing are the real library modules; this file only creates the people and the clock around them. Development tooling, not part of the released library.
"""
from __future__ import annotations

import base64
import hashlib
import json
import socketserver
import sys
import tempfile
import threading
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, NamedTuple, Optional, Sequence
from wsgiref.simple_server import WSGIRequestHandler, WSGIServer, make_server

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "python"))

from cryptography.hazmat.primitives import hashes  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature  # noqa: E402

from airs_zero_knowledge_privacy_recipes.clients import HttpResponse, ListPublisherHttpClient, UrllibHttpTransport  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.signed_root_records import generate_publisher_signing_seed_and_public_key_hexadecimal  # noqa: E402
from airs_zero_knowledge_privacy_recipes.publisher import vendored_oneid_airs_http_message_signatures as request_signature_profile  # noqa: E402
from airs_zero_knowledge_privacy_recipes.publisher.agent_credential_validation import (FixedIssuerAuthorityLookup,  # noqa: E402
                                                                                       make_signed_access_token_text_for_tests_and_demonstrations)
from airs_zero_knowledge_privacy_recipes.publisher.list_publisher_core import ListPublisher  # noqa: E402
from airs_zero_knowledge_privacy_recipes.publisher.list_publisher_wsgi_application import API_PATH_PREFIX, ListPublisherWsgiApplication  # noqa: E402

FIXED_AUDIENCE_OF_THE_TEST_PUBLISHER = "publisher.gate-test.example"
FIXED_ISSUER_OF_THE_TEST_REGISTRAR = "https://registrar.gate-test.example"


def encode_base64url_without_padding(octets: bytes) -> str:
  return base64.urlsafe_b64encode(octets).decode("ascii").rstrip("=")


def sign_text_with_an_es256_private_key_returning_raw_r_and_s(private_key: ec.EllipticCurvePrivateKey, text_octets: bytes) -> bytes:
  r, s = decode_dss_signature(private_key.sign(text_octets, ec.ECDSA(hashes.SHA256())))
  return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def public_json_web_key_of_an_es256_private_key(private_key: ec.EllipticCurvePrivateKey) -> Dict[str, str]:
  numbers = private_key.public_key().public_numbers()
  return {"kty": "EC", "crv": "P-256", "x": encode_base64url_without_padding(numbers.x.to_bytes(32, "big")), "y": encode_base64url_without_padding(numbers.y.to_bytes(32, "big"))}


def make_canonical_identifier_text_from_a_seed_text(seed_text: str) -> str:
  """A well-formed canonical identifier (urn:aid:global:id-xxxxx-xxxxx-xxxxx-xxxxx, lower-case letters) derived from a seed text; for tests."""
  digest = hashlib.sha256(seed_text.encode("utf-8")).digest()
  groups = ["".join(chr(ord("a") + digest[group_index * 5 + letter_index] % 26) for letter_index in range(5)) for group_index in range(4)]
  return "urn:aid:global:id-" + "-".join(groups)


class ManualClock:
  def __init__(self, start_unix_seconds: int):
    self.unix_seconds_now = start_unix_seconds

  def __call__(self) -> float:
    return float(self.unix_seconds_now)

  def advance(self, seconds: int) -> None:
    self.unix_seconds_now += seconds


class TestAgentIdentity:
  """An agent as the publisher sees it: a canonical identifier and the proof-of-possession key that the Registrar's tokens are bound to."""
  __test__ = False

  def __init__(self, seed_text: str):
    self.canonical_identifier = make_canonical_identifier_text_from_a_seed_text(seed_text)
    self.proof_of_possession_private_key = ec.generate_private_key(ec.SECP256R1())
    self.confirmation_jwk = public_json_web_key_of_an_es256_private_key(self.proof_of_possession_private_key)

  def sign_signature_base(self, signature_base_octets: bytes) -> bytes:
    return sign_text_with_an_es256_private_key_returning_raw_r_and_s(self.proof_of_possession_private_key, signature_base_octets)


class LocalTestRegistrar:
  """Issues AIRS access tokens for test agents (RFC 9068 JWTs, ES256) and publishes its JWK Set to the publisher's authority lookup."""
  __test__ = False

  def __init__(self, issuer: str = FIXED_ISSUER_OF_THE_TEST_REGISTRAR, key_identifier: str = "gate-test-registrar-key-1"):
    self.issuer = issuer
    self.key_identifier = key_identifier
    self.private_key = ec.generate_private_key(ec.SECP256R1())
    self.json_web_key_set = {"keys": [dict(public_json_web_key_of_an_es256_private_key(self.private_key), kid=key_identifier, alg="ES256", use="sig")]}

  def make_authority_lookup_for_every_identifier(self) -> FixedIssuerAuthorityLookup:
    return FixedIssuerAuthorityLookup({"*": self.issuer}, {self.issuer: self.json_web_key_set})

  def issue_token_text(self, identity: TestAgentIdentity, trust_tier: str, issued_at_unix_seconds: int, *, audience: str = FIXED_AUDIENCE_OF_THE_TEST_PUBLISHER,
                       lifetime_in_seconds: int = 300, token_identifier: Optional[str] = None, **overrides: Any) -> str:
    """`overrides` go to make_signed_access_token_text_for_tests_and_demonstrations (extra_payload_members, extra_header_members, algorithm, key_identifier, issuer,
    confirmation_jwk, canonical_identifier, sign_text_with_issuer_key ...), so a test can break exactly one thing."""
    arguments: Dict[str, Any] = dict(
      issuer=self.issuer, audience=audience, canonical_identifier=identity.canonical_identifier, trust_tier=trust_tier, confirmation_jwk=identity.confirmation_jwk,
      issued_at_unix_seconds=issued_at_unix_seconds, lifetime_in_seconds=lifetime_in_seconds, algorithm="ES256", key_identifier=self.key_identifier,
      token_identifier=token_identifier if token_identifier is not None else "token-" + encode_base64url_without_padding(hashlib.sha256(
        f"{identity.canonical_identifier}/{issued_at_unix_seconds}/{trust_tier}".encode("utf-8")).digest()[:9]),
      sign_text_with_issuer_key=lambda text_octets: sign_text_with_an_es256_private_key_returning_raw_r_and_s(self.private_key, text_octets))
    arguments.update(overrides)
    return make_signed_access_token_text_for_tests_and_demonstrations(**arguments)


class _ThreadingWsgiServer(socketserver.ThreadingMixIn, WSGIServer):
  daemon_threads = True
  request_queue_size = 128


class QuietWsgiRequestHandler(WSGIRequestHandler):
  def log_message(self, format: str, *arguments: Any) -> None:
    return None


class RunningListPublisherService:
  """A real List Publisher on 127.0.0.1 (a free port), with its own database file in a fresh temporary directory. Use as a context manager."""

  def __init__(self, registrar: LocalTestRegistrar, clock: ManualClock, *, signing_seed_hexadecimal: Optional[str] = None, directory: Optional[Path] = None,
               issuer_authority_lookup: Any = None, publisher_class: Any = ListPublisher, unexpected_error_reporter: Any = None):
    self.registrar = registrar
    self.clock = clock
    self.directory = Path(directory) if directory is not None else Path(tempfile.mkdtemp(prefix="airs_zkpr_gate_publisher_"))
    if signing_seed_hexadecimal is None:
      signing_seed_hexadecimal, _ = generate_publisher_signing_seed_and_public_key_hexadecimal()
    self.signing_seed_hexadecimal = signing_seed_hexadecimal
    self.database_path = self.directory / "publisher.sqlite"
    self.publisher = publisher_class(self.database_path, signing_seed_hexadecimal, clock_returning_unix_seconds=clock)  # a test may plant a faulty subclass here
    self.publisher_public_key_hexadecimal = self.publisher.publisher_public_key_hexadecimal
    self._server = make_server("127.0.0.1", 0, None, server_class=_ThreadingWsgiServer, handler_class=QuietWsgiRequestHandler)
    self.base_url = f"http://127.0.0.1:{self._server.server_port}"
    self.application = ListPublisherWsgiApplication(
      self.publisher, public_base_url=self.base_url, expected_audience=FIXED_AUDIENCE_OF_THE_TEST_PUBLISHER,
      issuer_authority_lookup=issuer_authority_lookup if issuer_authority_lookup is not None else registrar.make_authority_lookup_for_every_identifier(),
      clock_returning_unix_seconds=clock, unexpected_error_reporter=unexpected_error_reporter)
    self._server.set_app(self.application)
    self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

  def __enter__(self) -> "RunningListPublisherService":
    self._thread.start()
    return self

  def __exit__(self, *exception_information: Any) -> None:
    self.stop()

  def stop(self) -> None:
    self._server.shutdown()
    self._server.server_close()

  def make_client(self, trusted_publisher_public_keys_hexadecimal: Optional[Sequence[str]] = None, http_transport: Any = None) -> ListPublisherHttpClient:
    return ListPublisherHttpClient(self.base_url, list(trusted_publisher_public_keys_hexadecimal) if trusted_publisher_public_keys_hexadecimal is not None else [self.publisher_public_key_hexadecimal],
                                   http_transport if http_transport is not None else UrllibHttpTransport(allow_plain_http_for_testing=True))


class RawEnrollmentRequest(NamedTuple):
  method: str
  absolute_url: str
  headers: Dict[str, str]
  body_octets: bytes


def build_signed_enrollment_request(
    *, base_url: str, identity: TestAgentIdentity, access_token_text: str, list_name: str, commitment_wire_text: str, created_unix_seconds: int,
    signing_key_holder: Optional[TestAgentIdentity] = None, target_uri_to_sign: Optional[str] = None, body_octets_to_sign_and_send: Optional[bytes] = None,
    body_octets_to_send_instead_of_the_signed_ones: Optional[bytes] = None, content_type_to_sign_and_send: str = "application/json", nonce: Optional[str] = None) -> RawEnrollmentRequest:
  """The request an honest agent would send (the library's own signing function), with hooks to be dishonest in exactly one way: `signing_key_holder` signs with someone else's key,
  `target_uri_to_sign` signs for another URI, `body_octets_to_sign_and_send` replaces the honest body BEFORE signing (a correctly signed but unacceptable body),
  `body_octets_to_send_instead_of_the_signed_ones` is changed AFTER signing (tampering in flight)."""
  target_uri = base_url + API_PATH_PREFIX + "/enrollments"
  honest_body_octets = (json.dumps({"list": list_name, "commitment": commitment_wire_text}, separators=(",", ":")).encode("utf-8")
                        if body_octets_to_sign_and_send is None else body_octets_to_sign_and_send)
  headers_to_protect = {"Authorization": "Bearer " + access_token_text, "Content-Type": content_type_to_sign_and_send}
  signer = signing_key_holder if signing_key_holder is not None else identity
  signature_headers = request_signature_profile.sign_request(
    "POST", target_uri_to_sign if target_uri_to_sign is not None else target_uri, headers_to_protect, honest_body_octets, signer.sign_signature_base, created=created_unix_seconds,
    nonce=nonce, confirmation_jwk=identity.confirmation_jwk)
  all_headers = {**headers_to_protect, **signature_headers, "Accept": "application/json"}
  return RawEnrollmentRequest("POST", target_uri, all_headers, honest_body_octets if body_octets_to_send_instead_of_the_signed_ones is None else body_octets_to_send_instead_of_the_signed_ones)


def send_a_raw_request(raw_request: RawEnrollmentRequest, timeout_seconds: float = 30.0) -> HttpResponse:
  return UrllibHttpTransport(timeout_seconds=timeout_seconds, allow_plain_http_for_testing=True).send_request(raw_request.method, raw_request.absolute_url, raw_request.headers,
                                                                                                          raw_request.body_octets)


def parse_json_body_of_a_response(response: HttpResponse) -> Any:
  return json.loads(response.body_octets.decode("utf-8"))
