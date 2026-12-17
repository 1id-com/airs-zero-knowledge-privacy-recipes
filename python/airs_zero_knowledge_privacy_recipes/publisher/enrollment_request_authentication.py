"""Authentication of an enrollment request to a List Publisher (draft Section 4.2 step 1; contract RC-03 (a)).

The agent proves two things with one request: (1) the sender-constrained AIRS access token (`Authorization: Bearer <token>`) says who it is, which tier its binding has and which key
signs for it (`cnf.jwk`); (2) an RFC 9421 HTTP message signature, made by THAT key, covers the HTTP method, the absolute target URI, the Authorization field, the Content-Digest of the
body (RFC 9530) and the Content-Type. The body is the JSON {"list": ..., "commitment": ...}, so the signature covers the list and the commitment: changing either after signing,
or sending the signed request to another URI, breaks the signature. The signature profile is the one of draft-drake-agent-identity-registry Section 7.4.2, implemented by the
vendored module (vendored_oneid_airs_http_message_signatures.py); this file is the only place that talks to it, so it can be replaced by the SDK package.

A token without a verified signature of its sender is a bearer credential and is never accepted here (the registry draft: such a request MUST NOT claim proof of control).
"""
from __future__ import annotations

import json
import re
from typing import Any, Callable, Dict, Mapping, NamedTuple

from airs_zero_knowledge_privacy_recipes.publisher import vendored_oneid_airs_http_message_signatures as vendored_request_signature_profile
from airs_zero_knowledge_privacy_recipes.publisher.agent_credential_validation import (AgentCredentialRejected, IssuerAuthorityLookup, ValidatedAgentCredential,
                                                                                       validate_access_token_text_or_raise)

ENROLLMENT_REQUEST_BODY_MEMBER_NAMES = ("list", "commitment")
MAXIMUM_ENROLLMENT_REQUEST_BODY_OCTETS = 4096
ENROLLMENT_REQUEST_REJECTION_REASON_CODES = ("authorization_header_missing", "authorization_scheme_not_bearer", "request_signature_invalid", "request_body_not_acceptable")


class EnrollmentRequestRejected(Exception):
  """The request is not authenticated or its body is not acceptable. `reason_code` is one of ENROLLMENT_REQUEST_REJECTION_REASON_CODES, or the reason code of an
  AgentCredentialRejected carried in `credential_rejection` (then reason_code is that code)."""

  def __init__(self, reason_code: str, message: str):
    super().__init__(f"{reason_code}: {message}")
    self.reason_code = reason_code
    self.message = message


class AuthenticatedEnrollmentRequest(NamedTuple):
  """list_name and commitment_wire_text were read from the body that the signature covers."""
  credential: ValidatedAgentCredential
  list_name: str
  commitment_wire_text: str


def parse_enrollment_request_body_or_raise(body_octets: bytes) -> Dict[str, str]:
  if not isinstance(body_octets, (bytes, bytearray)) or len(body_octets) == 0 or len(body_octets) > MAXIMUM_ENROLLMENT_REQUEST_BODY_OCTETS:
    raise EnrollmentRequestRejected("request_body_not_acceptable", f"the body must be 1 to {MAXIMUM_ENROLLMENT_REQUEST_BODY_OCTETS} octets of JSON")

  def reject_duplicates(pairs):
    names = [name for name, _value in pairs]
    if len(set(names)) != len(names):
      raise ValueError("duplicate member name")
    return dict(pairs)
  try:
    document = json.loads(bytes(body_octets).decode("utf-8"), object_pairs_hook=reject_duplicates)
  except (ValueError, UnicodeDecodeError):
    raise EnrollmentRequestRejected("request_body_not_acceptable", "the body is not UTF-8 JSON with distinct member names") from None
  if not isinstance(document, dict) or sorted(document.keys()) != sorted(ENROLLMENT_REQUEST_BODY_MEMBER_NAMES) or not all(isinstance(value, str) for value in document.values()):
    raise EnrollmentRequestRejected("request_body_not_acceptable", "the body must be a JSON object with exactly the text members list and commitment")
  return document


def authenticate_enrollment_request_or_raise(
    *, method: str, absolute_target_uri: str, headers: Mapping[str, str], body_octets: bytes, expected_audience: str, issuer_authority_lookup: IssuerAuthorityLookup,
    record_signature_nonce_and_report_if_already_seen: Callable[[str, int], bool], now_unix_seconds: int) -> AuthenticatedEnrollmentRequest:
  """Raises EnrollmentRequestRejected or AgentCredentialRejected. The body is read only AFTER the signature has verified, so nothing in it is trusted before then.
  `absolute_target_uri` is the URI the agent addressed, built from the publisher's configured public base URL (never from the Host header)."""
  lowered_headers = {name.lower(): value for name, value in headers.items()}
  authorization = lowered_headers.get("authorization")
  if authorization is None:
    raise EnrollmentRequestRejected("authorization_header_missing", "the request has no Authorization field")
  match = re.fullmatch(r"Bearer ([A-Za-z0-9._~+/=-]+)", authorization)
  if match is None:
    raise EnrollmentRequestRejected("authorization_scheme_not_bearer", "the Authorization field is not 'Bearer <token>'")
  credential = validate_access_token_text_or_raise(match.group(1), expected_audience=expected_audience, issuer_authority_lookup=issuer_authority_lookup, now_unix_seconds=now_unix_seconds)
  try:
    vendored_request_signature_profile.verify_request(method, absolute_target_uri, headers, bytes(body_octets), credential.confirmation_jwk, record_signature_nonce_and_report_if_already_seen,
                                                      now=now_unix_seconds)
  except vendored_request_signature_profile.AirsHttpMessageSignatureRejected as problem:
    raise EnrollmentRequestRejected("request_signature_invalid", str(problem)) from None
  except (ValueError, KeyError, TypeError):
    raise EnrollmentRequestRejected("request_signature_invalid", "the signature headers or the confirmation key could not be processed") from None
  document = parse_enrollment_request_body_or_raise(body_octets)
  return AuthenticatedEnrollmentRequest(credential, document["list"], document["commitment"])
