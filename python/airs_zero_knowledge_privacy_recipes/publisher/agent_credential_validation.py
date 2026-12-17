"""Validation of the AIRS access token that an agent presents to a List Publisher (draft-drake-agent-identity-registry Section 7.1; RFC 9068 profile).

What the List Publisher needs from the token, and nothing else: WHO the agent is (`sub`, the canonical identifier), WHICH TIER the binding it has just used has (`aid.trust_tier`),
and WHICH KEY must have signed the request (`cnf.jwk`). It never trusts these claims before the token's signature has been verified with a key of the issuer that is authoritative
for that identifier:

  1. read `sub` and `iss` from the unverified payload ONLY to ask the authority lookup who the CURRENT AUTHORIZED ISSUER of `sub` is (AIRS resolution; the registry draft says a
     relying party MUST NOT establish issuer authority merely by following an untrusted token's `iss`);
  2. refuse unless `iss` equals that authoritative issuer;
  3. take the issuer's signing keys from the issuer lookup (RFC 8414 `jwks_uri`), never from the token;
  4. verify the signature, then the claims (audience, lifetime, clock, tier, confirmation key).

The two lookups are behind our own small interface (`IssuerAuthorityLookup`): this module talks to no network. `FixedIssuerAuthorityLookup` serves tests and offline use; a deployment
plugs in one that asks AIRS resolution (RDAP) and the issuer's RFC 8414 metadata. The token algorithms accepted are ES256, RS256, PS256 and EdDSA (never `none`, never HMAC).
"""
from __future__ import annotations

import abc
import base64
import json
import re
from typing import Any, Dict, Mapping, NamedTuple, Optional, Sequence

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa

ACCEPTED_TOKEN_SIGNATURE_ALGORITHMS = ("ES256", "RS256", "PS256", "EdDSA")
ACCEPTED_TOKEN_TYPE_HEADER_VALUES = ("at+jwt", "application/at+jwt")
VALID_TRUST_TIERS = ("sovereign", "portable", "enclave", "virtual", "declared")
CANONICAL_IDENTIFIER_PATTERN = re.compile(r"urn:aid:[a-z0-9-]+:id-[a-z]{5}(-[a-z]{5}){3}\Z")
PRIVATE_KEY_MEMBER_NAMES_THAT_A_PUBLIC_CONFIRMATION_KEY_MUST_NOT_CARRY = ("d", "p", "q", "dp", "dq", "qi", "oth", "k")
DEFAULT_ALLOWED_CLOCK_SKEW_IN_SECONDS = 30
DEFAULT_MAXIMUM_TOKEN_LIFETIME_IN_SECONDS = 3600

AGENT_CREDENTIAL_REJECTION_REASON_CODES = (
  "token_malformed", "token_algorithm_not_accepted", "token_type_not_accepted", "token_claim_missing_or_invalid", "token_audience_mismatch", "token_expired",
  "token_issued_in_the_future", "token_lifetime_too_long", "issuer_authority_unavailable", "issuer_not_authoritative_for_identifier", "issuer_key_not_found",
  "token_signature_invalid", "token_confirmation_key_invalid", "trust_tier_invalid")


class AgentCredentialRejected(Exception):
  """The access token is not acceptable. `reason_code` is one of AGENT_CREDENTIAL_REJECTION_REASON_CODES; the message never contains the token."""

  def __init__(self, reason_code: str, message: str):
    super().__init__(f"{reason_code}: {message}")
    self.reason_code = reason_code
    self.message = message


class ValidatedAgentCredential(NamedTuple):
  """What a verified access token tells the publisher. Only `validate_access_token_text_or_raise` makes these."""
  canonical_identifier: str
  trust_tier: str
  confirmation_jwk: Mapping[str, Any]
  token_identifier: str
  issuer: str
  expires_at_unix_seconds: int


class IssuerAuthorityLookup(abc.ABC):
  """Our own interface in front of AIRS resolution and RFC 8414 metadata."""

  @abc.abstractmethod
  def resolve_current_authorized_issuer_of_identifier(self, canonical_identifier: str) -> str:
    """The issuer (the `iss` string) that is now authorized to issue credentials for this identifier. Raises AgentCredentialRejected('issuer_authority_unavailable') when it
    cannot be established (unknown identifier, decommissioned identity, resolution unreachable): the publisher then refuses the request."""

  @abc.abstractmethod
  def get_json_web_key_set_of_issuer(self, issuer: str) -> Mapping[str, Any]:
    """The issuer's JWK Set ({"keys": [...]}). Raises AgentCredentialRejected('issuer_authority_unavailable') when it cannot be fetched."""


class FixedIssuerAuthorityLookup(IssuerAuthorityLookup):
  """A lookup from two plain tables: used by tests and by deployments that pin their issuers. `issuer_by_canonical_identifier` may contain the key "*" to name one issuer for
  every identifier (a single-registrar deployment)."""

  def __init__(self, issuer_by_canonical_identifier: Mapping[str, str], json_web_key_set_by_issuer: Mapping[str, Mapping[str, Any]]):
    self._issuer_by_canonical_identifier = dict(issuer_by_canonical_identifier)
    self._json_web_key_set_by_issuer = {issuer: dict(key_set) for issuer, key_set in json_web_key_set_by_issuer.items()}

  def resolve_current_authorized_issuer_of_identifier(self, canonical_identifier: str) -> str:
    issuer = self._issuer_by_canonical_identifier.get(canonical_identifier, self._issuer_by_canonical_identifier.get("*"))
    if issuer is None:
      raise AgentCredentialRejected("issuer_authority_unavailable", "no authorized issuer is known for this identifier")
    return issuer

  def get_json_web_key_set_of_issuer(self, issuer: str) -> Mapping[str, Any]:
    if issuer not in self._json_web_key_set_by_issuer:
      raise AgentCredentialRejected("issuer_authority_unavailable", "no keys are known for this issuer")
    return self._json_web_key_set_by_issuer[issuer]


def _decode_base64url_without_padding_strictly(text: str, description_of_the_value: str) -> bytes:
  if not isinstance(text, str) or re.fullmatch(r"[A-Za-z0-9_-]*", text) is None or len(text) % 4 == 1:
    raise AgentCredentialRejected("token_malformed", f"{description_of_the_value} is not base64url text without padding")
  decoded = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
  if base64.urlsafe_b64encode(decoded).decode("ascii").rstrip("=") != text:
    raise AgentCredentialRejected("token_malformed", f"{description_of_the_value} is not the canonical base64url encoding of its octets")
  return decoded


def _parse_json_object_rejecting_duplicate_member_names(octets: bytes, description_of_the_value: str) -> Dict[str, Any]:
  def reject_duplicates(pairs):
    names = [name for name, _value in pairs]
    if len(set(names)) != len(names):
      raise ValueError("duplicate member name")
    return dict(pairs)
  try:
    document = json.loads(octets.decode("utf-8"), object_pairs_hook=reject_duplicates)
  except (ValueError, UnicodeDecodeError):
    raise AgentCredentialRejected("token_malformed", f"{description_of_the_value} is not a JSON object with distinct member names") from None
  if not isinstance(document, dict):
    raise AgentCredentialRejected("token_malformed", f"{description_of_the_value} is not a JSON object")
  return document


def _decode_json_web_key_integer(text: Any, description_of_the_value: str) -> int:
  if not isinstance(text, str):
    raise AgentCredentialRejected("issuer_key_not_found", f"{description_of_the_value} of an issuer key is not text")
  try:
    return int.from_bytes(_decode_base64url_without_padding_strictly(text, description_of_the_value), "big")
  except AgentCredentialRejected:
    raise AgentCredentialRejected("issuer_key_not_found", f"{description_of_the_value} of an issuer key is not base64url text") from None


def _load_public_key_of_issuer_from_json_web_key(json_web_key: Mapping[str, Any]):
  key_type = json_web_key.get("kty")
  if key_type == "RSA":
    return rsa.RSAPublicNumbers(_decode_json_web_key_integer(json_web_key.get("e"), "e"), _decode_json_web_key_integer(json_web_key.get("n"), "n")).public_key()
  if key_type == "EC" and json_web_key.get("crv") == "P-256":
    try:
      return ec.EllipticCurvePublicNumbers(_decode_json_web_key_integer(json_web_key.get("x"), "x"), _decode_json_web_key_integer(json_web_key.get("y"), "y"),
                                           ec.SECP256R1()).public_key()
    except ValueError:
      raise AgentCredentialRejected("issuer_key_not_found", "an issuer key is not a point of P-256") from None
  if key_type == "OKP" and json_web_key.get("crv") == "Ed25519":
    try:
      return ed25519.Ed25519PublicKey.from_public_bytes(_decode_base64url_without_padding_strictly(json_web_key.get("x"), "x"))
    except (ValueError, AgentCredentialRejected):
      raise AgentCredentialRejected("issuer_key_not_found", "an issuer key is not a valid Ed25519 key") from None
  raise AgentCredentialRejected("issuer_key_not_found", "an issuer key has a key type that tokens may not use")


def _select_issuer_signing_key(json_web_key_set: Mapping[str, Any], key_identifier: Optional[str], algorithm: str) -> Mapping[str, Any]:
  keys = json_web_key_set.get("keys") if isinstance(json_web_key_set, Mapping) else None
  if not isinstance(keys, list):
    raise AgentCredentialRejected("issuer_key_not_found", "the issuer's key set has no keys list")
  expected_key_type = {"ES256": "EC", "RS256": "RSA", "PS256": "RSA", "EdDSA": "OKP"}[algorithm]
  candidates = [key for key in keys if isinstance(key, Mapping) and key.get("kty") == expected_key_type and key.get("use", "sig") == "sig"
                and (key_identifier is None or key.get("kid") == key_identifier)]
  if len(candidates) != 1:
    raise AgentCredentialRejected("issuer_key_not_found", "the issuer must have exactly one signing key that fits the token's algorithm and key identifier (found "
                                  f"{len(candidates)})")
  return candidates[0]


def _verify_token_signature(algorithm: str, public_key, signature: bytes, signed_text: bytes) -> None:
  try:
    if algorithm == "ES256":
      if len(signature) != 64:
        raise InvalidSignature()
      from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
      public_key.verify(encode_dss_signature(int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big")), signed_text, ec.ECDSA(hashes.SHA256()))
    elif algorithm == "RS256":
      public_key.verify(signature, signed_text, padding.PKCS1v15(), hashes.SHA256())
    elif algorithm == "PS256":
      public_key.verify(signature, signed_text, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=hashes.SHA256().digest_size), hashes.SHA256())
    else:
      public_key.verify(signature, signed_text)
  except InvalidSignature:
    raise AgentCredentialRejected("token_signature_invalid", "the token's signature does not verify with the issuer's key") from None


def _require_integer_claim(payload: Mapping[str, Any], claim_name: str) -> int:
  value = payload.get(claim_name)
  if type(value) is not int:
    raise AgentCredentialRejected("token_claim_missing_or_invalid", f"claim {claim_name} is missing or not an integer")
  return value


def _require_non_empty_text_claim(payload: Mapping[str, Any], claim_name: str) -> str:
  value = payload.get(claim_name)
  if not isinstance(value, str) or value == "" or len(value) > 2048:
    raise AgentCredentialRejected("token_claim_missing_or_invalid", f"claim {claim_name} is missing, empty or too long")
  return value


def validate_access_token_text_or_raise(
    access_token_text: str, *, expected_audience: str, issuer_authority_lookup: IssuerAuthorityLookup, now_unix_seconds: int,
    allowed_clock_skew_in_seconds: int = DEFAULT_ALLOWED_CLOCK_SKEW_IN_SECONDS, maximum_token_lifetime_in_seconds: int = DEFAULT_MAXIMUM_TOKEN_LIFETIME_IN_SECONDS) -> ValidatedAgentCredential:
  """Raises AgentCredentialRejected (with a reason code) unless the token is a valid, current, sender-constrained AIRS access token for `expected_audience`."""
  if not isinstance(access_token_text, str) or len(access_token_text) > 16384:
    raise AgentCredentialRejected("token_malformed", "the access token is not text or is longer than 16384 characters")
  segments = access_token_text.split(".")
  if len(segments) != 3:
    raise AgentCredentialRejected("token_malformed", "the access token does not have three segments")
  header = _parse_json_object_rejecting_duplicate_member_names(_decode_base64url_without_padding_strictly(segments[0], "the header"), "the header")
  payload = _parse_json_object_rejecting_duplicate_member_names(_decode_base64url_without_padding_strictly(segments[1], "the payload"), "the payload")
  signature = _decode_base64url_without_padding_strictly(segments[2], "the signature")
  algorithm = header.get("alg")
  if algorithm not in ACCEPTED_TOKEN_SIGNATURE_ALGORITHMS:
    raise AgentCredentialRejected("token_algorithm_not_accepted", "the token's algorithm is not ES256, RS256, PS256 or EdDSA")
  if header.get("typ") not in ACCEPTED_TOKEN_TYPE_HEADER_VALUES:
    raise AgentCredentialRejected("token_type_not_accepted", "the token's typ is not at+jwt")
  if "crit" in header or "jku" in header or "jwk" in header or "x5u" in header or "x5c" in header:
    raise AgentCredentialRejected("token_malformed", "the token's header carries a member that could redirect key selection")
  key_identifier = header.get("kid")
  if key_identifier is not None and not isinstance(key_identifier, str):
    raise AgentCredentialRejected("token_malformed", "the token's kid is not text")

  issuer = _require_non_empty_text_claim(payload, "iss")
  canonical_identifier = _require_non_empty_text_claim(payload, "sub")
  if CANONICAL_IDENTIFIER_PATTERN.match(canonical_identifier) is None:
    raise AgentCredentialRejected("token_claim_missing_or_invalid", "sub is not a canonical identifier")
  authoritative_issuer = issuer_authority_lookup.resolve_current_authorized_issuer_of_identifier(canonical_identifier)
  if issuer != authoritative_issuer:
    raise AgentCredentialRejected("issuer_not_authoritative_for_identifier", "iss is not the issuer that is now authorized for this identifier")
  signing_key = _load_public_key_of_issuer_from_json_web_key(
    _select_issuer_signing_key(issuer_authority_lookup.get_json_web_key_set_of_issuer(authoritative_issuer), key_identifier, algorithm))
  _verify_token_signature(algorithm, signing_key, signature, (segments[0] + "." + segments[1]).encode("ascii"))

  # From here on the payload is the issuer's statement.
  audience = payload.get("aud")
  accepted_audiences = [audience] if isinstance(audience, str) else audience
  if not (isinstance(accepted_audiences, list) and all(isinstance(item, str) for item in accepted_audiences) and expected_audience in accepted_audiences):
    raise AgentCredentialRejected("token_audience_mismatch", "the token was not issued for this publisher")
  expires_at = _require_integer_claim(payload, "exp")
  issued_at = _require_integer_claim(payload, "iat")
  token_identifier = _require_non_empty_text_claim(payload, "jti")
  if "nbf" in payload and now_unix_seconds + allowed_clock_skew_in_seconds < _require_integer_claim(payload, "nbf"):
    raise AgentCredentialRejected("token_issued_in_the_future", "the token is not valid yet")
  if now_unix_seconds - allowed_clock_skew_in_seconds >= expires_at:
    raise AgentCredentialRejected("token_expired", "the token has expired")
  if issued_at > now_unix_seconds + allowed_clock_skew_in_seconds:
    raise AgentCredentialRejected("token_issued_in_the_future", "the token was issued in the future")
  if expires_at - issued_at > maximum_token_lifetime_in_seconds or expires_at <= issued_at:
    raise AgentCredentialRejected("token_lifetime_too_long", "the token's lifetime is not between 1 second and the accepted maximum")
  confirmation = payload.get("cnf")
  confirmation_jwk = confirmation.get("jwk") if isinstance(confirmation, dict) else None
  if not isinstance(confirmation_jwk, dict):
    raise AgentCredentialRejected("token_confirmation_key_invalid", "the token has no cnf.jwk (bearer tokens are never accepted)")
  if any(member in confirmation_jwk for member in PRIVATE_KEY_MEMBER_NAMES_THAT_A_PUBLIC_CONFIRMATION_KEY_MUST_NOT_CARRY):
    raise AgentCredentialRejected("token_confirmation_key_invalid", "cnf.jwk carries private key members")
  agent_claim = payload.get("aid")
  trust_tier = agent_claim.get("trust_tier") if isinstance(agent_claim, dict) else None
  if trust_tier not in VALID_TRUST_TIERS:
    raise AgentCredentialRejected("trust_tier_invalid", "aid.trust_tier is missing or not one of the five tiers")
  return ValidatedAgentCredential(canonical_identifier, trust_tier, dict(confirmation_jwk), token_identifier, issuer, expires_at)


def make_signed_access_token_text_for_tests_and_demonstrations(
    *, issuer: str, audience: str, canonical_identifier: str, trust_tier: str, confirmation_jwk: Mapping[str, Any], issued_at_unix_seconds: int,
    lifetime_in_seconds: int, sign_text_with_issuer_key, algorithm: str = "ES256", key_identifier: Optional[str] = "test-issuer-key-1", token_identifier: str = "test-token-1",
    extra_payload_members: Optional[Mapping[str, Any]] = None, extra_header_members: Optional[Mapping[str, Any]] = None) -> str:
  """Makes a token the way a Registrar would (for tests, demonstrations and the local test Registrar of the reference service). `sign_text_with_issuer_key(signed_text_octets)`
  returns the JWS signature octets (r||s for ES256). Not used by the publisher itself."""
  def encode_segment(document: Mapping[str, Any]) -> str:
    return base64.urlsafe_b64encode(json.dumps(document, separators=(",", ":")).encode("utf-8")).decode("ascii").rstrip("=")
  header: Dict[str, Any] = {"alg": algorithm, "typ": "at+jwt"}
  if key_identifier is not None:
    header["kid"] = key_identifier
  header.update(extra_header_members or {})
  payload: Dict[str, Any] = {"iss": issuer, "sub": canonical_identifier, "aud": audience, "exp": issued_at_unix_seconds + lifetime_in_seconds, "iat": issued_at_unix_seconds,
                             "jti": token_identifier, "cnf": {"jwk": dict(confirmation_jwk)}, "aid": {"trust_tier": trust_tier}}
  payload.update(extra_payload_members or {})
  signed_text = encode_segment(header) + "." + encode_segment(payload)
  return signed_text + "." + base64.urlsafe_b64encode(sign_text_with_issuer_key(signed_text.encode("ascii"))).decode("ascii").rstrip("=")
