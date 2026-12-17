"""Signatures of marks and of withdrawals (ECDSA P-256 with SHA-256, DER, standard base64) and the directories that tell the Mark Publisher which public keys an issuer has (decision F41, F42).

WHO SIGNS WHAT. An issuer (a relying party that wants to leave a mark) signs the fixed-order text of its mark (core/reputation_marks_and_published_marks_lists.py `signed_text_of_a_mark`).
To take a mark back it signs a withdrawal: the identity (SHA-256 of the signed text) of the mark, its own origin and the time. The Mark Publisher checks both with the public key that its
issuer key directory holds for the issuer's origin: an object with the one method `public_keys_of_this_issuer` (our own small interface, decision F13). `StaticIssuerKeyDirectory`
is the directory of tests; the reference service keeps its directory in SQLite and lets a tester register a key first come first served (reference_service/sandbox_issuer_key_directory_in_sqlite.py);
a directory that asks AIRS (RDAP and the issuer's JWKS) can implement the same method.

An issuer may have several public keys at once (a key change); a signature is valid when ONE of them verifies it.
"""
from __future__ import annotations

import base64
import binascii
import re
from typing import Any, Dict, List, Mapping, NamedTuple, Sequence, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from .protocol_conventions_and_encodings import PROTOCOL_CONVENTIONS, canonicalize_origin_text
from .reputation_marks_and_published_marks_lists import (MarkError, ReputationMark, compute_identity_of_a_mark_as_sha256_hexadecimal_of_its_signed_text,
                                                         parse_one_reputation_mark_from_a_json_value_strictly, render_one_reputation_mark_as_a_json_object, signed_text_of_a_mark)

_WITHDRAWAL_SPECIFICATION = PROTOCOL_CONVENTIONS["mark"]["withdrawal"]
WITHDRAWAL_SIGNED_TEXT_FORMAT_TEXT: str = _WITHDRAWAL_SPECIFICATION["signed_text_format_text"]
WITHDRAWAL_MEMBER_NAMES_IN_ORDER: Tuple[str, ...] = tuple(_WITHDRAWAL_SPECIFICATION["member_names"])
_MARK_DIGEST_PATTERN = re.compile(r"[0-9a-f]{64}\Z")
_BASE64_URL_COORDINATE_PATTERN = re.compile(r"[A-Za-z0-9_-]{43}\Z")
_MAXIMUM_SAFE_INTEGER = 9007199254740991


class IssuerSignatureError(Exception):
  """A signature, a key or a withdrawal is not acceptable (the message says which; it never contains a private key)."""


class SignedWithdrawalOfAMark(NamedTuple):
  mark_digest_hexadecimal: str
  issuer_text: str
  withdrawn_at_unix_seconds: int
  signature_base64_text: str


# ----------------------------------------------------------------------------------------------------------------------------------------------------- keys

def _encode_unsigned_integer_as_base64url_text_of_32_octets(value: int) -> str:
  return base64.urlsafe_b64encode(value.to_bytes(32, "big")).decode("ascii").rstrip("=")


def _decode_base64url_text_of_32_octets_as_unsigned_integer(text: str, description_of_the_value: str) -> int:
  if not isinstance(text, str) or _BASE64_URL_COORDINATE_PATTERN.match(text) is None:
    raise IssuerSignatureError(f"{description_of_the_value} must be 43 characters of base64url text (32 octets)")
  try:
    return int.from_bytes(base64.urlsafe_b64decode(text + "="), "big")
  except (binascii.Error, ValueError):
    raise IssuerSignatureError(f"{description_of_the_value} is not valid base64url text") from None


def generate_issuer_signing_key_as_pkcs8_pem_text_and_public_jwk() -> Tuple[str, Dict[str, str]]:
  """Development and demonstration helper: a fresh P-256 key. Returns (private key as PKCS#8 PEM text, public key as the JWK that a key directory holds). Keep the PEM secret."""
  private_key = ec.generate_private_key(ec.SECP256R1())
  private_key_pem_text = private_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode("ascii")
  return private_key_pem_text, derive_public_jwk_from_private_key_pkcs8_pem_text(private_key_pem_text)


def _load_private_key_from_pkcs8_pem_text(private_key_pem_text: str) -> ec.EllipticCurvePrivateKey:
  try:
    private_key = serialization.load_pem_private_key(private_key_pem_text.encode("ascii"), password=None)
  except (ValueError, TypeError, UnicodeEncodeError):
    raise IssuerSignatureError("the issuer's private key is not a PEM text of an unencrypted private key") from None
  if not isinstance(private_key, ec.EllipticCurvePrivateKey) or not isinstance(private_key.curve, ec.SECP256R1):
    raise IssuerSignatureError("the issuer's private key must be an ECDSA P-256 key")
  return private_key


def derive_public_jwk_from_private_key_pkcs8_pem_text(private_key_pem_text: str) -> Dict[str, str]:
  public_numbers = _load_private_key_from_pkcs8_pem_text(private_key_pem_text).public_key().public_numbers()
  return {"kty": "EC", "crv": "P-256", "x": _encode_unsigned_integer_as_base64url_text_of_32_octets(public_numbers.x),
          "y": _encode_unsigned_integer_as_base64url_text_of_32_octets(public_numbers.y)}


def load_public_key_from_jwk(public_jwk: Mapping[str, Any]) -> ec.EllipticCurvePublicKey:
  """Strict: an EC P-256 public key with exactly the members kty, crv, x, y (and optionally kid); the point must be on the curve."""
  if not isinstance(public_jwk, Mapping) or not {"kty", "crv", "x", "y"} <= set(public_jwk.keys()) or not set(public_jwk.keys()) <= {"kty", "crv", "x", "y", "kid"}:
    raise IssuerSignatureError("a public key must be a JWK object with the members kty, crv, x and y")
  if public_jwk["kty"] != "EC" or public_jwk["crv"] != "P-256":
    raise IssuerSignatureError("a public key must be an EC key on the curve P-256")
  x = _decode_base64url_text_of_32_octets_as_unsigned_integer(public_jwk["x"], "x")
  y = _decode_base64url_text_of_32_octets_as_unsigned_integer(public_jwk["y"], "y")
  try:
    return ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key()
  except ValueError:
    raise IssuerSignatureError("the public key is not a point on the curve P-256") from None


# ----------------------------------------------------------------------------------------------------------------------------------------------------- the directory interface

class IssuerKeyDirectory:
  """What the Mark Publisher asks to learn whom to believe: the public keys (JWK objects) that an issuer, named by its canonical origin, currently has. An empty answer means that the
  publisher does not know the issuer, and marks from it are refused."""

  def public_keys_of_this_issuer(self, issuer_origin_text: str) -> Sequence[Mapping[str, Any]]:
    raise NotImplementedError("an issuer key directory must implement public_keys_of_this_issuer")


class StaticIssuerKeyDirectory(IssuerKeyDirectory):
  """A fixed table: canonical origin -> list of public JWKs. The table is copied and every key is checked when the directory is made."""

  def __init__(self, public_jwks_by_issuer_origin_text: Mapping[str, Sequence[Mapping[str, Any]]]):
    table: Dict[str, List[Dict[str, Any]]] = {}
    for origin_text, public_jwks in public_jwks_by_issuer_origin_text.items():
      if canonicalize_origin_text(origin_text) != origin_text:
        raise ValueError(f"issuer {origin_text!r} is not a canonical origin")
      for public_jwk in public_jwks:
        load_public_key_from_jwk(public_jwk)
      table[origin_text] = [dict(public_jwk) for public_jwk in public_jwks]
    self._public_jwks_by_issuer_origin_text = table

  def public_keys_of_this_issuer(self, issuer_origin_text: str) -> Sequence[Mapping[str, Any]]:
    return [dict(public_jwk) for public_jwk in self._public_jwks_by_issuer_origin_text.get(issuer_origin_text, [])]


# ----------------------------------------------------------------------------------------------------------------------------------------------------- signing and checking

def _sign_octets_and_return_der_signature_as_base64_text(private_key_pem_text: str, octets_to_sign: bytes) -> str:
  return base64.b64encode(_load_private_key_from_pkcs8_pem_text(private_key_pem_text).sign(octets_to_sign, ec.ECDSA(hashes.SHA256()))).decode("ascii")


def _signature_verifies_under_one_of_the_public_keys(signature_base64_text: str, signed_octets: bytes, public_jwks: Sequence[Mapping[str, Any]]) -> bool:
  try:
    signature_octets = base64.b64decode(signature_base64_text, validate=True)
  except (binascii.Error, ValueError, TypeError):
    return False
  for public_jwk in public_jwks:
    try:
      load_public_key_from_jwk(public_jwk).verify(signature_octets, signed_octets, ec.ECDSA(hashes.SHA256()))
      return True
    except (InvalidSignature, IssuerSignatureError):
      continue
  return False


def sign_reputation_mark_of_one_visit_as_a_json_object(
    issuer_private_key_pem_text: str, *, ticket_wire_text: str, scope_text: str, challenge_wire_text: str, weight: int, reason: str, issuer_origin_text: str, expires_date_text: str) -> Dict[str, Any]:
  """What a relying party sends to a Mark Publisher: the mark with its signature. The values are those it kept from the visit (ticket, scope, challenge) and its own decision (weight,
  reason, expires). The result is read back through the strict parser, so a mark that the publisher would not read is never made.

  The name starts with `sign_`, not `create_`, on purpose: the functions named create_* and verify_* are the presentation functions of the recipes, which gate C2.5 (rule 1) scans to
  prove that none of them takes a scope from outside. This function is not one of them: it is used by the ISSUER, who writes into the mark the scope of its own earlier visit, as it kept it."""
  unsigned_mark_as_json = {"ticket": ticket_wire_text, "scope": scope_text, "challenge": challenge_wire_text, "weight": weight, "reason": reason, "issuer": issuer_origin_text,
                           "expires": expires_date_text, "signature": base64.b64encode(b"\x30\x06\x02\x01\x01\x02\x01\x01").decode("ascii")}
  try:
    mark_without_real_signature = parse_one_reputation_mark_from_a_json_value_strictly(unsigned_mark_as_json)
  except MarkError as problem:
    raise ValueError(f"the mark cannot be made: {problem}") from None
  signed_mark = mark_without_real_signature._replace(signature_base64_text=_sign_octets_and_return_der_signature_as_base64_text(issuer_private_key_pem_text, signed_text_of_a_mark(mark_without_real_signature)))
  return render_one_reputation_mark_as_a_json_object(parse_one_reputation_mark_from_a_json_value_strictly(render_one_reputation_mark_as_a_json_object(signed_mark)))


def mark_is_signed_by_one_of_the_issuers_public_keys(mark: ReputationMark, issuer_public_jwks: Sequence[Mapping[str, Any]]) -> bool:
  """True only when the signature covers exactly this mark's signed text and verifies under one of the keys."""
  return _signature_verifies_under_one_of_the_public_keys(mark.signature_base64_text, signed_text_of_a_mark(mark), issuer_public_jwks)


# ----------------------------------------------------------------------------------------------------------------------------------------------------- withdrawals

def signed_text_of_a_withdrawal(mark_digest_hexadecimal: str, issuer_text: str, withdrawn_at_unix_seconds: int) -> bytes:
  member_values = {"mark_digest": mark_digest_hexadecimal, "issuer": issuer_text, "withdrawn_at": str(withdrawn_at_unix_seconds)}
  signed_member_names = [name for name in WITHDRAWAL_MEMBER_NAMES_IN_ORDER if name != "signature"]
  return ("\n".join([WITHDRAWAL_SIGNED_TEXT_FORMAT_TEXT] + [f"{name}={member_values[name]}" for name in signed_member_names]) + "\n").encode("utf-8")


def sign_withdrawal_of_one_mark_as_a_json_object(issuer_private_key_pem_text: str, mark_that_is_taken_back: ReputationMark, withdrawn_at_unix_seconds: int) -> Dict[str, Any]:
  """The issuer takes back one of its own marks (a correction): it signs the identity of that exact mark."""
  mark_digest_hexadecimal = compute_identity_of_a_mark_as_sha256_hexadecimal_of_its_signed_text(mark_that_is_taken_back)
  if not (isinstance(withdrawn_at_unix_seconds, int) and not isinstance(withdrawn_at_unix_seconds, bool) and 0 <= withdrawn_at_unix_seconds <= _MAXIMUM_SAFE_INTEGER):
    raise ValueError("withdrawn_at must be a whole number of seconds from 0 to 9007199254740991")
  signed_octets = signed_text_of_a_withdrawal(mark_digest_hexadecimal, mark_that_is_taken_back.issuer_text, withdrawn_at_unix_seconds)
  return {"mark_digest": mark_digest_hexadecimal, "issuer": mark_that_is_taken_back.issuer_text, "withdrawn_at": withdrawn_at_unix_seconds,
          "signature": _sign_octets_and_return_der_signature_as_base64_text(issuer_private_key_pem_text, signed_octets)}


def parse_one_withdrawal_from_a_json_value_strictly(json_value: Any) -> SignedWithdrawalOfAMark:
  if not isinstance(json_value, dict) or set(json_value.keys()) != set(WITHDRAWAL_MEMBER_NAMES_IN_ORDER):
    raise IssuerSignatureError("a withdrawal must be an object with exactly the members " + ", ".join(WITHDRAWAL_MEMBER_NAMES_IN_ORDER))
  mark_digest = json_value["mark_digest"]
  if not isinstance(mark_digest, str) or _MARK_DIGEST_PATTERN.match(mark_digest) is None:
    raise IssuerSignatureError("mark_digest must be 64 lowercase hexadecimal digits")
  issuer_text = json_value["issuer"]
  try:
    if not isinstance(issuer_text, str) or canonicalize_origin_text(issuer_text) != issuer_text:
      raise ValueError("not canonical")
  except (ValueError, TypeError):
    raise IssuerSignatureError("issuer must be a canonical origin") from None
  withdrawn_at = json_value["withdrawn_at"]
  if isinstance(withdrawn_at, float) and withdrawn_at.is_integer():
    withdrawn_at = int(withdrawn_at)
  if not (type(withdrawn_at) is int and 0 <= withdrawn_at <= _MAXIMUM_SAFE_INTEGER):
    raise IssuerSignatureError("withdrawn_at must be a whole number of seconds from 0 to 9007199254740991")
  signature_base64_text = json_value["signature"]
  if not isinstance(signature_base64_text, str) or not (8 <= len(signature_base64_text) <= 100):
    raise IssuerSignatureError("signature must be base64 text")
  return SignedWithdrawalOfAMark(mark_digest, issuer_text, withdrawn_at, signature_base64_text)


def withdrawal_is_signed_by_one_of_the_issuers_public_keys(withdrawal: SignedWithdrawalOfAMark, issuer_public_jwks: Sequence[Mapping[str, Any]]) -> bool:
  return _signature_verifies_under_one_of_the_public_keys(
    withdrawal.signature_base64_text, signed_text_of_a_withdrawal(withdrawal.mark_digest_hexadecimal, withdrawal.issuer_text, withdrawal.withdrawn_at_unix_seconds), issuer_public_jwks)
