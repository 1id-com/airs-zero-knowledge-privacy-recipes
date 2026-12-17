"""The SANDBOX Registrar: it issues AIRS access tokens to anybody, because its signing key is PUBLISHED ON PURPOSE (decision F48).

Why it exists. To try a client library against a real, public List Publisher a developer needs an access token, and a real Registrar (1id.com) gives tokens only to real agents. The reference
service therefore has its own Registrar, which is a sandbox: its ES256 key is derived from the phrase below, so every copy of this library holds the same key and anybody can mint a token
for a test agent. Nothing a sandbox token says is true of any real agent, and a verifier that trusts a list of the sandbox must understand that the list holds test agents only.

What is NOT here: any secret. The phrase and the key are public. Do not use this construction for anything that is not a test.

What the sandbox token looks like to the List Publisher: a token that any real Registrar could have issued (RFC 9068 JWT, ES256, bound to the agent's own proof-of-possession key), so the
whole enrollment path of the publisher (token checks, the signed request, the nonce record) is exercised exactly as it will be with a real Registrar.
"""
from __future__ import annotations

import base64
import hashlib
import secrets
from typing import Any, Dict, Mapping

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from airs_zero_knowledge_privacy_recipes.publisher.agent_credential_validation import FixedIssuerAuthorityLookup, make_signed_access_token_text_for_tests_and_demonstrations

PUBLISHED_PHRASE_FROM_WHICH_THE_SANDBOX_REGISTRAR_KEY_IS_DERIVED = (
  "airs-zero-knowledge-privacy-recipes sandbox registrar signing key, version 1: this phrase and so this key are PUBLIC on purpose, anybody may issue sandbox tokens, nothing issued is true")
SANDBOX_REGISTRAR_KEY_IDENTIFIER = "sandbox-registrar-published-key-1"
PATH_OF_THE_SANDBOX_REGISTRAR_ISSUER_BELOW_THE_PUBLIC_BASE_URL = "/airs-zkpr/sandbox-registrar"
ORDER_OF_THE_GROUP_OF_THE_CURVE_P_256 = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
DEFAULT_LIFETIME_OF_A_SANDBOX_ACCESS_TOKEN_IN_SECONDS = 300
CANONICAL_IDENTIFIER_LETTERS = "abcdefghijklmnopqrstuvwxyz"


def _encode_base64url_text_without_padding(octets: bytes) -> str:
  return base64.urlsafe_b64encode(octets).decode("ascii").rstrip("=")


def _make_the_public_json_web_key_of_an_es256_private_key(private_key: ec.EllipticCurvePrivateKey) -> Dict[str, str]:
  numbers = private_key.public_key().public_numbers()
  return {"kty": "EC", "crv": "P-256", "x": _encode_base64url_text_without_padding(numbers.x.to_bytes(32, "big")), "y": _encode_base64url_text_without_padding(numbers.y.to_bytes(32, "big"))}


def _sign_text_with_an_es256_private_key_and_return_the_raw_r_and_s_octets(private_key: ec.EllipticCurvePrivateKey, text_octets: bytes) -> bytes:
  r_value, s_value = decode_dss_signature(private_key.sign(text_octets, ec.ECDSA(hashes.SHA256())))
  return r_value.to_bytes(32, "big") + s_value.to_bytes(32, "big")


def derive_the_published_private_key_of_the_sandbox_registrar() -> ec.EllipticCurvePrivateKey:
  """The same key in every copy: SHA-256 of the published phrase, reduced into the range 1 .. order-1 of the group of P-256."""
  digest = hashlib.sha256(PUBLISHED_PHRASE_FROM_WHICH_THE_SANDBOX_REGISTRAR_KEY_IS_DERIVED.encode("utf-8")).digest()
  private_value = 1 + int.from_bytes(digest, "big") % (ORDER_OF_THE_GROUP_OF_THE_CURVE_P_256 - 1)
  return ec.derive_private_key(private_value, ec.SECP256R1())


def make_a_new_random_canonical_identifier_text_for_a_sandbox_agent() -> str:
  """urn:aid:global:id-xxxxx-xxxxx-xxxxx-xxxxx with random lower-case letters (26^20 possibilities): for test agents only."""
  groups = ["".join(secrets.choice(CANONICAL_IDENTIFIER_LETTERS) for _ in range(5)) for _ in range(4)]
  return "urn:aid:global:id-" + "-".join(groups)


class SandboxAgentIdentity:
  """A test agent as the List Publisher sees it: a canonical identifier and the proof-of-possession key that the sandbox token is bound to (the agent signs its enrollment request with it).
  The key lives only in this object."""

  def __init__(self, canonical_identifier_text: str = ""):
    self.canonical_identifier = canonical_identifier_text if canonical_identifier_text else make_a_new_random_canonical_identifier_text_for_a_sandbox_agent()
    self._proof_of_possession_private_key = ec.generate_private_key(ec.SECP256R1())
    self.confirmation_jwk = _make_the_public_json_web_key_of_an_es256_private_key(self._proof_of_possession_private_key)

  def sign_signature_base(self, signature_base_octets: bytes) -> bytes:
    return _sign_text_with_an_es256_private_key_and_return_the_raw_r_and_s_octets(self._proof_of_possession_private_key, signature_base_octets)


class SandboxRegistrar:
  """Issues sandbox access tokens and tells the List Publisher whom to believe. `public_base_url` is the one the service is reached under (the issuer string is built from it)."""

  def __init__(self, public_base_url: str):
    if not (isinstance(public_base_url, str) and public_base_url.startswith(("https://", "http://")) and not public_base_url.endswith("/")):
      raise ValueError("public_base_url must be an absolute http(s) URL without a trailing slash")
    self.issuer = public_base_url + PATH_OF_THE_SANDBOX_REGISTRAR_ISSUER_BELOW_THE_PUBLIC_BASE_URL
    self._private_key = derive_the_published_private_key_of_the_sandbox_registrar()
    public_jwk: Dict[str, Any] = dict(_make_the_public_json_web_key_of_an_es256_private_key(self._private_key))
    public_jwk.update({"kid": SANDBOX_REGISTRAR_KEY_IDENTIFIER, "alg": "ES256", "use": "sig"})
    self.json_web_key_set: Mapping[str, Any] = {"keys": [public_jwk]}

  def make_authority_lookup_for_every_identifier(self) -> FixedIssuerAuthorityLookup:
    """The lookup the List Publisher uses: this Registrar is the authority for every identifier (a single-registrar deployment)."""
    return FixedIssuerAuthorityLookup({"*": self.issuer}, {self.issuer: self.json_web_key_set})

  def issue_access_token_text_for_a_sandbox_agent(self, identity: SandboxAgentIdentity, trust_tier: str, issued_at_unix_seconds: int, audience: str,
                                                  lifetime_in_seconds: int = DEFAULT_LIFETIME_OF_A_SANDBOX_ACCESS_TOKEN_IN_SECONDS) -> str:
    return make_signed_access_token_text_for_tests_and_demonstrations(
      issuer=self.issuer, audience=audience, canonical_identifier=identity.canonical_identifier, trust_tier=trust_tier, confirmation_jwk=identity.confirmation_jwk,
      issued_at_unix_seconds=issued_at_unix_seconds, lifetime_in_seconds=lifetime_in_seconds, algorithm="ES256", key_identifier=SANDBOX_REGISTRAR_KEY_IDENTIFIER,
      token_identifier="sandbox-token-" + secrets.token_urlsafe(12),
      sign_text_with_issuer_key=lambda text_octets: _sign_text_with_an_es256_private_key_and_return_the_raw_r_and_s_octets(self._private_key, text_octets))
