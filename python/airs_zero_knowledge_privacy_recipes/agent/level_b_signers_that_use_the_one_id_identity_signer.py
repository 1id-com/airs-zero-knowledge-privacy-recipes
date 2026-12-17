"""The LIBRARY-FACING half of the 1id identity signer adapter for Level B (DECISIONS F58; gate C6.9): it turns the signer of the agent's 1id identity into the signer that the Level B prover takes.

THE PROBLEM. Level B shows a signature by the key that stands behind the agent's list entry. The human's answer to Q5 (DECISIONS F-Q5) is that this key must be the SAME key that signs for the agent's identity
(`urn:aid:...`): the TPM, YubiKey, Secure Enclave or software key that the 1id software already signs with, touchlessly. The prover takes a SIGNER (a function from the 32-octet digest to the signature
octets) and the key's PUBLIC part; the 1id signer takes a MESSAGE and signs its SHA-256 itself. This file bridges the two, and adds the checks that make the bridge safe:

  - the public key is read from the identity's certificate chain (the first certificate, the leaf: the same place and the same rule as the SDK's `sign_challenge`), and a key that Level B cannot use
    (Ed25519, P-384, RSA of another size or exponent) is refused BEFORE anything is signed;
  - the signer of ONE challenge signs only the digest of THAT challenge's Level B message, asks the 1id signer exactly once, and checks the signature under the identity's public key before it hands it on;
    the identity's key is never asked to sign anything else through it;
  - no private key is read here, and no network is used (the Registrar binding of the SDK's `sign_challenge` is not part of Level B: the binding of the key to the list entry is the publisher's rule, F55 (7)).

The module that touches the device is one_id_identity_message_signers.py (standard library only). This one imports it and the library's Level B arithmetic; the `cryptography` package is imported only inside
the function that reads a certificate.
"""
from __future__ import annotations

import hashlib
from typing import Any, Callable, List, Mapping, NamedTuple, Optional

from ..core.hardware_key_arithmetic_for_level_b import (HardwarePublicKeyForLevelB, NAME_OF_THE_P256_HARDWARE_KEY_TYPE, NAME_OF_THE_RSA_2048_HARDWARE_KEY_TYPE, RSA_PUBLIC_EXPONENT,
                                                        compute_the_level_b_signed_message_octets, make_a_p256_hardware_public_key_or_refuse, make_an_rsa_2048_hardware_public_key_or_refuse,
                                                        verify_a_hardware_signature_over_the_challenge_digest)
from ..core.protocol_conventions_and_encodings import decode_challenge_from_wire_text
from .one_id_identity_message_signers import (MessageSignatureOfTheOneIdIdentityKey, NAME_OF_THE_ROUTE_THROUGH_THE_ONE_ID_HELPER_BINARY, NAME_OF_THE_ROUTE_THROUGH_THE_ONE_ID_PYTHON_SDK,
                                              OneIdIdentitySignerRefused, find_the_one_id_credentials_directory_of_this_machine, find_the_one_id_helper_binary_that_is_installed_in_the_credentials_directory,
                                              make_a_message_signer_that_starts_the_one_id_helper_binary, make_a_message_signer_that_uses_the_one_id_python_sdk,
                                              read_the_public_identity_facts_from_the_one_id_credentials_file)

# The short names of the signature schemes (as the 1id SDK names them) that each Level B key type can have: RSASSA-PKCS1-v1_5 with SHA-256, and ECDSA over P-256 with SHA-256.
NAMES_OF_THE_SIGNATURE_SCHEME_BY_LEVEL_B_KEY_TYPE = {NAME_OF_THE_RSA_2048_HARDWARE_KEY_TYPE: "RS256", NAME_OF_THE_P256_HARDWARE_KEY_TYPE: "ES256"}
_PEM_BEGIN_MARKER_OF_A_CERTIFICATE = "-----BEGIN CERTIFICATE-----"
_PEM_END_MARKER_OF_A_CERTIFICATE = "-----END CERTIFICATE-----"


class LevelBPublicKeyOfAOneIdIdentity(NamedTuple):
  """The public key of the leaf certificate of one of the identity's certificate chains, ready for Level B. `leaf_certificate_subject_common_name` is the text of the subject's CN (for the identity
  chain of the Registrar: the identity URN) or None. `sha256_hexadecimal_of_the_leaf_certificate_in_der_form` identifies the certificate."""
  hardware_public_key: HardwarePublicKeyForLevelB
  name_of_the_certificate_chain: str
  leaf_certificate_subject_common_name: Optional[str]
  sha256_hexadecimal_of_the_leaf_certificate_in_der_form: str


class LevelBHardwareKeyArgumentsFromTheOneIdIdentity(NamedTuple):
  """What `create_scoped_nickname_with_hardware_key_presentation` takes for its hardware key, made from the 1id identity of this machine: pass `hardware_key_type_name`, `hardware_public_key` and
  `hardware_signer` as they are, and the same `challenge` text that was given to the function that made this."""
  hardware_key_type_name: str
  hardware_public_key: HardwarePublicKeyForLevelB
  hardware_signer: Callable[[bytes], bytes]
  public_key_reading: LevelBPublicKeyOfAOneIdIdentity
  agent_identity_urn: Optional[str]


# ------------------------------------------------------------------------------------------------------------------------------------ the identity's public key

class _ReadingOfTheLeafOfOneChain(NamedTuple):
  name_of_the_certificate_chain: str
  public_key_info_in_der_form: bytes
  hardware_public_key_or_none_when_level_b_cannot_use_the_key: Optional[HardwarePublicKeyForLevelB]
  description_of_the_key_for_a_refusal: str
  subject_common_name: Optional[str]
  sha256_hexadecimal_of_the_certificate: str


def _read_the_leaf_of_one_certificate_chain_text_or_refuse(name_of_the_chain: str, chain_pem_text: Any) -> _ReadingOfTheLeafOfOneChain:
  from cryptography import x509  # noqa: PLC0415  (only the reading of a certificate needs it)
  from cryptography.exceptions import UnsupportedAlgorithm  # noqa: PLC0415
  from cryptography.hazmat.primitives import serialization  # noqa: PLC0415
  from cryptography.hazmat.primitives.asymmetric import ec, rsa  # noqa: PLC0415
  from cryptography.x509.oid import NameOID  # noqa: PLC0415
  if not isinstance(chain_pem_text, str):
    raise OneIdIdentitySignerRefused("identity_certificate_chain_cannot_be_read", "a certificate chain is not a PEM text")
  start_position = chain_pem_text.find(_PEM_BEGIN_MARKER_OF_A_CERTIFICATE)
  end_position = chain_pem_text.find(_PEM_END_MARKER_OF_A_CERTIFICATE)
  if start_position < 0 or end_position < start_position:
    raise OneIdIdentitySignerRefused("identity_certificate_chain_cannot_be_read", "a certificate chain has no PEM certificate")
  try:
    # the leaf is the FIRST certificate of the chain (oneid/mailpal.py `_extract_public_key_jwk_from_certificate_chain_pem`, oneid/attestation.py `_certificate_chain_leaf_key_verifies_mode1_signature`)
    leaf_certificate = x509.load_pem_x509_certificate(chain_pem_text[start_position:end_position + len(_PEM_END_MARKER_OF_A_CERTIFICATE)].encode("ascii"))
    public_key = leaf_certificate.public_key()
    public_key_info_in_der_form = public_key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    sha256_hexadecimal_of_the_certificate = hashlib.sha256(leaf_certificate.public_bytes(serialization.Encoding.DER)).hexdigest()
    common_names = leaf_certificate.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    subject_common_name = str(common_names[0].value) if common_names else None
  except (ValueError, TypeError, UnicodeError, UnsupportedAlgorithm):
    raise OneIdIdentitySignerRefused("identity_certificate_chain_cannot_be_read", "the first certificate of a chain cannot be parsed") from None
  hardware_public_key: Optional[HardwarePublicKeyForLevelB] = None
  if isinstance(public_key, rsa.RSAPublicKey):
    numbers = public_key.public_numbers()
    description = f"RSA key of {numbers.n.bit_length()} bits with the public exponent {numbers.e}"
    if numbers.n.bit_length() == 2048 and numbers.e == RSA_PUBLIC_EXPONENT:
      hardware_public_key = make_an_rsa_2048_hardware_public_key_or_refuse(numbers.n, numbers.e)
  elif isinstance(public_key, ec.EllipticCurvePublicKey):
    description = f"EC key of the curve {public_key.curve.name}"
    if isinstance(public_key.curve, ec.SECP256R1):
      ec_numbers = public_key.public_numbers()
      hardware_public_key = make_a_p256_hardware_public_key_or_refuse(ec_numbers.x, ec_numbers.y)
  else:
    description = f"key of the kind {type(public_key).__name__}"
  return _ReadingOfTheLeafOfOneChain(name_of_the_chain, public_key_info_in_der_form, hardware_public_key, description, subject_common_name, sha256_hexadecimal_of_the_certificate)


def read_the_level_b_public_key_of_the_one_id_identity_or_refuse(
    certificate_chain_pem_texts_by_name: Mapping[str, str], name_of_the_chain_to_use: Optional[str] = None) -> LevelBPublicKeyOfAOneIdIdentity:
  """The public key of the leaf certificate of the identity's chain. The 1id SDK keeps the identity chain and, after a recovery or a device addition, one chain per device (the leaves can differ): when
  the chains hold more than one DISTINCT leaf key and the caller names none, the answer is `identity_key_is_ambiguous`. A leaf key that Level B cannot use (Ed25519, P-384, RSA of another size or of
  another exponent than 65537) is `identity_key_type_is_not_supported_by_level_b`; nothing has been signed at that point."""
  if not isinstance(certificate_chain_pem_texts_by_name, Mapping) or not certificate_chain_pem_texts_by_name:
    raise OneIdIdentitySignerRefused("no_identity_certificate_chain_is_stored", "the credentials hold no identity certificate chain, so the identity's public key is not known")
  if name_of_the_chain_to_use is not None and name_of_the_chain_to_use not in certificate_chain_pem_texts_by_name:
    raise OneIdIdentitySignerRefused("named_certificate_chain_does_not_exist", "there is no certificate chain with the name that was asked for")
  names_of_the_chains_to_read = [name_of_the_chain_to_use] if name_of_the_chain_to_use is not None else sorted(certificate_chain_pem_texts_by_name)
  readings = [_read_the_leaf_of_one_certificate_chain_text_or_refuse(name, certificate_chain_pem_texts_by_name[name]) for name in names_of_the_chains_to_read]
  distinct_readings: List[_ReadingOfTheLeafOfOneChain] = []
  for reading in readings:
    if all(reading.public_key_info_in_der_form != kept.public_key_info_in_der_form for kept in distinct_readings):
      distinct_readings.append(reading)
  if len(distinct_readings) > 1:
    raise OneIdIdentitySignerRefused("identity_key_is_ambiguous", f"the certificate chains hold {len(distinct_readings)} different leaf keys; name the chain to use")
  chosen = distinct_readings[0]
  if chosen.hardware_public_key_or_none_when_level_b_cannot_use_the_key is None:
    raise OneIdIdentitySignerRefused("identity_key_type_is_not_supported_by_level_b", f"the leaf key of the identity is a {chosen.description_of_the_key_for_a_refusal}; Level B takes RSA-2048 (exponent 65537) and P-256")
  return LevelBPublicKeyOfAOneIdIdentity(
    chosen.hardware_public_key_or_none_when_level_b_cannot_use_the_key, chosen.name_of_the_certificate_chain, chosen.subject_common_name, chosen.sha256_hexadecimal_of_the_certificate)


# ------------------------------------------------------------------------------------------------------------------------------------------- the digest signer

class LevelBDigestSignerOfExactlyOneChallengeThatAsksTheOneIdIdentitySignerOnce:
  """The `hardware_signer` of ONE Level B presentation. Called by the prover with the 32-octet digest of the Level B message of the challenge, it: refuses any digest but that one (the 1id signer is not
  asked); refuses to be used a second time; asks the 1id signer to sign the MESSAGE of the challenge (the 1id signers hash inside, so the message and not the digest is handed over); checks that the
  signature scheme is the one of the identity's key type; checks the signature under the identity's public key; and only then returns the signature octets. A refusal is an
  OneIdIdentitySignerRefused whose `reason_code` is also kept in `reason_code_of_the_last_refusal` (the prover reports only the class name of what a signer raised)."""

  def __init__(self, message_signer: Callable[[bytes], MessageSignatureOfTheOneIdIdentityKey], hardware_public_key: HardwarePublicKeyForLevelB, challenge_field_element: int):
    if not callable(message_signer):
      raise TypeError("message_signer must be a function from the message octets to a MessageSignatureOfTheOneIdIdentityKey")
    if not isinstance(hardware_public_key, HardwarePublicKeyForLevelB):
      raise TypeError("hardware_public_key must be a HardwarePublicKeyForLevelB")
    self._message_signer = message_signer
    self._hardware_public_key = hardware_public_key
    self.message_octets_of_this_challenge = compute_the_level_b_signed_message_octets(challenge_field_element)
    self.digest_octets_of_this_challenge = hashlib.sha256(self.message_octets_of_this_challenge).digest()
    self.number_of_times_the_one_id_identity_signer_was_asked = 0
    self.reason_code_of_the_last_refusal: Optional[str] = None
    self.record_of_the_signature_that_was_returned: Optional[MessageSignatureOfTheOneIdIdentityKey] = None

  def __call__(self, digest_octets: Any) -> bytes:
    try:
      return self._sign_once_after_every_check_or_refuse(digest_octets)
    except OneIdIdentitySignerRefused as refusal:
      self.reason_code_of_the_last_refusal = refusal.reason_code
      raise

  def _sign_once_after_every_check_or_refuse(self, digest_octets: Any) -> bytes:
    if type(digest_octets) is not bytes:
      raise OneIdIdentitySignerRefused("digest_is_not_a_bytes_value", "the digest that the prover hands to the signer is not a bytes value")
    if digest_octets != self.digest_octets_of_this_challenge:
      raise OneIdIdentitySignerRefused("digest_is_not_the_level_b_digest_of_this_challenge", "this signer signs the Level B message of its own challenge only; the 1id identity signer was not asked")
    if self.number_of_times_the_one_id_identity_signer_was_asked >= 1:
      raise OneIdIdentitySignerRefused("this_digest_signer_signs_only_once", "this signer has already asked the 1id identity signer; make a new one for a new challenge")
    self.number_of_times_the_one_id_identity_signer_was_asked += 1
    message_signature = self._message_signer(self.message_octets_of_this_challenge)
    if not isinstance(message_signature, MessageSignatureOfTheOneIdIdentityKey):
      raise OneIdIdentitySignerRefused("message_signer_returned_something_else", "the message signer did not return a MessageSignatureOfTheOneIdIdentityKey")
    expected_scheme_short_name = NAMES_OF_THE_SIGNATURE_SCHEME_BY_LEVEL_B_KEY_TYPE[self._hardware_public_key.key_type_name]
    reported_scheme_short_name = message_signature.signature_scheme_short_name_or_none_when_not_reported
    if reported_scheme_short_name is not None and reported_scheme_short_name != expected_scheme_short_name:
      raise OneIdIdentitySignerRefused("signature_scheme_does_not_match_the_identity_key_type", f"the 1id signer reported the scheme {reported_scheme_short_name!r} but the key needs {expected_scheme_short_name!r}")
    if not verify_a_hardware_signature_over_the_challenge_digest(self._hardware_public_key, self.digest_octets_of_this_challenge, message_signature.signature_octets):
      raise OneIdIdentitySignerRefused("identity_signature_does_not_verify_under_the_identity_public_key", "the signature of the 1id signer is not valid for the identity's public key on this challenge")
    self.record_of_the_signature_that_was_returned = message_signature
    return message_signature.signature_octets


def make_a_level_b_digest_signer_for_one_challenge_that_asks_the_one_id_identity_signer(
    message_signer: Callable[[bytes], MessageSignatureOfTheOneIdIdentityKey], hardware_public_key: HardwarePublicKeyForLevelB,
    challenge: str) -> LevelBDigestSignerOfExactlyOneChallengeThatAsksTheOneIdIdentitySignerOnce:
  """`challenge` is the wire text (`0x` and 64 hexadecimal digits) that is also given to the recipe function."""
  try:
    challenge_field_element = decode_challenge_from_wire_text(challenge)
  except (ValueError, TypeError):
    raise OneIdIdentitySignerRefused("challenge_is_not_a_canonical_nonzero_field_element_in_wire_form", "the challenge is not in the wire form of a canonical nonzero field element") from None
  return LevelBDigestSignerOfExactlyOneChallengeThatAsksTheOneIdIdentitySignerOnce(message_signer, hardware_public_key, challenge_field_element)


def make_the_hardware_key_arguments_of_a_level_b_presentation_from_the_one_id_identity_of_this_machine(
    challenge: str, route_name: str = NAME_OF_THE_ROUTE_THROUGH_THE_ONE_ID_PYTHON_SDK, helper_binary_path: Any = None, signing_device_type: Optional[str] = None,
    piv_serial_number: Optional[int] = None, credentials_directory: Any = None, name_of_the_chain_to_use: Optional[str] = None,
    expected_helper_sha256_hexadecimal: Optional[str] = None) -> LevelBHardwareKeyArgumentsFromTheOneIdIdentity:
  """One call for an agent: reads the identity's public facts (no secret), takes the leaf key of its certificate chain, and makes the signer of this challenge for the chosen route. Route `sdk` needs the
  `oneid` Python package and signs with the identity's enrolled local device (or `signing_device_type`); route `helper` starts the helper program (`helper_binary_path`, or the one that the SDK installed in
  the credentials directory) for the TPM key (`tpm`, the default) or the YubiKey (`piv`)."""
  if route_name == NAME_OF_THE_ROUTE_THROUGH_THE_ONE_ID_PYTHON_SDK and credentials_directory is not None:
    # The `oneid` package reads the credentials of ITS OWN credentials directory (the one that `find_the_one_id_credentials_directory_of_this_machine` names: XDG_CONFIG_HOME or APPDATA decide it) and
    # has no parameter for another. If the public key were read from another directory than the one that the SDK signs for, the identity that signs and the identity whose key is shown would differ;
    # the signature check would still refuse it, but only after the SDK had been asked. So the combination is refused here. (`type(...)` turns the given text into the same kind of path as the default one.)
    directory_that_the_sdk_uses = find_the_one_id_credentials_directory_of_this_machine()
    if type(directory_that_the_sdk_uses)(credentials_directory) != directory_that_the_sdk_uses:
      raise OneIdIdentitySignerRefused("credentials_directory_is_not_the_one_that_the_sdk_uses", "route `sdk` signs through the `oneid` package, which reads its own credentials directory: use route `helper`, or leave `credentials_directory` out")
  facts = read_the_public_identity_facts_from_the_one_id_credentials_file(credentials_directory)
  public_key_reading = read_the_level_b_public_key_of_the_one_id_identity_or_refuse(facts["certificate_chain_pem_texts_by_name"], name_of_the_chain_to_use)
  if route_name == NAME_OF_THE_ROUTE_THROUGH_THE_ONE_ID_PYTHON_SDK:
    message_signer = make_a_message_signer_that_uses_the_one_id_python_sdk(signing_device_type, piv_serial_number)
  elif route_name == NAME_OF_THE_ROUTE_THROUGH_THE_ONE_ID_HELPER_BINARY:
    chosen_helper_binary_path = helper_binary_path if helper_binary_path is not None else find_the_one_id_helper_binary_that_is_installed_in_the_credentials_directory(credentials_directory)
    chosen_device_type = signing_device_type if signing_device_type is not None else (facts["local_signing_device_type"] or "tpm")
    message_signer = make_a_message_signer_that_starts_the_one_id_helper_binary(
      chosen_helper_binary_path, chosen_device_type, piv_serial_number, expected_helper_sha256_hexadecimal=expected_helper_sha256_hexadecimal)
  else:
    raise OneIdIdentitySignerRefused("route_name_is_unknown", "the route is `sdk` or `helper`")
  digest_signer = make_a_level_b_digest_signer_for_one_challenge_that_asks_the_one_id_identity_signer(message_signer, public_key_reading.hardware_public_key, challenge)
  return LevelBHardwareKeyArgumentsFromTheOneIdIdentity(
    public_key_reading.hardware_public_key.key_type_name, public_key_reading.hardware_public_key, digest_signer, public_key_reading, facts["agent_identity_urn"])
