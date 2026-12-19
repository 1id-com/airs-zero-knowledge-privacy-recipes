"""The sealing backend that seals an agent's per-list secrets to THE KEY THAT SIGNS THE AGENT'S 1ID IDENTITY (DECISIONS F63; contract RC-16; gate C8.8; the human's answer to Q5).

WHY. The human's answer to Q5 is that the key that signs `urn:aid:...` must be the same key that the privacy routines use, so that no second key, PIN or file has to be looked after: the 1id software already signs
with the TPM, the YubiKey, the Secure Enclave or the software key of the identity, touchlessly and without an administrator right. Level B (C6.9) uses that key to SIGN a challenge. This backend uses it to SEAL
the secret of a list: the sealed file can be opened again only by asking the same key for the same signature.

HOW. To seal the secret of list L: a fresh salt of 32 octets is drawn; the identity key signs the message `label || 0x00 || list name || 0x00 || salt` (the label is spec/protocol_conventions.json
agent_secret_vault.one_id_identity_signature_backend); the sealing key is HKDF-SHA-256 of the signature; the secret is sealed with AES-256-GCM under it. RSASSA-PKCS1-v1_5 is DETERMINISTIC (one valid signature
for a key and a message), so signing the same message again on a later day gives the same signature and so the same sealing key. The sealed file holds the salt, the nonce, the ciphertext and the SHA-256 of the
identity's public key, and NO signature and NO key. A key whose signatures are not deterministic (ECDSA: the P-256 keys of a YubiKey PIV slot and of the Secure Enclave) cannot seal this way: the backend refuses
such a key when it is made, and it also asks the signer TWICE when it seals and refuses unless both answers are the same, valid signature. Those machines use the software key file backend.

WHAT IT TAKES. The SAME message signer that the Level B adapter takes (a function from the message octets to a MessageSignatureOfTheOneIdIdentityKey: route `sdk`, route `helper`, or a function of your own),
and the identity's RSA-2048 public key (from the leaf of the identity's certificate chain, read by the Level B adapter's reader). No device code is written here. The signer is asked ONLY for the sealing message of
a list; nothing here lets a caller choose the message.

WHAT IT NEVER DOES. It never keeps a signature or a derived key after the call that needed it (Python cannot overwrite them in memory: the honest limit), never writes either of them to a file, never puts a
secret, a signature or a key into an error text, and never imports the `oneid` package (the signer that the caller hands over may).

HONEST LIMIT: see spec/protocol_conventions.json agent_secret_vault.one_id_identity_signature_backend.honest_limit (a program that can run as the user can ask the signer for the sealing signature and so open
the sealed file; a PIN or touch policy of the device protects against that and is the device's setting).
"""
from __future__ import annotations

import base64
import hashlib
import os
import re
from typing import Any, Callable, Dict, Mapping, Optional

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from ..core.hardware_key_arithmetic_for_level_b import (HardwarePublicKeyForLevelB, NAME_OF_THE_RSA_2048_HARDWARE_KEY_TYPE, RSA_PUBLIC_EXPONENT,
                                                        verify_a_hardware_signature_over_the_challenge_digest)
from ..core.protocol_conventions_and_encodings import PROTOCOL_CONVENTIONS
from .level_b_signers_that_use_the_one_id_identity_signer import read_the_level_b_public_key_of_the_one_id_identity_or_refuse
from .one_id_identity_message_signers import (MessageSignatureOfTheOneIdIdentityKey, NAME_OF_THE_ROUTE_THROUGH_THE_ONE_ID_HELPER_BINARY, NAME_OF_THE_ROUTE_THROUGH_THE_ONE_ID_PYTHON_SDK,
                                              OneIdIdentitySignerRefused, find_the_one_id_credentials_directory_of_this_machine,
                                              find_the_one_id_helper_binary_that_is_installed_in_the_credentials_directory, make_a_message_signer_that_starts_the_one_id_helper_binary,
                                              make_a_message_signer_that_uses_the_one_id_python_sdk, read_the_public_identity_facts_from_the_one_id_credentials_file)
from .per_list_secret_vault import require_valid_list_name
from .secret_sealing_backends import (SECRET_PLAINTEXT_OCTETS, SealedSecretCannotBeOpened, SecretSealingBackend, build_associated_data_octets_binding_a_sealed_secret_to_its_backend_and_list,
                                      decode_standard_base64_text_strictly)

_BACKEND_SPECIFICATION = PROTOCOL_CONVENTIONS["agent_secret_vault"]["one_id_identity_signature_backend"]
ONE_ID_IDENTITY_SIGNATURE_BACKEND_IDENTIFIER: str = _BACKEND_SPECIFICATION["identifier"]
SEALING_MESSAGE_LABEL_OCTETS_FOLLOWED_BY_ONE_ZERO_OCTET: bytes = _BACKEND_SPECIFICATION["sealing_message_label_text"].encode("utf-8") + b"\x00"
SALT_OCTETS: int = int(_BACKEND_SPECIFICATION["salt_octets"])
_SEALING_KEY_OCTETS: int = int(_BACKEND_SPECIFICATION["key_octets"])
_NONCE_OCTETS: int = int(_BACKEND_SPECIFICATION["nonce_octets"])
_TAG_OCTETS: int = int(_BACKEND_SPECIFICATION["tag_octets"])
NAME_OF_THE_SIGNATURE_SCHEME_THAT_SEALS = "RS256"
NAMES_OF_THE_MEMBERS_THAT_THIS_BACKEND_WRITES = ("ciphertext_and_tag_base64", "identity_public_key_sha256_hexadecimal", "nonce_base64", "salt_base64")
_PATTERN_OF_A_SHA256_HEXADECIMAL_TEXT = re.compile(r"[0-9a-f]{64}\Z")
# DER of the AlgorithmIdentifier of rsaEncryption: SEQUENCE { OBJECT IDENTIFIER 1.2.840.113549.1.1.1, NULL } (RFC 8017 appendix A.1).
_DER_OCTETS_OF_THE_ALGORITHM_IDENTIFIER_OF_RSA_ENCRYPTION = bytes.fromhex("300d06092a864886f70d0101010500")


class OneIdIdentitySealingRefused(SealedSecretCannotBeOpened):
  """This backend refuses to seal or to open, for a named reason. `reason_code` is a short stable word; the message never contains a secret, a signature or a key. It is a SealedSecretCannotBeOpened, so
  code that catches the vault's one exception for an unopenable file catches this too; the reason codes of a signer that refused (OneIdIdentitySignerRefused) are passed on unchanged."""

  def __init__(self, reason_code: str, safe_message: str):
    super().__init__(f"{reason_code}: {safe_message}")
    self.reason_code = reason_code
    self.safe_message = safe_message


# ------------------------------------------------------------------------------------------------------------------------------------------- the public key hash

def _encode_one_der_element(tag_octet: int, content_octets: bytes) -> bytes:
  length = len(content_octets)
  if length < 0x80:
    length_octets = bytes([length])
  else:
    length_as_octets = length.to_bytes((length.bit_length() + 7) // 8, "big")
    length_octets = bytes([0x80 | len(length_as_octets)]) + length_as_octets
  return bytes([tag_octet]) + length_octets + content_octets


def _encode_a_non_negative_integer_as_a_der_integer(value: int) -> bytes:
  octets = value.to_bytes(max(1, (value.bit_length() + 7) // 8), "big")
  if octets[0] & 0x80:
    octets = b"\x00" + octets
  return _encode_one_der_element(0x02, octets)


def encode_an_rsa_public_key_as_der_subject_public_key_info(modulus: int, public_exponent: int) -> bytes:
  """The DER SubjectPublicKeyInfo of an RSA public key (RFC 5280 section 4.1.2.7 with the RSAPublicKey of RFC 8017 appendix A.1.1): the octets that `openssl rsa -pubin -outform DER` writes. Gate C8.8 compares
  this function with the `cryptography` package for several keys."""
  rsa_public_key_octets = _encode_one_der_element(0x30, _encode_a_non_negative_integer_as_a_der_integer(modulus) + _encode_a_non_negative_integer_as_a_der_integer(public_exponent))
  return _encode_one_der_element(0x30, _DER_OCTETS_OF_THE_ALGORITHM_IDENTIFIER_OF_RSA_ENCRYPTION + _encode_one_der_element(0x03, b"\x00" + rsa_public_key_octets))


def compute_the_sha256_hexadecimal_of_the_der_public_key_of_an_rsa_2048_identity_key(identity_public_key: HardwarePublicKeyForLevelB) -> str:
  return hashlib.sha256(encode_an_rsa_public_key_as_der_subject_public_key_info(identity_public_key.rsa_modulus, RSA_PUBLIC_EXPONENT)).hexdigest()


def build_the_sealing_message_octets_of_a_list(list_name: str, salt_octets: bytes) -> bytes:
  """`label || 0x00 || list name || 0x00 || salt` (spec agent_secret_vault.one_id_identity_signature_backend.sealing_message)."""
  return SEALING_MESSAGE_LABEL_OCTETS_FOLLOWED_BY_ONE_ZERO_OCTET + require_valid_list_name(list_name).encode("utf-8") + b"\x00" + salt_octets


def derive_the_sealing_key_octets_from_a_signature(signature_octets: bytes, salt_octets: bytes, list_name: str) -> bytes:
  """HKDF-SHA-256 (RFC 5869): input key material = the signature, salt = the salt, info = the associated data of the vault for this backend and list."""
  associated_data = build_associated_data_octets_binding_a_sealed_secret_to_its_backend_and_list(ONE_ID_IDENTITY_SIGNATURE_BACKEND_IDENTIFIER, list_name)
  return HKDF(algorithm=hashes.SHA256(), length=_SEALING_KEY_OCTETS, salt=salt_octets, info=associated_data).derive(signature_octets)


# ------------------------------------------------------------------------------------------------------------------------------------------------ the backend

class OneIdIdentitySignatureSealingBackend(SecretSealingBackend):
  """Seals to the identity key through a message signer (see the file's text). `message_signer` is a function from the message octets to a MessageSignatureOfTheOneIdIdentityKey;
  `identity_public_key` is the identity's RSA-2048 public key (a HardwarePublicKeyForLevelB). A key of another type is refused here, before anything is signed."""

  def __init__(self, message_signer: Callable[[bytes], MessageSignatureOfTheOneIdIdentityKey], identity_public_key: HardwarePublicKeyForLevelB):
    if not callable(message_signer):
      raise TypeError("message_signer must be a function from the message octets to a MessageSignatureOfTheOneIdIdentityKey")
    if not isinstance(identity_public_key, HardwarePublicKeyForLevelB):
      raise TypeError("identity_public_key must be a HardwarePublicKeyForLevelB")
    if identity_public_key.key_type_name != NAME_OF_THE_RSA_2048_HARDWARE_KEY_TYPE:
      raise OneIdIdentitySealingRefused("identity_key_type_cannot_seal", "only an RSA-2048 identity key signs deterministically; use the software key file backend on this machine")
    self._message_signer = message_signer
    self._identity_public_key = identity_public_key
    self._identity_public_key_sha256_hexadecimal = compute_the_sha256_hexadecimal_of_the_der_public_key_of_an_rsa_2048_identity_key(identity_public_key)

  def __repr__(self) -> str:
    return f"OneIdIdentitySignatureSealingBackend(identity_public_key_sha256_hexadecimal={self._identity_public_key_sha256_hexadecimal!r})"

  @property
  def sealing_backend_identifier_text(self) -> str:
    return ONE_ID_IDENTITY_SIGNATURE_BACKEND_IDENTIFIER

  @property
  def identity_public_key_sha256_hexadecimal(self) -> str:
    return self._identity_public_key_sha256_hexadecimal

  def _ask_the_message_signer_to_sign_the_sealing_message(self, sealing_message_octets: bytes) -> MessageSignatureOfTheOneIdIdentityKey:
    try:
      message_signature = self._message_signer(sealing_message_octets)
    except OneIdIdentitySignerRefused as refusal:
      raise OneIdIdentitySealingRefused(refusal.reason_code, refusal.safe_message) from None
    except Exception as problem:  # a signer of the caller's own: only the class name is kept, the message of an exception can name a path or a device
      raise OneIdIdentitySealingRefused("message_signer_raised_an_exception", f"the message signer raised {type(problem).__name__}") from None
    if not isinstance(message_signature, MessageSignatureOfTheOneIdIdentityKey):
      raise OneIdIdentitySealingRefused("message_signer_returned_something_else", "the message signer did not return a MessageSignatureOfTheOneIdIdentityKey")
    return message_signature

  def _refuse_unless_the_signature_is_valid_for_the_identity_key_and_the_message(self, message_signature: MessageSignatureOfTheOneIdIdentityKey, sealing_message_octets: bytes) -> bytes:
    reported_scheme_short_name = message_signature.signature_scheme_short_name_or_none_when_not_reported
    if reported_scheme_short_name is not None and reported_scheme_short_name != NAME_OF_THE_SIGNATURE_SCHEME_THAT_SEALS:
      raise OneIdIdentitySealingRefused("signature_scheme_does_not_match_the_identity_key_type",
                                        f"the 1id signer reported the scheme {reported_scheme_short_name!r} but sealing needs {NAME_OF_THE_SIGNATURE_SCHEME_THAT_SEALS!r} (RSASSA-PKCS1-v1_5 with SHA-256)")
    if not verify_a_hardware_signature_over_the_challenge_digest(self._identity_public_key, hashlib.sha256(sealing_message_octets).digest(), message_signature.signature_octets):
      raise OneIdIdentitySealingRefused("identity_signature_does_not_verify_under_the_identity_public_key", "the signature of the 1id signer is not valid for the identity's public key on the sealing message")
    return message_signature.signature_octets

  def seal_secret_octets_for_list(self, list_name: str, secret_octets: bytes) -> Dict[str, str]:
    if not (isinstance(secret_octets, (bytes, bytearray)) and len(secret_octets) == SECRET_PLAINTEXT_OCTETS):
      raise ValueError(f"the secret must be exactly {SECRET_PLAINTEXT_OCTETS} octets")
    salt_octets = os.urandom(SALT_OCTETS)
    sealing_message_octets = build_the_sealing_message_octets_of_a_list(list_name, salt_octets)
    first_answer = self._ask_the_message_signer_to_sign_the_sealing_message(sealing_message_octets)
    second_answer = self._ask_the_message_signer_to_sign_the_sealing_message(sealing_message_octets)
    if first_answer.signature_octets != second_answer.signature_octets:
      raise OneIdIdentitySealingRefused("identity_signer_does_not_sign_deterministically", "two signatures over the same sealing message differ, so the key could not be derived again; use the software key file backend")
    signature_octets = self._refuse_unless_the_signature_is_valid_for_the_identity_key_and_the_message(first_answer, sealing_message_octets)
    sealing_key_octets = derive_the_sealing_key_octets_from_a_signature(signature_octets, salt_octets, list_name)
    nonce_octets = os.urandom(_NONCE_OCTETS)
    associated_data = build_associated_data_octets_binding_a_sealed_secret_to_its_backend_and_list(ONE_ID_IDENTITY_SIGNATURE_BACKEND_IDENTIFIER, list_name)
    ciphertext_and_tag_octets = AESGCM(sealing_key_octets).encrypt(nonce_octets, bytes(secret_octets), associated_data)
    return {"identity_public_key_sha256_hexadecimal": self._identity_public_key_sha256_hexadecimal, "salt_base64": base64.b64encode(salt_octets).decode("ascii"),
            "nonce_base64": base64.b64encode(nonce_octets).decode("ascii"), "ciphertext_and_tag_base64": base64.b64encode(ciphertext_and_tag_octets).decode("ascii")}

  def unseal_secret_octets_for_list(self, list_name: str, backend_members: Mapping[str, object]) -> bytes:
    if tuple(sorted(backend_members.keys())) != NAMES_OF_THE_MEMBERS_THAT_THIS_BACKEND_WRITES:
      raise SealedSecretCannotBeOpened("the sealed file has other members than this backend writes")
    recorded_key_hash = backend_members["identity_public_key_sha256_hexadecimal"]
    if not isinstance(recorded_key_hash, str) or _PATTERN_OF_A_SHA256_HEXADECIMAL_TEXT.match(recorded_key_hash) is None:
      raise SealedSecretCannotBeOpened("identity_public_key_sha256_hexadecimal is not 64 lowercase hexadecimal digits")
    salt_octets = decode_standard_base64_text_strictly(backend_members["salt_base64"], "salt_base64")
    nonce_octets = decode_standard_base64_text_strictly(backend_members["nonce_base64"], "nonce_base64")
    ciphertext_and_tag_octets = decode_standard_base64_text_strictly(backend_members["ciphertext_and_tag_base64"], "ciphertext_and_tag_base64")
    if len(salt_octets) != SALT_OCTETS or len(nonce_octets) != _NONCE_OCTETS or len(ciphertext_and_tag_octets) != SECRET_PLAINTEXT_OCTETS + _TAG_OCTETS:
      raise SealedSecretCannotBeOpened("the salt, the nonce or the ciphertext has the wrong length")
    if recorded_key_hash != self._identity_public_key_sha256_hexadecimal:
      # refused BEFORE the signer is asked: a file for another identity key cannot be opened by this one, and asking a TPM would only cost a signature
      raise OneIdIdentitySealingRefused("sealed_file_was_made_for_another_identity_key", "the sealed file names another identity public key than the one of this backend; the signer was not asked")
    sealing_message_octets = build_the_sealing_message_octets_of_a_list(list_name, salt_octets)
    signature_octets = self._refuse_unless_the_signature_is_valid_for_the_identity_key_and_the_message(self._ask_the_message_signer_to_sign_the_sealing_message(sealing_message_octets), sealing_message_octets)
    sealing_key_octets = derive_the_sealing_key_octets_from_a_signature(signature_octets, salt_octets, list_name)
    associated_data = build_associated_data_octets_binding_a_sealed_secret_to_its_backend_and_list(ONE_ID_IDENTITY_SIGNATURE_BACKEND_IDENTIFIER, list_name)
    try:
      return AESGCM(sealing_key_octets).decrypt(nonce_octets, ciphertext_and_tag_octets, associated_data)
    except InvalidTag:
      raise SealedSecretCannotBeOpened("the sealed secret does not open: another key, a changed file, or a file made for another list") from None


# ------------------------------------------------------------------------------------------------------------------------------------- one call for an agent

def make_the_vault_sealing_backend_from_the_one_id_identity_of_this_machine(
    route_name: str = NAME_OF_THE_ROUTE_THROUGH_THE_ONE_ID_PYTHON_SDK, helper_binary_path: Any = None, signing_device_type: Optional[str] = None, piv_serial_number: Optional[int] = None,
    credentials_directory: Any = None, name_of_the_chain_to_use: Optional[str] = None, expected_helper_sha256_hexadecimal: Optional[str] = None,
    timeout_seconds: Optional[float] = None) -> OneIdIdentitySignatureSealingBackend:
  """One call for an agent: reads the identity's public facts (no secret), takes the leaf key of its certificate chain, and makes the backend with the message signer of the chosen route. Route `sdk` needs
  the `oneid` Python package and signs with the identity's enrolled local device (or `signing_device_type`); route `helper` starts the helper program (`helper_binary_path`, or the one that the SDK
  installed in the credentials directory) and gives it `timeout_seconds` to answer (default: the time limit of the helper route, 120 s: a PIN prompt of the device needs a human). Raises
  OneIdIdentitySignerRefused (no identity, no helper, ...) or OneIdIdentitySealingRefused (the identity's key cannot seal: it is not an RSA-2048 key)."""
  if route_name == NAME_OF_THE_ROUTE_THROUGH_THE_ONE_ID_PYTHON_SDK and credentials_directory is not None:
    # The `oneid` package reads the credentials of ITS OWN credentials directory and has no parameter for another: see the Level B adapter, which refuses this combination for the same reason.
    directory_that_the_sdk_uses = find_the_one_id_credentials_directory_of_this_machine()
    if type(directory_that_the_sdk_uses)(credentials_directory) != directory_that_the_sdk_uses:
      raise OneIdIdentitySignerRefused("credentials_directory_is_not_the_one_that_the_sdk_uses", "route `sdk` signs through the `oneid` package, which reads its own credentials directory: use route `helper`, or leave `credentials_directory` out")
  facts = read_the_public_identity_facts_from_the_one_id_credentials_file(credentials_directory)
  try:
    public_key_reading = read_the_level_b_public_key_of_the_one_id_identity_or_refuse(facts["certificate_chain_pem_texts_by_name"], name_of_the_chain_to_use)
  except OneIdIdentitySignerRefused as refusal:
    if refusal.reason_code == "identity_key_type_is_not_supported_by_level_b":
      raise OneIdIdentitySealingRefused("identity_key_type_cannot_seal", "the leaf key of the identity is not an RSA-2048 key, and only such a key signs deterministically; use the software key file backend on this machine") from None
    raise
  if route_name == NAME_OF_THE_ROUTE_THROUGH_THE_ONE_ID_PYTHON_SDK:
    message_signer = make_a_message_signer_that_uses_the_one_id_python_sdk(signing_device_type, piv_serial_number)
  elif route_name == NAME_OF_THE_ROUTE_THROUGH_THE_ONE_ID_HELPER_BINARY:
    chosen_helper_binary_path = helper_binary_path if helper_binary_path is not None else find_the_one_id_helper_binary_that_is_installed_in_the_credentials_directory(credentials_directory)
    chosen_device_type = signing_device_type if signing_device_type is not None else (facts["local_signing_device_type"] or "tpm")
    time_limit_options: Dict[str, Any] = {} if timeout_seconds is None else {"timeout_seconds": timeout_seconds}
    message_signer = make_a_message_signer_that_starts_the_one_id_helper_binary(
      chosen_helper_binary_path, chosen_device_type, piv_serial_number, expected_helper_sha256_hexadecimal=expected_helper_sha256_hexadecimal, **time_limit_options)
  else:
    raise OneIdIdentitySignerRefused("route_name_is_unknown", "the route is `sdk` or `helper`")
  return OneIdIdentitySignatureSealingBackend(message_signer, public_key_reading.hardware_public_key)
