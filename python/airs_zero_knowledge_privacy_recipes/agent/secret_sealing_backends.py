"""Sealing of an agent's secrets at rest: the backends that PerListSecretVault uses (draft rule 7 "Protect the secret"; contract RC-16).

A backend turns 32 octets of secret into a few text members (which the vault writes into the sealed file) and back. Every backend binds what it seals to the LIST NAME and to its own
identifier through authenticated associated data (spec/protocol_conventions.json "agent_secret_vault"), so a sealed secret cannot be moved to another list.

Only the SOFTWARE KEY FILE backend lives here: it is the documented fallback for machines without a hardware key. It protects against disclosure through logs, copies and backups of the
sealed files, NOT against an attacker who can also read the key file. Hardware backends (TPM, PIV) implement the same two methods and replace it where hardware exists.
"""
from __future__ import annotations

import abc
import base64
import binascii
import os
import re
from pathlib import Path
from typing import Dict, Mapping, Union

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from ..core.protocol_conventions_and_encodings import PROTOCOL_CONVENTIONS

_VAULT_SPECIFICATION = PROTOCOL_CONVENTIONS["agent_secret_vault"]
SEALED_SECRET_FORMAT_TEXT: str = _VAULT_SPECIFICATION["sealed_secret_format_text"]
SECRET_PLAINTEXT_OCTETS = 32
_SOFTWARE_SPECIFICATION = _VAULT_SPECIFICATION["software_backend"]
SOFTWARE_KEY_FILE_BACKEND_IDENTIFIER: str = _SOFTWARE_SPECIFICATION["identifier"]
_KEY_OCTETS: int = int(_SOFTWARE_SPECIFICATION["key_octets"])
_NONCE_OCTETS: int = int(_SOFTWARE_SPECIFICATION["nonce_octets"])
_TAG_OCTETS: int = int(_SOFTWARE_SPECIFICATION["tag_octets"])
_KEY_FILE_TEXT_PATTERN = re.compile(r"[0-9a-f]{%d}\n\Z" % (2 * _KEY_OCTETS))
_STANDARD_BASE64_PATTERN = re.compile(r"[A-Za-z0-9+/]*={0,2}\Z")


class SealedSecretCannotBeOpened(Exception):
  """A sealed secret is malformed, belongs to another list or backend, was changed, or its key is wrong. The message never contains secret material."""


def build_associated_data_octets_binding_a_sealed_secret_to_its_backend_and_list(sealing_backend_identifier: str, list_name: str) -> bytes:
  return f"{SEALED_SECRET_FORMAT_TEXT}|{sealing_backend_identifier}|{list_name}".encode("utf-8")


def decode_standard_base64_text_strictly(text: object, description_of_the_value: str) -> bytes:
  """Standard alphabet, padded, no whitespace, and the text must be the canonical encoding of the octets it decodes to."""
  if not isinstance(text, str) or _STANDARD_BASE64_PATTERN.match(text) is None:
    raise SealedSecretCannotBeOpened(f"{description_of_the_value} is not standard base64 text")
  try:
    octets = base64.b64decode(text, validate=True)
  except (binascii.Error, ValueError):
    raise SealedSecretCannotBeOpened(f"{description_of_the_value} is not standard base64 text") from None
  if base64.b64encode(octets).decode("ascii") != text:
    raise SealedSecretCannotBeOpened(f"{description_of_the_value} is not the canonical base64 encoding of its octets")
  return octets


class SecretSealingBackend(abc.ABC):
  """What the vault needs from a place that can seal 32 octets of secret to this machine."""

  @property
  @abc.abstractmethod
  def sealing_backend_identifier_text(self) -> str:
    """Stable identifier written into every sealed file (for example software-key-file-aes-256-gcm-v1)."""
    raise NotImplementedError

  @abc.abstractmethod
  def seal_secret_octets_for_list(self, list_name: str, secret_octets: bytes) -> Dict[str, str]:
    """Returns the text members that this backend needs in the sealed file to open the secret again."""
    raise NotImplementedError

  @abc.abstractmethod
  def unseal_secret_octets_for_list(self, list_name: str, backend_members: Mapping[str, object]) -> bytes:
    """Returns the 32 octets or raises SealedSecretCannotBeOpened."""
    raise NotImplementedError


class SoftwareKeyFileSealingBackend(SecretSealingBackend):
  """AES-256-GCM with a 32 octet key kept in a separate key file (created once, owner-only). The fallback for machines without a hardware key."""

  def __init__(self, key_file_path: Union[str, "os.PathLike[str]"]):
    self._key_file_path = Path(key_file_path)
    self._key_octets = self._load_the_key_file_or_create_it_once(self._key_file_path)

  def __repr__(self) -> str:
    return f"SoftwareKeyFileSealingBackend(key_file_path={str(self._key_file_path)!r})"

  @property
  def sealing_backend_identifier_text(self) -> str:
    return SOFTWARE_KEY_FILE_BACKEND_IDENTIFIER

  @staticmethod
  def _read_and_check_key_file(key_file_path: Path) -> bytes:
    if os.name == "posix" and (key_file_path.stat().st_mode & 0o077) != 0:
      raise SealedSecretCannotBeOpened("the key file can be read by other users: restrict it to its owner (chmod 600) and try again")
    key_file_text = key_file_path.read_text(encoding="ascii")
    if _KEY_FILE_TEXT_PATTERN.match(key_file_text) is None:
      raise SealedSecretCannotBeOpened(f"the key file is not {2 * _KEY_OCTETS} lowercase hexadecimal digits and one line feed")
    return bytes.fromhex(key_file_text.strip())

  @classmethod
  def _load_the_key_file_or_create_it_once(cls, key_file_path: Path) -> bytes:
    if key_file_path.exists():
      return cls._read_and_check_key_file(key_file_path)
    key_file_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    new_key_octets = os.urandom(_KEY_OCTETS)
    try:
      file_descriptor = os.open(str(key_file_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
      return cls._read_and_check_key_file(key_file_path)  # another process created it a moment ago: use its key
    with os.fdopen(file_descriptor, "w", encoding="ascii") as key_file:
      key_file.write(new_key_octets.hex() + "\n")
    return new_key_octets

  def seal_secret_octets_for_list(self, list_name: str, secret_octets: bytes) -> Dict[str, str]:
    if not (isinstance(secret_octets, (bytes, bytearray)) and len(secret_octets) == SECRET_PLAINTEXT_OCTETS):
      raise ValueError(f"the secret must be exactly {SECRET_PLAINTEXT_OCTETS} octets")
    nonce_octets = os.urandom(_NONCE_OCTETS)
    associated_data = build_associated_data_octets_binding_a_sealed_secret_to_its_backend_and_list(SOFTWARE_KEY_FILE_BACKEND_IDENTIFIER, list_name)
    ciphertext_and_tag_octets = AESGCM(self._key_octets).encrypt(nonce_octets, bytes(secret_octets), associated_data)
    return {"nonce_base64": base64.b64encode(nonce_octets).decode("ascii"), "ciphertext_and_tag_base64": base64.b64encode(ciphertext_and_tag_octets).decode("ascii")}

  def unseal_secret_octets_for_list(self, list_name: str, backend_members: Mapping[str, object]) -> bytes:
    if set(backend_members.keys()) != {"nonce_base64", "ciphertext_and_tag_base64"}:
      raise SealedSecretCannotBeOpened("the sealed file has other members than this backend writes")
    nonce_octets = decode_standard_base64_text_strictly(backend_members["nonce_base64"], "nonce_base64")
    ciphertext_and_tag_octets = decode_standard_base64_text_strictly(backend_members["ciphertext_and_tag_base64"], "ciphertext_and_tag_base64")
    if len(nonce_octets) != _NONCE_OCTETS or len(ciphertext_and_tag_octets) != SECRET_PLAINTEXT_OCTETS + _TAG_OCTETS:
      raise SealedSecretCannotBeOpened("the nonce or the ciphertext has the wrong length")
    associated_data = build_associated_data_octets_binding_a_sealed_secret_to_its_backend_and_list(SOFTWARE_KEY_FILE_BACKEND_IDENTIFIER, list_name)
    try:
      return AESGCM(self._key_octets).decrypt(nonce_octets, ciphertext_and_tag_octets, associated_data)
    except InvalidTag:
      raise SealedSecretCannotBeOpened("the sealed secret does not open: wrong key, changed file, or a file made for another list") from None
