"""The reference agent's secret store: ONE independent random secret PER LIST (draft rule 5), each kept sealed at rest (rule 7; contract RC-19 and RC-16).

    vault = PerListSecretVault("~/.airs/secrets", SoftwareKeyFileSealingBackend("~/.airs/keys/vault.key"))
    secret = vault.get_or_create_secret_scalar_for_list("shop-members")      # created on first use, opened on later uses
    commitment = vault.get_commitment_wire_text_for_list("shop-members")     # what the agent sends to the List Publisher

Lists are public, so one secret on two lists would put the same commitment on both and show that one agent is on both: every list therefore gets its own secret, drawn
independently, and no secret is derived from another. The file format is spec/protocol_conventions.json "agent_secret_vault" (the JavaScript vault reads and writes the same files).
The vault never prints, logs or raises a secret; `repr(vault)` shows the directory and the backend only.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import threading
from pathlib import Path
from typing import Any, Dict, List, Mapping, Union

from ..core.baby_jubjub_embedded_curve_arithmetic import derive_public_key_point_from_canonical_secret_scalar
from ..core.bn254_field_and_baby_jubjub_constants import BABY_JUBJUB_PRIME_SUBGROUP_ORDER_L
from ..core.hash_uses_with_domain_separation_labels import compute_list_entry_from_public_key_point
from ..core.protocol_conventions_and_encodings import PROTOCOL_CONVENTIONS, encode_field_element_as_wire_text
from .secret_sealing_backends import (SECRET_PLAINTEXT_OCTETS, SEALED_SECRET_FORMAT_TEXT, SealedSecretCannotBeOpened, SecretSealingBackend)

_LIST_NAME_PATTERN = re.compile(PROTOCOL_CONVENTIONS["signed_root_record"]["list_name_pattern"].replace("^", "", 1).replace("$", "", 1) + r"\Z")
SEALED_FILE_NAME_SUFFIX = ".sealed.json"
_ENVELOPE_MEMBER_NAMES = ("format", "sealing_backend", "list_name")


def generate_fresh_canonical_secret_scalar() -> int:
  """Uniform in [1, l - 1], from the operating system's cryptographically secure generator."""
  return secrets.randbelow(BABY_JUBJUB_PRIME_SUBGROUP_ORDER_L - 1) + 1


def require_valid_list_name(list_name: object) -> str:
  if not (isinstance(list_name, str) and _LIST_NAME_PATTERN.match(list_name)):
    raise ValueError("the list name does not match the list name pattern of the specification")
  return list_name


def compute_sealed_file_name_for_list(list_name: str) -> str:
  return hashlib.sha256(require_valid_list_name(list_name).encode("utf-8")).hexdigest() + SEALED_FILE_NAME_SUFFIX


class PerListSecretVault:
  """A directory with one sealed file per list. Thread-safe within a process; two processes that create the secret of one list at the same moment end with ONE file (exclusive link)."""

  def __init__(self, vault_directory: Union[str, "os.PathLike[str]"], sealing_backend: SecretSealingBackend):
    self._vault_directory = Path(vault_directory).expanduser()
    self._sealing_backend = sealing_backend
    self._lock = threading.Lock()
    self._vault_directory.mkdir(parents=True, exist_ok=True, mode=0o700)

  def __repr__(self) -> str:
    return f"PerListSecretVault(vault_directory={str(self._vault_directory)!r}, sealing_backend={self._sealing_backend!r})"

  def _path_of_sealed_file_for_list(self, list_name: str) -> Path:
    return self._vault_directory / compute_sealed_file_name_for_list(list_name)

  def has_secret_for_list(self, list_name: str) -> bool:
    return self._path_of_sealed_file_for_list(list_name).is_file()

  def _open_sealed_file(self, list_name: str, sealed_file_path: Path) -> int:
    try:
      record: Any = json.loads(sealed_file_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
      raise SealedSecretCannotBeOpened("the sealed file cannot be read as JSON") from None
    if not isinstance(record, dict) or not all(member_name in record for member_name in _ENVELOPE_MEMBER_NAMES):
      raise SealedSecretCannotBeOpened("the sealed file lacks format, sealing_backend or list_name")
    if record["format"] != SEALED_SECRET_FORMAT_TEXT:
      raise SealedSecretCannotBeOpened("the sealed file has another format")
    if record["sealing_backend"] != self._sealing_backend.sealing_backend_identifier_text:
      raise SealedSecretCannotBeOpened("the sealed file was made by another sealing backend")
    if record["list_name"] != list_name:
      raise SealedSecretCannotBeOpened("the sealed file is for another list")
    backend_members = {name: value for name, value in record.items() if name not in _ENVELOPE_MEMBER_NAMES}
    secret_octets = self._sealing_backend.unseal_secret_octets_for_list(list_name, backend_members)
    if len(secret_octets) != SECRET_PLAINTEXT_OCTETS:
      raise SealedSecretCannotBeOpened("the sealed value has the wrong length")
    secret_scalar = int.from_bytes(secret_octets, "big")
    if not (1 <= secret_scalar < BABY_JUBJUB_PRIME_SUBGROUP_ORDER_L):
      raise SealedSecretCannotBeOpened("the sealed value is not a canonical secret")
    return secret_scalar

  def get_or_create_secret_scalar_for_list(self, list_name: str) -> int:
    """The secret of this list: opened from its sealed file, or drawn fresh, sealed, written (owner-only) and returned when the list has none yet."""
    sealed_file_path = self._path_of_sealed_file_for_list(list_name)
    with self._lock:
      if sealed_file_path.is_file():
        return self._open_sealed_file(list_name, sealed_file_path)
      secret_scalar = generate_fresh_canonical_secret_scalar()
      backend_members = self._sealing_backend.seal_secret_octets_for_list(list_name, secret_scalar.to_bytes(SECRET_PLAINTEXT_OCTETS, "big"))
      record: Dict[str, Any] = {"format": SEALED_SECRET_FORMAT_TEXT, "sealing_backend": self._sealing_backend.sealing_backend_identifier_text, "list_name": list_name}
      record.update(backend_members)
      temporary_file_path = sealed_file_path.with_name(sealed_file_path.name + f".{os.getpid()}.{secrets.token_hex(4)}.tmp")
      file_descriptor = os.open(str(temporary_file_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
      try:
        with os.fdopen(file_descriptor, "w", encoding="utf-8") as temporary_file:
          temporary_file.write(json.dumps(record, indent=1) + "\n")
        try:
          os.link(str(temporary_file_path), str(sealed_file_path))  # fails when another process won the race: then ITS secret is the secret of this list
        except FileExistsError:
          return self._open_sealed_file(list_name, sealed_file_path)
      finally:
        try:
          os.unlink(str(temporary_file_path))
        except FileNotFoundError:
          pass
      return secret_scalar

  def get_commitment_for_list(self, list_name: str) -> int:
    """The entry that goes on the list: H(list-entry label, P(secret)) as an integer."""
    return compute_list_entry_from_public_key_point(derive_public_key_point_from_canonical_secret_scalar(self.get_or_create_secret_scalar_for_list(list_name)))

  def get_commitment_wire_text_for_list(self, list_name: str) -> str:
    return encode_field_element_as_wire_text(self.get_commitment_for_list(list_name))

  def list_names_with_a_secret(self) -> List[str]:
    names = []
    for sealed_file_path in sorted(self._vault_directory.glob("*" + SEALED_FILE_NAME_SUFFIX)):
      try:
        record = json.loads(sealed_file_path.read_text(encoding="utf-8"))
        list_name = record["list_name"]
        if sealed_file_path.name == compute_sealed_file_name_for_list(list_name):
          names.append(list_name)
      except (OSError, ValueError, KeyError, TypeError):
        continue
    return names

  def forget_secret_for_list(self, list_name: str) -> bool:
    """Deletes the sealed file of the list (after overwriting its content). True when there was one. The secret cannot be recovered afterwards: the agent must join the list again."""
    sealed_file_path = self._path_of_sealed_file_for_list(list_name)
    with self._lock:
      if not sealed_file_path.is_file():
        return False
      size_in_octets = sealed_file_path.stat().st_size
      with open(sealed_file_path, "r+b") as sealed_file:
        sealed_file.write(os.urandom(size_in_octets))
        sealed_file.flush()
        os.fsync(sealed_file.fileno())
      sealed_file_path.unlink()
      return True
