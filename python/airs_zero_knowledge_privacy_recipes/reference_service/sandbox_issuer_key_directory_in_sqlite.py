"""The issuer key directory of the SANDBOX: an issuer (a test shop) registers the public key it will sign its marks with, the first time it comes (decision F48).

In a real deployment the Mark Publisher learns the keys of an issuer from the issuer itself (its own origin, or AIRS and RDAP): our own small interface `IssuerKeyDirectory` hides that. The sandbox
has no such source, so a developer registers a public key for an origin of their choice, and the Mark Publisher then takes marks that this key signs for that origin and for no other.

Rules (each is tested by gate C4.6):
  - FIRST COME, FIRST SERVED: an origin that has a key keeps it; the same key again changes nothing; another key for the same origin is refused (so one tester cannot take over the marks of another
    tester's origin); a tester who wants another key uses another origin;
  - only a canonical origin and an EC P-256 public key (kty, crv, x, y; anything else in the object is dropped, never stored) are taken;
  - at most `maximum_number_of_issuers` origins in all (a sandbox with a bounded table);
  - the table holds public keys only, and the file is created readable by its owner alone like every database of this library.
"""
from __future__ import annotations

import contextlib
import os
import sqlite3
import time
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, Mapping, Sequence, Union

from airs_zero_knowledge_privacy_recipes.core.mark_signatures_and_issuer_key_directories import IssuerKeyDirectory, IssuerSignatureError, load_public_key_from_jwk
from airs_zero_knowledge_privacy_recipes.core.protocol_conventions_and_encodings import canonicalize_origin_text

DEFAULT_MAXIMUM_NUMBER_OF_ISSUERS_OF_THE_SANDBOX = 500
SANDBOX_ISSUER_REGISTRATION_REFUSAL_REASON_CODES = ("issuer_origin_malformed", "public_key_malformed", "issuer_already_registered_with_another_key", "sandbox_issuer_capacity_reached")


class SandboxIssuerRegistrationRefused(Exception):
  """`reason_code` is one of SANDBOX_ISSUER_REGISTRATION_REFUSAL_REASON_CODES; the message never contains more than the caller sent."""

  def __init__(self, reason_code: str, message: str):
    super().__init__(f"{reason_code}: {message}")
    self.reason_code = reason_code
    self.message = message


class SandboxIssuerKeyDirectoryInSqlite(IssuerKeyDirectory):
  def __init__(self, database_path: Union[str, "os.PathLike[str]"], maximum_number_of_issuers: int = DEFAULT_MAXIMUM_NUMBER_OF_ISSUERS_OF_THE_SANDBOX,
               clock_returning_unix_seconds: Callable[[], float] = time.time):
    self._database_path = Path(database_path).expanduser()
    self._maximum_number_of_issuers = maximum_number_of_issuers
    self._clock = clock_returning_unix_seconds
    self._database_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if not self._database_path.exists():
      os.close(os.open(str(self._database_path), os.O_WRONLY | os.O_CREAT, 0o600))
    with self._connection() as connection:
      connection.execute("CREATE TABLE IF NOT EXISTS sandbox_issuers (issuer_origin TEXT PRIMARY KEY, public_key_x TEXT NOT NULL, public_key_y TEXT NOT NULL, registered_at INTEGER NOT NULL)")

  @contextlib.contextmanager
  def _connection(self) -> Iterator[sqlite3.Connection]:
    connection = sqlite3.connect(str(self._database_path), timeout=30, isolation_level=None)
    connection.row_factory = sqlite3.Row
    try:
      yield connection
    finally:
      connection.close()

  def public_keys_of_this_issuer(self, issuer_origin_text: str) -> Sequence[Mapping[str, Any]]:
    if not isinstance(issuer_origin_text, str):
      return []
    with self._connection() as connection:
      row = connection.execute("SELECT public_key_x, public_key_y FROM sandbox_issuers WHERE issuer_origin = ?", (issuer_origin_text,)).fetchone()
    return [] if row is None else [{"kty": "EC", "crv": "P-256", "x": row["public_key_x"], "y": row["public_key_y"]}]

  def number_of_registered_issuers(self) -> int:
    with self._connection() as connection:
      return int(connection.execute("SELECT COUNT(*) FROM sandbox_issuers").fetchone()[0])

  def register_the_public_key_of_a_sandbox_issuer(self, issuer_origin_text: Any, public_jwk: Any) -> bool:
    """True: the issuer is new and its key is now registered. False: the very same key was already registered (nothing changed). Raises SandboxIssuerRegistrationRefused otherwise."""
    if not isinstance(issuer_origin_text, str):
      raise SandboxIssuerRegistrationRefused("issuer_origin_malformed", "the issuer must be a text")
    try:
      origin_is_canonical = len(issuer_origin_text) <= 253 and canonicalize_origin_text(issuer_origin_text) == issuer_origin_text
    except (ValueError, TypeError):
      origin_is_canonical = False
    if not origin_is_canonical:
      raise SandboxIssuerRegistrationRefused("issuer_origin_malformed", "the issuer must be a canonical origin such as https://shop.example")
    try:
      load_public_key_from_jwk(public_jwk)  # strict: an EC P-256 point on the curve with the members kty, crv, x, y (and optionally kid)
    except (IssuerSignatureError, TypeError, ValueError, KeyError):
      raise SandboxIssuerRegistrationRefused("public_key_malformed", "the public key must be an EC P-256 JWK with the members kty, crv, x and y") from None
    key_to_store: Dict[str, str] = {"x": public_jwk["x"], "y": public_jwk["y"]}
    with self._connection() as connection:
      connection.execute("BEGIN IMMEDIATE")
      try:
        existing_row = connection.execute("SELECT public_key_x, public_key_y FROM sandbox_issuers WHERE issuer_origin = ?", (issuer_origin_text,)).fetchone()
        if existing_row is not None:
          connection.execute("ROLLBACK")
          if existing_row["public_key_x"] == key_to_store["x"] and existing_row["public_key_y"] == key_to_store["y"]:
            return False
          raise SandboxIssuerRegistrationRefused("issuer_already_registered_with_another_key", "this origin has a key already: use another origin for another key")
        if connection.execute("SELECT COUNT(*) FROM sandbox_issuers").fetchone()[0] >= self._maximum_number_of_issuers:
          connection.execute("ROLLBACK")
          raise SandboxIssuerRegistrationRefused("sandbox_issuer_capacity_reached", "the sandbox holds as many issuers as it takes")
        connection.execute("INSERT INTO sandbox_issuers (issuer_origin, public_key_x, public_key_y, registered_at) VALUES (?, ?, ?, ?)",
                           (issuer_origin_text, key_to_store["x"], key_to_store["y"], int(self._clock())))
        connection.execute("COMMIT")
        return True
      except SandboxIssuerRegistrationRefused:
        raise
      except BaseException:
        with contextlib.suppress(sqlite3.Error):
          connection.execute("ROLLBACK")
        raise
