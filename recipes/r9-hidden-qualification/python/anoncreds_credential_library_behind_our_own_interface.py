"""The credential library of R9 and R10 behind ONE small interface of our own (DECISIONS F13: every external dependency sits behind an interface of this repository; nothing else imports `anoncreds`).

THE LINKED LIBRARY: `anoncreds` 0.2.3 (Apache-2.0), the Python wrapper of the AnonCreds implementation of Hyperledger (Rust). It gives CL signatures with a link secret, predicates ("coverage_amount >= N" without
showing the amount) and revocation with an accumulator. Everything crosses this interface as TEXT (JSON documents) or as small named tuples, so that another implementation of the interface (a newer AnonCreds, or
the AnonCreds v2 of the same project) can replace this one without touching R9 or R10.

TRIPWIRES FOUND BY TESTING THIS LIBRARY (recorded in ENVIRONMENT.md and DECISIONS F57; the gates of C7.1 and C7.2 show each of them):
  (1) `Presentation.verify` does NOT compare the VALUES of the predicates that the proof proves with the values in the verifier's request. It compares only which predicate NAMES (referents) exist. A proof of
      "coverage_amount >= 1" is accepted for a request of "coverage_amount >= 4000000"; the same holds for another predicate type ("<=") and another attribute under the same name. A verifier that trusts
      the verdict alone is fooled by a wallet that proves less than was asked. `list_what_a_credential_presentation_claims` reads what the proof really proves so that the composition can compare it with
      what it asked for.
  (2) Restrictions ARE enforced when the verifier passes its OWN request: a credential of another issuer, presented for a request without restrictions, fails against the verifier's request with an
      ERROR ("Requested restriction validation failed ... $or operator validation failed"), not with False. This interface turns every such error into `CredentialLibraryRefused`; the composition
      compares the request that the presenter says it answered with the one the verifier made only to give a precise reason code.
  (3) A nonce is an 80-bit decimal number (the library's limit): a nonce that binds a presentation to a challenge is only as strong as 80 bits.
  (4) A predicate that the credential cannot satisfy is refused by the library at PROVE time (`Invalid state: Predicate is not satisfied`); this interface turns that into the reason code
      `predicate_not_satisfied`.
  (5) A revoked credential's revocation state can still be CREATED from a status list that lists the index as revoked; the refusal comes only at verification (False). The wallet of this repository therefore
      reads the status list itself before it proves.

Nothing here prints a secret: the link secret and the private parts of the issuer travel as text inside the caller's own variables and never appear in an error message.
"""
from __future__ import annotations

import json
import re
import tempfile
import threading
from typing import Any, Dict, List, Mapping, NamedTuple, Optional, Sequence, Tuple

NAME_OF_THE_LINKED_LIBRARY_DISTRIBUTION = "anoncreds"
VERSION_OF_THE_LINKED_LIBRARY_THAT_THIS_INTERFACE_WAS_TESTED_WITH = "0.2.3"
# `\Z`, not `$`: `$` also matches just before a line end that ends the text (an identifier followed by "\n" would be accepted).
ISSUER_IDENTIFIER_PATTERN = re.compile(r"^did:[a-z0-9]{1,20}:[A-Za-z0-9._:-]{1,100}\Z")
NAME_OF_THE_PRESENTATION_REQUEST_OF_THIS_REPOSITORY = "airs-zkpr-v1 credential presentation request"
VERSION_OF_THE_PRESENTATION_REQUEST_OF_THIS_REPOSITORY = "1.0"
LARGEST_NONCE_OF_THE_LINKED_LIBRARY_EXCLUSIVE = 1 << 80


class CredentialLibraryRefused(Exception):
  """The linked library refused an operation or an input is malformed. `reason_code` is a short stable word; the message never contains a link secret, a private key or an attribute value."""

  def __init__(self, reason_code: str, safe_message: str) -> None:
    super().__init__(f"{reason_code}: {safe_message}")
    self.reason_code = reason_code
    self.safe_message = safe_message


class IssuerPublicRecord(NamedTuple):
  """Everything that an issuer publishes and a wallet or a verifier needs: all texts are JSON documents of the linked library. The revocation fields are None for an issuer without revocation."""
  credential_definition_identifier: str
  credential_definition_text: str
  schema_identifier: str
  schema_text: str
  revocation_registry_definition_identifier: Optional[str]
  revocation_registry_definition_text: Optional[str]
  revocation_status_list_text: Optional[str]


class CredentialFacts(NamedTuple):
  """What a wallet may read from its own credential (these are the wallet's own private values: never print them)."""
  credential_definition_identifier: str
  schema_identifier: str
  revocation_registry_identifier: Optional[str]
  revocation_registry_index: Optional[int]
  raw_attribute_values: Dict[str, str]


class CredentialToPresent(NamedTuple):
  """One credential of the wallet and what is proven with it. `referents_of_predicates` are the names of the requested predicates that this credential answers. When `revocation_state_inputs` is given
  (registry definition text, status list text, path of the tails file) a non-revocation proof for `status_list_timestamp` is added."""
  credential_text: str
  referents_of_predicates: Tuple[str, ...]
  status_list_timestamp: Optional[int]
  revocation_state_inputs: Optional[Tuple[str, str, str]]


class ProvenPredicate(NamedTuple):
  attribute_name: str
  predicate_type_text: str
  value: int


class SubProofClaims(NamedTuple):
  """What one credential's sub-proof claims, read from the PRESENTATION itself (not from the request): the issuer's identifiers and the predicates that the proof proves."""
  credential_definition_identifier: str
  schema_identifier: str
  revocation_registry_identifier: Optional[str]
  status_list_timestamp: Optional[int]
  predicates: Tuple[ProvenPredicate, ...]


class PresentationClaims(NamedTuple):
  sub_proofs: Tuple[SubProofClaims, ...]
  index_of_the_sub_proof_for_each_predicate_referent: Dict[str, int]
  number_of_revealed_attributes: int
  number_of_self_attested_attributes: int
  number_of_unrevealed_attributes: int


class CredentialLibraryInterfaceOfThisRepository:
  """The interface. Every method takes and gives text or the named tuples above. A method raises `CredentialLibraryRefused` and nothing else for a refusal of the linked library or a malformed input."""

  def name_and_version_of_the_linked_library(self) -> Tuple[str, str]:
    raise NotImplementedError

  def create_a_link_secret(self) -> str:
    raise NotImplementedError

  def create_a_credential_request(self, *, credential_definition_text: str, link_secret_text: str, link_secret_name_text: str, credential_offer_text: str, entropy_text: str) -> Tuple[str, str]:
    """Returns (credential request text, credential request metadata text)."""
    raise NotImplementedError

  def process_an_issued_credential(self, *, credential_text: str, credential_request_metadata_text: str, link_secret_text: str, credential_definition_text: str,
                                   revocation_registry_definition_text: Optional[str]) -> str:
    raise NotImplementedError

  def read_the_facts_of_a_credential(self, credential_text: str) -> CredentialFacts:
    raise NotImplementedError

  def read_the_timestamp_of_a_status_list(self, status_list_text: str) -> int:
    raise NotImplementedError

  def read_whether_a_registry_index_is_revoked_in_a_status_list(self, status_list_text: str, registry_index: int) -> bool:
    raise NotImplementedError

  def read_the_tails_file_path_of_a_registry_definition(self, revocation_registry_definition_text: str) -> str:
    raise NotImplementedError

  def read_the_nonce_of_a_credential_offer(self, credential_offer_text: str) -> str:
    raise NotImplementedError

  def create_a_credential_presentation(self, *, presentation_request_text: str, credentials_to_present: Sequence[CredentialToPresent], link_secret_text: str,
                                       schemas_by_identifier_text: Mapping[str, str], credential_definitions_by_identifier_text: Mapping[str, str]) -> str:
    raise NotImplementedError

  def verify_a_credential_presentation(self, *, presentation_text: str, presentation_request_text: str, schemas_by_identifier_text: Mapping[str, str],
                                       credential_definitions_by_identifier_text: Mapping[str, str], revocation_registry_definitions_by_identifier_text: Mapping[str, str],
                                       revocation_status_list_texts: Sequence[str]) -> bool:
    """The verdict of the LINKED LIBRARY ONLY: see tripwire (1) in the module text; the composition adds the comparison of the claims."""
    raise NotImplementedError

  def list_what_a_credential_presentation_claims(self, presentation_text: str) -> PresentationClaims:
    raise NotImplementedError


def _refuse(reason_code: str, safe_message: str) -> CredentialLibraryRefused:
  return CredentialLibraryRefused(reason_code, safe_message)


def _import_the_linked_library_or_refuse() -> Any:
  try:
    import anoncreds  # the one and only import of the linked library in this repository
  except ImportError as problem:
    raise _refuse("credential_library_unavailable", "the distribution `anoncreds` is not installed in this Python environment") from problem
  return anoncreds


def _translate_a_failure_of_the_linked_library(problem: BaseException) -> CredentialLibraryRefused:
  """Turns the library's own error into a refusal with a stable reason code; the message is cut so that nothing long (or private) is echoed."""
  message_text = str(problem)
  if "Predicate is not satisfied" in message_text:
    return _refuse("predicate_not_satisfied", "the linked library cannot prove a predicate that the credential does not satisfy")
  if "Invalid timestamp" in message_text:
    return _refuse("status_list_timestamp_invalid", "the timestamp of the status list does not fit the request")
  return _refuse("credential_library_refused", "the linked library refused: " + message_text[:160])


def _parse_a_json_object_or_refuse(text: Any, what_it_is: str) -> Dict[str, Any]:
  if not isinstance(text, str):
    raise _refuse("input_malformed", f"{what_it_is} must be a JSON text")
  try:
    parsed = json.loads(text)
  except ValueError as problem:
    raise _refuse("input_malformed", f"{what_it_is} is not valid JSON") from problem
  if not isinstance(parsed, dict):
    raise _refuse("input_malformed", f"{what_it_is} must be a JSON object")
  return parsed


class AnonCredsVersion_0_2_3_CredentialLibrary(CredentialLibraryInterfaceOfThisRepository):
  """The implementation of the interface with the linked `anoncreds` distribution (tested with version 0.2.3 only)."""

  def __init__(self) -> None:
    self._library = _import_the_linked_library_or_refuse()

  def name_and_version_of_the_linked_library(self) -> Tuple[str, str]:
    return (NAME_OF_THE_LINKED_LIBRARY_DISTRIBUTION, str(self._library.library_version()))

  def create_a_link_secret(self) -> str:
    try:
      return self._library.create_link_secret()
    except Exception as problem:
      raise _translate_a_failure_of_the_linked_library(problem) from problem

  def create_a_credential_request(self, *, credential_definition_text: str, link_secret_text: str, link_secret_name_text: str, credential_offer_text: str, entropy_text: str) -> Tuple[str, str]:
    try:
      request, metadata = self._library.CredentialRequest.create(entropy_text, None, credential_definition_text, link_secret_text, link_secret_name_text, credential_offer_text)
      return request.to_json(), metadata.to_json()
    except Exception as problem:
      raise _translate_a_failure_of_the_linked_library(problem) from problem

  def process_an_issued_credential(self, *, credential_text: str, credential_request_metadata_text: str, link_secret_text: str, credential_definition_text: str,
                                   revocation_registry_definition_text: Optional[str]) -> str:
    try:
      credential = self._library.Credential.load(credential_text)
      processed = credential.process(credential_request_metadata_text, link_secret_text, credential_definition_text, revocation_registry_definition_text)
      return processed.to_json()
    except Exception as problem:
      raise _translate_a_failure_of_the_linked_library(problem) from problem

  def read_the_facts_of_a_credential(self, credential_text: str) -> CredentialFacts:
    document = _parse_a_json_object_or_refuse(credential_text, "a credential")
    try:
      values = document["values"]
      raw_values = {str(name): str(entry["raw"]) for name, entry in values.items()}
      registry_identifier = document.get("rev_reg_id")
      loaded = self._library.Credential.load(credential_text)
      registry_index = loaded.rev_reg_index if registry_identifier is not None else None
      return CredentialFacts(str(document["cred_def_id"]), str(document["schema_id"]), None if registry_identifier is None else str(registry_identifier), registry_index, raw_values)
    except (KeyError, TypeError, AttributeError) as problem:
      raise _refuse("input_malformed", "a credential does not have the expected fields") from problem
    except Exception as problem:
      raise _translate_a_failure_of_the_linked_library(problem) from problem

  def read_the_timestamp_of_a_status_list(self, status_list_text: str) -> int:
    document = _parse_a_json_object_or_refuse(status_list_text, "a status list")
    timestamp = document.get("timestamp")
    if not isinstance(timestamp, int) or isinstance(timestamp, bool) or timestamp < 0:
      raise _refuse("input_malformed", "a status list must carry a non-negative integer timestamp")
    return timestamp

  def read_whether_a_registry_index_is_revoked_in_a_status_list(self, status_list_text: str, registry_index: int) -> bool:
    document = _parse_a_json_object_or_refuse(status_list_text, "a status list")
    flags = document.get("revocationList")
    if not isinstance(flags, list) or not isinstance(registry_index, int) or isinstance(registry_index, bool) or not 0 <= registry_index < len(flags):
      raise _refuse("input_malformed", "the registry index is outside the status list")
    return flags[registry_index] == 1

  def read_the_tails_file_path_of_a_registry_definition(self, revocation_registry_definition_text: str) -> str:
    document = _parse_a_json_object_or_refuse(revocation_registry_definition_text, "a revocation registry definition")
    try:
      return str(document["value"]["tailsLocation"])
    except (KeyError, TypeError) as problem:
      raise _refuse("input_malformed", "a revocation registry definition must name its tails file") from problem

  def read_the_nonce_of_a_credential_offer(self, credential_offer_text: str) -> str:
    document = _parse_a_json_object_or_refuse(credential_offer_text, "a credential offer")
    nonce = document.get("nonce")
    # ASCII digits only: `str.isdigit()` is also true for other digits of Unicode (a superscript two, an Arabic-Indic three) that the linked library refuses later with a vaguer reason.
    if not isinstance(nonce, str) or re.fullmatch(r"[0-9]+", nonce) is None:
      raise _refuse("input_malformed", "a credential offer must carry a decimal nonce")
    return nonce

  def create_a_credential_presentation(self, *, presentation_request_text: str, credentials_to_present: Sequence[CredentialToPresent], link_secret_text: str,
                                       schemas_by_identifier_text: Mapping[str, str], credential_definitions_by_identifier_text: Mapping[str, str]) -> str:
    try:
      present = self._library.PresentCredentials()
      for item in credentials_to_present:
        credential = self._library.Credential.load(item.credential_text)
        revocation_state = None
        if item.revocation_state_inputs is not None:
          registry_definition_text, status_list_text, tails_file_path = item.revocation_state_inputs
          registry_index = credential.rev_reg_index
          revocation_state = self._library.CredentialRevocationState.create(registry_definition_text, status_list_text, registry_index, tails_file_path)
        present.add_predicates(credential, *item.referents_of_predicates, timestamp=item.status_list_timestamp, rev_state=revocation_state)
      presentation = self._library.Presentation.create(presentation_request_text, present, {}, link_secret_text, dict(schemas_by_identifier_text), dict(credential_definitions_by_identifier_text))
      return presentation.to_json()
    except Exception as problem:
      raise _translate_a_failure_of_the_linked_library(problem) from problem

  def verify_a_credential_presentation(self, *, presentation_text: str, presentation_request_text: str, schemas_by_identifier_text: Mapping[str, str],
                                       credential_definitions_by_identifier_text: Mapping[str, str], revocation_registry_definitions_by_identifier_text: Mapping[str, str],
                                       revocation_status_list_texts: Sequence[str]) -> bool:
    try:
      presentation = self._library.Presentation.load(presentation_text)
      return bool(presentation.verify(presentation_request_text, dict(schemas_by_identifier_text), dict(credential_definitions_by_identifier_text),
                                      dict(revocation_registry_definitions_by_identifier_text), list(revocation_status_list_texts)))
    except Exception as problem:
      raise _translate_a_failure_of_the_linked_library(problem) from problem

  def list_what_a_credential_presentation_claims(self, presentation_text: str) -> PresentationClaims:
    document = _parse_a_json_object_or_refuse(presentation_text, "a credential presentation")
    try:
      identifiers = document["identifiers"]
      proofs = document["proof"]["proofs"]
      requested_proof = document["requested_proof"]
      if not isinstance(identifiers, list) or not isinstance(proofs, list) or len(identifiers) != len(proofs):
        raise _refuse("presentation_malformed", "identifiers and sub-proofs of a presentation must be lists of equal length")
      sub_proofs: List[SubProofClaims] = []
      for identifier, proof in zip(identifiers, proofs):
        predicates: List[ProvenPredicate] = []
        for greater_or_equal_proof in proof["primary_proof"]["ge_proofs"]:
          predicate = greater_or_equal_proof["predicate"]
          value = predicate["value"]
          if not isinstance(value, int) or isinstance(value, bool):
            raise _refuse("presentation_malformed", "a proven predicate must carry an integer value")
          predicates.append(ProvenPredicate(str(predicate["attr_name"]), str(predicate["p_type"]), value))
        timestamp = identifier.get("timestamp")
        if timestamp is not None and (not isinstance(timestamp, int) or isinstance(timestamp, bool)):
          raise _refuse("presentation_malformed", "a timestamp must be an integer")
        registry_identifier = identifier.get("rev_reg_id")
        sub_proofs.append(SubProofClaims(str(identifier["cred_def_id"]), str(identifier["schema_id"]), None if registry_identifier is None else str(registry_identifier), timestamp,
                                         tuple(predicates)))
      referent_to_index: Dict[str, int] = {}
      for referent, entry in requested_proof["predicates"].items():
        index = entry["sub_proof_index"]
        if not isinstance(index, int) or isinstance(index, bool) or not 0 <= index < len(sub_proofs):
          raise _refuse("presentation_malformed", "a predicate points to a sub-proof that does not exist")
        referent_to_index[str(referent)] = index
      return PresentationClaims(tuple(sub_proofs), referent_to_index, len(requested_proof["revealed_attrs"]), len(requested_proof["self_attested_attrs"]), len(requested_proof["unrevealed_attrs"]))
    except CredentialLibraryRefused:
      raise
    except (KeyError, TypeError, AttributeError) as problem:
      raise _refuse("presentation_malformed", "a presentation does not have the expected fields") from problem


class AnonCredsIssuerForTestsAndDemonstrations:
  """An issuer that holds its private keys in memory (for the tests, the examples and the gates of this repository; a real issuer runs its own infrastructure). It makes a schema, a credential definition
  (with revocation when asked), a revocation registry with a tails file and a status list, and it offers, issues and revokes. `current_public_record()` is what it publishes."""

  def __init__(self, *, issuer_identifier: str, schema_name: str, attribute_names: Sequence[str], supports_revocation: bool, maximum_number_of_credentials: int,
               tails_directory_path: Optional[str], status_list_timestamp: int) -> None:
    if not isinstance(issuer_identifier, str) or ISSUER_IDENTIFIER_PATTERN.match(issuer_identifier) is None:
      raise _refuse("input_malformed", "an issuer identifier looks like did:example:insurer")
    if not isinstance(schema_name, str) or re.fullmatch(r"[a-z0-9-]{1,40}", schema_name) is None:
      raise _refuse("input_malformed", "a schema name is lowercase letters, digits and hyphens")
    if supports_revocation and (not isinstance(maximum_number_of_credentials, int) or not 1 <= maximum_number_of_credentials <= 1000 or not tails_directory_path):
      raise _refuse("input_malformed", "revocation needs a registry size of 1 to 1000 and a tails directory")
    self._library = _import_the_linked_library_or_refuse()
    self._lock = threading.Lock()
    self._issuer_identifier = issuer_identifier
    self._supports_revocation = supports_revocation
    self._next_registry_index = 1
    self._maximum_number_of_credentials = maximum_number_of_credentials
    try:
      self._schema = self._library.Schema.create(schema_name, "1.0", issuer_identifier, list(attribute_names))
      self._schema_identifier = f"{issuer_identifier}/anoncreds/v0/SCHEMA/{schema_name}/1.0"
      self._credential_definition, self._credential_definition_private, self._key_correctness_proof = self._library.CredentialDefinition.create(
        self._schema_identifier, self._schema, issuer_identifier, "tag", "CL", support_revocation=supports_revocation)
      self._credential_definition_identifier = f"{issuer_identifier}/anoncreds/v0/CLAIM_DEF/{self._schema_identifier}/tag"
      self._registry_definition = None
      self._registry_definition_private = None
      self._registry_definition_identifier = None
      self._status_list = None
      if supports_revocation:
        self._registry_definition_identifier = f"{issuer_identifier}/anoncreds/v0/REV_REG/{schema_name}/default"
        # The linked library refuses the index 0 and its status list of size S has the positions 0 to S - 1, so a registry of size S holds only the S - 1 credentials with the indices 1 to S - 1
        # (measured on 2026-12-17: size 3 issues the indices 1 and 2; index 0 is "outside of valid range", index 3 is "does not have the index 3"). This issuer promises
        # `maximum_number_of_credentials` credentials (the indices 1 to that number), so the registry is made one larger.
        self._registry_definition, self._registry_definition_private = self._library.RevocationRegistryDefinition.create(
          self._credential_definition_identifier, self._credential_definition, issuer_identifier, "default", "CL_ACCUM", maximum_number_of_credentials + 1, tails_dir_path=tails_directory_path)
        self._status_list = self._library.RevocationStatusList.create(
          self._credential_definition, self._registry_definition_identifier, self._registry_definition, self._registry_definition_private, issuer_identifier, timestamp=status_list_timestamp)
    except Exception as problem:
      raise _translate_a_failure_of_the_linked_library(problem) from problem

  def current_public_record(self) -> IssuerPublicRecord:
    with self._lock:
      return IssuerPublicRecord(
        self._credential_definition_identifier, self._credential_definition.to_json(), self._schema_identifier, self._schema.to_json(),
        self._registry_definition_identifier, None if self._registry_definition is None else self._registry_definition.to_json(),
        None if self._status_list is None else self._status_list.to_json())

  def make_a_credential_offer(self) -> str:
    try:
      return self._library.CredentialOffer.create(self._schema_identifier, self._credential_definition_identifier, self._key_correctness_proof).to_json()
    except Exception as problem:
      raise _translate_a_failure_of_the_linked_library(problem) from problem

  def issue_a_credential(self, *, credential_offer_text: str, credential_request_text: str, attribute_raw_values: Mapping[str, str]) -> str:
    """Signs a credential for the request. The next free index of the registry is used; the registry is full after `maximum_number_of_credentials` credentials."""
    with self._lock:
      try:
        revocation_config = None
        if self._supports_revocation:
          if self._next_registry_index > self._maximum_number_of_credentials:
            raise _refuse("revocation_registry_full", "the revocation registry of this issuer has no free index")
          revocation_config = self._library.CredentialRevocationConfig(self._registry_definition, self._registry_definition_private, self._status_list, self._next_registry_index)
        credential = self._library.Credential.create(self._credential_definition, self._credential_definition_private, credential_offer_text, credential_request_text,
                                                     dict(attribute_raw_values), None, revocation_config)
        if self._supports_revocation:
          self._next_registry_index += 1
        return credential.to_json()
      except CredentialLibraryRefused:
        raise
      except Exception as problem:
        raise _translate_a_failure_of_the_linked_library(problem) from problem

  def revoke_the_credential_at_a_registry_index(self, *, registry_index: int, new_status_list_timestamp: int) -> IssuerPublicRecord:
    """Publishes a new status list that lists the index as revoked (and returns the new public record)."""
    with self._lock:
      if not self._supports_revocation:
        raise _refuse("input_malformed", "this issuer has no revocation registry")
      # The linked library accepts an index that no credential has (it changes nothing and says nothing: measured on 2026-12-17), so a mistyped index would look like a revocation that took effect.
      if not isinstance(registry_index, int) or isinstance(registry_index, bool) or not 1 <= registry_index < self._next_registry_index:
        raise _refuse("input_malformed", "the registry index of a revocation is the index of a credential that this issuer has issued")
      try:
        self._status_list = self._status_list.update(self._credential_definition, self._registry_definition, self._registry_definition_private, None, [registry_index], new_status_list_timestamp)
      except Exception as problem:
        raise _translate_a_failure_of_the_linked_library(problem) from problem
    return self.current_public_record()

  def publish_a_status_list_with_a_new_timestamp_only(self, *, new_status_list_timestamp: int) -> IssuerPublicRecord:
    """The issuer's regular re-publication: the same revocations, a newer timestamp (a verifier's maximum age is measured against this timestamp)."""
    with self._lock:
      if not self._supports_revocation:
        raise _refuse("input_malformed", "this issuer has no revocation registry")
      try:
        self._status_list = self._status_list.update(self._credential_definition, self._registry_definition, self._registry_definition_private, None, None, new_status_list_timestamp)
      except Exception as problem:
        raise _translate_a_failure_of_the_linked_library(problem) from problem
    return self.current_public_record()


def make_a_temporary_tails_directory_for_tests_and_demonstrations() -> "tempfile.TemporaryDirectory[str]":
  """The tails file of a registry lives in a directory that the caller keeps alive for as long as wallets need it (the caller owns the returned object and closes it)."""
  return tempfile.TemporaryDirectory(prefix="airs_zkpr_tails_")
