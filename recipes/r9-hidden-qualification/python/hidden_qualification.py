"""R9 Hidden Qualification (draft Section 5.9): an agent shows that it holds a credential that meets a stated requirement (insured for at least N, the policy not expired, not revoked, from a trusted issuer)
WITHOUT showing the credential, its values or any identifier of it. The credential is an AnonCreds credential (library `anoncreds` 0.2.3, Apache-2.0, behind our own interface in
`anoncreds_credential_library_behind_our_own_interface.py`); the agent is a member of an AIRS list and proves that with a REAL R1 (scoped nickname) or R2 (list membership) presentation of this repository.

THE FLOW. The relying party sends a fresh challenge c and the requirement. The agent computes its R1 nickname n at the verifier (locally, no proof needed), builds the AnonCreds presentation request that the
requirement dictates (predicates "attribute >= minimum", "expiry date >= today (a number YYYYMMDD)", non-revocation, restricted to the trusted credential definitions) with a NONCE derived from
(c, n, a digest of the request), and answers it with a credential presentation. Then it makes the R1 (or R2) presentation whose CHALLENGE covers the digest of the request and the digest of the credential
presentation. The verifier checks, cheap checks first: the request the presenter says it answered is byte for byte the one the verifier makes itself; the credential presentation claims exactly the predicates
asked, nothing more, from a trusted issuer, for the status list that the verifier holds (younger than the maximum age); then the R1/R2 presentation; then the nickname named equals the nickname proved; then
the linked library's own verification with the nonce recomputed from the VERIFIED nickname.

WHAT IT DOES NOT DO (draft Section 5.9, Table 3; shown by the tests of gate C7.1): the credential proof is a CL proof of AnonCreds and the R1/R2 proof is a Groth16 proof of this repository, and NOTHING in
either proves that the agent that made the first is the one that made the second. The nonce ties the credential proof to THIS verifier's challenge and THIS nickname, and the challenge ties the AIRS proof to
the credential proof, but a person who lends a credential and its link secret to another agent lets that agent pass (the lender can answer for the borrower). Only one proof that ties the link secret to the
AIRS secret (Longfellow-style) would stop that; it is not built. The verifier also learns what it asked for and what the AnonCreds issuer is (the credential definition), and whether a nickname repeats.

THE LIBRARY'S LAXNESS (found by testing, see ENVIRONMENT and the module text of the interface): the linked library does not compare the proven predicate values with the request. This module reads the proof's
own claims and refuses anything that is not exactly what was asked (`predicate_does_not_match_the_request`).

A reason code names the FIRST check that failed. Refusals of the WALLET (the honest prover) carry their own codes: `qualification_not_met`, `credential_expired`, `credential_revoked`, `issuer_not_trusted`,
`status_list_too_old`. A cheating prover cannot make a presentation that shows these facts, so the VERIFIER sees them as `predicate_does_not_match_the_request` (a smaller threshold or an older date than
asked), `credential_proof_invalid` (a revoked credential cannot make a valid non-revocation proof, and the verifier cannot tell it from any other invalid credential proof), `issuer_not_trusted`,
`request_nonce_does_not_match_the_challenge_and_nickname` (another challenge or nickname went into the request), `request_restrictions_changed_by_the_presenter`, `status_list_too_old`, and the reasons of R1/R2
(for example `challenge_mismatch`).
"""
from __future__ import annotations

import hashlib
import json
import re
import threading
import time
from typing import Any, Dict, List, Mapping, NamedTuple, Optional, Sequence, Set, Tuple

from airs_zero_knowledge_privacy_recipes.core.challenges_that_cover_the_message_of_a_composition import derive_a_challenge_wire_text_that_covers_the_message_of_a_composition
from airs_zero_knowledge_privacy_recipes.core.hash_uses_with_domain_separation_labels import compute_scoped_nickname
from airs_zero_knowledge_privacy_recipes.core.protocol_conventions_and_encodings import (
  DEFAULT_MAXIMUM_ROOT_AGE_IN_SECONDS, DEFAULT_MINIMUM_LIST_SIZE, canonicalize_origin_text, convert_origin_and_period_text_to_scope_field_element, decode_challenge_from_wire_text,
  decode_field_element_from_wire_text, encode_field_element_as_wire_text, generate_fresh_challenge_wire_text)
from airs_zero_knowledge_privacy_recipes.presentations.list_membership_presentations import PresentationCannotBeCreated
from airs_zero_knowledge_privacy_recipes.recipe_modules_locator import load_recipe_module

SCOPED_NICKNAME_RECIPE = load_recipe_module("r1-scoped-nickname-presentation", "scoped_nickname_presentation")
LIST_MEMBERSHIP_RECIPE = load_recipe_module("r2-list-membership-property-proof", "list_membership_property_proof")
CREDENTIAL_LIBRARY_MODULE = load_recipe_module("r9-hidden-qualification", "anoncreds_credential_library_behind_our_own_interface")

CredentialLibraryRefused = CREDENTIAL_LIBRARY_MODULE.CredentialLibraryRefused
IssuerPublicRecord = CREDENTIAL_LIBRARY_MODULE.IssuerPublicRecord
CredentialToPresent = CREDENTIAL_LIBRARY_MODULE.CredentialToPresent
ProvenPredicate = CREDENTIAL_LIBRARY_MODULE.ProvenPredicate

COMPOSITION_NAME_FOR_HIDDEN_QUALIFICATIONS = "hidden-qualification"
COMPOSITION_TAG_INSIDE_A_PRESENTATION = "hidden-qualification"
NONCE_LABEL_TEXT = "airs-zkpr-v1/hidden-qualification-nonce"
MESSAGE_LABEL_OCTETS_OF_A_QUALIFICATION = b"qualification\x00"
DEFAULT_NICKNAME_PERIOD_OF_A_HIDDEN_QUALIFICATION = "hidden-qualification"
FORM_OF_THE_AGENT_PRESENTATION_SCOPED_NICKNAME = "scoped-nickname"
FORM_OF_THE_AGENT_PRESENTATION_LIST_MEMBERSHIP = "list-membership"
PREDICATE_TYPE_TEXT_OF_GREATER_OR_EQUAL_IN_A_PROOF = "GE"
DEFAULT_MAXIMUM_AGE_OF_A_STATUS_LIST_IN_SECONDS = 86400
LARGEST_PREDICATE_VALUE_OF_THE_LINKED_LIBRARY = 2147483647
MAXIMUM_NUMBER_OF_SLOTS_IN_A_REQUIREMENT = 4
MAXIMUM_OCTETS_OF_A_CREDENTIAL_PRESENTATION_TEXT = 400000
MAXIMUM_OCTETS_OF_A_PRESENTATION_REQUEST_TEXT = 40000
# `\Z`, not `$`: in Python `$` also matches just before a line end that ends the text, so a name that is followed by a line end (for example "insurance\n") would be accepted. Found by the gate
# of R9 (check 8, 2026-12-17); the other patterns of this repository already end in `\Z`.
SLOT_NAME_PATTERN = re.compile(r"^[a-z][a-z0-9-]{0,39}\Z")
ATTRIBUTE_NAME_PATTERN = re.compile(r"^[a-z][a-z0-9_]{0,39}\Z")
EXPECTED_KEYS_OF_A_PRESENTATION = frozenset({"composition", "form_of_the_agent_presentation", "claimed_nickname_wire_text", "request_answered_text", "credential_presentation_text", "agent_presentation"})


class HiddenQualificationRefused(Exception):
  """An input is malformed or the wallet refuses to prove something that is not true. `reason_code` is a short stable word; messages never contain a link secret, an attribute value or a key."""

  def __init__(self, reason_code: str, safe_message: str) -> None:
    super().__init__(f"{reason_code}: {safe_message}")
    self.reason_code = reason_code
    self.safe_message = safe_message


def _refuse(reason_code: str, safe_message: str) -> HiddenQualificationRefused:
  return HiddenQualificationRefused(reason_code, safe_message)


class CredentialSlotRequirement(NamedTuple):
  """One credential that the relying party asks for. `minimum_integer_value_for_each_attribute`: pairs (attribute name, minimum) proven as "attribute >= minimum". `attribute_name_of_the_expiry_date`: when given,
  proven as "attribute >= today" where today is a number YYYYMMDD of the verifier's own clock. `requires_non_revocation_proof`: the credential must be shown not revoked in the status list that the verifier holds."""
  slot_name: str
  trusted_credential_definition_identifiers: Tuple[str, ...]
  minimum_integer_value_for_each_attribute: Tuple[Tuple[str, int], ...]
  attribute_name_of_the_expiry_date: Optional[str]
  requires_non_revocation_proof: bool


class QualificationRequirement(NamedTuple):
  slots: Tuple[CredentialSlotRequirement, ...]
  maximum_age_of_a_status_list_in_seconds: int


class HiddenQualificationVerdict(NamedTuple):
  """is_accepted: the agent behind `agent_nickname_wire_text` (None in the R2 form) showed a credential that meets the requirement. reason_code: None, else the first failed check."""
  is_accepted: bool
  reason_code: Optional[str]
  agent_nickname_wire_text: Optional[str]


def check_the_qualification_requirement_or_refuse(requirement: Any) -> None:
  if not isinstance(requirement, QualificationRequirement) or not isinstance(requirement.slots, tuple) or not 1 <= len(requirement.slots) <= MAXIMUM_NUMBER_OF_SLOTS_IN_A_REQUIREMENT:
    raise _refuse("requirement_malformed", f"a requirement has 1 to {MAXIMUM_NUMBER_OF_SLOTS_IN_A_REQUIREMENT} slots")
  if not (isinstance(requirement.maximum_age_of_a_status_list_in_seconds, int) and not isinstance(requirement.maximum_age_of_a_status_list_in_seconds, bool)
          and 1 <= requirement.maximum_age_of_a_status_list_in_seconds <= 365 * 86400):
    raise _refuse("requirement_malformed", "the maximum age of a status list is 1 second to one year")
  slot_names: Set[str] = set()
  identifiers_seen_in_earlier_slots: Set[str] = set()
  for slot in requirement.slots:
    if not isinstance(slot, CredentialSlotRequirement) or not isinstance(slot.slot_name, str) or SLOT_NAME_PATTERN.match(slot.slot_name) is None or slot.slot_name in slot_names:
      raise _refuse("requirement_malformed", "a slot name is distinct lowercase letters, digits and hyphens")
    slot_names.add(slot.slot_name)
    identifiers = slot.trusted_credential_definition_identifiers
    if (not isinstance(identifiers, tuple) or not identifiers or len(set(identifiers)) != len(identifiers) or not all(isinstance(identifier, str) and 0 < len(identifier) <= 300 for identifier in identifiers)):
      raise _refuse("requirement_malformed", "a slot trusts at least one credential definition (distinct identifiers)")
    if identifiers_seen_in_earlier_slots.intersection(identifiers):
      raise _refuse("requirement_malformed", "the trusted credential definitions of two slots must not overlap")
    identifiers_seen_in_earlier_slots.update(identifiers)
    attribute_names_asked: List[str] = []
    for pair in slot.minimum_integer_value_for_each_attribute:
      if not (isinstance(pair, tuple) and len(pair) == 2 and isinstance(pair[0], str) and ATTRIBUTE_NAME_PATTERN.match(pair[0]) is not None and isinstance(pair[1], int) and not isinstance(pair[1], bool)
              and 0 <= pair[1] <= LARGEST_PREDICATE_VALUE_OF_THE_LINKED_LIBRARY):
        raise _refuse("requirement_malformed", "a minimum is (attribute name, whole number from 0 to 2^31 - 1)")
      attribute_names_asked.append(pair[0])
    if slot.attribute_name_of_the_expiry_date is not None:
      if not isinstance(slot.attribute_name_of_the_expiry_date, str) or ATTRIBUTE_NAME_PATTERN.match(slot.attribute_name_of_the_expiry_date) is None:
        raise _refuse("requirement_malformed", "the expiry attribute is a lowercase attribute name")
      attribute_names_asked.append(slot.attribute_name_of_the_expiry_date)
    if not attribute_names_asked or len(set(attribute_names_asked)) != len(attribute_names_asked):
      raise _refuse("requirement_malformed", "a slot asks for at least one predicate and for each attribute once")
    if not isinstance(slot.requires_non_revocation_proof, bool):
      raise _refuse("requirement_malformed", "requires_non_revocation_proof is true or false")


def compute_the_number_of_a_day_from_unix_seconds(now_unix_seconds: int) -> int:
  """YYYYMMDD of the UTC day, as a whole number (the value that an expiry date is compared with)."""
  moment = time.gmtime(now_unix_seconds)
  return moment.tm_year * 10000 + moment.tm_mon * 100 + moment.tm_mday


def _canonical_json_text(value: Any) -> str:
  return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _make_the_referent_name(slot_name: str, attribute_name: str, is_the_expiry_predicate: bool) -> str:
  return f"{slot_name}__{attribute_name}__{'not_before_today' if is_the_expiry_predicate else 'at_least'}"


def list_the_predicates_that_a_slot_asks_for(slot: CredentialSlotRequirement, today_number: int) -> List[Tuple[str, ProvenPredicate]]:
  """Pairs (referent name, the predicate that a proof must prove) in a fixed order."""
  asked: List[Tuple[str, ProvenPredicate]] = []
  for attribute_name, minimum in slot.minimum_integer_value_for_each_attribute:
    asked.append((_make_the_referent_name(slot.slot_name, attribute_name, False), ProvenPredicate(attribute_name, PREDICATE_TYPE_TEXT_OF_GREATER_OR_EQUAL_IN_A_PROOF, minimum)))
  if slot.attribute_name_of_the_expiry_date is not None:
    asked.append((_make_the_referent_name(slot.slot_name, slot.attribute_name_of_the_expiry_date, True),
                  ProvenPredicate(slot.attribute_name_of_the_expiry_date, PREDICATE_TYPE_TEXT_OF_GREATER_OR_EQUAL_IN_A_PROOF, today_number)))
  return asked


def _index_the_issuer_records_by_credential_definition(issuer_public_records: Sequence[Any]) -> Dict[str, Any]:
  records_by_identifier: Dict[str, Any] = {}
  for record in issuer_public_records:
    if not isinstance(record, IssuerPublicRecord) or record.credential_definition_identifier in records_by_identifier:
      raise _refuse("issuer_records_malformed", "issuer public records are distinct IssuerPublicRecord values")
    records_by_identifier[record.credential_definition_identifier] = record
  return records_by_identifier


def _compute_the_status_list_timestamp_interval_of_a_slot(slot: CredentialSlotRequirement, records_by_identifier: Mapping[str, Any], library: Any) -> Tuple[int, int]:
  timestamps: List[int] = []
  for identifier in slot.trusted_credential_definition_identifiers:
    record = records_by_identifier.get(identifier)
    if record is None or record.revocation_status_list_text is None or record.revocation_registry_definition_identifier is None:
      raise _refuse("requirement_does_not_fit_the_issuer_records", "a slot that requires non-revocation needs a registry and a status list for each trusted credential definition")
    timestamps.append(library.read_the_timestamp_of_a_status_list(record.revocation_status_list_text))
  return min(timestamps), max(timestamps)


def make_the_presentation_request_body_of_the_relying_party(*, requirement: QualificationRequirement, issuer_public_records: Sequence[Any], today_number: int, library: Any) -> Dict[str, Any]:
  """The AnonCreds presentation request WITHOUT its nonce: only the verifier's own data goes in (the requirement, today, the status lists it holds)."""
  check_the_qualification_requirement_or_refuse(requirement)
  records_by_identifier = _index_the_issuer_records_by_credential_definition(issuer_public_records)
  requested_predicates: Dict[str, Any] = {}
  for slot in requirement.slots:
    for identifier in slot.trusted_credential_definition_identifiers:
      if identifier not in records_by_identifier:
        raise _refuse("requirement_does_not_fit_the_issuer_records", "every trusted credential definition needs an issuer public record")
    restrictions = [{"cred_def_id": identifier} for identifier in slot.trusted_credential_definition_identifiers]
    non_revoked = None
    if slot.requires_non_revocation_proof:
      earliest, latest = _compute_the_status_list_timestamp_interval_of_a_slot(slot, records_by_identifier, library)
      non_revoked = {"from": earliest, "to": latest}
    for referent_name, predicate in list_the_predicates_that_a_slot_asks_for(slot, today_number):
      entry: Dict[str, Any] = {"name": predicate.attribute_name, "p_type": ">=", "p_value": predicate.value, "restrictions": restrictions}
      if non_revoked is not None:
        entry["non_revoked"] = dict(non_revoked)
      requested_predicates[referent_name] = entry
  return {"name": CREDENTIAL_LIBRARY_MODULE.NAME_OF_THE_PRESENTATION_REQUEST_OF_THIS_REPOSITORY, "version": CREDENTIAL_LIBRARY_MODULE.VERSION_OF_THE_PRESENTATION_REQUEST_OF_THIS_REPOSITORY,
          "requested_attributes": {}, "requested_predicates": requested_predicates}


def derive_the_nonce_text_of_a_credential_presentation(*, fresh_challenge_wire_text: str, claimed_nickname_wire_text: Optional[str], request_body: Mapping[str, Any]) -> str:
  """The 80-bit decimal nonce of the linked library: the first 10 octets of SHA-256(label, challenge, nickname (empty in the R2 form), digest of the request body). It binds the credential presentation to
  this verifier's challenge, to the agent's nickname and to the exact request."""
  request_body_digest = hashlib.sha256(_canonical_json_text(request_body).encode("utf-8")).digest()
  octets = hashlib.sha256(NONCE_LABEL_TEXT.encode("ascii") + b"\x00" + fresh_challenge_wire_text.encode("ascii") + b"\x00" + (claimed_nickname_wire_text or "").encode("ascii") + b"\x00"
                          + request_body_digest).digest()[:10]
  return str(int.from_bytes(octets, "big"))


def make_the_presentation_request_text_with_its_nonce(*, requirement: QualificationRequirement, issuer_public_records: Sequence[Any], today_number: int, fresh_challenge_wire_text: str,
                                                      claimed_nickname_wire_text: Optional[str], library: Any) -> str:
  body = make_the_presentation_request_body_of_the_relying_party(requirement=requirement, issuer_public_records=issuer_public_records, today_number=today_number, library=library)
  request = dict(body)
  request["nonce"] = derive_the_nonce_text_of_a_credential_presentation(fresh_challenge_wire_text=fresh_challenge_wire_text, claimed_nickname_wire_text=claimed_nickname_wire_text, request_body=body)
  return _canonical_json_text(request)


def make_the_challenge_that_covers_a_qualification_presentation(fresh_challenge_wire_text: str, request_answered_text: str, credential_presentation_text: str) -> str:
  """The challenge of the R1/R2 presentation: it covers the digest of the request that was answered and the digest of the credential presentation."""
  return derive_a_challenge_wire_text_that_covers_the_message_of_a_composition(
    COMPOSITION_NAME_FOR_HIDDEN_QUALIFICATIONS, fresh_challenge_wire_text,
    MESSAGE_LABEL_OCTETS_OF_A_QUALIFICATION + hashlib.sha256(request_answered_text.encode("utf-8")).digest() + hashlib.sha256(credential_presentation_text.encode("utf-8")).digest())


def compute_the_nickname_of_an_agent_at_a_verifier(*, secret_scalar: int, verifier_origin: str, nickname_period: str = DEFAULT_NICKNAME_PERIOD_OF_A_HIDDEN_QUALIFICATION) -> str:
  """The agent's own R1 nickname at the verifier (the value that its R1 presentation will show): computed locally, no proof is needed."""
  return encode_field_element_as_wire_text(compute_scoped_nickname(convert_origin_and_period_text_to_scope_field_element(verifier_origin, nickname_period), secret_scalar))


def _make_the_default_library() -> Any:
  return CREDENTIAL_LIBRARY_MODULE.AnonCredsVersion_0_2_3_CredentialLibrary()


def _make_the_nickname_wire_text_or_none_for_the_form(*, form_of_the_agent_presentation: str, secret_scalar: Optional[int], verifier_origin: str, nickname_period: str) -> Optional[str]:
  if form_of_the_agent_presentation == FORM_OF_THE_AGENT_PRESENTATION_SCOPED_NICKNAME:
    return compute_the_nickname_of_an_agent_at_a_verifier(secret_scalar=secret_scalar, verifier_origin=verifier_origin, nickname_period=nickname_period)
  if form_of_the_agent_presentation == FORM_OF_THE_AGENT_PRESENTATION_LIST_MEMBERSHIP:
    return None
  raise _refuse("form_unknown", "the form of the agent presentation is `scoped-nickname` or `list-membership`")


def assemble_a_hidden_qualification_presentation(*, form_of_the_agent_presentation: str, claimed_nickname_wire_text: Optional[str], request_answered_text: str, credential_presentation_text: str,
                                                 fresh_challenge_wire_text: str, secret_scalar: int, published_list_text: str, signed_root_record: Dict[str, Any],
                                                 trusted_publisher_public_keys_hexadecimal: Sequence[str], verifier_origin: str, nickname_period: str,
                                                 minimum_list_size: int = DEFAULT_MINIMUM_LIST_SIZE, maximum_root_age_in_seconds: int = DEFAULT_MAXIMUM_ROOT_AGE_IN_SECONDS,
                                                 now_unix_seconds: Optional[int] = None, groth16_proof_generation_engine: Any = None) -> Dict[str, Any]:
  """Ties a credential presentation to an agent: a real R1 or R2 presentation whose challenge covers the digests of the request answered and of the credential presentation. No check of the
  credential presentation is made here (the gates use this function to build what a CHEATING wallet would send)."""
  challenge = make_the_challenge_that_covers_a_qualification_presentation(fresh_challenge_wire_text, request_answered_text, credential_presentation_text)
  if form_of_the_agent_presentation == FORM_OF_THE_AGENT_PRESENTATION_SCOPED_NICKNAME:
    agent_presentation = SCOPED_NICKNAME_RECIPE.create_scoped_nickname_presentation(
      secret_scalar=secret_scalar, published_list_text=published_list_text, signed_root_record=signed_root_record, trusted_publisher_public_keys_hexadecimal=trusted_publisher_public_keys_hexadecimal,
      relying_party_origin=verifier_origin, nickname_period=nickname_period, challenge=challenge, minimum_list_size=minimum_list_size, maximum_root_age_in_seconds=maximum_root_age_in_seconds,
      now_unix_seconds=now_unix_seconds, groth16_proof_generation_engine=groth16_proof_generation_engine)
  elif form_of_the_agent_presentation == FORM_OF_THE_AGENT_PRESENTATION_LIST_MEMBERSHIP:
    agent_presentation = LIST_MEMBERSHIP_RECIPE.create_list_membership_property_presentation(
      secret_scalar=secret_scalar, published_list_text=published_list_text, signed_root_record=signed_root_record, trusted_publisher_public_keys_hexadecimal=trusted_publisher_public_keys_hexadecimal,
      challenge=challenge, minimum_list_size=minimum_list_size, maximum_root_age_in_seconds=maximum_root_age_in_seconds, now_unix_seconds=now_unix_seconds,
      groth16_proof_generation_engine=groth16_proof_generation_engine)
  else:
    raise _refuse("form_unknown", "the form of the agent presentation is `scoped-nickname` or `list-membership`")
  return {"composition": COMPOSITION_TAG_INSIDE_A_PRESENTATION, "form_of_the_agent_presentation": form_of_the_agent_presentation, "claimed_nickname_wire_text": claimed_nickname_wire_text,
          "request_answered_text": request_answered_text, "credential_presentation_text": credential_presentation_text, "agent_presentation": agent_presentation}


def _choose_the_credential_of_the_wallet_for_a_slot(*, slot: CredentialSlotRequirement, credential_texts_of_the_wallet: Sequence[str], library: Any) -> Tuple[str, Any]:
  if not credential_texts_of_the_wallet:
    raise _refuse("no_credential_in_the_wallet", "the wallet holds no credential")
  for credential_text in credential_texts_of_the_wallet:
    facts = library.read_the_facts_of_a_credential(credential_text)
    if facts.credential_definition_identifier in slot.trusted_credential_definition_identifiers:
      return credential_text, facts
  raise _refuse("issuer_not_trusted", f"no credential of the wallet is from a credential definition that the slot `{slot.slot_name}` trusts")


def _make_the_wallet_check_its_credential_against_a_slot(*, slot: CredentialSlotRequirement, facts: Any, today_number: int, now_unix_seconds: int, maximum_age_of_a_status_list_in_seconds: int,
                                                        record: Any, library: Any) -> None:
  """The honest wallet refuses to prove what is not true, in this order: status list too old, revoked, expired, below a minimum. (A cheating wallet that skips this gets the verifier's codes.)"""
  if slot.requires_non_revocation_proof:
    if facts.revocation_registry_identifier is None or facts.revocation_registry_index is None or record.revocation_status_list_text is None:
      raise _refuse("credential_has_no_revocation_registry", "the slot requires non-revocation but the credential has no revocation registry")
    status_list_timestamp = library.read_the_timestamp_of_a_status_list(record.revocation_status_list_text)
    if now_unix_seconds - status_list_timestamp > maximum_age_of_a_status_list_in_seconds:
      raise _refuse("status_list_too_old", "the status list that the wallet holds is older than the verifier accepts")
    if library.read_whether_a_registry_index_is_revoked_in_a_status_list(record.revocation_status_list_text, facts.revocation_registry_index):
      raise _refuse("credential_revoked", "the status list lists this credential as revoked")
  if slot.attribute_name_of_the_expiry_date is not None:
    try:
      expiry_number = int(facts.raw_attribute_values[slot.attribute_name_of_the_expiry_date])
    except (KeyError, ValueError) as problem:
      raise _refuse("credential_attribute_unusable", "the credential has no whole-number expiry attribute of that name") from problem
    if expiry_number < today_number:
      raise _refuse("credential_expired", "the credential's expiry date is before today")
  for attribute_name, minimum in slot.minimum_integer_value_for_each_attribute:
    try:
      value = int(facts.raw_attribute_values[attribute_name])
    except (KeyError, ValueError) as problem:
      raise _refuse("credential_attribute_unusable", "the credential has no whole-number attribute of that name") from problem
    if value < minimum:
      raise _refuse("qualification_not_met", "the credential's value is below the minimum that the verifier asks for")


def _collect_the_public_documents_of_the_trusted_issuers(issuer_public_records: Sequence[Any]) -> Tuple[Dict[str, str], Dict[str, str], Dict[str, str], List[str]]:
  schemas: Dict[str, str] = {}
  credential_definitions: Dict[str, str] = {}
  registry_definitions: Dict[str, str] = {}
  status_lists: List[str] = []
  for record in issuer_public_records:
    schemas[record.schema_identifier] = record.schema_text
    credential_definitions[record.credential_definition_identifier] = record.credential_definition_text
    if record.revocation_registry_definition_identifier is not None and record.revocation_registry_definition_text is not None:
      registry_definitions[record.revocation_registry_definition_identifier] = record.revocation_registry_definition_text
    if record.revocation_status_list_text is not None:
      status_lists.append(record.revocation_status_list_text)
  return schemas, credential_definitions, registry_definitions, status_lists


def create_a_hidden_qualification_presentation(*, requirement: QualificationRequirement, issuer_public_records: Sequence[Any], credential_texts_of_the_wallet: Sequence[str], link_secret_text: str,
                                               fresh_challenge_wire_text_of_the_verifier: str, form_of_the_agent_presentation: str, secret_scalar: int, published_list_text: str,
                                               signed_root_record: Dict[str, Any], trusted_publisher_public_keys_hexadecimal: Sequence[str], verifier_origin: str,
                                               nickname_period: str = DEFAULT_NICKNAME_PERIOD_OF_A_HIDDEN_QUALIFICATION, minimum_list_size: int = DEFAULT_MINIMUM_LIST_SIZE,
                                               maximum_root_age_in_seconds: int = DEFAULT_MAXIMUM_ROOT_AGE_IN_SECONDS, now_unix_seconds: Optional[int] = None,
                                               groth16_proof_generation_engine: Any = None, credential_library: Any = None) -> Dict[str, Any]:
  """Wallet side. Raises HiddenQualificationRefused (with a reason code) rather than make a presentation that no honest verifier would accept; a refusal of the linked library is turned into one of the
  codes of this module (a predicate that cannot be proven becomes `qualification_not_met`)."""
  library = credential_library if credential_library is not None else _make_the_default_library()
  current_time = int(time.time()) if now_unix_seconds is None else now_unix_seconds
  today_number = compute_the_number_of_a_day_from_unix_seconds(current_time)
  check_the_qualification_requirement_or_refuse(requirement)
  try:
    decode_challenge_from_wire_text(fresh_challenge_wire_text_of_the_verifier)
  except (ValueError, TypeError) as problem:
    raise _refuse("fresh_challenge_malformed", "the verifier's fresh challenge is a canonical non-zero wire text") from problem
  records_by_identifier = _index_the_issuer_records_by_credential_definition(issuer_public_records)
  chosen_credentials: List[Tuple[CredentialSlotRequirement, str, Any, Any]] = []
  for slot in requirement.slots:
    credential_text, facts = _choose_the_credential_of_the_wallet_for_a_slot(slot=slot, credential_texts_of_the_wallet=credential_texts_of_the_wallet, library=library)
    record = records_by_identifier.get(facts.credential_definition_identifier)
    if record is None:
      raise _refuse("requirement_does_not_fit_the_issuer_records", "the issuer records lack the credential definition of the wallet's credential")
    _make_the_wallet_check_its_credential_against_a_slot(slot=slot, facts=facts, today_number=today_number, now_unix_seconds=current_time,
                                                         maximum_age_of_a_status_list_in_seconds=requirement.maximum_age_of_a_status_list_in_seconds, record=record, library=library)
    chosen_credentials.append((slot, credential_text, facts, record))
  claimed_nickname = _make_the_nickname_wire_text_or_none_for_the_form(form_of_the_agent_presentation=form_of_the_agent_presentation, secret_scalar=secret_scalar, verifier_origin=verifier_origin,
                                                                       nickname_period=nickname_period)
  request_text = make_the_presentation_request_text_with_its_nonce(requirement=requirement, issuer_public_records=issuer_public_records, today_number=today_number,
                                                                   fresh_challenge_wire_text=fresh_challenge_wire_text_of_the_verifier, claimed_nickname_wire_text=claimed_nickname, library=library)
  credentials_to_present: List[Any] = []
  for slot, credential_text, facts, record in chosen_credentials:
    revocation_state_inputs = None
    status_list_timestamp = None
    if slot.requires_non_revocation_proof:
      status_list_timestamp = library.read_the_timestamp_of_a_status_list(record.revocation_status_list_text)
      revocation_state_inputs = (record.revocation_registry_definition_text, record.revocation_status_list_text, library.read_the_tails_file_path_of_a_registry_definition(record.revocation_registry_definition_text))
    referents = tuple(referent_name for referent_name, _predicate in list_the_predicates_that_a_slot_asks_for(slot, today_number))
    credentials_to_present.append(CredentialToPresent(credential_text, referents, status_list_timestamp, revocation_state_inputs))
  schemas, credential_definitions, _registry_definitions, _status_lists = _collect_the_public_documents_of_the_trusted_issuers(issuer_public_records)
  try:
    credential_presentation_text = library.create_a_credential_presentation(presentation_request_text=request_text, credentials_to_present=credentials_to_present, link_secret_text=link_secret_text,
                                                                           schemas_by_identifier_text=schemas, credential_definitions_by_identifier_text=credential_definitions)
  except CredentialLibraryRefused as problem:
    if problem.reason_code == "predicate_not_satisfied":
      raise _refuse("qualification_not_met", "the linked library cannot prove a predicate that the credential does not satisfy") from problem
    raise _refuse(problem.reason_code, problem.safe_message) from problem
  try:
    return assemble_a_hidden_qualification_presentation(
      form_of_the_agent_presentation=form_of_the_agent_presentation, claimed_nickname_wire_text=claimed_nickname, request_answered_text=request_text,
      credential_presentation_text=credential_presentation_text, fresh_challenge_wire_text=fresh_challenge_wire_text_of_the_verifier, secret_scalar=secret_scalar,
      published_list_text=published_list_text, signed_root_record=signed_root_record, trusted_publisher_public_keys_hexadecimal=trusted_publisher_public_keys_hexadecimal,
      verifier_origin=verifier_origin, nickname_period=nickname_period, minimum_list_size=minimum_list_size, maximum_root_age_in_seconds=maximum_root_age_in_seconds, now_unix_seconds=current_time,
      groth16_proof_generation_engine=groth16_proof_generation_engine)
  except PresentationCannotBeCreated as problem:
    raise _refuse(problem.reason_code, "the AIRS presentation cannot be made: " + problem.reason_code) from problem


def name_the_difference_between_the_request_answered_and_the_request_made(request_answered_text: str, own_request_text: str) -> str:
  """The two texts differ (the caller checked). Gives the most specific reason: only the nonce differs (another challenge or another nickname went into it); the restrictions of a predicate were
  changed or removed by the presenter; anything else."""
  try:
    answered = json.loads(request_answered_text)
    own = json.loads(own_request_text)
  except ValueError:
    return "request_answered_is_not_the_one_made_by_this_verifier"
  if not isinstance(answered, dict):
    return "request_answered_is_not_the_one_made_by_this_verifier"
  answered_without_nonce = {key: value for key, value in answered.items() if key != "nonce"}
  own_without_nonce = {key: value for key, value in own.items() if key != "nonce"}
  if answered_without_nonce == own_without_nonce:
    return "request_nonce_does_not_match_the_challenge_and_nickname"
  answered_predicates = answered.get("requested_predicates")
  if isinstance(answered_predicates, dict):
    own_predicates = own["requested_predicates"]
    for referent_name, own_entry in own_predicates.items():
      answered_entry = answered_predicates.get(referent_name)
      if isinstance(answered_entry, dict) and answered_entry.get("restrictions") != own_entry["restrictions"]:
        return "request_restrictions_changed_by_the_presenter"
  return "request_answered_is_not_the_one_made_by_this_verifier"


def _compare_the_claims_of_a_credential_presentation_with_the_requirement(*, claims: Any, requirement: QualificationRequirement, records_by_identifier: Mapping[str, Any], today_number: int,
                                                                          now_unix_seconds: int, library: Any) -> Optional[str]:
  """Returns None or the first reason. Everything compared here is read from the PRESENTATION and the verifier's own data (the linked library does not make these comparisons itself)."""
  if claims.number_of_revealed_attributes or claims.number_of_self_attested_attributes or claims.number_of_unrevealed_attributes:
    return "credential_presentation_claims_more_than_asked"
  slot_by_sub_proof_index: Dict[int, CredentialSlotRequirement] = {}
  for sub_proof_index, sub_proof in enumerate(claims.sub_proofs):
    matching_slots = [slot for slot in requirement.slots if sub_proof.credential_definition_identifier in slot.trusted_credential_definition_identifiers]
    if not matching_slots:
      return "issuer_not_trusted"
    if matching_slots[0] in slot_by_sub_proof_index.values():
      return "credential_presentation_does_not_answer_the_request"
    slot_by_sub_proof_index[sub_proof_index] = matching_slots[0]
  if len(slot_by_sub_proof_index) != len(requirement.slots):
    return "credential_presentation_does_not_answer_the_request"
  for sub_proof_index, slot in slot_by_sub_proof_index.items():
    sub_proof = claims.sub_proofs[sub_proof_index]
    record = records_by_identifier[sub_proof.credential_definition_identifier]
    if slot.requires_non_revocation_proof:
      if sub_proof.revocation_registry_identifier != record.revocation_registry_definition_identifier or sub_proof.status_list_timestamp is None:
        return "credential_presentation_does_not_answer_the_request"
      held_timestamp = library.read_the_timestamp_of_a_status_list(record.revocation_status_list_text)
      if now_unix_seconds - held_timestamp > requirement.maximum_age_of_a_status_list_in_seconds:
        return "status_list_too_old"
      if sub_proof.status_list_timestamp != held_timestamp:
        return "status_list_used_by_the_presenter_is_not_the_requested_one"
    elif sub_proof.status_list_timestamp is not None:
      # Only a timestamp is a claim of non-revocation. The linked library names the registry of a credential that HAS one in every presentation of it (`rev_reg_id`, with `timestamp` null when no
      # non-revocation proof is made), so an honest presentation of such a credential for a slot that does not ask for non-revocation carries the registry and no timestamp. An earlier version of
      # this line refused the registry too, and so refused every credential of an issuer with a revocation registry in a slot without the demand (found by check 8 of gate C7.1, 2026-12-17).
      return "credential_presentation_does_not_answer_the_request"
    asked = list_the_predicates_that_a_slot_asks_for(slot, today_number)
    for referent_name, _predicate in asked:
      if claims.index_of_the_sub_proof_for_each_predicate_referent.get(referent_name) != sub_proof_index:
        return "credential_presentation_does_not_answer_the_request"
    asked_predicates = sorted((predicate.attribute_name, predicate.predicate_type_text, predicate.value) for _referent_name, predicate in asked)
    proven_predicates = sorted((predicate.attribute_name, predicate.predicate_type_text, predicate.value) for predicate in sub_proof.predicates)
    if asked_predicates != proven_predicates:
      return "predicate_does_not_match_the_request"
  if set(claims.index_of_the_sub_proof_for_each_predicate_referent.keys()) != {referent_name for slot in requirement.slots for referent_name, _predicate in list_the_predicates_that_a_slot_asks_for(slot, today_number)}:
    return "credential_presentation_does_not_answer_the_request"
  return None


def verify_a_hidden_qualification_presentation(*, presentation: Any, requirement: QualificationRequirement, issuer_public_records: Sequence[Any], fresh_challenge_wire_text: str, verifier_origin: str,
                                               nickname_period: str = DEFAULT_NICKNAME_PERIOD_OF_A_HIDDEN_QUALIFICATION, trusted_signed_list_roots: Any,
                                               minimum_list_size: int = DEFAULT_MINIMUM_LIST_SIZE, maximum_root_age_in_seconds: int = DEFAULT_MAXIMUM_ROOT_AGE_IN_SECONDS,
                                               challenge_registry: Any = None, now_unix_seconds: Optional[int] = None, groth16_verification_engine: Any = None,
                                               credential_library: Any = None) -> HiddenQualificationVerdict:
  """Verifier side. `requirement`, `issuer_public_records`, `verifier_origin`, `nickname_period` and the fresh challenge are the verifier's OWN values; nothing of them is taken from the presentation.
  Order of the checks: shape of the presentation; the request the presenter says it answered equals the one made here; what the credential presentation claims (issuer trusted, status list held and
  young enough, exactly the predicates asked); the R1/R2 presentation under the challenge that covers both digests; the nickname named is the nickname proved; the linked library's verification
  with the nonce recomputed from the verified nickname."""
  library = credential_library if credential_library is not None else _make_the_default_library()
  current_time = int(time.time()) if now_unix_seconds is None else now_unix_seconds
  if not (isinstance(presentation, dict) and set(presentation.keys()) == EXPECTED_KEYS_OF_A_PRESENTATION and presentation["composition"] == COMPOSITION_TAG_INSIDE_A_PRESENTATION):
    return HiddenQualificationVerdict(False, "presentation_malformed", None)
  form = presentation["form_of_the_agent_presentation"]
  claimed_nickname = presentation["claimed_nickname_wire_text"]
  request_answered_text = presentation["request_answered_text"]
  credential_presentation_text = presentation["credential_presentation_text"]
  if form not in (FORM_OF_THE_AGENT_PRESENTATION_SCOPED_NICKNAME, FORM_OF_THE_AGENT_PRESENTATION_LIST_MEMBERSHIP):
    return HiddenQualificationVerdict(False, "presentation_malformed", None)
  if not (isinstance(request_answered_text, str) and 0 < len(request_answered_text.encode("utf-8")) <= MAXIMUM_OCTETS_OF_A_PRESENTATION_REQUEST_TEXT
          and isinstance(credential_presentation_text, str) and 0 < len(credential_presentation_text.encode("utf-8")) <= MAXIMUM_OCTETS_OF_A_CREDENTIAL_PRESENTATION_TEXT):
    return HiddenQualificationVerdict(False, "presentation_malformed", None)
  if form == FORM_OF_THE_AGENT_PRESENTATION_LIST_MEMBERSHIP:
    if claimed_nickname is not None:
      return HiddenQualificationVerdict(False, "presentation_malformed", None)
  else:
    try:
      decode_field_element_from_wire_text(claimed_nickname, "the claimed nickname")
    except (ValueError, TypeError):
      return HiddenQualificationVerdict(False, "presentation_malformed", None)
  try:
    decode_challenge_from_wire_text(fresh_challenge_wire_text)
  except (ValueError, TypeError):
    return HiddenQualificationVerdict(False, "fresh_challenge_malformed", None)
  try:
    check_the_qualification_requirement_or_refuse(requirement)
    records_by_identifier = _index_the_issuer_records_by_credential_definition(issuer_public_records)
    today_number = compute_the_number_of_a_day_from_unix_seconds(current_time)
    own_request_text = make_the_presentation_request_text_with_its_nonce(requirement=requirement, issuer_public_records=issuer_public_records, today_number=today_number,
                                                                         fresh_challenge_wire_text=fresh_challenge_wire_text, claimed_nickname_wire_text=claimed_nickname, library=library)
  except (HiddenQualificationRefused, CredentialLibraryRefused) as problem:
    return HiddenQualificationVerdict(False, getattr(problem, "reason_code", "verifier_configuration_malformed"), None)
  if request_answered_text != own_request_text:
    return HiddenQualificationVerdict(False, name_the_difference_between_the_request_answered_and_the_request_made(request_answered_text, own_request_text), None)
  try:
    claims = library.list_what_a_credential_presentation_claims(credential_presentation_text)
  except CredentialLibraryRefused:
    return HiddenQualificationVerdict(False, "credential_presentation_malformed", None)
  reason = _compare_the_claims_of_a_credential_presentation_with_the_requirement(claims=claims, requirement=requirement, records_by_identifier=records_by_identifier, today_number=today_number,
                                                                                 now_unix_seconds=current_time, library=library)
  if reason is not None:
    return HiddenQualificationVerdict(False, reason, None)
  expected_challenge = make_the_challenge_that_covers_a_qualification_presentation(fresh_challenge_wire_text, request_answered_text, credential_presentation_text)
  agent_presentation = presentation["agent_presentation"]
  verified_nickname: Optional[str] = None
  if form == FORM_OF_THE_AGENT_PRESENTATION_SCOPED_NICKNAME:
    result = SCOPED_NICKNAME_RECIPE.verify_scoped_nickname_presentation(
      presentation=agent_presentation, relying_party_origin=verifier_origin, nickname_period=nickname_period, expected_challenge=expected_challenge, trusted_signed_list_roots=trusted_signed_list_roots,
      maximum_root_age_in_seconds=maximum_root_age_in_seconds, minimum_list_size=minimum_list_size, challenge_registry=challenge_registry, now_unix_seconds=current_time,
      groth16_verification_engine=groth16_verification_engine)
    if not result.is_valid:
      return HiddenQualificationVerdict(False, result.reason_for_rejection, None)
    verified_nickname = result.nickname
    if verified_nickname != claimed_nickname:
      return HiddenQualificationVerdict(False, "nickname_does_not_match_the_claimed_one", None)
  else:
    result = LIST_MEMBERSHIP_RECIPE.verify_list_membership_property_presentation(
      presentation=agent_presentation, expected_challenge=expected_challenge, trusted_signed_list_roots=trusted_signed_list_roots, maximum_root_age_in_seconds=maximum_root_age_in_seconds,
      minimum_list_size=minimum_list_size, challenge_registry=challenge_registry, now_unix_seconds=current_time, groth16_verification_engine=groth16_verification_engine)
    if not result.is_valid:
      return HiddenQualificationVerdict(False, result.reason_for_rejection, None)
  schemas, credential_definitions, registry_definitions, status_lists = _collect_the_public_documents_of_the_trusted_issuers(issuer_public_records)
  try:
    library_accepts_the_presentation = library.verify_a_credential_presentation(
      presentation_text=credential_presentation_text, presentation_request_text=own_request_text, schemas_by_identifier_text=schemas, credential_definitions_by_identifier_text=credential_definitions,
      revocation_registry_definitions_by_identifier_text=registry_definitions, revocation_status_list_texts=status_lists)
  except CredentialLibraryRefused:
    return HiddenQualificationVerdict(False, "credential_proof_invalid", None)
  if not library_accepts_the_presentation:
    return HiddenQualificationVerdict(False, "credential_proof_invalid", None)
  return HiddenQualificationVerdict(True, None, verified_nickname)


class HiddenQualificationVerifier:
  """A relying party that asks for ONE requirement: it issues fresh challenges (each works once) and verifies presentations. Thread-safe. The issuer records can be replaced when an issuer publishes a
  new status list (`replace_the_issuer_public_records`)."""

  def __init__(self, *, requirement: QualificationRequirement, issuer_public_records: Sequence[Any], verifier_origin: str, trusted_signed_list_roots: Any,
               nickname_period: str = DEFAULT_NICKNAME_PERIOD_OF_A_HIDDEN_QUALIFICATION, minimum_list_size: int = DEFAULT_MINIMUM_LIST_SIZE,
               maximum_root_age_in_seconds: int = DEFAULT_MAXIMUM_ROOT_AGE_IN_SECONDS, credential_library: Any = None) -> None:
    check_the_qualification_requirement_or_refuse(requirement)
    canonicalize_origin_text(verifier_origin)
    self.requirement = requirement
    self.verifier_origin = verifier_origin
    self.nickname_period = nickname_period
    self._issuer_public_records = tuple(issuer_public_records)
    self._trusted_signed_list_roots = trusted_signed_list_roots
    self._minimum_list_size = minimum_list_size
    self._maximum_root_age_in_seconds = maximum_root_age_in_seconds
    self._credential_library = credential_library
    self._outstanding_fresh_challenges: Set[str] = set()
    self._lock = threading.Lock()

  def __repr__(self) -> str:
    return f"HiddenQualificationVerifier(origin={self.verifier_origin!r}, slots={[slot.slot_name for slot in self.requirement.slots]})"

  def replace_the_issuer_public_records(self, issuer_public_records: Sequence[Any]) -> None:
    with self._lock:
      self._issuer_public_records = tuple(issuer_public_records)

  def get_the_issuer_public_records(self) -> Tuple[Any, ...]:
    with self._lock:
      return self._issuer_public_records

  def issue_a_fresh_challenge_for_one_request(self) -> str:
    fresh_challenge = generate_fresh_challenge_wire_text()
    with self._lock:
      self._outstanding_fresh_challenges.add(fresh_challenge)
    return fresh_challenge

  def verify_a_presentation(self, *, presentation: Any, fresh_challenge_wire_text: str, challenge_registry: Any = None, now_unix_seconds: Optional[int] = None,
                            groth16_verification_engine: Any = None) -> HiddenQualificationVerdict:
    """The fresh challenge must have been issued by this verifier and is spent now (a second attempt with it is refused as `fresh_challenge_unknown`)."""
    with self._lock:
      challenge_was_issued = isinstance(fresh_challenge_wire_text, str) and fresh_challenge_wire_text in self._outstanding_fresh_challenges
      self._outstanding_fresh_challenges.discard(fresh_challenge_wire_text)
      records = self._issuer_public_records
    if not challenge_was_issued:
      return HiddenQualificationVerdict(False, "fresh_challenge_unknown", None)
    return verify_a_hidden_qualification_presentation(
      presentation=presentation, requirement=self.requirement, issuer_public_records=records, fresh_challenge_wire_text=fresh_challenge_wire_text, verifier_origin=self.verifier_origin,
      nickname_period=self.nickname_period, trusted_signed_list_roots=self._trusted_signed_list_roots, minimum_list_size=self._minimum_list_size,
      maximum_root_age_in_seconds=self._maximum_root_age_in_seconds, challenge_registry=challenge_registry, now_unix_seconds=now_unix_seconds,
      groth16_verification_engine=groth16_verification_engine, credential_library=self._credential_library)
