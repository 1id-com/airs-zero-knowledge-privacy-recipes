"""R10 Same Subject (draft Section 5.10): credentials from DIFFERENT issuers (an insurer and a regulator) are shown to be about ONE subject, without saying who. The credentials are AnonCreds credentials
(library `anoncreds` 0.2.3, Apache-2.0, behind the interface of R9: `recipes/r9-hidden-qualification`); the agent is a member of an AIRS list and proves it with a real R1 or R2 presentation.

THE BINDING. Every AnonCreds credential is issued to a commitment to the wallet's LINK SECRET; a presentation that shows several credentials proves, in ONE proof, knowledge of one link secret behind all of
them. A verifier that accepts a presentation of an insurer's credential and a regulator's credential therefore knows that one holder of one link secret is behind both. A wallet that holds credentials of two
different subjects (two link secrets) cannot make that proof for a mixture: the library says the proof is invalid. The presentation is tied to an AIRS agent exactly as in R9 (the verifier's challenge, the agent's
nickname and a digest of the credential presentation go into the nonce and into the challenge of the R1 or R2 presentation).

ISSUANCE IS BOUND TO AN AIRS PRESENTATION. The issuer's offer carries a nonce. The wallet makes its credential request (which commits to its link secret), then a REAL R1 presentation whose challenge covers the
offer's nonce and the digest of the request. The issuer verifies that presentation (the requester is a member of the agents' list; its nickname at the issuer's scope is the same however often it asks) and
issues only then, and only once for each nickname and credential definition (the issuer's rule "one credential per agent"). A request other than the one covered, a replayed presentation, an unlisted agent and a
second request of the same nickname are refused.

WHAT THIS COMPOSITION DOES NOT DO (draft Section 5.10 and Table 3; shown by tests in gate C7.2): the only tie between an AIRS agent and a link secret is the issuer's rule that a credential is issued to the agent
whose presentation covered the request. After issuance NOTHING ties the link secret to the AIRS secret: a lender that holds credentials and their link secret can answer a borrower's challenge with a valid AnonCreds
proof and a borrower with its own AIRS membership then passes. Only a proof that ties the link secret to the AIRS secret in ONE proof (Longfellow-style) would stop that; it is not built. The issuer also learns the
nickname of the agent at its own scope, and the verifier learns which issuers' credentials it asked for.

A reason code names the FIRST check that failed (cheap checks first, the zero-knowledge proof last).
"""
from __future__ import annotations

import hashlib
import threading
from typing import Any, Dict, Mapping, NamedTuple, Optional, Sequence, Set

from airs_zero_knowledge_privacy_recipes.core.challenges_that_cover_the_message_of_a_composition import derive_a_challenge_wire_text_that_covers_the_message_of_a_composition
from airs_zero_knowledge_privacy_recipes.core.protocol_conventions_and_encodings import (
  DEFAULT_MAXIMUM_ROOT_AGE_IN_SECONDS, DEFAULT_MINIMUM_LIST_SIZE, canonicalize_origin_text, generate_fresh_challenge_wire_text)
from airs_zero_knowledge_privacy_recipes.presentations.list_membership_presentations import PresentationCannotBeCreated
from airs_zero_knowledge_privacy_recipes.recipe_modules_locator import load_recipe_module

SCOPED_NICKNAME_RECIPE = load_recipe_module("r1-scoped-nickname-presentation", "scoped_nickname_presentation")
HIDDEN_QUALIFICATION_RECIPE = load_recipe_module("r9-hidden-qualification", "hidden_qualification")
CREDENTIAL_LIBRARY_MODULE = load_recipe_module("r9-hidden-qualification", "anoncreds_credential_library_behind_our_own_interface")

CredentialLibraryRefused = CREDENTIAL_LIBRARY_MODULE.CredentialLibraryRefused
QualificationRequirement = HIDDEN_QUALIFICATION_RECIPE.QualificationRequirement
CredentialSlotRequirement = HIDDEN_QUALIFICATION_RECIPE.CredentialSlotRequirement

COMPOSITION_NAME_FOR_CREDENTIAL_ISSUANCE = "credential-issuance"
MESSAGE_LABEL_OCTETS_OF_AN_ISSUANCE = b"issuance\x00"
DEFAULT_NICKNAME_PERIOD_OF_AN_ISSUANCE = "credential-issuance"
MAXIMUM_OCTETS_OF_A_CREDENTIAL_REQUEST_TEXT = 40000


class SameSubjectRefused(Exception):
  """An input is malformed or the wallet refuses an operation. `reason_code` is a short stable word; messages never contain a link secret, an attribute value or a key."""

  def __init__(self, reason_code: str, safe_message: str) -> None:
    super().__init__(f"{reason_code}: {safe_message}")
    self.reason_code = reason_code
    self.safe_message = safe_message


def _refuse(reason_code: str, safe_message: str) -> SameSubjectRefused:
  return SameSubjectRefused(reason_code, safe_message)


def _write_a_text_as_utf8_octets_or_return_none_when_it_is_not_a_text_or_holds_a_lone_surrogate(text: Any) -> Optional[bytes]:
  """The octets of a text, or None for something that is not a text or a text that cannot be written as UTF-8 (a text that holds a lone surrogate: a JSON document can carry one, `"\\ud800"`, and the
  request of a wallet reaches an issuer as such a text). Found by checks 7 and 8 of gate C7.2 (2026-12-17): the module let `encode` raise a UnicodeEncodeError out of the issuer instead of refusing."""
  if not isinstance(text, str):
    return None
  try:
    return text.encode("utf-8")
  except UnicodeEncodeError:
    return None


# ------------------------------------------------------------------------------------------------------------------------------------------ one subject behind two credentials

def make_the_requirement_of_two_credentials_about_one_subject(*, first_slot: Any, second_slot: Any, maximum_age_of_a_status_list_in_seconds: int) -> Any:
  """Two slots (two issuers' credentials) that must be shown with ONE link secret. The trusted credential definitions of the two slots must not overlap (the module of R9 checks that)."""
  requirement = QualificationRequirement(slots=(first_slot, second_slot), maximum_age_of_a_status_list_in_seconds=maximum_age_of_a_status_list_in_seconds)
  HIDDEN_QUALIFICATION_RECIPE.check_the_qualification_requirement_or_refuse(requirement)
  return requirement


def _require_exactly_two_slots(requirement: Any) -> None:
  if not isinstance(requirement, QualificationRequirement) or len(requirement.slots) != 2:
    raise _refuse("requirement_is_not_about_two_credentials", "a same-subject requirement has exactly two slots")


def create_a_same_subject_presentation(*, requirement: Any, **arguments: Any) -> Dict[str, Any]:
  """Wallet side: the presentation of R9 for a requirement of exactly two slots, made with ONE link secret (`link_secret_text`). The arguments are those of
  `create_a_hidden_qualification_presentation` of R9. A refusal of the wallet carries the codes of R9."""
  _require_exactly_two_slots(requirement)
  try:
    return HIDDEN_QUALIFICATION_RECIPE.create_a_hidden_qualification_presentation(requirement=requirement, **arguments)
  except HIDDEN_QUALIFICATION_RECIPE.HiddenQualificationRefused as problem:
    raise _refuse(problem.reason_code, problem.safe_message) from problem


def verify_a_same_subject_presentation(*, requirement: Any, **arguments: Any) -> Any:
  """Verifier side: the verdict of R9 for a requirement of exactly two slots. A mixture of credentials of two subjects gives `credential_proof_invalid` (the linked library's verdict is False and the
  verifier cannot tell it from another invalid credential proof)."""
  _require_exactly_two_slots(requirement)
  return HIDDEN_QUALIFICATION_RECIPE.verify_a_hidden_qualification_presentation(requirement=requirement, **arguments)


# ------------------------------------------------------------------------------------------------------------------------------------------ issuance bound to an AIRS presentation

def make_the_challenge_that_covers_a_credential_request(fresh_challenge_wire_text_of_the_issuer: str, offer_nonce_text: str, credential_request_text: str) -> str:
  """The challenge of the R1 presentation that accompanies a credential request: it covers the offer's nonce and the digest of the request (so a presentation made for one request cannot be used
  for another)."""
  octets_of_the_request = _write_a_text_as_utf8_octets_or_return_none_when_it_is_not_a_text_or_holds_a_lone_surrogate(credential_request_text)
  # `isascii` before `isdigit`: `str.isdigit` is also true for a superscript two and for the digits of other scripts, which cannot be written as ASCII (found by check 7 of gate C7.2, 2026-12-17: the
  # `encode("ascii")` below raised a UnicodeEncodeError instead of the refusal)
  if not isinstance(offer_nonce_text, str) or not offer_nonce_text.isascii() or not offer_nonce_text.isdigit() or not octets_of_the_request:
    raise _refuse("credential_request_malformed", "an offer nonce is a text of ASCII decimal digits and a request is a non-empty text that can be written as UTF-8")
  return derive_a_challenge_wire_text_that_covers_the_message_of_a_composition(
    COMPOSITION_NAME_FOR_CREDENTIAL_ISSUANCE, fresh_challenge_wire_text_of_the_issuer,
    MESSAGE_LABEL_OCTETS_OF_AN_ISSUANCE + hashlib.sha256(offer_nonce_text.encode("ascii")).digest() + hashlib.sha256(octets_of_the_request).digest())


class IssuanceOffer(NamedTuple):
  """What the issuer sends to ONE wallet: the library's offer (it carries the offer's nonce) and the issuer's fresh single-use challenge."""
  credential_offer_text: str
  fresh_challenge_wire_text: str


class CredentialRequestWithItsPresentation(NamedTuple):
  credential_request_text: str
  credential_request_metadata_text: str
  presentation: Dict[str, Any]


def create_the_request_and_the_presentation_that_ask_for_a_credential(
    *, offer: IssuanceOffer, issuer_public_record: Any, link_secret_text: str, link_secret_name_text: str = "default", entropy_text: str, secret_scalar: int, published_list_text: str,
    signed_root_record: Dict[str, Any], trusted_publisher_public_keys_hexadecimal: Sequence[str], issuer_origin: str, nickname_period: str = DEFAULT_NICKNAME_PERIOD_OF_AN_ISSUANCE,
    minimum_list_size: int = DEFAULT_MINIMUM_LIST_SIZE, maximum_root_age_in_seconds: int = DEFAULT_MAXIMUM_ROOT_AGE_IN_SECONDS, now_unix_seconds: Optional[int] = None,
    groth16_proof_generation_engine: Any = None, credential_library: Any = None) -> CredentialRequestWithItsPresentation:
  """Wallet side: the credential request (it commits to the link secret) and a real R1 presentation whose challenge covers the offer's nonce and the digest of that request."""
  library = credential_library if credential_library is not None else CREDENTIAL_LIBRARY_MODULE.AnonCredsVersion_0_2_3_CredentialLibrary()
  try:
    offer_nonce_text = library.read_the_nonce_of_a_credential_offer(offer.credential_offer_text)
    request_text, metadata_text = library.create_a_credential_request(
      credential_definition_text=issuer_public_record.credential_definition_text, link_secret_text=link_secret_text, link_secret_name_text=link_secret_name_text,
      credential_offer_text=offer.credential_offer_text, entropy_text=entropy_text)
  except CredentialLibraryRefused as problem:
    raise _refuse(problem.reason_code, problem.safe_message) from problem
  challenge = make_the_challenge_that_covers_a_credential_request(offer.fresh_challenge_wire_text, offer_nonce_text, request_text)
  try:
    presentation = SCOPED_NICKNAME_RECIPE.create_scoped_nickname_presentation(
      secret_scalar=secret_scalar, published_list_text=published_list_text, signed_root_record=signed_root_record, trusted_publisher_public_keys_hexadecimal=trusted_publisher_public_keys_hexadecimal,
      relying_party_origin=issuer_origin, nickname_period=nickname_period, challenge=challenge, minimum_list_size=minimum_list_size, maximum_root_age_in_seconds=maximum_root_age_in_seconds,
      now_unix_seconds=now_unix_seconds, groth16_proof_generation_engine=groth16_proof_generation_engine)
  except PresentationCannotBeCreated as problem:
    raise _refuse(problem.reason_code, "the AIRS presentation cannot be made: " + problem.reason_code) from problem
  return CredentialRequestWithItsPresentation(request_text, metadata_text, presentation)


class IssuanceVerdict(NamedTuple):
  """is_issued: the issuer signed a credential for the request. reason_code: None, else the first failed check. credential_text: the credential as the issuer made it (the wallet still has to process it)."""
  is_issued: bool
  reason_code: Optional[str]
  credential_text: Optional[str]
  agent_nickname_wire_text: Optional[str]


class IssuerThatBindsIssuanceToAnAgentsListPresentation:
  """An issuer (the example issuer of R9's module for tests and demonstrations, or any object with the same methods) that issues a credential only against a real R1 presentation of an agent of its list,
  once for each nickname (its scope: `issuer_origin` and `nickname_period`). Thread-safe."""

  def __init__(self, *, issuer: Any, issuer_origin: str, trusted_signed_list_roots: Any, nickname_period: str = DEFAULT_NICKNAME_PERIOD_OF_AN_ISSUANCE,
               minimum_list_size: int = DEFAULT_MINIMUM_LIST_SIZE, maximum_root_age_in_seconds: int = DEFAULT_MAXIMUM_ROOT_AGE_IN_SECONDS, credential_library: Any = None) -> None:
    canonicalize_origin_text(issuer_origin)
    self._issuer = issuer
    self.issuer_origin = issuer_origin
    self.nickname_period = nickname_period
    self._trusted_signed_list_roots = trusted_signed_list_roots
    self._minimum_list_size = minimum_list_size
    self._maximum_root_age_in_seconds = maximum_root_age_in_seconds
    self._credential_library = credential_library if credential_library is not None else CREDENTIAL_LIBRARY_MODULE.AnonCredsVersion_0_2_3_CredentialLibrary()
    self._unspent_offers_by_fresh_challenge: Dict[str, str] = {}
    self._nicknames_that_received_a_credential: Set[str] = set()
    self._lock = threading.Lock()

  def __repr__(self) -> str:
    return f"IssuerThatBindsIssuanceToAnAgentsListPresentation(origin={self.issuer_origin!r}, credentials_issued={len(self._nicknames_that_received_a_credential)})"

  def make_a_credential_offer_for_one_agent(self) -> IssuanceOffer:
    offer_text = self._issuer.make_a_credential_offer()
    fresh_challenge = generate_fresh_challenge_wire_text()
    with self._lock:
      self._unspent_offers_by_fresh_challenge[fresh_challenge] = offer_text
    return IssuanceOffer(offer_text, fresh_challenge)

  def get_the_number_of_credentials_issued(self) -> int:
    with self._lock:
      return len(self._nicknames_that_received_a_credential)

  def issue_a_credential_if_the_request_is_covered(self, *, fresh_challenge_wire_text: str, credential_request_text: str, presentation: Any, attribute_raw_values: Mapping[str, str],
                                                   challenge_registry: Any = None, now_unix_seconds: Optional[int] = None, groth16_verification_engine: Any = None) -> IssuanceVerdict:
    """Order of the checks: the offer is one this issuer made and is unspent (it is spent now: a second try with it is `offer_unknown`); the request is a text; the R1 presentation under the challenge
    that covers the offer's nonce and the digest of THIS request; the nickname has not received a credential from this issuer; then the credential is made and the nickname is recorded."""
    with self._lock:
      offer_text = self._unspent_offers_by_fresh_challenge.pop(fresh_challenge_wire_text, None) if isinstance(fresh_challenge_wire_text, str) else None
    if offer_text is None:
      return IssuanceVerdict(False, "offer_unknown", None, None)
    octets_of_the_request = _write_a_text_as_utf8_octets_or_return_none_when_it_is_not_a_text_or_holds_a_lone_surrogate(credential_request_text)
    if octets_of_the_request is None or not 0 < len(octets_of_the_request) <= MAXIMUM_OCTETS_OF_A_CREDENTIAL_REQUEST_TEXT:
      return IssuanceVerdict(False, "credential_request_malformed", None, None)
    try:
      offer_nonce_text = self._credential_library.read_the_nonce_of_a_credential_offer(offer_text)
      expected_challenge = make_the_challenge_that_covers_a_credential_request(fresh_challenge_wire_text, offer_nonce_text, credential_request_text)
    except (CredentialLibraryRefused, SameSubjectRefused):
      return IssuanceVerdict(False, "credential_request_malformed", None, None)
    result = SCOPED_NICKNAME_RECIPE.verify_scoped_nickname_presentation(
      presentation=presentation, relying_party_origin=self.issuer_origin, nickname_period=self.nickname_period, expected_challenge=expected_challenge, trusted_signed_list_roots=self._trusted_signed_list_roots,
      maximum_root_age_in_seconds=self._maximum_root_age_in_seconds, minimum_list_size=self._minimum_list_size, challenge_registry=challenge_registry, now_unix_seconds=now_unix_seconds,
      groth16_verification_engine=groth16_verification_engine)
    if not result.is_valid:
      return IssuanceVerdict(False, result.reason_for_rejection, None, None)
    nickname = result.nickname
    with self._lock:
      if nickname in self._nicknames_that_received_a_credential:
        return IssuanceVerdict(False, "credential_already_issued_to_this_agent", None, nickname)
      try:
        credential_text = self._issuer.issue_a_credential(credential_offer_text=offer_text, credential_request_text=credential_request_text, attribute_raw_values=dict(attribute_raw_values))
      except CredentialLibraryRefused as problem:
        return IssuanceVerdict(False, "credential_request_refused_by_the_library:" + problem.reason_code, None, nickname)
      self._nicknames_that_received_a_credential.add(nickname)
    return IssuanceVerdict(True, None, credential_text, nickname)


def process_an_issued_credential_in_the_wallet(*, credential_text: str, credential_request_metadata_text: str, link_secret_text: str, issuer_public_record: Any, credential_library: Any = None) -> str:
  """Wallet side, after issuance: the library checks the credential against the request metadata and the link secret and gives the wallet's credential."""
  library = credential_library if credential_library is not None else CREDENTIAL_LIBRARY_MODULE.AnonCredsVersion_0_2_3_CredentialLibrary()
  try:
    return library.process_an_issued_credential(
      credential_text=credential_text, credential_request_metadata_text=credential_request_metadata_text, link_secret_text=link_secret_text,
      credential_definition_text=issuer_public_record.credential_definition_text, revocation_registry_definition_text=issuer_public_record.revocation_registry_definition_text)
  except CredentialLibraryRefused as problem:
    raise _refuse(problem.reason_code, problem.safe_message) from problem
