"""Helpers of gate C7.7 (R15 private delegation, in Python and in JavaScript): the ORACLES that this gate writes itself from the documented definitions (never taken from the library it tests) and two
ADAPTERS with the very same methods, one for each language, so that the gate runs every scenario through both and compares what comes back. The JavaScript library is driven through the Node session.

Development tooling, not part of the released library. Everything here that is a key, a secret or a seed is TEST DATA made by the gate; nothing is printed.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
import struct
from typing import Any, Dict, List, NamedTuple, Optional, Sequence, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

import dev_toolchain as toolchain
from airs_zero_knowledge_privacy_recipes.core.signed_root_records import trust_signed_list_roots
from airs_zero_knowledge_privacy_recipes.core.single_use_challenge_registry import SingleUseChallengeRegistryHeldInProcessMemory
from airs_zero_knowledge_privacy_recipes.presentations.list_membership_presentations import PresentationCannotBeCreated
from airs_zero_knowledge_privacy_recipes.recipe_modules_locator import load_recipe_module

from phase7_gate_helpers import oracle_composition_challenge_wire_text
from phase7_node_session import AsBigInt, JavascriptCallRefused, NodeSessionDrivingTheJavascriptRecipes
from phase7_sealed_evidence_gate_helpers import convert_integers_above_the_exact_limit_into_the_doubles_that_json_parse_makes_of_them

PROJECT_ROOT = toolchain.PROJECT_ROOT

MODULE_PATHS_OF_THE_JAVASCRIPT_SESSION_OF_R15 = {
  "r15": "recipes/r15-private-delegation/javascript/private_delegation.mjs",
  "signed_roots": "javascript/src/core/signed_root_records.mjs",
  "registries": "javascript/src/core/single_use_challenge_registry.mjs"}

# ------------------------------------------------------------------------------------------------------------------------------------------ the oracles written here

LABEL_OF_A_LINK_AS_THE_DOCUMENT_OF_THE_RECIPE_DEFINES_IT = b"airs-zkpr-v1/delegation-link"
LABEL_OF_AN_ENROLMENT_AS_THE_DOCUMENT_OF_THE_RECIPE_DEFINES_IT = b"airs-zkpr-v1/delegation-enrolment"
LABEL_OF_A_DELEGATED_REQUEST_AS_THE_DOCUMENT_OF_THE_RECIPE_DEFINES_IT = b"airs-zkpr-v1/delegated-request"
NAME_OF_THE_COMPOSITION_FOR_CHALLENGES = "private-delegation"
NAMES_OF_THE_MEMBERS_OF_A_LINK = {"serial_hexadecimal", "delegator_public_jwk", "delegate_public_jwk", "permitted_actions", "not_after_unix_seconds", "may_be_passed_on", "signature_der_base64"}
LARGEST_NUMBER_THAT_BOTH_LANGUAGES_KEEP_EXACTLY = 2 ** 53 - 1
_ACTION_NAME_PATTERN = re.compile(r"[a-z0-9-]{1,40}")
_SERIAL_PATTERN = re.compile(r"[0-9a-f]{32}")
_COORDINATE_PATTERN = re.compile(r"[A-Za-z0-9_-]{43}")


def oracle_action_name_is_well_formed(action_name: Any) -> bool:
  return isinstance(action_name, str) and _ACTION_NAME_PATTERN.fullmatch(action_name) is not None


def oracle_serial_is_well_formed(serial_text: Any) -> bool:
  return isinstance(serial_text, str) and _SERIAL_PATTERN.fullmatch(serial_text) is not None


def oracle_octets_of_a_canonical_public_jwk_or_none(public_jwk: Any) -> Optional[bytes]:
  """x || y (64 octets) of a JWK with exactly the members kty, crv, x and y, an EC key on P-256, each coordinate 43 characters of CANONICAL base64url, the point on the curve (checked by the `cryptography`
  package, not by the library); None for anything else."""
  if not isinstance(public_jwk, dict) or set(public_jwk.keys()) != {"kty", "crv", "x", "y"} or public_jwk["kty"] != "EC" or public_jwk["crv"] != "P-256":
    return None
  octets = b""
  for member_name in ("x", "y"):
    text = public_jwk[member_name]
    if not isinstance(text, str) or _COORDINATE_PATTERN.fullmatch(text) is None:
      return None
    try:
      decoded = base64.urlsafe_b64decode(text + "=")
    except (binascii.Error, ValueError):
      return None
    if len(decoded) != 32 or base64.urlsafe_b64encode(decoded).decode("ascii").rstrip("=") != text:
      return None
    octets += decoded
  try:
    ec.EllipticCurvePublicNumbers(int.from_bytes(octets[:32], "big"), int.from_bytes(octets[32:], "big"), ec.SECP256R1()).public_key()
  except ValueError:
    return None
  return octets


def oracle_octets_of_a_canonical_standard_base64_text_or_none(text: Any) -> Optional[bytes]:
  """Standard base64 with padding whose octets, written again, give the very same text; None for anything else."""
  if not isinstance(text, str) or len(text) % 4 != 0 or re.fullmatch(r"[A-Za-z0-9+/]*={0,2}", text) is None:
    return None
  try:
    octets = base64.b64decode(text, validate=True)
  except (binascii.Error, ValueError):
    return None
  return octets if base64.b64encode(octets).decode("ascii") == text else None


def oracle_link_is_well_formed(link: Any) -> bool:
  """The strict form of a link as the module text of the recipe defines it."""
  if not isinstance(link, dict) or set(link.keys()) != NAMES_OF_THE_MEMBERS_OF_A_LINK:
    return False
  if not oracle_serial_is_well_formed(link["serial_hexadecimal"]):
    return False
  if oracle_octets_of_a_canonical_public_jwk_or_none(link["delegator_public_jwk"]) is None or oracle_octets_of_a_canonical_public_jwk_or_none(link["delegate_public_jwk"]) is None:
    return False
  actions = link["permitted_actions"]
  if not isinstance(actions, list) or not 1 <= len(actions) <= 32 or not all(oracle_action_name_is_well_formed(name) for name in actions) or actions != sorted(set(actions)):
    return False
  expiry = link["not_after_unix_seconds"]
  if not (isinstance(expiry, int) and not isinstance(expiry, bool) and 0 <= expiry <= LARGEST_NUMBER_THAT_BOTH_LANGUAGES_KEEP_EXACTLY):
    return False
  if not isinstance(link["may_be_passed_on"], bool):
    return False
  signature_text = link["signature_der_base64"]
  return isinstance(signature_text, str) and 1 <= len(signature_text) <= 200 and oracle_octets_of_a_canonical_standard_base64_text_or_none(signature_text) is not None


def oracle_signed_octets_of_a_link(link: Dict[str, Any]) -> bytes:
  """label || 0x00 || serial (16) || delegator key x||y (64) || delegate key x||y (64) || expiry (8, big-endian) || may-be-passed-on (1) || number of actions (1) || for each action: length (1) and the text."""
  octets = LABEL_OF_A_LINK_AS_THE_DOCUMENT_OF_THE_RECIPE_DEFINES_IT + b"\x00" + bytes.fromhex(link["serial_hexadecimal"])
  octets += oracle_octets_of_a_canonical_public_jwk_or_none(link["delegator_public_jwk"]) + oracle_octets_of_a_canonical_public_jwk_or_none(link["delegate_public_jwk"])
  octets += struct.pack(">Q", link["not_after_unix_seconds"]) + (b"\x01" if link["may_be_passed_on"] else b"\x00") + bytes([len(link["permitted_actions"])])
  for action_name in link["permitted_actions"]:
    octets += bytes([len(action_name)]) + action_name.encode("ascii")
  return octets


def oracle_ecdsa_signature_verifies(public_key_octets_x_then_y: bytes, message_octets: bytes, der_signature_octets: bytes) -> bool:
  """ECDSA P-256 with SHA-256 checked by the `cryptography` package directly (the gate's standard verifier; the library's own wrapper is not used)."""
  try:
    public_key = ec.EllipticCurvePublicNumbers(int.from_bytes(public_key_octets_x_then_y[:32], "big"), int.from_bytes(public_key_octets_x_then_y[32:], "big"), ec.SECP256R1()).public_key()
    public_key.verify(bytes(der_signature_octets), bytes(message_octets), ec.ECDSA(hashes.SHA256()))
    return True
  except (InvalidSignature, ValueError):
    return False


def oracle_signature_of_a_link_verifies(link: Dict[str, Any]) -> bool:
  signature_octets = oracle_octets_of_a_canonical_standard_base64_text_or_none(link["signature_der_base64"])
  return signature_octets is not None and oracle_ecdsa_signature_verifies(oracle_octets_of_a_canonical_public_jwk_or_none(link["delegator_public_jwk"]), oracle_signed_octets_of_a_link(link), signature_octets)


def oracle_enrolment_message_octets(list_entry_wire_text: str, requested_action: str, serial_of_the_last_link_hexadecimal: str) -> bytes:
  """label || 0x00 || the list entry (32 octets, big-endian) || action length (1) || the action || the serial of the last link (16)."""
  return (LABEL_OF_AN_ENROLMENT_AS_THE_DOCUMENT_OF_THE_RECIPE_DEFINES_IT + b"\x00" + int(list_entry_wire_text[2:], 16).to_bytes(32, "big") + bytes([len(requested_action)]) +
          requested_action.encode("ascii") + bytes.fromhex(serial_of_the_last_link_hexadecimal))


def oracle_digest_octets_of_a_delegated_request(requested_action: str, request_text: str) -> bytes:
  """SHA-256 of label || 0x00 || action length (1) || the action || the UTF-8 octets of the request text."""
  return hashlib.sha256(LABEL_OF_A_DELEGATED_REQUEST_AS_THE_DOCUMENT_OF_THE_RECIPE_DEFINES_IT + b"\x00" + bytes([len(requested_action)]) + requested_action.encode("ascii") + request_text.encode("utf-8")).digest()


def oracle_challenge_that_covers_a_delegated_request(fresh_challenge_wire_text: str, requested_action: str, request_text: str) -> str:
  return oracle_composition_challenge_wire_text(NAME_OF_THE_COMPOSITION_FOR_CHALLENGES, fresh_challenge_wire_text, oracle_digest_octets_of_a_delegated_request(requested_action, request_text))


def oracle_first_failed_check_of_a_chain(chain: Any, requested_action: Any, authority_public_jwk: Dict[str, str], maximum_chain_depth: int, now_unix_seconds: int,
                                         revoked_serials_hexadecimal: Sequence[str]) -> Optional[str]:
  """The reason code of the FIRST failed check in the order that the module text of the recipe states, or None. The order is: the chain is not empty; not deeper than the limit; the action and every
  link are well formed; the first delegator is the authority; every other delegator is the previous delegate; every link but the last may be passed on; every signature verifies; no link is expired
  (a link is valid up to and including its expiry second); no link is revoked; the requested action is in the INTERSECTION of the permitted actions of all links."""
  if not isinstance(chain, (list, tuple)) or len(chain) == 0:
    return "chain_empty"
  if len(chain) > maximum_chain_depth:
    return "chain_too_deep"
  if not oracle_action_name_is_well_formed(requested_action):
    return "action_malformed"
  if not all(oracle_link_is_well_formed(link) for link in chain):
    return "link_malformed"
  if oracle_octets_of_a_canonical_public_jwk_or_none(chain[0]["delegator_public_jwk"]) != oracle_octets_of_a_canonical_public_jwk_or_none(authority_public_jwk):
    return "chain_of_another_authority"
  for position in range(1, len(chain)):
    if oracle_octets_of_a_canonical_public_jwk_or_none(chain[position]["delegator_public_jwk"]) != oracle_octets_of_a_canonical_public_jwk_or_none(chain[position - 1]["delegate_public_jwk"]):
      return "link_does_not_follow_the_previous_one"
  if not all(link["may_be_passed_on"] for link in chain[:-1]):
    return "link_may_not_be_passed_on"
  if not all(oracle_signature_of_a_link_verifies(link) for link in chain):
    return "link_signature_invalid"
  if any(now_unix_seconds > link["not_after_unix_seconds"] for link in chain):
    return "link_expired"
  if any(link["serial_hexadecimal"] in set(revoked_serials_hexadecimal) for link in chain):
    return "link_revoked"
  if requested_action not in set.intersection(*[set(link["permitted_actions"]) for link in chain]):
    return "action_not_permitted"
  return None


# ------------------------------------------------------------------------------------------------------------------------------------------ what both adapters return

class DelegationLibraryRefusal(Exception):
  """A library (the R15 recipe, or the R2 recipe under it) refused with a reason code, in either language."""

  def __init__(self, reason_code: str, error_name: str) -> None:
    super().__init__(f"{error_name}: {reason_code}")
    self.reason_code = reason_code
    self.error_name = error_name


class EnrolmentVerdictOfOneLanguage(NamedTuple):
  is_enrolled: bool
  reason_code: Optional[str]
  list_version: Optional[int]


class DelegatedRequestVerdictOfOneLanguage(NamedTuple):
  is_accepted: bool
  reason_code: Optional[str]


class CapabilityListOfOneLanguage(NamedTuple):
  published_list_text: str
  signed_root_record: Dict[str, Any]


# ------------------------------------------------------------------------------------------------------------------------------------------ the R15 recipe in Python

class PrivateDelegationInPython:
  language_name = "python"

  def __init__(self) -> None:
    self.recipe = load_recipe_module("r15-private-delegation", "private_delegation")

  def _translating_refusals(self, function: Any, *arguments: Any, **options: Any) -> Any:
    try:
      return function(*arguments, **options)
    except self.recipe.DelegationRefused as refusal:
      raise DelegationLibraryRefusal(refusal.reason_code, type(refusal).__name__) from refusal
    except PresentationCannotBeCreated as refusal:
      raise DelegationLibraryRefusal(refusal.reason_code, type(refusal).__name__) from refusal

  def make_trusted_roots(self, signed_root_records: Sequence[Dict[str, Any]], public_key_hexadecimal_texts: Sequence[str]) -> Any:
    return trust_signed_list_roots(list(signed_root_records), list(public_key_hexadecimal_texts))

  def make_a_challenge_registry(self) -> Any:
    return SingleUseChallengeRegistryHeldInProcessMemory()

  # ---- keys, links, enrolment requests
  def generate_a_key_pair(self) -> Tuple[str, Dict[str, str]]:
    private_key_pem_text, public_jwk = self.recipe.generate_a_p256_key_pair_for_a_party_of_a_delegation()
    return private_key_pem_text, dict(public_jwk)

  def create_a_link(self, *, delegator_private_key_pem_text: Any, delegate_public_jwk: Any, permitted_actions: Any, not_after_unix_seconds: Any, may_be_passed_on: Any,
                    serial_hexadecimal: Optional[str] = None) -> Dict[str, Any]:
    return self._translating_refusals(self.recipe.create_a_delegation_link, delegator_private_key_pem_text=delegator_private_key_pem_text, delegate_public_jwk=delegate_public_jwk,
                                      permitted_actions=permitted_actions, not_after_unix_seconds=not_after_unix_seconds, may_be_passed_on=may_be_passed_on, serial_hexadecimal=serial_hexadecimal)

  def parse_a_link(self, link: Any) -> Dict[str, Any]:
    return self._translating_refusals(self.recipe.parse_a_link_or_refuse, link)

  def compute_the_signed_octets_of_a_link(self, link: Any) -> bytes:
    return self._translating_refusals(self.recipe.compute_the_signed_octets_of_a_link, link)

  def compute_the_enrolment_message_octets(self, list_entry_wire_text: Any, requested_action: Any, serial_of_the_last_link_hexadecimal: Any) -> bytes:
    return self._translating_refusals(self.recipe.compute_the_enrolment_message_octets, list_entry_wire_text, requested_action, serial_of_the_last_link_hexadecimal)

  def make_an_enrolment_request(self, *, delegate_private_key_pem_text: Any, chain: Any, requested_action: Any, list_entry_wire_text: Any) -> Dict[str, Any]:
    return self._translating_refusals(self.recipe.make_an_enrolment_request, delegate_private_key_pem_text=delegate_private_key_pem_text, chain=chain, requested_action=requested_action,
                                      list_entry_wire_text=list_entry_wire_text)

  # ---- the registrar
  def new_registrar(self, *, authority_public_jwk: Any, list_publisher_signing_seed_hexadecimal: Optional[str] = None, maximum_chain_depth: Any = None) -> Any:
    options: Dict[str, Any] = {"authority_public_jwk": authority_public_jwk}
    if list_publisher_signing_seed_hexadecimal is not None:
      options["list_publisher_signing_seed_hexadecimal"] = list_publisher_signing_seed_hexadecimal
    if maximum_chain_depth is not None:
      options["maximum_chain_depth"] = maximum_chain_depth
    return self._translating_refusals(self.recipe.DelegationRegistrar, **options)

  def get_the_list_publisher_public_key_hexadecimal(self, registrar: Any) -> str:
    return registrar.list_publisher_public_key_hexadecimal

  def get_the_maximum_chain_depth(self, registrar: Any) -> int:
    return registrar.maximum_chain_depth

  def check_a_chain(self, registrar: Any, chain: Any, requested_action: Any, now_unix_seconds: Optional[int] = None) -> Optional[str]:
    return registrar.check_a_chain(chain, requested_action, now_unix_seconds)

  def enrol_the_final_delegate(self, registrar: Any, enrolment_request: Any, now_unix_seconds: Optional[int] = None) -> EnrolmentVerdictOfOneLanguage:
    verdict = registrar.enrol_the_final_delegate(enrolment_request, now_unix_seconds)
    return EnrolmentVerdictOfOneLanguage(verdict.is_enrolled, verdict.reason_code, verdict.list_version)

  def revoke_a_link(self, registrar: Any, serial_hexadecimal: Any, now_unix_seconds: Optional[int] = None) -> int:
    return self._translating_refusals(registrar.revoke_a_link, serial_hexadecimal, now_unix_seconds)

  def remove_the_delegates_whose_links_have_expired(self, registrar: Any, now_unix_seconds: Optional[int] = None) -> int:
    return registrar.remove_the_delegates_whose_links_have_expired(now_unix_seconds)

  def get_the_capability_list(self, registrar: Any, action: Any) -> Optional[CapabilityListOfOneLanguage]:
    held = self._translating_refusals(registrar.get_the_capability_list, action)
    return None if held is None else CapabilityListOfOneLanguage(held[0], dict(held[1]))

  def damage_the_signed_root_record_that_the_registrar_handed_out(self, registrar: Any, action: Any) -> None:
    """Changes, in place, the very record that the registrar handed out (ENVIRONMENT T49 (ag)): a registrar that hands out the record that it also holds has then changed what it publishes next."""
    record_handed_out = registrar.get_the_capability_list(action)[1]
    record_handed_out["list_version"] = 0
    record_handed_out["root"] = "0x" + "00" * 32

  def get_the_text_that_describes_the_registrar(self, registrar: Any) -> str:
    return repr(registrar)

  # ---- the service and the delegate
  def compute_the_digest_octets_of_a_delegated_request(self, requested_action: Any, request_text: Any) -> bytes:
    return self._translating_refusals(self.recipe.compute_the_digest_octets_of_a_delegated_request, requested_action, request_text)

  def make_the_challenge_that_covers_a_delegated_request(self, fresh_challenge_wire_text: Any, requested_action: Any, request_text: Any) -> str:
    return self._translating_refusals(self.recipe.make_the_challenge_that_covers_a_delegated_request, fresh_challenge_wire_text, requested_action, request_text)

  def create_the_presentation_for_a_delegated_request(self, *, secret_scalar: int, capability_list: CapabilityListOfOneLanguage, list_publisher_public_key_hexadecimal: str, requested_action: Any,
                                                      request_text: Any, fresh_challenge_wire_text: Any, minimum_list_size: Optional[int] = None, now_unix_seconds: Optional[int] = None) -> Dict[str, Any]:
    options: Dict[str, Any] = {}
    if minimum_list_size is not None:
      options["minimum_list_size"] = minimum_list_size
    return self._translating_refusals(
      self.recipe.create_the_presentation_for_a_delegated_request, secret_scalar=secret_scalar, published_list_text=capability_list.published_list_text,
      signed_root_record=capability_list.signed_root_record, list_publisher_public_key_hexadecimal=list_publisher_public_key_hexadecimal, requested_action=requested_action,
      request_text=request_text, fresh_challenge_wire_text_of_the_service=fresh_challenge_wire_text, now_unix_seconds=now_unix_seconds, **options)

  def verify_a_delegated_request(self, *, requested_action: Any, request_text: Any, presentation: Any, fresh_challenge_wire_text: Any, trusted_signed_list_roots: Any,
                                 challenge_registry: Any, minimum_list_size: Optional[int] = None, now_unix_seconds: Optional[int] = None) -> DelegatedRequestVerdictOfOneLanguage:
    options: Dict[str, Any] = {}
    if minimum_list_size is not None:
      options["minimum_list_size"] = minimum_list_size
    verdict = self.recipe.verify_a_delegated_request(
      requested_action=requested_action, request_text=request_text, presentation=presentation, fresh_challenge_wire_text_of_the_service=fresh_challenge_wire_text,
      trusted_signed_list_roots=trusted_signed_list_roots, challenge_registry=challenge_registry, now_unix_seconds=now_unix_seconds, **options)
    return DelegatedRequestVerdictOfOneLanguage(verdict.is_accepted, verdict.reason_code)


# ------------------------------------------------------------------------------------------------------------------------------------------ the R15 recipe in JavaScript

class PrivateDelegationInJavascript:
  language_name = "javascript"

  def __init__(self, session: NodeSessionDrivingTheJavascriptRecipes) -> None:
    """The session must have imported the aliases of MODULE_PATHS_OF_THE_JAVASCRIPT_SESSION_OF_R15."""
    self.session = session

  def _translating_refusals(self, function: Any, *arguments: Any, **options: Any) -> Any:
    try:
      return function(*arguments, **options)
    except JavascriptCallRefused as refusal:
      if refusal.reason_code is None:
        raise
      raise DelegationLibraryRefusal(refusal.reason_code, refusal.error_name) from refusal

  def _call(self, module_alias: str, function_name: str, options: Any = None, arguments: Optional[List[Any]] = None) -> Any:
    return self._translating_refusals(self.session.call, module_alias, function_name, options=convert_integers_above_the_exact_limit_into_the_doubles_that_json_parse_makes_of_them(options),
                                      arguments=convert_integers_above_the_exact_limit_into_the_doubles_that_json_parse_makes_of_them(arguments))

  def _method(self, reference: Any, method_name: str, arguments: Optional[List[Any]] = None) -> Any:
    return self._translating_refusals(self.session.method, reference, method_name, arguments=convert_integers_above_the_exact_limit_into_the_doubles_that_json_parse_makes_of_them(arguments))

  def make_trusted_roots(self, signed_root_records: Sequence[Dict[str, Any]], public_key_hexadecimal_texts: Sequence[str]) -> Any:
    return self.session.call("signed_roots", "trust_signed_list_roots", arguments=[list(signed_root_records), list(public_key_hexadecimal_texts)])

  def make_a_challenge_registry(self) -> Any:
    return self.session.new("registries", "SingleUseChallengeRegistryHeldInProcessMemory", arguments=[])

  # ---- keys, links, enrolment requests
  def generate_a_key_pair(self) -> Tuple[str, Dict[str, str]]:
    private_key_pem_text, public_jwk = self._call("r15", "generate_a_p256_key_pair_for_a_party_of_a_delegation")
    return private_key_pem_text, dict(public_jwk)

  def create_a_link(self, *, delegator_private_key_pem_text: Any, delegate_public_jwk: Any, permitted_actions: Any, not_after_unix_seconds: Any, may_be_passed_on: Any,
                    serial_hexadecimal: Optional[str] = None) -> Dict[str, Any]:
    options: Dict[str, Any] = {"delegator_private_key_pem_text": delegator_private_key_pem_text, "delegate_public_jwk": delegate_public_jwk, "permitted_actions": permitted_actions,
                               "not_after_unix_seconds": not_after_unix_seconds, "may_be_passed_on": may_be_passed_on}
    if serial_hexadecimal is not None:
      options["serial_hexadecimal"] = serial_hexadecimal
    return self._call("r15", "create_a_delegation_link", options=options)

  def parse_a_link(self, link: Any) -> Dict[str, Any]:
    return self._call("r15", "parse_a_link_or_refuse", arguments=[link])

  def compute_the_signed_octets_of_a_link(self, link: Any) -> bytes:
    return bytes(self._call("r15", "compute_the_signed_octets_of_a_link", arguments=[link]))

  def compute_the_enrolment_message_octets(self, list_entry_wire_text: Any, requested_action: Any, serial_of_the_last_link_hexadecimal: Any) -> bytes:
    return bytes(self._call("r15", "compute_the_enrolment_message_octets", arguments=[list_entry_wire_text, requested_action, serial_of_the_last_link_hexadecimal]))

  def make_an_enrolment_request(self, *, delegate_private_key_pem_text: Any, chain: Any, requested_action: Any, list_entry_wire_text: Any) -> Dict[str, Any]:
    return self._call("r15", "make_an_enrolment_request", options={"delegate_private_key_pem_text": delegate_private_key_pem_text, "chain": chain, "requested_action": requested_action,
                                                                    "list_entry_wire_text": list_entry_wire_text})

  # ---- the registrar
  def new_registrar(self, *, authority_public_jwk: Any, list_publisher_signing_seed_hexadecimal: Optional[str] = None, maximum_chain_depth: Any = None) -> Any:
    options: Dict[str, Any] = {"authority_public_jwk": authority_public_jwk}
    if list_publisher_signing_seed_hexadecimal is not None:
      options["list_publisher_signing_seed_hexadecimal"] = list_publisher_signing_seed_hexadecimal
    if maximum_chain_depth is not None:
      options["maximum_chain_depth"] = maximum_chain_depth
    return self._translating_refusals(self.session.new, "r15", "DelegationRegistrar", options=convert_integers_above_the_exact_limit_into_the_doubles_that_json_parse_makes_of_them(options))

  def get_the_list_publisher_public_key_hexadecimal(self, registrar: Any) -> str:
    return self.session.get(registrar, "list_publisher_public_key_hexadecimal")

  def get_the_maximum_chain_depth(self, registrar: Any) -> int:
    return int(self.session.get(registrar, "maximum_chain_depth"))

  @staticmethod
  def _arguments_with_the_optional_time(arguments: List[Any], now_unix_seconds: Optional[int]) -> List[Any]:
    # a time that is not given must reach JavaScript as an argument that is absent (undefined), not as null
    return arguments + ([] if now_unix_seconds is None else [now_unix_seconds])

  def check_a_chain(self, registrar: Any, chain: Any, requested_action: Any, now_unix_seconds: Optional[int] = None) -> Optional[str]:
    return self._method(registrar, "check_a_chain", arguments=self._arguments_with_the_optional_time([chain, requested_action], now_unix_seconds))

  def enrol_the_final_delegate(self, registrar: Any, enrolment_request: Any, now_unix_seconds: Optional[int] = None) -> EnrolmentVerdictOfOneLanguage:
    verdict = self._method(registrar, "enrol_the_final_delegate", arguments=self._arguments_with_the_optional_time([enrolment_request], now_unix_seconds))
    return EnrolmentVerdictOfOneLanguage(verdict["is_enrolled"], verdict["reason_code"], verdict["list_version"])

  def revoke_a_link(self, registrar: Any, serial_hexadecimal: Any, now_unix_seconds: Optional[int] = None) -> int:
    return int(self._method(registrar, "revoke_a_link", arguments=self._arguments_with_the_optional_time([serial_hexadecimal], now_unix_seconds)))

  def remove_the_delegates_whose_links_have_expired(self, registrar: Any, now_unix_seconds: Optional[int] = None) -> int:
    return int(self._method(registrar, "remove_the_delegates_whose_links_have_expired", arguments=self._arguments_with_the_optional_time([], now_unix_seconds)))

  def get_the_capability_list(self, registrar: Any, action: Any) -> Optional[CapabilityListOfOneLanguage]:
    held = self._method(registrar, "get_the_capability_list", arguments=[action])
    return None if held is None else CapabilityListOfOneLanguage(held["published_list_text"], dict(held["signed_root_record"]))

  def damage_the_signed_root_record_that_the_registrar_handed_out(self, registrar: Any, action: Any) -> None:
    """Changes, in place and inside the Node process, the very record that the registrar handed out (ENVIRONMENT T49 (ag)): the gate would not see the aliasing of a registrar that hands out the record that it
    also holds through the JSON pipe of the other methods, which copies everything that crosses it."""
    held_reference = self._translating_refusals(self.session.method, registrar, "get_the_capability_list", arguments=[action], keep_the_object_result_in_node_and_return_its_reference=True)
    record_reference = self.session.get(held_reference, "signed_root_record", keep_the_object_result_in_node_and_return_its_reference=True)
    self.session.assign_a_property_of_an_object_kept_in_node(record_reference, "list_version", 0)
    self.session.assign_a_property_of_an_object_kept_in_node(record_reference, "root", "0x" + "00" * 32)

  def get_the_text_that_describes_the_registrar(self, registrar: Any) -> str:
    return json.dumps(self._method(registrar, "toJSON", arguments=[]), sort_keys=True)

  # ---- the service and the delegate
  def compute_the_digest_octets_of_a_delegated_request(self, requested_action: Any, request_text: Any) -> bytes:
    return bytes(self._call("r15", "compute_the_digest_octets_of_a_delegated_request", arguments=[requested_action, request_text]))

  def make_the_challenge_that_covers_a_delegated_request(self, fresh_challenge_wire_text: Any, requested_action: Any, request_text: Any) -> str:
    return self._call("r15", "make_the_challenge_that_covers_a_delegated_request", arguments=[fresh_challenge_wire_text, requested_action, request_text])

  def create_the_presentation_for_a_delegated_request(self, *, secret_scalar: int, capability_list: CapabilityListOfOneLanguage, list_publisher_public_key_hexadecimal: str, requested_action: Any,
                                                      request_text: Any, fresh_challenge_wire_text: Any, minimum_list_size: Optional[int] = None, now_unix_seconds: Optional[int] = None) -> Dict[str, Any]:
    options: Dict[str, Any] = {
      "secret_scalar": AsBigInt(secret_scalar), "published_list_text": capability_list.published_list_text, "signed_root_record": capability_list.signed_root_record,
      "list_publisher_public_key_hexadecimal": list_publisher_public_key_hexadecimal, "requested_action": requested_action, "request_text": request_text,
      "fresh_challenge_wire_text_of_the_service": fresh_challenge_wire_text}
    if minimum_list_size is not None:
      options["minimum_list_size"] = minimum_list_size
    if now_unix_seconds is not None:
      options["now_unix_seconds"] = now_unix_seconds
    return self._call("r15", "create_the_presentation_for_a_delegated_request", options=options)

  def verify_a_delegated_request(self, *, requested_action: Any, request_text: Any, presentation: Any, fresh_challenge_wire_text: Any, trusted_signed_list_roots: Any,
                                 challenge_registry: Any, minimum_list_size: Optional[int] = None, now_unix_seconds: Optional[int] = None) -> DelegatedRequestVerdictOfOneLanguage:
    options: Dict[str, Any] = {
      "requested_action": requested_action, "request_text": request_text, "presentation": presentation, "fresh_challenge_wire_text_of_the_service": fresh_challenge_wire_text,
      "trusted_signed_list_roots": trusted_signed_list_roots, "challenge_registry": challenge_registry}
    if minimum_list_size is not None:
      options["minimum_list_size"] = minimum_list_size
    if now_unix_seconds is not None:
      options["now_unix_seconds"] = now_unix_seconds
    verdict = self._call("r15", "verify_a_delegated_request", options=options)
    return DelegatedRequestVerdictOfOneLanguage(verdict["is_accepted"], verdict["reason_code"])
