"""R15 Private Delegation (draft Section 5.15): an AUTHORITY delegates a permission to a party, who may pass it on to others; the service that finally checks the permission learns the authority
at the top and what the list permits, and NOT the parties in between.

HOW IT WORKS
  A LINK is a credential from a delegator to a delegate: ECDSA P-256 with SHA-256 (the scheme of the marks of R8; keys are JSON Web Keys as in Level B) over the delegate's key, the permitted
  actions, an expiry, a serial and a flag that says whether the delegate may pass the permission on. A CHAIN starts at the authority's key. The AUTHORITY's REGISTRAR checks a chain (the
  signatures, each delegate is the next delegator, every link except the last may be passed on, expiry, revocation, the INTERSECTION of the permitted actions covers the requested action, a
  maximum depth) and, when the final delegate proves that it holds the key of the last link (it signs the enrolment request), puts the final delegate's list entry (the entry of its AIRS
  secret, as for any list) into the CAPABILITY LIST of that action and publishes a new signed root. The SERVICE then verifies only an R2 list-membership proof for that list, tied to the
  request by a challenge that covers the action and the request text: it sees no link, no key of a party in the middle, no serial.

WHAT THIS COMPOSITION DOES NOT DO (draft Section 5.15; shown by a test in gate C7.7): the REGISTRAR learns the whole chain (every key and every link). A chain that stays hidden even from the
verifier of the delegation needs a circuit that checks the links in zero knowledge: not built (Phase 9). The capability list is only as private as it is large: the service's minimum list size
(default 100) is what keeps the delegate among many. A removal (revocation, expiry) takes effect when the service trusts the new signed root and no older one.

Chain rules in detail (the first failing check decides the reason code): the chain is not empty and not deeper than the registrar's limit; every link is well formed; the first link's delegator is
the authority; every other link's delegator is the previous link's delegate; every link but the last may be passed on; every signature verifies; no link is expired; no link is revoked; the
requested action is in the INTERSECTION of the permitted actions of all links (a link that lists more than the link above it adds nothing: the extra actions are never in the intersection).
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import re
import secrets
import struct
import threading
import time
from typing import Any, Dict, List, Mapping, NamedTuple, Optional, Sequence, Set, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from airs_zero_knowledge_privacy_recipes.core.challenges_that_cover_the_message_of_a_composition import derive_a_challenge_wire_text_that_covers_the_message_of_a_composition
from airs_zero_knowledge_privacy_recipes.core.mark_signatures_and_issuer_key_directories import (
  IssuerSignatureError, derive_public_jwk_from_private_key_pkcs8_pem_text, generate_issuer_signing_key_as_pkcs8_pem_text_and_public_jwk, load_public_key_from_jwk)
from airs_zero_knowledge_privacy_recipes.core.protocol_conventions_and_encodings import DEFAULT_MINIMUM_LIST_SIZE, decode_field_element_from_wire_text
from airs_zero_knowledge_privacy_recipes.core.published_list_files import PublishedList, render_published_list_text
from airs_zero_knowledge_privacy_recipes.core.signed_root_records import (
  TrustedSignedListRoot, create_signed_root_record, derive_public_key_hexadecimal_from_signing_seed_hexadecimal, generate_publisher_signing_seed_and_public_key_hexadecimal)
from airs_zero_knowledge_privacy_recipes.recipe_modules_locator import load_recipe_module

LIST_MEMBERSHIP_RECIPE = load_recipe_module("r2-list-membership-property-proof", "list_membership_property_proof")

COMPOSITION_NAME_FOR_CHALLENGES = "private-delegation"
LINK_LABEL_TEXT = "airs-zkpr-v1/delegation-link"
ENROLMENT_LABEL_TEXT = "airs-zkpr-v1/delegation-enrolment"
REQUEST_LABEL_TEXT = "airs-zkpr-v1/delegated-request"
SERIAL_OCTET_COUNT = 16
MAXIMUM_ACTIONS_OF_ONE_LINK = 32
DEFAULT_MAXIMUM_CHAIN_DEPTH = 4
MAXIMUM_OCTETS_OF_A_REQUEST_TEXT = 4096
CAPABILITY_LIST_TREE_DEPTH = 20
MAXIMUM_SAFE_INTEGER_OF_BOTH_LANGUAGES = 9007199254740991
_ACTION_NAME_PATTERN = re.compile(r"[a-z0-9-]{1,40}\Z")
_SERIAL_PATTERN = re.compile(r"[0-9a-f]{32}\Z")
_LINK_MEMBER_NAMES = frozenset(("serial_hexadecimal", "delegator_public_jwk", "delegate_public_jwk", "permitted_actions", "not_after_unix_seconds", "may_be_passed_on", "signature_der_base64"))
_JWK_MEMBER_NAMES = frozenset(("kty", "crv", "x", "y"))
_BASE64URL_COORDINATE_PATTERN = re.compile(r"[A-Za-z0-9_-]{43}\Z")


class DelegationRefused(Exception):
  """An input is malformed or an operation was refused. `reason_code` is a short stable word (the same words as in JavaScript); messages never contain a private key."""

  def __init__(self, reason_code: str, safe_message: str) -> None:
    super().__init__(f"{reason_code}: {safe_message}")
    self.reason_code = reason_code
    self.safe_message = safe_message


def _refuse(reason_code: str, safe_message: str) -> DelegationRefused:
  return DelegationRefused(reason_code, safe_message)


def generate_a_p256_key_pair_for_a_party_of_a_delegation() -> Tuple[str, Dict[str, str]]:
  """(private key as PKCS#8 PEM text, public key as a JWK). The private key is secret: keep it, never print it."""
  return generate_issuer_signing_key_as_pkcs8_pem_text_and_public_jwk()


def _read_a_canonical_jwk_as_octets_or_refuse(public_jwk: Any, reason_code_when_bad: str) -> bytes:
  """Strict and the same in both languages: exactly the members kty, crv, x, y; EC and P-256; each coordinate 43 characters of CANONICAL base64url (decoding and encoding again gives the same
  text); the point is on the curve. Returns x || y (64 octets)."""
  if not isinstance(public_jwk, Mapping) or set(public_jwk.keys()) != _JWK_MEMBER_NAMES:
    raise _refuse(reason_code_when_bad, "a public key is a JWK with exactly the members kty, crv, x and y")
  if public_jwk["kty"] != "EC" or public_jwk["crv"] != "P-256":
    raise _refuse(reason_code_when_bad, "a public key is an EC key on the curve P-256")
  coordinate_octets = b""
  for member_name in ("x", "y"):
    text = public_jwk[member_name]
    if not isinstance(text, str) or _BASE64URL_COORDINATE_PATTERN.match(text) is None:
      raise _refuse(reason_code_when_bad, "a coordinate is 43 characters of base64url text")
    try:
      octets = base64.urlsafe_b64decode(text + "=")
    except (binascii.Error, ValueError):
      raise _refuse(reason_code_when_bad, "a coordinate is not valid base64url text") from None
    if base64.urlsafe_b64encode(octets).decode("ascii").rstrip("=") != text:
      raise _refuse(reason_code_when_bad, "a coordinate is not in canonical base64url form")
    coordinate_octets += octets
  try:
    load_public_key_from_jwk({"kty": "EC", "crv": "P-256", "x": public_jwk["x"], "y": public_jwk["y"]})
  except IssuerSignatureError as problem:
    raise _refuse(reason_code_when_bad, "the public key is not a point on the curve P-256") from problem
  return coordinate_octets


def _decode_canonical_standard_base64_or_none(text: Any) -> Optional[bytes]:
  """Standard base64 with padding, CANONICAL (encoding the octets again gives the very same text), so that both languages accept exactly the same texts."""
  if not isinstance(text, str):
    return None
  try:
    octets = base64.b64decode(text, validate=True)
  except (binascii.Error, ValueError):
    return None
  return octets if base64.b64encode(octets).decode("ascii") == text else None


def _require_a_well_formed_action_name(action_name: Any, reason_code_when_bad: str) -> str:
  if not isinstance(action_name, str) or _ACTION_NAME_PATTERN.match(action_name) is None:
    raise _refuse(reason_code_when_bad, "an action is 1 to 40 lowercase ASCII letters, digits and hyphens")
  return action_name


def parse_a_link_or_refuse(link: Any) -> Dict[str, Any]:
  """Strict: exactly the members of a link, each of the right form, the actions sorted and distinct. Returns a copy. Does not check the signature (see check_a_chain)."""
  if not isinstance(link, Mapping) or set(link.keys()) != _LINK_MEMBER_NAMES:
    raise _refuse("link_malformed", "a link has exactly the members serial_hexadecimal, delegator_public_jwk, delegate_public_jwk, permitted_actions, not_after_unix_seconds, may_be_passed_on and signature_der_base64")
  if not isinstance(link["serial_hexadecimal"], str) or _SERIAL_PATTERN.match(link["serial_hexadecimal"]) is None:
    raise _refuse("link_malformed", "a serial is 32 lowercase hexadecimal digits")
  _read_a_canonical_jwk_as_octets_or_refuse(link["delegator_public_jwk"], "link_malformed")
  _read_a_canonical_jwk_as_octets_or_refuse(link["delegate_public_jwk"], "link_malformed")
  actions = link["permitted_actions"]
  if not isinstance(actions, list) or not (1 <= len(actions) <= MAXIMUM_ACTIONS_OF_ONE_LINK):
    raise _refuse("link_malformed", f"a link permits 1 to {MAXIMUM_ACTIONS_OF_ONE_LINK} actions")
  for action_name in actions:
    _require_a_well_formed_action_name(action_name, "link_malformed")
  if actions != sorted(set(actions)):
    raise _refuse("link_malformed", "the permitted actions are sorted and distinct")
  not_after = link["not_after_unix_seconds"]
  if not (isinstance(not_after, int) and not isinstance(not_after, bool) and 0 <= not_after <= MAXIMUM_SAFE_INTEGER_OF_BOTH_LANGUAGES):
    raise _refuse("link_malformed", "the expiry is a whole number of seconds from 0 to 2^53 - 1")
  if not isinstance(link["may_be_passed_on"], bool):
    raise _refuse("link_malformed", "may_be_passed_on is true or false")
  signature_text = link["signature_der_base64"]
  if not isinstance(signature_text, str) or not (1 <= len(signature_text) <= 200) or _decode_canonical_standard_base64_or_none(signature_text) is None:
    raise _refuse("link_malformed", "the signature is canonical base64 text of a DER signature")
  return {"serial_hexadecimal": link["serial_hexadecimal"], "delegator_public_jwk": dict(link["delegator_public_jwk"]), "delegate_public_jwk": dict(link["delegate_public_jwk"]),
          "permitted_actions": list(actions), "not_after_unix_seconds": not_after, "may_be_passed_on": link["may_be_passed_on"], "signature_der_base64": signature_text}


def compute_the_signed_octets_of_a_link(link: Mapping[str, Any]) -> bytes:
  """label || 0x00 || serial (16) || delegator key x||y (64) || delegate key x||y (64) || expiry (8, big-endian) || may-be-passed-on (1: 0 or 1) || number of actions (1) ||
  for each action in sorted order: length (1) and the ASCII text. A binary layout, so that both languages sign and check the very same octets."""
  parsed = parse_a_link_or_refuse(link)
  octets = LINK_LABEL_TEXT.encode("ascii") + b"\x00" + bytes.fromhex(parsed["serial_hexadecimal"])
  octets += _read_a_canonical_jwk_as_octets_or_refuse(parsed["delegator_public_jwk"], "link_malformed") + _read_a_canonical_jwk_as_octets_or_refuse(parsed["delegate_public_jwk"], "link_malformed")
  octets += struct.pack(">Q", parsed["not_after_unix_seconds"]) + (b"\x01" if parsed["may_be_passed_on"] else b"\x00") + struct.pack(">B", len(parsed["permitted_actions"]))
  for action_name in parsed["permitted_actions"]:
    octets += struct.pack(">B", len(action_name)) + action_name.encode("ascii")
  return octets


def create_a_delegation_link(*, delegator_private_key_pem_text: str, delegate_public_jwk: Mapping[str, Any], permitted_actions: Sequence[str], not_after_unix_seconds: int,
                             may_be_passed_on: bool, serial_hexadecimal: Optional[str] = None) -> Dict[str, Any]:
  """Delegator side: signs a link to the delegate. The delegator's public key is derived from its private key, so a link always names the key that signed it."""
  try:
    private_key = _load_the_private_key_or_refuse(delegator_private_key_pem_text)
    delegator_public_jwk = derive_public_jwk_from_private_key_pkcs8_pem_text(delegator_private_key_pem_text)
  except IssuerSignatureError as problem:
    raise _refuse("key_malformed", "the delegator's private key is not an unencrypted PKCS#8 PEM of an ECDSA P-256 key") from problem
  link_without_signature = {
    "serial_hexadecimal": secrets.token_hex(SERIAL_OCTET_COUNT) if serial_hexadecimal is None else serial_hexadecimal,
    "delegator_public_jwk": delegator_public_jwk, "delegate_public_jwk": dict(delegate_public_jwk), "permitted_actions": sorted(set(permitted_actions)),
    "not_after_unix_seconds": not_after_unix_seconds, "may_be_passed_on": may_be_passed_on, "signature_der_base64": "AA=="}
  signed_octets = compute_the_signed_octets_of_a_link(link_without_signature)
  link_without_signature["signature_der_base64"] = base64.b64encode(private_key.sign(signed_octets, ec.ECDSA(hashes.SHA256()))).decode("ascii")
  return parse_a_link_or_refuse(link_without_signature)


def _load_the_private_key_or_refuse(private_key_pem_text: str) -> ec.EllipticCurvePrivateKey:
  try:
    private_key = serialization.load_pem_private_key(private_key_pem_text.encode("ascii"), password=None)
  except (ValueError, TypeError, UnicodeEncodeError) as problem:
    raise IssuerSignatureError("not a PEM text of an unencrypted private key") from problem
  if not isinstance(private_key, ec.EllipticCurvePrivateKey) or not isinstance(private_key.curve, ec.SECP256R1):
    raise IssuerSignatureError("not an ECDSA P-256 key")
  return private_key


def _signature_of_this_link_verifies(link: Mapping[str, Any]) -> bool:
  try:
    signature_octets = _decode_canonical_standard_base64_or_none(link["signature_der_base64"])
    if signature_octets is None:
      return False
    load_public_key_from_jwk(link["delegator_public_jwk"]).verify(signature_octets, compute_the_signed_octets_of_a_link(link), ec.ECDSA(hashes.SHA256()))
    return True
  except (InvalidSignature, IssuerSignatureError, ValueError, TypeError, DelegationRefused):
    return False


def compute_the_enrolment_message_octets(list_entry_wire_text: str, requested_action: str, serial_of_the_last_link_hexadecimal: str) -> bytes:
  """label || 0x00 || the list entry (32 octets, big-endian) || action length (1) || the action (ASCII) || the serial of the last link (16)."""
  try:
    entry_octets = decode_field_element_from_wire_text(list_entry_wire_text, "the list entry").to_bytes(32, "big")
  except (ValueError, TypeError) as problem:
    raise _refuse("enrolment_malformed", "the list entry is a field element wire text") from problem
  _require_a_well_formed_action_name(requested_action, "enrolment_malformed")
  if not isinstance(serial_of_the_last_link_hexadecimal, str) or _SERIAL_PATTERN.match(serial_of_the_last_link_hexadecimal) is None:
    raise _refuse("enrolment_malformed", "a serial is 32 lowercase hexadecimal digits")
  return (ENROLMENT_LABEL_TEXT.encode("ascii") + b"\x00" + entry_octets + struct.pack(">B", len(requested_action)) + requested_action.encode("ascii") +
          bytes.fromhex(serial_of_the_last_link_hexadecimal))


def make_an_enrolment_request(*, delegate_private_key_pem_text: str, chain: Sequence[Mapping[str, Any]], requested_action: str, list_entry_wire_text: str) -> Dict[str, Any]:
  """Final delegate side: the chain, the action and the delegate's list entry (the entry of its AIRS secret), signed with the key that the last link names (proof that the delegate holds it)."""
  if not chain:
    raise _refuse("chain_empty", "a chain has at least one link")
  try:
    private_key = _load_the_private_key_or_refuse(delegate_private_key_pem_text)
  except IssuerSignatureError as problem:
    raise _refuse("key_malformed", "the delegate's private key is not an unencrypted PKCS#8 PEM of an ECDSA P-256 key") from problem
  message_octets = compute_the_enrolment_message_octets(list_entry_wire_text, requested_action, chain[-1]["serial_hexadecimal"])
  return {"chain": [dict(link) for link in chain], "requested_action": requested_action, "list_entry_wire_text": list_entry_wire_text,
          "signature_der_base64": base64.b64encode(private_key.sign(message_octets, ec.ECDSA(hashes.SHA256()))).decode("ascii")}


class EnrolmentVerdict(NamedTuple):
  """is_enrolled: the delegate's entry is on the capability list now. reason_code: None, else the first failed check. list_version: the version of the list after the enrolment (None when refused)."""
  is_enrolled: bool
  reason_code: Optional[str]
  list_version: Optional[int]


class _EntryOfACapabilityList(NamedTuple):
  entry: int
  serials_of_the_chain_hexadecimal: Tuple[str, ...]
  earliest_expiry_of_the_chain_unix_seconds: int


class _CapabilityList:
  """The state of one action's list: entries in position order (0 marks a removed entry), the chain data of every live entry, and the version."""

  def __init__(self) -> None:
    self.positions: List[Optional[_EntryOfACapabilityList]] = []
    self.version = 0
    self.signed_root_record: Optional[Dict[str, Any]] = None
    self.published_list_text: Optional[str] = None


class DelegationRegistrar:
  """The authority's registrar: checks chains, enrols final delegates into the capability lists, revokes links, removes expired delegates, and signs the roots of the lists. Thread-safe.
  The state is held in memory (a deployment keeps it in a database: that is a different component); it never holds a private key of a party."""

  def __init__(self, *, authority_public_jwk: Mapping[str, Any], list_publisher_signing_seed_hexadecimal: Optional[str] = None, maximum_chain_depth: int = DEFAULT_MAXIMUM_CHAIN_DEPTH,
               clock_returning_unix_seconds: Any = time.time) -> None:
    self._authority_key_octets = _read_a_canonical_jwk_as_octets_or_refuse(authority_public_jwk, "authority_key_malformed")
    if not (isinstance(maximum_chain_depth, int) and not isinstance(maximum_chain_depth, bool) and 1 <= maximum_chain_depth <= 16):
      raise _refuse("depth_malformed", "the maximum depth of a chain is a whole number from 1 to 16")
    if list_publisher_signing_seed_hexadecimal is None:
      list_publisher_signing_seed_hexadecimal, _ = generate_publisher_signing_seed_and_public_key_hexadecimal()
    self._signing_seed_hexadecimal = list_publisher_signing_seed_hexadecimal
    self.list_publisher_public_key_hexadecimal = derive_public_key_hexadecimal_from_signing_seed_hexadecimal(list_publisher_signing_seed_hexadecimal)
    self.maximum_chain_depth = maximum_chain_depth
    self._clock = clock_returning_unix_seconds
    self._capability_lists_by_action: Dict[str, _CapabilityList] = {}
    self._revoked_serials_hexadecimal: Set[str] = set()
    self._lock = threading.RLock()

  def __repr__(self) -> str:
    return f"DelegationRegistrar(actions={sorted(self._capability_lists_by_action)}, revoked_links={len(self._revoked_serials_hexadecimal)})"

  def _current_time(self, now_unix_seconds: Optional[int]) -> int:
    return int(self._clock()) if now_unix_seconds is None else now_unix_seconds

  def check_a_chain(self, chain: Any, requested_action: Any, now_unix_seconds: Optional[int] = None) -> Optional[str]:
    """None when the chain is valid for the action, else the reason code of the FIRST failed check (the order is in the module docstring)."""
    current_time = self._current_time(now_unix_seconds)
    if not isinstance(chain, (list, tuple)) or len(chain) == 0:
      return "chain_empty"
    if len(chain) > self.maximum_chain_depth:
      return "chain_too_deep"
    try:
      _require_a_well_formed_action_name(requested_action, "action_malformed")
      links = [parse_a_link_or_refuse(link) for link in chain]
    except DelegationRefused as problem:
      return problem.reason_code
    delegator_key_octets = [_read_a_canonical_jwk_as_octets_or_refuse(link["delegator_public_jwk"], "link_malformed") for link in links]
    delegate_key_octets = [_read_a_canonical_jwk_as_octets_or_refuse(link["delegate_public_jwk"], "link_malformed") for link in links]
    if delegator_key_octets[0] != self._authority_key_octets:
      return "chain_of_another_authority"
    for position in range(1, len(links)):
      if delegator_key_octets[position] != delegate_key_octets[position - 1]:
        return "link_does_not_follow_the_previous_one"
    for position in range(len(links) - 1):
      if not links[position]["may_be_passed_on"]:
        return "link_may_not_be_passed_on"
    for link in links:
      if not _signature_of_this_link_verifies(link):
        return "link_signature_invalid"
    for link in links:
      if current_time > link["not_after_unix_seconds"]:
        return "link_expired"
    with self._lock:
      revoked_serials = set(self._revoked_serials_hexadecimal)
    for link in links:
      if link["serial_hexadecimal"] in revoked_serials:
        return "link_revoked"
    permitted_by_every_link = set(links[0]["permitted_actions"])
    for link in links[1:]:
      permitted_by_every_link &= set(link["permitted_actions"])
    if requested_action not in permitted_by_every_link:
      return "action_not_permitted"
    return None

  def enrol_the_final_delegate(self, enrolment_request: Any, now_unix_seconds: Optional[int] = None) -> EnrolmentVerdict:
    """Order of the checks: the request is well formed; the chain (check_a_chain); the delegate holds the key of the last link (it signed the request); the entry is not on the list already.
    Then the entry is appended to the capability list of the action and a new signed root is published."""
    current_time = self._current_time(now_unix_seconds)
    if not isinstance(enrolment_request, Mapping) or set(enrolment_request.keys()) != {"chain", "requested_action", "list_entry_wire_text", "signature_der_base64"}:
      return EnrolmentVerdict(False, "enrolment_malformed", None)
    chain = enrolment_request["chain"]
    reason_of_the_chain = self.check_a_chain(chain, enrolment_request["requested_action"], current_time)
    if reason_of_the_chain is not None:
      return EnrolmentVerdict(False, reason_of_the_chain, None)
    try:
      message_octets = compute_the_enrolment_message_octets(enrolment_request["list_entry_wire_text"], enrolment_request["requested_action"], chain[-1]["serial_hexadecimal"])
      entry = decode_field_element_from_wire_text(enrolment_request["list_entry_wire_text"], "the list entry")
      if entry == 0:
        return EnrolmentVerdict(False, "enrolment_malformed", None)
      signature_octets = _decode_canonical_standard_base64_or_none(enrolment_request["signature_der_base64"])
      if signature_octets is None:
        return EnrolmentVerdict(False, "enrolment_signature_invalid", None)
      load_public_key_from_jwk(chain[-1]["delegate_public_jwk"]).verify(signature_octets, message_octets, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
      return EnrolmentVerdict(False, "enrolment_signature_invalid", None)
    except (DelegationRefused, IssuerSignatureError, ValueError, TypeError):
      return EnrolmentVerdict(False, "enrolment_malformed", None)
    action = enrolment_request["requested_action"]
    with self._lock:
      capability_list = self._capability_lists_by_action.setdefault(action, _CapabilityList())
      if any(position is not None and position.entry == entry for position in capability_list.positions):
        return EnrolmentVerdict(False, "entry_already_on_the_list", None)
      capability_list.positions.append(_EntryOfACapabilityList(
        entry, tuple(link["serial_hexadecimal"] for link in chain), min(link["not_after_unix_seconds"] for link in chain)))
      self._publish_the_next_version_of_a_list(action, capability_list, current_time)
      return EnrolmentVerdict(True, None, capability_list.version)

  def _publish_the_next_version_of_a_list(self, action: str, capability_list: _CapabilityList, now_unix_seconds: int) -> None:
    capability_list.version += 1
    published_list = PublishedList(self.get_the_list_name_of_an_action(action), capability_list.version, [0 if position is None else position.entry for position in capability_list.positions])
    tree = published_list.build_merkle_tree(CAPABILITY_LIST_TREE_DEPTH)
    capability_list.published_list_text = render_published_list_text(published_list)
    capability_list.signed_root_record = create_signed_root_record(
      self._signing_seed_hexadecimal, published_list.list_name, published_list.list_version, published_list.number_of_live_entries, now_unix_seconds, CAPABILITY_LIST_TREE_DEPTH, tree.root)

  @staticmethod
  def get_the_list_name_of_an_action(action: str) -> str:
    return f"capability-{_require_a_well_formed_action_name(action, 'action_malformed')}"

  def _remove_entries_where(self, should_be_removed: Any, now_unix_seconds: int) -> int:
    removed_total = 0
    with self._lock:
      for action, capability_list in self._capability_lists_by_action.items():
        removed_here = 0
        for position, held in enumerate(capability_list.positions):
          if held is not None and should_be_removed(held):
            capability_list.positions[position] = None
            removed_here += 1
        if removed_here:
          self._publish_the_next_version_of_a_list(action, capability_list, now_unix_seconds)
          removed_total += removed_here
    return removed_total

  def revoke_a_link(self, serial_hexadecimal: str, now_unix_seconds: Optional[int] = None) -> int:
    """The authority (or any delegator in the chain, through the authority) revokes a link: from now on every chain that holds the serial is refused, and every enrolled delegate whose chain holds
    it is removed from its lists (new signed roots). Returns the number of removed entries."""
    if not isinstance(serial_hexadecimal, str) or _SERIAL_PATTERN.match(serial_hexadecimal) is None:
      raise _refuse("serial_malformed", "a serial is 32 lowercase hexadecimal digits")
    current_time = self._current_time(now_unix_seconds)
    with self._lock:
      self._revoked_serials_hexadecimal.add(serial_hexadecimal)
    return self._remove_entries_where(lambda held: serial_hexadecimal in held.serials_of_the_chain_hexadecimal, current_time)

  def remove_the_delegates_whose_links_have_expired(self, now_unix_seconds: Optional[int] = None) -> int:
    """The sweep that a deployment runs from time to time: every entry whose chain has an expired link is removed (new signed roots). Returns the number of removed entries."""
    current_time = self._current_time(now_unix_seconds)
    return self._remove_entries_where(lambda held: current_time > held.earliest_expiry_of_the_chain_unix_seconds, current_time)

  def get_the_capability_list(self, action: str) -> Optional[Tuple[str, Dict[str, Any]]]:
    """(published list text, signed root record) of the action's capability list, or None when nobody was enrolled for the action."""
    with self._lock:
      capability_list = self._capability_lists_by_action.get(_require_a_well_formed_action_name(action, "action_malformed"))
      if capability_list is None or capability_list.signed_root_record is None or capability_list.published_list_text is None:
        return None
      return capability_list.published_list_text, dict(capability_list.signed_root_record)


# ------------------------------------------------------------------------------------------------------------------------------------------ the service's side

def compute_the_digest_octets_of_a_delegated_request(requested_action: str, request_text: str) -> bytes:
  """SHA-256 of label || 0x00 || action length (1) || the action (ASCII) || the UTF-8 octets of the request text."""
  _require_a_well_formed_action_name(requested_action, "request_malformed")
  if not isinstance(request_text, str) or not request_text:
    raise _refuse("request_malformed", "a request is a non-empty text")
  try:
    request_octets = request_text.encode("utf-8")
  except UnicodeEncodeError as problem:
    raise _refuse("request_malformed", "a request is well-formed Unicode") from problem
  if len(request_octets) > MAXIMUM_OCTETS_OF_A_REQUEST_TEXT:
    raise _refuse("request_malformed", f"a request is at most {MAXIMUM_OCTETS_OF_A_REQUEST_TEXT} octets")
  return hashlib.sha256(REQUEST_LABEL_TEXT.encode("ascii") + b"\x00" + struct.pack(">B", len(requested_action)) + requested_action.encode("ascii") + request_octets).digest()


def make_the_challenge_that_covers_a_delegated_request(fresh_challenge_wire_text_of_the_service: str, requested_action: str, request_text: str) -> str:
  return derive_a_challenge_wire_text_that_covers_the_message_of_a_composition(
    COMPOSITION_NAME_FOR_CHALLENGES, fresh_challenge_wire_text_of_the_service, compute_the_digest_octets_of_a_delegated_request(requested_action, request_text))


def create_the_presentation_for_a_delegated_request(*, secret_scalar: int, published_list_text: str, signed_root_record: Dict[str, Any], list_publisher_public_key_hexadecimal: str,
                                                    requested_action: str, request_text: str, fresh_challenge_wire_text_of_the_service: str, minimum_list_size: int = DEFAULT_MINIMUM_LIST_SIZE,
                                                    now_unix_seconds: Optional[int] = None, groth16_proof_generation_engine: Any = None) -> Dict[str, Any]:
  """Delegate side: a real R2 list-membership proof for the capability list of the action, answering the challenge that covers the action and the request text."""
  return LIST_MEMBERSHIP_RECIPE.create_list_membership_property_presentation(
    secret_scalar=secret_scalar, published_list_text=published_list_text, signed_root_record=signed_root_record,
    trusted_publisher_public_keys_hexadecimal=[list_publisher_public_key_hexadecimal],
    challenge=make_the_challenge_that_covers_a_delegated_request(fresh_challenge_wire_text_of_the_service, requested_action, request_text), minimum_list_size=minimum_list_size,
    now_unix_seconds=now_unix_seconds, groth16_proof_generation_engine=groth16_proof_generation_engine)


class DelegatedRequestVerdict(NamedTuple):
  """is_accepted: the sender is on the capability list of the action (some party holds a valid delegation for it). reason_code: None, else the first failed check."""
  is_accepted: bool
  reason_code: Optional[str]


def verify_a_delegated_request(*, requested_action: str, request_text: str, presentation: Any, fresh_challenge_wire_text_of_the_service: str, trusted_signed_list_roots: Any,
                               minimum_list_size: int = DEFAULT_MINIMUM_LIST_SIZE, challenge_registry: Any = None, now_unix_seconds: Optional[int] = None,
                               groth16_verification_engine: Any = None) -> DelegatedRequestVerdict:
  """Service side: ONLY an R2 membership proof. The roots it trusts are those of the capability list of the action under the registrar's list-publisher key; the challenge covers the action and
  the request text. The service never sees a link, a key of a party or a serial.

  Only the roots of THE CAPABILITY LIST OF THE REQUESTED ACTION count, whatever else `trusted_signed_list_roots` holds (found by gate C7.7: a service that offers several actions holds the roots of
  several capability lists, and the prover chooses what the covering challenge covers, because the service tells every caller which action and request it is about to check; without this filter a
  proof for the list of one action, made under a challenge that covers another action, would be accepted for that other action). A proof that names another list is `root_not_trusted`."""
  try:
    expected_challenge = make_the_challenge_that_covers_a_delegated_request(fresh_challenge_wire_text_of_the_service, requested_action, request_text)
  except DelegationRefused as problem:
    return DelegatedRequestVerdict(False, problem.reason_code)
  if isinstance(trusted_signed_list_roots, (list, tuple)) and all(isinstance(item, TrustedSignedListRoot) for item in trusted_signed_list_roots):
    # the requested action is well formed here (the challenge above was made); anything else that is passed in is left for the R2 check to refuse (roots_not_verified)
    list_name_of_the_requested_action = DelegationRegistrar.get_the_list_name_of_an_action(requested_action)
    trusted_signed_list_roots = [item for item in trusted_signed_list_roots if item.list_name == list_name_of_the_requested_action]
  result = LIST_MEMBERSHIP_RECIPE.verify_list_membership_property_presentation(
    presentation=presentation, expected_challenge=expected_challenge, trusted_signed_list_roots=trusted_signed_list_roots, minimum_list_size=minimum_list_size,
    challenge_registry=challenge_registry, now_unix_seconds=now_unix_seconds, groth16_verification_engine=groth16_verification_engine)
  if not result.is_valid:
    return DelegatedRequestVerdict(False, result.reason_for_rejection)
  return DelegatedRequestVerdict(True, None)
