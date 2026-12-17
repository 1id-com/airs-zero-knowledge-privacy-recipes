"""R12 Collective Approval (draft Section 5.12): an action needs approval from N of M independent parties, or from a stated combination of roles; the verifier learns that the rule was met, not who approved.

TWO FORMS (as in the draft)
  FORM 1, counted nicknames. Each approver shows an R3 presentation for the approvers' list OF ITS ROLE, with the campaign of the exact action (the scope is the digest of the action's text), so
  its nickname at this verifier for this action is the same however often it tries. An `ApprovalCollector` counts each nickname ONCE (across all roles) and says when the rule is met, for
  example 2 approvals from role `finance` and 1 from role `security`. Everyone who sees the proofs sees nicknames, never which list entry is whose.
  FORM 2, one threshold signature. The approvers' group holds an Ed25519 key that a trusted dealer shared with FROST (RFC 9591); any t of the n approvers jointly make ONE ordinary Ed25519 signature
  that does not say who signed. Here the signed message names the action, the service, an expiry and the NICKNAME of the agent that may use the approval, and the agent shows the approval together
  with an R1 presentation (a real zero-knowledge proof of this repository) whose challenge covers the action and the signature. The service checks the signature with the standard Ed25519
  verification of the `cryptography` package; nothing in the service knows FROST.

WHAT THIS COMPOSITION DOES NOT DO (draft Section 5.12 and Table 3; shown by tests in gate C7.4): if one party holds SEVERAL entries of an approvers' list (several secrets, several hardware units) it
counts several times and can approve alone: the publisher admits one entry for each independent party, and nothing in these proofs can tell that two entries have one owner. FROST key generation here is a
dealer's: the dealer sees the group secret key for a moment (no distributed key generation), and FROST here is not constant-time. The approvers of form 2 are known to the coordinator who collects
their shares (by identifier); only a reader of the finished signature cannot tell them apart.

A reason code names the FIRST check that failed (cheap checks first, the zero-knowledge proof last).
"""
from __future__ import annotations

import base64
import hashlib
import struct
import threading
import time
from typing import Any, Dict, Mapping, NamedTuple, Optional, Sequence, Set

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from airs_zero_knowledge_privacy_recipes.core.challenges_that_cover_the_message_of_a_composition import derive_a_challenge_wire_text_that_covers_the_message_of_a_composition
from airs_zero_knowledge_privacy_recipes.core.frost_ed25519_sha512_threshold_signatures_of_rfc_9591 import (
  FrostGroupInformation, FrostSigningShare, aggregate_signature_shares_into_an_ed25519_signature, make_round_one_secret_nonces_and_public_commitment, make_round_two_signature_share)
from airs_zero_knowledge_privacy_recipes.core.hash_uses_with_domain_separation_labels import compute_scoped_nickname
from airs_zero_knowledge_privacy_recipes.core.protocol_conventions_and_encodings import (
  canonicalize_origin_text, convert_origin_and_period_text_to_scope_field_element, decode_field_element_from_wire_text, encode_field_element_as_wire_text,
  generate_fresh_random_challenge_field_element)
from airs_zero_knowledge_privacy_recipes.recipe_modules_locator import load_recipe_module

ONE_PARTICIPATION_RECIPE = load_recipe_module("r3-one-participation-per-hardware-unit", "one_participation_per_hardware_unit")
SCOPED_NICKNAME_RECIPE = load_recipe_module("r1-scoped-nickname-presentation", "scoped_nickname_presentation")

COMPOSITION_NAME_FOR_COUNTED_APPROVALS = "collective-approval"
COMPOSITION_NAME_FOR_THRESHOLD_APPROVALS = "threshold-approval"
ACTION_DIGEST_LABEL_TEXT = "airs-zkpr-v1/collective-approval-action"
THRESHOLD_MESSAGE_LABEL_TEXT = "airs-zkpr-v1/threshold-approval-message"
DEFAULT_NICKNAME_PERIOD_OF_A_THRESHOLD_APPROVAL = "threshold-approval"
MAXIMUM_OCTETS_OF_AN_ACTION_TEXT = 8192
MAXIMUM_OCTETS_OF_A_ROLE_NAME = 40
MAXIMUM_SAFE_INTEGER_OF_BOTH_LANGUAGES = 9007199254740991


class CollectiveApprovalRefused(Exception):
  """An input is malformed or an operation was refused. `reason_code` is a short stable word; messages never contain a key, a share or a nonce."""

  def __init__(self, reason_code: str, safe_message: str) -> None:
    super().__init__(f"{reason_code}: {safe_message}")
    self.reason_code = reason_code
    self.safe_message = safe_message


def _refuse(reason_code: str, safe_message: str) -> CollectiveApprovalRefused:
  return CollectiveApprovalRefused(reason_code, safe_message)


def _require_a_well_formed_action_text(action_text: Any) -> bytes:
  if not isinstance(action_text, str) or not action_text:
    raise _refuse("action_malformed", "an action is a non-empty text")
  try:
    octets = action_text.encode("utf-8")
  except UnicodeEncodeError as problem:
    raise _refuse("action_malformed", "an action is well-formed Unicode") from problem
  if len(octets) > MAXIMUM_OCTETS_OF_AN_ACTION_TEXT:
    raise _refuse("action_malformed", f"an action is at most {MAXIMUM_OCTETS_OF_AN_ACTION_TEXT} octets")
  return octets


def _require_a_well_formed_role_name(role_name: Any) -> str:
  if not isinstance(role_name, str) or not (1 <= len(role_name) <= MAXIMUM_OCTETS_OF_A_ROLE_NAME) or not role_name.isascii() or not all(
      character.islower() or character.isdigit() or character == "-" for character in role_name):
    raise _refuse("role_malformed", "a role is 1 to 40 lowercase ASCII letters, digits and hyphens")
  return role_name


def compute_the_action_digest_octets(action_text: str) -> bytes:
  """SHA-256 of label || 0x00 || the UTF-8 octets of the exact action text: the scope of every approval of this action derives from it."""
  return hashlib.sha256(ACTION_DIGEST_LABEL_TEXT.encode("ascii") + b"\x00" + _require_a_well_formed_action_text(action_text)).digest()


def make_the_campaign_identifier_of_an_action(action_text: str) -> str:
  """The R3 campaign of an action: "approval-" plus the whole digest in base64url (52 characters; the campaign text may not exceed 64 octets or contain |)."""
  return "approval-" + base64.urlsafe_b64encode(compute_the_action_digest_octets(action_text)).decode("ascii").rstrip("=")


def make_the_challenge_that_covers_an_approval(fresh_challenge_wire_text_of_the_collector: str, action_text: str, role_name: str) -> str:
  """The challenge of the R3 presentation of one approver: it covers the action and the role the approver claims."""
  role_octets = _require_a_well_formed_role_name(role_name).encode("ascii")
  return derive_a_challenge_wire_text_that_covers_the_message_of_a_composition(
    COMPOSITION_NAME_FOR_COUNTED_APPROVALS, fresh_challenge_wire_text_of_the_collector, b"approval\x00" + compute_the_action_digest_octets(action_text) + struct.pack(">B", len(role_octets)) + role_octets)


def create_an_approval_presentation(*, secret_scalar: int, published_list_text: str, signed_root_record: Dict[str, Any], trusted_publisher_public_keys_hexadecimal: Sequence[str],
                                    verifier_origin: str, action_text: str, role_name: str, fresh_challenge_wire_text_of_the_collector: str, now_unix_seconds: Optional[int] = None,
                                    groth16_proof_generation_engine: Any = None) -> Dict[str, Any]:
  """Approver side (form 1): a real R3 presentation for the approvers' list of the role, with the campaign of this action, answering the challenge that covers the action and the role."""
  return ONE_PARTICIPATION_RECIPE.create_one_participation_presentation(
    secret_scalar=secret_scalar, published_list_text=published_list_text, signed_root_record=signed_root_record,
    trusted_publisher_public_keys_hexadecimal=trusted_publisher_public_keys_hexadecimal, relying_party_origin=verifier_origin,
    campaign_identifier=make_the_campaign_identifier_of_an_action(action_text),
    challenge=make_the_challenge_that_covers_an_approval(fresh_challenge_wire_text_of_the_collector, action_text, role_name), now_unix_seconds=now_unix_seconds,
    groth16_proof_generation_engine=groth16_proof_generation_engine)


class ApprovalVerdict(NamedTuple):
  """is_counted: this approval was counted. reason_code: None, else the first failed check (a reason of the R3 verifier or one of this module). number_counted_for_the_role: the count of the role
  after this approval (None when refused). is_the_rule_met: whether the whole rule is met after this approval."""
  is_counted: bool
  reason_code: Optional[str]
  number_counted_for_the_role: Optional[int]
  is_the_rule_met: bool


class ApprovalCollector:
  """Form 1: counts the approvals of ONE action. Thread-safe. A nickname is counted once whatever the role (the participation registry is shared by the roles)."""

  def __init__(self, *, action_text: str, required_approvals_by_role: Mapping[str, int], verifier_origin: str, trusted_signed_list_roots_by_role: Mapping[str, Any]) -> None:
    _require_a_well_formed_action_text(action_text)
    if not required_approvals_by_role:
      raise _refuse("rule_malformed", "a rule names at least one role")
    for role_name, required_count in required_approvals_by_role.items():
      _require_a_well_formed_role_name(role_name)
      if not (isinstance(required_count, int) and not isinstance(required_count, bool) and 1 <= required_count <= 1000):
        raise _refuse("rule_malformed", "each role needs a whole number of approvals from 1 to 1000")
      if role_name not in trusted_signed_list_roots_by_role:
        raise _refuse("rule_malformed", "each role needs the trusted roots of its approvers' list")
    self.action_text = action_text
    self.verifier_origin = verifier_origin
    self._required_approvals_by_role = dict(required_approvals_by_role)
    self._trusted_signed_list_roots_by_role = {role_name: trusted_signed_list_roots_by_role[role_name] for role_name in required_approvals_by_role}
    self._participation_registry = ONE_PARTICIPATION_RECIPE.ParticipationRegistryHeldInProcessMemory()
    self._counts_by_role: Dict[str, int] = {role_name: 0 for role_name in required_approvals_by_role}
    self._outstanding_fresh_challenges: Set[str] = set()
    self._lock = threading.Lock()

  def __repr__(self) -> str:
    return f"ApprovalCollector(counts={self._counts_by_role}, required={self._required_approvals_by_role})"

  def issue_a_fresh_challenge_for_one_approver(self) -> str:
    """One fresh challenge for each approver and attempt (it is remembered and works once)."""
    fresh_challenge = encode_field_element_as_wire_text(generate_fresh_random_challenge_field_element())
    with self._lock:
      self._outstanding_fresh_challenges.add(fresh_challenge)
    return fresh_challenge

  def get_the_counts_by_role(self) -> Dict[str, int]:
    with self._lock:
      return dict(self._counts_by_role)

  def is_the_rule_met(self) -> bool:
    with self._lock:
      return all(self._counts_by_role[role_name] >= required for role_name, required in self._required_approvals_by_role.items())

  def submit_an_approval(self, *, role_name: str, fresh_challenge_wire_text: str, presentation: Any, challenge_registry: Any = None, now_unix_seconds: Optional[int] = None,
                         groth16_verification_engine: Any = None) -> ApprovalVerdict:
    """Order of the checks: the role is part of the rule; the fresh challenge was issued by this collector and is unused (it is spent now); then the R3 presentation for the approvers' list
    of the role (the challenge covers THIS action and role; the same nickname is counted once)."""
    if role_name not in self._required_approvals_by_role:
      return ApprovalVerdict(False, "role_unknown", None, self.is_the_rule_met())
    with self._lock:
      challenge_was_issued = fresh_challenge_wire_text in self._outstanding_fresh_challenges
      self._outstanding_fresh_challenges.discard(fresh_challenge_wire_text)
    if not challenge_was_issued:
      return ApprovalVerdict(False, "fresh_challenge_unknown", None, self.is_the_rule_met())
    expected_challenge = make_the_challenge_that_covers_an_approval(fresh_challenge_wire_text, self.action_text, role_name)
    result = ONE_PARTICIPATION_RECIPE.verify_one_participation_presentation(
      presentation=presentation, relying_party_origin=self.verifier_origin, campaign_identifier=make_the_campaign_identifier_of_an_action(self.action_text), expected_challenge=expected_challenge,
      trusted_signed_list_roots=self._trusted_signed_list_roots_by_role[role_name], challenge_registry=challenge_registry, participation_registry=self._participation_registry,
      now_unix_seconds=now_unix_seconds, groth16_verification_engine=groth16_verification_engine)
    if not result.is_valid:
      return ApprovalVerdict(False, result.reason_for_rejection, None, self.is_the_rule_met())
    with self._lock:
      self._counts_by_role[role_name] += 1
      counted = self._counts_by_role[role_name]
    return ApprovalVerdict(True, None, counted, self.is_the_rule_met())


# ------------------------------------------------------------------------------------------------------------------------------------------ form 2: a threshold signature that an agent uses

def compute_the_nickname_of_an_agent_at_a_service(*, secret_scalar: int, service_origin: str, nickname_period: str = DEFAULT_NICKNAME_PERIOD_OF_A_THRESHOLD_APPROVAL) -> str:
  """What the agent tells the approvers before they sign: its own R1 nickname at the service (the same value that its R1 presentation will show). Computed locally, no proof is needed."""
  scope_field_element = convert_origin_and_period_text_to_scope_field_element(service_origin, nickname_period)
  return encode_field_element_as_wire_text(compute_scoped_nickname(scope_field_element, secret_scalar))


def make_the_message_that_the_approvers_sign(*, action_text: str, agent_nickname_wire_text: str, service_origin: str, not_after_unix_seconds: int) -> bytes:
  """label || 0x00 || length of the canonical service origin (1) || the origin (ASCII) || the agent's nickname (32 octets, big-endian) || the expiry in seconds (8, big-endian) || the action digest (32).
  The origin is written in its canonical form (lowercase scheme and host, default port dropped), so approvers and service agree however the origin was typed."""
  try:
    origin_octets = canonicalize_origin_text(service_origin).encode("ascii")
  except (ValueError, TypeError) as problem:
    raise _refuse("approval_message_malformed", "the service origin is a canonical ASCII origin of at most 253 octets") from problem
  try:
    nickname_octets = decode_field_element_from_wire_text(agent_nickname_wire_text, "the agent's nickname").to_bytes(32, "big")
  except (ValueError, TypeError) as problem:
    raise _refuse("approval_message_malformed", "the nickname is a field element wire text") from problem
  if not (isinstance(not_after_unix_seconds, int) and not isinstance(not_after_unix_seconds, bool) and 0 <= not_after_unix_seconds <= MAXIMUM_SAFE_INTEGER_OF_BOTH_LANGUAGES):
    raise _refuse("approval_message_malformed", "the expiry is a whole number of seconds up to 2^53 - 1")
  return (THRESHOLD_MESSAGE_LABEL_TEXT.encode("ascii") + b"\x00" + struct.pack(">B", len(origin_octets)) + origin_octets + nickname_octets + struct.pack(">Q", not_after_unix_seconds) +
          compute_the_action_digest_octets(action_text))


def sign_a_message_with_the_given_signers_in_one_process(*, group_information: FrostGroupInformation, signing_shares_of_the_signers: Sequence[FrostSigningShare], message_octets: bytes) -> bytes:
  """Both rounds of FROST (RFC 9591 Section 5) run in one process, for demonstrations and tests: each signer makes its nonces and commitment, the coordinator lists the commitments sorted by
  identifier, each signer makes its signature share, and the coordinator aggregates (and verifies) them. Raises FrostRefused (`fewer_participants_than_the_threshold` when fewer than t signers,
  `aggregate_signature_does_not_verify` when a share is wrong). A real deployment runs the signers on separate machines."""
  ordered_shares = sorted(signing_shares_of_the_signers, key=lambda share: share.identifier)
  nonces_and_commitments = {share.identifier: make_round_one_secret_nonces_and_public_commitment(identifier=share.identifier, secret_share_scalar=share.secret_share_scalar) for share in ordered_shares}
  commitments = [nonces_and_commitments[share.identifier][1] for share in ordered_shares]
  signature_shares = {share.identifier: make_round_two_signature_share(
    identifier=share.identifier, secret_share_scalar=share.secret_share_scalar, group_public_key_octets=group_information.group_public_key_octets,
    secret_nonces=nonces_and_commitments[share.identifier][0], message_octets=message_octets, commitments=commitments, minimum_participants=group_information.minimum_participants)
    for share in ordered_shares}
  return aggregate_signature_shares_into_an_ed25519_signature(group_information=group_information, commitments=commitments, message_octets=message_octets,
                                                                signature_shares_by_identifier=signature_shares)


def make_the_challenge_that_covers_the_use_of_an_approval(fresh_challenge_wire_text_of_the_service: str, action_text: str, approval_signature_octets: bytes) -> str:
  """The challenge of the R1 presentation with which an agent uses an approval: it covers the action and the signature."""
  return derive_a_challenge_wire_text_that_covers_the_message_of_a_composition(
    COMPOSITION_NAME_FOR_THRESHOLD_APPROVALS, fresh_challenge_wire_text_of_the_service, b"use\x00" + compute_the_action_digest_octets(action_text) + bytes(approval_signature_octets))


def create_the_presentation_that_uses_an_approval(*, secret_scalar: int, published_list_text: str, signed_root_record: Dict[str, Any], trusted_publisher_public_keys_hexadecimal: Sequence[str],
                                                  service_origin: str, action_text: str, approval_signature_octets: bytes, fresh_challenge_wire_text_of_the_service: str,
                                                  nickname_period: str = DEFAULT_NICKNAME_PERIOD_OF_A_THRESHOLD_APPROVAL, now_unix_seconds: Optional[int] = None,
                                                  groth16_proof_generation_engine: Any = None) -> Dict[str, Any]:
  """Agent side (form 2): a real R1 presentation (the nickname the approvers named) that answers the challenge covering the action and the signature."""
  return SCOPED_NICKNAME_RECIPE.create_scoped_nickname_presentation(
    secret_scalar=secret_scalar, published_list_text=published_list_text, signed_root_record=signed_root_record, trusted_publisher_public_keys_hexadecimal=trusted_publisher_public_keys_hexadecimal,
    relying_party_origin=service_origin, nickname_period=nickname_period,
    challenge=make_the_challenge_that_covers_the_use_of_an_approval(fresh_challenge_wire_text_of_the_service, action_text, approval_signature_octets), now_unix_seconds=now_unix_seconds,
    groth16_proof_generation_engine=groth16_proof_generation_engine)


class ThresholdApprovalVerdict(NamedTuple):
  """is_accepted: the approval is valid and its agent is the one it names. reason_code: None, else the first failed check."""
  is_accepted: bool
  reason_code: Optional[str]
  agent_nickname_wire_text: Optional[str]


def verify_the_use_of_a_threshold_approval(*, group_public_key_octets: bytes, action_text: str, approval_signature_octets: bytes, claimed_agent_nickname_wire_text: str, service_origin: str,
                                           not_after_unix_seconds: int, presentation: Any, fresh_challenge_wire_text_of_the_service: str, trusted_signed_list_roots: Any,
                                           nickname_period: str = DEFAULT_NICKNAME_PERIOD_OF_A_THRESHOLD_APPROVAL, challenge_registry: Any = None, now_unix_seconds: Optional[int] = None,
                                           groth16_verification_engine: Any = None) -> ThresholdApprovalVerdict:
  """Service side (form 2). Order of the checks: the approval has not expired; the signature is a valid Ed25519 signature (the standard verification of the `cryptography` package) of the group
  key over the message that names THIS action, THIS service, the expiry and the claimed nickname; then the R1 presentation: it must answer the challenge that covers the action and the
  signature, and its nickname must be the claimed one."""
  current_time = int(time.time()) if now_unix_seconds is None else now_unix_seconds
  try:
    if not (isinstance(not_after_unix_seconds, int) and not isinstance(not_after_unix_seconds, bool) and 0 <= not_after_unix_seconds <= MAXIMUM_SAFE_INTEGER_OF_BOTH_LANGUAGES):
      return ThresholdApprovalVerdict(False, "approval_message_malformed", None)
    if current_time > not_after_unix_seconds:
      return ThresholdApprovalVerdict(False, "approval_expired", None)
    message_octets = make_the_message_that_the_approvers_sign(action_text=action_text, agent_nickname_wire_text=claimed_agent_nickname_wire_text, service_origin=service_origin,
                                                              not_after_unix_seconds=not_after_unix_seconds)
    if not (isinstance(approval_signature_octets, (bytes, bytearray)) and len(approval_signature_octets) == 64 and isinstance(group_public_key_octets, (bytes, bytearray)) and len(group_public_key_octets) == 32):
      return ThresholdApprovalVerdict(False, "approval_signature_invalid", None)
    try:
      Ed25519PublicKey.from_public_bytes(bytes(group_public_key_octets)).verify(bytes(approval_signature_octets), message_octets)
    except (InvalidSignature, ValueError):
      return ThresholdApprovalVerdict(False, "approval_signature_invalid", None)
    expected_challenge = make_the_challenge_that_covers_the_use_of_an_approval(fresh_challenge_wire_text_of_the_service, action_text, bytes(approval_signature_octets))
  except CollectiveApprovalRefused as problem:
    return ThresholdApprovalVerdict(False, problem.reason_code, None)
  result = SCOPED_NICKNAME_RECIPE.verify_scoped_nickname_presentation(
    presentation=presentation, relying_party_origin=service_origin, nickname_period=nickname_period, expected_challenge=expected_challenge, trusted_signed_list_roots=trusted_signed_list_roots,
    challenge_registry=challenge_registry, now_unix_seconds=now_unix_seconds, groth16_verification_engine=groth16_verification_engine)
  if not result.is_valid:
    return ThresholdApprovalVerdict(False, result.reason_for_rejection, None)
  if result.nickname != claimed_agent_nickname_wire_text:
    return ThresholdApprovalVerdict(False, "agent_is_not_the_one_approved", None)
  return ThresholdApprovalVerdict(True, None, result.nickname)
