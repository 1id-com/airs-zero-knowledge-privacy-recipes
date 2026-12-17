"""The verification steps that every list-membership recipe (R1, R2, R3, and later R4, R5, R8) shares, in the order of spec/error_codes.json "verification_order".

A step that fails raises `PresentationRejectedWithReasonCode`; the recipe's verifier function catches it and returns the machine-readable reason (the first failing step decides,
and Python and JavaScript use the same order, so they return the same reason for the same input). Steps never trust a value that the presenter merely claims: the public signals
that the proof is checked against are built here from the verifier's OWN values (its origin and period, its own challenge, the root from its own trusted set).
"""
from __future__ import annotations

import base64
import binascii
import json
import re
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from ..core.bn254_field_and_baby_jubjub_constants import BN254_SCALAR_FIELD_PRIME
from ..core.protocol_conventions_and_encodings import (build_scope_string_from_origin_and_period_text, canonicalize_origin_text,
                                                       convert_text_to_field_element_by_purpose, decode_challenge_from_wire_text,
                                                       decode_field_element_from_wire_text, PROTOCOL_CONVENTIONS)
from ..core.recipe_definitions_and_circuit_parameter_files import (ALLOWED_CLOCK_SKEW_IN_SECONDS, BN254_BASE_FIELD_PRIME_Q, MAXIMUM_PROOF_TEXT_LENGTH_IN_CHARACTERS,
                                                                   PRESENTATION_FORMAT_TEXT, RecipeDefinition)
from ..core.signed_root_records import TrustedSignedListRoot
from ..core.specification_files_locator import load_specification_json_file
from ..proving.proof_engine_interfaces import Groth16ProofVerificationEngine

_KNOWN_REASON_CODES = frozenset(entry["code"] for entry in load_specification_json_file("error_codes.json")["codes"])
_LIST_NAME_PATTERN = re.compile(PROTOCOL_CONVENTIONS["signed_root_record"]["list_name_pattern"].replace("^", "", 1).replace("$", "", 1) + r"\Z")
_CANONICAL_DECIMAL_TEXT_PATTERN = re.compile(r"(0|[1-9][0-9]{0,76})\Z")  # at most 77 digits: the base field prime has 77, and a longer text could trip the int() digit limit
_PROOF_OBJECT_MEMBER_NAMES = frozenset(("pi_a", "pi_b", "pi_c", "protocol", "curve"))


class PresentationRejectedWithReasonCode(Exception):
  def __init__(self, reason_code: str):
    if reason_code not in _KNOWN_REASON_CODES:
      raise AssertionError(f"programming error: {reason_code!r} is not in spec/error_codes.json")
    super().__init__(reason_code)
    self.reason_code = reason_code


def reject_unless_presentation_is_an_object_of_this_recipe_with_exactly_its_members(presentation: Any, recipe_definition: RecipeDefinition) -> Mapping[str, Any]:
  if not isinstance(presentation, dict):
    raise PresentationRejectedWithReasonCode("presentation_not_an_object")
  if presentation.get("recipe") != recipe_definition.recipe_name:
    raise PresentationRejectedWithReasonCode("presentation_wrong_recipe")
  if any(member not in presentation for member in recipe_definition.presentation_member_names):
    raise PresentationRejectedWithReasonCode("presentation_field_missing")
  if set(presentation.keys()) != set(recipe_definition.presentation_member_names) or presentation["format"] != PRESENTATION_FORMAT_TEXT:
    raise PresentationRejectedWithReasonCode("presentation_field_malformed")
  for member_name in ("list", "proof") + (("scope",) if "scope" in presentation else ()):
    if not isinstance(presentation[member_name], str):
      raise PresentationRejectedWithReasonCode("presentation_field_malformed")
  if _LIST_NAME_PATTERN.match(presentation["list"]) is None:
    raise PresentationRejectedWithReasonCode("presentation_field_malformed")
  return presentation


def decode_wire_field_element_member_or_reject(presentation: Mapping[str, Any], member_name: str) -> int:
  try:
    return decode_field_element_from_wire_text(presentation[member_name], member_name)
  except (ValueError, TypeError):
    raise PresentationRejectedWithReasonCode("presentation_field_malformed") from None


def derive_expected_scope_text_and_field_element_or_reject(relying_party_origin: Any, nickname_period: Any) -> Tuple[str, int]:
  try:
    canonical_origin = canonicalize_origin_text(relying_party_origin)
  except (ValueError, TypeError):
    raise PresentationRejectedWithReasonCode("relying_party_origin_invalid") from None
  try:
    scope_text = build_scope_string_from_origin_and_period_text(canonical_origin, nickname_period)
  except (ValueError, TypeError):
    raise PresentationRejectedWithReasonCode("nickname_period_invalid") from None
  return scope_text, convert_text_to_field_element_by_purpose("scope", scope_text)


def decode_expected_challenge_or_reject(expected_challenge: Any) -> int:
  try:
    return decode_challenge_from_wire_text(expected_challenge)
  except (ValueError, TypeError):
    raise PresentationRejectedWithReasonCode("expected_challenge_invalid") from None


def select_newest_trusted_root_of_the_presented_list_or_reject(
    presented_list_name: str, presented_list_root: int, trusted_signed_list_roots: Any, maximum_root_age_in_seconds: int,
    minimum_list_size: int, expected_tree_depth: int, now_unix_seconds: int) -> TrustedSignedListRoot:
  if not isinstance(trusted_signed_list_roots, (list, tuple)) or not all(isinstance(item, TrustedSignedListRoot) for item in trusted_signed_list_roots):
    raise PresentationRejectedWithReasonCode("roots_not_verified")
  matching_roots = [item for item in trusted_signed_list_roots if item.list_name == presented_list_name and item.root == presented_list_root]
  if not matching_roots:
    raise PresentationRejectedWithReasonCode("root_not_trusted")
  # DECISIONS F25 (gate C2.9 check 4): EVERY matching record of the newest issue time is judged, not the first one that `max` happens to meet, so that the outcome never depends on the
  # order in which the trusted set is held. Two valid signatures over one root and one second that differ in tree depth or entry count are the publisher contradicting itself:
  # one wrong depth refuses, and the smaller entry count is the one that the list size is judged by. (All of them have the same `root`, the only member used after this function.)
  newest_issued_at = max(item.issued_at for item in matching_roots)
  newest_matching_roots = [item for item in matching_roots if item.issued_at == newest_issued_at]
  newest_matching_root = min(newest_matching_roots, key=lambda item: (item.entry_count, item.list_version, item.publisher_public_key_hexadecimal))
  if now_unix_seconds - newest_matching_root.issued_at > maximum_root_age_in_seconds:
    raise PresentationRejectedWithReasonCode("root_too_old")
  if newest_matching_root.issued_at - now_unix_seconds > ALLOWED_CLOCK_SKEW_IN_SECONDS:
    raise PresentationRejectedWithReasonCode("root_issued_in_the_future")
  if any(item.tree_depth != expected_tree_depth for item in newest_matching_roots):
    raise PresentationRejectedWithReasonCode("root_depth_mismatch")
  if newest_matching_root.entry_count < minimum_list_size:
    raise PresentationRejectedWithReasonCode("list_too_small")
  return newest_matching_root


def _reject_unless_canonical_decimal_text_below(value: Any, exclusive_upper_bound: int) -> None:
  if not (isinstance(value, str) and _CANONICAL_DECIMAL_TEXT_PATTERN.match(value) is not None and int(value) < exclusive_upper_bound):
    raise PresentationRejectedWithReasonCode("proof_malformed")


def decode_proof_text_into_snarkjs_proof_object_or_reject(proof_text: str) -> Dict[str, Any]:
  """base64 (standard alphabet, padded, canonical) of the UTF-8 JSON text of the snarkjs proof; then the shape rules (exactly the five members; canonical decimal coordinates
  below the base field prime; affine form). Anything else is `proof_malformed` (whether the proof is VALID is decided later by the engine)."""
  if len(proof_text) > MAXIMUM_PROOF_TEXT_LENGTH_IN_CHARACTERS:
    raise PresentationRejectedWithReasonCode("proof_malformed")
  try:
    proof_octets = base64.b64decode(proof_text.encode("ascii"), validate=True)
    if base64.b64encode(proof_octets).decode("ascii") != proof_text:
      raise PresentationRejectedWithReasonCode("proof_malformed")
    # A repeated member name takes the last value, exactly as JSON.parse does in JavaScript (spec: proof_text_encoding).
    proof = json.loads(proof_octets.decode("utf-8"))
  except PresentationRejectedWithReasonCode:
    raise
  except (binascii.Error, UnicodeError, ValueError, RecursionError):
    raise PresentationRejectedWithReasonCode("proof_malformed") from None
  if not (isinstance(proof, dict) and set(proof.keys()) == _PROOF_OBJECT_MEMBER_NAMES and proof["protocol"] == "groth16" and proof["curve"] == "bn128"):
    raise PresentationRejectedWithReasonCode("proof_malformed")
  for point_member_name in ("pi_a", "pi_c"):
    point = proof[point_member_name]
    if not (isinstance(point, list) and len(point) == 3):
      raise PresentationRejectedWithReasonCode("proof_malformed")
    for coordinate in point:
      _reject_unless_canonical_decimal_text_below(coordinate, BN254_BASE_FIELD_PRIME_Q)
    if point[2] != "1":
      raise PresentationRejectedWithReasonCode("proof_malformed")
  point_in_g2 = proof["pi_b"]
  if not (isinstance(point_in_g2, list) and len(point_in_g2) == 3 and all(isinstance(pair, list) and len(pair) == 2 for pair in point_in_g2)):
    raise PresentationRejectedWithReasonCode("proof_malformed")
  for pair in point_in_g2:
    for coordinate in pair:
      _reject_unless_canonical_decimal_text_below(coordinate, BN254_BASE_FIELD_PRIME_Q)
  if point_in_g2[2] != ["1", "0"]:
    raise PresentationRejectedWithReasonCode("proof_malformed")
  return proof


def encode_snarkjs_proof_object_as_presentation_proof_text(proof: Mapping[str, Any]) -> str:
  return base64.b64encode(json.dumps(proof, separators=(",", ":")).encode("utf-8")).decode("ascii")


def build_public_signal_decimal_texts_in_circuit_order(recipe_definition: RecipeDefinition, public_values_by_signal_name: Mapping[str, int]) -> List[str]:
  if set(public_values_by_signal_name.keys()) != set(recipe_definition.public_signal_order):
    raise AssertionError("programming error: the public values do not match the recipe's public signal order")
  signal_texts = []
  for signal_name in recipe_definition.public_signal_order:
    value = public_values_by_signal_name[signal_name]
    if not (type(value) is int and 0 <= value < BN254_SCALAR_FIELD_PRIME):
      raise AssertionError("programming error: a public signal is not a canonical field element")
    signal_texts.append(str(value))
  return signal_texts


def reject_unless_groth16_proof_verifies(
    groth16_verification_engine: Groth16ProofVerificationEngine, verification_key: Mapping[str, Any], proof: Mapping[str, Any], public_signal_texts: Sequence[str]) -> None:
  outcome = groth16_verification_engine.verify_groth16_proof_given_in_snarkjs_json_form(verification_key, proof, list(public_signal_texts))
  if not outcome.proof_is_valid_for_this_verification_key_and_these_public_signals:
    raise PresentationRejectedWithReasonCode("proof_invalid")
