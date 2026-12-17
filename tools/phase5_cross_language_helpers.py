"""Development tool (NOT released): runs the same operations of recipe R5 "Break-Glass Seal" through the PYTHON library and through the JAVASCRIPT library, so that gate C5.4 can compare the two
case by case.

  python_side = run_the_core_operations_in_python(operations)          # one outcome per operation: {"ok": True, "value": ...} or {"ok": False, "error_kind": "<exception class name>"}
  javascript_side = run_the_core_operations_in_javascript(operations)  # the same, by tools/node_sealed_identifier_driver_for_the_javascript_gates.mjs
  create_presentations_in_javascript(cases) / verify_presentations_in_javascript(...)   # real proofs and verdicts of the JavaScript library

Integers travel as canonical decimal texts and points as pairs of them, the same rule on both sides (parity.parse_decimal_integer_text); a call that a library refuses is an outcome, not the end
of the batch. The functions called are the PUBLIC functions of each library: this file contains no cryptography of its own.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence

import sys

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "python"))
sys.path.insert(0, str(PROJECT_ROOT / "tools"))

import cross_language_parity_tools as parity  # noqa: E402
from guarded_long_run import run_command_under_guardrails  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.hash_uses_with_domain_separation_labels import compute_sealed_list_entry_from_enrollment_commitment_and_identifier_number  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.sealed_identifiers_and_boxes_for_the_disclosure_agent import (  # noqa: E402
  SealedIdentifierBox, compute_the_box_that_seals_an_identifier_number_to_the_disclosure_agent_key, convert_box_to_wire_texts, convert_canonical_identifier_text_to_identifier_number,
  convert_identifier_number_to_canonical_identifier_text, convert_wire_texts_to_box, open_the_box_from_the_shared_point_of_the_disclosure_agent, open_the_box_with_the_disclosure_agent_secret_scalar,
  raise_unless_box_ephemeral_public_key_is_acceptable_for_opening, raise_unless_disclosure_agent_public_key_is_acceptable_for_sealing)
from airs_zero_knowledge_privacy_recipes.disclosure.shamir_shares_of_the_disclosure_agent_secret_with_partial_box_openings import (  # noqa: E402
  PartialOpeningPointOfOneKeyShare, ShamirShareOfTheDisclosureAgentSecret, combine_partial_openings_into_the_shared_point_of_the_box,
  combine_shamir_shares_into_the_secret_for_the_key_ceremony_or_tests_only, compute_lagrange_coefficients_at_zero_modulo_the_order, compute_the_partial_opening_of_a_box_with_one_key_share,
  split_the_secret_into_shamir_shares_for_a_threshold_of_parties)

JAVASCRIPT_DRIVER_FOR_R5_PATH = PROJECT_ROOT / "tools" / "node_sealed_identifier_driver_for_the_javascript_gates.mjs"
NODE_EXECUTABLE = "node"


def _point_from_decimal_texts(texts: Any) -> tuple:
  if not isinstance(texts, list) or len(texts) != 2:
    raise ValueError("a point is a pair of decimal texts")
  return (parity.parse_decimal_integer_text(texts[0]), parity.parse_decimal_integer_text(texts[1]))


def _box_from_decimal_texts(texts: Any) -> SealedIdentifierBox:
  if not isinstance(texts, list) or len(texts) != 3:
    raise ValueError("a box is three decimal texts")
  return SealedIdentifierBox((parity.parse_decimal_integer_text(texts[0]), parity.parse_decimal_integer_text(texts[1])), parity.parse_decimal_integer_text(texts[2]))


def _box_as_decimal_texts(box: SealedIdentifierBox) -> List[str]:
  return [str(box.ephemeral_public_key[0]), str(box.ephemeral_public_key[1]), str(box.masked_identifier_number)]


def _share_from_decimal_texts(pair: Any) -> ShamirShareOfTheDisclosureAgentSecret:
  if not isinstance(pair, list) or len(pair) != 2:
    raise ValueError("a share is a pair of decimal texts")
  return ShamirShareOfTheDisclosureAgentSecret(parity.parse_decimal_integer_text(pair[0]), parity.parse_decimal_integer_text(pair[1]))


def _accept_key_for_sealing(operation: Dict[str, Any]) -> bool:
  raise_unless_disclosure_agent_public_key_is_acceptable_for_sealing(_point_from_decimal_texts(operation["point"]))
  return True


def _accept_ephemeral_key_for_opening(operation: Dict[str, Any]) -> bool:
  raise_unless_box_ephemeral_public_key_is_acceptable_for_opening(_point_from_decimal_texts(operation["point"]))
  return True


def _split_the_secret(operation: Dict[str, Any]) -> List[List[str]]:
  coefficients_to_hand_out = iter([parity.parse_decimal_integer_text(text) for text in operation["coefficients"]])
  shares = split_the_secret_into_shamir_shares_for_a_threshold_of_parties(
    parity.parse_decimal_integer_text(operation["secret"]), operation["threshold"], operation["parties"], lambda _bound: next(coefficients_to_hand_out))
  return [[str(share.index), str(share.share_scalar)] for share in shares]


def _make_one_partial_opening(operation: Dict[str, Any]) -> List[Any]:
  partial = compute_the_partial_opening_of_a_box_with_one_key_share(_point_from_decimal_texts(operation["ephemeral_public_key"]), _share_from_decimal_texts(operation["share"]))
  return [str(partial.index), [str(partial.partial_opening_point[0]), str(partial.partial_opening_point[1])]]


def _combine_the_partial_openings(operation: Dict[str, Any]) -> List[str]:
  point = combine_partial_openings_into_the_shared_point_of_the_box(
    [PartialOpeningPointOfOneKeyShare(parity.parse_decimal_integer_text(pair[0]), _point_from_decimal_texts(pair[1])) for pair in operation["partials"]])
  return [str(point[0]), str(point[1])]


# the same operations, with the same names and the same arguments, as CORE_OPERATIONS_BY_NAME of the JavaScript driver
PYTHON_CORE_OPERATIONS_BY_NAME: Dict[str, Callable[[Dict[str, Any]], Any]] = {
  "identifier_to_number": lambda operation: str(convert_canonical_identifier_text_to_identifier_number(operation["text"])),
  "number_to_identifier": lambda operation: convert_identifier_number_to_canonical_identifier_text(parity.parse_decimal_integer_text(operation["number"])),
  "sealed_entry": lambda operation: str(compute_sealed_list_entry_from_enrollment_commitment_and_identifier_number(
    parity.parse_decimal_integer_text(operation["commitment"]), parity.parse_decimal_integer_text(operation["number"]))),
  "seal_box": lambda operation: _box_as_decimal_texts(compute_the_box_that_seals_an_identifier_number_to_the_disclosure_agent_key(
    parity.parse_decimal_integer_text(operation["number"]), _point_from_decimal_texts(operation["key"]), parity.parse_decimal_integer_text(operation["ephemeral"]))),
  "open_box_with_secret": lambda operation: str(open_the_box_with_the_disclosure_agent_secret_scalar(_box_from_decimal_texts(operation["box"]), parity.parse_decimal_integer_text(operation["secret"]))),
  "open_box_from_shared_point": lambda operation: str(open_the_box_from_the_shared_point_of_the_disclosure_agent(
    _box_from_decimal_texts(operation["box"]), _point_from_decimal_texts(operation["shared_point"]))),
  "accepts_key_for_sealing": _accept_key_for_sealing,
  "accepts_ephemeral_key_for_opening": _accept_ephemeral_key_for_opening,
  "box_to_wire": lambda operation: list(convert_box_to_wire_texts(_box_from_decimal_texts(operation["box"]))),
  "wire_to_box": lambda operation: _box_as_decimal_texts(convert_wire_texts_to_box(operation["raw_value"])),
  "shamir_split": _split_the_secret,
  "lagrange": lambda operation: [str(coefficient) for coefficient in compute_lagrange_coefficients_at_zero_modulo_the_order([parity.parse_decimal_integer_text(text) for text in operation["indexes"]])],
  "shamir_combine": lambda operation: str(combine_shamir_shares_into_the_secret_for_the_key_ceremony_or_tests_only([_share_from_decimal_texts(pair) for pair in operation["shares"]])),
  "partial_opening": _make_one_partial_opening,
  "combine_partials": _combine_the_partial_openings}


def run_the_core_operations_in_python(operations: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
  # The operations go through JSON text first, exactly as for the JavaScript side, so that both sides see the same value types.
  operations_as_both_sides_see_them = json.loads(json.dumps(list(operations)))
  outcomes = []
  for operation in operations_as_both_sides_see_them:
    run_this_operation = PYTHON_CORE_OPERATIONS_BY_NAME[operation["op"]]
    outcomes.append(parity.attempt_and_describe_the_outcome(lambda run_this_operation=run_this_operation, operation=operation: run_this_operation(operation)))
  return outcomes


def run_the_javascript_driver_for_r5(request: Dict[str, Any], wall_clock_timeout_seconds: float = 1800.0) -> List[Dict[str, Any]]:
  """Runs the driver under the guardrails of the project (a wall-clock limit and a stall detector) and returns the `outcomes` of its reply; a failure of the driver itself raises AssertionError."""
  result = run_command_under_guardrails(
    [NODE_EXECUTABLE, str(JAVASCRIPT_DRIVER_FOR_R5_PATH)], f"javascript_r5_driver_{request['command']}", PROJECT_ROOT, wall_clock_timeout_seconds=wall_clock_timeout_seconds,
    no_cpu_progress_stall_seconds=300.0, input_bytes_for_standard_input=json.dumps(request).encode("utf-8"))
  if result.exit_code_of_the_guard != 0:
    raise AssertionError(f"the JavaScript driver for R5 failed for {request['command']}: guard exit {result.exit_code_of_the_guard}, command exit {result.exit_code_of_the_command}, "
                         f"{result.failure_mode_name}; stderr tail: {result.read_captured_standard_error_text()[-800:]}")
  reply = json.loads(result.read_captured_standard_output_text())
  if reply.get("command") != request["command"]:
    raise AssertionError("the JavaScript driver for R5 answered another command than the one asked")
  return reply["outcomes"]


def run_the_core_operations_in_javascript(operations: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
  outcomes = run_the_javascript_driver_for_r5({"command": "core_operations", "operations": list(operations)})
  if len(outcomes) != len(operations):
    raise AssertionError("the JavaScript driver for R5 returned a different number of outcomes than operations")
  return outcomes


def create_presentations_in_javascript(cases: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
  outcomes = run_the_javascript_driver_for_r5({"command": "create_presentations", "cases": list(cases)})
  if [outcome["name"] for outcome in outcomes] != [case["name"] for case in cases]:
    raise AssertionError("the JavaScript driver for R5 returned other cases than it was given")
  return outcomes


def verify_presentations_in_javascript(trusted_signed_list_root_records: Sequence[Dict[str, Any]], trusted_publisher_public_keys_hexadecimal: Sequence[str],
                                       cases: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
  outcomes = run_the_javascript_driver_for_r5({
    "command": "verify_presentations", "trusted_signed_list_root_records": list(trusted_signed_list_root_records),
    "trusted_publisher_public_keys_hexadecimal": list(trusted_publisher_public_keys_hexadecimal), "cases": list(cases)})
  if [outcome["name"] for outcome in outcomes] != [case["name"] for case in cases]:
    raise AssertionError("the JavaScript driver for R5 returned other cases than it was given")
  return outcomes
