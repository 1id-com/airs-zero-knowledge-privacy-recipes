"""Runs the test vector files of vectors/ (format airs-zkpr-test-vectors-v1, see vectors/README.md) with the PYTHON library and says, case by case, whether the library gives the verdict that the vector file expects.

Usage (from the project root, with the project virtualenv):
  .venv312/bin/python tools/run_test_vectors_with_the_python_library.py vectors/*.json [--report-file PATH]
Exit status 0 only when every case of every file gave its expected verdict; 1 when a case did not (each such case is printed with what was expected and what was found); 2 when a file or a case cannot be run at all.

What is run:
  FUNCTION vectors: `batch_command` and `operation` name an operation of tools/cross_language_parity_tools.py (the batch commands that both libraries have); the outcome must be `{"ok": true, "value": ...}` or, for an input that must be refused, `{"ok": false}` (the
  kind of error is not compared: it differs between languages by name).
  PRESENTATION vectors: the `verifier_world` of the file (the keys and the signed roots that the verifier trusts, and its options) is turned into the library's own objects with the library's own functions (`trust_signed_list_roots`, `trust_signed_marks_roots`); every SEQUENCE of cases
  gets fresh registries (challenge registry; for R3 a participation registry; for R4 a seen-ticket registry), so that a case that depends on an earlier case (a replay) says so by standing after it in the same sequence; each case calls the recipe's PUBLIC verify function with the options of the world,
  the options of the case (`options_override`) and the presentation. The verdict is compared member by member with the `expected` object of the case: every member named there must be equal; a verdict member that `expected` does not name is not compared.

Development tool, not part of the released library; it contains no cryptography of its own.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "python"))
sys.path.insert(0, str(PROJECT_ROOT / "tools"))

import cross_language_parity_tools as parity_tools  # noqa: E402
import phase5_cross_language_helpers  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.signed_marks_root_records import trust_signed_marks_roots  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.signed_root_records import trust_signed_list_roots  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.single_use_challenge_registry import SingleUseChallengeRegistryHeldInProcessMemory  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.speed_limit_seen_ticket_registries_of_the_relying_party import SeenTicketRegistryHeldInProcessMemory  # noqa: E402
from airs_zero_knowledge_privacy_recipes.recipe_modules_locator import load_recipe_module  # noqa: E402

VECTOR_FILE_FORMAT_TEXT = "airs-zkpr-test-vectors-v1"
# the batch command of the recipe R5's core operations (identifiers, boxes, key shares): run by tools/phase5_cross_language_helpers.py here and by the R5 driver of the JavaScript runner
NAME_OF_THE_BATCH_COMMAND_OF_THE_R5_CORE_OPERATIONS = "r5_core_operations"

# recipe directory -> (module file stem, name of the public verify function): the names that vectors/README.md promises
MODULE_STEM_AND_VERIFY_FUNCTION_NAME_BY_RECIPE_DIRECTORY = {
  "r1-scoped-nickname-presentation": ("scoped_nickname_presentation", "verify_scoped_nickname_presentation"),
  "r2-list-membership-property-proof": ("list_membership_property_proof", "verify_list_membership_property_presentation"),
  "r3-one-participation-per-hardware-unit": ("one_participation_per_hardware_unit", "verify_one_participation_presentation"),
  "r4-speed-limit-numbered-tickets": ("speed_limit_numbered_tickets", "verify_speed_limit_presentation"),
  "r5-sealed-identifier-for-disclosure-agent": ("sealed_identifier_for_disclosure_agent", "verify_sealed_identifier_presentation"),
  "r8-invisible-reputation-presentation": ("invisible_reputation_presentation", "verify_invisible_reputation_presentation"),
  # Level B (RC-24): ONE recipe directory serves two vector files (r1-level-b-rsa-2048-hardware-key.json and r1-level-b-p256-hardware-key.json); the verifier world of each file names its
  # key type in options.hardware_key_type_name
  "r1-level-b-hardware-key-for-the-scoped-nickname": ("scoped_nickname_with_hardware_key_presentation", "verify_scoped_nickname_with_hardware_key_presentation"),
}


class VectorFileCannotBeRun(Exception):
  """The file or one of its cases is not in the format (the runner cannot say whether the library is right): exit status 2."""


def read_a_vector_file_as_strict_json(path_of_the_file: Path) -> Dict[str, Any]:
  def refuse_a_member_name_that_occurs_twice(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    names = [name for name, _ in pairs]
    if len(set(names)) != len(names):
      raise VectorFileCannotBeRun(f"{path_of_the_file.name}: an object has the same member name twice")
    return dict(pairs)

  try:
    document = json.loads(path_of_the_file.read_text(encoding="utf-8"), object_pairs_hook=refuse_a_member_name_that_occurs_twice)
  except (OSError, ValueError) as problem:
    raise VectorFileCannotBeRun(f"{path_of_the_file}: cannot be read as JSON ({type(problem).__name__})") from None
  if not isinstance(document, dict) or document.get("vector_file_format") != VECTOR_FILE_FORMAT_TEXT:
    raise VectorFileCannotBeRun(f"{path_of_the_file.name}: not a vector file of format {VECTOR_FILE_FORMAT_TEXT}")
  return document


def make_the_json_form_of_a_verdict(verdict_object: Any) -> Dict[str, Any]:
  """The library returns a NamedTuple: its members as JSON values (a tuple becomes a list), exactly as the JavaScript runner's objects become JSON."""
  return json.loads(json.dumps(verdict_object._asdict()))


def list_the_members_of_expected_that_the_verdict_does_not_equal(expected: Dict[str, Any], verdict: Dict[str, Any]) -> List[str]:
  return [member_name for member_name, expected_value in expected.items() if member_name not in verdict or verdict[member_name] != expected_value]


def build_the_signed_roots_of_one_case(world: Dict[str, Any], case: Dict[str, Any]) -> Tuple[Any, Any]:
  """(the list roots, the marks roots) that the verifier passes for this case: those of the world unless the case says otherwise. Roots that are `passed without verification` are the plain records
  (a verifier that forgot to verify the signatures: the library must notice, reason `roots_not_verified`)."""
  roots_override = case.get("roots_override", {})
  list_records = roots_override.get("signed_root_records", world.get("signed_root_records", []))
  list_keys = roots_override.get("trusted_publisher_public_keys_hexadecimal", world.get("trusted_publisher_public_keys_hexadecimal", []))
  trusted_list_roots = list(list_records) if roots_override.get("records_passed_without_verification") is True else trust_signed_list_roots(list(list_records), list(list_keys))
  marks_override = case.get("marks_roots_override", {})
  marks_records = marks_override.get("signed_marks_root_records", world.get("signed_marks_root_records"))
  if marks_records is None:
    return trusted_list_roots, None
  marks_keys = marks_override.get("trusted_mark_publisher_public_keys_hexadecimal", world.get("trusted_mark_publisher_public_keys_hexadecimal", []))
  trusted_marks_roots = list(marks_records) if marks_override.get("records_passed_without_verification") is True else trust_signed_marks_roots(list(marks_records), list(marks_keys))
  return trusted_list_roots, trusted_marks_roots


def run_one_presentation_case_with_the_python_library(recipe_directory: str, recipe_module: Any, verify_function: Any, world: Dict[str, Any], registries_of_the_sequence: Dict[str, Any],
                                                      case: Dict[str, Any]) -> Dict[str, Any]:
  options: Dict[str, Any] = dict(world.get("options", {}))
  options.update(case.get("options_override", {}))
  trusted_list_roots, trusted_marks_roots = build_the_signed_roots_of_one_case(world, case)
  options["trusted_signed_list_roots"] = trusted_list_roots
  if trusted_marks_roots is not None:
    options["trusted_signed_marks_roots"] = trusted_marks_roots
  if "disclosure_agent_public_key_decimal_texts" in options:
    pair_of_decimal_texts = options.pop("disclosure_agent_public_key_decimal_texts")
    options["disclosure_agent_public_key"] = (int(pair_of_decimal_texts[0]), int(pair_of_decimal_texts[1]))
  options["presentation"] = case["presentation"]
  options["expected_challenge"] = case["expected_challenge"]
  options.update(registries_of_the_sequence)
  started_at = time.monotonic()
  try:
    verdict = make_the_json_form_of_a_verdict(verify_function(**options))
  except Exception as problem:  # noqa: BLE001 -- a library that raises on a presentation instead of refusing it is a finding, reported as a mismatch
    verdict = {"raised_an_exception_of_class": type(problem).__name__}
  verdict["seconds_taken_not_compared"] = round(time.monotonic() - started_at, 3)
  return verdict


def make_the_fresh_registries_of_one_sequence(recipe_directory: str, recipe_module: Any) -> Dict[str, Any]:
  registries: Dict[str, Any] = {"challenge_registry": SingleUseChallengeRegistryHeldInProcessMemory()}
  if recipe_directory == "r3-one-participation-per-hardware-unit":
    registries["participation_registry"] = recipe_module.ParticipationRegistryHeldInProcessMemory()
  if recipe_directory == "r4-speed-limit-numbered-tickets":
    registries["seen_ticket_registry"] = SeenTicketRegistryHeldInProcessMemory()
  return registries


def run_the_presentation_vectors_of_one_file(document: Dict[str, Any], case_reports: List[Dict[str, Any]]) -> None:
  presentation_vectors = document.get("presentation_vectors")
  if presentation_vectors is None:
    return
  recipe_directory = document["recipe_directory"]
  if recipe_directory not in MODULE_STEM_AND_VERIFY_FUNCTION_NAME_BY_RECIPE_DIRECTORY:
    raise VectorFileCannotBeRun(f"{recipe_directory}: this recipe has no presentation vectors in format {VECTOR_FILE_FORMAT_TEXT}")
  module_stem, verify_function_name = MODULE_STEM_AND_VERIFY_FUNCTION_NAME_BY_RECIPE_DIRECTORY[recipe_directory]
  recipe_module = load_recipe_module(recipe_directory, module_stem)
  verify_function = getattr(recipe_module, verify_function_name)
  if presentation_vectors.get("verify_function") != verify_function_name:
    raise VectorFileCannotBeRun(f"{recipe_directory}: the file names the verify function {presentation_vectors.get('verify_function')!r}, this runner knows {verify_function_name!r}")
  world = presentation_vectors["verifier_world"]
  for sequence in presentation_vectors["sequences"]:
    registries_of_the_sequence = make_the_fresh_registries_of_one_sequence(recipe_directory, recipe_module)
    for case in sequence["cases"]:
      verdict = run_one_presentation_case_with_the_python_library(recipe_directory, recipe_module, verify_function, world, registries_of_the_sequence, case)
      differing_members = list_the_members_of_expected_that_the_verdict_does_not_equal(case["expected"], verdict)
      case_reports.append({"kind": "presentation", "file": document["recipe_directory"], "sequence": sequence["name"], "case": case["name"], "matches_the_expectation": not differing_members,
                           "members_that_differ": differing_members, "expected": case["expected"], "verdict": verdict})


def run_the_function_vectors_of_one_file(document: Dict[str, Any], case_reports: List[Dict[str, Any]]) -> None:
  function_vectors = document.get("function_vectors", [])
  vectors_by_batch_command: Dict[str, List[Dict[str, Any]]] = {}
  for function_vector in function_vectors:
    vectors_by_batch_command.setdefault(function_vector["batch_command"], []).append(function_vector)
  for batch_command, vectors_of_this_command in vectors_by_batch_command.items():
    operations_of_this_command = [vector["operation"] for vector in vectors_of_this_command]
    if batch_command == NAME_OF_THE_BATCH_COMMAND_OF_THE_R5_CORE_OPERATIONS:
      outcomes = phase5_cross_language_helpers.run_the_core_operations_in_python(operations_of_this_command)
    else:
      outcomes = parity_tools.run_batch_on_the_python_library(batch_command, {"operations": operations_of_this_command})
    for function_vector, outcome in zip(vectors_of_this_command, outcomes):
      verdict = {"ok": outcome["ok"]}
      if outcome["ok"]:
        verdict["value"] = outcome["value"]
      differing_members = list_the_members_of_expected_that_the_verdict_does_not_equal(function_vector["expected"], verdict)
      case_reports.append({"kind": "function", "file": document["recipe_directory"], "sequence": batch_command, "case": function_vector["name"], "matches_the_expectation": not differing_members,
                           "members_that_differ": differing_members, "expected": function_vector["expected"], "verdict": verdict})


def main() -> int:
  parser = argparse.ArgumentParser(description="Run test vector files with the Python library.")
  parser.add_argument("vector_files", nargs="+")
  parser.add_argument("--report-file", default=None, help="write every case with its expected and found verdict to this JSON file (the gate compares the reports of the two libraries)")
  arguments = parser.parse_args()
  case_reports: List[Dict[str, Any]] = []
  try:
    for vector_file_path_text in arguments.vector_files:
      path_of_the_file = Path(vector_file_path_text)
      document = read_a_vector_file_as_strict_json(path_of_the_file)
      number_of_cases_before_this_file = len(case_reports)
      run_the_function_vectors_of_one_file(document, case_reports)
      run_the_presentation_vectors_of_one_file(document, case_reports)
      print(f"{path_of_the_file.name}: {len(case_reports) - number_of_cases_before_this_file} cases", flush=True)
  except VectorFileCannotBeRun as problem:
    print(f"CANNOT RUN: {problem}", file=sys.stderr, flush=True)
    return 2
  number_of_mismatches = 0
  for report in case_reports:
    if report["matches_the_expectation"]:
      print(f"  PASS  {report['file']} / {report['sequence']} / {report['case']}")
    else:
      number_of_mismatches += 1
      print(f"  FAIL  {report['file']} / {report['sequence']} / {report['case']}: members that differ {report['members_that_differ']}; expected {json.dumps(report['expected'])[:300]}; "
            f"found {json.dumps(report['verdict'])[:300]}")
  if arguments.report_file is not None:
    Path(arguments.report_file).write_text(json.dumps({"runner": "python", "cases": case_reports}, indent=1, sort_keys=True) + "\n", encoding="utf-8")
  print(f"VECTORS (Python library): {len(case_reports)} cases, {number_of_mismatches} mismatches", flush=True)
  return 0 if number_of_mismatches == 0 else 1


if __name__ == "__main__":
  sys.exit(main())
