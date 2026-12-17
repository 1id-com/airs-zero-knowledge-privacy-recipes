"""Helpers shared by the Phase 2 gates (C2.x): they call the REAL public functions of the Python and the JavaScript libraries (the second through tools/node_recipe_driver_for_the_
javascript_library_gates.mjs) and never re-implement any part of the component under test (methodology rule: never bypass the component in its tests).

Development tooling, not part of the released library.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "python"))
sys.path.insert(0, str(PROJECT_ROOT / "tools"))

from airs_zero_knowledge_privacy_recipes.core.protocol_conventions_and_encodings import (encode_field_element_as_wire_text,  # noqa: E402
                                                                                         generate_fresh_random_challenge_field_element)
from airs_zero_knowledge_privacy_recipes.core.signed_root_records import trust_signed_list_roots  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.single_use_challenge_registry import SingleUseChallengeRegistryHeldInProcessMemory  # noqa: E402
from airs_zero_knowledge_privacy_recipes.recipe_modules_locator import load_recipe_module  # noqa: E402

JAVASCRIPT_DRIVER_PATH = PROJECT_ROOT / "tools" / "node_recipe_driver_for_the_javascript_library_gates.mjs"

RECIPE_FILES_AND_FUNCTION_NAMES = {
  "scoped-nickname-presentation": ("r1-scoped-nickname-presentation", "scoped_nickname_presentation", "create_scoped_nickname_presentation", "verify_scoped_nickname_presentation"),
  "list-membership-property-proof": ("r2-list-membership-property-proof", "list_membership_property_proof", "create_list_membership_property_presentation",
                                     "verify_list_membership_property_presentation"),
  "one-participation-per-hardware-unit": ("r3-one-participation-per-hardware-unit", "one_participation_per_hardware_unit", "create_one_participation_presentation",
                                          "verify_one_participation_presentation"),
}


def make_fresh_challenge_wire_text() -> str:
  return encode_field_element_as_wire_text(generate_fresh_random_challenge_field_element())


def load_python_recipe_module(recipe_name: str):
  directory_name, module_stem, _, _ = RECIPE_FILES_AND_FUNCTION_NAMES[recipe_name]
  return load_recipe_module(directory_name, module_stem)


def run_javascript_driver(request: Dict[str, Any], timeout_seconds: int = 900) -> Dict[str, Any]:
  completed = subprocess.run(["node", str(JAVASCRIPT_DRIVER_PATH)], input=json.dumps(request), capture_output=True, text=True, timeout=timeout_seconds, cwd=PROJECT_ROOT)
  if completed.returncode != 0 or not completed.stdout.strip():
    raise AssertionError(f"the JavaScript driver failed (exit {completed.returncode}): stderr tail {completed.stderr[-600:]!r}")
  return json.loads(completed.stdout)


JAVASCRIPT_SNIPPET_DIRECTORY = PROJECT_ROOT / "build" / "scratch_javascript_snippets"
JAVASCRIPT_LIBRARY_SOURCE_URL = (PROJECT_ROOT / "javascript" / "src").as_uri()


def run_javascript_snippet(snippet_source_text: str, request: Dict[str, Any], timeout_seconds: int = 900) -> Dict[str, Any]:
  """Runs a small ES module with Node: ONE JSON request on standard input, ONE JSON reply on standard output (the same protocol as the driver). The text may contain the
  placeholder {{LIBRARY_SOURCE_URL}} (the file URL of javascript/src, so the snippet can import the REAL library modules). For checks that need a few lines of JavaScript
  around the library (a spy registry, a Proxy that records parameter names) which the general driver does not offer. Development tooling, not part of the released library."""
  JAVASCRIPT_SNIPPET_DIRECTORY.mkdir(parents=True, exist_ok=True)
  source_text = snippet_source_text.replace("{{LIBRARY_SOURCE_URL}}", JAVASCRIPT_LIBRARY_SOURCE_URL)
  file_descriptor, snippet_path = tempfile.mkstemp(suffix=".mjs", dir=JAVASCRIPT_SNIPPET_DIRECTORY)
  try:
    with os.fdopen(file_descriptor, "w", encoding="utf-8") as handle:
      handle.write(source_text)
    completed = subprocess.run(["node", snippet_path], input=json.dumps(request), capture_output=True, text=True, timeout=timeout_seconds, cwd=PROJECT_ROOT)
  finally:
    os.unlink(snippet_path)
  if completed.returncode != 0 or not completed.stdout.strip():
    raise AssertionError(f"the JavaScript snippet failed (exit {completed.returncode}): stderr tail {completed.stderr[-800:]!r}")
  return json.loads(completed.stdout)


def create_presentation_in_python(recipe_name: str, options: Dict[str, Any]) -> Tuple[Dict[str, Any], float]:
  """options use the names of the recipe's create function, with the secret as an int under `secret_scalar`. Returns (presentation, seconds)."""
  module = load_python_recipe_module(recipe_name)
  started = time.monotonic()
  presentation = getattr(module, RECIPE_FILES_AND_FUNCTION_NAMES[recipe_name][2])(**options)
  return presentation, time.monotonic() - started


def create_presentation_in_javascript(recipe_name: str, options: Dict[str, Any], use_single_thread_prover: bool = False) -> Tuple[Optional[Dict[str, Any]], Dict[str, Any], float]:
  """Same options as for Python (`secret_scalar` an int). Returns (presentation or None, the raw reply, seconds); a refusal is returned, not raised, so gates can test refusals."""
  javascript_options = dict(options)
  javascript_options["secret_scalar_decimal_text"] = str(javascript_options.pop("secret_scalar"))
  started = time.monotonic()
  reply = run_javascript_driver({"command": "create_presentation", "recipe": recipe_name, "options": javascript_options, "use_single_thread_prover": use_single_thread_prover})
  return (reply.get("presentation") if reply.get("ok") else None), reply, time.monotonic() - started


def normalise_python_result(result: Any) -> Dict[str, Any]:
  as_dictionary = result._asdict()
  return {"is_valid": as_dictionary["is_valid"], "reason_for_rejection": as_dictionary["reason_for_rejection"], "nickname": as_dictionary.get("nickname")}


def verify_cases_in_python(recipe_name: str, options: Dict[str, Any], cases: Sequence[Dict[str, Any]], trusted_signed_list_root_records: Sequence[Dict[str, Any]],
                           trusted_publisher_public_keys_hexadecimal: Sequence[str], pass_the_records_unverified_as_the_trusted_roots: bool = False,
                           use_one_registry_for_all_cases: bool = True, participation_registry: Any = None) -> List[Dict[str, Any]]:
  """`cases` are dicts with `name`, `presentation`, `expected_challenge`. `options` are the verify function's options other than those three and the roots."""
  module = load_python_recipe_module(recipe_name)
  verify_function = getattr(module, RECIPE_FILES_AND_FUNCTION_NAMES[recipe_name][3])
  roots = list(trusted_signed_list_root_records) if pass_the_records_unverified_as_the_trusted_roots else trust_signed_list_roots(
    list(trusted_signed_list_root_records), list(trusted_publisher_public_keys_hexadecimal))
  shared_registry = SingleUseChallengeRegistryHeldInProcessMemory()
  outcomes = []
  for one_case in cases:
    call_options = dict(options)
    call_options.update(one_case.get("options_override", {}))  # a case may differ from the others in an option (for example the campaign it is shown for)
    call_options["presentation"] = one_case["presentation"]
    call_options["expected_challenge"] = one_case["expected_challenge"]
    call_options["trusted_signed_list_roots"] = roots
    call_options["challenge_registry"] = shared_registry if use_one_registry_for_all_cases else SingleUseChallengeRegistryHeldInProcessMemory()
    if participation_registry is not None:
      call_options["participation_registry"] = participation_registry
    started = time.monotonic()
    result = normalise_python_result(verify_function(**call_options))
    outcomes.append({"name": one_case["name"], "result": result, "seconds": time.monotonic() - started})
  return outcomes


def verify_cases_in_javascript(recipe_name: str, options: Dict[str, Any], cases: Sequence[Dict[str, Any]], trusted_signed_list_root_records: Sequence[Dict[str, Any]],
                               trusted_publisher_public_keys_hexadecimal: Sequence[str], pass_the_records_unverified_as_the_trusted_roots: bool = False,
                               use_one_registry_for_all_cases: bool = True, run_all_cases_at_the_same_time: bool = False,
                               use_a_participation_registry: bool = False) -> List[Dict[str, Any]]:
  javascript_options = dict(options)
  if use_a_participation_registry:
    javascript_options["use_a_participation_registry"] = True
  reply = run_javascript_driver({
    "command": "verify_presentations", "recipe": recipe_name, "trusted_signed_list_root_records": list(trusted_signed_list_root_records),
    "trusted_publisher_public_keys_hexadecimal": list(trusted_publisher_public_keys_hexadecimal),
    "pass_the_records_unverified_as_the_trusted_roots": pass_the_records_unverified_as_the_trusted_roots, "options": javascript_options,
    "cases": [{"name": one_case["name"], "presentation": one_case["presentation"], "expected_challenge": one_case["expected_challenge"],
               "options_override": one_case.get("options_override", {})} for one_case in cases],
    "run_all_cases_at_the_same_time": run_all_cases_at_the_same_time, "use_one_registry_for_all_cases": use_one_registry_for_all_cases})
  if not reply.get("ok"):
    raise AssertionError(f"the JavaScript driver refused a verification request: {reply}")
  return [{"name": item["name"], "result": {"is_valid": item["result"]["is_valid"], "reason_for_rejection": item["result"]["reason_for_rejection"],
                                              "nickname": item["result"].get("nickname")}, "seconds": item["seconds"],
           "member_names_of_the_raw_result": sorted(item["result"].keys())} for item in reply["results"]]
