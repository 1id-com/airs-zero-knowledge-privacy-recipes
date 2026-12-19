"""Runs INSIDE an empty working directory, with only the INSTALLED wheel of airs-zero-knowledge-privacy-recipes (and its pinned dependencies) importable. Used by
tools/build_the_two_packages_from_a_clean_export_and_install_each_alone.py (`make packages`) and by gate C8.3. It is started as `<venv>/bin/python -I -B <this file>` with the empty
directory as its working directory, so that neither the repository nor the directory of this file is on sys.path.

What it does, in this order, and reports as ONE JSON document on the last line of its output (everything before that line is progress text):
  1. says what it sees: the working directory (empty at the start and at the end: nothing may be written), the entries of sys.path, whether any of them looks like the repository
     (a directory that holds `recipes/`, `spec/`, `vectors/`, `python/` or a Makefile), and where the package was imported from (it must be a site-packages directory);
  2. imports EVERY module of the package and loads EVERY recipe module of the installed `_recipes/` directory while guards are active that make a write to a file, a new directory, a
     started process or a network connection raise and be recorded (a module with a side effect at import is a finding, not a convenience);
  3. reads the public surface: the exported names, and the parameters and the result fields of `verify_scoped_nickname_presentation` (contract RC-07);
  4. runs the presentation vectors of R1, R2 and R8 that are bundled in the package (`_vectors/`) through the package's own public functions and compares each verdict, member by member,
     with the `expected` object of the case (the vector file is the oracle: it was made once by the maker of the repository and frozen).
It contains no cryptography of its own and reads nothing but the installed package. It exits 0 only when it could do all of this; whether the findings are acceptable is decided by the gate
(which reads the JSON), so a finding does not change the exit status except where it makes the rest impossible.
"""
from __future__ import annotations

import builtins
import importlib
import inspect
import json
import os
import pkgutil
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Tuple

NAME_OF_THE_PACKAGE = "airs_zero_knowledge_privacy_recipes"
# (vector file name, recipe directory, module file stem, public verify function): the names that vectors/README.md promises
VECTOR_FILES_THAT_ARE_RUN = (
  ("r1-scoped-nickname-presentation.json", "r1-scoped-nickname-presentation", "scoped_nickname_presentation", "verify_scoped_nickname_presentation"),
  ("r2-list-membership-property-proof.json", "r2-list-membership-property-proof", "list_membership_property_proof", "verify_list_membership_property_presentation"),
  ("r8-invisible-reputation-presentation.json", "r8-invisible-reputation-presentation", "invisible_reputation_presentation", "verify_invisible_reputation_presentation"),
)
NAMES_OF_THE_OPTIONAL_EXTRAS_THAT_A_MODULE_MAY_NEED = ("anoncreds", "oneid")


def print_progress(text: str) -> None:
  print(text, flush=True)


def install_the_guards_against_side_effects(seen: List[str]) -> Callable[[], None]:
  """Makes a write, a new directory, a started process and a network connection raise (and be recorded in `seen`) until the returned function is called."""
  originals: List[Tuple[Any, str, Any]] = []

  def patch(owner: Any, attribute_name: str, replacement: Any) -> None:
    if hasattr(owner, attribute_name):
      originals.append((owner, attribute_name, getattr(owner, attribute_name)))
      setattr(owner, attribute_name, replacement)

  def make_a_refusing_function(kind: str) -> Callable[..., Any]:
    def refusing_function(*arguments: Any, **keyword_arguments: Any) -> Any:
      seen.append(kind)
      raise RuntimeError("side effect while importing: " + kind)
    return refusing_function

  real_open = builtins.open

  def guarded_open(file: Any, mode: str = "r", *arguments: Any, **keyword_arguments: Any) -> Any:
    if any(character in str(mode) for character in "wax+"):
      seen.append("open for writing: " + repr(file))
      raise RuntimeError("side effect while importing: open for writing")
    return real_open(file, mode, *arguments, **keyword_arguments)

  real_os_open = os.open

  def guarded_os_open(path: Any, flags: int, *arguments: Any, **keyword_arguments: Any) -> Any:
    if flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_APPEND | os.O_TRUNC):
      seen.append("os.open for writing: " + repr(path))
      raise RuntimeError("side effect while importing: os.open for writing")
    return real_os_open(path, flags, *arguments, **keyword_arguments)

  patch(builtins, "open", guarded_open)
  patch(os, "open", guarded_os_open)
  for name in ("mkdir", "makedirs", "remove", "unlink", "rmdir", "removedirs", "rename", "replace", "symlink", "link", "system", "fork", "execv", "execve", "execvp", "execvpe", "spawnv", "spawnve",
               "spawnvp", "spawnvpe", "popen"):
    patch(os, name, make_a_refusing_function("os." + name))
  patch(subprocess.Popen, "__init__", make_a_refusing_function("subprocess.Popen"))
  patch(socket.socket, "connect", make_a_refusing_function("socket.connect"))
  patch(socket.socket, "connect_ex", make_a_refusing_function("socket.connect_ex"))
  patch(socket, "getaddrinfo", make_a_refusing_function("socket.getaddrinfo"))

  def restore_everything() -> None:
    for owner, attribute_name, original in reversed(originals):
      setattr(owner, attribute_name, original)
  return restore_everything


def list_the_entries_of_sys_path_that_look_like_the_repository() -> List[str]:
  suspicious: List[str] = []
  for entry in sys.path:
    candidate = Path(entry if entry else os.getcwd())
    if not candidate.is_dir():
      continue
    if any((candidate / name).exists() for name in ("recipes", "spec", "vectors", "Makefile", "python", "gates", "tools")):
      suspicious.append(str(candidate))
  return suspicious


def import_every_module_of_the_package_and_load_every_recipe_module(package: Any, report: Dict[str, Any]) -> None:
  seen: List[str] = []
  failures: List[Dict[str, str]] = []
  needing_an_extra: List[Dict[str, str]] = []
  imported: List[str] = []
  restore = install_the_guards_against_side_effects(seen)
  try:
    module_names = [NAME_OF_THE_PACKAGE]
    for module_information in pkgutil.walk_packages(package.__path__, NAME_OF_THE_PACKAGE + ".", onerror=lambda name: failures.append({"module": name, "error": "walk_packages could not import it"})):
      module_names.append(module_information.name)
    for module_name in module_names:
      try:
        importlib.import_module(module_name)
        imported.append(module_name)
      except ModuleNotFoundError as problem:
        if problem.name is not None and problem.name.split(".")[0] in NAMES_OF_THE_OPTIONAL_EXTRAS_THAT_A_MODULE_MAY_NEED:
          needing_an_extra.append({"module": module_name, "missing": problem.name})
        else:
          failures.append({"module": module_name, "error": f"{type(problem).__name__}: {problem}"})
      except BaseException as problem:  # noqa: BLE001 -- every failure is a finding, reported by name
        failures.append({"module": module_name, "error": f"{type(problem).__name__}: {problem}"})
    recipes_directory = Path(package.__file__).parent / "_recipes"
    loader = importlib.import_module(NAME_OF_THE_PACKAGE + ".recipe_modules_locator")
    loaded_recipe_modules: List[str] = []
    for recipe_directory in sorted(path for path in recipes_directory.iterdir() if path.is_dir()):
      for module_file in sorted((recipe_directory / "python").glob("*.py")):
        label = recipe_directory.name + "/" + module_file.stem
        try:
          loader.load_recipe_module(recipe_directory.name, module_file.stem)
          loaded_recipe_modules.append(label)
        except ModuleNotFoundError as problem:
          if problem.name is not None and problem.name.split(".")[0] in NAMES_OF_THE_OPTIONAL_EXTRAS_THAT_A_MODULE_MAY_NEED:
            needing_an_extra.append({"module": label, "missing": problem.name})
          else:
            failures.append({"module": label, "error": f"{type(problem).__name__}: {problem}"})
        except BaseException as problem:  # noqa: BLE001
          failures.append({"module": label, "error": f"{type(problem).__name__}: {problem}"})
  finally:
    restore()
  report["modules_imported"] = imported
  report["recipe_modules_loaded"] = loaded_recipe_modules
  report["modules_that_failed_to_import"] = failures
  report["modules_that_need_an_optional_extra_that_is_not_installed"] = needing_an_extra
  report["side_effects_seen_while_importing"] = seen


def read_the_public_surface(package: Any, report: Dict[str, Any]) -> None:
  # The public names of this package are the keys of the two tables that its __init__ module declares (dir() also lists the typing names and the submodules that the imports above put there).
  # Every declared name is then asked for the way a user asks (`package.name`), which runs the lazy loader of the INSTALLED package: a wrong path inside the wheel shows up here.
  names = sorted(set(getattr(package, "_PUBLIC_FUNCTIONS_BY_NAME")) | set(getattr(package, "_PUBLIC_NAMES_FROM_SHARED_MODULES")))
  report["public_names"] = names
  names_that_did_not_resolve = []
  names_that_are_not_callable = []
  for name in names:
    try:
      value = getattr(package, name)
    except Exception as problem:
      names_that_did_not_resolve.append({"name": name, "error": f"{type(problem).__name__}: {problem}"})
      continue
    if not callable(value):
      names_that_are_not_callable.append(name)
  report["public_names_that_did_not_resolve"] = names_that_did_not_resolve
  report["public_names_that_are_not_callable"] = names_that_are_not_callable
  function = getattr(package, "verify_scoped_nickname_presentation")
  signature = inspect.signature(function)
  report["verify_scoped_nickname_presentation"] = {
    "parameter_names": list(signature.parameters),
    "all_keyword_only": all(parameter.kind == inspect.Parameter.KEYWORD_ONLY for parameter in signature.parameters.values()),
    "names_without_a_default": [name for name, parameter in signature.parameters.items() if parameter.default is inspect.Parameter.empty],
  }


def make_the_json_form_of_a_verdict(verdict_object: Any) -> Dict[str, Any]:
  return json.loads(json.dumps(verdict_object._asdict()))


def run_the_presentation_vectors_of_one_bundled_file(vector_directory: Path, file_name: str, recipe_directory: str, module_stem: str, verify_function_name: str) -> Dict[str, Any]:
  trust_signed_list_roots = importlib.import_module(NAME_OF_THE_PACKAGE + ".core.signed_root_records").trust_signed_list_roots
  trust_signed_marks_roots = importlib.import_module(NAME_OF_THE_PACKAGE + ".core.signed_marks_root_records").trust_signed_marks_roots
  challenge_registry_class = importlib.import_module(NAME_OF_THE_PACKAGE + ".core.single_use_challenge_registry").SingleUseChallengeRegistryHeldInProcessMemory
  recipe_module = importlib.import_module(NAME_OF_THE_PACKAGE + ".recipe_modules_locator").load_recipe_module(recipe_directory, module_stem)
  verify_function = getattr(recipe_module, verify_function_name)
  document = json.loads((vector_directory / file_name).read_text(encoding="utf-8"))
  presentation_vectors = document["presentation_vectors"]
  if presentation_vectors.get("verify_function") != verify_function_name:
    raise SystemExit(f"{file_name}: names the verify function {presentation_vectors.get('verify_function')!r}, expected {verify_function_name!r}")
  world = presentation_vectors["verifier_world"]
  cases_run = 0
  accepted = 0
  refused = 0
  mismatches: List[Dict[str, Any]] = []
  reasons_seen = set()
  names_of_the_cases: List[str] = []
  result_fields_seen = set()
  for sequence in presentation_vectors["sequences"]:
    registries = {"challenge_registry": challenge_registry_class()}
    for case in sequence["cases"]:
      options: Dict[str, Any] = dict(world.get("options", {}))
      options.update(case.get("options_override", {}))
      roots_override = case.get("roots_override", {})
      list_records = roots_override.get("signed_root_records", world.get("signed_root_records", []))
      list_keys = roots_override.get("trusted_publisher_public_keys_hexadecimal", world.get("trusted_publisher_public_keys_hexadecimal", []))
      options["trusted_signed_list_roots"] = list(list_records) if roots_override.get("records_passed_without_verification") is True else trust_signed_list_roots(list(list_records), list(list_keys))
      marks_override = case.get("marks_roots_override", {})
      marks_records = marks_override.get("signed_marks_root_records", world.get("signed_marks_root_records"))
      if marks_records is not None:
        marks_keys = marks_override.get("trusted_mark_publisher_public_keys_hexadecimal", world.get("trusted_mark_publisher_public_keys_hexadecimal", []))
        options["trusted_signed_marks_roots"] = list(marks_records) if marks_override.get("records_passed_without_verification") is True else trust_signed_marks_roots(list(marks_records), list(marks_keys))
      options["presentation"] = case["presentation"]
      options["expected_challenge"] = case["expected_challenge"]
      options.update(registries)
      try:
        verdict = make_the_json_form_of_a_verdict(verify_function(**options))
      except Exception as problem:  # noqa: BLE001 -- a library that raises on a presentation instead of refusing it is a finding, reported as a mismatch
        verdict = {"raised_an_exception_of_class": type(problem).__name__}
      differing_members = [name for name, value in case["expected"].items() if name not in verdict or verdict[name] != value]
      cases_run += 1
      names_of_the_cases.append(sequence["name"] + " / " + case["name"])
      result_fields_seen.add(tuple(sorted(verdict)))
      if verdict.get("is_valid") is True:
        accepted += 1
      else:
        refused += 1
        reasons_seen.add(str(verdict.get("reason_for_rejection")))
      if differing_members:
        mismatches.append({"sequence": sequence["name"], "case": case["name"], "members_that_differ": differing_members, "expected": case["expected"], "found": verdict})
  return {"cases_run": cases_run, "accepted": accepted, "refused": refused, "distinct_reasons_for_rejection": sorted(reasons_seen), "mismatches": mismatches,
          "result_member_names_seen": sorted(list(names) for names in result_fields_seen), "names_of_the_cases": names_of_the_cases}


def main() -> int:
  started_at = time.monotonic()
  report: Dict[str, Any] = {"language": "python", "interpreter": sys.version.split()[0], "isolated_mode": bool(sys.flags.isolated), "bytecode_writing_is_off": bool(sys.dont_write_bytecode)}
  working_directory = Path(os.getcwd())
  report["working_directory_was_empty_at_the_start"] = not any(working_directory.iterdir())
  report["sys_path"] = [entry for entry in sys.path]
  report["entries_of_sys_path_that_look_like_the_repository"] = list_the_entries_of_sys_path_that_look_like_the_repository()
  sys.dont_write_bytecode = True
  package = importlib.import_module(NAME_OF_THE_PACKAGE)
  package_directory = Path(package.__file__).resolve().parent
  report["package_file"] = str(Path(package.__file__).resolve())
  report["package_was_imported_from_a_site_packages_directory"] = "site-packages" in package_directory.parts
  report["package_version"] = getattr(package, "__version__", None)
  report["directories_found_inside_the_package"] = {name: (package_directory / name).is_dir() for name in ("_recipes", "_parameters", "specification_files", "_vectors")}
  print_progress("imports every module and loads every recipe module (guards against side effects are on) ...")
  import_every_module_of_the_package_and_load_every_recipe_module(package, report)
  read_the_public_surface(package, report)
  report["vector_files"] = {}
  vector_directory = package_directory / "_vectors"
  # `--only-the-imports` (used by the negative controls of gate C8.3, which need the verdict of the import guards on a damaged package in seconds, not the 45 s of the vectors): steps 1 to 3 only
  the_vectors_are_not_run = "--only-the-imports" in sys.argv[1:]
  report["the_vectors_were_not_run_because_only_the_imports_were_asked_for"] = the_vectors_are_not_run
  for file_name, recipe_directory, module_stem, verify_function_name in ([] if the_vectors_are_not_run else VECTOR_FILES_THAT_ARE_RUN):
    print_progress(f"runs the presentation vectors of {file_name} through {verify_function_name} ...")
    report["vector_files"][file_name] = run_the_presentation_vectors_of_one_bundled_file(vector_directory, file_name, recipe_directory, module_stem, verify_function_name)
    result = report["vector_files"][file_name]
    print_progress(f"  {result['cases_run']} cases: {result['accepted']} accepted, {result['refused']} refused, {len(result['mismatches'])} mismatches")
  report["working_directory_is_empty_at_the_end"] = not any(working_directory.iterdir())
  report["seconds"] = round(time.monotonic() - started_at, 1)
  print(json.dumps(report, sort_keys=True, default=str), flush=True)
  return 0


if __name__ == "__main__":
  sys.exit(main())
