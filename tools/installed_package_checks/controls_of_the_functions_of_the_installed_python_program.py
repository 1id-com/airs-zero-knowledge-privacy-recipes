"""Runs in a CHILD process of gate C8.3 (check 8, part 5): loads the program that runs inside the installed wheel
(`run_the_bundled_vectors_against_the_installed_python_package.py`, called "the program" below) as a MODULE and calls its OWN functions with planted inputs, with the library of the repository (`python/`)
importable, and prints ONE JSON document of what it saw. It judges nothing: the gate compares the document with typed expectations.

WHY IT EXISTS. The program makes the verdict of the gate's check 3 ("the wheel, installed alone, gives the verdict that every case of the vector files carries"). A real run of it goes only along the happy
path: the library gives the verdict that the file expects, no module has a side effect, no name is missing. A defect of the program that matters only when something is wrong (a mismatch that is not
reported, a guard that is not taken off again, a repository on the path that is not noticed, a name that does not resolve) is therefore invisible to a real run; the mutation meta-test of the gate
showed it (DECISIONS F62). Here the program's own functions are called with inputs that are wrong on purpose.

It changes global state of its own process (it patches `builtins.open` and others while a guard is on), which is why it runs in a child process of its own and never inside the gate.
Usage: `python -B controls_of_the_functions_of_the_installed_python_program.py <the program file> <the vector file of R1> <a temporary directory that is empty>`
"""
from __future__ import annotations

import builtins
import importlib.util
import json
import os
import socket
import subprocess
import sys
import types
from pathlib import Path
from typing import Any, Dict, List, Tuple

THE_PROGRAM_FILE = Path(sys.argv[1])
THE_REAL_VECTOR_FILE_OF_R1 = Path(sys.argv[2])
THE_TEMPORARY_DIRECTORY = Path(sys.argv[3])
PYTHON_DIRECTORY_OF_THE_REPOSITORY = Path(__file__).resolve().parents[2] / "python"
sys.path.insert(0, str(PYTHON_DIRECTORY_OF_THE_REPOSITORY))

the_specification = importlib.util.spec_from_file_location("the_program_under_control", THE_PROGRAM_FILE)
if the_specification is None or the_specification.loader is None:
  raise SystemExit(f"the program file {THE_PROGRAM_FILE} cannot be loaded as a module")
program = importlib.util.module_from_spec(the_specification)
the_specification.loader.exec_module(program)

OBSERVATIONS: Dict[str, Any] = {}


def observe_the_guards() -> None:
  # the names that the program says that it guards (its docstring: a write, a new directory, a started process, a network connection); typed here and not read from the program
  guarded_places: List[Tuple[str, Any, str]] = [("builtins.open", builtins, "open"), ("os.open", os, "open")]
  for name in ("mkdir", "makedirs", "remove", "unlink", "rmdir", "removedirs", "rename", "replace", "symlink", "link", "system", "fork", "execv", "execve", "execvp", "execvpe", "spawnv", "spawnve",
               "spawnvp", "spawnvpe", "popen"):
    guarded_places.append(("os." + name, os, name))
  guarded_places += [("subprocess.Popen.__init__", subprocess.Popen, "__init__"), ("socket.socket.connect", socket.socket, "connect"), ("socket.socket.connect_ex", socket.socket, "connect_ex"),
                     ("socket.getaddrinfo", socket, "getaddrinfo")]
  guarded_places = [(label, owner, attribute) for label, owner, attribute in guarded_places if hasattr(owner, attribute)]
  originals = {label: getattr(owner, attribute) for label, owner, attribute in guarded_places}
  seen: List[str] = []
  restore = program.install_the_guards_against_side_effects(seen)
  labels_replaced_while_guarded = sorted(label for label, owner, attribute in guarded_places if getattr(owner, attribute) is not originals[label])
  what_a_read_did = None
  what_a_write_did = None
  what_an_os_open_for_reading_did = None
  what_an_os_open_for_writing_did = None
  try:
    with builtins.open(__file__, "r", encoding="utf-8") as read_handle:
      what_a_read_did = len(read_handle.read(10))
  except BaseException as problem:  # noqa: BLE001 -- observation only
    what_a_read_did = f"raised {type(problem).__name__}"
  try:
    builtins.open(str(THE_TEMPORARY_DIRECTORY / "a_file_that_a_guarded_open_must_not_create"), "w")
    what_a_write_did = "wrote"
  except RuntimeError as problem:
    what_a_write_did = f"refused: {problem}"
  try:
    descriptor = os.open(__file__, os.O_RDONLY)
    os.close(descriptor)
    what_an_os_open_for_reading_did = "opened"
  except BaseException as problem:  # noqa: BLE001 -- observation only
    what_an_os_open_for_reading_did = f"raised {type(problem).__name__}"
  try:
    os.open(str(THE_TEMPORARY_DIRECTORY / "a_file_that_a_guarded_os_open_must_not_create"), os.O_WRONLY | os.O_CREAT)
    what_an_os_open_for_writing_did = "opened"
  except RuntimeError as problem:
    what_an_os_open_for_writing_did = f"refused: {problem}"
  seen_while_guarded = list(seen)
  restore()
  labels_still_replaced_after_the_restore = sorted(label for label, owner, attribute in guarded_places if getattr(owner, attribute) is not originals[label])
  OBSERVATIONS["guards"] = {
    "labels_that_were_guarded": sorted(label for label, _owner, _attribute in guarded_places), "labels_replaced_while_guarded": labels_replaced_while_guarded,
    "labels_still_replaced_after_the_restore": labels_still_replaced_after_the_restore, "what_a_read_did": what_a_read_did, "what_a_write_did": what_a_write_did,
    "what_an_os_open_for_reading_did": what_an_os_open_for_reading_did, "what_an_os_open_for_writing_did": what_an_os_open_for_writing_did, "seen_while_guarded": seen_while_guarded,
    "a_file_that_a_guarded_write_must_not_create_exists": (THE_TEMPORARY_DIRECTORY / "a_file_that_a_guarded_open_must_not_create").exists(),
    "a_file_that_a_guarded_os_open_must_not_create_exists": (THE_TEMPORARY_DIRECTORY / "a_file_that_a_guarded_os_open_must_not_create").exists()}


def observe_the_entries_of_sys_path_that_look_like_the_repository() -> None:
  root = THE_TEMPORARY_DIRECTORY / "path_entries"
  names_that_make_a_directory_look_like_the_repository = ("recipes", "spec", "vectors", "Makefile", "python", "gates", "tools")
  entries: List[str] = []
  for name in names_that_make_a_directory_look_like_the_repository:
    directory = root / f"holds_{name}"
    directory.mkdir(parents=True)
    if name == "Makefile":
      (directory / name).write_text("all:\n", encoding="utf-8")
    else:
      (directory / name).mkdir()
    entries.append(str(directory))
  (root / "holds_nothing_of_the_kind").mkdir()
  (root / "holds_another_name" / "another_name").mkdir(parents=True)
  (root / "a_file_and_not_a_directory").write_text("x", encoding="utf-8")
  entries += [str(root / "holds_nothing_of_the_kind"), str(root / "holds_another_name"), str(root / "a_file_and_not_a_directory"), str(root / "does_not_exist")]
  working_directory_that_looks_like_the_repository = root / "the_working_directory"
  (working_directory_that_looks_like_the_repository / "tools").mkdir(parents=True)
  entries.append("")
  saved_path = list(sys.path)
  saved_working_directory = os.getcwd()
  try:
    sys.path = entries
    os.chdir(working_directory_that_looks_like_the_repository)
    found = program.list_the_entries_of_sys_path_that_look_like_the_repository()
    sys.path = [str(root / "holds_nothing_of_the_kind"), str(root / "holds_another_name")]
    found_when_nothing_looks_like_it = program.list_the_entries_of_sys_path_that_look_like_the_repository()
  finally:
    os.chdir(saved_working_directory)
    sys.path = saved_path
  OBSERVATIONS["sys_path"] = {"found": sorted(found), "expected_to_be_found": sorted(entries[:7] + [str(Path(working_directory_that_looks_like_the_repository).resolve())]),
                              "found_when_nothing_looks_like_it": found_when_nothing_looks_like_it}


def observe_the_public_surface() -> None:
  class AFakePackage:
    _PUBLIC_FUNCTIONS_BY_NAME = {"a_function_that_is_called": None, "a_name_that_raises_when_it_is_asked_for": None, "verify_scoped_nickname_presentation": None}
    _PUBLIC_NAMES_FROM_SHARED_MODULES = {"a_value_that_is_not_callable": None, "a_function_that_is_called": None}
    a_value_that_is_not_callable = 42

    @staticmethod
    def a_function_that_is_called() -> None:
      return None

    @staticmethod
    def verify_scoped_nickname_presentation(*, an_option_without_a_default: Any, an_option_with_a_default: Any = 1, another_option_without_a_default: Any) -> None:
      return None

    def __getattr__(self, name: str) -> Any:
      if name == "a_name_that_raises_when_it_is_asked_for":
        raise ImportError("planted: this name cannot be loaded")
      raise AttributeError(name)

  report: Dict[str, Any] = {}
  program.read_the_public_surface(AFakePackage(), report)
  OBSERVATIONS["public_surface"] = report
  the_fake_package_with_a_positional_option = types.SimpleNamespace(_PUBLIC_FUNCTIONS_BY_NAME={"verify_scoped_nickname_presentation": None}, _PUBLIC_NAMES_FROM_SHARED_MODULES={},
                                                                    verify_scoped_nickname_presentation=lambda an_option_that_is_not_keyword_only, *, another_option=1: None)
  second_report: Dict[str, Any] = {}
  program.read_the_public_surface(the_fake_package_with_a_positional_option, second_report)
  OBSERVATIONS["public_surface_with_a_positional_option"] = second_report


def plant_a_small_vector_file_of_r1(directory: Path, edit_the_document: Any) -> str:
  """A vector file of R1 with four cases of its first sequence (two refused at once, the control that is accepted, and the control again, which is a replay); `edit_the_document` may change it."""
  document = json.loads(THE_REAL_VECTOR_FILE_OF_R1.read_text(encoding="utf-8"))
  vectors = document["presentation_vectors"]
  first_sequence = vectors["sequences"][0]
  cases = first_sequence["cases"]
  vectors["sequences"] = [{"name": first_sequence["name"], "cases": [cases[0], cases[1], cases[-2], cases[-1]]}]
  edit_the_document(document)
  directory.mkdir(parents=True)
  file_name = "r1-scoped-nickname-presentation.json"
  (directory / file_name).write_text(json.dumps(document), encoding="utf-8")
  return file_name


def run_the_program_on_a_planted_vector_file(label: str, edit_the_document: Any) -> None:
  directory = THE_TEMPORARY_DIRECTORY / f"vectors_{label}"
  file_name = plant_a_small_vector_file_of_r1(directory, edit_the_document)
  try:
    OBSERVATIONS[f"vectors_{label}"] = program.run_the_presentation_vectors_of_one_bundled_file(
      directory, file_name, "r1-scoped-nickname-presentation", "scoped_nickname_presentation", "verify_scoped_nickname_presentation")
  except SystemExit as problem:
    OBSERVATIONS[f"vectors_{label}"] = {"ended_with_system_exit": str(problem)}


def observe_the_vector_runs() -> None:
  run_the_program_on_a_planted_vector_file("as_made", lambda document: None)

  def change_a_reason(document: Dict[str, Any]) -> None:
    document["presentation_vectors"]["sequences"][0]["cases"][0]["expected"]["reason_for_rejection"] = "a_reason_that_the_library_does_not_give"
  run_the_program_on_a_planted_vector_file("a_reason_that_the_library_does_not_give", change_a_reason)

  def expect_a_refusal_of_the_accepted_case(document: Dict[str, Any]) -> None:
    document["presentation_vectors"]["sequences"][0]["cases"][2]["expected"]["is_valid"] = False
  run_the_program_on_a_planted_vector_file("an_accepted_case_that_is_expected_to_be_refused", expect_a_refusal_of_the_accepted_case)

  def name_another_verify_function(document: Dict[str, Any]) -> None:
    document["presentation_vectors"]["verify_function"] = "verify_another_function"
  run_the_program_on_a_planted_vector_file("another_verify_function", name_another_verify_function)

  def make_the_library_raise(document: Dict[str, Any]) -> None:
    document["presentation_vectors"]["sequences"][0]["cases"][0]["options_override"] = {"maximum_root_age_in_seconds": "not a number"}
  run_the_program_on_a_planted_vector_file("a_case_for_which_the_library_raises", make_the_library_raise)


observe_the_guards()
observe_the_entries_of_sys_path_that_look_like_the_repository()
observe_the_public_surface()
observe_the_vector_runs()
print(json.dumps(OBSERVATIONS, sort_keys=True, default=str))
