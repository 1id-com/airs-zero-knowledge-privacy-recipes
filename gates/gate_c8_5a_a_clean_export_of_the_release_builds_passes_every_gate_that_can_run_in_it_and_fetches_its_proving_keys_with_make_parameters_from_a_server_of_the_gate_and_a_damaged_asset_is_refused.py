"""Phase 8 gate C8.5A: A CLEAN EXPORT OF THE RELEASE BUILDS, PASSES EVERY GATE THAT CAN RUN IN IT, FETCHES ITS PROVING KEYS WITH `make parameters` FROM A SERVER OF THE GATE AND THEN PASSES THE GATES THAT NEED THEM;
A DAMAGED ASSET IS REFUSED (DECISIONS F67). RUN PRECONDITIONS: the network (the packages of the build come from the package indexes unless their caches hold them), python3.12, python3 (the
Python 3.9 environment of the build), node, npm, make, env; every proving file named by a record of parameters/ present in THIS tree and equal to its record (the maintainer's tree); about 8 GB of free
space under the temporary directory.

THE QUESTION. The continuous integration of gate C8.5 runs, on a hosted machine, what a stranger types after cloning the release repository: `make build`, `make test`, then `make parameters` and `make test`
again. Nothing in this repository can see a hosted machine, and the proving keys that `make parameters` fetches are assets of a release that its maintainer has not yet uploaded. This gate runs the same
commands HERE, on an export of the release files (the files that `make release` selects, made by tools/release_to_github_directory.py with its own ledger, with README.md from github-README.md), and gives
`make parameters` a SERVER OF THE GATE on 127.0.0.1 that serves the files that `make proving-key-assets-for-upload` prepares. The two commands that the gate adds to a stranger's are the Makefile's own
variable FETCH_TOOL_EXTRA_OPTIONS (the address of the server and the permission to use http for 127.0.0.1) and nothing else.

THE CHECKS (each is run by the process of this gate; the commands run in the export under tools/guarded_long_run.py, with an environment that holds no AIRS_ZKPR_* variable, no PYTHONPATH and no virtualenv):
  1. THE COMPARISON FUNCTIONS AND THE SERVER REFUSE WHAT THEY MUST (a few seconds; the only check that the mutation meta-test runs against a planted defect). The real runner tools/run_all_gates.py is copied
     into a small tree whose tiny gates cover every treatment (runs and passes, tagged slow, needs a file that is there, needs files that are not there, both, no manifest entry) and is run on it with and
     without --include-slow; this gate's parser and its oracle (a second statement of the runner's rules, written here, not imported) agree with the real runner's output; a failing gate, a gate that exits 0
     without the line ALL .* PASS, and 11 damaged copies of the output are each refused by the comparison, each with its own words (a removed line also changes the tally, and must still be reported as a
     removed line); the proving-file reader finds absent, correct and wrong files in a small world; the server of this gate gives the bytes of a file faithfully and, on demand, with one byte changed, one
     byte missing at the end, one byte too many, or the answer 404, answers 400 to a path that is not a plain file name, and holds no request and no damaged answer once it was told to forget them; the four
     DECISIONS to which the checks 5, 6 and 7 hand what they saw (a server damaged an asset; the keys were fetched; the second run of the tests against the first; `make demo` ran) each accept a faithful
     observation and refuse each damaged one (12 for each of the 4 damages, 12, 4, and 12), with its own words; and the list of the gates that a run skipped only for want of proving files is right for five outputs of the real runner. The slow observations of the checks 3 to 8 (the commands, the
     reading of the files, the processes) are not repeated here: a weakened command or reading there is seen only by the real run.
  2. THE EXPORT. The release tool makes the export (exit 0, which means that its scan for secrets found nothing and that every parameter file present equals its record); the export holds the files of a
     clone (the Makefile, requirements-dev.txt, package.json and package-lock.json, tools/, gates/, spec/, vectors/, parameters/ with the 8 records, the workflow file, README.md) and none of what a clone does
     not hold (no .git, node_modules, virtualenv, build/, evidence/, release/, no file of the master tree such as DECISIONS.md, no symbolic link, no file over 50 MB, none of the proving files that the
     release leaves out); a dry run of `make parameters`, `make test` and `make test-full` shows the commands that the README promises (the extra options reach the fetch tool; --include-slow only in test-full).
  3. `make build` in the export exits 0 and prints BUILD OK; both virtualenvs and node_modules are there.
  4. `make test` in the export WITHOUT the proving keys: exit 0, no gate FAILED, and every gate is treated as the oracle says (a gate tagged slow is skipped and says so; a gate whose needs_files are not
     all there is skipped and NAMES the missing files; every other gate PASSES); the tally equals the lines. The gates that were skipped only for want of proving files are listed: they are the gates that
     step 7 must then see running.
  5. NEGATIVE CONTROLS OF THE FETCH ROUTE through the Makefile: the server of the gate damages the smallest absent proving file that is ALONE in its parameter directory in four ways (one byte changed, one byte
     missing at the end, one byte too many, no such asset); for each, `make parameters` (restricted to that directory with PARAMETER_DIRECTORIES_TO_FETCH) fails with the exit status that the tool gives for that
     case (2, 2, 2, 1; make prints it as `Error N`), names the refusal, installs nothing (the file is absent, no .part file is left) and the server saw exactly one request. (Why "alone in its directory": the
     first run of this gate, 2026-12-18, took the smallest absent file of all, the 18 MB wasm of the P-256 directory, whose zkey of 1.25 GB is also absent. For a 404 the fetch tool goes on with the next file of the
     directory (a release that is only partly uploaded is fetched as far as it goes; gate C8.6 shows that), so the server saw a second request and the gate downloaded the zkey. A refusal of a wrong size or hash
     ends the run at once, so only the 404 case saw it. The fetch tool was right and the expectation of this gate was wrong.)
  6. THE FETCH. The server serves the files faithfully; `make parameters` exits 0; the server saw exactly one request for each absent proving file and none for a file that was there; the gate reads every
     proving file of the export and finds it equal to its record in size and SHA-256 (not through the fetch tool); a second `make parameters` makes no request; `make parameters-check` says nothing is absent.
  7. `make test` in the export WITH the keys: exit 0, no gate FAILED, every gate treated as the oracle says; the gates that were skipped only for want of proving files now PASS (at least one), and no gate
     that passed before is skipped or failing now. Then `make demo`, the last command of the README's "Try it": exit 0, the printed story of the R8 worked example holds its stable lines (the title, the
     verdicts of the shops, the RESULT line, "3 real proofs") and the transcript that it writes is JSON of the format of the demonstration. (What each party received is checked by gate C4.5, which runs the
     same program; this check asks that the README's command runs it to its end, with the key that `make parameters` fetched.)
  8. NOTHING IS LEFT AND THE TREE UNDER TEST IS UNCHANGED: the server is stopped (a connection is refused), no process holds the export, the parameters/ of this tree has the same files with the same
     sizes as before, the ledger of `make release` is unchanged; the export and the assets are removed (the export stays, and its path is printed, when a check failed).

WHAT THIS DOES NOT SHOW. That the assets that the maintainer will upload to the release are the files that the records name (the job `gates-that-need-the-fetched-keys` of the workflow shows that, after the
upload); that a hosted machine, an operating system other than this one, a machine without the package caches, or another Chromium behave as this machine does; Python 3.9 (the workflow runs `make
test-python-3-9`, and the final validation of the master tree runs the gates under 3.9); the slow gates (they are skipped by `make test` by design; the master tree runs them). The proving keys are DEVELOPMENT
ONLY keys of this repository's own setups, never a key of any real service.

EVIDENCE: evidence/phase_c8_5a_clean_export_build_test_fetch_test.json (public facts only: counts, names of gates and of assets, sizes, seconds; no secret exists in this gate).
Approximate runtime: 3,391 s (56.5 minutes) in the first complete run, 2026-12-18, on a machine of 72 cores that was running other jobs (build 356 s, `make test` without the keys 1,452 s, `make test` with the keys and `make demo` 1,536 s, the other five checks 46 s together; DECISIONS F67); the logs of the commands stay in build/test_worlds/c8_5a_clean_export/.
"""
from __future__ import annotations

import hashlib
import http.server
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from pathlib import Path
from typing import Any, Callable, Dict, List, NamedTuple, Optional, Sequence, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "tools"))
import dev_toolchain as toolchain  # noqa: E402
from guarded_long_run import run_command_under_guardrails  # noqa: E402

NUMBER_OF_CHECKS = 8
RELATIVE_PATH_OF_THE_RELEASE_MANIFEST = "release/release_manifest.json"
RELATIVE_PATH_OF_THE_MASTER_README = "github-README.md"
RELATIVE_PATH_OF_THE_LEDGER_OF_MAKE_RELEASE = "release/ledger_of_files_copied_to_the_release_directory.json"
NAME_OF_THE_PARAMETER_RECORD_FILE = "parameter_files_record.json"
SUFFIXES_OF_THE_PROVING_FILES = (".zkey", ".wasm")
DIRECTORY_FOR_THE_LOGS_THAT_STAY = PROJECT_ROOT / "build" / "test_worlds" / "c8_5a_clean_export"
NUMBER_OF_BYTES_ABOVE_WHICH_THE_RELEASE_TOOL_REFUSES_A_FILE = 50 * 1024 * 1024
SECONDS_ALLOWED_FOR_THE_EXPORT = 900
SECONDS_ALLOWED_FOR_A_DRY_RUN_OF_MAKE = 180
SECONDS_ALLOWED_FOR_THE_BUILD = 1800
SECONDS_WITHOUT_CPU_PROGRESS_ALLOWED_DURING_THE_BUILD = 1200
SECONDS_ALLOWED_FOR_ONE_RUN_OF_THE_TESTS = 3 * 3600
# one gate can run 25 minutes with all its processor time in grandchildren that the guard cannot see until they end (it adds up the children that `make` has reaped), so the allowance is large
SECONDS_WITHOUT_CPU_PROGRESS_ALLOWED_DURING_THE_TESTS = 5400
SECONDS_ALLOWED_FOR_THE_FETCH = 1800
SECONDS_WITHOUT_CPU_PROGRESS_ALLOWED_DURING_THE_FETCH = 900
SECONDS_ALLOWED_FOR_THE_DEMONSTRATION_OF_MAKE_DEMO = 1800
SECONDS_WITHOUT_CPU_PROGRESS_ALLOWED_DURING_THE_DEMONSTRATION_OF_MAKE_DEMO = 900
# `make demo` is the last command of the README's "Try it" (make build, make test, make parameters, make demo): the R8 worked example, which makes three real proofs with the fetched R8 key (measured at 33 s)
RELATIVE_PATH_OF_THE_TRANSCRIPT_THAT_MAKE_DEMO_WRITES = "build/demonstration_r8_transcript.json"
FORMAT_NAME_OF_THE_TRANSCRIPT_OF_THE_DEMONSTRATION = "airs-zkpr-demonstration-transcript-v1"
# stable lines of the printed story (tools/demonstration_r8_a_robot_is_marked_at_shop_a_and_refused_at_shop_b.py); what each party received is checked by gate C4.5, which runs the same program, so this gate asks only that
# the command of the README ran the program to its end and that the story is the one the README tells
LINES_THAT_THE_OUTPUT_OF_MAKE_DEMO_MUST_HOLD = (
  'R8 "INVISIBLE REPUTATION" -- THE WORKED EXAMPLE OF APPENDIX A, RUN FOR REAL',
  "shop A's verdict: ACCEPTED.",
  "robot 2 -> shop B: presentation made and ACCEPTED",
  "robot 2 -> shop A: presentation made and ACCEPTED",
  "RESULT: robot 1 was let in at shop A, marked there (weight 3), and could not make a proof for shop B; robot 2, with no marks, was let in at both shops.",
  "3 real proofs.)")
SECONDS_BETWEEN_THE_HEARTBEATS_OF_THE_GUARD = 600.0
MAXIMUM_RESIDENT_MEMORY_MEGABYTES_OF_A_COMMAND_IN_THE_EXPORT = 14000
NAMES_OF_THE_ENVIRONMENT_VARIABLES_THAT_MUST_NOT_REACH_A_COMMAND_IN_THE_EXPORT = ("PYTHONPATH", "PYTHONHOME", "VIRTUAL_ENV", "MAKEFLAGS", "MAKELEVEL", "MFLAGS", "GIT_DIR", "GIT_WORK_TREE")
PREFIX_OF_THE_NAMES_OF_THE_ENVIRONMENT_VARIABLES_THAT_POINT_THE_LIBRARIES_AT_A_TREE = "AIRS_ZKPR_"
NAME_OF_THE_SENTINEL_OPTION_OF_THE_DRY_RUN = "--a-sentinel-option-that-the-fetch-tool-does-not-have"
NAMES_THAT_AN_EXPORT_MUST_NOT_HOLD_AT_ITS_TOP = (".git", "node_modules", "build", "evidence", "release", "DECISIONS.md", "JOURNAL.md", "STATUS.md", "PHASE_GATES.md", "ENVIRONMENT.md", "readme.md",
                                                  "github-README.md", "Request_Decisions_from_Chris.md")
NAMES_THAT_AN_EXPORT_MUST_HOLD = ("Makefile", "requirements-dev.txt", "package.json", "package-lock.json", "pyproject.toml", "setup.py", "MANIFEST.in", "LICENSE", "DEPENDENCIES.lock.json", "README.md",
                                  "tools/run_all_gates.py", "tools/fetch_the_proving_keys_of_the_circuits_from_the_release_assets.py", "gates/gate_manifest.json",
                                  ".github/workflows/continuous_integration.yml", "circuits/circuit_build_list.json", "spec", "vectors", "parameters", "python", "javascript", "recipes", "docs", "prototypes")
STATE_OF_A_PROVING_FILE_THAT_IS_NOT_THERE = "ABSENT"
STATE_OF_A_PROVING_FILE_THAT_EQUALS_ITS_RECORD = "CORRECT"
STATE_OF_A_PROVING_FILE_THAT_IS_THERE_AND_DIFFERS_FROM_ITS_RECORD = "WRONG"
NAME_OF_A_FAITHFUL_SERVER = "faithful"
NAME_OF_A_SERVER_THAT_CHANGES_ONE_BYTE = "one_byte_changed"
NAME_OF_A_SERVER_THAT_CUTS_ONE_BYTE_OFF_THE_END = "one_byte_missing_at_the_end"
NAME_OF_A_SERVER_THAT_ADDS_ONE_BYTE = "one_byte_too_many"
NAME_OF_A_SERVER_THAT_HAS_NO_SUCH_ASSET = "no_such_asset"
NUMBER_OF_BYTES_SENT_AT_A_TIME_BY_THE_SERVER = 1024 * 1024
# what the fetch tool does for each damage, and what it says (tools/fetch_the_proving_keys_of_the_circuits_from_the_release_assets.py; gate C8.6 checks the tool itself)
WHAT_THE_FETCH_ROUTE_MUST_DO_FOR_EACH_DAMAGE = {
  NAME_OF_A_SERVER_THAT_CHANGES_ONE_BYTE: (2, ("REFUSED", "SHA-256", "nothing was installed")),
  NAME_OF_A_SERVER_THAT_CUTS_ONE_BYTE_OFF_THE_END: (2, ("REFUSED", "bytes arrived", "the record says", "nothing was installed")),
  NAME_OF_A_SERVER_THAT_ADDS_ONE_BYTE: (2, ("REFUSED", "more than the recorded", "nothing was installed")),
  NAME_OF_A_SERVER_THAT_HAS_NO_SUCH_ASSET: (1, ("FAILED", "404"))}


def require(condition: bool, message: str) -> None:
  if not condition:
    raise AssertionError(message)


def sha256_hexadecimal_of_a_file(path: Path) -> str:
  digest = hashlib.sha256()
  with path.open("rb") as stream:
    for piece in iter(lambda: stream.read(NUMBER_OF_BYTES_SENT_AT_A_TIME_BY_THE_SERVER), b""):
      digest.update(piece)
  return digest.hexdigest()


# ================================================================================================================================================ what the runner must do (a second statement of its rules)

class ExpectedTreatmentOfOneGate(NamedTuple):
  verdict_the_runner_prints: str
  reason_of_a_skip: str
  files_that_a_skip_must_name: Tuple[str, ...]


REASON_OF_A_SKIP_BECAUSE_THE_GATE_IS_TAGGED_SLOW = "slow"
REASON_OF_A_SKIP_BECAUSE_FILES_ARE_MISSING = "missing_files"
REASON_OF_NO_SKIP = ""


def read_the_gate_manifest_of_a_tree(tree_root: Path) -> Dict[str, Dict[str, Any]]:
  manifest_path = tree_root / "gates" / "gate_manifest.json"
  require(manifest_path.is_file(), f"{manifest_path} does not exist")
  return json.loads(manifest_path.read_text(encoding="utf-8"))["gates"]


def list_the_gate_file_names_of_a_tree(tree_root: Path) -> List[str]:
  return sorted(path.name for path in (tree_root / "gates").glob("gate_*.py"))


def work_out_what_the_runner_must_do_with_each_gate_of_a_tree(tree_root: Path, the_runner_is_told_to_include_the_slow_gates: bool) -> Dict[str, ExpectedTreatmentOfOneGate]:
  """The rules of tools/run_all_gates.py as its docstring states them: a gate tagged slow is skipped unless --include-slow is given (this is looked at FIRST); otherwise a gate whose needs_files are not
  all there is skipped, with the missing paths named; every other gate runs, and here it must pass."""
  manifest = read_the_gate_manifest_of_a_tree(tree_root)
  treatment_by_gate_file_name: Dict[str, ExpectedTreatmentOfOneGate] = {}
  for gate_file_name in list_the_gate_file_names_of_a_tree(tree_root):
    manifest_entry = manifest.get(gate_file_name, {})
    if "slow" in manifest_entry.get("tags", []) and not the_runner_is_told_to_include_the_slow_gates:
      treatment_by_gate_file_name[gate_file_name] = ExpectedTreatmentOfOneGate("SKIP", REASON_OF_A_SKIP_BECAUSE_THE_GATE_IS_TAGGED_SLOW, ())
      continue
    files_that_are_missing = tuple(path_text for path_text in manifest_entry.get("needs_files", []) if not (tree_root / path_text).exists())
    if files_that_are_missing:
      treatment_by_gate_file_name[gate_file_name] = ExpectedTreatmentOfOneGate("SKIP", REASON_OF_A_SKIP_BECAUSE_FILES_ARE_MISSING, files_that_are_missing)
    else:
      treatment_by_gate_file_name[gate_file_name] = ExpectedTreatmentOfOneGate("PASS", REASON_OF_NO_SKIP, ())
  return treatment_by_gate_file_name


class ParsedOutputOfTheRegressionRunner(NamedTuple):
  verdict_by_gate_file_name: Dict[str, str]
  text_after_the_name_by_gate_file_name: Dict[str, str]
  gate_file_names_with_more_than_one_line: List[str]
  tally_of_passed_and_failed_and_skipped: Optional[Tuple[int, int, int]]


PATTERN_OF_THE_LINE_OF_ONE_GATE = re.compile(r"^(PASS|FAIL|SKIP)\s+(gate_\S+\.py)(.*)$")
PATTERN_OF_THE_TALLY_LINE = re.compile(r"^TALLY: (\d+) passed, (\d+) failed, (\d+) skipped")
PATTERN_OF_THE_FILES_THAT_A_SKIP_NAMES = re.compile(r"needs files that are not in this checkout: (.*?)(?:; the proving files are fetched by `make parameters`)?\)\s*$")


def parse_the_output_of_the_regression_runner(output_text: str) -> ParsedOutputOfTheRegressionRunner:
  verdict_by_gate_file_name: Dict[str, str] = {}
  text_after_the_name_by_gate_file_name: Dict[str, str] = {}
  names_with_more_than_one_line: List[str] = []
  tally: Optional[Tuple[int, int, int]] = None
  for line in output_text.splitlines():
    line_of_a_gate = PATTERN_OF_THE_LINE_OF_ONE_GATE.match(line)
    if line_of_a_gate:
      verdict, gate_file_name, text_after_the_name = line_of_a_gate.group(1), line_of_a_gate.group(2), line_of_a_gate.group(3)
      if gate_file_name in verdict_by_gate_file_name and gate_file_name not in names_with_more_than_one_line:
        names_with_more_than_one_line.append(gate_file_name)
      verdict_by_gate_file_name[gate_file_name] = verdict
      text_after_the_name_by_gate_file_name[gate_file_name] = text_after_the_name
      continue
    tally_line = PATTERN_OF_THE_TALLY_LINE.match(line)
    if tally_line:
      tally = (int(tally_line.group(1)), int(tally_line.group(2)), int(tally_line.group(3)))
  return ParsedOutputOfTheRegressionRunner(verdict_by_gate_file_name, text_after_the_name_by_gate_file_name, names_with_more_than_one_line, tally)


def read_the_files_that_a_skip_line_names(text_after_the_name: str) -> List[str]:
  match = PATTERN_OF_THE_FILES_THAT_A_SKIP_NAMES.search(text_after_the_name)
  if match is None:
    return []
  return [path_text for path_text in match.group(1).split(", ") if path_text]


def compare_a_run_of_the_runner_with_what_was_expected(parsed_output: ParsedOutputOfTheRegressionRunner, expected_treatment_by_gate_file_name: Dict[str, ExpectedTreatmentOfOneGate],
                                                       exit_status_of_the_command: Optional[int]) -> List[str]:
  """The problems, each naming a gate; an empty list means that the run is exactly what the oracle says."""
  problems: List[str] = []
  if exit_status_of_the_command != 0:
    problems.append(f"the command exited with status {exit_status_of_the_command}, not 0")
  if parsed_output.tally_of_passed_and_failed_and_skipped is None:
    problems.append("the output has no TALLY line")
  names_in_the_output = set(parsed_output.verdict_by_gate_file_name)
  for gate_file_name in sorted(set(expected_treatment_by_gate_file_name) - names_in_the_output):
    problems.append(f"{gate_file_name}: the output has no line for this gate")
  for gate_file_name in sorted(names_in_the_output - set(expected_treatment_by_gate_file_name)):
    problems.append(f"{gate_file_name}: the output has a line for a gate that is not in gates/")
  for gate_file_name in parsed_output.gate_file_names_with_more_than_one_line:
    problems.append(f"{gate_file_name}: the output has more than one line for this gate")
  for gate_file_name in sorted(set(expected_treatment_by_gate_file_name) & names_in_the_output):
    expected = expected_treatment_by_gate_file_name[gate_file_name]
    verdict_seen = parsed_output.verdict_by_gate_file_name[gate_file_name]
    text_after_the_name = parsed_output.text_after_the_name_by_gate_file_name[gate_file_name]
    if verdict_seen != expected.verdict_the_runner_prints:
      problems.append(f"{gate_file_name}: expected {expected.verdict_the_runner_prints}, the output says {verdict_seen}")
      continue
    if expected.reason_of_a_skip == REASON_OF_A_SKIP_BECAUSE_THE_GATE_IS_TAGGED_SLOW and "tagged slow" not in text_after_the_name:
      problems.append(f"{gate_file_name}: skipped, but the line does not say that the gate is tagged slow: {text_after_the_name.strip()!r}")
    if expected.reason_of_a_skip == REASON_OF_A_SKIP_BECAUSE_FILES_ARE_MISSING and sorted(read_the_files_that_a_skip_line_names(text_after_the_name)) != sorted(expected.files_that_a_skip_must_name):
      problems.append(f"{gate_file_name}: skipped for missing files, but the line names {read_the_files_that_a_skip_line_names(text_after_the_name)}, not {list(expected.files_that_a_skip_must_name)}")
  counts_of_the_lines = Counter(parsed_output.verdict_by_gate_file_name.values())
  line_counts = (counts_of_the_lines["PASS"], counts_of_the_lines["FAIL"], counts_of_the_lines["SKIP"])
  if parsed_output.tally_of_passed_and_failed_and_skipped is not None and parsed_output.tally_of_passed_and_failed_and_skipped != line_counts:
    problems.append(f"the TALLY line says {parsed_output.tally_of_passed_and_failed_and_skipped} (passed, failed, skipped) and the lines say {line_counts}")
  return problems


# ================================================================================================================================================ the proving files that the records name

class ProvingFileNamedByARecordInATree(NamedTuple):
  parameter_directory_name: str
  file_name: str
  recorded_size_in_bytes: int
  recorded_sha256_hexadecimal: str
  path_in_the_tree: Path


def list_the_proving_files_that_the_records_of_a_tree_name(tree_root: Path) -> List[ProvingFileNamedByARecordInATree]:
  entries: List[ProvingFileNamedByARecordInATree] = []
  parameters_root = tree_root / "parameters"
  for directory in sorted(path for path in parameters_root.iterdir() if path.is_dir()):
    record_path = directory / NAME_OF_THE_PARAMETER_RECORD_FILE
    if not record_path.is_file():
      continue
    record = json.loads(record_path.read_text(encoding="utf-8"))
    for file_name in sorted(record["installed_files_sha256"]):
      if file_name.endswith(SUFFIXES_OF_THE_PROVING_FILES):
        entries.append(ProvingFileNamedByARecordInATree(directory.name, file_name, int(record["installed_file_bytes"][file_name]), record["installed_files_sha256"][file_name], directory / file_name))
  return entries


def find_the_state_of_a_proving_file(entry: ProvingFileNamedByARecordInATree) -> str:
  if not entry.path_in_the_tree.is_file():
    return STATE_OF_A_PROVING_FILE_THAT_IS_NOT_THERE
  if entry.path_in_the_tree.stat().st_size != entry.recorded_size_in_bytes:
    return STATE_OF_A_PROVING_FILE_THAT_IS_THERE_AND_DIFFERS_FROM_ITS_RECORD
  if sha256_hexadecimal_of_a_file(entry.path_in_the_tree) != entry.recorded_sha256_hexadecimal:
    return STATE_OF_A_PROVING_FILE_THAT_IS_THERE_AND_DIFFERS_FROM_ITS_RECORD
  return STATE_OF_A_PROVING_FILE_THAT_EQUALS_ITS_RECORD


# ================================================================================================================================================ what was seen, and the problems in it
# The checks 4 to 7 make their observations (slow: a build, two runs of the gates, a fetch of 1.5 GB) and hand them to the functions below, which decide. The decisions are separate so that check 1
# can feed them faithful and damaged observations in a few seconds: a decision that never refuses anything is found by check 1, not by a person reading the code.

class WhatWasSeenWhenTheServerDamagedAnAsset(NamedTuple):
  exit_status_of_make_parameters: int
  exit_status_that_make_names_for_the_failed_recipe: Optional[int]
  text_of_make_parameters: str
  state_of_the_proving_file_afterwards: str
  half_written_files_left: List[str]
  names_of_the_assets_that_the_server_was_asked_for: List[str]
  number_of_damaged_answers_that_the_server_sent: int
  exit_status_of_make_parameters_check: int
  text_of_make_parameters_check: str


def find_the_problems_in_what_was_seen_when_the_server_damaged_an_asset(name_of_the_damage: str, seen: WhatWasSeenWhenTheServerDamagedAnAsset, name_of_the_damaged_asset: str,
                                                                        parameter_directory_name: str) -> List[str]:
  exit_status_that_the_tool_must_give, texts_that_the_refusal_must_hold = WHAT_THE_FETCH_ROUTE_MUST_DO_FOR_EACH_DAMAGE[name_of_the_damage]
  problems: List[str] = []
  if seen.exit_status_of_make_parameters == 0:
    problems.append("`make parameters` exited with 0 although the server damaged the asset")
  if seen.exit_status_that_make_names_for_the_failed_recipe != exit_status_that_the_tool_must_give:
    problems.append(f"make names the status {seen.exit_status_that_make_names_for_the_failed_recipe} for the failed recipe, the fetch tool must give {exit_status_that_the_tool_must_give}")
  for text_that_the_refusal_must_hold in texts_that_the_refusal_must_hold:
    if text_that_the_refusal_must_hold not in seen.text_of_make_parameters:
      problems.append(f"the output of `make parameters` does not hold {text_that_the_refusal_must_hold!r}")
  if seen.state_of_the_proving_file_afterwards != STATE_OF_A_PROVING_FILE_THAT_IS_NOT_THERE:
    problems.append(f"a file stands at the place of the proving file after the refusal (its state is {seen.state_of_the_proving_file_afterwards})")
  if seen.half_written_files_left:
    problems.append(f"half-written files are left: {seen.half_written_files_left}")
  if seen.names_of_the_assets_that_the_server_was_asked_for != [name_of_the_damaged_asset] or seen.number_of_damaged_answers_that_the_server_sent != 1:
    problems.append(f"the server was asked for {seen.names_of_the_assets_that_the_server_was_asked_for} and sent {seen.number_of_damaged_answers_that_the_server_sent} damaged answers; it must see one request and send one")
  if seen.exit_status_of_make_parameters_check == 0 or f"ABSENT  {parameter_directory_name}/{name_of_the_damaged_asset}" not in seen.text_of_make_parameters_check:
    problems.append("`make parameters-check` does not say that the file is absent")
  return problems


class WhatWasSeenWhenTheKeysWereFetched(NamedTuple):
  exit_status_of_the_first_fetch: int
  names_of_the_assets_that_the_first_fetch_asked_for: List[str]
  number_of_damaged_answers_during_the_first_fetch: int
  states_of_the_proving_files_afterwards: Dict[str, str]
  half_written_files_left: List[str]
  exit_status_of_the_second_fetch: int
  names_of_the_assets_that_the_second_fetch_asked_for: List[str]
  exit_status_of_the_check: int
  text_of_the_check: str


def find_the_problems_in_what_was_seen_when_the_keys_were_fetched(seen: WhatWasSeenWhenTheKeysWereFetched, names_of_the_assets_that_had_to_be_fetched: List[str]) -> List[str]:
  problems: List[str] = []
  if seen.exit_status_of_the_first_fetch != 0:
    problems.append(f"the first `make parameters` exited with {seen.exit_status_of_the_first_fetch}")
  if sorted(seen.names_of_the_assets_that_the_first_fetch_asked_for) != sorted(names_of_the_assets_that_had_to_be_fetched) or seen.number_of_damaged_answers_during_the_first_fetch != 0:
    problems.append(f"the server was asked for {sorted(seen.names_of_the_assets_that_the_first_fetch_asked_for)} and sent {seen.number_of_damaged_answers_during_the_first_fetch} damaged answers; "
                    f"the absent proving files are {sorted(names_of_the_assets_that_had_to_be_fetched)}: each must be asked for once, and no file that was there")
  not_recorded = {name: state for name, state in seen.states_of_the_proving_files_afterwards.items() if state != STATE_OF_A_PROVING_FILE_THAT_EQUALS_ITS_RECORD}
  if not_recorded:
    problems.append(f"after the fetch a proving file is not the recorded one: {not_recorded}")
  if seen.half_written_files_left:
    problems.append(f"half-written files are left: {seen.half_written_files_left}")
  if seen.exit_status_of_the_second_fetch != 0:
    problems.append(f"the second `make parameters` exited with {seen.exit_status_of_the_second_fetch}")
  if seen.names_of_the_assets_that_the_second_fetch_asked_for != []:
    problems.append(f"the second `make parameters` asked the server for {seen.names_of_the_assets_that_the_second_fetch_asked_for}, although every file was there")
  if seen.exit_status_of_the_check != 0 or "ABSENT" in seen.text_of_the_check:
    problems.append("`make parameters-check` after the fetch does not say that nothing is absent")
  return problems


def list_the_gates_that_a_run_skipped_only_for_want_of_proving_files(parsed_output: ParsedOutputOfTheRegressionRunner) -> List[str]:
  names: List[str] = []
  for gate_file_name, verdict in sorted(parsed_output.verdict_by_gate_file_name.items()):
    if verdict != "SKIP":
      continue
    files_named = read_the_files_that_a_skip_line_names(parsed_output.text_after_the_name_by_gate_file_name[gate_file_name])
    if files_named and all(path_text.startswith("parameters/") and path_text.endswith(SUFFIXES_OF_THE_PROVING_FILES) for path_text in files_named):
      names.append(gate_file_name)
  return names


def find_the_problems_in_what_changed_between_the_two_runs_of_the_tests(passed_without_the_keys: List[str], passed_with_the_keys: List[str], skipped_without_the_keys_only_for_want_of_proving_files: List[str]) -> List[str]:
  problems: List[str] = []
  before, now, only_for_want_of_proving_files = set(passed_without_the_keys), set(passed_with_the_keys), set(skipped_without_the_keys_only_for_want_of_proving_files)
  if len(only_for_want_of_proving_files) < 1:
    problems.append("no gate was skipped for want of proving files only, so the run with the keys shows nothing")
  if not only_for_want_of_proving_files <= now:
    problems.append(f"the gates that were skipped only for want of proving files do not all pass now: {sorted(only_for_want_of_proving_files - now)}")
  if not before <= now:
    problems.append(f"gates that passed without the keys do not pass with them: {sorted(before - now)}")
  if now - before != only_for_want_of_proving_files:
    problems.append(f"the gates that pass now and did not pass before are {sorted(now - before)}; they are not the gates that were skipped only for want of proving files ({sorted(only_for_want_of_proving_files)})")
  return problems


class WhatWasSeenWhenMakeDemoRan(NamedTuple):
  exit_status: int
  text_of_standard_output_and_error: str
  text_of_the_transcript_file_or_none_when_the_file_is_not_there: Optional[str]


def find_the_problems_in_what_was_seen_when_make_demo_ran(seen: WhatWasSeenWhenMakeDemoRan) -> List[str]:
  problems: List[str] = []
  if seen.exit_status != 0:
    problems.append(f"`make demo` exited with {seen.exit_status}, not 0")
  for line_that_must_appear in LINES_THAT_THE_OUTPUT_OF_MAKE_DEMO_MUST_HOLD:
    if line_that_must_appear not in seen.text_of_standard_output_and_error:
      problems.append(f"the output of `make demo` does not hold {line_that_must_appear!r}")
  if seen.text_of_the_transcript_file_or_none_when_the_file_is_not_there is None:
    problems.append(f"`make demo` wrote no transcript at {RELATIVE_PATH_OF_THE_TRANSCRIPT_THAT_MAKE_DEMO_WRITES}")
  else:
    try:
      transcript = json.loads(seen.text_of_the_transcript_file_or_none_when_the_file_is_not_there)
    except ValueError:
      problems.append(f"the transcript that `make demo` wrote at {RELATIVE_PATH_OF_THE_TRANSCRIPT_THAT_MAKE_DEMO_WRITES} is not JSON")
    else:
      if not isinstance(transcript, dict) or transcript.get("format") != FORMAT_NAME_OF_THE_TRANSCRIPT_OF_THE_DEMONSTRATION:
        problems.append(f"the transcript that `make demo` wrote is not a mapping whose format is {FORMAT_NAME_OF_THE_TRANSCRIPT_OF_THE_DEMONSTRATION!r}")
  return problems


# ================================================================================================================================================ the server of the gate

class BehaviourOfTheServerOfTheGate:
  """Shared between the thread that serves and the thread of the gate: what the server does now, and what it was asked."""

  def __init__(self, directory_that_holds_the_assets: Path):
    self.directory_that_holds_the_assets = directory_that_holds_the_assets
    self.name_of_the_behaviour = NAME_OF_A_FAITHFUL_SERVER
    self.name_of_the_asset_that_the_behaviour_damages: Optional[str] = None
    self.names_of_the_assets_that_were_asked_for: List[str] = []
    self.number_of_damaged_answers_that_were_sent = 0
    self.lock_of_the_lists = threading.Lock()

  def set_the_behaviour(self, name_of_the_behaviour: str, name_of_the_asset_that_the_behaviour_damages: Optional[str]) -> None:
    with self.lock_of_the_lists:
      self.name_of_the_behaviour = name_of_the_behaviour
      self.name_of_the_asset_that_the_behaviour_damages = name_of_the_asset_that_the_behaviour_damages

  def forget_what_was_asked_for(self) -> None:
    with self.lock_of_the_lists:
      self.names_of_the_assets_that_were_asked_for = []
      self.number_of_damaged_answers_that_were_sent = 0

  def read_what_was_asked_for(self) -> Tuple[List[str], int]:
    with self.lock_of_the_lists:
      return list(self.names_of_the_assets_that_were_asked_for), self.number_of_damaged_answers_that_were_sent


def make_the_request_handler_class_of_the_server(behaviour: BehaviourOfTheServerOfTheGate) -> Any:
  class RequestHandlerOfTheServerOfTheGate(http.server.BaseHTTPRequestHandler):
    server_version = "ServerOfGateC85A/1"

    def log_message(self, format: str, *arguments: Any) -> None:  # nothing is printed: the gate keeps its own list of what was asked for
      return

    def do_GET(self) -> None:
      name_of_the_asset = urllib.parse.unquote(self.path.split("?", 1)[0]).lstrip("/")
      with behaviour.lock_of_the_lists:
        behaviour.names_of_the_assets_that_were_asked_for.append(name_of_the_asset)
        name_of_the_behaviour = behaviour.name_of_the_behaviour
        damaged_asset_name = behaviour.name_of_the_asset_that_the_behaviour_damages
      if not name_of_the_asset or "/" in name_of_the_asset or name_of_the_asset.startswith(".") or "\\" in name_of_the_asset:
        self.send_error(400, "an asset name is a plain file name")
        return
      asset_path = behaviour.directory_that_holds_the_assets / name_of_the_asset
      the_damage_applies_to_this_asset = damaged_asset_name == name_of_the_asset
      if not asset_path.is_file() or (the_damage_applies_to_this_asset and name_of_the_behaviour == NAME_OF_A_SERVER_THAT_HAS_NO_SUCH_ASSET):
        if the_damage_applies_to_this_asset:
          with behaviour.lock_of_the_lists:
            behaviour.number_of_damaged_answers_that_were_sent += 1
        self.send_error(404, "no such asset")
        return
      damage = name_of_the_behaviour if the_damage_applies_to_this_asset else NAME_OF_A_FAITHFUL_SERVER
      if damage != NAME_OF_A_FAITHFUL_SERVER:
        with behaviour.lock_of_the_lists:  # counted BEFORE the bytes are sent: a client that refuses the answer and ends can then never be seen by the gate before the count is made
          behaviour.number_of_damaged_answers_that_were_sent += 1
      size_of_the_asset = asset_path.stat().st_size
      number_of_bytes_announced = size_of_the_asset
      if damage == NAME_OF_A_SERVER_THAT_CUTS_ONE_BYTE_OFF_THE_END:
        number_of_bytes_announced = size_of_the_asset - 1
      elif damage == NAME_OF_A_SERVER_THAT_ADDS_ONE_BYTE:
        number_of_bytes_announced = size_of_the_asset + 1
      try:
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(number_of_bytes_announced))
        self.end_headers()
        position_in_the_asset = 0
        with asset_path.open("rb") as stream:
          while position_in_the_asset < min(size_of_the_asset, number_of_bytes_announced):
            piece = stream.read(NUMBER_OF_BYTES_SENT_AT_A_TIME_BY_THE_SERVER)
            if not piece:
              break
            if damage == NAME_OF_A_SERVER_THAT_CUTS_ONE_BYTE_OFF_THE_END and position_in_the_asset + len(piece) > number_of_bytes_announced:
              piece = piece[:number_of_bytes_announced - position_in_the_asset]
            if damage == NAME_OF_A_SERVER_THAT_CHANGES_ONE_BYTE and position_in_the_asset <= size_of_the_asset // 2 < position_in_the_asset + len(piece):
              changed_piece = bytearray(piece)
              changed_piece[size_of_the_asset // 2 - position_in_the_asset] ^= 0x01
              piece = bytes(changed_piece)
            self.wfile.write(piece)
            position_in_the_asset += len(piece)
        if damage == NAME_OF_A_SERVER_THAT_ADDS_ONE_BYTE:
          self.wfile.write(b"\x00")
      except (BrokenPipeError, ConnectionResetError):  # the client gave up on a damaged answer as soon as it saw it: that is what is wanted, not a fault of the server
        pass

  return RequestHandlerOfTheServerOfTheGate


class RunningServerOfTheGate:
  def __init__(self, directory_that_holds_the_assets: Path):
    self.behaviour = BehaviourOfTheServerOfTheGate(directory_that_holds_the_assets)
    self.http_server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), make_the_request_handler_class_of_the_server(self.behaviour))
    self.http_server.daemon_threads = True
    self.port = self.http_server.server_address[1]
    self.thread_that_serves = threading.Thread(target=self.http_server.serve_forever, name="server_of_gate_c8_5a", daemon=True)
    self.thread_that_serves.start()
    self.base_url = f"http://127.0.0.1:{self.port}/"

  def close(self) -> None:
    self.http_server.shutdown()
    self.http_server.server_close()
    self.thread_that_serves.join(timeout=30)


def ask_a_server_for_a_path_without_any_proxy(base_url: str, path_text_as_it_is_sent: str) -> Tuple[Optional[int], bytes, Optional[str]]:
  """(the status, the bytes that arrived, the problem in words if the transfer did not end as announced). The path text is sent as it is: it is not quoted here."""
  opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
  try:
    with opener.open(base_url + path_text_as_it_is_sent, timeout=60) as response:
      status = response.status
      announced = response.headers.get("Content-Length")
      body = response.read()
      problem = None if announced is None or int(announced) == len(body) else f"{len(body)} bytes arrived and {announced} were announced"
      return status, body, problem
  except urllib.error.HTTPError as error:
    return error.code, b"", None


def ask_a_server_for_an_asset_without_any_proxy(base_url: str, name_of_the_asset: str) -> Tuple[Optional[int], bytes, Optional[str]]:
  return ask_a_server_for_a_path_without_any_proxy(base_url, urllib.parse.quote(name_of_the_asset))


# ================================================================================================================================================ check 1: the controls

def make_deterministic_bytes_from_a_label(label: str, length: int) -> bytes:
  blocks: List[bytes] = []
  produced = 0
  counter = 0
  while produced < length:
    block = hashlib.sha256(f"{label}|{counter}".encode("utf-8")).digest()
    blocks.append(block)
    produced += len(block)
    counter += 1
  return b"".join(blocks)[:length]


def write_a_small_tree_whose_gates_cover_every_treatment_of_the_runner(small_tree_root: Path, with_the_two_gates_that_fail: bool) -> None:
  (small_tree_root / "tools").mkdir(parents=True)
  (small_tree_root / "gates").mkdir()
  (small_tree_root / "needed").mkdir()
  shutil.copyfile(PROJECT_ROOT / "tools" / "run_all_gates.py", small_tree_root / "tools" / "run_all_gates.py")
  (small_tree_root / "needed" / "present.txt").write_text("this file is there\n", encoding="utf-8")
  gate_text_that_passes = 'print("ALL TINY GATE CHECKS PASS")\n'
  gates_and_texts = {
    "gate_a_runs_and_passes.py": gate_text_that_passes,
    "gate_b_is_tagged_slow_and_would_pass.py": gate_text_that_passes,
    "gate_c_needs_a_file_that_is_there.py": gate_text_that_passes,
    "gate_d_needs_files_that_are_not_there.py": gate_text_that_passes,
    "gate_e_is_tagged_slow_and_needs_a_file_that_is_not_there.py": gate_text_that_passes,
    "gate_f_has_no_entry_in_the_manifest.py": gate_text_that_passes,
    "gate_g_needs_one_file_that_is_there_and_one_that_is_not.py": gate_text_that_passes}
  manifest_entries: Dict[str, Dict[str, Any]] = {
    "gate_b_is_tagged_slow_and_would_pass.py": {"tags": ["slow"], "why_slow": "a tiny gate that stands for a slow one"},
    "gate_c_needs_a_file_that_is_there.py": {"needs_files": ["needed/present.txt"]},
    "gate_d_needs_files_that_are_not_there.py": {"needs_files": ["parameters/a_set/a_key.zkey", "evidence/a_record.json"]},
    "gate_e_is_tagged_slow_and_needs_a_file_that_is_not_there.py": {"tags": ["slow"], "why_slow": "slow and also needs a file", "needs_files": ["parameters/a_set/a_key.zkey"]},
    "gate_g_needs_one_file_that_is_there_and_one_that_is_not.py": {"needs_files": ["needed/present.txt", "parameters/a_set/another_key.zkey"]}}
  if with_the_two_gates_that_fail:
    gates_and_texts["gate_h_exits_with_status_one.py"] = "import sys\nprint('ALL TINY GATE CHECKS PASS')\nsys.exit(1)\n"
    gates_and_texts["gate_i_exits_with_status_zero_without_the_pass_line.py"] = "print('nothing that says it passed')\n"
  for gate_file_name, gate_text in gates_and_texts.items():
    (small_tree_root / "gates" / gate_file_name).write_text(gate_text, encoding="utf-8")
  (small_tree_root / "gates" / "gate_manifest.json").write_text(json.dumps({"gates": manifest_entries}, indent=2) + "\n", encoding="utf-8")


def run_the_runner_of_a_small_tree(small_tree_root: Path, include_the_slow_gates: bool) -> Tuple[str, int]:
  command = [sys.executable, str(small_tree_root / "tools" / "run_all_gates.py")] + (["--include-slow"] if include_the_slow_gates else [])
  completed = subprocess.run(command, cwd=str(small_tree_root), capture_output=True, text=True, timeout=300)
  return completed.stdout, completed.returncode


def make_the_damaged_copies_of_the_output_of_a_faithful_run(faithful_output_text: str) -> Dict[str, Tuple[str, int, str]]:
  """name of the damage -> (the damaged output text, the exit status that goes with it, the words that one problem of the comparison must hold). Each damage must be reported by the comparison, with its own
  words: a comparison whose other rules would report the damage anyway (a removed line also changes the tally) does not excuse a rule that has stopped working."""
  lines = faithful_output_text.splitlines()
  index_of_the_first_pass_line = next(index for index, line in enumerate(lines) if line.startswith("PASS  "))
  index_of_the_first_skip_line_for_missing_files = next(index for index, line in enumerate(lines) if line.startswith("SKIP  ") and "needs files that are not in this checkout" in line)
  index_of_the_first_skip_line_for_slow = next(index for index, line in enumerate(lines) if line.startswith("SKIP  ") and "tagged slow" in line)
  index_of_the_tally_line = next(index for index, line in enumerate(lines) if line.startswith("TALLY: "))

  def with_one_line_replaced(index: int, new_line: str) -> str:
    return "\n".join(lines[:index] + [new_line] + lines[index + 1:]) + "\n"

  def with_one_line_removed(index: int) -> str:
    return "\n".join(lines[:index] + lines[index + 1:]) + "\n"

  damaged: Dict[str, Tuple[str, int, str]] = {}
  damaged["a pass line turned into a fail line"] = (with_one_line_replaced(index_of_the_first_pass_line, lines[index_of_the_first_pass_line].replace("PASS  ", "FAIL  ", 1)), 0, "the output says FAIL")
  damaged["the line of a gate removed"] = (with_one_line_removed(index_of_the_first_pass_line), 0, "the output has no line for this gate")
  damaged["a skip line turned into a pass line"] = (with_one_line_replaced(index_of_the_first_skip_line_for_missing_files, lines[index_of_the_first_skip_line_for_missing_files].replace("SKIP  ", "PASS  ", 1)), 0,
                                                    "expected SKIP, the output says PASS")
  damaged["a pass line turned into a skip line"] = (with_one_line_replaced(index_of_the_first_pass_line, lines[index_of_the_first_pass_line].replace("PASS  ", "SKIP  ", 1)), 0, "expected PASS, the output says SKIP")
  damaged["a line twice"] = ("\n".join(lines[:index_of_the_first_pass_line + 1] + [lines[index_of_the_first_pass_line]] + lines[index_of_the_first_pass_line + 1:]) + "\n", 0,
                             "the output has more than one line for this gate")
  passed, failed, skipped = (int(number) for number in re.findall(r"\d+", lines[index_of_the_tally_line])[:3])
  damaged["a tally with one more passed"] = (with_one_line_replaced(index_of_the_tally_line, f"TALLY: {passed + 1} passed, {failed} failed, {skipped} skipped (skipped gates are NOT counted as passed)"), 0,
                                             "the TALLY line says")
  damaged["no tally line"] = (with_one_line_removed(index_of_the_tally_line), 0, "the output has no TALLY line")
  damaged["another file named in a skip line"] = (with_one_line_replaced(index_of_the_first_skip_line_for_missing_files,
                                                                           lines[index_of_the_first_skip_line_for_missing_files].replace("parameters/a_set/", "parameters/another_set/", 1)), 0,
                                                  "skipped for missing files, but the line names")
  damaged["a skip line for a slow gate that does not say so"] = (with_one_line_replaced(index_of_the_first_skip_line_for_slow, lines[index_of_the_first_skip_line_for_slow].replace("tagged slow", "tagged fast", 1)), 0,
                                                                 "does not say that the gate is tagged slow")
  damaged["a line for a gate that is not in gates/"] = (faithful_output_text.replace("TALLY: ", "PASS  gate_zz_is_not_in_the_gates_directory.py  (0.1 s)\nTALLY: ", 1), 0, "a gate that is not in gates/")
  damaged["an exit status of 1 for an output without a failure"] = (faithful_output_text, 1, "exited with status 1")
  return damaged


def make_a_faithful_observation_of_a_damaged_asset(name_of_the_damage: str, name_of_the_asset: str, parameter_directory_name: str) -> WhatWasSeenWhenTheServerDamagedAnAsset:
  """What the checks of this gate see when the fetch route does what it must (the words are those that the fetch tool prints; gate C8.6 shows that the tool prints them)."""
  exit_status_that_the_tool_gives, texts_that_the_refusal_holds = WHAT_THE_FETCH_ROUTE_MUST_DO_FOR_EACH_DAMAGE[name_of_the_damage]
  return WhatWasSeenWhenTheServerDamagedAnAsset(
    exit_status_of_make_parameters=2, exit_status_that_make_names_for_the_failed_recipe=exit_status_that_the_tool_gives,
    text_of_make_parameters="FETCH   " + name_of_the_asset + "\n" + "\n".join(texts_that_the_refusal_holds) + f"\nmake: *** [Makefile:1: parameters] Error {exit_status_that_the_tool_gives}\n",
    state_of_the_proving_file_afterwards=STATE_OF_A_PROVING_FILE_THAT_IS_NOT_THERE, half_written_files_left=[], names_of_the_assets_that_the_server_was_asked_for=[name_of_the_asset],
    number_of_damaged_answers_that_the_server_sent=1, exit_status_of_make_parameters_check=2, text_of_make_parameters_check=f"ABSENT  {parameter_directory_name}/{name_of_the_asset}\n")


def make_the_damaged_observations_of_a_damaged_asset(faithful_observation: WhatWasSeenWhenTheServerDamagedAnAsset, name_of_the_asset: str
                                                     ) -> List[Tuple[str, WhatWasSeenWhenTheServerDamagedAnAsset, str]]:
  """(what is wrong, the observation with that, the words that one problem must hold)."""
  return [
    ("`make parameters` exits with 0", faithful_observation._replace(exit_status_of_make_parameters=0), "exited with 0"),
    ("make names another status", faithful_observation._replace(exit_status_that_make_names_for_the_failed_recipe=9), "make names the status 9"),
    ("make names no status", faithful_observation._replace(exit_status_that_make_names_for_the_failed_recipe=None), "make names the status None"),
    ("the refusal is not worded", faithful_observation._replace(text_of_make_parameters="make: *** Error"), "does not hold"),
    ("the proving file stands there", faithful_observation._replace(state_of_the_proving_file_afterwards=STATE_OF_A_PROVING_FILE_THAT_EQUALS_ITS_RECORD), "a file stands at the place"),
    ("a wrong proving file stands there", faithful_observation._replace(state_of_the_proving_file_afterwards=STATE_OF_A_PROVING_FILE_THAT_IS_THERE_AND_DIFFERS_FROM_ITS_RECORD), "a file stands at the place"),
    ("a half-written file is left", faithful_observation._replace(half_written_files_left=["parameters/a_set/" + name_of_the_asset + ".part"]), "half-written files are left"),
    ("the server was asked twice", faithful_observation._replace(names_of_the_assets_that_the_server_was_asked_for=[name_of_the_asset, name_of_the_asset]), "the server was asked for"),
    ("the server saw no request", faithful_observation._replace(names_of_the_assets_that_the_server_was_asked_for=[]), "the server was asked for"),
    ("the server sent no damaged answer", faithful_observation._replace(number_of_damaged_answers_that_the_server_sent=0), "the server was asked for"),
    ("the check of the parameters exits with 0", faithful_observation._replace(exit_status_of_make_parameters_check=0), "does not say that the file is absent"),
    ("the check of the parameters does not name the file", faithful_observation._replace(text_of_make_parameters_check="OK  everything\n"), "does not say that the file is absent")]


def make_a_faithful_observation_of_the_fetch_of_the_keys() -> Tuple[WhatWasSeenWhenTheKeysWereFetched, List[str]]:
  """(what the checks see when `make parameters` fetches the two absent proving files of a world that has three, the names that had to be fetched)."""
  seen = WhatWasSeenWhenTheKeysWereFetched(
    exit_status_of_the_first_fetch=0, names_of_the_assets_that_the_first_fetch_asked_for=["key_b.zkey", "key_a.zkey"], number_of_damaged_answers_during_the_first_fetch=0,
    states_of_the_proving_files_afterwards={"a_set/key_a.zkey": STATE_OF_A_PROVING_FILE_THAT_EQUALS_ITS_RECORD, "a_set/key_b.zkey": STATE_OF_A_PROVING_FILE_THAT_EQUALS_ITS_RECORD,
                                            "a_set/key_c.zkey": STATE_OF_A_PROVING_FILE_THAT_EQUALS_ITS_RECORD}, half_written_files_left=[],
    exit_status_of_the_second_fetch=0, names_of_the_assets_that_the_second_fetch_asked_for=[], exit_status_of_the_check=0, text_of_the_check="OK  a_set/key_a.zkey\nOK  a_set/key_b.zkey\nOK  a_set/key_c.zkey\n")
  return seen, ["key_a.zkey", "key_b.zkey"]


def make_the_damaged_observations_of_the_fetch_of_the_keys(faithful_observation: WhatWasSeenWhenTheKeysWereFetched) -> List[Tuple[str, WhatWasSeenWhenTheKeysWereFetched, str]]:
  states = faithful_observation.states_of_the_proving_files_afterwards
  return [
    ("the first fetch exits with 1", faithful_observation._replace(exit_status_of_the_first_fetch=1), "the first `make parameters` exited with 1"),
    ("the server was asked for one file only", faithful_observation._replace(names_of_the_assets_that_the_first_fetch_asked_for=["key_a.zkey"]), "the server was asked for"),
    ("the server was asked for a file that was there", faithful_observation._replace(names_of_the_assets_that_the_first_fetch_asked_for=["key_a.zkey", "key_b.zkey", "key_c.zkey"]), "the server was asked for"),
    ("a file was asked for twice", faithful_observation._replace(names_of_the_assets_that_the_first_fetch_asked_for=["key_a.zkey", "key_a.zkey", "key_b.zkey"]), "the server was asked for"),
    ("the server sent a damaged answer", faithful_observation._replace(number_of_damaged_answers_during_the_first_fetch=1), "the server was asked for"),
    ("a proving file is absent after the fetch", faithful_observation._replace(states_of_the_proving_files_afterwards={**states, "a_set/key_b.zkey": STATE_OF_A_PROVING_FILE_THAT_IS_NOT_THERE}),
     "after the fetch a proving file is not the recorded one"),
    ("a proving file differs from its record after the fetch", faithful_observation._replace(
      states_of_the_proving_files_afterwards={**states, "a_set/key_c.zkey": STATE_OF_A_PROVING_FILE_THAT_IS_THERE_AND_DIFFERS_FROM_ITS_RECORD}), "after the fetch a proving file is not the recorded one"),
    ("a half-written file is left", faithful_observation._replace(half_written_files_left=["parameters/a_set/key_a.zkey.part"]), "half-written files are left"),
    ("the second fetch exits with 1", faithful_observation._replace(exit_status_of_the_second_fetch=1), "the second `make parameters` exited with 1"),
    ("the second fetch asks the server", faithful_observation._replace(names_of_the_assets_that_the_second_fetch_asked_for=["key_a.zkey"]), "the second `make parameters` asked the server"),
    ("the check exits with 1", faithful_observation._replace(exit_status_of_the_check=1), "does not say that nothing is absent"),
    ("the check says that a file is absent", faithful_observation._replace(text_of_the_check="ABSENT  a_set/key_c.zkey\n"), "does not say that nothing is absent")]


def check_1_the_comparison_functions_and_the_server_refuse_what_they_must_or_raise(evidence: Dict[str, Any], world: "TheWorldOfTheRun") -> None:
  facts: Dict[str, Any] = {}
  with tempfile.TemporaryDirectory(prefix="airs_zkpr_c8_5a_controls_") as temporary_name:
    controls_root = Path(temporary_name)
    # (a) the real runner on a small tree: the parser and the oracle must agree with it, with and without --include-slow
    small_tree_root = controls_root / "small_tree"
    write_a_small_tree_whose_gates_cover_every_treatment_of_the_runner(small_tree_root, with_the_two_gates_that_fail=False)
    outputs_of_the_runner: Dict[bool, Tuple[str, int]] = {}
    for include_the_slow_gates in (False, True):
      output_text, exit_status = run_the_runner_of_a_small_tree(small_tree_root, include_the_slow_gates)
      outputs_of_the_runner[include_the_slow_gates] = (output_text, exit_status)
      parsed_output = parse_the_output_of_the_regression_runner(output_text)
      expected = work_out_what_the_runner_must_do_with_each_gate_of_a_tree(small_tree_root, include_the_slow_gates)
      problems = compare_a_run_of_the_runner_with_what_was_expected(parsed_output, expected, exit_status)
      require(problems == [], f"on the small tree (include slow: {include_the_slow_gates}) the real runner and this gate's oracle disagree: {problems}\n{output_text}")
    expected_without_slow = work_out_what_the_runner_must_do_with_each_gate_of_a_tree(small_tree_root, False)
    expected_with_slow = work_out_what_the_runner_must_do_with_each_gate_of_a_tree(small_tree_root, True)
    require(sorted(name for name, treatment in expected_without_slow.items() if treatment.verdict_the_runner_prints == "PASS") ==
            ["gate_a_runs_and_passes.py", "gate_c_needs_a_file_that_is_there.py", "gate_f_has_no_entry_in_the_manifest.py"],
            f"the oracle does not make the gates that must run on the small tree pass: {expected_without_slow}")
    require(expected_without_slow["gate_b_is_tagged_slow_and_would_pass.py"] == ExpectedTreatmentOfOneGate("SKIP", REASON_OF_A_SKIP_BECAUSE_THE_GATE_IS_TAGGED_SLOW, ()) and
            expected_without_slow["gate_e_is_tagged_slow_and_needs_a_file_that_is_not_there.py"] == ExpectedTreatmentOfOneGate("SKIP", REASON_OF_A_SKIP_BECAUSE_THE_GATE_IS_TAGGED_SLOW, ()),
            "a gate tagged slow is not skipped for being slow, or the slow tag does not come first")
    require(expected_without_slow["gate_d_needs_files_that_are_not_there.py"] == ExpectedTreatmentOfOneGate("SKIP", REASON_OF_A_SKIP_BECAUSE_FILES_ARE_MISSING,
                                                                                                          ("parameters/a_set/a_key.zkey", "evidence/a_record.json")) and
            expected_without_slow["gate_g_needs_one_file_that_is_there_and_one_that_is_not.py"] == ExpectedTreatmentOfOneGate("SKIP", REASON_OF_A_SKIP_BECAUSE_FILES_ARE_MISSING,
                                                                                                                              ("parameters/a_set/another_key.zkey",)),
            "the oracle does not name exactly the files that are missing")
    require(expected_with_slow["gate_e_is_tagged_slow_and_needs_a_file_that_is_not_there.py"].reason_of_a_skip == REASON_OF_A_SKIP_BECAUSE_FILES_ARE_MISSING and
            expected_with_slow["gate_b_is_tagged_slow_and_would_pass.py"].verdict_the_runner_prints == "PASS",
            "with --include-slow a slow gate must run, and a slow gate that needs a missing file must be skipped for the file")
    facts["the_runner_and_the_oracle_agree_on_a_small_tree_without_and_with_include_slow"] = True
    # (b) a tree with two gates that fail: the real runner prints FAIL for them, the oracle says PASS, and the comparison must name both
    tree_with_failing_gates = controls_root / "small_tree_with_failing_gates"
    write_a_small_tree_whose_gates_cover_every_treatment_of_the_runner(tree_with_failing_gates, with_the_two_gates_that_fail=True)
    output_text_with_failures, exit_status_with_failures = run_the_runner_of_a_small_tree(tree_with_failing_gates, False)
    problems_with_failures = compare_a_run_of_the_runner_with_what_was_expected(parse_the_output_of_the_regression_runner(output_text_with_failures),
                                                                                work_out_what_the_runner_must_do_with_each_gate_of_a_tree(tree_with_failing_gates, False), exit_status_with_failures)
    require(exit_status_with_failures == 1, f"the real runner did not exit with 1 for a tree with failing gates: {exit_status_with_failures}")
    require("gate_h_exits_with_status_one.py: expected PASS, the output says FAIL" in problems_with_failures
            and "gate_i_exits_with_status_zero_without_the_pass_line.py: expected PASS, the output says FAIL" in problems_with_failures,
            f"the comparison did not name both failing gates as failing: {problems_with_failures}")
    require(any("exited with status 1" in problem for problem in problems_with_failures), f"the comparison did not report the exit status of the run: {problems_with_failures}")
    facts["a_gate_that_fails_and_a_gate_that_exits_0_without_the_pass_line_are_each_named"] = True
    # (c) the damaged copies of a faithful output
    damaged_copies = make_the_damaged_copies_of_the_output_of_a_faithful_run(outputs_of_the_runner[False][0])
    require(len(damaged_copies) == 11, f"the number of planted damages is {len(damaged_copies)}, not 11")
    for name_of_the_damage, (damaged_text, exit_status_of_the_damaged_run, words_that_one_problem_must_hold) in damaged_copies.items():
      problems = compare_a_run_of_the_runner_with_what_was_expected(parse_the_output_of_the_regression_runner(damaged_text), expected_without_slow, exit_status_of_the_damaged_run)
      require(any(words_that_one_problem_must_hold in problem for problem in problems), f"control: the comparison did not report {name_of_the_damage} with the words {words_that_one_problem_must_hold!r}: {problems}")
    facts["number_of_damaged_outputs_that_the_comparison_reports"] = len(damaged_copies)
    # (d) the reader of the records finds absent, correct and wrong files
    world_of_records = controls_root / "world_of_records"
    for directory_name, file_name, content, state_to_make in (("set_one", "key_one.zkey", make_deterministic_bytes_from_a_label("one", 5000), "present"),
                                                              ("set_one", "calculator_one.wasm", make_deterministic_bytes_from_a_label("two", 3000), "absent"),
                                                              ("set_two", "key_two.zkey", make_deterministic_bytes_from_a_label("three", 4000), "wrong_content"),
                                                              ("set_two", "key_three.zkey", make_deterministic_bytes_from_a_label("four", 2000), "wrong_size")):
      directory = world_of_records / "parameters" / directory_name
      directory.mkdir(parents=True, exist_ok=True)
      record_path = directory / NAME_OF_THE_PARAMETER_RECORD_FILE
      record = json.loads(record_path.read_text(encoding="utf-8")) if record_path.is_file() else {"installed_files_sha256": {}, "installed_file_bytes": {}}
      record["installed_files_sha256"][file_name] = hashlib.sha256(content).hexdigest()
      record["installed_file_bytes"][file_name] = len(content)
      record["installed_files_sha256"]["verification_key.json"] = hashlib.sha256(b"a key").hexdigest()
      record["installed_file_bytes"]["verification_key.json"] = 5
      record_path.write_text(json.dumps(record), encoding="utf-8")
      if state_to_make == "present":
        (directory / file_name).write_bytes(content)
      elif state_to_make == "wrong_content":
        (directory / file_name).write_bytes(content[:-1] + bytes([content[-1] ^ 1]))
      elif state_to_make == "wrong_size":
        (directory / file_name).write_bytes(content + b"\x00")
    entries_of_the_world = list_the_proving_files_that_the_records_of_a_tree_name(world_of_records)
    states_by_file_name = {entry.file_name: find_the_state_of_a_proving_file(entry) for entry in entries_of_the_world}
    require(states_by_file_name == {"key_one.zkey": STATE_OF_A_PROVING_FILE_THAT_EQUALS_ITS_RECORD, "calculator_one.wasm": STATE_OF_A_PROVING_FILE_THAT_IS_NOT_THERE,
                                    "key_two.zkey": STATE_OF_A_PROVING_FILE_THAT_IS_THERE_AND_DIFFERS_FROM_ITS_RECORD, "key_three.zkey": STATE_OF_A_PROVING_FILE_THAT_IS_THERE_AND_DIFFERS_FROM_ITS_RECORD},
            f"the reader of the records gave {states_by_file_name}")
    facts["the_reader_of_the_records_tells_absent_correct_and_wrong_files_apart"] = True
    # (e) the server of the gate: faithful, and each damage on demand, only for the named asset
    assets_directory = controls_root / "assets"
    assets_directory.mkdir()
    bytes_of_the_first_asset = make_deterministic_bytes_from_a_label("first asset", 3 * 1024 * 1024 + 17)
    bytes_of_the_second_asset = make_deterministic_bytes_from_a_label("second asset", 100_000)
    (assets_directory / "first_asset.zkey").write_bytes(bytes_of_the_first_asset)
    (assets_directory / "second_asset.wasm").write_bytes(bytes_of_the_second_asset)
    server = RunningServerOfTheGate(assets_directory)
    try:
      require(server.http_server.server_address[0] == "127.0.0.1", f"the server listens on {server.http_server.server_address[0]}, not on 127.0.0.1 only")
      status, body, problem = ask_a_server_for_an_asset_without_any_proxy(server.base_url, "first_asset.zkey")
      require(status == 200 and body == bytes_of_the_first_asset and problem is None, "the faithful server did not give the bytes of the file")
      status, body, problem = ask_a_server_for_an_asset_without_any_proxy(server.base_url, "no_such_file.zkey")
      require(status == 404, f"the server answered {status} for a file that does not exist")
      for path_text_that_is_not_a_plain_file_name in ("..%2Ffirst_asset.zkey", ".hidden", "a%2Fb.zkey", "a%5Cb.zkey", ""):
        status, body, problem = ask_a_server_for_a_path_without_any_proxy(server.base_url, path_text_that_is_not_a_plain_file_name)
        require(status == 400 and body == b"", f"the server answered {status} for the path {path_text_that_is_not_a_plain_file_name!r}, which is not a plain file name")
      names_asked_for, damaged_answers = server.behaviour.read_what_was_asked_for()
      require(names_asked_for == ["first_asset.zkey", "no_such_file.zkey", "../first_asset.zkey", ".hidden", "a/b.zkey", "a\\b.zkey", ""] and damaged_answers == 0, f"the server's list of requests is {names_asked_for}, damaged answers {damaged_answers}")
      server.behaviour.forget_what_was_asked_for()
      server.behaviour.set_the_behaviour(NAME_OF_A_SERVER_THAT_CHANGES_ONE_BYTE, "first_asset.zkey")
      status, body, problem = ask_a_server_for_an_asset_without_any_proxy(server.base_url, "first_asset.zkey")
      positions_that_differ = [index for index in range(len(bytes_of_the_first_asset)) if index < len(body) and body[index] != bytes_of_the_first_asset[index]]
      require(status == 200 and len(body) == len(bytes_of_the_first_asset) and positions_that_differ == [len(bytes_of_the_first_asset) // 2], f"the server that changes one byte changed {positions_that_differ}")
      status, body, problem = ask_a_server_for_an_asset_without_any_proxy(server.base_url, "second_asset.wasm")
      require(status == 200 and body == bytes_of_the_second_asset, "a server that damages one asset damaged another")
      server.behaviour.set_the_behaviour(NAME_OF_A_SERVER_THAT_CUTS_ONE_BYTE_OFF_THE_END, "first_asset.zkey")
      status, body, problem = ask_a_server_for_an_asset_without_any_proxy(server.base_url, "first_asset.zkey")
      require(status == 200 and body == bytes_of_the_first_asset[:-1] and problem is None, "the server that cuts one byte off the end did not send all but the last byte")
      server.behaviour.set_the_behaviour(NAME_OF_A_SERVER_THAT_ADDS_ONE_BYTE, "first_asset.zkey")
      status, body, problem = ask_a_server_for_an_asset_without_any_proxy(server.base_url, "first_asset.zkey")
      require(status == 200 and body == bytes_of_the_first_asset + b"\x00" and problem is None, "the server that adds one byte did not send the file and one more byte")
      server.behaviour.set_the_behaviour(NAME_OF_A_SERVER_THAT_HAS_NO_SUCH_ASSET, "first_asset.zkey")
      status, body, problem = ask_a_server_for_an_asset_without_any_proxy(server.base_url, "first_asset.zkey")
      require(status == 404 and body == b"", f"the server that has no such asset answered {status}")
      status, body, problem = ask_a_server_for_an_asset_without_any_proxy(server.base_url, "second_asset.wasm")
      require(status == 200 and body == bytes_of_the_second_asset, "the server that has no such asset for one file did not serve the other")
      names_asked_for, damaged_answers = server.behaviour.read_what_was_asked_for()
      require(damaged_answers == 4 and names_asked_for.count("first_asset.zkey") == 4, f"the server counted {damaged_answers} damaged answers and the requests {names_asked_for}")
      # the checks 5 and 6 tell the server to forget before each run and read the count after it: a server that kept the four damaged answers (or the names) would make the next run look damaged (or asked for twice)
      server.behaviour.forget_what_was_asked_for()
      require(server.behaviour.read_what_was_asked_for() == ([], 0), f"after forget_what_was_asked_for() the server still holds {server.behaviour.read_what_was_asked_for()}; it must hold ([], 0)")
      facts["the_server_serves_faithfully_and_damages_only_the_named_asset_in_four_ways"] = True
    finally:
      port_of_the_server = server.port
      server.close()
    refused = False
    try:
      with socket.create_connection(("127.0.0.1", port_of_the_server), timeout=5):
        pass
    except OSError:
      refused = True
    require(refused, "the server still accepted a connection after it was closed")
    # (f) the decision about a damaged asset (check 5): the faithful observation of each damage passes it; each damaged observation is refused, with its own words
    number_of_damaged_observations_of_a_refusal = 0
    for name_of_the_damage in WHAT_THE_FETCH_ROUTE_MUST_DO_FOR_EACH_DAMAGE:
      faithful_observation = make_a_faithful_observation_of_a_damaged_asset(name_of_the_damage, "a_key.zkey", "a_set")
      problems = find_the_problems_in_what_was_seen_when_the_server_damaged_an_asset(name_of_the_damage, faithful_observation, "a_key.zkey", "a_set")
      require(problems == [], f"control: the decision refuses the faithful observation of {name_of_the_damage}: {problems}")
      for what_is_wrong, damaged_observation, words_that_one_problem_must_hold in make_the_damaged_observations_of_a_damaged_asset(faithful_observation, "a_key.zkey"):
        problems = find_the_problems_in_what_was_seen_when_the_server_damaged_an_asset(name_of_the_damage, damaged_observation, "a_key.zkey", "a_set")
        require(any(words_that_one_problem_must_hold in problem for problem in problems), f"control: for {name_of_the_damage} the decision did not refuse {what_is_wrong!r} with the words {words_that_one_problem_must_hold!r}: {problems}")
        number_of_damaged_observations_of_a_refusal += 1
    facts["number_of_damaged_observations_of_a_refusal_that_the_decision_reports"] = number_of_damaged_observations_of_a_refusal
    # (g) the decision about the fetch of the keys (check 6)
    faithful_fetch, names_that_had_to_be_fetched_in_the_control = make_a_faithful_observation_of_the_fetch_of_the_keys()
    problems = find_the_problems_in_what_was_seen_when_the_keys_were_fetched(faithful_fetch, names_that_had_to_be_fetched_in_the_control)
    require(problems == [], f"control: the decision refuses the faithful observation of the fetch: {problems}")
    damaged_observations_of_the_fetch = make_the_damaged_observations_of_the_fetch_of_the_keys(faithful_fetch)
    for what_is_wrong, damaged_observation, words_that_one_problem_must_hold in damaged_observations_of_the_fetch:
      problems = find_the_problems_in_what_was_seen_when_the_keys_were_fetched(damaged_observation, names_that_had_to_be_fetched_in_the_control)
      require(any(words_that_one_problem_must_hold in problem for problem in problems), f"control: the decision did not refuse {what_is_wrong!r} with the words {words_that_one_problem_must_hold!r}: {problems}")
    facts["number_of_damaged_observations_of_the_fetch_that_the_decision_reports"] = len(damaged_observations_of_the_fetch)
    # (h) the decision about what changed between the two runs of the tests (check 7)
    require(find_the_problems_in_what_changed_between_the_two_runs_of_the_tests(["gate_a.py", "gate_b.py"], ["gate_a.py", "gate_b.py", "gate_c.py", "gate_d.py"], ["gate_c.py", "gate_d.py"]) == [],
            "control: the decision refuses a faithful pair of runs")
    damaged_pairs_of_runs = (
      ("no gate was skipped for want of proving files", (["gate_a.py", "gate_b.py"], ["gate_a.py", "gate_b.py"], []), "no gate was skipped for want of proving files only"),
      ("a gate that was skipped for want of proving files does not pass now", (["gate_a.py", "gate_b.py"], ["gate_a.py", "gate_b.py", "gate_c.py"], ["gate_c.py", "gate_d.py"]), "do not all pass now: ['gate_d.py']"),
      ("a gate that passed without the keys does not pass with them", (["gate_a.py", "gate_b.py"], ["gate_a.py", "gate_c.py", "gate_d.py"], ["gate_c.py", "gate_d.py"]), "gates that passed without the keys do not pass with them: ['gate_b.py']"),
      ("a gate that was not skipped for want of proving files passes now and did not pass before", (["gate_a.py", "gate_b.py"], ["gate_a.py", "gate_b.py", "gate_c.py", "gate_d.py", "gate_e.py"], ["gate_c.py", "gate_d.py"]),
       "they are not the gates that were skipped only for want of proving files"))
    for what_is_wrong, (passed_before, passed_now, skipped_before), words_that_one_problem_must_hold in damaged_pairs_of_runs:
      problems = find_the_problems_in_what_changed_between_the_two_runs_of_the_tests(passed_before, passed_now, skipped_before)
      require(any(words_that_one_problem_must_hold in problem for problem in problems), f"control: the decision did not refuse {what_is_wrong!r} with the words {words_that_one_problem_must_hold!r}: {problems}")
    facts["number_of_damaged_pairs_of_runs_that_the_decision_reports"] = len(damaged_pairs_of_runs)
    # (i) the list of the gates that a run skipped only for want of proving files: the real output of the runner on the small tree, and the same output with one path changed
    text_of_the_run_without_slow, text_of_the_run_with_slow = outputs_of_the_runner[False][0], outputs_of_the_runner[True][0]
    name_of_gate_e, name_of_gate_g = "gate_e_is_tagged_slow_and_needs_a_file_that_is_not_there.py", "gate_g_needs_one_file_that_is_there_and_one_that_is_not.py"
    for what_is_it, text_of_the_run, list_that_is_right in (("the run without --include-slow", text_of_the_run_without_slow, [name_of_gate_g]), ("the run with --include-slow", text_of_the_run_with_slow, [name_of_gate_e, name_of_gate_g]),
                                                           ("a missing .wasm file instead of a .zkey file", text_of_the_run_without_slow.replace("another_key.zkey", "another_calculator.wasm"), [name_of_gate_g]),
                                                           ("a missing file that is not a proving file", text_of_the_run_without_slow.replace("another_key.zkey", "another_key.json"), []),
                                                           ("a missing file that is not under parameters/", text_of_the_run_without_slow.replace("parameters/a_set/another_key.zkey", "other_directory/another_key.zkey"), [])):
      listed = list_the_gates_that_a_run_skipped_only_for_want_of_proving_files(parse_the_output_of_the_regression_runner(text_of_the_run))
      require(listed == list_that_is_right, f"control: for {what_is_it} the gates skipped only for want of proving files are {listed}, they must be {list_that_is_right}")
    facts["the_list_of_the_gates_skipped_only_for_want_of_proving_files_is_right_for_five_outputs"] = True
    # (j) the decision about `make demo` (check 7): the faithful observation passes it; each damaged one is refused, with its own words. The six stable lines are restated here, in words, because the controls below are
    # made from the tuple that the decision reads: a line taken out of the tuple would otherwise weaken the decision and its controls together
    require(len(LINES_THAT_THE_OUTPUT_OF_MAKE_DEMO_MUST_HOLD) == 6, f"control: the stable lines of the output of `make demo` are {len(LINES_THAT_THE_OUTPUT_OF_MAKE_DEMO_MUST_HOLD)}, not six")
    for words_that_one_stable_line_must_hold in ('"INVISIBLE REPUTATION"', "shop A's verdict: ACCEPTED.", "robot 2 -> shop B: presentation made and ACCEPTED", "robot 2 -> shop A: presentation made and ACCEPTED",
                                                 "robot 1 was let in at shop A, marked there (weight 3), and could not make a proof for shop B", "3 real proofs."):
      require(any(words_that_one_stable_line_must_hold in line for line in LINES_THAT_THE_OUTPUT_OF_MAKE_DEMO_MUST_HOLD), f"control: no stable line of the output of `make demo` holds {words_that_one_stable_line_must_hold!r}")
    faithful_output_of_make_demo = "\n".join(LINES_THAT_THE_OUTPUT_OF_MAKE_DEMO_MUST_HOLD) + "\n"
    faithful_observation_of_make_demo = WhatWasSeenWhenMakeDemoRan(0, faithful_output_of_make_demo, json.dumps({"format": FORMAT_NAME_OF_THE_TRANSCRIPT_OF_THE_DEMONSTRATION, "period_text": "2026-12"}))
    problems = find_the_problems_in_what_was_seen_when_make_demo_ran(faithful_observation_of_make_demo)
    require(problems == [], f"control: the decision refuses the faithful observation of `make demo`: {problems}")
    damaged_observations_of_make_demo = [
      ("an exit status of 2", faithful_observation_of_make_demo._replace(exit_status=2), "exited with 2, not 0"),
      ("no transcript file", faithful_observation_of_make_demo._replace(text_of_the_transcript_file_or_none_when_the_file_is_not_there=None), "wrote no transcript"),
      ("a transcript that is not JSON", faithful_observation_of_make_demo._replace(text_of_the_transcript_file_or_none_when_the_file_is_not_there='{"format": '), "is not JSON"),
      ("a transcript of another format", faithful_observation_of_make_demo._replace(text_of_the_transcript_file_or_none_when_the_file_is_not_there=json.dumps({"format": "another-format-v1"})), "is not a mapping whose format is"),
      ("a transcript that is a list", faithful_observation_of_make_demo._replace(text_of_the_transcript_file_or_none_when_the_file_is_not_there="[]"), "is not a mapping whose format is"),
      ("a transcript without a format", faithful_observation_of_make_demo._replace(text_of_the_transcript_file_or_none_when_the_file_is_not_there="{}"), "is not a mapping whose format is")]
    for line_that_must_appear in LINES_THAT_THE_OUTPUT_OF_MAKE_DEMO_MUST_HOLD:
      damaged_observations_of_make_demo.append((f"an output without {line_that_must_appear!r}", faithful_observation_of_make_demo._replace(
        text_of_standard_output_and_error=faithful_output_of_make_demo.replace(line_that_must_appear, "")), f"does not hold {line_that_must_appear!r}"))
    for what_is_wrong, damaged_observation, words_that_one_problem_must_hold in damaged_observations_of_make_demo:
      problems = find_the_problems_in_what_was_seen_when_make_demo_ran(damaged_observation)
      require(any(words_that_one_problem_must_hold in problem for problem in problems), f"control: the decision did not refuse {what_is_wrong!r} with the words {words_that_one_problem_must_hold!r}: {problems}")
    facts["number_of_damaged_observations_of_make_demo_that_the_decision_reports"] = len(damaged_observations_of_make_demo)
  evidence["check_1_the_controls"] = facts


# ================================================================================================================================================ the world of the run

class TheWorldOfTheRun:
  """What the checks share. Nothing here is created before a check needs it, so that the mutation meta-test (which runs check 1 only) leaves nothing behind."""

  def __init__(self) -> None:
    self.directory_that_holds_the_export_and_the_assets: Optional[Path] = None
    self.export_root: Optional[Path] = None
    self.directory_of_the_assets: Optional[Path] = None
    self.server: Optional[RunningServerOfTheGate] = None
    self.some_check_failed = False
    self.seconds_by_step: Dict[str, float] = {}
    self.proving_file_entries_of_the_export: List[ProvingFileNamedByARecordInATree] = []
    self.proving_files_that_were_absent_from_the_export: List[ProvingFileNamedByARecordInATree] = []
    self.parsed_output_of_the_run_without_keys: Optional[ParsedOutputOfTheRegressionRunner] = None
    self.files_of_the_tree_under_test_before_the_run: Optional[Dict[str, int]] = None
    self.hash_of_the_ledger_of_make_release_before_the_run: Optional[str] = None

  def make_the_directories_of_the_run(self) -> None:
    if self.directory_that_holds_the_export_and_the_assets is None:
      self.directory_that_holds_the_export_and_the_assets = Path(tempfile.mkdtemp(prefix="airs_zkpr_c8_5a_"))
      self.export_root = self.directory_that_holds_the_export_and_the_assets / "export"
      self.export_root.mkdir()
      if DIRECTORY_FOR_THE_LOGS_THAT_STAY.exists():
        shutil.rmtree(DIRECTORY_FOR_THE_LOGS_THAT_STAY)
      DIRECTORY_FOR_THE_LOGS_THAT_STAY.mkdir(parents=True)

  def remove_what_the_run_made(self, keep_the_export_for_a_person_to_look_at: bool) -> None:
    if self.server is not None:
      self.server.close()
      self.server = None
    if self.directory_of_the_assets is not None:
      shutil.rmtree(self.directory_of_the_assets, ignore_errors=True)
      self.directory_of_the_assets = None
    if self.directory_that_holds_the_export_and_the_assets is not None and not keep_the_export_for_a_person_to_look_at:
      shutil.rmtree(self.directory_that_holds_the_export_and_the_assets, ignore_errors=True)


def build_shared_material() -> TheWorldOfTheRun:
  return TheWorldOfTheRun()


def list_the_files_of_a_tree_with_their_sizes(root: Path) -> Dict[str, int]:
  sizes: Dict[str, int] = {}
  for directory_path, directory_names, file_names in os.walk(root):
    for file_name in file_names:
      path = Path(directory_path) / file_name
      sizes[str(path.relative_to(root))] = path.stat().st_size
  return sizes


# ================================================================================================================================================ commands in the export

class OutcomeOfACommandInTheExport(NamedTuple):
  exit_status: int
  text_of_standard_output_and_error: str
  seconds: float
  path_of_the_standard_output_file: str


def make_the_words_that_take_the_pointers_to_a_tree_out_of_the_environment_of_a_command() -> List[str]:
  words = ["env"]
  names_to_remove = list(NAMES_OF_THE_ENVIRONMENT_VARIABLES_THAT_MUST_NOT_REACH_A_COMMAND_IN_THE_EXPORT) + sorted(
    name for name in os.environ if name.startswith(PREFIX_OF_THE_NAMES_OF_THE_ENVIRONMENT_VARIABLES_THAT_POINT_THE_LIBRARIES_AT_A_TREE))
  for name in names_to_remove:
    words += ["-u", name]
  return words


def make_the_extra_environment_of_a_command_in_the_export() -> Dict[str, str]:
  hosts_that_no_proxy_may_be_used_for = "127.0.0.1,localhost"
  extra: Dict[str, str] = {"NO_COLOR": "1"}
  for name in ("no_proxy", "NO_PROXY"):
    extra[name] = (os.environ[name] + "," if os.environ.get(name) else "") + hosts_that_no_proxy_may_be_used_for
  return extra


def run_a_command_in_the_export(world: TheWorldOfTheRun, label: str, command_words: Sequence[str], wall_clock_timeout_seconds: float, no_cpu_progress_stall_seconds: float) -> OutcomeOfACommandInTheExport:
  require(world.export_root is not None, f"{label}: a command was to be run in the export before the export was made")
  result = run_command_under_guardrails(
    make_the_words_that_take_the_pointers_to_a_tree_out_of_the_environment_of_a_command() + list(command_words), label, world.export_root,
    extra_environment_variables=make_the_extra_environment_of_a_command_in_the_export(), wall_clock_timeout_seconds=wall_clock_timeout_seconds,
    no_cpu_progress_stall_seconds=no_cpu_progress_stall_seconds, maximum_resident_memory_megabytes=MAXIMUM_RESIDENT_MEMORY_MEGABYTES_OF_A_COMMAND_IN_THE_EXPORT,
    heartbeat_interval_seconds=SECONDS_BETWEEN_THE_HEARTBEATS_OF_THE_GUARD, directory_for_captured_output_files=DIRECTORY_FOR_THE_LOGS_THAT_STAY)
  require(result.failure_mode_name in ("completed", "command_returned_nonzero_status"),
          f"{label}: the command did not finish by itself: {result.failure_mode_name} (guard exit {result.exit_code_of_the_guard}) after {result.wall_clock_seconds:.0f} s; its output is in {result.path_of_the_captured_standard_output_file}")
  require(result.exit_code_of_the_command is not None, f"{label}: the guarded run has no exit status of the command")
  return OutcomeOfACommandInTheExport(result.exit_code_of_the_command, result.read_captured_standard_output_text() + result.read_captured_standard_error_text(), result.wall_clock_seconds,
                                      result.path_of_the_captured_standard_output_file)


def read_the_exit_status_that_make_names_for_a_failed_recipe(text_of_make: str) -> Optional[int]:
  match = re.search(r"\] Error (\d+)", text_of_make)
  return int(match.group(1)) if match else None


# ================================================================================================================================================ check 2: the export

def check_2_the_export_is_what_a_stranger_gets_or_raise(evidence: Dict[str, Any], world: TheWorldOfTheRun) -> None:
  world.make_the_directories_of_the_run()
  require(world.export_root is not None and world.directory_that_holds_the_export_and_the_assets is not None, "the directories of the run were not made")
  require((PROJECT_ROOT / RELATIVE_PATH_OF_THE_RELEASE_MANIFEST).is_file() and (PROJECT_ROOT / RELATIVE_PATH_OF_THE_MASTER_README).is_file(),
          "this gate needs the master tree: release/release_manifest.json and github-README.md are not both here (in a checkout of the release repository the manifest of the gates skips it)")
  ledger_of_make_release = PROJECT_ROOT / RELATIVE_PATH_OF_THE_LEDGER_OF_MAKE_RELEASE
  world.hash_of_the_ledger_of_make_release_before_the_run = sha256_hexadecimal_of_a_file(ledger_of_make_release) if ledger_of_make_release.is_file() else "NO LEDGER"
  world.files_of_the_tree_under_test_before_the_run = list_the_files_of_a_tree_with_their_sizes(PROJECT_ROOT / "parameters")
  started_at = time.monotonic()
  completed = subprocess.run([sys.executable, str(PROJECT_ROOT / "tools" / "release_to_github_directory.py"), "--source-root", str(PROJECT_ROOT), "--destination", str(world.export_root),
                              "--manifest", str(PROJECT_ROOT / RELATIVE_PATH_OF_THE_RELEASE_MANIFEST), "--ledger", str(world.directory_that_holds_the_export_and_the_assets / "ledger_of_the_export.json")],
                             cwd=str(PROJECT_ROOT), capture_output=True, text=True, timeout=SECONDS_ALLOWED_FOR_THE_EXPORT)
  require(completed.returncode == 0, f"the release tool exited with {completed.returncode} (3 conflicts, 4 a secret, 5 a parameter file that differs from its record): {(completed.stdout + completed.stderr)[-1500:]}")
  shutil.copyfile(PROJECT_ROOT / RELATIVE_PATH_OF_THE_MASTER_README, world.export_root / "README.md")  # the step that `make release` takes after the release tool
  world.seconds_by_step["export"] = round(time.monotonic() - started_at, 1)
  names_at_the_top = sorted(path.name for path in world.export_root.iterdir())
  for name in NAMES_THAT_AN_EXPORT_MUST_HOLD:
    require((world.export_root / name).exists(), f"the export lacks {name}")
  for name in NAMES_THAT_AN_EXPORT_MUST_NOT_HOLD_AT_ITS_TOP:
    require(not (world.export_root / name).exists(), f"the export holds {name}, which a clone of the release repository does not")
  require(not [name for name in names_at_the_top if name.startswith(".venv")], f"the export holds a virtualenv: {names_at_the_top}")
  number_of_files = 0
  total_bytes = 0
  symbolic_links: List[str] = []
  files_that_are_too_large: List[str] = []
  for directory_path, directory_names, file_names in os.walk(world.export_root):
    for entry_name in directory_names + file_names:
      if (Path(directory_path) / entry_name).is_symlink():
        symbolic_links.append(str((Path(directory_path) / entry_name).relative_to(world.export_root)))
    for file_name in file_names:
      path = Path(directory_path) / file_name
      if path.is_symlink():
        continue
      number_of_files += 1
      total_bytes += path.stat().st_size
      if path.stat().st_size > NUMBER_OF_BYTES_ABOVE_WHICH_THE_RELEASE_TOOL_REFUSES_A_FILE:
        files_that_are_too_large.append(str(path.relative_to(world.export_root)))
  require(not symbolic_links and not files_that_are_too_large, f"the export holds symbolic links {symbolic_links[:3]} or files over 50 MB {files_that_are_too_large[:3]}")
  world.proving_file_entries_of_the_export = list_the_proving_files_that_the_records_of_a_tree_name(world.export_root)
  require(len(world.proving_file_entries_of_the_export) >= 1, "the records of the export name no proving file")
  states_in_the_export = {entry.file_name + " in " + entry.parameter_directory_name: find_the_state_of_a_proving_file(entry) for entry in world.proving_file_entries_of_the_export}
  require(STATE_OF_A_PROVING_FILE_THAT_IS_THERE_AND_DIFFERS_FROM_ITS_RECORD not in states_in_the_export.values(), f"the export holds a proving file that is not the recorded one: {states_in_the_export}")
  world.proving_files_that_were_absent_from_the_export = [entry for entry in world.proving_file_entries_of_the_export if find_the_state_of_a_proving_file(entry) == STATE_OF_A_PROVING_FILE_THAT_IS_NOT_THERE]
  require(len(world.proving_files_that_were_absent_from_the_export) >= 1 and len(world.proving_files_that_were_absent_from_the_export) < len(world.proving_file_entries_of_the_export),
          "the export must lack some proving files (the keys of R8 and of Level B: the fetch has something to do) and hold others (the keys of R1, R2, R4, R5)")
  the_tree_under_test_holds_them = [entry.file_name for entry in list_the_proving_files_that_the_records_of_a_tree_name(PROJECT_ROOT) if find_the_state_of_a_proving_file(entry) != STATE_OF_A_PROVING_FILE_THAT_EQUALS_ITS_RECORD]
  require(not the_tree_under_test_holds_them, f"this tree does not hold every proving file equal to its record, so it has nothing right to serve: {the_tree_under_test_holds_them}")
  dry_runs: Dict[str, str] = {}
  for target_words in (["parameters", f"FETCH_TOOL_EXTRA_OPTIONS={NAME_OF_THE_SENTINEL_OPTION_OF_THE_DRY_RUN}"], ["test"], ["test-full"]):
    dry = run_a_command_in_the_export(world, "dry_run_of_make_" + target_words[0], ["make", "-n"] + target_words, SECONDS_ALLOWED_FOR_A_DRY_RUN_OF_MAKE, SECONDS_ALLOWED_FOR_A_DRY_RUN_OF_MAKE)
    require(dry.exit_status == 0, f"`make -n {' '.join(target_words)}` exited with {dry.exit_status}: {dry.text_of_standard_output_and_error[-600:]}")
    dry_runs[target_words[0]] = dry.text_of_standard_output_and_error
  fetch_lines = [line for line in dry_runs["parameters"].splitlines() if "fetch_the_proving_keys_of_the_circuits_from_the_release_assets.py" in line]
  require(len(fetch_lines) == 1 and NAME_OF_THE_SENTINEL_OPTION_OF_THE_DRY_RUN in fetch_lines[0] and "--check" not in fetch_lines[0],
          f"`make parameters` must run the fetch tool once, with the extra options and without --check: {fetch_lines}")
  test_lines = [line for line in dry_runs["test"].splitlines() if "tools/run_all_gates.py" in line]
  full_test_lines = [line for line in dry_runs["test-full"].splitlines() if "tools/run_all_gates.py" in line]
  require(len(test_lines) == 1 and "--include-slow" not in test_lines[0] and len(full_test_lines) == 1 and "--include-slow" in full_test_lines[0],
          f"`make test` must run the gates without --include-slow and `make test-full` with it: {test_lines}, {full_test_lines}")
  evidence["check_2_the_export"] = {"number_of_files": number_of_files, "total_bytes": total_bytes, "names_at_the_top": names_at_the_top, "seconds": world.seconds_by_step["export"],
                                    "proving_files_named_by_the_records": len(world.proving_file_entries_of_the_export), "proving_files_absent_from_the_export": sorted(entry.file_name for entry in world.proving_files_that_were_absent_from_the_export),
                                    "states_of_the_proving_files_in_the_export": states_in_the_export,
                                    "the_dry_runs_of_make_show_the_commands_that_the_readme_promises": True}


# ================================================================================================================================================ check 3: the build

def check_3_make_build_in_the_export_or_raise(evidence: Dict[str, Any], world: TheWorldOfTheRun) -> None:
  require(world.export_root is not None, "check 3 ran before the export was made")
  outcome = run_a_command_in_the_export(world, "make_build", ["make", "build"], SECONDS_ALLOWED_FOR_THE_BUILD, SECONDS_WITHOUT_CPU_PROGRESS_ALLOWED_DURING_THE_BUILD)
  require(outcome.exit_status == 0 and "BUILD OK" in outcome.text_of_standard_output_and_error, f"`make build` in the export exited with {outcome.exit_status}: {outcome.text_of_standard_output_and_error[-1500:]}")
  for marker in (".venv312/.airs_requirements_installed_marker", ".venv39/.airs_requirements_installed_marker", "node_modules/.airs_npm_ci_marker"):
    require((world.export_root / marker).is_file(), f"the marker {marker} is missing after `make build`")
  world.seconds_by_step["make_build"] = round(outcome.seconds, 1)
  evidence["check_3_make_build"] = {"seconds": world.seconds_by_step["make_build"], "markers_present": True}


# ================================================================================================================================================ checks 4 and 7: make test

def run_make_test_in_the_export_and_compare_it_with_the_oracle(world: TheWorldOfTheRun, label: str) -> Tuple[ParsedOutputOfTheRegressionRunner, Dict[str, ExpectedTreatmentOfOneGate], OutcomeOfACommandInTheExport]:
  require(world.export_root is not None, f"{label}: `make test` was to be run before the export was made")
  expected = work_out_what_the_runner_must_do_with_each_gate_of_a_tree(world.export_root, the_runner_is_told_to_include_the_slow_gates=False)
  outcome = run_a_command_in_the_export(world, label, ["make", "test"], SECONDS_ALLOWED_FOR_ONE_RUN_OF_THE_TESTS, SECONDS_WITHOUT_CPU_PROGRESS_ALLOWED_DURING_THE_TESTS)
  parsed = parse_the_output_of_the_regression_runner(outcome.text_of_standard_output_and_error)
  problems = compare_a_run_of_the_runner_with_what_was_expected(parsed, expected, outcome.exit_status)
  if problems:
    logs_of_the_gates_in_the_export = world.export_root / "build" / "gate_logs"
    for gate_file_name, verdict in parsed.verdict_by_gate_file_name.items():
      log_path = logs_of_the_gates_in_the_export / (gate_file_name + ".log")
      if verdict == "FAIL" and log_path.is_file():
        shutil.copyfile(log_path, DIRECTORY_FOR_THE_LOGS_THAT_STAY / (label + "__" + gate_file_name + ".log"))
  require(problems == [], f"`make test` in the export ({label}) is not what the oracle says (the logs of the failing gates are in {DIRECTORY_FOR_THE_LOGS_THAT_STAY}):\n  " + "\n  ".join(problems[:20]))
  return parsed, expected, outcome


def describe_the_run_of_the_tests_for_the_evidence(parsed: ParsedOutputOfTheRegressionRunner, expected: Dict[str, ExpectedTreatmentOfOneGate], outcome: OutcomeOfACommandInTheExport) -> Dict[str, Any]:
  return {"seconds": round(outcome.seconds, 1), "tally_of_passed_and_failed_and_skipped": list(parsed.tally_of_passed_and_failed_and_skipped or ()),
          "gates_that_passed": sorted(name for name, verdict in parsed.verdict_by_gate_file_name.items() if verdict == "PASS"),
          "gates_skipped_because_they_are_tagged_slow": sorted(name for name, treatment in expected.items() if treatment.reason_of_a_skip == REASON_OF_A_SKIP_BECAUSE_THE_GATE_IS_TAGGED_SLOW),
          "gates_skipped_for_missing_files_with_the_files": {name: list(treatment.files_that_a_skip_must_name) for name, treatment in sorted(expected.items()) if treatment.reason_of_a_skip == REASON_OF_A_SKIP_BECAUSE_FILES_ARE_MISSING}}


def check_4_make_test_without_the_proving_keys_or_raise(evidence: Dict[str, Any], world: TheWorldOfTheRun) -> None:
  parsed, expected, outcome = run_make_test_in_the_export_and_compare_it_with_the_oracle(world, "make_test_without_the_proving_keys")
  world.parsed_output_of_the_run_without_keys = parsed
  world.seconds_by_step["make_test_without_the_proving_keys"] = round(outcome.seconds, 1)
  gates_skipped_only_for_want_of_proving_files = list_the_gates_that_a_run_skipped_only_for_want_of_proving_files(parsed)
  require(len(gates_skipped_only_for_want_of_proving_files) >= 1, "no gate is skipped for want of proving files only, so the step with the keys would show nothing")
  require(gates_skipped_only_for_want_of_proving_files == sorted(name for name, treatment in expected.items() if treatment.reason_of_a_skip == REASON_OF_A_SKIP_BECAUSE_FILES_ARE_MISSING
                                                                 and all(path_text.startswith("parameters/") and path_text.endswith(SUFFIXES_OF_THE_PROVING_FILES) for path_text in treatment.files_that_a_skip_must_name)),
          "the gates that the output shows skipped for want of proving files only are not those that the oracle names")
  require(sum(1 for verdict in parsed.verdict_by_gate_file_name.values() if verdict == "PASS") >= 1, "no gate passed")
  facts = describe_the_run_of_the_tests_for_the_evidence(parsed, expected, outcome)
  facts["gates_skipped_only_for_want_of_proving_files"] = gates_skipped_only_for_want_of_proving_files
  evidence["check_4_make_test_without_the_proving_keys"] = facts


# ================================================================================================================================================ check 5: the damaged assets

def make_the_fetch_arguments_of_make(world: TheWorldOfTheRun, only_this_parameter_directory: Optional[str]) -> List[str]:
  require(world.server is not None, "the arguments of `make parameters` were asked for before the server of the gate was started")
  arguments = [f"FETCH_TOOL_EXTRA_OPTIONS=--base-url {world.server.base_url} --allow-an-insecure-test-server"]
  if only_this_parameter_directory is not None:
    arguments.append(f"PARAMETER_DIRECTORIES_TO_FETCH={only_this_parameter_directory}")
  return arguments


def start_the_server_of_the_gate_over_the_assets_of_this_tree(world: TheWorldOfTheRun) -> None:
  require(world.directory_that_holds_the_export_and_the_assets is not None, "the server of the gate was to be started before the directories of the run were made")
  world.directory_of_the_assets = world.directory_that_holds_the_export_and_the_assets / "assets_prepared_by_the_fetch_tool"
  started_at = time.monotonic()
  completed = subprocess.run([sys.executable, str(PROJECT_ROOT / "tools" / "fetch_the_proving_keys_of_the_circuits_from_the_release_assets.py"), "--prepare-assets-directory", str(world.directory_of_the_assets)],
                             cwd=str(PROJECT_ROOT), capture_output=True, text=True, timeout=SECONDS_ALLOWED_FOR_THE_FETCH)
  require(completed.returncode == 0, f"the fetch tool could not prepare the assets from this tree (exit {completed.returncode}): {(completed.stdout + completed.stderr)[-800:]}")
  world.seconds_by_step["prepare_the_assets"] = round(time.monotonic() - started_at, 1)
  world.server = RunningServerOfTheGate(world.directory_of_the_assets)


def check_5_damaged_assets_are_refused_through_make_or_raise(evidence: Dict[str, Any], world: TheWorldOfTheRun) -> None:
  require(world.export_root is not None, "check 5 ran before the export was made")
  start_the_server_of_the_gate_over_the_assets_of_this_tree(world)
  require(world.server is not None, "the server of the gate was not started")
  absent_entries_that_are_alone_in_their_parameter_directory = [entry for entry in world.proving_files_that_were_absent_from_the_export
                                                                if len([other for other in world.proving_files_that_were_absent_from_the_export if other.parameter_directory_name == entry.parameter_directory_name]) == 1]
  require(absent_entries_that_are_alone_in_their_parameter_directory, "no absent proving file is alone in its parameter directory, so no damage can be tested with one request (a 404 lets the tool go on with the next file of the directory)")
  smallest_absent_entry = sorted(absent_entries_that_are_alone_in_their_parameter_directory, key=lambda entry: (entry.recorded_size_in_bytes, entry.file_name))[0]
  facts: Dict[str, Any] = {"the_proving_file_that_the_server_damages": smallest_absent_entry.parameter_directory_name + "/" + smallest_absent_entry.file_name, "its_size_in_bytes": smallest_absent_entry.recorded_size_in_bytes, "damages": {}}
  for name_of_the_damage, (exit_status_of_the_tool, texts_that_the_refusal_must_hold) in WHAT_THE_FETCH_ROUTE_MUST_DO_FOR_EACH_DAMAGE.items():
    world.server.behaviour.set_the_behaviour(name_of_the_damage, smallest_absent_entry.file_name)
    world.server.behaviour.forget_what_was_asked_for()
    outcome = run_a_command_in_the_export(world, "make_parameters_with_a_server_that_gives_" + name_of_the_damage,
                                          ["make", "parameters"] + make_the_fetch_arguments_of_make(world, smallest_absent_entry.parameter_directory_name),
                                          SECONDS_ALLOWED_FOR_THE_FETCH, SECONDS_WITHOUT_CPU_PROGRESS_ALLOWED_DURING_THE_FETCH)
    text = outcome.text_of_standard_output_and_error
    parts_left = sorted(str(path.relative_to(world.export_root)) for path in (world.export_root / "parameters").rglob("*.part"))
    names_asked_for, damaged_answers_sent = world.server.behaviour.read_what_was_asked_for()
    check_outcome = run_a_command_in_the_export(world, "make_parameters_check_after_" + name_of_the_damage,
                                                ["make", "parameters-check", f"PARAMETER_DIRECTORIES_TO_FETCH={smallest_absent_entry.parameter_directory_name}"], SECONDS_ALLOWED_FOR_A_DRY_RUN_OF_MAKE, SECONDS_ALLOWED_FOR_A_DRY_RUN_OF_MAKE)
    seen = WhatWasSeenWhenTheServerDamagedAnAsset(
      exit_status_of_make_parameters=outcome.exit_status, exit_status_that_make_names_for_the_failed_recipe=read_the_exit_status_that_make_names_for_a_failed_recipe(text), text_of_make_parameters=text,
      state_of_the_proving_file_afterwards=find_the_state_of_a_proving_file(smallest_absent_entry), half_written_files_left=parts_left, names_of_the_assets_that_the_server_was_asked_for=names_asked_for,
      number_of_damaged_answers_that_the_server_sent=damaged_answers_sent, exit_status_of_make_parameters_check=check_outcome.exit_status, text_of_make_parameters_check=check_outcome.text_of_standard_output_and_error)
    problems = find_the_problems_in_what_was_seen_when_the_server_damaged_an_asset(name_of_the_damage, seen, smallest_absent_entry.file_name, smallest_absent_entry.parameter_directory_name)
    require(problems == [], f"{name_of_the_damage}: {problems}; the output of `make parameters` ends: {text[-700:]}; the output of `make parameters-check` ends: {check_outcome.text_of_standard_output_and_error[-500:]}")
    facts["damages"][name_of_the_damage] = {"status_of_the_fetch_tool_named_by_make": exit_status_of_the_tool, "words_that_the_refusal_holds": list(texts_that_the_refusal_must_hold)}
  evidence["check_5_damaged_assets_are_refused_through_make"] = facts


# ================================================================================================================================================ check 6: the fetch

def check_6_make_parameters_fetches_the_keys_or_raise(evidence: Dict[str, Any], world: TheWorldOfTheRun) -> None:
  require(world.export_root is not None and world.server is not None, "check 6 ran before the export was made or before the server of the gate was started")
  world.server.behaviour.set_the_behaviour(NAME_OF_A_FAITHFUL_SERVER, None)
  world.server.behaviour.forget_what_was_asked_for()
  outcome = run_a_command_in_the_export(world, "make_parameters", ["make", "parameters"] + make_the_fetch_arguments_of_make(world, None), SECONDS_ALLOWED_FOR_THE_FETCH, SECONDS_WITHOUT_CPU_PROGRESS_ALLOWED_DURING_THE_FETCH)
  world.seconds_by_step["make_parameters"] = round(outcome.seconds, 1)
  names_asked_for, damaged_answers_sent = world.server.behaviour.read_what_was_asked_for()
  names_that_had_to_be_fetched = sorted(entry.file_name for entry in world.proving_files_that_were_absent_from_the_export)
  states_after_the_fetch: Dict[str, str] = {}
  for entry in world.proving_file_entries_of_the_export:
    states_after_the_fetch[entry.parameter_directory_name + "/" + entry.file_name] = find_the_state_of_a_proving_file(entry)
  parts_left = sorted(str(path.relative_to(world.export_root)) for path in (world.export_root / "parameters").rglob("*.part"))
  world.server.behaviour.forget_what_was_asked_for()
  second = run_a_command_in_the_export(world, "make_parameters_again", ["make", "parameters"] + make_the_fetch_arguments_of_make(world, None), SECONDS_ALLOWED_FOR_THE_FETCH, SECONDS_WITHOUT_CPU_PROGRESS_ALLOWED_DURING_THE_FETCH)
  names_asked_for_the_second_time, _ = world.server.behaviour.read_what_was_asked_for()
  checked = run_a_command_in_the_export(world, "make_parameters_check", ["make", "parameters-check"], SECONDS_ALLOWED_FOR_A_DRY_RUN_OF_MAKE, SECONDS_ALLOWED_FOR_A_DRY_RUN_OF_MAKE)
  seen = WhatWasSeenWhenTheKeysWereFetched(
    exit_status_of_the_first_fetch=outcome.exit_status, names_of_the_assets_that_the_first_fetch_asked_for=names_asked_for, number_of_damaged_answers_during_the_first_fetch=damaged_answers_sent,
    states_of_the_proving_files_afterwards=states_after_the_fetch, half_written_files_left=parts_left, exit_status_of_the_second_fetch=second.exit_status,
    names_of_the_assets_that_the_second_fetch_asked_for=names_asked_for_the_second_time, exit_status_of_the_check=checked.exit_status, text_of_the_check=checked.text_of_standard_output_and_error)
  problems = find_the_problems_in_what_was_seen_when_the_keys_were_fetched(seen, names_that_had_to_be_fetched)
  require(problems == [], f"{problems}; the output of the first `make parameters` ends: {outcome.text_of_standard_output_and_error[-1500:]}; of the second: {second.text_of_standard_output_and_error[-800:]}; "
                          f"of `make parameters-check`: {checked.text_of_standard_output_and_error[-500:]}")
  evidence["check_6_make_parameters_fetches_the_keys"] = {"seconds": world.seconds_by_step["make_parameters"], "assets_that_the_server_was_asked_for": sorted(names_asked_for),
                                                         "sizes_in_bytes_of_the_files_fetched": {entry.file_name: entry.recorded_size_in_bytes for entry in world.proving_files_that_were_absent_from_the_export},
                                                         "every_proving_file_equals_its_record_read_by_the_gate": True, "a_second_fetch_makes_no_request": True}


# ================================================================================================================================================ check 7: make test with the keys

def check_7_make_test_with_the_proving_keys_or_raise(evidence: Dict[str, Any], world: TheWorldOfTheRun) -> None:
  require(world.parsed_output_of_the_run_without_keys is not None, "check 7 ran before check 4 had read the output of `make test` without the keys")
  parsed, expected, outcome = run_make_test_in_the_export_and_compare_it_with_the_oracle(world, "make_test_with_the_proving_keys")
  world.seconds_by_step["make_test_with_the_proving_keys"] = round(outcome.seconds, 1)
  passed_before = sorted(name for name, verdict in world.parsed_output_of_the_run_without_keys.verdict_by_gate_file_name.items() if verdict == "PASS")
  passed_now = sorted(name for name, verdict in parsed.verdict_by_gate_file_name.items() if verdict == "PASS")
  skipped_before_for_want_of_proving_files_only = list_the_gates_that_a_run_skipped_only_for_want_of_proving_files(world.parsed_output_of_the_run_without_keys)
  problems = find_the_problems_in_what_changed_between_the_two_runs_of_the_tests(passed_before, passed_now, skipped_before_for_want_of_proving_files_only)
  require(problems == [], f"the run with the keys is not what the run without them lets us expect: {problems}")
  facts = describe_the_run_of_the_tests_for_the_evidence(parsed, expected, outcome)
  facts["gates_that_ran_only_because_the_keys_are_there"] = sorted(set(passed_now) - set(passed_before))
  # the last command of the README's "Try it": `make demo`, the R8 worked example with its three real proofs, which needs the R8 key that `make parameters` fetched
  require(world.export_root is not None, "check 7 ran before the export was made")
  demonstration_outcome = run_a_command_in_the_export(world, "make_demo", ["make", "demo"], SECONDS_ALLOWED_FOR_THE_DEMONSTRATION_OF_MAKE_DEMO, SECONDS_WITHOUT_CPU_PROGRESS_ALLOWED_DURING_THE_DEMONSTRATION_OF_MAKE_DEMO)
  world.seconds_by_step["make_demo"] = round(demonstration_outcome.seconds, 1)
  transcript_path = world.export_root / RELATIVE_PATH_OF_THE_TRANSCRIPT_THAT_MAKE_DEMO_WRITES
  transcript_text = transcript_path.read_text(encoding="utf-8") if transcript_path.is_file() else None
  problems_of_the_demonstration = find_the_problems_in_what_was_seen_when_make_demo_ran(WhatWasSeenWhenMakeDemoRan(demonstration_outcome.exit_status, demonstration_outcome.text_of_standard_output_and_error, transcript_text))
  require(problems_of_the_demonstration == [], f"`make demo` in the export is not what the README promises: {problems_of_the_demonstration}; its output ends: {demonstration_outcome.text_of_standard_output_and_error[-1500:]}")
  facts["make_demo"] = {"seconds": world.seconds_by_step["make_demo"], "exit_status": demonstration_outcome.exit_status, "the_transcript_was_written_and_has_the_format_of_the_demonstration": True}
  evidence["check_7_make_test_with_the_proving_keys"] = facts


# ================================================================================================================================================ check 8: nothing is left

def find_the_processes_that_hold_a_directory(directory: Path) -> List[str]:
  holders: List[str] = []
  text_of_the_directory = str(directory)
  for process_directory in Path("/proc").iterdir():
    if not process_directory.name.isdigit() or int(process_directory.name) == os.getpid():
      continue
    try:
      command_line = (process_directory / "cmdline").read_bytes().replace(b"\x00", b" ").decode("utf-8", "replace")
      working_directory = os.readlink(process_directory / "cwd")
    except OSError:
      continue
    if text_of_the_directory in command_line or working_directory.startswith(text_of_the_directory):
      holders.append(f"{process_directory.name}: {command_line[:120]}")
  return holders


def check_8_nothing_is_left_and_the_tree_under_test_is_unchanged_or_raise(evidence: Dict[str, Any], world: TheWorldOfTheRun) -> None:
  require(world.export_root is not None and world.server is not None and world.directory_that_holds_the_export_and_the_assets is not None, "check 8 ran before the export was made or before the server of the gate was started")
  port_of_the_server = world.server.port
  world.server.close()
  world.server = None
  refused = False
  try:
    with socket.create_connection(("127.0.0.1", port_of_the_server), timeout=5):
      pass
  except OSError:
    refused = True
  require(refused, "the server of the gate still accepts a connection")
  holders = find_the_processes_that_hold_a_directory(world.directory_that_holds_the_export_and_the_assets)
  require(holders == [], f"processes still hold the export: {holders}")
  require(list_the_files_of_a_tree_with_their_sizes(PROJECT_ROOT / "parameters") == world.files_of_the_tree_under_test_before_the_run, "the parameters/ of the tree under test changed during the run")
  ledger_of_make_release = PROJECT_ROOT / RELATIVE_PATH_OF_THE_LEDGER_OF_MAKE_RELEASE
  ledger_hash_now = sha256_hexadecimal_of_a_file(ledger_of_make_release) if ledger_of_make_release.is_file() else "NO LEDGER"
  require(ledger_hash_now == world.hash_of_the_ledger_of_make_release_before_the_run, "the ledger of `make release` changed during the run")
  evidence["check_8_nothing_is_left"] = {"the_server_refuses_connections_after_the_run": True, "no_process_holds_the_export": True, "parameters_of_the_tree_under_test_unchanged": True, "ledger_of_make_release_unchanged": True}


# ================================================================================================================================================ the list of the checks

CHECKS = [
  ("the controls", lambda evidence, world: print_the_check(1, "the comparison functions and the server refuse what they must", check_1_the_comparison_functions_and_the_server_refuse_what_they_must_or_raise, evidence, world)),
  ("the export", lambda evidence, world: print_the_check(2, "the export of the release files is what a stranger gets", check_2_the_export_is_what_a_stranger_gets_or_raise, evidence, world)),
  ("make build", lambda evidence, world: print_the_check(3, "`make build` in the export", check_3_make_build_in_the_export_or_raise, evidence, world)),
  ("make test without the keys", lambda evidence, world: print_the_check(4, "`make test` in the export without the proving keys", check_4_make_test_without_the_proving_keys_or_raise, evidence, world)),
  ("damaged assets", lambda evidence, world: print_the_check(5, "a damaged asset is refused through `make parameters`", check_5_damaged_assets_are_refused_through_make_or_raise, evidence, world)),
  ("make parameters", lambda evidence, world: print_the_check(6, "`make parameters` fetches the keys from the server of the gate", check_6_make_parameters_fetches_the_keys_or_raise, evidence, world)),
  ("make test with the keys", lambda evidence, world: print_the_check(7, "`make test` in the export with the proving keys, and then `make demo`", check_7_make_test_with_the_proving_keys_or_raise, evidence, world)),
  ("nothing left", lambda evidence, world: print_the_check(8, "nothing is left and the tree under test is unchanged", check_8_nothing_is_left_and_the_tree_under_test_is_unchanged_or_raise, evidence, world))]
if len(CHECKS) != NUMBER_OF_CHECKS:
  raise AssertionError("NUMBER_OF_CHECKS must be the number of checks in CHECKS")


def print_the_check(number: int, label: str, check_function: Callable[[Dict[str, Any], TheWorldOfTheRun], None], evidence: Dict[str, Any], world: TheWorldOfTheRun) -> None:
  print(f"[{number}/{NUMBER_OF_CHECKS}] {label} ...", flush=True)
  started_at = time.monotonic()
  check_function(evidence, world)
  print(f"      PASS ({time.monotonic() - started_at:.1f} s)", flush=True)


def main() -> None:
  started_at = time.monotonic()
  print("=== Phase 8 gate C8.5A: A CLEAN EXPORT OF THE RELEASE BUILDS, PASSES ITS GATES, FETCHES ITS KEYS FROM A SERVER OF THE GATE AND PASSES THE GATES THAT NEED THEM ===", flush=True)
  evidence: Dict[str, Any] = {"written_by_gate": Path(__file__).name}
  world = build_shared_material()
  try:
    for _description, check in CHECKS:
      check(evidence, world)
  except BaseException:
    world.some_check_failed = True
    if world.directory_that_holds_the_export_and_the_assets is not None:
      print(f"A CHECK FAILED: the export stays at {world.directory_that_holds_the_export_and_the_assets} (the logs of the commands are in {DIRECTORY_FOR_THE_LOGS_THAT_STAY}); remove it by hand when it has been looked at", flush=True)
    raise
  finally:
    world.remove_what_the_run_made(keep_the_export_for_a_person_to_look_at=world.some_check_failed)
  evidence["gate_seconds"] = round(time.monotonic() - started_at, 1)
  evidence["seconds_by_step"] = world.seconds_by_step
  toolchain.write_evidence_json("phase_c8_5a_clean_export_build_test_fetch_test", evidence)
  print()
  print(f"=== ALL PHASE 8 CLEAN EXPORT BUILD, TEST AND FETCH (C8.5A) CHECKS PASS === ({evidence['gate_seconds']} s)")


if __name__ == "__main__":
  main()
