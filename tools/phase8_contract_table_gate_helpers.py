"""Helpers of gate C8.9 (the repository contract status table). Three parts:

(1) THE GATE'S OWN READING of the evidence (a second implementation, written differently from tools/write_the_repository_contract_status_table.py: the syntax tree of each gate file instead of a regular
    expression, `datetime` instead of `calendar`, `Path.rglob` instead of `os.walk`, its own hashing of the files that a mutation record names). From it the gate derives, row by row, the status that
    the table must have.
(2) THE GATE'S OWN CHECKER of the two table files (`check_the_two_table_files_or_fail`): shape, closed list of statuses, the rules between a status and the lists of a row, the numbers, the facts
    re-read from the evidence files, the Markdown against the JSON.
(3) A SMALL PLANTED PROJECT (three stub gates, their evidence, one mutation record, a 27-row map, a licence report) on which the tool is run once without damage and then once for each planted
    damage, and the answers that the tool must give.

Nothing here writes into the repository; the planted projects live in temporary directories that the gate makes and removes.
"""
from __future__ import annotations

import ast
import copy
import datetime
import fnmatch
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent

RELATIVE_PATH_OF_THE_TOOL = "tools/write_the_repository_contract_status_table.py"
RELATIVE_PATH_OF_THE_EVIDENCE_MAP = "docs/repository_contract_evidence_map.json"
RELATIVE_PATH_OF_THE_JSON_TABLE = "docs/REPOSITORY_CONTRACT_STATUS.json"
RELATIVE_PATH_OF_THE_MARKDOWN_TABLE = "docs/REPOSITORY_CONTRACT_STATUS.md"
RELATIVE_PATH_OF_THE_LICENCE_REPORT = "docs/DEPENDENCY_LICENCE_REPORT.json"
FILE_NAME_OF_THE_TOOL_THAT_JUDGES_MUTATION_RECORDS = "report_which_mutation_evidence_still_describes_the_current_files.py"
FILE_NAME_OF_THE_JSON_TABLE = "REPOSITORY_CONTRACT_STATUS.json"
FILE_NAME_OF_THE_MARKDOWN_TABLE = "REPOSITORY_CONTRACT_STATUS.md"
FILE_NAME_OF_THE_CONTRACT = "draft-drake-agent-identity-privacy-00_REPO_CONTRACT.md"
FORMAT_NAME_OF_THE_TABLE = "airs-zkpr-contract-status-table-v1"
FORMAT_NAME_OF_THE_EVIDENCE_MAP = "airs-zkpr-contract-evidence-map-v1"
THE_CLOSED_LIST_OF_STATUS_VALUES = ("MET", "READY", "PARTIAL", "NOT MET")
NUMBER_OF_ROWS_OF_THE_CONTRACT = 27
# The two rows whose claim only the human can make true (the repository is public; the packages are published): no tool may say MET for them.
ROWS_WHOSE_CLAIM_ONLY_THE_HUMAN_CAN_MAKE_TRUE = ("RC-01", "RC-17")
ROW_OF_THE_LICENCE_SENTENCE = "RC-18"
NAMES_OF_THE_DIRECTORIES_WHOSE_FILES_A_GATE_COULD_SEE = ("python", "tools", "recipes", "javascript", "spec", "circuits")
# Typed here again (the tool holds its own copy): files that no gate runs. The mutation report ignores the first three; plain evidence also ignores the fourth.
PATTERNS_OF_THE_FILES_THAT_THE_MUTATION_REPORT_IGNORES = ("tools/mutation_checks_of_*", "tools/report_which_mutation_evidence_*", "tools/scratch_*")
PATTERNS_OF_THE_FILES_THAT_NO_GATE_RUNS = PATTERNS_OF_THE_FILES_THAT_THE_MUTATION_REPORT_IGNORES + ("tools/mutation_definitions_of_*",)
PATTERNS_OF_THE_TOKENS_THAT_MAY_HOLD_TWO_OR_MORE_DIGITS_IN_A_TYPED_SENTENCE = (r"RC-\d\d", r"F\d\d", r"RFC \d+", r"SHA-\d+", r"RSA-\d+", r"P-\d+", r"[A-Z]\d\.\d+", r"R\d+")
KEYS_OF_ONE_ROW_OF_THE_TABLE = (
    "rc", "status", "status_sentence", "problems_with_the_evidence", "claim_as_the_contract_states_it", "evidence_asked_for_by_the_contract", "gates", "named_tests", "facts",
    "what_is_the_humans_to_do", "what_the_repository_does_not_do_yet", "notes")
KEYS_OF_ONE_GATE_OF_A_ROW_OF_THE_TABLE = (
    "gate_identifier", "gate_file", "number_of_checks", "evidence_file", "evidence_is_present", "evidence_holds_a_time_of_writing", "evidence_is_newer_than_every_file_the_gate_could_see",
    "newest_file_that_the_evidence_does_not_cover", "mutation_records")
KEYS_OF_THE_TABLE = (
    "format", "what_this_table_is", "what_the_statuses_mean", "how_the_evidence_is_judged", "what_this_table_does_not_show", "sha256_hexadecimal_of_the_evidence_map",
    "number_of_rows_with_each_status", "rows")
# What the contract's evidence column asks for, typed here from the contract (read by a person; the table is checked against it): the exact number of named tests that some rows must show, and
# for every row below, the words that the names of its named tests together must hold.
EXACT_NUMBER_OF_NAMED_TESTS_THAT_THE_CONTRACT_ASKS_FOR_BY_ROW = {"RC-21": 7, "RC-22": 4, "RC-23": 7, "RC-25": 4}
WORDS_THAT_THE_NAMES_OF_THE_NAMED_TESTS_OF_EACH_ROW_MUST_HOLD = {
    "RC-03": ("(a) to (d)", "another"),
    "RC-08": ("one member short",),
    "RC-09": ("no API",),
    "RC-13": ("extra test 1", "extra test 2", "extra test 3"),
    "RC-14": ("second entry",),
    "RC-15": ("RFC 4231",),
    "RC-19": ("two lists",),
    "RC-20": ("maximum root age",),
    "RC-21": ("rule 1", "rule 2", "rule 3", "rule 4", "rule 5", "rule 7", "simultaneous"),
    "RC-22": ("another issuer's scope", "second active mark", "expired", "marks only"),
    "RC-23": ("(a)", "(b)", "(c)", "(d)", "(e)", "(f)", "(g)"),
    "RC-25": ("test 1", "test 2", "test 3", "test 4"),
}
MINIMUM_NUMBER_OF_CHARACTERS_OF_THE_TEXT_THAT_FINDS_A_NAMED_TEST_IN_A_GATE_FILE = 8
# Rows whose claim the repository does not fully make true, by a decision of the people who built it (DECISIONS F64 and F65, PHASE_GATES C4.5): the map must keep saying what is not done, whatever the
# evidence. RC-12: Appendix A of the draft has two differences (D1, D2) that need the author's decision. RC-16: a YubiKey and the Secure Enclave cannot seal, because their signatures are not deterministic.
ROWS_THAT_MUST_SHOW_WHAT_THE_REPOSITORY_DOES_NOT_DO_YET = ("RC-12", "RC-16")
# The rows whose claim is a number of cases that the two languages ran, and how many facts the map must read for each.
NUMBER_OF_FACTS_THAT_THE_MAP_MUST_READ_FROM_THE_EVIDENCE_BY_ROW = {"RC-04": 2, "RC-24": 1}
# The sentence that each kind of row must carry (typed here from what a reader of the table is told; the tool holds its own copy and the two must agree).
SENTENCE_OF_A_NOT_MET_ROW_WHOSE_GATES_HAVE_NO_EVIDENCE = "no gate of this row has an evidence file"
SENTENCE_OF_A_PARTIAL_ROW_WHOSE_EVIDENCE_HAS_A_PROBLEM = "the evidence is incomplete or not current"
SENTENCE_OF_A_PARTIAL_ROW_WITH_CURRENT_EVIDENCE_AND_WORK_LEFT_UNDONE = "the gates have current evidence, and the repository does not yet do everything that the claim names"
SENTENCE_OF_A_READY_ROW = "the gates have current evidence; what is left is the human's act"
SENTENCE_OF_A_MET_ROW = "every gate of this row has its evidence file, newer than every file it could see, and every mutation record of these gates is current"


def write_the_sentence_of_the_licence_row(status_text_of_the_licence_report: str) -> str:
  return (f"the licence report (gate C8.7) says: {status_text_of_the_licence_report}; the licence of this repository was chosen by the human, and whether every dependency licence is compatible with it "
          f"is for a person who is qualified to judge licences")


def require(condition: bool, message: str) -> None:
  if not condition:
    raise AssertionError(message)


# ------------------------------------------------------------------------------------------------------------------------------------------------------------------ reading files
def read_strict_json_text_or_fail(text: str, what_the_text_is: str) -> Any:
  def refuse_an_object_that_repeats_a_member_name(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    made: Dict[str, Any] = {}
    for member_name, member_value in pairs:
      if member_name in made:
        raise ValueError(f"the member name {member_name!r} appears twice in one object")
      made[member_name] = member_value
    return made
  try:
    return json.loads(text, object_pairs_hook=refuse_an_object_that_repeats_a_member_name)
  except ValueError as error:
    raise AssertionError(f"{what_the_text_is} is not strict JSON: {error}")


def read_strict_json_file_or_fail(path: Path, what_the_file_is: str) -> Any:
  require(path.is_file(), f"{what_the_file_is} is missing: {path}")
  return read_strict_json_text_or_fail(path.read_text(encoding="utf-8"), what_the_file_is)


def find_the_contract_rows_or_none(project_root: Path) -> Optional[Dict[str, Tuple[str, str]]]:
  """The claim and the evidence column of each row RC-01..RC-27 of the contract, or None when the contract file is not in a parent directory (a clean export has none)."""
  for parent in list(project_root.parents)[:6]:
    candidate = parent / FILE_NAME_OF_THE_CONTRACT
    if candidate.is_file():
      rows: Dict[str, Tuple[str, str]] = {}
      for line in candidate.read_text(encoding="utf-8").split("\n"):
        if re.match(r"^\| RC-\d\d \| ", line):
          parts = line[2:-2].split(" | ")
          require(len(parts) == 4, f"the contract row {parts[0]} does not split into four parts")
          rows[parts[0]] = (parts[2], parts[3])
      require(len(rows) == NUMBER_OF_ROWS_OF_THE_CONTRACT, f"the contract file holds {len(rows)} rows RC-nn, not {NUMBER_OF_ROWS_OF_THE_CONTRACT}")
      return rows
  return None


def write_the_gate_identifier_of_a_gate_name_prefix(prefix: str) -> str:
  matched = re.match(r"^gate_([a-z]+)([0-9]+)_([0-9]+)_$", prefix)
  require(matched is not None, f"{prefix!r} is not the name prefix of a gate file (like gate_c2_5_)")
  return f"{matched.group(1).upper()}{matched.group(2)}.{matched.group(3)}"


def find_the_one_gate_file_of_a_name_prefix_or_fail(project_root: Path, prefix: str) -> Path:
  found = sorted(path for path in (project_root / "gates").iterdir() if path.name.startswith(prefix) and path.suffix == ".py")
  require(len(found) == 1, f"the gate name prefix {prefix!r} must name exactly one file of gates/; it names {[path.name for path in found]}")
  return found[0]


# ------------------------------------------------------------------------------------------------------------------------------------------------------------------ what a gate file says, read from its syntax tree
def read_what_a_gate_file_says_from_its_syntax_tree(gate_path: Path) -> Dict[str, Any]:
  source_text = gate_path.read_text(encoding="utf-8")
  tree = ast.parse(source_text)
  parent_of = {child: parent for parent in ast.walk(tree) for child in ast.iter_child_nodes(parent)}
  calls_that_write_evidence: List[ast.Call] = []
  for node in ast.walk(tree):
    if isinstance(node, ast.Call):
      function = node.func
      called_name = function.attr if isinstance(function, ast.Attribute) else function.id if isinstance(function, ast.Name) else None
      if called_name == "write_evidence_json":
        calls_that_write_evidence.append(node)
  stems_of_the_evidence_files: List[str] = []
  calls_on_a_failure_path = 0
  calls_outside_the_function_main = 0
  for call in calls_that_write_evidence:
    if not (call.args and isinstance(call.args[0], ast.Constant) and isinstance(call.args[0].value, str)):
      continue  # a call whose file name is not a literal writes some other file (gate C2.10 writes its receipts so), not the evidence that the gate passed
    stems_of_the_evidence_files.append(call.args[0].value)
    child: ast.AST = call
    ancestor = parent_of.get(call)
    inside_a_handler_or_a_finally_block = False
    names_of_the_functions_around_the_call: List[str] = []
    while ancestor is not None:
      if isinstance(ancestor, ast.ExceptHandler):
        inside_a_handler_or_a_finally_block = True
      if isinstance(ancestor, ast.Try) and child in ancestor.finalbody:
        inside_a_handler_or_a_finally_block = True
      if isinstance(ancestor, ast.FunctionDef):
        names_of_the_functions_around_the_call.append(ancestor.name)
      child, ancestor = ancestor, parent_of.get(ancestor)
    if inside_a_handler_or_a_finally_block:
      calls_on_a_failure_path += 1
    if "main" not in names_of_the_functions_around_the_call:
      calls_outside_the_function_main += 1
  number_of_checks: Optional[int] = None
  for node in tree.body:
    target_names: List[str] = []
    value: Optional[ast.AST] = None
    if isinstance(node, ast.Assign):
      target_names = [target.id for target in node.targets if isinstance(target, ast.Name)]
      value = node.value
    elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
      target_names = [node.target.id]
      value = node.value
    if "NUMBER_OF_CHECKS" in target_names and isinstance(value, ast.Constant) and isinstance(value.value, int) and not isinstance(value.value, bool):
      number_of_checks = value.value
  return {
      "source_text": source_text,
      "number_of_calls_that_write_evidence": len(calls_that_write_evidence),
      "evidence_stems": stems_of_the_evidence_files,
      "calls_on_a_failure_path": calls_on_a_failure_path,
      "calls_outside_the_function_main": calls_outside_the_function_main,
      "number_of_checks": number_of_checks,
  }


# ------------------------------------------------------------------------------------------------------------------------------------------------------------------ times, files, hashes
def read_the_time_of_writing_in_seconds_or_none(evidence_content: Any) -> Optional[int]:
  if not isinstance(evidence_content, dict) or not isinstance(evidence_content.get("written_at_utc"), str):
    return None
  try:
    moment = datetime.datetime.strptime(evidence_content["written_at_utc"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)
  except ValueError:
    return None
  return int(moment.timestamp())


def list_the_files_of_the_directories_that_a_gate_could_see(project_root: Path, skip_the_node_modules_directories: bool) -> List[Tuple[str, Path]]:
  found: List[Tuple[str, Path]] = []
  for directory_name in NAMES_OF_THE_DIRECTORIES_WHOSE_FILES_A_GATE_COULD_SEE:
    for path in sorted((project_root / directory_name).rglob("*")):
      if not path.is_file() or "__pycache__" in path.parts or path.suffix == ".pyc":
        continue
      if skip_the_node_modules_directories and "node_modules" in path.parts:
        continue
      found.append((path.relative_to(project_root).as_posix(), path))
  return found


def is_matched_by_one_of_the_patterns(relative_path: str, patterns: Sequence[str]) -> bool:
  return any(fnmatch.fnmatch(relative_path, pattern) for pattern in patterns)


def read_the_world_of_the_project_for_the_oracle(project_root: Path) -> Dict[str, Any]:
  """What the oracle needs more than once: the files of the six directories, the newest time among those that a gate runs, the mutation records."""
  files_for_the_plain_evidence = list_the_files_of_the_directories_that_a_gate_could_see(project_root, True)
  newest_time, newest_path = 0.0, ""
  for relative_path, path in files_for_the_plain_evidence:
    if is_matched_by_one_of_the_patterns(relative_path, PATTERNS_OF_THE_FILES_THAT_NO_GATE_RUNS):
      continue
    modification_time = path.stat().st_mtime
    if modification_time > newest_time:
      newest_time, newest_path = modification_time, relative_path
  mutation_records: List[Tuple[str, Dict[str, Any]]] = []
  for path in sorted((project_root / "evidence").glob("phase_*_gate_mutation_checks.json")):
    record = read_strict_json_file_or_fail(path, f"the mutation record {path.name}")
    mutation_records.append((path.name, record))
  return {
      "files_for_the_mutation_report": [relative_path for relative_path, _ in list_the_files_of_the_directories_that_a_gate_could_see(project_root, False)],
      "newest_time_of_a_file_that_a_gate_runs": newest_time,
      "newest_path_of_a_file_that_a_gate_runs": newest_path,
      "mutation_records": mutation_records,
      "sha256_cache": {},
  }


def compute_the_sha256_of_a_file_with_a_cache(world: Dict[str, Any], path: Path) -> str:
  cache: Dict[Path, str] = world["sha256_cache"]
  if path not in cache:
    cache[path] = hashlib.sha256(path.read_bytes()).hexdigest()
  return cache[path]


def judge_a_mutation_record_with_the_gates_own_hashing(project_root: Path, world: Dict[str, Any], record: Dict[str, Any]) -> str:
  recorded = record.get("frozen_snapshot_sha256_by_relative_path")
  if recorded is None:
    return "NO RECORD"
  for relative_path, recorded_hash in recorded.items():
    if is_matched_by_one_of_the_patterns(relative_path, PATTERNS_OF_THE_FILES_THAT_THE_MUTATION_REPORT_IGNORES):
      continue
    path = project_root / relative_path
    if not path.is_file() or compute_the_sha256_of_a_file_with_a_cache(world, path) != recorded_hash:
      return "NOT CURRENT"
  for relative_path in world["files_for_the_mutation_report"]:
    if relative_path not in recorded and not is_matched_by_one_of_the_patterns(relative_path, PATTERNS_OF_THE_FILES_THAT_THE_MUTATION_REPORT_IGNORES):
      return "NOT CURRENT"
  return "CURRENT"


# ------------------------------------------------------------------------------------------------------------------------------------------------------------------ the oracle: the expected view of one gate and the expected status of one row
def read_the_expected_view_of_one_gate(project_root: Path, world: Dict[str, Any], prefix: str) -> Dict[str, Any]:
  gate_path = find_the_one_gate_file_of_a_name_prefix_or_fail(project_root, prefix)
  says = read_what_a_gate_file_says_from_its_syntax_tree(gate_path)
  require(len(says["evidence_stems"]) == 1,
          f"{gate_path.name} must write exactly one evidence file with a literal name; it has {len(says['evidence_stems'])} such calls ({says['number_of_calls_that_write_evidence']} calls of write_evidence_json in all)")
  evidence_path = project_root / "evidence" / f"{says['evidence_stems'][0]}.json"
  view: Dict[str, Any] = {
      "gate_identifier": write_the_gate_identifier_of_a_gate_name_prefix(prefix),
      "gate_file": gate_path.name,
      "number_of_checks": says["number_of_checks"],
      "evidence_file": evidence_path.name,
      "evidence_is_present": evidence_path.is_file(),
      "evidence_holds_a_time_of_writing": None,
      "evidence_is_newer_than_every_file_the_gate_could_see": None,
      "source_text_of_the_gate_file": says["source_text"],
      "calls_on_a_failure_path": says["calls_on_a_failure_path"],
      "calls_outside_the_function_main": says["calls_outside_the_function_main"],
      "mutation_records": [],
  }
  if view["evidence_is_present"]:
    evidence_content = read_strict_json_file_or_fail(evidence_path, f"the evidence file {evidence_path.name}")
    time_of_writing = read_the_time_of_writing_in_seconds_or_none(evidence_content)
    view["evidence_holds_a_time_of_writing"] = time_of_writing is not None
    newest_time = max(world["newest_time_of_a_file_that_a_gate_runs"], gate_path.stat().st_mtime)
    view["evidence_is_newer_than_every_file_the_gate_could_see"] = time_of_writing is not None and time_of_writing >= int(newest_time)
  for record_file_name, record in world["mutation_records"]:
    if record.get("gate") == gate_path.name:
      planted_defects = record.get("mutations")
      view["mutation_records"].append({"file": record_file_name, "verdict": judge_a_mutation_record_with_the_gates_own_hashing(project_root, world, record),
                                       "planted_defects": len(planted_defects) if isinstance(planted_defects, (list, dict)) else None})
  return view


def derive_the_expected_status_of_one_row(map_row: Dict[str, Any], views_of_the_gates: List[Dict[str, Any]], status_text_of_the_licence_report: Optional[str]) -> Tuple[str, List[str]]:
  """(status, the fragments that the sentences of the problems must hold). The rules are those of the docstring of the tool, written again here."""
  if map_row["the_licence_report_decides_the_status"]:
    require(status_text_of_the_licence_report is not None and status_text_of_the_licence_report.startswith("NOT MET"),
            "the licence report does not say NOT MET: this gate knows only that answer for the row of the licence sentence")
    return "NOT MET", []
  fragments_of_the_problems: List[str] = []
  number_of_gates_with_an_evidence_file = 0
  for view in views_of_the_gates:
    identifier = view["gate_identifier"]
    if not view["evidence_is_present"]:
      fragments_of_the_problems.append(f"gate {identifier} has no evidence file")
      continue
    number_of_gates_with_an_evidence_file += 1
    if not view["evidence_holds_a_time_of_writing"]:
      fragments_of_the_problems.append(f"of gate {identifier} holds no time of writing")
    elif not view["evidence_is_newer_than_every_file_the_gate_could_see"]:
      fragments_of_the_problems.append(f"the evidence of gate {identifier} is older than")
    for record in view["mutation_records"]:
      if record["verdict"] != "CURRENT":
        fragments_of_the_problems.append(f"the mutation record `{record['file']}` of gate {identifier} is {record['verdict']}")
  if fragments_of_the_problems:
    return ("NOT MET" if number_of_gates_with_an_evidence_file == 0 else "PARTIAL"), fragments_of_the_problems
  if map_row["what_the_repository_does_not_do_yet"]:
    return "PARTIAL", []
  if map_row["what_is_the_humans_to_do"]:
    return "READY", []
  return "MET", []


# ------------------------------------------------------------------------------------------------------------------------------------------------------------------ the evidence map, checked by the gate itself
def refuse_a_typed_sentence_that_holds_a_number_or_fail(sentence: str, where_the_sentence_is: str) -> None:
  without_the_allowed_tokens = sentence
  for pattern in PATTERNS_OF_THE_TOKENS_THAT_MAY_HOLD_TWO_OR_MORE_DIGITS_IN_A_TYPED_SENTENCE:
    without_the_allowed_tokens = re.sub(pattern, " ", without_the_allowed_tokens)
  found = re.findall(r"\d{2,}", without_the_allowed_tokens)
  require(not found, f"{where_the_sentence_is} holds the number {found[0] if found else ''}: every number of the table must come from an evidence file")


def check_the_evidence_map_or_fail(evidence_map: Any, contract_rows: Optional[Dict[str, Tuple[str, str]]]) -> None:
  require(isinstance(evidence_map, dict) and evidence_map.get("format") == FORMAT_NAME_OF_THE_EVIDENCE_MAP, f"the evidence map must be an object of the format {FORMAT_NAME_OF_THE_EVIDENCE_MAP!r}")
  rows = evidence_map.get("rows")
  require(isinstance(rows, list) and len(rows) == NUMBER_OF_ROWS_OF_THE_CONTRACT, f"the evidence map must hold {NUMBER_OF_ROWS_OF_THE_CONTRACT} rows")
  for position, row in enumerate(rows):
    rc = f"RC-{position + 1:02d}"
    require(isinstance(row, dict) and row.get("rc") == rc, f"row {position + 1} of the evidence map must be {rc}, once each, in order")
    for member_name in ("claim_as_the_contract_states_it", "evidence_asked_for_by_the_contract"):
      require(isinstance(row.get(member_name), str) and row[member_name].isascii() and row[member_name].strip(), f"{rc}: {member_name} must be plain ASCII text")
    if contract_rows is not None:
      require(row["claim_as_the_contract_states_it"] == contract_rows[rc][0], f"{rc}: the claim is not the contract's word for word")
      require(row["evidence_asked_for_by_the_contract"] == contract_rows[rc][1], f"{rc}: the evidence column is not the contract's word for word")
    for list_name in ("what_is_the_humans_to_do", "what_the_repository_does_not_do_yet", "notes"):
      require(isinstance(row.get(list_name), list), f"{rc}: {list_name} must be a list")
      for index, sentence in enumerate(row[list_name]):
        require(isinstance(sentence, str) and sentence.strip() and sentence.isascii(), f"{rc}: {list_name}[{index}] must be a plain ASCII sentence")
        refuse_a_typed_sentence_that_holds_a_number_or_fail(sentence, f"{rc}: {list_name}[{index}]")
    for named_test in row["named_tests"]:
      refuse_a_typed_sentence_that_holds_a_number_or_fail(named_test["name"], f"{rc}: the named test {named_test['name']!r}")
      require(named_test["gate"] in row["gates"], f"{rc}: the named test {named_test['name']!r} names a gate that is not one of the gates of the row")
      require(len(named_test["text_that_the_gate_file_must_hold"]) >= MINIMUM_NUMBER_OF_CHARACTERS_OF_THE_TEXT_THAT_FINDS_A_NAMED_TEST_IN_A_GATE_FILE,
              f"{rc}: the text that finds the named test {named_test['name']!r} is too short to mean anything")
    for fact in row["facts_read_from_evidence_files"]:
      refuse_a_typed_sentence_that_holds_a_number_or_fail(fact["label"], f"{rc}: the label of a fact")


def check_the_named_tests_the_facts_and_the_typed_expectations_of_the_map_or_fail(rows: List[Dict[str, Any]], project_root: Path) -> Dict[str, Any]:
  """What the contract asks for that the map must show: each named test is found by its text in the gate file that holds it; the exact number of named tests of RC-21, RC-22, RC-23, RC-25;
  the words that the names of the tests of twelve rows must hold; what is not done yet (RC-12, RC-16); the human's act (RC-01, RC-17); the one row that the licence report decides (RC-18); the
  facts that RC-04 and RC-24 read from the evidence files. Returns the number of named tests found and the rows that have them."""
  number_of_named_tests = 0
  for row in rows:
    names = [named_test["name"] for named_test in row["named_tests"]]
    for named_test in row["named_tests"]:
      gate_path = find_the_one_gate_file_of_a_name_prefix_or_fail(project_root, named_test["gate"])
      require(named_test["text_that_the_gate_file_must_hold"] in gate_path.read_text(encoding="utf-8"),
              f"{row['rc']}: the gate file {gate_path.name} does not hold the text {named_test['text_that_the_gate_file_must_hold']!r} of the named test {named_test['name']!r}")
      number_of_named_tests += 1
    if row["rc"] in EXACT_NUMBER_OF_NAMED_TESTS_THAT_THE_CONTRACT_ASKS_FOR_BY_ROW:
      require(len(names) == EXACT_NUMBER_OF_NAMED_TESTS_THAT_THE_CONTRACT_ASKS_FOR_BY_ROW[row["rc"]],
              f"{row['rc']}: the contract asks for {EXACT_NUMBER_OF_NAMED_TESTS_THAT_THE_CONTRACT_ASKS_FOR_BY_ROW[row['rc']]} named tests; the map has {len(names)}")
    for words in WORDS_THAT_THE_NAMES_OF_THE_NAMED_TESTS_OF_EACH_ROW_MUST_HOLD.get(row["rc"], ()):
      require(any(words in name for name in names), f"{row['rc']}: no named test says {words!r}: {names}")
  for rc in ROWS_THAT_MUST_SHOW_WHAT_THE_REPOSITORY_DOES_NOT_DO_YET:
    require(find_the_row_with_a_name(rows, rc)["what_the_repository_does_not_do_yet"], f"{rc}: the map must say what the repository does not do yet for this row")
  for rc in ROWS_WHOSE_CLAIM_ONLY_THE_HUMAN_CAN_MAKE_TRUE:
    require(find_the_row_with_a_name(rows, rc)["what_is_the_humans_to_do"], f"{rc}: the map must name the human's act for this row")
  require(find_the_row_with_a_name(rows, ROW_OF_THE_LICENCE_SENTENCE)["the_licence_report_decides_the_status"] is True, "RC-18 must be decided by the licence report")
  require(sum(1 for row in rows if row["the_licence_report_decides_the_status"]) == 1, "exactly one row (RC-18) is decided by the licence report")
  for rc, number_of_facts in NUMBER_OF_FACTS_THAT_THE_MAP_MUST_READ_FROM_THE_EVIDENCE_BY_ROW.items():
    row = find_the_row_with_a_name(rows, rc)
    require(len(row["facts_read_from_evidence_files"]) >= number_of_facts, f"{rc}: the map must read at least {number_of_facts} fact(s) from the evidence files (the number of cases that the two languages ran)")
    for fact in row["facts_read_from_evidence_files"]:
      if (project_root / "evidence" / fact["evidence_file"]).is_file():
        value = read_one_member_path_of_an_evidence_file_or_fail(project_root, fact["evidence_file"], fact["member_path"])
        require(isinstance(value, int), f"{rc}: the fact {fact['label']!r} must be a whole number; the evidence holds {value!r}")
  return {"number_of_named_tests": number_of_named_tests, "rows_that_have_named_tests": sorted(row["rc"] for row in rows if row["named_tests"])}


def check_the_views_of_the_gates_or_fail(views_by_prefix: Dict[str, Dict[str, Any]]) -> None:
  """The call that writes a gate's evidence file is in `main` and is on no failure path: that is what lets the table read 'the evidence file exists' as 'every check of the gate passed'."""
  for view in views_by_prefix.values():
    require(view["calls_on_a_failure_path"] == 0, f"gate {view['gate_identifier']} ({view['gate_file']}): the call that writes its evidence file is in an `except` or `finally` block")
    require(view["calls_outside_the_function_main"] == 0, f"gate {view['gate_identifier']} ({view['gate_file']}): the call that writes its evidence file is not in the function `main`")


# ------------------------------------------------------------------------------------------------------------------------------------------------------------------ the table files, checked by the gate itself
def find_the_numbers_that_no_evidence_explains_in_a_markdown_text(markdown_text: str, numbers_that_the_evidence_explains: Set[int]) -> List[str]:
  unexplained: List[str] = []
  for line in markdown_text.split("\n"):
    if line.startswith(">"):
      continue  # the contract's own words
    stripped = re.sub(r"`[^`]*`", " ", line)
    for pattern in PATTERNS_OF_THE_TOKENS_THAT_MAY_HOLD_TWO_OR_MORE_DIGITS_IN_A_TYPED_SENTENCE:
      stripped = re.sub(pattern, " ", stripped)
    for found in re.findall(r"\d{2,}", stripped):
      if int(found) not in numbers_that_the_evidence_explains:
        unexplained.append(found)
  return unexplained


def collect_the_whole_numbers_of_a_json_value(value: Any, collected: Set[int]) -> Set[int]:
  if isinstance(value, bool):
    return collected
  if isinstance(value, int):
    collected.add(value)
  elif isinstance(value, dict):
    for member in value.values():
      collect_the_whole_numbers_of_a_json_value(member, collected)
  elif isinstance(value, list):
    for member in value:
      collect_the_whole_numbers_of_a_json_value(member, collected)
  return collected


def read_one_member_path_of_an_evidence_file_or_fail(project_root: Path, evidence_file: str, member_path: List[Any]) -> Any:
  value = read_strict_json_file_or_fail(project_root / "evidence" / evidence_file, f"the evidence file {evidence_file}")
  for step in member_path:
    try:
      value = value[step]
    except (KeyError, IndexError, TypeError):
      raise AssertionError(f"the evidence file {evidence_file} has no member {member_path}")
  return value


def check_the_two_table_files_or_fail(table_json_text: str, table_markdown_text: str, project_root: Path, evidence_map: Dict[str, Any],
                                      contract_rows: Optional[Dict[str, Tuple[str, str]]], status_text_of_the_licence_report: Optional[str]) -> Dict[str, int]:
  """Everything that can be said about the two committed files without deriving the statuses again (that is the oracle's work): the shape, the closed list, the rules between a status and the
  lists of a row, the numbers, the facts read again from the evidence files, and the Markdown against the JSON. Returns the number of rows with each status."""
  table = read_strict_json_text_or_fail(table_json_text, "the JSON table")
  require(isinstance(table, dict) and tuple(sorted(table)) == tuple(sorted(KEYS_OF_THE_TABLE)), f"the JSON table must be an object with exactly the members {list(KEYS_OF_THE_TABLE)}")
  require(table["format"] == FORMAT_NAME_OF_THE_TABLE, f"the JSON table has the format {table['format']!r}, not {FORMAT_NAME_OF_THE_TABLE!r}")
  require(table["sha256_hexadecimal_of_the_evidence_map"] == hashlib.sha256((project_root / RELATIVE_PATH_OF_THE_EVIDENCE_MAP).read_bytes()).hexdigest(),
          "the table was made from another evidence map than the one in docs/")
  rows = table["rows"]
  require(isinstance(rows, list) and len(rows) == NUMBER_OF_ROWS_OF_THE_CONTRACT, f"the table must hold {NUMBER_OF_ROWS_OF_THE_CONTRACT} rows, one for each of RC-01 to RC-27; it holds {len(rows) if isinstance(rows, list) else rows!r}")
  map_rows = evidence_map["rows"]
  counted = {status: 0 for status in THE_CLOSED_LIST_OF_STATUS_VALUES}
  for position, (row, map_row) in enumerate(zip(rows, map_rows)):
    rc = f"RC-{position + 1:02d}"
    require(isinstance(row, dict) and tuple(sorted(row)) == tuple(sorted(KEYS_OF_ONE_ROW_OF_THE_TABLE)), f"{rc}: a row of the table must hold exactly the members {list(KEYS_OF_ONE_ROW_OF_THE_TABLE)}")
    require(row["rc"] == rc, f"row {position + 1} of the table is {row['rc']!r}: the rows must be RC-01 to RC-27 once each, in order")
    status = row["status"]
    require(status in THE_CLOSED_LIST_OF_STATUS_VALUES, f"{rc}: the status {status!r} is not in the closed list {list(THE_CLOSED_LIST_OF_STATUS_VALUES)}")
    counted[status] += 1
    require(isinstance(row["status_sentence"], str) and row["status_sentence"].strip(), f"{rc}: the status has no sentence")
    require(row["claim_as_the_contract_states_it"] == map_row["claim_as_the_contract_states_it"], f"{rc}: the claim differs from the one in the evidence map")
    require(row["evidence_asked_for_by_the_contract"] == map_row["evidence_asked_for_by_the_contract"], f"{rc}: the evidence column differs from the one in the evidence map")
    if contract_rows is not None:
      require(row["claim_as_the_contract_states_it"] == contract_rows[rc][0], f"{rc}: the claim is not the contract's word for word")
    for list_name in ("what_is_the_humans_to_do", "what_the_repository_does_not_do_yet", "notes"):
      require(row[list_name] == map_row[list_name], f"{rc}: {list_name} differs from the evidence map")
    require([gate["gate_identifier"] for gate in row["gates"]] == [write_the_gate_identifier_of_a_gate_name_prefix(prefix) for prefix in map_row["gates"]],
            f"{rc}: the gates of the row are not the gates of the evidence map, in the same order")
    for gate in row["gates"]:
      require(tuple(sorted(gate)) == tuple(sorted(KEYS_OF_ONE_GATE_OF_A_ROW_OF_THE_TABLE)), f"{rc}: a gate entry must hold exactly the members {list(KEYS_OF_ONE_GATE_OF_A_ROW_OF_THE_TABLE)}")
      gate_path = project_root / "gates" / gate["gate_file"]
      require(gate_path.is_file(), f"{rc}: the table names the gate file {gate['gate_file']}, which is not in gates/")
      says = read_what_a_gate_file_says_from_its_syntax_tree(gate_path)
      require(gate["number_of_checks"] == says["number_of_checks"], f"{rc}: the table says {gate['number_of_checks']!r} checks for {gate['gate_file']}; the file says {says['number_of_checks']!r}")
      require(gate["evidence_file"] == f"{says['evidence_stems'][0]}.json", f"{rc}: the table names the evidence file {gate['evidence_file']} for {gate['gate_file']}")
      require(gate["evidence_is_present"] == (project_root / "evidence" / gate["evidence_file"]).is_file(), f"{rc}: the table is wrong about whether {gate['evidence_file']} exists")
      if not gate["evidence_is_present"]:
        require(gate["evidence_is_newer_than_every_file_the_gate_could_see"] is None and gate["evidence_holds_a_time_of_writing"] is None, f"{rc}: a missing evidence file cannot be newer or older")
      for record in gate["mutation_records"]:
        require(record["verdict"] in ("CURRENT", "NOT CURRENT", "NO RECORD"), f"{rc}: the mutation record {record['file']} has the verdict {record['verdict']!r}")
    for named_test, map_named_test in zip(row["named_tests"], map_row["named_tests"]):
      require(named_test["name"] == map_named_test["name"] and named_test["text_found_in_the_gate_file"] == map_named_test["text_that_the_gate_file_must_hold"]
              and named_test["gate_identifier"] == write_the_gate_identifier_of_a_gate_name_prefix(map_named_test["gate"]),
              f"{rc}: the named test {named_test['name']!r} differs from the evidence map")
    require(len(row["named_tests"]) == len(map_row["named_tests"]), f"{rc}: the table has {len(row['named_tests'])} named tests; the evidence map has {len(map_row['named_tests'])}")
    expected_facts: List[Dict[str, Any]] = []
    for fact in map_row["facts_read_from_evidence_files"]:
      if (project_root / "evidence" / fact["evidence_file"]).is_file():
        expected_facts.append({"label": fact["label"], "value": read_one_member_path_of_an_evidence_file_or_fail(project_root, fact["evidence_file"], fact["member_path"]),
                               "read_from": f"{fact['evidence_file']} member {'.'.join(str(step) for step in fact['member_path'])}"})
    require(row["facts"] == expected_facts, f"{rc}: the numbers of the row are not the numbers that the evidence files hold now")
    # the rules between the status and the lists of the row (the closed list is explained in the docstring of the tool)
    problems = row["problems_with_the_evidence"]
    humans = row["what_is_the_humans_to_do"]
    open_work = row["what_the_repository_does_not_do_yet"]
    if map_row["the_licence_report_decides_the_status"]:
      require(status == "NOT MET" and not problems, f"{rc}: the row of the licence sentence must be NOT MET, with the licence report as its reason")
      require(status_text_of_the_licence_report is not None and status_text_of_the_licence_report in row["status_sentence"], f"{rc}: the sentence must hold the text of the licence report")
      require(row["status_sentence"] == write_the_sentence_of_the_licence_row(status_text_of_the_licence_report), f"{rc}: the sentence of the licence row is not the one that the rules give")
    elif status == "MET":
      require(row["status_sentence"] == SENTENCE_OF_A_MET_ROW, f"{rc}: the sentence of a MET row is not the one that the rules give")
      require(not problems and not humans and not open_work, f"{rc}: a MET row has no problem with the evidence, nothing for the human to do and nothing left undone")
      require(all(gate["evidence_is_present"] and gate["evidence_is_newer_than_every_file_the_gate_could_see"] and all(record["verdict"] == "CURRENT" for record in gate["mutation_records"])
                  for gate in row["gates"]), f"{rc}: a MET row needs the evidence of every gate to be present and current, and every mutation record CURRENT")
    elif status == "READY":
      require(row["status_sentence"] == SENTENCE_OF_A_READY_ROW, f"{rc}: the sentence of a READY row is not the one that the rules give")
      require(not problems and humans and not open_work, f"{rc}: a READY row has current evidence, something for the human to do, and nothing left undone")
    elif status == "PARTIAL":
      require(bool(problems) != (not problems and bool(open_work)), f"{rc}: a PARTIAL row has either problems with the evidence (some gate has evidence) or work left undone with current evidence")
      require(row["status_sentence"] == (SENTENCE_OF_A_PARTIAL_ROW_WHOSE_EVIDENCE_HAS_A_PROBLEM if problems else SENTENCE_OF_A_PARTIAL_ROW_WITH_CURRENT_EVIDENCE_AND_WORK_LEFT_UNDONE),
              f"{rc}: the sentence of a PARTIAL row is not the one that the rules give")
      if problems:
        require(any(gate["evidence_is_present"] for gate in row["gates"]), f"{rc}: a row whose gates have no evidence at all is NOT MET, not PARTIAL")
    else:
      require(row["status_sentence"] == SENTENCE_OF_A_NOT_MET_ROW_WHOSE_GATES_HAVE_NO_EVIDENCE, f"{rc}: the sentence of a NOT MET row is not the one that the rules give")
      require(bool(problems) and not any(gate["evidence_is_present"] for gate in row["gates"]), f"{rc}: a NOT MET row (not the licence row) has no evidence file for any of its gates, and says so")
    if rc in ROWS_WHOSE_CLAIM_ONLY_THE_HUMAN_CAN_MAKE_TRUE:
      require(status != "MET", f"{rc}: this claim (the repository or the packages are public) only the human can make true; the row can be READY, never MET")
  require(sorted(table["number_of_rows_with_each_status"]) == sorted(THE_CLOSED_LIST_OF_STATUS_VALUES), "the counts must name exactly the four statuses")
  require(sorted(table["what_the_statuses_mean"]) == sorted(THE_CLOSED_LIST_OF_STATUS_VALUES), "what_the_statuses_mean must explain exactly the four statuses")
  require(table_json_text == json.dumps(table, indent=2, sort_keys=True, ensure_ascii=True) + "\n", "the JSON table is not in the canonical form (two spaces, sorted member names, ASCII, one final line feed)")
  require(table["number_of_rows_with_each_status"] == counted, f"the counts of the table are {table['number_of_rows_with_each_status']}; the rows say {counted}")
  # the Markdown says what the JSON says
  headings = re.findall(r"^### (RC-\d\d): (.+)$", table_markdown_text, flags=re.MULTILINE)
  require(headings == [(row["rc"], row["status"]) for row in rows], f"the headings of the Markdown table are not the rows of the JSON table, in order, with the same statuses: {headings[:3]}...")
  summary_lines = re.findall(r"^\| (RC-\d\d) \| ([A-Z ]+) \| (.*) \|$", table_markdown_text, flags=re.MULTILINE)
  require(summary_lines == [(row["rc"], row["status"], row["status_sentence"]) for row in rows], "the summary table of the Markdown does not hold, for each row, the status and the sentence of the JSON table")
  expected_counts_line = "Rows by status: " + ", ".join(f"{status} {counted[status]}" for status in THE_CLOSED_LIST_OF_STATUS_VALUES) + "."
  require(expected_counts_line in table_markdown_text.split("\n"), f"the Markdown table does not hold the line {expected_counts_line!r}")
  numbers_that_the_evidence_explains = collect_the_whole_numbers_of_a_json_value(table, {len(rows)})
  unexplained = find_the_numbers_that_no_evidence_explains_in_a_markdown_text(table_markdown_text, numbers_that_the_evidence_explains)
  require(not unexplained, f"the Markdown table holds the number {unexplained[:1]} that no evidence file, check count or row count explains")
  require(table_markdown_text.isascii() and table_json_text.isascii(), "the two table files must be plain ASCII")
  expected_markdown_text = write_the_expected_markdown_text_of_a_table(table)
  if table_markdown_text != expected_markdown_text:
    expected_lines, actual_lines = expected_markdown_text.split("\n"), table_markdown_text.split("\n")
    position_of_the_first_difference = next((index for index in range(min(len(expected_lines), len(actual_lines))) if expected_lines[index] != actual_lines[index]), min(len(expected_lines), len(actual_lines)))
    raise AssertionError(f"the Markdown table is not what the JSON table's words give (the gate's own writer): first difference at line {position_of_the_first_difference + 1}: "
                         f"{(actual_lines[position_of_the_first_difference] if position_of_the_first_difference < len(actual_lines) else '(end)')[:120]!r} instead of "
                         f"{(expected_lines[position_of_the_first_difference] if position_of_the_first_difference < len(expected_lines) else '(end)')[:120]!r}")
  return counted


def write_the_expected_markdown_text_of_a_table(table: Dict[str, Any]) -> str:
  """The Markdown text that the JSON table gives, written again by the gate (the tool has its own writer): what a reader sees is a pure function of the table."""
  lines: List[str] = []
  lines.extend(["# Status of the repository contract (RC-01 to RC-27)", "", table["what_this_table_is"], "",
                "Written by `tools/write_the_repository_contract_status_table.py` (gate C8.9). Do not edit it by hand: run the tool.", "", "## What the statuses mean", ""])
  for status in THE_CLOSED_LIST_OF_STATUS_VALUES:
    lines.append(f"- **{status}**: {table['what_the_statuses_mean'][status]}.")
  counts = table["number_of_rows_with_each_status"]
  lines.extend(["", "## How the evidence is judged", "", table["how_the_evidence_is_judged"], "", "## What this table does not show", "", table["what_this_table_does_not_show"], "", "## Summary", "",
                "Rows by status: " + ", ".join(f"{status} {counts[status]}" for status in THE_CLOSED_LIST_OF_STATUS_VALUES) + ".", "",
                "| Row | Status | In one sentence |", "|-----|--------|-----------------|"])
  for row in table["rows"]:
    lines.append(f"| {row['rc']} | {row['status']} | {row['status_sentence']} |")
  lines.extend(["", "## The rows"])
  for row in table["rows"]:
    lines.extend(["", f"### {row['rc']}: {row['status']}", "", "The claim, in the contract's words:", "", f"> {row['claim_as_the_contract_states_it']}", "", "The evidence that the contract asks for:", "",
                  f"> {row['evidence_asked_for_by_the_contract']}", "", f"Status: **{row['status']}**, because {row['status_sentence']}."])
    if row["problems_with_the_evidence"]:
      lines.extend(["", "What is wrong with the evidence:", ""])
      lines.extend(f"- {problem}" for problem in row["problems_with_the_evidence"])
    lines.extend(["", "| Gate | Checks | Evidence file | Evidence | Mutation records (planted defects) |", "|------|--------|---------------|----------|------------------------------------|"])
    for gate in row["gates"]:
      number_of_checks_text = "not stated" if gate["number_of_checks"] is None else str(gate["number_of_checks"])
      evidence_text = "missing" if not gate["evidence_is_present"] else ("current" if gate["evidence_is_newer_than_every_file_the_gate_could_see"] else "not current")
      records_text = ", ".join(f"{record['verdict']} ({'?' if record['planted_defects'] is None else record['planted_defects']})" for record in gate["mutation_records"]) or "none"
      lines.append(f"| {gate['gate_identifier']} | {number_of_checks_text} | `{gate['evidence_file']}` | {evidence_text} | {records_text} |")
    if row["named_tests"]:
      lines.extend(["", "Named tests, each found by its text in the gate file that holds it:", ""])
      lines.extend(f"- {named_test['name']} (gate {named_test['gate_identifier']})" for named_test in row["named_tests"])
    if row["facts"]:
      lines.extend(["", "Numbers read from the evidence files:", ""])
      lines.extend(f"- {fact['label']}: {fact['value']} (`{fact['read_from']}`)" for fact in row["facts"])
    for list_name, heading in (("what_the_repository_does_not_do_yet", "What the repository does not do yet:"), ("what_is_the_humans_to_do", "What is the human's to do:"), ("notes", "Notes:")):
      if row[list_name]:
        lines.extend(["", heading, ""])
        lines.extend(f"- {sentence}" for sentence in row[list_name])
  lines.append("")
  return "\n".join(lines)


# ------------------------------------------------------------------------------------------------------------------------------------------------------------------ the oracle against the table
def derive_the_expected_rows_and_compare_them_with_a_table_or_fail(project_root: Path, table: Dict[str, Any], evidence_map: Dict[str, Any], status_text_of_the_licence_report: Optional[str]) -> Dict[str, Any]:
  world = read_the_world_of_the_project_for_the_oracle(project_root)
  views_by_prefix: Dict[str, Dict[str, Any]] = {}
  counts_of_what_was_compared = {"rows": 0, "gates": 0, "mutation_records": 0, "problems": 0}
  for table_row, map_row in zip(table["rows"], evidence_map["rows"]):
    rc = map_row["rc"]
    views_of_the_gates = []
    for prefix in map_row["gates"]:
      if prefix not in views_by_prefix:
        views_by_prefix[prefix] = read_the_expected_view_of_one_gate(project_root, world, prefix)
      views_of_the_gates.append(views_by_prefix[prefix])
    expected_status, expected_fragments = derive_the_expected_status_of_one_row(map_row, views_of_the_gates, status_text_of_the_licence_report)
    require(table_row["status"] == expected_status, f"{rc}: the table says {table_row['status']}; the evidence says {expected_status} (the gate's own reading)")
    require(len(table_row["problems_with_the_evidence"]) == len(expected_fragments),
            f"{rc}: the table lists {len(table_row['problems_with_the_evidence'])} problems with the evidence; the gate's own reading finds {len(expected_fragments)}")
    for fragment in expected_fragments:
      require(any(fragment in problem for problem in table_row["problems_with_the_evidence"]), f"{rc}: no problem of the table says {fragment!r}")
    counts_of_what_was_compared["problems"] += len(expected_fragments)
    for table_gate, view in zip(table_row["gates"], views_of_the_gates):
      for key in ("gate_identifier", "gate_file", "number_of_checks", "evidence_file", "evidence_is_present", "evidence_holds_a_time_of_writing", "evidence_is_newer_than_every_file_the_gate_could_see"):
        require(table_gate[key] == view[key], f"{rc}: gate {view['gate_identifier']}: the table says {key} = {table_gate[key]!r}; the gate's own reading says {view[key]!r}")
      require([(record["file"], record["verdict"], record["planted_defects"]) for record in table_gate["mutation_records"]]
              == [(record["file"], record["verdict"], record["planted_defects"]) for record in view["mutation_records"]],
              f"{rc}: gate {view['gate_identifier']}: the mutation records of the table are not the gate's own reading of them")
      counts_of_what_was_compared["gates"] += 1
      counts_of_what_was_compared["mutation_records"] += len(view["mutation_records"])
    counts_of_what_was_compared["rows"] += 1
  return {"counts_of_what_was_compared": counts_of_what_was_compared, "views_by_prefix": views_by_prefix}


# ------------------------------------------------------------------------------------------------------------------------------------------------------------------ the planted project
TIME_OF_THE_OLD_FILES_OF_THE_PLANTED_PROJECT = 1_700_000_000
TIME_OF_THE_EVIDENCE_OF_THE_PLANTED_PROJECT = 1_700_001_000
TIME_AFTER_THE_EVIDENCE_OF_THE_PLANTED_PROJECT = 1_700_002_000
PREFIX_OF_THE_GATE_WITH_CURRENT_EVIDENCE = "gate_c9_1_"
PREFIX_OF_THE_GATE_WITH_A_MUTATION_RECORD = "gate_c9_2_"
PREFIX_OF_THE_GATE_WITHOUT_EVIDENCE = "gate_c9_3_"
NAMES_OF_THE_STUB_GATE_FILES = {
    PREFIX_OF_THE_GATE_WITH_CURRENT_EVIDENCE: "gate_c9_1_a_stub_gate_with_current_evidence.py",
    PREFIX_OF_THE_GATE_WITH_A_MUTATION_RECORD: "gate_c9_2_a_stub_gate_that_has_a_mutation_record.py",
    PREFIX_OF_THE_GATE_WITHOUT_EVIDENCE: "gate_c9_3_a_stub_gate_without_any_evidence.py"}
STEMS_OF_THE_EVIDENCE_OF_THE_STUB_GATES = {
    PREFIX_OF_THE_GATE_WITH_CURRENT_EVIDENCE: "phase_c9_1_stub_with_current_evidence",
    PREFIX_OF_THE_GATE_WITH_A_MUTATION_RECORD: "phase_c9_2_stub_that_has_a_mutation_record",
    PREFIX_OF_THE_GATE_WITHOUT_EVIDENCE: "phase_c9_3_stub_without_any_evidence"}
NUMBER_OF_CHECKS_OF_THE_STUB_GATES = {PREFIX_OF_THE_GATE_WITH_CURRENT_EVIDENCE: 3, PREFIX_OF_THE_GATE_WITH_A_MUTATION_RECORD: 5}  # the third stub gate states no number (the table says "not stated")
TEXT_THAT_FINDS_THE_NAMED_TEST_IN_THE_STUB_GATE = "the text that finds the named test"
VALUE_OF_THE_FACT_THAT_THE_PLANTED_EVIDENCE_HOLDS = 123456
FILES_OF_THE_PLANTED_PROJECT_THAT_A_GATE_COULD_SEE = {
    "python/a_module.py": "VALUE = 1\n", "recipes/a_recipe.txt": "a recipe\n", "javascript/a_file.mjs": "export const VALUE = 1;\n",
    "spec/a_spec.json": "{}\n", "circuits/a_circuit.circom": "template A() {}\n", "tools/a_tool.py": "VALUE = 1\n"}
# role of each row of the planted project -> the rows with that role. The statuses that the roles must have are in STATUS_OF_EACH_ROLE_WITHOUT_DAMAGE.
ROWS_OF_EACH_ROLE_OF_THE_PLANTED_PROJECT = {
    "ready": ["RC-01", "RC-17"],  # the two claims that only the human can make true
    "nogate": ["RC-03"],
    "mixed": ["RC-04"],
    "open": ["RC-05"],
    "recorded": ["RC-06"],
    "both": ["RC-08"],
    "licence": ["RC-18"],
}
ROWS_OF_EACH_ROLE_OF_THE_PLANTED_PROJECT["plain"] = [f"RC-{number:02d}" for number in range(1, NUMBER_OF_ROWS_OF_THE_CONTRACT + 1)
                                                     if not any(f"RC-{number:02d}" in rows for rows in ROWS_OF_EACH_ROLE_OF_THE_PLANTED_PROJECT.values())]
STATUS_OF_EACH_ROLE_WITHOUT_DAMAGE = {"ready": "READY", "plain": "MET", "nogate": "NOT MET", "mixed": "PARTIAL", "open": "PARTIAL", "recorded": "MET", "both": "PARTIAL", "licence": "NOT MET"}


def write_a_json_file_of_the_planted_project(path: Path, content: Any) -> None:
  path.parent.mkdir(parents=True, exist_ok=True)
  path.write_text(json.dumps(content, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")


def set_the_modification_time_of_a_file(path: Path, seconds: float) -> None:
  os.utime(path, (seconds, seconds))


def write_the_utc_time_text_of_epoch_seconds(seconds: int) -> str:
  return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(seconds))


def write_the_text_of_a_stub_gate(prefix: str) -> str:
  line_with_the_number_of_checks = f"NUMBER_OF_CHECKS = {NUMBER_OF_CHECKS_OF_THE_STUB_GATES[prefix]}\n" if prefix in NUMBER_OF_CHECKS_OF_THE_STUB_GATES else ""
  return (f'"""A stub gate of the planted project of gate C8.9."""\n'
          f"{line_with_the_number_of_checks}"
          f"# {TEXT_THAT_FINDS_THE_NAMED_TEST_IN_THE_STUB_GATE}\n"
          "def main():\n"
          f'  toolchain.write_evidence_json("{STEMS_OF_THE_EVIDENCE_OF_THE_STUB_GATES[prefix]}", {{}})\n')


def make_the_rows_of_the_evidence_map_of_the_planted_project(rows_of_the_real_map: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
  role_of_each_row = {rc: role for role, rows in ROWS_OF_EACH_ROLE_OF_THE_PLANTED_PROJECT.items() for rc in rows}
  made_rows: List[Dict[str, Any]] = []
  for real_row in rows_of_the_real_map:
    rc = real_row["rc"]
    role = role_of_each_row[rc]
    gates = {"ready": [PREFIX_OF_THE_GATE_WITH_CURRENT_EVIDENCE], "nogate": [PREFIX_OF_THE_GATE_WITHOUT_EVIDENCE],
             "mixed": [PREFIX_OF_THE_GATE_WITH_CURRENT_EVIDENCE, PREFIX_OF_THE_GATE_WITHOUT_EVIDENCE], "recorded": [PREFIX_OF_THE_GATE_WITH_A_MUTATION_RECORD]}.get(
                 role, [PREFIX_OF_THE_GATE_WITH_CURRENT_EVIDENCE])
    row: Dict[str, Any] = {
        "rc": rc,
        "claim_as_the_contract_states_it": real_row["claim_as_the_contract_states_it"],
        "evidence_asked_for_by_the_contract": real_row["evidence_asked_for_by_the_contract"],
        "gates": gates,
        "named_tests": [],
        "facts_read_from_evidence_files": [],
        "what_is_the_humans_to_do": ["publish the repository and tag a release"] if role in ("ready", "both") else [],
        "what_the_repository_does_not_do_yet": ["do something that the planted project does not do yet"] if role in ("open", "both") else [],
        "the_licence_report_decides_the_status": role == "licence",
        "notes": ["a note that holds no number", "a note with every allowed token: RC-18, F64, RFC 9162, SHA-256, RSA-2048, P-256, C2.10 and R12"] if rc == "RC-02" else [],
    }
    if rc == "RC-07":
      row["named_tests"] = [{"name": "RC-07: the named test of the planted project", "gate": PREFIX_OF_THE_GATE_WITH_CURRENT_EVIDENCE, "text_that_the_gate_file_must_hold": TEXT_THAT_FINDS_THE_NAMED_TEST_IN_THE_STUB_GATE}]
      row["facts_read_from_evidence_files"] = [
          {"label": "cases that the stub gate counted", "evidence_file": STEMS_OF_THE_EVIDENCE_OF_THE_STUB_GATES[PREFIX_OF_THE_GATE_WITH_CURRENT_EVIDENCE] + ".json", "member_path": ["total_cases"]},
          {"label": "the second name in a list of the evidence", "evidence_file": STEMS_OF_THE_EVIDENCE_OF_THE_STUB_GATES[PREFIX_OF_THE_GATE_WITH_CURRENT_EVIDENCE] + ".json", "member_path": ["names", 1]}]
    made_rows.append(row)
  check_that_the_rows_of_each_role_of_the_planted_map_are_what_the_role_says(made_rows)
  return made_rows


def check_that_the_rows_of_each_role_of_the_planted_map_are_what_the_role_says(made_rows: List[Dict[str, Any]]) -> None:
  """The typed statuses of the roles are true only if the planted rows are what the roles say: a ready row has an act of the human and nothing undone, an open row has something undone and no act of the human,
  a row of both has both (so that the precedence of the work left undone over the human's act is shown), a plain row has neither."""
  rows_by_rc = {row["rc"]: row for row in made_rows}
  for role, must_have_an_act_of_the_human, must_have_work_left_undone in (("ready", True, False), ("open", False, True), ("both", True, True), ("plain", False, False), ("nogate", False, False), ("mixed", False, False),
                                                                          ("recorded", False, False)):
    for rc in ROWS_OF_EACH_ROLE_OF_THE_PLANTED_PROJECT[role]:
      require(bool(rows_by_rc[rc]["what_is_the_humans_to_do"]) == must_have_an_act_of_the_human and bool(rows_by_rc[rc]["what_the_repository_does_not_do_yet"]) == must_have_work_left_undone,
              f"the planted row {rc} (role {role}) must {'' if must_have_an_act_of_the_human else 'not '}have an act of the human and must {'' if must_have_work_left_undone else 'not '}have work left undone")


def build_the_planted_project(root: Path, rows_of_the_real_map: List[Dict[str, Any]]) -> None:
  """A project of six small files, three stub gates, the evidence of two of them (newer than every file), one current mutation record, a 27-row map and a licence report."""
  root.mkdir(parents=True)
  for relative_path, text in FILES_OF_THE_PLANTED_PROJECT_THAT_A_GATE_COULD_SEE.items():
    path = root / relative_path
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    set_the_modification_time_of_a_file(path, TIME_OF_THE_OLD_FILES_OF_THE_PLANTED_PROJECT)
  copied_report_tool = root / "tools" / FILE_NAME_OF_THE_TOOL_THAT_JUDGES_MUTATION_RECORDS
  shutil.copy2(PROJECT_ROOT / "tools" / FILE_NAME_OF_THE_TOOL_THAT_JUDGES_MUTATION_RECORDS, copied_report_tool)
  set_the_modification_time_of_a_file(copied_report_tool, TIME_OF_THE_OLD_FILES_OF_THE_PLANTED_PROJECT)
  for prefix, file_name in NAMES_OF_THE_STUB_GATE_FILES.items():
    path = root / "gates" / file_name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(write_the_text_of_a_stub_gate(prefix), encoding="utf-8")
    set_the_modification_time_of_a_file(path, TIME_OF_THE_OLD_FILES_OF_THE_PLANTED_PROJECT)
  time_text = write_the_utc_time_text_of_epoch_seconds(TIME_OF_THE_EVIDENCE_OF_THE_PLANTED_PROJECT)
  write_a_json_file_of_the_planted_project(root / "evidence" / f"{STEMS_OF_THE_EVIDENCE_OF_THE_STUB_GATES[PREFIX_OF_THE_GATE_WITH_CURRENT_EVIDENCE]}.json",
                                           {"written_at_utc": time_text, "total_cases": VALUE_OF_THE_FACT_THAT_THE_PLANTED_EVIDENCE_HOLDS, "names": ["first", "second"]})
  write_a_json_file_of_the_planted_project(root / "evidence" / f"{STEMS_OF_THE_EVIDENCE_OF_THE_STUB_GATES[PREFIX_OF_THE_GATE_WITH_A_MUTATION_RECORD]}.json", {"written_at_utc": time_text})
  hashes_of_the_files = {relative_path: hashlib.sha256(text.encode("utf-8")).hexdigest() for relative_path, text in FILES_OF_THE_PLANTED_PROJECT_THAT_A_GATE_COULD_SEE.items()}
  write_a_json_file_of_the_planted_project(
      root / "evidence" / "phase_c9_2_gate_mutation_checks.json",
      {"gate": NAMES_OF_THE_STUB_GATE_FILES[PREFIX_OF_THE_GATE_WITH_A_MUTATION_RECORD], "mutations": [{"name": "a"}, {"name": "b"}, {"name": "c"}],
       "frozen_snapshot_sha256_by_relative_path": hashes_of_the_files, "written_at_utc": time_text})
  write_a_json_file_of_the_planted_project(root / "docs" / "DEPENDENCY_LICENCE_REPORT.json", {"rc_18_status": "NOT MET as the contract sentence states it"})
  write_a_json_file_of_the_planted_project(root / "docs" / "repository_contract_evidence_map.json", {
      "format": FORMAT_NAME_OF_THE_EVIDENCE_MAP, "what_this_file_is": "the map of the planted project", "the_claims_are_copied_word_for_word_from": "the real map",
      "rows": make_the_rows_of_the_evidence_map_of_the_planted_project(rows_of_the_real_map)})


def read_the_rows_of_the_real_evidence_map() -> List[Dict[str, Any]]:
  return read_strict_json_file_or_fail(PROJECT_ROOT / RELATIVE_PATH_OF_THE_EVIDENCE_MAP, "the evidence map")["rows"]


def run_the_tool_on_a_planted_project(project_root: Path, extra_arguments: Sequence[str] = (), output_directory: Optional[Path] = None) -> Tuple[int, str, str, Path]:
  """(exit code, stdout, stderr, the output directory). The tool is the repository's own; its inputs are those of the planted project."""
  directory_of_the_tables = output_directory if output_directory is not None else project_root.parent / (project_root.name + "_tables")
  completed = subprocess.run([sys.executable, "-B", str(PROJECT_ROOT / RELATIVE_PATH_OF_THE_TOOL), "--project-root", str(project_root), "--output-directory", str(directory_of_the_tables), *extra_arguments],
                             capture_output=True, text=True, timeout=300)
  return completed.returncode, completed.stdout, completed.stderr, directory_of_the_tables


def read_the_statuses_of_a_table_directory(directory_of_the_tables: Path) -> Dict[str, str]:
  table = read_strict_json_file_or_fail(directory_of_the_tables / FILE_NAME_OF_THE_JSON_TABLE, "the JSON table of a planted project")
  return {row["rc"]: row["status"] for row in table["rows"]}


def write_the_expected_statuses_from_the_statuses_of_the_roles(status_of_each_role: Dict[str, str]) -> Dict[str, str]:
  return {rc: status_of_each_role[role] for role, rows in ROWS_OF_EACH_ROLE_OF_THE_PLANTED_PROJECT.items() for rc in rows}


def read_the_map_of_a_planted_project(root: Path) -> Dict[str, Any]:
  return read_strict_json_file_or_fail(root / RELATIVE_PATH_OF_THE_EVIDENCE_MAP, "the map of the planted project")


def write_the_map_of_a_planted_project(root: Path, evidence_map: Dict[str, Any]) -> None:
  write_a_json_file_of_the_planted_project(root / RELATIVE_PATH_OF_THE_EVIDENCE_MAP, evidence_map)


def change_a_row_of_the_map_of_a_planted_project(root: Path, rc: str, change: Callable[[Dict[str, Any]], None]) -> None:
  evidence_map = read_the_map_of_a_planted_project(root)
  for row in evidence_map["rows"]:
    if row["rc"] == rc:
      change(row)
  write_the_map_of_a_planted_project(root, evidence_map)


def path_of_the_evidence_of_a_stub_gate(root: Path, prefix: str) -> Path:
  return root / "evidence" / f"{STEMS_OF_THE_EVIDENCE_OF_THE_STUB_GATES[prefix]}.json"


def path_of_a_stub_gate(root: Path, prefix: str) -> Path:
  return root / "gates" / NAMES_OF_THE_STUB_GATE_FILES[prefix]


# ------------------------------------------------------------------------------------------------------------------------------------------------------------------ the damage that is planted, one at a time
# Each damage changes a fresh planted project. `DAMAGES_AFTER_WHICH_THE_STATUSES_ARE_CHANGED` gives the statuses that each role must then have (every role that is not named keeps its status);
# `DAMAGES_THAT_THE_TOOL_MUST_REFUSE` gives a fragment of the message with which the tool must refuse.
def damage_delete_the_evidence_of_the_gate_with_current_evidence(root: Path) -> None:
  path_of_the_evidence_of_a_stub_gate(root, PREFIX_OF_THE_GATE_WITH_CURRENT_EVIDENCE).unlink()


def damage_touch_a_file_of_python_after_the_evidence(root: Path) -> None:
  set_the_modification_time_of_a_file(root / "python" / "a_module.py", TIME_AFTER_THE_EVIDENCE_OF_THE_PLANTED_PROJECT)


def damage_touch_a_file_of_javascript_after_the_evidence(root: Path) -> None:
  set_the_modification_time_of_a_file(root / "javascript" / "a_file.mjs", TIME_AFTER_THE_EVIDENCE_OF_THE_PLANTED_PROJECT)


def damage_touch_a_file_of_circuits_after_the_evidence(root: Path) -> None:
  set_the_modification_time_of_a_file(root / "circuits" / "a_circuit.circom", TIME_AFTER_THE_EVIDENCE_OF_THE_PLANTED_PROJECT)


def damage_touch_a_file_of_spec_after_the_evidence(root: Path) -> None:
  set_the_modification_time_of_a_file(root / "spec" / "a_spec.json", TIME_AFTER_THE_EVIDENCE_OF_THE_PLANTED_PROJECT)


def damage_touch_a_file_of_recipes_after_the_evidence(root: Path) -> None:
  set_the_modification_time_of_a_file(root / "recipes" / "a_recipe.txt", TIME_AFTER_THE_EVIDENCE_OF_THE_PLANTED_PROJECT)


def damage_touch_a_file_of_tools_after_the_evidence(root: Path) -> None:
  set_the_modification_time_of_a_file(root / "tools" / "a_tool.py", TIME_AFTER_THE_EVIDENCE_OF_THE_PLANTED_PROJECT)


def damage_touch_scratch_files_mutation_tools_the_report_tool_and_caches_after_the_evidence(root: Path) -> None:
  for relative_path in ("tools/scratch_a_probe.py", "tools/mutation_checks_of_a_gate.py"):
    path = root / relative_path
    path.write_text("A = 1\n", encoding="utf-8")
    set_the_modification_time_of_a_file(path, TIME_AFTER_THE_EVIDENCE_OF_THE_PLANTED_PROJECT)
  set_the_modification_time_of_a_file(root / "tools" / FILE_NAME_OF_THE_TOOL_THAT_JUDGES_MUTATION_RECORDS, TIME_AFTER_THE_EVIDENCE_OF_THE_PLANTED_PROJECT)
  cache_directory = root / "python" / "__pycache__"
  cache_directory.mkdir()
  (cache_directory / "a_module.cpython-312.pyc").write_bytes(b"\x00")
  set_the_modification_time_of_a_file(cache_directory / "a_module.cpython-312.pyc", TIME_AFTER_THE_EVIDENCE_OF_THE_PLANTED_PROJECT)


def damage_add_a_definitions_module_of_planted_defects_after_the_evidence(root: Path) -> None:
  path = root / "tools" / "mutation_definitions_of_a_gate.py"
  path.write_text("A = 1\n", encoding="utf-8")
  set_the_modification_time_of_a_file(path, TIME_AFTER_THE_EVIDENCE_OF_THE_PLANTED_PROJECT)


def damage_add_a_file_below_a_node_modules_directory_after_the_evidence(root: Path) -> None:
  node_modules_directory = root / "javascript" / "node_modules" / "a_package"
  node_modules_directory.mkdir(parents=True)
  (node_modules_directory / "index.js").write_text("1;\n", encoding="utf-8")
  set_the_modification_time_of_a_file(node_modules_directory / "index.js", TIME_AFTER_THE_EVIDENCE_OF_THE_PLANTED_PROJECT)


def damage_touch_files_outside_the_six_directories_after_the_evidence(root: Path) -> None:
  for relative_path in ("docs/a_note.md", "evidence/another_file.json", "parameters/a_key.zkey", "README.md"):
    path = root / relative_path
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("x\n", encoding="utf-8")
    set_the_modification_time_of_a_file(path, TIME_AFTER_THE_EVIDENCE_OF_THE_PLANTED_PROJECT)


def damage_set_a_file_to_exactly_the_time_of_the_evidence(root: Path) -> None:
  set_the_modification_time_of_a_file(root / "python" / "a_module.py", TIME_OF_THE_EVIDENCE_OF_THE_PLANTED_PROJECT)


def damage_set_a_file_to_one_second_after_the_evidence(root: Path) -> None:
  set_the_modification_time_of_a_file(root / "python" / "a_module.py", TIME_OF_THE_EVIDENCE_OF_THE_PLANTED_PROJECT + 1)


def damage_set_a_file_to_half_a_second_after_the_evidence(root: Path) -> None:
  set_the_modification_time_of_a_file(root / "python" / "a_module.py", TIME_OF_THE_EVIDENCE_OF_THE_PLANTED_PROJECT + 0.5)  # type: ignore[arg-type]  (os.utime takes fractions of a second)


def damage_touch_the_gate_file_after_its_evidence(root: Path) -> None:
  set_the_modification_time_of_a_file(path_of_a_stub_gate(root, PREFIX_OF_THE_GATE_WITH_CURRENT_EVIDENCE), TIME_AFTER_THE_EVIDENCE_OF_THE_PLANTED_PROJECT)


def damage_remove_the_time_of_writing_from_the_evidence(root: Path) -> None:
  path = path_of_the_evidence_of_a_stub_gate(root, PREFIX_OF_THE_GATE_WITH_CURRENT_EVIDENCE)
  content = read_strict_json_file_or_fail(path, "evidence")
  del content["written_at_utc"]
  write_a_json_file_of_the_planted_project(path, content)


def damage_write_a_time_of_writing_that_is_not_a_time(root: Path) -> None:
  path = path_of_the_evidence_of_a_stub_gate(root, PREFIX_OF_THE_GATE_WITH_CURRENT_EVIDENCE)
  content = read_strict_json_file_or_fail(path, "evidence")
  content["written_at_utc"] = "yesterday"
  write_a_json_file_of_the_planted_project(path, content)


def damage_change_a_hashed_file_but_keep_its_old_time(root: Path) -> None:
  path = root / "python" / "a_module.py"
  path.write_text("VALUE = 2\n", encoding="utf-8")
  set_the_modification_time_of_a_file(path, TIME_OF_THE_OLD_FILES_OF_THE_PLANTED_PROJECT)


def damage_add_a_file_that_the_mutation_record_did_not_hold(root: Path) -> None:
  path = root / "python" / "another_module.py"
  path.write_text("VALUE = 1\n", encoding="utf-8")
  set_the_modification_time_of_a_file(path, TIME_OF_THE_OLD_FILES_OF_THE_PLANTED_PROJECT)


def damage_remove_a_file_that_the_mutation_record_held(root: Path) -> None:
  (root / "recipes" / "a_recipe.txt").unlink()


def damage_remove_the_hashes_from_the_mutation_record(root: Path) -> None:
  path = root / "evidence" / "phase_c9_2_gate_mutation_checks.json"
  content = read_strict_json_file_or_fail(path, "record")
  del content["frozen_snapshot_sha256_by_relative_path"]
  write_a_json_file_of_the_planted_project(path, content)


def damage_add_a_second_stale_mutation_record_for_the_gate_with_current_evidence(root: Path) -> None:
  content = read_strict_json_file_or_fail(root / "evidence" / "phase_c9_2_gate_mutation_checks.json", "record")
  content["gate"] = NAMES_OF_THE_STUB_GATE_FILES[PREFIX_OF_THE_GATE_WITH_CURRENT_EVIDENCE]
  content["frozen_snapshot_sha256_by_relative_path"]["spec/a_spec.json"] = "0" * 64
  write_a_json_file_of_the_planted_project(root / "evidence" / "phase_c9_1_gate_mutation_checks.json", content)


def damage_add_a_mutation_record_of_a_gate_that_no_row_names(root: Path) -> None:
  content = read_strict_json_file_or_fail(root / "evidence" / "phase_c9_2_gate_mutation_checks.json", "record")
  content["gate"] = "gate_c9_9_a_gate_that_no_row_names.py"
  content["frozen_snapshot_sha256_by_relative_path"]["spec/a_spec.json"] = "0" * 64
  write_a_json_file_of_the_planted_project(root / "evidence" / "phase_c9_9_gate_mutation_checks.json", content)


def damage_let_the_licence_report_say_met(root: Path) -> None:
  write_a_json_file_of_the_planted_project(root / RELATIVE_PATH_OF_THE_LICENCE_REPORT, {"rc_18_status": "MET: every licence is compatible"})


def damage_remove_the_licence_report(root: Path) -> None:
  (root / RELATIVE_PATH_OF_THE_LICENCE_REPORT).unlink()


def damage_remove_the_status_from_the_licence_report(root: Path) -> None:
  write_a_json_file_of_the_planted_project(root / RELATIVE_PATH_OF_THE_LICENCE_REPORT, {"something_else": "NOT MET"})


def damage_repeat_a_row_in_the_map(root: Path) -> None:
  evidence_map = read_the_map_of_a_planted_project(root)
  evidence_map["rows"][5] = copy.deepcopy(evidence_map["rows"][4])
  write_the_map_of_a_planted_project(root, evidence_map)


def damage_remove_the_last_row_of_the_map(root: Path) -> None:
  evidence_map = read_the_map_of_a_planted_project(root)
  del evidence_map["rows"][-1]
  write_the_map_of_a_planted_project(root, evidence_map)


def damage_swap_two_rows_of_the_map(root: Path) -> None:
  evidence_map = read_the_map_of_a_planted_project(root)
  evidence_map["rows"][1], evidence_map["rows"][2] = evidence_map["rows"][2], evidence_map["rows"][1]
  write_the_map_of_a_planted_project(root, evidence_map)


def damage_add_a_member_to_the_map(root: Path) -> None:
  evidence_map = read_the_map_of_a_planted_project(root)
  evidence_map["an_extra_member"] = 1
  write_the_map_of_a_planted_project(root, evidence_map)


def damage_add_a_member_to_a_row_of_the_map(root: Path) -> None:
  change_a_row_of_the_map_of_a_planted_project(root, "RC-02", lambda row: row.update({"an_extra_member": 1}))


def damage_name_a_gate_that_no_file_has(root: Path) -> None:
  change_a_row_of_the_map_of_a_planted_project(root, "RC-02", lambda row: row.update({"gates": ["gate_c9_7_"]}))


def damage_name_a_gate_prefix_that_two_files_have(root: Path) -> None:
  path = root / "gates" / "gate_c9_1_another_file_with_the_same_prefix.py"
  path.write_text(write_the_text_of_a_stub_gate(PREFIX_OF_THE_GATE_WITH_CURRENT_EVIDENCE).replace("phase_c9_1_stub", "phase_c9_1_other"), encoding="utf-8")


def damage_name_something_that_is_not_a_gate_prefix(root: Path) -> None:
  change_a_row_of_the_map_of_a_planted_project(root, "RC-02", lambda row: row.update({"gates": ["gate_c9_1"]}))


def damage_name_a_text_that_the_gate_file_does_not_hold(root: Path) -> None:
  change_a_row_of_the_map_of_a_planted_project(root, "RC-07", lambda row: row["named_tests"][0].update({"text_that_the_gate_file_must_hold": "a text that no gate file holds"}))


def damage_name_a_test_of_a_gate_that_the_row_does_not_name(root: Path) -> None:
  change_a_row_of_the_map_of_a_planted_project(root, "RC-07", lambda row: row["named_tests"][0].update({"gate": PREFIX_OF_THE_GATE_WITHOUT_EVIDENCE}))


def damage_name_a_member_path_that_the_evidence_does_not_have(root: Path) -> None:
  change_a_row_of_the_map_of_a_planted_project(root, "RC-07", lambda row: row["facts_read_from_evidence_files"][0].update({"member_path": ["no_such_member"]}))


def damage_name_a_fact_that_is_a_list(root: Path) -> None:
  change_a_row_of_the_map_of_a_planted_project(root, "RC-07", lambda row: row["facts_read_from_evidence_files"][0].update({"member_path": ["names"]}))


def damage_name_a_fact_that_is_a_boolean(root: Path) -> None:
  path = path_of_the_evidence_of_a_stub_gate(root, PREFIX_OF_THE_GATE_WITH_CURRENT_EVIDENCE)
  content = read_strict_json_file_or_fail(path, "evidence")
  content["total_cases"] = True
  write_a_json_file_of_the_planted_project(path, content)


def damage_type_a_number_in_a_sentence(root: Path) -> None:
  change_a_row_of_the_map_of_a_planted_project(root, "RC-05", lambda row: row.update({"what_the_repository_does_not_do_yet": ["finish the work of 42 cases"]}))


def damage_type_a_character_that_is_not_ascii_in_a_claim(root: Path) -> None:
  change_a_row_of_the_map_of_a_planted_project(root, "RC-02", lambda row: row.update({"claim_as_the_contract_states_it": "a claim with a caf\u00e9 in it"}))


def damage_type_a_character_that_is_not_ascii(root: Path) -> None:
  change_a_row_of_the_map_of_a_planted_project(root, "RC-02", lambda row: row.update({"notes": ["a note with a caf\u00e9 in it"]}))


def damage_type_a_number_in_the_name_of_a_named_test(root: Path) -> None:
  change_a_row_of_the_map_of_a_planted_project(root, "RC-07", lambda row: row["named_tests"][0].update({"name": "RC-07: a test of 4242 cases"}))


def damage_make_the_licence_flag_a_text(root: Path) -> None:
  change_a_row_of_the_map_of_a_planted_project(root, "RC-18", lambda row: row.update({"the_licence_report_decides_the_status": "yes"}))


def damage_write_an_evidence_file_that_repeats_a_member_name(root: Path) -> None:
  path_of_the_evidence_of_a_stub_gate(root, PREFIX_OF_THE_GATE_WITH_CURRENT_EVIDENCE).write_text('{"written_at_utc": "2023-11-14T22:30:00Z", "written_at_utc": "2023-11-14T22:30:01Z"}\n', encoding="utf-8")


def damage_write_an_evidence_file_that_is_not_json(root: Path) -> None:
  path_of_the_evidence_of_a_stub_gate(root, PREFIX_OF_THE_GATE_WITH_CURRENT_EVIDENCE).write_text("this is not JSON\n", encoding="utf-8")


def damage_let_a_gate_write_two_evidence_files(root: Path) -> None:
  path = path_of_a_stub_gate(root, PREFIX_OF_THE_GATE_WITH_CURRENT_EVIDENCE)
  path.write_text(path.read_text(encoding="utf-8") + '  toolchain.write_evidence_json("phase_c9_1_a_second_file", {})\n', encoding="utf-8")


def damage_let_a_gate_write_no_evidence_file(root: Path) -> None:
  path = path_of_a_stub_gate(root, PREFIX_OF_THE_GATE_WITH_CURRENT_EVIDENCE)
  path.write_text(path.read_text(encoding="utf-8").replace("toolchain.write_evidence_json", "print"), encoding="utf-8")


def damage_let_a_gate_write_its_evidence_under_a_name_that_is_an_f_string(root: Path) -> None:
  """The name is an f-string without a placeholder: it is a text, but not a literal, and the table needs a literal (the gate's own reader of a gate file says so too)."""
  path = path_of_a_stub_gate(root, PREFIX_OF_THE_GATE_WITH_CURRENT_EVIDENCE)
  path.write_text(path.read_text(encoding="utf-8").replace('write_evidence_json("', 'write_evidence_json(f"'), encoding="utf-8")


def damage_remove_the_map(root: Path) -> None:
  (root / RELATIVE_PATH_OF_THE_EVIDENCE_MAP).unlink()


def damage_make_the_map_not_json(root: Path) -> None:
  (root / RELATIVE_PATH_OF_THE_EVIDENCE_MAP).write_text("[1, 2,", encoding="utf-8")


def damage_remove_the_tool_that_judges_mutation_records(root: Path) -> None:
  (root / "tools" / FILE_NAME_OF_THE_TOOL_THAT_JUDGES_MUTATION_RECORDS).unlink()


def damage_write_a_mutation_record_that_is_not_json(root: Path) -> None:
  (root / "evidence" / "phase_c9_2_gate_mutation_checks.json").write_text("{not json", encoding="utf-8")


def damage_change_the_format_of_the_map(root: Path) -> None:
  evidence_map = read_the_map_of_a_planted_project(root)
  evidence_map["format"] = "another-format-v9"
  write_the_map_of_a_planted_project(root, evidence_map)


def damage_leave_a_claim_empty(root: Path) -> None:
  change_a_row_of_the_map_of_a_planted_project(root, "RC-02", lambda row: row.update({"claim_as_the_contract_states_it": "  "}))


def damage_name_the_same_gate_twice(root: Path) -> None:
  change_a_row_of_the_map_of_a_planted_project(root, "RC-02", lambda row: row.update({"gates": [PREFIX_OF_THE_GATE_WITH_CURRENT_EVIDENCE, PREFIX_OF_THE_GATE_WITH_CURRENT_EVIDENCE]}))


def damage_name_no_gate(root: Path) -> None:
  change_a_row_of_the_map_of_a_planted_project(root, "RC-02", lambda row: row.update({"gates": []}))


def damage_name_a_gate_prefix_without_a_letter(root: Path) -> None:
  change_a_row_of_the_map_of_a_planted_project(root, "RC-02", lambda row: row.update({"gates": ["gate_9_1_"]}))


def damage_name_a_gate_prefix_with_a_capital_letter(root: Path) -> None:
  change_a_row_of_the_map_of_a_planted_project(root, "RC-02", lambda row: row.update({"gates": ["gate_C9_1_"]}))


def damage_make_a_list_of_sentences_a_text(root: Path) -> None:
  change_a_row_of_the_map_of_a_planted_project(root, "RC-05", lambda row: row.update({"what_the_repository_does_not_do_yet": "a text, not a list"}))


def damage_leave_a_sentence_empty(root: Path) -> None:
  change_a_row_of_the_map_of_a_planted_project(root, "RC-05", lambda row: row.update({"what_the_repository_does_not_do_yet": ["  "]}))


def damage_make_the_named_tests_a_text(root: Path) -> None:
  change_a_row_of_the_map_of_a_planted_project(root, "RC-07", lambda row: row.update({"named_tests": "a text, not a list"}))


def damage_add_a_member_to_a_named_test(root: Path) -> None:
  change_a_row_of_the_map_of_a_planted_project(root, "RC-07", lambda row: row["named_tests"][0].update({"an_extra_member": 1}))


def damage_leave_the_text_of_a_named_test_empty(root: Path) -> None:
  change_a_row_of_the_map_of_a_planted_project(root, "RC-07", lambda row: row["named_tests"][0].update({"text_that_the_gate_file_must_hold": "  "}))


def damage_type_a_character_that_is_not_ascii_in_the_name_of_a_named_test(root: Path) -> None:
  change_a_row_of_the_map_of_a_planted_project(root, "RC-07", lambda row: row["named_tests"][0].update({"name": "RC-07: a test of caf\u00e9"}))


def damage_make_the_facts_a_text(root: Path) -> None:
  change_a_row_of_the_map_of_a_planted_project(root, "RC-07", lambda row: row.update({"facts_read_from_evidence_files": "a text, not a list"}))


def damage_add_a_member_to_a_fact(root: Path) -> None:
  change_a_row_of_the_map_of_a_planted_project(root, "RC-07", lambda row: row["facts_read_from_evidence_files"][0].update({"an_extra_member": 1}))


def damage_leave_the_label_of_a_fact_empty(root: Path) -> None:
  change_a_row_of_the_map_of_a_planted_project(root, "RC-07", lambda row: row["facts_read_from_evidence_files"][0].update({"label": "  "}))


def damage_type_a_number_in_the_label_of_a_fact(root: Path) -> None:
  change_a_row_of_the_map_of_a_planted_project(root, "RC-07", lambda row: row["facts_read_from_evidence_files"][0].update({"label": "cases that the stub gate counted, 12345 of them"}))


def damage_name_an_evidence_file_of_a_fact_with_a_path(root: Path) -> None:
  change_a_row_of_the_map_of_a_planted_project(root, "RC-07", lambda row: row["facts_read_from_evidence_files"][0].update({"evidence_file": "evidence/phase_c9_1_stub_with_current_evidence.json"}))


def damage_name_an_evidence_file_of_a_fact_that_is_not_a_json_file(root: Path) -> None:
  change_a_row_of_the_map_of_a_planted_project(root, "RC-07", lambda row: row["facts_read_from_evidence_files"][0].update({"evidence_file": "phase_c9_1_stub_with_current_evidence.txt"}))


def damage_leave_a_member_path_empty(root: Path) -> None:
  change_a_row_of_the_map_of_a_planted_project(root, "RC-07", lambda row: row["facts_read_from_evidence_files"][0].update({"member_path": []}))


def damage_put_a_fraction_in_a_member_path(root: Path) -> None:
  change_a_row_of_the_map_of_a_planted_project(root, "RC-07", lambda row: row["facts_read_from_evidence_files"][0].update({"member_path": [1.5]}))


def damage_put_a_boolean_in_a_member_path(root: Path) -> None:
  change_a_row_of_the_map_of_a_planted_project(root, "RC-07", lambda row: row["facts_read_from_evidence_files"][0].update({"member_path": [True]}))


def damage_let_a_fact_hold_a_text_that_is_not_ascii(root: Path) -> None:
  path = path_of_the_evidence_of_a_stub_gate(root, PREFIX_OF_THE_GATE_WITH_CURRENT_EVIDENCE)
  content = read_strict_json_file_or_fail(path, "evidence")
  content["a_text_that_is_not_ascii"] = "caf\u00e9"
  write_a_json_file_of_the_planted_project(path, content)
  change_a_row_of_the_map_of_a_planted_project(root, "RC-07", lambda row: row["facts_read_from_evidence_files"][0].update({"member_path": ["a_text_that_is_not_ascii"]}))


def damage_write_the_planted_defects_of_the_mutation_record_as_a_dictionary(root: Path) -> None:
  path = root / "evidence" / "phase_c9_2_gate_mutation_checks.json"
  content = read_strict_json_file_or_fail(path, "the mutation record")
  content["mutations"] = {"a": "caught", "b": "caught"}
  write_a_json_file_of_the_planted_project(path, content)


def damage_remove_the_list_of_planted_defects_from_the_mutation_record(root: Path) -> None:
  path = root / "evidence" / "phase_c9_2_gate_mutation_checks.json"
  content = read_strict_json_file_or_fail(path, "the mutation record")
  del content["mutations"]
  write_a_json_file_of_the_planted_project(path, content)


DAMAGES_AFTER_WHICH_THE_STATUSES_ARE_CHANGED: List[Tuple[str, Callable[[Path], None], Dict[str, str], Dict[str, str]]] = [
    # (name, the damage, the status of each role that differs from the status without damage, a text that the problems of a role's first row must hold)
    ("the evidence file of the gate that had current evidence is deleted", damage_delete_the_evidence_of_the_gate_with_current_evidence,
     {"ready": "NOT MET", "plain": "NOT MET", "mixed": "NOT MET", "open": "NOT MET", "both": "NOT MET"}, {"plain": "has no evidence file"}),
    ("a file of python/ is newer than every evidence", damage_touch_a_file_of_python_after_the_evidence,
     {"ready": "PARTIAL", "plain": "PARTIAL", "recorded": "PARTIAL"}, {"plain": "is older than `python/a_module.py`", "recorded": "is older than `python/a_module.py`"}),
    ("a file of javascript/ is newer than every evidence", damage_touch_a_file_of_javascript_after_the_evidence,
     {"ready": "PARTIAL", "plain": "PARTIAL", "recorded": "PARTIAL"}, {"plain": "is older than `javascript/a_file.mjs`"}),
    ("a file of circuits/ is newer than every evidence", damage_touch_a_file_of_circuits_after_the_evidence,
     {"ready": "PARTIAL", "plain": "PARTIAL", "recorded": "PARTIAL"}, {"plain": "is older than `circuits/a_circuit.circom`"}),
    ("a file of spec/ is newer than every evidence", damage_touch_a_file_of_spec_after_the_evidence,
     {"ready": "PARTIAL", "plain": "PARTIAL", "recorded": "PARTIAL"}, {"plain": "is older than `spec/a_spec.json`"}),
    ("a file of recipes/ is newer than every evidence", damage_touch_a_file_of_recipes_after_the_evidence,
     {"ready": "PARTIAL", "plain": "PARTIAL", "recorded": "PARTIAL"}, {"plain": "is older than `recipes/a_recipe.txt`"}),
    ("a file of tools/ is newer than every evidence", damage_touch_a_file_of_tools_after_the_evidence,
     {"ready": "PARTIAL", "plain": "PARTIAL", "recorded": "PARTIAL"}, {"plain": "is older than `tools/a_tool.py`"}),
    ("a file has exactly the time at which the evidence was written", damage_set_a_file_to_exactly_the_time_of_the_evidence, {}, {}),
    ("a file is one second newer than the evidence", damage_set_a_file_to_one_second_after_the_evidence,
     {"ready": "PARTIAL", "plain": "PARTIAL", "recorded": "PARTIAL"}, {"plain": "is older than `python/a_module.py`"}),
    ("a file is half a second newer than the evidence (the evidence knows whole seconds only)", damage_set_a_file_to_half_a_second_after_the_evidence, {}, {}),
    ("the gate file is newer than its own evidence", damage_touch_the_gate_file_after_its_evidence,
     {"ready": "PARTIAL", "plain": "PARTIAL", "mixed": "PARTIAL", "open": "PARTIAL", "both": "PARTIAL"}, {"plain": "is older than `gates/gate_c9_1_a_stub_gate_with_current_evidence.py`"}),
    ("the evidence holds no time of writing", damage_remove_the_time_of_writing_from_the_evidence,
     {"ready": "PARTIAL", "plain": "PARTIAL", "mixed": "PARTIAL", "open": "PARTIAL", "both": "PARTIAL"}, {"plain": "holds no time of writing"}),
    ("the time of writing is not a time", damage_write_a_time_of_writing_that_is_not_a_time,
     {"ready": "PARTIAL", "plain": "PARTIAL", "mixed": "PARTIAL", "open": "PARTIAL", "both": "PARTIAL"}, {"plain": "holds no time of writing"}),
    ("a hashed file is changed and keeps its old time", damage_change_a_hashed_file_but_keep_its_old_time, {"recorded": "PARTIAL"}, {"recorded": "is NOT CURRENT"}),
    ("a file is added that the mutation record did not hold", damage_add_a_file_that_the_mutation_record_did_not_hold, {"recorded": "PARTIAL"}, {"recorded": "is NOT CURRENT"}),
    ("a file that the mutation record held is removed", damage_remove_a_file_that_the_mutation_record_held, {"recorded": "PARTIAL"}, {"recorded": "is NOT CURRENT"}),
    ("the mutation record holds no hashes", damage_remove_the_hashes_from_the_mutation_record, {"recorded": "PARTIAL"}, {"recorded": "is NO RECORD"}),
    ("a second, stale mutation record names the gate with current evidence", damage_add_a_second_stale_mutation_record_for_the_gate_with_current_evidence,
     {"ready": "PARTIAL", "plain": "PARTIAL", "mixed": "PARTIAL", "open": "PARTIAL", "both": "PARTIAL"}, {"plain": "phase_c9_1_gate_mutation_checks.json"}),
    ("scratch files, mutation tools, the report tool and caches are newer than every evidence", damage_touch_scratch_files_mutation_tools_the_report_tool_and_caches_after_the_evidence, {}, {}),
    ("a definitions module of planted defects is newer than every evidence (no gate runs it, but a mutation record holds it)", damage_add_a_definitions_module_of_planted_defects_after_the_evidence,
     {"recorded": "PARTIAL"}, {"recorded": "is NOT CURRENT"}),
    ("a file below a node_modules directory is newer than every evidence (plain evidence skips it, the mutation report does not)", damage_add_a_file_below_a_node_modules_directory_after_the_evidence,
     {"recorded": "PARTIAL"}, {"recorded": "is NOT CURRENT"}),
    ("files outside the six directories are newer than every evidence", damage_touch_files_outside_the_six_directories_after_the_evidence, {}, {}),
    ("a stale mutation record of a gate that no row names", damage_add_a_mutation_record_of_a_gate_that_no_row_names, {}, {}),
    ("the mutation record holds no list of planted defects (the table shows a question mark)", damage_remove_the_list_of_planted_defects_from_the_mutation_record, {}, {}),
    ("the mutation record holds its planted defects as a dictionary (the table counts them)", damage_write_the_planted_defects_of_the_mutation_record_as_a_dictionary, {}, {}),
]
DAMAGES_THAT_THE_TOOL_MUST_REFUSE: List[Tuple[str, Callable[[Path], None], str]] = [
    ("the licence report says MET", damage_let_the_licence_report_say_met, "this tool knows only the answer that begins with NOT MET"),
    ("the licence report is missing", damage_remove_the_licence_report, "docs/DEPENDENCY_LICENCE_REPORT.json"),
    ("the licence report has no status", damage_remove_the_status_from_the_licence_report, "has no rc_18_status"),
    ("a row of the map is repeated and another is missing", damage_repeat_a_row_in_the_map, "once each, in order"),
    ("the last row of the map is missing", damage_remove_the_last_row_of_the_map, "exactly 27 rows"),
    ("two rows of the map are swapped", damage_swap_two_rows_of_the_map, "once each, in order"),
    ("the map has an extra member", damage_add_a_member_to_the_map, "exactly the members"),
    ("a row of the map has an extra member", damage_add_a_member_to_a_row_of_the_map, "exactly the members"),
    ("a row names a gate that no file has", damage_name_a_gate_that_no_file_has, "must name exactly one file"),
    ("a row names a gate prefix that two files have", damage_name_a_gate_prefix_that_two_files_have, "must name exactly one file"),
    ("a row names something that is not a gate prefix", damage_name_something_that_is_not_a_gate_prefix, "is not the name prefix of a gate file"),
    ("a named test whose text the gate file does not hold", damage_name_a_text_that_the_gate_file_does_not_hold, "does not hold the text"),
    ("a named test of a gate that the row does not name", damage_name_a_test_of_a_gate_that_the_row_does_not_name, "is not one of the gates of the row"),
    ("a fact whose member path the evidence does not have", damage_name_a_member_path_that_the_evidence_does_not_have, "does not have"),
    ("a fact that is a list", damage_name_a_fact_that_is_a_list, "is not a whole number or a text"),
    ("a fact that is a boolean", damage_name_a_fact_that_is_a_boolean, "is not a whole number or a text"),
    ("a typed sentence holds a number", damage_type_a_number_in_a_sentence, "holds the number"),
    ("a typed sentence holds a character that is not ASCII", damage_type_a_character_that_is_not_ascii, "RC-02: notes[0] holds a character that is not plain ASCII"),
    ("the claim holds a character that is not ASCII", damage_type_a_character_that_is_not_ascii_in_a_claim, "RC-02: claim_as_the_contract_states_it holds a character that is not plain ASCII"),
    ("the name of a named test holds a number", damage_type_a_number_in_the_name_of_a_named_test, "holds the number"),
    ("the licence flag is a text", damage_make_the_licence_flag_a_text, "must be true or false"),
    ("the map has another format", damage_change_the_format_of_the_map, "has the format"),
    ("a claim is empty", damage_leave_a_claim_empty, "must be the contract's words"),
    ("a row names the same gate twice", damage_name_the_same_gate_twice, "gates must be a list of at least one gate name prefix, each once"),
    ("a row names no gate", damage_name_no_gate, "gates must be a list of at least one gate name prefix, each once"),
    ("a gate prefix without a letter", damage_name_a_gate_prefix_without_a_letter, "is not the name prefix of a gate file"),
    ("a gate prefix with a capital letter", damage_name_a_gate_prefix_with_a_capital_letter, "is not the name prefix of a gate file"),
    ("a list of typed sentences is a text", damage_make_a_list_of_sentences_a_text, "must be a list"),
    ("a typed sentence is empty", damage_leave_a_sentence_empty, "must be a sentence"),
    ("the named tests are a text", damage_make_the_named_tests_a_text, "named_tests must be a list"),
    ("a named test has an extra member", damage_add_a_member_to_a_named_test, "must be an object with exactly the members"),
    ("the text that finds a named test is empty", damage_leave_the_text_of_a_named_test_empty, "every member must be a non-empty text"),
    ("the name of a named test holds a character that is not ASCII", damage_type_a_character_that_is_not_ascii_in_the_name_of_a_named_test, "RC-07: named_tests[0] holds a character that is not plain ASCII"),
    ("the facts are a text", damage_make_the_facts_a_text, "facts_read_from_evidence_files must be a list"),
    ("a fact has an extra member", damage_add_a_member_to_a_fact, "must be an object with exactly the members"),
    ("the label of a fact is empty", damage_leave_the_label_of_a_fact_empty, "label must be a sentence"),
    ("the label of a fact holds a number", damage_type_a_number_in_the_label_of_a_fact, "holds the number"),
    ("a fact names an evidence file with a path", damage_name_an_evidence_file_of_a_fact_with_a_path, "evidence_file must be the name of a .json file"),
    ("a fact names an evidence file that is not a .json file", damage_name_an_evidence_file_of_a_fact_that_is_not_a_json_file, "evidence_file must be the name of a .json file"),
    ("a fact has an empty member path", damage_leave_a_member_path_empty, "member_path must be a non-empty list"),
    ("a fact has a fraction in its member path", damage_put_a_fraction_in_a_member_path, "member_path must be a non-empty list"),
    ("a fact has a boolean in its member path", damage_put_a_boolean_in_a_member_path, "member_path must be a non-empty list"),
    ("an evidence file repeats a member name", damage_write_an_evidence_file_that_repeats_a_member_name, "is not strict JSON"),
    ("an evidence file is not JSON", damage_write_an_evidence_file_that_is_not_json, "is not strict JSON"),
    ("a gate writes two evidence files", damage_let_a_gate_write_two_evidence_files, "must write exactly one evidence file"),
    ("a gate writes no evidence file", damage_let_a_gate_write_no_evidence_file, "must write exactly one evidence file"),
    ("a gate writes its evidence under a name that is an f-string, not a literal", damage_let_a_gate_write_its_evidence_under_a_name_that_is_an_f_string, "must write exactly one evidence file"),
    ("the map is missing", damage_remove_the_map, "the evidence map cannot be read"),
    ("the map is not JSON", damage_make_the_map_not_json, "the evidence map is not strict JSON"),
    ("the tool that judges mutation records is missing", damage_remove_the_tool_that_judges_mutation_records, "the tool that judges mutation records is missing"),
    ("a mutation record is not JSON", damage_write_a_mutation_record_that_is_not_json, "is not strict JSON"),
    ("a fact holds a text that is not ASCII (the Markdown would not be plain ASCII)", damage_let_a_fact_hold_a_text_that_is_not_ascii, "holds a character that is not plain ASCII"),
]


def check_the_tool_on_one_planted_project_with_one_damage_or_fail(root_of_all_planted_projects: Path, rows_of_the_real_map: List[Dict[str, Any]], case_number: int, name_of_the_damage: str,
                                                                  damage: Optional[Callable[[Path], None]], expected_status_of_each_role: Optional[Dict[str, str]],
                                                                  text_that_the_problems_of_a_role_must_hold: Dict[str, str], fragment_of_the_refusal: Optional[str]) -> None:
  root = root_of_all_planted_projects / f"case_{case_number:02d}"
  build_the_planted_project(root, rows_of_the_real_map)
  if damage is not None:
    damage(root)
  exit_code, standard_output, standard_error, directory_of_the_tables = run_the_tool_on_a_planted_project(root)
  where = f"planted damage {case_number} ({name_of_the_damage})"
  if fragment_of_the_refusal is not None:
    require(exit_code == 1, f"{where}: the tool must refuse with exit code 1; it exited {exit_code} (stdout {standard_output[-200:]!r})")
    require("the table cannot be made:" in standard_error and fragment_of_the_refusal in standard_error, f"{where}: the refusal must say {fragment_of_the_refusal!r}; it says {standard_error[-300:]!r}")
    require(not directory_of_the_tables.exists(), f"{where}: a refused run must write nothing (not even the output directory)")
    return
  require(exit_code == 0, f"{where}: the tool must write the table; it exited {exit_code}: {standard_error[-300:]}")
  statuses = read_the_statuses_of_a_table_directory(directory_of_the_tables)
  status_of_each_role = dict(STATUS_OF_EACH_ROLE_WITHOUT_DAMAGE)
  status_of_each_role.update(expected_status_of_each_role or {})
  expected_statuses = write_the_expected_statuses_from_the_statuses_of_the_roles(status_of_each_role)
  require(statuses == expected_statuses, f"{where}: the tool says {[(rc, status) for rc, status in statuses.items() if status != expected_statuses[rc]][:3]} where the statuses must be "
                                         f"{[(rc, expected_statuses[rc]) for rc, status in statuses.items() if status != expected_statuses[rc]][:3]}")
  table = read_strict_json_file_or_fail(directory_of_the_tables / FILE_NAME_OF_THE_JSON_TABLE, "the table")
  rows_by_rc = {row["rc"]: row for row in table["rows"]}
  if damage is None:
    # the undamaged planted project, in words that do not come from the constants that built it: a wrong constant would build a project and an expectation that agree with each other (found by mutation
    # testing on 2026-12-17: the constant of the number of checks of the third stub gate, and the constant of the number in the evidence, could be changed and nothing said so)
    numbers_of_checks_by_gate_file = {gate["gate_file"]: gate["number_of_checks"] for row in table["rows"] for gate in row["gates"]}
    require(numbers_of_checks_by_gate_file == {"gate_c9_1_a_stub_gate_with_current_evidence.py": 3, "gate_c9_2_a_stub_gate_that_has_a_mutation_record.py": 5, "gate_c9_3_a_stub_gate_without_any_evidence.py": None},
            f"{where}: the numbers of checks of the three stub gates are {numbers_of_checks_by_gate_file}; the third states none")
    require(rows_by_rc["RC-07"]["facts"] == [{"label": "cases that the stub gate counted", "read_from": "phase_c9_1_stub_with_current_evidence.json member total_cases", "value": 123456},
                                           {"label": "the second name in a list of the evidence", "read_from": "phase_c9_1_stub_with_current_evidence.json member names.1", "value": "second"}],
            f"{where}: the facts of RC-07 are {rows_by_rc['RC-07']['facts']}")
  for role, text in text_that_the_problems_of_a_role_must_hold.items():
    first_row_of_the_role = rows_by_rc[ROWS_OF_EACH_ROLE_OF_THE_PLANTED_PROJECT[role][0]]
    require(any(text in problem for problem in first_row_of_the_role["problems_with_the_evidence"]), f"{where}: no problem of {first_row_of_the_role['rc']} says {text!r}: {first_row_of_the_role['problems_with_the_evidence'][:2]}")
  if not any(status_of_each_role[role] != STATUS_OF_EACH_ROLE_WITHOUT_DAMAGE[role] for role in status_of_each_role):
    require(not any(row["problems_with_the_evidence"] for row in table["rows"] if row["status"] in ("MET", "READY")), f"{where}: a row that is MET or READY lists problems")
  # the planted project's own table must be what the gate's own checker accepts
  evidence_map = read_the_map_of_a_planted_project(root)
  check_the_two_table_files_or_fail((directory_of_the_tables / FILE_NAME_OF_THE_JSON_TABLE).read_text(encoding="utf-8"), (directory_of_the_tables / FILE_NAME_OF_THE_MARKDOWN_TABLE).read_text(encoding="utf-8"),
                                    root, evidence_map, None, "NOT MET as the contract sentence states it" if (root / RELATIVE_PATH_OF_THE_LICENCE_REPORT).is_file() else None)
  derive_the_expected_rows_and_compare_them_with_a_table_or_fail(root, table, evidence_map, "NOT MET as the contract sentence states it")


def check_the_check_mode_of_the_tool_or_fail(root_of_all_planted_projects: Path, rows_of_the_real_map: List[Dict[str, Any]]) -> int:
  """`--check` writes nothing, exits 0 when the two files are what the tool writes now, and exits 1 (naming the file) when a file differs, is missing, or the evidence has changed. Returns the number of runs."""
  root = root_of_all_planted_projects / "check_mode"
  build_the_planted_project(root, rows_of_the_real_map)
  number_of_runs = 0
  exit_code, standard_output, standard_error, directory_of_the_tables = run_the_tool_on_a_planted_project(root)
  number_of_runs += 1
  require(exit_code == 0, f"the tool must write the table of the planted project: {standard_error[-300:]}")
  require(sorted(path.name for path in directory_of_the_tables.iterdir()) == [FILE_NAME_OF_THE_JSON_TABLE, FILE_NAME_OF_THE_MARKDOWN_TABLE], "the tool must write exactly the two table files into the output directory")
  counts_of_the_planted_table = read_strict_json_file_or_fail(directory_of_the_tables / FILE_NAME_OF_THE_JSON_TABLE, "the table")["number_of_rows_with_each_status"]
  require(standard_output.startswith("wrote ") and FILE_NAME_OF_THE_JSON_TABLE in standard_output and FILE_NAME_OF_THE_MARKDOWN_TABLE in standard_output
          and all(f"{status} {counts_of_the_planted_table[status]}" in standard_output for status in THE_CLOSED_LIST_OF_STATUS_VALUES),
          f"the tool must say which files it wrote and how many rows have each status: {standard_output[-300:]!r}")
  require(not (root / "docs" / FILE_NAME_OF_THE_JSON_TABLE).exists(), "the tool wrote into docs/ of the project although --output-directory named another directory")
  table_json_text = (directory_of_the_tables / FILE_NAME_OF_THE_JSON_TABLE).read_text(encoding="utf-8")
  table_markdown_text = (directory_of_the_tables / FILE_NAME_OF_THE_MARKDOWN_TABLE).read_text(encoding="utf-8")
  require(not re.search(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", table_json_text + table_markdown_text) and "written_at_utc" not in table_json_text, "the table files must hold no time (a second run must give the same bytes)")
  exit_code, standard_output, standard_error, _ = run_the_tool_on_a_planted_project(root, ["--check"], directory_of_the_tables)
  number_of_runs += 1
  require(exit_code == 0 and "what the tool writes now" in standard_output, f"--check must accept the files that the tool wrote: exit {exit_code}: {standard_error[-200:]}")
  exit_code, _, _, second_directory = run_the_tool_on_a_planted_project(root, output_directory=root_of_all_planted_projects / "check_mode_second_run")
  number_of_runs += 1
  require(exit_code == 0 and (second_directory / FILE_NAME_OF_THE_JSON_TABLE).read_text(encoding="utf-8") == table_json_text and (second_directory / FILE_NAME_OF_THE_MARKDOWN_TABLE).read_text(encoding="utf-8") == table_markdown_text,
          "a second run on the same inputs must give the same bytes")
  # one letter of the JSON file changed
  path_of_the_json_table = directory_of_the_tables / FILE_NAME_OF_THE_JSON_TABLE
  path_of_the_json_table.write_text(table_json_text.replace("RC-05", "RC-5x", 1), encoding="utf-8")
  exit_code, _, standard_error, _ = run_the_tool_on_a_planted_project(root, ["--check"], directory_of_the_tables)
  number_of_runs += 1
  require(exit_code == 1 and FILE_NAME_OF_THE_JSON_TABLE in standard_error and FILE_NAME_OF_THE_MARKDOWN_TABLE not in standard_error, f"--check must exit 1 and name only the JSON file: exit {exit_code}: {standard_error[-200:]}")
  require(path_of_the_json_table.read_text(encoding="utf-8") == table_json_text.replace("RC-05", "RC-5x", 1), "--check must not write the file that differs")
  path_of_the_json_table.write_text(table_json_text, encoding="utf-8")
  # a missing Markdown file
  path_of_the_markdown_table = directory_of_the_tables / FILE_NAME_OF_THE_MARKDOWN_TABLE
  path_of_the_markdown_table.unlink()
  exit_code, _, standard_error, _ = run_the_tool_on_a_planted_project(root, ["--check"], directory_of_the_tables)
  number_of_runs += 1
  require(exit_code == 1 and FILE_NAME_OF_THE_MARKDOWN_TABLE in standard_error and not path_of_the_markdown_table.exists(), f"--check must exit 1, name the missing Markdown file and not create it: exit {exit_code}: {standard_error[-200:]}")
  path_of_the_markdown_table.write_text(table_markdown_text, encoding="utf-8")
  # the evidence changes after the table was written
  damage_delete_the_evidence_of_the_gate_with_current_evidence(root)
  exit_code, _, standard_error, _ = run_the_tool_on_a_planted_project(root, ["--check"], directory_of_the_tables)
  number_of_runs += 1
  require(exit_code == 1 and "differ" in standard_error, f"--check must exit 1 when an evidence file has disappeared since the table was written: exit {exit_code}: {standard_error[-200:]}")
  # a usage error: exit code 2, and nothing is written
  directory_for_the_usage_error = root_of_all_planted_projects / "usage_error_tables"
  exit_code, _, standard_error, _ = run_the_tool_on_a_planted_project(root, ["--no-such-option"], directory_for_the_usage_error)
  number_of_runs += 1
  require(exit_code == 2 and "usage" in standard_error.lower() and not directory_for_the_usage_error.exists(), f"an unknown option must give exit code 2 and write nothing: exit {exit_code}: {standard_error[-200:]}")
  # an output directory that does not exist, below two that do not exist either
  nested_project = root_of_all_planted_projects / "nested_output_directory"
  build_the_planted_project(nested_project, rows_of_the_real_map)
  nested_output_directory = root_of_all_planted_projects / "a_directory_that_does_not_exist" / "and_another" / "tables"
  exit_code, _, standard_error, _ = run_the_tool_on_a_planted_project(nested_project, output_directory=nested_output_directory)
  number_of_runs += 1
  require(exit_code == 0 and sorted(path.name for path in nested_output_directory.iterdir()) == [FILE_NAME_OF_THE_JSON_TABLE, FILE_NAME_OF_THE_MARKDOWN_TABLE],
          f"the tool must make the output directory and the directories above it: exit {exit_code}: {standard_error[-200:]}")
  # the defaults: the tool is copied into a project, and run with no option at all and from another working directory; it reads that project and writes docs/ of that project
  project_with_the_tool_inside = root_of_all_planted_projects / "default_paths"
  build_the_planted_project(project_with_the_tool_inside, rows_of_the_real_map)
  copy_of_the_tool = project_with_the_tool_inside / RELATIVE_PATH_OF_THE_TOOL
  shutil.copy2(PROJECT_ROOT / RELATIVE_PATH_OF_THE_TOOL, copy_of_the_tool)
  set_the_modification_time_of_a_file(copy_of_the_tool, TIME_OF_THE_OLD_FILES_OF_THE_PLANTED_PROJECT)
  for extra_arguments in ((), ("--check",)):
    completed = subprocess.run([sys.executable, "-B", str(copy_of_the_tool), *extra_arguments], capture_output=True, text=True, timeout=300, cwd=str(root_of_all_planted_projects))
    number_of_runs += 1
    require(completed.returncode == 0, f"the copy of the tool, run with {list(extra_arguments)} and no other option, must read its own project and write docs/ of that project: exit {completed.returncode}: {completed.stderr[-300:]}")
  statuses_with_the_tool_inside = read_the_statuses_of_a_table_directory(project_with_the_tool_inside / "docs")
  expected_statuses_with_the_tool_inside = write_the_expected_statuses_from_the_statuses_of_the_roles(dict(STATUS_OF_EACH_ROLE_WITHOUT_DAMAGE, recorded="PARTIAL"))  # the copy is a file that the record did not hold
  require(statuses_with_the_tool_inside == expected_statuses_with_the_tool_inside, "the statuses of the project that holds a copy of the tool are not those that the rules give")
  return number_of_runs


# ------------------------------------------------------------------------------------------------------------------------------------------------------------------ negative controls: planted damage that the gate's own checkers must refuse
def find_the_row_with_a_name(rows: List[Dict[str, Any]], rc: str) -> Dict[str, Any]:
  return next(row for row in rows if row["rc"] == rc)


def make_the_negative_controls_of_the_checker_of_the_two_table_files() -> List[Tuple[str, Callable[[Dict[str, Any], str, Dict[str, Any]], Tuple[Any, str, Dict[str, Any]]], str]]:
  """(name, damage, fragment of the refusal). A damage takes deep copies of the table (a dict), the Markdown text and the evidence map, and returns the damaged three (the table may come back as raw text)."""
  controls: List[Tuple[str, Callable[[Dict[str, Any], str, Dict[str, Any]], Tuple[Any, str, Dict[str, Any]]], str]] = []

  def add(name: str, fragment: str) -> Callable[[Callable[[Dict[str, Any], str, Dict[str, Any]], Tuple[Any, str, Dict[str, Any]]]], None]:
    def register(damage: Callable[[Dict[str, Any], str, Dict[str, Any]], Tuple[Any, str, Dict[str, Any]]]) -> None:
      controls.append((name, damage, fragment))
    return register

  @add("a status outside the closed list", "is not in the closed list")
  def _(table, markdown, evidence_map):
    find_the_row_with_a_name(table["rows"], "RC-05")["status"] = "DONE"
    return table, markdown, evidence_map

  @add("a row is missing", "must hold 27 rows")
  def _(table, markdown, evidence_map):
    del table["rows"][26]
    return table, markdown, evidence_map

  @add("two rows are swapped", "once each, in order")
  def _(table, markdown, evidence_map):
    table["rows"][1], table["rows"][2] = table["rows"][2], table["rows"][1]
    return table, markdown, evidence_map

  @add("the counts are wrong", "the counts of the table are")
  def _(table, markdown, evidence_map):
    table["number_of_rows_with_each_status"]["MET"] += 1
    return table, markdown, evidence_map

  @add("the counts name another status", "must name exactly the four statuses")
  def _(table, markdown, evidence_map):
    table["number_of_rows_with_each_status"]["DONE"] = table["number_of_rows_with_each_status"].pop("MET")
    return table, markdown, evidence_map

  @add("a claim is changed by one letter", "the claim differs from the one in the evidence map")
  def _(table, markdown, evidence_map):
    find_the_row_with_a_name(table["rows"], "RC-04")["claim_as_the_contract_states_it"] += "x"
    return table, markdown, evidence_map

  @add("the evidence column is changed", "the evidence column differs")
  def _(table, markdown, evidence_map):
    find_the_row_with_a_name(table["rows"], "RC-04")["evidence_asked_for_by_the_contract"] = "a test"
    return table, markdown, evidence_map

  @add("a status has no sentence", "the status has no sentence")
  def _(table, markdown, evidence_map):
    find_the_row_with_a_name(table["rows"], "RC-03")["status_sentence"] = ""
    return table, markdown, evidence_map

  @add("a MET row lists a problem", "a MET row has no problem with the evidence")
  def _(table, markdown, evidence_map):
    find_the_row_with_a_name(table["rows"], "RC-02")["problems_with_the_evidence"] = ["gate C9.1 has no evidence file"]
    return table, markdown, evidence_map

  @add("a MET row whose gate has no current evidence", "a MET row needs the evidence of every gate")
  def _(table, markdown, evidence_map):
    find_the_row_with_a_name(table["rows"], "RC-02")["gates"][0]["evidence_is_newer_than_every_file_the_gate_could_see"] = False
    return table, markdown, evidence_map

  @add("a MET row whose gate has a mutation record that is not current", "a MET row needs the evidence of every gate")
  def _(table, markdown, evidence_map):
    find_the_row_with_a_name(table["rows"], "RC-06")["gates"][0]["mutation_records"][0]["verdict"] = "NOT CURRENT"
    return table, markdown, evidence_map

  @add("a MET row that still has work for the human", "a MET row has no problem with the evidence, nothing for the human to do")
  def _(table, markdown, evidence_map):
    find_the_row_with_a_name(table["rows"], "RC-01")["status"] = "MET"
    find_the_row_with_a_name(table["rows"], "RC-01")["status_sentence"] = SENTENCE_OF_A_MET_ROW
    return table, markdown, evidence_map

  @add("a PARTIAL row with work left undone is called READY", "a READY row has current evidence")
  def _(table, markdown, evidence_map):
    find_the_row_with_a_name(table["rows"], "RC-05")["status"] = "READY"
    find_the_row_with_a_name(table["rows"], "RC-05")["status_sentence"] = SENTENCE_OF_A_READY_ROW
    return table, markdown, evidence_map

  @add("a NOT MET row without a problem", "a NOT MET row (not the licence row)")
  def _(table, markdown, evidence_map):
    find_the_row_with_a_name(table["rows"], "RC-03")["problems_with_the_evidence"] = []
    return table, markdown, evidence_map

  @add("a NOT MET row whose gate has evidence", "a NOT MET row (not the licence row)")
  def _(table, markdown, evidence_map):
    find_the_row_with_a_name(table["rows"], "RC-04")["status"] = "NOT MET"
    find_the_row_with_a_name(table["rows"], "RC-04")["status_sentence"] = SENTENCE_OF_A_NOT_MET_ROW_WHOSE_GATES_HAVE_NO_EVIDENCE
    return table, markdown, evidence_map

  @add("a PARTIAL row without a problem and without work left undone", "a PARTIAL row has either problems")
  def _(table, markdown, evidence_map):
    find_the_row_with_a_name(table["rows"], "RC-04")["problems_with_the_evidence"] = []
    return table, markdown, evidence_map

  @add("RC-01 is MET after the human's work was taken out of the map and the table", "only the human can make true")
  def _(table, markdown, evidence_map):
    for row in (find_the_row_with_a_name(table["rows"], "RC-01"), find_the_row_with_a_name(evidence_map["rows"], "RC-01")):
      row["what_is_the_humans_to_do"] = []
    find_the_row_with_a_name(table["rows"], "RC-01")["status"] = "MET"
    find_the_row_with_a_name(table["rows"], "RC-01")["status_sentence"] = SENTENCE_OF_A_MET_ROW
    return table, markdown, evidence_map

  @add("RC-17 is MET after the human's work was taken out of the map and the table", "only the human can make true")
  def _(table, markdown, evidence_map):
    for row in (find_the_row_with_a_name(table["rows"], "RC-17"), find_the_row_with_a_name(evidence_map["rows"], "RC-17")):
      row["what_is_the_humans_to_do"] = []
    find_the_row_with_a_name(table["rows"], "RC-17")["status"] = "MET"
    find_the_row_with_a_name(table["rows"], "RC-17")["status_sentence"] = SENTENCE_OF_A_MET_ROW
    return table, markdown, evidence_map

  @add("the licence row says MET", "the row of the licence sentence must be NOT MET")
  def _(table, markdown, evidence_map):
    find_the_row_with_a_name(table["rows"], "RC-18")["status"] = "MET"
    return table, markdown, evidence_map

  @add("the sentence of the licence row does not hold the text of the licence report", "the sentence must hold the text of the licence report")
  def _(table, markdown, evidence_map):
    find_the_row_with_a_name(table["rows"], "RC-18")["status_sentence"] = "the licence is settled"
    return table, markdown, evidence_map

  @add("a number of a fact is changed", "the numbers of the row are not the numbers that the evidence files hold now")
  def _(table, markdown, evidence_map):
    find_the_row_with_a_name(table["rows"], "RC-07")["facts"][0]["value"] += 1
    return table, markdown, evidence_map

  @add("a fact is dropped from a row", "the numbers of the row are not the numbers that the evidence files hold now")
  def _(table, markdown, evidence_map):
    find_the_row_with_a_name(table["rows"], "RC-07")["facts"] = []
    return table, markdown, evidence_map

  @add("the table says a gate has evidence that is not there", "the table is wrong about whether")
  def _(table, markdown, evidence_map):
    find_the_row_with_a_name(table["rows"], "RC-03")["gates"][0]["evidence_is_present"] = True
    return table, markdown, evidence_map

  @add("the table gives a wrong number of checks", "checks for")
  def _(table, markdown, evidence_map):
    find_the_row_with_a_name(table["rows"], "RC-02")["gates"][0]["number_of_checks"] += 1
    return table, markdown, evidence_map

  @add("a named test is changed", "differs from the evidence map")
  def _(table, markdown, evidence_map):
    find_the_row_with_a_name(table["rows"], "RC-07")["named_tests"][0]["text_found_in_the_gate_file"] = "another text"
    return table, markdown, evidence_map

  @add("a gate is taken out of a row", "the gates of the row are not the gates of the evidence map")
  def _(table, markdown, evidence_map):
    find_the_row_with_a_name(table["rows"], "RC-04")["gates"].pop()
    return table, markdown, evidence_map

  @add("the format name is changed", "has the format")
  def _(table, markdown, evidence_map):
    table["format"] = "airs-zkpr-contract-status-table-v0"
    return table, markdown, evidence_map

  @add("the hash of the evidence map is wrong", "made from another evidence map")
  def _(table, markdown, evidence_map):
    table["sha256_hexadecimal_of_the_evidence_map"] = "0" * 64
    return table, markdown, evidence_map

  @add("a list of the table differs from the map", "differs from the evidence map")
  def _(table, markdown, evidence_map):
    find_the_row_with_a_name(table["rows"], "RC-05")["what_the_repository_does_not_do_yet"] = []
    return table, markdown, evidence_map

  @add("the JSON repeats a member name", "is not strict JSON")
  def _(table, markdown, evidence_map):
    text = json.dumps(table, indent=2, sort_keys=True) + "\n"
    return text.replace('  "format": "airs-zkpr-contract-status-table-v1",\n', '  "format": "airs-zkpr-contract-status-table-v1",\n  "format": "airs-zkpr-contract-status-table-v1",\n', 1), markdown, evidence_map

  @add("the JSON is not in the canonical form", "canonical form")
  def _(table, markdown, evidence_map):
    return json.dumps(table, indent=4, sort_keys=True, ensure_ascii=True) + "\n", markdown, evidence_map

  @add("what_the_statuses_mean lacks a status", "what_the_statuses_mean must explain exactly the four statuses")
  def _(table, markdown, evidence_map):
    del table["what_the_statuses_mean"]["READY"]
    return table, markdown, evidence_map

  @add("the sentence of a MET row is another", "the sentence of a MET row is not the one that the rules give")
  def _(table, markdown, evidence_map):
    find_the_row_with_a_name(table["rows"], "RC-02")["status_sentence"] = "everything is fine"
    return table, markdown, evidence_map

  @add("the sentence of a READY row is another", "the sentence of a READY row is not the one that the rules give")
  def _(table, markdown, evidence_map):
    find_the_row_with_a_name(table["rows"], "RC-01")["status_sentence"] = "nearly done"
    return table, markdown, evidence_map

  @add("the sentence of a PARTIAL row with problems is another", "the sentence of a PARTIAL row is not the one that the rules give")
  def _(table, markdown, evidence_map):
    find_the_row_with_a_name(table["rows"], "RC-04")["status_sentence"] = "something is missing"
    return table, markdown, evidence_map

  @add("the sentence of a PARTIAL row with work left undone is another", "the sentence of a PARTIAL row is not the one that the rules give")
  def _(table, markdown, evidence_map):
    find_the_row_with_a_name(table["rows"], "RC-05")["status_sentence"] = "something is missing"
    return table, markdown, evidence_map

  @add("the sentence of a NOT MET row is another", "the sentence of a NOT MET row is not the one that the rules give")
  def _(table, markdown, evidence_map):
    find_the_row_with_a_name(table["rows"], "RC-03")["status_sentence"] = "nothing was run"
    return table, markdown, evidence_map

  @add("the sentence of the licence row holds the report's text and more", "the sentence of the licence row is not the one that the rules give")
  def _(table, markdown, evidence_map):
    row = find_the_row_with_a_name(table["rows"], "RC-18")
    row["status_sentence"] += " (settled)"
    return table, markdown, evidence_map

  @add("the Markdown prose is changed", "the Markdown table is not what the JSON table's words give")
  def _(table, markdown, evidence_map):
    return table, markdown.replace("Do not edit it by hand", "Edit it by hand", 1), evidence_map

  @add("a section of the Markdown is missing", "the Markdown table is not what the JSON table's words give")
  def _(table, markdown, evidence_map):
    return table, markdown.replace("## What this table does not show\n", "", 1), evidence_map

  @add("a cell of a gate table of the Markdown is changed", "the Markdown table is not what the JSON table's words give")
  def _(table, markdown, evidence_map):
    return table, markdown.replace("| C9.1 | 3 |", "| C9.1 | 4 |", 1), evidence_map

  @add("a bullet of the Markdown is lost", "the Markdown table is not what the JSON table's words give")
  def _(table, markdown, evidence_map):
    return table, markdown.replace("- a note that holds no number\n", "", 1), evidence_map

  @add("the Markdown does not end with a line feed", "the Markdown table is not what the JSON table's words give")
  def _(table, markdown, evidence_map):
    return table, markdown.rstrip("\n"), evidence_map

  @add("the Markdown heading of a row says another status", "the headings of the Markdown table")
  def _(table, markdown, evidence_map):
    return table, markdown.replace("### RC-02: MET", "### RC-02: PARTIAL", 1), evidence_map

  @add("the Markdown has no summary line for a row", "the summary table of the Markdown")
  def _(table, markdown, evidence_map):
    return table, "\n".join(line for line in markdown.split("\n") if not line.startswith("| RC-04 |")), evidence_map

  @add("the Markdown summary line says another status", "the summary table of the Markdown")
  def _(table, markdown, evidence_map):
    return table, markdown.replace("| RC-02 | MET |", "| RC-02 | PARTIAL |", 1), evidence_map

  @add("the Markdown counts line is wrong", "the Markdown table does not hold the line")
  def _(table, markdown, evidence_map):
    return table, re.sub(r"(Rows by status: MET )(\d+)", lambda matched: matched.group(1) + str(int(matched.group(2)) + 1), markdown, count=1), evidence_map

  @add("the Markdown holds a number that no evidence explains", "that no evidence file, check count or row count explains")
  def _(table, markdown, evidence_map):
    return table, markdown + "\nThe gates ran 4242 cases.\n", evidence_map

  @add("the Markdown holds a character that is not ASCII", "plain ASCII")
  def _(table, markdown, evidence_map):
    return table, markdown + "\ncaf\u00e9\n", evidence_map

  # each of the next controls is the one damage that only ONE requirement of the checker refuses (found by mutation testing on 2026-12-17: the requirement could be removed and no control noticed)
  @add("the table has an extra member", "must be an object with exactly the members")
  def _(table, markdown, evidence_map):
    table["a_member_that_the_table_does_not_have"] = 1
    return table, markdown, evidence_map

  @add("a row of the table has an extra member", "a row of the table must hold exactly the members")
  def _(table, markdown, evidence_map):
    find_the_row_with_a_name(table["rows"], "RC-05")["a_member_that_a_row_does_not_have"] = 1
    return table, markdown, evidence_map

  @add("a claim is changed in the table and in the map, so that the two agree and the contract's words do not", "the claim is not the contract's word for word")
  def _(table, markdown, evidence_map):
    for row in (find_the_row_with_a_name(table["rows"], "RC-04"), find_the_row_with_a_name(evidence_map["rows"], "RC-04")):
      row["claim_as_the_contract_states_it"] += " and more"
    return table, markdown, evidence_map

  @add("a gate entry of a row has an extra member", "a gate entry must hold exactly the members")
  def _(table, markdown, evidence_map):
    find_the_row_with_a_name(table["rows"], "RC-02")["gates"][0]["a_member_that_a_gate_entry_does_not_have"] = 1
    return table, markdown, evidence_map

  @add("the table names a gate file that is not in gates/", "which is not in gates/")
  def _(table, markdown, evidence_map):
    find_the_row_with_a_name(table["rows"], "RC-02")["gates"][0]["gate_file"] = "gate_c9_9_a_gate_file_that_does_not_exist.py"
    return table, markdown, evidence_map

  @add("the table names another evidence file for a gate", "the table names the evidence file")
  def _(table, markdown, evidence_map):
    find_the_row_with_a_name(table["rows"], "RC-02")["gates"][0]["evidence_file"] = "phase_c9_9_another_evidence_file.json"
    return table, markdown, evidence_map

  @add("the table says that the evidence of a gate that has none is current", "a missing evidence file cannot be newer or older")
  def _(table, markdown, evidence_map):
    find_the_row_with_a_name(table["rows"], "RC-03")["gates"][0]["evidence_is_newer_than_every_file_the_gate_could_see"] = True
    return table, markdown, evidence_map

  @add("a mutation record has a verdict that is none of the three", "has the verdict")
  def _(table, markdown, evidence_map):
    find_the_row_with_a_name(table["rows"], "RC-06")["gates"][0]["mutation_records"][0]["verdict"] = "MAYBE CURRENT"
    return table, markdown, evidence_map

  @add("a named test is dropped from a row of the table", "named tests; the evidence map has")
  def _(table, markdown, evidence_map):
    find_the_row_with_a_name(table["rows"], "RC-07")["named_tests"] = []
    return table, markdown, evidence_map

  @add("a row whose gate has no evidence at all is called PARTIAL", "is NOT MET, not PARTIAL")
  def _(table, markdown, evidence_map):
    row = find_the_row_with_a_name(table["rows"], "RC-03")
    row["status"] = "PARTIAL"
    row["status_sentence"] = SENTENCE_OF_A_PARTIAL_ROW_WHOSE_EVIDENCE_HAS_A_PROBLEM
    return table, markdown, evidence_map

  return controls


def make_the_negative_controls_of_the_comparison_with_the_oracle() -> List[Tuple[str, Callable[[Dict[str, Any]], None], str]]:
  """(name, damage of a table made by the tool, fragment of the refusal of derive_the_expected_rows_and_compare_them_with_a_table_or_fail). The damages change the table in place."""
  controls: List[Tuple[str, Callable[[Dict[str, Any]], None], str]] = []

  def add(name: str, fragment: str) -> Callable[[Callable[[Dict[str, Any]], None]], None]:
    def register(damage: Callable[[Dict[str, Any]], None]) -> None:
      controls.append((name, damage, fragment))
    return register

  @add("a MET row is called PARTIAL", "the evidence says MET")
  def _(table):
    find_the_row_with_a_name(table["rows"], "RC-02")["status"] = "PARTIAL"

  @add("a PARTIAL row is called MET", "the evidence says PARTIAL")
  def _(table):
    find_the_row_with_a_name(table["rows"], "RC-04")["status"] = "MET"

  @add("a NOT MET row is called PARTIAL", "the evidence says NOT MET")
  def _(table):
    find_the_row_with_a_name(table["rows"], "RC-03")["status"] = "PARTIAL"

  @add("a READY row is called MET", "the evidence says READY")
  def _(table):
    find_the_row_with_a_name(table["rows"], "RC-01")["status"] = "MET"

  @add("a problem is taken out of a row", "the gate's own reading finds")
  def _(table):
    find_the_row_with_a_name(table["rows"], "RC-04")["problems_with_the_evidence"] = []

  @add("a problem is replaced by another sentence", "no problem of the table says")
  def _(table):
    find_the_row_with_a_name(table["rows"], "RC-04")["problems_with_the_evidence"] = ["something else is wrong"]

  @add("a gate is said to have evidence that is not newer", "evidence_is_newer_than_every_file_the_gate_could_see")
  def _(table):
    find_the_row_with_a_name(table["rows"], "RC-02")["gates"][0]["evidence_is_newer_than_every_file_the_gate_could_see"] = False

  @add("a gate is said to hold no time of writing", "evidence_holds_a_time_of_writing")
  def _(table):
    find_the_row_with_a_name(table["rows"], "RC-02")["gates"][0]["evidence_holds_a_time_of_writing"] = False

  @add("a gate is given another number of checks", "number_of_checks")
  def _(table):
    find_the_row_with_a_name(table["rows"], "RC-02")["gates"][0]["number_of_checks"] = 99

  @add("a mutation record is called not current", "the mutation records of the table are not the gate's own reading of them")
  def _(table):
    find_the_row_with_a_name(table["rows"], "RC-06")["gates"][0]["mutation_records"][0]["verdict"] = "NOT CURRENT"

  @add("a mutation record is given another number of planted defects", "the mutation records of the table are not the gate's own reading of them")
  def _(table):
    find_the_row_with_a_name(table["rows"], "RC-06")["gates"][0]["mutation_records"][0]["planted_defects"] += 1

  @add("a mutation record is left out", "the mutation records of the table are not the gate's own reading of them")
  def _(table):
    find_the_row_with_a_name(table["rows"], "RC-06")["gates"][0]["mutation_records"] = []

  return controls


def make_the_negative_controls_of_the_check_of_the_typed_expectations_of_the_map() -> List[Tuple[str, Callable[[List[Dict[str, Any]]], None], Optional[str]]]:
  """Damage to the rows of the REAL evidence map (a copy, in memory) and the text that the refusal must hold; None means that the change must be accepted."""
  controls: List[Tuple[str, Callable[[List[Dict[str, Any]]], None], Optional[str]]] = []

  def make_a_damage_that_removes_the_last_named_test(rc: str) -> Callable[[List[Dict[str, Any]]], None]:
    def damage(rows: List[Dict[str, Any]]) -> None:
      find_the_row_with_a_name(rows, rc)["named_tests"].pop()
    return damage

  def make_a_damage_that_repeats_the_first_named_test(rc: str) -> Callable[[List[Dict[str, Any]]], None]:
    def damage(rows: List[Dict[str, Any]]) -> None:
      row = find_the_row_with_a_name(rows, rc)
      row["named_tests"].append(copy.deepcopy(row["named_tests"][0]))
    return damage

  def make_a_damage_that_renames_the_named_tests_without_one_of_the_words(rc: str, words_that_stay: Sequence[str]) -> Callable[[List[Dict[str, Any]]], None]:
    def damage(rows: List[Dict[str, Any]]) -> None:
      for named_test in find_the_row_with_a_name(rows, rc)["named_tests"]:
        named_test["name"] = " ".join(words_that_stay) if words_that_stay else "a name without the words"
    return damage

  for rc in sorted(EXACT_NUMBER_OF_NAMED_TESTS_THAT_THE_CONTRACT_ASKS_FOR_BY_ROW):
    controls.append((f"{rc} has one named test too few", make_a_damage_that_removes_the_last_named_test(rc), f"{rc}: the contract asks for"))
    controls.append((f"{rc} has one named test too many", make_a_damage_that_repeats_the_first_named_test(rc), f"{rc}: the contract asks for"))
  for rc, words_of_the_row in sorted(WORDS_THAT_THE_NAMES_OF_THE_NAMED_TESTS_OF_EACH_ROW_MUST_HOLD.items()):
    for word in words_of_the_row:
      controls.append((f"the names of the named tests of {rc} lack {word!r} (they hold the other words of the row)",
                       make_a_damage_that_renames_the_named_tests_without_one_of_the_words(rc, [other for other in words_of_the_row if other != word]), f"{rc}: no named test says {word!r}"))

  def damage_name_a_text_that_no_gate_file_holds(rows: List[Dict[str, Any]]) -> None:
    find_the_row_with_a_name(rows, "RC-03")["named_tests"][0]["text_that_the_gate_file_must_hold"] = "a text that is in no gate file 5d41402abc4b2a76"

  def damage_name_a_gate_that_does_not_exist(rows: List[Dict[str, Any]]) -> None:
    find_the_row_with_a_name(rows, "RC-03")["named_tests"][0]["gate"] = "gate_z9_9_"

  def make_a_damage_that_empties_a_list(rc: str, list_name: str) -> Callable[[List[Dict[str, Any]]], None]:
    def damage(rows: List[Dict[str, Any]]) -> None:
      find_the_row_with_a_name(rows, rc)[list_name] = []
    return damage

  def damage_say_that_the_licence_report_does_not_decide_the_licence_row(rows: List[Dict[str, Any]]) -> None:
    find_the_row_with_a_name(rows, ROW_OF_THE_LICENCE_SENTENCE)["the_licence_report_decides_the_status"] = False

  def damage_let_the_licence_report_decide_a_second_row(rows: List[Dict[str, Any]]) -> None:
    find_the_row_with_a_name(rows, "RC-02")["the_licence_report_decides_the_status"] = True

  def damage_remove_one_fact_of_rc_04(rows: List[Dict[str, Any]]) -> None:
    find_the_row_with_a_name(rows, "RC-04")["facts_read_from_evidence_files"].pop()

  def damage_remove_the_facts_of_rc_24(rows: List[Dict[str, Any]]) -> None:
    find_the_row_with_a_name(rows, "RC-24")["facts_read_from_evidence_files"] = []

  def damage_point_a_fact_at_a_member_that_is_a_text(rows: List[Dict[str, Any]]) -> None:
    find_the_row_with_a_name(rows, "RC-04")["facts_read_from_evidence_files"][0]["member_path"] = ["written_at_utc"]

  def damage_point_a_fact_at_a_member_that_does_not_exist(rows: List[Dict[str, Any]]) -> None:
    find_the_row_with_a_name(rows, "RC-04")["facts_read_from_evidence_files"][0]["member_path"] = ["a_member_that_no_evidence_file_has"]

  def damage_point_a_fact_at_an_evidence_file_that_does_not_exist_yet(rows: List[Dict[str, Any]]) -> None:
    find_the_row_with_a_name(rows, "RC-04")["facts_read_from_evidence_files"][0]["evidence_file"] = "phase_z9_9_an_evidence_file_that_a_gate_has_not_written_yet.json"

  controls.append(("a named test whose text no gate file holds", damage_name_a_text_that_no_gate_file_holds, "does not hold the text"))
  controls.append(("a named test that names a gate that does not exist", damage_name_a_gate_that_does_not_exist, "must name exactly one file of gates/"))
  for rc in ROWS_THAT_MUST_SHOW_WHAT_THE_REPOSITORY_DOES_NOT_DO_YET:
    controls.append((f"{rc} loses the list of what the repository does not do yet", make_a_damage_that_empties_a_list(rc, "what_the_repository_does_not_do_yet"), f"{rc}: the map must say what the repository does not do yet"))
  for rc in ROWS_WHOSE_CLAIM_ONLY_THE_HUMAN_CAN_MAKE_TRUE:
    controls.append((f"{rc} loses the human's act", make_a_damage_that_empties_a_list(rc, "what_is_the_humans_to_do"), f"{rc}: the map must name the human's act"))
  controls.append(("the licence row is not decided by the licence report", damage_say_that_the_licence_report_does_not_decide_the_licence_row, "RC-18 must be decided by the licence report"))
  controls.append(("a second row is decided by the licence report", damage_let_the_licence_report_decide_a_second_row, "exactly one row (RC-18) is decided by the licence report"))
  controls.append(("RC-04 reads one fact too few", damage_remove_one_fact_of_rc_04, "RC-04: the map must read at least 2 fact(s)"))
  controls.append(("RC-24 reads no fact", damage_remove_the_facts_of_rc_24, "RC-24: the map must read at least 1 fact(s)"))
  controls.append(("a fact points at a member that is a text", damage_point_a_fact_at_a_member_that_is_a_text, "must be a whole number"))
  controls.append(("a fact points at a member that does not exist", damage_point_a_fact_at_a_member_that_does_not_exist, "has no member"))
  controls.append(("a fact points at an evidence file that no gate has written yet (accepted: the table leaves the fact out)", damage_point_a_fact_at_an_evidence_file_that_does_not_exist_yet, None))
  return controls


def make_the_negative_controls_of_the_check_of_the_views_of_the_gates() -> List[Tuple[str, Dict[str, Dict[str, Any]], Optional[str]]]:
  good_view = {"gate_identifier": "C9.1", "gate_file": "gate_c9_1_a_planted_gate.py", "calls_on_a_failure_path": 0, "calls_outside_the_function_main": 0}
  return [
      ("a gate whose evidence call is in `main` and on no failure path (accepted)", {"gate_c9_1_": dict(good_view)}, None),
      ("a gate that writes its evidence in a failure path", {"gate_c9_1_": dict(good_view, calls_on_a_failure_path=1)}, "is in an `except` or `finally` block"),
      ("a gate that writes its evidence outside `main`", {"gate_c9_1_": dict(good_view, calls_outside_the_function_main=1)}, "is not in the function `main`"),
      ("a second gate that writes its evidence in a failure path (the first is fine)", {"gate_c9_1_": dict(good_view), "gate_c9_2_": dict(good_view, gate_identifier="C9.2", calls_on_a_failure_path=2)},
       "is in an `except` or `finally` block"),
  ]


def make_the_negative_controls_of_the_checker_of_the_evidence_map() -> List[Tuple[str, Callable[[Dict[str, Any], Dict[str, Tuple[str, str]]], None], str]]:
  """(name, damage of the map and of the typed contract rows, fragment of the refusal of check_the_evidence_map_or_fail)."""
  controls: List[Tuple[str, Callable[[Dict[str, Any], Dict[str, Tuple[str, str]]], None], str]] = []

  def add(name: str, fragment: str) -> Callable[[Callable[[Dict[str, Any], Dict[str, Tuple[str, str]]], None]], None]:
    def register(damage: Callable[[Dict[str, Any], Dict[str, Tuple[str, str]]], None]) -> None:
      controls.append((name, damage, fragment))
    return register

  @add("a row is missing from the map", "must hold 27 rows")
  def _(evidence_map, contract_rows):
    del evidence_map["rows"][3]

  @add("the rows of the map are not in order", "once each, in order")
  def _(evidence_map, contract_rows):
    evidence_map["rows"][3], evidence_map["rows"][4] = evidence_map["rows"][4], evidence_map["rows"][3]

  @add("a claim of the map is not the contract's", "the claim is not the contract's word for word")
  def _(evidence_map, contract_rows):
    contract_rows["RC-04"] = (contract_rows["RC-04"][0] + " and more", contract_rows["RC-04"][1])

  @add("an evidence column of the map is not the contract's", "the evidence column is not the contract's word for word")
  def _(evidence_map, contract_rows):
    contract_rows["RC-04"] = (contract_rows["RC-04"][0], "another evidence")

  @add("a typed sentence holds a number", "holds the number")
  def _(evidence_map, contract_rows):
    find_the_row_with_a_name(evidence_map["rows"], "RC-05")["what_the_repository_does_not_do_yet"] = ["finish the work of 12345 cases"]

  @add("a typed sentence is not ASCII", "must be a plain ASCII sentence")
  def _(evidence_map, contract_rows):
    find_the_row_with_a_name(evidence_map["rows"], "RC-05")["notes"] = ["a caf\u00e9"]

  @add("a typed sentence is empty", "must be a plain ASCII sentence")
  def _(evidence_map, contract_rows):
    find_the_row_with_a_name(evidence_map["rows"], "RC-05")["what_is_the_humans_to_do"] = [" "]

  @add("the name of a named test holds a number", "holds the number")
  def _(evidence_map, contract_rows):
    find_the_row_with_a_name(evidence_map["rows"], "RC-07")["named_tests"][0]["name"] = "a test of 4242 cases"

  @add("the text that finds a named test is too short", "is too short to mean anything")
  def _(evidence_map, contract_rows):
    find_the_row_with_a_name(evidence_map["rows"], "RC-07")["named_tests"][0]["text_that_the_gate_file_must_hold"] = "a"

  @add("a named test names a gate that is not of its row", "names a gate that is not one of the gates of the row")
  def _(evidence_map, contract_rows):
    find_the_row_with_a_name(evidence_map["rows"], "RC-07")["named_tests"][0]["gate"] = PREFIX_OF_THE_GATE_WITHOUT_EVIDENCE

  @add("the label of a fact holds a number", "holds the number")
  def _(evidence_map, contract_rows):
    find_the_row_with_a_name(evidence_map["rows"], "RC-07")["facts_read_from_evidence_files"][0]["label"] = "the 4242 cases"

  @add("the format of the map is another", "the evidence map must be an object of the format")
  def _(evidence_map, contract_rows):
    evidence_map["format"] = "another-format"

  # each of the next controls is the one damage that only ONE requirement of the checker refuses (found by mutation testing on 2026-12-17)
  @add("a typed sentence holds a number of two digits", "holds the number")
  def _(evidence_map, contract_rows):
    find_the_row_with_a_name(evidence_map["rows"], "RC-05")["what_the_repository_does_not_do_yet"] = ["finish the work of 42 cases"]

  @add("a claim of the map holds a character that is not ASCII", "must be plain ASCII text")
  def _(evidence_map, contract_rows):
    find_the_row_with_a_name(evidence_map["rows"], "RC-05")["claim_as_the_contract_states_it"] += " caf\u00e9"

  @add("an evidence column of the map is only spaces", "must be plain ASCII text")
  def _(evidence_map, contract_rows):
    find_the_row_with_a_name(evidence_map["rows"], "RC-05")["evidence_asked_for_by_the_contract"] = "   "

  @add("a claim is missing from a row of the map", "must be plain ASCII text")
  def _(evidence_map, contract_rows):
    del find_the_row_with_a_name(evidence_map["rows"], "RC-05")["claim_as_the_contract_states_it"]

  @add("a list of a row of the map is a text", "must be a list")
  def _(evidence_map, contract_rows):
    find_the_row_with_a_name(evidence_map["rows"], "RC-05")["notes"] = "a text where a list is meant"

  return controls


# the planted sources of gate files, with what the syntax tree reader must say about each: (name, source, calls that write evidence, stems, calls on a failure path, calls outside main, number of checks)
PLANTED_GATE_SOURCES_AND_WHAT_THE_SYNTAX_TREE_READER_MUST_SAY: List[Tuple[str, str, int, List[str], int, int, Optional[int]]] = [
    ("the usual gate", "NUMBER_OF_CHECKS = 4\ndef main():\n  for check in CHECKS:\n    check()\n  toolchain.write_evidence_json(\"phase_x_the_usual\", {})\n", 1, ["phase_x_the_usual"], 0, 0, 4),
    ("the call is in an except handler", "NUMBER_OF_CHECKS = 4\ndef main():\n  try:\n    run()\n  except Exception:\n    toolchain.write_evidence_json(\"phase_x_in_a_handler\", {})\n", 1, ["phase_x_in_a_handler"], 1, 0, 4),
    ("the call is in a finally block", "def main():\n  try:\n    run()\n  finally:\n    toolchain.write_evidence_json(\"phase_x_in_a_finally_block\", {})\n", 1, ["phase_x_in_a_finally_block"], 1, 0, None),
    ("the call is outside main", "NUMBER_OF_CHECKS = 2\ntoolchain.write_evidence_json(\"phase_x_outside_main\", {})\ndef main():\n  pass\n", 1, ["phase_x_outside_main"], 0, 1, 2),
    ("the call is in a function that main calls", "def write():\n  toolchain.write_evidence_json(\"phase_x_in_a_helper\", {})\ndef main():\n  write()\n", 1, ["phase_x_in_a_helper"], 0, 1, None),
    ("two calls", "def main():\n  toolchain.write_evidence_json(\"phase_x_first\", {})\n  toolchain.write_evidence_json(\"phase_x_second\", {})\n", 2, ["phase_x_first", "phase_x_second"], 0, 0, None),
    ("no call", "NUMBER_OF_CHECKS = 3\ndef main():\n  print(\"toolchain.write_evidence_json('in a string')\")\n", 0, [], 0, 0, 3),
    ("a name that is not a literal", "def main():\n  stem = \"phase_x_not_a_literal\"\n  toolchain.write_evidence_json(stem, {})\n", 1, [], 0, 0, None),
    ("a call by a plain name", "from toolchain import write_evidence_json\ndef main():\n  write_evidence_json(\"phase_x_a_plain_name\", {})\n", 1, ["phase_x_a_plain_name"], 0, 0, None),
    ("a number of checks with a type annotation", "NUMBER_OF_CHECKS: int = 5\ndef main():\n  toolchain.write_evidence_json(\"phase_x_annotated\", {})\n", 1, ["phase_x_annotated"], 0, 0, 5),
    ("a number of checks that is not a number", "NUMBER_OF_CHECKS = len(CHECKS)\ndef main():\n  toolchain.write_evidence_json(\"phase_x_computed\", {})\n", 1, ["phase_x_computed"], 0, 0, None),
    ("a number of checks that is a boolean", "NUMBER_OF_CHECKS = True\ndef main():\n  toolchain.write_evidence_json(\"phase_x_boolean\", {})\n", 1, ["phase_x_boolean"], 0, 0, None),
    ("a number of checks below the top level", "def helper():\n  NUMBER_OF_CHECKS = 9\ndef main():\n  toolchain.write_evidence_json(\"phase_x_nested\", {})\n", 1, ["phase_x_nested"], 0, 0, None),
]
CASES_OF_THE_READER_OF_THE_TIME_OF_WRITING: List[Tuple[str, Any, Optional[int]]] = [
    ("a time of writing", {"written_at_utc": "2023-11-14T22:13:20Z"}, 1_700_000_000),
    ("no time of writing", {"another": 1}, None),
    ("a time that is not a time", {"written_at_utc": "yesterday"}, None),
    ("a time of another form", {"written_at_utc": "2023-11-14 22:13:20"}, None),
    ("a time that is a number", {"written_at_utc": 1_700_000_000}, None),
    ("evidence that is not an object", ["written_at_utc"], None),
]
CASES_OF_THE_SCANNER_OF_NUMBERS_IN_A_MARKDOWN_TEXT: List[Tuple[str, str, Set[int], List[str]]] = [
    ("a number that the evidence holds", "The gates ran 4242 cases.", {4242}, []),
    ("a number that no evidence holds", "The gates ran 4242 cases.", {4243}, ["4242"]),
    ("a number in the contract's words", "> The vectors include 4242 cases.", set(), []),
    ("a number in a code span", "the file `phase_c2_10_x.json` holds it", set(), []),
    ("a number in an allowed token", "RC-18 and F64 and RFC 9162 and SHA-256 and RSA-2048 and P-256 and C2.10 and R12", set(), []),
    ("a number of one digit", "gate C8.9 ran 7 checks", set(), []),
    ("a number of two digits that no evidence holds", "The gates ran 42 cases.", set(), ["42"]),
    ("a number of three digits that no evidence holds", "The gates ran 100 cases.", set(), ["100"]),
    ("two numbers, one explained", "42 cases and 4242 cases", {42}, ["4242"]),
]
