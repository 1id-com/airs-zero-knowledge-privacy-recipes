"""Writes docs/REPOSITORY_CONTRACT_STATUS.json and docs/REPOSITORY_CONTRACT_STATUS.md: one row for each of the 27 claims that the draft makes about this repository (RC-01 to RC-27 of the
repository contract), with a status that THIS TOOL DERIVES FROM THE EVIDENCE of the gates, never one that a person typed (gate C8.9; DECISIONS F65).

WHAT A STATUS MEANS (closed list). MET: every gate that the row names has its evidence file, the evidence file is NEWER than every file that the gate could have seen, every mutation record of
each of those gates still describes the files of the tree (CURRENT), and the map names nothing that the repository does not do or that is the human's to do. READY: the same, and what is left is
the human's act (publishing the repository, publishing the packages, a git tag, the first run of the CI workflow). PARTIAL: the evidence is incomplete or not current, or the map names something
that the repository does not do yet. NOT MET: none of the gates of the row has an evidence file, or (for RC-18) the licence report says that the contract sentence is not met.

WHAT "NEWER" MEANS. A gate writes its evidence file only after every one of its checks has passed (gate C8.9 reads each gate file and shows that the only call that writes the file is not on a
failure path), and the file holds the time when it was written (`written_at_utc`). The evidence is judged CURRENT when that time is not earlier than the modification time of any file of
python/, tools/, recipes/, javascript/, spec/ and circuits/ (except the files that no gate runs) or of the gate file itself. This is the lighter test: it does not see a file that was edited
while the gate was running, and it relies on file times. The sharper test is the one for the mutation records, which hold the SHA-256 of every file that they tested: the tool asks
tools/report_which_mutation_evidence_still_describes_the_current_files.py (the same function that the report prints) for the verdict of each record.

INPUTS: docs/repository_contract_evidence_map.json (hand-written: for each row the gates, the named tests, the facts to read from evidence files, what is the human's and what is not done yet),
the gate files (the names of the evidence files that each writes, its NUMBER_OF_CHECKS, the text of each named test), the evidence files, and docs/DEPENDENCY_LICENCE_REPORT.json (RC-18). The
output holds no time and no hash of an evidence file, so a second run on the same tree gives the same bytes; it changes when an evidence file appears, disappears or becomes stale.

Usage: .venv312/bin/python tools/write_the_repository_contract_status_table.py [--check] [--project-root DIRECTORY] [--output-directory DIRECTORY]
  without an option: writes the two files into docs/; with --check: writes nothing and exits 1 when a file differs from what would be written; --project-root reads every input from another
  directory (gate C8.9 uses it on small planted projects); --output-directory writes (or, with --check, reads) the two files there instead of in docs/ of the project root.
Exit codes: 0 written (or identical with --check); 1 a file differs (--check) or an input is unusable (the message says which); 2 usage.
"""
from __future__ import annotations

import argparse
import calendar
import fnmatch
import functools
import hashlib
import importlib.util
import json
import os
import re
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent

PATH_OF_THE_EVIDENCE_MAP_BELOW_THE_PROJECT_ROOT = "docs/repository_contract_evidence_map.json"
PATH_OF_THE_LICENCE_REPORT_BELOW_THE_PROJECT_ROOT = "docs/DEPENDENCY_LICENCE_REPORT.json"
PATH_OF_THE_TOOL_THAT_JUDGES_MUTATION_RECORDS_BELOW_THE_PROJECT_ROOT = "tools/report_which_mutation_evidence_still_describes_the_current_files.py"
FILE_NAME_OF_THE_JSON_TABLE = "REPOSITORY_CONTRACT_STATUS.json"
FILE_NAME_OF_THE_MARKDOWN_TABLE = "REPOSITORY_CONTRACT_STATUS.md"
FORMAT_NAME_OF_THE_EVIDENCE_MAP = "airs-zkpr-contract-evidence-map-v1"
FORMAT_NAME_OF_THE_STATUS_TABLE = "airs-zkpr-contract-status-table-v1"

THE_CLOSED_LIST_OF_STATUS_VALUES = ("MET", "READY", "PARTIAL", "NOT MET")
NUMBER_OF_ROWS_OF_THE_CONTRACT = 27
NAMES_OF_THE_DIRECTORIES_WHOSE_FILES_A_GATE_COULD_SEE = ("python", "tools", "recipes", "javascript", "spec", "circuits")
# Files that no gate runs: a change to one of them cannot make the evidence of a gate describe other code. (The first three patterns are those of the mutation report; the fourth is added because the
# definitions of the planted defects are read only by the mutation tools.)
PATTERNS_OF_THE_FILES_THAT_NO_GATE_RUNS = ("tools/mutation_checks_of_*", "tools/report_which_mutation_evidence_*", "tools/scratch_*", "tools/mutation_definitions_of_*")
NAMES_OF_THE_DIRECTORIES_THAT_ARE_NOT_SEARCHED = ("__pycache__", "node_modules")
KEYS_OF_THE_EVIDENCE_MAP = ("format", "what_this_file_is", "the_claims_are_copied_word_for_word_from", "rows")
KEYS_OF_ONE_ROW_OF_THE_EVIDENCE_MAP = (
    "rc", "claim_as_the_contract_states_it", "evidence_asked_for_by_the_contract", "gates", "named_tests", "facts_read_from_evidence_files",
    "what_is_the_humans_to_do", "what_the_repository_does_not_do_yet", "the_licence_report_decides_the_status", "notes")
KEYS_OF_ONE_NAMED_TEST = ("name", "gate", "text_that_the_gate_file_must_hold")
KEYS_OF_ONE_FACT = ("label", "evidence_file", "member_path")
# A sentence that a person typed in the evidence map may hold a number of two or more digits only inside these tokens (names of rows, decisions, standards, recipes and gates): every other number of
# the table has to come from an evidence file, which the tool reads.
PATTERNS_OF_THE_TOKENS_THAT_MAY_HOLD_TWO_OR_MORE_DIGITS_IN_A_TYPED_SENTENCE = (r"RC-\d\d", r"F\d\d", r"RFC \d+", r"SHA-\d+", r"RSA-\d+", r"P-\d+", r"[A-Z]\d\.\d+", r"R\d+")
PATTERN_OF_THE_NAME_PREFIX_OF_A_GATE_FILE = re.compile(r"^gate_[a-z]+[0-9]+_[0-9]+_$")


class ContractTableInputProblem(Exception):
  """An input of the table is unusable; the message says which and why."""


# ------------------------------------------------------------------------------------------------------------------------------------------------------------------ reading files
def reject_a_json_object_that_repeats_a_member_name(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
  made: Dict[str, Any] = {}
  for member_name, member_value in pairs:
    if member_name in made:
      raise ValueError(f"the member name {member_name!r} appears twice in one object")
    made[member_name] = member_value
  return made


def read_a_json_file_strictly_or_raise_a_problem(path: Path, what_the_file_is: str) -> Any:
  try:
    text = path.read_text(encoding="utf-8")
  except OSError as error:
    raise ContractTableInputProblem(f"{what_the_file_is} cannot be read: {path}: {error.strerror or error}")
  try:
    return json.loads(text, object_pairs_hook=reject_a_json_object_that_repeats_a_member_name)
  except ValueError as error:
    raise ContractTableInputProblem(f"{what_the_file_is} is not strict JSON: {path}: {error}")


def refuse_a_text_that_is_not_plain_ascii_or_raise_a_problem(text: str, where_the_text_is: str) -> None:
  if not text.isascii():
    raise ContractTableInputProblem(f"{where_the_text_is} holds a character that is not plain ASCII")


# ------------------------------------------------------------------------------------------------------------------------------------------------------------------ the evidence map
def refuse_a_typed_sentence_that_holds_a_number_or_raise_a_problem(sentence: str, where_the_sentence_is: str) -> None:
  without_the_allowed_tokens = sentence
  for pattern in PATTERNS_OF_THE_TOKENS_THAT_MAY_HOLD_TWO_OR_MORE_DIGITS_IN_A_TYPED_SENTENCE:
    without_the_allowed_tokens = re.sub(pattern, " ", without_the_allowed_tokens)
  found_numbers = re.findall(r"\d{2,}", without_the_allowed_tokens)
  if found_numbers:
    raise ContractTableInputProblem(f"{where_the_sentence_is} holds the number {found_numbers[0]}: a number of the table must come from an evidence file (the tool reads it), not from a typed sentence")


def check_a_list_of_typed_sentences_or_raise_a_problem(value: Any, where_the_list_is: str) -> List[str]:
  if not isinstance(value, list):
    raise ContractTableInputProblem(f"{where_the_list_is} must be a list")
  for index, sentence in enumerate(value):
    where = f"{where_the_list_is}[{index}]"
    if not isinstance(sentence, str) or not sentence.strip():
      raise ContractTableInputProblem(f"{where} must be a sentence")
    refuse_a_text_that_is_not_plain_ascii_or_raise_a_problem(sentence, where)
    refuse_a_typed_sentence_that_holds_a_number_or_raise_a_problem(sentence, where)
  return value


def check_the_shape_of_the_evidence_map_or_raise_a_problem(evidence_map: Any) -> List[Dict[str, Any]]:
  if not isinstance(evidence_map, dict) or tuple(sorted(evidence_map)) != tuple(sorted(KEYS_OF_THE_EVIDENCE_MAP)):
    raise ContractTableInputProblem(f"the evidence map must be an object with exactly the members {list(KEYS_OF_THE_EVIDENCE_MAP)}")
  if evidence_map["format"] != FORMAT_NAME_OF_THE_EVIDENCE_MAP:
    raise ContractTableInputProblem(f"the evidence map has the format {evidence_map['format']!r}, not {FORMAT_NAME_OF_THE_EVIDENCE_MAP!r}")
  rows = evidence_map["rows"]
  if not isinstance(rows, list) or len(rows) != NUMBER_OF_ROWS_OF_THE_CONTRACT:
    raise ContractTableInputProblem(f"the evidence map must hold exactly {NUMBER_OF_ROWS_OF_THE_CONTRACT} rows, one for each of RC-01 to RC-27")
  for position, row in enumerate(rows):
    expected_name = f"RC-{position + 1:02d}"
    if not isinstance(row, dict) or tuple(sorted(row)) != tuple(sorted(KEYS_OF_ONE_ROW_OF_THE_EVIDENCE_MAP)):
      raise ContractTableInputProblem(f"row {position + 1} of the evidence map must be an object with exactly the members {list(KEYS_OF_ONE_ROW_OF_THE_EVIDENCE_MAP)}")
    if row["rc"] != expected_name:
      raise ContractTableInputProblem(f"row {position + 1} of the evidence map is {row['rc']!r}: the rows must be RC-01 to RC-27 once each, in order (expected {expected_name})")
    for member_name in ("claim_as_the_contract_states_it", "evidence_asked_for_by_the_contract"):
      if not isinstance(row[member_name], str) or not row[member_name].strip():
        raise ContractTableInputProblem(f"{expected_name}: {member_name} must be the contract's words")
      refuse_a_text_that_is_not_plain_ascii_or_raise_a_problem(row[member_name], f"{expected_name}: {member_name}")
    gates = row["gates"]
    if not isinstance(gates, list) or not gates or len(set(gates)) != len(gates):
      raise ContractTableInputProblem(f"{expected_name}: gates must be a list of at least one gate name prefix, each once")
    for prefix in gates:
      if not isinstance(prefix, str) or not PATTERN_OF_THE_NAME_PREFIX_OF_A_GATE_FILE.match(prefix):
        raise ContractTableInputProblem(f"{expected_name}: {prefix!r} is not the name prefix of a gate file (like gate_c2_5_)")
    if not isinstance(row["the_licence_report_decides_the_status"], bool):
      raise ContractTableInputProblem(f"{expected_name}: the_licence_report_decides_the_status must be true or false")
    for list_name in ("what_is_the_humans_to_do", "what_the_repository_does_not_do_yet", "notes"):
      check_a_list_of_typed_sentences_or_raise_a_problem(row[list_name], f"{expected_name}: {list_name}")
    if not isinstance(row["named_tests"], list):
      raise ContractTableInputProblem(f"{expected_name}: named_tests must be a list")
    for index, named_test in enumerate(row["named_tests"]):
      where = f"{expected_name}: named_tests[{index}]"
      if not isinstance(named_test, dict) or tuple(sorted(named_test)) != tuple(sorted(KEYS_OF_ONE_NAMED_TEST)):
        raise ContractTableInputProblem(f"{where} must be an object with exactly the members {list(KEYS_OF_ONE_NAMED_TEST)}")
      if not all(isinstance(named_test[key], str) and named_test[key].strip() for key in KEYS_OF_ONE_NAMED_TEST):
        raise ContractTableInputProblem(f"{where}: every member must be a non-empty text")
      if named_test["gate"] not in gates:
        raise ContractTableInputProblem(f"{where}: the gate {named_test['gate']!r} is not one of the gates of the row")
      refuse_a_text_that_is_not_plain_ascii_or_raise_a_problem(named_test["name"], where)
      refuse_a_typed_sentence_that_holds_a_number_or_raise_a_problem(named_test["name"], f"{where}: name")
    if not isinstance(row["facts_read_from_evidence_files"], list):
      raise ContractTableInputProblem(f"{expected_name}: facts_read_from_evidence_files must be a list")
    for index, fact in enumerate(row["facts_read_from_evidence_files"]):
      where = f"{expected_name}: facts_read_from_evidence_files[{index}]"
      if not isinstance(fact, dict) or tuple(sorted(fact)) != tuple(sorted(KEYS_OF_ONE_FACT)):
        raise ContractTableInputProblem(f"{where} must be an object with exactly the members {list(KEYS_OF_ONE_FACT)}")
      if not isinstance(fact["label"], str) or not fact["label"].strip():
        raise ContractTableInputProblem(f"{where}: label must be a sentence")
      refuse_a_typed_sentence_that_holds_a_number_or_raise_a_problem(fact["label"], f"{where}: label")
      if not isinstance(fact["evidence_file"], str) or "/" in fact["evidence_file"] or not fact["evidence_file"].endswith(".json"):
        raise ContractTableInputProblem(f"{where}: evidence_file must be the name of a .json file of evidence/")
      member_path = fact["member_path"]
      if not isinstance(member_path, list) or not member_path or not all(isinstance(step, (str, int)) and not isinstance(step, bool) for step in member_path):
        raise ContractTableInputProblem(f"{where}: member_path must be a non-empty list of member names and list positions")
  return rows


# ------------------------------------------------------------------------------------------------------------------------------------------------------------------ what a gate file says
def find_the_one_gate_file_with_a_name_prefix_or_raise_a_problem(project_root: Path, name_prefix: str) -> Path:
  gate_directory = project_root / "gates"
  found = sorted(path for path in gate_directory.glob("gate_*.py") if path.name.startswith(name_prefix))
  if len(found) != 1:
    raise ContractTableInputProblem(f"the gate name prefix {name_prefix!r} must name exactly one file of gates/; it names {[path.name for path in found]}")
  return found[0]


def write_the_identifier_of_a_gate_from_its_file_name(gate_file_name: str) -> str:
  matched = re.match(r"^gate_([a-z]+)([0-9]+)_([0-9]+)_", gate_file_name)
  if matched is None:
    raise ContractTableInputProblem(f"the gate file name {gate_file_name!r} does not start like gate_c2_5_")
  return f"{matched.group(1).upper()}{matched.group(2)}.{matched.group(3)}"


def read_what_a_gate_file_says_about_itself_or_raise_a_problem(gate_path: Path) -> Dict[str, Any]:
  source_text = gate_path.read_text(encoding="utf-8")
  # a call whose name is an f-string does NOT count: the table needs the name as a literal, and the gate's own reader (an ast reader that sees an f-string as something else than a literal) says the same; found by
  # mutation testing on 2026-12-17 (the earlier pattern here took `f"..."` for a literal, so the tool and the gate's reader disagreed about such a gate and no gate and no planted project noticed)
  stems = re.findall(r"write_evidence_json\(\s*\"([^\"]+)\"", source_text)
  if len(stems) != 1:
    raise ContractTableInputProblem(f"the gate file {gate_path.name} must write exactly one evidence file with a literal name; it has {len(stems)} such calls")
  matched_number = re.search(r"^NUMBER_OF_CHECKS\s*(?::[^=\n]+)?=\s*([0-9]+)\s*$", source_text, flags=re.MULTILINE)
  return {
      "gate_identifier": write_the_identifier_of_a_gate_from_its_file_name(gate_path.name),
      "gate_file_name": gate_path.name,
      "evidence_file_name": f"{stems[0]}.json",
      "number_of_checks": None if matched_number is None else int(matched_number.group(1)),
      "source_text": source_text,
  }


# ------------------------------------------------------------------------------------------------------------------------------------------------------------------ times and currency
def read_the_time_at_which_an_evidence_file_was_written_as_seconds_or_none(evidence_content: Dict[str, Any]) -> Optional[int]:
  written_at = evidence_content.get("written_at_utc")
  if not isinstance(written_at, str):
    return None
  try:
    return calendar.timegm(time.strptime(written_at, "%Y-%m-%dT%H:%M:%SZ"))
  except ValueError:
    return None


def is_a_file_that_no_gate_runs(relative_path: str) -> bool:
  return any(fnmatch.fnmatch(relative_path, pattern) for pattern in PATTERNS_OF_THE_FILES_THAT_NO_GATE_RUNS)


def find_the_newest_modification_time_among_the_files_that_a_gate_could_see(project_root: Path) -> Tuple[float, str]:
  newest_time = 0.0
  newest_path = ""
  for directory_name in NAMES_OF_THE_DIRECTORIES_WHOSE_FILES_A_GATE_COULD_SEE:
    top = project_root / directory_name
    if not top.is_dir():
      continue
    for current_directory, subdirectory_names, file_names in os.walk(top):
      subdirectory_names[:] = [name for name in subdirectory_names if name not in NAMES_OF_THE_DIRECTORIES_THAT_ARE_NOT_SEARCHED]
      for file_name in file_names:
        if file_name.endswith(".pyc"):
          continue
        path = Path(current_directory) / file_name
        relative_path = path.relative_to(project_root).as_posix()
        if is_a_file_that_no_gate_runs(relative_path):
          continue
        modification_time = path.stat().st_mtime
        if modification_time > newest_time:
          newest_time, newest_path = modification_time, relative_path
  return newest_time, newest_path


def load_the_tool_that_judges_mutation_records_or_raise_a_problem(project_root: Path) -> Any:
  tool_path = project_root / PATH_OF_THE_TOOL_THAT_JUDGES_MUTATION_RECORDS_BELOW_THE_PROJECT_ROOT
  if not tool_path.is_file():
    raise ContractTableInputProblem(f"the tool that judges mutation records is missing: {tool_path}")
  specification = importlib.util.spec_from_file_location("report_of_the_currency_of_the_mutation_records_for_the_contract_table", tool_path)
  if specification is None or specification.loader is None:
    raise ContractTableInputProblem(f"the tool that judges mutation records cannot be loaded: {tool_path}")
  module = importlib.util.module_from_spec(specification)
  specification.loader.exec_module(module)  # the module only defines functions; its main() runs under __main__ only
  module.PROJECT_ROOT = project_root
  module.compute_the_sha256_of_a_file = functools.lru_cache(maxsize=None)(module.compute_the_sha256_of_a_file)  # the same file is hashed for many records
  return module


def judge_the_mutation_records_of_one_gate(project_root: Path, report_module: Any, files_of_the_project_now: List[str], gate_file_name: str) -> List[Dict[str, Any]]:
  records: List[Dict[str, Any]] = []
  for record_path in sorted((project_root / "evidence").glob("phase_*_gate_mutation_checks.json")):
    record = read_a_json_file_strictly_or_raise_a_problem(record_path, f"the mutation record {record_path.name}")
    if not isinstance(record, dict) or record.get("gate") != gate_file_name:
      continue
    verdict_line = report_module.describe_one_evidence_file(record_path, files_of_the_project_now, False)
    for verdict in ("NOT CURRENT", "NO RECORD", "CURRENT"):  # (the line starts with its verdict, and no verdict starts with another: the order does not matter)
      if verdict_line.startswith(verdict):
        break
    else:
      raise ContractTableInputProblem(f"the report of mutation records gave a line that this tool does not know: {verdict_line[:80]}")
    planted_defects = record.get("mutations")
    records.append({"file": record_path.name, "planted_defects": len(planted_defects) if isinstance(planted_defects, (list, dict)) else None, "verdict": verdict})
  return records


# ------------------------------------------------------------------------------------------------------------------------------------------------------------------ one gate, one fact, one row
def read_the_facts_of_one_gate(project_root: Path, report_module: Any, files_of_the_project_now: List[str], name_prefix: str,
                               newest_time_of_any_file_a_gate_could_see: Tuple[float, str]) -> Dict[str, Any]:
  gate_path = find_the_one_gate_file_with_a_name_prefix_or_raise_a_problem(project_root, name_prefix)
  gate_says = read_what_a_gate_file_says_about_itself_or_raise_a_problem(gate_path)
  evidence_path = project_root / "evidence" / gate_says["evidence_file_name"]
  evidence_is_present = evidence_path.is_file()
  evidence_holds_a_time_of_writing: Optional[bool] = None
  evidence_is_newer_than_every_file_the_gate_could_see: Optional[bool] = None
  name_of_the_newest_file_that_the_evidence_does_not_cover: Optional[str] = None
  if evidence_is_present:
    evidence_content = read_a_json_file_strictly_or_raise_a_problem(evidence_path, f"the evidence file {evidence_path.name}")
    written_at_seconds = read_the_time_at_which_an_evidence_file_was_written_as_seconds_or_none(evidence_content) if isinstance(evidence_content, dict) else None
    newest_time = max(newest_time_of_any_file_a_gate_could_see[0], gate_path.stat().st_mtime)
    evidence_holds_a_time_of_writing = written_at_seconds is not None
    if written_at_seconds is None:
      evidence_is_newer_than_every_file_the_gate_could_see = False
    else:
      evidence_is_newer_than_every_file_the_gate_could_see = written_at_seconds >= int(newest_time)
      if not evidence_is_newer_than_every_file_the_gate_could_see:
        name_of_the_newest_file_that_the_evidence_does_not_cover = (
            f"gates/{gate_path.name}" if gate_path.stat().st_mtime >= newest_time_of_any_file_a_gate_could_see[0] else newest_time_of_any_file_a_gate_could_see[1])
  return {
      "gate_identifier": gate_says["gate_identifier"],
      "gate_file": gate_says["gate_file_name"],
      "number_of_checks": gate_says["number_of_checks"],
      "evidence_file": gate_says["evidence_file_name"],
      "evidence_is_present": evidence_is_present,
      "evidence_holds_a_time_of_writing": evidence_holds_a_time_of_writing,
      "evidence_is_newer_than_every_file_the_gate_could_see": evidence_is_newer_than_every_file_the_gate_could_see,
      "newest_file_that_the_evidence_does_not_cover": name_of_the_newest_file_that_the_evidence_does_not_cover,
      "mutation_records": judge_the_mutation_records_of_one_gate(project_root, report_module, files_of_the_project_now, gate_says["gate_file_name"]),
      "_source_text_of_the_gate_file": gate_says["source_text"],
  }


def read_one_fact_from_an_evidence_file_or_raise_a_problem(project_root: Path, fact: Dict[str, Any], rc: str) -> Optional[Dict[str, Any]]:
  evidence_path = project_root / "evidence" / fact["evidence_file"]
  if not evidence_path.is_file():
    return None  # the row says so through the missing evidence of its gate; the fact is left out
  value: Any = read_a_json_file_strictly_or_raise_a_problem(evidence_path, f"the evidence file {evidence_path.name}")
  for step in fact["member_path"]:
    try:
      value = value[step]
    except (KeyError, IndexError, TypeError):
      raise ContractTableInputProblem(f"{rc}: the fact {fact['label']!r} names the member path {fact['member_path']} that {evidence_path.name} does not have")
  if isinstance(value, bool) or not isinstance(value, (int, str)):
    raise ContractTableInputProblem(f"{rc}: the member {fact['member_path']} of {evidence_path.name} is not a whole number or a text")
  return {"label": fact["label"], "value": value, "read_from": f"{fact['evidence_file']} member {'.'.join(str(step) for step in fact['member_path'])}"}


def derive_the_status_the_sentence_and_the_problems_of_one_row(row: Dict[str, Any], facts_of_the_gates: List[Dict[str, Any]],
                                                              status_text_of_the_licence_report: Optional[str]) -> Tuple[str, str, List[str]]:
  if row["the_licence_report_decides_the_status"]:
    if status_text_of_the_licence_report is None:
      raise ContractTableInputProblem(f"{row['rc']}: the licence report decides this row and docs/DEPENDENCY_LICENCE_REPORT.json has no rc_18_status")
    if status_text_of_the_licence_report.startswith("NOT MET"):
      return "NOT MET", (f"the licence report (gate C8.7) says: {status_text_of_the_licence_report}; the licence of this repository was chosen by the human, and whether every dependency licence is compatible with it "
                         f"is for a person who is qualified to judge licences"), []
    raise ContractTableInputProblem(f"{row['rc']}: the licence report states {status_text_of_the_licence_report!r}; this tool knows only the answer that begins with NOT MET")
  problems: List[str] = []
  number_of_gates_with_an_evidence_file = 0
  for gate_facts in facts_of_the_gates:
    gate_name = gate_facts["gate_identifier"]
    if not gate_facts["evidence_is_present"]:
      problems.append(f"gate {gate_name} has no evidence file (`{gate_facts['evidence_file']}`)")
      continue
    number_of_gates_with_an_evidence_file += 1
    if not gate_facts["evidence_holds_a_time_of_writing"]:
      problems.append(f"the evidence file `{gate_facts['evidence_file']}` of gate {gate_name} holds no time of writing")
    elif not gate_facts["evidence_is_newer_than_every_file_the_gate_could_see"]:
      problems.append(f"the evidence of gate {gate_name} is older than `{gate_facts['newest_file_that_the_evidence_does_not_cover']}`")
    for record in gate_facts["mutation_records"]:
      if record["verdict"] != "CURRENT":
        problems.append(f"the mutation record `{record['file']}` of gate {gate_name} is {record['verdict']}")
  if problems:
    if number_of_gates_with_an_evidence_file == 0:
      return "NOT MET", "no gate of this row has an evidence file", problems
    return "PARTIAL", "the evidence is incomplete or not current", problems
  if row["what_the_repository_does_not_do_yet"]:
    return "PARTIAL", "the gates have current evidence, and the repository does not yet do everything that the claim names", []
  if row["what_is_the_humans_to_do"]:
    return "READY", "the gates have current evidence; what is left is the human's act", []
  return "MET", "every gate of this row has its evidence file, newer than every file it could see, and every mutation record of these gates is current", []


# ------------------------------------------------------------------------------------------------------------------------------------------------------------------ the whole table
def build_the_whole_table_or_raise_a_problem(project_root: Path) -> Dict[str, Any]:
  evidence_map_path = project_root / PATH_OF_THE_EVIDENCE_MAP_BELOW_THE_PROJECT_ROOT
  evidence_map = read_a_json_file_strictly_or_raise_a_problem(evidence_map_path, "the evidence map")
  rows_of_the_map = check_the_shape_of_the_evidence_map_or_raise_a_problem(evidence_map)
  licence_report = read_a_json_file_strictly_or_raise_a_problem(project_root / PATH_OF_THE_LICENCE_REPORT_BELOW_THE_PROJECT_ROOT, "the dependency licence report")
  status_text_of_the_licence_report = licence_report.get("rc_18_status") if isinstance(licence_report, dict) else None
  report_module = load_the_tool_that_judges_mutation_records_or_raise_a_problem(project_root)
  files_of_the_project_now = report_module.find_the_files_of_the_project_that_a_snapshot_could_have_held()
  newest_time_of_any_file_a_gate_could_see = find_the_newest_modification_time_among_the_files_that_a_gate_could_see(project_root)
  facts_by_gate_prefix: Dict[str, Dict[str, Any]] = {}
  rows_of_the_table: List[Dict[str, Any]] = []
  for row in rows_of_the_map:
    facts_of_the_gates = []
    for name_prefix in row["gates"]:
      if name_prefix not in facts_by_gate_prefix:
        facts_by_gate_prefix[name_prefix] = read_the_facts_of_one_gate(project_root, report_module, files_of_the_project_now, name_prefix, newest_time_of_any_file_a_gate_could_see)
      facts_of_the_gates.append(facts_by_gate_prefix[name_prefix])
    named_tests = []
    for named_test in row["named_tests"]:
      gate_facts = facts_by_gate_prefix[named_test["gate"]]
      if named_test["text_that_the_gate_file_must_hold"] not in gate_facts["_source_text_of_the_gate_file"]:
        raise ContractTableInputProblem(f"{row['rc']}: the gate file {gate_facts['gate_file']} does not hold the text {named_test['text_that_the_gate_file_must_hold']!r} of the named test {named_test['name']!r}")
      named_tests.append({"name": named_test["name"], "gate_identifier": gate_facts["gate_identifier"], "text_found_in_the_gate_file": named_test["text_that_the_gate_file_must_hold"]})
    facts_read = []
    for fact in row["facts_read_from_evidence_files"]:
      read_fact = read_one_fact_from_an_evidence_file_or_raise_a_problem(project_root, fact, row["rc"])
      if read_fact is not None:
        facts_read.append(read_fact)
    status, status_sentence, problems_with_the_evidence = derive_the_status_the_sentence_and_the_problems_of_one_row(row, facts_of_the_gates, status_text_of_the_licence_report)
    gates_in_the_table = [{key: value for key, value in gate_facts.items() if not key.startswith("_")} for gate_facts in facts_of_the_gates]
    rows_of_the_table.append({
        "rc": row["rc"],
        "status": status,
        "status_sentence": status_sentence,
        "problems_with_the_evidence": problems_with_the_evidence,
        "claim_as_the_contract_states_it": row["claim_as_the_contract_states_it"],
        "evidence_asked_for_by_the_contract": row["evidence_asked_for_by_the_contract"],
        "gates": gates_in_the_table,
        "named_tests": named_tests,
        "facts": facts_read,
        "what_is_the_humans_to_do": row["what_is_the_humans_to_do"],
        "what_the_repository_does_not_do_yet": row["what_the_repository_does_not_do_yet"],
        "notes": row["notes"],
    })
  number_of_rows_with_each_status = {status: sum(1 for row in rows_of_the_table if row["status"] == status) for status in THE_CLOSED_LIST_OF_STATUS_VALUES}
  return {
      "format": FORMAT_NAME_OF_THE_STATUS_TABLE,
      "what_this_table_is": WHAT_THIS_TABLE_IS,
      "what_the_statuses_mean": WHAT_THE_STATUSES_MEAN,
      "how_the_evidence_is_judged": HOW_THE_EVIDENCE_IS_JUDGED,
      "what_this_table_does_not_show": WHAT_THIS_TABLE_DOES_NOT_SHOW,
      "sha256_hexadecimal_of_the_evidence_map": hashlib.sha256(evidence_map_path.read_bytes()).hexdigest(),
      "number_of_rows_with_each_status": number_of_rows_with_each_status,
      "rows": rows_of_the_table,
  }


WHAT_THIS_TABLE_IS = (
    "One row for each of the 27 claims that the draft makes about this repository (RC-01 to RC-27 of the repository contract). The status of each row is derived by "
    "tools/write_the_repository_contract_status_table.py from the evidence files of the gates that the row names; it is not typed by a person. The words of each claim are the contract's own.")
WHAT_THE_STATUSES_MEAN = {
    "MET": "every gate of the row has its evidence file, newer than every file that the gate could see, and every mutation record of those gates still describes the files of the tree",
    "READY": "the same, and what is left is the human's act (publishing the repository or the packages, a git tag, the first run of the CI workflow on GitHub)",
    "PARTIAL": "the evidence is incomplete or not current, or the repository does not yet do something that the claim names",
    "NOT MET": "no gate of the row has an evidence file, or the licence report says that the contract sentence (RC-18) is not met",
}
HOW_THE_EVIDENCE_IS_JUDGED = (
    "A gate writes its evidence file only after every one of its checks has passed, and the file holds the time of writing. Plain evidence is CURRENT when that time is not earlier than the "
    "modification time of the gate file or of any file of python/, tools/, recipes/, javascript/, spec/ and circuits/ that a gate can run (a lighter test: it does not see a file that was edited "
    "while the gate was running). A mutation record holds the SHA-256 of every file that it tested and is CURRENT when those files are the files of the tree now.")
WHAT_THIS_TABLE_DOES_NOT_SHOW = (
    "That the repository is public (RC-01), that the packages are published (RC-17), that the CI workflow has run on GitHub, that any circuit or hardware-key proof has been reviewed independently, "
    "or that every dependency licence is compatible with the licence of this repository (the licence is GPL-3.0-only; RC-18 stays NOT MET, because the licence report calls no combination of licences compatible and is not legal advice). "
    "A row that says MET says that the gates which the contract's evidence column asks for have passed on the files of this tree.")


# ------------------------------------------------------------------------------------------------------------------------------------------------------------------ the Markdown text
def write_the_markdown_text_of_the_table(table: Dict[str, Any]) -> str:
  lines: List[str] = []
  lines.append("# Status of the repository contract (RC-01 to RC-27)")
  lines.append("")
  lines.append(table["what_this_table_is"])
  lines.append("")
  lines.append("Written by `tools/write_the_repository_contract_status_table.py` (gate C8.9). Do not edit it by hand: run the tool.")
  lines.append("")
  lines.append("## What the statuses mean")
  lines.append("")
  for status in THE_CLOSED_LIST_OF_STATUS_VALUES:
    lines.append(f"- **{status}**: {table['what_the_statuses_mean'][status]}.")
  lines.append("")
  lines.append("## How the evidence is judged")
  lines.append("")
  lines.append(table["how_the_evidence_is_judged"])
  lines.append("")
  lines.append("## What this table does not show")
  lines.append("")
  lines.append(table["what_this_table_does_not_show"])
  lines.append("")
  lines.append("## Summary")
  lines.append("")
  counts = table["number_of_rows_with_each_status"]
  lines.append("Rows by status: " + ", ".join(f"{status} {counts[status]}" for status in THE_CLOSED_LIST_OF_STATUS_VALUES) + ".")
  lines.append("")
  lines.append("| Row | Status | In one sentence |")
  lines.append("|-----|--------|-----------------|")
  for row in table["rows"]:
    lines.append(f"| {row['rc']} | {row['status']} | {row['status_sentence']} |")
  lines.append("")
  lines.append("## The rows")
  for row in table["rows"]:
    lines.append("")
    lines.append(f"### {row['rc']}: {row['status']}")
    lines.append("")
    lines.append("The claim, in the contract's words:")
    lines.append("")
    lines.append(f"> {row['claim_as_the_contract_states_it']}")
    lines.append("")
    lines.append("The evidence that the contract asks for:")
    lines.append("")
    lines.append(f"> {row['evidence_asked_for_by_the_contract']}")
    lines.append("")
    lines.append(f"Status: **{row['status']}**, because {row['status_sentence']}.")
    if row["problems_with_the_evidence"]:
      lines.append("")
      lines.append("What is wrong with the evidence:")
      lines.append("")
      for problem in row["problems_with_the_evidence"]:
        lines.append(f"- {problem}")
    lines.append("")
    lines.append("| Gate | Checks | Evidence file | Evidence | Mutation records (planted defects) |")
    lines.append("|------|--------|---------------|----------|------------------------------------|")
    for gate in row["gates"]:
      checks_text = "not stated" if gate["number_of_checks"] is None else str(gate["number_of_checks"])
      if not gate["evidence_is_present"]:
        evidence_text = "missing"
      elif gate["evidence_is_newer_than_every_file_the_gate_could_see"]:
        evidence_text = "current"
      else:
        evidence_text = "not current"
      if gate["mutation_records"]:
        records_text = ", ".join(f"{record['verdict']} ({'?' if record['planted_defects'] is None else record['planted_defects']})" for record in gate["mutation_records"])
      else:
        records_text = "none"
      lines.append(f"| {gate['gate_identifier']} | {checks_text} | `{gate['evidence_file']}` | {evidence_text} | {records_text} |")
    if row["named_tests"]:
      lines.append("")
      lines.append("Named tests, each found by its text in the gate file that holds it:")
      lines.append("")
      for named_test in row["named_tests"]:
        lines.append(f"- {named_test['name']} (gate {named_test['gate_identifier']})")
    if row["facts"]:
      lines.append("")
      lines.append("Numbers read from the evidence files:")
      lines.append("")
      for fact in row["facts"]:
        lines.append(f"- {fact['label']}: {fact['value']} (`{fact['read_from']}`)")
    if row["what_the_repository_does_not_do_yet"]:
      lines.append("")
      lines.append("What the repository does not do yet:")
      lines.append("")
      for sentence in row["what_the_repository_does_not_do_yet"]:
        lines.append(f"- {sentence}")
    if row["what_is_the_humans_to_do"]:
      lines.append("")
      lines.append("What is the human's to do:")
      lines.append("")
      for sentence in row["what_is_the_humans_to_do"]:
        lines.append(f"- {sentence}")
    if row["notes"]:
      lines.append("")
      lines.append("Notes:")
      lines.append("")
      for sentence in row["notes"]:
        lines.append(f"- {sentence}")
  lines.append("")
  return "\n".join(lines)


def make_the_two_table_texts_or_raise_a_problem(project_root: Path) -> Tuple[str, str]:
  table = build_the_whole_table_or_raise_a_problem(project_root)
  json_text = json.dumps(table, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
  markdown_text = write_the_markdown_text_of_the_table(table)
  refuse_a_text_that_is_not_plain_ascii_or_raise_a_problem(markdown_text, "the Markdown table")
  return json_text, markdown_text


def main() -> int:
  parser = argparse.ArgumentParser(description="Writes the repository contract status table (gate C8.9).")
  parser.add_argument("--check", action="store_true", help="write nothing; exit 1 when a file differs from what would be written")
  parser.add_argument("--project-root", default=None, help="read the inputs from this directory instead of the repository this tool is in")
  parser.add_argument("--output-directory", default=None, help="the directory of the two table files (default: docs/ of the project root)")
  arguments = parser.parse_args()
  project_root = Path(arguments.project_root).resolve() if arguments.project_root else PROJECT_ROOT
  output_directory = Path(arguments.output_directory).resolve() if arguments.output_directory else project_root / "docs"
  try:
    json_text, markdown_text = make_the_two_table_texts_or_raise_a_problem(project_root)
  except ContractTableInputProblem as problem:
    print(f"the table cannot be made: {problem}", file=sys.stderr)
    return 1
  files_to_handle = ((output_directory / FILE_NAME_OF_THE_JSON_TABLE, json_text), (output_directory / FILE_NAME_OF_THE_MARKDOWN_TABLE, markdown_text))
  if arguments.check:
    names_of_the_files_that_differ = []
    for path, text in files_to_handle:
      if not path.is_file() or path.read_text(encoding="utf-8") != text:
        names_of_the_files_that_differ.append(path.name)
    if names_of_the_files_that_differ:
      print(f"these files differ from what the tool writes now (run tools/write_the_repository_contract_status_table.py): {', '.join(names_of_the_files_that_differ)}", file=sys.stderr)
      return 1
    print("the two table files are what the tool writes now")
    return 0
  output_directory.mkdir(parents=True, exist_ok=True)
  for path, text in files_to_handle:
    path.write_text(text, encoding="utf-8")
  table_counts = json.loads(json_text)["number_of_rows_with_each_status"]
  print("wrote " + ", ".join(path.as_posix() for path, _ in files_to_handle) + " (" + ", ".join(f"{status} {table_counts[status]}" for status in THE_CLOSED_LIST_OF_STATUS_VALUES) + ")")
  return 0


if __name__ == "__main__":
  sys.exit(main())
