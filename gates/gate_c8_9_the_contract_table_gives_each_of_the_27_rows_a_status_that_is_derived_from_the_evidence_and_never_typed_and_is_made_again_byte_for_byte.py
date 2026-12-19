"""Phase 8 gate C8.9: THE STATUS OF THE 27 ROWS OF THE REPOSITORY CONTRACT IS DERIVED FROM THE EVIDENCE, NEVER TYPED (DECISIONS F65).

The draft makes 27 claims about this repository (RC-01 to RC-27 of the repository contract). docs/REPOSITORY_CONTRACT_STATUS.json and .md give each claim a status, written by
tools/write_the_repository_contract_status_table.py from the evidence files of the gates that the hand-written docs/repository_contract_evidence_map.json names for the row. The statuses are a
closed list: MET, READY (what is left is the human's act), PARTIAL, NOT MET. No person types a status; a person types only the map (which gates, which named tests, what is the human's, what is not
done yet), and the typed sentences may hold no number of two or more digits: every number comes from an evidence file. This gate shows that the table says what the evidence says.

Six checks. Checks 1-5 are run against every copy by the mutation meta-test; check 6 is not, because it compares the committed files with the tool's output now and the tool's output depends on
file times (a copy that holds one mutated file has a newer file than every evidence, so every status would change and check 6 would "catch" every mutant for a reason that has nothing to do with it;
the same is true of check 7 of gate C8.8).

1. THE COMMITTED TABLE: the gate's own checker (tools/phase8_contract_table_gate_helpers.py `check_the_two_table_files_or_fail`) reads docs/REPOSITORY_CONTRACT_STATUS.json and .md, the evidence
   map, the licence report and, when the contract file is in a parent directory, the contract itself. It holds that the table has 27 rows RC-01 to RC-27 once each, in order; every status is in the
   closed list; the rules between a status and the lists of its row (MET: no problem with the evidence, nothing for the human, nothing undone, every gate's evidence present and current, every
   mutation record CURRENT; READY: the same but with something for the human; PARTIAL: problems with the evidence while some gate has evidence, or work left undone while the evidence is current;
   NOT MET: no gate of the row has evidence; RC-18 is NOT MET with the licence report's words; RC-01 and RC-17 are never MET); the sentence of each status is the typed one; the claim of each row
   is the contract's, word for word; the number of checks of each gate is the one its file declares; every number of a row that is read from an evidence file is the number that file holds now;
   the JSON is in its canonical form; the Markdown is what the gate's own writer makes of the JSON, and it holds no number that an evidence file, a check count or the row count does not explain.
   The map is checked too (typed sentences hold no number and no character that is not ASCII; the claims are the contract's).
2. THE STATUS OF EVERY ROW, DERIVED AGAIN BY THE GATE: the gate reads every gate file with a syntax tree (not a regular expression), every evidence file, the time it was written, the newest file
   that a gate could see, and every mutation record (hashing the files itself), and derives the status of each of the 27 rows with its own code. The tool's output NOW (not the committed files) must
   be the same, row by row: status, number of problems, each gate's evidence flags, each mutation record's verdict and number of planted defects. The gate also shows, from the syntax tree, that
   the call that writes a gate's evidence file is in `main` and is on no failure path (not in an `except` or `finally` block), which is what lets the table read "the file exists" as "every check
   passed".
3. THE NAMED TESTS AND WHAT THE CONTRACT ASKS FOR: each named test of the map is found by its text in the gate file that holds it (the gate looks again); the rows that the contract gives an exact
   list (RC-21 seven, RC-22 four, RC-23 seven, RC-25 four) have exactly that number of named tests, and the rows with words that the names must hold (the tests of RC-03, RC-08, RC-09, RC-13, RC-14,
   RC-15, RC-19, RC-20, RC-21, RC-22, RC-23, RC-25) have each word; RC-04 and RC-24 show the number of cases that the two languages ran; RC-01 and RC-17 name the human's act; RC-12 and RC-16 name
   what is not done yet; exactly one row, RC-18, is decided by the licence report.
4. THE TOOL ON PLANTED PROJECTS: a small project (three stub gates, their evidence, one mutation record, a 27-row map, a licence report; file times set by the gate) on which the tool is run once
   without damage and then once for each of the planted damages: evidence deleted, a file of each of the six directories made newer than the evidence (and a file with exactly its time, one second
   newer, half a second newer), the gate file made newer, the time of writing removed or not a time, a hashed file changed with its old time kept, a file added or removed, the hashes taken out of a
   mutation record, a second stale record for a gate; files that no gate runs (scratch files, mutation tools, the report tool, caches) made newer (nothing changes); the licence report saying MET
   or missing; a row repeated, missing, swapped, with an extra member; a gate prefix that names no file or two files or the same gate twice; a named test whose text the gate file does not hold or is
   empty; a fact that the evidence does not have or that is a list or a boolean; a typed number; a character that is not ASCII; a licence flag that is not true or false; an evidence file that
   repeats a member name or is not JSON; a gate that writes two evidence files, none, or one under a name that is an f-string (not a literal); a missing map; a missing report tool; and the uses of `--check`, of a nested output directory and of the
   default paths (the tool copied into the planted project and run with no arguments). In every planted case the statuses are those that the rules give, typed here by role (a row that is ready,
   plain, without a gate, with a gate that has none, with open work, with a mutation record, with both, the licence row); the numbers of checks of the three stub gates and the facts of RC-07 are also
   typed in the gate in words of their own (a wrong constant would otherwise build a project and an expectation that agree); every refusal says why and writes nothing.
5. NEGATIVE CONTROLS: the gate's own checkers are shown to refuse planted damage: damaged tables (a status outside the list, a missing, swapped or repeated row, wrong counts, a changed claim, a
   changed sentence of each status, a MET row with a problem or with work for the human, RC-01 and RC-17 called MET, the licence row called MET, a changed fact, a gate with evidence it does not
   have, a JSON that is not canonical, a Markdown heading, section, prose, cell or count that differs, a number that no evidence explains, ...), damaged comparisons with the gate's own derivation,
   damaged maps, damaged expectations of the contract (a named test too few or too many, a word missing, a list emptied, a fact lost, a licence flag changed), damaged views of the gates, the
   syntax-tree reader on planted gate sources, the reader of the time of writing, and the scanner of numbers.
6. THE COMMITTED FILES ARE WHAT THE TOOL WRITES NOW: `--check` exits 0; two fresh runs give the same bytes; both equal the committed files byte for byte. (Not run by the mutation meta-test.)

Run:  .venv312/bin/python tools/write_the_repository_contract_status_table.py   (to write the two files)   then   .venv312/bin/python gates/gate_c8_9_*.py
"""
from __future__ import annotations

import copy
import json
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "tools"))
import dev_toolchain as toolchain  # noqa: E402
import phase8_contract_table_gate_helpers as helpers  # noqa: E402
import write_the_repository_contract_status_table as table_tool  # noqa: E402

require = helpers.require
NUMBER_OF_CHECKS_THAT_THE_MUTATION_META_TEST_RUNS_AGAINST_EVERY_COPY = 5


def read_the_committed_files_and_the_inputs() -> Dict[str, Any]:
  map_path = PROJECT_ROOT / helpers.RELATIVE_PATH_OF_THE_EVIDENCE_MAP
  licence_report = helpers.read_strict_json_file_or_fail(PROJECT_ROOT / helpers.RELATIVE_PATH_OF_THE_LICENCE_REPORT, "the dependency licence report")
  return {
      "evidence_map": helpers.read_strict_json_file_or_fail(map_path, "the evidence map"),
      "contract_rows": helpers.find_the_contract_rows_or_none(PROJECT_ROOT),
      "status_text_of_the_licence_report": licence_report.get("rc_18_status") if isinstance(licence_report, dict) else None,
      "committed_json_text": (PROJECT_ROOT / helpers.RELATIVE_PATH_OF_THE_JSON_TABLE).read_text(encoding="utf-8") if (PROJECT_ROOT / helpers.RELATIVE_PATH_OF_THE_JSON_TABLE).is_file() else None,
      "committed_markdown_text": (PROJECT_ROOT / helpers.RELATIVE_PATH_OF_THE_MARKDOWN_TABLE).read_text(encoding="utf-8") if (PROJECT_ROOT / helpers.RELATIVE_PATH_OF_THE_MARKDOWN_TABLE).is_file() else None,
  }


# ================================================================================================================================================ check 1

def check_1_the_committed_table_has_its_shape_the_closed_list_and_the_rules_or_raise(evidence: Dict[str, Any]) -> None:
  inputs = read_the_committed_files_and_the_inputs()
  require(inputs["committed_json_text"] is not None and inputs["committed_markdown_text"] is not None,
          "docs/REPOSITORY_CONTRACT_STATUS.json or .md is missing: run tools/write_the_repository_contract_status_table.py")
  helpers.check_the_evidence_map_or_fail(inputs["evidence_map"], inputs["contract_rows"])
  counted = helpers.check_the_two_table_files_or_fail(inputs["committed_json_text"], inputs["committed_markdown_text"], PROJECT_ROOT, inputs["evidence_map"], inputs["contract_rows"],
                                                      inputs["status_text_of_the_licence_report"])
  evidence["committed_table_rows_by_status"] = counted
  evidence["the_contract_file_was_found_and_the_claims_were_compared_with_it"] = inputs["contract_rows"] is not None
  evidence["number_of_rows_of_the_committed_table"] = sum(counted.values())
  evidence["number_of_typed_sentences_without_a_number"] = sum(len(row[list_name]) for row in inputs["evidence_map"]["rows"] for list_name in ("what_is_the_humans_to_do", "what_the_repository_does_not_do_yet", "notes"))


# ================================================================================================================================================ check 2

def check_2_every_row_has_the_status_that_the_gates_own_reading_of_the_evidence_gives_or_raise(evidence: Dict[str, Any]) -> None:
  inputs = read_the_committed_files_and_the_inputs()
  try:
    fresh_json_text, fresh_markdown_text = table_tool.make_the_two_table_texts_or_raise_a_problem(PROJECT_ROOT)
  except table_tool.ContractTableInputProblem as problem:
    raise AssertionError(f"the tool refuses the inputs of this repository: {problem}")
  helpers.check_the_two_table_files_or_fail(fresh_json_text, fresh_markdown_text, PROJECT_ROOT, inputs["evidence_map"], inputs["contract_rows"], inputs["status_text_of_the_licence_report"])
  fresh_table = json.loads(fresh_json_text)
  compared = helpers.derive_the_expected_rows_and_compare_them_with_a_table_or_fail(PROJECT_ROOT, fresh_table, inputs["evidence_map"], inputs["status_text_of_the_licence_report"])
  views_by_prefix = compared["views_by_prefix"]
  helpers.check_the_views_of_the_gates_or_fail(views_by_prefix)
  evidence["what_the_gates_own_reading_compared_with_the_tool"] = compared["counts_of_what_was_compared"]
  evidence["number_of_gates_whose_evidence_call_was_shown_to_be_on_no_failure_path"] = len(views_by_prefix)
  evidence["fresh_table_rows_by_status"] = fresh_table["number_of_rows_with_each_status"]


# ================================================================================================================================================ check 3

def check_3_the_named_tests_are_in_the_gate_files_and_are_those_that_the_contract_asks_for_or_raise(evidence: Dict[str, Any]) -> None:
  inputs = read_the_committed_files_and_the_inputs()
  found = helpers.check_the_named_tests_the_facts_and_the_typed_expectations_of_the_map_or_fail(inputs["evidence_map"]["rows"], PROJECT_ROOT)
  evidence["number_of_named_tests_found_in_their_gate_files"] = found["number_of_named_tests"]
  evidence["rows_that_have_named_tests"] = found["rows_that_have_named_tests"]


# ================================================================================================================================================ check 4

def check_4_the_tool_on_planted_projects_gives_the_statuses_and_the_refusals_that_it_must_or_raise(evidence: Dict[str, Any]) -> None:
  rows_of_the_real_map = helpers.read_the_rows_of_the_real_evidence_map()
  names_of_the_planted_cases: List[str] = []
  with tempfile.TemporaryDirectory() as temporary_name:
    root_of_all_planted_projects = Path(temporary_name)
    case_number = 0
    helpers.check_the_tool_on_one_planted_project_with_one_damage_or_fail(root_of_all_planted_projects, rows_of_the_real_map, case_number, "no damage", None, None, {}, None)
    names_of_the_planted_cases.append("no damage")
    for name_of_the_damage, damage, expected_status_of_each_role, text_that_the_problems_of_a_role_must_hold in helpers.DAMAGES_AFTER_WHICH_THE_STATUSES_ARE_CHANGED:
      case_number += 1
      helpers.check_the_tool_on_one_planted_project_with_one_damage_or_fail(root_of_all_planted_projects, rows_of_the_real_map, case_number, name_of_the_damage, damage, expected_status_of_each_role,
                                                                            text_that_the_problems_of_a_role_must_hold, None)
      names_of_the_planted_cases.append(name_of_the_damage)
    for name_of_the_damage, damage, fragment_of_the_refusal in helpers.DAMAGES_THAT_THE_TOOL_MUST_REFUSE:
      case_number += 1
      helpers.check_the_tool_on_one_planted_project_with_one_damage_or_fail(root_of_all_planted_projects, rows_of_the_real_map, case_number, name_of_the_damage, damage, None, {}, fragment_of_the_refusal)
      names_of_the_planted_cases.append(name_of_the_damage)
    number_of_runs_of_the_check_mode = helpers.check_the_check_mode_of_the_tool_or_fail(root_of_all_planted_projects, rows_of_the_real_map)
  evidence["number_of_planted_projects_on_which_the_tool_was_run"] = len(names_of_the_planted_cases)
  evidence["number_of_planted_damages_after_which_the_statuses_change_or_stay"] = len(helpers.DAMAGES_AFTER_WHICH_THE_STATUSES_ARE_CHANGED)
  evidence["number_of_planted_damages_that_the_tool_refuses"] = len(helpers.DAMAGES_THAT_THE_TOOL_MUST_REFUSE)
  evidence["number_of_runs_of_the_check_mode_of_the_tool"] = number_of_runs_of_the_check_mode
  evidence["names_of_the_planted_cases"] = names_of_the_planted_cases


# ================================================================================================================================================ check 5

def require_that_a_damage_is_refused_with(function_that_must_refuse: Callable[[], Any], name_of_the_damage: str, fragment_of_the_refusal: str) -> None:
  try:
    function_that_must_refuse()
  except AssertionError as refusal:
    require(fragment_of_the_refusal in str(refusal), f"negative control '{name_of_the_damage}': refused, but with {str(refusal)[:300]!r} and not with {fragment_of_the_refusal!r}")
    return
  raise AssertionError(f"negative control '{name_of_the_damage}': the damage was NOT refused (it must be refused with {fragment_of_the_refusal!r})")


def require_that_a_change_is_accepted(function_that_must_accept: Callable[[], Any], name_of_the_change: str) -> None:
  try:
    function_that_must_accept()
  except AssertionError as refusal:
    raise AssertionError(f"negative control '{name_of_the_change}': the change must be accepted, and it was refused: {str(refusal)[:300]!r}")


def check_5_negative_controls_the_gates_own_checkers_refuse_planted_damage_or_raise(evidence: Dict[str, Any]) -> None:
  rows_of_the_real_map = helpers.read_the_rows_of_the_real_evidence_map()
  number_of_controls = {"table_files": 0, "comparison_with_the_oracle": 0, "evidence_map": 0, "typed_expectations_of_the_map": 0, "views_of_the_gates": 0, "syntax_tree_reader": 0, "time_of_writing_reader": 0,
                        "scanner_of_numbers": 0, "runners_of_the_controls": 0, "views_of_gates_that_write_two_files_or_none": 0}
  # (0) the two runners of controls themselves: a damage that is not refused, or refused for another reason, and a change that is refused, must each be reported
  for name, function, fragment, runner_must_complain in (("a function that does not refuse", lambda: None, "the stated reason", True), ("a function that refuses for another reason", lambda: require(False, "another reason"), "the stated reason", True),
                                                          ("a function that refuses for the stated reason", lambda: require(False, "the stated reason, and more"), "the stated reason", False)):
    try:
      require_that_a_damage_is_refused_with(function, name, fragment)
      runner_complained = False
    except AssertionError:
      runner_complained = True
    require(runner_complained == runner_must_complain, f"meta-control '{name}': the runner of the negative controls {'did not complain' if runner_must_complain else 'complained'}")
    number_of_controls["runners_of_the_controls"] += 1
  for name, function, runner_must_complain in (("a function that is accepted", lambda: None, False), ("a function that is refused, where acceptance is demanded", lambda: require(False, "refused"), True)):
    try:
      require_that_a_change_is_accepted(function, name)
      runner_complained = False
    except AssertionError:
      runner_complained = True
    require(runner_complained == runner_must_complain, f"meta-control '{name}': the runner of the controls of accepted changes {'did not complain' if runner_must_complain else 'complained'}")
    number_of_controls["runners_of_the_controls"] += 1
  # (g) the typed expectations of the contract, on damaged copies of the REAL map (the undamaged real map is accepted first)
  helpers.check_the_named_tests_the_facts_and_the_typed_expectations_of_the_map_or_fail(copy.deepcopy(rows_of_the_real_map), PROJECT_ROOT)
  for name, damage_of_the_rows, fragment in helpers.make_the_negative_controls_of_the_check_of_the_typed_expectations_of_the_map():
    damaged_rows = copy.deepcopy(rows_of_the_real_map)
    damage_of_the_rows(damaged_rows)
    if fragment is None:
      require_that_a_change_is_accepted(lambda: helpers.check_the_named_tests_the_facts_and_the_typed_expectations_of_the_map_or_fail(damaged_rows, PROJECT_ROOT), name)
    else:
      require_that_a_damage_is_refused_with(lambda: helpers.check_the_named_tests_the_facts_and_the_typed_expectations_of_the_map_or_fail(damaged_rows, PROJECT_ROOT), name, fragment)
    number_of_controls["typed_expectations_of_the_map"] += 1
  # (h) the views of the gates (where the evidence call is)
  for name, planted_views, fragment in helpers.make_the_negative_controls_of_the_check_of_the_views_of_the_gates():
    if fragment is None:
      require_that_a_change_is_accepted(lambda: helpers.check_the_views_of_the_gates_or_fail(planted_views), name)
    else:
      require_that_a_damage_is_refused_with(lambda: helpers.check_the_views_of_the_gates_or_fail(planted_views), name, fragment)
    number_of_controls["views_of_the_gates"] += 1
  with tempfile.TemporaryDirectory() as temporary_name:
    root = Path(temporary_name) / "baseline"
    helpers.build_the_planted_project(root, rows_of_the_real_map)
    exit_code, _, standard_error, directory_of_the_tables = helpers.run_the_tool_on_a_planted_project(root)
    require(exit_code == 0, f"the tool must write the table of the undamaged planted project: {standard_error[-300:]}")
    baseline_json_text = (directory_of_the_tables / helpers.FILE_NAME_OF_THE_JSON_TABLE).read_text(encoding="utf-8")
    baseline_markdown_text = (directory_of_the_tables / helpers.FILE_NAME_OF_THE_MARKDOWN_TABLE).read_text(encoding="utf-8")
    baseline_map = helpers.read_the_map_of_a_planted_project(root)
    licence_text = "NOT MET as the contract sentence states it"
    contract_rows_of_the_real_map = {row["rc"]: (row["claim_as_the_contract_states_it"], row["evidence_asked_for_by_the_contract"]) for row in rows_of_the_real_map}  # (the planted map copies its claims)
    helpers.check_the_two_table_files_or_fail(baseline_json_text, baseline_markdown_text, root, baseline_map, contract_rows_of_the_real_map, licence_text)  # the undamaged baseline is accepted
    baseline_table = json.loads(baseline_json_text)
    helpers.derive_the_expected_rows_and_compare_them_with_a_table_or_fail(root, baseline_table, baseline_map, licence_text)
    # (a) the checker of the two table files
    for name, damage, fragment in helpers.make_the_negative_controls_of_the_checker_of_the_two_table_files():
      damaged_table, damaged_markdown, damaged_map = damage(copy.deepcopy(baseline_table), baseline_markdown_text, copy.deepcopy(baseline_map))
      damaged_json_text = damaged_table if isinstance(damaged_table, str) else json.dumps(damaged_table, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
      require_that_a_damage_is_refused_with(lambda: helpers.check_the_two_table_files_or_fail(damaged_json_text, damaged_markdown, root, damaged_map, contract_rows_of_the_real_map, licence_text), name, fragment)
      number_of_controls["table_files"] += 1
    # (b0) the gate's own view of a gate that writes two evidence files, or none with a literal name, is refused (the planted gates are in this baseline project, which is not used again)
    world_of_the_baseline = helpers.read_the_world_of_the_project_for_the_oracle(root)
    helpers.read_the_expected_view_of_one_gate(root, world_of_the_baseline, helpers.PREFIX_OF_THE_GATE_WITH_CURRENT_EVIDENCE)  # the undamaged gate is accepted
    path_of_the_gate_with_current_evidence = helpers.path_of_a_stub_gate(root, helpers.PREFIX_OF_THE_GATE_WITH_CURRENT_EVIDENCE)
    original_text_of_that_gate = path_of_the_gate_with_current_evidence.read_text(encoding="utf-8")
    for name, damaged_text in (("a gate that writes two evidence files", original_text_of_that_gate + '  toolchain.write_evidence_json("phase_c9_1_a_second_file", {})\n'),
                               ("a gate that writes no evidence file with a literal name", original_text_of_that_gate.replace("toolchain.write_evidence_json", "print"))):
      path_of_the_gate_with_current_evidence.write_text(damaged_text, encoding="utf-8")
      require_that_a_damage_is_refused_with(lambda: helpers.read_the_expected_view_of_one_gate(root, world_of_the_baseline, helpers.PREFIX_OF_THE_GATE_WITH_CURRENT_EVIDENCE), name, "must write exactly one evidence file")
      number_of_controls["views_of_gates_that_write_two_files_or_none"] += 1
    path_of_the_gate_with_current_evidence.write_text(original_text_of_that_gate, encoding="utf-8")
    helpers.set_the_modification_time_of_a_file(path_of_the_gate_with_current_evidence, helpers.TIME_OF_THE_OLD_FILES_OF_THE_PLANTED_PROJECT)  # the baseline must stay what it was: its evidence is newer than the gate file
    # (b) the comparison with the gate's own derivation
    for name, damage_in_place, fragment in helpers.make_the_negative_controls_of_the_comparison_with_the_oracle():
      damaged_table = copy.deepcopy(baseline_table)
      damage_in_place(damaged_table)
      require_that_a_damage_is_refused_with(lambda: helpers.derive_the_expected_rows_and_compare_them_with_a_table_or_fail(root, damaged_table, baseline_map, licence_text), name, fragment)
      number_of_controls["comparison_with_the_oracle"] += 1
    # (c) the checker of the evidence map (the contract's rows are those of the planted map, typed here as a dictionary)
    for name, damage_of_the_map, fragment in helpers.make_the_negative_controls_of_the_checker_of_the_evidence_map():
      real_map = {"format": helpers.FORMAT_NAME_OF_THE_EVIDENCE_MAP, "rows": copy.deepcopy(rows_of_the_real_map)}
      real_contract_rows = {row["rc"]: (row["claim_as_the_contract_states_it"], row["evidence_asked_for_by_the_contract"]) for row in rows_of_the_real_map}
      helpers.check_the_evidence_map_or_fail(real_map, real_contract_rows)  # the undamaged map is accepted
      damaged_map = copy.deepcopy(baseline_map)  # the planted map has a named test and facts in RC-07, and the rows of the real map for the claims
      damaged_contract_rows = dict(real_contract_rows)
      damage_of_the_map(damaged_map, damaged_contract_rows)
      require_that_a_damage_is_refused_with(lambda: helpers.check_the_evidence_map_or_fail(damaged_map, damaged_contract_rows), name, fragment)
      number_of_controls["evidence_map"] += 1
  # (d) the syntax tree reader, on planted sources of gate files
  with tempfile.TemporaryDirectory() as temporary_name:
    for name, source, calls, stems, calls_on_a_failure_path, calls_outside_main, number_of_checks in helpers.PLANTED_GATE_SOURCES_AND_WHAT_THE_SYNTAX_TREE_READER_MUST_SAY:
      planted_path = Path(temporary_name) / "gate_planted.py"
      planted_path.write_text(source, encoding="utf-8")
      says = helpers.read_what_a_gate_file_says_from_its_syntax_tree(planted_path)
      actual = (says["number_of_calls_that_write_evidence"], says["evidence_stems"], says["calls_on_a_failure_path"], says["calls_outside_the_function_main"], says["number_of_checks"])
      require(actual == (calls, stems, calls_on_a_failure_path, calls_outside_main, number_of_checks), f"negative control '{name}': the reader of a gate file's syntax tree says {actual}, not {(calls, stems, calls_on_a_failure_path, calls_outside_main, number_of_checks)}")
      number_of_controls["syntax_tree_reader"] += 1
  # (e) the reader of the time of writing, (f) the scanner of numbers
  for name, evidence_content, expected_seconds in helpers.CASES_OF_THE_READER_OF_THE_TIME_OF_WRITING:
    actual_seconds = helpers.read_the_time_of_writing_in_seconds_or_none(evidence_content)
    require(actual_seconds == expected_seconds, f"negative control '{name}': the reader of the time of writing says {actual_seconds!r}, not {expected_seconds!r}")
    number_of_controls["time_of_writing_reader"] += 1
  for name, markdown_text, explained_numbers, expected_unexplained in helpers.CASES_OF_THE_SCANNER_OF_NUMBERS_IN_A_MARKDOWN_TEXT:
    actual_unexplained = helpers.find_the_numbers_that_no_evidence_explains_in_a_markdown_text(markdown_text, explained_numbers)
    require(actual_unexplained == expected_unexplained, f"negative control '{name}': the scanner of numbers says {actual_unexplained}, not {expected_unexplained}")
    number_of_controls["scanner_of_numbers"] += 1
  evidence["number_of_negative_controls"] = number_of_controls


# ================================================================================================================================================ check 6

def check_6_the_committed_files_are_what_the_tool_writes_now_or_raise(evidence: Dict[str, Any]) -> None:
  inputs = read_the_committed_files_and_the_inputs()
  require(inputs["committed_json_text"] is not None and inputs["committed_markdown_text"] is not None, "docs/REPOSITORY_CONTRACT_STATUS.json or .md is missing")
  completed = subprocess.run([sys.executable, "-B", str(PROJECT_ROOT / helpers.RELATIVE_PATH_OF_THE_TOOL), "--check"], capture_output=True, text=True, timeout=300, cwd=str(PROJECT_ROOT))
  require(completed.returncode == 0, f"the tool's --check run says the committed files are not what it writes now (run tools/write_the_repository_contract_status_table.py): exit {completed.returncode}: {completed.stderr[-400:]}")
  fresh_texts: List[Tuple[str, str]] = []
  for _ in range(2):
    try:
      fresh_texts.append(table_tool.make_the_two_table_texts_or_raise_a_problem(PROJECT_ROOT))
    except table_tool.ContractTableInputProblem as problem:
      raise AssertionError(f"the tool refuses the inputs of this repository: {problem}")
  require(fresh_texts[0] == fresh_texts[1], "two runs of the tool on the same tree give different bytes")
  require(fresh_texts[0][0] == inputs["committed_json_text"], "the committed JSON table is not what the tool writes now")
  require(fresh_texts[0][1] == inputs["committed_markdown_text"], "the committed Markdown table is not what the tool writes now")
  evidence["the_committed_files_are_what_the_tool_writes_now"] = True
  evidence["number_of_characters_of_the_json_table"] = len(inputs["committed_json_text"])
  evidence["number_of_characters_of_the_markdown_table"] = len(inputs["committed_markdown_text"])


def make_a_check(number: int, label: str, check_function: Callable[[Dict[str, Any]], None]) -> Callable[[Dict[str, Any]], None]:
  def run_one_check(evidence: Dict[str, Any]) -> None:
    print(f"[{number}/{NUMBER_OF_CHECKS}] {label} ...", flush=True)
    check_function(evidence)
    print("      PASS", flush=True)
  run_one_check.__name__ = "run_check_" + str(number)
  return run_one_check


NUMBER_OF_CHECKS = 6
CHECKS = [
  ("the committed table", make_a_check(1, "the committed table: 27 rows, the closed list, the rules between a status and the lists of a row, the claims, the numbers, the facts, the Markdown",
                                       check_1_the_committed_table_has_its_shape_the_closed_list_and_the_rules_or_raise)),
  ("the status of every row derived again", make_a_check(2, "the status of every row, derived again from the evidence by the gate's own code and compared with the tool's output now",
                                                         check_2_every_row_has_the_status_that_the_gates_own_reading_of_the_evidence_gives_or_raise)),
  ("the named tests", make_a_check(3, "the named tests are found in their gate files; the numbers, the words, the lists and the facts that the contract asks for",
                                   check_3_the_named_tests_are_in_the_gate_files_and_are_those_that_the_contract_asks_for_or_raise)),
  ("the tool on planted projects", make_a_check(4, "the tool on planted projects: one run without damage and one for each planted damage; the check mode, a nested output directory, the default paths",
                                                check_4_the_tool_on_planted_projects_gives_the_statuses_and_the_refusals_that_it_must_or_raise)),
  ("negative controls", make_a_check(5, "negative controls: the gate's own checkers refuse planted damage",
                                     check_5_negative_controls_the_gates_own_checkers_refuse_planted_damage_or_raise)),
  ("the committed files are what the tool writes now", make_a_check(6, "the committed files are what the tool writes now (not run by the mutation meta-test)",
                                                                   check_6_the_committed_files_are_what_the_tool_writes_now_or_raise)),
]
if len(CHECKS) != NUMBER_OF_CHECKS:
  raise AssertionError("NUMBER_OF_CHECKS must be the number of checks in CHECKS")


def main() -> None:
  started_at = time.monotonic()
  print("=== Phase 8 gate C8.9: THE STATUS OF THE 27 ROWS OF THE REPOSITORY CONTRACT ===")
  evidence: Dict[str, Any] = {"written_by_gate": Path(__file__).name}
  for _description, check in CHECKS:
    check(evidence)
  evidence["gate_seconds"] = round(time.monotonic() - started_at, 1)
  toolchain.write_evidence_json("phase_c8_9_repository_contract_status", evidence)
  print()
  print(f"=== ALL PHASE 8 REPOSITORY CONTRACT STATUS (C8.9) CHECKS PASS === ({evidence['gate_seconds']} s)")


if __name__ == "__main__":
  main()
