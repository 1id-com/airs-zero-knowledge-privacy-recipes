"""The planted defects of gate C8.9 (the status of the 27 rows of the repository contract; DECISIONS F65): plain data, used by tools/mutation_checks_of_the_phase_8_gates.py.

Each definition is (name, what real defect it stands for, file relative to the project root, the exact old text that appears once in that file, the new text, the set of checks of gate C8.9 in which the
gate must FAIL FIRST) and, for a defect of two coordinated changes, a seventh member: further (old, new) pairs of the same file. The checks of the gate are: 1 the committed table; 2 the status of every row,
derived again by the gate; 3 the named tests and what the contract asks for; 4 the tool on planted projects; 5 negative controls; (6 the committed files are what the tool writes now: NOT run by the
mutation meta-test, because the tool's output depends on file times, and a copy that holds one mutated file has a newer file than every evidence).

TWO ENTRIES (see tools/mutation_checks_of_the_phase_8_gates.py):
  c8_9_tool          the defects planted in tools/write_the_repository_contract_status_table.py (checks 1-5 run against each copy; the committed table of check 1 is not the planted tool's output, so a defect
                     of the tool is found by check 2 (the tool's output NOW on the real inputs, judged by the gate's own checker and its own derivation) or by check 4 (the tool on planted projects))
  c8_9_gate_oracles  the defects planted in the gate's own side: its typed tables, its own readers, its own derivation and its own checkers. A wrong oracle must disagree with the real tool, so the gate must
                     fail (this shows that each typed fact is live and not dead text); a checker that is made weaker must be found by a negative control (check 5)

HOW THE EXPECTED CHECK WAS CHOSEN. The tool's output on the real inputs (check 2) shows only the statuses that the real tree has at the time; the planted projects (check 4) show every status. A defect
of the tool that changes something that every row has (a format, an identifier, a count, a hash) is found by check 2. A defect of something that only some rows have (the sentence of a status, a rule of
the derivation, an exclusion of the times, a damaged input) is found by check 2 when the real tree has such a row now, and by check 4 otherwise: the set is then {2, 4}, because which of the two comes
first depends on the tree at the time of the run (the final run is made when the tree is final, and then more rows are MET or READY). A defect of what the tool does with a DAMAGED input is found only by
check 4. A defect of the gate's own checkers is found by check 5, and a defect of one of its typed facts by the first check that reads it. The first run of each entry showed whether the gate agrees; a
defect found by an EARLIER check than expected, or by none, was examined and never relabelled blindly (notes in DECISIONS F65).
The same holds for the gate's own typed words of something that only some trees have (found by the final queue of 2026-12-20, DECISIONS F79): the sentence of a PARTIAL row with problems and the introduction
of its problems were typed as found by check 1 while the committed table had a row with problems (RC-10, while gate C2.10 failed); when gate C2.10 passed no committed row had problems, check 1 no longer read
those words, and check 2 (the fresh table of the copy, in which every row has problems) came first. Their sets are now {1, 2}; checks 4 and 5 fail for both whatever the committed table holds (measured by
running each check alone against the copy that holds the defect).

EQUIVALENT DEFECTS, NOT PLANTED (each one examined; none is a hole in the gate):
  - `functools.lru_cache` around the hashing of a file: a speed-up, no change of any output.
  - `module.PROJECT_ROOT = project_root` after loading the report tool: the report tool is always loaded from `<project root>/tools/`, where its own PROJECT_ROOT is the same directory; the line only guards
    against loading it from somewhere else.
  - the order of the verdict words "NOT CURRENT", "NO RECORD", "CURRENT": a line starts with its verdict and no verdict starts with another.
  - `if not top.is_dir(): continue` in the walk of the six directories: `os.walk` of a missing directory yields nothing.
  - removing ONLY the skip of `__pycache__` or ONLY the skip of the suffix `.pyc`: the two overlap (a `.pyc` file lives in a `__pycache__` directory); removing both is planted.
  - `calendar.timegm` replaced by `time.mktime`, and `.replace(tzinfo=datetime.timezone.utc)` removed from the gate's reader of the time: these differ only on a machine whose time zone is not UTC.
  - the prose constants of the table (what the table is, what the statuses mean, how the evidence is judged, what the table does not show): the Markdown is checked against the JSON's own words, and the
    tool's wording of them is the tool's to choose; the sentences of the statuses, which the gate pins, are planted.
"""
from __future__ import annotations

from pathlib import Path
from typing import List, Tuple

TOOL_FILE = "tools/write_the_repository_contract_status_table.py"
HELPERS_FILE = "tools/phase8_contract_table_gate_helpers.py"
NUMBER_OF_CHECKS_RUN_AGAINST_EVERY_COPY = 5


def find_the_gate_file_relative_to_the_project_root() -> str:
  matches = sorted(path.name for path in (Path(__file__).resolve().parent.parent / "gates").glob("gate_c8_9_*.py"))
  if len(matches) != 1:
    raise SystemExit(f"expected exactly one gate file that starts with gate_c8_9_, found {matches}")
  return "gates/" + matches[0]


GATE_FILE = find_the_gate_file_relative_to_the_project_root()


def a_condition_that_is_never_true(old_line_with_line_feed: str) -> str:
  """The same line (an `if` or an `elif`) with its condition replaced by False."""
  stripped = old_line_with_line_feed.lstrip(" ")
  indentation = old_line_with_line_feed[:len(old_line_with_line_feed) - len(stripped)]
  keyword = "elif" if stripped.startswith("elif ") else "if"
  return f"{indentation}{keyword} False:\n"


def a_requirement_that_cannot_fail(old_start_of_the_requirement: str) -> str:
  """`require(X` becomes `require(True or X`: the requirement is still written, and can never fail."""
  return old_start_of_the_requirement.replace("require(", "require(True or ", 1)


# ============================================================================================================================================ the defects of the tool

DEFINITIONS_OF_THE_TOOL: List[Tuple] = [
  # ---- reading the inputs
  ("tool_accepts_a_json_object_that_repeats_a_member_name", "an evidence file or a map that repeats a member name is read, and the last value wins without a word",
   TOOL_FILE, "    if member_name in made:\n", a_condition_that_is_never_true("    if member_name in made:\n"), {4}),
  ("tool_lets_a_character_that_is_not_ascii_through", "a claim, a name or the Markdown text with a character that is not ASCII is let through",
   TOOL_FILE, "  if not text.isascii():\n", a_condition_that_is_never_true("  if not text.isascii():\n"), {4}),
  ("tool_lets_a_text_that_is_not_ascii_into_the_markdown_through", "a fact that the evidence holds as a text with a character that is not ASCII is written into the Markdown",
   TOOL_FILE, '  refuse_a_text_that_is_not_plain_ascii_or_raise_a_problem(markdown_text, "the Markdown table")\n', "  pass\n", {4}),
  ("tool_sees_a_number_only_when_it_has_three_digits", "a typed sentence with a number of two digits is let through",
   TOOL_FILE, r'  found_numbers = re.findall(r"\d{2,}", without_the_allowed_tokens)', r'  found_numbers = re.findall(r"\d{3,}", without_the_allowed_tokens)', {4}),
  ("tool_forgets_the_token_of_a_row_name", "RC-nn in a typed sentence is no longer an allowed token", TOOL_FILE, r'(r"RC-\d\d", ', r'(r"RC-\d\d(?!)", ', {2, 4}),
  ("tool_forgets_the_token_of_a_decision", "Fnn in a typed sentence is no longer an allowed token", TOOL_FILE, r'r"F\d\d", ', r'r"F\d\d(?!)", ', {2, 4}),
  ("tool_forgets_the_token_of_an_rfc", "RFC nnnn in a typed sentence is no longer an allowed token", TOOL_FILE, r'r"RFC \d+", ', r'r"RFC \d+(?!)", ', {2, 4}),
  ("tool_forgets_the_token_of_a_hash_function", "SHA-nnn in a typed sentence is no longer an allowed token", TOOL_FILE, r'r"SHA-\d+", ', r'r"SHA-\d+(?!)", ', {2, 4}),
  ("tool_forgets_the_token_of_an_rsa_key_size", "RSA-nnnn in a typed sentence is no longer an allowed token", TOOL_FILE, r'r"RSA-\d+", ', r'r"RSA-\d+(?!)", ', {2, 4}),
  ("tool_forgets_the_token_of_a_curve", "P-nnn in a typed sentence is no longer an allowed token", TOOL_FILE, r'r"P-\d+", ', r'r"P-\d+(?!)", ', {2, 4}),
  ("tool_forgets_the_token_of_a_gate_identifier", "Cn.nn in a typed sentence is no longer an allowed token", TOOL_FILE, r'r"[A-Z]\d\.\d+", ', r'r"[A-Z]\d\.\d+(?!)", ', {2, 4}),
  ("tool_forgets_the_token_of_a_recipe", "Rnn in a typed sentence is no longer an allowed token", TOOL_FILE, r'r"R\d+")', r'r"R\d+(?!)")', {2, 4}),
  # ---- the shape of the evidence map
  ("tool_expects_one_row_too_few", "the number of rows of the contract is typed wrong", TOOL_FILE, "NUMBER_OF_ROWS_OF_THE_CONTRACT = 27\n", "NUMBER_OF_ROWS_OF_THE_CONTRACT = 26\n", {2}),
  ("tool_accepts_a_map_of_another_format", "a map of another format is read as if it were this one",
   TOOL_FILE, '  if evidence_map["format"] != FORMAT_NAME_OF_THE_EVIDENCE_MAP:\n', a_condition_that_is_never_true('  if evidence_map["format"] != FORMAT_NAME_OF_THE_EVIDENCE_MAP:\n'), {4}),
  ("tool_accepts_a_map_with_an_extra_member", "a member of the map that nothing reads is let through",
   TOOL_FILE, "  if not isinstance(evidence_map, dict) or tuple(sorted(evidence_map)) != tuple(sorted(KEYS_OF_THE_EVIDENCE_MAP)):\n", "  if not isinstance(evidence_map, dict):\n", {4}),
  ("tool_accepts_a_map_of_the_wrong_number_of_rows", "a map with one row missing gives a table with one row missing",
   TOOL_FILE, "  if not isinstance(rows, list) or len(rows) != NUMBER_OF_ROWS_OF_THE_CONTRACT:\n", "  if not isinstance(rows, list):\n", {4}),
  ("tool_accepts_a_row_with_an_extra_member", "a member of a row that nothing reads is let through",
   TOOL_FILE, "    if not isinstance(row, dict) or tuple(sorted(row)) != tuple(sorted(KEYS_OF_ONE_ROW_OF_THE_EVIDENCE_MAP)):\n", "    if not isinstance(row, dict):\n", {4}),
  ("tool_does_not_check_the_order_of_the_rows", "two rows that are swapped, or a row that is repeated, are let through",
   TOOL_FILE, '    if row["rc"] != expected_name:\n', a_condition_that_is_never_true('    if row["rc"] != expected_name:\n'), {4}),
  ("tool_accepts_an_empty_claim", "a claim that is only spaces is let through",
   TOOL_FILE, "      if not isinstance(row[member_name], str) or not row[member_name].strip():\n", "      if not isinstance(row[member_name], str):\n", {4}),
  ("tool_does_not_check_the_characters_of_a_claim", "a claim with a character that is not ASCII is let through",
   TOOL_FILE, '      refuse_a_text_that_is_not_plain_ascii_or_raise_a_problem(row[member_name], f"{expected_name}: {member_name}")\n', "      pass\n", {4}),
  ("tool_accepts_the_same_gate_twice", "a row that names one gate twice counts its evidence twice", TOOL_FILE, " or len(set(gates)) != len(gates):", ":", {4}),
  ("tool_accepts_a_row_without_a_gate", "a row with no gate at all would be MET without any evidence", TOOL_FILE, "or not gates or len(set(gates))", "or len(set(gates))", {4}),
  ("tool_accepts_a_gate_name_prefix_without_the_last_underscore", "gate_c9_1 would also name gate_c9_10_...",
   TOOL_FILE, 'PATTERN_OF_THE_NAME_PREFIX_OF_A_GATE_FILE = re.compile(r"^gate_[a-z]+[0-9]+_[0-9]+_$")', 'PATTERN_OF_THE_NAME_PREFIX_OF_A_GATE_FILE = re.compile(r"^gate_[a-z]+[0-9]+_[0-9]+_?$")', {4}),
  ("tool_accepts_a_gate_name_prefix_without_a_letter", "a prefix like gate_9_1_ is let through",
   TOOL_FILE, 'PATTERN_OF_THE_NAME_PREFIX_OF_A_GATE_FILE = re.compile(r"^gate_[a-z]+[0-9]+_[0-9]+_$")', 'PATTERN_OF_THE_NAME_PREFIX_OF_A_GATE_FILE = re.compile(r"^gate_[a-z]*[0-9]+_[0-9]+_$")', {4}),
  ("tool_accepts_a_gate_name_prefix_with_a_capital_letter", "a prefix like gate_C9_1_ is let through (and then names no file)",
   TOOL_FILE, 'PATTERN_OF_THE_NAME_PREFIX_OF_A_GATE_FILE = re.compile(r"^gate_[a-z]+[0-9]+_[0-9]+_$")', 'PATTERN_OF_THE_NAME_PREFIX_OF_A_GATE_FILE = re.compile(r"^gate_[a-zA-Z]+[0-9]+_[0-9]+_$")', {4}),
  ("tool_does_not_check_that_the_licence_flag_is_a_boolean", "a text where true or false is meant is read as true",
   TOOL_FILE, '    if not isinstance(row["the_licence_report_decides_the_status"], bool):\n', a_condition_that_is_never_true('    if not isinstance(row["the_licence_report_decides_the_status"], bool):\n'), {4}),
  ("tool_accepts_a_list_of_typed_sentences_that_is_a_text", "a text is read as a list of one-letter sentences", TOOL_FILE, "  if not isinstance(value, list):\n", a_condition_that_is_never_true("  if not isinstance(value, list):\n"), {4}),
  ("tool_accepts_an_empty_typed_sentence", "a sentence of spaces is let through", TOOL_FILE, "    if not isinstance(sentence, str) or not sentence.strip():\n", "    if not isinstance(sentence, str):\n", {4}),
  ("tool_does_not_check_the_characters_of_a_typed_sentence", "a typed sentence with a character that is not ASCII is let through",
   TOOL_FILE, "    refuse_a_text_that_is_not_plain_ascii_or_raise_a_problem(sentence, where)\n", "    pass\n", {4}),
  ("tool_does_not_look_for_numbers_in_a_typed_sentence", "a typed number goes into the table",
   TOOL_FILE, "    refuse_a_typed_sentence_that_holds_a_number_or_raise_a_problem(sentence, where)\n", "    pass\n", {4}),
  ("tool_accepts_the_named_tests_as_a_text", "a text is read as a list of named tests", TOOL_FILE, '    if not isinstance(row["named_tests"], list):\n', a_condition_that_is_never_true('    if not isinstance(row["named_tests"], list):\n'), {4}),
  ("tool_accepts_a_named_test_with_an_extra_member", "a member of a named test that nothing reads is let through",
   TOOL_FILE, "      if not isinstance(named_test, dict) or tuple(sorted(named_test)) != tuple(sorted(KEYS_OF_ONE_NAMED_TEST)):\n", "      if not isinstance(named_test, dict):\n", {4}),
  ("tool_accepts_a_named_test_with_an_empty_text", "a named test whose finding text is only spaces is found in every gate file",
   TOOL_FILE, "      if not all(isinstance(named_test[key], str) and named_test[key].strip() for key in KEYS_OF_ONE_NAMED_TEST):\n",
   a_condition_that_is_never_true("      if not all(isinstance(named_test[key], str) and named_test[key].strip() for key in KEYS_OF_ONE_NAMED_TEST):\n"), {4}),
  ("tool_accepts_a_named_test_of_a_gate_that_the_row_does_not_name", "a named test is looked for in a gate that is not one of the row's gates",
   TOOL_FILE, '      if named_test["gate"] not in gates:\n', a_condition_that_is_never_true('      if named_test["gate"] not in gates:\n'), {4}),
  ("tool_does_not_check_the_characters_of_the_name_of_a_named_test", "a name with a character that is not ASCII is let through",
   TOOL_FILE, '      refuse_a_text_that_is_not_plain_ascii_or_raise_a_problem(named_test["name"], where)\n', "      pass\n", {4}),
  ("tool_does_not_look_for_numbers_in_the_name_of_a_named_test", "a typed number goes into the name of a named test",
   TOOL_FILE, '      refuse_a_typed_sentence_that_holds_a_number_or_raise_a_problem(named_test["name"], f"{where}: name")\n', "      pass\n", {4}),
  ("tool_accepts_the_facts_as_a_text", "a text is read as a list of facts", TOOL_FILE, '    if not isinstance(row["facts_read_from_evidence_files"], list):\n',
   a_condition_that_is_never_true('    if not isinstance(row["facts_read_from_evidence_files"], list):\n'), {4}),
  ("tool_accepts_a_fact_with_an_extra_member", "a member of a fact that nothing reads is let through",
   TOOL_FILE, "      if not isinstance(fact, dict) or tuple(sorted(fact)) != tuple(sorted(KEYS_OF_ONE_FACT)):\n", "      if not isinstance(fact, dict):\n", {4}),
  ("tool_accepts_an_empty_label_of_a_fact", "a fact whose label is only spaces", TOOL_FILE, '      if not isinstance(fact["label"], str) or not fact["label"].strip():\n', '      if not isinstance(fact["label"], str):\n', {4}),
  ("tool_does_not_look_for_numbers_in_the_label_of_a_fact", "a typed number goes into the label of a fact",
   TOOL_FILE, '      refuse_a_typed_sentence_that_holds_a_number_or_raise_a_problem(fact["label"], f"{where}: label")\n', "      pass\n", {4}),
  ("tool_accepts_an_evidence_file_name_with_a_path", "a fact reads a file from another directory than evidence/", TOOL_FILE, ' or "/" in fact["evidence_file"]', "", {4}),
  ("tool_accepts_an_evidence_file_name_that_is_not_json", "a fact reads a file that is not a JSON file", TOOL_FILE, ' or not fact["evidence_file"].endswith(".json")', "", {4}),
  ("tool_accepts_an_empty_member_path", "a fact that names no member is read as the whole evidence file", TOOL_FILE, " or not member_path or not all(", " or not all(", {4}),
  ("tool_accepts_a_boolean_in_a_member_path", "True is read as the position 1", TOOL_FILE, " and not isinstance(step, bool)", "", {4}),
  ("tool_accepts_a_fraction_in_a_member_path", "1.5 is a step of a member path", TOOL_FILE, "isinstance(step, (str, int))", "isinstance(step, (str, int, float))", {4}),
  # ---- what a gate file says
  ("tool_accepts_a_gate_name_prefix_that_two_files_have", "a prefix that two gate files share reads the first of them", TOOL_FILE, "  if len(found) != 1:\n", "  if len(found) < 1:\n", {4}),
  ("tool_accepts_a_gate_that_writes_two_evidence_files", "a gate that writes two evidence files is read by its first call", TOOL_FILE, "  if len(stems) != 1:\n", "  if len(stems) < 1:\n", {4}),
  ("tool_writes_the_gate_identifier_in_small_letters", "C8.9 is written c8.9", TOOL_FILE, '  return f"{matched.group(1).upper()}{matched.group(2)}.{matched.group(3)}"', '  return f"{matched.group(1)}{matched.group(2)}.{matched.group(3)}"', {2}),
  ("tool_never_reads_the_number_of_checks_of_a_gate", "the table says no gate states its number of checks", TOOL_FILE,
   '      "number_of_checks": None if matched_number is None else int(matched_number.group(1)),', '      "number_of_checks": None,', {2}),
  ("tool_looks_for_the_number_of_checks_only_at_the_start_of_the_file", "the line NUMBER_OF_CHECKS = n is not found below the first line", TOOL_FILE, ", source_text, flags=re.MULTILINE)", ", source_text, flags=0)", {2}),
  ("tool_takes_an_f_string_for_a_literal_name_of_the_evidence_file", "a gate whose evidence name is an f-string is read as if the name were a literal (the gate's own reader of a gate file says that it is not)", TOOL_FILE,
   r'write_evidence_json\(\s*\"([^\"]+)\"", source_text)', r'write_evidence_json\(\s*f?\"([^\"]+)\"", source_text)', {4}),
  # ---- times and the files that a gate could see
  ("tool_reads_the_time_of_writing_in_another_format", "no evidence holds a time of writing", TOOL_FILE, '"%Y-%m-%dT%H:%M:%SZ"', '"%Y-%m-%d %H:%M:%SZ"', {2}),
  ("tool_does_not_look_at_python", "a file of python/ that is newer than the evidence does not make it stale", TOOL_FILE,
   'NAMES_OF_THE_DIRECTORIES_WHOSE_FILES_A_GATE_COULD_SEE = ("python", "tools", "recipes", "javascript", "spec", "circuits")', 'NAMES_OF_THE_DIRECTORIES_WHOSE_FILES_A_GATE_COULD_SEE = ("tools", "recipes", "javascript", "spec", "circuits")', {2, 4}),
  ("tool_does_not_look_at_tools", "a file of tools/ that is newer than the evidence does not make it stale", TOOL_FILE,
   'NAMES_OF_THE_DIRECTORIES_WHOSE_FILES_A_GATE_COULD_SEE = ("python", "tools", "recipes", "javascript", "spec", "circuits")', 'NAMES_OF_THE_DIRECTORIES_WHOSE_FILES_A_GATE_COULD_SEE = ("python", "recipes", "javascript", "spec", "circuits")', {2, 4}),
  ("tool_does_not_look_at_recipes", "a file of recipes/ that is newer than the evidence does not make it stale", TOOL_FILE,
   'NAMES_OF_THE_DIRECTORIES_WHOSE_FILES_A_GATE_COULD_SEE = ("python", "tools", "recipes", "javascript", "spec", "circuits")', 'NAMES_OF_THE_DIRECTORIES_WHOSE_FILES_A_GATE_COULD_SEE = ("python", "tools", "javascript", "spec", "circuits")', {2, 4}),
  ("tool_does_not_look_at_javascript", "a file of javascript/ that is newer than the evidence does not make it stale", TOOL_FILE,
   'NAMES_OF_THE_DIRECTORIES_WHOSE_FILES_A_GATE_COULD_SEE = ("python", "tools", "recipes", "javascript", "spec", "circuits")', 'NAMES_OF_THE_DIRECTORIES_WHOSE_FILES_A_GATE_COULD_SEE = ("python", "tools", "recipes", "spec", "circuits")', {2, 4}),
  ("tool_does_not_look_at_spec", "a file of spec/ that is newer than the evidence does not make it stale", TOOL_FILE,
   'NAMES_OF_THE_DIRECTORIES_WHOSE_FILES_A_GATE_COULD_SEE = ("python", "tools", "recipes", "javascript", "spec", "circuits")', 'NAMES_OF_THE_DIRECTORIES_WHOSE_FILES_A_GATE_COULD_SEE = ("python", "tools", "recipes", "javascript", "circuits")', {2, 4}),
  ("tool_does_not_look_at_circuits", "a file of circuits/ that is newer than the evidence does not make it stale", TOOL_FILE,
   'NAMES_OF_THE_DIRECTORIES_WHOSE_FILES_A_GATE_COULD_SEE = ("python", "tools", "recipes", "javascript", "spec", "circuits")', 'NAMES_OF_THE_DIRECTORIES_WHOSE_FILES_A_GATE_COULD_SEE = ("python", "tools", "recipes", "javascript", "spec")', {2, 4}),
  ("tool_looks_at_the_mutation_checks_tools_too", "a mutation tool that is newer than the evidence makes every plain evidence stale", TOOL_FILE,
   'PATTERNS_OF_THE_FILES_THAT_NO_GATE_RUNS = ("tools/mutation_checks_of_*", "tools/report_which_mutation_evidence_*", "tools/scratch_*", "tools/mutation_definitions_of_*")',
   'PATTERNS_OF_THE_FILES_THAT_NO_GATE_RUNS = ("tools/report_which_mutation_evidence_*", "tools/scratch_*", "tools/mutation_definitions_of_*")', {2, 4}),
  ("tool_looks_at_the_report_tool_too", "the report tool that is newer than the evidence makes every plain evidence stale", TOOL_FILE,
   'PATTERNS_OF_THE_FILES_THAT_NO_GATE_RUNS = ("tools/mutation_checks_of_*", "tools/report_which_mutation_evidence_*", "tools/scratch_*", "tools/mutation_definitions_of_*")',
   'PATTERNS_OF_THE_FILES_THAT_NO_GATE_RUNS = ("tools/mutation_checks_of_*", "tools/scratch_*", "tools/mutation_definitions_of_*")', {2, 4}),
  ("tool_looks_at_the_scratch_files_too", "a scratch file that is newer than the evidence makes every plain evidence stale", TOOL_FILE,
   'PATTERNS_OF_THE_FILES_THAT_NO_GATE_RUNS = ("tools/mutation_checks_of_*", "tools/report_which_mutation_evidence_*", "tools/scratch_*", "tools/mutation_definitions_of_*")',
   'PATTERNS_OF_THE_FILES_THAT_NO_GATE_RUNS = ("tools/mutation_checks_of_*", "tools/report_which_mutation_evidence_*", "tools/mutation_definitions_of_*")', {2, 4}),
  ("tool_looks_at_the_definitions_of_the_planted_defects_too", "a definitions module that is newer than the evidence makes every plain evidence stale", TOOL_FILE,
   'PATTERNS_OF_THE_FILES_THAT_NO_GATE_RUNS = ("tools/mutation_checks_of_*", "tools/report_which_mutation_evidence_*", "tools/scratch_*", "tools/mutation_definitions_of_*")',
   'PATTERNS_OF_THE_FILES_THAT_NO_GATE_RUNS = ("tools/mutation_checks_of_*", "tools/report_which_mutation_evidence_*", "tools/scratch_*")', {2, 4}),
  ("tool_looks_below_node_modules_and_in_the_caches", "the files of node_modules and of the caches (and the .pyc files) are taken for files that a gate runs", TOOL_FILE,
   'NAMES_OF_THE_DIRECTORIES_THAT_ARE_NOT_SEARCHED = ("__pycache__", "node_modules")', 'NAMES_OF_THE_DIRECTORIES_THAT_ARE_NOT_SEARCHED = ()', {2, 4},
   [('        if file_name.endswith(".pyc"):\n          continue\n', '        if False:\n          continue\n')]),
  ("tool_looks_below_node_modules", "a file below node_modules that is newer than the evidence makes every plain evidence stale", TOOL_FILE,
   'NAMES_OF_THE_DIRECTORIES_THAT_ARE_NOT_SEARCHED = ("__pycache__", "node_modules")', 'NAMES_OF_THE_DIRECTORIES_THAT_ARE_NOT_SEARCHED = ("__pycache__",)', {2, 4}),
  ("tool_takes_the_oldest_file_for_the_newest", "the newest file that a gate could see is the oldest", TOOL_FILE, "        if modification_time > newest_time:\n", "        if modification_time < newest_time:\n", {2}),
  ("tool_calls_an_evidence_that_was_written_in_the_same_second_stale", "an evidence written in the same second as the newest file is stale", TOOL_FILE,
   "written_at_seconds >= int(newest_time)", "written_at_seconds > int(newest_time)", {4}),
  ("tool_compares_the_whole_seconds_with_the_fraction", "an evidence written in the same second as the newest file is stale when that file's time has a fraction", TOOL_FILE,
   "written_at_seconds >= int(newest_time)", "written_at_seconds >= newest_time", {4}),
  ("tool_leaves_the_gate_file_out_of_the_files_that_the_evidence_must_be_newer_than", "a gate file edited after its evidence does not make the evidence stale", TOOL_FILE,
   "    newest_time = max(newest_time_of_any_file_a_gate_could_see[0], gate_path.stat().st_mtime)\n", "    newest_time = newest_time_of_any_file_a_gate_could_see[0]\n", {2, 4}),
  ("tool_names_the_wrong_file_as_the_newest", "the problem names the newest of the six directories when it is the gate file that is newer", TOOL_FILE,
   'f"gates/{gate_path.name}" if gate_path.stat().st_mtime >= newest_time_of_any_file_a_gate_could_see[0] else', 'f"gates/{gate_path.name}" if gate_path.stat().st_mtime < newest_time_of_any_file_a_gate_could_see[0] else', {4}),
  ("tool_says_that_every_evidence_holds_a_time_of_writing", "an evidence file without a time of writing is not reported as such", TOOL_FILE,
   "    evidence_holds_a_time_of_writing = written_at_seconds is not None\n", "    evidence_holds_a_time_of_writing = True\n", {4}),
  ("tool_says_that_an_evidence_without_a_time_is_newer_than_every_file", "an evidence file without a time of writing is called newer than every file", TOOL_FILE,
   "    if written_at_seconds is None:\n      evidence_is_newer_than_every_file_the_gate_could_see = False\n", "    if written_at_seconds is None:\n      evidence_is_newer_than_every_file_the_gate_could_see = True\n", {4}),
  # ---- the mutation records
  ("tool_takes_the_mutation_records_of_every_gate_for_each_gate", "a mutation record of another gate is shown with every gate", TOOL_FILE,
   '    if not isinstance(record, dict) or record.get("gate") != gate_file_name:\n', "    if not isinstance(record, dict):\n", {2, 4}),
  ("tool_does_not_read_the_planted_defects_of_a_mutation_record", "the number of planted defects of a record is not shown", TOOL_FILE, '    planted_defects = record.get("mutations")\n', '    planted_defects = record.get("mutation")\n', {2, 4}),
  ("tool_does_not_count_the_planted_defects_that_a_record_holds_as_a_dictionary", "a record whose defects are a dictionary shows a question mark", TOOL_FILE,
   "if isinstance(planted_defects, (list, dict)) else None", "if isinstance(planted_defects, list) else None", {4}),
  ("tool_does_not_ask_the_report_for_a_verdict", "every mutation record is called CURRENT", TOOL_FILE, '      if record["verdict"] != "CURRENT":\n', a_condition_that_is_never_true('      if record["verdict"] != "CURRENT":\n'), {2, 4}),
  ("tool_ignores_a_record_that_has_no_hashes", "a mutation record without hashes is not a problem", TOOL_FILE, '      if record["verdict"] != "CURRENT":\n', '      if record["verdict"] == "NOT CURRENT":\n', {2, 4}),
  ("tool_leaves_the_mutation_records_out_of_the_judgement", "no row is judged by its mutation records", TOOL_FILE,
   '    for record in gate_facts["mutation_records"]:\n      if record["verdict"] != "CURRENT":\n', '    for record in []:\n      if record["verdict"] != "CURRENT":\n', {2, 4}),
  # ---- one fact
  ("tool_refuses_a_fact_whose_evidence_file_is_missing", "a row whose evidence is missing cannot be shown at all", TOOL_FILE,
   "    return None  # the row says so through the missing evidence of its gate; the fact is left out\n", '    raise ContractTableInputProblem("a fact\'s evidence file is missing")\n', {4}),
  ("tool_accepts_a_boolean_as_a_fact", "True is shown as a number", TOOL_FILE, "  if isinstance(value, bool) or not isinstance(value, (int, str)):\n", "  if not isinstance(value, (int, str)):\n", {4}),
  ("tool_accepts_a_list_as_a_fact", "a list is shown where a number is meant", TOOL_FILE, "not isinstance(value, (int, str)):\n", "not isinstance(value, (int, str, list)):\n", {4}),
  # The typed check was 4 (the planted projects) until the first full run of this entry (2026-12-18, the final queue of Phase 8): the REAL repository's rows hold facts with member paths too, so check 2, which
  # reads the fresh table of the real repository with the gate's own derivation, sees the defect first ("RC-06: the numbers of the row are not the numbers that the evidence files hold now").
  ("tool_writes_the_member_path_of_a_fact_with_spaces", "the place of a fact is written with spaces", TOOL_FILE, "{'.'.join(str(step) for step in fact['member_path'])}", "{' '.join(str(step) for step in fact['member_path'])}", {2}),
  ("tool_leaves_none_in_the_list_of_facts", "a fact whose evidence file is missing is shown as nothing", TOOL_FILE, "      if read_fact is not None:\n        facts_read.append(read_fact)\n", "      facts_read.append(read_fact)\n", {4}),
  # ---- the derivation of a status
  ("tool_does_not_ask_the_licence_report_for_the_licence_row", "RC-18 is judged like every other row", TOOL_FILE,
   '  if row["the_licence_report_decides_the_status"]:\n    if status_text_of_the_licence_report is None:\n', '  if False:\n    if status_text_of_the_licence_report is None:\n', {2}),
  ("tool_does_not_notice_that_the_licence_report_has_no_status", "a licence report without its status breaks the tool with a traceback", TOOL_FILE,
   "    if status_text_of_the_licence_report is None:\n", "    if False:\n", {4}),
  ("tool_accepts_any_licence_report_status", "a licence report that says the sentence is met would be read as not met", TOOL_FILE,
   '    if status_text_of_the_licence_report.startswith("NOT MET"):\n', "    if True:\n", {4}),
  ("tool_calls_a_row_with_one_gate_with_evidence_not_met", "NOT MET and PARTIAL are exchanged for a row with some evidence", TOOL_FILE,
   "    if number_of_gates_with_an_evidence_file == 0:\n", "    if number_of_gates_with_an_evidence_file == 1:\n", {2, 4}),
  ("tool_never_calls_a_row_not_met", "a row without any evidence is only PARTIAL", TOOL_FILE, "    if number_of_gates_with_an_evidence_file == 0:\n", "    if False:\n", {2, 4}),
  ("tool_counts_a_gate_without_evidence_as_a_gate_with_evidence", "a row whose gate has no evidence file counts it as present", TOOL_FILE,
   "      continue\n    number_of_gates_with_an_evidence_file += 1\n", "      pass\n    number_of_gates_with_an_evidence_file += 1\n", {2, 4}),
  ("tool_does_not_say_that_an_evidence_holds_no_time", "an evidence without a time of writing is not a problem", TOOL_FILE,
   '    if not gate_facts["evidence_holds_a_time_of_writing"]:\n', "    if False:\n", {4}),
  ("tool_does_not_say_that_an_evidence_is_older_than_a_file", "an evidence that is older than a file is not a problem", TOOL_FILE,
   '    elif not gate_facts["evidence_is_newer_than_every_file_the_gate_could_see"]:\n', "    elif False:\n", {2, 4}),
  ("tool_forgets_what_the_repository_does_not_do_yet", "a row with work left undone is MET or READY", TOOL_FILE,
   '  if row["what_the_repository_does_not_do_yet"]:\n    return "PARTIAL", "the gates', '  if False:\n    return "PARTIAL", "the gates', {2, 4}),
  ("tool_forgets_what_is_the_humans_to_do", "a row with something for the human is MET", TOOL_FILE, '  if row["what_is_the_humans_to_do"]:\n    return "READY"', '  if False:\n    return "READY"', {2, 4}),
  ("tool_puts_the_humans_act_before_the_work_left_undone", "a row with both work left undone and an act of the human is READY", TOOL_FILE,
   '  if row["what_the_repository_does_not_do_yet"]:\n    return "PARTIAL", "the gates have current evidence, and the repository does not yet do everything that the claim names", []\n'
   '  if row["what_is_the_humans_to_do"]:\n    return "READY", "the gates have current evidence; what is left is the human\'s act", []\n',
   '  if row["what_is_the_humans_to_do"]:\n    return "READY", "the gates have current evidence; what is left is the human\'s act", []\n'
   '  if row["what_the_repository_does_not_do_yet"]:\n    return "PARTIAL", "the gates have current evidence, and the repository does not yet do everything that the claim names", []\n', {2, 4}),
  ("tool_calls_a_row_with_current_evidence_ready_when_it_is_met", "the last status is READY", TOOL_FILE, '  return "MET", "every gate of this row', '  return "READY", "every gate of this row', {2, 4}),
  ("tool_words_the_sentence_of_a_met_row_in_another_way", "the sentence of MET is not the typed one", TOOL_FILE,
   "every gate of this row has its evidence file, newer than every file it could see, and every mutation record of these gates is current", "every gate of this row has its evidence file", {2, 4}),
  ("tool_words_the_sentence_of_a_ready_row_in_another_way", "the sentence of READY is not the typed one", TOOL_FILE,
   '"READY", "the gates have current evidence; what is left is the human\'s act", []', '"READY", "the gates have current evidence", []', {2, 4}),
  ("tool_words_the_sentence_of_a_partial_row_with_problems_in_another_way", "the sentence of PARTIAL with problems is not the typed one", TOOL_FILE,
   '"PARTIAL", "the evidence is incomplete or not current", problems', '"PARTIAL", "the evidence is incomplete", problems', {2, 4}),
  ("tool_words_the_sentence_of_a_partial_row_with_work_left_undone_in_another_way", "the sentence of PARTIAL with work left undone is not the typed one", TOOL_FILE,
   '"PARTIAL", "the gates have current evidence, and the repository does not yet do everything that the claim names", []', '"PARTIAL", "the gates have current evidence", []', {2, 4}),
  ("tool_words_the_sentence_of_a_not_met_row_in_another_way", "the sentence of NOT MET is not the typed one", TOOL_FILE,
   '"NOT MET", "no gate of this row has an evidence file", problems', '"NOT MET", "nothing was run", problems', {2, 4}),
  ("tool_words_the_sentence_of_the_licence_row_in_another_way", "the sentence of the licence row does not say who is to judge whether the dependency licences are compatible", TOOL_FILE,
   'f"is for a person who is qualified to judge licences"), []', 'f"is for nobody to judge"), []', {2}),
  # ---- the whole table
  ("tool_writes_the_source_text_of_the_gate_files_into_the_table", "the table holds the text of every gate file", TOOL_FILE,
   '[{key: value for key, value in gate_facts.items() if not key.startswith("_")} for gate_facts in facts_of_the_gates]', "[dict(gate_facts) for gate_facts in facts_of_the_gates]", {2}),
  ("tool_writes_the_identifier_of_the_gate_file_in_place_of_the_gate_in_a_named_test", "a named test names the file of its gate where the gate is meant", TOOL_FILE,
   '"gate_identifier": gate_facts["gate_identifier"], "text_found_in_the_gate_file"', '"gate_identifier": gate_facts["gate_file"], "text_found_in_the_gate_file"', {2}),
  ("tool_does_not_look_for_the_text_of_a_named_test_in_the_gate_file", "a named test that no gate file holds is shown as found", TOOL_FILE,
   '      if named_test["text_that_the_gate_file_must_hold"] not in gate_facts["_source_text_of_the_gate_file"]:\n', a_condition_that_is_never_true('      if named_test["text_that_the_gate_file_must_hold"] not in gate_facts["_source_text_of_the_gate_file"]:\n'), {4}),
  ("tool_hashes_nothing_for_the_evidence_map", "the table does not say which map it was made from", TOOL_FILE,
   '"sha256_hexadecimal_of_the_evidence_map": hashlib.sha256(evidence_map_path.read_bytes()).hexdigest(),', '"sha256_hexadecimal_of_the_evidence_map": hashlib.sha256(b"").hexdigest(),', {2}),
  ("tool_counts_the_rows_that_do_not_have_a_status", "the count of a status is the count of the others", TOOL_FILE,
   'sum(1 for row in rows_of_the_table if row["status"] == status)', 'sum(1 for row in rows_of_the_table if row["status"] != status)', {2}),
  ("tool_writes_the_json_with_four_spaces", "the JSON is not in the canonical form", TOOL_FILE, "json.dumps(table, indent=2, sort_keys=True, ensure_ascii=True)", "json.dumps(table, indent=4, sort_keys=True, ensure_ascii=True)", {2}),
  ("tool_writes_the_json_without_sorting_the_members", "the JSON is not in the canonical form", TOOL_FILE, "json.dumps(table, indent=2, sort_keys=True, ensure_ascii=True)", "json.dumps(table, indent=2, sort_keys=False, ensure_ascii=True)", {2}),
  ("tool_writes_the_json_without_the_last_line_feed", "the JSON does not end with a line feed", TOOL_FILE, '  json_text = json.dumps(table, indent=2, sort_keys=True, ensure_ascii=True) + "\\n"\n', "  json_text = json.dumps(table, indent=2, sort_keys=True, ensure_ascii=True)\n", {2}),
  # ---- the Markdown
  ("tool_words_the_title_of_the_markdown_in_another_way", "the Markdown title is not the typed one", TOOL_FILE, '"# Status of the repository contract (RC-01 to RC-27)"', '"# Status of the repository contract"', {2}),
  ("tool_forgets_to_say_that_the_markdown_is_not_to_be_edited", "the Markdown does not say that it is written by the tool", TOOL_FILE, " Do not edit it by hand: run the tool.", "", {2}),
  ("tool_words_the_heading_of_the_statuses_in_another_way", "a heading of the Markdown is changed", TOOL_FILE, '"## What the statuses mean"', '"## The statuses"', {2}),
  ("tool_leaves_the_full_stop_out_of_the_meaning_of_a_status", "a line of the statuses of the Markdown is changed", TOOL_FILE, "{table['what_the_statuses_mean'][status]}.\"", "{table['what_the_statuses_mean'][status]}\"", {2}),
  ("tool_words_the_heading_of_the_judgement_in_another_way", "a heading of the Markdown is changed", TOOL_FILE, '"## How the evidence is judged"', '"## How the evidence is judged here"', {2}),
  ("tool_words_the_heading_of_what_is_not_shown_in_another_way", "a heading of the Markdown is changed", TOOL_FILE, '"## What this table does not show"', '"## What the table does not show"', {2}),
  ("tool_words_the_heading_of_the_summary_in_another_way", "a heading of the Markdown is changed", TOOL_FILE, '"## Summary"', '"## Summary of the rows"', {2}),
  ("tool_words_the_line_of_the_counts_in_another_way", "the line of the counts of the Markdown is changed", TOOL_FILE, '"Rows by status: "', '"Rows by status = "', {2}),
  ("tool_words_the_head_of_the_summary_table_in_another_way", "the head of the summary table is changed", TOOL_FILE, '"| Row | Status | In one sentence |"', '"| Row | Status | Sentence |"', {2}),
  ("tool_words_the_heading_of_the_rows_in_another_way", "a heading of the Markdown is changed", TOOL_FILE, '"## The rows"', '"## All rows"', {2}),
  ("tool_words_the_heading_of_a_row_in_another_way", "the heading of a row is changed", TOOL_FILE, "lines.append(f\"### {row['rc']}: {row['status']}\")", "lines.append(f\"### {row['rc']} - {row['status']}\")", {2}),
  ("tool_words_the_introduction_of_the_claim_in_another_way", "a line of a row is changed", TOOL_FILE, '"The claim, in the contract\'s words:"', '"The claim:"', {2}),
  ("tool_words_the_introduction_of_the_evidence_in_another_way", "a line of a row is changed", TOOL_FILE, '"The evidence that the contract asks for:"', '"The evidence:"', {2}),
  ("tool_words_the_status_line_of_a_row_in_another_way", "a line of a row is changed", TOOL_FILE, "Status: **{row['status']}**, because {row['status_sentence']}.", "Status: **{row['status']}**: {row['status_sentence']}.", {2}),
  ("tool_words_the_introduction_of_the_problems_in_another_way", "a line of a row is changed", TOOL_FILE, '"What is wrong with the evidence:"', '"Problems:"', {2, 4}),
  ("tool_words_the_head_of_the_gate_table_in_another_way", "the head of the gate table is changed", TOOL_FILE, '"| Gate | Checks | Evidence file | Evidence | Mutation records (planted defects) |"', '"| Gate | Checks | Evidence file | Evidence | Mutation records |"', {2}),
  ("tool_words_the_text_of_a_gate_with_no_number_of_checks_in_another_way", "the text for a gate that states no number of checks is changed", TOOL_FILE, '"not stated"', '"unknown"', {2, 4}),
  ("tool_words_the_text_of_a_missing_evidence_in_another_way", "the text for a missing evidence is changed", TOOL_FILE, 'evidence_text = "missing"', 'evidence_text = "absent"', {2, 4}),
  ("tool_words_the_text_of_a_current_evidence_in_another_way", "the text for a current evidence is changed", TOOL_FILE, 'evidence_text = "current"', 'evidence_text = "fresh"', {2, 4}),
  ("tool_words_the_text_of_a_stale_evidence_in_another_way", "the text for a stale evidence is changed", TOOL_FILE, 'evidence_text = "not current"', 'evidence_text = "stale"', {2, 4}),
  ("tool_words_the_text_of_no_mutation_record_in_another_way", "the text for a gate that has no mutation record is changed", TOOL_FILE, 'records_text = "none"', 'records_text = "no records"', {2, 4}),
  ("tool_shows_zero_for_a_record_that_has_no_list_of_planted_defects", "a record without a list of planted defects shows 0", TOOL_FILE, "'?' if record['planted_defects'] is None else record['planted_defects']", "'0' if record['planted_defects'] is None else record['planted_defects']", {4}),
  ("tool_words_the_introduction_of_the_named_tests_in_another_way", "a line of a row is changed", TOOL_FILE, '"Named tests, each found by its text in the gate file that holds it:"', '"Named tests:"', {2, 4}),
  ("tool_words_the_line_of_a_named_test_in_another_way", "a line of a row is changed", TOOL_FILE, "- {named_test['name']} (gate {named_test['gate_identifier']})", "- {named_test['name']} ({named_test['gate_identifier']})", {2, 4}),
  ("tool_words_the_introduction_of_the_facts_in_another_way", "a line of a row is changed", TOOL_FILE, '"Numbers read from the evidence files:"', '"Numbers:"', {2, 4}),
  ("tool_words_the_line_of_a_fact_in_another_way", "a line of a row is changed", TOOL_FILE, "- {fact['label']}: {fact['value']} (`{fact['read_from']}`)", "- {fact['label']}: {fact['value']} ({fact['read_from']})", {2, 4}),
  ("tool_words_the_introduction_of_what_is_not_done_yet_in_another_way", "a line of a row is changed", TOOL_FILE, '"What the repository does not do yet:"', '"Not done yet:"', {2, 4}),
  ("tool_words_the_introduction_of_the_humans_acts_in_another_way", "a line of a row is changed", TOOL_FILE, '"What is the human\'s to do:"', '"For the human:"', {2, 4}),
  ("tool_words_the_introduction_of_the_notes_in_another_way", "a line of a row is changed", TOOL_FILE, '"Notes:"', '"Note:"', {2, 4}),
  ("tool_leaves_the_last_line_feed_out_of_the_markdown", "the Markdown does not end with a line feed", TOOL_FILE, '  lines.append("")\n  return "\\n".join(lines)\n', '  return "\\n".join(lines)\n', {2}),
  # ---- the command line
  ("tool_writes_into_another_directory_by_default", "the default output directory is not docs/", TOOL_FILE, 'else project_root / "docs"', 'else project_root / "doc"', {4}),
  ("tool_reads_another_project_by_default", "the default project root is not the repository that holds the tool", TOOL_FILE, "if arguments.project_root else PROJECT_ROOT", "if arguments.project_root else PROJECT_ROOT.parent", {4}),
  ("tool_says_that_it_cannot_make_the_table_on_the_standard_output", "the refusal goes to the standard output", TOOL_FILE, 'print(f"the table cannot be made: {problem}", file=sys.stderr)', 'print(f"the table cannot be made: {problem}")', {4}),
  ("tool_exits_with_two_when_it_cannot_make_the_table", "the exit code of a refusal is the exit code of a usage error", TOOL_FILE,
   '    print(f"the table cannot be made: {problem}", file=sys.stderr)\n    return 1\n', '    print(f"the table cannot be made: {problem}", file=sys.stderr)\n    return 2\n', {4}),
  ("tool_does_not_compare_the_text_of_a_file_in_the_check_mode", "--check accepts a file that differs", TOOL_FILE,
   '      if not path.is_file() or path.read_text(encoding="utf-8") != text:\n', "      if not path.is_file():\n", {4}),
  ("tool_does_not_notice_a_missing_file_in_the_check_mode", "--check accepts a missing file", TOOL_FILE,
   '      if not path.is_file() or path.read_text(encoding="utf-8") != text:\n', '      if path.is_file() and path.read_text(encoding="utf-8") != text:\n', {4}),
  ("tool_writes_in_the_check_mode", "--check writes the files", TOOL_FILE, "  if arguments.check:\n", "  if False:\n", {4}),
  ("tool_exits_with_zero_when_a_file_differs_in_the_check_mode", "--check says that all is well when a file differs", TOOL_FILE,
   "      return 1\n    print(\"the two table files are what the tool writes now\")", "      return 0\n    print(\"the two table files are what the tool writes now\")", {4}),
  ("tool_does_not_make_the_directories_above_the_output_directory", "an output directory below a missing directory is refused", TOOL_FILE, "  output_directory.mkdir(parents=True, exist_ok=True)\n", "  output_directory.mkdir(exist_ok=True)\n", {4}),
  ("tool_says_nothing_about_what_it_wrote", "the tool does not say which files it wrote", TOOL_FILE, '  print("wrote " + ", "', '  print("written " + ", "', {4}),
  ("tool_says_nothing_in_the_check_mode_when_all_is_well", "the check mode does not say that all is well", TOOL_FILE, 'print("the two table files are what the tool writes now")', 'print("ok")', {4}),
]


# ============================================================================================================================================ the defects of the gate's own side

DEFINITIONS_OF_THE_GATES_OWN_SIDE: List[Tuple] = [
  # ---- the typed tables of the planted project: a wrong typed status must disagree with the real tool
  ("oracle_expects_a_ready_row_to_be_met", "the typed status of a row of the role ready", HELPERS_FILE,
   'STATUS_OF_EACH_ROLE_WITHOUT_DAMAGE = {"ready": "READY",', 'STATUS_OF_EACH_ROLE_WITHOUT_DAMAGE = {"ready": "MET",', {4}),
  ("oracle_expects_a_plain_row_to_be_partial", "the typed status of a row of the role plain", HELPERS_FILE,
   'STATUS_OF_EACH_ROLE_WITHOUT_DAMAGE = {"ready": "READY", "plain": "MET",', 'STATUS_OF_EACH_ROLE_WITHOUT_DAMAGE = {"ready": "READY", "plain": "PARTIAL",', {4}),
  ("oracle_expects_a_row_without_a_gate_to_be_partial", "the typed status of a row whose gate has no evidence", HELPERS_FILE,
   'STATUS_OF_EACH_ROLE_WITHOUT_DAMAGE = {"ready": "READY", "plain": "MET", "nogate": "NOT MET",', 'STATUS_OF_EACH_ROLE_WITHOUT_DAMAGE = {"ready": "READY", "plain": "MET", "nogate": "PARTIAL",', {4}),
  ("oracle_expects_a_row_with_one_gate_that_has_none_to_be_not_met", "the typed status of a row with a gate that has evidence and a gate that has none", HELPERS_FILE,
   '"nogate": "NOT MET", "mixed": "PARTIAL",', '"nogate": "NOT MET", "mixed": "NOT MET",', {4}),
  ("oracle_expects_a_row_with_open_work_to_be_met", "the typed status of a row with work left undone", HELPERS_FILE,
   'STATUS_OF_EACH_ROLE_WITHOUT_DAMAGE = {"ready": "READY", "plain": "MET", "nogate": "NOT MET", "mixed": "PARTIAL", "open": "PARTIAL",',
   'STATUS_OF_EACH_ROLE_WITHOUT_DAMAGE = {"ready": "READY", "plain": "MET", "nogate": "NOT MET", "mixed": "PARTIAL", "open": "MET",', {4}),
  ("oracle_expects_a_row_with_a_current_mutation_record_to_be_partial", "the typed status of a row whose gate has a current mutation record", HELPERS_FILE,
   '"open": "PARTIAL", "recorded": "MET",', '"open": "PARTIAL", "recorded": "PARTIAL",', {4}),
  ("oracle_expects_a_row_with_open_work_and_an_act_of_the_human_to_be_ready", "the typed status of a row with both", HELPERS_FILE, '"recorded": "MET", "both": "PARTIAL",', '"recorded": "MET", "both": "READY",', {4}),
  ("oracle_expects_the_licence_row_to_be_met", "the typed status of the licence row", HELPERS_FILE, '"both": "PARTIAL", "licence": "NOT MET"}', '"both": "PARTIAL", "licence": "MET"}', {4}),
  ("oracle_gives_the_planted_row_with_work_left_undone_no_work", "the planted project: the role open has no work left undone, and its typed status is PARTIAL", HELPERS_FILE,
   'if role in ("open", "both") else [],', 'if role in ("both",) else [],', {4}),
  ("oracle_gives_the_planted_ready_row_no_act_of_the_human", "the planted project: the role ready has no act of the human, and its typed status is READY", HELPERS_FILE,
   'if role in ("ready", "both") else [],', 'if role in ("both",) else [],', {4}),
  ("oracle_makes_the_planted_evidence_older_than_the_files", "the planted project: the evidence is older than the files, and the typed statuses say current", HELPERS_FILE,
   "TIME_OF_THE_EVIDENCE_OF_THE_PLANTED_PROJECT = 1_700_001_000", "TIME_OF_THE_EVIDENCE_OF_THE_PLANTED_PROJECT = 1_699_999_000", {4}),
  ("oracle_expects_a_planted_gate_without_a_number_of_checks_to_state_one", "the planted project: the third stub gate states a number of checks", HELPERS_FILE,
   "NUMBER_OF_CHECKS_OF_THE_STUB_GATES = {PREFIX_OF_THE_GATE_WITH_CURRENT_EVIDENCE: 3, PREFIX_OF_THE_GATE_WITH_A_MUTATION_RECORD: 5}",
   "NUMBER_OF_CHECKS_OF_THE_STUB_GATES = {PREFIX_OF_THE_GATE_WITH_CURRENT_EVIDENCE: 3, PREFIX_OF_THE_GATE_WITH_A_MUTATION_RECORD: 5, PREFIX_OF_THE_GATE_WITHOUT_EVIDENCE: 7}", {4}),
  ("oracle_expects_the_planted_evidence_of_a_fact_to_hold_another_number", "the planted project: the planted evidence holds another number than the typed one", HELPERS_FILE,
   "VALUE_OF_THE_FACT_THAT_THE_PLANTED_EVIDENCE_HOLDS = 123456", "VALUE_OF_THE_FACT_THAT_THE_PLANTED_EVIDENCE_HOLDS = 654321", {4}),
  # ---- the typed rules of the contract
  ("oracle_counts_one_row_too_few", "the number of rows of the contract", HELPERS_FILE, "NUMBER_OF_ROWS_OF_THE_CONTRACT = 27\n", "NUMBER_OF_ROWS_OF_THE_CONTRACT = 26\n", {1}),
  ("oracle_knows_three_statuses_only", "the closed list of the statuses", HELPERS_FILE,
   'THE_CLOSED_LIST_OF_STATUS_VALUES = ("MET", "READY", "PARTIAL", "NOT MET")', 'THE_CLOSED_LIST_OF_STATUS_VALUES = ("MET", "PARTIAL", "NOT MET")', {1}),
  ("oracle_lets_rc_17_be_met", "the claims that only the human can make true", HELPERS_FILE,
   'ROWS_WHOSE_CLAIM_ONLY_THE_HUMAN_CAN_MAKE_TRUE = ("RC-01", "RC-17")', 'ROWS_WHOSE_CLAIM_ONLY_THE_HUMAN_CAN_MAKE_TRUE = ("RC-01",)', {5}),
  ("oracle_lets_rc_01_be_met", "the claims that only the human can make true", HELPERS_FILE,
   'ROWS_WHOSE_CLAIM_ONLY_THE_HUMAN_CAN_MAKE_TRUE = ("RC-01", "RC-17")', 'ROWS_WHOSE_CLAIM_ONLY_THE_HUMAN_CAN_MAKE_TRUE = ("RC-17",)', {5}),
  ("oracle_takes_another_row_for_the_licence_row", "the row that the licence report decides", HELPERS_FILE, 'ROW_OF_THE_LICENCE_SENTENCE = "RC-18"', 'ROW_OF_THE_LICENCE_SENTENCE = "RC-19"', {3}),
  ("oracle_forgets_the_token_of_a_row_name", "RC-nn is not an allowed token in the gate's own scan", HELPERS_FILE, r'(r"RC-\d\d", ', r'(r"RC-\d\d(?!)", ', {1, 4}),
  ("oracle_forgets_the_token_of_a_decision", "Fnn is not an allowed token in the gate's own scan", HELPERS_FILE, r'r"F\d\d", ', r'r"F\d\d(?!)", ', {1, 4}),
  ("oracle_forgets_the_token_of_an_rfc", "RFC nnnn is not an allowed token in the gate's own scan", HELPERS_FILE, r'r"RFC \d+", ', r'r"RFC \d+(?!)", ', {1, 4}),
  ("oracle_forgets_the_token_of_a_hash_function", "SHA-nnn is not an allowed token in the gate's own scan", HELPERS_FILE, r'r"SHA-\d+", ', r'r"SHA-\d+(?!)", ', {1, 4}),
  ("oracle_forgets_the_token_of_an_rsa_key_size", "RSA-nnnn is not an allowed token in the gate's own scan", HELPERS_FILE, r'r"RSA-\d+", ', r'r"RSA-\d+(?!)", ', {1, 4}),
  ("oracle_forgets_the_token_of_a_curve", "P-nnn is not an allowed token in the gate's own scan", HELPERS_FILE, r'r"P-\d+", ', r'r"P-\d+(?!)", ', {1, 4}),
  ("oracle_forgets_the_token_of_a_gate_identifier", "Cn.nn is not an allowed token in the gate's own scan", HELPERS_FILE, r'r"[A-Z]\d\.\d+", ', r'r"[A-Z]\d\.\d+(?!)", ', {1, 4}),
  ("oracle_forgets_the_token_of_a_recipe", "Rnn is not an allowed token in the gate's own scan", HELPERS_FILE, r'r"R\d+")', r'r"R\d+(?!)")', {1, 4}),
  ("oracle_sees_a_number_only_when_it_has_three_digits_in_a_typed_sentence", "the gate's own scan of a typed sentence", HELPERS_FILE,
   r'  found = re.findall(r"\d{2,}", without_the_allowed_tokens)', r'  found = re.findall(r"\d{3,}", without_the_allowed_tokens)', {5}),
  ("oracle_sees_a_number_only_when_it_has_three_digits_in_the_markdown", "the gate's own scan of the Markdown", HELPERS_FILE,
   r'    for found in re.findall(r"\d{2,}", stripped):', r'    for found in re.findall(r"\d{3,}", stripped):', {5}),
  ("oracle_scans_the_lines_that_quote_the_contract_for_numbers", "the gate's own scan of the Markdown does not skip the contract's words", HELPERS_FILE,
   '    if line.startswith(">"):\n      continue  # the contract\'s own words\n', '    if False:\n      continue  # the contract\'s own words\n', {1}),
  ("oracle_scans_the_words_in_backticks_for_numbers", "the gate's own scan of the Markdown does not skip the words in backticks", HELPERS_FILE,
   '    stripped = re.sub(r"`[^`]*`", " ", line)\n', "    stripped = line\n", {1}),
  ("oracle_asks_for_four_named_tests_of_rc_21_and_not_seven", "the typed exact number of named tests of RC-21", HELPERS_FILE, '{"RC-21": 7, "RC-22": 4,', '{"RC-21": 4, "RC-22": 4,', {3}),
  ("oracle_asks_for_five_named_tests_of_rc_22", "the typed exact number of named tests of RC-22", HELPERS_FILE, '"RC-22": 4, "RC-23": 7,', '"RC-22": 5, "RC-23": 7,', {3}),
  ("oracle_asks_for_six_named_tests_of_rc_23", "the typed exact number of named tests of RC-23", HELPERS_FILE, '"RC-23": 7, "RC-25": 4}', '"RC-23": 6, "RC-25": 4}', {3}),
  ("oracle_asks_for_three_named_tests_of_rc_25", "the typed exact number of named tests of RC-25", HELPERS_FILE, '"RC-25": 4}', '"RC-25": 3}', {3}),
  ("oracle_asks_for_a_word_that_no_name_of_rc_08_holds", "the typed words of RC-08", HELPERS_FILE, '"RC-08": ("one member short",),', '"RC-08": ("one member long",),', {3}),
  ("oracle_asks_for_a_word_that_no_name_of_rc_13_holds", "the typed words of RC-13", HELPERS_FILE, '"RC-13": ("extra test 1", "extra test 2", "extra test 3"),', '"RC-13": ("extra test 1", "extra test 2", "extra test 4"),', {3}),
  ("oracle_asks_for_a_word_that_no_name_of_rc_21_holds", "the typed words of RC-21", HELPERS_FILE, '"simultaneous"),', '"simultaneously"),', {3}),
  ("oracle_asks_for_a_word_that_no_name_of_rc_22_holds", "the typed words of RC-22", HELPERS_FILE, '"expired", "marks only"),', '"expired", "marks mostly"),', {3}),
  ("oracle_asks_for_a_word_that_no_name_of_rc_23_holds", "the typed words of RC-23", HELPERS_FILE, '"(f)", "(g)"),', '"(f)", "(h)"),', {3}),
  ("oracle_asks_the_map_to_say_what_rc_15_does_not_do_yet", "the typed rows that must say what is not done", HELPERS_FILE,
   'ROWS_THAT_MUST_SHOW_WHAT_THE_REPOSITORY_DOES_NOT_DO_YET = ("RC-12", "RC-16")', 'ROWS_THAT_MUST_SHOW_WHAT_THE_REPOSITORY_DOES_NOT_DO_YET = ("RC-12", "RC-15")', {3}),
  ("oracle_asks_the_map_to_read_three_facts_for_rc_04", "the typed number of facts of RC-04", HELPERS_FILE, 'BY_ROW = {"RC-04": 2, "RC-24": 1}', 'BY_ROW = {"RC-04": 3, "RC-24": 1}', {3}),
  ("oracle_asks_the_map_to_read_two_facts_for_rc_24", "the typed number of facts of RC-24", HELPERS_FILE, '"RC-24": 1}', '"RC-24": 2}', {3}),
  ("oracle_asks_for_a_long_text_to_find_a_named_test", "the typed least length of the text that finds a named test", HELPERS_FILE,
   "MINIMUM_NUMBER_OF_CHARACTERS_OF_THE_TEXT_THAT_FINDS_A_NAMED_TEST_IN_A_GATE_FILE = 8\n", "MINIMUM_NUMBER_OF_CHARACTERS_OF_THE_TEXT_THAT_FINDS_A_NAMED_TEST_IN_A_GATE_FILE = 80\n", {1}),
  ("oracle_asks_for_a_short_text_to_find_a_named_test", "the typed least length of the text that finds a named test", HELPERS_FILE,
   "MINIMUM_NUMBER_OF_CHARACTERS_OF_THE_TEXT_THAT_FINDS_A_NAMED_TEST_IN_A_GATE_FILE = 8\n", "MINIMUM_NUMBER_OF_CHARACTERS_OF_THE_TEXT_THAT_FINDS_A_NAMED_TEST_IN_A_GATE_FILE = 1\n", {5}),
  # ---- the typed sentences of the statuses
  ("oracle_words_the_sentence_of_a_not_met_row_in_another_way", "the typed sentence of NOT MET", HELPERS_FILE,
   'SENTENCE_OF_A_NOT_MET_ROW_WHOSE_GATES_HAVE_NO_EVIDENCE = "no gate of this row has an evidence file"', 'SENTENCE_OF_A_NOT_MET_ROW_WHOSE_GATES_HAVE_NO_EVIDENCE = "nothing was run"', {1, 4}),
  # The typed check was {1} until the final queue of 2026-12-20 (DECISIONS F79). Check 1 reads the COMMITTED table, and the words of a PARTIAL row with problems are in what it reads only while some committed
  # row has problems with its evidence. Until 2026-12-19 RC-10 was such a row (gate C2.10 failed); since gate C2.10 passes (DECISIONS F75) RC-10 is MET and no committed row has problems (the state of the
  # finished repository), so check 1 passes against this mutant. Measured on 2026-12-20 by running each check alone against the copy that holds it (checks 1 and 3 pass; checks 2, 4 and 5 fail). The mutant
  # damages a file of tools/, so in its copy the fresh table of check 2 holds problems in every row (the files that the tool compares look changed): check 2 sees the gate's own sentence differ from the
  # tool's first ("RC-01: the sentence of a PARTIAL row is not the one that the rules give"). Checks 4 and 5 fail too, whatever the committed table holds (they work on planted projects and planted tables
  # of their own, and a planted PARTIAL row with problems is among them): they, not check 2, are what keeps these words pinned in a tree that has no committed row with problems. The set is {1, 2}: check 1
  # while the committed table has such a row, check 2 otherwise; check 4 cannot come first, because check 2 always fails in the copy of a mutated file of tools/.
  ("oracle_words_the_sentence_of_a_partial_row_with_problems_in_another_way", "the typed sentence of PARTIAL with problems", HELPERS_FILE,
   'SENTENCE_OF_A_PARTIAL_ROW_WHOSE_EVIDENCE_HAS_A_PROBLEM = "the evidence is incomplete or not current"', 'SENTENCE_OF_A_PARTIAL_ROW_WHOSE_EVIDENCE_HAS_A_PROBLEM = "the evidence is incomplete"', {1, 2}),
  ("oracle_words_the_sentence_of_a_partial_row_with_work_left_undone_in_another_way", "the typed sentence of PARTIAL with work left undone", HELPERS_FILE,
   'WORK_LEFT_UNDONE = "the gates have current evidence, and the repository does not yet do everything that the claim names"', 'WORK_LEFT_UNDONE = "the gates have current evidence"', {1, 4}),
  ("oracle_words_the_sentence_of_a_ready_row_in_another_way", "the typed sentence of READY", HELPERS_FILE,
   'SENTENCE_OF_A_READY_ROW = "the gates have current evidence; what is left is the human\'s act"', 'SENTENCE_OF_A_READY_ROW = "the gates have current evidence"', {1, 4}),
  ("oracle_words_the_sentence_of_a_met_row_in_another_way", "the typed sentence of MET", HELPERS_FILE,
   'SENTENCE_OF_A_MET_ROW = "every gate of this row has its evidence file, newer than every file it could see, and every mutation record of these gates is current"', 'SENTENCE_OF_A_MET_ROW = "every gate of this row has its evidence file"', {1, 4}),
  ("oracle_words_the_sentence_of_the_licence_row_in_another_way", "the typed sentence of the licence row", HELPERS_FILE,
   'f"is for a person who is qualified to judge licences")', 'f"is for nobody to judge")', {1}),
  # ---- the gate's own reading of a gate file, of the time, of the world
  ("oracle_does_not_find_the_calls_that_write_evidence", "the reader of a gate file does not know the name of the call", HELPERS_FILE, '      if called_name == "write_evidence_json":\n', a_condition_that_is_never_true('      if called_name == "write_evidence_json":\n'), {1}),
  ("oracle_does_not_see_the_calls_in_an_except_handler", "the reader of a gate file does not see a handler", HELPERS_FILE,
   "      if isinstance(ancestor, ast.ExceptHandler):\n", a_condition_that_is_never_true("      if isinstance(ancestor, ast.ExceptHandler):\n"), {5}),
  ("oracle_does_not_see_the_calls_in_a_finally_block", "the reader of a gate file does not see a finally block", HELPERS_FILE,
   "      if isinstance(ancestor, ast.Try) and child in ancestor.finalbody:\n", a_condition_that_is_never_true("      if isinstance(ancestor, ast.Try) and child in ancestor.finalbody:\n"), {5}),
  ("oracle_does_not_see_the_calls_outside_main", "the reader of a gate file does not see that a call is outside main", HELPERS_FILE,
   '    if "main" not in names_of_the_functions_around_the_call:\n', a_condition_that_is_never_true('    if "main" not in names_of_the_functions_around_the_call:\n'), {5}),
  ("oracle_does_not_skip_a_call_whose_name_is_not_a_literal", "the reader of a gate file counts a call with a variable name as the evidence call", HELPERS_FILE,
   "    if not (call.args and isinstance(call.args[0], ast.Constant) and isinstance(call.args[0].value, str)):\n", "    if False:\n", {1}),
  ("oracle_reads_a_boolean_as_the_number_of_checks", "the reader of a gate file takes True for a number", HELPERS_FILE, " and not isinstance(value.value, bool):\n", ":\n", {5}),
  ("oracle_reads_the_number_of_checks_in_a_function", "the reader of a gate file takes a NUMBER_OF_CHECKS below the top level", HELPERS_FILE,
   "  for node in tree.body:\n    target_names: List[str] = []\n", "  for node in ast.walk(tree):\n    target_names: List[str] = []\n", {5}),
  ("oracle_reads_the_time_of_writing_in_another_format", "the gate's own reader of the time", HELPERS_FILE,
   'datetime.datetime.strptime(evidence_content["written_at_utc"], "%Y-%m-%dT%H:%M:%SZ")', 'datetime.datetime.strptime(evidence_content["written_at_utc"], "%Y-%m-%d %H:%M:%SZ")', {2}),
  ("oracle_reads_the_time_of_writing_one_second_late", "the gate's own reader of the time", HELPERS_FILE, "  return int(moment.timestamp())\n", "  return int(moment.timestamp()) + 1\n", {4}),
  ("oracle_leaves_the_gate_file_out_of_the_files_that_the_evidence_must_be_newer_than", "the gate's own newest time", HELPERS_FILE,
   '    newest_time = max(world["newest_time_of_a_file_that_a_gate_runs"], gate_path.stat().st_mtime)\n', '    newest_time = world["newest_time_of_a_file_that_a_gate_runs"]\n', {2, 4}),
  ("oracle_calls_an_evidence_that_was_written_in_the_same_second_stale", "the gate's own comparison of times", HELPERS_FILE, "time_of_writing >= int(newest_time)", "time_of_writing > int(newest_time)", {4}),
  ("oracle_compares_the_whole_seconds_with_the_fraction", "the gate's own comparison of times", HELPERS_FILE, "time_of_writing >= int(newest_time)", "time_of_writing >= newest_time", {4}),
  ("oracle_says_that_every_evidence_holds_a_time_of_writing", "the gate's own reading of the time", HELPERS_FILE,
   '    view["evidence_holds_a_time_of_writing"] = time_of_writing is not None\n', '    view["evidence_holds_a_time_of_writing"] = True\n', {4}),
  ("oracle_looks_at_the_files_below_node_modules_too", "the gate's own list of the files of the six directories", HELPERS_FILE,
   '      if skip_the_node_modules_directories and "node_modules" in path.parts:\n', a_condition_that_is_never_true('      if skip_the_node_modules_directories and "node_modules" in path.parts:\n'), {2, 4}),
  ("oracle_looks_at_the_files_that_no_gate_runs", "the gate's own newest time", HELPERS_FILE,
   "    if is_matched_by_one_of_the_patterns(relative_path, PATTERNS_OF_THE_FILES_THAT_NO_GATE_RUNS):\n      continue\n", "    if False:\n      continue\n", {2, 4}),
  ("oracle_does_not_look_at_circuits", "the gate's own six directories", HELPERS_FILE,
   'NAMES_OF_THE_DIRECTORIES_WHOSE_FILES_A_GATE_COULD_SEE = ("python", "tools", "recipes", "javascript", "spec", "circuits")', 'NAMES_OF_THE_DIRECTORIES_WHOSE_FILES_A_GATE_COULD_SEE = ("python", "tools", "recipes", "javascript", "spec")', {2, 4}),
  ("oracle_does_not_ignore_the_scratch_files_in_the_mutation_report", "the gate's own patterns of the files that the mutation report ignores", HELPERS_FILE,
   'PATTERNS_OF_THE_FILES_THAT_THE_MUTATION_REPORT_IGNORES = ("tools/mutation_checks_of_*", "tools/report_which_mutation_evidence_*", "tools/scratch_*")',
   'PATTERNS_OF_THE_FILES_THAT_THE_MUTATION_REPORT_IGNORES = ("tools/mutation_checks_of_*", "tools/report_which_mutation_evidence_*")', {2, 4}),
  ("oracle_does_not_ignore_the_definitions_of_the_planted_defects_in_the_plain_evidence", "the gate's own patterns of the files that no gate runs", HELPERS_FILE,
   'PATTERNS_OF_THE_FILES_THAT_NO_GATE_RUNS = PATTERNS_OF_THE_FILES_THAT_THE_MUTATION_REPORT_IGNORES + ("tools/mutation_definitions_of_*",)', "PATTERNS_OF_THE_FILES_THAT_NO_GATE_RUNS = PATTERNS_OF_THE_FILES_THAT_THE_MUTATION_REPORT_IGNORES", {2, 4}),
  # ---- the gate's own judgement of a mutation record
  ("oracle_calls_a_record_without_hashes_current", "the gate's own judgement of a mutation record", HELPERS_FILE, '  if recorded is None:\n    return "NO RECORD"\n', '  if recorded is None:\n    return "CURRENT"\n', {2, 4}),
  ("oracle_calls_a_record_whose_file_has_changed_current", "the gate's own judgement of a mutation record", HELPERS_FILE,
   "compute_the_sha256_of_a_file_with_a_cache(world, path) != recorded_hash", "compute_the_sha256_of_a_file_with_a_cache(world, path) == recorded_hash", {2, 4}),
  ("oracle_calls_a_record_whose_file_is_gone_current", "the gate's own judgement of a mutation record", HELPERS_FILE, "    if not path.is_file() or compute_the_sha256", "    if path.is_file() and compute_the_sha256", {4}),
  ("oracle_calls_a_record_that_misses_a_new_file_current", "the gate's own judgement of a mutation record", HELPERS_FILE,
   "    if relative_path not in recorded and not is_matched_by_one_of_the_patterns(relative_path, PATTERNS_OF_THE_FILES_THAT_THE_MUTATION_REPORT_IGNORES):\n",
   "    if False:\n", {2, 4}),
  ("oracle_takes_the_mutation_records_of_every_gate_for_each_gate", "the gate's own choice of the records of a gate", HELPERS_FILE, "    if record.get(\"gate\") == gate_path.name:\n", "    if True:\n", {2}),
  ("oracle_does_not_count_the_planted_defects_that_a_record_holds_as_a_dictionary", "the gate's own count of the planted defects", HELPERS_FILE,
   'len(planted_defects) if isinstance(planted_defects, (list, dict)) else None}', 'len(planted_defects) if isinstance(planted_defects, list) else None}', {4}),
  ("oracle_counts_zero_planted_defects_for_a_record_that_has_no_list", "the gate's own count of the planted defects", HELPERS_FILE,
   'len(planted_defects) if isinstance(planted_defects, (list, dict)) else None}', 'len(planted_defects) if isinstance(planted_defects, (list, dict)) else 0}', {4}),
  ("oracle_writes_the_gate_identifier_in_small_letters", "the gate's own identifier of a gate", HELPERS_FILE, '  return f"{matched.group(1).upper()}{matched.group(2)}.{matched.group(3)}"', '  return f"{matched.group(1)}{matched.group(2)}.{matched.group(3)}"', {1}),
  # ---- the gate's own derivation of a status
  ("oracle_never_calls_a_row_not_met", "the gate's own derivation", HELPERS_FILE,
   '    return ("NOT MET" if number_of_gates_with_an_evidence_file == 0 else "PARTIAL"), fragments_of_the_problems\n', '    return "PARTIAL", fragments_of_the_problems\n', {2, 4}),
  ("oracle_does_not_say_that_an_evidence_holds_no_time", "the gate's own derivation", HELPERS_FILE, '    if not view["evidence_holds_a_time_of_writing"]:\n', "    if False:\n", {4}),
  ("oracle_does_not_say_that_an_evidence_is_older_than_a_file", "the gate's own derivation", HELPERS_FILE, '    elif not view["evidence_is_newer_than_every_file_the_gate_could_see"]:\n', "    elif False:\n", {2, 4}),
  ("oracle_does_not_look_at_the_mutation_records_of_a_gate", "the gate's own derivation", HELPERS_FILE,
   '    for record in view["mutation_records"]:\n      if record["verdict"] != "CURRENT":\n', '    for record in []:\n      if record["verdict"] != "CURRENT":\n', {2, 4}),
  ("oracle_forgets_what_the_repository_does_not_do_yet", "the gate's own derivation", HELPERS_FILE,
   '  if map_row["what_the_repository_does_not_do_yet"]:\n    return "PARTIAL", []\n', '  if False:\n    return "PARTIAL", []\n', {2, 4}),
  ("oracle_forgets_what_is_the_humans_to_do", "the gate's own derivation", HELPERS_FILE, '  if map_row["what_is_the_humans_to_do"]:\n    return "READY", []\n', '  if False:\n    return "READY", []\n', {2, 4}),
  ("oracle_calls_the_licence_row_met", "the gate's own derivation", HELPERS_FILE, '    return "NOT MET", []\n  fragments_of_the_problems', '    return "MET", []\n  fragments_of_the_problems', {2}),
  ("oracle_does_not_count_the_gates_that_have_evidence", "the gate's own derivation", HELPERS_FILE,
   "    number_of_gates_with_an_evidence_file += 1\n    if not view", "    if not view", {2, 4}),
  # ---- the markdown of the gate's own writer
  ("oracle_words_the_title_of_the_markdown_in_another_way", "the gate's own writer of the Markdown", HELPERS_FILE, '"# Status of the repository contract (RC-01 to RC-27)"', '"# Status of the repository contract"', {1}),
  ("oracle_words_the_line_of_the_counts_in_another_way", "the gate's own writer of the Markdown", HELPERS_FILE, '"Rows by status: " + ", ".join(f"{status} {counts[status]}" for status in THE_CLOSED_LIST_OF_STATUS_VALUES) + ".", "",\n                "| Row',
   '"Rows by status = " + ", ".join(f"{status} {counts[status]}" for status in THE_CLOSED_LIST_OF_STATUS_VALUES) + ".", "",\n                "| Row', {1}),
  ("oracle_words_the_heading_of_a_row_in_another_way", "the gate's own writer of the Markdown", HELPERS_FILE, 'f"### {row[\'rc\']}: {row[\'status\']}", "", "The claim', 'f"### {row[\'rc\']} - {row[\'status\']}", "", "The claim', {1}),
  ("oracle_words_the_head_of_the_gate_table_in_another_way", "the gate's own writer of the Markdown", HELPERS_FILE, "| Gate | Checks | Evidence file | Evidence | Mutation records (planted defects) |", "| Gate | Checks | Evidence file | Evidence | Mutation records |", {1}),
  ("oracle_words_the_text_of_a_gate_with_no_number_of_checks_in_another_way", "the gate's own writer of the Markdown", HELPERS_FILE, '"not stated" if gate["number_of_checks"] is None', '"unknown" if gate["number_of_checks"] is None', {1, 4}),
  # The typed checks were 1 and 4 until the first full run of this entry (2026-12-18, the final queue of Phase 8). Check 1 reads the committed table, and when every gate's evidence is current (the state of
  # the finished repository) no gate row of it has an evidence cell that says "not current" (C2.10 says "missing"), so the changed word is not in what check 1 reads. The mutant damages a file of tools/,
  # so in its copy of the tree the files that the tool compares look changed and the fresh table of the real repository holds cells that say "not current" (measured by a single run of this mutant on
  # 2026-12-18: "first difference at line 77: '| C8.2 | 8 | `phase_c8_2_public_face.json` | not current | NOT CURRENT (381) |' instead of '... | stale | ...'"): check 2, which reads that fresh
  # table, sees the gate's own writer differ from the tool's words first. Check 4 (the planted projects) would see it too, but later.
  ("oracle_words_the_text_of_a_stale_evidence_in_another_way", "the gate's own writer of the Markdown", HELPERS_FILE, 'else "not current")', 'else "stale")', {2}),
  ("oracle_words_the_text_of_a_missing_evidence_in_another_way", "the gate's own writer of the Markdown", HELPERS_FILE, 'evidence_text = "missing" if not gate["evidence_is_present"]', 'evidence_text = "absent" if not gate["evidence_is_present"]', {1, 4}),
  ("oracle_shows_zero_for_a_record_that_has_no_list_of_planted_defects", "the gate's own writer of the Markdown", HELPERS_FILE,
   "{'?' if record['planted_defects'] is None else record['planted_defects']}", "{'0' if record['planted_defects'] is None else record['planted_defects']}", {4}),
  # The typed checks were {1, 4} until the final queue of 2026-12-20 (DECISIONS F79): the same cause as for oracle_words_the_sentence_of_a_partial_row_with_problems_in_another_way, which is explained above. The
  # line "What is wrong with the evidence:" is in the Markdown only for a row that has problems, and no committed row has problems any more, so check 1 passes against this mutant and check 2 fails first
  # ("first difference at line 70: 'What is wrong with the evidence:' instead of 'Problems:'", measured on 2026-12-20: checks 1 and 3 pass, checks 2, 4 and 5 fail). Check 4 cannot come first (check 2 always
  # fails in the copy of a mutated file of tools/), so the set is {1, 2}.
  ("oracle_words_the_introduction_of_the_problems_in_another_way", "the gate's own writer of the Markdown", HELPERS_FILE, '"What is wrong with the evidence:"', '"Problems:"', {1, 2}),
  ("oracle_words_the_introduction_of_the_named_tests_in_another_way", "the gate's own writer of the Markdown", HELPERS_FILE, '"Named tests, each found by its text in the gate file that holds it:"', '"Named tests:"', {1, 4}),
  ("oracle_words_the_introduction_of_the_facts_in_another_way", "the gate's own writer of the Markdown", HELPERS_FILE, '"Numbers read from the evidence files:"', '"Numbers:"', {1, 4}),
  ("oracle_words_the_line_of_a_fact_in_another_way", "the gate's own writer of the Markdown", HELPERS_FILE, "(`{fact['read_from']}`)", "({fact['read_from']})", {1, 4}),
  ("oracle_words_the_headings_of_the_lists_of_a_row_in_another_way", "the gate's own writer of the Markdown", HELPERS_FILE, '"What the repository does not do yet:"', '"Not done yet:"', {1, 4}),
  ("oracle_words_the_heading_of_the_humans_acts_in_another_way", "the gate's own writer of the Markdown", HELPERS_FILE, '"What is the human\'s to do:"', '"For the human:"', {1, 4}),
  ("oracle_words_the_heading_of_the_notes_in_another_way", "the gate's own writer of the Markdown", HELPERS_FILE, '"Notes:"', '"Note:"', {1, 4}),
  ("oracle_leaves_the_last_line_feed_out_of_the_markdown", "the gate's own writer of the Markdown", HELPERS_FILE, '  lines.append("")\n  return "\\n".join(lines)\n\n\n# ----', '  return "\\n".join(lines)\n\n\n# ----', {1}),
  ("oracle_reads_the_licence_status_of_the_wrong_member", "the gate's own reading of the licence report", GATE_FILE, 'licence_report.get("rc_18_status")', 'licence_report.get("rc_18")', {1}),
  ("oracle_expects_a_licence_text_that_the_planted_report_does_not_say", "the typed licence text of the negative controls", GATE_FILE,
   '    licence_text = "NOT MET as the contract sentence states it"\n', '    licence_text = "NOT MET, as the sentence of the contract states it"\n', {5}),
]


# the checkers of the table, the map and the expectations: each requirement is made unable to fail, and a negative control must notice (check 5)
STARTS_OF_THE_REQUIREMENTS_OF_THE_GATES_OWN_CHECKERS = [
  'require(isinstance(table, dict) and tuple(sorted(table)) == tuple(sorted(KEYS_OF_THE_TABLE)),',
  'require(table["format"] == FORMAT_NAME_OF_THE_TABLE,',
  'require(table["sha256_hexadecimal_of_the_evidence_map"] == hashlib.sha256(',
  'require(isinstance(rows, list) and len(rows) == NUMBER_OF_ROWS_OF_THE_CONTRACT, f"the table must hold',
  'require(isinstance(row, dict) and tuple(sorted(row)) == tuple(sorted(KEYS_OF_ONE_ROW_OF_THE_TABLE)),',
  'require(row["rc"] == rc, f"row {position + 1} of the table is',
  'require(status in THE_CLOSED_LIST_OF_STATUS_VALUES,',
  'require(isinstance(row["status_sentence"], str) and row["status_sentence"].strip(),',
  'require(row["claim_as_the_contract_states_it"] == map_row["claim_as_the_contract_states_it"],',
  'require(row["evidence_asked_for_by_the_contract"] == map_row["evidence_asked_for_by_the_contract"],',
  'require(row["claim_as_the_contract_states_it"] == contract_rows[rc][0], f"{rc}: the claim is not the contract\'s word for word")\n    for list_name',
  'require(row[list_name] == map_row[list_name],',
  'require([gate["gate_identifier"] for gate in row["gates"]] ==',
  'require(tuple(sorted(gate)) == tuple(sorted(KEYS_OF_ONE_GATE_OF_A_ROW_OF_THE_TABLE)),',
  'require(gate_path.is_file(), f"{rc}: the table names the gate file',
  'require(gate["number_of_checks"] == says["number_of_checks"],',
  'require(gate["evidence_file"] == f"{says[\'evidence_stems\'][0]}.json",',
  'require(gate["evidence_is_present"] == (project_root / "evidence" / gate["evidence_file"]).is_file(),',
  'require(gate["evidence_is_newer_than_every_file_the_gate_could_see"] is None and gate["evidence_holds_a_time_of_writing"] is None,',
  'require(record["verdict"] in ("CURRENT", "NOT CURRENT", "NO RECORD"),',
  'require(named_test["name"] == map_named_test["name"] and',
  'require(len(row["named_tests"]) == len(map_row["named_tests"]),',
  'require(row["facts"] == expected_facts,',
  'require(status == "NOT MET" and not problems, f"{rc}: the row of the licence sentence',
  'require(status_text_of_the_licence_report is not None and status_text_of_the_licence_report in row["status_sentence"],',
  'require(row["status_sentence"] == write_the_sentence_of_the_licence_row(status_text_of_the_licence_report),',
  'require(row["status_sentence"] == SENTENCE_OF_A_MET_ROW,',
  'require(not problems and not humans and not open_work, f"{rc}: a MET row',
  'require(all(gate["evidence_is_present"] and gate["evidence_is_newer_than_every_file_the_gate_could_see"] and',
  'require(row["status_sentence"] == SENTENCE_OF_A_READY_ROW,',
  'require(not problems and humans and not open_work,',
  'require(bool(problems) != (not problems and bool(open_work)),',
  'require(row["status_sentence"] == (SENTENCE_OF_A_PARTIAL_ROW_WHOSE_EVIDENCE_HAS_A_PROBLEM if problems',
  'require(any(gate["evidence_is_present"] for gate in row["gates"]), f"{rc}: a row whose gates have no evidence at all',
  'require(row["status_sentence"] == SENTENCE_OF_A_NOT_MET_ROW_WHOSE_GATES_HAVE_NO_EVIDENCE,',
  'require(bool(problems) and not any(gate["evidence_is_present"] for gate in row["gates"]),',
  'require(status != "MET", f"{rc}: this claim',
  'require(sorted(table["number_of_rows_with_each_status"]) == sorted(THE_CLOSED_LIST_OF_STATUS_VALUES),',
  'require(sorted(table["what_the_statuses_mean"]) == sorted(THE_CLOSED_LIST_OF_STATUS_VALUES),',
  'require(table_json_text == json.dumps(table, indent=2, sort_keys=True, ensure_ascii=True) + "\\n",',
  'require(table["number_of_rows_with_each_status"] == counted,',
  'require(headings == [(row["rc"], row["status"]) for row in rows],',
  'require(summary_lines == [(row["rc"], row["status"], row["status_sentence"]) for row in rows],',
  'require(expected_counts_line in table_markdown_text.split("\\n"),',
  'require(not unexplained, f"the Markdown table holds the number',
  'require(table_markdown_text.isascii() and table_json_text.isascii(),',
  # the checker of the map
  'require(isinstance(evidence_map, dict) and evidence_map.get("format") == FORMAT_NAME_OF_THE_EVIDENCE_MAP,',
  'require(isinstance(rows, list) and len(rows) == NUMBER_OF_ROWS_OF_THE_CONTRACT, f"the evidence map must hold',
  'require(isinstance(row, dict) and row.get("rc") == rc,',
  'require(isinstance(row.get(member_name), str) and row[member_name].isascii() and row[member_name].strip(),',
  'require(row["claim_as_the_contract_states_it"] == contract_rows[rc][0], f"{rc}: the claim is not the contract\'s word for word")\n      require(row["evidence_asked',
  'require(isinstance(row.get(list_name), list),',
  'require(isinstance(sentence, str) and sentence.strip() and sentence.isascii(),',
  'require(named_test["gate"] in row["gates"],',
  'require(len(named_test["text_that_the_gate_file_must_hold"]) >= MINIMUM_NUMBER_OF_CHARACTERS_OF_THE_TEXT_THAT_FINDS_A_NAMED_TEST_IN_A_GATE_FILE,',
  # the check of the typed expectations of the map
  'require(named_test["text_that_the_gate_file_must_hold"] in gate_path.read_text(encoding="utf-8"),',
  'require(len(names) == EXACT_NUMBER_OF_NAMED_TESTS_THAT_THE_CONTRACT_ASKS_FOR_BY_ROW[row["rc"]],',
  'require(any(words in name for name in names), f"{row[\'rc\']}: no named test says',
  'require(find_the_row_with_a_name(rows, rc)["what_the_repository_does_not_do_yet"],',
  'require(find_the_row_with_a_name(rows, rc)["what_is_the_humans_to_do"],',
  'require(find_the_row_with_a_name(rows, ROW_OF_THE_LICENCE_SENTENCE)["the_licence_report_decides_the_status"] is True,',
  'require(sum(1 for row in rows if row["the_licence_report_decides_the_status"]) == 1,',
  'require(len(row["facts_read_from_evidence_files"]) >= number_of_facts,',
  'require(isinstance(value, int), f"{rc}: the fact',
  'require(view["calls_on_a_failure_path"] == 0,',
  'require(view["calls_outside_the_function_main"] == 0,',
]
for _index, _start in enumerate(STARTS_OF_THE_REQUIREMENTS_OF_THE_GATES_OWN_CHECKERS, start=1):
  DEFINITIONS_OF_THE_GATES_OWN_SIDE.append((
      f"checker_cannot_fail_{_index:02d}_at_" + "".join(character if character.isalnum() else "_" for character in _start[len("require("):][:50]).strip("_").lower(),
      "a requirement of the gate's own checkers is made unable to fail; a negative control must notice",
      HELPERS_FILE, _start, a_requirement_that_cannot_fail(_start), {5}))
