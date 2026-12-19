"""Generates tools/mutation_definitions_of_gate_c8_2_public_face.py: the planted defects of the mutation meta-test of gate C8.2 (the public face of the repository; DECISIONS F57, F60), made by SCAN.

Gate C8.2 reads README texts, not a library, so the thing under test is the gate's OWN decisions (the same situation as gate C8.5: the READMEs are not a mutation target, the gate's negative controls plant
damage in copies of their texts). The decisions are of five kinds, and each kind has its own scan:

  1. EVERY `require(CONDITION, message)` OF A DECISION FUNCTION, the condition replaced by True (a check that no longer demands what it demanded). On the real files nothing changes; the defect is seen only by
     a negative control of check 8 that damages a copy of a README so that this condition, and no other, refuses it. (Where a condition is written twice, the text of the call up to the following characters is taken
     so that the old text appears once.)
  2. EVERY ELEMENT OF EACH WORD LIST OF THE GATE, left out in turn (a word that may no longer stand before a claim as a negation, a word that a README may no longer not use, a fragment of a place of a machine, a name of
     a machine, a section that a recipe README need not have, a directory that is no longer left out of the tree). A word list is seen by a control for each word (check 8).
  3. THE STANDARD OPERATORS of mutation testing over the decision functions (a comparison moved or turned over, `and` and `or` exchanged, a `not` dropped, a limit made larger, a refusal dropped, a statement that only
     updates state dropped; the method and the machinery: tools/generate_operator_mutations_of_python_recipe_files_for_the_mutation_meta_test.py). The scan runs over the functions that DECIDE or READ; the functions of
     the negative controls (they are the oracle, not a decision), `main` and the helpers of the run are left out.

Usage:  .venv312/bin/python tools/generate_the_definitions_of_the_mutation_meta_test_of_gate_c8_2_from_its_conditions_and_operators.py DOCSTRING_FILE
(writes tools/mutation_definitions_of_gate_c8_2_public_face.py; the docstring of the module is read from DOCSTRING_FILE, so that what a person learned from the survivors is kept by the next generation)
"""
from __future__ import annotations

import ast
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "tools"))
import generate_operator_mutations_of_python_recipe_files_for_the_mutation_meta_test as operator_generator  # noqa: E402

GATE_RELATIVE_PATH = "gates/" + next((PROJECT_ROOT / "gates").glob("gate_c8_2_*.py")).name
OUTPUT_RELATIVE_PATH = "tools/mutation_definitions_of_gate_c8_2_public_face.py"

NAMES_OF_THE_FUNCTIONS_THAT_ARE_NOT_DECISIONS_OF_THE_GATE = frozenset({
  "module_level", "main", "require", "get_the_scratch_directory", "get_the_view_of_the_real_tree", "make_a_check_that_reads_the_real_tree", "run_check_8_negative_controls", "run_one_check", "expect_a_refusal",
  "with_the_readme_text_changed", "with_one_recipe_readme_changed", "with_the_existing_paths_changed", "with_the_part_of_a_text_between_a_start_marker_and_the_next_heading_changed",
  "with_the_description_of_the_python_package_changed", "run_the_negative_controls_or_raise", "plant_the_damage_that_each_weakened_condition_of_the_gate_needs", "control", "require_that_the_check_accepts",
  "prove_that_the_scan_for_claims_about_the_code_accepts_a_negated_word_and_a_product_name_and_refuses_a_bare_word", "put_a_token_into_the_readme", "move_the_recipe_guide_before_the_directory",
  "repeat_the_draft_line_of_a_readme", "with_a_command_in_the_readme",
  # the probes of the readers and the helpers that build the damaged views of the controls of 2026-12-18 are the oracle, not decisions of the gate
  "prove_that_the_readers_of_the_gate_read_typed_inputs_as_typed", "with_the_run_it_section_holding_this_many_characters", "check_the_recipe_readmes_while_the_table_of_recipes_of_the_gate_is_replaced",
  "check_with_the_replaced_table", "with_the_claim_of_gates_set_to", "with_the_claim_of_defects_set_to", "with_the_evidence_documents_changed", "set_the_seconds_of_the_rsa_proofs",
  "set_the_seconds_of_the_p256_proofs", "set_the_seconds_of_the_demonstration", "with_exactly_this_many_commands_in_the_readmes", "with_the_claim_of_tested_gates_set_to"})

# The mutants that are EQUIVALENT and so are not planted (a defect that no input can show is not a defect of the gate). Each has its reason, which the docstring of the definitions module repeats.
NAMES_OF_THE_EQUIVALENT_MUTANTS_AND_THE_REASON_THAT_EACH_IS_NOT_PLANTED: Dict[str, str] = {
  "c8_2_conditions__check_the_directory_or_raise__recipe_numbers_linked_anywhere_recipe_numbers_that":
    "the union of the recipe numbers that are linked in all rows equals the union that Appendix C names whenever every row links exactly the recipes that it names, and the requirement of each row (the numbers "
    "linked in the row equal the numbers that the row names, in order) is checked first; the union can differ only when a row has already been refused",
  "c8_2_operators__check_the_privacy_of_one_text_or_raise__comparison_greater_than_becomes_greater_or_equal__1":
    "`ord(character) > 127` stands before `character in` a string of seven characters that are all above 8000, so the first operand is true for every character that the second lets through: its edge (127 or 128) is never the deciding operand",
  "c8_2_operators__check_the_privacy_of_one_text_or_raise__limit_made_larger__1":
    "the same reason: the number 127 of `ord(character) > 127` cannot decide, because every character of the seven that follow is above 8000"}

NAMES_OF_THE_WORD_LISTS = (
  "TOP_LEVEL_DIRECTORIES_THAT_ARE_NOT_PART_OF_THE_TREE", "WORDS_THAT_A_README_MUST_NOT_USE_ABOUT_THE_CODE_WITHOUT_A_NEGATION", "NEGATION_WORDS_THAT_MAY_STAND_BEFORE_THOSE_WORDS",
  "HOST_NAMES_AND_PATH_FRAGMENTS_THAT_MUST_NOT_APPEAR", "NAMES_OF_MACHINES_OF_THE_DEVELOPER_FLEET_THAT_MUST_NOT_APPEAR", "REQUIRED_SECTION_TITLES_OF_A_RECIPE_README")


def make_a_short_name_from_words(text: str, number_of_words: int = 7) -> str:
  words = re.findall(r"[A-Za-z][A-Za-z0-9]*", text)
  return "_".join(word.lower() for word in words[:number_of_words]) or "condition"


def find_the_function_that_holds_each_line(tree: ast.AST) -> Dict[int, str]:
  function_of_line: Dict[int, str] = {}

  def visit(node: ast.AST, function_name: str) -> None:
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
      function_name = node.name
    if hasattr(node, "lineno"):
      function_of_line.setdefault(node.lineno, function_name)
    for child in ast.iter_child_nodes(node):
      visit(child, function_name)

  visit(tree, "module_level")
  return function_of_line


def make_the_always_true_mutations(source_text: str) -> List[Tuple[str, str, str, str]]:
  """(name, what it stands for, old text, new text) for every require() of a decision function."""
  tree = ast.parse(source_text)
  function_of_line = find_the_function_that_holds_each_line(tree)
  results: List[Tuple[str, str, str, str]] = []
  names_used: Set[str] = set()
  for node in ast.walk(tree):
    if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "require" and len(node.args) >= 1):
      continue
    function_name = function_of_line.get(node.lineno, "module_level")
    if function_name in NAMES_OF_THE_FUNCTIONS_THAT_ARE_NOT_DECISIONS_OF_THE_GATE:
      continue
    condition_source = ast.get_source_segment(source_text, node.args[0])
    old_text = "require(" + condition_source + ","
    extension = 0
    while source_text.count(old_text) != 1 and extension < 120:
      extension += 20
      start_of_call = sum(len(line) for line in source_text.splitlines(keepends=True)[:node.lineno - 1]) + node.col_offset
      old_text = source_text[start_of_call:start_of_call + len("require(" + condition_source + ",") + extension]
    if source_text.count(old_text) != 1:
      continue
    new_text = "require(True," + old_text[len("require(" + condition_source + ","):]
    base_name = f"c8_2_conditions__{function_name}__{make_a_short_name_from_words(condition_source)}"
    name = base_name
    ordinal = 1
    while name in names_used:
      ordinal += 1
      name = f"{base_name}__{ordinal}"
    names_used.add(name)
    results.append((name, f"the condition `{condition_source[:110]}` of a requirement of `{function_name}` (line {node.lineno}) is replaced by True: the check no longer demands it", old_text, new_text))
  return results


def make_the_word_list_mutations(source_text: str) -> List[Tuple[str, str, str, str]]:
  tree = ast.parse(source_text)
  results: List[Tuple[str, str, str, str]] = []
  for node in tree.body:
    if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name) and node.targets[0].id in NAMES_OF_THE_WORD_LISTS and isinstance(node.value, ast.Tuple):
      list_name = node.targets[0].id
      line_text = source_text.splitlines(keepends=True)[node.lineno - 1]
      require_one_line = node.lineno == node.end_lineno and source_text.count(line_text) == 1
      if not require_one_line:
        continue
      elements = [ast.get_source_segment(source_text, element) for element in node.value.elts]
      for position, element_source in enumerate(elements):
        element_value = ast.literal_eval(element_source)
        if isinstance(element_value, str) and " " in element_value and list_name == "NEGATION_WORDS_THAT_MAY_STAND_BEFORE_THOSE_WORDS":
          continue  # "has not" and "have not" are never used: the code reads only the single words of the list (a dead entry: not planted)
        remaining = elements[:position] + elements[position + 1:]
        new_tuple_source = "(" + ", ".join(remaining) + ("," if len(remaining) == 1 else "") + ")"
        old_tuple_source = ast.get_source_segment(source_text, node.value)
        new_line = line_text.replace(old_tuple_source, new_tuple_source, 1)
        results.append((f"c8_2_word_lists__{list_name.lower()}__without_the_element_number_{position + 1}_{make_a_short_name_from_words(element_source, 3)}", f"the word or fragment {element_source} is left out of `{list_name}`", line_text, new_line))
  return results


def write_the_definitions_module(docstring_text: str) -> int:
  gate_path = PROJECT_ROOT / GATE_RELATIVE_PATH
  source_text = gate_path.read_text(encoding="utf-8")
  conditions = [mutation for mutation in make_the_always_true_mutations(source_text) + make_the_word_list_mutations(source_text) if mutation[0] not in NAMES_OF_THE_EQUIVALENT_MUTANTS_AND_THE_REASON_THAT_EACH_IS_NOT_PLANTED]
  operator_candidates = [candidate for candidate in operator_generator.make_the_candidates_of_one_file(gate_path)
                         if candidate.function_name not in NAMES_OF_THE_FUNCTIONS_THAT_ARE_NOT_DECISIONS_OF_THE_GATE
                         and f"c8_2_operators__{candidate.function_name.strip('_')}__{candidate.operator_name}__{candidate.ordinal_of_this_operator_in_its_function}"
                         not in NAMES_OF_THE_EQUIVALENT_MUTANTS_AND_THE_REASON_THAT_EACH_IS_NOT_PLANTED]
  lines: List[str] = ['"""' + docstring_text.replace('"""', "'''") + '"""', "from __future__ import annotations", "", "from typing import List", "",
                      "from mutation_definitions_support_for_the_phase_7_gates import Mutation, plant_a_defect_that_the_gate_must_catch_in_the_named_checks as plant", "",
                      f'GATE_FILE = "{GATE_RELATIVE_PATH}"', "NUMBER_OF_CHECKS_RUN_AGAINST_EVERY_COPY = 8", "",
                      "# CHECK 8 (the negative controls) sees a weakened condition; the numbers of the operator mutations are measured (the first run was made with check 1 everywhere and written by",
                      "# tools/apply_the_check_numbers_that_a_calibration_run_measured_to_a_generated_definitions_module_of_the_mutation_meta_test.py).", "",
                      "MUTATIONS_OF_THE_CONDITIONS_AND_THE_WORD_LISTS: List[Mutation] = [", ""]
  for name, stands_for, old_text, new_text in conditions:
    lines.append(f"  plant({name!r}, {stands_for!r},")
    lines.append(f"        GATE_FILE, {old_text!r}, {new_text!r}, 8),")
  lines.extend(["]", "", "MUTATIONS_BY_OPERATOR: List[Mutation] = [", ""])
  for candidate in operator_candidates:
    name = f"c8_2_operators__{candidate.function_name.strip('_')}__{candidate.operator_name}__{candidate.ordinal_of_this_operator_in_its_function}"
    lines.append(f"  plant({name!r}, {candidate.description!r},")
    lines.append(f"        GATE_FILE, {candidate.old_text!r}, {candidate.new_text!r}, 1),")
  lines.extend(["]", ""])
  (PROJECT_ROOT / OUTPUT_RELATIVE_PATH).write_text("\n".join(lines), encoding="utf-8")
  print(f"{OUTPUT_RELATIVE_PATH}: {len(conditions)} defects of conditions and word lists, {len(operator_candidates)} defects by operator")
  return len(conditions) + len(operator_candidates)


def main() -> int:
  if len(sys.argv) != 2:
    print(__doc__)
    return 2
  write_the_definitions_module(Path(sys.argv[1]).read_text(encoding="utf-8"))
  return 0


if __name__ == "__main__":
  sys.exit(main())
