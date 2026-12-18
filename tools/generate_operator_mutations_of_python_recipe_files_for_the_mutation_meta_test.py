"""Generates planted defects (mutations) of Python files by OPERATOR, for the mutation meta-test of the Phase 7 gates (the method and the machinery: tools/mutation_checks_of_the_phase_2_gates.py).

The mutations of gates C7.3 to C7.7 were written by hand, one for each thing that the code decides (and that is how most of the real holes of those gates were found). For gates C7.1 and C7.2 the code
under test is three files of dense checks (the R9 recipe, its interface to the AnonCreds library, and the R10 recipe), and the list is made by a scan with the standard operators of mutation testing,
because a scan does not forget a line that a person would not think of:

  - a comparison is moved by one step (`<` / `<=`, `>` / `>=`), turned over (`==` / `!=`, `is` / `is not`, `in` / `not in`);
  - `and` / `or` are exchanged; a `not` is dropped;
  - a number in a line that makes a comparison is made one larger;
  - the reason code of a refusal (a string that is the first argument of a call that raises or returns a refusal, or that is compared with a reason code) is changed to another word;
  - a `raise` inside an `if` is replaced by `pass` (the check is dropped);
  - a statement that only updates state (`x.add(...)`, `x.discard(...)`, `x.update(...)`, `x.append(...)`, `x.pop(...)`) is replaced by `pass`;
  - `return True` / `return False` are turned over.

Every mutation is the replacement of ONE whole source line (the line must appear once in the file; where it does not, the line before it is taken along). A scan makes many equivalent mutants (a change that
no caller can see); they SURVIVE the gate, and a person then reads each survivor: it is either an equivalent mutant (documented in the definitions module and removed) or a hole of the gate (a row is
added). The check in which the gate must fail is NOT typed for a scanned mutation: the first run MEASURES it (the module is generated with check 1 everywhere, and a run that is caught in another check
prints that check), and `tools/apply_the_check_numbers_that_a_calibration_run_measured_to_a_generated_definitions_module_of_the_mutation_meta_test.py` writes the measured number into the module. That is weaker than a typed expectation (it cannot show that the author
understood the code); the docstring of each generated module says so.

Usage:  python tools/generate_operator_mutations_of_python_recipe_files_for_the_mutation_meta_test.py --count FILE...      (how many candidates, by operator)
"""
from __future__ import annotations

import ast
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, NamedTuple, Optional, Set, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent


class CandidateMutation(NamedTuple):
  operator_name: str
  function_name: str
  line_number: int
  ordinal_of_this_operator_in_its_function: int
  old_text: str
  new_text: str
  description: str


COMPARISON_OPERATOR_CHANGES: Dict[type, Tuple[str, str, str]] = {
  ast.Lt: ("<", "<=", "less_than_becomes_less_or_equal"),
  ast.LtE: ("<=", "<", "less_or_equal_becomes_less_than"),
  ast.Gt: (">", ">=", "greater_than_becomes_greater_or_equal"),
  ast.GtE: (">=", ">", "greater_or_equal_becomes_greater_than"),
  ast.Eq: ("==", "!=", "equals_becomes_not_equals"),
  ast.NotEq: ("!=", "==", "not_equals_becomes_equals"),
  ast.Is: ("is", "is not", "is_becomes_is_not"),
  ast.IsNot: ("is not", "is", "is_not_becomes_is"),
  ast.In: ("in", "not in", "in_becomes_not_in"),
  ast.NotIn: ("not in", "in", "not_in_becomes_in"),
}

STATE_UPDATING_METHOD_NAMES = {"add", "discard", "update", "append", "pop", "remove", "extend", "clear", "setdefault"}
NAMES_OF_CALLS_THAT_MAKE_A_REFUSAL = {"_refuse", "HiddenQualificationRefused", "CredentialLibraryRefused", "HiddenQualificationVerdict", "SameSubjectRefused", "_make_a_refusal", "IssuanceVerdict"}


def find_the_text_between_two_nodes_on_one_line(source_lines: List[str], left_node: ast.AST, right_node: ast.AST) -> Optional[Tuple[int, int, int]]:
  """(line number, start column, end column) of the text between the end of `left_node` and the start of `right_node`, when both are on one line."""
  if left_node.end_lineno != right_node.lineno:
    return None
  return left_node.end_lineno, left_node.end_col_offset, right_node.col_offset


def column_offsets_are_in_utf8_octets(source_line: str, octet_offset: int) -> int:
  """`ast` counts columns in UTF-8 octets; the string index of the same place."""
  return len(source_line.encode("utf-8")[:octet_offset].decode("utf-8", errors="ignore"))


def make_the_candidates_of_one_file(path: Path) -> List[CandidateMutation]:
  source_text = path.read_text(encoding="utf-8")
  source_lines = source_text.splitlines(keepends=True)
  tree = ast.parse(source_text)
  candidates: List[CandidateMutation] = []
  counts_by_function_and_operator: Dict[Tuple[str, str], int] = {}

  def line_text_is_unique(line_index: int) -> bool:
    return source_text.count(source_lines[line_index]) == 1

  def add(operator_name: str, function_name: str, line_number: int, new_line_text: str, description: str) -> None:
    line_index = line_number - 1
    old_line = source_lines[line_index]
    if new_line_text == old_line:
      return
    if line_text_is_unique(line_index):
      old_text, new_text = old_line, new_line_text
    elif line_index > 0 and source_text.count(source_lines[line_index - 1] + old_line) == 1:
      old_text, new_text = source_lines[line_index - 1] + old_line, source_lines[line_index - 1] + new_line_text
    else:
      return
    key = (function_name, operator_name)
    counts_by_function_and_operator[key] = counts_by_function_and_operator.get(key, 0) + 1
    candidates.append(CandidateMutation(operator_name, function_name, line_number, counts_by_function_and_operator[key], old_text, new_text, description))

  def mark(line_text: str) -> str:
    return line_text.rstrip("\n") + "  # MUTATION\n"

  def visit(node: ast.AST, function_name: str) -> None:
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
      function_name = node.name
    line_number = getattr(node, "lineno", None)
    is_on_one_line = line_number is not None and getattr(node, "end_lineno", None) == line_number
    # docstring and f-string lines are not scanned for operators
    if isinstance(node, ast.Compare) and is_on_one_line:
      operands = [node.left] + list(node.comparators)
      for position, operator in enumerate(node.ops):
        if type(operator) not in COMPARISON_OPERATOR_CHANGES:
          continue
        between = find_the_text_between_two_nodes_on_one_line(source_lines, operands[position], operands[position + 1])
        if between is None:
          continue
        line_number_of_operator, start_column, end_column = between
        line = source_lines[line_number_of_operator - 1]
        start_index, end_index = column_offsets_are_in_utf8_octets(line, start_column), column_offsets_are_in_utf8_octets(line, end_column)
        between_text = line[start_index:end_index]
        old_operator, new_operator, slug = COMPARISON_OPERATOR_CHANGES[type(operator)]
        if re.search(r"(?<![\w])" + re.escape(old_operator) + r"(?![\w])", between_text) is None and old_operator not in between_text:
          continue
        replaced_between_text = re.sub(r"(?<![\w])" + re.escape(old_operator) + r"(?![\w])", new_operator, between_text, count=1) if old_operator.isalpha() or " " in old_operator else between_text.replace(old_operator, new_operator, 1)
        if replaced_between_text == between_text:
          continue
        new_line = line[:start_index] + replaced_between_text + line[end_index:]
        add(f"comparison_{slug}", function_name, line_number_of_operator, mark(new_line), f"the comparison `{old_operator}` of the line `{line.strip()[:110]}` becomes `{new_operator}`")
    if isinstance(node, ast.BoolOp) and is_on_one_line:
      old_word, new_word = ("and", "or") if isinstance(node.op, ast.And) else ("or", "and")
      for position in range(len(node.values) - 1):
        between = find_the_text_between_two_nodes_on_one_line(source_lines, node.values[position], node.values[position + 1])
        if between is None:
          continue
        line_number_of_operator, start_column, end_column = between
        line = source_lines[line_number_of_operator - 1]
        start_index, end_index = column_offsets_are_in_utf8_octets(line, start_column), column_offsets_are_in_utf8_octets(line, end_column)
        between_text = line[start_index:end_index]
        replaced_between_text = re.sub(r"\b" + old_word + r"\b", new_word, between_text, count=1)
        if replaced_between_text == between_text:
          continue
        new_line = line[:start_index] + replaced_between_text + line[end_index:]
        add(f"boolean_{old_word}_becomes_{new_word}", function_name, line_number_of_operator, mark(new_line), f"the `{old_word}` number {position + 1} of the line `{line.strip()[:110]}` becomes `{new_word}`")
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not) and is_on_one_line:
      line = source_lines[node.lineno - 1]
      start_index = column_offsets_are_in_utf8_octets(line, node.col_offset)
      if line[start_index:start_index + 3] == "not":
        remainder = re.sub(r"^not\s+", "", line[start_index:], count=1)
        add("negation_dropped", function_name, node.lineno, mark(line[:start_index] + remainder), f"a `not` of the line `{line.strip()[:110]}` is dropped")
    if isinstance(node, ast.Raise) and is_on_one_line:
      line = source_lines[node.lineno - 1]
      indentation = line[:len(line) - len(line.lstrip())]
      if line.lstrip().startswith("raise "):
        add("refusal_dropped", function_name, node.lineno, indentation + "pass  # MUTATION\n", f"the refusal `{line.strip()[:110]}` is not made (the check before it decides nothing)")
    if isinstance(node, ast.Expr) and isinstance(node.value, ast.Call) and isinstance(node.value.func, ast.Attribute) and node.value.func.attr in STATE_UPDATING_METHOD_NAMES and is_on_one_line:
      line = source_lines[node.lineno - 1]
      indentation = line[:len(line) - len(line.lstrip())]
      add("state_update_dropped", function_name, node.lineno, indentation + "pass  # MUTATION\n", f"the update of state `{line.strip()[:110]}` is not made")
    if isinstance(node, ast.Return) and isinstance(node.value, ast.Constant) and isinstance(node.value.value, bool) and is_on_one_line:
      line = source_lines[node.lineno - 1]
      flipped = "False" if node.value.value else "True"
      add("returned_truth_flipped", function_name, node.lineno, mark(re.sub(r"\b(True|False)\b", flipped, line, count=1)), f"`{line.strip()}` returns the other truth value")
    if isinstance(node, ast.Call) and is_on_one_line:
      call_name = node.func.id if isinstance(node.func, ast.Name) else (node.func.attr if isinstance(node.func, ast.Attribute) else "")
      if call_name in NAMES_OF_CALLS_THAT_MAKE_A_REFUSAL:
        for argument in node.args[:3]:
          if isinstance(argument, ast.Constant) and isinstance(argument.value, str) and re.fullmatch(r"[a-z][a-z0-9_]{5,80}", argument.value) and "_" in argument.value:
            line = source_lines[argument.lineno - 1]
            start_index = column_offsets_are_in_utf8_octets(line, argument.col_offset)
            end_index = column_offsets_are_in_utf8_octets(line, argument.end_col_offset)
            new_line = line[:start_index] + '"' + argument.value + '_changed"' + line[end_index:]
            add("reason_code_changed", function_name, argument.lineno, mark(new_line), f"the reason code `{argument.value}` of the line `{line.strip()[:100]}` is another word")
            break
    if isinstance(node, ast.Compare) and is_on_one_line:
      # a reason code that is compared with (`problem.reason_code == "predicate_not_satisfied"`) and a number in a line that makes a comparison
      for comparator in node.comparators + [node.left]:
        line = source_lines[comparator.lineno - 1]
        start_index = column_offsets_are_in_utf8_octets(line, comparator.col_offset)
        end_index = column_offsets_are_in_utf8_octets(line, comparator.end_col_offset)
        if isinstance(comparator, ast.Constant) and isinstance(comparator.value, str) and re.fullmatch(r"[a-z][a-z0-9_]{5,80}", comparator.value) and "_" in comparator.value:
          add("compared_word_changed", function_name, comparator.lineno, mark(line[:start_index] + '"' + comparator.value + '_changed"' + line[end_index:]), f"the word `{comparator.value}` that the line `{line.strip()[:100]}` compares with is another word")
        if isinstance(comparator, ast.Constant) and isinstance(comparator.value, int) and not isinstance(comparator.value, bool) and comparator.value >= 2:
          add("limit_made_larger", function_name, comparator.lineno, mark(line[:start_index] + str(comparator.value + 1) + line[end_index:]), f"the number {comparator.value} of the line `{line.strip()[:100]}` is {comparator.value + 1}")
    for child in ast.iter_child_nodes(node):
      visit(child, function_name)

  visit(tree, "module_level")
  # drop what repeats, and what does not compile (the machinery would refuse it: a planted defect must be a program)
  filtered: List[CandidateMutation] = []
  seen: Set[Tuple[str, str]] = set()
  for candidate in candidates:
    if (candidate.old_text, candidate.new_text) in seen:
      continue
    seen.add((candidate.old_text, candidate.new_text))
    try:
      compile(source_text.replace(candidate.old_text, candidate.new_text, 1), str(path), "exec")
    except SyntaxError:
      continue
    filtered.append(candidate)
  return filtered


def write_a_definitions_module(output_relative_path: str, module_docstring: str, targets: List[Tuple[str, str, str]], default_check_number: int = 1) -> int:
  """Writes a definitions module with one `plant(...)` for each candidate of each target file. `targets`: (prefix of the names, file relative to the project root, name of the constant that holds the file).
  The last argument of each `plant` is the number of the check in which the gate must fail: `default_check_number` here, and what the first run measured after
  `tools/apply_the_check_numbers_that_a_calibration_run_measured_to_a_generated_definitions_module_of_the_mutation_meta_test.py`. Returns the number of definitions."""
  lines: List[str] = ['"""' + module_docstring.replace('"""', "'''") + '"""', "from __future__ import annotations", "", "from typing import List", "",
                      "from mutation_definitions_support_for_the_phase_7_gates import Mutation, plant_a_defect_that_the_gate_must_catch_in_the_named_checks as plant", ""]
  for prefix, relative_path, constant_name in targets:
    lines.append(f'{constant_name} = "{relative_path}"')
  lines.extend(["", "MUTATIONS: List[Mutation] = [", ""])
  number_of_definitions = 0
  for prefix, relative_path, constant_name in targets:
    candidates = make_the_candidates_of_one_file(PROJECT_ROOT / relative_path)
    lines.append(f"  # ----- {relative_path}: {len(candidates)} mutations by operator")
    for candidate in candidates:
      name = f"{prefix}_{candidate.function_name.strip('_')}__{candidate.operator_name}__{candidate.ordinal_of_this_operator_in_its_function}"
      lines.append(f"  plant({name!r}, {candidate.description!r},")
      lines.append(f"        {constant_name}, {candidate.old_text!r}, {candidate.new_text!r}, {default_check_number}),")
      number_of_definitions += 1
  lines.extend(["]", ""])
  (PROJECT_ROOT / output_relative_path).write_text("\n".join(lines), encoding="utf-8")
  return number_of_definitions


def main() -> int:
  arguments = sys.argv[1:]
  if arguments and arguments[0] == "--count":
    for relative_path in arguments[1:]:
      candidates = make_the_candidates_of_one_file(PROJECT_ROOT / relative_path)
      by_operator: Dict[str, int] = {}
      for candidate in candidates:
        by_operator[candidate.operator_name] = by_operator.get(candidate.operator_name, 0) + 1
      print(f"{relative_path}: {len(candidates)} candidates")
      for operator_name, count in sorted(by_operator.items()):
        print(f"    {operator_name}: {count}")
    return 0
  if arguments and arguments[0] == "--write" and len(arguments) >= 4:
    output_relative_path, docstring_path = arguments[1], arguments[2]
    targets = []
    for specification in arguments[3:]:
      prefix, relative_path, constant_name = specification.split(":")
      targets.append((prefix, relative_path, constant_name))
    count = write_a_definitions_module(output_relative_path, Path(docstring_path).read_text(encoding="utf-8"), targets)
    print(f"{output_relative_path}: {count} definitions")
    return 0
  print(__doc__)
  return 2


if __name__ == "__main__":
  sys.exit(main())
