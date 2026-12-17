"""Static check that gate files are fail-closed: a gate must not be able to pass by accident or by being left unfinished.

Rules (each reported with file, line and rule name; exit code 1 if any violation, 0 if none, 2 if there is nothing to check):
  bare_assert_statement        a bare `assert` (removed under python -O, so the check would silently vanish); raise AssertionError explicitly
  unfinished_placeholder_raise `raise NotImplementedError` (the fail-closed template's placeholder is still in the gate)
  placeholder_marker_text      the literal text "<placeholder>" in any string (an unfilled template field)
  swallowed_failure            `except:` / `except Exception:` / `except BaseException:` whose whole body is pass or continue
  no_final_pass_line           no string constant of the form "=== ALL ... PASS ===" (the gate could never be recognised as passing)

Usage: python tools/check_gate_files_are_fail_closed.py [gates directory (default: gates/)]
"""
from __future__ import annotations

import ast
import re
import sys
from pathlib import Path
from typing import List, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent
FINAL_LINE_PATTERN = re.compile(r"=== ALL .* PASS ===")
PLACEHOLDER_MARKER_TEXT = "<place" + "holder>"  # written in two pieces so that this file does not flag itself


def find_violations_in_gate_source(gate_path: Path) -> List[Tuple[int, str, str]]:
  source_text = gate_path.read_text()
  tree = ast.parse(source_text, filename=str(gate_path))
  violations: List[Tuple[int, str, str]] = []
  has_final_pass_line = False
  for node in ast.walk(tree):
    if isinstance(node, ast.Assert):
      violations.append((node.lineno, "bare_assert_statement", "use `raise AssertionError(...)` so that python -O cannot remove the check"))
    elif isinstance(node, ast.Raise) and node.exc is not None:
      raised = node.exc.func if isinstance(node.exc, ast.Call) else node.exc
      if isinstance(raised, ast.Name) and raised.id == "NotImplementedError":
        violations.append((node.lineno, "unfinished_placeholder_raise", "the template's placeholder is still here"))
    elif isinstance(node, ast.Constant) and isinstance(node.value, str):
      if PLACEHOLDER_MARKER_TEXT in node.value:
        violations.append((node.lineno, "placeholder_marker_text", "an unfilled template field"))
      if FINAL_LINE_PATTERN.search(node.value):
        has_final_pass_line = True
    elif isinstance(node, ast.ExceptHandler):
      catches_everything = node.type is None or (isinstance(node.type, ast.Name) and node.type.id in ("Exception", "BaseException"))
      only_swallows = all(isinstance(statement, (ast.Pass, ast.Continue)) for statement in node.body)
      if catches_everything and only_swallows:
        violations.append((node.lineno, "swallowed_failure", "an except clause that catches everything and does nothing"))
  if not has_final_pass_line:
    violations.append((1, "no_final_pass_line", "no string constant like '=== ALL <NAME> CHECKS PASS ==='"))
  return violations


def main(argument_list: List[str]) -> int:
  gates_directory = Path(argument_list[0]) if argument_list else PROJECT_ROOT / "gates"
  gate_paths = sorted(gates_directory.glob("gate_*.py"))
  if not gate_paths:
    print(f"NOTHING TO CHECK: no gate_*.py in {gates_directory}")
    return 2
  total_violations = 0
  for gate_path in gate_paths:
    for line_number, rule_name, explanation in find_violations_in_gate_source(gate_path):
      print(f"VIOLATION {gate_path.name}:{line_number} {rule_name}: {explanation}")
      total_violations += 1
  print(f"checked {len(gate_paths)} gate files; violations: {total_violations}")
  return 1 if total_violations else 0


if __name__ == "__main__":
  sys.exit(main(sys.argv[1:]))
