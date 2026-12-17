"""What the definition modules of the Phase 7 mutation meta-test share: one small function that builds a planted defect, and the driver that runs the first checks of a Phase 7 gate against a copy.

The Phase 7 gates (C7.1 to C7.7) are written in two shapes, because the libraries that they test are driven in two ways:
  - a check that needs the two libraries (Python and the Node session that drives JavaScript) takes TWO parameters, (libraries, evidence), and the gate offers `get_the_libraries_and_worlds()` (gates C7.3 to
    C7.6) or `get_the_libraries()` (gate C7.7) and `close_the_node_session()`;
  - a check that needs only the evidence takes ONE parameter, (evidence).
The driver of the Phase 2 machinery calls `check(evidence)` or `check(evidence, shared_material)`, which fits neither; this driver looks at the number of parameters of each check, makes the libraries only when a
check asks for them, and always closes the Node session before it ends (a mutant must not leave a Node process behind).

The result line and the way the machinery reads it are the same as in the Phase 2 machinery (the line starts with MUTATION_RUN_RESULT and holds one JSON object).
"""
from __future__ import annotations

from typing import Iterable, Tuple, Union

import mutation_checks_of_the_phase_2_gates as machinery

Mutation = machinery.Mutation

PHASE_7_DRIVER_SOURCE_TEXT = '''
import importlib.util, inspect, json, sys
from pathlib import Path
gate_path, number_of_checks_to_run, scratch_directory = sys.argv[1], int(sys.argv[2]), Path(sys.argv[3])
spec = importlib.util.spec_from_file_location("gate_under_mutation", gate_path)
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)
scratch_directory.mkdir(parents=True, exist_ok=True)
if hasattr(gate, "SCRATCH_DIRECTORY"):
  gate.SCRATCH_DIRECTORY = scratch_directory  # a run against a copy must not share scratch files with the real gate


def finish_the_run_with_this_report(report):
  print()  # the result line must start a line: a mutant can leave a line unfinished
  print("''' + machinery.RESULT_LINE_PREFIX + '''" + json.dumps(report))
  try:
    if hasattr(gate, "close_the_node_session"):
      gate.close_the_node_session()
  except BaseException:
    pass
  sys.stdout.flush()
  sys.exit(0)


evidence = {}
libraries = None
for index, (description, check) in enumerate(gate.CHECKS[:number_of_checks_to_run], start=1):
  try:
    if len(inspect.signature(check).parameters) == 2:
      if libraries is None:
        make_the_libraries = gate.get_the_libraries_and_worlds if hasattr(gate, "get_the_libraries_and_worlds") else gate.get_the_libraries
        libraries = make_the_libraries()
      check(libraries, evidence)
    else:
      check(evidence)
  except BaseException as problem:  # any failure of a check is the gate doing its job
    finish_the_run_with_this_report({"failed_check": index, "error_type": type(problem).__name__, "message": str(problem)[:500]})
finish_the_run_with_this_report({"failed_check": None})
'''

machinery.DRIVER_SOURCE_TEXT = PHASE_7_DRIVER_SOURCE_TEXT  # the machinery writes this text into every copy


def plant_a_defect_that_the_gate_must_catch_in_the_named_checks(
    name: str, what_real_defect_it_stands_for: str, file_relative_to_the_project_root: str, exact_old_text_that_appears_once: str, new_text: str,
    checks_in_which_the_gate_must_fail: Union[int, Iterable[int]], additional_replacements_in_the_same_file: Tuple[Tuple[str, str], ...] = ()) -> Mutation:
  """One planted defect. `checks_in_which_the_gate_must_fail` is one check number or several (a defect that two checks could see first, because the second is only reached when the first passes)."""
  checks = {checks_in_which_the_gate_must_fail} if isinstance(checks_in_which_the_gate_must_fail, int) else set(checks_in_which_the_gate_must_fail)
  return Mutation(name, what_real_defect_it_stands_for, file_relative_to_the_project_root, exact_old_text_that_appears_once, new_text, checks, tuple(additional_replacements_in_the_same_file))
