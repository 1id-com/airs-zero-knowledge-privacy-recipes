#!/usr/bin/env python3
"""Scratch (ignored by git and by the currency report): run ONE check of a Phase 7 gate against the real project, to develop the rows of a new check without paying for the whole gate.

Usage: scratch_run_one_check_of_a_gate.py GATE_FILE_PATH CHECK_NUMBER [CHECK_NUMBER ...]
The checks are run in the order given, with one shared evidence dictionary, the way the gate and the mutation driver run them (a check that needs state of an earlier check builds it itself).
A gate whose checks take `(libraries, evidence)` (gate C7.5 has `get_the_libraries_and_worlds()`) gets its libraries built first, and its Node session closed at the end.
"""
from __future__ import annotations

import importlib.util
import sys
import time
from pathlib import Path


def main(argument_list):
  gate_path = Path(argument_list[1]).resolve()
  specification = importlib.util.spec_from_file_location("gate_under_development", gate_path)
  gate = importlib.util.module_from_spec(specification)
  specification.loader.exec_module(gate)
  evidence = {}
  libraries_builder_name = next((name for name in ("get_the_libraries_and_worlds", "get_the_libraries") if hasattr(gate, name)), None)  # gate C7.5 has the first, gate C7.7 the second
  libraries = None if libraries_builder_name is None else getattr(gate, libraries_builder_name)()
  try:
    for number_text in argument_list[2:]:
      number = int(number_text)
      description, check = gate.CHECKS[number - 1]
      began = time.time()
      if libraries is None:
        check(evidence)
      else:
        check(libraries, evidence)
      print(f"--- check {number} ({description}) passed in {time.time() - began:.1f} s")
  finally:
    if hasattr(gate, "close_the_node_session"):
      gate.close_the_node_session()
  return 0


if __name__ == "__main__":
  sys.exit(main(sys.argv))
