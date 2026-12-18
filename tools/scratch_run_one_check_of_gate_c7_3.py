"""SCRATCH (not released, ignored by the currency report): runs the given checks of gate C7.3 in the order given, in one process (a check that needs the state of an earlier check, such as check 8 that
needs the boxes of check 2, is run after it): `python tools/scratch_run_one_check_of_gate_c7_3.py 2 3` or `... 2 8`. Stops at the first check that fails."""
from __future__ import annotations

import importlib.util
import json
import sys
import time
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def main() -> int:
  check_numbers = [int(argument) for argument in sys.argv[1:]]
  gate_path = next((PROJECT_ROOT / "gates").glob("gate_c7_3_*.py"))
  specification = importlib.util.spec_from_file_location("gate_c7_3_scratch", gate_path)
  gate = importlib.util.module_from_spec(specification)
  specification.loader.exec_module(gate)
  evidence = {}
  try:
    for check_number in check_numbers:
      began = time.time()
      try:
        gate.CHECKS[check_number - 1][1](evidence)
        print(f"CHECK {check_number} PASSED in {time.time() - began:.0f} s")
        print(json.dumps(evidence)[:300])
      except BaseException as problem:  # noqa: BLE001
        print(f"CHECK {check_number} FAILED in {time.time() - began:.0f} s: {type(problem).__name__}: {str(problem)[:900]}")
        return 1
    return 0
  finally:
    gate.close_the_node_session()


if __name__ == "__main__":
  sys.exit(main())
