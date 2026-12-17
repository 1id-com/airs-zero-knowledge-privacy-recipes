"""Compiles every main circuit named in circuits/circuit_build_list.json (circom 2) into build/circuits/<name>/ and prints one line each.

Exit code 0 only if every circuit compiled and reported a constraint count above zero; any failure raises (nonzero exit). A build list that is
empty or missing is refused: a build that compiles nothing must not look like success.

Usage: .venv312/bin/python tools/build_all_circuits.py
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "tools"))
import dev_toolchain as toolchain  # noqa: E402


def main() -> int:
  build_list_path = PROJECT_ROOT / "circuits" / "circuit_build_list.json"
  if not build_list_path.exists():
    print(f"BUILD LIST MISSING: {build_list_path}")
    return 2
  circuits = json.loads(build_list_path.read_text()).get("circuits", [])
  if not circuits:
    print("BUILD LIST EMPTY: refusing to report success for a build that compiles nothing")
    return 2
  summary = {}
  for entry in circuits:
    source_path = PROJECT_ROOT / entry["source"]
    if not source_path.exists():
      raise AssertionError(f"circuit source named in the build list does not exist: {entry['source']}")
    compiled = toolchain.compile_circuit_with_circom2(
      source_path, PROJECT_ROOT / "build" / "circuits" / entry["name"], entry["name"], extra_circom_flags=entry.get("circom_flags", []))
    if not (compiled["constraint_count"] > 0 and Path(compiled["r1cs_path"]).exists() and Path(compiled["wasm_path"]).exists()):
      raise AssertionError(f"circuit {entry['name']} did not produce r1cs and wasm with a nonzero constraint count: {compiled}")
    print(f"COMPILED {entry['name']}: {compiled['constraint_count']} constraints, {compiled['wire_count']} wires, "
          f"{compiled['compile_wall_seconds']:.1f} s, peak {compiled['compile_peak_rss_megabytes']} MB")
    summary[entry["name"]] = compiled["constraint_count"]
  print(f"BUILT {len(summary)} circuits")
  return 0


if __name__ == "__main__":
  sys.exit(main())
