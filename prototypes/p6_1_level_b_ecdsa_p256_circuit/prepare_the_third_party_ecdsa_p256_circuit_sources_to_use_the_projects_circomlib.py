"""Prototype P-6.1: make a copy of the upstream P-256 ECDSA circuit sources that includes circomlib the way THIS project does, so that one compilation sees ONE circomlib.

Why: the upstream files say `include "../node_modules/circomlib/circuits/bitify.circom"`, i.e. each upstream checkout needs its own copy of circomlib next to it. Compiled together with this
project's own templates (which include `circomlib/circuits/...` through the library path `-l node_modules`) the compiler sees two copies of the same files at two paths and stops with
"BinSum is already in use" (seen 2026-12-15 on the first compile of the Level B prototype). The copy made here rewrites every upstream include of the form
`../node_modules/circomlib/circuits/<file>` to `circomlib/circuits/<file>`, which the library path resolves to this project's single copy. Nothing else is changed.

Input: build/third_party/circom-ecdsa-p256/circuits (a clone at the commit that DECISIONS F50 names, with its submodule circom-pairing); output: build/third_party/circom_ecdsa_p256_prepared_for_this_project/
(never released as it is; in Phase 6 the sources are vendored with their licence text). Usage: .venv312/bin/python prototypes/p6_1_level_b_ecdsa_p256_circuit/prepare_the_third_party_ecdsa_p256_circuit_sources_to_use_the_projects_circomlib.py
"""
import shutil
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
UPSTREAM_CIRCUITS_DIRECTORY = PROJECT_ROOT / "build" / "third_party" / "circom-ecdsa-p256" / "circuits"
PREPARED_DIRECTORY = PROJECT_ROOT / "build" / "third_party" / "circom_ecdsa_p256_prepared_for_this_project"
UPSTREAM_INCLUDE_PREFIX = "../node_modules/circomlib/circuits/"
PROJECT_INCLUDE_PREFIX = "circomlib/circuits/"


def main() -> None:
  if not UPSTREAM_CIRCUITS_DIRECTORY.is_dir():
    raise AssertionError(f"the upstream checkout is missing: {UPSTREAM_CIRCUITS_DIRECTORY}")
  if PREPARED_DIRECTORY.exists():
    shutil.rmtree(PREPARED_DIRECTORY)
  PREPARED_DIRECTORY.mkdir(parents=True)
  number_of_files_copied = 0
  number_of_include_lines_rewritten = 0
  for source_path in sorted(UPSTREAM_CIRCUITS_DIRECTORY.rglob("*.circom")):
    relative_path = source_path.relative_to(UPSTREAM_CIRCUITS_DIRECTORY)
    if "node_modules" in relative_path.parts or "test" in relative_path.parts or "scratch" in relative_path.parts or "zk-identity" in relative_path.parts:
      continue
    prepared_text_lines = []
    for line in source_path.read_text(encoding="utf-8").splitlines(keepends=True):
      if line.lstrip().startswith("include") and UPSTREAM_INCLUDE_PREFIX in line:
        line = line.replace(UPSTREAM_INCLUDE_PREFIX, PROJECT_INCLUDE_PREFIX)
        number_of_include_lines_rewritten += 1
      prepared_text_lines.append(line)
    destination_path = PREPARED_DIRECTORY / relative_path
    destination_path.parent.mkdir(parents=True, exist_ok=True)
    destination_path.write_text("".join(prepared_text_lines), encoding="utf-8")
    number_of_files_copied += 1
  remaining_upstream_style_includes = [path for path in PREPARED_DIRECTORY.rglob("*.circom") if "node_modules/circomlib" in path.read_text(encoding="utf-8")]
  if remaining_upstream_style_includes:
    raise AssertionError(f"files still include circomlib the upstream way: {remaining_upstream_style_includes}")
  print(f"copied {number_of_files_copied} circuit files to {PREPARED_DIRECTORY}; rewrote {number_of_include_lines_rewritten} include lines")


if __name__ == "__main__":
  main()
  sys.exit(0)
