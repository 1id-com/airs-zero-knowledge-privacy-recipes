"""REPORT (never a gate): does each mutation-checks evidence file still describe the project's current files?

A mutation run tests ONE frozen snapshot of python/, tools/, recipes/, javascript/, spec/ and its gate, taken when the run starts; the project may be edited while the run goes on.
Since the machinery records the SHA-256 of every file of that snapshot in the evidence (`frozen_snapshot_sha256_by_relative_path`), this tool can say, for each evidence file, whether
the files that the run tested are the files that are in the project now. A file that changed after the run is NOT necessarily relevant to the gate (the reader decides); a file that is
listed here is a reason to repeat the run before the evidence is quoted as covering the final code.

Usage:  .venv312/bin/python tools/report_which_mutation_evidence_still_describes_the_current_files.py [--list-every-file]
Exit status: 0 always (it is a report); evidence written before the hashes were recorded is reported as NO RECORD.
"""
from __future__ import annotations

import argparse
import fnmatch
import hashlib
import json
import sys
from pathlib import Path
from typing import Dict, List

PROJECT_ROOT = Path(__file__).resolve().parent.parent

# Files that no gate ever runs (the tools that run the mutation checks themselves and this report): a change to them cannot change what a gate sees.
PATTERNS_OF_THE_FILES_THAT_NO_GATE_RUNS = ("tools/mutation_checks_of_*", "tools/report_which_mutation_evidence_*", "tools/scratch_*")
NAMES_OF_THE_DIRECTORIES_THAT_THE_SNAPSHOT_HOLDS = ("python", "tools", "recipes", "javascript", "spec", "circuits")  # must equal the tuple of the machinery (circuits/ joined it on 2026-12-15)


def compute_the_sha256_of_a_file(path: Path) -> str:
  return hashlib.sha256(path.read_bytes()).hexdigest()


def find_the_files_of_the_project_that_a_snapshot_could_have_held() -> List[str]:
  found: List[str] = []
  for directory_name in NAMES_OF_THE_DIRECTORIES_THAT_THE_SNAPSHOT_HOLDS:
    for path in sorted((PROJECT_ROOT / directory_name).rglob("*")):
      if path.is_file() and "__pycache__" not in path.parts and path.suffix != ".pyc":
        found.append(path.relative_to(PROJECT_ROOT).as_posix())
  return found


def is_ignored(relative_path: str) -> bool:
  return any(fnmatch.fnmatch(relative_path, pattern) for pattern in PATTERNS_OF_THE_FILES_THAT_NO_GATE_RUNS)


def describe_one_evidence_file(evidence_path: Path, files_of_the_project_now: List[str], list_every_file: bool) -> str:
  evidence = json.loads(evidence_path.read_text(encoding="utf-8"))
  recorded = evidence.get("frozen_snapshot_sha256_by_relative_path")
  name = evidence_path.name
  if recorded is None:
    return f"NO RECORD   {name}: written before the file hashes were recorded; repeat its mutation run to be able to say what it covered"
  changed: List[str] = []
  removed: List[str] = []
  for relative_path, recorded_hash in recorded.items():
    if is_ignored(relative_path):
      continue
    current_path = PROJECT_ROOT / relative_path
    if not current_path.is_file():
      removed.append(relative_path)
    elif compute_the_sha256_of_a_file(current_path) != recorded_hash:
      changed.append(relative_path)
  gate_file_name = evidence["gate"]
  added = [relative_path for relative_path in files_of_the_project_now if relative_path not in recorded and not is_ignored(relative_path)]
  if not changed and not removed and not added:
    return f"CURRENT      {name}: the {len(recorded)} files that the run tested are the project's files now ({gate_file_name})"
  shown = lambda names: (", ".join(names) if list_every_file or len(names) <= 6 else ", ".join(names[:6]) + f", ... ({len(names)} in all)")  # noqa: E731
  return (f"NOT CURRENT  {name}: {len(changed)} changed, {len(removed)} removed, {len(added)} added since the run started (the reader decides which of them the gate could see). "
          f"changed: [{shown(changed)}] removed: [{shown(removed)}] added: [{shown(added)}]")


def main() -> int:
  parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
  parser.add_argument("--list-every-file", action="store_true", help="list every file instead of the first six of each kind")
  arguments = parser.parse_args()
  files_of_the_project_now = find_the_files_of_the_project_that_a_snapshot_could_have_held()
  evidence_paths = sorted((PROJECT_ROOT / "evidence").glob("phase_*_gate_mutation_checks.json"))
  if not evidence_paths:
    print("no mutation-checks evidence files found")
    return 0
  for evidence_path in evidence_paths:
    print(describe_one_evidence_file(evidence_path, files_of_the_project_now, arguments.list_every_file))
  return 0


if __name__ == "__main__":
  sys.exit(main())
