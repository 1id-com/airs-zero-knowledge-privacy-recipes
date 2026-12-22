"""One-command regression runner: runs every gate file and prints exactly one PASS/FAIL (or SKIP) line per suite plus a final tally. Under the FAIL line of a gate it also prints the last 40 lines
of that gate's log, each starting with four spaces and a bar (so that none of them can be taken for a verdict line): the log of a continuous integration run holds only what this runner prints, and
the log files named in the FAIL line are not kept by such a run.

A gate PASSES only when BOTH hold: its process exits with code 0 AND its output contains a line matching ALL .* PASS (a gate that exits 0
without that line, for example one that crashed silently or was gutted, FAILS). The exit code of this runner is 0 only when no gate FAILED.

Gates tagged "slow" in gates/gate_manifest.json (very long or needing big downloads) are SKIPPED unless --include-slow is given; skipped
gates are listed and counted separately, never counted as passed.

A manifest entry may also name "needs_files": paths, relative to the project root, that the gate cannot do without (the proving keys under parameters/, which a checkout of the
release does not carry and `make parameters` fetches; the draft's text beside the repository; records of the working tree). A gate whose files are not all there is SKIPPED, with the
missing paths named, whether or not --include-slow is given: it is never run into a crash that would look like a defect of the library, and never counted as passed. The files that a
gate needs are a statement that the manifest makes and gate C8.5A proves: it runs this suite in a clean export of the release, without and then with the proving files, and requires that no gate fails
there and that every gate is treated as the rules above say.

Usage:
  .venv312/bin/python tools/run_all_gates.py [--include-slow] [--only SUBSTRING] [--list] [--gates-directory DIR] [--manifest FILE]
Logs of every gate: build/gate_logs/<gate file name>.log
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import time
from pathlib import Path
from typing import Dict, List, Optional

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_GATES_DIRECTORY = PROJECT_ROOT / "gates"
DEFAULT_MANIFEST_PATH = DEFAULT_GATES_DIRECTORY / "gate_manifest.json"
LOG_DIRECTORY = PROJECT_ROOT / "build" / "gate_logs"
PASS_LINE_PATTERN = re.compile(r"ALL .* PASS")
DEFAULT_TIMEOUT_SECONDS = 3600.0
NUMBER_OF_LAST_LINES_OF_THE_LOG_OF_A_FAILED_GATE_THAT_THE_RUNNER_PRINTS = 40
PREFIX_OF_EVERY_PRINTED_LINE_OF_THE_LOG_OF_A_FAILED_GATE = "    | "


def load_manifest(manifest_path: Path) -> Dict[str, Dict[str, object]]:
  if not manifest_path.exists():
    return {}
  return json.loads(manifest_path.read_text()).get("gates", {})


def list_the_files_that_a_gate_needs_and_that_are_missing(manifest_entry: Dict[str, object], project_root: Path) -> List[str]:
  """The paths of the manifest entry's "needs_files" (relative to the project root) that do not exist; a malformed list is an error of the manifest, never a silent pass."""
  needed = manifest_entry.get("needs_files", [])
  if not isinstance(needed, list) or not all(isinstance(text, str) and text and not Path(text).is_absolute() for text in needed):
    raise ValueError(f"needs_files must be a list of non-empty relative paths, found {needed!r}")
  return [text for text in needed if not (project_root / text).exists()]


def run_one_gate(gate_path: Path, timeout_seconds: float) -> Dict[str, object]:
  LOG_DIRECTORY.mkdir(parents=True, exist_ok=True)
  log_path = LOG_DIRECTORY / f"{gate_path.name}.log"
  started = time.monotonic()
  try:
    with open(log_path, "wb") as log_file:
      completed = subprocess.run(
        [sys.executable, "-u", str(gate_path)], cwd=str(PROJECT_ROOT), stdout=log_file, stderr=subprocess.STDOUT, timeout=timeout_seconds)
    exit_code = completed.returncode
    timed_out = False
  except subprocess.TimeoutExpired:
    exit_code = None
    timed_out = True
  seconds = time.monotonic() - started
  log_text = log_path.read_text(errors="replace")
  has_pass_line = any(PASS_LINE_PATTERN.search(line) for line in log_text.splitlines())
  if timed_out:
    verdict, reason = "FAIL", f"timed out after {timeout_seconds:.0f} s"
  elif exit_code != 0:
    verdict, reason = "FAIL", f"exit code {exit_code}"
  elif not has_pass_line:
    verdict, reason = "FAIL", "exit code 0 but no line matching 'ALL .* PASS'"
  else:
    verdict, reason = "PASS", ""
  return {"verdict": verdict, "reason": reason, "seconds": seconds, "log_path": str(log_path),
          "last_lines_of_the_log": log_text.splitlines()[-NUMBER_OF_LAST_LINES_OF_THE_LOG_OF_A_FAILED_GATE_THAT_THE_RUNNER_PRINTS:]}


def main(argument_list: Optional[List[str]] = None) -> int:
  parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
  parser.add_argument("--include-slow", action="store_true", help="also run gates tagged slow in the manifest")
  parser.add_argument("--only", default=None, help="run only gates whose file name contains this text")
  parser.add_argument("--list", action="store_true", help="list the gates and their tags, run nothing")
  parser.add_argument("--gates-directory", default=str(DEFAULT_GATES_DIRECTORY))
  parser.add_argument("--manifest", default=None)
  arguments = parser.parse_args(argument_list)
  gates_directory = Path(arguments.gates_directory)
  manifest_path = Path(arguments.manifest) if arguments.manifest else gates_directory / "gate_manifest.json"
  manifest = load_manifest(manifest_path)
  gate_paths = sorted(path for path in gates_directory.glob("gate_*.py") if arguments.only is None or arguments.only in path.name)
  if not gate_paths:
    print(f"NO GATES FOUND in {gates_directory} (only={arguments.only!r})")
    return 2
  # every needs_files entry is read (and a malformed one refused) before any gate runs, so a broken manifest never shows up as a half-finished run
  missing_files_by_gate_name: Dict[str, List[str]] = {}
  for gate_path in gate_paths:
    try:
      missing_files_by_gate_name[gate_path.name] = list_the_files_that_a_gate_needs_and_that_are_missing(manifest.get(gate_path.name, {}), PROJECT_ROOT)
    except ValueError as error:
      print(f"MANIFEST ERROR for {gate_path.name}: {error}")
      return 2
  if arguments.list:
    for gate_path in gate_paths:
      entry = manifest.get(gate_path.name, {})
      print(f"{gate_path.name}  tags={entry.get('tags', [])}  estimated_seconds={entry.get('estimated_seconds', '?')}  needs_files={entry.get('needs_files', [])}")
    return 0
  passed, failed, skipped = [], [], []
  skipped_for_missing_files: Dict[str, List[str]] = {}
  for gate_path in gate_paths:
    entry = manifest.get(gate_path.name, {})
    is_slow = "slow" in entry.get("tags", [])
    if is_slow and not arguments.include_slow:
      print(f"SKIP  {gate_path.name}  (tagged slow: {entry.get('why_slow', 'long run')}; use --include-slow)", flush=True)
      skipped.append(gate_path.name)
      continue
    missing_files = missing_files_by_gate_name[gate_path.name]
    if missing_files:
      hint = "; the proving files are fetched by `make parameters`" if any(text.startswith("parameters/") for text in missing_files) else ""
      print(f"SKIP  {gate_path.name}  (needs files that are not in this checkout: {', '.join(missing_files)}{hint})", flush=True)
      skipped.append(gate_path.name)
      skipped_for_missing_files[gate_path.name] = missing_files
      continue
    result = run_one_gate(gate_path, float(entry.get("timeout_seconds", DEFAULT_TIMEOUT_SECONDS)))
    reason_text = f"  [{result['reason']}; log {result['log_path']}]" if result["verdict"] == "FAIL" else ""
    print(f"{result['verdict']}  {gate_path.name}  ({result['seconds']:.1f} s){reason_text}", flush=True)
    if result["verdict"] == "FAIL":
      # the log of a continuous integration run holds only what this runner prints, and the log file named above is not kept by such a run: the cause of the failure must be printed here
      lines_of_the_log_of_the_failed_gate = result["last_lines_of_the_log"]
      print(f"{PREFIX_OF_EVERY_PRINTED_LINE_OF_THE_LOG_OF_A_FAILED_GATE}the last {len(lines_of_the_log_of_the_failed_gate)} lines of the log of {gate_path.name}:", flush=True)
      for line_of_the_log_of_the_failed_gate in lines_of_the_log_of_the_failed_gate:
        print(f"{PREFIX_OF_EVERY_PRINTED_LINE_OF_THE_LOG_OF_A_FAILED_GATE}{line_of_the_log_of_the_failed_gate}", flush=True)
    (passed if result["verdict"] == "PASS" else failed).append(gate_path.name)
  print(f"TALLY: {len(passed)} passed, {len(failed)} failed, {len(skipped)} skipped (skipped gates are NOT counted as passed)")
  if skipped_for_missing_files:
    print(f"OF THE SKIPPED, {len(skipped_for_missing_files)} gates did not run because files are missing from this checkout; they are listed above with the files")
  if failed:
    print("FAILED: " + ", ".join(failed))
  return 0 if not failed else 1


if __name__ == "__main__":
  sys.exit(main())
