"""One-command regression runner: runs every gate file and prints exactly one PASS/FAIL (or SKIP) line per suite plus a final tally.

A gate PASSES only when BOTH hold: its process exits with code 0 AND its output contains a line matching ALL .* PASS (a gate that exits 0
without that line, for example one that crashed silently or was gutted, FAILS). The exit code of this runner is 0 only when no gate FAILED.

Gates tagged "slow" in gates/gate_manifest.json (very long or needing big downloads) are SKIPPED unless --include-slow is given; skipped
gates are listed and counted separately, never counted as passed.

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


def load_manifest(manifest_path: Path) -> Dict[str, Dict[str, object]]:
  if not manifest_path.exists():
    return {}
  return json.loads(manifest_path.read_text()).get("gates", {})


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
  return {"verdict": verdict, "reason": reason, "seconds": seconds, "log_path": str(log_path)}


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
  if arguments.list:
    for gate_path in gate_paths:
      entry = manifest.get(gate_path.name, {})
      print(f"{gate_path.name}  tags={entry.get('tags', [])}  estimated_seconds={entry.get('estimated_seconds', '?')}")
    return 0
  passed, failed, skipped = [], [], []
  for gate_path in gate_paths:
    entry = manifest.get(gate_path.name, {})
    is_slow = "slow" in entry.get("tags", [])
    if is_slow and not arguments.include_slow:
      print(f"SKIP  {gate_path.name}  (tagged slow: {entry.get('why_slow', 'long run')}; use --include-slow)", flush=True)
      skipped.append(gate_path.name)
      continue
    result = run_one_gate(gate_path, float(entry.get("timeout_seconds", DEFAULT_TIMEOUT_SECONDS)))
    reason_text = f"  [{result['reason']}; log {result['log_path']}]" if result["verdict"] == "FAIL" else ""
    print(f"{result['verdict']}  {gate_path.name}  ({result['seconds']:.1f} s){reason_text}", flush=True)
    (passed if result["verdict"] == "PASS" else failed).append(gate_path.name)
  print(f"TALLY: {len(passed)} passed, {len(failed)} failed, {len(skipped)} skipped (skipped gates are NOT counted as passed)")
  if failed:
    print("FAILED: " + ", ".join(failed))
  return 0 if not failed else 1


if __name__ == "__main__":
  sys.exit(main())
