"""Phase 0 gate H0.2 REGRESSION RUNNER -- one PASS/FAIL line per gate, a final tally, and the runner catches broken gates.
RUN PRECONDITIONS: project virtualenv python. No network.

Component under test: tools/run_all_gates.py, driven only through its command line (as `make test` does).
Fixtures: gates/fixtures_for_runner_negative_controls/ (one good gate, one that raises, one that exits 0 without the PASS line).

Checks (all GATED):
  1. the runner on the fixture directory prints exactly one line per fixture: PASS for the good one, FAIL for the one that raised, FAIL for
     the one without the PASS line (with the reason), prints a tally of 1 passed, 2 failed, and exits with a NONZERO code.
  2. the runner on a directory holding only the good fixture prints PASS, a tally of 1 passed, 0 failed, and exits 0.
  3. a gate tagged slow in a manifest is SKIPPED (and counted as skipped, never as passed) unless --include-slow is given.
  4. a directory without gates is refused with a nonzero exit code (an empty suite must never look like success).

Artifact: evidence/phase_h0_2_regression_runner.json
Approximate runtime: 5 seconds.
"""
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "tools"))
import dev_toolchain as toolchain  # noqa: E402

RUNNER = PROJECT_ROOT / "tools" / "run_all_gates.py"
FIXTURES = PROJECT_ROOT / "gates" / "fixtures_for_runner_negative_controls"


def run_runner(arguments):
  completed = subprocess.run([sys.executable, str(RUNNER)] + arguments, capture_output=True, text=True, timeout=120, cwd=str(PROJECT_ROOT))
  return completed.returncode, completed.stdout


def main():
  print("=== Phase 0 REGRESSION RUNNER test ===")
  results = {}

  print("[1/4] runner on the three fixtures ...")
  exit_code, output = run_runner(["--gates-directory", str(FIXTURES)])
  print("      " + output.replace("\n", "\n      ").rstrip())
  lines = output.splitlines()
  per_gate_lines = [line for line in lines if line.startswith(("PASS ", "FAIL ", "SKIP "))]
  if not (len(per_gate_lines) == 3):
    raise AssertionError(f"expected exactly 3 per-gate lines, got {len(per_gate_lines)}")
  verdict_by_name = {line.split()[1]: line.split()[0] for line in per_gate_lines}
  expected = {"gate_fixture_that_passes_properly.py": "PASS", "gate_fixture_that_raises_an_error.py": "FAIL",
              "gate_fixture_that_exits_zero_without_the_pass_line.py": "FAIL"}
  if not (verdict_by_name == expected):
    raise AssertionError(f"verdicts differ: {verdict_by_name} vs {expected}")
  reason_line = [line for line in per_gate_lines if "without_the_pass_line" in line][0]
  if not ("no line matching" in reason_line):
    raise AssertionError(f"the missing-PASS-line failure does not say why: {reason_line}")
  if not (any("TALLY: 1 passed, 2 failed, 0 skipped" in line for line in lines) and exit_code == 1):
    raise AssertionError(f"tally or exit code wrong: exit {exit_code}")
  results["fixtures"] = verdict_by_name
  print("      PASS")

  print("[2/4] runner on the good fixture alone exits 0 ...")
  with tempfile.TemporaryDirectory() as temporary_name:
    only_good = Path(temporary_name) / "only_good"
    only_good.mkdir()
    shutil.copy(FIXTURES / "gate_fixture_that_passes_properly.py", only_good)
    exit_code, output = run_runner(["--gates-directory", str(only_good)])
    print("      " + output.replace("\n", "\n      ").rstrip())
    if not (exit_code == 0 and "TALLY: 1 passed, 0 failed, 0 skipped" in output):
      raise AssertionError(f"good fixture alone should exit 0 with a clean tally; exit {exit_code}")
    print("      PASS")

    print("[3/4] a slow-tagged gate is skipped (and not counted as passed) unless --include-slow ...")
    manifest_path = only_good / "gate_manifest.json"
    manifest_path.write_text(json.dumps({"gates": {"gate_fixture_that_passes_properly.py": {"tags": ["slow"], "why_slow": "test"}}}))
    exit_code_skip, output_skip = run_runner(["--gates-directory", str(only_good)])
    exit_code_with, output_with = run_runner(["--gates-directory", str(only_good), "--include-slow"])
    print(f"      without --include-slow: {output_skip.strip().splitlines()[-1]}; with it: {output_with.strip().splitlines()[-1]}")
    if not ("SKIP  gate_fixture_that_passes_properly.py" in output_skip and "TALLY: 0 passed, 0 failed, 1 skipped" in output_skip
            and "TALLY: 1 passed, 0 failed, 0 skipped" in output_with):
      raise AssertionError("slow tag handling is wrong")
    print("      PASS")

    print("[4/4] an empty directory is refused ...")
    empty = Path(temporary_name) / "empty"
    empty.mkdir()
    exit_code_empty, output_empty = run_runner(["--gates-directory", str(empty)])
    print(f"      exit code {exit_code_empty}: {output_empty.strip()}")
    if not (exit_code_empty != 0):
      raise AssertionError("an empty suite must not exit 0")
    print("      PASS")

  toolchain.write_evidence_json("phase_h0_2_regression_runner", results)
  print()
  print("=== ALL PHASE 0 REGRESSION RUNNER CHECKS PASS ===")


if __name__ == "__main__":
  main()
