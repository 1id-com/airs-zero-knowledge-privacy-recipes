"""Phase 0 gate H0.2 REGRESSION RUNNER -- one PASS/FAIL line per gate, a final tally, and the runner catches broken gates.
RUN PRECONDITIONS: project virtualenv python. No network.

Component under test: tools/run_all_gates.py, driven only through its command line (as `make test` does).
Fixtures: gates/fixtures_for_runner_negative_controls/ (one good gate, one that raises, one that exits 0 without the PASS line).

Checks (all GATED):
  1. the runner on the fixture directory prints exactly one line per fixture: PASS for the good one, FAIL for the one that raised, FAIL for
     the one without the PASS line (with the reason), prints a tally of 1 passed, 2 failed, and exits with a NONZERO code. Under each FAIL line it prints the last lines of that gate's log
     (at most 40, each starting with four spaces and a bar, so that none counts as a verdict line), and nothing under a PASS line: the log of a continuous integration run holds only what the
     runner prints. A gate that prints 100 lines and then fails shows its last 40 lines and not the 60 before them.
  2. the runner on a directory holding only the good fixture prints PASS, a tally of 1 passed, 0 failed, and exits 0.
  3. a gate tagged slow in a manifest is SKIPPED (and counted as skipped, never as passed) unless --include-slow is given.
  4. a directory without gates is refused with a nonzero exit code (an empty suite must never look like success).
  5. needs_files (added in phase 8, because a checkout of the release has no proving keys of R8 and Level B and none of the records of the working tree): a gate whose manifest entry names a
     file that is absent is SKIPPED with the file named (also under --include-slow, and also when the gate would have failed: it is not run), counted as skipped and never as passed, and the
     tally says that gates were skipped for missing files; a hint to run `make parameters` is given when a missing file is under parameters/; the same gate runs and PASSES when the file is
     there, and a gate that fails still FAILS when its files are there (needs_files never hides a failure); a manifest whose needs_files is not a list of relative paths is refused with exit
     code 2 before any gate runs; `--list` shows the needs.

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

  print("[1/5] runner on the three fixtures ...")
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
  # The last lines of the log of a failed gate are printed under its FAIL line and under no other (the log of a continuous integration run holds only what the runner prints). Every printed
  # line starts with the prefix below, so it is never one of the per_gate_lines counted above.
  prefix_of_a_printed_line_of_the_log_of_a_failed_gate = "    | "

  def lines_that_the_runner_printed_under_the_verdict_line_of(gate_file_name, lines_of_the_output):
    index_of_the_verdict_line = next(index for index, line in enumerate(lines_of_the_output) if line.startswith(("PASS  ", "FAIL  ")) and line.split()[1] == gate_file_name)
    collected_lines = []
    for line in lines_of_the_output[index_of_the_verdict_line + 1:]:
      if not line.startswith(prefix_of_a_printed_line_of_the_log_of_a_failed_gate):
        break
      collected_lines.append(line)
    return collected_lines

  printed_under_the_gate_that_raised = lines_that_the_runner_printed_under_the_verdict_line_of("gate_fixture_that_raises_an_error.py", lines)
  printed_under_the_gate_without_the_pass_line = lines_that_the_runner_printed_under_the_verdict_line_of("gate_fixture_that_exits_zero_without_the_pass_line.py", lines)
  printed_under_the_gate_that_passed = lines_that_the_runner_printed_under_the_verdict_line_of("gate_fixture_that_passes_properly.py", lines)
  if not (printed_under_the_gate_that_passed == []):
    raise AssertionError(f"nothing may be printed under a PASS line, found {printed_under_the_gate_that_passed}")
  if not (len(printed_under_the_gate_that_raised) >= 2 and printed_under_the_gate_that_raised[0] == f"{prefix_of_a_printed_line_of_the_log_of_a_failed_gate}the last {len(printed_under_the_gate_that_raised) - 1} lines of the log of gate_fixture_that_raises_an_error.py:"
          and printed_under_the_gate_that_raised[-1] == f"{prefix_of_a_printed_line_of_the_log_of_a_failed_gate}AssertionError: fixture failure on purpose"):
    raise AssertionError(f"the end of the log of the gate that raised is not printed under its FAIL line: {printed_under_the_gate_that_raised}")
  if not (printed_under_the_gate_without_the_pass_line == [f"{prefix_of_a_printed_line_of_the_log_of_a_failed_gate}the last 1 lines of the log of gate_fixture_that_exits_zero_without_the_pass_line.py:",
                                                          f"{prefix_of_a_printed_line_of_the_log_of_a_failed_gate}fixture did some work but never printed the final line"]):
    raise AssertionError(f"the log of the gate without the PASS line is not printed under its FAIL line: {printed_under_the_gate_without_the_pass_line}")
  # a long log is cut to its last 40 lines: the lines printed are exactly the last 40 lines of the log file that the runner documents (build/gate_logs/<gate file name>.log), read here independently
  with tempfile.TemporaryDirectory() as temporary_name_for_the_directory_with_the_long_log:
    directory_with_the_gate_that_prints_a_hundred_lines = Path(temporary_name_for_the_directory_with_the_long_log)
    name_of_the_gate_that_prints_a_hundred_lines = "gate_that_prints_a_hundred_lines_and_then_raises.py"
    (directory_with_the_gate_that_prints_a_hundred_lines / name_of_the_gate_that_prints_a_hundred_lines).write_text(
      "for number in range(1, 101):\n  print(f'line {number} of the log')\nraise AssertionError('the end of a long log')\n")
    exit_code_of_the_run_with_the_long_log, output_of_the_run_with_the_long_log = run_runner(["--gates-directory", str(directory_with_the_gate_that_prints_a_hundred_lines)])
    log_file_text_of_the_gate_that_prints_a_hundred_lines = (PROJECT_ROOT / "build" / "gate_logs" / f"{name_of_the_gate_that_prints_a_hundred_lines}.log").read_text(errors="replace")
    printed_under_the_gate_with_the_long_log = lines_that_the_runner_printed_under_the_verdict_line_of(name_of_the_gate_that_prints_a_hundred_lines, output_of_the_run_with_the_long_log.splitlines())
    expected_printed_lines = ([f"{prefix_of_a_printed_line_of_the_log_of_a_failed_gate}the last 40 lines of the log of {name_of_the_gate_that_prints_a_hundred_lines}:"]
                              + [f"{prefix_of_a_printed_line_of_the_log_of_a_failed_gate}{line}" for line in log_file_text_of_the_gate_that_prints_a_hundred_lines.splitlines()[-40:]])
    if not (exit_code_of_the_run_with_the_long_log == 1 and len(log_file_text_of_the_gate_that_prints_a_hundred_lines.splitlines()) >= 100 and printed_under_the_gate_with_the_long_log == expected_printed_lines
            and f"{prefix_of_a_printed_line_of_the_log_of_a_failed_gate}line 100 of the log" in printed_under_the_gate_with_the_long_log
            and f"{prefix_of_a_printed_line_of_the_log_of_a_failed_gate}line 1 of the log" not in printed_under_the_gate_with_the_long_log):
      raise AssertionError(f"a long log is not cut to its last 40 lines: exit {exit_code_of_the_run_with_the_long_log}, printed {len(printed_under_the_gate_with_the_long_log)} lines")
  results["last_lines_of_the_log_of_a_failed_gate_printed_under_its_fail_line"] = {"gate_that_raised": printed_under_the_gate_that_raised, "gate_without_the_pass_line": printed_under_the_gate_without_the_pass_line,
                                                                                    "lines_printed_for_a_log_of_more_than_100_lines": len(printed_under_the_gate_with_the_long_log) - 1}
  print("      the end of the log of each failed gate is printed under its FAIL line, nothing under a PASS line, a long log is cut to its last 40 lines")
  print("      PASS")

  print("[2/5] runner on the good fixture alone exits 0 ...")
  with tempfile.TemporaryDirectory() as temporary_name:
    only_good = Path(temporary_name) / "only_good"
    only_good.mkdir()
    shutil.copy(FIXTURES / "gate_fixture_that_passes_properly.py", only_good)
    exit_code, output = run_runner(["--gates-directory", str(only_good)])
    print("      " + output.replace("\n", "\n      ").rstrip())
    if not (exit_code == 0 and "TALLY: 1 passed, 0 failed, 0 skipped" in output):
      raise AssertionError(f"good fixture alone should exit 0 with a clean tally; exit {exit_code}")
    print("      PASS")

    print("[3/5] a slow-tagged gate is skipped (and not counted as passed) unless --include-slow ...")
    manifest_path = only_good / "gate_manifest.json"
    manifest_path.write_text(json.dumps({"gates": {"gate_fixture_that_passes_properly.py": {"tags": ["slow"], "why_slow": "test"}}}))
    exit_code_skip, output_skip = run_runner(["--gates-directory", str(only_good)])
    exit_code_with, output_with = run_runner(["--gates-directory", str(only_good), "--include-slow"])
    print(f"      without --include-slow: {output_skip.strip().splitlines()[-1]}; with it: {output_with.strip().splitlines()[-1]}")
    if not ("SKIP  gate_fixture_that_passes_properly.py" in output_skip and "TALLY: 0 passed, 0 failed, 1 skipped" in output_skip
            and "TALLY: 1 passed, 0 failed, 0 skipped" in output_with):
      raise AssertionError("slow tag handling is wrong")
    print("      PASS")

    print("[4/5] an empty directory is refused ...")
    empty = Path(temporary_name) / "empty"
    empty.mkdir()
    exit_code_empty, output_empty = run_runner(["--gates-directory", str(empty)])
    print(f"      exit code {exit_code_empty}: {output_empty.strip()}")
    if not (exit_code_empty != 0):
      raise AssertionError("an empty suite must not exit 0")
    print("      PASS")

  print("[5/5] needs_files: skipped with the files named when one is absent, run when all are there, never hiding a failure ...")
  with tempfile.TemporaryDirectory() as temporary_name:
    directory_with_the_good_gate = Path(temporary_name) / "good_gate_with_needs"
    directory_with_the_good_gate.mkdir()
    shutil.copy(FIXTURES / "gate_fixture_that_passes_properly.py", directory_with_the_good_gate)
    directory_with_the_raising_gate = Path(temporary_name) / "raising_gate_with_needs"
    directory_with_the_raising_gate.mkdir()
    shutil.copy(FIXTURES / "gate_fixture_that_raises_an_error.py", directory_with_the_raising_gate)
    name_of_a_file_that_is_absent = "build/a_file_that_does_not_exist_for_gate_h0_2.txt"
    name_of_a_file_that_is_present = "Makefile"
    if (PROJECT_ROOT / name_of_a_file_that_is_absent).exists() or not (PROJECT_ROOT / name_of_a_file_that_is_present).exists():
      raise AssertionError("the premises of check 5 do not hold: the absent file is present or the present file is absent")

    def write_manifest_naming(directory, gate_file_name, needs_value, extra_tags=()):
      entry = {"needs_files": needs_value}
      if extra_tags:
        entry["tags"] = list(extra_tags)
        entry["why_slow"] = "test"
      (directory / "gate_manifest.json").write_text(json.dumps({"gates": {gate_file_name: entry}}))

    # (a) an absent file: skipped, named, counted as skipped; also under --include-slow; the tally says it
    good_gate_name = "gate_fixture_that_passes_properly.py"
    write_manifest_naming(directory_with_the_good_gate, good_gate_name, [name_of_a_file_that_is_absent])
    for extra_arguments in ([], ["--include-slow"]):
      exit_code_missing, output_missing = run_runner(["--gates-directory", str(directory_with_the_good_gate)] + extra_arguments)
      if not (exit_code_missing == 0 and f"SKIP  {good_gate_name}  (needs files that are not in this checkout: {name_of_a_file_that_is_absent})" in output_missing
              and "TALLY: 0 passed, 0 failed, 1 skipped" in output_missing and "OF THE SKIPPED, 1 gates did not run because files are missing" in output_missing):
        raise AssertionError(f"a gate whose needed file is absent should be skipped with the file named (arguments {extra_arguments}); exit {exit_code_missing}: {output_missing}")
    print("      a gate whose file is absent is skipped, the file is named, the tally counts it as skipped (also with --include-slow)")
    # (b) a file under parameters/ that is absent: the hint is given
    write_manifest_naming(directory_with_the_good_gate, good_gate_name, ["parameters/no_such_circuit/no_such_circuit.zkey"])
    _, output_with_hint = run_runner(["--gates-directory", str(directory_with_the_good_gate)])
    if not ("parameters/no_such_circuit/no_such_circuit.zkey; the proving files are fetched by `make parameters`" in output_with_hint):
      raise AssertionError(f"a missing file under parameters/ should come with the hint to run make parameters: {output_with_hint}")
    print("      a missing file under parameters/ comes with the hint to run `make parameters`")
    # (c) the file is there: the gate runs and passes
    write_manifest_naming(directory_with_the_good_gate, good_gate_name, [name_of_a_file_that_is_present])
    exit_code_present, output_present = run_runner(["--gates-directory", str(directory_with_the_good_gate)])
    if not (exit_code_present == 0 and "TALLY: 1 passed, 0 failed, 0 skipped" in output_present and "OF THE SKIPPED" not in output_present):
      raise AssertionError(f"a gate whose needed file is there should run and pass: exit {exit_code_present}: {output_present}")
    print("      the same gate runs and passes when its file is there")
    # (d) the file is there and the gate fails: FAIL; the file is absent and the gate would fail: skipped, not run
    raising_gate_name = "gate_fixture_that_raises_an_error.py"
    write_manifest_naming(directory_with_the_raising_gate, raising_gate_name, [name_of_a_file_that_is_present])
    exit_code_failing, output_failing = run_runner(["--gates-directory", str(directory_with_the_raising_gate)])
    if not (exit_code_failing == 1 and f"FAIL  {raising_gate_name}" in output_failing and "TALLY: 0 passed, 1 failed, 0 skipped" in output_failing):
      raise AssertionError(f"needs_files must never hide a failure: exit {exit_code_failing}: {output_failing}")
    write_manifest_naming(directory_with_the_raising_gate, raising_gate_name, [name_of_a_file_that_is_absent])
    exit_code_not_run, output_not_run = run_runner(["--gates-directory", str(directory_with_the_raising_gate)])
    if not (exit_code_not_run == 0 and f"SKIP  {raising_gate_name}" in output_not_run and "FAIL" not in output_not_run):
      raise AssertionError(f"a gate whose file is absent must not be run, even if it would fail: exit {exit_code_not_run}: {output_not_run}")
    print("      a failing gate still FAILS when its files are there, and is not run when one is absent")
    # (e) a malformed list is refused before any gate runs
    for malformed_value, description in ((name_of_a_file_that_is_present, "a string instead of a list"), (["/etc/passwd"], "an absolute path"), ([""], "an empty path"), ([3], "a number")):
      write_manifest_naming(directory_with_the_good_gate, good_gate_name, malformed_value)
      exit_code_malformed, output_malformed = run_runner(["--gates-directory", str(directory_with_the_good_gate)])
      if not (exit_code_malformed == 2 and "MANIFEST ERROR" in output_malformed and "PASS " not in output_malformed):
        raise AssertionError(f"{description} as needs_files should be refused with exit code 2 before any gate runs: exit {exit_code_malformed}: {output_malformed}")
    print("      a needs_files that is not a list of relative paths is refused with exit code 2 before any gate runs")
    # (f) --list shows the needs
    write_manifest_naming(directory_with_the_good_gate, good_gate_name, [name_of_a_file_that_is_absent])
    exit_code_list, output_list = run_runner(["--gates-directory", str(directory_with_the_good_gate), "--list"])
    if not (exit_code_list == 0 and f"needs_files=['{name_of_a_file_that_is_absent}']" in output_list):
      raise AssertionError(f"--list should show the needs: exit {exit_code_list}: {output_list}")
    print("      --list shows the needs")
    results["needs_files_cases"] = ["absent (also with --include-slow)", "hint for parameters/", "present", "failing gate still fails", "absent and failing gate not run", "four malformed lists refused", "--list"]
    print("      PASS")

  toolchain.write_evidence_json("phase_h0_2_regression_runner", results)
  print()
  print("=== ALL PHASE 0 REGRESSION RUNNER CHECKS PASS ===")


if __name__ == "__main__":
  main()
