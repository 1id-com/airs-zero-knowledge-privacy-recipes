"""Phase 0 gate H0.3 FAIL-CLOSED GATE FILES -- no gate in gates/ can pass by being unfinished, gutted or by swallowing failures.
RUN PRECONDITIONS: project virtualenv python. No network.

Component under test: tools/check_gate_files_are_fail_closed.py, driven through its command line.

Checks (all GATED):
  1. negative controls: for each rule, a planted gate file that breaks exactly that rule is detected by that rule, and the checker exits 1.
     (The planted text is assembled from pieces so that this file itself does not trip the checker.)
  2. positive control: a clean planted gate passes (exit 0).
  3. an empty directory is refused (exit 2).
  4. the real gates/ directory has no violation (exit 0), and at least 8 gate files were checked (so the check is not vacuous).

Artifact: evidence/phase_h0_3_fail_closed_gate_files.json
Approximate runtime: 2 seconds.
"""
import subprocess
import sys
import tempfile
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "tools"))
import dev_toolchain as toolchain  # noqa: E402

CHECKER = PROJECT_ROOT / "tools" / "check_gate_files_are_fail_closed.py"
FINAL_LINE = 'print("=== ALL PLANTED CHECKS ' + 'PASS ===")\n'
PLANTED_GATES = {
  "bare_assert_statement": "ass" + "ert 1 == 1\n" + FINAL_LINE,
  "unfinished_placeholder_raise": "raise NotImplemented" + "Error('later')\n" + FINAL_LINE,
  "placeholder_marker_text": 'text = "<place' + 'holder>"\n' + FINAL_LINE,
  "swallowed_failure": "try:\n  pass\nexcept Exce" + "ption:\n  pass\n" + FINAL_LINE,
  "no_final_pass_line": "print('does work')\n",
}
CLEAN_GATE = "if 1 + 1 != 2:\n  raise AssertionError('arithmetic')\n" + FINAL_LINE


def run_checker(directory):
  completed = subprocess.run([sys.executable, str(CHECKER), str(directory)], capture_output=True, text=True, timeout=60)
  return completed.returncode, completed.stdout


def main():
  print("=== Phase 0 FAIL-CLOSED GATE FILES test ===")
  print("[1/4] negative controls: each planted violation is detected by its own rule ...")
  with tempfile.TemporaryDirectory() as temporary_name:
    for rule_name, planted_source in PLANTED_GATES.items():
      directory = Path(temporary_name) / rule_name
      directory.mkdir()
      (directory / "gate_planted.py").write_text(planted_source)
      exit_code, output = run_checker(directory)
      detected = f" {rule_name}:" in output
      print(f"      {rule_name}: exit {exit_code}, rule reported: {detected}")
      if not (exit_code == 1 and detected):
        raise AssertionError(f"planted violation {rule_name} was not detected: exit {exit_code}, output {output}")
    print("      PASS")

    print("[2/4] positive control: a clean gate passes ...")
    clean_directory = Path(temporary_name) / "clean"
    clean_directory.mkdir()
    (clean_directory / "gate_clean.py").write_text(CLEAN_GATE)
    exit_code, output = run_checker(clean_directory)
    print(f"      exit {exit_code}: {output.strip()}")
    if not (exit_code == 0):
      raise AssertionError(f"clean gate flagged: {output}")
    print("      PASS")

    print("[3/4] an empty directory is refused ...")
    empty_directory = Path(temporary_name) / "empty"
    empty_directory.mkdir()
    exit_code, output = run_checker(empty_directory)
    print(f"      exit {exit_code}: {output.strip()}")
    if not (exit_code == 2):
      raise AssertionError("an empty directory must give exit code 2")
    print("      PASS")

  print("[4/4] the real gates/ directory is clean and the check is not vacuous ...")
  exit_code, output = run_checker(PROJECT_ROOT / "gates")
  print("      " + output.strip().replace("\n", "\n      "))
  checked_count = int(output.strip().splitlines()[-1].split()[1])
  if not (exit_code == 0 and checked_count >= 8):
    raise AssertionError(f"real gates directory: exit {exit_code}, files checked {checked_count}")
  print("      PASS")

  toolchain.write_evidence_json("phase_h0_3_fail_closed_gate_files", {"gate_files_checked": checked_count, "planted_rules_detected": list(PLANTED_GATES)})
  print()
  print("=== ALL PHASE 0 FAIL-CLOSED GATE FILES CHECKS PASS ===")


if __name__ == "__main__":
  main()
