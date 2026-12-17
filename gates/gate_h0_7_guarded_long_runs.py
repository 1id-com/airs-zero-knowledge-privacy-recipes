"""Phase 0 gate H0.7 GUARDED LONG RUNS -- every failure mode of tools/guarded_long_run.py is provoked once and returns its own exit code.
RUN PRECONDITIONS: project virtualenv python. No network, no node.

Component under test: run_command_under_guardrails() in tools/guarded_long_run.py (the wrapper that protects the shared machine during
every long compile, setup and proof). Each case runs a real child process.

Checks (all GATED):
  1. success: a quick command -> exit 0 (guard) and 0 (command).
  2. command failure: a command that exits 3 -> guard exit 10, command exit code 3 recorded.
  3. wall-clock timeout: `sleep 30` with a 2 s limit -> exit 124 in under 10 s, and a grandchild process started by the command is gone too.
  4. stall: a process that uses no CPU for 2 s (limit) while the wall limit is 30 s -> exit 125 in under 12 s.
  5. memory cap: a process that holds about 300 MB with a 100 MB cap -> exit 126.
  6. single-instance lock: while one run holds the lock a second run with the same lock name returns 127 at once; after the first ends the
     lock can be taken again (exit 0).
  7. cannot start: a nonexistent executable -> exit 128.
  8. heartbeat: a 3.5 s busy command with a 1 s heartbeat interval prints at least 2 heartbeat lines.
  9. the seven exit codes 0, 10, 124, 125, 126, 127, 128 are pairwise different.

Artifact: evidence/phase_h0_7_guarded_long_runs.json
Approximate runtime: 40 seconds.
"""
import contextlib
import io
import os
import sys
import tempfile
import threading
import time
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "tools"))
import dev_toolchain as toolchain  # noqa: E402
from guarded_long_run import run_command_under_guardrails  # noqa: E402

PYTHON = sys.executable


def find_process_ids_with_command_line_containing(marker_text):
  found = []
  for entry in os.listdir("/proc"):
    if entry.isdigit() and int(entry) != os.getpid():
      try:
        with open(f"/proc/{entry}/cmdline", "rb") as cmdline_file:
          if marker_text.encode() in cmdline_file.read():
            found.append(int(entry))
      except OSError:
        continue
  return found


def main():
  print("=== Phase 0 GUARDED LONG RUNS test ===")
  observed_exit_codes = {}
  with tempfile.TemporaryDirectory() as temporary_name:
    output_directory = Path(temporary_name)

    def guarded(command, label, **keyword_arguments):
      return run_command_under_guardrails(command, label, PROJECT_ROOT, directory_for_captured_output_files=output_directory, **keyword_arguments)

    print("[1/9] success ...")
    result = guarded([PYTHON, "-c", "print('ok')"], "success")
    print(f"      guard exit {result.exit_code_of_the_guard}, command exit {result.exit_code_of_the_command}")
    if not (result.exit_code_of_the_guard == 0 and result.exit_code_of_the_command == 0):
      raise AssertionError("success case failed")
    observed_exit_codes["success"] = result.exit_code_of_the_guard
    print("      PASS")

    print("[2/9] command failure ...")
    result = guarded([PYTHON, "-c", "raise SystemExit(3)"], "command_failure")
    print(f"      guard exit {result.exit_code_of_the_guard}, command exit {result.exit_code_of_the_command}, mode {result.failure_mode_name}")
    if not (result.exit_code_of_the_guard == 10 and result.exit_code_of_the_command == 3):
      raise AssertionError("command failure case failed")
    observed_exit_codes["command_failure"] = result.exit_code_of_the_guard
    print("      PASS")

    print("[3/9] wall-clock timeout, and the grandchild is killed too ...")
    marker = "sleep 99.123"
    result = guarded(["sh", "-c", f"{marker} & wait"], "timeout", wall_clock_timeout_seconds=2.0, no_cpu_progress_stall_seconds=100.0)
    time.sleep(0.5)
    leftovers = find_process_ids_with_command_line_containing(marker)
    print(f"      guard exit {result.exit_code_of_the_guard} after {result.wall_clock_seconds:.1f} s; grandchild processes left: {leftovers}")
    if not (result.exit_code_of_the_guard == 124 and result.wall_clock_seconds < 10.0 and leftovers == []):
      raise AssertionError("timeout case failed")
    observed_exit_codes["timeout"] = result.exit_code_of_the_guard
    print("      PASS")

    print("[4/9] stall (no CPU progress) ...")
    result = guarded(["sleep", "30"], "stall", wall_clock_timeout_seconds=30.0, no_cpu_progress_stall_seconds=2.0)
    print(f"      guard exit {result.exit_code_of_the_guard} after {result.wall_clock_seconds:.1f} s")
    if not (result.exit_code_of_the_guard == 125 and result.wall_clock_seconds < 12.0):
      raise AssertionError("stall case failed")
    observed_exit_codes["stall"] = result.exit_code_of_the_guard
    print("      PASS")

    print("[5/9] memory cap ...")
    result = guarded([PYTHON, "-c", "import time; held = b'x' * (300 * 1024 * 1024); time.sleep(20)"], "memory",
                     wall_clock_timeout_seconds=30.0, no_cpu_progress_stall_seconds=100.0, maximum_resident_memory_megabytes=100)
    print(f"      guard exit {result.exit_code_of_the_guard} after {result.wall_clock_seconds:.1f} s, peak {result.peak_resident_memory_kilobytes // 1024} MB")
    if not (result.exit_code_of_the_guard == 126 and result.wall_clock_seconds < 15.0):
      raise AssertionError("memory case failed")
    observed_exit_codes["memory"] = result.exit_code_of_the_guard
    print("      PASS")

    print("[6/9] single-instance lock ...")
    first_result_holder = {}

    def run_first():
      first_result_holder["result"] = guarded(["sleep", "3"], "lock_first", single_instance_lock_name="gate_h0_7", no_cpu_progress_stall_seconds=100.0)

    first_thread = threading.Thread(target=run_first)
    first_thread.start()
    time.sleep(1.0)
    started = time.monotonic()
    second_result = guarded(["sleep", "1"], "lock_second", single_instance_lock_name="gate_h0_7")
    second_seconds = time.monotonic() - started
    first_thread.join()
    third_result = guarded([PYTHON, "-c", "print('after')"], "lock_third", single_instance_lock_name="gate_h0_7")
    print(f"      second run: exit {second_result.exit_code_of_the_guard} in {second_seconds:.2f} s; first run ended with {first_result_holder['result'].exit_code_of_the_guard}; "
          f"third run after release: exit {third_result.exit_code_of_the_guard}")
    if not (second_result.exit_code_of_the_guard == 127 and second_seconds < 1.0 and first_result_holder["result"].exit_code_of_the_guard == 0
            and third_result.exit_code_of_the_guard == 0):
      raise AssertionError("lock case failed")
    observed_exit_codes["lock"] = second_result.exit_code_of_the_guard
    print("      PASS")

    print("[7/9] cannot start ...")
    result = guarded(["/nonexistent/executable/for/the/gate"], "cannot_start")
    print(f"      guard exit {result.exit_code_of_the_guard}: {result.read_captured_standard_error_text().strip()[:100]}")
    if not (result.exit_code_of_the_guard == 128):
      raise AssertionError("cannot-start case failed")
    observed_exit_codes["cannot_start"] = result.exit_code_of_the_guard
    print("      PASS")

    print("[8/9] heartbeat ...")
    captured_heartbeats = io.StringIO()
    with contextlib.redirect_stderr(captured_heartbeats):
      guarded([PYTHON, "-c", "import time\nend = time.time() + 3.5\nwhile time.time() < end:\n  sum(range(10000))"], "heartbeat", heartbeat_interval_seconds=1.0)
    heartbeat_lines = [line for line in captured_heartbeats.getvalue().splitlines() if line.startswith("[guard:heartbeat]")]
    print(f"      heartbeat lines: {len(heartbeat_lines)}: {heartbeat_lines[:2]}")
    if not (len(heartbeat_lines) >= 2):
      raise AssertionError("fewer than 2 heartbeat lines")
    print("      PASS")

  print("[9/9] the exit codes are pairwise different ...")
  codes = list(observed_exit_codes.values())
  print(f"      observed: {observed_exit_codes}")
  if not (len(set(codes)) == len(codes) == 7 and sorted(codes) == [0, 10, 124, 125, 126, 127, 128]):
    raise AssertionError(f"exit codes are not the seven distinct expected ones: {observed_exit_codes}")
  print("      PASS")

  toolchain.write_evidence_json("phase_h0_7_guarded_long_runs", {"observed_exit_codes": observed_exit_codes, "heartbeat_lines_seen": len(heartbeat_lines)})
  print()
  print("=== ALL PHASE 0 GUARDED LONG RUNS CHECKS PASS ===")


if __name__ == "__main__":
  main()
