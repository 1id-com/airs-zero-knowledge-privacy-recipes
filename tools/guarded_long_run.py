"""Run one command under the guardrails of methodology document 11 (shared, busy machine).

Guardrails: heartbeat lines, wall-clock watchdog, stall detector (no CPU-time progress), resident-memory cap,
single-instance lock, and a DISTINCT exit code per failure mode so a later agent can diagnose from the code alone.
The command's own stdout and stderr go to files (never into memory), its peak resident memory is measured with
wait4, and nothing about its arguments is printed except what the caller passes as `human_readable_label`
(callers must never put secrets into that label or into the command line).

Used as a library by gates and tools, and as a command line:
  python tools/guarded_long_run.py --label NAME --timeout 600 --max-rss-mb 12000 --lock NAME -- COMMAND ARGS...

This file is development tooling, not part of the released library.
"""
from __future__ import annotations

import argparse
import dataclasses
import fcntl
import os
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Dict, List, Optional

EXIT_CODE_THE_COMMAND_COMPLETED_AND_RETURNED_ZERO = 0
EXIT_CODE_THE_COMMAND_RAN_BUT_RETURNED_A_NONZERO_STATUS = 10
EXIT_CODE_WALL_CLOCK_TIMEOUT_EXPIRED_AND_COMMAND_WAS_KILLED = 124
EXIT_CODE_NO_CPU_TIME_PROGRESS_FOR_TOO_LONG_AND_COMMAND_WAS_KILLED = 125
EXIT_CODE_RESIDENT_MEMORY_CAP_EXCEEDED_AND_COMMAND_WAS_KILLED = 126
EXIT_CODE_ANOTHER_INSTANCE_HOLDS_THE_SINGLE_INSTANCE_LOCK = 127
EXIT_CODE_THE_COMMAND_COULD_NOT_BE_STARTED = 128


@dataclasses.dataclass
class GuardedRunResult:
  exit_code_of_the_guard: int
  exit_code_of_the_command: Optional[int]
  failure_mode_name: str
  wall_clock_seconds: float
  peak_resident_memory_kilobytes: int
  cpu_seconds_used_by_the_command: float
  path_of_the_captured_standard_output_file: str
  path_of_the_captured_standard_error_file: str

  def read_captured_standard_output_text(self) -> str:
    return Path(self.path_of_the_captured_standard_output_file).read_text(errors="replace")

  def read_captured_standard_error_text(self) -> str:
    return Path(self.path_of_the_captured_standard_error_file).read_text(errors="replace")


def read_resident_memory_kilobytes_of_process(process_identifier: int) -> int:
  try:
    with open(f"/proc/{process_identifier}/status", "r") as status_file:
      for line in status_file:
        if line.startswith("VmRSS:"):
          return int(line.split()[1])
  except OSError:
    return 0
  return 0


def read_cpu_seconds_used_by_process_including_reaped_children(process_identifier: int) -> float:
  try:
    with open(f"/proc/{process_identifier}/stat", "r") as stat_file:
      fields_after_the_command_name = stat_file.read().rsplit(")", 1)[1].split()
    ticks_per_second = os.sysconf(os.sysconf_names["SC_CLK_TCK"])
    # fields 14..17 of /proc/PID/stat: utime, stime, cutime, cstime (index 11..14 after the command name)
    return sum(int(fields_after_the_command_name[index]) for index in range(11, 15)) / ticks_per_second
  except (OSError, IndexError, ValueError):
    return 0.0


def kill_process_group_politely_then_forcefully(process_group_identifier: int) -> None:
  for signal_number, grace_seconds in ((signal.SIGTERM, 3.0), (signal.SIGKILL, 0.0)):
    try:
      os.killpg(process_group_identifier, signal_number)
    except ProcessLookupError:
      return
    time.sleep(grace_seconds)


def run_command_under_guardrails(
    command_argument_list: List[str],
    human_readable_label: str,
    working_directory: Path,
    extra_environment_variables: Optional[Dict[str, str]] = None,
    wall_clock_timeout_seconds: float = 600.0,
    no_cpu_progress_stall_seconds: float = 120.0,
    maximum_resident_memory_megabytes: int = 12000,
    heartbeat_interval_seconds: float = 30.0,
    single_instance_lock_name: Optional[str] = None,
    directory_for_captured_output_files: Optional[Path] = None,
    input_bytes_for_standard_input: Optional[bytes] = None) -> GuardedRunResult:
  output_directory = directory_for_captured_output_files or (working_directory / "build" / "guarded_runs")
  output_directory.mkdir(parents=True, exist_ok=True)
  safe_label = "".join(character if character.isalnum() or character in "._-" else "_" for character in human_readable_label)
  stamp = f"{int(time.time() * 1000)}_{os.getpid()}"
  standard_output_path = output_directory / f"{safe_label}_{stamp}.stdout.txt"
  standard_error_path = output_directory / f"{safe_label}_{stamp}.stderr.txt"

  lock_file_handle = None
  if single_instance_lock_name is not None:
    lock_path = output_directory / f"{single_instance_lock_name}.lock"
    lock_file_handle = open(lock_path, "w")
    try:
      fcntl.flock(lock_file_handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
      lock_file_handle.close()
      return GuardedRunResult(
        EXIT_CODE_ANOTHER_INSTANCE_HOLDS_THE_SINGLE_INSTANCE_LOCK, None, "another_instance_holds_lock", 0.0, 0, 0.0,
        str(standard_output_path), str(standard_error_path))

  environment = dict(os.environ)
  if extra_environment_variables:
    environment.update(extra_environment_variables)

  started_at = time.monotonic()
  try:
    with open(standard_output_path, "wb") as standard_output_file, open(standard_error_path, "wb") as standard_error_file:
      child = subprocess.Popen(
        command_argument_list, cwd=str(working_directory), env=environment,
        stdin=subprocess.PIPE if input_bytes_for_standard_input is not None else subprocess.DEVNULL,
        stdout=standard_output_file, stderr=standard_error_file, start_new_session=True)
  except OSError as start_error:
    if lock_file_handle is not None:
      lock_file_handle.close()
    standard_error_path.write_text(f"could not start command: {start_error}\n")
    return GuardedRunResult(
      EXIT_CODE_THE_COMMAND_COULD_NOT_BE_STARTED, None, "command_could_not_be_started", 0.0, 0, 0.0,
      str(standard_output_path), str(standard_error_path))

  if input_bytes_for_standard_input is not None:
    try:
      child.stdin.write(input_bytes_for_standard_input)
      child.stdin.close()
    except BrokenPipeError:
      pass

  failure_mode_name = "completed"
  guard_exit_code = EXIT_CODE_THE_COMMAND_COMPLETED_AND_RETURNED_ZERO
  peak_resident_memory_kilobytes = 0
  last_heartbeat_at = started_at
  last_cpu_seconds_seen = 0.0
  last_time_cpu_progress_was_seen = started_at
  command_exit_code: Optional[int] = None
  cpu_seconds_used = 0.0

  while True:
    finished_process_identifier, wait_status, resource_usage = os.wait4(child.pid, os.WNOHANG)
    now = time.monotonic()
    if finished_process_identifier != 0:
      command_exit_code = os.waitstatus_to_exitcode(wait_status)
      peak_resident_memory_kilobytes = max(peak_resident_memory_kilobytes, int(resource_usage.ru_maxrss))
      cpu_seconds_used = resource_usage.ru_utime + resource_usage.ru_stime
      break
    resident_kilobytes = read_resident_memory_kilobytes_of_process(child.pid)
    peak_resident_memory_kilobytes = max(peak_resident_memory_kilobytes, resident_kilobytes)
    cpu_seconds_now = read_cpu_seconds_used_by_process_including_reaped_children(child.pid)
    if cpu_seconds_now > last_cpu_seconds_seen + 0.05:
      last_cpu_seconds_seen = cpu_seconds_now
      last_time_cpu_progress_was_seen = now
    if now - last_heartbeat_at >= heartbeat_interval_seconds:
      print(f"[guard:{human_readable_label}] t={now - started_at:.0f}s rss={resident_kilobytes // 1024}MB cpu={cpu_seconds_now:.0f}s",
            file=sys.stderr, flush=True)
      last_heartbeat_at = now
    if now - started_at > wall_clock_timeout_seconds:
      failure_mode_name = "wall_clock_timeout"
      guard_exit_code = EXIT_CODE_WALL_CLOCK_TIMEOUT_EXPIRED_AND_COMMAND_WAS_KILLED
    elif now - last_time_cpu_progress_was_seen > no_cpu_progress_stall_seconds:
      failure_mode_name = "stalled_no_cpu_progress"
      guard_exit_code = EXIT_CODE_NO_CPU_TIME_PROGRESS_FOR_TOO_LONG_AND_COMMAND_WAS_KILLED
    elif resident_kilobytes > maximum_resident_memory_megabytes * 1024:
      failure_mode_name = "resident_memory_cap_exceeded"
      guard_exit_code = EXIT_CODE_RESIDENT_MEMORY_CAP_EXCEEDED_AND_COMMAND_WAS_KILLED
    if guard_exit_code != EXIT_CODE_THE_COMMAND_COMPLETED_AND_RETURNED_ZERO:
      kill_process_group_politely_then_forcefully(child.pid)
      try:
        _, wait_status, resource_usage = os.wait4(child.pid, 0)
        peak_resident_memory_kilobytes = max(peak_resident_memory_kilobytes, int(resource_usage.ru_maxrss))
        cpu_seconds_used = resource_usage.ru_utime + resource_usage.ru_stime
      except ChildProcessError:
        pass
      break
    time.sleep(0.2)

  if lock_file_handle is not None:
    lock_file_handle.close()
  if guard_exit_code == EXIT_CODE_THE_COMMAND_COMPLETED_AND_RETURNED_ZERO and command_exit_code != 0:
    guard_exit_code = EXIT_CODE_THE_COMMAND_RAN_BUT_RETURNED_A_NONZERO_STATUS
    failure_mode_name = "command_returned_nonzero_status"
  return GuardedRunResult(
    guard_exit_code, command_exit_code, failure_mode_name, time.monotonic() - started_at,
    peak_resident_memory_kilobytes, cpu_seconds_used, str(standard_output_path), str(standard_error_path))


def main() -> int:
  parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
  parser.add_argument("--label", required=True)
  parser.add_argument("--timeout", type=float, default=600.0)
  parser.add_argument("--stall", type=float, default=120.0)
  parser.add_argument("--max-rss-mb", type=int, default=12000)
  parser.add_argument("--lock", default=None)
  parser.add_argument("command", nargs=argparse.REMAINDER)
  arguments = parser.parse_args()
  command = arguments.command[1:] if arguments.command and arguments.command[0] == "--" else arguments.command
  if not command:
    parser.error("no command given after --")
  result = run_command_under_guardrails(
    command, arguments.label, Path.cwd(), wall_clock_timeout_seconds=arguments.timeout,
    no_cpu_progress_stall_seconds=arguments.stall, maximum_resident_memory_megabytes=arguments.max_rss_mb,
    single_instance_lock_name=arguments.lock)
  sys.stdout.write(result.read_captured_standard_output_text())
  sys.stderr.write(result.read_captured_standard_error_text())
  print(f"[guard:{arguments.label}] {result.failure_mode_name} exit={result.exit_code_of_the_guard} "
        f"wall={result.wall_clock_seconds:.1f}s peak_rss={result.peak_resident_memory_kilobytes // 1024}MB", file=sys.stderr)
  return result.exit_code_of_the_guard


if __name__ == "__main__":
  sys.exit(main())
