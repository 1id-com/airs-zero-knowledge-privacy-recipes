"""THE FINAL VALIDATION QUEUE (gate C8.10 of PHASE_GATES.md; DECISIONS F60): runs, on the final tree and after the last edit of any file, every gate of the manifest (the slow ones too) and every
mutation entry of every phase tool, a few at a time, and says which of them passed. It replaces the two runners that milestone 5 used (they were typed into a shell and not saved).

WHY A TOOL. A planted-defect record (evidence/phase_*_gate_mutation_checks.json) describes the files of the project as they were when its run started, and any edit of python/ tools/ recipes/ javascript/
spec/ circuits/ or of the gate under test afterwards makes it NOT CURRENT (tools/report_which_mutation_evidence_still_describes_the_current_files.py). So the records are made ONCE, in one queue, after the
last edit, and the queue must be able to be stopped, looked at and started again without repeating what has passed (milestone 5 lost 33 minutes of mutation runs to one edited comment).

WHAT IT RUNS (`--plan` prints the whole table and runs nothing). Every job is one command of its own with a log file of its own in the logs directory.
  stage 0   `--check-the-mutation-texts-only` of the phase tools that have it (every old text of every planted defect appears once in its file, every mutated file still compiles): seconds
  stage 1   POOL "mutation": every entry of every tools/mutation_checks_of_the_phase_N_gates.py (found by loading the tool, so a new entry cannot be forgotten) and the four circuit tools; POOL "regression":
            every gate that the manifest tags slow, one job each, and the gates that are not slow as one job (and, last, under Python 3.9: see stage 4)
  stage 2   the two entries of gate C8.9 (its table is derived from the evidence that stage 1 wrote, so they run on a stable evidence/)
  stage 3   the entry of gate C8.2 (its README numbers are recomputed from the mutation records that exist, so it runs when no other record is being written)
  --- the queue stops here unless --run-the-final-steps is given: THE TWO NUMBERS OF THE README ("More than N of the gates are themselves tested", "more than M planted defects so far") must be set
      by hand, from what the records say now (the C8.2 gate says what it counts), BEFORE the final steps; they are checked by gate C8.2 in step 6 ---
  stage 4   Python 3.9 on the gates that are not slow  (it overwrites some evidence files with 3.9 results, so it comes before the next steps)
  stage 5   the contract status table of C8.9 written again (it is derived from the evidence)
  stage 6   the gates that are not slow again, under Python 3.12 (restores the evidence to the 3.12 results; gate C8.9 then compares the table with the tool's output)
  stage 7   the currency report (every record must say CURRENT, except the three that have no record of file hashes)
  stage 8   the dry run of the release tool (0 secret findings)

A job PASSES when its command exits with status 0 AND its log holds the line that its kind of job prints on success (the machinery of the phase tools prints "=== ALL n MUTATIONS WERE CAUGHT BY GATE X ...",
a circuit tool prints "all n planted circuit defects were caught as expected", the manifest runner prints "TALLY: n passed, 0 failed, m skipped" and for one slow gate exactly "1 passed, 0 failed, 0 skipped").
A job that exits with status 0 without that line FAILS ("the success line is missing"): a gate that was skipped is not a gate that passed.

LIMITS THAT IT KEEPS. At most --mutation-jobs-at-once (default 11) mutation jobs and --regression-jobs-at-once (default 3) regression jobs run at the same time; a job starts only when the machine has
--minimum-available-memory-megabytes (default 12000) available, and at most one job is started every 20 seconds. Jobs of one EXCLUSIVE GROUP never run together, not even from two runs of this tool
(a lock file of the logs directory): the five entries of gate C8.4 and the gate C8.4 itself share one scratch folder. A job has a time limit (the manifest's `timeout_seconds` for a gate, otherwise 6 hours);
when it is reached, the job's own process group is ended and the job FAILS.

WHAT IT NEVER DOES. It never kills a process that it did not start; it never edits a file of the project; it never runs git, `make`, `npm` or a network command itself (the jobs may: gate C8.5A and gate H0.1
build in a clean copy); it never prints an environment variable. It writes only into the logs directory (default build/final_validation_of_phase_8/).

RESUMING. Each finished job leaves <name>.result.json in the logs directory. A job whose result says PASSED is not run again; a job that FAILED is run again only when --again-failed or --again NAME is given;
a job that was started but has no result (the tool was killed) is run again, unless its process is still alive (then the tool refuses to start, and says which process).

Usage:  .venv312/bin/python tools/run_the_final_validation_queue_of_the_gates_and_the_mutation_entries.py --plan
        .venv312/bin/python tools/run_the_final_validation_queue_of_the_gates_and_the_mutation_entries.py --run [--run-the-final-steps] [--again-failed] [--again NAME ...]
                                                                                                            [--logs-directory DIR] [--draft-xml-path FILE]
                                                                                                            [--mutation-jobs-at-once N] [--regression-jobs-at-once N] [--minimum-available-memory-megabytes N]
                                                                                                            [--seconds-between-two-starts S] [--seconds-between-two-looks S] [--jobs-file FILE]
        .venv312/bin/python tools/run_the_final_validation_queue_of_the_gates_and_the_mutation_entries.py --plan-as-json     (the plan as one JSON list, which the gate of this tool reads; it runs nothing)
        (--jobs-file and the two --seconds-between options exist for the gate of this tool, which plants small jobs of its own; the project's real queue uses the defaults.
         --print-the-entry-names-of-one-phase-tool TOOL_FILE_NAME is INTERNAL: the tool calls itself with it to find the entries of one phase tool.)
        (one runner at a time for one logs directory: a second one is refused; stop the runner with SIGINT or SIGTERM: it ends the jobs that it started and they run again next time)
Exit status: 0 every job of the stages that were run passed; 1 at least one failed or could not run; 2 a usage problem or a precondition that is missing (named).
"""
from __future__ import annotations

import argparse
import fcntl
import json
import os
import re
import runpy
import signal
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, IO, List, NamedTuple, Optional, Set, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent
TOOLS_DIRECTORY = PROJECT_ROOT / "tools"
PYTHON_3_12 = PROJECT_ROOT / ".venv312" / "bin" / "python"
PYTHON_3_9 = PROJECT_ROOT / ".venv39" / "bin" / "python"
DEFAULT_LOGS_DIRECTORY = PROJECT_ROOT / "build" / "final_validation_of_phase_8"
DEFAULT_SECONDS_ALLOWED_FOR_ONE_JOB = 6 * 3600
SECONDS_THAT_THE_BACKSTOP_OF_A_JOB_IS_LATER_THAN_THE_LIMIT_OF_ITS_GATE = 300
SECONDS_BETWEEN_TWO_LOOKS_AT_THE_RUNNING_JOBS = 5
SECONDS_BETWEEN_TWO_STARTS_OF_JOBS = 20
FIRST_STAGE_OF_THE_FINAL_STEPS = 4

NAME_OF_THE_ENTRY_THAT_COUNTS_THE_OTHER_RECORDS = "c8_2_gate"
NAMES_OF_THE_ENTRIES_THAT_READ_THE_EVIDENCE_OF_ALL_THE_OTHER_GATES = ("c8_9_tool", "c8_9_gate_oracles")
NAME_OF_THE_EXCLUSIVE_GROUP_OF_THE_BROWSER_TEST = "the_scratch_folder_of_gate_c8_4"
PREFIX_OF_THE_ENTRY_NAMES_THAT_SHARE_THE_SCRATCH_FOLDER_OF_GATE_C8_4 = "c8_4_"
PREFIX_OF_THE_FILE_NAME_OF_GATE_C8_4 = "gate_c8_4_"

# the pattern that the last lines of a log must hold, for each kind of job
PATTERN_OF_THE_SUCCESS_LINE_OF_A_MUTATION_ENTRY = re.compile(r"^=== ALL \d+ MUTATIONS WERE CAUGHT BY GATE \S+ \(CHECKS 1-\d+\) ===$", re.MULTILINE)
PATTERN_OF_THE_SUCCESS_LINE_OF_A_CIRCUIT_TOOL = re.compile(r"^all \d+ planted circuit defects were caught as expected; wrote ", re.MULTILINE)
PATTERN_OF_THE_SUCCESS_LINE_OF_ONE_SLOW_GATE = re.compile(r"^TALLY: 1 passed, 0 failed, 0 skipped ", re.MULTILINE)
PATTERN_OF_THE_SUCCESS_LINE_OF_THE_GATES_THAT_ARE_NOT_SLOW = re.compile(r"^TALLY: [1-9]\d* passed, 0 failed, \d+ skipped ", re.MULTILINE)
PATTERN_OF_THE_SUCCESS_LINE_OF_THE_TEXTS_ONLY_CHECK = re.compile(r"^\d+ mutations in \d+ entries looked at; 0 problems$", re.MULTILINE)
PATTERN_OF_THE_SUCCESS_LINE_OF_THE_CONTRACT_TABLE_TOOL = re.compile(r"^wrote ", re.MULTILINE)
PATTERN_OF_THE_SUCCESS_LINE_OF_THE_CURRENCY_REPORT = re.compile(r"^CURRENT ", re.MULTILINE)
PATTERN_OF_A_LINE_THAT_THE_CURRENCY_REPORT_PRINTS_FOR_A_RECORD_THAT_IS_NOT_CURRENT = re.compile(r"^NOT CURRENT ", re.MULTILINE)
PATTERN_OF_THE_SUCCESS_LINE_OF_THE_RELEASE_DRY_RUN = re.compile(r"^DRY RUN: nothing was written$", re.MULTILINE)

# the circuit mutation tools are not built on the machinery of the phase tools and have no entries: each is one job (the names are those of the milestone 5 queue)
CIRCUIT_MUTATION_TOOLS = (
  ("mutation_c3_1_circuit", "mutation_checks_of_the_r4_circuit_for_gate_c3_1.py"),
  ("mutation_c4_1_circuit", "mutation_checks_of_the_r8_circuit_for_gate_c4_1.py"),
  ("mutation_c5_1_circuit", "mutation_checks_of_the_r5_circuit_for_gate_c5_1.py"),
  ("mutation_c6_2_circuit_complete", "mutation_checks_of_the_level_b_circuits_for_gate_c6_2.py"),
)


class JobOfTheFinalValidationQueue(NamedTuple):
  name: str
  stage: int
  pool: str  # "mutation", "regression" or "final"
  command: Tuple[str, ...]
  pattern_of_the_success_line: "re.Pattern[str]"
  seconds_allowed: int
  exclusive_group: Optional[str]
  pattern_of_a_line_that_makes_the_job_fail_whatever_its_exit_status: "Optional[re.Pattern[str]]" = None


def say_now(text: str) -> str:
  return datetime.now(timezone.utc).strftime("%H:%M:%SZ ") + text


def say_the_date_and_time_now_in_utc() -> str:
  return datetime.now(timezone.utc).isoformat(timespec="seconds")


def find_the_phase_tools_in_phase_order() -> List[Path]:
  def phase_number_of(path: Path) -> int:
    match = re.fullmatch(r"mutation_checks_of_the_phase_(\d+)_gates\.py", path.name)
    return int(match.group(1)) if match else 10 ** 6
  return sorted(TOOLS_DIRECTORY.glob("mutation_checks_of_the_phase_*_gates.py"), key=phase_number_of)


def print_the_entry_names_of_one_phase_tool(tool_file_name: str) -> int:
  """INTERNAL (the queue starts itself with this option for each tool, so that the loading of a tool, which changes the module that all the tools share, cannot disturb the next one): loads the
  tool without running it and prints the names of the entries that it offers, as one JSON list."""
  sys.path.insert(0, str(TOOLS_DIRECTORY))
  namespace = runpy.run_path(str(TOOLS_DIRECTORY / tool_file_name), run_name="the_phase_tool_is_only_read_for_the_names_of_its_entries")
  machinery_module = namespace.get("machinery")
  entries = machinery_module.GATES if machinery_module is not None else namespace["GATES"]
  print(json.dumps(sorted(entries.keys())))
  return 0


def read_the_entry_names_of_one_phase_tool(tool_path: Path) -> List[str]:
  finished = subprocess.run([sys.executable, "-B", str(Path(__file__).resolve()), "--print-the-entry-names-of-one-phase-tool", tool_path.name], cwd=str(PROJECT_ROOT), capture_output=True, text=True, timeout=600)
  if finished.returncode != 0:
    raise SystemExit(f"cannot read the entries of {tool_path.name} (exit status {finished.returncode}): {finished.stderr[-600:]}")
  last_line = finished.stdout.strip().splitlines()[-1]
  return list(json.loads(last_line))


def read_the_gates_of_the_manifest() -> Dict[str, Dict[str, Any]]:
  manifest = json.loads((PROJECT_ROOT / "gates" / "gate_manifest.json").read_text(encoding="utf-8"))
  return dict(manifest["gates"])


def make_the_short_name_of_a_gate_file(gate_file_name: str) -> str:
  match = re.match(r"gate_([a-z]+\d+_\d+[a-z]?)_", gate_file_name)
  if not match:
    raise SystemExit(f"cannot make a short name of the gate file {gate_file_name}")
  return match.group(1)


def make_the_jobs_of_the_queue() -> List[JobOfTheFinalValidationQueue]:
  jobs: List[JobOfTheFinalValidationQueue] = []
  python_3_12 = str(PYTHON_3_12)
  # stage 0: the texts of the planted defects
  for tool_path in find_the_phase_tools_in_phase_order():
    if "--check-the-mutation-texts-only" in tool_path.read_text(encoding="utf-8"):
      jobs.append(JobOfTheFinalValidationQueue(f"stage_0_the_texts_of_{tool_path.stem}", 0, "final", (python_3_12, "-B", str(tool_path), "--check-the-mutation-texts-only"),
                                               PATTERN_OF_THE_SUCCESS_LINE_OF_THE_TEXTS_ONLY_CHECK, 1800, None))
  # stage 1 to 3: the mutation entries of every phase tool, and the circuit tools
  for tool_path in find_the_phase_tools_in_phase_order():
    for entry_name in read_the_entry_names_of_one_phase_tool(tool_path):
      stage = 3 if entry_name == NAME_OF_THE_ENTRY_THAT_COUNTS_THE_OTHER_RECORDS else (2 if entry_name in NAMES_OF_THE_ENTRIES_THAT_READ_THE_EVIDENCE_OF_ALL_THE_OTHER_GATES else 1)
      group = NAME_OF_THE_EXCLUSIVE_GROUP_OF_THE_BROWSER_TEST if entry_name.startswith(PREFIX_OF_THE_ENTRY_NAMES_THAT_SHARE_THE_SCRATCH_FOLDER_OF_GATE_C8_4) else None
      jobs.append(JobOfTheFinalValidationQueue(f"mutation_{entry_name}", stage, "mutation", (python_3_12, "-B", str(tool_path), "--gate", entry_name),
                                               PATTERN_OF_THE_SUCCESS_LINE_OF_A_MUTATION_ENTRY, DEFAULT_SECONDS_ALLOWED_FOR_ONE_JOB, group))
  for job_name, tool_file_name in CIRCUIT_MUTATION_TOOLS:
    jobs.append(JobOfTheFinalValidationQueue(job_name, 1, "mutation", (python_3_12, "-B", str(TOOLS_DIRECTORY / tool_file_name)), PATTERN_OF_THE_SUCCESS_LINE_OF_A_CIRCUIT_TOOL,
                                             DEFAULT_SECONDS_ALLOWED_FOR_ONE_JOB, None))
  # stage 1: the regressions: one job for each gate that the manifest tags slow, and one for the gates that are not slow
  for gate_file_name, entry in sorted(read_the_gates_of_the_manifest().items()):
    if "slow" not in entry.get("tags", []):
      continue
    short_name = make_the_short_name_of_a_gate_file(gate_file_name)
    group = NAME_OF_THE_EXCLUSIVE_GROUP_OF_THE_BROWSER_TEST if gate_file_name.startswith(PREFIX_OF_THE_FILE_NAME_OF_GATE_C8_4) else None
    # the manifest runner enforces the manifest's own limit on the gate; the job's limit is a backstop that is later than that by the time the runner needs to start and to report
    seconds_allowed = int(entry["timeout_seconds"]) + SECONDS_THAT_THE_BACKSTOP_OF_A_JOB_IS_LATER_THAN_THE_LIMIT_OF_ITS_GATE if "timeout_seconds" in entry else DEFAULT_SECONDS_ALLOWED_FOR_ONE_JOB
    jobs.append(JobOfTheFinalValidationQueue(f"regression_slow_{short_name}", 1, "regression", (python_3_12, "-B", str(TOOLS_DIRECTORY / "run_all_gates.py"), "--include-slow", "--only", f"gate_{short_name}_"),
                                             PATTERN_OF_THE_SUCCESS_LINE_OF_ONE_SLOW_GATE, seconds_allowed, group))
  jobs.append(JobOfTheFinalValidationQueue("regression_gates_that_are_not_slow", 1, "regression", (python_3_12, "-B", str(TOOLS_DIRECTORY / "run_all_gates.py")),
                                           PATTERN_OF_THE_SUCCESS_LINE_OF_THE_GATES_THAT_ARE_NOT_SLOW, DEFAULT_SECONDS_ALLOWED_FOR_ONE_JOB, None))
  # stage 4 to 8: the final steps, one after the other
  jobs.append(JobOfTheFinalValidationQueue("final_4_python_3_9_on_the_gates_that_are_not_slow", 4, "final", (str(PYTHON_3_9), "-B", str(TOOLS_DIRECTORY / "run_all_gates.py")),
                                           PATTERN_OF_THE_SUCCESS_LINE_OF_THE_GATES_THAT_ARE_NOT_SLOW, DEFAULT_SECONDS_ALLOWED_FOR_ONE_JOB, None))
  jobs.append(JobOfTheFinalValidationQueue("final_5_the_contract_status_table_written_again", 5, "final", (python_3_12, "-B", str(TOOLS_DIRECTORY / "write_the_repository_contract_status_table.py")),
                                           PATTERN_OF_THE_SUCCESS_LINE_OF_THE_CONTRACT_TABLE_TOOL, 1800, None))
  jobs.append(JobOfTheFinalValidationQueue("final_6_python_3_12_on_the_gates_that_are_not_slow_again", 6, "final", (python_3_12, "-B", str(TOOLS_DIRECTORY / "run_all_gates.py")),
                                           PATTERN_OF_THE_SUCCESS_LINE_OF_THE_GATES_THAT_ARE_NOT_SLOW, DEFAULT_SECONDS_ALLOWED_FOR_ONE_JOB, None))
  jobs.append(JobOfTheFinalValidationQueue("final_7_the_currency_report_of_the_mutation_records", 7, "final",
                                           (python_3_12, "-B", str(TOOLS_DIRECTORY / "report_which_mutation_evidence_still_describes_the_current_files.py")),
                                           PATTERN_OF_THE_SUCCESS_LINE_OF_THE_CURRENCY_REPORT, 1800, None,
                                           PATTERN_OF_A_LINE_THAT_THE_CURRENCY_REPORT_PRINTS_FOR_A_RECORD_THAT_IS_NOT_CURRENT))
  jobs.append(JobOfTheFinalValidationQueue("final_8_the_dry_run_of_the_release_tool", 8, "final", (python_3_12, "-B", str(TOOLS_DIRECTORY / "release_to_github_directory.py"), "--dry-run"),
                                           PATTERN_OF_THE_SUCCESS_LINE_OF_THE_RELEASE_DRY_RUN, 1800, None))
  names = [job.name for job in jobs]
  if len(set(names)) != len(names):
    raise SystemExit("two jobs of the queue have the same name: " + ", ".join(sorted({name for name in names if names.count(name) > 1})))
  return jobs


KEYS_OF_ONE_JOB_IN_A_JOBS_FILE = {"name", "stage", "pool", "command", "success_pattern", "seconds_allowed", "exclusive_group", "forbidden_pattern"}


def read_the_jobs_of_a_jobs_file(jobs_file_path: Path) -> List[JobOfTheFinalValidationQueue]:
  """The jobs of a JSON file instead of the project's own (the gate of the queue plants small jobs this way; it is the only other way to give jobs). The file is a list of objects with the keys name, stage,
  pool, command (a list of texts), success_pattern (a regular expression, matched per line), and optionally seconds_allowed (default 60), exclusive_group and forbidden_pattern; any other key is refused."""
  document = json.loads(jobs_file_path.read_text(encoding="utf-8"))
  if not isinstance(document, list) or not document:
    raise SystemExit(f"the jobs file {jobs_file_path} must hold a non-empty list of jobs")
  jobs: List[JobOfTheFinalValidationQueue] = []
  for position, item in enumerate(document):
    if not isinstance(item, dict) or not set(item.keys()) <= KEYS_OF_ONE_JOB_IN_A_JOBS_FILE or not {"name", "stage", "pool", "command", "success_pattern"} <= set(item.keys()):
      raise SystemExit(f"job number {position} of the jobs file is not an object with the keys name, stage, pool, command, success_pattern (and optionally seconds_allowed, exclusive_group, forbidden_pattern): {item!r}")
    if item["pool"] not in ("mutation", "regression", "final") or not isinstance(item["stage"], int) or not isinstance(item["command"], list) or not all(isinstance(part, str) for part in item["command"]):
      raise SystemExit(f"job number {position} of the jobs file has a pool that is not mutation, regression or final, a stage that is not an integer, or a command that is not a list of texts")
    forbidden_text = item.get("forbidden_pattern")
    jobs.append(JobOfTheFinalValidationQueue(str(item["name"]), item["stage"], item["pool"], tuple(item["command"]), re.compile(item["success_pattern"], re.MULTILINE), int(item.get("seconds_allowed", 60)),
                                             item.get("exclusive_group"), re.compile(forbidden_text, re.MULTILINE) if forbidden_text else None))
  names = [job.name for job in jobs]
  if len(set(names)) != len(names):
    raise SystemExit("two jobs of the jobs file have the same name")
  return jobs


def print_the_plan(jobs: List[JobOfTheFinalValidationQueue]) -> None:
  print(f"{len(jobs)} jobs")
  for stage in sorted({job.stage for job in jobs}):
    jobs_of_the_stage = [job for job in jobs if job.stage == stage]
    print(f"stage {stage}: {len(jobs_of_the_stage)} jobs ({', '.join(sorted({job.pool for job in jobs_of_the_stage}))})")
    for job in jobs_of_the_stage:
      group_text = f"  group={job.exclusive_group}" if job.exclusive_group else ""
      print(f"  {job.name:<95} {job.pool:<10} limit {job.seconds_allowed:>6} s{group_text}")
      print(f"      {' '.join(Path(part).name if part.startswith('/') else part for part in job.command)}")


def read_the_available_memory_in_megabytes() -> int:
  for line in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
    if line.startswith("MemAvailable:"):
      return int(line.split()[1]) // 1024
  raise SystemExit("/proc/meminfo has no MemAvailable line")


def append_a_line_to_the_progress_file(progress_path: Path, text: str) -> None:
  with open(progress_path, "a", encoding="utf-8") as progress_file:
    progress_file.write(say_now(text) + "\n")


def tell_whether_a_process_is_alive(process_number: int) -> bool:
  try:
    os.kill(process_number, 0)
  except ProcessLookupError:
    return False
  except PermissionError:
    return True
  return True


class RunningJob(NamedTuple):
  job: JobOfTheFinalValidationQueue
  process: "subprocess.Popen[bytes]"
  log_file: IO[bytes]
  started_at_monotonic: float
  started_at_text: str
  lock_file: Optional[IO[bytes]]


def try_to_take_the_lock_of_an_exclusive_group(logs_directory: Path, group_name: Optional[str]) -> Tuple[bool, Optional[IO[bytes]]]:
  if group_name is None:
    return True, None
  lock_file = open(logs_directory / f"exclusive_group_{group_name}.lock", "wb")
  try:
    fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
  except BlockingIOError:
    lock_file.close()
    return False, None
  return True, lock_file


WHY_THE_RUNNER_ENDED_THE_JOB_BECAUSE_THE_TIME_LIMIT_WAS_REACHED = "time_limit"
WHY_THE_RUNNER_ENDED_THE_JOB_BECAUSE_A_STOP_WAS_REQUESTED = "stop_requested"


def judge_a_finished_job(job: JobOfTheFinalValidationQueue, exit_status: int, log_text: str, why_the_runner_ended_the_job: Optional[str]) -> Tuple[str, str]:
  """Returns (verdict, reason); the verdict is PASSED, FAILED, or NOT_FINISHED (the runner was told to stop: the job is run again next time without being asked)."""
  if why_the_runner_ended_the_job == WHY_THE_RUNNER_ENDED_THE_JOB_BECAUSE_A_STOP_WAS_REQUESTED:
    return "NOT_FINISHED", "the runner was told to stop and ended the job's process group"
  if why_the_runner_ended_the_job == WHY_THE_RUNNER_ENDED_THE_JOB_BECAUSE_THE_TIME_LIMIT_WAS_REACHED:
    return "FAILED", f"the time limit of {job.seconds_allowed} s was reached and the job's process group was ended"
  if exit_status != 0:
    return "FAILED", f"exit status {exit_status}"
  if not job.pattern_of_the_success_line.search(log_text):
    return "FAILED", "exit status 0 but the success line is missing from the log (a gate that is skipped has not passed)"
  forbidden_pattern = job.pattern_of_a_line_that_makes_the_job_fail_whatever_its_exit_status
  if forbidden_pattern is not None and forbidden_pattern.search(log_text):
    return "FAILED", "exit status 0 and the success line is there, but the log also has a line that fails the job: " + forbidden_pattern.pattern
  return "PASSED", "exit status 0 and the success line is there"


def finish_one_running_job(running: RunningJob, logs_directory: Path, progress_path: Path, why_the_runner_ended_the_job: Optional[str]) -> bool:
  """Writes the result file and the progress line of a job whose process has ended; returns True when the job PASSED."""
  exit_status = running.process.returncode
  running.log_file.close()
  if running.lock_file is not None:
    running.lock_file.close()
  seconds = round(time.monotonic() - running.started_at_monotonic)
  log_text = (logs_directory / f"{running.job.name}.log").read_text(encoding="utf-8", errors="replace")
  verdict, reason = judge_a_finished_job(running.job, exit_status, log_text, why_the_runner_ended_the_job)
  result = {"job": running.job.name, "stage": running.job.stage, "verdict": verdict, "reason": reason, "exit_status": exit_status, "seconds": seconds,
            "started_at": running.started_at_text, "ended_at": say_the_date_and_time_now_in_utc(), "command": list(running.job.command)}
  (logs_directory / f"{running.job.name}.result.json").write_text(json.dumps(result, indent=1) + "\n", encoding="utf-8")
  append_a_line_to_the_progress_file(progress_path, f"FINISHED {running.job.name}: {verdict}{'' if verdict == 'PASSED' else ' (' + reason + ')'} in {seconds} s")
  return verdict == "PASSED"


def read_the_result_of_an_earlier_run(logs_directory: Path, job_name: str) -> Optional[Dict[str, Any]]:
  result_path = logs_directory / f"{job_name}.result.json"
  if not result_path.is_file():
    return None
  return dict(json.loads(result_path.read_text(encoding="utf-8")))


def refuse_to_start_while_a_job_of_an_earlier_run_is_still_alive(logs_directory: Path, jobs: List[JobOfTheFinalValidationQueue]) -> None:
  for job in jobs:
    started_path = logs_directory / f"{job.name}.started"
    if started_path.is_file() and read_the_result_of_an_earlier_run(logs_directory, job.name) is None:
      process_number = int(started_path.read_text(encoding="utf-8").split()[0])
      if tell_whether_a_process_is_alive(process_number):
        raise SystemExit(f"REFUSED: the job {job.name} of an earlier run is still running (process {process_number}); wait for it or end it yourself (this tool ends only what it started)")


def end_the_process_group_of_a_running_job(running: RunningJob) -> None:
  try:
    os.killpg(running.process.pid, signal.SIGTERM)
  except ProcessLookupError:
    return
  deadline = time.monotonic() + 20
  while running.process.poll() is None and time.monotonic() < deadline:
    time.sleep(0.5)
  if running.process.poll() is None:
    try:
      os.killpg(running.process.pid, signal.SIGKILL)
    except ProcessLookupError:
      pass
    running.process.wait()


def run_the_queue(jobs: List[JobOfTheFinalValidationQueue], arguments: argparse.Namespace, draft_xml_path: Optional[Path]) -> int:
  logs_directory = Path(arguments.logs_directory).resolve()
  logs_directory.mkdir(parents=True, exist_ok=True)
  progress_path = logs_directory / "progress.txt"
  lock_file_that_keeps_a_second_runner_out_until_this_process_ends = open(logs_directory / "queue_runner.lock", "wb")
  try:
    fcntl.flock(lock_file_that_keeps_a_second_runner_out_until_this_process_ends.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
  except BlockingIOError:
    raise SystemExit("REFUSED: another run of this tool holds the lock of the logs directory (queue_runner.lock); two runners on one directory would start every job twice")
  refuse_to_start_while_a_job_of_an_earlier_run_is_still_alive(logs_directory, jobs)
  names_to_run_again: Set[str] = set(arguments.again or [])
  unknown_names = names_to_run_again - {job.name for job in jobs}
  if unknown_names:
    raise SystemExit("unknown job name(s) in --again: " + ", ".join(sorted(unknown_names)))
  last_stage_to_run = 8 if arguments.run_the_final_steps else FIRST_STAGE_OF_THE_FINAL_STEPS - 1
  waiting: List[JobOfTheFinalValidationQueue] = []
  jobs_that_failed_before: List[str] = []
  for job in jobs:
    if job.stage > last_stage_to_run:
      continue
    earlier = read_the_result_of_an_earlier_run(logs_directory, job.name)
    if earlier is not None and earlier["verdict"] == "PASSED" and job.name not in names_to_run_again:
      continue
    if earlier is not None and earlier["verdict"] == "FAILED" and not arguments.again_failed and job.name not in names_to_run_again:
      jobs_that_failed_before.append(job.name)
      continue
    waiting.append(job)
  limits_of_the_pools = {"mutation": arguments.mutation_jobs_at_once, "regression": arguments.regression_jobs_at_once, "final": 1}
  append_a_line_to_the_progress_file(progress_path, f"QUEUE STARTED: {len(waiting)} jobs ({len(jobs_that_failed_before)} that failed in an earlier run are left as they are), at most {arguments.mutation_jobs_at_once} mutation and "
                                                   f"{arguments.regression_jobs_at_once} regression jobs at the same time, {arguments.minimum_available_memory_megabytes} MB of available memory needed before a job starts")
  environment = dict(os.environ)
  if draft_xml_path is not None:
    environment["AIRS_ZKPR_DRAFT_XML_PATH"] = str(draft_xml_path)
  running: List[RunningJob] = []
  results_of_this_run: Dict[str, bool] = {}
  time_of_the_last_start = 0.0
  stop_requested = {"signal": 0}

  def remember_that_a_stop_was_requested(signal_number: int, frame: Any) -> None:
    stop_requested["signal"] = signal_number

  signal.signal(signal.SIGINT, remember_that_a_stop_was_requested)
  signal.signal(signal.SIGTERM, remember_that_a_stop_was_requested)
  try:
    while waiting or running:
      if stop_requested["signal"]:
        append_a_line_to_the_progress_file(progress_path, f"STOP REQUESTED (signal {stop_requested['signal']}): the {len(running)} running jobs are ended; the {len(waiting)} waiting jobs are not started")
        for one in running:
          end_the_process_group_of_a_running_job(one)
        for one in running:
          finish_one_running_job(one, logs_directory, progress_path, WHY_THE_RUNNER_ENDED_THE_JOB_BECAUSE_A_STOP_WAS_REQUESTED)
        running.clear()
        return 1
      for one in list(running):
        if one.process.poll() is not None:
          results_of_this_run[one.job.name] = finish_one_running_job(one, logs_directory, progress_path, None)
          running.remove(one)
        elif time.monotonic() - one.started_at_monotonic > one.job.seconds_allowed:
          end_the_process_group_of_a_running_job(one)
          results_of_this_run[one.job.name] = finish_one_running_job(one, logs_directory, progress_path, WHY_THE_RUNNER_ENDED_THE_JOB_BECAUSE_THE_TIME_LIMIT_WAS_REACHED)
          running.remove(one)
      lowest_stage_with_a_job_not_finished = min([job.stage for job in waiting] + [one.job.stage for one in running]) if (waiting or running) else 0
      can_start_now = time.monotonic() - time_of_the_last_start >= arguments.seconds_between_two_starts and read_the_available_memory_in_megabytes() >= arguments.minimum_available_memory_megabytes
      if can_start_now:
        for job in waiting:
          if job.stage != lowest_stage_with_a_job_not_finished:
            continue
          if sum(1 for one in running if one.job.pool == job.pool) >= limits_of_the_pools[job.pool]:
            continue
          lock_was_taken, lock_file = try_to_take_the_lock_of_an_exclusive_group(logs_directory, job.exclusive_group)
          if not lock_was_taken:
            continue
          log_file = open(logs_directory / f"{job.name}.log", "wb")
          process = subprocess.Popen(list(job.command), cwd=str(PROJECT_ROOT), env=environment, stdin=subprocess.DEVNULL, stdout=log_file, stderr=subprocess.STDOUT, start_new_session=True)
          started_at_text = say_the_date_and_time_now_in_utc()
          (logs_directory / f"{job.name}.started").write_text(f"{process.pid} {started_at_text}\n", encoding="utf-8")
          stale_result_path = logs_directory / f"{job.name}.result.json"
          if stale_result_path.exists():
            stale_result_path.unlink()
          running.append(RunningJob(job, process, log_file, time.monotonic(), started_at_text, lock_file))
          waiting.remove(job)
          time_of_the_last_start = time.monotonic()
          append_a_line_to_the_progress_file(progress_path, f"STARTED {job.name} (pid {process.pid}; {read_the_available_memory_in_megabytes()} MB available; {len(running)} running; {len(waiting)} waiting)")
          break
      time.sleep(arguments.seconds_between_two_looks)
  finally:
    for one in running:
      if one.process.poll() is None:
        end_the_process_group_of_a_running_job(one)
  failed_in_this_run = sorted(name for name, passed in results_of_this_run.items() if not passed)
  append_a_line_to_the_progress_file(progress_path, f"QUEUE ENDED: {sum(results_of_this_run.values())} jobs passed, {len(failed_in_this_run)} failed in this run" + (": " + ", ".join(failed_in_this_run) if failed_in_this_run else "")
                                                   + (f"; failed in an earlier run and not run again: {', '.join(jobs_that_failed_before)}" if jobs_that_failed_before else ""))
  if not arguments.run_the_final_steps and last_stage_to_run < 8:
    append_a_line_to_the_progress_file(progress_path, "THE FINAL STEPS (stages 4 to 8) WERE NOT RUN: set the two numbers of the README by hand from the mutation records, then run this tool again with --run-the-final-steps")
  return 1 if (failed_in_this_run or jobs_that_failed_before) else 0


def make_the_argument_parser() -> argparse.ArgumentParser:
  parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
  mode = parser.add_mutually_exclusive_group(required=True)
  mode.add_argument("--plan", action="store_true", help="print every job and run nothing")
  mode.add_argument("--plan-as-json", action="store_true", help="print every job as one JSON list (the gate of this tool reads the plan this way) and run nothing")
  mode.add_argument("--run", action="store_true", help="run the jobs that have no passing result in the logs directory")
  mode.add_argument("--print-the-entry-names-of-one-phase-tool", metavar="TOOL_FILE_NAME", help="INTERNAL: print the entries of one phase tool as JSON")
  parser.add_argument("--logs-directory", default=str(DEFAULT_LOGS_DIRECTORY))
  parser.add_argument("--mutation-jobs-at-once", type=int, default=11)
  parser.add_argument("--regression-jobs-at-once", type=int, default=3)
  parser.add_argument("--minimum-available-memory-megabytes", type=int, default=12000)
  parser.add_argument("--seconds-between-two-starts", type=float, default=SECONDS_BETWEEN_TWO_STARTS_OF_JOBS, help="at most one job is started in this time (the memory that a job takes shows only after it has started)")
  parser.add_argument("--seconds-between-two-looks", type=float, default=SECONDS_BETWEEN_TWO_LOOKS_AT_THE_RUNNING_JOBS, help="how often the running jobs are looked at")
  parser.add_argument("--jobs-file", default=None, help="JSON file of jobs to run instead of the project's own (the gate of this tool plants small jobs this way)")
  parser.add_argument("--run-the-final-steps", action="store_true", help="also run the stages 4 to 8 (after the two numbers of the README were set by hand)")
  parser.add_argument("--again-failed", action="store_true", help="run again the jobs whose result in the logs directory says FAILED")
  parser.add_argument("--again", nargs="*", default=None, help="run these jobs again whatever their result was")
  parser.add_argument("--draft-xml-path", default=None, help="the XML of the draft (gate C8.2 needs it in a private copy of the project; default: the file beside this repository's folder, when it exists)")
  return parser


def main() -> int:
  arguments = make_the_argument_parser().parse_args()
  if arguments.print_the_entry_names_of_one_phase_tool:
    return print_the_entry_names_of_one_phase_tool(arguments.print_the_entry_names_of_one_phase_tool)
  if arguments.jobs_file:
    draft_xml_path: Optional[Path] = Path(arguments.draft_xml_path).resolve() if arguments.draft_xml_path else None
    jobs = read_the_jobs_of_a_jobs_file(Path(arguments.jobs_file))
  else:
    for needed_python in (PYTHON_3_12, PYTHON_3_9):
      if not needed_python.is_file():
        print(f"REFUSED: {needed_python} does not exist (run `make build-python-environments`)")
        return 2
    draft_xml_path = Path(arguments.draft_xml_path).resolve() if arguments.draft_xml_path else (PROJECT_ROOT.parent / "draft-drake-agent-identity-privacy-00.xml")
    if not draft_xml_path.is_file():
      print(f"REFUSED: the XML of the draft is not at {draft_xml_path} (gate C8.2 needs it in the private copies of its mutation entry; give --draft-xml-path)")
      return 2
    jobs = make_the_jobs_of_the_queue()
  if arguments.plan:
    print_the_plan(jobs)
    return 0
  if arguments.plan_as_json:
    print(json.dumps([{"name": job.name, "stage": job.stage, "pool": job.pool, "command": list(job.command), "success_pattern": job.pattern_of_the_success_line.pattern, "seconds_allowed": job.seconds_allowed,
                       "exclusive_group": job.exclusive_group,
                       "forbidden_pattern": job.pattern_of_a_line_that_makes_the_job_fail_whatever_its_exit_status.pattern if job.pattern_of_a_line_that_makes_the_job_fail_whatever_its_exit_status else None}
                      for job in jobs], indent=1))
    return 0
  return run_the_queue(jobs, arguments, draft_xml_path)


if __name__ == "__main__":
  sys.exit(main())
