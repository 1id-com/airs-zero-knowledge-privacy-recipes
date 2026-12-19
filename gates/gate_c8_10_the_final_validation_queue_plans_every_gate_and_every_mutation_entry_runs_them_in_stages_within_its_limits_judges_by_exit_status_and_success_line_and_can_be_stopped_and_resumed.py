"""Phase 8 gate C8.10 THE FINAL VALIDATION QUEUE (tools/run_the_final_validation_queue_of_the_gates_and_the_mutation_entries.py; DECISIONS F60).

RUN PRECONDITIONS: the project's virtualenv python (this interpreter); the phase tools tools/mutation_checks_of_the_phase_N_gates.py load without a network; no network; no git, make or npm.
A fast gate: the queue is driven on planted jobs of a few seconds each (its own `--jobs-file` option, a documented way to give it jobs), in a temporary directory that is removed at the end.

WHY THIS GATE EXISTS. The queue is the tool that makes the planted-defect records and the regression runs of the final tree: hours of work, run once, after the last edit. A queue that starts the wrong
jobs, calls a skipped gate a passed gate, runs two jobs together that share a scratch folder, or loses what has passed when it is stopped would waste those hours or, worse, say "all passed" when they did
not. The gate does not run the real jobs (that is the queue's own purpose); it shows that the queue does what its page says with jobs whose behaviour is known.

Component under test: tools/run_the_final_validation_queue_of_the_gates_and_the_mutation_entries.py, driven through its command line only (`--plan-as-json`, `--run --jobs-file`).

Independent oracles (none of them is the tool's own code):
  (a) the entries of each phase tool, read by asking the tool for an entry that does not exist (argparse prints the choices of its own `--gate` option); the slow gates, read from gates/gate_manifest.json
      with another way of making the short name of a gate; the gate files, to see that each `--only` text names exactly one gate; the source text of each phase tool, to see which ones have the
      `--check-the-mutation-texts-only` option;
  (b) the clock: planted jobs print the time at which they start and end, so that "at most two at a time", "never together", "after the stage before" are measured from the jobs' own words;
  (c) the operating system: whether the process that a job started, and the child that the job started, are still alive.

Checks (all GATED, in this order):
  1. THE PLAN OF THE REAL PROJECT: one job for every entry of every phase tool and for each of the four circuit tools, one for every gate that the manifest tags slow (and its `--only` text names that gate
     alone), one for the gates that are not slow; the stages (0 texts, 1 everything, 2 the two entries of gate C8.9, 3 the entry of gate C8.2, 4 to 8 the final steps in order), the exclusive group of
     the browser test (the five entries of gate C8.4 and the gate), the interpreters, no command that is `make`, `npm`, `git` or a network program, and the success patterns tried on typed lines that real logs
     hold (and on near misses that must not match).
  2. THE JUDGEMENT: exit status 0 with the success line passes; exit status 0 without it fails (a skipped gate has not passed); the line with exit status 1 fails; the line with a line that makes the job fail
     fails; the result files and the progress file say each, with its reason; the exit status of the tool is 0 only when every job passed.
  3. THE TIME LIMIT: a job that runs past its limit fails with that reason, its process and the child that it started are ended, and the queue goes on.
  4. THE STAGES, THE POOLS AND THE GROUPS: a stage starts only when the stage before it has ended; at most the given number of jobs of one pool run together, and two pools are counted separately; two
     jobs of one exclusive group never run together.
  5. RESUMING: a job that passed is not run again; a job that failed is not run again unless asked (`--again-failed`, `--again NAME`), and the tool still says 1; a name that is no job is refused.
  6. STOPPING: SIGINT (Ctrl-C) ends the jobs that the queue started (with their children), writes NOT_FINISHED for them, starts no waiting job, and the next run runs them again without being asked
     (the queue handles SIGTERM the same way; check 8 ends a queue that waits for memory with SIGTERM).
  7. TWO RUNNERS: a second runner on the same logs directory is refused; a job of an earlier run that is still alive is refused and is never killed by the queue; one that is dead is run again.
  8. THE MEMORY AND THE PACE: no job starts while the machine has less available memory than asked; two jobs start no closer than the asked number of seconds.

The checks are listed in CHECKS, which is how the mutation meta-test runs them against private copies of the files with one planted defect each.

Artifact: evidence/phase_c8_10_final_validation_queue.json
Approximate runtime: 30 seconds (28.7 s measured on 2026-12-18 with six mutation runs going on at the same time).
"""
from __future__ import annotations

import contextlib
import json
import os
import re
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, Optional, Sequence, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "tools"))
import dev_toolchain as toolchain  # noqa: E402

PATH_OF_THE_QUEUE_TOOL = PROJECT_ROOT / "tools" / "run_the_final_validation_queue_of_the_gates_and_the_mutation_entries.py"
OPTIONS_THAT_MAKE_THE_QUEUE_FAST_FOR_PLANTED_JOBS = ["--seconds-between-two-starts", "0", "--seconds-between-two-looks", "0.1", "--minimum-available-memory-megabytes", "1"]
PATTERN_OF_THE_SUCCESS_LINE_OF_THE_PLANTED_JOBS = "^PLANTED JOB DONE$"
NAME_OF_THE_EXCLUSIVE_GROUP_OF_THE_BROWSER_TEST = "the_scratch_folder_of_gate_c8_4"
THE_FOUR_CIRCUIT_TOOLS_AND_THEIR_JOBS = (
  ("mutation_c3_1_circuit", "mutation_checks_of_the_r4_circuit_for_gate_c3_1.py"),
  ("mutation_c4_1_circuit", "mutation_checks_of_the_r8_circuit_for_gate_c4_1.py"),
  ("mutation_c5_1_circuit", "mutation_checks_of_the_r5_circuit_for_gate_c5_1.py"),
  ("mutation_c6_2_circuit_complete", "mutation_checks_of_the_level_b_circuits_for_gate_c6_2.py"))
FIRST_WORDS_THAT_NO_JOB_OF_THE_QUEUE_MAY_RUN = ("make", "npm", "npx", "git", "curl", "wget", "pip", "pip3", "ssh", "scp", "rsync", "docker")

# Lines that real logs hold (copied from the logs of the milestone 5 queue and of the mutation runs of Phase 8), and lines that are near misses. The success pattern of each kind of job must match the first
# kind of line and must not match the second.
SAMPLE_LINES_OF_THE_KINDS_OF_JOBS: Dict[str, Tuple[List[str], List[str]]] = {
  "a mutation entry": (["=== ALL 10 MUTATIONS WERE CAUGHT BY GATE C8_1_PYTHON_1 (CHECKS 1-6) ===", "=== ALL 381 MUTATIONS WERE CAUGHT BY GATE C8_2_GATE (CHECKS 1-8) ==="],
                       ["=== 3 OF 10 MUTATIONS WERE NOT CAUGHT BY GATE C8_1_PYTHON_1 ===", "ALL 10 MUTATIONS WERE CAUGHT BY GATE C8_1_PYTHON_1 (CHECKS 1-6)", "=== ALL MUTATIONS WERE CAUGHT BY GATE X (CHECKS 1-6) ===",
                        # a number that is EMPTY (two spaces, or nothing after the hyphen): the line that a tool prints when the count it formats is an empty text (found 2026-12-18 by the mutation run of this gate)
                        "=== ALL  MUTATIONS WERE CAUGHT BY GATE X (CHECKS 1-6) ===", "=== ALL 10 MUTATIONS WERE CAUGHT BY GATE X (CHECKS 1-) ==="]),
  "a circuit tool": (["all 11 planted circuit defects were caught as expected; wrote /x/evidence/phase_c3_1_gate_mutation_checks.json"],
                     ["3 of 11 planted circuit defects were not caught", "all planted circuit defects were caught as expected; wrote /x/y.json", "all  planted circuit defects were caught as expected; wrote /x/y.json"]),
  "one slow gate": (["TALLY: 1 passed, 0 failed, 0 skipped (skipped gates are NOT counted as passed)"],
                    ["TALLY: 0 passed, 1 failed, 0 skipped (skipped gates are NOT counted as passed)", "TALLY: 0 passed, 0 failed, 1 skipped (skipped gates are NOT counted as passed)", "TALLY: 1 passed, 0 failed, 1 skipped (skipped gates are NOT counted as passed)"]),
  "the gates that are not slow": (["TALLY: 37 passed, 0 failed, 29 skipped (skipped gates are NOT counted as passed)"],
                                  ["TALLY: 36 passed, 1 failed, 29 skipped (skipped gates are NOT counted as passed)", "TALLY: 0 passed, 0 failed, 66 skipped (skipped gates are NOT counted as passed)"]),
  "the texts of the planted defects": (["1794 mutations in 26 entries looked at; 0 problems"], ["1794 mutations in 26 entries looked at; 3 problems"]),
  "the contract table": (["wrote docs/REPOSITORY_CONTRACT_STATUS.json, docs/REPOSITORY_CONTRACT_STATUS.md (MET 5, PARTIAL 3)"], ["the table cannot be made: a gate is missing"]),
  "the release dry run": (["DRY RUN: nothing was written"], ["RELEASE REFUSED: 1 secret finding(s); nothing was copied"]),
}


def require(condition: bool, message: str) -> None:
  if not condition:
    raise AssertionError(message)


# ================================================================================================================================================ running the tool and the planted jobs

def run_the_queue_tool(arguments: Sequence[str], timeout_seconds: int = 180, environment: Optional[Dict[str, str]] = None) -> subprocess.CompletedProcess:
  try:
    return subprocess.run([sys.executable, "-B", str(PATH_OF_THE_QUEUE_TOOL), *arguments], cwd=str(PROJECT_ROOT), capture_output=True, text=True, timeout=timeout_seconds, env=environment)
  except subprocess.TimeoutExpired as problem:
    raise AssertionError(f"the queue tool did not finish within {timeout_seconds} s with the arguments {list(arguments)}") from problem


def start_the_queue_tool_in_the_background(arguments: Sequence[str], directory: Path) -> subprocess.Popen:
  standard_output = open(directory / "tool_standard_output.txt", "wb")
  return subprocess.Popen([sys.executable, "-B", str(PATH_OF_THE_QUEUE_TOOL), *arguments], cwd=str(PROJECT_ROOT), stdin=subprocess.DEVNULL, stdout=standard_output, stderr=subprocess.STDOUT)


def wait_until(condition: Callable[[], bool], seconds: float, what_is_awaited: str) -> None:
  deadline = time.monotonic() + seconds
  while time.monotonic() < deadline:
    if condition():
      return
    time.sleep(0.1)
  raise AssertionError(f"after {seconds} s this was still not so: {what_is_awaited}")


def plant_a_job(name: str, stage: int = 1, pool: str = "mutation", sleep_seconds: float = 0.0, exit_status: int = 0, print_the_success_line: bool = True, extra_code: str = "",
                seconds_allowed: int = 30, exclusive_group: Optional[str] = None, forbidden_pattern: Optional[str] = None) -> Dict[str, Any]:
  program = ("import os, sys, time\n"
             "print('START', time.time(), flush=True)\n"
             "print('PID', os.getpid(), flush=True)\n" + extra_code + f"time.sleep({sleep_seconds!r})\n"
             "print('END', time.time(), flush=True)\n" + ("print('PLANTED JOB DONE', flush=True)\n" if print_the_success_line else "") + f"sys.exit({exit_status})\n")
  job: Dict[str, Any] = {"name": name, "stage": stage, "pool": pool, "command": [sys.executable, "-c", program], "success_pattern": PATTERN_OF_THE_SUCCESS_LINE_OF_THE_PLANTED_JOBS, "seconds_allowed": seconds_allowed}
  if exclusive_group:
    job["exclusive_group"] = exclusive_group
  if forbidden_pattern:
    job["forbidden_pattern"] = forbidden_pattern
  return job


def write_a_jobs_file(directory: Path, jobs: List[Dict[str, Any]], file_name: str = "jobs.json") -> Path:
  path = directory / file_name
  path.write_text(json.dumps(jobs), encoding="utf-8")
  return path


def run_planted_jobs(directory: Path, jobs: List[Dict[str, Any]], extra_arguments: Sequence[str] = (), options: Sequence[str] = tuple(OPTIONS_THAT_MAKE_THE_QUEUE_FAST_FOR_PLANTED_JOBS),
                     timeout_seconds: int = 120, environment: Optional[Dict[str, str]] = None) -> subprocess.CompletedProcess:
  jobs_file = write_a_jobs_file(directory, jobs)
  return run_the_queue_tool(["--run", "--jobs-file", str(jobs_file), "--logs-directory", str(directory / "logs"), *options, *extra_arguments], timeout_seconds, environment)


def read_a_result(directory: Path, name: str) -> Dict[str, Any]:
  path = directory / "logs" / f"{name}.result.json"
  require(path.is_file(), f"the queue left no result file for the job {name}")
  return dict(json.loads(path.read_text(encoding="utf-8")))


def read_the_progress_text(directory: Path) -> str:
  path = directory / "logs" / "progress.txt"
  require(path.is_file(), "the queue wrote no progress file")
  return path.read_text(encoding="utf-8")


def read_the_words_of_a_planted_log(directory: Path, name: str) -> Dict[str, float]:
  text = (directory / "logs" / f"{name}.log").read_text(encoding="utf-8")
  words: Dict[str, float] = {}
  for key in ("START", "PID", "END", "CHILD"):
    match = re.search(rf"^{key} (\S+)$", text, re.MULTILINE)
    if match:
      words[key] = float(match.group(1))
  return words


def tell_whether_a_process_is_running(process_number: int) -> bool:
  """True when the process exists and is not a zombie that only waits to be reaped."""
  try:
    status_text = Path(f"/proc/{process_number}/stat").read_text(encoding="utf-8")
  except OSError:
    return False
  state_of_the_process = status_text.rsplit(")", 1)[1].split()[0]
  return state_of_the_process != "Z"


def tell_the_greatest_number_of_jobs_that_ran_together(intervals: Dict[str, Tuple[float, float]]) -> int:
  events: List[Tuple[float, int]] = []
  for start, end in intervals.values():
    events.append((start, 1))
    events.append((end, -1))
  events.sort(key=lambda event: (event[0], event[1]))  # an end at the same instant as a start comes first
  running = 0
  greatest = 0
  for _moment, change in events:
    running += change
    greatest = max(greatest, running)
  return greatest


def read_the_intervals_of_planted_jobs(directory: Path, names: Sequence[str]) -> Dict[str, Tuple[float, float]]:
  intervals: Dict[str, Tuple[float, float]] = {}
  for name in names:
    words = read_the_words_of_a_planted_log(directory, name)
    require("START" in words and "END" in words, f"the log of the planted job {name} has no START and END line")
    intervals[name] = (words["START"], words["END"])
  return intervals


def kill_what_the_planted_jobs_of_a_directory_left_running(directory: Path) -> None:
  """A queue with a defect may leave the process of a planted job (or the `sleep` that it started) running; this gate ends those, and only those: a process is ended only when its command line is that of a
  planted program (it holds the text that every planted program holds) or is `sleep 600`, so that a process number that the system has given to something else since is never touched."""
  logs_directory = directory / "logs"
  if not logs_directory.is_dir():
    return
  for log_path in sorted(logs_directory.glob("*.log")):
    for match in re.finditer(r"^(?:PID|CHILD) (\d+)$", log_path.read_text(encoding="utf-8", errors="replace"), re.MULTILINE):
      process_number = int(match.group(1))
      if not tell_whether_a_process_is_running(process_number):
        continue
      try:
        command_line = Path(f"/proc/{process_number}/cmdline").read_bytes().replace(b"\x00", b" ").decode("utf-8", "replace").strip()
      except FileNotFoundError:
        continue
      if "PLANTED JOB DONE" in command_line or command_line == "sleep 600":
        os.kill(process_number, signal.SIGKILL)


@contextlib.contextmanager
def a_directory_for_planted_jobs() -> Iterator[Path]:
  with tempfile.TemporaryDirectory(prefix="airs_zkpr_gate_c8_10_") as temporary_name:
    directory = Path(temporary_name)
    try:
      yield directory
    finally:
      kill_what_the_planted_jobs_of_a_directory_left_running(directory)


def end_the_tool_if_it_still_runs(tool: subprocess.Popen) -> None:
  if tool.poll() is None:
    tool.send_signal(signal.SIGTERM)
    try:
      tool.wait(timeout=40)
    except subprocess.TimeoutExpired:
      tool.kill()
      tool.wait()


# ================================================================================================================================================ check 1: the plan of the real project

def ask_a_phase_tool_which_entries_it_offers(tool_path: Path) -> List[str]:
  completed = subprocess.run([sys.executable, "-B", str(tool_path), "--gate", "an_entry_that_does_not_exist_asked_by_gate_c8_10"], cwd=str(PROJECT_ROOT), capture_output=True, text=True, timeout=300)
  require(completed.returncode == 2, f"{tool_path.name} --gate <no such entry> must be refused with exit status 2, it exited {completed.returncode}: {completed.stderr[-300:]}")
  last_line = completed.stderr.strip().splitlines()[-1]
  match = re.search(r"\(choose from (.+)\)\s*$", last_line)
  require(match is not None, f"the last line of the refusal of {tool_path.name} does not say `(choose from ...)`: {last_line}")
  return re.findall(r"[a-z0-9_]+", match.group(1)) if match else []


def make_the_short_name_of_a_gate_file_by_splitting_its_name(gate_file_name: str) -> str:
  parts = gate_file_name.split("_")
  return parts[1] + "_" + parts[2]


def read_the_names_of_the_gates_that_the_manifest_tags_slow() -> List[str]:
  manifest = json.loads((PROJECT_ROOT / "gates" / "gate_manifest.json").read_text(encoding="utf-8"))
  return sorted(name for name, entry in manifest["gates"].items() if "slow" in entry.get("tags", []))


def check_1_the_plan_of_the_real_project_or_raise(evidence: Dict[str, Any]) -> None:
  with tempfile.TemporaryDirectory(prefix="airs_zkpr_gate_c8_10_") as temporary_name:
    stand_in_for_the_xml_of_the_draft = Path(temporary_name) / "a_file_that_stands_for_the_xml_of_the_draft.xml"
    stand_in_for_the_xml_of_the_draft.write_text("<rfc/>", encoding="utf-8")
    completed = run_the_queue_tool(["--plan-as-json", "--draft-xml-path", str(stand_in_for_the_xml_of_the_draft)], 300)
    require(completed.returncode == 0, f"--plan-as-json exited {completed.returncode}: {completed.stderr[-400:]}")
    plan: List[Dict[str, Any]] = json.loads(completed.stdout)
    text_plan = run_the_queue_tool(["--plan", "--draft-xml-path", str(stand_in_for_the_xml_of_the_draft)], 300)
    require(text_plan.returncode == 0 and f"{len(plan)} jobs" in text_plan.stdout.splitlines()[0], f"--plan must say '{len(plan)} jobs' first (it said {text_plan.stdout[:80]!r})")
  names = [job["name"] for job in plan]
  require(len(set(names)) == len(names), "two jobs of the plan have the same name")
  by_name = {job["name"]: job for job in plan}
  python_3_12 = str(PROJECT_ROOT / ".venv312" / "bin" / "python")
  python_3_9 = str(PROJECT_ROOT / ".venv39" / "bin" / "python")
  # (a) one mutation job for every entry of every phase tool, from the tool that offers it
  phase_tools = sorted((PROJECT_ROOT / "tools").glob("mutation_checks_of_the_phase_*_gates.py"))
  require(len(phase_tools) >= 7, f"fewer than seven phase tools found: {[path.name for path in phase_tools]}")
  expected_mutation_jobs: Dict[str, Path] = {}
  for tool_path in phase_tools:
    for entry in ask_a_phase_tool_which_entries_it_offers(tool_path):
      require("mutation_" + entry not in expected_mutation_jobs, f"the entry {entry} is offered by two phase tools")
      expected_mutation_jobs["mutation_" + entry] = tool_path
  for job_name, tool_path in expected_mutation_jobs.items():
    require(job_name in by_name, f"the plan has no job {job_name} for the entry that {tool_path.name} offers")
    job = by_name[job_name]
    require(job["command"] == [python_3_12, "-B", str(tool_path), "--gate", job_name[len("mutation_"):]], f"the command of {job_name} is not `python -B {tool_path.name} --gate <entry>`: {job['command']}")
    require(job["pool"] == "mutation" and "ALL" in job["success_pattern"] and "MUTATIONS WERE CAUGHT BY GATE" in job["success_pattern"], f"{job_name} is not a mutation job with the machinery's success line")
  for job_name, tool_file_name in THE_FOUR_CIRCUIT_TOOLS_AND_THEIR_JOBS:
    require(job_name in by_name and (PROJECT_ROOT / "tools" / tool_file_name).is_file(), f"the plan has no job {job_name} or the file {tool_file_name} is missing")
    require(by_name[job_name]["command"] == [python_3_12, "-B", str(PROJECT_ROOT / "tools" / tool_file_name)], f"the command of {job_name} is not the circuit tool alone: {by_name[job_name]['command']}")
  mutation_job_names = {job["name"] for job in plan if job["pool"] == "mutation"}
  expected_names_of_the_mutation_pool = set(expected_mutation_jobs) | {name for name, _ in THE_FOUR_CIRCUIT_TOOLS_AND_THEIR_JOBS}
  require(mutation_job_names == expected_names_of_the_mutation_pool,
          f"the mutation pool of the plan differs from the entries of the tools: only in the plan {sorted(mutation_job_names - expected_names_of_the_mutation_pool)}, only in the tools {sorted(expected_names_of_the_mutation_pool - mutation_job_names)}")
  # (b) one regression job for every slow gate, whose --only text names that gate alone, and one for the gates that are not slow
  gate_file_names = sorted(path.name for path in (PROJECT_ROOT / "gates").glob("gate_*.py"))
  slow_gates = read_the_names_of_the_gates_that_the_manifest_tags_slow()
  require(len(slow_gates) >= 20, f"the manifest tags only {len(slow_gates)} gates slow")
  expected_regression_names = {"regression_gates_that_are_not_slow"}
  for gate_file_name in slow_gates:
    short_name = make_the_short_name_of_a_gate_file_by_splitting_its_name(gate_file_name)
    job_name = "regression_slow_" + short_name
    expected_regression_names.add(job_name)
    require(job_name in by_name, f"the plan has no job {job_name} for the slow gate {gate_file_name}")
    command = by_name[job_name]["command"]
    require(command[:5] == [python_3_12, "-B", str(PROJECT_ROOT / "tools" / "run_all_gates.py"), "--include-slow", "--only"] and len(command) == 6, f"the command of {job_name} is not run_all_gates --include-slow --only <text>: {command}")
    gates_that_the_text_names = [name for name in gate_file_names if command[5] in name]
    require(gates_that_the_text_names == [gate_file_name], f"the --only text {command[5]!r} of {job_name} names {gates_that_the_text_names}, not {gate_file_name} alone")
  require({job["name"] for job in plan if job["pool"] == "regression"} == expected_regression_names, "the regression pool of the plan is not the slow gates of the manifest and the gates that are not slow")
  require(by_name["regression_gates_that_are_not_slow"]["command"] == [python_3_12, "-B", str(PROJECT_ROOT / "tools" / "run_all_gates.py")], "the job of the gates that are not slow must be run_all_gates without --include-slow")
  # (c) the stages, the exclusive group, the final steps
  names_of_the_entries_that_read_the_evidence_of_all_the_others = ("mutation_c8_9_tool", "mutation_c8_9_gate_oracles")
  for job in plan:
    name = job["name"]
    if name.startswith("stage_0_"):
      continue
    if name.startswith("final_"):
      continue
    expected_stage = 3 if name == "mutation_c8_2_gate" else (2 if name in names_of_the_entries_that_read_the_evidence_of_all_the_others else 1)
    require(job["stage"] == expected_stage, f"{name} is in stage {job['stage']}, it must be in stage {expected_stage}")
    expected_group = NAME_OF_THE_EXCLUSIVE_GROUP_OF_THE_BROWSER_TEST if (name.startswith("mutation_c8_4_") or name == "regression_slow_c8_4") else None
    require(job["exclusive_group"] == expected_group, f"{name} has the exclusive group {job['exclusive_group']!r}, it must have {expected_group!r}")
  entries_of_the_browser_test = [name for name in by_name if name.startswith("mutation_c8_4_")]
  require(len(entries_of_the_browser_test) >= 5 and "regression_slow_c8_4" in by_name, f"the browser test entries or gate are missing from the plan: {entries_of_the_browser_test}")
  tools_with_the_texts_only_option = sorted(path.stem for path in phase_tools if "--check-the-mutation-texts-only" in path.read_text(encoding="utf-8"))
  require(len(tools_with_the_texts_only_option) >= 3, "fewer than three phase tools have the texts-only option")
  stage_0_jobs = sorted(job["name"] for job in plan if job["stage"] == 0)
  require(stage_0_jobs == sorted("stage_0_the_texts_of_" + stem for stem in tools_with_the_texts_only_option), f"the stage 0 jobs {stage_0_jobs} are not one for each phase tool that has the texts-only option")
  for job in plan:
    if job["stage"] == 0:
      require(job["command"][3:] == ["--check-the-mutation-texts-only"] and job["command"][0] == python_3_12, f"{job['name']} is not `python -B <tool> --check-the-mutation-texts-only`")
  final_jobs = sorted((job for job in plan if job["name"].startswith("final_")), key=lambda job: job["stage"])
  expected_final_steps = [(4, python_3_9, "run_all_gates.py"), (5, python_3_12, "write_the_repository_contract_status_table.py"), (6, python_3_12, "run_all_gates.py"),
                          (7, python_3_12, "report_which_mutation_evidence_still_describes_the_current_files.py"), (8, python_3_12, "release_to_github_directory.py")]
  require([job["stage"] for job in final_jobs] == [4, 5, 6, 7, 8], f"the final steps are in stages {[job['stage'] for job in final_jobs]}, they must be 4 to 8 one each")
  for job, (stage, interpreter, tool_file_name) in zip(final_jobs, expected_final_steps):
    require(job["command"][0] == interpreter and Path(job["command"][2]).name == tool_file_name and job["pool"] == "final", f"final step {stage} must run {tool_file_name} with {interpreter}: {job['command']}")
  require("--dry-run" in final_jobs[4]["command"] and "--destination" not in final_jobs[4]["command"], "the last final step must be the dry run of the release tool, to its default destination")
  require(final_jobs[0]["command"][3:] == [] and final_jobs[2]["command"][3:] == [], "the two runs of the gates that are not slow (3.9 and 3.12) must have no option (the slow gates are not run in them)")
  # (d) no job runs a program that the queue promises not to run; every job runs a python program that exists in tools/
  for job in plan:
    require(job["command"][0] in (python_3_12, python_3_9), f"{job['name']} does not start with a project interpreter: {job['command'][0]}")
    require(Path(job["command"][2]).parent == PROJECT_ROOT / "tools" and Path(job["command"][2]).is_file(), f"{job['name']} does not run a file of tools/: {job['command'][2]}")
    require(not any(part in FIRST_WORDS_THAT_NO_JOB_OF_THE_QUEUE_MAY_RUN for part in job["command"]), f"{job['name']} runs a program that the queue promises not to run: {job['command']}")
    require(job["seconds_allowed"] >= 600, f"{job['name']} may run only {job['seconds_allowed']} s")
  manifest_entries = json.loads((PROJECT_ROOT / "gates" / "gate_manifest.json").read_text(encoding="utf-8"))["gates"]
  for gate_file_name in slow_gates:
    job = by_name["regression_slow_" + make_the_short_name_of_a_gate_file_by_splitting_its_name(gate_file_name)]
    expected_limit = manifest_entries[gate_file_name]["timeout_seconds"] + 300 if "timeout_seconds" in manifest_entries[gate_file_name] else 6 * 3600
    require(job["seconds_allowed"] == expected_limit, f"{job['name']} may run {job['seconds_allowed']} s; the limit of its gate in the manifest plus 300 s (or 6 hours when the manifest gives none) is {expected_limit} s")
  # (e) the success patterns, on lines that real logs hold and on near misses
  kind_of_the_job_by_name_prefix = (("stage_0_", "the texts of the planted defects"), ("mutation_c3_1_circuit", "a circuit tool"), ("mutation_c4_1_circuit", "a circuit tool"), ("mutation_c5_1_circuit", "a circuit tool"),
                                    ("mutation_c6_2_circuit_complete", "a circuit tool"), ("mutation_", "a mutation entry"), ("regression_slow_", "one slow gate"), ("regression_gates_that_are_not_slow", "the gates that are not slow"),
                                    ("final_4_", "the gates that are not slow"), ("final_5_", "the contract table"), ("final_6_", "the gates that are not slow"), ("final_8_", "the release dry run"))
  numbers_of_the_jobs_tried = 0
  for job in plan:
    if job["name"].startswith("final_7_"):
      continue  # the currency report is judged with a line that must NOT be there; it is tried below
    kind = next(kind for prefix, kind in kind_of_the_job_by_name_prefix if job["name"].startswith(prefix))
    pattern = re.compile(job["success_pattern"], re.MULTILINE)
    lines_that_must_match, lines_that_must_not_match = SAMPLE_LINES_OF_THE_KINDS_OF_JOBS[kind]
    for line in lines_that_must_match:
      require(pattern.search("some earlier output\n" + line + "\n") is not None, f"the success pattern of {job['name']} ({kind}) does not match the line that a real log holds: {line!r}")
    for line in lines_that_must_not_match:
      require(pattern.search("some earlier output\n" + line + "\n") is None, f"the success pattern of {job['name']} ({kind}) matches a near miss that is not a success: {line!r}")
    numbers_of_the_jobs_tried += 1
  currency_job = by_name["final_7_the_currency_report_of_the_mutation_records"]
  require(re.search(currency_job["success_pattern"], "CURRENT      phase_c8_3: the 80 files\n", re.MULTILINE) is not None, "the currency report job does not accept a CURRENT line")
  require(currency_job["forbidden_pattern"] is not None and re.search(currency_job["forbidden_pattern"], "CURRENT      a\nNOT CURRENT  b: 3 changed\n", re.MULTILINE) is not None
          and re.search(currency_job["forbidden_pattern"], "CURRENT      a\nNO RECORD   c: written before the hashes\n", re.MULTILINE) is None, "the currency report job must fail on a NOT CURRENT line and only on that")
  evidence["the_plan_of_the_real_project"] = {"jobs": len(plan), "mutation_entries_of_the_phase_tools": len(expected_mutation_jobs), "circuit_tool_jobs": len(THE_FOUR_CIRCUIT_TOOLS_AND_THEIR_JOBS), "slow_gates": len(slow_gates),
                                              "stage_0_jobs": len(stage_0_jobs), "entries_of_the_browser_test": len(entries_of_the_browser_test), "jobs_whose_success_pattern_was_tried_on_lines": numbers_of_the_jobs_tried}


# ================================================================================================================================================ check 2: the judgement

def check_2_the_judgement_of_a_finished_job_or_raise(evidence: Dict[str, Any]) -> None:
  with a_directory_for_planted_jobs() as directory:
    jobs = [plant_a_job("passes_with_the_line"), plant_a_job("exits_zero_without_the_line", print_the_success_line=False), plant_a_job("exits_one_with_the_line", exit_status=1),
            plant_a_job("has_the_line_and_a_line_that_fails_it", extra_code="print('NOT CURRENT  a record', flush=True)\n", forbidden_pattern="^NOT CURRENT ")]
    completed = run_planted_jobs(directory, jobs)
    require(completed.returncode == 1, f"the queue must exit 1 when jobs failed, it exited {completed.returncode}: {completed.stderr[-300:]}")
    expected = {"passes_with_the_line": ("PASSED", 0, "the success line is there"), "exits_zero_without_the_line": ("FAILED", 0, "the success line is missing"), "exits_one_with_the_line": ("FAILED", 1, "exit status 1"),
                "has_the_line_and_a_line_that_fails_it": ("FAILED", 0, "fails the job")}
    for name, (verdict, exit_status, fragment_of_the_reason) in expected.items():
      result = read_a_result(directory, name)
      require(result["verdict"] == verdict and result["exit_status"] == exit_status and fragment_of_the_reason in result["reason"], f"the result of {name} is {result['verdict']} / {result['exit_status']} / {result['reason']!r}, expected {verdict} / {exit_status} / {fragment_of_the_reason!r}")
      require({"job", "stage", "verdict", "reason", "exit_status", "seconds", "started_at", "ended_at", "command"} <= set(result), f"the result of {name} lacks keys: {sorted(result)}")
    progress = read_the_progress_text(directory)
    for name in expected:
      require(f"STARTED {name} " in progress and f"FINISHED {name}: " in progress, f"the progress file does not say that {name} started and finished")
    require("QUEUE ENDED: 1 jobs passed, 3 failed in this run: exits_one_with_the_line, exits_zero_without_the_line, has_the_line_and_a_line_that_fails_it" in progress, f"the last progress line does not name the three failed jobs:\n{progress}")
    require("THE FINAL STEPS (stages 4 to 8) WERE NOT RUN" in progress, "the progress file must say that the final steps were not run")
    started_words = (directory / "logs" / "passes_with_the_line.started").read_text(encoding="utf-8").split()
    require(len(started_words) == 2 and int(started_words[0]) == int(read_the_words_of_a_planted_log(directory, "passes_with_the_line")["PID"]),
            f"the .started file of a job must hold the process number that the job printed and the time of the start: {started_words}")
  with a_directory_for_planted_jobs() as directory:
    completed = run_planted_jobs(directory, [plant_a_job("passes_alone")])
    require(completed.returncode == 0, f"the queue must exit 0 when every job passed, it exited {completed.returncode}: {completed.stderr[-300:]}")
  code_that_says_what_surrounds_the_job = "print('DRAFT', os.environ.get('AIRS_ZKPR_DRAFT_XML_PATH'), flush=True)\nprint('CWD', os.getcwd(), flush=True)\n"
  environment_without_the_variable = {name: value for name, value in os.environ.items() if name != "AIRS_ZKPR_DRAFT_XML_PATH"}
  with a_directory_for_planted_jobs() as directory:
    stand_in_for_the_xml_of_the_draft = directory / "a_file_that_stands_for_the_xml_of_the_draft.xml"
    stand_in_for_the_xml_of_the_draft.write_text("<rfc/>", encoding="utf-8")
    completed = run_planted_jobs(directory, [plant_a_job("reads_its_surroundings", extra_code=code_that_says_what_surrounds_the_job)], ["--draft-xml-path", str(stand_in_for_the_xml_of_the_draft)], environment=environment_without_the_variable)
    log_text = (directory / "logs" / "reads_its_surroundings.log").read_text(encoding="utf-8")
    require(completed.returncode == 0 and f"DRAFT {stand_in_for_the_xml_of_the_draft.resolve()}\n" in log_text, f"a job must find the XML of the draft in AIRS_ZKPR_DRAFT_XML_PATH when the queue was given it: {log_text!r}")
    require(f"CWD {PROJECT_ROOT}\n" in log_text, f"a job must run in the project's root directory: {log_text!r}")
  with a_directory_for_planted_jobs() as directory:
    completed = run_planted_jobs(directory, [plant_a_job("reads_its_surroundings", extra_code=code_that_says_what_surrounds_the_job)], environment=environment_without_the_variable)
    log_text = (directory / "logs" / "reads_its_surroundings.log").read_text(encoding="utf-8")
    require(completed.returncode == 0 and "DRAFT None\n" in log_text, f"a queue that was not given the XML of the draft must not set AIRS_ZKPR_DRAFT_XML_PATH: {log_text!r}")
  one_good_job = plant_a_job("a_good_job")
  damaged_jobs_files = {
    "an empty list": ([], "must hold a non-empty list of jobs"),
    "a job with a key that is not known": ([{**one_good_job, "surprise": 1}], "is not an object with the keys"),
    "a job without its success pattern": ([{key: value for key, value in one_good_job.items() if key != "success_pattern"}], "is not an object with the keys"),
    "a pool that does not exist": ([{**one_good_job, "pool": "banana"}], "has a pool that is not mutation, regression or final"),
    "a stage that is not a number": ([{**one_good_job, "stage": "one"}], "has a pool that is not mutation, regression or final"),
    "two jobs of one name": ([one_good_job, one_good_job], "two jobs of the jobs file have the same name"),
  }
  for description, (damaged_jobs, fragment_of_the_refusal) in damaged_jobs_files.items():
    with a_directory_for_planted_jobs() as directory:
      refused = run_planted_jobs(directory, damaged_jobs)
      require(refused.returncode != 0 and fragment_of_the_refusal in refused.stderr, f"a jobs file with {description} must be refused with '{fragment_of_the_refusal}': exit {refused.returncode}: {refused.stderr[-300:]}")
      require(not (directory / "logs").exists(), f"a jobs file with {description} was refused, but the queue made its logs directory (it started)")
  evidence["the_judgement"] = {"jobs_judged": 5, "verdicts": {name: expected[name][0] for name in expected}, "damaged_jobs_files_refused": len(damaged_jobs_files)}


# ================================================================================================================================================ check 3: the time limit

def check_3_the_time_limit_ends_the_job_and_its_child_or_raise(evidence: Dict[str, Any]) -> None:
  with a_directory_for_planted_jobs() as directory:
    code_that_starts_a_child = "import subprocess\nchild = subprocess.Popen(['sleep', '600'])\nprint('CHILD', child.pid, flush=True)\n"
    jobs = [plant_a_job("runs_past_its_limit", sleep_seconds=600, extra_code=code_that_starts_a_child, seconds_allowed=2), plant_a_job("runs_after_it", stage=1)]
    started_at = time.monotonic()
    completed = run_planted_jobs(directory, jobs)
    seconds_the_queue_took = time.monotonic() - started_at
    require(completed.returncode == 1, f"the queue must exit 1, it exited {completed.returncode}")
    require(seconds_the_queue_took < 60, f"the queue took {seconds_the_queue_took:.0f} s for a job with a limit of 2 s: the limit did not end it")
    result = read_a_result(directory, "runs_past_its_limit")
    require(result["verdict"] == "FAILED" and "time limit of 2 s" in result["reason"], f"the job that ran past its limit has the result {result['verdict']} / {result['reason']!r}")
    require(read_a_result(directory, "runs_after_it")["verdict"] == "PASSED", "a job after the one that ran past its limit must still run and pass")
    words = read_the_words_of_a_planted_log(directory, "runs_past_its_limit")
    require("PID" in words and "CHILD" in words, "the log of the job that ran past its limit has no PID and CHILD line")
    for key in ("PID", "CHILD"):
      wait_until(lambda key=key: not tell_whether_a_process_is_running(int(words[key])), 10, f"the process {int(words[key])} ({key}) of the job that ran past its limit has ended")
  evidence["the_time_limit"] = {"seconds_the_queue_took_for_a_job_with_a_limit_of_2_s": round(seconds_the_queue_took, 1), "job_and_child_ended": True}


# ================================================================================================================================================ check 4: stages, pools, groups

def check_4_stages_pools_and_exclusive_groups_or_raise(evidence: Dict[str, Any]) -> None:
  with a_directory_for_planted_jobs() as directory:
    stage_1_mutation = ["m1", "m2", "m3", "g1", "g2"]
    jobs = [plant_a_job("m1", sleep_seconds=1.0), plant_a_job("m2", sleep_seconds=1.0), plant_a_job("m3", sleep_seconds=1.0),
            plant_a_job("g1", sleep_seconds=1.0, exclusive_group="a_group_of_the_gate"), plant_a_job("g2", sleep_seconds=1.0, exclusive_group="a_group_of_the_gate"),
            plant_a_job("r1", pool="regression", sleep_seconds=1.0), plant_a_job("r2", pool="regression", sleep_seconds=1.0), plant_a_job("later_stage", stage=2, sleep_seconds=0.2)]
    completed = run_planted_jobs(directory, jobs, ["--mutation-jobs-at-once", "2", "--regression-jobs-at-once", "1"])
    require(completed.returncode == 0, f"the planted jobs must all pass, the queue exited {completed.returncode}")
    intervals = read_the_intervals_of_planted_jobs(directory, [job["name"] for job in jobs])
    together_of_the_mutation_pool = tell_the_greatest_number_of_jobs_that_ran_together({name: intervals[name] for name in stage_1_mutation})
    require(together_of_the_mutation_pool == 2, f"with --mutation-jobs-at-once 2 the greatest number of mutation jobs that ran together was {together_of_the_mutation_pool}")
    together_of_the_regression_pool = tell_the_greatest_number_of_jobs_that_ran_together({name: intervals[name] for name in ("r1", "r2")})
    require(together_of_the_regression_pool == 1, f"with --regression-jobs-at-once 1 the two regression jobs ran together ({together_of_the_regression_pool})")
    together_of_both_pools = tell_the_greatest_number_of_jobs_that_ran_together({name: intervals[name] for name in stage_1_mutation + ["r1", "r2"]})
    require(together_of_both_pools >= 3, f"the two pools must be counted separately (two mutation and one regression job may run together); the greatest number together was {together_of_both_pools}")
    first, second = sorted((intervals["g1"], intervals["g2"]))
    require(first[1] <= second[0], f"the two jobs of one exclusive group ran together: {intervals['g1']} and {intervals['g2']}")
    end_of_stage_1 = max(intervals[name][1] for name in stage_1_mutation + ["r1", "r2"])
    require(intervals["later_stage"][0] >= end_of_stage_1, f"the job of stage 2 started at {intervals['later_stage'][0]}, before the last job of stage 1 ended at {end_of_stage_1}")
  # The first scenario above cannot tell a missing lock: with room for two jobs and five waiting, the two jobs of the group start one after the other whatever the lock does (found 2026-12-18 by the mutation run of
  # this gate: the mutants "the group is not locked" and "the lock is shared" survived). Here the pool has room for all three jobs at once, so only the lock keeps the two jobs of the group apart.
  with a_directory_for_planted_jobs() as directory:
    jobs = [plant_a_job("h1", sleep_seconds=1.0, exclusive_group="a_group_of_the_gate"), plant_a_job("h2", sleep_seconds=1.0, exclusive_group="a_group_of_the_gate"), plant_a_job("h3", sleep_seconds=1.0)]
    completed = run_planted_jobs(directory, jobs, ["--mutation-jobs-at-once", "3"])
    require(completed.returncode == 0, f"the three planted jobs must all pass, the queue exited {completed.returncode}")
    intervals_with_room = read_the_intervals_of_planted_jobs(directory, ["h1", "h2", "h3"])
    first_of_the_group, second_of_the_group = sorted((intervals_with_room["h1"], intervals_with_room["h2"]))
    require(first_of_the_group[1] <= second_of_the_group[0], f"the two jobs of one exclusive group ran together although the pool had room for both: {intervals_with_room['h1']} and {intervals_with_room['h2']}")
    require(tell_the_greatest_number_of_jobs_that_ran_together(intervals_with_room) == 2, "a job that is in no group must run together with a job of the group (the lock holds back the second job of the group only)")
  # A lock that is never given back (found 2026-12-18: the mutant "the lock is never given back" survived the scenarios above). In them another job is running when the first job of the group ends, and the
  # loop of the runner then moves its variable on to that other job, which lets the finished job's lock file go by itself. Here the two jobs of the group are the only jobs: after the first one ends
  # nothing moves the variable on, so a runner that does not give the lock back itself keeps the second job waiting for ever (the time limit of the run is short, so that this ends in a refusal).
  with a_directory_for_planted_jobs() as directory:
    jobs = [plant_a_job("k1", sleep_seconds=0.5, exclusive_group="a_group_of_the_gate"), plant_a_job("k2", sleep_seconds=0.5, exclusive_group="a_group_of_the_gate")]
    completed = run_planted_jobs(directory, jobs, ["--mutation-jobs-at-once", "3"], timeout_seconds=40)
    require(completed.returncode == 0, f"the two jobs of a group that are the only jobs must both pass, the queue exited {completed.returncode}")
    intervals_of_the_only_two_jobs = read_the_intervals_of_planted_jobs(directory, ["k1", "k2"])
    first_of_the_only_two, second_of_the_only_two = sorted((intervals_of_the_only_two_jobs["k1"], intervals_of_the_only_two_jobs["k2"]))
    require(first_of_the_only_two[1] <= second_of_the_only_two[0], f"the two jobs of one exclusive group ran together: {intervals_of_the_only_two_jobs['k1']} and {intervals_of_the_only_two_jobs['k2']}")
  with a_directory_for_planted_jobs() as directory:
    jobs = [plant_a_job(name, sleep_seconds=0.6) for name in ("n1", "n2", "n3")] + [plant_a_job(name, pool="final", sleep_seconds=0.6) for name in ("f1", "f2")]
    completed = run_planted_jobs(directory, jobs, ["--mutation-jobs-at-once", "1"])
    require(completed.returncode == 0, f"the queue exited {completed.returncode}")
    together_when_the_limit_is_one = tell_the_greatest_number_of_jobs_that_ran_together(read_the_intervals_of_planted_jobs(directory, ["n1", "n2", "n3"]))
    require(together_when_the_limit_is_one == 1, f"with --mutation-jobs-at-once 1 {together_when_the_limit_is_one} jobs ran together")
    together_in_the_final_pool = tell_the_greatest_number_of_jobs_that_ran_together(read_the_intervals_of_planted_jobs(directory, ["f1", "f2"]))
    require(together_in_the_final_pool == 1, f"the pool of the final steps runs one job at a time, {together_in_the_final_pool} ran together")
  with a_directory_for_planted_jobs() as directory:
    jobs = [plant_a_job("stage_1_job"), plant_a_job("stage_3_job", stage=3), plant_a_job("stage_4_job_of_the_final_steps", stage=4, pool="final")]
    without_the_flag = run_planted_jobs(directory, jobs)
    require(without_the_flag.returncode == 0, f"the queue must exit 0, it exited {without_the_flag.returncode}: {without_the_flag.stderr[-300:]}")
    require(read_a_result(directory, "stage_3_job")["verdict"] == "PASSED" and read_a_result(directory, "stage_1_job")["verdict"] == "PASSED", "the jobs of the stages 1 to 3 must run without the flag of the final steps")
    require(not (directory / "logs" / "stage_4_job_of_the_final_steps.started").exists(), "a job of stage 4 was started without --run-the-final-steps")
    require("THE FINAL STEPS (stages 4 to 8) WERE NOT RUN" in read_the_progress_text(directory), "the progress file must say that the final steps were not run")
    with_the_flag = run_planted_jobs(directory, jobs, ["--run-the-final-steps"])
    require(with_the_flag.returncode == 0 and read_a_result(directory, "stage_4_job_of_the_final_steps")["verdict"] == "PASSED", f"with --run-the-final-steps the job of stage 4 must run and pass: exit {with_the_flag.returncode}")
    last_progress_line = read_the_progress_text(directory).strip().splitlines()[-1]
    require("THE FINAL STEPS" not in last_progress_line, f"the run that did the final steps must not say that they were not run: {last_progress_line}")
  evidence["stages_pools_and_groups"] = {"greatest_number_of_mutation_jobs_together_when_the_limit_is_2": together_of_the_mutation_pool, "greatest_number_of_regression_jobs_together_when_the_limit_is_1": together_of_the_regression_pool,
                                        "greatest_number_of_jobs_of_both_pools_together": together_of_both_pools, "greatest_number_together_when_the_limit_is_1": together_when_the_limit_is_one}


# ================================================================================================================================================ check 5: resuming

def make_a_job_that_counts_its_runs(name: str, counter_path: Path, fails_until_run_number: int = 0, always_fails: bool = False) -> Dict[str, Any]:
  extra_code = ("import pathlib\n" f"counter = pathlib.Path({str(counter_path)!r})\n" "runs = (int(counter.read_text()) if counter.exists() else 0) + 1\n" "counter.write_text(str(runs))\n")
  if always_fails:
    return plant_a_job(name, print_the_success_line=False, extra_code=extra_code)
  if fails_until_run_number:
    extra_code += f"if runs < {fails_until_run_number}:\n  print('this run fails', flush=True)\n  sys.exit(3)\n"
  return plant_a_job(name, extra_code=extra_code)


def read_a_counter(path: Path) -> int:
  return int(path.read_text(encoding="utf-8")) if path.is_file() else 0


def check_5_resuming_or_raise(evidence: Dict[str, Any]) -> None:
  with a_directory_for_planted_jobs() as directory:
    counters = {name: directory / f"counter_of_{name}.txt" for name in ("passes", "flaky", "broken")}
    jobs = [make_a_job_that_counts_its_runs("passes", counters["passes"]), make_a_job_that_counts_its_runs("flaky", counters["flaky"], fails_until_run_number=2),
            make_a_job_that_counts_its_runs("broken", counters["broken"], always_fails=True)]
    first_run = run_planted_jobs(directory, jobs)
    require(first_run.returncode == 1, f"the first run must exit 1, it exited {first_run.returncode}")
    verdicts_after_the_first_run = {name: read_a_result(directory, name)["verdict"] for name in counters}
    require(verdicts_after_the_first_run == {"passes": "PASSED", "flaky": "FAILED", "broken": "FAILED"}, f"after the first run the verdicts are {verdicts_after_the_first_run}")
    started_at_of_the_passing_job = read_a_result(directory, "passes")["started_at"]
    second_run = run_planted_jobs(directory, jobs)
    require(second_run.returncode == 1, f"a run that leaves failed jobs as they are must exit 1, it exited {second_run.returncode}")
    require({name: read_a_counter(path) for name, path in counters.items()} == {"passes": 1, "flaky": 1, "broken": 1}, "the second run (no flags) ran a job again")
    require("QUEUE STARTED: 0 jobs (2 that failed in an earlier run are left as they are)" in read_the_progress_text(directory), "the progress file does not say that two failed jobs were left as they are")
    require(read_a_result(directory, "passes")["started_at"] == started_at_of_the_passing_job, "the result of the job that passed was written again")
    third_run = run_planted_jobs(directory, jobs, ["--again-failed"])
    require(third_run.returncode == 1, f"the run with --again-failed must exit 1 (the broken job fails again), it exited {third_run.returncode}")
    require({name: read_a_counter(path) for name, path in counters.items()} == {"passes": 1, "flaky": 2, "broken": 2}, "--again-failed must run the two failed jobs again and not the passed one")
    require(read_a_result(directory, "flaky")["verdict"] == "PASSED" and read_a_result(directory, "broken")["verdict"] == "FAILED", "after --again-failed the flaky job must pass and the broken one fail")
    fourth_run = run_planted_jobs(directory, jobs, ["--again", "passes"])
    require(fourth_run.returncode == 1, f"the run with --again passes must exit 1 (the broken job is left as it is), it exited {fourth_run.returncode}")
    require({name: read_a_counter(path) for name, path in counters.items()} == {"passes": 2, "flaky": 2, "broken": 2}, "--again passes must run the passed job again and nothing else")
    unknown_name_run = run_planted_jobs(directory, jobs, ["--again", "a_job_that_does_not_exist"])
    require(unknown_name_run.returncode != 0 and "unknown job name(s) in --again: a_job_that_does_not_exist" in unknown_name_run.stderr, f"a name that is no job must be refused: {unknown_name_run.returncode} {unknown_name_run.stderr[-200:]}")
    without_the_broken_job = run_planted_jobs(directory, [job for job in jobs if job["name"] != "broken"])
    require(without_the_broken_job.returncode == 0, f"when every job of the list has passed the queue must exit 0, it exited {without_the_broken_job.returncode}")
  evidence["resuming"] = {"counters_after_the_first_run": {"passes": 1, "flaky": 1, "broken": 1}, "counters_after_again_failed": {"passes": 1, "flaky": 2, "broken": 2}, "counters_after_again_passes": {"passes": 2, "flaky": 2, "broken": 2}}


# ================================================================================================================================================ check 6: stopping

def check_6_stopping_ends_the_jobs_and_the_next_run_runs_them_again_or_raise(evidence: Dict[str, Any]) -> None:
  with a_directory_for_planted_jobs() as directory:
    code_that_starts_a_child = "import subprocess\nchild = subprocess.Popen(['sleep', '600'])\nprint('CHILD', child.pid, flush=True)\n"
    long_jobs = [plant_a_job("long_running", sleep_seconds=120, extra_code=code_that_starts_a_child, seconds_allowed=300), plant_a_job("waits_for_the_stage_before", stage=2)]
    jobs_file = write_a_jobs_file(directory, long_jobs)
    tool = start_the_queue_tool_in_the_background(["--run", "--jobs-file", str(jobs_file), "--logs-directory", str(directory / "logs"), *OPTIONS_THAT_MAKE_THE_QUEUE_FAST_FOR_PLANTED_JOBS], directory)
    try:
      wait_until(lambda: (directory / "logs" / "long_running.log").is_file() and "CHILD" in (directory / "logs" / "long_running.log").read_text(encoding="utf-8"), 30, "the job long_running has started its child")
      words = read_the_words_of_a_planted_log(directory, "long_running")
      tool.send_signal(signal.SIGINT)  # (a stop by SIGTERM is tried in check 8; the queue handles both the same way)
      try:
        exit_status_of_the_stopped_tool = tool.wait(timeout=60)
      except subprocess.TimeoutExpired as problem:
        raise AssertionError("the queue did not end within 60 s of SIGINT") from problem
    finally:
      end_the_tool_if_it_still_runs(tool)
    require(exit_status_of_the_stopped_tool == 1, f"a stopped queue must exit 1, it exited {exit_status_of_the_stopped_tool}")
    result = read_a_result(directory, "long_running")
    require(result["verdict"] == "NOT_FINISHED" and "told to stop" in result["reason"], f"the stopped job has the result {result['verdict']} / {result['reason']!r}, expected NOT_FINISHED / ... told to stop")
    for key in ("PID", "CHILD"):
      wait_until(lambda key=key: not tell_whether_a_process_is_running(int(words[key])), 10, f"the process {int(words[key])} ({key}) of the stopped job has ended")
    require(not (directory / "logs" / "waits_for_the_stage_before.started").exists() and not (directory / "logs" / "waits_for_the_stage_before.log").exists(), "a waiting job was started by a queue that was told to stop")
    require("STOP REQUESTED" in read_the_progress_text(directory), "the progress file does not say that a stop was requested")
    quick_jobs = [plant_a_job("long_running"), plant_a_job("waits_for_the_stage_before", stage=2)]
    completed = run_planted_jobs(directory, quick_jobs)
    require(completed.returncode == 0, f"the run after the stop must run the stopped job again without being asked and pass, it exited {completed.returncode}: {completed.stderr[-300:]}")
    require(read_a_result(directory, "long_running")["verdict"] == "PASSED" and read_a_result(directory, "waits_for_the_stage_before")["verdict"] == "PASSED", "after the stop both jobs must pass in the next run")
  evidence["stopping"] = {"exit_status_of_the_stopped_queue": exit_status_of_the_stopped_tool, "verdict_of_the_stopped_job": "NOT_FINISHED", "job_and_child_ended": True, "the_next_run_passed_both_jobs": True}


# ================================================================================================================================================ check 7: two runners, a job of an earlier run

def check_7_a_second_runner_and_a_live_job_of_an_earlier_run_are_refused_or_raise(evidence: Dict[str, Any]) -> None:
  with a_directory_for_planted_jobs() as directory:
    first_jobs_file = write_a_jobs_file(directory, [plant_a_job("holds_the_directory", sleep_seconds=60, seconds_allowed=300)], "first_jobs.json")
    first_runner = start_the_queue_tool_in_the_background(["--run", "--jobs-file", str(first_jobs_file), "--logs-directory", str(directory / "logs"), *OPTIONS_THAT_MAKE_THE_QUEUE_FAST_FOR_PLANTED_JOBS], directory)
    try:
      wait_until(lambda: (directory / "logs" / "holds_the_directory.log").is_file() and "PID" in (directory / "logs" / "holds_the_directory.log").read_text(encoding="utf-8"), 30, "the first runner has started its job")
      second_jobs_file = write_a_jobs_file(directory, [plant_a_job("another_job")], "second_jobs.json")
      second_runner = run_the_queue_tool(["--run", "--jobs-file", str(second_jobs_file), "--logs-directory", str(directory / "logs"), *OPTIONS_THAT_MAKE_THE_QUEUE_FAST_FOR_PLANTED_JOBS], 60)
      require(second_runner.returncode != 0 and "queue_runner.lock" in second_runner.stderr, f"a second runner on the same logs directory must be refused, naming the lock: exit {second_runner.returncode}: {second_runner.stderr[-300:]}")
      require(not (directory / "logs" / "another_job.started").exists(), "the refused second runner started a job")
    finally:
      end_the_tool_if_it_still_runs(first_runner)
  with a_directory_for_planted_jobs() as directory:
    (directory / "logs").mkdir()
    process_of_an_earlier_run = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)"])
    try:
      (directory / "logs" / "job_of_an_earlier_run.started").write_text(f"{process_of_an_earlier_run.pid} 2026-01-01T00:00:00+00:00\n", encoding="utf-8")
      refused = run_planted_jobs(directory, [plant_a_job("job_of_an_earlier_run")])
      require(refused.returncode != 0 and f"REFUSED: the job job_of_an_earlier_run of an earlier run is still running (process {process_of_an_earlier_run.pid})" in refused.stderr,
              f"a job of an earlier run that is still alive must be refused by name and process number: exit {refused.returncode}: {refused.stderr[-300:]}")
      require(process_of_an_earlier_run.poll() is None, "the queue ended a process that it did not start")
    finally:
      process_of_an_earlier_run.kill()
      process_of_an_earlier_run.wait()
    process_that_has_ended = subprocess.Popen([sys.executable, "-c", "pass"])
    process_that_has_ended.wait()
    (directory / "logs" / "job_of_an_earlier_run.started").write_text(f"{process_that_has_ended.pid} 2026-01-01T00:00:00+00:00\n", encoding="utf-8")
    completed = run_planted_jobs(directory, [plant_a_job("job_of_an_earlier_run")])
    require(completed.returncode == 0 and read_a_result(directory, "job_of_an_earlier_run")["verdict"] == "PASSED", f"a job of an earlier run whose process has ended must be run again: exit {completed.returncode}: {completed.stderr[-300:]}")
  evidence["two_runners"] = {"second_runner_refused_naming_the_lock": True, "live_job_of_an_earlier_run_refused_and_not_ended": True, "dead_job_of_an_earlier_run_run_again": True}


# ================================================================================================================================================ check 8: memory and pace

def check_8_no_start_below_the_memory_asked_and_no_two_starts_closer_than_the_pace_asked_or_raise(evidence: Dict[str, Any]) -> None:
  with a_directory_for_planted_jobs() as directory:
    jobs_file = write_a_jobs_file(directory, [plant_a_job("needs_more_memory_than_there_is")])
    tool = start_the_queue_tool_in_the_background(["--run", "--jobs-file", str(jobs_file), "--logs-directory", str(directory / "logs"), "--seconds-between-two-starts", "0", "--seconds-between-two-looks", "0.1",
                                                   "--minimum-available-memory-megabytes", "1000000000"], directory)
    try:
      wait_until(lambda: (directory / "logs" / "progress.txt").is_file(), 20, "the queue has written its first progress line")
      time.sleep(3.0)
      require(tool.poll() is None, "the queue ended although no job can start (it must wait for memory)")
      require(not (directory / "logs" / "needs_more_memory_than_there_is.started").exists() and not (directory / "logs" / "needs_more_memory_than_there_is.log").exists(), "a job was started with less available memory than asked")
      tool.send_signal(signal.SIGTERM)
      try:
        exit_status = tool.wait(timeout=60)
      except subprocess.TimeoutExpired as problem:
        raise AssertionError("the queue did not end within 60 s of SIGTERM") from problem
    finally:
      end_the_tool_if_it_still_runs(tool)
    require(exit_status == 1 and "STOP REQUESTED" in read_the_progress_text(directory), f"the queue that waited for memory must end with status 1 and say STOP REQUESTED (status {exit_status})")
  with a_directory_for_planted_jobs() as directory:
    jobs = [plant_a_job("p1", sleep_seconds=0.1), plant_a_job("p2", sleep_seconds=0.1), plant_a_job("p3", sleep_seconds=0.1)]
    completed = run_planted_jobs(directory, jobs, options=["--seconds-between-two-starts", "2", "--seconds-between-two-looks", "0.1", "--minimum-available-memory-megabytes", "1"])
    require(completed.returncode == 0, f"the queue exited {completed.returncode}")
    starts = sorted(read_the_intervals_of_planted_jobs(directory, ["p1", "p2", "p3"]).values())
    gaps = [later[0] - earlier[0] for earlier, later in zip(starts, starts[1:])]
    require(all(gap >= 1.9 for gap in gaps), f"with --seconds-between-two-starts 2 the jobs started {gaps} seconds apart")
  evidence["memory_and_pace"] = {"no_job_started_below_the_memory_asked": True, "seconds_between_the_starts_when_2_were_asked": [round(gap, 2) for gap in gaps]}


# ================================================================================================================================================ the checks

def make_a_check(number: int, label: str, check_function: Callable[[Dict[str, Any]], None]) -> Callable[[Dict[str, Any]], None]:
  def run_one_check(evidence: Dict[str, Any]) -> None:
    print(f"[{number}/{NUMBER_OF_CHECKS}] {label} ...", flush=True)
    check_function(evidence)
    print("      PASS", flush=True)
  run_one_check.__name__ = "run_check_" + str(number)
  return run_one_check


NUMBER_OF_CHECKS = 8
CHECKS = [
  ("the plan of the real project", make_a_check(1, "the plan: one job for every entry of every phase tool, every slow gate, the stages, the group, the final steps, the success patterns", check_1_the_plan_of_the_real_project_or_raise)),
  ("the judgement", make_a_check(2, "exit status and success line decide: a skipped gate has not passed", check_2_the_judgement_of_a_finished_job_or_raise)),
  ("the time limit", make_a_check(3, "a job past its limit and its child are ended and the queue goes on", check_3_the_time_limit_ends_the_job_and_its_child_or_raise)),
  ("stages, pools and groups", make_a_check(4, "stages in order, the limit of each pool, no two jobs of one group together", check_4_stages_pools_and_exclusive_groups_or_raise)),
  ("resuming", make_a_check(5, "what passed is not run again, what failed only when asked, an unknown name is refused", check_5_resuming_or_raise)),
  ("stopping", make_a_check(6, "SIGINT ends the jobs and their children, NOT_FINISHED, the next run runs them again", check_6_stopping_ends_the_jobs_and_the_next_run_runs_them_again_or_raise)),
  ("two runners", make_a_check(7, "a second runner and a live job of an earlier run are refused and never ended", check_7_a_second_runner_and_a_live_job_of_an_earlier_run_are_refused_or_raise)),
  ("memory and pace", make_a_check(8, "no start below the memory asked, no two starts closer than the pace asked", check_8_no_start_below_the_memory_asked_and_no_two_starts_closer_than_the_pace_asked_or_raise))]
if len(CHECKS) != NUMBER_OF_CHECKS:
  raise AssertionError("NUMBER_OF_CHECKS must be the number of checks in CHECKS")


def main() -> None:
  started_at = time.monotonic()
  print("=== Phase 8 gate C8.10: THE FINAL VALIDATION QUEUE ===")
  evidence: Dict[str, Any] = {"written_by_gate": Path(__file__).name}
  for _description, check in CHECKS:
    check(evidence)
  evidence["gate_seconds"] = round(time.monotonic() - started_at, 1)
  toolchain.write_evidence_json("phase_c8_10_final_validation_queue", evidence)
  print()
  print(f"=== ALL PHASE 8 FINAL VALIDATION QUEUE (C8.10) CHECKS PASS === ({evidence['gate_seconds']} s)")


if __name__ == "__main__":
  main()
