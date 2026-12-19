"""Makes the two packages of the release from a CLEAN EXPORT of the release files, then installs each ALONE into an empty environment and runs the bundled test vectors against the installed copy
(`make packages`; gate C8.3 calls this tool and then checks what it made). Nothing is uploaded or published: the build is local (DECISIONS F60; publishing is the human's act, RC-17).

The packages are named `airs-zero-knowledge-privacy-recipes`: a Python wheel and a source distribution (`python -m build`, `pyproject.toml` and `setup.py`), and an npm tarball (`npm pack`,
`package.json`). They are built from an EXPORT of the release files and never from the working tree, because the export is exactly what the human publishes:
  - in the master tree the export is made by tools/release_to_github_directory.py with the release manifest (the same files, the same secret scan, the same checks of the parameter records), into
    a ledger of its own so that the real ledger of `make release` is not touched, and the master README is copied over README.md as the Makefile step does;
  - in a checkout of the release repository (no release/ directory: it is never released) the checkout is copied without .git, node_modules, the virtual environments and build/.

The Python build runs with `--no-isolation`, so it uses the build backend that requirements-dev.txt pins and `python -m build` checks it against pyproject.toml (no download). SOURCE_DATE_EPOCH is
fixed so that the members of the archives carry the same time on every build.

Then, unless --only-build:
  - PYTHON: a new virtual environment; the wheel is installed with `--no-index` from a wheel cache of its pinned requirements (the cache is filled from the package index when it does not hold
    them, and the report says which happened); tools/installed_package_checks/run_the_bundled_vectors_against_the_installed_python_package.py runs with `-I -B` in an EMPTY directory with a
    minimal environment (no AIRS_ZKPR_* variable that could point the package back at the repository);
  - NPM: a new project; the tarball is installed with `npm install --ignore-scripts` (dependencies from the npm cache or the registry); the program of
    tools/installed_package_checks/run_the_bundled_vectors_against_the_installed_npm_package.mjs runs there.
Each program prints one JSON document on its last line; this tool keeps it in the report and exits 1 when a program found a mismatch, an import that failed or a side effect.

Usage: .venv312/bin/python tools/build_the_two_packages_from_a_clean_export_and_install_each_alone.py [--output-directory DIR] [--wheel-cache-directory DIR] [--only-build] [--export-directory DIR] [--report-file FILE]
The export is made outside the repository (the release tool refuses a destination inside its source tree): in a new directory of the temporary directory, removed when this tool ends, unless
--export-directory names one (then it is kept for the caller, who owns it).
Exit status: 0 everything done and clean; 1 a step failed or a program found a problem (named); 2 a precondition is missing (named); 3 the npm install was IMPOSSIBLE here (neither the npm cache nor the
registry can supply the dependencies): the packages were built and the Python install was checked, the npm install was not, and the report says so (a skip is never a pass).
Network use: `pip download` into the wheel cache when it lacks a pinned requirement, and `npm install` when the npm cache lacks a dependency; nothing else.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

PROJECT_ROOT = Path(__file__).resolve().parent.parent
NAME_OF_THE_PACKAGE = "airs-zero-knowledge-privacy-recipes"
DEFAULT_OUTPUT_DIRECTORY = PROJECT_ROOT / "build" / "packages"
DEFAULT_WHEEL_CACHE_DIRECTORY = PROJECT_ROOT / "build" / "wheel_cache_of_the_pinned_runtime_requirements"
# 2026-12-17T00:00:00Z: a fixed instant, so that the time recorded for the members of the archives does not depend on when the build was made
SOURCE_DATE_EPOCH_USED_FOR_THE_BUILD = "1797465600"
NAME_OF_THE_PYTHON_PROGRAM = "run_the_bundled_vectors_against_the_installed_python_package.py"
NAME_OF_THE_NPM_PROGRAM = "run_the_bundled_vectors_against_the_installed_npm_package.mjs"
DIRECTORY_OF_THE_PROGRAMS_THAT_RUN_IN_THE_INSTALLED_ENVIRONMENTS = PROJECT_ROOT / "tools" / "installed_package_checks"
EXIT_CODE_SUCCESS = 0
EXIT_CODE_A_STEP_FAILED_OR_A_PROGRAM_FOUND_A_PROBLEM = 1
EXIT_CODE_A_PRECONDITION_IS_MISSING = 2
EXIT_CODE_THE_NPM_INSTALL_WAS_IMPOSSIBLE_HERE = 3
SECONDS_ALLOWED_FOR_A_BUILD_STEP = 900
SECONDS_ALLOWED_FOR_AN_INSTALL_STEP = 900
SECONDS_ALLOWED_FOR_A_PROGRAM_THAT_RUNS_THE_VECTORS = 3600
TEXTS_THAT_SHOW_THAT_NO_NETWORK_AND_NO_CACHE_COULD_SUPPLY_A_PACKAGE = ("ENOTFOUND", "EAI_AGAIN", "ECONNREFUSED", "ETIMEDOUT", "ENETUNREACH", "ENOTCACHED", "network", "offline")


class PackagesToolRefusal(Exception):
  """A step failed or a precondition is missing; the message names it (and never holds a secret: no step here uses one)."""

  def __init__(self, message: str, exit_code: int = EXIT_CODE_A_STEP_FAILED_OR_A_PROGRAM_FOUND_A_PROBLEM):
    super().__init__(message)
    self.exit_code = exit_code


def say(text: str) -> None:
  print(text, flush=True)


def compute_sha256_hexadecimal_of_file(path: Path) -> str:
  digest = hashlib.sha256()
  with open(path, "rb") as opened_file:
    for block in iter(lambda: opened_file.read(1024 * 1024), b""):
      digest.update(block)
  return digest.hexdigest()


def run_a_command_and_keep_its_output(label: str, command: List[str], working_directory: Path, log_path: Path, environment: Optional[Dict[str, str]], timeout_seconds: int) -> subprocess.CompletedProcess:
  """Runs the command, writes everything it printed to the log file, and returns the finished process (the caller decides whether a nonzero status is a refusal)."""
  log_path.parent.mkdir(parents=True, exist_ok=True)
  started_at = time.monotonic()
  try:
    finished = subprocess.run(command, cwd=str(working_directory), env=environment, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout_seconds, check=False)
  except subprocess.TimeoutExpired as problem:
    log_path.write_bytes((problem.stdout or b"") + b"\nTIMED OUT after " + str(timeout_seconds).encode() + b" seconds\n")
    raise PackagesToolRefusal(f"{label}: did not finish within {timeout_seconds} seconds (log: {log_path})")
  log_path.write_bytes(finished.stdout)
  say(f"  {label}: exit status {finished.returncode} in {time.monotonic() - started_at:.1f} s (log: {log_path})")
  return finished


def run_a_command_that_must_succeed(label: str, command: List[str], working_directory: Path, log_path: Path, environment: Optional[Dict[str, str]], timeout_seconds: int) -> subprocess.CompletedProcess:
  finished = run_a_command_and_keep_its_output(label, command, working_directory, log_path, environment, timeout_seconds)
  if finished.returncode != 0:
    tail = finished.stdout.decode("utf-8", "replace").strip().splitlines()[-12:]
    raise PackagesToolRefusal(f"{label} failed with exit status {finished.returncode}; the last lines of its output:\n    " + "\n    ".join(tail))
  return finished


def make_the_environment_of_a_build() -> Dict[str, str]:
  environment = {name: value for name, value in os.environ.items() if not name.startswith("AIRS_ZKPR_") and name not in ("PYTHONPATH", "PYTHONHOME")}
  environment["SOURCE_DATE_EPOCH"] = SOURCE_DATE_EPOCH_USED_FOR_THE_BUILD
  environment["PYTHONDONTWRITEBYTECODE"] = "1"
  # `python -m build` prints a warning when both of these are set (some terminals set both); the build must print no warning that is not the build's own
  environment.pop("FORCE_COLOR", None)
  environment["NO_COLOR"] = "1"
  return environment


def make_the_minimal_environment_of_an_installed_program(home_directory: Path) -> Dict[str, str]:
  """No AIRS_ZKPR_* variable (each of them can point the package back at the repository), no PYTHONPATH, no user site: only what a program needs to start."""
  return {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(home_directory), "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"}


def make_a_clean_export_of_the_release_files(export_directory: Path, output_directory: Path) -> Dict[str, Any]:
  if export_directory.exists():
    shutil.rmtree(export_directory)
  export_directory.mkdir(parents=True)
  manifest_path = PROJECT_ROOT / "release" / "release_manifest.json"
  master_readme_path = PROJECT_ROOT / "github-README.md"
  if manifest_path.is_file() and master_readme_path.is_file():
    say("  export: the master tree: tools/release_to_github_directory.py with the release manifest, into a ledger of its own")
    run_a_command_that_must_succeed("the export of the release files", [sys.executable, str(PROJECT_ROOT / "tools" / "release_to_github_directory.py"), "--destination", str(export_directory),
                                    "--ledger", str(output_directory / "ledger_of_the_export_of_the_packages.json")], PROJECT_ROOT, output_directory / "logs" / "export.log", None, SECONDS_ALLOWED_FOR_A_BUILD_STEP)
    shutil.copyfile(master_readme_path, export_directory / "README.md")
    kind = "export of the master tree by the release tool, README.md from github-README.md"
  else:
    say("  export: a checkout of the release repository: a copy without .git, node_modules, the virtual environments and build/")
    shutil.rmtree(export_directory)
    shutil.copytree(PROJECT_ROOT, export_directory, symlinks=False, ignore=shutil.ignore_patterns(".git", "node_modules", ".venv*", "build", "__pycache__", "*.pyc"))
    kind = "copy of a checkout of the release repository"
  if not (export_directory / "README.md").is_file():
    raise PackagesToolRefusal("the export has no README.md (pyproject.toml names it as the long description)", EXIT_CODE_A_PRECONDITION_IS_MISSING)
  return {"kind": kind, "directory": str(export_directory)}


def build_the_python_distributions(export_directory: Path, distribution_directory: Path, log_directory: Path) -> List[Path]:
  before = set(distribution_directory.glob("*"))
  environment = make_the_environment_of_a_build()
  check = subprocess.run([sys.executable, "-c", "import build, setuptools; print(build.__version__, setuptools.__version__)"], capture_output=True, text=True, env=environment)
  if check.returncode != 0:
    raise PackagesToolRefusal("the packages need the `build` and `setuptools` packages that requirements-dev.txt pins for Python 3.10 and later: run `make build-python-environments` and use the 3.12 environment", EXIT_CODE_A_PRECONDITION_IS_MISSING)
  run_a_command_that_must_succeed("python -m build (the source distribution, then the wheel made FROM it)", [sys.executable, "-m", "build", "--no-isolation", "--outdir", str(distribution_directory), str(export_directory)],
                                  export_directory, log_directory / "python_build.log", environment, SECONDS_ALLOWED_FOR_A_BUILD_STEP)
  made = sorted(set(distribution_directory.glob("*")) - before)
  wheels = [path for path in made if path.suffix == ".whl"]
  sdists = [path for path in made if path.name.endswith(".tar.gz")]
  if len(wheels) != 1 or len(sdists) != 1:
    raise PackagesToolRefusal(f"python -m build made {[path.name for path in made]}; exactly one wheel and one source distribution were expected")
  return [wheels[0], sdists[0]]


def build_the_npm_tarball(export_directory: Path, distribution_directory: Path, log_directory: Path) -> Path:
  finished = run_a_command_that_must_succeed("npm pack", ["npm", "pack", "--ignore-scripts", "--json", "--pack-destination", str(distribution_directory)], export_directory, log_directory / "npm_pack.log", make_the_environment_of_a_build(),
                                             SECONDS_ALLOWED_FOR_A_BUILD_STEP)
  tarballs = sorted(distribution_directory.glob("*.tgz"))
  if len(tarballs) != 1:
    raise PackagesToolRefusal(f"npm pack made {[path.name for path in tarballs]}; exactly one tarball was expected")
  return tarballs[0]


def describe_the_files_of_a_directory(directory: Path) -> List[Dict[str, Any]]:
  return [{"file": path.name, "bytes": path.stat().st_size, "sha256": compute_sha256_hexadecimal_of_file(path)} for path in sorted(directory.glob("*")) if path.is_file()]


def fill_the_wheel_cache_when_it_does_not_hold_the_requirements(venv_python: Path, wheel_path: Path, wheel_cache_directory: Path, log_directory: Path) -> str:
  """'reused' when the cache already holds every requirement of the wheel, else the requirements are downloaded from the package index into it ('downloaded from the package index')."""
  wheel_cache_directory.mkdir(parents=True, exist_ok=True)
  trial = run_a_command_and_keep_its_output("the wheel cache holds every requirement of the wheel?", [str(venv_python), "-m", "pip", "install", "--dry-run", "--no-index", "--find-links", str(wheel_cache_directory), str(wheel_path)],
                                            PROJECT_ROOT, log_directory / "wheel_cache_trial.log", None, SECONDS_ALLOWED_FOR_AN_INSTALL_STEP)
  if trial.returncode == 0:
    return "reused: the cache already held every pinned requirement"
  run_a_command_that_must_succeed("pip download of the requirements of the wheel into the wheel cache", [str(venv_python), "-m", "pip", "download", "--only-binary=:all:", "--dest", str(wheel_cache_directory), str(wheel_path)],
                                  PROJECT_ROOT, log_directory / "wheel_cache_download.log", None, SECONDS_ALLOWED_FOR_AN_INSTALL_STEP)
  return "downloaded from the package index in this run (the cache did not hold every requirement)"


def install_the_wheel_alone_and_run_the_program(wheel_path: Path, environments_directory: Path, wheel_cache_directory: Path, log_directory: Path) -> Dict[str, Any]:
  venv_directory = environments_directory / "python_install"
  empty_directory = environments_directory / "empty_working_directory_of_the_python_program"
  home_directory = environments_directory / "home_of_the_python_program"
  for directory in (venv_directory, empty_directory, home_directory):
    if directory.exists():
      shutil.rmtree(directory)
  empty_directory.mkdir(parents=True)
  home_directory.mkdir(parents=True)
  run_a_command_that_must_succeed("a new virtual environment", [sys.executable, "-m", "venv", str(venv_directory)], PROJECT_ROOT, log_directory / "python_venv.log", None, SECONDS_ALLOWED_FOR_AN_INSTALL_STEP)
  venv_python = venv_directory / "bin" / "python"
  cache_origin = fill_the_wheel_cache_when_it_does_not_hold_the_requirements(venv_python, wheel_path, wheel_cache_directory, log_directory)
  run_a_command_that_must_succeed("pip install of the wheel with --no-index from the wheel cache", [str(venv_python), "-m", "pip", "install", "--no-index", "--find-links", str(wheel_cache_directory), str(wheel_path)],
                                  PROJECT_ROOT, log_directory / "python_install.log", None, SECONDS_ALLOWED_FOR_AN_INSTALL_STEP)
  frozen = subprocess.run([str(venv_python), "-m", "pip", "freeze"], capture_output=True, text=True)
  program_path = DIRECTORY_OF_THE_PROGRAMS_THAT_RUN_IN_THE_INSTALLED_ENVIRONMENTS / NAME_OF_THE_PYTHON_PROGRAM
  finished = run_a_command_and_keep_its_output("the Python program in an empty directory", [str(venv_python), "-I", "-B", str(program_path)], empty_directory, log_directory / "python_program.log",
                                               make_the_minimal_environment_of_an_installed_program(home_directory), SECONDS_ALLOWED_FOR_A_PROGRAM_THAT_RUNS_THE_VECTORS)
  document = read_the_json_document_on_the_last_line(finished.stdout, "the Python program")
  return {"wheel_cache_origin": cache_origin, "installed_distributions": frozen.stdout.splitlines(), "program_exit_status": finished.returncode, "program_report": document}


def read_the_json_document_on_the_last_line(output: bytes, label: str) -> Dict[str, Any]:
  lines = [line for line in output.decode("utf-8", "replace").splitlines() if line.strip()]
  if not lines or not lines[-1].startswith("{"):
    raise PackagesToolRefusal(f"{label} printed no JSON document on its last line; its last lines:\n    " + "\n    ".join(lines[-12:]))
  try:
    return json.loads(lines[-1])
  except ValueError:
    raise PackagesToolRefusal(f"{label}: the last line is not JSON: {lines[-1][:200]}")


def install_the_tarball_alone_and_run_the_program(tarball_path: Path, environments_directory: Path, log_directory: Path) -> Dict[str, Any]:
  project_directory = environments_directory / "npm_project"
  if project_directory.exists():
    shutil.rmtree(project_directory)
  project_directory.mkdir(parents=True)
  (project_directory / "package.json").write_text(json.dumps({"name": "the-package-installed-alone-check", "version": "0.0.0", "private": True, "type": "module"}, indent=2) + "\n", encoding="utf-8")
  finished = run_a_command_and_keep_its_output("npm install of the tarball", ["npm", "install", "--ignore-scripts", "--no-audit", "--no-fund", "--prefer-offline", str(tarball_path)], project_directory,
                                               log_directory / "npm_install.log", None, SECONDS_ALLOWED_FOR_AN_INSTALL_STEP)
  if finished.returncode != 0:
    output_text = finished.stdout.decode("utf-8", "replace")
    if any(text in output_text for text in TEXTS_THAT_SHOW_THAT_NO_NETWORK_AND_NO_CACHE_COULD_SUPPLY_A_PACKAGE):
      raise PackagesToolRefusal("the npm install is IMPOSSIBLE here: neither the npm cache nor the registry could supply the dependencies (see the log); the check is NOT passed", EXIT_CODE_THE_NPM_INSTALL_WAS_IMPOSSIBLE_HERE)
    raise PackagesToolRefusal("npm install of the tarball failed; the last lines of its output:\n    " + "\n    ".join(output_text.strip().splitlines()[-12:]))
  program_path = DIRECTORY_OF_THE_PROGRAMS_THAT_RUN_IN_THE_INSTALLED_ENVIRONMENTS / NAME_OF_THE_NPM_PROGRAM
  copied_program_path = project_directory / NAME_OF_THE_NPM_PROGRAM
  shutil.copyfile(program_path, copied_program_path)
  finished = run_a_command_and_keep_its_output("the JavaScript program in the new project", ["node", str(copied_program_path)], project_directory, log_directory / "npm_program.log", None, SECONDS_ALLOWED_FOR_A_PROGRAM_THAT_RUNS_THE_VECTORS)
  document = read_the_json_document_on_the_last_line(finished.stdout, "the JavaScript program")
  listed = subprocess.run(["npm", "ls", "--all", "--parseable", "--long"], cwd=str(project_directory), capture_output=True, text=True)
  return {"installed_packages": [line.split(":", 1)[-1] for line in listed.stdout.splitlines() if "node_modules" in line][:400], "program_exit_status": finished.returncode, "program_report": document}


def say_what_a_program_found_and_list_its_problems(language: str, result: Dict[str, Any]) -> List[str]:
  report = result["program_report"]
  problems: List[str] = []
  if result["program_exit_status"] != 0:
    problems.append(f"the {language} program exited with status {result['program_exit_status']}")
  for module in report.get("modules_that_failed_to_import", []):
    problems.append(f"{language}: the module {module['module']} did not import: {module['error']}")
  for effect in report.get("side_effects_seen_while_importing", []):
    problems.append(f"{language}: a side effect while importing: {effect}")
  for entry in report.get("public_names_that_did_not_resolve", []):
    problems.append(f"{language}: the public name {entry['name']} did not resolve: {entry['error']}")
  for name in report.get("public_names_that_are_not_callable", []):
    problems.append(f"{language}: the public name {name} is not callable")
  for file_name, vectors in report.get("vector_files", {}).items():
    for mismatch in vectors["mismatches"]:
      problems.append(f"{language}: {file_name} / {mismatch['sequence']} / {mismatch['case']}: members that differ {mismatch['members_that_differ']}")
  return problems


def parse_the_arguments(argument_list: Optional[List[str]]) -> argparse.Namespace:
  parser = argparse.ArgumentParser(description="Build the two packages from a clean export of the release files and install each alone.")
  parser.add_argument("--output-directory", default=str(DEFAULT_OUTPUT_DIRECTORY), help="everything this tool makes goes here; it is removed first")
  parser.add_argument("--wheel-cache-directory", default=str(DEFAULT_WHEEL_CACHE_DIRECTORY), help="the wheels of the pinned requirements of the Python package (kept between runs)")
  parser.add_argument("--only-build", action="store_true", help="build the three archives and stop (no install, no program)")
  parser.add_argument("--export-directory", default=None,
                      help="where the clean export is made (it is removed first and KEPT afterwards, for the caller to look at). It must be outside this repository: the release tool refuses a destination inside its source tree. "
                           "Default: a new directory in the temporary directory of this machine, removed when the tool ends")
  parser.add_argument("--report-file", default=None, help="write the report as JSON here (default: <output directory>/packages_report.json)")
  return parser.parse_args(argument_list)


def main(argument_list: Optional[List[str]] = None) -> int:
  arguments = parse_the_arguments(argument_list)
  output_directory = Path(arguments.output_directory).resolve()
  wheel_cache_directory = Path(arguments.wheel_cache_directory).resolve()
  report_path = Path(arguments.report_file) if arguments.report_file else output_directory / "packages_report.json"
  if output_directory.exists():
    shutil.rmtree(output_directory)
  distribution_directory = output_directory / "dist"
  log_directory = output_directory / "logs"
  environments_directory = output_directory / "environments"
  for directory in (distribution_directory, log_directory, environments_directory):
    directory.mkdir(parents=True)
  report: Dict[str, Any] = {"tool": Path(__file__).name, "source_date_epoch": SOURCE_DATE_EPOCH_USED_FOR_THE_BUILD, "python": sys.version.split()[0], "problems": [], "steps_not_done": []}
  started_at = time.monotonic()
  exit_code = EXIT_CODE_SUCCESS
  the_export_is_kept_for_the_caller = arguments.export_directory is not None
  export_directory = Path(arguments.export_directory).resolve() if the_export_is_kept_for_the_caller else Path(tempfile.mkdtemp(prefix="airs_zkpr_packages_export_"))
  try:
    say("1. the clean export")
    report["export"] = make_a_clean_export_of_the_release_files(export_directory, output_directory)
    say("2. the Python wheel and source distribution")
    python_archives = build_the_python_distributions(export_directory, distribution_directory, log_directory)
    say("3. the npm tarball")
    tarball = build_the_npm_tarball(export_directory, distribution_directory, log_directory)
    report["archives"] = describe_the_files_of_a_directory(distribution_directory)
    for archive in report["archives"]:
      say(f"  {archive['file']}  {archive['bytes']} bytes  sha256 {archive['sha256']}")
    if not arguments.only_build:
      say("4. the wheel, installed alone")
      report["python_install"] = install_the_wheel_alone_and_run_the_program(python_archives[0], environments_directory, wheel_cache_directory, log_directory)
      report["problems"].extend(say_what_a_program_found_and_list_its_problems("python", report["python_install"]))
      say("5. the tarball, installed alone")
      try:
        report["npm_install"] = install_the_tarball_alone_and_run_the_program(tarball, environments_directory, log_directory)
        report["problems"].extend(say_what_a_program_found_and_list_its_problems("javascript", report["npm_install"]))
      except PackagesToolRefusal as refusal:
        if refusal.exit_code != EXIT_CODE_THE_NPM_INSTALL_WAS_IMPOSSIBLE_HERE:
          raise
        report["steps_not_done"].append(str(refusal))
        exit_code = EXIT_CODE_THE_NPM_INSTALL_WAS_IMPOSSIBLE_HERE
    if report["problems"]:
      exit_code = EXIT_CODE_A_STEP_FAILED_OR_A_PROGRAM_FOUND_A_PROBLEM
  except PackagesToolRefusal as refusal:
    report["problems"].append(str(refusal))
    exit_code = refusal.exit_code
  finally:
    if not the_export_is_kept_for_the_caller:
      shutil.rmtree(export_directory, ignore_errors=True)
  report["seconds"] = round(time.monotonic() - started_at, 1)
  report["exit_code"] = exit_code
  report_path.parent.mkdir(parents=True, exist_ok=True)
  report_path.write_text(json.dumps(report, indent=1, sort_keys=True) + "\n", encoding="utf-8")
  for problem in report["problems"]:
    say("PROBLEM: " + problem)
  for step in report["steps_not_done"]:
    say("NOT DONE: " + step)
  say(f"PACKAGES: exit status {exit_code}; report {report_path}")
  return exit_code


if __name__ == "__main__":
  sys.exit(main())
