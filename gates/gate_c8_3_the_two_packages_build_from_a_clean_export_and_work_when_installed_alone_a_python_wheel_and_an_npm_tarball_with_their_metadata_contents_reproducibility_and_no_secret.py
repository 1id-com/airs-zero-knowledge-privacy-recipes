"""Phase 8 gate C8.3 THE TWO PACKAGES BUILD AND WORK WHEN INSTALLED ALONE (contract rows RC-17 as READINESS and RC-11; DECISIONS F60, F62). The build is local: nothing is uploaded, nothing is published.

RUN PRECONDITIONS: the 3.12 virtualenv of this project (`make build-python-environments`: it holds `build`, `setuptools` 82.0.1 and the pinned requirements), Node and npm, and the files of the release
(the master tree with release/release_manifest.json, or a checkout of the release repository). Network: `pip download` fills the wheel cache (build/wheel_cache_of_the_pinned_runtime_requirements)
the first time, and `npm install` fetches what the npm cache lacks; the report says which happened. Takes about two to three minutes (it makes the packages twice and installs each of them).

Components under test: pyproject.toml, setup.py, MANIFEST.in, package.json, the release tool and the two archives that they produce, and the programs that run inside the installed packages. The gate
runs tools/build_the_two_packages_from_a_clean_export_and_install_each_alone.py (`make packages` runs this gate, which runs the tool) and then reads what the tool made.

Independent oracles (none of them is read from the files under test): (a) the three archives are read with zipfile and tarfile, member by member, with a hash of every member; (b) what each archive
SHOULD hold is worked out from the clean EXPORT that it was built from, by rules typed in tools/phase8_package_gate_helpers.py (setup.py's four trees, MANIFEST.in's directories, package.json's `files`
list expanded one path segment at a time), and every member must equal its file of the export byte for byte; (c) the metadata is compared with the exact pins of requirements-dev.txt, with the version
that the installed library reports, with the lock file of npm, and with the licence that the draft states; (d) the vector files are the oracle of the installed programs (each case carries the expected
verdict, which was made once and frozen), and the number of cases and of accepted cases is counted here, in the gate, from the same files; (e) the names that the installed packages export are compared with the
names that the repository's libraries export (read in a separate process) and with a typed list of the three names that only the Python package has; (f) the secret scanner is the one of the release
tool (SECRET_RULES), and a scan for the home directory of this machine.

Checks (all GATED, in this order):
  1. METADATA of the BUILT files: name, version (the same in the wheel, the source distribution, the npm manifest and `__version__`), the licence (GPL-3.0-only, the licence that the draft states) and the licence file
     (`License-File: LICENSE` in the wheel and in the source distribution), a description and keywords that say experimental for R5 and Level B, the project URL, `requires-python >=3.9`,
     `engines.node >=20`, the runtime requirements equal to the exact pins of requirements-dev.txt (py_ecc, cryptography; `oneid` and `anoncreds` only as the OPTIONAL extras of those names), `snarkjs` for npm
     (equal to the version in the lock file), no install script in the npm manifest, the README as the long description.
  2. CONTENTS: the wheel, the source distribution and the tarball hold exactly the files that the rules say (every recipe directory, the specification, the verification keys with their records and
     provenance pages, the vectors), each byte for byte as in the export; no proving key, no witness calculator, no bytecode, no link, nothing outside the top directory; RECORD and SOURCES.txt agree with the
     members both ways; every file of the vectors that holds a key or a secret says TEST DATA; the sizes are under the limits stated here.
  3. THE PYTHON INSTALL, ALONE: a new virtual environment, the wheel installed with --no-index from the wheel cache, a program run from an EMPTY directory with `-I -B` (the repository is not on sys.path):
     it imports every module, loads every recipe module, and verifies every presentation case of the vector files of R1, R2 and R8 that the wheel carries, with the verdict that each case says.
  4. THE npm INSTALL, ALONE: the tarball installed into a new project with `npm install --ignore-scripts`; a program from the project verifies the same cases through the `exports` entry with the same verdicts
     as the Python install. When neither the npm cache nor the registry can supply the dependencies, this check is SKIPPED with the reason, the gate does not pass, and it exits with status 3.
  5. THE ENTRY POINTS: the names that the installed packages export are the names of the repository's libraries, the same in both languages except the three that only Python has; every name resolves and is
     callable; `verify_scoped_nickname_presentation` has the seven options of RC-07 (the four without a default, all keyword-only) and the three result fields; no module has a side effect when imported (no
     file written, no process started, no network); `python -m build` and `npm pack` (also with --dry-run, whose list of files is the tarball's list) print no warning that this gate does not name.
  6. REPRODUCIBILITY: a second build, from a second export in another directory, gives a wheel and a tarball with the same member names, member hashes and member times (the archives themselves are identical;
     the source distribution's members are the same files but carry the times of the export, because setuptools does not apply SOURCE_DATE_EPOCH to them: the evidence says so).
  7. NO SECRET: the scanner of the release tool finds nothing in any archive, and no archive holds the home directory of this machine.
  8. NEGATIVE CONTROLS and planted damage, each caught by the check named: a wheel that lost a recipe, the verification keys, the vectors or the specification, one that gained a proving key, bytecode, a link, a file
     that is not the export's, a padding that makes it too large or a secret; a wheel or a tarball whose version, licence, pins, python or node range, description, keywords or install scripts are wrong; a
     tarball that lost a recipe or gained a proving key or a file outside the package; a second build that differs; reports with a mismatch, a repository on sys.path, a missing name, an option without a default;
     and two REAL installs of a package whose import writes a file, one per language, which the import guards of the programs catch.
     Added after the first mutation run against this gate (2026-12-18, DECISIONS F62), because the survivors showed three things that the real run never looks at:
     (a) THE FUNCTIONS OF THE BUILD TOOL called in this process with planted inputs, each answer compared with what the control states on its own: the hash of a file of several blocks, the
     description of a directory, a command's status, log, directory, environment and time limit (a partial output kept, the last twelve lines named), the environment of a build and the minimal environment
     of an installed program, the export of a checkout (what it leaves out) and of a master tree (its release tool, its README) and its refusal of a tree without a README, the two builders and the
     wheel cache run against fake programs (a refusal for each wrong number of archives, a failing build, a missing precondition), the reader of the JSON line, the list of the problems of a program, and
     the whole tool end to end against a fake interpreter, npm and node (status 0, 1, 2 and 3, the report, the export kept or removed);
     (b) THE GUARDS OF THE INSTALLED PYTHON PROGRAM, one planted module per kind of side effect (35 of them: each os function that writes, removes, forks, executes or spawns, a started process, each
     network call, each way to open a file for writing) in the same REAL install, each recorded under the name of its kind and each ended by the guard, a module that only reads that is not flagged,
     a missing optional extra sorted from a real failure (in the package and in a recipe), an empty working directory at the end;
     (c) a decoy that looks like the repository on PYTHONPATH of a run without -I, which the program must name.

The checks are listed in CHECKS, which is how the mutation meta-test (tools/mutation_checks_of_the_phase_8_gates.py) runs them against private copies of the files with one planted defect each.

Artifact: evidence/phase_c8_3_packages.json. The archives of the first build are kept in build/packages/dist/ (with packages_report.json) for the human to look at.
WHAT IT DOES NOT DO: it does not publish (RC-17 is a human act: the account tokens are not on this machine), and it does not show that the names are still free on the day of publication.
"""
import atexit
import base64
import contextlib
import copy
import dataclasses
import hashlib
import io
import json
import os
import random
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest.mock
import zipfile
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "tools"))
import dev_toolchain as toolchain  # noqa: E402
import phase8_package_gate_helpers as helpers  # noqa: E402
import release_to_github_directory as release_tool  # noqa: E402
import build_the_two_packages_from_a_clean_export_and_install_each_alone as packages_tool  # noqa: E402

VERSION_OF_THE_PACKAGES = "0.1.0"
URL_OF_THE_REPOSITORY = "https://github.com/1id-com/airs-zero-knowledge-privacy-recipes"
EXPECTED_LICENCE_EXPRESSION = "GPL-3.0-only"
LICENCE_EXPRESSIONS_BY_THE_LICENSING_STATEMENT_OF_THE_DRAFT = {"gnu general public license, version 3 only": "GPL-3.0-only"}
EXPECTED_REQUIRES_PYTHON = ">=3.9"
EXPECTED_ENGINES_OF_NODE = ">=20"
EXPECTED_RUNTIME_PYTHON_REQUIREMENTS = ("cryptography", "py-ecc")
EXPECTED_EXTRAS_AND_THEIR_DISTRIBUTIONS = {"anoncreds": "anoncreds", "oneid": "oneid"}
EXPECTED_RUNTIME_NPM_DEPENDENCIES = ("snarkjs",)
WORDS_THAT_THE_DESCRIPTION_MUST_HOLD = ("Alpha", "experimental", "R5", "Level B")
NAMES_OF_THE_NPM_SCRIPTS_THAT_RUN_AT_INSTALL_TIME = ("preinstall", "install", "postinstall", "prepare", "prepublish", "prepublishOnly", "prepack", "postpack")
# The limits that this gate states: about 50 per cent above what the packages weigh today (wheel 1.08 MB, source distribution 1.01 MB, tarball 0.84 MB); a proving key is far larger than all three.
MAXIMUM_SIZES_OF_THE_ARCHIVES_IN_BYTES = {"wheel": 1_600_000, "source distribution": 1_600_000, "npm tarball": 1_300_000}
# The numbers of the recipes: R1 to R15 have a Python side; R9 and R10 (AnonCreds) have no JavaScript side (DECISIONS F57).
NUMBERS_OF_THE_RECIPES_THAT_HAVE_A_PYTHON_SIDE = tuple(range(1, 16))
NUMBERS_OF_THE_RECIPES_THAT_HAVE_A_JAVASCRIPT_SIDE = (1, 2, 3, 4, 5, 6, 7, 8, 11, 12, 13, 14, 15)
MINIMUM_NUMBER_OF_PARAMETER_DIRECTORIES_IN_AN_ARCHIVE = 8
# What the npm tarball must hold whatever the `files` list of its package.json says, typed from DECISIONS F60 and from the header of package.json (a pattern whose star stays inside one segment; a file of the export
# that matches one of them, or that is below one of the directories, must be a member of the tarball). The oracle of check 2 FOLLOWS package.json, so a list that says less than these rules agrees with its own
# tarball: found 2026-12-18 by the mutation run of this gate, where the mutants that dropped the recipe READMEs and the provenance pages from the list survived every check.
PATTERNS_OF_THE_FILES_THAT_THE_NPM_TARBALL_MUST_HOLD = ("recipes/*/javascript/*.mjs", "recipes/*/README.md", "recipes/*/LINKED_LIBRARIES.json", "spec/*.json", "vectors/*.json", "vectors/README.md",
                                                       "parameters/*/verification_key.json", "parameters/*/parameter_files_record.json", "parameters/*/PROVENANCE.md")
DIRECTORIES_WHOSE_EVERY_FILE_THE_NPM_TARBALL_MUST_HOLD = ("javascript/src/",)
# The names that only the Python package exports (the SQLite stores and the route through the `oneid` Python package exist in Python only; see __init__.py of the package).
NAMES_THAT_ONLY_THE_PYTHON_PACKAGE_EXPORTS = ("SeenTicketRegistryStoredInSqliteDatabase", "SpeedLimitTicketBookStoredInSqliteDatabase", "make_a_message_signer_that_uses_the_one_id_python_sdk")
NAMES_THAT_ONLY_THE_JAVASCRIPT_PACKAGE_EXPORTS: Tuple[str, ...] = ()
# The seven options and the result of RC-07 as gate C2.4 types them from the contract (Section 6.2 of the draft).
CONTRACT_OPTIONS_OF_THE_VERIFY_FUNCTION = ("presentation", "relying_party_origin", "nickname_period", "expected_challenge", "trusted_signed_list_roots", "maximum_root_age_in_seconds", "minimum_list_size")
OPTIONS_WITHOUT_ANY_DEFAULT = ("presentation", "relying_party_origin", "expected_challenge", "trusted_signed_list_roots")
CONTRACT_RESULT_FIELDS = ("is_valid", "reason_for_rejection", "nickname")
VECTOR_FILES_THAT_THE_INSTALLED_PROGRAMS_RUN = ("r1-scoped-nickname-presentation.json", "r2-list-membership-property-proof.json", "r8-invisible-reputation-presentation.json")
# The build prints these warnings and no others: MANIFEST.in names patterns that match nothing in a clean export (that is what the global-exclude lines are for), and the build runs with
# PYTHONDONTWRITEBYTECODE so that no bytecode lands in the export, which setuptools says in two lines.
EXPRESSIONS_OF_THE_BUILD_WARNINGS_THAT_ARE_KNOWN = (
  r"^warning: no previously-included files matching '(__pycache__|\*\.py\[cod\]|\*\.zkey|\*\.wasm|\*\.ptau)' found anywhere in distribution$",
  r"^warning: (BuildPyCommandThatCopiesRecipesParametersSpecificationAndVectorsIntoThePackage|install_lib): byte-compiling is disabled, skipping\.$")
EXPRESSION_OF_A_LINE_THAT_IS_A_WARNING = re.compile(r"(?i)^\s*(warning[: ]|deprecat|npm warn)|\b\w*Warning:")


class CheckIsSkipped(Exception):
  """This check could not run here (the reason is the message): it is reported as skipped, never as passed."""


def require(condition: Any, message: str) -> None:
  if not condition:
    raise AssertionError(message)


@dataclasses.dataclass(frozen=True)
class TheRun:
  first: helpers.BuiltPackages
  second: helpers.BuiltPackages
  first_report: Dict[str, Any]
  second_report: Dict[str, Any]
  tool_exit_status_of_the_first_run: int
  paths_of_the_first_archives: Dict[str, Path]
  directory_of_the_first_run: Path
  directory_of_the_second_run: Path
  names_exported_by_the_repository_python_library: Tuple[str, ...]
  names_exported_by_the_repository_javascript_library: Tuple[str, ...]
  warnings_of_the_dry_run_of_npm_pack: Tuple[str, ...]
  files_that_the_dry_run_of_npm_pack_lists: Tuple[str, ...]
  temporary_root: Path
  wheel_cache_directory: Path


# ================================================================================================================================================ the scan of the members

def make_the_function_that_scans_the_bytes_of_a_member() -> Callable[[bytes], List[str]]:
  paths_of_this_machine = sorted({str(Path.home()), str(PROJECT_ROOT), str(PROJECT_ROOT.resolve())} | {str(parent) for parent in PROJECT_ROOT.resolve().parents[:4] if len(str(parent)) > 6})
  paths_of_this_machine = [path for path in paths_of_this_machine if len(path) > 6 and path not in ("/home", "/usr", "/tmp")]
  encoded_paths = [path.encode("utf-8") for path in paths_of_this_machine]

  def find_the_problems_in_the_bytes_of_a_member(data: bytes) -> List[str]:
    found = [rule_name for rule_name, expression in release_tool.SECRET_RULES if expression.search(data)]
    if any(encoded_path in data for encoded_path in encoded_paths):
      found.append("home_or_project_directory_of_this_machine")
    return found
  return find_the_problems_in_the_bytes_of_a_member


# ================================================================================================================================================ the run

def run_the_tool_and_keep_its_report(arguments: List[str], label: str) -> Tuple[int, Dict[str, Any]]:
  print(f"      {label}: tools/build_the_two_packages_from_a_clean_export_and_install_each_alone.py {' '.join(Path(argument).name if argument.startswith('/') else argument for argument in arguments)}")
  finished = subprocess.run([sys.executable, "-u", str(PROJECT_ROOT / "tools" / "build_the_two_packages_from_a_clean_export_and_install_each_alone.py")] + arguments, capture_output=True, text=True, cwd=str(PROJECT_ROOT))
  report_path = Path(arguments[arguments.index("--report-file") + 1])
  require(report_path.is_file(), f"{label}: the tool wrote no report (exit status {finished.returncode}); its output ended:\n" + "\n".join(finished.stdout.strip().splitlines()[-12:]) + "\n" + "\n".join(finished.stderr.strip().splitlines()[-12:]))
  report = json.loads(report_path.read_text(encoding="utf-8"))
  for problem in report.get("problems", []):
    print(f"      PROBLEM reported by the tool: {problem[:400]}")
  return finished.returncode, report


def read_the_names_that_a_repository_library_exports() -> Tuple[Tuple[str, ...], Tuple[str, ...]]:
  """In separate processes, so that the gate itself never imports the libraries (and a library that misbehaves at import cannot hurt the gate)."""
  python_program = ("import sys; sys.path.insert(0, sys.argv[1]); import airs_zero_knowledge_privacy_recipes as package; "
                    "names = set(package._PUBLIC_FUNCTIONS_BY_NAME) | set(package._PUBLIC_NAMES_FROM_SHARED_MODULES); print('\\n'.join(sorted(names)))")
  python_finished = subprocess.run([sys.executable, "-B", "-c", python_program, str(PROJECT_ROOT / "python")], capture_output=True, text=True, check=True)
  javascript_program = ("import * as library from process.argv[1]; console.log(Object.keys(library).sort().join('\\n'));").replace("process.argv[1]", json.dumps((PROJECT_ROOT / "javascript" / "src" / "index.mjs").as_uri()))
  javascript_finished = subprocess.run(["node", "--input-type=module", "-e", javascript_program], capture_output=True, text=True, check=True, cwd=str(PROJECT_ROOT))
  return tuple(python_finished.stdout.split()), tuple(javascript_finished.stdout.split())


def read_one_set_of_built_packages(output_directory: Path, export_root: Path) -> helpers.BuiltPackages:
  scan = make_the_function_that_scans_the_bytes_of_a_member()
  distribution_directory = output_directory / "dist"
  wheels = sorted(distribution_directory.glob("*.whl"))
  source_distributions = sorted(distribution_directory.glob("*.tar.gz"))
  tarballs = sorted(distribution_directory.glob("*.tgz"))
  require(len(wheels) == 1 and len(source_distributions) == 1 and len(tarballs) == 1, f"the build made {[path.name for path in sorted(distribution_directory.glob('*'))]}: exactly one wheel, one source distribution and one tarball were expected")
  lock_path = export_root / "package-lock.json"
  draft_text = None
  for candidate_directory in (PROJECT_ROOT.parent, *PROJECT_ROOT.parents[1:3]):
    candidate = candidate_directory / "draft-drake-agent-identity-privacy-00.xml"
    if candidate.is_file():
      draft_text = candidate.read_text(encoding="utf-8")
      break
  return helpers.BuiltPackages(
    wheel=helpers.read_the_wheel(wheels[0], scan), source_distribution=helpers.read_a_gzip_tar_archive(source_distributions[0], "source distribution", scan),
    npm_tarball=helpers.read_a_gzip_tar_archive(tarballs[0], "npm tarball", scan), export_root=export_root,
    text_of_the_requirements_file_of_the_export=(export_root / "requirements-dev.txt").read_text(encoding="utf-8"),
    text_of_the_npm_lock_file_of_the_export=lock_path.read_text(encoding="utf-8") if lock_path.is_file() else None,
    text_of_the_readme_of_the_export=(export_root / "README.md").read_text(encoding="utf-8"),
    text_of_the_python_build_log=(output_directory / "logs" / "python_build.log").read_text(encoding="utf-8", errors="replace"),
    text_of_the_npm_pack_log=(output_directory / "logs" / "npm_pack.log").read_text(encoding="utf-8", errors="replace"),
    licence_statement_of_the_draft=helpers.read_the_licence_that_the_draft_states(draft_text) if draft_text is not None else None)


def run_npm_pack_with_dry_run_in_the_export(export_root: Path) -> Tuple[Tuple[str, ...], Tuple[str, ...]]:
  finished = subprocess.run(["npm", "pack", "--dry-run", "--json", "--ignore-scripts"], capture_output=True, text=True, cwd=str(export_root))
  require(finished.returncode == 0, "npm pack --dry-run failed: " + "\n".join((finished.stderr or finished.stdout).strip().splitlines()[-8:]))
  listing = json.loads(finished.stdout)
  files = tuple(sorted(entry["path"] for entry in listing[0]["files"]))
  warnings = tuple(line for line in finished.stderr.splitlines() if EXPRESSION_OF_A_LINE_THAT_IS_A_WARNING.search(line))
  return files, warnings


STATE_OF_THE_RUN: Dict[str, Any] = {}


def get_the_run() -> TheRun:
  if "run" in STATE_OF_THE_RUN:
    return STATE_OF_THE_RUN["run"]
  temporary_root = Path(tempfile.mkdtemp(prefix="airs_zkpr_gate_c8_3_"))
  STATE_OF_THE_RUN["temporary_root"] = temporary_root
  # The mutation machinery runs the checks WITHOUT main(), so nothing else removed the 160 MB of a run: after the first calibration runs against this gate (2026-12-18) 190 directories (44 GB) were left in /tmp.
  # A run that is ended by SIGKILL (a mutant that hangs) still leaves its directory; every other end removes it here.
  atexit.register(remove_the_temporary_files_of_the_run)
  wheel_cache_directory = PROJECT_ROOT / "build" / "wheel_cache_of_the_pinned_runtime_requirements"
  print("      making the packages twice (a clean export, the wheel and the source distribution, the tarball; the first run also installs each package alone): about two minutes ...")
  first_directory = temporary_root / "first"
  first_export = temporary_root / "export_of_the_first_build"
  exit_status, first_report = run_the_tool_and_keep_its_report(
    ["--output-directory", str(first_directory), "--export-directory", str(first_export), "--wheel-cache-directory", str(wheel_cache_directory), "--report-file", str(temporary_root / "first_report.json")], "the first build and the installs")
  require(exit_status in (packages_tool.EXIT_CODE_SUCCESS, packages_tool.EXIT_CODE_THE_NPM_INSTALL_WAS_IMPOSSIBLE_HERE),
          f"the packages tool exited with status {exit_status}: " + "; ".join(first_report.get("problems", ["no problem named"]))[:1500])
  second_directory = temporary_root / "second"
  second_export = temporary_root / "export_of_the_second_build"
  second_status, second_report = run_the_tool_and_keep_its_report(
    ["--only-build", "--output-directory", str(second_directory), "--export-directory", str(second_export), "--wheel-cache-directory", str(wheel_cache_directory), "--report-file", str(temporary_root / "second_report.json")], "the second build")
  require(second_status == packages_tool.EXIT_CODE_SUCCESS, f"the second build exited with status {second_status}: " + "; ".join(second_report.get("problems", ["no problem named"]))[:1500])
  first = read_one_set_of_built_packages(first_directory, first_export)
  second = read_one_set_of_built_packages(second_directory, second_export)
  dry_run_files, dry_run_warnings = run_npm_pack_with_dry_run_in_the_export(first_export)
  python_names, javascript_names = read_the_names_that_a_repository_library_exports()
  paths_of_the_first_archives = {"wheel": first_directory / "dist" / first.wheel.file_name, "source distribution": first_directory / "dist" / first.source_distribution.file_name, "npm tarball": first_directory / "dist" / first.npm_tarball.file_name}
  run = TheRun(first, second, first_report, second_report, exit_status, paths_of_the_first_archives, first_directory, second_directory, python_names, javascript_names, dry_run_warnings, dry_run_files, temporary_root, wheel_cache_directory)
  STATE_OF_THE_RUN["run"] = run
  return run


def remove_the_temporary_files_of_the_run() -> None:
  temporary_root = STATE_OF_THE_RUN.get("temporary_root")
  if temporary_root is not None:
    shutil.rmtree(temporary_root, ignore_errors=True)


# ================================================================================================================================================ check 1: the metadata

def read_the_wheel_metadata(wheel: helpers.ArchiveView) -> Any:
  names = [name for name in wheel.texts_of_the_members_that_the_checks_read if name.endswith(".dist-info/METADATA")]
  require(len(names) == 1, f"the wheel holds {len(names)} METADATA files, exactly one was expected")
  return helpers.parse_the_core_metadata_of_a_python_distribution(wheel.texts_of_the_members_that_the_checks_read[names[0]])


def list_the_requirements_of_a_metadata(metadata: Any) -> Tuple[Dict[str, str], Dict[str, Dict[str, str]]]:
  """(runtime requirements {name: specifier}, requirements of the extras {extra: {name: specifier}})."""
  runtime: Dict[str, str] = {}
  extras: Dict[str, Dict[str, str]] = {}
  for entry in metadata.get_all("Requires-Dist") or []:
    name, specifier, marker = helpers.split_a_requires_dist_entry(entry)
    match = re.match(r'^extra\s*==\s*"([^"]+)"$', marker)
    if match:
      extras.setdefault(match.group(1), {})[name] = specifier
    else:
      require(marker == "", f"the requirement {entry!r} has a marker that is not an extra")
      runtime[name] = specifier
  return runtime, extras


def check_1_the_metadata_of_the_built_files_or_raise(run: TheRun, evidence: Dict[str, Any]) -> None:
  built = run.first
  problems: List[str] = []
  wheel_texts = built.wheel.texts_of_the_members_that_the_checks_read
  metadata = read_the_wheel_metadata(built.wheel)
  source_metadata = helpers.parse_the_core_metadata_of_a_python_distribution(built.source_distribution.texts_of_the_members_that_the_checks_read["PKG-INFO"])
  manifest = json.loads(built.npm_tarball.texts_of_the_members_that_the_checks_read["package.json"])
  init_text = wheel_texts.get(f"{helpers.NAME_OF_THE_PYTHON_PACKAGE_DIRECTORY}/__init__.py", "")
  version_match = re.search(r'^__version__\s*=\s*"([^"]+)"', init_text, re.MULTILINE)
  version_of_the_library = version_match.group(1) if version_match else None
  pins = helpers.read_the_exact_pins_of_a_requirements_file(built.text_of_the_requirements_file_of_the_export)
  if helpers.normalize_a_python_distribution_name(metadata.get("Name", "")) != helpers.NAME_OF_THE_PACKAGE_WITH_HYPHENS:
    problems.append(f"the wheel METADATA says Name {metadata.get('Name')!r}, expected {helpers.NAME_OF_THE_PACKAGE_WITH_HYPHENS!r}")
  if manifest.get("name") != helpers.NAME_OF_THE_PACKAGE_WITH_HYPHENS:
    problems.append(f"the npm manifest says name {manifest.get('name')!r}, expected {helpers.NAME_OF_THE_PACKAGE_WITH_HYPHENS!r}")
  for label, version in (("the wheel METADATA", metadata.get("Version")), ("the source distribution PKG-INFO", source_metadata.get("Version")), ("the npm manifest", manifest.get("version")), ("__version__ of the library", version_of_the_library)):
    if version != VERSION_OF_THE_PACKAGES:
      problems.append(f"{label} says Version {version!r}, expected {VERSION_OF_THE_PACKAGES!r}")
  expected_file_names = {"wheel": f"{helpers.NAME_OF_THE_PYTHON_PACKAGE_DIRECTORY}-{VERSION_OF_THE_PACKAGES}-py3-none-any.whl", "source distribution": f"{helpers.NAME_OF_THE_PYTHON_PACKAGE_DIRECTORY}-{VERSION_OF_THE_PACKAGES}.tar.gz",
                         "npm tarball": f"{helpers.NAME_OF_THE_PACKAGE_WITH_HYPHENS}-{VERSION_OF_THE_PACKAGES}.tgz"}
  for archive in (built.wheel, built.source_distribution, built.npm_tarball):
    if archive.file_name != expected_file_names[archive.label]:
      problems.append(f"the {archive.label} is named {archive.file_name}, expected {expected_file_names[archive.label]}")
  wheel_file_text = next((text for name, text in wheel_texts.items() if name.endswith(".dist-info/WHEEL")), "")
  for expected_line in ("Wheel-Version: 1.0", "Root-Is-Purelib: true", "Tag: py3-none-any"):
    if expected_line not in wheel_file_text.splitlines():
      problems.append(f"the WHEEL file of the wheel lacks the line {expected_line!r}")
  # the licence
  licence_of_the_draft = None
  if built.licence_statement_of_the_draft is not None:
    licence_of_the_draft = LICENCE_EXPRESSIONS_BY_THE_LICENSING_STATEMENT_OF_THE_DRAFT.get(built.licence_statement_of_the_draft.lower().rstrip("."))
    if licence_of_the_draft != EXPECTED_LICENCE_EXPRESSION:
      problems.append(f"the draft states the licence {built.licence_statement_of_the_draft!r}, which this gate does not map to {EXPECTED_LICENCE_EXPRESSION!r}")
  for label, licence in (("the wheel METADATA", metadata.get("License-Expression")), ("the source distribution PKG-INFO", source_metadata.get("License-Expression")), ("the npm manifest", manifest.get("license"))):
    if licence != EXPECTED_LICENCE_EXPRESSION:
      problems.append(f"{label} says the licence {licence!r}, expected {EXPECTED_LICENCE_EXPRESSION!r} (the one that the draft states)")
  # the licence file: PEP 639 metadata names the file that pyproject.toml lists in `license-files`; check 2 compares the archive member with the file of the export, byte for byte
  for label, core_metadata in (("the wheel METADATA", metadata), ("the source distribution PKG-INFO", source_metadata)):
    if core_metadata.get_all("License-File") != ["LICENSE"]:
      problems.append(f"{label} names the licence file(s) {core_metadata.get_all('License-File')!r}, expected ['LICENSE'] (the file that pyproject.toml lists in license-files)")
  # the description and the keywords
  keywords_of_the_wheel = [keyword.strip().lower() for keyword in (metadata.get("Keywords") or "").split(",")]
  for word in WORDS_THAT_THE_DESCRIPTION_MUST_HOLD:
    if word not in (metadata.get("Summary") or ""):
      problems.append(f"the Summary of the wheel does not say {word!r}: it must say that the package is Alpha and that R5 and Level B are experimental")
    if word not in (manifest.get("description") or ""):
      problems.append(f"the description of the npm manifest does not say {word!r}: it must say that the package is Alpha and that R5 and Level B are experimental")
  if "experimental" not in keywords_of_the_wheel:
    problems.append("the keywords of the wheel do not include 'experimental'")
  if "experimental" not in [keyword.lower() for keyword in manifest.get("keywords", [])]:
    problems.append("the keywords of the npm manifest do not include 'experimental'")
  if "Development Status :: 3 - Alpha" not in (metadata.get_all("Classifier") or []):
    problems.append("the wheel has no classifier 'Development Status :: 3 - Alpha'")
  # the project URL
  urls = [entry.split(",", 1)[1].strip() for entry in (metadata.get_all("Project-URL") or []) if "," in entry]
  if not urls or any(url != URL_OF_THE_REPOSITORY for url in urls):
    problems.append(f"the Project-URL entries of the wheel are {urls}, each must be {URL_OF_THE_REPOSITORY}")
  if manifest.get("homepage") != URL_OF_THE_REPOSITORY or URL_OF_THE_REPOSITORY not in str((manifest.get("repository") or {}).get("url", "")):
    problems.append(f"the npm manifest names the homepage {manifest.get('homepage')!r} and the repository {manifest.get('repository')!r}, expected {URL_OF_THE_REPOSITORY}")
  # the ranges
  if metadata.get("Requires-Python") != EXPECTED_REQUIRES_PYTHON or source_metadata.get("Requires-Python") != EXPECTED_REQUIRES_PYTHON:
    problems.append(f"Requires-Python is {metadata.get('Requires-Python')!r} in the wheel and {source_metadata.get('Requires-Python')!r} in the source distribution, expected {EXPECTED_REQUIRES_PYTHON!r}")
  if (manifest.get("engines") or {}) != {"node": EXPECTED_ENGINES_OF_NODE}:
    problems.append(f"the npm manifest says engines {manifest.get('engines')!r}, expected {{'node': {EXPECTED_ENGINES_OF_NODE!r}}}")
  # the requirements: the exact pins of requirements-dev.txt, the two optional integrations only as extras
  runtime, extras = list_the_requirements_of_a_metadata(metadata)
  source_runtime, source_extras = list_the_requirements_of_a_metadata(source_metadata)
  if sorted(runtime) != sorted(EXPECTED_RUNTIME_PYTHON_REQUIREMENTS):
    problems.append(f"the runtime requirements of the wheel are {sorted(runtime)}, expected exactly {sorted(EXPECTED_RUNTIME_PYTHON_REQUIREMENTS)}")
  for name, specifier in runtime.items():
    if name not in pins or specifier != "==" + pins[name]:
      problems.append(f"the wheel requires {name}{specifier}, but requirements-dev.txt pins {name}=={pins.get(name)}")
  if sorted(extras) != sorted(EXPECTED_EXTRAS_AND_THEIR_DISTRIBUTIONS):
    problems.append(f"the extras of the wheel are {sorted(extras)}, expected exactly {sorted(EXPECTED_EXTRAS_AND_THEIR_DISTRIBUTIONS)}")
  for extra_name, requirements in extras.items():
    expected_distribution = EXPECTED_EXTRAS_AND_THEIR_DISTRIBUTIONS.get(extra_name)
    if expected_distribution is None or sorted(requirements) != [expected_distribution]:
      problems.append(f"the extra {extra_name!r} requires {sorted(requirements)}, expected only {expected_distribution!r}")
      continue
    if requirements[expected_distribution] != "==" + pins.get(expected_distribution, "?"):
      problems.append(f"the extra {extra_name!r} requires {expected_distribution}{requirements[expected_distribution]}, but requirements-dev.txt pins {expected_distribution}=={pins.get(expected_distribution)}")
  if sorted(metadata.get_all("Provides-Extra") or []) != sorted(EXPECTED_EXTRAS_AND_THEIR_DISTRIBUTIONS):
    problems.append(f"Provides-Extra of the wheel is {sorted(metadata.get_all('Provides-Extra') or [])}, expected {sorted(EXPECTED_EXTRAS_AND_THEIR_DISTRIBUTIONS)}")
  if (runtime, extras) != (source_runtime, source_extras):
    problems.append("the requirements in the PKG-INFO of the source distribution differ from the requirements in the METADATA of the wheel")
  for field_name in ("Summary", "Keywords", "Description-Content-Type"):
    if metadata.get(field_name) != source_metadata.get(field_name):
      problems.append(f"{field_name} differs between the wheel and the source distribution")
  if metadata.get("Description-Content-Type") != "text/markdown":
    problems.append(f"Description-Content-Type of the wheel is {metadata.get('Description-Content-Type')!r}, expected 'text/markdown'")
  if (metadata.get_payload() or "").strip() != built.text_of_the_readme_of_the_export.strip():
    problems.append("the long description in the METADATA of the wheel is not the README.md of the export")
  # the npm dependencies
  dependencies = manifest.get("dependencies") or {}
  if sorted(dependencies) != sorted(EXPECTED_RUNTIME_NPM_DEPENDENCIES):
    problems.append(f"the npm manifest depends on {sorted(dependencies)}, expected exactly {sorted(EXPECTED_RUNTIME_NPM_DEPENDENCIES)}")
  if built.text_of_the_npm_lock_file_of_the_export is None:
    problems.append("the export has no package-lock.json to compare the npm pins with")
  else:
    lock_packages = json.loads(built.text_of_the_npm_lock_file_of_the_export).get("packages", {})
    for name, version in dependencies.items():
      locked_version = (lock_packages.get(f"node_modules/{name}") or {}).get("version")
      if version != locked_version:
        problems.append(f"the npm manifest depends on {name} {version}, but package-lock.json holds {locked_version}")
  scripts = manifest.get("scripts") or {}
  for script_name in NAMES_OF_THE_NPM_SCRIPTS_THAT_RUN_AT_INSTALL_TIME:
    if script_name in scripts:
      problems.append(f"the npm manifest has the script {script_name!r}, which would run code when the package is installed or packed")
  if manifest.get("private"):
    problems.append("the npm manifest is marked private, so it could not be published")
  if manifest.get("bin"):
    problems.append("the npm manifest installs programs (bin), which the package does not promise")
  if manifest.get("type") != "module":
    problems.append(f"the npm manifest says type {manifest.get('type')!r}, expected 'module'")
  tarball_names = set(built.npm_tarball.names_of_all_members())
  entry_points = [manifest.get("main")] + [target for key, target in (manifest.get("exports") or {}).items() if key == "."]
  for entry_point in entry_points:
    if not isinstance(entry_point, str) or entry_point.lstrip("./") not in tarball_names:
      problems.append(f"the entry point {entry_point!r} of the npm manifest is not a file of the tarball")
  if sorted((manifest.get("exports") or {}).keys()) != [".", "./package.json", "./recipes/*"]:
    problems.append(f"the exports of the npm manifest are {sorted((manifest.get('exports') or {}).keys())}, expected ['.', './package.json', './recipes/*']")
  require(not problems, "METADATA of the built files: " + "; ".join(problems))
  evidence["check_1_metadata"] = {
    "name": metadata.get("Name"), "version": metadata.get("Version"), "licence_expression": metadata.get("License-Expression"), "licence_statement_of_the_draft": built.licence_statement_of_the_draft,
    "the_draft_was_beside_this_checkout": built.licence_statement_of_the_draft is not None, "requires_python": metadata.get("Requires-Python"), "engines": manifest.get("engines"),
    "runtime_requirements_of_the_wheel": runtime, "extras_of_the_wheel": extras, "npm_dependencies": dependencies, "keywords": metadata.get("Keywords"), "summary": metadata.get("Summary"),
    "generator_of_the_wheel": next((line for line in wheel_file_text.splitlines() if line.startswith("Generator:")), None),
    "licence_file_named_by_the_wheel_metadata": metadata.get_all("License-File"), "licence_file_named_by_the_source_distribution_metadata": source_metadata.get_all("License-File")}
  print(f"      name {metadata.get('Name')}, version {metadata.get('Version')}, licence {metadata.get('License-Expression')}, requirements {sorted(runtime)} + extras {sorted(extras)}, npm {sorted(dependencies)}")


# ================================================================================================================================================ check 2: the contents

def read_the_record_of_a_wheel(wheel: helpers.ArchiveView) -> Dict[str, Tuple[str, str]]:
  names = [name for name in wheel.texts_of_the_members_that_the_checks_read if name.endswith(".dist-info/RECORD")]
  require(len(names) == 1, f"the wheel holds {len(names)} RECORD files, exactly one was expected")
  record: Dict[str, Tuple[str, str]] = {}
  for line in wheel.texts_of_the_members_that_the_checks_read[names[0]].splitlines():
    parts = line.rsplit(",", 2)
    require(len(parts) == 3, f"a line of RECORD has not three fields: {line[:80]!r}")
    record[parts[0]] = (parts[1], parts[2])
  return record


def compare_the_files_of_an_archive_with_the_expected_members(view: helpers.ArchiveView, expected: Dict[str, Optional[Path]], problems: List[str], names_of_the_members_that_are_written_by_the_build: Tuple[str, ...] = ()) -> None:
  found = view.files_by_name()
  missing = sorted(set(expected) - set(found))
  unexpected = sorted(set(found) - set(expected))
  if missing:
    problems.append(f"{len(missing)} files are missing from the {view.label} (first: {missing[:4]})")
  if unexpected:
    problems.append(f"{len(unexpected)} files are not expected in the {view.label} (first: {unexpected[:4]})")
  differing = [name for name, path in expected.items() if path is not None and name in found and found[name].sha256_hexadecimal != helpers.compute_sha256_hexadecimal_of_file(path)]
  if differing:
    problems.append(f"{len(differing)} members of the {view.label} differ from their file of the export (first: {differing[:4]})")


def check_the_members_of_one_archive_for_what_no_archive_may_hold(view: helpers.ArchiveView, problems: List[str]) -> None:
  for member in view.members:
    if member.kind in (helpers.KIND_OF_A_MEMBER_THAT_IS_A_SYMBOLIC_LINK, helpers.KIND_OF_A_MEMBER_THAT_IS_A_HARD_LINK, helpers.KIND_OF_A_MEMBER_THAT_IS_SOMETHING_ELSE):
      problems.append(f"the {view.label} holds a member that is a {member.kind}: {member.stored_name}")
    if member.name_without_the_top_directory.startswith("../") or member.name_without_the_top_directory.startswith("/") or ".." in member.name_without_the_top_directory.split("/"):
      problems.append(f"the {view.label} holds a member outside its top directory: {member.stored_name}")
    if member.name_without_the_top_directory.endswith(helpers.SUFFIXES_OF_FILES_THAT_NO_ARCHIVE_MAY_HOLD):
      problems.append(f"the {view.label} holds {member.stored_name}: a proving key, a witness calculator, a powers-of-tau file or bytecode must never be in an archive")
    if "__pycache__" in member.name_without_the_top_directory.split("/") or "node_modules" in member.name_without_the_top_directory.split("/"):
      problems.append(f"the {view.label} holds {member.stored_name}, a directory that never belongs in an archive")
  if view.size_in_bytes > MAXIMUM_SIZES_OF_THE_ARCHIVES_IN_BYTES[view.label]:
    problems.append(f"the {view.label} is {view.size_in_bytes} bytes, over the limit of {MAXIMUM_SIZES_OF_THE_ARCHIVES_IN_BYTES[view.label]} bytes that this gate states (a proving key is far larger than the whole package)")


def check_that_the_names_of_the_recipes_are_all_there(names: List[str], prefix: str, numbers: Tuple[int, ...], label: str, problems: List[str]) -> None:
  directories = {name[len(prefix):].split("/")[0] for name in names if name.startswith(prefix)}
  for number in numbers:
    if not any(re.match(rf"^r{number}-", directory) for directory in directories):
      problems.append(f"the {label} holds no directory of recipe R{number} below {prefix}")


def check_2_the_contents_or_raise(run: TheRun, evidence: Dict[str, Any]) -> None:
  built = run.first
  problems: List[str] = []
  # the wheel
  expected_wheel = helpers.expected_members_of_the_wheel(built.export_root, VERSION_OF_THE_PACKAGES)
  compare_the_files_of_an_archive_with_the_expected_members(built.wheel, expected_wheel, problems)
  check_the_members_of_one_archive_for_what_no_archive_may_hold(built.wheel, problems)
  record = read_the_record_of_a_wheel(built.wheel)
  record_name = next((name for name in record if name.endswith(".dist-info/RECORD")), None)
  files_of_the_wheel = built.wheel.files_by_name()
  for name, member in files_of_the_wheel.items():
    if name == record_name:
      continue
    if name not in record:
      problems.append(f"the wheel member {name} is not listed in RECORD")
      continue
    digest = base64.urlsafe_b64encode(bytes.fromhex(member.sha256_hexadecimal)).rstrip(b"=").decode("ascii")
    if record[name] != (f"sha256={digest}", str(member.size_in_bytes)):
      problems.append(f"the wheel member {name} does not match RECORD (hash or size)")
  for name in record:
    if name not in files_of_the_wheel:
      problems.append(f"RECORD lists {name}, which the wheel does not hold")
  wheel_names = built.wheel.names_of_all_members()
  check_that_the_names_of_the_recipes_are_all_there(wheel_names, f"{helpers.NAME_OF_THE_PYTHON_PACKAGE_DIRECTORY}/_recipes/", NUMBERS_OF_THE_RECIPES_THAT_HAVE_A_PYTHON_SIDE, "wheel", problems)
  parameter_directories_of_the_wheel = {name.split("/")[2] for name in wheel_names if name.startswith(f"{helpers.NAME_OF_THE_PYTHON_PACKAGE_DIRECTORY}/_parameters/")}
  if len(parameter_directories_of_the_wheel) < MINIMUM_NUMBER_OF_PARAMETER_DIRECTORIES_IN_AN_ARCHIVE:
    problems.append(f"the wheel holds the verification keys of {len(parameter_directories_of_the_wheel)} circuits, at least {MINIMUM_NUMBER_OF_PARAMETER_DIRECTORIES_IN_AN_ARCHIVE} were expected")
  for directory in sorted(parameter_directories_of_the_wheel):
    for file_name in ("verification_key.json", "parameter_files_record.json", "PROVENANCE.md"):
      if f"{helpers.NAME_OF_THE_PYTHON_PACKAGE_DIRECTORY}/_parameters/{directory}/{file_name}" not in files_of_the_wheel:
        problems.append(f"the wheel holds no {file_name} for the circuit {directory}")
  # every vector file that holds keys or secrets says TEST DATA, in each archive's own copy of the file (the snapshots of the draft and of the specification are text and are exempt)
  for view in (built.wheel, built.source_distribution, built.npm_tarball):
    if view.vector_files_that_do_not_say_test_data:
      problems.append(f"the vector files {list(view.vector_files_that_do_not_say_test_data)} of the {view.label} hold keys or secrets and do not say TEST DATA")
  # the source distribution
  expected_source = helpers.expected_members_of_the_source_distribution(built.export_root)
  compare_the_files_of_an_archive_with_the_expected_members(built.source_distribution, expected_source, problems)
  check_the_members_of_one_archive_for_what_no_archive_may_hold(built.source_distribution, problems)
  sources_text = next((text for name, text in built.source_distribution.texts_of_the_members_that_the_checks_read.items() if name.endswith(".egg-info/SOURCES.txt")), None)
  if sources_text is None:
    problems.append("the source distribution holds no SOURCES.txt")
  else:
    listed = set(line.strip() for line in sources_text.splitlines() if line.strip())
    files_of_the_source = built.source_distribution.files_by_name()
    for name in sorted(listed - set(files_of_the_source)):
      problems.append(f"SOURCES.txt lists {name}, which the source distribution does not hold")
    for name in sorted(set(files_of_the_source) - listed - {"PKG-INFO", "setup.cfg"}):
      problems.append(f"the source distribution holds {name}, which SOURCES.txt does not list")
  # the tarball
  manifest_of_the_export = json.loads((built.export_root / "package.json").read_text(encoding="utf-8"))
  expected_tarball = {name: built.export_root / name for name in helpers.expand_the_files_patterns_of_a_package_json(built.export_root, manifest_of_the_export["files"])}
  compare_the_files_of_an_archive_with_the_expected_members(built.npm_tarball, expected_tarball, problems)
  check_the_members_of_one_archive_for_what_no_archive_may_hold(built.npm_tarball, problems)
  # the typed rules of what the tarball must hold, which do not follow the `files` list of package.json (see the constants at the top)
  names_of_the_files_of_the_tarball = set(built.npm_tarball.files_by_name())
  for relative_path in helpers.list_the_directory_entries_of_the_files_below(built.export_root):
    must_be_a_member_of_the_tarball = relative_path.startswith(DIRECTORIES_WHOSE_EVERY_FILE_THE_NPM_TARBALL_MUST_HOLD) or any(
      helpers.match_a_relative_path_against_a_pattern_whose_star_stays_inside_one_segment(relative_path, pattern) for pattern in PATTERNS_OF_THE_FILES_THAT_THE_NPM_TARBALL_MUST_HOLD)
    if must_be_a_member_of_the_tarball and relative_path not in names_of_the_files_of_the_tarball:
      problems.append(f"the npm tarball does not hold {relative_path}, which the rules of the package say that it must hold (the `files` list of package.json says less than the rules)")
  tarball_names = built.npm_tarball.names_of_all_members()
  check_that_the_names_of_the_recipes_are_all_there(tarball_names, "recipes/", NUMBERS_OF_THE_RECIPES_THAT_HAVE_A_PYTHON_SIDE, "npm tarball", problems)
  for number in NUMBERS_OF_THE_RECIPES_THAT_HAVE_A_JAVASCRIPT_SIDE:
    if not any(re.match(rf"^recipes/r{number}-[^/]+/javascript/[^/]+\.mjs$", name) for name in tarball_names):
      problems.append(f"the npm tarball holds no JavaScript module of recipe R{number}")
  parameter_directories_of_the_tarball = {name.split("/")[1] for name in tarball_names if name.startswith("parameters/")}
  if len(parameter_directories_of_the_tarball) < MINIMUM_NUMBER_OF_PARAMETER_DIRECTORIES_IN_AN_ARCHIVE:
    problems.append(f"the npm tarball holds the verification keys of {len(parameter_directories_of_the_tarball)} circuits, at least {MINIMUM_NUMBER_OF_PARAMETER_DIRECTORIES_IN_AN_ARCHIVE} were expected")
  require(not problems, "CONTENTS: " + "; ".join(problems[:14]) + (f" ... and {len(problems) - 14} more" if len(problems) > 14 else ""))
  evidence["check_2_contents"] = {
    "wheel_members": len(built.wheel.members), "source_distribution_members": len(built.source_distribution.members), "npm_tarball_members": len(built.npm_tarball.members),
    "wheel_bytes": built.wheel.size_in_bytes, "source_distribution_bytes": built.source_distribution.size_in_bytes, "npm_tarball_bytes": built.npm_tarball.size_in_bytes,
    "limits_in_bytes": MAXIMUM_SIZES_OF_THE_ARCHIVES_IN_BYTES, "circuits_with_a_verification_key_in_the_wheel": sorted(parameter_directories_of_the_wheel),
    "circuits_with_a_verification_key_in_the_tarball": sorted(parameter_directories_of_the_tarball), "each_member_equals_its_file_of_the_export": True, "record_agrees_with_the_members_both_ways": True,
    "sources_txt_agrees_with_the_members_both_ways": True}
  print(f"      wheel {len(built.wheel.members)} members / {built.wheel.size_in_bytes} bytes, source distribution {len(built.source_distribution.members)} / {built.source_distribution.size_in_bytes}, tarball {len(built.npm_tarball.members)} / {built.npm_tarball.size_in_bytes}; every member equals its file of the export")


# ================================================================================================================================================ checks 3 and 4: the installs

def count_the_cases_of_a_vector_file_of_the_export(export_root: Path, file_name: str) -> Dict[str, Any]:
  document = json.loads((export_root / "vectors" / file_name).read_text(encoding="utf-8"))
  cases = [case for sequence in document["presentation_vectors"]["sequences"] for case in sequence["cases"]]
  accepted = sum(1 for case in cases if case["expected"].get("is_valid") is True)
  reasons = sorted({str(case["expected"].get("reason_for_rejection")) for case in cases if case["expected"].get("is_valid") is not True})
  return {"cases": len(cases), "accepted": accepted, "refused": len(cases) - accepted, "reasons": reasons}


def check_the_vector_results_of_one_installed_program(language: str, program_report: Dict[str, Any], export_root: Path, problems: List[str]) -> Dict[str, Any]:
  summary: Dict[str, Any] = {}
  vector_files = program_report.get("vector_files") or {}
  for file_name in VECTOR_FILES_THAT_THE_INSTALLED_PROGRAMS_RUN:
    expected = count_the_cases_of_a_vector_file_of_the_export(export_root, file_name)
    result = vector_files.get(file_name)
    if result is None:
      problems.append(f"{language}: the program did not run {file_name}")
      continue
    if result["mismatches"]:
      problems.append(f"{language}: {file_name} has {len(result['mismatches'])} mismatches with the verdicts of the vector file (first: {result['mismatches'][0]['case']})")
    if (result["cases_run"], result["accepted"], result["refused"]) != (expected["cases"], expected["accepted"], expected["refused"]):
      problems.append(f"{language}: {file_name}: the program ran {result['cases_run']} cases ({result['accepted']} accepted, {result['refused']} refused), the vector file holds {expected['cases']} ({expected['accepted']} accepted, {expected['refused']} refused)")
    if result["distinct_reasons_for_rejection"] != expected["reasons"]:
      problems.append(f"{language}: {file_name}: the reasons for rejection that the program saw are {result['distinct_reasons_for_rejection']}, the vector file expects {expected['reasons']}")
    if result["accepted"] < 1 or result["refused"] < 1:
      problems.append(f"{language}: {file_name}: the run held no accepted case or no refused case, so it shows only one of the two verdicts")
    summary[file_name] = {"cases": result["cases_run"], "accepted": result["accepted"], "refused": result["refused"], "distinct_reasons_for_rejection": len(result["distinct_reasons_for_rejection"])}
  return summary


def name_the_python_modules_that_a_wheel_holds(wheel: helpers.ArchiveView) -> List[str]:
  """The modules that the installed program must have imported, worked out from the member names of the wheel alone: the package itself, and one module for every .py file below it that is not below `_recipes/`
  (the recipe files are loaded by file, not imported by name); the `__init__.py` of a package is the package. Found 2026-12-18 by the mutation run of this gate: the program imported fewer modules in several
  of its mutants and no check compared the list with the wheel."""
  prefix = helpers.NAME_OF_THE_PYTHON_PACKAGE_DIRECTORY
  names = {prefix}
  for name_of_a_member in wheel.files_by_name():
    if name_of_a_member.startswith(f"{prefix}/") and name_of_a_member.endswith(".py") and not name_of_a_member.startswith(f"{prefix}/_recipes/"):
      module_name = name_of_a_member[:-len(".py")].replace("/", ".")
      names.add(module_name[:-len(".__init__")] if module_name.endswith(".__init__") else module_name)
  return sorted(names)


def name_the_javascript_modules_that_a_tarball_holds(tarball: helpers.ArchiveView) -> List[str]:
  """The modules that the installed program must have imported: every .mjs file below `javascript/src/` and every `recipes/<recipe>/javascript/<module>.mjs` of the tarball, under the name of its path."""
  return sorted(name for name in tarball.files_by_name() if name.endswith(".mjs") and (name.startswith("javascript/src/") or re.match(r"^recipes/[^/]+/javascript/[^/]+\.mjs$", name)))


def say_how_two_lists_of_module_names_differ(imported: List[str], held: List[str]) -> str:
  return f"imported {len(imported)} modules, the archive holds {len(held)}; only in the archive: {sorted(set(held) - set(imported))[:3]}; only imported: {sorted(set(imported) - set(held))[:3]}; repeated: {len(imported) - len(set(imported))}"


def check_3_the_python_install_alone_or_raise(run: TheRun, evidence: Dict[str, Any]) -> None:
  install = run.first_report.get("python_install")
  require(install is not None, "the tool reported no Python install")
  program = install["program_report"]
  problems: List[str] = []
  if install["program_exit_status"] != 0:
    problems.append(f"the program exited with status {install['program_exit_status']}")
  for key, meaning in (("isolated_mode", "the program did not run with -I"), ("bytecode_writing_is_off", "the program did not run with -B"),
                       ("working_directory_was_empty_at_the_start", "the working directory was not empty at the start"), ("working_directory_is_empty_at_the_end", "the program wrote into its working directory"),
                       ("package_was_imported_from_a_site_packages_directory", "the package was not imported from a site-packages directory")):
    if program.get(key) is not True:
      problems.append(meaning)
  if program.get("entries_of_sys_path_that_look_like_the_repository"):
    problems.append(f"the repository (or a directory like it) is on sys.path: {program['entries_of_sys_path_that_look_like_the_repository']}")
  if program.get("package_version") != VERSION_OF_THE_PACKAGES:
    problems.append(f"the installed package says version {program.get('package_version')!r}, expected {VERSION_OF_THE_PACKAGES!r}")
  directories = program.get("directories_found_inside_the_package") or {}
  for name in ("_recipes", "_parameters", "specification_files", "_vectors"):
    if directories.get(name) is not True:
      problems.append(f"the installed package finds no {name} directory of its own")
  if program.get("modules_that_failed_to_import"):
    problems.append(f"modules that failed to import: {[entry['module'] for entry in program['modules_that_failed_to_import']][:5]}")
  expected_recipe_modules = sorted(f"{directory.name}/{module.stem}" for directory in sorted((run.first.export_root / "recipes").iterdir()) if directory.is_dir() for module in sorted((directory / "python").glob("*.py")))
  if sorted(program.get("recipe_modules_loaded", [])) != expected_recipe_modules:
    problems.append(f"the recipe modules that the program loaded differ from the .py files of recipes/*/python/ in the export (missing: {sorted(set(expected_recipe_modules) - set(program.get('recipe_modules_loaded', [])))[:3]})")
  modules_that_the_wheel_holds = name_the_python_modules_that_a_wheel_holds(run.first.wheel)
  if sorted(program.get("modules_imported", [])) != modules_that_the_wheel_holds:
    problems.append("the modules that the program imported are not the modules that the wheel holds (" + say_how_two_lists_of_module_names_differ(program.get("modules_imported", []), modules_that_the_wheel_holds) + ")")
  summary = check_the_vector_results_of_one_installed_program("python", program, run.first.export_root, problems)
  require(not problems, "THE PYTHON INSTALL: " + "; ".join(problems))
  evidence["check_3_python_install"] = {
    "interpreter": program.get("interpreter"), "wheel_cache_origin": install.get("wheel_cache_origin"), "installed_distributions": [entry for entry in install.get("installed_distributions", []) if not entry.startswith("airs-zero-knowledge-privacy-recipes @")],
    "modules_imported": len(program["modules_imported"]), "recipe_modules_loaded": len(program["recipe_modules_loaded"]), "modules_that_need_an_optional_extra_that_is_not_installed": program.get("modules_that_need_an_optional_extra_that_is_not_installed"),
    "vector_files": summary, "program_seconds": program.get("seconds")}
  print(f"      installed alone (cache: {install.get('wheel_cache_origin', '')[:60]}): {len(program['modules_imported'])} modules imported, {len(program['recipe_modules_loaded'])} recipe modules loaded, "
        + ", ".join(f"{name.split('-')[0]}: {entry['cases']} cases ({entry['accepted']} accepted)" for name, entry in summary.items()))


def check_4_the_npm_install_alone_or_raise(run: TheRun, evidence: Dict[str, Any]) -> None:
  install = run.first_report.get("npm_install")
  if install is None:
    reasons = run.first_report.get("steps_not_done") or ["the tool reported no npm install"]
    raise CheckIsSkipped("; ".join(reasons))
  program = install["program_report"]
  problems: List[str] = []
  if install["program_exit_status"] != 0:
    problems.append(f"the program exited with status {install['program_exit_status']}")
  if program.get("package_was_imported_from_the_node_modules_of_this_project") is not True:
    problems.append("the package was not imported from the node_modules of the new project")
  if program.get("package_version") != VERSION_OF_THE_PACKAGES:
    problems.append(f"the installed package says version {program.get('package_version')!r}, expected {VERSION_OF_THE_PACKAGES!r}")
  for name in ("javascript", "recipes", "spec", "vectors", "parameters"):
    if (program.get("directories_found_inside_the_package") or {}).get(name) is not True:
      problems.append(f"the installed package holds no {name} directory")
  if program.get("project_directory_entries_at_the_start") != program.get("project_directory_entries_at_the_end"):
    problems.append("the program changed the entries of the project directory")
  if program.get("modules_that_failed_to_import"):
    problems.append(f"modules that failed to import: {[entry['module'] for entry in program['modules_that_failed_to_import']][:5]}")
  modules_that_the_tarball_holds = name_the_javascript_modules_that_a_tarball_holds(run.first.npm_tarball)
  if sorted(program.get("modules_imported", [])) != modules_that_the_tarball_holds:
    problems.append("the modules that the program imported are not the modules that the tarball holds (" + say_how_two_lists_of_module_names_differ(program.get("modules_imported", []), modules_that_the_tarball_holds) + ")")
  if not any(entry.startswith("snarkjs@") for entry in install.get("installed_packages", [])):
    problems.append("snarkjs is not among the packages that npm installed")
  summary = check_the_vector_results_of_one_installed_program("javascript", program, run.first.export_root, problems)
  python_vectors = (run.first_report.get("python_install") or {}).get("program_report", {}).get("vector_files", {})
  for file_name in VECTOR_FILES_THAT_THE_INSTALLED_PROGRAMS_RUN:
    python_result = python_vectors.get(file_name)
    javascript_result = (program.get("vector_files") or {}).get(file_name)
    if python_result is None or javascript_result is None:
      continue
    for member_name in ("cases_run", "accepted", "refused", "distinct_reasons_for_rejection", "names_of_the_cases"):
      if python_result[member_name] != javascript_result[member_name]:
        problems.append(f"{file_name}: the two installs differ in {member_name}")
  require(not problems, "THE npm INSTALL: " + "; ".join(problems))
  evidence["check_4_npm_install"] = {
    "node_version": program.get("node_version"), "packages_installed_by_npm": len(install.get("installed_packages", [])), "snarkjs": next((entry for entry in install["installed_packages"] if entry.startswith("snarkjs@")), None),
    "where_the_dependencies_came_from": "npm install --prefer-offline: the npm cache first, the registry for what the cache lacks (npm does not say which)", "vector_files": summary, "program_seconds": program.get("seconds")}
  print(f"      installed alone: {len(install['installed_packages'])} packages, " + ", ".join(f"{name.split('-')[0]}: {entry['cases']} cases ({entry['accepted']} accepted)" for name, entry in summary.items()) + "; the same verdicts as the Python install")


# ================================================================================================================================================ check 5: the entry points

def find_the_warnings_in_a_log(log_text: str, expressions_of_the_known_warnings: Tuple[str, ...]) -> List[str]:
  unknown = []
  for line in log_text.splitlines():
    if EXPRESSION_OF_A_LINE_THAT_IS_A_WARNING.search(line) and not any(re.match(expression, line.strip()) for expression in expressions_of_the_known_warnings):
      unknown.append(line.strip()[:200])
  return unknown


def check_5_the_entry_points_or_raise(run: TheRun, evidence: Dict[str, Any]) -> None:
  problems: List[str] = []
  python_install = run.first_report.get("python_install") or {}
  python_program = python_install.get("program_report") or {}
  npm_install = run.first_report.get("npm_install")
  javascript_program = (npm_install or {}).get("program_report") or {}
  python_names = sorted(python_program.get("public_names", []))
  javascript_names = sorted(javascript_program.get("public_names", [])) if npm_install else None
  require(python_names, "the Python program reported no public names")
  if python_names != sorted(run.names_exported_by_the_repository_python_library):
    problems.append(f"the installed Python package exports {len(python_names)} names, the repository's {len(run.names_exported_by_the_repository_python_library)} (differ: {sorted(set(python_names) ^ set(run.names_exported_by_the_repository_python_library))[:4]})")
  if python_program.get("public_names_that_did_not_resolve"):
    problems.append(f"public names of the installed Python package did not resolve: {[entry['name'] for entry in python_program['public_names_that_did_not_resolve']][:4]}")
  if python_program.get("public_names_that_are_not_callable"):
    problems.append(f"public names of the installed Python package are not callable: {python_program['public_names_that_are_not_callable'][:4]}")
  if javascript_names is not None:
    if javascript_names != sorted(run.names_exported_by_the_repository_javascript_library):
      problems.append(f"the installed npm package exports {len(javascript_names)} names, the repository's {len(run.names_exported_by_the_repository_javascript_library)} (differ: {sorted(set(javascript_names) ^ set(run.names_exported_by_the_repository_javascript_library))[:4]})")
    only_python = sorted(set(python_names) - set(javascript_names))
    only_javascript = sorted(set(javascript_names) - set(python_names))
    if only_python != sorted(NAMES_THAT_ONLY_THE_PYTHON_PACKAGE_EXPORTS):
      problems.append(f"the names that only the Python package exports are {only_python}, expected exactly {sorted(NAMES_THAT_ONLY_THE_PYTHON_PACKAGE_EXPORTS)}")
    if only_javascript != sorted(NAMES_THAT_ONLY_THE_JAVASCRIPT_PACKAGE_EXPORTS):
      problems.append(f"the names that only the npm package exports are {only_javascript}, expected exactly {sorted(NAMES_THAT_ONLY_THE_JAVASCRIPT_PACKAGE_EXPORTS)}")
    if javascript_program.get("public_names_that_are_not_callable"):
      problems.append(f"public names of the installed npm package are not functions: {javascript_program['public_names_that_are_not_callable'][:4]}")
  # RC-07
  signature = python_program.get("verify_scoped_nickname_presentation") or {}
  parameter_names = signature.get("parameter_names", [])
  if signature.get("all_keyword_only") is not True:
    problems.append("the installed Python verify_scoped_nickname_presentation does not take its options as keyword-only parameters")
  if not set(CONTRACT_OPTIONS_OF_THE_VERIFY_FUNCTION) <= set(parameter_names):
    problems.append(f"the installed Python verify_scoped_nickname_presentation lacks the options {sorted(set(CONTRACT_OPTIONS_OF_THE_VERIFY_FUNCTION) - set(parameter_names))}")
  if sorted(signature.get("names_without_a_default", [])) != sorted(OPTIONS_WITHOUT_ANY_DEFAULT):
    problems.append(f"the options of the installed Python verify_scoped_nickname_presentation without a default are {sorted(signature.get('names_without_a_default', []))}, the contract says {sorted(OPTIONS_WITHOUT_ANY_DEFAULT)}")
  python_result_fields = (python_program.get("vector_files") or {}).get(VECTOR_FILES_THAT_THE_INSTALLED_PROGRAMS_RUN[0], {}).get("result_member_names_seen", [])
  if python_result_fields != [sorted(CONTRACT_RESULT_FIELDS)]:
    problems.append(f"the result of the installed Python verify_scoped_nickname_presentation has the members {python_result_fields}, the contract says {sorted(CONTRACT_RESULT_FIELDS)}")
  if npm_install:
    javascript_signature = javascript_program.get("verify_scoped_nickname_presentation") or {}
    if not set(CONTRACT_OPTIONS_OF_THE_VERIFY_FUNCTION) <= set(javascript_signature.get("option_names_read", [])):
      problems.append(f"the installed npm verify_scoped_nickname_presentation does not read the options {sorted(set(CONTRACT_OPTIONS_OF_THE_VERIFY_FUNCTION) - set(javascript_signature.get('option_names_read', [])))}")
    if sorted(set(javascript_signature.get("option_names_read", []))) != sorted(set(parameter_names)):
      problems.append("the options that the installed npm verify function reads differ from the parameters of the installed Python function")
    if javascript_signature.get("keys_of_a_refusal") != sorted(CONTRACT_RESULT_FIELDS):
      problems.append(f"the result of the installed npm verify_scoped_nickname_presentation has the keys {javascript_signature.get('keys_of_a_refusal')}, the contract says {sorted(CONTRACT_RESULT_FIELDS)}")
  # side effects
  if python_program.get("side_effects_seen_while_importing"):
    problems.append(f"a side effect while importing the installed Python package: {python_program['side_effects_seen_while_importing'][:3]}")
  if javascript_program.get("side_effects_seen_while_importing"):
    problems.append(f"a side effect while importing the installed npm package: {javascript_program['side_effects_seen_while_importing'][:3]}")
  # warnings
  unknown_build_warnings = find_the_warnings_in_a_log(run.first.text_of_the_python_build_log, EXPRESSIONS_OF_THE_BUILD_WARNINGS_THAT_ARE_KNOWN)
  if unknown_build_warnings:
    problems.append(f"python -m build printed a warning that this gate does not name: {unknown_build_warnings[:2]}")
  unknown_pack_warnings = find_the_warnings_in_a_log(run.first.text_of_the_npm_pack_log, ())
  if unknown_pack_warnings or run.warnings_of_the_dry_run_of_npm_pack:
    problems.append(f"npm pack printed a warning: {(unknown_pack_warnings + list(run.warnings_of_the_dry_run_of_npm_pack))[:2]}")
  tarball_files = sorted(name for name in run.first.npm_tarball.files_by_name())
  if sorted(run.files_that_the_dry_run_of_npm_pack_lists) != tarball_files:
    problems.append(f"the list of files of `npm pack --dry-run` ({len(run.files_that_the_dry_run_of_npm_pack_lists)}) is not the list of the members of the tarball ({len(tarball_files)})")
  require(not problems, "THE ENTRY POINTS: " + "; ".join(problems))
  evidence["check_5_entry_points"] = {
    "names_exported_by_the_installed_python_package": len(python_names), "names_exported_by_the_installed_npm_package": len(javascript_names) if javascript_names is not None else "not checked: the npm install was impossible here",
    "names_that_only_python_exports": sorted(NAMES_THAT_ONLY_THE_PYTHON_PACKAGE_EXPORTS), "names_that_only_javascript_exports": list(NAMES_THAT_ONLY_THE_JAVASCRIPT_PACKAGE_EXPORTS),
    "options_of_the_contract": list(CONTRACT_OPTIONS_OF_THE_VERIFY_FUNCTION), "parameters_of_the_installed_python_function": parameter_names, "result_fields_of_the_contract": list(CONTRACT_RESULT_FIELDS),
    "warnings_of_the_build_that_are_named": list(EXPRESSIONS_OF_THE_BUILD_WARNINGS_THAT_ARE_KNOWN), "files_listed_by_npm_pack_dry_run": len(run.files_that_the_dry_run_of_npm_pack_lists)}
  print(f"      {len(python_names)} names in the installed Python package, {len(javascript_names) if javascript_names is not None else 'n/a'} in the npm package, {len(NAMES_THAT_ONLY_THE_PYTHON_PACKAGE_EXPORTS)} only in Python; RC-07: seven options, three result fields; no side effect; no unnamed warning")


# ================================================================================================================================================ check 6: reproducibility

def compare_two_builds_of_one_archive(first: helpers.ArchiveView, second: helpers.ArchiveView, the_member_times_must_be_equal: bool, problems: List[str]) -> Dict[str, Any]:
  first_members = {member.name_without_the_top_directory: member for member in first.members}
  second_members = {member.name_without_the_top_directory: member for member in second.members}
  if sorted(first_members) != sorted(second_members):
    problems.append(f"the two {first.label}s hold different members (first difference: {sorted(set(first_members) ^ set(second_members))[:3]})")
  differing_content = [name for name in first_members if name in second_members and (first_members[name].sha256_hexadecimal, first_members[name].kind) != (second_members[name].sha256_hexadecimal, second_members[name].kind)]
  if differing_content:
    problems.append(f"{len(differing_content)} members of the {first.label} differ between the two builds (first: {differing_content[:3]})")
  if the_member_times_must_be_equal:
    differing_times = [name for name in first_members if name in second_members and first_members[name].modification_time != second_members[name].modification_time]
    if differing_times:
      problems.append(f"the times of {len(differing_times)} members of the {first.label} differ between the two builds (first: {differing_times[:3]})")
    if len({member.modification_time for member in first.members}) != 1:
      problems.append(f"the members of the {first.label} do not all carry one normalised time")
  return {"members": len(first.members), "archive_sha256_of_the_first_build": first.sha256_hexadecimal, "archive_sha256_of_the_second_build": second.sha256_hexadecimal, "the_archives_are_identical": first.sha256_hexadecimal == second.sha256_hexadecimal,
          "the_member_names_and_hashes_are_identical": not differing_content and sorted(first_members) == sorted(second_members)}


def check_6_reproducibility_or_raise(run: TheRun, evidence: Dict[str, Any]) -> None:
  problems: List[str] = []
  wheel = compare_two_builds_of_one_archive(run.first.wheel, run.second.wheel, True, problems)
  tarball = compare_two_builds_of_one_archive(run.first.npm_tarball, run.second.npm_tarball, True, problems)
  source = compare_two_builds_of_one_archive(run.first.source_distribution, run.second.source_distribution, False, problems)
  if not wheel["the_archives_are_identical"]:
    problems.append("the two wheels are not byte for byte identical although their members are: the zip container differs")
  if not tarball["the_archives_are_identical"]:
    problems.append("the two tarballs are not byte for byte identical although their members are: the tar or gzip container differs")
  require(not problems, "REPRODUCIBILITY: " + "; ".join(problems))
  evidence["check_6_reproducibility"] = {
    "wheel": wheel, "npm_tarball": tarball, "source_distribution": source,
    "source_date_epoch": packages_tool.SOURCE_DATE_EPOCH_USED_FOR_THE_BUILD,
    "note_about_the_source_distribution": "its members are the same files with the same content, but setuptools does not apply SOURCE_DATE_EPOCH to the times of the members of a source distribution, so the archive hash differs between builds; the wheel, which is built from it, and the tarball are byte for byte identical",
    "the_two_exports_were_made_in_different_directories": True}
  print(f"      wheel {wheel['archive_sha256_of_the_first_build'][:16]}... and tarball {tarball['archive_sha256_of_the_first_build'][:16]}... identical in two builds from two exports; the source distribution has the same {source['members']} members and hashes")


# ================================================================================================================================================ check 7: no secret

def check_7_no_secret_or_raise(run: TheRun, evidence: Dict[str, Any]) -> None:
  problems: List[str] = []
  scanned = 0
  for label, archive in (("wheel", run.first.wheel), ("source distribution", run.first.source_distribution), ("npm tarball", run.first.npm_tarball), ("wheel of the second build", run.second.wheel), ("npm tarball of the second build", run.second.npm_tarball)):
    scanned += len(archive.members)
    for member_name, rule_name in archive.findings_of_the_scan_of_every_member:
      problems.append(f"the {label}: {member_name} matches the rule {rule_name}")
  require(not problems, "NO SECRET: " + "; ".join(problems[:8]))
  evidence["check_7_no_secret"] = {"members_scanned": scanned, "rules": [name for name, _expression in release_tool.SECRET_RULES] + ["home_or_project_directory_of_this_machine"], "findings": 0}
  print(f"      {scanned} members scanned with the rules of the release tool and for the directories of this machine: 0 findings")


# ================================================================================================================================================ check 8: negative controls

def expect_a_refusal(refusals: List[Dict[str, str]], damage_name: str, check_function: Callable[[TheRun, Dict[str, Any]], None], damaged_run: TheRun, fragment_of_the_reason: str) -> None:
  try:
    check_function(damaged_run, {})
  except AssertionError as refusal:
    require(fragment_of_the_reason in str(refusal), f"the damage '{damage_name}' was refused by {check_function.__name__}, but not for the reason named ({fragment_of_the_reason!r}): {str(refusal)[:400]}")
    refusals.append({"damage": damage_name, "refused_by": check_function.__name__, "reason_starts": str(refusal)[:160]})
    return
  raise AssertionError(f"the damage '{damage_name}' was NOT refused by {check_function.__name__}")


def make_a_run_whose_first_wheel_is_damaged(run: TheRun, directory_for_the_copy: Path, **how_to_damage: Any) -> TheRun:
  copy_directory = directory_for_the_copy
  copy_directory.mkdir(parents=True, exist_ok=True)
  original = run.paths_of_the_first_archives["wheel"]
  damaged_path = copy_directory / original.name
  helpers.rewrite_a_wheel_with_planted_defects(original, damaged_path, **how_to_damage)
  view = helpers.read_the_wheel(damaged_path, make_the_function_that_scans_the_bytes_of_a_member())
  return dataclasses.replace(run, first=dataclasses.replace(run.first, wheel=view))


def make_a_run_whose_first_tarball_is_damaged(run: TheRun, directory_for_the_copy: Path, **how_to_damage: Any) -> TheRun:
  directory_for_the_copy.mkdir(parents=True, exist_ok=True)
  original = run.paths_of_the_first_archives["npm tarball"]
  damaged_path = directory_for_the_copy / original.name
  helpers.rewrite_a_gzip_tar_archive_with_planted_defects(original, damaged_path, **how_to_damage)
  view = helpers.read_a_gzip_tar_archive(damaged_path, "npm tarball", make_the_function_that_scans_the_bytes_of_a_member())
  return dataclasses.replace(run, first=dataclasses.replace(run.first, npm_tarball=view))


def make_a_run_whose_second_wheel_is_damaged(run: TheRun, directory_for_the_copy: Path, **how_to_damage: Any) -> TheRun:
  directory_for_the_copy.mkdir(parents=True, exist_ok=True)
  original = run.second.wheel.file_name
  second_wheel_path = run.directory_of_the_second_run / "dist" / original
  damaged_path = directory_for_the_copy / original
  helpers.rewrite_a_wheel_with_planted_defects(second_wheel_path, damaged_path, **how_to_damage)
  view = helpers.read_the_wheel(damaged_path, make_the_function_that_scans_the_bytes_of_a_member())
  return dataclasses.replace(run, second=dataclasses.replace(run.second, wheel=view))


def make_a_run_whose_package_json_says_less_than_the_rules(run: TheRun, directory_for_the_copy: Path, pattern_that_the_files_list_loses: str, expression_of_the_members_that_the_tarball_loses: str) -> TheRun:
  """A copy of the export whose package.json lacks one pattern of its `files` list, and a tarball that lacks the matching members: the tarball then agrees with its own manifest (which is what the oracle of
  check 2 follows), so that only the typed rules of what the tarball must hold can refuse it."""
  copy_of_the_export = directory_for_the_copy / "export"
  shutil.copytree(run.first.export_root, copy_of_the_export, symlinks=True)
  manifest = json.loads((copy_of_the_export / "package.json").read_text(encoding="utf-8"))
  require(pattern_that_the_files_list_loses in manifest["files"], f"the files list of package.json does not hold {pattern_that_the_files_list_loses}, so that it cannot lose it")
  manifest["files"] = [pattern for pattern in manifest["files"] if pattern != pattern_that_the_files_list_loses]
  (copy_of_the_export / "package.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
  names_to_drop = [name for name in run.first.npm_tarball.files_by_name() if re.match(expression_of_the_members_that_the_tarball_loses, name)]
  require(len(names_to_drop) > 0, f"the tarball holds no member that matches {expression_of_the_members_that_the_tarball_loses}, so that it cannot lose one")
  damaged_run = make_a_run_whose_first_tarball_is_damaged(run, directory_for_the_copy / "tarball", drop_members=names_to_drop)
  return dataclasses.replace(damaged_run, first=dataclasses.replace(damaged_run.first, export_root=copy_of_the_export))


def with_a_report(run: TheRun, report_edit: Callable[[Dict[str, Any]], None]) -> TheRun:
  edited = copy.deepcopy(run.first_report)
  report_edit(edited)
  return dataclasses.replace(run, first_report=edited)


def metadata_text_of(run: TheRun) -> Tuple[str, str]:
  name = next(name for name in run.first.wheel.texts_of_the_members_that_the_checks_read if name.endswith(".dist-info/METADATA"))
  return name, run.first.wheel.texts_of_the_members_that_the_checks_read[name]


def make_the_text_of_a_secret_that_is_not_in_this_file() -> bytes:
  return b"-----BEGIN RSA PRIV" + b"ATE KEY-----\nMIIEpAIBAAKCAQEA\n-----END RSA PRIV" + b"ATE KEY-----\n"


# ================================================================================================================================================ check 8, part 2: the guards of the installed Python program, one planted module per kind of side effect

# Found by the first mutation run against this gate (2026-12-18, DECISIONS F62): the program's guards (a write, a new directory, a started process, a network connection) were exercised by ONE planted
# module that opens a file for writing, so a guard that records nothing, or does not raise, for any other kind was never noticed; and the real package has no module that needs an optional extra, so the
# branch that sorts a missing extra from a real failure was never taken. One planted module per kind now: (stem, the statements, the exact record that the program must make, the exact end of the error that
# the import must give). A module that only READS must not be flagged. If a guard were missing, a planted module would do the real thing in the EMPTY working directory of the control, and the things that
# it would start (`true`) or reach (a port that refuses) are harmless on purpose.
PLANTED_PYTHON_MODULES_THAT_EACH_MAKE_ONE_SIDE_EFFECT_WHEN_IMPORTED: Tuple[Tuple[str, str, str, str], ...] = (
  ("os_mkdir", 'os.mkdir("a_directory_made_at_import")', "os.mkdir", "os.mkdir"),
  ("os_makedirs", 'os.makedirs("a_directory/made_at_import")', "os.makedirs", "os.makedirs"),
  ("os_remove", 'os.remove("a_file_removed_at_import")', "os.remove", "os.remove"),
  ("os_unlink", 'os.unlink("a_file_unlinked_at_import")', "os.unlink", "os.unlink"),
  ("os_rmdir", 'os.rmdir("a_directory_removed_at_import")', "os.rmdir", "os.rmdir"),
  ("os_removedirs", 'os.removedirs("a_directory/removed_at_import")', "os.removedirs", "os.removedirs"),
  ("os_rename", 'os.rename("a_file", "another_name")', "os.rename", "os.rename"),
  ("os_replace", 'os.replace("a_file", "another_name")', "os.replace", "os.replace"),
  ("os_symlink", 'os.symlink("a_target", "a_link_made_at_import")', "os.symlink", "os.symlink"),
  ("os_link", 'os.link("a_file", "a_hard_link_made_at_import")', "os.link", "os.link"),
  ("os_system", 'os.system("true")', "os.system", "os.system"),
  ("os_fork", 'process_number = os.fork()\nif process_number == 0:\n  os._exit(0)\nos.waitpid(process_number, 0)', "os.fork", "os.fork"),
  ("os_execv", 'os.execv("/bin/true", ["true"])', "os.execv", "os.execv"),
  ("os_execve", 'os.execve("/bin/true", ["true"], {})', "os.execve", "os.execve"),
  ("os_execvp", 'os.execvp("true", ["true"])', "os.execvp", "os.execvp"),
  ("os_execvpe", 'os.execvpe("true", ["true"], {})', "os.execvpe", "os.execvpe"),
  ("os_spawnv", 'os.spawnv(os.P_WAIT, "/bin/true", ["true"])', "os.spawnv", "os.spawnv"),
  ("os_spawnve", 'os.spawnve(os.P_WAIT, "/bin/true", ["true"], {})', "os.spawnve", "os.spawnve"),
  ("os_spawnvp", 'os.spawnvp(os.P_WAIT, "true", ["true"])', "os.spawnvp", "os.spawnvp"),
  ("os_spawnvpe", 'os.spawnvpe(os.P_WAIT, "true", ["true"], {})', "os.spawnvpe", "os.spawnvpe"),
  ("os_popen", 'os.popen("true")', "os.popen", "os.popen"),
  ("subprocess_popen", 'subprocess.Popen(["true"])', "subprocess.Popen", "subprocess.Popen"),
  ("socket_connect", 'socket.socket().connect(("127.0.0.1", 9))', "socket.connect", "socket.connect"),
  ("socket_connect_ex", 'socket.socket().connect_ex(("127.0.0.1", 9))', "socket.connect_ex", "socket.connect_ex"),
  ("socket_getaddrinfo", 'socket.getaddrinfo("localhost", 80)', "socket.getaddrinfo", "socket.getaddrinfo"),
  ("open_for_writing_w", 'open("planted_w.txt", "w")', "open for writing: 'planted_w.txt'", "open for writing"),
  ("open_for_writing_a", 'open("planted_a.txt", "a")', "open for writing: 'planted_a.txt'", "open for writing"),
  ("open_for_writing_x", 'open("planted_x.txt", "x")', "open for writing: 'planted_x.txt'", "open for writing"),
  ("open_for_writing_r_plus", 'open("planted_r_plus.txt", "r+")', "open for writing: 'planted_r_plus.txt'", "open for writing"),
  ("open_for_writing_wb", 'open("planted_wb.bin", "wb")', "open for writing: 'planted_wb.bin'", "open for writing"),
  ("os_open_write_only", 'os.open("planted_write_only", os.O_WRONLY)', "os.open for writing: 'planted_write_only'", "os.open for writing"),
  ("os_open_read_write", 'os.open("planted_read_write", os.O_RDWR)', "os.open for writing: 'planted_read_write'", "os.open for writing"),
  ("os_open_create", 'os.open("planted_create", os.O_CREAT)', "os.open for writing: 'planted_create'", "os.open for writing"),
  ("os_open_append", 'os.open("planted_append", os.O_APPEND)', "os.open for writing: 'planted_append'", "os.open for writing"),
  ("os_open_truncate", 'os.open("planted_truncate", os.O_TRUNC)', "os.open for writing: 'planted_truncate'", "os.open for writing"),
)
# A module that only reads (the three ways to open a file for reading) is imported without a record; the modules below end the import in an error that is NOT a side effect, so the program must report
# them as failures (never as side effects, never as a missing extra) or, for an optional extra that is not installed, as a module that needs an extra.
PLANTED_PYTHON_MODULE_THAT_ONLY_READS = ("zz_planted_module_that_only_reads", 'open(__file__, "r").close()\nopen(__file__, "rb").close()\nos.close(os.open(__file__, os.O_RDONLY))')
PLANTED_PYTHON_MODULES_THAT_END_IN_AN_ERROR_THAT_IS_NOT_A_SIDE_EFFECT: Tuple[Tuple[str, str, str], ...] = (
  ("zz_planted_module_that_needs_a_module_that_does_not_exist", "import a_module_that_does_not_exist_anywhere", "ModuleNotFoundError: No module named 'a_module_that_does_not_exist_anywhere'"),
  ("zz_planted_module_that_raises_a_value_error", 'raise ValueError("planted")', "ValueError: planted"),
  ("zz_planted_module_that_ends_the_program", 'raise SystemExit("planted exit")', "SystemExit: planted exit"))
PLANTED_PYTHON_MODULES_THAT_NEED_AN_OPTIONAL_EXTRA_THAT_IS_NOT_INSTALLED: Tuple[Tuple[str, str, str], ...] = (
  ("zz_planted_module_that_needs_anoncreds", "import anoncreds", "anoncreds"),
  ("zz_planted_module_that_needs_oneid", "import oneid", "oneid"))
DIRECTORY_OF_THE_PLANTED_RECIPE = "r99-a-planted-recipe"
PLANTED_RECIPE_MODULE_THAT_LOADS = ("zz_planted_recipe_module_that_loads", "VALUE_OF_A_PLANTED_RECIPE_MODULE = 1")
PLANTED_RECIPE_MODULES_THAT_END_IN_AN_ERROR: Tuple[Tuple[str, str, str], ...] = (
  ("zz_planted_recipe_module_that_needs_another_module", "import another_module_that_does_not_exist_anywhere", "ModuleNotFoundError: No module named 'another_module_that_does_not_exist_anywhere'"),
  ("zz_planted_recipe_module_that_raises", 'raise ValueError("planted in a recipe")', "ValueError: planted in a recipe"),
  ("zz_planted_recipe_module_that_ends_the_program", 'raise SystemExit("planted exit in a recipe")', "SystemExit: planted exit in a recipe"))
PLANTED_RECIPE_MODULES_THAT_NEED_AN_OPTIONAL_EXTRA_THAT_IS_NOT_INSTALLED: Tuple[Tuple[str, str, str], ...] = (
  ("zz_planted_recipe_module_that_needs_anoncreds", "import anoncreds", "anoncreds"),
  ("zz_planted_recipe_module_that_needs_oneid", "import oneid", "oneid"))


def make_the_source_of_a_planted_python_module(statements: str) -> bytes:
  return ('"""PLANTED DEFECT of gate C8.3: this module does one thing when it is imported."""\nimport os\nimport socket\nimport subprocess\n' + statements + "\n").encode("utf-8")


def make_the_members_that_the_planted_wheel_gets_in_addition_to_the_module_that_writes_a_file() -> Dict[str, bytes]:
  prefix = helpers.NAME_OF_THE_PYTHON_PACKAGE_DIRECTORY
  members: Dict[str, bytes] = {}
  for stem, statements, _record, _error in PLANTED_PYTHON_MODULES_THAT_EACH_MAKE_ONE_SIDE_EFFECT_WHEN_IMPORTED:
    members[f"{prefix}/core/zz_planted_{stem}.py"] = make_the_source_of_a_planted_python_module(statements)
  members[f"{prefix}/core/{PLANTED_PYTHON_MODULE_THAT_ONLY_READS[0]}.py"] = make_the_source_of_a_planted_python_module(PLANTED_PYTHON_MODULE_THAT_ONLY_READS[1])
  for stem, statements, _error in PLANTED_PYTHON_MODULES_THAT_END_IN_AN_ERROR_THAT_IS_NOT_A_SIDE_EFFECT:
    members[f"{prefix}/core/{stem}.py"] = make_the_source_of_a_planted_python_module(statements)
  for stem, statements, _missing in PLANTED_PYTHON_MODULES_THAT_NEED_AN_OPTIONAL_EXTRA_THAT_IS_NOT_INSTALLED:
    members[f"{prefix}/core/{stem}.py"] = make_the_source_of_a_planted_python_module(statements)
  for stem, statements in (PLANTED_RECIPE_MODULE_THAT_LOADS,):
    members[f"{prefix}/_recipes/{DIRECTORY_OF_THE_PLANTED_RECIPE}/python/{stem}.py"] = make_the_source_of_a_planted_python_module(statements)
  for stem, statements, _error in PLANTED_RECIPE_MODULES_THAT_END_IN_AN_ERROR:
    members[f"{prefix}/_recipes/{DIRECTORY_OF_THE_PLANTED_RECIPE}/python/{stem}.py"] = make_the_source_of_a_planted_python_module(statements)
  for stem, statements, _missing in PLANTED_RECIPE_MODULES_THAT_NEED_AN_OPTIONAL_EXTRA_THAT_IS_NOT_INSTALLED:
    members[f"{prefix}/_recipes/{DIRECTORY_OF_THE_PLANTED_RECIPE}/python/{stem}.py"] = make_the_source_of_a_planted_python_module(statements)
  return members


def make_the_sorted_text_form_of_a_list_of_json_objects(objects: List[Any]) -> List[str]:
  return sorted(json.dumps(entry, sort_keys=True) for entry in objects)


def check_the_report_of_the_program_on_the_planted_wheel_or_raise(report: Dict[str, Any], report_of_the_real_install: Dict[str, Any]) -> List[str]:
  """The program's guards, its sorting of a missing extra from a real failure and its look at sys.path, judged against what the planted modules are typed to do (the lists above), never against the program's
  own text. `report_of_the_real_install` is the report of the real wheel: the planted wheel must differ from it by exactly the planted modules. Returns what was shown, for the evidence."""
  prefix = helpers.NAME_OF_THE_PYTHON_PACKAGE_DIRECTORY
  shown: List[str] = []
  expected_records = [record for _stem, _statements, record, _error in PLANTED_PYTHON_MODULES_THAT_EACH_MAKE_ONE_SIDE_EFFECT_WHEN_IMPORTED] + ["open for writing: 'written_when_this_module_was_imported.txt'"]
  require(sorted(report.get("side_effects_seen_while_importing", [])) == sorted(expected_records),
          f"the program's records of side effects differ from the planted ones: missing {sorted(set(expected_records) - set(report.get('side_effects_seen_while_importing', [])))}, "
          f"unexpected {sorted(set(report.get('side_effects_seen_while_importing', [])) - set(expected_records))}")
  shown.append(f"{len(expected_records)} planted modules, each with one kind of side effect, were each recorded under the name of its kind")
  expected_failures = [{"module": f"{prefix}.core.zz_planted_{stem}", "error": "RuntimeError: side effect while importing: " + error} for stem, _statements, _record, error in PLANTED_PYTHON_MODULES_THAT_EACH_MAKE_ONE_SIDE_EFFECT_WHEN_IMPORTED]
  expected_failures.append({"module": f"{prefix}.core.zz_a_module_that_writes_a_file_when_it_is_imported", "error": "RuntimeError: side effect while importing: open for writing"})
  expected_failures += [{"module": f"{prefix}.core.{stem}", "error": error} for stem, _statements, error in PLANTED_PYTHON_MODULES_THAT_END_IN_AN_ERROR_THAT_IS_NOT_A_SIDE_EFFECT]
  expected_failures += [{"module": f"{DIRECTORY_OF_THE_PLANTED_RECIPE}/{stem}", "error": error} for stem, _statements, error in PLANTED_RECIPE_MODULES_THAT_END_IN_AN_ERROR]
  require(make_the_sorted_text_form_of_a_list_of_json_objects(report.get("modules_that_failed_to_import", [])) == make_the_sorted_text_form_of_a_list_of_json_objects(expected_failures),
          f"the modules that failed to import differ from the planted ones: found {report.get('modules_that_failed_to_import')}")
  expected_needing_an_extra = [{"module": f"{prefix}.core.{stem}", "missing": missing} for stem, _statements, missing in PLANTED_PYTHON_MODULES_THAT_NEED_AN_OPTIONAL_EXTRA_THAT_IS_NOT_INSTALLED]
  expected_needing_an_extra += [{"module": f"{DIRECTORY_OF_THE_PLANTED_RECIPE}/{stem}", "missing": missing} for stem, _statements, missing in PLANTED_RECIPE_MODULES_THAT_NEED_AN_OPTIONAL_EXTRA_THAT_IS_NOT_INSTALLED]
  require(make_the_sorted_text_form_of_a_list_of_json_objects(report.get("modules_that_need_an_optional_extra_that_is_not_installed", [])) == make_the_sorted_text_form_of_a_list_of_json_objects(expected_needing_an_extra),
          f"the modules that need an optional extra differ from the planted ones: found {report.get('modules_that_need_an_optional_extra_that_is_not_installed')}")
  shown.append("a missing optional extra (anoncreds, oneid) is sorted from a real failure, for a module of the package and for a recipe module; a failure of another kind, even a SystemExit, is reported as a failure")
  expected_imported = sorted(report_of_the_real_install["modules_imported"] + [f"{prefix}.core.{PLANTED_PYTHON_MODULE_THAT_ONLY_READS[0]}"])
  require(sorted(report.get("modules_imported", [])) == expected_imported, "the modules that imported differ: the module that only reads must import and no other module of the planted wheel may")
  expected_loaded = sorted(report_of_the_real_install["recipe_modules_loaded"] + [f"{DIRECTORY_OF_THE_PLANTED_RECIPE}/{PLANTED_RECIPE_MODULE_THAT_LOADS[0]}"])
  require(sorted(report.get("recipe_modules_loaded", [])) == expected_loaded, f"the recipe modules that loaded differ from the real ones plus the planted one that loads: {report.get('recipe_modules_loaded')}")
  shown.append("a module that only reads (open for reading, binary reading, os.open read-only) is not flagged")
  require(report.get("working_directory_was_empty_at_the_start") is True and report.get("working_directory_is_empty_at_the_end") is True,
          "the working directory of the program on the planted wheel is not empty at the start and at the end: a guard let a write through (or the control did not start empty)")
  shown.append("the working directory is empty at the end: no guard let a write through")
  require(report.get("entries_of_sys_path_that_look_like_the_repository") == [], f"the isolated run on the planted wheel says that the repository is on sys.path: {report.get('entries_of_sys_path_that_look_like_the_repository')}")
  report_with_the_decoy = report["the_report_of_a_second_run_with_a_decoy_of_the_repository_on_sys_path"]
  require(report_with_the_decoy["entries_of_sys_path_that_look_like_the_repository"] == [report_with_the_decoy["the_decoy_that_the_gate_put_on_pythonpath"]],
          f"a directory that holds recipes/ and spec/ was put on PYTHONPATH of a run without -I, and the program does not name exactly it: {report_with_the_decoy['entries_of_sys_path_that_look_like_the_repository']}")
  shown.append("a directory with recipes/ and spec/ on sys.path is named by the program (and nothing is named in the isolated run)")
  return shown


def run_a_program_in_a_new_environment_with_a_package_that_writes_a_file_when_imported(run: TheRun, language: str, directory: Path) -> Dict[str, Any]:
  """A REAL install of a damaged copy of the package into a new environment, then the same program as in the real run, in its quick mode (the imports only). Returns the program's report.
  For Python the damaged wheel holds the module that writes a file AND the planted modules above, and the report gets one more member: the report of a second run (no -I) with a decoy of the repository on PYTHONPATH."""
  directory.mkdir(parents=True, exist_ok=True)
  log_directory = directory / "logs"
  if language == "python":
    damaged_directory = directory / "damaged_wheel"
    damaged_directory.mkdir()
    damaged_wheel = damaged_directory / run.paths_of_the_first_archives["wheel"].name
    members_to_add = {f"{helpers.NAME_OF_THE_PYTHON_PACKAGE_DIRECTORY}/core/zz_a_module_that_writes_a_file_when_it_is_imported.py": b'"""PLANTED DEFECT of gate C8.3: this module writes a file when it is imported."""\nwith open("written_when_this_module_was_imported.txt", "w", encoding="utf-8") as opened_file:\n  opened_file.write("a package must not write a file when it is imported\\n")\n'}
    members_to_add.update(make_the_members_that_the_planted_wheel_gets_in_addition_to_the_module_that_writes_a_file())
    helpers.rewrite_a_wheel_with_planted_defects(run.paths_of_the_first_archives["wheel"], damaged_wheel, add_members=members_to_add)
    venv_directory = directory / "venv"
    packages_tool.run_a_command_that_must_succeed("a new virtual environment for the control", [sys.executable, "-m", "venv", str(venv_directory)], PROJECT_ROOT, log_directory / "venv.log", None, 600)
    venv_python = venv_directory / "bin" / "python"
    packages_tool.run_a_command_that_must_succeed("pip install of the damaged wheel", [str(venv_python), "-m", "pip", "install", "--no-index", "--find-links", str(run.wheel_cache_directory), str(damaged_wheel)],
                                                  PROJECT_ROOT, log_directory / "install.log", None, 600)
    program_path = packages_tool.DIRECTORY_OF_THE_PROGRAMS_THAT_RUN_IN_THE_INSTALLED_ENVIRONMENTS / packages_tool.NAME_OF_THE_PYTHON_PROGRAM
    empty_directory = directory / "empty"
    home_directory = directory / "home"
    empty_directory.mkdir()
    home_directory.mkdir()
    finished = packages_tool.run_a_command_and_keep_its_output("the program on the damaged wheel", [str(venv_python), "-I", "-B", str(program_path), "--only-the-imports"],
                                                               empty_directory, log_directory / "program.log", packages_tool.make_the_minimal_environment_of_an_installed_program(home_directory), 600)
    report = packages_tool.read_the_json_document_on_the_last_line(finished.stdout, "the Python program on the damaged wheel")
    # The second run: not isolated, so PYTHONPATH counts, with a decoy that looks like the repository (a directory that holds recipes/ and spec/) on it; a new empty directory and a new home.
    decoy_directory = directory / "decoy_that_looks_like_the_repository"
    (decoy_directory / "recipes").mkdir(parents=True)
    (decoy_directory / "spec").mkdir()
    second_empty_directory = directory / "empty_of_the_second_run"
    second_home_directory = directory / "home_of_the_second_run"
    second_empty_directory.mkdir()
    second_home_directory.mkdir()
    environment_of_the_second_run = packages_tool.make_the_minimal_environment_of_an_installed_program(second_home_directory)
    environment_of_the_second_run["PYTHONPATH"] = str(decoy_directory)
    second_finished = packages_tool.run_a_command_and_keep_its_output("the program on the damaged wheel, with a decoy on PYTHONPATH", [str(venv_python), "-B", str(program_path), "--only-the-imports"],
                                                                      second_empty_directory, log_directory / "program_with_a_decoy.log", environment_of_the_second_run, 600)
    report_of_the_second_run = packages_tool.read_the_json_document_on_the_last_line(second_finished.stdout, "the Python program on the damaged wheel, with a decoy")
    report_of_the_second_run["the_decoy_that_the_gate_put_on_pythonpath"] = str(decoy_directory)
    report["the_report_of_a_second_run_with_a_decoy_of_the_repository_on_sys_path"] = report_of_the_second_run
    return report
  damaged_directory = directory / "damaged_tarball"
  damaged_directory.mkdir()
  damaged_tarball = damaged_directory / run.paths_of_the_first_archives["npm tarball"].name
  helpers.rewrite_a_gzip_tar_archive_with_planted_defects(run.paths_of_the_first_archives["npm tarball"], damaged_tarball, add_members={
    "javascript/src/zz_a_module_that_writes_a_file_when_it_is_imported.mjs": b'// PLANTED DEFECT of gate C8.3: this module writes a file when it is imported.\nimport fs from "node:fs";\nfs.writeFileSync("written_when_this_module_was_imported.txt", "a package must not write a file when it is imported\\n");\n'})
  project_directory = directory / "project"
  project_directory.mkdir()
  (project_directory / "package.json").write_text(json.dumps({"name": "the-control-project", "version": "0.0.0", "private": True, "type": "module"}) + "\n", encoding="utf-8")
  install_command = ["npm", "install", "--ignore-scripts", "--no-audit", "--no-fund", "--prefer-offline", str(damaged_tarball)]
  packages_tool.run_a_command_that_must_succeed("npm install of the damaged tarball", install_command, project_directory, log_directory / "npm_install.log", None, 600)
  shutil.copyfile(packages_tool.DIRECTORY_OF_THE_PROGRAMS_THAT_RUN_IN_THE_INSTALLED_ENVIRONMENTS / packages_tool.NAME_OF_THE_NPM_PROGRAM, project_directory / packages_tool.NAME_OF_THE_NPM_PROGRAM)
  finished = packages_tool.run_a_command_and_keep_its_output("the program on the damaged tarball", ["node", str(project_directory / packages_tool.NAME_OF_THE_NPM_PROGRAM), "--only-the-imports"], project_directory, log_directory / "program.log", None, 600)
  return packages_tool.read_the_json_document_on_the_last_line(finished.stdout, "the JavaScript program on the damaged tarball")


# ================================================================================================================================================ check 8, part 3: the functions of the build tool, called with planted inputs

# WHY (found 2026-12-18 by the first mutation run against this gate, DECISIONS F62): a real run goes through the functions of the build tool on the happy path only, and checks 1 to 7 read what the tool
# MADE, not how it decides. Survivors of that run: a hash that never reads the file; a command whose failure, time-out or partial output is not handled; a build environment that keeps AIRS_ZKPR_*
# variables; an export that does not refuse a tree without a README; a builder that does not refuse two wheels or a source distribution that is missing; a wheel cache that is called "reused" when it is
# not; a reader of the JSON line that takes a progress line for the report. Each function that decides something is therefore called HERE, in this process, with planted inputs (files, a planted project
# root, fake programs written as shell scripts) and its answer is compared with what these controls state on their own, never with the tool's own text. The tool is not bypassed: its own functions
# are the component under test.

def make_a_fake_program_from_a_shell_script(path: Path, body_of_the_shell_script: str) -> Path:
  path.parent.mkdir(parents=True, exist_ok=True)
  path.write_text("#!/bin/sh\n" + body_of_the_shell_script, encoding="utf-8")
  path.chmod(0o755)
  return path


def make_a_planted_project_root(scratch: Path, name: str, files: Dict[str, bytes]) -> Path:
  root = scratch / name
  root.mkdir(parents=True)
  for relative_path, content in files.items():
    path_of_the_file = root / relative_path
    path_of_the_file.parent.mkdir(parents=True, exist_ok=True)
    path_of_the_file.write_bytes(content)
  return root


def make_the_fake_programs_of_one_scenario_of_the_build_tool(directory: Path, text_of_the_report_of_the_python_program: str, exit_status_of_the_python_program: int, text_of_the_report_of_the_javascript_program: str,
                                                             exit_status_of_npm_install: int, output_of_npm_install: str, exit_status_of_the_build: int) -> Tuple[Path, Path]:
  """The fake programs that stand for the outside world of the whole tool in one scenario. Returns (the fake interpreter, the directory that holds a fake `npm` and a fake `node`: put it first on PATH).
  The fake interpreter answers what the tool asks of `sys.executable` (`-c` import check, `-m build`, `-m venv`: it copies itself to <venv>/bin/python, `-m pip install|download|freeze`) and, when it is
  asked anything else (the program run in the installed environment), prints a progress line and the report of the scenario and exits with the status of the scenario. The reports are written into
  files whose paths are fixed inside the scripts, because the tool gives an installed program a minimal environment that holds no variable of the gate. The fake npm answers `pack` (one tarball made of
  nothing), `install` (the output and the status of the scenario) and `ls` (405 packages and the project itself, so that the cap of 400 is seen); the fake node prints the report of the scenario."""
  directory.mkdir(parents=True, exist_ok=True)
  file_of_the_python_report = directory / "report_of_the_python_program.json"
  file_of_the_python_report.write_text(text_of_the_report_of_the_python_program + "\n", encoding="utf-8")
  file_of_the_javascript_report = directory / "report_of_the_javascript_program.json"
  file_of_the_javascript_report.write_text(text_of_the_report_of_the_javascript_program + "\n", encoding="utf-8")
  file_of_the_output_of_npm_install = directory / "output_of_npm_install.txt"
  file_of_the_output_of_npm_install.write_text(output_of_npm_install, encoding="utf-8")
  fake_interpreter = make_a_fake_program_from_a_shell_script(directory / "fake_interpreter" / "fake_python", (
    'case "$1" in\n'
    '  -c) exit 0;;\n'
    '  -m)\n'
    '    case "$2" in\n'
    f'      build) if [ {exit_status_of_the_build} -eq 0 ]; then : > "$5/a-0.1.0-py3-none-any.whl"; : > "$5/a-0.1.0.tar.gz"; fi; exit {exit_status_of_the_build};;\n'
    '      venv) mkdir -p "$3/bin"; cp "$0" "$3/bin/python"; exit 0;;\n'
    '      pip)\n'
    '        case "$3" in\n'
    '          install|download) exit 0;;\n'
    "          freeze) printf 'a_requirement==1.0\\n'; exit 0;;\n"
    '        esac;;\n'
    '    esac;;\n'
    "  *) printf 'progress text of the program\\n'; cat " + shlex.quote(str(file_of_the_python_report)) + f"; exit {exit_status_of_the_python_program};;\n"
    'esac\nexit 99\n'))
  directory_of_the_fake_npm_and_node = directory / "fake_bin_of_npm_and_node"
  make_a_fake_program_from_a_shell_script(directory_of_the_fake_npm_and_node / "npm", (
    'case "$1" in\n'
    '  pack) : > "$5/the-package-0.1.0.tgz"; echo "[]"; exit 0;;\n'
    '  install) cat ' + shlex.quote(str(file_of_the_output_of_npm_install)) + f"; exit {exit_status_of_npm_install};;\n"
    '  ls) number=1; while [ $number -le 405 ]; do printf \'/p/node_modules/package_%s:package_%s@1.0.0:\\n\' $number $number; number=$((number+1)); done; printf \'/p:the-package-installed-alone-check@0.0.0:\\n\'; exit 0;;\n'
    'esac\nexit 99\n'))
  make_a_fake_program_from_a_shell_script(directory_of_the_fake_npm_and_node / "node", "printf 'progress text of the program\\n'; cat " + shlex.quote(str(file_of_the_javascript_report)) + "\nexit 0\n")
  return fake_interpreter, directory_of_the_fake_npm_and_node


def list_the_files_under_a_directory_relative_to_it(directory: Path) -> List[str]:
  return sorted(str(path.relative_to(directory)) for path in directory.rglob("*") if path.is_file())


def run_the_controls_of_the_functions_of_the_build_tool_or_raise(run: TheRun, evidence: Dict[str, Any]) -> None:
  scratch = run.temporary_root / "controls" / "functions_of_the_build_tool"
  scratch.mkdir(parents=True)
  statements: List[str] = []
  printed_by_the_tool = io.StringIO()

  def call_the_tool(call: Callable[[], Any]) -> Any:
    with contextlib.redirect_stdout(printed_by_the_tool):
      return call()

  def expect_that_the_tool_refuses(label: str, call: Callable[[], Any], fragment_of_the_message: str, exit_code_of_the_refusal: Optional[int] = None) -> str:
    try:
      call_the_tool(call)
    except packages_tool.PackagesToolRefusal as refusal:
      require(fragment_of_the_message in str(refusal), f"{label}: the tool refused, but its message does not say {fragment_of_the_message!r}: {str(refusal)[:400]}")
      if exit_code_of_the_refusal is not None:
        require(refusal.exit_code == exit_code_of_the_refusal, f"{label}: the refusal has exit code {refusal.exit_code}, but {exit_code_of_the_refusal} was expected")
      statements.append(f"{label}: refused")
      return str(refusal)
    raise AssertionError(f"{label}: the tool did NOT refuse")

  # ---- the hash of a file, and the description of a directory
  bytes_of_a_file_of_three_blocks = random.Random(83).randbytes(2 * 1024 * 1024 + 7)  # the tool reads blocks of 1 MiB: two whole blocks and a last one of 7 bytes
  path_of_the_file_of_three_blocks = scratch / "a_file_of_three_blocks.bin"
  path_of_the_file_of_three_blocks.write_bytes(bytes_of_a_file_of_three_blocks)
  bytes_of_a_file_of_one_whole_block = random.Random(84).randbytes(1024 * 1024)
  path_of_the_file_of_one_whole_block = scratch / "a_file_of_one_whole_block.bin"
  path_of_the_file_of_one_whole_block.write_bytes(bytes_of_a_file_of_one_whole_block)
  path_of_an_empty_file = scratch / "an_empty_file.bin"
  path_of_an_empty_file.write_bytes(b"")
  for path_of_a_file, bytes_of_that_file in ((path_of_the_file_of_three_blocks, bytes_of_a_file_of_three_blocks), (path_of_the_file_of_one_whole_block, bytes_of_a_file_of_one_whole_block), (path_of_an_empty_file, b"")):
    require(call_the_tool(lambda: packages_tool.compute_sha256_hexadecimal_of_file(path_of_a_file)) == hashlib.sha256(bytes_of_that_file).hexdigest(),
            f"the tool's hash of {path_of_a_file.name} ({len(bytes_of_that_file)} bytes) is not the SHA-256 of its bytes")
  statements.append("the hash of a file of three blocks, of one whole block and of no byte is the SHA-256 of its bytes")
  directory_to_describe = scratch / "a_directory_to_describe"
  (directory_to_describe / "a_subdirectory_that_is_not_listed").mkdir(parents=True)
  (directory_to_describe / "b_second_file.txt").write_bytes(b"the second file\n")
  (directory_to_describe / "a_first_file.bin").write_bytes(bytes_of_a_file_of_three_blocks[:1_100_000])
  require(call_the_tool(lambda: packages_tool.describe_the_files_of_a_directory(directory_to_describe)) == [
    {"file": "a_first_file.bin", "bytes": 1_100_000, "sha256": hashlib.sha256(bytes_of_a_file_of_three_blocks[:1_100_000]).hexdigest()},
    {"file": "b_second_file.txt", "bytes": 16, "sha256": hashlib.sha256(b"the second file\n").hexdigest()}], "the tool's description of a directory is not the sorted list of its files, with the size and the SHA-256 of each")
  statements.append("the description of a directory lists its files in name order with their size and SHA-256, and not its subdirectories")

  # ---- a command: its status, its output, its directory, its environment, its time limit
  working_directory_of_the_commands = scratch / "working_directory_of_the_commands"
  working_directory_of_the_commands.mkdir()
  logs = scratch / "logs"
  program_that_exits_with_three = [sys.executable, "-c", "import os, sys\nprint('the standard output')\nprint('the standard error', file=sys.stderr)\nprint('directory ' + os.getcwd())\nprint('variable ' + os.environ.get('A_VARIABLE_OF_THE_CONTROL', 'not set'))\nsys.exit(3)"]
  environment_of_the_command = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "A_VARIABLE_OF_THE_CONTROL": "given"}
  finished = call_the_tool(lambda: packages_tool.run_a_command_and_keep_its_output("a command that exits with status three", program_that_exits_with_three, working_directory_of_the_commands, logs / "a_subdirectory" / "three.log",
                                                                                    environment_of_the_command, 60))
  require(finished.returncode == 3, f"the tool returned status {finished.returncode} for a command that exits with status 3")
  text_of_the_log = (logs / "a_subdirectory" / "three.log").read_text(encoding="utf-8")
  require("the standard output" in text_of_the_log and "the standard error" in text_of_the_log, f"the log does not hold both the standard output and the standard error of the command: {text_of_the_log!r}")
  require(f"directory {working_directory_of_the_commands.resolve()}" in text_of_the_log, f"the command did not run in the working directory that was given: {text_of_the_log!r}")
  require("variable given" in text_of_the_log, f"the command did not get the environment that was given: {text_of_the_log!r}")
  require(finished.stdout == (logs / "a_subdirectory" / "three.log").read_bytes(), "the log is not what the returned process holds")
  require("exit status 3" in printed_by_the_tool.getvalue(), "the tool did not say the exit status of the command")
  statements.append("a command is run in the directory and with the environment given, its output and error are in its log (a new directory is made for it), the status is returned and said")
  program_that_hangs = [sys.executable, "-c", "import time\nprint('the partial output', flush=True)\ntime.sleep(60)"]
  message_of_the_time_out = expect_that_the_tool_refuses("a command that does not end within its time limit", lambda: packages_tool.run_a_command_and_keep_its_output(
    "a command that hangs", program_that_hangs, working_directory_of_the_commands, logs / "hangs.log", None, 2), "a command that hangs: did not finish within 2 seconds")
  require(str(logs / "hangs.log") in message_of_the_time_out, "the refusal for a time-out does not name the log")
  text_of_the_log_of_the_time_out = (logs / "hangs.log").read_text(encoding="utf-8")
  require("the partial output" in text_of_the_log_of_the_time_out and "TIMED OUT after 2 seconds" in text_of_the_log_of_the_time_out, f"the log of a time-out does not hold the partial output and the note: {text_of_the_log_of_the_time_out!r}")
  planted_failure = [sys.executable, "-c", "import sys\nfor number in range(1, 21):\n  print('line number ' + str(number))\nsys.exit(5)"]
  message_of_the_failure = expect_that_the_tool_refuses("a command that must succeed and fails", lambda: packages_tool.run_a_command_that_must_succeed(
    "a command that fails", planted_failure, working_directory_of_the_commands, logs / "fails.log", None, 60), "a command that fails failed with exit status 5")
  require("line number 20" in message_of_the_failure and "line number 9" in message_of_the_failure and "line number 8" not in message_of_the_failure,
          f"the refusal for a failed command must end with its last twelve lines (9 to 20): {message_of_the_failure!r}")
  finished_that_must_succeed = call_the_tool(lambda: packages_tool.run_a_command_that_must_succeed("a command that succeeds", [sys.executable, "-c", "print('fine')"], working_directory_of_the_commands, logs / "succeeds.log", None, 60))
  require(finished_that_must_succeed.returncode == 0 and b"fine" in finished_that_must_succeed.stdout, "a command that must succeed and does was not returned as it ran")
  statements.append("a command that does not end in time, or that must succeed and does not, is refused (with the partial output kept, and the last twelve lines named)")

  # ---- the environments
  with unittest.mock.patch.dict(os.environ, {"AIRS_ZKPR_A_POINTER_BACK_AT_THE_REPOSITORY": "x", "PYTHONPATH": "/a/planted/path", "PYTHONHOME": "/a/planted/home", "FORCE_COLOR": "1", "NO_COLOR": "0",
                                             "SOURCE_DATE_EPOCH": "1", "PYTHONDONTWRITEBYTECODE": "0", "A_VARIABLE_THAT_THE_BUILD_KEEPS": "kept"}):
    environment_of_a_build = call_the_tool(packages_tool.make_the_environment_of_a_build)
    minimal_environment = call_the_tool(lambda: packages_tool.make_the_minimal_environment_of_an_installed_program(scratch / "a_home"))
    path_of_this_process = os.environ["PATH"]
  for name_that_a_build_must_not_see in ("AIRS_ZKPR_A_POINTER_BACK_AT_THE_REPOSITORY", "PYTHONPATH", "PYTHONHOME", "FORCE_COLOR"):
    require(name_that_a_build_must_not_see not in environment_of_a_build, f"the environment of a build still holds {name_that_a_build_must_not_see}")
  require(environment_of_a_build.get("NO_COLOR") == "1" and environment_of_a_build.get("PYTHONDONTWRITEBYTECODE") == "1", "the environment of a build must say NO_COLOR=1 and PYTHONDONTWRITEBYTECODE=1")
  require(environment_of_a_build.get("SOURCE_DATE_EPOCH") == packages_tool.SOURCE_DATE_EPOCH_USED_FOR_THE_BUILD and environment_of_a_build["SOURCE_DATE_EPOCH"].isdigit(),
          "the environment of a build must say the fixed SOURCE_DATE_EPOCH of the tool, not the one of the caller")
  require(environment_of_a_build.get("A_VARIABLE_THAT_THE_BUILD_KEEPS") == "kept" and environment_of_a_build.get("PATH") == path_of_this_process, "the environment of a build must keep the other variables (and PATH)")
  require(minimal_environment == {"PATH": path_of_this_process, "HOME": str(scratch / "a_home"), "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"},
          f"the minimal environment of an installed program is not exactly PATH, HOME, LANG and LC_ALL: {minimal_environment}")
  with unittest.mock.patch.dict(os.environ, {}):
    os.environ.pop("PATH", None)
    require(call_the_tool(lambda: packages_tool.make_the_minimal_environment_of_an_installed_program(scratch / "a_home"))["PATH"] == "/usr/bin:/bin", "without PATH the minimal environment must say /usr/bin:/bin")
  statements.append("the environment of a build drops AIRS_ZKPR_*, PYTHONPATH, PYTHONHOME and FORCE_COLOR, sets the fixed time, NO_COLOR and no bytecode, and keeps the rest; the minimal environment of an installed program is exactly four variables")

  # ---- the clean export: a checkout, a tree without a README, a master tree
  contents_of_a_checkout = {"README.md": b"the readme of the checkout\n", "pyproject.toml": b"[project]\n", "python/a_library.py": b"x = 1\n", "python/__pycache__/a_library.cpython-312.pyc": b"\0", ".git/config": b"[core]\n",
                            "node_modules/a_dependency/index.js": b"\n", ".venv312/pyvenv.cfg": b"\n", ".venv39/pyvenv.cfg": b"\n", "build/a_build_output.txt": b"\n", "recipes/r1/python/a_stray.pyc": b"\0"}
  files_that_an_export_of_a_checkout_must_hold = ["README.md", "pyproject.toml", "python/a_library.py"]
  for name_of_the_root, extra_files in (("a_checkout_with_neither_marker_of_a_master_tree", {}), ("a_checkout_with_a_release_manifest_only", {"release/release_manifest.json": b"{}\n"}),
                                        ("a_checkout_with_a_master_readme_only", {"github-README.md": b"a master readme\n"})):
    root_of_a_checkout = make_a_planted_project_root(scratch, name_of_the_root, {**contents_of_a_checkout, **extra_files})
    export_directory = scratch / ("export_of_" + name_of_the_root)
    export_directory.mkdir()
    (export_directory / "a_leftover_of_an_earlier_export.txt").write_bytes(b"\n")
    with unittest.mock.patch.object(packages_tool, "PROJECT_ROOT", root_of_a_checkout):
      description_of_the_export = call_the_tool(lambda: packages_tool.make_a_clean_export_of_the_release_files(export_directory, scratch / ("output_of_" + name_of_the_root)))
    require(description_of_the_export == {"kind": "copy of a checkout of the release repository", "directory": str(export_directory)}, f"{name_of_the_root}: the tool describes its export as {description_of_the_export}")
    expected_files_of_the_export = sorted(files_that_an_export_of_a_checkout_must_hold + list(extra_files))
    require(list_the_files_under_a_directory_relative_to_it(export_directory) == expected_files_of_the_export,
            f"{name_of_the_root}: the export holds {list_the_files_under_a_directory_relative_to_it(export_directory)}, but a copy of a checkout must hold exactly {expected_files_of_the_export} "
            f"(no .git, node_modules, .venv*, build, bytecode, and nothing left from an earlier export)")
  statements.append("a tree that is not a master tree (neither or only one of its two markers) is exported as a copy without .git, node_modules, .venv*, build/ and bytecode, after an earlier export is removed")
  root_without_a_readme = make_a_planted_project_root(scratch, "a_checkout_without_a_readme", {"pyproject.toml": b"[project]\n"})
  with unittest.mock.patch.object(packages_tool, "PROJECT_ROOT", root_without_a_readme):
    expect_that_the_tool_refuses("an export without a README.md", lambda: packages_tool.make_a_clean_export_of_the_release_files(scratch / "export_without_a_readme", scratch / "output_without_a_readme"),
                                 "the export has no README.md", packages_tool.EXIT_CODE_A_PRECONDITION_IS_MISSING)
  fake_release_tool_source = ('import json, os, pathlib, sys\narguments = sys.argv[1:]\ndestination = pathlib.Path(arguments[arguments.index("--destination") + 1])\ndestination.mkdir(parents=True, exist_ok=True)\n'
                              '(destination / "README.md").write_text("the README that the fake release tool wrote\\n")\n(destination / "arguments_of_the_fake_release_tool.json").write_text(json.dumps([arguments, os.getcwd()]))\n'
                              'sys.exit(int(os.environ.get("EXIT_STATUS_OF_THE_FAKE_RELEASE_TOOL", "0")))\n')
  root_of_a_master_tree = make_a_planted_project_root(scratch, "a_master_tree", {"release/release_manifest.json": b"{}\n", "github-README.md": b"the master readme\n", "tools/release_to_github_directory.py": fake_release_tool_source.encode("utf-8")})
  export_of_the_master_tree = scratch / "export_of_the_master_tree"
  output_of_the_master_tree = scratch / "output_of_the_master_tree"
  with unittest.mock.patch.object(packages_tool, "PROJECT_ROOT", root_of_a_master_tree):
    description_of_the_master_export = call_the_tool(lambda: packages_tool.make_a_clean_export_of_the_release_files(export_of_the_master_tree, output_of_the_master_tree))
  require(description_of_the_master_export == {"kind": "export of the master tree by the release tool, README.md from github-README.md", "directory": str(export_of_the_master_tree)}, f"the master export is described as {description_of_the_master_export}")
  require((export_of_the_master_tree / "README.md").read_bytes() == b"the master readme\n", "the README.md of the master export is not the master README (github-README.md)")
  arguments_and_directory_of_the_fake_release_tool = json.loads((export_of_the_master_tree / "arguments_of_the_fake_release_tool.json").read_text(encoding="utf-8"))
  require(arguments_and_directory_of_the_fake_release_tool == [["--destination", str(export_of_the_master_tree), "--ledger", str(output_of_the_master_tree / "ledger_of_the_export_of_the_packages.json")], str(root_of_a_master_tree.resolve())],
          f"the release tool was not started with the destination and a ledger of its own, in the root of the project: {arguments_and_directory_of_the_fake_release_tool}")
  with unittest.mock.patch.object(packages_tool, "PROJECT_ROOT", root_of_a_master_tree), unittest.mock.patch.dict(os.environ, {"EXIT_STATUS_OF_THE_FAKE_RELEASE_TOOL": "6"}):
    expect_that_the_tool_refuses("an export whose release tool fails", lambda: packages_tool.make_a_clean_export_of_the_release_files(scratch / "export_whose_tool_fails", scratch / "output_whose_tool_fails"),
                                 "the export of the release files failed with exit status 6")
  statements.append("a master tree is exported by its release tool (destination and a ledger of its own, run in the root), its README.md is replaced by github-README.md, and a failing release tool is refused")

  # ---- the two builders, with a fake interpreter and a fake npm
  fake_interpreter = make_a_fake_program_from_a_shell_script(scratch / "fake_bin_of_the_interpreter" / "fake_python", (
    'if [ "$1" = "-c" ]; then exit "${FAKE_EXIT_STATUS_OF_THE_IMPORT_CHECK:-0}"; fi\n'
    'if [ "$1" = "-m" ] && [ "$2" = "build" ]; then\n'
    '  { printf \'ARGUMENT %s\\n\' "$@"; printf \'DIRECTORY %s\\n\' "$(pwd -P)"; printf \'SOURCE_DATE_EPOCH %s\\n\' "$SOURCE_DATE_EPOCH"; printf \'NO_COLOR %s\\n\' "$NO_COLOR";\n'
    '    printf \'PYTHONPATH %s\\n\' "${PYTHONPATH-unset}"; printf \'POINTER %s\\n\' "${AIRS_ZKPR_A_POINTER_BACK_AT_THE_REPOSITORY-unset}"; } > "$FAKE_FILE_THAT_RECEIVES_THE_ARGUMENTS"\n'
    '  for name in $FAKE_FILES_THAT_THE_BUILD_MAKES; do : > "$5/$name"; done\n'
    '  exit "${FAKE_EXIT_STATUS_OF_THE_BUILD:-0}"\nfi\nexit 99\n'))
  export_for_the_builders = scratch / "export_for_the_builders"
  export_for_the_builders.mkdir()
  file_that_receives_the_arguments = scratch / "arguments_that_the_fake_program_received.txt"

  def run_the_builder_of_the_python_distributions_with_the_fake_interpreter(name_of_the_scenario: str, files_that_the_build_makes: str, exit_status_of_the_import_check: str = "0",
                                                                            exit_status_of_the_build: str = "0") -> Tuple[Path, List[Path]]:
    distribution_directory = scratch / ("distributions_of_" + name_of_the_scenario)
    distribution_directory.mkdir()
    (distribution_directory / "an_archive_that_was_there_before.whl").write_bytes(b"\n")
    with unittest.mock.patch.object(packages_tool.sys, "executable", str(fake_interpreter)), unittest.mock.patch.dict(os.environ, {
        "FAKE_FILES_THAT_THE_BUILD_MAKES": files_that_the_build_makes, "FAKE_EXIT_STATUS_OF_THE_IMPORT_CHECK": exit_status_of_the_import_check, "FAKE_EXIT_STATUS_OF_THE_BUILD": exit_status_of_the_build,
        "FAKE_FILE_THAT_RECEIVES_THE_ARGUMENTS": str(file_that_receives_the_arguments), "AIRS_ZKPR_A_POINTER_BACK_AT_THE_REPOSITORY": "x", "PYTHONPATH": "/a/planted/path"}):
      return distribution_directory, packages_tool.build_the_python_distributions(export_for_the_builders, distribution_directory, scratch / "logs_of_the_builders")

  distribution_directory_of_the_good_build, made = call_the_tool(lambda: run_the_builder_of_the_python_distributions_with_the_fake_interpreter("a_good_build", "a-0.1.0-py3-none-any.whl a-0.1.0.tar.gz"))
  require(made == [distribution_directory_of_the_good_build / "a-0.1.0-py3-none-any.whl", distribution_directory_of_the_good_build / "a-0.1.0.tar.gz"],
          f"the builder returned {made}, but the wheel and the source distribution that the build made, in that order, were expected (not the archive that was there before)")
  text_that_the_fake_interpreter_wrote = file_that_receives_the_arguments.read_text(encoding="utf-8")
  require(text_that_the_fake_interpreter_wrote.splitlines() == [
    "ARGUMENT -m", "ARGUMENT build", "ARGUMENT --no-isolation", "ARGUMENT --outdir", f"ARGUMENT {distribution_directory_of_the_good_build}", f"ARGUMENT {export_for_the_builders}", f"DIRECTORY {export_for_the_builders.resolve()}",
    f"SOURCE_DATE_EPOCH {packages_tool.SOURCE_DATE_EPOCH_USED_FOR_THE_BUILD}", "NO_COLOR 1", "PYTHONPATH unset", "POINTER unset"],
          f"the build was not started as `python -m build --no-isolation --outdir <dist> <export>` in the export, with the environment of a build: {text_that_the_fake_interpreter_wrote!r}")
  expect_that_the_tool_refuses("a build in an interpreter that lacks the build packages", lambda: run_the_builder_of_the_python_distributions_with_the_fake_interpreter(
    "no_build_packages", "a-0.1.0-py3-none-any.whl a-0.1.0.tar.gz", exit_status_of_the_import_check="1"), "the packages need the `build` and `setuptools` packages", packages_tool.EXIT_CODE_A_PRECONDITION_IS_MISSING)
  for name_of_the_scenario, files_that_the_build_makes in (("two_wheels", "a-0.1.0-py3-none-any.whl b-0.1.0-py3-none-any.whl a-0.1.0.tar.gz"), ("a_wheel_only", "a-0.1.0-py3-none-any.whl"), ("a_source_distribution_only", "a-0.1.0.tar.gz"),
                                                           ("two_source_distributions", "a-0.1.0-py3-none-any.whl a-0.1.0.tar.gz b-0.1.0.tar.gz")):
    expect_that_the_tool_refuses("a build that made " + name_of_the_scenario.replace("_", " "), lambda: run_the_builder_of_the_python_distributions_with_the_fake_interpreter(name_of_the_scenario, files_that_the_build_makes),
                                 "exactly one wheel and one source distribution were expected")
  expect_that_the_tool_refuses("a build that fails", lambda: run_the_builder_of_the_python_distributions_with_the_fake_interpreter("a_build_that_fails", "a-0.1.0-py3-none-any.whl a-0.1.0.tar.gz", exit_status_of_the_build="4"),
                               "failed with exit status 4")
  statements.append("the builder of the Python distributions runs python -m build --no-isolation in the export with the environment of a build and returns the new wheel and the new source distribution, in that order; "
                    "it refuses an interpreter without the build packages (as a missing precondition), a build that fails, and a build that made two wheels, no wheel, no source distribution or two")

  fake_npm = make_a_fake_program_from_a_shell_script(scratch / "fake_bin_of_npm" / "npm", (
    'case "$1" in\n'
    '  pack)\n'
    '    { printf \'ARGUMENT %s\\n\' "$@"; printf \'DIRECTORY %s\\n\' "$(pwd -P)"; printf \'SOURCE_DATE_EPOCH %s\\n\' "$SOURCE_DATE_EPOCH"; } > "$FAKE_FILE_THAT_RECEIVES_THE_ARGUMENTS"\n'
    '    for name in $FAKE_FILES_THAT_NPM_PACK_MAKES; do : > "$5/$name"; done\n'
    '    echo "[]"; exit "${FAKE_EXIT_STATUS_OF_NPM_PACK:-0}";;\nesac\nexit 99\n'))

  def run_the_builder_of_the_npm_tarball_with_the_fake_npm(name_of_the_scenario: str, files_that_npm_pack_makes: str, exit_status_of_npm_pack: str = "0") -> Tuple[Path, Path]:
    distribution_directory = scratch / ("tarballs_of_" + name_of_the_scenario)
    distribution_directory.mkdir()
    (distribution_directory / "a_wheel_that_is_not_a_tarball.whl").write_bytes(b"\n")
    (distribution_directory / "a_source_distribution_that_is_not_a_tarball.tar.gz").write_bytes(b"\n")
    with unittest.mock.patch.dict(os.environ, {"PATH": str(fake_npm.parent) + os.pathsep + os.environ["PATH"], "FAKE_FILES_THAT_NPM_PACK_MAKES": files_that_npm_pack_makes, "FAKE_EXIT_STATUS_OF_NPM_PACK": exit_status_of_npm_pack,
                                               "FAKE_FILE_THAT_RECEIVES_THE_ARGUMENTS": str(file_that_receives_the_arguments)}):
      return distribution_directory, packages_tool.build_the_npm_tarball(export_for_the_builders, distribution_directory, scratch / "logs_of_the_builders")

  distribution_directory_of_the_good_pack, tarball = call_the_tool(lambda: run_the_builder_of_the_npm_tarball_with_the_fake_npm("a_good_pack", "the-package-0.1.0.tgz"))
  require(tarball == distribution_directory_of_the_good_pack / "the-package-0.1.0.tgz", f"the builder of the npm tarball returned {tarball}")
  text_that_the_fake_npm_wrote = file_that_receives_the_arguments.read_text(encoding="utf-8")
  require(text_that_the_fake_npm_wrote.splitlines() == ["ARGUMENT pack", "ARGUMENT --ignore-scripts", "ARGUMENT --json", "ARGUMENT --pack-destination", f"ARGUMENT {distribution_directory_of_the_good_pack}",
                                                       f"DIRECTORY {export_for_the_builders.resolve()}", f"SOURCE_DATE_EPOCH {packages_tool.SOURCE_DATE_EPOCH_USED_FOR_THE_BUILD}"],
          f"npm was not started as `npm pack --ignore-scripts --json --pack-destination <dist>` in the export with the environment of a build: {text_that_the_fake_npm_wrote!r}")
  for name_of_the_scenario, files_that_npm_pack_makes in (("two_tarballs", "a-0.1.0.tgz b-0.1.0.tgz"), ("no_tarball", "")):
    expect_that_the_tool_refuses("an npm pack that made " + name_of_the_scenario.replace("_", " "), lambda: run_the_builder_of_the_npm_tarball_with_the_fake_npm(name_of_the_scenario, files_that_npm_pack_makes),
                                 "exactly one tarball was expected")
  expect_that_the_tool_refuses("an npm pack that fails", lambda: run_the_builder_of_the_npm_tarball_with_the_fake_npm("a_pack_that_fails", "a-0.1.0.tgz", exit_status_of_npm_pack="3"), "npm pack failed with exit status 3")
  statements.append("the builder of the npm tarball runs npm pack --ignore-scripts in the export with the environment of a build and returns the one tarball; it refuses a failing npm pack, two tarballs and none")

  # ---- the wheel cache, with a fake interpreter of an environment
  fake_environment_python = make_a_fake_program_from_a_shell_script(scratch / "fake_bin_of_pip" / "fake_environment_python", (
    'printf \'%s\\n\' "$*" >> "$FAKE_FILE_THAT_RECEIVES_THE_ARGUMENTS"\n'
    'if [ "$3" = "install" ]; then exit "${FAKE_EXIT_STATUS_OF_THE_DRY_RUN:-0}"; fi\n'
    'if [ "$3" = "download" ]; then : > "$6/a_requirement-1.0-py3-none-any.whl"; exit "${FAKE_EXIT_STATUS_OF_THE_DOWNLOAD:-0}"; fi\nexit 99\n'))

  def fill_the_wheel_cache_with_the_fake_pip(name_of_the_scenario: str, exit_status_of_the_dry_run: str, exit_status_of_the_download: str = "0") -> Tuple[Path, str, List[str]]:
    wheel_cache = scratch / "a_new_directory" / ("wheel_cache_of_" + name_of_the_scenario)
    file_that_receives_the_arguments.write_text("", encoding="utf-8")
    with unittest.mock.patch.dict(os.environ, {"FAKE_FILE_THAT_RECEIVES_THE_ARGUMENTS": str(file_that_receives_the_arguments), "FAKE_EXIT_STATUS_OF_THE_DRY_RUN": exit_status_of_the_dry_run,
                                               "FAKE_EXIT_STATUS_OF_THE_DOWNLOAD": exit_status_of_the_download}):
      origin = packages_tool.fill_the_wheel_cache_when_it_does_not_hold_the_requirements(fake_environment_python, scratch / "a_wheel.whl", wheel_cache, scratch / "logs_of_the_cache")
    return wheel_cache, origin, file_that_receives_the_arguments.read_text(encoding="utf-8").splitlines()

  wheel_cache_that_was_reused, origin_of_a_reused_cache, calls_for_a_reused_cache = call_the_tool(lambda: fill_the_wheel_cache_with_the_fake_pip("a_reused_cache", "0"))
  require(origin_of_a_reused_cache.startswith("reused") and calls_for_a_reused_cache == [f"-m pip install --dry-run --no-index --find-links {wheel_cache_that_was_reused} {scratch / 'a_wheel.whl'}"] and wheel_cache_that_was_reused.is_dir(),
          f"a cache that holds every requirement must be reused with one dry run and no download: {origin_of_a_reused_cache!r} {calls_for_a_reused_cache}")
  wheel_cache_that_was_filled, origin_of_a_filled_cache, calls_for_a_filled_cache = call_the_tool(lambda: fill_the_wheel_cache_with_the_fake_pip("a_cache_that_is_filled", "1"))
  require(origin_of_a_filled_cache.startswith("downloaded from the package index") and calls_for_a_filled_cache == [
    f"-m pip install --dry-run --no-index --find-links {wheel_cache_that_was_filled} {scratch / 'a_wheel.whl'}", f"-m pip download --only-binary=:all: --dest {wheel_cache_that_was_filled} {scratch / 'a_wheel.whl'}"]
          and (wheel_cache_that_was_filled / "a_requirement-1.0-py3-none-any.whl").is_file(), f"a cache that lacks a requirement must be filled by a download into it: {origin_of_a_filled_cache!r} {calls_for_a_filled_cache}")
  expect_that_the_tool_refuses("a download of the requirements that fails", lambda: fill_the_wheel_cache_with_the_fake_pip("a_download_that_fails", "1", "7"),
                               "pip download of the requirements of the wheel into the wheel cache failed with exit status 7")
  statements.append("the wheel cache is reused when a dry run installs from it (and nothing is downloaded), is filled by one download into it when the dry run fails, and a failing download is refused")

  # ---- the reader of the JSON line, and the list of what a program found
  require(call_the_tool(lambda: packages_tool.read_the_json_document_on_the_last_line(b'progress text\n{"older": 1}\nmore progress\n{"a": 1}\n\n', "a program")) == {"a": 1}, "the report is the JSON document on the last non-empty line")
  expect_that_the_tool_refuses("a program that printed no JSON", lambda: packages_tool.read_the_json_document_on_the_last_line(b"progress only\nno json here\n", "a program"), "a program printed no JSON document on its last line")
  expect_that_the_tool_refuses("a program that printed nothing", lambda: packages_tool.read_the_json_document_on_the_last_line(b"\n\n", "a program"), "a program printed no JSON document on its last line")
  expect_that_the_tool_refuses("a program whose JSON line is not the last", lambda: packages_tool.read_the_json_document_on_the_last_line(b'{"a": 1}\nprogress after the document\n', "a program"), "a program printed no JSON document on its last line")
  expect_that_the_tool_refuses("a program whose last line is broken JSON", lambda: packages_tool.read_the_json_document_on_the_last_line(b"progress\n{not json\n", "a program"), "a program: the last line is not JSON")
  planted_result_with_every_kind_of_finding = {"program_exit_status": 7, "program_report": {
    "modules_that_failed_to_import": [{"module": "m.one", "error": "ImportError: e1"}], "side_effects_seen_while_importing": ["open for writing: 'x'"],
    "public_names_that_did_not_resolve": [{"name": "n1", "error": "AttributeError: e2"}], "public_names_that_are_not_callable": ["n2"],
    "vector_files": {"v.json": {"mismatches": [{"sequence": "s1", "case": "c1", "members_that_differ": ["is_valid"]}]}}}}
  require(call_the_tool(lambda: packages_tool.say_what_a_program_found_and_list_its_problems("python", planted_result_with_every_kind_of_finding)) == [
    "the python program exited with status 7", "python: the module m.one did not import: ImportError: e1", "python: a side effect while importing: open for writing: 'x'",
    "python: the public name n1 did not resolve: AttributeError: e2", "python: the public name n2 is not callable", "python: v.json / s1 / c1: members that differ ['is_valid']"],
          "the list of the problems of a program is not the six problems that the planted result holds, in that order, worded as the tool words them")
  require(call_the_tool(lambda: packages_tool.say_what_a_program_found_and_list_its_problems("javascript", {"program_exit_status": 0, "program_report": {"vector_files": {"v.json": {"mismatches": []}}}})) == [], "a clean program must have no problem")
  statements.append("the report of a program is the JSON document on its last line (a progress line is not one, and a broken document is refused); the problems of a program are listed for an exit status, an import, a side effect, a name and a mismatch")

  # ---- the whole tool (main), end to end, in this process, with a fake interpreter, a fake npm and a fake node: what it reports and with which exit status when a step, a program or the network fails
  directory_of_the_scenarios_of_main = scratch / "scenarios_of_main"
  root_for_the_scenarios_of_main = make_a_planted_project_root(scratch, "a_checkout_for_the_scenarios_of_main", contents_of_a_checkout)
  text_of_a_clean_report_of_a_python_program = json.dumps({"modules_that_failed_to_import": [], "side_effects_seen_while_importing": [], "public_names_that_did_not_resolve": [], "public_names_that_are_not_callable": [],
                                                           "vector_files": {"v.json": {"mismatches": []}}, "language": "python"})
  text_of_a_clean_report_of_a_javascript_program = json.dumps({"modules_that_failed_to_import": [], "side_effects_seen_while_importing": [], "vector_files": {"v.json": {"mismatches": []}}, "language": "javascript"})

  def run_the_tool_end_to_end_with_the_fake_programs(name_of_the_scenario: str, text_of_the_python_report: str = text_of_a_clean_report_of_a_python_program, exit_status_of_the_python_program: int = 0,
                                                     text_of_the_javascript_report: str = text_of_a_clean_report_of_a_javascript_program, exit_status_of_npm_install: int = 0, output_of_npm_install: str = "",
                                                     exit_status_of_the_build: int = 0, extra_arguments: Tuple[str, ...] = (), root_of_the_project: Optional[Path] = None) -> Tuple[int, Dict[str, Any], str, Path]:
    directory = directory_of_the_scenarios_of_main / name_of_the_scenario
    fake_interpreter_of_the_scenario, directory_of_the_fake_npm_and_node = make_the_fake_programs_of_one_scenario_of_the_build_tool(
      directory, text_of_the_python_report, exit_status_of_the_python_program, text_of_the_javascript_report, exit_status_of_npm_install, output_of_npm_install, exit_status_of_the_build)
    path_of_the_report = directory / "the_report_of_the_tool.json"
    arguments = ["--output-directory", str(directory / "output"), "--wheel-cache-directory", str(directory / "wheel_cache"), "--report-file", str(path_of_the_report), *extra_arguments]
    printed_in_this_scenario = io.StringIO()
    with unittest.mock.patch.object(packages_tool, "PROJECT_ROOT", root_of_the_project or root_for_the_scenarios_of_main), unittest.mock.patch.object(packages_tool.sys, "executable", str(fake_interpreter_of_the_scenario)), \
        unittest.mock.patch.dict(os.environ, {"PATH": str(directory_of_the_fake_npm_and_node) + os.pathsep + os.environ["PATH"]}), contextlib.redirect_stdout(printed_in_this_scenario):
      exit_status = packages_tool.main(arguments)
    return exit_status, json.loads(path_of_the_report.read_text(encoding="utf-8")), printed_in_this_scenario.getvalue(), directory

  exit_status, report, printed, _directory = run_the_tool_end_to_end_with_the_fake_programs("everything_is_clean")
  require(exit_status == 0 and report["exit_code"] == 0 and report["problems"] == [] and report["steps_not_done"] == [], f"a clean run must end with status 0 and no problem: {exit_status} {report['problems']} {report['steps_not_done']}")
  require([entry["file"] for entry in report["archives"]] == ["a-0.1.0-py3-none-any.whl", "a-0.1.0.tar.gz", "the-package-0.1.0.tgz"]
          and all(entry["bytes"] == 0 and entry["sha256"] == hashlib.sha256(b"").hexdigest() for entry in report["archives"]), f"the report does not list the three archives that the fake build made, with their size and hash: {report['archives']}")
  require(report["python_install"]["wheel_cache_origin"].startswith("reused") and report["python_install"]["installed_distributions"] == ["a_requirement==1.0"] and report["python_install"]["program_exit_status"] == 0
          and report["python_install"]["program_report"] == json.loads(text_of_a_clean_report_of_a_python_program), f"the report of the Python install is not what the fake environment gave: {report['python_install']}")
  require(report["npm_install"]["installed_packages"] == [f"package_{number}@1.0.0:" for number in range(1, 401)] and report["npm_install"]["program_exit_status"] == 0
          and report["npm_install"]["program_report"] == json.loads(text_of_a_clean_report_of_a_javascript_program), "the report of the npm install must list the first 400 packages under node_modules (not the project itself) and hold the report of the program")
  require(report["export"]["kind"] == "copy of a checkout of the release repository" and not Path(report["export"]["directory"]).exists(), "an export that the tool made in a temporary directory must be removed when the tool ends")
  require(f"PACKAGES: exit status 0; report {directory_of_the_scenarios_of_main / 'everything_is_clean' / 'the_report_of_the_tool.json'}" in printed, "the tool must say its exit status and where its report is")
  kept_export = directory_of_the_scenarios_of_main / "an_export_that_is_kept"
  exit_status, report, printed, _directory = run_the_tool_end_to_end_with_the_fake_programs("the_export_is_kept", extra_arguments=("--export-directory", str(kept_export)))
  require(exit_status == 0 and report["export"]["directory"] == str(kept_export.resolve()) and (kept_export / "README.md").is_file(), "an export that the caller named must be kept, where the caller said")
  exit_status, report, printed, _directory = run_the_tool_end_to_end_with_the_fake_programs("only_the_build", extra_arguments=("--only-build",))
  require(exit_status == 0 and len(report["archives"]) == 3 and "python_install" not in report and "npm_install" not in report, "with --only-build the tool builds the archives and installs nothing")
  statements.append("the whole tool, with a fake interpreter, npm and node: a clean run ends with status 0, lists the three archives with size and hash, reports both installs (the cache origin, the first 400 packages), removes an export that it made "
                    "in a temporary directory and keeps one that the caller named; --only-build installs nothing")
  exit_status, report, printed, _directory = run_the_tool_end_to_end_with_the_fake_programs("a_python_program_that_finds_a_mismatch", text_of_the_python_report=json.dumps({"vector_files": {"v.json": {"mismatches": [
    {"sequence": "s", "case": "c", "members_that_differ": ["is_valid"]}]}}}))
  require(exit_status == 1 and report["exit_code"] == 1 and report["problems"] == ["python: v.json / s / c: members that differ ['is_valid']"] and "npm_install" in report, f"a mismatch in the Python install must end the tool with status 1 and name it: {exit_status} {report['problems']}")
  require("PROBLEM: python: v.json / s / c: members that differ ['is_valid']" in printed, "the tool must print every problem that it found")
  exit_status, report, printed, _directory = run_the_tool_end_to_end_with_the_fake_programs("a_javascript_program_that_finds_an_import_that_failed", text_of_the_javascript_report=json.dumps({"modules_that_failed_to_import": [
    {"module": "a.module", "error": "ImportError: planted"}], "vector_files": {}}))
  require(exit_status == 1 and report["problems"] == ["javascript: the module a.module did not import: ImportError: planted"], f"a failed import in the npm install must end the tool with status 1 and name it: {exit_status} {report['problems']}")
  exit_status, report, printed, _directory = run_the_tool_end_to_end_with_the_fake_programs("a_python_program_that_exits_with_status_two", exit_status_of_the_python_program=2)
  require(exit_status == 1 and report["problems"] == ["the python program exited with status 2"], f"the exit status of a program is a problem: {exit_status} {report['problems']}")
  exit_status, report, printed, _directory = run_the_tool_end_to_end_with_the_fake_programs("npm_cannot_get_the_dependencies", exit_status_of_npm_install=1, output_of_npm_install="npm ERR! code ENOTFOUND\nnpm ERR! network request to https://registry.npmjs.org failed\n")
  require(exit_status == packages_tool.EXIT_CODE_THE_NPM_INSTALL_WAS_IMPOSSIBLE_HERE and report["exit_code"] == 3 and report["problems"] == [] and len(report["steps_not_done"]) == 1
          and report["steps_not_done"][0].startswith("the npm install is IMPOSSIBLE here") and "npm_install" not in report and "python_install" in report,
          f"an npm install that no cache and no registry can serve is NOT a pass and NOT a failure: status 3, the step named as not done, no problem: {exit_status} {report['problems']} {report['steps_not_done']}")
  require("NOT DONE: the npm install is IMPOSSIBLE here" in printed, "the tool must print the step that it could not do")
  exit_status, report, printed, _directory = run_the_tool_end_to_end_with_the_fake_programs("npm_fails_for_another_reason", exit_status_of_npm_install=1, output_of_npm_install="npm ERR! a failure that names no cause\n")
  require(exit_status == 1 and len(report["problems"]) == 1 and report["problems"][0].startswith("npm install of the tarball failed; the last lines of its output:") and report["steps_not_done"] == [] and "npm_install" not in report,
          f"an npm install that fails for another reason is a failure (status 1, a problem), not a step that was not done: {exit_status} {report['problems']} {report['steps_not_done']}")
  exit_status, report, printed, _directory = run_the_tool_end_to_end_with_the_fake_programs("the_python_build_fails", exit_status_of_the_build=4)
  require(exit_status == 1 and len(report["problems"]) == 1 and "failed with exit status 4" in report["problems"][0] and "archives" not in report and "python_install" not in report, f"a failing build must end the tool with status 1 and one named problem: {exit_status} {report['problems']}")
  exit_status, report, printed, _directory = run_the_tool_end_to_end_with_the_fake_programs("a_tree_without_a_readme", root_of_the_project=root_without_a_readme)
  require(exit_status == packages_tool.EXIT_CODE_A_PRECONDITION_IS_MISSING and len(report["problems"]) == 1 and "the export has no README.md" in report["problems"][0], f"a tree without README.md must end the tool with status 2: {exit_status} {report['problems']}")
  statements.append("the whole tool: a mismatch, a failed import or a bad exit status of an installed program, a failing build, a failing npm install and a tree without README.md each end it with status 1 (2 for the tree) and one named problem; "
                    "an npm install that nothing can serve ends it with status 3 and a step that was not done, never as a pass")
  evidence["check_8_controls_of_the_functions_of_the_build_tool"] = statements


# ---- PART 4 OF THE CONTROLS: THE READERS AND THE ORACLES OF THE HELPERS, called with planted archives and planted trees.
# The helpers (tools/phase8_package_gate_helpers.py) read the three archives into plain data and say what each archive SHOULD hold. A gate whose reader misreads an archive can pass a bad one, and the
# real archives take only the main paths of these functions: the first mutation run against this gate (2026-12-18, DECISIONS F62) reversed a comparison in the reader of the wheel, changed a condition in
# the reader of the tarball and loosened a rule about files that no archive may hold, and no check saw it. So each function is called here with an input that takes the other paths too, and its answer
# is compared with what is stated here, typed from the rules in the helpers' header and not worked out by the function under test.

PREFIX_OF_THE_PLANTED_PACKAGE = helpers.NAME_OF_THE_PYTHON_PACKAGE_DIRECTORY
DATE_AND_TIME_OF_THE_MEMBERS_OF_THE_PLANTED_WHEEL = (2020, 1, 2, 3, 4, 6)  # a zip stores the seconds in steps of two
MODE_OF_A_REGULAR_FILE_WITH_THE_USUAL_PERMISSIONS = stat.S_IFREG | 0o644
TIME_OF_THE_MEMBERS_OF_THE_PLANTED_TARBALL = 1_700_000_000
TEXT_THAT_THE_PLANTED_SCAN_FLAGS = b"PLANTED_SECRET"
# (name, data, the mode bits that the zip records for the member (0 records none), the kind that the reader must say)
PLANTED_MEMBERS_OF_THE_PLANTED_WHEEL = (
  (f"{PREFIX_OF_THE_PLANTED_PACKAGE}/__init__.py", b'__version__ = "0.1.0"\n', MODE_OF_A_REGULAR_FILE_WITH_THE_USUAL_PERMISSIONS, helpers.KIND_OF_A_MEMBER_THAT_IS_A_FILE),
  (f"{PREFIX_OF_THE_PLANTED_PACKAGE}/a_file_whose_zip_entry_records_no_mode.py", b"VALUE = 2\n", 0, helpers.KIND_OF_A_MEMBER_THAT_IS_A_FILE),
  (f"{PREFIX_OF_THE_PLANTED_PACKAGE}/a_directory/", b"", stat.S_IFDIR | 0o755, helpers.KIND_OF_A_MEMBER_THAT_IS_A_DIRECTORY),
  (f"{PREFIX_OF_THE_PLANTED_PACKAGE}/a_symbolic_link", b"a_target.py", stat.S_IFLNK | 0o777, helpers.KIND_OF_A_MEMBER_THAT_IS_A_SYMBOLIC_LINK),
  (f"{PREFIX_OF_THE_PLANTED_PACKAGE}/a_device", b"", stat.S_IFCHR | 0o644, helpers.KIND_OF_A_MEMBER_THAT_IS_SOMETHING_ELSE),
  (f"{PREFIX_OF_THE_PLANTED_PACKAGE}/a_file_with_a_secret.txt", b"a text with a " + TEXT_THAT_THE_PLANTED_SCAN_FLAGS + b" in it", stat.S_IFREG | 0o600, helpers.KIND_OF_A_MEMBER_THAT_IS_A_FILE),
  (f"{PREFIX_OF_THE_PLANTED_PACKAGE}/a_symbolic_link_to_a_secret", b"../" + TEXT_THAT_THE_PLANTED_SCAN_FLAGS, stat.S_IFLNK | 0o777, helpers.KIND_OF_A_MEMBER_THAT_IS_A_SYMBOLIC_LINK),
  (f"{PREFIX_OF_THE_PLANTED_PACKAGE}/_vectors/r1-a-file-of-keys-without-the-label.json", b'{"a_key": "a value"}', MODE_OF_A_REGULAR_FILE_WITH_THE_USUAL_PERMISSIONS, helpers.KIND_OF_A_MEMBER_THAT_IS_A_FILE),
  (f"{PREFIX_OF_THE_PLANTED_PACKAGE}/_vectors/r2-a-file-of-keys-with-the-label.json", b'{"label": "TEST DATA"}', MODE_OF_A_REGULAR_FILE_WITH_THE_USUAL_PERMISSIONS, helpers.KIND_OF_A_MEMBER_THAT_IS_A_FILE),
  (f"{PREFIX_OF_THE_PLANTED_PACKAGE}/_vectors/draft_a_snapshot_of_the_draft.json", b"{}", MODE_OF_A_REGULAR_FILE_WITH_THE_USUAL_PERMISSIONS, helpers.KIND_OF_A_MEMBER_THAT_IS_A_FILE),
  (f"{PREFIX_OF_THE_PLANTED_PACKAGE}/_vectors/a_note.txt", b"a note", MODE_OF_A_REGULAR_FILE_WITH_THE_USUAL_PERMISSIONS, helpers.KIND_OF_A_MEMBER_THAT_IS_A_FILE),
  (f"{PREFIX_OF_THE_PLANTED_PACKAGE}/_vectors/a_directory_of_vectors/r3-a-file-that-is-too-deep.json", b"{}", MODE_OF_A_REGULAR_FILE_WITH_THE_USUAL_PERMISSIONS, helpers.KIND_OF_A_MEMBER_THAT_IS_A_FILE),
  (f"{PREFIX_OF_THE_PLANTED_PACKAGE}-0.1.0.dist-info/METADATA", b"Metadata-Version: 2.1\nName: a-package\n", MODE_OF_A_REGULAR_FILE_WITH_THE_USUAL_PERMISSIONS, helpers.KIND_OF_A_MEMBER_THAT_IS_A_FILE),
  (f"{PREFIX_OF_THE_PLANTED_PACKAGE}-0.1.0.dist-info/WHEEL", b"Wheel-Version: 1.0\n", MODE_OF_A_REGULAR_FILE_WITH_THE_USUAL_PERMISSIONS, helpers.KIND_OF_A_MEMBER_THAT_IS_A_FILE),
  (f"{PREFIX_OF_THE_PLANTED_PACKAGE}-0.1.0.dist-info/RECORD", b"a_record_line,,\n", MODE_OF_A_REGULAR_FILE_WITH_THE_USUAL_PERMISSIONS, helpers.KIND_OF_A_MEMBER_THAT_IS_A_FILE),
  (f"{PREFIX_OF_THE_PLANTED_PACKAGE}-0.1.0.dist-info/top_level.txt", b"a_package\n", MODE_OF_A_REGULAR_FILE_WITH_THE_USUAL_PERMISSIONS, helpers.KIND_OF_A_MEMBER_THAT_IS_A_FILE),
  (f"{PREFIX_OF_THE_PLANTED_PACKAGE}-0.1.0.dist-info/entry_points.txt", b"[console_scripts]\n", MODE_OF_A_REGULAR_FILE_WITH_THE_USUAL_PERMISSIONS, helpers.KIND_OF_A_MEMBER_THAT_IS_A_FILE),
)
NAMES_OF_THE_MEMBERS_OF_THE_PLANTED_WHEEL_THAT_THE_CHECKS_READ = (
  f"{PREFIX_OF_THE_PLANTED_PACKAGE}/__init__.py", f"{PREFIX_OF_THE_PLANTED_PACKAGE}-0.1.0.dist-info/METADATA", f"{PREFIX_OF_THE_PLANTED_PACKAGE}-0.1.0.dist-info/WHEEL",
  f"{PREFIX_OF_THE_PLANTED_PACKAGE}-0.1.0.dist-info/RECORD", f"{PREFIX_OF_THE_PLANTED_PACKAGE}-0.1.0.dist-info/top_level.txt")
# (the name in the archive, the type, the content (the target of a link), the mode, the name below the top directory that the reader must say, the kind that the reader must say)
PLANTED_MEMBERS_OF_THE_PLANTED_TARBALL = (
  ("package", tarfile.DIRTYPE, b"", 0o755, "", helpers.KIND_OF_A_MEMBER_THAT_IS_A_DIRECTORY),
  ("package/package.json", tarfile.REGTYPE, b'{"name": "a-package"}\n', 0o644, "package.json", helpers.KIND_OF_A_MEMBER_THAT_IS_A_FILE),
  ("package/a_directory", tarfile.DIRTYPE, b"", 0o755, "a_directory", helpers.KIND_OF_A_MEMBER_THAT_IS_A_DIRECTORY),
  ("package/a_directory/a_module.mjs", tarfile.REGTYPE, b"export const A = 1;\n", 0o600, "a_directory/a_module.mjs", helpers.KIND_OF_A_MEMBER_THAT_IS_A_FILE),
  ("package/a_symbolic_link", tarfile.SYMTYPE, b"a_directory/a_module.mjs", 0o777, "a_symbolic_link", helpers.KIND_OF_A_MEMBER_THAT_IS_A_SYMBOLIC_LINK),
  ("package/a_hard_link", tarfile.LNKTYPE, b"package/package.json", 0o644, "a_hard_link", helpers.KIND_OF_A_MEMBER_THAT_IS_A_HARD_LINK),
  ("package/a_pipe", tarfile.FIFOTYPE, b"", 0o644, "a_pipe", helpers.KIND_OF_A_MEMBER_THAT_IS_SOMETHING_ELSE),
  ("package/a_file_with_a_secret.txt", tarfile.REGTYPE, b"a text with a " + TEXT_THAT_THE_PLANTED_SCAN_FLAGS + b" in it", 0o644, "a_file_with_a_secret.txt", helpers.KIND_OF_A_MEMBER_THAT_IS_A_FILE),
  ("package/vectors/r1-a-file-of-keys-without-the-label.json", tarfile.REGTYPE, b'{"a_key": 1}', 0o644, "vectors/r1-a-file-of-keys-without-the-label.json", helpers.KIND_OF_A_MEMBER_THAT_IS_A_FILE),
  ("package/vectors/r2-a-file-of-keys-with-the-label.json", tarfile.REGTYPE, b'{"label": "TEST DATA"}', 0o644, "vectors/r2-a-file-of-keys-with-the-label.json", helpers.KIND_OF_A_MEMBER_THAT_IS_A_FILE),
  ("a_file_outside_the_top_directory.txt", tarfile.REGTYPE, b"outside", 0o644, "../a_file_outside_the_top_directory.txt", helpers.KIND_OF_A_MEMBER_THAT_IS_A_FILE),
  ("package_of_another_name/a_file.txt", tarfile.REGTYPE, b"another", 0o644, "../package_of_another_name/a_file.txt", helpers.KIND_OF_A_MEMBER_THAT_IS_A_FILE),
)
# the files of an export that the controls of the oracles use; the two archives and the list of files of npm are worked out from it
PLANTED_FILES_OF_A_PLANTED_EXPORT = {
  "LICENSE": b"a licence\n", "MANIFEST.in": b"a manifest\n", "README.md": b"a readme\n", "pyproject.toml": b"a project\n", "requirements-dev.txt": b"a requirement\n", "setup.py": b"a setup\n", "package.json": b"{}\n",
  f"python/{PREFIX_OF_THE_PLANTED_PACKAGE}/__init__.py": b"a package\n", f"python/{PREFIX_OF_THE_PLANTED_PACKAGE}/a_module.py": b"a module\n", f"python/{PREFIX_OF_THE_PLANTED_PACKAGE}/a_data_file.json": b"{}\n",
  f"python/{PREFIX_OF_THE_PLANTED_PACKAGE}/sub/__init__.py": b"a subpackage\n", f"python/{PREFIX_OF_THE_PLANTED_PACKAGE}/proving/node_worker/worker.mjs": b"a worker\n",
  f"python/{PREFIX_OF_THE_PLANTED_PACKAGE}/proving/node_worker/deeper/worker_two.mjs": b"another worker\n", f"python/{PREFIX_OF_THE_PLANTED_PACKAGE}/proving/node_worker/notes.txt": b"notes\n",
  f"python/{PREFIX_OF_THE_PLANTED_PACKAGE}/__pycache__/a_module.cpython-312.pyc": b"bytecode",
  "recipes/r1-a/python/a.py": b"a recipe\n", "recipes/r1-a/python/deeper/b.py": b"a deeper file\n", "recipes/r1-a/README.md": b"a recipe readme\n", "recipes/r1-a/LINKED_LIBRARIES.json": b"{}\n",
  "recipes/r1-a/javascript/a.mjs": b"a recipe in javascript\n", "recipes/r1-a/python/__pycache__/a.cpython-312.pyc": b"bytecode",
  "parameters/r1-a/verification_key.json": b"{}\n", "parameters/r1-a/parameter_files_record.json": b"{}\n", "parameters/r1-a/PROVENANCE.md": b"a page\n", "parameters/r1-a/circuit_final.zkey": b"a key",
  "parameters/r1-a/other.json": b"{}\n", "parameters/r1-a/notes.txt": b"notes\n",
  "spec/a_specification.json": b"{}\n", "spec/a_note.md": b"a note\n", "spec/sub/b.json": b"{}\n",
  "vectors/v1.json": b"{}\n", "vectors/README.md": b"a readme\n", "vectors/a_note.txt": b"a note\n",
  "tools/a_tool.py": b"a tool\n", "docs/a_doc.md": b"a doc\n",
}


def write_a_planted_wheel(path: Path) -> None:
  with zipfile.ZipFile(path, mode="w", compression=zipfile.ZIP_DEFLATED) as archive:
    for name, data, mode_that_the_zip_records, _kind_that_the_reader_must_say in PLANTED_MEMBERS_OF_THE_PLANTED_WHEEL:
      information = zipfile.ZipInfo(name, date_time=DATE_AND_TIME_OF_THE_MEMBERS_OF_THE_PLANTED_WHEEL)
      information.compress_type = zipfile.ZIP_DEFLATED
      information.create_system = 3
      information.external_attr = mode_that_the_zip_records << 16
      archive.writestr(information, data)
  # `zipfile` writes 0o600 for a member whose external_attr is 0 (found 2026-12-18 with Python 3.12.5: the member read back as a regular file with mode 0o600, so the branch of the reader for a member that records no
  # mode, which another tool can write, was not reached). So the entries of the central directory of the finished file are patched: the four bytes of the external attributes (offset 38 of an entry) are zeroed.
  names_of_the_members_that_record_no_mode = [name for name, _data, mode_that_the_zip_records, _kind_that_the_reader_must_say in PLANTED_MEMBERS_OF_THE_PLANTED_WHEEL if mode_that_the_zip_records == 0]
  with zipfile.ZipFile(path) as finished_archive:
    position_of_an_entry = finished_archive.start_dir
  bytes_of_the_zip = bytearray(path.read_bytes())
  number_of_the_entries_patched = 0
  while bytes_of_the_zip[position_of_an_entry:position_of_an_entry + 4] == b"PK\x01\x02":
    length_of_the_name = int.from_bytes(bytes_of_the_zip[position_of_an_entry + 28:position_of_an_entry + 30], "little")
    length_of_the_extra_field = int.from_bytes(bytes_of_the_zip[position_of_an_entry + 30:position_of_an_entry + 32], "little")
    length_of_the_comment = int.from_bytes(bytes_of_the_zip[position_of_an_entry + 32:position_of_an_entry + 34], "little")
    if bytes(bytes_of_the_zip[position_of_an_entry + 46:position_of_an_entry + 46 + length_of_the_name]).decode("utf-8") in names_of_the_members_that_record_no_mode:
      bytes_of_the_zip[position_of_an_entry + 38:position_of_an_entry + 42] = bytes(4)
      number_of_the_entries_patched += 1
    position_of_an_entry += 46 + length_of_the_name + length_of_the_extra_field + length_of_the_comment
  require(number_of_the_entries_patched == len(names_of_the_members_that_record_no_mode) and number_of_the_entries_patched > 0, "the planted wheel could not be made to hold a member that records no mode: the control would be void")
  path.write_bytes(bytes(bytes_of_the_zip))


def write_a_planted_tarball(path: Path, members: Tuple[Tuple[str, bytes, bytes, int, str, str], ...]) -> None:
  with tarfile.open(path, mode="w:gz") as archive:
    for name_in_the_archive, type_of_the_member, content, mode, _name_below_the_top_directory, _kind_that_the_reader_must_say in members:
      information = tarfile.TarInfo(name_in_the_archive)
      information.type = type_of_the_member
      information.mode = mode
      information.mtime = TIME_OF_THE_MEMBERS_OF_THE_PLANTED_TARBALL
      if type_of_the_member in (tarfile.SYMTYPE, tarfile.LNKTYPE):
        information.linkname = content.decode("utf-8")
        archive.addfile(information)
      elif type_of_the_member == tarfile.REGTYPE:
        information.size = len(content)
        archive.addfile(information, io.BytesIO(content))
      else:
        archive.addfile(information)


def write_the_planted_files_of_a_planted_export(root: Path, files: Dict[str, bytes]) -> Path:
  for relative_path, content in files.items():
    path_of_the_file = root / relative_path
    path_of_the_file.parent.mkdir(parents=True, exist_ok=True)
    path_of_the_file.write_bytes(content)
  return root


def run_the_controls_of_the_readers_and_the_oracles_of_the_helpers_or_raise(run: TheRun, evidence: Dict[str, Any]) -> None:
  scratch = run.temporary_root / "controls" / "readers_and_oracles_of_the_helpers"
  scratch.mkdir(parents=True)
  statements: List[str] = []

  def scan_for_the_planted_secret(data: bytes) -> List[str]:
    return ["a_rule_of_the_planted_scan"] if TEXT_THAT_THE_PLANTED_SCAN_FLAGS in data else []

  def say_the_first_difference(found: Any, expected: Any) -> str:
    if isinstance(found, (tuple, list)) and isinstance(expected, (tuple, list)):
      for position, (found_item, expected_item) in enumerate(zip(found, expected)):
        if found_item != expected_item:
          return f"the first difference is at position {position}: found {found_item!r}, expected {expected_item!r}"
      return f"the lengths differ: found {len(found)}, expected {len(expected)}"
    if isinstance(found, dict) and isinstance(expected, dict):
      return f"names only found: {sorted(set(found) - set(expected))}; names only expected: {sorted(set(expected) - set(found))}; names with another value: {sorted(name for name in set(found) & set(expected) if found[name] != expected[name])}"
    return f"found {found!r}, expected {expected!r}"

  def require_equal(label: str, found: Any, expected: Any) -> None:
    require(found == expected, f"{label}: {say_the_first_difference(found, expected)}")

  # ---- the hash functions, against the SHA-256 of "abc" of FIPS 180-4
  sha256_of_abc = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
  path_of_the_file_abc = scratch / "abc.bin"
  path_of_the_file_abc.write_bytes(b"abc")
  require_equal("the hash of bytes", helpers.compute_sha256_hexadecimal_of_bytes(b"abc"), sha256_of_abc)
  require_equal("the hash of a file", helpers.compute_sha256_hexadecimal_of_file(path_of_the_file_abc), sha256_of_abc)
  statements.append("the hash of bytes and of a file is the SHA-256 of FIPS 180-4 for 'abc'")

  # ---- the reader of the wheel, on a wheel that holds one member of every kind
  path_of_the_planted_wheel = scratch / "a_planted_wheel.whl"
  write_a_planted_wheel(path_of_the_planted_wheel)
  view_of_the_wheel = helpers.read_the_wheel(path_of_the_planted_wheel, scan_for_the_planted_secret)
  require(view_of_the_wheel.label == "wheel" and view_of_the_wheel.file_name == "a_planted_wheel.whl", f"the view of a wheel does not carry the label 'wheel' and the file name: {view_of_the_wheel.label!r} {view_of_the_wheel.file_name!r}")
  require(view_of_the_wheel.size_in_bytes == path_of_the_planted_wheel.stat().st_size and view_of_the_wheel.sha256_hexadecimal == hashlib.sha256(path_of_the_planted_wheel.read_bytes()).hexdigest(),
          "the view of a wheel does not carry the size and the SHA-256 of the file")
  require_equal("the members that the reader of the wheel found", view_of_the_wheel.members, tuple(
    helpers.ArchiveMember(name, name, kind, len(data), hashlib.sha256(data).hexdigest(), DATE_AND_TIME_OF_THE_MEMBERS_OF_THE_PLANTED_WHEEL, mode_that_the_zip_records)
    for name, data, mode_that_the_zip_records, kind in PLANTED_MEMBERS_OF_THE_PLANTED_WHEEL))
  require_equal("the texts that the reader of the wheel kept", view_of_the_wheel.texts_of_the_members_that_the_checks_read, {
    name: data.decode("utf-8") for name, data, _mode, _kind in PLANTED_MEMBERS_OF_THE_PLANTED_WHEEL if name in NAMES_OF_THE_MEMBERS_OF_THE_PLANTED_WHEEL_THAT_THE_CHECKS_READ})
  require_equal("the findings of the scan of every member of the wheel (a link's target is scanned too)", view_of_the_wheel.findings_of_the_scan_of_every_member, (
    (f"{PREFIX_OF_THE_PLANTED_PACKAGE}/a_file_with_a_secret.txt", "a_rule_of_the_planted_scan"), (f"{PREFIX_OF_THE_PLANTED_PACKAGE}/a_symbolic_link_to_a_secret", "a_rule_of_the_planted_scan")))
  require_equal("the vector files of the wheel that do not say TEST DATA", view_of_the_wheel.vector_files_that_do_not_say_test_data, ("r1-a-file-of-keys-without-the-label.json",))
  require_equal("the files of the wheel by name (a directory, a link and a device are not files)", sorted(view_of_the_wheel.files_by_name()), sorted(
    name for name, _data, _mode, kind in PLANTED_MEMBERS_OF_THE_PLANTED_WHEEL if kind == helpers.KIND_OF_A_MEMBER_THAT_IS_A_FILE))
  require_equal("the names of all members of the wheel", view_of_the_wheel.names_of_all_members(), [name for name, _data, _mode, _kind in PLANTED_MEMBERS_OF_THE_PLANTED_WHEEL])
  statements.append("the reader of a wheel with one member of every kind says the kind (a file whose zip entry records no mode is a file; a directory, a link and a device are not), the size, the SHA-256, the time and the mode of each, "
                    "keeps the text of the members that the checks read, scans every member, and names the vector files that lack TEST DATA")

  # ---- the reader of an npm tarball and of a source distribution, on a tarball that holds one member of every kind
  members_of_the_planted_tarball = PLANTED_MEMBERS_OF_THE_PLANTED_TARBALL
  path_of_the_planted_tarball = scratch / "a_planted_tarball.tgz"
  write_a_planted_tarball(path_of_the_planted_tarball, members_of_the_planted_tarball)
  view_of_the_tarball = helpers.read_a_gzip_tar_archive(path_of_the_planted_tarball, "npm tarball", scan_for_the_planted_secret)
  require(view_of_the_tarball.label == "npm tarball" and view_of_the_tarball.file_name == "a_planted_tarball.tgz", f"the view of a tarball does not carry the label given and the file name: {view_of_the_tarball.label!r} {view_of_the_tarball.file_name!r}")
  require(view_of_the_tarball.size_in_bytes == path_of_the_planted_tarball.stat().st_size and view_of_the_tarball.sha256_hexadecimal == hashlib.sha256(path_of_the_planted_tarball.read_bytes()).hexdigest(),
          "the view of a tarball does not carry the size and the SHA-256 of the file")
  require_equal("the members that the reader of the tarball found", view_of_the_tarball.members, tuple(
    helpers.ArchiveMember(name_in_the_archive, name_below_the_top_directory, kind, len(content), hashlib.sha256(content).hexdigest(), (TIME_OF_THE_MEMBERS_OF_THE_PLANTED_TARBALL,), mode)
    for name_in_the_archive, _type, content, mode, name_below_the_top_directory, kind in members_of_the_planted_tarball))
  require_equal("the texts that the reader of the tarball kept", view_of_the_tarball.texts_of_the_members_that_the_checks_read, {"package.json": '{"name": "a-package"}\n'})
  require_equal("the findings of the scan of every member of the tarball (the name in the archive is reported)", view_of_the_tarball.findings_of_the_scan_of_every_member, (("package/a_file_with_a_secret.txt", "a_rule_of_the_planted_scan"),))
  require_equal("the vector files of the tarball that do not say TEST DATA", view_of_the_tarball.vector_files_that_do_not_say_test_data, ("r1-a-file-of-keys-without-the-label.json",))
  require_equal("the files of the tarball by name", sorted(view_of_the_tarball.files_by_name()), sorted(
    name_below_the_top_directory for _name, _type, _content, _mode, name_below_the_top_directory, kind in members_of_the_planted_tarball if kind == helpers.KIND_OF_A_MEMBER_THAT_IS_A_FILE))
  path_of_the_empty_tarball = scratch / "an_empty_tarball.tgz"
  write_a_planted_tarball(path_of_the_empty_tarball, ())
  view_of_the_empty_tarball = helpers.read_a_gzip_tar_archive(path_of_the_empty_tarball, "source distribution", scan_for_the_planted_secret)
  require(view_of_the_empty_tarball.members == () and view_of_the_empty_tarball.texts_of_the_members_that_the_checks_read == {} and view_of_the_empty_tarball.findings_of_the_scan_of_every_member == ()
          and view_of_the_empty_tarball.vector_files_that_do_not_say_test_data == () and view_of_the_empty_tarball.label == "source distribution", "the reader of a tarball without any member must return an empty view, not fail")
  statements.append("the reader of a tarball with one member of every kind says the name below the top directory (a name outside it, or in a directory whose name only begins like it, is kept whole with a ../ in front), the kind, the size "
                    "(the target for a link), the SHA-256, the time and the mode of each, keeps the text, scans every member under its name in the archive, and returns an empty view for an empty tarball")

  # ---- the small rules, as tables
  for relative_name, expected_to_be_read in (
      (f"{PREFIX_OF_THE_PLANTED_PACKAGE}-1.0.dist-info/METADATA", True), (f"{PREFIX_OF_THE_PLANTED_PACKAGE}-1.0.dist-info/WHEEL", True), (f"{PREFIX_OF_THE_PLANTED_PACKAGE}-1.0.dist-info/RECORD", True),
      (f"{PREFIX_OF_THE_PLANTED_PACKAGE}-1.0.dist-info/top_level.txt", True), ("python/a_package.egg-info/SOURCES.txt", True), ("a_package.egg-info/requires.txt", True), ("PKG-INFO", True), ("setup.cfg", True),
      ("package.json", True), ("pyproject.toml", True), ("MANIFEST.in", True), ("README.md", True), (f"{PREFIX_OF_THE_PLANTED_PACKAGE}/__init__.py", True), (f"python/{PREFIX_OF_THE_PLANTED_PACKAGE}/__init__.py", True),
      (f"{PREFIX_OF_THE_PLANTED_PACKAGE}-1.0.dist-info/entry_points.txt", False), ("docs/README.md", False), ("a_directory/package.json", False), ("another_package/__init__.py", False), ("python/a_package.egg-info/PKG-INFO", False),
      ("python/a_package.egg-info/dependency_links.txt", False), ("README.md.orig", False), ("a_module.py", False)):
    require(helpers.is_a_member_whose_text_the_checks_read(relative_name) is expected_to_be_read, f"a member named {relative_name!r} must {'be' if expected_to_be_read else 'not be'} one whose text the checks read")
  for relative_name, content, expected_short_name in (
      ("vectors/r1.json", b"{}", "r1.json"), ("_vectors/r1.json", b"{}", "r1.json"), (f"{PREFIX_OF_THE_PLANTED_PACKAGE}/_vectors/r1.json", b"{}", "r1.json"), ("vectors/r1.json", b'{"label": "TEST DATA"}', None),
      ("vectors/draft_a_snapshot.json", b"{}", None), ("vectors/frozen_specification_snapshot_a_snapshot.json", b"{}", None), ("vectors/draft.json", b"{}", "draft.json"), ("vectors/frozen_specification_snapshot.json", b"{}", "frozen_specification_snapshot.json"),
      ("vectors/r1.txt", b"{}", None), ("vectors/r1.jsonl", b"{}", None), ("vectors/a_directory/r1.json", b"{}", None), ("myvectors/r1.json", b"{}", None), ("a_directory_of_vectors/r1.json", b"{}", None)):
    require(helpers.is_a_vector_file_of_keys_that_does_not_say_test_data(relative_name, content) == expected_short_name, f"the rule about vector files that lack TEST DATA is wrong for {relative_name!r}: it must say {expected_short_name!r}")
  for relative_path, pattern, expected_to_match in (
      ("a/b.py", "*/*.py", True), ("a/b/c.py", "*/*.py", False), ("a/b.py", "a/*.py", True), ("a/b.mjs", "a/*.py", False), ("b.py", "*.py", True), ("a/b.py", "*.py", False), ("A/b.py", "a/*.py", False),
      ("a/b.py", "a/b.py", True), ("a/b.py", "a/b.pyx", False), ("a/b.py", "a/b.p?", True), ("a/b.py", "a/[bc].py", True), ("a/b.py", "a/[cd].py", False), ("a", "a/*", False)):
    require(helpers.match_a_relative_path_against_a_pattern_whose_star_stays_inside_one_segment(relative_path, pattern) is expected_to_match,
            f"the pattern {pattern!r} must {'match' if expected_to_match else 'not match'} the path {relative_path!r} (a star stays inside one segment, the match is case sensitive)")
  for relative_path, expected_to_be_excluded in (
      ("python/__pycache__/a.py", True), ("__pycache__/a.py", True), ("a/b.zkey", True), ("a/b.wasm", True), ("a/b.ptau", True), ("a/b.pyc", True), ("a/b.pyo", True), ("a/b.pyd", True),
      ("a/b.py", False), ("a/__pycache__x/b.py", False), ("a/x__pycache__/b.py", False), ("a/b.zkeyx", False), ("zkey", False), ("a/b.json", False)):
    require(helpers.is_a_file_that_the_manifest_of_the_source_distribution_excludes_everywhere(relative_path) is expected_to_be_excluded,
            f"the rule about files that the manifest excludes everywhere must {'exclude' if expected_to_be_excluded else 'keep'} {relative_path!r}")
  statements.append("the rule about the members whose text is read, the rule about vector files that lack TEST DATA, the pattern whose star stays inside one segment and the rule about files that no archive may hold "
                    "each give the stated answer for every row of a table that has rows on both sides of each condition")

  # ---- the directory listing and the two oracles of the contents, on a planted export
  directory_to_list = write_the_planted_files_of_a_planted_export(scratch / "a_directory_to_list", {
    "b.txt": b"b", "a/z.py": b"z", "a/b/c.txt": b"c", "a/__pycache__/x.pyc": b"x", "__pycache__/top.pyc": b"t", "c__pycache__d.py": b"d", "a/b/__pycache__/y.pyc": b"y"})
  (directory_to_list / "an_empty_directory").mkdir()
  require_equal("the listing of the files below a directory (sorted, relative, POSIX, without __pycache__ and without directories)", helpers.list_the_directory_entries_of_the_files_below(directory_to_list), ["a/b/c.txt", "a/z.py", "b.txt", "c__pycache__d.py"])
  planted_export = write_the_planted_files_of_a_planted_export(scratch / "a_planted_export", PLANTED_FILES_OF_A_PLANTED_EXPORT)
  prefix = PREFIX_OF_THE_PLANTED_PACKAGE
  expected_wheel = {
    f"{prefix}/__init__.py": f"python/{prefix}/__init__.py", f"{prefix}/a_module.py": f"python/{prefix}/a_module.py", f"{prefix}/sub/__init__.py": f"python/{prefix}/sub/__init__.py",
    f"{prefix}/proving/node_worker/worker.mjs": f"python/{prefix}/proving/node_worker/worker.mjs",
    f"{prefix}/_recipes/r1-a/python/a.py": "recipes/r1-a/python/a.py", f"{prefix}/_recipes/r1-a/README.md": "recipes/r1-a/README.md", f"{prefix}/_recipes/r1-a/LINKED_LIBRARIES.json": "recipes/r1-a/LINKED_LIBRARIES.json",
    f"{prefix}/_parameters/r1-a/verification_key.json": "parameters/r1-a/verification_key.json", f"{prefix}/_parameters/r1-a/parameter_files_record.json": "parameters/r1-a/parameter_files_record.json",
    f"{prefix}/_parameters/r1-a/PROVENANCE.md": "parameters/r1-a/PROVENANCE.md", f"{prefix}/specification_files/a_specification.json": "spec/a_specification.json",
    f"{prefix}/_vectors/v1.json": "vectors/v1.json", f"{prefix}/_vectors/README.md": "vectors/README.md",
    f"{prefix}-0.1.0.dist-info/METADATA": None, f"{prefix}-0.1.0.dist-info/WHEEL": None, f"{prefix}-0.1.0.dist-info/RECORD": None, f"{prefix}-0.1.0.dist-info/top_level.txt": None,
    f"{prefix}-0.1.0.dist-info/licenses/LICENSE": "LICENSE"}
  found_wheel = {name: (None if source is None else source.relative_to(planted_export).as_posix()) for name, source in helpers.expected_members_of_the_wheel(planted_export, "0.1.0").items()}
  require_equal("what the oracle says that the wheel must hold, for a planted export (member -> the file of the export that it must equal)", found_wheel, expected_wheel)
  expected_source_distribution = {name: name for name in (
    "LICENSE", "MANIFEST.in", "README.md", "pyproject.toml", "requirements-dev.txt", "setup.py",
    f"python/{prefix}/__init__.py", f"python/{prefix}/a_module.py", f"python/{prefix}/a_data_file.json", f"python/{prefix}/sub/__init__.py", f"python/{prefix}/proving/node_worker/worker.mjs",
    f"python/{prefix}/proving/node_worker/deeper/worker_two.mjs", f"python/{prefix}/proving/node_worker/notes.txt",
    "recipes/r1-a/python/a.py", "recipes/r1-a/python/deeper/b.py", "recipes/r1-a/README.md", "recipes/r1-a/LINKED_LIBRARIES.json", "recipes/r1-a/javascript/a.mjs",
    "spec/a_specification.json", "spec/a_note.md", "spec/sub/b.json", "vectors/v1.json", "vectors/README.md", "vectors/a_note.txt",
    "parameters/r1-a/verification_key.json", "parameters/r1-a/parameter_files_record.json", "parameters/r1-a/PROVENANCE.md", "parameters/r1-a/other.json")}
  for name_that_the_build_writes in helpers.FILES_THAT_THE_BUILD_WRITES_INTO_THE_SOURCE_DISTRIBUTION:
    expected_source_distribution[name_that_the_build_writes] = None
  require(len(helpers.FILES_THAT_THE_BUILD_WRITES_INTO_THE_SOURCE_DISTRIBUTION) == 7 and "PKG-INFO" in helpers.FILES_THAT_THE_BUILD_WRITES_INTO_THE_SOURCE_DISTRIBUTION and "setup.cfg" in helpers.FILES_THAT_THE_BUILD_WRITES_INTO_THE_SOURCE_DISTRIBUTION,
          "the table of the files that the build writes into the source distribution is not the seven files of MANIFEST.in's rules (PKG-INFO, setup.cfg and the five of the egg-info)")
  found_source_distribution = {name: (None if source is None else source.relative_to(planted_export).as_posix()) for name, source in helpers.expected_members_of_the_source_distribution(planted_export).items()}
  require_equal("what the oracle says that the source distribution must hold, for a planted export", found_source_distribution, expected_source_distribution)
  statements.append("the listing of the files below a directory and the oracles of the contents of the wheel and of the source distribution give, for a planted export that has a file on each side of each rule, exactly the files that the "
                    "rules of setup.py and MANIFEST.in say (what is not shipped, what is shipped from where, what the build writes)")

  # ---- the expansion of the `files` list of package.json
  planted_export_of_the_npm_package = write_the_planted_files_of_a_planted_export(scratch / "a_planted_export_of_the_npm_package", {
    "package.json": b"{}\n", "README.md": b"a readme\n", "LICENSE": b"a licence\n", "NOTICE.txt": b"a notice\n", "license.md": b"another licence\n", "LICENSES": b"not a licence file of npm\n", "readme_extra.md": b"not a readme of npm\n",
    "javascript/src/a.mjs": b"a\n", "javascript/src/deeper/b.mjs": b"b\n", "javascript/other.txt": b"o\n", "recipes/r1-a/javascript/c.mjs": b"c\n", "recipes/r1-a/javascript/d.txt": b"d\n",
    "recipes/r2-b/javascript/e.mjs": b"e\n", "recipes/r2-b/python/f.py": b"f\n", "vectors/v.json": b"{}\n", "vectors/w.json": b"{}\n"})
  (planted_export_of_the_npm_package / "a_directory_named_readme.md").mkdir()
  require_equal("the files that npm takes for a files list with a directory, a star in the middle, a file and a pattern that matches nothing", helpers.expand_the_files_patterns_of_a_package_json(
    planted_export_of_the_npm_package, ["javascript/src", "recipes/*/javascript/*.mjs", "vectors/v.json", "does_not_exist/*.mjs"]), sorted([
      "javascript/src/a.mjs", "javascript/src/deeper/b.mjs", "recipes/r1-a/javascript/c.mjs", "recipes/r2-b/javascript/e.mjs", "vectors/v.json", "package.json", "README.md", "LICENSE", "NOTICE.txt", "license.md"]))
  require_equal("the files that npm takes for an empty files list (the manifest, the readme and the licences of the root only)", helpers.expand_the_files_patterns_of_a_package_json(planted_export_of_the_npm_package, []),
                sorted(["package.json", "README.md", "LICENSE", "NOTICE.txt", "license.md"]))
  require_equal("a star must not reach into a deeper segment", helpers.expand_the_files_patterns_of_a_package_json(planted_export_of_the_npm_package, ["javascript/*.mjs", "recipes/*.mjs"]),
                sorted(["package.json", "README.md", "LICENSE", "NOTICE.txt", "license.md"]))
  statements.append("the expansion of the files list of package.json takes a whole directory, stops a star at its segment, takes a named file, ignores a pattern that matches nothing, and adds the manifest, the readme and the licence files of the root (not LICENSES, not readme_extra.md, not a directory)")

  # ---- the functions that read names, pins, metadata and the licence of the draft
  require_equal("the normalised distribution names", [helpers.normalize_a_python_distribution_name(name) for name in ("Py_ECC", "a.b__c--d", "ABC", "x-y")], ["py-ecc", "a-b-c-d", "abc", "x-y"])
  require_equal("the exact pins of a requirements file", helpers.read_the_exact_pins_of_a_requirements_file(
    "py_ecc==8.0.0  # a comment\n# only a comment\nCryptography==51.0.1; python_version >= '3.9'\nnot_pinned>=1.0\nname_without_a_version\n  spaced == 1.0\n-r another_file.txt\n  indented==2.0\n"),
    {"py-ecc": "8.0.0", "cryptography": "51.0.1", "indented": "2.0"})
  metadata = helpers.parse_the_core_metadata_of_a_python_distribution('Metadata-Version: 2.1\nName: a-package\nRequires-Dist: a==1\nRequires-Dist: b==2; extra == "e"\n\nA body\n')
  require(metadata["Name"] == "a-package" and metadata.get_all("Requires-Dist") == ["a==1", 'b==2; extra == "e"'], f"the parsed core metadata is wrong: {metadata['Name']!r} {metadata.get_all('Requires-Dist')!r}")
  require_equal("the split of a requires-dist entry", [helpers.split_a_requires_dist_entry(entry) for entry in ("py_ecc==8.0.0", 'oneid==4.0.0; extra == "oneid"', "Some.Name >= 1.0 , < 2", "plain_name")],
                [("py-ecc", "==8.0.0", ""), ("oneid", "==4.0.0", 'extra == "oneid"'), ("some-name", ">=1.0,<2", ""), ("plain-name", "", "")])
  try:
    helpers.split_a_requires_dist_entry("==1.0")
  except AssertionError as refusal:
    require("cannot read the requirement" in str(refusal), f"the split of an entry without a name refused, but not with the message that says so: {refusal}")
  else:
    raise AssertionError("the split of a requires-dist entry that has no name must refuse")
  require_equal("the licence that the draft states", [helpers.read_the_licence_that_the_draft_states(text) for text in (
    "<dl><dt>Licensing</dt><dd>Apache <em>License</em> 2.0.</dd></dl>", "<dt> Licensing </dt>\n<dd>a\n   b  c</dd>", "<dt>Licensing terms</dt><dd>x</dd>", "<dt>Status</dt><dd>y</dd>", "")],
                ["Apache License 2.0.", "a b c", None, None, None])
  digest_of_abc_in_a_record = "ungWv48Bz-pBQUDeXa4iI7ADYaOWF3qctBD_YfIAFa0"  # base64 (URL alphabet, no padding) of the SHA-256 of "abc", as a RECORD file writes it
  require_equal("the RECORD text of a planted wheel (the RECORD file itself is listed without a hash, the others with one)", helpers.make_the_record_text_of_a_wheel(
    {"a_file.txt": b"abc", "a_package-0.1.0.dist-info/RECORD": b"the old record", "b_file.txt": b""}, "a_package-0.1.0.dist-info/RECORD"),
    f"a_file.txt,sha256={digest_of_abc_in_a_record},3\nb_file.txt,sha256=47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU,0\na_package-0.1.0.dist-info/RECORD,,\n")
  statements.append("the normalisation of a distribution name, the reading of exact pins, of core metadata, of a requires-dist entry (and its refusal of an entry without a name) and of the licence that the draft states, and the "
                    "RECORD text of a wheel give the stated answer for rows of a table")
  evidence["check_8_controls_of_the_readers_and_the_oracles_of_the_helpers"] = statements


def write_a_plain_wheel_for_the_rewriter(path: Path, members: Dict[str, bytes]) -> None:
  with zipfile.ZipFile(path, mode="w", compression=zipfile.ZIP_DEFLATED) as archive:
    for name, data in members.items():
      information = zipfile.ZipInfo(name, date_time=DATE_AND_TIME_OF_THE_MEMBERS_OF_THE_PLANTED_WHEEL)
      information.compress_type = zipfile.ZIP_DEFLATED
      information.create_system = 3
      information.external_attr = ((stat.S_IFDIR | 0o755) if name.endswith("/") else MODE_OF_A_REGULAR_FILE_WITH_THE_USUAL_PERMISSIONS) << 16
      archive.writestr(information, data)


def read_back_the_members_of_a_wheel_with_the_standard_library(path: Path) -> Dict[str, Tuple[bytes, int, Tuple[int, ...], int]]:
  """name -> (the data, the mode bits, the date and time, the system that made the entry)."""
  with zipfile.ZipFile(path) as archive:
    return {information.filename: (archive.read(information), (information.external_attr >> 16) & 0xFFFF, tuple(information.date_time), information.create_system) for information in archive.infolist()}


def run_the_controls_of_the_rewriters_of_the_helpers_or_raise(run: TheRun, evidence: Dict[str, Any]) -> None:
  """The two functions that copy an archive with one planted defect (a member dropped, replaced or added, a link added) are what every damage control of check 8 stands on: when one of them writes the
  wrong thing, a damage control proves nothing. Each is called here on a small archive, the copy is read back with the standard library, and every member is compared with what must be there."""
  scratch = run.temporary_root / "controls" / "rewriters_of_the_helpers"
  scratch.mkdir(parents=True)
  statements: List[str] = []
  prefix = PREFIX_OF_THE_PLANTED_PACKAGE
  record_name = f"{prefix}-0.1.0.dist-info/RECORD"
  source_members = {f"{prefix}/__init__.py": b'__version__ = "0.1.0"\n', f"{prefix}/a_module.py": b"VALUE = 1\n", f"{prefix}/a_directory/": b"", f"{prefix}-0.1.0.dist-info/METADATA": b"Name: a\n", record_name: b"the record of the source\n"}
  contents_without_the_directories = {name: data for name, data in source_members.items() if not name.endswith("/")}
  path_of_the_source_wheel = scratch / "a_source_wheel.whl"
  write_a_plain_wheel_for_the_rewriter(path_of_the_source_wheel, source_members)
  regular_file_mode = MODE_OF_A_REGULAR_FILE_WITH_THE_USUAL_PERMISSIONS

  def rewrite_a_wheel_and_read_it_back(label: str, source: Path = path_of_the_source_wheel, **keywords: Any) -> Dict[str, Tuple[bytes, int, Tuple[int, ...], int]]:
    destination = scratch / f"{label}.whl"
    helpers.rewrite_a_wheel_with_planted_defects(source, destination, **keywords)
    return read_back_the_members_of_a_wheel_with_the_standard_library(destination)

  def datas_of(members_read_back: Dict[str, Tuple[bytes, int, Tuple[int, ...], int]]) -> Dict[str, bytes]:
    return {name: data for name, (data, _mode, _date_time, _system) in members_read_back.items()}

  def with_the_record_of(contents: Dict[str, bytes]) -> Dict[str, bytes]:
    return {**contents, record_name: helpers.make_the_record_text_of_a_wheel(contents, record_name).encode("utf-8")}

  def expect_the_planted_defect_to_be_refused(label: str, keywords: Dict[str, Any], fragment_of_the_message: str) -> None:
    try:
      helpers.rewrite_a_wheel_with_planted_defects(path_of_the_source_wheel, scratch / f"{label}.whl", **keywords)
    except AssertionError as refusal:
      require(fragment_of_the_message in str(refusal) and "the defect would be void" in str(refusal), f"{label}: refused, but not with a message that says {fragment_of_the_message!r} and that the defect would be void: {refusal}")
    else:
      raise AssertionError(f"{label}: the rewriter did NOT refuse a planted defect that names a member that the wheel does not hold")

  plain = rewrite_a_wheel_and_read_it_back("plain")
  require(list(plain) == list(contents_without_the_directories), f"a copy of a wheel with no defect must keep the members in their order and leave the directory entries out: {list(plain)}")
  require(datas_of(plain) == with_the_record_of(contents_without_the_directories), "a copy of a wheel with no defect must hold the same data, with a RECORD file made again for what the copy holds")
  require(all(mode == regular_file_mode and date_time == DATE_AND_TIME_OF_THE_MEMBERS_OF_THE_PLANTED_WHEEL and system == 3 for _data, mode, date_time, system in plain.values()),
          f"every member of a copy must be a regular file made by the Unix system, with the date and time of the first member of the source: {[(mode, date_time, system) for _data, mode, date_time, system in plain.values()]}")
  dropped = rewrite_a_wheel_and_read_it_back("dropped", drop_members=[f"{prefix}/a_module.py"])
  require(datas_of(dropped) == with_the_record_of({name: data for name, data in contents_without_the_directories.items() if name != f"{prefix}/a_module.py"}) and f"{prefix}/a_module.py" not in dropped,
          "a dropped member must be absent from the copy and from its RECORD, and the others must be kept")
  replaced = rewrite_a_wheel_and_read_it_back("replaced", replace_members={f"{prefix}/a_module.py": b"VALUE = 99\n"})
  require(datas_of(replaced) == with_the_record_of({**contents_without_the_directories, f"{prefix}/a_module.py": b"VALUE = 99\n"}) and list(replaced) == list(contents_without_the_directories),
          "a replaced member must hold the new data in its old place, and the RECORD must describe the new data")
  added = rewrite_a_wheel_and_read_it_back("added", add_members={f"{prefix}/zz_added.py": b"added\n"})
  require(list(added) == list(contents_without_the_directories) + [f"{prefix}/zz_added.py"] and datas_of(added) == with_the_record_of({**contents_without_the_directories, f"{prefix}/zz_added.py": b"added\n"})
          and added[f"{prefix}/zz_added.py"][1] == regular_file_mode, "an added member must come last, as a regular file, and be listed in the RECORD")
  linked = rewrite_a_wheel_and_read_it_back("linked", add_symbolic_links={f"{prefix}/zz_link": "a_target.py"})
  require(linked[f"{prefix}/zz_link"][0] == b"a_target.py" and linked[f"{prefix}/zz_link"][1] == stat.S_IFLNK | 0o777 and datas_of(linked) == with_the_record_of({**contents_without_the_directories, f"{prefix}/zz_link": b"a_target.py"})
          and all(mode == regular_file_mode for name, (_data, mode, _date_time, _system) in linked.items() if name != f"{prefix}/zz_link"),
          "an added symbolic link must be written as a link whose data is its target, listed in the RECORD, and no other member may become a link")
  inconsistent = rewrite_a_wheel_and_read_it_back("inconsistent", replace_members={f"{prefix}/a_module.py": b"VALUE = 99\n"}, keep_the_record_consistent=False)
  require(datas_of(inconsistent) == {**contents_without_the_directories, f"{prefix}/a_module.py": b"VALUE = 99\n"}, "without keep_the_record_consistent the RECORD file must be left as the source has it")
  path_of_the_source_wheel_without_a_record = scratch / "a_source_wheel_without_a_record.whl"
  write_a_plain_wheel_for_the_rewriter(path_of_the_source_wheel_without_a_record, {f"{prefix}/__init__.py": b"VALUE = 0\n"})
  require(datas_of(rewrite_a_wheel_and_read_it_back("without_a_record", source=path_of_the_source_wheel_without_a_record)) == {f"{prefix}/__init__.py": b"VALUE = 0\n"}, "a wheel without a RECORD file must be copied as it is, not fail")
  path_of_the_source_wheel_with_two_records = scratch / "a_source_wheel_with_two_records.whl"
  two_records = {f"{prefix}/__init__.py": b"VALUE = 0\n", "a-0.1.0.dist-info/RECORD": b"the first record\n", "b-0.1.0.dist-info/RECORD": b"the second record\n"}
  write_a_plain_wheel_for_the_rewriter(path_of_the_source_wheel_with_two_records, two_records)
  require(datas_of(rewrite_a_wheel_and_read_it_back("two_records", source=path_of_the_source_wheel_with_two_records)) == two_records, "a wheel with two RECORD files must be copied as it is (it is not clear which one to make again)")
  expect_the_planted_defect_to_be_refused("a_drop_of_a_member_that_is_not_there", {"drop_members": [f"{prefix}/not_there.py"]}, "which the wheel does not hold")
  expect_the_planted_defect_to_be_refused("a_replacement_of_a_member_that_is_not_there", {"replace_members": {f"{prefix}/not_there.py": b"x"}}, "which the wheel does not hold")
  expect_the_planted_defect_to_be_refused("a_drop_of_a_directory_entry", {"drop_members": [f"{prefix}/a_directory/"]}, "which the wheel does not hold")
  statements.append("the rewriter of a wheel keeps the members in their order without the directory entries, makes the RECORD again for what the copy holds (or leaves it when told to, or when there is no RECORD or more than one), "
                    "writes every member as a regular file with the date of the first one, appends an added member and an added link (written as a link, with its target as data), and refuses to drop or replace a member "
                    "that the wheel does not hold")

  # ---- the rewriter of a tarball
  members_of_the_source_tarball = tuple(member for member in PLANTED_MEMBERS_OF_THE_PLANTED_TARBALL if member[0] == "package" or member[0].startswith("package/"))
  path_of_the_source_tarball = scratch / "a_source_tarball.tgz"
  write_a_planted_tarball(path_of_the_source_tarball, members_of_the_source_tarball)

  def view_the_members_of_a_tarball(path: Path) -> Tuple[helpers.ArchiveMember, ...]:
    return helpers.read_a_gzip_tar_archive(path, "a tarball", lambda data: []).members

  members_of_the_source = view_the_members_of_a_tarball(path_of_the_source_tarball)

  def rewrite_a_tarball_and_view_it(label: str, **keywords: Any) -> Tuple[helpers.ArchiveMember, ...]:
    destination = scratch / f"{label}.tgz"
    helpers.rewrite_a_gzip_tar_archive_with_planted_defects(path_of_the_source_tarball, destination, **keywords)
    return view_the_members_of_a_tarball(destination)

  def a_member_of_the_planted_kind(name_in_the_archive: str, name_below_the_top_directory: str, kind: str, content: bytes, mode: int) -> helpers.ArchiveMember:
    return helpers.ArchiveMember(name_in_the_archive, name_below_the_top_directory, kind, len(content), hashlib.sha256(content).hexdigest(), (TIME_OF_THE_MEMBERS_OF_THE_PLANTED_TARBALL,), mode)

  require(rewrite_a_tarball_and_view_it("plain") == members_of_the_source, "a copy of a tarball with no defect must hold every member of the source, of every kind, with the same data, mode and time")
  require(rewrite_a_tarball_and_view_it("dropped", drop_members=["a_directory/a_module.mjs"]) == tuple(member for member in members_of_the_source if member.name_without_the_top_directory != "a_directory/a_module.mjs"),
          "a dropped member must be absent from the copy and every other member must be kept")
  replaced_content = b'{"name": "replaced with a text that is longer than the first"}\n'
  members_after_a_replacement = rewrite_a_tarball_and_view_it("replaced", replace_members={"package.json": replaced_content})
  require(members_after_a_replacement == tuple(
    a_member_of_the_planted_kind("package/package.json", "package.json", helpers.KIND_OF_A_MEMBER_THAT_IS_A_FILE, replaced_content, 0o644) if member.name_without_the_top_directory == "package.json" else member for member in members_of_the_source),
          "a replaced member must hold the new data (and its size) in its old place, and every other member must be kept")
  members_after_three_additions = rewrite_a_tarball_and_view_it("added", add_members={"added.txt": b"added"}, add_members_outside_the_top_directory={"outside/x.txt": b"x"}, add_symbolic_links={"added_link": "package.json"})
  require(members_after_three_additions == members_of_the_source + (
    a_member_of_the_planted_kind("package/added.txt", "added.txt", helpers.KIND_OF_A_MEMBER_THAT_IS_A_FILE, b"added", 0o644),
    a_member_of_the_planted_kind("outside/x.txt", "../outside/x.txt", helpers.KIND_OF_A_MEMBER_THAT_IS_A_FILE, b"x", 0o644),
    a_member_of_the_planted_kind("package/added_link", "added_link", helpers.KIND_OF_A_MEMBER_THAT_IS_A_SYMBOLIC_LINK, b"package.json", 0o777)),
          "an added member (below the top directory, outside it, and a link) must come after the members of the source in that order, with the time of the first member and the mode 0o644 (0o777 for a link)")
  for label, keywords in (("a_drop_of_a_member_that_is_not_there", {"drop_members": ["not_there.txt"]}), ("a_replacement_of_a_member_that_is_not_there", {"replace_members": {"not_there.txt": b"x"}})):
    try:
      helpers.rewrite_a_gzip_tar_archive_with_planted_defects(path_of_the_source_tarball, scratch / f"{label}.tgz", **keywords)
    except AssertionError as refusal:
      require("which the archive does not hold" in str(refusal) and "the defect would be void" in str(refusal), f"{label}: refused, but not with a message that says what is wrong: {refusal}")
    else:
      raise AssertionError(f"{label}: the rewriter did NOT refuse a planted defect that names a member that the archive does not hold")
  statements.append("the rewriter of a tarball keeps every member of the source of every kind (directory, file, link, hard link, pipe) with its data, mode and time, drops and replaces by name (with the new size), appends "
                    "an added member, a member outside the top directory and a link in that order with the time of the first member, and refuses to drop or replace a member that the archive does not hold")
  evidence["check_8_controls_of_the_rewriters_of_the_helpers"] = statements


# ================================================================================================================================================ check 8, part 5: the functions of the program that runs in the installed wheel

def run_the_controls_of_the_functions_of_the_installed_python_program_or_raise(run: TheRun, evidence: Dict[str, Any]) -> None:
  """The program that runs inside the installed wheel gives the verdict of check 3, and a real run of it goes along the happy path only: the library gives the verdict that the file expects, no module has a
  side effect, nothing is missing. A defect of the program that matters only when something is wrong (a mismatch that is not reported, a guard that is not taken off again, a repository on the path that is
  not noticed, a name that does not resolve) is invisible to a real run, and the first calibration of this gate's mutation meta-test showed that (DECISIONS F62). The driver
  `tools/installed_package_checks/controls_of_the_functions_of_the_installed_python_program.py` loads the program as a module in a CHILD process (it patches builtins while a guard is on) and calls the
  program's own functions with inputs that are wrong on purpose; it judges nothing and prints what it saw as one JSON document, which is compared here with typed expectations."""
  scratch = run.temporary_root / "controls" / "functions_of_the_installed_python_program"
  scratch.mkdir(parents=True)
  directory_of_the_programs = packages_tool.DIRECTORY_OF_THE_PROGRAMS_THAT_RUN_IN_THE_INSTALLED_ENVIRONMENTS
  program_file = directory_of_the_programs / packages_tool.NAME_OF_THE_PYTHON_PROGRAM
  driver_file = directory_of_the_programs / "controls_of_the_functions_of_the_installed_python_program.py"
  vector_file_of_r1 = run.first.export_root / "vectors" / "r1-scoped-nickname-presentation.json"
  finished = subprocess.run([sys.executable, "-B", str(driver_file), str(program_file), str(vector_file_of_r1), str(scratch)], capture_output=True, text=True, timeout=300, cwd=str(scratch))
  require(finished.returncode == 0, f"the driver of the controls of the program's functions exited with status {finished.returncode}: {finished.stderr[-600:]}")
  try:
    observed = json.loads(finished.stdout.strip().splitlines()[-1])
  except (IndexError, ValueError) as problem:
    raise AssertionError(f"the driver of the controls of the program's functions printed no JSON document on its last line: {finished.stdout[-300:]!r}") from problem
  statements: List[str] = []

  def require_that(label: str, found: Any, expected: Any) -> None:
    require(found == expected, f"the program's own function, {label}: found {json.dumps(found, sort_keys=True)[:700]}, expected {json.dumps(expected, sort_keys=True)[:700]}")

  # ---- the guards against side effects: all of them are put on, a read goes through, a write is refused and recorded, and every one is taken off again
  guards = observed["guards"]
  labels_guarded = guards["labels_that_were_guarded"]
  require(len(labels_guarded) >= 25, f"the driver guards only {len(labels_guarded)} places, a Linux machine has at least 25: {labels_guarded}")
  require_that("the guards: every place that the program promises to guard is replaced while the guard is on", guards["labels_replaced_while_guarded"], labels_guarded)
  require_that("the guards: every place is the original again after the function that takes the guards off has been called", guards["labels_still_replaced_after_the_restore"], [])
  require_that("the guards: a read through the guarded open", guards["what_a_read_did"], 10)
  require_that("the guards: a write through the guarded open", guards["what_a_write_did"], "refused: side effect while importing: open for writing")
  require_that("the guards: an os.open for reading", guards["what_an_os_open_for_reading_did"], "opened")
  require_that("the guards: an os.open for writing", guards["what_an_os_open_for_writing_did"], "refused: side effect while importing: os.open for writing")
  require_that("the guards: no file was created by either refused write", (guards["a_file_that_a_guarded_write_must_not_create_exists"], guards["a_file_that_a_guarded_os_open_must_not_create_exists"]), (False, False))
  require_that("the guards: what was recorded (the read and the os.open for reading are not recorded)", guards["seen_while_guarded"],
               [f"open for writing: {str(scratch / 'a_file_that_a_guarded_open_must_not_create')!r}", f"os.open for writing: {str(scratch / 'a_file_that_a_guarded_os_open_must_not_create')!r}"])
  statements.append(f"the guards: {len(labels_guarded)} places are replaced while a guard is on and are the originals again after it is taken off; a read and an os.open for reading go through; a write and an os.open for "
                    f"writing are refused with their own message and recorded, and no file is created")

  # ---- the entries of sys.path that look like the repository: one for each of the seven names, the working directory for an empty entry, and none for a directory that looks like nothing
  paths = observed["sys_path"]
  require(len(paths["expected_to_be_found"]) == 8, f"the driver planted {len(paths['expected_to_be_found'])} entries that look like the repository, 8 were meant (seven names and the working directory)")
  require_that("the entries of sys.path that look like the repository", paths["found"], paths["expected_to_be_found"])
  require_that("the entries of sys.path when none looks like the repository (a directory with another name, a file, a missing path are not suspicious)", paths["found_when_nothing_looks_like_it"], [])
  statements.append("the entries of sys.path: a directory that holds any one of the seven names (recipes, spec, vectors, Makefile, python, gates, tools) is named, so is the working directory for the empty entry, and "
                    "a directory with another name, a file and a missing path are not")

  # ---- the public surface: the names, those that do not resolve, those that are not callable, the parameters of the verify function
  surface = observed["public_surface"]
  require_that("the public surface of a package with a name that cannot be loaded and a value that is not callable", surface, {
    "public_names": ["a_function_that_is_called", "a_name_that_raises_when_it_is_asked_for", "a_value_that_is_not_callable", "verify_scoped_nickname_presentation"],
    "public_names_that_are_not_callable": ["a_value_that_is_not_callable"],
    "public_names_that_did_not_resolve": [{"error": "ImportError: planted: this name cannot be loaded", "name": "a_name_that_raises_when_it_is_asked_for"}],
    "verify_scoped_nickname_presentation": {"all_keyword_only": True, "names_without_a_default": ["an_option_without_a_default", "another_option_without_a_default"],
                                            "parameter_names": ["an_option_without_a_default", "an_option_with_a_default", "another_option_without_a_default"]}})
  require_that("the public surface of a package whose verify function has an option that is not keyword-only", observed["public_surface_with_a_positional_option"], {
    "public_names": ["verify_scoped_nickname_presentation"], "public_names_that_are_not_callable": [], "public_names_that_did_not_resolve": [],
    "verify_scoped_nickname_presentation": {"all_keyword_only": False, "names_without_a_default": ["an_option_that_is_not_keyword_only"], "parameter_names": ["an_option_that_is_not_keyword_only", "another_option"]}})
  statements.append("the public surface: the names are those of the two tables sorted, a name that raises when it is asked for is reported with the error, a value that is not callable is named, and the options of the verify "
                    "function are listed with those that have no default and whether all are keyword-only")

  # ---- the vector runs, on a small file of four cases made from the real file of R1 (two refused at once, the control that is accepted, the control again as a replay)
  real_document = json.loads(vector_file_of_r1.read_text(encoding="utf-8"))
  first_sequence = real_document["presentation_vectors"]["sequences"][0]
  four_cases = [first_sequence["cases"][position] for position in (0, 1, -2, -1)]
  four_names = [first_sequence["name"] + " / " + case["name"] for case in four_cases]
  common = {"cases_run": 4, "names_of_the_cases": four_names}
  shape_of_a_verdict = ["is_valid", "nickname", "reason_for_rejection"]
  verdict_of_the_accepted_control = {"is_valid": True, "nickname": four_cases[2]["expected"]["nickname"], "reason_for_rejection": None}
  require(four_cases[2]["expected"]["is_valid"] is True and four_cases[3]["expected"]["reason_for_rejection"] == "challenge_already_used", "the real vector file of R1 has changed: its control and its replay are not where the controls expect them")
  require_that("the vector run on a small file that is as made", observed["vectors_as_made"], {
    **common, "accepted": 1, "refused": 3, "distinct_reasons_for_rejection": ["challenge_already_used", "presentation_not_an_object"], "mismatches": [], "result_member_names_seen": [shape_of_a_verdict]})
  require_that("the vector run on a file whose first case expects a reason that the library does not give", observed["vectors_a_reason_that_the_library_does_not_give"], {
    **common, "accepted": 1, "refused": 3, "distinct_reasons_for_rejection": ["challenge_already_used", "presentation_not_an_object"], "result_member_names_seen": [shape_of_a_verdict],
    "mismatches": [{"sequence": first_sequence["name"], "case": four_cases[0]["name"], "members_that_differ": ["reason_for_rejection"],
                    "expected": {**four_cases[0]["expected"], "reason_for_rejection": "a_reason_that_the_library_does_not_give"}, "found": {"is_valid": False, "nickname": None, "reason_for_rejection": "presentation_not_an_object"}}]})
  require_that("the vector run on a file whose accepted case is expected to be refused", observed["vectors_an_accepted_case_that_is_expected_to_be_refused"], {
    **common, "accepted": 1, "refused": 3, "distinct_reasons_for_rejection": ["challenge_already_used", "presentation_not_an_object"], "result_member_names_seen": [shape_of_a_verdict],
    "mismatches": [{"sequence": first_sequence["name"], "case": four_cases[2]["name"], "members_that_differ": ["is_valid"], "expected": {**four_cases[2]["expected"], "is_valid": False}, "found": verdict_of_the_accepted_control}]})
  require_that("the vector run on a file that names another verify function", observed["vectors_another_verify_function"],
               {"ended_with_system_exit": "r1-scoped-nickname-presentation.json: names the verify function 'verify_another_function', expected 'verify_scoped_nickname_presentation'"})
  require_that("the vector run on a file with a case for which the library raises", observed["vectors_a_case_for_which_the_library_raises"], {
    **common, "accepted": 1, "refused": 3, "distinct_reasons_for_rejection": ["None", "challenge_already_used", "presentation_not_an_object"], "result_member_names_seen": [shape_of_a_verdict, ["raised_an_exception_of_class"]],
    "mismatches": [{"sequence": first_sequence["name"], "case": four_cases[0]["name"], "members_that_differ": shape_of_a_verdict, "expected": four_cases[0]["expected"], "found": {"raised_an_exception_of_class": "TypeError"}}]})
  statements.append("the vector run: a file as made gives four cases, one accepted and three refused, with their reasons and no mismatch; a reason that the library does not give, an accepted case that is expected to be refused "
                    "and a library that raises are each reported as ONE mismatch with the members that differ and what was found; a file that names another verify function ends the run with a message that says so")
  evidence["check_8_controls_of_the_functions_of_the_installed_python_program"] = statements


def run_the_negative_controls_or_raise(run: TheRun, evidence: Dict[str, Any]) -> None:
  refusals: List[Dict[str, str]] = []
  scratch = run.temporary_root / "controls"
  metadata_name, metadata_text = metadata_text_of(run)
  prefix = helpers.NAME_OF_THE_PYTHON_PACKAGE_DIRECTORY
  files_of_the_wheel = run.first.wheel.files_by_name()
  a_recipe_file = next(name for name in sorted(files_of_the_wheel) if re.match(rf"^{prefix}/_recipes/r8-[^/]+/python/[^/]+\.py$", name))
  a_verification_key = next(name for name in sorted(files_of_the_wheel) if name.endswith("/verification_key.json"))
  a_vector_file = next(name for name in sorted(files_of_the_wheel) if name.startswith(f"{prefix}/_vectors/r1-scoped") and name.endswith(".json"))
  a_specification_file = next(name for name in sorted(files_of_the_wheel) if name.startswith(f"{prefix}/specification_files/"))
  a_library_file = f"{prefix}/recipe_modules_locator.py"
  record_name_of_the_wheel = next(name for name in run.first.wheel.texts_of_the_members_that_the_checks_read if name.endswith(".dist-info/RECORD"))
  record_text_of_the_wheel = run.first.wheel.texts_of_the_members_that_the_checks_read[record_name_of_the_wheel]
  manifest_text = run.first.npm_tarball.texts_of_the_members_that_the_checks_read["package.json"]

  def edit_the_manifest(edit: Callable[[Dict[str, Any]], None]) -> bytes:
    edited = json.loads(manifest_text)
    edit(edited)
    new_text = (json.dumps(edited, indent=2) + "\n").encode("utf-8")
    require(json.loads(new_text) != json.loads(manifest_text), "a planted change of the npm manifest changed nothing: the damage would be void")
    return new_text

  def replace_the_line_of_the_metadata(starts_with: str, new_line: str) -> bytes:
    lines = metadata_text.split("\n")
    position_of_the_line = next(position for position, line in enumerate(lines) if line.startswith(starts_with))
    require(lines[position_of_the_line] != new_line, "a planted change of the METADATA changed nothing: the damage would be void")
    lines[position_of_the_line] = new_line
    return "\n".join(lines).encode("utf-8")

  def drop_the_lines_of_the_metadata(starts_with: str) -> bytes:
    new_text = "\n".join(line for line in metadata_text.split("\n") if not line.startswith(starts_with))
    require(new_text != metadata_text, "a planted change of the METADATA changed nothing: the damage would be void")
    return new_text.encode("utf-8")

  index = [0]

  def next_directory(label: str) -> Path:
    index[0] += 1
    return scratch / f"{index[0]:02d}_{re.sub('[^a-z0-9]+', '_', label.lower())[:40]}"

  # ---- check 1: the metadata
  wheel_damages_for_check_1 = (
    ("a wheel that says another version", {metadata_name: replace_the_line_of_the_metadata("Version:", "Version: 0.1.1")}, "says Version '0.1.1'"),
    ("a wheel that says another licence", {metadata_name: replace_the_line_of_the_metadata("License-Expression:", "License-Expression: MIT")}, "the licence 'MIT'"),
    ("a wheel whose METADATA does not name the licence file", {metadata_name: replace_the_line_of_the_metadata("License-File:", "License-Note: LICENSE")}, "names the licence file(s)"),
    ("a wheel whose Requires-Python is 3.8", {metadata_name: replace_the_line_of_the_metadata("Requires-Python:", "Requires-Python: >=3.8")}, "Requires-Python is '>=3.8'"),
    ("a wheel with a pin that is not the pin of requirements-dev.txt", {metadata_name: replace_the_line_of_the_metadata("Requires-Dist: py_ecc==8.0.0", "Requires-Dist: py_ecc==8.0.1")}, "requirements-dev.txt pins py-ecc==8.0.0"),
    ("a wheel with a third runtime requirement", {metadata_name: replace_the_line_of_the_metadata("Provides-Extra: oneid", "Requires-Dist: requests==2.0.0\nProvides-Extra: oneid")}, "runtime requirements of the wheel are"),
    ("a wheel without the experimental keyword", {metadata_name: replace_the_line_of_the_metadata("Keywords:", "Keywords: zero-knowledge,privacy")}, "keywords of the wheel do not include 'experimental'"),
    ("a wheel whose summary does not say experimental", {metadata_name: replace_the_line_of_the_metadata("Summary:", "Summary: Reference implementations of recipes. Alpha: R5 and Level B.")}, "does not say 'experimental'"),
    ("a wheel without the extra that names oneid", {metadata_name: drop_the_lines_of_the_metadata("Provides-Extra: oneid")}, "Provides-Extra of the wheel is"))
  for damage_name, replacements, fragment in wheel_damages_for_check_1:
    expect_a_refusal(refusals, damage_name, check_1_the_metadata_of_the_built_files_or_raise, make_a_run_whose_first_wheel_is_damaged(run, next_directory(damage_name), replace_members=replacements), fragment)
  tarball_damages_for_check_1 = (
    ("an npm manifest that says another version", lambda edited: edited.__setitem__("version", "0.1.1"), "the npm manifest says Version '0.1.1'"),
    ("an npm manifest that allows Node 18", lambda edited: edited.__setitem__("engines", {"node": ">=18"}), "the npm manifest says engines"),
    ("an npm manifest that depends on another snarkjs", lambda edited: edited.__setitem__("dependencies", {"snarkjs": "0.7.0"}), "but package-lock.json holds"),
    ("an npm manifest with a second runtime dependency", lambda edited: edited["dependencies"].__setitem__("left-pad", "1.3.0"), "the npm manifest depends on"),
    ("an npm manifest with a postinstall script", lambda edited: edited.__setitem__("scripts", {"postinstall": "node install.js"}), "which would run code when the package is installed"),
    ("an npm manifest that is private", lambda edited: edited.__setitem__("private", True), "marked private"),
    ("an npm manifest without the experimental keyword", lambda edited: edited.__setitem__("keywords", ["zero-knowledge"]), "keywords of the npm manifest do not include 'experimental'"),
    ("an npm manifest with another licence", lambda edited: edited.__setitem__("license", "MIT"), "the npm manifest says the licence"))
  for damage_name, edit, fragment in tarball_damages_for_check_1:
    expect_a_refusal(refusals, damage_name, check_1_the_metadata_of_the_built_files_or_raise,
                     make_a_run_whose_first_tarball_is_damaged(run, next_directory(damage_name), replace_members={"package.json": edit_the_manifest(edit)}), fragment)
  # ---- check 2: the contents
  secret_member_name = f"{prefix}/_vectors/zz_a_file_that_holds_a_secret.txt"
  wheel_damages_for_check_2 = (
    ("a wheel without a recipe module", {"drop_members": [a_recipe_file]}, "files are missing from the wheel"),
    ("a wheel without a verification key", {"drop_members": [a_verification_key]}, "files are missing from the wheel"),
    ("a wheel without the vectors of R1", {"drop_members": [a_vector_file]}, "files are missing from the wheel"),
    ("a wheel without a specification file", {"drop_members": [a_specification_file]}, "files are missing from the wheel"),
    ("a wheel without the licence file", {"drop_members": [next(name for name in sorted(files_of_the_wheel) if name.endswith(".dist-info/licenses/LICENSE"))]}, "files are missing from the wheel"),
    ("a wheel with a proving key", {"add_members": {f"{prefix}/_parameters/r1-scoped-nickname-presentation/circuit_final.zkey": b"\x00" * 64}}, "a proving key, a witness calculator"),
    ("a wheel with bytecode", {"add_members": {f"{prefix}/__pycache__/recipe_modules_locator.cpython-312.pyc": b"\x00\x01"}}, "a directory that never belongs in an archive"),
    ("a wheel with a symbolic link", {"add_symbolic_links": {f"{prefix}/_vectors/a_link.json": "/etc/passwd"}}, "a symbolic link"),
    ("a wheel with a file that the export does not have", {"add_members": {f"{prefix}/unexpected_extra_module.py": b"x = 1\n"}}, "are not expected in the wheel"),
    ("a wheel with a library file that differs from the export", {"replace_members": {a_library_file: b"# a changed library file\n"}}, "differ from their file of the export"),
    ("a wheel that is too large", {"add_members": {f"{prefix}/_vectors/zz_padding.bin": random.Random(1).randbytes(2_000_000)}}, "over the limit"),
    ("a wheel whose RECORD does not match a member", {"replace_members": {a_library_file: b"# changed\n"}, "keep_the_record_consistent": False}, "does not match RECORD"),
    ("a wheel whose RECORD lists a file that is not there", {"replace_members": {record_name_of_the_wheel: (record_text_of_the_wheel + "gone.py,sha256=AAAA,1\n").encode("utf-8")}, "keep_the_record_consistent": False}, "RECORD lists gone.py"),
    ("a wheel with a vector file that does not say TEST DATA", {"replace_members": {a_vector_file: b'{"format": "a vector file that lost its label"}\n'}}, "do not say TEST DATA"))
  for damage_name, how, fragment in wheel_damages_for_check_2:
    expect_a_refusal(refusals, damage_name, check_2_the_contents_or_raise, make_a_run_whose_first_wheel_is_damaged(run, next_directory(damage_name), **how), fragment)
  a_tarball_recipe_file = next(name for name in run.first.npm_tarball.files_by_name() if re.match(r"^recipes/r8-[^/]+/javascript/[^/]+\.mjs$", name))
  tarball_damages_for_check_2 = (
    ("a tarball without a recipe module", {"drop_members": [a_tarball_recipe_file]}, "files are missing from the npm tarball"),
    ("a tarball without the licence file", {"drop_members": ["LICENSE"]}, "files are missing from the npm tarball"),
    ("a tarball with a proving key", {"add_members": {"parameters/r1-scoped-nickname-presentation/circuit_final.zkey": b"\x00" * 64}}, "a proving key, a witness calculator"),
    ("a tarball with a symbolic link", {"add_symbolic_links": {"vectors/a_link.json": "/etc/passwd"}}, "a symbolic link"),
    ("a tarball with a file outside the package directory", {"add_members_outside_the_top_directory": {"outside/escape.txt": b"x"}}, "outside its top directory"),
    ("a tarball with a file that the manifest does not name", {"add_members": {"tools/unexpected.mjs": b"export const x = 1;\n"}}, "are not expected in the npm tarball"))
  for damage_name, how, fragment in tarball_damages_for_check_2:
    expect_a_refusal(refusals, damage_name, check_2_the_contents_or_raise, make_a_run_whose_first_tarball_is_damaged(run, next_directory(damage_name), **how), fragment)
  # a package.json that says less than the typed rules, with a tarball that agrees with it: only the typed rules refuse it (a pattern of the list for each kind of file that the rules name)
  for damage_name, pattern_that_the_list_loses, expression_of_the_lost_members, fragment in (
      ("a files list that has lost the READMEs of the recipes", "recipes/*/README.md", r"^recipes/[^/]+/README\.md$", "the npm tarball does not hold recipes/"),
      ("a files list that has lost the provenance pages of the circuits", "parameters/*/PROVENANCE.md", r"^parameters/[^/]+/PROVENANCE\.md$", "the npm tarball does not hold parameters/"),
      ("a files list that has lost the list of the linked libraries of a recipe", "recipes/*/LINKED_LIBRARIES.json", r"^recipes/[^/]+/LINKED_LIBRARIES\.json$", "the npm tarball does not hold recipes/"),
      ("a files list that has lost the library directory", "javascript/src", r"^javascript/src/", "the npm tarball does not hold javascript/src/")):
    expect_a_refusal(refusals, damage_name, check_2_the_contents_or_raise, make_a_run_whose_package_json_says_less_than_the_rules(run, next_directory(damage_name), pattern_that_the_list_loses, expression_of_the_lost_members), fragment)
  # ---- check 5: the warnings, the names, the options
  noisy_run = dataclasses.replace(run, first=dataclasses.replace(run.first, text_of_the_python_build_log=run.first.text_of_the_python_build_log + "\nwarning: a planted warning that this gate does not name\n"))
  expect_a_refusal(refusals, "a build log with a warning that is not named", check_5_the_entry_points_or_raise, noisy_run, "printed a warning that this gate does not name")
  noisy_pack_run = dataclasses.replace(run, first=dataclasses.replace(run.first, text_of_the_npm_pack_log=run.first.text_of_the_npm_pack_log + "\nnpm warn a planted warning\n"))
  expect_a_refusal(refusals, "an npm pack log with a warning", check_5_the_entry_points_or_raise, noisy_pack_run, "npm pack printed a warning")
  expect_a_refusal(refusals, "an npm pack dry run that lists another file", check_5_the_entry_points_or_raise, dataclasses.replace(run, files_that_the_dry_run_of_npm_pack_lists=run.files_that_the_dry_run_of_npm_pack_lists + ("tools/extra.mjs",)), "is not the list of the members of the tarball")

  def make_the_report_say_that_a_python_name_is_missing(report: Dict[str, Any]) -> None:
    report["python_install"]["program_report"]["public_names"].remove("verify_scoped_nickname_presentation")

  def make_the_javascript_report_miss_a_common_name(report: Dict[str, Any]) -> None:
    report["npm_install"]["program_report"]["public_names"].remove("verify_invisible_reputation_presentation")

  def give_the_javascript_report_an_extra_name(report: Dict[str, Any]) -> None:
    report["npm_install"]["program_report"]["public_names"].append("a_name_that_only_javascript_exports")

  def add_an_option_without_a_default(report: Dict[str, Any]) -> None:
    report["python_install"]["program_report"]["verify_scoped_nickname_presentation"]["names_without_a_default"].append("an_extra_required_option")

  def drop_the_keyword_only_marker(report: Dict[str, Any]) -> None:
    report["python_install"]["program_report"]["verify_scoped_nickname_presentation"]["all_keyword_only"] = False

  def change_a_result_field(report: Dict[str, Any]) -> None:
    report["npm_install"]["program_report"]["verify_scoped_nickname_presentation"]["keys_of_a_refusal"] = ["is_valid", "reason"]

  def make_a_name_not_resolve(report: Dict[str, Any]) -> None:
    report["python_install"]["program_report"]["public_names_that_did_not_resolve"] = [{"name": "trust_signed_list_root", "error": "ModuleNotFoundError: planted"}]

  def plant_a_python_side_effect(report: Dict[str, Any]) -> None:
    report["python_install"]["program_report"]["side_effects_seen_while_importing"] = ["open for writing: 'planted.txt'"]

  def plant_a_javascript_side_effect(report: Dict[str, Any]) -> None:
    report["npm_install"]["program_report"]["side_effects_seen_while_importing"] = ["fs.writeFileSync"]

  if run.first_report.get("npm_install") is not None:
    for damage_name, edit, fragment in (
        ("a Python package that lacks a name of the repository", make_the_report_say_that_a_python_name_is_missing, "the installed Python package exports"),
        ("an npm package that lacks a name that Python has", make_the_javascript_report_miss_a_common_name, "the installed npm package exports"),
        ("an npm package with a name that Python lacks", give_the_javascript_report_an_extra_name, "the installed npm package exports"),
        ("a result of a refusal with other keys", change_a_result_field, "the contract says"),
        ("an npm side effect at import", plant_a_javascript_side_effect, "a side effect while importing the installed npm package")):
      expect_a_refusal(refusals, damage_name, check_5_the_entry_points_or_raise, with_a_report(run, edit), fragment)
  for damage_name, edit, fragment in (
      ("an extra option without a default", add_an_option_without_a_default, "without a default are"),
      ("options that are not keyword-only", drop_the_keyword_only_marker, "keyword-only"),
      ("a name that does not resolve", make_a_name_not_resolve, "did not resolve"),
      ("a Python side effect at import", plant_a_python_side_effect, "a side effect while importing the installed Python package")):
    expect_a_refusal(refusals, damage_name, check_5_the_entry_points_or_raise, with_a_report(run, edit), fragment)
  # ---- check 3 and 4: reports that show a problem
  def plant_a_mismatch(report: Dict[str, Any]) -> None:
    report["python_install"]["program_report"]["vector_files"][VECTOR_FILES_THAT_THE_INSTALLED_PROGRAMS_RUN[0]]["mismatches"] = [{"sequence": "s", "case": "a planted case", "members_that_differ": ["is_valid"]}]

  def put_the_repository_on_the_path(report: Dict[str, Any]) -> None:
    report["python_install"]["program_report"]["entries_of_sys_path_that_look_like_the_repository"] = ["/the/repository"]

  def import_from_outside_site_packages(report: Dict[str, Any]) -> None:
    report["python_install"]["program_report"]["package_was_imported_from_a_site_packages_directory"] = False

  def run_one_case_less(report: Dict[str, Any]) -> None:
    report["python_install"]["program_report"]["vector_files"][VECTOR_FILES_THAT_THE_INSTALLED_PROGRAMS_RUN[1]]["cases_run"] -= 1

  def lose_the_parameters_directory(report: Dict[str, Any]) -> None:
    report["python_install"]["program_report"]["directories_found_inside_the_package"]["_parameters"] = False

  def leave_a_file_in_the_working_directory(report: Dict[str, Any]) -> None:
    report["python_install"]["program_report"]["working_directory_is_empty_at_the_end"] = False

  def fail_to_import_a_module(report: Dict[str, Any]) -> None:
    report["python_install"]["program_report"]["modules_that_failed_to_import"] = [{"module": "airs_zero_knowledge_privacy_recipes.core.planted", "error": "ImportError: planted"}]

  def load_one_recipe_module_less(report: Dict[str, Any]) -> None:
    report["python_install"]["program_report"]["recipe_modules_loaded"].pop()

  number_of_python_modules_that_the_real_program_imported = len(run.first_report["python_install"]["program_report"]["modules_imported"])

  def import_one_module_less(report: Dict[str, Any]) -> None:
    report["python_install"]["program_report"]["modules_imported"].pop()

  def import_a_module_that_the_wheel_lacks(report: Dict[str, Any]) -> None:
    report["python_install"]["program_report"]["modules_imported"].append("airs_zero_knowledge_privacy_recipes.a_module_that_the_wheel_does_not_hold")

  def import_a_module_twice(report: Dict[str, Any]) -> None:
    modules = report["python_install"]["program_report"]["modules_imported"]
    modules.append(modules[0])

  for damage_name, edit, fragment in (
      ("a Python install with a case whose verdict differs from the vector file", plant_a_mismatch, "mismatches with the verdicts"),
      ("a Python install that sees the repository on sys.path", put_the_repository_on_the_path, "is on sys.path"),
      ("a Python install that imports from outside site-packages", import_from_outside_site_packages, "not imported from a site-packages directory"),
      ("a Python install that ran one case less than the vector file holds", run_one_case_less, "the vector file holds"),
      ("a Python install that cannot find its own parameters", lose_the_parameters_directory, "finds no _parameters directory"),
      ("a Python install whose program wrote into its directory", leave_a_file_in_the_working_directory, "wrote into its working directory"),
      ("a Python install with a module that does not import", fail_to_import_a_module, "modules that failed to import"),
      ("a Python install that loaded one recipe module less", load_one_recipe_module_less, "recipe modules that the program loaded differ"),
      ("a Python install that imported one module less than the wheel holds", import_one_module_less,
       f"are not the modules that the wheel holds (imported {number_of_python_modules_that_the_real_program_imported - 1} modules, the archive holds {number_of_python_modules_that_the_real_program_imported}; only in the archive:"),
      ("a Python install that imported a module that the wheel does not hold", import_a_module_that_the_wheel_lacks, "only imported: ['airs_zero_knowledge_privacy_recipes.a_module_that_the_wheel_does_not_hold']"),
      ("a Python install that imported a module twice", import_a_module_twice, "repeated: 1")):
    expect_a_refusal(refusals, damage_name, check_3_the_python_install_alone_or_raise, with_a_report(run, edit), fragment)
  if run.first_report.get("npm_install") is not None:
    def plant_a_javascript_mismatch(report: Dict[str, Any]) -> None:
      report["npm_install"]["program_report"]["vector_files"][VECTOR_FILES_THAT_THE_INSTALLED_PROGRAMS_RUN[2]]["mismatches"] = [{"sequence": "s", "case": "a planted case", "members_that_differ": ["is_valid"]}]

    def make_the_languages_disagree(report: Dict[str, Any]) -> None:
      report["npm_install"]["program_report"]["vector_files"][VECTOR_FILES_THAT_THE_INSTALLED_PROGRAMS_RUN[0]]["distinct_reasons_for_rejection"].append("a_reason_that_only_javascript_gives")

    def import_from_outside_the_project(report: Dict[str, Any]) -> None:
      report["npm_install"]["program_report"]["package_was_imported_from_the_node_modules_of_this_project"] = False

    def change_the_project_directory(report: Dict[str, Any]) -> None:
      report["npm_install"]["program_report"]["project_directory_entries_at_the_end"].append("written.txt")

    def import_no_module_of_the_library(report: Dict[str, Any]) -> None:
      report["npm_install"]["program_report"]["modules_imported"] = [name for name in report["npm_install"]["program_report"]["modules_imported"] if not name.startswith("javascript/src/")]

    def import_a_recipe_module_less(report: Dict[str, Any]) -> None:
      modules = report["npm_install"]["program_report"]["modules_imported"]
      modules.remove(next(name for name in modules if name.startswith("recipes/")))

    def import_a_module_that_the_tarball_lacks(report: Dict[str, Any]) -> None:
      report["npm_install"]["program_report"]["modules_imported"].append("javascript/src/a_module_that_the_tarball_does_not_hold.mjs")

    names_of_the_modules_that_the_real_npm_program_imported = run.first_report["npm_install"]["program_report"]["modules_imported"]
    number_of_modules_that_the_real_npm_program_imported = len(names_of_the_modules_that_the_real_npm_program_imported)
    number_of_those_that_are_not_modules_of_the_library = len([name for name in names_of_the_modules_that_the_real_npm_program_imported if not name.startswith("javascript/src/")])
    for damage_name, edit, fragment in (
        ("an npm install that imported no module of the library", import_no_module_of_the_library,
         f"are not the modules that the tarball holds (imported {number_of_those_that_are_not_modules_of_the_library} modules, the archive holds {number_of_modules_that_the_real_npm_program_imported}; only in the archive: ['javascript/src/"),
        ("an npm install that imported one recipe module less", import_a_recipe_module_less,
         f"imported {number_of_modules_that_the_real_npm_program_imported - 1} modules, the archive holds {number_of_modules_that_the_real_npm_program_imported}"),
        ("an npm install that imported a module that the tarball does not hold", import_a_module_that_the_tarball_lacks, "only imported: ['javascript/src/a_module_that_the_tarball_does_not_hold.mjs']"),
        ("an npm install with a case whose verdict differs from the vector file", plant_a_javascript_mismatch, "mismatches with the verdicts"),
        ("two installs that give different reasons for rejection", make_the_languages_disagree, "the two installs differ in distinct_reasons_for_rejection"),
        ("an npm install that imports from outside the project", import_from_outside_the_project, "not imported from the node_modules"),
        ("an npm install whose program changed the project directory", change_the_project_directory, "changed the entries of the project directory")):
      expect_a_refusal(refusals, damage_name, check_4_the_npm_install_alone_or_raise, with_a_report(run, edit), fragment)
  # ---- check 6: a second build that differs
  expect_a_refusal(refusals, "a second wheel with a changed library file", check_6_reproducibility_or_raise,
                   make_a_run_whose_second_wheel_is_damaged(run, next_directory("second wheel changed file"), replace_members={a_library_file: b"# another build\n"}), "differ between the two builds")
  expect_a_refusal(refusals, "a second wheel with a file less", check_6_reproducibility_or_raise,
                   make_a_run_whose_second_wheel_is_damaged(run, next_directory("second wheel file less"), drop_members=[a_recipe_file]), "hold different members")
  # ---- check 7: a secret in an archive
  expect_a_refusal(refusals, "a wheel that holds a private key block", check_7_no_secret_or_raise,
                   make_a_run_whose_first_wheel_is_damaged(run, next_directory("wheel with a private key"), add_members={secret_member_name: make_the_text_of_a_secret_that_is_not_in_this_file()}), "private_key_block")
  expect_a_refusal(refusals, "a tarball that holds a private key block", check_7_no_secret_or_raise,
                   make_a_run_whose_first_tarball_is_damaged(run, next_directory("tarball with a private key"), add_members={"vectors/zz_a_file_that_holds_a_secret.txt": make_the_text_of_a_secret_that_is_not_in_this_file()}), "private_key_block")
  expect_a_refusal(refusals, "a wheel that names the home directory of this machine", check_7_no_secret_or_raise,
                   make_a_run_whose_first_wheel_is_damaged(run, next_directory("wheel with the home directory"), add_members={f"{prefix}/_vectors/zz_a_note.txt": (str(Path.home()) + "/Downloads/notes\n").encode("utf-8")}), "home_or_project_directory_of_this_machine")
  # ---- the functions of the build tool, called with planted inputs (part 3 above)
  run_the_controls_of_the_functions_of_the_build_tool_or_raise(run, evidence)
  # ---- the readers and the oracles of the helpers, called with planted archives and planted trees (part 4 above)
  run_the_controls_of_the_readers_and_the_oracles_of_the_helpers_or_raise(run, evidence)
  run_the_controls_of_the_rewriters_of_the_helpers_or_raise(run, evidence)
  # ---- the functions of the program that runs in the installed wheel, called with planted inputs in a child process (part 5 above)
  run_the_controls_of_the_functions_of_the_installed_python_program_or_raise(run, evidence)
  # ---- the two real installs of a package whose import writes a file (the wheel also holds the planted modules of part 2 above)
  program_on_the_damaged_wheel = run_a_program_in_a_new_environment_with_a_package_that_writes_a_file_when_imported(run, "python", scratch / "install_of_a_wheel_that_writes_a_file")
  require(any("open for writing" in effect and "written_when_this_module_was_imported.txt" in effect for effect in program_on_the_damaged_wheel.get("side_effects_seen_while_importing", [])),
          f"the Python program did not see the file that the damaged wheel writes at import: {program_on_the_damaged_wheel.get('side_effects_seen_while_importing')}")
  evidence["check_8_what_the_program_showed_on_the_wheel_with_the_planted_modules"] = check_the_report_of_the_program_on_the_planted_wheel_or_raise(program_on_the_damaged_wheel, run.first_report["python_install"]["program_report"])
  expect_a_refusal(refusals, "a REAL install of a wheel whose import writes a file", check_5_the_entry_points_or_raise,
                   with_a_report(run, lambda report: report["python_install"]["program_report"].update({"side_effects_seen_while_importing": program_on_the_damaged_wheel["side_effects_seen_while_importing"]})), "a side effect while importing the installed Python package")
  if run.first_report.get("npm_install") is not None:
    program_on_the_damaged_tarball = run_a_program_in_a_new_environment_with_a_package_that_writes_a_file_when_imported(run, "javascript", scratch / "install_of_a_tarball_that_writes_a_file")
    require(any("writeFileSync" in effect for effect in program_on_the_damaged_tarball.get("side_effects_seen_while_importing", [])), f"the JavaScript program did not see the file that the damaged tarball writes at import: {program_on_the_damaged_tarball.get('side_effects_seen_while_importing')}")
    expect_a_refusal(refusals, "a REAL install of a tarball whose import writes a file", check_5_the_entry_points_or_raise,
                     with_a_report(run, lambda report: report["npm_install"]["program_report"].update({"side_effects_seen_while_importing": program_on_the_damaged_tarball["side_effects_seen_while_importing"]})), "a side effect while importing the installed npm package")
  # ---- the real run still passes every check that the damages above were made against
  for check_function in (check_1_the_metadata_of_the_built_files_or_raise, check_2_the_contents_or_raise, check_3_the_python_install_alone_or_raise, check_5_the_entry_points_or_raise, check_6_reproducibility_or_raise, check_7_no_secret_or_raise):
    check_function(run, {})
  if run.first_report.get("npm_install") is not None:
    check_4_the_npm_install_alone_or_raise(run, {})
  checks_named = sorted({refusal["refused_by"] for refusal in refusals})
  evidence["check_8_planted_damage_refused"] = refusals
  evidence["check_8_checks_that_refused_something"] = checks_named
  numbers_of_the_checks_that_refused_something = sorted({int(name.split("_")[1]) for name in checks_named})
  require(numbers_of_the_checks_that_refused_something == [1, 2, 3, 4, 5, 6, 7], f"every one of checks 1 to 7 must refuse at least one planted damage, but the checks that refused something are {numbers_of_the_checks_that_refused_something}")
  print(f"      {len(refusals)} planted damages refused, each by the check named; checks {numbers_of_the_checks_that_refused_something} each refused at least one, among them two REAL installs of a package whose import writes a file; the real packages pass every check")
  statements_of_the_in_process_controls = {key[len("check_8_controls_of_"):]: len(value) for key, value in evidence.items() if key.startswith("check_8_controls_of_")}
  require(len(statements_of_the_in_process_controls) == 4 and all(count > 0 for count in statements_of_the_in_process_controls.values()),
          f"check 8 must run the four groups of controls of functions (the build tool, the readers and oracles of the helpers, the rewriters of the helpers, the program of the installed wheel), and each must state something: {statements_of_the_in_process_controls}")
  print(f"      controls of the build tool's, the helpers' and the installed program's own functions, called with planted inputs and fake programs: {sum(statements_of_the_in_process_controls.values())} statements ({statements_of_the_in_process_controls}); "
        f"{len(PLANTED_PYTHON_MODULES_THAT_EACH_MAKE_ONE_SIDE_EFFECT_WHEN_IMPORTED)} planted modules, one per kind of side effect, in a real install")


# ================================================================================================================================================ the list of the checks

def make_a_check(number: int, label: str, check_function: Callable[[TheRun, Dict[str, Any]], None]) -> Callable[[Dict[str, Any]], None]:
  def run_one_check(evidence: Dict[str, Any]) -> None:
    print(f"[{number}/8] {label} ...")
    check_function(get_the_run(), evidence)
    print("      PASS")
  run_one_check.__name__ = "run_check_" + str(number)
  return run_one_check


NUMBER_OF_CHECKS = 8
CHECKS = [
  ("the metadata of the built files", make_a_check(1, "METADATA read from the BUILT files: name, version, licence, description, keywords, URL, ranges, pins, extras", check_1_the_metadata_of_the_built_files_or_raise)),
  ("the contents", make_a_check(2, "CONTENTS: exactly the files that the rules say, each equal to its file of the export; no proving key, bytecode or link; RECORD and SOURCES.txt both ways; sizes", check_2_the_contents_or_raise)),
  ("the Python install alone", make_a_check(3, "THE PYTHON INSTALL, ALONE: a new environment, --no-index, an empty directory, every case of the vectors of R1, R2 and R8", check_3_the_python_install_alone_or_raise)),
  ("the npm install alone", make_a_check(4, "THE npm INSTALL, ALONE: a new project, --ignore-scripts, the same verdicts through the exports entry (skipped, never passed, when npm cannot get the dependencies)", check_4_the_npm_install_alone_or_raise)),
  ("the entry points", make_a_check(5, "THE ENTRY POINTS: the names, RC-07, no side effect at import, no warning that is not named", check_5_the_entry_points_or_raise)),
  ("reproducibility", make_a_check(6, "REPRODUCIBILITY: two builds from two exports give the same members and hashes", check_6_reproducibility_or_raise)),
  ("no secret", make_a_check(7, "NO SECRET: the scanner of the release tool and the directories of this machine", check_7_no_secret_or_raise)),
  ("negative controls", make_a_check(8, "NEGATIVE CONTROLS: planted damage is refused by the check named, among it two real installs of a package that writes a file when imported", run_the_negative_controls_or_raise))]
if len(CHECKS) != NUMBER_OF_CHECKS:
  raise AssertionError("NUMBER_OF_CHECKS must be the number of checks in CHECKS")


def keep_the_archives_of_the_first_build_for_the_human(run: TheRun) -> None:
  destination = PROJECT_ROOT / "build" / "packages"
  if destination.exists():
    shutil.rmtree(destination)
  (destination / "dist").mkdir(parents=True)
  for path in sorted((run.directory_of_the_first_run / "dist").glob("*")):
    shutil.copyfile(path, destination / "dist" / path.name)
  shutil.copyfile(run.temporary_root / "first_report.json", destination / "packages_report.json")


def main() -> None:
  started_at = time.monotonic()
  print("=== Phase 8 gate C8.3: THE TWO PACKAGES BUILD AND WORK WHEN INSTALLED ALONE ===")
  evidence: Dict[str, Any] = {"written_by_gate": Path(__file__).name, "python": sys.version.split()[0], "checks_skipped": []}
  try:
    for description, check in CHECKS:
      try:
        check(evidence)
      except CheckIsSkipped as skipped:
        print(f"      SKIPPED: {skipped}")
        evidence["checks_skipped"].append({"check": description, "reason": str(skipped)})
    run = get_the_run()
    evidence["archives"] = {archive.label: {"file": archive.file_name, "bytes": archive.size_in_bytes, "sha256": archive.sha256_hexadecimal} for archive in (run.first.wheel, run.first.source_distribution, run.first.npm_tarball)}
    evidence["export_kind"] = run.first_report.get("export", {}).get("kind")
    evidence["tool_seconds_of_the_first_run"] = run.first_report.get("seconds")
    evidence["gate_seconds"] = round(time.monotonic() - started_at, 1)
    evidence["all_eight_checks_ran_and_passed"] = not evidence["checks_skipped"]
    toolchain.write_evidence_json("phase_c8_3_packages", evidence)
    keep_the_archives_of_the_first_build_for_the_human(run)
  finally:
    remove_the_temporary_files_of_the_run()
  print()
  if evidence["checks_skipped"]:
    print(f"=== NOT ALL CHECKS RAN ({NUMBER_OF_CHECKS - len(evidence['checks_skipped'])} of {NUMBER_OF_CHECKS} passed; SKIPPED: {', '.join(entry['check'] for entry in evidence['checks_skipped'])}; a skip is not a pass) ===")
    sys.exit(3)
  print(f"=== ALL PHASE 8 PACKAGE (C8.3) CHECKS PASS === ({evidence['gate_seconds']} s)")


if __name__ == "__main__":
  main()
