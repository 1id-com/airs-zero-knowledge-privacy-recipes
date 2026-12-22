"""Phase 8 gate C8.7 THE DEPENDENCY LICENCE REPORT (contract row RC-18 "Licence is GPL-3.0-only and every dependency licence is compatible."; DECISIONS F64 and F80). Fast: a few small program runs.

RUN PRECONDITIONS: DEPENDENCIES.lock.json, package.json, package-lock.json, pyproject.toml, requirements-dev.txt, circuits/third_party/MANIFEST.json, recipes/*/LINKED_LIBRARIES.json, the committed report
(docs/DEPENDENCY_LICENCE_REPORT.json and .md), and an interpreter that has `packaging` and `tomllib` (Python 3.10 or later: this interpreter, or .venv312/bin/python when this gate runs under 3.9).
No network. The contract file (draft-drake-agent-identity-privacy-00_REPO_CONTRACT.md, beside the repository) is compared when it is found and is not needed.

Components under test: tools/write_the_dependency_licence_report.py and the two files it writes. CHECKS 1 TO 3 JUDGE THE REPORT THAT THE TOOL WRITES NOW (a fresh run into a temporary directory),
not the committed file, so that a defective tool is judged by the oracles below; check 4 says that the committed files are what the tool writes (the same bytes, twice). WHAT THE REPORT IS: the contract's evidence for RC-18 is "Dependency licence report. See section 5", and
this repository cannot truthfully say that every dependency licence is compatible: the JavaScript library imports snarkjs (GPL-3.0) at run time, the circuits are built from circomlib templates (GPL-3.0) and
two data files hold values taken from circomlibjs (GPL-3.0). So the report is an honest REPORT: every package with the licence that it DECLARES, what it is used for, what this repository's own files do
with each copyleft and unknown one, and, in plain words, that the sentence of RC-18 is NOT MET as it stands. It chooses no licence, calls no combination of licences compatible and is not legal advice: the
licence is the human's decision (D-3, F-Q4).

Independent oracles (none of them is the tool's own code or the text under test):
  (a) the contents of the lock file (the tool's input) against package-lock.json (npm's own record: the `dev` flag of each entry gives the set of run-time packages) and against the live environment
      (a SECOND READING of the METADATA files with another program: tools/second_reading_of_the_installed_python_requirements_for_gate_c8_7.py, which also reads pyproject.toml with tomllib and applies
      the markers of requirements-dev.txt);
  (b) a table of the licence texts that the lock file holds, typed below WITH their categories (a text that is not in the table fails the gate: nobody has judged it), and the typed sets of the run-time
      packages (npm 24, Python 14) and of the copyleft packages (14);
  (c) the gate's own scans of the files: the library files that import each package (a different algorithm from the tool's), the circomlib include lines of the circuits, the files with a licence header
      line, the `spec/` files whose text says that values were copied or read from circomlib, the licence files of the vendored circuits, the README files (icons);
  (d) the contract file when it is found: the RC-18 row and the three options of section 5.

Checks (all GATED, in this order):
  1. EVERY PACKAGE, ITS CATEGORY AND ITS USE: the npm packages of the report are those of the lock file, the Python packages of both environments are those of the lock file (and those of the live
     environment for Python 3.12); every declared text is in the typed table and has its category; the npm USE (runtime of the npm package or development and build only) equals the answer that
     package-lock.json gives with its `dev` flags and the typed 24; the Python USE (runtime, optional extra, development) equals the second reading and the typed sets; Python 3.9 takes its use by name.
  2. THE COPYLEFT AND THE UNKNOWN, AND WHAT THIS REPOSITORY DOES WITH THEM: the copyleft list is the packages whose declared text names a copyleft licence (and is the lock file's own list of 14); the
     unknown list is the packages that declare nothing; each typed statement (snarkjs, circom2, circomlib, circomlibjs) has its words and evidence that this gate looks up itself in the files; the
     library files that import each package are those that the gate's own scan finds; the circomlib includes, the two data files that say they hold circomlib values, the vendored circuits (with their
     licence files read here) and the linked libraries are those that the gate finds.
  3. THE CONTRACT SENTENCE IS NOT CLAIMED: RC-18 is stated as written and as NOT MET with its reasons, the three options of section 5 are quoted, the word "compatible" appears only inside the quoted
     sentence, "not legal advice" is said; the repository's own licence is the draft's (package.json and pyproject.toml agree), a LICENSE file is reported as present only when it is and it holds the unmodified text of the GNU General Public License, version 3 (the SHA-256 of that text is typed here), no file of the
     repository's own code carries another licence identifier, no icon needs a notice; the lock file is current (every pin of requirements-dev.txt and pyproject.toml is in it, every package of the lock
     file is in package-lock.json).
  4. THE REPORT IS MADE AGAIN BYTE FOR BYTE: the tool's own `--check` run says the files are identical, two fresh runs give the same bytes as the committed files, the lock file's SHA-256 and the hashes of
     the inputs are those that this gate computes, and every table of the Markdown file says what the JSON file says.
  5. THE TOOL ON DAMAGED INPUTS: in a copy of the inputs with one planted defect, the tool never accepts silently: an unrecognised licence is listed as unknown, a copyleft alternative is listed, a package
     that becomes a run-time dependency is reported as one, a linked library with an unrecognised licence is listed as unknown, a typed statement that is no longer true stops the report, two licences
     that disagree stop it, a LICENSE file, a licence header and an icon change the report; `--check` exits 0 for the files that the tool writes and exits 1, naming exactly the file that differs, for a
     letter changed or a file missing, and writes nothing. The classification of declared texts is tried on fifteen typed cases, and the gate's own oracle of the npm flags on a typed lock file (a `devOptional` entry, a nested one, an alias).
  6. NEGATIVE CONTROLS: twenty-eight planted damages to the report, the lock file, the READMEs and the committed texts are each refused by the check named, for the reason named; the real files pass.

The checks are listed in CHECKS, which is how the mutation meta-test (tools/mutation_checks_of_the_phase_8_gates.py) runs them against private copies of the files with one planted defect each.

Artifact: evidence/phase_c8_7_dependency_licence_report.json
Approximate runtime: 7 seconds.
"""
from __future__ import annotations

import copy
import dataclasses
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "tools"))
import dev_toolchain as toolchain  # noqa: E402
import write_the_dependency_licence_report as report_tool  # noqa: E402

RELATIVE_PATH_OF_THE_JSON_REPORT = "docs/DEPENDENCY_LICENCE_REPORT.json"
RELATIVE_PATH_OF_THE_MARKDOWN_REPORT = "docs/DEPENDENCY_LICENCE_REPORT.md"
FILE_NAME_OF_THE_JSON_REPORT = "DEPENDENCY_LICENCE_REPORT.json"
FILE_NAME_OF_THE_MARKDOWN_REPORT = "DEPENDENCY_LICENCE_REPORT.md"
RELATIVE_PATH_OF_THE_TOOL = "tools/write_the_dependency_licence_report.py"
RELATIVE_PATH_OF_THE_SECOND_READING_SCRIPT = "tools/second_reading_of_the_installed_python_requirements_for_gate_c8_7.py"
FORMAT_NAME_THAT_THE_REPORT_MUST_HAVE = "airs-zkpr-dependency-licence-report-v1"
SENTENCE_OF_CONTRACT_ROW_RC_18 = "Licence is GPL-3.0-only and every dependency licence is compatible."
OPTIONS_OF_SECTION_5_OF_THE_CONTRACT = (
    "(a) accept GPL-3.0 for the repository and change the draft;",
    "(b) find or write a permissively licensed verifier and keep circom/snarkjs as build-time tools only (needs a legal check that the compiled circuits are not encumbered);",
    "(c) choose another toolchain.")
FILE_NAME_OF_THE_CONTRACT = "draft-drake-agent-identity-privacy-00_REPO_CONTRACT.md"
LICENCE_THAT_THE_DRAFT_STATES = "GPL-3.0-only"
SHA256_OF_THE_TEXT_OF_THE_GNU_GENERAL_PUBLIC_LICENSE_VERSION_3_THAT_THE_FREE_SOFTWARE_FOUNDATION_PUBLISHES = "3972dc9744f6499f0f9b2dbf76696f2ae7ad8af9b23dde66d6af86c9dfb36986"  # https://www.gnu.org/licenses/gpl-3.0.txt, 35149 bytes, read on 2026-12-20
SPDX_MARKER_THAT_A_LICENCE_HEADER_LINE_HOLDS = "SPDX-" + "License-Identifier"  # joined here so that this file does not hold a header line of its own
INPUT_FILES_THAT_ARE_HASHED_INTO_THE_REPORT = ("DEPENDENCIES.lock.json", "package.json", "package-lock.json", "pyproject.toml", "requirements-dev.txt", "circuits/third_party/MANIFEST.json")
DIRECTORIES_OF_THE_REPOSITORYS_OWN_CODE_THAT_ARE_SCANNED_FOR_LICENCE_HEADERS = ("python", "javascript/src", "recipes", "tools", "gates", "circuits/shared", "circuits/generated", "circuits/level_b")
DIRECTORIES_OF_THE_LIBRARY_FILES_THAT_ARE_SHIPPED = ("python", "javascript/src", "recipes")
SUFFIXES_OF_THE_SOURCE_FILES_THAT_ARE_SCANNED = (".py", ".mjs", ".js", ".circom")

# What each declared licence text that the lock file holds is: typed here from the texts (read by a person), never computed from the tool's classifier.
CATEGORY_THAT_EACH_DECLARED_LICENCE_TEXT_MUST_HAVE = {
    "Apache-2.0": "permissive", "Apache-2.0 OR BSD-2-Clause": "permissive", "Apache-2.0 OR BSD-3-Clause": "permissive", "BSD-2-Clause": "permissive", "BSD-3-Clause": "permissive",
    "GPL-3.0": "copyleft", "ISC": "permissive", "License :: OSI Approved :: MIT License": "permissive", "MIT": "permissive", "MIT-0": "permissive", "PSF-2.0": "permissive",
    "UNKNOWN": "unknown_or_unrecognised"}
# The npm packages that npm itself says are reachable from the `dependencies` of package.json (the entries of package-lock.json without a `dev` flag), by name.
EXPECTED_NAMES_OF_THE_NPM_PACKAGES_AT_RUN_TIME = frozenset({
    "@iden3/bigarray", "@iden3/binfileutils", "@noble/hashes", "async", "balanced-match", "bfj", "brace-expansion", "check-types", "circom_runtime", "ejs", "fastfile", "ffjavascript", "filelist",
    "hoopy", "jake", "logplease", "minimatch", "picocolors", "r1csfile", "snarkjs", "tryer", "wasmbuilder", "wasmcurves", "web-worker"})
EXPECTED_COPYLEFT_NPM_PACKAGES = frozenset({
    ("@iden3/bigarray", "0.0.2"), ("@iden3/binfileutils", "0.0.13"), ("circom2", "0.2.23"), ("circomlib", "2.0.5"), ("circomlibjs", "0.1.7"), ("fastfile", "0.0.21"), ("ffjavascript", "0.2.63"),
    ("ffjavascript", "0.4.0"), ("r1csfile", "0.0.49"), ("snarkjs", "0.8.0"), ("wasmbuilder", "0.0.16"), ("wasmbuilder", "0.0.17"), ("wasmcurves", "0.2.2"), ("wasmcurves", "0.3.0")})
EXPECTED_PYTHON_RUNTIME_NAMES = frozenset({
    "annotated-types", "cffi", "cryptography", "cytoolz", "eth-hash", "eth-typing", "eth-utils", "py-ecc", "pycparser", "pydantic", "pydantic-core", "toolz", "typing-extensions", "typing-inspection"})
EXPECTED_PYTHON_NAMES_OF_THE_EXTRAS = {"anoncreds": frozenset({"anoncreds"}), "oneid": frozenset({"oneid"})}
EXPECTED_PYTHON_NAMES_THAT_ARE_FOR_DEVELOPMENT_AND_BUILD_ONLY_IN_PYTHON_3_12 = frozenset({"build", "packaging", "pip", "pyproject-hooks", "pyyaml", "setuptools"})
USE_TEXT_OF_THE_NPM_RUN_TIME_PACKAGES = "runtime of the npm package"
USE_TEXT_OF_THE_PYTHON_RUN_TIME_PACKAGES = "runtime of the Python package"
USE_TEXT_OF_THE_DEVELOPMENT_AND_BUILD_PACKAGES = "development and build only"

# What the repository's own files do with the four npm packages that the licence decision is about: the words that the sentence must hold, and the evidence (file, text that appears in it) that THIS gate
# looks up itself. `expected_library_files_that_import_it` is what the gate's own scan must find (and the report must say).
TYPED_FACTS_ABOUT_THE_FOUR_NPM_PACKAGES = {
    "snarkjs": {"words": ("IMPORTED AT RUN TIME", "STARTED AS A CHILD PROGRAM"), "expected_library_files_that_import_it": ["javascript/src/engines/snarkjs_groth16_engines.mjs"],
                "evidence": (("javascript/src/engines/snarkjs_groth16_engines.mjs", 'import("snarkjs")'),
                             ("python/airs_zero_knowledge_privacy_recipes/proving/node_worker/groth16_prover_worker_for_python.mjs", "snarkjs = await import(pathToFileURL(snarkjs_entry_point).href)"),
                             ("python/airs_zero_knowledge_privacy_recipes/proving/groth16_prover_through_a_local_node_snarkjs_worker.py", "subprocess.Popen(command"),
                             ("package.json", '"snarkjs"'))},
    "circom2": {"words": ("BUILD-TIME TOOL",), "expected_library_files_that_import_it": [], "evidence": (("tools/dev_toolchain.py", 'CIRCOM2_COMMAND_LINE_SCRIPT = (PROJECT_ROOT / "node_modules" / ".bin" / "circom2")'),)},
    "circomlib": {"words": ("CIRCUIT TEMPLATES",), "expected_library_files_that_import_it": [],
                  "evidence": (("circuits/shared/airs_scoped_nickname_from_list_membership.circom", 'include "circomlib/circuits/poseidon.circom"'), ("package.json", '"circomlib"'))},
    "circomlibjs": {"words": ("TEST ORACLE ONLY",), "expected_library_files_that_import_it": [],
                    "evidence": (("tools/node_oracle_circomlibjs_and_circuit_witnesses.mjs", 'from "circomlibjs"'), ("package.json", '"circomlibjs"'))},
}
EXPECTED_SPEC_FILES_THAT_SAY_VALUES_WERE_TAKEN_FROM_CIRCOMLIB = ("spec/bn254_scalar_field_and_baby_jubjub_constants.json", "spec/poseidon_bn254_parameters.json")
EXPECTED_DATA_FILES_WITH_VALUES_TAKEN_FROM_CIRCOMLIBJS = ("spec/bn254_scalar_field_and_baby_jubjub_constants.json", "spec/poseidon_bn254_round_constants_and_mds_matrices_from_circomlibjs_0_1_7.json")
# The vendored circuits: what the licence file of each, read here, must say, and what the report must carry as the licence name.
EXPECTED_LICENCE_FACTS_OF_THE_VENDORED_CIRCUITS = {
    "circom-ecdsa-p256": {"report_licence_name_starts_with": "GNU General Public License version 3", "licence_file_holds": "GNU GENERAL PUBLIC LICENSE"},
    "zk-email-verify": {"report_licence_name_starts_with": "MIT", "licence_file_holds": "MIT License"}}
EXPECTED_HEADINGS_OF_THE_MARKDOWN_FILE_IN_ORDER = (
    "# Dependency licence report", "## Contract row RC-18", "## Packages that declare a copyleft licence", "## Packages whose licence is unknown or not recognised", "## Vendored circuit sources (compiled into the Level B circuits)",
    "## Circuit sources of this repository that include templates of circomlib", "## Data files of this repository that state that their values were taken from a copyleft package",
    "## Linked libraries of the compositions (R9 to R15)", "## Python packages (environment of Python 3.12)", "## Python packages (environment of Python 3.9)", "## npm packages", "## Data files and icons")

# The declared texts of the classification, tried one by one against the function of the tool: (text, category, how the tokens are joined).
TYPED_CASES_OF_THE_CLASSIFICATION = (
    ("MIT", "permissive", "single"), ("(MIT OR CC0-1.0)", "permissive", "OR"), ("GPL-3.0", "copyleft", "single"), ("LGPL-2.1-or-later", "copyleft", "single"),
    ("MIT OR GPL-3.0", "permissive_by_a_choice_of_alternatives", "OR"), ("GPL-3.0 AND MIT", "copyleft", "AND"), ("MIT AND ISC", "permissive", "AND"), ("", "unknown_or_unrecognised", "none"),
    ("UNKNOWN", "unknown_or_unrecognised", "none"), ("WTFPL", "unknown_or_unrecognised", "single"), ("(MIT AND ISC) OR GPL-3.0", "unknown_or_unrecognised", "mixed"),
    ("License :: OSI Approved :: MIT License", "permissive", "single"), ("License :: OSI Approved :: GNU General Public License v3 (GPLv3)", "copyleft", "none"),
    ("License :: Other/Proprietary License", "unknown_or_unrecognised", "none"), ("Apache-2.0 OR BSD-3-Clause", "permissive", "OR"))


def require(condition: bool, message: str) -> None:
  if not condition:
    raise AssertionError(message)


def canonical_python_name(name: str) -> str:
  return re.sub(r"[-_.]+", "-", name).lower()


# ================================================================================================================================================ reading the view

@dataclasses.dataclass(frozen=True)
class View:
  """Everything that the checks read; the negative controls change one part of it."""
  report: Dict[str, Any]
  report_json_text: str
  report_markdown_text: str
  fresh_json_text: str
  fresh_markdown_text: str
  second_fresh_json_text: str
  second_fresh_markdown_text: str
  exit_code_of_the_check_run: int
  lock: Dict[str, Any]
  sha256_of_the_lock_file: str
  package_json: Dict[str, Any]
  package_lock: Dict[str, Any]
  pyproject_text: str
  third_party_manifest: Dict[str, Any]
  linked_libraries_documents: Dict[str, Any]
  sha256_of_each_input_file_computed_here: Dict[str, str]
  readme_texts: Dict[str, str]
  names_at_the_project_root: Tuple[str, ...]
  sha256_of_the_file_named_license_at_the_project_root: Optional[str]
  library_texts_by_path: Dict[str, str]
  files_with_a_licence_header_line: Tuple[str, ...]
  circomlib_includes_found_here: Dict[str, List[str]]
  spec_files_whose_text_says_values_were_taken_from_circomlib: Tuple[str, ...]
  spec_files_with_circomlib_in_their_names: Tuple[str, ...]
  second_reading: Dict[str, Any]
  contract_text: Optional[str]


def run_a_program(arguments: Sequence[str], timeout_seconds: float = 300.0) -> "subprocess.CompletedProcess[str]":
  return subprocess.run([str(argument) for argument in arguments], capture_output=True, text=True, timeout=timeout_seconds, cwd=str(PROJECT_ROOT))


def find_a_python_that_has_packaging_and_tomllib() -> str:
  """This interpreter when it can (Python 3.10 or later with `packaging`), else the 3.12 environment of the project: the gate may run under Python 3.9, which has neither."""
  for candidate in (sys.executable, str(PROJECT_ROOT / ".venv312" / "bin" / "python")):
    if Path(candidate).exists() and run_a_program([candidate, "-c", "import packaging.markers, tomllib"]).returncode == 0:
      return candidate
  raise AssertionError("no interpreter with `packaging` and `tomllib` was found (this one, or .venv312/bin/python): run `make build-python-environments`")


def read_a_json_file(relative_path: str) -> Any:
  return json.loads((PROJECT_ROOT / relative_path).read_text(encoding="utf-8"))


def sha256_hexadecimal_of_a_file(relative_path: str) -> str:
  return hashlib.sha256((PROJECT_ROOT / relative_path).read_bytes()).hexdigest()


def list_the_source_files_under(directories: Sequence[str]) -> List[Path]:
  paths: List[Path] = []
  for directory in directories:
    for path in sorted((PROJECT_ROOT / directory).rglob("*")):
      if path.suffix in SUFFIXES_OF_THE_SOURCE_FILES_THAT_ARE_SCANNED and path.is_file() and "__pycache__" not in path.parts and "node_modules" not in path.parts:
        paths.append(path)
  return paths


def find_the_files_with_a_licence_header_line() -> Tuple[str, ...]:
  found = []
  for path in list_the_source_files_under(DIRECTORIES_OF_THE_REPOSITORYS_OWN_CODE_THAT_ARE_SCANNED_FOR_LICENCE_HEADERS):
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
      stripped = line.strip()
      if stripped.startswith(("#", "//", "/*", "*")) and SPDX_MARKER_THAT_A_LICENCE_HEADER_LINE_HOLDS in stripped:
        found.append(path.relative_to(PROJECT_ROOT).as_posix())
        break
  return tuple(found)


def find_the_circomlib_include_lines_of_the_circuit_sources() -> Dict[str, List[str]]:
  found: Dict[str, List[str]] = {}
  for directory in ("circuits/shared", "circuits/generated", "circuits/level_b", "recipes"):
    for path in sorted((PROJECT_ROOT / directory).rglob("*.circom")):
      targets = sorted({line.strip().split('"')[1] for line in path.read_text(encoding="utf-8").splitlines() if line.strip().startswith('include "circomlib/')})
      if targets:
        found[path.relative_to(PROJECT_ROOT).as_posix()] = targets
  return found


def find_the_name_of_the_readme_of_the_repository() -> str:
  """github-README.md in the master tree, README.md in a checkout of the release repository (the release tool renames it)."""
  for name in ("github-README.md", "README.md"):
    if (PROJECT_ROOT / name).is_file():
      return name
  raise AssertionError("the repository has neither github-README.md nor README.md")


def find_the_contract_text() -> Optional[str]:
  for parent in list(PROJECT_ROOT.parents)[:6]:
    candidate = parent / FILE_NAME_OF_THE_CONTRACT
    if candidate.is_file():
      return candidate.read_text(encoding="utf-8")
  return None


def read_the_view_of_the_real_tree() -> View:
  python_with_packaging = find_a_python_that_has_packaging_and_tomllib()
  completed_check = run_a_program([python_with_packaging, PROJECT_ROOT / RELATIVE_PATH_OF_THE_TOOL, "--check"])  # its exit code is part of the view: check 4 reads it
  fresh_texts: List[Tuple[str, str]] = []
  for _ in range(2):
    with tempfile.TemporaryDirectory() as temporary_name:
      completed = run_a_program([python_with_packaging, PROJECT_ROOT / RELATIVE_PATH_OF_THE_TOOL, "--output-directory", temporary_name])
      require(completed.returncode == 0, f"the tool does not write the report: exit {completed.returncode}: {completed.stderr[-400:]}")
      fresh_texts.append(((Path(temporary_name) / FILE_NAME_OF_THE_JSON_REPORT).read_text(encoding="utf-8"), (Path(temporary_name) / FILE_NAME_OF_THE_MARKDOWN_REPORT).read_text(encoding="utf-8")))
  second_reading_run = run_a_program([python_with_packaging, PROJECT_ROOT / RELATIVE_PATH_OF_THE_SECOND_READING_SCRIPT, PROJECT_ROOT])
  require(second_reading_run.returncode == 0, f"the second reading of the Python environment failed: {second_reading_run.stderr[-400:]}")
  linked_libraries_paths = sorted(path.relative_to(PROJECT_ROOT).as_posix() for path in PROJECT_ROOT.glob("recipes/*/LINKED_LIBRARIES.json"))
  readme_paths = [find_the_name_of_the_readme_of_the_repository()] + sorted(path.relative_to(PROJECT_ROOT).as_posix() for path in PROJECT_ROOT.glob("recipes/*/README.md"))
  library_texts = {path.relative_to(PROJECT_ROOT).as_posix(): path.read_text(encoding="utf-8", errors="replace")
                   for path in list_the_source_files_under(DIRECTORIES_OF_THE_LIBRARY_FILES_THAT_ARE_SHIPPED) if path.suffix in (".py", ".mjs", ".js")}
  spec_paths = sorted((PROJECT_ROOT / "spec").glob("*.json"))
  return View(
      report=json.loads(fresh_texts[0][0]), report_json_text=(PROJECT_ROOT / RELATIVE_PATH_OF_THE_JSON_REPORT).read_text(encoding="utf-8"),
      report_markdown_text=(PROJECT_ROOT / RELATIVE_PATH_OF_THE_MARKDOWN_REPORT).read_text(encoding="utf-8"),
      fresh_json_text=fresh_texts[0][0], fresh_markdown_text=fresh_texts[0][1], second_fresh_json_text=fresh_texts[1][0], second_fresh_markdown_text=fresh_texts[1][1],
      exit_code_of_the_check_run=completed_check.returncode, lock=read_a_json_file("DEPENDENCIES.lock.json"), sha256_of_the_lock_file=sha256_hexadecimal_of_a_file("DEPENDENCIES.lock.json"),
      package_json=read_a_json_file("package.json"), package_lock=read_a_json_file("package-lock.json"), pyproject_text=(PROJECT_ROOT / "pyproject.toml").read_text(encoding="utf-8"),
      third_party_manifest=read_a_json_file("circuits/third_party/MANIFEST.json"), linked_libraries_documents={path: read_a_json_file(path) for path in linked_libraries_paths},
      sha256_of_each_input_file_computed_here={path: sha256_hexadecimal_of_a_file(path) for path in list(INPUT_FILES_THAT_ARE_HASHED_INTO_THE_REPORT) + linked_libraries_paths},
      readme_texts={path: (PROJECT_ROOT / path).read_text(encoding="utf-8") for path in readme_paths}, names_at_the_project_root=tuple(sorted(path.name for path in PROJECT_ROOT.iterdir())),
      sha256_of_the_file_named_license_at_the_project_root=(sha256_hexadecimal_of_a_file("LICENSE") if (PROJECT_ROOT / "LICENSE").is_file() else None),
      library_texts_by_path=library_texts, files_with_a_licence_header_line=find_the_files_with_a_licence_header_line(),
      circomlib_includes_found_here=find_the_circomlib_include_lines_of_the_circuit_sources(),
      spec_files_whose_text_says_values_were_taken_from_circomlib=tuple(path.relative_to(PROJECT_ROOT).as_posix() for path in spec_paths
                                                                         if re.search(r"(?i)\b(copied|taken|read)\b[^\n]{0,80}circomlib", path.read_text(encoding="utf-8"))),
      spec_files_with_circomlib_in_their_names=tuple(path.relative_to(PROJECT_ROOT).as_posix() for path in spec_paths if "circomlib" in path.name),
      second_reading=json.loads(second_reading_run.stdout), contract_text=find_the_contract_text())


# ================================================================================================================================================ check 1

def read_the_table_of_a_license_text_or_raise(entry: Dict[str, Any], where: str) -> str:
  declared = entry["licence"]["declared_text"]
  require(declared in CATEGORY_THAT_EACH_DECLARED_LICENCE_TEXT_MUST_HAVE,
          f"{where}: {entry['name']} {entry['version']} declares the licence text {declared!r}, which nobody has judged (read it, then add it to the table of gate C8.7 with its category)")
  return CATEGORY_THAT_EACH_DECLARED_LICENCE_TEXT_MUST_HAVE[declared]


def list_the_npm_packages_that_npm_flags_as_not_only_for_development(package_lock: Dict[str, Any]) -> Set[Tuple[str, str]]:
  """The entries of package-lock.json without a `dev` or `devOptional` flag: what npm itself says is reachable from the dependencies (and their optional dependencies) of package.json."""
  found: Set[Tuple[str, str]] = set()
  for path, entry in package_lock["packages"].items():
    if path == "" or entry.get("dev") or entry.get("devOptional"):
      continue
    found.add((entry.get("name") or path.rsplit("node_modules/", 1)[1], entry["version"]))
  return found


def check_1_every_package_has_its_licence_category_and_use_or_raise(view: View, evidence: Dict[str, Any]) -> None:
  report = view.report
  require(report.get("format") == FORMAT_NAME_THAT_THE_REPORT_MUST_HAVE, f"the report has the format {report.get('format')!r}, not {FORMAT_NAME_THAT_THE_REPORT_MUST_HAVE!r}")
  # ---- npm: completeness, declared text, category
  lock_entries_by_key = {(entry["name"], entry["version"]): entry for entry in view.lock["npm"]["packages"]}
  report_entries = report["npm"]["packages"]
  report_entries_by_key = {(entry["name"], entry["version"]): entry for entry in report_entries}
  require(set(report_entries_by_key) == set(lock_entries_by_key) and len(report_entries) == len(report_entries_by_key),
          f"the npm packages of the report are not the npm packages of DEPENDENCIES.lock.json: only in the lock {sorted(set(lock_entries_by_key) - set(report_entries_by_key))[:4]}, "
          f"only in the report {sorted(set(report_entries_by_key) - set(lock_entries_by_key))[:4]}")
  require(report["npm"]["number_of_packages"] == len(report_entries), "the report's count of npm packages is not the number of its npm entries")
  for key, entry in report_entries_by_key.items():
    require((lock_entries_by_key[key]["declared_license"] or "").strip() == entry["licence"]["declared_text"], f"npm: {key[0]} {key[1]} is reported with the declared text {entry['licence']['declared_text']!r}, the lock file holds {lock_entries_by_key[key]['declared_license']!r}")
    require(entry["licence"]["category"] == read_the_table_of_a_license_text_or_raise(entry, "npm"), f"npm category: {key[0]} {key[1]} is reported as {entry['licence']['category']!r} for the declared text {entry['licence']['declared_text']!r}")
  # ---- npm: use, against the flags of package-lock.json and the typed run-time names
  keys_at_run_time = list_the_npm_packages_that_npm_flags_as_not_only_for_development(view.package_lock)
  require({name for name, _ in keys_at_run_time} == EXPECTED_NAMES_OF_THE_NPM_PACKAGES_AT_RUN_TIME,
          f"npm use: package-lock.json flags other packages as run-time packages than the typed set: only typed {sorted(EXPECTED_NAMES_OF_THE_NPM_PACKAGES_AT_RUN_TIME - {name for name, _ in keys_at_run_time})}, "
          f"only in the lock {sorted({name for name, _ in keys_at_run_time} - EXPECTED_NAMES_OF_THE_NPM_PACKAGES_AT_RUN_TIME)} (read the new package, then change the typed set of gate C8.7)")
  for key, entry in report_entries_by_key.items():
    expected_use = USE_TEXT_OF_THE_NPM_RUN_TIME_PACKAGES if key in keys_at_run_time else USE_TEXT_OF_THE_DEVELOPMENT_AND_BUILD_PACKAGES
    require(entry["use"] == expected_use, f"npm use: {key[0]} {key[1]} is reported as {entry['use']!r}; the `dev` flags of package-lock.json say {expected_use!r}")
  # ---- Python: completeness against the lock file (both environments) and the live environment (3.12), category, use
  names_of_the_second_reading = set(view.second_reading["names_installed"])
  runtime_names = set(view.second_reading["runtime_names"])
  extra_names_by_extra = {extra: set(names) for extra, names in view.second_reading["extra_names_by_extra"].items()}
  require(runtime_names == EXPECTED_PYTHON_RUNTIME_NAMES, f"python use: the second reading reaches other run-time packages than the typed set: {sorted(runtime_names ^ EXPECTED_PYTHON_RUNTIME_NAMES)}")
  require(extra_names_by_extra == EXPECTED_PYTHON_NAMES_OF_THE_EXTRAS, f"python use: the second reading reaches other extras than the typed ones: {extra_names_by_extra}")
  use_by_name_of_python_3_12: Dict[str, str] = {}
  for environment_name in ("python3_12", "python3_9"):
    report_packages = report["python_environments"][environment_name]["packages"]
    lock_packages = view.lock["pip"][environment_name]["packages"]
    report_keys = [(canonical_python_name(entry["name"]), entry["version"]) for entry in report_packages]
    lock_keys = [(canonical_python_name(entry["name"]), entry["version"]) for entry in lock_packages]
    require(sorted(report_keys) == sorted(lock_keys), f"{environment_name}: the Python packages of the report are not those of DEPENDENCIES.lock.json: {sorted(set(report_keys) ^ set(lock_keys))[:4]}")
    lock_declared_by_key = {(canonical_python_name(entry["name"]), entry["version"]): (entry["declared_license"] or "").strip() for entry in lock_packages}
    for entry in report_packages:
      key = (canonical_python_name(entry["name"]), entry["version"])
      require(entry["licence"]["declared_text"] == lock_declared_by_key[key], f"{environment_name}: {entry['name']} is reported with the declared text {entry['licence']['declared_text']!r}, the lock file holds {lock_declared_by_key[key]!r}")
      require(entry["licence"]["category"] == read_the_table_of_a_license_text_or_raise(entry, environment_name), f"{environment_name} category: {entry['name']} is reported as {entry['licence']['category']!r} for {entry['licence']['declared_text']!r}")
    if environment_name == "python3_12":
      require({name for name, _ in report_keys} == names_of_the_second_reading, f"python3_12: the packages of the report are not the distributions that the environment holds: {sorted({name for name, _ in report_keys} ^ names_of_the_second_reading)}")
      for entry in report_packages:
        name = canonical_python_name(entry["name"])
        if name in runtime_names:
          expected_use = USE_TEXT_OF_THE_PYTHON_RUN_TIME_PACKAGES
        elif any(name in names for names in extra_names_by_extra.values()):
          expected_use = "optional extra: " + sorted(extra for extra, names in extra_names_by_extra.items() if name in names)[0]
        else:
          expected_use = USE_TEXT_OF_THE_DEVELOPMENT_AND_BUILD_PACKAGES
          require(name in EXPECTED_PYTHON_NAMES_THAT_ARE_FOR_DEVELOPMENT_AND_BUILD_ONLY_IN_PYTHON_3_12, f"python3_12 use: {entry['name']} is neither a run-time package nor an extra, and it is not in the typed development set: {sorted(EXPECTED_PYTHON_NAMES_THAT_ARE_FOR_DEVELOPMENT_AND_BUILD_ONLY_IN_PYTHON_3_12)}")
        require(entry["use"] == expected_use, f"python3_12 use: {entry['name']} is reported as {entry['use']!r}; the second reading of the METADATA files says {expected_use!r}")
        use_by_name_of_python_3_12[name] = expected_use
      require(all("requires_installed_distributions" in entry for entry in report_packages), "python3_12: an entry does not say which installed distributions it requires")
    else:
      for entry in report_packages:
        name = canonical_python_name(entry["name"])
        if name in use_by_name_of_python_3_12:
          require(entry["use"].startswith(use_by_name_of_python_3_12[name]) and "by name" in entry["use"], f"python3_9 use: {entry['name']} is reported as {entry['use']!r}; it must take the use of Python 3.12 ({use_by_name_of_python_3_12[name]!r}) by name")
        else:
          require(entry["use"].startswith(USE_TEXT_OF_THE_DEVELOPMENT_AND_BUILD_PACKAGES), f"python3_9 use: {entry['name']} is not in the environment of Python 3.12 and must be reported as development and build only, not {entry['use']!r}")
  evidence["check_1"] = {"npm_packages": len(report_entries), "npm_packages_at_run_time": len(keys_at_run_time), "python3_12_packages": len(view.lock["pip"]["python3_12"]["packages"]),
                         "python3_9_packages": len(view.lock["pip"]["python3_9"]["packages"]), "python_run_time_names": sorted(runtime_names), "declared_texts_judged": len(CATEGORY_THAT_EACH_DECLARED_LICENCE_TEXT_MUST_HAVE)}
  print(f"      {len(report_entries)} npm packages ({len(keys_at_run_time)} reached at run time), {len(view.lock['pip']['python3_12']['packages'])} + {len(view.lock['pip']['python3_9']['packages'])} Python packages; every declared text is in the typed table")


# ================================================================================================================================================ check 2

def find_the_library_files_that_import_a_package_by_a_second_method(package_name: str, texts_by_path: Dict[str, str]) -> List[str]:
  """A line of code (not a comment) that holds the package name between quotes and one of the words import, require or from."""
  found = []
  for path, text in sorted(texts_by_path.items()):
    for line in text.splitlines():
      stripped = line.strip()
      if stripped.startswith(("//", "#", "*", "/*")):
        continue
      if (f'"{package_name}"' in stripped or f"'{package_name}'" in stripped) and re.search(r"\b(import|require|from)\b", stripped):
        found.append(path)
        break
  return found


def check_2_the_copyleft_the_unknown_and_what_this_repository_does_with_them_or_raise(view: View, evidence: Dict[str, Any]) -> None:
  report = view.report
  # ---- (a) the copyleft list
  selected: Set[Tuple[str, str, str]] = set()
  for entry in view.lock["npm"]["packages"]:
    if re.search(r"GPL|MPL|EPL|CDDL", entry["declared_license"] or ""):
      selected.add(("npm", entry["name"], entry["version"]))
  for environment_name in ("python3_12", "python3_9"):
    for entry in view.lock["pip"][environment_name]["packages"]:
      if re.search(r"GPL|MPL|EPL|CDDL", entry["declared_license"] or ""):
        selected.add((environment_name, entry["name"], entry["version"]))
  reported = {(entry["where"], entry["name"], entry["version"]) for entry in report["copyleft_packages"]}
  require(reported == selected and len(report["copyleft_packages"]) == len(reported),
          f"the copyleft packages of the report are not the packages whose declared text names a copyleft licence: only in the lock {sorted(selected - reported)[:4]}, only in the report {sorted(reported - selected)[:4]}")
  require({(name, version) for where, name, version in selected if where == "npm"} == EXPECTED_COPYLEFT_NPM_PACKAGES,
          f"the copyleft npm packages of the lock file are not the typed 14: {sorted({(name, version) for where, name, version in selected if where == 'npm'} ^ EXPECTED_COPYLEFT_NPM_PACKAGES)}")
  locks_own_list = view.lock["copyleft_licensed_packages_for_the_licence_decision_at_the_end"]
  require({re.match(r"npm:(.+)@([^@ ]+) \(", text).groups() for text in locks_own_list} == EXPECTED_COPYLEFT_NPM_PACKAGES, "the lock file's own list of copyleft packages is not the typed 14")
  for entry in report["copyleft_packages"]:
    require(entry["what_this_repository_does_with_it"].strip() != "", f"the copyleft package {entry['name']} has no statement of what this repository does with it")
  # ---- (b) the unknown list
  unknown_selected = {("npm", entry["name"], entry["version"]) for entry in view.lock["npm"]["packages"] if (entry["declared_license"] or "").strip().upper() in ("", "UNKNOWN", "NONE")}
  for environment_name in ("python3_12", "python3_9"):
    unknown_selected |= {(environment_name, entry["name"], entry["version"]) for entry in view.lock["pip"][environment_name]["packages"] if (entry["declared_license"] or "").strip().upper() in ("", "UNKNOWN", "NONE")}
  unknown_reported = {(entry["where"], entry["name"], entry["version"]) for entry in report["unknown_or_unrecognised_licences"] if entry["where"] in ("npm", "python3_12", "python3_9")}
  require(unknown_reported == unknown_selected, f"the unknown licences of the report are not the packages that declare nothing: only in the lock {sorted(unknown_selected - unknown_reported)[:4]}, only in the report {sorted(unknown_reported - unknown_selected)[:4]}")
  for entry in report["unknown_or_unrecognised_licences"]:
    if entry["name"] == "anoncreds":
      require("r9-hidden-qualification" in entry["another_statement_in_this_repository"] and "r10-same-subject" in entry["another_statement_in_this_repository"] and "Apache-2.0" in entry["another_statement_in_this_repository"],
              f"the unknown licence of anoncreds does not point at the two LINKED_LIBRARIES.json files that state Apache-2.0: {entry['another_statement_in_this_repository']!r}")
  # ---- (c) the typed statements about four npm packages, with the evidence looked up here
  report_npm_by_name = {entry["name"]: entry for entry in report["npm"]["packages"]}
  for package_name, facts in TYPED_FACTS_ABOUT_THE_FOUR_NPM_PACKAGES.items():
    entry = report_npm_by_name.get(package_name)
    require(entry is not None and "what_this_repository_does_with_it" in entry, f"the statement about {package_name} is missing from the report")
    for words in facts["words"]:
      require(words in entry["what_this_repository_does_with_it"], f"the statement about {package_name} does not say {words!r}: {entry['what_this_repository_does_with_it'][:160]!r}")
    evidence_pairs_of_the_report = {(item["file"], item["text_that_appears_in_it"]) for item in entry.get("evidence_of_that_statement", [])}
    for relative_path, text in facts["evidence"]:
      require((relative_path, text) in evidence_pairs_of_the_report, f"the evidence of the statement about {package_name} lacks the pair ({relative_path}, {text!r})")
      require((PROJECT_ROOT / relative_path).is_file() and text in (PROJECT_ROOT / relative_path).read_text(encoding="utf-8"), f"the evidence of the statement about {package_name}: {relative_path} does not hold {text!r}")
    # ---- (d) the library files that import the package, by the gate's own scan
    found_here = find_the_library_files_that_import_a_package_by_a_second_method(package_name, view.library_texts_by_path)
    require(found_here == facts["expected_library_files_that_import_it"], f"the library files that import {package_name}, found by this gate's own scan, are {found_here}, not the typed {facts['expected_library_files_that_import_it']}")
    require(entry.get("library_files_that_import_it") == found_here, f"the library files that the report says import {package_name} ({entry.get('library_files_that_import_it')}) are not those that this gate finds ({found_here})")
    require("Library files whose text imports it by its name: " + (", ".join(found_here) or "none") + "." in entry["what_this_repository_does_with_it"], f"the statement about {package_name} does not carry the list of the library files that import it")
  # ---- (e) the circomlib includes of the circuit sources
  require(report["circuit_sources_that_include_templates_of_circomlib"] == view.circomlib_includes_found_here and view.circomlib_includes_found_here != {},
          f"the circomlib includes of the report ({report['circuit_sources_that_include_templates_of_circomlib']}) are not those that this gate finds ({view.circomlib_includes_found_here})")
  # ---- (f) the data files that say that their values were taken from circomlibjs
  require(view.spec_files_whose_text_says_values_were_taken_from_circomlib == EXPECTED_SPEC_FILES_THAT_SAY_VALUES_WERE_TAKEN_FROM_CIRCOMLIB,
          f"the spec files whose text says that values were taken from circomlib are {view.spec_files_whose_text_says_values_were_taken_from_circomlib}, not the typed {EXPECTED_SPEC_FILES_THAT_SAY_VALUES_WERE_TAKEN_FROM_CIRCOMLIB}")
  data_entries = report["data_files_with_values_taken_from_a_copyleft_package"]
  require(sorted(entry["data_file"] for entry in data_entries) == sorted(EXPECTED_DATA_FILES_WITH_VALUES_TAKEN_FROM_CIRCOMLIBJS), f"the data files of the report are not the typed two: {[entry['data_file'] for entry in data_entries]}")
  require(sorted(entry["statement_found_in"] for entry in data_entries) == sorted(view.spec_files_whose_text_says_values_were_taken_from_circomlib), "the files that hold the statements of the data files are not those that this gate finds")
  require(set(view.spec_files_with_circomlib_in_their_names) <= {entry["data_file"] for entry in data_entries}, "a spec file with circomlib in its name is not in the list of the data files")
  circomlibjs_version = [entry["version"] for entry in view.lock["npm"]["packages"] if entry["name"] == "circomlibjs"]
  for entry in data_entries:
    require((PROJECT_ROOT / entry["data_file"]).is_file() and entry["text_that_the_file_holds"] in (PROJECT_ROOT / entry["statement_found_in"]).read_text(encoding="utf-8"),
            f"the data file {entry['data_file']}: its statement is not in {entry['statement_found_in']}")
    require(entry["package_name"] == "circomlibjs" and [entry["package_version"]] == circomlibjs_version and entry["licence_that_the_package_declares"] == "GPL-3.0" and entry["category_of_that_licence"] == "copyleft",
            f"the data file {entry['data_file']} is not reported as taken from circomlibjs {circomlibjs_version} (GPL-3.0, copyleft)")
  # ---- (g) the vendored circuits, with their licence files read here
  sources = {source["vendored_directory_name"]: source for source in view.third_party_manifest["sources"]}
  report_vendored = {entry["vendored_directory_name"]: entry for entry in report["vendored_circuits"]}
  require(set(report_vendored) == set(sources) == set(EXPECTED_LICENCE_FACTS_OF_THE_VENDORED_CIRCUITS), f"the vendored circuits of the report are {sorted(report_vendored)}, not those of the manifest {sorted(sources)}")
  for name, facts in EXPECTED_LICENCE_FACTS_OF_THE_VENDORED_CIRCUITS.items():
    entry = report_vendored[name]
    require(entry["licence_name_as_stated_by_the_repository"].startswith(facts["report_licence_name_starts_with"]), f"vendored {name}: the report states the licence {entry['licence_name_as_stated_by_the_repository']!r}, which does not start with {facts['report_licence_name_starts_with']!r}")
    licence_file_text = (PROJECT_ROOT / sources[name]["licence_file_in_this_repository"]).read_text(encoding="utf-8")
    require(facts["licence_file_holds"] in licence_file_text, f"vendored {name}: the licence file {sources[name]['licence_file_in_this_repository']} does not hold {facts['licence_file_holds']!r}")
    require(entry["number_of_files_vendored"] == len(sources[name]["files_relative_to_the_upstream_checkout"]) and
            entry["number_of_those_files_changed_by_this_project"] == sum(1 for item in sources[name]["files_relative_to_the_upstream_checkout"].values() if item["changed_by_this_project"]),
            f"vendored {name}: the numbers of files (vendored, changed by this project) are not those of the manifest")
    require(entry["circomlib_templates_that_the_vendored_sources_include"] == sorted(sources[name]["circomlib_includes_resolved_through_the_library_path"]), f"vendored {name}: the circomlib templates that it includes are not those of the manifest")
    require([nested["licence_name_as_stated_by_the_repository"] for nested in entry["nested_repositories"]] == [nested["licence_name_as_stated_by_the_repository"] for nested in sources[name]["nested_repositories"]],
            f"vendored {name}: the nested repositories are not those of the manifest")
  require(any("GNU General Public License version 3" in nested["licence_name_as_stated_by_the_repository"] for nested in report_vendored["circom-ecdsa-p256"]["nested_repositories"]), "vendored circom-ecdsa-p256: the nested circom-pairing repository is not reported with its GPL-3.0 licence")
  # ---- (h) the linked libraries and the recipes without a record
  expected_linked = sorted((document["recipe_directory"], library["distribution_name"], library["version"], library["licence_spdx_identifier"])
                           for document in view.linked_libraries_documents.values() for library in document["linked_libraries"])
  require(sorted((entry["recipe_directory"], entry["distribution_name"], entry["version"], entry["licence_spdx_identifier_stated_in_the_file"]) for entry in report["linked_libraries"]) == expected_linked,
          "the linked libraries of the report are not those of the LINKED_LIBRARIES.json files")
  recipe_directories = sorted(path.name for path in (PROJECT_ROOT / "recipes").iterdir() if path.is_dir())
  with_a_file = sorted(Path(path).parent.name for path in view.linked_libraries_documents)
  require(report["recipe_directories_without_a_linked_libraries_file"] == [name for name in recipe_directories if name not in with_a_file], "the recipe directories without a LINKED_LIBRARIES.json are not those that this gate finds")
  evidence["check_2"] = {"copyleft_packages": len(report["copyleft_packages"]), "unknown_licences": len(report["unknown_or_unrecognised_licences"]),
                         "library_files_that_import_snarkjs": TYPED_FACTS_ABOUT_THE_FOUR_NPM_PACKAGES["snarkjs"]["expected_library_files_that_import_it"],
                         "data_files_with_values_taken_from_circomlibjs": [entry["data_file"] for entry in data_entries], "vendored_circuits": sorted(report_vendored),
                         "circuit_sources_that_include_circomlib": sorted(view.circomlib_includes_found_here)}
  print(f"      {len(report['copyleft_packages'])} copyleft entries (the typed 14 npm packages), {len(report['unknown_or_unrecognised_licences'])} unknown, four statements with their evidence looked up here, "
        f"{len(data_entries)} data files, {len(report_vendored)} vendored circuits")


# ================================================================================================================================================ check 3

def find_the_row_of_rc_18_in_the_contract(contract_text: str) -> str:
  match = re.search(r"^\| RC-18 \|[^\n]*$", contract_text, re.M)
  require(match is not None, "the contract file has no RC-18 row")
  return match.group(0)


def check_3_the_contract_sentence_is_not_claimed_and_the_licences_of_this_repository_are_consistent_or_raise(view: View, evidence: Dict[str, Any]) -> None:
  report = view.report
  require(report["contract_sentence_of_rc_18"] == SENTENCE_OF_CONTRACT_ROW_RC_18, f"the contract sentence of the report is {report['contract_sentence_of_rc_18']!r}, not the sentence of the contract {SENTENCE_OF_CONTRACT_ROW_RC_18!r}")
  contract_file_compared = view.contract_text is not None
  if view.contract_text is not None:
    require(SENTENCE_OF_CONTRACT_ROW_RC_18 in find_the_row_of_rc_18_in_the_contract(view.contract_text), "the typed sentence of RC-18 is not the one in the contract file")
    for option in OPTIONS_OF_SECTION_5_OF_THE_CONTRACT:
      require(option in view.contract_text, f"the typed option {option!r} is not in the contract file")
  require(report["rc_18_status"].startswith("NOT MET"), f"rc_18_status is {report['rc_18_status']!r}: the sentence of RC-18 is not met and the report must say so")
  reasons = " ".join(report["why_rc_18_is_not_met"])
  number_of_the_copyleft_npm_entries = sum(1 for entry in report["npm"]["packages"] if entry["licence"]["category"] == "copyleft")
  for words in (("snarkjs", "GPL-3.0", f"{number_of_the_copyleft_npm_entries - 1} more packages"), ("circomlib", "built from GPL-3.0 sources"), ("vendored upstream sources",), ("data files", "circomlibjs"), ("licence decision has been made", "GPL-3.0-only", "option (a)")):
    require(all(word in reasons for word in words), f"rc_18_status: the reasons do not say {words}: {reasons[:200]!r}")
  require(list(report["options_of_section_5_of_the_contract"]) == list(OPTIONS_OF_SECTION_5_OF_THE_CONTRACT), "the options of section 5 of the report are not the options of the contract")
  require("not legal advice" in report["what_this_report_is"] and "not legal advice" in view.report_markdown_text, "the report does not say that it is not legal advice")
  for name, text in (("the report as parsed", json.dumps(report)), ("the JSON file", view.report_json_text), ("the Markdown file", view.report_markdown_text)):
    outside_the_quoted_sentence = text.replace(SENTENCE_OF_CONTRACT_ROW_RC_18, "")
    require("compatible" not in outside_the_quoted_sentence.lower(), f"{name} uses the word 'compatible' outside the quoted sentence of RC-18: the report calls no combination of licences compatible")
  require(f"The contract says: \"{SENTENCE_OF_CONTRACT_ROW_RC_18}\" Status: **NOT MET" in view.report_markdown_text, "the Markdown file does not state the sentence of RC-18 and its status")
  # ---- the licence of this repository
  licence_in_pyproject = re.search(r'^license = "([^"]+)"', view.pyproject_text, re.M)
  require(licence_in_pyproject is not None and licence_in_pyproject.group(1) == view.package_json["license"] == LICENCE_THAT_THE_DRAFT_STATES, f"the licence of pyproject.toml ({licence_in_pyproject.group(1) if licence_in_pyproject else None}) and package.json ({view.package_json['license']}) must both be the draft's {LICENCE_THAT_THE_DRAFT_STATES}")
  declared = report["declared_licence_of_this_repository"]
  require(declared["spdx_identifier"] == LICENCE_THAT_THE_DRAFT_STATES, f"the report states the repository's licence as {declared['spdx_identifier']!r}")
  a_licence_file_is_present = any(name.upper().startswith(("LICENSE", "LICENCE", "COPYING")) for name in view.names_at_the_project_root)
  require(declared["a_license_file_is_present"] == a_licence_file_is_present, f"the report says a LICENSE file is present: {declared['a_license_file_is_present']}; the project root says: {a_licence_file_is_present}")
  require(("A `LICENSE` file is present" if a_licence_file_is_present else "A `LICENSE` file is NOT present") in view.report_markdown_text, "the Markdown file does not say whether a LICENSE file is present")
  require(view.sha256_of_the_file_named_license_at_the_project_root == SHA256_OF_THE_TEXT_OF_THE_GNU_GENERAL_PUBLIC_LICENSE_VERSION_3_THAT_THE_FREE_SOFTWARE_FOUNDATION_PUBLISHES,
          f"the file LICENSE is not the unmodified text of the GNU General Public License, version 3 as the Free Software Foundation publishes it (its SHA-256 is {view.sha256_of_the_file_named_license_at_the_project_root}, "
          f"the typed SHA-256 is {SHA256_OF_THE_TEXT_OF_THE_GNU_GENERAL_PUBLIC_LICENSE_VERSION_3_THAT_THE_FREE_SOFTWARE_FOUNDATION_PUBLISHES})")
  require(sorted(declared["files_of_its_own_code_with_a_licence_identifier_of_their_own"]) == sorted(view.files_with_a_licence_header_line),
          f"the files of the repository's own code with a licence identifier of their own are {sorted(view.files_with_a_licence_header_line)}, the report lists {declared['files_of_its_own_code_with_a_licence_identifier_of_their_own']}")
  require("human" in declared["the_decision_belongs_to"], "the report does not say that the licence decision belongs to the human")
  icon_readmes = sorted(path for path, text in view.readme_texts.items() if re.search(r"<svg|lucide", text, re.I))
  require(len(report["icons"]["readmes_that_use_an_icon"]) == len(icon_readmes) and report["icons"]["lucide_notice_needed_in_the_readmes"] == bool(icon_readmes),
          f"the report counts {len(report['icons']['readmes_that_use_an_icon'])} README files that use an icon (notice needed: {report['icons']['lucide_notice_needed_in_the_readmes']}); this gate finds {icon_readmes}: an icon needs the Lucide notice")
  # ---- the lock file is current against the pins and against package-lock.json
  for environment_name in ("python3_12", "python3_9"):
    versions_in_the_lock = {canonical_python_name(entry["name"]): entry["version"] for entry in view.lock["pip"][environment_name]["packages"]}
    for name, version in view.second_reading["pins_that_apply_by_environment"][environment_name].items():
      require(versions_in_the_lock.get(name) == version, f"the lock file is out of date: requirements-dev.txt pins {name}=={version} for {environment_name}; the lock file holds {versions_in_the_lock.get(name)} (run tools/write_dependency_provenance.py)")
  versions_in_python_3_12 = {canonical_python_name(entry["name"]): entry["version"] for entry in view.lock["pip"]["python3_12"]["packages"]}
  for name, version in view.second_reading["pins_of_pyproject"].items():
    require(versions_in_python_3_12.get(name) == version, f"the lock file is out of date: pyproject.toml pins {name}=={version}; the lock file holds {versions_in_python_3_12.get(name)} for python3_12")
  package_lock_keys = {(entry.get("name") or path.rsplit("node_modules/", 1)[1], entry["version"]): entry for path, entry in view.package_lock["packages"].items() if path != ""}
  lock_keys = {(entry["name"], entry["version"]) for entry in view.lock["npm"]["packages"]}
  require(lock_keys <= set(package_lock_keys), f"the lock file is out of date: it holds npm packages that package-lock.json does not: {sorted(lock_keys - set(package_lock_keys))[:4]}")
  require(all(package_lock_keys[key].get("optional") for key in set(package_lock_keys) - lock_keys), f"the lock file is out of date: package-lock.json holds packages that are installed (not optional) and that the lock file lacks: {sorted(key for key in set(package_lock_keys) - lock_keys if not package_lock_keys[key].get('optional'))[:4]}")
  evidence["check_3"] = {"contract_file_compared": contract_file_compared, "rc_18_status": report["rc_18_status"], "a_licence_file_is_present": a_licence_file_is_present,
                         "sha256_of_the_licence_file": view.sha256_of_the_file_named_license_at_the_project_root, "files_with_a_licence_identifier_of_their_own": list(view.files_with_a_licence_header_line), "readmes_that_use_an_icon": icon_readmes}
  print(f"      RC-18 is stated as {report['rc_18_status']!r}; the licence is the draft's {LICENCE_THAT_THE_DRAFT_STATES} in both package files; a LICENSE file present: {a_licence_file_is_present}; "
        f"contract file compared: {contract_file_compared}; the lock file is current")


# ================================================================================================================================================ check 4

def read_the_rows_of_the_markdown_table_under_a_heading(markdown_text: str, heading: str) -> List[List[str]]:
  lines = markdown_text.split("\n")
  require(heading in lines, f"the Markdown file has no heading {heading!r}")
  rows: List[List[str]] = []
  position = lines.index(heading) + 1
  while position < len(lines) and not lines[position].startswith("|"):
    position += 1
  while position < len(lines) and lines[position].startswith("|"):
    rows.append([cell.strip() for cell in lines[position].strip().strip("|").split("|")])
    position += 1
  return rows[2:]  # the header row and the separator row are not data


def make_a_cell_the_way_a_markdown_table_holds_it(text: Any) -> str:
  return str(text).replace("|", "/").replace("\r", " ").replace("\n", " ")


def check_4_the_report_is_made_again_byte_for_byte_and_the_two_files_agree_or_raise(view: View, evidence: Dict[str, Any]) -> None:
  require(view.exit_code_of_the_check_run == 0, "the tool's own `--check` run says that the committed report differs from a fresh run (run tools/write_the_dependency_licence_report.py)")
  require(view.report_json_text == view.fresh_json_text, "the committed JSON report does not equal what the tool writes now")
  require(view.report_markdown_text == view.fresh_markdown_text, "the committed Markdown report does not equal what the tool writes now")
  require(view.fresh_json_text == view.second_fresh_json_text and view.fresh_markdown_text == view.second_fresh_markdown_text, "the tool, run twice, does not write the same bytes twice")
  require(json.loads(view.report_json_text) == view.report, "the report that the tool writes now is not the parsed text of the committed JSON file")
  require(view.report["sha256_hexadecimal_of_the_lock_file"] == view.sha256_of_the_lock_file, f"the report names the lock file SHA-256 {view.report['sha256_hexadecimal_of_the_lock_file']}, this gate computes {view.sha256_of_the_lock_file}")
  require(f"`{view.sha256_of_the_lock_file}`" in view.report_markdown_text, "the Markdown file does not print the SHA-256 of the lock file")
  require(view.report["sha256_hexadecimal_of_each_input_file"] == view.sha256_of_each_input_file_computed_here,
          f"the hashes of the input files in the report are not those that this gate computes: {sorted(set(view.report['sha256_hexadecimal_of_each_input_file'].items()) ^ set(view.sha256_of_each_input_file_computed_here.items()))[:2]}")
  require(view.report_json_text.isascii() and view.report_markdown_text.isascii(), "the report holds a character that is not plain ASCII")
  headings_found = [line for line in view.report_markdown_text.split("\n") if line.startswith("#")]
  require(tuple(headings_found) == EXPECTED_HEADINGS_OF_THE_MARKDOWN_FILE_IN_ORDER, f"the headings of the Markdown file are {headings_found}, not the expected ones in order")
  # the tables of the Markdown file say what the JSON file says
  cell = make_a_cell_the_way_a_markdown_table_holds_it
  npm_rows = read_the_rows_of_the_markdown_table_under_a_heading(view.report_markdown_text, "## npm packages")
  expected_npm_rows = [[f"`{entry['name']}`", entry["version"], cell(entry["licence"]["declared_text"] or "(nothing)"), entry["licence"]["category"], cell(entry["use"])] for entry in view.report["npm"]["packages"]]
  require(npm_rows == expected_npm_rows, f"the npm table of the Markdown file is not the npm packages of the JSON file: {[row for row in npm_rows if row not in expected_npm_rows][:2]}")
  require(f"{view.report['npm']['number_of_packages']} packages (name and version counted once)." in view.report_markdown_text, "the Markdown file does not state the number of npm packages")
  for environment_name, heading in (("python3_12", "## Python packages (environment of Python 3.12)"), ("python3_9", "## Python packages (environment of Python 3.9)")):
    environment = view.report["python_environments"][environment_name]
    rows = read_the_rows_of_the_markdown_table_under_a_heading(view.report_markdown_text, heading)
    expected_rows = [[f"`{entry['name']}`", entry["version"], cell(entry["licence"]["declared_text"] or "(nothing)"), entry["licence"]["category"], cell(entry["use"])] for entry in environment["packages"]]
    require(rows == expected_rows, f"the Python table {environment_name} of the Markdown file is not the packages of the JSON file: {[row for row in rows if row not in expected_rows][:2]}")
    require(f"Python {environment['python_version']}, {len(environment['packages'])} packages." in view.report_markdown_text, f"the Markdown file does not state the number of packages of {environment_name}")
  copyleft_rows = read_the_rows_of_the_markdown_table_under_a_heading(view.report_markdown_text, "## Packages that declare a copyleft licence")
  require([(row[0], row[1]) for row in copyleft_rows] == [(entry["where"], f"`{entry['name']}` {entry['version']}") for entry in view.report["copyleft_packages"]], "the copyleft table of the Markdown file is not the copyleft packages of the JSON file")
  data_rows = read_the_rows_of_the_markdown_table_under_a_heading(view.report_markdown_text, "## Data files of this repository that state that their values were taken from a copyleft package")
  require([row[0] for row in data_rows] == [f"`{entry['data_file']}`" for entry in view.report["data_files_with_values_taken_from_a_copyleft_package"]], "the data file table of the Markdown file is not the data files of the JSON file")
  vendored_rows = [row for row in read_the_rows_of_the_markdown_table_under_a_heading(view.report_markdown_text, "## Vendored circuit sources (compiled into the Level B circuits)") if not row[0].startswith("(nested)")]
  require([row[0] for row in vendored_rows] == [f"`{entry['vendored_directory_name']}`" for entry in view.report["vendored_circuits"]], "the vendored circuit table of the Markdown file is not the vendored circuits of the JSON file")
  evidence["check_4"] = {"json_bytes": len(view.report_json_text.encode("ascii")), "markdown_bytes": len(view.report_markdown_text.encode("ascii")), "sha256_of_the_lock_file": view.sha256_of_the_lock_file,
                         "input_files_hashed": sorted(view.sha256_of_each_input_file_computed_here)}
  print(f"      the tool's --check run and two fresh runs give the committed bytes ({len(view.report_json_text)} + {len(view.report_markdown_text)} characters); the lock file hash and {len(view.sha256_of_each_input_file_computed_here)} input hashes are those computed here; "
        f"the Markdown tables say what the JSON says")


# ================================================================================================================================================ check 5

def edit_a_json_text(text: str, edit: Callable[[Any], None]) -> str:
  document = json.loads(text)
  edit(document)
  return json.dumps(document, indent=1, sort_keys=True) + "\n"


def make_a_mini_tree_of_the_files_that_the_tool_reads(root: Path, replaced_texts: Dict[str, str], added_files: Dict[str, str]) -> None:
  """Every file that the tool reads is a symbolic link to the real file, except the ones in `replaced_texts` (written with the text given) and `added_files` (new files)."""
  def link_or_write(relative_path: str) -> None:
    target = root / relative_path
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.is_symlink() or target.exists():
      return  # a file that two lists name (package.json is an input and the evidence of two statements) is made once
    if relative_path in replaced_texts:
      target.write_text(replaced_texts[relative_path], encoding="utf-8")
    else:
      target.symlink_to((PROJECT_ROOT / relative_path).resolve())
  for relative_path in list(INPUT_FILES_THAT_ARE_HASHED_INTO_THE_REPORT) + [find_the_name_of_the_readme_of_the_repository()]:
    link_or_write(relative_path)
  for recipe_directory in sorted(path for path in (PROJECT_ROOT / "recipes").iterdir() if path.is_dir()):
    (root / "recipes" / recipe_directory.name).mkdir(parents=True, exist_ok=True)
    for file_name in ("LINKED_LIBRARIES.json", "README.md"):
      if (recipe_directory / file_name).is_file():
        link_or_write(f"recipes/{recipe_directory.name}/{file_name}")
  files_of_the_typed_statements = {relative_path for facts in TYPED_FACTS_ABOUT_THE_FOUR_NPM_PACKAGES.values() for relative_path, _ in facts["evidence"]}
  for relative_path in sorted(files_of_the_typed_statements | set(EXPECTED_DATA_FILES_WITH_VALUES_TAKEN_FROM_CIRCOMLIBJS) | set(EXPECTED_SPEC_FILES_THAT_SAY_VALUES_WERE_TAKEN_FROM_CIRCOMLIB)):
    link_or_write(relative_path)
  for directory in ("circuits/shared", "circuits/level_b", "circuits/generated"):
    for path in sorted((PROJECT_ROOT / directory).glob("*.circom")):
      link_or_write(path.relative_to(PROJECT_ROOT).as_posix())
  for relative_path, text in added_files.items():
    (root / relative_path).parent.mkdir(parents=True, exist_ok=True)
    (root / relative_path).write_text(text, encoding="utf-8")


def run_the_tool_on_a_mini_tree(python_with_packaging: str, replaced_texts: Dict[str, str], added_files: Dict[str, str]) -> Tuple[int, str, Optional[Dict[str, Any]], Optional[str]]:
  with tempfile.TemporaryDirectory() as temporary_name:
    root = Path(temporary_name) / "tree"
    output = Path(temporary_name) / "out"
    make_a_mini_tree_of_the_files_that_the_tool_reads(root, replaced_texts, added_files)
    completed = run_a_program([python_with_packaging, PROJECT_ROOT / RELATIVE_PATH_OF_THE_TOOL, "--project-root", root, "--output-directory", output])
    if completed.returncode != 0:
      return completed.returncode, completed.stderr, None, None
    return 0, completed.stderr, json.loads((output / FILE_NAME_OF_THE_JSON_REPORT).read_text(encoding="utf-8")), (output / FILE_NAME_OF_THE_MARKDOWN_REPORT).read_text(encoding="utf-8")


def find_an_npm_entry(report: Dict[str, Any], name: str) -> Dict[str, Any]:
  matches = [entry for entry in report["npm"]["packages"] if entry["name"] == name]
  require(len(matches) >= 1, f"the planted report has no npm package {name}")
  return matches[0]


def make_the_cases_of_the_tool_on_damaged_inputs(view: View) -> List[Tuple[str, Dict[str, str], Dict[str, str], Callable[[Optional[Dict[str, Any]], Optional[str], str], None]]]:
  """Each case: its name, the files whose text is replaced, the files that are added, and a function that reads (report, markdown, error text of the run) and raises when the tool did not do what it must."""
  lock_text = (PROJECT_ROOT / "DEPENDENCIES.lock.json").read_text(encoding="utf-8")
  package_lock_text = (PROJECT_ROOT / "package-lock.json").read_text(encoding="utf-8")
  package_json_text = (PROJECT_ROOT / "package.json").read_text(encoding="utf-8")
  poseidon_text = (PROJECT_ROOT / "spec/poseidon_bn254_parameters.json").read_text(encoding="utf-8")
  linked_libraries_text_of_r9 = (PROJECT_ROOT / "recipes/r9-hidden-qualification/LINKED_LIBRARIES.json").read_text(encoding="utf-8")
  require('"licence_spdx_identifier": "Apache-2.0"' in linked_libraries_text_of_r9, "the planted damage to the linked libraries of R9 does not apply: the file has changed its shape")

  def with_the_licence_of_an_npm_package_set_to(name: str, declared: str) -> str:
    def edit(document: Any) -> None:
      for entry in document["npm"]["packages"]:
        if entry["name"] == name:
          entry["declared_license"] = declared
    return edit_a_json_text(lock_text, edit)

  def with_the_licence_of_a_python_package_set_to(name: str, declared: str) -> str:
    def edit(document: Any) -> None:
      for entry in document["pip"]["python3_12"]["packages"]:
        if entry["name"] == name:
          entry["declared_license"] = declared
    return edit_a_json_text(lock_text, edit)

  def a_run_time_dependency_is_added(document: Any) -> None:
    document["packages"][""]["dependencies"]["circomlibjs"] = "0.1.7"

  def a_run_time_dependency_that_the_lock_lacks_is_added(document: Any) -> None:
    document["packages"][""]["dependencies"]["no-such-package"] = "1.0.0"

  def require_that_it_refuses(report: Optional[Dict[str, Any]], error: str, fragment: str) -> None:
    require(report is None and fragment in error, f"the tool did not stop with a message that holds {fragment!r}: {'it wrote a report' if report is not None else error[-300:]}")

  def require_a_category(report: Optional[Dict[str, Any]], name: str, category: str, in_the_copyleft_list: bool, in_the_unknown_list: bool) -> None:
    require(report is not None, "the tool stopped on a planted licence text that it must classify")
    entry = find_an_npm_entry(report, name)
    require(entry["licence"]["category"] == category, f"{name} is reported as {entry['licence']['category']!r}, not {category!r}")
    require(any(item["name"] == name for item in report["copyleft_packages"]) == in_the_copyleft_list, f"{name} {'is not' if in_the_copyleft_list else 'is'} in the list of the copyleft packages")
    require(any(item["name"] == name for item in report["unknown_or_unrecognised_licences"]) == in_the_unknown_list, f"{name} {'is not' if in_the_unknown_list else 'is'} in the list of the unknown licences")

  committed = view.report

  def baseline(report: Optional[Dict[str, Any]], markdown: Optional[str], error: str) -> None:
    require(report is not None, f"the tool stopped on the unchanged inputs: {error[-300:]}")
    for member in ("npm", "python_environments", "copyleft_packages", "unknown_or_unrecognised_licences", "data_files_with_values_taken_from_a_copyleft_package", "vendored_circuits", "linked_libraries"):
      require(report[member] == committed[member], f"the report made from the unchanged inputs differs from the committed report in {member}: the report depends on something that is not an input")

  return [
      ("the unchanged inputs give the committed facts", {}, {}, baseline),
      ("a package that declares an unrecognised licence is listed as unknown, not accepted", {"DEPENDENCIES.lock.json": with_the_licence_of_an_npm_package_set_to("ejs", "WTFPL")}, {},
       lambda report, markdown, error: require_a_category(report, "ejs", "unknown_or_unrecognised", False, True)),
      ("a package that offers a copyleft alternative is listed with the copyleft packages", {"DEPENDENCIES.lock.json": with_the_licence_of_an_npm_package_set_to("ejs", "MIT OR GPL-3.0")}, {},
       lambda report, markdown, error: require_a_category(report, "ejs", "permissive_by_a_choice_of_alternatives", True, False)),
      ("a package whose licence is a copyleft one AND another is copyleft", {"DEPENDENCIES.lock.json": with_the_licence_of_an_npm_package_set_to("ejs", "MIT AND GPL-3.0")}, {},
       lambda report, markdown, error: require_a_category(report, "ejs", "copyleft", True, False)),
      ("an expression that mixes OR and AND is unknown, not accepted", {"DEPENDENCIES.lock.json": with_the_licence_of_an_npm_package_set_to("ejs", "(MIT AND ISC) OR GPL-3.0")}, {},
       lambda report, markdown, error: require_a_category(report, "ejs", "unknown_or_unrecognised", False, True)),
      ("a Python package that declares a copyleft licence is listed with the copyleft packages",
       {"DEPENDENCIES.lock.json": with_the_licence_of_a_python_package_set_to("PyYAML", "GPL-2.0-or-later")}, {},
       lambda report, markdown, error: require(report is not None and any(item["where"] == "python3_12" and item["name"] == "PyYAML" for item in report["copyleft_packages"]), "PyYAML, planted as GPL-2.0-or-later, is not in the list of the copyleft packages")),
      ("a package that becomes a run-time dependency is reported as one (the walk follows the edges of package-lock.json)",
       {"package-lock.json": edit_a_json_text(package_lock_text, a_run_time_dependency_is_added)}, {},
       lambda report, markdown, error: require(report is not None and find_an_npm_entry(report, "circomlibjs")["use"] == USE_TEXT_OF_THE_NPM_RUN_TIME_PACKAGES, "circomlibjs, planted as a run-time dependency, is not reported as one")),
      ("a run-time dependency that the lock file lacks stops the report",
       {"package-lock.json": edit_a_json_text(package_lock_text, a_run_time_dependency_that_the_lock_lacks_is_added)}, {},
       lambda report, markdown, error: require_that_it_refuses(report, error, "has no entry for the runtime dependency no-such-package")),
      ("a typed statement that is no longer true stops the report (package.json no longer names circomlibjs)",
       {"package.json": package_json_text.replace('"circomlibjs"', '"circomlibjx"')}, {},
       lambda report, markdown, error: require_that_it_refuses(report, error, "says that package.json holds")),
      ("a data file whose statement is no longer true stops the report (the version in the statement is another)",
       {"spec/poseidon_bn254_parameters.json": poseidon_text.replace("copied unmodified from circomlibjs 0.1.7", "copied unmodified from circomlibjs 0.1.6")}, {},
       lambda report, markdown, error: require_that_it_refuses(report, error, "says that spec/poseidon_bn254_parameters.json holds")),
      ("two licences that disagree stop the report (package.json says MIT, pyproject.toml says GPL-3.0-only)",
       {"package.json": package_json_text.replace('"license": "GPL-3.0-only"', '"license": "MIT"')}, {},
       lambda report, markdown, error: require_that_it_refuses(report, error, "pyproject.toml states the licence 'GPL-3.0-only' and package.json states 'MIT'")),
      ("a linked library that states an unrecognised licence is listed as unknown, not accepted",
       {"recipes/r9-hidden-qualification/LINKED_LIBRARIES.json": linked_libraries_text_of_r9.replace('"licence_spdx_identifier": "Apache-2.0"', '"licence_spdx_identifier": "WTFPL"')}, {},
       lambda report, markdown, error: require(report is not None and any(item["where"] == "linked library of r9-hidden-qualification" and item["declared"] == "WTFPL" for item in report["unknown_or_unrecognised_licences"]),
                                               "a linked library of R9 was planted with the licence WTFPL and the report does not list it as unknown")),
      ("a LICENSE file changes the report", {}, {"LICENSE": "planted for the test\n"},
       lambda report, markdown, error: require(report is not None and markdown is not None and report["declared_licence_of_this_repository"]["a_license_file_is_present"] is True and "A `LICENSE` file is present" in markdown, "a LICENSE file was planted and the report does not say that it is present")),
      ("a licence header line in a file of the repository's own code is listed", {}, {"python/planted_file.py": "# " + SPDX_MARKER_THAT_A_LICENCE_HEADER_LINE_HOLDS + ": GPL-3.0-only\n"},
       lambda report, markdown, error: require(report is not None and report["declared_licence_of_this_repository"]["files_of_its_own_code_with_a_licence_identifier_of_their_own"] == ["python/planted_file.py"], "a licence header line was planted in python/planted_file.py and the report does not list that file")),
      ("a README that uses an icon says that the notice is needed", {find_the_name_of_the_readme_of_the_repository(): (PROJECT_ROOT / find_the_name_of_the_readme_of_the_repository()).read_text(encoding="utf-8") + "\n<svg></svg>\n"}, {},
       lambda report, markdown, error: require(report is not None and report["icons"]["lucide_notice_needed_in_the_readmes"] is True, "an <svg> was planted in the README and the report does not say that the Lucide notice is needed")),
  ]


def run_the_check_option_of_the_tool_on_report_files_that_differ(view: View, python_with_packaging: str) -> List[Dict[str, Any]]:
  """`--check` writes nothing and says which file differs: exit 0 for the files that the tool writes, exit 1 naming exactly the file that differs (a letter changed, or the file is missing)."""
  results: List[Dict[str, Any]] = []
  for case_name, json_text, markdown_text, expected_exit_code, name_that_the_message_must_hold, name_that_it_must_not_hold in (
      ("files that are what the tool writes", view.fresh_json_text, view.fresh_markdown_text, 0, "identical", FILE_NAME_OF_THE_JSON_REPORT),
      ("a JSON file that differs by one letter", view.fresh_json_text.replace("NOT MET", "NOT MeT", 1), view.fresh_markdown_text, 1, FILE_NAME_OF_THE_JSON_REPORT, FILE_NAME_OF_THE_MARKDOWN_REPORT),
      ("a Markdown file that differs by one letter", view.fresh_json_text, view.fresh_markdown_text.replace("NOT MET", "NOT MeT", 1), 1, FILE_NAME_OF_THE_MARKDOWN_REPORT, FILE_NAME_OF_THE_JSON_REPORT),
      ("a Markdown file that is missing", view.fresh_json_text, None, 1, FILE_NAME_OF_THE_MARKDOWN_REPORT, FILE_NAME_OF_THE_JSON_REPORT)):
    with tempfile.TemporaryDirectory() as temporary_name:
      directory = Path(temporary_name)
      (directory / FILE_NAME_OF_THE_JSON_REPORT).write_text(json_text, encoding="utf-8")
      if markdown_text is not None:
        (directory / FILE_NAME_OF_THE_MARKDOWN_REPORT).write_text(markdown_text, encoding="utf-8")
      completed = run_a_program([python_with_packaging, PROJECT_ROOT / RELATIVE_PATH_OF_THE_TOOL, "--check", "--output-directory", directory])
      message = completed.stdout + completed.stderr
      require(completed.returncode == expected_exit_code, f"the tool with --check on {case_name} exits with {completed.returncode}, not {expected_exit_code}: {message[-300:]}")
      require(name_that_the_message_must_hold in message, f"the tool with --check on {case_name} does not say {name_that_the_message_must_hold!r}: {message[-300:]}")
      if expected_exit_code != 0:
        require(name_that_it_must_not_hold not in message, f"the tool with --check on {case_name} names {name_that_it_must_not_hold!r}, which does not differ: {message[-300:]}")
      require((directory / FILE_NAME_OF_THE_JSON_REPORT).read_text(encoding="utf-8") == json_text, f"the tool with --check on {case_name} changed the JSON file (--check writes nothing)")
      require(((directory / FILE_NAME_OF_THE_MARKDOWN_REPORT).read_text(encoding="utf-8") if (directory / FILE_NAME_OF_THE_MARKDOWN_REPORT).exists() else None) == markdown_text,
              f"the tool with --check on {case_name} changed or made the Markdown file (--check writes nothing)")
    results.append({"case": "--check on " + case_name, "exit_code_of_the_tool": completed.returncode})
  return results


def check_5_the_tool_never_accepts_a_damaged_input_silently_or_raise(view: View, evidence: Dict[str, Any]) -> None:
  python_with_packaging = find_a_python_that_has_packaging_and_tomllib()
  results = []
  for name, replaced_texts, added_files, expectation in make_the_cases_of_the_tool_on_damaged_inputs(view):
    exit_code, error_text, report, markdown = run_the_tool_on_a_mini_tree(python_with_packaging, replaced_texts, added_files)
    try:
      expectation(report, markdown, error_text)
    except AssertionError as problem:
      raise AssertionError(f"the tool on damaged inputs ({name}): {problem}") from problem
    results.append({"case": name, "exit_code_of_the_tool": exit_code})
  results.extend(run_the_check_option_of_the_tool_on_report_files_that_differ(view, python_with_packaging))
  for declared_text, category, joined_by in TYPED_CASES_OF_THE_CLASSIFICATION:
    classified = report_tool.classify_a_declared_licence_text(declared_text)
    require(classified["category"] == category and classified["joined_by"] == joined_by, f"the declared text {declared_text!r} is classified as {classified['category']!r} joined by {classified['joined_by']!r}, not {category!r} joined by {joined_by!r}")
  # The oracle of check 1 (the flags of package-lock.json) is tried on a typed lock of its own: the real lock file has entries flagged `dev` and entries without a flag, and none flagged `devOptional`
  # alone, so the branch for that flag cannot be seen on the real data (found by the mutation meta-test of this gate, 2026-12-17: a version of the oracle that forgot the flag survived).
  typed_lock_for_the_oracle_of_the_npm_flags = {"packages": {
      "": {"name": "root", "version": "1.0.0"},
      "node_modules/a-run-time-package": {"version": "1.0.0"},
      "node_modules/a-development-package": {"version": "2.0.0", "dev": True},
      "node_modules/a-development-package-that-is-also-optional": {"version": "3.0.0", "devOptional": True},
      "node_modules/an-optional-run-time-package": {"version": "4.0.0", "optional": True},
      "node_modules/a-run-time-package/node_modules/a-nested-package": {"version": "5.0.0"},
      "node_modules/an-alias": {"name": "the-real-name-of-the-alias", "version": "6.0.0"}}}
  found_by_the_oracle_of_the_npm_flags = list_the_npm_packages_that_npm_flags_as_not_only_for_development(typed_lock_for_the_oracle_of_the_npm_flags)
  expected_by_the_oracle_of_the_npm_flags = {("a-run-time-package", "1.0.0"), ("an-optional-run-time-package", "4.0.0"), ("a-nested-package", "5.0.0"), ("the-real-name-of-the-alias", "6.0.0")}
  require(found_by_the_oracle_of_the_npm_flags == expected_by_the_oracle_of_the_npm_flags,
          f"the oracle that reads the flags of package-lock.json gives {sorted(found_by_the_oracle_of_the_npm_flags)} for a typed lock file, not {sorted(expected_by_the_oracle_of_the_npm_flags)} (a package flagged `dev` or `devOptional` is a development package; a nested one and an alias are named as npm names them)")
  evidence["check_5"] = {"cases_of_the_tool_on_damaged_inputs": results, "classification_cases": len(TYPED_CASES_OF_THE_CLASSIFICATION), "typed_entries_of_the_lock_for_the_oracle_of_the_npm_flags": 6}
  print(f"      {len(results)} runs of the tool on copies of the inputs with one planted defect each did what they must; {len(TYPED_CASES_OF_THE_CLASSIFICATION)} declared texts are classified as typed")


# ================================================================================================================================================ check 6

def require_that_the_damage_is_refused(check_function: Callable[[View, Dict[str, Any]], None], damaged_view: View, name_of_the_damage: str, fragment_of_the_refusal: str) -> Dict[str, str]:
  try:
    check_function(damaged_view, {})
  except AssertionError as refusal:
    require(fragment_of_the_refusal in str(refusal), f"the damage {name_of_the_damage!r} was refused, but not for the reason named ({fragment_of_the_refusal!r}): {refusal}")
    return {"damage": name_of_the_damage, "refused_by": check_function.__name__, "reason_starts": str(refusal)[:150]}
  raise AssertionError(f"the damage {name_of_the_damage!r} was NOT refused by {check_function.__name__}")


def with_a_damaged_report(view: View, damage: Callable[[Dict[str, Any]], None]) -> View:
  damaged = copy.deepcopy(view.report)
  damage(damaged)
  require(damaged != view.report, "a planted damage did not change the report (the damage is void)")
  return dataclasses.replace(view, report=damaged)


def with_a_damaged_lock(view: View, damage: Callable[[Dict[str, Any]], None]) -> View:
  damaged = copy.deepcopy(view.lock)
  damage(damaged)
  require(damaged != view.lock, "a planted damage did not change the lock file (the damage is void)")
  return dataclasses.replace(view, lock=damaged)


def run_the_negative_controls_or_raise(view: View, evidence: Dict[str, Any]) -> None:
  refusals: List[Dict[str, str]] = []

  def npm_entry(report: Dict[str, Any], name: str) -> Dict[str, Any]:
    return find_an_npm_entry(report, name)

  def python_entry(report: Dict[str, Any], environment_name: str, name: str) -> Dict[str, Any]:
    return [entry for entry in report["python_environments"][environment_name]["packages"] if entry["name"] == name][0]

  def a_run_time_package_becomes_development(report: Dict[str, Any]) -> None:
    npm_entry(report, "snarkjs")["use"] = USE_TEXT_OF_THE_DEVELOPMENT_AND_BUILD_PACKAGES

  def a_copyleft_package_becomes_permissive(report: Dict[str, Any]) -> None:
    npm_entry(report, "snarkjs")["licence"]["category"] = "permissive"

  def a_development_package_becomes_run_time(report: Dict[str, Any]) -> None:
    python_entry(report, "python3_12", "build")["use"] = USE_TEXT_OF_THE_PYTHON_RUN_TIME_PACKAGES

  def a_python_package_is_missing(report: Dict[str, Any]) -> None:
    report["python_environments"]["python3_12"]["packages"] = [entry for entry in report["python_environments"]["python3_12"]["packages"] if entry["name"] != "cffi"]

  def a_licence_text_that_nobody_judged(report: Dict[str, Any]) -> None:
    npm_entry(report, "ejs")["licence"]["declared_text"] = "Beerware"

  def the_copyleft_list_loses_snarkjs(report: Dict[str, Any]) -> None:
    report["copyleft_packages"] = [entry for entry in report["copyleft_packages"] if entry["name"] != "snarkjs"]

  def the_unknown_list_is_empty(report: Dict[str, Any]) -> None:
    report["unknown_or_unrecognised_licences"] = []

  def the_statement_about_snarkjs_loses_its_evidence(report: Dict[str, Any]) -> None:
    npm_entry(report, "snarkjs")["evidence_of_that_statement"] = npm_entry(report, "snarkjs")["evidence_of_that_statement"][:-1]

  def the_library_files_that_import_snarkjs_are_emptied(report: Dict[str, Any]) -> None:
    npm_entry(report, "snarkjs")["library_files_that_import_it"] = []

  def the_circomlib_includes_lose_a_file(report: Dict[str, Any]) -> None:
    del report["circuit_sources_that_include_templates_of_circomlib"][sorted(report["circuit_sources_that_include_templates_of_circomlib"])[0]]

  def the_data_files_lose_one_entry(report: Dict[str, Any]) -> None:
    report["data_files_with_values_taken_from_a_copyleft_package"] = report["data_files_with_values_taken_from_a_copyleft_package"][:1]

  def a_gpl_vendored_circuit_is_listed_as_mit(report: Dict[str, Any]) -> None:
    [entry for entry in report["vendored_circuits"] if entry["vendored_directory_name"] == "circom-ecdsa-p256"][0]["licence_name_as_stated_by_the_repository"] = "MIT"

  def the_status_says_met(report: Dict[str, Any]) -> None:
    report["rc_18_status"] = "MET"

  def the_word_compatible_appears_in_a_reason(report: Dict[str, Any]) -> None:
    report["why_rc_18_is_not_met"] = report["why_rc_18_is_not_met"] + ["All of these licences are compatible with GPL-3.0-only."]

  def the_contract_sentence_differs(report: Dict[str, Any]) -> None:
    report["contract_sentence_of_rc_18"] = "Licence is GPL-3.0-only and every dependency licence is fine."

  def a_licence_file_is_claimed_to_be_present(report: Dict[str, Any]) -> None:
    report["declared_licence_of_this_repository"]["a_license_file_is_present"] = not report["declared_licence_of_this_repository"]["a_license_file_is_present"]

  refusals.append(require_that_the_damage_is_refused(check_1_every_package_has_its_licence_category_and_use_or_raise, with_a_damaged_report(view, lambda report: report["npm"]["packages"].pop(0)),
                                                     "an npm package is missing from the report", "the npm packages of the report are not"))
  refusals.append(require_that_the_damage_is_refused(check_1_every_package_has_its_licence_category_and_use_or_raise, with_a_damaged_report(view, a_run_time_package_becomes_development),
                                                     "a run-time npm package is reported as development and build only", "npm use"))
  refusals.append(require_that_the_damage_is_refused(check_1_every_package_has_its_licence_category_and_use_or_raise, with_a_damaged_report(view, a_copyleft_package_becomes_permissive),
                                                     "a copyleft npm package is reported as permissive", "npm category"))
  refusals.append(require_that_the_damage_is_refused(check_1_every_package_has_its_licence_category_and_use_or_raise, with_a_damaged_report(view, a_development_package_becomes_run_time),
                                                     "a development package of Python is reported as a run-time package", "python3_12 use"))
  refusals.append(require_that_the_damage_is_refused(check_1_every_package_has_its_licence_category_and_use_or_raise, with_a_damaged_report(view, a_python_package_is_missing),
                                                     "a Python package is missing from the report", "python3_12: the Python packages of the report are not"))
  def the_lock_file_declares_a_licence_text_that_nobody_judged(lock: Dict[str, Any]) -> None:
    [entry for entry in lock["npm"]["packages"] if entry["name"] == "ejs"][0]["declared_license"] = "Beerware"

  refusals.append(require_that_the_damage_is_refused(check_1_every_package_has_its_licence_category_and_use_or_raise,
                                                     with_a_damaged_lock(with_a_damaged_report(view, a_licence_text_that_nobody_judged), the_lock_file_declares_a_licence_text_that_nobody_judged),
                                                     "a declared licence text that nobody has judged (in the lock file and in the report)", "nobody has judged"))
  refusals.append(require_that_the_damage_is_refused(check_2_the_copyleft_the_unknown_and_what_this_repository_does_with_them_or_raise, with_a_damaged_report(view, the_copyleft_list_loses_snarkjs),
                                                     "the copyleft list loses snarkjs", "the copyleft packages of the report are not"))
  refusals.append(require_that_the_damage_is_refused(check_2_the_copyleft_the_unknown_and_what_this_repository_does_with_them_or_raise, with_a_damaged_report(view, the_unknown_list_is_empty),
                                                     "the list of the unknown licences is emptied", "the unknown licences of the report are not"))
  refusals.append(require_that_the_damage_is_refused(check_2_the_copyleft_the_unknown_and_what_this_repository_does_with_them_or_raise, with_a_damaged_report(view, the_statement_about_snarkjs_loses_its_evidence),
                                                     "the statement about snarkjs loses a piece of its evidence", "the evidence of the statement about snarkjs lacks"))
  refusals.append(require_that_the_damage_is_refused(check_2_the_copyleft_the_unknown_and_what_this_repository_does_with_them_or_raise, with_a_damaged_report(view, the_library_files_that_import_snarkjs_are_emptied),
                                                     "the library files that import snarkjs are emptied", "the library files that the report says import snarkjs"))
  refusals.append(require_that_the_damage_is_refused(check_2_the_copyleft_the_unknown_and_what_this_repository_does_with_them_or_raise, with_a_damaged_report(view, the_circomlib_includes_lose_a_file),
                                                     "the circomlib includes lose a circuit source", "the circomlib includes of the report"))
  refusals.append(require_that_the_damage_is_refused(check_2_the_copyleft_the_unknown_and_what_this_repository_does_with_them_or_raise, with_a_damaged_report(view, the_data_files_lose_one_entry),
                                                     "the data files taken from circomlibjs lose one entry", "the data files of the report are not the typed two"))
  refusals.append(require_that_the_damage_is_refused(check_2_the_copyleft_the_unknown_and_what_this_repository_does_with_them_or_raise, with_a_damaged_report(view, a_gpl_vendored_circuit_is_listed_as_mit),
                                                     "a GPL vendored circuit is reported with the MIT licence", "vendored circom-ecdsa-p256"))
  refusals.append(require_that_the_damage_is_refused(check_3_the_contract_sentence_is_not_claimed_and_the_licences_of_this_repository_are_consistent_or_raise, with_a_damaged_report(view, the_status_says_met),
                                                     "the status of RC-18 says MET", "rc_18_status"))
  refusals.append(require_that_the_damage_is_refused(check_3_the_contract_sentence_is_not_claimed_and_the_licences_of_this_repository_are_consistent_or_raise, with_a_damaged_report(view, the_word_compatible_appears_in_a_reason),
                                                     "a reason calls the licences compatible", "outside the quoted sentence"))
  refusals.append(require_that_the_damage_is_refused(check_3_the_contract_sentence_is_not_claimed_and_the_licences_of_this_repository_are_consistent_or_raise, with_a_damaged_report(view, the_contract_sentence_differs),
                                                     "the contract sentence is changed", "the contract sentence of the report"))
  refusals.append(require_that_the_damage_is_refused(check_3_the_contract_sentence_is_not_claimed_and_the_licences_of_this_repository_are_consistent_or_raise, with_a_damaged_report(view, a_licence_file_is_claimed_to_be_present),
                                                     "the report says a LICENSE file is present when it is not", "a LICENSE file is present"))
  refusals.append(require_that_the_damage_is_refused(check_3_the_contract_sentence_is_not_claimed_and_the_licences_of_this_repository_are_consistent_or_raise,
                                                     dataclasses.replace(view, sha256_of_the_file_named_license_at_the_project_root="0" * 64),
                                                     "the LICENSE file is not the text of the GNU General Public License", "unmodified text of the GNU General Public License"))
  refusals.append(require_that_the_damage_is_refused(check_3_the_contract_sentence_is_not_claimed_and_the_licences_of_this_repository_are_consistent_or_raise,
                                                     dataclasses.replace(view, files_with_a_licence_header_line=view.files_with_a_licence_header_line + ("python/planted_file.py",)),
                                                     "a file with a licence header is not listed in the report", "licence identifier of their own"))
  refusals.append(require_that_the_damage_is_refused(check_3_the_contract_sentence_is_not_claimed_and_the_licences_of_this_repository_are_consistent_or_raise,
                                                     with_a_damaged_lock(view, lambda lock: lock["pip"]["python3_12"].update(packages=[entry for entry in lock["pip"]["python3_12"]["packages"] if entry["name"] != "PyYAML"])),
                                                     "the lock file lacks a pin of requirements-dev.txt", "the lock file is out of date"))
  refusals.append(require_that_the_damage_is_refused(check_3_the_contract_sentence_is_not_claimed_and_the_licences_of_this_repository_are_consistent_or_raise,
                                                     dataclasses.replace(view, readme_texts=dict(view.readme_texts, **{find_the_name_of_the_readme_of_the_repository(): view.readme_texts[find_the_name_of_the_readme_of_the_repository()] + "\n<svg></svg>\n"})),
                                                     "a README uses an icon and the report says that none does", "an icon needs the Lucide notice"))
  refusals.append(require_that_the_damage_is_refused(check_4_the_report_is_made_again_byte_for_byte_and_the_two_files_agree_or_raise,
                                                     dataclasses.replace(view, report_markdown_text=view.report_markdown_text.replace("NOT MET", "NOT MeT", 1)), "the Markdown file differs by one letter", "committed Markdown report does not equal"))
  refusals.append(require_that_the_damage_is_refused(check_4_the_report_is_made_again_byte_for_byte_and_the_two_files_agree_or_raise,
                                                     dataclasses.replace(view, report_json_text=view.report_json_text.replace("NOT MET", "NOT MeT", 1)), "the JSON file differs by one letter", "committed JSON report does not equal"))
  refusals.append(require_that_the_damage_is_refused(check_4_the_report_is_made_again_byte_for_byte_and_the_two_files_agree_or_raise,
                                                     dataclasses.replace(view, exit_code_of_the_check_run=1), "the tool's own --check run reports a difference", "--check"))
  refusals.append(require_that_the_damage_is_refused(check_4_the_report_is_made_again_byte_for_byte_and_the_two_files_agree_or_raise,
                                                     dataclasses.replace(view, second_fresh_json_text=view.second_fresh_json_text.replace("NOT MET", "NOT MeT", 1)), "two fresh runs do not give the same bytes", "run twice"))
  refusals.append(require_that_the_damage_is_refused(check_4_the_report_is_made_again_byte_for_byte_and_the_two_files_agree_or_raise,
                                                     dataclasses.replace(view, sha256_of_the_lock_file="0" * 64), "the lock file hash that this gate computes is another", "the report names the lock file SHA-256"))
  refusals.append(require_that_the_damage_is_refused(check_4_the_report_is_made_again_byte_for_byte_and_the_two_files_agree_or_raise,
                                                     dataclasses.replace(view, sha256_of_each_input_file_computed_here=dict(view.sha256_of_each_input_file_computed_here, **{"package.json": "0" * 64})),
                                                     "the hash of an input file is another", "the hashes of the input files in the report"))
  damaged_row_text = view.report_markdown_text.replace("| `snarkjs` | 0.8.0 | GPL-3.0 | copyleft |", "| `snarkjs` | 0.8.0 | GPL-3.0 | permissive |", 1)
  require(damaged_row_text != view.report_markdown_text, "the planted damage to a row of the Markdown table did not change the text (the damage is void)")
  refusals.append(require_that_the_damage_is_refused(check_4_the_report_is_made_again_byte_for_byte_and_the_two_files_agree_or_raise,
                                                     dataclasses.replace(view, report_markdown_text=damaged_row_text, fresh_markdown_text=damaged_row_text, second_fresh_markdown_text=damaged_row_text),
                                                     "a row of the Markdown table says permissive where the JSON file says copyleft", "the npm table of the Markdown file"))
  for check_function in (check_1_every_package_has_its_licence_category_and_use_or_raise, check_2_the_copyleft_the_unknown_and_what_this_repository_does_with_them_or_raise,
                         check_3_the_contract_sentence_is_not_claimed_and_the_licences_of_this_repository_are_consistent_or_raise, check_4_the_report_is_made_again_byte_for_byte_and_the_two_files_agree_or_raise):
    check_function(view, {})  # the real files still pass every check: the damages above were made on copies
  evidence["check_6_planted_damage_refused"] = refusals
  print(f"      {len(refusals)} planted damages refused, each by the check named and for the reason named; the real report passes checks 1 to 4")


# ================================================================================================================================================ the list of the checks

STATE_OF_THE_RUN: Dict[str, Any] = {}


def get_the_view_of_the_real_tree() -> View:
  if "view" not in STATE_OF_THE_RUN:
    STATE_OF_THE_RUN["view"] = read_the_view_of_the_real_tree()
  return STATE_OF_THE_RUN["view"]


def make_a_check_that_reads_the_real_tree(number: int, label: str, check_function: Callable[[View, Dict[str, Any]], None]) -> Callable[[Dict[str, Any]], None]:
  def run_one_check(evidence: Dict[str, Any]) -> None:
    print(f"[{number}/6] {label} ...")
    check_function(get_the_view_of_the_real_tree(), evidence)
    print("      PASS")
  run_one_check.__name__ = "run_check_" + str(number)
  return run_one_check


NUMBER_OF_CHECKS = 6
CHECKS = [
  ("every package, its category and its use", make_a_check_that_reads_the_real_tree(1, "every package of the lock file with its declared text, its category and its use (npm flags, a second reading of the METADATA files)",
                                                                                     check_1_every_package_has_its_licence_category_and_use_or_raise)),
  ("the copyleft and the unknown", make_a_check_that_reads_the_real_tree(2, "the copyleft and unknown lists, the four statements with their evidence, the data files, the vendored circuits",
                                                                          check_2_the_copyleft_the_unknown_and_what_this_repository_does_with_them_or_raise)),
  ("the contract sentence is not claimed", make_a_check_that_reads_the_real_tree(3, "RC-18 NOT MET with its reasons and options, the draft's licence, LICENSE file, headers, icons, the lock file is current",
                                                                                  check_3_the_contract_sentence_is_not_claimed_and_the_licences_of_this_repository_are_consistent_or_raise)),
  ("the report is made again", make_a_check_that_reads_the_real_tree(4, "the tool's --check run and two fresh runs give the committed bytes; the hashes; the Markdown says what the JSON says",
                                                                      check_4_the_report_is_made_again_byte_for_byte_and_the_two_files_agree_or_raise)),
  ("the tool on damaged inputs", make_a_check_that_reads_the_real_tree(5, "the tool on copies of the inputs with one planted defect each; the classification cases",
                                                                        check_5_the_tool_never_accepts_a_damaged_input_silently_or_raise)),
  ("negative controls", make_a_check_that_reads_the_real_tree(6, "planted damage is refused by the check named", run_the_negative_controls_or_raise))]
if len(CHECKS) != NUMBER_OF_CHECKS:
  raise AssertionError("NUMBER_OF_CHECKS must be the number of checks in CHECKS")


def main() -> None:
  started_at = time.monotonic()
  print("=== Phase 8 gate C8.7: THE DEPENDENCY LICENCE REPORT ===")
  evidence: Dict[str, Any] = {"written_by_gate": Path(__file__).name}
  for _description, check in CHECKS:
    check(evidence)
  evidence["gate_seconds"] = round(time.monotonic() - started_at, 1)
  toolchain.write_evidence_json("phase_c8_7_dependency_licence_report", evidence)
  print()
  print(f"=== ALL PHASE 8 DEPENDENCY LICENCE REPORT (C8.7) CHECKS PASS === ({evidence['gate_seconds']} s)")


if __name__ == "__main__":
  main()
