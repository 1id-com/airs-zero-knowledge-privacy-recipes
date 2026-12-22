"""Writes docs/DEPENDENCY_LICENCE_REPORT.json and docs/DEPENDENCY_LICENCE_REPORT.md: the licences of everything that the two packages and their build depend on, as an honest REPORT
(contract row RC-18; gate C8.7; DECISIONS F64).

WHAT THIS REPORT IS AND IS NOT. It states, for every package of DEPENDENCIES.lock.json, the licence that the package DECLARES, what the package is used for here (computed from the manifests),
and, for every copyleft and every unknown licence, what this repository's own files do with it. It then says in plain words that the contract sentence of RC-18 ("Licence is GPL-3.0-only and every
dependency licence is compatible") is NOT met as it stands: its first half is true (the human chose GPL-3.0-only, option (a) of section 5 of the contract: D-3, F-Q4, F80) and its second half is not
established here. It does not choose a licence, it does not say that any combination of licences is compatible, and it is not legal advice.

INPUTS (every one is a committed file, so a second run gives the same bytes; the SHA-256 of each is in the report): DEPENDENCIES.lock.json (made by tools/write_dependency_provenance.py), package.json,
package-lock.json, pyproject.toml, requirements-dev.txt, recipes/*/LINKED_LIBRARIES.json, circuits/third_party/MANIFEST.json, the circuit sources (their `include` lines), the library files
(their imports) and the text files named in the two typed tables below. ONE input is not a file of the repository: the requirements that the INSTALLED Python distributions declare (their METADATA,
read with importlib.metadata of the interpreter that runs this tool); the report records them (`requires_installed_distributions`) so that a reader can see what the use is computed from, and the gate
compares them with a second reading of the METADATA files.

HOW "USE" IS COMPUTED. npm: the packages that npm reaches from the `dependencies` of package.json by walking the dependency edges of package-lock.json (with npm's resolution: the nearest
`node_modules` directory up the tree) are `runtime of the npm package`; the others are `development and build only`. Python (the environment of Python 3.12): the distributions that are reached from
the `dependencies` of pyproject.toml through the requirements that the installed distributions declare are `runtime of the Python package`; those reached only from an optional extra of pyproject.toml
are `optional extra: <name>`; the others are `development and build only`. The environment of Python 3.9 cannot be read from here, so its use is taken BY NAME from the Python 3.12 result and the report
says so.

Usage: .venv312/bin/python tools/write_the_dependency_licence_report.py [--check] [--project-root DIRECTORY] [--output-directory DIRECTORY]
  without an option: writes the two files into docs/; with --check: writes nothing and exits 1 when a file differs from what would be written; --project-root reads the inputs from another
  directory (gate C8.7 uses it on a copy of the inputs that has one planted defect); --output-directory writes (or, with --check, reads) the two files there instead of in docs/ of the project root.
Exit codes: 0 written (or identical with --check); 1 a file differs (--check) or an input is unusable (the message says which); 2 usage.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.metadata
import json
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent
FILE_NAME_OF_THE_JSON_REPORT = "DEPENDENCY_LICENCE_REPORT.json"
FILE_NAME_OF_THE_MARKDOWN_REPORT = "DEPENDENCY_LICENCE_REPORT.md"
FORMAT_NAME_OF_THE_REPORT = "airs-zkpr-dependency-licence-report-v1"

SENTENCE_OF_CONTRACT_ROW_RC_18 = "Licence is GPL-3.0-only and every dependency licence is compatible."
THE_THREE_OPTIONS_OF_SECTION_5_OF_THE_CONTRACT = (
    "(a) accept GPL-3.0 for the repository and change the draft;",
    "(b) find or write a permissively licensed verifier and keep circom/snarkjs as build-time tools only (needs a legal check that the compiled circuits are not encumbered);",
    "(c) choose another toolchain.",
)

# ------------------------------------------------------------------------------------------------------------------------------------------------------------------ licence classification
LICENCE_TOKENS_THAT_ARE_PERMISSIVE = frozenset({
    "MIT", "MIT-0", "BSD-2-Clause", "BSD-3-Clause", "ISC", "Apache-2.0", "0BSD", "Unlicense", "CC0-1.0", "BlueOak-1.0.0", "Python-2.0", "PSF-2.0", "Zlib"})
PREFIXES_OF_LICENCE_TOKENS_THAT_ARE_COPYLEFT = ("GPL", "AGPL", "LGPL", "MPL", "EPL", "EUPL", "CDDL", "CC-BY-SA", "SSPL", "OSL", "CPL")
SPDX_IDENTIFIER_FOR_EACH_LICENCE_CLASSIFIER_TEXT = {
    "License :: OSI Approved :: MIT License": "MIT",
    "License :: OSI Approved :: Apache Software License": "Apache-2.0",
    "License :: OSI Approved :: BSD License": "BSD-3-Clause",
    "License :: OSI Approved :: ISC License (ISCL)": "ISC",
    "License :: OSI Approved :: Python Software Foundation License": "PSF-2.0",
}
DECLARED_TEXTS_THAT_MEAN_NO_LICENCE_WAS_DECLARED = frozenset({"", "UNKNOWN", "NONE"})
# A licence classifier of PyPI ("License :: OSI Approved :: ...") that is not one of the five above is judged by these fragments: a classifier that names a copyleft licence is copyleft, any other is unrecognised.
FRAGMENTS_OF_LICENCE_CLASSIFIER_TEXTS_THAT_NAME_A_COPYLEFT_LICENCE = ("GNU", "GPL", "Mozilla Public", "Eclipse Public", "Common Development and Distribution", "European Union Public")


def classify_a_declared_licence_text(declared_licence_text: Optional[str]) -> Dict[str, Any]:
  """Turns what a package declares into tokens and one category. The category is one of: `permissive`, `permissive_by_a_choice_of_alternatives` (an OR expression with a permissive alternative, so the
  user of the package may take that alternative), `copyleft` (a token that starts with GPL, AGPL, LGPL, MPL, ... without a permissive alternative), `unknown_or_unrecognised` (nothing declared, or a token
  that this tool does not know: never silently accepted)."""
  declared_text = "" if declared_licence_text is None else str(declared_licence_text).strip()
  if declared_text.upper() in DECLARED_TEXTS_THAT_MEAN_NO_LICENCE_WAS_DECLARED:
    return {"declared_text": declared_text, "spdx_tokens": [], "joined_by": "none", "category": "unknown_or_unrecognised", "reason": "the package declares no licence in the field that was read"}
  if declared_text.startswith("License ::") and declared_text not in SPDX_IDENTIFIER_FOR_EACH_LICENCE_CLASSIFIER_TEXT:
    names_a_copyleft_licence = any(fragment in declared_text for fragment in FRAGMENTS_OF_LICENCE_CLASSIFIER_TEXTS_THAT_NAME_A_COPYLEFT_LICENCE)
    return {"declared_text": declared_text, "spdx_tokens": [], "joined_by": "none", "category": "copyleft" if names_a_copyleft_licence else "unknown_or_unrecognised",
            "reason": "a licence classifier that names a copyleft licence" if names_a_copyleft_licence else "a licence classifier that this report does not recognise"}
  normalised_text = SPDX_IDENTIFIER_FOR_EACH_LICENCE_CLASSIFIER_TEXT.get(declared_text, declared_text)
  expression_without_brackets = normalised_text.replace("(", " ").replace(")", " ")
  parts_split_on_the_operators = re.split(r"\s+(OR|AND)\s+", expression_without_brackets.strip())
  tokens = [parts_split_on_the_operators[index].strip() for index in range(0, len(parts_split_on_the_operators), 2)]
  operators = {parts_split_on_the_operators[index] for index in range(1, len(parts_split_on_the_operators), 2)}
  joined_by = "single" if not operators else ("OR" if operators == {"OR"} else ("AND" if operators == {"AND"} else "mixed"))
  kinds_of_the_tokens = []
  for token in tokens:
    if token in LICENCE_TOKENS_THAT_ARE_PERMISSIVE:
      kinds_of_the_tokens.append("permissive")
    elif token.startswith(PREFIXES_OF_LICENCE_TOKENS_THAT_ARE_COPYLEFT):
      kinds_of_the_tokens.append("copyleft")
    else:
      kinds_of_the_tokens.append("unrecognised")
  if "unrecognised" in kinds_of_the_tokens or joined_by == "mixed":
    category, reason = "unknown_or_unrecognised", "a token that this report does not recognise, or an expression that mixes OR and AND"
  elif joined_by == "OR" and "permissive" in kinds_of_the_tokens:
    category, reason = ("permissive" if "copyleft" not in kinds_of_the_tokens else "permissive_by_a_choice_of_alternatives"), "an OR expression that has a permissive alternative"
  elif "copyleft" in kinds_of_the_tokens:
    category, reason = "copyleft", "a copyleft token"
  else:
    category, reason = "permissive", "only permissive tokens"
  return {"declared_text": declared_text, "spdx_tokens": tokens, "joined_by": joined_by, "category": category, "reason": reason}


# ------------------------------------------------------------------------------------------------------------------------------------------------------------------ small readers
def read_text_file_of_the_repository(relative_path: str) -> str:
  return (PROJECT_ROOT / relative_path).read_text(encoding="utf-8")


def read_json_file_of_the_repository(relative_path: str) -> Any:
  return json.loads(read_text_file_of_the_repository(relative_path))


def sha256_hexadecimal_of_a_file_of_the_repository(relative_path: str) -> str:
  return hashlib.sha256((PROJECT_ROOT / relative_path).read_bytes()).hexdigest()


def find_the_name_of_the_readme_of_the_repository() -> str:
  """The README is `github-README.md` in the master tree and `README.md` in a checkout of the release repository (the release tool renames it)."""
  for name in ("github-README.md", "README.md"):
    if (PROJECT_ROOT / name).is_file():
      return name
  raise ValueError("the repository has neither github-README.md nor README.md")


def canonicalise_a_python_distribution_name(name: str) -> str:
  return re.sub(r"[-_.]+", "-", name).lower()


def read_the_runtime_and_extra_requirement_names_of_the_python_package(pyproject_text: str) -> Tuple[List[str], Dict[str, List[str]]]:
  """The names (not the pins) of the requirements of pyproject.toml: `dependencies = [...]` and each `name = [...]` line under `[project.optional-dependencies]`. This reads the two shapes that the
  file has and refuses any other shape (it does not guess)."""
  runtime_match = re.search(r"^dependencies = \[(.*?)\]", pyproject_text, re.S | re.M)
  if runtime_match is None:
    raise ValueError("pyproject.toml has no `dependencies = [...]` list")
  extras_match = re.search(r"^\[project\.optional-dependencies\]\n(.*?)(?=^\[|\Z)", pyproject_text, re.S | re.M)
  if extras_match is None:
    raise ValueError("pyproject.toml has no [project.optional-dependencies] table")

  def names_in_a_quoted_list(list_text: str) -> List[str]:
    return [canonicalise_a_python_distribution_name(re.match(r"[A-Za-z0-9][A-Za-z0-9._-]*", quoted).group(0)) for quoted in re.findall(r'"([^"]+)"', list_text)]

  extras: Dict[str, List[str]] = {}
  for line in extras_match.group(1).splitlines():
    line_match = re.fullmatch(r"([A-Za-z0-9_-]+) = \[(.*)\]", line.strip())
    if line_match is not None:
      extras[line_match.group(1)] = names_in_a_quoted_list(line_match.group(2))
  return names_in_a_quoted_list(runtime_match.group(1)), extras


def read_the_requirement_names_that_the_installed_python_distributions_declare() -> Dict[str, List[str]]:
  """For every distribution installed in the interpreter that runs this tool: the canonical names of the distributions that it requires WITHOUT an extra (a requirement whose marker names an
  `extra` is not installed by default, and a requirement whose marker is false in this interpreter is not required here)."""
  from packaging.requirements import Requirement
  names_required_by_each_distribution: Dict[str, List[str]] = {}
  for distribution in importlib.metadata.distributions():
    name_of_the_distribution = canonicalise_a_python_distribution_name(distribution.metadata["Name"])
    required_names: Set[str] = set()
    for requirement_text in distribution.requires or []:
      requirement = Requirement(requirement_text)
      if requirement.marker is not None and not requirement.marker.evaluate({"extra": ""}):
        continue
      required_names.add(canonicalise_a_python_distribution_name(requirement.name))
    names_required_by_each_distribution[name_of_the_distribution] = sorted(required_names)
  return names_required_by_each_distribution


def collect_the_names_reached_from_these_starting_names(starting_names: Sequence[str], edges: Dict[str, List[str]]) -> Set[str]:
  reached: Set[str] = set()
  pending = [name for name in starting_names]
  while pending:
    name = pending.pop()
    if name in reached or name not in edges:
      continue  # a name that is not installed here has no edges (a requirement whose marker is false for this system, or an environment that lacks it)
    reached.add(name)
    pending.extend(edges[name])
  return reached


# ------------------------------------------------------------------------------------------------------------------------------------------------------------------ npm use
def resolve_the_path_of_an_npm_dependency(path_of_the_requiring_package: str, dependency_name: str, paths_in_the_lock: Set[str]) -> Optional[str]:
  """npm's resolution: the nearest `node_modules` directory above the requiring package that holds the dependency."""
  current_path = path_of_the_requiring_package
  while True:
    candidate = (current_path + "/" if current_path else "") + "node_modules/" + dependency_name
    if candidate in paths_in_the_lock:
      return candidate
    if current_path == "":
      return None
    position_of_the_last_node_modules = current_path.rfind("node_modules/")
    current_path = current_path[:position_of_the_last_node_modules].rstrip("/") if position_of_the_last_node_modules > 0 else ""


def collect_the_npm_package_paths_reached_from_the_runtime_dependencies(package_lock: Dict[str, Any]) -> Set[str]:
  packages = package_lock["packages"]
  paths_in_the_lock = set(packages.keys())
  reached: Set[str] = set()
  pending: List[str] = []
  for dependency_name in sorted(packages[""].get("dependencies", {})):
    resolved_path = resolve_the_path_of_an_npm_dependency("", dependency_name, paths_in_the_lock)
    if resolved_path is None:
      raise ValueError(f"package-lock.json has no entry for the runtime dependency {dependency_name}")
    pending.append(resolved_path)
  while pending:
    path = pending.pop()
    if path in reached:
      continue
    reached.add(path)
    entry = packages[path]
    for dependency_name in sorted(list(entry.get("dependencies", {})) + list(entry.get("optionalDependencies", {}))):
      resolved_path = resolve_the_path_of_an_npm_dependency(path, dependency_name, paths_in_the_lock)
      if resolved_path is not None:
        pending.append(resolved_path)
  return reached


def list_the_npm_packages_that_require_each_package(package_lock: Dict[str, Any]) -> Dict[str, List[str]]:
  packages = package_lock["packages"]
  paths_in_the_lock = set(packages.keys())
  names_of_the_requiring_packages: Dict[str, Set[str]] = {}
  for path, entry in packages.items():
    if path == "":
      continue
    requiring_name = entry.get("name") or path.rsplit("node_modules/", 1)[1]
    for dependency_name in list(entry.get("dependencies", {})) + list(entry.get("optionalDependencies", {})):
      resolved_path = resolve_the_path_of_an_npm_dependency(path, dependency_name, paths_in_the_lock)
      if resolved_path is not None:
        names_of_the_requiring_packages.setdefault(resolved_path, set()).add(f"{requiring_name}@{entry['version']}")
  return {path: sorted(names) for path, names in names_of_the_requiring_packages.items()}


# ------------------------------------------------------------------------------------------------------------------------------------------------------------------ what the repository does with a package
# What the repository's own files do with the packages that are named in the licence decision, typed here and CHECKED by this tool and by gate C8.7 against the files that are named (a file
# that does not exist, or that does not contain the text, stops the report): `kind_of_use` is the plain statement; `evidence` is a list of (file, text that must appear in it).
TYPED_STATEMENTS_ABOUT_WHAT_THE_REPOSITORY_DOES_WITH_SOME_NPM_PACKAGES: Dict[str, Dict[str, Any]] = {
  "snarkjs": {
    "kind_of_use": "IMPORTED AT RUN TIME by the JavaScript library (the proof engines), and STARTED AS A CHILD PROGRAM by the Python library's prover: Python starts `node` with a worker script that imports snarkjs "
                   "from its package directory. The verifier of the JavaScript library needs it; the Python verifier does not (it is pure Python).",
    "evidence": [
      ["javascript/src/engines/snarkjs_groth16_engines.mjs", 'import("snarkjs")'],
      ["python/airs_zero_knowledge_privacy_recipes/proving/node_worker/groth16_prover_worker_for_python.mjs", "snarkjs = await import(pathToFileURL(snarkjs_entry_point).href)"],
      ["python/airs_zero_knowledge_privacy_recipes/proving/groth16_prover_through_a_local_node_snarkjs_worker.py", "subprocess.Popen(command"],
      ["package.json", '"snarkjs"'],
    ],
  },
  "circom2": {
    "kind_of_use": "BUILD-TIME TOOL: the compiler that the repository's tools start as a child program to compile the circuits; neither library imports it or starts it.",
    "evidence": [["tools/dev_toolchain.py", 'CIRCOM2_COMMAND_LINE_SCRIPT = (PROJECT_ROOT / "node_modules" / ".bin" / "circom2")']],
  },
  "circomlib": {
    "kind_of_use": "CIRCUIT TEMPLATES THAT THE REPOSITORY'S OWN CIRCUITS INCLUDE: the circuit sources `include` templates of circomlib (Poseidon, comparators, ...), so every compiled circuit (the witness calculators and the "
                   "proving and verification keys) is built from GPL-3.0 sources. It is also a build-time package of npm (a devDependency).",
    "evidence": [["circuits/shared/airs_scoped_nickname_from_list_membership.circom", 'include "circomlib/circuits/poseidon.circom"'], ["package.json", '"circomlib"']],
  },
  "circomlibjs": {
    "kind_of_use": "TEST ORACLE ONLY: the gates and tools use it to check the library's Poseidon and Baby Jubjub arithmetic against upstream; neither library imports it.",
    "evidence": [["tools/node_oracle_circomlibjs_and_circuit_witnesses.mjs", 'from "circomlibjs"'], ["package.json", '"circomlibjs"']],
  },
}
# Data files of this repository whose own text says that their values were taken from an npm package that declares a copyleft licence. Found by reading the repository (`circomlib` mentions), typed here, and CHECKED by
# this tool and by gate C8.7: the data file must exist, `statement_found_in` must hold `text_that_the_file_holds`, and the text must name the package and the version that the lock file records.
TYPED_STATEMENTS_ABOUT_DATA_FILES_THAT_HOLD_VALUES_TAKEN_FROM_AN_NPM_PACKAGE: Tuple[Dict[str, str], ...] = (
  {"data_file": "spec/poseidon_bn254_round_constants_and_mds_matrices_from_circomlibjs_0_1_7.json", "package_name": "circomlibjs",
   "statement_found_in": "spec/poseidon_bn254_parameters.json", "text_that_the_file_holds": "copied unmodified from circomlibjs 0.1.7 src/poseidon_constants.json"},
  {"data_file": "spec/bn254_scalar_field_and_baby_jubjub_constants.json", "package_name": "circomlibjs",
   "statement_found_in": "spec/bn254_scalar_field_and_baby_jubjub_constants.json", "text_that_the_file_holds": "Values were read from circomlibjs 0.1.7 (src/babyjub.js)"},
)

DIRECTORIES_OF_THE_LIBRARY_FILES_THAT_ARE_SHIPPED = ("python", "javascript/src", "recipes")
SUFFIXES_OF_THE_FILES_THAT_THE_SCANS_READ = (".py", ".mjs", ".js", ".circom")


def list_the_library_files_that_import_a_javascript_package(package_name: str) -> List[str]:
  """The library files (python/, javascript/src/, recipes/) whose text holds an import of the package in one of the four forms of JavaScript (`from "x"`, `import("x")`, `import "x"`, `require("x")`)."""
  forms = [re.compile(pattern) for pattern in (r'from\s+["\']' + re.escape(package_name) + r'["\']', r'import\s*\(\s*["\']' + re.escape(package_name) + r'["\']\s*\)',
                                               r'import\s+["\']' + re.escape(package_name) + r'["\']', r'require\s*\(\s*["\']' + re.escape(package_name) + r'["\']\s*\)')]
  names_of_the_files: List[str] = []
  for directory in DIRECTORIES_OF_THE_LIBRARY_FILES_THAT_ARE_SHIPPED:
    for path in sorted((PROJECT_ROOT / directory).rglob("*")):
      if path.suffix in (".py", ".mjs", ".js") and path.is_file() and "__pycache__" not in path.parts and "node_modules" not in path.parts:
        text = path.read_text(encoding="utf-8", errors="replace")
        if any(form.search(text) for form in forms):
          names_of_the_files.append(path.relative_to(PROJECT_ROOT).as_posix())
  return names_of_the_files


def verify_the_typed_statements_against_the_files_or_raise() -> None:
  for package_name, statement in TYPED_STATEMENTS_ABOUT_WHAT_THE_REPOSITORY_DOES_WITH_SOME_NPM_PACKAGES.items():
    for relative_path, text_that_must_appear in statement["evidence"]:
      if not (PROJECT_ROOT / relative_path).is_file():
        raise ValueError(f"the typed statement about {package_name} names the file {relative_path}, which does not exist")
      if text_that_must_appear not in read_text_file_of_the_repository(relative_path):
        raise ValueError(f"the typed statement about {package_name} says that {relative_path} holds {text_that_must_appear!r}, and it does not")
  for statement in TYPED_STATEMENTS_ABOUT_DATA_FILES_THAT_HOLD_VALUES_TAKEN_FROM_AN_NPM_PACKAGE:
    for key_of_the_path in ("data_file", "statement_found_in"):
      if not (PROJECT_ROOT / statement[key_of_the_path]).is_file():
        raise ValueError(f"the typed statement about the data file {statement['data_file']} names the file {statement[key_of_the_path]}, which does not exist")
    if statement["text_that_the_file_holds"] not in read_text_file_of_the_repository(statement["statement_found_in"]):
      raise ValueError(f"the typed statement about the data file {statement['data_file']} says that {statement['statement_found_in']} holds {statement['text_that_the_file_holds']!r}, and it does not")


def list_the_circom_library_includes_of_the_circuit_sources() -> Dict[str, List[str]]:
  """For each circuit source of this repository (not the vendored third-party ones): the `include "circomlib/..."` lines."""
  includes_by_file: Dict[str, List[str]] = {}
  for directory in ("circuits/shared", "circuits/generated", "circuits/level_b", "recipes"):
    for path in sorted((PROJECT_ROOT / directory).rglob("*.circom")):
      lines = re.findall(r'^include\s+"(circomlib/[^"]+)"\s*;', path.read_text(encoding="utf-8"), re.M)
      if lines:
        includes_by_file[path.relative_to(PROJECT_ROOT).as_posix()] = sorted(set(lines))
  return includes_by_file


# ------------------------------------------------------------------------------------------------------------------------------------------------------------------ the report
PATHS_OF_THE_INPUT_FILES_THAT_ARE_HASHED_INTO_THE_REPORT = (
    "DEPENDENCIES.lock.json", "package.json", "package-lock.json", "pyproject.toml", "requirements-dev.txt", "circuits/third_party/MANIFEST.json")
LINKED_LIBRARIES_PATHS_GLOB = "recipes/*/LINKED_LIBRARIES.json"


def make_the_use_of_each_python_package(name: str, runtime_names: Set[str], names_of_the_extras: Dict[str, Set[str]]) -> str:
  if name in runtime_names:
    return "runtime of the Python package"
  for extra_name in sorted(names_of_the_extras):
    if name in names_of_the_extras[extra_name]:
      return f"optional extra: {extra_name}"
  return "development and build only"


def build_the_report() -> Dict[str, Any]:
  verify_the_typed_statements_against_the_files_or_raise()
  lock = read_json_file_of_the_repository("DEPENDENCIES.lock.json")
  package_lock = read_json_file_of_the_repository("package-lock.json")
  package_json = read_json_file_of_the_repository("package.json")
  pyproject_text = read_text_file_of_the_repository("pyproject.toml")
  licence_match_in_pyproject = re.search(r'^license = "([^"]+)"', pyproject_text, re.M)
  if licence_match_in_pyproject is None or licence_match_in_pyproject.group(1) != package_json["license"]:
    raise ValueError(f"pyproject.toml states the licence {licence_match_in_pyproject.group(1) if licence_match_in_pyproject else None!r} and package.json states {package_json['license']!r}: the report states one licence for both")
  runtime_requirement_names, extra_requirement_names = read_the_runtime_and_extra_requirement_names_of_the_python_package(pyproject_text)
  edges = read_the_requirement_names_that_the_installed_python_distributions_declare()
  runtime_names = collect_the_names_reached_from_these_starting_names(runtime_requirement_names, edges)
  names_of_the_extras = {extra_name: collect_the_names_reached_from_these_starting_names(requirement_names, edges) - runtime_names for extra_name, requirement_names in extra_requirement_names.items()}

  python_environments: Dict[str, Any] = {}
  use_by_name_of_the_python_312_environment: Dict[str, str] = {}
  for environment_name in ("python3_12", "python3_9"):
    environment = lock["pip"][environment_name]
    packages_of_the_environment = []
    for package in sorted(environment["packages"], key=lambda entry: canonicalise_a_python_distribution_name(entry["name"])):
      canonical_name = canonicalise_a_python_distribution_name(package["name"])
      if environment_name == "python3_12":
        use = make_the_use_of_each_python_package(canonical_name, runtime_names, names_of_the_extras)
        use_by_name_of_the_python_312_environment[canonical_name] = use
        requires = edges.get(canonical_name, [])
      else:
        if canonical_name in use_by_name_of_the_python_312_environment:
          use = use_by_name_of_the_python_312_environment[canonical_name] + " (by name, from the environment of Python 3.12)"
        else:
          use = "development and build only (by default: the name is not in the environment of Python 3.12)"
        requires = None
      entry = {"name": package["name"], "version": package["version"], "licence": classify_a_declared_licence_text(package["declared_license"]), "use": use}
      if requires is not None:
        entry["requires_installed_distributions"] = requires
      packages_of_the_environment.append(entry)
    python_environments[environment_name] = {"python_version": environment["python_version"], "packages": packages_of_the_environment}

  paths_reached_at_run_time = collect_the_npm_package_paths_reached_from_the_runtime_dependencies(package_lock)
  names_of_the_requiring_packages = list_the_npm_packages_that_require_each_package(package_lock)
  npm_packages = []
  for package in sorted(lock["npm"]["packages"], key=lambda entry: (entry["name"], entry["version"])):
    paths_of_this_package = sorted(package["installed_paths"])
    reached_at_run_time = any(path in paths_reached_at_run_time for path in paths_of_this_package)
    required_by = sorted({requiring for path in paths_of_this_package for requiring in names_of_the_requiring_packages.get(path, [])})
    entry = {"name": package["name"], "version": package["version"], "licence": classify_a_declared_licence_text(package["declared_license"]),
             "use": "runtime of the npm package" if reached_at_run_time else "development and build only", "installed_paths": paths_of_this_package, "required_by": required_by}
    statement = TYPED_STATEMENTS_ABOUT_WHAT_THE_REPOSITORY_DOES_WITH_SOME_NPM_PACKAGES.get(package["name"])
    if statement is not None:
      library_files_that_import_it = list_the_library_files_that_import_a_javascript_package(package["name"])
      entry["what_this_repository_does_with_it"] = statement["kind_of_use"] + " Library files whose text imports it by its name: " + (", ".join(library_files_that_import_it) or "none") + "."
      entry["evidence_of_that_statement"] = [{"file": file, "text_that_appears_in_it": text} for file, text in statement["evidence"]]
      entry["library_files_that_import_it"] = library_files_that_import_it
    npm_packages.append(entry)

  linked_libraries = []
  for path in sorted(PROJECT_ROOT.glob(LINKED_LIBRARIES_PATHS_GLOB)):
    document = json.loads(path.read_text(encoding="utf-8"))
    for library in document["linked_libraries"]:
      linked_libraries.append({
          "recipe_directory": document["recipe_directory"], "distribution_name": library["distribution_name"], "version": library["version"],
          "licence_spdx_identifier_stated_in_the_file": library["licence_spdx_identifier"], "licence": classify_a_declared_licence_text(library["licence_spdx_identifier"]),
          "what_it_is_used_for": library["what_it_is_used_for"], "modules_that_may_import_it_directly": library["modules_that_may_import_it_directly"]})

  recipe_directories_without_a_linked_libraries_file = sorted(path.name for path in (PROJECT_ROOT / "recipes").iterdir() if path.is_dir() and not (path / "LINKED_LIBRARIES.json").is_file())

  third_party = read_json_file_of_the_repository("circuits/third_party/MANIFEST.json")
  vendored_circuits = []
  for source in sorted(third_party["sources"], key=lambda entry: entry["vendored_directory_name"]):
    vendored_circuits.append({
        "vendored_directory_name": source["vendored_directory_name"], "upstream_repository_url": source["upstream_repository_url"], "upstream_commit": source["upstream_commit"],
        "licence_name_as_stated_by_the_repository": source["licence_name_as_stated_by_the_repository"], "licence_file_in_this_repository": source["licence_file_in_this_repository"],
        "what_it_provides": source["what_it_provides"],
        "number_of_files_vendored": len(source["files_relative_to_the_upstream_checkout"]),
        "number_of_those_files_changed_by_this_project": sum(1 for facts in source["files_relative_to_the_upstream_checkout"].values() if facts["changed_by_this_project"]),
        "circomlib_templates_that_the_vendored_sources_include": sorted(source["circomlib_includes_resolved_through_the_library_path"]),
        "nested_repositories": [{"path_relative_to_the_checkout": nested["path_relative_to_the_checkout"], "upstream_repository_url": nested["upstream_repository_url"],
                                 "licence_name_as_stated_by_the_repository": nested["licence_name_as_stated_by_the_repository"]} for nested in source["nested_repositories"]]})

  powers_of_tau_files = [{"file_name": name, "bytes": facts["bytes"], "sha256_hexadecimal": facts["sha256"], "licence": "not declared by the lock file; a data file of a public powers-of-tau ceremony (the provenance pages name each source); not assessed here"}
                         for name, facts in sorted(lock["powers_of_tau_downloaded_files"].items())]

  all_entries_with_a_licence = ([("python3_12", entry) for entry in python_environments["python3_12"]["packages"]] + [("python3_9", entry) for entry in python_environments["python3_9"]["packages"]]
                                + [("npm", entry) for entry in npm_packages])
  copyleft = [{"where": where, "name": entry["name"], "version": entry["version"], "declared": entry["licence"]["declared_text"], "use": entry["use"],
               **({"what_this_repository_does_with_it": entry["what_this_repository_does_with_it"]} if "what_this_repository_does_with_it" in entry else
                  {"what_this_repository_does_with_it": "nothing of its own: it is installed because " + (", ".join(entry["required_by"][:6]) if entry.get("required_by") else "another package requires it")
                                                        + (" (and others)" if len(entry.get("required_by", [])) > 6 else "")}),
               } for where, entry in all_entries_with_a_licence if entry["licence"]["category"] in ("copyleft", "permissive_by_a_choice_of_alternatives")]
  statements_of_the_linked_libraries_files_by_name: Dict[str, List[str]] = {}
  for library in linked_libraries:
    statements_of_the_linked_libraries_files_by_name.setdefault(canonicalise_a_python_distribution_name(library["distribution_name"]), []).append(
        f"recipes/{library['recipe_directory']}/LINKED_LIBRARIES.json states {library['licence_spdx_identifier_stated_in_the_file']}")
  unknown_or_unrecognised = [{"where": where, "name": entry["name"], "version": entry["version"], "declared": entry["licence"]["declared_text"], "reason": entry["licence"]["reason"], "use": entry["use"],
                              "another_statement_in_this_repository": "; ".join(statements_of_the_linked_libraries_files_by_name.get(canonicalise_a_python_distribution_name(entry["name"]), [])) or "none"}
                             for where, entry in all_entries_with_a_licence if entry["licence"]["category"] == "unknown_or_unrecognised"]
  for library in linked_libraries:
    if library["licence"]["category"] == "unknown_or_unrecognised":
      unknown_or_unrecognised.append({"where": "linked library of " + library["recipe_directory"], "name": library["distribution_name"], "version": library["version"],
                                      "declared": library["licence"]["declared_text"], "reason": library["licence"]["reason"], "use": "optional extra or linked library",
                                      "another_statement_in_this_repository": "none"})

  readme_texts = [read_text_file_of_the_repository(find_the_name_of_the_readme_of_the_repository())] + [path.read_text(encoding="utf-8") for path in sorted(PROJECT_ROOT.glob("recipes/*/README.md"))]
  readmes_that_use_an_icon = [index for index, text in enumerate(readme_texts) if re.search(r"<svg|lucide", text, re.I)]  # a `.svg` badge of a workflow is not an icon of the draft

  files_with_a_licence_identifier_of_their_own: List[str] = []
  header_line_with_a_licence_identifier = re.compile(r"^\s*(?:#|//|/\*|\*)\s*SPDX-License-Identifier:\s*\S+", re.M)  # a header LINE: the text of this tool's own regular expression is not one
  for directory in ("python", "javascript/src", "recipes", "tools", "gates", "circuits/shared", "circuits/generated", "circuits/level_b"):
    for path in sorted((PROJECT_ROOT / directory).rglob("*")):
      if path.suffix in SUFFIXES_OF_THE_FILES_THAT_THE_SCANS_READ and path.is_file() and "__pycache__" not in path.parts and "node_modules" not in path.parts:
        if header_line_with_a_licence_identifier.search(path.read_text(encoding="utf-8", errors="replace")):
          files_with_a_licence_identifier_of_their_own.append(path.relative_to(PROJECT_ROOT).as_posix())

  circom_includes = list_the_circom_library_includes_of_the_circuit_sources()
  data_files_with_values_taken_from_a_copyleft_package = []
  for statement in TYPED_STATEMENTS_ABOUT_DATA_FILES_THAT_HOLD_VALUES_TAKEN_FROM_AN_NPM_PACKAGE:
    entries_of_the_package_in_the_lock = [entry for entry in npm_packages if entry["name"] == statement["package_name"]]
    versions_in_the_lock = sorted({entry["version"] for entry in entries_of_the_package_in_the_lock})
    if len(versions_in_the_lock) != 1 or f"{statement['package_name']} {versions_in_the_lock[0]}" not in statement["text_that_the_file_holds"]:
      raise ValueError(f"the data file {statement['data_file']} says {statement['text_that_the_file_holds']!r}, which does not name the one version of {statement['package_name']} in the lock file ({versions_in_the_lock})")
    data_files_with_values_taken_from_a_copyleft_package.append({
        "data_file": statement["data_file"], "package_name": statement["package_name"], "package_version": versions_in_the_lock[0],
        "licence_that_the_package_declares": entries_of_the_package_in_the_lock[0]["licence"]["declared_text"], "category_of_that_licence": entries_of_the_package_in_the_lock[0]["licence"]["category"],
        "statement_found_in": statement["statement_found_in"], "text_that_the_file_holds": statement["text_that_the_file_holds"]})
  lock_text_sha256 = sha256_hexadecimal_of_a_file_of_the_repository("DEPENDENCIES.lock.json")
  number_of_the_copyleft_npm_packages = sum(1 for entry in npm_packages if entry["licence"]["category"] == "copyleft")
  return {
      "format": FORMAT_NAME_OF_THE_REPORT,
      "what_this_report_is": ("A report of the licences that the dependencies of this repository declare, with the use of each and, for the copyleft and unknown ones, what this repository's own files do with them. "
                              "It chooses no licence, makes no statement about whether any combination of licences may be used together, and is not legal advice. The licence is the human's decision (D-3, F-Q4)."),
      "sha256_hexadecimal_of_each_input_file": {path: sha256_hexadecimal_of_a_file_of_the_repository(path) for path in list(PATHS_OF_THE_INPUT_FILES_THAT_ARE_HASHED_INTO_THE_REPORT)
                                                + [path.relative_to(PROJECT_ROOT).as_posix() for path in sorted(PROJECT_ROOT.glob(LINKED_LIBRARIES_PATHS_GLOB))]},
      "sha256_hexadecimal_of_the_lock_file": lock_text_sha256,
      "interpreter_that_read_the_installed_requirements": f"Python {sys.version_info[0]}.{sys.version_info[1]}",
      "declared_licence_of_this_repository": {
          "spdx_identifier": package_json["license"], "stated_in": ["package.json", "pyproject.toml"], "a_license_file_is_present": (PROJECT_ROOT / "LICENSE").exists(),
          "files_of_its_own_code_with_a_licence_identifier_of_their_own": files_with_a_licence_identifier_of_their_own, "the_decision_belongs_to": "the human (contract row D-3; DECISIONS F-Q4), who has made it: option (a) of section 5 of the contract"},
      "contract_sentence_of_rc_18": SENTENCE_OF_CONTRACT_ROW_RC_18,
      "rc_18_status": "NOT MET as the contract sentence states it",
      "why_rc_18_is_not_met": [
          f"The JavaScript library imports snarkjs (declared GPL-3.0) at run time, and {number_of_the_copyleft_npm_packages - 1} more packages declared GPL-3.0 come with it or with the build tools (see the list of copyleft packages).",
          "The circuit sources of this repository include templates of circomlib (declared GPL-3.0), so every compiled circuit is built from GPL-3.0 sources.",
          "The compiled Level B circuits also include vendored upstream sources (see the list of vendored circuits): one upstream states GPL-3.0 and one states MIT.",
          f"{len(data_files_with_values_taken_from_a_copyleft_package)} data files of this repository state that their values were taken from {data_files_with_values_taken_from_a_copyleft_package[0]['package_name']} "
          f"{data_files_with_values_taken_from_a_copyleft_package[0]['package_version']} (declared {data_files_with_values_taken_from_a_copyleft_package[0]['licence_that_the_package_declares']}): the round constants and matrices of Poseidon "
          "and the constants of Baby Jubjub (see the list of data files).",
          "The licence decision has been made: this repository is licensed GPL-3.0-only, which is option (a) of section 5 of the contract (the human's decision). package.json and pyproject.toml declare it, "
          "the LICENSE file holds its text and the draft states it.",
          "What this report cannot establish is the rest of the contract sentence: it lists the licence that each dependency declares and how this repository uses it, it makes no statement about whether any "
          "combination of licences may be used together, it is not legal advice, and it still lists the packages whose licence is unknown or not recognised."],
      "options_of_section_5_of_the_contract": list(THE_THREE_OPTIONS_OF_SECTION_5_OF_THE_CONTRACT),
      "python_environments": python_environments,
      "npm": {"number_of_packages": len(npm_packages), "packages": npm_packages},
      "linked_libraries": linked_libraries,
      "recipe_directories_without_a_linked_libraries_file": recipe_directories_without_a_linked_libraries_file,
      "vendored_circuits": vendored_circuits,
      "circuit_sources_that_include_templates_of_circomlib": circom_includes,
      "data_files_with_values_taken_from_a_copyleft_package": data_files_with_values_taken_from_a_copyleft_package,
      "powers_of_tau_data_files": powers_of_tau_files,
      "copyleft_packages": copyleft,
      "unknown_or_unrecognised_licences": unknown_or_unrecognised,
      "icons": {"readmes_that_use_an_icon": readmes_that_use_an_icon, "lucide_notice_needed_in_the_readmes": bool(readmes_that_use_an_icon),
                "note": "Lucide (ISC) is used by the draft (Appendix C), not by the README files of this repository; the notice is carried by the draft."},
  }


def make_a_markdown_table_cell_safe(text: Any) -> str:
  """A cell must not hold a bar (it would split the cell) or a line break (it would end the row)."""
  return str(text).replace("|", "/").replace("\r", " ").replace("\n", " ")


def render_the_markdown(report: Dict[str, Any]) -> str:
  lines: List[str] = []
  add = lines.append
  cell = make_a_markdown_table_cell_safe
  add("# Dependency licence report")
  add("")
  add("Generated by `tools/write_the_dependency_licence_report.py` from `DEPENDENCIES.lock.json`, `package.json`, `package-lock.json`, `pyproject.toml`, `requirements-dev.txt`, "
      "`recipes/*/LINKED_LIBRARIES.json`, `circuits/third_party/MANIFEST.json` and the circuit sources. Do not edit it by hand: gate C8.7 compares it with a fresh run. "
      "Companion file: `DEPENDENCY_LICENCE_REPORT.json` (the same facts, for programs).")
  add("")
  add(report["what_this_report_is"])
  add("")
  add(f"SHA-256 of `DEPENDENCIES.lock.json` at the time of the report: `{report['sha256_hexadecimal_of_the_lock_file']}`.")
  add("")
  add("## Contract row RC-18")
  add("")
  add(f"The contract says: \"{report['contract_sentence_of_rc_18']}\" Status: **{report['rc_18_status']}**. What the status rests on:")
  add("")
  for reason in report["why_rc_18_is_not_met"]:
    add(f"- {reason}")
  add("")
  declared = report["declared_licence_of_this_repository"]
  add(f"The licence that this repository's packages declare is **{declared['spdx_identifier']}** (stated in {', '.join('`' + name + '`' for name in declared['stated_in'])}, as the draft states). "
      f"A `LICENSE` file is {'present' if declared['a_license_file_is_present'] else 'NOT present'}. "
      f"{len(declared['files_of_its_own_code_with_a_licence_identifier_of_their_own'])} files of this repository's own code carry a licence identifier of their own. "
      f"The decision belongs to {declared['the_decision_belongs_to']}.")
  add("")
  add("The options of section 5 of the contract (quoted):")
  add("")
  for option in report["options_of_section_5_of_the_contract"]:
    add(f"- {option}")
  add("")
  add("## Packages that declare a copyleft licence")
  add("")
  add("| where | package | declared | use | what this repository does with it |")
  add("|---|---|---|---|---|")
  for entry in report["copyleft_packages"]:
    add(f"| {entry['where']} | `{entry['name']}` {entry['version']} | {cell(entry['declared'])} | {cell(entry['use'])} | {cell(entry['what_this_repository_does_with_it'])} |")
  add("")
  add("## Packages whose licence is unknown or not recognised")
  add("")
  if report["unknown_or_unrecognised_licences"]:
    add("| where | package | declared | reason | use | another statement in this repository |")
    add("|---|---|---|---|---|---|")
    for entry in report["unknown_or_unrecognised_licences"]:
      add(f"| {entry['where']} | `{entry['name']}` {entry['version']} | {cell(entry['declared'] or '(nothing)')} | {cell(entry['reason'])} | {cell(entry['use'])} | {cell(entry['another_statement_in_this_repository'])} |")
  else:
    add("None.")
  add("")
  add("## Vendored circuit sources (compiled into the Level B circuits)")
  add("")
  add("| directory | upstream | commit | licence as stated by that repository | provides | files vendored (changed by this project) | circomlib templates that they include |")
  add("|---|---|---|---|---|---|---|")
  for entry in report["vendored_circuits"]:
    add(f"| `{entry['vendored_directory_name']}` | {entry['upstream_repository_url']} | `{entry['upstream_commit']}` | {cell(entry['licence_name_as_stated_by_the_repository'])} | {cell(entry['what_it_provides'])} "
        f"| {entry['number_of_files_vendored']} ({entry['number_of_those_files_changed_by_this_project']}) | {cell(', '.join(entry['circomlib_templates_that_the_vendored_sources_include']))} |")
    for nested in entry["nested_repositories"]:
      add(f"| (nested) `{nested['path_relative_to_the_checkout']}` | {nested['upstream_repository_url']} | | {cell(nested['licence_name_as_stated_by_the_repository'])} | | | |")
  add("")
  add("## Circuit sources of this repository that include templates of circomlib")
  add("")
  for path, includes in report["circuit_sources_that_include_templates_of_circomlib"].items():
    add(f"- `{path}`: {', '.join('`' + include + '`' for include in includes)}")
  add("")
  add("## Data files of this repository that state that their values were taken from a copyleft package")
  add("")
  add("| data file | taken from | declared licence of that package | where the statement is | what the file holds |")
  add("|---|---|---|---|---|")
  for entry in report["data_files_with_values_taken_from_a_copyleft_package"]:
    add(f"| `{entry['data_file']}` | `{entry['package_name']}` {entry['package_version']} | {cell(entry['licence_that_the_package_declares'])} | `{entry['statement_found_in']}` | \"{cell(entry['text_that_the_file_holds'])}\" |")
  add("")
  add("## Linked libraries of the compositions (R9 to R15)")
  add("")
  add("| recipe | library | version | licence stated | used for |")
  add("|---|---|---|---|---|")
  for entry in report["linked_libraries"]:
    add(f"| `{entry['recipe_directory']}` | `{entry['distribution_name']}` | {entry['version']} | {cell(entry['licence_spdx_identifier_stated_in_the_file'])} | {cell(entry['what_it_is_used_for'])} |")
  add("")
  add("A recipe's `LINKED_LIBRARIES.json` is the record of the libraries that the recipe may import directly. The recipe directories that have no such file: "
      + ", ".join(f"`{name}`" for name in report["recipe_directories_without_a_linked_libraries_file"]) + ".")
  add("")
  for environment_name, label in (("python3_12", "Python packages (environment of Python 3.12)"), ("python3_9", "Python packages (environment of Python 3.9)")):
    environment = report["python_environments"][environment_name]
    add(f"## {label}")
    add("")
    add(f"Python {environment['python_version']}, {len(environment['packages'])} packages.")
    add("")
    add("| package | version | declared | category | use |")
    add("|---|---|---|---|---|")
    for entry in environment["packages"]:
      add(f"| `{entry['name']}` | {entry['version']} | {cell(entry['licence']['declared_text'] or '(nothing)')} | {entry['licence']['category']} | {cell(entry['use'])} |")
    add("")
  add("## npm packages")
  add("")
  add(f"{report['npm']['number_of_packages']} packages (name and version counted once).")
  add("")
  add("| package | version | declared | category | use |")
  add("|---|---|---|---|---|")
  for entry in report["npm"]["packages"]:
    add(f"| `{entry['name']}` | {entry['version']} | {cell(entry['licence']['declared_text'] or '(nothing)')} | {entry['licence']['category']} | {cell(entry['use'])} |")
  add("")
  add("## Data files and icons")
  add("")
  add("The powers-of-tau files that the parameters were made from are data files of public ceremonies. The lock file declares no licence for them and this report does not assess one:")
  add("")
  for entry in report["powers_of_tau_data_files"]:
    add(f"- `{entry['file_name']}` ({entry['bytes']} bytes, SHA-256 `{entry['sha256_hexadecimal']}`)")
  add("")
  add(f"Icons: {report['icons']['note']} README files that use an icon: {len(report['icons']['readmes_that_use_an_icon'])}.")
  add("")
  return "\n".join(lines)


def make_the_two_report_texts() -> Tuple[str, str]:
  report = build_the_report()
  return json.dumps(report, indent=2, sort_keys=True, ensure_ascii=True) + "\n", render_the_markdown(report) + "\n"


def main() -> int:
  global PROJECT_ROOT
  parser = argparse.ArgumentParser(description="Writes the dependency licence report (RC-18, gate C8.7).")
  parser.add_argument("--check", action="store_true", help="write nothing; exit 1 when a file differs from what would be written")
  parser.add_argument("--project-root", default=None, help="read the inputs from this directory instead of the repository this tool is in")
  parser.add_argument("--output-directory", default=None, help="the directory of the two report files (default: docs/ of the project root)")
  arguments = parser.parse_args()
  if arguments.project_root is not None:
    PROJECT_ROOT = Path(arguments.project_root).resolve()
  output_directory = Path(arguments.output_directory).resolve() if arguments.output_directory is not None else PROJECT_ROOT / "docs"
  path_of_the_json_report = output_directory / FILE_NAME_OF_THE_JSON_REPORT
  path_of_the_markdown_report = output_directory / FILE_NAME_OF_THE_MARKDOWN_REPORT
  try:
    json_text, markdown_text = make_the_two_report_texts()
  except (ValueError, KeyError, OSError) as error:
    print(f"the report cannot be made: {error}", file=sys.stderr)
    return 1
  if arguments.check:
    differs = [str(path) for path, text in ((path_of_the_json_report, json_text), (path_of_the_markdown_report, markdown_text))
               if not path.is_file() or path.read_text(encoding="utf-8") != text]
    if differs:
      print("these files differ from what would be written: " + ", ".join(differs), file=sys.stderr)
      return 1
    print("the report files are identical to a fresh run")
    return 0
  output_directory.mkdir(parents=True, exist_ok=True)
  path_of_the_json_report.write_text(json_text, encoding="utf-8")
  path_of_the_markdown_report.write_text(markdown_text, encoding="utf-8")
  print(f"written: {path_of_the_json_report} and {path_of_the_markdown_report}")
  return 0


if __name__ == "__main__":
  sys.exit(main())
