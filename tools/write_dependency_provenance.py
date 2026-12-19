"""Writes DEPENDENCIES.lock.json: EVERY installed npm package and EVERY installed pip package of both project virtualenvs, each with its version,
an integrity value and its declared licence, and REFUSES (nonzero exit) if the lists do not cover 100% of what is installed.

Sources and what is compared (the comparison is the point of this tool):
  npm   installed on disk (every package.json directly under a node_modules directory)  ==  `npm ls --all --parallel --json` entries
        (as unique name@version)  and  the package-lock.json entries must include every installed package (extra lock entries are allowed
        only when flagged optional or peer, e.g. a platform-specific binary that is not installed here). Integrity = the lockfile's
        sha512 value (that value is what `npm ci` verifies when it downloads the tarball).
  pip   `<venv>/bin/python -m pip freeze --all` names  ==  importlib.metadata distributions of that interpreter. Integrity = the sha256 of
        each published release file listed by PyPI for that exact version (the installed wheel is one of them), plus the sha256 of the
        installed RECORD file (a fingerprint of the installed contents).
  licence  npm: the installed package.json; pip: the installed METADATA (License field and License:: classifiers), falling back to PyPI.
           A package with no declared licence is listed under "undeclared_licence" (never silently accepted).

Also recorded: interpreter and tool versions, and the sha256 and blake2b-512 of every downloaded powers-of-tau file in build/ptau/.

Usage: .venv312/bin/python tools/write_dependency_provenance.py [--output FILE] [--skip-network]
Exit codes: 0 written and complete; 1 coverage mismatch; 2 a network or tool failure prevented completeness.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import urllib.request
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUTPUT_PATH = PROJECT_ROOT / "DEPENDENCIES.lock.json"
VIRTUALENV_DIRECTORIES = {"python3_12": PROJECT_ROOT / ".venv312", "python3_9": PROJECT_ROOT / ".venv39"}

PYTHON_SNIPPET_THAT_DUMPS_INSTALLED_DISTRIBUTIONS_AS_JSON = r'''
import hashlib, importlib.metadata as metadata, json, platform, sys
distributions = []
for distribution in metadata.distributions():
  record_text = distribution.read_text("RECORD") or ""
  classifiers = [value for value in (distribution.metadata.get_all("Classifier") or []) if value.startswith("License ::")]
  distributions.append({
    "name": distribution.metadata["Name"], "version": distribution.version,
    "license_field": distribution.metadata.get("License"), "license_expression": distribution.metadata.get("License-Expression"),
    "license_classifiers": classifiers, "installed_record_sha256": hashlib.sha256(record_text.encode()).hexdigest()})
print(json.dumps({"python_version": platform.python_version(), "distributions": distributions}))
'''


def normalize_python_distribution_name(name: str) -> str:
  return re.sub(r"[-_.]+", "-", name).lower()


def read_installed_npm_packages_from_disk(node_modules_directory: Path) -> Dict[str, Dict[str, object]]:
  packages: Dict[str, Dict[str, object]] = {}
  for directory_path, directory_names, file_names in os.walk(node_modules_directory):
    directory = Path(directory_path)
    directory_names[:] = [name for name in directory_names if name not in (".bin", ".cache")]
    is_package_directory = "package.json" in file_names and (
      directory.parent.name == "node_modules" or (directory.parent.name.startswith("@") and directory.parent.parent.name == "node_modules"))
    if not is_package_directory:
      continue
    package_json = json.loads((directory / "package.json").read_text())
    key = f"{package_json['name']}@{package_json['version']}"
    entry = packages.setdefault(key, {"name": package_json["name"], "version": package_json["version"], "paths": [],
                                      "declared_license": package_json.get("license") or package_json.get("licenses")})
    entry["paths"].append(str(directory.relative_to(PROJECT_ROOT)))
  return packages


def flatten_npm_ls_tree_into_unique_name_version_keys(tree: Dict[str, object]) -> Set[str]:
  keys: Set[str] = set()

  def visit(dependencies: Dict[str, Dict[str, object]]) -> None:
    for name, node in dependencies.items():
      if "version" in node:
        keys.add(f"{name}@{node['version']}")
      visit(node.get("dependencies", {}))

  visit(tree.get("dependencies", {}))
  return keys


def read_npm_lockfile_entries(lockfile_path: Path) -> Dict[str, Dict[str, object]]:
  entries: Dict[str, Dict[str, object]] = {}
  for path_key, entry in json.loads(lockfile_path.read_text())["packages"].items():
    if path_key == "":
      continue
    name = path_key.split("node_modules/")[-1]
    entries[f"{name}@{entry['version']}"] = {
      "name": name, "version": entry["version"], "resolved": entry.get("resolved"), "integrity": entry.get("integrity"),
      "license": entry.get("license"), "optional_or_peer": bool(entry.get("optional") or entry.get("peer"))}
  return entries


def check_npm_coverage_or_raise(installed_keys: Set[str], npm_ls_keys: Set[str], lock_entries: Dict[str, Dict[str, object]]) -> None:
  if installed_keys != npm_ls_keys:
    raise AssertionError(
      f"npm: installed on disk and `npm ls --all` differ: only on disk {sorted(installed_keys - npm_ls_keys)}; only in npm ls {sorted(npm_ls_keys - installed_keys)}")
  missing_from_lock = installed_keys - set(lock_entries)
  if missing_from_lock:
    raise AssertionError(f"npm: installed packages missing from package-lock.json: {sorted(missing_from_lock)}")
  unexplained_extra = [key for key in set(lock_entries) - installed_keys if not lock_entries[key]["optional_or_peer"]]
  if unexplained_extra:
    raise AssertionError(f"npm: lockfile entries that are not installed and not optional or peer: {sorted(unexplained_extra)}")


def run_command_and_return_standard_output(command: List[str], working_directory: Path = PROJECT_ROOT) -> str:
  completed = subprocess.run(command, cwd=str(working_directory), capture_output=True, text=True, timeout=600)
  if completed.returncode != 0:
    raise RuntimeError(f"command failed ({completed.returncode}): {' '.join(command)}\n{completed.stderr[-1500:]}")
  return completed.stdout


def read_pip_environment(virtualenv_directory: Path) -> Dict[str, object]:
  python = str(virtualenv_directory / "bin" / "python")
  dump = json.loads(run_command_and_return_standard_output([python, "-c", PYTHON_SNIPPET_THAT_DUMPS_INSTALLED_DISTRIBUTIONS_AS_JSON]))
  freeze_lines = [line for line in run_command_and_return_standard_output([python, "-m", "pip", "freeze", "--all"]).splitlines() if line.strip()]
  # importlib.metadata lists a distribution once per sys.path entry; on Oracle Linux a virtualenv has lib and lib64 (a symlink to lib) so every
  # distribution appears twice. De-duplicate by name and version before comparing with pip freeze.
  unique_distributions: Dict[str, Dict[str, object]] = {}
  for entry in dump["distributions"]:
    unique_distributions.setdefault(f"{normalize_python_distribution_name(entry['name'])}=={entry['version']}", entry)
  freeze_keys = {f"{normalize_python_distribution_name(line.split('==')[0].split(' @ ')[0])}=={line.split('==')[1]}" if "==" in line else
                 f"{normalize_python_distribution_name(line.split(' @ ')[0])}==?" for line in freeze_lines}
  if freeze_keys != set(unique_distributions):
    raise AssertionError(f"pip: `pip freeze --all` and importlib.metadata differ: {sorted(freeze_keys ^ set(unique_distributions))}")
  if len(freeze_lines) != len(unique_distributions):
    raise AssertionError(f"pip: {len(freeze_lines)} freeze lines but {len(unique_distributions)} distinct distributions")
  return {"python_version": dump["python_version"], "freeze_lines": sorted(freeze_lines),
          "distributions": [unique_distributions[key] for key in sorted(unique_distributions)]}


def fetch_pypi_release_files(name: str, version: str) -> Dict[str, object]:
  url = f"https://pypi.org/pypi/{name}/{version}/json"
  with urllib.request.urlopen(url, timeout=60) as response:
    document = json.loads(response.read())
  return {
    "release_files": sorted(({"filename": item["filename"], "sha256": item["digests"]["sha256"]} for item in document["urls"]), key=lambda item: item["filename"]),
    "pypi_license": document["info"].get("license_expression") or document["info"].get("license")}


def summarize_declared_license(declared: object) -> Optional[str]:
  if declared is None:
    return None
  if isinstance(declared, str):
    return declared.strip() or None
  if isinstance(declared, dict):
    return str(declared.get("type") or declared.get("name") or "").strip() or None
  if isinstance(declared, list):
    parts = [summarize_declared_license(item) for item in declared]
    return " OR ".join(part for part in parts if part) or None
  return None


def build_provenance(skip_network: bool) -> Tuple[Dict[str, object], List[str]]:
  problems: List[str] = []
  installed = read_installed_npm_packages_from_disk(PROJECT_ROOT / "node_modules")
  npm_ls_tree = json.loads(run_command_and_return_standard_output(["npm", "ls", "--all", "--parallel", "--json"]))
  npm_ls_keys = flatten_npm_ls_tree_into_unique_name_version_keys(npm_ls_tree)
  lock_entries = read_npm_lockfile_entries(PROJECT_ROOT / "package-lock.json")
  check_npm_coverage_or_raise(set(installed), npm_ls_keys, lock_entries)

  npm_packages = []
  undeclared_license: List[str] = []
  for key in sorted(installed):
    lock_entry = lock_entries[key]
    license_text = summarize_declared_license(installed[key]["declared_license"]) or summarize_declared_license(lock_entry["license"])
    if not license_text:
      undeclared_license.append(f"npm:{key}")
    if not lock_entry["integrity"]:
      problems.append(f"npm package without integrity value in package-lock.json: {key}")
    npm_packages.append({
      "name": installed[key]["name"], "version": installed[key]["version"], "integrity_sha512_from_package_lock": lock_entry["integrity"],
      "resolved": lock_entry["resolved"], "declared_license": license_text,
      # sorted: the order of a directory listing depends on the file system (a copy of the same tree listed four paths of ffjavascript 0.4.0 in another order), and the lock file's SHA-256 is quoted by the dependency licence report (C8.7)
      "installed_paths": sorted(installed[key]["paths"])})

  pip_environments: Dict[str, object] = {}
  pypi_cache: Dict[str, Dict[str, object]] = {}
  for environment_name, virtualenv_directory in VIRTUALENV_DIRECTORIES.items():
    if not virtualenv_directory.exists():
      problems.append(f"virtualenv missing: {virtualenv_directory}")
      continue
    environment = read_pip_environment(virtualenv_directory)
    packages = []
    for distribution in sorted(environment["distributions"], key=lambda entry: normalize_python_distribution_name(entry["name"])):
      normalized = normalize_python_distribution_name(distribution["name"])
      cache_key = f"{normalized}=={distribution['version']}"
      pypi_data: Optional[Dict[str, object]] = None
      if not skip_network:
        try:
          if cache_key not in pypi_cache:
            pypi_cache[cache_key] = fetch_pypi_release_files(normalized, distribution["version"])
          pypi_data = pypi_cache[cache_key]
        except Exception as network_problem:  # reported below as a completeness problem, never swallowed
          problems.append(f"PyPI lookup failed for {cache_key}: {network_problem}")
      license_text = (summarize_declared_license(distribution["license_expression"]) or summarize_declared_license(distribution["license_field"])
                      or (" ; ".join(distribution["license_classifiers"]) or None) or (pypi_data["pypi_license"] if pypi_data else None))
      if license_text and len(license_text) > 200:
        license_text = license_text[:200].replace("\n", " ") + " ...(shortened; see the package's own METADATA)"
      if not license_text:
        undeclared_license.append(f"pip({environment_name}):{cache_key}")
      packages.append({
        "name": distribution["name"], "version": distribution["version"], "declared_license": license_text,
        "installed_record_sha256": distribution["installed_record_sha256"],
        "published_release_files_sha256": pypi_data["release_files"] if pypi_data else None})
      if pypi_data is None and not skip_network:
        problems.append(f"pip package without integrity data: {cache_key}")
    pip_environments[environment_name] = {"python_version": environment["python_version"], "package_count": len(packages),
                                          "pip_freeze_all": environment["freeze_lines"], "packages": packages}

  ptau_directory = PROJECT_ROOT / "build" / "ptau"
  ptau_files = {}
  if ptau_directory.exists():
    # The files of the Perpetual Powers of Tau ("ppot_0080_NN.ptau") and the Hermez file of power 21 ("powersOfTau28_hez_final_21.ptau", 2.4 GB, the powers of tau of the Level B P-256 parameters:
    # DECISIONS F55). The Hermez file was left out by the first glob (found when Phase 7 was ported: the lock lacked it, DECISIONS F57 (5)). The files are hashed in blocks because the Hermez file
    # is too big to read into memory for the two hashes at once.
    ptau_paths_to_record = list(ptau_directory.glob("ppot_0080_[0-9][0-9].ptau")) + list(ptau_directory.glob("powersOfTau28_hez_final_[0-9][0-9].ptau"))
    for ptau_path in sorted(ptau_paths_to_record):
      sha256_of_the_file = hashlib.sha256()
      blake2b_512_of_the_file = hashlib.blake2b()
      number_of_bytes_in_the_file = 0
      with ptau_path.open("rb") as ptau_stream:
        for block_of_the_file in iter(lambda: ptau_stream.read(16 * 1024 * 1024), b""):
          sha256_of_the_file.update(block_of_the_file)
          blake2b_512_of_the_file.update(block_of_the_file)
          number_of_bytes_in_the_file += len(block_of_the_file)
      ptau_files[ptau_path.name] = {"bytes": number_of_bytes_in_the_file, "sha256": sha256_of_the_file.hexdigest(), "blake2b_512": blake2b_512_of_the_file.hexdigest()}

  copyleft_pattern = re.compile(r"GPL|AGPL|LGPL|MPL|EPL|CDDL", re.IGNORECASE)
  copyleft_packages = [f"npm:{package['name']}@{package['version']} ({package['declared_license']})" for package in npm_packages
                       if package["declared_license"] and copyleft_pattern.search(package["declared_license"])]
  provenance = {
    "what_this_file_is": "Generated by tools/write_dependency_provenance.py. Coverage of installed packages is checked (see that file's header).",
    "tools": {"node": run_command_and_return_standard_output(["node", "--version"]).strip(), "npm": run_command_and_return_standard_output(["npm", "--version"]).strip()},
    "npm": {"package_count_unique_name_version": len(npm_packages), "packages": npm_packages},
    "pip": pip_environments,
    "powers_of_tau_downloaded_files": ptau_files,
    "undeclared_license": sorted(undeclared_license),
    "copyleft_licensed_packages_for_the_licence_decision_at_the_end": sorted(copyleft_packages)}
  return provenance, problems


def main() -> int:
  parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
  parser.add_argument("--output", default=str(DEFAULT_OUTPUT_PATH))
  parser.add_argument("--skip-network", action="store_true", help="skip the PyPI lookups (the result is then marked incomplete and exits 2)")
  arguments = parser.parse_args()
  try:
    provenance, problems = build_provenance(arguments.skip_network)
  except AssertionError as coverage_problem:
    print(f"COVERAGE MISMATCH: {coverage_problem}")
    return 1
  if arguments.skip_network:
    problems.append("PyPI lookups were skipped, so pip integrity data is missing")
  Path(arguments.output).write_text(json.dumps(provenance, indent=1, sort_keys=True) + "\n")
  print(f"wrote {arguments.output}")
  print(f"npm packages (unique name@version): {provenance['npm']['package_count_unique_name_version']}")
  for environment_name, environment in provenance["pip"].items():
    print(f"pip {environment_name}: {environment['package_count']} packages")
  print(f"undeclared licences: {len(provenance['undeclared_license'])} {provenance['undeclared_license']}")
  print(f"copyleft-licensed packages (decision deferred to the end by the human): {len(provenance['copyleft_licensed_packages_for_the_licence_decision_at_the_end'])}")
  if problems:
    for problem in problems:
      print(f"INCOMPLETE: {problem}")
    return 2
  return 0


if __name__ == "__main__":
  sys.exit(main())
