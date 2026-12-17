"""Phase 0 gate H0.5 PROVENANCE -- the dependency record covers 100% of installed npm and pip packages, each with version, integrity and licence.
RUN PRECONDITIONS: `npm ci` done (node_modules), both virtualenvs (.venv312, .venv39) installed, network access to pypi.org.

Component under test: tools/write_dependency_provenance.py (its output file and its own coverage checks).
Independent oracles: this gate recomputes every count itself from `npm ls --all --parallel --json` and `pip freeze --all` (never from the tool's
own intermediate values).

Checks (all GATED):
  1. the tool exits 0 and writes its file.
  2. npm: the number of unique name@version entries in the file equals the number found by flattening `npm ls --all --parallel --json` here,
     and the sets of name@version are identical.
  3. pip: for each virtualenv the number of packages in the file equals the number of lines of `pip freeze --all` for that interpreter,
     and the names and versions are identical.
  4. every npm entry carries a sha512 integrity value from package-lock.json and a declared licence; every pip entry carries at least one
     published release-file sha256 and a 64-hex installed RECORD fingerprint; the file lists any package without a declared licence
     explicitly (the list is printed, and must be empty here).
  5. licence detection is not vacuous: the copyleft list names snarkjs and circom2 (both GPL-3.0 upstream).
  6. negative controls on the coverage check: a package missing from `npm ls`, a package missing from the lockfile, and an unexplained extra
     lockfile entry are each refused with an AssertionError; an extra lockfile entry flagged optional is accepted.

Artifact: evidence/phase_h0_5_dependency_provenance.json
Approximate runtime: 15 seconds.
"""
import json
import subprocess
import sys
import tempfile
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "tools"))
import dev_toolchain as toolchain  # noqa: E402
import write_dependency_provenance as provenance_tool  # noqa: E402


def require(condition, message):
  if not condition:
    raise AssertionError(message)


def main():
  print("=== Phase 0 DEPENDENCY PROVENANCE test ===")
  with tempfile.TemporaryDirectory() as temporary_name:
    output_path = Path(temporary_name) / "DEPENDENCIES.lock.json"

    print("[1/6] the tool runs ...")
    completed = subprocess.run([sys.executable, str(PROJECT_ROOT / "tools" / "write_dependency_provenance.py"), "--output", str(output_path)],
                               capture_output=True, text=True, timeout=600, cwd=str(PROJECT_ROOT))
    print("      " + completed.stdout.strip().replace("\n", "\n      "))
    require(completed.returncode == 0 and output_path.exists(), f"tool failed: exit {completed.returncode}: {completed.stdout[-500:]} {completed.stderr[-500:]}")
    document = json.loads(output_path.read_text())
    print("      PASS")

    print("[2/6] npm coverage against `npm ls --all --parallel --json` ...")
    npm_ls_tree = json.loads(subprocess.run(["npm", "ls", "--all", "--parallel", "--json"], capture_output=True, text=True, timeout=300, cwd=str(PROJECT_ROOT)).stdout)
    expected_npm_keys = provenance_tool.flatten_npm_ls_tree_into_unique_name_version_keys(npm_ls_tree)
    recorded_npm_keys = {f"{package['name']}@{package['version']}" for package in document["npm"]["packages"]}
    print(f"      npm ls: {len(expected_npm_keys)} unique name@version; file: {len(recorded_npm_keys)} (declared count {document['npm']['package_count_unique_name_version']})")
    require(len(expected_npm_keys) > 100, "suspiciously few npm packages; the oracle may be broken")
    require(recorded_npm_keys == expected_npm_keys and document["npm"]["package_count_unique_name_version"] == len(expected_npm_keys), "npm coverage differs")
    print("      PASS")

    print("[3/6] pip coverage against `pip freeze --all` for both interpreters ...")
    pip_counts = {}
    for environment_name, virtualenv_directory in (("python3_12", PROJECT_ROOT / ".venv312"), ("python3_9", PROJECT_ROOT / ".venv39")):
      freeze_output = subprocess.run([str(virtualenv_directory / "bin" / "python"), "-m", "pip", "freeze", "--all"], capture_output=True, text=True, timeout=300).stdout
      expected = {line.split("==")[0].lower().replace("_", "-") + "==" + line.split("==")[1] for line in freeze_output.splitlines() if "==" in line}
      recorded = {package["name"].lower().replace("_", "-") + "==" + package["version"] for package in document["pip"][environment_name]["packages"]}
      print(f"      {environment_name}: pip freeze --all {len(expected)}; file {len(recorded)} (declared {document['pip'][environment_name]['package_count']})")
      require(len(expected) >= 10, "suspiciously few pip packages")
      require(recorded == expected and document["pip"][environment_name]["package_count"] == len(expected), f"pip coverage differs for {environment_name}")
      pip_counts[environment_name] = len(expected)
    print("      PASS")

    print("[4/6] every entry has integrity and licence data ...")
    for package in document["npm"]["packages"]:
      require(str(package["integrity_sha512_from_package_lock"]).startswith("sha512-"), f"npm package without sha512 integrity: {package['name']}")
      require(package["declared_license"], f"npm package without a declared licence: {package['name']}")
    for environment_name, environment in document["pip"].items():
      for package in environment["packages"]:
        require(package["published_release_files_sha256"], f"pip package without release-file hashes: {package['name']}")
        require(len(package["installed_record_sha256"]) == 64, f"pip package without a RECORD fingerprint: {package['name']}")
    print(f"      undeclared licences listed in the file: {document['undeclared_license']}")
    require(document["undeclared_license"] == [], "some packages have no declared licence")
    print("      PASS")

    print("[5/6] licence detection is not vacuous ...")
    copyleft_text = " ".join(document["copyleft_licensed_packages_for_the_licence_decision_at_the_end"])
    print(f"      {len(document['copyleft_licensed_packages_for_the_licence_decision_at_the_end'])} copyleft-licensed npm packages, including snarkjs: {'snarkjs' in copyleft_text}, circom2: {'circom2' in copyleft_text}")
    require("snarkjs@" in copyleft_text and "circom2@" in copyleft_text, "snarkjs and circom2 should be reported as GPL-3.0 packages")
    print("      PASS")

  print("[6/6] negative controls on the coverage check ...")
  installed = {"a@1", "b@1"}
  lock_entries = {"a@1": {"optional_or_peer": False}, "b@1": {"optional_or_peer": False}}
  provenance_tool.check_npm_coverage_or_raise(installed, {"a@1", "b@1"}, lock_entries)
  provenance_tool.check_npm_coverage_or_raise(installed, {"a@1", "b@1"}, dict(lock_entries, **{"c@1": {"optional_or_peer": True}}))
  for description, call in (
      ("package missing from npm ls", lambda: provenance_tool.check_npm_coverage_or_raise(installed, {"a@1"}, lock_entries)),
      ("package missing from the lockfile", lambda: provenance_tool.check_npm_coverage_or_raise(installed, {"a@1", "b@1"}, {"a@1": {"optional_or_peer": False}})),
      ("unexplained extra lockfile entry", lambda: provenance_tool.check_npm_coverage_or_raise(installed, {"a@1", "b@1"}, dict(lock_entries, **{"c@1": {"optional_or_peer": False}})))):
    try:
      call()
    except AssertionError as expected_refusal:
      print(f"      {description}: refused ({str(expected_refusal)[:70]}...)")
    else:
      raise AssertionError(f"negative control failed: {description} was accepted")
  print("      PASS")

  toolchain.write_evidence_json("phase_h0_5_dependency_provenance", {
    "npm_unique_packages": len(expected_npm_keys), "pip_package_counts": pip_counts, "copyleft_count": len(document["copyleft_licensed_packages_for_the_licence_decision_at_the_end"])})
  print()
  print("=== ALL PHASE 0 DEPENDENCY PROVENANCE CHECKS PASS ===")


if __name__ == "__main__":
  main()
