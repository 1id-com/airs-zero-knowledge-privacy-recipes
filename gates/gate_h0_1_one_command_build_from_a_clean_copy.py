"""Phase 0 gate H0.1 ONE-COMMAND BUILD FROM A CLEAN COPY -- `make build` works on a copy of the tree that has no node_modules, no virtualenvs, no build/.
RUN PRECONDITIONS: network access (npm registry, PyPI, the powers-of-tau mirror), python3, python3.12, node, npm, make.

Why a copy: a build that only works in the tree where it was developed (hidden files, absolute paths, leftover state) is not a build. The copy
lives under the system temporary directory, so any absolute path to the development tree fails loudly.

Component under test: the Makefile (targets build, then a quick test through the regression runner), run exactly as a person would run them.

Checks (all GATED):
  1. the copy is clean: no node_modules, .venv*, build/, evidence/ in it before the build.
  2. `make build` exits 0 (guarded by the long-run wrapper: 30 minute wall limit) and prints BUILD OK.
  3. marker files exist afterwards: both virtualenv markers, the npm marker, and every circuit in circuits/circuit_build_list.json has its
     .r1cs and .wasm under build/circuits/<name>/ with a nonzero constraint count printed by the build.
  4. in the copy the pinned toolchain is what is installed: circom2 0.2.23, circomlib 2.0.5, circomlibjs 0.1.7, snarkjs 0.8.0, py_ecc 8.0.0.
  5. in the copy the regression runner runs the toolchain smoke gate (powers-of-tau download, setup, prove, verify) and the fail-closed gate
     checker, and both PASS (so the copy can really produce and verify a proof).
  6. nothing in the copy's output mentions the development tree's absolute path (no leak of the original location).

Artifact: evidence/phase_h0_1_one_command_build_from_a_clean_copy.json
Approximate runtime: 4 to 8 minutes (network dependent).
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "tools"))
import dev_toolchain as toolchain  # noqa: E402
from guarded_long_run import run_command_under_guardrails  # noqa: E402

DIRECTORY_NAMES_NOT_COPIED = {"node_modules", "build", "evidence", "__pycache__"}


def copy_tree_without_environments(source_root, destination_root):
  copied_file_count = 0
  for directory_path, directory_names, file_names in os.walk(source_root):
    directory_names[:] = [name for name in directory_names if name not in DIRECTORY_NAMES_NOT_COPIED and not name.startswith(".venv")]
    relative = Path(directory_path).relative_to(source_root)
    (destination_root / relative).mkdir(parents=True, exist_ok=True)
    for file_name in file_names:
      shutil.copy2(Path(directory_path) / file_name, destination_root / relative / file_name)
      copied_file_count += 1
  return copied_file_count


def require(condition, message):
  if not condition:
    raise AssertionError(message)


def main():
  print("=== Phase 0 ONE-COMMAND BUILD FROM A CLEAN COPY test ===")
  evidence = {}
  with tempfile.TemporaryDirectory(prefix="airs_zkpr_clean_copy_") as temporary_name:
    copy_root = Path(temporary_name) / "clean_copy"
    copied = copy_tree_without_environments(PROJECT_ROOT, copy_root)
    print(f"[1/6] copied {copied} files to {copy_root}")
    present_environment_directories = [name for name in ("node_modules", "build", "evidence") if (copy_root / name).exists()]
    present_environment_directories += [path.name for path in copy_root.glob(".venv*")]
    require(present_environment_directories == [], f"the copy is not clean: {present_environment_directories}")
    print("      PASS")

    print("[2/6] make build in the copy (this downloads packages; be patient) ...")
    result = run_command_under_guardrails(
      ["make", "build"], "clean_copy_make_build", copy_root, wall_clock_timeout_seconds=1800.0, no_cpu_progress_stall_seconds=600.0,
      maximum_resident_memory_megabytes=14000, heartbeat_interval_seconds=60.0, directory_for_captured_output_files=copy_root / "build_logs_outside_build")
    build_output = result.read_captured_standard_output_text() + result.read_captured_standard_error_text()
    print(f"      make build: guard exit {result.exit_code_of_the_guard} in {result.wall_clock_seconds:.0f} s; last lines:")
    print("      " + "\n      ".join(build_output.strip().splitlines()[-6:]))
    require(result.exit_code_of_the_guard == 0 and "BUILD OK" in build_output, f"make build failed: {build_output[-1500:]}")
    evidence["make_build_seconds"] = round(result.wall_clock_seconds, 1)
    print("      PASS")

    print("[3/6] markers and compiled circuits ...")
    for marker in (".venv312/.airs_requirements_installed_marker", ".venv39/.airs_requirements_installed_marker", "node_modules/.airs_npm_ci_marker"):
      require((copy_root / marker).exists(), f"marker missing: {marker}")
    circuits = json.loads((copy_root / "circuits" / "circuit_build_list.json").read_text())["circuits"]
    for entry in circuits:
      circuit_name = Path(entry["source"]).stem
      r1cs = copy_root / "build" / "circuits" / entry["name"] / f"{circuit_name}.r1cs"
      wasm = copy_root / "build" / "circuits" / entry["name"] / f"{circuit_name}_js" / f"{circuit_name}.wasm"
      require(r1cs.exists() and wasm.exists(), f"compiled files missing for {entry['name']}")
      match = re.search(re.escape(f"COMPILED {entry['name']}:") + r" (\d+) constraints", build_output)
      require(match is not None and int(match.group(1)) > 0, f"no constraint count printed for {entry['name']}")
      print(f"      {entry['name']}: {match.group(1)} constraints, r1cs {r1cs.stat().st_size} bytes")
      evidence.setdefault("circuits", {})[entry["name"]] = int(match.group(1))
    print("      PASS")

    print("[4/6] pinned toolchain versions in the copy ...")
    expected_versions = {"circom2": "0.2.23", "circomlib": "2.0.5", "circomlibjs": "0.1.7", "snarkjs": "0.8.0"}
    for package_name, expected_version in expected_versions.items():
      installed_version = json.loads((copy_root / "node_modules" / package_name / "package.json").read_text())["version"]
      print(f"      {package_name} {installed_version}")
      require(installed_version == expected_version, f"{package_name} is {installed_version}, expected {expected_version}")
    freeze = subprocess.run([str(copy_root / ".venv312" / "bin" / "python"), "-m", "pip", "freeze"], capture_output=True, text=True).stdout
    print(f"      py_ecc: {[line for line in freeze.splitlines() if line.lower().startswith('py-ecc')]}")
    require("py-ecc==8.0.0" in freeze.lower() and "cryptography==51.0.1" in freeze, "pinned python packages differ in the copy")
    print("      PASS")

    print("[5/6] the copy can produce and verify a proof, and its fail-closed check passes ...")
    for only in ("gate_m1_1_toolchain_smoke", "gate_h0_3_fail_closed_gate_files"):
      run = run_command_under_guardrails(
        [str(copy_root / ".venv312" / "bin" / "python"), "tools/run_all_gates.py", "--only", only], f"clean_copy_{only}", copy_root,
        wall_clock_timeout_seconds=1800.0, no_cpu_progress_stall_seconds=600.0, directory_for_captured_output_files=copy_root / "build_logs_outside_build")
      run_output = run.read_captured_standard_output_text()
      print("      " + "\n      ".join(line for line in run_output.strip().splitlines() if line.startswith(("PASS", "FAIL", "TALLY"))))
      require(run.exit_code_of_the_guard == 0 and "PASS  " in run_output, f"{only} did not pass in the clean copy: {run_output[-800:]}")
    print("      PASS")

    print("[6/6] no leak of the development tree's absolute path ...")
    require(str(PROJECT_ROOT) not in build_output, "the build output mentions the development tree's path")
    print("      PASS")

  toolchain.write_evidence_json("phase_h0_1_one_command_build_from_a_clean_copy", evidence)
  print()
  print("=== ALL PHASE 0 ONE-COMMAND BUILD FROM A CLEAN COPY CHECKS PASS ===")


if __name__ == "__main__":
  main()
