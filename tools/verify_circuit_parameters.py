"""Checks every installed parameter set under parameters/ against its record (contract RC-10: "a script to verify them").

For each parameters/<directory>/parameter_files_record.json it prints one line per check and exits non-zero if any check fails:
  1. the SHA-256 of every installed file equals the record;
  2. the circuit is recompiled from its source with the recorded flags and the SHA-256 of the new constraint file equals the record (the circuit that the keys belong to is the circuit in the
     source tree);
  3. the verification key file equals the one that `snarkjs zkey export verificationkey` derives from the installed proving key;
  4. `snarkjs zkey verify <r1cs> <powers of tau> <zkey>` reports `ZKey Ok!` (this is the check that the proving key was made from THIS circuit and from the public powers of tau);
     it needs the prepared powers of tau file, which is downloaded and prepared on demand (the recorded BLAKE2b-512 of the download is compared before use);
  5. the same `zkey verify` output lists exactly ONE phase-2 contribution and it is the recorded development one (so no further, unrecorded contribution is hidden in the key).
A set whose record says `routine_verification_runs_zkey_verify: false` (the Level B P-256 set: `zkey verify` takes about 34 minutes and 9 GB, measured by the builder) gets checks 1 to 3 and the powers of tau hash check in a
routine run, and a SKIP line (never counted as a pass) for checks 4 and 5; `--include-the-heavy-zkey-verification` runs them too, with the snarkjs limits of its build-list entry.
Usage: .venv312/bin/python tools/verify_circuit_parameters.py [--skip-powers-of-tau-check] [--include-the-heavy-zkey-verification] [parameters_directory_name ...]
The recompiled circuits are written under build/circuits_for_parameter_verification/<circuit name>/; the environment variable AZPR_PARAMETER_TOOL_SCRATCH_DIRECTORY_NAME names another folder of build/ for
them (gate C2.10 uses it, so that it cannot disturb another run of this tool).
"""
from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path
from typing import Dict, List

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "tools"))
import dev_toolchain as toolchain  # noqa: E402

PARAMETERS_ROOT_DIRECTORY = PROJECT_ROOT / "parameters"
# The folder of build/ in which the circuits are recompiled. Several gates run this tool (C4.0, C5.0, C6.3 and C2.10), and the queue that runs the gates runs some of them at the same time: two runs that
# recompile the same circuit into one folder would write the same files at the same time. Gate C2.10 runs the tool for all eight sets, so it names a folder of its own (DECISIONS F75) through this
# environment variable; every other caller leaves it unset and gets the folder that this tool has always used.
NAME_OF_THE_ENVIRONMENT_VARIABLE_THAT_NAMES_THE_BUILD_SUBDIRECTORY_FOR_THE_RECOMPILED_CIRCUITS = "AZPR_PARAMETER_TOOL_SCRATCH_DIRECTORY_NAME"
NAME_OF_THE_BUILD_SUBDIRECTORY_FOR_THE_RECOMPILED_CIRCUITS = os.environ.get(NAME_OF_THE_ENVIRONMENT_VARIABLE_THAT_NAMES_THE_BUILD_SUBDIRECTORY_FOR_THE_RECOMPILED_CIRCUITS) or "circuits_for_parameter_verification"


def read_the_heavy_stage_limits_of_a_circuit_from_the_build_list(circuit_name: str) -> Dict[str, object]:
  """The snarkjs limits that the build list names for a circuit with a `heavy_parameters_build` entry (keyword arguments for toolchain.run_snarkjs_under_guardrails)."""
  entries = json.loads((PROJECT_ROOT / "circuits" / "circuit_build_list.json").read_text())["circuits"]
  settings = next(entry["heavy_parameters_build"] for entry in entries if entry["name"] == circuit_name)
  return {"node_heap_megabytes": int(settings["snarkjs_node_heap_megabytes"]), "maximum_resident_memory_megabytes": int(settings["snarkjs_resident_memory_cap_megabytes"]),
          "wall_clock_timeout_seconds": float(settings["snarkjs_wall_clock_timeout_seconds_for_each_stage"])}


def verify_one_parameter_directory(directory: Path, skip_powers_of_tau_check: bool, include_the_heavy_zkey_verification: bool = False) -> List[str]:
  """Returns the list of failure descriptions (empty when everything is right) and prints one line per check."""
  failures: List[str] = []
  record = json.loads((directory / "parameter_files_record.json").read_text())
  name = record["circuit_name"]
  # Only the Level B P-256 set has these two fields (records written by build_circuit_parameters.py for a `heavy_parameters_build` entry).
  uses_the_hermez_final_file = str(record.get("powers_of_tau_kind", "")).startswith("hermez_final")
  routine_run_skips_zkey_verify = record.get("routine_verification_runs_zkey_verify") is False and not include_the_heavy_zkey_verification

  def report(check_description: str, passed: bool, detail: str = "") -> None:
    print(f"{'OK  ' if passed else 'FAIL'} {directory.name}: {check_description}{(' -- ' + detail) if detail else ''}")
    if not passed:
      failures.append(f"{directory.name}: {check_description}{(' -- ' + detail) if detail else ''}")

  for file_name, recorded_hash in record["installed_files_sha256"].items():
    path = directory / file_name
    actual = toolchain.sha256_hex_of_file(path) if path.is_file() else "(file missing)"
    report(f"SHA-256 of {file_name} equals the record", actual == recorded_hash, "" if actual == recorded_hash else f"recorded {recorded_hash[:16]}..., found {actual[:16]}...")

  compiled = toolchain.compile_circuit_with_circom2(
    PROJECT_ROOT / record["main_source"], PROJECT_ROOT / "build" / NAME_OF_THE_BUILD_SUBDIRECTORY_FOR_THE_RECOMPILED_CIRCUITS / name, name, extra_circom_flags=record["circom_flags"])
  recompiled_hash = toolchain.sha256_hex_of_file(Path(compiled["r1cs_path"]))
  report("the circuit recompiled from the source tree has the recorded constraint file", recompiled_hash == record["r1cs_sha256"],
         f"{compiled['constraint_count']} constraints")

  derived_key_path = PROJECT_ROOT / "build" / NAME_OF_THE_BUILD_SUBDIRECTORY_FOR_THE_RECOMPILED_CIRCUITS / name / "verification_key_derived_from_the_installed_zkey.json"
  derive_result = toolchain.run_snarkjs_under_guardrails(
    ["zkey", "export", "verificationkey", str(directory / f"{name}.zkey"), str(derived_key_path)], f"derive_vkey_{name}")
  derived_matches = False
  if derive_result.exit_code_of_the_guard == 0 and derived_key_path.is_file():
    derived_matches = json.loads(derived_key_path.read_text()) == json.loads((directory / "verification_key.json").read_text())
  report("verification_key.json equals the key derived from the proving key", derived_matches)

  if skip_powers_of_tau_check:
    print(f"SKIP {directory.name}: snarkjs zkey verify (skipped on request; NOT counted as passed)")
    return failures
  if uses_the_hermez_final_file:
    # also compares the file with the BLAKE2b-512 that the snarkjs README lists for it (raises otherwise)
    ptau_record = toolchain.ensure_hermez_final_powers_of_tau(int(record["powers_of_tau"]["power"]))
  else:
    ptau_record = toolchain.ensure_prepared_public_powers_of_tau(int(record["powers_of_tau"]["power"]))
  report("the downloaded powers of tau file has the recorded BLAKE2b-512", ptau_record["raw_blake2b_512"] == record["powers_of_tau"]["raw_blake2b_512"])
  if routine_run_skips_zkey_verify:
    print(f"SKIP {directory.name}: snarkjs zkey verify and the contribution count (the record says: {record['reason_the_routine_verification_skips_zkey_verify']}; "
          "run with --include-the-heavy-zkey-verification; NOT counted as passed)")
    return failures
  limits_of_the_zkey_verification: Dict[str, object] = (
    read_the_heavy_stage_limits_of_a_circuit_from_the_build_list(name) if record.get("routine_verification_runs_zkey_verify") is False else {"wall_clock_timeout_seconds": 3600.0})
  result = toolchain.run_snarkjs_under_guardrails(
    ["zkey", "verify", compiled["r1cs_path"], str(ptau_record["prepared_file"]), str(directory / f"{name}.zkey")], f"zkey_verify_{name}", **limits_of_the_zkey_verification)  # type: ignore[arg-type]
  text = result.read_captured_standard_output_text() + result.read_captured_standard_error_text()
  report("snarkjs zkey verify reports ZKey Ok!", result.exit_code_of_the_guard == 0 and "ZKey Ok!" in text)
  # `zkey verify` prints one line `contribution #N <name>:` per phase-2 contribution recorded in the proving key (the terminal colour codes do not touch these lines).
  contributions_recorded_in_the_proving_key = re.findall(r"contribution #(\d+) ([^\n]*):", text)
  report("the proving key has exactly one phase-2 contribution and it is the recorded development one",
         contributions_recorded_in_the_proving_key == [("1", toolchain.NAME_OF_THE_ONE_LOCAL_DEVELOPMENT_PHASE_2_CONTRIBUTION)],
         f"found {contributions_recorded_in_the_proving_key}")
  return failures


def main() -> int:
  arguments = sys.argv[1:]
  skip_powers_of_tau_check = "--skip-powers-of-tau-check" in arguments
  include_the_heavy_zkey_verification = "--include-the-heavy-zkey-verification" in arguments
  names = [argument for argument in arguments if not argument.startswith("--")]
  directories = sorted(path.parent for path in PARAMETERS_ROOT_DIRECTORY.glob("*/parameter_files_record.json")) if PARAMETERS_ROOT_DIRECTORY.is_dir() else []
  if names:
    directories = [directory for directory in directories if directory.name in names]
  if not directories:
    print("NO PARAMETER SETS FOUND (refusing to report success for a check that checked nothing)")
    return 2
  all_failures: List[str] = []
  for directory in directories:
    all_failures.extend(verify_one_parameter_directory(directory, skip_powers_of_tau_check, include_the_heavy_zkey_verification))
  print(f"CHECKED {len(directories)} parameter sets; failures: {len(all_failures)}")
  return 1 if all_failures else 0


if __name__ == "__main__":
  sys.exit(main())
