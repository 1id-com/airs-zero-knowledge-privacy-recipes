"""Phase 6 gate C6.3 THE LEVEL B PARAMETERS (RC-24, DECISIONS F46, F55) -- the two proving-key sets of Level B (RSA-2048 and P-256 hardware keys) are the sets that their records say, the files
equal their records, the verification keys carry the 9 public signals, the provenance pages are the rendered records, git and the release manifest treat the files as F46/F55 say, the release tool refuses
a parameter file that differs from its record, and `tools/verify_circuit_parameters.py` passes for both sets.
RUN PRECONDITIONS: `npm ci` done; project virtualenv python (.venv312/bin/python); parameters built (`make parameters`; the P-256 set takes about 70 minutes to build, the RSA set about 5); the powers of tau files of
both sets present in build/ptau (the parameter tool downloads and prepares them on demand; this gate itself never goes to the network except through that tool).

THE SETUP IS DEVELOPMENT ONLY (DECISIONS F9): one local phase-2 contribution with throwaway entropy; NOT a ceremony. Nothing here makes a Level B proving key trustworthy.

Checks -- GATED unless the text says REPORTED:
  1. The two records say what was built: circuit and directory names, the constraint counts (RSA-2048 194,072; P-256 1,980,454: the measurements of this phase), 9 public signals (7 public inputs and 2 outputs), the main
     sources, the circom flags, the DEVELOPMENT ONLY warning, the powers of tau facts (RSA: the PSE file of power 18, pinned by our own first download; P-256: the Hermez final file of power 21, whose BLAKE2b-512 is
     compared with the value in the snarkjs README that is read HERE from node_modules/snarkjs/README.md and with a copy typed in this gate), the P-256 record's account of its `zkey verify` (run once by the builder,
     `ZKey Ok!`, with its wall time and peak memory; the routine verification skips it) and the absence of that exception from the RSA record; every record agrees with the circuit build list; and every circuit source
     file of the Level B circuits (circuits/level_b, circuits/generated, circuits/third_party and the main source) still has the hash that the record took when the key was made. Damaged copies of the facts are each reported.
  2. The installed files: sizes and SHA-256 equal the record; each verification key is a groth16/bn128 key with exactly 9 public signals (nPublic 9 and 10 IC points), read from the file itself, never from the record.
  3. Git and the release (the rules of F46 and F55): `.gitignore` holds the two Level B rules exactly once; they hide both proving keys and the P-256 witness calculator and no other Level B file; git itself agrees; the
     release manifest leaves the two Level B proving keys and the P-256 witness calculator out (DECISIONS F61, 2026-12-17: `make parameters` fetches them; before F61 the manifest left every proving key out
     and took the witness calculator along, and this gate asked for that) and takes the rest; damaged rules and manifests are each reported. DECISIONS F46 says "The release tool refuses to publish a tree whose recorded parameter hashes
     do not match the files it finds": the tool is run (through its command line) on a temporary tree that holds the REAL records, verification keys, pages and witness calculators of both sets: unchanged -> exit 0 and
     the proving keys are not copied; one byte of a verification key changed -> exit 5 and the file is named.
  4. Each PROVENANCE.md equals what tools/build_circuit_parameters.py renders from its record (a page cannot go stale: tools/regenerate_provenance_pages.py), says DEVELOPMENT ONLY, NOT A CEREMONY, names the
     powers of tau file and its BLAKE2b-512, and for P-256 says that the routine run skips `zkey verify`, why, and what the builder measured; a page with one changed word is reported. The page of a set made from a PSE
     powers of tau file quotes the receipts of gate C2.10 (evidence/phase_c2_10_ptau_chain_verification_receipts.json, DECISIONS F75): in a tree that does not have that file (a checkout of the release carries no evidence/)
     the rendering says that the chain was NOT verified there, so the page is reported, and the report says that the tree has no receipts and that gate C2.10 makes them (a control judges the same page that way).
  5. `tools/verify_circuit_parameters.py` for both sets: RSA-2048 8 OK lines (3 file hashes, the recompiled constraint file, the derived verification key, the powers of tau BLAKE2b-512, `ZKey Ok!`, exactly one phase-2
     contribution); P-256 6 OK lines and ONE SKIP line (the `zkey verify` and the contribution count, which take about 34 minutes and 9 GB: they are NOT counted as passed here; they are REPORTED as the builder's
     recorded run unless AZPR_RUN_THE_HEAVY_ZKEY_VERIFICATION=1 is set, in which case the tool runs them and 8 OK lines and no SKIP are required); no FAIL line; the recompiled circuits have the recorded constraint counts.
     This is the slow check (the P-256 circuit is recompiled: about 4 minutes).
  6. TEETH of the tool: on copies of the real RSA-2048 set (the proving key by symbolic link): one changed byte in the verification key, in the witness calculator and a changed hash of the proving key in the record are
     each reported by name (3 failures in one run), a changed `r1cs_sha256` in the record is reported as a recompiled circuit that does not have the recorded constraint file, and an unchanged copy reports nothing.

MUTATION META-TEST (DECISIONS F77, 2026-12-19): tools/mutation_checks_of_the_phase_6_gates.py plants defects in THIS gate's own decisions, through three entries: c6_3_gate_checks_1_to_4 (checks 1 to 4, 7 s per copy), c6_3_gate_check_5 and
c6_3_gate_check_6 (the parameter tool is run in every copy: about 10 minutes each). The definitions are plain data in tools/mutation_definitions_of_gate_c6_3_level_b_parameters_own_checks.py (each one names the check that must fail
first). A gate that judges records, ignore rules and pages is only as good as the damaged copies that it is shown, so the checks above carry a row of "damaged copies of the facts" (check 1), of ignore rules and manifests (check 3) and
of pages (check 4), and a mutation that switches off one comparison must fail one of those rows. The copies of the entries hold the receipts of gate C2.10 as a real copy (check 4 renders the pages from them).

Artifact: evidence/phase_c6_3_level_b_parameters.json
Approximate runtime: about 12 minutes (about 4 for the P-256 recompilation, 1 for each RSA tool run, `zkey verify` of the RSA set about 2); 50 minutes more when AZPR_RUN_THE_HEAVY_ZKEY_VERIFICATION=1.
"""
from __future__ import annotations

import contextlib
import copy
import fnmatch
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Sequence

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "tools"))
import build_circuit_parameters  # noqa: E402
import dev_toolchain as toolchain  # noqa: E402
import release_to_github_directory as release_tool  # noqa: E402
import verify_circuit_parameters as parameter_verification_tool  # noqa: E402

NUMBER_OF_CHECKS = 6
ENVIRONMENT_VARIABLE_THAT_ASKS_FOR_THE_HEAVY_ZKEY_VERIFICATION = "AZPR_RUN_THE_HEAVY_ZKEY_VERIFICATION"
SCRATCH_DIRECTORY = PROJECT_ROOT / "build" / "scratch_c6_3"

NAME_OF_THE_RSA_SET = "rsa_2048"
NAME_OF_THE_P256_SET = "p256"
# Everything below is typed here by hand from the design and from the measurements of this phase (DECISIONS F50, F55; gate C6.2 check 2 and 4), never read from the records that it is compared with.
EXPECTED_FACTS_OF_EACH_SET: Dict[str, Dict[str, Any]] = {
  NAME_OF_THE_RSA_SET: {
    "parameters_directory": "r1-level-b-rsa-2048-hardware-key",
    "circuit_name": "r1_level_b_rsa_2048_hardware_key_scoped_nickname_tree_depth_20",
    "constraint_count": 194072,
    "main_source": "recipes/r1-level-b-hardware-key-for-the-scoped-nickname/circuit/r1_level_b_rsa_2048_hardware_key_scoped_nickname_tree_depth_20.circom",
    "powers_of_tau_power": 18,
    "powers_of_tau_source_url": "https://pse-trusted-setup-ppot.s3.eu-central-1.amazonaws.com/pot28_0080/ppot_0080_18.ptau",
    "is_a_hermez_final_file": False,
    "routine_verification_skips_zkey_verify": False,
    "number_of_ok_lines_of_the_routine_run": 8,
    "number_of_skip_lines_of_the_routine_run": 0,
  },
  NAME_OF_THE_P256_SET: {
    "parameters_directory": "r1-level-b-p256-hardware-key",
    "circuit_name": "r1_level_b_p256_hardware_key_scoped_nickname_tree_depth_20",
    "constraint_count": 1980454,
    "main_source": "recipes/r1-level-b-hardware-key-for-the-scoped-nickname/circuit/r1_level_b_p256_hardware_key_scoped_nickname_tree_depth_20.circom",
    "powers_of_tau_power": 21,
    "powers_of_tau_source_url": "https://storage.googleapis.com/zkevm/ptau/powersOfTau28_hez_final_21.ptau",
    "is_a_hermez_final_file": True,
    "routine_verification_skips_zkey_verify": True,
    "number_of_ok_lines_of_the_routine_run": 6,
    "number_of_skip_lines_of_the_routine_run": 1,
  },
}
EXPECTED_NUMBER_OF_PUBLIC_INPUTS_AND_OUTPUTS_TOGETHER = 9  # list_root, nickname, scope, challenge_digest_limb_0 .. 5
EXPECTED_CIRCOM_FLAGS = ["--O2", "-l", "circuits/level_b"]
# The BLAKE2b-512 of powersOfTau28_hez_final_21.ptau as the snarkjs README lists it (README read on 2026-12-16, line of the table row for power 21); typed here and also looked up in the installed README.
EXPECTED_BLAKE2B_512_OF_THE_HERMEZ_FINAL_FILE_OF_POWER_21 = (
  "9aef0573cef4ded9c4a75f148709056bf989f80dad96876aadeb6f1c6d062391f07a394a9e756d16f7eb233198d5b69407cca44594c763ab4a5b67ae73254678")
PREFIXES_OF_THE_CIRCUIT_SOURCE_FILES_THAT_MAKE_UP_THE_LEVEL_B_CIRCUITS = ("circuits/level_b/", "circuits/generated/", "circuits/third_party/")
PATHS_OF_THE_CIRCUIT_SOURCE_FILES_THAT_EVERY_LEVEL_B_RECORD_MUST_HOLD = (
  "circuits/level_b/airs_level_b_scoped_nickname_core.circom", "circuits/level_b/airs_level_b_p256_scoped_nickname.circom", "circuits/level_b/airs_level_b_rsa_2048_scoped_nickname.circom",
  "circuits/generated/airs_spec_constants.circom", "circuits/third_party/circom-ecdsa-p256/circuits/ecdsa.circom", "circuits/third_party/zk-email-verify/packages/circuits/lib/rsa.circom")
EXPECTED_GIT_IGNORE_RULE_FOR_THE_LEVEL_B_PROVING_KEYS = "/parameters/r1-level-b-*/*.zkey"
EXPECTED_GIT_IGNORE_RULE_FOR_THE_P256_WITNESS_CALCULATOR = "/parameters/r1-level-b-p256-hardware-key/*.wasm"
PHRASES_THAT_EVERY_PROVENANCE_PAGE_MUST_CONTAIN = ("DEVELOPMENT ONLY, NOT A CEREMONY",)


def require_that(condition: Any, description_of_what_must_hold: str, details: str = "") -> None:
  if not condition:
    raise AssertionError(description_of_what_must_hold + (f": {details}" if details else ""))


def print_check_banner(check_index: int, description: str) -> None:
  print(f"[{check_index}/{NUMBER_OF_CHECKS}] {description}")


def read_json_file(path: Path) -> Any:
  return json.loads(path.read_text(encoding="utf-8"))


def read_the_record_of_a_set(set_name: str) -> Dict[str, Any]:
  directory = PROJECT_ROOT / "parameters" / EXPECTED_FACTS_OF_EACH_SET[set_name]["parameters_directory"]
  require_that(directory.is_dir(), f"the parameters directory {directory} does not exist (run `make parameters`)")
  return read_json_file(directory / "parameter_files_record.json")


def read_the_blake2b_512_that_the_snarkjs_readme_lists_for_the_hermez_final_file_of_power_21() -> str:
  readme_text = (PROJECT_ROOT / "node_modules" / "snarkjs" / "README.md").read_text(encoding="utf-8")
  matching_lines = [line for line in readme_text.splitlines() if "powersOfTau28_hez_final_21.ptau" in line and "|" in line]
  require_that(len(matching_lines) == 1, "the snarkjs README must list the Hermez final file of power 21 in exactly one table row", f"found {len(matching_lines)}")
  hashes_in_the_row = re.findall(r"\b[0-9a-f]{128}\b", matching_lines[0])
  require_that(len(hashes_in_the_row) == 1, "the table row of the snarkjs README must hold exactly one BLAKE2b-512", matching_lines[0][:300])
  return hashes_in_the_row[0]


# ------------------------------------------------------------------------------------------------------------------------------------------------------------------ check 1
def list_the_differences_between_a_record_and_the_design(set_name: str, record: Dict[str, Any], build_list_entry: Dict[str, Any], readme_hash_of_the_hermez_file: str,
                                                          current_sha256_of_a_source_file: Callable[[str], str]) -> List[str]:
  """Every difference between one parameter record (with the build list entry of its circuit) and the facts typed in this gate. An empty list means the record is as designed."""
  expected = EXPECTED_FACTS_OF_EACH_SET[set_name]
  problems: List[str] = []

  def compare(description: str, found: Any, wanted: Any) -> None:
    if found != wanted:
      problems.append(f"{description}: found {found!r}, wanted {wanted!r}")

  compare("record_format", record.get("record_format"), "airs-zkpr-parameter-files-record-v1")
  compare("circuit_name", record.get("circuit_name"), expected["circuit_name"])
  compare("parameters_directory", record.get("parameters_directory"), expected["parameters_directory"])
  compare("constraint_count", record.get("constraint_count"), expected["constraint_count"])
  compare("public inputs plus outputs", record.get("public_input_count", -1) + record.get("output_count", -1), EXPECTED_NUMBER_OF_PUBLIC_INPUTS_AND_OUTPUTS_TOGETHER)
  compare("main_source", record.get("main_source"), expected["main_source"])
  compare("circom_flags", record.get("circom_flags"), EXPECTED_CIRCOM_FLAGS)
  if not str(record.get("setup_kind", "")).startswith("DEVELOPMENT ONLY, NOT A CEREMONY"):
    problems.append(f"setup_kind does not start with DEVELOPMENT ONLY, NOT A CEREMONY: {record.get('setup_kind')!r}")
  if re.fullmatch(r"[0-9a-f]{64}", str(record.get("r1cs_sha256", ""))) is None:
    problems.append("r1cs_sha256 is not a SHA-256")
  powers_of_tau = record.get("powers_of_tau", {})
  compare("powers_of_tau.power", powers_of_tau.get("power"), expected["powers_of_tau_power"])
  compare("powers_of_tau.source_url", powers_of_tau.get("source_url"), expected["powers_of_tau_source_url"])
  if re.fullmatch(r"[0-9a-f]{128}", str(powers_of_tau.get("raw_blake2b_512", ""))) is None:
    problems.append("powers_of_tau.raw_blake2b_512 is not a BLAKE2b-512")
  kind_names_a_hermez_file = str(record.get("powers_of_tau_kind", "")).startswith("hermez_final")
  compare("powers_of_tau_kind names a Hermez final file", kind_names_a_hermez_file, expected["is_a_hermez_final_file"])
  if expected["is_a_hermez_final_file"]:
    compare("the BLAKE2b-512 of the Hermez file equals the one typed in this gate", powers_of_tau.get("raw_blake2b_512"), EXPECTED_BLAKE2B_512_OF_THE_HERMEZ_FINAL_FILE_OF_POWER_21)
    compare("the BLAKE2b-512 of the Hermez file equals the one in the snarkjs README", powers_of_tau.get("raw_blake2b_512"), readme_hash_of_the_hermez_file)
  compare("routine_verification_runs_zkey_verify is False (only for the P-256 set)", record.get("routine_verification_runs_zkey_verify") is False, expected["routine_verification_skips_zkey_verify"])
  if expected["routine_verification_skips_zkey_verify"]:
    if record.get("zkey_verified_by") != "snarkjs zkey verify (reported ZKey Ok!)":
      problems.append(f"zkey_verified_by does not say that the builder's zkey verify reported ZKey Ok!: {record.get('zkey_verified_by')!r}")
    if not (isinstance(record.get("zkey_verify_run_by_the_builder_wall_seconds"), (int, float)) and record["zkey_verify_run_by_the_builder_wall_seconds"] > 0):
      problems.append("the record holds no measured wall time of the builder's zkey verify")
    if not (isinstance(record.get("zkey_verify_run_by_the_builder_peak_resident_memory_megabytes"), int) and record["zkey_verify_run_by_the_builder_peak_resident_memory_megabytes"] > 0):
      problems.append("the record holds no measured peak memory of the builder's zkey verify")
    if not str(record.get("reason_the_routine_verification_skips_zkey_verify", "")).strip():
      problems.append("the record gives no reason for the routine skip of zkey verify")
  else:
    for forbidden_member in ("reason_the_routine_verification_skips_zkey_verify", "zkey_verify_run_by_the_builder_wall_seconds", "powers_of_tau_kind"):
      if forbidden_member in record:
        problems.append(f"the RSA record has the member {forbidden_member}, which belongs to the P-256 exception")
    compare("zkey_verified_by", record.get("zkey_verified_by"), "snarkjs zkey verify (reported ZKey Ok!)")
  # the build list is the builder's input: the record and the list must name the same circuit, source, flags and directory
  compare("the build list entry's source", build_list_entry.get("source"), record.get("main_source"))
  compare("the build list entry's circom_flags", build_list_entry.get("circom_flags"), record.get("circom_flags"))
  compare("the build list entry's parameters_directory", build_list_entry.get("parameters_directory"), record.get("parameters_directory"))
  compare("the build list entry has a heavy_parameters_build section (only P-256)", "heavy_parameters_build" in build_list_entry, expected["routine_verification_skips_zkey_verify"])
  # the sources that the Level B circuits are made of still have the hashes that the record took when the key was made
  recorded_source_hashes: Dict[str, str] = dict(record.get("source_files_sha256", {}))
  recorded_paths_that_matter = [path for path in recorded_source_hashes if path.startswith(PREFIXES_OF_THE_CIRCUIT_SOURCE_FILES_THAT_MAKE_UP_THE_LEVEL_B_CIRCUITS) or path == record.get("main_source")]
  for path_that_must_be_recorded in PATHS_OF_THE_CIRCUIT_SOURCE_FILES_THAT_EVERY_LEVEL_B_RECORD_MUST_HOLD + (str(record.get("main_source")),):
    if path_that_must_be_recorded not in recorded_source_hashes:
      problems.append(f"the record does not hold the hash of {path_that_must_be_recorded}")
  for path in recorded_paths_that_matter:
    if current_sha256_of_a_source_file(path) != recorded_source_hashes[path]:
      problems.append(f"{path}: the file changed since the key was made (recorded {recorded_source_hashes[path][:16]}...): the key may no longer belong to this circuit")
  return problems


def sha256_of_a_source_file_of_the_project_or_a_marker(relative_path: str) -> str:
  path = PROJECT_ROOT / relative_path
  return toolchain.sha256_hex_of_file(path) if path.is_file() else "(file missing)"


def check_1_the_records_say_what_was_built(evidence: Dict[str, Any]) -> None:
  build_list_entries = {entry["name"]: entry for entry in read_json_file(PROJECT_ROOT / "circuits" / "circuit_build_list.json")["circuits"]}
  readme_hash_of_the_hermez_file = read_the_blake2b_512_that_the_snarkjs_readme_lists_for_the_hermez_final_file_of_power_21()
  require_that(readme_hash_of_the_hermez_file == EXPECTED_BLAKE2B_512_OF_THE_HERMEZ_FINAL_FILE_OF_POWER_21,
               "the snarkjs README lists another BLAKE2b-512 for the Hermez file of power 21 than the one typed in this gate (one of the two oracles is wrong)", readme_hash_of_the_hermez_file)
  records: Dict[str, Dict[str, Any]] = {}
  for set_name, expected in EXPECTED_FACTS_OF_EACH_SET.items():
    record = read_the_record_of_a_set(set_name)
    records[set_name] = record
    require_that(expected["circuit_name"] in build_list_entries, f"the circuit build list has no entry for {expected['circuit_name']}")
    problems = list_the_differences_between_a_record_and_the_design(set_name, record, build_list_entries[expected["circuit_name"]], readme_hash_of_the_hermez_file, sha256_of_a_source_file_of_the_project_or_a_marker)
    require_that(not problems, f"the record of the {set_name} set is not as designed", json.dumps(problems, indent=1))
    require_that((PROJECT_ROOT / record["main_source"]).is_file(), f"the main source of the {set_name} set is not where the record says", record["main_source"])
    evidence[f"{set_name}_set"] = {"constraint_count": record["constraint_count"], "wire_count": record["wire_count"], "public_inputs": record["public_input_count"], "outputs": record["output_count"],
                                   "private_inputs": record["private_input_count"], "power_of_tau": record["powers_of_tau"]["power"], "r1cs_sha256": record["r1cs_sha256"],
                                   "built_at_utc": record["built_at_utc"], "number_of_recorded_source_files": len(record["source_files_sha256"])}
  evidence["the_p_256_zkey_verification_that_the_builder_ran_once"] = {
    "reported": "ZKey Ok!", "wall_seconds": records[NAME_OF_THE_P256_SET]["zkey_verify_run_by_the_builder_wall_seconds"],
    "peak_resident_memory_megabytes": records[NAME_OF_THE_P256_SET]["zkey_verify_run_by_the_builder_peak_resident_memory_megabytes"]}
  # TEETH: each damaged copy of the facts is reported (the comparison is the function above, run on changed copies of the real records)
  damaged_copies: List[Any] = []

  def add_damaged_copies_of_the_facts(target_set_name: str, description: str, change_the_record: Callable[[Dict[str, Any]], None] | None = None,
                                      change_the_build_list_entry: Callable[[Dict[str, Any]], None] | None = None) -> None:
    """Added 2026-12-19 (the mutation meta-test of this gate, entries c6_3_*): damages a copy of the record, of its build list entry, or of BOTH, so that every single comparison of
    `list_the_differences_between_a_record_and_the_design` is the only one that can see some damage here; without these rows a comparison could be switched off and no row would notice (a comparison
    of the record with the typed facts and a comparison of the record with the build list both see a damage of the record alone, so each hid the other)."""
    record_copy = copy.deepcopy(records[target_set_name])
    entry_copy = copy.deepcopy(build_list_entries[EXPECTED_FACTS_OF_EACH_SET[target_set_name]["circuit_name"]])
    if change_the_record is not None:
      change_the_record(record_copy)
    if change_the_build_list_entry is not None:
      change_the_build_list_entry(entry_copy)
    damaged_copies.append((f"{target_set_name}: {description}", target_set_name, record_copy, entry_copy))

  for set_name in (NAME_OF_THE_RSA_SET, NAME_OF_THE_P256_SET):
    base = records[set_name]
    entry = build_list_entries[EXPECTED_FACTS_OF_EACH_SET[set_name]["circuit_name"]]

    def damage(description: str, change: Callable[[Dict[str, Any]], None], target_set_name: str = set_name, record_to_copy: Dict[str, Any] = base, entry_to_copy: Dict[str, Any] = entry) -> None:
      record_copy = copy.deepcopy(record_to_copy)
      change(record_copy)
      damaged_copies.append((f"{target_set_name}: {description}", target_set_name, record_copy, entry_to_copy))

    damage("another constraint count", lambda record: record.__setitem__("constraint_count", record["constraint_count"] + 1))
    damage("8 public signals instead of 9", lambda record: record.__setitem__("public_input_count", record["public_input_count"] - 1))
    damage("the development-only warning removed", lambda record: record.__setitem__("setup_kind", "a ceremony"))
    damage("another powers of tau power", lambda record: record["powers_of_tau"].__setitem__("power", record["powers_of_tau"]["power"] - 1))
    damage("another powers of tau file", lambda record: record["powers_of_tau"].__setitem__("source_url", record["powers_of_tau"]["source_url"] + "x"))
    damage("another main source", lambda record: record.__setitem__("main_source", record["main_source"] + "x"))
    damage("a recorded source file with another hash", lambda record: record["source_files_sha256"].__setitem__("circuits/level_b/airs_level_b_scoped_nickname_core.circom", "0" * 64))
    damage("the circom flags without the library path", lambda record: record.__setitem__("circom_flags", ["--O2"]))
    # Rows added 2026-12-19 for the mutation meta-test of this gate (each is the only damage that one comparison of the function above can see; see add_damaged_copies_of_the_facts):
    damage("another record format", lambda record: record.__setitem__("record_format", "airs-zkpr-parameter-files-record-v0"))
    damage("another circuit name", lambda record: record.__setitem__("circuit_name", record["circuit_name"] + "x"))
    damage("a constraint file hash that is not a SHA-256", lambda record: record.__setitem__("r1cs_sha256", "not a hash"))
    damage("a powers of tau hash that is not a BLAKE2b-512", lambda record: record["powers_of_tau"].__setitem__("raw_blake2b_512", "0" * 127))
    damage("a circuit source file that the record no longer holds", lambda record: record["source_files_sha256"].pop("circuits/generated/airs_spec_constants.circom"))
    damage("the main source missing from the recorded source files", lambda record: record["source_files_sha256"].pop(record["main_source"]))
    damage("the main source file recorded with another hash", lambda record: record["source_files_sha256"].__setitem__(record["main_source"], "0" * 64))
    add_damaged_copies_of_the_facts(set_name, "other circom flags in the record AND in the build list (only the flags typed in this gate can see it)",
                                    lambda record: record.__setitem__("circom_flags", ["--O2"]), lambda build_list_entry: build_list_entry.__setitem__("circom_flags", ["--O2"]))
    add_damaged_copies_of_the_facts(set_name, "another parameters directory in the record AND in the build list (only the directory typed in this gate can see it)",
                                    lambda record: record.__setitem__("parameters_directory", record["parameters_directory"] + "x"),
                                    lambda build_list_entry: build_list_entry.__setitem__("parameters_directory", build_list_entry["parameters_directory"] + "x"))
    add_damaged_copies_of_the_facts(set_name, "the build list names another source", None, lambda build_list_entry: build_list_entry.__setitem__("source", build_list_entry["source"] + "x"))
    add_damaged_copies_of_the_facts(set_name, "the build list has other circom flags", None, lambda build_list_entry: build_list_entry.__setitem__("circom_flags", ["--O2"]))
    add_damaged_copies_of_the_facts(set_name, "the build list names another parameters directory", None,
                                    lambda build_list_entry: build_list_entry.__setitem__("parameters_directory", build_list_entry["parameters_directory"] + "x"))
    if EXPECTED_FACTS_OF_EACH_SET[set_name]["routine_verification_skips_zkey_verify"]:
      add_damaged_copies_of_the_facts(set_name, "the build list has no heavy parameters build section", None, lambda build_list_entry: build_list_entry.pop("heavy_parameters_build"))
    else:
      add_damaged_copies_of_the_facts(set_name, "the build list has a heavy parameters build section", None, lambda build_list_entry: build_list_entry.__setitem__("heavy_parameters_build", {}))
  def add_a_damaged_copy_of_the_p256_record(description: str, change: Callable[[Dict[str, Any]], None]) -> None:
    record_copy = copy.deepcopy(records[NAME_OF_THE_P256_SET])
    change(record_copy)
    damaged_copies.append((f"{NAME_OF_THE_P256_SET}: {description}", NAME_OF_THE_P256_SET, record_copy, build_list_entries[EXPECTED_FACTS_OF_EACH_SET[NAME_OF_THE_P256_SET]["circuit_name"]]))

  add_a_damaged_copy_of_the_p256_record("another BLAKE2b-512 of the Hermez file", lambda record: record["powers_of_tau"].__setitem__("raw_blake2b_512", "0" * 128))
  add_a_damaged_copy_of_the_p256_record("the routine zkey verification is no longer skipped", lambda record: record.__setitem__("routine_verification_runs_zkey_verify", True))
  add_a_damaged_copy_of_the_p256_record("the builder's measured time removed", lambda record: record.pop("zkey_verify_run_by_the_builder_wall_seconds"))
  damaged_rsa_record_with_the_p256_exception = copy.deepcopy(records[NAME_OF_THE_RSA_SET])
  damaged_rsa_record_with_the_p256_exception["routine_verification_runs_zkey_verify"] = False
  damaged_copies.append((f"{NAME_OF_THE_RSA_SET}: the RSA record claims the P-256 exception", NAME_OF_THE_RSA_SET, damaged_rsa_record_with_the_p256_exception,
                         build_list_entries[EXPECTED_FACTS_OF_EACH_SET[NAME_OF_THE_RSA_SET]["circuit_name"]]))
  # Rows added 2026-12-19 for the mutation meta-test of this gate: what only one set has to say about its `zkey verify`, and the kind of its powers of tau file.
  add_damaged_copies_of_the_facts(NAME_OF_THE_P256_SET, "the record does not say that the builder's zkey verify reported ZKey Ok!", lambda record: record.__setitem__("zkey_verified_by", "nobody"))
  add_damaged_copies_of_the_facts(NAME_OF_THE_P256_SET, "the builder's measured peak memory removed", lambda record: record.pop("zkey_verify_run_by_the_builder_peak_resident_memory_megabytes"))
  add_damaged_copies_of_the_facts(NAME_OF_THE_P256_SET, "the reason for the routine skip removed", lambda record: record.pop("reason_the_routine_verification_skips_zkey_verify"))
  add_damaged_copies_of_the_facts(NAME_OF_THE_P256_SET, "another kind of powers of tau file", lambda record: record.__setitem__("powers_of_tau_kind", "pse_perpetual_powers_of_tau_file_prepared_for_phase_2_here"))
  add_damaged_copies_of_the_facts(NAME_OF_THE_RSA_SET, "the RSA record holds the reason that belongs to the P-256 exception", lambda record: record.__setitem__("reason_the_routine_verification_skips_zkey_verify", "x"))
  add_damaged_copies_of_the_facts(NAME_OF_THE_RSA_SET, "the RSA record does not say that its zkey verify reported ZKey Ok!", lambda record: record.__setitem__("zkey_verified_by", "nobody"))
  for description, target_set_name, damaged_record, entry in damaged_copies:
    problems = list_the_differences_between_a_record_and_the_design(target_set_name, damaged_record, entry, readme_hash_of_the_hermez_file, sha256_of_a_source_file_of_the_project_or_a_marker)
    require_that(problems, f"control: the comparison did not report: {description}")
  evidence["number_of_damaged_copies_that_were_each_reported"] = len(damaged_copies)
  for set_name in records:
    record = records[set_name]
    print(f"      {set_name}: {record['constraint_count']} constraints, {record['public_input_count'] + record['output_count']} public signals, powers of tau 2^{record['powers_of_tau']['power']}, "
          f"{len(record['source_files_sha256'])} recorded sources, DEVELOPMENT ONLY")
  print(f"      the Hermez file's BLAKE2b-512 equals the snarkjs README's and the one typed here; the P-256 record holds the builder's one `zkey verify` "
        f"({evidence['the_p_256_zkey_verification_that_the_builder_ran_once']['wall_seconds']} s, {evidence['the_p_256_zkey_verification_that_the_builder_ran_once']['peak_resident_memory_megabytes']} MB); "
        f"{len(damaged_copies)} damaged copies each reported")


# ------------------------------------------------------------------------------------------------------------------------------------------------------------------ check 2
def list_the_problems_of_a_verification_key(verification_key: Dict[str, Any]) -> List[str]:
  problems: List[str] = []
  if verification_key.get("protocol") != "groth16":
    problems.append(f"protocol is {verification_key.get('protocol')!r}, not groth16")
  if verification_key.get("curve") != "bn128":
    problems.append(f"curve is {verification_key.get('curve')!r}, not bn128")
  if verification_key.get("nPublic") != EXPECTED_NUMBER_OF_PUBLIC_INPUTS_AND_OUTPUTS_TOGETHER:
    problems.append(f"nPublic is {verification_key.get('nPublic')!r}, not {EXPECTED_NUMBER_OF_PUBLIC_INPUTS_AND_OUTPUTS_TOGETHER}")
  if len(verification_key.get("IC", [])) != EXPECTED_NUMBER_OF_PUBLIC_INPUTS_AND_OUTPUTS_TOGETHER + 1:
    problems.append(f"IC has {len(verification_key.get('IC', []))} points, not {EXPECTED_NUMBER_OF_PUBLIC_INPUTS_AND_OUTPUTS_TOGETHER + 1}")
  return problems


def check_2_the_installed_files_equal_their_records_and_the_verification_keys_carry_nine_public_signals(evidence: Dict[str, Any]) -> None:
  for set_name, expected in EXPECTED_FACTS_OF_EACH_SET.items():
    record = read_the_record_of_a_set(set_name)
    directory = PROJECT_ROOT / "parameters" / expected["parameters_directory"]
    names_of_the_installed_files = sorted(record["installed_files_sha256"])
    require_that(sorted(name for name in names_of_the_installed_files if name.endswith(".zkey")) == [f"{expected['circuit_name']}.zkey"], f"the {set_name} record must list exactly its proving key",
                 str(names_of_the_installed_files))
    require_that(f"{expected['circuit_name']}.wasm" in names_of_the_installed_files and "verification_key.json" in names_of_the_installed_files,
                 f"the {set_name} record must list the witness calculator and the verification key", str(names_of_the_installed_files))
    sizes_and_hashes: Dict[str, Any] = {}
    for file_name in names_of_the_installed_files:
      path = directory / file_name
      require_that(path.is_file(), f"{set_name}: {file_name} is missing (run `make parameters`)")
      if file_name in record["installed_file_bytes"]:
        require_that(path.stat().st_size == record["installed_file_bytes"][file_name], f"{set_name}: {file_name}: the size on disk is not the recorded size", f"recorded {record['installed_file_bytes'][file_name]}")
      actual_hash = toolchain.sha256_hex_of_file(path)
      require_that(actual_hash == record["installed_files_sha256"][file_name], f"{set_name}: {file_name}: the SHA-256 is not the recorded one", f"recorded {record['installed_files_sha256'][file_name][:16]}..., found {actual_hash[:16]}...")
      sizes_and_hashes[file_name] = {"bytes": path.stat().st_size, "sha256": actual_hash}
    verification_key = read_json_file(directory / "verification_key.json")
    problems = list_the_problems_of_a_verification_key(verification_key)
    require_that(not problems, f"the verification key of the {set_name} set is not a groth16 key for 9 public signals", json.dumps(problems))
    for description, change in (("another protocol", lambda key: key.__setitem__("protocol", "plonk")), ("another curve", lambda key: key.__setitem__("curve", "bls12381")),
                                ("8 public signals", lambda key: key.__setitem__("nPublic", 8)), ("one IC point too many", lambda key: key["IC"].append(key["IC"][0])),
                                ("one IC point too few", lambda key: key["IC"].pop())):
      damaged_key = copy.deepcopy(verification_key)
      change(damaged_key)
      require_that(list_the_problems_of_a_verification_key(damaged_key), f"control: the check did not report a verification key with {description}")
    evidence[f"{set_name}_files"] = sizes_and_hashes
    print(f"      {set_name}: {len(sizes_and_hashes)} installed files equal their record in size and SHA-256; the verification key is groth16/bn128 with nPublic {verification_key['nPublic']} and "
          f"{len(verification_key['IC'])} IC points (5 damaged keys each reported)")


# ------------------------------------------------------------------------------------------------------------------------------------------------------------------ check 3
def convert_a_git_ignore_rule_to_the_path_pattern_it_means(rule_text: str) -> str:
  """The ONE rule shape this gate understands: an anchored pattern such as `/parameters/r8-*/*.zkey` (a leading slash anchors it at the top of the project)."""
  require_that(rule_text.startswith("/") and "**" not in rule_text and "!" not in rule_text, "the ignore rule has a shape that this gate does not understand", rule_text)
  return rule_text[1:]


def list_the_problems_of_the_ignore_rules_and_the_release_manifest(git_ignore_text: str, manifest: Dict[str, Any], paths_that_git_must_hide: Sequence[str], paths_that_git_must_not_hide: Sequence[str],
                                                                   zkey_paths: Sequence[str], paths_that_the_release_must_take: Sequence[str]) -> List[str]:
  problems: List[str] = []
  patterns_of_the_rules_that_must_exist: List[str] = []
  for rule in (EXPECTED_GIT_IGNORE_RULE_FOR_THE_LEVEL_B_PROVING_KEYS, EXPECTED_GIT_IGNORE_RULE_FOR_THE_P256_WITNESS_CALCULATOR):
    matching_lines = [line.strip() for line in git_ignore_text.splitlines() if line.strip() == rule]
    if len(matching_lines) != 1:
      problems.append(f"the rule {rule!r} must appear exactly once in .gitignore (found {len(matching_lines)} times)")
    else:
      patterns_of_the_rules_that_must_exist.append(convert_a_git_ignore_rule_to_the_path_pattern_it_means(matching_lines[0]))
  # every rule line of .gitignore that names a Level B path counts, not only the two expected ones
  patterns_of_all_the_anchored_rules_about_level_b_paths = [convert_a_git_ignore_rule_to_the_path_pattern_it_means(line.strip()) for line in git_ignore_text.splitlines()
                                                              if line.strip().startswith("/parameters/") and "level-b" in line]
  patterns_of_all_the_anchored_rules_about_level_b_paths += [convert_a_git_ignore_rule_to_the_path_pattern_it_means(line.strip()) for line in git_ignore_text.splitlines()
                                                             if line.strip().startswith("/parameters/r1-") and "level-b" not in line]
  for path in paths_that_git_must_hide:
    if not any(fnmatch.fnmatchcase(path, pattern) for pattern in patterns_of_the_rules_that_must_exist):
      problems.append(f"the ignore rules do not hide {path}")
  for path in paths_that_git_must_not_hide:
    if any(fnmatch.fnmatchcase(path, pattern) for pattern in patterns_of_all_the_anchored_rules_about_level_b_paths):
      problems.append(f"an ignore rule hides {path}, which must stay in git")
  include_expressions = [release_tool.convert_glob_pattern_to_regular_expression(pattern) for pattern in manifest.get("include", [])]
  exclude_expressions = [release_tool.convert_glob_pattern_to_regular_expression(pattern) for pattern in manifest.get("exclude", [])]
  for path in zkey_paths:  # the paths that the manifest must leave out: the proving keys and (F61) the P-256 witness calculator, which `make parameters` fetches
    if not any(expression.match(path) for expression in exclude_expressions):
      problems.append(f"the release manifest does not leave out {path}, which `make parameters` fetches (F61)")
  for path in paths_that_the_release_must_take:
    if not any(expression.match(path) for expression in include_expressions) or any(expression.match(path) for expression in exclude_expressions):
      problems.append(f"the release manifest does not take {path}")
  return problems


def make_a_temporary_tree_with_the_real_small_parameter_files_of_both_sets(destination_root: Path) -> None:
  """Copies everything of both Level B parameter directories EXCEPT the proving keys (1.4 GB in all; the release tool skips a recorded file that is absent from the tree, and the files that are damaged
  in the cases below are small ones)."""
  for expected in EXPECTED_FACTS_OF_EACH_SET.values():
    source_directory = PROJECT_ROOT / "parameters" / expected["parameters_directory"]
    target_directory = destination_root / "parameters" / expected["parameters_directory"]
    target_directory.mkdir(parents=True)
    for file in source_directory.iterdir():
      if file.suffix != ".zkey":
        shutil.copy2(file, target_directory / file.name)


def run_the_release_tool_on_a_temporary_tree(source_root: Path, destination: Path, manifest: Dict[str, Any], extra_arguments: Sequence[str] = ()) -> Any:
  manifest_path = source_root / "manifest_for_this_gate.json"
  manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
  completed = subprocess.run([sys.executable, str(PROJECT_ROOT / "tools" / "release_to_github_directory.py"), "--source-root", str(source_root), "--destination", str(destination),
                              "--manifest", str(manifest_path), "--ledger", str(source_root.parent / "ledger_of_this_gate.json")] + list(extra_arguments),
                             capture_output=True, text=True, timeout=300)
  return completed.returncode, completed.stdout + completed.stderr


def check_3_git_the_release_manifest_and_the_release_tool_refusal(evidence: Dict[str, Any]) -> None:
  git_ignore_text = (PROJECT_ROOT / ".gitignore").read_text(encoding="utf-8")
  manifest = read_json_file(PROJECT_ROOT / "release" / "release_manifest.json")
  zkey_paths: List[str] = []
  p256_wasm_paths: List[str] = []
  other_paths: List[str] = []
  for expected in EXPECTED_FACTS_OF_EACH_SET.values():
    record = read_json_file(PROJECT_ROOT / "parameters" / expected["parameters_directory"] / "parameter_files_record.json")
    for file_name in sorted(record["installed_files_sha256"]) + ["parameter_files_record.json", "PROVENANCE.md"]:
      relative_path = f"parameters/{expected['parameters_directory']}/{file_name}"
      if file_name.endswith(".zkey"):
        zkey_paths.append(relative_path)
      elif file_name.endswith(".wasm") and expected["parameters_directory"] == EXPECTED_FACTS_OF_EACH_SET[NAME_OF_THE_P256_SET]["parameters_directory"]:
        p256_wasm_paths.append(relative_path)
      else:
        other_paths.append(relative_path)
  require_that(len(zkey_paths) == 2 and len(p256_wasm_paths) == 1, "expected 2 proving keys and the P-256 witness calculator", f"{zkey_paths} {p256_wasm_paths}")
  paths_that_the_release_must_take = other_paths  # F61: the manifest takes the records, verification keys and pages, and leaves out the proving keys AND the 18 MB P-256 witness calculator (fetched)
  paths_that_the_release_must_leave_out = zkey_paths + p256_wasm_paths
  problems = list_the_problems_of_the_ignore_rules_and_the_release_manifest(git_ignore_text, manifest, zkey_paths + p256_wasm_paths, other_paths, paths_that_the_release_must_leave_out, paths_that_the_release_must_take)
  require_that(not problems, "the ignore rules or the release manifest do not treat the Level B parameter files as DECISIONS F46, F55 and F61 say", json.dumps(problems, indent=1))
  # TEETH on texts
  rule_that_would_hide_every_first_recipe_parameter_file = git_ignore_text.replace(EXPECTED_GIT_IGNORE_RULE_FOR_THE_LEVEL_B_PROVING_KEYS, "/parameters/r1-*/*")
  text_without_the_wasm_rule = git_ignore_text.replace(EXPECTED_GIT_IGNORE_RULE_FOR_THE_P256_WITNESS_CALCULATOR + "\n", "")
  text_with_the_zkey_rule_twice = git_ignore_text + EXPECTED_GIT_IGNORE_RULE_FOR_THE_LEVEL_B_PROVING_KEYS + "\n"
  # Added 2026-12-19 for the mutation meta-test of this gate: the first text above REPLACES the expected rule, so the count of the expected rule sees it first; this one keeps both expected rules
  # and ADDS a broad one, so only the loop over the paths that git must not hide can see it.
  text_with_one_more_rule_that_hides_every_first_recipe_parameter_file = git_ignore_text + "\n" + "/parameters/r1-*/*" + "\n"
  text_with_one_more_rule_that_hides_the_verification_keys_of_the_level_b_sets = git_ignore_text + "\n" + "/parameters/r1-level-b-*/verification_key.json" + "\n"
  def make_a_copy_of_the_manifest_without_the_exclude_patterns_that_cover_any_of_these_paths(paths_that_must_stop_being_left_out: Sequence[str]) -> Dict[str, Any]:
    """Found 2026-12-17 (DECISIONS F61): the manifest no longer has the one pattern `**/*.zkey`, so the damaged manifests of the controls cannot remove a fixed pattern; they remove every pattern that covers
    the paths, whatever its shape, and the damaged manifest then really keeps them."""
    expressions_by_pattern = [(pattern, release_tool.convert_glob_pattern_to_regular_expression(pattern)) for pattern in manifest["exclude"]]
    damaged_manifest = {**manifest, "exclude": [pattern for pattern, expression in expressions_by_pattern if not any(expression.match(path) for path in paths_that_must_stop_being_left_out)]}
    require_that(damaged_manifest["exclude"] != manifest["exclude"], "control: the damaged manifest is the real manifest (no exclude pattern covers these paths)", json.dumps(list(paths_that_must_stop_being_left_out)))
    return damaged_manifest
  manifest_that_keeps_the_proving_keys = make_a_copy_of_the_manifest_without_the_exclude_patterns_that_cover_any_of_these_paths(zkey_paths)
  manifest_that_keeps_the_p256_witness_calculator = make_a_copy_of_the_manifest_without_the_exclude_patterns_that_cover_any_of_these_paths(p256_wasm_paths)
  manifest_that_takes_no_parameter_files = {**manifest, "include": [pattern for pattern in manifest["include"] if pattern != "parameters/**"]}
  # Added 2026-12-19 for the mutation meta-test of this gate: a manifest that takes the parameter files and ALSO leaves the verification keys out (only the second half of the test of "taken" sees it).
  manifest_that_takes_the_parameter_files_and_also_leaves_the_verification_keys_out = {**manifest, "exclude": list(manifest["exclude"]) + ["**/verification_key.json"]}
  for description, damaged_text, damaged_manifest in (
      ("a .gitignore rule that hides the records, keys and pages of every R1 set", rule_that_would_hide_every_first_recipe_parameter_file, manifest),
      ("a .gitignore without the rule for the P-256 witness calculator", text_without_the_wasm_rule, manifest),
      ("a .gitignore with the proving key rule twice", text_with_the_zkey_rule_twice, manifest),
      ("a .gitignore that keeps the two expected rules and adds one that hides the records, keys and pages of every R1 set", text_with_one_more_rule_that_hides_every_first_recipe_parameter_file, manifest),
      ("a .gitignore that keeps the two expected rules and adds one that hides the verification keys of the Level B sets", text_with_one_more_rule_that_hides_the_verification_keys_of_the_level_b_sets, manifest),
      ("a release manifest that does not leave the proving keys out", git_ignore_text, manifest_that_keeps_the_proving_keys),
      ("a release manifest that does not leave the P-256 witness calculator out", git_ignore_text, manifest_that_keeps_the_p256_witness_calculator),
      ("a release manifest that takes no parameter files", git_ignore_text, manifest_that_takes_no_parameter_files),
      ("a release manifest that takes the parameter files and also leaves the verification keys out", git_ignore_text, manifest_that_takes_the_parameter_files_and_also_leaves_the_verification_keys_out)):
    require_that(list_the_problems_of_the_ignore_rules_and_the_release_manifest(damaged_text, damaged_manifest, zkey_paths + p256_wasm_paths, other_paths, paths_that_the_release_must_leave_out, paths_that_the_release_must_take),
                 f"control: the check did not report {description}")
  git_was_asked = subprocess.run(["git", "rev-parse", "--is-inside-work-tree"], cwd=PROJECT_ROOT, capture_output=True, text=True).stdout.strip() == "true"
  if git_was_asked:
    for path in zkey_paths + p256_wasm_paths:
      require_that(subprocess.run(["git", "check-ignore", "-q", path], cwd=PROJECT_ROOT).returncode == 0, f"git does not ignore {path}, which `make parameters` fetches (F55, F61)")
    for path in other_paths:
      require_that(subprocess.run(["git", "check-ignore", "-q", path], cwd=PROJECT_ROOT).returncode == 1, f"git ignores {path}, which must stay in git")
  evidence["git_was_asked_as_well"] = git_was_asked
  # F46 on the REAL records: the release tool, through its command line, on a temporary tree that holds the real small files of both sets
  with tempfile.TemporaryDirectory() as temporary_name:
    temporary_root = Path(temporary_name)
    unchanged_source_root = temporary_root / "unchanged_source"
    unchanged_destination = temporary_root / "unchanged_destination"
    unchanged_source_root.mkdir()
    unchanged_destination.mkdir()
    make_a_temporary_tree_with_the_real_small_parameter_files_of_both_sets(unchanged_source_root)
    manifest_of_this_gate = {"include": ["parameters/**"], "exclude": ["**/*.zkey"], "destination_paths_owned_by_the_human_and_never_written_or_deleted": []}
    exit_code, output = run_the_release_tool_on_a_temporary_tree(unchanged_source_root, unchanged_destination, manifest_of_this_gate)
    require_that(exit_code == 0, "the release tool refused the real, unchanged parameter files", output[-600:])
    require_that(not list(unchanged_destination.rglob("*.zkey")), "the release tool copied a proving key")
    require_that(all((unchanged_destination / "parameters" / expected["parameters_directory"] / "verification_key.json").is_file() for expected in EXPECTED_FACTS_OF_EACH_SET.values()),
                 "the release did not carry the verification keys")
    exit_codes_of_the_damaged_cases: Dict[str, int] = {}
    for set_name, expected in EXPECTED_FACTS_OF_EACH_SET.items():
      damaged_source_root = temporary_root / f"damaged_source_{set_name}"
      damaged_destination = temporary_root / f"damaged_destination_{set_name}"
      damaged_source_root.mkdir()
      damaged_destination.mkdir()
      make_a_temporary_tree_with_the_real_small_parameter_files_of_both_sets(damaged_source_root)
      verification_key_path = damaged_source_root / "parameters" / expected["parameters_directory"] / "verification_key.json"
      verification_key_path.write_bytes(verification_key_path.read_bytes() + b" ")  # one byte more
      exit_code, output = run_the_release_tool_on_a_temporary_tree(damaged_source_root, damaged_destination, manifest_of_this_gate)
      require_that(exit_code == 5 and f"parameters/{expected['parameters_directory']}/verification_key.json" in output and "PARAMETER FILE REFUSED" in output,
                   f"the release tool did not refuse (exit 5) a {set_name} verification key with one byte more", f"exit {exit_code}: {output[-600:]}")
      require_that(not any(damaged_destination.rglob("*")), "the refused release still wrote something")
      exit_codes_of_the_damaged_cases[set_name] = exit_code
  evidence["release_tool_exit_codes_for_a_verification_key_with_one_byte_more"] = exit_codes_of_the_damaged_cases
  print("      .gitignore: the two Level B rules appear once and hide both proving keys and the P-256 witness calculator, nothing else" + ("; git agrees" if git_was_asked else "; (git was not asked)"))
  print("      release manifest: leaves the proving keys and the P-256 witness calculator out (fetched, F61), takes the records, verification keys and pages; 9 damaged rule/manifest texts each reported")
  print("      release tool on the REAL records: unchanged -> exit 0 and no proving key copied; one byte more in a verification key -> exit 5 for both sets, the file named, nothing written")


# ------------------------------------------------------------------------------------------------------------------------------------------------------------------ check 4
def list_the_problems_of_a_provenance_page(set_name: str, record: Dict[str, Any], page_text: str) -> List[str]:
  problems: List[str] = []
  rendered = build_circuit_parameters.render_provenance_text(record)
  if page_text != rendered:
    # added 2026-12-19 (DECISIONS F77): the pages of the sets made from a PSE powers of tau file quote the receipts of gate C2.10, which live in evidence/ ... and a checkout of the release has no evidence/. There the
    # rendering says that the chain was NOT verified in this tree, the page (made in the master tree) says that it was, and the report must say WHY instead of telling the reader to regenerate a page that
    # cannot be regenerated there.
    receipts_file = build_circuit_parameters.RECEIPTS_OF_THE_POWERS_OF_TAU_CHAIN_VERIFICATION_PATH
    explanation_of_a_tree_that_has_no_receipts = "" if receipts_file.is_file() else (
      f" (this tree has no {receipts_file.name}, which the pages of the PSE sets quote about the powers of tau chain: gate C2.10 makes it, and a checkout of the release carries no evidence/; run gate C2.10 first)")
    problems.append("the page is not what tools/build_circuit_parameters.py renders from the record (regenerate it with tools/regenerate_provenance_pages.py)" + explanation_of_a_tree_that_has_no_receipts)
  for phrase in PHRASES_THAT_EVERY_PROVENANCE_PAGE_MUST_CONTAIN:
    if phrase not in page_text:
      problems.append(f"the page does not say {phrase!r}")
  if record["powers_of_tau"]["raw_blake2b_512"] not in page_text:
    problems.append("the page does not print the BLAKE2b-512 of the powers of tau file")
  if record["powers_of_tau"]["source_url"] not in page_text:
    problems.append("the page does not name the download address of the powers of tau file")
  if record["r1cs_sha256"] not in page_text:
    problems.append("the page does not print the SHA-256 of the constraint file")
  if EXPECTED_FACTS_OF_EACH_SET[set_name]["routine_verification_skips_zkey_verify"]:
    for phrase in ("routine run skips", record["reason_the_routine_verification_skips_zkey_verify"], "`ZKey Ok!`", f"{record['zkey_verify_run_by_the_builder_wall_seconds']} s", "--include-the-heavy-zkey-verification"):
      if phrase not in page_text:
        problems.append(f"the page of the P-256 set does not contain {phrase!r}")
    if "Hermez" not in page_text:
      problems.append("the page of the P-256 set does not name the Hermez ceremony")
  else:
    if "routine run skips" in page_text:
      problems.append("the page of the RSA set says that the routine run skips zkey verify")
    if "PSE" not in page_text and "Privacy and Scaling Explorations" not in page_text:
      problems.append("the page of the RSA set does not name the PSE powers of tau")
  return problems


def check_4_the_provenance_pages_are_the_rendered_records(evidence: Dict[str, Any]) -> None:
  for set_name, expected in EXPECTED_FACTS_OF_EACH_SET.items():
    directory = PROJECT_ROOT / "parameters" / expected["parameters_directory"]
    record = read_json_file(directory / "parameter_files_record.json")
    page_text = (directory / "PROVENANCE.md").read_text(encoding="utf-8")
    the_page_of_this_set_quotes_the_receipts_of_gate_c2_10 = not str(record.get("powers_of_tau_kind", "")).startswith("hermez_final")  # the same test that tools/build_circuit_parameters.py makes
    problems = list_the_problems_of_a_provenance_page(set_name, record, page_text)
    require_that(not problems, f"the provenance page of the {set_name} set", json.dumps(problems, indent=1))
    # TEETH: a page with one changed word, a page without the warning, a page with another hash are each reported
    first_word_to_change = "DEVELOPMENT"
    for description, damaged_page in (("one changed word", page_text.replace(first_word_to_change, "PRODUCTION", 1)), ("a hash with one digit changed", page_text.replace(record["r1cs_sha256"], "0" + record["r1cs_sha256"][1:], 1)),
                                      ("the page cut short", page_text[: len(page_text) // 2]),
                                      # added 2026-12-19 for the mutation meta-test of this gate: a page that every phrase check accepts and that is still not the rendering of the record
                                      ("one line more that no phrase check reads", page_text + "\nOne line more that no phrase of this check names.\n")):
      require_that(list_the_problems_of_a_provenance_page(set_name, record, damaged_page), f"control: the check did not report a {set_name} page with {description}")
    if the_page_of_this_set_quotes_the_receipts_of_gate_c2_10:
      # added 2026-12-19 (DECISIONS F77): the same unchanged page judged in a tree that has no receipts of gate C2.10 (the receipts path of the page maker is pointed at a file that does not exist, then put back):
      # the page quotes the receipts, so it is reported, and the report says that the tree has no receipts and that gate C2.10 makes them. (The page of the Hermez set quotes no receipt and is not judged this way.)
      path_of_the_real_receipts_file = build_circuit_parameters.RECEIPTS_OF_THE_POWERS_OF_TAU_CHAIN_VERIFICATION_PATH
      build_circuit_parameters.RECEIPTS_OF_THE_POWERS_OF_TAU_CHAIN_VERIFICATION_PATH = PROJECT_ROOT / "build" / "scratch_c6_3" / "a_directory_that_does_not_exist" / path_of_the_real_receipts_file.name
      try:
        problems_in_a_tree_without_receipts = list_the_problems_of_a_provenance_page(set_name, record, page_text)
      finally:
        build_circuit_parameters.RECEIPTS_OF_THE_POWERS_OF_TAU_CHAIN_VERIFICATION_PATH = path_of_the_real_receipts_file
      require_that(any(f"this tree has no {path_of_the_real_receipts_file.name}" in problem and "run gate C2.10 first" in problem for problem in problems_in_a_tree_without_receipts),
                   f"control: the check did not say, for the unchanged {set_name} page judged in a tree without the receipts of gate C2.10, that the tree has no receipts and that gate C2.10 makes them", json.dumps(problems_in_a_tree_without_receipts, indent=1))
    evidence[f"{set_name}_page_characters"] = len(page_text)
    print(f"      {set_name}: PROVENANCE.md equals the rendering of its record ({len(page_text)} characters), says DEVELOPMENT ONLY, NOT A CEREMONY"
          + (", gives the reason for the routine skip of zkey verify and the builder's measurements" if expected["routine_verification_skips_zkey_verify"] else "") + "; 4 damaged pages each reported"
          + ("; the same page judged in a tree without the receipts of gate C2.10 is reported with the reason" if the_page_of_this_set_quotes_the_receipts_of_gate_c2_10 else ""))


# ------------------------------------------------------------------------------------------------------------------------------------------------------------------ check 5
def check_5_the_parameter_tool_passes_for_both_sets(evidence: Dict[str, Any]) -> None:
  heavy_verification_was_asked_for = os.environ.get(ENVIRONMENT_VARIABLE_THAT_ASKS_FOR_THE_HEAVY_ZKEY_VERIFICATION) == "1"
  evidence["heavy_zkey_verification_of_the_p_256_set_was_run_by_this_gate"] = heavy_verification_was_asked_for
  results: Dict[str, Any] = {}
  for set_name in (NAME_OF_THE_RSA_SET, NAME_OF_THE_P256_SET):
    expected = EXPECTED_FACTS_OF_EACH_SET[set_name]
    started = time.monotonic()
    command = [sys.executable, "-u", str(PROJECT_ROOT / "tools" / "verify_circuit_parameters.py")]
    if heavy_verification_was_asked_for and set_name == NAME_OF_THE_P256_SET:
      command.append("--include-the-heavy-zkey-verification")
    command.append(expected["parameters_directory"])
    completed = subprocess.run(command, cwd=PROJECT_ROOT, capture_output=True, text=True, timeout=14400)
    output_lines = completed.stdout.splitlines()
    ok_lines = [line for line in output_lines if line.startswith("OK  ")]
    fail_lines = [line for line in output_lines if line.startswith("FAIL")]
    skip_lines = [line for line in output_lines if line.startswith("SKIP")]
    number_of_ok_lines_wanted = 8 if (heavy_verification_was_asked_for and set_name == NAME_OF_THE_P256_SET) else expected["number_of_ok_lines_of_the_routine_run"]
    number_of_skip_lines_wanted = 0 if (heavy_verification_was_asked_for and set_name == NAME_OF_THE_P256_SET) else expected["number_of_skip_lines_of_the_routine_run"]
    require_that(completed.returncode == 0 and not fail_lines, f"tools/verify_circuit_parameters.py did not pass for the {set_name} set", f"exit {completed.returncode}; lines {fail_lines}; stderr tail {completed.stderr[-500:]!r}")
    require_that(len(ok_lines) == number_of_ok_lines_wanted, f"{set_name}: the number of OK lines is not {number_of_ok_lines_wanted} (a check that does not run is not a check that passes)", f"{len(ok_lines)} lines: {ok_lines}")
    require_that(len(skip_lines) == number_of_skip_lines_wanted, f"{set_name}: the number of SKIP lines is not {number_of_skip_lines_wanted}", f"{len(skip_lines)} lines: {skip_lines}")
    for skip_line in skip_lines:
      require_that("NOT counted as passed" in skip_line, f"{set_name}: a SKIP line does not say that it is not counted as passed", skip_line)
    require_that(output_lines[-1] == "CHECKED 1 parameter sets; failures: 0", f"{set_name}: the tool's last line is not the expected summary", output_lines[-1])
    require_that(any(f"{expected['constraint_count']} constraints" in line for line in ok_lines), f"{set_name}: the recompiled circuit does not have {expected['constraint_count']} constraints", str(ok_lines))
    results[set_name] = {"ok_lines": ok_lines, "skip_lines": skip_lines, "seconds": round(time.monotonic() - started, 1)}
    print(f"      {set_name}: {len(ok_lines)} OK lines, {len(skip_lines)} SKIP line(s), no FAIL, in {time.monotonic() - started:.0f} s")
  evidence["tool_runs"] = results
  if not heavy_verification_was_asked_for:
    record = read_the_record_of_a_set(NAME_OF_THE_P256_SET)
    print(f"      REPORTED, NOT RE-RUN HERE: `snarkjs zkey verify` of the P-256 set and its contribution count were run once by the builder ({record['zkey_verify_run_by_the_builder_wall_seconds']} s, "
          f"{record['zkey_verify_run_by_the_builder_peak_resident_memory_megabytes']} MB, ZKey Ok!); set {ENVIRONMENT_VARIABLE_THAT_ASKS_FOR_THE_HEAVY_ZKEY_VERIFICATION}=1 to run them again")


# ------------------------------------------------------------------------------------------------------------------------------------------------------------------ check 6
def make_a_copy_of_the_rsa_parameter_directory(copy_root: Path) -> Path:
  source_directory = PROJECT_ROOT / "parameters" / EXPECTED_FACTS_OF_EACH_SET[NAME_OF_THE_RSA_SET]["parameters_directory"]
  copy_directory = copy_root / source_directory.name
  copy_directory.mkdir(parents=True)
  for file in source_directory.iterdir():
    if file.suffix == ".zkey":
      os.symlink(file, copy_directory / file.name)  # 141 MB; the tool only reads it
    else:
      shutil.copy2(file, copy_directory / file.name)
  return copy_directory


def run_the_parameter_tool_on_a_directory_and_return_its_failures(directory: Path) -> List[str]:
  with contextlib.redirect_stdout(io.StringIO()):
    return parameter_verification_tool.verify_one_parameter_directory(directory, skip_powers_of_tau_check=True)


def check_6_the_parameter_tool_has_teeth_on_copies_of_the_rsa_set(evidence: Dict[str, Any]) -> None:
  record = read_the_record_of_a_set(NAME_OF_THE_RSA_SET)
  circuit_name = record["circuit_name"]
  if SCRATCH_DIRECTORY.exists():
    shutil.rmtree(SCRATCH_DIRECTORY)
  SCRATCH_DIRECTORY.mkdir(parents=True)
  try:
    # (a) an unchanged copy: nothing is reported
    unchanged_copy = make_a_copy_of_the_rsa_parameter_directory(SCRATCH_DIRECTORY / "unchanged")
    failures_of_the_unchanged_copy = run_the_parameter_tool_on_a_directory_and_return_its_failures(unchanged_copy)
    require_that(failures_of_the_unchanged_copy == [], "control: the tool reported failures for an unchanged copy of the RSA set", json.dumps(failures_of_the_unchanged_copy))
    # (b) three damaged files in ONE run: each is named
    copy_with_damaged_files = make_a_copy_of_the_rsa_parameter_directory(SCRATCH_DIRECTORY / "damaged_files")
    verification_key_path = copy_with_damaged_files / "verification_key.json"
    damaged_verification_key = read_json_file(verification_key_path)
    damaged_verification_key["nPublic"] = damaged_verification_key["nPublic"] - 1  # a VALUE changes (a whitespace change would leave the parsed key equal to the derived one)
    verification_key_path.write_text(json.dumps(damaged_verification_key), encoding="utf-8")
    witness_calculator_path = copy_with_damaged_files / f"{circuit_name}.wasm"
    witness_calculator_path.write_bytes(witness_calculator_path.read_bytes() + b"\x00")
    record_path = copy_with_damaged_files / "parameter_files_record.json"
    damaged_record = read_json_file(record_path)
    damaged_record["installed_files_sha256"][f"{circuit_name}.zkey"] = "0" * 64
    record_path.write_text(json.dumps(damaged_record), encoding="utf-8")
    failures_of_the_damaged_files = run_the_parameter_tool_on_a_directory_and_return_its_failures(copy_with_damaged_files)
    for name_that_must_be_reported in ("SHA-256 of verification_key.json equals the record", f"SHA-256 of {circuit_name}.wasm equals the record", f"SHA-256 of {circuit_name}.zkey equals the record"):
      require_that(any(name_that_must_be_reported in failure for failure in failures_of_the_damaged_files), f"the tool did not report: {name_that_must_be_reported}", json.dumps(failures_of_the_damaged_files))
    require_that(any("verification_key.json equals the key derived from the proving key" in failure for failure in failures_of_the_damaged_files),
                 "the tool did not report a verification key that is not the one derived from the proving key", json.dumps(failures_of_the_damaged_files))
    # (c) another constraint file in the record
    copy_with_another_constraint_file = make_a_copy_of_the_rsa_parameter_directory(SCRATCH_DIRECTORY / "another_constraint_file")
    record_path = copy_with_another_constraint_file / "parameter_files_record.json"
    damaged_record = read_json_file(record_path)
    damaged_record["r1cs_sha256"] = "0" * 64
    record_path.write_text(json.dumps(damaged_record), encoding="utf-8")
    failures_of_the_other_constraint_file = run_the_parameter_tool_on_a_directory_and_return_its_failures(copy_with_another_constraint_file)
    require_that(any("the circuit recompiled from the source tree has the recorded constraint file" in failure for failure in failures_of_the_other_constraint_file),
                 "the tool did not report a recompiled circuit that does not have the recorded constraint file", json.dumps(failures_of_the_other_constraint_file))
    evidence["failures_reported_for_three_damaged_files"] = failures_of_the_damaged_files
    evidence["failures_reported_for_another_constraint_file"] = failures_of_the_other_constraint_file
  finally:
    shutil.rmtree(SCRATCH_DIRECTORY, ignore_errors=True)
  print(f"      unchanged copy: no failure; three damaged files: {len(failures_of_the_damaged_files)} failures naming the verification key (twice), the witness calculator and the proving key hash; "
        f"another recorded constraint file: {len(failures_of_the_other_constraint_file)} failure")


# The checks in their order, each as (description, function(evidence)). This gate has no shared material (every check reads the files itself).
CHECKS = [
  ("the two records say what was built (names, constraint counts, 9 public signals, sources, flags, powers of tau facts, the Hermez hash against the snarkjs README, the builder's one zkey verify), agree with the build list, and the circuit sources are unchanged; damaged copies are each reported",
   lambda evidence: check_1_the_records_say_what_was_built(evidence)),
  ("the installed files equal their records in size and SHA-256; the verification keys are groth16/bn128 keys with 9 public signals",
   lambda evidence: check_2_the_installed_files_equal_their_records_and_the_verification_keys_carry_nine_public_signals(evidence)),
  ("git hides exactly the proving keys and the P-256 witness calculator, the release manifest leaves the proving keys and the P-256 witness calculator out, and the release tool refuses a parameter file that differs from its REAL record (F46)",
   lambda evidence: check_3_git_the_release_manifest_and_the_release_tool_refusal(evidence)),
  ("each PROVENANCE.md equals the rendering of its record and says what it must (development only, the powers of tau file and its hash, the routine skip and its reason for P-256)",
   lambda evidence: check_4_the_provenance_pages_are_the_rendered_records(evidence)),
  ("tools/verify_circuit_parameters.py for both sets: RSA-2048 8 OK lines; P-256 6 OK lines and one SKIP line (zkey verify: the builder's recorded run is REPORTED), no FAIL",
   lambda evidence: check_5_the_parameter_tool_passes_for_both_sets(evidence)),
  ("the tool has teeth: on copies of the real RSA set a damaged verification key, witness calculator, recorded proving key hash and recorded constraint file are each reported by name; an unchanged copy is not",
   lambda evidence: check_6_the_parameter_tool_has_teeth_on_copies_of_the_rsa_set(evidence))]
if len(CHECKS) != NUMBER_OF_CHECKS:
  raise AssertionError("the list of checks and NUMBER_OF_CHECKS disagree")


def main() -> None:
  started = time.monotonic()
  evidence: Dict[str, Any] = {"checks": {}}
  for check_index, (description, check) in enumerate(CHECKS, start=1):
    print_check_banner(check_index, description)
    evidence_of_this_check: Dict[str, Any] = {}
    check_started = time.monotonic()
    check(evidence_of_this_check)
    evidence_of_this_check["seconds"] = round(time.monotonic() - check_started, 1)
    evidence["checks"][str(check_index)] = evidence_of_this_check
    print(f"      PASS ({evidence_of_this_check['seconds']} s)")
  evidence["seconds_whole_gate"] = round(time.monotonic() - started, 1)
  toolchain.write_evidence_json("phase_c6_3_level_b_parameters", evidence)
  print(f"      whole gate {evidence['seconds_whole_gate']} s")
  print("\n=== ALL PHASE 6 LEVEL B PARAMETERS (C6.3) CHECKS PASS ===")


if __name__ == "__main__":
  main()
