"""Builds the proving and verification parameters of the recipe circuits that name a `parameters_directory` in circuits/circuit_build_list.json.

For each named circuit: compile it (circom 2, --O2 from the build list), pick the smallest public powers of tau that fits (the PSE Perpetual Powers of Tau, downloaded
and prepared for phase 2 by tools/dev_toolchain.py), run the DEVELOPMENT-ONLY phase-2 setup (one local contribution with throwaway entropy: NOT a ceremony, decision F9),
cross-check the zkey with `snarkjs zkey verify`, and install into parameters/<parameters_directory>/ these files:
  <circuit>.wasm              the compiled witness calculator the prover needs
  <circuit>.zkey              the proving key (left out of the release copy by the release manifest when it is 10 MiB or more, and then fetched by `make parameters`; see PROVENANCE.md)
  verification_key.json       the verification key that the verifier libraries bundle
  parameter_files_record.json machine-readable hashes and numbers (read by tools/verify_circuit_parameters.py and by gate C2.10)
  PROVENANCE.md               the human-readable record required by contract RC-10

Usage: .venv312/bin/python tools/build_circuit_parameters.py <circuit_name> [<circuit_name> ...]
Re-running replaces the installed parameters with NEW ones (a new setup draws new randomness), so a verification key and its proving key always change together;
do it only when the circuit changed, and commit all of the files together.
"""
from __future__ import annotations

import hashlib
import json
import math
import re
import shutil
import sys
import time
from pathlib import Path
from typing import Dict, List

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "tools"))
import dev_toolchain as toolchain  # noqa: E402
import release_to_github_directory as release_tool  # noqa: E402  (its glob matching decides which proving files the release leaves out, so the pages and the release cannot disagree)

PARAMETERS_ROOT_DIRECTORY = PROJECT_ROOT / "parameters"
RELEASE_MANIFEST_PATH = PROJECT_ROOT / "release" / "release_manifest.json"
THIRD_PARTY_CIRCUITS_MANIFEST_PATH = PROJECT_ROOT / "circuits" / "third_party" / "MANIFEST.json"


def read_installed_package_version(package_name: str) -> str:
  return json.loads((PROJECT_ROOT / "node_modules" / package_name / "package.json").read_text())["version"]


def sha256_hexadecimal_of_file_bytes(path: Path) -> str:
  return hashlib.sha256(path.read_bytes()).hexdigest()


def list_circuit_source_files_that_the_main_file_depends_on(main_source_path: Path) -> List[Path]:
  """The main file plus every file of circuits/shared and circuits/generated (the includes are resolved from those two directories; listing all of them is a safe superset)."""
  paths = [main_source_path]
  for directory in (PROJECT_ROOT / "circuits" / "shared", PROJECT_ROOT / "circuits" / "generated"):
    paths.extend(sorted(directory.glob("*.circom")))
  # The Level B circuits (found through `-l circuits/level_b`) also depend on the files there and on the vendored third-party sources (a safe superset, as above).
  if "airs_level_b_" in main_source_path.read_text(encoding="utf-8"):
    paths.extend(sorted((PROJECT_ROOT / "circuits" / "level_b").glob("*.circom")))
    paths.extend(sorted((PROJECT_ROOT / "circuits" / "third_party").rglob("*.circom")))
  return paths


def choose_smallest_powers_of_tau_exponent(constraint_count: int, public_input_count: int, output_count: int) -> int:
  needed_domain_size = constraint_count + public_input_count + output_count + 1
  return max(8, math.ceil(math.log2(needed_domain_size)))


def build_parameters_for_one_circuit(entry: Dict[str, object]) -> Dict[str, object]:
  circuit_name = str(entry["name"])
  parameters_directory_name = str(entry["parameters_directory"])
  main_source_path = PROJECT_ROOT / str(entry["source"])
  if main_source_path.stem != circuit_name:
    raise AssertionError(f"the circuit name {circuit_name} must equal the source file stem {main_source_path.stem}")
  compiled = toolchain.compile_circuit_with_circom2(
    main_source_path, PROJECT_ROOT / "build" / "circuits" / circuit_name, circuit_name, extra_circom_flags=entry.get("circom_flags", []))
  exponent = choose_smallest_powers_of_tau_exponent(compiled["constraint_count"], compiled["public_input_count"], compiled["output_count"])
  # Only the Level B P-256 circuit (1,980,454 constraints) has a `heavy_parameters_build` entry: the Hermez file of its size, and snarkjs limits that fit it (see toolchain.groth16_development_setup).
  heavy_settings = entry.get("heavy_parameters_build")
  if heavy_settings and heavy_settings.get("powers_of_tau_kind") == "hermez_final":
    ptau_record = toolchain.ensure_hermez_final_powers_of_tau(exponent)
  else:
    ptau_record = toolchain.ensure_prepared_public_powers_of_tau(exponent)
  setup_directory = PROJECT_ROOT / "build" / "parameter_setup" / circuit_name
  if setup_directory.exists():
    shutil.rmtree(setup_directory)
  setup = toolchain.groth16_development_setup(Path(compiled["r1cs_path"]), Path(str(ptau_record["prepared_file"])), setup_directory, circuit_name, heavy_settings)
  limits_of_the_zkey_verification: Dict[str, object] = {"wall_clock_timeout_seconds": 3600.0}
  if heavy_settings:
    limits_of_the_zkey_verification = {
      "node_heap_megabytes": int(heavy_settings["snarkjs_node_heap_megabytes"]), "maximum_resident_memory_megabytes": int(heavy_settings["snarkjs_resident_memory_cap_megabytes"]),
      "wall_clock_timeout_seconds": float(heavy_settings["snarkjs_wall_clock_timeout_seconds_for_each_stage"])}
  verification_result = toolchain.run_snarkjs_under_guardrails(
    ["zkey", "verify", compiled["r1cs_path"], str(ptau_record["prepared_file"]), setup["zkey_path"]], f"zkey_verify_{circuit_name}", **limits_of_the_zkey_verification)  # type: ignore[arg-type]
  verification_text = verification_result.read_captured_standard_output_text() + verification_result.read_captured_standard_error_text()
  if not (verification_result.exit_code_of_the_guard == 0 and "ZKey Ok!" in verification_text):
    raise AssertionError(f"snarkjs zkey verify did not report ZKey Ok! for {circuit_name}: {verification_text[-400:]}")

  installed_directory = PARAMETERS_ROOT_DIRECTORY / parameters_directory_name
  installed_directory.mkdir(parents=True, exist_ok=True)
  installed_wasm_path = installed_directory / f"{circuit_name}.wasm"
  installed_zkey_path = installed_directory / f"{circuit_name}.zkey"
  installed_verification_key_path = installed_directory / "verification_key.json"
  shutil.copyfile(compiled["wasm_path"], installed_wasm_path)
  shutil.copyfile(setup["zkey_path"], installed_zkey_path)
  verification_key = json.loads(Path(setup["verification_key_path"]).read_text())
  installed_verification_key_path.write_text(json.dumps(verification_key, indent=2, sort_keys=True) + "\n")

  source_hashes = {str(path.relative_to(PROJECT_ROOT)): sha256_hexadecimal_of_file_bytes(path)
                   for path in list_circuit_source_files_that_the_main_file_depends_on(main_source_path)}
  record = {
    "record_format": "airs-zkpr-parameter-files-record-v1",
    "circuit_name": circuit_name, "parameters_directory": parameters_directory_name, "main_source": str(entry["source"]),
    "circom_flags": entry.get("circom_flags", []),
    "constraint_count": compiled["constraint_count"], "wire_count": compiled["wire_count"], "public_input_count": compiled["public_input_count"],
    "output_count": compiled["output_count"], "private_input_count": compiled["private_input_count"],
    "tool_versions": {name: read_installed_package_version(name) for name in ("circom2", "circomlib", "snarkjs")},
    "r1cs_sha256": toolchain.sha256_hex_of_file(Path(compiled["r1cs_path"])),
    "source_files_sha256": source_hashes,
    "powers_of_tau": {key: ptau_record[key] for key in ("power", "source_url", "raw_blake2b_512", "raw_sha256", "prepared_sha256")},
    "setup_kind": "DEVELOPMENT ONLY, NOT A CEREMONY: one local phase-2 contribution with throwaway entropy",
    "zkey_verified_by": "snarkjs zkey verify (reported ZKey Ok!)",
    # Absent in the records of the older parameter sets (they all use the PSE files and are verified routinely); present for the Level B P-256 set, whose `zkey verify` the routine
    # verification tool skips by default (about 34 minutes and 9 GB, measured) although the builder above ran it once.
    **({"powers_of_tau_kind": str(ptau_record["kind"])} if "kind" in ptau_record else {}),
    **({"routine_verification_runs_zkey_verify": False,
        "reason_the_routine_verification_skips_zkey_verify": str(heavy_settings["reason_the_routine_verification_skips_zkey_verify"]),
        "zkey_verify_run_by_the_builder_wall_seconds": round(verification_result.wall_clock_seconds, 1),
        "zkey_verify_run_by_the_builder_peak_resident_memory_megabytes": verification_result.peak_resident_memory_kilobytes // 1024} if heavy_settings else {}),
    "installed_files_sha256": {
      installed_wasm_path.name: toolchain.sha256_hex_of_file(installed_wasm_path),
      installed_zkey_path.name: toolchain.sha256_hex_of_file(installed_zkey_path),
      installed_verification_key_path.name: toolchain.sha256_hex_of_file(installed_verification_key_path)},
    "installed_file_bytes": {installed_wasm_path.name: installed_wasm_path.stat().st_size, installed_zkey_path.name: installed_zkey_path.stat().st_size},
    "built_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
  (installed_directory / "parameter_files_record.json").write_text(json.dumps(record, indent=2, sort_keys=True) + "\n")
  (installed_directory / "PROVENANCE.md").write_text(render_provenance_text(record))
  return record


RECEIPTS_OF_THE_POWERS_OF_TAU_CHAIN_VERIFICATION_PATH = PROJECT_ROOT / "evidence" / "phase_c2_10_ptau_chain_verification_receipts.json"


def render_the_chain_verification_lines(raw_file_sha256: str, prepared_file_sha256: str) -> List[str]:
  """The lines of PROVENANCE.md about `snarkjs powersoftau verify` of the RAW file and about `snarkjs powersoftau prepare phase2` run again on it (DECISIONS F75). They quote the receipts that
  gate C2.10 keeps (and has checked against the public ceremony record); when there is no such receipt for this exact file the page says so instead of staying silent. The lines hold ONLY facts
  that stay the same when a receipt is made again (no date and no duration): the page must equal what this function renders in every tree where gate C2.10 may make its receipts again."""
  receipts_file_content = json.loads(RECEIPTS_OF_THE_POWERS_OF_TAU_CHAIN_VERIFICATION_PATH.read_text()) if RECEIPTS_OF_THE_POWERS_OF_TAU_CHAIN_VERIFICATION_PATH.is_file() else {}
  chain_receipts = sorted((item for item in receipts_file_content.get("receipts_by_key", {}).values()
                           if item.get("file_sha256") == raw_file_sha256 and item.get("facts_checked_against_the_public_record") is not None), key=lambda item: str(item["verified_at_utc"]))
  if not chain_receipts:
    return ["- The contribution chain recorded inside this file has NOT been verified and compared with the public ceremony record in this checkout (run gate C2.10, which keeps a receipt)."]
  receipt = chain_receipts[-1]
  facts = receipt["facts_checked_against_the_public_record"]
  lines = [
    f"- `snarkjs powersoftau verify` of the raw file as downloaded (SHA-256 `{raw_file_sha256}`) reported `Powers of Tau Ok!` (snarkjs {receipt['snarkjs_version']}; gate C2.10 keeps the full output as a",
    "  receipt in `evidence/phase_c2_10_ptau_chain_verification_receipts.json` of the tree where it ran). The file records "
    f"{facts['contributions_recorded_in_the_file']} contributions. The one recorded as #{facts['number_under_which_the_file_records_ceremony_contribution_80']}",
    f"  has exactly the three hashes (its challenge, its response and the challenge after it) that the PSE project published for ceremony contribution 80, and the last one is the beacon with the",
    f"  published randao_reveal of slot 7,325,000 and 2^{facts['beacon_iterations_exponent']} iterations, applied to that challenge (comparison made by gate C2.10 against the public record copied from {facts['public_record_used']}).",
  ]
  reproduction_receipts = sorted((item for item in receipts_file_content.get("prepare_phase2_reproduction_receipts_by_key", {}).values()
                                  if item.get("raw_file_sha256") == raw_file_sha256 and item.get("reproduced_prepared_file_sha256") == prepared_file_sha256), key=lambda item: str(item["made_at_utc"]))
  if reproduction_receipts:
    lines.append(f"- The prepared file above (SHA-256 `{prepared_file_sha256}`) is exactly what `snarkjs powersoftau prepare phase2` makes of the raw file: gate C2.10 ran that command again (snarkjs "
                 f"{reproduction_receipts[-1]['snarkjs_version']}) on the verified raw file and its output has that SHA-256. So the chain verified above is the chain of the file that the proving key was made from.")
  else:
    lines.append("- NOT shown in this checkout: that the prepared file above is what `snarkjs powersoftau prepare phase2` makes of the raw file that was verified (gate C2.10 keeps a receipt of that run).")
  return lines


def list_the_patterns_with_which_the_release_leaves_files_out() -> List["re.Pattern[str]"]:
  """The exclude patterns of release/release_manifest.json, compiled by the release tool's own glob rules. This tool belongs to the master tree: without the manifest there is nothing to
  compare with, and it stops instead of writing a page that might say the wrong thing about where a file is kept."""
  if not RELEASE_MANIFEST_PATH.is_file():
    raise SystemExit(f"{RELEASE_MANIFEST_PATH} does not exist: the provenance pages are written in the master tree, which has the release manifest")
  return [release_tool.convert_glob_pattern_to_regular_expression(pattern_text) for pattern_text in json.loads(RELEASE_MANIFEST_PATH.read_text())["exclude"]]


def tell_whether_the_release_leaves_this_file_out(relative_path_with_slashes: str) -> bool:
  return any(pattern.match(relative_path_with_slashes) for pattern in list_the_patterns_with_which_the_release_leaves_files_out())


def describe_where_a_proving_file_is_kept(parameters_directory_name: str, file_name: str, size_in_bytes: int) -> str:
  """"N bytes", and for a file that the release leaves out (DECISIONS F61) the sentence that says where it is and how to get it."""
  if not tell_whether_the_release_leaves_this_file_out(f"parameters/{parameters_directory_name}/{file_name}"):
    return f"{size_in_bytes} bytes"
  return (f"{size_in_bytes} bytes; too large to keep in the repository, so it is an asset of the release of the repository: `make parameters` fetches it and checks every byte of it "
          "against the SHA-256 in `parameter_files_record.json`")


def list_the_names_of_the_vendored_upstream_directories_that_a_circuit_includes(main_source_path: Path) -> List[str]:
  """The names under circuits/third_party/ whose files the circuit includes, found by following the include lines of the main file through the files of circuits/level_b/ (the only
  circuits that include vendored files). The order is the order in which the include lines are met."""
  names: List[str] = []
  level_b_directory = PROJECT_ROOT / "circuits" / "level_b"
  files_still_to_read = [main_source_path]
  files_already_read = set()
  while files_still_to_read:
    path = files_still_to_read.pop(0)
    if path in files_already_read:
      continue
    files_already_read.add(path)
    for included_text in re.findall(r'^\s*include\s+"([^"]+)"', path.read_text(encoding="utf-8"), flags=re.M):
      vendored_match = re.match(r"(?:\.\./)*third_party/([^/]+)/", included_text)
      if vendored_match:
        if vendored_match.group(1) not in names:
          names.append(vendored_match.group(1))
      elif (level_b_directory / included_text).is_file():
        files_still_to_read.append(level_b_directory / included_text)
  return names


def render_the_notice_lines_about_the_vendored_upstream_circuits(main_source_path: Path) -> List[str]:
  """The section of the page that names the other projects whose circuits are inside this one, from circuits/third_party/MANIFEST.json. A name that the manifest does not list is a KeyError:
  a page must never leave an upstream out because nobody wrote it down."""
  names = list_the_names_of_the_vendored_upstream_directories_that_a_circuit_includes(main_source_path)
  if not names:
    return []
  sources_by_name = {source["vendored_directory_name"]: source for source in json.loads(THIRD_PARTY_CIRCUITS_MANIFEST_PATH.read_text())["sources"]}
  lines = ["", "## Upstream circuits inside this circuit",
           "This circuit includes files of other projects, copied into `circuits/third_party/` with their licence files. The facts below are those of `circuits/third_party/MANIFEST.json`:"]
  for name in names:
    source = sources_by_name[name]
    lines.append(f"- `{name}` ({source['what_it_provides']}): {source['upstream_repository_url']} at commit `{source['upstream_commit']}`; licence as stated by that repository: "
                 f"{source['licence_name_as_stated_by_the_repository']}; its licence file is kept at `{source['licence_file_in_this_repository']}`.")
    for nested in source["nested_repositories"]:
      lines.append(f"  - inside it, `{nested['path_relative_to_the_checkout']}`: {nested['upstream_repository_url']} at commit `{nested['upstream_commit']}`; licence as stated by that repository: "
                   f"{nested['licence_name_as_stated_by_the_repository']}.")
  lines.append("The vendored files are listed with their hashes, and with what this project changed in them, in `circuits/third_party/MANIFEST.json`. This page states these facts; "
               "the licence of this repository is stated in the `LICENSE` file at its top.")
  return lines


def render_provenance_text(record: Dict[str, object]) -> str:
  ptau = record["powers_of_tau"]
  uses_the_hermez_final_file = str(record.get("powers_of_tau_kind", "")).startswith("hermez_final")
  if uses_the_hermez_final_file:
    # The Hermez `final` file has the beacon applied and is already prepared for phase 2: it is used as downloaded. Its BLAKE2b-512 is listed in the snarkjs README, so (unlike the PSE
    # files) the value is not only our own pin.
    phase_one_lines = [
      f"- Phase 1: the Hermez `powersOfTau28_hez_final_{int(ptau['power']):02d}.ptau` of the public Hermez (Polygon) powers of tau ceremony, power {ptau['power']}, downloaded from {ptau['source_url']}.",
      "  A `final` file of that ceremony has the beacon applied and is already prepared for phase 2, so it is used as downloaded (no `prepare phase2` step was run).",
      f"  - BLAKE2b-512 of the file: `{ptau['raw_blake2b_512']}` (equal to the value that the snarkjs README lists for this file; compared by the builder and by the verification tool on every use)",
      f"  - SHA-256 of the file: `{ptau['prepared_sha256']}`"]
    phase_one_established_lines = [
      "- The snarkjs README lists the BLAKE2b-512 of this file, and this checkout compared it (above): that ties our copy to the file that the snarkjs project documents.",
      "- NOT done in this checkout: `snarkjs powersoftau verify` of this file (a very long job) and any comparison of the contribution chain inside it with the public Hermez ceremony record.",
      "- What this does NOT show: that the ceremony itself was honest, and nothing here says that the circuits are sound (gates C2.1, C2.2 and C2.8 and the planned independent review address that)."]
  else:
    phase_one_lines = [
      f"- Phase 1: the public Perpetual Powers of Tau of the Privacy and Scaling Explorations project, power {ptau['power']}, downloaded from {ptau['source_url']}.",
      f"  - BLAKE2b-512 of the downloaded file: `{ptau['raw_blake2b_512']}`",
      f"  - SHA-256 of the file after `snarkjs powersoftau prepare phase2`: `{ptau['prepared_sha256']}`"]
    phase_one_established_lines = [
      "- The PSE project publishes NO hash for this file (its README lists degree, link, number of points and size only; read 2026-12-15). The BLAKE2b-512 above is OUR pin: it was",
      "  recorded at the first download and is trusted on first use. Nobody else vouches for it.",
      *render_the_chain_verification_lines(str(ptau["raw_sha256"]), str(ptau["prepared_sha256"])),
      "- What this does NOT show: whoever could build a whole new chain could copy the published values, so the comparison is provenance, not authentication; and nothing here says that",
      "  the circuits are sound (gates C2.1, C2.2 and C2.8 and the planned independent review address that)."]
  lines = [
    f"# Provenance of the parameters of `{record['circuit_name']}`",
    "",
    "**DEVELOPMENT ONLY, NOT A CEREMONY.** The proving key was made by ONE local phase-2 contribution with throwaway entropy that nobody recorded. Anyone who knew that entropy",
    "could forge proofs. Release 0.1.0 must not be used to protect anything until a public phase-2 ceremony replaces these files (draft Section 8, \"Setup and soundness\").",
    "",
    "## What these files are",
    f"- `{record['circuit_name']}.wasm`: the witness calculator compiled by circom {record['tool_versions']['circom2']} with flags {record['circom_flags']} "
    f"({describe_where_a_proving_file_is_kept(str(record['parameters_directory']), record['circuit_name'] + '.wasm', int(record['installed_file_bytes'][record['circuit_name'] + '.wasm']))}).",
    f"- `{record['circuit_name']}.zkey`: the Groth16 proving key "
    f"({describe_where_a_proving_file_is_kept(str(record['parameters_directory']), record['circuit_name'] + '.zkey', int(record['installed_file_bytes'][record['circuit_name'] + '.zkey']))}).",
    "- `verification_key.json`: the verification key that the verifier libraries bundle.",
    "- `parameter_files_record.json`: the same facts as this page, as data.",
    "",
    "## Where they came from",
    f"- Circuit main source: `{record['main_source']}`; {record['constraint_count']} constraints, {record['wire_count']} wires, {record['public_input_count']} public inputs, {record['output_count']} outputs.",
    *phase_one_lines,
    f"- Phase 2: `snarkjs groth16 setup` followed by one `snarkjs zkey contribute` (snarkjs {record['tool_versions']['snarkjs']}); then `snarkjs zkey verify` reported `ZKey Ok!`.",
    f"- SHA-256 of the circuit constraint file (`.r1cs`): `{record['r1cs_sha256']}`",
    f"- Built at {record['built_at_utc']}.",
    *render_the_notice_lines_about_the_vendored_upstream_circuits(PROJECT_ROOT / str(record["main_source"])),
    "",
    "## What is and is not established about phase 1",
    *phase_one_established_lines,
    "- Phase 2 is the single local contribution described at the top of this page: not a ceremony.",
    "",
    "## How to check them",
    *(["In a checkout of the repository, run `make parameters` first: it fetches the proving files that the repository does not carry and checks every byte of every file against "
       "`parameter_files_record.json`.", ""]
      if any(tell_whether_the_release_leaves_this_file_out(f"parameters/{record['parameters_directory']}/{name}") for name in record["installed_file_bytes"]) else []),
    "```",
    "python tools/verify_circuit_parameters.py",
    "```",
    "recomputes the SHA-256 of every installed file, recompiles the circuit and compares the constraint file, and (when the powers of tau file is present or can be downloaded)",
    "runs `snarkjs zkey verify` on the proving key. It prints one line per check and exits non-zero on any failure.",
    *([f"For THIS circuit the routine run skips `snarkjs zkey verify`: {record['reason_the_routine_verification_skips_zkey_verify']} The builder ran it once and it reported `ZKey Ok!` "
       f"({record['zkey_verify_run_by_the_builder_wall_seconds']} s, peak {record['zkey_verify_run_by_the_builder_peak_resident_memory_megabytes']} MB); "
       "`python tools/verify_circuit_parameters.py --include-the-heavy-zkey-verification <parameters_directory_name>` runs it again."]
      if record.get("routine_verification_runs_zkey_verify") is False else []),
    ""]
  return "\n".join(lines)


def main() -> int:
  requested_names = sys.argv[1:]
  entries = json.loads((PROJECT_ROOT / "circuits" / "circuit_build_list.json").read_text())["circuits"]
  by_name = {entry["name"]: entry for entry in entries if "parameters_directory" in entry}
  if not requested_names:
    print("usage: build_circuit_parameters.py <circuit_name> ...; circuits with a parameters_directory: " + ", ".join(sorted(by_name)))
    return 2
  for name in requested_names:
    if name not in by_name:
      print(f"UNKNOWN circuit or no parameters_directory in the build list: {name}")
      return 2
  for name in requested_names:
    started = time.monotonic()
    record = build_parameters_for_one_circuit(by_name[name])
    print(f"PARAMETERS {name}: {record['constraint_count']} constraints, ptau 2^{record['powers_of_tau']['power']}, "
          f"zkey {record['installed_file_bytes'][name + '.zkey']} bytes, installed in parameters/{record['parameters_directory']}/ ({time.monotonic() - started:.0f} s)")
  return 0


if __name__ == "__main__":
  sys.exit(main())
