"""Development-time helpers shared by gate tests and prototypes (NOT part of the released library).

Everything here drives the Phase A toolchain (circom2, circomlib, snarkjs, node) through the guardrail wrapper so
that the shared machine is respected (thread cap, memory cap, timeouts). Nothing here ever receives a real
secret: setup entropy is throwaway development entropy and every artifact it makes is labelled DEV ONLY.
"""
from __future__ import annotations

import fcntl
import hashlib
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import time
import urllib.request
from pathlib import Path
from typing import Dict, List, Optional

TOOLS_DIRECTORY = Path(__file__).resolve().parent
sys.path.insert(0, str(TOOLS_DIRECTORY))
from guarded_long_run import GuardedRunResult, run_command_under_guardrails  # noqa: E402

PROJECT_ROOT = TOOLS_DIRECTORY.parent
BUILD_DIRECTORY = PROJECT_ROOT / "build"
EVIDENCE_DIRECTORY = PROJECT_ROOT / "evidence"
# The Node program that every guarded Node command of the gates and tools starts (DECISIONS F78). It was the fixed path "/usr/bin/node" of the development machine. A machine that keeps its Node
# elsewhere then stopped at the first circuit compile with "could not start command: [Errno 2] No such file or directory: '/usr/bin/node'" (seen in an Ubuntu 24.04 container on 2026-12-19). The hosted
# runner of the continuous integration keeps its Node elsewhere too: the script of its image installs the default Node with `n`, whose default prefix is /usr/local (so /usr/local/bin/node), and the Node
# of the setup action is in a tool cache directory and first on the PATH; that neither is /usr/bin/node is inferred from those two facts (the log of the failing run needs a sign-in and was not read),
# and the build step of that run did fail after about 20 s. The order now: the environment variable below (the name that the Python library's proving module reads too), else the
# first `node` on the PATH, else the old fixed path (so that a machine without any Node still gets the message that names a path). The result is an absolute path whenever a Node was found,
# so the guard starts exactly that program whatever the PATH is later. In the shell that runs the queue on the development machine the first `node` on the PATH IS /usr/bin/node (checked
# 2026-12-19), so nothing changes there; a shell whose PATH puts another Node first now gets that Node for the guarded commands, where the fixed path always gave /usr/bin/node.
ENVIRONMENT_VARIABLE_THAT_NAMES_THE_NODE_EXECUTABLE_OF_THE_GUARDED_NODE_COMMANDS = "AIRS_ZKPR_NODE_EXECUTABLE"
PATH_OF_THE_NODE_EXECUTABLE_OF_THE_DEVELOPMENT_MACHINE_USED_ONLY_WHEN_NO_OTHER_NODE_IS_FOUND = "/usr/bin/node"


def find_the_node_executable_from_the_environment_variable_or_the_first_node_on_the_path_or_the_path_of_the_development_machine() -> str:
  node_executable_named_by_the_environment_variable = os.environ.get(ENVIRONMENT_VARIABLE_THAT_NAMES_THE_NODE_EXECUTABLE_OF_THE_GUARDED_NODE_COMMANDS)
  if node_executable_named_by_the_environment_variable:
    return node_executable_named_by_the_environment_variable
  first_node_program_found_on_the_path = shutil.which("node")
  if first_node_program_found_on_the_path is not None:
    return first_node_program_found_on_the_path
  return PATH_OF_THE_NODE_EXECUTABLE_OF_THE_DEVELOPMENT_MACHINE_USED_ONLY_WHEN_NO_OTHER_NODE_IS_FOUND


NODE_EXECUTABLE = find_the_node_executable_from_the_environment_variable_or_the_first_node_on_the_path_or_the_path_of_the_development_machine()
SNARKJS_COMMAND_LINE_SCRIPT = PROJECT_ROOT / "node_modules" / "snarkjs" / "build" / "cli.cjs"
CIRCOM2_COMMAND_LINE_SCRIPT = (PROJECT_ROOT / "node_modules" / ".bin" / "circom2").resolve()
THREAD_CAP_PRELOAD_SCRIPT = TOOLS_DIRECTORY / "node_cap_threads.mjs"
PUBLIC_PERPETUAL_POWERS_OF_TAU_URL_TEMPLATE = (
  "https://pse-trusted-setup-ppot.s3.eu-central-1.amazonaws.com/pot28_0080/ppot_0080_{power:02d}.ptau")
MAXIMUM_NODE_HEAP_MEGABYTES = 10240
# The name that the one local phase-2 contribution of every development proving key carries (written by groth16_development_setup, checked by tools/verify_circuit_parameters.py).
NAME_OF_THE_ONE_LOCAL_DEVELOPMENT_PHASE_2_CONTRIBUTION = "DEV ONLY single local contribution"


def run_node_script_under_guardrails(
    script_path: Path, script_arguments: List[str], label: str,
    wall_clock_timeout_seconds: float = 900.0, maximum_resident_memory_megabytes: int = 12000,
    standard_input_bytes: Optional[bytes] = None, maximum_worker_threads: int = 6,
    node_heap_megabytes: int = MAXIMUM_NODE_HEAP_MEGABYTES) -> GuardedRunResult:
  # `node_heap_megabytes` defaults to the value every earlier caller got; only the Level B P-256 circuit (about 2 million constraints) asks for more (see circuit_build_list.json).
  command = [
    NODE_EXECUTABLE, "--import", str(THREAD_CAP_PRELOAD_SCRIPT), f"--max-old-space-size={node_heap_megabytes}",
    str(script_path)] + script_arguments
  return run_command_under_guardrails(
    command, label, PROJECT_ROOT, extra_environment_variables={"AZPR_MAX_WORKER_THREADS": str(maximum_worker_threads)},
    wall_clock_timeout_seconds=wall_clock_timeout_seconds, maximum_resident_memory_megabytes=maximum_resident_memory_megabytes,
    input_bytes_for_standard_input=standard_input_bytes, no_cpu_progress_stall_seconds=240.0)


def raise_unless_guarded_run_succeeded(result: GuardedRunResult, what_was_attempted: str) -> None:
  if result.exit_code_of_the_guard != 0:
    raise AssertionError(
      f"{what_was_attempted} failed: {result.failure_mode_name} (guard exit {result.exit_code_of_the_guard}, "
      f"command exit {result.exit_code_of_the_command}); stderr tail: {result.read_captured_standard_error_text()[-1200:]}")


def run_snarkjs_under_guardrails(snarkjs_arguments: List[str], label: str, **keyword_arguments) -> GuardedRunResult:
  return run_node_script_under_guardrails(SNARKJS_COMMAND_LINE_SCRIPT, snarkjs_arguments, label, **keyword_arguments)


def sha256_hex_of_file(path: Path) -> str:
  digest = hashlib.sha256()
  with open(path, "rb") as file_handle:
    for block in iter(lambda: file_handle.read(1 << 20), b""):
      digest.update(block)
  return digest.hexdigest()


def blake2b_512_hex_of_file(path: Path) -> str:
  digest = hashlib.blake2b(digest_size=64)
  with open(path, "rb") as file_handle:
    for block in iter(lambda: file_handle.read(1 << 20), b""):
      digest.update(block)
  return digest.hexdigest()


def ensure_prepared_public_powers_of_tau(power: int) -> Dict[str, object]:
  """Download the public Perpetual Powers of Tau file for 2**power constraints (if absent) and prepare phase 2.

  Safe against concurrent callers (two processes, or a repeated launch): an exclusive blocking file lock per exponent makes the
  second caller wait until the first has finished, then find the complete prepared file and return at once. Learned the hard way:
  a duplicated background launch once made two snarkjs processes write the same output file.
  """
  ptau_directory = BUILD_DIRECTORY / "ptau"
  ptau_directory.mkdir(parents=True, exist_ok=True)
  with open(ptau_directory / f".lock_exponent_{power:02d}", "w") as lock_file:
    fcntl.flock(lock_file, fcntl.LOCK_EX)
    return _ensure_prepared_public_powers_of_tau_while_holding_the_lock(power, ptau_directory)


def _ensure_prepared_public_powers_of_tau_while_holding_the_lock(power: int, ptau_directory: Path) -> Dict[str, object]:
  raw_path = ptau_directory / f"ppot_0080_{power:02d}.ptau"
  prepared_path = ptau_directory / f"ppot_0080_{power:02d}_prepared_for_phase2.ptau"
  url = PUBLIC_PERPETUAL_POWERS_OF_TAU_URL_TEMPLATE.format(power=power)
  if not raw_path.exists():
    temporary_path = raw_path.with_suffix(".ptau.part")
    with urllib.request.urlopen(url, timeout=600) as response, open(temporary_path, "wb") as output_file:
      while True:
        block = response.read(1 << 20)
        if not block:
          break
        output_file.write(block)
    temporary_path.rename(raw_path)
  if not prepared_path.exists():
    # write under a temporary name and rename at the end, so that a file at the final name is always complete
    temporary_prepared_path = prepared_path.with_name(prepared_path.name + ".part")
    result = run_snarkjs_under_guardrails(
      ["powersoftau", "prepare", "phase2", str(raw_path), str(temporary_prepared_path)], f"prepare_phase2_{power}",
      wall_clock_timeout_seconds=14400.0)
    raise_unless_guarded_run_succeeded(result, f"snarkjs powersoftau prepare phase2 (power {power})")
    temporary_prepared_path.rename(prepared_path)
  return {
    "power": power, "source_url": url, "raw_file": str(raw_path), "raw_sha256": sha256_hex_of_file(raw_path),
    "raw_blake2b_512": blake2b_512_hex_of_file(raw_path), "prepared_file": str(prepared_path),
    "prepared_sha256": sha256_hex_of_file(prepared_path)}


HERMEZ_FINAL_POWERS_OF_TAU_URL_TEMPLATE = "https://storage.googleapis.com/zkevm/ptau/powersOfTau28_hez_final_{power:02d}.ptau"


def ensure_hermez_final_powers_of_tau(power: int) -> Dict[str, object]:
  """The Hermez `powersOfTau28_hez_final_<power>.ptau` file (public ceremony of the Hermez/Polygon project, listed with its BLAKE2b-512 in the snarkjs README), as it is: the `final` files
  have the beacon applied and are already prepared for phase 2, so no `prepare phase2` step is run. Needed for the Level B P-256 circuit (1,980,454 constraints, 2^21), because the
  PSE file of that size would need a day-long local `prepare phase2`. The file is downloaded when absent; its BLAKE2b-512 is ALWAYS compared with the value that the snarkjs README lists
  (an assertion error when the README has no line for it or the hash differs). Returns the same keys as ensure_prepared_public_powers_of_tau, plus `kind`."""
  ptau_directory = BUILD_DIRECTORY / "ptau"
  ptau_directory.mkdir(parents=True, exist_ok=True)
  file_name = f"powersOfTau28_hez_final_{power:02d}.ptau"
  path = ptau_directory / file_name
  url = HERMEZ_FINAL_POWERS_OF_TAU_URL_TEMPLATE.format(power=power)
  with open(ptau_directory / f".lock_hermez_final_{power:02d}", "w") as lock_file:
    fcntl.flock(lock_file, fcntl.LOCK_EX)
    if not path.exists():
      temporary_path = path.with_suffix(".ptau.part")
      with urllib.request.urlopen(url, timeout=600) as response, open(temporary_path, "wb") as output_file:
        while True:
          block = response.read(1 << 22)
          if not block:
            break
          output_file.write(block)
      temporary_path.rename(path)
    readme_text = (PROJECT_ROOT / "node_modules" / "snarkjs" / "README.md").read_text(encoding="utf-8")
    match = re.search(re.escape(file_name) + r"\]\([^)]*\)\s*\|\s*([0-9a-f]{128})\s*\|", readme_text)
    if match is None:
      raise AssertionError(f"the snarkjs README has no BLAKE2b-512 line for {file_name} (its format changed?)")
    blake2b_512_of_the_file = blake2b_512_hex_of_file(path)
    if blake2b_512_of_the_file != match.group(1):
      raise AssertionError(f"the BLAKE2b-512 of {path} differs from the one that the snarkjs README lists for {file_name}")
    sha256_of_the_file = sha256_hex_of_file(path)
  return {
    "kind": "hermez_final_used_as_it_is_already_prepared_for_phase_2", "power": power, "source_url": url, "raw_file": str(path), "raw_sha256": sha256_of_the_file,
    "raw_blake2b_512": blake2b_512_of_the_file, "prepared_file": str(path), "prepared_sha256": sha256_of_the_file, "blake2b_512_equals_the_snarkjs_readme_value": True}


def ensure_build_directory_declares_commonjs() -> None:
  """circom2 writes CommonJS helper files (witness_calculator.js); the project root is "type": "module", so the build
  directory carries its own package.json that restores CommonJS for everything below it."""
  BUILD_DIRECTORY.mkdir(parents=True, exist_ok=True)
  package_json_path = BUILD_DIRECTORY / "package.json"
  if not package_json_path.exists():
    package_json_path.write_text('{"type": "commonjs", "private": true}\n')


def run_node_oracle_command(request: Dict[str, object], label: str, wall_clock_timeout_seconds: float = 900.0) -> Dict[str, object]:
  """Send one JSON request to tools/node_oracle_circomlibjs_and_circuit_witnesses.mjs and return its JSON reply."""
  ensure_build_directory_declares_commonjs()
  result = run_node_script_under_guardrails(
    TOOLS_DIRECTORY / "node_oracle_circomlibjs_and_circuit_witnesses.mjs", [], label,
    wall_clock_timeout_seconds=wall_clock_timeout_seconds, standard_input_bytes=json.dumps(request).encode("utf-8"))
  raise_unless_guarded_run_succeeded(result, f"node oracle command {request.get('command')}")
  return json.loads(result.read_captured_standard_output_text())


def compile_circuit_with_circom2(
    circuit_source_path: Path, output_directory: Path, label: str, extra_circom_flags: Optional[List[str]] = None) -> Dict[str, object]:
  ensure_build_directory_declares_commonjs()
  output_directory.mkdir(parents=True, exist_ok=True)
  command = [
    NODE_EXECUTABLE, f"--max-old-space-size={MAXIMUM_NODE_HEAP_MEGABYTES}", str(CIRCOM2_COMMAND_LINE_SCRIPT), str(circuit_source_path),
    "--r1cs", "--wasm", "--sym", "-l", str(PROJECT_ROOT / "node_modules"), "-l", str(PROJECT_ROOT / "circuits" / "generated"),
    "-l", str(PROJECT_ROOT / "circuits" / "shared"), "-o", str(output_directory)] + (extra_circom_flags or [])
  result = run_command_under_guardrails(
    command, f"compile_{label}", PROJECT_ROOT, wall_clock_timeout_seconds=3600.0, no_cpu_progress_stall_seconds=600.0,
    maximum_resident_memory_megabytes=14000)
  raise_unless_guarded_run_succeeded(result, f"circom2 compile of {circuit_source_path.name}")
  circuit_name = circuit_source_path.stem
  r1cs_path = output_directory / f"{circuit_name}.r1cs"
  info_result = run_snarkjs_under_guardrails(["r1cs", "info", str(r1cs_path)], f"r1cs_info_{label}")
  raise_unless_guarded_run_succeeded(info_result, "snarkjs r1cs info")
  info_text = info_result.read_captured_standard_output_text() + info_result.read_captured_standard_error_text()

  def extract_count(label_text: str) -> int:
    match = re.search(re.escape(label_text) + r"\s*(\d+)", info_text)
    if not match:
      raise AssertionError(f"could not find '{label_text}' in snarkjs r1cs info output: {info_text[-500:]}")
    return int(match.group(1))

  return {
    "circuit_name": circuit_name, "r1cs_path": str(r1cs_path),
    "wasm_path": str(output_directory / f"{circuit_name}_js" / f"{circuit_name}.wasm"),
    "constraint_count": extract_count("# of Constraints:"), "wire_count": extract_count("# of Wires:"),
    "public_input_count": extract_count("# of Public Inputs:"), "private_input_count": extract_count("# of Private Inputs:"),
    "output_count": extract_count("# of Outputs:"), "compile_wall_seconds": result.wall_clock_seconds,
    "compile_peak_rss_megabytes": result.peak_resident_memory_kilobytes // 1024}


def groth16_development_setup(
    r1cs_path: Path, prepared_ptau_path: Path, output_directory: Path, label: str, heavy_stage_settings: Optional[Dict[str, object]] = None) -> Dict[str, object]:
  """DEV ONLY setup: one local contribution with throwaway entropy. NOT a ceremony (DECISIONS F9).

  `heavy_stage_settings` (only the Level B P-256 circuit passes it, from its `heavy_parameters_build` entry in circuit_build_list.json) holds `snarkjs_node_heap_megabytes`,
  `snarkjs_resident_memory_cap_megabytes` and `snarkjs_wall_clock_timeout_seconds_for_each_stage`; without it every stage runs with the limits that all earlier circuits used."""
  output_directory.mkdir(parents=True, exist_ok=True)
  first_zkey = output_directory / f"{label}_0000.zkey"
  final_zkey = output_directory / f"{label}_dev_only.zkey"
  verification_key_path = output_directory / f"{label}_verification_key.json"
  started = time.monotonic()
  if heavy_stage_settings:
    limits_of_the_heavy_stages: Dict[str, object] = {
      "node_heap_megabytes": int(heavy_stage_settings["snarkjs_node_heap_megabytes"]),  # type: ignore[call-overload]
      "maximum_resident_memory_megabytes": int(heavy_stage_settings["snarkjs_resident_memory_cap_megabytes"]),  # type: ignore[call-overload]
      "wall_clock_timeout_seconds": float(heavy_stage_settings["snarkjs_wall_clock_timeout_seconds_for_each_stage"])}  # type: ignore[arg-type]
  else:
    limits_of_the_heavy_stages = {"wall_clock_timeout_seconds": 7200.0}
  result = run_snarkjs_under_guardrails(
    ["groth16", "setup", str(r1cs_path), str(prepared_ptau_path), str(first_zkey)], f"setup_{label}", **limits_of_the_heavy_stages)  # type: ignore[arg-type]
  raise_unless_guarded_run_succeeded(result, "snarkjs groth16 setup")
  setup_peak_rss_megabytes = result.peak_resident_memory_kilobytes // 1024
  result = run_snarkjs_under_guardrails(
    ["zkey", "contribute", str(first_zkey), str(final_zkey), f"--name={NAME_OF_THE_ONE_LOCAL_DEVELOPMENT_PHASE_2_CONTRIBUTION}",
     f"-e={secrets.token_hex(32)}"], f"contribute_{label}", **limits_of_the_heavy_stages)  # type: ignore[arg-type]
  raise_unless_guarded_run_succeeded(result, "snarkjs zkey contribute")
  result = run_snarkjs_under_guardrails(
    ["zkey", "export", "verificationkey", str(final_zkey), str(verification_key_path)], f"export_vkey_{label}",
    **({k: v for k, v in limits_of_the_heavy_stages.items() if k != "wall_clock_timeout_seconds"}))  # type: ignore[arg-type]
  raise_unless_guarded_run_succeeded(result, "snarkjs zkey export verificationkey")
  first_zkey.unlink()
  return {
    "zkey_path": str(final_zkey), "zkey_bytes": final_zkey.stat().st_size, "verification_key_path": str(verification_key_path),
    "setup_wall_seconds": time.monotonic() - started, "setup_peak_rss_megabytes": setup_peak_rss_megabytes}


def prove_with_snarkjs_and_return_measurements(
    wasm_path: Path, zkey_path: Path, input_json_path: Path, output_directory: Path, label: str) -> Dict[str, object]:
  output_directory.mkdir(parents=True, exist_ok=True)
  witness_path = output_directory / f"{label}.wtns"
  proof_path = output_directory / f"{label}_proof.json"
  public_path = output_directory / f"{label}_public.json"
  result = run_snarkjs_under_guardrails(
    ["wtns", "calculate", str(wasm_path), str(input_json_path), str(witness_path)], f"witness_{label}")
  raise_unless_guarded_run_succeeded(result, "snarkjs wtns calculate")
  witness_seconds = result.wall_clock_seconds
  result = run_snarkjs_under_guardrails(
    ["groth16", "prove", str(zkey_path), str(witness_path), str(proof_path), str(public_path)], f"prove_{label}",
    wall_clock_timeout_seconds=3600.0)
  raise_unless_guarded_run_succeeded(result, "snarkjs groth16 prove")
  return {
    "witness_wall_seconds": witness_seconds, "prove_wall_seconds": result.wall_clock_seconds,
    "prove_cpu_seconds": result.cpu_seconds_used_by_the_command,
    "prove_peak_rss_megabytes": result.peak_resident_memory_kilobytes // 1024,
    "proof_path": str(proof_path), "public_signals_path": str(public_path), "witness_path": str(witness_path)}


def verify_with_snarkjs(verification_key_path: Path, public_signals_path: Path, proof_path: Path, label: str) -> Dict[str, object]:
  result = run_snarkjs_under_guardrails(
    ["groth16", "verify", str(verification_key_path), str(public_signals_path), str(proof_path)], f"verify_{label}")
  combined_text = result.read_captured_standard_output_text() + result.read_captured_standard_error_text()
  return {
    "verdict_is_valid": result.exit_code_of_the_guard == 0 and "OK!" in combined_text,
    "verify_wall_seconds": result.wall_clock_seconds, "raw_text_tail": combined_text[-300:]}


def write_evidence_json(file_stem: str, evidence: Dict[str, object]) -> Path:
  EVIDENCE_DIRECTORY.mkdir(parents=True, exist_ok=True)
  evidence_with_context = dict(evidence)
  evidence_with_context["written_at_utc"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
  evidence_with_context["python_version"] = sys.version.split()[0]
  path = EVIDENCE_DIRECTORY / f"{file_stem}.json"
  path.write_text(json.dumps(evidence_with_context, indent=2, sort_keys=True) + "\n")
  return path
