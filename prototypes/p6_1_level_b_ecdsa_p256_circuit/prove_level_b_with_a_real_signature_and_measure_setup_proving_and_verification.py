"""Prototype P-6.1 step 3: does Level B (the hardware-key proof of Appendix B) work END TO END, and what does it cost on this shared machine?

Steps 1 and 2 (DECISIONS F50) compiled the circuit and checked its WITNESS against an independent Python model; they did not set it up, prove with it or verify a proof of it.
This step does that for the circuit of step 2: R1 (scoped nickname, list of depth 20) plus the hardware key (entry' = H(entry, H(pk)) and a real ECDSA P-256 signature over the
SHA-256 digest of the challenge), about 1.98 million constraints at --O2, nine public signals (list_root, nickname, scope, six limbs of the challenge digest).

Stages (each runs under tools/guarded_long_run.py: wall-clock limit, stall detector and a cap on resident memory; a stage whose output file exists is SKIPPED, so a failure in a late stage
does not repeat the setup; outputs are written under a temporary name and renamed when the stage has succeeded):
  0. the public powers of tau file powersOfTau28_hez_final_21.ptau is compared with the BLAKE2b-512 that the snarkjs README publishes for it;
  1. `snarkjs groth16 setup` (the DEVELOPMENT-ONLY trusted setup, DECISIONS F9: one local phase-2 contribution with throwaway entropy; NOT a ceremony, nothing here may call it one);
  2. `snarkjs zkey contribute` (the one local contribution) and `snarkjs zkey export verificationkey`;
  3. one REAL ECDSA P-256 signature by a software key over the SHA-256 digest of a fresh challenge, the circuit input for it, and the witness (`snarkjs wtns calculate`);
  4. `snarkjs groth16 prove` (one real proof);
  5. verification: `snarkjs groth16 verify`, and the library's own pure-Python verifier (time measured), which must also REFUSE the proof when any one of the nine public signals is changed by one.
The evidence file records the wall seconds, the cpu seconds and the peak resident memory of every stage, the sizes of the files, and the available memory when each stage began.

Usage: .venv312/bin/python -u prototypes/p6_1_level_b_ecdsa_p256_circuit/prove_level_b_with_a_real_signature_and_measure_setup_proving_and_verification.py
Test data only: the agent secret and the software P-256 key are random, are kept only in build/ (owner-only files) and are printed nowhere. The command line of the contribution carries throwaway
entropy for the development-only setup (as in tools/dev_toolchain.py); no real key or secret ever does.
"""
import hashlib
import importlib.util
import json
import re
import secrets
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "tools"))
sys.path.insert(0, str(PROJECT_ROOT / "python"))
import dev_toolchain as toolchain  # noqa: E402
from airs_zero_knowledge_privacy_recipes.proving.groth16_proof_verifier_in_pure_python_using_py_ecc import PurePythonGroth16ProofVerifierUsingPyEcc  # noqa: E402

DIRECTORY_OF_THIS_PROTOTYPE = Path(__file__).resolve().parent
PATH_OF_THE_STEP_TWO_SCRIPT = DIRECTORY_OF_THIS_PROTOTYPE / "measure_level_b_circuit_size_and_check_one_real_signature_against_a_python_model.py"
NAME_OF_THE_CIRCUIT = "level_b_scoped_nickname_with_hardware_key_tree_depth_20_prototype"
DIRECTORY_OF_THE_COMPILED_CIRCUIT = PROJECT_ROOT / "build" / "circuits" / "level_b_scoped_nickname_prototype"
DIRECTORY_FOR_THE_OUTPUT_OF_THIS_STEP = PROJECT_ROOT / "build" / "p6_1_step3_level_b_real_proof"
PATH_OF_THE_POWERS_OF_TAU_FILE = PROJECT_ROOT / "build" / "ptau" / "powersOfTau28_hez_final_21.ptau"
PATH_OF_THE_FILE_THAT_KEEPS_THE_RECORDS_OF_THE_FINISHED_STAGES = DIRECTORY_FOR_THE_OUTPUT_OF_THIS_STEP / "records_of_the_finished_stages.json"
NUMBER_OF_PUBLIC_SIGNALS = 9
MAXIMUM_WORKER_THREADS_FOR_EACH_SNARKJS_STAGE = 8  # the shared machine's rule (ENVIRONMENT): at most 8 threads
NODE_HEAP_MEGABYTES_FOR_THE_HEAVY_STAGES = 24000
RESIDENT_MEMORY_CAP_MEGABYTES_FOR_THE_HEAVY_STAGES = 27000
AVAILABLE_MEMORY_MEGABYTES_THAT_MUST_BE_FREE_BEFORE_A_HEAVY_STAGE_STARTS = 20000
SECONDS_TO_WAIT_FOR_THAT_MEMORY_BEFORE_GIVING_UP = 7200.0
WALL_CLOCK_LIMIT_SECONDS_OF_EACH_HEAVY_STAGE = 4 * 3600.0
NO_CPU_PROGRESS_LIMIT_SECONDS_OF_EACH_HEAVY_STAGE = 1800.0


def load_the_step_two_script_as_a_module() -> Any:
  specification = importlib.util.spec_from_file_location("p6_1_step_two_script_loaded_for_its_functions", PATH_OF_THE_STEP_TWO_SCRIPT)
  module = importlib.util.module_from_spec(specification)
  specification.loader.exec_module(module)
  return module


def read_the_memory_that_is_available_now_in_megabytes() -> int:
  for line in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
    if line.startswith("MemAvailable:"):
      return int(line.split()[1]) // 1024
  raise AssertionError("/proc/meminfo has no MemAvailable line")


def wait_until_this_much_memory_is_available_or_give_up(required_available_megabytes: int, what_needs_it: str) -> int:
  started_waiting_at = time.monotonic()
  while True:
    available_megabytes = read_the_memory_that_is_available_now_in_megabytes()
    if available_megabytes >= required_available_megabytes:
      return available_megabytes
    if time.monotonic() - started_waiting_at > SECONDS_TO_WAIT_FOR_THAT_MEMORY_BEFORE_GIVING_UP:
      raise AssertionError(f"only {available_megabytes} MB stayed available for {SECONDS_TO_WAIT_FOR_THAT_MEMORY_BEFORE_GIVING_UP:.0f} s; {what_needs_it} needs {required_available_megabytes} MB free before it starts")
    print(f"  waiting for memory: {available_megabytes} MB available, {required_available_megabytes} MB needed before {what_needs_it} starts", flush=True)
    time.sleep(120)


def load_the_records_of_the_finished_stages() -> Dict[str, Any]:
  if PATH_OF_THE_FILE_THAT_KEEPS_THE_RECORDS_OF_THE_FINISHED_STAGES.exists():
    return json.loads(PATH_OF_THE_FILE_THAT_KEEPS_THE_RECORDS_OF_THE_FINISHED_STAGES.read_text(encoding="utf-8"))
  return {}


def keep_the_record_of_a_finished_stage(records_of_the_finished_stages: Dict[str, Any], name_of_the_stage: str, record: Dict[str, Any]) -> None:
  records_of_the_finished_stages[name_of_the_stage] = record
  temporary_path = PATH_OF_THE_FILE_THAT_KEEPS_THE_RECORDS_OF_THE_FINISHED_STAGES.with_suffix(".json.part")
  temporary_path.write_text(json.dumps(records_of_the_finished_stages, indent=2, sort_keys=True) + "\n", encoding="utf-8")
  temporary_path.rename(PATH_OF_THE_FILE_THAT_KEEPS_THE_RECORDS_OF_THE_FINISHED_STAGES)


def run_one_snarkjs_stage_under_guardrails_and_measure_it(
    name_of_the_stage: str, snarkjs_arguments: List[str], is_a_heavy_stage: bool, extra_snarkjs_secret_free_note: str = "") -> Dict[str, Any]:
  available_memory_before_the_stage_megabytes = wait_until_this_much_memory_is_available_or_give_up(
    AVAILABLE_MEMORY_MEGABYTES_THAT_MUST_BE_FREE_BEFORE_A_HEAVY_STAGE_STARTS if is_a_heavy_stage else 4000, f"stage {name_of_the_stage}")
  node_heap_megabytes = NODE_HEAP_MEGABYTES_FOR_THE_HEAVY_STAGES if is_a_heavy_stage else 4096
  command = [toolchain.NODE_EXECUTABLE, "--import", str(toolchain.THREAD_CAP_PRELOAD_SCRIPT), f"--max-old-space-size={node_heap_megabytes}",
             str(toolchain.SNARKJS_COMMAND_LINE_SCRIPT)] + snarkjs_arguments
  print(f"[stage {name_of_the_stage}] starting at {time.strftime('%H:%M:%S')} local; {available_memory_before_the_stage_megabytes} MB of memory available; {extra_snarkjs_secret_free_note}", flush=True)
  result = toolchain.run_command_under_guardrails(
    command, f"p6_1_step3_{name_of_the_stage}", PROJECT_ROOT, extra_environment_variables={"AZPR_MAX_WORKER_THREADS": str(MAXIMUM_WORKER_THREADS_FOR_EACH_SNARKJS_STAGE)},
    wall_clock_timeout_seconds=WALL_CLOCK_LIMIT_SECONDS_OF_EACH_HEAVY_STAGE if is_a_heavy_stage else 1800.0,
    no_cpu_progress_stall_seconds=NO_CPU_PROGRESS_LIMIT_SECONDS_OF_EACH_HEAVY_STAGE if is_a_heavy_stage else 300.0,
    maximum_resident_memory_megabytes=RESIDENT_MEMORY_CAP_MEGABYTES_FOR_THE_HEAVY_STAGES if is_a_heavy_stage else 8000, heartbeat_interval_seconds=300.0)
  record = {
    "stage": name_of_the_stage, "guard_failure_mode": result.failure_mode_name, "guard_exit_code": result.exit_code_of_the_guard, "wall_seconds": round(result.wall_clock_seconds, 1),
    "cpu_seconds": round(result.cpu_seconds_used_by_the_command, 1), "peak_resident_memory_megabytes": result.peak_resident_memory_kilobytes // 1024,
    "memory_available_when_the_stage_began_megabytes": available_memory_before_the_stage_megabytes, "node_heap_cap_megabytes": node_heap_megabytes,
    "resident_memory_cap_megabytes": RESIDENT_MEMORY_CAP_MEGABYTES_FOR_THE_HEAVY_STAGES if is_a_heavy_stage else 8000, "worker_threads_cap": MAXIMUM_WORKER_THREADS_FOR_EACH_SNARKJS_STAGE,
    "captured_standard_output_file": result.path_of_the_captured_standard_output_file, "captured_standard_error_file": result.path_of_the_captured_standard_error_file}
  print(f"[stage {name_of_the_stage}] {result.failure_mode_name}: {record['wall_seconds']} s wall, {record['cpu_seconds']} s cpu, peak {record['peak_resident_memory_megabytes']} MB", flush=True)
  toolchain.raise_unless_guarded_run_succeeded(result, f"stage {name_of_the_stage} of P-6.1 step 3")
  return record


def check_the_powers_of_tau_file_against_the_hash_that_the_snarkjs_readme_publishes() -> Dict[str, Any]:
  readme_text = (PROJECT_ROOT / "node_modules" / "snarkjs" / "README.md").read_text(encoding="utf-8")
  match = re.search(r"powersOfTau28_hez_final_21\.ptau\]\([^)]*\)\s*\|\s*([0-9a-f]{128})\s*\|", readme_text)
  if match is None:
    raise AssertionError("the snarkjs README has no BLAKE2b-512 line for powersOfTau28_hez_final_21.ptau (its format changed?)")
  published_hash = match.group(1)
  started_at = time.monotonic()
  actual_hash = toolchain.blake2b_512_hex_of_file(PATH_OF_THE_POWERS_OF_TAU_FILE)
  if actual_hash != published_hash:
    raise AssertionError("the BLAKE2b-512 of build/ptau/powersOfTau28_hez_final_21.ptau differs from the one in the snarkjs README")
  print(f"[stage 0] the powers of tau file ({PATH_OF_THE_POWERS_OF_TAU_FILE.stat().st_size} bytes) has the BLAKE2b-512 that the snarkjs README lists for it ({time.monotonic() - started_at:.1f} s)", flush=True)
  return {"file_bytes": PATH_OF_THE_POWERS_OF_TAU_FILE.stat().st_size, "blake2b_512": actual_hash, "equals_the_hash_in_the_snarkjs_readme": True}


def make_the_circuit_input_for_one_real_signature_and_the_public_signals_that_the_model_expects(step_two_module: Any) -> Tuple[Dict[str, Any], List[str]]:
  """The same relation and the same independent Python model as step 2 (its functions are used as they are), for a fresh agent secret, a fresh software P-256 key and a fresh challenge."""
  agent_secret = step_two_module.pick_a_random_canonical_scalar()
  scope = 2026 * 10 ** 6 + 18
  challenge_text_octets = b"airs-zkpr level B step 3 challenge " + secrets.token_hex(16).encode("ascii")
  challenge_digest = hashlib.sha256(challenge_text_octets).digest()
  digest_limbs = step_two_module.split_integer_into_little_endian_limbs(int.from_bytes(challenge_digest, "big"))
  key_x, key_y, signature_r, signature_s = step_two_module.make_a_software_p256_key_and_sign_a_digest(challenge_digest)
  leaf = step_two_module.work_out_the_leaf_with_the_python_model(agent_secret, key_x, key_y)
  nickname = step_two_module.compute_scoped_nickname(scope, agent_secret)
  other_leaves = [step_two_module.poseidon_hash_of_field_elements([step_two_module.LABEL_OF_THE_HARDWARE_ENTRY, 1000 + position, 2000 + position]) for position in range(5)]
  tree = step_two_module.PoseidonMerkleTreeWithFixedDepth(step_two_module.TREE_DEPTH, other_leaves[:3] + [leaf] + other_leaves[3:])
  path = tree.authentication_path_for_leaf_index(3)

  def limbs_as_text(value: int) -> List[str]:
    return [str(limb) for limb in step_two_module.split_integer_into_little_endian_limbs(value)]

  circuit_input = {
    "scope": str(scope), "challenge_digest_limbs": [str(limb) for limb in digest_limbs], "secret": str(agent_secret),
    "hardware_public_key_limbs": [limbs_as_text(key_x), limbs_as_text(key_y)], "signature_r_limbs": limbs_as_text(signature_r), "signature_s_limbs": limbs_as_text(signature_s),
    "sibling_hashes": [str(value) for value in path.sibling_hashes_from_leaf_level_upwards], "leaf_index_bits": [str(value) for value in path.leaf_index_bits_from_leaf_level_upwards]}
  expected_public_signals = [str(value) for value in [tree.root, nickname, scope] + digest_limbs]
  return circuit_input, expected_public_signals


def verify_the_proof_with_the_pure_python_verifier_and_show_that_each_public_signal_is_bound(
    verification_key: Dict[str, Any], proof: Dict[str, Any], public_signals: List[str]) -> Dict[str, Any]:
  from py_ecc.bn128 import curve_order  # the order of the BN254 scalar field: a public signal changed by one is taken modulo it
  engine = PurePythonGroth16ProofVerifierUsingPyEcc()
  started_at = time.monotonic()
  genuine_outcome = engine.verify_groth16_proof_given_in_snarkjs_json_form(verification_key, proof, public_signals)
  seconds_for_one_verification = time.monotonic() - started_at
  if not genuine_outcome.proof_is_valid_for_this_verification_key_and_these_public_signals:
    raise AssertionError(f"the pure-Python verifier refused the genuine proof: {genuine_outcome.reason_for_rejection_or_none_when_valid}")
  print(f"[stage 5] the pure-Python verifier accepts the genuine proof in {seconds_for_one_verification:.2f} s", flush=True)
  signals_whose_change_by_one_was_refused: List[int] = []
  for position in range(len(public_signals)):
    changed_signals = list(public_signals)
    changed_signals[position] = str((int(changed_signals[position]) + 1) % curve_order)
    changed_outcome = engine.verify_groth16_proof_given_in_snarkjs_json_form(verification_key, proof, changed_signals)
    if changed_outcome.proof_is_valid_for_this_verification_key_and_these_public_signals:
      raise AssertionError(f"the pure-Python verifier ACCEPTED the proof with public signal number {position} changed by one")
    signals_whose_change_by_one_was_refused.append(position)
  print(f"[stage 5] changing any one of the {len(signals_whose_change_by_one_was_refused)} public signals by one makes the pure-Python verifier refuse the proof", flush=True)
  return {"pure_python_verification_seconds": round(seconds_for_one_verification, 2), "public_signals_whose_change_by_one_was_refused": signals_whose_change_by_one_was_refused}


def main() -> None:
  DIRECTORY_FOR_THE_OUTPUT_OF_THIS_STEP.mkdir(parents=True, exist_ok=True)
  records = load_the_records_of_the_finished_stages()
  path_of_the_r1cs_file = DIRECTORY_OF_THE_COMPILED_CIRCUIT / f"{NAME_OF_THE_CIRCUIT}.r1cs"
  path_of_the_wasm_file = DIRECTORY_OF_THE_COMPILED_CIRCUIT / f"{NAME_OF_THE_CIRCUIT}_js" / f"{NAME_OF_THE_CIRCUIT}.wasm"
  for required_path in (path_of_the_r1cs_file, path_of_the_wasm_file, PATH_OF_THE_POWERS_OF_TAU_FILE):
    if not required_path.exists():
      raise AssertionError(f"{required_path} is missing: run step 2 (it compiles the circuit at --O2) and prepare build/ptau/powersOfTau28_hez_final_21.ptau (DECISIONS F50) first")

  if "stage_0_powers_of_tau_hash" not in records:
    keep_the_record_of_a_finished_stage(records, "stage_0_powers_of_tau_hash", check_the_powers_of_tau_file_against_the_hash_that_the_snarkjs_readme_publishes())

  path_of_the_first_zkey = DIRECTORY_FOR_THE_OUTPUT_OF_THIS_STEP / "level_b_0000.zkey"
  path_of_the_final_zkey = DIRECTORY_FOR_THE_OUTPUT_OF_THIS_STEP / "level_b_dev_only.zkey"
  path_of_the_verification_key = DIRECTORY_FOR_THE_OUTPUT_OF_THIS_STEP / "level_b_verification_key.json"
  if "stage_1_setup" not in records or not path_of_the_first_zkey.exists() and not path_of_the_final_zkey.exists():
    temporary_path_of_the_first_zkey = path_of_the_first_zkey.with_suffix(".zkey.part")
    record = run_one_snarkjs_stage_under_guardrails_and_measure_it(
      "stage_1_setup", ["groth16", "setup", str(path_of_the_r1cs_file), str(PATH_OF_THE_POWERS_OF_TAU_FILE), str(temporary_path_of_the_first_zkey)], True)
    temporary_path_of_the_first_zkey.rename(path_of_the_first_zkey)
    record["output_bytes"] = path_of_the_first_zkey.stat().st_size
    keep_the_record_of_a_finished_stage(records, "stage_1_setup", record)

  if "stage_2_contribution" not in records or not path_of_the_final_zkey.exists():
    temporary_path_of_the_final_zkey = path_of_the_final_zkey.with_suffix(".zkey.part")
    record = run_one_snarkjs_stage_under_guardrails_and_measure_it(
      "stage_2_contribution", ["zkey", "contribute", str(path_of_the_first_zkey), str(temporary_path_of_the_final_zkey),
                               f"--name={toolchain.NAME_OF_THE_ONE_LOCAL_DEVELOPMENT_PHASE_2_CONTRIBUTION}", f"-e={secrets.token_hex(32)}"], True,
      "one local phase-2 contribution with throwaway entropy (DEVELOPMENT ONLY)")
    temporary_path_of_the_final_zkey.rename(path_of_the_final_zkey)
    record["output_bytes"] = path_of_the_final_zkey.stat().st_size
    keep_the_record_of_a_finished_stage(records, "stage_2_contribution", record)
  if "stage_2b_verification_key" not in records or not path_of_the_verification_key.exists():
    record = run_one_snarkjs_stage_under_guardrails_and_measure_it(
      "stage_2b_verification_key", ["zkey", "export", "verificationkey", str(path_of_the_final_zkey), str(path_of_the_verification_key)], False)
    record["output_bytes"] = path_of_the_verification_key.stat().st_size
    keep_the_record_of_a_finished_stage(records, "stage_2b_verification_key", record)
  verification_key = json.loads(path_of_the_verification_key.read_text(encoding="utf-8"))
  if verification_key.get("nPublic") != NUMBER_OF_PUBLIC_SIGNALS:
    raise AssertionError(f"the verification key has nPublic = {verification_key.get('nPublic')}, expected {NUMBER_OF_PUBLIC_SIGNALS}")

  path_of_the_circuit_input = DIRECTORY_FOR_THE_OUTPUT_OF_THIS_STEP / "circuit_input_with_a_test_secret_and_a_test_signature.json"
  path_of_the_expected_public_signals = DIRECTORY_FOR_THE_OUTPUT_OF_THIS_STEP / "public_signals_that_the_independent_python_model_expects.json"
  path_of_the_witness = DIRECTORY_FOR_THE_OUTPUT_OF_THIS_STEP / "witness.wtns"
  if "stage_3_witness" not in records or not path_of_the_witness.exists():
    step_two_module = load_the_step_two_script_as_a_module()
    circuit_input, expected_public_signals = make_the_circuit_input_for_one_real_signature_and_the_public_signals_that_the_model_expects(step_two_module)
    path_of_the_circuit_input.write_text(json.dumps(circuit_input), encoding="utf-8")
    path_of_the_circuit_input.chmod(0o600)
    path_of_the_expected_public_signals.write_text(json.dumps(expected_public_signals), encoding="utf-8")
    temporary_path_of_the_witness = path_of_the_witness.with_suffix(".wtns.part")
    record = run_one_snarkjs_stage_under_guardrails_and_measure_it(
      "stage_3_witness", ["wtns", "calculate", str(path_of_the_wasm_file), str(path_of_the_circuit_input), str(temporary_path_of_the_witness)], True)
    temporary_path_of_the_witness.rename(path_of_the_witness)
    record["output_bytes"] = path_of_the_witness.stat().st_size
    keep_the_record_of_a_finished_stage(records, "stage_3_witness", record)

  path_of_the_proof = DIRECTORY_FOR_THE_OUTPUT_OF_THIS_STEP / "proof.json"
  path_of_the_public_signals = DIRECTORY_FOR_THE_OUTPUT_OF_THIS_STEP / "public_signals.json"
  if "stage_4_proof" not in records or not path_of_the_proof.exists() or not path_of_the_public_signals.exists():
    temporary_path_of_the_proof = path_of_the_proof.with_suffix(".json.part")
    temporary_path_of_the_public_signals = path_of_the_public_signals.with_suffix(".json.part")
    record = run_one_snarkjs_stage_under_guardrails_and_measure_it(
      "stage_4_proof", ["groth16", "prove", str(path_of_the_final_zkey), str(path_of_the_witness), str(temporary_path_of_the_proof), str(temporary_path_of_the_public_signals)], True)
    temporary_path_of_the_proof.rename(path_of_the_proof)
    temporary_path_of_the_public_signals.rename(path_of_the_public_signals)
    record["output_bytes_of_the_proof_file"] = path_of_the_proof.stat().st_size
    keep_the_record_of_a_finished_stage(records, "stage_4_proof", record)

  public_signals = json.loads(path_of_the_public_signals.read_text(encoding="utf-8"))
  expected_public_signals_from_the_model = json.loads(path_of_the_expected_public_signals.read_text(encoding="utf-8"))
  if public_signals != expected_public_signals_from_the_model:
    raise AssertionError("the public signals of the real proof differ from the independent Python model's: the circuit and the model disagree")
  print("[stage 4] the nine public signals of the real proof equal the independent Python model's (list_root, nickname, scope, six digest limbs)", flush=True)

  proof = json.loads(path_of_the_proof.read_text(encoding="utf-8"))
  if "stage_5_snarkjs_verification" not in records:
    verification = toolchain.verify_with_snarkjs(path_of_the_verification_key, path_of_the_public_signals, path_of_the_proof, "p6_1_step3_level_b")
    if not verification["verdict_is_valid"]:
      raise AssertionError(f"snarkjs does not accept the proof: {verification['raw_text_tail']}")
    print(f"[stage 5] snarkjs verifies the proof in {verification['verify_wall_seconds']:.1f} s", flush=True)
    keep_the_record_of_a_finished_stage(records, "stage_5_snarkjs_verification", {"verify_wall_seconds": round(verification["verify_wall_seconds"], 1)})
  pure_python_record = verify_the_proof_with_the_pure_python_verifier_and_show_that_each_public_signal_is_bound(verification_key, proof, public_signals)
  keep_the_record_of_a_finished_stage(records, "stage_5_pure_python_verification", pure_python_record)

  circuit_information = {
    "constraint_count_reported_by_step_2_evidence": json.loads((PROJECT_ROOT / "evidence" / "prototype_p6_1_level_b_scoped_nickname_with_hardware_key.json").read_text(encoding="utf-8"))["circuit"]["constraint_count"]}
  toolchain.write_evidence_json("prototype_p6_1_level_b_real_proof_setup_prove_verify", {
    "what_this_shows": "ONE real Groth16 proof for the Level B circuit (R1 scoped nickname + hardware key, a REAL ECDSA P-256 signature by a software key over the SHA-256 digest of the challenge), "
                       "its development-only setup, and its verification by snarkjs and by the library's pure-Python verifier; the nine public signals equal the independent Python model",
    "what_it_does_not_show": "a TPM or a YubiKey signing (that needs the rog machine and the user), a trusted setup that is a ceremony (it is development only), the RSA-2048 key, any other circuit size, "
                             "or the time on a quiet machine (this machine is shared)",
    "circuit": circuit_information, "number_of_public_signals": NUMBER_OF_PUBLIC_SIGNALS, "stage_records": records,
    "sizes_in_bytes": {"final_zkey": path_of_the_final_zkey.stat().st_size, "verification_key": path_of_the_verification_key.stat().st_size, "proof_file": path_of_the_proof.stat().st_size,
                       "witness": path_of_the_witness.stat().st_size, "r1cs": path_of_the_r1cs_file.stat().st_size, "wasm": path_of_the_wasm_file.stat().st_size},
    "powers_of_tau_file": "powersOfTau28_hez_final_21.ptau (BLAKE2b-512 equal to the snarkjs README's)"})
  print("=== ALL P-6.1 STEP 3 STAGES PASSED: a real Level B proof was made and verified ===", flush=True)


if __name__ == "__main__":
  main()
