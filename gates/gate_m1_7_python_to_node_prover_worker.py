"""Phase -1 gate P-1.7 PYTHON -> NODE PROVER WORKER -- the Python reference implementation proves through a local Node.js snarkjs worker.
RUN PRECONDITIONS: `npm install` done; project virtualenv python (.venv312/bin/python); public powers of tau 2^13 prepared in build/ptau
(this gate prepares it itself if missing; network needed only then).

Case: private inputs (the agent's secret and its Merkle path) must reach the prover without touching the command line, the
environment, or the disk, and every failure must be an understandable error that does not repeat private values.
Component under test: python/airs_zero_knowledge_privacy_recipes/proving/groth16_prover_through_a_local_node_snarkjs_worker.py and its
worker script node_worker/groth16_prover_worker_for_python.mjs (the worker's own input contract is exercised directly for malformed requests,
because the Python client can only produce well-formed ones).

Checks -- GATED vs REPORTED:
  1. proof: GATED -- the real R1 circuit (list depth 20) proven through the worker is accepted by BOTH snarkjs and our pure-Python verifier,
     and the public signals equal Python's independent computation.
  2. no leakage while the worker runs: GATED -- the worker process was observed at least 3 times in /proc while proving, and none of the
     observed command lines or environment blocks contains the secret or the first Merkle siblings (decimal or hexadecimal); the worker's
     working directory and its TMPDIR stay empty (it writes no file there). REPORTED -- how many observations were made.
  3. clear errors, quickly, with no private value echoed (each case must finish within 30 s):
       a missing Node.js executable; a malformed request (truncated JSON containing the secret) sent straight to the worker; a request lacking a
       field; a missing circuit file; a witness the circuit refuses (secret = l); a worker timeout (the worker is killed and no process of it that this gate started remains; the scan for leftover
       workers looks only at the descendants of this gate, because other jobs on the machine may run the same worker, and it is shown to find a stand-in that this gate started and to ignore one that it did not).
  4. the same checks hold for the exception text that the Python client raises (searched for the secret, its hexadecimal form and any run of 8+ digits).

Artifact: evidence/phase_m1_7_python_to_node_prover_worker.json
Approximate runtime: 90 seconds.
"""
import json
import os
import random
import re
import signal
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "python"))
sys.path.insert(0, str(PROJECT_ROOT / "tools"))
import dev_toolchain as toolchain  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.baby_jubjub_embedded_curve_arithmetic import derive_public_key_point_from_canonical_secret_scalar  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.bn254_field_and_baby_jubjub_constants import (  # noqa: E402
  BABY_JUBJUB_PRIME_SUBGROUP_ORDER_L, BN254_SCALAR_FIELD_PRIME)
from airs_zero_knowledge_privacy_recipes.core.hash_uses_with_domain_separation_labels import (  # noqa: E402
  compute_list_entry_from_public_key_point, compute_scoped_nickname)
from airs_zero_knowledge_privacy_recipes.core.poseidon_merkle_tree_with_fixed_depth import PoseidonMerkleTreeWithFixedDepth  # noqa: E402
from airs_zero_knowledge_privacy_recipes.proving.groth16_prover_through_a_local_node_snarkjs_worker import (  # noqa: E402
  NodeSnarkjsGroth16ProverWorkerClient, WORKER_SCRIPT_PATH)
from airs_zero_knowledge_privacy_recipes.proving.groth16_proof_verifier_in_pure_python_using_py_ecc import (  # noqa: E402
  PurePythonGroth16ProofVerifierUsingPyEcc)
from airs_zero_knowledge_privacy_recipes.proving.proof_engine_interfaces import (  # noqa: E402
  CircuitArtifactPaths, ProofGenerationRefused, ProverEngineUnavailable)

RANDOM_SEED = 20261215
L = BABY_JUBJUB_PRIME_SUBGROUP_ORDER_L
P = BN254_SCALAR_FIELD_PRIME
MAXIMUM_SECONDS_FOR_AN_ERROR_TO_BE_REPORTED = 30.0


def print_check_banner(check_index, check_count, description):
  print(f"[{check_index}/{check_count}] {description} ...")


def list_child_process_ids_of_this_process():
  child_ids = []
  own_pid = os.getpid()
  try:
    for task_id in os.listdir(f"/proc/{own_pid}/task"):
      try:
        with open(f"/proc/{own_pid}/task/{task_id}/children") as children_file:
          child_ids += [int(text) for text in children_file.read().split()]
      except OSError:
        continue
  except OSError:
    pass
  return child_ids


def watch_worker_processes_until_stopped(stop_event, observations):
  while not stop_event.is_set():
    for child_id in list_child_process_ids_of_this_process():
      try:
        with open(f"/proc/{child_id}/cmdline", "rb") as cmdline_file:
          command_line_bytes = cmdline_file.read()
        if b"groth16_prover_worker_for_python.mjs" not in command_line_bytes:
          continue
        with open(f"/proc/{child_id}/environ", "rb") as environment_file:
          environment_bytes = environment_file.read()
        observations.append((child_id, command_line_bytes, environment_bytes))
      except OSError:
        continue
    time.sleep(0.02)


def list_worker_process_ids_still_alive():
  """The processes that run the worker script AND descend from THIS process. The scan used to look at every process of the machine, so this gate failed (2026-12-17, regression run of milestone 5:
  eight worker processes, none of them this gate's) whenever another job ran the same worker at the same time, as the other gates and the mutation runs of that queue do. What this gate claims is only
  that the workers that IT started do not remain after a timeout. The parent of every process is field 4 of /proc/<pid>/stat (after the last ')' of the command name)."""
  parent_process_id_by_process_id = {}
  worker_process_ids = []
  for entry in os.listdir("/proc"):
    if entry.isdigit():
      try:
        with open(f"/proc/{entry}/stat", "rb") as stat_file:
          stat_text = stat_file.read().decode("utf-8", "replace")
        parent_process_id_by_process_id[int(entry)] = int(stat_text[stat_text.rindex(")") + 2:].split()[1])
        with open(f"/proc/{entry}/cmdline", "rb") as cmdline_file:
          if b"groth16_prover_worker_for_python.mjs" in cmdline_file.read():
            worker_process_ids.append(int(entry))
      except (OSError, ValueError):
        continue
  own_process_id = os.getpid()
  alive = []
  for worker_process_id in worker_process_ids:
    ancestor_process_id = parent_process_id_by_process_id.get(worker_process_id)
    number_of_steps_up_the_tree = 0
    while ancestor_process_id is not None and ancestor_process_id > 1 and number_of_steps_up_the_tree < 64:
      if ancestor_process_id == own_process_id:
        alive.append(worker_process_id)
        break
      ancestor_process_id = parent_process_id_by_process_id.get(ancestor_process_id)
      number_of_steps_up_the_tree += 1
  return alive


def find_process_ids_whose_command_line_contains(marker_text):
  found = []
  for entry in os.listdir("/proc"):
    if entry.isdigit() and int(entry) != os.getpid():
      try:
        with open(f"/proc/{entry}/cmdline", "rb") as cmdline_file:
          if marker_text.encode() in cmdline_file.read():
            found.append(int(entry))
      except OSError:
        continue
  return found


def show_that_the_scan_for_leftover_workers_finds_a_descendant_and_ignores_a_stranger():
  """Returns what is wrong with the scan (an empty list when it does what its text says). Added with the restriction of the scan to the descendants of this process: a stand-in (a process that does nothing
  for a minute and whose command line names the worker script) that THIS process started must be found, and the same kind of stand-in that does not descend from this process (a shell starts it in the
  background and exits, so it is adopted by another process) must not be."""
  problems = []
  worker_script_name = "groth16_prover_worker_for_python.mjs"
  marker_of_the_descendant = f"descendant-{random.SystemRandom().getrandbits(64):016x}"
  marker_of_the_stranger = f"stranger-{random.SystemRandom().getrandbits(64):016x}"
  standin_arguments = ["-c", "import time; time.sleep(60)", worker_script_name]
  descendant = subprocess.Popen([sys.executable] + standin_arguments + [marker_of_the_descendant])
  subprocess.run(["sh", "-c", '"$0" "$@" & exit 0', sys.executable] + standin_arguments + [marker_of_the_stranger], check=True)
  process_ids_of_the_stranger = []
  for _ in range(200):
    process_ids_of_the_stranger = find_process_ids_whose_command_line_contains(marker_of_the_stranger)
    if process_ids_of_the_stranger:
      break
    time.sleep(0.05)
  try:
    process_ids_found_by_the_scan = list_worker_process_ids_still_alive()
    if descendant.pid not in process_ids_found_by_the_scan:
      problems.append("the scan did not find a stand-in that this process started")
    if not process_ids_of_the_stranger:
      problems.append("the stand-in of the stranger could not be found by its marker, so the control did not run")
    elif any(process_id in process_ids_found_by_the_scan for process_id in process_ids_of_the_stranger):
      problems.append("the scan found a stand-in that does not descend from this process")
  finally:
    descendant.kill()
    descendant.wait()
    for process_id in process_ids_of_the_stranger:
      try:
        os.kill(process_id, signal.SIGKILL)
      except OSError:
        pass
  return problems


def sensitive_text_forms(value):
  return [str(value), format(value, "x"), format(value, "X")]


def main():
  print("=== Phase -1 PYTHON -> NODE PROVER WORKER test ===")
  check_count = 4
  random_generator = random.Random(RANDOM_SEED)
  working_directory = toolchain.BUILD_DIRECTORY / "p1_7"
  working_directory.mkdir(parents=True, exist_ok=True)
  verifier = PurePythonGroth16ProofVerifierUsingPyEcc()
  node_preload_arguments = ["--import", str(toolchain.THREAD_CAP_PRELOAD_SCRIPT)]
  thread_cap_environment = {"AZPR_MAX_WORKER_THREADS": "6"}

  # -- fixtures: the real R1 circuit at depth 20, dev-only setup, one valid input
  ptau = toolchain.ensure_prepared_public_powers_of_tau(13)
  compiled = toolchain.compile_circuit_with_circom2(
    PROJECT_ROOT / "prototypes" / "p1_5_r1_size_circuit" / "r1_scoped_nickname_tree_depth_20.circom", working_directory / "r1_depth20", "r1depth20",
    extra_circom_flags=["--O2"])
  setup = toolchain.groth16_development_setup(Path(compiled["r1cs_path"]), Path(ptau["prepared_file"]), working_directory / "r1_depth20", "r1depth20")
  secrets_of_entries = [random_generator.randrange(1, L) for _ in range(30)]
  entries = [compute_list_entry_from_public_key_point(derive_public_key_point_from_canonical_secret_scalar(s)) for s in secrets_of_entries]
  tree = PoseidonMerkleTreeWithFixedDepth(20, entries)
  secret = secrets_of_entries[11]
  path = tree.authentication_path_for_leaf_index(11)
  scope, challenge = random_generator.randrange(P), random_generator.randrange(P)
  valid_input = {"scope": str(scope), "challenge": str(challenge), "secret": str(secret),
                 "sibling_hashes": [str(v) for v in path.sibling_hashes_from_leaf_level_upwards],
                 "leaf_index_bits": [str(b) for b in path.leaf_index_bits_from_leaf_level_upwards]}
  expected_public_signals = [str(tree.root), str(compute_scoped_nickname(scope, secret)), str(scope), str(challenge)]
  artifact_paths = CircuitArtifactPaths(compiled["wasm_path"], setup["zkey_path"])
  verification_key = json.load(open(setup["verification_key_path"]))
  sensitive_values = [secret] + [int(v) for v in path.sibling_hashes_from_leaf_level_upwards[:3]]
  sensitive_texts = [text for value in sensitive_values for text in sensitive_text_forms(value)]

  print_check_banner(1, check_count, "proof through the worker is accepted by snarkjs and by our Python verifier")
  empty_working_directory = Path(tempfile.mkdtemp(prefix="azpr_worker_cwd_"))
  empty_temporary_directory = Path(tempfile.mkdtemp(prefix="azpr_worker_tmp_"))
  client = NodeSnarkjsGroth16ProverWorkerClient(
    extra_node_arguments=node_preload_arguments, extra_environment_variables=dict(thread_cap_environment, TMPDIR=str(empty_temporary_directory)),
    working_directory=empty_working_directory)
  stop_event = threading.Event()
  observations = []
  watcher = threading.Thread(target=watch_worker_processes_until_stopped, args=(stop_event, observations), daemon=True)
  watcher.start()
  started = time.perf_counter()
  proof_and_signals = client.generate_groth16_proof_from_circuit_input(artifact_paths, valid_input)
  prove_seconds = time.perf_counter() - started
  stop_event.set()
  watcher.join(timeout=5)
  proof_path = working_directory / "proof_from_worker.json"
  public_path = working_directory / "public_from_worker.json"
  proof_path.write_text(json.dumps(proof_and_signals.proof_in_snarkjs_json_form))
  public_path.write_text(json.dumps(list(proof_and_signals.public_signals_as_decimal_strings)))
  snarkjs_verdict = toolchain.verify_with_snarkjs(Path(setup["verification_key_path"]), public_path, proof_path, "worker_proof")
  ours = verifier.verify_groth16_proof_given_in_snarkjs_json_form(
    verification_key, proof_and_signals.proof_in_snarkjs_json_form, proof_and_signals.public_signals_as_decimal_strings)
  signals_equal = list(proof_and_signals.public_signals_as_decimal_strings) == expected_public_signals
  print(f"      worker proof took {prove_seconds:.2f} s end to end; snarkjs verdict {snarkjs_verdict['verdict_is_valid']}; "
        f"our verifier {ours.proof_is_valid_for_this_verification_key_and_these_public_signals}; public signals equal Python's: {signals_equal}")
  if not (snarkjs_verdict["verdict_is_valid"] is True and ours.proof_is_valid_for_this_verification_key_and_these_public_signals is True and signals_equal):
    raise AssertionError("worker proof not accepted by both verifiers or public signals differ")
  print("      PASS")

  print_check_banner(2, check_count, "no private value on the worker's command line, in its environment, or in files it could write")
  leaked_in_observations = []
  for child_id, command_line_bytes, environment_bytes in observations:
    command_line_text = command_line_bytes.decode("utf-8", "replace")
    environment_text = environment_bytes.decode("utf-8", "replace")
    for sensitive_text in sensitive_texts:
      if sensitive_text in command_line_text:
        leaked_in_observations.append(("cmdline", child_id))
      if sensitive_text in environment_text:
        leaked_in_observations.append(("environ", child_id))
  files_left_in_worker_directories = sorted(os.listdir(empty_working_directory)) + sorted(os.listdir(empty_temporary_directory))
  print(f"      observations of the running worker in /proc: {len(observations)}; leaks found: {leaked_in_observations}; "
        f"files left in the worker's working directory and TMPDIR: {files_left_in_worker_directories}")
  if not (len(observations) >= 3 and leaked_in_observations == [] and files_left_in_worker_directories == []):
    raise AssertionError("too few observations, a private value was visible to /proc, or the worker left files behind")
  print("      PASS")

  print_check_banner(3, check_count, "clear errors without echoing private values")
  error_reports = {}

  def run_error_case(case_name, action):
    case_started = time.perf_counter()
    try:
      action()
      return case_name, None, time.perf_counter() - case_started
    except (ProverEngineUnavailable, ProofGenerationRefused) as error:
      return case_name, error, time.perf_counter() - case_started

  def direct_worker_call(raw_request_bytes):
    completed = subprocess.run(
      [client.node_executable, str(WORKER_SCRIPT_PATH)], input=raw_request_bytes, capture_output=True, timeout=60)
    return completed.returncode, completed.stdout.decode("utf-8", "replace"), completed.stderr.decode("utf-8", "replace")

  results = []
  results.append(run_error_case("missing Node.js executable", lambda: NodeSnarkjsGroth16ProverWorkerClient(
    node_executable="/nonexistent/path/to/node").generate_groth16_proof_from_circuit_input(artifact_paths, valid_input)))
  results.append(run_error_case("circuit file missing", lambda: client.generate_groth16_proof_from_circuit_input(
    CircuitArtifactPaths(str(working_directory / "does_not_exist.wasm"), setup["zkey_path"]), valid_input)))
  results.append(run_error_case("witness refused (secret = l)", lambda: client.generate_groth16_proof_from_circuit_input(
    artifact_paths, dict(valid_input, secret=str(L)))))
  results.append(run_error_case("input signal missing (no secret)", lambda: client.generate_groth16_proof_from_circuit_input(
    artifact_paths, {key: value for key, value in valid_input.items() if key != "secret"})))
  timeout_client = NodeSnarkjsGroth16ProverWorkerClient(
    timeout_seconds=0.4, extra_node_arguments=node_preload_arguments, extra_environment_variables=thread_cap_environment)
  results.append(run_error_case("worker timeout", lambda: timeout_client.generate_groth16_proof_from_circuit_input(artifact_paths, valid_input)))
  time.sleep(1.0)
  worker_processes_left_after_timeout = list_worker_process_ids_still_alive()

  failures = []
  for case_name, error, seconds in results:
    text = "" if error is None else f"{type(error).__name__}: {error}"
    leaked = any(sensitive_text in text for sensitive_text in sensitive_texts) or re.search(r"[0-9]{8,}", text) is not None
    kind = getattr(error, "error_kind", type(error).__name__ if error is not None else "NO ERROR")
    print(f"      {case_name}: {kind} in {seconds:.1f} s; message: {text[:150]}")
    error_reports[case_name] = {"error_kind": kind, "seconds": seconds, "message_prefix": text[:150]}
    if error is None or leaked or seconds > MAXIMUM_SECONDS_FOR_AN_ERROR_TO_BE_REPORTED or not text:
      failures.append(case_name)

  truncated_json_with_secret = ('{"snarkjs_package_directory": "x", "circuit_input": {"secret": "' + str(secret)).encode("utf-8")
  for case_name, raw_request in (("malformed JSON sent to the worker", truncated_json_with_secret),
                                 ("request lacking a field sent to the worker", json.dumps({"circuit_input": {"secret": str(secret)}}).encode("utf-8"))):
    case_started = time.perf_counter()
    exit_code, standard_output, standard_error = direct_worker_call(raw_request)
    seconds = time.perf_counter() - case_started
    combined = standard_output + standard_error
    leaked = any(sensitive_text in combined for sensitive_text in sensitive_texts)
    try:
      reply = json.loads(standard_output)
    except ValueError:
      reply = {}
    print(f"      {case_name}: exit code {exit_code}, kind {reply.get('error_kind')}, in {seconds:.1f} s; message: {str(reply.get('error_message'))[:100]}; "
          f"stderr bytes: {len(standard_error)}")
    error_reports[case_name] = {"exit_code": exit_code, "error_kind": reply.get("error_kind"), "stderr_bytes": len(standard_error), "seconds": seconds}
    if not (exit_code == 2 and reply.get("ok") is False and not leaked and standard_error == "" and seconds < MAXIMUM_SECONDS_FOR_AN_ERROR_TO_BE_REPORTED):
      failures.append(case_name)
  print(f"      worker processes of this gate still alive after the timeout case: {worker_processes_left_after_timeout}")
  problems_of_the_scan_for_leftover_workers = show_that_the_scan_for_leftover_workers_finds_a_descendant_and_ignores_a_stranger()
  print(f"      the scan for leftover workers finds a stand-in that this gate started and ignores one that it did not start; problems: {problems_of_the_scan_for_leftover_workers}")
  if not (failures == [] and worker_processes_left_after_timeout == [] and problems_of_the_scan_for_leftover_workers == []):
    raise AssertionError(f"error-handling failures: {failures}; processes left: {worker_processes_left_after_timeout}; problems of the scan: {problems_of_the_scan_for_leftover_workers}")
  print("      PASS")

  print_check_banner(4, check_count, "kinds of the error cases are the intended ones")
  expected_kinds = {"missing Node.js executable": "ProverEngineUnavailable", "circuit file missing": "circuit_file_not_found",
                    "witness refused (secret = l)": "witness_calculation_failed", "input signal missing (no secret)": "witness_calculation_failed",
                    "worker timeout": "worker_timed_out", "malformed JSON sent to the worker": "request_not_valid_json",
                    "request lacking a field sent to the worker": "request_missing_field"}
  wrong_kinds = {name: (error_reports[name]["error_kind"], wanted) for name, wanted in expected_kinds.items() if error_reports[name]["error_kind"] != wanted}
  print(f"      cases with an unexpected kind: {wrong_kinds}")
  if not (wrong_kinds == {}):
    raise AssertionError(f"unexpected error kinds (found, wanted): {wrong_kinds}")
  print("      PASS")

  artifact_path = toolchain.write_evidence_json("phase_m1_7_python_to_node_prover_worker", {
    "worker_proof_end_to_end_seconds": prove_seconds, "proc_observations_of_the_running_worker": len(observations),
    "error_cases": error_reports, "leaks_found": leaked_in_observations, "random_seed": RANDOM_SEED})
  if not (artifact_path.is_file() and artifact_path.stat().st_size > 0):
    raise AssertionError(f"evidence artifact missing or empty: {artifact_path}")
  print(f"      wrote {artifact_path}")
  print()
  print("=== ALL PHASE -1 PYTHON -> NODE PROVER WORKER CHECKS PASS ===")


if __name__ == "__main__":
  main()
