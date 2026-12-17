"""Phase -1 gate P-1.5 R1-SIZE CIRCUIT COST AND TIME -- the real R1 relation at list depth 16 and 20, measured end to end.
RUN PRECONDITIONS: `npm install` done; project virtualenv python (.venv312/bin/python); public powers of tau 2^13 in build/ptau
(downloaded and prepared by this gate through the dev toolchain on first run; network needed only then).

Case: R1 = prove "I hold a secret whose entry is on this signed list; this is my nickname for this scope; bound to this challenge".
Circuit: circuits/shared/airs_scoped_nickname_from_list_membership.circom (the real relation with the real labels and the range check
secret < l, generated constants from spec/). Proof system: Groth16 on BN254 through snarkjs (the Phase A engine).

Checks -- GATED vs REPORTED:
  1. constraints: REPORTED for --O1 (default) and --O2 at depth 16 and 20; GATED: --O2 is smaller than --O1 (the reason we prefer it).
  2. functional parity: GATED -- for one seeded valid input per depth, the witness outputs of the O1 build, the O2 build and our Python
     (list_root, nickname) are all equal: the optimisation level does not change what the circuit computes.
  3. proof: GATED -- depth 20 (O2): snarkjs proves and verifies; the public signals equal [list_root, nickname, scope, challenge]
     computed by our Python; our pure-Python verifier accepts the proof; depth 16 likewise.
  4. time and memory: GATED -- depth-20 prove wall-clock below 120 s (tolerance: an interactive agent request; origin PHASE_GATES P-1.5).
     REPORTED -- compile, setup, witness, prove, verify seconds; zkey size; peak resident memory.
  5. circuit rejections: GATED -- witness generation FAILS for: secret 0; secret l; secret l + 5 (same public key as 5, the hazard of P-1.3);
     secret 2^253; a path index bit of 2; a path index bit of p - 1. And a path with a wrong sibling yields a list_root different from the
     genuine root (the circuit outputs the root, it does not assert it; the verifier compares it with trusted roots). A control with the
     canonical secret 5 is accepted, which also shows that "secret l + 5" (same public key as 5) is rejected for being non-canonical.
     NOTE: these rejections are made by the compiled witness calculator (source semantics). Soundness of the compiled constraint system
     itself (what a malicious prover with a hand-made witness can do) is tested separately by gate C2.x (R1CS wire-binding probe).

Artifact: evidence/phase_m1_5_r1_size_circuit_cost_and_time.json
Approximate runtime: 3 minutes.
"""
import json
import random
import sys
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
from airs_zero_knowledge_privacy_recipes.proving.groth16_proof_verifier_in_pure_python_using_py_ecc import (  # noqa: E402
  PurePythonGroth16ProofVerifierUsingPyEcc)

RANDOM_SEED = 20261215
NUMBER_OF_LIST_ENTRIES = 100
POWERS_OF_TAU_EXPONENT_FOR_O2_CIRCUITS = 13
MAXIMUM_ACCEPTABLE_DEPTH_20_PROVE_WALL_SECONDS = 120.0
L = BABY_JUBJUB_PRIME_SUBGROUP_ORDER_L
P = BN254_SCALAR_FIELD_PRIME


def print_check_banner(check_index, check_count, description):
  print(f"[{check_index}/{check_count}] {description} ...")


def build_circuit_input_for_one_prover(tree_depth, random_generator):
  secrets_of_all_entries = [random_generator.randrange(1, L) for _ in range(NUMBER_OF_LIST_ENTRIES)]
  entries = [compute_list_entry_from_public_key_point(derive_public_key_point_from_canonical_secret_scalar(secret)) for secret in secrets_of_all_entries]
  tree = PoseidonMerkleTreeWithFixedDepth(tree_depth, entries)
  prover_position = random_generator.randrange(NUMBER_OF_LIST_ENTRIES)
  secret = secrets_of_all_entries[prover_position]
  path = tree.authentication_path_for_leaf_index(prover_position)
  scope = random_generator.randrange(P)
  challenge = random_generator.randrange(P)
  circuit_input = {
    "scope": str(scope), "challenge": str(challenge), "secret": str(secret),
    "sibling_hashes": [str(value) for value in path.sibling_hashes_from_leaf_level_upwards],
    "leaf_index_bits": [str(bit) for bit in path.leaf_index_bits_from_leaf_level_upwards]}
  expected_public_signals = [str(tree.root), str(compute_scoped_nickname(scope, secret)), str(scope), str(challenge)]
  return circuit_input, expected_public_signals, tree


def main():
  print("=== Phase -1 R1-SIZE CIRCUIT COST AND TIME test ===")
  check_count = 5
  random_generator = random.Random(RANDOM_SEED)
  working_directory = toolchain.BUILD_DIRECTORY / "p1_5"
  verifier = PurePythonGroth16ProofVerifierUsingPyEcc()
  measurements = {}

  print_check_banner(1, check_count, "constraint counts at O1 and O2")
  compiled = {}
  for depth in (16, 20):
    for optimisation_name, flags in (("O1", []), ("O2", ["--O2"])):
      label = f"depth{depth}_{optimisation_name}"
      compiled[(depth, optimisation_name)] = toolchain.compile_circuit_with_circom2(
        PROJECT_ROOT / "prototypes" / "p1_5_r1_size_circuit" / f"r1_scoped_nickname_tree_depth_{depth}.circom",
        working_directory / label, label, extra_circom_flags=flags)
      print(f"      depth {depth} {optimisation_name}: {compiled[(depth, optimisation_name)]['constraint_count']} constraints, "
            f"compile {compiled[(depth, optimisation_name)]['compile_wall_seconds']:.1f} s, "
            f"peak memory {compiled[(depth, optimisation_name)]['compile_peak_rss_megabytes']} MB")
    if not (compiled[(depth, "O2")]["constraint_count"] < compiled[(depth, "O1")]["constraint_count"]):
      raise AssertionError(f"O2 is not smaller than O1 at depth {depth}")
  print("      PASS")

  print_check_banner(2, check_count, "O1 build, O2 build and Python compute identical outputs")
  inputs_by_depth = {}
  for depth in (16, 20):
    circuit_input, expected_public_signals, tree = build_circuit_input_for_one_prover(depth, random_generator)
    inputs_by_depth[depth] = (circuit_input, expected_public_signals, tree)
    outputs_by_build = {}
    for optimisation_name in ("O1", "O2"):
      reply = toolchain.run_node_oracle_command(
        {"command": "circuit_witness_prefix", "wasm_path": compiled[(depth, optimisation_name)]["wasm_path"], "prefix_length": 3,
         "inputs": [circuit_input]}, f"oracle_witness_r1_{depth}_{optimisation_name}")
      result = reply["results"][0]
      if not result["ok"]:
        raise AssertionError(f"witness generation failed for a valid input (depth {depth}, {optimisation_name}): {result['error']}")
      outputs_by_build[optimisation_name] = result["witness_prefix"][1:3]
    print(f"      depth {depth}: O1 {outputs_by_build['O1'] == expected_public_signals[:2]}, O2 {outputs_by_build['O2'] == expected_public_signals[:2]}")
    if not (outputs_by_build["O1"] == expected_public_signals[:2] and outputs_by_build["O2"] == expected_public_signals[:2]):
      raise AssertionError(f"outputs differ at depth {depth}: O1 {outputs_by_build['O1']} O2 {outputs_by_build['O2']} python {expected_public_signals[:2]}")
  print("      PASS")

  print_check_banner(3, check_count, "prove and verify (O2 builds): snarkjs, then our Python verifier")
  ptau = toolchain.ensure_prepared_public_powers_of_tau(POWERS_OF_TAU_EXPONENT_FOR_O2_CIRCUITS)
  for depth in (16, 20):
    circuit_input, expected_public_signals, _ = inputs_by_depth[depth]
    label = f"depth{depth}_O2"
    setup = toolchain.groth16_development_setup(Path(compiled[(depth, "O2")]["r1cs_path"]), Path(ptau["prepared_file"]), working_directory / label, label)
    input_path = working_directory / label / "input.json"
    input_path.write_text(json.dumps(circuit_input))
    proved = toolchain.prove_with_snarkjs_and_return_measurements(
      Path(compiled[(depth, "O2")]["wasm_path"]), Path(setup["zkey_path"]), input_path, working_directory / label, label)
    snarkjs_verdict = toolchain.verify_with_snarkjs(Path(setup["verification_key_path"]), Path(proved["public_signals_path"]), Path(proved["proof_path"]), label)
    public_signals = json.load(open(proved["public_signals_path"]))
    verification_key = json.load(open(setup["verification_key_path"]))
    proof = json.load(open(proved["proof_path"]))
    started = time.perf_counter()
    ours = verifier.verify_groth16_proof_given_in_snarkjs_json_form(verification_key, proof, public_signals)
    python_verify_seconds = time.perf_counter() - started
    print(f"      depth {depth}: snarkjs verdict {snarkjs_verdict['verdict_is_valid']}; our verifier "
          f"{ours.proof_is_valid_for_this_verification_key_and_these_public_signals} ({python_verify_seconds:.2f} s); "
          f"public signals equal Python's: {public_signals == expected_public_signals}")
    if not (snarkjs_verdict["verdict_is_valid"] is True):
      raise AssertionError(f"snarkjs rejected the depth-{depth} proof: {snarkjs_verdict['raw_text_tail']}")
    if not (ours.proof_is_valid_for_this_verification_key_and_these_public_signals is True):
      raise AssertionError(f"our verifier rejected the depth-{depth} proof: {ours.reason_for_rejection_or_none_when_valid}")
    if not (public_signals == expected_public_signals):
      raise AssertionError(f"public signals differ at depth {depth}: {public_signals} vs {expected_public_signals}")
    measurements[f"depth_{depth}_O2"] = {
      "constraints": compiled[(depth, "O2")]["constraint_count"], "wires": compiled[(depth, "O2")]["wire_count"], "compile_seconds": compiled[(depth, "O2")]["compile_wall_seconds"],
      "setup_seconds": setup["setup_wall_seconds"], "setup_peak_memory_megabytes": setup["setup_peak_rss_megabytes"], "zkey_bytes": setup["zkey_bytes"],
      "witness_seconds": proved["witness_wall_seconds"], "prove_wall_seconds": proved["prove_wall_seconds"], "prove_cpu_seconds": proved["prove_cpu_seconds"],
      "prove_peak_memory_megabytes": proved["prove_peak_rss_megabytes"], "snarkjs_verify_seconds": snarkjs_verdict["verify_wall_seconds"],
      "python_verify_seconds": python_verify_seconds}
  print("      PASS")

  print_check_banner(4, check_count, "time and memory")
  for name, measured in measurements.items():
    print(f"      {name}: {measured['constraints']} constraints; setup {measured['setup_seconds']:.1f} s; zkey {measured['zkey_bytes'] / 1e6:.1f} MB; "
          f"witness {measured['witness_seconds']:.2f} s; prove {measured['prove_wall_seconds']:.1f} s wall / {measured['prove_cpu_seconds']:.1f} s cpu; "
          f"prove memory {measured['prove_peak_memory_megabytes']} MB; snarkjs verify {measured['snarkjs_verify_seconds']:.2f} s; python verify {measured['python_verify_seconds']:.2f} s")
  depth_20_prove_seconds = measurements["depth_20_O2"]["prove_wall_seconds"]
  if not (depth_20_prove_seconds < MAXIMUM_ACCEPTABLE_DEPTH_20_PROVE_WALL_SECONDS):
    raise AssertionError(f"depth-20 prove took {depth_20_prove_seconds:.1f} s, above the {MAXIMUM_ACCEPTABLE_DEPTH_20_PROVE_WALL_SECONDS} s tolerance")
  print("      PASS")

  print_check_banner(5, check_count, "the circuit rejects non-canonical secrets and non-boolean index bits; a wrong sibling changes the root")
  circuit_input, expected_public_signals, tree = inputs_by_depth[20]
  genuine_secret = int(circuit_input["secret"])
  bad_cases = {
    "secret 0": dict(circuit_input, secret="0"),
    "secret l": dict(circuit_input, secret=str(L)),
    "secret l + 5": dict(circuit_input, secret=str(L + 5)),
    "secret 2^253": dict(circuit_input, secret=str(1 << 253)),
    "index bit 2": dict(circuit_input, leaf_index_bits=["2"] + circuit_input["leaf_index_bits"][1:]),
    "index bit p - 1": dict(circuit_input, leaf_index_bits=[str(P - 1)] + circuit_input["leaf_index_bits"][1:]),
  }
  wrong_sibling_input = dict(circuit_input, sibling_hashes=[str((int(circuit_input["sibling_hashes"][0]) + 1) % P)] + circuit_input["sibling_hashes"][1:])
  reply = toolchain.run_node_oracle_command(
    {"command": "circuit_witness_prefix", "wasm_path": compiled[(20, "O2")]["wasm_path"], "prefix_length": 3,
     "inputs": list(bad_cases.values()) + [wrong_sibling_input, dict(circuit_input, secret="5")]}, "oracle_witness_r1_negative")
  results = reply["results"]
  rejected_flags = {}
  for (name, _), result in zip(bad_cases.items(), results):
    rejected_flags[name] = (not result["ok"])
    print(f"      {name}: witness generation {'FAILED (rejected, as required)' if not result['ok'] else 'SUCCEEDED (BAD)'}")
  wrong_sibling_result = results[len(bad_cases)]
  root_changed = wrong_sibling_result["ok"] and wrong_sibling_result["witness_prefix"][1] != expected_public_signals[0]
  print(f"      wrong sibling: witness succeeds and list_root differs from the genuine root: {root_changed}")
  secret_five_result = results[len(bad_cases) + 1]
  print(f"      (control) secret 5 with a path that is not its own: witness generation {'succeeds' if secret_five_result['ok'] else 'fails'} "
        f"-- secret 5 is canonical so it is accepted; only its root will not match any list")
  if not (all(rejected_flags.values()) and root_changed and secret_five_result["ok"]):
    raise AssertionError(f"circuit rejection checks failed: {rejected_flags}, root_changed={root_changed}, canonical secret 5 accepted={secret_five_result['ok']}")
  print("      PASS")

  artifact_path = toolchain.write_evidence_json("phase_m1_5_r1_size_circuit_cost_and_time", {
    "constraints_by_depth_and_optimisation": {f"depth_{d}_{o}": compiled[(d, o)]["constraint_count"] for (d, o) in compiled},
    "o2_measurements": measurements, "powers_of_tau_exponent": POWERS_OF_TAU_EXPONENT_FOR_O2_CIRCUITS,
    "powers_of_tau_prepared_sha256": ptau["prepared_sha256"], "powers_of_tau_raw_blake2b_512": ptau["raw_blake2b_512"],
    "powers_of_tau_source_url": ptau["source_url"], "rejections": rejected_flags, "list_entries_in_test_tree": NUMBER_OF_LIST_ENTRIES,
    "random_seed": RANDOM_SEED, "setup_is_development_only": True})
  if not (artifact_path.is_file() and artifact_path.stat().st_size > 0):
    raise AssertionError(f"evidence artifact missing or empty: {artifact_path}")
  print(f"      wrote {artifact_path}")
  print()
  print("=== ALL PHASE -1 R1-SIZE CIRCUIT CHECKS PASS ===")


if __name__ == "__main__":
  main()
