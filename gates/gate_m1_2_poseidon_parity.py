"""Phase -1 gate P-1.2 POSEIDON PARITY test -- our independent Python Poseidon equals circomlibjs and the compiled circomlib circuit.
RUN PRECONDITIONS: `npm install` done; project virtualenv python (.venv312/bin/python); no PYTHONPATH needed (the gate inserts
python/ and tools/ itself). Network is NOT needed (the powers of tau are not used here).

Case: the hash H of the recipes. Single source of truth for the parameters: spec/poseidon_bn254_parameters.json (and the
constants file it names), read by the code under test; the oracle reads its own copy inside circomlibjs.

Checks, in order -- GATED vs REPORTED:
  1. oracle self-consistency: GATED -- circomlibjs's three Poseidon builds (wasm, reference, optimized) agree on every vector
     (0 disagreements), otherwise the oracle itself is not trustworthy (methodology 08: measure the oracle first).
  2. parity with circomlibjs: GATED -- our Python Poseidon equals circomlibjs on 2000 seeded random vectors covering input
     counts 1..16 (125 per count): 0 mismatches. Tolerance 0 because the field arithmetic is exact.
  3. parity with the compiled circuit: GATED -- our Python Poseidon equals the witness output of the compiled circomlib
     Poseidon circuit for input counts 1, 2, 3, 5, 6 (100 vectors each): 0 mismatches.
  4. known answers: REPORTED -- the first vectors with the values the oracle returned (so a reader can compare by eye).
  5. refusal of non-canonical input: GATED -- input >= p, a negative input, 0 inputs and 17 inputs are refused (negative controls).
  6. speed: REPORTED -- microseconds per hash by input count (informs the Python publisher cost; not gated).
  7. negative control of this gate: GATED -- with one round constant of our Poseidon corrupted in memory the comparison with the
     oracle MUST report a mismatch (proves the comparison in check 2 is able to fail), then the constant is restored.

Artifact: evidence/phase_m1_2_poseidon_parity.json
Approximate runtime: 60 s (five circuit compiles dominate).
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
from airs_zero_knowledge_privacy_recipes.core.bn254_field_and_baby_jubjub_constants import BN254_SCALAR_FIELD_PRIME  # noqa: E402
import airs_zero_knowledge_privacy_recipes.core.poseidon_hash_over_bn254_scalar_field as poseidon_module  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.poseidon_hash_over_bn254_scalar_field import poseidon_hash_of_field_elements  # noqa: E402

RANDOM_SEED = 20261215
VECTORS_PER_INPUT_COUNT_FOR_LIBRARY_PARITY = 125
VECTORS_PER_INPUT_COUNT_FOR_CIRCUIT_PARITY = 100
INPUT_COUNTS_COMPILED_AS_CIRCUITS = (1, 2, 3, 5, 6)


def print_check_banner(check_index, check_count, description):
  print(f"[{check_index}/{check_count}] {description} ...")


def make_seeded_vectors(random_generator, input_count, how_many):
  boundary_values = [0, 1, 2, BN254_SCALAR_FIELD_PRIME - 1, BN254_SCALAR_FIELD_PRIME - 2, (1 << 248), (1 << 253) - 1]
  vectors = []
  for index in range(how_many):
    vector = []
    for position in range(input_count):
      choice = random_generator.random()
      if choice < 0.15:
        vector.append(random_generator.choice(boundary_values))
      elif choice < 0.30:
        vector.append(random_generator.randrange(0, 1 << 32))
      else:
        vector.append(random_generator.randrange(0, BN254_SCALAR_FIELD_PRIME))
    vectors.append(vector)
  return vectors


def main():
  print("=== Phase -1 POSEIDON PARITY test ===")
  check_count = 7
  random_generator = random.Random(RANDOM_SEED)

  print_check_banner(1, check_count, "oracle self-consistency (circomlibjs wasm vs reference vs optimized)")
  vectors_by_input_count = {
    count: make_seeded_vectors(random_generator, count, VECTORS_PER_INPUT_COUNT_FOR_LIBRARY_PARITY) for count in range(1, 17)}
  flat_vectors = [vector for count in range(1, 17) for vector in vectors_by_input_count[count]]
  oracle_reply = toolchain.run_node_oracle_command(
    {"command": "poseidon_three_implementations", "vectors": [[str(value) for value in vector] for vector in flat_vectors]},
    "oracle_poseidon")
  oracle_disagreements = sum(
    1 for index in range(len(flat_vectors))
    if not (oracle_reply["wasm"][index] == oracle_reply["reference"][index] == oracle_reply["optimized"][index]))
  print(f"      vectors: {len(flat_vectors)}; oracle internal disagreements: {oracle_disagreements}")
  if not (oracle_disagreements == 0):
    raise AssertionError(f"circomlibjs implementations disagree on {oracle_disagreements} vectors: the oracle is not trustworthy")
  print("      PASS")

  print_check_banner(2, check_count, "Python Poseidon vs circomlibjs on 2000 seeded vectors (input counts 1..16)")
  mismatches_against_oracle = 0
  seconds_per_hash_by_count = {}
  cursor = 0
  for count in range(1, 17):
    started = time.perf_counter()
    for vector in vectors_by_input_count[count]:
      ours = poseidon_hash_of_field_elements(vector)
      if not (str(ours) == oracle_reply["wasm"][cursor]):
        mismatches_against_oracle += 1
      cursor += 1
    seconds_per_hash_by_count[count] = (time.perf_counter() - started) / len(vectors_by_input_count[count])
  print(f"      compared {cursor} vectors; mismatches: {mismatches_against_oracle}")
  if not (mismatches_against_oracle == 0):
    raise AssertionError(f"{mismatches_against_oracle} of {cursor} vectors differ between our Poseidon and circomlibjs")
  print("      PASS")

  print_check_banner(3, check_count, "Python Poseidon vs the compiled circomlib circuit (input counts 1, 2, 3, 5, 6)")
  mismatches_against_circuit = 0
  circuit_vectors_compared = 0
  constraint_counts = {}
  for count in INPUT_COUNTS_COMPILED_AS_CIRCUITS:
    source_path = PROJECT_ROOT / "prototypes" / "p1_2_p1_3_primitives" / f"poseidon_with_{count}_inputs.circom"
    compiled = toolchain.compile_circuit_with_circom2(source_path, toolchain.BUILD_DIRECTORY / "p1_2", f"poseidon{count}")
    constraint_counts[count] = compiled["constraint_count"]
    circuit_vectors = vectors_by_input_count[count][:VECTORS_PER_INPUT_COUNT_FOR_CIRCUIT_PARITY]
    witness_reply = toolchain.run_node_oracle_command(
      {"command": "circuit_witness_prefix", "wasm_path": compiled["wasm_path"], "prefix_length": 2,
       "inputs": [{"inputs_to_hash": [str(value) for value in vector]} for vector in circuit_vectors]},
      f"oracle_witness_poseidon{count}")
    for vector, result in zip(circuit_vectors, witness_reply["results"]):
      circuit_vectors_compared += 1
      if not (result["ok"] and result["witness_prefix"][1] == str(poseidon_hash_of_field_elements(vector))):
        mismatches_against_circuit += 1
    print(f"      input count {count}: constraints {compiled['constraint_count']}, vectors {len(circuit_vectors)}")
  print(f"      compared {circuit_vectors_compared} circuit witnesses; mismatches: {mismatches_against_circuit}")
  if not (mismatches_against_circuit == 0):
    raise AssertionError(f"{mismatches_against_circuit} of {circuit_vectors_compared} circuit witnesses differ from our Poseidon")
  print("      PASS")

  print_check_banner(4, check_count, "known answers as returned by the oracle (reported)")
  for vector in ([1, 2], [1, 2, 3], [1, 2, 3, 4], [0]):
    reply = toolchain.run_node_oracle_command({"command": "poseidon_three_implementations", "vectors": [[str(v) for v in vector]]}, "oracle_known")
    print(f"      poseidon({vector}) oracle={reply['wasm'][0]} ours={poseidon_hash_of_field_elements(vector)}")

  print_check_banner(5, check_count, "non-canonical or wrongly sized input is refused (negative controls)")
  refused = {"input equal to p": False, "negative input": False, "zero inputs": False, "seventeen inputs": False}
  for name, bad_input in (("input equal to p", [BN254_SCALAR_FIELD_PRIME]), ("negative input", [-1]),
                          ("zero inputs", []), ("seventeen inputs", [0] * 17)):
    try:
      poseidon_hash_of_field_elements(bad_input)
    except (ValueError, TypeError):
      refused[name] = True
  print(f"      refused: {refused}")
  if not (all(refused.values())):
    raise AssertionError(f"some invalid inputs were not refused: {refused}")
  print("      PASS")

  print_check_banner(6, check_count, "speed (reported, not gated)")
  for count in (1, 2, 3, 5, 16):
    print(f"      {count} inputs: {seconds_per_hash_by_count[count] * 1e6:.0f} microseconds per hash (pure Python)")

  print_check_banner(7, check_count, "negative control: a corrupted round constant must be detected by the comparison")
  poseidon_module._load_constants_once()
  constants_for_two_inputs = poseidon_module._cached_round_constants_by_state_width_minus_two[1]
  original_first_constant = constants_for_two_inputs[0]
  expected_from_oracle = toolchain.run_node_oracle_command(
    {"command": "poseidon_three_implementations", "vectors": [["1", "2"]]}, "oracle_negative_control")["wasm"][0]
  constants_for_two_inputs[0] = (original_first_constant + 1) % BN254_SCALAR_FIELD_PRIME
  try:
    value_with_corrupted_constant = str(poseidon_hash_of_field_elements([1, 2]))
  finally:
    constants_for_two_inputs[0] = original_first_constant
  value_after_restoring_constant = str(poseidon_hash_of_field_elements([1, 2]))
  print(f"      corrupted result differs from oracle: {value_with_corrupted_constant != expected_from_oracle}; "
        f"restored result equals oracle: {value_after_restoring_constant == expected_from_oracle}")
  if not (value_with_corrupted_constant != expected_from_oracle and value_after_restoring_constant == expected_from_oracle):
    raise AssertionError("negative control failed: the comparison cannot tell a corrupted constant from the genuine one")
  print("      PASS")

  artifact_path = toolchain.write_evidence_json("phase_m1_2_poseidon_parity", {
    "vectors_compared_with_circomlibjs": cursor, "mismatches_with_circomlibjs": mismatches_against_oracle,
    "oracle_internal_disagreements": oracle_disagreements, "circuit_witnesses_compared": circuit_vectors_compared,
    "mismatches_with_circuit": mismatches_against_circuit, "constraint_counts_by_input_count_at_default_O1": constraint_counts,
    "python_seconds_per_hash_by_input_count": {str(k): v for k, v in seconds_per_hash_by_count.items()}, "negative_control_corrupted_constant_detected": True, "random_seed": RANDOM_SEED})
  if not (artifact_path.is_file() and artifact_path.stat().st_size > 0):
    raise AssertionError(f"evidence artifact missing or empty: {artifact_path}")
  print(f"      wrote {artifact_path}")
  print()
  print("=== ALL PHASE -1 POSEIDON PARITY CHECKS PASS ===")


if __name__ == "__main__":
  main()
