"""Phase -1 gate P-1.6 R8 MARKS-SUM CAPACITY -- the real R8 relation (complete marks list) at 16, 64 and 256 marks.
RUN PRECONDITIONS: `npm install` done; project virtualenv python (.venv312/bin/python); prepared public powers of tau for the exponents
the circuits need (2^15 for 16 marks, 2^17 for 64, 2^18 for 256); the gate prepares missing ones itself (slow: tens of minutes for
2^17 and 2^18) -- `tools/prepare_powers_of_tau_in_background.py 15 17 18` can do it ahead of time. Network only for first downloads.

Case: R8 invisible reputation. The prover proves its marks (those of trusted issuers, matched by H(scope_m, secret, challenge_m) =
ticket_m) add up to less than refuse_at, over the COMPLETE marks list (the tree root is recomputed from all leaves, so no mark can be left out).
Circuit: circuits/shared/airs_invisible_reputation_marks_sum.circom. Fixed here: list depth 20, 8 trusted-issuer slots, weights below 2^8.

Checks -- GATED vs REPORTED:
  1. compile (--O2) at 16, 64, 256 marks: GATED -- 256 compiles; REPORTED -- constraints, constraints per mark (slope between capacities),
     compile seconds and memory, the powers-of-tau exponent needed.
  2. semantics (witness calculator, all three capacities): GATED --
       total + 1 as refuse_at is accepted and its outputs equal Python's; refuse_at = total is refused (pins the total exactly: it equals
       Python's independent count, which excludes the untrusted issuer's mark and every other agent's marks); refuse_at = 0 refused;
       refuse_at out of range refused; the evasion attempts "set a counted mark's weight to 0", "change its scope", "change its challenge",
       "change its issuer", "publish another marks_root" are all refused (the complete-list property); a mark whose weight is 2^8 is refused;
       a different list member holding none of these marks gets total 0 (accepted for refuse_at = 1, refused for refuse_at = 0).
  3. proof at 16 and 64 marks: GATED -- snarkjs proves and verifies; the public signals equal Python's; our pure-Python verifier accepts.
     At 256 marks the proof is attempted when the 2^18 powers of tau are prepared (REPORTED, not gated by P-1.6).
  4. time and memory: REPORTED -- setup, witness, prove (wall, cpu), verify, zkey size, memory, prove seconds per mark.

Artifact: evidence/phase_m1_6_r8_marks_sum_capacity.json
Approximate runtime: 10 minutes plus any powers-of-tau preparation.
"""
import json
import math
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
  compute_interaction_ticket, compute_list_entry_from_public_key_point, compute_reputation_mark_leaf)
from airs_zero_knowledge_privacy_recipes.core.poseidon_merkle_tree_with_fixed_depth import (  # noqa: E402
  PoseidonMerkleTreeWithFixedDepth, compute_merkle_root_from_leaf_and_authentication_path)
from airs_zero_knowledge_privacy_recipes.proving.groth16_proof_verifier_in_pure_python_using_py_ecc import (  # noqa: E402
  PurePythonGroth16ProofVerifierUsingPyEcc)

RANDOM_SEED = 20261215
LIST_TREE_DEPTH = 20
NUMBER_OF_ISSUER_SLOTS = 8
WEIGHT_BIT_COUNT = 8
NUMBER_OF_LIST_ENTRIES = 12
CAPACITIES = (16, 64, 256)
L = BABY_JUBJUB_PRIME_SUBGROUP_ORDER_L
P = BN254_SCALAR_FIELD_PRIME


def print_check_banner(check_index, check_count, description):
  print(f"[{check_index}/{check_count}] {description} ...")


def needed_powers_of_tau_exponent(constraint_count, public_signal_count):
  return max(12, math.ceil(math.log2(constraint_count + public_signal_count + 1)))


def compute_total_counted_in_python(marks, secret, trusted_issuers_with_padding):
  """Independent model of the relation: a mark counts if it is this secret's (ticket match) and its issuer fills a trusted slot."""
  total = 0
  for scope_m, challenge_m, ticket_m, issuer_m, weight_m in marks:
    if compute_interaction_ticket(scope_m, secret, challenge_m) == ticket_m and issuer_m in trusted_issuers_with_padding:
      total += weight_m
  return total


def build_instance(capacity, random_generator):
  marks_tree_depth = int(math.log2(capacity))
  secrets_of_list_members = [random_generator.randrange(1, L) for _ in range(NUMBER_OF_LIST_ENTRIES)]
  entries = [compute_list_entry_from_public_key_point(derive_public_key_point_from_canonical_secret_scalar(s)) for s in secrets_of_list_members]
  list_tree = PoseidonMerkleTreeWithFixedDepth(LIST_TREE_DEPTH, entries)
  prover_secret = secrets_of_list_members[3]
  bystander_secret = secrets_of_list_members[5]
  issuer_a, issuer_b, issuer_untrusted = [random_generator.randrange(1, 1 << 200) for _ in range(3)]
  trusted_issuers = [issuer_a, issuer_b] + [0] * (NUMBER_OF_ISSUER_SLOTS - 2)

  def mark_of(secret, issuer, weight):
    scope_m, challenge_m = random_generator.randrange(P), random_generator.randrange(P)
    return (scope_m, challenge_m, compute_interaction_ticket(scope_m, secret, challenge_m), issuer, weight)

  owned_marks = [mark_of(prover_secret, issuer_a, 5), mark_of(prover_secret, issuer_a, 7), mark_of(prover_secret, issuer_a, 11),
                 mark_of(prover_secret, issuer_b, 2), mark_of(prover_secret, issuer_untrusted, 100)]
  other_marks = [mark_of(random_generator.choice(secrets_of_list_members[6:] + [random_generator.randrange(1, L)]),
                         random_generator.choice([issuer_a, issuer_b, issuer_untrusted]), random_generator.randrange(1, 1 << WEIGHT_BIT_COUNT))
                 for _ in range(capacity // 2 - len(owned_marks))]
  marks = owned_marks + other_marks
  random_generator.shuffle(marks)
  padding_mark = (0, 0, 0, 0, 0)
  marks_with_padding = marks + [padding_mark] * (capacity - len(marks))
  marks_tree = PoseidonMerkleTreeWithFixedDepth(marks_tree_depth, [compute_reputation_mark_leaf(*mark) for mark in marks_with_padding])
  total_of_prover = compute_total_counted_in_python(marks_with_padding, prover_secret, trusted_issuers)
  total_of_bystander = compute_total_counted_in_python(marks_with_padding, bystander_secret, trusted_issuers)
  return {
    "capacity": capacity, "list_tree": list_tree, "marks_tree": marks_tree, "marks": marks_with_padding, "trusted_issuers": trusted_issuers,
    "prover_secret": prover_secret, "prover_list_index": 3, "bystander_secret": bystander_secret, "bystander_list_index": 5,
    "total_of_prover": total_of_prover, "total_of_bystander": total_of_bystander, "issuer_untrusted": issuer_untrusted,
    "scope": random_generator.randrange(P), "challenge": random_generator.randrange(P)}


def make_circuit_input(instance, secret, list_index, refuse_at, marks=None, marks_root=None):
  marks = instance["marks"] if marks is None else marks
  path = instance["list_tree"].authentication_path_for_leaf_index(list_index)
  return {
    "scope": str(instance["scope"]), "challenge": str(instance["challenge"]),
    "marks_root": str(instance["marks_tree"].root if marks_root is None else marks_root),
    "trusted_issuers": [str(value) for value in instance["trusted_issuers"]], "refuse_at": str(refuse_at), "secret": str(secret),
    "list_sibling_hashes": [str(value) for value in path.sibling_hashes_from_leaf_level_upwards],
    "list_leaf_index_bits": [str(bit) for bit in path.leaf_index_bits_from_leaf_level_upwards],
    "mark_scope": [str(m[0]) for m in marks], "mark_challenge": [str(m[1]) for m in marks], "mark_ticket": [str(m[2]) for m in marks],
    "mark_issuer": [str(m[3]) for m in marks], "mark_weight": [str(m[4]) for m in marks]}


def expected_public_signals(instance, secret, list_index, refuse_at):
  entry = compute_list_entry_from_public_key_point(derive_public_key_point_from_canonical_secret_scalar(secret))
  list_root = compute_merkle_root_from_leaf_and_authentication_path(entry, instance["list_tree"].authentication_path_for_leaf_index(list_index))
  ticket = compute_interaction_ticket(instance["scope"], secret, instance["challenge"])
  return ([str(list_root), str(ticket), str(instance["scope"]), str(instance["challenge"]), str(instance["marks_tree"].root)]
          + [str(value) for value in instance["trusted_issuers"]] + [str(refuse_at)])


def main():
  print("=== Phase -1 R8 MARKS-SUM CAPACITY test ===")
  check_count = 4
  random_generator = random.Random(RANDOM_SEED)
  working_directory = toolchain.BUILD_DIRECTORY / "p1_6"
  verifier = PurePythonGroth16ProofVerifierUsingPyEcc()
  public_signal_count = 2 + 2 + 1 + NUMBER_OF_ISSUER_SLOTS + 1

  print_check_banner(1, check_count, "compile at 16, 64 and 256 marks (--O2)")
  compiled = {}
  for capacity in CAPACITIES:
    label = f"cap{capacity}_O2"
    compiled[capacity] = toolchain.compile_circuit_with_circom2(
      PROJECT_ROOT / "prototypes" / "p1_6_r8_marks_sum_capacity" / f"r8_invisible_reputation_marks_capacity_{capacity}.circom",
      working_directory / label, label, extra_circom_flags=["--O2"])
    exponent = needed_powers_of_tau_exponent(compiled[capacity]["constraint_count"], public_signal_count)
    compiled[capacity]["powers_of_tau_exponent_needed"] = exponent
    print(f"      {capacity} marks: {compiled[capacity]['constraint_count']} constraints, compile {compiled[capacity]['compile_wall_seconds']:.1f} s, "
          f"peak memory {compiled[capacity]['compile_peak_rss_megabytes']} MB, powers of tau exponent needed {exponent}")
  slope_16_to_64 = (compiled[64]["constraint_count"] - compiled[16]["constraint_count"]) / (64 - 16)
  slope_64_to_256 = (compiled[256]["constraint_count"] - compiled[64]["constraint_count"]) / (256 - 64)
  print(f"      constraints per additional mark: {slope_16_to_64:.0f} (16 to 64), {slope_64_to_256:.0f} (64 to 256)")
  if not (compiled[16]["constraint_count"] < compiled[64]["constraint_count"] < compiled[256]["constraint_count"]):
    raise AssertionError("constraint counts do not grow with capacity")
  print("      PASS")

  print_check_banner(2, check_count, "semantics through the witness calculator (all capacities)")
  instances = {}
  semantic_results = {}
  for capacity in CAPACITIES:
    instance = build_instance(capacity, random_generator)
    instances[capacity] = instance
    total = instance["total_of_prover"]
    print(f"      {capacity} marks: Python's independent total for the prover = {total}; for a bystander = {instance['total_of_bystander']}")
    if not (total == 25):
      raise AssertionError(f"test construction error: expected the prover's counted total 5+7+11+2 = 25, Python says {total}")
    secret, index = instance["prover_secret"], instance["prover_list_index"]
    marks = instance["marks"]
    counted_positions = [position for position, mark in enumerate(marks)
                         if compute_total_counted_in_python([mark], secret, instance["trusted_issuers"]) > 0]
    if not (len(counted_positions) == 4):
      raise AssertionError(f"test construction error: expected 4 counted marks, found {len(counted_positions)}")
    heaviest_counted_position = max(counted_positions, key=lambda position: marks[position][4])
    first_counted_position = counted_positions[0]
    comparison_bit_count = WEIGHT_BIT_COUNT + int(math.log2(capacity)) + 1

    def with_mark_field(position, field_index, new_value):
      changed = list(marks)
      mark_as_list = list(changed[position])
      mark_as_list[field_index] = new_value
      changed[position] = tuple(mark_as_list)
      return changed

    mark_with_out_of_range_weight_marks = with_mark_field(first_counted_position, 4, 1 << WEIGHT_BIT_COUNT)
    mark_with_out_of_range_weight_tree = PoseidonMerkleTreeWithFixedDepth(
      int(math.log2(capacity)), [compute_reputation_mark_leaf(*mark) for mark in mark_with_out_of_range_weight_marks])
    cases = [
      ("accept: refuse_at = total + 1", make_circuit_input(instance, secret, index, total + 1), True),
      ("refuse: refuse_at = total", make_circuit_input(instance, secret, index, total), False),
      ("refuse: refuse_at = 0", make_circuit_input(instance, secret, index, 0), False),
      ("refuse: refuse_at out of range", make_circuit_input(instance, secret, index, 1 << comparison_bit_count), False),
      ("refuse: evasion by setting the heaviest counted mark's weight to 0",
       make_circuit_input(instance, secret, index, total + 1, marks=with_mark_field(heaviest_counted_position, 4, 0)), False),
      ("refuse: evasion by changing a counted mark's scope",
       make_circuit_input(instance, secret, index, total + 1, marks=with_mark_field(first_counted_position, 0, 12345)), False),
      ("refuse: evasion by changing a counted mark's challenge",
       make_circuit_input(instance, secret, index, total + 1, marks=with_mark_field(first_counted_position, 1, 12345)), False),
      ("refuse: evasion by changing a counted mark's issuer",
       make_circuit_input(instance, secret, index, total + 1, marks=with_mark_field(first_counted_position, 3, instance["issuer_untrusted"])), False),
      ("refuse: another marks_root published", make_circuit_input(instance, secret, index, total + 1, marks_root=instance["marks_tree"].root + 1), False),
      ("refuse: a mark with weight 2^8 (out of range) in the tree",
       make_circuit_input(instance, secret, index, total + 1000, marks=mark_with_out_of_range_weight_marks, marks_root=mark_with_out_of_range_weight_tree.root), False),
      ("accept: bystander (no marks) with refuse_at = 1",
       make_circuit_input(instance, instance["bystander_secret"], instance["bystander_list_index"], 1), True),
      ("refuse: bystander with refuse_at = 0",
       make_circuit_input(instance, instance["bystander_secret"], instance["bystander_list_index"], 0), False)]
    reply = toolchain.run_node_oracle_command(
      {"command": "circuit_witness_prefix", "wasm_path": compiled[capacity]["wasm_path"], "prefix_length": 3, "inputs": [case[1] for case in cases]},
      f"oracle_witness_r8_{capacity}", wall_clock_timeout_seconds=1800.0)
    failures = []
    for (name, _, should_succeed), result in zip(cases, reply["results"]):
      behaved = result["ok"] == should_succeed
      print(f"        {'ok ' if behaved else 'BAD'} {name}: witness {'succeeded' if result['ok'] else 'failed'}")
      if not behaved:
        failures.append(name)
    accept_result = reply["results"][0]
    expected = expected_public_signals(instance, secret, index, total + 1)[:2]
    if not (accept_result["ok"] and accept_result["witness_prefix"][1:3] == expected):
      failures.append("outputs of the accepted case differ from Python's")
    if not (failures == []):
      raise AssertionError(f"{capacity} marks: semantic failures: {failures}")
    semantic_results[capacity] = {name: result["ok"] for (name, _, _), result in zip(cases, reply["results"])}
  print("      PASS")

  print_check_banner(3, check_count, "prove and verify at 16 and 64 marks (and 256 when the 2^18 powers of tau are prepared)")
  measurements = {}
  for capacity in CAPACITIES:
    exponent = compiled[capacity]["powers_of_tau_exponent_needed"]
    prepared_path = toolchain.BUILD_DIRECTORY / "ptau" / f"ppot_0080_{exponent:02d}_prepared_for_phase2.ptau"
    if capacity == 256 and not prepared_path.exists():
      print(f"      {capacity} marks: proof NOT attempted (prepared powers of tau 2^{exponent} absent; P-1.6 requires only that 256 compiles)")
      continue
    ptau = toolchain.ensure_prepared_public_powers_of_tau(exponent)
    label = f"cap{capacity}_O2"
    instance = instances[capacity]
    circuit_input = make_circuit_input(instance, instance["prover_secret"], instance["prover_list_index"], instance["total_of_prover"] + 1)
    expected_signals = expected_public_signals(instance, instance["prover_secret"], instance["prover_list_index"], instance["total_of_prover"] + 1)
    setup = toolchain.groth16_development_setup(Path(compiled[capacity]["r1cs_path"]), Path(ptau["prepared_file"]), working_directory / label, label)
    input_path = working_directory / label / "input.json"
    input_path.write_text(json.dumps(circuit_input))
    proved = toolchain.prove_with_snarkjs_and_return_measurements(
      Path(compiled[capacity]["wasm_path"]), Path(setup["zkey_path"]), input_path, working_directory / label, label)
    snarkjs_verdict = toolchain.verify_with_snarkjs(Path(setup["verification_key_path"]), Path(proved["public_signals_path"]), Path(proved["proof_path"]), label)
    public_signals = json.load(open(proved["public_signals_path"]))
    started = time.perf_counter()
    ours = verifier.verify_groth16_proof_given_in_snarkjs_json_form(
      json.load(open(setup["verification_key_path"])), json.load(open(proved["proof_path"])), public_signals)
    python_verify_seconds = time.perf_counter() - started
    print(f"      {capacity} marks: snarkjs verdict {snarkjs_verdict['verdict_is_valid']}; ours "
          f"{ours.proof_is_valid_for_this_verification_key_and_these_public_signals} ({python_verify_seconds:.2f} s); public signals equal Python's: {public_signals == expected_signals}")
    if not (snarkjs_verdict["verdict_is_valid"] is True and ours.proof_is_valid_for_this_verification_key_and_these_public_signals is True
            and public_signals == expected_signals):
      raise AssertionError(f"{capacity} marks: proof not accepted by both verifiers or public signals differ: {snarkjs_verdict['raw_text_tail']} {ours}")
    measurements[capacity] = {
      "constraints": compiled[capacity]["constraint_count"], "powers_of_tau_exponent": exponent, "setup_seconds": setup["setup_wall_seconds"],
      "setup_peak_memory_megabytes": setup["setup_peak_rss_megabytes"], "zkey_bytes": setup["zkey_bytes"],
      "witness_seconds": proved["witness_wall_seconds"], "prove_wall_seconds": proved["prove_wall_seconds"], "prove_cpu_seconds": proved["prove_cpu_seconds"],
      "prove_peak_memory_megabytes": proved["prove_peak_rss_megabytes"], "snarkjs_verify_seconds": snarkjs_verdict["verify_wall_seconds"],
      "python_verify_seconds": python_verify_seconds}
  for required in (16, 64):
    if not (required in measurements):
      raise AssertionError(f"capacity {required} was not proved and verified")
  print("      PASS")

  print_check_banner(4, check_count, "time and memory (reported)")
  for capacity, measured in measurements.items():
    print(f"      {capacity} marks: setup {measured['setup_seconds']:.0f} s ({measured['setup_peak_memory_megabytes']} MB); zkey {measured['zkey_bytes'] / 1e6:.1f} MB; "
          f"witness {measured['witness_seconds']:.1f} s; prove {measured['prove_wall_seconds']:.1f} s wall / {measured['prove_cpu_seconds']:.0f} s cpu "
          f"({measured['prove_wall_seconds'] / capacity * 1000:.0f} ms per mark wall); prove memory {measured['prove_peak_memory_megabytes']} MB; "
          f"snarkjs verify {measured['snarkjs_verify_seconds']:.2f} s; python verify {measured['python_verify_seconds']:.2f} s")

  artifact_path = toolchain.write_evidence_json("phase_m1_6_r8_marks_sum_capacity", {
    "constraints_by_capacity": {str(c): compiled[c]["constraint_count"] for c in CAPACITIES},
    "wires_by_capacity": {str(c): compiled[c]["wire_count"] for c in CAPACITIES},
    "compile_seconds_by_capacity": {str(c): compiled[c]["compile_wall_seconds"] for c in CAPACITIES},
    "compile_peak_memory_megabytes_by_capacity": {str(c): compiled[c]["compile_peak_rss_megabytes"] for c in CAPACITIES},
    "powers_of_tau_exponent_needed_by_capacity": {str(c): compiled[c]["powers_of_tau_exponent_needed"] for c in CAPACITIES},
    "constraints_per_additional_mark_16_to_64": slope_16_to_64, "constraints_per_additional_mark_64_to_256": slope_64_to_256,
    "measurements_by_capacity": {str(c): m for c, m in measurements.items()},
    "semantic_case_results_by_capacity": {str(c): r for c, r in semantic_results.items()},
    "proof_attempted_at_256_marks": 256 in measurements,
    "fixed_parameters": {"list_tree_depth": LIST_TREE_DEPTH, "issuer_slots": NUMBER_OF_ISSUER_SLOTS, "weight_bits": WEIGHT_BIT_COUNT},
    "random_seed": RANDOM_SEED, "setup_is_development_only": True})
  if not (artifact_path.is_file() and artifact_path.stat().st_size > 0):
    raise AssertionError(f"evidence artifact missing or empty: {artifact_path}")
  print(f"      wrote {artifact_path}")
  print()
  print("=== ALL PHASE -1 R8 MARKS-SUM CAPACITY CHECKS PASS ===")


if __name__ == "__main__":
  main()
