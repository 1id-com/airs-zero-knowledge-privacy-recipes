"""Phase 2 gate C2.1 RELATION ORACLE -- the compiled R1 and R2 circuits compute exactly the relation of draft Appendix B, and a tampered relation line is caught.
RUN PRECONDITIONS: `npm ci` done; project virtualenv python (.venv312/bin/python); parameters built (`make parameters`: parameters/r1-... and parameters/r2-...). No network.

Case (PHASE_GATES C2.1, contract RC-13): an executable Python relation of Appendix B (entry = H(label, P(secret)), the path to list_root, nickname = H(label, scope, secret), the
challenge bound) equals the circuit's public outputs on 200 seeded valid cases; for EACH relation line a tampered case fails.

The relation is written IN THIS FILE (it folds the Merkle path itself, line by line); it uses only the hash primitives that gates C1.2 and M1.2 already tied to circomlibjs 0.1.7.
The circuit's outputs come from the compiled witness calculator that the library bundles (circom 2.1, --O2, circomlib 2.0.5 Poseidon), evaluated by snarkjs.

Checks -- GATED vs REPORTED:
  1. R1 valid cases: GATED -- 200 seeded cases (lists of 1 to 12 entries inside a depth-20 tree, every position, random scopes and challenges): the four public signals the circuit gives
     (list_root, nickname, scope, challenge) equal the relation's values, every time.
  2. R1 tampered cases: GATED -- for each of 6 relation lines (wrong entry, wrong sibling, wrong index bit, wrong nickname claimed, wrong scope used, wrong challenge claimed) 30 cases:
     the relation does NOT hold for the claimed values, the circuit's outputs differ from the claim in the expected signal, and they equal the relation computed on the tampered inputs.
  3. R2 valid and tampered cases: GATED -- 100 valid cases equal the relation (list_root, challenge); 4 relation lines x 20 tampered cases fail as above; R2 has 2 public signals, R1 has 4.
  4. the proof binds every public signal: GATED -- a real R1 proof verifies with its true public signals, and with ANY ONE of the four signals changed by one it does not verify.
  5. the relation oracle is itself checked: GATED -- its Merkle root equals the library tree's root on 20 samples (cross-method), and it refuses a claim that differs by one.
  6. negative controls: GATED -- a deliberately wrong claim is reported as failing, and flipping one signal of a circuit outcome is reported as a mismatch.

Artifact: evidence/phase_c2_1_relation_oracle.json
Approximate runtime: 1-2 minutes.
"""
import json
import random
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "python"))
sys.path.insert(0, str(PROJECT_ROOT / "tools"))
import dev_toolchain as toolchain  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.baby_jubjub_embedded_curve_arithmetic import derive_public_key_point_from_canonical_secret_scalar  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.bn254_field_and_baby_jubjub_constants import BABY_JUBJUB_PRIME_SUBGROUP_ORDER_L, BN254_SCALAR_FIELD_PRIME  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.hash_uses_with_domain_separation_labels import (compute_list_entry_from_public_key_point,  # noqa: E402
                                                                                              compute_merkle_tree_node_from_children, compute_scoped_nickname)
from airs_zero_knowledge_privacy_recipes.core.poseidon_merkle_tree_with_fixed_depth import PoseidonMerkleTreeWithFixedDepth  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.recipe_definitions_and_circuit_parameter_files import (get_recipe_definition, load_bundled_verification_key,  # noqa: E402
                                                                                                     locate_proving_artifact_paths)
from airs_zero_knowledge_privacy_recipes.proving.groth16_proof_verifier_in_pure_python_using_py_ecc import PurePythonGroth16ProofVerifierUsingPyEcc  # noqa: E402
from airs_zero_knowledge_privacy_recipes.proving.groth16_prover_through_a_local_node_snarkjs_worker import NodeSnarkjsGroth16ProverWorkerClient  # noqa: E402
from airs_zero_knowledge_privacy_recipes.proving.proof_engine_interfaces import CircuitArtifactPaths  # noqa: E402

RANDOM_SEED = 20261218
P = BN254_SCALAR_FIELD_PRIME
L = BABY_JUBJUB_PRIME_SUBGROUP_ORDER_L
TREE_DEPTH = 20
WITNESS_TOOL = PROJECT_ROOT / "tools" / "node_witness_batch_for_circuit_gates.mjs"


def print_check_banner(check_index, check_count, description):
  print(f"[{check_index}/{check_count}] {description} ...")


# ------------------------------------------------------------------------------------------------------------------ the relation of Appendix B, written out here
def compute_roots_of_empty_subtrees():
  roots = [0]
  for _ in range(TREE_DEPTH):
    roots.append(compute_merkle_tree_node_from_children(roots[-1], roots[-1]))
  return roots


EMPTY_SUBTREE_ROOTS = compute_roots_of_empty_subtrees()


def build_path_and_root_by_hand(leaves, leaf_index):
  """Written independently of the library's tree class: level by level, an absent right neighbour is the root of an empty subtree of that height."""
  level = list(leaves)
  siblings, bits = [], []
  position = leaf_index
  for height in range(TREE_DEPTH):
    sibling_position = position ^ 1
    siblings.append(level[sibling_position] if sibling_position < len(level) else EMPTY_SUBTREE_ROOTS[height])
    bits.append(position & 1)
    next_level = []
    for left in range(0, len(level), 2):
      right = level[left + 1] if left + 1 < len(level) else EMPTY_SUBTREE_ROOTS[height]
      next_level.append(compute_merkle_tree_node_from_children(level[left], right))
    level = next_level
    position >>= 1
  return siblings, bits, level[0]


def fold_path_to_root(leaf, siblings, bits):
  current = leaf
  for sibling, bit in zip(siblings, bits):
    current = compute_merkle_tree_node_from_children(sibling, current) if bit == 1 else compute_merkle_tree_node_from_children(current, sibling)
  return current


def relation_outputs_for_r1(secret, scope, challenge, siblings, bits):
  """The public signals of R1 in the circuit's order: list_root, nickname, scope, challenge."""
  entry = compute_list_entry_from_public_key_point(derive_public_key_point_from_canonical_secret_scalar(secret))
  return [fold_path_to_root(entry, siblings, bits), compute_scoped_nickname(scope, secret), scope, challenge]


def relation_outputs_for_r2(secret, challenge, siblings, bits):
  """The public signals of R2: list_root, challenge."""
  entry = compute_list_entry_from_public_key_point(derive_public_key_point_from_canonical_secret_scalar(secret))
  return [fold_path_to_root(entry, siblings, bits), challenge]


def relation_holds_for_claim(claimed_signals, computed_signals):
  return [int(value) for value in claimed_signals] == [int(value) for value in computed_signals]


# ------------------------------------------------------------------------------------------------------------------ cases
def make_valid_case(random_source):
  secret = random_source.randrange(1, L)
  leaf_count = random_source.randint(1, 12)
  position = random_source.randrange(leaf_count)
  leaves = [random_source.randrange(1, P) for _ in range(leaf_count)]
  leaves[position] = compute_list_entry_from_public_key_point(derive_public_key_point_from_canonical_secret_scalar(secret))
  siblings, bits, root = build_path_and_root_by_hand(leaves, position)
  return {"secret": secret, "scope": random_source.randrange(P), "challenge": random_source.randrange(1, P), "siblings": siblings, "bits": bits, "root": root,
          "leaves": leaves, "position": position}


def circuit_input_for_r1(case):
  return {"challenge": str(case["challenge"]), "secret": str(case["secret"]), "scope": str(case["scope"]), "sibling_hashes": [str(v) for v in case["siblings"]],
          "leaf_index_bits": [str(v) for v in case["bits"]]}


def circuit_input_for_r2(case):
  return {"challenge": str(case["challenge"]), "secret": str(case["secret"]), "sibling_hashes": [str(v) for v in case["siblings"]], "leaf_index_bits": [str(v) for v in case["bits"]]}


def run_witness_tool(wasm_path, number_of_public_signals, inputs):
  request = {"wasm_path": str(wasm_path), "number_of_public_signals": number_of_public_signals, "inputs": inputs}
  completed = subprocess.run(["node", str(WITNESS_TOOL)], input=json.dumps(request), capture_output=True, text=True, timeout=900, cwd=PROJECT_ROOT)
  if completed.returncode != 0:
    raise AssertionError(f"the witness tool failed: {completed.stderr[-500:]}")
  return json.loads(completed.stdout)["outcomes"]


def require_signals_equal(description, circuit_outcome, expected_signals):
  if circuit_outcome["ok"] is not True:
    raise AssertionError(f"{description}: the circuit refused an input that the relation accepts: {circuit_outcome}")
  if [int(value) for value in circuit_outcome["public_signals"]] != [int(value) for value in expected_signals]:
    raise AssertionError(f"{description}: circuit signals {circuit_outcome['public_signals']} differ from the relation {expected_signals}")


def tamper_r1_case(kind, case, random_source):
  """Returns (tampered case, index of the public signal that must differ from the claim). The claim is always the signals of the ORIGINAL (honest) case."""
  tampered = dict(case, siblings=list(case["siblings"]), bits=list(case["bits"]))
  if kind == "wrong_entry":
    tampered["secret"] = random_source.randrange(1, L)
    while tampered["secret"] == case["secret"]:
      tampered["secret"] = random_source.randrange(1, L)
    return tampered, [0, 1]
  if kind == "wrong_sibling":
    level = random_source.randrange(TREE_DEPTH)
    tampered["siblings"][level] = (case["siblings"][level] + 1) % P
    return tampered, [0]
  if kind == "wrong_index_bit":
    level = random_source.randrange(TREE_DEPTH)
    tampered["bits"][level] = 1 - case["bits"][level]
    return tampered, [0]
  if kind == "wrong_scope_used":
    tampered["scope"] = (case["scope"] + 1) % P
    return tampered, [1, 2]
  raise AssertionError(f"unknown tamper kind {kind}")


def main():
  check_count = 6
  random_source = random.Random(RANDOM_SEED)
  evidence: Dict[str, Any] = {"random_seed": RANDOM_SEED, "written_by_gate": "gate_c2_1_r1_and_r2_relation_oracle_against_the_circuits"}
  r1_definition = get_recipe_definition("scoped-nickname-presentation")
  r2_definition = get_recipe_definition("list-membership-property-proof")
  r1_wasm, r1_zkey = locate_proving_artifact_paths(r1_definition)
  r2_wasm, r2_zkey = locate_proving_artifact_paths(r2_definition)
  r1_verification_key = load_bundled_verification_key(r1_definition)
  r2_verification_key = load_bundled_verification_key(r2_definition)

  print_check_banner(1, check_count, "R1: 200 seeded valid cases -- the circuit's public signals equal the relation of Appendix B")
  started = time.monotonic()
  valid_cases = [make_valid_case(random_source) for _ in range(200)]
  outcomes = run_witness_tool(r1_wasm, 4, [circuit_input_for_r1(case) for case in valid_cases])
  for index, (case, outcome) in enumerate(zip(valid_cases, outcomes)):
    expected = relation_outputs_for_r1(case["secret"], case["scope"], case["challenge"], case["siblings"], case["bits"])
    if expected[0] != case["root"]:
      raise AssertionError(f"case {index}: the relation's root differs from the root of the path builder")
    require_signals_equal(f"R1 valid case {index}", outcome, expected)
  positions_used = sorted({case["position"] for case in valid_cases})
  print(f"      200 of 200 cases equal; list sizes {min(len(c['leaves']) for c in valid_cases)}..{max(len(c['leaves']) for c in valid_cases)}, leaf positions {positions_used}, "
        f"left and right children both present: {sorted({bit for c in valid_cases for bit in c['bits']})}; {time.monotonic() - started:.1f} s")
  evidence["r1_valid_cases_equal"] = 200
  print("      PASS")

  print_check_banner(2, check_count, "R1: six relation lines, each tampered 30 times -- the claim fails")
  tamper_counts = {}
  for kind in ("wrong_entry", "wrong_sibling", "wrong_index_bit", "wrong_nickname_claimed", "wrong_scope_used", "wrong_challenge_claimed"):
    base_cases = valid_cases[:30]
    inputs, claims, expected_differences, expected_computed = [], [], [], []
    for case in base_cases:
      honest_signals = relation_outputs_for_r1(case["secret"], case["scope"], case["challenge"], case["siblings"], case["bits"])
      if kind == "wrong_nickname_claimed":
        tampered, differing = case, [1]
        claim = list(honest_signals)
        claim[1] = (claim[1] + 1) % P
      elif kind == "wrong_challenge_claimed":
        tampered, differing = case, [3]
        claim = list(honest_signals)
        claim[3] = (claim[3] % (P - 1)) + 1
      else:
        tampered, differing = tamper_r1_case(kind, case, random_source)
        claim = list(honest_signals)
      inputs.append(circuit_input_for_r1(tampered))
      claims.append(claim)
      expected_differences.append(differing)
      expected_computed.append(relation_outputs_for_r1(tampered["secret"], tampered["scope"], tampered["challenge"], tampered["siblings"], tampered["bits"]))
    circuit_outcomes = run_witness_tool(r1_wasm, 4, inputs)
    for index, (claim, differing, computed, outcome) in enumerate(zip(claims, expected_differences, expected_computed, circuit_outcomes)):
      if relation_holds_for_claim(claim, computed):
        raise AssertionError(f"{kind} case {index}: the tampering did not change the relation's values (the case is vacuous)")
      require_signals_equal(f"{kind} case {index} (circuit equals the relation on the tampered inputs)", outcome, computed)
      circuit_signals = [int(value) for value in outcome["public_signals"]]
      for signal_index in differing:
        if circuit_signals[signal_index] == claim[signal_index]:
          raise AssertionError(f"{kind} case {index}: signal {signal_index} equals the claim although the relation line was tampered")
    tamper_counts[kind] = len(base_cases)
  print(f"      {sum(tamper_counts.values())} tampered cases over {len(tamper_counts)} relation lines: each differs from the claim in the expected signal(s), and the circuit equals the relation")
  evidence["r1_tampered_cases_by_relation_line"] = tamper_counts
  print("      PASS")

  print_check_banner(3, check_count, "R2: 100 valid cases and 4 tampered relation lines; signal counts")
  r2_valid_cases = [make_valid_case(random_source) for _ in range(100)]
  r2_outcomes = run_witness_tool(r2_wasm, 2, [circuit_input_for_r2(case) for case in r2_valid_cases])
  for index, (case, outcome) in enumerate(zip(r2_valid_cases, r2_outcomes)):
    require_signals_equal(f"R2 valid case {index}", outcome, relation_outputs_for_r2(case["secret"], case["challenge"], case["siblings"], case["bits"]))
  r2_tamper_counts = {}
  for kind in ("wrong_entry", "wrong_sibling", "wrong_index_bit", "wrong_challenge_claimed"):
    inputs, claims, computed_values = [], [], []
    for case in r2_valid_cases[:20]:
      honest = relation_outputs_for_r2(case["secret"], case["challenge"], case["siblings"], case["bits"])
      if kind == "wrong_challenge_claimed":
        tampered, claim = case, list(honest)
        claim[1] = (claim[1] % (P - 1)) + 1
      else:
        tampered, _ = tamper_r1_case(kind, case, random_source)
        claim = list(honest)
      inputs.append(circuit_input_for_r2(tampered))
      claims.append(claim)
      computed_values.append(relation_outputs_for_r2(tampered["secret"], tampered["challenge"], tampered["siblings"], tampered["bits"]))
    for index, (claim, computed, outcome) in enumerate(zip(claims, computed_values, run_witness_tool(r2_wasm, 2, inputs))):
      if relation_holds_for_claim(claim, computed):
        raise AssertionError(f"R2 {kind} case {index}: the tampering did not change the relation's values")
      require_signals_equal(f"R2 {kind} case {index}", outcome, computed)
    r2_tamper_counts[kind] = 20
  if not (r1_verification_key["nPublic"] == 4 and r2_verification_key["nPublic"] == 2):
    raise AssertionError(f"public signal counts: R1 {r1_verification_key['nPublic']}, R2 {r2_verification_key['nPublic']}; expected 4 and 2")
  if r2_definition.public_signal_order != ("list_root", "challenge") or r1_definition.public_signal_order != ("list_root", "nickname", "scope", "challenge"):
    raise AssertionError("the public signal order recorded in the specification differs from the expected one")
  print(f"      100 valid R2 cases equal the relation; {sum(r2_tamper_counts.values())} tampered R2 cases fail; the R2 circuit exposes {r2_verification_key['nPublic']} public signals (no nickname, no scope), R1 exposes 4")
  evidence["r2_valid_cases_equal"] = 100
  evidence["r2_tampered_cases_by_relation_line"] = r2_tamper_counts
  print("      PASS")

  print_check_banner(4, check_count, "a real R1 proof binds every public signal")
  honest_case = valid_cases[0]
  proof_and_signals = NodeSnarkjsGroth16ProverWorkerClient().generate_groth16_proof_from_circuit_input(CircuitArtifactPaths(r1_wasm, r1_zkey), circuit_input_for_r1(honest_case))
  verifier = PurePythonGroth16ProofVerifierUsingPyEcc()
  true_signals = list(proof_and_signals.public_signals_as_decimal_strings)
  if [int(value) for value in true_signals] != relation_outputs_for_r1(honest_case["secret"], honest_case["scope"], honest_case["challenge"], honest_case["siblings"], honest_case["bits"]):
    raise AssertionError("the proof's public signals differ from the relation")
  if not verifier.verify_groth16_proof_given_in_snarkjs_json_form(r1_verification_key, proof_and_signals.proof_in_snarkjs_json_form, true_signals).proof_is_valid_for_this_verification_key_and_these_public_signals:
    raise AssertionError("the genuine proof was not accepted by the Python verifier")
  names = ["list_root", "nickname", "scope", "challenge"]
  for signal_index, signal_name in enumerate(names):
    changed = list(true_signals)
    changed[signal_index] = str((int(changed[signal_index]) + 1) % P)
    verdict = verifier.verify_groth16_proof_given_in_snarkjs_json_form(r1_verification_key, proof_and_signals.proof_in_snarkjs_json_form, changed)
    if verdict.proof_is_valid_for_this_verification_key_and_these_public_signals:
      raise AssertionError(f"the proof still verified after the public signal {signal_name} was changed")
  print("      the genuine proof verifies; changing list_root, nickname, scope or challenge by one makes it fail (4 of 4)")
  evidence["signals_bound_by_the_proof"] = names
  print("      PASS")

  print_check_banner(5, check_count, "the relation oracle is itself checked against the library's tree")
  for sample in valid_cases[:20]:
    library_tree = PoseidonMerkleTreeWithFixedDepth(TREE_DEPTH, sample["leaves"])
    if library_tree.root != sample["root"]:
      raise AssertionError("the hand-written path builder and the library tree disagree about the root")
    library_path = library_tree.authentication_path_for_leaf_index(sample["position"])
    if list(library_path.sibling_hashes_from_leaf_level_upwards) != sample["siblings"] or list(library_path.leaf_index_bits_from_leaf_level_upwards) != sample["bits"]:
      raise AssertionError("the hand-written path builder and the library tree disagree about the path")
  print("      roots and paths of 20 samples equal the library tree's (cross-method)")
  print("      PASS")

  print_check_banner(6, check_count, "negative controls")
  honest_signals = relation_outputs_for_r1(honest_case["secret"], honest_case["scope"], honest_case["challenge"], honest_case["siblings"], honest_case["bits"])
  wrong_claim = list(honest_signals)
  wrong_claim[0] = (wrong_claim[0] + 1) % P
  if relation_holds_for_claim(wrong_claim, honest_signals):
    raise AssertionError("negative control failed: a claim differing in the root was reported as holding")
  print("      a claim that differs by one in the root is reported as failing")
  flipped_outcome = {"ok": True, "public_signals": list(true_signals)}
  flipped_outcome["public_signals"][1] = str((int(flipped_outcome["public_signals"][1]) + 1) % P)
  try:
    require_signals_equal("control", flipped_outcome, honest_signals)
  except AssertionError:
    print("      a circuit outcome with one signal changed by one is reported as a mismatch")
  else:
    raise AssertionError("negative control failed: a changed circuit outcome was reported as equal to the relation")
  print("      PASS")

  artifact_path = toolchain.write_evidence_json("phase_c2_1_relation_oracle", evidence)
  if not (artifact_path.is_file() and artifact_path.stat().st_size > 0):
    raise AssertionError(f"evidence artifact missing or empty: {artifact_path}")
  print(f"      wrote {artifact_path}")
  print()
  print("=== ALL PHASE 2 RELATION ORACLE (C2.1) CHECKS PASS ===")


if __name__ == "__main__":
  main()
