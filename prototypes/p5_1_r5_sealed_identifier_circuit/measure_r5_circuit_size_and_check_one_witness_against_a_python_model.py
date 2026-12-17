"""Prototype P-5.1: how big is the R5 "Break-Glass Seal" circuit at list depth 20, and does its witness equal what an INDEPENDENT Python model of the relation computes?

(1) compiles r5_sealed_identifier_tree_depth_20_prototype.circom with circom 2 at --O2 under the guardrails and prints the counts that snarkjs reports;
(2) works out the relation with the library's own Python arithmetic (Baby Jubjub, Poseidon, the Merkle tree), without looking at the circuit, and compares the nine public signals;
(3) plays the Disclosure Agent: from the box and its secret d it works out the shared point, the key and the identifier number, and compares it with the identifier that was sealed;
(4) refuses: a key that is not on the curve, the neutral point as the key, a zero ephemeral secret and an ephemeral secret that is not canonical must make the witness fail.
Usage: .venv312/bin/python prototypes/p5_1_r5_sealed_identifier_circuit/measure_r5_circuit_size_and_check_one_witness_against_a_python_model.py
Test data only: the secrets below are random and are printed nowhere.
"""
import json
import math
import secrets
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "tools"))
sys.path.insert(0, str(PROJECT_ROOT / "python"))
import dev_toolchain as toolchain  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.baby_jubjub_embedded_curve_arithmetic import (  # noqa: E402
  derive_public_key_point_from_canonical_secret_scalar, multiply_baby_jubjub_point_by_unreduced_scalar)
from airs_zero_knowledge_privacy_recipes.core.bn254_field_and_baby_jubjub_constants import BABY_JUBJUB_PRIME_SUBGROUP_ORDER_L, BN254_SCALAR_FIELD_PRIME  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.hash_uses_with_domain_separation_labels import (  # noqa: E402
  compute_list_entry_from_public_key_point, compute_scoped_nickname, convert_label_text_to_field_element)
from airs_zero_knowledge_privacy_recipes.core.poseidon_hash_over_bn254_scalar_field import poseidon_hash_of_field_elements  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.poseidon_merkle_tree_with_fixed_depth import PoseidonMerkleTreeWithFixedDepth  # noqa: E402

TREE_DEPTH = 20
WITNESS_TOOL = PROJECT_ROOT / "tools" / "node_witness_batch_for_circuit_gates.mjs"
LABEL_OF_THE_SEALED_ENTRY = convert_label_text_to_field_element("airs-zkpr-v1/sealed-entry")
LABEL_OF_THE_BOX_KEY = convert_label_text_to_field_element("airs-zkpr-v1/seal-key")
LABEL_OF_THE_BOX_STREAM = convert_label_text_to_field_element("airs-zkpr-v1/seal-stream")


def pick_a_random_canonical_scalar() -> int:
  return 1 + secrets.randbelow(BABY_JUBJUB_PRIME_SUBGROUP_ORDER_L - 1)


def work_out_the_box_and_the_entry_with_the_python_model(agent_secret: int, identifier_number: int, ephemeral_secret: int, disclosure_agent_public_key, scope: int):
  agent_public_key = derive_public_key_point_from_canonical_secret_scalar(agent_secret)
  commitment = compute_list_entry_from_public_key_point(agent_public_key)
  sealed_entry = poseidon_hash_of_field_elements([LABEL_OF_THE_SEALED_ENTRY, commitment, identifier_number])
  nickname = compute_scoped_nickname(scope, agent_secret)
  ephemeral_public_key = derive_public_key_point_from_canonical_secret_scalar(ephemeral_secret)
  diffie_hellman_point = multiply_baby_jubjub_point_by_unreduced_scalar(disclosure_agent_public_key, ephemeral_secret)
  box_key = poseidon_hash_of_field_elements([LABEL_OF_THE_BOX_KEY, diffie_hellman_point[0], diffie_hellman_point[1]])
  stream = poseidon_hash_of_field_elements([LABEL_OF_THE_BOX_STREAM, box_key])
  masked_identifier = (identifier_number + stream) % BN254_SCALAR_FIELD_PRIME
  return sealed_entry, nickname, ephemeral_public_key, masked_identifier


def run_the_witness_calculator_on_these_inputs(wasm_path: str, circuit_inputs):
  request = {"wasm_path": wasm_path, "number_of_public_signals": 9, "inputs": circuit_inputs}
  result = toolchain.run_node_script_under_guardrails(WITNESS_TOOL, [], "p5_1_witnesses", standard_input_bytes=json.dumps(request).encode("utf-8"))
  toolchain.raise_unless_guarded_run_succeeded(result, "the witness calculator of the R5 prototype")
  return json.loads(result.read_captured_standard_output_text())["outcomes"]


def main() -> None:
  compiled = toolchain.compile_circuit_with_circom2(
    PROJECT_ROOT / "prototypes" / "p5_1_r5_sealed_identifier_circuit" / "r5_sealed_identifier_tree_depth_20_prototype.circom",
    PROJECT_ROOT / "build" / "circuits" / "r5_sealed_identifier_prototype", "r5_sealed_identifier_prototype", extra_circom_flags=["--O2"])
  needed_domain_size = compiled["constraint_count"] + compiled["public_input_count"] + compiled["output_count"] + 1
  exponent = max(8, math.ceil(math.log2(needed_domain_size)))
  print("R5 prototype (depth 20):", {key: compiled[key] for key in ("constraint_count", "wire_count", "public_input_count", "private_input_count", "output_count")})
  print(f"compile {compiled['compile_wall_seconds']:.1f} s, peak {compiled['compile_peak_rss_megabytes']} MB; domain size needed {needed_domain_size} -> powers of tau 2^{exponent} (the R1 and R2 keys use 2^13 = 8192)")

  agent_secret = pick_a_random_canonical_scalar()
  disclosure_agent_secret = pick_a_random_canonical_scalar()
  disclosure_agent_public_key = derive_public_key_point_from_canonical_secret_scalar(disclosure_agent_secret)
  ephemeral_secret = pick_a_random_canonical_scalar()
  identifier_number = (1 << 86) - 12345  # a number of the size that a canonical AIRS identifier packs into (about 85 bits); the real encoding comes later
  scope = 2026 * 10 ** 6 + 17
  challenge = 31337
  sealed_entry, nickname, ephemeral_public_key, masked_identifier = work_out_the_box_and_the_entry_with_the_python_model(
    agent_secret, identifier_number, ephemeral_secret, disclosure_agent_public_key, scope)
  other_entries = [poseidon_hash_of_field_elements([LABEL_OF_THE_SEALED_ENTRY, 1000 + position, 2000 + position]) for position in range(5)]
  leaves = other_entries[:3] + [sealed_entry] + other_entries[3:]
  tree = PoseidonMerkleTreeWithFixedDepth(TREE_DEPTH, leaves)
  path = tree.authentication_path_for_leaf_index(3)

  def make_circuit_input(**changes):
    circuit_input = {
      "scope": str(scope), "challenge": str(challenge), "disclosure_agent_public_key_x": str(disclosure_agent_public_key[0]), "disclosure_agent_public_key_y": str(disclosure_agent_public_key[1]),
      "secret": str(agent_secret), "identifier_as_field_element": str(identifier_number), "ephemeral_secret": str(ephemeral_secret),
      "sibling_hashes": [str(value) for value in path.sibling_hashes_from_leaf_level_upwards], "leaf_index_bits": [str(value) for value in path.leaf_index_bits_from_leaf_level_upwards]}
    circuit_input.update({name: (str(value) if not isinstance(value, list) else value) for name, value in changes.items()})
    return circuit_input

  neutral_key_of_the_curve = (0, 1)
  key_that_is_not_on_the_curve = (disclosure_agent_public_key[0], (disclosure_agent_public_key[1] + 1) % BN254_SCALAR_FIELD_PRIME)
  outcomes = run_the_witness_calculator_on_these_inputs(compiled["wasm_path"], [
    make_circuit_input(),
    make_circuit_input(disclosure_agent_public_key_x=key_that_is_not_on_the_curve[0], disclosure_agent_public_key_y=key_that_is_not_on_the_curve[1]),
    make_circuit_input(disclosure_agent_public_key_x=neutral_key_of_the_curve[0], disclosure_agent_public_key_y=neutral_key_of_the_curve[1]),
    make_circuit_input(ephemeral_secret=0),
    make_circuit_input(ephemeral_secret=BABY_JUBJUB_PRIME_SUBGROUP_ORDER_L)])

  expected_public_signals = [str(value) for value in (tree.root, nickname, ephemeral_public_key[0], ephemeral_public_key[1], masked_identifier, scope, challenge,
                                                      disclosure_agent_public_key[0], disclosure_agent_public_key[1])]
  if not outcomes[0]["ok"]:
    raise AssertionError(f"the valid witness was refused: {outcomes[0]}")
  if outcomes[0]["public_signals"] != expected_public_signals:
    raise AssertionError(f"the nine public signals differ from the model: circuit {outcomes[0]['public_signals']} model {expected_public_signals}")
  print("PASS the nine public signals of the circuit (list_root, nickname, box R x, box R y, box c, scope, challenge, pk x, pk y) equal the independent Python model")

  # The Disclosure Agent: d * R is the same point as r * pk, so the key and the stream are the same, and v = c - stream.
  agents_view_of_the_diffie_hellman_point = multiply_baby_jubjub_point_by_unreduced_scalar(ephemeral_public_key, disclosure_agent_secret)
  box_key = poseidon_hash_of_field_elements([LABEL_OF_THE_BOX_KEY, agents_view_of_the_diffie_hellman_point[0], agents_view_of_the_diffie_hellman_point[1]])
  stream = poseidon_hash_of_field_elements([LABEL_OF_THE_BOX_STREAM, box_key])
  opened_identifier_number = (int(outcomes[0]["public_signals"][4]) - stream) % BN254_SCALAR_FIELD_PRIME
  if opened_identifier_number != identifier_number:
    raise AssertionError("the Disclosure Agent could not open the box")
  print("PASS the Disclosure Agent opens the box of the CIRCUIT's output to the sealed number (d * R equals r * pk)")

  for case_number, case_name in ((1, "a key that is not on the curve"), (2, "the neutral point as the key"), (3, "a zero ephemeral secret"), (4, "an ephemeral secret that is not canonical (l)")):
    if outcomes[case_number]["ok"]:
      raise AssertionError(f"the witness calculator accepted {case_name}")
    print(f"PASS refused: {case_name}")
  toolchain.write_evidence_json("prototype_p5_1_r5_sealed_identifier_circuit", {
    "circuit": {key: compiled[key] for key in ("constraint_count", "wire_count", "public_input_count", "private_input_count", "output_count")},
    "needed_powers_of_tau_exponent": exponent, "compile_wall_seconds": compiled["compile_wall_seconds"], "compile_peak_rss_megabytes": compiled["compile_peak_rss_megabytes"],
    "public_signal_order": ["list_root", "nickname", "box_ephemeral_public_key_x", "box_ephemeral_public_key_y", "box_masked_identifier", "scope", "challenge",
                            "disclosure_agent_public_key_x", "disclosure_agent_public_key_y"],
    "checks": "witness equals the independent model; the Disclosure Agent opens the box; four refusals"})
  print("=== ALL P-5.1 CHECKS PASS ===")


if __name__ == "__main__":
  main()
