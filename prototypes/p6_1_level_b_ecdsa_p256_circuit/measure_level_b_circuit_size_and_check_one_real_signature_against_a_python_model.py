"""Prototype P-6.1 step 2: how big is R1 with the Level B hardware-key binding at list depth 20, and does its witness equal what an INDEPENDENT Python model of the relation computes
for a REAL ECDSA P-256 signature (made by the `cryptography` package over a prehashed SHA-256 digest, the way a TPM or a PIV token signs a digest)?

(1) compiles level_b_scoped_nickname_with_hardware_key_tree_depth_20_prototype.circom with circom 2 at --O2 under the guardrails and prints the counts that snarkjs reports;
(2) works out the relation with the library's own Python arithmetic and the `cryptography` package, without looking at the circuit, and compares the nine public signals;
(3) refuses: a signature over another digest, a signature by another key whose leaf is not on the list (the witness is made but its list_root differs), s = 0, and r = 0 must not give a valid witness
    for the real list;
(4) checks that the two label numbers written in the circuit equal the library's conversion of the label texts.
Usage: .venv312/bin/python prototypes/p6_1_level_b_ecdsa_p256_circuit/measure_level_b_circuit_size_and_check_one_real_signature_against_a_python_model.py
Test data only: the secrets and the software P-256 keys below are random and are printed nowhere.
"""
import hashlib
import json
import math
import re
import secrets
import sys
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed, decode_dss_signature

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "tools"))
sys.path.insert(0, str(PROJECT_ROOT / "python"))
import dev_toolchain as toolchain  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.baby_jubjub_embedded_curve_arithmetic import derive_public_key_point_from_canonical_secret_scalar  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.bn254_field_and_baby_jubjub_constants import BABY_JUBJUB_PRIME_SUBGROUP_ORDER_L  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.hash_uses_with_domain_separation_labels import (  # noqa: E402
  compute_list_entry_from_public_key_point, compute_scoped_nickname, convert_label_text_to_field_element)
from airs_zero_knowledge_privacy_recipes.core.poseidon_hash_over_bn254_scalar_field import poseidon_hash_of_field_elements  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.poseidon_merkle_tree_with_fixed_depth import PoseidonMerkleTreeWithFixedDepth  # noqa: E402

TREE_DEPTH = 20
BITS_PER_LIMB = 43
NUMBER_OF_LIMBS = 6
CIRCUIT_SOURCE = PROJECT_ROOT / "prototypes" / "p6_1_level_b_ecdsa_p256_circuit" / "level_b_scoped_nickname_with_hardware_key_tree_depth_20_prototype.circom"
WITNESS_TOOL = PROJECT_ROOT / "tools" / "node_witness_batch_for_circuit_gates.mjs"
LABEL_OF_THE_HARDWARE_ENTRY = convert_label_text_to_field_element("airs-zkpr-v1/hardware-entry")
LABEL_OF_THE_HARDWARE_KEY = convert_label_text_to_field_element("airs-zkpr-v1/hardware-key")
NUMBER_OF_PUBLIC_SIGNALS = 2 + 1 + NUMBER_OF_LIMBS  # list_root, nickname, scope, six digest limbs


def split_integer_into_little_endian_limbs(value: int) -> list:
  if not (0 <= value < (1 << (BITS_PER_LIMB * NUMBER_OF_LIMBS))):
    raise ValueError("the value does not fit in six limbs of 43 bits")
  return [(value >> (BITS_PER_LIMB * position)) & ((1 << BITS_PER_LIMB) - 1) for position in range(NUMBER_OF_LIMBS)]


def pick_a_random_canonical_scalar() -> int:
  return 1 + secrets.randbelow(BABY_JUBJUB_PRIME_SUBGROUP_ORDER_L - 1)


def make_a_software_p256_key_and_sign_a_digest(digest: bytes):
  """Returns (x, y, r, s) as integers: the public key and a real ECDSA signature over the 32-byte digest taken as a prehashed SHA-256 value."""
  private_key = ec.generate_private_key(ec.SECP256R1())
  public_numbers = private_key.public_key().public_numbers()
  der_signature = private_key.sign(digest, ec.ECDSA(Prehashed(hashes.SHA256())))
  signature_r, signature_s = decode_dss_signature(der_signature)
  return public_numbers.x, public_numbers.y, signature_r, signature_s


def work_out_the_leaf_with_the_python_model(agent_secret: int, public_key_x: int, public_key_y: int) -> int:
  commitment = compute_list_entry_from_public_key_point(derive_public_key_point_from_canonical_secret_scalar(agent_secret))
  hardware_key_hash = poseidon_hash_of_field_elements([LABEL_OF_THE_HARDWARE_KEY] + split_integer_into_little_endian_limbs(public_key_x) + split_integer_into_little_endian_limbs(public_key_y))
  return poseidon_hash_of_field_elements([LABEL_OF_THE_HARDWARE_ENTRY, commitment, hardware_key_hash])


def run_the_witness_calculator_on_these_inputs(wasm_path: str, circuit_inputs):
  request = {"wasm_path": wasm_path, "number_of_public_signals": NUMBER_OF_PUBLIC_SIGNALS, "inputs": circuit_inputs}
  result = toolchain.run_node_script_under_guardrails(WITNESS_TOOL, [], "p6_1_witnesses", standard_input_bytes=json.dumps(request).encode("utf-8"))
  toolchain.raise_unless_guarded_run_succeeded(result, "the witness calculator of the Level B prototype")
  return json.loads(result.read_captured_standard_output_text())["outcomes"]


def main() -> None:
  circuit_text = CIRCUIT_SOURCE.read_text(encoding="utf-8")
  for function_name, expected_number in (("prototype_label_hardware_entry", LABEL_OF_THE_HARDWARE_ENTRY), ("prototype_label_hardware_key", LABEL_OF_THE_HARDWARE_KEY)):
    match = re.search(r"function " + function_name + r"\(\) \{ return (\d+); \}", circuit_text)
    if match is None or int(match.group(1)) != expected_number:
      raise AssertionError(f"the label number of {function_name} in the circuit file is not the library's conversion of its label text")
  print("PASS the two label numbers in the circuit equal the library's conversion of 'airs-zkpr-v1/hardware-entry' and 'airs-zkpr-v1/hardware-key'")

  compiled = toolchain.compile_circuit_with_circom2(
    CIRCUIT_SOURCE, PROJECT_ROOT / "build" / "circuits" / "level_b_scoped_nickname_prototype", "level_b_scoped_nickname_prototype", extra_circom_flags=["--O2"])
  needed_domain_size = compiled["constraint_count"] + compiled["public_input_count"] + compiled["output_count"] + 1
  exponent = max(8, math.ceil(math.log2(needed_domain_size)))
  print("Level B prototype (R1 + hardware key, depth 20):", {key: compiled[key] for key in ("constraint_count", "wire_count", "public_input_count", "private_input_count", "output_count")})
  print(f"compile {compiled['compile_wall_seconds']:.1f} s, peak {compiled['compile_peak_rss_megabytes']} MB; domain size needed {needed_domain_size} -> powers of tau 2^{exponent}")

  agent_secret = pick_a_random_canonical_scalar()
  scope = 2026 * 10 ** 6 + 17
  challenge_text_octets = b"airs-zkpr level B prototype challenge " + secrets.token_hex(16).encode("ascii")
  digest = hashlib.sha256(challenge_text_octets).digest()
  digest_limbs = split_integer_into_little_endian_limbs(int.from_bytes(digest, "big"))
  key_x, key_y, signature_r, signature_s = make_a_software_p256_key_and_sign_a_digest(digest)
  leaf = work_out_the_leaf_with_the_python_model(agent_secret, key_x, key_y)
  nickname = compute_scoped_nickname(scope, agent_secret)
  other_leaves = [poseidon_hash_of_field_elements([LABEL_OF_THE_HARDWARE_ENTRY, 1000 + position, 2000 + position]) for position in range(5)]
  tree = PoseidonMerkleTreeWithFixedDepth(TREE_DEPTH, other_leaves[:3] + [leaf] + other_leaves[3:])
  path = tree.authentication_path_for_leaf_index(3)

  def make_circuit_input(**changes):
    circuit_input = {
      "scope": str(scope), "challenge_digest_limbs": [str(limb) for limb in digest_limbs], "secret": str(agent_secret),
      "hardware_public_key_limbs": [[str(limb) for limb in split_integer_into_little_endian_limbs(key_x)], [str(limb) for limb in split_integer_into_little_endian_limbs(key_y)]],
      "signature_r_limbs": [str(limb) for limb in split_integer_into_little_endian_limbs(signature_r)],
      "signature_s_limbs": [str(limb) for limb in split_integer_into_little_endian_limbs(signature_s)],
      "sibling_hashes": [str(value) for value in path.sibling_hashes_from_leaf_level_upwards], "leaf_index_bits": [str(value) for value in path.leaf_index_bits_from_leaf_level_upwards]}
    circuit_input.update(changes)
    return circuit_input

  def limbs_as_text(value: int) -> list:
    return [str(limb) for limb in split_integer_into_little_endian_limbs(value)]

  # case 1 below shows the circuit the limbs of ANOTHER challenge's digest together with the real signature, which is valid only over the original digest;
  # case 2 uses a SECOND software key that signs the right digest correctly, but whose leaf is not the one on the list.
  other_digest = hashlib.sha256(b"another challenge").digest()
  second_key_x, second_key_y, second_key_r, second_key_s = make_a_software_p256_key_and_sign_a_digest(digest)
  outcomes = run_the_witness_calculator_on_these_inputs(compiled["wasm_path"], [
    make_circuit_input(),
    make_circuit_input(challenge_digest_limbs=[str(limb) for limb in split_integer_into_little_endian_limbs(int.from_bytes(other_digest, "big"))]),
    make_circuit_input(hardware_public_key_limbs=[limbs_as_text(second_key_x), limbs_as_text(second_key_y)], signature_r_limbs=limbs_as_text(second_key_r),
                       signature_s_limbs=limbs_as_text(second_key_s)),
    make_circuit_input(signature_s_limbs=limbs_as_text(0)),
    make_circuit_input(signature_r_limbs=limbs_as_text(0))])

  expected_public_signals = [str(value) for value in [tree.root, nickname, scope] + digest_limbs]
  if not outcomes[0]["ok"]:
    raise AssertionError(f"the valid witness was refused: {outcomes[0]}")
  if outcomes[0]["public_signals"] != expected_public_signals:
    raise AssertionError(f"the nine public signals differ from the model: circuit {outcomes[0]['public_signals']} model {expected_public_signals}")
  print("PASS the nine public signals of the circuit (list_root, nickname, scope, six digest limbs) equal the independent Python model, for a REAL P-256 signature")

  if outcomes[1]["ok"]:
    raise AssertionError("the witness calculator accepted a signature over another digest")
  print("PASS refused: a valid signature, but over another digest than the challenge's")

  if not outcomes[2]["ok"]:
    raise AssertionError(f"a valid signature by a second key was refused outright: {outcomes[2]}")
  if outcomes[2]["public_signals"][0] == str(tree.root):
    raise AssertionError("a second key (whose leaf is not on the list) produced the root of the real list")
  print("PASS a valid signature by ANOTHER key gives a different list_root, which the verifier refuses (the leaf pins the key)")

  for case_number, case_name in ((3, "s = 0"), (4, "r = 0")):
    if outcomes[case_number]["ok"]:
      raise AssertionError(f"the witness calculator accepted {case_name}")
    print(f"PASS refused: {case_name}")

  toolchain.write_evidence_json("prototype_p6_1_level_b_scoped_nickname_with_hardware_key", {
    "circuit": {key: compiled[key] for key in ("constraint_count", "wire_count", "public_input_count", "private_input_count", "output_count")},
    "needed_powers_of_tau_exponent": exponent, "compile_wall_seconds": compiled["compile_wall_seconds"], "compile_peak_rss_megabytes": compiled["compile_peak_rss_megabytes"],
    "public_signal_order": ["list_root", "nickname", "scope", "challenge_digest_limb_0", "challenge_digest_limb_1", "challenge_digest_limb_2", "challenge_digest_limb_3",
                            "challenge_digest_limb_4", "challenge_digest_limb_5"],
    "checks": "witness equals the independent model for a real software P-256 signature; four refusals or differences (other digest, other key, s = 0, r = 0)"})
  print("=== ALL P-6.1 STEP 2 CHECKS PASS ===")


if __name__ == "__main__":
  main()
