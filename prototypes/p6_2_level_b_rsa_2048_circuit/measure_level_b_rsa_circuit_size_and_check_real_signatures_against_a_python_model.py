"""Prototype P-6.2 step 2: how big is R1 with the Level B hardware-key binding for an RSA-2048 key (RSASSA-PKCS1-v1_5 with SHA-256) at list depth 20, and does its witness equal what an INDEPENDENT
Python model of the relation computes for a REAL RSA signature (made by the `cryptography` package over a prehashed SHA-256 digest, the way a TPM or a PIV token signs a digest)?

(1) compiles level_b_rsa_2048_scoped_nickname_with_hardware_key_tree_depth_20_prototype.circom with circom 2 at --O2 under the guardrails and prints the counts that snarkjs reports;
(2) works out the relation with the library's own Python arithmetic and the `cryptography` package, without looking at the circuit, and compares the nine public signals;
(3) refuses (no valid witness): a signature over another digest, a tampered signature, an RSA-PSS signature (the wrong padding), a signature that is not reduced modulo the modulus; and a valid signature by ANOTHER
    key gives another list_root (the leaf pins the key);
(4) MEASURES, without requiring it, that the circuit accepts a valid signature of a 1024-bit key (the template takes any modulus that fits 17 limbs of 121 bits): the size of the key is enforced by the PUBLISHER;
(5) checks that the two label numbers written in the circuit equal the library's conversion of the label texts.
Usage: .venv312/bin/python prototypes/p6_2_level_b_rsa_2048_circuit/measure_level_b_rsa_circuit_size_and_check_real_signatures_against_a_python_model.py
Test data only: the secrets and the software RSA keys below are random and are printed nowhere.
"""
import hashlib
import json
import math
import re
import secrets
import sys
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed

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
BITS_PER_DIGEST_LIMB = 43
NUMBER_OF_DIGEST_LIMBS = 6
BITS_PER_KEY_LIMB = 121
NUMBER_OF_KEY_LIMBS = 17
CIRCUIT_SOURCE = PROJECT_ROOT / "prototypes" / "p6_2_level_b_rsa_2048_circuit" / "level_b_rsa_2048_scoped_nickname_with_hardware_key_tree_depth_20_prototype.circom"
WITNESS_TOOL = PROJECT_ROOT / "tools" / "node_witness_batch_for_circuit_gates.mjs"
LABEL_OF_THE_HARDWARE_ENTRY = convert_label_text_to_field_element("airs-zkpr-v1/hardware-entry")
LABEL_OF_THE_HARDWARE_KEY_RSA = convert_label_text_to_field_element("airs-zkpr-v1/hardware-key-rsa")
NUMBER_OF_PUBLIC_SIGNALS = 2 + 1 + NUMBER_OF_DIGEST_LIMBS  # list_root, nickname, scope, six digest limbs


def split_integer_into_little_endian_limbs(value: int, bits_per_limb: int, number_of_limbs: int) -> list:
  if not (0 <= value < (1 << (bits_per_limb * number_of_limbs))):
    raise ValueError(f"the value does not fit in {number_of_limbs} limbs of {bits_per_limb} bits")
  return [(value >> (bits_per_limb * position)) & ((1 << bits_per_limb) - 1) for position in range(number_of_limbs)]


def limbs_as_text(value: int, bits_per_limb: int, number_of_limbs: int) -> list:
  return [str(limb) for limb in split_integer_into_little_endian_limbs(value, bits_per_limb, number_of_limbs)]


def pick_a_random_canonical_scalar() -> int:
  return 1 + secrets.randbelow(BABY_JUBJUB_PRIME_SUBGROUP_ORDER_L - 1)


def work_out_the_hardware_key_hash_with_the_python_model(modulus: int) -> int:
  limbs = split_integer_into_little_endian_limbs(modulus, BITS_PER_KEY_LIMB, NUMBER_OF_KEY_LIMBS)
  first_fifteen = poseidon_hash_of_field_elements([LABEL_OF_THE_HARDWARE_KEY_RSA] + limbs[:15])
  return poseidon_hash_of_field_elements([LABEL_OF_THE_HARDWARE_KEY_RSA, first_fifteen, limbs[15], limbs[16]])


def work_out_the_leaf_with_the_python_model(agent_secret: int, modulus: int) -> int:
  commitment = compute_list_entry_from_public_key_point(derive_public_key_point_from_canonical_secret_scalar(agent_secret))
  return poseidon_hash_of_field_elements([LABEL_OF_THE_HARDWARE_ENTRY, commitment, work_out_the_hardware_key_hash_with_the_python_model(modulus)])


def make_a_software_rsa_key(key_size_in_bits: int):
  return rsa.generate_private_key(public_exponent=65537, key_size=key_size_in_bits)


def sign_a_digest_with_pkcs1_v1_5(private_key, digest: bytes) -> int:
  return int.from_bytes(private_key.sign(digest, padding.PKCS1v15(), Prehashed(hashes.SHA256())), "big")


def run_the_witness_calculator_on_these_inputs(wasm_path: str, circuit_inputs):
  request = {"wasm_path": wasm_path, "number_of_public_signals": NUMBER_OF_PUBLIC_SIGNALS, "inputs": circuit_inputs}
  result = toolchain.run_node_script_under_guardrails(WITNESS_TOOL, [], "p6_2_witnesses", standard_input_bytes=json.dumps(request).encode("utf-8"))
  toolchain.raise_unless_guarded_run_succeeded(result, "the witness calculator of the Level B RSA prototype")
  return json.loads(result.read_captured_standard_output_text())["outcomes"]


def main() -> None:
  circuit_text = CIRCUIT_SOURCE.read_text(encoding="utf-8")
  for function_name, expected_number in (("prototype_label_hardware_entry", LABEL_OF_THE_HARDWARE_ENTRY), ("prototype_label_hardware_key_rsa", LABEL_OF_THE_HARDWARE_KEY_RSA)):
    match = re.search(r"function " + function_name + r"\(\) \{ return (\d+); \}", circuit_text)
    if match is None or int(match.group(1)) != expected_number:
      raise AssertionError(f"the label number of {function_name} in the circuit file is not the library's conversion of its label text")
  print("PASS the two label numbers in the circuit equal the library's conversion of 'airs-zkpr-v1/hardware-entry' and 'airs-zkpr-v1/hardware-key-rsa'")

  compiled = toolchain.compile_circuit_with_circom2(
    CIRCUIT_SOURCE, PROJECT_ROOT / "build" / "circuits" / "level_b_rsa_2048_scoped_nickname_prototype", "level_b_rsa_2048_scoped_nickname_prototype", extra_circom_flags=["--O2"])
  needed_domain_size = compiled["constraint_count"] + compiled["public_input_count"] + compiled["output_count"] + 1
  exponent = max(8, math.ceil(math.log2(needed_domain_size)))
  print("Level B RSA-2048 prototype (R1 + hardware key, depth 20):", {key: compiled[key] for key in ("constraint_count", "wire_count", "public_input_count", "private_input_count", "output_count")})
  print(f"compile {compiled['compile_wall_seconds']:.1f} s, peak {compiled['compile_peak_rss_megabytes']} MB; domain size needed {needed_domain_size} -> powers of tau 2^{exponent}")

  agent_secret = pick_a_random_canonical_scalar()
  scope = 2026 * 10 ** 6 + 17
  challenge_message_octets = b"airs-zkpr level B RSA prototype challenge " + secrets.token_hex(16).encode("ascii")
  digest = hashlib.sha256(challenge_message_octets).digest()
  digest_limbs = split_integer_into_little_endian_limbs(int.from_bytes(digest, "big"), BITS_PER_DIGEST_LIMB, NUMBER_OF_DIGEST_LIMBS)
  private_key = make_a_software_rsa_key(2048)
  modulus = private_key.public_key().public_numbers().n
  signature = sign_a_digest_with_pkcs1_v1_5(private_key, digest)
  leaf = work_out_the_leaf_with_the_python_model(agent_secret, modulus)
  nickname = compute_scoped_nickname(scope, agent_secret)
  other_leaves = [poseidon_hash_of_field_elements([LABEL_OF_THE_HARDWARE_ENTRY, 1000 + position, 2000 + position]) for position in range(5)]
  tree = PoseidonMerkleTreeWithFixedDepth(TREE_DEPTH, other_leaves[:3] + [leaf] + other_leaves[3:])
  path = tree.authentication_path_for_leaf_index(3)

  def make_circuit_input(**changes):
    circuit_input = {
      "scope": str(scope), "challenge_digest_limbs": [str(limb) for limb in digest_limbs], "secret": str(agent_secret),
      "hardware_public_key_modulus_limbs": limbs_as_text(modulus, BITS_PER_KEY_LIMB, NUMBER_OF_KEY_LIMBS),
      "signature_limbs": limbs_as_text(signature, BITS_PER_KEY_LIMB, NUMBER_OF_KEY_LIMBS),
      "sibling_hashes": [str(value) for value in path.sibling_hashes_from_leaf_level_upwards], "leaf_index_bits": [str(value) for value in path.leaf_index_bits_from_leaf_level_upwards]}
    circuit_input.update(changes)
    return circuit_input

  other_digest = hashlib.sha256(b"another challenge").digest()
  second_private_key = make_a_software_rsa_key(2048)
  second_modulus = second_private_key.public_key().public_numbers().n
  second_signature = sign_a_digest_with_pkcs1_v1_5(second_private_key, digest)
  pss_signature = int.from_bytes(private_key.sign(digest, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32), Prehashed(hashes.SHA256())), "big")
  small_private_key = make_a_software_rsa_key(1024)
  small_modulus = small_private_key.public_key().public_numbers().n
  small_signature = sign_a_digest_with_pkcs1_v1_5(small_private_key, digest)
  small_leaf = work_out_the_leaf_with_the_python_model(agent_secret, small_modulus)
  small_tree = PoseidonMerkleTreeWithFixedDepth(TREE_DEPTH, other_leaves[:3] + [small_leaf] + other_leaves[3:])
  small_path = small_tree.authentication_path_for_leaf_index(3)

  outcomes = run_the_witness_calculator_on_these_inputs(compiled["wasm_path"], [
    make_circuit_input(),
    make_circuit_input(challenge_digest_limbs=[str(limb) for limb in split_integer_into_little_endian_limbs(int.from_bytes(other_digest, "big"), BITS_PER_DIGEST_LIMB, NUMBER_OF_DIGEST_LIMBS)]),
    make_circuit_input(hardware_public_key_modulus_limbs=limbs_as_text(second_modulus, BITS_PER_KEY_LIMB, NUMBER_OF_KEY_LIMBS), signature_limbs=limbs_as_text(second_signature, BITS_PER_KEY_LIMB, NUMBER_OF_KEY_LIMBS)),
    make_circuit_input(signature_limbs=limbs_as_text(signature + 1, BITS_PER_KEY_LIMB, NUMBER_OF_KEY_LIMBS)),
    make_circuit_input(signature_limbs=limbs_as_text(pss_signature, BITS_PER_KEY_LIMB, NUMBER_OF_KEY_LIMBS)),
    make_circuit_input(signature_limbs=limbs_as_text(signature + modulus, BITS_PER_KEY_LIMB, NUMBER_OF_KEY_LIMBS)),
    make_circuit_input(hardware_public_key_modulus_limbs=limbs_as_text(small_modulus, BITS_PER_KEY_LIMB, NUMBER_OF_KEY_LIMBS), signature_limbs=limbs_as_text(small_signature, BITS_PER_KEY_LIMB, NUMBER_OF_KEY_LIMBS),
                       sibling_hashes=[str(value) for value in small_path.sibling_hashes_from_leaf_level_upwards], leaf_index_bits=[str(value) for value in small_path.leaf_index_bits_from_leaf_level_upwards])])

  expected_public_signals = [str(value) for value in [tree.root, nickname, scope] + digest_limbs]
  if not outcomes[0]["ok"]:
    raise AssertionError(f"the valid witness was refused: {outcomes[0]}")
  if outcomes[0]["public_signals"] != expected_public_signals:
    raise AssertionError(f"the nine public signals differ from the model: circuit {outcomes[0]['public_signals']} model {expected_public_signals}")
  print("PASS the nine public signals of the circuit (list_root, nickname, scope, six digest limbs) equal the independent Python model, for a REAL RSA-2048 signature")

  for case_number, case_name in ((1, "a valid signature, but over another digest than the challenge's"), (3, "a tampered signature (signature + 1)"), (4, "an RSA-PSS signature (the wrong padding)"),
                                 (5, "a signature that is not reduced modulo the modulus (signature + modulus)")):
    if outcomes[case_number]["ok"]:
      raise AssertionError(f"the witness calculator accepted {case_name}")
    print(f"PASS refused: {case_name}")

  if not outcomes[2]["ok"]:
    raise AssertionError(f"a valid signature by a second key was refused outright: {outcomes[2]}")
  if outcomes[2]["public_signals"][0] == str(tree.root):
    raise AssertionError("a second key (whose leaf is not on the list) produced the root of the real list")
  print("PASS a valid signature by ANOTHER key gives a different list_root, which the verifier refuses (the leaf pins the key)")

  small_key_accepted = bool(outcomes[6]["ok"])
  print(f"MEASURED (not required): the circuit {'ACCEPTS' if small_key_accepted else 'refuses'} a valid signature of a 1024-bit key whose leaf is on the list; the size of the key is enforced by the PUBLISHER")

  toolchain.write_evidence_json("prototype_p6_2_level_b_rsa_2048_scoped_nickname_with_hardware_key", {
    "circuit": {key: compiled[key] for key in ("constraint_count", "wire_count", "public_input_count", "private_input_count", "output_count")},
    "needed_powers_of_tau_exponent": exponent, "compile_wall_seconds": compiled["compile_wall_seconds"], "compile_peak_rss_megabytes": compiled["compile_peak_rss_megabytes"],
    "public_signal_order": ["list_root", "nickname", "scope", "challenge_digest_limb_0", "challenge_digest_limb_1", "challenge_digest_limb_2", "challenge_digest_limb_3",
                            "challenge_digest_limb_4", "challenge_digest_limb_5"],
    "the_circuit_accepts_a_valid_signature_of_a_1024_bit_key_that_is_on_the_list": small_key_accepted,
    "checks": "witness equals the independent model for a real software RSA-2048 signature; refused: other digest, tampered signature, RSA-PSS padding, unreduced signature; another key gives another list_root"})
  print("=== ALL P-6.2 STEP 2 CHECKS PASS ===")


if __name__ == "__main__":
  main()
