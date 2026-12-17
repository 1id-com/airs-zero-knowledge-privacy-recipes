"""Phase 6 gate C6.1 LEVEL B (THE HARDWARE KEY; EXPERIMENTAL): THE SPECIFICATION AND THE ARITHMETIC AROUND THE PROOF, IN BOTH LANGUAGES (contract row RC-24, DECISIONS F50 and F55).

RUN PRECONDITIONS: `npm ci` done; the project virtualenv python (.venv312/bin/python or .venv39/bin/python) with the `cryptography` package (requirements-dev.txt). No network, no proof, no circuit.

Components under test: the `level_b` section of spec/protocol_conventions.json, the three labels of spec/hash_domain_separation_labels.json, the two recipes of spec/recipes_circuits_and_presentation_formats.json,
circuits/generated/airs_spec_constants.circom, and the module core/hardware_key_arithmetic_for_level_b of BOTH libraries (limbs, signed message, digest, digest limbs, the strict JSON Web Key readers, the
decision whether a key is valid, the pure verification of an ECDSA P-256 signature and of an RSASSA-PKCS1-v1_5 signature, the key hashes and the leaf of a Level B list).

Independent oracles (nothing below is taken from either library): (a) the `cryptography` package (OpenSSL) for the P-256 curve constants (derived, see check 1), for 60 random P-256 keys and 4 random
RSA-2048 keys, and for the VERDICT on every signature (valid, damaged, other key, RSA-PSS, wrong digest algorithm); (b) hashlib for the digests; (c) the label texts, the limb sizes, the signed message prefix,
the DigestInfo prefix and the three known-answer digests are TYPED HERE from the text of PHASE_GATES.md C6.1 / RFC 8017 and worked out here with hashlib; (d) the limb functions and the formulas of the key
hashes and the leaf are re-written here, line by line from the specification text, using only the project's Poseidon (which is proved against circomlibjs and the circuits by C1.2 and C2.1).

Checks (all GATED):
  1. the specification: the labels (texts, at most 31 octets, values), the frozen 0.1.0 snapshot still holds (additions only), the `level_b` constants against the typed numbers and against the `cryptography`
     package (the P-256 generator, the order, the equation y^2 = x^3 + a x + b on 12 random points), the two recipe entries, the generated circom constants equal a fresh generation, every refusal reason
     code that either module can raise is listed in the specification.
  2. limbs, the signed message, the digest and its six limbs: hand-worked known answers (0, 1, 2^43 - 1, 2^43, 2^256 - 1; three challenges), refusals (negative, too large, not an integer, a challenge that is not a field element).
  3. P-256 keys: 60 random keys accepted with the 12 limbs the gate splits itself; refused: (0, 0), x or y not below p, a point off the curve, a JWK of another curve or kind or shape (reason codes by hand).
  4. P-256 signatures: the pure verification of both libraries gives the verdict of `cryptography` for 100 valid signatures, 25 high-s variants (also valid) and 300 damaged ones (r or s zero, n, above n; one
     bit changed in the digest, r or s; another key; r and s swapped); 5 signatures made BY CONSTRUCTION under genuine keys (valid) and 5 under points that are not on the curve (the library must refuse the key:
     the invalid-curve hazard); the readers of the two forms devices return (64 octets; strict DER) accept the right forms and refuse the wrong ones.
  5. RSA-2048 keys and signatures: 4 random keys accepted with the 17 limbs of 121 bits; refused: 1024, 3072 and 2047 bits, an even modulus, the exponents 3, 17, 65539, a non-minimal exponent text; the verdict of RSASSA-PKCS1-v1_5
     with SHA-256 equals that of `cryptography` for valid, damaged, other-key, RSA-PSS, other-hash and hand-made malformed paddings (a signature not below the modulus, a wrong length).
  6. the key hashes and the leaf equal the gate's own formulas (both key types), and change when one limb of an RSA modulus changes, when the coordinates of a P-256 key are swapped, when the key type changes.
  7. negative controls: planted damage to the gate's own oracle (limb width 42, coordinates swapped, label of the other key type, a swapped argument order of the leaf) is found by the comparison; the undamaged oracle is accepted.
Both languages are run on EVERY operation of checks 2 to 6 and must give the same value or the same refusal (with the same reason code) as each other and as the oracle.

The checks are listed in CHECKS, which is how the mutation meta-test (tools/mutation_checks_of_the_phase_6_gates.py) runs them against private copies of the libraries with one planted defect each.

Artifact: evidence/phase_c6_1_level_b_specification_and_hardware_key_arithmetic.json
Approximate runtime: about 1 minute.
"""
from __future__ import annotations

import base64
import hashlib
import json
import random
import re
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "python"))
sys.path.insert(0, str(PROJECT_ROOT / "tools"))
import cross_language_parity_tools as parity  # noqa: E402
import dev_toolchain as toolchain  # noqa: E402
import freeze_specification_snapshot as snapshot_tool  # noqa: E402
import generate_circom_constants_from_spec as circom_constants_tool  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core import poseidon_hash_over_bn254_scalar_field as project_poseidon  # noqa: E402  (proved against circomlibjs and the circuits by C1.2 and C2.1)
from cryptography.exceptions import InvalidSignature  # noqa: E402
from cryptography.hazmat.primitives import hashes  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, utils  # noqa: E402

RANDOM_SEED = 20261216
SPECIFICATION_DIRECTORY = PROJECT_ROOT / "spec"
BN254_SCALAR_FIELD_PRIME = 21888242871839275222246405745257275088548364400416034343698204186575808495617
NAME_OF_THE_P256_KEY_TYPE = "p256"
NAME_OF_THE_RSA_KEY_TYPE = "rsa_2048"

# ---- typed here from the gate text of PHASE_GATES.md C6.1, DECISIONS F50 / F55 and RFC 8017; NOT read from either library
LABEL_TEXTS_TYPED_HERE = {
  "hardware_entry": "airs-zkpr-v1/hardware-entry", "hardware_key": "airs-zkpr-v1/hardware-key", "hardware_key_rsa": "airs-zkpr-v1/hardware-key-rsa"}
SIGNED_MESSAGE_PREFIX_TYPED_HERE = b"airs-zkpr-v1/level-b-challenge"
BITS_PER_LIMB_OF_THE_DIGEST_AND_OF_A_P256_COORDINATE = 43
NUMBER_OF_LIMBS_OF_THE_DIGEST_AND_OF_A_P256_COORDINATE = 6
BITS_PER_LIMB_OF_AN_RSA_MODULUS = 121
NUMBER_OF_LIMBS_OF_AN_RSA_MODULUS = 17
SHA256_DIGEST_INFO_PREFIX_HEXADECIMAL_TYPED_HERE = "3031300d060960864801650304020105000420"
PUBLIC_SIGNAL_NAMES_TYPED_HERE = ["list_root", "nickname", "scope"] + [f"challenge_digest_limb_{number}" for number in range(6)]
RECIPE_NAMES_TYPED_HERE = ("scoped-nickname-with-p256-hardware-key-presentation", "scoped-nickname-with-rsa-2048-hardware-key-presentation")
# three challenges and the SHA-256 digest of their signed messages, worked out with hashlib from the text above (message = prefix || 0x00 || challenge as 32 octets big-endian) and frozen here as known answers
KNOWN_ANSWERS_OF_THE_CHALLENGE_DIGEST = (
  (0, "54de9d8e79f94aa3f28fa6c3e36b536b4ad7dcf5086f60df58c22d53b6812ba0", [5857102343072, 6511638812741, 5683843159073, 3719201925557, 8335092820218, 729024240883]),
  (1, "b0dcf099aabc6b9bf66cb5679cc0091ac324f49a2b536a3a16ac7bf080284b34", [4331477158708, 2668370253199, 3352554530989, 2971284800653, 4152054736587, 1519241999189]),
  (BN254_SCALAR_FIELD_PRIME - 1, "2fabeba531e389469e51517abff268edcf4162a7feb810ea90d05bf7d6e72044", [4362997276740, 7705663248907, 7958667370490, 813358986358, 6840077903125, 409495620195]))

REASON_MALFORMED = "hardware_key_malformed"
REASON_WRONG_TYPE = "hardware_key_wrong_type"
REASON_NOT_A_P256_POINT = "hardware_key_not_a_valid_p256_point"
REASON_NOT_AN_RSA_KEY = "hardware_key_not_a_valid_rsa_2048_key"
REASON_SIGNATURE_MALFORMED = "hardware_signature_malformed"
NOT_ACCEPTED = object()  # the expectation "the library refuses this input (any exception)"


class OracleSettings:
  """The gate's own formulas (checks 3, 6 and 7), with the switches that check 7 uses to plant damage into THIS oracle (a switch is True only in a planted-damage control)."""

  def __init__(self, bits_per_limb_of_a_p256_coordinate: int = BITS_PER_LIMB_OF_THE_DIGEST_AND_OF_A_P256_COORDINATE, coordinates_swapped: bool = False,
               label_name_of_the_p256_key_hash: str = "hardware_key", label_name_of_the_rsa_key_hash: str = "hardware_key_rsa", leaf_arguments_swapped: bool = False) -> None:
    self.bits_per_limb_of_a_p256_coordinate = bits_per_limb_of_a_p256_coordinate
    self.coordinates_swapped = coordinates_swapped
    self.label_name_of_the_p256_key_hash = label_name_of_the_p256_key_hash
    self.label_name_of_the_rsa_key_hash = label_name_of_the_rsa_key_hash
    self.leaf_arguments_swapped = leaf_arguments_swapped


def print_check_banner(check_index: int, check_count: int, description: str) -> None:
  print(f"[{check_index}/{check_count}] {description} ...")


def require(condition: bool, failure_description: str) -> None:
  if not condition:
    raise AssertionError(failure_description)


def split_into_limbs_the_gates_own_way(value: int, bits_per_limb: int, number_of_limbs: int) -> List[int]:
  return [(value >> (bits_per_limb * position)) & ((1 << bits_per_limb) - 1) for position in range(number_of_limbs)]


def base64url_text_of_octets_without_padding(octets: bytes) -> str:
  return base64.urlsafe_b64encode(octets).rstrip(b"=").decode("ascii")


def label_value_of_a_label_text(label_text: str) -> int:
  return int.from_bytes(label_text.encode("ascii"), "big")


def poseidon_of(field_elements: List[int]) -> int:
  return project_poseidon.poseidon_hash_of_field_elements(field_elements)


def oracle_p256_key_hash(public_point_x: int, public_point_y: int, settings: OracleSettings) -> int:
  first, second = (public_point_y, public_point_x) if settings.coordinates_swapped else (public_point_x, public_point_y)
  bits = settings.bits_per_limb_of_a_p256_coordinate
  label = label_value_of_a_label_text(LABEL_TEXTS_TYPED_HERE[settings.label_name_of_the_p256_key_hash])
  return poseidon_of([label] + split_into_limbs_the_gates_own_way(first, bits, 6) + split_into_limbs_the_gates_own_way(second, bits, 6))


def oracle_rsa_key_hash(modulus: int, settings: OracleSettings) -> int:
  label = label_value_of_a_label_text(LABEL_TEXTS_TYPED_HERE[settings.label_name_of_the_rsa_key_hash])
  limbs = split_into_limbs_the_gates_own_way(modulus, BITS_PER_LIMB_OF_AN_RSA_MODULUS, NUMBER_OF_LIMBS_OF_AN_RSA_MODULUS)
  return poseidon_of([label, poseidon_of([label] + limbs[:15]), limbs[15], limbs[16]])


def oracle_leaf(entry: int, key_hash: int, settings: OracleSettings) -> int:
  label = label_value_of_a_label_text(LABEL_TEXTS_TYPED_HERE["hardware_entry"])
  return poseidon_of([label, key_hash, entry] if settings.leaf_arguments_swapped else [label, entry, key_hash])


def oracle_signed_message(challenge: int) -> bytes:
  return SIGNED_MESSAGE_PREFIX_TYPED_HERE + b"\x00" + challenge.to_bytes(32, "big")


def oracle_digest_limbs(challenge: int) -> List[int]:
  digest_as_number = int.from_bytes(hashlib.sha256(oracle_signed_message(challenge)).digest(), "big")
  return split_into_limbs_the_gates_own_way(digest_as_number, BITS_PER_LIMB_OF_THE_DIGEST_AND_OF_A_P256_COORDINATE, NUMBER_OF_LIMBS_OF_THE_DIGEST_AND_OF_A_P256_COORDINATE)


def run_the_operations_in_both_languages(operations: List[Dict[str, Any]]) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
  """Both libraries answer the same operations; they must agree on every one (accept/refuse and, when accepted, the value; a reader's refusal reason is a value)."""
  python_outcomes = parity.run_batch_on_the_python_library("level_b_batch", {"operations": operations})
  javascript_outcomes = parity.run_batch_on_the_javascript_library("level_b_batch", {"operations": operations})
  comparison = parity.compare_outcome_lists(python_outcomes, javascript_outcomes)
  if comparison["disagreement_count"] != 0:
    raise AssertionError(f"the Python and the JavaScript library disagree: {json.dumps(comparison['first_disagreements'], indent=1)[:3000]}")
  return python_outcomes, javascript_outcomes


def expect_every_case_in_both_languages(cases: List[Tuple[str, Dict[str, Any], Any]]) -> int:
  """cases: (description, operation, expected value or NOT_ACCEPTED). Returns the number of cases. Raises at the first case that a language answers differently from the expectation."""
  python_outcomes, javascript_outcomes = run_the_operations_in_both_languages([operation for _description, operation, _expected in cases])
  for (description, operation, expected), python_outcome, javascript_outcome in zip(cases, python_outcomes, javascript_outcomes):
    for language, outcome in (("python", python_outcome), ("javascript", javascript_outcome)):
      if expected is NOT_ACCEPTED:
        require(not outcome["ok"], f"{description}: the {language} library accepted an input that must be refused: {json.dumps(operation)[:300]} -> {outcome}")
      else:
        require(outcome["ok"] and outcome["value"] == expected, f"{description}: the {language} library gave {outcome}, expected {expected!r}; operation {json.dumps(operation)[:300]}")
  return len(cases)


def describe_a_p256_key(public_point_x: int, public_point_y: int) -> Dict[str, str]:
  return {"key_type": NAME_OF_THE_P256_KEY_TYPE, "x": str(public_point_x), "y": str(public_point_y), "modulus": "0"}


def describe_an_rsa_key(modulus: int) -> Dict[str, str]:
  return {"key_type": NAME_OF_THE_RSA_KEY_TYPE, "x": "0", "y": "0", "modulus": str(modulus)}


def make_a_p256_json_web_key(public_point_x: int, public_point_y: int) -> Dict[str, str]:
  return {"kty": "EC", "crv": "P-256", "x": base64url_text_of_octets_without_padding(public_point_x.to_bytes(32, "big")), "y": base64url_text_of_octets_without_padding(public_point_y.to_bytes(32, "big"))}


def make_an_rsa_json_web_key(modulus: int, exponent_text: str = "AQAB") -> Dict[str, str]:
  return {"kty": "RSA", "n": base64url_text_of_octets_without_padding(modulus.to_bytes((modulus.bit_length() + 7) // 8, "big")), "e": exponent_text}


def make_a_random_p256_key(random_generator: Optional[random.Random] = None):
  private_key = ec.generate_private_key(ec.SECP256R1())
  numbers = private_key.public_key().public_numbers()
  return private_key, numbers.x, numbers.y


def make_the_last_character_of_a_canonical_base64url_text_non_canonical(canonical_text: str) -> str:
  """The same octets with a padding bit of the last character set (the last character of a canonical text of 32 or 256 octets has at least 2 padding bits that are zero, so
  its index is a multiple of 4 and the next index is another character that lenient decoders read as the same octets): the one accepted form of the library is the canonical text."""
  alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
  last_index = alphabet.index(canonical_text[-1])
  require(last_index % 4 == 0, "the last character of a canonical text of whole octets must have its padding bits zero")
  return canonical_text[:-1] + alphabet[last_index + 1]


def make_a_non_canonical_base64url_text_of_32_octets(public_point_value: int) -> str:
  return make_the_last_character_of_a_canonical_base64url_text_non_canonical(base64url_text_of_octets_without_padding(public_point_value.to_bytes(32, "big")))


# --------------------------------------------------------------------------------------------------------------------------------------------- check 1

def read_the_specification_json(file_name: str) -> Any:
  return json.loads((SPECIFICATION_DIRECTORY / file_name).read_text(encoding="utf-8"))


def run_check_1_the_specification(evidence: Dict[str, Any]) -> None:
  print_check_banner(1, NUMBER_OF_CHECKS, "the specification files, the constants and the generated circom constants")
  # (a) the labels
  labels_document = read_the_specification_json("hash_domain_separation_labels.json")
  label_texts_by_name = {entry["name"]: entry["label_text"] for entry in labels_document["labels"]}
  all_label_values = [label_value_of_a_label_text(text) for text in label_texts_by_name.values()]
  require(len(set(all_label_values)) == len(all_label_values), "two labels of the specification have the same value")
  for name, text in LABEL_TEXTS_TYPED_HERE.items():
    require(label_texts_by_name.get(name) == text, f"label {name}: the specification has {label_texts_by_name.get(name)!r}, the gate expects {text!r}")
    require(len(text.encode("ascii")) <= 31, f"label {name} is longer than 31 octets")
  # (b) the frozen snapshot of release 0.1.0: additions only
  snapshot_problems = snapshot_tool.list_problems_comparing_frozen_snapshot_to_specification_directory(snapshot_tool.load_frozen_snapshot())
  require(snapshot_problems == [], f"the frozen 0.1.0 specification snapshot no longer holds: {snapshot_problems[:5]}")
  # (c) the level_b section against the typed numbers
  level_b = read_the_specification_json("protocol_conventions.json")["level_b"]
  require(level_b["signed_message_prefix_text"].encode("ascii") == SIGNED_MESSAGE_PREFIX_TYPED_HERE, "the signed message prefix of the specification is not the typed one")
  require(level_b["digest_limbs"]["bits_per_limb"] == 43 and level_b["digest_limbs"]["number_of_limbs"] == 6, "the digest limbs of the specification are not 6 limbs of 43 bits")
  require(level_b["p256"]["coordinate_limbs"]["bits_per_limb"] == 43 and level_b["p256"]["coordinate_limbs"]["number_of_limbs"] == 6, "the coordinate limbs of the specification are not 6 limbs of 43 bits")
  require(level_b["rsa_2048"]["limbs"]["bits_per_limb"] == 121 and level_b["rsa_2048"]["limbs"]["number_of_limbs"] == 17, "the modulus limbs of the specification are not 17 limbs of 121 bits")
  require(level_b["rsa_2048"]["modulus_bit_length"] == 2048 and level_b["rsa_2048"]["public_exponent"] == 65537, "the RSA key rules of the specification are not 2048 bits and 65537")
  require(level_b["rsa_2048"]["digest_info_prefix_hexadecimal"] == SHA256_DIGEST_INFO_PREFIX_HEXADECIMAL_TYPED_HERE, "the DigestInfo prefix of the specification is not the typed one")
  require(level_b["public_signal_names"] == PUBLIC_SIGNAL_NAMES_TYPED_HERE, "the public signal names of the specification are not the typed ones")
  # (d) the P-256 constants against the `cryptography` package (OpenSSL): the generator, the order, and the curve equation on random points
  p256 = level_b["p256"]
  specification_p, specification_n = int(p256["field_prime_p_hexadecimal"], 16), int(p256["group_order_n_hexadecimal"], 16)
  specification_a, specification_b = int(p256["curve_a_hexadecimal"], 16), int(p256["curve_b_hexadecimal"], 16)
  specification_generator = (int(p256["generator_x_hexadecimal"], 16), int(p256["generator_y_hexadecimal"], 16))
  curve = ec.SECP256R1()
  generator_numbers = ec.derive_private_key(1, curve).public_key().public_numbers()
  require((generator_numbers.x, generator_numbers.y) == specification_generator, "the generator of the specification is not the generator of P-256 (cryptography package)")
  minus_generator_numbers = ec.derive_private_key(specification_n - 1, curve).public_key().public_numbers()
  require((minus_generator_numbers.x, minus_generator_numbers.y) == (specification_generator[0], specification_p - specification_generator[1]),
          "(n - 1) times the generator is not minus the generator: the order or the prime of the specification is wrong")
  try:
    ec.derive_private_key(specification_n, curve)
    order_is_refused_by_cryptography = False
  except ValueError:
    order_is_refused_by_cryptography = True
  require(order_is_refused_by_cryptography, "the cryptography package accepts the order n of the specification as a private value: it is not the order of P-256")
  require(specification_a == specification_p - 3, "the coefficient a of P-256 is p - 3")
  for _ in range(12):
    point = ec.generate_private_key(curve).public_key().public_numbers()
    require((point.y * point.y - (point.x ** 3 + specification_a * point.x + specification_b)) % specification_p == 0, "a random P-256 point does not satisfy the equation with the constants of the specification")
  # (e) the two recipe entries
  recipes_document = read_the_specification_json("recipes_circuits_and_presentation_formats.json")
  recipe_names_in_the_specification = json.dumps(recipes_document)
  for recipe_name in RECIPE_NAMES_TYPED_HERE:
    require(recipe_names_in_the_specification.count(f'"{recipe_name}"') >= 1, f"the recipe {recipe_name} is not in spec/recipes_circuits_and_presentation_formats.json")
  # (f) the generated circom constants equal a fresh generation and carry the three labels with the gate's own values
  generated_text = (PROJECT_ROOT / "circuits" / "generated" / "airs_spec_constants.circom").read_text(encoding="utf-8")
  require(generated_text == circom_constants_tool.render_generated_circom_source(), "circuits/generated/airs_spec_constants.circom differs from a fresh generation (run tools/generate_circom_constants_from_spec.py)")
  for name, text in LABEL_TEXTS_TYPED_HERE.items():
    require(f"function airs_hash_label_{name}() {{ return {label_value_of_a_label_text(text)}; }}" in generated_text, f"the generated circom constants lack label {name} with the value of the typed text")
  # (g) every reason code that either module can raise is listed in the specification
  listed_reason_codes = set(level_b["refusal_reason_codes"])
  for source_path in (PROJECT_ROOT / "python" / "airs_zero_knowledge_privacy_recipes" / "core" / "hardware_key_arithmetic_for_level_b.py",
                      PROJECT_ROOT / "javascript" / "src" / "core" / "hardware_key_arithmetic_for_level_b.mjs"):
    used_reason_codes = set(re.findall(r'HardwareKeyRefused\(\s*"([a-z0-9_]+)"', source_path.read_text(encoding="utf-8")))
    require(len(used_reason_codes) >= 5, f"{source_path.name}: fewer than 5 reason codes found in the source ({sorted(used_reason_codes)}): the check cannot see them")
    require(used_reason_codes <= listed_reason_codes, f"{source_path.name} raises reason codes that the specification does not list: {sorted(used_reason_codes - listed_reason_codes)}")
  print(f"      {len(label_texts_by_name)} labels (3 of Level B), snapshot holds, level_b constants and the P-256 constants checked against cryptography, 2 recipes, circom constants current, reason codes listed")
  evidence["specification"] = {"labels_in_total": len(label_texts_by_name), "level_b_labels": sorted(LABEL_TEXTS_TYPED_HERE), "reason_codes_listed": sorted(listed_reason_codes)}
  print("      PASS")


# --------------------------------------------------------------------------------------------------------------------------------------------- check 2

def run_check_2_limbs_the_signed_message_the_digest_and_its_limbs(evidence: Dict[str, Any]) -> None:
  print_check_banner(2, NUMBER_OF_CHECKS, "limbs, the signed message, the digest and its six limbs: known answers and refusals")
  cases: List[Tuple[str, Dict[str, Any], Any]] = []
  full_limb = 2 ** 43 - 1
  hand_worked_limbs = [
    (0, [0, 0, 0, 0, 0, 0]), (1, [1, 0, 0, 0, 0, 0]), (2 ** 43 - 1, [full_limb, 0, 0, 0, 0, 0]), (2 ** 43, [0, 1, 0, 0, 0, 0]), (2 ** 43 + 5, [5, 1, 0, 0, 0, 0]),
    (2 ** 256 - 1, [full_limb, full_limb, full_limb, full_limb, full_limb, 2 ** 41 - 1]), (2 ** 255, [0, 0, 0, 0, 0, 2 ** 40]), (2 ** 258 - 1, [full_limb] * 6)]
  for value, expected_limbs in hand_worked_limbs:
    require(split_into_limbs_the_gates_own_way(value, 43, 6) == expected_limbs, f"the gate's own limb function is wrong for {value}")
    cases.append((f"limbs of {value}", {"op": "split_limbs", "value": str(value), "bits_per_limb": 43, "number_of_limbs": 6}, [str(limb) for limb in expected_limbs]))
  cases.append(("limbs of the 17 x 121 split of 2^2048 - 1", {"op": "split_limbs", "value": str(2 ** 2048 - 1), "bits_per_limb": 121, "number_of_limbs": 17},
                [str(2 ** 121 - 1)] * 16 + [str(2 ** 112 - 1)]))
  for description, value in (("negative", -1), ("one past the capacity", 2 ** 258), ("far too large", 2 ** 300)):
    cases.append((f"limbs refuse a value that is {description}", {"op": "split_limbs", "value": str(value), "bits_per_limb": 43, "number_of_limbs": 6}, NOT_ACCEPTED))
  random_generator = random.Random(RANDOM_SEED)
  challenges = [challenge for challenge, _digest_hex, _limbs in KNOWN_ANSWERS_OF_THE_CHALLENGE_DIGEST] + [random_generator.randrange(BN254_SCALAR_FIELD_PRIME) for _ in range(60)]
  for challenge, expected_digest_hex, expected_limbs in KNOWN_ANSWERS_OF_THE_CHALLENGE_DIGEST:
    require(hashlib.sha256(oracle_signed_message(challenge)).hexdigest() == expected_digest_hex, "the gate's own known-answer digest does not equal hashlib's")
    require(oracle_digest_limbs(challenge) == expected_limbs, "the gate's own known-answer limbs are wrong")
  for challenge in challenges:
    expected_message = oracle_signed_message(challenge)
    require(len(expected_message) == 63, "the signed message has 63 octets: 30 of prefix, 1 zero, 32 of challenge")
    cases.append((f"signed message of {challenge}", {"op": "signed_message", "challenge": str(challenge)}, expected_message.hex()))
    cases.append((f"digest of {challenge}", {"op": "digest", "challenge": str(challenge)}, hashlib.sha256(expected_message).hexdigest()))
    cases.append((f"digest limbs of {challenge}", {"op": "digest_limbs", "challenge": str(challenge)}, [str(limb) for limb in oracle_digest_limbs(challenge)]))
  for challenge, expected_digest_hex, expected_limbs in KNOWN_ANSWERS_OF_THE_CHALLENGE_DIGEST:
    cases.append((f"known answer digest of {challenge}", {"op": "digest", "challenge": str(challenge)}, expected_digest_hex))
    cases.append((f"known answer limbs of {challenge}", {"op": "digest_limbs", "challenge": str(challenge)}, [str(limb) for limb in expected_limbs]))
  for description, challenge in (("the field prime", BN254_SCALAR_FIELD_PRIME), ("the prime plus one", BN254_SCALAR_FIELD_PRIME + 1), ("2^256", 2 ** 256), ("negative", -1)):
    for operation_name in ("signed_message", "digest", "digest_limbs"):
      cases.append((f"{operation_name} refuses a challenge that is {description}", {"op": operation_name, "challenge": str(challenge)}, NOT_ACCEPTED))
  count = expect_every_case_in_both_languages(cases)
  print(f"      {count} cases: both libraries equal the hand-worked and hashlib values and refuse every value that does not fit")
  evidence["limbs_and_digests"] = {"cases": count}
  print("      PASS")


# --------------------------------------------------------------------------------------------------------------------------------------------- check 3

def run_check_3_p256_keys(evidence: Dict[str, Any]) -> None:
  print_check_banner(3, NUMBER_OF_CHECKS, "P-256 keys: 60 random keys accepted; points and JSON Web Keys that must be refused")
  random_generator = random.Random(RANDOM_SEED + 3)
  field_prime = int(read_the_specification_json("protocol_conventions.json")["level_b"]["p256"]["field_prime_p_hexadecimal"], 16)
  cases: List[Tuple[str, Dict[str, Any], Any]] = []
  keys = [make_a_random_p256_key()[1:] for _ in range(60)]
  for public_point_x, public_point_y in keys:
    cases.append(("the point of a random key is valid", {"op": "p256_point_valid", "x": str(public_point_x), "y": str(public_point_y)}, True))
    cases.append(("the JSON Web Key of a random key is read", {"op": "read_json_web_key", "jwk": make_a_p256_json_web_key(public_point_x, public_point_y), "key_type": NAME_OF_THE_P256_KEY_TYPE},
                  describe_a_p256_key(public_point_x, public_point_y)))
    for coordinate_name, coordinate in (("x", public_point_x), ("y", public_point_y)):
      cases.append((f"the 6 limbs of {coordinate_name}", {"op": "split_limbs", "value": str(coordinate), "bits_per_limb": 43, "number_of_limbs": 6},
                    [str(limb) for limb in split_into_limbs_the_gates_own_way(coordinate, 43, 6)]))
    cases.append(("the key survives encoding as a JSON Web Key and reading", {"op": "encode_json_web_key", "key": describe_a_p256_key(public_point_x, public_point_y)}, make_a_p256_json_web_key(public_point_x, public_point_y)))
  base_x, base_y = keys[0]
  invalid_points = [
    ("the point (0, 0)", 0, 0), ("x = p", field_prime, base_y), ("x = p + 1", field_prime + 1, base_y), ("y = p", base_x, field_prime), ("y = 2^256 - 1", base_x, 2 ** 256 - 1),
    ("x negative", -1, base_y), ("y negative", base_x, -1), ("off the curve: y + 1", base_x, (base_y + 1) % field_prime), ("off the curve: y xor 1", base_x, base_y ^ 1), ("y = 0", base_x, 0),
    ("x = 0 and y = 1", 0, 1), ("the coordinates swapped", base_y, base_x), ("a random pair", random_generator.randrange(field_prime), random_generator.randrange(field_prime)),
    ("x and y equal", base_x, base_x), ("the point with y negated is VALID", base_x, field_prime - base_y)]
  # a genuine point with a SMALL x, and its alias (x + p, y): the same point modulo p, but two different limb lists, so two different key hashes for one key unless the range is checked
  require(field_prime % 4 == 3, "the square root modulo p of this gate needs p = 3 modulo 4")
  curve_a_here = int(read_the_specification_json("protocol_conventions.json")["level_b"]["p256"]["curve_a_hexadecimal"], 16)
  curve_b_here = int(read_the_specification_json("protocol_conventions.json")["level_b"]["p256"]["curve_b_hexadecimal"], 16)
  small_x, small_y = None, None
  for candidate_x in range(1, 500):
    right_side = (candidate_x ** 3 + curve_a_here * candidate_x + curve_b_here) % field_prime
    candidate_y = pow(right_side, (field_prime + 1) // 4, field_prime)
    if candidate_y * candidate_y % field_prime == right_side:
      small_x, small_y = candidate_x, candidate_y
      break
  require(small_x is not None, "no genuine P-256 point with a small x was found among x = 1 .. 499")
  require(small_x + field_prime < 2 ** 256, "the alias of the small x does not fit in 256 bits")
  invalid_points.append((f"the genuine point with the small x = {small_x} is VALID", small_x, small_y))
  invalid_points.append((f"the alias (x + p, y) of the genuine point with x = {small_x}", small_x + field_prime, small_y))
  for description, point_x, point_y in invalid_points:
    expected_validity = description.endswith("is VALID")
    cases.append((f"point: {description}", {"op": "p256_point_valid", "x": str(point_x), "y": str(point_y)}, expected_validity))
  cases.append(("a key hash refuses the alias (x + p, y) of a genuine point", {"op": "p256_key_hash", "x": str(small_x + field_prime), "y": str(small_y)}, NOT_ACCEPTED))
  # JSON Web Keys of the wrong shape (the reason codes are by hand from the meaning of the codes)
  good_jwk = make_a_p256_json_web_key(base_x, base_y)
  encoded_x, encoded_y = good_jwk["x"], good_jwk["y"]

  def jwk_with(**changes: Any) -> Dict[str, Any]:
    changed = dict(good_jwk)
    for member_name, member_value in changes.items():
      if member_value is None and member_name.startswith("without_"):
        del changed[member_name[len("without_"):]]
      else:
        changed[member_name] = member_value
    return changed

  zero_text = base64url_text_of_octets_without_padding(bytes(32))
  malformed_jwks = [
    ("a private member d", jwk_with(d=encoded_x)), ("a private member k", jwk_with(k="AAAA")), ("x missing", jwk_with(without_x=None)), ("y missing", jwk_with(without_y=None)),
    ("x with padding", jwk_with(x=encoded_x + "=")), ("x of 31 octets", jwk_with(x=base64url_text_of_octets_without_padding(base_x.to_bytes(32, "big")[1:]))),
    ("x of 33 octets", jwk_with(x=base64url_text_of_octets_without_padding(b"\x00" + base_x.to_bytes(32, "big")))), ("x with set padding bits", jwk_with(x=make_a_non_canonical_base64url_text_of_32_octets(base_x))),
    ("y with set padding bits", jwk_with(y=make_a_non_canonical_base64url_text_of_32_octets(base_y))), ("x with a plus sign", jwk_with(x="+" + encoded_x[1:])),
    ("x with a slash", jwk_with(x="/" + encoded_x[1:])), ("x with a trailing newline", jwk_with(x=encoded_x + "\n")), ("x with a leading space", jwk_with(x=" " + encoded_x)),
    ("x empty", jwk_with(x="")), ("x a number", jwk_with(x=12345)), ("x null", jwk_with(x=None)), ("y a list", jwk_with(y=[encoded_y])), ("x not ASCII", jwk_with(x="\u00e9" * 43)),
    ("the JSON Web Key is null", None), ("the JSON Web Key is a list", [good_jwk]), ("the JSON Web Key is a text", encoded_x), ("the JSON Web Key is a number", 5)]
  for description, jwk in malformed_jwks:
    cases.append((f"JSON Web Key: {description}", {"op": "read_json_web_key", "jwk": jwk, "key_type": NAME_OF_THE_P256_KEY_TYPE}, {"refused_with_reason": REASON_MALFORMED}))
  wrong_type_jwks = [
    ("curve P-384", jwk_with(crv="P-384")), ("curve P-521", jwk_with(crv="P-521")), ("curve secp256k1", jwk_with(crv="secp256k1")), ("curve missing", jwk_with(without_crv=None)),
    ("kind RSA", jwk_with(kty="RSA")), ("kind OKP", jwk_with(kty="OKP", crv="Ed25519")), ("kind missing", jwk_with(without_kty=None)), ("curve in lower case", jwk_with(crv="p-256")),
    ("a real RSA key", make_an_rsa_json_web_key(2 ** 2047 + 1))]
  for description, jwk in wrong_type_jwks:
    cases.append((f"JSON Web Key: {description}", {"op": "read_json_web_key", "jwk": jwk, "key_type": NAME_OF_THE_P256_KEY_TYPE}, {"refused_with_reason": REASON_WRONG_TYPE}))
  not_a_point_jwks = [
    ("the point (0, 0)", jwk_with(x=zero_text, y=zero_text)), ("x = p", jwk_with(x=base64url_text_of_octets_without_padding(field_prime.to_bytes(32, "big")))),
    ("y = p", jwk_with(y=base64url_text_of_octets_without_padding(field_prime.to_bytes(32, "big")))), ("x = 2^256 - 1", jwk_with(x=base64url_text_of_octets_without_padding(b"\xff" * 32))),
    ("off the curve", jwk_with(y=base64url_text_of_octets_without_padding(((base_y + 1) % field_prime).to_bytes(32, "big")))),
    ("the coordinates swapped", jwk_with(x=encoded_y, y=encoded_x)),
    ("the alias (x + p, y) of a genuine point", jwk_with(x=base64url_text_of_octets_without_padding((small_x + field_prime).to_bytes(32, "big")), y=base64url_text_of_octets_without_padding(small_y.to_bytes(32, "big"))))]
  for description, jwk in not_a_point_jwks:
    cases.append((f"JSON Web Key: {description}", {"op": "read_json_web_key", "jwk": jwk, "key_type": NAME_OF_THE_P256_KEY_TYPE}, {"refused_with_reason": REASON_NOT_A_P256_POINT}))
  count = expect_every_case_in_both_languages(cases)
  print(f"      {count} cases ({len(keys)} random keys; {len(invalid_points)} points; {len(malformed_jwks) + len(wrong_type_jwks) + len(not_a_point_jwks)} JSON Web Keys that must be refused): both languages as the oracle")
  evidence["p256_keys"] = {"cases": count, "random_keys": len(keys), "points": len(invalid_points), "refused_json_web_keys": len(malformed_jwks) + len(wrong_type_jwks) + len(not_a_point_jwks)}
  print("      PASS")


# --------------------------------------------------------------------------------------------------------------------------------------------- check 4

def the_oracle_verdict_of_cryptography_on_an_ecdsa_signature(public_key: Any, digest: bytes, signature_r: int, signature_s: int) -> bool:
  try:
    public_key.verify(utils.encode_dss_signature(signature_r, signature_s), digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
    return True
  except InvalidSignature:
    return False


def the_gates_own_affine_addition_of_two_points(first_point: Any, second_point: Any, field_prime: int, curve_a: int) -> Any:
  """Affine addition on y^2 = x^3 + a x + b (b is never used); None is the point at infinity. Written here, not taken from either library."""
  if first_point is None:
    return second_point
  if second_point is None:
    return first_point
  first_x, first_y = first_point
  second_x, second_y = second_point
  if first_x == second_x:
    if (first_y + second_y) % field_prime == 0:
      return None
    slope = (3 * first_x * first_x + curve_a) * pow(2 * first_y, -1, field_prime) % field_prime
  else:
    slope = (second_y - first_y) * pow(second_x - first_x, -1, field_prime) % field_prime
  third_x = (slope * slope - first_x - second_x) % field_prime
  return (third_x, (slope * (first_x - third_x) - first_y) % field_prime)


def the_gates_own_affine_multiplication_of_a_point(scalar: int, point: Any, field_prime: int, curve_a: int) -> Any:
  result = None
  addend = point
  while scalar > 0:
    if scalar & 1:
      result = the_gates_own_affine_addition_of_two_points(result, addend, field_prime, curve_a)
    addend = the_gates_own_affine_addition_of_two_points(addend, addend, field_prime, curve_a)
    scalar >>= 1
  return result


def make_a_p256_signature_by_construction(generator: Tuple[int, int], public_point: Tuple[int, int], group_order: int, field_prime: int, curve_a: int,
                                          random_generator: random.Random) -> Tuple[bytes, int, int]:
  """(digest, r, s) that satisfy the verification equation of ECDSA under `public_point`, made WITHOUT a private key. Returns when R is not the point at infinity and r is not zero."""
  while True:
    first_scalar = random_generator.randrange(1, group_order)
    second_scalar = random_generator.randrange(1, group_order)
    recovered_point = the_gates_own_affine_addition_of_two_points(
      the_gates_own_affine_multiplication_of_a_point(first_scalar, generator, field_prime, curve_a),
      the_gates_own_affine_multiplication_of_a_point(second_scalar, public_point, field_prime, curve_a), field_prime, curve_a)
    if recovered_point is None or recovered_point[0] % group_order == 0:
      continue
    signature_r = recovered_point[0] % group_order
    signature_s = signature_r * pow(second_scalar, -1, group_order) % group_order
    return (first_scalar * signature_s % group_order).to_bytes(32, "big"), signature_r, signature_s


def run_check_4_p256_signatures(evidence: Dict[str, Any]) -> None:
  print_check_banner(4, NUMBER_OF_CHECKS, "P-256 signatures: the verdict of both libraries equals that of cryptography (100 valid, 300 damaged); the readers of device signatures")
  random_generator = random.Random(RANDOM_SEED + 4)
  group_order = int(read_the_specification_json("protocol_conventions.json")["level_b"]["p256"]["group_order_n_hexadecimal"], 16)
  private_keys_and_points = [make_a_random_p256_key() for _ in range(100)]
  cases: List[Tuple[str, Dict[str, Any], Any]] = []
  verdict_counts = {"valid": 0, "damaged": 0}

  def add_a_verification_case(description: str, key_point: Tuple[int, int], digest: bytes, signature_r: int, signature_s: int, expected_verdict: bool, public_key: Any) -> None:
    require(the_oracle_verdict_of_cryptography_on_an_ecdsa_signature(public_key, digest, signature_r, signature_s) == expected_verdict,
            f"{description}: cryptography's verdict is not the expected {expected_verdict}: the gate's own expectation is wrong")
    cases.append((description, {"op": "p256_verify", "x": str(key_point[0]), "y": str(key_point[1]), "digest_hex": digest.hex(), "r": str(signature_r), "s": str(signature_s)}, expected_verdict))
    verdict_counts["valid" if expected_verdict else "damaged"] += 1

  valid_signatures = []
  for private_key, public_point_x, public_point_y in private_keys_and_points:
    digest = bytes(random_generator.randrange(256) for _ in range(32))
    signature_r, signature_s = utils.decode_dss_signature(private_key.sign(digest, ec.ECDSA(utils.Prehashed(hashes.SHA256()))))
    valid_signatures.append((private_key, public_point_x, public_point_y, digest, signature_r, signature_s))
    add_a_verification_case("a valid signature", (public_point_x, public_point_y), digest, signature_r, signature_s, True, private_key.public_key())
  damage_kinds = [
    "r is zero", "s is zero", "r equals n", "s equals n", "r is above n", "s is above n", "one bit of the digest changed", "one bit of r changed", "one bit of s changed", "another key",
    "r and s swapped"]
  for index in range(300):
    private_key, public_point_x, public_point_y, digest, signature_r, signature_s = valid_signatures[index % 100]
    kind = damage_kinds[index % len(damage_kinds)]
    public_key = private_key.public_key()
    key_point = (public_point_x, public_point_y)
    other_private_key, other_x, other_y = valid_signatures[(index + 37) % 100][0], valid_signatures[(index + 37) % 100][1], valid_signatures[(index + 37) % 100][2]
    if kind == "r is zero":
      add_a_verification_case(kind, key_point, digest, 0, signature_s, False, public_key)
    elif kind == "s is zero":
      add_a_verification_case(kind, key_point, digest, signature_r, 0, False, public_key)
    elif kind == "r equals n":
      add_a_verification_case(kind, key_point, digest, group_order, signature_s, False, public_key)
    elif kind == "s equals n":
      add_a_verification_case(kind, key_point, digest, signature_r, group_order, False, public_key)
    elif kind == "r is above n":
      add_a_verification_case(kind, key_point, digest, signature_r + group_order, signature_s, False, public_key)
    elif kind == "s is above n":
      add_a_verification_case(kind, key_point, digest, signature_r, signature_s + group_order, False, public_key)
    elif kind == "one bit of the digest changed":
      changed_digest = bytearray(digest)
      changed_digest[random_generator.randrange(32)] ^= 1 << random_generator.randrange(8)
      add_a_verification_case(kind, key_point, bytes(changed_digest), signature_r, signature_s, False, public_key)
    elif kind == "one bit of r changed":
      add_a_verification_case(kind, key_point, digest, signature_r ^ (1 << random_generator.randrange(250)), signature_s, False, public_key)
    elif kind == "one bit of s changed":
      add_a_verification_case(kind, key_point, digest, signature_r, signature_s ^ (1 << random_generator.randrange(250)), False, public_key)
    elif kind == "another key":
      add_a_verification_case(kind, (other_x, other_y), digest, signature_r, signature_s, False, other_private_key.public_key())
    else:
      add_a_verification_case(kind, key_point, digest, signature_s, signature_r, False, public_key)
  # a high s (n - s) is ALSO valid: the circuit does not require a low s (25 more valid verdicts)
  for index in range(25):
    private_key, public_point_x, public_point_y, digest, signature_r, signature_s = valid_signatures[index]
    add_a_verification_case("the high s (n - s) of a valid signature", (public_point_x, public_point_y), digest, signature_r, group_order - signature_s, True, private_key.public_key())
  # a signature MADE BY CONSTRUCTION (for any public point, without any private key: pick u1 and u2, compute R = u1 G + u2 Q with the gate's own affine arithmetic, r = R.x mod n, s = r / u2,
  # digest = u1 s) verifies under the equation of ECDSA: valid for a genuine key (cryptography agrees), and it also "verifies" under a point that is NOT on the curve unless the key is validated,
  # because the addition formulas never use the coefficient b (the invalid-curve hazard of F50 (a)); the library must refuse the off-curve key.
  field_prime = int(read_the_specification_json("protocol_conventions.json")["level_b"]["p256"]["field_prime_p_hexadecimal"], 16)
  curve_a = int(read_the_specification_json("protocol_conventions.json")["level_b"]["p256"]["curve_a_hexadecimal"], 16)
  generator = (int(read_the_specification_json("protocol_conventions.json")["level_b"]["p256"]["generator_x_hexadecimal"], 16),
               int(read_the_specification_json("protocol_conventions.json")["level_b"]["p256"]["generator_y_hexadecimal"], 16))
  for index in range(5):
    genuine_private_key, genuine_x, genuine_y = make_a_random_p256_key()
    constructed_digest, constructed_r, constructed_s = make_a_p256_signature_by_construction(generator, (genuine_x, genuine_y), group_order, field_prime, curve_a, random_generator)
    add_a_verification_case("a signature made by construction under a genuine key", (genuine_x, genuine_y), constructed_digest, constructed_r, constructed_s, True, genuine_private_key.public_key())
    off_curve_point = (random_generator.randrange(field_prime), random_generator.randrange(field_prime))
    off_curve_digest, off_curve_r, off_curve_s = make_a_p256_signature_by_construction(generator, off_curve_point, group_order, field_prime, curve_a, random_generator)
    cases.append(("a signature made by construction under a point that is not on the curve is not valid", {
      "op": "p256_verify", "x": str(off_curve_point[0]), "y": str(off_curve_point[1]), "digest_hex": off_curve_digest.hex(), "r": str(off_curve_r), "s": str(off_curve_s)}, False))
    verdict_counts["damaged"] += 1
  # R = u1 G + u2 Q is the POINT AT INFINITY when the digest is -d r (d the private scalar of Q): the verification must say False (ECDSA step "if R is the point at infinity, reject")
  for index in range(5):
    infinity_private_key, infinity_x, infinity_y = valid_signatures[index][0], valid_signatures[index][1], valid_signatures[index][2]
    private_scalar = infinity_private_key.private_numbers().private_value
    infinity_r, infinity_s = random_generator.randrange(1, group_order), random_generator.randrange(1, group_order)
    infinity_digest = ((-private_scalar * infinity_r) % group_order).to_bytes(32, "big")
    add_a_verification_case("a signature for which R is the point at infinity", (infinity_x, infinity_y), infinity_digest, infinity_r, infinity_s, False, infinity_private_key.public_key())
  # the verification on a key that is not a valid point, and on a digest of the wrong length, is a refusal (False), never an error
  private_key, public_point_x, public_point_y, digest, signature_r, signature_s = valid_signatures[0]
  for description, point_x, point_y in (("an off-curve key", public_point_x, public_point_y ^ 1), ("the point (0, 0)", 0, 0)):
    cases.append((f"a valid-looking signature under {description} is not valid", {"op": "p256_verify", "x": str(point_x), "y": str(point_y), "digest_hex": digest.hex(), "r": str(signature_r), "s": str(signature_s)}, False))
  for description, short_digest in (("a digest of 31 octets", digest[:31]), ("a digest of 33 octets", digest + b"\x00"), ("an empty digest", b"")):
    cases.append((f"{description} is not valid", {"op": "p256_verify", "x": str(public_point_x), "y": str(public_point_y), "digest_hex": short_digest.hex(), "r": str(signature_r), "s": str(signature_s)}, False))
  # the readers of what devices return: both forms through verify_hardware_signature and read_ecdsa_signature
  for private_key, public_point_x, public_point_y, digest, signature_r, signature_s in valid_signatures:
    der_signature = utils.encode_dss_signature(signature_r, signature_s)
    key_description = describe_a_p256_key(public_point_x, public_point_y)
    cases.append(("a valid signature in the form of 64 octets", {"op": "verify_hardware_signature", "key": key_description, "digest_hex": digest.hex(), "signature_hex": (signature_r.to_bytes(32, "big") + signature_s.to_bytes(32, "big")).hex()}, True))
    cases.append(("a valid signature in the form of DER", {"op": "verify_hardware_signature", "key": key_description, "digest_hex": digest.hex(), "signature_hex": der_signature.hex()}, True))
    cases.append(("the DER form is read as r and s", {"op": "read_ecdsa_signature", "signature_hex": der_signature.hex()}, {"r": str(signature_r), "s": str(signature_s)}))
    cases.append(("the 64 octets are read as r and s", {"op": "read_ecdsa_signature", "signature_hex": (signature_r.to_bytes(32, "big") + signature_s.to_bytes(32, "big")).hex()}, {"r": str(signature_r), "s": str(signature_s)}))
    verdict_counts["valid"] += 2
  _private_key, public_point_x, public_point_y, digest, signature_r, signature_s = valid_signatures[1]
  good_der = utils.encode_dss_signature(signature_r, signature_s)
  malformed_signature_octets = [
    ("empty", b""), ("one octet", b"\x30"), ("63 octets", bytes(63)), ("65 octets", bytes(65)), ("a DER sequence with the wrong length octet", good_der[:1] + bytes([good_der[1] + 1]) + good_der[2:]),
    ("a DER sequence with trailing octets", good_der + b"\x00"), ("a DER sequence cut short", good_der[:-1]), ("a DER sequence of the wrong tag", b"\x31" + good_der[1:]),
    ("a DER sequence whose length covers a trailing octet", b"\x30" + bytes([len(good_der) - 2 + 1]) + good_der[2:] + b"\x00"),
    ("a DER INTEGER with a needless leading zero", b"\x30\x08\x02\x02\x00\x01\x02\x02\x00\x01"), ("a DER INTEGER that is negative", b"\x30\x06\x02\x01\x80\x02\x01\x01"),
    ("a DER INTEGER of length zero", b"\x30\x05\x02\x00\x02\x01\x01"), ("a DER sequence with the long length form", b"\x30\x81" + bytes([len(good_der) - 2]) + good_der[2:]),
    ("a DER sequence of one INTEGER", b"\x30\x03\x02\x01\x01"), ("a DER sequence of an OCTET STRING instead of an INTEGER", b"\x30\x06\x04\x01\x01\x02\x01\x01"), ("70 octets of zeros", bytes(70))]
  for description, octets in malformed_signature_octets:
    cases.append((f"signature octets: {description}", {"op": "read_ecdsa_signature", "signature_hex": octets.hex()}, {"refused_with_reason": REASON_SIGNATURE_MALFORMED}))
    cases.append((f"signature octets: {description}, as a hardware signature, are not valid", {"op": "verify_hardware_signature", "key": describe_a_p256_key(public_point_x, public_point_y), "digest_hex": digest.hex(), "signature_hex": octets.hex()}, False))
  count = expect_every_case_in_both_languages(cases)
  print(f"      {count} cases: {verdict_counts['valid']} valid and {verdict_counts['damaged']} damaged verdicts equal cryptography's in both languages; {len(malformed_signature_octets)} malformed forms refused")
  evidence["p256_signatures"] = {"cases": count, "valid_verdicts": verdict_counts["valid"], "damaged_verdicts": verdict_counts["damaged"], "malformed_signature_forms": len(malformed_signature_octets)}
  print("      PASS")


# --------------------------------------------------------------------------------------------------------------------------------------------- check 5

def the_oracle_verdict_of_cryptography_on_an_rsa_signature(public_key: Any, digest: bytes, signature_octets: bytes) -> bool:
  try:
    public_key.verify(signature_octets, digest, padding.PKCS1v15(), utils.Prehashed(hashes.SHA256()))
    return True
  except InvalidSignature:
    return False


def raw_rsa_signature_of_an_encoded_message(private_key: Any, encoded_message: bytes) -> bytes:
  """A signature of a hand-made padding (cryptography cannot make one): the raw private operation m^d mod n, for the malformed paddings of check 5."""
  numbers = private_key.private_numbers()
  modulus = numbers.public_numbers.n
  return pow(int.from_bytes(encoded_message, "big"), numbers.d, modulus).to_bytes(256, "big")


def run_check_5_rsa_keys_and_signatures(evidence: Dict[str, Any]) -> None:
  print_check_banner(5, NUMBER_OF_CHECKS, "RSA-2048 keys and signatures: refused sizes and exponents; the verdict equals cryptography's for valid, damaged and malformed signatures")
  random_generator = random.Random(RANDOM_SEED + 5)
  private_keys = [rsa.generate_private_key(public_exponent=65537, key_size=2048) for _ in range(4)]
  moduli = [private_key.public_key().public_numbers().n for private_key in private_keys]
  cases: List[Tuple[str, Dict[str, Any], Any]] = []
  verdict_counts = {"valid": 0, "damaged": 0}
  digest_info_prefix = bytes.fromhex(SHA256_DIGEST_INFO_PREFIX_HEXADECIMAL_TYPED_HERE)
  for modulus in moduli:
    require(modulus.bit_length() == 2048 and modulus % 2 == 1, "a generated RSA modulus is not 2048 bits and odd: the gate's own key is wrong")
    cases.append(("a random RSA-2048 key is read", {"op": "read_json_web_key", "jwk": make_an_rsa_json_web_key(modulus), "key_type": NAME_OF_THE_RSA_KEY_TYPE}, describe_an_rsa_key(modulus)))
    cases.append(("a random RSA-2048 key is valid", {"op": "rsa_key_valid", "modulus": str(modulus), "exponent": "65537"}, True))
    cases.append(("the 17 limbs of an RSA modulus", {"op": "split_limbs", "value": str(modulus), "bits_per_limb": 121, "number_of_limbs": 17}, [str(limb) for limb in split_into_limbs_the_gates_own_way(modulus, 121, 17)]))
    cases.append(("the key survives encoding as a JSON Web Key", {"op": "encode_json_web_key", "key": describe_an_rsa_key(modulus)}, make_an_rsa_json_web_key(modulus)))
  base_modulus = moduli[0]
  bits_of_key_sizes = [(1024, rsa.generate_private_key(65537, 1024).public_key().public_numbers().n), (3072, rsa.generate_private_key(65537, 3072).public_key().public_numbers().n)]
  for key_size, modulus in bits_of_key_sizes:
    require(modulus.bit_length() == key_size, "a generated RSA modulus has an unexpected size")
    cases.append((f"a {key_size}-bit JSON Web Key is refused", {"op": "read_json_web_key", "jwk": make_an_rsa_json_web_key(modulus), "key_type": NAME_OF_THE_RSA_KEY_TYPE}, {"refused_with_reason": REASON_NOT_AN_RSA_KEY}))
    cases.append((f"a {key_size}-bit key is not valid", {"op": "rsa_key_valid", "modulus": str(modulus), "exponent": "65537"}, False))
  modulus_of_2047_bits = base_modulus >> 1
  jwk_of_2047_bits = {"kty": "RSA", "n": base64url_text_of_octets_without_padding(modulus_of_2047_bits.to_bytes(256, "big")), "e": "AQAB"}
  cases.append(("a 2047-bit modulus (256 octets, top bit clear) is refused", {"op": "read_json_web_key", "jwk": jwk_of_2047_bits, "key_type": NAME_OF_THE_RSA_KEY_TYPE}, {"refused_with_reason": REASON_NOT_AN_RSA_KEY}))
  cases.append(("a 2047-bit modulus is not valid", {"op": "rsa_key_valid", "modulus": str(modulus_of_2047_bits | 1), "exponent": "65537"}, False))
  even_modulus = base_modulus + 1
  cases.append(("an even modulus of 2048 bits is refused", {"op": "read_json_web_key", "jwk": make_an_rsa_json_web_key(even_modulus), "key_type": NAME_OF_THE_RSA_KEY_TYPE}, {"refused_with_reason": REASON_NOT_AN_RSA_KEY}))
  for description, modulus_value, exponent_value, expected_validity in (
      ("an even modulus", even_modulus, 65537, False), ("the exponent 3", base_modulus, 3, False), ("the exponent 17", base_modulus, 17, False), ("the exponent 65539", base_modulus, 65539, False),
      ("the exponent 65536", base_modulus, 65536, False), ("the exponent 1", base_modulus, 1, False), ("the exponent 0", base_modulus, 0, False), ("the exponent minus 65537", base_modulus, -65537, False),
      ("a negative modulus of 2048 bits", -base_modulus, 65537, False), ("the modulus zero", 0, 65537, False), ("a modulus of 2049 bits", 2 ** 2048 + 1, 65537, False),
      ("2^2047 + 1 (2048 bits, odd: the rules look at nothing else)", 2 ** 2047 + 1, 65537, True)):
    cases.append((f"rsa_key_valid: {description}", {"op": "rsa_key_valid", "modulus": str(modulus_value), "exponent": str(exponent_value)}, expected_validity))
  for description, exponent_text in (("the exponent 3", "Aw"), ("the exponent 17", "EQ"), ("the exponent 65539", "AQAD"), ("the exponent 65537 written in 4 octets", "AAEAAQ"), ("an empty exponent", ""), ("a missing-looking exponent", "AQAB=")):
    cases.append((f"JSON Web Key: {description}", {"op": "read_json_web_key", "jwk": make_an_rsa_json_web_key(base_modulus, exponent_text), "key_type": NAME_OF_THE_RSA_KEY_TYPE}, {"refused_with_reason": REASON_NOT_AN_RSA_KEY}))
  good_rsa_jwk = make_an_rsa_json_web_key(base_modulus)
  non_canonical_n = make_the_last_character_of_a_canonical_base64url_text_non_canonical(good_rsa_jwk["n"])
  for description, jwk, expected_reason in (
      ("a private member d", dict(good_rsa_jwk, d="AAAA"), REASON_MALFORMED), ("a private member p", dict(good_rsa_jwk, p="AAAA"), REASON_MALFORMED), ("a private member qi", dict(good_rsa_jwk, qi="AAAA"), REASON_MALFORMED),
      ("n with padding", dict(good_rsa_jwk, n=good_rsa_jwk["n"] + "="), REASON_MALFORMED), ("n with set padding bits", dict(good_rsa_jwk, n=non_canonical_n), REASON_MALFORMED),
      ("n with a plus sign", dict(good_rsa_jwk, n="+" + good_rsa_jwk["n"][1:]), REASON_MALFORMED), ("n with a trailing newline", dict(good_rsa_jwk, n=good_rsa_jwk["n"] + "\n"), REASON_MALFORMED),
      ("n missing", {key: value for key, value in good_rsa_jwk.items() if key != "n"}, REASON_MALFORMED), ("n a number", dict(good_rsa_jwk, n=5), REASON_MALFORMED),
      ("e missing", {key: value for key, value in good_rsa_jwk.items() if key != "e"}, REASON_NOT_AN_RSA_KEY), ("kind EC", dict(good_rsa_jwk, kty="EC"), REASON_WRONG_TYPE),
      ("a real P-256 key", make_a_p256_json_web_key(*make_a_random_p256_key()[1:]), REASON_WRONG_TYPE), ("kind missing", {key: value for key, value in good_rsa_jwk.items() if key != "kty"}, REASON_WRONG_TYPE)):
    cases.append((f"RSA JSON Web Key: {description}", {"op": "read_json_web_key", "jwk": jwk, "key_type": NAME_OF_THE_RSA_KEY_TYPE}, {"refused_with_reason": expected_reason}))
  # signatures: the verdict of cryptography is the oracle
  digests = [bytes(random_generator.randrange(256) for _ in range(32)) for _ in range(len(private_keys))]

  def add_an_rsa_case(description: str, modulus: int, public_key: Any, digest: bytes, signature_octets: bytes, expected_verdict: bool) -> None:
    require(len(signature_octets) == 256, f"{description}: the gate's own signature does not have 256 octets")
    require(the_oracle_verdict_of_cryptography_on_an_rsa_signature(public_key, digest, signature_octets) == expected_verdict,
            f"{description}: cryptography's verdict is not the expected {expected_verdict}: the gate's own expectation is wrong")
    key_description = describe_an_rsa_key(modulus)
    cases.append((description, {"op": "verify_hardware_signature", "key": key_description, "digest_hex": digest.hex(), "signature_hex": signature_octets.hex()}, expected_verdict))
    cases.append((description + " (as an integer)", {"op": "rsa_verify", "modulus": str(modulus), "digest_hex": digest.hex(), "signature": str(int.from_bytes(signature_octets, "big"))}, expected_verdict))
    verdict_counts["valid" if expected_verdict else "damaged"] += 2

  for key_position, private_key in enumerate(private_keys):
    modulus, public_key, digest = moduli[key_position], private_key.public_key(), digests[key_position]
    signature_octets = private_key.sign(digest, padding.PKCS1v15(), utils.Prehashed(hashes.SHA256()))
    add_an_rsa_case("a valid RSASSA-PKCS1-v1_5 signature", modulus, public_key, digest, signature_octets, True)
    other_position = (key_position + 1) % len(private_keys)
    add_an_rsa_case("the signature of another key", modulus, public_key, digest, private_keys[other_position].sign(digest, padding.PKCS1v15(), utils.Prehashed(hashes.SHA256())), False)
    add_an_rsa_case("a signature over another digest", modulus, public_key, digest, private_key.sign(digests[other_position], padding.PKCS1v15(), utils.Prehashed(hashes.SHA256())), False)
    for _ in range(6):
      changed = bytearray(signature_octets)
      changed[random_generator.randrange(256)] ^= 1 << random_generator.randrange(8)
      add_an_rsa_case("a signature with one bit changed", modulus, public_key, digest, bytes(changed), False)
    add_an_rsa_case("an RSA-PSS signature over the same digest", modulus, public_key, digest,
                    private_key.sign(digest, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32), utils.Prehashed(hashes.SHA256())), False)
    sha384_digest = hashlib.sha384(b"another message").digest()
    add_an_rsa_case("a signature that is over a SHA-384 digest", modulus, public_key, digest, private_key.sign(sha384_digest, padding.PKCS1v15(), utils.Prehashed(hashes.SHA384())), False)
    add_an_rsa_case("the signature zero", modulus, public_key, digest, bytes(256), False)
    add_an_rsa_case("the signature one", modulus, public_key, digest, bytes(255) + b"\x01", False)
    # hand-made paddings: the raw private operation over an encoded message that is NOT the one correct block
    fill = b"\xff" * (256 - 3 - len(digest_info_prefix) - 32)
    correct_block = b"\x00\x01" + fill + b"\x00" + digest_info_prefix + digest
    require(len(correct_block) == 256, "the gate's own encoded message does not have 256 octets")
    add_an_rsa_case("the correct block signed by hand is valid (the gate's own block is right)", modulus, public_key, digest, raw_rsa_signature_of_an_encoded_message(private_key, correct_block), True)
    malformed_blocks = [
      ("block type 2", b"\x00\x02" + fill + b"\x00" + digest_info_prefix + digest), ("a missing zero separator", b"\x00\x01" + fill + b"\xff" + digest_info_prefix + digest),
      ("a padding octet that is not 0xff", b"\x00\x01" + fill[:100] + b"\xfe" + fill[101:] + b"\x00" + digest_info_prefix + digest), ("a first octet that is not zero", b"\x01\x01" + fill + b"\x00" + digest_info_prefix + digest),
      ("garbage after the digest, shorter padding", b"\x00\x01" + fill[:-4] + b"\x00" + digest_info_prefix + digest + b"\x00\x00\x00\x00"),
      ("the DigestInfo without the NULL parameters", b"\x00\x01" + b"\xff" * (256 - 3 - 17 - 32) + b"\x00" + bytes.fromhex("302f300b060960864801650304020104" + "20") + digest),
      ("the DigestInfo of SHA-1", b"\x00\x01" + b"\xff" * (256 - 3 - 15 - 20) + b"\x00" + bytes.fromhex("3021300906052b0e03021a05000414") + digest[:20]),
      ("a different digest in the correct block", b"\x00\x01" + fill + b"\x00" + digest_info_prefix + bytes(32)), ("no DigestInfo prefix, the digest alone", b"\x00\x01" + b"\xff" * (256 - 3 - 32) + b"\x00" + digest)]
    for description, block in malformed_blocks:
      require(len(block) == 256, f"the gate's own malformed block '{description}' does not have 256 octets")
      add_an_rsa_case(f"a signature of a malformed block: {description}", modulus, public_key, digest, raw_rsa_signature_of_an_encoded_message(private_key, block), False)
    # a signature that is not reduced modulo n: s + n gives the same m^e, so only a range check refuses it
    unreduced = int.from_bytes(signature_octets, "big") + modulus
    cases.append(("a signature that is not below the modulus (s + n) is not valid", {"op": "rsa_verify", "modulus": str(modulus), "digest_hex": digest.hex(), "signature": str(unreduced)}, False))
    cases.append(("a negative signature is not valid", {"op": "rsa_verify", "modulus": str(modulus), "digest_hex": digest.hex(), "signature": "-1"}, False))
    cases.append(("a signature equal to the modulus is not valid", {"op": "rsa_verify", "modulus": str(modulus), "digest_hex": digest.hex(), "signature": str(modulus)}, False))
    verdict_counts["damaged"] += 3
    for description, short_signature in (("255 octets", signature_octets[:255]), ("257 octets", signature_octets + b"\x00"), ("empty", b"")):
      cases.append((f"a signature of {description} cannot be read", {"op": "read_rsa_signature", "signature_hex": short_signature.hex()}, {"refused_with_reason": REASON_SIGNATURE_MALFORMED}))
      cases.append((f"a signature of {description} is not valid", {"op": "verify_hardware_signature", "key": describe_an_rsa_key(modulus), "digest_hex": digest.hex(), "signature_hex": short_signature.hex()}, False))
    cases.append(("a signature of 256 octets is read as an integer", {"op": "read_rsa_signature", "signature_hex": signature_octets.hex()}, str(int.from_bytes(signature_octets, "big"))))
    for description, short_digest in (("31 octets", digest[:31]), ("33 octets", digest + b"\x00")):
      cases.append((f"a digest of {description} is not valid", {"op": "rsa_verify", "modulus": str(modulus), "digest_hex": short_digest.hex(), "signature": str(int.from_bytes(signature_octets, "big"))}, False))
    # a verification under a key that is not valid is a refusal, not an error
    cases.append(("a signature under an invalid key (even modulus) is not valid", {"op": "rsa_verify", "modulus": str(modulus + 1), "digest_hex": digest.hex(), "signature": str(int.from_bytes(signature_octets, "big"))}, False))
  count = expect_every_case_in_both_languages(cases)
  print(f"      {count} cases: {verdict_counts['valid']} valid and {verdict_counts['damaged']} damaged verdicts equal cryptography's in both languages")
  evidence["rsa_2048"] = {"cases": count, "valid_verdicts": verdict_counts["valid"], "damaged_verdicts": verdict_counts["damaged"], "random_keys": len(private_keys)}
  print("      PASS")


# --------------------------------------------------------------------------------------------------------------------------------------------- check 6 and 7

def build_the_cases_of_the_key_hashes_and_the_leaf(settings: OracleSettings, key_material: Dict[str, Any], random_generator: random.Random) -> List[Tuple[str, Dict[str, Any], Any]]:
  cases: List[Tuple[str, Dict[str, Any], Any]] = []
  for public_point_x, public_point_y in key_material["p256_points"]:
    expected_hash = oracle_p256_key_hash(public_point_x, public_point_y, settings)
    cases.append(("the key hash of a P-256 key", {"op": "p256_key_hash", "x": str(public_point_x), "y": str(public_point_y)}, str(expected_hash)))
    cases.append(("the key hash of a P-256 key, through the key object", {"op": "key_hash_of_a_key", "key": describe_a_p256_key(public_point_x, public_point_y)}, str(expected_hash)))
  for modulus in key_material["rsa_moduli"]:
    expected_hash = oracle_rsa_key_hash(modulus, settings)
    cases.append(("the key hash of an RSA-2048 key", {"op": "rsa_key_hash", "modulus": str(modulus)}, str(expected_hash)))
    cases.append(("the key hash of an RSA-2048 key, through the key object", {"op": "key_hash_of_a_key", "key": describe_an_rsa_key(modulus)}, str(expected_hash)))
  for _ in range(40):
    entry, key_hash = random_generator.randrange(BN254_SCALAR_FIELD_PRIME), random_generator.randrange(BN254_SCALAR_FIELD_PRIME)
    cases.append(("a leaf", {"op": "leaf", "entry": str(entry), "key_hash": str(key_hash)}, str(oracle_leaf(entry, key_hash, settings))))
  return cases


def run_check_6_key_hashes_and_the_leaf(evidence: Dict[str, Any]) -> None:
  print_check_banner(6, NUMBER_OF_CHECKS, "the key hashes and the leaf equal the gate's own formulas; they change with one limb, with swapped coordinates, with the key type")
  random_generator = random.Random(RANDOM_SEED + 6)
  settings = OracleSettings()
  key_material = {
    "p256_points": [make_a_random_p256_key()[1:] for _ in range(20)],
    "rsa_moduli": [rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key().public_numbers().n for _ in range(4)]}
  cases = build_the_cases_of_the_key_hashes_and_the_leaf(settings, key_material, random_generator)
  # one limb of an RSA modulus changed: a different hash each time (17 limbs, one bit inside each; the top bit and the lowest bit are left alone so that the key stays valid)
  base_modulus = key_material["rsa_moduli"][0]
  variant_moduli = [base_modulus] + [base_modulus ^ (1 << (121 * limb_position + 7)) for limb_position in range(17)]
  variant_hashes = [oracle_rsa_key_hash(modulus, settings) for modulus in variant_moduli]
  require(len(set(variant_hashes)) == len(variant_hashes), "the gate's own formula gives the same hash for two RSA moduli that differ in one limb")
  for limb_position, modulus in enumerate(variant_moduli):
    cases.append((f"an RSA modulus with a bit changed in limb {limb_position - 1}" if limb_position else "the base RSA modulus", {"op": "rsa_key_hash", "modulus": str(modulus)}, str(variant_hashes[limb_position])))
  # the coordinates swapped: not a point of the curve, so the key is refused; and the oracle value for the swapped coordinates is not the value of the genuine key
  base_x, base_y = key_material["p256_points"][0]
  require(oracle_p256_key_hash(base_x, base_y, settings) != oracle_p256_key_hash(base_y, base_x, settings), "the gate's own formula gives the same hash for swapped coordinates")
  cases.append(("a key hash refuses the coordinates swapped", {"op": "p256_key_hash", "x": str(base_y), "y": str(base_x)}, NOT_ACCEPTED))
  cases.append(("a key hash refuses the point (0, 0)", {"op": "p256_key_hash", "x": "0", "y": "0"}, NOT_ACCEPTED))
  cases.append(("a key hash refuses an RSA modulus of 1024 bits", {"op": "rsa_key_hash", "modulus": str(2 ** 1023 + 1)}, NOT_ACCEPTED))
  cases.append(("a key hash refuses an even RSA modulus", {"op": "rsa_key_hash", "modulus": str(base_modulus + 1)}, NOT_ACCEPTED))
  # the key type changes the hash: the hash of an RSA key is not the hash that the P-256 formula (label hardware_key) would give for the same numbers
  other_type_settings = OracleSettings(label_name_of_the_rsa_key_hash="hardware_key")
  require(oracle_rsa_key_hash(base_modulus, settings) != oracle_rsa_key_hash(base_modulus, other_type_settings), "the gate's own formula does not depend on the label of the key type")
  # the leaf: changes when the entry or the key hash changes, and when the two are swapped; non-canonical arguments are refused
  entry, key_hash = random_generator.randrange(BN254_SCALAR_FIELD_PRIME - 1), random_generator.randrange(BN254_SCALAR_FIELD_PRIME - 1)
  leaves = {oracle_leaf(entry, key_hash, settings), oracle_leaf(entry + 1, key_hash, settings), oracle_leaf(entry, key_hash + 1, settings), oracle_leaf(key_hash, entry, settings)}
  require(len(leaves) == 4, "the gate's own leaf formula gives the same leaf for different arguments")
  for description, leaf_entry, leaf_key_hash in (("the entry", entry + 1, key_hash), ("the key hash", entry, key_hash + 1), ("the entry and the key hash swapped", key_hash, entry)):
    cases.append((f"the leaf changes with {description}", {"op": "leaf", "entry": str(leaf_entry), "key_hash": str(leaf_key_hash)}, str(oracle_leaf(leaf_entry, leaf_key_hash, settings))))
  for description, bad_entry, bad_key_hash in (("the entry is the field prime", BN254_SCALAR_FIELD_PRIME, 5), ("the key hash is the field prime", 5, BN254_SCALAR_FIELD_PRIME), ("the entry is negative", -1, 5), ("the key hash is 2^256", 5, 2 ** 256)):
    cases.append((f"a leaf refuses: {description}", {"op": "leaf", "entry": str(bad_entry), "key_hash": str(bad_key_hash)}, NOT_ACCEPTED))
  count = expect_every_case_in_both_languages(cases)
  print(f"      {count} cases: key hashes of 20 P-256 and 4 + 17 RSA keys and 40 leaves equal the gate's own formulas in both languages; the sensitivity properties hold")
  evidence["key_hashes_and_the_leaf"] = {"cases": count, "p256_keys": 20, "rsa_keys": 4, "rsa_limb_variants": 17, "leaves": 40}
  evidence["_key_material_for_check_7"] = {"p256_points": [[str(point_x), str(point_y)] for point_x, point_y in key_material["p256_points"][:3]], "rsa_moduli": [str(modulus) for modulus in key_material["rsa_moduli"][:1]]}
  print("      PASS")


def run_check_7_negative_controls(evidence: Dict[str, Any]) -> None:
  print_check_banner(7, NUMBER_OF_CHECKS, "negative controls: planted damage to the gate's own oracle is found by the comparison; the undamaged oracle is accepted")
  random_generator = random.Random(RANDOM_SEED + 7)
  key_material_text = evidence.pop("_key_material_for_check_7")
  key_material = {"p256_points": [(int(point_x), int(point_y)) for point_x, point_y in key_material_text["p256_points"]], "rsa_moduli": [int(modulus) for modulus in key_material_text["rsa_moduli"]]}
  expect_every_case_in_both_languages(build_the_cases_of_the_key_hashes_and_the_leaf(OracleSettings(), key_material, random.Random(RANDOM_SEED + 7)))
  planted_damages = [
    ("a limb width of 42 bits instead of 43", OracleSettings(bits_per_limb_of_a_p256_coordinate=42)), ("the coordinates swapped", OracleSettings(coordinates_swapped=True)),
    ("the label of the other key type for the P-256 hash", OracleSettings(label_name_of_the_p256_key_hash="hardware_key_rsa")), ("the label of the other key type for the RSA hash", OracleSettings(label_name_of_the_rsa_key_hash="hardware_key")),
    ("the leaf arguments in the other order", OracleSettings(leaf_arguments_swapped=True))]
  for description, damaged_settings in planted_damages:
    try:
      expect_every_case_in_both_languages(build_the_cases_of_the_key_hashes_and_the_leaf(damaged_settings, key_material, random.Random(RANDOM_SEED + 7)))
    except AssertionError:
      continue
    raise AssertionError(f"negative control failed: damage to the gate's own oracle ({description}) was NOT found by the comparison with the libraries")
  # the verdict comparison of the signature checks: an expectation that is wrong must be found
  _private_key, public_point_x, public_point_y = make_a_random_p256_key()
  wrong_expectation_cases: List[Tuple[str, Dict[str, Any], Any]] = [
    ("a verdict that the gate expects wrongly", {"op": "p256_verify", "x": str(public_point_x), "y": str(public_point_y), "digest_hex": bytes(32).hex(), "r": "1", "s": "1"}, True)]
  try:
    expect_every_case_in_both_languages(wrong_expectation_cases)
  except AssertionError:
    pass
  else:
    raise AssertionError("negative control failed: a wrong expected verdict was not found")
  print(f"      {len(planted_damages)} planted damages to the oracle and a wrong expected verdict were found; the undamaged oracle was accepted by both languages")
  evidence["negative_controls"] = {"planted_damages_to_the_oracle": [description for description, _settings in planted_damages], "wrong_expected_verdict_found": True}
  print("      PASS")


NUMBER_OF_CHECKS = 7
# The checks in order, as the mutation meta-test runs them (each is called with the evidence dictionary only; check 7 needs the key material that check 6 leaves in the evidence).
CHECKS = [
  ("the specification", run_check_1_the_specification),
  ("limbs, the signed message, the digest and its limbs", run_check_2_limbs_the_signed_message_the_digest_and_its_limbs),
  ("P-256 keys", run_check_3_p256_keys),
  ("P-256 signatures", run_check_4_p256_signatures),
  ("RSA-2048 keys and signatures", run_check_5_rsa_keys_and_signatures),
  ("the key hashes and the leaf", run_check_6_key_hashes_and_the_leaf),
  ("negative controls", run_check_7_negative_controls)]
if len(CHECKS) != NUMBER_OF_CHECKS:
  raise AssertionError("NUMBER_OF_CHECKS must be the number of checks in CHECKS")


def main() -> None:
  started_at = time.monotonic()
  print("=== Phase 6 gate C6.1: LEVEL B SPECIFICATION AND HARDWARE KEY ARITHMETIC IN BOTH LANGUAGES ===")
  evidence: Dict[str, Any] = {"written_by_gate": Path(__file__).name, "random_seed": RANDOM_SEED}
  for _description, check in CHECKS:
    check(evidence)
  evidence["gate_seconds"] = round(time.monotonic() - started_at, 1)
  toolchain.write_evidence_json("phase_c6_1_level_b_specification_and_hardware_key_arithmetic", evidence)
  print()
  print(f"=== ALL PHASE 6 LEVEL B SPECIFICATION AND ARITHMETIC (C6.1) CHECKS PASS === ({evidence['gate_seconds']} s)")


if __name__ == "__main__":
  main()
