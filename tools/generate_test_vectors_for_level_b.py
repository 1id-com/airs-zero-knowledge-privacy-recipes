"""Makes the Level B test vector files vectors/r1-level-b-rsa-2048-hardware-key.json and vectors/r1-level-b-p256-hardware-key.json (format airs-zkpr-test-vectors-v1, described in
vectors/README.md): the vectors of the recipe `scoped-nickname-with-rsa-2048-hardware-key-presentation` and of `scoped-nickname-with-p256-hardware-key-presentation` (RC-24, PHASE_GATES C6.6).

A MAKER RUN BY HAND, NEVER BY A GATE: a Groth16 proof is random, so each run makes different proofs; a vector file is made once and then FROZEN (gate C6.6 reads the frozen files and runs
them with both libraries). A real P-256 proof takes about four minutes and about 5 GB of memory, so a complete run of the P-256 file takes about 25 minutes (three proofs by the Python
library, one by the JavaScript library at the same time); the RSA-2048 file takes about two minutes.
  .venv312/bin/python tools/generate_test_vectors_for_level_b.py [--only rsa_2048 p256] [--output-directory vectors]

APPEND-ONLY MODE (2026-12-16): the first run of the C6.6 mutation meta-test found 13 defects of the Python library that the frozen vectors did not show, so FUNCTION vectors were added to this maker (the
boundaries of the challenge, a coordinate spelled x + p, stray padding bits, a private JWK member, s + n, R at infinity, a forgery under a key of order two that is not on the curve, DER spellings,
unreadable signatures, a negative RSA modulus, s + n for RSA, crafted PKCS#1 blocks). The 25 minutes of frozen proofs are NOT made again: with
  .venv312/bin/python tools/generate_test_vectors_for_level_b.py --only-add-the-function-vectors-that-the-existing-files-lack [--output-directory DIRECTORY]
the maker reads the existing files, rebuilds only the function vectors, and appends those whose NAME the file lacks; it changes nothing that the file holds: before it writes, every rebuilt vector
that has the name of an old one must equal it (except a vector whose operation holds a signature that is random, such as an ECDSA signature or an RSA-PSS one) and at least 10 must have been compared,
otherwise it writes nothing. It needs the test worlds that the first run left in build/test_worlds/ (they are not committed: delete them and this mode cannot run).

WHERE THE EXPECTED VERDICTS COME FROM (the oracle), as for the vectors of R1 to R8: the expected reason of every refused presentation is written HERE by hand from the meaning of the code
in spec/error_codes.json and its `verification_order` (never from the output of either library); the expected value of a function vector is computed in this file from the rule that the
specification states with the Python standard library (limbs by shifting, SHA-256 by hashlib), with the `cryptography` package (signature verdicts and the encodings of keys and signatures: an
oracle that is not a library of this project), or with the formulas of the key hash and the leaf written a second time from spec/hash_domain_separation_labels.json using the project's
Poseidon (proved against circomlibjs and the circuits by gates C1.2 and C2.1); a leaf that this file works out is also compared with the leaf in the published list, which accepted proofs
tie to the circuit. The proofs ARE made by the project's libraries (the one thing that nothing else can make).

Every secret and every key in a vector file is TEST DATA (derived from a public seed text) and is labelled as such. Level B parameters are DEVELOPMENT ONLY (DECISIONS F9).
"""
from __future__ import annotations

import argparse
import base64
import copy
import hashlib
import json
import sys
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "python"))
sys.path.insert(0, str(PROJECT_ROOT / "tools"))

import generate_test_vectors_for_recipes_r1_to_r8 as r1_to_r8_maker  # noqa: E402  (its case tables and its helpers are the ones that made the vectors of R1 to R8)
import phase2_gate_helpers as phase_two_helpers  # noqa: E402
import phase6_gate_helpers as level_b_helpers  # noqa: E402
from cryptography.hazmat.primitives import hashes  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, utils  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core import poseidon_hash_over_bn254_scalar_field as project_poseidon  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.baby_jubjub_embedded_curve_arithmetic import derive_public_key_point_from_canonical_secret_scalar  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.hash_uses_with_domain_separation_labels import compute_list_entry_from_public_key_point  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.published_list_files import parse_published_list_text  # noqa: E402

NAME_OF_THE_RSA_KEY_TYPE = "rsa_2048"
NAME_OF_THE_P256_KEY_TYPE = "p256"
RECIPE_DIRECTORY_OF_BOTH_LEVEL_B_RECIPES = "r1-level-b-hardware-key-for-the-scoped-nickname"
FACTS_BY_KEY_TYPE_NAME: Dict[str, Dict[str, Any]] = {
  NAME_OF_THE_RSA_KEY_TYPE: {"recipe_name": "scoped-nickname-with-rsa-2048-hardware-key-presentation", "parameters_directory": "r1-level-b-rsa-2048-hardware-key",
                             "name_of_the_other_level_b_recipe": "scoped-nickname-with-p256-hardware-key-presentation", "other_key_type_name": NAME_OF_THE_P256_KEY_TYPE},
  NAME_OF_THE_P256_KEY_TYPE: {"recipe_name": "scoped-nickname-with-p256-hardware-key-presentation", "parameters_directory": "r1-level-b-p256-hardware-key",
                              "name_of_the_other_level_b_recipe": "scoped-nickname-with-rsa-2048-hardware-key-presentation", "other_key_type_name": NAME_OF_THE_RSA_KEY_TYPE},
}
NUMBER_OF_MEMBERS_OF_EACH_WORLD = 100
NUMBER_OF_MEMBERS_WITH_A_REAL_PRIVATE_KEY = 12
POSITION_OF_THE_AGENT = 7
POSITION_OF_ANOTHER_AGENT = 8
SIGNED_MESSAGE_PREFIX = b"airs-zkpr-v1/level-b-challenge"  # typed from PHASE_GATES / spec/protocol_conventions.json level_b (gate C6.1 compares the specification file with it)
# The NIST P-256 curve (FIPS 186-4 D.1.2.3), typed here and compared with the `cryptography` package at the start of the run.
P256_FIELD_PRIME = 2**256 - 2**224 + 2**192 + 2**96 - 1
P256_GENERATOR_X = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
P256_GENERATOR_Y = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5
P256_GROUP_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
BITS_PER_LIMB_OF_A_P256_COORDINATE = 43
NUMBER_OF_LIMBS_OF_A_P256_COORDINATE = 6
BITS_PER_LIMB_OF_AN_RSA_MODULUS = 121
NUMBER_OF_LIMBS_OF_AN_RSA_MODULUS = 17
RSA_PUBLIC_EXPONENT = 65537


def say(text: str) -> None:
  print(text, flush=True)


# ------------------------------------------------------------------------------------------------------------------------------------------------------------ independent oracles
def read_the_label_value_of_a_label_name_from_the_specification(label_name: str) -> int:
  labels = json.loads((PROJECT_ROOT / "spec" / "hash_domain_separation_labels.json").read_text(encoding="utf-8"))["labels"]
  label_text = next(label["label_text"] for label in labels if label["name"] == label_name)
  return int.from_bytes(label_text.encode("ascii"), "big")


def read_the_bn254_scalar_field_prime_from_the_specification() -> int:
  return int(json.loads((PROJECT_ROOT / "spec" / "bn254_scalar_field_and_baby_jubjub_constants.json").read_text(encoding="utf-8"))["bn254_scalar_field_prime_p"])


def find_the_point_of_p256_with_x_equal_to_zero() -> int:
  """The y coordinate of the point of P-256 whose x is 0 (y^2 = b modulo p; the prime is 3 modulo 4, so the square root is b^((p+1)/4)); the point is checked with the `cryptography` package.
  Its other spelling, x = p, still fits in 32 octets: the strongest test of 'a coordinate must be below the field prime' (an earlier vector used x = p with the generator's y, which is
  not on the curve anyway, so a verifier that forgot the range check still refused it)."""
  curve_b = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
  y_of_the_point_with_x_zero = pow(curve_b % P256_FIELD_PRIME, (P256_FIELD_PRIME + 1) // 4, P256_FIELD_PRIME)
  ec.EllipticCurvePublicNumbers(0, y_of_the_point_with_x_zero, ec.SECP256R1()).public_key()  # raises ValueError unless the point is on the curve
  return y_of_the_point_with_x_zero


def split_into_little_endian_limbs_by_shifting(value: int, bits_per_limb: int, number_of_limbs: int) -> List[int]:
  mask = (1 << bits_per_limb) - 1
  return [(value >> (bits_per_limb * position)) & mask for position in range(number_of_limbs)]


def work_out_the_p256_key_hash_from_the_specification(x: int, y: int) -> int:
  limbs = split_into_little_endian_limbs_by_shifting(x, 43, 6) + split_into_little_endian_limbs_by_shifting(y, 43, 6)
  return project_poseidon.poseidon_hash_of_field_elements([read_the_label_value_of_a_label_name_from_the_specification("hardware_key")] + limbs)


def work_out_the_rsa_key_hash_from_the_specification(modulus: int) -> int:
  label = read_the_label_value_of_a_label_name_from_the_specification("hardware_key_rsa")
  limbs = split_into_little_endian_limbs_by_shifting(modulus, 121, 17)
  return project_poseidon.poseidon_hash_of_field_elements([label, project_poseidon.poseidon_hash_of_field_elements([label] + limbs[:15]), limbs[15], limbs[16]])


def work_out_the_hardware_bound_leaf_from_the_specification(entry: int, key_hash: int) -> int:
  return project_poseidon.poseidon_hash_of_field_elements([read_the_label_value_of_a_label_name_from_the_specification("hardware_entry"), entry, key_hash])


def work_out_the_signed_message_octets(challenge: int) -> bytes:
  return SIGNED_MESSAGE_PREFIX + b"\x00" + challenge.to_bytes(32, "big")


def encode_an_integer_as_unpadded_base64url(value: int, octet_count: int) -> str:
  return base64.urlsafe_b64encode(value.to_bytes(octet_count, "big")).rstrip(b"=").decode("ascii")


def check_the_typed_p256_constants_against_the_cryptography_package() -> None:
  generator = ec.derive_private_key(1, ec.SECP256R1()).public_key().public_numbers()
  curve = ec.SECP256R1()
  if (generator.x, generator.y) != (P256_GENERATOR_X, P256_GENERATOR_Y):
    raise AssertionError("the P-256 generator typed in this maker is not the generator of the cryptography package")
  if curve.key_size != 256:
    raise AssertionError("unexpected key size of the cryptography package's P-256")


# ------------------------------------------------------------------------------------------------------------------------------------------------------------ making the proofs
def make_the_presentations_of_one_world(world: Any, key_type_name: str, wants_a_javascript_proof: bool) -> Dict[str, Any]:
  """Real proofs: base (position of the agent, challenge 1), other (the same agent, challenge 2), another agent, and, if asked, one made by the JavaScript library (challenge 4).
  Returns {name: (presentation, challenge)} and the language of each."""
  challenges = {name: phase_two_helpers.make_fresh_challenge_wire_text() for name in ("base", "other", "another_agent", "javascript")}

  def make_one_case(name: str, position: int) -> Dict[str, Any]:
    options = level_b_helpers.make_the_base_options_of_a_creation_case(world, position, challenges[name], engine="real")
    options["minimum_list_size"] = NUMBER_OF_MEMBERS_OF_EACH_WORLD
    options["now_unix_seconds"] = r1_to_r8_maker.NOW_UNIX_SECONDS_OF_THE_VERIFIER
    return {"name": name, "hardware_key_type_name": key_type_name, "options": options}

  results: Dict[str, Any] = {}
  javascript_outcomes: List[Any] = []
  problems_of_the_javascript_thread: List[BaseException] = []

  def run_the_javascript_proof() -> None:
    say(f"[{key_type_name}] the JavaScript library makes one proof (in parallel with the Python proofs) ...")
    try:
      javascript_outcomes.extend(level_b_helpers.run_creation_cases_in_javascript(
        world, [make_one_case("javascript", POSITION_OF_THE_AGENT)], f"level_b_vectors_javascript_proof_{key_type_name}", node_heap_megabytes=12000, wall_clock_timeout_seconds=7200.0))
    except BaseException as problem:  # noqa: BLE001 -- handed to the main thread, which raises it after the Python proofs
      problems_of_the_javascript_thread.append(problem)

  javascript_thread = threading.Thread(target=run_the_javascript_proof) if wants_a_javascript_proof else None
  if javascript_thread is not None:
    javascript_thread.start()
  for name, position in (("base", POSITION_OF_THE_AGENT), ("other", POSITION_OF_THE_AGENT), ("another_agent", POSITION_OF_ANOTHER_AGENT)):
    started = time.monotonic()
    say(f"[{key_type_name}] the Python library makes the proof '{name}' ...")
    outcome = level_b_helpers.run_creation_cases_in_python(world, [make_one_case(name, position)])[0]
    if not outcome["ok"]:
      raise AssertionError(f"the Python prover refused a valid request '{name}': {outcome}")
    results[name] = {"presentation": outcome["presentation"], "challenge": challenges[name], "made_by": "python"}
    say(f"[{key_type_name}]   done in {time.monotonic() - started:.0f} s")
  if javascript_thread is not None:
    javascript_thread.join()
    if problems_of_the_javascript_thread:
      raise problems_of_the_javascript_thread[0]
    outcome = javascript_outcomes[0]
    if not outcome["ok"]:
      raise AssertionError(f"the JavaScript prover refused a valid request: {outcome}")
    results["javascript"] = {"presentation": outcome["presentation"], "challenge": challenges["javascript"], "made_by": "javascript"}
  return results


# ------------------------------------------------------------------------------------------------------------------------------------------------------------ the function vectors
def make_a_function_vector(name: str, operation: Dict[str, Any], value: Any = None, refused: bool = False) -> Dict[str, Any]:
  return {"name": name, "batch_command": "level_b_batch", "operation": operation, "expected": {"ok": False} if refused else {"ok": True, "value": value}}


def decode_unpadded_base64url_text_to_an_integer(text: str) -> int:
  return int.from_bytes(base64.urlsafe_b64decode(text + "=" * (-len(text) % 4)), "big")


def describe_a_public_key_for_an_operation(key_type_name: str, jwk: Dict[str, Any]) -> Dict[str, Any]:
  if key_type_name == NAME_OF_THE_P256_KEY_TYPE:
    return {"key_type": NAME_OF_THE_P256_KEY_TYPE, "x": str(decode_unpadded_base64url_text_to_an_integer(jwk["x"])), "y": str(decode_unpadded_base64url_text_to_an_integer(jwk["y"]))}
  return {"key_type": NAME_OF_THE_RSA_KEY_TYPE, "modulus": str(decode_unpadded_base64url_text_to_an_integer(jwk["n"]))}


def split_a_p256_coordinate_into_six_limbs_as_decimal_texts(value: int) -> List[str]:
  return [str(limb) for limb in split_into_little_endian_limbs_by_shifting(value, 43, 6)]


def make_the_common_function_vectors(prefix: str, base_challenge_decimal: str) -> List[Dict[str, Any]]:
  limbs_of_a_p256_coordinate = split_a_p256_coordinate_into_six_limbs_as_decimal_texts
  vectors = [
    make_a_function_vector(f"{prefix}limbs of 0", {"op": "split_limbs", "value": "0", "bits_per_limb": 43, "number_of_limbs": 6}, limbs_of_a_p256_coordinate(0)),
    make_a_function_vector(f"{prefix}limbs of 1", {"op": "split_limbs", "value": "1", "bits_per_limb": 43, "number_of_limbs": 6}, limbs_of_a_p256_coordinate(1)),
    make_a_function_vector(f"{prefix}limbs of 2^43 - 1", {"op": "split_limbs", "value": str(2**43 - 1), "bits_per_limb": 43, "number_of_limbs": 6}, limbs_of_a_p256_coordinate(2**43 - 1)),
    make_a_function_vector(f"{prefix}limbs of 2^43", {"op": "split_limbs", "value": str(2**43), "bits_per_limb": 43, "number_of_limbs": 6}, limbs_of_a_p256_coordinate(2**43)),
    make_a_function_vector(f"{prefix}limbs of 2^256 - 1", {"op": "split_limbs", "value": str(2**256 - 1), "bits_per_limb": 43, "number_of_limbs": 6}, limbs_of_a_p256_coordinate(2**256 - 1)),
    make_a_function_vector(f"{prefix}limbs of the largest value that six limbs of 43 bits hold, 2^258 - 1", {"op": "split_limbs", "value": str(2**258 - 1), "bits_per_limb": 43, "number_of_limbs": 6},
                           limbs_of_a_p256_coordinate(2**258 - 1)),
    make_a_function_vector(f"{prefix}limbs of 2^258 (does not fit in six limbs of 43 bits) is refused", {"op": "split_limbs", "value": str(2**258), "bits_per_limb": 43, "number_of_limbs": 6}, refused=True),
    make_a_function_vector(f"{prefix}limbs of a negative number is refused", {"op": "split_limbs", "value": "-1", "bits_per_limb": 43, "number_of_limbs": 6}, refused=True),
  ]
  bn254_scalar_field_prime = read_the_bn254_scalar_field_prime_from_the_specification()
  for challenge_text, description in (("0", "challenge 0"), ("1", "challenge 1"), (base_challenge_decimal, "the challenge of the base presentation"),
                                      (str(bn254_scalar_field_prime - 1), "the largest field element (the field prime minus one)")):
    challenge = int(challenge_text)
    message = work_out_the_signed_message_octets(challenge)
    digest = hashlib.sha256(message).digest()
    vectors.append(make_a_function_vector(f"{prefix}signed message of {description}", {"op": "signed_message", "challenge": challenge_text}, message.hex()))
    vectors.append(make_a_function_vector(f"{prefix}SHA-256 digest of the signed message of {description}", {"op": "digest", "challenge": challenge_text}, digest.hex()))
    vectors.append(make_a_function_vector(f"{prefix}six limbs of 43 bits of the digest of {description}", {"op": "digest_limbs", "challenge": challenge_text},
                                          [str(limb) for limb in split_into_little_endian_limbs_by_shifting(int.from_bytes(digest, "big"), 43, 6)]))
  vectors.append(make_a_function_vector(f"{prefix}signed message of a challenge of 257 bits is refused", {"op": "signed_message", "challenge": str(2**256)}, refused=True))
  # A challenge is a field element (spec/protocol_conventions.json: a value greater than or equal to the BN254 scalar field prime is refused). Found by the mutation run of gate C6.6 (2026-12-16): the only
  # refused challenge used to be 2^256, which fails anyway because it does not fit in the 32 octets of the message, so a library that forgot the field prime passed every vector. These
  # challenges DO fit in 32 octets: the field prime itself, the next number and the largest 32-octet number.
  for challenge_text, description in ((str(bn254_scalar_field_prime), "the field prime"), (str(bn254_scalar_field_prime + 1), "the field prime plus one"),
                                      (str(2**256 - 1), "2^256 - 1 (fits in 32 octets and is not a field element)")):
    for operation_name, operation_description in (("signed_message", "signed message"), ("digest", "digest"), ("digest_limbs", "digest limbs")):
      vectors.append(make_a_function_vector(f"{prefix}the {operation_description} of a challenge equal to {description} is refused", {"op": operation_name, "challenge": challenge_text}, refused=True))
  return vectors


ALPHABET_OF_UNPADDED_BASE64URL_TEXT = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"


def spell_a_coordinate_text_with_stray_padding_bits(canonical_text_of_32_octets: str) -> str:
  """32 octets are 256 bits: 42 characters of 6 bits and 4 bits in the 43rd, whose low 2 bits are padding that the one canonical text holds as zero. A lenient decoder reads the text below as the
  SAME 32 octets (so a key would have several spellings: several key hashes, leaves and nicknames for one device); the library must refuse it."""
  last_character_value = ALPHABET_OF_UNPADDED_BASE64URL_TEXT.index(canonical_text_of_32_octets[-1])
  if len(canonical_text_of_32_octets) != 43 or last_character_value % 4 != 0:
    raise AssertionError("the canonical text of 32 octets must have 43 characters and zero padding bits in the last one")
  text_with_a_stray_bit = canonical_text_of_32_octets[:-1] + ALPHABET_OF_UNPADDED_BASE64URL_TEXT[last_character_value + 1]
  if base64.urlsafe_b64decode(text_with_a_stray_bit + "=") != base64.urlsafe_b64decode(canonical_text_of_32_octets + "="):
    raise AssertionError("the text with a stray padding bit must decode to the same octets as the canonical text (the vector would not show what it must)")
  return text_with_a_stray_bit


def make_a_der_ecdsa_signature_from_the_contents_of_its_two_integers(content_of_r: bytes, content_of_s: bytes, octets_inside_the_sequence_after_the_integers: bytes = b"") -> bytes:
  """DER written here octet by octet (SEQUENCE 0x30, INTEGER 0x02, every length below 128) so that forms that no correct encoder makes can be written down on purpose."""
  body = b"\x02" + bytes([len(content_of_r)]) + content_of_r + b"\x02" + bytes([len(content_of_s)]) + content_of_s + octets_inside_the_sequence_after_the_integers
  if len(body) >= 128:
    raise AssertionError("this helper writes only DER lengths below 128")
  return b"\x30" + bytes([len(body)]) + body


def find_an_ecdsa_signature_that_verifies_under_a_point_of_order_two_without_any_private_key(digest: bytes) -> Tuple[int, int]:
  """THE INVALID-CURVE FORGERY. The point (1, 0) lies on y^2 = x^3 - 3x + 2, not on P-256, and it is its own negative (y = 0): 2 * (1, 0) is the point at infinity. The addition formulas of a short Weierstrass
  curve with a = -3 do not contain b, so a verifier that does not check that the key is ON P-256 computes u1 * G + u2 * (1, 0) = u1 * G whenever u2 is even. Pick k, let R = k * G, r = x(R) mod n and
  s = e / k mod n (e the digest as a number): then u1 = e / s = k, and u2 = r / s = r * k / e: try k until that is even. The pair (r, s) then verifies under the key (1, 0) for the digest, with no private key."""
  digest_as_number_modulo_the_group_order = int.from_bytes(digest, "big") % P256_GROUP_ORDER
  if digest_as_number_modulo_the_group_order == 0:
    raise AssertionError("a digest that is 0 modulo the group order cannot be used for this construction")
  for k in range(2, 2000):
    x_of_the_point_of_k = ec.derive_private_key(k, ec.SECP256R1()).public_key().public_numbers().x
    r = x_of_the_point_of_k % P256_GROUP_ORDER
    s = (digest_as_number_modulo_the_group_order * pow(k, -1, P256_GROUP_ORDER)) % P256_GROUP_ORDER
    if r == 0 or s == 0:
      continue
    u2 = (r * pow(s, -1, P256_GROUP_ORDER)) % P256_GROUP_ORDER
    if u2 != 0 and u2 % 2 == 0:
      return r, s
  raise AssertionError("no k below 2000 gave an even u2")


def sign_a_digest_with_ecdsa_returning_r_and_s(private_key: Any, digest: bytes) -> Tuple[int, int]:
  signature_der = private_key.sign(digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
  return utils.decode_dss_signature(signature_der)


def the_cryptography_package_accepts_a_p256_signature(public_key_numbers: Any, digest: bytes, r: int, s: int) -> bool:
  try:
    public_key_numbers.public_key().verify(utils.encode_dss_signature(r, s), digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
    return True
  except Exception:  # noqa: BLE001 -- the package raises InvalidSignature or ValueError for every damaged value; both mean "not accepted"
    return False


def make_the_p256_function_vectors(world: Any, base_challenge_decimal: str) -> List[Dict[str, Any]]:
  prefix = "[p256] "
  vectors = make_the_common_function_vectors(prefix, base_challenge_decimal)
  agent_jwk = world.hardware_public_json_web_keys_by_position[POSITION_OF_THE_AGENT]
  agent_key_description = describe_a_public_key_for_an_operation(NAME_OF_THE_P256_KEY_TYPE, agent_jwk)
  agent_x, agent_y = int(agent_key_description["x"]), int(agent_key_description["y"])
  agent_private_key = level_b_helpers.load_a_test_private_key_from_its_description(world.private_key_descriptions_of_the_first_members[POSITION_OF_THE_AGENT])
  other_private_key = level_b_helpers.load_a_test_private_key_from_its_description(world.private_key_descriptions_of_the_first_members[POSITION_OF_ANOTHER_AGENT])
  digest = hashlib.sha256(work_out_the_signed_message_octets(int(base_challenge_decimal))).digest()
  r, s = sign_a_digest_with_ecdsa_returning_r_and_s(agent_private_key, digest)
  other_r, other_s = sign_a_digest_with_ecdsa_returning_r_and_s(other_private_key, digest)
  agent_public_numbers = agent_private_key.public_key().public_numbers()
  damaged_digest = bytes([digest[0] ^ 1]) + digest[1:]
  y_of_the_point_with_x_zero = find_the_point_of_p256_with_x_equal_to_zero()
  # a point is valid when it is on the curve y^2 = x^3 - 3x + b with 0 <= x, y < p (the rule of the specification and of NIST); the generator is the known valid point
  vectors += [
    make_a_function_vector(f"{prefix}the generator of P-256 is a valid public key", {"op": "p256_point_valid", "x": str(P256_GENERATOR_X), "y": str(P256_GENERATOR_Y)}, True),
    make_a_function_vector(f"{prefix}the public key of the TEST agent is a valid public key", {"op": "p256_point_valid", "x": str(agent_x), "y": str(agent_y)}, True),
    make_a_function_vector(f"{prefix}the generator with y plus one is not on the curve", {"op": "p256_point_valid", "x": str(P256_GENERATOR_X), "y": str(P256_GENERATOR_Y + 1)}, False),
    make_a_function_vector(f"{prefix}the point (0, 0) is not on the curve", {"op": "p256_point_valid", "x": "0", "y": "0"}, False),
    make_a_function_vector(f"{prefix}x equal to the field prime is not valid", {"op": "p256_point_valid", "x": str(P256_FIELD_PRIME), "y": str(P256_GENERATOR_Y)}, False),
    make_a_function_vector(f"{prefix}y equal to the field prime is not valid", {"op": "p256_point_valid", "x": str(P256_GENERATOR_X), "y": str(P256_FIELD_PRIME)}, False),
    make_a_function_vector(f"{prefix}x of 257 bits is not valid", {"op": "p256_point_valid", "x": str(2**256), "y": str(P256_GENERATOR_Y)}, False),
    # SECOND SPELLINGS OF A VALID POINT (found by the mutation run of gate C6.6, 2026-12-16): every vector above that has x or y equal to the field prime is ALSO off the curve, so a verifier that forgot
    # the rule "x and y below p" still refused it by the curve equation. A point is the same point modulo p, so these spellings satisfy the equation and only the range rule refuses them.
    make_a_function_vector(f"{prefix}the point with x equal to 0 is a valid public key", {"op": "p256_point_valid", "x": "0", "y": str(y_of_the_point_with_x_zero)}, True),
    make_a_function_vector(f"{prefix}the same point spelled with x equal to the field prime (32 octets, the same point modulo p) is not valid", {"op": "p256_point_valid", "x": str(P256_FIELD_PRIME), "y": str(y_of_the_point_with_x_zero)}, False),
    make_a_function_vector(f"{prefix}the generator spelled with x plus the field prime is not valid", {"op": "p256_point_valid", "x": str(P256_GENERATOR_X + P256_FIELD_PRIME), "y": str(P256_GENERATOR_Y)}, False),
    make_a_function_vector(f"{prefix}the generator spelled with y plus the field prime is not valid", {"op": "p256_point_valid", "x": str(P256_GENERATOR_X), "y": str(P256_GENERATOR_Y + P256_FIELD_PRIME)}, False),
    make_a_function_vector(f"{prefix}the key hash of the point with x equal to 0 (formula of the specification)", {"op": "p256_key_hash", "x": "0", "y": str(y_of_the_point_with_x_zero)},
                           str(work_out_the_p256_key_hash_from_the_specification(0, y_of_the_point_with_x_zero))),
    make_a_function_vector(f"{prefix}the key hash of the same point spelled with x equal to the field prime is refused (one key must not have two key hashes)",
                           {"op": "p256_key_hash", "x": str(P256_FIELD_PRIME), "y": str(y_of_the_point_with_x_zero)}, refused=True),
    make_a_function_vector(f"{prefix}a JSON Web Key with x equal to 0 is read", {"op": "read_json_web_key", "jwk": {"kty": "EC", "crv": "P-256", "x": encode_an_integer_as_unpadded_base64url(0, 32),
                                                                                                                   "y": encode_an_integer_as_unpadded_base64url(y_of_the_point_with_x_zero, 32)},
                                                                              "key_type": NAME_OF_THE_P256_KEY_TYPE},
                           {"key_type": NAME_OF_THE_P256_KEY_TYPE, "x": "0", "y": str(y_of_the_point_with_x_zero), "modulus": "0"}),
    make_a_function_vector(f"{prefix}a JSON Web Key whose x is the field prime (the same point as x equal to 0) is refused", {"op": "read_json_web_key", "jwk": {
                             "kty": "EC", "crv": "P-256", "x": encode_an_integer_as_unpadded_base64url(P256_FIELD_PRIME, 32), "y": encode_an_integer_as_unpadded_base64url(y_of_the_point_with_x_zero, 32)},
                             "key_type": NAME_OF_THE_P256_KEY_TYPE}, {"refused_with_reason": "hardware_key_not_a_valid_p256_point"}),
    make_a_function_vector(f"{prefix}key hash of the generator (formula of the specification)", {"op": "p256_key_hash", "x": str(P256_GENERATOR_X), "y": str(P256_GENERATOR_Y)},
                           str(work_out_the_p256_key_hash_from_the_specification(P256_GENERATOR_X, P256_GENERATOR_Y))),
    make_a_function_vector(f"{prefix}key hash of the TEST agent's key", {"op": "p256_key_hash", "x": str(agent_x), "y": str(agent_y)}, str(work_out_the_p256_key_hash_from_the_specification(agent_x, agent_y))),
    make_a_function_vector(f"{prefix}key hash of the TEST agent's key, given as a key description", {"op": "key_hash_of_a_key", "key": agent_key_description},
                           str(work_out_the_p256_key_hash_from_the_specification(agent_x, agent_y))),
    # The order of the coordinates in the hash (x limbs first, then y limbs) is pinned by the two key hash vectors above, whose expected values come from the formula of the specification. The swapped point is
    # NOT on the curve, so the function refuses it (found by the first run of these vectors in both libraries: an earlier version of this vector expected the formula's value, which was a mistake of the vector).
    make_a_function_vector(f"{prefix}the key hash of a point that is not on the curve (the coordinates of the TEST agent's key swapped) is refused", {"op": "p256_key_hash", "x": str(agent_y), "y": str(agent_x)}, refused=True),
    make_a_function_vector(f"{prefix}p256 signature of the TEST agent over the digest of the base challenge is valid", {"op": "p256_verify", "x": str(agent_x), "y": str(agent_y), "digest_hex": digest.hex(), "r": str(r), "s": str(s)},
                           the_cryptography_package_accepts_a_p256_signature(agent_public_numbers, digest, r, s)),
    make_a_function_vector(f"{prefix}the same signature over a digest with one bit changed is not valid", {"op": "p256_verify", "x": str(agent_x), "y": str(agent_y), "digest_hex": damaged_digest.hex(), "r": str(r), "s": str(s)},
                           the_cryptography_package_accepts_a_p256_signature(agent_public_numbers, damaged_digest, r, s)),
    make_a_function_vector(f"{prefix}the same signature with r plus one is not valid", {"op": "p256_verify", "x": str(agent_x), "y": str(agent_y), "digest_hex": digest.hex(), "r": str(r + 1), "s": str(s)},
                           the_cryptography_package_accepts_a_p256_signature(agent_public_numbers, digest, r + 1, s)),
    make_a_function_vector(f"{prefix}s equal to zero is not valid", {"op": "p256_verify", "x": str(agent_x), "y": str(agent_y), "digest_hex": digest.hex(), "r": str(r), "s": "0"},
                           the_cryptography_package_accepts_a_p256_signature(agent_public_numbers, digest, r, 0)),
    make_a_function_vector(f"{prefix}r equal to the group order is not valid", {"op": "p256_verify", "x": str(agent_x), "y": str(agent_y), "digest_hex": digest.hex(), "r": str(P256_GROUP_ORDER), "s": str(s)},
                           the_cryptography_package_accepts_a_p256_signature(agent_public_numbers, digest, P256_GROUP_ORDER, s)),
    make_a_function_vector(f"{prefix}the signature of ANOTHER key over the same digest is not valid for this key", {"op": "p256_verify", "x": str(agent_x), "y": str(agent_y), "digest_hex": digest.hex(),
                                                                                                                  "r": str(other_r), "s": str(other_s)},
                           the_cryptography_package_accepts_a_p256_signature(agent_public_numbers, digest, other_r, other_s)),
    make_a_function_vector(f"{prefix}reading the JSON Web Key of the TEST agent", {"op": "read_json_web_key", "jwk": agent_jwk, "key_type": NAME_OF_THE_P256_KEY_TYPE},
                           {"key_type": NAME_OF_THE_P256_KEY_TYPE, "x": str(agent_x), "y": str(agent_y), "modulus": "0"}),
    make_a_function_vector(f"{prefix}a JSON Web Key of curve P-384 is refused with the code for another type", {"op": "read_json_web_key", "jwk": dict(agent_jwk, crv="P-384"), "key_type": NAME_OF_THE_P256_KEY_TYPE},
                           {"refused_with_reason": "hardware_key_wrong_type"}),
    make_a_function_vector(f"{prefix}a JSON Web Key of type RSA is refused with the code for another type", {"op": "read_json_web_key", "jwk": {"kty": "RSA", "n": "AQAB", "e": "AQAB"}, "key_type": NAME_OF_THE_P256_KEY_TYPE},
                           {"refused_with_reason": "hardware_key_wrong_type"}),
    make_a_function_vector(f"{prefix}a JSON Web Key whose point is not on the curve is refused", {"op": "read_json_web_key", "jwk": dict(agent_jwk, y=encode_an_integer_as_unpadded_base64url(agent_y + 1, 32)), "key_type": NAME_OF_THE_P256_KEY_TYPE},
                           {"refused_with_reason": "hardware_key_not_a_valid_p256_point"}),
    make_a_function_vector(f"{prefix}a JSON Web Key without y is refused as malformed", {"op": "read_json_web_key", "jwk": {member: agent_jwk[member] for member in ("kty", "crv", "x")}, "key_type": NAME_OF_THE_P256_KEY_TYPE},
                           {"refused_with_reason": "hardware_key_malformed"}),
    make_a_function_vector(f"{prefix}encoding the key of the TEST agent as a JSON Web Key", {"op": "encode_json_web_key", "key": agent_key_description},
                           {"kty": "EC", "crv": "P-256", "x": encode_an_integer_as_unpadded_base64url(agent_x, 32), "y": encode_an_integer_as_unpadded_base64url(agent_y, 32)}),
    make_a_function_vector(f"{prefix}a signature of 64 octets (r then s) is read as r and s", {"op": "read_ecdsa_signature", "signature_hex": (r.to_bytes(32, "big") + s.to_bytes(32, "big")).hex()},
                           {"r": str(r), "s": str(s)}),
    make_a_function_vector(f"{prefix}the DER form of the same signature is read as the same r and s", {"op": "read_ecdsa_signature", "signature_hex": utils.encode_dss_signature(r, s).hex()}, {"r": str(r), "s": str(s)}),
    make_a_function_vector(f"{prefix}a signature of 63 octets is refused", {"op": "read_ecdsa_signature", "signature_hex": (r.to_bytes(32, "big") + s.to_bytes(32, "big"))[:63].hex()},
                           {"refused_with_reason": "hardware_signature_malformed"}),
    make_a_function_vector(f"{prefix}a DER signature with a trailing octet is refused", {"op": "read_ecdsa_signature", "signature_hex": utils.encode_dss_signature(r, s).hex() + "00"},
                           {"refused_with_reason": "hardware_signature_malformed"}),
    make_a_function_vector(f"{prefix}a verdict on a key, a digest and a signature of 64 octets: valid", {"op": "verify_hardware_signature", "key": agent_key_description, "digest_hex": digest.hex(),
                                                                                                         "signature_hex": (r.to_bytes(32, "big") + s.to_bytes(32, "big")).hex()}, True),
    make_a_function_vector(f"{prefix}a verdict on a key, a digest and the DER form of the signature: valid", {"op": "verify_hardware_signature", "key": agent_key_description, "digest_hex": digest.hex(),
                                                                                                              "signature_hex": utils.encode_dss_signature(r, s).hex()}, True),
    make_a_function_vector(f"{prefix}a verdict on a damaged digest: not valid", {"op": "verify_hardware_signature", "key": agent_key_description, "digest_hex": damaged_digest.hex(),
                                                                                  "signature_hex": (r.to_bytes(32, "big") + s.to_bytes(32, "big")).hex()}, False),
  ]
  # VECTORS ADDED AFTER THE FIRST MUTATION RUN OF GATE C6.6 (2026-12-16): the run planted 43 defects in the Python library and 13 of them were not seen by any vector. Each vector below is the honest
  # refusal (or verdict) that one of those defects would have changed; the expected value of each comes from the specification (spec/protocol_conventions.json, level_b) or from the `cryptography` package
  # (OpenSSL), never from either library under test.
  agent_private_scalar = agent_private_key.private_numbers().private_value
  digest_as_number_modulo_the_group_order = int.from_bytes(digest, "big") % P256_GROUP_ORDER
  r_that_makes_the_sum_the_point_at_infinity = (-digest_as_number_modulo_the_group_order * pow(agent_private_scalar, -1, P256_GROUP_ORDER)) % P256_GROUP_ORDER
  r_of_the_forgery, s_of_the_forgery = find_an_ecdsa_signature_that_verifies_under_a_point_of_order_two_without_any_private_key(digest)
  # (1, 0) is not on P-256: the `cryptography` package refuses to build a key from it (ValueError at .public_key(), which the helper below counts as "not accepted"), as every correct verifier must
  verdict_of_the_cryptography_package_on_the_forgery = the_cryptography_package_accepts_a_p256_signature(
    ec.EllipticCurvePublicNumbers(1, 0, ec.SECP256R1()), digest, r_of_the_forgery, s_of_the_forgery)
  if verdict_of_the_cryptography_package_on_the_forgery is not False:
    raise AssertionError("the oracle accepted a forged signature under a key that is not on the curve")
  der_of_r_with_a_needless_leading_zero = make_a_der_ecdsa_signature_from_the_contents_of_its_two_integers(b"\x00\x12\x34", b"\x56\x78")
  der_with_a_negative_integer = make_a_der_ecdsa_signature_from_the_contents_of_its_two_integers(b"\x82\x34", b"\x56\x78")
  der_with_octets_inside_the_sequence_after_the_integers = make_a_der_ecdsa_signature_from_the_contents_of_its_two_integers(b"\x12\x34", b"\x56\x78", b"\xaa\xbb")
  raw_signature_octets_of_the_agent = r.to_bytes(32, "big") + s.to_bytes(32, "big")
  vectors += [
    make_a_function_vector(f"{prefix}the same signature with s plus the group order is not valid (1 <= s < n)", {"op": "p256_verify", "x": str(agent_x), "y": str(agent_y), "digest_hex": digest.hex(), "r": str(r),
                                                                                                                  "s": str(s + P256_GROUP_ORDER)},
                           the_cryptography_package_accepts_a_p256_signature(agent_public_numbers, digest, r, s + P256_GROUP_ORDER)),
    make_a_function_vector(f"{prefix}the same signature with r plus the group order is not valid (1 <= r < n)", {"op": "p256_verify", "x": str(agent_x), "y": str(agent_y), "digest_hex": digest.hex(),
                                                                                                                  "r": str(r + P256_GROUP_ORDER), "s": str(s)},
                           the_cryptography_package_accepts_a_p256_signature(agent_public_numbers, digest, r + P256_GROUP_ORDER, s)),
    make_a_function_vector(f"{prefix}a signature for which u1 G + u2 Q is the point at infinity (r = -e/d, s = 1) is not valid", {"op": "p256_verify", "x": str(agent_x), "y": str(agent_y), "digest_hex": digest.hex(),
                                                                                                                                 "r": str(r_that_makes_the_sum_the_point_at_infinity), "s": "1"},
                           the_cryptography_package_accepts_a_p256_signature(agent_public_numbers, digest, r_that_makes_the_sum_the_point_at_infinity, 1)),
    make_a_function_vector(f"{prefix}a forged signature under the key (1, 0), a point of order two that is not on P-256 (the invalid-curve forgery), is not valid",
                           {"op": "p256_verify", "x": "1", "y": "0", "digest_hex": digest.hex(), "r": str(r_of_the_forgery), "s": str(s_of_the_forgery)}, verdict_of_the_cryptography_package_on_the_forgery),
    make_a_function_vector(f"{prefix}a verdict on a forged signature under the key (1, 0) that is not on P-256: not valid", {"op": "verify_hardware_signature", "key": {"key_type": NAME_OF_THE_P256_KEY_TYPE, "x": "1", "y": "0"},
                                                                                                                         "digest_hex": digest.hex(),
                                                                                                                         "signature_hex": (r_of_the_forgery.to_bytes(32, "big") + s_of_the_forgery.to_bytes(32, "big")).hex()},
                           verdict_of_the_cryptography_package_on_the_forgery),
    make_a_function_vector(f"{prefix}a JSON Web Key whose x text has a stray padding bit (the same 32 octets, a second spelling) is refused", {"op": "read_json_web_key", "jwk": dict(
                             agent_jwk, x=spell_a_coordinate_text_with_stray_padding_bits(agent_jwk["x"])), "key_type": NAME_OF_THE_P256_KEY_TYPE}, {"refused_with_reason": "hardware_key_malformed"}),
    make_a_function_vector(f"{prefix}a JSON Web Key whose y text has a stray padding bit is refused", {"op": "read_json_web_key", "jwk": dict(
                             agent_jwk, y=spell_a_coordinate_text_with_stray_padding_bits(agent_jwk["y"])), "key_type": NAME_OF_THE_P256_KEY_TYPE}, {"refused_with_reason": "hardware_key_malformed"}),
    make_a_function_vector(f"{prefix}a JSON Web Key with a member d (a made-up value, NOT a key: the private scalar member of a JWK) is refused", {"op": "read_json_web_key", "jwk": dict(agent_jwk, d="AAAA"),
                                                                                                                                         "key_type": NAME_OF_THE_P256_KEY_TYPE}, {"refused_with_reason": "hardware_key_malformed"}),
    make_a_function_vector(f"{prefix}a DER signature whose first integer has a needless leading zero is refused", {"op": "read_ecdsa_signature", "signature_hex": der_of_r_with_a_needless_leading_zero.hex()},
                           {"refused_with_reason": "hardware_signature_malformed"}),
    make_a_function_vector(f"{prefix}a DER signature with a negative first integer (top bit set, no leading zero) is refused", {"op": "read_ecdsa_signature", "signature_hex": der_with_a_negative_integer.hex()},
                           {"refused_with_reason": "hardware_signature_malformed"}),
    make_a_function_vector(f"{prefix}a DER signature whose sequence holds two octets after the two integers is refused", {"op": "read_ecdsa_signature", "signature_hex": der_with_octets_inside_the_sequence_after_the_integers.hex()},
                           {"refused_with_reason": "hardware_signature_malformed"}),
    make_a_function_vector(f"{prefix}a verdict on a signature of one octet (neither 64 octets nor DER): not valid, and no error", {"op": "verify_hardware_signature", "key": agent_key_description,
                                                                                                                                  "digest_hex": digest.hex(), "signature_hex": "00"}, False),
    make_a_function_vector(f"{prefix}a verdict on a signature of 63 octets: not valid, and no error", {"op": "verify_hardware_signature", "key": agent_key_description, "digest_hex": digest.hex(),
                                                                                                         "signature_hex": raw_signature_octets_of_the_agent[:63].hex()}, False),
    make_a_function_vector(f"{prefix}a verdict on the DER form with a needless leading zero: not valid, and no error", {"op": "verify_hardware_signature", "key": agent_key_description, "digest_hex": digest.hex(),
                                                                                                                         "signature_hex": der_of_r_with_a_needless_leading_zero.hex()}, False),
  ]
  # the leaf of the TEST agent: the formula, compared with the published list that the accepted proofs tie to the circuit
  secret = world.secrets_by_position[POSITION_OF_THE_AGENT]
  entry = compute_list_entry_from_public_key_point(derive_public_key_point_from_canonical_secret_scalar(secret))
  key_hash = work_out_the_p256_key_hash_from_the_specification(agent_x, agent_y)
  leaf = work_out_the_hardware_bound_leaf_from_the_specification(entry, key_hash)
  if parse_published_list_text(world.published_list_text).entries[POSITION_OF_THE_AGENT] != leaf:
    raise AssertionError("the leaf worked out from the specification is not the leaf in the published list: the maker's formulas disagree with the publisher")
  vectors.append(make_a_function_vector(f"{prefix}the list leaf of the TEST agent (the entry bound to the key hash; equal to the leaf in the published list that the proofs are checked against)",
                                        {"op": "leaf", "entry": str(entry), "key_hash": str(key_hash)}, str(leaf)))
  vectors.append(make_a_function_vector(f"{prefix}the list leaf changes when the key hash and the entry are swapped", {"op": "leaf", "entry": str(key_hash), "key_hash": str(entry)},
                                        str(work_out_the_hardware_bound_leaf_from_the_specification(key_hash, entry))))
  return vectors


def find_an_rsa_key_and_a_valid_signature_that_stays_below_two_to_the_2048_when_the_modulus_is_added(world: Any) -> Tuple[Any, int, bytes, bytes]:
  """A valid signature s is an integer below the modulus n. The number s + n has the same value of m^e modulo n, so a verifier that forgot to require s < n accepts it; but s + n must still be written as
  256 octets, so it must stay below 2^2048. That holds for a random s only when n is not close to 2^2048, so the search takes the keys of the 12 real members and a digest at a time (SHA-256 of
  a counter) until s + n < 2^2048 (about a 1 in 4 chance for a key whose modulus is 80 percent of 2^2048). Returns (private key, its modulus, the digest, the signature octets)."""
  prehashed = utils.Prehashed(hashes.SHA256())
  for member_position, description in enumerate(world.private_key_descriptions_of_the_first_members):
    private_key = level_b_helpers.load_a_test_private_key_from_its_description(description)
    modulus = private_key.public_key().public_numbers().n
    if 2**2048 - modulus < modulus // 64:
      continue  # too little room: the search would need hundreds of signatures
    for counter in range(2000):
      digest_of_the_search = hashlib.sha256(f"airs-zkpr-v1/level-b-vectors/rsa/a-valid-signature-below-2^2048-minus-the-modulus/{member_position}/{counter}".encode("ascii")).digest()
      signature_octets = private_key.sign(digest_of_the_search, padding.PKCS1v15(), prehashed)
      if int.from_bytes(signature_octets, "big") + modulus < 2**2048:
        return private_key, modulus, digest_of_the_search, signature_octets
  raise AssertionError("no key of the world gave a valid signature that stays below 2^2048 when its modulus is added")


def read_the_digest_info_prefix_of_sha256_for_rsa_from_the_specification() -> bytes:
  return bytes.fromhex(json.loads((PROJECT_ROOT / "spec" / "protocol_conventions.json").read_text(encoding="utf-8"))["level_b"]["rsa_2048"]["digest_info_prefix_hexadecimal"])


def make_the_rsa_function_vectors(world: Any, base_challenge_decimal: str) -> List[Dict[str, Any]]:
  prefix = "[rsa_2048] "
  vectors = make_the_common_function_vectors(prefix, base_challenge_decimal)
  agent_jwk = world.hardware_public_json_web_keys_by_position[POSITION_OF_THE_AGENT]
  agent_key_description = describe_a_public_key_for_an_operation(NAME_OF_THE_RSA_KEY_TYPE, agent_jwk)
  agent_modulus = int(agent_key_description["modulus"])
  agent_private_key = level_b_helpers.load_a_test_private_key_from_its_description(world.private_key_descriptions_of_the_first_members[POSITION_OF_THE_AGENT])
  other_private_key = level_b_helpers.load_a_test_private_key_from_its_description(world.private_key_descriptions_of_the_first_members[POSITION_OF_ANOTHER_AGENT])
  digest = hashlib.sha256(work_out_the_signed_message_octets(int(base_challenge_decimal))).digest()
  prehashed = utils.Prehashed(hashes.SHA256())
  signature = agent_private_key.sign(digest, padding.PKCS1v15(), prehashed)
  signature_of_another_key = other_private_key.sign(digest, padding.PKCS1v15(), prehashed)
  pss_signature = agent_private_key.sign(digest, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32), prehashed)
  damaged_digest = bytes([digest[0] ^ 1]) + digest[1:]

  def cryptography_accepts_a_pkcs1_v1_5_signature(digest_to_check: bytes, signature_octets: bytes) -> bool:
    try:
      agent_private_key.public_key().verify(signature_octets, digest_to_check, padding.PKCS1v15(), prehashed)
      return True
    except Exception:  # noqa: BLE001
      return False

  signature_as_integer = int.from_bytes(signature, "big")
  not_reduced_signature_octets = (signature_as_integer + agent_modulus).to_bytes(256, "big") if signature_as_integer + agent_modulus < 2**2048 else None
  vectors += [
    make_a_function_vector(f"{prefix}limbs of the modulus of the TEST agent: 17 limbs of 121 bits", {"op": "split_limbs", "value": str(agent_modulus), "bits_per_limb": 121, "number_of_limbs": 17},
                           [str(limb) for limb in split_into_little_endian_limbs_by_shifting(agent_modulus, 121, 17)]),
    make_a_function_vector(f"{prefix}limbs of 2^2048 - 1", {"op": "split_limbs", "value": str(2**2048 - 1), "bits_per_limb": 121, "number_of_limbs": 17},
                           [str(limb) for limb in split_into_little_endian_limbs_by_shifting(2**2048 - 1, 121, 17)]),
    make_a_function_vector(f"{prefix}the modulus of the TEST agent with the exponent 65537 is a valid public key", {"op": "rsa_key_valid", "modulus": str(agent_modulus), "exponent": str(RSA_PUBLIC_EXPONENT)}, True),
    make_a_function_vector(f"{prefix}the exponent 3 is not valid", {"op": "rsa_key_valid", "modulus": str(agent_modulus), "exponent": "3"}, False),
    make_a_function_vector(f"{prefix}the exponent 17 is not valid", {"op": "rsa_key_valid", "modulus": str(agent_modulus), "exponent": "17"}, False),
    make_a_function_vector(f"{prefix}the exponent 65539 is not valid", {"op": "rsa_key_valid", "modulus": str(agent_modulus), "exponent": "65539"}, False),
    make_a_function_vector(f"{prefix}an even modulus is not valid", {"op": "rsa_key_valid", "modulus": str(agent_modulus - 1), "exponent": str(RSA_PUBLIC_EXPONENT)}, False),
    make_a_function_vector(f"{prefix}a modulus of 1024 bits is not valid", {"op": "rsa_key_valid", "modulus": str(2**1023 + 1), "exponent": str(RSA_PUBLIC_EXPONENT)}, False),
    make_a_function_vector(f"{prefix}a modulus of 2047 bits is not valid", {"op": "rsa_key_valid", "modulus": str(2**2046 + 1), "exponent": str(RSA_PUBLIC_EXPONENT)}, False),
    make_a_function_vector(f"{prefix}a modulus of 3072 bits is not valid", {"op": "rsa_key_valid", "modulus": str(2**3071 + 1), "exponent": str(RSA_PUBLIC_EXPONENT)}, False),
    make_a_function_vector(f"{prefix}key hash of the modulus of the TEST agent (formula of the specification)", {"op": "rsa_key_hash", "modulus": str(agent_modulus)}, str(work_out_the_rsa_key_hash_from_the_specification(agent_modulus))),
    make_a_function_vector(f"{prefix}key hash of the TEST agent's key, given as a key description", {"op": "key_hash_of_a_key", "key": agent_key_description}, str(work_out_the_rsa_key_hash_from_the_specification(agent_modulus))),
    make_a_function_vector(f"{prefix}key hash of the modulus 2^2047 + 1", {"op": "rsa_key_hash", "modulus": str(2**2047 + 1)}, str(work_out_the_rsa_key_hash_from_the_specification(2**2047 + 1))),
    make_a_function_vector(f"{prefix}PKCS#1 v1.5 signature of the TEST agent over the digest of the base challenge is valid",
                           {"op": "rsa_verify", "modulus": str(agent_modulus), "digest_hex": digest.hex(), "signature": str(signature_as_integer)}, cryptography_accepts_a_pkcs1_v1_5_signature(digest, signature)),
    make_a_function_vector(f"{prefix}the same signature over a digest with one bit changed is not valid", {"op": "rsa_verify", "modulus": str(agent_modulus), "digest_hex": damaged_digest.hex(), "signature": str(signature_as_integer)},
                           cryptography_accepts_a_pkcs1_v1_5_signature(damaged_digest, signature)),
    make_a_function_vector(f"{prefix}the signature of ANOTHER key is not valid for this key", {"op": "rsa_verify", "modulus": str(agent_modulus), "digest_hex": digest.hex(), "signature": str(int.from_bytes(signature_of_another_key, "big"))},
                           cryptography_accepts_a_pkcs1_v1_5_signature(digest, signature_of_another_key)),
    make_a_function_vector(f"{prefix}an RSA-PSS signature of the same key and digest is not valid (the recipe takes PKCS#1 v1.5 only)",
                           {"op": "rsa_verify", "modulus": str(agent_modulus), "digest_hex": digest.hex(), "signature": str(int.from_bytes(pss_signature, "big"))}, cryptography_accepts_a_pkcs1_v1_5_signature(digest, pss_signature)),
    make_a_function_vector(f"{prefix}the signature zero is not valid", {"op": "rsa_verify", "modulus": str(agent_modulus), "digest_hex": digest.hex(), "signature": "0"}, False),
    make_a_function_vector(f"{prefix}reading the JSON Web Key of the TEST agent", {"op": "read_json_web_key", "jwk": agent_jwk, "key_type": NAME_OF_THE_RSA_KEY_TYPE},
                           {"key_type": NAME_OF_THE_RSA_KEY_TYPE, "x": "0", "y": "0", "modulus": str(agent_modulus)}),
    make_a_function_vector(f"{prefix}a JSON Web Key of type EC is refused with the code for another type", {"op": "read_json_web_key", "jwk": {"kty": "EC", "crv": "P-256", "x": "AQ", "y": "AQ"}, "key_type": NAME_OF_THE_RSA_KEY_TYPE},
                           {"refused_with_reason": "hardware_key_wrong_type"}),
    make_a_function_vector(f"{prefix}a JSON Web Key with the exponent 3 is refused", {"op": "read_json_web_key", "jwk": dict(agent_jwk, e="Aw"), "key_type": NAME_OF_THE_RSA_KEY_TYPE},
                           {"refused_with_reason": "hardware_key_not_a_valid_rsa_2048_key"}),
    make_a_function_vector(f"{prefix}a JSON Web Key without n is refused as malformed", {"op": "read_json_web_key", "jwk": {member: agent_jwk[member] for member in ("kty", "e")}, "key_type": NAME_OF_THE_RSA_KEY_TYPE},
                           {"refused_with_reason": "hardware_key_malformed"}),
    make_a_function_vector(f"{prefix}a signature of 256 octets is read as an integer", {"op": "read_rsa_signature", "signature_hex": signature.hex()}, str(signature_as_integer)),
    make_a_function_vector(f"{prefix}a signature of 255 octets is refused", {"op": "read_rsa_signature", "signature_hex": signature[1:].hex()}, {"refused_with_reason": "hardware_signature_malformed"}),
    make_a_function_vector(f"{prefix}a verdict on a key, a digest and a signature of 256 octets: valid", {"op": "verify_hardware_signature", "key": agent_key_description, "digest_hex": digest.hex(), "signature_hex": signature.hex()}, True),
    make_a_function_vector(f"{prefix}a verdict on a damaged digest: not valid", {"op": "verify_hardware_signature", "key": agent_key_description, "digest_hex": damaged_digest.hex(), "signature_hex": signature.hex()}, False),
    make_a_function_vector(f"{prefix}a verdict on an RSA-PSS signature: not valid", {"op": "verify_hardware_signature", "key": agent_key_description, "digest_hex": digest.hex(), "signature_hex": pss_signature.hex()}, False),
  ]
  if not_reduced_signature_octets is not None:
    vectors.append(make_a_function_vector(f"{prefix}a signature that is not reduced modulo the modulus (the valid signature plus the modulus) is not valid",
                                          {"op": "rsa_verify", "modulus": str(agent_modulus), "digest_hex": digest.hex(), "signature": str(int.from_bytes(not_reduced_signature_octets, "big"))}, False))
  # VECTORS ADDED AFTER THE FIRST MUTATION RUN OF GATE C6.6 (2026-12-16; see the same remark in the P-256 vectors): the run planted 43 defects in the Python library and 13 were not seen by any vector.
  # (The vector just above is made only when the TEST agent's signature plus its modulus fits in 256 octets, which it did not for the key of this world: the file had no such vector.)
  private_key_of_the_search, modulus_of_the_search, digest_of_the_search, signature_of_the_search = find_an_rsa_key_and_a_valid_signature_that_stays_below_two_to_the_2048_when_the_modulus_is_added(world)
  signature_integer_of_the_search = int.from_bytes(signature_of_the_search, "big")
  not_reduced_signature_of_the_search = signature_integer_of_the_search + modulus_of_the_search
  public_key_of_the_search = private_key_of_the_search.public_key()

  def cryptography_accepts_a_signature_of_the_key_of_the_search(signature_octets: bytes) -> bool:
    try:
      public_key_of_the_search.verify(signature_octets, digest_of_the_search, padding.PKCS1v15(), prehashed)
      return True
    except Exception:  # noqa: BLE001
      return False

  # CRAFTED BLOCKS: what a forger who holds the private key can sign. RSASSA-PKCS1-v1_5 (RFC 8017 section 8.2.2, 9.2) requires the block 0x00 0x01 0xff...0xff 0x00 DigestInfo digest and nothing else;
  # a verifier that compares only the end of the block accepts a block with another type octet, another padding octet or garbage in front (the Bleichenbacher family of forgeries).
  agent_private_numbers = agent_private_key.private_numbers()
  tail_of_the_block = read_the_digest_info_prefix_of_sha256_for_rsa_from_the_specification() + digest
  number_of_padding_octets = 256 - 3 - len(tail_of_the_block)

  def raw_rsa_signature_over_a_block_made_with_the_private_exponent(block_octets: bytes) -> bytes:
    if len(block_octets) != 256 or int.from_bytes(block_octets, "big") >= agent_modulus:
      raise AssertionError("a crafted block must have 256 octets and be below the modulus")
    return pow(int.from_bytes(block_octets, "big"), agent_private_numbers.d, agent_modulus).to_bytes(256, "big")

  correct_block = b"\x00\x01" + b"\xff" * number_of_padding_octets + b"\x00" + tail_of_the_block
  if raw_rsa_signature_over_a_block_made_with_the_private_exponent(correct_block) != signature:
    raise AssertionError("the crafted-block helper does not reproduce the PKCS#1 v1.5 signature of the cryptography package for the correct block: the helper is wrong")
  crafted_blocks = (
    ("the block type octet is 0x02 instead of 0x01", b"\x00\x02" + b"\xff" * number_of_padding_octets + b"\x00" + tail_of_the_block),
    ("one padding octet is 0xfe instead of 0xff", b"\x00\x01" + b"\xff" * 10 + b"\xfe" + b"\xff" * (number_of_padding_octets - 11) + b"\x00" + tail_of_the_block),
    ("the padding is garbage (0x41 octets) in front of the correct DigestInfo and digest", b"\x00\x41" + b"\x41" * number_of_padding_octets + b"\x00" + tail_of_the_block))
  vectors += [
    make_a_function_vector(f"{prefix}the modulus -(2^2047 + 1) (negative, 2048 bits, odd) is not a valid public key", {"op": "rsa_key_valid", "modulus": str(-(2**2047 + 1)), "exponent": str(RSA_PUBLIC_EXPONENT)}, False),
    make_a_function_vector(f"{prefix}a valid signature that is below 2^2048 minus the modulus of its test key is valid (the honest twin of the next vector)",
                           {"op": "rsa_verify", "modulus": str(modulus_of_the_search), "digest_hex": digest_of_the_search.hex(), "signature": str(signature_integer_of_the_search)},
                           cryptography_accepts_a_signature_of_the_key_of_the_search(signature_of_the_search)),
    make_a_function_vector(f"{prefix}the same signature plus the modulus (256 octets, not below the modulus, the same m^e) is not valid",
                           {"op": "rsa_verify", "modulus": str(modulus_of_the_search), "digest_hex": digest_of_the_search.hex(), "signature": str(not_reduced_signature_of_the_search)},
                           cryptography_accepts_a_signature_of_the_key_of_the_search(not_reduced_signature_of_the_search.to_bytes(256, "big"))),
    make_a_function_vector(f"{prefix}a verdict on a signature of 255 octets: not valid, and no error", {"op": "verify_hardware_signature", "key": agent_key_description, "digest_hex": digest.hex(),
                                                                                                          "signature_hex": signature[1:].hex()}, False),
    make_a_function_vector(f"{prefix}a verdict on an empty signature: not valid, and no error", {"op": "verify_hardware_signature", "key": agent_key_description, "digest_hex": digest.hex(), "signature_hex": ""}, False),
    make_a_function_vector(f"{prefix}a JSON Web Key with a member d (a made-up value, NOT a key: the private exponent member of a JWK) is refused", {"op": "read_json_web_key", "jwk": dict(agent_jwk, d="AAAA"),
                                                                                                                                                     "key_type": NAME_OF_THE_RSA_KEY_TYPE}, {"refused_with_reason": "hardware_key_malformed"}),
  ]
  for description_of_the_crafted_block, crafted_block in crafted_blocks:
    crafted_signature = raw_rsa_signature_over_a_block_made_with_the_private_exponent(crafted_block)
    vectors.append(make_a_function_vector(f"{prefix}a signature over a crafted block in which {description_of_the_crafted_block} (the end of the block is right) is not valid",
                                          {"op": "rsa_verify", "modulus": str(agent_modulus), "digest_hex": digest.hex(), "signature": str(int.from_bytes(crafted_signature, "big"))},
                                          cryptography_accepts_a_pkcs1_v1_5_signature(digest, crafted_signature)))
  secret = world.secrets_by_position[POSITION_OF_THE_AGENT]
  entry = compute_list_entry_from_public_key_point(derive_public_key_point_from_canonical_secret_scalar(secret))
  key_hash = work_out_the_rsa_key_hash_from_the_specification(agent_modulus)
  leaf = work_out_the_hardware_bound_leaf_from_the_specification(entry, key_hash)
  if parse_published_list_text(world.published_list_text).entries[POSITION_OF_THE_AGENT] != leaf:
    raise AssertionError("the leaf worked out from the specification is not the leaf in the published list: the maker's formulas disagree with the publisher")
  vectors.append(make_a_function_vector(f"{prefix}the list leaf of the TEST agent (the entry bound to the key hash; equal to the leaf in the published list that the proofs are checked against)",
                                        {"op": "leaf", "entry": str(entry), "key_hash": str(key_hash)}, str(leaf)))
  vectors.append(make_a_function_vector(f"{prefix}the list leaf changes when the key hash and the entry are swapped", {"op": "leaf", "entry": str(key_hash), "key_hash": str(entry)},
                                        str(work_out_the_hardware_bound_leaf_from_the_specification(key_hash, entry))))
  return vectors


# ------------------------------------------------------------------------------------------------------------------------------------------------------------ the presentation vectors
def make_the_vectors_of_one_key_type(key_type_name: str, output_directory: Path, wants_a_javascript_proof: bool) -> Path:
  facts = FACTS_BY_KEY_TYPE_NAME[key_type_name]
  say(f"[{key_type_name}] making the world of {NUMBER_OF_MEMBERS_OF_EACH_WORLD} members ({NUMBER_OF_MEMBERS_WITH_A_REAL_PRIVATE_KEY} with a real private key) ...")
  world = level_b_helpers.load_or_build_a_level_b_test_world(
    f"vectors_level_b_{key_type_name}", key_type_name, NUMBER_OF_MEMBERS_OF_EACH_WORLD, NUMBER_OF_MEMBERS_WITH_A_REAL_PRIVATE_KEY, "airs-test-list", 1, r1_to_r8_maker.WORLD_ISSUED_AT)
  made = make_the_presentations_of_one_world(world, key_type_name, wants_a_javascript_proof)
  base, other, another_agent = made["base"], made["other"], made["another_agent"]
  nickname_of_the_agent, nickname_of_another_agent = base["presentation"]["nickname"], another_agent["presentation"]["nickname"]
  for name in ("other", "javascript"):
    if name in made and made[name]["presentation"]["nickname"] != nickname_of_the_agent:
      raise AssertionError(f"the {made[name]['made_by']} prover gave another nickname to the same secret and scope")
  expected_when_accepted = {"nickname": nickname_of_the_agent}
  verifier_world = {
    "note": "The verifier of these vectors: one list of 100 members whose entries are bound to hardware keys, one signed root of it, one trusted publisher key, the options below (the key type of the lists "
            "that it accepts, its own origin and period); the clock is 100 seconds after the root was issued.",
    "trusted_publisher_public_keys_hexadecimal": [world.publisher_public_key_hexadecimal], "signed_root_records": [world.signed_root_record],
    "options": {"hardware_key_type_name": key_type_name, "relying_party_origin": r1_to_r8_maker.ORIGIN_OF_THE_VERIFIER, "nickname_period": r1_to_r8_maker.PERIOD_OF_THE_VERIFIER,
                "maximum_root_age_in_seconds": 86400, "minimum_list_size": 100, "now_unix_seconds": r1_to_r8_maker.NOW_UNIX_SECONDS_OF_THE_VERIFIER}}
  base_presentation, base_challenge = base["presentation"], base["challenge"]
  cases = r1_to_r8_maker.build_the_common_cases_of_a_list_membership_style_presentation(
    base_presentation=base_presentation, base_challenge=base_challenge, other_presentation=other["presentation"], other_challenge=other["challenge"],
    name_of_another_recipe="scoped-nickname-presentation", members_of_the_recipe=["format", "recipe", "list", "list_root", "scope", "challenge", "nickname", "proof"],
    field_element_members=["list_root", "challenge", "nickname"], members_bound_by_the_proof_with_another_valid_value={"nickname": nickname_of_another_agent},
    members_that_a_refusal_leaves_empty=["nickname"], expected_when_accepted=expected_when_accepted, issued_at_of_the_signed_root=world.issued_at, list_name=world.list_name,
    depth_lie_record=r1_to_r8_maker.make_a_record_that_claims_another_tree_depth(world.signed_root_record, world.publisher_signing_seed_hexadecimal),
    minimum_list_size_that_is_met_exactly=100, number_of_live_entries=100)

  def changed(member_name: str, new_value: Any) -> Dict[str, Any]:
    mutated = copy.deepcopy(base_presentation)
    mutated[member_name] = new_value
    return mutated

  def add(name: str, presentation: Any, expected_reason: Optional[str], **keywords: Any) -> None:
    cases.append(r1_to_r8_maker.make_a_case(name, presentation, keywords.pop("expected_challenge", base_challenge), expected_reason, members_that_a_refusal_leaves_empty=["nickname"],
                                            expected_when_accepted=expected_when_accepted, **keywords))

  origin, other_origin = r1_to_r8_maker.ORIGIN_OF_THE_VERIFIER, r1_to_r8_maker.OTHER_ORIGIN
  period, other_period = r1_to_r8_maker.PERIOD_OF_THE_VERIFIER, r1_to_r8_maker.OTHER_PERIOD
  # the scope (spec/error_codes.json: scope_mismatch; relying_party_origin_invalid; nickname_period_invalid), as for R1
  add("scope is a number", changed("scope", 5), "presentation_field_malformed")
  add("scope of another origin inside the presentation", changed("scope", f"airs-ticket-v1|{other_origin}|{period}"), "scope_mismatch")
  add("scope of another period inside the presentation", changed("scope", f"airs-ticket-v1|{origin}|{other_period}"), "scope_mismatch")
  add("the verifier's own origin differs", copy.deepcopy(base_presentation), "scope_mismatch", options_override={"relying_party_origin": other_origin})
  add("the verifier's own period differs", copy.deepcopy(base_presentation), "scope_mismatch", options_override={"nickname_period": other_period})
  add("the verifier's origin is not an origin", copy.deepcopy(base_presentation), "relying_party_origin_invalid", options_override={"relying_party_origin": "shop.example/path"})
  add("the verifier's period contains a bar", copy.deepcopy(base_presentation), "nickname_period_invalid", options_override={"nickname_period": "2026|12"})
  add("the nickname plus one", changed("nickname", r1_to_r8_maker.encode_field_element_as_wire_text((int(nickname_of_the_agent, 16) + 1) % r1_to_r8_maker.BN254_SCALAR_FIELD_PRIME)), "proof_invalid")
  # Level B only: which RECIPE the presentation names, and which key type the verifier's lists have (the check of the recipe member comes first)
  add("a presentation of the other Level B recipe (the other key type) is shown to this verifier", changed("recipe", facts["name_of_the_other_level_b_recipe"]), "presentation_wrong_recipe")
  add("the verifier accepts the other key type", copy.deepcopy(base_presentation), "presentation_wrong_recipe", options_override={"hardware_key_type_name": facts["other_key_type_name"]})
  add("a plain R1 presentation member set: the recipe member names the ordinary recipe R1", changed("recipe", "scoped-nickname-presentation"), "presentation_wrong_recipe")
  sequences = r1_to_r8_maker.arrange_cases_into_sequences_that_keep_every_case_independent(cases, "control: the unchanged presentation", members_that_a_refusal_leaves_empty=["nickname"])
  valid_presentations = [("base", base), ("other", other)] + ([("javascript", made["javascript"])] if "javascript" in made else [])
  sequences.append({"name": "valid presentations with distinct challenges (the proofs of both libraries), then the other agent",
                    "cases": [r1_to_r8_maker.make_a_case(f"made by the {entry['made_by']} library: the proof '{name}'", entry["presentation"], entry["challenge"], None, expected_when_accepted=expected_when_accepted)
                              for name, entry in valid_presentations] + [
                      r1_to_r8_maker.make_a_case("another agent's presentation: another nickname", another_agent["presentation"], another_agent["challenge"], None,
                                                 expected_when_accepted={"nickname": nickname_of_another_agent})]})
  for sequence in sequences:
    sequence["name"] = f"[{key_type_name}] " + sequence["name"]
  scope_text = f"airs-ticket-v1|{origin}|{period}"
  scope_field_element = r1_to_r8_maker.compute_string_to_field_with_the_standard_library_only("scope", scope_text)
  function_vectors = (make_the_p256_function_vectors if key_type_name == NAME_OF_THE_P256_KEY_TYPE else make_the_rsa_function_vectors)(world, str(int(base_challenge, 16)))
  function_vectors.append({"name": f"[{key_type_name}] scoped nickname of the TEST agent (the same value that R1 gives: anchored, the circuit computed it in the accepted proofs)", "batch_command": "hash_use_batch",
                           "operation": {"op": "scoped_nickname", "scope": str(scope_field_element), "secret": str(world.secrets_by_position[POSITION_OF_THE_AGENT])},
                           "expected": {"ok": True, "value": str(int(nickname_of_the_agent, 16))}})
  presentation_vectors = {"verify_function": "verify_scoped_nickname_with_hardware_key_presentation", "verifier_world": verifier_world, "sequences": sequences}
  refused, accepted, reasons = r1_to_r8_maker.count_the_distinct_reasons_in_sequences(sequences)
  say(f"[{key_type_name}] {refused} refused cases with {reasons} distinct reasons, {accepted} accepted cases, {len(function_vectors)} function vectors")
  parameters_directory = facts["parameters_directory"]
  document = {
    "vector_file_format": r1_to_r8_maker.VECTOR_FILE_FORMAT_TEXT, "recipe_directory": RECIPE_DIRECTORY_OF_BOTH_LEVEL_B_RECIPES, "recipe_name": facts["recipe_name"],
    "description": f"Level B ({key_type_name} hardware key, RC-24, EXPERIMENTAL): the R1 scoped nickname presentation plus a proof that the entry on the list is bound to a hardware key of this type that signed the "
                   "verifier's challenge. The verifier world is one list of 100 test members; every case has the presentation, the challenge the verifier sent, the options that differ and the expected verdict.",
    "test_data_warning": r1_to_r8_maker.TEST_DATA_WARNING_TEXT, "parameters_directory": parameters_directory,
    "verification_key_sha256_hexadecimal": r1_to_r8_maker.compute_sha256_hexadecimal_of_a_file(PROJECT_ROOT / "parameters" / parameters_directory / "verification_key.json"),
    "function_vectors": function_vectors, "presentation_vectors": presentation_vectors}
  names_seen = set()
  for sequence in sequences:
    for case in sequence["cases"]:
      if (sequence["name"], case["name"]) in names_seen:
        raise AssertionError(f"the case {case['name']!r} occurs twice in the sequence {sequence['name']!r}")
      names_seen.add((sequence["name"], case["name"]))
  output_directory.mkdir(parents=True, exist_ok=True)
  path_of_the_file = output_directory / f"{parameters_directory}.json"
  temporary_path = path_of_the_file.with_suffix(".json.part")
  temporary_path.write_text(json.dumps(document, indent=1, sort_keys=True, ensure_ascii=True) + "\n", encoding="utf-8")
  temporary_path.replace(path_of_the_file)
  return path_of_the_file


def add_the_function_vectors_that_the_existing_file_does_not_have_yet(key_type_name: str, output_directory: Path) -> Path:
  """The frozen file keeps EVERYTHING it has (its proofs, its verifier world, its older function vectors, byte for byte) and gets the function vectors that this maker makes now and that the file
  lacks, appended after the old ones. Function vectors are deterministic given the cached world (no proof is made), so a vector that a mutation run showed to be missing can be added without
  making the 25 minutes of proofs again, which would also replace the frozen proofs. The world comes from the cache of the Level B helpers (build/test_worlds): if it is not the world of the file
  (found by the leaf of the TEST agent, which a freshly made world would have with another key) nothing is written."""
  facts = FACTS_BY_KEY_TYPE_NAME[key_type_name]
  path_of_the_file = output_directory / f"{facts['parameters_directory']}.json"
  document = json.loads(path_of_the_file.read_text(encoding="utf-8"))
  old_function_vectors = document["function_vectors"]
  name_of_the_vector_with_the_base_challenge = f"[{key_type_name}] signed message of the challenge of the base presentation"
  base_challenge_decimal = next(vector["operation"]["challenge"] for vector in old_function_vectors if vector["name"] == name_of_the_vector_with_the_base_challenge)
  world = level_b_helpers.load_or_build_a_level_b_test_world(
    f"vectors_level_b_{key_type_name}", key_type_name, NUMBER_OF_MEMBERS_OF_EACH_WORLD, NUMBER_OF_MEMBERS_WITH_A_REAL_PRIVATE_KEY, "airs-test-list", 1, r1_to_r8_maker.WORLD_ISSUED_AT)
  regenerated = (make_the_p256_function_vectors if key_type_name == NAME_OF_THE_P256_KEY_TYPE else make_the_rsa_function_vectors)(world, base_challenge_decimal)
  old_vectors_by_name = {vector["name"]: vector for vector in old_function_vectors}
  keys_of_an_operation_that_make_a_vector_depend_on_a_random_signature = ("r", "s", "signature_hex", "signature")  # (an ECDSA nonce and an RSA-PSS salt are random; PKCS#1 v1.5 is not, but is skipped too)
  number_of_vectors_compared = 0
  for vector in regenerated:
    old_vector = old_vectors_by_name.get(vector["name"])
    if old_vector is None or any(member_name in vector["operation"] for member_name in keys_of_an_operation_that_make_a_vector_depend_on_a_random_signature):
      continue
    if old_vector != vector:
      raise AssertionError(f"the vector {vector['name']!r} that this maker makes now is not the vector of the same name in the file: the cached world is not the world of the file; nothing was written")
    number_of_vectors_compared += 1
  if number_of_vectors_compared < 10:
    raise AssertionError(f"only {number_of_vectors_compared} regenerated vectors could be compared with the file: the world of the file was not found; nothing was written")
  new_vectors = [vector for vector in regenerated if vector["name"] not in old_vectors_by_name]
  document["function_vectors"] = old_function_vectors + new_vectors
  temporary_path = path_of_the_file.with_suffix(".json.part")
  temporary_path.write_text(json.dumps(document, indent=1, sort_keys=True, ensure_ascii=True) + "\n", encoding="utf-8")
  temporary_path.replace(path_of_the_file)
  say(f"[{key_type_name}] {number_of_vectors_compared} old vectors compared and unchanged; {len(new_vectors)} function vectors added: " + "; ".join(vector["name"] for vector in new_vectors))
  return path_of_the_file


def main() -> int:
  parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
  parser.add_argument("--only", nargs="*", default=[NAME_OF_THE_RSA_KEY_TYPE, NAME_OF_THE_P256_KEY_TYPE], choices=[NAME_OF_THE_RSA_KEY_TYPE, NAME_OF_THE_P256_KEY_TYPE])
  parser.add_argument("--output-directory", default=str(PROJECT_ROOT / "vectors"))
  parser.add_argument("--no-javascript-proof", action="store_true", help="make no proof with the JavaScript library (the file then has no case that shows a JavaScript proof)")
  parser.add_argument("--only-add-the-function-vectors-that-the-existing-files-lack", action="store_true",
                      help="make no proof and change nothing that the existing files hold: append to each file the function vectors that this maker makes now and the file lacks (needs the cached worlds)")
  arguments = parser.parse_args()
  check_the_typed_p256_constants_against_the_cryptography_package()
  for key_type_name in arguments.only:
    if arguments.only_add_the_function_vectors_that_the_existing_files_lack:
      path = add_the_function_vectors_that_the_existing_file_does_not_have_yet(key_type_name, Path(arguments.output_directory))
    else:
      path = make_the_vectors_of_one_key_type(key_type_name, Path(arguments.output_directory), not arguments.no_javascript_proof)
    say(f"[{key_type_name}] wrote {path}")
  return 0


if __name__ == "__main__":
  sys.exit(main())
