"""Phase 6 gate C6.7 LEVEL B WITH A REAL HARDWARE KEY: THE FROZEN RECORDS OF DEVICES, CHECKED AGAIN OFFLINE (contract row RC-24; DECISIONS F55, F56).

WHAT THIS GATE IS AND IS NOT. The device is not here when the gate runs, and a P-256 proof takes four minutes, so the gate does not sign and does not prove. A person (or an agent) with the device ran
tools/make_the_frozen_record_of_a_level_b_proof_signed_by_a_hardware_key_on_another_machine.py once per device; it froze a RECORD under evidence/level_b_hardware_key_records/ of public data only:
the public key, the challenge, the digest that the device signed, the signature, a list of 100 members in which the device key is member 0, the signed root of that list and two real presentations (one made
by each library from the device's signature). This gate checks every part of such a record again, with oracles that are not the library under test, and refuses a record that has been damaged.

RUN PRECONDITIONS: the project virtualenv (cryptography), Node with the project's node_modules (the JavaScript verifier and snarkjs), the verification key of the P-256 Level B parameters (parameters/
r1-level-b-p256-hardware-key/verification_key.json), and the record file tpm_of_the_rog_laptop.json (a record of every other device kind that is present in the directory is checked in the same way
once the gate has typed expectations for that kind; a kind without typed expectations is refused).

WHAT THE RECORD CAN SHOW AND WHAT IT CANNOT (the record says so itself and check 1 requires that it does): it shows that the public key is a valid P-256 point; that the signature is a valid ECDSA
signature by that key over the digest of the Level B message of the recorded challenge; that the entry at member 0 of the signed list is bound to that key; and, because EVERY OTHER member of the list
holds a key whose private key nobody knows (a point derived from public text by try-and-increment), that no valid proof for this list can exist unless the device key signed the challenge (if ECDSA and
Groth16 are sound): the proof is itself evidence of the device's signature. It does NOT show that the private key was inside a TPM or a YubiKey: that rests on the transcript of the session on the device's
machine and on what the operating system reports (the provider name, the export policy, a hardware flag): it is not an attestation that a third party could verify.

Components under test: the frozen records, and through them the public key reader, the digest and signature functions of Level B, the list leaf and key hash functions, the signed root verification, the
Python and the JavaScript verifiers of Level B and the Groth16 proofs.

Independent oracles: (a) hashlib for the digest (the prefix text from spec/protocol_conventions.json); (b) three signature verifiers: this gate's own textbook ECDSA over P-256 (typed constants of FIPS 186-4,
which the gate checks against themselves and against the `cryptography` package), the `cryptography` package (OpenSSL), and the library; (c) `snarkjs groth16 verify` (a program that is neither of our libraries)
with the nine public signals that this gate works out ITSELF from the presentation, the specification and hashlib; (d) the keys of the other members of the list are rederived HERE by the rule that the
record states, typed again in this gate; the secrets of the members are derived from the public seed text of the world by the project's test world builder; (e) the secret rules are the release tool's one list.

Checks (all GATED):
  1. every record is well formed: strict JSON, the exact members, the recipe and parameter directory of the P-256 Level B recipe, the SHA-256 of the verification key, labelled test data, says in words what it
     does NOT show, names a device kind for which this gate has typed expectations (provider, algorithm, export policy 0, a hardware flag, key length 256 when it signed), says that the key was created by the
     session and deleted afterwards, has two presentations (one made by each library) and holds no secret: no member name that suggests one (private, secret, seed, pin, password, token, d), no token
     prefix, no private key block.
  2. the key, the digest and the signature: the public key is a valid P-256 point (own arithmetic) and is a JSON Web Key without private member; the digest is the SHA-256 of the signed message of the challenge
     (hashlib, and equal to the library's); the signature is 64 octets r then s and is valid for THREE verifiers (own, OpenSSL, the library).
  3. the list: all 100 leaves are rederived (the entry of each member from the public seed text, the key of member 0 = the device key, the key of every other member by the rule typed here) and equal the
     leaves of the published list; the root of the tree equals the root of the signed root record and of both presentations; the signed root record verifies against the record's publisher key.
  4. the statement of each proof, independently: `snarkjs groth16 verify` accepts both proofs for the nine public signals worked out here; the nickname is the scoped nickname of member 0; the two proofs
     are different proofs of the same statement.
  5. both libraries: the Python and the JavaScript verifier accept both presentations and refuse a replay, another expected challenge, a changed nickname, another origin of the verifier and a presentation
     that names the ordinary recipe R1, each for the right reason (the reason codes are typed here from spec/error_codes.json and from the vectors of gate C6.6, not taken from either library).
  6. negative controls: planted damage to a record (a key off the curve, a changed signature, another challenge, another digest, a private member, a secret-looking text, a key that was not deleted, an
     exportable key, another key in member 0, a member with a key whose private key is known, a changed root, a changed public signal, an unknown device kind) is refused by the check that must refuse it,
     and the real records pass.

The checks are listed in CHECKS, which is how the mutation meta-test (tools/mutation_checks_of_the_phase_6_gates.py) runs them against private copies of the libraries with one planted defect each.

Artifact: evidence/phase_c6_7_level_b_hardware_key_records_checked_offline.json
Approximate runtime: see the measured seconds in the artifact.
"""
import atexit
import base64
import copy
import hashlib
import json
import shutil
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "python"))
sys.path.insert(0, str(PROJECT_ROOT / "tools"))
import dev_toolchain as toolchain  # noqa: E402
import phase2_test_world_builder as phase_two_test_world_builder  # noqa: E402  (the secrets of the members of a test world are derived from its public seed text)
import phase6_gate_helpers as level_b_helpers  # noqa: E402  (the drivers that run the Python and the JavaScript verifier on a list of cases)
import release_to_github_directory as release_tool  # noqa: E402  (its SECRET_RULES are this project's one list of secret patterns)
from cryptography.hazmat.primitives import hashes  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed, decode_dss_signature, encode_dss_signature  # noqa: E402
from cryptography.exceptions import InvalidSignature  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.baby_jubjub_embedded_curve_arithmetic import derive_public_key_point_from_canonical_secret_scalar  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.hardware_key_arithmetic_for_level_b import (  # noqa: E402
  HardwareKeyRefused, compute_the_hardware_bound_list_leaf, compute_the_hardware_key_hash_of_a_key, compute_the_level_b_challenge_digest_octets, encode_a_hardware_public_key_as_a_json_web_key,
  make_a_p256_hardware_public_key_or_refuse, read_a_hardware_public_key_from_a_json_web_key_or_refuse, verify_a_hardware_signature_over_the_challenge_digest)
from airs_zero_knowledge_privacy_recipes.core.hash_uses_with_domain_separation_labels import compute_list_entry_from_public_key_point, compute_scoped_nickname  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.protocol_conventions_and_encodings import encode_field_element_as_wire_text  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.published_list_files import PublishedList, render_published_list_text  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.signed_root_records import SignedRootRecordError, create_signed_root_record, verify_signed_root_record_against_trusted_publisher_keys  # noqa: E402

DIRECTORY_OF_THE_RECORDS = PROJECT_ROOT / "evidence" / "level_b_hardware_key_records"
NAMES_OF_THE_RECORD_FILES_THAT_MUST_EXIST = ("tpm_of_the_rog_laptop.json",)
SPECIFICATION_CONVENTIONS_PATH = PROJECT_ROOT / "spec" / "protocol_conventions.json"
FORMAT_TEXT_OF_A_RECORD = "airs-zkpr-level-b-hardware-key-record-v1"
NAME_OF_THE_PARAMETERS_DIRECTORY = "r1-level-b-p256-hardware-key"
NAME_OF_THE_RECIPE = "scoped-nickname-with-p256-hardware-key-presentation"
NAME_OF_THE_HARDWARE_KEY_TYPE = "p256"
NAME_OF_THE_WORLD_OF_THE_RECORDS = "level_b_hardware_key_record_world"
NUMBER_OF_MEMBERS_OF_THE_WORLD = 100
POSITION_OF_THE_DEVICE_KEY_IN_THE_LIST = 0
TREE_DEPTH_OF_THE_WORLD = 20
NUMBER_OF_BITS_PER_DIGEST_LIMB = 43
NUMBER_OF_DIGEST_LIMBS = 6
NAMES_OF_THE_MEMBERS_OF_A_RECORD = frozenset({
  "record_format", "recipe_name", "parameters_directory", "verification_key_sha256_hexadecimal", "what_the_record_does_and_does_not_show", "test_data_warning", "device", "public_json_web_key",
  "hardware_key_type_name", "challenge_wire_text", "challenge_decimal", "signed_message_digest_hexadecimal", "signature_r_then_s_hexadecimal", "world", "verifier_options", "presentations",
  "how_the_presentations_were_made"})
NAMES_OF_THE_MEMBERS_OF_THE_WORLD_OF_A_RECORD = frozenset({
  "world_name", "list_name", "list_version", "tree_depth", "number_of_members", "position_of_the_member_whose_key_is_the_hardware_key", "rule_for_the_keys_of_all_the_other_members", "published_list_text",
  "signed_root_record", "trusted_publisher_public_key_hexadecimal"})
NAMES_OF_THE_LIBRARIES_THAT_MADE_THE_PRESENTATIONS = ("python", "javascript")
# words that, as a whole word of a member name (names are cut at underscores), say that a member could hold a secret
WORDS_THAT_A_MEMBER_NAME_MUST_NOT_CONTAIN = ("private", "secret", "seed", "pin", "password", "token", "passphrase", "d")
TEXT_THAT_THE_RECORD_MUST_CONTAIN_TO_SAY_WHAT_IT_DOES_NOT_SHOW = "DOES NOT SHOW: that the private key was inside a"
# what this gate expects of each kind of device (typed here from DECISIONS F56 and from the measurements on the machine `rog`); a kind that is not here is refused
EXPECTATIONS_OF_THE_DEVICE_KINDS: Dict[str, Dict[str, Any]] = {
  "windows_tpm_platform_crypto_provider": {"provider_name": "Microsoft Platform Crypto Provider", "algorithm_name": "ECDSA", "export_policy_flags": 0, "key_length_in_bits_when_it_signed": 256}}
TEXT_OF_THE_RULE_FOR_THE_KEYS_OF_THE_OTHER_MEMBERS = (
  "member i (1 <= i <= 99) holds the P-256 point (x, y) with: for counter = 0, 1, 2, ...: x = SHA-256(seed text + '/' + counter in decimal) read as a big-endian integer, modulo the prime of the field; "
  "stop at the first counter for which x^3 - 3x + b has a square root; y is the root with an even last bit; the seed text is "
  "'airs-zkpr-v1/level-b-record/key-without-known-private-key/level_b_hardware_key_record_world/member/' + i")
SEED_TEXT_PREFIX_OF_THE_KEYS_OF_THE_OTHER_MEMBERS = "airs-zkpr-v1/level-b-record/key-without-known-private-key/level_b_hardware_key_record_world/member/"

# the curve P-256 (FIPS 186-4, D.1.2.3), typed from the standard; check_the_typed_constants_of_p256_or_raise checks them against themselves and against the cryptography package
P256_FIELD_PRIME = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
P256_CURVE_CONSTANT_B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b
P256_ORDER_OF_THE_GENERATOR = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
P256_GENERATOR_X = 0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296
P256_GENERATOR_Y = 0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5

# set by the mutation driver (a run against a copy must not share scratch files with the real gate); made on first use otherwise
SCRATCH_DIRECTORY: Optional[Path] = None
# what the first check that needs it makes, once
STATE_MADE_ONCE_BY_THE_FIRST_CHECK_THAT_NEEDS_IT: Dict[str, Any] = {}


def get_the_scratch_directory() -> Path:
  global SCRATCH_DIRECTORY
  if SCRATCH_DIRECTORY is None:
    SCRATCH_DIRECTORY = Path(tempfile.mkdtemp(prefix="airs_zkpr_c6_7_"))
    atexit.register(shutil.rmtree, str(SCRATCH_DIRECTORY), True)
  SCRATCH_DIRECTORY.mkdir(parents=True, exist_ok=True)
  return SCRATCH_DIRECTORY


def require(condition: Any, message: str) -> None:
  if not condition:
    raise AssertionError(message)


def read_strict_json_text(text: str, description: str) -> Any:
  """JSON with no member name twice and no NaN, Infinity or -Infinity (Python's json accepts both by default)."""
  def refuse_a_member_name_that_occurs_twice(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    names = [name for name, _ in pairs]
    require(len(set(names)) == len(names), f"{description}: an object has the same member name twice")
    return dict(pairs)

  def refuse_a_constant_that_is_not_a_number(constant_text: str) -> Any:
    raise AssertionError(f"{description}: the JSON constant {constant_text} is not allowed")

  return json.loads(text, object_pairs_hook=refuse_a_member_name_that_occurs_twice, parse_constant=refuse_a_constant_that_is_not_a_number)


def expect_a_refusal(description: str, action: Any) -> str:
  """Runs `action`; it must raise AssertionError (the way every check of this gate refuses). Returns the message."""
  try:
    action()
  except AssertionError as expected_refusal:
    print(f"      {description}: refused ({str(expected_refusal)[:100]}...)")
    return str(expected_refusal)
  raise AssertionError(f"negative control failed: {description} was accepted")


# ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
# the gate's own arithmetic of P-256 and its own textbook ECDSA (an oracle that is neither the library nor OpenSSL)

def add_two_points_of_p256_where_none_is_the_point_at_infinity(first_point: Optional[Tuple[int, int]], second_point: Optional[Tuple[int, int]]) -> Optional[Tuple[int, int]]:
  if first_point is None:
    return second_point
  if second_point is None:
    return first_point
  first_x, first_y = first_point
  second_x, second_y = second_point
  if first_x == second_x:
    if (first_y + second_y) % P256_FIELD_PRIME == 0:
      return None
    slope = (3 * first_x * first_x - 3) * pow(2 * first_y, -1, P256_FIELD_PRIME) % P256_FIELD_PRIME
  else:
    slope = (second_y - first_y) * pow(second_x - first_x, -1, P256_FIELD_PRIME) % P256_FIELD_PRIME
  third_x = (slope * slope - first_x - second_x) % P256_FIELD_PRIME
  third_y = (slope * (first_x - third_x) - first_y) % P256_FIELD_PRIME
  return third_x, third_y


def multiply_a_point_of_p256_by_a_scalar(scalar: int, point: Tuple[int, int]) -> Optional[Tuple[int, int]]:
  result: Optional[Tuple[int, int]] = None
  addend: Optional[Tuple[int, int]] = point
  while scalar > 0:
    if scalar & 1:
      result = add_two_points_of_p256_where_none_is_the_point_at_infinity(result, addend)
    addend = add_two_points_of_p256_where_none_is_the_point_at_infinity(addend, addend)
    scalar >>= 1
  return result


def is_a_point_on_p256(point_x: int, point_y: int) -> bool:
  if not (0 <= point_x < P256_FIELD_PRIME and 0 <= point_y < P256_FIELD_PRIME):
    return False
  return (point_y * point_y - (point_x * point_x * point_x - 3 * point_x + P256_CURVE_CONSTANT_B)) % P256_FIELD_PRIME == 0


def verify_an_ecdsa_p256_signature_with_the_textbook_algorithm(point_x: int, point_y: int, digest_octets: bytes, signature_r: int, signature_s: int) -> bool:
  """FIPS 186-4, 6.4.2: the digest is the SHA-256 of the message and as long as the order, so it is used whole."""
  if not is_a_point_on_p256(point_x, point_y):
    return False
  if not (1 <= signature_r < P256_ORDER_OF_THE_GENERATOR and 1 <= signature_s < P256_ORDER_OF_THE_GENERATOR):
    return False
  inverse_of_s = pow(signature_s, -1, P256_ORDER_OF_THE_GENERATOR)
  digest_as_a_number = int.from_bytes(digest_octets, "big")
  first_scalar = digest_as_a_number * inverse_of_s % P256_ORDER_OF_THE_GENERATOR
  second_scalar = signature_r * inverse_of_s % P256_ORDER_OF_THE_GENERATOR
  sum_point = add_two_points_of_p256_where_none_is_the_point_at_infinity(
    multiply_a_point_of_p256_by_a_scalar(first_scalar, (P256_GENERATOR_X, P256_GENERATOR_Y)), multiply_a_point_of_p256_by_a_scalar(second_scalar, (point_x, point_y)))
  return sum_point is not None and sum_point[0] % P256_ORDER_OF_THE_GENERATOR == signature_r


def check_the_typed_constants_of_p256_or_raise() -> None:
  """The constants typed above are the curve: the generator is on it, has the typed order, and is the generator of the cryptography package."""
  require(is_a_point_on_p256(P256_GENERATOR_X, P256_GENERATOR_Y), "the typed generator of P-256 is not on the typed curve")
  require(multiply_a_point_of_p256_by_a_scalar(P256_ORDER_OF_THE_GENERATOR, (P256_GENERATOR_X, P256_GENERATOR_Y)) is None, "the typed order of P-256 does not take the typed generator to the point at infinity")
  generator_of_the_package = ec.derive_private_key(1, ec.SECP256R1()).public_key().public_numbers()
  require((generator_of_the_package.x, generator_of_the_package.y) == (P256_GENERATOR_X, P256_GENERATOR_Y), "the typed generator is not the generator of the cryptography package")
  # a known pair, made by the package, must verify with the textbook algorithm (so that the textbook algorithm is itself tested before it is used as an oracle)
  private_key = ec.derive_private_key(0x1234567890abcdef1234567890abcdef, ec.SECP256R1())
  digest = hashlib.sha256(b"airs-zkpr oracle self test").digest()
  signature_r, signature_s = decode_dss_signature(private_key.sign(digest, ec.ECDSA(Prehashed(hashes.SHA256()))))
  public_numbers = private_key.public_key().public_numbers()
  require(verify_an_ecdsa_p256_signature_with_the_textbook_algorithm(public_numbers.x, public_numbers.y, digest, signature_r, signature_s), "the textbook ECDSA does not accept a signature that OpenSSL made")
  require(not verify_an_ecdsa_p256_signature_with_the_textbook_algorithm(public_numbers.x, public_numbers.y, digest, signature_r, (signature_s + 1) % P256_ORDER_OF_THE_GENERATOR),
          "the textbook ECDSA accepts a changed signature")


def derive_the_point_of_a_member_whose_private_key_nobody_knows(member_position: int) -> Tuple[int, int]:
  """The rule that the record states (TEXT_OF_THE_RULE_FOR_THE_KEYS_OF_THE_OTHER_MEMBERS), typed here again: try-and-increment from SHA-256 of public text."""
  seed_text = f"{SEED_TEXT_PREFIX_OF_THE_KEYS_OF_THE_OTHER_MEMBERS}{member_position}"
  counter = 0
  while True:
    candidate_x = int.from_bytes(hashlib.sha256(f"{seed_text}/{counter}".encode("ascii")).digest(), "big") % P256_FIELD_PRIME
    right_side = (candidate_x * candidate_x * candidate_x - 3 * candidate_x + P256_CURVE_CONSTANT_B) % P256_FIELD_PRIME
    candidate_y = pow(right_side, (P256_FIELD_PRIME + 1) // 4, P256_FIELD_PRIME)
    if (candidate_y * candidate_y) % P256_FIELD_PRIME == right_side:
      return candidate_x, (candidate_y if candidate_y % 2 == 0 else P256_FIELD_PRIME - candidate_y)
    counter += 1


# ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
# what this gate works out itself from the specification (the independent oracle of the statement of a proof)

def read_the_specification_conventions() -> Dict[str, Any]:
  if "conventions" not in STATE_MADE_ONCE_BY_THE_FIRST_CHECK_THAT_NEEDS_IT:
    STATE_MADE_ONCE_BY_THE_FIRST_CHECK_THAT_NEEDS_IT["conventions"] = read_strict_json_text(SPECIFICATION_CONVENTIONS_PATH.read_text(encoding="utf-8"), "spec/protocol_conventions.json")
  return STATE_MADE_ONCE_BY_THE_FIRST_CHECK_THAT_NEEDS_IT["conventions"]


def work_out_the_scope_field_element_of_a_scope_text(scope_text: str) -> int:
  """spec/protocol_conventions.json string_to_field: the first 31 octets of SHA-256(prefix text, purpose, 0x00, UTF-8 text), as a big-endian integer; the purpose of a scope is "scope"."""
  prefix_text = read_the_specification_conventions()["string_to_field"]["prefix_text"]
  digest = hashlib.sha256(prefix_text.encode("ascii") + b"scope" + b"\x00" + scope_text.encode("utf-8")).digest()
  return int.from_bytes(digest[:31], "big")


def work_out_the_digest_of_a_challenge_with_hashlib(challenge_wire_text: str) -> bytes:
  """The signed message is the prefix text of the specification, one zero octet and the challenge as 32 octets big-endian; the digest is its SHA-256."""
  prefix_text = read_the_specification_conventions()["level_b"]["signed_message_prefix_text"]
  return hashlib.sha256(prefix_text.encode("ascii") + b"\x00" + int(challenge_wire_text, 16).to_bytes(32, "big")).digest()


def work_out_the_six_digest_limbs_of_a_challenge(challenge_wire_text: str) -> List[int]:
  digest_as_a_number = int.from_bytes(work_out_the_digest_of_a_challenge_with_hashlib(challenge_wire_text), "big")
  mask = (1 << NUMBER_OF_BITS_PER_DIGEST_LIMB) - 1
  return [(digest_as_a_number >> (NUMBER_OF_BITS_PER_DIGEST_LIMB * position)) & mask for position in range(NUMBER_OF_DIGEST_LIMBS)]


def work_out_the_nine_public_signals_of_a_presentation(presentation: Dict[str, Any], challenge_wire_text: str) -> List[str]:
  """In the order of spec/protocol_conventions.json level_b.public_signal_names: list_root, nickname, scope, challenge_digest_limb_0 to 5, as decimal texts."""
  names = read_the_specification_conventions()["level_b"]["public_signal_names"]
  require(names == ["list_root", "nickname", "scope"] + [f"challenge_digest_limb_{position}" for position in range(NUMBER_OF_DIGEST_LIMBS)],
          f"the public signal names of the specification are not the ones this gate knows: {names}")
  limbs = work_out_the_six_digest_limbs_of_a_challenge(challenge_wire_text)
  return [str(int(presentation["list_root"], 16)), str(int(presentation["nickname"], 16)), str(work_out_the_scope_field_element_of_a_scope_text(presentation["scope"]))] + [str(limb) for limb in limbs]


def verify_a_proof_with_snarkjs_for_the_public_signals(proof_text: str, public_signals: List[str], label: str) -> bool:
  directory = get_the_scratch_directory() / "snarkjs"
  directory.mkdir(parents=True, exist_ok=True)
  proof_path, public_signals_path = directory / f"{label}_proof.json", directory / f"{label}_public.json"
  proof_path.write_text(json.dumps(json.loads(base64.b64decode(proof_text))), encoding="utf-8")
  public_signals_path.write_text(json.dumps(public_signals), encoding="utf-8")
  verdict = toolchain.verify_with_snarkjs(PROJECT_ROOT / "parameters" / NAME_OF_THE_PARAMETERS_DIRECTORY / "verification_key.json", public_signals_path, proof_path, label)
  return bool(verdict["verdict_is_valid"])


def decode_an_unpadded_base64url_text_of_32_octets_into_an_integer(text: Any, description: str) -> int:
  require(isinstance(text, str) and len(text) == 43 and all(character.isalnum() or character in "-_" for character in text), f"{description} is not 43 characters of unpadded base64url")
  octets = base64.urlsafe_b64decode(text + "=")
  require(len(octets) == 32, f"{description} does not decode to 32 octets")
  return int.from_bytes(octets, "big")


# ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
# the checks of one record (shared by the real records and the planted-damage controls)

def list_all_the_member_names_of_a_json_value(value: Any) -> List[str]:
  names: List[str] = []
  if isinstance(value, dict):
    for name, member in value.items():
      names.append(name)
      names.extend(list_all_the_member_names_of_a_json_value(member))
  elif isinstance(value, list):
    for item in value:
      names.extend(list_all_the_member_names_of_a_json_value(item))
  return names


def find_the_names_of_the_secret_rules_that_match(file_bytes: bytes) -> List[str]:
  return [rule_name for rule_name, expression in release_tool.SECRET_RULES if expression.search(file_bytes)]


def check_that_a_record_is_well_formed_and_holds_nothing_secret_or_raise(record_file_name: str, record_bytes: bytes) -> Dict[str, Any]:
  record = read_strict_json_text(record_bytes.decode("utf-8"), record_file_name)
  require(isinstance(record, dict) and set(record.keys()) == NAMES_OF_THE_MEMBERS_OF_A_RECORD,
          f"{record_file_name}: the record does not have exactly the members of a record (difference: {sorted(set(record.keys()) ^ NAMES_OF_THE_MEMBERS_OF_A_RECORD) if isinstance(record, dict) else 'not an object'})")
  require(record["record_format"] == FORMAT_TEXT_OF_A_RECORD, f"{record_file_name}: the record format is not {FORMAT_TEXT_OF_A_RECORD!r}")
  require(record["recipe_name"] == NAME_OF_THE_RECIPE and record["hardware_key_type_name"] == NAME_OF_THE_HARDWARE_KEY_TYPE, f"{record_file_name}: the record is not for the P-256 Level B recipe")
  require(record["parameters_directory"] == NAME_OF_THE_PARAMETERS_DIRECTORY, f"{record_file_name}: the parameters directory is not {NAME_OF_THE_PARAMETERS_DIRECTORY}")
  verification_key_sha256 = hashlib.sha256((PROJECT_ROOT / "parameters" / NAME_OF_THE_PARAMETERS_DIRECTORY / "verification_key.json").read_bytes()).hexdigest()
  require(record["verification_key_sha256_hexadecimal"] == verification_key_sha256, f"{record_file_name}: the verification key of the record is not the verification key under parameters/ (record: {record['verification_key_sha256_hexadecimal']})")
  require(isinstance(record["test_data_warning"], str) and record["test_data_warning"].startswith("TEST DATA ONLY"), f"{record_file_name}: the record is not labelled TEST DATA ONLY")
  require(isinstance(record["what_the_record_does_and_does_not_show"], str) and TEXT_THAT_THE_RECORD_MUST_CONTAIN_TO_SAY_WHAT_IT_DOES_NOT_SHOW in record["what_the_record_does_and_does_not_show"],
          f"{record_file_name}: the record does not say in words what it does NOT show (it must contain {TEXT_THAT_THE_RECORD_MUST_CONTAIN_TO_SAY_WHAT_IT_DOES_NOT_SHOW!r})")
  # no secret: member names, token prefixes, private key blocks
  for member_name in list_all_the_member_names_of_a_json_value(record):
    words = member_name.lower().split("_")
    require(not any(forbidden_word in words for forbidden_word in WORDS_THAT_A_MEMBER_NAME_MUST_NOT_CONTAIN), f"{record_file_name}: the member name {member_name!r} suggests a secret")
  rules_that_match = find_the_names_of_the_secret_rules_that_match(record_bytes)
  require(not rules_that_match, f"{record_file_name}: the record matches secret rules: {rules_that_match}")
  # the device
  device = record["device"]
  require(isinstance(device, dict), f"{record_file_name}: device is not an object")
  expectations = EXPECTATIONS_OF_THE_DEVICE_KINDS.get(device.get("kind"))
  require(expectations is not None, f"{record_file_name}: the device kind {device.get('kind')!r} has no typed expectations in this gate (known kinds: {sorted(EXPECTATIONS_OF_THE_DEVICE_KINDS)})")
  require(device.get("key_was_created_in_the_device_by_the_session") is True and device.get("the_key_was_deleted_from_the_device_after_signing") is True,
          f"{record_file_name}: the record does not say that the session created the key in the device and deleted it after signing")
  for which_moment, properties in (("when it signed", device.get("properties_that_windows_reports_about_the_key_when_it_signed")),
                                   ("when it was created", device.get("properties_that_windows_reported_when_the_key_was_created"))):
    require(isinstance(properties, dict), f"{record_file_name}: the properties of the key {which_moment} are missing")
    require(properties.get("provider_name") == expectations["provider_name"], f"{record_file_name}: the key storage provider {which_moment} is {properties.get('provider_name')!r}, not {expectations['provider_name']!r}")
    require(properties.get("algorithm_name") == expectations["algorithm_name"], f"{record_file_name}: the algorithm {which_moment} is not {expectations['algorithm_name']!r}")
    require(properties.get("export_policy_flags") == expectations["export_policy_flags"], f"{record_file_name}: the export policy {which_moment} is {properties.get('export_policy_flags')!r}, not {expectations['export_policy_flags']!r}: the key could be exported")
    require(properties.get("implementation_type_flags_of_the_key_or_of_its_provider_include_hardware") is True and properties.get("implementation_type_flags_of_the_key_or_of_its_provider_include_software") is False,
            f"{record_file_name}: the operating system does not report a hardware implementation {which_moment}")
  require(device["properties_that_windows_reports_about_the_key_when_it_signed"].get("key_length_in_bits") == expectations["key_length_in_bits_when_it_signed"], f"{record_file_name}: the key length when it signed is not {expectations['key_length_in_bits_when_it_signed']}")
  require(isinstance(device.get("signed_at_unix_seconds"), int) and isinstance(device.get("created_at_unix_seconds"), int) and device["created_at_unix_seconds"] <= device["signed_at_unix_seconds"],
          f"{record_file_name}: the creation and signing times are missing or out of order")
  # the world and the presentations
  world = record["world"]
  require(isinstance(world, dict) and set(world.keys()) == NAMES_OF_THE_MEMBERS_OF_THE_WORLD_OF_A_RECORD, f"{record_file_name}: the world does not have exactly its members")
  require(world["world_name"] == NAME_OF_THE_WORLD_OF_THE_RECORDS and world["number_of_members"] == NUMBER_OF_MEMBERS_OF_THE_WORLD and world["tree_depth"] == TREE_DEPTH_OF_THE_WORLD
          and world["position_of_the_member_whose_key_is_the_hardware_key"] == POSITION_OF_THE_DEVICE_KEY_IN_THE_LIST, f"{record_file_name}: the world is not the world that this gate knows")
  require(world["rule_for_the_keys_of_all_the_other_members"] == TEXT_OF_THE_RULE_FOR_THE_KEYS_OF_THE_OTHER_MEMBERS, f"{record_file_name}: the rule for the keys of the other members is not the rule that this gate implements")
  presentations = record["presentations"]
  require(isinstance(presentations, list) and [entry.get("made_by") for entry in presentations] == list(NAMES_OF_THE_LIBRARIES_THAT_MADE_THE_PRESENTATIONS),
          f"{record_file_name}: the record must hold one presentation made by each library, in the order {NAMES_OF_THE_LIBRARIES_THAT_MADE_THE_PRESENTATIONS}")
  for entry in presentations:
    require(entry["digests_that_the_prover_asked_the_signer_to_sign_hexadecimal"] == [record["signed_message_digest_hexadecimal"]],
            f"{record_file_name}: the {entry['made_by']} prover did not ask its signer for exactly the recorded digest")
    require(entry["presentation"]["challenge"] == record["challenge_wire_text"], f"{record_file_name}: the {entry['made_by']} presentation is not for the recorded challenge")
  return record


def read_the_public_key_of_a_record_with_the_gates_own_decoding_or_raise(record: Dict[str, Any]) -> Tuple[int, int]:
  key = record["public_json_web_key"]
  require(isinstance(key, dict) and set(key.keys()) == {"crv", "kty", "x", "y"}, "the public key is not a JSON Web Key with exactly crv, kty, x and y (a private member would be an extra one)")
  require(key["crv"] == "P-256" and key["kty"] == "EC", "the public key is not an EC key of the curve P-256")
  point_x = decode_an_unpadded_base64url_text_of_32_octets_into_an_integer(key["x"], "the x coordinate of the public key")
  point_y = decode_an_unpadded_base64url_text_of_32_octets_into_an_integer(key["y"], "the y coordinate of the public key")
  require(is_a_point_on_p256(point_x, point_y), "the public key is not a point of the curve P-256")
  return point_x, point_y


def check_the_key_the_digest_and_the_signature_of_a_record_or_raise(record: Dict[str, Any]) -> Dict[str, Any]:
  point_x, point_y = read_the_public_key_of_a_record_with_the_gates_own_decoding_or_raise(record)
  challenge_wire_text = record["challenge_wire_text"]
  require(isinstance(challenge_wire_text, str) and challenge_wire_text.startswith("0x") and len(challenge_wire_text) == 66, "the challenge is not a wire text (0x and 64 hexadecimal digits)")
  require(str(int(challenge_wire_text, 16)) == record["challenge_decimal"], "the decimal challenge is not the wire challenge")
  digest_by_hashlib = work_out_the_digest_of_a_challenge_with_hashlib(challenge_wire_text)
  require(bytes.fromhex(record["signed_message_digest_hexadecimal"]) == digest_by_hashlib, "the recorded digest is not the SHA-256 of the signed message of the challenge (worked out here with hashlib)")
  require(compute_the_level_b_challenge_digest_octets(int(challenge_wire_text, 16)) == digest_by_hashlib, "the library's digest of the challenge is not the digest worked out here with hashlib")
  signature_octets = bytes.fromhex(record["signature_r_then_s_hexadecimal"])
  require(len(signature_octets) == 64, "the signature is not 64 octets (r then s)")
  signature_r, signature_s = int.from_bytes(signature_octets[:32], "big"), int.from_bytes(signature_octets[32:], "big")
  require(verify_an_ecdsa_p256_signature_with_the_textbook_algorithm(point_x, point_y, digest_by_hashlib, signature_r, signature_s), "the signature is not valid for this gate's own textbook ECDSA")
  try:
    ec.EllipticCurvePublicNumbers(point_x, point_y, ec.SECP256R1()).public_key().verify(encode_dss_signature(signature_r, signature_s), digest_by_hashlib, ec.ECDSA(Prehashed(hashes.SHA256())))
  except InvalidSignature:
    raise AssertionError("the signature is not valid for OpenSSL (the cryptography package)") from None
  try:
    key = read_a_hardware_public_key_from_a_json_web_key_or_refuse(record["public_json_web_key"], NAME_OF_THE_HARDWARE_KEY_TYPE)
  except HardwareKeyRefused as refusal:
    raise AssertionError(f"the library refuses the public key: {refusal}") from None
  require(verify_a_hardware_signature_over_the_challenge_digest(key, digest_by_hashlib, signature_octets) is True, "the signature is not valid for the library")
  return {"public_point_x_hexadecimal": format(point_x, "064x"), "public_point_y_hexadecimal": format(point_y, "064x"), "digest_hexadecimal": digest_by_hashlib.hex(),
          "signature_r_then_s_hexadecimal": signature_octets.hex(), "hardware_key_hash_decimal": str(compute_the_hardware_key_hash_of_a_key(key))}


def get_the_entries_of_the_members_of_the_world() -> List[int]:
  """The list entry of each member (a hash of the public key point of the member's secret). The secrets come from the public seed text of the world; made once."""
  if "entries_of_the_members" not in STATE_MADE_ONCE_BY_THE_FIRST_CHECK_THAT_NEEDS_IT:
    secrets = [phase_two_test_world_builder.derive_test_secret_from_seed_text_and_index(NAME_OF_THE_WORLD_OF_THE_RECORDS, position) for position in range(NUMBER_OF_MEMBERS_OF_THE_WORLD)]
    STATE_MADE_ONCE_BY_THE_FIRST_CHECK_THAT_NEEDS_IT["secrets_of_the_members"] = secrets
    STATE_MADE_ONCE_BY_THE_FIRST_CHECK_THAT_NEEDS_IT["entries_of_the_members"] = [
      compute_list_entry_from_public_key_point(derive_public_key_point_from_canonical_secret_scalar(secret)) for secret in secrets]
  return STATE_MADE_ONCE_BY_THE_FIRST_CHECK_THAT_NEEDS_IT["entries_of_the_members"]


def get_the_key_hashes_of_the_members_without_a_known_private_key() -> List[int]:
  """Index i-1 holds the key hash of member i (1 <= i <= 99): the key comes out of the rule typed above."""
  if "key_hashes_of_the_other_members" not in STATE_MADE_ONCE_BY_THE_FIRST_CHECK_THAT_NEEDS_IT:
    key_hashes = []
    for member_position in range(1, NUMBER_OF_MEMBERS_OF_THE_WORLD):
      point_x, point_y = derive_the_point_of_a_member_whose_private_key_nobody_knows(member_position)
      key_hashes.append(compute_the_hardware_key_hash_of_a_key(make_a_p256_hardware_public_key_or_refuse(point_x, point_y)))
    STATE_MADE_ONCE_BY_THE_FIRST_CHECK_THAT_NEEDS_IT["key_hashes_of_the_other_members"] = key_hashes
  return STATE_MADE_ONCE_BY_THE_FIRST_CHECK_THAT_NEEDS_IT["key_hashes_of_the_other_members"]


def check_the_list_of_a_record_binds_the_device_key_and_no_other_key_or_raise(record: Dict[str, Any]) -> Dict[str, Any]:
  world = record["world"]
  list_document = read_strict_json_text(world["published_list_text"], "the published list of the record")
  require(isinstance(list_document, dict) and set(list_document.keys()) == {"format", "list_name", "list_version", "entries"}, "the published list does not have exactly its members")
  require(list_document["list_name"] == world["list_name"] and list_document["list_version"] == world["list_version"], "the published list is not the list that the record names")
  leaves_of_the_record = [int(text, 16) for text in list_document["entries"]]
  require(len(leaves_of_the_record) == NUMBER_OF_MEMBERS_OF_THE_WORLD, f"the published list has {len(leaves_of_the_record)} entries, not {NUMBER_OF_MEMBERS_OF_THE_WORLD}")
  try:
    device_key = read_a_hardware_public_key_from_a_json_web_key_or_refuse(record["public_json_web_key"], NAME_OF_THE_HARDWARE_KEY_TYPE)
  except HardwareKeyRefused as refusal:
    raise AssertionError(f"the library refuses the device key: {refusal}") from None
  entries = get_the_entries_of_the_members_of_the_world()
  key_hashes = [compute_the_hardware_key_hash_of_a_key(device_key)] + get_the_key_hashes_of_the_members_without_a_known_private_key()
  expected_leaves = [compute_the_hardware_bound_list_leaf(entry, key_hash) for entry, key_hash in zip(entries, key_hashes)]
  positions_that_differ = [position for position, (leaf_of_the_record, expected_leaf) in enumerate(zip(leaves_of_the_record, expected_leaves)) if leaf_of_the_record != expected_leaf]
  require(not positions_that_differ, f"the leaves of the published list at positions {positions_that_differ[:5]} (of {len(positions_that_differ)}) are not the leaves rederived here "
                                     f"(member 0: the device key; every other member: a key whose private key nobody knows)")
  tree_root = PublishedList(world["list_name"], world["list_version"], leaves_of_the_record).build_merkle_tree(world["tree_depth"]).root
  root_wire_text = encode_field_element_as_wire_text(tree_root)
  signed_root_record = world["signed_root_record"]
  require(signed_root_record.get("root") == root_wire_text, f"the root of the signed root record is not the root of the tree of the published list (record: {signed_root_record.get('root')}, tree: {root_wire_text})")
  try:
    verify_signed_root_record_against_trusted_publisher_keys(signed_root_record, [world["trusted_publisher_public_key_hexadecimal"]])
  except SignedRootRecordError as refusal:
    raise AssertionError(f"the signed root record is not valid for the publisher key of the record: {refusal}") from None
  require(signed_root_record["entry_count"] == NUMBER_OF_MEMBERS_OF_THE_WORLD, "the signed root record does not count 100 entries")
  for entry in record["presentations"]:
    require(entry["presentation"]["list_root"] == root_wire_text, f"the {entry['made_by']} presentation is not for the root of this list")
  return {"list_root_wire_text": root_wire_text, "device_key_leaf_decimal": str(expected_leaves[0])}


def check_the_statement_of_the_proofs_of_a_record_or_raise(record: Dict[str, Any], label: str) -> Dict[str, Any]:
  secrets = STATE_MADE_ONCE_BY_THE_FIRST_CHECK_THAT_NEEDS_IT.get("secrets_of_the_members")
  if secrets is None:
    get_the_entries_of_the_members_of_the_world()
    secrets = STATE_MADE_ONCE_BY_THE_FIRST_CHECK_THAT_NEEDS_IT["secrets_of_the_members"]
  nicknames_by_library: Dict[str, str] = {}
  proofs_by_library: Dict[str, str] = {}
  for entry in record["presentations"]:
    presentation = entry["presentation"]
    public_signals = work_out_the_nine_public_signals_of_a_presentation(presentation, record["challenge_wire_text"])
    require(verify_a_proof_with_snarkjs_for_the_public_signals(presentation["proof"], public_signals, f"{label}_{entry['made_by']}"),
            f"snarkjs does not accept the proof of the {entry['made_by']} presentation for the nine public signals worked out here")
    scope_field_element = work_out_the_scope_field_element_of_a_scope_text(presentation["scope"])
    require(int(presentation["nickname"], 16) == compute_scoped_nickname(scope_field_element, secrets[POSITION_OF_THE_DEVICE_KEY_IN_THE_LIST]),
            f"the nickname of the {entry['made_by']} presentation is not the scoped nickname of member 0")
    nicknames_by_library[entry["made_by"]] = presentation["nickname"]
    proofs_by_library[entry["made_by"]] = presentation["proof"]
  require(len(set(nicknames_by_library.values())) == 1, "the two presentations have different nicknames")
  require(proofs_by_library["python"] != proofs_by_library["javascript"], "the two libraries' proofs are the same proof (one was copied)")
  return {"nickname_wire_text": next(iter(nicknames_by_library.values()))}


# ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
# the real records

def list_the_paths_of_the_records() -> List[Path]:
  require(DIRECTORY_OF_THE_RECORDS.is_dir(), f"the directory of the records does not exist: {DIRECTORY_OF_THE_RECORDS}")
  paths = sorted(DIRECTORY_OF_THE_RECORDS.glob("*.json"))
  names = [path.name for path in paths]
  for required_name in NAMES_OF_THE_RECORD_FILES_THAT_MUST_EXIST:
    require(required_name in names, f"the record {required_name} does not exist (records present: {names}); it is made by tools/make_the_frozen_record_of_a_level_b_proof_signed_by_a_hardware_key_on_another_machine.py")
  return paths


def get_the_records() -> List[Tuple[str, bytes, Dict[str, Any]]]:
  """(file name, bytes, record) of every record file, after check 1 (so every later check can rely on the shape of a record); made once."""
  if "records" not in STATE_MADE_ONCE_BY_THE_FIRST_CHECK_THAT_NEEDS_IT:
    records = []
    for path in list_the_paths_of_the_records():
      record_bytes = path.read_bytes()
      records.append((path.name, record_bytes, check_that_a_record_is_well_formed_and_holds_nothing_secret_or_raise(path.name, record_bytes)))
    STATE_MADE_ONCE_BY_THE_FIRST_CHECK_THAT_NEEDS_IT["records"] = records
  return STATE_MADE_ONCE_BY_THE_FIRST_CHECK_THAT_NEEDS_IT["records"]


def run_check_1_the_records_are_well_formed_and_hold_nothing_secret(evidence: Dict[str, Any]) -> None:
  print("[1/6] the records are well formed, say what they do not show, and hold no secret")
  records = get_the_records()
  evidence["records_checked"] = [{"file_name": name, "device_kind": record["device"]["kind"], "size_in_octets": len(record_bytes)} for name, record_bytes, record in records]
  for name, record_bytes, record in records:
    print(f"      {name}: well formed ({len(record_bytes)} octets, device kind {record['device']['kind']})")
  print("      PASS")


def run_check_2_the_key_the_digest_and_the_signature(evidence: Dict[str, Any]) -> None:
  print("[2/6] the device key is a P-256 point; the digest and the signature are valid for three independent verifiers")
  check_the_typed_constants_of_p256_or_raise()
  print("      the typed constants of P-256 are consistent and the textbook ECDSA agrees with OpenSSL on a known signature")
  for index, (name, _record_bytes, record) in enumerate(get_the_records()):
    facts = check_the_key_the_digest_and_the_signature_of_a_record_or_raise(record)
    evidence["records_checked"][index].update({"key_and_signature_facts": facts})
    print(f"      {name}: key on the curve; digest = hashlib = library; the signature is valid for the textbook ECDSA, OpenSSL and the library")
  print("      PASS")


def run_check_3_the_list_binds_the_device_key_and_no_other_key(evidence: Dict[str, Any]) -> None:
  print("[3/6] the list: 100 leaves rederived; member 0 is the device key; the others hold keys without a known private key; the roots agree")
  for index, (name, _record_bytes, record) in enumerate(get_the_records()):
    facts = check_the_list_of_a_record_binds_the_device_key_and_no_other_key_or_raise(record)
    evidence["records_checked"][index].update({"list_facts": facts})
    print(f"      {name}: all {NUMBER_OF_MEMBERS_OF_THE_WORLD} leaves rederived; the root {facts['list_root_wire_text'][:18]}... is the root of the tree, of the signed record and of both presentations")
  print("      PASS")


def run_check_4_the_statement_of_the_proofs(evidence: Dict[str, Any]) -> None:
  print("[4/6] snarkjs accepts both proofs for the nine public signals worked out here; the nickname is the one of member 0")
  for index, (name, _record_bytes, record) in enumerate(get_the_records()):
    facts = check_the_statement_of_the_proofs_of_a_record_or_raise(record, f"c6_7_record_{index}")
    evidence["records_checked"][index].update({"statement_facts": facts})
    print(f"      {name}: both proofs verify with snarkjs; the nickname is the scoped nickname of member 0")
  print("      PASS")


def make_the_cases_of_the_verifiers_of_a_record(record: Dict[str, Any]) -> List[Dict[str, Any]]:
  """For each presentation: the case that must be accepted; then, for the first one, the three refusals: a replay (the same registry), another expected challenge, a changed nickname."""
  options = dict(record["verifier_options"])
  other_challenge = encode_field_element_as_wire_text((int(record["challenge_wire_text"], 16) + 1) % (1 << 250))
  cases = []
  for entry in record["presentations"]:
    cases.append({"name": f"accepted: the presentation made by the {entry['made_by']} library", "presentation": entry["presentation"], "options": dict(options), "hardware_key_type_name": NAME_OF_THE_HARDWARE_KEY_TYPE})
  first_presentation = record["presentations"][0]["presentation"]
  cases.append({"name": "replay: the same presentation twice with one registry (the first)", "presentation": first_presentation, "options": dict(options, registry_name="replay"), "hardware_key_type_name": NAME_OF_THE_HARDWARE_KEY_TYPE})
  cases.append({"name": "replay: the same presentation twice with one registry (the second)", "presentation": first_presentation, "options": dict(options, registry_name="replay"), "hardware_key_type_name": NAME_OF_THE_HARDWARE_KEY_TYPE})
  cases.append({"name": "another challenge expected by the verifier", "presentation": first_presentation, "options": dict(options, expected_challenge=other_challenge), "hardware_key_type_name": NAME_OF_THE_HARDWARE_KEY_TYPE})
  changed_nickname = copy.deepcopy(first_presentation)
  changed_nickname["nickname"] = encode_field_element_as_wire_text((int(first_presentation["nickname"], 16) + 1) % (1 << 250))
  cases.append({"name": "the nickname changed by one", "presentation": changed_nickname, "options": dict(options), "hardware_key_type_name": NAME_OF_THE_HARDWARE_KEY_TYPE})
  cases.append({"name": "the verifier's own origin is another one", "presentation": first_presentation, "options": dict(options, relying_party_origin="https://another-shop.example"),
                "hardware_key_type_name": NAME_OF_THE_HARDWARE_KEY_TYPE})
  presentation_of_the_ordinary_recipe = copy.deepcopy(first_presentation)
  presentation_of_the_ordinary_recipe["recipe"] = "scoped-nickname-presentation"
  cases.append({"name": "the presentation names the ordinary recipe R1", "presentation": presentation_of_the_ordinary_recipe, "options": dict(options), "hardware_key_type_name": NAME_OF_THE_HARDWARE_KEY_TYPE})
  return cases


# what each case of make_the_cases_of_the_verifiers_of_a_record must give: (is_valid, reason); typed from spec/error_codes.json and from the vectors (C6.6), not taken from either library
VERDICTS_THAT_THE_CASES_MUST_GIVE = (
  (True, None), (True, None), (True, None), (False, "challenge_already_used"), (False, "challenge_mismatch"), (False, "proof_invalid"), (False, "scope_mismatch"), (False, "presentation_wrong_recipe"))


def check_that_both_libraries_give_the_expected_verdicts_or_raise(record: Dict[str, Any], label: str) -> Dict[str, Any]:
  cases = make_the_cases_of_the_verifiers_of_a_record(record)
  require(len(cases) == len(VERDICTS_THAT_THE_CASES_MUST_GIVE), "the cases of the verifiers do not match the expected verdicts")
  world = record["world"]
  outcomes_by_language = {
    "python": level_b_helpers.run_verification_cases_in_python(world["trusted_publisher_public_key_hexadecimal"], NAME_OF_THE_HARDWARE_KEY_TYPE, cases, [world["signed_root_record"]]),
    "javascript": level_b_helpers.run_verification_cases_in_javascript(world["trusted_publisher_public_key_hexadecimal"], NAME_OF_THE_HARDWARE_KEY_TYPE, cases, [world["signed_root_record"]], label)}
  for language, outcomes in outcomes_by_language.items():
    require(len(outcomes) == len(cases), f"the {language} library gave {len(outcomes)} outcomes for {len(cases)} cases")
    for case, outcome, (expected_is_valid, expected_reason) in zip(cases, outcomes, VERDICTS_THAT_THE_CASES_MUST_GIVE):
      require(outcome.get("ok") is True, f"the {language} library raised an error for the case {case['name']!r}: {outcome}")
      result = outcome["result"]
      require(result["is_valid"] is expected_is_valid and result["reason_for_rejection"] == expected_reason,
              f"the {language} library gave ({result['is_valid']}, {result['reason_for_rejection']!r}) for the case {case['name']!r}; expected ({expected_is_valid}, {expected_reason!r})")
  return {"cases": [case["name"] for case in cases], "verdicts_expected_from_both_libraries": [list(verdict) for verdict in VERDICTS_THAT_THE_CASES_MUST_GIVE]}


def run_check_5_both_libraries_accept_and_refuse_for_the_right_reason(evidence: Dict[str, Any]) -> None:
  print("[5/6] the Python and the JavaScript verifier accept both presentations and refuse a replay, another challenge, a changed nickname, another origin and the ordinary recipe")
  for index, (name, _record_bytes, record) in enumerate(get_the_records()):
    facts = check_that_both_libraries_give_the_expected_verdicts_or_raise(record, f"c6_7_record_{index}")
    evidence["records_checked"][index].update({"verifier_facts": facts})
    print(f"      {name}: both libraries gave the expected verdict for all {len(facts['cases'])} cases")
  print("      PASS")


# ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
# the negative controls

def make_a_text_that_looks_like_a_private_key_block() -> str:
  """Assembled from pieces so that this source file contains no complete match of the secret rules."""
  return "-----BEGIN " + "EC PRIVATE" + " KEY-----\nMHcCAQEEIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAoAoGCCqGSM49\n-----END " + "EC PRIVATE" + " KEY-----"


def make_a_text_that_looks_like_a_github_token() -> str:
  return "gh" + "p_" + "A" * 36


def reencode_a_record(record: Dict[str, Any]) -> bytes:
  return (json.dumps(record, indent=1, sort_keys=True) + "\n").encode("utf-8")


def flip_the_last_bit_of_a_hexadecimal_text(text: str) -> str:
  return text[:-1] + format(int(text[-1], 16) ^ 1, "x")


def change_the_base64url_text_of_a_coordinate(text: str) -> str:
  """Another valid-looking 43-character text (the last character changed to another one that has the same alphabet)."""
  return text[:-1] + ("A" if text[-1] != "A" else "B")


def run_the_planted_damage_controls_on_checks_1_to_3_and_the_statement(real_record: Dict[str, Any], real_record_bytes: bytes, record_file_name: str) -> int:
  """Each damaged copy of a real record must be refused by the check that is named; the real record is accepted by every one of those checks (the other checks of the gate show that)."""
  number_of_controls = 0

  def damaged_copy() -> Dict[str, Any]:
    return copy.deepcopy(real_record)

  def refused_by_check_1(description: str, damaged: Dict[str, Any], text_that_the_refusal_must_contain: str = "") -> None:
    nonlocal number_of_controls
    message = expect_a_refusal(description, lambda: check_that_a_record_is_well_formed_and_holds_nothing_secret_or_raise(record_file_name, reencode_a_record(damaged)))
    require(text_that_the_refusal_must_contain in message, f"control '{description}' was refused for another reason than the planted one: {message[:200]!r} (expected to contain {text_that_the_refusal_must_contain!r})")
    number_of_controls += 1

  def refused_by_check_2(description: str, damaged: Dict[str, Any], text_that_the_refusal_must_contain: str = "") -> None:
    nonlocal number_of_controls
    message = expect_a_refusal(description, lambda: check_the_key_the_digest_and_the_signature_of_a_record_or_raise(damaged))
    require(text_that_the_refusal_must_contain in message, f"control '{description}' was refused for another reason than the planted one: {message[:200]!r} (expected to contain {text_that_the_refusal_must_contain!r})")
    number_of_controls += 1

  def refused_by_check_3(description: str, damaged: Dict[str, Any], text_that_the_refusal_must_contain: str = "") -> None:
    nonlocal number_of_controls
    message = expect_a_refusal(description, lambda: check_the_list_of_a_record_binds_the_device_key_and_no_other_key_or_raise(damaged))
    require(text_that_the_refusal_must_contain in message, f"control '{description}' was refused for another reason than the planted one: {message[:200]!r} (expected to contain {text_that_the_refusal_must_contain!r})")
    number_of_controls += 1

  # ---- check 1: the form of the record, the device, and secrets
  damaged = damaged_copy()
  damaged["device"]["the_key_was_deleted_from_the_device_after_signing"] = False
  refused_by_check_1("the record says that the key was not deleted", damaged, "deleted")
  damaged = damaged_copy()
  damaged["device"]["properties_that_windows_reports_about_the_key_when_it_signed"]["export_policy_flags"] = 1
  refused_by_check_1("the key could be exported (export policy 1)", damaged, "export policy")
  damaged = damaged_copy()
  damaged["device"]["properties_that_windows_reports_about_the_key_when_it_signed"]["implementation_type_flags_of_the_key_or_of_its_provider_include_hardware"] = False
  refused_by_check_1("the operating system does not report a hardware implementation", damaged, "hardware implementation")
  damaged = damaged_copy()
  damaged["device"]["kind"] = "a_device_kind_that_this_gate_has_no_expectations_for"
  refused_by_check_1("an unknown device kind", damaged, "no typed expectations")
  damaged = damaged_copy()
  damaged["what_the_record_does_and_does_not_show"] = "SHOWS everything."
  refused_by_check_1("the record does not say what it does not show", damaged, "does NOT show")
  damaged = damaged_copy()
  damaged["presentations"] = damaged["presentations"][:1]
  refused_by_check_1("one presentation only", damaged, "one presentation made by each library")
  damaged = damaged_copy()
  damaged["presentations"][1]["digests_that_the_prover_asked_the_signer_to_sign_hexadecimal"] = ["00" * 32]
  refused_by_check_1("a prover asked its signer for another digest", damaged, "exactly the recorded digest")
  damaged = damaged_copy()
  damaged["public_json_web_key"]["d"] = "A" * 43
  refused_by_check_1("a private member 'd' in the public key", damaged, "suggests a secret")
  damaged = damaged_copy()
  damaged["private_scalar_decimal"] = "5"
  refused_by_check_1("a member named private_scalar_decimal", damaged, "does not have exactly the members")
  damaged = damaged_copy()
  damaged["device"]["seed_text"] = "x"
  refused_by_check_1("a member named seed_text inside the device", damaged, "suggests a secret")
  damaged = damaged_copy()
  damaged["test_data_warning"] = damaged["test_data_warning"] + " " + make_a_text_that_looks_like_a_private_key_block()
  refused_by_check_1("a private key block inside a text", damaged, "secret rules")
  damaged = damaged_copy()
  damaged["test_data_warning"] = damaged["test_data_warning"] + " " + make_a_text_that_looks_like_a_github_token()
  refused_by_check_1("a token prefix inside a text", damaged, "secret rules")
  damaged = damaged_copy()
  damaged["verification_key_sha256_hexadecimal"] = flip_the_last_bit_of_a_hexadecimal_text(damaged["verification_key_sha256_hexadecimal"])
  refused_by_check_1("another verification key hash", damaged, "verification key")
  damaged = damaged_copy()
  damaged["world"]["rule_for_the_keys_of_all_the_other_members"] = "member i holds the point whose private key is i"
  refused_by_check_1("another rule for the keys of the other members", damaged, "rule for the keys")
  refusal_of_a_member_name_twice = expect_a_refusal("a member name twice", lambda: check_that_a_record_is_well_formed_and_holds_nothing_secret_or_raise(
    record_file_name, real_record_bytes.replace(b'"hardware_key_type_name": "p256"', b'"hardware_key_type_name": "p256", "hardware_key_type_name": "p256"', 1)))
  require("same member name twice" in refusal_of_a_member_name_twice, f"control 'a member name twice' was refused for another reason: {refusal_of_a_member_name_twice[:200]!r}")
  number_of_controls += 1

  # ---- check 2: the key, the digest and the signature
  damaged = damaged_copy()
  damaged["public_json_web_key"]["x"] = change_the_base64url_text_of_a_coordinate(damaged["public_json_web_key"]["x"])
  refused_by_check_2("a key that is not on the curve (x changed)", damaged, "not a point of the curve")
  damaged = damaged_copy()
  damaged["signature_r_then_s_hexadecimal"] = flip_the_last_bit_of_a_hexadecimal_text(damaged["signature_r_then_s_hexadecimal"])
  refused_by_check_2("a signature with one bit changed", damaged, "not valid for this gate's own textbook ECDSA")
  damaged = damaged_copy()
  damaged["signed_message_digest_hexadecimal"] = flip_the_last_bit_of_a_hexadecimal_text(damaged["signed_message_digest_hexadecimal"])
  refused_by_check_2("a digest with one bit changed", damaged, "recorded digest is not the SHA-256")
  damaged = damaged_copy()
  other_challenge_integer = int(damaged["challenge_wire_text"], 16) + 1
  damaged["challenge_wire_text"], damaged["challenge_decimal"] = encode_field_element_as_wire_text(other_challenge_integer), str(other_challenge_integer)
  refused_by_check_2("another challenge with the recorded digest", damaged, "recorded digest is not the SHA-256")
  damaged = damaged_copy()
  damaged["challenge_decimal"] = str(int(damaged["challenge_decimal"]) + 1)
  refused_by_check_2("a decimal challenge that is not the wire challenge", damaged, "decimal challenge")
  damaged = damaged_copy()
  damaged["signature_r_then_s_hexadecimal"] = damaged["signature_r_then_s_hexadecimal"][:-2]
  refused_by_check_2("a signature of 63 octets", damaged, "64 octets")
  # the three signature verifiers one by one: each must refuse the changed signature BY ITSELF (so that a gate that skipped one of them would show here)
  point_x, point_y = read_the_public_key_of_a_record_with_the_gates_own_decoding_or_raise(real_record)
  digest = bytes.fromhex(real_record["signed_message_digest_hexadecimal"])
  changed_signature = bytes.fromhex(flip_the_last_bit_of_a_hexadecimal_text(real_record["signature_r_then_s_hexadecimal"]))
  require(not verify_an_ecdsa_p256_signature_with_the_textbook_algorithm(point_x, point_y, digest, int.from_bytes(changed_signature[:32], "big"), int.from_bytes(changed_signature[32:], "big")),
          "negative control failed: the textbook ECDSA of this gate accepts a changed signature")
  try:
    ec.EllipticCurvePublicNumbers(point_x, point_y, ec.SECP256R1()).public_key().verify(
      encode_dss_signature(int.from_bytes(changed_signature[:32], "big"), int.from_bytes(changed_signature[32:], "big")), digest, ec.ECDSA(Prehashed(hashes.SHA256())))
    raise AssertionError("negative control failed: OpenSSL accepts a changed signature")
  except InvalidSignature:
    pass
  key = read_a_hardware_public_key_from_a_json_web_key_or_refuse(real_record["public_json_web_key"], NAME_OF_THE_HARDWARE_KEY_TYPE)
  require(verify_a_hardware_signature_over_the_challenge_digest(key, digest, changed_signature) is False, "negative control failed: the library accepts a changed signature")
  print("      a changed signature is refused by the textbook ECDSA, by OpenSSL and by the library, each by itself")
  number_of_controls += 1

  # ---- check 3: the list
  damaged = damaged_copy()
  other_key = make_a_p256_hardware_public_key_or_refuse(*derive_the_point_of_a_member_whose_private_key_nobody_knows(7))
  damaged["public_json_web_key"] = encode_a_hardware_public_key_as_a_json_web_key(other_key)
  refused_by_check_3("another key in member 0 than the key that the list binds", damaged, "positions [0]")
  real_leaves = [int(text, 16) for text in read_strict_json_text(real_record["world"]["published_list_text"], "the published list of the real record")["entries"]]
  world_of_the_record = real_record["world"]
  # a member whose private key IS known (the scalar 7): its leaf is made properly AND the tree and the signed root are made again and signed by the publisher of the world, so that nothing but the rule
  # of check 3 (the key of every other member comes out of the typed rule) can find it
  damaged = damaged_copy()
  known_private_key = ec.derive_private_key(7, ec.SECP256R1()).public_key().public_numbers()
  leaves_with_a_known_key = list(real_leaves)
  leaves_with_a_known_key[1] = compute_the_hardware_bound_list_leaf(
    get_the_entries_of_the_members_of_the_world()[1], compute_the_hardware_key_hash_of_a_key(make_a_p256_hardware_public_key_or_refuse(known_private_key.x, known_private_key.y)))
  list_with_a_known_key = PublishedList(world_of_the_record["list_name"], world_of_the_record["list_version"], leaves_with_a_known_key)
  damaged["world"]["published_list_text"] = render_published_list_text(list_with_a_known_key)
  damaged["world"]["signed_root_record"] = create_signed_root_record(
    phase_two_test_world_builder.derive_test_publisher_signing_seed_hexadecimal(NAME_OF_THE_WORLD_OF_THE_RECORDS), world_of_the_record["list_name"], world_of_the_record["list_version"],
    list_with_a_known_key.number_of_live_entries, world_of_the_record["signed_root_record"]["issued_at"], world_of_the_record["tree_depth"], list_with_a_known_key.build_merkle_tree(world_of_the_record["tree_depth"]).root)
  require(damaged["world"]["signed_root_record"]["publisher_public_key"] == world_of_the_record["trusted_publisher_public_key_hexadecimal"], "the control cannot sign as the publisher of the world: the keys differ")
  refused_by_check_3("a member whose private key is known (tree and signed root made again and signed)", damaged, "positions [1]")
  damaged = damaged_copy()
  damaged["world"]["signed_root_record"]["root"] = encode_field_element_as_wire_text((int(damaged["world"]["signed_root_record"]["root"], 16) + 1) % (1 << 250))
  refused_by_check_3("a changed root in the signed root record", damaged, "root of the signed root record")
  damaged = damaged_copy()
  damaged["world"]["signed_root_record"]["signature"] = flip_the_last_bit_of_a_hexadecimal_text(damaged["world"]["signed_root_record"]["signature"])
  refused_by_check_3("a changed signature of the signed root record", damaged, "signed root record is not valid")
  damaged = damaged_copy()
  damaged["presentations"][0]["presentation"]["list_root"] = encode_field_element_as_wire_text((int(damaged["presentations"][0]["presentation"]["list_root"], 16) + 1) % (1 << 250))
  refused_by_check_3("a presentation for another root", damaged, "not for the root of this list")
  damaged = damaged_copy()
  damaged["world"]["published_list_text"] = render_published_list_text(PublishedList(world_of_the_record["list_name"], world_of_the_record["list_version"], real_leaves[:-1]))
  refused_by_check_3("a list that lost its last entry", damaged, "99 entries")
  return number_of_controls


def run_the_planted_damage_controls_on_the_statement_of_the_proofs(real_record: Dict[str, Any]) -> int:
  """The independent statement refuses a presentation whose challenge, nickname, list root or scope was changed (the proof is the real one), and a proof of another presentation."""
  number_of_controls = 0
  presentation = real_record["presentations"][0]["presentation"]
  challenge = real_record["challenge_wire_text"]
  honest_signals = work_out_the_nine_public_signals_of_a_presentation(presentation, challenge)
  require(verify_a_proof_with_snarkjs_for_the_public_signals(presentation["proof"], honest_signals, "c6_7_control_honest"), "the honest statement is refused by snarkjs (the control needs it to be accepted)")
  for description, changed_signals in (
      ("another challenge", work_out_the_nine_public_signals_of_a_presentation(presentation, encode_field_element_as_wire_text(int(challenge, 16) + 1))),
      ("another nickname", [honest_signals[0], str(int(honest_signals[1]) + 1)] + honest_signals[2:]),
      ("another list root", [str(int(honest_signals[0]) + 1)] + honest_signals[1:]),
      ("another scope", honest_signals[:2] + [str(int(honest_signals[2]) + 1)] + honest_signals[3:]),
      ("one digest limb changed", honest_signals[:3] + [str(int(honest_signals[3]) + 1)] + honest_signals[4:])):
    require(verify_a_proof_with_snarkjs_for_the_public_signals(presentation["proof"], changed_signals, "c6_7_control_" + description.replace(" ", "_")) is False,
            f"negative control failed: snarkjs accepts the proof for {description}")
    print(f"      the independent statement refuses the proof for {description}")
    number_of_controls += 1
  return number_of_controls


def run_check_6_negative_controls(evidence: Dict[str, Any]) -> None:
  print("[6/6] negative controls: planted damage to a record is refused by the check that must refuse it")
  records = get_the_records()
  name, record_bytes, record = records[0]
  evidence["negative_controls"] = {"record_damaged": name}
  number_of_controls = run_the_planted_damage_controls_on_checks_1_to_3_and_the_statement(record, record_bytes, name)
  number_of_controls += run_the_planted_damage_controls_on_the_statement_of_the_proofs(record)
  evidence["negative_controls"]["number_of_planted_damages_refused"] = number_of_controls
  print(f"      {number_of_controls} planted damages were refused, each for the planted reason")
  print("      PASS")


NUMBER_OF_CHECKS = 6
# The checks in order, as the mutation meta-test runs them (each is called with the evidence dictionary only).
CHECKS = [
  ("the records are well formed and hold nothing secret", run_check_1_the_records_are_well_formed_and_hold_nothing_secret),
  ("the device key, the digest and the signature", run_check_2_the_key_the_digest_and_the_signature),
  ("the list binds the device key and no other key", run_check_3_the_list_binds_the_device_key_and_no_other_key),
  ("the statement of the proofs", run_check_4_the_statement_of_the_proofs),
  ("both libraries accept and refuse for the right reason", run_check_5_both_libraries_accept_and_refuse_for_the_right_reason),
  ("negative controls", run_check_6_negative_controls)]
if len(CHECKS) != NUMBER_OF_CHECKS:
  raise AssertionError("NUMBER_OF_CHECKS must be the number of checks in CHECKS")


def main() -> None:
  started_at = time.monotonic()
  print("=== Phase 6 gate C6.7: LEVEL B WITH A REAL HARDWARE KEY, THE FROZEN RECORDS CHECKED AGAIN OFFLINE ===")
  evidence: Dict[str, Any] = {"written_by_gate": Path(__file__).name}
  for _description, check in CHECKS:
    check(evidence)
  evidence["gate_seconds"] = round(time.monotonic() - started_at, 1)
  toolchain.write_evidence_json("phase_c6_7_level_b_hardware_key_records_checked_offline", evidence)
  print()
  print(f"=== ALL PHASE 6 LEVEL B HARDWARE KEY RECORD (C6.7) CHECKS PASS === ({evidence['gate_seconds']} s)")


if __name__ == "__main__":
  main()
