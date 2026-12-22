"""Phase 6 gate C6.7 LEVEL B WITH A REAL HARDWARE KEY: THE FROZEN RECORDS OF DEVICES, CHECKED AGAIN OFFLINE (contract row RC-24; DECISIONS F55, F56).

WHAT THIS GATE IS AND IS NOT. The device is not here when the gate runs, and a P-256 proof takes four minutes, so the gate does not sign and does not prove. A person (or an agent) with the device ran
tools/make_the_frozen_record_of_a_level_b_proof_signed_by_a_hardware_key_on_another_machine.py once per device; it froze a RECORD under evidence/level_b_hardware_key_records/ of public data only:
the public key, the challenge, the digest that the device signed, the signature, a list of 100 members in which the device key is member 0, the signed root of that list and two real presentations (one made
by each library from the device's signature). This gate checks every part of such a record again, with oracles that are not the library under test, and refuses a record that has been damaged.

RUN PRECONDITIONS: the project virtualenv (cryptography), Node with the project's node_modules (the JavaScript verifier and snarkjs), the verification key of the P-256 Level B parameters (parameters/
r1-level-b-p256-hardware-key/verification_key.json), and the record files tpm_of_the_rog_laptop.json and yubikey_in_piv_slot_9a_of_the_machine_cdc.json (a record of every other device kind that is
present in the directory is checked in the same way once the gate has typed expectations for that kind; a kind without typed expectations is refused).

WHAT THE RECORD CAN SHOW AND WHAT IT CANNOT (the record says so itself and check 1 requires that it does): it shows that the public key is a valid P-256 point; that the signature is a valid ECDSA
signature by that key over the digest of the Level B message of the recorded challenge; that the entry at member 0 of the signed list is bound to that key; and, because EVERY OTHER member of the list
holds a key whose private key nobody knows (a point derived from public text by try-and-increment), that no valid proof for this list can exist unless the device key signed the challenge (if ECDSA and
Groth16 are sound): the proof is itself evidence of the device's signature. It does NOT show that the private key was inside a TPM or a YubiKey. For a TPM record that rests on the transcript of the session
on the device's machine and on what the operating system reports (the provider name, the export policy, a hardware flag): it is not an attestation that a third party could verify. For a YubiKey record
(DECISIONS F76) the key is ATTESTED: the YubiKey itself made the attestation certificate of PIV slot 9a, which is signed by the attestation key of the device, whose certificate is signed by the Yubico PIV
root; check 2 verifies that chain with this gate's own DER reader and textbook RSA (and with the `cryptography` package) up to the Yubico root certificate whose SHA-256 this gate pins (the root is trusted on
first use; the record says so), and requires that the attested key is the key of the record. What that still does not show: that THIS signature was made inside the device (Yubico's design says that a key
generated there cannot be copied out of it), and that the key is the key of a 1id identity (it is not: the YubiKey was not enrolled to an identity).

Components under test: the frozen records, and through them the public key reader, the digest and signature functions of Level B, the list leaf and key hash functions, the signed root verification, the
Python and the JavaScript verifiers of Level B and the Groth16 proofs.

Independent oracles: (a) hashlib for the digest (the prefix text from spec/protocol_conventions.json); (b) three signature verifiers: this gate's own textbook ECDSA over P-256 (typed constants of FIPS 186-4,
which the gate checks against themselves and against the `cryptography` package), the `cryptography` package (OpenSSL), and the library; (c) `snarkjs groth16 verify` (a program that is neither of our libraries)
with the nine public signals that this gate works out ITSELF from the presentation, the specification and hashlib; (d) the keys of the other members of the list are rederived HERE by the rule that the
record states, typed again in this gate; the secrets of the members are derived from the public seed text of the world by the project's test world builder; (e) the secret rules are the release tool's one list.

Checks (all GATED):
  1. every record is well formed: strict JSON, the exact members, the recipe and parameter directory of the P-256 Level B recipe, the SHA-256 of the verification key, labelled test data, says in words what it
     does NOT show, names a device kind for which this gate has typed expectations (a TPM record: provider, algorithm, export policy 0, a hardware flag, key length 256 when it signed, says that the key was
     created by the session and deleted afterwards; a YubiKey record: slot 9a, says that the key already existed, stays in the device and is NOT enrolled to a 1id identity, says so in words, and states
     what signed: the 1id helper program, or, with a stated reason, the PIV command sent by opensc-tool, exactly as typed here), has two presentations (one made by each library) and holds no secret: no
     member name that suggests one (private, secret, seed, pin, password, token, d), no token prefix, no private key block.
  2. the key, the digest and the signature: the public key is a valid P-256 point (own arithmetic) and is a JSON Web Key without private member; the digest is the SHA-256 of the signed message of the challenge
     (hashlib, and equal to the library's); the signature is 64 octets r then s and is valid for THREE verifiers (own, OpenSSL, the library). For a YubiKey record also: the key is attested (the three
     certificates are read with this gate's own DER reader; each signature is checked with this gate's own textbook RSA and with the `cryptography` package; the root is the pinned one; the leaf holds exactly the
     key of the record; the facts that the record states are the ones in the certificate; the certificates were valid when the device signed) and the signature as the signer returned it (DER) is the
     recorded r and s.
  3. the list: all 100 leaves are rederived (the entry of each member from the public seed text, the key of member 0 = the device key, the key of every other member by the rule typed here) and equal the
     leaves of the published list; the root of the tree equals the root of the signed root record and of both presentations; the signed root record verifies against the record's publisher key.
  4. the statement of each proof, independently: `snarkjs groth16 verify` accepts both proofs for the nine public signals worked out here; the nickname is the scoped nickname of member 0; the two proofs
     are different proofs of the same statement.
  5. both libraries: the Python and the JavaScript verifier accept both presentations and refuse a replay, another expected challenge, a changed nickname, another origin of the verifier and a presentation
     that names the ordinary recipe R1, each for the right reason (the reason codes are typed here from spec/error_codes.json and from the vectors of gate C6.6, not taken from either library).
  6. negative controls: planted damage to a record (a key off the curve, a changed signature, another challenge, another digest, a private member, a secret-looking text, a key that was not deleted, an
     exportable key, another key in member 0, a member with a key whose private key is known, a changed root, a changed public signal, an unknown device kind) is refused by the check that must refuse it;
     and, for the YubiKey record, damage to the attestation (a changed signature in a certificate, a certificate in the wrong place, a chain forged with a root of the forger's own that has the right
     names and an attested key that is the record's key, a changed stated fact, another key in the record, a signing time outside the validity, a signer's signature that is not the recorded one, a
     record that says that the key is an identity's key); the real records pass.

The checks are listed in CHECKS, which is how the mutation meta-test (tools/mutation_checks_of_the_phase_6_gates.py) runs them against private copies of the libraries with one planted defect each.

Artifact: evidence/phase_c6_7_level_b_hardware_key_records_checked_offline.json
Approximate runtime: see the measured seconds in the artifact.
"""
import atexit
import base64
import calendar
import copy
import datetime
import hashlib
import json
import re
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
from cryptography import x509  # noqa: E402  (the second oracle of the attestation chain of a YubiKey record, and the maker of the forged chain of a negative control)
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa  # noqa: E402
from cryptography.x509.oid import NameOID  # noqa: E402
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
NAMES_OF_THE_RECORD_FILES_THAT_MUST_EXIST = ("tpm_of_the_rog_laptop.json", "yubikey_in_piv_slot_9a_of_the_machine_cdc.json")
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
# what this gate expects of each kind of device (typed here from DECISIONS F56 and from the measurements on the machine `rog`; the YubiKey kind from DECISIONS F76); a kind that is not here is refused
NAME_OF_THE_DEVICE_KIND_OF_THE_WINDOWS_TPM = "windows_tpm_platform_crypto_provider"
NAME_OF_THE_DEVICE_KIND_OF_A_YUBIKEY = "yubikey_piv_slot_9a_with_a_yubico_attestation_chain"
EXPECTATIONS_OF_THE_DEVICE_KINDS: Dict[str, Dict[str, Any]] = {
  NAME_OF_THE_DEVICE_KIND_OF_THE_WINDOWS_TPM: {"provider_name": "Microsoft Platform Crypto Provider", "algorithm_name": "ECDSA", "export_policy_flags": 0, "key_length_in_bits_when_it_signed": 256},
  NAME_OF_THE_DEVICE_KIND_OF_A_YUBIKEY: {"piv_slot": "9a"}}
# the attestation of a YubiKey (DECISIONS F76); the names and the encodings are those of https://developers.yubico.com/PIV/Introduction/PIV_attestation.html (read on 2026-12-19)
SHA256_OF_THE_DER_FORM_OF_THE_YUBICO_PIV_ROOT_CERTIFICATE_SERIAL_263751 = "63ece914e54dd87915f34033c85af4c0696ba1512f8add66ced738331207b546"
COMMON_NAME_OF_THE_YUBICO_PIV_ROOT_CERTIFICATE = "Yubico PIV Root CA Serial 263751"
COMMON_NAME_OF_THE_ATTESTATION_INTERMEDIATE_CERTIFICATE_OF_A_YUBIKEY = "Yubico PIV Attestation"
COMMON_NAME_OF_THE_ATTESTATION_CERTIFICATE_OF_PIV_SLOT_9A = "YubiKey PIV Attestation 9a"
OBJECT_IDENTIFIER_TEXT_OF_THE_COMMON_NAME_ATTRIBUTE = "2.5.4.3"
OBJECT_IDENTIFIER_TEXT_OF_SHA256_WITH_RSA_ENCRYPTION = "1.2.840.113549.1.1.11"
OBJECT_IDENTIFIER_TEXT_OF_AN_RSA_PUBLIC_KEY = "1.2.840.113549.1.1.1"
OBJECT_IDENTIFIER_TEXT_OF_AN_ELLIPTIC_CURVE_PUBLIC_KEY = "1.2.840.10045.2.1"
OBJECT_IDENTIFIER_TEXT_OF_THE_CURVE_P256 = "1.2.840.10045.3.1.7"
OBJECT_IDENTIFIER_TEXT_OF_THE_YUBICO_EXTENSION_FIRMWARE_VERSION = "1.3.6.1.4.1.41482.3.3"
OBJECT_IDENTIFIER_TEXT_OF_THE_YUBICO_EXTENSION_SERIAL_NUMBER = "1.3.6.1.4.1.41482.3.7"
OBJECT_IDENTIFIER_TEXT_OF_THE_YUBICO_EXTENSION_PIN_POLICY_AND_TOUCH_POLICY = "1.3.6.1.4.1.41482.3.8"
OBJECT_IDENTIFIER_TEXT_OF_THE_YUBICO_EXTENSION_FORM_FACTOR = "1.3.6.1.4.1.41482.3.9"
NAMES_OF_THE_PIN_POLICIES_BY_THE_OCTET_THAT_YUBICO_DOCUMENTS = {1: "never", 2: "once per session", 3: "always"}
NAMES_OF_THE_TOUCH_POLICIES_BY_THE_OCTET_THAT_YUBICO_DOCUMENTS = {1: "never", 2: "always", 3: "cached for 15 seconds"}
NAMES_OF_THE_FORM_FACTORS_BY_THE_OCTET_THAT_YUBICO_DOCUMENTS = {
  1: "USB-A keychain", 2: "USB-A nano", 3: "USB-C keychain", 4: "USB-C nano", 5: "Lightning and USB-C", 0x81: "USB-A keychain (FIPS)", 0x82: "USB-A nano (FIPS)", 0x83: "USB-C keychain (FIPS)",
  0x84: "USB-C nano (FIPS)", 0x85: "Lightning and USB-C (FIPS)"}
# the commands that the read-only attestation session sent (SELECT the PIV application, ATTEST slot 9a, GET DATA of the PIV object 5FFF01), each answered with status 9000
HEXADECIMAL_TEXTS_OF_THE_COMMANDS_OF_THE_ATTESTATION_SESSION_IN_ORDER = ("00A4040009A0000003080000100000", "00F99A0000", "00CB3FFF055C035FFF0100")
# GENERAL AUTHENTICATE (INS 0x87), algorithm 0x11 (ECC P-256), key reference 0x9A, data 7C 24 { 82 00, 81 20 <digest> }, Le 00 (NIST SP 800-73-4)
HEXADECIMAL_OF_THE_COMMAND_THAT_ASKS_SLOT_9A_TO_SIGN_A_32_OCTET_DIGEST_BEFORE_THE_DIGEST = "0087119A267C2482008120"
NAMES_OF_THE_SIGNER_KINDS_OF_A_YUBIKEY_RECORD = ("one_id_helper_program", "piv_general_authenticate_command_sent_by_opensc_tool")
TEXT_THAT_A_YUBIKEY_RECORD_MUST_CONTAIN_TO_SAY_THAT_THE_KEY_IS_NOT_AN_IDENTITYS_KEY = "that the key is the key of a 1id identity"
# the DigestInfo header of a SHA-256 hash in a PKCS#1 v1.5 signature (RFC 8017, 9.2, note 1)
OCTETS_OF_THE_DIGEST_INFO_HEADER_OF_SHA256 = bytes.fromhex("3031300d060960864801650304020105000420")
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
# the attestation chain of a YubiKey record (DECISIONS F76): this gate's own DER reader and textbook RSA (an oracle that is neither the library nor the `cryptography` package), then the
# `cryptography` package as the second oracle

def read_one_der_element_or_raise(octets: bytes, position: int) -> Tuple[int, bytes, int]:
  """(tag, content, position after the element) of the DER element at `position`: tags of one octet and definite lengths of one to three octets, which is all that a certificate uses."""
  require(position + 2 <= len(octets), "a DER element is cut off")
  tag = octets[position]
  require(tag & 0x1F != 0x1F, "a DER element has a tag of several octets, which a certificate does not use")
  first_length_octet = octets[position + 1]
  if first_length_octet < 0x80:
    length, content_start = first_length_octet, position + 2
  else:
    number_of_length_octets = first_length_octet & 0x7F
    require(1 <= number_of_length_octets <= 3 and position + 2 + number_of_length_octets <= len(octets), "a DER length has a form that a certificate does not use")
    length = int.from_bytes(octets[position + 2: position + 2 + number_of_length_octets], "big")
    content_start = position + 2 + number_of_length_octets
  require(content_start + length <= len(octets), "a DER element is longer than the octets that hold it")
  return tag, octets[content_start: content_start + length], content_start + length


def split_the_content_of_a_der_element_into_its_elements(content: bytes) -> List[Tuple[int, bytes, bytes]]:
  """(tag, content, the whole element including its header) of every element that the content consists of."""
  elements: List[Tuple[int, bytes, bytes]] = []
  position = 0
  while position < len(content):
    tag, element_content, end_position = read_one_der_element_or_raise(content, position)
    elements.append((tag, element_content, content[position:end_position]))
    position = end_position
  return elements


def decode_a_der_object_identifier_into_text(content: bytes) -> str:
  require(len(content) >= 1 and content[-1] & 0x80 == 0, "an object identifier is empty or cut off")
  numbers: List[int] = []
  value = 0
  for octet in content:
    value = (value << 7) | (octet & 0x7F)
    if not octet & 0x80:
      numbers.append(value)
      value = 0
  head = [numbers[0] // 40, numbers[0] % 40] if numbers[0] < 80 else [2, numbers[0] - 80]
  return ".".join(str(number) for number in head + numbers[1:])


def decode_a_der_time_into_unix_seconds(tag: int, content: bytes) -> int:
  """UTCTime (0x17, YYMMDDHHMMSSZ, years 50 to 99 are 19xx) or GeneralizedTime (0x18, YYYYMMDDHHMMSSZ); only the form with seconds and the letter Z."""
  text = content.decode("ascii")
  if tag == 0x17:
    require(len(text) == 13 and text.endswith("Z") and text[:12].isdigit(), "a UTCTime is not YYMMDDHHMMSSZ")
    two_digit_year = int(text[0:2])
    year, rest = (2000 + two_digit_year if two_digit_year < 50 else 1900 + two_digit_year), text[2:12]
  else:
    require(tag == 0x18 and len(text) == 15 and text.endswith("Z") and text[:14].isdigit(), "a time of a certificate is neither a UTCTime nor a GeneralizedTime of the form YYYYMMDDHHMMSSZ")
    year, rest = int(text[0:4]), text[4:14]
  return calendar.timegm((year, int(rest[0:2]), int(rest[2:4]), int(rest[4:6]), int(rest[6:8]), int(rest[8:10])))


def read_the_common_names_of_a_der_name(name_content: bytes) -> List[str]:
  """A Name is a sequence of sets of (object identifier, value) pairs; the values of the common name attribute (2.5.4.3) as texts."""
  common_names: List[str] = []
  for set_tag, set_content, _set_whole in split_the_content_of_a_der_element_into_its_elements(name_content):
    require(set_tag == 0x31, "a name does not consist of sets")
    for pair_tag, pair_content, _pair_whole in split_the_content_of_a_der_element_into_its_elements(set_content):
      require(pair_tag == 0x30, "an attribute of a name is not a sequence")
      pair_parts = split_the_content_of_a_der_element_into_its_elements(pair_content)
      require(len(pair_parts) == 2 and pair_parts[0][0] == 0x06, "an attribute of a name is not an object identifier and a value")
      if decode_a_der_object_identifier_into_text(pair_parts[0][1]) == OBJECT_IDENTIFIER_TEXT_OF_THE_COMMON_NAME_ATTRIBUTE:
        common_names.append(pair_parts[1][1].decode("utf-8"))
  return common_names


def parse_a_certificate_with_the_gates_own_der_reader(certificate_der: bytes) -> Dict[str, Any]:
  """Only what this gate needs of RFC 5280: the part to be signed (whole), the algorithm, the signature, issuer and subject (whole, for comparison), the common names, the validity, the algorithm and the
  bits of the public key, and the extensions (object identifier text to the octets inside the OCTET STRING)."""
  top_tag, top_content, top_end = read_one_der_element_or_raise(certificate_der, 0)
  require(top_tag == 0x30 and top_end == len(certificate_der), "a certificate is not exactly one DER sequence")
  top_parts = split_the_content_of_a_der_element_into_its_elements(top_content)
  require(len(top_parts) == 3 and [part[0] for part in top_parts] == [0x30, 0x30, 0x03], "a certificate does not consist of a sequence to be signed, an algorithm and a bit string")
  signature_bit_string = top_parts[2][1]
  require(len(signature_bit_string) >= 2 and signature_bit_string[0] == 0, "the signature bit string of a certificate has unused bits")
  outer_algorithm = split_the_content_of_a_der_element_into_its_elements(top_parts[1][1])
  require(len(outer_algorithm) >= 1 and outer_algorithm[0][0] == 0x06, "the signature algorithm of a certificate does not start with an object identifier")
  fields = split_the_content_of_a_der_element_into_its_elements(top_parts[0][1])
  index = 1 if fields and fields[0][0] == 0xA0 else 0
  require(len(fields) >= index + 6 and fields[index][0] == 0x02 and all(fields[index + offset][0] == 0x30 for offset in range(1, 6)), "the part to be signed of a certificate does not have the fields of RFC 5280")
  inner_algorithm = split_the_content_of_a_der_element_into_its_elements(fields[index + 1][1])
  require(len(inner_algorithm) >= 1 and inner_algorithm[0][0] == 0x06, "the algorithm inside the part to be signed does not start with an object identifier")
  validity = split_the_content_of_a_der_element_into_its_elements(fields[index + 3][1])
  require(len(validity) == 2, "the validity of a certificate is not two times")
  public_key_info = split_the_content_of_a_der_element_into_its_elements(fields[index + 5][1])
  require(len(public_key_info) == 2 and public_key_info[0][0] == 0x30 and public_key_info[1][0] == 0x03 and public_key_info[1][1][:1] == b"\x00", "the public key info of a certificate is not an algorithm and a bit string without unused bits")
  extensions: Dict[str, bytes] = {}
  for tag, content, _whole in fields[index + 6:]:
    if tag != 0xA3:
      continue
    extension_sequence_tag, extension_sequence_content, _end = read_one_der_element_or_raise(content, 0)
    require(extension_sequence_tag == 0x30, "the extensions of a certificate are not a sequence")
    for extension_tag, extension_content, _extension_whole in split_the_content_of_a_der_element_into_its_elements(extension_sequence_content):
      require(extension_tag == 0x30, "an extension is not a sequence")
      extension_parts = split_the_content_of_a_der_element_into_its_elements(extension_content)
      require(len(extension_parts) >= 2 and extension_parts[0][0] == 0x06 and extension_parts[-1][0] == 0x04, "an extension is not an object identifier, an optional flag and an octet string")
      extension_object_identifier = decode_a_der_object_identifier_into_text(extension_parts[0][1])
      require(extension_object_identifier not in extensions, f"the extension {extension_object_identifier} occurs twice in a certificate")
      extensions[extension_object_identifier] = extension_parts[-1][1]
  return {
    "to_be_signed_der": top_parts[0][2], "signature_algorithm_object_identifier_text": decode_a_der_object_identifier_into_text(outer_algorithm[0][1]),
    "signature_algorithm_object_identifier_text_inside_the_part_to_be_signed": decode_a_der_object_identifier_into_text(inner_algorithm[0][1]), "signature_octets": signature_bit_string[1:],
    "issuer_der": fields[index + 2][2], "subject_der": fields[index + 4][2], "subject_common_names": read_the_common_names_of_a_der_name(fields[index + 4][1]),
    "not_before_unix_seconds": decode_a_der_time_into_unix_seconds(validity[0][0], validity[0][1]), "not_after_unix_seconds": decode_a_der_time_into_unix_seconds(validity[1][0], validity[1][1]),
    "public_key_algorithm_object_identifier_texts": [decode_a_der_object_identifier_into_text(content) for tag, content, _whole in split_the_content_of_a_der_element_into_its_elements(public_key_info[0][1]) if tag == 0x06],
    "public_key_bits": public_key_info[1][1][1:], "extensions_by_object_identifier_text": extensions}


def decode_a_pem_certificate_into_der_or_raise(pem_text: Any, description: str) -> bytes:
  require(isinstance(pem_text, str), f"the {description} is not a text")
  lines = pem_text.strip().splitlines()
  require(len(lines) >= 3 and lines[0] == "-----BEGIN CERTIFICATE-----" and lines[-1] == "-----END CERTIFICATE-----", f"the {description} is not a PEM certificate")
  try:
    return base64.b64decode("".join(lines[1:-1]), validate=True)
  except ValueError:
    raise AssertionError(f"the {description} is not valid base64") from None


def encode_a_certificate_in_der_form_as_pem_text(certificate_der: bytes) -> str:
  body = base64.b64encode(certificate_der).decode("ascii")
  return "-----BEGIN CERTIFICATE-----\n" + "\n".join(body[position: position + 64] for position in range(0, len(body), 64)) + "\n-----END CERTIFICATE-----\n"


def verify_an_rsassa_pkcs1_v1_5_sha256_signature_with_the_textbook_algorithm(modulus: int, public_exponent: int, signed_octets: bytes, signature_octets: bytes) -> bool:
  """RFC 8017, 8.2.2 and 9.2: the signature raised to the public exponent, modulo the modulus, must be 00 01 FF..FF 00 <DigestInfo of SHA-256> <SHA-256 of the signed octets>, at the length of the modulus."""
  modulus_length_in_octets = (modulus.bit_length() + 7) // 8
  if len(signature_octets) != modulus_length_in_octets:
    return False
  signature_integer = int.from_bytes(signature_octets, "big")
  if signature_integer >= modulus:
    return False
  encoded_message = pow(signature_integer, public_exponent, modulus).to_bytes(modulus_length_in_octets, "big")
  suffix = OCTETS_OF_THE_DIGEST_INFO_HEADER_OF_SHA256 + hashlib.sha256(signed_octets).digest()
  expected_message = b"\x00\x01" + b"\xff" * (modulus_length_in_octets - len(suffix) - 3) + b"\x00" + suffix
  return encoded_message == expected_message


def read_the_rsa_public_key_of_a_parsed_certificate_or_raise(parsed_certificate: Dict[str, Any], description: str) -> Tuple[int, int]:
  require(parsed_certificate["public_key_algorithm_object_identifier_texts"][:1] == [OBJECT_IDENTIFIER_TEXT_OF_AN_RSA_PUBLIC_KEY], f"the key of the {description} is not an RSA key")
  tag, content, end_position = read_one_der_element_or_raise(parsed_certificate["public_key_bits"], 0)
  require(tag == 0x30 and end_position == len(parsed_certificate["public_key_bits"]), f"the RSA key of the {description} is not exactly one DER sequence")
  integers = split_the_content_of_a_der_element_into_its_elements(content)
  require(len(integers) == 2 and integers[0][0] == 0x02 and integers[1][0] == 0x02, f"the RSA key of the {description} is not a modulus and an exponent")
  modulus, public_exponent = int.from_bytes(integers[0][1], "big"), int.from_bytes(integers[1][1], "big")
  require(modulus.bit_length() >= 2048 and public_exponent == 65537, f"the RSA key of the {description} is not a key of at least 2048 bits with the public exponent 65537")
  return modulus, public_exponent


def read_the_p256_public_point_of_a_parsed_certificate_or_raise(parsed_certificate: Dict[str, Any]) -> Tuple[int, int]:
  require(parsed_certificate["public_key_algorithm_object_identifier_texts"] == [OBJECT_IDENTIFIER_TEXT_OF_AN_ELLIPTIC_CURVE_PUBLIC_KEY, OBJECT_IDENTIFIER_TEXT_OF_THE_CURVE_P256],
          "the attested key is not an elliptic curve key of the curve P-256")
  bits = parsed_certificate["public_key_bits"]
  require(len(bits) == 65 and bits[0] == 0x04, "the attested key is not an uncompressed P-256 point")
  return int.from_bytes(bits[1:33], "big"), int.from_bytes(bits[33:], "big")


def read_the_facts_that_a_parsed_attestation_certificate_states(parsed_certificate: Dict[str, Any]) -> Dict[str, Any]:
  """Firmware version (three octets), serial number (a DER INTEGER), PIN policy and touch policy (two octets) and form factor (one octet), as Yubico documents them; a missing or malformed one is refused."""
  extensions = parsed_certificate["extensions_by_object_identifier_text"]
  firmware_octets = extensions.get(OBJECT_IDENTIFIER_TEXT_OF_THE_YUBICO_EXTENSION_FIRMWARE_VERSION)
  serial_octets = extensions.get(OBJECT_IDENTIFIER_TEXT_OF_THE_YUBICO_EXTENSION_SERIAL_NUMBER)
  policy_octets = extensions.get(OBJECT_IDENTIFIER_TEXT_OF_THE_YUBICO_EXTENSION_PIN_POLICY_AND_TOUCH_POLICY)
  form_factor_octets = extensions.get(OBJECT_IDENTIFIER_TEXT_OF_THE_YUBICO_EXTENSION_FORM_FACTOR)
  require(firmware_octets is not None and len(firmware_octets) == 3, "the attestation certificate does not state the firmware version as three octets")
  require(serial_octets is not None and len(serial_octets) >= 3 and serial_octets[0] == 0x02 and serial_octets[1] == len(serial_octets) - 2 and not serial_octets[2] & 0x80,
          "the attestation certificate does not state the serial number as a short non-negative DER INTEGER")
  require(policy_octets is not None and len(policy_octets) == 2, "the attestation certificate does not state the PIN policy and the touch policy as two octets")
  require(form_factor_octets is not None and len(form_factor_octets) == 1, "the attestation certificate does not state the form factor as one octet")
  return {
    "firmware_version_text": f"{firmware_octets[0]}.{firmware_octets[1]}.{firmware_octets[2]}", "serial_number": int.from_bytes(serial_octets[2:], "big"),
    "personal_identification_number_policy_code": policy_octets[0],
    "personal_identification_number_policy_text": NAMES_OF_THE_PIN_POLICIES_BY_THE_OCTET_THAT_YUBICO_DOCUMENTS.get(policy_octets[0], "not documented"),
    "touch_policy_code": policy_octets[1], "touch_policy_text": NAMES_OF_THE_TOUCH_POLICIES_BY_THE_OCTET_THAT_YUBICO_DOCUMENTS.get(policy_octets[1], "not documented"),
    "form_factor_code": form_factor_octets[0], "form_factor_text": NAMES_OF_THE_FORM_FACTORS_BY_THE_OCTET_THAT_YUBICO_DOCUMENTS.get(form_factor_octets[0], "not documented")}


NAMES_OF_THE_MEMBERS_OF_THE_ATTESTATION_OF_A_YUBIKEY_RECORD = frozenset({
  "attestation_certificate_of_slot_9a_pem", "attestation_intermediate_certificate_of_the_device_pem", "yubico_piv_root_certificate_pem", "sha256_hexadecimal_of_the_yubico_piv_root_certificate_in_der_form",
  "source_of_the_yubico_piv_root_certificate_text", "facts_that_the_attestation_certificate_states", "read_at_unix_seconds", "commands_sent_to_the_device_and_the_status_words_of_the_answers",
  "readers_listed_by_opensc_tool_text"})
NAMES_OF_THE_MEMBERS_OF_THE_DEVICE_OF_A_YUBIKEY_RECORD = frozenset({
  "kind", "machine_label", "operating_system_text", "piv_slot", "key_was_created_in_the_device_by_the_session", "the_key_stays_in_the_device", "the_key_is_enrolled_to_a_1id_identity", "attestation", "signer",
  "signed_at_unix_seconds"})
NAMES_OF_THE_MEMBERS_OF_THE_SIGNER_OF_A_YUBIKEY_RECORD_BY_SIGNER_KIND = {
  "one_id_helper_program": frozenset({
    "signer_kind", "signature_exactly_as_the_signer_returned_it_hexadecimal", "seconds_the_signer_took", "program_file_name", "sha256_hexadecimal_of_the_program_file", "version_report", "command_shape",
    "route_name", "algorithm_text_in_the_answer", "serial_number_in_the_answer", "sha256_hexadecimal_of_the_device_facing_module_file", "sha256_hexadecimal_of_the_driver_file"}),
  "piv_general_authenticate_command_sent_by_opensc_tool": frozenset({
    "signer_kind", "signature_exactly_as_the_signer_returned_it_hexadecimal", "seconds_the_signer_took", "reason_the_helper_was_not_used", "apdu_hexadecimal_that_asked_slot_9a_to_sign_the_sha256_of_the_message",
    "status_word_hexadecimal_of_that_apdu", "readers_listed_by_opensc_tool_text"})}
TEXT_THAT_A_YUBIKEY_RECORD_MUST_CONTAIN_WHEN_THE_SIGNER_WAS_NOT_THE_ONE_ID_HELPER = "THE SIGNER WAS NOT THE 1ID HELPER PROGRAM"


def check_the_device_member_of_a_yubikey_record_is_well_formed_or_raise(record_file_name: str, record: Dict[str, Any], device: Dict[str, Any], expectations: Dict[str, Any]) -> None:
  """The form of the device member of a YubiKey record and what it must say in words (the certificates themselves are checked by check 2)."""
  require(set(device.keys()) == NAMES_OF_THE_MEMBERS_OF_THE_DEVICE_OF_A_YUBIKEY_RECORD,
          f"{record_file_name}: the device of a YubiKey record does not have exactly its members (difference: {sorted(set(device.keys()) ^ NAMES_OF_THE_MEMBERS_OF_THE_DEVICE_OF_A_YUBIKEY_RECORD)})")
  require(device["piv_slot"] == expectations["piv_slot"], f"{record_file_name}: the PIV slot is not {expectations['piv_slot']}")
  require(device["key_was_created_in_the_device_by_the_session"] is False and device["the_key_stays_in_the_device"] is True,
          f"{record_file_name}: the record does not say that the key already existed in the device (it was not created by the session) and stays in it")
  require(device["the_key_is_enrolled_to_a_1id_identity"] is False and TEXT_THAT_A_YUBIKEY_RECORD_MUST_CONTAIN_TO_SAY_THAT_THE_KEY_IS_NOT_AN_IDENTITYS_KEY in record["what_the_record_does_and_does_not_show"],
          f"{record_file_name}: the record does not say that the key is NOT the key of a 1id identity (it must say so with {TEXT_THAT_A_YUBIKEY_RECORD_MUST_CONTAIN_TO_SAY_THAT_THE_KEY_IS_NOT_AN_IDENTITYS_KEY!r} and the member must be false)")
  require(isinstance(device["signed_at_unix_seconds"], int) and not isinstance(device["signed_at_unix_seconds"], bool), f"{record_file_name}: the signing time is missing")
  attestation = device["attestation"]
  require(isinstance(attestation, dict) and set(attestation.keys()) == NAMES_OF_THE_MEMBERS_OF_THE_ATTESTATION_OF_A_YUBIKEY_RECORD,
          f"{record_file_name}: the attestation of a YubiKey record does not have exactly its members")
  require(isinstance(attestation["source_of_the_yubico_piv_root_certificate_text"], str) and "trusted on first use" in attestation["source_of_the_yubico_piv_root_certificate_text"],
          f"{record_file_name}: the record does not say where the Yubico root certificate came from and that it is trusted on first use")
  commands = attestation["commands_sent_to_the_device_and_the_status_words_of_the_answers"]
  require(isinstance(commands, list) and [entry.get("command_hexadecimal") for entry in commands] == list(HEXADECIMAL_TEXTS_OF_THE_COMMANDS_OF_THE_ATTESTATION_SESSION_IN_ORDER)
          and all(entry.get("status_word_hexadecimal") == "9000" for entry in commands),
          f"{record_file_name}: the attestation session did not send exactly the three read-only commands (SELECT, ATTEST slot 9a, GET DATA 5FFF01), each answered with 9000")
  require(isinstance(attestation["read_at_unix_seconds"], int) and attestation["read_at_unix_seconds"] <= device["signed_at_unix_seconds"], f"{record_file_name}: the attestation was not read before the device signed")
  signer = device["signer"]
  require(isinstance(signer, dict) and signer.get("signer_kind") in NAMES_OF_THE_SIGNER_KINDS_OF_A_YUBIKEY_RECORD, f"{record_file_name}: the signer kind is not one of {NAMES_OF_THE_SIGNER_KINDS_OF_A_YUBIKEY_RECORD}")
  require(set(signer.keys()) == NAMES_OF_THE_MEMBERS_OF_THE_SIGNER_OF_A_YUBIKEY_RECORD_BY_SIGNER_KIND[signer["signer_kind"]], f"{record_file_name}: the signer member does not have exactly the members of its kind")
  digest_by_hashlib = work_out_the_digest_of_a_challenge_with_hashlib(record["challenge_wire_text"])
  if signer["signer_kind"] == "one_id_helper_program":
    require(isinstance(signer["program_file_name"], str) and signer["program_file_name"].startswith("oneid-enroll") and re.fullmatch(r"[0-9a-f]{64}", str(signer["sha256_hexadecimal_of_the_program_file"])) is not None
            and signer["algorithm_text_in_the_answer"] == "ECDSA-SHA256", f"{record_file_name}: the helper signer does not name a oneid-enroll file with its SHA-256 and the algorithm ECDSA-SHA256")
  else:
    require(signer["apdu_hexadecimal_that_asked_slot_9a_to_sign_the_sha256_of_the_message"] == HEXADECIMAL_OF_THE_COMMAND_THAT_ASKS_SLOT_9A_TO_SIGN_A_32_OCTET_DIGEST_BEFORE_THE_DIGEST + digest_by_hashlib.hex().upper() + "00"
            and signer["status_word_hexadecimal_of_that_apdu"] == "9000",
            f"{record_file_name}: the command that the record says was sent to the device is not GENERAL AUTHENTICATE for slot 9a over the digest of the message (worked out here), or its status word is not 9000")
    require(isinstance(signer["reason_the_helper_was_not_used"], str) and signer["reason_the_helper_was_not_used"].strip() != ""
            and TEXT_THAT_A_YUBIKEY_RECORD_MUST_CONTAIN_WHEN_THE_SIGNER_WAS_NOT_THE_ONE_ID_HELPER in record["what_the_record_does_and_does_not_show"],
            f"{record_file_name}: the record does not give the reason why the helper was not used, or does not say in words that the signer was not the 1id helper")


def decode_a_der_ecdsa_signature_into_r_and_s_with_the_gates_own_reader(signature_octets: bytes) -> Tuple[int, int]:
  tag, content, end_position = read_one_der_element_or_raise(signature_octets, 0)
  require(tag == 0x30 and end_position == len(signature_octets), "the signature of the signer is not exactly one DER sequence")
  integers = split_the_content_of_a_der_element_into_its_elements(content)
  require(len(integers) == 2 and all(item[0] == 0x02 and len(item[1]) >= 1 and not item[1][0] & 0x80 for item in integers), "the signature of the signer is not two non-negative DER integers")
  return int.from_bytes(integers[0][1], "big"), int.from_bytes(integers[1][1], "big")


def check_that_the_signature_of_the_signer_is_the_recorded_signature_or_raise(record: Dict[str, Any]) -> Dict[str, Any]:
  """The signer returned an ASN.1 DER signature; the record's r then s must be exactly its two integers (so the record's signature is not a different one than the one that the signer made)."""
  signature_r, signature_s = decode_a_der_ecdsa_signature_into_r_and_s_with_the_gates_own_reader(bytes.fromhex(record["device"]["signer"]["signature_exactly_as_the_signer_returned_it_hexadecimal"]))
  recorded_octets = bytes.fromhex(record["signature_r_then_s_hexadecimal"])
  require(len(recorded_octets) == 64 and (signature_r, signature_s) == (int.from_bytes(recorded_octets[:32], "big"), int.from_bytes(recorded_octets[32:], "big")),
          "the signature that the signer returned does not decode to the recorded signature (r then s)")
  return {"signer_kind": record["device"]["signer"]["signer_kind"], "signature_as_the_signer_returned_it_decodes_to_the_recorded_r_and_s": True}


def check_the_attestation_chain_of_a_yubikey_record_or_raise(record: Dict[str, Any]) -> Dict[str, Any]:
  """The three certificates of the record, with this gate's own DER reader: the root is the pinned Yubico PIV root (SHA-256 of its DER form); names and issuers fit; every signature verifies with this
  gate's own textbook RSA AND with the cryptography package; every certificate was valid when the device signed; the key of the attestation certificate is exactly the key of the record; and the facts
  that the record states are the facts in the certificate."""
  device = record["device"]
  attestation = device["attestation"]
  member_names = ("attestation_certificate_of_slot_9a_pem", "attestation_intermediate_certificate_of_the_device_pem", "yubico_piv_root_certificate_pem")
  descriptions = ("attestation certificate of slot 9a", "intermediate certificate of the device", "Yubico PIV root certificate")
  certificate_ders = [decode_a_pem_certificate_into_der_or_raise(attestation[member_name], description) for member_name, description in zip(member_names, descriptions)]
  leaf, intermediate, root = (parse_a_certificate_with_the_gates_own_der_reader(certificate_der) for certificate_der in certificate_ders)
  hash_of_the_root = hashlib.sha256(certificate_ders[2]).hexdigest()
  require(hash_of_the_root == SHA256_OF_THE_DER_FORM_OF_THE_YUBICO_PIV_ROOT_CERTIFICATE_SERIAL_263751,
          f"the root certificate of the record (SHA-256 {hash_of_the_root}) is not the Yubico PIV root certificate that this gate pins ({SHA256_OF_THE_DER_FORM_OF_THE_YUBICO_PIV_ROOT_CERTIFICATE_SERIAL_263751})")
  require(attestation["sha256_hexadecimal_of_the_yubico_piv_root_certificate_in_der_form"] == hash_of_the_root, "the record's own hash of the root certificate is not the hash of the root certificate in the record")
  require(leaf["subject_common_names"] == [COMMON_NAME_OF_THE_ATTESTATION_CERTIFICATE_OF_PIV_SLOT_9A], "the attestation certificate is not the one that a YubiKey makes for PIV slot 9a (its common name)")
  require(intermediate["subject_common_names"] == [COMMON_NAME_OF_THE_ATTESTATION_INTERMEDIATE_CERTIFICATE_OF_A_YUBIKEY], "the intermediate certificate does not have the common name `Yubico PIV Attestation`")
  require(root["subject_common_names"] == [COMMON_NAME_OF_THE_YUBICO_PIV_ROOT_CERTIFICATE], "the root certificate does not have the common name of the Yubico PIV root")
  require(leaf["issuer_der"] == intermediate["subject_der"], "the issuer of the attestation certificate of slot 9a is not the intermediate certificate of the device")
  require(intermediate["issuer_der"] == root["subject_der"], "the issuer of the intermediate certificate is not the Yubico PIV root certificate")
  require(root["issuer_der"] == root["subject_der"], "the Yubico PIV root certificate is not self-issued")
  links = ((leaf, intermediate, "attestation certificate of slot 9a under the intermediate certificate"), (intermediate, root, "intermediate certificate under the Yubico PIV root certificate"),
           (root, root, "Yubico PIV root certificate under itself"))
  for certificate, issuer, description in links:
    require(certificate["signature_algorithm_object_identifier_text"] == OBJECT_IDENTIFIER_TEXT_OF_SHA256_WITH_RSA_ENCRYPTION
            and certificate["signature_algorithm_object_identifier_text_inside_the_part_to_be_signed"] == OBJECT_IDENTIFIER_TEXT_OF_SHA256_WITH_RSA_ENCRYPTION,
            f"the {description}: the certificate is not signed with sha256WithRSAEncryption")
    modulus, public_exponent = read_the_rsa_public_key_of_a_parsed_certificate_or_raise(issuer, description)
    require(verify_an_rsassa_pkcs1_v1_5_sha256_signature_with_the_textbook_algorithm(modulus, public_exponent, certificate["to_be_signed_der"], certificate["signature_octets"]),
            f"the signature of the {description} does not verify (this gate's own textbook RSA)")
  certificates_of_the_package = [x509.load_der_x509_certificate(certificate_der) for certificate_der in certificate_ders]
  for certificate_of_the_package, issuer_of_the_package, description in zip(certificates_of_the_package, (certificates_of_the_package[1], certificates_of_the_package[2], certificates_of_the_package[2]),
                                                                           (link[2] for link in links)):
    try:
      issuer_of_the_package.public_key().verify(certificate_of_the_package.signature, certificate_of_the_package.tbs_certificate_bytes, padding.PKCS1v15(), certificate_of_the_package.signature_hash_algorithm)
    except InvalidSignature:
      raise AssertionError(f"the signature of the {description} does not verify for OpenSSL (the cryptography package)") from None
  signed_at = device["signed_at_unix_seconds"]
  for certificate, description in zip((leaf, intermediate, root), descriptions):
    require(certificate["not_before_unix_seconds"] <= signed_at <= certificate["not_after_unix_seconds"], f"the {description} was not valid when the device signed")
  record_key_point = read_the_public_key_of_a_record_with_the_gates_own_decoding_or_raise(record)
  require(read_the_p256_public_point_of_a_parsed_certificate_or_raise(leaf) == record_key_point, "the key in the attestation certificate is not the public key of the record")
  facts = read_the_facts_that_a_parsed_attestation_certificate_states(leaf)
  require(attestation["facts_that_the_attestation_certificate_states"] == facts, f"the facts that the record states are not the facts in the attestation certificate (which are {facts})")
  require(facts["serial_number"] > 0, "the serial number in the attestation certificate is not positive")
  if device["signer"]["signer_kind"] == "one_id_helper_program":
    # the helper names the YubiKey that it used (`serial_number` in its answer): it must be the YubiKey that the attestation is of, so that the signature and the attestation are of ONE device
    require(str(device["signer"]["serial_number_in_the_answer"]) == str(facts["serial_number"]),
            "the serial number that the helper reported is not the serial number in the attestation certificate: the helper signed with another YubiKey than the one that was attested")
  return {"facts_that_the_attestation_certificate_states": facts, "sha256_hexadecimal_of_the_pinned_root_certificate": hash_of_the_root,
          "number_of_signatures_verified_by_both_the_textbook_rsa_and_the_package": len(links), "attested_key_equals_the_key_of_the_record": True,
          "all_three_certificates_were_valid_when_the_device_signed": True}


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
  if device["kind"] == NAME_OF_THE_DEVICE_KIND_OF_A_YUBIKEY:
    check_the_device_member_of_a_yubikey_record_is_well_formed_or_raise(record_file_name, record, device, expectations)
  elif device["kind"] == NAME_OF_THE_DEVICE_KIND_OF_THE_WINDOWS_TPM:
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
  else:
    raise AssertionError(f"{record_file_name}: the device kind {device['kind']!r} has typed expectations but no checker in this gate")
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


def check_everything_that_check_2_asks_of_one_record_or_raise(record: Dict[str, Any]) -> Dict[str, Any]:
  """The key, the digest and the signature of any record; for a YubiKey record also the signature of the signer and the attestation chain. Check 2 AND the planted-damage controls of a YubiKey record call
  this one function, so a control meets exactly the code that judges the real record (a control that called an inner function would not notice that the call to it was removed)."""
  facts_of_the_record = {"key_and_signature_facts": check_the_key_the_digest_and_the_signature_of_a_record_or_raise(record)}
  if record["device"]["kind"] == NAME_OF_THE_DEVICE_KIND_OF_A_YUBIKEY:
    facts_of_the_record["signature_of_the_signer_facts"] = check_that_the_signature_of_the_signer_is_the_recorded_signature_or_raise(record)
    facts_of_the_record["attestation_facts"] = check_the_attestation_chain_of_a_yubikey_record_or_raise(record)
  return facts_of_the_record


def run_check_2_the_key_the_digest_and_the_signature(evidence: Dict[str, Any]) -> None:
  print("[2/6] the device key is a P-256 point; the digest and the signature are valid for three independent verifiers")
  check_the_typed_constants_of_p256_or_raise()
  print("      the typed constants of P-256 are consistent and the textbook ECDSA agrees with OpenSSL on a known signature")
  for index, (name, _record_bytes, record) in enumerate(get_the_records()):
    facts_of_the_record = check_everything_that_check_2_asks_of_one_record_or_raise(record)
    evidence["records_checked"][index].update(facts_of_the_record)
    print(f"      {name}: key on the curve; digest = hashlib = library; the signature is valid for the textbook ECDSA, OpenSSL and the library")
    if record["device"]["kind"] == NAME_OF_THE_DEVICE_KIND_OF_A_YUBIKEY:
      attestation_facts = facts_of_the_record["attestation_facts"]
      states = attestation_facts["facts_that_the_attestation_certificate_states"]
      print(f"      {name}: the signature as the signer returned it (DER) is the recorded r and s; the key is ATTESTED: the chain of three certificates verifies (own textbook RSA and OpenSSL) up to the pinned Yubico "
            f"root {attestation_facts['sha256_hexadecimal_of_the_pinned_root_certificate'][:16]}..., all valid when the device signed, the attested key is the key of the record; serial {states['serial_number']}, "
            f"firmware {states['firmware_version_text']}, PIN policy {states['personal_identification_number_policy_text']}, touch policy {states['touch_policy_text']}")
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


def make_a_forged_attestation_chain_for_the_key_of_a_record_with_the_names_of_yubico(
    record: Dict[str, Any], point_of_the_attested_key_when_it_is_not_the_key_of_the_record: Optional[Tuple[int, int]] = None, *,
    common_name_of_the_issuer_that_the_forged_leaf_names: str = COMMON_NAME_OF_THE_ATTESTATION_INTERMEDIATE_CERTIFICATE_OF_A_YUBIKEY,
    common_name_of_the_forged_intermediate_certificate: str = COMMON_NAME_OF_THE_ATTESTATION_INTERMEDIATE_CERTIFICATE_OF_A_YUBIKEY,
    common_name_of_the_issuer_that_the_forged_intermediate_names: str = COMMON_NAME_OF_THE_YUBICO_PIV_ROOT_CERTIFICATE,
    common_name_of_the_issuer_that_the_forged_root_names: str = COMMON_NAME_OF_THE_YUBICO_PIV_ROOT_CERTIFICATE,
    year_in_which_the_validity_of_the_forged_root_ends: int = 2052,
    pin_policy_octet_and_touch_policy_octet_when_they_are_not_those_of_the_record: Optional[Tuple[int, int]] = None) -> Dict[str, str]:
  """What a forger makes who wants to claim that a key is in a YubiKey: a root of his own with the name of the Yubico PIV root, an intermediate named `Yubico PIV Attestation`, and a leaf named
  `YubiKey PIV Attestation 9a` for the record's key (or for another key, when one is given), with the facts of the record in the Yubico extensions. Every signature in this chain is valid; the only thing
  that is not Yubico's is the root. The keyword parameters plant ONE more defect each (a name that does not fit, a root that has expired, other policies), so that a control can show that the check which
  must refuse it does refuse it when the root IS pinned; the forger's two RSA keys are made once, because making them takes a second."""
  point_x, point_y = point_of_the_attested_key_when_it_is_not_the_key_of_the_record or read_the_public_key_of_a_record_with_the_gates_own_decoding_or_raise(record)
  facts = record["device"]["attestation"]["facts_that_the_attestation_certificate_states"]
  serial_octets = facts["serial_number"].to_bytes((facts["serial_number"].bit_length() + 8) // 8, "big")  # one octet more than needed when the top bit is set, so the DER integer stays non-negative
  if "the_two_rsa_keys_of_the_forger" not in STATE_MADE_ONCE_BY_THE_FIRST_CHECK_THAT_NEEDS_IT:
    STATE_MADE_ONCE_BY_THE_FIRST_CHECK_THAT_NEEDS_IT["the_two_rsa_keys_of_the_forger"] = (rsa.generate_private_key(public_exponent=65537, key_size=2048), rsa.generate_private_key(public_exponent=65537, key_size=2048))
  forged_root_private_key, forged_intermediate_private_key = STATE_MADE_ONCE_BY_THE_FIRST_CHECK_THAT_NEEDS_IT["the_two_rsa_keys_of_the_forger"]
  start_of_the_validity = datetime.datetime(2016, 3, 14, tzinfo=datetime.timezone.utc)

  def start_a_certificate(subject_common_name: str, issuer_common_name: str, public_key: Any, serial_number: int, year_in_which_the_validity_ends: int = 2052) -> Any:
    return (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject_common_name)])).issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer_common_name)]))
            .public_key(public_key).serial_number(serial_number).not_valid_before(start_of_the_validity)
            .not_valid_after(datetime.datetime(year_in_which_the_validity_ends, 4, 17, tzinfo=datetime.timezone.utc)))
  forged_root = start_a_certificate(COMMON_NAME_OF_THE_YUBICO_PIV_ROOT_CERTIFICATE, common_name_of_the_issuer_that_the_forged_root_names, forged_root_private_key.public_key(), 263751,
                                    year_in_which_the_validity_of_the_forged_root_ends).sign(forged_root_private_key, hashes.SHA256())
  forged_intermediate = start_a_certificate(common_name_of_the_forged_intermediate_certificate, common_name_of_the_issuer_that_the_forged_intermediate_names,
                                            forged_intermediate_private_key.public_key(), 1).sign(forged_root_private_key, hashes.SHA256())
  leaf_builder = start_a_certificate(COMMON_NAME_OF_THE_ATTESTATION_CERTIFICATE_OF_PIV_SLOT_9A, common_name_of_the_issuer_that_the_forged_leaf_names,
                                     ec.EllipticCurvePublicNumbers(point_x, point_y, ec.SECP256R1()).public_key(), 2)
  policy_octets = pin_policy_octet_and_touch_policy_octet_when_they_are_not_those_of_the_record or (facts["personal_identification_number_policy_code"], facts["touch_policy_code"])
  for object_identifier_text, extension_octets in (
      (OBJECT_IDENTIFIER_TEXT_OF_THE_YUBICO_EXTENSION_FIRMWARE_VERSION, bytes(int(part) for part in facts["firmware_version_text"].split("."))),
      (OBJECT_IDENTIFIER_TEXT_OF_THE_YUBICO_EXTENSION_SERIAL_NUMBER, b"\x02" + bytes([len(serial_octets)]) + serial_octets),
      (OBJECT_IDENTIFIER_TEXT_OF_THE_YUBICO_EXTENSION_PIN_POLICY_AND_TOUCH_POLICY, bytes(policy_octets)),
      (OBJECT_IDENTIFIER_TEXT_OF_THE_YUBICO_EXTENSION_FORM_FACTOR, bytes([facts["form_factor_code"]]))):
    leaf_builder = leaf_builder.add_extension(x509.UnrecognizedExtension(x509.ObjectIdentifier(object_identifier_text), extension_octets), critical=False)
  forged_leaf = leaf_builder.sign(forged_intermediate_private_key, hashes.SHA256())
  return {
    "attestation_certificate_of_slot_9a_pem": forged_leaf.public_bytes(serialization.Encoding.PEM).decode("ascii"),
    "attestation_intermediate_certificate_of_the_device_pem": forged_intermediate.public_bytes(serialization.Encoding.PEM).decode("ascii"),
    "yubico_piv_root_certificate_pem": forged_root.public_bytes(serialization.Encoding.PEM).decode("ascii"),
    "sha256_hexadecimal_of_the_yubico_piv_root_certificate_in_der_form": hashlib.sha256(forged_root.public_bytes(serialization.Encoding.DER)).hexdigest()}


def run_this_with_the_pin_of_the_yubico_root_temporarily_replaced_by(sha256_hexadecimal_of_another_root_certificate: str, action: Any) -> Any:
  """Only the controls use this: the pin is a module constant that the attestation check reads when it runs, and the control that must show that a forged chain is valid in everything but the root pins the
  forger's root for the length of one call. The real pin is put back whatever happens."""
  global SHA256_OF_THE_DER_FORM_OF_THE_YUBICO_PIV_ROOT_CERTIFICATE_SERIAL_263751
  real_pin = SHA256_OF_THE_DER_FORM_OF_THE_YUBICO_PIV_ROOT_CERTIFICATE_SERIAL_263751
  SHA256_OF_THE_DER_FORM_OF_THE_YUBICO_PIV_ROOT_CERTIFICATE_SERIAL_263751 = sha256_hexadecimal_of_another_root_certificate
  try:
    return action()
  finally:
    SHA256_OF_THE_DER_FORM_OF_THE_YUBICO_PIV_ROOT_CERTIFICATE_SERIAL_263751 = real_pin


def make_a_record_with_a_signer_of_the_one_id_helper_kind_from_a_record_with_a_piv_command_signer_for_the_controls(record: Dict[str, Any]) -> Dict[str, Any]:
  """The form of the record that a session with the 1id helper gives, made from the record of a session in which a PIV command was sent (the helper could not open the card, DECISIONS F76): the signer
  member is replaced by one of the helper's kind, with made-up hashes and a made-up version report. Only the controls use it, so that the code of this gate that judges a helper signer is met by a control
  and not only by a record that does not exist yet; the signature, the key and the attestation are the real ones."""
  variant = copy.deepcopy(record)
  variant["device"]["signer"] = {
    "signer_kind": "one_id_helper_program", "signature_exactly_as_the_signer_returned_it_hexadecimal": record["device"]["signer"]["signature_exactly_as_the_signer_returned_it_hexadecimal"], "seconds_the_signer_took": 0.5,
    "program_file_name": "oneid-enroll-linux-amd64", "sha256_hexadecimal_of_the_program_file": "1" * 64, "version_report": {"version": "a made-up version report of a control of the gate"},
    "command_shape": "oneid-enroll sign --json --type yubikey --nonce <base64>", "route_name": "helper", "algorithm_text_in_the_answer": "ECDSA-SHA256",
    "serial_number_in_the_answer": record["device"]["attestation"]["facts_that_the_attestation_certificate_states"]["serial_number"],
    "sha256_hexadecimal_of_the_device_facing_module_file": "2" * 64, "sha256_hexadecimal_of_the_driver_file": "3" * 64}
  return variant


def make_a_record_with_a_signer_of_the_piv_command_kind_from_a_record_with_a_helper_signer_for_the_controls(record: Dict[str, Any]) -> Dict[str, Any]:
  """The other direction of the function above (DECISIONS F81). On 2026-12-20 the human had the 1id helper sign the real YubiKey record (DECISIONS F80), so the real record has a helper signer and the branch
  of this gate that judges a signer that was a PIV command (a command sent by opensc-tool, with a stated reason) had no record to meet: the mutation entry c6_7_gate_yubikey_checks plants four defects in that
  branch and all four SURVIVED ("the gate cannot see this defect"), because the controls of that branch were made only when the real record had a PIV command signer. The signer member is replaced by one of
  the PIV command kind: the command that the standard form gives for the digest of THIS record's message (worked out here with hashlib, as the validator does), the status word 9000, a made-up reason and a
  made-up list of readers; the sentence that says in words that the signer was not the helper is added to the text that says what the record shows; the signature, the key and the attestation are the real
  ones. Only the controls use it. NOTE: the head of tools/mutation_definitions_of_gate_c6_7_yubikey_attestation_and_record_checks.py still says that the PIV command branch would find no real record if
  the real record were replaced by one that the helper signed; that sentence is out of date from this function on, and it is corrected at the next edit of tools/ (an edit of that file makes every
  mutation record NOT CURRENT, which is why it was not made with this one)."""
  variant = copy.deepcopy(record)
  digest_of_the_message_by_hashlib = work_out_the_digest_of_a_challenge_with_hashlib(record["challenge_wire_text"])
  variant["device"]["signer"] = {
    "signer_kind": "piv_general_authenticate_command_sent_by_opensc_tool", "signature_exactly_as_the_signer_returned_it_hexadecimal": record["device"]["signer"]["signature_exactly_as_the_signer_returned_it_hexadecimal"],
    "seconds_the_signer_took": 0.5, "reason_the_helper_was_not_used": "a made-up reason of a control of the gate",
    "apdu_hexadecimal_that_asked_slot_9a_to_sign_the_sha256_of_the_message": HEXADECIMAL_OF_THE_COMMAND_THAT_ASKS_SLOT_9A_TO_SIGN_A_32_OCTET_DIGEST_BEFORE_THE_DIGEST + digest_of_the_message_by_hashlib.hex().upper() + "00",
    "status_word_hexadecimal_of_that_apdu": "9000", "readers_listed_by_opensc_tool_text": "a made-up list of readers of a control of the gate"}
  variant["what_the_record_does_and_does_not_show"] = variant["what_the_record_does_and_does_not_show"] + " " + TEXT_THAT_A_YUBIKEY_RECORD_MUST_CONTAIN_WHEN_THE_SIGNER_WAS_NOT_THE_ONE_ID_HELPER
  return variant


def run_the_planted_damage_controls_on_a_yubikey_record(real_record: Dict[str, Any], record_file_name: str) -> int:
  """Damage to the device member (check 1) and to the signature and the attestation (check 2) of a YubiKey record, each refused for the planted reason, by the same function that judges the real record;
  the forged chains are first shown to be valid in everything but the root (or the attested key). Both kinds of signer (the 1id helper, a PIV command with a stated reason) are met by controls whichever
  kind the real record has: the record of the other kind is made from it (DECISIONS F81)."""
  number_of_controls = 0

  def damaged_copy() -> Dict[str, Any]:
    return copy.deepcopy(real_record)

  def refused(description: str, action: Any, text_that_the_refusal_must_contain: str) -> None:
    nonlocal number_of_controls
    message = expect_a_refusal(description, action)
    require(text_that_the_refusal_must_contain in message, f"control '{description}' was refused for another reason than the planted one: {message[:240]!r} (expected to contain {text_that_the_refusal_must_contain!r})")
    number_of_controls += 1

  def refused_by_check_1(description: str, damaged: Dict[str, Any], text_that_the_refusal_must_contain: str) -> None:
    refused(description, lambda: check_that_a_record_is_well_formed_and_holds_nothing_secret_or_raise(record_file_name, reencode_a_record(damaged)), text_that_the_refusal_must_contain)

  def refused_by_check_2(description: str, damaged: Dict[str, Any], text_that_the_refusal_must_contain: str) -> None:
    refused(description, lambda: check_everything_that_check_2_asks_of_one_record_or_raise(damaged), text_that_the_refusal_must_contain)

  # ---- check 1: what the device member must say, and the commands that were sent to the device
  damaged = damaged_copy()
  damaged["device"]["key_was_created_in_the_device_by_the_session"] = True
  refused_by_check_1("a YubiKey record that says that the session created the key", damaged, "already existed")
  damaged = damaged_copy()
  damaged["device"]["the_key_is_enrolled_to_a_1id_identity"] = True
  refused_by_check_1("a YubiKey record that says that the key is enrolled to a 1id identity", damaged, "NOT the key of a 1id identity")
  damaged = damaged_copy()
  damaged["what_the_record_does_and_does_not_show"] = damaged["what_the_record_does_and_does_not_show"].replace(TEXT_THAT_A_YUBIKEY_RECORD_MUST_CONTAIN_TO_SAY_THAT_THE_KEY_IS_NOT_AN_IDENTITYS_KEY, "that the key is something")
  refused_by_check_1("a YubiKey record that no longer says in words that the key is not an identity's key", damaged, "NOT the key of a 1id identity")
  damaged = damaged_copy()
  damaged["device"]["signer"]["signer_kind"] = "a_signer_kind_that_this_gate_does_not_know"
  refused_by_check_1("an unknown signer kind", damaged, "signer kind")
  damaged = damaged_copy()
  damaged["device"]["signer"]["a_member_that_the_signer_of_its_kind_does_not_have"] = "x"
  refused_by_check_1("an extra member in the signer", damaged, "exactly the members of its kind")
  damaged = damaged_copy()
  damaged["device"]["attestation"]["commands_sent_to_the_device_and_the_status_words_of_the_answers"].append(
    {"command_hexadecimal": "0047009A05AC0380011100", "response_octet_count": 0, "status_word_hexadecimal": "9000"})  # GENERATE ASYMMETRIC KEY PAIR for slot 9a: a command that a read-only session must never send
  refused_by_check_1("an attestation session that also sent a command that generates a key", damaged, "exactly the three read-only commands")
  damaged = damaged_copy()
  damaged["device"]["attestation"]["source_of_the_yubico_piv_root_certificate_text"] = "downloaded from a web server"
  refused_by_check_1("a root certificate whose source text does not say that it is trusted on first use", damaged, "trusted on first use")
  damaged = damaged_copy()
  damaged["device"]["attestation"]["commands_sent_to_the_device_and_the_status_words_of_the_answers"][1]["status_word_hexadecimal"] = "6A80"
  refused_by_check_1("an attestation session in which a command was not answered with 9000", damaged, "exactly the three read-only commands")
  damaged = damaged_copy()
  damaged["device"]["piv_slot"] = "9c"
  refused_by_check_1("a key of another PIV slot", damaged, "the PIV slot is not")
  damaged = damaged_copy()
  damaged["device"]["signed_at_unix_seconds"] = "1797684979"
  refused_by_check_1("a signing time that is a text", damaged, "the signing time is missing")
  damaged = damaged_copy()
  damaged["device"]["attestation"]["read_at_unix_seconds"] = damaged["device"]["signed_at_unix_seconds"] + 1
  refused_by_check_1("an attestation that was read after the device signed", damaged, "was not read before the device signed")
  damaged = damaged_copy()
  damaged["device"]["a_member_that_the_device_of_a_yubikey_record_does_not_have"] = 1
  refused_by_check_1("an extra member in the device", damaged, "does not have exactly its members")
  damaged = damaged_copy()
  damaged["device"]["attestation"]["a_member_that_the_attestation_does_not_have"] = 1
  refused_by_check_1("an extra member in the attestation", damaged, "the attestation of a YubiKey record does not have exactly its members")
  # the signer: what a signing command or a helper answer must say. The real record has ONE kind of signer and the record of the OTHER kind is made from it, so that both branches of the gate are met by
  # a control whichever kind the real record has (DECISIONS F81: once the human had the helper sign the real record, the controls of the PIV command branch were no longer made and four planted defects survived)
  if real_record["device"]["signer"]["signer_kind"] == "piv_general_authenticate_command_sent_by_opensc_tool":
    record_whose_signer_is_a_piv_command = real_record
    record_whose_signer_is_the_one_id_helper = make_a_record_with_a_signer_of_the_one_id_helper_kind_from_a_record_with_a_piv_command_signer_for_the_controls(real_record)
  else:
    record_whose_signer_is_a_piv_command = make_a_record_with_a_signer_of_the_piv_command_kind_from_a_record_with_a_helper_signer_for_the_controls(real_record)
    record_whose_signer_is_the_one_id_helper = real_record
  check_that_a_record_is_well_formed_and_holds_nothing_secret_or_raise(record_file_name, reencode_a_record(record_whose_signer_is_a_piv_command))
  check_everything_that_check_2_asks_of_one_record_or_raise(record_whose_signer_is_a_piv_command)
  print("      a record whose signer is a PIV command with a stated reason is accepted by checks 1 and 2 (a control for the PIV command branch would prove nothing if the validator refused the honest form)")
  damaged = copy.deepcopy(record_whose_signer_is_a_piv_command)
  damaged["device"]["signer"]["apdu_hexadecimal_that_asked_slot_9a_to_sign_the_sha256_of_the_message"] = flip_the_last_bit_of_a_hexadecimal_text(damaged["device"]["signer"]["apdu_hexadecimal_that_asked_slot_9a_to_sign_the_sha256_of_the_message"])
  refused_by_check_1("a signing command that is not GENERAL AUTHENTICATE over the digest of the message", damaged, "GENERAL AUTHENTICATE")
  damaged = copy.deepcopy(record_whose_signer_is_a_piv_command)
  damaged["device"]["signer"]["status_word_hexadecimal_of_that_apdu"] = "6982"
  refused_by_check_1("a signing command that was not answered with 9000", damaged, "GENERAL AUTHENTICATE")
  damaged = copy.deepcopy(record_whose_signer_is_a_piv_command)
  damaged["device"]["signer"]["reason_the_helper_was_not_used"] = ""
  refused_by_check_1("no reason why the helper was not used", damaged, "reason why the helper was not used")
  damaged = copy.deepcopy(record_whose_signer_is_a_piv_command)
  damaged["what_the_record_does_and_does_not_show"] = damaged["what_the_record_does_and_does_not_show"].replace(TEXT_THAT_A_YUBIKEY_RECORD_MUST_CONTAIN_WHEN_THE_SIGNER_WAS_NOT_THE_ONE_ID_HELPER, "THE SIGNER WAS SOMEONE")
  refused_by_check_1("a record that no longer says in words that the signer was not the 1id helper", damaged, "does not say in words that the signer was not the 1id helper")
  check_that_a_record_is_well_formed_and_holds_nothing_secret_or_raise(record_file_name, reencode_a_record(record_whose_signer_is_the_one_id_helper))
  check_everything_that_check_2_asks_of_one_record_or_raise(record_whose_signer_is_the_one_id_helper)
  print("      a record whose signer is the 1id helper is accepted by checks 1 and 2 (a control for the helper branch would prove nothing if the validator refused the honest form)")
  damaged = copy.deepcopy(record_whose_signer_is_the_one_id_helper)
  damaged["device"]["signer"]["algorithm_text_in_the_answer"] = "ECDSA-SHA1"
  refused_by_check_1("a helper answer that does not say ECDSA-SHA256", damaged, "does not name a oneid-enroll file")
  damaged = copy.deepcopy(record_whose_signer_is_the_one_id_helper)
  damaged["device"]["signer"]["program_file_name"] = "a_program_that_is_not_the_helper"
  refused_by_check_1("a signer program that is not the 1id helper", damaged, "does not name a oneid-enroll file")
  damaged = copy.deepcopy(record_whose_signer_is_the_one_id_helper)
  damaged["device"]["signer"]["sha256_hexadecimal_of_the_program_file"] = "not a hash"
  refused_by_check_1("a helper program whose hash is not a SHA-256", damaged, "does not name a oneid-enroll file")
  damaged = copy.deepcopy(record_whose_signer_is_the_one_id_helper)
  damaged["device"]["signer"]["serial_number_in_the_answer"] = damaged["device"]["attestation"]["facts_that_the_attestation_certificate_states"]["serial_number"] + 1
  refused_by_check_2("a helper that signed with another YubiKey than the attested one", damaged, "another YubiKey than the one that was attested")

  # ---- check 2: the signature of the signer and the attestation
  damaged = damaged_copy()
  damaged["device"]["signer"]["signature_exactly_as_the_signer_returned_it_hexadecimal"] = flip_the_last_bit_of_a_hexadecimal_text(damaged["device"]["signer"]["signature_exactly_as_the_signer_returned_it_hexadecimal"])
  refused_by_check_2("a signature of the signer that is not the recorded one", damaged, "does not decode to the recorded signature")
  attestation_of_the_real_record = real_record["device"]["attestation"]
  leaf_der = decode_a_pem_certificate_into_der_or_raise(attestation_of_the_real_record["attestation_certificate_of_slot_9a_pem"], "attestation certificate")
  damaged = damaged_copy()
  damaged["device"]["attestation"]["attestation_certificate_of_slot_9a_pem"] = encode_a_certificate_in_der_form_as_pem_text(leaf_der[:-1] + bytes([leaf_der[-1] ^ 1]))
  refused_by_check_2("an attestation certificate whose signature has one bit changed", damaged, "does not verify (this gate's own textbook RSA)")
  damaged = damaged_copy()
  damaged["device"]["attestation"]["attestation_certificate_of_slot_9a_pem"] = attestation_of_the_real_record["attestation_intermediate_certificate_of_the_device_pem"]
  damaged["device"]["attestation"]["attestation_intermediate_certificate_of_the_device_pem"] = attestation_of_the_real_record["attestation_certificate_of_slot_9a_pem"]
  refused_by_check_2("the attestation certificate and the intermediate certificate exchanged", damaged, "not the one that a YubiKey makes for PIV slot 9a")
  damaged = damaged_copy()
  damaged["device"]["attestation"]["sha256_hexadecimal_of_the_yubico_piv_root_certificate_in_der_form"] = flip_the_last_bit_of_a_hexadecimal_text(attestation_of_the_real_record["sha256_hexadecimal_of_the_yubico_piv_root_certificate_in_der_form"])
  refused_by_check_2("a hash of the root certificate that is not the hash of the root certificate in the record", damaged, "record's own hash")
  damaged = damaged_copy()
  damaged["device"]["attestation"]["facts_that_the_attestation_certificate_states"]["serial_number"] += 1
  refused_by_check_2("a serial number in the record that the attestation certificate does not state", damaged, "facts that the record states")
  damaged = damaged_copy()
  damaged["device"]["signed_at_unix_seconds"] = 1000000000
  refused_by_check_2("a signing time before the certificates were valid", damaged, "was not valid when the device signed")
  # the forged chains: each is valid in everything but ONE planted defect; with the forger's root pinned the defect is the only thing that can be refused, and with the real pin the root is refused
  def make_a_damaged_copy_with_a_forged_chain(point_of_the_attested_key: Optional[Tuple[int, int]] = None, **planted_defects_of_the_chain: Any) -> Tuple[Dict[str, Any], str]:
    forged_record = damaged_copy()
    forged_chain = make_a_forged_attestation_chain_for_the_key_of_a_record_with_the_names_of_yubico(real_record, point_of_the_attested_key, **planted_defects_of_the_chain)
    hash_of_the_forged_root = forged_chain.pop("sha256_hexadecimal_of_the_yubico_piv_root_certificate_in_der_form")
    forged_record["device"]["attestation"].update(forged_chain)
    forged_record["device"]["attestation"]["sha256_hexadecimal_of_the_yubico_piv_root_certificate_in_der_form"] = hash_of_the_forged_root
    return forged_record, hash_of_the_forged_root

  def refused_when_the_root_of_the_forger_is_pinned(description: str, forged_record: Dict[str, Any], hash_of_the_forged_root: str, text_that_the_refusal_must_contain: str) -> None:
    refused(description, lambda: run_this_with_the_pin_of_the_yubico_root_temporarily_replaced_by(hash_of_the_forged_root, lambda: check_everything_that_check_2_asks_of_one_record_or_raise(forged_record)), text_that_the_refusal_must_contain)

  forged_record, hash_of_the_forged_root = make_a_damaged_copy_with_a_forged_chain()
  facts_of_the_forged_chain = run_this_with_the_pin_of_the_yubico_root_temporarily_replaced_by(hash_of_the_forged_root, lambda: check_everything_that_check_2_asks_of_one_record_or_raise(forged_record))
  require(facts_of_the_forged_chain["attestation_facts"]["attested_key_equals_the_key_of_the_record"] is True, "the forged chain is not valid in everything but the root (the control would prove nothing)")
  print("      the forged chain (a root of the forger's own with the names of Yubico, an attested key that is the record's key) passes every check except the pin of the root")
  refused_by_check_2("a forged chain with a root that is not the pinned Yubico root", forged_record, "is not the Yubico PIV root certificate that this gate pins")
  forged_record, hash_of_the_forged_root = make_a_damaged_copy_with_a_forged_chain(derive_the_point_of_a_member_whose_private_key_nobody_knows(7))
  refused_when_the_root_of_the_forger_is_pinned("a chain that attests another key than the key of the record", forged_record, hash_of_the_forged_root, "not the public key of the record")
  forged_record, hash_of_the_forged_root = make_a_damaged_copy_with_a_forged_chain(common_name_of_the_issuer_that_the_forged_leaf_names="Some Other Intermediate")
  refused_when_the_root_of_the_forger_is_pinned("a leaf that names another issuer than its intermediate", forged_record, hash_of_the_forged_root, "the issuer of the attestation certificate of slot 9a is not the intermediate")
  forged_record, hash_of_the_forged_root = make_a_damaged_copy_with_a_forged_chain(common_name_of_the_issuer_that_the_forged_intermediate_names="Some Other Root")
  refused_when_the_root_of_the_forger_is_pinned("an intermediate that names another issuer than the root", forged_record, hash_of_the_forged_root, "the issuer of the intermediate certificate is not the Yubico PIV root")
  forged_record, hash_of_the_forged_root = make_a_damaged_copy_with_a_forged_chain(common_name_of_the_forged_intermediate_certificate="Some Other Intermediate", common_name_of_the_issuer_that_the_forged_leaf_names="Some Other Intermediate")
  refused_when_the_root_of_the_forger_is_pinned("an intermediate that does not have the common name of the Yubico intermediate", forged_record, hash_of_the_forged_root, "does not have the common name `Yubico PIV Attestation`")
  forged_record, hash_of_the_forged_root = make_a_damaged_copy_with_a_forged_chain(common_name_of_the_issuer_that_the_forged_root_names="Some Other Root")
  refused_when_the_root_of_the_forger_is_pinned("a root that is not self-issued", forged_record, hash_of_the_forged_root, "is not self-issued")
  forged_record, hash_of_the_forged_root = make_a_damaged_copy_with_a_forged_chain(year_in_which_the_validity_of_the_forged_root_ends=2020)
  refused_when_the_root_of_the_forger_is_pinned("a root that had expired when the device signed", forged_record, hash_of_the_forged_root, "Yubico PIV root certificate was not valid when the device signed")
  # a control that must ACCEPT: a certificate that states a PIN policy of 2 and a touch policy of 3 (the real key states 1 and 1, so a reader that swaps the two octets could not be told apart by the real record)
  forged_record, hash_of_the_forged_root = make_a_damaged_copy_with_a_forged_chain(pin_policy_octet_and_touch_policy_octet_when_they_are_not_those_of_the_record=(2, 3))
  forged_record["device"]["attestation"]["facts_that_the_attestation_certificate_states"].update({
    "personal_identification_number_policy_code": 2, "personal_identification_number_policy_text": "once per session", "touch_policy_code": 3, "touch_policy_text": "cached for 15 seconds"})
  facts_read_from_the_forged_leaf = run_this_with_the_pin_of_the_yubico_root_temporarily_replaced_by(hash_of_the_forged_root, lambda: check_everything_that_check_2_asks_of_one_record_or_raise(forged_record))["attestation_facts"]["facts_that_the_attestation_certificate_states"]
  require(facts_read_from_the_forged_leaf["personal_identification_number_policy_code"] == 2 and facts_read_from_the_forged_leaf["touch_policy_code"] == 3
          and facts_read_from_the_forged_leaf["personal_identification_number_policy_text"] == "once per session" and facts_read_from_the_forged_leaf["touch_policy_text"] == "cached for 15 seconds",
          f"the gate does not read the PIN policy and the touch policy of a certificate that states 2 and 3 as 2 and 3: {facts_read_from_the_forged_leaf}")
  print("      a certificate that states PIN policy 2 and touch policy 3 is read as such (the real key states 1 and 1, which a reader that swaps the two could not be told apart by)")
  return number_of_controls


def run_check_6_negative_controls(evidence: Dict[str, Any]) -> None:
  print("[6/6] negative controls: planted damage to a record is refused by the check that must refuse it")
  records = get_the_records()
  name, record_bytes, record = next(entry for entry in records if entry[2]["device"]["kind"] == NAME_OF_THE_DEVICE_KIND_OF_THE_WINDOWS_TPM)
  evidence["negative_controls"] = {"record_damaged": name}
  number_of_controls = run_the_planted_damage_controls_on_checks_1_to_3_and_the_statement(record, record_bytes, name)
  number_of_controls += run_the_planted_damage_controls_on_the_statement_of_the_proofs(record)
  name_of_the_yubikey_record, _bytes_of_the_yubikey_record, yubikey_record = next(entry for entry in records if entry[2]["device"]["kind"] == NAME_OF_THE_DEVICE_KIND_OF_A_YUBIKEY)
  evidence["negative_controls"]["yubikey_record_damaged"] = name_of_the_yubikey_record
  number_of_controls_on_the_yubikey_record = run_the_planted_damage_controls_on_a_yubikey_record(yubikey_record, name_of_the_yubikey_record)
  evidence["negative_controls"]["number_of_planted_damages_to_the_yubikey_record_refused"] = number_of_controls_on_the_yubikey_record
  number_of_controls += number_of_controls_on_the_yubikey_record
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
