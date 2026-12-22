"""Makes the FROZEN RECORD of gate C6.7: a real Level B (P-256) presentation whose hardware signature was made by a key that lives in the TPM of ANOTHER machine (the Windows laptop `rog`).

A MAKER RUN BY HAND, NEVER BY A GATE (a Groth16 proof is random and a P-256 proof takes about four minutes; the hardware key must be used by a person or an agent who has the machine). Gate C6.7 reads the frozen
record and checks everything that can be checked again offline.

THE SESSION, in the order of the steps (the machine that holds the key is called `the key machine`; this machine, which holds the library and the proving key, `the library machine`):
  1. key machine : `create_the_tpm_key <name>` of tools/hardware_signers_for_level_b/record_a_level_b_signature_from_a_hardware_key_on_this_machine.py: the key is made INSIDE the TPM; its public key is printed.
                   Save that report as <session directory>/create_report.json.
  2. library machine : `prepare` (below): a list of 100 test members is built in which member 0 holds THIS public key and each of the 99 others holds a P-256 point whose private key nobody knows
                   (derived from public text, rule in the record's `world` member: so a proof for this list can only exist if the device key signed); a fresh challenge is chosen; the request is
                   written as <session directory>/request.json.
  3. key machine : `sign_with_the_tpm_key <name> delete <challenge decimal>`: the device signs the Level B digest of the challenge and the key is deleted. Save that report as <session directory>/sign_report.json
                   (and the machine's operating system text as <session directory>/machine_facts.json, a JSON object with the member `operating_system_text`).
  4. library machine : `finish` (below): the prover of EACH library (Python, then JavaScript, each about four minutes) is given a signer that returns the RECORDED signature for exactly the recorded
                   digest and refuses any other digest; two real proofs are made; both presentations are verified by the Python and by the JavaScript library; the record is written to
                   evidence/level_b_hardware_key_records/. (`--reuse-the-saved-presentations` skips the proofs when a previous `finish` saved them as <session directory>/presentation_made_by_the_*.json.)
The record holds only public data: the public key, the challenge, the digest, the signature, the presentation, the list and its signed root. The member's secret is test data that anyone can derive from the public
seed text of the world, and is not stored. WHAT THE RECORD CAN PROVE AND WHAT IT CANNOT is written into the record itself (`what_the_record_does_and_does_not_show`).

THE SESSION WITH A YUBIKEY (`--device-kind yubikey-piv`; DECISIONS F76). The key already exists (it is not created or deleted by the session) and the device makes the attestation itself, so the steps are:
  1. key machine : `attest` of tools/hardware_signers_for_level_b/record_a_level_b_signature_from_a_yubikey_piv_slot_9a_on_this_machine.py (read-only commands to the YubiKey). Save its report as
                   <session directory>/yubikey_attestation_report.json.
  2. library machine : `prepare --device-kind yubikey-piv --yubico-root-certificate-file <file>`: the attestation chain is checked (the attestation certificate of slot 9a under the intermediate certificate of
                   the device under the Yubico PIV root CA that the given file holds), the public key is read from the attestation certificate, the list is built, a fresh challenge is chosen.
  3. key machine : `sign --challenge <0x...> --signer helper --helper-binary-path <oneid-enroll> --expected-helper-sha256 <hash>` of the same program (the 1id helper signs the Level B message with the key of slot 9a;
                   this is the way that the human asked for, Q6 option b, and the default). When another program holds the card, go-piv cannot open it exclusively and the helper answers SIGN_FAILED (this
                   happened on `cdc` on 2026-12-19, DECISIONS F76); then `--signer apdu --reason-the-helper-was-not-used <text>` sends the standard PIV command GENERAL AUTHENTICATE (one read-only
                   signing command, no key is generated or written) through `opensc-tool`, and the record says in words that the signer was NOT the 1id helper and why. Save its report as
                   <session directory>/yubikey_signature_report.json.
  4. library machine : `finish --device-kind yubikey-piv --yubico-root-certificate-file <file> --source-of-the-yubico-root-certificate-text <text>`: as for the TPM; the signer's DER signature is turned into the 64 octets r then s.

  .venv312/bin/python tools/make_the_frozen_record_of_a_level_b_proof_signed_by_a_hardware_key_on_another_machine.py prepare [--session-directory build/level_b_hardware_key_session]
  .venv312/bin/python -u tools/make_the_frozen_record_of_a_level_b_proof_signed_by_a_hardware_key_on_another_machine.py finish [--session-directory ...] [--output-file evidence/level_b_hardware_key_records/tpm_of_the_rog_laptop.json]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "python"))
sys.path.insert(0, str(PROJECT_ROOT / "tools"))

import generate_test_vectors_for_recipes_r1_to_r8 as r1_to_r8_maker  # noqa: E402  (its constants name the clock, origin and period of the verifier of the vectors)
import phase2_gate_helpers as phase_two_helpers  # noqa: E402
import phase6_gate_helpers as level_b_helpers  # noqa: E402
import airs_zero_knowledge_privacy_recipes as library_package  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.baby_jubjub_embedded_curve_arithmetic import derive_public_key_point_from_canonical_secret_scalar  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.hardware_key_arithmetic_for_level_b import (  # noqa: E402
  compute_the_hardware_bound_list_leaf, compute_the_hardware_key_hash_of_a_key, compute_the_level_b_challenge_digest_octets, encode_a_hardware_public_key_as_a_json_web_key,
  make_a_p256_hardware_public_key_or_refuse, read_a_hardware_public_key_from_a_json_web_key_or_refuse, read_an_ecdsa_p256_signature_from_octets_or_refuse, verify_a_hardware_signature_over_the_challenge_digest)
from airs_zero_knowledge_privacy_recipes.core.hash_uses_with_domain_separation_labels import compute_list_entry_from_public_key_point  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.published_list_files import PublishedList, render_published_list_text  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.signed_root_records import create_signed_root_record  # noqa: E402

# the curve P-256 (FIPS 186-4, D.1.2.3): the prime of the field and the constant b of y^2 = x^3 - 3x + b
FIELD_PRIME_OF_P256 = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
CURVE_CONSTANT_B_OF_P256 = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b
NAME_OF_THE_WORLD_OF_THE_RECORD = "level_b_hardware_key_record_world"
NUMBER_OF_MEMBERS_OF_THE_WORLD = 100
POSITION_OF_THE_MEMBER_WHOSE_KEY_IS_THE_HARDWARE_KEY = 0
LIST_NAME_OF_THE_WORLD = "airs-test-list"
LIST_VERSION_OF_THE_WORLD = 1
HARDWARE_KEY_TYPE_NAME = "p256"
DEFAULT_SESSION_DIRECTORY = PROJECT_ROOT / "build" / "level_b_hardware_key_session"
DEFAULT_OUTPUT_FILE = PROJECT_ROOT / "evidence" / "level_b_hardware_key_records" / "tpm_of_the_rog_laptop.json"
FORMAT_TEXT_OF_THE_RECORD = "airs-zkpr-level-b-hardware-key-record-v1"
PARAMETERS_DIRECTORY_NAME = "r1-level-b-p256-hardware-key"
RECIPE_NAME = "scoped-nickname-with-p256-hardware-key-presentation"
TEXT_THAT_SAYS_WHAT_THE_RECORD_SHOWS = (
  "SHOWS (and gate C6.7 checks again, offline): the public key is a valid P-256 point; the signature is a valid ECDSA signature by that key over the digest of the Level B message of the recorded challenge "
  "(checked with the library, with OpenSSL and with the standard library); the entry at member 0 of the signed list is bound to that key; the presentation, whose real Groth16 proof was made by the library's "
  "prover from this recorded signature, is accepted by the Python library, by the JavaScript library and by snarkjs; every OTHER member of the list holds a key whose private key nobody knows (a point derived "
  "from public text), so, if ECDSA and Groth16 are sound, no proof for this list can exist unless the device key signed the challenge. "
  "DOES NOT SHOW: that the private key was inside a TPM. That rests on the transcript of the session on the key machine: the key was created by the Windows key storage provider 'Microsoft Platform Crypto Provider' "
  "(which Windows reports as a hardware implementation) with the export policy 0, so the private key never left the device and was never seen by the people or programs of this project; the properties below "
  "are what the operating system reports, not a TPM attestation that a third party could verify. The key was deleted after it signed; the record holds public data only.")
TEXT_THAT_SAYS_THIS_IS_TEST_DATA = (
  "TEST DATA ONLY. The list, its members' secrets and the publisher key are derived from the public seed text of the world `level_b_hardware_key_record_world`; only the key of member 0 is a real device key, "
  "and it was deleted from the device after it signed once; the keys of the other 99 members are points that come out of SHA-256 of public text by try-and-increment (rule in the `world` member), so nobody "
  "knows their private keys. Level B parameters are DEVELOPMENT ONLY (DECISIONS F9).")
TEXT_OF_THE_RULE_FOR_THE_KEYS_OF_THE_OTHER_MEMBERS = (
  "member i (1 <= i <= 99) holds the P-256 point (x, y) with: for counter = 0, 1, 2, ...: x = SHA-256(seed text + '/' + counter in decimal) read as a big-endian integer, modulo the prime of the field; "
  "stop at the first counter for which x^3 - 3x + b has a square root; y is the root with an even last bit; the seed text is "
  "'airs-zkpr-v1/level-b-record/key-without-known-private-key/level_b_hardware_key_record_world/member/' + i")

# ------------------------------------------------------------------------------------------------------------------------------------ the session with a YubiKey (DECISIONS F76)
NAME_OF_THE_COMMAND_LINE_CHOICE_FOR_A_KEY_THAT_THE_SESSION_CREATES_IN_THE_WINDOWS_TPM = "windows-tpm"
NAME_OF_THE_COMMAND_LINE_CHOICE_FOR_A_KEY_THAT_ALREADY_EXISTS_IN_PIV_SLOT_9A_OF_A_YUBIKEY = "yubikey-piv"
NAME_OF_THE_DEVICE_KIND_OF_A_YUBIKEY_PIV_SLOT_9A_WITH_A_YUBICO_ATTESTATION_CHAIN = "yubikey_piv_slot_9a_with_a_yubico_attestation_chain"
DEFAULT_OUTPUT_FILE_OF_A_YUBIKEY_RECORD = PROJECT_ROOT / "evidence" / "level_b_hardware_key_records" / "yubikey_in_piv_slot_9a_of_the_machine_cdc.json"
NAME_OF_THE_SIGNER_KIND_THAT_STARTS_THE_ONE_ID_HELPER_PROGRAM = "one_id_helper_program"
NAME_OF_THE_SIGNER_KIND_THAT_SENDS_THE_PIV_GENERAL_AUTHENTICATE_COMMAND_THROUGH_OPENSC_TOOL = "piv_general_authenticate_command_sent_by_opensc_tool"
# GENERAL AUTHENTICATE (INS 0x87) with algorithm 0x11 (ECC P-256) and key reference 0x9A, data 7C 24 { 82 00, 81 20 <digest> }, Le 00 (NIST SP 800-73-4); typed again here, independently of the key-machine tool
HEXADECIMAL_OF_THE_APDU_THAT_ASKS_SLOT_9A_TO_SIGN_A_32_OCTET_DIGEST_WITH_ECDSA_P256_BEFORE_THE_DIGEST = "0087119A267C2482008120"
NAME_OF_THE_FILE_OF_THE_ATTESTATION_REPORT_IN_THE_SESSION_DIRECTORY = "yubikey_attestation_report.json"
NAME_OF_THE_FILE_OF_THE_SIGNATURE_REPORT_IN_THE_SESSION_DIRECTORY = "yubikey_signature_report.json"
# Yubico's documentation of the attestation extensions (https://developers.yubico.com/PIV/Introduction/PIV_attestation.html, read on 2026-12-19): the arc 1.3.6.1.4.1.41482.3
OBJECT_IDENTIFIER_OF_THE_YUBICO_EXTENSION_THAT_STATES_THE_FIRMWARE_VERSION_AS_THREE_OCTETS = "1.3.6.1.4.1.41482.3.3"
OBJECT_IDENTIFIER_OF_THE_YUBICO_EXTENSION_THAT_STATES_THE_SERIAL_NUMBER_AS_A_DER_INTEGER = "1.3.6.1.4.1.41482.3.7"
OBJECT_IDENTIFIER_OF_THE_YUBICO_EXTENSION_THAT_STATES_THE_PIN_POLICY_AND_THE_TOUCH_POLICY_AS_TWO_OCTETS = "1.3.6.1.4.1.41482.3.8"
OBJECT_IDENTIFIER_OF_THE_YUBICO_EXTENSION_THAT_STATES_THE_FORM_FACTOR_AS_ONE_OCTET = "1.3.6.1.4.1.41482.3.9"
SUBJECT_COMMON_NAME_OF_THE_ATTESTATION_CERTIFICATE_OF_PIV_SLOT_9A = "YubiKey PIV Attestation 9a"
SUBJECT_COMMON_NAME_OF_THE_ATTESTATION_INTERMEDIATE_CERTIFICATE_OF_A_YUBIKEY = "Yubico PIV Attestation"
SUBJECT_COMMON_NAME_OF_THE_YUBICO_PIV_ROOT_CERTIFICATE_THAT_SIGNS_THE_INTERMEDIATES_OF_FIRMWARE_BEFORE_5_7_4 = "Yubico PIV Root CA Serial 263751"
TEXT_THAT_SAYS_WHAT_A_YUBIKEY_RECORD_SHOWS = (
  "SHOWS (and gate C6.7 checks again, offline): the public key is a valid P-256 point; the signature is a valid ECDSA signature by that key over the digest of the Level B message of the recorded challenge "
  "(checked with the library, with OpenSSL and with the standard library); the entry at member 0 of the signed list is bound to that key; the presentation, whose real Groth16 proof was made by the library's "
  "prover from this recorded signature, is accepted by the Python library, by the JavaScript library and by snarkjs; every OTHER member of the list holds a key whose private key nobody knows (a point derived "
  "from public text), so, if ECDSA and Groth16 are sound, no proof for this list can exist unless the device key signed the challenge. "
  "The attestation chain in the `device` member is checked again by the gate: the attestation certificate of PIV slot 9a (made by the YubiKey itself) carries exactly this public key and is signed by the attestation "
  "certificate of that device, which is signed by the Yubico PIV root CA whose certificate is in the record (its SHA-256 is typed in the gate); so, if Yubico's attestation works as Yubico documents it, a YubiKey with "
  "the serial number, firmware version, PIN policy and touch policy that the certificate states generated this key inside itself, and a key that was generated there cannot be copied out of it. "
  "DOES NOT SHOW: that the private key was inside a YubiKey when it signed. That rests on Yubico's attestation (trust in Yubico's root and in the design of the device): a certificate chain is evidence that a YubiKey "
  "generated the key, and the signature is evidence that the holder of the key signed, and Yubico's design says that nobody else holds the key; neither is a proof that this one signature was made inside the "
  "device. DOES NOT SHOW EITHER: that the key is the key of a 1id identity. It is not: the YubiKey was not enrolled to an identity, so the signer used whatever key sits in PIV slot 9a (DECISIONS F76). "
  "The key was not created, changed or deleted by the session: it stays in the device; the record holds public data only. ")
TEXT_ABOUT_THE_SIGNER_OF_A_YUBIKEY_RECORD_WHEN_THE_ONE_ID_HELPER_SIGNED = (
  "THE SIGNER: the helper program of the 1id SDK (`oneid-enroll sign --json --type yubikey`), the program that signs for a 1id identity that is bound to a YubiKey; the `signer` member names the file and its SHA-256.")
TEXT_ABOUT_THE_SIGNER_OF_A_YUBIKEY_RECORD_WHEN_A_PIV_COMMAND_WAS_SENT_BY_OPENSC_TOOL = (
  "THE SIGNER WAS NOT THE 1ID HELPER PROGRAM: `opensc-tool` sent the PIV command GENERAL AUTHENTICATE for slot 9a with the SHA-256 of the message, which is the command that the helper sends to the device too, but "
  "in shared mode; the reason is in the `signer` member. So this record does not show that the helper signs Level B messages with a YubiKey (it shows that the key in the slot does).")
TEXT_THAT_SAYS_THIS_IS_TEST_DATA_OF_A_YUBIKEY_RECORD = (
  "TEST DATA ONLY. The list, its members' secrets and the publisher key are derived from the public seed text of the world `level_b_hardware_key_record_world`; only the key of member 0 is a real device key "
  "(the key in PIV slot 9a of a YubiKey, which stays in the device), and it signed once for this record; the keys of the other 99 members are points that come out of SHA-256 of public text by try-and-increment "
  "(rule in the `world` member), so nobody knows their private keys. Level B parameters are DEVELOPMENT ONLY (DECISIONS F9).")
NAMES_OF_THE_PIN_POLICIES_OF_A_YUBIKEY_BY_THE_OCTET_THAT_YUBICO_DOCUMENTS = {1: "never", 2: "once per session", 3: "always"}
NAMES_OF_THE_TOUCH_POLICIES_OF_A_YUBIKEY_BY_THE_OCTET_THAT_YUBICO_DOCUMENTS = {1: "never", 2: "always", 3: "cached for 15 seconds"}
NAMES_OF_THE_FORM_FACTORS_OF_A_YUBIKEY_BY_THE_OCTET_THAT_YUBICO_DOCUMENTS = {
  1: "USB-A keychain", 2: "USB-A nano", 3: "USB-C keychain", 4: "USB-C nano", 5: "Lightning and USB-C", 0x81: "USB-A keychain (FIPS)", 0x82: "USB-A nano (FIPS)", 0x83: "USB-C keychain (FIPS)",
  0x84: "USB-C nano (FIPS)", 0x85: "Lightning and USB-C (FIPS)"}


def say(text: str) -> None:
  print(text, flush=True)


def read_a_json_file(path: Path) -> Any:
  return json.loads(path.read_text(encoding="utf-8"))


def derive_a_p256_point_whose_discrete_logarithm_nobody_knows_from_seed_text(seed_text: str) -> Tuple[int, int]:
  """A valid P-256 point that comes out of SHA-256 of public text by try-and-increment (the 'nothing up my sleeve' way): nobody knows a private key for it, so nobody can sign with it. The rule is typed again,
  independently, in gate C6.7. y is the root with an even last bit."""
  counter = 0
  while True:
    x = int.from_bytes(hashlib.sha256(f"{seed_text}/{counter}".encode("ascii")).digest(), "big") % FIELD_PRIME_OF_P256
    right_side_of_the_curve_equation = (x * x * x - 3 * x + CURVE_CONSTANT_B_OF_P256) % FIELD_PRIME_OF_P256
    y = pow(right_side_of_the_curve_equation, (FIELD_PRIME_OF_P256 + 1) // 4, FIELD_PRIME_OF_P256)
    if (y * y) % FIELD_PRIME_OF_P256 == right_side_of_the_curve_equation:
      return x, (y if y % 2 == 0 else FIELD_PRIME_OF_P256 - y)
    counter += 1


def make_the_seed_text_of_the_key_of_a_member_whose_private_key_nobody_knows(member_position: int) -> str:
  return f"airs-zkpr-v1/level-b-record/key-without-known-private-key/{NAME_OF_THE_WORLD_OF_THE_RECORD}/member/{member_position}"


def build_the_world_whose_first_member_has_this_hardware_key(hardware_public_json_web_key: Dict[str, str]) -> level_b_helpers.LevelBTestWorld:
  """A test world of 100 members in which member 0 holds the device key and EVERY OTHER member holds a key whose private key nobody knows (see the function above): so the only signature that can make a valid
  proof for this list is a signature by the device key (assuming that ECDSA and the proof system are sound), which is what makes the proof itself, not only our record of the signature, evidence of the device
  having signed. The list, its tree and the signed root are made as `build_a_level_b_test_world` makes them (the same library functions)."""
  base_world = level_b_helpers.build_a_level_b_test_world(
    NAME_OF_THE_WORLD_OF_THE_RECORD, HARDWARE_KEY_TYPE_NAME, NUMBER_OF_MEMBERS_OF_THE_WORLD, 0, LIST_NAME_OF_THE_WORLD, LIST_VERSION_OF_THE_WORLD, r1_to_r8_maker.WORLD_ISSUED_AT)
  keys_of_the_other_members = []
  for member_position in range(1, NUMBER_OF_MEMBERS_OF_THE_WORLD):
    point_x, point_y = derive_a_p256_point_whose_discrete_logarithm_nobody_knows_from_seed_text(make_the_seed_text_of_the_key_of_a_member_whose_private_key_nobody_knows(member_position))
    keys_of_the_other_members.append(encode_a_hardware_public_key_as_a_json_web_key(make_a_p256_hardware_public_key_or_refuse(point_x, point_y)))
  public_json_web_keys = (dict(hardware_public_json_web_key),) + tuple(keys_of_the_other_members)
  leaves = []
  for secret, json_web_key in zip(base_world.secrets_by_position, public_json_web_keys):
    hardware_public_key = read_a_hardware_public_key_from_a_json_web_key_or_refuse(json_web_key, HARDWARE_KEY_TYPE_NAME)
    entry = compute_list_entry_from_public_key_point(derive_public_key_point_from_canonical_secret_scalar(secret))
    leaves.append(compute_the_hardware_bound_list_leaf(entry, compute_the_hardware_key_hash_of_a_key(hardware_public_key)))
  published_list = PublishedList(base_world.list_name, base_world.list_version, leaves)
  tree = published_list.build_merkle_tree(base_world.tree_depth)
  signed_root_record = create_signed_root_record(
    base_world.publisher_signing_seed_hexadecimal, base_world.list_name, base_world.list_version, published_list.number_of_live_entries, base_world.issued_at, base_world.tree_depth, tree.root)
  return base_world._replace(hardware_public_json_web_keys_by_position=public_json_web_keys, published_list_text=render_published_list_text(published_list), signed_root_record=signed_root_record)


def make_a_signer_that_returns_the_recorded_signature_for_the_recorded_digest_only(
    recorded_digest_octets: bytes, recorded_signature_octets: bytes) -> Tuple[Callable[[bytes], bytes], List[str]]:
  """The signer that the prover is given: it replays what the device signed. For any OTHER digest it raises, so a proof can only come from a message that the device really signed. Returns the signer and
  the list of the digests that it was asked to sign (hexadecimal), which the caller checks."""
  digests_that_the_prover_asked_to_sign_hexadecimal: List[str] = []

  def replay_the_recorded_signature_if_and_only_if_the_digest_is_the_recorded_one(digest_octets: bytes) -> bytes:
    digests_that_the_prover_asked_to_sign_hexadecimal.append(bytes(digest_octets).hex())
    if bytes(digest_octets) != recorded_digest_octets:
      raise RuntimeError("the prover asked for a signature over a digest that the hardware key did not sign")
    return recorded_signature_octets
  return replay_the_recorded_signature_if_and_only_if_the_digest_is_the_recorded_one, digests_that_the_prover_asked_to_sign_hexadecimal


def run_the_prepare_step(session_directory: Path, device_kind_choice: str = NAME_OF_THE_COMMAND_LINE_CHOICE_FOR_A_KEY_THAT_THE_SESSION_CREATES_IN_THE_WINDOWS_TPM,
                         yubico_root_certificate_file: Path = None) -> None:  # type: ignore[assignment]
  if device_kind_choice == NAME_OF_THE_COMMAND_LINE_CHOICE_FOR_A_KEY_THAT_ALREADY_EXISTS_IN_PIV_SLOT_9A_OF_A_YUBIKEY:
    if yubico_root_certificate_file is None:
      raise SystemExit("--yubico-root-certificate-file is needed for the device kind yubikey-piv")
    attestation_report = read_a_json_file(session_directory / NAME_OF_THE_FILE_OF_THE_ATTESTATION_REPORT_IN_THE_SESSION_DIRECTORY)
    chain = read_the_yubikey_attestation_chain_and_check_it_or_refuse(attestation_report, yubico_root_certificate_file)
    hardware_public_json_web_key = chain["public_json_web_key"]
    say(f"the attestation chain of the YubiKey is valid (serial number {chain['facts_that_the_attestation_certificate_states']['serial_number']}); the attested key is the key of member 0")
    name_of_the_key_for_the_request = {"device_kind": NAME_OF_THE_DEVICE_KIND_OF_A_YUBIKEY_PIV_SLOT_9A_WITH_A_YUBICO_ATTESTATION_CHAIN}
  else:
    create_report = read_a_json_file(session_directory / "create_report.json")
    hardware_public_json_web_key = create_report["public_json_web_key"]
    name_of_the_key_for_the_request = {"windows_key_name": create_report["windows_key_name"]}
  read_a_hardware_public_key_from_a_json_web_key_or_refuse(hardware_public_json_web_key, HARDWARE_KEY_TYPE_NAME)  # refuses a key that is not a valid P-256 point
  world = build_the_world_whose_first_member_has_this_hardware_key(hardware_public_json_web_key)
  challenge_wire_text = phase_two_helpers.make_fresh_challenge_wire_text()
  challenge_integer = int(challenge_wire_text, 16)
  digest_octets = compute_the_level_b_challenge_digest_octets(challenge_integer)
  request = {
    **name_of_the_key_for_the_request, "public_json_web_key": hardware_public_json_web_key, "challenge_wire_text": challenge_wire_text, "challenge_decimal": str(challenge_integer),
    "digest_hexadecimal_that_the_library_expects_to_be_signed": digest_octets.hex(), "list_root_wire_text": world.signed_root_record["root"],
    "prepared_at_unix_seconds": int(time.time())}
  (session_directory / "request.json").write_text(json.dumps(request, indent=1, sort_keys=True) + "\n", encoding="utf-8")
  say(f"the world is built (member 0 holds the device key); challenge decimal: {challenge_integer}")
  if device_kind_choice == NAME_OF_THE_COMMAND_LINE_CHOICE_FOR_A_KEY_THAT_ALREADY_EXISTS_IN_PIV_SLOT_9A_OF_A_YUBIKEY:
    say(f"next, on the key machine: record_a_level_b_signature_from_a_yubikey_piv_slot_9a_on_this_machine.py sign --challenge {challenge_wire_text} --helper-binary-path <oneid-enroll> "
        f"--expected-helper-sha256 <its sha-256> --piv-serial-number {chain['facts_that_the_attestation_certificate_states']['serial_number']}   (save the report as {NAME_OF_THE_FILE_OF_THE_SIGNATURE_REPORT_IN_THE_SESSION_DIRECTORY})")
  else:
    say(f"next, on the key machine: sign_with_the_tpm_key {name_of_the_key_for_the_request['windows_key_name']} delete {challenge_integer}   (save the report as sign_report.json)")


def read_the_hardware_facts_of_the_session(session_directory: Path, request: Dict[str, Any]) -> Dict[str, Any]:
  """Reads the reports of the key machine and refuses anything that does not fit together: the same key in all the reports, the challenge that was asked for, a digest that the library AND hashlib agree on, a
  signature that the library and OpenSSL accept, and a key that was deleted afterwards."""
  from cryptography.hazmat.primitives import hashes
  from cryptography.hazmat.primitives.asymmetric import ec
  from cryptography.hazmat.primitives.asymmetric.utils import Prehashed, encode_dss_signature
  create_report = read_a_json_file(session_directory / "create_report.json")
  sign_report = read_a_json_file(session_directory / "sign_report.json")
  machine_facts = read_a_json_file(session_directory / "machine_facts.json")
  if create_report["public_json_web_key"] != request["public_json_web_key"] or sign_report["public_json_web_key"] != request["public_json_web_key"]:
    raise AssertionError("the public key in the reports of the key machine is not the key that the list was built from")
  if sign_report["windows_key_name"] != request["windows_key_name"] or sign_report["the_key_was_deleted_from_the_device_afterwards"] is not True:
    raise AssertionError("the signing report is not for the recorded key, or does not say that the key was deleted afterwards")
  if len(sign_report["records"]) != 1 or sign_report["records"][0]["challenge_decimal"] != request["challenge_decimal"]:
    raise AssertionError("the signing report does not hold exactly one signature over the requested challenge")
  signed_record = sign_report["records"][0]
  digest_octets = bytes.fromhex(signed_record["digest_hexadecimal"])
  challenge_integer = int(request["challenge_decimal"], 10)
  hashlib_digest = hashlib.sha256(b"airs-zkpr-v1/level-b-challenge" + b"\x00" + challenge_integer.to_bytes(32, "big")).digest()
  if not (digest_octets == compute_the_level_b_challenge_digest_octets(challenge_integer) == hashlib_digest == bytes.fromhex(request["digest_hexadecimal_that_the_library_expects_to_be_signed"])):
    raise AssertionError("the digest that the device signed is not the digest of the challenge (library, hashlib and the request must agree)")
  signature_octets = bytes.fromhex(signed_record["signature_r_then_s_hexadecimal"])
  if len(signature_octets) != 64:
    raise AssertionError("the signature is not 64 octets (r then s)")
  hardware_public_key = read_a_hardware_public_key_from_a_json_web_key_or_refuse(request["public_json_web_key"], HARDWARE_KEY_TYPE_NAME)
  if verify_a_hardware_signature_over_the_challenge_digest(hardware_public_key, digest_octets, signature_octets) is not True:
    raise AssertionError("the library says that the device's signature is not valid")
  openssl_key = ec.EllipticCurvePublicNumbers(hardware_public_key.p256_public_point_x, hardware_public_key.p256_public_point_y, ec.SECP256R1()).public_key()
  openssl_key.verify(encode_dss_signature(int.from_bytes(signature_octets[:32], "big"), int.from_bytes(signature_octets[32:], "big")), digest_octets, ec.ECDSA(Prehashed(hashes.SHA256())))
  return {"digest_octets": digest_octets, "signature_octets": signature_octets, "create_report": create_report, "sign_report": sign_report, "machine_facts": machine_facts}


def read_the_facts_that_a_yubico_attestation_certificate_states(attestation_certificate: Any) -> Dict[str, Any]:
  """The facts that the YubiKey states about the key in its attestation certificate: firmware version, serial number, PIN policy, touch policy and form factor (extensions of the Yubico arc 1.3.6.1.4.1.41482.3;
  https://developers.yubico.com/PIV/Introduction/PIV_attestation.html). Each value is read from the raw extension octets, and an extension that is missing or has another length than Yubico documents is refused."""
  from cryptography import x509
  raw_values_by_object_identifier = {extension.oid.dotted_string: bytes(extension.value.value) for extension in attestation_certificate.extensions if isinstance(extension.value, x509.UnrecognizedExtension)}
  firmware_octets = raw_values_by_object_identifier.get(OBJECT_IDENTIFIER_OF_THE_YUBICO_EXTENSION_THAT_STATES_THE_FIRMWARE_VERSION_AS_THREE_OCTETS)
  serial_octets = raw_values_by_object_identifier.get(OBJECT_IDENTIFIER_OF_THE_YUBICO_EXTENSION_THAT_STATES_THE_SERIAL_NUMBER_AS_A_DER_INTEGER)
  policy_octets = raw_values_by_object_identifier.get(OBJECT_IDENTIFIER_OF_THE_YUBICO_EXTENSION_THAT_STATES_THE_PIN_POLICY_AND_THE_TOUCH_POLICY_AS_TWO_OCTETS)
  form_factor_octets = raw_values_by_object_identifier.get(OBJECT_IDENTIFIER_OF_THE_YUBICO_EXTENSION_THAT_STATES_THE_FORM_FACTOR_AS_ONE_OCTET)
  if firmware_octets is None or len(firmware_octets) != 3:
    raise AssertionError("the attestation certificate does not state the firmware version as three octets (1.3.6.1.4.1.41482.3.3)")
  if serial_octets is None or len(serial_octets) < 3 or serial_octets[0] != 0x02 or serial_octets[1] != len(serial_octets) - 2 or serial_octets[2] & 0x80:
    raise AssertionError("the attestation certificate does not state the serial number as a short non-negative DER INTEGER (1.3.6.1.4.1.41482.3.7)")
  if policy_octets is None or len(policy_octets) != 2:
    raise AssertionError("the attestation certificate does not state the PIN policy and the touch policy as two octets (1.3.6.1.4.1.41482.3.8)")
  if form_factor_octets is None or len(form_factor_octets) != 1:
    raise AssertionError("the attestation certificate does not state the form factor as one octet (1.3.6.1.4.1.41482.3.9)")
  return {
    "firmware_version_text": f"{firmware_octets[0]}.{firmware_octets[1]}.{firmware_octets[2]}", "serial_number": int.from_bytes(serial_octets[2:], "big"),
    "personal_identification_number_policy_code": policy_octets[0],
    "personal_identification_number_policy_text": NAMES_OF_THE_PIN_POLICIES_OF_A_YUBIKEY_BY_THE_OCTET_THAT_YUBICO_DOCUMENTS.get(policy_octets[0], "not documented"),
    "touch_policy_code": policy_octets[1], "touch_policy_text": NAMES_OF_THE_TOUCH_POLICIES_OF_A_YUBIKEY_BY_THE_OCTET_THAT_YUBICO_DOCUMENTS.get(policy_octets[1], "not documented"),
    "form_factor_code": form_factor_octets[0], "form_factor_text": NAMES_OF_THE_FORM_FACTORS_OF_A_YUBIKEY_BY_THE_OCTET_THAT_YUBICO_DOCUMENTS.get(form_factor_octets[0], "not documented")}


def read_the_yubikey_attestation_chain_and_check_it_or_refuse(attestation_report: Dict[str, Any], yubico_root_certificate_file: Path) -> Dict[str, Any]:
  """Parses the two certificates of the report of the key machine and the Yubico root certificate in the given file, and refuses unless: the attestation certificate is the one of PIV slot 9a and its issuer is the
  subject of the intermediate certificate; the intermediate certificate is `Yubico PIV Attestation` and its issuer is the Yubico PIV root; the root certificate is self-issued and has the name that Yubico
  documents; every signature (RSA, PKCS#1 v1.5, SHA-256) verifies under the key of the next certificate; the root signs itself; every certificate is valid now; the attested key is a P-256 key. Returns the three
  certificates (objects and PEM text), the public key as a JSON Web Key and the facts that the attestation certificate states."""
  import base64
  from cryptography import x509
  from cryptography.hazmat.primitives import hashes, serialization
  from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
  from cryptography.x509.oid import NameOID
  from datetime import datetime, timezone
  leaf_certificate = x509.load_der_x509_certificate(base64.b64decode(attestation_report["attestation_certificate_of_slot_9a_in_der_form_base64"], validate=True))
  intermediate_certificate = x509.load_der_x509_certificate(base64.b64decode(attestation_report["attestation_intermediate_certificate_of_the_device_in_der_form_base64"], validate=True))
  root_certificate = x509.load_pem_x509_certificate(Path(yubico_root_certificate_file).read_bytes())

  def read_the_one_common_name_of(name: Any) -> str:
    common_names = name.get_attributes_for_oid(NameOID.COMMON_NAME)
    if len(common_names) != 1:
      raise AssertionError("a certificate name does not have exactly one common name")
    return str(common_names[0].value)
  if read_the_one_common_name_of(leaf_certificate.subject) != SUBJECT_COMMON_NAME_OF_THE_ATTESTATION_CERTIFICATE_OF_PIV_SLOT_9A:
    raise AssertionError("the attestation certificate is not the one that the YubiKey makes for slot 9a")
  if read_the_one_common_name_of(intermediate_certificate.subject) != SUBJECT_COMMON_NAME_OF_THE_ATTESTATION_INTERMEDIATE_CERTIFICATE_OF_A_YUBIKEY:
    raise AssertionError("the intermediate certificate of the device does not have the name `Yubico PIV Attestation`")
  if read_the_one_common_name_of(root_certificate.subject) != SUBJECT_COMMON_NAME_OF_THE_YUBICO_PIV_ROOT_CERTIFICATE_THAT_SIGNS_THE_INTERMEDIATES_OF_FIRMWARE_BEFORE_5_7_4:
    raise AssertionError("the root certificate does not have the name that Yubico documents")
  if leaf_certificate.issuer != intermediate_certificate.subject or intermediate_certificate.issuer != root_certificate.subject or root_certificate.issuer != root_certificate.subject:
    raise AssertionError("the issuer of a certificate is not the subject of the next certificate in the chain (or the root is not self-issued)")
  for certificate, issuer_certificate in ((leaf_certificate, intermediate_certificate), (intermediate_certificate, root_certificate), (root_certificate, root_certificate)):
    issuer_public_key = issuer_certificate.public_key()
    if not isinstance(issuer_public_key, rsa.RSAPublicKey) or not isinstance(certificate.signature_hash_algorithm, hashes.SHA256):
      raise AssertionError("a certificate of the chain is not signed with RSA and SHA-256")
    issuer_public_key.verify(certificate.signature, certificate.tbs_certificate_bytes, padding.PKCS1v15(), certificate.signature_hash_algorithm)  # raises InvalidSignature
  now = datetime.now(timezone.utc)
  for certificate in (leaf_certificate, intermediate_certificate, root_certificate):
    if not (certificate.not_valid_before_utc <= now <= certificate.not_valid_after_utc):
      raise AssertionError("a certificate of the chain is not valid now")
  attested_public_key = leaf_certificate.public_key()
  if not isinstance(attested_public_key, ec.EllipticCurvePublicKey) or attested_public_key.curve.name != "secp256r1":
    raise AssertionError("the attested key is not a P-256 key")
  public_numbers = attested_public_key.public_numbers()
  pem_texts = {name: certificate.public_bytes(serialization.Encoding.PEM).decode("ascii")
               for name, certificate in (("attestation_certificate_of_slot_9a", leaf_certificate), ("attestation_intermediate_certificate_of_the_device", intermediate_certificate), ("yubico_piv_root_certificate", root_certificate))}
  return {"leaf_certificate": leaf_certificate, "intermediate_certificate": intermediate_certificate, "root_certificate": root_certificate, "pem_texts_by_name": pem_texts,
          "public_json_web_key": encode_a_hardware_public_key_as_a_json_web_key(make_a_p256_hardware_public_key_or_refuse(public_numbers.x, public_numbers.y)),
          "facts_that_the_attestation_certificate_states": read_the_facts_that_a_yubico_attestation_certificate_states(leaf_certificate),
          "sha256_hexadecimal_of_the_root_certificate_in_der_form": hashlib.sha256(root_certificate.public_bytes(serialization.Encoding.DER)).hexdigest()}


def read_the_hardware_facts_of_a_yubikey_session(session_directory: Path, request: Dict[str, Any], yubico_root_certificate_file: Path) -> Dict[str, Any]:
  """The YubiKey counterpart of `read_the_hardware_facts_of_the_session`: reads the two reports of the key machine and refuses anything that does not fit together: the attestation chain (above), the key that the
  list was built from is the attested key, the challenge that was asked for, a message and a digest that the library AND hashlib agree on, the serial number of the helper's answer is the serial number that the
  attestation certificate states, the helper that signed is the helper whose version report was taken, and a signature (read from DER as the helper returned it) that the library accepts and that OpenSSL
  accepts both as a signature over the digest and as an ordinary ES256 signature over the message."""
  from cryptography.hazmat.primitives import hashes
  from cryptography.hazmat.primitives.asymmetric import ec
  from cryptography.hazmat.primitives.asymmetric.utils import Prehashed, encode_dss_signature
  attestation_report = read_a_json_file(session_directory / NAME_OF_THE_FILE_OF_THE_ATTESTATION_REPORT_IN_THE_SESSION_DIRECTORY)
  signature_report = read_a_json_file(session_directory / NAME_OF_THE_FILE_OF_THE_SIGNATURE_REPORT_IN_THE_SESSION_DIRECTORY)
  for report, name_of_the_report in ((attestation_report, "attestation"), (signature_report, "signature")):
    if report.get("device_kind") != NAME_OF_THE_DEVICE_KIND_OF_A_YUBIKEY_PIV_SLOT_9A_WITH_A_YUBICO_ATTESTATION_CHAIN:
      raise AssertionError(f"the {name_of_the_report} report is not a report of the device kind {NAME_OF_THE_DEVICE_KIND_OF_A_YUBIKEY_PIV_SLOT_9A_WITH_A_YUBICO_ATTESTATION_CHAIN}")
  chain = read_the_yubikey_attestation_chain_and_check_it_or_refuse(attestation_report, yubico_root_certificate_file)
  if chain["public_json_web_key"] != request["public_json_web_key"]:
    raise AssertionError("the key in the attestation certificate is not the key that the list was built from")
  if signature_report["challenge_wire_text"] != request["challenge_wire_text"]:
    raise AssertionError("the signature report is not for the requested challenge")
  challenge_integer = int(request["challenge_decimal"], 10)
  message_octets = b"airs-zkpr-v1/level-b-challenge" + b"\x00" + challenge_integer.to_bytes(32, "big")
  digest_octets = hashlib.sha256(message_octets).digest()
  if bytes.fromhex(signature_report["message_hexadecimal"]) != message_octets:
    raise AssertionError("the message that the helper signed is not the Level B message of the challenge")
  if not (digest_octets == compute_the_level_b_challenge_digest_octets(challenge_integer) == bytes.fromhex(request["digest_hexadecimal_that_the_library_expects_to_be_signed"])):
    raise AssertionError("the digest of the message is not the digest of the challenge (library, hashlib and the request must agree)")
  if signature_report.get("report_format") != "airs-zkpr-yubikey-piv-signature-report-v2" or signature_report.get("signer_kind") not in (
      NAME_OF_THE_SIGNER_KIND_THAT_STARTS_THE_ONE_ID_HELPER_PROGRAM, NAME_OF_THE_SIGNER_KIND_THAT_SENDS_THE_PIV_GENERAL_AUTHENTICATE_COMMAND_THROUGH_OPENSC_TOOL):
    raise AssertionError("the signature report does not have the format or a signer kind that this maker knows")
  if signature_report["signature_scheme_short_name_or_none_when_not_reported"] != "ES256":
    raise AssertionError("the signer did not report ES256 (ECDSA P-256 with SHA-256)")
  if signature_report["signer_kind"] == NAME_OF_THE_SIGNER_KIND_THAT_STARTS_THE_ONE_ID_HELPER_PROGRAM:
    if signature_report["algorithm_text_as_reported_by_the_signer_or_none"] != "ECDSA-SHA256":
      raise AssertionError("the helper did not report ECDSA-SHA256")
    if str(signature_report["public_facts_reported_by_the_signer"].get("serial_number")) != str(chain["facts_that_the_attestation_certificate_states"]["serial_number"]):
      raise AssertionError("the serial number in the helper's answer is not the serial number that the attestation certificate states")
    if signature_report["sha256_hexadecimal_of_the_helper_file"] != signature_report["helper_version_report"].get("sha256_hexadecimal_of_the_helper_file"):
      raise AssertionError("the helper file that signed is not the helper file whose version report was taken")
  else:
    expected_apdu_hexadecimal = HEXADECIMAL_OF_THE_APDU_THAT_ASKS_SLOT_9A_TO_SIGN_A_32_OCTET_DIGEST_WITH_ECDSA_P256_BEFORE_THE_DIGEST + digest_octets.hex().upper() + "00"
    if signature_report["apdu_hexadecimal_that_asked_slot_9a_to_sign_the_sha256_of_the_message"] != expected_apdu_hexadecimal or signature_report["status_word_hexadecimal_of_that_apdu"] != "9000":
      raise AssertionError("the command that was sent to the device is not GENERAL AUTHENTICATE for slot 9a over the digest of the message, or its status word is not 9000")
    if not str(signature_report.get("reason_the_helper_was_not_used", "")).strip():
      raise AssertionError("the report does not say why the helper was not used")
  signature_as_the_helper_returned_it = bytes.fromhex(signature_report["signature_exactly_as_the_signer_returned_it_hexadecimal"])
  signature_r, signature_s = read_an_ecdsa_p256_signature_from_octets_or_refuse(signature_as_the_helper_returned_it)
  signature_octets = signature_r.to_bytes(32, "big") + signature_s.to_bytes(32, "big")
  hardware_public_key = read_a_hardware_public_key_from_a_json_web_key_or_refuse(request["public_json_web_key"], HARDWARE_KEY_TYPE_NAME)
  if verify_a_hardware_signature_over_the_challenge_digest(hardware_public_key, digest_octets, signature_octets) is not True:
    raise AssertionError("the library says that the device's signature is not valid")
  openssl_key = ec.EllipticCurvePublicNumbers(hardware_public_key.p256_public_point_x, hardware_public_key.p256_public_point_y, ec.SECP256R1()).public_key()
  signature_in_der_form = encode_dss_signature(signature_r, signature_s)
  openssl_key.verify(signature_in_der_form, digest_octets, ec.ECDSA(Prehashed(hashes.SHA256())))
  openssl_key.verify(signature_in_der_form, message_octets, ec.ECDSA(hashes.SHA256()))  # the same signature as an ordinary ES256 signature over the message
  return {"digest_octets": digest_octets, "signature_octets": signature_octets, "attestation_report": attestation_report, "signature_report": signature_report, "chain": chain,
          "signature_as_the_helper_returned_it": signature_as_the_helper_returned_it}


def build_the_device_member_of_the_record_of_a_yubikey(facts: Dict[str, Any], source_of_the_yubico_root_certificate_text: str) -> Dict[str, Any]:
  """The `device` member for a YubiKey: public data only (the three certificates, the facts that the attestation states, what the helper answered and which helper it was)."""
  attestation_report, signature_report, chain = facts["attestation_report"], facts["signature_report"], facts["chain"]
  machine = attestation_report["machine"]
  return {
    "kind": NAME_OF_THE_DEVICE_KIND_OF_A_YUBIKEY_PIV_SLOT_9A_WITH_A_YUBICO_ATTESTATION_CHAIN,
    "machine_label": f"{attestation_report['machine_alias_given_by_the_caller']} (a {machine['system']} machine with a YubiKey)",
    "operating_system_text": f"{machine['system']} {machine['release']} {machine['version']}", "piv_slot": "9a",
    "key_was_created_in_the_device_by_the_session": False, "the_key_stays_in_the_device": True, "the_key_is_enrolled_to_a_1id_identity": False,
    "attestation": {
      "attestation_certificate_of_slot_9a_pem": chain["pem_texts_by_name"]["attestation_certificate_of_slot_9a"],
      "attestation_intermediate_certificate_of_the_device_pem": chain["pem_texts_by_name"]["attestation_intermediate_certificate_of_the_device"],
      "yubico_piv_root_certificate_pem": chain["pem_texts_by_name"]["yubico_piv_root_certificate"],
      "sha256_hexadecimal_of_the_yubico_piv_root_certificate_in_der_form": chain["sha256_hexadecimal_of_the_root_certificate_in_der_form"],
      "source_of_the_yubico_piv_root_certificate_text": source_of_the_yubico_root_certificate_text,
      "facts_that_the_attestation_certificate_states": chain["facts_that_the_attestation_certificate_states"],
      "read_at_unix_seconds": attestation_report["made_at_unix_seconds"],
      "commands_sent_to_the_device_and_the_status_words_of_the_answers": attestation_report["commands_sent_to_the_device_and_the_status_words_of_the_answers"],
      "readers_listed_by_opensc_tool_text": attestation_report["readers_listed_by_opensc_tool_text"]},
    "signer": build_the_signer_member_of_the_record_of_a_yubikey(facts),
    "signed_at_unix_seconds": signature_report["signed_at_unix_seconds"]}


def build_the_signer_member_of_the_record_of_a_yubikey(facts: Dict[str, Any]) -> Dict[str, Any]:
  """What the record says about what signed: the 1id helper program (its file, hash, version and answer) or, when the helper could not be used, the PIV command that opensc-tool sent and the reason."""
  signature_report = facts["signature_report"]
  members_that_every_kind_has = {
    "signer_kind": signature_report["signer_kind"], "signature_exactly_as_the_signer_returned_it_hexadecimal": facts["signature_as_the_helper_returned_it"].hex(), "seconds_the_signer_took": signature_report["seconds_the_signer_took"]}
  if signature_report["signer_kind"] == NAME_OF_THE_SIGNER_KIND_THAT_STARTS_THE_ONE_ID_HELPER_PROGRAM:
    return {
      **members_that_every_kind_has,
      "program_file_name": signature_report["helper_binary_file_name"], "sha256_hexadecimal_of_the_program_file": signature_report["sha256_hexadecimal_of_the_helper_file"],
      "version_report": {name: value for name, value in signature_report["helper_version_report"].items() if isinstance(value, (str, int, float, bool)) or value is None},
      "command_shape": "<program> sign --json --type yubikey --nonce <base64 of the message> --serial <serial number>", "route_name": signature_report["route_name"],
      "algorithm_text_in_the_answer": signature_report["algorithm_text_as_reported_by_the_signer_or_none"], "serial_number_in_the_answer": signature_report["public_facts_reported_by_the_signer"].get("serial_number"),
      "sha256_hexadecimal_of_the_device_facing_module_file": signature_report["sha256_hexadecimal_of_the_device_facing_module_file"],
      "sha256_hexadecimal_of_the_driver_file": signature_report["sha256_hexadecimal_of_the_driver_file"]}
  return {
    **members_that_every_kind_has, "reason_the_helper_was_not_used": signature_report["reason_the_helper_was_not_used"],
    "apdu_hexadecimal_that_asked_slot_9a_to_sign_the_sha256_of_the_message": signature_report["apdu_hexadecimal_that_asked_slot_9a_to_sign_the_sha256_of_the_message"],
    "status_word_hexadecimal_of_that_apdu": signature_report["status_word_hexadecimal_of_that_apdu"], "readers_listed_by_opensc_tool_text": signature_report["readers_listed_by_opensc_tool_text"]}


def make_the_presentation_with_the_python_library(world: level_b_helpers.LevelBTestWorld, request: Dict[str, Any], facts: Dict[str, Any]) -> Dict[str, Any]:
  """The Python library's prover, given a signer that replays the recorded signature for the recorded digest and refuses every other digest. Returns the presentation, the seconds and the digests that
  the signer was asked for (the caller requires exactly one: the recorded digest)."""
  signer, digests_that_the_prover_asked_to_sign = make_a_signer_that_returns_the_recorded_signature_for_the_recorded_digest_only(facts["digest_octets"], facts["signature_octets"])
  hardware_public_key = read_a_hardware_public_key_from_a_json_web_key_or_refuse(request["public_json_web_key"], HARDWARE_KEY_TYPE_NAME)
  say("the Python library makes the real proof (about four minutes) ...")
  started = time.monotonic()
  presentation = library_package.create_scoped_nickname_with_hardware_key_presentation(
    hardware_key_type_name=HARDWARE_KEY_TYPE_NAME, secret_scalar=world.secrets_by_position[POSITION_OF_THE_MEMBER_WHOSE_KEY_IS_THE_HARDWARE_KEY], hardware_public_key=hardware_public_key, hardware_signer=signer,
    published_list_text=world.published_list_text, signed_root_record=world.signed_root_record, trusted_publisher_public_keys_hexadecimal=[world.publisher_public_key_hexadecimal],
    relying_party_origin=r1_to_r8_maker.ORIGIN_OF_THE_VERIFIER, nickname_period=r1_to_r8_maker.PERIOD_OF_THE_VERIFIER, challenge=request["challenge_wire_text"],
    minimum_list_size=NUMBER_OF_MEMBERS_OF_THE_WORLD, maximum_root_age_in_seconds=86400, now_unix_seconds=r1_to_r8_maker.NOW_UNIX_SECONDS_OF_THE_VERIFIER,
    groth16_proof_generation_engine=level_b_helpers.ProofEngineThatRecordsTheCircuitInputsAndMakesTheRealProof())
  seconds_of_the_proof = time.monotonic() - started
  if digests_that_the_prover_asked_to_sign != [facts["digest_octets"].hex()]:
    raise AssertionError(f"the Python prover asked the signer for something other than exactly the recorded digest: {digests_that_the_prover_asked_to_sign}")
  return {"made_by": "python", "seconds_of_the_proof": round(seconds_of_the_proof, 1), "digests_that_the_prover_asked_the_signer_to_sign_hexadecimal": digests_that_the_prover_asked_to_sign,
          "presentation": presentation}


def make_the_presentation_with_the_javascript_library(world: level_b_helpers.LevelBTestWorld, request: Dict[str, Any], facts: Dict[str, Any]) -> Dict[str, Any]:
  """The JavaScript library's prover (through the project's Node driver, which builds the stand-in signer `return_octets`: the recorded signature as it is) and the digests that its signer was given."""
  options = level_b_helpers.make_the_base_options_of_a_creation_case(world, POSITION_OF_THE_MEMBER_WHOSE_KEY_IS_THE_HARDWARE_KEY, request["challenge_wire_text"], engine="real")
  options["signer"] = {"behavior": "return_octets", "octets_hexadecimal": facts["signature_octets"].hex()}
  options["relying_party_origin"], options["nickname_period"] = r1_to_r8_maker.ORIGIN_OF_THE_VERIFIER, r1_to_r8_maker.PERIOD_OF_THE_VERIFIER
  options["minimum_list_size"], options["now_unix_seconds"] = NUMBER_OF_MEMBERS_OF_THE_WORLD, r1_to_r8_maker.NOW_UNIX_SECONDS_OF_THE_VERIFIER
  say("the JavaScript library makes the real proof (about four minutes) ...")
  outcome = level_b_helpers.run_creation_cases_in_javascript(
    world, [{"name": "the JavaScript library makes the presentation from the recorded signature", "hardware_key_type_name": HARDWARE_KEY_TYPE_NAME, "options": options}],
    "level_b_hardware_key_record_javascript_prover", node_heap_megabytes=12000, wall_clock_timeout_seconds=7200.0)[0]
  if outcome.get("ok") is not True:
    raise AssertionError(f"the JavaScript prover did not make a presentation from the recorded signature: {outcome}")
  if outcome["digests_received_hexadecimal"] != [facts["digest_octets"].hex()] or outcome["signer_call_count"] != 1:
    raise AssertionError(f"the JavaScript prover asked its signer for something other than exactly the recorded digest: {outcome['digests_received_hexadecimal']}")
  return {"made_by": "javascript", "seconds_of_the_proof": round(float(outcome["seconds"]), 1), "digests_that_the_prover_asked_the_signer_to_sign_hexadecimal": outcome["digests_received_hexadecimal"],
          "presentation": outcome["presentation"]}


def run_the_finish_step(session_directory: Path, output_file: Path, reuse_the_saved_presentations: bool,
                        device_kind_choice: str = NAME_OF_THE_COMMAND_LINE_CHOICE_FOR_A_KEY_THAT_THE_SESSION_CREATES_IN_THE_WINDOWS_TPM, yubico_root_certificate_file: Path = None,  # type: ignore[assignment]
                        source_of_the_yubico_root_certificate_text: str = "") -> None:
  request = read_a_json_file(session_directory / "request.json")
  the_device_is_a_yubikey = device_kind_choice == NAME_OF_THE_COMMAND_LINE_CHOICE_FOR_A_KEY_THAT_ALREADY_EXISTS_IN_PIV_SLOT_9A_OF_A_YUBIKEY
  if the_device_is_a_yubikey:
    if yubico_root_certificate_file is None or not source_of_the_yubico_root_certificate_text.strip():
      raise SystemExit("--yubico-root-certificate-file and --source-of-the-yubico-root-certificate-text are needed for the device kind yubikey-piv")
    facts = read_the_hardware_facts_of_a_yubikey_session(session_directory, request, yubico_root_certificate_file)
    say("the reports of the key machine fit together: attestation chain valid, attested key = list key, digest = library = hashlib, signature valid for the library and OpenSSL (over the digest and as ES256 over the message)")
  else:
    facts = read_the_hardware_facts_of_the_session(session_directory, request)
    say("the reports of the key machine fit together: same key, digest = library = hashlib, signature valid for the library and OpenSSL, key deleted afterwards")
  world = build_the_world_whose_first_member_has_this_hardware_key(request["public_json_web_key"])
  if world.signed_root_record["root"] != request["list_root_wire_text"]:
    raise AssertionError("the list that this run builds is not the list that the request was made for (the world is not deterministic?)")
  verifier_options = {"relying_party_origin": r1_to_r8_maker.ORIGIN_OF_THE_VERIFIER, "nickname_period": r1_to_r8_maker.PERIOD_OF_THE_VERIFIER, "expected_challenge": request["challenge_wire_text"],
                      "minimum_list_size": NUMBER_OF_MEMBERS_OF_THE_WORLD, "maximum_root_age_in_seconds": 86400, "now_unix_seconds": r1_to_r8_maker.NOW_UNIX_SECONDS_OF_THE_VERIFIER}
  made_presentations = []
  for language_name in ("python", "javascript"):
    path_of_the_saved_presentation = session_directory / f"presentation_made_by_the_{language_name}_library.json"
    if reuse_the_saved_presentations and path_of_the_saved_presentation.exists():
      made_presentations.append(read_a_json_file(path_of_the_saved_presentation))
      say(f"reusing the saved presentation of the {language_name} library ({path_of_the_saved_presentation.name})")
      continue
    made = (make_the_presentation_with_the_python_library if language_name == "python" else make_the_presentation_with_the_javascript_library)(world, request, facts)
    path_of_the_saved_presentation.write_text(json.dumps(made, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    made_presentations.append(made)
    say(f"the {language_name} library made the real proof in {made['seconds_of_the_proof']:.0f} s; its signer was asked once, for the recorded digest")
  cases = [{"name": f"the presentation made by the {made['made_by']} library from the signature of the hardware key", "presentation": made["presentation"], "options": verifier_options,
            "hardware_key_type_name": HARDWARE_KEY_TYPE_NAME} for made in made_presentations]
  outcomes_of_python = level_b_helpers.run_verification_cases_in_python(world.publisher_public_key_hexadecimal, HARDWARE_KEY_TYPE_NAME, cases, [world.signed_root_record])
  outcomes_of_javascript = level_b_helpers.run_verification_cases_in_javascript(world.publisher_public_key_hexadecimal, HARDWARE_KEY_TYPE_NAME, cases, [world.signed_root_record], "level_b_hardware_key_record_verify")
  for language_name, outcomes in (("Python", outcomes_of_python), ("JavaScript", outcomes_of_javascript)):
    for outcome, made in zip(outcomes, made_presentations):
      if outcome.get("ok") is not True or outcome["result"]["is_valid"] is not True or outcome["result"]["nickname"] != made["presentation"]["nickname"]:
        raise AssertionError(f"the {language_name} library does not accept the presentation made by the {made['made_by']} library: {outcome}")
  say("the Python library and the JavaScript library both accept both presentations")
  if the_device_is_a_yubikey:
    text_about_the_signer = (TEXT_ABOUT_THE_SIGNER_OF_A_YUBIKEY_RECORD_WHEN_THE_ONE_ID_HELPER_SIGNED if facts["signature_report"]["signer_kind"] == NAME_OF_THE_SIGNER_KIND_THAT_STARTS_THE_ONE_ID_HELPER_PROGRAM
                             else TEXT_ABOUT_THE_SIGNER_OF_A_YUBIKEY_RECORD_WHEN_A_PIV_COMMAND_WAS_SENT_BY_OPENSC_TOOL)
    text_of_what_the_record_shows, text_of_the_test_data_warning = TEXT_THAT_SAYS_WHAT_A_YUBIKEY_RECORD_SHOWS + text_about_the_signer, TEXT_THAT_SAYS_THIS_IS_TEST_DATA_OF_A_YUBIKEY_RECORD
    device_member_of_the_record = build_the_device_member_of_the_record_of_a_yubikey(facts, source_of_the_yubico_root_certificate_text.strip())
  else:
    create_report, sign_report = facts["create_report"], facts["sign_report"]
    text_of_what_the_record_shows, text_of_the_test_data_warning = TEXT_THAT_SAYS_WHAT_THE_RECORD_SHOWS, TEXT_THAT_SAYS_THIS_IS_TEST_DATA
    device_member_of_the_record = {
      "kind": create_report["device_kind"], "machine_label": "rog (a Windows laptop with a TPM)", "operating_system_text": facts["machine_facts"]["operating_system_text"],
      "windows_key_name": create_report["windows_key_name"], "key_was_created_in_the_device_by_the_session": True,
      "properties_that_windows_reports_about_the_key_when_it_signed": sign_report["properties_that_windows_reports_about_the_key"],
      "properties_that_windows_reported_when_the_key_was_created": create_report["properties_that_windows_reports_about_the_key"],
      "created_at_unix_seconds": create_report["created_at_unix_seconds"], "signed_at_unix_seconds": sign_report["signed_at_unix_seconds"], "the_key_was_deleted_from_the_device_after_signing": True}
  record = {
    "record_format": FORMAT_TEXT_OF_THE_RECORD, "recipe_name": RECIPE_NAME, "parameters_directory": PARAMETERS_DIRECTORY_NAME,
    "verification_key_sha256_hexadecimal": r1_to_r8_maker.compute_sha256_hexadecimal_of_a_file(PROJECT_ROOT / "parameters" / PARAMETERS_DIRECTORY_NAME / "verification_key.json"),
    "what_the_record_does_and_does_not_show": text_of_what_the_record_shows, "test_data_warning": text_of_the_test_data_warning,
    "device": device_member_of_the_record,
    "public_json_web_key": request["public_json_web_key"], "hardware_key_type_name": HARDWARE_KEY_TYPE_NAME,
    "challenge_wire_text": request["challenge_wire_text"], "challenge_decimal": request["challenge_decimal"], "signed_message_digest_hexadecimal": facts["digest_octets"].hex(),
    "signature_r_then_s_hexadecimal": facts["signature_octets"].hex(),
    "world": {
      "world_name": world.world_name, "list_name": world.list_name, "list_version": world.list_version, "tree_depth": world.tree_depth, "number_of_members": NUMBER_OF_MEMBERS_OF_THE_WORLD,
      "position_of_the_member_whose_key_is_the_hardware_key": POSITION_OF_THE_MEMBER_WHOSE_KEY_IS_THE_HARDWARE_KEY, "rule_for_the_keys_of_all_the_other_members": TEXT_OF_THE_RULE_FOR_THE_KEYS_OF_THE_OTHER_MEMBERS,
      "published_list_text": world.published_list_text,
      "signed_root_record": world.signed_root_record, "trusted_publisher_public_key_hexadecimal": world.publisher_public_key_hexadecimal},
    "verifier_options": verifier_options,
    "presentations": made_presentations,
    "how_the_presentations_were_made": "each library's create_scoped_nickname_with_hardware_key_presentation was given a signer that returns the recorded signature (the Python signer refuses every digest but "
                                       "the recorded one; the JavaScript signer is given the recorded signature as it is and its digests are recorded); both presentations were accepted by both libraries when this record was made"}
  output_file.parent.mkdir(parents=True, exist_ok=True)
  temporary_path = output_file.with_suffix(".json.part")
  temporary_path.write_text(json.dumps(record, indent=1, sort_keys=True, ensure_ascii=True) + "\n", encoding="utf-8")
  temporary_path.replace(output_file)
  say(f"wrote {output_file}")


def main() -> int:
  parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
  parser.add_argument("step", choices=["prepare", "finish"])
  parser.add_argument("--session-directory", default=str(DEFAULT_SESSION_DIRECTORY))
  parser.add_argument("--output-file", default=None, help="default: the record of the rog laptop for windows-tpm, the record of the machine cdc for yubikey-piv")
  parser.add_argument("--device-kind", choices=[NAME_OF_THE_COMMAND_LINE_CHOICE_FOR_A_KEY_THAT_THE_SESSION_CREATES_IN_THE_WINDOWS_TPM, NAME_OF_THE_COMMAND_LINE_CHOICE_FOR_A_KEY_THAT_ALREADY_EXISTS_IN_PIV_SLOT_9A_OF_A_YUBIKEY],
                      default=NAME_OF_THE_COMMAND_LINE_CHOICE_FOR_A_KEY_THAT_THE_SESSION_CREATES_IN_THE_WINDOWS_TPM)
  parser.add_argument("--yubico-root-certificate-file", default=None, help="yubikey-piv: the PEM file of the Yubico PIV root certificate (the chain of the device must verify under it)")
  parser.add_argument("--source-of-the-yubico-root-certificate-text", default="",
                      help="yubikey-piv, `finish`: where the root certificate came from and how it was checked (stored in the record)")
  parser.add_argument("--reuse-the-saved-presentations", action="store_true",
                      help="`finish` saves each real proof in the session directory as soon as it is made (a proof takes four minutes); with this flag a saved proof is used again, e.g. after a failure in a later step")
  arguments = parser.parse_args()
  session_directory = Path(arguments.session_directory)
  session_directory.mkdir(parents=True, exist_ok=True)
  the_device_is_a_yubikey = arguments.device_kind == NAME_OF_THE_COMMAND_LINE_CHOICE_FOR_A_KEY_THAT_ALREADY_EXISTS_IN_PIV_SLOT_9A_OF_A_YUBIKEY
  yubico_root_certificate_file = None if arguments.yubico_root_certificate_file is None else Path(arguments.yubico_root_certificate_file)
  output_file = Path(arguments.output_file) if arguments.output_file is not None else (DEFAULT_OUTPUT_FILE_OF_A_YUBIKEY_RECORD if the_device_is_a_yubikey else DEFAULT_OUTPUT_FILE)
  if arguments.step == "prepare":
    run_the_prepare_step(session_directory, arguments.device_kind, yubico_root_certificate_file)
  else:
    run_the_finish_step(session_directory, output_file, arguments.reuse_the_saved_presentations, arguments.device_kind, yubico_root_certificate_file, arguments.source_of_the_yubico_root_certificate_text)
  return 0


if __name__ == "__main__":
  sys.exit(main())
