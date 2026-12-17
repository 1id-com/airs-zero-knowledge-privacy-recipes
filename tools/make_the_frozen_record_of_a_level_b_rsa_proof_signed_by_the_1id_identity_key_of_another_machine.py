"""Makes the FROZEN RECORD of gate C6.9: a real Level B (RSA-2048) presentation whose hardware signature was made by the KEY OF THE 1ID IDENTITY of ANOTHER machine (the Windows laptop `rog`: the TPM attestation
key that signs for its `urn:aid:...`), through the helper program of the 1id software, as the human asked in the answer to Q5 (DECISIONS F-Q5 and F58).

A MAKER RUN BY HAND, NEVER BY A GATE (a Groth16 proof is random; the key must be used by a person or an agent who has the machine). Gate C6.9 reads the frozen record and checks everything that can be checked
again offline. The shape follows tools/make_the_frozen_record_of_a_level_b_proof_signed_by_a_hardware_key_on_another_machine.py (gate C6.7, a P-256 key made for the purpose), with one difference that is the
point: the key here is not made for this record. It is the key that the 1id identity of the machine already has, and it is used through the 1id software, not through the operating system's key store.

THE SESSION, in the order of the steps (`the key machine` holds the key and the 1id software; `the library machine` is this one, which holds the library and the proving key):
  1. key machine : `describe` of tools/hardware_signers_for_level_b/sign_a_level_b_challenge_with_the_one_id_identity_signer_on_this_machine.py prints the PUBLIC facts of the identity (the URN, the
                   certificate chains as PEM text, the helper program's version and SHA-256, the hash of the two files of the tool). Save the output as <session directory>/describe_report.json.
  2. library machine : `prepare` (below): the identity key is read from the leaf certificate of the identity chain (by the library's own adapter code); a list of 100 test members is built in which member 0
                   holds that key and each of the other 99 holds a filler RSA modulus; a fresh challenge is chosen; the request is written as <session directory>/request.json.
  3. key machine : `sign --challenge <the challenge>` of the same tool: it builds the Level B message ITSELF from the challenge and asks the 1id helper (`oneid-enroll sign --json --type tpm --nonce ...`) to
                   sign it; it prints the signature and the facts. Save the output as <session directory>/sign_report.json.
  4. library machine : `finish` (below): the reports are checked against each other and against the request (same identity, same files, same challenge, the message from the library AND from hashlib,
                   the signature with the library, with `cryptography` and with textbook RSA); then the library-facing ADAPTER of EACH library (Python, JavaScript) is given a message signer that replays the
                   recorded answer of the helper for exactly the recorded message and refuses any other, and its digest signer is handed to the prover: two real proofs are made (about 12 s each); both
                   presentations are verified by the Python and by the JavaScript library; the record is written to evidence/level_b_identity_signer_records/.
                   (`--reuse-the-saved-presentations` skips the proofs when a previous `finish` saved them as <session directory>/presentation_made_by_the_*.json.)
The record holds only public data: the certificate chain, the public key, the challenge, the message, the signature, the presentations, the list and its signed root, and the two reports of the key machine
(the name of the helper's file, not its folder). The member's secret is test data that anyone can derive from the public seed text of the world and is not stored.

WHAT THE RECORD CAN PROVE AND WHAT IT CANNOT is written into the record itself (`what_the_record_does_and_does_not_show`). The claim rests on the NICKNAME of the presentations (it is the nickname of member 0, whose
test secret is public), not on the other members' keys: the filler moduli of the other members are not claimed to be keys that nobody can sign with.

  .venv312/bin/python tools/make_the_frozen_record_of_a_level_b_rsa_proof_signed_by_the_1id_identity_key_of_another_machine.py prepare [--session-directory build/level_b_identity_signer_session]
  .venv312/bin/python -u tools/make_the_frozen_record_of_a_level_b_rsa_proof_signed_by_the_1id_identity_key_of_another_machine.py finish [--session-directory ...] [--output-file evidence/level_b_identity_signer_records/tpm_identity_key_of_the_rog_laptop.json]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "python"))
sys.path.insert(0, str(PROJECT_ROOT / "tools"))

import generate_test_vectors_for_recipes_r1_to_r8 as r1_to_r8_maker  # noqa: E402  (its constants name the clock, origin and period of the verifier of the vectors)
import phase2_gate_helpers as phase_two_helpers  # noqa: E402
import phase6_gate_helpers as level_b_helpers  # noqa: E402
import airs_zero_knowledge_privacy_recipes as library_package  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.baby_jubjub_embedded_curve_arithmetic import derive_public_key_point_from_canonical_secret_scalar  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.hardware_key_arithmetic_for_level_b import (  # noqa: E402
  compute_the_hardware_bound_list_leaf, compute_the_hardware_key_hash_of_a_key, compute_the_level_b_challenge_digest_octets, compute_the_level_b_signed_message_octets,
  encode_a_hardware_public_key_as_a_json_web_key, verify_a_hardware_signature_over_the_challenge_digest)
from airs_zero_knowledge_privacy_recipes.core.hash_uses_with_domain_separation_labels import compute_list_entry_from_public_key_point, compute_scoped_nickname  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.protocol_conventions_and_encodings import (  # noqa: E402
  build_scope_string_from_origin_and_period_text, convert_text_to_field_element_by_purpose, encode_field_element_as_wire_text)
from airs_zero_knowledge_privacy_recipes.core.published_list_files import PublishedList, render_published_list_text  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.signed_root_records import create_signed_root_record  # noqa: E402

NAME_OF_THE_WORLD_OF_THE_RECORD = "level_b_identity_signer_record_world"
NUMBER_OF_MEMBERS_OF_THE_WORLD = 100
POSITION_OF_THE_MEMBER_WHOSE_KEY_IS_THE_IDENTITY_KEY = 0
LIST_NAME_OF_THE_WORLD = "airs-test-list"
LIST_VERSION_OF_THE_WORLD = 1
HARDWARE_KEY_TYPE_NAME = "rsa_2048"
DEFAULT_SESSION_DIRECTORY = PROJECT_ROOT / "build" / "level_b_identity_signer_session"
DEFAULT_OUTPUT_FILE = PROJECT_ROOT / "evidence" / "level_b_identity_signer_records" / "tpm_identity_key_of_the_rog_laptop.json"
FORMAT_TEXT_OF_THE_RECORD = "airs-zkpr-level-b-identity-signer-record-v1"
FORMAT_NAME_OF_THE_DESCRIPTION_REPORT = "airs-zkpr-one-id-identity-description-v1"
FORMAT_NAME_OF_THE_SIGNATURE_REPORT = "airs-zkpr-one-id-identity-signature-v1"
PARAMETERS_DIRECTORY_NAME = "r1-level-b-rsa-2048-hardware-key"
RECIPE_NAME = "scoped-nickname-with-rsa-2048-hardware-key-presentation"
PATH_OF_THE_DEVICE_FACING_MODULE = PROJECT_ROOT / "python" / "airs_zero_knowledge_privacy_recipes" / "agent" / "one_id_identity_message_signers.py"
PATH_OF_THE_DRIVER_OF_THE_KEY_MACHINE = PROJECT_ROOT / "tools" / "hardware_signers_for_level_b" / "sign_a_level_b_challenge_with_the_one_id_identity_signer_on_this_machine.py"
# typed here again, from the specification text, and not imported (RFC 8017, section 9.2: the DER prefix of the DigestInfo of SHA-256)
DIGEST_INFO_PREFIX_OF_SHA256_IN_EMSA_PKCS1_V1_5 = bytes.fromhex("3031300d060960864801650304020105000420")
TEXT_THAT_STARTS_THE_LEVEL_B_SIGNED_MESSAGE = b"airs-zkpr-v1/level-b-challenge"
TEXT_THAT_SAYS_WHAT_THE_RECORD_SHOWS = (
  "SHOWS (and gate C6.9 checks again, offline): the public key at member 0 of the list is the key of the LEAF (the first certificate) of the identity certificate chain that the 1id software stored on the key "
  "machine, and the subject of that certificate is the identity URN; a signature over the Level B message of the recorded challenge was made through the helper program of the 1id software on the key machine "
  "(route `helper`, device type `tpm`; the helper's own answer names the scheme RSASSA-SHA256) and verifies under that key with the library, with `cryptography` and with textbook RSASSA-PKCS1-v1_5; the library-facing "
  "adapter of each language (Python, JavaScript) took that answer and made the signer that its prover uses, and each prover made a real Groth16 proof from it, which the Python library, the JavaScript library and "
  "snarkjs all accept; the nickname of both presentations is the nickname of member 0, whose test secret is public, so (if Groth16 is sound, RSASSA-PKCS1-v1_5 is unforgeable under the identity key and SHA-256 and "
  "Poseidon are collision resistant) a presentation with that nickname could not be made without a valid signature by the identity key over this challenge's message. "
  "DOES NOT SHOW: that the private key lives in a TPM (the helper names a TPM handle and the 1id software describes the key as a TPM attestation key, but the record holds no attestation that a third party could "
  "check); that the certificate chain leads to a root that anyone should trust (the gate checks that each certificate is signed by the next and does NOT trust the root); that the key was used without a person being "
  "present (the record shows only what the helper answered and how long it took). The other 99 members of the list hold filler moduli (odd 2048-bit numbers derived from public text); they are NOT claimed to "
  "be keys that nobody can sign with, and nothing above depends on that.")
TEXT_THAT_SAYS_THIS_IS_TEST_DATA = (
  "TEST DATA ONLY. The list, its members' secrets and the publisher key are derived from the public seed text of the world `level_b_identity_signer_record_world`; only the key of member 0 is a real key (its public "
  "part: the private key never left the device of the key machine and was never seen by this project), and the certificate chain is the public chain of a real identity. Level B parameters are DEVELOPMENT ONLY "
  "(DECISIONS F9).")


def say(text: str) -> None:
  print(text, flush=True)


def read_a_json_file(path: Path) -> Any:
  return json.loads(path.read_text(encoding="utf-8"))


def compute_the_sha256_hexadecimal_of_a_file(path: Path) -> str:
  return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def verify_an_rsassa_pkcs1_v1_5_sha256_signature_with_textbook_arithmetic(modulus: int, public_exponent: int, message_octets: bytes, signature_octets: bytes) -> bool:
  """RFC 8017, 8.2.2 and 9.2, written out with Python integers (no library): s^e mod n must be 0x00 0x01, 0xff padding, 0x00, the DigestInfo of SHA-256 and the digest of the message."""
  octet_count = (modulus.bit_length() + 7) // 8
  if len(signature_octets) != octet_count:
    return False
  signature_integer = int.from_bytes(signature_octets, "big")
  if signature_integer >= modulus:
    return False
  encoded_message = pow(signature_integer, public_exponent, modulus).to_bytes(octet_count, "big")
  digest_info = DIGEST_INFO_PREFIX_OF_SHA256_IN_EMSA_PKCS1_V1_5 + hashlib.sha256(message_octets).digest()
  expected_encoded_message = b"\x00\x01" + b"\xff" * (octet_count - 3 - len(digest_info)) + b"\x00" + digest_info
  return encoded_message == expected_encoded_message


def read_the_identity_key_of_the_description_report(description_report: Dict[str, Any]) -> Any:
  """The library's own adapter code reads the key: the leaf of the identity certificate chain (and refuses a key that Level B cannot use). This maker is the RSA one."""
  if description_report.get("report_format") != FORMAT_NAME_OF_THE_DESCRIPTION_REPORT:
    raise AssertionError("describe_report.json is not a description report of the tool of the key machine")
  chains = description_report["public_identity_facts"]["certificate_chain_pem_texts_by_name"]
  key_reading = library_package.read_the_level_b_public_key_of_the_one_id_identity_or_refuse(chains)
  if key_reading.hardware_public_key.key_type_name != HARDWARE_KEY_TYPE_NAME:
    raise AssertionError(f"the identity key is not an RSA-2048 key (it is {key_reading.hardware_public_key.key_type_name}); this maker makes the RSA record")
  return key_reading


def build_the_world_whose_first_member_has_the_identity_key(identity_public_json_web_key: Dict[str, str]) -> level_b_helpers.LevelBTestWorld:
  """A test world of 100 members, as `build_a_level_b_test_world` makes it (RSA filler moduli for everybody), in which member 0 holds the IDENTITY key. The list, its tree and the signed root are made
  from the changed key list by the same library functions."""
  base_world = level_b_helpers.build_a_level_b_test_world(
    NAME_OF_THE_WORLD_OF_THE_RECORD, HARDWARE_KEY_TYPE_NAME, NUMBER_OF_MEMBERS_OF_THE_WORLD, 0, LIST_NAME_OF_THE_WORLD, LIST_VERSION_OF_THE_WORLD, r1_to_r8_maker.WORLD_ISSUED_AT)
  public_json_web_keys = (dict(identity_public_json_web_key),) + tuple(base_world.hardware_public_json_web_keys_by_position[1:])
  leaves = []
  for secret, json_web_key in zip(base_world.secrets_by_position, public_json_web_keys):
    hardware_public_key = library_package.read_a_hardware_public_key_from_a_json_web_key_or_refuse(json_web_key, HARDWARE_KEY_TYPE_NAME)
    entry = compute_list_entry_from_public_key_point(derive_public_key_point_from_canonical_secret_scalar(secret))
    leaves.append(compute_the_hardware_bound_list_leaf(entry, compute_the_hardware_key_hash_of_a_key(hardware_public_key)))
  published_list = PublishedList(base_world.list_name, base_world.list_version, leaves)
  tree = published_list.build_merkle_tree(base_world.tree_depth)
  signed_root_record = create_signed_root_record(
    base_world.publisher_signing_seed_hexadecimal, base_world.list_name, base_world.list_version, published_list.number_of_live_entries, base_world.issued_at, base_world.tree_depth, tree.root)
  return base_world._replace(hardware_public_json_web_keys_by_position=public_json_web_keys, published_list_text=render_published_list_text(published_list), signed_root_record=signed_root_record)


def compute_the_nickname_of_member_zero_in_wire_text(world: level_b_helpers.LevelBTestWorld) -> str:
  scope_text = build_scope_string_from_origin_and_period_text(r1_to_r8_maker.ORIGIN_OF_THE_VERIFIER, r1_to_r8_maker.PERIOD_OF_THE_VERIFIER)
  scope_field_element = convert_text_to_field_element_by_purpose("scope", scope_text)
  return encode_field_element_as_wire_text(compute_scoped_nickname(scope_field_element, world.secrets_by_position[POSITION_OF_THE_MEMBER_WHOSE_KEY_IS_THE_IDENTITY_KEY]))


def run_the_prepare_step(session_directory: Path) -> None:
  description_report = read_a_json_file(session_directory / "describe_report.json")
  key_reading = read_the_identity_key_of_the_description_report(description_report)
  identity_public_json_web_key = encode_a_hardware_public_key_as_a_json_web_key(key_reading.hardware_public_key)
  world = build_the_world_whose_first_member_has_the_identity_key(identity_public_json_web_key)
  challenge_wire_text = phase_two_helpers.make_fresh_challenge_wire_text()
  challenge_integer = int(challenge_wire_text, 16)
  request = {
    "agent_identity_urn": description_report["public_identity_facts"]["agent_identity_urn"], "public_json_web_key": identity_public_json_web_key, "challenge_wire_text": challenge_wire_text,
    "message_hexadecimal_that_the_library_expects_to_be_signed": compute_the_level_b_signed_message_octets(challenge_integer).hex(),
    "digest_hexadecimal_that_the_library_expects_to_be_signed": compute_the_level_b_challenge_digest_octets(challenge_integer).hex(), "list_root_wire_text": world.signed_root_record["root"],
    "sha256_hexadecimal_of_the_leaf_certificate_in_der_form": key_reading.sha256_hexadecimal_of_the_leaf_certificate_in_der_form, "prepared_at_unix_seconds": int(time.time())}
  (session_directory / "request.json").write_text(json.dumps(request, indent=1, sort_keys=True) + "\n", encoding="utf-8")
  say(f"the world is built (member 0 holds the key of the leaf certificate of the identity chain); challenge: {challenge_wire_text}")
  say(f"next, on the key machine: sign --challenge {challenge_wire_text}   (save the output as sign_report.json)")


def read_the_facts_of_the_two_reports_of_the_key_machine(session_directory: Path, request: Dict[str, Any]) -> Dict[str, Any]:
  """Reads the reports of the key machine and refuses anything that does not fit together: the same identity and the same files in both reports, the files that are in this tree, the challenge that was
  asked for, a message and a digest that the library AND hashlib agree on, and a signature that the library, `cryptography` and textbook RSA accept under the key of the certificate."""
  from cryptography import x509
  from cryptography.hazmat.primitives import hashes
  from cryptography.hazmat.primitives.asymmetric import padding
  description_report = read_a_json_file(session_directory / "describe_report.json")
  sign_report = read_a_json_file(session_directory / "sign_report.json")
  if description_report.get("report_format") != FORMAT_NAME_OF_THE_DESCRIPTION_REPORT or sign_report.get("report_format") != FORMAT_NAME_OF_THE_SIGNATURE_REPORT:
    raise AssertionError("a report of the key machine does not have the report format of the tool")
  identity_facts = description_report["public_identity_facts"]
  if sign_report["agent_identity_urn"] != identity_facts["agent_identity_urn"] or request["agent_identity_urn"] != identity_facts["agent_identity_urn"]:
    raise AssertionError("the identity URN is not the same in the description, the request and the signing report")
  if sign_report["challenge_wire_text"] != request["challenge_wire_text"]:
    raise AssertionError("the signing report is not for the challenge of the request")
  hash_of_the_device_facing_module = compute_the_sha256_hexadecimal_of_a_file(PATH_OF_THE_DEVICE_FACING_MODULE)
  hash_of_the_driver = compute_the_sha256_hexadecimal_of_a_file(PATH_OF_THE_DRIVER_OF_THE_KEY_MACHINE)
  for report_name, report in (("description", description_report), ("signing", sign_report)):
    if report["sha256_hexadecimal_of_the_device_facing_module_file"] != hash_of_the_device_facing_module:
      raise AssertionError(f"the device-facing module that ran on the key machine ({report_name} report) is not the file in this tree: copy the file again and repeat the steps on the key machine")
    if report["sha256_hexadecimal_of_this_driver_file"] != hash_of_the_driver:
      raise AssertionError(f"the driver that ran on the key machine ({report_name} report) is not the file in this tree: copy the file again and repeat the steps on the key machine")
  if description_report["helper_version_report"]["sha256_hexadecimal_of_the_helper_file"] != sign_report["sha256_hexadecimal_of_the_helper_file"]:
    raise AssertionError("the helper program that signed is not the helper program that the description reports")
  if sign_report["route_name"] != "helper" or sign_report["local_signing_device_type"] != "tpm" or sign_report["signature_scheme_short_name_or_none_when_not_reported"] != "RS256":
    raise AssertionError("this record is for the helper route, the TPM and the scheme RS256")
  challenge_integer = int(request["challenge_wire_text"], 16)
  message_octets = bytes.fromhex(sign_report["message_hexadecimal"])
  hashlib_message = TEXT_THAT_STARTS_THE_LEVEL_B_SIGNED_MESSAGE + b"\x00" + challenge_integer.to_bytes(32, "big")
  if not (message_octets == compute_the_level_b_signed_message_octets(challenge_integer) == hashlib_message == bytes.fromhex(request["message_hexadecimal_that_the_library_expects_to_be_signed"])):
    raise AssertionError("the message that the key machine signed is not the Level B message of the challenge (library, hashlib and the request must agree)")
  digest_octets = hashlib.sha256(message_octets).digest()
  if not (digest_octets == compute_the_level_b_challenge_digest_octets(challenge_integer) == bytes.fromhex(request["digest_hexadecimal_that_the_library_expects_to_be_signed"])
          == bytes.fromhex(sign_report["message_sha256_hexadecimal"])):
    raise AssertionError("the digest of the message is not the digest that the library expects (library, hashlib, the request and the report must agree)")
  signature_octets = bytes.fromhex(sign_report["signature_hexadecimal"])
  if len(signature_octets) != 256 or sign_report["signature_octet_count"] != 256:
    raise AssertionError("the signature is not 256 octets")
  key_reading = read_the_identity_key_of_the_description_report(description_report)
  if encode_a_hardware_public_key_as_a_json_web_key(key_reading.hardware_public_key) != request["public_json_web_key"]:
    raise AssertionError("the key of the identity chain is not the key that the list was built from")
  if verify_a_hardware_signature_over_the_challenge_digest(key_reading.hardware_public_key, digest_octets, signature_octets) is not True:
    raise AssertionError("the library says that the signature of the identity key is not valid")
  chain_text = identity_facts["certificate_chain_pem_texts_by_name"][key_reading.name_of_the_certificate_chain]
  leaf_certificate = x509.load_pem_x509_certificate(chain_text[chain_text.find("-----BEGIN CERTIFICATE-----"):chain_text.find("-----END CERTIFICATE-----") + len("-----END CERTIFICATE-----")].encode("ascii"))
  leaf_certificate.public_key().verify(signature_octets, message_octets, padding.PKCS1v15(), hashes.SHA256())  # raises InvalidSignature
  if not verify_an_rsassa_pkcs1_v1_5_sha256_signature_with_textbook_arithmetic(key_reading.hardware_public_key.rsa_modulus, 65537, message_octets, signature_octets):
    raise AssertionError("textbook RSASSA-PKCS1-v1_5 says that the signature of the identity key is not valid")
  return {"description_report": description_report, "sign_report": sign_report, "key_reading": key_reading, "message_octets": message_octets, "digest_octets": digest_octets,
          "signature_octets": signature_octets}


def make_the_message_signer_that_replays_the_recorded_answer_of_the_helper(facts: Dict[str, Any]) -> Tuple[Any, List[str]]:
  """The message signer that the Python adapter is given: it returns the recorded answer of the helper for exactly the recorded message and raises for any other (so a proof can only come from a message that the
  identity key signed). Returns the signer and the list of the messages that it was asked to sign (hexadecimal)."""
  sign_report = facts["sign_report"]
  messages_that_the_adapter_asked_to_sign_hexadecimal: List[str] = []

  def replay_the_recorded_answer_if_and_only_if_the_message_is_the_recorded_one(message_octets: bytes) -> Any:
    messages_that_the_adapter_asked_to_sign_hexadecimal.append(bytes(message_octets).hex())
    if bytes(message_octets) != facts["message_octets"]:
      raise RuntimeError("the adapter asked for a signature over a message that the identity key did not sign")
    return library_package.MessageSignatureOfTheOneIdIdentityKey(
      facts["signature_octets"], sign_report["signature_scheme_short_name_or_none_when_not_reported"], sign_report["algorithm_text_as_reported_by_the_signer_or_none"], sign_report["route_name"],
      sign_report["local_signing_device_type"], dict(sign_report["public_facts_reported_by_the_signer"]))
  return replay_the_recorded_answer_if_and_only_if_the_message_is_the_recorded_one, messages_that_the_adapter_asked_to_sign_hexadecimal


def make_the_presentation_with_the_python_library(world: level_b_helpers.LevelBTestWorld, request: Dict[str, Any], facts: Dict[str, Any]) -> Dict[str, Any]:
  """The Python library: its adapter reads the key from the chain and makes the digest signer of the challenge around the replaying message signer; the prover is given that digest signer."""
  message_signer, messages_that_the_adapter_asked_to_sign = make_the_message_signer_that_replays_the_recorded_answer_of_the_helper(facts)
  digest_signer = library_package.make_a_level_b_digest_signer_for_one_challenge_that_asks_the_one_id_identity_signer(
    message_signer, facts["key_reading"].hardware_public_key, request["challenge_wire_text"])
  say("the Python library makes the real RSA proof (about 12 seconds) ...")
  started = time.monotonic()
  presentation = library_package.create_scoped_nickname_with_hardware_key_presentation(
    hardware_key_type_name=HARDWARE_KEY_TYPE_NAME, secret_scalar=world.secrets_by_position[POSITION_OF_THE_MEMBER_WHOSE_KEY_IS_THE_IDENTITY_KEY], hardware_public_key=facts["key_reading"].hardware_public_key,
    hardware_signer=digest_signer, published_list_text=world.published_list_text, signed_root_record=world.signed_root_record, trusted_publisher_public_keys_hexadecimal=[world.publisher_public_key_hexadecimal],
    relying_party_origin=r1_to_r8_maker.ORIGIN_OF_THE_VERIFIER, nickname_period=r1_to_r8_maker.PERIOD_OF_THE_VERIFIER, challenge=request["challenge_wire_text"],
    minimum_list_size=NUMBER_OF_MEMBERS_OF_THE_WORLD, maximum_root_age_in_seconds=86400, now_unix_seconds=r1_to_r8_maker.NOW_UNIX_SECONDS_OF_THE_VERIFIER,
    groth16_proof_generation_engine=level_b_helpers.ProofEngineThatRecordsTheCircuitInputsAndMakesTheRealProof())
  seconds_of_the_proof = time.monotonic() - started
  if messages_that_the_adapter_asked_to_sign != [facts["message_octets"].hex()] or digest_signer.number_of_times_the_one_id_identity_signer_was_asked != 1:
    raise AssertionError(f"the Python adapter asked its message signer for something other than exactly the recorded message once: {messages_that_the_adapter_asked_to_sign}")
  return {"made_by": "python", "seconds_of_the_proof": round(seconds_of_the_proof, 1), "messages_that_the_adapter_asked_the_message_signer_to_sign_hexadecimal": messages_that_the_adapter_asked_to_sign,
          "presentation": presentation}


def make_the_presentation_with_the_javascript_library(world: level_b_helpers.LevelBTestWorld, request: Dict[str, Any], facts: Dict[str, Any]) -> Dict[str, Any]:
  """The JavaScript library, through the project's Node driver of the adapter (which gives the adapter a replaying message signer and calls the JavaScript prover)."""
  sign_report = facts["sign_report"]
  identity_facts = facts["description_report"]["public_identity_facts"]
  one_case = {
    "name": "the JavaScript library makes the presentation through its adapter from the recorded answer of the helper", "hardware_key_type_name": HARDWARE_KEY_TYPE_NAME,
    "secret_scalar_decimal_text": str(world.secrets_by_position[POSITION_OF_THE_MEMBER_WHOSE_KEY_IS_THE_IDENTITY_KEY]),
    "certificate_chain_pem_texts_by_name": identity_facts["certificate_chain_pem_texts_by_name"],
    "message_signer": {
      "kind": "replay", "message_hexadecimal": facts["message_octets"].hex(), "signature_hexadecimal": facts["signature_octets"].hex(),
      "signature_scheme_short_name_or_null": sign_report["signature_scheme_short_name_or_none_when_not_reported"], "algorithm_text_or_null": sign_report["algorithm_text_as_reported_by_the_signer_or_none"],
      "route_name": sign_report["route_name"], "local_signing_device_type": sign_report["local_signing_device_type"], "public_facts": sign_report["public_facts_reported_by_the_signer"]},
    "published_list_text": world.published_list_text, "signed_root_record": world.signed_root_record, "trusted_publisher_public_keys_hexadecimal": [world.publisher_public_key_hexadecimal],
    "relying_party_origin": r1_to_r8_maker.ORIGIN_OF_THE_VERIFIER, "nickname_period": r1_to_r8_maker.PERIOD_OF_THE_VERIFIER, "challenge": request["challenge_wire_text"],
    "minimum_list_size": NUMBER_OF_MEMBERS_OF_THE_WORLD, "maximum_root_age_in_seconds": 86400, "now_unix_seconds": r1_to_r8_maker.NOW_UNIX_SECONDS_OF_THE_VERIFIER}
  say("the JavaScript library makes the real RSA proof (about 12 seconds) ...")
  outcome = level_b_helpers.run_the_javascript_one_id_identity_signer_driver(
    {"command": "create_a_presentation_through_the_adapter", "case": one_case}, "level_b_identity_signer_record_javascript_prover", node_heap_megabytes=12000, wall_clock_timeout_seconds=1800.0)["outcome"]
  if outcome.get("ok") is not True:
    raise AssertionError(f"the JavaScript adapter and prover did not make a presentation from the recorded answer: {outcome}")
  if outcome["messages_given_to_the_message_signer_hexadecimal"] != [facts["message_octets"].hex()] or outcome["number_of_times_the_one_id_identity_signer_was_asked"] != 1:
    raise AssertionError(f"the JavaScript adapter asked its message signer for something other than exactly the recorded message once: {outcome['messages_given_to_the_message_signer_hexadecimal']}")
  if outcome["sha256_hexadecimal_of_the_leaf_certificate_in_der_form"] != request["sha256_hexadecimal_of_the_leaf_certificate_in_der_form"]:
    raise AssertionError("the JavaScript adapter read another leaf certificate than the Python adapter")
  return {"made_by": "javascript", "seconds_of_the_proof": round(float(outcome["seconds"]), 1),
          "messages_that_the_adapter_asked_the_message_signer_to_sign_hexadecimal": outcome["messages_given_to_the_message_signer_hexadecimal"], "presentation": outcome["presentation"]}


def run_the_finish_step(session_directory: Path, output_file: Path, reuse_the_saved_presentations: bool) -> None:
  request = read_a_json_file(session_directory / "request.json")
  facts = read_the_facts_of_the_two_reports_of_the_key_machine(session_directory, request)
  say("the reports of the key machine fit together: same identity, the files of this tree, message = library = hashlib, signature valid for the library, cryptography and textbook RSA")
  world = build_the_world_whose_first_member_has_the_identity_key(request["public_json_web_key"])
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
    say(f"the {language_name} library made the real proof in {made['seconds_of_the_proof']:.1f} s; its message signer was asked once, for the recorded message")
  nickname_of_member_zero = compute_the_nickname_of_member_zero_in_wire_text(world)
  for made in made_presentations:
    if made["presentation"]["nickname"] != nickname_of_member_zero:
      raise AssertionError(f"the nickname of the presentation made by the {made['made_by']} library is not the nickname of member 0")
  cases = [{"name": f"the presentation made by the {made['made_by']} library through its adapter from the signature of the identity key", "presentation": made["presentation"], "options": verifier_options,
            "hardware_key_type_name": HARDWARE_KEY_TYPE_NAME} for made in made_presentations]
  outcomes_of_python = level_b_helpers.run_verification_cases_in_python(world.publisher_public_key_hexadecimal, HARDWARE_KEY_TYPE_NAME, cases, [world.signed_root_record])
  outcomes_of_javascript = level_b_helpers.run_verification_cases_in_javascript(world.publisher_public_key_hexadecimal, HARDWARE_KEY_TYPE_NAME, cases, [world.signed_root_record], "level_b_identity_signer_record_verify")
  for language_name, outcomes in (("Python", outcomes_of_python), ("JavaScript", outcomes_of_javascript)):
    for outcome, made in zip(outcomes, made_presentations):
      if outcome.get("ok") is not True or outcome["result"]["is_valid"] is not True or outcome["result"]["nickname"] != made["presentation"]["nickname"]:
        raise AssertionError(f"the {language_name} library does not accept the presentation made by the {made['made_by']} library: {outcome}")
  say("the Python library and the JavaScript library both accept both presentations, and the nickname of both is the nickname of member 0")
  description_report, sign_report, key_reading = facts["description_report"], facts["sign_report"], facts["key_reading"]
  record = {
    "record_format": FORMAT_TEXT_OF_THE_RECORD, "recipe_name": RECIPE_NAME, "parameters_directory": PARAMETERS_DIRECTORY_NAME,
    "verification_key_sha256_hexadecimal": r1_to_r8_maker.compute_sha256_hexadecimal_of_a_file(PROJECT_ROOT / "parameters" / PARAMETERS_DIRECTORY_NAME / "verification_key.json"),
    "what_the_record_does_and_does_not_show": TEXT_THAT_SAYS_WHAT_THE_RECORD_SHOWS, "test_data_warning": TEXT_THAT_SAYS_THIS_IS_TEST_DATA,
    "identity": {
      "agent_identity_urn": description_report["public_identity_facts"]["agent_identity_urn"], "trust_tier": description_report["public_identity_facts"]["trust_tier"],
      "key_algorithm": description_report["public_identity_facts"]["key_algorithm"], "hsm_key_reference": description_report["public_identity_facts"]["hsm_key_reference"],
      "enrolled_at": description_report["public_identity_facts"]["enrolled_at"], "local_signing_device_type": description_report["public_identity_facts"]["local_signing_device_type"],
      "certificate_chain_pem_texts_by_name": description_report["public_identity_facts"]["certificate_chain_pem_texts_by_name"],
      "name_of_the_certificate_chain_whose_leaf_is_the_key": key_reading.name_of_the_certificate_chain, "leaf_certificate_subject_common_name": key_reading.leaf_certificate_subject_common_name,
      "sha256_hexadecimal_of_the_leaf_certificate_in_der_form": key_reading.sha256_hexadecimal_of_the_leaf_certificate_in_der_form},
    "key_machine": {
      "machine_alias": description_report["machine_alias_given_by_the_caller"], "machine": description_report["machine"], "describe_report": description_report, "sign_report": sign_report,
      "sha256_hexadecimal_of_the_device_facing_module_file": sign_report["sha256_hexadecimal_of_the_device_facing_module_file"],
      "sha256_hexadecimal_of_the_driver_file": sign_report["sha256_hexadecimal_of_this_driver_file"], "sha256_hexadecimal_of_the_helper_file": sign_report["sha256_hexadecimal_of_the_helper_file"],
      "helper_version_report": description_report["helper_version_report"], "seconds_the_signer_took": sign_report["seconds_the_signer_took"]},
    "public_json_web_key": request["public_json_web_key"], "hardware_key_type_name": HARDWARE_KEY_TYPE_NAME, "challenge_wire_text": request["challenge_wire_text"],
    "signed_message_hexadecimal": facts["message_octets"].hex(), "signed_message_digest_hexadecimal": facts["digest_octets"].hex(), "signature_hexadecimal": facts["signature_octets"].hex(),
    "world": {
      "world_name": world.world_name, "list_name": world.list_name, "list_version": world.list_version, "tree_depth": world.tree_depth, "number_of_members": NUMBER_OF_MEMBERS_OF_THE_WORLD,
      "position_of_the_member_whose_key_is_the_identity_key": POSITION_OF_THE_MEMBER_WHOSE_KEY_IS_THE_IDENTITY_KEY, "published_list_text": world.published_list_text,
      "signed_root_record": world.signed_root_record, "trusted_publisher_public_key_hexadecimal": world.publisher_public_key_hexadecimal,
      "nickname_of_member_zero_wire_text": nickname_of_member_zero},
    "verifier_options": verifier_options, "presentations": made_presentations,
    "how_the_presentations_were_made": "the library-facing adapter of each language was given a message signer that replays the recorded answer of the helper (it signs only the recorded message and refuses any other) "
                                       "and made the digest signer that its prover uses; both presentations were accepted by both libraries when this record was made"}
  output_file.parent.mkdir(parents=True, exist_ok=True)
  temporary_path = output_file.with_suffix(".json.part")
  temporary_path.write_text(json.dumps(record, indent=1, sort_keys=True, ensure_ascii=True) + "\n", encoding="utf-8")
  temporary_path.replace(output_file)
  say(f"wrote {output_file}")


def main() -> int:
  parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
  parser.add_argument("step", choices=["prepare", "finish"])
  parser.add_argument("--session-directory", default=str(DEFAULT_SESSION_DIRECTORY))
  parser.add_argument("--output-file", default=str(DEFAULT_OUTPUT_FILE))
  parser.add_argument("--reuse-the-saved-presentations", action="store_true",
                      help="`finish` saves each real proof in the session directory as soon as it is made; with this flag a saved proof is used again, e.g. after a failure in a later step")
  arguments = parser.parse_args()
  session_directory = Path(arguments.session_directory)
  session_directory.mkdir(parents=True, exist_ok=True)
  if arguments.step == "prepare":
    run_the_prepare_step(session_directory)
  else:
    run_the_finish_step(session_directory, Path(arguments.output_file), arguments.reuse_the_saved_presentations)
  return 0


if __name__ == "__main__":
  sys.exit(main())
