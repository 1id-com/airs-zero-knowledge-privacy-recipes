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
  make_a_p256_hardware_public_key_or_refuse, read_a_hardware_public_key_from_a_json_web_key_or_refuse, verify_a_hardware_signature_over_the_challenge_digest)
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


def run_the_prepare_step(session_directory: Path) -> None:
  create_report = read_a_json_file(session_directory / "create_report.json")
  hardware_public_json_web_key = create_report["public_json_web_key"]
  read_a_hardware_public_key_from_a_json_web_key_or_refuse(hardware_public_json_web_key, HARDWARE_KEY_TYPE_NAME)  # refuses a key that is not a valid P-256 point
  world = build_the_world_whose_first_member_has_this_hardware_key(hardware_public_json_web_key)
  challenge_wire_text = phase_two_helpers.make_fresh_challenge_wire_text()
  challenge_integer = int(challenge_wire_text, 16)
  digest_octets = compute_the_level_b_challenge_digest_octets(challenge_integer)
  request = {
    "windows_key_name": create_report["windows_key_name"], "public_json_web_key": hardware_public_json_web_key, "challenge_wire_text": challenge_wire_text, "challenge_decimal": str(challenge_integer),
    "digest_hexadecimal_that_the_library_expects_to_be_signed": digest_octets.hex(), "list_root_wire_text": world.signed_root_record["root"],
    "prepared_at_unix_seconds": int(time.time())}
  (session_directory / "request.json").write_text(json.dumps(request, indent=1, sort_keys=True) + "\n", encoding="utf-8")
  say(f"the world is built (member 0 holds the device key); challenge decimal: {challenge_integer}")
  say(f"next, on the key machine: sign_with_the_tpm_key {create_report['windows_key_name']} delete {challenge_integer}   (save the report as sign_report.json)")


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


def run_the_finish_step(session_directory: Path, output_file: Path, reuse_the_saved_presentations: bool) -> None:
  request = read_a_json_file(session_directory / "request.json")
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
  create_report, sign_report = facts["create_report"], facts["sign_report"]
  record = {
    "record_format": FORMAT_TEXT_OF_THE_RECORD, "recipe_name": RECIPE_NAME, "parameters_directory": PARAMETERS_DIRECTORY_NAME,
    "verification_key_sha256_hexadecimal": r1_to_r8_maker.compute_sha256_hexadecimal_of_a_file(PROJECT_ROOT / "parameters" / PARAMETERS_DIRECTORY_NAME / "verification_key.json"),
    "what_the_record_does_and_does_not_show": TEXT_THAT_SAYS_WHAT_THE_RECORD_SHOWS, "test_data_warning": TEXT_THAT_SAYS_THIS_IS_TEST_DATA,
    "device": {
      "kind": create_report["device_kind"], "machine_label": "rog (a Windows laptop with a TPM)", "operating_system_text": facts["machine_facts"]["operating_system_text"],
      "windows_key_name": create_report["windows_key_name"], "key_was_created_in_the_device_by_the_session": True,
      "properties_that_windows_reports_about_the_key_when_it_signed": sign_report["properties_that_windows_reports_about_the_key"],
      "properties_that_windows_reported_when_the_key_was_created": create_report["properties_that_windows_reports_about_the_key"],
      "created_at_unix_seconds": create_report["created_at_unix_seconds"], "signed_at_unix_seconds": sign_report["signed_at_unix_seconds"], "the_key_was_deleted_from_the_device_after_signing": True},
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
  parser.add_argument("--output-file", default=str(DEFAULT_OUTPUT_FILE))
  parser.add_argument("--reuse-the-saved-presentations", action="store_true",
                      help="`finish` saves each real proof in the session directory as soon as it is made (a proof takes four minutes); with this flag a saved proof is used again, e.g. after a failure in a later step")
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
