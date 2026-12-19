"""The KEY-MACHINE half of the maker of the record of gate C8.8: runs ON THE MACHINE THAT HOLDS THE 1ID IDENTITY KEY (the Windows laptop `rog`, whose identity key is in its TPM) and uses the LIBRARY's own code
there, so that what is recorded is what the library does with the real key and not a replay of it.

`seal`: makes the vault secret of ONE list in a NEW vault directory through the library's `make_the_vault_sealing_backend_from_the_one_id_identity_of_this_machine` (route `helper`: the helper program that the
1id software installed, found in the credentials directory, its SHA-256 pinned), so that the backend asks the helper (and so the TPM) twice for the signature over the sealing message and seals a fresh random value
with it; then asks the helper for the same signature twice more, directly, and keeps the two answers and the times (the backend never shows its signatures: this is how the record gets one).
`open`: a NEW process of the same program opens the sealed file in the same vault directory through the same factory (the helper is asked once more), checks that the file was not changed, and asks the helper once
for the signature directly. Both steps print ONE JSON report on standard output; the maker on the library machine (tools/make_the_frozen_record_of_a_vault_sealed_to_the_1id_identity_key_of_another_machine.py)
puts the two reports together into the record that gate C8.8 checks.

What the reports hold: PUBLIC facts of the identity (read by the library from the credentials file, which also holds secrets that are NOT copied), the helper's file hash and version, the process identifier and the
times, the sealed file's text, the signatures over the sealing message (key material of a throwaway test value: the record says so) and a DIGEST of the test value, never the value itself.

Needs: Python 3.9 or later with the `cryptography` package (the library's one dependency), the library's files (python/ and spec/ of the tree, as a bundle made by the maker) and the 1id software with an enrolled
identity. No other package, no network, no administrator right. It touches no YubiKey and runs no helper command except `version` and `sign`.

  python <this file> seal --package-directory DIR --work-directory DIR --list-name NAME --pinned-helper-sha256-hexadecimal HEX
  python <this file> open --package-directory DIR --work-directory DIR --list-name NAME --pinned-helper-sha256-hexadecimal HEX
"""
from __future__ import annotations

import argparse
import base64
import datetime
import hashlib
import json
import os
import platform
import sys
import time
from pathlib import Path
from typing import Any, Dict, List

TEXT_THAT_STARTS_THE_DIGEST_OF_A_SECRET = b"gate-c8-8-secret-digest"  # the same text as tools/phase8_sealing_gate_helpers.py: the gate recomputes the digest
NAME_OF_THIS_FILE_IN_THE_TREE = "tools/seal_a_test_secret_to_the_one_id_identity_key_and_open_it_again_on_the_key_machine.py"


def say_the_time_now_in_utc() -> str:
  return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def compute_the_sha256_hexadecimal_of_the_files_that_ran(package_directory: Path) -> Dict[str, str]:
  """The SHA-256 of every file of the bundle (the library's python/ and spec/ files) and of this file, by the path it has in the tree."""
  hashes_by_path: Dict[str, str] = {}
  for sub_directory_name in ("python", "spec"):
    for path in sorted((package_directory / sub_directory_name).rglob("*")):
      if path.is_file() and "__pycache__" not in path.parts and path.suffix in (".py", ".json"):
        hashes_by_path[path.relative_to(package_directory).as_posix()] = hashlib.sha256(path.read_bytes()).hexdigest()
  hashes_by_path[NAME_OF_THIS_FILE_IN_THE_TREE] = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
  return hashes_by_path


def main() -> int:
  started_clock = time.monotonic()
  started_at_utc = say_the_time_now_in_utc()
  parser = argparse.ArgumentParser()
  parser.add_argument("step", choices=["seal", "open"])
  parser.add_argument("--package-directory", required=True)
  parser.add_argument("--work-directory", required=True)
  parser.add_argument("--list-name", required=True)
  parser.add_argument("--pinned-helper-sha256-hexadecimal", required=True)
  parser.add_argument("--helper-time-limit-seconds", type=float, default=120.0)
  arguments = parser.parse_args()
  package_directory = Path(arguments.package_directory).resolve()
  work_directory = Path(arguments.work_directory).resolve()
  os.environ["AIRS_ZKPR_SPECIFICATION_DIRECTORY"] = str(package_directory / "spec")
  sys.path.insert(0, str(package_directory / "python"))
  import airs_zero_knowledge_privacy_recipes as library  # noqa: PLC0415
  from airs_zero_knowledge_privacy_recipes.agent import one_id_identity_message_signers as signers  # noqa: PLC0415
  from airs_zero_knowledge_privacy_recipes.agent import one_id_identity_signature_sealing_backend as sealing  # noqa: PLC0415
  from airs_zero_knowledge_privacy_recipes.agent import per_list_secret_vault  # noqa: PLC0415

  facts = signers.read_the_public_identity_facts_from_the_one_id_credentials_file()
  helper_path = signers.find_the_one_id_helper_binary_that_is_installed_in_the_credentials_directory()
  helper_sha256_hexadecimal = signers.compute_the_sha256_hexadecimal_of_a_file(helper_path)
  if helper_sha256_hexadecimal != arguments.pinned_helper_sha256_hexadecimal.lower():
    print(json.dumps({"error": "the helper file on this machine is not the one that was pinned", "helper_sha256_hexadecimal": helper_sha256_hexadecimal}))
    return 2
  helper_version_report = signers.read_the_version_report_of_the_one_id_helper_binary(helper_path)
  backend = sealing.make_the_vault_sealing_backend_from_the_one_id_identity_of_this_machine(
    route_name="helper", expected_helper_sha256_hexadecimal=arguments.pinned_helper_sha256_hexadecimal.lower(), timeout_seconds=arguments.helper_time_limit_seconds)
  vault_directory = work_directory / "vault"
  sealed_file_path = vault_directory / per_list_secret_vault.compute_sealed_file_name_for_list(arguments.list_name)
  if arguments.step == "seal" and vault_directory.exists():
    print(json.dumps({"error": "the vault directory exists already: the sealing step needs a new one"}))
    return 2
  if arguments.step == "open" and not sealed_file_path.is_file():
    print(json.dumps({"error": "there is no sealed file: run the sealing step first"}))
    return 2
  text_of_the_sealed_file_before = sealed_file_path.read_text(encoding="utf-8") if sealed_file_path.is_file() else None
  vault = library.PerListSecretVault(vault_directory, backend)
  secret_scalar = vault.get_or_create_secret_scalar_for_list(arguments.list_name)
  digest_of_the_test_value = hashlib.sha256(TEXT_THAT_STARTS_THE_DIGEST_OF_A_SECRET + secret_scalar.to_bytes(32, "big")).hexdigest()
  text_of_the_sealed_file = sealed_file_path.read_text(encoding="utf-8")
  if arguments.step == "open" and text_of_the_sealed_file != text_of_the_sealed_file_before:
    print(json.dumps({"error": "opening changed the sealed file"}))
    return 2
  # the signatures over the sealing message of the file: asked of the helper directly (the backend does not show the ones that it asks for)
  salt_octets = base64.b64decode(json.loads(text_of_the_sealed_file)["salt_base64"], validate=True)
  sealing_message_octets = sealing.build_the_sealing_message_octets_of_a_list(arguments.list_name, salt_octets)
  signer = signers.make_a_message_signer_that_starts_the_one_id_helper_binary(
    helper_path, facts["local_signing_device_type"] or "tpm", None, expected_helper_sha256_hexadecimal=arguments.pinned_helper_sha256_hexadecimal.lower(), timeout_seconds=arguments.helper_time_limit_seconds)
  signatures_base64: List[str] = []
  seconds_per_signature: List[float] = []
  for _ in range(2 if arguments.step == "seal" else 1):
    signature_started = time.monotonic()
    answer = signer(sealing_message_octets)
    seconds_per_signature.append(round(time.monotonic() - signature_started, 3))
    signatures_base64.append(base64.b64encode(answer.signature_octets).decode("ascii"))
  report: Dict[str, Any] = {
    "step": arguments.step, "list_name": arguments.list_name, "process_identifier": os.getpid(), "process_started_at_utc": started_at_utc, "process_finished_at_utc": "", "seconds_for_the_whole_step": 0.0,
    "digest_of_the_test_value": digest_of_the_test_value, "signatures_base64": signatures_base64, "seconds_per_signature": seconds_per_signature, "sealed_file_text": text_of_the_sealed_file,
    "helper_sha256_hexadecimal": helper_sha256_hexadecimal, "helper_file_name": helper_path.name, "helper_version_report": {key: helper_version_report.get(key) for key in ("binary", "version") if key in helper_version_report},
    "identity_facts": {key: facts[key] for key in ("agent_identity_urn", "trust_tier", "key_algorithm", "hsm_key_reference", "enrolled_at", "local_signing_device_type", "certificate_chain_pem_texts_by_name")},
    "machine": {"system": platform.system(), "release": platform.release(), "version": platform.version(), "architecture": platform.machine(), "python_implementation": platform.python_implementation(),
                "python_version": platform.python_version()},
    "files_that_ran": compute_the_sha256_hexadecimal_of_the_files_that_ran(package_directory)}
  report["process_finished_at_utc"] = say_the_time_now_in_utc()
  report["seconds_for_the_whole_step"] = round(time.monotonic() - started_clock, 3)
  sys.stdout.write(json.dumps(report))
  return 0


if __name__ == "__main__":
  sys.exit(main())
