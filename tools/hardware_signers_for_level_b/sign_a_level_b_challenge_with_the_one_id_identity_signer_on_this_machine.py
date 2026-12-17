"""Signs ONE Level B challenge with the key of the 1id identity of THIS machine, and describes that identity's public facts (DECISIONS F58; gate C6.9; the human's answer Q5).

WHERE IT RUNS. On the machine that holds the identity's key: the Windows laptop `rog` (TPM key), a machine with a YubiKey, a Mac with the Secure Enclave. It needs the 1id helper program (`oneid-enroll`, installed by the 1id
software) or the `oneid` Python package, one Python 3.9 or newer, and ONE sibling file: `one_id_identity_message_signers.py` (python/airs_zero_knowledge_privacy_recipes/agent/), which this program loads by file path
(`--module-path`, default: the same folder as this program, then the library's own folder when this program runs inside the repository tree). This program needs nothing else of this library, so the machine that holds the key
does not need the library, the proving key (1.26 GB) or any of the proof tooling.

WHY IT EXISTS. The key of the agent's list entry for Level B is the key that signs for its `urn:aid:...` identity. The library machine builds the list, picks a challenge and (for the record of gate C6.9) asks this program to
sign it. This program builds the Level B message ITSELF from the challenge (the fixed prefix text, one 0x00 octet, the challenge as 32 octets big-endian) and refuses to sign anything else: there is no option that takes a message,
so a person or program that can start this program cannot use it as a general signing oracle. The signature is made by the 1id signer exactly as for the identity (no PIN, no touch, no administrator right is asked for by this
program; whatever the device itself asks for, it asks for) and is over the message (the 1id signer hashes it with SHA-256 for both RSA and ECDSA).

COMMANDS (each prints one JSON object; `--output-file` also writes it):
  describe                      The PUBLIC facts of the identity (the URN, the trust tier, the device reference, the certificate chains as PEM text), the helper program's version report and SHA-256, the SHA-256 of
                                the two files that make up this tool, and the machine (system, release, Python). Changes nothing; signs nothing.
  sign --challenge 0x<64 hex>   Signs the Level B message of that challenge and reports: the message, the signature, the scheme, the route, the device type, the seconds, the public facts of the signer's answer.
                                Signs once. Never runs the helper's `extract` command (which can generate a key in a YubiKey slot).

WHAT IT NEVER DOES. It never prints or stores the private key, the client secret or any other secret (the module that it loads reads only public members of the credentials file), it contacts no server (the SDK route's network
step, the Registrar binding, is not part of the module), and it writes nothing but the optional `--output-file`.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import importlib.util
import json
import platform
import re
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

TEXT_THAT_STARTS_THE_LEVEL_B_SIGNED_MESSAGE = b"airs-zkpr-v1/level-b-challenge"
PRIME_OF_THE_BN254_SCALAR_FIELD = 21888242871839275222246405745257275088548364400416034343698204186575808495617
NAME_OF_THE_FILE_OF_THE_DEVICE_FACING_MODULE = "one_id_identity_message_signers.py"
FORMAT_NAME_OF_THE_DESCRIPTION_REPORT = "airs-zkpr-one-id-identity-description-v1"
FORMAT_NAME_OF_THE_SIGNATURE_REPORT = "airs-zkpr-one-id-identity-signature-v1"
_PATTERN_OF_A_CHALLENGE_IN_WIRE_FORM = re.compile(r"0x[0-9a-f]{64}\Z")
_PATTERN_OF_A_MACHINE_ALIAS = re.compile(r"[A-Za-z0-9_.-]{1,32}\Z")


def build_the_level_b_message_octets_from_a_challenge_in_wire_form(challenge_wire_text: str) -> bytes:
  """The prefix text, one 0x00 octet and the challenge as 32 octets big-endian: 63 octets (spec/protocol_conventions.json, `level_b`). The wire form is `0x` and 64 lowercase hexadecimal digits; zero and any value
  that is not below the BN254 prime are refused, as the library refuses them."""
  if not isinstance(challenge_wire_text, str) or _PATTERN_OF_A_CHALLENGE_IN_WIRE_FORM.match(challenge_wire_text) is None:
    raise SystemExit("the challenge must be 0x followed by exactly 64 lowercase hexadecimal digits")
  challenge_integer = int(challenge_wire_text, 16)
  if challenge_integer == 0 or challenge_integer >= PRIME_OF_THE_BN254_SCALAR_FIELD:
    raise SystemExit("the challenge must be nonzero and below the BN254 prime")
  return TEXT_THAT_STARTS_THE_LEVEL_B_SIGNED_MESSAGE + b"\x00" + challenge_integer.to_bytes(32, "big")


def load_the_device_facing_module_from_a_file(module_file_path: Path):
  """Loads one_id_identity_message_signers.py by its path (it imports nothing of this library at import time)."""
  if not module_file_path.is_file():
    raise SystemExit(f"the device-facing module file does not exist: {module_file_path}")
  specification = importlib.util.spec_from_file_location("one_id_identity_message_signers_loaded_by_path", str(module_file_path))
  if specification is None or specification.loader is None:
    raise SystemExit("the device-facing module file cannot be loaded")
  module = importlib.util.module_from_spec(specification)
  sys.modules[specification.name] = module
  specification.loader.exec_module(module)
  return module


def find_the_device_facing_module_file(chosen_path_text: Optional[str]) -> Path:
  if chosen_path_text is not None:
    return Path(chosen_path_text)
  folder_of_this_program = Path(__file__).resolve().parent
  candidates = [folder_of_this_program / NAME_OF_THE_FILE_OF_THE_DEVICE_FACING_MODULE,
                folder_of_this_program.parent.parent / "python" / "airs_zero_knowledge_privacy_recipes" / "agent" / NAME_OF_THE_FILE_OF_THE_DEVICE_FACING_MODULE]
  for candidate in candidates:
    if candidate.is_file():
      return candidate
  raise SystemExit(f"{NAME_OF_THE_FILE_OF_THE_DEVICE_FACING_MODULE} was not found next to this program or in the library tree; pass --module-path")


def compute_the_sha256_hexadecimal_of_a_file(file_path: Path) -> str:
  return hashlib.sha256(Path(file_path).read_bytes()).hexdigest()


def describe_this_machine() -> Dict[str, Any]:
  return {"system": platform.system(), "release": platform.release(), "version": platform.version(), "architecture": platform.machine(), "python_version": platform.python_version(),
          "python_implementation": platform.python_implementation()}


def choose_the_helper_binary_path(module: Any, helper_binary_path_text: Optional[str], credentials_directory: Optional[Path]) -> Path:
  if helper_binary_path_text is not None:
    return Path(helper_binary_path_text)
  return module.find_the_one_id_helper_binary_that_is_installed_in_the_credentials_directory(credentials_directory)


def make_the_description_report(module: Any, module_file_path: Path, arguments: argparse.Namespace) -> Dict[str, Any]:
  credentials_directory = None if arguments.credentials_directory is None else Path(arguments.credentials_directory)
  report: Dict[str, Any] = {
    "report_format": FORMAT_NAME_OF_THE_DESCRIPTION_REPORT, "machine_alias_given_by_the_caller": arguments.machine_alias, "made_at_unix_seconds": int(time.time()), "machine": describe_this_machine(),
    "sha256_hexadecimal_of_the_device_facing_module_file": compute_the_sha256_hexadecimal_of_a_file(module_file_path),
    "sha256_hexadecimal_of_this_driver_file": compute_the_sha256_hexadecimal_of_a_file(Path(__file__).resolve()),
    "public_identity_facts": module.read_the_public_identity_facts_from_the_one_id_credentials_file(credentials_directory)}
  if arguments.route == "helper":
    helper_binary_path = choose_the_helper_binary_path(module, arguments.helper_binary_path, credentials_directory)
    # the file NAME only: the folder holds the name of the person's account, which a record has no use for
    report["helper_binary_file_name"] = helper_binary_path.name
    report["helper_version_report"] = module.read_the_version_report_of_the_one_id_helper_binary(helper_binary_path)
  return report


def make_the_signature_report(module: Any, module_file_path: Path, arguments: argparse.Namespace) -> Dict[str, Any]:
  message_octets = build_the_level_b_message_octets_from_a_challenge_in_wire_form(arguments.challenge)
  credentials_directory = None if arguments.credentials_directory is None else Path(arguments.credentials_directory)
  public_identity_facts = module.read_the_public_identity_facts_from_the_one_id_credentials_file(credentials_directory)
  signing_device_type = arguments.signing_device_type or public_identity_facts["local_signing_device_type"]
  if signing_device_type is None:
    raise module.OneIdIdentitySignerRefused("identity_has_no_signing_key_on_this_machine", "the credentials name no local signing device")
  helper_binary_path: Optional[Path] = None
  started_at_perf_counter = time.perf_counter()
  if arguments.route == "helper":
    helper_binary_path = choose_the_helper_binary_path(module, arguments.helper_binary_path, credentials_directory)
    signature = module.sign_a_message_with_the_one_id_identity_key_through_the_helper_binary(
      message_octets, helper_binary_path, signing_device_type, arguments.piv_serial_number, expected_helper_sha256_hexadecimal=arguments.expected_helper_sha256)
  else:
    signature = module.sign_a_message_with_the_one_id_identity_key_through_the_sdk(message_octets, signing_device_type, arguments.piv_serial_number)
  seconds_the_signer_took = time.perf_counter() - started_at_perf_counter
  report: Dict[str, Any] = {
    "report_format": FORMAT_NAME_OF_THE_SIGNATURE_REPORT, "machine_alias_given_by_the_caller": arguments.machine_alias, "signed_at_unix_seconds": int(time.time()), "machine": describe_this_machine(),
    "challenge_wire_text": arguments.challenge, "message_hexadecimal": message_octets.hex(), "message_sha256_hexadecimal": hashlib.sha256(message_octets).hexdigest(),
    "signature_hexadecimal": signature.signature_octets.hex(), "signature_octet_count": len(signature.signature_octets),
    "signature_base64_of_the_octets": base64.b64encode(signature.signature_octets).decode("ascii"),
    "signature_scheme_short_name_or_none_when_not_reported": signature.signature_scheme_short_name_or_none_when_not_reported,
    "algorithm_text_as_reported_by_the_signer_or_none": signature.algorithm_text_as_reported_by_the_signer_or_none, "route_name": signature.route_name,
    "local_signing_device_type": signature.local_signing_device_type, "public_facts_reported_by_the_signer": signature.public_facts_reported_by_the_signer,
    "seconds_the_signer_took": round(seconds_the_signer_took, 3), "agent_identity_urn": public_identity_facts["agent_identity_urn"],
    "sha256_hexadecimal_of_the_device_facing_module_file": compute_the_sha256_hexadecimal_of_a_file(module_file_path),
    "sha256_hexadecimal_of_this_driver_file": compute_the_sha256_hexadecimal_of_a_file(Path(__file__).resolve())}
  if helper_binary_path is not None:
    report["helper_binary_file_name"] = helper_binary_path.name
    report["sha256_hexadecimal_of_the_helper_file"] = module.compute_the_sha256_hexadecimal_of_a_file(helper_binary_path)
  return report


def make_the_argument_parser() -> argparse.ArgumentParser:
  parser = argparse.ArgumentParser(description="Signs one Level B challenge with the 1id identity key of this machine, or describes the identity's public facts.")
  parser.add_argument("command", choices=("describe", "sign"))
  parser.add_argument("--challenge", help="sign: the challenge in wire form, 0x and 64 lowercase hexadecimal digits")
  parser.add_argument("--route", choices=("helper", "sdk"), default="helper", help="helper: start the 1id helper program (default); sdk: use the `oneid` Python package")
  parser.add_argument("--signing-device-type", choices=("tpm", "piv", "enclave", "software"), default=None, help="default: the device that the identity's credentials name")
  parser.add_argument("--piv-serial-number", type=int, default=None, help="a YubiKey serial number (piv only)")
  parser.add_argument("--helper-binary-path", default=None)
  parser.add_argument("--expected-helper-sha256", default=None, help="refuse to start a helper whose file has another SHA-256")
  parser.add_argument("--credentials-directory", default=None)
  parser.add_argument("--module-path", default=None, help=f"the file {NAME_OF_THE_FILE_OF_THE_DEVICE_FACING_MODULE}")
  parser.add_argument("--machine-alias", default="unnamed", help="a short name of this machine for the record (not the host name)")
  parser.add_argument("--output-file", default=None)
  return parser


def main(argument_texts: Optional[List[str]] = None) -> int:
  """Returns the exit status (0 for success, 1 for a refusal of the 1id signer); prints the JSON report on success and a JSON refusal object on a refusal."""
  arguments = make_the_argument_parser().parse_args(argument_texts)
  if _PATTERN_OF_A_MACHINE_ALIAS.match(arguments.machine_alias) is None:
    raise SystemExit("the machine alias is 1 to 32 letters, digits, dots, underscores or hyphens")
  if arguments.command == "sign" and arguments.challenge is None:
    raise SystemExit("sign needs --challenge")
  if arguments.command == "describe" and arguments.challenge is not None:
    raise SystemExit("describe takes no --challenge")
  module_file_path = find_the_device_facing_module_file(arguments.module_path)
  module = load_the_device_facing_module_from_a_file(module_file_path)
  try:
    report = make_the_description_report(module, module_file_path, arguments) if arguments.command == "describe" else make_the_signature_report(module, module_file_path, arguments)
  except module.OneIdIdentitySignerRefused as refusal:
    report = {"report_format": "airs-zkpr-one-id-identity-refusal-v1", "reason_code": refusal.reason_code, "safe_message": refusal.safe_message,
              "helper_error_code_or_none": getattr(refusal, "helper_error_code", None)}
    print(json.dumps(report, indent=2, sort_keys=True))
    return 1
  report_text = json.dumps(report, indent=2, sort_keys=True)
  if arguments.output_file is not None:
    Path(arguments.output_file).write_text(report_text + "\n", encoding="utf-8")
  print(report_text)
  return 0


if __name__ == "__main__":
  sys.exit(main(sys.argv[1:]))
