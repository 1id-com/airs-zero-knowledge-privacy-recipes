"""The DEVICE-FACING half of the 1id identity signer adapter for Level B (DECISIONS F58; gate C6.9).

WHAT IT IS FOR. Level B (the hardware key) needs a signature, made by the key that stands behind an agent's list entry, over a message that the library builds. The key that the human asked for is the SAME
key that signs for the agent's 1id identity (`urn:aid:...`): the TPM attestation key, the YubiKey PIV key, the Secure Enclave key or the software key of the identity (DECISIONS F-Q5). The 1id software
already signs with those keys without a PIN, a touch or an administrator right (the helper program `oneid-enroll`, driven by the `oneid` Python package, the `oneid` npm package and others). This file asks
that software to sign one MESSAGE and reads the identity's PUBLIC certificate chains. It knows nothing about Level B, lists or proofs: the other half, level_b_signers_that_use_the_one_id_identity_signer.py,
builds the message and turns the answer into the signer that the Level B prover takes.

TWO ROUTES. `sdk`: the `oneid` Python package (imported only inside the functions that need it) signs, as `oneid.verify.sign_challenge` does it, but WITHOUT its network step (the Registrar binding is
not fetched: nothing here contacts any server). `helper`: this file starts the helper program itself, with the command line that the SDK builds plus `--type` (`oneid-enroll sign --json --type tpm|yubikey
--nonce <base64 of the message>`), for a machine that has the helper and no `oneid` package (the Windows laptop `rog` has the helper and a bare Python).

WHAT IT NEVER DOES. It never returns, copies, prints or stores the identity's private key (`private_key_pem`), the client secret or any other secret of the credentials file (for a SOFTWARE identity the
SDK route hands the PEM text that the SDK's own loader returned straight to the SDK's own signing function, exactly as `oneid.verify.sign_challenge` does, and keeps no copy; the helper route does not use it, and the
public-facts reader only tests whether it is present); it never writes to a device (the helper's `extract` command can GENERATE a key in a YubiKey slot: it is never run here); it never puts the message, a
signature or a key into an error text. The message is public by design (a challenge and a fixed prefix), but a signature over it is still not printed.

ONE SINGLE FILE. At import time this file needs only the Python standard library and imports nothing of this library, so that the one file can be copied to a machine that has the 1id helper and any Python
(tools/hardware_signers_for_level_b/sign_a_level_b_challenge_with_the_one_id_identity_signer_on_this_machine.py does that). Gate C6.9 checks this by parsing the file.

THE SIGNING PURPOSE. The 1id signers refuse data that begins with the reserved Mode 1 label (and, in the canonical SDK tree, data shaped like an actor authorization) unless the matching purpose is named.
This file always uses the default purpose "generic" (nothing is passed): a message that a caller builds must not be signable as one of those two. The Level B message begins with its own prefix.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import platform
import re
import subprocess
from pathlib import Path
from typing import Any, Dict, Mapping, NamedTuple, Optional

NAME_OF_THE_ROUTE_THROUGH_THE_ONE_ID_PYTHON_SDK = "sdk"
NAME_OF_THE_ROUTE_THROUGH_THE_ONE_ID_HELPER_BINARY = "helper"
# The names that `oneid.credentials.local_signing_device_type_for_credentials` returns.
NAMES_OF_THE_LOCAL_SIGNING_DEVICE_TYPES_OF_THE_ONE_ID_SDK = ("tpm", "piv", "enclave", "software")
# The value of `--type` that the helper's `sign` command takes for the two device types that it can sign with (the Secure Enclave has its own helper; a software key needs none).
NAMES_OF_THE_HELPER_TYPE_ARGUMENT_BY_LOCAL_SIGNING_DEVICE_TYPE = {"tpm": "tpm", "piv": "yubikey"}
NAME_OF_THE_CREDENTIALS_FILE_OF_THE_ONE_ID_SDK = "credentials.json"
# The flag of CreateProcess that gives the child process no console window. A Windows process WITHOUT a console (a service, the MCP server of `rog`) that starts the helper without it gets a child that
# ends at once with status 0xC0000142 (measured on `rog`, DECISIONS F58 (2)).
WINDOWS_PROCESS_CREATION_FLAG_CREATE_NO_WINDOW = 0x08000000
SECONDS_THAT_THE_ONE_ID_HELPER_BINARY_MAY_TAKE_TO_SIGN_ONE_MESSAGE = 120.0
SECONDS_THAT_THE_ONE_ID_HELPER_BINARY_MAY_TAKE_TO_REPORT_ITS_VERSION = 30.0
# This adapter signs MESSAGES (Level B: 63 octets), not documents: a cap keeps a program that is handed this signer from using it as a general signing oracle for big data.
MAXIMUM_OCTETS_OF_A_MESSAGE_THAT_THIS_ADAPTER_ASKS_THE_ONE_ID_SIGNER_TO_SIGN = 1024
MAXIMUM_OCTETS_OF_A_SIGNATURE_THAT_THIS_ADAPTER_ACCEPTS_FROM_THE_ONE_ID_SIGNER = 1024
NAMES_OF_THE_PUBLIC_MEMBERS_OF_A_SIGNER_ANSWER_THAT_ARE_KEPT = ("ak_handle", "serial_number")
_PATTERN_OF_AN_ERROR_CODE_OF_THE_HELPER = re.compile(r"[A-Za-z0-9_]{1,64}\Z")
# What the helper's own `algorithm` text means, as the short names of JSON Web Algorithms that the SDK uses (oneid/verify.py `_sign_with_tpm`, `_sign_with_piv`).
_SHORT_NAMES_OF_THE_SIGNATURE_SCHEMES_BY_THE_TEXT_OF_THE_HELPER = {"RSASSA-SHA256": "RS256", "RS256": "RS256", "ECDSA-SHA256": "ES256", "ES256": "ES256", "PS256": "PS256", "RSASSA-PSS-SHA256": "PS256"}
# The reason codes by the error code that the helper puts into its JSON answer (oneid/helper.py `_run_binary_command` maps the same codes to its exception classes).
_REASON_CODES_BY_THE_ERROR_CODE_OF_THE_HELPER = {
  "SIGNING_PURPOSE_SEPARATION": "signer_refused_the_message_because_of_the_signing_purpose",
  "NO_HSM_FOUND": "no_hardware_security_module_was_found_by_the_signer",
  "TBS_ACCESS_DENIED": "the_tpm_is_not_accessible_to_the_signer",
  "TBS_ACCESS_NOT_CONFIGURED": "the_tpm_is_not_accessible_to_the_signer",
  "UAC_DENIED": "the_signer_needed_a_permission_that_was_denied",
  "HSM_ACCESS_ERROR": "the_hardware_security_module_could_not_be_used_by_the_signer",
}


class OneIdIdentitySignerRefused(Exception):
  """The 1id identity signer cannot be used for this request. `reason_code` is a short stable word; `safe_message` never contains the message, a signature, a key or any secret."""

  def __init__(self, reason_code: str, safe_message: str):
    super().__init__(f"{reason_code}: {safe_message}")
    self.reason_code = reason_code
    self.safe_message = safe_message


class MessageSignatureOfTheOneIdIdentityKey(NamedTuple):
  """What the 1id signer answered for one message. `signature_scheme_short_name_or_none_when_not_reported` is "RS256" (RSASSA-PKCS1-v1_5 with SHA-256), "ES256" (ECDSA P-256 with SHA-256), "PS256", or
  None when the signer does not say (the software key of an identity: its scheme follows from its key type). `public_facts_reported_by_the_signer` holds only public members of the answer (the TPM
  handle, the serial number of a YubiKey)."""
  signature_octets: bytes
  signature_scheme_short_name_or_none_when_not_reported: Optional[str]
  algorithm_text_as_reported_by_the_signer_or_none: Optional[str]
  route_name: str
  local_signing_device_type: str
  public_facts_reported_by_the_signer: Dict[str, Any]


# ------------------------------------------------------------------------------------------------------------------------------- the credentials directory and the public facts

def find_the_one_id_credentials_directory_of_this_machine(
    operating_system_name: Optional[str] = None, environment_variables: Optional[Mapping[str, str]] = None, home_directory: Optional[Path] = None) -> Path:
  """The same rule as `oneid.credentials.get_credentials_directory` (gate C6.9 compares the two for several environments): Windows `%APPDATA%\\oneid`, else `$XDG_CONFIG_HOME/oneid`, else `~/.config/oneid`."""
  system_name = platform.system() if operating_system_name is None else operating_system_name
  environment = os.environ if environment_variables is None else environment_variables
  home = Path.home() if home_directory is None else Path(home_directory)
  if system_name == "Windows":
    application_data_directory = environment.get("APPDATA")
    if application_data_directory:
      return Path(application_data_directory) / "oneid"
    return home / "AppData" / "Roaming" / "oneid"
  configuration_home_directory = environment.get("XDG_CONFIG_HOME")
  if configuration_home_directory:
    return Path(configuration_home_directory) / "oneid"
  return home / ".config" / "oneid"


def decide_the_local_signing_device_type_by_the_rule_of_the_one_id_sdk(
    hsm_key_reference: Optional[str], trust_tier: Optional[str], key_algorithm: Optional[str], has_a_software_private_key: bool) -> Optional[str]:
  """The same rule as `oneid.credentials.local_signing_device_type_for_credentials` (gate C6.9 compares the two over a table of cases): the ENROLLED LOCAL BINDING decides (`hsm_key_reference`:
  "piv-*" is a YubiKey, "secure-enclave" the Secure Enclave, any other reference the TPM key); the trust tier is only the fallback when no reference is stored."""
  key_reference = (hsm_key_reference or "").strip()
  if key_reference.startswith("piv-"):
    return "piv"
  if key_reference == "secure-enclave":
    return "enclave"
  if key_reference:
    return "tpm"
  tier = trust_tier or "declared"
  if tier == "portable":
    return "piv"
  if tier == "enclave":
    return "enclave"
  if tier in ("sovereign", "virtual") or key_algorithm == "tpm-ak":
    return "tpm"
  if has_a_software_private_key:
    return "software"
  return None


def read_the_public_identity_facts_from_the_one_id_credentials_file(credentials_directory: Optional[Path] = None) -> Dict[str, Any]:
  """Reads `credentials.json` of the 1id SDK and returns ONLY public facts: the identity URN, the trust tier, the key algorithm, the device reference, the local signing device type that the SDK's rule
  gives, and the certificate chains as PEM text (`certificate_chain_pem_texts_by_name`: the identity chain and one entry per device chain). The client secret, the private key and every other member of the file
  are not copied into the result."""
  directory = find_the_one_id_credentials_directory_of_this_machine() if credentials_directory is None else Path(credentials_directory)
  credentials_file_path = directory / NAME_OF_THE_CREDENTIALS_FILE_OF_THE_ONE_ID_SDK
  try:
    document = json.loads(credentials_file_path.read_text(encoding="utf-8"))
  except FileNotFoundError:
    raise OneIdIdentitySignerRefused("identity_is_not_enrolled_on_this_machine", "there is no 1id credentials file in the credentials directory") from None
  except (OSError, ValueError):
    raise OneIdIdentitySignerRefused("credentials_file_cannot_be_read", "the 1id credentials file cannot be read or is not JSON") from None
  if not isinstance(document, dict):
    raise OneIdIdentitySignerRefused("credentials_file_cannot_be_read", "the 1id credentials file is not a JSON object")
  certificate_chain_pem_texts_by_name: Dict[str, str] = {}
  identity_chain_text = document.get("identity_certificate_chain_pem")
  if isinstance(identity_chain_text, str) and identity_chain_text.strip():
    certificate_chain_pem_texts_by_name["identity_certificate_chain"] = identity_chain_text
  device_chains = document.get("device_certificate_chains")
  if isinstance(device_chains, dict):
    for device_name, chain_data in sorted(device_chains.items(), key=lambda item: str(item[0])):
      chain_text = chain_data.get("certificate_chain_pem") if isinstance(chain_data, dict) else chain_data
      if isinstance(device_name, str) and isinstance(chain_text, str) and chain_text.strip():
        certificate_chain_pem_texts_by_name[f"device_certificate_chain:{device_name}"] = chain_text

  def read_a_text_member_or_none(member_name: str) -> Optional[str]:
    member_value = document.get(member_name)
    return member_value if isinstance(member_value, str) else None

  private_key_text = document.get("private_key_pem")
  has_a_software_private_key = isinstance(private_key_text, str) and bool(private_key_text.strip())
  return {
    "agent_identity_urn": read_a_text_member_or_none("agent_identity_urn"), "trust_tier": read_a_text_member_or_none("trust_tier"), "key_algorithm": read_a_text_member_or_none("key_algorithm"),
    "hsm_key_reference": read_a_text_member_or_none("hsm_key_reference"), "enrolled_at": read_a_text_member_or_none("enrolled_at"),
    "local_signing_device_type": decide_the_local_signing_device_type_by_the_rule_of_the_one_id_sdk(
      read_a_text_member_or_none("hsm_key_reference"), read_a_text_member_or_none("trust_tier"), read_a_text_member_or_none("key_algorithm"), has_a_software_private_key),
    "identity_has_a_software_private_key_in_its_credentials_file": has_a_software_private_key,
    "certificate_chain_pem_texts_by_name": certificate_chain_pem_texts_by_name}


# ------------------------------------------------------------------------------------------------------------------------------------------------ small readers

def _refuse_unless_the_message_is_octets_of_an_acceptable_size(message_octets: Any) -> bytes:
  if type(message_octets) is not bytes:
    raise OneIdIdentitySignerRefused("message_is_not_a_bytes_value", "the message to sign must be a bytes value")
  if not (1 <= len(message_octets) <= MAXIMUM_OCTETS_OF_A_MESSAGE_THAT_THIS_ADAPTER_ASKS_THE_ONE_ID_SIGNER_TO_SIGN):
    raise OneIdIdentitySignerRefused("message_size_is_not_accepted", f"the message must have 1 to {MAXIMUM_OCTETS_OF_A_MESSAGE_THAT_THIS_ADAPTER_ASKS_THE_ONE_ID_SIGNER_TO_SIGN} octets")
  return message_octets


def _name_the_signature_scheme_of_a_signer_answer_text(algorithm_text: Optional[str]) -> Optional[str]:
  if algorithm_text is None:
    return None
  return _SHORT_NAMES_OF_THE_SIGNATURE_SCHEMES_BY_THE_TEXT_OF_THE_HELPER.get(algorithm_text, algorithm_text)


def _make_the_message_signature_from_the_answer_of_the_one_id_signer(
    answer: Any, route_name: str, local_signing_device_type: str) -> MessageSignatureOfTheOneIdIdentityKey:
  if not isinstance(answer, dict):
    raise OneIdIdentitySignerRefused("signer_answer_is_not_a_json_object", "the answer of the 1id signer is not a JSON object")
  signature_text = answer.get("signature_b64")
  if not isinstance(signature_text, str) or not signature_text:
    raise OneIdIdentitySignerRefused("signer_answer_has_no_signature", "the answer of the 1id signer has no signature_b64 text")
  try:
    signature_octets = base64.b64decode(signature_text, validate=True)
  except (binascii.Error, ValueError):
    raise OneIdIdentitySignerRefused("signer_signature_is_not_base64", "the signature_b64 text of the 1id signer is not base64") from None
  if not (1 <= len(signature_octets) <= MAXIMUM_OCTETS_OF_A_SIGNATURE_THAT_THIS_ADAPTER_ACCEPTS_FROM_THE_ONE_ID_SIGNER):
    raise OneIdIdentitySignerRefused("signer_signature_size_is_not_accepted", "the signature of the 1id signer is empty or far too long")
  algorithm_text = answer.get("algorithm")
  algorithm_text = algorithm_text if isinstance(algorithm_text, str) and len(algorithm_text) <= 64 else None
  public_facts = {member_name: answer[member_name] for member_name in NAMES_OF_THE_PUBLIC_MEMBERS_OF_A_SIGNER_ANSWER_THAT_ARE_KEPT
                  if isinstance(answer.get(member_name), (str, int)) and not isinstance(answer.get(member_name), bool) and len(str(answer[member_name])) <= 64}
  return MessageSignatureOfTheOneIdIdentityKey(
    signature_octets, _name_the_signature_scheme_of_a_signer_answer_text(algorithm_text), algorithm_text, route_name, local_signing_device_type, public_facts)


# ------------------------------------------------------------------------------------------------------------------------------------------------- route one: the SDK

def _make_a_refusal_from_a_failure_of_the_one_id_sdk(problem: BaseException) -> OneIdIdentitySignerRefused:
  """Maps by the NAMES of the classes in the exception's lineage (so that no import of the SDK's exceptions is needed and a renamed module cannot break the mapping). Only the class name is kept:
  the message of an SDK error can name a path or a device."""
  class_names = [one_class.__name__ for one_class in type(problem).__mro__]
  if "SigningPurposeSeparationError" in class_names:
    return OneIdIdentitySignerRefused("signer_refused_the_message_because_of_the_signing_purpose", "the 1id signer refused the message: it has a shape that the generic purpose does not sign")
  if "NotEnrolledError" in class_names:
    return OneIdIdentitySignerRefused("identity_is_not_enrolled_on_this_machine", "the 1id SDK says that this machine has no enrolled identity that can sign")
  if "NoHSMError" in class_names or "TPMSetupRequiredError" in class_names:
    return OneIdIdentitySignerRefused("no_hardware_security_module_was_found_by_the_signer", f"the 1id SDK reported {type(problem).__name__}")
  if "BinaryNotFoundError" in class_names:
    return OneIdIdentitySignerRefused("helper_binary_is_not_available", "the 1id SDK could not find or run the helper program")
  if "HSMAccessError" in class_names or "UACDeniedError" in class_names:
    return OneIdIdentitySignerRefused("the_local_signing_device_failed", f"the 1id SDK reported {type(problem).__name__}")
  return OneIdIdentitySignerRefused("the_one_id_sdk_failed", f"the 1id SDK raised {type(problem).__name__}")


def sign_a_message_with_the_one_id_identity_key_through_the_sdk(
    message_octets: bytes, signing_device_type: Optional[str] = None, piv_serial_number: Optional[int] = None) -> MessageSignatureOfTheOneIdIdentityKey:
  """Signs the message with the key of the enrolled local device of the 1id identity, through the functions of the `oneid` Python package: the TPM attestation key, the YubiKey PIV key, the Secure
  Enclave key or the software key of the identity (`signing_device_type` names one of them, as in `oneid.verify.sign_challenge`; None means the enrolled one). The SDK's own purpose guard is in force.
  Nothing is sent over a network by this function (the SDK downloads its helper program when it is missing: that is the SDK's own step, not this function's)."""
  message = _refuse_unless_the_message_is_octets_of_an_acceptable_size(message_octets)
  if signing_device_type is not None and signing_device_type not in NAMES_OF_THE_LOCAL_SIGNING_DEVICE_TYPES_OF_THE_ONE_ID_SDK:
    raise OneIdIdentitySignerRefused("signing_device_type_is_unknown", "the signing device type is not one of tpm, piv, enclave, software")
  try:
    from oneid import credentials as one_id_sdk_credentials  # noqa: PLC0415  (lazy on purpose: gate C6.9 checks that this is the only place of the library that names the package)
    from oneid import helper as one_id_sdk_helper  # noqa: PLC0415
    from oneid import keys as one_id_sdk_keys  # noqa: PLC0415
  except ImportError:
    raise OneIdIdentitySignerRefused("the_one_id_python_package_is_not_installed", "the `oneid` Python package is not installed in this environment") from None
  chosen_device_type = "unknown"
  try:
    stored_credentials = one_id_sdk_credentials.load_credentials()
    chosen_device_type = signing_device_type or one_id_sdk_credentials.local_signing_device_type_for_credentials(stored_credentials) or "unknown"
    message_as_base64_text = base64.b64encode(message).decode("ascii")
    if chosen_device_type == "tpm":
      answer: Any = one_id_sdk_helper.sign_challenge_with_tpm(message_as_base64_text, stored_credentials.hsm_key_reference or "")
    elif chosen_device_type == "piv":
      answer = one_id_sdk_helper.sign_challenge_with_piv(message_as_base64_text, piv_serial_number=piv_serial_number)
    elif chosen_device_type == "enclave":
      answer = one_id_sdk_helper.sign_challenge_with_enclave(message_as_base64_text)
    elif chosen_device_type == "software" and stored_credentials.private_key_pem:
      software_signature_octets = one_id_sdk_keys.sign_challenge_with_private_key(stored_credentials.private_key_pem, message)
      answer = {"signature_b64": base64.b64encode(software_signature_octets).decode("ascii")}
    else:
      raise OneIdIdentitySignerRefused("identity_has_no_signing_key_on_this_machine", "the credentials hold neither a private key nor a reference to a local signing device")
  except OneIdIdentitySignerRefused:
    raise
  except Exception as problem:  # the SDK's own exceptions and anything else that its code raises: mapped by class name, never by message
    raise _make_a_refusal_from_a_failure_of_the_one_id_sdk(problem) from None
  return _make_the_message_signature_from_the_answer_of_the_one_id_signer(answer, NAME_OF_THE_ROUTE_THROUGH_THE_ONE_ID_PYTHON_SDK, chosen_device_type)


# --------------------------------------------------------------------------------------------------------------------------------------- route two: the helper program

def compute_the_sha256_hexadecimal_of_a_file(file_path: Path) -> str:
  digest_state = hashlib.sha256()
  with open(file_path, "rb") as opened_file:
    for block in iter(lambda: opened_file.read(1 << 20), b""):
      digest_state.update(block)
  return digest_state.hexdigest()


def find_the_one_id_helper_binary_that_is_installed_in_the_credentials_directory(credentials_directory: Optional[Path] = None) -> Path:
  """The helper that the 1id SDK installed (`<credentials directory>/bin/oneid-enroll-<system>-<architecture>[.exe]`). Exactly one such file must exist: with none, or with several, the caller names the helper."""
  directory = find_the_one_id_credentials_directory_of_this_machine() if credentials_directory is None else Path(credentials_directory)
  binary_directory = directory / "bin"
  candidates = sorted(path for path in binary_directory.glob("oneid-enroll-*") if path.is_file() and path.suffix.lower() in ("", ".exe")) if binary_directory.is_dir() else []
  if len(candidates) != 1:
    raise OneIdIdentitySignerRefused("helper_binary_cannot_be_chosen", f"{len(candidates)} helper programs named oneid-enroll-* were found in the bin directory of the credentials directory; name the helper")
  return candidates[0]


def build_the_command_line_of_the_one_id_helper_sign_command(
    helper_binary_path: Any, message_octets: bytes, signing_device_type: str, piv_serial_number: Optional[int] = None) -> list:
  """`<helper> sign --json --type tpm|yubikey --nonce <base64 of the message> [--serial N]`: the arguments that `oneid.helper.sign_challenge_with_tpm` and `sign_challenge_with_piv` pass to the same helper
  command, with `--type` named (gate C6.9 runs the SDK's functions against a double of the helper and compares what each of them sends)."""
  helper_type_name = NAMES_OF_THE_HELPER_TYPE_ARGUMENT_BY_LOCAL_SIGNING_DEVICE_TYPE.get(signing_device_type)
  if helper_type_name is None:
    raise OneIdIdentitySignerRefused("signing_device_type_is_not_available_through_the_helper_route", "the helper route signs with the TPM key (tpm) or the YubiKey PIV key (piv) only")
  command_line = [str(helper_binary_path), "sign", "--json", "--type", helper_type_name, "--nonce", base64.b64encode(_refuse_unless_the_message_is_octets_of_an_acceptable_size(message_octets)).decode("ascii")]
  if piv_serial_number is not None:
    if type(piv_serial_number) is not int or piv_serial_number <= 0 or signing_device_type != "piv":
      raise OneIdIdentitySignerRefused("piv_serial_number_is_not_accepted", "a serial number is a positive integer and belongs to a YubiKey (piv) request")
    command_line.extend(["--serial", str(piv_serial_number)])
  return command_line


def _run_the_one_id_helper_binary_and_read_its_json_answer(command_line: list, timeout_seconds: float) -> Dict[str, Any]:
  """Starts the helper, waits at most `timeout_seconds`, and returns the parsed JSON object of a SUCCESSFUL run. Every failure is a refusal that names the helper's error code but never the arguments."""
  extra_arguments: Dict[str, Any] = {}
  if os.name == "nt":
    extra_arguments["creationflags"] = WINDOWS_PROCESS_CREATION_FLAG_CREATE_NO_WINDOW
  try:
    completed_process = subprocess.run(command_line, capture_output=True, timeout=timeout_seconds, stdin=subprocess.DEVNULL, check=False, **extra_arguments)
  except subprocess.TimeoutExpired:
    raise OneIdIdentitySignerRefused("helper_did_not_answer_in_time", f"the helper program did not finish within {timeout_seconds:g} seconds") from None
  except FileNotFoundError:
    raise OneIdIdentitySignerRefused("helper_binary_is_not_available", "the helper program does not exist at the given path") from None
  except PermissionError:
    raise OneIdIdentitySignerRefused("helper_binary_is_not_available", "the helper program cannot be executed (permission denied)") from None
  except OSError:
    raise OneIdIdentitySignerRefused("helper_binary_is_not_available", "the helper program could not be started") from None
  answer: Any = None
  standard_output_text = completed_process.stdout.decode("utf-8", errors="replace").strip()
  if standard_output_text:
    try:
      answer = json.loads(standard_output_text)
    except ValueError:
      answer = None
  if completed_process.returncode != 0:
    error_code = answer.get("error_code") if isinstance(answer, dict) else None
    if isinstance(error_code, str) and _PATTERN_OF_AN_ERROR_CODE_OF_THE_HELPER.match(error_code):
      reason_code = _REASON_CODES_BY_THE_ERROR_CODE_OF_THE_HELPER.get(error_code, "helper_reported_an_error")
      refusal = OneIdIdentitySignerRefused(reason_code, f"the helper program ended with status {completed_process.returncode} and the error code {error_code}")
      refusal.helper_error_code = error_code  # type: ignore[attr-defined]
      raise refusal
    raise OneIdIdentitySignerRefused("helper_failed", f"the helper program ended with status {completed_process.returncode} and no readable error code")
  if not isinstance(answer, dict):
    raise OneIdIdentitySignerRefused("signer_answer_is_not_a_json_object", "the answer of the helper program is not a JSON object")
  return answer


def sign_a_message_with_the_one_id_identity_key_through_the_helper_binary(
    message_octets: bytes, helper_binary_path: Any, signing_device_type: str = "tpm", piv_serial_number: Optional[int] = None,
    timeout_seconds: float = SECONDS_THAT_THE_ONE_ID_HELPER_BINARY_MAY_TAKE_TO_SIGN_ONE_MESSAGE, expected_helper_sha256_hexadecimal: Optional[str] = None) -> MessageSignatureOfTheOneIdIdentityKey:
  """Starts `oneid-enroll sign --json --type tpm|yubikey --nonce <base64 of the message>` and returns what the helper signed with the key of the identity's local device. No elevation, PIN or touch is
  asked for by this function (what the device itself asks for, it asks for). When `expected_helper_sha256_hexadecimal` is given, a helper file with another hash is not started."""
  message = _refuse_unless_the_message_is_octets_of_an_acceptable_size(message_octets)
  if expected_helper_sha256_hexadecimal is not None:
    try:
      hash_of_the_helper_file = compute_the_sha256_hexadecimal_of_a_file(Path(helper_binary_path))
    except OSError:
      raise OneIdIdentitySignerRefused("helper_binary_is_not_available", "the helper program cannot be read to check its hash") from None
    if hash_of_the_helper_file != expected_helper_sha256_hexadecimal.lower():
      raise OneIdIdentitySignerRefused("helper_binary_hash_is_not_the_expected_one", "the helper program file does not have the expected SHA-256; it was not started")
  command_line = build_the_command_line_of_the_one_id_helper_sign_command(helper_binary_path, message, signing_device_type, piv_serial_number)
  answer = _run_the_one_id_helper_binary_and_read_its_json_answer(command_line, timeout_seconds)
  return _make_the_message_signature_from_the_answer_of_the_one_id_signer(answer, NAME_OF_THE_ROUTE_THROUGH_THE_ONE_ID_HELPER_BINARY, signing_device_type)


def read_the_version_report_of_the_one_id_helper_binary(helper_binary_path: Any, timeout_seconds: float = SECONDS_THAT_THE_ONE_ID_HELPER_BINARY_MAY_TAKE_TO_REPORT_ITS_VERSION) -> Dict[str, Any]:
  """`<helper> version --json` (the command that the SDKs use to check their helper; it changes nothing) as a JSON object, plus the SHA-256 of the helper file, for a record."""
  report = _run_the_one_id_helper_binary_and_read_its_json_answer([str(helper_binary_path), "version", "--json"], timeout_seconds)
  try:
    report = dict(report)
    report["sha256_hexadecimal_of_the_helper_file"] = compute_the_sha256_hexadecimal_of_a_file(Path(helper_binary_path))
  except OSError:
    raise OneIdIdentitySignerRefused("helper_binary_is_not_available", "the helper program cannot be read to compute its hash") from None
  return report


# ----------------------------------------------------------------------------------------------------------------------------------------- ready-made message signers

def make_a_message_signer_that_uses_the_one_id_python_sdk(signing_device_type: Optional[str] = None, piv_serial_number: Optional[int] = None):
  """A function from the message octets to a MessageSignatureOfTheOneIdIdentityKey, route `sdk`."""

  def sign_the_message_through_the_one_id_python_sdk(message_octets: bytes) -> MessageSignatureOfTheOneIdIdentityKey:
    return sign_a_message_with_the_one_id_identity_key_through_the_sdk(message_octets, signing_device_type, piv_serial_number)
  return sign_the_message_through_the_one_id_python_sdk


def make_a_message_signer_that_starts_the_one_id_helper_binary(
    helper_binary_path: Any, signing_device_type: str = "tpm", piv_serial_number: Optional[int] = None,
    timeout_seconds: float = SECONDS_THAT_THE_ONE_ID_HELPER_BINARY_MAY_TAKE_TO_SIGN_ONE_MESSAGE, expected_helper_sha256_hexadecimal: Optional[str] = None):
  """A function from the message octets to a MessageSignatureOfTheOneIdIdentityKey, route `helper`."""

  def sign_the_message_by_starting_the_one_id_helper_binary(message_octets: bytes) -> MessageSignatureOfTheOneIdIdentityKey:
    return sign_a_message_with_the_one_id_identity_key_through_the_helper_binary(
      message_octets, helper_binary_path, signing_device_type, piv_serial_number, timeout_seconds, expected_helper_sha256_hexadecimal)
  return sign_the_message_by_starting_the_one_id_helper_binary
