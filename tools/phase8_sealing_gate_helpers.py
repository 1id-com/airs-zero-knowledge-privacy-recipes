"""Helpers of gate C8.8 (the agent's secret sealed to the key that signs the 1id identity) and of the maker of its real-hardware record (DECISIONS F63).

What is here is the GATE'S OWN side of the sealing: it works the sealing message, the sealing key and the opening out again from the text of the specification (the label, the associated data and the member names are
typed here, not read from the library), with HKDF and AES-GCM of the `cryptography` package and its own textbook RSASSA-PKCS1-v1_5 check, so that a fault of the library's backend shows as a difference. It also holds
the runners of the two drivers (one per language; a run is always a NEW process, so "opened in a new process" needs no special step) and the scan for the written forms of an octet string.

Nothing here prints or stores a secret outside the scratch directories that the gate makes and deletes. Test keys are random and are test data.
"""
from __future__ import annotations

import base64
import datetime
import hashlib
import json
import os
import shlex
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.x509.oid import NameOID

PROJECT_ROOT = Path(__file__).resolve().parent.parent
THE_PYTHON_DRIVER = PROJECT_ROOT / "tools" / "python_driver_of_the_one_id_identity_sealing_backend_for_gate_c8_8.py"
THE_NODE_DRIVER = PROJECT_ROOT / "tools" / "node_driver_of_the_one_id_identity_sealing_backend_for_gate_c8_8.mjs"
THE_TEST_DOUBLE_OF_THE_HELPER = PROJECT_ROOT / "tools" / "test_double_of_the_oneid_enroll_helper_that_answers_the_sign_and_version_commands.py"

# What the specification says (typed here from PHASE_GATES C8.8 and spec/protocol_conventions.json agent_secret_vault; the library's constants are compared with these by the gate).
IDENTIFIER_OF_THE_BACKEND = "one-id-identity-rsa-pkcs1-v1-5-signature-aes-256-gcm-v1"
IDENTIFIER_OF_THE_SOFTWARE_BACKEND = "software-key-file-aes-256-gcm-v1"
FORMAT_TEXT_OF_A_SEALED_FILE = "airs-zkpr-sealed-secret-v1"
LABEL_OF_THE_SEALING_MESSAGE = b"airs-zkpr-v1/vault-sealing-key"
NAMES_OF_THE_MEMBERS_OF_A_SEALED_FILE = ("ciphertext_and_tag_base64", "format", "identity_public_key_sha256_hexadecimal", "list_name", "nonce_base64", "salt_base64", "sealing_backend")
SALT_OCTETS = 32
NONCE_OCTETS = 12
TAG_OCTETS = 16
SECRET_OCTETS = 32
LEVEL_B_MESSAGE_PREFIX = b"airs-zkpr-v1/level-b-challenge"
RESERVED_MODE_1_LABEL = b"AIRS-Email-Mode1-v1\x00"
NAME_OF_THE_HELPER_BINARY_FILE_THAT_THE_SDK_WOULD_INSTALL_ON_LINUX = "oneid-enroll-linux-amd64"
URN_OF_THE_TEST_IDENTITY = "urn:aid:global:id-abcde-fghjk-mnpqr-stuvw"
MARKER_OF_A_SECRET_PIN = "PIN 482915"
MARKER_OF_A_CLIENT_SECRET = "CLIENT-SECRET-MARKER-5f3a91c2e7"
# DigestInfo prefix of SHA-256 (RFC 8017 section 9.2 note 1), typed here for the textbook check.
DIGEST_INFO_PREFIX_OF_SHA256 = bytes.fromhex("3031300d060960864801650304020105000420")
TEXT_THAT_STARTS_THE_DIGEST_OF_A_SECRET = b"gate-c8-8-secret-digest"


# ---------------------------------------------------------------------------------------------------------------------------------------------------------------- the gate's own sealing

def make_the_sealing_message_octets(list_name: str, salt_octets: bytes) -> bytes:
  return LABEL_OF_THE_SEALING_MESSAGE + b"\x00" + list_name.encode("utf-8") + b"\x00" + salt_octets


def make_the_associated_data_octets(list_name: str, backend_identifier: str = IDENTIFIER_OF_THE_BACKEND) -> bytes:
  return f"{FORMAT_TEXT_OF_A_SEALED_FILE}|{backend_identifier}|{list_name}".encode("utf-8")


def derive_the_sealing_key_octets(signature_octets: bytes, salt_octets: bytes, list_name: str) -> bytes:
  return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt_octets, info=make_the_associated_data_octets(list_name)).derive(signature_octets)


def verify_an_rsassa_pkcs1_v1_5_sha256_signature_with_the_textbook_algorithm(modulus: int, public_exponent: int, message_octets: bytes, signature_octets: bytes) -> bool:
  """RFC 8017 section 8.2.2 and 9.2 done by hand: s^e mod n must be 0x00 0x01 FF..FF 0x00 DigestInfo(SHA-256(message))."""
  octet_count = (modulus.bit_length() + 7) // 8
  if len(signature_octets) != octet_count:
    return False
  signature_integer = int.from_bytes(signature_octets, "big")
  if signature_integer >= modulus:
    return False
  recovered = pow(signature_integer, public_exponent, modulus).to_bytes(octet_count, "big")
  digest_info = DIGEST_INFO_PREFIX_OF_SHA256 + hashlib.sha256(message_octets).digest()
  expected = b"\x00\x01" + b"\xff" * (octet_count - len(digest_info) - 3) + b"\x00" + digest_info
  return recovered == expected


def compute_the_sha256_hexadecimal_of_the_der_public_key_of_a_public_key(public_key: Any) -> str:
  return hashlib.sha256(public_key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)).hexdigest()


def open_a_sealed_document_with_a_private_key_or_raise(private_key: rsa.RSAPrivateKey, sealed_document: Dict[str, Any], list_name: str) -> bytes:
  """The gate's own opening: the signature of the key over the sealing message (its salt is in the document), HKDF, AES-256-GCM. Raises when the document does not open."""
  salt_octets = base64.b64decode(sealed_document["salt_base64"], validate=True)
  nonce_octets = base64.b64decode(sealed_document["nonce_base64"], validate=True)
  ciphertext_and_tag_octets = base64.b64decode(sealed_document["ciphertext_and_tag_base64"], validate=True)
  signature_octets = private_key.sign(make_the_sealing_message_octets(list_name, salt_octets), padding.PKCS1v15(), hashes.SHA256())
  return AESGCM(derive_the_sealing_key_octets(signature_octets, salt_octets, list_name)).decrypt(nonce_octets, ciphertext_and_tag_octets, make_the_associated_data_octets(list_name))


def open_a_sealed_document_with_a_signature_or_raise(signature_octets: bytes, sealed_document: Dict[str, Any], list_name: str) -> bytes:
  """The same, from a signature that somebody else made (the record of a real device holds one)."""
  salt_octets = base64.b64decode(sealed_document["salt_base64"], validate=True)
  nonce_octets = base64.b64decode(sealed_document["nonce_base64"], validate=True)
  ciphertext_and_tag_octets = base64.b64decode(sealed_document["ciphertext_and_tag_base64"], validate=True)
  return AESGCM(derive_the_sealing_key_octets(signature_octets, salt_octets, list_name)).decrypt(nonce_octets, ciphertext_and_tag_octets, make_the_associated_data_octets(list_name))


def compute_the_digest_of_a_secret(secret_octets: bytes) -> str:
  return hashlib.sha256(TEXT_THAT_STARTS_THE_DIGEST_OF_A_SECRET + secret_octets).hexdigest()


def compute_the_file_name_of_a_list(list_name: str) -> str:
  return hashlib.sha256(list_name.encode("utf-8")).hexdigest() + ".sealed.json"


def read_the_sealed_document_of_a_list(vault_directory: Path, list_name: str) -> Dict[str, Any]:
  return json.loads((Path(vault_directory) / compute_the_file_name_of_a_list(list_name)).read_text(encoding="utf-8"))


def write_a_sealed_document_of_a_list(vault_directory: Path, list_name_that_names_the_file: str, document: Any) -> Path:
  """Writes a document (or a text) as the sealed file of a list, owner-only, as a tampered vault would hold it."""
  path = Path(vault_directory) / compute_the_file_name_of_a_list(list_name_that_names_the_file)
  path.parent.mkdir(parents=True, exist_ok=True)
  path.write_text(document if isinstance(document, str) else json.dumps(document, indent=1) + "\n", encoding="utf-8")
  path.chmod(0o600)
  return path


def list_the_sealed_files_of_a_vault(vault_directory: Path) -> List[str]:
  directory = Path(vault_directory)
  return sorted(path.name for path in directory.iterdir()) if directory.is_dir() else []


# ------------------------------------------------------------------------------------------------------------------------------------------------------------- the written forms of octets

def list_the_written_forms_of_octets(octets: bytes) -> Dict[str, bytes]:
  """Every way that the octets could be written into a file or a message that this gate can think of: raw, reversed, hexadecimal, base64 (four kinds), the decimal number, a list of numbers."""
  as_integer = int.from_bytes(octets, "big")
  return {
    "the raw octets": octets, "the raw octets reversed": octets[::-1],
    "hexadecimal, lower case": octets.hex().encode("ascii"), "hexadecimal, upper case": octets.hex().upper().encode("ascii"),
    "standard base64, padded": base64.b64encode(octets), "standard base64, unpadded": base64.b64encode(octets).rstrip(b"="),
    "url-safe base64, padded": base64.urlsafe_b64encode(octets), "url-safe base64, unpadded": base64.urlsafe_b64encode(octets).rstrip(b"="),
    "the decimal number (big endian)": str(as_integer).encode("ascii"), "the decimal number (little endian)": str(int.from_bytes(octets, "little")).encode("ascii"),
    "a JSON list of numbers": json.dumps(list(octets)).encode("ascii"), "a JSON list of numbers without spaces": json.dumps(list(octets), separators=(",", ":")).encode("ascii")}


def find_the_written_forms_of_octets_in(data: bytes, octets: bytes) -> List[str]:
  return [form_name for form_name, form_octets in list_the_written_forms_of_octets(octets).items() if form_octets in data]


# ------------------------------------------------------------------------------------------------------------------------------------------------------------------- test keys and chains

START_OF_THE_VALIDITY = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)
END_OF_THE_VALIDITY = datetime.datetime(2046, 1, 1, tzinfo=datetime.timezone.utc)


def make_a_test_rsa_2048_private_key() -> rsa.RSAPrivateKey:
  return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def write_a_private_key_as_pkcs8_pem_text(private_key: Any) -> str:
  return private_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode("ascii")


def make_a_certificate_chain_text_with_a_leaf_for_a_public_key(leaf_public_key: Any, certificate_authority_private_key: rsa.RSAPrivateKey, leaf_common_name: str = URN_OF_THE_TEST_IDENTITY) -> str:
  """PEM text of two certificates, the LEAF first, then the authority (the order of the chains that the 1id Registrar stores). Test data only."""
  authority_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "c8-8 gate certificate authority (test data only)")])
  authority_certificate = (x509.CertificateBuilder().subject_name(authority_name).issuer_name(authority_name).public_key(certificate_authority_private_key.public_key()).serial_number(1)
                           .not_valid_before(START_OF_THE_VALIDITY).not_valid_after(END_OF_THE_VALIDITY).add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
                           .sign(certificate_authority_private_key, hashes.SHA256()))
  leaf_certificate = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, leaf_common_name)])).issuer_name(authority_name).public_key(leaf_public_key)
                      .serial_number(int.from_bytes(hashlib.sha256(leaf_common_name.encode("utf-8")).digest()[:8], "big") | 1).not_valid_before(START_OF_THE_VALIDITY).not_valid_after(END_OF_THE_VALIDITY)
                      .sign(certificate_authority_private_key, hashes.SHA256()))
  return leaf_certificate.public_bytes(serialization.Encoding.PEM).decode("ascii") + authority_certificate.public_bytes(serialization.Encoding.PEM).decode("ascii")


def save_a_credentials_file_with_the_one_id_sdk(config_home_directory: Path, **members_of_the_stored_credentials: Any) -> Path:
  """Writes the credentials file with the SDK's own writer (so that its form is the SDK's) under `<config_home_directory>/oneid/`; returns that directory. Secrets are the markers of this gate."""
  from oneid.credentials import StoredCredentials, save_credentials  # noqa: PLC0415
  members: Dict[str, Any] = dict(
    client_id="id-abcde-fghjk-mnpqr-stuvw", client_secret=MARKER_OF_A_CLIENT_SECRET, token_endpoint="https://example.invalid/token", api_base_url="https://example.invalid",
    trust_tier="sovereign", key_algorithm="tpm-ak", agent_identity_urn=URN_OF_THE_TEST_IDENTITY, enrolled_at="2026-12-15T00:00:00Z",
    mailpal_app_password="MAILPAL-PASSWORD-MARKER-77c1", enclave_key_data_representation_b64="ENCLAVE-KEY-DATA-MARKER-3b9d")
  members.update(members_of_the_stored_credentials)
  config_home_directory.mkdir(parents=True, exist_ok=True)
  previous_value = os.environ.get("XDG_CONFIG_HOME")
  os.environ["XDG_CONFIG_HOME"] = str(config_home_directory)
  try:
    save_credentials(StoredCredentials(**members))
  finally:
    if previous_value is None:
      os.environ.pop("XDG_CONFIG_HOME", None)
    else:
      os.environ["XDG_CONFIG_HOME"] = previous_value
  return config_home_directory / "oneid"


def make_a_wrapper_of_the_test_double_of_the_helper(
    behavior_name: str, directory: Path, private_key_pem_text: Optional[str] = None, other_private_key_pem_text: Optional[str] = None,
    wrapper_file_name: str = NAME_OF_THE_HELPER_BINARY_FILE_THAT_THE_SDK_WOULD_INSTALL_ON_LINUX) -> Tuple[Path, Path]:
  """A one-line executable shell script around the test double (so that an adapter starts a PROGRAM, as it starts the real helper). Returns (the wrapper, the file in which the double logs the arguments of
  every run). The private keys are written next to it with owner-only permissions."""
  directory.mkdir(parents=True, exist_ok=True)
  log_file_path = directory / f"{wrapper_file_name}.arguments.log"
  command_words = [sys.executable, str(THE_TEST_DOUBLE_OF_THE_HELPER), "--behavior", behavior_name, "--log-file", str(log_file_path)]
  for option_name, pem_text, file_suffix in (("--private-key-pem-file", private_key_pem_text, "first"), ("--other-private-key-pem-file", other_private_key_pem_text, "other")):
    if pem_text is not None:
      pem_file_path = directory / f"{wrapper_file_name}.{file_suffix}.key.pem"
      pem_file_path.write_text(pem_text, encoding="ascii")
      pem_file_path.chmod(0o600)
      command_words.extend([option_name, str(pem_file_path)])
  wrapper_path = directory / wrapper_file_name
  wrapper_path.write_text("#!/bin/sh\nexec " + " ".join(shlex.quote(word) for word in command_words) + " -- \"$@\"\n", encoding="ascii")
  wrapper_path.chmod(0o755)
  return wrapper_path, log_file_path


def read_the_messages_that_a_signer_was_asked_to_sign(log_path: Path) -> List[bytes]:
  if not Path(log_path).is_file():
    return []
  return [bytes.fromhex(line) for line in Path(log_path).read_text(encoding="ascii").splitlines() if line.strip()]


# ------------------------------------------------------------------------------------------------------------------------------------------------------------------- running the drivers

STANDARD_ERROR_TEXTS_OF_THE_DRIVERS: List[Tuple[str, str]] = []  # (language, the text that the driver wrote to its standard error) of every run in this process


def read_the_messages_that_a_helper_test_double_was_asked_to_sign(arguments_log_path: Path) -> List[bytes]:
  """The test double of the helper logs the arguments of every run as one JSON line; the message of a `sign` run is the base64 text after --nonce."""
  if not Path(arguments_log_path).is_file():
    return []
  messages: List[bytes] = []
  for line in Path(arguments_log_path).read_text(encoding="utf-8").splitlines():
    if not line.strip():
      continue
    arguments = json.loads(line)["arguments"]
    if arguments[:1] == ["sign"] and "--nonce" in arguments:
      messages.append(base64.b64decode(arguments[arguments.index("--nonce") + 1]))
  return messages


def read_the_arguments_that_a_helper_test_double_was_started_with(arguments_log_path: Path) -> List[List[str]]:
  if not Path(arguments_log_path).is_file():
    return []
  return [json.loads(line)["arguments"] for line in Path(arguments_log_path).read_text(encoding="utf-8").splitlines() if line.strip()]


def run_the_cases_in_a_new_process(language_name: str, cases: List[Dict[str, Any]], timeout_seconds: float = 600.0) -> List[List[Dict[str, Any]]]:
  """Starts the driver of the language (a NEW process every time), gives it the cases as JSON on standard input and returns the outcomes: one list per case. A driver that fails is an error here."""
  if language_name == "python":
    command = [sys.executable, "-B", str(THE_PYTHON_DRIVER)]
  else:
    command = ["node", str(THE_NODE_DRIVER)]
  environment = dict(os.environ)
  environment.pop("XDG_CONFIG_HOME", None)  # only a case that names it may have it
  completed = subprocess.run(command, input=json.dumps({"cases": cases}), capture_output=True, text=True, timeout=timeout_seconds, cwd=str(PROJECT_ROOT), env=environment)
  STANDARD_ERROR_TEXTS_OF_THE_DRIVERS.append((language_name, completed.stderr))  # the gate scans them for anything that must not be written
  if completed.returncode != 0:
    raise RuntimeError(f"the {language_name} driver ended with status {completed.returncode}: {completed.stderr.strip()[:600]}")
  try:
    reply = json.loads(completed.stdout)
  except ValueError:
    raise RuntimeError(f"the {language_name} driver did not answer with JSON: {completed.stdout[:200]!r} {completed.stderr.strip()[:300]}") from None
  if len(reply["outcomes"]) != len(cases):
    raise RuntimeError(f"the {language_name} driver answered {len(reply['outcomes'])} outcomes for {len(cases)} cases")
  return reply["outcomes"]


def describe_the_stand_in_signer(private_key_pem_text: str, log_path: Optional[Path] = None, **changes: Any) -> Dict[str, Any]:
  """The `signer` member of a case: a stand-in for the device that signs with the key (see the docstring of the Python driver for the changes it takes)."""
  signer: Dict[str, Any] = {"private_key_pem": private_key_pem_text}
  if log_path is not None:
    signer["log_path"] = str(log_path)
  signer.update(changes)
  return signer


def describe_the_rsa_identity(private_key: rsa.RSAPrivateKey) -> Dict[str, Any]:
  return {"kind": "rsa", "modulus_hex": format(private_key.public_key().public_numbers().n, "x")}


def describe_the_p256_identity(private_key: ec.EllipticCurvePrivateKey) -> Dict[str, Any]:
  numbers = private_key.public_key().public_numbers()
  return {"kind": "p256", "x_hex": format(numbers.x, "x"), "y_hex": format(numbers.y, "x")}


# ------------------------------------------------------------------------------------------------------------------------------------------ the record of a sealing on a real device

NAME_OF_THE_RECORD_FORMAT = "airs-zkpr-vault-sealing-record-v1"
# The order of the prime subgroup of Baby Jubjub (EIP-2494), typed here: a canonical secret is 1 <= secret < this.
ORDER_OF_THE_BABY_JUBJUB_PRIME_SUBGROUP = 2736030358979909402780800718157159386076813972158567259200215660948447373041
PATTERN_OF_THE_URN_OF_AN_AGENT_IDENTITY = r"urn:aid:global:id-[a-z0-9]{5}(-[a-z0-9]{5}){3}\Z"
SENTENCES_THAT_THE_RECORD_MUST_SAY = (
  "SHOWS: the sealing signature was made by the key of the identity named in this record, through the helper program of the 1id software on the machine named in this record, and it verifies under the "
  "public key in the leaf of that identity's certificate chain.",
  "SHOWS: the library's backend sealed a vault secret in one operating-system process and opened it again in a later, separate process of the same machine; both processes gave the same value (compared by a digest).",
  "SHOWS: the signatures asked for the sealing message of the sealed file (two in the first process, one in the second) are identical, so this identity key signed deterministically in practice.",
  "DOES NOT SHOW: that the private key lives in a TPM; it shows only that the signing went through the helper program that the 1id software uses for a TPM identity. The claim that the key is a TPM key rests on the 1id "
  "enrolment and its attestation, which this record does not contain.",
  "DOES NOT SHOW: that no other program of the same user can ask the helper for the same signature and so open the sealed file: it can (the honest limit of this backend, spec/protocol_conventions.json "
  "agent_secret_vault.one_id_identity_signature_backend.honest_limit).",
  "THE VALUE THAT WAS SEALED is a throwaway test value that the run drew itself, not a secret of an agent; the signatures in this record are the key material of that test value and are kept here on purpose.",
  "ONE RUN ON ONE MACHINE is a record, not a proof for every TPM or every Windows version; the gate checks the record again offline and cannot repeat the signing.")
NAMES_OF_THE_MEMBERS_OF_A_SEALING_RECORD = frozenset({
  "code_that_ran", "identity", "key_machine", "list_name", "made_at_utc", "pinned_helper_sha256_hexadecimal", "record_format", "sealed_file_text", "step_one_sealing", "step_two_opening", "test_data_warning",
  "what_the_record_does_and_does_not_show"})
NAMES_OF_THE_MEMBERS_OF_THE_IDENTITY_OF_A_SEALING_RECORD = frozenset({
  "agent_identity_urn", "certificate_chain_pem_texts_by_name", "enrolled_at", "hsm_key_reference", "key_algorithm", "leaf_certificate_subject_common_name", "local_signing_device_type",
  "name_of_the_certificate_chain_whose_leaf_is_the_key", "sha256_hexadecimal_of_the_leaf_certificate_in_der_form", "trust_tier"})
NAMES_OF_THE_MEMBERS_OF_THE_KEY_MACHINE_OF_A_SEALING_RECORD = frozenset({"helper_version_report", "machine", "machine_alias", "python_version_of_the_key_machine"})
NAMES_OF_THE_MEMBERS_OF_A_STEP_OF_A_SEALING_RECORD = frozenset({
  "digest_of_the_test_value", "process_finished_at_utc", "process_identifier", "process_started_at_utc", "seconds_for_the_whole_step", "seconds_per_signature", "signatures_base64"})
NAMES_OF_THE_MEMBERS_OF_THE_HELPER_VERSION_REPORT = frozenset({"binary", "sha256_hexadecimal_of_the_helper_file", "version"})
# words that, as a whole word of a member name (names are cut at underscores), say that a member could hold a secret (the same rule as the records of gate C6.9)
WORDS_THAT_A_MEMBER_NAME_OF_A_SEALING_RECORD_MUST_NOT_CONTAIN = ("private", "secret", "seed", "pin", "password", "token", "passphrase", "d")
PATHS_OF_THE_FILES_THAT_A_SEALING_RECORD_MUST_HASH = (
  "python/airs_zero_knowledge_privacy_recipes/agent/one_id_identity_signature_sealing_backend.py", "python/airs_zero_knowledge_privacy_recipes/agent/one_id_identity_message_signers.py",
  "python/airs_zero_knowledge_privacy_recipes/agent/per_list_secret_vault.py", "python/airs_zero_knowledge_privacy_recipes/agent/secret_sealing_backends.py",
  "python/airs_zero_knowledge_privacy_recipes/agent/level_b_signers_that_use_the_one_id_identity_signer.py", "spec/protocol_conventions.json")
MAXIMUM_SECONDS_THAT_A_SIGNATURE_OF_THE_RECORD_MAY_HAVE_TAKEN = 120.0


class SealingRecordRefused(AssertionError):
  """The record of a sealing on a real device has a fault; the message says which."""


def refuse_a_sealing_record_unless(condition: Any, message: str) -> None:
  if not condition:
    raise SealingRecordRefused(message)


def read_json_text_strictly(text: str) -> Any:
  """JSON without duplicate member names and without NaN or Infinity (the reader of every record of the gates)."""
  def refuse_a_duplicate_member_name(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    names = [name for name, _value in pairs]
    if len(names) != len(set(names)):
      raise ValueError("a member name appears twice")
    return dict(pairs)

  def refuse_a_constant_that_is_not_json(constant_text: str) -> Any:
    raise ValueError(f"{constant_text} is not JSON")

  return json.loads(text, object_pairs_hook=refuse_a_duplicate_member_name, parse_constant=refuse_a_constant_that_is_not_json)


def parse_a_utc_time_text_of_a_record(time_text: Any, what: str) -> datetime.datetime:
  refuse_a_sealing_record_unless(isinstance(time_text, str) and time_text.endswith("Z"), f"{what} is not a UTC time text ending with Z")
  try:
    return datetime.datetime.strptime(time_text, "%Y-%m-%dT%H:%M:%S.%fZ" if "." in time_text else "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)
  except ValueError:
    raise SealingRecordRefused(f"{what} is not a time of the form YYYY-MM-DDTHH:MM:SSZ") from None


def read_the_validity_of_a_certificate_as_utc_times(certificate: x509.Certificate) -> Tuple[datetime.datetime, datetime.datetime]:
  start_of_validity = getattr(certificate, "not_valid_before_utc", None)
  end_of_validity = getattr(certificate, "not_valid_after_utc", None)
  if start_of_validity is None or end_of_validity is None:  # an older `cryptography` package: the times are naive and mean UTC
    start_of_validity = certificate.not_valid_before.replace(tzinfo=datetime.timezone.utc)
    end_of_validity = certificate.not_valid_after.replace(tzinfo=datetime.timezone.utc)
  return start_of_validity, end_of_validity


def check_a_sealing_record_or_raise(
    record_text: str, tree_directory: Path = PROJECT_ROOT, expected_local_signing_device_type: str = "tpm", text_of_the_level_b_identity_record_to_compare_with: Optional[str] = None) -> Dict[str, Any]:
  """Everything that can be checked offline about the record of a sealing on a real device (made by the maker of DECISIONS F63, never by a gate). Raises SealingRecordRefused with the reason; returns the facts for
  the evidence. The record is checked against the TREE, not against itself: the sealed file is opened again here with this module's own derivation from a signature that is checked against the public key in the
  certificate, and the hashes of the files that ran are compared with the files of the tree."""
  import re  # noqa: PLC0415

  try:
    record = read_json_text_strictly(record_text)
  except ValueError as problem:
    raise SealingRecordRefused(f"the record is not strict JSON: {problem}") from None
  refuse_a_sealing_record_unless(isinstance(record, dict) and set(record) == NAMES_OF_THE_MEMBERS_OF_A_SEALING_RECORD, "the record has other members than the format of the record says")
  members_by_level = {"the record": record, "its identity": record["identity"], "its key machine": record["key_machine"], "its step one": record["step_one_sealing"], "its step two": record["step_two_opening"]}
  for level_name, members in members_by_level.items():
    refuse_a_sealing_record_unless(isinstance(members, dict), f"{level_name} is not an object")
  refuse_a_sealing_record_unless(set(record["identity"]) == NAMES_OF_THE_MEMBERS_OF_THE_IDENTITY_OF_A_SEALING_RECORD, "the identity of the record has other members than the format says")
  refuse_a_sealing_record_unless(set(record["key_machine"]) == NAMES_OF_THE_MEMBERS_OF_THE_KEY_MACHINE_OF_A_SEALING_RECORD, "the key machine of the record has other members than the format says")
  for step_name in ("step_one_sealing", "step_two_opening"):
    refuse_a_sealing_record_unless(set(record[step_name]) == NAMES_OF_THE_MEMBERS_OF_A_STEP_OF_A_SEALING_RECORD, f"{step_name} has other members than the format says")
  refuse_a_sealing_record_unless(isinstance(record["key_machine"]["helper_version_report"], dict) and set(record["key_machine"]["helper_version_report"]) == NAMES_OF_THE_MEMBERS_OF_THE_HELPER_VERSION_REPORT,
                                 "the helper version report of the record has other members than the format says")
  for level_name, members in members_by_level.items():
    for member_name in members:
      words = member_name.split("_")
      refuse_a_sealing_record_unless(not any(word in WORDS_THAT_A_MEMBER_NAME_OF_A_SEALING_RECORD_MUST_NOT_CONTAIN for word in words), f"{level_name} has a member whose name suggests a secret: {member_name}")
  refuse_a_sealing_record_unless(record["record_format"] == NAME_OF_THE_RECORD_FORMAT, "the record format text is not the expected one")
  refuse_a_sealing_record_unless(isinstance(record["test_data_warning"], str) and record["test_data_warning"].startswith("TEST DATA"), "the record does not start its warning with TEST DATA")
  refuse_a_sealing_record_unless(record["what_the_record_does_and_does_not_show"] == list(SENTENCES_THAT_THE_RECORD_MUST_SAY), "the sentences of the record about what it shows and does not show are not the required ones")

  # the identity and its key
  identity = record["identity"]
  refuse_a_sealing_record_unless(isinstance(identity["agent_identity_urn"], str) and re.match(PATTERN_OF_THE_URN_OF_AN_AGENT_IDENTITY, identity["agent_identity_urn"]) is not None, "the identity URN has not the form of an agent identity")
  refuse_a_sealing_record_unless(identity["local_signing_device_type"] == expected_local_signing_device_type, f"the local signing device type of the identity is not {expected_local_signing_device_type}")
  chains = identity["certificate_chain_pem_texts_by_name"]
  refuse_a_sealing_record_unless(isinstance(chains, dict) and identity["name_of_the_certificate_chain_whose_leaf_is_the_key"] in chains, "the chain that holds the identity key is not in the record")
  try:
    certificates = x509.load_pem_x509_certificates(chains[identity["name_of_the_certificate_chain_whose_leaf_is_the_key"]].encode("ascii"))
  except (AttributeError, UnicodeEncodeError, ValueError):  # a chain that is not text, not ASCII or not PEM certificates: a refusal of the record, not an error of the checker
    raise SealingRecordRefused("the chain that holds the identity key is not PEM text of certificates") from None
  refuse_a_sealing_record_unless(len(certificates) >= 1, "the chain has no certificate")
  leaf_certificate = certificates[0]
  common_names = leaf_certificate.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
  refuse_a_sealing_record_unless(len(common_names) == 1 and common_names[0].value == identity["agent_identity_urn"] == identity["leaf_certificate_subject_common_name"],
                                 "the common name of the leaf certificate is not the identity URN of the record")
  refuse_a_sealing_record_unless(hashlib.sha256(leaf_certificate.public_bytes(serialization.Encoding.DER)).hexdigest() == identity["sha256_hexadecimal_of_the_leaf_certificate_in_der_form"],
                                 "the SHA-256 of the leaf certificate is not the one recorded")
  made_at = parse_a_utc_time_text_of_a_record(record["made_at_utc"], "made_at_utc")
  start_of_validity, end_of_validity = read_the_validity_of_a_certificate_as_utc_times(leaf_certificate)
  refuse_a_sealing_record_unless(start_of_validity <= made_at <= end_of_validity, "the record was made outside the validity of the leaf certificate")
  leaf_public_key = leaf_certificate.public_key()
  refuse_a_sealing_record_unless(isinstance(leaf_public_key, rsa.RSAPublicKey) and leaf_public_key.key_size == 2048 and leaf_public_key.public_numbers().e == 65537, "the leaf key is not an RSA-2048 key with exponent 65537")
  leaf_numbers = leaf_public_key.public_numbers()
  key_hash = compute_the_sha256_hexadecimal_of_the_der_public_key_of_a_public_key(leaf_public_key)

  # the sealed file
  refuse_a_sealing_record_unless(isinstance(record["sealed_file_text"], str), "the sealed file text is not text")
  try:
    sealed_document = read_json_text_strictly(record["sealed_file_text"])
  except ValueError as problem:
    raise SealingRecordRefused(f"the sealed file text is not strict JSON: {problem}") from None
  refuse_a_sealing_record_unless(isinstance(sealed_document, dict) and set(sealed_document) == set(NAMES_OF_THE_MEMBERS_OF_A_SEALED_FILE), "the sealed file has other members than the specification says")
  refuse_a_sealing_record_unless(sealed_document["format"] == FORMAT_TEXT_OF_A_SEALED_FILE and sealed_document["sealing_backend"] == IDENTIFIER_OF_THE_BACKEND, "the sealed file names another format or backend")
  refuse_a_sealing_record_unless(sealed_document["list_name"] == record["list_name"], "the sealed file is for another list than the record names")
  refuse_a_sealing_record_unless(sealed_document["identity_public_key_sha256_hexadecimal"] == key_hash, "the sealed file names another identity key than the leaf of the certificate chain")
  salt_octets = base64.b64decode(sealed_document["salt_base64"], validate=True)
  refuse_a_sealing_record_unless(len(salt_octets) == SALT_OCTETS and len(base64.b64decode(sealed_document["nonce_base64"], validate=True)) == NONCE_OCTETS
                                 and len(base64.b64decode(sealed_document["ciphertext_and_tag_base64"], validate=True)) == SECRET_OCTETS + TAG_OCTETS, "the sealed file has a member of the wrong length")

  # the signatures and the opening
  signature_texts: List[str] = []
  for step_name in ("step_one_sealing", "step_two_opening"):
    step = record[step_name]
    refuse_a_sealing_record_unless(isinstance(step["signatures_base64"], list) and isinstance(step["seconds_per_signature"], list)
                                   and len(step["signatures_base64"]) == len(step["seconds_per_signature"]), f"{step_name} has a different number of signatures and of times")
    signature_texts.extend(step["signatures_base64"])
    for seconds in step["seconds_per_signature"]:
      refuse_a_sealing_record_unless(isinstance(seconds, (int, float)) and not isinstance(seconds, bool) and 0 < seconds < MAXIMUM_SECONDS_THAT_A_SIGNATURE_OF_THE_RECORD_MAY_HAVE_TAKEN,
                                     f"a signature of {step_name} took a time that is not plausible")
  refuse_a_sealing_record_unless(len(record["step_one_sealing"]["signatures_base64"]) == 2 and len(record["step_two_opening"]["signatures_base64"]) == 1, "the record must hold two signatures of step one and one of step two")
  refuse_a_sealing_record_unless(len(set(signature_texts)) == 1, "the signatures of the two steps are not all the same")
  signature_octets = base64.b64decode(signature_texts[0], validate=True)
  sealing_message_octets = make_the_sealing_message_octets(record["list_name"], salt_octets)
  refuse_a_sealing_record_unless(verify_an_rsassa_pkcs1_v1_5_sha256_signature_with_the_textbook_algorithm(leaf_numbers.n, leaf_numbers.e, sealing_message_octets, signature_octets),
                                 "the signature does not verify under the leaf key of the identity on the sealing message of the sealed file")
  try:
    plaintext_octets = open_a_sealed_document_with_a_signature_or_raise(signature_octets, sealed_document, record["list_name"])
  except Exception:  # noqa: BLE001  (InvalidTag and the like)
    raise SealingRecordRefused("the sealed file does not open with the recorded signature") from None
  refuse_a_sealing_record_unless(len(plaintext_octets) == SECRET_OCTETS and 1 <= int.from_bytes(plaintext_octets, "big") < ORDER_OF_THE_BABY_JUBJUB_PRIME_SUBGROUP, "the opened value is not a canonical secret")
  digest_of_the_plaintext = compute_the_digest_of_a_secret(plaintext_octets)
  refuse_a_sealing_record_unless(record["step_one_sealing"]["digest_of_the_test_value"] == digest_of_the_plaintext == record["step_two_opening"]["digest_of_the_test_value"],
                                 "the digests of the two steps are not the digest of the value that the sealed file opens to")
  sealing_key_octets = derive_the_sealing_key_octets(signature_octets, salt_octets, record["list_name"])
  record_bytes = record_text.encode("utf-8")
  for what, octets in (("the value that was sealed", plaintext_octets), ("the sealing key", sealing_key_octets)):
    refuse_a_sealing_record_unless(not find_the_written_forms_of_octets_in(record_bytes, octets), f"{what} is written in the record")
  for what, octets in (("the signature", signature_octets), ("the sealing key", sealing_key_octets), ("the value that was sealed", plaintext_octets)):
    refuse_a_sealing_record_unless(not find_the_written_forms_of_octets_in(record["sealed_file_text"].encode("utf-8"), octets), f"{what} is written in the sealed file")

  # the two processes
  one = record["step_one_sealing"]
  two = record["step_two_opening"]
  for step_name, step in (("step_one_sealing", one), ("step_two_opening", two)):
    refuse_a_sealing_record_unless(isinstance(step["process_identifier"], int) and not isinstance(step["process_identifier"], bool) and step["process_identifier"] > 0, f"{step_name} has no process identifier")
    refuse_a_sealing_record_unless(isinstance(step["seconds_for_the_whole_step"], (int, float)) and not isinstance(step["seconds_for_the_whole_step"], bool) and step["seconds_for_the_whole_step"] > 0,
                                   f"{step_name} has no duration")
  refuse_a_sealing_record_unless(one["process_identifier"] != two["process_identifier"], "the two steps ran in the same process")
  started_one = parse_a_utc_time_text_of_a_record(one["process_started_at_utc"], "step one start")
  finished_one = parse_a_utc_time_text_of_a_record(one["process_finished_at_utc"], "step one end")
  started_two = parse_a_utc_time_text_of_a_record(two["process_started_at_utc"], "step two start")
  finished_two = parse_a_utc_time_text_of_a_record(two["process_finished_at_utc"], "step two end")
  refuse_a_sealing_record_unless(started_one <= finished_one <= started_two <= finished_two, "the two processes did not run one after the other")
  refuse_a_sealing_record_unless(finished_two <= made_at, "the record says it was made before its second step ended")
  refuse_a_sealing_record_unless(start_of_validity <= started_one and finished_two <= end_of_validity, "the signatures were made outside the validity of the leaf certificate")

  # the machine, the helper and the files that ran
  key_machine = record["key_machine"]
  helper_report = key_machine["helper_version_report"]
  refuse_a_sealing_record_unless(helper_report["binary"] == "oneid-enroll" and isinstance(helper_report["version"], str) and helper_report["version"] != "", "the helper version report is not one of the 1id helper")
  refuse_a_sealing_record_unless(re.match(r"[0-9a-f]{64}\Z", str(helper_report["sha256_hexadecimal_of_the_helper_file"])) is not None, "the helper file hash is not a SHA-256")
  refuse_a_sealing_record_unless(record["pinned_helper_sha256_hexadecimal"] == helper_report["sha256_hexadecimal_of_the_helper_file"], "the hash that the run pinned is not the hash of the helper file that ran")
  refuse_a_sealing_record_unless(isinstance(key_machine["machine_alias"], str) and key_machine["machine_alias"] != "" and isinstance(key_machine["machine"], dict) and key_machine["machine"], "the key machine is not described")
  code_hashes = record["code_that_ran"]
  refuse_a_sealing_record_unless(isinstance(code_hashes, dict) and set(code_hashes) == {"sha256_hexadecimal_of_each_file_by_path"} and isinstance(code_hashes["sha256_hexadecimal_of_each_file_by_path"], dict),
                                 "the files that ran are not listed in the form of the record")
  hashes_by_path = code_hashes["sha256_hexadecimal_of_each_file_by_path"]
  for required_path in PATHS_OF_THE_FILES_THAT_A_SEALING_RECORD_MUST_HASH:
    refuse_a_sealing_record_unless(required_path in hashes_by_path, f"the record does not hash {required_path}")
  for relative_path, recorded_hash in hashes_by_path.items():
    path_in_the_tree = Path(tree_directory) / relative_path
    refuse_a_sealing_record_unless(path_in_the_tree.is_file(), f"a file that ran is not in the tree: {relative_path}")
    refuse_a_sealing_record_unless(hashlib.sha256(path_in_the_tree.read_bytes()).hexdigest() == recorded_hash, f"a file of the tree is not the file that ran: {relative_path}")

  # the other record of the same machine (gate C6.9): the same identity and the same leaf certificate
  if text_of_the_level_b_identity_record_to_compare_with is not None:
    level_b_identity = read_json_text_strictly(text_of_the_level_b_identity_record_to_compare_with)["identity"]
    refuse_a_sealing_record_unless(level_b_identity["agent_identity_urn"] == identity["agent_identity_urn"]
                                   and level_b_identity["sha256_hexadecimal_of_the_leaf_certificate_in_der_form"] == identity["sha256_hexadecimal_of_the_leaf_certificate_in_der_form"],
                                   "the Level B record of gate C6.9 names another identity or another leaf certificate")
  return {
    "agent_identity_urn": identity["agent_identity_urn"], "machine_alias": key_machine["machine_alias"], "helper_version": helper_report["version"], "leaf_key_sha256_hexadecimal": key_hash,
    "number_of_signatures": len(signature_texts), "seconds_per_signature": record["step_one_sealing"]["seconds_per_signature"] + record["step_two_opening"]["seconds_per_signature"],
    "number_of_files_hashed": len(hashes_by_path), "digest_of_the_test_value": digest_of_the_plaintext}
