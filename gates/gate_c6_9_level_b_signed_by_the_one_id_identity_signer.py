"""Phase 6 gate C6.9 LEVEL B SIGNS WITH THE SIGNER OF THE 1ID IDENTITY (contract row RC-24; DECISIONS F58, F-Q5).

WHAT THIS GATE IS FOR. The human's answer to Q5 is that the key that Level B signs with must be THE SAME KEY that signs for the agent's 1id identity (`urn:aid:...`): the TPM, YubiKey, Secure Enclave or software
key that the 1id software already signs with, touchlessly. The adapters under test (Python: agent/one_id_identity_message_signers.py = the DEVICE-FACING half, standard library only, and
agent/level_b_signers_that_use_the_one_id_identity_signer.py = the LIBRARY-FACING half; JavaScript: the two twins under javascript/src/agent/) read the identity's PUBLIC certificate chain, ask the 1id signer
(the `oneid` Python package, or the helper program `oneid-enroll`) to sign ONE message, check what came back, and hand the Level B prover the signer that it takes. This gate checks them.

WHAT THE GATE CAN AND CANNOT SHOW. The real devices (the TPM and the YubiKey of the machine `rog`) are not here when the gate runs. The real device evidence is the frozen RECORD of one real signature made
through the helper program on `rog` by the identity key in its TPM (evidence/level_b_identity_signer_records/tpm_identity_key_of_the_rog_laptop.json); check 6 checks that record again, offline, with oracles
that are not the library. Everything else is checked against SOFTWARE identities (real `oneid` 4.0.0 SDK, real credentials files, real certificates) and against a TEST DOUBLE of the helper program
(tools/test_double_of_the_oneid_enroll_helper_that_answers_the_sign_and_version_commands.py: it is NOT the helper and proves nothing about the helper; it lets the gate see the command line that an adapter
sends, every error code that the SDK knows, a hang, a bad answer and a hash pin). A YubiKey leg and a Secure Enclave leg have NO record yet (DECISIONS F58 open items).

Components under test: the two Python adapter files and their JavaScript twins; through them the Level B arithmetic (`verify_a_hardware_signature_over_the_challenge_digest`), the prover of each language,
the verifiers of each language and the RSA Level B Groth16 proofs.

Independent oracles: (a) hashlib and the prefix text of spec/protocol_conventions.json for the signed message and its digest; (b) this gate's own textbook RSASSA-PKCS1-v1_5 (typed DigestInfo prefix of SHA-256,
checked against OpenSSL on a known signature and against a PSS signature that it must refuse), and OpenSSL through the `cryptography` package; (c) this gate's own DER reader for certificates (it reads the
certificates that `cryptography` builds and the real certificate chain of `rog`); (d) the real `oneid` 4.0.0 package: the credentials directory rule, the local signing device rule, the command lines that its
helper functions send, its signing purpose guard, its exception classes; (e) `snarkjs groth16 verify` with the nine public signals that this gate works out itself; (f) the release tool's one list of secret patterns.

Checks (all GATED):
  1. STRUCTURE: the device-facing Python and JavaScript files need nothing of this library and nothing but the standard library (JavaScript: Node's own modules), name the `oneid` package only inside the one
     function of the SDK route, never run the helper's `extract` command (it can WRITE to a YubiKey), use no network module; only the files that are known to start processes start processes; the public names
     are the same in both languages; the device-facing file works alone (a copy in an empty directory, run in an isolated interpreter and by Node); the rog-side driver imports the standard library only.
  2. THE DIGEST SIGNER OF ONE CHALLENGE (Python and JavaScript, the same cases): reading the key of an identity from its certificate chain (the leaf, never the issuer; refusals for Ed25519, RSA of another size
     or exponent, P-384, two different leaf keys, an unreadable chain, none) and the digest signer (refuses every digest but its own without asking the 1id signer; refuses a second use; hands the 1id signer the
     MESSAGE and not the digest; refuses a wrong scheme, a signature that does not verify under the identity key, an object that is not a signature; lets a raising signer's error through), and the prover wired to
     it (a failing signer is `hardware_signer_failed` and the proof engine is never reached).
  3. THE SDK ROUTE with the real `oneid` package: software RSA-2048 and P-256 identities in a real credentials file; the SDK's own signing function is called once with the 63-octet message that this gate
     works out; refusals before anything is signed; the SDK's purpose guard; the credentials directory rule and the local signing device rule are compared with the SDK's over tables; every exception class of
     the SDK that a device call can raise maps to a reason code, and its text is never repeated; the SDK functions that talk to the devices are called with the arguments that this gate expects.
  4. THE HELPER ROUTE against the test double (Python and JavaScript, the same cases): the command line equals what the real SDK's helper functions send plus `--type`; every error code of the SDK's table;
     a hang is a timeout; a bad answer is refused; a helper whose hash is not the pinned one is not started; the serial number; the helper that the SDK installed in the credentials directory; the public facts
     of a credentials file hold no secret; the process creation flag for Windows.
  5. A REAL RSA PRESENTATION through the adapter, in each language: Python through the SDK route with a software identity, JavaScript through the helper route against the double; the message signer is asked
     once, with the message that this gate works out; both libraries and snarkjs accept both proofs; the nickname is the one that this gate works out.
  6. THE RECORD of the real TPM signature, offline: strict JSON and exactly the members; the certificate chain read by this gate's own DER reader (each certificate signed by the next with textbook RSA, the root
     NOT trusted; the leaf subject is the identity URN; the leaf key equals the key of the record and of the list; the leaf was valid when the signature was made); the signature valid for textbook RSASSA, OpenSSL
     and the library; the adapters of both languages read the same key from the same chain; the files of the adapter that the record names are the files of this tree; the list leaf of member 0 rederived; the signed
     root; snarkjs accepts both proofs; both libraries give the typed verdicts (accept, replay, other challenge, changed nickname, other origin, ordinary recipe); the record says what it does not show.
  7. NO SECRET, SIGNATURE, KEY OR KEY HASH IN ANY ERROR TEXT: the refusals of both languages for cases that are stuffed with markers (a helper that says `PIN 482915` in its answer and on standard error, a credentials
     file with a client secret, SDK exceptions with secret text, a wrong signature) never contain the markers, the signature in any form, the modulus, the key hash, the private key, the message or its digest.
  8. NEGATIVE CONTROLS: the gate's own formulas refuse what they must (a changed signature, another key, a PSS signature, a wrong DigestInfo, truncated DER); planted damage to the real record is refused by the check
     that must refuse it, for the planted reason.

The checks are listed in CHECKS, which is how the mutation meta-test (tools/mutation_checks_of_the_phase_6_gates.py) runs them against private copies of the libraries with one planted defect each.

Artifact: evidence/phase_c6_9_level_b_identity_signer.json
Approximate runtime: see the measured seconds in the artifact (two real RSA proofs of about 12 s each are the main cost).
"""
import atexit
import ast
import base64
import calendar
import contextlib
import copy
import hashlib
import json
import os
import platform
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import datetime
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, NamedTuple, Optional, Sequence, Tuple
from unittest import mock

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "python"))
sys.path.insert(0, str(PROJECT_ROOT / "tools"))
import dev_toolchain as toolchain  # noqa: E402
import phase2_test_world_builder as phase_two_test_world_builder  # noqa: E402  (the secrets of the members of a test world are derived from its public seed text)
import phase6_gate_helpers as level_b_helpers  # noqa: E402  (the test world, the drivers that run the verifiers of both languages, the proof engines)
import release_to_github_directory as release_tool  # noqa: E402  (its SECRET_RULES are this project's one list of secret patterns)
from cryptography import x509  # noqa: E402
from cryptography.exceptions import InvalidSignature  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature  # noqa: E402
from cryptography.x509.oid import NameOID  # noqa: E402
import airs_zero_knowledge_privacy_recipes as library_package  # noqa: E402
from airs_zero_knowledge_privacy_recipes.agent import level_b_signers_that_use_the_one_id_identity_signer as library_facing_module  # noqa: E402
from airs_zero_knowledge_privacy_recipes.agent import one_id_identity_message_signers as device_facing_module  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core import poseidon_hash_over_bn254_scalar_field as project_poseidon  # noqa: E402  (proved against circomlibjs and the circuits by C1.2 and C2.1)
from airs_zero_knowledge_privacy_recipes.core.baby_jubjub_embedded_curve_arithmetic import derive_public_key_point_from_canonical_secret_scalar  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.hardware_key_arithmetic_for_level_b import (  # noqa: E402
  encode_a_hardware_public_key_as_a_json_web_key, make_an_rsa_2048_hardware_public_key_or_refuse, verify_a_hardware_signature_over_the_challenge_digest)
from airs_zero_knowledge_privacy_recipes.core.hash_uses_with_domain_separation_labels import compute_list_entry_from_public_key_point  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.protocol_conventions_and_encodings import (  # noqa: E402
  build_scope_string_from_origin_and_period_text, convert_text_to_field_element_by_purpose, encode_field_element_as_wire_text)
from airs_zero_knowledge_privacy_recipes.core.published_list_files import PublishedList, render_published_list_text  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.signed_root_records import (  # noqa: E402
  SignedRootRecordError, compute_signed_text_octets_of_root_record_fields, verify_signed_root_record_against_trusted_publisher_keys)

# ------------------------------------------------------------------------------------------------------------------------------------------------------------ what this gate knows (typed here)
DIRECTORY_OF_THE_RECORDS = PROJECT_ROOT / "evidence" / "level_b_identity_signer_records"
NAMES_OF_THE_RECORD_FILES_THAT_MUST_EXIST = ("tpm_identity_key_of_the_rog_laptop.json",)
# The record that gate C8.8 reads and checks (check 7 of that gate) lives in the same directory: it was made through the same TPM identity key. This gate only gives its NAME a place, so that check 6 still
# refuses every file in the directory that no gate checks. (Found by the first run of the regression in the real tree after the port of phase 8: this gate refused the directory with the C8.8 record in it.)
NAMES_OF_THE_RECORD_FILES_IN_THE_SAME_DIRECTORY_THAT_ANOTHER_GATE_CHECKS = ("tpm_identity_key_vault_sealing_of_the_rog_laptop.json",)
SPECIFICATION_CONVENTIONS_PATH = PROJECT_ROOT / "spec" / "protocol_conventions.json"
FORMAT_TEXT_OF_A_RECORD = "airs-zkpr-level-b-identity-signer-record-v1"
NAME_OF_THE_PARAMETERS_DIRECTORY = "r1-level-b-rsa-2048-hardware-key"
NAME_OF_THE_RECIPE = "scoped-nickname-with-rsa-2048-hardware-key-presentation"
NAME_OF_THE_RECIPE_OF_THE_ORDINARY_R1 = "scoped-nickname-presentation"
NAME_OF_THE_HARDWARE_KEY_TYPE = "rsa_2048"
NAME_OF_THE_WORLD_OF_THE_RECORDS = "level_b_identity_signer_record_world"
NUMBER_OF_MEMBERS_OF_THE_WORLD_OF_THE_RECORDS = 100
TREE_DEPTH_OF_THE_WORLD_OF_THE_RECORDS = 20
POSITION_OF_THE_IDENTITY_KEY_IN_THE_LIST = 0
NAME_OF_THE_WORLD_OF_THIS_GATE = "c6-9-rsa-world"
LIST_NAME_OF_THE_WORLD_OF_THIS_GATE = "level-b-gate-list"
NUMBER_OF_MEMBERS_OF_THE_WORLD_OF_THIS_GATE = 5
NUMBER_OF_BITS_PER_DIGEST_LIMB = 43
NUMBER_OF_DIGEST_LIMBS = 6
BITS_PER_LIMB_OF_AN_RSA_MODULUS = 121
NUMBER_OF_LIMBS_OF_AN_RSA_MODULUS = 17
SIGNED_MESSAGE_PREFIX_TYPED_HERE = b"airs-zkpr-v1/level-b-challenge"
# the DER encoding of the DigestInfo of SHA-256 up to the digest (RFC 8017, 9.2, note 1): SEQUENCE { SEQUENCE { OID 2.16.840.1.101.3.4.2.1, NULL }, OCTET STRING of 32 octets }
DIGEST_INFO_PREFIX_OF_SHA256_TYPED_HERE = bytes.fromhex("3031300d060960864801650304020105000420")
RESERVED_MODE_1_LABEL_TYPED_HERE = b"AIRS-Email-Mode1-v1\x00"
OBJECT_IDENTIFIER_RSA_ENCRYPTION_CONTENT_TYPED_HERE = bytes.fromhex("2a864886f70d010101")
OBJECT_IDENTIFIER_SHA256_WITH_RSA_ENCRYPTION_CONTENT_TYPED_HERE = bytes.fromhex("2a864886f70d01010b")
OBJECT_IDENTIFIER_COMMON_NAME_CONTENT_TYPED_HERE = bytes.fromhex("550403")
BN254_SCALAR_FIELD_PRIME = 21888242871839275222246405745257275088548364400416034343698204186575808495617
NAME_OF_THE_PEM_CERTIFICATE_BEGIN_LINE = "-----BEGIN CERTIFICATE-----"
NAME_OF_THE_PEM_CERTIFICATE_END_LINE = "-----END CERTIFICATE-----"
HELPER_ERROR_CODES_AND_THE_REASON_CODES_THAT_THE_ADAPTERS_MUST_GIVE = (
  ("SIGNING_PURPOSE_SEPARATION", "signer_refused_the_message_because_of_the_signing_purpose"), ("NO_HSM_FOUND", "no_hardware_security_module_was_found_by_the_signer"),
  ("TBS_ACCESS_DENIED", "the_tpm_is_not_accessible_to_the_signer"), ("TBS_ACCESS_NOT_CONFIGURED", "the_tpm_is_not_accessible_to_the_signer"),
  ("UAC_DENIED", "the_signer_needed_a_permission_that_was_denied"), ("HSM_ACCESS_ERROR", "the_hardware_security_module_could_not_be_used_by_the_signer"),
  ("A_CODE_THAT_NO_VERSION_KNOWS_YET", "helper_reported_an_error"))
MARKER_OF_A_SECRET_PIN_TYPED_HERE = "PIN 482915"
MARKER_OF_A_CLIENT_SECRET_TYPED_HERE = "CLIENT-SECRET-MARKER-5f3a91c2e7"
NAMES_OF_THE_MEMBERS_OF_A_RECORD = frozenset({
  "challenge_wire_text", "hardware_key_type_name", "how_the_presentations_were_made", "identity", "key_machine", "parameters_directory", "presentations", "public_json_web_key", "recipe_name",
  "record_format", "signature_hexadecimal", "signed_message_digest_hexadecimal", "signed_message_hexadecimal", "test_data_warning", "verification_key_sha256_hexadecimal", "verifier_options",
  "what_the_record_does_and_does_not_show", "world"})
NAMES_OF_THE_MEMBERS_OF_THE_IDENTITY_OF_A_RECORD = frozenset({
  "agent_identity_urn", "certificate_chain_pem_texts_by_name", "enrolled_at", "hsm_key_reference", "key_algorithm", "leaf_certificate_subject_common_name", "local_signing_device_type",
  "name_of_the_certificate_chain_whose_leaf_is_the_key", "sha256_hexadecimal_of_the_leaf_certificate_in_der_form", "trust_tier"})
NAMES_OF_THE_MEMBERS_OF_THE_KEY_MACHINE_OF_A_RECORD = frozenset({
  "describe_report", "helper_version_report", "machine", "machine_alias", "seconds_the_signer_took", "sha256_hexadecimal_of_the_device_facing_module_file", "sha256_hexadecimal_of_the_driver_file",
  "sha256_hexadecimal_of_the_helper_file", "sign_report"})
NAMES_OF_THE_MEMBERS_OF_THE_WORLD_OF_A_RECORD = frozenset({
  "list_name", "list_version", "nickname_of_member_zero_wire_text", "number_of_members", "position_of_the_member_whose_key_is_the_identity_key", "published_list_text", "signed_root_record",
  "tree_depth", "trusted_publisher_public_key_hexadecimal", "world_name"})
NAMES_OF_THE_LIBRARIES_THAT_MADE_THE_PRESENTATIONS = ("python", "javascript")
# words that, as a whole word of a member name (names are cut at underscores), say that a member could hold a secret
WORDS_THAT_A_MEMBER_NAME_MUST_NOT_CONTAIN = ("private", "secret", "seed", "pin", "password", "token", "passphrase", "d")
TEXT_THAT_THE_RECORD_MUST_CONTAIN_TO_SAY_WHAT_IT_DOES_NOT_SHOW = "DOES NOT SHOW: that the private key lives in a TPM"
TEXT_THAT_THE_RECORD_MUST_CONTAIN_TO_SAY_THAT_THE_ROOT_IS_NOT_TRUSTED = "does NOT trust the root"
TEXT_THAT_THE_RECORD_MUST_CONTAIN_TO_SAY_THAT_THE_FILLER_KEYS_ARE_NOT_CLAIMED = "they are NOT claimed to be keys that nobody can sign with"
# what this gate expects of each kind of device that a record can show (typed here from DECISIONS F58 and from the measurements on the machine `rog`); a kind that is not here is refused
EXPECTATIONS_OF_THE_DEVICE_KINDS: Dict[str, Dict[str, Any]] = {
  "tpm": {"route_name": "helper", "algorithm_text": "RSASSA-SHA256", "signature_scheme_short_name": "RS256", "key_algorithm": "tpm-ak", "name_of_the_public_fact": "ak_handle",
          "pattern_of_the_public_fact": r"0x[0-9A-F]{8}", "operating_system_name": "Windows", "helper_binary_file_name": "oneid-enroll-windows-amd64.exe", "helper_program_name": "oneid-enroll"}}
PATTERN_OF_AN_IDENTITY_URN = r"urn:aid:[a-z0-9-]+:id-[a-z0-9]{5}-[a-z0-9]{5}-[a-z0-9]{5}-[a-z0-9]{5}"
THE_DEVICE_FACING_FILE_OF_PYTHON = PROJECT_ROOT / "python" / "airs_zero_knowledge_privacy_recipes" / "agent" / "one_id_identity_message_signers.py"
THE_LIBRARY_FACING_FILE_OF_PYTHON = PROJECT_ROOT / "python" / "airs_zero_knowledge_privacy_recipes" / "agent" / "level_b_signers_that_use_the_one_id_identity_signer.py"
THE_DEVICE_FACING_FILE_OF_JAVASCRIPT = PROJECT_ROOT / "javascript" / "src" / "agent" / "one_id_identity_message_signers.mjs"
THE_LIBRARY_FACING_FILE_OF_JAVASCRIPT = PROJECT_ROOT / "javascript" / "src" / "agent" / "level_b_signers_that_use_the_one_id_identity_signer.mjs"
THE_DRIVER_FOR_THE_KEY_MACHINE = PROJECT_ROOT / "tools" / "hardware_signers_for_level_b" / "sign_a_level_b_challenge_with_the_one_id_identity_signer_on_this_machine.py"
THE_TEST_DOUBLE_OF_THE_HELPER = PROJECT_ROOT / "tools" / "test_double_of_the_oneid_enroll_helper_that_answers_the_sign_and_version_commands.py"
PYTHON_FILES_THAT_MAY_START_PROCESSES_TYPED_HERE = (
  "python/airs_zero_knowledge_privacy_recipes/agent/one_id_identity_message_signers.py", "python/airs_zero_knowledge_privacy_recipes/proving/groth16_prover_through_a_local_node_snarkjs_worker.py")
JAVASCRIPT_FILES_THAT_MAY_START_PROCESSES_TYPED_HERE = ("javascript/src/agent/one_id_identity_message_signers.mjs",)
NAMES_OF_THE_PUBLIC_ADAPTER_FUNCTIONS_OF_BOTH_LANGUAGES = frozenset({
  "OneIdIdentitySignerRefused", "MessageSignatureOfTheOneIdIdentityKey", "read_the_public_identity_facts_from_the_one_id_credentials_file", "make_a_message_signer_that_starts_the_one_id_helper_binary",
  "make_the_hardware_key_arguments_of_a_level_b_presentation_from_the_one_id_identity_of_this_machine", "make_a_level_b_digest_signer_for_one_challenge_that_asks_the_one_id_identity_signer",
  "read_the_level_b_public_key_of_the_one_id_identity_or_refuse"})
NAME_OF_THE_PUBLIC_ADAPTER_FUNCTION_OF_PYTHON_ONLY = "make_a_message_signer_that_uses_the_one_id_python_sdk"
MODULES_THAT_ARE_NETWORK_MODULES_TYPED_HERE = ("socket", "ssl", "http", "urllib", "ftplib", "smtplib", "xmlrpc", "asyncio", "requests", "httpx", "aiohttp", "dns", "net", "tls", "dgram", "https", "http2")

# set by the mutation driver (a run against a copy must not share scratch files with the real gate); made on first use otherwise
SCRATCH_DIRECTORY: Optional[Path] = None
# what the first check that needs it makes, once
STATE_MADE_ONCE_BY_THE_FIRST_CHECK_THAT_NEEDS_IT: Dict[str, Any] = {}


def get_the_scratch_directory() -> Path:
  global SCRATCH_DIRECTORY
  if SCRATCH_DIRECTORY is None:
    SCRATCH_DIRECTORY = Path(tempfile.mkdtemp(prefix="airs_zkpr_c6_9_"))
    atexit.register(shutil.rmtree, str(SCRATCH_DIRECTORY), True)
  SCRATCH_DIRECTORY.mkdir(parents=True, exist_ok=True)
  return SCRATCH_DIRECTORY


def make_a_fresh_scratch_subdirectory(name_prefix: str) -> Path:
  return Path(tempfile.mkdtemp(prefix=f"{name_prefix}_", dir=str(get_the_scratch_directory())))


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

  try:
    return json.loads(text, object_pairs_hook=refuse_a_member_name_that_occurs_twice, parse_constant=refuse_a_constant_that_is_not_a_number)
  except json.JSONDecodeError as problem:
    # a refusal of this gate like every other (check 8 plants a truncated record and a byte order mark and expects an AssertionError)
    raise AssertionError(f"{description}: the text is not JSON ({problem.msg} at position {problem.pos})") from None


def expect_a_refusal(description: str, action: Callable[[], Any]) -> str:
  """Runs `action`; it must raise AssertionError (the way every check of this gate refuses). Returns the message."""
  try:
    action()
  except AssertionError as expected_refusal:
    print(f"      {description}: refused ({str(expected_refusal)[:100]}...)")
    return str(expected_refusal)
  raise AssertionError(f"negative control failed: {description} was accepted")


# ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
# what this gate works out itself from the specification (the independent oracle of the signed message and of the statement of a proof)

def read_the_specification_conventions() -> Dict[str, Any]:
  if "conventions" not in STATE_MADE_ONCE_BY_THE_FIRST_CHECK_THAT_NEEDS_IT:
    STATE_MADE_ONCE_BY_THE_FIRST_CHECK_THAT_NEEDS_IT["conventions"] = read_strict_json_text(SPECIFICATION_CONVENTIONS_PATH.read_text(encoding="utf-8"), "spec/protocol_conventions.json")
  return STATE_MADE_ONCE_BY_THE_FIRST_CHECK_THAT_NEEDS_IT["conventions"]


def work_out_the_message_octets_of_a_challenge(challenge_wire_text: str) -> bytes:
  """The signed message is the prefix text of the specification, one zero octet and the challenge as 32 octets big-endian (63 octets)."""
  prefix_text = read_the_specification_conventions()["level_b"]["signed_message_prefix_text"]
  require(prefix_text.encode("ascii") == SIGNED_MESSAGE_PREFIX_TYPED_HERE, "the prefix text of the specification is not the prefix text that this gate has typed")
  return prefix_text.encode("ascii") + b"\x00" + int(challenge_wire_text, 16).to_bytes(32, "big")


def work_out_the_digest_of_a_challenge_with_hashlib(challenge_wire_text: str) -> bytes:
  return hashlib.sha256(work_out_the_message_octets_of_a_challenge(challenge_wire_text)).digest()


def work_out_the_six_digest_limbs_of_a_challenge(challenge_wire_text: str) -> List[int]:
  digest_as_a_number = int.from_bytes(work_out_the_digest_of_a_challenge_with_hashlib(challenge_wire_text), "big")
  mask = (1 << NUMBER_OF_BITS_PER_DIGEST_LIMB) - 1
  return [(digest_as_a_number >> (NUMBER_OF_BITS_PER_DIGEST_LIMB * position)) & mask for position in range(NUMBER_OF_DIGEST_LIMBS)]


def work_out_the_scope_field_element_of_a_scope_text(scope_text: str) -> int:
  """spec/protocol_conventions.json string_to_field: the first 31 octets of SHA-256(prefix text, purpose, 0x00, UTF-8 text), as a big-endian integer; the purpose of a scope is "scope"."""
  prefix_text = read_the_specification_conventions()["string_to_field"]["prefix_text"]
  digest = hashlib.sha256(prefix_text.encode("ascii") + b"scope" + b"\x00" + scope_text.encode("utf-8")).digest()
  return int.from_bytes(digest[:31], "big")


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


def label_value_of_a_label_name(label_name: str) -> int:
  label_entries = json.loads((PROJECT_ROOT / "spec" / "hash_domain_separation_labels.json").read_text(encoding="utf-8"))["labels"]
  label_text = next(entry["label_text"] for entry in label_entries if entry["name"] == label_name)
  return int.from_bytes(label_text.encode("ascii"), "big")


def poseidon_of(field_elements: List[int]) -> int:
  return project_poseidon.poseidon_hash_of_field_elements(field_elements)


def split_into_limbs(value: int, bits_per_limb: int, number_of_limbs: int) -> List[int]:
  return [(value >> (bits_per_limb * position)) & ((1 << bits_per_limb) - 1) for position in range(number_of_limbs)]


def work_out_the_nickname_of_a_secret_for_a_scope_text(scope_text: str, secret_scalar: int) -> int:
  return poseidon_of([label_value_of_a_label_name("scoped_nickname"), work_out_the_scope_field_element_of_a_scope_text(scope_text), secret_scalar])


def work_out_the_key_hash_of_an_rsa_modulus(modulus: int) -> int:
  label = label_value_of_a_label_name("hardware_key_rsa")
  limbs = split_into_limbs(modulus, BITS_PER_LIMB_OF_AN_RSA_MODULUS, NUMBER_OF_LIMBS_OF_AN_RSA_MODULUS)
  return poseidon_of([label, poseidon_of([label] + limbs[:15]), limbs[15], limbs[16]])


def work_out_the_hardware_bound_leaf(entry: int, key_hash: int) -> int:
  return poseidon_of([label_value_of_a_label_name("hardware_entry"), entry, key_hash])


def make_a_challenge_wire_text(seed_text: str) -> str:
  return "0x%064x" % (int.from_bytes(hashlib.sha256(seed_text.encode("utf-8")).digest(), "big") % (BN254_SCALAR_FIELD_PRIME - 1) + 1)


# ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
# the gate's own textbook RSASSA-PKCS1-v1_5 and its own reader of certificates (oracles that are neither the library nor OpenSSL)

def verify_an_rsassa_pkcs1_v1_5_sha256_signature_with_the_textbook_algorithm(modulus: int, public_exponent: int, message_octets: bytes, signature_octets: bytes) -> bool:
  """RFC 8017, 8.2.2 and 9.2: the signature raised to the public exponent, as octets of the length of the modulus, must be 0x00 0x01, padding of 0xff, 0x00, the DigestInfo of SHA-256 and the digest."""
  modulus_length_in_octets = (modulus.bit_length() + 7) // 8
  if len(signature_octets) != modulus_length_in_octets:
    return False
  signature_as_a_number = int.from_bytes(signature_octets, "big")
  if signature_as_a_number >= modulus:
    return False
  encoded_message = pow(signature_as_a_number, public_exponent, modulus).to_bytes(modulus_length_in_octets, "big")
  digest_info = DIGEST_INFO_PREFIX_OF_SHA256_TYPED_HERE + hashlib.sha256(message_octets).digest()
  if modulus_length_in_octets < len(digest_info) + 11:
    return False
  expected_encoded_message = b"\x00\x01" + b"\xff" * (modulus_length_in_octets - len(digest_info) - 3) + b"\x00" + digest_info
  return encoded_message == expected_encoded_message


def check_the_textbook_rsassa_against_openssl_or_raise() -> None:
  """The textbook algorithm is tested before it is used as an oracle: it accepts what OpenSSL signed with PKCS#1 v1.5, and it refuses a PSS signature, a changed signature, another message, a signature of the wrong length,
  a signature that is not below the modulus, and each wrong form of the encoded message (signed by hand with the raw private exponent, one rule of the padding at a time)."""
  private_key = level_b_helpers.derive_a_test_rsa_2048_private_key_from_seed_text("c6-9/oracle-self-test")
  public_numbers = private_key.public_key().public_numbers()
  message = b"airs-zkpr oracle self test of the textbook RSASSA"
  signature = private_key.sign(message, padding.PKCS1v15(), hashes.SHA256())
  require(verify_an_rsassa_pkcs1_v1_5_sha256_signature_with_the_textbook_algorithm(public_numbers.n, public_numbers.e, message, signature), "the textbook RSASSA does not accept a signature that OpenSSL made")
  require(not verify_an_rsassa_pkcs1_v1_5_sha256_signature_with_the_textbook_algorithm(public_numbers.n, public_numbers.e, message + b"x", signature), "the textbook RSASSA accepts another message")
  require(not verify_an_rsassa_pkcs1_v1_5_sha256_signature_with_the_textbook_algorithm(public_numbers.n, public_numbers.e, message, signature[:-1] + bytes([signature[-1] ^ 1])), "the textbook RSASSA accepts a changed signature")
  pss_signature = private_key.sign(message, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32), hashes.SHA256())
  require(not verify_an_rsassa_pkcs1_v1_5_sha256_signature_with_the_textbook_algorithm(public_numbers.n, public_numbers.e, message, pss_signature), "the textbook RSASSA accepts a PSS signature")
  require(not verify_an_rsassa_pkcs1_v1_5_sha256_signature_with_the_textbook_algorithm(public_numbers.n, public_numbers.e, message, signature + b"\x00"), "the textbook RSASSA accepts a signature that is too long")
  require(not verify_an_rsassa_pkcs1_v1_5_sha256_signature_with_the_textbook_algorithm(public_numbers.n, public_numbers.e, message, (public_numbers.n).to_bytes(256, "big")), "the textbook RSASSA accepts a signature that is not below the modulus")
  # The controls above are not enough: a signature of 257 octets that begins with a zero octet is the same NUMBER as the real one, so only the rule about the length of the signature refuses it; and the modulus itself as a
  # signature gives an encoded message of zeros that is refused anyway, so it does not test the rule "the signature is below the modulus". For that rule the signature plus the modulus is the control (the same number
  # modulo the modulus, hence the same encoded message), and it must fit in the 256 octets, which is true only for a signature that is small; a message with such a signature is looked for (the keys are made from seeds,
  # so the search is the same on every run).
  require(not verify_an_rsassa_pkcs1_v1_5_sha256_signature_with_the_textbook_algorithm(public_numbers.n, public_numbers.e, message, b"\x00" + signature), "the textbook RSASSA accepts a signature of the right number and of the wrong length")
  message_of_the_small_signature_or_none = None
  for counter in range(256):
    candidate_message = message + b" #" + str(counter).encode("ascii")
    candidate_signature = private_key.sign(candidate_message, padding.PKCS1v15(), hashes.SHA256())
    if int.from_bytes(candidate_signature, "big") + public_numbers.n < (1 << (8 * 256)):
      message_of_the_small_signature_or_none = candidate_message
      require(verify_an_rsassa_pkcs1_v1_5_sha256_signature_with_the_textbook_algorithm(public_numbers.n, public_numbers.e, candidate_message, candidate_signature), "the textbook RSASSA does not accept the signature of the control of the modulus")
      require(not verify_an_rsassa_pkcs1_v1_5_sha256_signature_with_the_textbook_algorithm(public_numbers.n, public_numbers.e, candidate_message, (int.from_bytes(candidate_signature, "big") + public_numbers.n).to_bytes(256, "big")),
              "the textbook RSASSA accepts a signature plus the modulus (a number that is not below the modulus)")
      break
  require(message_of_the_small_signature_or_none is not None, "no message with a signature that is small enough for the control of the modulus was found in 256 tries")
  # The rules about the padding, one at a time. OpenSSL never signs a wrong encoding, so these are signed with the raw private exponent: the signature is the encoded message raised to the private exponent.
  private_exponent = private_key.private_numbers().d
  digest_info = DIGEST_INFO_PREFIX_OF_SHA256_TYPED_HERE + hashlib.sha256(message).digest()
  length_of_the_padding = 256 - len(digest_info) - 3
  encoded_messages_made_by_hand = (
    ("the right encoding", b"\x00\x01" + b"\xff" * length_of_the_padding + b"\x00" + digest_info, True),
    ("a padding in which one octet is not 0xff", b"\x00\x01" + b"\xff" * 100 + b"\xfe" + b"\xff" * (length_of_the_padding - 101) + b"\x00" + digest_info, False),
    ("a first octet that is not zero", b"\x01\x01" + b"\xff" * length_of_the_padding + b"\x00" + digest_info, False),
    ("a block type that is not one", b"\x00\x02" + b"\xff" * length_of_the_padding + b"\x00" + digest_info, False),
    ("no zero octet between the padding and the digest info", b"\x00\x01" + b"\xff" * (length_of_the_padding + 1) + digest_info, False),
    ("a shorter padding and octets after the digest (the form of the attacks on verifiers that read only a prefix)", b"\x00\x01" + b"\xff" * (length_of_the_padding - 20) + b"\x00" + digest_info + b"\x00" * 20, False),
    ("the digest of another message in the digest info", b"\x00\x01" + b"\xff" * length_of_the_padding + b"\x00" + DIGEST_INFO_PREFIX_OF_SHA256_TYPED_HERE + hashlib.sha256(message + b"x").digest(), False),
    ("a digest info prefix with one octet changed", b"\x00\x01" + b"\xff" * length_of_the_padding + b"\x00" + bytes([DIGEST_INFO_PREFIX_OF_SHA256_TYPED_HERE[0] ^ 1]) + DIGEST_INFO_PREFIX_OF_SHA256_TYPED_HERE[1:] + hashlib.sha256(message).digest(), False))
  for description, encoded_message, the_signature_must_be_accepted in encoded_messages_made_by_hand:
    require(len(encoded_message) == 256, f"the encoded message of the control {description!r} has {len(encoded_message)} octets, not 256")
    signature_of_the_encoded_message = pow(int.from_bytes(encoded_message, "big"), private_exponent, public_numbers.n).to_bytes(256, "big")
    verdict = verify_an_rsassa_pkcs1_v1_5_sha256_signature_with_the_textbook_algorithm(public_numbers.n, public_numbers.e, message, signature_of_the_encoded_message)
    require(verdict == the_signature_must_be_accepted, f"the textbook RSASSA says {verdict} for {description}, not {the_signature_must_be_accepted}")


class OneDerElement(NamedTuple):
  tag: int
  content_start: int
  content_end: int
  element_start: int


def read_one_der_element(octets: bytes, position: int) -> OneDerElement:
  """One definite-length DER element at `position` (tag below 31, length of at most four octets); anything else is refused."""
  require(position + 2 <= len(octets), "the DER data is truncated (no room for a tag and a length)")
  tag = octets[position]
  require(tag & 0x1f != 0x1f, "the DER data has a tag of more than one octet (not used by certificates)")
  length_octet = octets[position + 1]
  if length_octet < 0x80:
    content_start, length = position + 2, length_octet
  else:
    number_of_length_octets = length_octet & 0x7f
    require(1 <= number_of_length_octets <= 4 and position + 2 + number_of_length_octets <= len(octets), "the DER data has an unreadable length")
    length = int.from_bytes(octets[position + 2:position + 2 + number_of_length_octets], "big")
    content_start = position + 2 + number_of_length_octets
  content_end = content_start + length
  require(content_end <= len(octets), "the DER data is truncated (an element is longer than the data)")
  return OneDerElement(tag, content_start, content_end, position)


def read_the_children_of_a_der_element(octets: bytes, parent: OneDerElement) -> List[OneDerElement]:
  children = []
  position = parent.content_start
  while position < parent.content_end:
    child = read_one_der_element(octets, position)
    require(child.content_end <= parent.content_end, "a DER child element is longer than its parent")
    children.append(child)
    position = child.content_end
  require(position == parent.content_end, "the DER children do not fill their parent exactly")
  return children


def read_an_unsigned_integer_of_a_der_element(octets: bytes, element: OneDerElement) -> int:
  require(element.tag == 0x02, "a DER INTEGER was expected")
  return int.from_bytes(octets[element.content_start:element.content_end], "big")


def read_the_unix_seconds_of_a_der_time_element(octets: bytes, element: OneDerElement) -> int:
  text = octets[element.content_start:element.content_end].decode("ascii")
  if element.tag == 0x17:
    require(re.fullmatch(r"[0-9]{12}Z", text) is not None, "a UTCTime is not YYMMDDHHMMSSZ")
    two_digit_year = int(text[:2])
    year = 1900 + two_digit_year if two_digit_year >= 50 else 2000 + two_digit_year
    remainder = text[2:]
  else:
    require(element.tag == 0x18 and re.fullmatch(r"[0-9]{14}Z", text) is not None, "a time is neither a UTCTime nor a GeneralizedTime in the form YYYYMMDDHHMMSSZ")
    year, remainder = int(text[:4]), text[4:]
  return calendar.timegm((year, int(remainder[0:2]), int(remainder[2:4]), int(remainder[4:6]), int(remainder[6:8]), int(remainder[8:10]), 0, 0, 0))


class CertificateReadByTheGate(NamedTuple):
  whole_der: bytes
  to_be_signed_der: bytes
  outer_signature_algorithm_identifier_der: bytes
  inner_signature_algorithm_identifier_der: bytes
  signature_octets: bytes
  issuer_name_der: bytes
  subject_name_der: bytes
  not_before_unix_seconds: int
  not_after_unix_seconds: int
  subject_common_name: Optional[str]
  signature_algorithm_object_identifier_content: bytes
  public_key_algorithm_object_identifier_content: bytes
  rsa_modulus_or_none: Optional[int]
  rsa_public_exponent_or_none: Optional[int]


def read_a_certificate_with_the_gates_own_der_reader(certificate_der: bytes) -> CertificateReadByTheGate:
  """Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue BIT STRING } (RFC 5280, 4.1); only what the checks need is read."""
  whole = read_one_der_element(certificate_der, 0)
  require(whole.tag == 0x30 and whole.content_end == len(certificate_der), "a certificate is not one DER SEQUENCE that fills the data")
  tbs_element, algorithm_element, signature_element = read_the_children_of_a_der_element(certificate_der, whole)
  require(tbs_element.tag == 0x30 and algorithm_element.tag == 0x30 and signature_element.tag == 0x03, "the three parts of a certificate have the wrong kinds")
  require(certificate_der[signature_element.content_start] == 0, "the signature BIT STRING of a certificate has unused bits")
  tbs_children = read_the_children_of_a_der_element(certificate_der, tbs_element)
  index = 1 if tbs_children[0].tag == 0xA0 else 0  # the optional [0] EXPLICIT version comes first
  serial_element, inner_algorithm_element, issuer_element, validity_element, subject_element, subject_public_key_info_element = tbs_children[index:index + 6]
  require(serial_element.tag == 0x02 and inner_algorithm_element.tag == 0x30 and issuer_element.tag == 0x30 and validity_element.tag == 0x30 and subject_element.tag == 0x30
          and subject_public_key_info_element.tag == 0x30, "the fields of a TBSCertificate have the wrong kinds")
  not_before_element, not_after_element = read_the_children_of_a_der_element(certificate_der, validity_element)
  subject_common_name: Optional[str] = None
  for relative_distinguished_name in read_the_children_of_a_der_element(certificate_der, subject_element):
    for attribute in read_the_children_of_a_der_element(certificate_der, relative_distinguished_name):
      attribute_type, attribute_value = read_the_children_of_a_der_element(certificate_der, attribute)
      if certificate_der[attribute_type.content_start:attribute_type.content_end] == OBJECT_IDENTIFIER_COMMON_NAME_CONTENT_TYPED_HERE and subject_common_name is None:
        subject_common_name = certificate_der[attribute_value.content_start:attribute_value.content_end].decode("utf-8")
  public_key_algorithm_element, public_key_bit_string_element = read_the_children_of_a_der_element(certificate_der, subject_public_key_info_element)
  public_key_algorithm_identifier_children = read_the_children_of_a_der_element(certificate_der, public_key_algorithm_element)
  public_key_object_identifier_content = certificate_der[public_key_algorithm_identifier_children[0].content_start:public_key_algorithm_identifier_children[0].content_end]
  rsa_modulus: Optional[int] = None
  rsa_public_exponent: Optional[int] = None
  if public_key_object_identifier_content == OBJECT_IDENTIFIER_RSA_ENCRYPTION_CONTENT_TYPED_HERE:
    require(public_key_bit_string_element.tag == 0x03 and certificate_der[public_key_bit_string_element.content_start] == 0, "the public key BIT STRING of a certificate is not whole octets")
    rsa_public_key_sequence = read_one_der_element(certificate_der, public_key_bit_string_element.content_start + 1)
    require(rsa_public_key_sequence.tag == 0x30 and rsa_public_key_sequence.content_end == public_key_bit_string_element.content_end, "the RSAPublicKey is not one SEQUENCE")
    modulus_element, exponent_element = read_the_children_of_a_der_element(certificate_der, rsa_public_key_sequence)
    rsa_modulus = read_an_unsigned_integer_of_a_der_element(certificate_der, modulus_element)
    rsa_public_exponent = read_an_unsigned_integer_of_a_der_element(certificate_der, exponent_element)
  outer_algorithm_children = read_the_children_of_a_der_element(certificate_der, algorithm_element)
  return CertificateReadByTheGate(
    certificate_der, certificate_der[tbs_element.element_start:tbs_element.content_end], certificate_der[algorithm_element.element_start:algorithm_element.content_end],
    certificate_der[inner_algorithm_element.element_start:inner_algorithm_element.content_end], certificate_der[signature_element.content_start + 1:signature_element.content_end],
    certificate_der[issuer_element.element_start:issuer_element.content_end], certificate_der[subject_element.element_start:subject_element.content_end],
    read_the_unix_seconds_of_a_der_time_element(certificate_der, not_before_element), read_the_unix_seconds_of_a_der_time_element(certificate_der, not_after_element), subject_common_name,
    certificate_der[outer_algorithm_children[0].content_start:outer_algorithm_children[0].content_end], public_key_object_identifier_content, rsa_modulus, rsa_public_exponent)


def split_a_pem_text_into_certificates_in_der_form(pem_text: str) -> List[bytes]:
  certificates = []
  remainder = pem_text
  while True:
    begin_position = remainder.find(NAME_OF_THE_PEM_CERTIFICATE_BEGIN_LINE)
    if begin_position < 0:
      break
    end_position = remainder.find(NAME_OF_THE_PEM_CERTIFICATE_END_LINE, begin_position)
    require(end_position > begin_position, "a PEM certificate has no end line")
    body_text = "".join(remainder[begin_position + len(NAME_OF_THE_PEM_CERTIFICATE_BEGIN_LINE):end_position].split())
    try:
      certificates.append(base64.b64decode(body_text, validate=True))
    except ValueError:
      raise AssertionError("a PEM certificate body is not base64") from None
    remainder = remainder[end_position + len(NAME_OF_THE_PEM_CERTIFICATE_END_LINE):]
  require(certificates, "the PEM text holds no certificate")
  return certificates


def check_a_certificate_chain_with_textbook_rsa_or_raise(chain_pem_text: str) -> List[CertificateReadByTheGate]:
  """Each certificate must be signed (sha256WithRSAEncryption, PKCS#1 v1.5) by the next one, and the last one must be signed by itself. The ROOT IS NOT TRUSTED here (nothing says that anyone should
  trust it); this only shows that the chain is one chain. Returns the certificates in the order of the chain (the leaf first)."""
  certificates = [read_a_certificate_with_the_gates_own_der_reader(der) for der in split_a_pem_text_into_certificates_in_der_form(chain_pem_text)]
  for position, certificate in enumerate(certificates):
    issuer_certificate = certificates[position + 1] if position + 1 < len(certificates) else certificate
    description = f"certificate {position} of the chain"
    require(certificate.signature_algorithm_object_identifier_content == OBJECT_IDENTIFIER_SHA256_WITH_RSA_ENCRYPTION_CONTENT_TYPED_HERE, f"{description} is not signed with sha256WithRSAEncryption")
    require(certificate.outer_signature_algorithm_identifier_der == certificate.inner_signature_algorithm_identifier_der, f"{description} names two different signature algorithms")
    require(certificate.issuer_name_der == issuer_certificate.subject_name_der,
            f"{description} was not issued by {'the next certificate' if position + 1 < len(certificates) else 'itself (the last certificate of a chain must be self-signed)'}")
    require(issuer_certificate.rsa_modulus_or_none is not None and issuer_certificate.rsa_public_exponent_or_none is not None, f"the issuer of {description} does not hold an RSA key")
    require(verify_an_rsassa_pkcs1_v1_5_sha256_signature_with_the_textbook_algorithm(
      issuer_certificate.rsa_modulus_or_none, issuer_certificate.rsa_public_exponent_or_none, certificate.to_be_signed_der, certificate.signature_octets),
      f"{description} is not signed by {'the next certificate' if position + 1 < len(certificates) else 'itself'} (the textbook RSASSA refuses the signature)")
  return certificates


def encode_an_integer_as_unpadded_base64url_text(value: int) -> str:
  return base64.urlsafe_b64encode(value.to_bytes(max(1, (value.bit_length() + 7) // 8), "big")).rstrip(b"=").decode("ascii")


# ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
# keys, certificates, credentials files and a program that plays the helper (all test data: every key is made here or derived from a public seed text)

UTC_TIME_ZONE = datetime.timezone.utc
START_OF_THE_VALIDITY_OF_THE_CERTIFICATES_OF_THIS_GATE = datetime.datetime(2026, 1, 1, tzinfo=UTC_TIME_ZONE)
END_OF_THE_VALIDITY_OF_THE_CERTIFICATES_OF_THIS_GATE = datetime.datetime(2046, 1, 1, tzinfo=UTC_TIME_ZONE)
URN_OF_THE_TEST_IDENTITY_OF_THIS_GATE = "urn:aid:global:id-abcde-fghjk-mnpqr-stuvw"
COMMON_NAME_OF_THE_TEST_CERTIFICATE_AUTHORITY = "c6-9 gate certificate authority (test data only)"
CHALLENGE_OF_THE_DIGEST_SIGNER_CASES = make_a_challenge_wire_text("c6-9/the-challenge-of-the-digest-signer-cases")
CHALLENGE_OF_ANOTHER_REQUEST = make_a_challenge_wire_text("c6-9/the-challenge-of-another-request")
NAME_OF_THE_HELPER_BINARY_FILE_THAT_THE_SDK_WOULD_INSTALL_ON_LINUX = "oneid-enroll-linux-amd64"


def remember_the_result_of(name: str, make_it: Callable[[], Any]) -> Any:
  if name not in STATE_MADE_ONCE_BY_THE_FIRST_CHECK_THAT_NEEDS_IT:
    STATE_MADE_ONCE_BY_THE_FIRST_CHECK_THAT_NEEDS_IT[name] = make_it()
  return STATE_MADE_ONCE_BY_THE_FIRST_CHECK_THAT_NEEDS_IT[name]


def write_a_private_key_as_pkcs8_pem_text(private_key: Any) -> str:
  return private_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode("ascii")


def get_the_test_world_of_this_gate() -> level_b_helpers.LevelBTestWorld:
  return remember_the_result_of("world", lambda: level_b_helpers.load_or_build_a_level_b_test_world(
    NAME_OF_THE_WORLD_OF_THIS_GATE, NAME_OF_THE_HARDWARE_KEY_TYPE, NUMBER_OF_MEMBERS_OF_THE_WORLD_OF_THIS_GATE, 1, LIST_NAME_OF_THE_WORLD_OF_THIS_GATE, 1,
    level_b_helpers.WORLD_CLOCK_UNIX_SECONDS - 100))


def get_the_private_key_of_the_rsa_identity() -> Any:
  """The key of member 0 of the world of this gate: the identity key whose list entry the real presentation of check 5 proves."""
  world = get_the_test_world_of_this_gate()
  return remember_the_result_of("rsa_identity_private_key", lambda: level_b_helpers.load_a_test_private_key_from_its_description(world.private_key_descriptions_of_the_first_members[0]))


def get_the_private_key_of_the_p256_identity() -> Any:
  return remember_the_result_of("p256_identity_private_key", lambda: level_b_helpers.derive_a_test_p256_private_key_from_seed_text("c6-9/p256-identity"))


def get_another_rsa_2048_private_key() -> Any:
  return remember_the_result_of("another_rsa_private_key", lambda: level_b_helpers.derive_a_test_rsa_2048_private_key_from_seed_text("c6-9/another-rsa-key"))


def get_another_p256_private_key() -> Any:
  return remember_the_result_of("another_p256_private_key", lambda: level_b_helpers.derive_a_test_p256_private_key_from_seed_text("c6-9/another-p256-key"))


NAMES_OF_THE_UNSUPPORTED_KINDS_OF_IDENTITY_KEY = ("ed25519", "rsa_3072", "rsa_2048_with_the_public_exponent_3", "p384")


def make_a_private_key_that_level_b_cannot_use(kind_name: str) -> Any:
  def make_it() -> Any:
    if kind_name == "ed25519":
      return ed25519.Ed25519PrivateKey.generate()
    if kind_name == "rsa_3072":
      return rsa.generate_private_key(65537, 3072)
    if kind_name == "rsa_2048_with_the_public_exponent_3":
      return rsa.generate_private_key(3, 2048)
    if kind_name == "p384":
      return ec.generate_private_key(ec.SECP384R1())
    raise ValueError(kind_name)
  return remember_the_result_of(f"unsupported_private_key_{kind_name}", make_it)


def get_the_certificate_authority_of_this_gate() -> Tuple[Any, x509.Certificate]:
  def make_it() -> Tuple[Any, x509.Certificate]:
    ca_private_key = level_b_helpers.derive_a_test_rsa_2048_private_key_from_seed_text("c6-9/certificate-authority")
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, COMMON_NAME_OF_THE_TEST_CERTIFICATE_AUTHORITY)])
    ca_certificate = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name).public_key(ca_private_key.public_key()).serial_number(1)
                      .not_valid_before(START_OF_THE_VALIDITY_OF_THE_CERTIFICATES_OF_THIS_GATE).not_valid_after(END_OF_THE_VALIDITY_OF_THE_CERTIFICATES_OF_THIS_GATE)
                      .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True).sign(ca_private_key, hashes.SHA256()))
    return ca_private_key, ca_certificate
  return remember_the_result_of("certificate_authority", make_it)


def make_a_certificate_chain_text_with_a_leaf_for_a_public_key(leaf_public_key: Any, leaf_common_name: str = URN_OF_THE_TEST_IDENTITY_OF_THIS_GATE) -> str:
  """PEM text of two certificates, the LEAF first, then the authority (the order of the chains that the 1id Registrar stores)."""
  ca_private_key, ca_certificate = get_the_certificate_authority_of_this_gate()
  serial_number = int.from_bytes(hashlib.sha256(leaf_common_name.encode("utf-8")).digest()[:8], "big") | 1
  leaf_certificate = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, leaf_common_name)])).issuer_name(ca_certificate.subject)
                      .public_key(leaf_public_key).serial_number(serial_number).not_valid_before(START_OF_THE_VALIDITY_OF_THE_CERTIFICATES_OF_THIS_GATE)
                      .not_valid_after(END_OF_THE_VALIDITY_OF_THE_CERTIFICATES_OF_THIS_GATE).sign(ca_private_key, hashes.SHA256()))
  return leaf_certificate.public_bytes(serialization.Encoding.PEM).decode("ascii") + ca_certificate.public_bytes(serialization.Encoding.PEM).decode("ascii")


def work_out_the_sha256_hexadecimal_of_the_first_certificate_of_a_chain(chain_pem_text: str) -> str:
  return hashlib.sha256(split_a_pem_text_into_certificates_in_der_form(chain_pem_text)[0]).hexdigest()


@contextlib.contextmanager
def environment_variable_set_for_a_while(variable_name: str, value_or_none_to_remove_it: Optional[str]) -> Iterator[None]:
  previous_value = os.environ.get(variable_name)
  if value_or_none_to_remove_it is None:
    os.environ.pop(variable_name, None)
  else:
    os.environ[variable_name] = value_or_none_to_remove_it
  try:
    yield
  finally:
    if previous_value is None:
      os.environ.pop(variable_name, None)
    else:
      os.environ[variable_name] = previous_value


def save_a_credentials_file_with_the_one_id_sdk(config_home_directory: Path, **members_of_the_stored_credentials: Any) -> Path:
  """Writes the credentials file with the SDK's own writer (so that its form is the SDK's) under `<config_home_directory>/oneid/`; returns that directory. Secrets are the markers of this gate."""
  from oneid.credentials import StoredCredentials, save_credentials  # noqa: PLC0415
  members: Dict[str, Any] = dict(
    client_id="id-abcde-fghjk-mnpqr-stuvw", client_secret=MARKER_OF_A_CLIENT_SECRET_TYPED_HERE, token_endpoint="https://example.invalid/token", api_base_url="https://example.invalid",
    trust_tier="sovereign", key_algorithm="tpm-ak", agent_identity_urn=URN_OF_THE_TEST_IDENTITY_OF_THIS_GATE, enrolled_at="2026-12-15T00:00:00Z",
    mailpal_app_password="MAILPAL-PASSWORD-MARKER-77c1", enclave_key_data_representation_b64="ENCLAVE-KEY-DATA-MARKER-3b9d")
  members.update(members_of_the_stored_credentials)
  config_home_directory.mkdir(parents=True, exist_ok=True)
  with environment_variable_set_for_a_while("XDG_CONFIG_HOME", str(config_home_directory)):
    save_credentials(StoredCredentials(**members))
  return config_home_directory / "oneid"


def make_a_wrapper_of_the_test_double_of_the_helper(
    behavior_name: str, directory: Path, private_key_pem_text: Optional[str] = None, other_private_key_pem_text: Optional[str] = None,
    wrapper_file_name: str = NAME_OF_THE_HELPER_BINARY_FILE_THAT_THE_SDK_WOULD_INSTALL_ON_LINUX) -> Tuple[Path, Path]:
  """A one-line executable shell script around the test double (so that an adapter starts a PROGRAM, as it starts the real helper). Returns (the wrapper, the file in which the double logs the arguments
  of every run). The private keys are written next to it with owner-only permissions."""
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


def read_the_argument_lists_that_the_test_double_logged(log_file_path: Path) -> List[List[str]]:
  if not log_file_path.is_file():
    return []
  return [json.loads(line)["arguments"] for line in log_file_path.read_text(encoding="utf-8").splitlines() if line.strip()]


def split_the_arguments_of_a_helper_command_into_the_command_and_its_options(helper_arguments: Sequence[str]) -> Tuple[str, Dict[str, Optional[str]]]:
  """Order does not matter to the helper (it reads options by name), so two command lines are the same when their commands and their option-value pairs are the same."""
  command_name = helper_arguments[0]
  options: Dict[str, Optional[str]] = {}
  position = 1
  while position < len(helper_arguments):
    argument = helper_arguments[position]
    require(argument.startswith("--") and argument not in options, f"the helper arguments {list(helper_arguments)} are not options or repeat one")
    if position + 1 < len(helper_arguments) and not helper_arguments[position + 1].startswith("--"):
      options[argument] = helper_arguments[position + 1]
      position += 2
    else:
      options[argument] = None
      position += 1
  return command_name, options


# ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
# the cases that both languages run (plain JSON data) and the typed expectations that both languages must meet

class AnyValueThat(NamedTuple):
  """An expectation for a member that cannot be written down as one value (a signature that ECDSA makes differently every time, a path in a scratch directory...)."""
  description: str
  test: Callable[[Any], bool]


def list_the_mismatches_between_an_outcome_and_its_expectation(actual: Any, expected: Any, path: str) -> List[str]:
  if isinstance(expected, AnyValueThat):
    return [] if expected.test(actual) else [f"{path}: {actual!r} is not {expected.description}"]
  if isinstance(expected, dict):
    if not isinstance(actual, dict):
      return [f"{path}: expected an object, got {actual!r}"]
    mismatches: List[str] = []
    for member_name, expected_member in expected.items():
      if member_name not in actual:
        mismatches.append(f"{path}.{member_name}: the member is missing (the outcome has {sorted(actual)})")
      else:
        mismatches.extend(list_the_mismatches_between_an_outcome_and_its_expectation(actual[member_name], expected_member, f"{path}.{member_name}"))
    return mismatches
  if isinstance(expected, list):
    if not isinstance(actual, list) or len(actual) != len(expected):
      return [f"{path}: expected a list of {len(expected)} items, got {actual!r}"]
    mismatches = []
    for position, (actual_item, expected_item) in enumerate(zip(actual, expected)):
      mismatches.extend(list_the_mismatches_between_an_outcome_and_its_expectation(actual_item, expected_item, f"{path}[{position}]"))
    return mismatches
  if isinstance(expected, bool) or expected is None:
    return [] if actual is expected else [f"{path}: expected {expected!r}, got {actual!r}"]
  if isinstance(expected, int):
    return [] if type(actual) is int and actual == expected else [f"{path}: expected {expected!r}, got {actual!r}"]
  return [] if actual == expected else [f"{path}: expected {expected!r}, got {actual!r}"]


def require_that_the_comparer_of_outcomes_with_expectations_can_say_yes_and_no() -> None:
  """Every case table of this gate rests on `list_the_mismatches_between_an_outcome_and_its_expectation`; a comparer that said "no mismatch" for everything (or for a whole kind of value) would let checks 2, 3, 4, 6 and 7
  pass without testing anything. It is tried here on pairs whose answer is known, in both directions, before any table is trusted to it."""
  lowercase_hexadecimal_text_only = AnyValueThat("a non-empty text of lowercase hexadecimal digits", lambda value: isinstance(value, str) and value != "" and set(value) <= set("0123456789abcdef"))
  pairs_that_match = (
    ("a text that is equal", "a", "a"), ("an int that is equal", 5, 5), ("a flag that is equal", True, True), ("null that is equal", None, None), ("a list that is equal", [1, 2], [1, 2]),
    ("an object that has more members than were expected", {"a": 1, "b": 2}, {"a": 1}), ("a nested object that is equal", {"a": {"b": [1, {"c": "d"}]}}, {"a": {"b": [1, {"c": "d"}]}}),
    ("a value that the test accepts", "ab12", lowercase_hexadecimal_text_only))
  pairs_that_do_not_match = (
    ("a text that differs", "a", "b"), ("an int that differs", 5, 6), ("a flag where an int is expected", True, 1), ("an int where a flag is expected", 1, True), ("a text where null is expected", "a", None),
    ("null where a text is expected", None, "a"), ("a list that is shorter", [1], [1, 2]), ("a list that is longer", [1, 2, 3], [1, 2]), ("a list that differs inside", [1, 3], [1, 2]),
    ("an object that lacks a member", {"a": 1}, {"a": 1, "b": 2}), ("an object where a list is expected", {"a": 1}, [1]), ("a list where an object is expected", [1], {"a": 1}),
    ("a nested member that differs", {"a": {"b": [1, {"c": "d"}]}}, {"a": {"b": [1, {"c": "e"}]}}), ("a value that the test refuses", "xyz", lowercase_hexadecimal_text_only))
  for description, actual, expected in pairs_that_match:
    mismatches = list_the_mismatches_between_an_outcome_and_its_expectation(actual, expected, "outcome")
    require(mismatches == [], f"the comparer of outcomes finds a mismatch where there is none ({description}): {mismatches}")
  for description, actual, expected in pairs_that_do_not_match:
    require(list_the_mismatches_between_an_outcome_and_its_expectation(actual, expected, "outcome") != [], f"the comparer of outcomes finds no mismatch where there is one ({description})")


def verify_an_ecdsa_p256_signature_over_a_message_with_openssl(public_key: Any, message_octets: bytes, signature_octets: bytes) -> bool:
  """Accepts the two forms of an ECDSA signature that the library accepts (64 octets r||s, or DER); the check itself is OpenSSL's, through `cryptography`."""
  try:
    der_signature = encode_dss_signature(int.from_bytes(signature_octets[:32], "big"), int.from_bytes(signature_octets[32:], "big")) if len(signature_octets) == 64 else signature_octets
    public_key.verify(der_signature, message_octets, ec.ECDSA(hashes.SHA256()))
    return True
  except (InvalidSignature, ValueError):
    return False


def expect_a_signature_that_the_gate_verifies_for_a_message(private_key: Any, message_octets: bytes) -> AnyValueThat:
  public_key = private_key.public_key()
  if isinstance(public_key, rsa.RSAPublicKey):
    numbers = public_key.public_numbers()
    return AnyValueThat("a hexadecimal RSASSA-PKCS1-v1_5 SHA-256 signature of the message that the textbook algorithm of this gate verifies",
                        lambda text: isinstance(text, str) and verify_an_rsassa_pkcs1_v1_5_sha256_signature_with_the_textbook_algorithm(numbers.n, numbers.e, message_octets, bytes.fromhex(text)))
  return AnyValueThat("a hexadecimal ECDSA P-256 SHA-256 signature of the message that OpenSSL verifies",
                      lambda text: isinstance(text, str) and verify_an_ecdsa_p256_signature_over_a_message_with_openssl(public_key, message_octets, bytes.fromhex(text)))


def expect_a_json_web_key_of_a_public_key(public_key: Any) -> Dict[str, str]:
  """RFC 7517 / 7518 JSON Web Keys written here from the numbers of the key (independent of the library's encoder)."""
  if isinstance(public_key, rsa.RSAPublicKey):
    numbers = public_key.public_numbers()
    return {"kty": "RSA", "n": encode_an_integer_as_unpadded_base64url_text(numbers.n), "e": encode_an_integer_as_unpadded_base64url_text(numbers.e)}
  numbers_of_the_point = public_key.public_numbers()
  return {"kty": "EC", "crv": "P-256", "x": base64.urlsafe_b64encode(numbers_of_the_point.x.to_bytes(32, "big")).rstrip(b"=").decode("ascii"),
          "y": base64.urlsafe_b64encode(numbers_of_the_point.y.to_bytes(32, "big")).rstrip(b"=").decode("ascii")}


# ------------------------------------------------------------------------------------------------------------------ the Python twin of the driver of the JavaScript adapter

def describe_a_message_signature_like_the_driver(message_signature: Any) -> Dict[str, Any]:
  return {
    "signature_hexadecimal": bytes(message_signature.signature_octets).hex(), "signature_scheme_short_name": message_signature.signature_scheme_short_name_or_none_when_not_reported,
    "algorithm_text": message_signature.algorithm_text_as_reported_by_the_signer_or_none, "route_name": message_signature.route_name,
    "local_signing_device_type": message_signature.local_signing_device_type, "public_facts": message_signature.public_facts_reported_by_the_signer}


def describe_a_failure_of_one_case_like_the_driver(case_name: str, problem: BaseException, more_members: Dict[str, Any]) -> Dict[str, Any]:
  outcome = {
    "name": case_name, "ok": False, "error_name": type(problem).__name__, "reason_code": getattr(problem, "reason_code", None) or None,
    "helper_error_code": getattr(problem, "helper_error_code", None) or None, "message": str(problem)[:400], "is_a_refusal_of_the_adapter": isinstance(problem, device_facing_module.OneIdIdentitySignerRefused)}
  outcome.update(more_members)
  return outcome


def make_the_python_message_signer_of_one_case(message_signer_spec: Dict[str, Any], record_of_the_messages: List[str]) -> Callable[[bytes], Any]:
  kind = message_signer_spec["kind"]
  MessageSignature = device_facing_module.MessageSignatureOfTheOneIdIdentityKey

  def record(message_octets: Any) -> None:
    record_of_the_messages.append(bytes(message_octets).hex())

  if kind == "replay":
    def sign_by_replaying_the_recorded_signature(message_octets: bytes) -> Any:
      record(message_octets)
      if bytes(message_octets).hex() != message_signer_spec["message_hexadecimal"]:
        raise RuntimeError("the replay message signer was asked to sign a message that is not the recorded one")
      return MessageSignature(bytes.fromhex(message_signer_spec["signature_hexadecimal"]), message_signer_spec.get("signature_scheme_short_name_or_null"),
                              message_signer_spec.get("algorithm_text_or_null"), message_signer_spec["route_name"], message_signer_spec["local_signing_device_type"], message_signer_spec["public_facts"])
    return sign_by_replaying_the_recorded_signature
  if kind == "helper_binary":
    real_message_signer = device_facing_module.make_a_message_signer_that_starts_the_one_id_helper_binary(
      message_signer_spec["helper_binary_path"], message_signer_spec["signing_device_type"], message_signer_spec.get("piv_serial_number"),
      expected_helper_sha256_hexadecimal=message_signer_spec.get("expected_helper_sha256_hexadecimal"))

    def sign_through_the_helper_and_record(message_octets: bytes) -> Any:
      record(message_octets)
      return real_message_signer(message_octets)
    return sign_through_the_helper_and_record
  if kind == "software_key":
    def sign_like_a_device_with_a_software_key(message_octets: bytes) -> Any:
      record(message_octets)
      private_key = serialization.load_pem_private_key(message_signer_spec["private_key_pem"].encode("ascii"), password=None)
      instead = message_signer_spec.get("message_to_sign_instead_hexadecimal")
      octets_to_sign = bytes.fromhex(instead) if instead is not None else bytes(message_octets)
      if isinstance(private_key, ec.EllipticCurvePrivateKey):
        der_signature = private_key.sign(octets_to_sign, ec.ECDSA(hashes.SHA256()))
        if message_signer_spec.get("signature_format") == "der":
          signature_octets = der_signature
        else:
          r_value, s_value = decode_dss_signature(der_signature)
          signature_octets = r_value.to_bytes(32, "big") + s_value.to_bytes(32, "big")
      else:
        signature_octets = private_key.sign(octets_to_sign, padding.PKCS1v15(), hashes.SHA256())
      if message_signer_spec.get("flip_one_bit_of_the_signature") is True:
        signature_octets = signature_octets[:-1] + bytes([signature_octets[-1] ^ 1])
      return MessageSignature(signature_octets, message_signer_spec.get("scheme_to_report"), message_signer_spec.get("algorithm_text_to_report"), "stand_in_for_a_device", "software", {})
    return sign_like_a_device_with_a_software_key
  if kind == "octets":
    def answer_with_given_octets(message_octets: bytes) -> Any:
      record(message_octets)
      return MessageSignature(bytes.fromhex(message_signer_spec["signature_hexadecimal"]), message_signer_spec.get("scheme_to_report"), None, "stand_in_for_a_device", "software", {})
    return answer_with_given_octets
  if kind == "plain_object":
    def answer_with_an_object_that_is_not_a_message_signature(message_octets: bytes) -> Any:
      record(message_octets)
      return {"signature_octets": b"\x01" * 256}
    return answer_with_an_object_that_is_not_a_message_signature
  if kind == "throws":
    def raise_an_error_like_a_broken_device(message_octets: bytes) -> Any:
      record(message_octets)
      raise RuntimeError(message_signer_spec["error_text"])
    return raise_an_error_like_a_broken_device
  raise ValueError(f"unknown message signer kind {kind}")


def exercise_one_digest_signer_case_in_python(one_case: Dict[str, Any]) -> Dict[str, Any]:
  messages_given_to_the_message_signer_hexadecimal: List[str] = []
  try:
    public_key_reading = library_facing_module.read_the_level_b_public_key_of_the_one_id_identity_or_refuse(one_case["certificate_chain_pem_texts_by_name"], one_case.get("name_of_the_chain_to_use"))
    digest_signer = library_facing_module.make_a_level_b_digest_signer_for_one_challenge_that_asks_the_one_id_identity_signer(
      make_the_python_message_signer_of_one_case(one_case["message_signer"], messages_given_to_the_message_signer_hexadecimal), public_key_reading.hardware_public_key, one_case["challenge"])
  except Exception as problem:
    return describe_a_failure_of_one_case_like_the_driver(one_case["name"], problem, {
      "number_of_times_the_one_id_identity_signer_was_asked": 0, "messages_given_to_the_message_signer_hexadecimal": messages_given_to_the_message_signer_hexadecimal})
  outcomes_of_the_calls = []
  for one_call in one_case["calls"]:
    if one_call["digest_kind"] == "text":
      digest_to_hand_over: Any = "a text is not a digest"
    elif one_call["digest_kind"] == "number":
      digest_to_hand_over = 42
    else:
      digest_to_hand_over = bytes.fromhex(one_call["digest_hexadecimal"])
    try:
      outcomes_of_the_calls.append({"ok": True, "signature_hexadecimal": bytes(digest_signer(digest_to_hand_over)).hex()})
    except Exception as problem:
      outcomes_of_the_calls.append(describe_a_failure_of_one_case_like_the_driver(one_case["name"], problem, {}))
  return {
    "name": one_case["name"], "ok": True, "calls": outcomes_of_the_calls, "number_of_times_the_one_id_identity_signer_was_asked": digest_signer.number_of_times_the_one_id_identity_signer_was_asked,
    "reason_code_of_the_last_refusal": digest_signer.reason_code_of_the_last_refusal, "messages_given_to_the_message_signer_hexadecimal": messages_given_to_the_message_signer_hexadecimal,
    "message_octets_of_this_challenge_hexadecimal": digest_signer.message_octets_of_this_challenge.hex(), "digest_octets_of_this_challenge_hexadecimal": digest_signer.digest_octets_of_this_challenge.hex(),
    "record_of_the_signature_that_was_returned": None if digest_signer.record_of_the_signature_that_was_returned is None else describe_a_message_signature_like_the_driver(digest_signer.record_of_the_signature_that_was_returned)}


def exercise_one_case_of_the_adapter_in_python(one_case: Dict[str, Any]) -> Dict[str, Any]:
  try:
    kind = one_case["kind"]
    if kind == "read_the_public_key":
      public_key_reading = library_facing_module.read_the_level_b_public_key_of_the_one_id_identity_or_refuse(one_case["certificate_chain_pem_texts_by_name"], one_case.get("name_of_the_chain_to_use"))
      return {"name": one_case["name"], "ok": True, "key_type_name": public_key_reading.hardware_public_key.key_type_name,
              "json_web_key": encode_a_hardware_public_key_as_a_json_web_key(public_key_reading.hardware_public_key), "name_of_the_certificate_chain": public_key_reading.name_of_the_certificate_chain,
              "leaf_certificate_subject_common_name": public_key_reading.leaf_certificate_subject_common_name,
              "sha256_hexadecimal_of_the_leaf_certificate_in_der_form": public_key_reading.sha256_hexadecimal_of_the_leaf_certificate_in_der_form}
    if kind == "digest_signer":
      return exercise_one_digest_signer_case_in_python(one_case)
    if kind == "sign_through_the_helper":
      keyword_arguments: Dict[str, Any] = {}
      if one_case.get("timeout_seconds") is not None:
        keyword_arguments["timeout_seconds"] = one_case["timeout_seconds"]
      message_signature = device_facing_module.sign_a_message_with_the_one_id_identity_key_through_the_helper_binary(
        bytes.fromhex(one_case["message_hexadecimal"]), one_case["helper_binary_path"], one_case["signing_device_type"], one_case.get("piv_serial_number"),
        expected_helper_sha256_hexadecimal=one_case.get("expected_helper_sha256_hexadecimal"), **keyword_arguments)
      return dict({"name": one_case["name"], "ok": True}, **describe_a_message_signature_like_the_driver(message_signature))
    if kind == "build_the_command_line":
      message_to_hand_over: Any = "a text is not a message" if one_case.get("message_kind") == "text" else bytes.fromhex(one_case["message_hexadecimal"])  # the same text as in the JavaScript driver
      return {"name": one_case["name"], "ok": True, "command_line": device_facing_module.build_the_command_line_of_the_one_id_helper_sign_command(
        one_case["helper_binary_path"], message_to_hand_over, one_case["signing_device_type"], one_case.get("piv_serial_number"))}
    if kind == "hash_a_file":
      return {"name": one_case["name"], "ok": True, "sha256_hexadecimal": device_facing_module.compute_the_sha256_hexadecimal_of_a_file(Path(one_case["file_path"]))}
    if kind == "read_the_public_facts":
      return {"name": one_case["name"], "ok": True, "facts": device_facing_module.read_the_public_identity_facts_from_the_one_id_credentials_file(Path(one_case["credentials_directory"]))}
    if kind == "find_the_credentials_directory":
      # a case may name no operating system (the adapter then asks its runtime) and may pretend what the runtime says (see the cases of the rule table); the JavaScript driver does the same with `process.platform`
      name_that_python_is_pretended_to_report = one_case.get("pretend_that_platform_system_of_python_returns")
      with (contextlib.nullcontext() if name_that_python_is_pretended_to_report is None else mock.patch("platform.system", return_value=name_that_python_is_pretended_to_report)):
        directory_text = str(device_facing_module.find_the_one_id_credentials_directory_of_this_machine(
          one_case.get("operating_system_name"), one_case["environment_variables"], Path(one_case["home_directory"])))
      return {"name": one_case["name"], "ok": True, "directory_text": directory_text}
    if kind == "read_the_limits_and_timeouts_of_the_device_facing_module":
      return {"name": one_case["name"], "ok": True, "limits": {
        "seconds_that_the_helper_may_take_to_sign_one_message": device_facing_module.SECONDS_THAT_THE_ONE_ID_HELPER_BINARY_MAY_TAKE_TO_SIGN_ONE_MESSAGE,
        "seconds_that_the_helper_may_take_to_report_its_version": device_facing_module.SECONDS_THAT_THE_ONE_ID_HELPER_BINARY_MAY_TAKE_TO_REPORT_ITS_VERSION,
        "maximum_octets_of_a_message": device_facing_module.MAXIMUM_OCTETS_OF_A_MESSAGE_THAT_THIS_ADAPTER_ASKS_THE_ONE_ID_SIGNER_TO_SIGN,
        "maximum_octets_of_a_signature": device_facing_module.MAXIMUM_OCTETS_OF_A_SIGNATURE_THAT_THIS_ADAPTER_ACCEPTS_FROM_THE_ONE_ID_SIGNER}}
    if kind == "decide_the_device_type":
      return {"name": one_case["name"], "ok": True, "device_type": device_facing_module.decide_the_local_signing_device_type_by_the_rule_of_the_one_id_sdk(
        one_case["hsm_key_reference"], one_case["trust_tier"], one_case["key_algorithm"], one_case["has_a_software_private_key"])}
    if kind == "find_the_helper_in_the_credentials_directory":
      return {"name": one_case["name"], "ok": True, "helper_binary_path": str(device_facing_module.find_the_one_id_helper_binary_that_is_installed_in_the_credentials_directory(Path(one_case["credentials_directory"])))}
    if kind == "read_the_version_report":
      keyword_arguments = {} if one_case.get("timeout_seconds") is None else {"timeout_seconds": one_case["timeout_seconds"]}
      return {"name": one_case["name"], "ok": True, "report": device_facing_module.read_the_version_report_of_the_one_id_helper_binary(one_case["helper_binary_path"], **keyword_arguments)}
    if kind == "make_the_arguments_and_sign_once":
      arguments_of_the_presentation = library_facing_module.make_the_hardware_key_arguments_of_a_level_b_presentation_from_the_one_id_identity_of_this_machine(one_case["challenge"], **one_case["options"])
      signature_octets = arguments_of_the_presentation.hardware_signer(bytes(arguments_of_the_presentation.hardware_signer.digest_octets_of_this_challenge))
      return {"name": one_case["name"], "ok": True, "hardware_key_type_name": arguments_of_the_presentation.hardware_key_type_name, "agent_identity_urn": arguments_of_the_presentation.agent_identity_urn,
              "json_web_key": encode_a_hardware_public_key_as_a_json_web_key(arguments_of_the_presentation.hardware_public_key), "signature_hexadecimal": bytes(signature_octets).hex(),
              "number_of_times_the_one_id_identity_signer_was_asked": arguments_of_the_presentation.hardware_signer.number_of_times_the_one_id_identity_signer_was_asked,
              "record_of_the_signature_that_was_returned": describe_a_message_signature_like_the_driver(arguments_of_the_presentation.hardware_signer.record_of_the_signature_that_was_returned)}
    raise ValueError(f"unknown kind of case {kind}")
  except Exception as problem:
    return describe_a_failure_of_one_case_like_the_driver(one_case["name"], problem, {})


def strip_the_expectations_from_cases_for_the_javascript_driver(cases: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
  # The members of the gate that are NOT input of a case are named `expect` or `expect_...`. (A member that IS input and begins with the letters `expect`, like `expected_helper_sha256_hexadecimal`, must reach the adapters:
  # an earlier version dropped every name that began with `expect`, and the cases of the hash pin then passed without any pin in force.)
  return [{member_name: member for member_name, member in one_case.items() if member_name != "expect" and not member_name.startswith("expect_")} for one_case in cases]


def exercise_cases_in_python(cases: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
  # `produced_by` is the member by which each outcome says which language made it (the JavaScript driver adds "javascript"); the comparison below requires the right one for each language
  return [dict(exercise_one_case_of_the_adapter_in_python(one_case), produced_by="python") for one_case in strip_the_expectations_from_cases_for_the_javascript_driver(cases)]


def exercise_cases_in_javascript(cases: List[Dict[str, Any]], label: str) -> List[Dict[str, Any]]:
  reply = level_b_helpers.run_the_javascript_one_id_identity_signer_driver({"command": "exercise_the_adapter", "cases": strip_the_expectations_from_cases_for_the_javascript_driver(cases)}, label)
  require(reply["command"] == "exercise_the_adapter" and len(reply["outcomes"]) == len(cases), "the JavaScript driver did not answer every case")
  return reply["outcomes"]


def run_cases_in_both_languages_and_list_the_mismatches_with_their_expectations(cases: List[Dict[str, Any]], label: str) -> Tuple[List[str], Dict[str, List[Dict[str, Any]]]]:
  """Every case carries `expect` (met by both languages) and, optionally, `expect_in_python_only` and `expect_in_javascript_only`. Returns (the mismatches, the outcomes of both languages)."""
  require_that_the_comparer_of_outcomes_with_expectations_can_say_yes_and_no()
  names = [one_case["name"] for one_case in cases]
  require(len(set(names)) == len(names), "two cases of one table have the same name")
  outcomes_by_language = {"python": exercise_cases_in_python(cases), "javascript": exercise_cases_in_javascript(cases, label)}
  mismatches: List[str] = []
  for language_name, outcomes in outcomes_by_language.items():
    for one_case, outcome in zip(cases, outcomes):
      if outcome.get("name") != one_case["name"]:
        mismatches.append(f"{language_name}: the outcomes are not in the order of the cases ({outcome.get('name')!r} for {one_case['name']!r})")
        continue
      if outcome.get("produced_by") != language_name:
        mismatches.append(f"{language_name} / {one_case['name']}: the outcome says that it was produced by {outcome.get('produced_by')!r}, not by {language_name}")
        continue
      for expectation_name in ("expect", f"expect_in_{language_name}_only"):
        if expectation_name in one_case:
          mismatches.extend(f"{language_name} / {one_case['name']}: {mismatch}" for mismatch in list_the_mismatches_between_an_outcome_and_its_expectation(outcome, one_case[expectation_name], "outcome"))
  return mismatches, outcomes_by_language


def require_that_both_languages_meet_every_expectation(cases: List[Dict[str, Any]], label: str) -> Dict[str, List[Dict[str, Any]]]:
  mismatches, outcomes_by_language = run_cases_in_both_languages_and_list_the_mismatches_with_their_expectations(cases, label)
  require(not mismatches, f"{len(mismatches)} mismatches in the cases of {label}; the first ones: " + " | ".join(mismatches[:8]))
  return outcomes_by_language


# ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
# CHECK 1: STRUCTURE (what the adapters import, what they start, what they export, and that the device-facing file works alone)

IMPORTS_OF_THE_PYTHON_DEVICE_FACING_FILE_AT_MODULE_LEVEL = frozenset({"__future__", "base64", "binascii", "hashlib", "json", "os", "platform", "re", "subprocess", "pathlib", "typing"})
IMPORTS_OF_THE_PYTHON_LIBRARY_FACING_FILE_AT_MODULE_LEVEL = frozenset({"__future__", "hashlib", "typing"})
RELATIVE_IMPORTS_OF_THE_PYTHON_LIBRARY_FACING_FILE = frozenset({
  (2, "core.hardware_key_arithmetic_for_level_b"), (2, "core.protocol_conventions_and_encodings"), (1, "one_id_identity_message_signers")})
NAME_OF_THE_ONLY_FUNCTION_THAT_MAY_IMPORT_THE_ONE_ID_PACKAGE = "sign_a_message_with_the_one_id_identity_key_through_the_sdk"
NAME_OF_THE_ONLY_FUNCTION_THAT_MAY_IMPORT_CRYPTOGRAPHY_IN_THE_LIBRARY_FACING_FILE = "_read_the_leaf_of_one_certificate_chain_text_or_refuse"
IMPORTS_OF_THE_ROG_SIDE_DRIVER = frozenset({"__future__", "argparse", "base64", "hashlib", "importlib", "json", "platform", "re", "sys", "time", "pathlib", "typing"})
IMPORTS_OF_THE_JAVASCRIPT_DEVICE_FACING_FILE = frozenset({"node:child_process", "node:crypto", "node:fs", "node:os", "node:path"})
IMPORTS_OF_THE_JAVASCRIPT_LIBRARY_FACING_FILE = frozenset({
  "node:crypto", "../core/hardware_key_arithmetic_for_level_b.mjs", "../core/protocol_conventions_and_encodings.mjs", "./one_id_identity_message_signers.mjs"})
NAMES_OF_THE_HELPER_COMMANDS_THAT_MUST_NEVER_BE_RUN = ("extract", "activate", "enroll", "setup-tbs", "setup_tbs")


class ImportsOfAPythonFile(ast.NodeVisitor):
  """Every import of a Python file with the module name, the relative level and the names of the functions that enclose it (empty for module level)."""

  def __init__(self) -> None:
    self.function_names_around_the_node: List[str] = []
    self.imports: List[Tuple[str, int, Tuple[str, ...]]] = []

  def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
    self.function_names_around_the_node.append(node.name)
    self.generic_visit(node)
    self.function_names_around_the_node.pop()

  visit_AsyncFunctionDef = visit_FunctionDef  # type: ignore[assignment]

  def visit_Import(self, node: ast.Import) -> None:
    for alias in node.names:
      self.imports.append((alias.name, 0, tuple(self.function_names_around_the_node)))

  def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
    self.imports.append((node.module or "", node.level, tuple(self.function_names_around_the_node)))


def read_the_imports_of_a_python_file(file_path: Path) -> List[Tuple[str, int, Tuple[str, ...]]]:
  collector = ImportsOfAPythonFile()
  collector.visit(ast.parse(file_path.read_text(encoding="utf-8"), filename=str(file_path)))
  return collector.imports


def read_the_module_specifiers_of_a_javascript_file(file_path: Path) -> List[str]:
  text = file_path.read_text(encoding="utf-8")
  return re.findall(r"\bfrom\s+\"([^\"]+)\"", text) + re.findall(r"\bimport\s*\(\s*[\"']([^\"']+)[\"']", text) + re.findall(r"\brequire\s*\(\s*[\"']([^\"']+)[\"']", text)


def list_the_string_literals_of_javascript_code(javascript_text: str) -> List[str]:
  """The contents of the string literals (double, single and template) of JavaScript code, skipping comments; enough for the files of this library, which have no regular expression literal with a quote in it."""
  literals: List[str] = []
  position = 0
  while position < len(javascript_text):
    two_characters = javascript_text[position:position + 2]
    if two_characters == "//":
      position = javascript_text.find("\n", position)
      if position < 0:
        break
      continue
    if two_characters == "/*":
      end_of_the_comment = javascript_text.find("*/", position + 2)
      position = len(javascript_text) if end_of_the_comment < 0 else end_of_the_comment + 2
      continue
    if javascript_text[position] in "\"'`":
      quote = javascript_text[position]
      position += 1
      pieces: List[str] = []
      while position < len(javascript_text) and javascript_text[position] != quote:
        if javascript_text[position] == "\\":
          pieces.append(javascript_text[position:position + 2])
          position += 2
          continue
        pieces.append(javascript_text[position])
        position += 1
      literals.append("".join(pieces))
      position += 1
      continue
    position += 1
  return literals


def remove_the_comments_of_javascript_code(javascript_text: str) -> str:
  """The code with its comments cut out (strings are kept as they are); the same scanner as for the string literals, so that a word in a comment is never taken for code."""
  pieces: List[str] = []
  position = 0
  while position < len(javascript_text):
    two_characters = javascript_text[position:position + 2]
    if two_characters == "//":
      position = javascript_text.find("\n", position)
      if position < 0:
        break
      continue
    if two_characters == "/*":
      end_of_the_comment = javascript_text.find("*/", position + 2)
      position = len(javascript_text) if end_of_the_comment < 0 else end_of_the_comment + 2
      continue
    if javascript_text[position] in "\"'`":
      quote = javascript_text[position]
      start_of_the_string = position
      position += 1
      while position < len(javascript_text) and javascript_text[position] != quote:
        position += 2 if javascript_text[position] == "\\" else 1
      position += 1
      pieces.append(javascript_text[start_of_the_string:position])
      continue
    pieces.append(javascript_text[position])
    position += 1
  return "".join(pieces)


def list_the_python_files_that_import_a_module(top_module_name: str) -> List[str]:
  names_of_the_files = []
  for file_path in sorted((PROJECT_ROOT / "python").rglob("*.py")):
    if "__pycache__" in file_path.parts:
      continue
    if any(module_name.split(".")[0] == top_module_name and level == 0 for module_name, level, _ in read_the_imports_of_a_python_file(file_path)):
      names_of_the_files.append(file_path.relative_to(PROJECT_ROOT).as_posix())
  return names_of_the_files


def list_the_javascript_files_under_the_library_source_that_import_a_module(module_specifiers_that_count: Tuple[str, ...]) -> List[str]:
  names_of_the_files = []
  for file_path in sorted((PROJECT_ROOT / "javascript" / "src").rglob("*.mjs")):
    if any(specifier in module_specifiers_that_count for specifier in read_the_module_specifiers_of_a_javascript_file(file_path)):
      names_of_the_files.append(file_path.relative_to(PROJECT_ROOT).as_posix())
  return names_of_the_files


def run_a_copy_of_the_python_device_facing_file_alone() -> Dict[str, Any]:
  directory = make_a_fresh_scratch_subdirectory("device_facing_python_alone")
  copied_path = directory / THE_DEVICE_FACING_FILE_OF_PYTHON.name
  copied_path.write_bytes(THE_DEVICE_FACING_FILE_OF_PYTHON.read_bytes())
  code = ("import importlib.util, json, sys\n"
          "before = set(sys.modules)\n"
          "specification = importlib.util.spec_from_file_location('one_id_identity_message_signers', sys.argv[1])\n"
          "module = importlib.util.module_from_spec(specification)\n"
          "sys.modules['one_id_identity_message_signers'] = module\n"
          "specification.loader.exec_module(module)\n"
          "forbidden = sorted(name for name in set(sys.modules) - before if name.split('.')[0] in ('airs_zero_knowledge_privacy_recipes', 'oneid', 'cryptography'))\n"
          "print(json.dumps({'forbidden_modules_loaded': forbidden, 'public_names': sorted(name for name in dir(module) if not name.startswith('_'))}))\n")
  completed = subprocess.run([sys.executable, "-I", "-c", code, str(copied_path)], cwd=str(directory), capture_output=True, timeout=120, check=False)
  require(completed.returncode == 0, f"a copy of the Python device-facing file does not load alone: {completed.stderr.decode('utf-8', errors='replace')[-400:]}")
  return json.loads(completed.stdout.decode("utf-8"))


def run_a_copy_of_the_javascript_device_facing_file_alone() -> Dict[str, Any]:
  directory = make_a_fresh_scratch_subdirectory("device_facing_javascript_alone")
  copied_path = directory / THE_DEVICE_FACING_FILE_OF_JAVASCRIPT.name
  copied_path.write_bytes(THE_DEVICE_FACING_FILE_OF_JAVASCRIPT.read_bytes())
  code = "const loaded = await import(process.argv[1]); process.stdout.write(JSON.stringify({ exported_names: Object.keys(loaded).sort() }));"
  completed = subprocess.run([toolchain.NODE_EXECUTABLE, "--input-type=module", "-e", code, copied_path.as_uri()], cwd=str(directory), capture_output=True, timeout=120, check=False)
  require(completed.returncode == 0, f"a copy of the JavaScript device-facing file does not load alone: {completed.stderr.decode('utf-8', errors='replace')[-400:]}")
  return json.loads(completed.stdout.decode("utf-8"))


def check_1_the_structure_of_the_adapters(evidence: Dict[str, Any]) -> None:
  # ---- the Python device-facing file: standard library only, `oneid` only inside the one function of the SDK route, nothing of this library, no relative import
  device_imports = read_the_imports_of_a_python_file(THE_DEVICE_FACING_FILE_OF_PYTHON)
  for module_name, level, function_names in device_imports:
    top_name = module_name.split(".")[0]
    require(level == 0, f"the Python device-facing file has a relative import: {module_name!r}")
    require(top_name != "airs_zero_knowledge_privacy_recipes", "the Python device-facing file imports this library (it must work as one single file)")
    if top_name == "oneid":
      require(function_names == (NAME_OF_THE_ONLY_FUNCTION_THAT_MAY_IMPORT_THE_ONE_ID_PACKAGE,), f"the `oneid` package is imported outside the one function of the SDK route: {module_name} in {function_names}")
    else:
      require(function_names == () and top_name in IMPORTS_OF_THE_PYTHON_DEVICE_FACING_FILE_AT_MODULE_LEVEL, f"the Python device-facing file imports {module_name!r}, which is not an import that this gate allows (in {function_names})")
    require(top_name not in MODULES_THAT_ARE_NETWORK_MODULES_TYPED_HERE, f"the Python device-facing file imports a network module: {module_name}")
  require(any(module_name == "oneid" or module_name.startswith("oneid.") for module_name, _, _ in device_imports), "the Python device-facing file no longer imports the `oneid` package in its SDK route (this gate expects it)")
  # ---- the Python library-facing file
  library_facing_imports = read_the_imports_of_a_python_file(THE_LIBRARY_FACING_FILE_OF_PYTHON)
  for module_name, level, function_names in library_facing_imports:
    top_name = module_name.split(".")[0]
    if level == 0 and top_name == "cryptography":
      require(function_names == (NAME_OF_THE_ONLY_FUNCTION_THAT_MAY_IMPORT_CRYPTOGRAPHY_IN_THE_LIBRARY_FACING_FILE,), f"`cryptography` is imported outside the one function that reads a certificate: {module_name} in {function_names}")
    elif level == 0:
      require(function_names == () and top_name in IMPORTS_OF_THE_PYTHON_LIBRARY_FACING_FILE_AT_MODULE_LEVEL, f"the Python library-facing file imports {module_name!r}: not an import that this gate allows")
    else:
      require(function_names == () and (level, module_name) in RELATIVE_IMPORTS_OF_THE_PYTHON_LIBRARY_FACING_FILE, f"the Python library-facing file has the relative import {'.' * level}{module_name}: not one that this gate allows")
  # ---- who may import the SDK, and who may start a process
  files_that_import_the_one_id_package = list_the_python_files_that_import_a_module("oneid")
  require(files_that_import_the_one_id_package == [THE_DEVICE_FACING_FILE_OF_PYTHON.relative_to(PROJECT_ROOT).as_posix()], f"the files of the Python package that import `oneid` are {files_that_import_the_one_id_package}")
  files_that_start_processes_in_python = list_the_python_files_that_import_a_module("subprocess")
  require(files_that_start_processes_in_python == sorted(PYTHON_FILES_THAT_MAY_START_PROCESSES_TYPED_HERE), f"the Python files that import `subprocess` are {files_that_start_processes_in_python}")
  files_that_start_processes_in_javascript = list_the_javascript_files_under_the_library_source_that_import_a_module(("node:child_process", "child_process"))
  require(files_that_start_processes_in_javascript == sorted(JAVASCRIPT_FILES_THAT_MAY_START_PROCESSES_TYPED_HERE), f"the JavaScript library files that import child_process are {files_that_start_processes_in_javascript}")
  files_that_name_the_one_id_package_in_javascript = list_the_javascript_files_under_the_library_source_that_import_a_module(("oneid", "@1id/oneid", "@oneid/sdk"))
  require(files_that_name_the_one_id_package_in_javascript == [], f"JavaScript library files import a 1id package: {files_that_name_the_one_id_package_in_javascript}")
  # ---- the JavaScript files
  javascript_device_specifiers = read_the_module_specifiers_of_a_javascript_file(THE_DEVICE_FACING_FILE_OF_JAVASCRIPT)
  require(set(javascript_device_specifiers) == IMPORTS_OF_THE_JAVASCRIPT_DEVICE_FACING_FILE, f"the JavaScript device-facing file imports {sorted(set(javascript_device_specifiers))}")
  javascript_library_specifiers = read_the_module_specifiers_of_a_javascript_file(THE_LIBRARY_FACING_FILE_OF_JAVASCRIPT)
  require(set(javascript_library_specifiers) == IMPORTS_OF_THE_JAVASCRIPT_LIBRARY_FACING_FILE, f"the JavaScript library-facing file imports {sorted(set(javascript_library_specifiers))}")
  for specifier in javascript_device_specifiers + javascript_library_specifiers:
    require(specifier.replace("node:", "") not in MODULES_THAT_ARE_NETWORK_MODULES_TYPED_HERE, f"a JavaScript adapter file imports a network module: {specifier}")
  javascript_device_text = THE_DEVICE_FACING_FILE_OF_JAVASCRIPT.read_text(encoding="utf-8")
  require("windowsHide: true" in javascript_device_text, "the JavaScript helper route does not start the helper with windowsHide: true (the console-less host of `rog` needs the flag)")
  # ---- the helper commands that write to a device are never named; nothing prints
  python_device_strings = [node.value for node in ast.walk(ast.parse(THE_DEVICE_FACING_FILE_OF_PYTHON.read_text(encoding="utf-8"))) if isinstance(node, ast.Constant) and isinstance(node.value, str)]
  for forbidden_command in NAMES_OF_THE_HELPER_COMMANDS_THAT_MUST_NEVER_BE_RUN:
    require(forbidden_command not in python_device_strings, f"the Python device-facing file names the helper command {forbidden_command!r} as a string")
    require(forbidden_command not in list_the_string_literals_of_javascript_code(javascript_device_text), f"the JavaScript device-facing file names the helper command {forbidden_command!r} as a string")
  names_of_the_builtins_that_each_python_adapter_file_must_not_call = {
    THE_DEVICE_FACING_FILE_OF_PYTHON: ("print", "input", "exec", "eval"),  # it reads the helper file to hash it and the credentials file, so `open` is allowed there
    THE_LIBRARY_FACING_FILE_OF_PYTHON: ("print", "input", "exec", "eval", "open")}
  for adapter_file_path, names_of_the_builtins in names_of_the_builtins_that_each_python_adapter_file_must_not_call.items():
    names_of_the_functions_that_the_file_calls_by_name = {node.func.id for node in ast.walk(ast.parse(adapter_file_path.read_text(encoding="utf-8"))) if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)}
    require(not (names_of_the_functions_that_the_file_calls_by_name & set(names_of_the_builtins)), f"{adapter_file_path.name} calls one of {names_of_the_builtins}")
  for adapter_file_path in (THE_DEVICE_FACING_FILE_OF_JAVASCRIPT, THE_LIBRARY_FACING_FILE_OF_JAVASCRIPT):
    code_without_comments = remove_the_comments_of_javascript_code(adapter_file_path.read_text(encoding="utf-8"))
    require(re.search(r"(?<![A-Za-z0-9_])(console\.|process\.(stdout|stderr))", code_without_comments) is None, f"{adapter_file_path.name} writes to the console, to standard output or to standard error")
  # ---- the files that go to the key machine
  rog_driver_imports = read_the_imports_of_a_python_file(THE_DRIVER_FOR_THE_KEY_MACHINE)
  for module_name, level, function_names in rog_driver_imports:
    require(level == 0 and module_name.split(".")[0] in IMPORTS_OF_THE_ROG_SIDE_DRIVER, f"the driver for the key machine imports {module_name!r}: standard library only is allowed")
  # ---- the same public names in both languages
  names_in_python = sorted(NAMES_OF_THE_PUBLIC_ADAPTER_FUNCTIONS_OF_BOTH_LANGUAGES | {NAME_OF_THE_PUBLIC_ADAPTER_FUNCTION_OF_PYTHON_ONLY})
  for public_name in names_in_python:
    require(hasattr(library_package, public_name), f"the Python package does not export {public_name}")
  index_text = (PROJECT_ROOT / "javascript" / "src" / "index.mjs").read_text(encoding="utf-8")
  names_exported_from_the_javascript_adapters: List[str] = []
  for match in re.finditer(r"export\s*\{([^}]*)\}\s*from\s*\"\./agent/(one_id_identity_message_signers|level_b_signers_that_use_the_one_id_identity_signer)\.mjs\"", index_text):
    names_exported_from_the_javascript_adapters.extend(name.strip() for name in match.group(1).split(",") if name.strip())
  require(set(names_exported_from_the_javascript_adapters) == NAMES_OF_THE_PUBLIC_ADAPTER_FUNCTIONS_OF_BOTH_LANGUAGES and len(names_exported_from_the_javascript_adapters) == len(NAMES_OF_THE_PUBLIC_ADAPTER_FUNCTIONS_OF_BOTH_LANGUAGES),
          f"the JavaScript package exports {sorted(names_exported_from_the_javascript_adapters)} from the adapters")
  names_in_every_export_block_of_the_javascript_index = [name.strip() for match in re.finditer(r"\bexport\s*\{([^}]*)\}", index_text) for name in match.group(1).split(",") if name.strip()]
  require(NAME_OF_THE_PUBLIC_ADAPTER_FUNCTION_OF_PYTHON_ONLY not in names_in_every_export_block_of_the_javascript_index, "the JavaScript package exports the SDK route, which exists in the Python package only")
  # ---- the device-facing files work alone
  python_alone = run_a_copy_of_the_python_device_facing_file_alone()
  require(python_alone["forbidden_modules_loaded"] == [], f"a copy of the Python device-facing file loads {python_alone['forbidden_modules_loaded']}")
  javascript_alone = run_a_copy_of_the_javascript_device_facing_file_alone()
  public_names_of_the_python_device_facing_file = [name for name in python_alone["public_names"] if name in NAMES_OF_THE_PUBLIC_ADAPTER_FUNCTIONS_OF_BOTH_LANGUAGES or name == NAME_OF_THE_PUBLIC_ADAPTER_FUNCTION_OF_PYTHON_ONLY]
  require(NAME_OF_THE_PUBLIC_ADAPTER_FUNCTION_OF_PYTHON_ONLY in public_names_of_the_python_device_facing_file, "the Python device-facing file alone lacks the SDK route")
  names_of_the_adapter_functions_of_the_javascript_device_facing_file = [name for name in javascript_alone["exported_names"] if name in NAMES_OF_THE_PUBLIC_ADAPTER_FUNCTIONS_OF_BOTH_LANGUAGES]
  require(sorted(names_of_the_adapter_functions_of_the_javascript_device_facing_file) == sorted(name for name in names_exported_from_the_javascript_adapters if name in
          ("OneIdIdentitySignerRefused", "MessageSignatureOfTheOneIdIdentityKey", "read_the_public_identity_facts_from_the_one_id_credentials_file", "make_a_message_signer_that_starts_the_one_id_helper_binary")),
          f"the JavaScript device-facing file alone exports {javascript_alone['exported_names']}")
  evidence["check_1_structure"] = {
    "python_device_facing_imports": sorted({module_name for module_name, _, _ in device_imports}), "files_that_import_the_one_id_package": files_that_import_the_one_id_package,
    "python_files_that_import_subprocess": files_that_start_processes_in_python, "javascript_files_that_import_child_process": files_that_start_processes_in_javascript,
    "javascript_device_facing_imports": sorted(set(javascript_device_specifiers)), "names_exported_from_the_javascript_adapters": sorted(names_exported_from_the_javascript_adapters),
    "number_of_public_names_of_the_python_device_facing_file_alone": len(python_alone["public_names"]), "number_of_exported_names_of_the_javascript_device_facing_file_alone": len(javascript_alone["exported_names"])}


# ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
# CHECK 2: THE DIGEST SIGNER OF ONE CHALLENGE (the same cases in both languages) AND THE PROVER WIRED TO IT

AN_EMPTY_OBJECT = AnyValueThat("an empty object", lambda value: value == {})
NAME_OF_THE_ROUTE_OF_THE_STAND_IN_FOR_A_DEVICE = "stand_in_for_a_device"


class TestIdentityOfThisGate(NamedTuple):
  """A software identity whose leaf certificate holds `private_key`'s public key; `scheme_short_name` is what the 1id SDKs call its scheme (RS256 for RSA, ES256 for P-256)."""
  name: str
  private_key: Any
  private_key_pem_text: str
  chain_text: str
  scheme_short_name: str
  hardware_key_type_name: str


def make_a_test_identity_of_this_gate(name: str, private_key: Any, common_name: str = URN_OF_THE_TEST_IDENTITY_OF_THIS_GATE) -> TestIdentityOfThisGate:
  is_rsa = isinstance(private_key, rsa.RSAPrivateKey)
  return TestIdentityOfThisGate(name, private_key, write_a_private_key_as_pkcs8_pem_text(private_key), make_a_certificate_chain_text_with_a_leaf_for_a_public_key(private_key.public_key(), common_name),
                                "RS256" if is_rsa else "ES256", "rsa_2048" if is_rsa else "p256")


def get_the_rsa_test_identity() -> TestIdentityOfThisGate:
  return remember_the_result_of("rsa_test_identity", lambda: make_a_test_identity_of_this_gate("rsa", get_the_private_key_of_the_rsa_identity()))


def get_the_p256_test_identity() -> TestIdentityOfThisGate:
  return remember_the_result_of("p256_test_identity", lambda: make_a_test_identity_of_this_gate("p256", get_the_private_key_of_the_p256_identity()))


def make_the_cases_that_read_the_public_key_of_an_identity() -> List[Dict[str, Any]]:
  rsa_identity, p256_identity = get_the_rsa_test_identity(), get_the_p256_test_identity()
  other_rsa_key = get_another_rsa_2048_private_key()
  other_rsa_chain = make_a_certificate_chain_text_with_a_leaf_for_a_public_key(other_rsa_key.public_key(), "the leaf of the laptop")
  valid_leaf_pem_text = rsa_identity.chain_text[:rsa_identity.chain_text.index("-----END CERTIFICATE-----") + len("-----END CERTIFICATE-----")] + "\n"
  cases: List[Dict[str, Any]] = []

  def add_a_case(name: str, chains: Any, expect: Dict[str, Any], name_of_the_chain_to_use: Optional[str] = None) -> None:
    one_case: Dict[str, Any] = {"name": name, "kind": "read_the_public_key", "certificate_chain_pem_texts_by_name": chains, "expect": expect}
    if name_of_the_chain_to_use is not None:
      one_case["name_of_the_chain_to_use"] = name_of_the_chain_to_use
    cases.append(one_case)

  def success(identity: TestIdentityOfThisGate, chain_name: str, common_name: str, chain_text: str) -> Dict[str, Any]:
    return {"ok": True, "key_type_name": identity.hardware_key_type_name, "json_web_key": expect_a_json_web_key_of_a_public_key(identity.private_key.public_key()), "name_of_the_certificate_chain": chain_name,
            "leaf_certificate_subject_common_name": common_name, "sha256_hexadecimal_of_the_leaf_certificate_in_der_form": work_out_the_sha256_hexadecimal_of_the_first_certificate_of_a_chain(chain_text)}

  def refusal(reason_code: str) -> Dict[str, Any]:
    return {"ok": False, "reason_code": reason_code, "is_a_refusal_of_the_adapter": True}

  add_a_case("an RSA-2048 leaf with its authority behind it: the LEAF key is read, not the authority's", {"identity_certificate_chain": rsa_identity.chain_text},
             success(rsa_identity, "identity_certificate_chain", URN_OF_THE_TEST_IDENTITY_OF_THIS_GATE, rsa_identity.chain_text))
  add_a_case("a P-256 leaf", {"identity_certificate_chain": p256_identity.chain_text}, success(p256_identity, "identity_certificate_chain", URN_OF_THE_TEST_IDENTITY_OF_THIS_GATE, p256_identity.chain_text))
  for kind_name in NAMES_OF_THE_UNSUPPORTED_KINDS_OF_IDENTITY_KEY:
    add_a_case(f"a leaf key that Level B cannot use: {kind_name}", {"identity_certificate_chain": make_a_certificate_chain_text_with_a_leaf_for_a_public_key(make_a_private_key_that_level_b_cannot_use(kind_name).public_key())},
               refusal("identity_key_type_is_not_supported_by_level_b"))
  both_chains = {"identity_certificate_chain": rsa_identity.chain_text, "device_certificate_chain:laptop": other_rsa_chain}
  add_a_case("two chains with two different leaf keys and no chain named", both_chains, refusal("identity_key_is_ambiguous"))
  other_rsa_identity = TestIdentityOfThisGate("other rsa", other_rsa_key, write_a_private_key_as_pkcs8_pem_text(other_rsa_key), other_rsa_chain, "RS256", "rsa_2048")
  add_a_case("two chains, the device chain named", both_chains, success(other_rsa_identity, "device_certificate_chain:laptop", "the leaf of the laptop", other_rsa_chain), "device_certificate_chain:laptop")
  add_a_case("two chains, the identity chain named", both_chains, success(rsa_identity, "identity_certificate_chain", URN_OF_THE_TEST_IDENTITY_OF_THIS_GATE, rsa_identity.chain_text), "identity_certificate_chain")
  add_a_case("two chains, a chain that does not exist named", both_chains, refusal("named_certificate_chain_does_not_exist"), "no such chain")
  # names that every JavaScript object answers to (a lookup with the `in` operator would find them) are chains that do not exist
  add_a_case("two chains, a chain named like a method that every JavaScript object has", both_chains, refusal("named_certificate_chain_does_not_exist"), "toString")
  add_a_case("two chains, a chain named like the prototype member of a JavaScript object", both_chains, refusal("named_certificate_chain_does_not_exist"), "__proto__")
  add_a_case("the same leaf key in two chains is one key (the first name in sorted order is reported)", {"identity_certificate_chain": rsa_identity.chain_text, "device_certificate_chain:laptop": rsa_identity.chain_text},
             success(rsa_identity, "device_certificate_chain:laptop", URN_OF_THE_TEST_IDENTITY_OF_THIS_GATE, rsa_identity.chain_text))
  # The same KEY in two different CERTIFICATES (a key that was certified again, as after a recovery or a device addition) is one key too: the key decides whether the identity is ambiguous, not the certificate.
  # (With two copies of one chain text, the defect "two keys are told apart by their certificates instead of by their keys" cannot be seen, because equal texts are equal in every way; the mutation meta-test plants it.)
  recertified_rsa_chain = make_a_certificate_chain_text_with_a_leaf_for_a_public_key(rsa_identity.private_key.public_key(), "the same key in another certificate")
  add_a_case("the same leaf key in two DIFFERENT certificates is one key too (the key decides, not the certificate)",
             {"identity_certificate_chain": rsa_identity.chain_text, "device_certificate_chain:laptop": recertified_rsa_chain},
             success(rsa_identity, "device_certificate_chain:laptop", "the same key in another certificate", recertified_rsa_chain))
  add_a_case("no chain is stored (an empty mapping)", {}, refusal("no_identity_certificate_chain_is_stored"))
  add_a_case("no chain is stored (null)", None, refusal("no_identity_certificate_chain_is_stored"))
  add_a_case("text that is not a PEM certificate", {"identity_certificate_chain": "this is not a certificate chain"}, refusal("identity_certificate_chain_cannot_be_read"))
  add_a_case("a PEM certificate with no end line", {"identity_certificate_chain": "-----BEGIN CERTIFICATE-----\nMIIC"}, refusal("identity_certificate_chain_cannot_be_read"))
  add_a_case("a PEM certificate whose body is not base64", {"identity_certificate_chain": "-----BEGIN CERTIFICATE-----\n!!!! not base64 !!!!\n-----END CERTIFICATE-----"}, refusal("identity_certificate_chain_cannot_be_read"))
  add_a_case("a PEM certificate that is base64 but not a certificate", {"identity_certificate_chain": "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----"}, refusal("identity_certificate_chain_cannot_be_read"))
  add_a_case("a garbage first certificate followed by a good second one (the first one is the leaf)", {"identity_certificate_chain": "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n" + valid_leaf_pem_text},
             refusal("identity_certificate_chain_cannot_be_read"))
  add_a_case("an end line before the begin line", {"identity_certificate_chain": "-----END CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\nAAAA"}, refusal("identity_certificate_chain_cannot_be_read"))
  add_a_case("a chain that is a number", {"identity_certificate_chain": 42}, refusal("identity_certificate_chain_cannot_be_read"))
  add_a_case("a mapping that is a list", ["not", "a", "mapping"], refusal("no_identity_certificate_chain_is_stored"))
  return cases


def make_the_cases_of_the_digest_signer() -> List[Dict[str, Any]]:
  cases: List[Dict[str, Any]] = []
  challenge = CHALLENGE_OF_THE_DIGEST_SIGNER_CASES
  message = work_out_the_message_octets_of_a_challenge(challenge)
  digest = work_out_the_digest_of_a_challenge_with_hashlib(challenge)
  other_digest = work_out_the_digest_of_a_challenge_with_hashlib(CHALLENGE_OF_ANOTHER_REQUEST)
  other_message = work_out_the_message_octets_of_a_challenge(CHALLENGE_OF_ANOTHER_REQUEST)

  def hexadecimal_call(digest_octets: bytes) -> Dict[str, Any]:
    return {"digest_kind": "hexadecimal", "digest_hexadecimal": digest_octets.hex()}

  def refused_call(reason_code: str) -> Dict[str, Any]:
    return {"ok": False, "reason_code": reason_code, "is_a_refusal_of_the_adapter": True}

  def add_a_digest_signer_case(identity: TestIdentityOfThisGate, name: str, message_signer: Dict[str, Any], calls: List[Dict[str, Any]], expected_calls: List[Any],
                               times_asked: int, last_refusal: Optional[str], messages_given: List[str], scheme_of_the_record: Optional[str] = None, record_without_a_scheme: bool = False) -> None:
    """`scheme_of_the_record` is the scheme that the returned signature's record must show; `record_without_a_scheme` says that a record exists and shows no scheme; with neither, no signature was returned."""
    expect: Dict[str, Any] = {"ok": True, "calls": expected_calls, "number_of_times_the_one_id_identity_signer_was_asked": times_asked, "reason_code_of_the_last_refusal": last_refusal,
                              "messages_given_to_the_message_signer_hexadecimal": messages_given, "message_octets_of_this_challenge_hexadecimal": message.hex(), "digest_octets_of_this_challenge_hexadecimal": digest.hex()}
    if scheme_of_the_record is not None or record_without_a_scheme:
      expect["record_of_the_signature_that_was_returned"] = {"signature_scheme_short_name": scheme_of_the_record, "route_name": NAME_OF_THE_ROUTE_OF_THE_STAND_IN_FOR_A_DEVICE, "local_signing_device_type": "software", "public_facts": AN_EMPTY_OBJECT}
    else:
      expect["record_of_the_signature_that_was_returned"] = None
    cases.append({"name": f"{identity.name}: {name}", "kind": "digest_signer", "certificate_chain_pem_texts_by_name": {"identity_certificate_chain": identity.chain_text}, "challenge": challenge,
                  "message_signer": message_signer, "calls": calls, "expect": expect})

  for identity, other_key in ((get_the_rsa_test_identity(), get_another_rsa_2048_private_key()), (get_the_p256_test_identity(), get_another_p256_private_key())):
    own_signer = {"kind": "software_key", "private_key_pem": identity.private_key_pem_text, "scheme_to_report": identity.scheme_short_name}
    signature_expectation = expect_a_signature_that_the_gate_verifies_for_a_message(identity.private_key, message)
    honest_calls = [{"ok": True, "signature_hexadecimal": signature_expectation}]
    add_a_digest_signer_case(identity, "honest, the scheme is reported", own_signer, [hexadecimal_call(digest)], honest_calls, 1, None, [message.hex()], identity.scheme_short_name)
    add_a_digest_signer_case(identity, "honest, the scheme is not reported", {"kind": "software_key", "private_key_pem": identity.private_key_pem_text}, [hexadecimal_call(digest)], honest_calls, 1, None,
                             [message.hex()], record_without_a_scheme=True)
    add_a_digest_signer_case(identity, "a second use is refused after an honest first one", own_signer, [hexadecimal_call(digest), hexadecimal_call(digest)],
                                    [honest_calls[0], refused_call("this_digest_signer_signs_only_once")], 1, "this_digest_signer_signs_only_once", [message.hex()], identity.scheme_short_name)
    for refused_digest_name, refused_digest in (("the digest of another challenge", other_digest), ("31 octets", digest[:31]), ("33 octets", digest + b"\x00"), ("32 zero octets", bytes(32)), ("no octets", b"")):
      add_a_digest_signer_case(identity, f"{refused_digest_name} is refused and the 1id signer is not asked", own_signer, [hexadecimal_call(refused_digest)],
                                      [refused_call("digest_is_not_the_level_b_digest_of_this_challenge")], 0, "digest_is_not_the_level_b_digest_of_this_challenge", [])
    add_a_digest_signer_case(identity, "a text instead of a digest", own_signer, [{"digest_kind": "text"}], [refused_call("digest_is_not_a_bytes_value")], 0, "digest_is_not_a_bytes_value", [])
    add_a_digest_signer_case(identity, "a number instead of a digest", own_signer, [{"digest_kind": "number"}], [refused_call("digest_is_not_a_bytes_value")], 0, "digest_is_not_a_bytes_value", [])
    add_a_digest_signer_case(identity, "a refused digest does not use up the single use", own_signer, [hexadecimal_call(other_digest), hexadecimal_call(digest)],
                                    [refused_call("digest_is_not_the_level_b_digest_of_this_challenge"), honest_calls[0]], 1, "digest_is_not_the_level_b_digest_of_this_challenge", [message.hex()], identity.scheme_short_name)
    does_not_verify = [refused_call("identity_signature_does_not_verify_under_the_identity_public_key")]
    for what_the_device_did, signer_changes in (
        ("the device signs another message", {"message_to_sign_instead_hexadecimal": other_message.hex()}),
        ("the device signs with another key of the same type", {"private_key_pem": write_a_private_key_as_pkcs8_pem_text(other_key)}),
        ("the device signs the digest as if it were the message", {"message_to_sign_instead_hexadecimal": digest.hex()}),
        ("the device answers with one flipped bit", {"flip_one_bit_of_the_signature": True})):
      add_a_digest_signer_case(identity, what_the_device_did, dict(own_signer, **signer_changes), [hexadecimal_call(digest)], does_not_verify, 1, "identity_signature_does_not_verify_under_the_identity_public_key", [message.hex()])
    for what_the_device_said, signature_hexadecimal in (("the device answers with no octets", ""), ("the device answers with 300 octets", "01" * 300), ("the device answers with 256 octets of 0xff", "ff" * 256)):
      add_a_digest_signer_case(identity, what_the_device_said, {"kind": "octets", "signature_hexadecimal": signature_hexadecimal, "scheme_to_report": identity.scheme_short_name}, [hexadecimal_call(digest)],
                                      does_not_verify, 1, "identity_signature_does_not_verify_under_the_identity_public_key", [message.hex()])
    for wrong_scheme in ("ES256" if identity.scheme_short_name == "RS256" else "RS256", "PS256"):
      add_a_digest_signer_case(identity, f"the device reports the scheme {wrong_scheme}", dict(own_signer, scheme_to_report=wrong_scheme), [hexadecimal_call(digest)],
                                      [refused_call("signature_scheme_does_not_match_the_identity_key_type")], 1, "signature_scheme_does_not_match_the_identity_key_type", [message.hex()])
    add_a_digest_signer_case(identity, "the message signer returns something that is not a message signature", {"kind": "plain_object"}, [hexadecimal_call(digest)],
                                    [refused_call("message_signer_returned_something_else")], 1, "message_signer_returned_something_else", [message.hex()])
    cases.append({"name": f"{identity.name}: a message signer that raises is not turned into a refusal of the adapter", "kind": "digest_signer",
                  "certificate_chain_pem_texts_by_name": {"identity_certificate_chain": identity.chain_text}, "challenge": challenge,
                  "message_signer": {"kind": "throws", "error_text": "the stand-in device exploded"}, "calls": [hexadecimal_call(digest)],
                  "expect": {"ok": True, "calls": [{"ok": False, "is_a_refusal_of_the_adapter": False, "reason_code": None, "message": "the stand-in device exploded"}],
                             "number_of_times_the_one_id_identity_signer_was_asked": 1, "reason_code_of_the_last_refusal": None, "messages_given_to_the_message_signer_hexadecimal": [message.hex()],
                             "record_of_the_signature_that_was_returned": None},
                  "expect_in_python_only": {"calls": [{"error_name": "RuntimeError"}]}, "expect_in_javascript_only": {"calls": [{"error_name": "Error"}]}})
  p256_identity = get_the_p256_test_identity()
  p256_signature_expectation = expect_a_signature_that_the_gate_verifies_for_a_message(p256_identity.private_key, message)
  add_a_digest_signer_case(p256_identity, "honest, the signature is in DER form", {"kind": "software_key", "private_key_pem": p256_identity.private_key_pem_text, "scheme_to_report": "ES256", "signature_format": "der"},
                                  [hexadecimal_call(digest)], [{"ok": True, "signature_hexadecimal": p256_signature_expectation}], 1, None, [message.hex()], "ES256")
  rsa_identity = get_the_rsa_test_identity()
  own_rsa_signer = {"kind": "software_key", "private_key_pem": rsa_identity.private_key_pem_text, "scheme_to_report": "RS256"}
  for challenge_name, bad_challenge in (
      ("zero", "0x" + "00" * 32), ("only the prefix", "0x"), ("the prime itself", "0x%064x" % BN254_SCALAR_FIELD_PRIME), ("all f", "0x" + "ff" * 32), ("upper case digits", "0x" + challenge[2:].upper()),
      ("no prefix", challenge[2:]), ("63 digits", challenge[:-1]), ("65 digits", challenge + "0"), ("an empty text", ""), ("null", None), ("with a space", challenge[:10] + " " + challenge[11:])):
    require(bad_challenge != challenge, f"the bad challenge {challenge_name!r} is the good challenge (the table is wrong)")
    cases.append({"name": f"a challenge that is not in the wire form: {challenge_name}", "kind": "digest_signer", "certificate_chain_pem_texts_by_name": {"identity_certificate_chain": rsa_identity.chain_text},
                  "challenge": bad_challenge, "message_signer": own_rsa_signer, "calls": [],
                  "expect": {"ok": False, "reason_code": "challenge_is_not_a_canonical_nonzero_field_element_in_wire_form", "is_a_refusal_of_the_adapter": True,
                             "number_of_times_the_one_id_identity_signer_was_asked": 0, "messages_given_to_the_message_signer_hexadecimal": []}})
  return cases


def count_the_outcomes_by_the_kind_of_their_cases(cases: List[Dict[str, Any]]) -> Dict[str, int]:
  counts: Dict[str, int] = {}
  for one_case in cases:
    counts[one_case["kind"]] = counts.get(one_case["kind"], 0) + 1
  return counts


def create_a_presentation_in_python_with_a_digest_signer(digest_signer: Any, hardware_public_key: Any, challenge: str, engine: Any, member_position: int = 0) -> Dict[str, Any]:
  """The recipe function of the library, called the way an agent calls it, for member `member_position` of the world of this gate."""
  world = get_the_test_world_of_this_gate()
  return library_package.create_scoped_nickname_with_hardware_key_presentation(
    hardware_key_type_name=NAME_OF_THE_HARDWARE_KEY_TYPE, secret_scalar=world.secrets_by_position[member_position], hardware_public_key=hardware_public_key, hardware_signer=digest_signer,
    published_list_text=world.published_list_text, signed_root_record=world.signed_root_record, trusted_publisher_public_keys_hexadecimal=[world.publisher_public_key_hexadecimal],
    relying_party_origin=level_b_helpers.ORIGIN_OF_THE_RELYING_PARTY, nickname_period=level_b_helpers.NICKNAME_PERIOD_TEXT, challenge=challenge,
    minimum_list_size=level_b_helpers.SMALL_MINIMUM_LIST_SIZE_FOR_THE_SMALL_WORLD, maximum_root_age_in_seconds=level_b_helpers.MAXIMUM_ROOT_AGE_IN_SECONDS_OF_THE_GATES,
    now_unix_seconds=level_b_helpers.WORLD_CLOCK_UNIX_SECONDS, groth16_proof_generation_engine=engine)


def make_a_creation_case_for_the_javascript_driver(name: str, chain_text: str, message_signer_spec: Dict[str, Any], challenge: str, member_position: int = 0) -> Dict[str, Any]:
  world = get_the_test_world_of_this_gate()
  return {
    "name": name, "hardware_key_type_name": NAME_OF_THE_HARDWARE_KEY_TYPE, "secret_scalar_decimal_text": str(world.secrets_by_position[member_position]),
    "certificate_chain_pem_texts_by_name": {"identity_certificate_chain": chain_text}, "message_signer": message_signer_spec, "published_list_text": world.published_list_text,
    "signed_root_record": world.signed_root_record, "trusted_publisher_public_keys_hexadecimal": [world.publisher_public_key_hexadecimal],
    "relying_party_origin": level_b_helpers.ORIGIN_OF_THE_RELYING_PARTY, "nickname_period": level_b_helpers.NICKNAME_PERIOD_TEXT, "challenge": challenge,
    "minimum_list_size": level_b_helpers.SMALL_MINIMUM_LIST_SIZE_FOR_THE_SMALL_WORLD, "maximum_root_age_in_seconds": level_b_helpers.MAXIMUM_ROOT_AGE_IN_SECONDS_OF_THE_GATES,
    "now_unix_seconds": level_b_helpers.WORLD_CLOCK_UNIX_SECONDS}


def create_a_presentation_in_javascript_through_the_adapter(case: Dict[str, Any], label: str) -> Dict[str, Any]:
  reply = level_b_helpers.run_the_javascript_one_id_identity_signer_driver({"command": "create_a_presentation_through_the_adapter", "case": case}, label)
  require(reply["command"] == "create_a_presentation_through_the_adapter", "the JavaScript driver answered another command")
  return reply["outcome"]


def check_2_the_digest_signer_of_one_challenge_in_both_languages(evidence: Dict[str, Any]) -> None:
  from airs_zero_knowledge_privacy_recipes.presentations.list_membership_presentations import PresentationCannotBeCreated  # noqa: PLC0415
  key_cases = make_the_cases_that_read_the_public_key_of_an_identity()
  digest_cases = make_the_cases_of_the_digest_signer()
  all_cases = key_cases + digest_cases
  require_that_both_languages_meet_every_expectation(all_cases, "c6_9_check_2_cases")
  # ---- the prover wired to the digest signer: a signer that fails is `hardware_signer_failed`, the proof is never started, and the text of the failure is never repeated
  rsa_identity = get_the_rsa_test_identity()
  public_key_reading = library_facing_module.read_the_level_b_public_key_of_the_one_id_identity_or_refuse({"identity_certificate_chain": rsa_identity.chain_text})
  challenge = make_a_challenge_wire_text("c6-9/the-prover-wired-to-the-digest-signer")
  message = work_out_the_message_octets_of_a_challenge(challenge)
  failing_message_signers = (
    ("a message signer that raises", {"kind": "throws", "error_text": "the stand-in device exploded"}, "exploded"),
    ("a device that signs with another key of the same type", {"kind": "software_key", "private_key_pem": write_a_private_key_as_pkcs8_pem_text(get_another_rsa_2048_private_key()), "scheme_to_report": "RS256"}, None))
  for description, message_signer_spec, text_that_must_not_be_repeated in failing_message_signers:
    messages_given: List[str] = []
    digest_signer = library_facing_module.make_a_level_b_digest_signer_for_one_challenge_that_asks_the_one_id_identity_signer(
      make_the_python_message_signer_of_one_case(message_signer_spec, messages_given), public_key_reading.hardware_public_key, challenge)
    engine = level_b_helpers.ProofEngineThatMustNeverBeCalled()
    try:
      create_a_presentation_in_python_with_a_digest_signer(digest_signer, public_key_reading.hardware_public_key, challenge, engine)
    except PresentationCannotBeCreated as refusal:
      require(refusal.reason_code == "hardware_signer_failed", f"python / {description}: the reason code is {refusal.reason_code!r}")
      require(text_that_must_not_be_repeated is None or text_that_must_not_be_repeated not in str(refusal), f"python / {description}: the text of the failure of the signer is repeated")
    else:
      raise AssertionError(f"python / {description}: a presentation was created")
    require(engine.number_of_calls == 0, f"python / {description}: the proof engine was reached")
    require(digest_signer.number_of_times_the_one_id_identity_signer_was_asked == 1 and messages_given == [message.hex()], f"python / {description}: the 1id signer was not asked once with the message")
    outcome = create_a_presentation_in_javascript_through_the_adapter(make_a_creation_case_for_the_javascript_driver(description, rsa_identity.chain_text, message_signer_spec, challenge), "c6_9_check_2_wired_prover")
    mismatches = list_the_mismatches_between_an_outcome_and_its_expectation(outcome, {
      "ok": False, "error_name": "PresentationCannotBeCreated", "reason_code": "hardware_signer_failed", "is_a_refusal_of_the_adapter": False, "number_of_times_the_one_id_identity_signer_was_asked": 1,
      "messages_given_to_the_message_signer_hexadecimal": [message.hex()]}, "outcome")
    require(not mismatches, f"javascript / {description}: {mismatches}")
    require(text_that_must_not_be_repeated is None or text_that_must_not_be_repeated not in outcome["message"], f"javascript / {description}: the text of the failure of the signer is repeated")
  # ---- the honest control: every check passes and the proof engine is reached (this engine refuses to prove, so no proof is made here; check 5 makes real proofs)
  messages_given = []
  honest_digest_signer = library_facing_module.make_a_level_b_digest_signer_for_one_challenge_that_asks_the_one_id_identity_signer(
    make_the_python_message_signer_of_one_case({"kind": "software_key", "private_key_pem": rsa_identity.private_key_pem_text, "scheme_to_report": "RS256"}, messages_given), public_key_reading.hardware_public_key, challenge)
  engine = level_b_helpers.ProofEngineThatMustNeverBeCalled()
  try:
    create_a_presentation_in_python_with_a_digest_signer(honest_digest_signer, public_key_reading.hardware_public_key, challenge, engine)
  except level_b_helpers.TheProofWasStartedAfterEveryCheckBeforeItPassed:
    pass
  else:
    raise AssertionError("the honest control did not reach the proof engine")
  require(engine.number_of_calls == 1 and honest_digest_signer.number_of_times_the_one_id_identity_signer_was_asked == 1 and messages_given == [message.hex()], "the honest control did not ask the 1id signer once and reach the engine once")
  evidence["check_2_digest_signer"] = {"number_of_cases_run_in_both_languages": len(all_cases), "cases_by_kind": count_the_outcomes_by_the_kind_of_their_cases(all_cases),
                                       "prover_wiring_cases_in_both_languages": [description for description, _, _ in failing_message_signers]}


# ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
# CHECK 3: THE SDK ROUTE with the real `oneid` Python package (and the two rules that the adapters copy from it, compared with the SDK in both languages)

EXPECTED_VERSION_OF_THE_ONE_ID_PYTHON_PACKAGE = "4.0.0"
EXAMPLE_YUBIKEY_SERIAL_NUMBER_OF_THE_TEST_DOUBLE = 12345678
EXAMPLE_TPM_HANDLE_TEXT_OF_THE_TEST_DOUBLE = "0x80FFFFFF"
TEXT_OF_AN_SDK_ERROR_THAT_MUST_NEVER_BE_REPEATED = "PIN 482915 was wrong for /home/someone/private_key.pem"
VALUES_OF_THE_HSM_KEY_REFERENCE_FOR_THE_RULE_TABLE = (None, "", "   ", "piv-9a", " piv-9a", "piv-", "secure-enclave", "secure-enclave ", "0x81010001", "transient", "PIV-9A")
VALUES_OF_THE_TRUST_TIER_FOR_THE_RULE_TABLE = (None, "", "declared", "portable", "enclave", "sovereign", "virtual", "a_tier_that_does_not_exist")
VALUES_OF_THE_KEY_ALGORITHM_FOR_THE_RULE_TABLE = (None, "tpm-ak", "ed25519", "rsa-2048")


def ask_the_one_id_sdk_for_its_credentials_directory(operating_system_name: str, environment_variables: Dict[str, str], home_directory: str) -> str:
  from oneid import credentials as one_id_sdk_credentials  # noqa: PLC0415
  with mock.patch("platform.system", return_value=operating_system_name), mock.patch.dict(os.environ, environment_variables, clear=True), mock.patch.object(Path, "home", return_value=Path(home_directory)):
    return str(one_id_sdk_credentials.get_credentials_directory())


def ask_the_one_id_sdk_for_the_local_signing_device_type(hsm_key_reference: Optional[str], trust_tier: Optional[str], key_algorithm: Optional[str], has_a_software_private_key: bool) -> Optional[str]:
  from oneid.credentials import StoredCredentials, local_signing_device_type_for_credentials  # noqa: PLC0415
  return local_signing_device_type_for_credentials(StoredCredentials(
    client_id="x", client_secret="x", token_endpoint="x", api_base_url="x", trust_tier=trust_tier, key_algorithm=key_algorithm,  # type: ignore[arg-type]
    private_key_pem="a private key" if has_a_software_private_key else None, hsm_key_reference=hsm_key_reference))


def make_the_cases_that_compare_the_two_rules_of_the_sdk_with_the_adapters() -> List[Dict[str, Any]]:
  """Both languages must give, for every row, what the REAL SDK gives (the SDK is asked here, so a change of the SDK's rule makes this check fail instead of letting the copy drift)."""
  cases: List[Dict[str, Any]] = []
  for operating_system_name in ("Linux", "Darwin", "Windows", "FreeBSD"):
    for description, environment_variables, home_directory in (
        ("no variables", {}, "/home/someone"), ("XDG_CONFIG_HOME", {"XDG_CONFIG_HOME": "/somewhere/config"}, "/home/someone"), ("XDG_CONFIG_HOME empty", {"XDG_CONFIG_HOME": ""}, "/home/someone"),
        ("APPDATA", {"APPDATA": "C:\\Users\\someone\\AppData\\Roaming"}, "/home/someone"), ("APPDATA empty", {"APPDATA": ""}, "/home/someone"),
        ("both", {"APPDATA": "C:\\Users\\someone\\AppData\\Roaming", "XDG_CONFIG_HOME": "/somewhere/config"}, "/home/someone")):
      cases.append({"name": f"credentials directory: {operating_system_name}, {description}", "kind": "find_the_credentials_directory", "operating_system_name": operating_system_name,
                    "environment_variables": environment_variables, "home_directory": home_directory,
                    "expect": {"ok": True, "directory_text": ask_the_one_id_sdk_for_its_credentials_directory(operating_system_name, environment_variables, home_directory)}})
  # The name of the operating system when the caller names none: each language asks its own runtime (Python `platform.system()`, Node `os.platform()`), and the two names for Windows differ ("Windows" and
  # "win32"), which the JavaScript adapter must map. This gate cannot run on Windows, so a case may PRETEND the runtime: Python patches `platform.system`, the JavaScript driver gives `process.platform` another
  # value for the length of the call. The first case pretends nothing (each language reports the name of this machine). Found by the mutation calibration of this gate: JavaScript defaults that were wrong survived.
  variables_of_the_cases_without_a_system_name = {"APPDATA": "C:\\Users\\someone\\AppData\\Roaming", "XDG_CONFIG_HOME": "/somewhere/config"}
  for description_of_the_runtime, system_name_for_the_oracle_of_the_sdk, name_that_python_reports, name_that_node_reports in (
      ("the runtime of this machine", platform.system(), None, None), ("a runtime that reports Windows", "Windows", "Windows", "win32"), ("a runtime that reports macOS", "Darwin", "Darwin", "darwin")):
    cases.append({"name": f"credentials directory: no operating system named, {description_of_the_runtime}, both variables", "kind": "find_the_credentials_directory",
                  "environment_variables": variables_of_the_cases_without_a_system_name, "home_directory": "/home/someone", "pretend_that_platform_system_of_python_returns": name_that_python_reports,
                  "pretend_that_process_platform_of_node_is": name_that_node_reports,
                  "expect": {"ok": True, "directory_text": ask_the_one_id_sdk_for_its_credentials_directory(system_name_for_the_oracle_of_the_sdk, variables_of_the_cases_without_a_system_name, "/home/someone")}})
  for hsm_key_reference in VALUES_OF_THE_HSM_KEY_REFERENCE_FOR_THE_RULE_TABLE:
    for trust_tier in VALUES_OF_THE_TRUST_TIER_FOR_THE_RULE_TABLE:
      for key_algorithm in VALUES_OF_THE_KEY_ALGORITHM_FOR_THE_RULE_TABLE:
        for has_a_software_private_key in (False, True):
          cases.append({"name": f"device type: reference {hsm_key_reference!r}, tier {trust_tier!r}, algorithm {key_algorithm!r}, software key {has_a_software_private_key}", "kind": "decide_the_device_type",
                        "hsm_key_reference": hsm_key_reference, "trust_tier": trust_tier, "key_algorithm": key_algorithm, "has_a_software_private_key": has_a_software_private_key,
                        "expect": {"ok": True, "device_type": ask_the_one_id_sdk_for_the_local_signing_device_type(hsm_key_reference, trust_tier, key_algorithm, has_a_software_private_key)}})
  return cases


def make_a_message_signature_answer_of_the_sdk(signature_octets: bytes, algorithm_text: str, public_members: Dict[str, Any]) -> Dict[str, Any]:
  answer = {"signature_b64": base64.b64encode(signature_octets).decode("ascii"), "algorithm": algorithm_text, "a_member_that_must_not_be_kept": MARKER_OF_A_SECRET_PIN_TYPED_HERE}
  answer.update(public_members)
  return answer


def call_the_sdk_route_and_return_the_refusal(message_octets: Any, signing_device_type: Optional[str] = None, piv_serial_number: Optional[int] = None) -> Any:
  try:
    device_facing_module.sign_a_message_with_the_one_id_identity_key_through_the_sdk(message_octets, signing_device_type, piv_serial_number)
  except device_facing_module.OneIdIdentitySignerRefused as refusal:
    return refusal
  raise AssertionError("the SDK route did not refuse")


def check_3_the_sdk_route_with_the_real_one_id_package(evidence: Dict[str, Any]) -> None:
  import importlib.metadata  # noqa: PLC0415
  import oneid  # noqa: PLC0415,F401
  from oneid import exceptions as sdk_exceptions, helper as sdk_helper, keys as sdk_keys, signing_purpose as sdk_signing_purpose  # noqa: PLC0415
  installed_version = importlib.metadata.version("oneid")
  require(installed_version == EXPECTED_VERSION_OF_THE_ONE_ID_PYTHON_PACKAGE, f"the `oneid` package is version {installed_version}; the adapters were checked against {EXPECTED_VERSION_OF_THE_ONE_ID_PYTHON_PACKAGE} (requirements-dev.txt pins it)")
  challenge = make_a_challenge_wire_text("c6-9/the-sdk-route")
  message = work_out_the_message_octets_of_a_challenge(challenge)
  digest = work_out_the_digest_of_a_challenge_with_hashlib(challenge)
  evidence_of_the_check: Dict[str, Any] = {"one_id_package_version": installed_version}
  # ---- (a) software identities through the one-call function: the SDK's own signing function is called once, with the message that this gate works out
  evidence_of_the_software_identities = {}
  for identity in (get_the_rsa_test_identity(), get_the_p256_test_identity()):
    config_home = make_a_fresh_scratch_subdirectory(f"sdk_{identity.name}")
    credentials_directory = save_a_credentials_file_with_the_one_id_sdk(
      config_home, trust_tier="declared", key_algorithm="rsa-2048" if identity.name == "rsa" else "p256", private_key_pem=identity.private_key_pem_text, identity_certificate_chain_pem=identity.chain_text)
    calls_of_the_sdk_signing_function: List[Dict[str, Any]] = []
    original_signing_function = sdk_keys.sign_challenge_with_private_key

    def counting_wrapper_of_the_sdk_signing_function(private_key_pem: Any, challenge_bytes: bytes, _original=original_signing_function, _calls=calls_of_the_sdk_signing_function, _pem=identity.private_key_pem_text) -> bytes:
      _calls.append({"the_private_key_is_the_one_of_the_identity": private_key_pem == _pem, "challenge_hexadecimal": bytes(challenge_bytes).hex()})
      return _original(private_key_pem, challenge_bytes)

    with environment_variable_set_for_a_while("XDG_CONFIG_HOME", str(config_home)), mock.patch.object(sdk_keys, "sign_challenge_with_private_key", counting_wrapper_of_the_sdk_signing_function):
      hardware_key_arguments = library_facing_module.make_the_hardware_key_arguments_of_a_level_b_presentation_from_the_one_id_identity_of_this_machine(challenge, "sdk", credentials_directory=credentials_directory)
      require(calls_of_the_sdk_signing_function == [], "the SDK signed while the arguments were only being made")
      signature_octets = hardware_key_arguments.hardware_signer(digest)
    require(hardware_key_arguments.hardware_key_type_name == identity.hardware_key_type_name and hardware_key_arguments.agent_identity_urn == URN_OF_THE_TEST_IDENTITY_OF_THIS_GATE,
            f"{identity.name}: the arguments name {hardware_key_arguments.hardware_key_type_name} and {hardware_key_arguments.agent_identity_urn}")
    require(calls_of_the_sdk_signing_function == [{"the_private_key_is_the_one_of_the_identity": True, "challenge_hexadecimal": message.hex()}],
            f"{identity.name}: the SDK signing function was called as {calls_of_the_sdk_signing_function}")
    verdict_of_the_gate = expect_a_signature_that_the_gate_verifies_for_a_message(identity.private_key, message)
    require(verdict_of_the_gate.test(bytes(signature_octets).hex()), f"{identity.name}: the signature of the SDK route is not valid for the message (by the gate's own oracle)")
    record = hardware_key_arguments.hardware_signer.record_of_the_signature_that_was_returned
    require(record.route_name == "sdk" and record.local_signing_device_type == "software" and record.signature_scheme_short_name_or_none_when_not_reported is None and record.public_facts_reported_by_the_signer == {},
            f"{identity.name}: the record of the signature is {record}")
    evidence_of_the_software_identities[identity.name] = {"signature_octet_count": len(signature_octets), "sdk_signing_function_calls": len(calls_of_the_sdk_signing_function)}
  evidence_of_the_check["software_identities_through_the_sdk"] = evidence_of_the_software_identities
  # ---- (b) the SDK's purpose guard: a Level B message passes, a message that begins with the reserved label is refused by the SDK and nothing is signed
  rsa_identity = get_the_rsa_test_identity()
  reserved_message = RESERVED_MODE_1_LABEL_TYPED_HERE + bytes(range(1, 73))
  require(sdk_signing_purpose.enforce_signing_purpose_separation_before_signing_with_a_proof_key(message, "generic") is None, "the SDK's purpose guard refuses the Level B message")
  try:
    sdk_signing_purpose.enforce_signing_purpose_separation_before_signing_with_a_proof_key(reserved_message, "generic")
  except sdk_exceptions.SigningPurposeSeparationError:
    pass
  else:
    raise AssertionError("the SDK's purpose guard accepts a message that begins with the reserved Mode 1 label")
  software_config_home = make_a_fresh_scratch_subdirectory("sdk_purpose_guard")
  save_a_credentials_file_with_the_one_id_sdk(software_config_home, trust_tier="declared", key_algorithm="rsa-2048", private_key_pem=rsa_identity.private_key_pem_text, identity_certificate_chain_pem=rsa_identity.chain_text)
  with environment_variable_set_for_a_while("XDG_CONFIG_HOME", str(software_config_home)):
    refusal_of_the_reserved_message = call_the_sdk_route_and_return_the_refusal(reserved_message)
    require(refusal_of_the_reserved_message.reason_code == "signer_refused_the_message_because_of_the_signing_purpose", f"the reserved message gave {refusal_of_the_reserved_message.reason_code}")
    with mock.patch.object(sdk_keys, "sign_challenge_with_private_key", side_effect=AssertionError("the SDK signing function was called")) as the_signing_function_that_must_not_be_called:
      for refusal_name, bad_message, expected_reason in (
          ("a text", "a text", "message_is_not_a_bytes_value"), ("a bytearray", bytearray(message), "message_is_not_a_bytes_value"), ("no octets", b"", "message_size_is_not_accepted"),
          ("1025 octets", b"\x01" * 1025, "message_size_is_not_accepted")):
        refusal = call_the_sdk_route_and_return_the_refusal(bad_message)
        require(refusal.reason_code == expected_reason, f"{refusal_name}: the reason code is {refusal.reason_code}")
      refusal = call_the_sdk_route_and_return_the_refusal(message, "a device that does not exist")
      require(refusal.reason_code == "signing_device_type_is_unknown", f"an unknown device type gave {refusal.reason_code}")
      require(the_signing_function_that_must_not_be_called.call_count == 0, "the SDK signing function was called for a request that must be refused first")
  # ---- (c) the SDK is not importable
  with environment_variable_set_for_a_while("XDG_CONFIG_HOME", str(software_config_home)), mock.patch.dict(sys.modules, {"oneid": None, "oneid.credentials": None, "oneid.helper": None, "oneid.keys": None}):
    refusal_without_the_package = call_the_sdk_route_and_return_the_refusal(message)
  require(refusal_without_the_package.reason_code == "the_one_id_python_package_is_not_installed", f"without the package the reason code is {refusal_without_the_package.reason_code}")
  # ---- (c2) the SDK reads only ITS OWN credentials directory: the SDK route refuses another one before anything is asked of the SDK, and takes the SDK's own directory in another spelling
  directory_that_is_not_the_one_of_the_sdk = make_a_fresh_scratch_subdirectory("sdk_another_credentials_directory") / "oneid"
  with environment_variable_set_for_a_while("XDG_CONFIG_HOME", str(software_config_home)), mock.patch.object(
      sdk_keys, "sign_challenge_with_private_key", side_effect=AssertionError("the SDK signing function was called")) as the_signing_function_that_must_not_be_called_for_another_directory:
    try:
      library_facing_module.make_the_hardware_key_arguments_of_a_level_b_presentation_from_the_one_id_identity_of_this_machine(challenge, "sdk", credentials_directory=directory_that_is_not_the_one_of_the_sdk)
    except device_facing_module.OneIdIdentitySignerRefused as refusal_of_another_directory:
      require(refusal_of_another_directory.reason_code == "credentials_directory_is_not_the_one_that_the_sdk_uses", f"another credentials directory gave the reason code {refusal_of_another_directory.reason_code}")
    else:
      raise AssertionError("the SDK route accepted a credentials directory that is not the one of the SDK")
    require(the_signing_function_that_must_not_be_called_for_another_directory.call_count == 0, "the SDK signing function was called for another credentials directory")
    arguments_with_the_directory_in_another_spelling = library_facing_module.make_the_hardware_key_arguments_of_a_level_b_presentation_from_the_one_id_identity_of_this_machine(
      challenge, "sdk", credentials_directory=str(software_config_home / "oneid") + "/")
    require(arguments_with_the_directory_in_another_spelling.agent_identity_urn == URN_OF_THE_TEST_IDENTITY_OF_THIS_GATE, "the SDK's own directory in another spelling was not accepted")
  # ---- (d) the SDK functions that talk to the devices are called with the expected arguments, and each class of SDK error becomes a reason code whose text never repeats the SDK's text
  message_as_base64_text = base64.b64encode(message).decode("ascii")
  evidence_of_the_devices: Dict[str, Any] = {}
  for device_name, hsm_key_reference, function_name, algorithm_text, public_members, expected_scheme, expected_arguments, expected_keyword_arguments, serial_number_to_ask_for in (
      ("tpm", "transient", "sign_challenge_with_tpm", "RSASSA-SHA256", {"ak_handle": EXAMPLE_TPM_HANDLE_TEXT_OF_THE_TEST_DOUBLE}, "RS256", (message_as_base64_text, "transient"), {}, None),
      ("piv", "piv-9a", "sign_challenge_with_piv", "ECDSA-SHA256", {"serial_number": EXAMPLE_YUBIKEY_SERIAL_NUMBER_OF_THE_TEST_DOUBLE}, "ES256", (message_as_base64_text,), {"piv_serial_number": 12345678}, 12345678),
      ("piv without a serial number", "piv-9a", "sign_challenge_with_piv", "ECDSA-SHA256", {"serial_number": EXAMPLE_YUBIKEY_SERIAL_NUMBER_OF_THE_TEST_DOUBLE}, "ES256", (message_as_base64_text,), {"piv_serial_number": None}, None),
      ("enclave", "secure-enclave", "sign_challenge_with_enclave", "ECDSA-SHA256", {}, "ES256", (message_as_base64_text,), {}, None)):
    config_home = make_a_fresh_scratch_subdirectory(f"sdk_device_{device_name.replace(' ', '_')}")
    save_a_credentials_file_with_the_one_id_sdk(config_home, trust_tier="sovereign", key_algorithm="tpm-ak", hsm_key_reference=hsm_key_reference, identity_certificate_chain_pem=rsa_identity.chain_text)
    calls_of_the_device_function: List[Tuple[Tuple[Any, ...], Dict[str, Any]]] = []

    def answer_like_the_sdk_function_of_a_device(*positional_arguments: Any, _calls=calls_of_the_device_function, _algorithm=algorithm_text, _members=public_members, **keyword_arguments: Any) -> Dict[str, Any]:
      _calls.append((positional_arguments, keyword_arguments))
      return make_a_message_signature_answer_of_the_sdk(b"\x05" * 64, _algorithm, _members)

    with environment_variable_set_for_a_while("XDG_CONFIG_HOME", str(config_home)), mock.patch.object(sdk_helper, function_name, answer_like_the_sdk_function_of_a_device):
      message_signature = device_facing_module.sign_a_message_with_the_one_id_identity_key_through_the_sdk(message, None, serial_number_to_ask_for)
    require(calls_of_the_device_function == [(expected_arguments, expected_keyword_arguments)], f"{device_name}: the SDK function {function_name} was called as {calls_of_the_device_function}")
    require(message_signature.signature_scheme_short_name_or_none_when_not_reported == expected_scheme and message_signature.route_name == "sdk"
            and message_signature.local_signing_device_type == ("piv" if device_name.startswith("piv") else device_name) and message_signature.public_facts_reported_by_the_signer == public_members
            and message_signature.signature_octets == b"\x05" * 64, f"{device_name}: the message signature is {message_signature}")
    require(MARKER_OF_A_SECRET_PIN_TYPED_HERE not in repr(message_signature), f"{device_name}: a member of the SDK answer that is not public was kept")
    evidence_of_the_devices[device_name] = {"sdk_function": function_name, "arguments_that_the_sdk_function_received": [list(expected_arguments), expected_keyword_arguments]}
  evidence_of_the_check["devices_through_the_sdk_functions"] = evidence_of_the_devices
  tpm_config_home = make_a_fresh_scratch_subdirectory("sdk_tpm_errors")
  save_a_credentials_file_with_the_one_id_sdk(tpm_config_home, trust_tier="sovereign", key_algorithm="tpm-ak", hsm_key_reference="transient", identity_certificate_chain_pem=rsa_identity.chain_text)
  evidence_of_the_error_mapping: Dict[str, str] = {}

  # Errors that are SUBCLASSES of the SDK's classes (the adapter maps by the names in the whole lineage of the raised class, so that an SDK that derives errors of its own still gets the right reason code;
  # found by the mutation calibration of this gate: a lookup of the raised class's own name only passed every case, because every case raised the SDK's class itself)
  class SubclassOfTheSigningPurposeSeparationErrorMadeByThisGate(sdk_exceptions.SigningPurposeSeparationError):
    pass

  class SubclassOfTheNotEnrolledErrorMadeByThisGate(sdk_exceptions.NotEnrolledError):
    pass

  class SubclassOfTheNoHSMErrorMadeByThisGate(sdk_exceptions.NoHSMError):
    pass

  class SubclassOfTheBinaryNotFoundErrorMadeByThisGate(sdk_exceptions.BinaryNotFoundError):
    pass

  class SubclassOfTheHSMAccessErrorMadeByThisGate(sdk_exceptions.HSMAccessError):
    pass

  for error_to_raise, expected_reason_code in (
      (SubclassOfTheSigningPurposeSeparationErrorMadeByThisGate(TEXT_OF_AN_SDK_ERROR_THAT_MUST_NEVER_BE_REPEATED), "signer_refused_the_message_because_of_the_signing_purpose"),
      (SubclassOfTheNotEnrolledErrorMadeByThisGate(TEXT_OF_AN_SDK_ERROR_THAT_MUST_NEVER_BE_REPEATED), "identity_is_not_enrolled_on_this_machine"),
      (SubclassOfTheNoHSMErrorMadeByThisGate(TEXT_OF_AN_SDK_ERROR_THAT_MUST_NEVER_BE_REPEATED), "no_hardware_security_module_was_found_by_the_signer"),
      (SubclassOfTheBinaryNotFoundErrorMadeByThisGate(TEXT_OF_AN_SDK_ERROR_THAT_MUST_NEVER_BE_REPEATED), "helper_binary_is_not_available"),
      (SubclassOfTheHSMAccessErrorMadeByThisGate(TEXT_OF_AN_SDK_ERROR_THAT_MUST_NEVER_BE_REPEATED), "the_local_signing_device_failed"),
      (sdk_exceptions.SigningPurposeSeparationError(TEXT_OF_AN_SDK_ERROR_THAT_MUST_NEVER_BE_REPEATED), "signer_refused_the_message_because_of_the_signing_purpose"),
      (sdk_exceptions.NotEnrolledError(TEXT_OF_AN_SDK_ERROR_THAT_MUST_NEVER_BE_REPEATED), "identity_is_not_enrolled_on_this_machine"),
      (sdk_exceptions.NoHSMError(TEXT_OF_AN_SDK_ERROR_THAT_MUST_NEVER_BE_REPEATED), "no_hardware_security_module_was_found_by_the_signer"),
      (sdk_exceptions.TPMSetupRequiredError(TEXT_OF_AN_SDK_ERROR_THAT_MUST_NEVER_BE_REPEATED), "no_hardware_security_module_was_found_by_the_signer"),
      (sdk_exceptions.BinaryNotFoundError(TEXT_OF_AN_SDK_ERROR_THAT_MUST_NEVER_BE_REPEATED), "helper_binary_is_not_available"),
      (sdk_exceptions.HSMAccessError(TEXT_OF_AN_SDK_ERROR_THAT_MUST_NEVER_BE_REPEATED), "the_local_signing_device_failed"),
      (sdk_exceptions.UACDeniedError(TEXT_OF_AN_SDK_ERROR_THAT_MUST_NEVER_BE_REPEATED), "the_local_signing_device_failed"),
      (sdk_exceptions.OneIDError(TEXT_OF_AN_SDK_ERROR_THAT_MUST_NEVER_BE_REPEATED), "the_one_id_sdk_failed"),
      (sdk_exceptions.AuthenticationError(TEXT_OF_AN_SDK_ERROR_THAT_MUST_NEVER_BE_REPEATED), "the_one_id_sdk_failed"),
      (RuntimeError(TEXT_OF_AN_SDK_ERROR_THAT_MUST_NEVER_BE_REPEATED), "the_one_id_sdk_failed"),
      (KeyError(TEXT_OF_AN_SDK_ERROR_THAT_MUST_NEVER_BE_REPEATED), "the_one_id_sdk_failed")):
    def raise_the_error(*positional_arguments: Any, _error=error_to_raise, **keyword_arguments: Any) -> Any:
      raise _error

    with environment_variable_set_for_a_while("XDG_CONFIG_HOME", str(tpm_config_home)), mock.patch.object(sdk_helper, "sign_challenge_with_tpm", raise_the_error):
      refusal = call_the_sdk_route_and_return_the_refusal(message)
    require(refusal.reason_code == expected_reason_code, f"{type(error_to_raise).__name__} gave the reason code {refusal.reason_code}, expected {expected_reason_code}")
    require(TEXT_OF_AN_SDK_ERROR_THAT_MUST_NEVER_BE_REPEATED not in str(refusal) and TEXT_OF_AN_SDK_ERROR_THAT_MUST_NEVER_BE_REPEATED not in refusal.safe_message
            and "private_key.pem" not in str(refusal), f"{type(error_to_raise).__name__}: the text of the SDK error is repeated in {str(refusal)!r}")
    evidence_of_the_error_mapping[type(error_to_raise).__name__] = refusal.reason_code
  evidence_of_the_check["sdk_error_classes_and_the_reason_codes_that_they_gave"] = evidence_of_the_error_mapping
  # ---- (d2) an SDK function that answers with something that is not a JSON object, or with an object that has no signature (the reader of the answer is shared with the helper route, but its first guard can be
  # reached from the SDK route only by an SDK function that does not answer with an object), and the device type and the serial number that the library's one-call route passes on to the SDK function
  for description_of_the_answer, answer_to_give, expected_reason_code_of_the_answer in (
      ("a list", ["not", "an", "object"], "signer_answer_is_not_a_json_object"), ("an object without a signature", {"algorithm": "RSASSA-SHA256"}, "signer_answer_has_no_signature")):
    with environment_variable_set_for_a_while("XDG_CONFIG_HOME", str(tpm_config_home)), mock.patch.object(sdk_helper, "sign_challenge_with_tpm", return_value=answer_to_give):
      refusal = call_the_sdk_route_and_return_the_refusal(message)
    require(refusal.reason_code == expected_reason_code_of_the_answer, f"the SDK function answered with {description_of_the_answer}: the reason code is {refusal.reason_code}")
  p256_identity_of_the_piv_case = get_the_p256_test_identity()
  piv_config_home = make_a_fresh_scratch_subdirectory("sdk_piv_through_the_arguments_of_the_library")
  save_a_credentials_file_with_the_one_id_sdk(piv_config_home, trust_tier="portable", key_algorithm="p256", hsm_key_reference="piv-9a", identity_certificate_chain_pem=p256_identity_of_the_piv_case.chain_text)
  calls_of_the_piv_function: List[Tuple[Tuple[Any, ...], Dict[str, Any]]] = []

  def answer_like_the_piv_function_with_a_signature_of_the_identity_key(*positional_arguments: Any, **keyword_arguments: Any) -> Dict[str, Any]:
    calls_of_the_piv_function.append((positional_arguments, keyword_arguments))
    return make_a_message_signature_answer_of_the_sdk(p256_identity_of_the_piv_case.private_key.sign(message, ec.ECDSA(hashes.SHA256())), "ECDSA-SHA256", {"serial_number": EXAMPLE_YUBIKEY_SERIAL_NUMBER_OF_THE_TEST_DOUBLE})

  with environment_variable_set_for_a_while("XDG_CONFIG_HOME", str(piv_config_home)), mock.patch.object(sdk_helper, "sign_challenge_with_piv", answer_like_the_piv_function_with_a_signature_of_the_identity_key):
    arguments_of_the_piv_presentation = library_facing_module.make_the_hardware_key_arguments_of_a_level_b_presentation_from_the_one_id_identity_of_this_machine(
      challenge, "sdk", signing_device_type="piv", piv_serial_number=EXAMPLE_YUBIKEY_SERIAL_NUMBER_OF_THE_TEST_DOUBLE)
    arguments_of_the_piv_presentation.hardware_signer(digest)
  require(calls_of_the_piv_function == [((message_as_base64_text,), {"piv_serial_number": EXAMPLE_YUBIKEY_SERIAL_NUMBER_OF_THE_TEST_DOUBLE})],
          f"the library's route to the SDK did not pass the device type and the serial number on: {calls_of_the_piv_function}")
  not_enrolled_config_home = make_a_fresh_scratch_subdirectory("sdk_not_enrolled")
  with environment_variable_set_for_a_while("XDG_CONFIG_HOME", str(not_enrolled_config_home)):
    require(call_the_sdk_route_and_return_the_refusal(message).reason_code == "identity_is_not_enrolled_on_this_machine", "an identity that is not enrolled gave another reason code")
  no_key_config_home = make_a_fresh_scratch_subdirectory("sdk_no_signing_key")
  save_a_credentials_file_with_the_one_id_sdk(no_key_config_home, trust_tier="declared", key_algorithm="ed25519", identity_certificate_chain_pem=rsa_identity.chain_text)
  with environment_variable_set_for_a_while("XDG_CONFIG_HOME", str(no_key_config_home)):
    require(call_the_sdk_route_and_return_the_refusal(message).reason_code == "identity_has_no_signing_key_on_this_machine", "an identity with no key and no device gave another reason code")
  # ---- (d3) the device type that the caller NAMES decides over what the credentials say (TPM credentials, the caller names the YubiKey: the YubiKey function is called and the TPM function is not), and a
  # named "software" does not conjure a key that the credentials do not hold (TPM credentials hold no private key)
  with environment_variable_set_for_a_while("XDG_CONFIG_HOME", str(tpm_config_home)):
    with mock.patch.object(sdk_helper, "sign_challenge_with_piv", return_value=make_a_message_signature_answer_of_the_sdk(b"\x08" * 64, "ECDSA-SHA256", {})) as piv_function_that_the_caller_named:
      with mock.patch.object(sdk_helper, "sign_challenge_with_tpm", side_effect=AssertionError("the TPM function was called although the caller named the YubiKey")):
        message_signature_of_the_named_device = device_facing_module.sign_a_message_with_the_one_id_identity_key_through_the_sdk(message, "piv", None)
  require(piv_function_that_the_caller_named.call_count == 1 and message_signature_of_the_named_device.local_signing_device_type == "piv" and message_signature_of_the_named_device.signature_octets == b"\x08" * 64,
          f"a caller that named the YubiKey with TPM credentials: the YubiKey function was called {piv_function_that_the_caller_named.call_count} times and the signature is {message_signature_of_the_named_device}")
  with environment_variable_set_for_a_while("XDG_CONFIG_HOME", str(tpm_config_home)):
    refusal_of_a_named_software_key_that_the_credentials_do_not_hold = call_the_sdk_route_and_return_the_refusal(message, "software")
  require(refusal_of_a_named_software_key_that_the_credentials_do_not_hold.reason_code == "identity_has_no_signing_key_on_this_machine",
          f"a caller that named a software key although the credentials hold none: the reason code is {refusal_of_a_named_software_key_that_the_credentials_do_not_hold.reason_code}")
  # ---- (e) the two rules that the adapters copy from the SDK are the SDK's, in both languages
  rule_cases = make_the_cases_that_compare_the_two_rules_of_the_sdk_with_the_adapters()
  require_that_both_languages_meet_every_expectation(rule_cases, "c6_9_check_3_rules")
  evidence_of_the_check["rule_cases_compared_with_the_sdk_in_both_languages"] = count_the_outcomes_by_the_kind_of_their_cases(rule_cases)
  evidence["check_3_sdk_route"] = evidence_of_the_check


# ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
# CHECK 4: THE HELPER ROUTE against the test double of the helper (the same cases in both languages), the command lines compared with those of the REAL SDK, the flag that hides the console window

NAME_OF_A_HELPER_FILE_THAT_DOES_NOT_EXIST = "/nonexistent-directory-of-gate-c6-9/oneid-enroll-linux-amd64"
SECONDS_AFTER_WHICH_A_HANGING_HELPER_IS_GIVEN_UP_IN_THE_CASES = 1.5
EXAMPLE_PATH_OF_A_HELPER_FOR_COMMAND_LINES = "/path/of/the/helper/oneid-enroll-linux-amd64"
THE_ARGUMENT_THAT_THE_SDK_ADDS_FOR_A_PERSISTENT_TPM_KEY_AND_THE_HELPER_ROUTE_DOES_NOT_SEND = "--ak-handle"
EXAMPLE_PERSISTENT_TPM_KEY_HANDLE_TEXT = "0x81010001"


def make_the_expectation_of_a_refusal(reason_code: str, helper_error_code: Optional[str] = None) -> Dict[str, Any]:
  return {"ok": False, "is_a_refusal_of_the_adapter": True, "reason_code": reason_code, "helper_error_code": helper_error_code}


def make_the_expectation_of_exactly_these_public_facts(public_facts: Dict[str, Any]) -> AnyValueThat:
  return AnyValueThat(f"exactly {public_facts}", lambda value, _public_facts=public_facts: value == _public_facts)


def make_the_expectation_of_a_message_signature_of_the_helper_route(
    signature_expectation: Any, signature_scheme_short_name: Optional[str], algorithm_text: Optional[str], local_signing_device_type: str, public_facts: Dict[str, Any]) -> Dict[str, Any]:
  return {"ok": True, "signature_hexadecimal": signature_expectation, "signature_scheme_short_name": signature_scheme_short_name, "algorithm_text": algorithm_text, "route_name": "helper",
          "local_signing_device_type": local_signing_device_type, "public_facts": make_the_expectation_of_exactly_these_public_facts(public_facts)}


def make_the_arguments_that_an_adapter_must_send_to_the_helper(message_octets: bytes, helper_type_name: str, serial_number: Optional[int] = None) -> List[str]:
  """Typed here from the SDK's command line (`oneid-enroll sign --json --nonce <base64> [--type yubikey] [--serial N]`) plus the `--type` that the helper route always names."""
  arguments = ["sign", "--json", "--type", helper_type_name, "--nonce", base64.b64encode(message_octets).decode("ascii")]
  if serial_number is not None:
    arguments.extend(["--serial", str(serial_number)])
  return arguments


def make_the_cases_that_build_helper_command_lines() -> List[Dict[str, Any]]:
  message = work_out_the_message_octets_of_a_challenge(CHALLENGE_OF_THE_DIGEST_SIGNER_CASES)
  cases: List[Dict[str, Any]] = []

  def add_a_command_line_case(name: str, signing_device_type: str, expect: Dict[str, Any], serial_members: Optional[Dict[str, Any]] = None, message_octets: bytes = message) -> None:
    one_case: Dict[str, Any] = {"name": f"command line: {name}", "kind": "build_the_command_line", "helper_binary_path": EXAMPLE_PATH_OF_A_HELPER_FOR_COMMAND_LINES, "signing_device_type": signing_device_type,
                                "message_hexadecimal": message_octets.hex(), "expect": expect}
    one_case.update(serial_members or {})  # a member is ABSENT when no serial number is given (a JSON null is not the same as an absent member in the JavaScript adapter)
    cases.append(one_case)

  def command_line_of(helper_type_name: str, serial_number: Optional[int] = None, message_octets: bytes = message) -> Dict[str, Any]:
    return {"ok": True, "command_line": [EXAMPLE_PATH_OF_A_HELPER_FOR_COMMAND_LINES] + make_the_arguments_that_an_adapter_must_send_to_the_helper(message_octets, helper_type_name, serial_number)}

  add_a_command_line_case("tpm", "tpm", command_line_of("tpm"))
  add_a_command_line_case("piv", "piv", command_line_of("yubikey"))
  add_a_command_line_case("piv with a serial number", "piv", command_line_of("yubikey", 12345678), {"piv_serial_number": 12345678})
  add_a_command_line_case("piv with the serial number 1", "piv", command_line_of("yubikey", 1), {"piv_serial_number": 1})
  # a serial number that is a JSON null is the same as none (the Python twin reads a missing member as None; the JavaScript adapter must treat null like undefined and not refuse it as "not an integer")
  add_a_command_line_case("piv with a serial number that is a JSON null (the same as none)", "piv", command_line_of("yubikey"), {"piv_serial_number": None})
  add_a_command_line_case("tpm with a serial number that is a JSON null (the same as none)", "tpm", command_line_of("tpm"), {"piv_serial_number": None})
  refusal_of_the_serial_number = make_the_expectation_of_a_refusal("piv_serial_number_is_not_accepted")
  add_a_command_line_case("tpm with a serial number", "tpm", refusal_of_the_serial_number, {"piv_serial_number": 12345678})
  for serial_description, serial_value in (("zero", 0), ("negative", -5), ("not an integer", 1.5), ("a boolean", True), ("a text", "12345678")):
    add_a_command_line_case(f"piv with a serial number that is {serial_description}", "piv", refusal_of_the_serial_number, {"piv_serial_number": serial_value})
  for device_name in ("enclave", "software", "floppy", "", "constructor", "toString", "__proto__"):
    add_a_command_line_case(f"the device type {device_name!r}", device_name, make_the_expectation_of_a_refusal("signing_device_type_is_not_available_through_the_helper_route"))
  for size_description, size_message, size_expectation in (
      ("no octets", b"", make_the_expectation_of_a_refusal("message_size_is_not_accepted")), ("one octet", b"\x01", command_line_of("tpm", None, b"\x01")),
      ("1024 octets", b"\x02" * 1024, command_line_of("tpm", None, b"\x02" * 1024)), ("1025 octets", b"\x03" * 1025, make_the_expectation_of_a_refusal("message_size_is_not_accepted"))):
    add_a_command_line_case(f"a message of {size_description}", "tpm", size_expectation, None, size_message)
  # The Level B message of a challenge is 63 octets, so its base64 text has no padding and holds "+" or "/" only for some challenges. A defect that sends the url-safe form ("-" and "_") or leaves the padding
  # out is seen only by a message whose standard base64 text holds "+", "/" and "=". The oracle is pinned to the text that is typed here.
  message_whose_base64_text_holds_every_special_character = bytes([0xfb, 0xff, 0xbf, 0x01])
  require(base64.b64encode(message_whose_base64_text_holds_every_special_character).decode("ascii") == "+/+/AQ==", "the message of the base64 case is not the message whose standard base64 text is +/+/AQ==")
  add_a_command_line_case("a message whose base64 text holds the characters + and / and the padding =", "tpm", command_line_of("tpm", None, message_whose_base64_text_holds_every_special_character), None,
                          message_whose_base64_text_holds_every_special_character)
  # A text where octets are expected: the guard that refuses it is a separate piece of code in each language, and a case is the only way to reach it (the driver turns every other message into octets).
  add_a_command_line_case("a message that is a text and not octets", "tpm", make_the_expectation_of_a_refusal("message_is_not_a_bytes_value"), {"message_kind": "text"})
  return cases


def make_the_cases_that_start_the_test_double_of_the_helper() -> List[Dict[str, Any]]:
  """Every case with `expect_log_file_path` also says how often the double must have been started by EACH language (the double logs its arguments), and what it must have been given."""
  message = work_out_the_message_octets_of_a_challenge(CHALLENGE_OF_THE_DIGEST_SIGNER_CASES)
  rsa_identity, p256_identity = get_the_rsa_test_identity(), get_the_p256_test_identity()
  cases: List[Dict[str, Any]] = []

  def add_a_run_case(name: str, behavior_name: str, signing_device_type: str, expect: Dict[str, Any], key_identity: Optional[TestIdentityOfThisGate] = None, piv_serial_number: Optional[int] = None,
                     message_octets: bytes = message, pin_choice: Optional[str] = None, timeout_seconds: Optional[float] = None, number_of_runs_in_each_language: int = 1,
                     arguments_of_each_run: Optional[List[List[str]]] = None, helper_path_text: Optional[str] = None) -> None:
    wrapper_path, log_file_path = make_a_wrapper_of_the_test_double_of_the_helper(
      behavior_name, make_a_fresh_scratch_subdirectory("double"), None if key_identity is None else key_identity.private_key_pem_text)
    hash_of_the_wrapper = hashlib.sha256(wrapper_path.read_bytes()).hexdigest()
    one_case: Dict[str, Any] = {"name": name, "kind": "sign_through_the_helper", "helper_binary_path": str(wrapper_path) if helper_path_text is None else helper_path_text,
                                "signing_device_type": signing_device_type, "message_hexadecimal": message_octets.hex(), "expect": expect, "expect_log_file_path": str(log_file_path),
                                "expect_number_of_runs_in_each_language": number_of_runs_in_each_language}
    if piv_serial_number is not None:
      one_case["piv_serial_number"] = piv_serial_number
    if timeout_seconds is not None:
      one_case["timeout_seconds"] = timeout_seconds
    if pin_choice is not None:
      one_case["expected_helper_sha256_hexadecimal"] = {"right": hash_of_the_wrapper, "right in upper case": hash_of_the_wrapper.upper(), "wrong": hashlib.sha256(b"another file").hexdigest(), "an empty text": "", "null": None}[pin_choice]
    if arguments_of_each_run is not None:
      one_case["expect_arguments_of_each_run"] = arguments_of_each_run
    cases.append(one_case)

  honest_tpm = make_the_expectation_of_a_message_signature_of_the_helper_route(
    expect_a_signature_that_the_gate_verifies_for_a_message(rsa_identity.private_key, message), "RS256", "RSASSA-SHA256", "tpm", {"ak_handle": EXAMPLE_TPM_HANDLE_TEXT_OF_THE_TEST_DOUBLE})
  honest_piv = make_the_expectation_of_a_message_signature_of_the_helper_route(
    expect_a_signature_that_the_gate_verifies_for_a_message(p256_identity.private_key, message), "ES256", "ECDSA-SHA256", "piv", {"serial_number": EXAMPLE_YUBIKEY_SERIAL_NUMBER_OF_THE_TEST_DOUBLE})
  add_a_run_case("tpm: the RSA key signs", "sign_with_the_private_key", "tpm", honest_tpm, rsa_identity, arguments_of_each_run=[make_the_arguments_that_an_adapter_must_send_to_the_helper(message, "tpm")])
  add_a_run_case("piv: the P-256 key signs and a serial number is asked for", "sign_with_the_private_key", "piv", honest_piv, p256_identity, EXAMPLE_YUBIKEY_SERIAL_NUMBER_OF_THE_TEST_DOUBLE,
                 arguments_of_each_run=[make_the_arguments_that_an_adapter_must_send_to_the_helper(message, "yubikey", EXAMPLE_YUBIKEY_SERIAL_NUMBER_OF_THE_TEST_DOUBLE)])
  add_a_run_case("piv: the P-256 key signs and no serial number is asked for", "sign_with_the_private_key", "piv", make_the_expectation_of_a_message_signature_of_the_helper_route(
    honest_piv["signature_hexadecimal"], "ES256", "ECDSA-SHA256", "piv", {"serial_number": EXAMPLE_YUBIKEY_SERIAL_NUMBER_OF_THE_TEST_DOUBLE}), p256_identity,
                 arguments_of_each_run=[make_the_arguments_that_an_adapter_must_send_to_the_helper(message, "yubikey")])
  add_a_run_case("tpm: the helper signs with RSASSA-PSS (the adapter reports PS256; the digest signer refuses it elsewhere)", "sign_with_rsa_pss", "tpm", make_the_expectation_of_a_message_signature_of_the_helper_route(
    AnyValueThat("a hexadecimal text of 256 octets", lambda text: isinstance(text, str) and len(text) == 512), "PS256", "RSASSA-PSS-SHA256", "tpm", {"ak_handle": EXAMPLE_TPM_HANDLE_TEXT_OF_THE_TEST_DOUBLE}), rsa_identity)
  for error_code, reason_code in HELPER_ERROR_CODES_AND_THE_REASON_CODES_THAT_THE_ADAPTERS_MUST_GIVE:
    add_a_run_case(f"the helper reports the error code {error_code}", f"report_error_{error_code}", "tpm", make_the_expectation_of_a_refusal(reason_code, error_code))
  add_a_run_case("the helper reports an error code that has a character other than a letter, a digit or an underscore", "report_error_BAD-CODE", "tpm", make_the_expectation_of_a_refusal("helper_failed"))
  add_a_run_case("the helper reports an error code of 65 characters", f"report_error_{'A' * 65}", "tpm", make_the_expectation_of_a_refusal("helper_failed"))
  add_a_run_case("the helper reports an error code of 64 characters", f"report_error_{'A' * 64}", "tpm", make_the_expectation_of_a_refusal("helper_reported_an_error", "A" * 64))
  # error codes that are valid texts and are also names of members that every JavaScript object has: the table of the reason codes must be looked up by its own members only
  for name_of_a_member_of_every_javascript_object in ("constructor", "toString", "hasOwnProperty", "__proto__"):
    add_a_run_case(f"the helper reports the error code {name_of_a_member_of_every_javascript_object}, which is also a member name of every JavaScript object", f"report_error_{name_of_a_member_of_every_javascript_object}", "tpm",
                   make_the_expectation_of_a_refusal("helper_reported_an_error", name_of_a_member_of_every_javascript_object))
  # a helper that fails with text that must stay out of every refusal (a PIN, the name of a key file: on its standard output as the `error` member, and on its standard error): the refusal names the error CODE
  # and nothing else. Found by the mutation calibration: a refusal that repeated the output of the helper passed checks 1 to 5 and was seen only by the pin of check 6 (check 7 scans the same refusal, but
  # it runs after check 6, and the pin cannot say which behavior went wrong).
  add_a_run_case("the helper fails with an error text and a standard error that carry secret-looking text", "report_an_error_whose_text_and_standard_error_carry_secret_looking_text", "tpm", dict(
    make_the_expectation_of_a_refusal("the_hardware_security_module_could_not_be_used_by_the_signer", "HSM_ACCESS_ERROR"),
    message=AnyValueThat("a message that repeats nothing of what the helper printed", lambda message: isinstance(message, str) and "482915" not in message and "private_key.pem" not in message and "was wrong" not in message)))
  add_a_run_case("the helper ends with status 3 and no output", "exit_with_status_3_and_no_output", "tpm", make_the_expectation_of_a_refusal("helper_failed"))
  # a helper that printed a complete, valid answer and was then killed by a signal has no exit code in Node (and the status -9 in Python): the answer must not be believed (found by the mutation calibration of this
  # gate: a reader that refused only an exit code "greater than zero" survived every case until this one)
  add_a_run_case("the helper prints a valid looking answer and is then killed by a signal", "print_a_valid_looking_answer_and_then_be_killed_by_a_signal", "tpm", make_the_expectation_of_a_refusal("helper_failed"))
  add_a_run_case("the helper answers with text that is not JSON", "answer_with_text_that_is_not_json", "tpm", make_the_expectation_of_a_refusal("signer_answer_is_not_a_json_object"))
  add_a_run_case("the helper answers with a JSON list", "answer_with_a_json_list", "tpm", make_the_expectation_of_a_refusal("signer_answer_is_not_a_json_object"))
  add_a_run_case("the helper answers with an empty signature", "answer_with_an_empty_signature", "tpm", make_the_expectation_of_a_refusal("signer_answer_has_no_signature"))
  add_a_run_case("the helper answers with a signature that is not base64", "answer_with_a_signature_that_is_not_base64", "tpm", make_the_expectation_of_a_refusal("signer_signature_is_not_base64"))
  # The text of the case above has an incorrect length, so a reader that throws away the characters outside of the base64 alphabet refuses it too. This text is "AQEB", four characters that are not base64 and
  # "AQEB" again: a lax reader reads six octets from it; a strict reader refuses it.
  add_a_run_case("the helper answers with a signature that has stray characters around valid base64", "answer_with_a_signature_that_has_stray_characters_around_valid_base64", "tpm",
                 make_the_expectation_of_a_refusal("signer_signature_is_not_base64"))
  # Output of the helper that is neither text nor an object: octets that are not UTF-8 (the reader must read them as damaged text, not stop with an error that is not a refusal), and a failure whose output is
  # a JSON list (no error code can be read from it).
  add_a_run_case("the helper answers with octets that are not UTF-8 text", "answer_with_octets_that_are_not_utf8", "tpm", make_the_expectation_of_a_refusal("signer_answer_is_not_a_json_object"))
  add_a_run_case("the helper ends with status 1 and prints a JSON list", "exit_with_status_1_and_a_json_list", "tpm", make_the_expectation_of_a_refusal("helper_failed"))
  # A failure whose JSON object has an error code that must not be read: with a newline at its end (a pattern that ends with `$` in Python would accept it before the newline), that is not a text, that is empty,
  # or no error code at all (the object is printed by the double with exit status 1).
  for description_of_the_failure, failure_object in (
      ("an error code with a newline at its end", {"error": "x", "error_code": "NO_HSM_FOUND\n"}), ("an error code that is a number", {"error": "x", "error_code": 5}),
      ("an error code that is empty", {"error": "x", "error_code": ""}), ("no error code", {"error": "no code here"})):
    add_a_run_case(f"the helper ends with status 1 and prints an object with {description_of_the_failure}", "fail_with_the_json_text_in_hexadecimal_" + json.dumps(failure_object).encode("utf-8").hex(), "tpm",
                   make_the_expectation_of_a_refusal("helper_failed"))

  # The readers of the answer, in both languages, given every kind of member (the double prints any answer text that is given as hexadecimal): the signature members, the algorithm text and its limit of 64
  # characters, the public facts that are kept (a text of at most 64 characters, or an integer that is not a boolean) and the members that are dropped (a PIN, a client secret).
  def add_an_answer_case(name: str, answer: Dict[str, Any], expect: Dict[str, Any]) -> None:
    add_a_run_case(name, "answer_with_the_json_text_in_hexadecimal_" + json.dumps(answer).encode("utf-8").hex(), "tpm", expect)

  signature_text_of_64_octets_of_value_1 = base64.b64encode(b"\x01" * 64).decode("ascii")

  def expect_a_signature_of_64_octets(signature_scheme_short_name: Optional[str], algorithm_text: Optional[str], public_facts: Dict[str, Any]) -> Dict[str, Any]:
    return make_the_expectation_of_a_message_signature_of_the_helper_route("01" * 64, signature_scheme_short_name, algorithm_text, "tpm", public_facts)

  add_an_answer_case("an answer with every kind of member: only the public facts are kept", {
    "signature_b64": signature_text_of_64_octets_of_value_1, "algorithm": "RSASSA-SHA256", "ak_handle": "0x81000001", "serial_number": 12345678, "pin": MARKER_OF_A_SECRET_PIN_TYPED_HERE, "client_secret": "not-kept"},
                     expect_a_signature_of_64_octets("RS256", "RSASSA-SHA256", {"ak_handle": "0x81000001", "serial_number": 12345678}))
  add_an_answer_case("an algorithm text of 64 characters is kept", {"signature_b64": signature_text_of_64_octets_of_value_1, "algorithm": "A" * 64}, expect_a_signature_of_64_octets("A" * 64, "A" * 64, {}))
  add_an_answer_case("an algorithm text of 65 characters is not kept", {"signature_b64": signature_text_of_64_octets_of_value_1, "algorithm": "A" * 65}, expect_a_signature_of_64_octets(None, None, {}))
  add_an_answer_case("an algorithm that is not a text is not kept", {"signature_b64": signature_text_of_64_octets_of_value_1, "algorithm": 5}, expect_a_signature_of_64_octets(None, None, {}))
  # a list has a length like a text has (a guard that only looks at the length would keep it), and a list or an object is not a public fact (a key handle or a serial number is a text or an integer)
  add_an_answer_case("an algorithm that is a list with one text is not kept", {"signature_b64": signature_text_of_64_octets_of_value_1, "algorithm": ["RSASSA-SHA256"]}, expect_a_signature_of_64_octets(None, None, {}))
  add_an_answer_case("a key handle that is a list is not kept", {"signature_b64": signature_text_of_64_octets_of_value_1, "ak_handle": ["h"]}, expect_a_signature_of_64_octets(None, None, {}))
  add_an_answer_case("a serial number that is an object is not kept", {"signature_b64": signature_text_of_64_octets_of_value_1, "serial_number": {"number": 1}}, expect_a_signature_of_64_octets(None, None, {}))
  add_an_answer_case("an algorithm text that the adapters do not know is named by itself", {"signature_b64": signature_text_of_64_octets_of_value_1, "algorithm": "SOME-OTHER-SCHEME"},
                     expect_a_signature_of_64_octets("SOME-OTHER-SCHEME", "SOME-OTHER-SCHEME", {}))
  add_an_answer_case("an algorithm text that is the name of a member that every JavaScript object has is named by itself", {"signature_b64": signature_text_of_64_octets_of_value_1, "algorithm": "constructor"},
                     expect_a_signature_of_64_octets("constructor", "constructor", {}))
  # every text of the table that turns the helper's own algorithm text into a short name (found by the mutation calibration: the entries for the three JSON Web Algorithm names were never asked for, so a table
  # that had lost them, or that mapped one of them to another scheme, passed; RSASSA-SHA256, ECDSA-SHA256 and RSASSA-PSS-SHA256 are also asked for here with an answer that carries no other members)
  for algorithm_text_of_the_helper, short_name_of_the_scheme in (("RSASSA-SHA256", "RS256"), ("RS256", "RS256"), ("ECDSA-SHA256", "ES256"), ("ES256", "ES256"), ("PS256", "PS256"), ("RSASSA-PSS-SHA256", "PS256")):
    add_an_answer_case(f"the algorithm text {algorithm_text_of_the_helper} means the scheme {short_name_of_the_scheme}", {"signature_b64": signature_text_of_64_octets_of_value_1, "algorithm": algorithm_text_of_the_helper},
                       expect_a_signature_of_64_octets(short_name_of_the_scheme, algorithm_text_of_the_helper, {}))
  add_an_answer_case("a key handle of 64 characters is kept", {"signature_b64": signature_text_of_64_octets_of_value_1, "ak_handle": "h" * 64}, expect_a_signature_of_64_octets(None, None, {"ak_handle": "h" * 64}))
  add_an_answer_case("a key handle of 65 characters is not kept", {"signature_b64": signature_text_of_64_octets_of_value_1, "ak_handle": "h" * 65}, expect_a_signature_of_64_octets(None, None, {}))
  add_an_answer_case("a serial number that is a boolean is not kept", {"signature_b64": signature_text_of_64_octets_of_value_1, "serial_number": True}, expect_a_signature_of_64_octets(None, None, {}))
  add_an_answer_case("a serial number that is not an integer is not kept", {"signature_b64": signature_text_of_64_octets_of_value_1, "serial_number": 1.5}, expect_a_signature_of_64_octets(None, None, {}))
  add_an_answer_case("a serial number that is a text is kept", {"signature_b64": signature_text_of_64_octets_of_value_1, "serial_number": "12345678"},
                     expect_a_signature_of_64_octets(None, None, {"serial_number": "12345678"}))
  add_an_answer_case("an answer with a member named signature and none named signature_b64", {"signature": signature_text_of_64_octets_of_value_1, "algorithm": "RSASSA-SHA256"},
                     make_the_expectation_of_a_refusal("signer_answer_has_no_signature"))
  add_an_answer_case("an answer whose signature_b64 is not a text", {"signature_b64": 5, "algorithm": "RSASSA-SHA256"}, make_the_expectation_of_a_refusal("signer_answer_has_no_signature"))
  # base64 texts that are valid in another form of base64 only: the url-safe alphabet ("-" and "_"), and a text without its padding; the adapters read the standard form, strictly, in both languages
  add_an_answer_case("a signature text in the url-safe base64 alphabet", {"signature_b64": "-_-_AQEB", "algorithm": "RSASSA-SHA256"}, make_the_expectation_of_a_refusal("signer_signature_is_not_base64"))
  add_an_answer_case("a signature text whose base64 padding is missing", {"signature_b64": "AQEBAQ", "algorithm": "RSASSA-SHA256"}, make_the_expectation_of_a_refusal("signer_signature_is_not_base64"))
  # The size limit of a signature is 1024 octets (a signature of an RSA key of 8192 bits is 1024 octets): the largest is accepted at the level of the message signer (the digest signer refuses a signature that does
  # not verify, elsewhere), one more is refused; the two cases pin the limit from both sides.
  add_a_run_case("the helper answers with a signature of 1024 octets (the largest that the adapters accept)", "answer_with_a_signature_of_1024_octets", "tpm",
                 make_the_expectation_of_a_message_signature_of_the_helper_route("01" * 1024, "RS256", "RSASSA-SHA256", "tpm", {}))
  add_a_run_case("the helper answers with a signature of 1025 octets", "answer_with_a_signature_of_1025_octets", "tpm", make_the_expectation_of_a_refusal("signer_signature_size_is_not_accepted"))
  add_a_run_case("the helper does not answer within the time that is given", "hang_for_thirty_seconds", "tpm", make_the_expectation_of_a_refusal("helper_did_not_answer_in_time"),
                 timeout_seconds=SECONDS_AFTER_WHICH_A_HANGING_HELPER_IS_GIVEN_UP_IN_THE_CASES)
  add_a_run_case("a message that begins with the reserved Mode 1 label: the helper refuses and the adapters name the purpose", "sign_with_the_private_key", "tpm",
                 make_the_expectation_of_a_refusal("signer_refused_the_message_because_of_the_signing_purpose", "SIGNING_PURPOSE_SEPARATION"), rsa_identity, message_octets=RESERVED_MODE_1_LABEL_TYPED_HERE + bytes(range(1, 73)))
  for size_description, size_message in (("no octets", b""), ("1025 octets", b"\x03" * 1025)):
    add_a_run_case(f"a message of {size_description}: the adapters refuse and do not start the helper", "sign_with_the_private_key", "tpm", make_the_expectation_of_a_refusal("message_size_is_not_accepted"),
                   rsa_identity, message_octets=size_message, number_of_runs_in_each_language=0)
  add_a_run_case("a helper file that does not exist", "sign_with_the_private_key", "tpm", make_the_expectation_of_a_refusal("helper_binary_is_not_available"), rsa_identity, number_of_runs_in_each_language=0,
                 helper_path_text=NAME_OF_A_HELPER_FILE_THAT_DOES_NOT_EXIST)
  add_a_run_case("a helper path that is a directory", "sign_with_the_private_key", "tpm", make_the_expectation_of_a_refusal("helper_binary_is_not_available"), rsa_identity, number_of_runs_in_each_language=0,
                 helper_path_text=str(make_a_fresh_scratch_subdirectory("a_directory_instead_of_a_helper")))
  file_that_is_not_executable = make_a_fresh_scratch_subdirectory("a_file_that_is_not_executable") / "oneid-enroll-linux-amd64"
  file_that_is_not_executable.write_text("#!/bin/sh\nexit 0\n", encoding="ascii")
  file_that_is_not_executable.chmod(0o644)
  add_a_run_case("a helper file that is not executable", "sign_with_the_private_key", "tpm", make_the_expectation_of_a_refusal("helper_binary_is_not_available"), rsa_identity, number_of_runs_in_each_language=0,
                 helper_path_text=str(file_that_is_not_executable))
  # a file that may be executed but is not a program (no first line that names an interpreter, and not a binary): the system answers "exec format error", an OSError that is neither "missing" nor "permission
  # denied" (found by the mutation calibration: a Python route that let that error escape as it was passed every case)
  file_that_is_not_a_program = make_a_fresh_scratch_subdirectory("a_file_that_is_not_a_program") / "oneid-enroll-linux-amd64"
  file_that_is_not_a_program.write_text("this is text and not a program\n", encoding="ascii")
  file_that_is_not_a_program.chmod(0o755)
  # The two languages refuse it for DIFFERENT reasons, and that is a difference of the runtimes, not of the adapters (found by the first run of this case): Python starts the file with `execve` and gets the
  # error ENOEXEC (an OSError: `helper_binary_is_not_available`); Node starts it with `execvp`, which hands a file that the kernel cannot execute to /bin/sh, and the shell ends with the status 127 and no
  # error code (`helper_failed`). Both refuse and neither believes anything; the expectation of each language is its own.
  add_a_run_case("a helper file that may be executed but is not a program", "sign_with_the_private_key", "tpm", {"ok": False, "is_a_refusal_of_the_adapter": True}, rsa_identity, number_of_runs_in_each_language=0,
                 helper_path_text=str(file_that_is_not_a_program))
  cases[-1]["expect_in_python_only"] = {"reason_code": "helper_binary_is_not_available"}
  cases[-1]["expect_in_javascript_only"] = {"reason_code": "helper_failed"}
  add_a_run_case("the expected hash of the helper file is right", "sign_with_the_private_key", "tpm", honest_tpm, rsa_identity, pin_choice="right")
  add_a_run_case("the expected hash of the helper file is right and written in upper case", "sign_with_the_private_key", "tpm", honest_tpm, rsa_identity, pin_choice="right in upper case")
  # JSON null is how a caller says "no expected hash" (the JavaScript driver hands the null to the library as it is; found by the mutation calibration: a guard that only tested for `undefined` read a null as a hash)
  add_a_run_case("the expected hash of the helper file is null, which is no expected hash: the helper is started", "sign_with_the_private_key", "tpm", honest_tpm, rsa_identity, pin_choice="null")
  add_a_run_case("the expected hash of the helper file is wrong: the helper is not started", "sign_with_the_private_key", "tpm", make_the_expectation_of_a_refusal("helper_binary_hash_is_not_the_expected_one"), rsa_identity,
                 pin_choice="wrong", number_of_runs_in_each_language=0)
  # an expected hash that is an empty text is a hash that the file does not have (it is not the same as no expected hash: a guard that tests the truth of the text would let it pass)
  add_a_run_case("the expected hash of the helper file is an empty text: the helper is not started", "sign_with_the_private_key", "tpm", make_the_expectation_of_a_refusal("helper_binary_hash_is_not_the_expected_one"), rsa_identity,
                 pin_choice="an empty text", number_of_runs_in_each_language=0)
  add_a_run_case("an expected hash for a helper file that does not exist", "sign_with_the_private_key", "tpm", make_the_expectation_of_a_refusal("helper_binary_is_not_available"), rsa_identity,
                 pin_choice="wrong", number_of_runs_in_each_language=0, helper_path_text=NAME_OF_A_HELPER_FILE_THAT_DOES_NOT_EXIST)
  # The four numbers that bound what the adapters do, asked for as they are (found by the mutation calibration: a default timeout of ten minutes passed every case, because every case that needs a timeout names
  # its own). The helper may take two minutes to sign (a person may have to touch a key) and half a minute to report its version; a message and a signature have at most 1024 octets.
  # (the Python module holds the two times as floats, 120.0 and 30.0, and the JavaScript module as numbers, 120 and 30: the expectation is the number, not the type; a boolean is not a number here)
  def expect_the_number(number_that_the_limit_must_be: int) -> AnyValueThat:
    return AnyValueThat(f"the number {number_that_the_limit_must_be}", lambda value, _number=number_that_the_limit_must_be: not isinstance(value, bool) and isinstance(value, (int, float)) and value == _number)

  cases.append({"name": "the limits and the timeouts of the device-facing module", "kind": "read_the_limits_and_timeouts_of_the_device_facing_module", "expect": {"ok": True, "limits": {
    "seconds_that_the_helper_may_take_to_sign_one_message": expect_the_number(120), "seconds_that_the_helper_may_take_to_report_its_version": expect_the_number(30),
    "maximum_octets_of_a_message": expect_the_number(1024), "maximum_octets_of_a_signature": expect_the_number(1024)}}})
  wrapper_of_the_version_cases, _log_file_of_the_version_cases = make_a_wrapper_of_the_test_double_of_the_helper(
    "sign_with_the_private_key", make_a_fresh_scratch_subdirectory("double_for_the_version_report"), rsa_identity.private_key_pem_text)
  hash_of_the_wrapper_of_the_version_cases = hashlib.sha256(wrapper_of_the_version_cases.read_bytes()).hexdigest()
  cases.append({"name": "version report: the double answers and the hash of the helper file is added", "kind": "read_the_version_report", "helper_binary_path": str(wrapper_of_the_version_cases),
                "expect": {"ok": True, "report": AnyValueThat("the report of the test double with the SHA-256 of the helper file", lambda report, _hash=hash_of_the_wrapper_of_the_version_cases: report == {
                  "version": "3.0.0-test-double", "commit": "none", "build_date": "none", "sha256_hexadecimal_of_the_helper_file": _hash})}})
  cases.append({"name": "version report: a helper that does not exist", "kind": "read_the_version_report", "helper_binary_path": NAME_OF_A_HELPER_FILE_THAT_DOES_NOT_EXIST,
                "expect": make_the_expectation_of_a_refusal("helper_binary_is_not_available")})
  # The reader that both commands share must refuse an answer that is not a JSON object also for `version` (a list would otherwise be turned into a dictionary, or fail in a way that is not a refusal).
  wrapper_of_the_version_case_whose_answer_is_a_list, _log_file_of_the_version_case_whose_answer_is_a_list = make_a_wrapper_of_the_test_double_of_the_helper(
    "answer_to_the_version_command_with_a_json_list", make_a_fresh_scratch_subdirectory("double_for_the_version_report_that_is_a_list"), rsa_identity.private_key_pem_text)
  cases.append({"name": "version report: the helper answers with a JSON list and not with an object", "kind": "read_the_version_report", "helper_binary_path": str(wrapper_of_the_version_case_whose_answer_is_a_list),
                "expect": make_the_expectation_of_a_refusal("signer_answer_is_not_a_json_object")})
  return cases


NAME_OF_THE_CREDENTIALS_FILE_OF_THE_ONE_ID_SDK_TYPED_HERE = "credentials.json"
NAMES_OF_THE_FILES_OF_THE_ONE_ID_HELPER_THAT_ARE_NOT_THE_HELPER = ("oneid-enroll-linux-amd64.sha256", "README.txt")


def write_a_credentials_file_by_hand(directory: Path, file_text: str) -> Path:
  directory.mkdir(parents=True, exist_ok=True)
  (directory / NAME_OF_THE_CREDENTIALS_FILE_OF_THE_ONE_ID_SDK_TYPED_HERE).write_text(file_text, encoding="utf-8")
  return directory


def make_the_cases_that_read_public_facts_and_find_helpers() -> List[Dict[str, Any]]:
  rsa_identity, p256_identity = get_the_rsa_test_identity(), get_the_p256_test_identity()
  cases: List[Dict[str, Any]] = []

  def add_a_facts_case(name: str, credentials_directory: Path, expect: Dict[str, Any]) -> None:
    cases.append({"name": f"facts: {name}", "kind": "read_the_public_facts", "credentials_directory": str(credentials_directory), "expect": expect})

  def facts_expectation(members: Dict[str, Any]) -> Dict[str, Any]:
    return {"ok": True, "facts": make_the_expectation_of_exactly_these_public_facts(members)}

  def facts_of_an_identity(identity: TestIdentityOfThisGate, trust_tier: Optional[str], key_algorithm: Optional[str], hsm_key_reference: Optional[str], device_type: Optional[str], has_a_private_key: bool) -> Dict[str, Any]:
    return {"agent_identity_urn": URN_OF_THE_TEST_IDENTITY_OF_THIS_GATE, "trust_tier": trust_tier, "key_algorithm": key_algorithm, "hsm_key_reference": hsm_key_reference, "enrolled_at": "2026-12-15T00:00:00Z",
            "local_signing_device_type": device_type, "identity_has_a_software_private_key_in_its_credentials_file": has_a_private_key, "certificate_chain_pem_texts_by_name": {"identity_certificate_chain": identity.chain_text}}

  tpm_directory = save_a_credentials_file_with_the_one_id_sdk(make_a_fresh_scratch_subdirectory("facts_tpm"), trust_tier="sovereign", key_algorithm="tpm-ak", hsm_key_reference="transient",
                                                                identity_certificate_chain_pem=rsa_identity.chain_text)
  add_a_facts_case("a TPM identity (the secrets of the file are not in the facts)", tpm_directory, facts_expectation(facts_of_an_identity(rsa_identity, "sovereign", "tpm-ak", "transient", "tpm", False)))
  software_directory = save_a_credentials_file_with_the_one_id_sdk(make_a_fresh_scratch_subdirectory("facts_software"), trust_tier="declared", key_algorithm="rsa-2048", hsm_key_reference=None,
                                                                     private_key_pem=rsa_identity.private_key_pem_text, identity_certificate_chain_pem=rsa_identity.chain_text)
  add_a_facts_case("a software identity (the private key is not in the facts, only that it exists)", software_directory, facts_expectation(facts_of_an_identity(rsa_identity, "declared", "rsa-2048", None, "software", True)))
  piv_directory = save_a_credentials_file_with_the_one_id_sdk(make_a_fresh_scratch_subdirectory("facts_piv"), trust_tier="portable", key_algorithm="p256", hsm_key_reference="piv-9a",
                                                                identity_certificate_chain_pem=p256_identity.chain_text)
  add_a_facts_case("a YubiKey identity", piv_directory, facts_expectation(facts_of_an_identity(p256_identity, "portable", "p256", "piv-9a", "piv", False)))
  # the forms of the device chains that the SDK stores: a text, or an object with the text inside; entries that hold no text are skipped; the names are sorted
  chains_by_hand_directory = save_a_credentials_file_with_the_one_id_sdk(make_a_fresh_scratch_subdirectory("facts_device_chains"), trust_tier="sovereign", key_algorithm="tpm-ak", hsm_key_reference="transient",
                                                                           identity_certificate_chain_pem=rsa_identity.chain_text)
  document_of_the_chains = json.loads((chains_by_hand_directory / NAME_OF_THE_CREDENTIALS_FILE_OF_THE_ONE_ID_SDK_TYPED_HERE).read_text(encoding="utf-8"))
  document_of_the_chains["device_certificate_chains"] = {"zeta": {"certificate_chain_pem": p256_identity.chain_text}, "alpha": rsa_identity.chain_text, "empty": "", "blank": "  \n", "number": 5, "an_object_without_text": {"x": 1}}
  (chains_by_hand_directory / NAME_OF_THE_CREDENTIALS_FILE_OF_THE_ONE_ID_SDK_TYPED_HERE).write_text(json.dumps(document_of_the_chains), encoding="utf-8")
  expected_facts_of_the_chains = facts_of_an_identity(rsa_identity, "sovereign", "tpm-ak", "transient", "tpm", False)
  expected_facts_of_the_chains["certificate_chain_pem_texts_by_name"] = {"identity_certificate_chain": rsa_identity.chain_text, "device_certificate_chain:alpha": rsa_identity.chain_text, "device_certificate_chain:zeta": p256_identity.chain_text}
  add_a_facts_case("device chains in both forms, and entries without text skipped", chains_by_hand_directory, facts_expectation(expected_facts_of_the_chains))
  members_of_the_wrong_types = write_a_credentials_file_by_hand(make_a_fresh_scratch_subdirectory("facts_wrong_types"), json.dumps({
    "agent_identity_urn": 5, "trust_tier": ["x"], "key_algorithm": None, "hsm_key_reference": 7, "enrolled_at": {}, "private_key_pem": 12, "identity_certificate_chain_pem": 9, "device_certificate_chains": "not an object"}))
  add_a_facts_case("members of the wrong types are read as absent", members_of_the_wrong_types, facts_expectation({
    "agent_identity_urn": None, "trust_tier": None, "key_algorithm": None, "hsm_key_reference": None, "enrolled_at": None, "local_signing_device_type": None,
    "identity_has_a_software_private_key_in_its_credentials_file": False, "certificate_chain_pem_texts_by_name": {}}))
  # device chains that are a list (JavaScript lists have member names "0", "1", ... like an object has: only a mapping holds named chains) and that are JSON null (an object in JavaScript's `typeof`): found by the
  # mutation calibration of this gate, in which a JavaScript reader that took either for a mapping survived
  for description_of_the_device_chains, value_of_the_device_chains in (("a list", [rsa_identity.chain_text]), ("JSON null", None)):
    device_chains_that_are_not_a_mapping = write_a_credentials_file_by_hand(
      make_a_fresh_scratch_subdirectory("facts_device_chains_that_are_not_a_mapping"), json.dumps({"trust_tier": "portable", "device_certificate_chains": value_of_the_device_chains}))
    add_a_facts_case(f"device chains that are {description_of_the_device_chains} are read as absent", device_chains_that_are_not_a_mapping, facts_expectation({
      "agent_identity_urn": None, "trust_tier": "portable", "key_algorithm": None, "hsm_key_reference": None, "enrolled_at": None, "local_signing_device_type": "piv",
      "identity_has_a_software_private_key_in_its_credentials_file": False, "certificate_chain_pem_texts_by_name": {}}))
  blank_members = write_a_credentials_file_by_hand(make_a_fresh_scratch_subdirectory("facts_blank"), json.dumps({"private_key_pem": "  ", "identity_certificate_chain_pem": "   \n", "hsm_key_reference": "   ", "trust_tier": "portable"}))
  add_a_facts_case("blank texts are read as absent (a blank reference is no reference: the tier decides)", blank_members, facts_expectation({
    "agent_identity_urn": None, "trust_tier": "portable", "key_algorithm": None, "hsm_key_reference": "   ", "enrolled_at": None, "local_signing_device_type": "piv",
    "identity_has_a_software_private_key_in_its_credentials_file": False, "certificate_chain_pem_texts_by_name": {}}))
  add_a_facts_case("no credentials file", make_a_fresh_scratch_subdirectory("facts_none") / "oneid", make_the_expectation_of_a_refusal("identity_is_not_enrolled_on_this_machine"))
  for description, file_text in (("a file that is not JSON", "{ this is not json"), ("a JSON list", "[1, 2, 3]"), ("JSON null", "null"), ("a JSON text", "\"credentials\""), ("an empty file", "")):
    add_a_facts_case(description, write_a_credentials_file_by_hand(make_a_fresh_scratch_subdirectory("facts_bad"), file_text), make_the_expectation_of_a_refusal("credentials_file_cannot_be_read"))
  directory_in_the_place_of_the_file = make_a_fresh_scratch_subdirectory("facts_directory_instead_of_the_file")
  (directory_in_the_place_of_the_file / NAME_OF_THE_CREDENTIALS_FILE_OF_THE_ONE_ID_SDK_TYPED_HERE).mkdir()
  add_a_facts_case("a directory where the file should be", directory_in_the_place_of_the_file, make_the_expectation_of_a_refusal("credentials_file_cannot_be_read"))

  def add_a_find_case(name: str, credentials_directory: Path, expected_file_name: Optional[str]) -> None:
    expect = make_the_expectation_of_a_refusal("helper_binary_cannot_be_chosen") if expected_file_name is None else {"ok": True, "helper_binary_path": str(credentials_directory / "bin" / expected_file_name)}
    cases.append({"name": f"find the helper: {name}", "kind": "find_the_helper_in_the_credentials_directory", "credentials_directory": str(credentials_directory), "expect": expect})

  def make_a_directory_with_a_bin_directory(label: str, file_names: Sequence[str], directory_names: Sequence[str] = ()) -> Path:
    directory = make_a_fresh_scratch_subdirectory(f"find_{label}")
    (directory / "bin").mkdir()
    for file_name in file_names:
      (directory / "bin" / file_name).write_text("not a program", encoding="ascii")
    for directory_name in directory_names:
      (directory / "bin" / directory_name).mkdir()
    return directory

  add_a_find_case("no bin directory", make_a_fresh_scratch_subdirectory("find_no_bin"), None)
  add_a_find_case("an empty bin directory", make_a_directory_with_a_bin_directory("empty", []), None)
  add_a_find_case("one Linux helper", make_a_directory_with_a_bin_directory("linux", ["oneid-enroll-linux-amd64"]), "oneid-enroll-linux-amd64")
  add_a_find_case("one Windows helper", make_a_directory_with_a_bin_directory("windows", ["oneid-enroll-windows-amd64.exe"]), "oneid-enroll-windows-amd64.exe")
  add_a_find_case("one helper whose suffix is in upper case", make_a_directory_with_a_bin_directory("upper", ["oneid-enroll-darwin-arm64.EXE"]), "oneid-enroll-darwin-arm64.EXE")
  add_a_find_case("two helpers", make_a_directory_with_a_bin_directory("two", ["oneid-enroll-linux-amd64", "oneid-enroll-linux-arm64"]), None)
  add_a_find_case("one helper with a hash file, a text file and a directory beside it", make_a_directory_with_a_bin_directory(
    "beside", ["oneid-enroll-linux-amd64", *NAMES_OF_THE_FILES_OF_THE_ONE_ID_HELPER_THAT_ARE_NOT_THE_HELPER], ["oneid-enroll-a-directory"]), "oneid-enroll-linux-amd64")
  add_a_find_case("only a hash file", make_a_directory_with_a_bin_directory("hash_only", ["oneid-enroll-linux-amd64.sha256"]), None)
  add_a_find_case("a file that is only named oneid-enroll", make_a_directory_with_a_bin_directory("short", ["oneid-enroll"]), None)
  add_a_find_case("only a directory with the name of a helper", make_a_directory_with_a_bin_directory("directory_only", [], ["oneid-enroll-linux-amd64"]), None)
  # The pin of the helper file is only as good as the hash of the WHOLE file: the Python function reads a file in blocks of one MiB, so a file of two blocks and a bit is read in three. (The helper of a real
  # machine has several MiB; the files of the cases above have a few octets.)
  directory_of_the_big_file = make_a_fresh_scratch_subdirectory("a_file_of_more_than_two_blocks_of_the_hash_function")
  content_of_the_big_file = hashlib.shake_256(b"gate c6.9: a file of two and a half MiB and seven octets").digest(2 * 1024 * 1024 + 512 * 1024 + 7)
  (directory_of_the_big_file / "big_file").write_bytes(content_of_the_big_file)
  cases.append({"name": "hash a file: a file of more than two blocks of one MiB", "kind": "hash_a_file", "file_path": str(directory_of_the_big_file / "big_file"),
                "expect": {"ok": True, "sha256_hexadecimal": hashlib.sha256(content_of_the_big_file).hexdigest()}})
  (directory_of_the_big_file / "small_file").write_bytes(b"abc")
  cases.append({"name": "hash a file: a file of three octets", "kind": "hash_a_file", "file_path": str(directory_of_the_big_file / "small_file"),
                "expect": {"ok": True, "sha256_hexadecimal": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"}})  # the SHA-256 of "abc" (FIPS 180-2 example)
  return cases


def make_the_cases_that_make_the_arguments_from_a_credentials_directory() -> List[Dict[str, Any]]:
  challenge = CHALLENGE_OF_THE_DIGEST_SIGNER_CASES
  message = work_out_the_message_octets_of_a_challenge(challenge)
  rsa_identity, p256_identity = get_the_rsa_test_identity(), get_the_p256_test_identity()
  ed25519_identity = remember_the_result_of("ed25519_test_identity", lambda: make_a_test_identity_of_this_gate("ed25519", make_a_private_key_that_level_b_cannot_use("ed25519")))
  other_rsa_identity = remember_the_result_of("other_rsa_test_identity", lambda: make_a_test_identity_of_this_gate("other rsa", get_another_rsa_2048_private_key()))
  other_rsa_pem_text, other_p256_pem_text = other_rsa_identity.private_key_pem_text, write_a_private_key_as_pkcs8_pem_text(get_another_p256_private_key())
  cases: List[Dict[str, Any]] = []

  def success(identity: TestIdentityOfThisGate, algorithm_text: str, device_type: str, public_facts: Dict[str, Any]) -> Dict[str, Any]:
    return {"ok": True, "hardware_key_type_name": identity.hardware_key_type_name, "agent_identity_urn": URN_OF_THE_TEST_IDENTITY_OF_THIS_GATE, "json_web_key": expect_a_json_web_key_of_a_public_key(identity.private_key.public_key()),
            "signature_hexadecimal": expect_a_signature_that_the_gate_verifies_for_a_message(identity.private_key, message), "number_of_times_the_one_id_identity_signer_was_asked": 1,
            "record_of_the_signature_that_was_returned": {"signature_scheme_short_name": identity.scheme_short_name, "algorithm_text": algorithm_text, "route_name": "helper", "local_signing_device_type": device_type,
                                                          "public_facts": make_the_expectation_of_exactly_these_public_facts(public_facts)}}

  def add_a_case(name: str, behavior_name: str, identity: TestIdentityOfThisGate, trust_tier: Optional[str], key_algorithm: Optional[str], hsm_key_reference: Optional[str], expect: Dict[str, Any],
                 options_extra: Optional[Dict[str, Any]] = None, signer_key_identity: Optional[TestIdentityOfThisGate] = None, other_key_pem_text: Optional[str] = None,
                 credentials_members: Optional[Dict[str, Any]] = None, with_the_helper: bool = True, number_of_runs_in_each_language: int = 1, arguments_of_each_run: Optional[List[List[str]]] = None,
                 route_name: str = "helper", pin_choice: Optional[str] = None, name_the_helper_explicitly: bool = False) -> None:
    members: Dict[str, Any] = {"trust_tier": trust_tier, "key_algorithm": key_algorithm, "hsm_key_reference": hsm_key_reference, "identity_certificate_chain_pem": identity.chain_text}
    members.update(credentials_members or {})
    credentials_directory = save_a_credentials_file_with_the_one_id_sdk(make_a_fresh_scratch_subdirectory("credentials_directory_case"), **members)
    log_file_path = credentials_directory / "bin" / f"{NAME_OF_THE_HELPER_BINARY_FILE_THAT_THE_SDK_WOULD_INSTALL_ON_LINUX}.arguments.log"
    options: Dict[str, Any] = {"route_name": route_name, "credentials_directory": str(credentials_directory)}
    if with_the_helper:
      wrapper_path, log_file_path = make_a_wrapper_of_the_test_double_of_the_helper(
        behavior_name, credentials_directory / "bin", (identity if signer_key_identity is None else signer_key_identity).private_key_pem_text, other_key_pem_text)
      hash_of_the_wrapper = hashlib.sha256(wrapper_path.read_bytes()).hexdigest()
      if name_the_helper_explicitly:
        options["helper_binary_path"] = str(wrapper_path)
      if pin_choice is not None:
        options["expected_helper_sha256_hexadecimal"] = {"right": hash_of_the_wrapper, "wrong": hashlib.sha256(b"another file").hexdigest()}[pin_choice]
    options.update(options_extra or {})
    one_case: Dict[str, Any] = {"name": f"credentials directory: {name}", "kind": "make_the_arguments_and_sign_once", "challenge": challenge, "options": options, "expect": expect,
                                "expect_log_file_path": str(log_file_path), "expect_number_of_runs_in_each_language": number_of_runs_in_each_language}
    if arguments_of_each_run is not None:
      one_case["expect_arguments_of_each_run"] = arguments_of_each_run
    cases.append(one_case)

  tpm_arguments = [make_the_arguments_that_an_adapter_must_send_to_the_helper(message, "tpm")]
  tpm_success = success(rsa_identity, "RSASSA-SHA256", "tpm", {"ak_handle": EXAMPLE_TPM_HANDLE_TEXT_OF_THE_TEST_DOUBLE})
  add_a_case("a TPM identity: the helper is found in the bin directory and signs", "sign_with_the_private_key", rsa_identity, "sovereign", "tpm-ak", "transient", tpm_success, arguments_of_each_run=tpm_arguments)
  add_a_case("a TPM identity: the helper and the device type are named", "sign_with_the_private_key", rsa_identity, "sovereign", "tpm-ak", "transient", tpm_success,
             {"signing_device_type": "tpm"}, arguments_of_each_run=tpm_arguments, name_the_helper_explicitly=True)
  # the device type that the caller names decides over what the credentials say: TPM credentials, the caller names the YubiKey, so the helper is asked for `--type yubikey` (the double signs with the same key)
  add_a_case("a TPM identity whose caller names the YubiKey: the named device type decides", "sign_with_the_private_key", rsa_identity, "sovereign", "tpm-ak", "transient",
             success(rsa_identity, "RSASSA-SHA256", "piv", {"serial_number": EXAMPLE_YUBIKEY_SERIAL_NUMBER_OF_THE_TEST_DOUBLE}), {"signing_device_type": "piv"},
             arguments_of_each_run=[make_the_arguments_that_an_adapter_must_send_to_the_helper(message, "yubikey")])
  add_a_case("a TPM identity: the expected hash of the helper is right", "sign_with_the_private_key", rsa_identity, "sovereign", "tpm-ak", "transient", tpm_success, arguments_of_each_run=tpm_arguments, pin_choice="right")
  add_a_case("a TPM identity: the expected hash of the helper is wrong, nothing is started", "sign_with_the_private_key", rsa_identity, "sovereign", "tpm-ak", "transient",
             make_the_expectation_of_a_refusal("helper_binary_hash_is_not_the_expected_one"), number_of_runs_in_each_language=0, pin_choice="wrong")
  add_a_case("a TPM identity with a persistent key handle: the helper route does not send --ak-handle (KNOWN LIMITATION, asserted so that a change of it is seen)", "sign_with_the_private_key", rsa_identity,
             "sovereign", "tpm-ak", EXAMPLE_PERSISTENT_TPM_KEY_HANDLE_TEXT, tpm_success, arguments_of_each_run=tpm_arguments)
  # credentials that say nothing about the device (no tier, no key algorithm, no reference, no private key): the helper route asks for the TPM key, the helper's default
  add_a_case("an identity whose credentials say nothing about its device: the helper route asks the TPM", "sign_with_the_private_key", rsa_identity, None, None, None, tpm_success, arguments_of_each_run=tpm_arguments)
  add_a_case("the helper signs with another key of the same type", "sign_with_the_other_private_key", rsa_identity, "sovereign", "tpm-ak", "transient",
             make_the_expectation_of_a_refusal("identity_signature_does_not_verify_under_the_identity_public_key"), other_key_pem_text=other_rsa_pem_text)
  add_a_case("the helper reports that no hardware security module was found", "report_error_NO_HSM_FOUND", rsa_identity, "sovereign", "tpm-ak", "transient",
             make_the_expectation_of_a_refusal("no_hardware_security_module_was_found_by_the_signer", "NO_HSM_FOUND"))
  add_a_case("a route name that does not exist", "sign_with_the_private_key", rsa_identity, "sovereign", "tpm-ak", "transient", make_the_expectation_of_a_refusal("route_name_is_unknown"),
             number_of_runs_in_each_language=0, route_name="carrier pigeon")
  add_a_case("a serial number is given for a TPM identity", "sign_with_the_private_key", rsa_identity, "sovereign", "tpm-ak", "transient", make_the_expectation_of_a_refusal("piv_serial_number_is_not_accepted"),
             {"piv_serial_number": 5}, number_of_runs_in_each_language=0)
  add_a_case("no helper is installed", "sign_with_the_private_key", rsa_identity, "sovereign", "tpm-ak", "transient", make_the_expectation_of_a_refusal("helper_binary_cannot_be_chosen"),
             with_the_helper=False, number_of_runs_in_each_language=0)
  add_a_case("a YubiKey identity with a serial number", "sign_with_the_private_key", p256_identity, "portable", "p256", "piv-9a",
             success(p256_identity, "ECDSA-SHA256", "piv", {"serial_number": EXAMPLE_YUBIKEY_SERIAL_NUMBER_OF_THE_TEST_DOUBLE}), {"piv_serial_number": EXAMPLE_YUBIKEY_SERIAL_NUMBER_OF_THE_TEST_DOUBLE},
             arguments_of_each_run=[make_the_arguments_that_an_adapter_must_send_to_the_helper(message, "yubikey", EXAMPLE_YUBIKEY_SERIAL_NUMBER_OF_THE_TEST_DOUBLE)])
  add_a_case("a YubiKey identity without a serial number", "sign_with_the_private_key", p256_identity, "portable", "p256", "piv-9a",
             success(p256_identity, "ECDSA-SHA256", "piv", {"serial_number": EXAMPLE_YUBIKEY_SERIAL_NUMBER_OF_THE_TEST_DOUBLE}),
             arguments_of_each_run=[make_the_arguments_that_an_adapter_must_send_to_the_helper(message, "yubikey")])
  add_a_case("a YubiKey identity whose helper signs with another P-256 key", "sign_with_the_other_private_key", p256_identity, "portable", "p256", "piv-9a",
             make_the_expectation_of_a_refusal("identity_signature_does_not_verify_under_the_identity_public_key"), other_key_pem_text=other_p256_pem_text)
  add_a_case("a software identity: the helper route has no software key to ask", "sign_with_the_private_key", rsa_identity, "declared", "rsa-2048", None,
             make_the_expectation_of_a_refusal("signing_device_type_is_not_available_through_the_helper_route"), credentials_members={"private_key_pem": rsa_identity.private_key_pem_text}, number_of_runs_in_each_language=0)
  add_a_case("a Secure Enclave identity: the helper route cannot sign for it", "sign_with_the_private_key", p256_identity, "enclave", "p256", "secure-enclave",
             make_the_expectation_of_a_refusal("signing_device_type_is_not_available_through_the_helper_route"), number_of_runs_in_each_language=0)
  add_a_case("an identity whose credentials hold no certificate chain", "sign_with_the_private_key", rsa_identity, "sovereign", "tpm-ak", "transient",
             make_the_expectation_of_a_refusal("no_identity_certificate_chain_is_stored"), credentials_members={"identity_certificate_chain_pem": None}, number_of_runs_in_each_language=0)
  add_a_case("an identity whose certificate has an Ed25519 key: Level B cannot use it and the helper is not asked", "sign_with_the_private_key", ed25519_identity, "sovereign", "tpm-ak", "transient",
             make_the_expectation_of_a_refusal("identity_key_type_is_not_supported_by_level_b"), number_of_runs_in_each_language=0)
  add_a_case("two chains and the device chain is named: the key of the NAMED chain is used", "sign_with_the_private_key", other_rsa_identity, "sovereign", "tpm-ak", "transient",
             success(rsa_identity, "RSASSA-SHA256", "tpm", {"ak_handle": EXAMPLE_TPM_HANDLE_TEXT_OF_THE_TEST_DOUBLE}), {"name_of_the_chain_to_use": "device_certificate_chain:laptop"},
             signer_key_identity=rsa_identity, credentials_members={"device_certificate_chains": {"laptop": rsa_identity.chain_text}}, arguments_of_each_run=tpm_arguments)
  add_a_case("two chains with different keys and none named: the adapters refuse and the helper is not asked", "sign_with_the_private_key", other_rsa_identity, "sovereign", "tpm-ak", "transient",
             make_the_expectation_of_a_refusal("identity_key_is_ambiguous"), signer_key_identity=rsa_identity, credentials_members={"device_certificate_chains": {"laptop": rsa_identity.chain_text}},
             number_of_runs_in_each_language=0)
  cases.append({"name": "credentials directory: a directory that does not exist", "kind": "make_the_arguments_and_sign_once", "challenge": challenge,
                "options": {"route_name": "helper", "credentials_directory": str(make_a_fresh_scratch_subdirectory("credentials_directory_that_does_not_exist") / "oneid")},
                "expect": make_the_expectation_of_a_refusal("identity_is_not_enrolled_on_this_machine")})
  cases.append({"name": "credentials directory: a credentials file that is not JSON", "kind": "make_the_arguments_and_sign_once", "challenge": challenge,
                "options": {"route_name": "helper", "credentials_directory": str(write_a_credentials_file_by_hand(make_a_fresh_scratch_subdirectory("credentials_directory_not_json"), "{ not json"))},
                "expect": make_the_expectation_of_a_refusal("credentials_file_cannot_be_read")})
  return cases


def require_that_each_case_started_the_test_double_as_often_as_it_must(cases: List[Dict[str, Any]]) -> Dict[str, int]:
  """The double logs the arguments of every run. Python's cases ran first and JavaScript's after them, so a case that must start the double N times in each language has 2N log lines, the first N
  (Python's) equal to the last N (JavaScript's) and, when the case says what the arguments must be, equal to that."""
  number_of_cases_that_were_checked = 0
  number_of_runs_that_were_logged = 0
  number_of_cases_that_must_not_start_the_double = 0
  for one_case in cases:
    if "expect_log_file_path" not in one_case:
      continue
    runs_in_each_language = one_case["expect_number_of_runs_in_each_language"]
    logged_argument_lists = read_the_argument_lists_that_the_test_double_logged(Path(one_case["expect_log_file_path"]))
    require(len(logged_argument_lists) == 2 * runs_in_each_language,
            f"{one_case['name']}: the test double was started {len(logged_argument_lists)} times in all; {runs_in_each_language} start(s) in each language were expected (0 means that the adapters must refuse BEFORE starting the helper)")
    require(logged_argument_lists[:runs_in_each_language] == logged_argument_lists[runs_in_each_language:],
            f"{one_case['name']}: Python and JavaScript sent different arguments to the helper: {logged_argument_lists}")
    if "expect_arguments_of_each_run" in one_case:
      require(logged_argument_lists[:runs_in_each_language] == one_case["expect_arguments_of_each_run"],
              f"{one_case['name']}: the arguments sent to the helper were {logged_argument_lists[:runs_in_each_language]}, expected {one_case['expect_arguments_of_each_run']}")
    number_of_cases_that_were_checked += 1
    number_of_runs_that_were_logged += len(logged_argument_lists)
    number_of_cases_that_must_not_start_the_double += 1 if runs_in_each_language == 0 else 0
  require(number_of_cases_that_were_checked > 0 and number_of_cases_that_must_not_start_the_double > 0, "no case checked what the adapters send to the helper, or none checked a refusal before the start")
  return {"cases_whose_log_was_checked": number_of_cases_that_were_checked, "runs_of_the_double_that_were_logged": number_of_runs_that_were_logged, "cases_that_must_not_start_the_double": number_of_cases_that_must_not_start_the_double}


def require_that_no_secret_of_the_credentials_file_is_in_the_outcomes(cases: List[Dict[str, Any]], outcomes_by_language: Dict[str, List[Dict[str, Any]]]) -> int:
  """The credentials files of the cases hold a client secret, a mail password, enclave key data and (for one case) a private key, each with a marker; none of them may appear in any outcome."""
  texts_that_must_not_appear = (MARKER_OF_A_CLIENT_SECRET_TYPED_HERE, "MAILPAL-PASSWORD-MARKER-77c1", "ENCLAVE-KEY-DATA-MARKER-3b9d", "PRIVATE KEY", "client_secret", "private_key_pem\"",
                                MARKER_OF_A_SECRET_PIN_TYPED_HERE)
  number_of_outcomes_scanned = 0
  for language_name, outcomes in outcomes_by_language.items():
    for one_case, outcome in zip(cases, outcomes):
      outcome_text = json.dumps(outcome)
      for forbidden_text in texts_that_must_not_appear:
        require(forbidden_text not in outcome_text, f"{language_name} / {one_case['name']}: the outcome holds {forbidden_text!r}")
      number_of_outcomes_scanned += 1
  return number_of_outcomes_scanned


def compare_the_command_lines_of_the_helper_route_with_those_of_the_real_sdk() -> Dict[str, Any]:
  """Runs the REAL SDK functions against the test double (the SDK is made to use the double as its helper) and the adapter against the same double, and compares what the double received."""
  from oneid import helper as sdk_helper  # noqa: PLC0415
  message = work_out_the_message_octets_of_a_challenge(CHALLENGE_OF_THE_DIGEST_SIGNER_CASES)
  message_as_base64_text = base64.b64encode(message).decode("ascii")
  rsa_identity, p256_identity = get_the_rsa_test_identity(), get_the_p256_test_identity()
  evidence_of_the_comparison: Dict[str, Any] = {}

  def ask_the_sdk(sdk_function: Callable[..., Any], wrapper_path: Path, log_file_path: Path, enumerated_yubikeys: List[Dict[str, Any]], *sdk_arguments: Any, **sdk_keyword_arguments: Any) -> Tuple[Any, Tuple[str, Dict[str, Optional[str]]]]:
    number_of_runs_before = len(read_the_argument_lists_that_the_test_double_logged(log_file_path))
    with mock.patch.object(sdk_helper, "ensure_binary_available", return_value=wrapper_path), mock.patch.object(sdk_helper, "enumerate_all_piv_capable_yubikeys_via_pcsc", return_value=enumerated_yubikeys):
      answer = sdk_function(*sdk_arguments, **sdk_keyword_arguments)
    logged = read_the_argument_lists_that_the_test_double_logged(log_file_path)
    require(len(logged) == number_of_runs_before + 1, f"the SDK started the double {len(logged) - number_of_runs_before} times for one signature")
    return answer, split_the_arguments_of_a_helper_command_into_the_command_and_its_options(logged[-1])

  def ask_the_adapter(wrapper_path: Path, log_file_path: Path, signing_device_type: str, piv_serial_number: Optional[int]) -> Tuple[Any, Tuple[str, Dict[str, Optional[str]]]]:
    number_of_runs_before = len(read_the_argument_lists_that_the_test_double_logged(log_file_path))
    message_signature = device_facing_module.sign_a_message_with_the_one_id_identity_key_through_the_helper_binary(message, wrapper_path, signing_device_type, piv_serial_number)
    logged = read_the_argument_lists_that_the_test_double_logged(log_file_path)
    require(len(logged) == number_of_runs_before + 1, f"the adapter started the double {len(logged) - number_of_runs_before} times for one signature")
    return message_signature, split_the_arguments_of_a_helper_command_into_the_command_and_its_options(logged[-1])

  tpm_wrapper, tpm_log = make_a_wrapper_of_the_test_double_of_the_helper("sign_with_the_private_key", make_a_fresh_scratch_subdirectory("sdk_comparison_tpm"), rsa_identity.private_key_pem_text)
  piv_wrapper, piv_log = make_a_wrapper_of_the_test_double_of_the_helper("sign_with_the_private_key", make_a_fresh_scratch_subdirectory("sdk_comparison_piv"), p256_identity.private_key_pem_text)
  # ---- the TPM: the SDK names no --type for the TPM (the helper's default); the adapter names --type tpm and sends nothing else that the SDK does not
  sdk_answer, (sdk_command, sdk_options) = ask_the_sdk(sdk_helper.sign_challenge_with_tpm, tpm_wrapper, tpm_log, [], message_as_base64_text, "transient")
  adapter_signature, (adapter_command, adapter_options) = ask_the_adapter(tpm_wrapper, tpm_log, "tpm", None)
  require(sdk_command == adapter_command == "sign", f"the commands differ: {sdk_command!r} and {adapter_command!r}")
  require(sdk_options == {"--json": None, "--nonce": message_as_base64_text}, f"the SDK's options for a TPM key with the transient handle are {sdk_options}")
  require(adapter_options == dict(sdk_options, **{"--type": "tpm"}), f"the adapter's options {adapter_options} are not the SDK's {sdk_options} plus --type tpm")
  require(base64.b64encode(adapter_signature.signature_octets).decode("ascii") == sdk_answer["signature_b64"] and adapter_signature.algorithm_text_as_reported_by_the_signer_or_none == sdk_answer["algorithm"]
          and adapter_signature.public_facts_reported_by_the_signer == {"ak_handle": sdk_answer["ak_handle"]}, "the adapter and the SDK read the helper's answer for the TPM differently")
  evidence_of_the_comparison["tpm_with_the_transient_handle"] = {"sdk_options": sorted(sdk_options), "adapter_options": sorted(adapter_options)}
  # ---- the TPM with a persistent key handle (older enrolments): the SDK adds --ak-handle, the helper route does not. This is a KNOWN LIMITATION of the adapter (DECISIONS F58): the identity key of such an
  # enrolment is not the transient key, so the helper would sign with the other key and the adapter would refuse the signature (it is verified under the identity's public key before it is returned).
  _sdk_answer_of_the_persistent_handle, (_sdk_command_of_the_persistent_handle, sdk_options_of_the_persistent_handle) = ask_the_sdk(
    sdk_helper.sign_challenge_with_tpm, tpm_wrapper, tpm_log, [], message_as_base64_text, EXAMPLE_PERSISTENT_TPM_KEY_HANDLE_TEXT)
  require(sdk_options_of_the_persistent_handle == dict(sdk_options, **{THE_ARGUMENT_THAT_THE_SDK_ADDS_FOR_A_PERSISTENT_TPM_KEY_AND_THE_HELPER_ROUTE_DOES_NOT_SEND: EXAMPLE_PERSISTENT_TPM_KEY_HANDLE_TEXT}),
          f"the SDK's options for a persistent handle are {sdk_options_of_the_persistent_handle}: the SDK no longer differs from its transient-handle command line by --ak-handle alone (update DECISIONS F58 and this gate)")
  require(THE_ARGUMENT_THAT_THE_SDK_ADDS_FOR_A_PERSISTENT_TPM_KEY_AND_THE_HELPER_ROUTE_DOES_NOT_SEND not in adapter_options,
          "the helper route now sends --ak-handle: the known limitation of DECISIONS F58 is gone (update DECISIONS F58, the PHASE_GATES text and this gate, and re-make the record: the pinned module changes)")
  evidence_of_the_comparison["tpm_with_a_persistent_handle_known_limitation"] = {
    "sdk_adds": THE_ARGUMENT_THAT_THE_SDK_ADDS_FOR_A_PERSISTENT_TPM_KEY_AND_THE_HELPER_ROUTE_DOES_NOT_SEND, "adapter_sends_it": THE_ARGUMENT_THAT_THE_SDK_ADDS_FOR_A_PERSISTENT_TPM_KEY_AND_THE_HELPER_ROUTE_DOES_NOT_SEND in adapter_options}
  # ---- the YubiKey: with no key enumerated the SDK sends --nonce and --type yubikey; with exactly one enumerated key that has a serial number it adds --serial (the adapter does the same when the serial is given)
  for description, enumerated_yubikeys, serial_number_for_the_adapter in (
      ("no key enumerated", [], None), ("one key enumerated", [{"serial_number": EXAMPLE_YUBIKEY_SERIAL_NUMBER_OF_THE_TEST_DOUBLE, "reader_name": "a reader"}], EXAMPLE_YUBIKEY_SERIAL_NUMBER_OF_THE_TEST_DOUBLE)):
    sdk_answer, (sdk_command, sdk_options) = ask_the_sdk(sdk_helper.sign_challenge_with_piv, piv_wrapper, piv_log, enumerated_yubikeys, message_as_base64_text)
    adapter_signature, (adapter_command, adapter_options) = ask_the_adapter(piv_wrapper, piv_log, "piv", serial_number_for_the_adapter)
    require(sdk_command == adapter_command == "sign" and sdk_options == adapter_options, f"YubiKey, {description}: the SDK sent {sdk_command} {sdk_options} and the adapter sent {adapter_command} {adapter_options}")
    require(adapter_signature.public_facts_reported_by_the_signer == {"serial_number": sdk_answer["serial_number"]} and adapter_signature.algorithm_text_as_reported_by_the_signer_or_none == sdk_answer["algorithm"],
            f"YubiKey, {description}: the adapter and the SDK read the helper's answer differently")
    evidence_of_the_comparison[f"yubikey_{description.replace(' ', '_')}"] = {"options_of_both": sorted(adapter_options)}
  return evidence_of_the_comparison


def check_that_the_python_helper_route_hides_the_console_window_only_on_windows_and_asks_for_no_shell() -> Dict[str, Any]:
  """The arguments that the Python helper route gives to `subprocess.run`, with `subprocess.run` replaced by a recorder and the operating-system name of the module replaced by `posix` and by `nt`."""
  import types  # noqa: PLC0415
  message = work_out_the_message_octets_of_a_challenge(CHALLENGE_OF_THE_DIGEST_SIGNER_CASES)
  calls_of_the_recorder: List[Tuple[List[str], Dict[str, Any]]] = []

  def record_the_call_and_answer_like_a_helper(command_line: List[str], **keyword_arguments: Any) -> Any:
    calls_of_the_recorder.append((command_line, keyword_arguments))
    return subprocess.CompletedProcess(command_line, 0, stdout=json.dumps({"signature_b64": base64.b64encode(b"\x07" * 256).decode("ascii"), "algorithm": "RSASSA-SHA256"}).encode("ascii"), stderr=b"")

  evidence_of_the_flags: Dict[str, Any] = {}
  for operating_system_name in ("posix", "nt"):
    calls_of_the_recorder.clear()
    with mock.patch.object(device_facing_module, "os", types.SimpleNamespace(name=operating_system_name)), mock.patch.object(device_facing_module.subprocess, "run", record_the_call_and_answer_like_a_helper):
      device_facing_module.sign_a_message_with_the_one_id_identity_key_through_the_helper_binary(message, EXAMPLE_PATH_OF_A_HELPER_FOR_COMMAND_LINES, "tpm")
    require(len(calls_of_the_recorder) == 1, f"{operating_system_name}: the helper route started {len(calls_of_the_recorder)} processes")
    command_line, keyword_arguments = calls_of_the_recorder[0]
    require(isinstance(command_line, list) and command_line[0] == EXAMPLE_PATH_OF_A_HELPER_FOR_COMMAND_LINES and "shell" not in keyword_arguments, f"{operating_system_name}: the process is not started as a program with a list of arguments: {command_line}")
    require(keyword_arguments.get("capture_output") is True and keyword_arguments.get("stdin") == subprocess.DEVNULL and keyword_arguments.get("check") is False
            and keyword_arguments.get("timeout") == 120.0, f"{operating_system_name}: the keyword arguments of the process are {sorted(keyword_arguments)}")
    if operating_system_name == "nt":
      require(keyword_arguments.get("creationflags") == 0x08000000, f"on Windows the creation flags are {keyword_arguments.get('creationflags')!r}, not CREATE_NO_WINDOW (0x08000000)")
    else:
      require("creationflags" not in keyword_arguments, "creation flags are given on a system that is not Windows")
    evidence_of_the_flags[operating_system_name] = {"keyword_argument_names": sorted(keyword_arguments), "creation_flags": keyword_arguments.get("creationflags")}
  return evidence_of_the_flags


def check_4_the_helper_route_in_both_languages_and_the_command_lines_of_the_sdk(evidence: Dict[str, Any]) -> None:
  command_line_cases = make_the_cases_that_build_helper_command_lines()
  double_cases = make_the_cases_that_start_the_test_double_of_the_helper()
  facts_and_file_cases = make_the_cases_that_read_public_facts_and_find_helpers()
  credentials_cases = make_the_cases_that_make_the_arguments_from_a_credentials_directory()
  all_cases = command_line_cases + double_cases + facts_and_file_cases + credentials_cases
  outcomes_by_language = require_that_both_languages_meet_every_expectation(all_cases, "c6_9_check_4_cases")
  evidence_of_the_check: Dict[str, Any] = {"cases_run_in_both_languages": count_the_outcomes_by_the_kind_of_their_cases(all_cases)}
  evidence_of_the_check["what_the_test_double_was_given"] = require_that_each_case_started_the_test_double_as_often_as_it_must(all_cases)
  evidence_of_the_check["outcomes_scanned_for_the_secrets_of_the_credentials_file"] = require_that_no_secret_of_the_credentials_file_is_in_the_outcomes(all_cases, outcomes_by_language)
  evidence_of_the_check["command_lines_compared_with_the_real_sdk"] = compare_the_command_lines_of_the_helper_route_with_those_of_the_real_sdk()
  evidence_of_the_check["python_process_start"] = check_that_the_python_helper_route_hides_the_console_window_only_on_windows_and_asks_for_no_shell()
  evidence["check_4_helper_route"] = evidence_of_the_check


# ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
# CHECK 5: REAL RSA PRESENTATIONS made through the adapters (Python: the SDK route; JavaScript: the helper route against the test double) and judged by snarkjs and by BOTH verifiers

NAME_OF_THE_ORDINARY_RECIPE_THAT_THE_VERIFIER_OF_LEVEL_B_MUST_NOT_ACCEPT_HERE = "scoped-nickname-presentation"
ORIGIN_OF_ANOTHER_RELYING_PARTY = "https://another-shop.example"
NAMES_OF_THE_VERDICT_REASONS_THAT_THE_SPECIFICATION_MUST_LIST = ("challenge_already_used", "challenge_mismatch", "proof_invalid", "scope_mismatch", "presentation_wrong_recipe")


def encode_a_number_as_a_challenge_wire_text(value: int) -> str:
  return "0x%064x" % value


def make_the_cases_of_the_verifiers_for_presentations(presentations: List[Tuple[str, Dict[str, Any]]], options: Dict[str, Any]) -> Tuple[List[Dict[str, Any]], List[Tuple[bool, Optional[str]]]]:
  """Every presentation must be accepted; the first one must then be refused for the right reason when it is replayed, when the verifier expects another challenge, when its nickname is changed, when the verifier's
  origin is another one and when it names the ordinary recipe. The reasons are the codes of spec/error_codes.json (typed in NAMES_OF_THE_VERDICT_REASONS_THAT_THE_SPECIFICATION_MUST_LIST and checked there)."""
  cases: List[Dict[str, Any]] = []
  verdicts: List[Tuple[bool, Optional[str]]] = []

  def add_a_case(name: str, presentation: Dict[str, Any], case_options: Dict[str, Any], verdict: Tuple[bool, Optional[str]]) -> None:
    cases.append({"name": name, "presentation": presentation, "options": case_options, "hardware_key_type_name": NAME_OF_THE_HARDWARE_KEY_TYPE})
    verdicts.append(verdict)

  for made_by, presentation in presentations:
    add_a_case(f"accepted: the presentation made by the {made_by} library", presentation, dict(options), (True, None))
  first_presentation = presentations[0][1]
  add_a_case("replay: the same presentation twice with one registry (the first)", first_presentation, dict(options, registry_name="replay"), (True, None))
  add_a_case("replay: the same presentation twice with one registry (the second)", first_presentation, dict(options, registry_name="replay"), (False, "challenge_already_used"))
  other_challenge = encode_a_number_as_a_challenge_wire_text((int(options["expected_challenge"], 16) + 1) % BN254_SCALAR_FIELD_PRIME)
  require(int(other_challenge, 16) != 0 and other_challenge != options["expected_challenge"], "the other challenge of the verifier cases is zero or the challenge itself")
  add_a_case("another challenge expected by the verifier", first_presentation, dict(options, expected_challenge=other_challenge), (False, "challenge_mismatch"))
  changed_nickname = copy.deepcopy(first_presentation)
  changed_nickname["nickname"] = encode_a_number_as_a_challenge_wire_text((int(first_presentation["nickname"], 16) + 1) % BN254_SCALAR_FIELD_PRIME)
  add_a_case("the nickname changed by one", changed_nickname, dict(options), (False, "proof_invalid"))
  add_a_case("the verifier's own origin is another one", first_presentation, dict(options, relying_party_origin=ORIGIN_OF_ANOTHER_RELYING_PARTY), (False, "scope_mismatch"))
  presentation_of_the_ordinary_recipe = copy.deepcopy(first_presentation)
  presentation_of_the_ordinary_recipe["recipe"] = NAME_OF_THE_ORDINARY_RECIPE_THAT_THE_VERIFIER_OF_LEVEL_B_MUST_NOT_ACCEPT_HERE
  add_a_case("the presentation names the ordinary recipe R1", presentation_of_the_ordinary_recipe, dict(options), (False, "presentation_wrong_recipe"))
  return cases, verdicts


def require_that_both_verifiers_give_the_verdicts_that_the_specification_asks_for(
    presentations: List[Tuple[str, Dict[str, Any]]], options: Dict[str, Any], trusted_publisher_public_key_hexadecimal: str, signed_root_record: Dict[str, Any], label: str) -> Dict[str, Any]:
  listed_codes = json.dumps(read_strict_json_text((PROJECT_ROOT / "spec" / "error_codes.json").read_text(encoding="utf-8"), "spec/error_codes.json"))
  for reason in NAMES_OF_THE_VERDICT_REASONS_THAT_THE_SPECIFICATION_MUST_LIST:
    require(f'"{reason}"' in listed_codes, f"the reason {reason!r} is not in spec/error_codes.json")
  for made_by, presentation in presentations:
    require(presentation["recipe"] == NAME_OF_THE_RECIPE, f"the presentation made by the {made_by} library names the recipe {presentation['recipe']!r}")
  cases, verdicts = make_the_cases_of_the_verifiers_for_presentations(presentations, options)
  outcomes_by_language = {
    "python": level_b_helpers.run_verification_cases_in_python(trusted_publisher_public_key_hexadecimal, NAME_OF_THE_HARDWARE_KEY_TYPE, cases, [signed_root_record]),
    "javascript": level_b_helpers.run_verification_cases_in_javascript(trusted_publisher_public_key_hexadecimal, NAME_OF_THE_HARDWARE_KEY_TYPE, cases, [signed_root_record], label)}
  for language_name, outcomes in outcomes_by_language.items():
    require(len(outcomes) == len(cases), f"the {language_name} library gave {len(outcomes)} outcomes for {len(cases)} cases")
    for one_case, outcome, (expected_is_valid, expected_reason) in zip(cases, outcomes, verdicts):
      require(outcome.get("ok") is True, f"the {language_name} library raised an error for the case {one_case['name']!r}: {outcome}")
      result = outcome["result"]
      require(result["is_valid"] is expected_is_valid and result["reason_for_rejection"] == expected_reason,
              f"the {language_name} library gave ({result['is_valid']}, {result['reason_for_rejection']!r}) for the case {one_case['name']!r}; expected ({expected_is_valid}, {expected_reason!r})")
  return {"cases": [one_case["name"] for one_case in cases], "verdicts_expected_from_both_libraries": [list(verdict) for verdict in verdicts]}


def require_that_snarkjs_accepts_a_presentation_for_the_statement_that_this_gate_works_out(presentation: Dict[str, Any], challenge_wire_text: str, label: str) -> List[str]:
  """The nine public signals are worked out here from the presentation's own list root, nickname and scope and from the challenge (hashlib; the specification's string-to-field rule). A proof that is
  about another challenge must NOT verify for them: that is the control that this function can say no."""
  public_signals = work_out_the_nine_public_signals_of_a_presentation(presentation, challenge_wire_text)
  require(verify_a_proof_with_snarkjs_for_the_public_signals(presentation["proof"], public_signals, label), f"snarkjs does not accept the proof of {label} for the nine public signals that this gate works out")
  signals_of_another_challenge = work_out_the_nine_public_signals_of_a_presentation(presentation, make_a_challenge_wire_text("c6-9/another-challenge-for-the-control"))
  require(signals_of_another_challenge != public_signals, "the control signals are the signals")
  require(not verify_a_proof_with_snarkjs_for_the_public_signals(presentation["proof"], signals_of_another_challenge, f"{label}_control"), f"snarkjs accepts the proof of {label} for another challenge (the gate cannot say no)")
  return public_signals


def check_5_real_rsa_presentations_made_through_the_adapters(evidence: Dict[str, Any]) -> None:
  from oneid import keys as sdk_keys  # noqa: PLC0415
  world = get_the_test_world_of_this_gate()
  rsa_identity = get_the_rsa_test_identity()
  expected_key = expect_a_json_web_key_of_a_public_key(rsa_identity.private_key.public_key())
  require(all(world.hardware_public_json_web_keys_by_position[0].get(member_name) == expected_key[member_name] for member_name in ("kty", "n", "e")),
          "the identity key of this gate is not the key of member 0 of the world of this gate")
  challenge = make_a_challenge_wire_text("c6-9/check-5-the-real-presentations")
  message = work_out_the_message_octets_of_a_challenge(challenge)
  # ---- Python: the SDK route, a software identity whose key is the key of member 0; the SDK's own signing function is called once with the message
  config_home = make_a_fresh_scratch_subdirectory("check_5_python_credentials")
  credentials_directory = save_a_credentials_file_with_the_one_id_sdk(
    config_home, trust_tier="declared", key_algorithm="rsa-2048", private_key_pem=rsa_identity.private_key_pem_text, identity_certificate_chain_pem=rsa_identity.chain_text)
  calls_of_the_sdk_signing_function: List[str] = []
  original_signing_function = sdk_keys.sign_challenge_with_private_key

  def counting_wrapper_of_the_sdk_signing_function(private_key_pem: Any, challenge_bytes: bytes) -> bytes:
    calls_of_the_sdk_signing_function.append(bytes(challenge_bytes).hex())
    return original_signing_function(private_key_pem, challenge_bytes)

  engine_of_python = level_b_helpers.ProofEngineThatRecordsTheCircuitInputsAndMakesTheRealProof()
  started = time.time()
  with environment_variable_set_for_a_while("XDG_CONFIG_HOME", str(config_home)), mock.patch.object(sdk_keys, "sign_challenge_with_private_key", counting_wrapper_of_the_sdk_signing_function):
    hardware_key_arguments = library_facing_module.make_the_hardware_key_arguments_of_a_level_b_presentation_from_the_one_id_identity_of_this_machine(challenge, "sdk", credentials_directory=credentials_directory)
    presentation_of_python = create_a_presentation_in_python_with_a_digest_signer(hardware_key_arguments.hardware_signer, hardware_key_arguments.hardware_public_key, challenge, engine_of_python)
  seconds_of_python = time.time() - started
  require(calls_of_the_sdk_signing_function == [message.hex()] and hardware_key_arguments.hardware_signer.number_of_times_the_one_id_identity_signer_was_asked == 1,
          f"the SDK signing function was called as {calls_of_the_sdk_signing_function}")
  require(len(engine_of_python.circuit_inputs_of_every_call) == 1, f"the Python proof engine was called {len(engine_of_python.circuit_inputs_of_every_call)} times")
  # ---- JavaScript: the helper route against the test double, which signs with the identity key (the double plays the helper; the adapter checks the signature before the proof)
  wrapper_path, log_file_path = make_a_wrapper_of_the_test_double_of_the_helper("sign_with_the_private_key", make_a_fresh_scratch_subdirectory("check_5_javascript_helper"), rsa_identity.private_key_pem_text)
  creation_case = make_a_creation_case_for_the_javascript_driver(
    "a real RSA presentation made in JavaScript through the helper route", rsa_identity.chain_text, {
      "kind": "helper_binary", "helper_binary_path": str(wrapper_path), "signing_device_type": "tpm", "expected_helper_sha256_hexadecimal": hashlib.sha256(wrapper_path.read_bytes()).hexdigest()}, challenge)
  outcome_of_javascript = create_a_presentation_in_javascript_through_the_adapter(creation_case, "c6_9_check_5_javascript")
  require(outcome_of_javascript["ok"] is True, f"the JavaScript library could not create the presentation: {outcome_of_javascript}")
  require(outcome_of_javascript["number_of_times_the_one_id_identity_signer_was_asked"] == 1 and outcome_of_javascript["messages_given_to_the_message_signer_hexadecimal"] == [message.hex()],
          "the JavaScript adapter did not ask the signer once with the message")
  require(read_the_argument_lists_that_the_test_double_logged(log_file_path) == [make_the_arguments_that_an_adapter_must_send_to_the_helper(message, "tpm")], "the JavaScript adapter sent other arguments to the helper")
  require(outcome_of_javascript["name_of_the_certificate_chain"] == "identity_certificate_chain" and outcome_of_javascript["leaf_certificate_subject_common_name"] == URN_OF_THE_TEST_IDENTITY_OF_THIS_GATE
          and outcome_of_javascript["sha256_hexadecimal_of_the_leaf_certificate_in_der_form"] == work_out_the_sha256_hexadecimal_of_the_first_certificate_of_a_chain(rsa_identity.chain_text),
          "the JavaScript adapter read another certificate")
  presentations = [("python", presentation_of_python), ("javascript", outcome_of_javascript["presentation"])]
  # ---- what the two presentations say, judged by this gate's own formulas and by snarkjs
  expected_nickname = work_out_the_nickname_of_a_secret_for_a_scope_text(presentation_of_python["scope"], world.secrets_by_position[0])
  signals_by_library: Dict[str, List[str]] = {}
  for made_by, presentation in presentations:
    require(presentation["challenge"] == challenge and int(presentation["nickname"], 16) == expected_nickname and presentation["list_root"] == presentation_of_python["list_root"],
            f"the {made_by} presentation does not say what this gate works out (challenge, the nickname of member 0 for its scope, the list root)")
    signals_by_library[made_by] = require_that_snarkjs_accepts_a_presentation_for_the_statement_that_this_gate_works_out(presentation, challenge, f"c6_9_check_5_{made_by}")
  require(presentation_of_python["scope"] == outcome_of_javascript["presentation"]["scope"], "the two presentations have different scopes")
  verdicts = require_that_both_verifiers_give_the_verdicts_that_the_specification_asks_for(
    presentations, level_b_helpers.make_the_base_options_of_a_verification_case(challenge), world.publisher_public_key_hexadecimal, world.signed_root_record, "c6_9_check_5_verify")
  evidence["check_5_real_presentations"] = {
    "python_route": "sdk (software identity of the gate, the oneid package's own signing function)", "javascript_route": "helper (the test double of the helper)", "seconds_of_the_python_presentation": round(seconds_of_python, 1),
    "seconds_of_the_javascript_presentation": round(outcome_of_javascript["seconds"], 1), "nine_public_signals_of_the_python_presentation": signals_by_library["python"], "verdicts_of_both_verifiers": verdicts}


# ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
# CHECK 6: THE RECORD of the real TPM signature, checked again offline with oracles that are not the library (the real device is not here when this gate runs).
# The record is made by tools/make_the_frozen_record_of_a_level_b_rsa_proof_signed_by_the_1id_identity_key_of_another_machine.py from what the machine `rog` reported (DECISIONS F58).
# `check_a_record_offline_without_running_any_proof_or_raise` is the part that needs no Groth16 machinery: it is also what check 8 runs against planted damage to the record.

FORMAT_TEXT_OF_THE_PUBLISHED_LIST_TYPED_HERE = "airs-zkpr-published-list-v1"
FORMAT_TEXT_OF_THE_SIGNED_ROOT_RECORD_TYPED_HERE = "airs-zkpr-signed-root-v1"
FORMAT_TEXT_OF_A_PRESENTATION_TYPED_HERE = "airs-zkpr-presentation-v1"
FORMAT_TEXT_OF_THE_DESCRIPTION_REPORT_OF_THE_KEY_MACHINE_TYPED_HERE = "airs-zkpr-one-id-identity-description-v1"
FORMAT_TEXT_OF_THE_SIGNATURE_REPORT_OF_THE_KEY_MACHINE_TYPED_HERE = "airs-zkpr-one-id-identity-signature-v1"
SCOPE_OF_THE_PRESENTATIONS_OF_THE_RECORDS_TYPED_HERE = "airs-ticket-v1|https://shop.example|2026-12"
MAXIMUM_SECONDS_THAT_THE_SIGNER_MAY_HAVE_TAKEN_IN_A_RECORD = 30  # the time limit of one helper run (the 1id SDK gives the helper 30 seconds, too)
MAXIMUM_SECONDS_THAT_ONE_PROOF_MAY_HAVE_TAKEN_IN_A_RECORD = 3600
NUMBER_OF_OCTETS_OF_AN_RSA_2048_SIGNATURE = 256
NAMES_OF_THE_MEMBERS_OF_A_MACHINE_DESCRIPTION_OF_A_RECORD = frozenset({"architecture", "python_implementation", "python_version", "release", "system", "version"})
NAMES_OF_THE_MEMBERS_OF_A_HELPER_VERSION_REPORT_OF_A_RECORD = frozenset({"binary", "sha256_hexadecimal_of_the_helper_file", "version"})
NAMES_OF_THE_MEMBERS_OF_A_DESCRIBE_REPORT_OF_A_RECORD = frozenset({
  "helper_binary_file_name", "helper_version_report", "machine", "machine_alias_given_by_the_caller", "made_at_unix_seconds", "public_identity_facts", "report_format",
  "sha256_hexadecimal_of_the_device_facing_module_file", "sha256_hexadecimal_of_this_driver_file"})
NAMES_OF_THE_MEMBERS_OF_A_SIGN_REPORT_OF_A_RECORD = frozenset({
  "agent_identity_urn", "algorithm_text_as_reported_by_the_signer_or_none", "challenge_wire_text", "helper_binary_file_name", "local_signing_device_type", "machine", "machine_alias_given_by_the_caller",
  "message_hexadecimal", "message_sha256_hexadecimal", "public_facts_reported_by_the_signer", "report_format", "route_name", "seconds_the_signer_took",
  "sha256_hexadecimal_of_the_device_facing_module_file", "sha256_hexadecimal_of_the_helper_file", "sha256_hexadecimal_of_this_driver_file", "signature_base64_of_the_octets",
  "signature_hexadecimal", "signature_octet_count", "signature_scheme_short_name_or_none_when_not_reported", "signed_at_unix_seconds"})
NAMES_OF_THE_MEMBERS_OF_THE_PUBLIC_IDENTITY_FACTS_OF_A_RECORD = frozenset({
  "agent_identity_urn", "certificate_chain_pem_texts_by_name", "enrolled_at", "hsm_key_reference", "identity_has_a_software_private_key_in_its_credentials_file", "key_algorithm",
  "local_signing_device_type", "trust_tier"})
NAMES_OF_THE_MEMBERS_OF_A_PRESENTATION_ENTRY_OF_A_RECORD = frozenset({"made_by", "messages_that_the_adapter_asked_the_message_signer_to_sign_hexadecimal", "presentation", "seconds_of_the_proof"})
NAMES_OF_THE_MEMBERS_OF_A_PRESENTATION_TYPED_HERE = frozenset({"challenge", "format", "list", "list_root", "nickname", "proof", "recipe", "scope"})
NAMES_OF_THE_MEMBERS_OF_THE_VERIFIER_OPTIONS_OF_A_RECORD = frozenset({
  "expected_challenge", "maximum_root_age_in_seconds", "minimum_list_size", "nickname_period", "now_unix_seconds", "relying_party_origin"})
NAMES_OF_THE_MEMBERS_OF_A_PUBLISHED_LIST_FILE_TYPED_HERE = frozenset({"entries", "format", "list_name", "list_version"})
NAMES_OF_THE_MEMBERS_OF_A_SIGNED_ROOT_RECORD_TYPED_HERE = frozenset({"entry_count", "format", "issued_at", "list_name", "list_version", "publisher_public_key", "root", "signature", "tree_depth"})


class FactsThatTheGateWorkedOutFromARecord(NamedTuple):
  record: Dict[str, Any]
  certificates_of_the_identity_chain: List[CertificateReadByTheGate]
  message_octets: bytes
  digest_octets: bytes
  signature_octets: bytes
  list_entries_as_numbers: List[int]
  merkle_root_of_the_list: int
  list_leaf_of_member_zero: int
  nickname_of_member_zero: int
  secret_scalar_of_member_zero: int


# The one member name that has a secret-like word (`private`) and may stay: the describe report of the key machine states in it that the credentials file holds NO software private key. It is accepted
# only while its value is the boolean false (a true or any other value is refused like any member with a secret-like name). Renaming it would change the driver, whose hash the record pins.
NAMES_OF_THE_MEMBERS_THAT_MAY_HAVE_A_SECRET_LIKE_WORD_IN_THEIR_NAMES_ONLY_WHILE_THEIR_VALUE_IS_FALSE = frozenset({"identity_has_a_software_private_key_in_its_credentials_file"})


def list_the_names_and_values_of_all_members_inside(value: Any) -> List[Tuple[str, Any]]:
  """Every member (its name and its value) of every object inside `value`, however deep (the items of lists are searched, text values are not)."""
  members: List[Tuple[str, Any]] = []
  if isinstance(value, dict):
    for member_name, member in value.items():
      members.append((member_name, member))
      members.extend(list_the_names_and_values_of_all_members_inside(member))
  elif isinstance(value, list):
    for item in value:
      members.extend(list_the_names_and_values_of_all_members_inside(item))
  return members


def require_exactly_these_members(description: str, value: Any, expected_names: frozenset) -> None:
  require(isinstance(value, dict), f"{description} is not an object")
  require(set(value) == set(expected_names), f"{description} has the members {sorted(value)}; it must have exactly the members {sorted(expected_names)}")


def read_a_lowercase_hexadecimal_text_of_exact_octet_count_or_raise(description: str, value: Any, octet_count: int) -> bytes:
  require(isinstance(value, str) and re.fullmatch("[0-9a-f]{%d}" % (2 * octet_count), value) is not None, f"{description} is not {2 * octet_count} lowercase hexadecimal digits")
  return bytes.fromhex(value)


def is_a_real_number_that_is_not_a_boolean(value: Any) -> bool:
  return isinstance(value, (int, float)) and not isinstance(value, bool)


def read_and_check_the_certificate_chain_of_a_record_or_raise(chain_pem_text: str, description: str) -> List[CertificateReadByTheGate]:
  """The gate's own DER reader and textbook RSA; anything that the reader cannot take apart is a refusal of this gate (the reader is strict, and a damaged certificate is not always damaged in a way
  that its own checks name)."""
  try:
    return check_a_certificate_chain_with_textbook_rsa_or_raise(chain_pem_text)
  except (ValueError, IndexError, UnicodeError, TypeError) as problem:
    raise AssertionError(f"{description}: the certificate chain cannot be read by the DER reader of this gate ({type(problem).__name__})") from None


def work_out_the_merkle_root_of_leaves_with_the_gates_own_poseidon(leaves: List[int], tree_depth: int) -> int:
  """spec/hash_domain_separation_labels.json `tree_node`: node = H(label, left, right). A position that holds no leaf holds the reserved value 0, and an empty subtree of height h is
  H(label, empty(h-1), empty(h-1)). Only the nodes above the real leaves are hashed (a tree of depth 20 has 2^20 positions)."""
  require(len(leaves) >= 1 and len(leaves) <= (1 << tree_depth), "the number of leaves does not fit a tree of this depth")
  label = label_value_of_a_label_name("tree_node")
  empty_subtree_roots = [0]
  for _ in range(tree_depth):
    empty_subtree_roots.append(poseidon_of([label, empty_subtree_roots[-1], empty_subtree_roots[-1]]))
  level = list(leaves)
  for height in range(tree_depth):
    if len(level) % 2 == 1:
      level.append(empty_subtree_roots[height])
    level = [poseidon_of([label, level[position], level[position + 1]]) for position in range(0, len(level), 2)]
  require(len(level) == 1, "the tree did not end in one root")
  return level[0]


def get_the_merkle_root_of_a_published_list_text(published_list_text: str, leaves: List[int], tree_depth: int) -> int:
  """Worked out once for each distinct list text (the planted damage of check 8 mostly leaves the list as it is)."""
  return remember_the_result_of(f"merkle_root_of_{hashlib.sha256(published_list_text.encode('utf-8')).hexdigest()}_{tree_depth}", lambda: work_out_the_merkle_root_of_leaves_with_the_gates_own_poseidon(leaves, tree_depth))


def verify_the_ed25519_signature_of_a_signed_root_record_with_openssl_or_raise(signed_root_record: Dict[str, Any], description: str) -> None:
  try:
    signed_text_octets = compute_signed_text_octets_of_root_record_fields(signed_root_record)
  except SignedRootRecordError as problem:
    raise AssertionError(f"{description}: the signed root record is not canonical ({problem})") from None
  publisher_public_key = ed25519.Ed25519PublicKey.from_public_bytes(read_a_lowercase_hexadecimal_text_of_exact_octet_count_or_raise(f"{description}: the publisher key of the signed root record", signed_root_record["publisher_public_key"], 32))
  signature_octets = read_a_lowercase_hexadecimal_text_of_exact_octet_count_or_raise(f"{description}: the signature of the signed root record", signed_root_record["signature"], 64)
  try:
    publisher_public_key.verify(signature_octets, signed_text_octets)
  except InvalidSignature:
    raise AssertionError(f"{description}: the Ed25519 signature of the signed root record does not verify (OpenSSL through `cryptography`)") from None


def check_a_record_offline_without_running_any_proof_or_raise(record_text: str, description: str) -> FactsThatTheGateWorkedOutFromARecord:
  """Everything about a record that needs no Groth16 machinery. Order matters to check 8 (it plants one damage at a time and expects the refusal that names that damage): the text, then the member names,
  then each section in turn."""
  # ---- the text: no secret pattern of the release tool, strict JSON, no member whose name says that it could hold a secret, exactly the members that this gate knows
  record_octets = record_text.encode("utf-8")
  for rule_name, expression in release_tool.SECRET_RULES:
    require(expression.search(record_octets) is None, f"{description} matches the secret pattern {rule_name!r} of the release tool")
  record = read_strict_json_text(record_text, description)
  for member_name, member_value in list_the_names_and_values_of_all_members_inside(record):
    if member_name in NAMES_OF_THE_MEMBERS_THAT_MAY_HAVE_A_SECRET_LIKE_WORD_IN_THEIR_NAMES_ONLY_WHILE_THEIR_VALUE_IS_FALSE and member_value is False:
      continue
    words_of_the_member_name = member_name.split("_")
    for secret_like_word in WORDS_THAT_A_MEMBER_NAME_MUST_NOT_CONTAIN:
      require(secret_like_word not in words_of_the_member_name, f"{description} has a member named {member_name!r}, which has the secret-like word {secret_like_word!r} in its name")
  require_exactly_these_members(description, record, NAMES_OF_THE_MEMBERS_OF_A_RECORD)
  require(record["record_format"] == FORMAT_TEXT_OF_A_RECORD, f"{description} has the record format {record['record_format']!r}")
  require(record["hardware_key_type_name"] == NAME_OF_THE_HARDWARE_KEY_TYPE, f"{description} names the hardware key type {record['hardware_key_type_name']!r}")
  require(record["recipe_name"] == NAME_OF_THE_RECIPE, f"{description} names the recipe {record['recipe_name']!r}")
  require(record["parameters_directory"] == NAME_OF_THE_PARAMETERS_DIRECTORY, f"{description} names the parameters directory {record['parameters_directory']!r}")
  for member_name in ("how_the_presentations_were_made", "test_data_warning", "what_the_record_does_and_does_not_show"):
    require(isinstance(record[member_name], str) and record[member_name] != "", f"{description}: the member {member_name} is not a text")
  require(record["test_data_warning"].startswith("TEST DATA ONLY."), f"{description}: the test data warning does not begin with 'TEST DATA ONLY.'")
  for phrase_that_must_be_said in (TEXT_THAT_THE_RECORD_MUST_CONTAIN_TO_SAY_WHAT_IT_DOES_NOT_SHOW, TEXT_THAT_THE_RECORD_MUST_CONTAIN_TO_SAY_THAT_THE_ROOT_IS_NOT_TRUSTED,
                                   TEXT_THAT_THE_RECORD_MUST_CONTAIN_TO_SAY_THAT_THE_FILLER_KEYS_ARE_NOT_CLAIMED):
    require(phrase_that_must_be_said in record["what_the_record_does_and_does_not_show"], f"{description}: the text of what the record does and does not show does not say {phrase_that_must_be_said!r}")
  # ---- the identity and its certificate chain (this gate's own DER reader and textbook RSA; the root is NOT trusted)
  identity = record["identity"]
  require_exactly_these_members(f"{description} / identity", identity, NAMES_OF_THE_MEMBERS_OF_THE_IDENTITY_OF_A_RECORD)
  urn = identity["agent_identity_urn"]
  require(isinstance(urn, str) and re.fullmatch(PATTERN_OF_AN_IDENTITY_URN, urn) is not None, f"{description}: {urn!r} is not an identity URN")
  chain_texts_by_name = identity["certificate_chain_pem_texts_by_name"]
  require(isinstance(chain_texts_by_name, dict) and len(chain_texts_by_name) >= 1 and all(isinstance(text, str) for text in chain_texts_by_name.values()),
          f"{description}: the certificate chains of the identity are not a mapping from names to texts")
  name_of_the_chain = identity["name_of_the_certificate_chain_whose_leaf_is_the_key"]
  require(isinstance(name_of_the_chain, str) and name_of_the_chain in chain_texts_by_name, f"{description}: the chain {name_of_the_chain!r} that holds the key is not among the chains of the identity")
  certificates = read_and_check_the_certificate_chain_of_a_record_or_raise(chain_texts_by_name[name_of_the_chain], description)
  require(len(certificates) >= 2, f"{description}: the chain of the key holds only the leaf certificate (no certificate behind it)")
  leaf = certificates[0]
  require(leaf.subject_common_name == urn, f"{description}: the subject common name of the leaf certificate ({leaf.subject_common_name!r}) is not the identity URN {urn!r}")
  require(identity["leaf_certificate_subject_common_name"] == urn,
          f"{description}: the member leaf_certificate_subject_common_name of the identity ({identity['leaf_certificate_subject_common_name']!r}) is not the identity URN {urn!r}")
  try:
    names_in_the_subject_alternative_name = x509.load_der_x509_certificate(leaf.whole_der).extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.UniformResourceIdentifier)
  except x509.ExtensionNotFound:
    names_in_the_subject_alternative_name = []
  require(urn in names_in_the_subject_alternative_name, f"{description}: the subject alternative name of the leaf certificate does not hold the identity URN {urn!r} (OpenSSL through `cryptography` reads {names_in_the_subject_alternative_name})")
  require(leaf.rsa_modulus_or_none is not None and leaf.rsa_modulus_or_none.bit_length() == 2048 and leaf.rsa_public_exponent_or_none == 65537,
          f"{description}: the key of the leaf certificate is not an RSA key of 2048 bits with the public exponent 65537")
  require(hashlib.sha256(leaf.whole_der).hexdigest() == identity["sha256_hexadecimal_of_the_leaf_certificate_in_der_form"], f"{description}: the sha256 of the leaf certificate is not the sha256 in the record")
  device_kind = identity["local_signing_device_type"]
  require(isinstance(device_kind, str) and device_kind in EXPECTATIONS_OF_THE_DEVICE_KINDS, f"{description}: the identity names the device kind {device_kind!r}, for which this gate has no expectations")
  expectations_of_the_device_kind = EXPECTATIONS_OF_THE_DEVICE_KINDS[device_kind]
  require(identity["key_algorithm"] == expectations_of_the_device_kind["key_algorithm"], f"{description}: the key algorithm of the identity is {identity['key_algorithm']!r}, not {expectations_of_the_device_kind['key_algorithm']!r}")
  require(ask_the_one_id_sdk_for_the_local_signing_device_type(identity["hsm_key_reference"], identity["trust_tier"], identity["key_algorithm"], False) == device_kind,
          f"{description}: the local signing device type of the identity is not the one that the rule of the real 1id SDK gives for the facts of the identity")
  require(isinstance(identity["enrolled_at"], str) and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", identity["enrolled_at"]) is not None, f"{description}: the enrolment time of the identity is not a UTC time text")
  # ---- the key, the message and the signature (textbook RSASSA, OpenSSL and the library must all accept it)
  expected_public_json_web_key = {"kty": "RSA", "n": encode_an_integer_as_unpadded_base64url_text(leaf.rsa_modulus_or_none), "e": encode_an_integer_as_unpadded_base64url_text(leaf.rsa_public_exponent_or_none)}
  require(record["public_json_web_key"] == expected_public_json_web_key, f"{description}: the public JSON Web Key of the record is not the key of the leaf certificate")
  challenge = record["challenge_wire_text"]
  require(isinstance(challenge, str) and re.fullmatch("0x[0-9a-f]{64}", challenge) is not None and 0 < int(challenge, 16) < BN254_SCALAR_FIELD_PRIME,
          f"{description}: the challenge is not a nonzero field element in wire form")
  message_octets = work_out_the_message_octets_of_a_challenge(challenge)
  digest_octets = hashlib.sha256(message_octets).digest()
  require(record["signed_message_hexadecimal"] == message_octets.hex(), f"{description}: the signed message of the record is not the Level B message of its challenge")
  require(record["signed_message_digest_hexadecimal"] == digest_octets.hex(), f"{description}: the digest of the signed message in the record is not the SHA-256 of the message")
  signature_octets = read_a_lowercase_hexadecimal_text_of_exact_octet_count_or_raise(f"{description}: the signature of the record", record["signature_hexadecimal"], NUMBER_OF_OCTETS_OF_AN_RSA_2048_SIGNATURE)
  require(verify_an_rsassa_pkcs1_v1_5_sha256_signature_with_the_textbook_algorithm(leaf.rsa_modulus_or_none, leaf.rsa_public_exponent_or_none, message_octets, signature_octets),
          f"{description}: the textbook RSASSA-PKCS1-v1_5 of this gate refuses the signature of the record under the key of the leaf certificate")
  try:
    rsa.RSAPublicNumbers(leaf.rsa_public_exponent_or_none, leaf.rsa_modulus_or_none).public_key().verify(signature_octets, message_octets, padding.PKCS1v15(), hashes.SHA256())
  except InvalidSignature:
    raise AssertionError(f"{description}: OpenSSL (through `cryptography`) refuses the signature of the record under the key of the leaf certificate") from None
  require(verify_a_hardware_signature_over_the_challenge_digest(make_an_rsa_2048_hardware_public_key_or_refuse(leaf.rsa_modulus_or_none, leaf.rsa_public_exponent_or_none), digest_octets, signature_octets),
          f"{description}: the library refuses the signature of the record under the key of the leaf certificate")
  # ---- what the key machine reported
  key_machine = record["key_machine"]
  require_exactly_these_members(f"{description} / key_machine", key_machine, NAMES_OF_THE_MEMBERS_OF_THE_KEY_MACHINE_OF_A_RECORD)
  describe_report, sign_report, helper_version_report = key_machine["describe_report"], key_machine["sign_report"], key_machine["helper_version_report"]
  require_exactly_these_members(f"{description} / key_machine / describe_report", describe_report, NAMES_OF_THE_MEMBERS_OF_A_DESCRIBE_REPORT_OF_A_RECORD)
  require_exactly_these_members(f"{description} / key_machine / sign_report", sign_report, NAMES_OF_THE_MEMBERS_OF_A_SIGN_REPORT_OF_A_RECORD)
  require_exactly_these_members(f"{description} / key_machine / helper_version_report", helper_version_report, NAMES_OF_THE_MEMBERS_OF_A_HELPER_VERSION_REPORT_OF_A_RECORD)
  require_exactly_these_members(f"{description} / key_machine / describe_report / helper_version_report", describe_report["helper_version_report"], NAMES_OF_THE_MEMBERS_OF_A_HELPER_VERSION_REPORT_OF_A_RECORD)
  public_identity_facts = describe_report["public_identity_facts"]
  require_exactly_these_members(f"{description} / key_machine / describe_report / public_identity_facts", public_identity_facts, NAMES_OF_THE_MEMBERS_OF_THE_PUBLIC_IDENTITY_FACTS_OF_A_RECORD)
  for machine_description in (key_machine["machine"], describe_report["machine"], sign_report["machine"]):
    require_exactly_these_members(f"{description} / a description of the key machine", machine_description, NAMES_OF_THE_MEMBERS_OF_A_MACHINE_DESCRIPTION_OF_A_RECORD)
  require(key_machine["machine"] == describe_report["machine"] == sign_report["machine"], f"{description}: the descriptions of the key machine in the record, in its describe report and in its sign report differ")
  require(key_machine["machine"]["system"] == expectations_of_the_device_kind["operating_system_name"], f"{description}: the key machine runs {key_machine['machine']['system']!r}, not {expectations_of_the_device_kind['operating_system_name']!r}")
  require(isinstance(key_machine["machine_alias"], str) and key_machine["machine_alias"] != "" and describe_report["machine_alias_given_by_the_caller"] == key_machine["machine_alias"] == sign_report["machine_alias_given_by_the_caller"],
          f"{description}: the machine alias of the record, of its describe report and of its sign report differ")
  for member_name in ("agent_identity_urn", "certificate_chain_pem_texts_by_name", "enrolled_at", "hsm_key_reference", "key_algorithm", "local_signing_device_type", "trust_tier"):
    require(public_identity_facts[member_name] == identity[member_name], f"{description}: the describe report and the identity of the record differ in {member_name}")
  require(public_identity_facts["identity_has_a_software_private_key_in_its_credentials_file"] is False, f"{description}: the describe report says that the identity holds a software private key in its credentials file")
  require(describe_report["report_format"] == FORMAT_TEXT_OF_THE_DESCRIPTION_REPORT_OF_THE_KEY_MACHINE_TYPED_HERE, f"{description}: the describe report has the format {describe_report['report_format']!r}")
  require(sign_report["report_format"] == FORMAT_TEXT_OF_THE_SIGNATURE_REPORT_OF_THE_KEY_MACHINE_TYPED_HERE, f"{description}: the sign report has the format {sign_report['report_format']!r}")
  require(sign_report["agent_identity_urn"] == urn, f"{description}: the sign report names another identity than the record")
  require(sign_report["challenge_wire_text"] == challenge, f"{description}: the sign report names another challenge than the record")
  require(sign_report["message_hexadecimal"] == message_octets.hex() and sign_report["message_sha256_hexadecimal"] == digest_octets.hex(), f"{description}: the message in the sign report is not the signed message of the record")
  require(sign_report["signature_hexadecimal"] == record["signature_hexadecimal"], f"{description}: the signature in the sign report is not the signature of the record")
  try:
    signature_octets_from_base64 = base64.b64decode(sign_report["signature_base64_of_the_octets"], validate=True)
  except (ValueError, TypeError):
    signature_octets_from_base64 = b""
  require(signature_octets_from_base64 == signature_octets, f"{description}: the base64 signature in the sign report is not the signature of the record")
  require(type(sign_report["signature_octet_count"]) is int and sign_report["signature_octet_count"] == len(signature_octets), f"{description}: the signature octet count in the sign report is not the length of the signature")
  require(sign_report["route_name"] == expectations_of_the_device_kind["route_name"], f"{description}: the route of the signature is {sign_report['route_name']!r}, not {expectations_of_the_device_kind['route_name']!r}")
  require(sign_report["local_signing_device_type"] == device_kind, f"{description}: the sign report names another device kind than the identity")
  require(sign_report["algorithm_text_as_reported_by_the_signer_or_none"] == expectations_of_the_device_kind["algorithm_text"],
          f"{description}: the signer reported the algorithm {sign_report['algorithm_text_as_reported_by_the_signer_or_none']!r}, not {expectations_of_the_device_kind['algorithm_text']!r}")
  require(sign_report["signature_scheme_short_name_or_none_when_not_reported"] == expectations_of_the_device_kind["signature_scheme_short_name"],
          f"{description}: the signature scheme is {sign_report['signature_scheme_short_name_or_none_when_not_reported']!r}, not {expectations_of_the_device_kind['signature_scheme_short_name']!r}")
  public_facts_of_the_signer = sign_report["public_facts_reported_by_the_signer"]
  name_of_the_public_fact = expectations_of_the_device_kind["name_of_the_public_fact"]
  require(isinstance(public_facts_of_the_signer, dict) and set(public_facts_of_the_signer) == {name_of_the_public_fact} and isinstance(public_facts_of_the_signer[name_of_the_public_fact], str)
          and re.fullmatch(expectations_of_the_device_kind["pattern_of_the_public_fact"], public_facts_of_the_signer[name_of_the_public_fact]) is not None,
          f"{description}: the public facts that the signer reported are not exactly one {name_of_the_public_fact} in the form {expectations_of_the_device_kind['pattern_of_the_public_fact']}")
  require(sign_report["helper_binary_file_name"] == describe_report["helper_binary_file_name"] == expectations_of_the_device_kind["helper_binary_file_name"],
          f"{description}: the helper file name is not {expectations_of_the_device_kind['helper_binary_file_name']!r} in both reports")
  signed_at_unix_seconds = sign_report["signed_at_unix_seconds"]
  require(type(signed_at_unix_seconds) is int and type(describe_report["made_at_unix_seconds"]) is int and describe_report["made_at_unix_seconds"] <= signed_at_unix_seconds,
          f"{description}: the times of the describe report and of the sign report are not whole seconds in this order")
  for position_in_the_chain, certificate in enumerate(certificates):
    require(certificate.not_before_unix_seconds <= signed_at_unix_seconds <= certificate.not_after_unix_seconds,
            f"{description}: certificate {position_in_the_chain} of the chain was not valid when the signature was made (the validity is judged at that time, not at the time of this gate)")
  seconds_the_signer_took = key_machine["seconds_the_signer_took"]
  require(is_a_real_number_that_is_not_a_boolean(seconds_the_signer_took) and 0 < seconds_the_signer_took <= MAXIMUM_SECONDS_THAT_THE_SIGNER_MAY_HAVE_TAKEN_IN_A_RECORD and sign_report["seconds_the_signer_took"] == seconds_the_signer_took,
          f"{description}: the seconds that the signer took are not one number between 0 and {MAXIMUM_SECONDS_THAT_THE_SIGNER_MAY_HAVE_TAKEN_IN_A_RECORD} in both places")
  # ---- the files that made the record are the files of this tree, and the helper is one helper
  sha256_of_the_device_facing_file_of_this_tree = hashlib.sha256(THE_DEVICE_FACING_FILE_OF_PYTHON.read_bytes()).hexdigest()
  sha256_of_the_driver_file_of_this_tree = hashlib.sha256(THE_DRIVER_FOR_THE_KEY_MACHINE.read_bytes()).hexdigest()
  for place, sha256_in_the_record in (("key_machine", key_machine["sha256_hexadecimal_of_the_device_facing_module_file"]), ("describe_report", describe_report["sha256_hexadecimal_of_the_device_facing_module_file"]),
                                      ("sign_report", sign_report["sha256_hexadecimal_of_the_device_facing_module_file"])):
    require(sha256_in_the_record == sha256_of_the_device_facing_file_of_this_tree,
            f"{description}: the device-facing module that made the record ({place}: sha256 {sha256_in_the_record}) is not the file of this tree ({sha256_of_the_device_facing_file_of_this_tree}); a changed file needs a new record (DECISIONS F58)")
  for place, sha256_in_the_record in (("key_machine", key_machine["sha256_hexadecimal_of_the_driver_file"]), ("describe_report", describe_report["sha256_hexadecimal_of_this_driver_file"]),
                                      ("sign_report", sign_report["sha256_hexadecimal_of_this_driver_file"])):
    require(sha256_in_the_record == sha256_of_the_driver_file_of_this_tree,
            f"{description}: the driver that made the record ({place}: sha256 {sha256_in_the_record}) is not the file of this tree ({sha256_of_the_driver_file_of_this_tree}); a changed file needs a new record (DECISIONS F58)")
  sha256_of_the_helper_file = read_a_lowercase_hexadecimal_text_of_exact_octet_count_or_raise(f"{description}: the helper file hash of the key machine", key_machine["sha256_hexadecimal_of_the_helper_file"], 32).hex()
  for place, sha256_in_the_record in (("helper_version_report", helper_version_report["sha256_hexadecimal_of_the_helper_file"]), ("describe_report / helper_version_report", describe_report["helper_version_report"]["sha256_hexadecimal_of_the_helper_file"]),
                                      ("sign_report", sign_report["sha256_hexadecimal_of_the_helper_file"])):
    require(sha256_in_the_record == sha256_of_the_helper_file, f"{description}: the helper file hash in {place} is not the helper file hash of the key machine (the record must name one helper)")
  require(describe_report["helper_version_report"] == helper_version_report, f"{description}: the helper version report of the describe report is not the one of the key machine")
  require(helper_version_report["binary"] == expectations_of_the_device_kind["helper_program_name"], f"{description}: the helper reports itself as {helper_version_report['binary']!r}, not {expectations_of_the_device_kind['helper_program_name']!r}")
  version_match = re.fullmatch(r"([0-9]+)\.([0-9]+)\.([0-9]+)", str(helper_version_report["version"]))
  require(version_match is not None, f"{description}: the helper version {helper_version_report['version']!r} is not three numbers")
  from oneid import helper as one_id_sdk_helper  # noqa: PLC0415
  require(tuple(int(part) for part in version_match.groups()) >= tuple(one_id_sdk_helper.MINIMUM_ONEID_ENROLL_HELPER_VERSION),
          f"{description}: the helper version {helper_version_report['version']} is older than the minimum that the real 1id SDK accepts ({one_id_sdk_helper.MINIMUM_ONEID_ENROLL_HELPER_VERSION})")
  # ---- the world: the list, its leaf of member 0, its root, its signed root record and the nickname of member 0
  world = record["world"]
  require_exactly_these_members(f"{description} / world", world, NAMES_OF_THE_MEMBERS_OF_THE_WORLD_OF_A_RECORD)
  for member_name, typed_value in (("world_name", NAME_OF_THE_WORLD_OF_THE_RECORDS), ("number_of_members", NUMBER_OF_MEMBERS_OF_THE_WORLD_OF_THE_RECORDS), ("tree_depth", TREE_DEPTH_OF_THE_WORLD_OF_THE_RECORDS),
                                   ("position_of_the_member_whose_key_is_the_identity_key", POSITION_OF_THE_IDENTITY_KEY_IN_THE_LIST)):
    require(type(world[member_name]) is type(typed_value) and world[member_name] == typed_value, f"{description}: the world member {member_name} is {world[member_name]!r}; this gate expects {typed_value!r}")
  published_list_text = world["published_list_text"]
  require(isinstance(published_list_text, str), f"{description}: the published list is not a text")
  list_document = read_strict_json_text(published_list_text, f"{description} / the published list")
  require_exactly_these_members(f"{description} / the published list", list_document, NAMES_OF_THE_MEMBERS_OF_A_PUBLISHED_LIST_FILE_TYPED_HERE)
  require(list_document["format"] == FORMAT_TEXT_OF_THE_PUBLISHED_LIST_TYPED_HERE, f"{description}: the published list has the format {list_document['format']!r}")
  require(list_document["list_name"] == world["list_name"] and type(list_document["list_version"]) is int and list_document["list_version"] == world["list_version"], f"{description}: the name or the version of the published list is not the one of the world")
  entry_texts = list_document["entries"]
  require(isinstance(entry_texts, list) and len(entry_texts) == world["number_of_members"], f"{description}: the published list does not hold {world['number_of_members']} entries")
  list_entries_as_numbers: List[int] = []
  for position_in_the_list, entry_text in enumerate(entry_texts):
    require(isinstance(entry_text, str) and re.fullmatch("0x[0-9a-f]{64}", entry_text) is not None and 0 < int(entry_text, 16) < BN254_SCALAR_FIELD_PRIME,
            f"{description}: entry {position_in_the_list} of the published list is not a nonzero field element in wire form")
    list_entries_as_numbers.append(int(entry_text, 16))
  require(len(set(list_entries_as_numbers)) == len(list_entries_as_numbers), f"{description}: the published list holds an entry twice")
  try:
    text_that_the_library_renders = render_published_list_text(PublishedList(world["list_name"], world["list_version"], list_entries_as_numbers))
  except Exception as problem:  # the library refuses a list name or a version that it cannot take: a refusal of this gate, with the library's own class name
    raise AssertionError(f"{description}: the library cannot render the published list ({type(problem).__name__})") from None
  require(text_that_the_library_renders == published_list_text, f"{description}: the text of the published list is not the canonical text that the library renders for its entries")
  secret_scalar_of_member_zero = phase_two_test_world_builder.derive_test_secret_from_seed_text_and_index(world["world_name"], POSITION_OF_THE_IDENTITY_KEY_IN_THE_LIST)
  entry_of_member_zero = compute_list_entry_from_public_key_point(derive_public_key_point_from_canonical_secret_scalar(secret_scalar_of_member_zero))
  list_leaf_of_member_zero = work_out_the_hardware_bound_leaf(entry_of_member_zero, work_out_the_key_hash_of_an_rsa_modulus(leaf.rsa_modulus_or_none))
  require(list_entries_as_numbers[POSITION_OF_THE_IDENTITY_KEY_IN_THE_LIST] == list_leaf_of_member_zero,
          f"{description}: the list entry at position 0 is not the hardware-bound leaf of member 0 (its R1 entry and the key hash of the leaf key of the identity certificate)")
  merkle_root_of_the_list = get_the_merkle_root_of_a_published_list_text(published_list_text, list_entries_as_numbers, world["tree_depth"])
  nickname_of_member_zero = work_out_the_nickname_of_a_secret_for_a_scope_text(SCOPE_OF_THE_PRESENTATIONS_OF_THE_RECORDS_TYPED_HERE, secret_scalar_of_member_zero)
  require(world["nickname_of_member_zero_wire_text"] == encode_field_element_as_wire_text(nickname_of_member_zero), f"{description}: the nickname of member 0 in the record is not the nickname that this gate works out for the scope of the presentations")
  signed_root_record = world["signed_root_record"]
  require_exactly_these_members(f"{description} / world / signed_root_record", signed_root_record, NAMES_OF_THE_MEMBERS_OF_A_SIGNED_ROOT_RECORD_TYPED_HERE)
  require(signed_root_record["format"] == FORMAT_TEXT_OF_THE_SIGNED_ROOT_RECORD_TYPED_HERE, f"{description}: the signed root record has the format {signed_root_record['format']!r}")
  require(signed_root_record["list_name"] == world["list_name"] and signed_root_record["list_version"] == world["list_version"] and signed_root_record["entry_count"] == len(list_entries_as_numbers)
          and signed_root_record["tree_depth"] == world["tree_depth"], f"{description}: the signed root record does not describe the list of the world (name, version, entry count, depth)")
  require(signed_root_record["root"] == encode_field_element_as_wire_text(merkle_root_of_the_list), f"{description}: the root of the signed root record is not the root that this gate works out from the published list")
  trusted_publisher_public_key_hexadecimal = world["trusted_publisher_public_key_hexadecimal"]
  require(signed_root_record["publisher_public_key"] == trusted_publisher_public_key_hexadecimal, f"{description}: the signed root record names another publisher key than the world")
  signing_seed_of_the_test_publisher = read_a_lowercase_hexadecimal_text_of_exact_octet_count_or_raise(
    f"{description}: the signing seed that the public seed text of the world gives", phase_two_test_world_builder.derive_test_publisher_signing_seed_hexadecimal(world["world_name"]), 32)
  public_key_of_the_test_publisher = ed25519.Ed25519PrivateKey.from_private_bytes(signing_seed_of_the_test_publisher).public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
  require(trusted_publisher_public_key_hexadecimal == public_key_of_the_test_publisher,
          f"{description}: the trusted publisher key is not the TEST key that the public seed text of the world gives (a record must never hold the key of a real publisher)")
  verify_the_ed25519_signature_of_a_signed_root_record_with_openssl_or_raise(signed_root_record, description)
  # ---- the options of the verifiers and the two presentations
  verifier_options = record["verifier_options"]
  require_exactly_these_members(f"{description} / verifier_options", verifier_options, NAMES_OF_THE_MEMBERS_OF_THE_VERIFIER_OPTIONS_OF_A_RECORD)
  require(verifier_options["expected_challenge"] == challenge, f"{description}: the verifier options expect another challenge than the record")
  require(build_scope_string_from_origin_and_period_text(verifier_options["relying_party_origin"], verifier_options["nickname_period"]) == SCOPE_OF_THE_PRESENTATIONS_OF_THE_RECORDS_TYPED_HERE,
          f"{description}: the origin and the period of the verifier options do not give the scope of the presentations")
  require(all(type(verifier_options[member_name]) is int for member_name in ("maximum_root_age_in_seconds", "minimum_list_size", "now_unix_seconds"))
          and 0 <= verifier_options["now_unix_seconds"] - signed_root_record["issued_at"] <= verifier_options["maximum_root_age_in_seconds"] and verifier_options["minimum_list_size"] <= signed_root_record["entry_count"],
          f"{description}: the clock, the root age or the minimum list size of the verifier options do not fit the signed root record")
  presentation_entries = record["presentations"]
  require(isinstance(presentation_entries, list) and [entry.get("made_by") if isinstance(entry, dict) else None for entry in presentation_entries] == list(NAMES_OF_THE_LIBRARIES_THAT_MADE_THE_PRESENTATIONS),
          f"{description}: the presentations are not one of each library, in the order {list(NAMES_OF_THE_LIBRARIES_THAT_MADE_THE_PRESENTATIONS)}")
  for entry in presentation_entries:
    made_by = entry["made_by"]
    require_exactly_these_members(f"{description} / the presentation entry of the {made_by} library", entry, NAMES_OF_THE_MEMBERS_OF_A_PRESENTATION_ENTRY_OF_A_RECORD)
    require(entry["messages_that_the_adapter_asked_the_message_signer_to_sign_hexadecimal"] == [message_octets.hex()], f"{description}: the {made_by} adapter did not ask the message signer once, with the signed message of the record")
    require(is_a_real_number_that_is_not_a_boolean(entry["seconds_of_the_proof"]) and 0 < entry["seconds_of_the_proof"] <= MAXIMUM_SECONDS_THAT_ONE_PROOF_MAY_HAVE_TAKEN_IN_A_RECORD,
            f"{description}: the seconds of the proof made by the {made_by} library are not a number between 0 and {MAXIMUM_SECONDS_THAT_ONE_PROOF_MAY_HAVE_TAKEN_IN_A_RECORD}")
    presentation = entry["presentation"]
    require_exactly_these_members(f"{description} / the presentation made by the {made_by} library", presentation, NAMES_OF_THE_MEMBERS_OF_A_PRESENTATION_TYPED_HERE)
    require(presentation["format"] == FORMAT_TEXT_OF_A_PRESENTATION_TYPED_HERE and presentation["recipe"] == NAME_OF_THE_RECIPE and presentation["list"] == world["list_name"],
            f"{description}: the presentation made by the {made_by} library does not name the format, the recipe and the list that this gate expects")
    require(presentation["challenge"] == challenge and presentation["scope"] == SCOPE_OF_THE_PRESENTATIONS_OF_THE_RECORDS_TYPED_HERE,
            f"{description}: the presentation made by the {made_by} library is not about the challenge and the scope of the record")
    require(presentation["list_root"] == encode_field_element_as_wire_text(merkle_root_of_the_list), f"{description}: the list root of the presentation made by the {made_by} library is not the root that this gate works out from the list")
    require(presentation["nickname"] == encode_field_element_as_wire_text(nickname_of_member_zero), f"{description}: the nickname of the presentation made by the {made_by} library is not the nickname of member 0")
    try:
      proof_document = json.loads(base64.b64decode(presentation["proof"], validate=True))
    except (ValueError, TypeError):
      proof_document = None
    require(isinstance(proof_document, dict) and proof_document.get("protocol") == "groth16" and proof_document.get("curve") == "bn128" and all(name in proof_document for name in ("pi_a", "pi_b", "pi_c")),
            f"{description}: the proof of the presentation made by the {made_by} library is not a base64 Groth16 proof document of the curve bn128")
  verification_key_path = PROJECT_ROOT / "parameters" / record["parameters_directory"] / "verification_key.json"
  require(record["verification_key_sha256_hexadecimal"] == hashlib.sha256(verification_key_path.read_bytes()).hexdigest(), f"{description}: the verification key of the record is not the verification key of the parameters of this tree")
  return FactsThatTheGateWorkedOutFromARecord(record, certificates, message_octets, digest_octets, signature_octets, list_entries_as_numbers, merkle_root_of_the_list, list_leaf_of_member_zero, nickname_of_member_zero,
                                               secret_scalar_of_member_zero)


def make_the_cases_that_replay_a_record_through_the_adapters_of_both_languages(record: Dict[str, Any]) -> List[Dict[str, Any]]:
  """The adapters of both languages read the key from the chain of the record and make the digest signer of the record's challenge; the message signer REPLAYS the recorded answer of the helper (it
  signs only the recorded message). The controls: the recorded signature offered for another challenge, the recorded signature with one flipped bit, the chain of another key, and a scheme that does not
  fit the key. All of them must be refused, for the reason that names them, by both languages."""
  identity, sign_report = record["identity"], record["key_machine"]["sign_report"]
  chain_texts_by_name = identity["certificate_chain_pem_texts_by_name"]
  name_of_the_chain = identity["name_of_the_certificate_chain_whose_leaf_is_the_key"]
  challenge = record["challenge_wire_text"]
  message_octets = bytes.fromhex(record["signed_message_hexadecimal"])
  signature_hexadecimal = record["signature_hexadecimal"]
  recorded_scheme = sign_report["signature_scheme_short_name_or_none_when_not_reported"]
  replay_of_the_record = {
    "kind": "replay", "message_hexadecimal": message_octets.hex(), "signature_hexadecimal": signature_hexadecimal, "signature_scheme_short_name_or_null": recorded_scheme,
    "algorithm_text_or_null": sign_report["algorithm_text_as_reported_by_the_signer_or_none"], "route_name": sign_report["route_name"], "local_signing_device_type": sign_report["local_signing_device_type"],
    "public_facts": sign_report["public_facts_reported_by_the_signer"]}
  signature_with_one_flipped_bit_hexadecimal = signature_hexadecimal[:-1] + format(int(signature_hexadecimal[-1], 16) ^ 1, "x")
  require(signature_with_one_flipped_bit_hexadecimal != signature_hexadecimal and len(signature_with_one_flipped_bit_hexadecimal) == len(signature_hexadecimal), "the signature with one flipped bit is not a changed signature of the same length")

  def make_a_digest_signer_case(name: str, chain_texts: Dict[str, str], challenge_text: str, message_signer_specification: Dict[str, Any], expect: Dict[str, Any]) -> Dict[str, Any]:
    digest_of_the_challenge = work_out_the_digest_of_a_challenge_with_hashlib(challenge_text)
    return {"name": name, "kind": "digest_signer", "certificate_chain_pem_texts_by_name": chain_texts, "challenge": challenge_text, "message_signer": message_signer_specification,
            "calls": [{"digest_kind": "hexadecimal", "digest_hexadecimal": digest_of_the_challenge.hex()}], "expect": expect}

  def make_the_expectation_of_a_refusal_by_the_digest_signer(reason_code: str, challenge_text: str) -> Dict[str, Any]:
    return {"ok": True, "calls": [{"ok": False, "reason_code": reason_code, "is_a_refusal_of_the_adapter": True}], "number_of_times_the_one_id_identity_signer_was_asked": 1, "reason_code_of_the_last_refusal": reason_code,
            "messages_given_to_the_message_signer_hexadecimal": [work_out_the_message_octets_of_a_challenge(challenge_text).hex()], "record_of_the_signature_that_was_returned": None}

  cases: List[Dict[str, Any]] = [
    {"name": "record: the adapters read the key of the leaf of the recorded chain", "kind": "read_the_public_key", "certificate_chain_pem_texts_by_name": chain_texts_by_name,
     "expect": {"ok": True, "key_type_name": record["hardware_key_type_name"], "json_web_key": record["public_json_web_key"], "name_of_the_certificate_chain": name_of_the_chain,
                "leaf_certificate_subject_common_name": identity["agent_identity_urn"], "sha256_hexadecimal_of_the_leaf_certificate_in_der_form": identity["sha256_hexadecimal_of_the_leaf_certificate_in_der_form"]}},
    make_a_digest_signer_case(
      "record: the recorded answer of the helper is accepted by the digest signer (it verifies the signature under the key of the chain)", chain_texts_by_name, challenge, replay_of_the_record,
      {"ok": True, "calls": [{"ok": True, "signature_hexadecimal": signature_hexadecimal}], "number_of_times_the_one_id_identity_signer_was_asked": 1, "reason_code_of_the_last_refusal": None,
       "messages_given_to_the_message_signer_hexadecimal": [message_octets.hex()], "message_octets_of_this_challenge_hexadecimal": message_octets.hex(),
       "digest_octets_of_this_challenge_hexadecimal": hashlib.sha256(message_octets).hexdigest(),
       "record_of_the_signature_that_was_returned": {
         "signature_hexadecimal": signature_hexadecimal, "signature_scheme_short_name": recorded_scheme, "algorithm_text": sign_report["algorithm_text_as_reported_by_the_signer_or_none"],
         "route_name": sign_report["route_name"], "local_signing_device_type": sign_report["local_signing_device_type"], "public_facts": sign_report["public_facts_reported_by_the_signer"]}}),
    make_a_digest_signer_case(
      "record: the recorded signature offered for another challenge is refused", chain_texts_by_name, CHALLENGE_OF_ANOTHER_REQUEST,
      {"kind": "octets", "signature_hexadecimal": signature_hexadecimal, "scheme_to_report": recorded_scheme},
      make_the_expectation_of_a_refusal_by_the_digest_signer("identity_signature_does_not_verify_under_the_identity_public_key", CHALLENGE_OF_ANOTHER_REQUEST)),
    make_a_digest_signer_case(
      "record: the recorded signature with one flipped bit is refused", chain_texts_by_name, challenge, {"kind": "octets", "signature_hexadecimal": signature_with_one_flipped_bit_hexadecimal, "scheme_to_report": recorded_scheme},
      make_the_expectation_of_a_refusal_by_the_digest_signer("identity_signature_does_not_verify_under_the_identity_public_key", challenge)),
    make_a_digest_signer_case(
      "record: the recorded answer with a scheme that does not fit the key is refused", chain_texts_by_name, challenge, dict(replay_of_the_record, signature_scheme_short_name_or_null="ES256"),
      make_the_expectation_of_a_refusal_by_the_digest_signer("signature_scheme_does_not_match_the_identity_key_type", challenge)),
    make_a_digest_signer_case(
      "record: the recorded answer under the chain of another key is refused", {"identity_certificate_chain": make_a_certificate_chain_text_with_a_leaf_for_a_public_key(get_another_rsa_2048_private_key().public_key(), identity["agent_identity_urn"])},
      challenge, replay_of_the_record, make_the_expectation_of_a_refusal_by_the_digest_signer("identity_signature_does_not_verify_under_the_identity_public_key", challenge))]
  return cases


def check_6_the_record_of_the_real_tpm_signature_checked_offline(evidence: Dict[str, Any]) -> None:
  check_the_textbook_rsassa_against_openssl_or_raise()
  names_of_the_files_in_the_directory = sorted(path.name for path in DIRECTORY_OF_THE_RECORDS.iterdir()) if DIRECTORY_OF_THE_RECORDS.is_dir() else []
  names_of_the_records_that_some_gate_checks = sorted(NAMES_OF_THE_RECORD_FILES_THAT_MUST_EXIST + NAMES_OF_THE_RECORD_FILES_IN_THE_SAME_DIRECTORY_THAT_ANOTHER_GATE_CHECKS)
  require(names_of_the_files_in_the_directory == names_of_the_records_that_some_gate_checks,
          f"the directory of the records holds {names_of_the_files_in_the_directory}; the gates know exactly {names_of_the_records_that_some_gate_checks} "
          f"(this gate checks {sorted(NAMES_OF_THE_RECORD_FILES_THAT_MUST_EXIST)}, another gate checks the rest; a new record needs its place in a gate)")
  evidence_of_the_records: Dict[str, Any] = {}
  for file_name in NAMES_OF_THE_RECORD_FILES_THAT_MUST_EXIST:
    started = time.time()
    facts = check_a_record_offline_without_running_any_proof_or_raise((DIRECTORY_OF_THE_RECORDS / file_name).read_text(encoding="utf-8"), file_name)
    record = facts.record
    seconds_of_the_offline_checks = time.time() - started
    # ---- both adapters, the same cases: the key is read from the chain, the recorded answer of the helper is taken, and every control is refused for its own reason
    label_of_this_record = "c6_9_check_6_" + re.sub("[^A-Za-z0-9_]", "_", file_name)
    cases = make_the_cases_that_replay_a_record_through_the_adapters_of_both_languages(record)
    require_that_both_languages_meet_every_expectation(cases, f"{label_of_this_record}_adapters")
    # ---- the two real proofs: snarkjs for the nine public signals that this gate works out itself, then the verifiers of both libraries
    presentations = [(entry["made_by"], entry["presentation"]) for entry in record["presentations"]]
    signals_by_library = {made_by: require_that_snarkjs_accepts_a_presentation_for_the_statement_that_this_gate_works_out(presentation, record["challenge_wire_text"], f"{label_of_this_record}_{made_by}")
                          for made_by, presentation in presentations}
    verdicts = require_that_both_verifiers_give_the_verdicts_that_the_specification_asks_for(
      presentations, dict(record["verifier_options"]), record["world"]["trusted_publisher_public_key_hexadecimal"], record["world"]["signed_root_record"], f"{label_of_this_record}_verify")
    evidence_of_the_records[file_name] = {
      "identity_urn": record["identity"]["agent_identity_urn"], "device_kind": record["identity"]["local_signing_device_type"], "number_of_certificates_in_the_chain": len(facts.certificates_of_the_identity_chain),
      "merkle_root_of_the_list_worked_out_by_the_gate": encode_field_element_as_wire_text(facts.merkle_root_of_the_list), "seconds_of_the_offline_checks": round(seconds_of_the_offline_checks, 1),
      "cases_of_the_adapters_met_by_both_languages": [one_case["name"] for one_case in cases], "nine_public_signals_that_snarkjs_accepted_for_each_presentation": signals_by_library,
      "verdicts_of_both_verifiers": verdicts}
  evidence["check_6_records"] = evidence_of_the_records


# ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
# CHECK 7: NO SECRET, SIGNATURE, KEY OR KEY HASH IN ANY ERROR TEXT. The refusals of both languages for the cases of checks 2 and 4 and for cases that are stuffed with secret-looking text are scanned for every
# form (hexadecimal, decimal, base64, base64url, truncated to a window of characters) of the private key, the public key, the key hash, the signatures, the message and its digest, and for the markers.

WINDOW_LENGTH_OF_A_LEAK_IN_CHARACTERS = 20
NAMES_OF_THE_OUTCOME_MEMBERS_THAT_HOLD_THE_TEXT_OF_AN_ERROR = frozenset({"message", "reason_code", "helper_error_code", "error_name"})
PIECES_OF_SECRET_LOOKING_TEXT_THAT_MUST_NEVER_BE_REPEATED = (
  MARKER_OF_A_SECRET_PIN_TYPED_HERE, "482915", "/home/someone", "private_key.pem", "was wrong for the key file", MARKER_OF_A_CLIENT_SECRET_TYPED_HERE, "MAILPAL-PASSWORD-MARKER-77c1",
  "ENCLAVE-KEY-DATA-MARKER-3b9d", "PRIVATE KEY")


def make_the_forms_in_which_octets_could_appear_in_a_text(octets: bytes) -> List[str]:
  base64_text = base64.b64encode(octets).decode("ascii")
  base64url_text = base64.urlsafe_b64encode(octets).decode("ascii")
  return [octets.hex(), octets.hex().upper(), str(int.from_bytes(octets, "big")), base64_text, base64_text.rstrip("="), base64url_text, base64url_text.rstrip("=")]


def require_that_the_forms_in_which_octets_could_appear_in_a_text_are_all_there() -> None:
  """The scanner of this check is only as good as its list of forms. The list is compared with seven forms that are typed here by hand for octets whose base64 and base64url texts differ and need padding (a form that
  is dropped from `make_the_forms_in_which_octets_could_appear_in_a_text` is found; so is one that is made wrongly)."""
  forms_typed_by_hand = ["fbefff0102", "FBEFFF0102", str(int("fbefff0102", 16)), "++//AQI=", "++//AQI", "--__AQI=", "--__AQI"]
  forms_that_are_made = make_the_forms_in_which_octets_could_appear_in_a_text(bytes([0xfb, 0xef, 0xff, 0x01, 0x02]))
  require(sorted(forms_that_are_made) == sorted(forms_typed_by_hand), f"the forms in which octets could appear in a text are {forms_that_are_made}, not the seven forms that are typed by hand {forms_typed_by_hand}")


def make_the_texts_that_an_error_about_an_identity_must_never_hold(identity: TestIdentityOfThisGate, message_octets: bytes) -> Dict[str, str]:
  """description -> a text of which no window of WINDOW_LENGTH_OF_A_LEAK_IN_CHARACTERS characters may appear in an error text. RSA signatures are deterministic, so the signatures that a refusal could
  repeat (the identity key's, another key's, the identity key's with one flipped bit) are known here; ECDSA signatures are not, and only the keys of a P-256 identity are listed."""
  texts: Dict[str, str] = {}

  def add_the_forms_of(description: str, octets: bytes) -> None:
    for position, form in enumerate(make_the_forms_in_which_octets_could_appear_in_a_text(octets)):
      require(len(form) >= WINDOW_LENGTH_OF_A_LEAK_IN_CHARACTERS, f"a form of {description} is shorter than a window")
      texts[f"{identity.name}: {description}, form {position}"] = form

  add_the_forms_of("the message", message_octets)
  add_the_forms_of("the digest of the message", hashlib.sha256(message_octets).digest())
  private_numbers = identity.private_key.private_numbers()
  if isinstance(identity.private_key, rsa.RSAPrivateKey):
    modulus = private_numbers.public_numbers.n
    add_the_forms_of("the modulus of the public key", modulus.to_bytes(256, "big"))
    add_the_forms_of("the private exponent", private_numbers.d.to_bytes(256, "big"))
    add_the_forms_of("the first prime", private_numbers.p.to_bytes(128, "big"))
    add_the_forms_of("the second prime", private_numbers.q.to_bytes(128, "big"))
    add_the_forms_of("the key hash of the public key", work_out_the_key_hash_of_an_rsa_modulus(modulus).to_bytes(32, "big"))
    signature_of_the_identity_key = identity.private_key.sign(message_octets, padding.PKCS1v15(), hashes.SHA256())
    add_the_forms_of("the signature of the identity key", signature_of_the_identity_key)
    add_the_forms_of("the signature of the identity key with one flipped bit", signature_of_the_identity_key[:-1] + bytes([signature_of_the_identity_key[-1] ^ 1]))
    add_the_forms_of("the signature of another key", get_another_rsa_2048_private_key().sign(message_octets, padding.PKCS1v15(), hashes.SHA256()))
  else:
    add_the_forms_of("the x coordinate of the public key", private_numbers.public_numbers.x.to_bytes(32, "big"))
    add_the_forms_of("the y coordinate of the public key", private_numbers.public_numbers.y.to_bytes(32, "big"))
    add_the_forms_of("the private scalar", private_numbers.private_value.to_bytes(32, "big"))
  texts[f"{identity.name}: the base64 body of the PEM text of the private key"] = "".join(line for line in identity.private_key_pem_text.splitlines() if not line.startswith("-----"))
  return texts


def list_the_windows_of_a_text(text: str) -> frozenset:
  return frozenset(text[start:start + WINDOW_LENGTH_OF_A_LEAK_IN_CHARACTERS] for start in range(0, len(text) - WINDOW_LENGTH_OF_A_LEAK_IN_CHARACTERS + 1))


def find_the_leaks_in_a_text(text: str, windows_of_the_candidates_by_description: Dict[str, frozenset]) -> List[str]:
  """The descriptions of the candidates of which at least one window is in `text` (the leaked text itself is never reported), and the pieces of secret-looking text that `text` repeats."""
  windows_of_the_text = list_the_windows_of_a_text(text)
  leaks = [description for description, windows in windows_of_the_candidates_by_description.items() if not windows_of_the_text.isdisjoint(windows)]
  leaks.extend(f"a piece of secret-looking text ({position_of_the_piece} in PIECES_OF_SECRET_LOOKING_TEXT_THAT_MUST_NEVER_BE_REPEATED)" for position_of_the_piece, piece in enumerate(PIECES_OF_SECRET_LOOKING_TEXT_THAT_MUST_NEVER_BE_REPEATED) if piece in text)
  return leaks


def list_the_error_texts_inside_an_outcome(outcome: Any) -> List[str]:
  texts: List[str] = []
  if isinstance(outcome, dict):
    for member_name, member in outcome.items():
      if member_name in NAMES_OF_THE_OUTCOME_MEMBERS_THAT_HOLD_THE_TEXT_OF_AN_ERROR and isinstance(member, str):
        texts.append(member)
      else:
        texts.extend(list_the_error_texts_inside_an_outcome(member))
  elif isinstance(outcome, list):
    for item in outcome:
      texts.extend(list_the_error_texts_inside_an_outcome(item))
  return texts


def count_the_failures_inside_an_outcome(outcome: Any) -> int:
  """Every object of the outcome that says `ok: false` is one failure (a digest signer case holds one for each refused call)."""
  count = 0
  if isinstance(outcome, dict):
    count += 1 if outcome.get("ok") is False else 0
    count += sum(count_the_failures_inside_an_outcome(member) for member in outcome.values())
  elif isinstance(outcome, list):
    count += sum(count_the_failures_inside_an_outcome(item) for item in outcome)
  return count


def require_that_the_scanner_for_leaks_can_say_yes(texts_by_description: Dict[str, str], windows_of_the_candidates_by_description: Dict[str, frozenset]) -> None:
  """The scanner is tested before it is trusted: a text that holds a piece of the middle of each candidate is flagged for that candidate, a text that repeats a piece of secret-looking text is flagged, and an
  ordinary refusal text is not."""
  for description, text in texts_by_description.items():
    piece_from_the_middle = text[3:3 + 2 * WINDOW_LENGTH_OF_A_LEAK_IN_CHARACTERS] if len(text) >= 3 + 2 * WINDOW_LENGTH_OF_A_LEAK_IN_CHARACTERS else text
    require(description in find_the_leaks_in_a_text(f"the signer said: {piece_from_the_middle} and then it stopped", windows_of_the_candidates_by_description), f"the scanner does not find a piece of the candidate {description!r}")
  for piece in PIECES_OF_SECRET_LOOKING_TEXT_THAT_MUST_NEVER_BE_REPEATED:
    require(find_the_leaks_in_a_text(f"the signer said: {piece} and then it stopped", windows_of_the_candidates_by_description) != [], f"the scanner does not find the piece {piece!r} of secret-looking text")
  # A text that is exactly one window of a candidate, and texts that have a window at their very start or very end: a scan that loses the first or the last window of a text would miss a leak that is only
  # as long as one window, and nothing above would notice.
  for description, text in texts_by_description.items():
    exactly_one_window_of_the_candidate = text[5:5 + WINDOW_LENGTH_OF_A_LEAK_IN_CHARACTERS]
    require(len(exactly_one_window_of_the_candidate) == WINDOW_LENGTH_OF_A_LEAK_IN_CHARACTERS, f"the candidate {description!r} is shorter than one window and a few characters")
    for text_that_has_a_window_at_its_edge in (exactly_one_window_of_the_candidate, f"the signer said: {exactly_one_window_of_the_candidate}", f"{exactly_one_window_of_the_candidate} was the last word of the signer"):
      require(description in find_the_leaks_in_a_text(text_that_has_a_window_at_its_edge, windows_of_the_candidates_by_description),
              f"the scanner does not find a window of the candidate {description!r} at the edge of a text of {len(text_that_has_a_window_at_its_edge)} characters")
  require(find_the_leaks_in_a_text("the signature of the signer does not verify under the public key of the identity; nothing was proved", windows_of_the_candidates_by_description) == [], "the scanner flags an ordinary refusal text")


def require_that_the_listing_of_the_error_texts_of_an_outcome_reads_every_kind_of_error_text() -> None:
  """The scan of check 7 reads the members that NAMES_OF_THE_OUTCOME_MEMBERS_THAT_HOLD_THE_TEXT_OF_AN_ERROR lists, in an outcome and in the objects and lists inside it. A name that is dropped from that list, or an
  object or a list that is not entered, would blind the scan to one kind of error text and no other control would notice: the outcome here holds one error text of each kind, at the top and further down."""
  outcome_with_one_text_of_each_kind = {
    "ok": False, "message": "text of a message", "reason_code": "text of a reason code", "helper_error_code": "text of a helper error code", "error_name": "text of an error name",
    "calls": [{"ok": False, "message": "text of a message in a list"}, {"deeper": {"reason_code": "text of a reason code in an object in a list"}}],
    "a_member_that_is_no_error_text": "text that is no error text", "number_of_times_the_signer_was_asked": 1}
  texts_that_are_listed = list_the_error_texts_inside_an_outcome(outcome_with_one_text_of_each_kind)
  require(sorted(texts_that_are_listed) == sorted(["text of a message", "text of a reason code", "text of a helper error code", "text of an error name", "text of a message in a list", "text of a reason code in an object in a list"]),
          f"the listing of the error texts of an outcome gives {texts_that_are_listed}, not the six texts that the outcome of this control holds")
  require(count_the_failures_inside_an_outcome(outcome_with_one_text_of_each_kind) == 2, "the count of the failures inside an outcome is not two for the outcome of this control (the top object and the first call say ok: false)")


def make_the_extra_cases_of_check_7() -> List[Dict[str, Any]]:
  """Two cases that the tables of checks 2 and 4 do not hold: a helper whose answer and standard error carry secret-looking text, and a helper that signs with another key (the digest signer refuses)."""
  message = work_out_the_message_octets_of_a_challenge(CHALLENGE_OF_THE_DIGEST_SIGNER_CASES)
  digest = work_out_the_digest_of_a_challenge_with_hashlib(CHALLENGE_OF_THE_DIGEST_SIGNER_CASES)
  rsa_identity = get_the_rsa_test_identity()
  wrapper_with_secret_looking_text, _ = make_a_wrapper_of_the_test_double_of_the_helper(
    "report_an_error_whose_text_and_standard_error_carry_secret_looking_text", make_a_fresh_scratch_subdirectory("double_check_7_secret_text"), rsa_identity.private_key_pem_text)
  wrapper_of_another_key, _ = make_a_wrapper_of_the_test_double_of_the_helper(
    "sign_with_the_other_private_key", make_a_fresh_scratch_subdirectory("double_check_7_other_key"), rsa_identity.private_key_pem_text, write_a_private_key_as_pkcs8_pem_text(get_another_rsa_2048_private_key()))
  refusal_because_the_signature_does_not_verify = "identity_signature_does_not_verify_under_the_identity_public_key"
  return [
    {"name": "check 7: the helper reports an error whose text and standard error carry secret-looking text", "kind": "sign_through_the_helper", "helper_binary_path": str(wrapper_with_secret_looking_text),
     "signing_device_type": "tpm", "message_hexadecimal": message.hex(), "expect": make_the_expectation_of_a_refusal("the_hardware_security_module_could_not_be_used_by_the_signer", "HSM_ACCESS_ERROR")},
    {"name": "check 7: the helper signs with another key and the digest signer refuses", "kind": "digest_signer", "certificate_chain_pem_texts_by_name": {"identity_certificate_chain": rsa_identity.chain_text},
     "challenge": CHALLENGE_OF_THE_DIGEST_SIGNER_CASES, "message_signer": {"kind": "helper_binary", "helper_binary_path": str(wrapper_of_another_key), "signing_device_type": "tpm"},
     "calls": [{"digest_kind": "hexadecimal", "digest_hexadecimal": digest.hex()}],
     "expect": {"ok": True, "calls": [{"ok": False, "reason_code": refusal_because_the_signature_does_not_verify, "is_a_refusal_of_the_adapter": True}], "number_of_times_the_one_id_identity_signer_was_asked": 1,
                "reason_code_of_the_last_refusal": refusal_because_the_signature_does_not_verify, "messages_given_to_the_message_signer_hexadecimal": [message.hex()], "record_of_the_signature_that_was_returned": None}}]


def check_7_no_secret_signature_key_or_key_hash_in_any_error_text(evidence: Dict[str, Any]) -> None:
  from airs_zero_knowledge_privacy_recipes.presentations.list_membership_presentations import PresentationCannotBeCreated  # noqa: PLC0415
  from oneid import exceptions as sdk_exceptions, helper as sdk_helper  # noqa: PLC0415
  rsa_identity, p256_identity = get_the_rsa_test_identity(), get_the_p256_test_identity()
  message = work_out_the_message_octets_of_a_challenge(CHALLENGE_OF_THE_DIGEST_SIGNER_CASES)
  require_that_the_forms_in_which_octets_could_appear_in_a_text_are_all_there()
  require_that_the_listing_of_the_error_texts_of_an_outcome_reads_every_kind_of_error_text()
  texts_that_must_never_appear = make_the_texts_that_an_error_about_an_identity_must_never_hold(rsa_identity, message)
  texts_that_must_never_appear.update(make_the_texts_that_an_error_about_an_identity_must_never_hold(p256_identity, message))
  windows_of_the_candidates = {description: list_the_windows_of_a_text(text) for description, text in texts_that_must_never_appear.items()}
  require_that_the_scanner_for_leaks_can_say_yes(texts_that_must_never_appear, windows_of_the_candidates)
  # ---- (a) the refusals of the tables of checks 2 and 4 and of the extra cases, in both languages (each case also meets its own expectation, so that the refusal that is scanned is the one that was meant)
  cases = make_the_cases_that_read_the_public_key_of_an_identity() + make_the_cases_of_the_digest_signer() + make_the_cases_that_start_the_test_double_of_the_helper() + make_the_extra_cases_of_check_7()
  outcomes_by_language = require_that_both_languages_meet_every_expectation(cases, "c6_9_check_7_cases")
  number_of_texts_scanned_by_language: Dict[str, int] = {}
  for language_name, outcomes in outcomes_by_language.items():
    number_of_texts_scanned = 0
    for one_case, outcome in zip(cases, outcomes):
      texts_of_the_outcome = list_the_error_texts_inside_an_outcome(outcome)
      require(len(texts_of_the_outcome) >= count_the_failures_inside_an_outcome(outcome), f"{language_name} / {one_case['name']}: a failure has no error text to scan (the scan would be empty)")
      for text in texts_of_the_outcome:
        leaks = find_the_leaks_in_a_text(text, windows_of_the_candidates)
        require(leaks == [], f"{language_name} / {one_case['name']}: an error text holds {leaks}")
        number_of_texts_scanned += 1
    number_of_texts_scanned_by_language[language_name] = number_of_texts_scanned
  # ---- (b) a message signer that raises, with a text that is stuffed with everything that must stay out: the prover hides it (the class name only), in both languages
  stuffed_text = " ".join([MARKER_OF_A_SECRET_PIN_TYPED_HERE, "/home/someone/private_key.pem", rsa_identity.private_key_pem_text] + [text for description, text in texts_that_must_never_appear.items() if description.startswith("rsa: ")])
  stuffed_message_signer = {"kind": "throws", "error_text": stuffed_text}
  public_key_reading = library_facing_module.read_the_level_b_public_key_of_the_one_id_identity_or_refuse({"identity_certificate_chain": rsa_identity.chain_text})
  challenge = make_a_challenge_wire_text("c6-9/check-7-the-stuffed-signer")
  digest_signer = library_facing_module.make_a_level_b_digest_signer_for_one_challenge_that_asks_the_one_id_identity_signer(
    make_the_python_message_signer_of_one_case(stuffed_message_signer, []), public_key_reading.hardware_public_key, challenge)
  engine = level_b_helpers.ProofEngineThatMustNeverBeCalled()
  try:
    create_a_presentation_in_python_with_a_digest_signer(digest_signer, public_key_reading.hardware_public_key, challenge, engine)
  except PresentationCannotBeCreated as refusal_of_the_prover:
    require(refusal_of_the_prover.reason_code == "hardware_signer_failed", f"python: the prover gave the reason code {refusal_of_the_prover.reason_code!r}")
    texts_of_the_prover_in_python = [str(refusal_of_the_prover), refusal_of_the_prover.reason_code]
  else:
    raise AssertionError("python: a presentation was created with a message signer that raises")
  outcome_of_the_prover_in_javascript = create_a_presentation_in_javascript_through_the_adapter(
    make_a_creation_case_for_the_javascript_driver("check 7: the stuffed signer", rsa_identity.chain_text, stuffed_message_signer, challenge), "c6_9_check_7_wired_prover")
  require(outcome_of_the_prover_in_javascript["ok"] is False and outcome_of_the_prover_in_javascript["reason_code"] == "hardware_signer_failed", f"javascript: the prover gave {outcome_of_the_prover_in_javascript}")
  # ---- (c) the SDK route (Python only): an SDK error whose text is stuffed with the same things
  tpm_config_home = make_a_fresh_scratch_subdirectory("check_7_sdk_tpm")
  save_a_credentials_file_with_the_one_id_sdk(tpm_config_home, trust_tier="sovereign", key_algorithm="tpm-ak", hsm_key_reference="transient", identity_certificate_chain_pem=rsa_identity.chain_text)

  def raise_an_sdk_error_with_the_stuffed_text(*positional_arguments: Any, **keyword_arguments: Any) -> Any:
    raise sdk_exceptions.HSMAccessError(stuffed_text)

  with environment_variable_set_for_a_while("XDG_CONFIG_HOME", str(tpm_config_home)), mock.patch.object(sdk_helper, "sign_challenge_with_tpm", raise_an_sdk_error_with_the_stuffed_text):
    refusal_of_the_sdk_route = call_the_sdk_route_and_return_the_refusal(message)
  require(refusal_of_the_sdk_route.reason_code == "the_local_signing_device_failed", f"the SDK route gave the reason code {refusal_of_the_sdk_route.reason_code!r}")
  texts_of_the_stuffed_cases = {"python prover": texts_of_the_prover_in_python, "javascript prover": list_the_error_texts_inside_an_outcome(outcome_of_the_prover_in_javascript),
                                "python sdk route": [str(refusal_of_the_sdk_route), refusal_of_the_sdk_route.safe_message, refusal_of_the_sdk_route.reason_code]}
  for where, texts in texts_of_the_stuffed_cases.items():
    require(len(texts) >= 1, f"{where}: no error text to scan")
    for text in texts:
      leaks = find_the_leaks_in_a_text(text, windows_of_the_candidates)
      require(leaks == [], f"{where}: an error text holds {leaks}")
  require(find_the_leaks_in_a_text(stuffed_text, windows_of_the_candidates) != [], "the stuffed text is not flagged by the scanner (the stuffing is not what the scan looks for)")
  evidence["check_7_no_secret_in_errors"] = {
    "window_length_in_characters": WINDOW_LENGTH_OF_A_LEAK_IN_CHARACTERS, "number_of_candidate_texts_that_must_not_appear": len(texts_that_must_never_appear), "number_of_cases_run_in_both_languages": len(cases),
    "number_of_error_texts_scanned_by_language": number_of_texts_scanned_by_language, "stuffed_cases_scanned": sorted(texts_of_the_stuffed_cases)}


# ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
# CHECK 8: NEGATIVE CONTROLS. (a) the gate's own formulas (textbook RSASSA, DER reader, Merkle root, strict JSON) refuse what they must; (b) the machinery that plants damage is itself tested; (c) the real
# record is damaged in one place at a time, and each damage must be refused for the reason that names it. A check that passed the real record at its first run is worth something only once it has been shown
# to fail for damage. (The Groth16 proofs inside the record are not judged here: check 6 gives them to snarkjs and to both verifiers.)

PlantedDamageToARecord = Tuple[str, Callable[[str], str], str]  # (what is damaged, record text -> damaged record text, a phrase that the refusal of the check must hold)

PATHS_OF_THE_IDENTITY_CHAIN_TEXT_IN_A_RECORD = (
  ("identity", "certificate_chain_pem_texts_by_name", "identity_certificate_chain"),
  ("key_machine", "describe_report", "public_identity_facts", "certificate_chain_pem_texts_by_name", "identity_certificate_chain"))
PATHS_OF_THE_MACHINE_DESCRIPTIONS_IN_A_RECORD = (("key_machine", "machine"), ("key_machine", "describe_report", "machine"), ("key_machine", "sign_report", "machine"))
PATHS_OF_THE_SECONDS_THE_SIGNER_TOOK_IN_A_RECORD = (("key_machine", "seconds_the_signer_took"), ("key_machine", "sign_report", "seconds_the_signer_took"))
PATHS_OF_THE_SIGNATURE_IN_A_RECORD = (("signature_hexadecimal",), ("key_machine", "sign_report", "signature_hexadecimal"))
PATHS_OF_THE_HELPER_FILE_HASH_IN_A_RECORD = (
  ("key_machine", "sha256_hexadecimal_of_the_helper_file"), ("key_machine", "helper_version_report", "sha256_hexadecimal_of_the_helper_file"),
  ("key_machine", "describe_report", "helper_version_report", "sha256_hexadecimal_of_the_helper_file"), ("key_machine", "sign_report", "sha256_hexadecimal_of_the_helper_file"))
PATHS_OF_THE_HELPER_VERSION_IN_A_RECORD = (("key_machine", "helper_version_report", "version"), ("key_machine", "describe_report", "helper_version_report", "version"))
PATHS_OF_THE_HELPER_PROGRAM_NAME_IN_A_RECORD = (("key_machine", "helper_version_report", "binary"), ("key_machine", "describe_report", "helper_version_report", "binary"))
PATHS_OF_THE_TRUSTED_PUBLISHER_KEY_IN_A_RECORD = (("world", "trusted_publisher_public_key_hexadecimal"), ("world", "signed_root_record", "publisher_public_key"))
PATTERN_OF_A_PEM_CERTIFICATE_BLOCK_WITH_ITS_LINE_ENDS = re.compile(r"-----BEGIN CERTIFICATE-----\n.*?-----END CERTIFICATE-----\n", re.DOTALL)


def serialize_a_record_like_the_tool_that_made_it(record: Dict[str, Any]) -> str:
  return json.dumps(record, indent=1, sort_keys=True) + "\n"


def run_an_action_and_return_the_text_of_its_refusal_or_none_when_it_is_accepted(action: Callable[[], Any]) -> Optional[str]:
  try:
    action()
  except AssertionError as refusal:
    return str(refusal)
  return None


def follow_a_path_inside_a_record(record: Any, path: Tuple[Any, ...]) -> Any:
  target = record
  for step in path:
    target = target[step]
  return target


def make_an_edit_that_sets_a_member(path: Tuple[Any, ...], new_value: Any) -> Callable[[Dict[str, Any]], None]:
  def edit(record: Dict[str, Any]) -> None:
    follow_a_path_inside_a_record(record, path[:-1])[path[-1]] = new_value
  return edit


def make_an_edit_that_deletes_a_member(path: Tuple[Any, ...]) -> Callable[[Dict[str, Any]], None]:
  def edit(record: Dict[str, Any]) -> None:
    del follow_a_path_inside_a_record(record, path[:-1])[path[-1]]
  return edit


def make_an_edit_that_renames_a_member(path_of_the_object: Tuple[Any, ...], old_name: str, new_name: str) -> Callable[[Dict[str, Any]], None]:
  def edit(record: Dict[str, Any]) -> None:
    container = follow_a_path_inside_a_record(record, path_of_the_object)
    container[new_name] = container.pop(old_name)
  return edit


def make_an_edit_that_changes_a_member_with_a_function(path: Tuple[Any, ...], change: Callable[[Any], Any]) -> Callable[[Dict[str, Any]], None]:
  def edit(record: Dict[str, Any]) -> None:
    container = follow_a_path_inside_a_record(record, path[:-1])
    container[path[-1]] = change(container[path[-1]])
  return edit


def make_an_edit_that_does_all_of_these(*edits: Callable[[Dict[str, Any]], None]) -> Callable[[Dict[str, Any]], None]:
  def edit(record: Dict[str, Any]) -> None:
    for one_edit in edits:
      one_edit(record)
  return edit


def make_an_edit_that_sets_a_member_in_every_one_of_these_places(paths: Tuple[Tuple[Any, ...], ...], new_value: Any) -> Callable[[Dict[str, Any]], None]:
  return make_an_edit_that_does_all_of_these(*[make_an_edit_that_sets_a_member(path, new_value) for path in paths])


def make_an_edit_that_changes_a_member_with_a_function_in_every_one_of_these_places(paths: Tuple[Tuple[Any, ...], ...], change: Callable[[Any], Any]) -> Callable[[Dict[str, Any]], None]:
  return make_an_edit_that_does_all_of_these(*[make_an_edit_that_changes_a_member_with_a_function(path, change) for path in paths])


def make_a_text_damage_from_an_edit_of_the_object(edit: Callable[[Dict[str, Any]], None]) -> Callable[[str], str]:
  def damage(record_text: str) -> str:
    record = json.loads(record_text)
    edit(record)
    return serialize_a_record_like_the_tool_that_made_it(record)
  return damage


def change_the_character_of_a_text_at(text: str, position: int) -> str:
  """The character at `position` becomes `0` (or `1` when it is `0` already), so that a hexadecimal digit stays a hexadecimal digit."""
  return text[:position] + ("1" if text[position] == "0" else "0") + text[position + 1:]


def split_the_chain_text_of_the_real_record_into_its_pem_blocks_or_raise(chain_text: str) -> List[str]:
  blocks = PATTERN_OF_A_PEM_CERTIFICATE_BLOCK_WITH_ITS_LINE_ENDS.findall(chain_text)
  require("".join(blocks) == chain_text and len(blocks) == 3, "the chain text of the real record is not three PEM blocks that fill it (the planted damage to the chain needs the blocks)")
  return blocks


def make_a_pem_block_from_certificate_octets(certificate_der: bytes) -> str:
  body = base64.b64encode(certificate_der).decode("ascii")
  lines = [body[start:start + 64] for start in range(0, len(body), 64)]
  return "\n".join([NAME_OF_THE_PEM_CERTIFICATE_BEGIN_LINE] + lines + [NAME_OF_THE_PEM_CERTIFICATE_END_LINE]) + "\n"


def change_one_base64_character_inside_a_pem_block(block: str, index_of_the_character_inside_the_body: int) -> str:
  position = len(NAME_OF_THE_PEM_CERTIFICATE_BEGIN_LINE) + 1
  counted_characters = 0
  while True:
    require(block[position] != "-", "the index of the character is beyond the body of the PEM block")
    if block[position] != "\n":
      if counted_characters == index_of_the_character_inside_the_body:
        break
      counted_characters += 1
    position += 1
  return block[:position] + ("A" if block[position] != "A" else "B") + block[position + 1:]


def make_a_certificate_chain_text_for_a_forger_who_claims_the_urn_of_the_real_identity(forgers_public_key: Any, urn: str) -> str:
  """The forger's own leaf (the URN as subject and as URI in the subject alternative name, the forger's key) under the certificate authority of this gate: a chain that is complete and correct in itself."""
  ca_private_key, ca_certificate = get_the_certificate_authority_of_this_gate()
  forged_leaf_certificate = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, urn)])).issuer_name(ca_certificate.subject)
                             .public_key(forgers_public_key).serial_number(77).not_valid_before(START_OF_THE_VALIDITY_OF_THE_CERTIFICATES_OF_THIS_GATE)
                             .not_valid_after(END_OF_THE_VALIDITY_OF_THE_CERTIFICATES_OF_THIS_GATE)
                             .add_extension(x509.SubjectAlternativeName([x509.UniformResourceIdentifier(urn)]), critical=False).sign(ca_private_key, hashes.SHA256()))
  return forged_leaf_certificate.public_bytes(serialization.Encoding.PEM).decode("ascii") + ca_certificate.public_bytes(serialization.Encoding.PEM).decode("ascii")


def make_a_chain_text_of_one_certificate_that_is_signed_by_its_own_key(private_key: Any, urn: str) -> str:
  """One certificate and nothing else: it names itself as its issuer, carries the URN as subject and in the subject alternative name, and is signed with its own key (a chain that is 'complete' by the rule of
  the walk (the last certificate signs itself) and has no certificate behind the leaf: the record check must still refuse it)."""
  own_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, urn)])
  certificate = (x509.CertificateBuilder().subject_name(own_name).issuer_name(own_name).public_key(private_key.public_key()).serial_number(78)
                 .not_valid_before(START_OF_THE_VALIDITY_OF_THE_CERTIFICATES_OF_THIS_GATE).not_valid_after(END_OF_THE_VALIDITY_OF_THE_CERTIFICATES_OF_THIS_GATE)
                 .add_extension(x509.SubjectAlternativeName([x509.UniformResourceIdentifier(urn)]), critical=False).sign(private_key, hashes.SHA256()))
  return certificate.public_bytes(serialization.Encoding.PEM).decode("ascii")


def make_the_edit_of_a_forgery_with_another_key_and_another_certificate_chain_for_the_same_urn(honest_record: Dict[str, Any]) -> Callable[[Dict[str, Any]], None]:
  """Everything on the identity side is replaced consistently: chain, leaf hash, JSON Web Key and signature (a valid signature of the forger's key over the right message)."""
  forgers_private_key = get_another_rsa_2048_private_key()
  chain_text = make_a_certificate_chain_text_for_a_forger_who_claims_the_urn_of_the_real_identity(forgers_private_key.public_key(), honest_record["identity"]["agent_identity_urn"])
  forged_signature = forgers_private_key.sign(bytes.fromhex(honest_record["signed_message_hexadecimal"]), padding.PKCS1v15(), hashes.SHA256())
  public_numbers = forgers_private_key.public_key().public_numbers()
  return make_an_edit_that_does_all_of_these(
    make_an_edit_that_sets_a_member_in_every_one_of_these_places(PATHS_OF_THE_IDENTITY_CHAIN_TEXT_IN_A_RECORD, chain_text),
    make_an_edit_that_sets_a_member(("identity", "sha256_hexadecimal_of_the_leaf_certificate_in_der_form"), work_out_the_sha256_hexadecimal_of_the_first_certificate_of_a_chain(chain_text)),
    make_an_edit_that_sets_a_member(("public_json_web_key",), {"kty": "RSA", "n": encode_an_integer_as_unpadded_base64url_text(public_numbers.n), "e": encode_an_integer_as_unpadded_base64url_text(public_numbers.e)}),
    make_an_edit_that_sets_a_member_in_every_one_of_these_places(PATHS_OF_THE_SIGNATURE_IN_A_RECORD, forged_signature.hex()),
    make_an_edit_that_sets_a_member(("key_machine", "sign_report", "signature_base64_of_the_octets"), base64.b64encode(forged_signature).decode("ascii")))


def make_the_planted_damages_to_the_text_the_member_names_and_the_top_level_facts() -> List[PlantedDamageToARecord]:
  rows: List[PlantedDamageToARecord] = []

  def add_a_damage_of_the_object(name: str, edit: Callable[[Dict[str, Any]], None], phrase: str) -> None:
    rows.append((name, make_a_text_damage_from_an_edit_of_the_object(edit), phrase))

  # the secret patterns are assembled from pieces, so that this file does not hold a complete match itself (the release tool's secret scan reads this file, too)
  for name, text_to_add, rule_name in (
      ("a private key block is typed into a text member", " -----BEGIN " + "PRIVATE KEY-----", "private_key_block"), ("a GitHub token is typed into a text member", " gh" + "p_" + "abcdefghijklmnop", "github_token_prefix"),
      ("an AWS access key id is typed into a text member", " AK" + "IA" + "ABCDEFGHIJKLMNOP", "aws_access_key_id"), ("a Slack token is typed into a text member", " xo" + "xb-" + "1234567890abcdef", "slack_token_prefix")):
    add_a_damage_of_the_object(name, make_an_edit_that_changes_a_member_with_a_function(("how_the_presentations_were_made",), lambda text, _added=text_to_add: text + _added), f"matches the secret pattern {rule_name!r}")
  rows.append(("a member name occurs twice", lambda text: text.replace('"recipe_name": ', '"recipe_name": "x",\n "recipe_name": ', 1), "has the same member name twice"))
  rows.append(("a number is the JSON constant NaN", lambda text: text.replace('"seconds_the_signer_took": 2.009', '"seconds_the_signer_took": NaN'), "the JSON constant NaN is not allowed"))
  rows.append(("a number is the JSON constant -Infinity", lambda text: text.replace('"seconds_the_signer_took": 2.009', '"seconds_the_signer_took": -Infinity'), "the JSON constant -Infinity is not allowed"))
  rows.append(("the text is cut short", lambda text: text[:-10], "the text is not JSON"))
  rows.append(("the text begins with a byte order mark", lambda text: "\ufeff" + text, "the text is not JSON"))
  rows.append(("the text is not JSON at all", lambda text: "this is not a record\n", "the text is not JSON"))
  add_a_damage_of_the_object("a member whose name has the word private is added", make_an_edit_that_sets_a_member(("private_exponent_hexadecimal",), "00"), "has the secret-like word 'private' in its name")
  add_a_damage_of_the_object("a member whose name has the word token is added to the identity", make_an_edit_that_sets_a_member(("identity", "api_token"), "x"), "has the secret-like word 'token' in its name")
  add_a_damage_of_the_object("a member whose name has the word pin is added to the sign report", make_an_edit_that_sets_a_member(("key_machine", "sign_report", "signing_pin"), "x"), "has the secret-like word 'pin' in its name")
  add_a_damage_of_the_object("a member whose name has the word secret is added to the key machine", make_an_edit_that_sets_a_member(("key_machine", "client_secret"), "x"), "has the secret-like word 'secret' in its name")
  add_a_damage_of_the_object("the public JSON Web Key has a member called d", make_an_edit_that_sets_a_member(("public_json_web_key", "d"), "AQAB"), "has the secret-like word 'd' in its name")
  add_a_damage_of_the_object("the chain is called private_key_chain",
                             make_an_edit_that_does_all_of_these(make_an_edit_that_renames_a_member(("identity", "certificate_chain_pem_texts_by_name"), "identity_certificate_chain", "private_key_chain"),
                                                                 make_an_edit_that_renames_a_member(("key_machine", "describe_report", "public_identity_facts", "certificate_chain_pem_texts_by_name"), "identity_certificate_chain", "private_key_chain")),
                             "has the secret-like word 'private' in its name")
  flag_path = ("key_machine", "describe_report", "public_identity_facts", "identity_has_a_software_private_key_in_its_credentials_file")
  add_a_damage_of_the_object("the flag that says there is no software private key is true", make_an_edit_that_sets_a_member(flag_path, True), "has the secret-like word 'private' in its name")
  add_a_damage_of_the_object("the flag that says there is no software private key is the text false", make_an_edit_that_sets_a_member(flag_path, "false"), "has the secret-like word 'private' in its name")
  add_a_damage_of_the_object("a member that this gate does not know is added", make_an_edit_that_sets_a_member(("a_note_that_this_gate_does_not_know",), "x"), "it must have exactly the members")
  add_a_damage_of_the_object("the world is missing", make_an_edit_that_deletes_a_member(("world",)), "it must have exactly the members")
  add_a_damage_of_the_object("the sign report has no signing time", make_an_edit_that_deletes_a_member(("key_machine", "sign_report", "signed_at_unix_seconds")), "/ key_machine / sign_report has the members")
  add_a_damage_of_the_object("a machine description has a member more", make_an_edit_that_sets_a_member(("key_machine", "machine", "host_name_of_the_machine"), "x"), "a description of the key machine has the members")
  add_a_damage_of_the_object("the signed root record has a member more", make_an_edit_that_sets_a_member(("world", "signed_root_record", "an_extra_member"), "x"), "/ world / signed_root_record has the members")
  add_a_damage_of_the_object("the record has another format text", make_an_edit_that_sets_a_member(("record_format",), "airs-zkpr-level-b-identity-signer-record-v2"), "has the record format")
  add_a_damage_of_the_object("the record names another hardware key type", make_an_edit_that_sets_a_member(("hardware_key_type_name",), "p256"), "names the hardware key type")
  add_a_damage_of_the_object("the record names the ordinary recipe", make_an_edit_that_sets_a_member(("recipe_name",), NAME_OF_THE_RECIPE_OF_THE_ORDINARY_R1), "names the recipe")
  add_a_damage_of_the_object("the record names the parameters of another key type", make_an_edit_that_sets_a_member(("parameters_directory",), "r1-level-b-p256-hardware-key"), "names the parameters directory")
  add_a_damage_of_the_object("the test data warning does not begin with its words", make_an_edit_that_sets_a_member(("test_data_warning",), "This data is real."), "does not begin with 'TEST DATA ONLY.'")
  for name, phrase_that_must_be_said in (
      ("the record no longer says what it does not show", TEXT_THAT_THE_RECORD_MUST_CONTAIN_TO_SAY_WHAT_IT_DOES_NOT_SHOW), ("the record no longer says that it does not trust the root", TEXT_THAT_THE_RECORD_MUST_CONTAIN_TO_SAY_THAT_THE_ROOT_IS_NOT_TRUSTED),
      ("the record no longer says that the filler keys are not claimed to be safe", TEXT_THAT_THE_RECORD_MUST_CONTAIN_TO_SAY_THAT_THE_FILLER_KEYS_ARE_NOT_CLAIMED)):
    add_a_damage_of_the_object(name, make_an_edit_that_changes_a_member_with_a_function(("what_the_record_does_and_does_not_show",), lambda text, _phrase=phrase_that_must_be_said: text.replace(_phrase, "x")), f"does not say {phrase_that_must_be_said!r}")
  add_a_damage_of_the_object("the text of how the presentations were made is empty", make_an_edit_that_sets_a_member(("how_the_presentations_were_made",), ""), "is not a text")
  return rows


def make_the_planted_damages_to_the_identity_and_its_certificate_chain(honest_record: Dict[str, Any]) -> List[PlantedDamageToARecord]:
  rows: List[PlantedDamageToARecord] = []

  def add_a_damage_of_the_object(name: str, edit: Callable[[Dict[str, Any]], None], phrase: str) -> None:
    rows.append((name, make_a_text_damage_from_an_edit_of_the_object(edit), phrase))

  def add_a_damage_to_the_chain(name: str, damaged_chain_text: str, phrase: str) -> None:
    add_a_damage_of_the_object(name, make_an_edit_that_sets_a_member_in_every_one_of_these_places(PATHS_OF_THE_IDENTITY_CHAIN_TEXT_IN_A_RECORD, damaged_chain_text), phrase)

  honest_chain_text = honest_record["identity"]["certificate_chain_pem_texts_by_name"]["identity_certificate_chain"]
  blocks = split_the_chain_text_of_the_real_record_into_its_pem_blocks_or_raise(honest_chain_text)
  certificates = read_and_check_the_certificate_chain_of_a_record_or_raise(honest_chain_text, "the honest chain")
  leaf_der, intermediate_der, root_der = certificates[0].whole_der, certificates[1].whole_der, certificates[2].whole_der
  offset_of_the_modulus_inside_the_leaf = leaf_der.find(certificates[0].rsa_modulus_or_none.to_bytes(256, "big"))
  require(offset_of_the_modulus_inside_the_leaf > 0, "the modulus of the leaf certificate is not inside its DER octets")

  def base64_index_of_an_offset_in_the_der_octets(offset: int) -> int:
    return (offset * 4) // 3

  add_a_damage_to_the_chain("one character inside the public key of the leaf certificate is changed",
                            change_one_base64_character_inside_a_pem_block(blocks[0], base64_index_of_an_offset_in_the_der_octets(offset_of_the_modulus_inside_the_leaf + 100)) + blocks[1] + blocks[2],
                            "certificate 0 of the chain is not signed by the next certificate")
  add_a_damage_to_the_chain("one character inside the signature of the intermediate certificate is changed",
                            blocks[0] + change_one_base64_character_inside_a_pem_block(blocks[1], base64_index_of_an_offset_in_the_der_octets(len(intermediate_der) - 100)) + blocks[2],
                            "certificate 1 of the chain is not signed by the next certificate")
  add_a_damage_to_the_chain("one character inside the signature of the root certificate is changed",
                            blocks[0] + blocks[1] + change_one_base64_character_inside_a_pem_block(blocks[2], base64_index_of_an_offset_in_the_der_octets(len(root_der) - 100)), "certificate 2 of the chain is not signed by itself")
  add_a_damage_to_the_chain("the intermediate and the root certificates are swapped", blocks[0] + blocks[2] + blocks[1], "certificate 0 of the chain was not issued by the next certificate")
  add_a_damage_to_the_chain("the intermediate certificate is left out", blocks[0] + blocks[2], "certificate 0 of the chain was not issued by the next certificate")
  add_a_damage_to_the_chain("only the leaf certificate is given", blocks[0], "must be self-signed")
  add_a_damage_to_the_chain("the chain text holds no certificate", "", "holds no certificate")
  add_a_damage_to_the_chain("a character of the body of the leaf certificate is not base64", blocks[0][:len(NAME_OF_THE_PEM_CERTIFICATE_BEGIN_LINE) + 11] + "!" + blocks[0][len(NAME_OF_THE_PEM_CERTIFICATE_BEGIN_LINE) + 12:] + blocks[1] + blocks[2],
                            "a PEM certificate body is not base64")
  add_a_damage_to_the_chain("the intermediate certificate is cut short by five octets", blocks[0] + make_a_pem_block_from_certificate_octets(intermediate_der[:-5]) + blocks[2], "truncated")
  add_a_damage_to_the_chain("an octet is added behind the intermediate certificate", blocks[0] + make_a_pem_block_from_certificate_octets(intermediate_der + b"\x00") + blocks[2], "is not one DER SEQUENCE that fills the data")
  add_a_damage_to_the_chain("the intermediate certificate begins with the tag of a SET", blocks[0] + make_a_pem_block_from_certificate_octets(b"\x31" + intermediate_der[1:]) + blocks[2],
                            "is not one DER SEQUENCE that fills the data")
  add_a_damage_to_the_chain("the intermediate certificate has a length that is not definite", blocks[0] + make_a_pem_block_from_certificate_octets(intermediate_der[:1] + b"\x80" + intermediate_der[2:]) + blocks[2],
                            "unreadable length")
  add_a_damage_of_the_object("the URN of the identity is the URN of another identity", make_an_edit_that_sets_a_member(("identity", "agent_identity_urn"), URN_OF_THE_TEST_IDENTITY_OF_THIS_GATE),
                             "the subject common name of the leaf certificate")
  add_a_damage_of_the_object("the URN of the identity is not a URN", make_an_edit_that_sets_a_member(("identity", "agent_identity_urn"), "urn:aid:global:id-short"), "is not an identity URN")
  add_a_damage_of_the_object("the common name of the leaf certificate in the record is another URN", make_an_edit_that_sets_a_member(("identity", "leaf_certificate_subject_common_name"), URN_OF_THE_TEST_IDENTITY_OF_THIS_GATE),
                             "the member leaf_certificate_subject_common_name of the identity")
  add_a_damage_of_the_object("a forger's key, chain and signature replace the identity's, for the same URN",
                             make_the_edit_of_a_forgery_with_another_key_and_another_certificate_chain_for_the_same_urn(honest_record),
                             "the list entry at position 0 is not the hardware-bound leaf of member 0")
  add_a_damage_of_the_object("the hash of the leaf certificate is changed", make_an_edit_that_changes_a_member_with_a_function(("identity", "sha256_hexadecimal_of_the_leaf_certificate_in_der_form"), lambda text: change_the_character_of_a_text_at(text, 0)),
                             "the sha256 of the leaf certificate is not the sha256 in the record")
  add_a_damage_of_the_object("the identity names a device kind that this gate has no expectations for", make_an_edit_that_sets_a_member(("identity", "local_signing_device_type"), "piv"), "for which this gate has no expectations")
  add_a_damage_of_the_object("the key algorithm of the identity is rsa-2048", make_an_edit_that_sets_a_member(("identity", "key_algorithm"), "rsa-2048"), "the key algorithm of the identity is 'rsa-2048'")
  add_a_damage_of_the_object("the key reference of the identity is a PIV slot", make_an_edit_that_sets_a_member(("identity", "hsm_key_reference"), "piv-9a"), "the rule of the real 1id SDK")
  add_a_damage_of_the_object("the chain that holds the key is not among the chains", make_an_edit_that_sets_a_member(("identity", "name_of_the_certificate_chain_whose_leaf_is_the_key"), "no_such_chain"), "is not among the chains of the identity")
  add_a_damage_of_the_object("the enrolment time is not a time", make_an_edit_that_sets_a_member(("identity", "enrolled_at"), "yesterday"), "is not a UTC time text")
  add_a_damage_of_the_object("the chains of the identity are not a mapping", make_an_edit_that_sets_a_member(("identity", "certificate_chain_pem_texts_by_name"), {}), "are not a mapping from names to texts")
  # Requirements of the record check that no damage above reached (found by the mutation calibration of this gate, in which a check that had lost any of these four still passed): an identity that is not an
  # object; a leaf with the URN as common name and no subject alternative name; a leaf whose key has the public exponent 3; and one certificate that signs itself, with nothing behind it.
  urn_of_the_honest_identity = honest_record["identity"]["agent_identity_urn"]
  add_a_damage_of_the_object("the identity is a list and not an object", make_an_edit_that_sets_a_member(("identity",), []), "/ identity is not an object")
  add_a_damage_to_the_chain("the leaf certificate has the URN as its common name and no subject alternative name",
                            make_a_certificate_chain_text_with_a_leaf_for_a_public_key(get_another_rsa_2048_private_key().public_key(), urn_of_the_honest_identity),
                            "the subject alternative name of the leaf certificate does not hold the identity URN")
  add_a_damage_to_the_chain("the leaf certificate holds an RSA key of 2048 bits with the public exponent 3",
                            make_a_certificate_chain_text_for_a_forger_who_claims_the_urn_of_the_real_identity(make_a_private_key_that_level_b_cannot_use("rsa_2048_with_the_public_exponent_3").public_key(), urn_of_the_honest_identity),
                            "is not an RSA key of 2048 bits with the public exponent 65537")
  add_a_damage_to_the_chain("the chain is one certificate that is signed by its own key",
                            make_a_chain_text_of_one_certificate_that_is_signed_by_its_own_key(get_another_rsa_2048_private_key(), urn_of_the_honest_identity), "the chain of the key holds only the leaf certificate")
  return rows


def make_the_planted_damages_to_the_key_the_message_and_the_signature(honest_record: Dict[str, Any]) -> List[PlantedDamageToARecord]:
  rows: List[PlantedDamageToARecord] = []

  def add_a_damage_of_the_object(name: str, edit: Callable[[Dict[str, Any]], None], phrase: str) -> None:
    rows.append((name, make_a_text_damage_from_an_edit_of_the_object(edit), phrase))

  def change_the_last_character(text: str) -> str:
    return change_the_character_of_a_text_at(text, len(text) - 1)

  forgers_private_key = get_another_rsa_2048_private_key()
  forgers_numbers = forgers_private_key.public_key().public_numbers()
  signature_of_another_key = forgers_private_key.sign(bytes.fromhex(honest_record["signed_message_hexadecimal"]), padding.PKCS1v15(), hashes.SHA256())
  add_a_damage_of_the_object("the modulus of the public JSON Web Key is another key's", make_an_edit_that_sets_a_member(("public_json_web_key", "n"), encode_an_integer_as_unpadded_base64url_text(forgers_numbers.n)),
                             "the public JSON Web Key of the record is not the key of the leaf certificate")
  add_a_damage_of_the_object("the exponent of the public JSON Web Key is 3", make_an_edit_that_sets_a_member(("public_json_web_key", "e"), "Aw"), "the public JSON Web Key of the record is not the key of the leaf certificate")
  add_a_damage_of_the_object("the key type of the public JSON Web Key is EC", make_an_edit_that_sets_a_member(("public_json_web_key", "kty"), "EC"), "the public JSON Web Key of the record is not the key of the leaf certificate")
  add_a_damage_of_the_object("the challenge of the record is the challenge of another request", make_an_edit_that_sets_a_member(("challenge_wire_text",), CHALLENGE_OF_ANOTHER_REQUEST),
                             "the signed message of the record is not the Level B message of its challenge")
  add_a_damage_of_the_object("the challenge of the record is zero", make_an_edit_that_sets_a_member(("challenge_wire_text",), "0x" + "00" * 32), "is not a nonzero field element in wire form")
  add_a_damage_of_the_object("the challenge of the record is the prime of the field", make_an_edit_that_sets_a_member(("challenge_wire_text",), "0x%064x" % BN254_SCALAR_FIELD_PRIME), "is not a nonzero field element in wire form")
  add_a_damage_of_the_object("the signed message has a digit changed", make_an_edit_that_changes_a_member_with_a_function(("signed_message_hexadecimal",), lambda text: change_the_character_of_a_text_at(text, 0)),
                             "the signed message of the record is not the Level B message of its challenge")
  add_a_damage_of_the_object("the digest of the signed message has a digit changed", make_an_edit_that_changes_a_member_with_a_function(("signed_message_digest_hexadecimal",), change_the_last_character),
                             "the digest of the signed message in the record is not the SHA-256 of the message")
  add_a_damage_of_the_object("the signature has its last digit changed", make_an_edit_that_changes_a_member_with_a_function(("signature_hexadecimal",), change_the_last_character),
                             "refuses the signature of the record under the key of the leaf certificate")
  add_a_damage_of_the_object("the signature has its first digit changed", make_an_edit_that_changes_a_member_with_a_function(("signature_hexadecimal",), lambda text: change_the_character_of_a_text_at(text, 0)),
                             "refuses the signature of the record under the key of the leaf certificate")
  add_a_damage_of_the_object("the signature is in capital letters", make_an_edit_that_changes_a_member_with_a_function(("signature_hexadecimal",), lambda text: text.upper()), "is not 512 lowercase hexadecimal digits")
  add_a_damage_of_the_object("the signature is one octet too short", make_an_edit_that_changes_a_member_with_a_function(("signature_hexadecimal",), lambda text: text[:-2]), "is not 512 lowercase hexadecimal digits")
  add_a_damage_of_the_object("the signature is a valid signature of another key", make_an_edit_that_sets_a_member_in_every_one_of_these_places(PATHS_OF_THE_SIGNATURE_IN_A_RECORD, signature_of_another_key.hex()),
                             "refuses the signature of the record under the key of the leaf certificate")
  return rows


def make_the_planted_damages_to_what_the_key_machine_reported(honest_record: Dict[str, Any]) -> List[PlantedDamageToARecord]:
  rows: List[PlantedDamageToARecord] = []

  def add_a_damage_of_the_object(name: str, edit: Callable[[Dict[str, Any]], None], phrase: str) -> None:
    rows.append((name, make_a_text_damage_from_an_edit_of_the_object(edit), phrase))

  def change_the_first_character(text: str) -> str:
    return change_the_character_of_a_text_at(text, 0)

  def change_the_last_character(text: str) -> str:
    return change_the_character_of_a_text_at(text, len(text) - 1)

  sign_report_path = ("key_machine", "sign_report")
  describe_report_path = ("key_machine", "describe_report")
  honest_signing_time = honest_record["key_machine"]["sign_report"]["signed_at_unix_seconds"]
  add_a_damage_of_the_object("the machine description of the record alone says Linux", make_an_edit_that_sets_a_member(("key_machine", "machine", "system"), "Linux"),
                             "the descriptions of the key machine in the record, in its describe report and in its sign report differ")
  add_a_damage_of_the_object("the key machine is a Linux machine in all three descriptions",
                             make_an_edit_that_sets_a_member_in_every_one_of_these_places(tuple(path + ("system",) for path in PATHS_OF_THE_MACHINE_DESCRIPTIONS_IN_A_RECORD), "Linux"), "the key machine runs 'Linux'")
  add_a_damage_of_the_object("the machine alias of the record alone is another", make_an_edit_that_sets_a_member(("key_machine", "machine_alias"), "another_machine"),
                             "the machine alias of the record, of its describe report and of its sign report differ")
  add_a_damage_of_the_object("the describe report says another trust tier than the identity", make_an_edit_that_sets_a_member(describe_report_path + ("public_identity_facts", "trust_tier"), "declared"),
                             "the describe report and the identity of the record differ in trust_tier")
  add_a_damage_of_the_object("the describe report has another format text", make_an_edit_that_sets_a_member(describe_report_path + ("report_format",), "airs-zkpr-one-id-identity-description-v2"), "the describe report has the format")
  add_a_damage_of_the_object("the sign report has another format text", make_an_edit_that_sets_a_member(sign_report_path + ("report_format",), "airs-zkpr-one-id-identity-signature-v2"), "the sign report has the format")
  add_a_damage_of_the_object("the sign report names another identity", make_an_edit_that_sets_a_member(sign_report_path + ("agent_identity_urn",), URN_OF_THE_TEST_IDENTITY_OF_THIS_GATE), "the sign report names another identity than the record")
  add_a_damage_of_the_object("the sign report names another challenge", make_an_edit_that_sets_a_member(sign_report_path + ("challenge_wire_text",), CHALLENGE_OF_ANOTHER_REQUEST), "the sign report names another challenge than the record")
  add_a_damage_of_the_object("the message of the sign report has a digit changed", make_an_edit_that_changes_a_member_with_a_function(sign_report_path + ("message_hexadecimal",), change_the_first_character),
                             "the message in the sign report is not the signed message of the record")
  add_a_damage_of_the_object("the signature of the sign report has a digit changed", make_an_edit_that_changes_a_member_with_a_function(sign_report_path + ("signature_hexadecimal",), change_the_last_character),
                             "the signature in the sign report is not the signature of the record")
  add_a_damage_of_the_object("the base64 signature of the sign report is another text", make_an_edit_that_sets_a_member(sign_report_path + ("signature_base64_of_the_octets",), "AAAA"),
                             "the base64 signature in the sign report is not the signature of the record")
  add_a_damage_of_the_object("the signature octet count of the sign report is 255", make_an_edit_that_sets_a_member(sign_report_path + ("signature_octet_count",), 255), "the signature octet count in the sign report is not the length of the signature")
  add_a_damage_of_the_object("the route of the signature is the SDK", make_an_edit_that_sets_a_member(sign_report_path + ("route_name",), "sdk"), "the route of the signature is 'sdk'")
  add_a_damage_of_the_object("the sign report names the device kind piv", make_an_edit_that_sets_a_member(sign_report_path + ("local_signing_device_type",), "piv"), "the sign report names another device kind than the identity")
  add_a_damage_of_the_object("the signer reported the algorithm RSASSA-PSS-SHA256", make_an_edit_that_sets_a_member(sign_report_path + ("algorithm_text_as_reported_by_the_signer_or_none",), "RSASSA-PSS-SHA256"),
                             "the signer reported the algorithm 'RSASSA-PSS-SHA256'")
  add_a_damage_of_the_object("the signature scheme is PS256", make_an_edit_that_sets_a_member(sign_report_path + ("signature_scheme_short_name_or_none_when_not_reported",), "PS256"), "the signature scheme is 'PS256'")
  add_a_damage_of_the_object("the public fact of the signer is not a handle", make_an_edit_that_sets_a_member(sign_report_path + ("public_facts_reported_by_the_signer",), {"ak_handle": "80FFFFFF"}),
                             "the public facts that the signer reported are not exactly one ak_handle")
  add_a_damage_of_the_object("the public facts of the signer have a member more", make_an_edit_that_sets_a_member(sign_report_path + ("public_facts_reported_by_the_signer",), {"ak_handle": "0x80FFFFFF", "serial_number": "1"}),
                             "the public facts that the signer reported are not exactly one ak_handle")
  add_a_damage_of_the_object("the sign report names another helper file", make_an_edit_that_sets_a_member(sign_report_path + ("helper_binary_file_name",), "oneid-enroll-linux-amd64"), "the helper file name is not")
  add_a_damage_of_the_object("the describe report was made after the signature", make_an_edit_that_sets_a_member(describe_report_path + ("made_at_unix_seconds",), honest_signing_time + 1),
                             "the times of the describe report and of the sign report are not whole seconds in this order")
  add_a_damage_of_the_object("the signing time is not a whole number", make_an_edit_that_sets_a_member(sign_report_path + ("signed_at_unix_seconds",), float(honest_signing_time)),
                             "the times of the describe report and of the sign report are not whole seconds in this order")
  add_a_damage_of_the_object("the signing time is before the leaf certificate was valid",
                             make_an_edit_that_does_all_of_these(make_an_edit_that_sets_a_member(describe_report_path + ("made_at_unix_seconds",), 1600000000), make_an_edit_that_sets_a_member(sign_report_path + ("signed_at_unix_seconds",), 1600000000)),
                             "certificate 0 of the chain was not valid when the signature was made")
  add_a_damage_of_the_object("the signing time is after the leaf certificate expired", make_an_edit_that_sets_a_member(sign_report_path + ("signed_at_unix_seconds",), 4102444800),
                             "certificate 0 of the chain was not valid when the signature was made")
  add_a_damage_of_the_object("the signer took three thousand seconds", make_an_edit_that_sets_a_member_in_every_one_of_these_places(PATHS_OF_THE_SECONDS_THE_SIGNER_TOOK_IN_A_RECORD, 3000),
                             "the seconds that the signer took are not one number")
  add_a_damage_of_the_object("the seconds of the signer differ between the two places", make_an_edit_that_sets_a_member(sign_report_path + ("seconds_the_signer_took",), 1.0), "the seconds that the signer took are not one number")
  add_a_damage_of_the_object("the seconds of the signer are the boolean true", make_an_edit_that_sets_a_member_in_every_one_of_these_places(PATHS_OF_THE_SECONDS_THE_SIGNER_TOOK_IN_A_RECORD, True),
                             "the seconds that the signer took are not one number")
  add_a_damage_of_the_object("the module hash of the key machine is changed", make_an_edit_that_changes_a_member_with_a_function(("key_machine", "sha256_hexadecimal_of_the_device_facing_module_file"), change_the_first_character),
                             "the device-facing module that made the record (key_machine")
  add_a_damage_of_the_object("the module hash of the sign report is changed", make_an_edit_that_changes_a_member_with_a_function(sign_report_path + ("sha256_hexadecimal_of_the_device_facing_module_file",), change_the_first_character),
                             "the device-facing module that made the record (sign_report")
  add_a_damage_of_the_object("the driver hash of the describe report is changed", make_an_edit_that_changes_a_member_with_a_function(describe_report_path + ("sha256_hexadecimal_of_this_driver_file",), change_the_first_character),
                             "the driver that made the record (describe_report")
  add_a_damage_of_the_object("the helper hash of the sign report is another", make_an_edit_that_changes_a_member_with_a_function(sign_report_path + ("sha256_hexadecimal_of_the_helper_file",), change_the_first_character),
                             "the helper file hash in sign_report is not the helper file hash of the key machine")
  add_a_damage_of_the_object("the helper hash of the key machine alone is another", make_an_edit_that_changes_a_member_with_a_function(("key_machine", "sha256_hexadecimal_of_the_helper_file"), change_the_first_character),
                             "the helper file hash in helper_version_report is not the helper file hash of the key machine")
  add_a_damage_of_the_object("the helper hash of the key machine has 63 digits", make_an_edit_that_changes_a_member_with_a_function(("key_machine", "sha256_hexadecimal_of_the_helper_file"), lambda text: text[:-1]),
                             "is not 64 lowercase hexadecimal digits")
  add_a_damage_of_the_object("the helper version is older than the minimum of the SDK", make_an_edit_that_sets_a_member_in_every_one_of_these_places(PATHS_OF_THE_HELPER_VERSION_IN_A_RECORD, "2.9.9"),
                             "is older than the minimum that the real 1id SDK accepts")
  add_a_damage_of_the_object("the helper version is not three numbers", make_an_edit_that_sets_a_member_in_every_one_of_these_places(PATHS_OF_THE_HELPER_VERSION_IN_A_RECORD, "three"), "is not three numbers")
  add_a_damage_of_the_object("the helper calls itself another program", make_an_edit_that_sets_a_member_in_every_one_of_these_places(PATHS_OF_THE_HELPER_PROGRAM_NAME_IN_A_RECORD, "other-program"), "the helper reports itself as 'other-program'")
  add_a_damage_of_the_object("the describe report holds another helper version than the key machine", make_an_edit_that_sets_a_member(describe_report_path + ("helper_version_report", "version"), "3.0.1"),
                             "the helper version report of the describe report is not the one of the key machine")
  return rows


def make_the_planted_damages_to_the_world_the_presentations_and_the_verifier_options(honest_record: Dict[str, Any]) -> List[PlantedDamageToARecord]:
  rows: List[PlantedDamageToARecord] = []

  def add_a_damage_of_the_object(name: str, edit: Callable[[Dict[str, Any]], None], phrase: str) -> None:
    rows.append((name, make_a_text_damage_from_an_edit_of_the_object(edit), phrase))

  def change_the_last_character(text: str) -> str:
    return change_the_character_of_a_text_at(text, len(text) - 1)

  def make_an_edit_that_replaces_the_published_list_through_the_library(change_the_entries: Callable[[List[int]], List[int]]) -> Callable[[Dict[str, Any]], None]:
    def edit(record: Dict[str, Any]) -> None:
      world = record["world"]
      entries = [int(entry_text, 16) for entry_text in json.loads(world["published_list_text"])["entries"]]
      world["published_list_text"] = render_published_list_text(PublishedList(world["list_name"], world["list_version"], change_the_entries(entries)))
    return edit

  def make_an_edit_that_changes_the_entry_texts_of_the_published_list_directly(change_the_entry_texts: Callable[[List[str]], List[str]]) -> Callable[[Dict[str, Any]], None]:
    def edit(record: Dict[str, Any]) -> None:
      world = record["world"]
      document = json.loads(world["published_list_text"])
      document["entries"] = change_the_entry_texts(document["entries"])
      world["published_list_text"] = json.dumps(document, separators=(",", ":")) + "\n"
    return edit

  another_publisher_public_key_hexadecimal = ed25519.Ed25519PrivateKey.from_private_bytes(hashlib.sha256(b"airs-zkpr c6-9 check 8: another publisher").digest()).public_key().public_bytes(
    serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
  issued_at = honest_record["world"]["signed_root_record"]["issued_at"]
  signed_root_record_path = ("world", "signed_root_record")
  presentation_of_python_path = ("presentations", 0)
  presentation_of_javascript_path = ("presentations", 1)
  add_a_damage_of_the_object("two entries of the published list are swapped", make_an_edit_that_replaces_the_published_list_through_the_library(lambda entries: entries[:5] + [entries[6], entries[5]] + entries[7:]),
                             "the root of the signed root record is not the root that this gate works out from the published list")
  add_a_damage_of_the_object("entry 0 of the published list is another number", make_an_edit_that_replaces_the_published_list_through_the_library(lambda entries: [1] + entries[1:]),
                             "the list entry at position 0 is not the hardware-bound leaf of member 0")
  add_a_damage_of_the_object("the published list has one entry fewer", make_an_edit_that_replaces_the_published_list_through_the_library(lambda entries: entries[:-1]), "the published list does not hold 100 entries")
  add_a_damage_of_the_object("an entry of the published list is there twice", make_an_edit_that_changes_the_entry_texts_of_the_published_list_directly(lambda texts: texts[:7] + [texts[8]] + texts[8:]),
                             "the published list holds an entry twice")
  add_a_damage_of_the_object("an entry of the published list is in capital letters", make_an_edit_that_changes_the_entry_texts_of_the_published_list_directly(lambda texts: texts[:3] + ["0x" + texts[3][2:].upper()] + texts[4:]),
                             "is not a nonzero field element in wire form")
  add_a_damage_of_the_object("the published list has a space that the library does not write", make_an_edit_that_changes_a_member_with_a_function(("world", "published_list_text"), lambda text: text.replace(",", ", ", 1)),
                             "is not the canonical text that the library renders for its entries")
  add_a_damage_of_the_object("the published list has another format text", make_an_edit_that_changes_a_member_with_a_function(("world", "published_list_text"), lambda text: text.replace("airs-zkpr-published-list-v1", "airs-zkpr-published-list-v2")),
                             "the published list has the format")
  add_a_damage_of_the_object("the published list is not a text", make_an_edit_that_sets_a_member(("world", "published_list_text"), 5), "the published list is not a text")
  add_a_damage_of_the_object("the name of the list of the world is another", make_an_edit_that_sets_a_member(("world", "list_name"), "another-list"), "the name or the version of the published list is not the one of the world")
  add_a_damage_of_the_object("the nickname of member 0 has a digit changed", make_an_edit_that_changes_a_member_with_a_function(("world", "nickname_of_member_zero_wire_text"), change_the_last_character),
                             "the nickname of member 0 in the record is not the nickname that this gate works out")
  add_a_damage_of_the_object("the world has another name", make_an_edit_that_sets_a_member(("world", "world_name"), "another_world"), "the world member world_name is")
  add_a_damage_of_the_object("the world has 99 members", make_an_edit_that_sets_a_member(("world", "number_of_members"), 99), "the world member number_of_members is")
  add_a_damage_of_the_object("the depth of the tree is the text 20", make_an_edit_that_sets_a_member(("world", "tree_depth"), "20"), "the world member tree_depth is")
  add_a_damage_of_the_object("the identity key is said to be member 1", make_an_edit_that_sets_a_member(("world", "position_of_the_member_whose_key_is_the_identity_key"), 1), "the world member position_of_the_member_whose_key_is_the_identity_key is")
  add_a_damage_of_the_object("the signature of the signed root record has a digit changed", make_an_edit_that_changes_a_member_with_a_function(signed_root_record_path + ("signature",), change_the_last_character),
                             "the Ed25519 signature of the signed root record does not verify")
  add_a_damage_of_the_object("the root of the signed root record is another", make_an_edit_that_changes_a_member_with_a_function(signed_root_record_path + ("root",), change_the_last_character),
                             "the root of the signed root record is not the root that this gate works out from the published list")
  add_a_damage_of_the_object("the signed root record counts 99 entries", make_an_edit_that_sets_a_member(signed_root_record_path + ("entry_count",), 99), "the signed root record does not describe the list of the world")
  add_a_damage_of_the_object("the signed root record has another format text", make_an_edit_that_sets_a_member(signed_root_record_path + ("format",), "airs-zkpr-signed-root-v2"), "the signed root record has the format")
  add_a_damage_of_the_object("the signed root record names another publisher key than the world", make_an_edit_that_sets_a_member(signed_root_record_path + ("publisher_public_key",), another_publisher_public_key_hexadecimal),
                             "the signed root record names another publisher key than the world")
  add_a_damage_of_the_object("the publisher key is another one in both places", make_an_edit_that_sets_a_member_in_every_one_of_these_places(PATHS_OF_THE_TRUSTED_PUBLISHER_KEY_IN_A_RECORD, another_publisher_public_key_hexadecimal),
                             "the trusted publisher key is not the TEST key that the public seed text of the world gives")
  add_a_damage_of_the_object("the verifier options expect the challenge of another request", make_an_edit_that_sets_a_member(("verifier_options", "expected_challenge"), CHALLENGE_OF_ANOTHER_REQUEST),
                             "the verifier options expect another challenge than the record")
  add_a_damage_of_the_object("the verifier options name another origin", make_an_edit_that_sets_a_member(("verifier_options", "relying_party_origin"), "https://other.example"),
                             "the origin and the period of the verifier options do not give the scope of the presentations")
  add_a_damage_of_the_object("the clock of the verifier options is a day and a second after the signed root", make_an_edit_that_sets_a_member(("verifier_options", "now_unix_seconds"), issued_at + 86401),
                             "the clock, the root age or the minimum list size of the verifier options do not fit the signed root record")
  add_a_damage_of_the_object("the minimum list size of the verifier options is 101", make_an_edit_that_sets_a_member(("verifier_options", "minimum_list_size"), 101),
                             "the clock, the root age or the minimum list size of the verifier options do not fit the signed root record")
  add_a_damage_of_the_object("the clock of the verifier options is not a whole number", make_an_edit_that_sets_a_member(("verifier_options", "now_unix_seconds"), float(issued_at + 100)),
                             "the clock, the root age or the minimum list size of the verifier options do not fit the signed root record")
  add_a_damage_of_the_object("the presentations are in the other order", make_an_edit_that_changes_a_member_with_a_function(("presentations",), lambda entries: list(reversed(entries))),
                             "the presentations are not one of each library, in the order")
  add_a_damage_of_the_object("one presentation is missing", make_an_edit_that_changes_a_member_with_a_function(("presentations",), lambda entries: entries[:1]), "the presentations are not one of each library, in the order")
  add_a_damage_of_the_object("the Python adapter asked the message signer twice", make_an_edit_that_changes_a_member_with_a_function(presentation_of_python_path + ("messages_that_the_adapter_asked_the_message_signer_to_sign_hexadecimal",), lambda messages: messages + messages),
                             "did not ask the message signer once, with the signed message of the record")
  add_a_damage_of_the_object("the proof of the JavaScript presentation took no time", make_an_edit_that_sets_a_member(presentation_of_javascript_path + ("seconds_of_the_proof",), 0),
                             "the seconds of the proof made by the javascript library are not a number")
  add_a_damage_of_the_object("the Python presentation names the ordinary recipe", make_an_edit_that_sets_a_member(presentation_of_python_path + ("presentation", "recipe"), NAME_OF_THE_RECIPE_OF_THE_ORDINARY_R1),
                             "does not name the format, the recipe and the list that this gate expects")
  add_a_damage_of_the_object("the Python presentation is about the challenge of another request", make_an_edit_that_sets_a_member(presentation_of_python_path + ("presentation", "challenge"), CHALLENGE_OF_ANOTHER_REQUEST),
                             "is not about the challenge and the scope of the record")
  add_a_damage_of_the_object("the JavaScript presentation is about another scope", make_an_edit_that_sets_a_member(presentation_of_javascript_path + ("presentation", "scope"), "airs-ticket-v1|https://other.example|2026-12"),
                             "is not about the challenge and the scope of the record")
  add_a_damage_of_the_object("the list root of the JavaScript presentation has a digit changed", make_an_edit_that_changes_a_member_with_a_function(presentation_of_javascript_path + ("presentation", "list_root"), change_the_last_character),
                             "the list root of the presentation made by the javascript library is not the root")
  add_a_damage_of_the_object("the nickname of the Python presentation has a digit changed", make_an_edit_that_changes_a_member_with_a_function(presentation_of_python_path + ("presentation", "nickname"), change_the_last_character),
                             "the nickname of the presentation made by the python library is not the nickname of member 0")
  add_a_damage_of_the_object("the proof of the Python presentation is an empty object", make_an_edit_that_sets_a_member(presentation_of_python_path + ("presentation", "proof"), base64.b64encode(b"{}").decode("ascii")),
                             "is not a base64 Groth16 proof document of the curve bn128")
  add_a_damage_of_the_object("the proof of the JavaScript presentation is not base64", make_an_edit_that_sets_a_member(presentation_of_javascript_path + ("presentation", "proof"), "!!! not base64 !!!"),
                             "is not a base64 Groth16 proof document of the curve bn128")
  add_a_damage_of_the_object("the JavaScript presentation has a member more", make_an_edit_that_sets_a_member(presentation_of_javascript_path + ("presentation", "an_extra_member"), "x"),
                             "the presentation made by the javascript library has the members")
  add_a_damage_of_the_object("the verification key hash of the record is another", make_an_edit_that_changes_a_member_with_a_function(("verification_key_sha256_hexadecimal",), lambda text: change_the_character_of_a_text_at(text, 0)),
                             "the verification key of the record is not the verification key of the parameters of this tree")
  return rows


def make_the_planted_damages_to_the_record(honest_record: Dict[str, Any]) -> List[PlantedDamageToARecord]:
  rows = (make_the_planted_damages_to_the_text_the_member_names_and_the_top_level_facts() + make_the_planted_damages_to_the_identity_and_its_certificate_chain(honest_record)
          + make_the_planted_damages_to_the_key_the_message_and_the_signature(honest_record) + make_the_planted_damages_to_what_the_key_machine_reported(honest_record)
          + make_the_planted_damages_to_the_world_the_presentations_and_the_verifier_options(honest_record))
  names = [name for name, _damage, _phrase in rows]
  require(len(set(names)) == len(names), "two planted damages have the same name")
  return rows


def run_one_planted_damage_and_return_the_text_of_the_refusal(name: str, damage: Callable[[str], str], phrase_that_the_refusal_must_hold: str, honest_text: str,
                                                              check_of_the_record: Optional[Callable[[str, str], Any]] = None) -> str:
  """`check_of_the_record` is the check that is tested; the default is the static check of this gate (a stand-in is given only by the controls of this machinery)."""
  damaged_text = damage(honest_text)
  require(damaged_text != honest_text, f"the planted damage {name!r} changed nothing")
  try:
    (check_of_the_record if check_of_the_record is not None else check_a_record_offline_without_running_any_proof_or_raise)(damaged_text, "the damaged record")
  except AssertionError as refusal:
    text_of_the_refusal = str(refusal)
  except Exception as crash:  # a damage that makes the check crash instead of refuse is a defect of the check (every refusal of this gate is an AssertionError)
    raise AssertionError(f"the planted damage {name!r} made the check crash with {type(crash).__name__}: {crash}") from None
  else:
    raise AssertionError(f"the planted damage {name!r} was ACCEPTED by the check of the record")
  require(phrase_that_the_refusal_must_hold in text_of_the_refusal,
          f"the planted damage {name!r} was refused, but not for the planted reason: the refusal says {text_of_the_refusal[:400]!r}; it must hold {phrase_that_the_refusal_must_hold!r}")
  return text_of_the_refusal


def run_the_negative_controls_of_the_formulas_of_this_gate(honest_certificates: List[CertificateReadByTheGate]) -> Dict[str, int]:
  from airs_zero_knowledge_privacy_recipes.core.poseidon_merkle_tree_with_fixed_depth import PoseidonMerkleTreeWithFixedDepth  # noqa: PLC0415
  check_the_textbook_rsassa_against_openssl_or_raise()
  # ---- encoded messages that are made by hand (with the private exponent): the textbook RSASSA and OpenSSL must both accept the correct one and both refuse every other one
  key = get_another_rsa_2048_private_key()
  private_numbers = key.private_numbers()
  modulus, public_exponent = private_numbers.public_numbers.n, private_numbers.public_numbers.e
  message = b"airs-zkpr check 8: the message of the signatures that are made by hand"
  digest_info = DIGEST_INFO_PREFIX_OF_SHA256_TYPED_HERE + hashlib.sha256(message).digest()
  digest_info_of_sha1 = bytes.fromhex("3021300906052b0e03021a05000414") + hashlib.sha1(message).digest()
  encoded_messages_made_by_hand = (
    ("a correct encoded message", b"\x00\x01" + b"\xff" * (256 - len(digest_info) - 3) + b"\x00" + digest_info, True),
    ("a DigestInfo of SHA-1", b"\x00\x01" + b"\xff" * (256 - len(digest_info_of_sha1) - 3) + b"\x00" + digest_info_of_sha1, False),
    ("block type 2 instead of block type 1", b"\x00\x02" + b"\xff" * (256 - len(digest_info) - 3) + b"\x00" + digest_info, False),
    ("garbage behind the digest", b"\x00\x01" + b"\xff" * (256 - len(digest_info) - 3 - 8) + b"\x00" + digest_info + b"\x01" * 8, False),
    ("no zero octet between the padding and the DigestInfo", b"\x00\x01" + b"\xff" * (256 - len(digest_info) - 2) + digest_info, False),
    ("a padding of only seven octets", b"\x00\x01" + b"\xff" * 7 + b"\x00" + digest_info + b"\x00" * (256 - 2 - 7 - 1 - len(digest_info)), False))
  for name, encoded_message, must_be_accepted in encoded_messages_made_by_hand:
    require(len(encoded_message) == 256, f"the encoded message {name!r} that is made by hand has {len(encoded_message)} octets")
    signature = pow(int.from_bytes(encoded_message, "big"), private_numbers.d, modulus).to_bytes(256, "big")
    accepted_by_the_textbook_algorithm = verify_an_rsassa_pkcs1_v1_5_sha256_signature_with_the_textbook_algorithm(modulus, public_exponent, message, signature)
    try:
      key.public_key().verify(signature, message, padding.PKCS1v15(), hashes.SHA256())
      accepted_by_openssl = True
    except InvalidSignature:
      accepted_by_openssl = False
    require(accepted_by_the_textbook_algorithm is must_be_accepted and accepted_by_openssl is must_be_accepted,
            f"{name}: the textbook RSASSA of this gate says {accepted_by_the_textbook_algorithm} and OpenSSL says {accepted_by_openssl}; both must say {must_be_accepted}")
  # ---- the DER reader refuses what is not a certificate
  leaf_der = honest_certificates[0].whole_der
  damaged_certificates = (
    ("a certificate cut short by five octets", leaf_der[:-5], "truncated"), ("a certificate with an octet added", leaf_der + b"\x00", "is not one DER SEQUENCE that fills the data"),
    ("a certificate that begins with the tag of a SET", b"\x31" + leaf_der[1:], "is not one DER SEQUENCE that fills the data"),
    ("a certificate with a length that is not definite", leaf_der[:1] + b"\x80" + leaf_der[2:], "unreadable length"), ("no octets at all", b"", "no room for a tag and a length"),
    ("octets that are not DER", bytes(range(40)), "is not one DER SEQUENCE that fills the data"))
  for name, damaged_der, phrase in damaged_certificates:
    refusal = run_an_action_and_return_the_text_of_its_refusal_or_none_when_it_is_accepted(
      lambda _der=damaged_der: read_and_check_the_certificate_chain_of_a_record_or_raise(make_a_pem_block_from_certificate_octets(_der), "a damaged certificate"))
    require(refusal is not None and phrase in refusal, f"the DER reader of this gate does not refuse {name} for the reason {phrase!r}: {refusal!r}")
  # ---- the DER reader on small elements that are made by hand, and the walk of the chain on chains that are changed by hand. Requirements that overlap are told apart by the text of the refusal: a reader or a
  # walk that had lost one of them would still refuse the damaged certificate above, for another reason (found by the mutation calibration of this gate, in which each loss below survived).
  der_elements_made_by_hand = (
    ("a tag of more than one octet", b"\x3f\x00", lambda _octets: read_one_der_element(_octets, 0), "has a tag of more than one octet"),
    ("an element that is longer than the data", b"\x04\x05\x01\x02", lambda _octets: read_one_der_element(_octets, 0), "an element is longer than the data"),
    # a SEQUENCE of three octets whose only child declares five octets of content, which still lie inside the data: the child is longer than its parent
    ("a child that is longer than its parent and still inside the data", b"\x30\x03\x04\x05\x01\x02\x03\x04\x05", lambda _octets: read_the_children_of_a_der_element(_octets, read_one_der_element(_octets, 0)), "is longer than its parent"))
  for name, octets_of_the_element, read_the_element, phrase in der_elements_made_by_hand:
    refusal = run_an_action_and_return_the_text_of_its_refusal_or_none_when_it_is_accepted(lambda _octets=octets_of_the_element, _read=read_the_element: _read(_octets))
    require(refusal is not None and phrase in refusal, f"the DER reader of this gate does not refuse {name} for the reason {phrase!r}: {refusal!r}")
  chain_of_this_gate_text = make_a_certificate_chain_text_with_a_leaf_for_a_public_key(get_another_rsa_2048_private_key().public_key())
  leaf_of_this_gate_der, authority_of_this_gate_der = split_a_pem_text_into_certificates_in_der_form(chain_of_this_gate_text)
  require(run_an_action_and_return_the_text_of_its_refusal_or_none_when_it_is_accepted(
    lambda: read_and_check_the_certificate_chain_of_a_record_or_raise(chain_of_this_gate_text, "the unchanged chain of this gate")) is None, "the walk of the chain refuses a chain that is not changed")
  element_of_sha256_with_rsa_encryption = b"\x06\x09" + OBJECT_IDENTIFIER_SHA256_WITH_RSA_ENCRYPTION_CONTENT_TYPED_HERE
  element_of_sha384_with_rsa_encryption = b"\x06\x09" + OBJECT_IDENTIFIER_SHA256_WITH_RSA_ENCRYPTION_CONTENT_TYPED_HERE[:-1] + b"\x0c"
  require(leaf_of_this_gate_der.count(element_of_sha256_with_rsa_encryption) == 2, "the leaf certificate of this gate does not name its signature algorithm twice (inside its signed part and behind it)")
  authority_name_of_this_gate = x509.load_der_x509_certificate(authority_of_this_gate_der).subject
  p256_key_of_an_authority_that_is_not_rsa = get_the_private_key_of_the_p256_identity()
  authority_with_a_p256_key = (x509.CertificateBuilder().subject_name(authority_name_of_this_gate).issuer_name(authority_name_of_this_gate).public_key(p256_key_of_an_authority_that_is_not_rsa.public_key())
                               .serial_number(79).not_valid_before(START_OF_THE_VALIDITY_OF_THE_CERTIFICATES_OF_THIS_GATE).not_valid_after(END_OF_THE_VALIDITY_OF_THE_CERTIFICATES_OF_THIS_GATE)
                               .sign(p256_key_of_an_authority_that_is_not_rsa, hashes.SHA256()))
  chains_changed_by_hand = (
    ("a leaf that names another signature algorithm in both places", make_a_pem_block_from_certificate_octets(leaf_of_this_gate_der.replace(element_of_sha256_with_rsa_encryption, element_of_sha384_with_rsa_encryption))
     + make_a_pem_block_from_certificate_octets(authority_of_this_gate_der), "is not signed with sha256WithRSAEncryption"),
    # the first of the two names is the one inside the signed part
    ("a leaf that names another signature algorithm inside its signed part only", make_a_pem_block_from_certificate_octets(leaf_of_this_gate_der.replace(element_of_sha256_with_rsa_encryption, element_of_sha384_with_rsa_encryption, 1))
     + make_a_pem_block_from_certificate_octets(authority_of_this_gate_der), "names two different signature algorithms"),
    ("an authority that holds a P-256 key", make_a_pem_block_from_certificate_octets(leaf_of_this_gate_der) + authority_with_a_p256_key.public_bytes(serialization.Encoding.PEM).decode("ascii"), "does not hold an RSA key"))
  for name, damaged_chain_text, phrase in chains_changed_by_hand:
    refusal = run_an_action_and_return_the_text_of_its_refusal_or_none_when_it_is_accepted(lambda _text=damaged_chain_text: read_and_check_the_certificate_chain_of_a_record_or_raise(_text, "a chain that is changed by hand"))
    require(refusal is not None and phrase in refusal, f"the walk of the chain does not refuse {name} for the reason {phrase!r}: {refusal!r}")
  # ---- the Merkle root of this gate against hand-worked small trees, against the library's tree, and against changes
  label = label_value_of_a_label_name("tree_node")
  leaf_a, leaf_b, leaf_c = 11, 22, 33
  require(work_out_the_merkle_root_of_leaves_with_the_gates_own_poseidon([leaf_a, leaf_b, leaf_c], 2) == poseidon_of([label, poseidon_of([label, leaf_a, leaf_b]), poseidon_of([label, leaf_c, 0])]),
          "the Merkle root of three leaves in a tree of depth 2 is not the root that is worked out by hand")
  require(work_out_the_merkle_root_of_leaves_with_the_gates_own_poseidon([leaf_a], 2) == poseidon_of([label, poseidon_of([label, leaf_a, 0]), poseidon_of([label, 0, 0])]),
          "the Merkle root of one leaf in a tree of depth 2 is not the root that is worked out by hand")
  root_of_three_leaves = work_out_the_merkle_root_of_leaves_with_the_gates_own_poseidon([leaf_a, leaf_b, leaf_c], 2)
  require(root_of_three_leaves != work_out_the_merkle_root_of_leaves_with_the_gates_own_poseidon([leaf_a, leaf_b, 34], 2), "the Merkle root does not change when a leaf changes")
  require(root_of_three_leaves != work_out_the_merkle_root_of_leaves_with_the_gates_own_poseidon([leaf_a, leaf_c, leaf_b], 2), "the Merkle root does not change when two leaves change places")
  seven_leaves = [1000 + 7 * position for position in range(7)]
  require(work_out_the_merkle_root_of_leaves_with_the_gates_own_poseidon(seven_leaves, 5) == PoseidonMerkleTreeWithFixedDepth(5, seven_leaves).root, "the Merkle root of this gate is not the root of the library's tree for seven leaves in a tree of depth 5")
  for name, leaves, tree_depth in (("no leaf", [], 2), ("five leaves in a tree of depth 2", [1, 2, 3, 4, 5], 2)):
    require(run_an_action_and_return_the_text_of_its_refusal_or_none_when_it_is_accepted(lambda _leaves=leaves, _depth=tree_depth: work_out_the_merkle_root_of_leaves_with_the_gates_own_poseidon(_leaves, _depth)) is not None,
            f"the Merkle root of this gate is worked out for {name}")
  # ---- the strict JSON reader
  strict_json_controls = (('{"a": 1, "a": 2}', "the same member name twice"), ('{"a": NaN}', "the JSON constant NaN is not allowed"), ('[Infinity]', "the JSON constant Infinity is not allowed"), ('{"a": ', "the text is not JSON"))
  for text, phrase in strict_json_controls:
    refusal = run_an_action_and_return_the_text_of_its_refusal_or_none_when_it_is_accepted(lambda _text=text: read_strict_json_text(_text, "a control"))
    require(refusal is not None and phrase in refusal, f"the strict JSON reader does not refuse {text!r} for the reason {phrase!r}: {refusal!r}")
  return {"signatures_made_by_hand": len(encoded_messages_made_by_hand), "damaged_certificates": len(damaged_certificates), "der_elements_made_by_hand": len(der_elements_made_by_hand),
          "chains_changed_by_hand": len(chains_changed_by_hand), "strict_json_controls": len(strict_json_controls), "merkle_controls": 6}


def require_that_the_machinery_of_the_planted_damages_catches_its_own_mistakes(honest_text: str) -> None:
  """A damage that changes nothing, a damage that the check accepts, a damage that the check refuses for another reason and a check that crashes must each make the machinery itself fail."""
  def what_the_machinery_says_for(name: str, damage: Callable[[str], str], phrase: str, check_of_the_record: Optional[Callable[[str, str], Any]] = None) -> Optional[str]:
    return run_an_action_and_return_the_text_of_its_refusal_or_none_when_it_is_accepted(lambda: run_one_planted_damage_and_return_the_text_of_the_refusal(name, damage, phrase, honest_text, check_of_the_record))

  damage_that_is_refused_for_the_record_format = make_a_text_damage_from_an_edit_of_the_object(make_an_edit_that_sets_a_member(("record_format",), "x"))
  said = what_the_machinery_says_for("a damage that changes nothing", lambda text: text, "anything")
  require(said is not None and "changed nothing" in said, f"the machinery of the planted damages does not notice a damage that changes nothing: {said!r}")
  said = what_the_machinery_says_for("a damage that only changes the formatting", lambda text: json.dumps(json.loads(text), indent=3) + "\n", "anything")
  require(said is not None and "was ACCEPTED" in said, f"the machinery of the planted damages does not notice a damage that the check accepts: {said!r}")
  said = what_the_machinery_says_for("a damage that is refused for another reason", damage_that_is_refused_for_the_record_format, "the signature of the record")
  require(said is not None and "not for the planted reason" in said, f"the machinery of the planted damages does not notice a refusal for another reason: {said!r}")

  def a_check_that_crashes(record_text: str, description: str) -> Any:
    raise KeyError("a member that is missing")

  said = what_the_machinery_says_for("a damage for which the check crashes", damage_that_is_refused_for_the_record_format, "anything", a_check_that_crashes)
  require(said is not None and "crash" in said, f"the machinery of the planted damages does not notice a check that crashes: {said!r}")
  said = what_the_machinery_says_for("a damage that is refused for the planted reason", damage_that_is_refused_for_the_record_format, "has the record format")
  require(said is None, f"the machinery of the planted damages refuses a damage that is refused for the planted reason: {said!r}")


def check_8_negative_controls_for_the_formulas_the_machinery_and_the_record(evidence: Dict[str, Any]) -> None:
  started = time.monotonic()
  record_path = DIRECTORY_OF_THE_RECORDS / NAMES_OF_THE_RECORD_FILES_THAT_MUST_EXIST[0]
  honest_text = record_path.read_text(encoding="utf-8")
  honest_record = read_strict_json_text(honest_text, record_path.name)
  require(serialize_a_record_like_the_tool_that_made_it(honest_record) == honest_text, f"{record_path.name} is not the text that this gate writes for its own record (the planted damages start from that text)")
  certificates = read_and_check_the_certificate_chain_of_a_record_or_raise(honest_record["identity"]["certificate_chain_pem_texts_by_name"]["identity_certificate_chain"], record_path.name)
  # ---- (a) the formulas of this gate
  controls_of_the_formulas = run_the_negative_controls_of_the_formulas_of_this_gate(certificates)
  # ---- (b) the honest record is accepted in every formatting, and the machinery of the planted damages catches its own mistakes
  honest_forms = (("as frozen", honest_text), ("indented by four", json.dumps(honest_record, indent=4) + "\n"), ("compact", json.dumps(honest_record, separators=(",", ":"))),
                  ("without the final line end", honest_text.rstrip("\n")))
  for form_name, text in honest_forms:
    check_a_record_offline_without_running_any_proof_or_raise(text, f"the honest record ({form_name})")
  require_that_the_machinery_of_the_planted_damages_catches_its_own_mistakes(honest_text)
  # ---- (c) the planted damages: each one is refused, and for the reason that names it
  planted_damages = make_the_planted_damages_to_the_record(honest_record)
  started_with_the_damages = time.monotonic()
  phrases_of_the_refusals = set()
  for name, damage, phrase in planted_damages:
    run_one_planted_damage_and_return_the_text_of_the_refusal(name, damage, phrase, honest_text)
    phrases_of_the_refusals.add(phrase)
  evidence["check_8_negative_controls"] = {
    "record_damaged": record_path.name, "controls_of_the_formulas": controls_of_the_formulas, "honest_forms_accepted": [form_name for form_name, _text in honest_forms], "number_of_planted_damages_refused_for_the_planted_reason": len(planted_damages),
    "number_of_distinct_phrases_of_the_refusals": len(phrases_of_the_refusals), "seconds_of_the_planted_damages": round(time.monotonic() - started_with_the_damages, 1), "seconds_of_the_check": round(time.monotonic() - started, 1)}


NUMBER_OF_CHECKS = 8
# The checks in order, as the mutation meta-test runs them (each is called with the evidence dictionary only).
CHECKS = [
  ("the structure of the adapters", check_1_the_structure_of_the_adapters),
  ("the digest signer of one challenge in both languages", check_2_the_digest_signer_of_one_challenge_in_both_languages),
  ("the SDK route with the real one_id package", check_3_the_sdk_route_with_the_real_one_id_package),
  ("the helper route in both languages and the command lines of the SDK", check_4_the_helper_route_in_both_languages_and_the_command_lines_of_the_sdk),
  ("real RSA presentations made through the adapters", check_5_real_rsa_presentations_made_through_the_adapters),
  ("the record of the real TPM signature checked offline", check_6_the_record_of_the_real_tpm_signature_checked_offline),
  ("no secret, signature, key or key hash in any error text", check_7_no_secret_signature_key_or_key_hash_in_any_error_text),
  ("negative controls for the formulas, the machinery and the record", check_8_negative_controls_for_the_formulas_the_machinery_and_the_record)]
if len(CHECKS) != NUMBER_OF_CHECKS:
  raise AssertionError("NUMBER_OF_CHECKS must be the number of checks in CHECKS")


def main() -> None:
  started_at = time.monotonic()
  print("=== Phase 6 gate C6.9: LEVEL B SIGNS WITH THE SIGNER OF THE 1ID IDENTITY ===")
  evidence: Dict[str, Any] = {"written_by_gate": Path(__file__).name}
  for position, (description, check) in enumerate(CHECKS, start=1):
    started_at_of_the_check = time.monotonic()
    print(f"[{position}/{NUMBER_OF_CHECKS}] {description}")
    check(evidence)
    seconds_of_the_check = round(time.monotonic() - started_at_of_the_check, 1)
    evidence.setdefault("seconds_of_each_check", {})[f"check_{position}"] = seconds_of_the_check
    print(f"      PASS ({seconds_of_the_check} s)")
  evidence["gate_seconds"] = round(time.monotonic() - started_at, 1)
  toolchain.write_evidence_json("phase_c6_9_level_b_identity_signer", evidence)
  print()
  print(f"=== ALL PHASE 6 LEVEL B IDENTITY SIGNER (C6.9) CHECKS PASS === ({evidence['gate_seconds']} s)")


if __name__ == "__main__":
  main()
