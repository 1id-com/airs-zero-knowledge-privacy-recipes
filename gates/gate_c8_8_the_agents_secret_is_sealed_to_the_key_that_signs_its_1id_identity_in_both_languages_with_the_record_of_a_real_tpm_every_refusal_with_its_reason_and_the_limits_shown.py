"""Phase 8 gate C8.8 THE AGENT'S SECRET IS SEALED TO THE KEY THAT SIGNS ITS 1ID IDENTITY (contract row RC-16; DECISIONS F63; the human's answer to Q5).

WHAT THIS GATE IS FOR. The human's answer to Q5 is that the key that signs for the agent's identity (`urn:aid:...`) must be the same key that the privacy routines use, so that no second key, PIN or file has to be
looked after. Level B (gate C6.9) uses that key to SIGN a challenge. This gate checks the other half of the answer: the per-list secrets of the agent's vault are SEALED to that key. The backend under test
(Python: agent/one_id_identity_signature_sealing_backend.py; JavaScript: the same name with .mjs) asks the 1id signer (the same message signer that the Level B adapter takes) for an RSASSA-PKCS1-v1_5 signature
over a message that holds the list name and a fresh salt, turns the signature into a key with HKDF-SHA-256, and seals the secret with AES-256-GCM. The signature is deterministic, so the same key signing the same
message later gives the same sealing key; the sealed file holds the salt, the nonce, the ciphertext and the SHA-256 of the identity's public key, and no signature and no key.

WHAT THE GATE CAN AND CANNOT SHOW. The real devices (the TPM and the YubiKey of the machine `rog`) are not here when the gate runs. The real device evidence is the frozen RECORD of one sealing and one opening
on `rog` through its TPM identity key (evidence/level_b_identity_signer_records/tpm_identity_key_vault_sealing_of_the_rog_laptop.json); check 7 checks that record again, offline, and the library of BOTH
languages opens the real sealed file from the recorded signature. Everything else is checked against SOFTWARE identities (the real `oneid` 4.0.0 SDK with a real credentials file, real certificates) and against
the TEST DOUBLE of the helper program (tools/test_double_of_the_oneid_enroll_helper_that_answers_the_sign_and_version_commands.py: it is NOT the helper and proves nothing about the helper).

Components under test: the two backend files; through them the vault of each language, the message signers of the Level B adapter, the Level B arithmetic that verifies the signature, and the public key reader.

Independent oracles: (a) this gate's OWN derivation of the sealing message, the associated data, the HKDF key and the AES-256-GCM opening, written from the text of the specification (the label, the member names
and the sizes are typed in tools/phase8_sealing_gate_helpers.py, not read from the library), with `cryptography`'s HKDF and AESGCM; (b) this gate's own textbook RSASSA-PKCS1-v1_5 check (typed DigestInfo prefix);
(c) `cryptography`'s DER of the public key, for the hash of the identity key; (d) the real `oneid` 4.0.0 package for the SDK route and its purpose guard; (e) the written-forms scanner of this gate for every
way in which a secret, a signature or a key could appear in a file, a message or an error text.

Checks (all GATED):
  1. STRUCTURE: both backend files import nothing that starts a process, opens a network connection or writes a file; the signer is asked in exactly one place and only with the sealing message that the
     backend itself builds; nothing but the signer, the public key and its hash is kept in the object; the constants equal the typed text of the specification and the member of spec/protocol_conventions.json;
     the public names are in both indexes; importing either backend does nothing (audit hook of Python; patched built-in modules of Node); the DER encoding of the public key (four RSA keys: the identity, another
     one and two fresh ones) and the start of the sealing message (the label and its separator) that the JAVASCRIPT code builds equal what the `cryptography` package and the typed label give (found by the mutation
     meta-test: the hash of the key and the key derived from the signature depend on those bytes, and nothing else in the gate would notice a JavaScript twin that differs in both places consistently); the
     synchronous JavaScript signer takes its console-window setting from a constant that is `true` (no run on Linux can show the effect, so the gate reads the text).
  2. THE HONEST ROUND TRIP (Python and JavaScript, the same cases): lists are created in one process and opened in a NEW process; the gate opens every sealed file again with its own derivation; the signer
     was asked twice per seal and once per opening; the file holds exactly the members that the specification says and no secret, signature or key in any written form; Python seals and JavaScript opens, and the
     other way round; the SDK route (Python, the real SDK with a software identity) and the helper route through the factory (both languages, a test double of the helper that the SDK installed) work.
  3. EVERY REFUSAL WITH ITS OWN REASON (both languages, the same table): a file of another list, another backend, another format, another identity key (refused BEFORE the signer is asked), a changed salt, nonce,
     ciphertext or tag, a member added or removed, a bad length, bad base64; a signer that answers with another key's signature, a signature made for Level B, another scheme, a refusal, an exception, a
     non-signature, an async function (JavaScript); a signer that is not deterministic (PSS, ECDSA, a flipped bit); the helper route (a hang, a missing file, a hash that is not the pinned one, an error code);
     an identity of another key type (RSA-3072, P-256, Ed25519) or none; a refusal writes nothing and changes nothing. Also: the arguments that the BACKEND ITSELF refuses before it asks the signer (the forms
     of a list name that the specification refuses, a secret that is not 32 octets) and the edges of what it accepts (names of 1 and 200 characters and every allowed mark, sealed by each language and opened by
     both); the options of the one-call factory reach the signer and the identity reader (time limit, the pinned hash of the helper in lower and upper case digits and a wrong one, the device type, the serial
     number, the name of the certificate chain, the credentials directory); and the error codes of the helper (a code that every JavaScript object inherits, a code of the wrong form that carries a PIN, an
     answer that is a JSON list).
  4. THE SIGNER IS ASKED ONLY FOR THE SEALING MESSAGE: every message that any signer was asked to sign in this gate has the label, the list name and the salt of the file, and nothing else; none starts with the
     Level B prefix or the reserved Mode 1 label; the real SDK's purpose guard accepts the sealing message and refuses a Mode 1 message; a Level B signature cannot open a sealed file.
  5. THE VAULT OVER THIS BACKEND: 200 distinct lists, 200 distinct secrets, the same after a restart, other secrets under another vault, the same values across the two languages, two processes that create one
     list at the same moment end with one file, owner-only permissions, and no secret, signature or key in any file of the vault. (The rules 5 and 7 of gate C2.5 are for the software backend only; they are
     repeated here for this backend: DECISIONS F63.)
  6. NO SECRET, SIGNATURE, KEY OR KEY HASH IN ANY ERROR TEXT: every refusal text and every standard error of the drivers of this gate, and cases stuffed with markers (a signer that raises `PIN 482915`, a helper that
     says it on standard output and standard error, a credentials file with a client secret, a mail password and an enclave key), contain no marker and no written form of the secret, the signature, the sealing
     key or the modulus.
  7. THE RECORD OF THE REAL TPM, offline: everything of tools/phase8_sealing_gate_helpers.py `check_a_sealing_record_or_raise` (strict JSON, the members, the chain, the leaf key, the signature checked with
     textbook RSA, the sealed file opened again here, two separate processes, the files that ran equal to the files of this tree, the identity equal to the one of the Level B record), and the library of both
     languages opens the real sealed file, given the recorded signature for the recorded message. (It is check 7 and not check 6 on purpose: the record names the SHA-256 of every library file that ran on the key
     machine, so it also fails for ANY edit of those files; the mutation meta-test runs checks 1 to 6 against a library with one planted defect, and must see a defect in the BEHAVIOUR of the checks before it,
     never be satisfied by the hash of a file.)
  8. NEGATIVE CONTROLS: the gate's own tools refuse what they must (the scanner finds planted forms, the textbook check refuses a changed signature, a longer one, one that is not below the modulus, a block with
     one padding octet changed, another key, a PSS signature, the opening refuses damage, the strict JSON reader refuses a duplicate member name); planted damage to the real record (about fifty damages, each
     one by itself) is refused by the check that must refuse it, for the planted reason, and a damaged certificate or sealed file is a REFUSAL of the record and never an error of the checker.

The checks are listed in CHECKS, which is how the mutation meta-test (tools/mutation_checks_of_the_phase_8_gates.py) runs them against private copies of the libraries with one planted defect each.

Artifact: evidence/phase_c8_8_sealing_to_the_identity_key.json
Approximate runtime: see the measured seconds in the artifact.
"""
from __future__ import annotations

import ast
import atexit
import base64
import contextlib
import copy
import dataclasses
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "python"))
sys.path.insert(0, str(PROJECT_ROOT / "tools"))

import dev_toolchain as toolchain  # noqa: E402
import phase8_sealing_gate_helpers as helpers  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa  # noqa: E402

import airs_zero_knowledge_privacy_recipes as library_package  # noqa: E402
from airs_zero_knowledge_privacy_recipes.agent import one_id_identity_message_signers as device_facing_module  # noqa: E402
from airs_zero_knowledge_privacy_recipes.agent import one_id_identity_signature_sealing_backend as python_backend_module  # noqa: E402

PATH_OF_THE_PYTHON_BACKEND = PROJECT_ROOT / "python" / "airs_zero_knowledge_privacy_recipes" / "agent" / "one_id_identity_signature_sealing_backend.py"
PATH_OF_THE_JAVASCRIPT_BACKEND = PROJECT_ROOT / "javascript" / "src" / "agent" / "one_id_identity_signature_sealing_backend.mjs"
PATH_OF_THE_JAVASCRIPT_INDEX = PROJECT_ROOT / "javascript" / "src" / "index.mjs"
PATH_OF_THE_JAVASCRIPT_MESSAGE_SIGNERS = PROJECT_ROOT / "javascript" / "src" / "agent" / "one_id_identity_message_signers.mjs"
PATH_OF_THE_SPECIFICATION_FILE = PROJECT_ROOT / "spec" / "protocol_conventions.json"
PATH_OF_THE_RECORD = PROJECT_ROOT / "evidence" / "level_b_identity_signer_records" / "tpm_identity_key_vault_sealing_of_the_rog_laptop.json"
PATH_OF_THE_LEVEL_B_RECORD = PROJECT_ROOT / "evidence" / "level_b_identity_signer_records" / "tpm_identity_key_of_the_rog_laptop.json"
LANGUAGES = ("python", "javascript")
NAMES_OF_THE_NEW_PUBLIC_NAMES = ("OneIdIdentitySignatureSealingBackend", "OneIdIdentitySealingRefused", "make_the_vault_sealing_backend_from_the_one_id_identity_of_this_machine")
NAME_OF_THE_ERROR_CLASS_OF_THE_BACKEND = "OneIdIdentitySealingRefused"
NAME_OF_THE_ERROR_CLASS_OF_A_FILE_THAT_CANNOT_BE_OPENED = "SealedSecretCannotBeOpened"
NAME_OF_THE_ERROR_CLASS_OF_THE_SIGNER = "OneIdIdentitySignerRefused"
NUMBER_OF_LISTS_OF_THE_VAULT_CHECK = 200
# the imports that the backend files may have (typed here; the files are checked against them)
ALLOWED_TOP_LEVEL_MODULES_OF_THE_PYTHON_BACKEND = frozenset({"__future__", "base64", "hashlib", "os", "re", "typing", "cryptography"})
ALLOWED_RELATIVE_MODULES_OF_THE_PYTHON_BACKEND = frozenset({
  (2, "core.hardware_key_arithmetic_for_level_b"), (2, "core.protocol_conventions_and_encodings"), (1, "level_b_signers_that_use_the_one_id_identity_signer"), (1, "one_id_identity_message_signers"),
  (1, "per_list_secret_vault"), (1, "secret_sealing_backends")})
ALLOWED_MODULE_SPECIFIERS_OF_THE_JAVASCRIPT_BACKEND = frozenset({
  "node:crypto", "../core/hardware_key_arithmetic_for_level_b.mjs", "../core/protocol_conventions_and_encodings.mjs", "./level_b_signers_that_use_the_one_id_identity_signer.mjs",
  "./one_id_identity_message_signers.mjs", "./per_list_secret_vault.mjs", "./secret_sealing_backends.mjs"})
NAMES_OF_THE_CALLS_THAT_THE_PYTHON_BACKEND_MUST_NOT_MAKE = frozenset({"print", "open", "exec", "eval", "compile", "__import__", "input", "breakpoint"})
NAMES_OF_THE_ATTRIBUTES_THAT_THE_OBJECT_OF_THE_BACKEND_MAY_KEEP = frozenset({"_message_signer", "_identity_public_key", "_identity_public_key_sha256_hexadecimal"})
NAMES_OF_THE_FIELDS_THAT_THE_JAVASCRIPT_OBJECT_OF_THE_BACKEND_MAY_KEEP = frozenset({"message_signer", "identity_public_key", "identity_public_key_sha256_hexadecimal"})
TEXTS_THAT_THE_JAVASCRIPT_BACKEND_MUST_NOT_CONTAIN = (
  "process.env", "Math.random", "console.", "writeFileSync", "appendFileSync", "child_process", "node:fs", "node:net", "node:http", "fetch(", "XMLHttpRequest", "eval(", "new Function", "import(", "require(", "globalThis")
# what the sealing message must look like: label, 0x00, the list name, 0x00, the 32 octets of the salt
PATTERN_OF_A_LIST_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/@-]{0,199}\Z")
NAME_OF_THE_LIST_OF_THE_REFUSAL_CASES = "refusal-list"
MAXIMUM_OCTETS_OF_A_MESSAGE_THAT_A_SIGNER_ACCEPTS = 1024  # typed: the limit of the signer adapters (gate C6.9 checks the adapters' own constant)
REASON_CODE_OF_A_SDK_PURPOSE_GUARD_REFUSAL = "signer_refused_the_message_because_of_the_signing_purpose"


def require(condition: Any, message: str) -> None:
  if not condition:
    raise AssertionError(message)


# --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- the world

@dataclasses.dataclass
class TheWorld:
  scratch_directory: Path
  identity_private_key: Any
  identity_private_key_pem_text: str
  other_private_key: Any
  other_private_key_pem_text: str
  authority_private_key: Any
  numbers_of_cases_run_by_language: Dict[str, int]
  refusal_texts: List[Tuple[str, str]]
  messages_asked: List[Tuple[str, bytes]]
  sensitive_octets: List[Tuple[str, bytes]]
  reasons_seen: Dict[str, int]
  seconds_by_check: Dict[str, float]


_THE_WORLD: Optional[TheWorld] = None


def get_the_world() -> TheWorld:
  global _THE_WORLD
  if _THE_WORLD is None:
    scratch_directory = Path(tempfile.mkdtemp(prefix="airs_c8_8_"))
    atexit.register(shutil.rmtree, str(scratch_directory), True)
    identity_private_key = helpers.make_a_test_rsa_2048_private_key()
    other_private_key = helpers.make_a_test_rsa_2048_private_key()
    _THE_WORLD = TheWorld(
      scratch_directory, identity_private_key, helpers.write_a_private_key_as_pkcs8_pem_text(identity_private_key), other_private_key, helpers.write_a_private_key_as_pkcs8_pem_text(other_private_key),
      helpers.make_a_test_rsa_2048_private_key(), {}, [], [], [], {}, {})
  return _THE_WORLD


def make_a_new_directory(*parts: str) -> Path:
  path = get_the_world().scratch_directory.joinpath(*parts)
  path.mkdir(parents=True, exist_ok=True)
  return path


def make_a_case(name: str, vault_directory: Path, identity: Optional[Dict[str, Any]] = None, signer: Optional[Dict[str, Any]] = None, operations: Optional[List[Dict[str, Any]]] = None,
                backend: Optional[Dict[str, Any]] = None, environment: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
  case: Dict[str, Any] = {"name": name, "vault_directory": str(vault_directory), "operations": operations or []}
  for member_name, member_value in (("identity", identity), ("signer", signer), ("backend", backend), ("environment", environment)):
    if member_value is not None:
      case[member_name] = member_value
  return case


def make_the_operations_that_open_or_create_the_secrets_of_lists(list_names: Sequence[str]) -> List[Dict[str, Any]]:
  return [{"op": "secret_digest", "list": list_name} for list_name in list_names]


def run_a_batch_of_cases(language: str, cases: List[Dict[str, Any]]) -> List[List[Dict[str, Any]]]:
  """Starts the driver of the language ONCE (a new process) with all the cases; keeps every refusal text, every message that a stand-in signer or the helper test double was asked to sign, and the reasons seen."""
  world = get_the_world()
  outcomes_of_every_case = helpers.run_the_cases_in_a_new_process(language, cases)
  world.numbers_of_cases_run_by_language[language] = world.numbers_of_cases_run_by_language.get(language, 0) + len(cases)
  for case, outcomes in zip(cases, outcomes_of_every_case):
    for outcome in outcomes:
      if not outcome["ok"]:
        world.refusal_texts.append((f"{language}/{case['name']}", outcome["message"]))
        reason_key = f"{outcome['error_class']}:{outcome['reason_code']}"
        world.reasons_seen[reason_key] = world.reasons_seen.get(reason_key, 0) + 1
    signer = case.get("signer")
    if isinstance(signer, dict) and signer.get("log_path"):
      for message in helpers.read_the_messages_that_a_signer_was_asked_to_sign(Path(signer["log_path"])):
        world.messages_asked.append((f"{language}/{case['name']}", message))
  return outcomes_of_every_case


def count_the_messages_in_a_log(log_path: Path) -> int:
  return len(helpers.read_the_messages_that_a_signer_was_asked_to_sign(log_path))


def take_the_log_path_of_a_case(language: str, name: str) -> Path:
  return make_a_new_directory("logs") / f"{language}__{name}.log"


def make_the_stand_in_signer_of_a_case(language: str, name: str, private_key_pem_text: Optional[str] = None, **changes: Any) -> Dict[str, Any]:
  world = get_the_world()
  return helpers.describe_the_stand_in_signer(private_key_pem_text if private_key_pem_text is not None else world.identity_private_key_pem_text, take_the_log_path_of_a_case(language, name), **changes)


def require_the_outcome(outcome: Dict[str, Any], expected_error_class: Optional[str], expected_reason_code: Optional[str], expected_message_part: Optional[str], where: str) -> None:
  if expected_error_class is None:
    require(outcome["ok"], f"{where}: the operation should have succeeded but was refused: {outcome}")
    return
  require(not outcome["ok"], f"{where}: the operation should have been refused with {expected_error_class} ({expected_reason_code}) but it succeeded")
  require(outcome["error_class"] == expected_error_class, f"{where}: the error class is {outcome['error_class']}, not {expected_error_class}: {outcome['message'][:200]}")
  require(outcome["reason_code"] == expected_reason_code, f"{where}: the reason code is {outcome['reason_code']}, not {expected_reason_code}")
  if expected_message_part is not None:
    require(expected_message_part in outcome["message"], f"{where}: the message does not contain {expected_message_part!r}: {outcome['message'][:300]}")


def take_a_snapshot_of_a_directory(directory: Path) -> Dict[str, bytes]:
  return {path.name: path.read_bytes() for path in sorted(Path(directory).iterdir()) if path.is_file()} if Path(directory).is_dir() else {}


def remember_the_sensitive_octets_of_a_sealed_file(vault_directory: Path, list_name: str, what: str) -> Tuple[bytes, bytes, bytes, Dict[str, Any]]:
  """Opens the sealed file of the list with the gate's own derivation; remembers the plaintext, the signature and the sealing key as things that no error text may hold. Returns (plaintext, signature, key, document)."""
  world = get_the_world()
  document = helpers.read_the_sealed_document_of_a_list(vault_directory, list_name)
  salt_octets = base64.b64decode(document["salt_base64"], validate=True)
  signature_octets = world.identity_private_key.sign(helpers.make_the_sealing_message_octets(list_name, salt_octets), padding.PKCS1v15(), hashes.SHA256())
  plaintext_octets = helpers.open_a_sealed_document_with_a_signature_or_raise(signature_octets, document, list_name)
  sealing_key_octets = helpers.derive_the_sealing_key_octets(signature_octets, salt_octets, list_name)
  world.sensitive_octets.extend([(f"{what}: the secret of {list_name}", plaintext_octets), (f"{what}: the sealing signature of {list_name}", signature_octets), (f"{what}: the sealing key of {list_name}", sealing_key_octets)])
  return plaintext_octets, signature_octets, sealing_key_octets, document


# --------------------------------------------------------------------------------------------------------------------------------------------------------------------- check 1: structure

def read_the_imports_of_the_python_backend(tree: ast.AST) -> Tuple[set, set]:
  top_level_names: set = set()
  relative_modules: set = set()
  for node in ast.walk(tree):
    if isinstance(node, ast.Import):
      top_level_names.update(alias.name.split(".")[0] for alias in node.names)
    elif isinstance(node, ast.ImportFrom):
      if node.level == 0:
        top_level_names.add((node.module or "").split(".")[0])
      else:
        relative_modules.add((node.level, node.module or ""))
  return top_level_names, relative_modules


def find_the_enclosing_function_of_every_call(tree: ast.AST) -> Dict[int, str]:
  names_by_call_identity: Dict[int, str] = {}
  for function_node in ast.walk(tree):
    if isinstance(function_node, (ast.FunctionDef, ast.AsyncFunctionDef)):
      for inner in ast.walk(function_node):
        if isinstance(inner, ast.Call):
          names_by_call_identity[id(inner)] = function_node.name  # the innermost function wins because ast.walk visits outer functions first and inner ones later
  return names_by_call_identity


def read_the_structure_of_the_python_backend_or_raise(source_text: str) -> Dict[str, Any]:
  tree = ast.parse(source_text)
  top_level_names, relative_modules = read_the_imports_of_the_python_backend(tree)
  require(top_level_names <= ALLOWED_TOP_LEVEL_MODULES_OF_THE_PYTHON_BACKEND, f"the Python backend imports modules that it may not: {sorted(top_level_names - ALLOWED_TOP_LEVEL_MODULES_OF_THE_PYTHON_BACKEND)}")
  require(relative_modules <= ALLOWED_RELATIVE_MODULES_OF_THE_PYTHON_BACKEND, f"the Python backend imports files of the library that it may not: {sorted(relative_modules - ALLOWED_RELATIVE_MODULES_OF_THE_PYTHON_BACKEND)}")
  enclosing_function_names = find_the_enclosing_function_of_every_call(tree)
  call_nodes = [node for node in ast.walk(tree) if isinstance(node, ast.Call)]
  for node in call_nodes:
    if isinstance(node.func, ast.Name):
      require(node.func.id not in NAMES_OF_THE_CALLS_THAT_THE_PYTHON_BACKEND_MUST_NOT_MAKE, f"the Python backend calls {node.func.id}(...): it may not print, open files, run text or import by name")
  attributes_used_on_os = {node.attr for node in ast.walk(tree) if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == "os"}
  attributes_used_on_hashlib = {node.attr for node in ast.walk(tree) if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == "hashlib"}
  require(attributes_used_on_os == {"urandom"}, f"the Python backend uses os for random octets only; it uses os.{sorted(attributes_used_on_os)}")
  require(attributes_used_on_hashlib == {"sha256"}, f"the Python backend uses hashlib.sha256 only; it uses hashlib.{sorted(attributes_used_on_hashlib)}")
  # the signer is called in ONE place (inside the one method that asks it) ...
  signer_calls = [node for node in call_nodes if isinstance(node.func, ast.Attribute) and node.func.attr == "_message_signer" and isinstance(node.func.value, ast.Name) and node.func.value.id == "self"]
  require(len(signer_calls) == 1, f"the signer must be called in exactly one place, it is called in {len(signer_calls)}")
  require(enclosing_function_names[id(signer_calls[0])] == "_ask_the_message_signer_to_sign_the_sealing_message", "the signer is called outside the method that asks it for the sealing message")
  require(len(signer_calls[0].args) == 1 and not signer_calls[0].keywords and isinstance(signer_calls[0].args[0], ast.Name) and signer_calls[0].args[0].id == "sealing_message_octets",
          "the signer must be called with the sealing message and nothing else")
  # ... and that method is called with the sealing message that the backend builds itself
  asking_calls = [node for node in call_nodes if isinstance(node.func, ast.Attribute) and node.func.attr == "_ask_the_message_signer_to_sign_the_sealing_message"]
  require(len(asking_calls) == 3, f"the sealing message is asked for in 3 places (twice when sealing, once when opening), not {len(asking_calls)}")
  for node in asking_calls:
    require(len(node.args) == 1 and not node.keywords and isinstance(node.args[0], ast.Name) and node.args[0].id == "sealing_message_octets", "the signer is asked for something other than the variable `sealing_message_octets`")
  functions_that_ask = sorted({enclosing_function_names[id(node)] for node in asking_calls})
  require(functions_that_ask == ["seal_secret_octets_for_list", "unseal_secret_octets_for_list"], f"the signer is asked from other methods than sealing and opening: {functions_that_ask}")
  for function_node in ast.walk(tree):
    if isinstance(function_node, ast.FunctionDef) and function_node.name in functions_that_ask:
      assignments = [node for node in ast.walk(function_node) if isinstance(node, ast.Assign) and any(isinstance(target, ast.Name) and target.id == "sealing_message_octets" for target in node.targets)]
      require(len(assignments) == 1 and isinstance(assignments[0].value, ast.Call) and isinstance(assignments[0].value.func, ast.Name) and assignments[0].value.func.id == "build_the_sealing_message_octets_of_a_list"
              and [argument.id for argument in assignments[0].value.args if isinstance(argument, ast.Name)] == ["list_name", "salt_octets"],
              f"{function_node.name}: `sealing_message_octets` must be assigned once, from build_the_sealing_message_octets_of_a_list(list_name, salt_octets)")
  # the associated data always names this backend and the list
  associated_data_calls = [node for node in call_nodes if isinstance(node.func, ast.Name) and node.func.id == "build_associated_data_octets_binding_a_sealed_secret_to_its_backend_and_list"]
  require(len(associated_data_calls) == 3, f"the associated data is built in 3 places (key derivation, sealing, opening), not {len(associated_data_calls)}")
  for node in associated_data_calls:
    require([argument.id for argument in node.args if isinstance(argument, ast.Name)] == ["ONE_ID_IDENTITY_SIGNATURE_BACKEND_IDENTIFIER", "list_name"] and len(node.args) == 2,
            "the associated data is not built from the backend identifier and the list name")
  # the class: its public methods take no message, no signature and no key; it keeps nothing but the signer, the public key and its hash
  class_nodes = [node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == "OneIdIdentitySignatureSealingBackend"]
  require(len(class_nodes) == 1, "the class OneIdIdentitySignatureSealingBackend is not defined once")
  public_parameter_names: Dict[str, List[str]] = {}
  for node in class_nodes[0].body:
    if isinstance(node, ast.FunctionDef) and not node.name.startswith("_"):
      public_parameter_names[node.name] = [argument.arg for argument in node.args.args]
  require(public_parameter_names == {"sealing_backend_identifier_text": ["self"], "identity_public_key_sha256_hexadecimal": ["self"], "seal_secret_octets_for_list": ["self", "list_name", "secret_octets"],
                                     "unseal_secret_octets_for_list": ["self", "list_name", "backend_members"]}, f"the public methods of the backend take other parameters than the list name, the secret and the file members: {public_parameter_names}")
  kept_attributes = {target.attr for node in ast.walk(class_nodes[0]) if isinstance(node, (ast.Assign, ast.AnnAssign)) for target in (node.targets if isinstance(node, ast.Assign) else [node.target])
                     if isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name) and target.value.id == "self"}
  require(kept_attributes == NAMES_OF_THE_ATTRIBUTES_THAT_THE_OBJECT_OF_THE_BACKEND_MAY_KEEP, f"the backend keeps more or less than the signer, the public key and its hash: {sorted(kept_attributes)}")
  return {"top_level_imports": sorted(top_level_names), "relative_imports": sorted(f"{'.' * level}{module}" for level, module in relative_modules), "number_of_calls_that_ask_the_signer": len(asking_calls)}


def read_the_structure_of_the_javascript_backend_or_raise(source_text: str) -> Dict[str, Any]:
  specifiers = set(re.findall(r'from\s+"([^"]+)"', source_text))
  require(specifiers <= ALLOWED_MODULE_SPECIFIERS_OF_THE_JAVASCRIPT_BACKEND, f"the JavaScript backend imports modules that it may not: {sorted(specifiers - ALLOWED_MODULE_SPECIFIERS_OF_THE_JAVASCRIPT_BACKEND)}")
  require(not re.search(r'^\s*import\s+"', source_text, flags=re.MULTILINE), "the JavaScript backend has an import for its effect only")
  for forbidden_text in TEXTS_THAT_THE_JAVASCRIPT_BACKEND_MUST_NOT_CONTAIN:
    require(forbidden_text not in source_text, f"the JavaScript backend contains {forbidden_text!r}")
  require(source_text.count("this.#message_signer(") == 1, "the JavaScript signer must be called in exactly one place")
  require(len(re.findall(r"this\.#message_signer\(Buffer\.from\(sealing_message_octets\)\)", source_text)) == 1, "the JavaScript signer must be called with the sealing message and nothing else")
  asking_calls = re.findall(r"this\.#ask_the_message_signer_to_sign_the_sealing_message\(([^)]*)\)", source_text)
  require(asking_calls == ["sealing_message_octets"] * 3, f"the JavaScript signer must be asked for `sealing_message_octets` in 3 places, found {asking_calls}")
  require(len(re.findall(r"const sealing_message_octets = build_the_sealing_message_octets_of_a_list\(list_name, salt_octets\);", source_text)) == 2, "`sealing_message_octets` must be built from the list name and the salt, in sealing and in opening")
  require(len(re.findall(r"const sealing_key_octets = derive_the_sealing_key_octets_from_a_signature\(signature_octets, salt_octets, list_name\);", source_text)) == 2,
          "the sealing key must be derived from the signature, the salt and the list name in sealing and in opening")
  kept_fields = set(re.findall(r"this\.#(\w+)\s*=[^=]", source_text))
  require(kept_fields == NAMES_OF_THE_FIELDS_THAT_THE_JAVASCRIPT_OBJECT_OF_THE_BACKEND_MAY_KEEP, f"the JavaScript backend keeps more or less than the signer, the public key and its hash: {sorted(kept_fields)}")
  public_methods = re.findall(r"^  (seal_secret_octets_for_list|unseal_secret_octets_for_list)\(([^)]*)\) \{", source_text, flags=re.MULTILINE)
  require(public_methods == [("seal_secret_octets_for_list", "list_name, secret_octets"), ("unseal_secret_octets_for_list", "list_name, backend_members")], f"the public methods of the JavaScript backend take other parameters: {public_methods}")
  return {"module_specifiers": sorted(specifiers)}


def read_the_console_window_setting_of_the_javascript_synchronous_helper_signer_or_raise(signers_source_text: str) -> Dict[str, Any]:
  """The synchronous helper signer (the one that the JavaScript sealing backend takes) must start the helper without a console window on Windows, as the asynchronous route does: the console-less host of
  `rog` needs it. No behaviour on this machine (Linux) can show it, so the TEXT is checked: the constant is true, and it is the very value of `windowsHide` in the one `spawnSync` call. (The same flag of the
  asynchronous route is checked by gate C6.9; the Python route's flag by gate C6.9 as well, through a faked Windows.)"""
  require(signers_source_text.count("const THE_HELPER_IS_STARTED_WITHOUT_A_CONSOLE_WINDOW_ON_WINDOWS = true;") == 1,
          "the JavaScript synchronous helper signer does not set THE_HELPER_IS_STARTED_WITHOUT_A_CONSOLE_WINDOW_ON_WINDOWS to true exactly once")
  spawn_calls = re.findall(r"spawnSync\(([^;]*)\);", signers_source_text)
  require(len(spawn_calls) == 1 and "windowsHide: THE_HELPER_IS_STARTED_WITHOUT_A_CONSOLE_WINDOW_ON_WINDOWS" in spawn_calls[0] and "timeout: timeout_seconds * 1000" in spawn_calls[0],
          f"the one spawnSync call must take windowsHide from THE_HELPER_IS_STARTED_WITHOUT_A_CONSOLE_WINDOW_ON_WINDOWS and the time limit in milliseconds: {spawn_calls}")
  return {"spawn_sync_calls": len(spawn_calls)}


# the code that runs in a NEW process to see what importing the backend does (an audit hook in Python; the built-in modules patched in Node)
PYTHON_IMPORT_PROBE_CODE = r'''
import io, json, os, sys, warnings
events = []
WRITE_FLAGS = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_APPEND | os.O_TRUNC
WATCHED = {"subprocess.Popen", "os.system", "os.exec", "os.posix_spawn", "os.spawn", "socket.connect", "socket.bind", "socket.getaddrinfo", "socket.gethostbyname", "os.mkdir", "os.remove", "os.rename",
           "os.rmdir", "shutil.rmtree", "shutil.copyfile", "os.truncate", "os.chmod", "os.symlink", "os.link", "os.putenv", "os.unsetenv", "ctypes.dlopen", "urllib.Request", "http.client.connect"}
def hook(event, arguments):
  if event in WATCHED:
    events.append(event)
  elif event == "open":
    path, mode, flags = arguments
    if (isinstance(mode, str) and any(letter in mode for letter in "wax+")) or (isinstance(flags, int) and flags & WRITE_FLAGS):
      events.append("open for writing: " + str(path))
sys.addaudithook(hook)
captured_output = io.StringIO()
captured_errors = io.StringIO()
real_output, real_errors = sys.stdout, sys.stderr
sys.stdout, sys.stderr = captured_output, captured_errors
with warnings.catch_warnings(record=True) as caught_warnings:
  warnings.simplefilter("always")
  import airs_zero_knowledge_privacy_recipes
  from airs_zero_knowledge_privacy_recipes.agent import one_id_identity_signature_sealing_backend
sys.stdout, sys.stderr = real_output, real_errors
print(json.dumps({"events": events, "standard_output": captured_output.getvalue(), "standard_error": captured_errors.getvalue(),
                  "warnings": [[str(item.category.__name__), str(item.filename)] for item in caught_warnings], "files_in_the_current_directory": sorted(os.listdir("."))}))
'''

NODE_IMPORT_PROBE_CODE = r'''
import fs from "node:fs";
import childProcess from "node:child_process";
import net from "node:net";
import http from "node:http";
import https from "node:https";
import dns from "node:dns";
import dgram from "node:dgram";
import tls from "node:tls";
import { syncBuiltinESMExports } from "node:module";
const events = [];
function watch(target, target_name, function_names) {
  for (const function_name of function_names) {
    if (typeof target[function_name] === "function") {
      const original = target[function_name];
      target[function_name] = function (...argument_list) { events.push(target_name + "." + function_name); return original.apply(this, argument_list); };
    }
  }
}
watch(fs, "fs", ["writeFileSync", "appendFileSync", "mkdirSync", "rmSync", "unlinkSync", "renameSync", "linkSync", "symlinkSync", "copyFileSync", "truncateSync", "chmodSync", "createWriteStream", "writeFile", "appendFile", "mkdir", "rm", "unlink", "rename"]);
watch(childProcess, "child_process", ["spawn", "spawnSync", "exec", "execSync", "execFile", "execFileSync", "fork"]);
watch(net, "net", ["connect", "createConnection"]);
watch(http, "http", ["request", "get"]);
watch(https, "https", ["request", "get"]);
watch(dns, "dns", ["lookup", "resolve"]);
watch(dgram, "dgram", ["createSocket"]);
watch(tls, "tls", ["connect"]);
syncBuiltinESMExports();
const warnings_seen = [];
process.on("warning", (warning) => { warnings_seen.push(warning.name + ": " + warning.message); });
const written_text = [];
const original_stdout_write = process.stdout.write.bind(process.stdout);
const original_stderr_write = process.stderr.write.bind(process.stderr);
process.stdout.write = (chunk) => { written_text.push(String(chunk)); return true; };
process.stderr.write = (chunk) => { written_text.push(String(chunk)); return true; };
// with `node -e`, the arguments after the code are process.argv[1], [2], ...
const module_of_the_backend = await import(process.argv[1]);
const module_of_the_index = await import(process.argv[2]);
await new Promise((resolve) => setImmediate(resolve));
process.stdout.write = original_stdout_write;
process.stderr.write = original_stderr_write;
const constants_of_the_backend = { identifier: module_of_the_backend.ONE_ID_IDENTITY_SIGNATURE_BACKEND_IDENTIFIER, salt_octets: module_of_the_backend.SALT_OCTETS,
  scheme: module_of_the_backend.NAME_OF_THE_SIGNATURE_SCHEME_THAT_SEALS, members: [...module_of_the_backend.NAMES_OF_THE_MEMBERS_THAT_THIS_BACKEND_WRITES] };
const type_of_each_new_name = {};
for (const name of JSON.parse(process.argv[3])) { type_of_each_new_name[name] = typeof module_of_the_index[name]; }
// what the Python half of this check sees through its own import: the DER encoding of public keys (argv[4]: [[modulus, exponent] as decimal texts, ...]) and the label of the sealing message (its first argv[5] octets, for a sample name and salt)
const der_of_the_keys_hexadecimal = JSON.parse(process.argv[4]).map(([modulus, exponent]) => module_of_the_backend.encode_an_rsa_public_key_as_der_subject_public_key_info(BigInt(modulus), BigInt(exponent)).toString("hex"));
const start_of_a_sealing_message_hexadecimal = Buffer.from(module_of_the_backend.build_the_sealing_message_octets_of_a_list("a", Buffer.alloc(32))).subarray(0, Number(process.argv[5])).toString("hex");
console.log(JSON.stringify({ events, written_text, warnings: warnings_seen, constants_of_the_backend, type_of_each_new_name, number_of_exports_of_the_index: Object.keys(module_of_the_index).length,
                             der_of_the_keys_hexadecimal, start_of_a_sealing_message_hexadecimal }));
'''


def run_the_import_probe_of_python() -> Dict[str, Any]:
  empty_directory = make_a_new_directory("import_probe_python")
  environment = dict(os.environ)
  environment["PYTHONPATH"] = str(PROJECT_ROOT / "python")
  environment.pop("XDG_CONFIG_HOME", None)
  completed = subprocess.run([sys.executable, "-B", "-c", PYTHON_IMPORT_PROBE_CODE], capture_output=True, text=True, cwd=str(empty_directory), env=environment, timeout=120)
  require(completed.returncode == 0, f"the Python import probe failed: {completed.stderr.strip()[:500]}")
  return json.loads(completed.stdout)


def run_the_import_probe_of_javascript(public_keys_to_encode: Sequence[Any]) -> Dict[str, Any]:
  empty_directory = make_a_new_directory("import_probe_javascript")
  moduli_and_exponents_as_decimal_texts = [[str(key.public_numbers().n), str(key.public_numbers().e)] for key in public_keys_to_encode]
  completed = subprocess.run(["node", "--input-type=module", "-e", NODE_IMPORT_PROBE_CODE, PATH_OF_THE_JAVASCRIPT_BACKEND.as_uri(), PATH_OF_THE_JAVASCRIPT_INDEX.as_uri(), json.dumps(list(NAMES_OF_THE_NEW_PUBLIC_NAMES)),
                              json.dumps(moduli_and_exponents_as_decimal_texts), str(len(helpers.LABEL_OF_THE_SEALING_MESSAGE) + 1)],
                             capture_output=True, text=True, cwd=str(empty_directory), timeout=120)
  require(completed.returncode == 0, f"the JavaScript import probe failed: {completed.stderr.strip()[:500]}")
  return json.loads(completed.stdout.strip().splitlines()[-1])


def check_1_the_structure_the_constants_the_names_and_the_import_or_raise(evidence: Dict[str, Any]) -> None:
  require(PATH_OF_THE_PYTHON_BACKEND.is_file() and PATH_OF_THE_JAVASCRIPT_BACKEND.is_file(), "a backend file is missing")
  python_structure = read_the_structure_of_the_python_backend_or_raise(PATH_OF_THE_PYTHON_BACKEND.read_text(encoding="utf-8"))
  javascript_structure = read_the_structure_of_the_javascript_backend_or_raise(PATH_OF_THE_JAVASCRIPT_BACKEND.read_text(encoding="utf-8"))
  javascript_structure.update(read_the_console_window_setting_of_the_javascript_synchronous_helper_signer_or_raise(PATH_OF_THE_JAVASCRIPT_MESSAGE_SIGNERS.read_text(encoding="utf-8")))
  # the constants: the typed text of the specification, the member of the specification file, the constants of both libraries
  specification_member = json.loads(PATH_OF_THE_SPECIFICATION_FILE.read_text(encoding="utf-8"))["agent_secret_vault"]["one_id_identity_signature_backend"]
  require(specification_member["identifier"] == helpers.IDENTIFIER_OF_THE_BACKEND, "the specification file names another backend identifier than the typed one")
  require(specification_member["sealing_message_label_text"].encode("utf-8") == helpers.LABEL_OF_THE_SEALING_MESSAGE, "the specification file has another sealing message label than the typed one")
  require((specification_member["salt_octets"], specification_member["key_octets"], specification_member["nonce_octets"], specification_member["tag_octets"]) == (helpers.SALT_OCTETS, 32, helpers.NONCE_OCTETS, helpers.TAG_OCTETS),
          "the specification file has other sizes than the typed ones")
  for typed_member_name in ("identity_public_key_sha256_hexadecimal", "salt_base64", "nonce_base64", "ciphertext_and_tag_base64"):
    require(typed_member_name in specification_member["members"], f"the specification file does not name the member {typed_member_name}")
  require(python_backend_module.ONE_ID_IDENTITY_SIGNATURE_BACKEND_IDENTIFIER == helpers.IDENTIFIER_OF_THE_BACKEND, "the Python backend has another identifier than the typed one")
  require(python_backend_module.SEALING_MESSAGE_LABEL_OCTETS_FOLLOWED_BY_ONE_ZERO_OCTET == helpers.LABEL_OF_THE_SEALING_MESSAGE + b"\x00", "the Python backend has another label than the typed one")
  require(python_backend_module.SALT_OCTETS == helpers.SALT_OCTETS, "the Python backend has another salt size than the typed one")
  require(python_backend_module.NAMES_OF_THE_MEMBERS_THAT_THIS_BACKEND_WRITES == tuple(sorted(set(helpers.NAMES_OF_THE_MEMBERS_OF_A_SEALED_FILE) - {"format", "list_name", "sealing_backend"})),
          "the Python backend writes other members than the specification says")
  require(python_backend_module.NAME_OF_THE_SIGNATURE_SCHEME_THAT_SEALS == "RS256", "the Python backend seals with another scheme than RS256")
  # the public names of both packages
  for name in NAMES_OF_THE_NEW_PUBLIC_NAMES:
    require(hasattr(library_package, name), f"the Python package does not export {name}")
  # four RSA-2048 public keys, whose DER encodings both libraries must give as the `cryptography` package does (the JavaScript probe computes its half in the process that imports the module)
  public_keys_to_encode = [get_the_world().identity_private_key.public_key(), get_the_world().other_private_key.public_key(),
                           helpers.make_a_test_rsa_2048_private_key().public_key(), helpers.make_a_test_rsa_2048_private_key().public_key()]
  python_import = run_the_import_probe_of_python()
  javascript_import = run_the_import_probe_of_javascript(public_keys_to_encode)
  for language, probe in (("Python", python_import), ("JavaScript", javascript_import)):
    require(probe["events"] == [], f"importing the {language} backend does something: {probe['events']}")
  # a warning of a package that this library depends on is not this library's; one that comes from a file of this tree is
  warnings_from_the_tree = [item for item in python_import["warnings"] if str(PROJECT_ROOT) in str(item[1])]
  require(warnings_from_the_tree == [], f"importing the Python backend gives a warning from a file of this tree: {warnings_from_the_tree}")
  require(javascript_import["warnings"] == [], f"importing the JavaScript backend gives a warning: {javascript_import['warnings']}")
  require(python_import["standard_output"] == "" and python_import["standard_error"] == "" and python_import["files_in_the_current_directory"] == [], "importing the Python backend writes text or files")
  require(javascript_import["written_text"] == [], f"importing the JavaScript backend writes text: {javascript_import['written_text']}")
  constants_of_javascript = javascript_import["constants_of_the_backend"]
  require(constants_of_javascript["identifier"] == helpers.IDENTIFIER_OF_THE_BACKEND and constants_of_javascript["salt_octets"] == helpers.SALT_OCTETS and constants_of_javascript["scheme"] == "RS256"
          and constants_of_javascript["members"] == list(python_backend_module.NAMES_OF_THE_MEMBERS_THAT_THIS_BACKEND_WRITES), "the constants of the JavaScript backend differ from the typed ones or from the Python ones")
  for name in NAMES_OF_THE_NEW_PUBLIC_NAMES:
    require(javascript_import["type_of_each_new_name"][name] in ("function",), f"the JavaScript index does not export {name} as a function or class")
  # the hash of the identity key: the DER encoding of the library against the `cryptography` package, for several keys
  der_octets_by_the_cryptography_package = [public_key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo) for public_key in public_keys_to_encode]
  for public_key, der_octets in zip(public_keys_to_encode, der_octets_by_the_cryptography_package):
    numbers = public_key.public_numbers()
    require(python_backend_module.encode_an_rsa_public_key_as_der_subject_public_key_info(numbers.n, numbers.e) == der_octets, "the library's DER encoding of an RSA public key differs from the one of the cryptography package")
  require(javascript_import["der_of_the_keys_hexadecimal"] == [der_octets.hex() for der_octets in der_octets_by_the_cryptography_package],
          "the JavaScript library's DER encoding of an RSA public key differs from the one of the cryptography package")
  require(javascript_import["start_of_a_sealing_message_hexadecimal"] == (helpers.LABEL_OF_THE_SEALING_MESSAGE + b"\x00").hex(),
          "the sealing message of the JavaScript backend does not start with the label of the specification and one zero octet")
  evidence["structure"] = {"python": python_structure, "javascript": javascript_structure, "sha256_of_the_python_backend": hashlib.sha256(PATH_OF_THE_PYTHON_BACKEND.read_bytes()).hexdigest(),
                           "sha256_of_the_javascript_backend": hashlib.sha256(PATH_OF_THE_JAVASCRIPT_BACKEND.read_bytes()).hexdigest(), "events_at_import": {"python": python_import["events"], "javascript": javascript_import["events"]},
                           "number_of_exports_of_the_javascript_index": javascript_import["number_of_exports_of_the_index"]}


# ------------------------------------------------------------------------------------------------------------------------------------------------------------------ check 2: the honest round trip

NAMES_OF_THE_LISTS_OF_THE_ROUND_TRIP = ("round-trip-list-one", "round-trip:list/two@example.org", "r" + "x" * 199)


def check_the_document_of_a_sealed_file_or_raise(document: Dict[str, Any], list_name: str, identity_key: Any, where: str) -> None:
  require(sorted(document) == sorted(helpers.NAMES_OF_THE_MEMBERS_OF_A_SEALED_FILE), f"{where}: the sealed file has other members than the specification says: {sorted(document)}")
  require(document["format"] == helpers.FORMAT_TEXT_OF_A_SEALED_FILE and document["sealing_backend"] == helpers.IDENTIFIER_OF_THE_BACKEND and document["list_name"] == list_name, f"{where}: the envelope of the sealed file is wrong")
  require(document["identity_public_key_sha256_hexadecimal"] == helpers.compute_the_sha256_hexadecimal_of_the_der_public_key_of_a_public_key(identity_key.public_key()), f"{where}: the key hash of the sealed file is not the SHA-256 of the DER public key")
  require(len(base64.b64decode(document["salt_base64"], validate=True)) == helpers.SALT_OCTETS and len(base64.b64decode(document["nonce_base64"], validate=True)) == helpers.NONCE_OCTETS
          and len(base64.b64decode(document["ciphertext_and_tag_base64"], validate=True)) == helpers.SECRET_OCTETS + helpers.TAG_OCTETS, f"{where}: a member of the sealed file has the wrong length")


def check_the_messages_that_a_signer_was_asked_in_a_round_trip_or_raise(log_path: Path, vault_directory: Path, list_names: Sequence[str], number_of_asks_per_list: int, where: str) -> None:
  messages = helpers.read_the_messages_that_a_signer_was_asked_to_sign(log_path)
  require(len(messages) == number_of_asks_per_list * len(list_names), f"{where}: the signer was asked {len(messages)} times, expected {number_of_asks_per_list} per list for {len(list_names)} lists")
  for list_name in list_names:
    salt_octets = base64.b64decode(helpers.read_the_sealed_document_of_a_list(vault_directory, list_name)["salt_base64"])
    expected_message = helpers.make_the_sealing_message_octets(list_name, salt_octets)
    asks_for_this_list = [message for message in messages if message == expected_message]
    require(len(asks_for_this_list) == number_of_asks_per_list, f"{where}: the signer was asked {len(asks_for_this_list)} times for the sealing message of {list_name}, expected {number_of_asks_per_list}")
  for message in messages:
    require(any(message == helpers.make_the_sealing_message_octets(list_name, base64.b64decode(helpers.read_the_sealed_document_of_a_list(vault_directory, list_name)["salt_base64"])) for list_name in list_names),
            f"{where}: the signer was asked to sign a message that is not the sealing message of one of the lists")


def check_2_the_honest_round_trip_in_both_languages_or_raise(evidence: Dict[str, Any]) -> None:
  world = get_the_world()
  identity = helpers.describe_the_rsa_identity(world.identity_private_key)
  names = list(NAMES_OF_THE_LISTS_OF_THE_ROUND_TRIP)
  digests_by_language: Dict[str, List[str]] = {}
  vault_directories: Dict[str, Path] = {}
  for language in LANGUAGES:
    vault_directory = make_a_new_directory("round_trip", language, "vault")
    vault_directories[language] = vault_directory
    creating_case = make_a_case(f"round-trip-create-{language}", vault_directory, identity, make_the_stand_in_signer_of_a_case(language, f"round-trip-create-{language}"), make_the_operations_that_open_or_create_the_secrets_of_lists(names))
    created = run_a_batch_of_cases(language, [creating_case])[0]
    require(all(outcome["ok"] for outcome in created), f"{language}: creating the secrets was refused: {created}")
    created_digests = [outcome["value"] for outcome in created[1:]]
    check_the_messages_that_a_signer_was_asked_in_a_round_trip_or_raise(Path(creating_case["signer"]["log_path"]), vault_directory, names, 2, f"{language} creating")
    # a NEW process opens what the first one sealed; the signer is asked once per list
    opening_case = make_a_case(f"round-trip-open-{language}", vault_directory, identity, make_the_stand_in_signer_of_a_case(language, f"round-trip-open-{language}"),
                               make_the_operations_that_open_or_create_the_secrets_of_lists(names) + [{"op": "list_names"}])
    reopened = run_a_batch_of_cases(language, [opening_case])[0]
    require(all(outcome["ok"] for outcome in reopened), f"{language}: opening the secrets in a new process was refused: {reopened}")
    require([outcome["value"] for outcome in reopened[1:-1]] == created_digests, f"{language}: a new process opened other secrets than the first process sealed")
    require(reopened[-1]["value"] == sorted(names), f"{language}: the vault lists other names than the lists that were created")
    check_the_messages_that_a_signer_was_asked_in_a_round_trip_or_raise(Path(opening_case["signer"]["log_path"]), vault_directory, names, 1, f"{language} opening")
    digests_by_language[language] = created_digests
    # the gate's own opening of every file
    plaintext_digests: List[str] = []
    for list_name in names:
      plaintext_octets, signature_octets, sealing_key_octets, document = remember_the_sensitive_octets_of_a_sealed_file(vault_directory, list_name, f"round trip {language}")
      check_the_document_of_a_sealed_file_or_raise(document, list_name, world.identity_private_key, f"{language} {list_name}")
      plaintext_digests.append(helpers.compute_the_digest_of_a_secret(plaintext_octets))
      file_path = vault_directory / helpers.compute_the_file_name_of_a_list(list_name)
      file_bytes = file_path.read_bytes()
      for what, octets in (("the secret", plaintext_octets), ("the signature", signature_octets), ("the sealing key", sealing_key_octets), ("the modulus", world.identity_private_key.public_key().public_numbers().n.to_bytes(256, "big"))):
        found = helpers.find_the_written_forms_of_octets_in(file_bytes, octets)
        require(not found, f"{language}: {what} is written in the sealed file of {list_name}: {found}")
      if os.name == "posix":
        require(stat.S_IMODE(file_path.stat().st_mode) == 0o600, f"{language}: the sealed file is not owner-only: {oct(stat.S_IMODE(file_path.stat().st_mode))}")
    require(plaintext_digests == created_digests, f"{language}: the gate's own opening of the sealed files gives other secrets than the library gave")
    require(len(set(created_digests)) == len(names), f"{language}: two lists have the same secret")
    require(sorted(path.name for path in vault_directory.iterdir()) == sorted(helpers.compute_the_file_name_of_a_list(name) for name in names), f"{language}: the vault holds other files than one sealed file per list")
  # across the languages: the vault that Python sealed is opened by JavaScript, and the other way round (new processes, other stand-in signers)
  for sealing_language, opening_language in (("python", "javascript"), ("javascript", "python")):
    name = f"round-trip-cross-{opening_language}-opens-{sealing_language}"
    crossing_case = make_a_case(name, vault_directories[sealing_language], identity, make_the_stand_in_signer_of_a_case(opening_language, name), make_the_operations_that_open_or_create_the_secrets_of_lists(names))
    crossed = run_a_batch_of_cases(opening_language, [crossing_case])[0]
    require(all(outcome["ok"] for outcome in crossed), f"{opening_language} could not open what {sealing_language} sealed: {crossed}")
    require([outcome["value"] for outcome in crossed[1:]] == digests_by_language[sealing_language], f"{opening_language} opened other secrets than {sealing_language} sealed")
  # the key hash of four different keys, the library of each language against the cryptography package
  for index, key in enumerate([world.other_private_key, helpers.make_a_test_rsa_2048_private_key(), helpers.make_a_test_rsa_2048_private_key()]):
    for language in LANGUAGES:
      name = f"round-trip-key-hash-{language}-{index}"
      pem_text = helpers.write_a_private_key_as_pkcs8_pem_text(key)
      case = make_a_case(name, make_a_new_directory("round_trip", language, f"key_hash_{index}"), helpers.describe_the_rsa_identity(key), make_the_stand_in_signer_of_a_case(language, name, pem_text),
                         [{"op": "seal", "list": NAME_OF_THE_LIST_OF_THE_REFUSAL_CASES, "secret_hexadecimal": "11" * 32}])
      sealed = run_a_batch_of_cases(language, [case])[0]
      require(all(outcome["ok"] for outcome in sealed), f"{language}: sealing with another key was refused: {sealed}")
      require(sealed[1]["value"]["identity_public_key_sha256_hexadecimal"] == helpers.compute_the_sha256_hexadecimal_of_the_der_public_key_of_a_public_key(key.public_key()), f"{language}: the key hash is not the SHA-256 of the DER public key")
      member_names = sorted(sealed[1]["value"])
      require(member_names == sorted(python_backend_module.NAMES_OF_THE_MEMBERS_THAT_THIS_BACKEND_WRITES), f"{language}: the members that the backend writes are {member_names}")
      document = {"format": helpers.FORMAT_TEXT_OF_A_SEALED_FILE, "sealing_backend": helpers.IDENTIFIER_OF_THE_BACKEND, "list_name": NAME_OF_THE_LIST_OF_THE_REFUSAL_CASES, **sealed[1]["value"]}
      require(helpers.open_a_sealed_document_with_a_private_key_or_raise(key, document, NAME_OF_THE_LIST_OF_THE_REFUSAL_CASES) == bytes.fromhex("11" * 32), f"{language}: the gate's own opening of a directly sealed value gives another value")
  evidence["round_trip"] = {"lists": len(names), "digests_agree_between_the_languages": True, "asks_per_seal": 2, "asks_per_opening": 1}
  check_2b_the_routes_through_the_factory_or_raise(evidence)


def make_the_credentials_directory_of_a_software_identity(name: str) -> Tuple[Path, Path]:
  """A real credentials file written by the SDK's own writer: a declared-tier identity with a software RSA-2048 key; returns (the config home, the credentials directory)."""
  world = get_the_world()
  config_home = make_a_new_directory("credentials", name)
  chain_text = helpers.make_a_certificate_chain_text_with_a_leaf_for_a_public_key(world.identity_private_key.public_key(), world.authority_private_key)
  credentials_directory = helpers.save_a_credentials_file_with_the_one_id_sdk(
    config_home, identity_certificate_chain_pem=chain_text, trust_tier="declared", key_algorithm="rsa-2048", private_key_pem=world.identity_private_key_pem_text, hsm_key_reference=None)
  return config_home, credentials_directory


def make_the_credentials_directory_of_a_tpm_identity_with_a_helper(name: str, behavior_name: str, leaf_public_key: Any = None, extra_members: Optional[Dict[str, Any]] = None) -> Tuple[Path, Path, Path]:
  """A real credentials file of a sovereign-tier TPM identity whose leaf is the given key (the identity key by default), and a wrapper of the helper test double in its `bin` directory, where the SDK installs the
  helper; returns (the credentials directory, the wrapper, the file in which the double logs its arguments)."""
  world = get_the_world()
  config_home = make_a_new_directory("credentials", name)
  chain_text = helpers.make_a_certificate_chain_text_with_a_leaf_for_a_public_key(leaf_public_key if leaf_public_key is not None else world.identity_private_key.public_key(), world.authority_private_key)
  members: Dict[str, Any] = dict(identity_certificate_chain_pem=chain_text, trust_tier="sovereign", key_algorithm="tpm-ak", hsm_key_reference="transient", private_key_pem=None)
  members.update(extra_members or {})
  credentials_directory = helpers.save_a_credentials_file_with_the_one_id_sdk(config_home, **members)
  wrapper, arguments_log = helpers.make_a_wrapper_of_the_test_double_of_the_helper(behavior_name, credentials_directory / "bin", world.identity_private_key_pem_text, world.other_private_key_pem_text)
  return credentials_directory, wrapper, arguments_log


def check_2b_the_routes_through_the_factory_or_raise(evidence: Dict[str, Any]) -> None:
  world = get_the_world()
  names = ["factory-list-one", "factory-list-two"]
  routes: Dict[str, Any] = {}
  # the SDK route (Python only): the real SDK, a software identity in a real credentials file, the factory with no path at all
  config_home, _credentials_directory = make_the_credentials_directory_of_a_software_identity("sdk_route")
  sdk_vault_directory = make_a_new_directory("factory", "sdk_vault")
  sdk_case = make_a_case("factory-sdk-route", sdk_vault_directory, backend={"kind": "factory", "route_name": "sdk"}, environment={"XDG_CONFIG_HOME": str(config_home)}, operations=make_the_operations_that_open_or_create_the_secrets_of_lists(names))
  created = run_a_batch_of_cases("python", [sdk_case])[0]
  reopened = run_a_batch_of_cases("python", [make_a_case("factory-sdk-route-reopen", sdk_vault_directory, backend={"kind": "factory", "route_name": "sdk"}, environment={"XDG_CONFIG_HOME": str(config_home)},
                                                          operations=make_the_operations_that_open_or_create_the_secrets_of_lists(names))])[0]
  require(all(outcome["ok"] for outcome in created + reopened), f"the SDK route was refused: {created} {reopened}")
  require([outcome["value"] for outcome in created[1:]] == [outcome["value"] for outcome in reopened[1:]], "the SDK route opened other secrets in a new process than it sealed")
  for list_name in names:
    plaintext_octets, _signature, _key, document = remember_the_sensitive_octets_of_a_sealed_file(sdk_vault_directory, list_name, "the SDK route")
    check_the_document_of_a_sealed_file_or_raise(document, list_name, world.identity_private_key, f"sdk route {list_name}")
    require(helpers.compute_the_digest_of_a_secret(plaintext_octets) == created[1 + names.index(list_name)]["value"], "the gate's own opening of a file of the SDK route gives another secret")
  routes["sdk_route_python"] = {"lists": len(names), "reopened_in_a_new_process": True}
  # the helper route through the factory: the helper is the one that the SDK installed in the credentials directory (found, not named); both languages, across each other
  for sealing_language, opening_language in (("python", "javascript"), ("javascript", "python"), ("python", "python"), ("javascript", "javascript")):
    credentials_directory, _wrapper, arguments_log = make_the_credentials_directory_of_a_tpm_identity_with_a_helper(f"helper_route_{sealing_language}_{opening_language}", "sign_with_the_private_key")
    vault_directory = make_a_new_directory("factory", f"helper_vault_{sealing_language}_{opening_language}")
    backend = {"kind": "factory", "route_name": "helper", "credentials_directory": str(credentials_directory)}
    created = run_a_batch_of_cases(sealing_language, [make_a_case(f"factory-helper-route-seal-{sealing_language}-{opening_language}", vault_directory, backend=backend, operations=make_the_operations_that_open_or_create_the_secrets_of_lists(names))])[0]
    reopened = run_a_batch_of_cases(opening_language, [make_a_case(f"factory-helper-route-open-{sealing_language}-{opening_language}", vault_directory, backend=backend, operations=make_the_operations_that_open_or_create_the_secrets_of_lists(names))])[0]
    require(all(outcome["ok"] for outcome in created + reopened), f"the helper route ({sealing_language} seals, {opening_language} opens) was refused: {created} {reopened}")
    require([outcome["value"] for outcome in created[1:]] == [outcome["value"] for outcome in reopened[1:]], f"the helper route: {opening_language} opened other secrets than {sealing_language} sealed")
    arguments_of_the_runs = helpers.read_the_arguments_that_a_helper_test_double_was_started_with(arguments_log)
    require(len(arguments_of_the_runs) == 3 * len(names), f"the helper was started {len(arguments_of_the_runs)} times, expected {3 * len(names)} (two per sealing and one per opening, per list)")
    for arguments in arguments_of_the_runs:
      require(arguments[:3] == ["sign", "--json", "--type"] and arguments[3] == "tpm" and arguments[4] == "--nonce" and len(arguments) == 6, f"the helper was started with other arguments than `sign --json --type tpm --nonce <base64>`: {arguments}")
    for message in helpers.read_the_messages_that_a_helper_test_double_was_asked_to_sign(arguments_log):
      world.messages_asked.append((f"helper route {sealing_language}->{opening_language}", message))
    for list_name in names:
      plaintext_octets, _signature, _key, document = remember_the_sensitive_octets_of_a_sealed_file(vault_directory, list_name, "the helper route")
      require(helpers.compute_the_digest_of_a_secret(plaintext_octets) == created[1 + names.index(list_name)]["value"], "the gate's own opening of a file of the helper route gives another secret")
    routes[f"helper_route_{sealing_language}_seals_{opening_language}_opens"] = {"helper_started": len(arguments_of_the_runs)}
  evidence["routes_through_the_factory"] = routes


# ------------------------------------------------------------------------------------------------------------------------------------------------------------------ check 3: every refusal

@dataclasses.dataclass(frozen=True)
class OpenSideVariant:
  name: str
  document_or_text_to_store: Any
  list_that_names_the_file: str
  list_to_open: str
  signer_changes: Dict[str, Any]
  uses_the_other_identity_key: bool
  expected_error_class: Optional[str]
  expected_reason_code: Optional[str]
  expected_message_part: Optional[str]
  expected_number_of_asks: int
  only_in_language: Optional[str] = None


def with_one_octet_of_a_member_changed(document: Dict[str, Any], member_name: str, octet_position: int) -> Dict[str, Any]:
  octets = bytearray(base64.b64decode(document[member_name], validate=True))
  octets[octet_position] ^= 0x01
  changed = dict(document)
  changed[member_name] = base64.b64encode(bytes(octets)).decode("ascii")
  return changed


def with_members_changed(document: Dict[str, Any], **changes: Any) -> Dict[str, Any]:
  changed = dict(document)
  changed.update(changes)
  return changed


def without_a_member(document: Dict[str, Any], member_name: str) -> Dict[str, Any]:
  return {name: value for name, value in document.items() if name != member_name}


def make_the_open_side_variants(base_document: Dict[str, Any]) -> List[OpenSideVariant]:
  world = get_the_world()
  list_name = NAME_OF_THE_LIST_OF_THE_REFUSAL_CASES
  other_list_name = list_name + "-b"
  level_b_message = helpers.LEVEL_B_MESSAGE_PREFIX + b"\x00" + bytes(range(32))
  sealed = NAME_OF_THE_ERROR_CLASS_OF_A_FILE_THAT_CANNOT_BE_OPENED
  refused = NAME_OF_THE_ERROR_CLASS_OF_THE_BACKEND
  other_key_hash = ("0" if base_document["identity_public_key_sha256_hexadecimal"][0] != "0" else "1") + base_document["identity_public_key_sha256_hexadecimal"][1:]
  half_salt = base64.b64encode(base64.b64decode(base_document["salt_base64"])[:16]).decode("ascii")
  return [
    OpenSideVariant("control_the_file_as_it_was_written", base_document, list_name, list_name, {}, False, None, None, None, 1),
    OpenSideVariant("file_of_another_list_under_this_lists_file_name_with_its_list_member_edited", with_members_changed(base_document, list_name=other_list_name), other_list_name, other_list_name, {}, False,
                    sealed, None, "does not open", 1),
    OpenSideVariant("list_member_names_another_list", with_members_changed(base_document, list_name="another-list"), list_name, list_name, {}, False, sealed, None, "is for another list", 0),
    OpenSideVariant("sealing_backend_member_names_the_software_backend", with_members_changed(base_document, sealing_backend=helpers.IDENTIFIER_OF_THE_SOFTWARE_BACKEND), list_name, list_name, {}, False, sealed, None,
                    "was made by another sealing backend", 0),
    OpenSideVariant("format_member_changed", with_members_changed(base_document, format="airs-zkpr-sealed-secret-v2"), list_name, list_name, {}, False, sealed, None, "has another format", 0),
    OpenSideVariant("opened_by_a_backend_of_another_identity_key", base_document, list_name, list_name, {"signs_with_the_other_key": True}, True, refused, "sealed_file_was_made_for_another_identity_key", None, 0),
    OpenSideVariant("key_hash_member_changed_to_another_valid_hash", with_members_changed(base_document, identity_public_key_sha256_hexadecimal=other_key_hash), list_name, list_name, {}, False, refused,
                    "sealed_file_was_made_for_another_identity_key", None, 0),
    OpenSideVariant("key_hash_member_is_not_a_hash", with_members_changed(base_document, identity_public_key_sha256_hexadecimal="not-a-hash"), list_name, list_name, {}, False, sealed, None, "is not 64 lowercase hexadecimal digits", 0),
    OpenSideVariant("key_hash_member_in_upper_case", with_members_changed(base_document, identity_public_key_sha256_hexadecimal=base_document["identity_public_key_sha256_hexadecimal"].upper()), list_name, list_name, {}, False, sealed, None,
                    "is not 64 lowercase hexadecimal digits", 0),
    OpenSideVariant("salt_changed_by_one_bit", with_one_octet_of_a_member_changed(base_document, "salt_base64", 0), list_name, list_name, {}, False, sealed, None, "does not open", 1),
    OpenSideVariant("nonce_changed_by_one_bit", with_one_octet_of_a_member_changed(base_document, "nonce_base64", 0), list_name, list_name, {}, False, sealed, None, "does not open", 1),
    OpenSideVariant("ciphertext_changed_by_one_bit", with_one_octet_of_a_member_changed(base_document, "ciphertext_and_tag_base64", 0), list_name, list_name, {}, False, sealed, None, "does not open", 1),
    OpenSideVariant("tag_changed_by_one_bit", with_one_octet_of_a_member_changed(base_document, "ciphertext_and_tag_base64", 47), list_name, list_name, {}, False, sealed, None, "does not open", 1),
    OpenSideVariant("a_member_added", with_members_changed(base_document, signature_base64="AAAA"), list_name, list_name, {}, False, sealed, None, "other members than this backend writes", 0),
    OpenSideVariant("a_member_removed", without_a_member(base_document, "nonce_base64"), list_name, list_name, {}, False, sealed, None, "other members than this backend writes", 0),
    OpenSideVariant("salt_of_sixteen_octets", with_members_changed(base_document, salt_base64=half_salt), list_name, list_name, {}, False, sealed, None, "wrong length", 0),
    OpenSideVariant("salt_is_not_base64", with_members_changed(base_document, salt_base64="this is not base64!"), list_name, list_name, {}, False, sealed, None, "is not standard base64 text", 0),
    OpenSideVariant("file_is_not_json", "this is not json", list_name, list_name, {}, False, sealed, None, "cannot be read as JSON", 0),
    OpenSideVariant("signer_answers_with_a_signature_of_another_key", base_document, list_name, list_name, {"signs_with_the_other_key": True}, False, refused,
                    "identity_signature_does_not_verify_under_the_identity_public_key", None, 1),
    OpenSideVariant("signer_answers_with_a_signature_made_for_level_b", base_document, list_name, list_name, {"signs_this_message_instead_hexadecimal": level_b_message.hex()}, False, refused,
                    "identity_signature_does_not_verify_under_the_identity_public_key", None, 1),
    OpenSideVariant("signer_reports_the_scheme_es256", base_document, list_name, list_name, {"reported_scheme": "ES256"}, False, refused, "signature_scheme_does_not_match_the_identity_key_type", None, 1),
    OpenSideVariant("signer_reports_the_scheme_ps256", base_document, list_name, list_name, {"reported_scheme": "PS256"}, False, refused, "signature_scheme_does_not_match_the_identity_key_type", None, 1),
    OpenSideVariant("signer_refuses_like_a_helper_that_failed", base_document, list_name, list_name, {"refuses_with_reason_code": "the_hardware_security_module_could_not_be_used_by_the_signer"}, False, refused,
                    "the_hardware_security_module_could_not_be_used_by_the_signer", None, 1),
    OpenSideVariant("signer_raises_an_exception_that_names_a_pin", base_document, list_name, list_name, {"raises_with_text": helpers.MARKER_OF_A_SECRET_PIN + " was wrong for /home/someone/private_key.pem"}, False, refused,
                    "message_signer_raised_an_exception", None, 1),
    OpenSideVariant("signer_returns_something_that_is_not_a_signature", base_document, list_name, list_name, {"returns": "a_plain_object"}, False, refused, "message_signer_returned_something_else", None, 1),
    OpenSideVariant("signer_is_an_async_function", base_document, list_name, list_name, {"returns": "a_promise"}, False, refused, "message_signer_is_not_synchronous", None, 1, only_in_language="javascript"),
  ]


def make_the_signer_of_an_open_side_variant(language: str, variant: OpenSideVariant) -> Dict[str, Any]:
  world = get_the_world()
  changes = dict(variant.signer_changes)
  signs_with_the_other_key = changes.pop("signs_with_the_other_key", False)
  # a backend of ANOTHER identity key is asked by a signer of that other key too (a consistent other identity); the variant that says "signs with the other key" is a signer that does not match its backend
  key_pem_text = world.other_private_key_pem_text if (signs_with_the_other_key or variant.uses_the_other_identity_key) else world.identity_private_key_pem_text
  return make_the_stand_in_signer_of_a_case(language, "open-side-" + variant.name, key_pem_text, **changes)


def run_the_open_side_variants_or_raise(base_document: Dict[str, Any], evidence_rows: List[Dict[str, Any]]) -> None:
  world = get_the_world()
  variants = make_the_open_side_variants(base_document)
  outcomes_by_language_and_name: Dict[Tuple[str, str], Dict[str, Any]] = {}
  for language in LANGUAGES:
    cases: List[Dict[str, Any]] = []
    prepared: List[Tuple[OpenSideVariant, Path, Dict[str, bytes], Dict[str, Any]]] = []
    for variant in variants:
      if variant.only_in_language not in (None, language):
        continue
      vault_directory = make_a_new_directory("open_side", language, variant.name)
      helpers.write_a_sealed_document_of_a_list(vault_directory, variant.list_that_names_the_file, variant.document_or_text_to_store)
      identity_key = world.other_private_key if variant.uses_the_other_identity_key else world.identity_private_key
      signer = make_the_signer_of_an_open_side_variant(language, variant)
      case = make_a_case("open-side-" + variant.name, vault_directory, helpers.describe_the_rsa_identity(identity_key), signer, make_the_operations_that_open_or_create_the_secrets_of_lists([variant.list_to_open]))
      cases.append(case)
      prepared.append((variant, vault_directory, take_a_snapshot_of_a_directory(vault_directory), case))
    outcomes_of_the_cases = run_a_batch_of_cases(language, cases)
    for (variant, vault_directory, snapshot_before, case), outcomes in zip(prepared, outcomes_of_the_cases):
      where = f"{language}: open-side variant {variant.name}"
      if variant.expected_error_class is None:
        require(all(outcome["ok"] for outcome in outcomes), f"{where}: refused: {outcomes}")
      else:
        require(outcomes[0]["ok"], f"{where}: the backend was not made: {outcomes[0]}")
        require_the_outcome(outcomes[1], variant.expected_error_class, variant.expected_reason_code, variant.expected_message_part, where)
      number_of_asks = count_the_messages_in_a_log(Path(case["signer"]["log_path"]))
      require(number_of_asks == variant.expected_number_of_asks, f"{where}: the signer was asked {number_of_asks} times, expected {variant.expected_number_of_asks}")
      require(take_a_snapshot_of_a_directory(vault_directory) == snapshot_before, f"{where}: a refused or successful opening changed the files of the vault")
      outcomes_by_language_and_name[(language, variant.name)] = outcomes[1] if len(outcomes) > 1 else outcomes[0]
      evidence_rows.append({"language": language, "case": variant.name, "side": "opening", "error_class": outcomes[1].get("error_class"), "reason_code": outcomes[1].get("reason_code"), "signer_asked": number_of_asks})
  for variant in variants:
    if variant.only_in_language is None:
      first, second = outcomes_by_language_and_name[("python", variant.name)], outcomes_by_language_and_name[("javascript", variant.name)]
      require((first["ok"], first.get("error_class"), first.get("reason_code")) == (second["ok"], second.get("error_class"), second.get("reason_code")),
              f"the two languages answer differently to {variant.name}: python {first.get('error_class')}/{first.get('reason_code')}, javascript {second.get('error_class')}/{second.get('reason_code')}")


@dataclasses.dataclass(frozen=True)
class SealSideCase:
  name: str
  identity_kind: str
  signer_changes: Dict[str, Any]
  expected_error_class: str
  expected_reason_code: str
  expected_number_of_asks: int
  signer_key: str = "identity"
  only_in_language: Optional[str] = None


def make_the_seal_side_cases() -> List[SealSideCase]:
  refused = NAME_OF_THE_ERROR_CLASS_OF_THE_BACKEND
  determinism = "identity_signer_does_not_sign_deterministically"
  return [
    SealSideCase("signer_signs_with_pss_which_is_randomised", "rsa", {"padding": "pss"}, refused, determinism, 2),
    SealSideCase("signer_is_ecdsa_and_reports_es256", "rsa", {"padding": "ecdsa", "reported_scheme": "ES256"}, refused, determinism, 2, signer_key="p256"),
    SealSideCase("second_answer_differs_by_one_bit", "rsa", {"second_answer_is": "a_flipped_bit"}, refused, determinism, 2),
    SealSideCase("signature_does_not_verify_under_the_identity_key", "rsa", {}, refused, "identity_signature_does_not_verify_under_the_identity_public_key", 2, signer_key="other"),
    SealSideCase("scheme_reported_es256_with_equal_rsa_signatures", "rsa", {"reported_scheme": "ES256"}, refused, "signature_scheme_does_not_match_the_identity_key_type", 2),
    SealSideCase("signer_refuses", "rsa", {"refuses_with_reason_code": "the_tpm_is_not_accessible_to_the_signer"}, refused, "the_tpm_is_not_accessible_to_the_signer", 1),
    SealSideCase("signer_raises", "rsa", {"raises_with_text": "a path /home/someone/key.pem and a PIN 482915"}, refused, "message_signer_raised_an_exception", 1),
    SealSideCase("signer_returns_something_else", "rsa", {"returns": "a_plain_object"}, refused, "message_signer_returned_something_else", 1),
    SealSideCase("signer_is_an_async_function", "rsa", {"returns": "a_promise"}, refused, "message_signer_is_not_synchronous", 1, only_in_language="javascript"),
    SealSideCase("identity_key_is_a_p256_key", "p256", {}, refused, "identity_key_type_cannot_seal", 0),
  ]


def run_the_seal_side_cases_or_raise(evidence_rows: List[Dict[str, Any]]) -> None:
  world = get_the_world()
  p256_private_key = ec.generate_private_key(ec.SECP256R1())
  p256_pem_text = helpers.write_a_private_key_as_pkcs8_pem_text(p256_private_key)
  cases_by_language: Dict[str, List[Tuple[SealSideCase, Dict[str, Any], Path]]] = {language: [] for language in LANGUAGES}
  for language in LANGUAGES:
    for seal_case in make_the_seal_side_cases():
      if seal_case.only_in_language not in (None, language):
        continue
      vault_directory = make_a_new_directory("seal_side", language, seal_case.name)
      key_pem_text = {"identity": world.identity_private_key_pem_text, "other": world.other_private_key_pem_text, "p256": p256_pem_text}[seal_case.signer_key]
      identity = helpers.describe_the_p256_identity(p256_private_key) if seal_case.identity_kind == "p256" else helpers.describe_the_rsa_identity(world.identity_private_key)
      signer = make_the_stand_in_signer_of_a_case(language, "seal-side-" + seal_case.name, key_pem_text, **seal_case.signer_changes)
      cases_by_language[language].append((seal_case, make_a_case("seal-side-" + seal_case.name, vault_directory, identity, signer, make_the_operations_that_open_or_create_the_secrets_of_lists([NAME_OF_THE_LIST_OF_THE_REFUSAL_CASES])), vault_directory))
  outcomes_seen: Dict[Tuple[str, str], Dict[str, Any]] = {}
  for language in LANGUAGES:
    outcomes_of_the_cases = run_a_batch_of_cases(language, [case for _seal_case, case, _directory in cases_by_language[language]])
    for (seal_case, case, vault_directory), outcomes in zip(cases_by_language[language], outcomes_of_the_cases):
      where = f"{language}: seal-side case {seal_case.name}"
      refusal = outcomes[0] if seal_case.name == "identity_key_is_a_p256_key" else outcomes[1]
      require_the_outcome(refusal, seal_case.expected_error_class, seal_case.expected_reason_code, None, where)
      number_of_asks = count_the_messages_in_a_log(Path(case["signer"]["log_path"]))
      require(number_of_asks == seal_case.expected_number_of_asks, f"{where}: the signer was asked {number_of_asks} times, expected {seal_case.expected_number_of_asks}")
      require(take_a_snapshot_of_a_directory(vault_directory) == {}, f"{where}: a refused sealing left something in the vault: {sorted(take_a_snapshot_of_a_directory(vault_directory))}")
      outcomes_seen[(language, seal_case.name)] = refusal
      evidence_rows.append({"language": language, "case": seal_case.name, "side": "sealing", "error_class": refusal["error_class"], "reason_code": refusal["reason_code"], "signer_asked": number_of_asks})
  for seal_case in make_the_seal_side_cases():
    if seal_case.only_in_language is None:
      first, second = outcomes_seen[("python", seal_case.name)], outcomes_seen[("javascript", seal_case.name)]
      require((first["error_class"], first["reason_code"]) == (second["error_class"], second["reason_code"]), f"the two languages answer differently to {seal_case.name}")


def run_the_helper_route_cases_or_raise(evidence_rows: List[Dict[str, Any]]) -> None:
  """The backend over the helper route (the test double of the helper): sealing and opening refusals, in both languages; the hang is timed."""
  world = get_the_world()
  other_key_hash_pin = "00" * 32
  helper_cases = [
    # (name, the behavior of the double, options of the signer, side, expected reason, whether the helper must have been started)
    ("helper_hangs_and_the_time_limit_ends_it", "hang_for_thirty_seconds", {"timeout_seconds": 1.5}, "opening", "helper_did_not_answer_in_time", True),
    ("helper_hangs_when_sealing", "hang_for_thirty_seconds", {"timeout_seconds": 1.5}, "sealing", "helper_did_not_answer_in_time", True),
    ("helper_binary_is_missing", "sign_with_the_private_key", {"helper_binary_path": "/nonexistent/oneid-enroll-linux-amd64"}, "opening", "helper_binary_is_not_available", False),
    ("helper_hash_is_not_the_pinned_hash", "sign_with_the_private_key", {"expected_helper_sha256_hexadecimal": other_key_hash_pin}, "opening", "helper_binary_hash_is_not_the_expected_one", False),
    ("helper_reports_no_hardware_module", "report_error_NO_HSM_FOUND", {}, "opening", "no_hardware_security_module_was_found_by_the_signer", True),
    ("helper_reports_a_denied_permission", "report_error_UAC_DENIED", {}, "sealing", "the_signer_needed_a_permission_that_was_denied", True),
    ("helper_error_text_and_standard_error_carry_a_pin", "report_an_error_whose_text_and_standard_error_carry_secret_looking_text", {}, "opening", "the_hardware_security_module_could_not_be_used_by_the_signer", True),
    ("helper_answers_with_a_signature_of_another_key", "sign_with_the_other_private_key", {}, "opening", "identity_signature_does_not_verify_under_the_identity_public_key", True),
    ("helper_signs_with_pss_when_opening", "sign_with_rsa_pss", {}, "opening", "signature_scheme_does_not_match_the_identity_key_type", True),
    ("helper_signs_with_pss_when_sealing", "sign_with_rsa_pss", {}, "sealing", "identity_signer_does_not_sign_deterministically", True),
    ("helper_answers_with_text_that_is_not_json", "answer_with_text_that_is_not_json", {}, "opening", "signer_answer_is_not_a_json_object", True),
    ("helper_ends_with_status_3_and_no_output", "exit_with_status_3_and_no_output", {}, "opening", "helper_failed", True),
    # an error code that names a member that every JavaScript object inherits is NOT a code that the table knows (a table lookup without `hasOwn` would give a function, not a reason)
    ("helper_reports_an_error_code_that_every_javascript_object_inherits", "report_error_constructor", {}, "opening", "helper_reported_an_error", True),
    ("helper_reports_the_error_code___proto__", "report_error___proto__", {}, "sealing", "helper_reported_an_error", True),
    # an error code that is not of the form of a code (here: it carries a PIN, with spaces) is never repeated in a refusal
    ("helper_reports_an_error_code_that_carries_a_pin", "fail_with_the_json_text_in_hexadecimal_" + json.dumps({"error": "the helper failed", "error_code": helpers.MARKER_OF_A_SECRET_PIN + " was wrong"}).encode("utf-8").hex(), {}, "opening",
     "helper_failed", True),
    # a successful answer that is JSON but not a JSON object
    ("helper_answers_with_a_json_list", "answer_with_a_json_list", {}, "opening", "signer_answer_is_not_a_json_object", True),
  ]
  # the sealed file that the opening cases open: made once by the Python backend with a stand-in signer
  base_vault_directory = make_a_new_directory("helper_cases", "base_vault")
  base_case = make_a_case("helper-cases-base", base_vault_directory, helpers.describe_the_rsa_identity(world.identity_private_key), make_the_stand_in_signer_of_a_case("python", "helper-cases-base"),
                          make_the_operations_that_open_or_create_the_secrets_of_lists([NAME_OF_THE_LIST_OF_THE_REFUSAL_CASES]))
  require(all(outcome["ok"] for outcome in run_a_batch_of_cases("python", [base_case])[0]), "the base vault of the helper cases could not be made")
  base_snapshot = take_a_snapshot_of_a_directory(base_vault_directory)
  for language in LANGUAGES:
    for name, behavior, signer_options, side, expected_reason, helper_must_have_started in helper_cases:
      where = f"{language}: helper case {name}"
      directory = make_a_new_directory("helper_cases", language, name)
      wrapper, arguments_log = helpers.make_a_wrapper_of_the_test_double_of_the_helper(behavior, directory / "bin", world.identity_private_key_pem_text, world.other_private_key_pem_text)
      vault_directory = directory / "vault"
      if side == "opening":
        shutil.copytree(base_vault_directory, vault_directory)
      signer = {"kind": "helper_route", "helper_binary_path": str(signer_options.get("helper_binary_path", wrapper)), "signing_device_type": "tpm", "timeout_seconds": signer_options.get("timeout_seconds"),
                "expected_helper_sha256_hexadecimal": signer_options.get("expected_helper_sha256_hexadecimal")}
      case = make_a_case("helper-case-" + name, vault_directory, helpers.describe_the_rsa_identity(world.identity_private_key), signer, make_the_operations_that_open_or_create_the_secrets_of_lists([NAME_OF_THE_LIST_OF_THE_REFUSAL_CASES]))
      started_at = time.monotonic()
      outcomes = run_a_batch_of_cases(language, [case])[0]
      seconds = time.monotonic() - started_at
      require_the_outcome(outcomes[1], NAME_OF_THE_ERROR_CLASS_OF_THE_BACKEND, expected_reason, None, where)
      number_of_starts = len(helpers.read_the_arguments_that_a_helper_test_double_was_started_with(arguments_log))
      require((number_of_starts > 0) == helper_must_have_started, f"{where}: the helper was started {number_of_starts} times, but it {'must' if helper_must_have_started else 'must not'} have been started")
      if "hang" in name:
        require(seconds < 20.0, f"{where}: the time limit did not end the helper (it took {seconds:.1f} s, and the helper hangs for 30 s)")
      if side == "opening":
        require(take_a_snapshot_of_a_directory(vault_directory) == base_snapshot, f"{where}: a refused opening changed the files of the vault")
      else:
        require(take_a_snapshot_of_a_directory(vault_directory) == {}, f"{where}: a refused sealing left something in the vault")
      evidence_rows.append({"language": language, "case": name, "side": side, "error_class": outcomes[1]["error_class"], "reason_code": outcomes[1]["reason_code"], "helper_started": number_of_starts})


def run_the_factory_refusal_cases_or_raise(evidence_rows: List[Dict[str, Any]]) -> None:
  """The factory refuses an identity whose key cannot seal (RSA-3072, P-256, Ed25519), a credentials directory with no identity, and a route that does not exist."""
  leaf_public_keys = {
    "rsa_3072": rsa.generate_private_key(public_exponent=65537, key_size=3072).public_key(),
    "p256": ec.generate_private_key(ec.SECP256R1()).public_key(),
    "ed25519": ed25519.Ed25519PrivateKey.generate().public_key()}
  for language in LANGUAGES:
    for key_name, public_key in leaf_public_keys.items():
      credentials_directory, _wrapper, arguments_log = make_the_credentials_directory_of_a_tpm_identity_with_a_helper(f"factory_refusal_{language}_{key_name}", "sign_with_the_private_key", public_key)
      case = make_a_case(f"factory-refusal-{key_name}", make_a_new_directory("factory_refusals", language, key_name), backend={"kind": "factory", "route_name": "helper", "credentials_directory": str(credentials_directory)})
      outcome = run_a_batch_of_cases(language, [case])[0][0]
      require_the_outcome(outcome, NAME_OF_THE_ERROR_CLASS_OF_THE_BACKEND, "identity_key_type_cannot_seal", None, f"{language}: factory with a {key_name} leaf key")
      require(not helpers.read_the_arguments_that_a_helper_test_double_was_started_with(arguments_log), f"{language}: the helper was started for an identity that cannot seal ({key_name})")
      evidence_rows.append({"language": language, "case": f"factory_identity_with_a_{key_name}_leaf_key", "side": "making the backend", "error_class": outcome["error_class"], "reason_code": outcome["reason_code"]})
    empty_directory = make_a_new_directory("factory_refusals", language, "no_identity")
    case = make_a_case("factory-refusal-no-identity", make_a_new_directory("factory_refusals", language, "no_identity_vault"), backend={"kind": "factory", "route_name": "helper", "credentials_directory": str(empty_directory)})
    outcome = run_a_batch_of_cases(language, [case])[0][0]
    require_the_outcome(outcome, NAME_OF_THE_ERROR_CLASS_OF_THE_SIGNER, "identity_is_not_enrolled_on_this_machine", None, f"{language}: factory with no credentials file")
    evidence_rows.append({"language": language, "case": "factory_no_identity", "side": "making the backend", "error_class": outcome["error_class"], "reason_code": outcome["reason_code"]})
    # the route is looked at after the identity has been read, so this case needs a credentials directory that holds an identity whose key could seal
    credentials_directory_of_a_good_identity, _wrapper, _arguments_log = make_the_credentials_directory_of_a_tpm_identity_with_a_helper(f"factory_refusal_{language}_unknown_route", "sign_with_the_private_key")
    case = make_a_case("factory-refusal-unknown-route", make_a_new_directory("factory_refusals", language, "route_vault"),
                       backend={"kind": "factory", "route_name": "carrier_pigeon", "credentials_directory": str(credentials_directory_of_a_good_identity)})
    outcome = run_a_batch_of_cases(language, [case])[0][0]
    require_the_outcome(outcome, NAME_OF_THE_ERROR_CLASS_OF_THE_SIGNER, "route_name_is_unknown", None, f"{language}: factory with an unknown route")
    evidence_rows.append({"language": language, "case": "factory_unknown_route", "side": "making the backend", "error_class": outcome["error_class"], "reason_code": outcome["reason_code"]})


# what the backend itself (and not only the vault above it) must refuse, and the edges of what it must accept
NAMES_THAT_THE_SPECIFICATION_REFUSES_AS_LIST_NAMES = (
  ("empty_name", ""),
  ("name_with_a_nul_octet_inside", "abc\u0000def"),  # 0x00 separates the parts of the sealing message
  ("name_that_starts_with_a_hyphen", "-abc"),
  ("name_with_a_space", "abc def"),
  ("name_of_201_characters", "a" * 201),
  ("name_with_a_trailing_line_feed", "abc\n"),
  ("name_with_a_non_ascii_letter", "abc\u00e9"),
  ("name_that_is_null", None),
)
NAMES_THAT_THE_SPECIFICATION_ACCEPTS_AS_LIST_NAMES = (
  ("name_of_one_character", "a"),
  ("name_of_200_characters", "a" + "b" * 199),
  ("name_with_every_allowed_punctuation_mark", "A0._:/@-z"),
)
LENGTHS_OF_A_SECRET_THAT_THE_BACKEND_MUST_REFUSE = (0, 31, 33, 64)
NAME_OF_THE_ERROR_CLASS_OF_AN_ARGUMENT_THAT_THE_BACKEND_REFUSES_BY_LANGUAGE = {"python": "ValueError", "javascript": "RangeError"}  # the class that the vault's own validation of the same arguments raises


def run_the_argument_cases_of_the_backend_itself_or_raise(base_document: Dict[str, Any], evidence_rows: List[Dict[str, Any]]) -> None:
  """The backend itself refuses a list name that the specification does not accept, and a secret of another length than 32 octets, BEFORE the signer is asked (a hardware signer costs time and may ask a human;
  the list name is a part of the message that the device signs, and the octet that separates the parts of that message, 0x00, must never be a part of a name). The names at the edge of what is accepted (one
  character, 200 characters, every allowed mark) seal and open, sealed by each language and opened by both, and open with the gate's own derivation."""
  world = get_the_world()
  identity = helpers.describe_the_rsa_identity(world.identity_private_key)
  members_of_the_base_file = {member_name: base_document[member_name] for member_name in python_backend_module.NAMES_OF_THE_MEMBERS_THAT_THIS_BACKEND_WRITES}
  for case_name, list_name in NAMES_THAT_THE_SPECIFICATION_REFUSES_AS_LIST_NAMES:
    require(list_name is None or PATTERN_OF_A_LIST_NAME.match(list_name) is None, f"the table of this gate says that {case_name} is refused, but the pattern of the specification accepts it")
  for case_name, list_name in NAMES_THAT_THE_SPECIFICATION_ACCEPTS_AS_LIST_NAMES:
    require(PATTERN_OF_A_LIST_NAME.match(list_name) is not None, f"the table of this gate says that {case_name} is accepted, but the pattern of the specification refuses it")
  secret_hexadecimal = "33" * 32
  secret_octets = bytes.fromhex(secret_hexadecimal)
  for language in LANGUAGES:
    cases: List[Dict[str, Any]] = []
    what_each_case_is: List[Tuple[str, str]] = []
    for number, (case_name, list_name) in enumerate(NAMES_THAT_THE_SPECIFICATION_REFUSES_AS_LIST_NAMES, start=1):
      name = f"argument-list-name-{language}-{number}"
      cases.append(make_a_case(name, make_a_new_directory("arguments", language, f"list_name_{number}"), identity, make_the_stand_in_signer_of_a_case(language, name),
                               [{"op": "seal", "list": list_name, "secret_hexadecimal": secret_hexadecimal}, {"op": "unseal", "list": list_name, "members": members_of_the_base_file}]))
      what_each_case_is.append((case_name, "list name pattern"))
    for number, length in enumerate(LENGTHS_OF_A_SECRET_THAT_THE_BACKEND_MUST_REFUSE, start=1):
      name = f"argument-secret-length-{language}-{number}"
      cases.append(make_a_case(name, make_a_new_directory("arguments", language, f"secret_length_{number}"), identity, make_the_stand_in_signer_of_a_case(language, name),
                               [{"op": "seal", "list": NAME_OF_THE_LIST_OF_THE_REFUSAL_CASES, "secret_hexadecimal": "55" * length}]))
      what_each_case_is.append((f"secret_of_{length}_octets", "exactly 32 octets"))
    outcomes_of_the_cases = run_a_batch_of_cases(language, cases)
    for case, (case_name, expected_message_part), outcomes in zip(cases, what_each_case_is, outcomes_of_the_cases):
      where = f"{language}: argument case {case_name}"
      require(outcomes[0]["ok"], f"{where}: the backend was not made: {outcomes[0]}")
      for side, outcome in zip(("sealing", "opening"), outcomes[1:]):
        require_the_outcome(outcome, NAME_OF_THE_ERROR_CLASS_OF_AN_ARGUMENT_THAT_THE_BACKEND_REFUSES_BY_LANGUAGE[language], None, expected_message_part, f"{where} ({side})")
        evidence_rows.append({"language": language, "case": case_name, "side": side, "error_class": outcome["error_class"], "reason_code": None, "signer_asked": 0})
      number_of_asks = count_the_messages_in_a_log(Path(case["signer"]["log_path"]))
      require(number_of_asks == 0, f"{where}: the signer was asked {number_of_asks} times; an argument that the backend refuses must be refused before the signer is asked")
  members_sealed_by = {}
  for sealing_language in LANGUAGES:
    cases = []
    for number, (_case_name, list_name) in enumerate(NAMES_THAT_THE_SPECIFICATION_ACCEPTS_AS_LIST_NAMES, start=1):
      name = f"argument-edge-name-seal-{sealing_language}-{number}"
      cases.append(make_a_case(name, make_a_new_directory("arguments", sealing_language, f"edge_name_{number}"), identity, make_the_stand_in_signer_of_a_case(sealing_language, name),
                               [{"op": "seal", "list": list_name, "secret_hexadecimal": secret_hexadecimal}]))
    outcomes_of_the_cases = run_a_batch_of_cases(sealing_language, cases)
    members_sealed_by[sealing_language] = []
    for (case_name, list_name), case, outcomes in zip(NAMES_THAT_THE_SPECIFICATION_ACCEPTS_AS_LIST_NAMES, cases, outcomes_of_the_cases):
      where = f"{sealing_language} seals the list name case {case_name}"
      require(all(outcome["ok"] for outcome in outcomes), f"{where}: refused: {outcomes}")
      require(count_the_messages_in_a_log(Path(case["signer"]["log_path"])) == 2, f"{where}: the signer was not asked twice")
      members = outcomes[1]["value"]
      document = {"format": helpers.FORMAT_TEXT_OF_A_SEALED_FILE, "sealing_backend": helpers.IDENTIFIER_OF_THE_BACKEND, "list_name": list_name, **members}
      require(helpers.open_a_sealed_document_with_a_private_key_or_raise(world.identity_private_key, document, list_name) == secret_octets, f"{where}: the gate's own opening of the sealed value gives another value")
      members_sealed_by[sealing_language].append(members)
      evidence_rows.append({"language": sealing_language, "case": case_name, "side": "sealing", "error_class": None, "reason_code": None, "signer_asked": 2})
  for sealing_language in LANGUAGES:
    for opening_language in LANGUAGES:
      cases = []
      for number, ((_case_name, list_name), members) in enumerate(zip(NAMES_THAT_THE_SPECIFICATION_ACCEPTS_AS_LIST_NAMES, members_sealed_by[sealing_language]), start=1):
        name = f"argument-edge-name-open-{sealing_language}-{opening_language}-{number}"
        cases.append(make_a_case(name, make_a_new_directory("arguments", opening_language, f"edge_name_open_{sealing_language}_{number}"), identity, make_the_stand_in_signer_of_a_case(opening_language, name),
                                 [{"op": "unseal", "list": list_name, "members": members}]))
      outcomes_of_the_cases = run_a_batch_of_cases(opening_language, cases)
      for (case_name, _list_name), case, outcomes in zip(NAMES_THAT_THE_SPECIFICATION_ACCEPTS_AS_LIST_NAMES, cases, outcomes_of_the_cases):
        where = f"{opening_language} opens what {sealing_language} sealed under the list name case {case_name}"
        require(all(outcome["ok"] for outcome in outcomes) and outcomes[1]["value"] == helpers.compute_the_digest_of_a_secret(secret_octets), f"{where}: refused or opened another secret: {outcomes}")
        require(count_the_messages_in_a_log(Path(case["signer"]["log_path"])) == 1, f"{where}: the signer was not asked once")


def run_the_factory_option_cases_or_raise(evidence_rows: List[Dict[str, Any]]) -> None:
  """The options of the one-call factory reach the signer and the identity reader: the time limit, the pinned hash of the helper (lower case and upper case digits of the right hash open, a wrong hash is refused before
  the helper is started), the device type that the identity was enrolled with (and the option that overrides it, and the serial number), the name of the certificate chain; and the route `sdk` (Python only) refuses a
  credentials directory that the `oneid` package does not read."""
  world = get_the_world()
  second_key_chain_text = helpers.make_a_certificate_chain_text_with_a_leaf_for_a_public_key(world.other_private_key.public_key(), world.authority_private_key)
  list_names_of_the_cases = make_the_operations_that_open_or_create_the_secrets_of_lists([NAME_OF_THE_LIST_OF_THE_REFUSAL_CASES])

  def make_a_factory_case(name: str, language: str, directory_of_the_credentials: Path, **options: Any) -> Dict[str, Any]:
    backend = {"kind": "factory", "route_name": "helper", "credentials_directory": str(directory_of_the_credentials), **options}
    return make_a_case(name, make_a_new_directory("factory_options", language, name), backend=backend, operations=list_names_of_the_cases)

  for language in LANGUAGES:
    # the time limit: a helper that hangs is ended after the time that the caller gave, not after the default of 120 seconds
    credentials_directory, _wrapper, arguments_log = make_the_credentials_directory_of_a_tpm_identity_with_a_helper(f"factory_option_time_{language}", "hang_for_thirty_seconds")
    started_at = time.monotonic()
    outcomes = run_a_batch_of_cases(language, [make_a_factory_case(f"time-limit-{language}", language, credentials_directory, timeout_seconds=1.5)])[0]
    seconds = time.monotonic() - started_at
    require(outcomes[0]["ok"], f"{language}: the factory with a time limit was refused: {outcomes[0]}")
    require_the_outcome(outcomes[1], NAME_OF_THE_ERROR_CLASS_OF_THE_BACKEND, "helper_did_not_answer_in_time", None, f"{language}: factory with a time limit of 1.5 seconds")
    require(seconds < 20.0, f"{language}: the time limit that was given to the factory did not end the helper (it took {seconds:.1f} s, the helper hangs for 30 s and the default limit is 120 s)")
    require(len(helpers.read_the_arguments_that_a_helper_test_double_was_started_with(arguments_log)) == 1, f"{language}: the helper was not started exactly once")
    evidence_rows.append({"language": language, "case": "factory_option_time_limit", "side": "sealing", "error_class": outcomes[1]["error_class"], "reason_code": outcomes[1]["reason_code"]})
    # the pinned hash of the helper file
    credentials_directory, wrapper, arguments_log = make_the_credentials_directory_of_a_tpm_identity_with_a_helper(f"factory_option_pin_{language}", "sign_with_the_private_key")
    hash_of_the_helper_file = hashlib.sha256(wrapper.read_bytes()).hexdigest()
    for pin_name, pin, expected_reason in (("right_pin_in_lower_case", hash_of_the_helper_file, None), ("right_pin_in_upper_case", hash_of_the_helper_file.upper(), None), ("wrong_pin", "00" * 32, "helper_binary_hash_is_not_the_expected_one")):
      number_of_starts_before = len(helpers.read_the_arguments_that_a_helper_test_double_was_started_with(arguments_log))
      outcomes = run_a_batch_of_cases(language, [make_a_factory_case(f"pin-{pin_name}-{language}", language, credentials_directory, expected_helper_sha256_hexadecimal=pin)])[0]
      number_of_starts = len(helpers.read_the_arguments_that_a_helper_test_double_was_started_with(arguments_log)) - number_of_starts_before
      where = f"{language}: factory with {pin_name}"
      if expected_reason is None:
        require(all(outcome["ok"] for outcome in outcomes), f"{where}: refused: {outcomes}")
        require(number_of_starts == 2, f"{where}: the helper was started {number_of_starts} times, expected 2 (one sealing)")
      else:
        require(outcomes[0]["ok"], f"{where}: the factory was refused: {outcomes[0]}")
        require_the_outcome(outcomes[1], NAME_OF_THE_ERROR_CLASS_OF_THE_BACKEND, expected_reason, None, where)
        require(number_of_starts == 0, f"{where}: the helper was started {number_of_starts} times although its file has another hash than the pinned one")
      evidence_rows.append({"language": language, "case": f"factory_option_{pin_name}", "side": "sealing", "error_class": None if expected_reason is None else outcomes[1]["error_class"], "reason_code": expected_reason})
    # the device type: the identity was enrolled with a YubiKey PIV key (the reference `piv-9a`), so the helper is asked for `--type yubikey`; an explicit option wins; a serial number goes on as `--serial N`
    credentials_directory, _wrapper, arguments_log = make_the_credentials_directory_of_a_tpm_identity_with_a_helper(
      f"factory_option_device_{language}", "sign_with_the_private_key", None, {"hsm_key_reference": "piv-9a", "key_algorithm": "rsa-2048"})
    for device_case_name, options, expected_type_argument, expected_serial_arguments in (
        ("device_of_the_identity", {}, "yubikey", []), ("device_named_by_the_caller", {"signing_device_type": "tpm"}, "tpm", []), ("serial_number_of_the_yubikey", {"piv_serial_number": 31415926}, "yubikey", ["--serial", "31415926"])):
      number_of_starts_before = len(helpers.read_the_arguments_that_a_helper_test_double_was_started_with(arguments_log))
      outcomes = run_a_batch_of_cases(language, [make_a_factory_case(f"device-{device_case_name}-{language}", language, credentials_directory, **options)])[0]
      where = f"{language}: factory with the case {device_case_name}"
      require(all(outcome["ok"] for outcome in outcomes), f"{where}: refused: {outcomes}")
      runs = helpers.read_the_arguments_that_a_helper_test_double_was_started_with(arguments_log)[number_of_starts_before:]
      require(len(runs) == 2, f"{where}: the helper was started {len(runs)} times, expected 2")
      for arguments in runs:
        require(arguments[:3] == ["sign", "--json", "--type"] and arguments[3] == expected_type_argument and arguments[4] == "--nonce" and arguments[6:] == expected_serial_arguments,
                f"{where}: the helper was started with {arguments} (expected `--type {expected_type_argument}` and {expected_serial_arguments} after the nonce)")
      evidence_rows.append({"language": language, "case": f"factory_option_{device_case_name}", "side": "sealing", "error_class": None, "reason_code": None})
    # the name of the certificate chain: the credentials hold the identity chain (leaf: the identity key) and the chain of a second device (leaf: another key)
    credentials_directory, _wrapper, arguments_log = make_the_credentials_directory_of_a_tpm_identity_with_a_helper(
      f"factory_option_chain_{language}", "sign_with_the_private_key", None, {"device_certificate_chains": {"second-laptop": second_key_chain_text}})
    for chain_case_name, name_of_the_chain, error_class_of_the_factory, reason_of_the_factory, error_class_of_the_sealing, reason_of_the_sealing in (
        ("no_chain_named", None, NAME_OF_THE_ERROR_CLASS_OF_THE_SIGNER, "identity_key_is_ambiguous", None, None),
        ("identity_chain_named", "identity_certificate_chain", None, None, None, None),
        ("device_chain_named", "device_certificate_chain:second-laptop", None, None, NAME_OF_THE_ERROR_CLASS_OF_THE_BACKEND, "identity_signature_does_not_verify_under_the_identity_public_key"),
        ("chain_that_does_not_exist", "no-such-chain", NAME_OF_THE_ERROR_CLASS_OF_THE_SIGNER, "named_certificate_chain_does_not_exist", None, None)):
      options = {} if name_of_the_chain is None else {"name_of_the_chain_to_use": name_of_the_chain}
      outcomes = run_a_batch_of_cases(language, [make_a_factory_case(f"chain-{chain_case_name}-{language}", language, credentials_directory, **options)])[0]
      where = f"{language}: factory with the case {chain_case_name}"
      if error_class_of_the_factory is not None:
        require_the_outcome(outcomes[0], error_class_of_the_factory, reason_of_the_factory, None, where)
        evidence_rows.append({"language": language, "case": f"factory_option_{chain_case_name}", "side": "making the backend", "error_class": outcomes[0]["error_class"], "reason_code": outcomes[0]["reason_code"]})
      elif error_class_of_the_sealing is not None:
        require(outcomes[0]["ok"], f"{where}: the factory was refused: {outcomes[0]}")
        require_the_outcome(outcomes[1], error_class_of_the_sealing, reason_of_the_sealing, None, where)
        evidence_rows.append({"language": language, "case": f"factory_option_{chain_case_name}", "side": "sealing", "error_class": outcomes[1]["error_class"], "reason_code": outcomes[1]["reason_code"]})
      else:
        require(all(outcome["ok"] for outcome in outcomes), f"{where}: refused: {outcomes}")
        evidence_rows.append({"language": language, "case": f"factory_option_{chain_case_name}", "side": "sealing", "error_class": None, "reason_code": None})
  # the route `sdk` (Python only) reads the credentials of the `oneid` package's own directory: the same directory is accepted, another one is named in a refusal
  config_home, credentials_directory_of_the_sdk = make_the_credentials_directory_of_a_software_identity("factory_option_sdk_directory")
  another_directory = make_a_new_directory("factory_options", "python", "another_credentials_directory")
  for sdk_case_name, directory_that_the_caller_names, expected_reason in (("the_directory_that_the_sdk_reads", credentials_directory_of_the_sdk, None), ("another_directory", another_directory, "credentials_directory_is_not_the_one_that_the_sdk_uses")):
    case = make_a_case(f"sdk-directory-{sdk_case_name}", make_a_new_directory("factory_options", "python", f"sdk_vault_{sdk_case_name}"),
                       backend={"kind": "factory", "route_name": "sdk", "credentials_directory": str(directory_that_the_caller_names)}, environment={"XDG_CONFIG_HOME": str(config_home)}, operations=list_names_of_the_cases)
    outcomes = run_a_batch_of_cases("python", [case])[0]
    where = f"python: factory, route sdk, {sdk_case_name}"
    if expected_reason is None:
      require(all(outcome["ok"] for outcome in outcomes), f"{where}: refused: {outcomes}")
    else:
      require_the_outcome(outcomes[0], NAME_OF_THE_ERROR_CLASS_OF_THE_SIGNER, expected_reason, None, where)
    evidence_rows.append({"language": "python", "case": f"factory_option_sdk_route_{sdk_case_name}", "side": "making the backend", "error_class": None if expected_reason is None else outcomes[0]["error_class"], "reason_code": expected_reason})


def check_3_every_refusal_with_its_own_reason_or_raise(evidence: Dict[str, Any]) -> None:
  world = get_the_world()
  evidence_rows: List[Dict[str, Any]] = []
  # the sealed file that the opening variants change: made by the Python backend, opened by the gate's own derivation first (so the variants start from a file that opens)
  base_vault_directory = make_a_new_directory("open_side", "base_vault")
  base_case = make_a_case("open-side-base", base_vault_directory, helpers.describe_the_rsa_identity(world.identity_private_key), make_the_stand_in_signer_of_a_case("python", "open-side-base"),
                          make_the_operations_that_open_or_create_the_secrets_of_lists([NAME_OF_THE_LIST_OF_THE_REFUSAL_CASES]))
  require(all(outcome["ok"] for outcome in run_a_batch_of_cases("python", [base_case])[0]), "the base vault of the opening variants could not be made")
  base_document = helpers.read_the_sealed_document_of_a_list(base_vault_directory, NAME_OF_THE_LIST_OF_THE_REFUSAL_CASES)
  helpers.open_a_sealed_document_with_a_private_key_or_raise(world.identity_private_key, base_document, NAME_OF_THE_LIST_OF_THE_REFUSAL_CASES)
  remember_the_sensitive_octets_of_a_sealed_file(base_vault_directory, NAME_OF_THE_LIST_OF_THE_REFUSAL_CASES, "the base file of the opening variants")
  run_the_open_side_variants_or_raise(base_document, evidence_rows)
  run_the_seal_side_cases_or_raise(evidence_rows)
  run_the_helper_route_cases_or_raise(evidence_rows)
  run_the_factory_refusal_cases_or_raise(evidence_rows)
  run_the_argument_cases_of_the_backend_itself_or_raise(base_document, evidence_rows)
  run_the_factory_option_cases_or_raise(evidence_rows)
  reasons = sorted({row["reason_code"] for row in evidence_rows if row.get("reason_code")})
  for required_reason in ("identity_key_type_cannot_seal", "identity_signer_does_not_sign_deterministically", "identity_signature_does_not_verify_under_the_identity_public_key", "signature_scheme_does_not_match_the_identity_key_type",
                          "sealed_file_was_made_for_another_identity_key", "message_signer_raised_an_exception", "message_signer_returned_something_else", "helper_did_not_answer_in_time", "helper_binary_is_not_available",
                          "helper_binary_hash_is_not_the_expected_one", "message_signer_is_not_synchronous", "identity_is_not_enrolled_on_this_machine", "route_name_is_unknown", "helper_reported_an_error", "helper_failed",
                          "signer_answer_is_not_a_json_object", "identity_key_is_ambiguous", "named_certificate_chain_does_not_exist", "credentials_directory_is_not_the_one_that_the_sdk_uses"):
    require(required_reason in reasons, f"no case of this gate produced the reason code {required_reason}")
  evidence["refusals"] = {"number_of_rows": len(evidence_rows), "reason_codes_seen": reasons, "rows": evidence_rows}


# ------------------------------------------------------------------------------------------------------------------------------------------------------------ check 4: the signer is asked only for the sealing message

def read_a_sealing_message_or_raise(message: bytes, where: str) -> Tuple[str, bytes]:
  prefix = helpers.LABEL_OF_THE_SEALING_MESSAGE + b"\x00"
  require(message.startswith(prefix), f"{where}: the signer was asked to sign something that does not start with the sealing label")
  require(len(message) > len(prefix) + 1 + helpers.SALT_OCTETS, f"{where}: a message that is too short to hold a list name and a salt")
  salt_octets = message[-helpers.SALT_OCTETS:]
  require(message[-helpers.SALT_OCTETS - 1:-helpers.SALT_OCTETS] == b"\x00", f"{where}: no zero octet before the salt")
  list_name_octets = message[len(prefix):-helpers.SALT_OCTETS - 1]
  list_name = list_name_octets.decode("utf-8")
  require(PATTERN_OF_A_LIST_NAME.match(list_name) is not None, f"{where}: the middle of the message is not a list name")
  require(len(message) <= MAXIMUM_OCTETS_OF_A_MESSAGE_THAT_A_SIGNER_ACCEPTS, f"{where}: the message is longer than the signers accept")
  require(not message.startswith(helpers.LEVEL_B_MESSAGE_PREFIX) and not message.startswith(helpers.RESERVED_MODE_1_LABEL), f"{where}: the message starts with the label of another purpose")
  return list_name, salt_octets


def check_4_the_signer_is_asked_only_for_the_sealing_message_or_raise(evidence: Dict[str, Any]) -> None:
  world = get_the_world()
  identity = helpers.describe_the_rsa_identity(world.identity_private_key)
  # (a) this check's own cases, so that it does not depend on the order of the checks
  own_names = ["asked-list-one", "asked:list/two"]
  for language in LANGUAGES:
    vault_directory = make_a_new_directory("asked", language, "vault")
    case = make_a_case(f"asked-{language}", vault_directory, identity, make_the_stand_in_signer_of_a_case(language, f"asked-{language}"), make_the_operations_that_open_or_create_the_secrets_of_lists(own_names))
    require(all(outcome["ok"] for outcome in run_a_batch_of_cases(language, [case])[0]), f"{language}: the cases of check 4 were refused")
    messages = helpers.read_the_messages_that_a_signer_was_asked_to_sign(Path(case["signer"]["log_path"]))
    require(len(messages) == 2 * len(own_names), f"{language}: the signer was asked {len(messages)} times for {len(own_names)} new lists, expected {2 * len(own_names)}")
    for message in messages:
      list_name, salt_octets = read_a_sealing_message_or_raise(message, language)
      require(list_name in own_names, f"{language}: the signer was asked about a list that was not asked for: {list_name}")
      require(salt_octets == base64.b64decode(helpers.read_the_sealed_document_of_a_list(vault_directory, list_name)["salt_base64"]), f"{language}: the salt of the message is not the salt of the sealed file")
  # (b) every message of every case of this gate so far
  asked_lists: Dict[str, int] = {}
  for where, message in world.messages_asked:
    list_name, _salt = read_a_sealing_message_or_raise(message, where)
    asked_lists[list_name] = asked_lists.get(list_name, 0) + 1
  require(len(world.messages_asked) >= 4 * len(own_names), "too few messages were collected")
  # (c) the real SDK's purpose guard: the sealing message is signed, a message with the Mode 1 label is refused, and nothing in the backend can send the second
  config_home, _credentials_directory = make_the_credentials_directory_of_a_software_identity("purpose_guard")
  previous_value = os.environ.get("XDG_CONFIG_HOME")
  os.environ["XDG_CONFIG_HOME"] = str(config_home)
  try:
    sealing_message = helpers.make_the_sealing_message_octets("purpose-guard-list", bytes(range(32)))
    answer = device_facing_module.sign_a_message_with_the_one_id_identity_key_through_the_sdk(sealing_message)
    numbers = world.identity_private_key.public_key().public_numbers()
    require(helpers.verify_an_rsassa_pkcs1_v1_5_sha256_signature_with_the_textbook_algorithm(numbers.n, numbers.e, sealing_message, answer.signature_octets), "the SDK's signature over a sealing message does not verify")
    try:
      device_facing_module.sign_a_message_with_the_one_id_identity_key_through_the_sdk(helpers.RESERVED_MODE_1_LABEL + b"some message")
      raise AssertionError("the SDK signed a message that begins with the Mode 1 label")
    except device_facing_module.OneIdIdentitySignerRefused as refusal:
      require(refusal.reason_code == REASON_CODE_OF_A_SDK_PURPOSE_GUARD_REFUSAL, f"the SDK refused the Mode 1 message for another reason: {refusal.reason_code}")
  finally:
    if previous_value is None:
      os.environ.pop("XDG_CONFIG_HOME", None)
    else:
      os.environ["XDG_CONFIG_HOME"] = previous_value
  # (d) a signature made for Level B does not open a sealed file (and so a Level B challenge cannot be turned into a way to open the vault)
  vault_directory = make_a_new_directory("asked", "python", "vault")
  document = helpers.read_the_sealed_document_of_a_list(vault_directory, own_names[0])
  salt_octets = base64.b64decode(document["salt_base64"])
  level_b_signature = world.identity_private_key.sign(helpers.LEVEL_B_MESSAGE_PREFIX + b"\x00" + bytes(range(32)), padding.PKCS1v15(), hashes.SHA256())
  refused_to_open = False
  try:
    helpers.open_a_sealed_document_with_a_signature_or_raise(level_b_signature, document, own_names[0])
  except Exception:  # noqa: BLE001  (InvalidTag: that is the refusal)
    refused_to_open = True
  require(refused_to_open, "a signature that was made for Level B opened a sealed file")
  evidence["the_signer_is_asked"] = {"messages_checked": len(world.messages_asked), "lists_asked_about": len(asked_lists), "purpose_guard_reason_for_the_mode_1_message": REASON_CODE_OF_A_SDK_PURPOSE_GUARD_REFUSAL}


# ------------------------------------------------------------------------------------------------------------------------------------------------------------------- check 5: the vault

def check_5_the_vault_over_this_backend_or_raise(evidence: Dict[str, Any]) -> None:
  world = get_the_world()
  identity = helpers.describe_the_rsa_identity(world.identity_private_key)
  names = [f"vault-list-{number:03d}" for number in range(NUMBER_OF_LISTS_OF_THE_VAULT_CHECK)]
  digests_by_language: Dict[str, List[str]] = {}
  vault_directories: Dict[str, Path] = {}
  salts_of_all_sealed_files: List[str] = []  # a salt or a nonce that is used twice is a defect: with the same key (the same identity, the same list name) a repeated nonce reuses the key stream of AES-GCM
  nonces_of_all_sealed_files: List[str] = []
  for language in LANGUAGES:
    vault_directory = make_a_new_directory("vault_check", language) / "vault"  # the vault itself makes this directory, so that its permissions are the vault's
    vault_directories[language] = vault_directory
    created = run_a_batch_of_cases(language, [make_a_case(f"vault-create-{language}", vault_directory, identity, make_the_stand_in_signer_of_a_case(language, f"vault-create-{language}"), make_the_operations_that_open_or_create_the_secrets_of_lists(names))])[0]
    require(all(outcome["ok"] for outcome in created), f"{language}: creating {len(names)} secrets was refused")
    digests = [outcome["value"] for outcome in created[1:]]
    require(len(set(digests)) == len(names), f"{language}: two lists have the same secret ({len(set(digests))} distinct secrets for {len(names)} lists)")
    reopened = run_a_batch_of_cases(language, [make_a_case(f"vault-reopen-{language}", vault_directory, identity, make_the_stand_in_signer_of_a_case(language, f"vault-reopen-{language}"),
                                                           make_the_operations_that_open_or_create_the_secrets_of_lists(names) + [{"op": "list_names"}])])[0]
    require([outcome["value"] for outcome in reopened[1:-1]] == digests and reopened[-1]["value"] == sorted(names), f"{language}: the secrets after a restart are not the secrets before it")
    digests_by_language[language] = digests
    # another vault, the same identity key and the same list names: other secrets
    other_vault_directory = make_a_new_directory("vault_check", language, "other_vault")
    other_created = run_a_batch_of_cases(language, [make_a_case(f"vault-other-{language}", other_vault_directory, identity, make_the_stand_in_signer_of_a_case(language, f"vault-other-{language}"),
                                                                 make_the_operations_that_open_or_create_the_secrets_of_lists(names[:20]))])[0]
    require(all(outcome["ok"] for outcome in other_created), f"{language}: the second vault was refused")
    require(not set(outcome["value"] for outcome in other_created[1:]) & set(digests), f"{language}: another vault gave the same secret as the first one")
    # permissions, and no secret, signature or key in any file of the vault (the gate opens every file again with its own derivation)
    if os.name == "posix":
      require(stat.S_IMODE(vault_directory.stat().st_mode) == 0o700, f"{language}: the vault directory is not owner-only: {oct(stat.S_IMODE(vault_directory.stat().st_mode))}")
    all_files_text = b""
    for path in sorted(vault_directory.iterdir()):
      require(path.name.endswith(".sealed.json"), f"{language}: the vault holds a file that is not a sealed file: {path.name}")
      if os.name == "posix":
        require(stat.S_IMODE(path.stat().st_mode) == 0o600, f"{language}: a sealed file is not owner-only: {path.name}")
      all_files_text += path.read_bytes()
    for list_name in names[:20]:  # the files of the second vault: the same key and the same list names as the first, so only a fresh salt and a fresh nonce keep their keys and key streams apart
      other_document = helpers.read_the_sealed_document_of_a_list(other_vault_directory, list_name)
      salts_of_all_sealed_files.append(other_document["salt_base64"])
      nonces_of_all_sealed_files.append(other_document["nonce_base64"])
    for index, list_name in enumerate(names):
      document = helpers.read_the_sealed_document_of_a_list(vault_directory, list_name)
      salts_of_all_sealed_files.append(document["salt_base64"])
      nonces_of_all_sealed_files.append(document["nonce_base64"])
      salt_octets = base64.b64decode(document["salt_base64"])
      signature_octets = world.identity_private_key.sign(helpers.make_the_sealing_message_octets(list_name, salt_octets), padding.PKCS1v15(), hashes.SHA256())
      plaintext_octets = helpers.open_a_sealed_document_with_a_signature_or_raise(signature_octets, document, list_name)
      require(helpers.compute_the_digest_of_a_secret(plaintext_octets) == digests[index], f"{language}: the gate's own opening of the file of {list_name} gives another secret")
      for what, octets in (("a secret", plaintext_octets), ("a signature", signature_octets), ("a sealing key", helpers.derive_the_sealing_key_octets(signature_octets, salt_octets, list_name))):
        found = helpers.find_the_written_forms_of_octets_in(all_files_text, octets)
        require(not found, f"{language}: {what} is written in the files of the vault: {found}")
  require(len(salts_of_all_sealed_files) == len(LANGUAGES) * (NUMBER_OF_LISTS_OF_THE_VAULT_CHECK + 20) and len(set(salts_of_all_sealed_files)) == len(salts_of_all_sealed_files),
          f"two of the {len(salts_of_all_sealed_files)} sealed files of the two languages have the same salt ({len(set(salts_of_all_sealed_files))} distinct salts)")
  require(len(set(nonces_of_all_sealed_files)) == len(nonces_of_all_sealed_files), f"two of the {len(nonces_of_all_sealed_files)} sealed files of the two languages have the same nonce ({len(set(nonces_of_all_sealed_files))} distinct nonces)")
  # across the languages: all 200 secrets
  for sealing_language, opening_language in (("python", "javascript"), ("javascript", "python")):
    crossed = run_a_batch_of_cases(opening_language, [make_a_case(f"vault-cross-{opening_language}-opens-{sealing_language}", vault_directories[sealing_language], identity,
                                                                   make_the_stand_in_signer_of_a_case(opening_language, f"vault-cross-{opening_language}-opens-{sealing_language}"), make_the_operations_that_open_or_create_the_secrets_of_lists(names))])[0]
    require([outcome["value"] for outcome in crossed[1:]] == digests_by_language[sealing_language], f"{opening_language} opened other secrets than {sealing_language} sealed")
  # two or more processes that create ONE list at the same moment end with one file and one secret
  racing_vault_directory = make_a_new_directory("vault_check", "racing_vault")
  racing_command = [sys.executable, "-B", str(helpers.THE_PYTHON_DRIVER)]
  racing_processes = []
  for process_number in range(4):
    racing_case = make_a_case(f"racing-{process_number}", racing_vault_directory, identity, make_the_stand_in_signer_of_a_case("python", f"racing-{process_number}"), make_the_operations_that_open_or_create_the_secrets_of_lists(["racing-list"]))
    environment = dict(os.environ)
    environment.pop("XDG_CONFIG_HOME", None)
    racing_processes.append(subprocess.Popen(racing_command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, cwd=str(PROJECT_ROOT), env=environment))
    racing_processes[-1].stdin.write(json.dumps({"cases": [racing_case]}))
    racing_processes[-1].stdin.close()
  racing_digests = []
  for racing_process in racing_processes:
    standard_output = racing_process.stdout.read()
    racing_process.wait(timeout=300)
    require(racing_process.returncode == 0, "a racing process failed")
    outcomes = json.loads(standard_output)["outcomes"][0]
    require(all(outcome["ok"] for outcome in outcomes), f"a racing process was refused: {outcomes}")
    racing_digests.append(outcomes[1]["value"])
    racing_process.stdout.close()
    racing_process.stderr.close()
  require(len(set(racing_digests)) == 1, f"processes that created one list at the same moment ended with {len(set(racing_digests))} different secrets")
  require(sorted(path.name for path in racing_vault_directory.iterdir()) == [helpers.compute_the_file_name_of_a_list("racing-list")], "the processes that raced left other files than the one sealed file")
  evidence["vault"] = {"lists": len(names), "distinct_secrets": len(set(digests_by_language["python"])), "same_across_the_languages": True, "racing_processes": 4}


# ------------------------------------------------------------------------------------------------------------------------------------------------------------- check 6: no secret in any error text

def make_the_windows_of_a_long_text(text: str, window_length: int) -> List[str]:
  return [text[start:start + window_length] for start in range(0, max(1, len(text) - window_length + 1))]


def find_a_sensitive_form_in_a_text(text: str, sensitive_octets: Sequence[Tuple[str, bytes]]) -> List[str]:
  found: List[str] = []
  text_bytes = text.encode("utf-8", errors="replace")
  for what, octets in sensitive_octets:
    forms_found = helpers.find_the_written_forms_of_octets_in(text_bytes, octets)
    if forms_found:
      found.append(f"{what} ({forms_found[0]})")
    if len(octets) >= 64:  # a long item: any window of 24 characters of its hexadecimal or base64 form is also a leak
      for form_text in (octets.hex(), base64.b64encode(octets).decode("ascii"), base64.urlsafe_b64encode(octets).decode("ascii")):
        if any(window in text for window in make_the_windows_of_a_long_text(form_text, 24)):
          found.append(f"{what} (a window of its written form)")
          break
  return found


def check_6_no_secret_in_any_error_text_or_raise(evidence: Dict[str, Any]) -> None:
  world = get_the_world()
  identity = helpers.describe_the_rsa_identity(world.identity_private_key)
  marker_rows: List[Dict[str, Any]] = []
  world.sensitive_octets.append(("the modulus of the identity key", world.identity_private_key.public_key().public_numbers().n.to_bytes(256, "big")))
  world.sensitive_octets.append(("the key hash of the identity key", bytes.fromhex(helpers.compute_the_sha256_hexadecimal_of_the_der_public_key_of_a_public_key(world.identity_private_key.public_key()))))
  # cases stuffed with markers, in both languages
  for language in LANGUAGES:
    vault_directory = make_a_new_directory("markers", language, "vault")
    seal_case = make_a_case(f"markers-seal-{language}", vault_directory, identity, make_the_stand_in_signer_of_a_case(language, f"markers-seal-{language}"), make_the_operations_that_open_or_create_the_secrets_of_lists([NAME_OF_THE_LIST_OF_THE_REFUSAL_CASES]))
    require(all(outcome["ok"] for outcome in run_a_batch_of_cases(language, [seal_case])[0]), f"{language}: the marker vault could not be made")
    remember_the_sensitive_octets_of_a_sealed_file(vault_directory, NAME_OF_THE_LIST_OF_THE_REFUSAL_CASES, f"marker vault {language}")
    signer_that_raises = make_the_stand_in_signer_of_a_case(language, f"markers-raise-{language}", raises_with_text=f"{helpers.MARKER_OF_A_SECRET_PIN} and {helpers.MARKER_OF_A_CLIENT_SECRET} at /home/someone/private_key.pem")
    raising = run_a_batch_of_cases(language, [make_a_case(f"markers-raise-{language}", vault_directory, identity, signer_that_raises, make_the_operations_that_open_or_create_the_secrets_of_lists([NAME_OF_THE_LIST_OF_THE_REFUSAL_CASES]))])[0]
    require_the_outcome(raising[1], NAME_OF_THE_ERROR_CLASS_OF_THE_BACKEND, "message_signer_raised_an_exception", None, f"{language}: a signer that raises with markers")
    marker_rows.append({"language": language, "case": "signer raises with markers"})
    # a helper that puts a PIN into its answer and on standard error
    directory = make_a_new_directory("markers", language, "helper")
    wrapper, _arguments_log = helpers.make_a_wrapper_of_the_test_double_of_the_helper("report_an_error_whose_text_and_standard_error_carry_secret_looking_text", directory / "bin", world.identity_private_key_pem_text)
    helper_signer = {"kind": "helper_route", "helper_binary_path": str(wrapper), "signing_device_type": "tpm"}
    helper_outcomes = run_a_batch_of_cases(language, [make_a_case(f"markers-helper-{language}", vault_directory, identity, helper_signer, make_the_operations_that_open_or_create_the_secrets_of_lists([NAME_OF_THE_LIST_OF_THE_REFUSAL_CASES]))])[0]
    require_the_outcome(helper_outcomes[1], NAME_OF_THE_ERROR_CLASS_OF_THE_BACKEND, "the_hardware_security_module_could_not_be_used_by_the_signer", None, f"{language}: a helper that says a PIN")
    marker_rows.append({"language": language, "case": "helper says a PIN on standard output and standard error"})
    # a credentials file stuffed with markers: the factory refuses (a P-256 identity) and must not repeat any of them; the credentials file also holds the markers in a successful case (a helper route)
    credentials_directory, _wrapper, _arguments_log = make_the_credentials_directory_of_a_tpm_identity_with_a_helper(
      f"markers_{language}", "sign_with_the_private_key", ec.generate_private_key(ec.SECP256R1()).public_key())
    factory_outcome = run_a_batch_of_cases(language, [make_a_case(f"markers-factory-{language}", make_a_new_directory("markers", language, "factory_vault"),
                                                                  backend={"kind": "factory", "route_name": "helper", "credentials_directory": str(credentials_directory)})])[0][0]
    require_the_outcome(factory_outcome, NAME_OF_THE_ERROR_CLASS_OF_THE_BACKEND, "identity_key_type_cannot_seal", None, f"{language}: a credentials file stuffed with markers")
    marker_rows.append({"language": language, "case": "credentials file with a client secret, a mail password and an enclave key"})
  # every refusal text and every standard error of this gate, against every marker and every sensitive written form
  markers = [helpers.MARKER_OF_A_SECRET_PIN, "482915", helpers.MARKER_OF_A_CLIENT_SECRET, "MAILPAL-PASSWORD-MARKER-77c1", "ENCLAVE-KEY-DATA-MARKER-3b9d", "BEGIN PRIVATE KEY", "BEGIN RSA PRIVATE KEY"]
  number_of_texts = 0
  for where, text in world.refusal_texts + [(f"standard error of the {language} driver", text) for language, text in helpers.STANDARD_ERROR_TEXTS_OF_THE_DRIVERS]:
    number_of_texts += 1
    for marker in markers:
      require(marker not in text, f"{where}: the text contains the marker {marker!r}: {text[:200]}")
    leaks = find_a_sensitive_form_in_a_text(text, world.sensitive_octets)
    require(not leaks, f"{where}: the text holds {leaks}: {text[:200]}")
  # the objects that a program may print
  chain_text = helpers.make_a_certificate_chain_text_with_a_leaf_for_a_public_key(world.identity_private_key.public_key(), world.authority_private_key)
  public_key_reading = python_backend_module.read_the_level_b_public_key_of_the_one_id_identity_or_refuse({"identity_certificate_chain": chain_text}, None)
  backend_object = python_backend_module.OneIdIdentitySignatureSealingBackend(lambda message: None, public_key_reading.hardware_public_key)
  for what, text in (("the representation of the backend", repr(backend_object)), ("the text of a refusal", str(python_backend_module.OneIdIdentitySealingRefused("a_reason", "a safe message")))):
    for marker in markers:
      require(marker not in text, f"{what} contains the marker {marker!r}")
    leaks = find_a_sensitive_form_in_a_text(text, [item for item in world.sensitive_octets if not item[0].startswith("the key hash")])
    require(not leaks, f"{what} holds {leaks}")
  evidence["no_secret_in_any_text"] = {"texts_scanned": number_of_texts, "markers": len(markers), "sensitive_items": len(world.sensitive_octets), "cases_with_markers": marker_rows}


# ----------------------------------------------------------------------------------------------------------------------------------------------------------------- check 7: the real record

def make_the_vault_of_the_real_record(record: Dict[str, Any], directory: Path) -> Dict[str, Any]:
  sealed_text = record["sealed_file_text"]
  helpers.write_a_sealed_document_of_a_list(directory, record["list_name"], sealed_text)
  salt_octets = base64.b64decode(json.loads(sealed_text)["salt_base64"])
  leaf_certificate = helpers.x509.load_pem_x509_certificates(record["identity"]["certificate_chain_pem_texts_by_name"][record["identity"]["name_of_the_certificate_chain_whose_leaf_is_the_key"]].encode("ascii"))[0]
  numbers = leaf_certificate.public_key().public_numbers()
  signer = {"replays_this_signature_base64": record["step_two_opening"]["signatures_base64"][0], "only_for_this_message_hexadecimal": helpers.make_the_sealing_message_octets(record["list_name"], salt_octets).hex(),
            "log_path": str(make_a_new_directory("real_record") / "replay.log")}
  return {"identity": {"kind": "rsa", "modulus_hex": format(numbers.n, "x")}, "signer": signer}


def check_7_the_record_of_the_real_tpm_or_raise(evidence: Dict[str, Any]) -> None:
  require(PATH_OF_THE_RECORD.is_file(), f"the record of the sealing on the real TPM does not exist: {PATH_OF_THE_RECORD.relative_to(PROJECT_ROOT)} (it is made by hand with tools/make_the_frozen_record_of_a_vault_sealed_to_the_1id_identity_key_of_another_machine.py; DECISIONS F63)")
  record_text = PATH_OF_THE_RECORD.read_text(encoding="utf-8")
  # the identity of the record must be the identity of the C6.9 record of the same TPM: the comparison is never skipped silently
  require(PATH_OF_THE_LEVEL_B_RECORD.is_file(), f"the C6.9 record of the same TPM does not exist: {PATH_OF_THE_LEVEL_B_RECORD.relative_to(PROJECT_ROOT)}")
  level_b_text = PATH_OF_THE_LEVEL_B_RECORD.read_text(encoding="utf-8")
  facts = helpers.check_a_sealing_record_or_raise(record_text, PROJECT_ROOT, "tpm", level_b_text)
  record = json.loads(record_text)
  replay_rows: List[Dict[str, Any]] = []
  for language in LANGUAGES:
    vault_directory = make_a_new_directory("real_record", language, "vault")
    made = make_the_vault_of_the_real_record(record, vault_directory)
    case = make_a_case(f"real-record-{language}", vault_directory, made["identity"], {**made["signer"], "log_path": str(make_a_new_directory("real_record", language) / "replay.log")},
                       make_the_operations_that_open_or_create_the_secrets_of_lists([record["list_name"]]))
    outcomes = run_a_batch_of_cases(language, [case])[0]
    require(all(outcome["ok"] for outcome in outcomes), f"{language}: the library could not open the sealed file of the real TPM with the recorded signature: {outcomes}")
    require(outcomes[1]["value"] == record["step_one_sealing"]["digest_of_the_test_value"], f"{language}: the library opened the real sealed file to another value than the record says")
    require(count_the_messages_in_a_log(Path(case["signer"]["log_path"])) == 1, f"{language}: the library asked the signer more than once to open the real sealed file")
    # and a replay for another message is refused: the recorded signature is not a key for any other list
    other_case = make_a_case(f"real-record-other-list-{language}", make_a_new_directory("real_record", language, "other_vault"), made["identity"],
                             {**made["signer"], "log_path": str(make_a_new_directory("real_record", language) / "replay_other.log")}, make_the_operations_that_open_or_create_the_secrets_of_lists(["another-list-than-the-recorded-one"]))
    other_outcomes = run_a_batch_of_cases(language, [other_case])[0]
    other_sealed = other_outcomes[1]
    require_the_outcome(other_sealed, NAME_OF_THE_ERROR_CLASS_OF_THE_BACKEND, "message_signer_raised_an_exception", None, f"{language}: the replaying signer asked for another list")
    replay_rows.append({"language": language, "opens_the_real_sealed_file": True})
  evidence["record"] = {"facts": facts, "replays": replay_rows, "path": str(PATH_OF_THE_RECORD.relative_to(PROJECT_ROOT)), "sha256_of_the_record": hashlib.sha256(record_text.encode("utf-8")).hexdigest()}


# --------------------------------------------------------------------------------------------------------------------------------------------------------------------- check 8: negative controls

def make_the_damages_of_the_record() -> List[Tuple[str, Callable[[Dict[str, Any]], None], str]]:
  """(name, how to damage a copy of the record, a text that the refusal must contain)."""
  def flip_a_hexadecimal_digit(text: str) -> str:
    return ("0" if text[0] != "0" else "1") + text[1:]

  def change_the_sealed_file(record: Dict[str, Any], member_name: str, new_value: Any) -> None:
    sealed_document = json.loads(record["sealed_file_text"])
    sealed_document[member_name] = new_value
    record["sealed_file_text"] = json.dumps(sealed_document)

  def flip_the_last_octet_of_a_base64_text(text: str) -> str:
    octets = bytearray(base64.b64decode(text))
    octets[-1] ^= 1
    return base64.b64encode(bytes(octets)).decode("ascii")

  return [
    ("a member is added to the record", lambda record: record.update({"extra": 1}), "other members"),
    ("the record format is another one", lambda record: record.update({"record_format": "something-else"}), "record format"),
    ("the test data warning is removed", lambda record: record.update({"test_data_warning": "nothing to see"}), "TEST DATA"),
    ("a sentence about what the record does not show is removed", lambda record: record.update({"what_the_record_does_and_does_not_show": record["what_the_record_does_and_does_not_show"][:-1]}), "sentences"),
    ("the identity URN is changed", lambda record: record["identity"].update({"agent_identity_urn": "urn:aid:global:id-aaaaa-bbbbb-ccccc-ddddd"}), "common name"),
    ("the leaf certificate hash is changed", lambda record: record["identity"].update({"sha256_hexadecimal_of_the_leaf_certificate_in_der_form": flip_a_hexadecimal_digit(record["identity"]["sha256_hexadecimal_of_the_leaf_certificate_in_der_form"])}), "SHA-256 of the leaf"),
    ("the device type is changed", lambda record: record["identity"].update({"local_signing_device_type": "software"}), "local signing device type"),
    ("the key hash of the sealed file is another", lambda record: change_the_sealed_file(record, "identity_public_key_sha256_hexadecimal", flip_a_hexadecimal_digit(json.loads(record["sealed_file_text"])["identity_public_key_sha256_hexadecimal"])), "another identity key"),
    ("the salt of the sealed file is changed", lambda record: change_the_sealed_file(record, "salt_base64", flip_the_last_octet_of_a_base64_text(json.loads(record["sealed_file_text"])["salt_base64"])), "does not verify"),
    ("the ciphertext of the sealed file is changed", lambda record: change_the_sealed_file(record, "ciphertext_and_tag_base64", flip_the_last_octet_of_a_base64_text(json.loads(record["sealed_file_text"])["ciphertext_and_tag_base64"])), "does not open"),
    ("the list of the sealed file is another", lambda record: change_the_sealed_file(record, "list_name", "another-list"), "another list"),
    ("a signature of step two is changed", lambda record: record["step_two_opening"].update({"signatures_base64": [flip_the_last_octet_of_a_base64_text(record["step_two_opening"]["signatures_base64"][0])]}), "not all the same"),
    ("a signature is missing from step one", lambda record: record["step_one_sealing"].update({"signatures_base64": record["step_one_sealing"]["signatures_base64"][:1], "seconds_per_signature": record["step_one_sealing"]["seconds_per_signature"][:1]}), "two signatures"),
    ("the digest of step two is another", lambda record: record["step_two_opening"].update({"digest_of_the_test_value": flip_a_hexadecimal_digit(record["step_two_opening"]["digest_of_the_test_value"])}), "digests"),
    ("both steps ran in the same process", lambda record: record["step_two_opening"].update({"process_identifier": record["step_one_sealing"]["process_identifier"]}), "same process"),
    ("step two started before step one ended", lambda record: record["step_two_opening"].update({"process_started_at_utc": record["step_one_sealing"]["process_started_at_utc"]}), "one after the other"),
    ("a signature took an impossible time", lambda record: record["step_one_sealing"].update({"seconds_per_signature": [-1.0, 1.0]}), "plausible"),
    ("the helper hash that was pinned is not the helper that ran", lambda record: record.update({"pinned_helper_sha256_hexadecimal": flip_a_hexadecimal_digit(record["pinned_helper_sha256_hexadecimal"])}), "pinned"),
    ("a file that ran is not the file of the tree", lambda record: record["code_that_ran"]["sha256_hexadecimal_of_each_file_by_path"].update(
      {"python/airs_zero_knowledge_privacy_recipes/agent/one_id_identity_signature_sealing_backend.py": "00" * 32}), "not the file that ran"),
    ("the backend file is not hashed", lambda record: record["code_that_ran"]["sha256_hexadecimal_of_each_file_by_path"].pop("python/airs_zero_knowledge_privacy_recipes/agent/one_id_identity_signature_sealing_backend.py"), "does not hash"),
    ("the value that was sealed is written into the record", write_the_sealed_value_into_the_record, "is written in the record"),
    ("the sealing key is written into the record", write_the_sealing_key_into_the_record, "is written in the record"),
    # the refusals of the record check that the damages above do not reach (each is the FIRST refusal that its damage meets, in the order of the checks of check_a_sealing_record_or_raise)
    ("the identity URN has not the form of an agent identity", lambda record: record["identity"].update({"agent_identity_urn": "not-an-urn"}), "form of an agent identity"),
    ("the leaf key is an RSA-3072 key", put_an_rsa_3072_leaf_certificate_into_the_record, "RSA-2048"),
    ("the record is dated after the validity of the leaf certificate", lambda record: record.update({"made_at_utc": "2100-01-01T00:00:00Z"}), "outside the validity of the leaf certificate"),
    ("the record is dated before its second step ended", lambda record: record.update({"made_at_utc": record["step_one_sealing"]["process_started_at_utc"]}), "before its second step ended"),
    ("step one started before the leaf certificate was valid", lambda record: record["step_one_sealing"].update({"process_started_at_utc": "2000-01-01T00:00:00Z"}), "signatures were made outside the validity"),
    ("a member is added to the sealed file", lambda record: change_the_sealed_file(record, "extra", 1), "other members than the specification"),
    ("the sealed file names another format", lambda record: change_the_sealed_file(record, "format", "another-format"), "another format or backend"),
    ("a member of the sealed file has the wrong length", lambda record: change_the_sealed_file(record, "nonce_base64", base64.b64encode(b"short").decode("ascii")), "wrong length"),
    ("the sealed file text is not JSON", lambda record: record.update({"sealed_file_text": "not json"}), "sealed file text is not strict JSON"),
    ("the helper is another program", lambda record: record["key_machine"]["helper_version_report"].update({"binary": "another-program"}), "not one of the 1id helper"),
    ("the helper file hash is not a hash", put_a_helper_file_hash_that_is_not_a_hash_into_the_record, "not a SHA-256"),
    ("the key machine is not described", lambda record: record["key_machine"].update({"machine_alias": ""}), "not described"),
    ("the files that ran are not listed in the form of the record", lambda record: record["code_that_ran"].update({"extra": 1}), "not listed in the form"),
    ("a file that ran is not in the tree", lambda record: record["code_that_ran"]["sha256_hexadecimal_of_each_file_by_path"].update({"python/airs_zero_knowledge_privacy_recipes/no_such_file.py": "00" * 32}), "is not in the tree"),
    ("step one has a different number of times and signatures", lambda record: record["step_one_sealing"].update({"seconds_per_signature": [1.0]}), "different number of signatures and of times"),
    ("step one has no process identifier", lambda record: record["step_one_sealing"].update({"process_identifier": 0}), "no process identifier"),
    ("step two has no duration", lambda record: record["step_two_opening"].update({"seconds_for_the_whole_step": 0}), "no duration"),
    ("a time of the record is not a time", lambda record: record["step_one_sealing"].update({"process_started_at_utc": "yesterday"}), "not a UTC time text"),
    # the member sets of every level of the record, the kinds of the values, and the strict reading
    ("the identity of the record is not an object", lambda record: record.update({"identity": "not an object"}), "is not an object"),
    ("a member is added to the identity of the record", lambda record: record["identity"].update({"extra": 1}), "identity of the record has other members"),
    ("a member is added to the key machine of the record", lambda record: record["key_machine"].update({"extra": 1}), "key machine of the record has other members"),
    ("a member is added to the helper version report", lambda record: record["key_machine"]["helper_version_report"].update({"extra": 1}), "helper version report of the record has other members"),
    ("a member is added to step one", lambda record: record["step_one_sealing"].update({"extra": 1}), "step_one_sealing has other members"),
    ("a member is added to step two", lambda record: record["step_two_opening"].update({"extra": 1}), "step_two_opening has other members"),
    ("the chain that holds the identity key is not in the record", lambda record: record["identity"].update({"name_of_the_certificate_chain_whose_leaf_is_the_key": "no-such-chain"}), "is not in the record"),
    ("the chain is not certificates", lambda record: record["identity"]["certificate_chain_pem_texts_by_name"].update({record["identity"]["name_of_the_certificate_chain_whose_leaf_is_the_key"]: "not a certificate"}), "not PEM text of certificates"),
    ("the sealed file text is not text", lambda record: record.update({"sealed_file_text": 5}), "sealed file text is not text"),
    ("a number of the record is NaN", lambda record: record["step_one_sealing"].update({"seconds_for_the_whole_step": float("nan")}), "not strict JSON"),
  ]


def put_an_rsa_3072_leaf_certificate_into_the_record(record: Dict[str, Any]) -> None:
  """A chain whose leaf has the identity URN as its common name (so that the checks before the key type pass) but an RSA-3072 key; its hash is recorded as the record would record it."""
  leaf_private_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
  chain_text = helpers.make_a_certificate_chain_text_with_a_leaf_for_a_public_key(leaf_private_key.public_key(), helpers.make_a_test_rsa_2048_private_key(), leaf_common_name=record["identity"]["agent_identity_urn"])
  record["identity"]["certificate_chain_pem_texts_by_name"][record["identity"]["name_of_the_certificate_chain_whose_leaf_is_the_key"]] = chain_text
  leaf_certificate = helpers.x509.load_pem_x509_certificates(chain_text.encode("ascii"))[0]
  record["identity"]["sha256_hexadecimal_of_the_leaf_certificate_in_der_form"] = hashlib.sha256(leaf_certificate.public_bytes(serialization.Encoding.DER)).hexdigest()


def put_a_helper_file_hash_that_is_not_a_hash_into_the_record(record: Dict[str, Any]) -> None:
  """Both the hash that the helper report holds and the one that the run pinned are changed to the same text, so that only the form of the hash is wrong."""
  record["key_machine"]["helper_version_report"]["sha256_hexadecimal_of_the_helper_file"] = "not-a-hash"
  record["pinned_helper_sha256_hexadecimal"] = "not-a-hash"


def read_the_recorded_signature_and_the_sealed_document(record: Dict[str, Any]) -> Tuple[bytes, Dict[str, Any]]:
  return base64.b64decode(record["step_two_opening"]["signatures_base64"][0]), json.loads(record["sealed_file_text"])


def write_the_sealed_value_into_the_record(record: Dict[str, Any]) -> None:
  signature_octets, sealed_document = read_the_recorded_signature_and_the_sealed_document(record)
  plaintext_octets = helpers.open_a_sealed_document_with_a_signature_or_raise(signature_octets, sealed_document, record["list_name"])
  record["key_machine"]["machine"]["note"] = plaintext_octets.hex()


def write_the_sealing_key_into_the_record(record: Dict[str, Any]) -> None:
  signature_octets, sealed_document = read_the_recorded_signature_and_the_sealed_document(record)
  sealing_key_octets = helpers.derive_the_sealing_key_octets(signature_octets, base64.b64decode(sealed_document["salt_base64"]), record["list_name"])
  record["key_machine"]["machine"]["note"] = base64.b64encode(sealing_key_octets).decode("ascii")


def check_8_the_negative_controls_or_raise(evidence: Dict[str, Any]) -> None:
  world = get_the_world()
  # (a) the scanner finds every written form of planted octets, and finds nothing in a text that does not hold them
  planted_octets = bytes([251, 255, 254, 62, 63, 191, 190]) + bytes(range(7, 32))  # the first octets make the standard and the url-safe base64 texts differ ("+//+" and "-__-")
  # the forms are written out again here, independently of the scanner, so that a form that the scanner forgot or mis-wrote (a reversed form that is not reversed) is a difference
  forms_written_out_by_this_gate = {
    "the raw octets": planted_octets, "the raw octets reversed": bytes(reversed(planted_octets)), "hexadecimal, lower case": planted_octets.hex().encode("ascii"), "hexadecimal, upper case": planted_octets.hex().upper().encode("ascii"),
    "standard base64, padded": base64.b64encode(planted_octets), "standard base64, unpadded": base64.b64encode(planted_octets).rstrip(b"="), "url-safe base64, padded": base64.urlsafe_b64encode(planted_octets),
    "url-safe base64, unpadded": base64.urlsafe_b64encode(planted_octets).rstrip(b"="), "the decimal number (big endian)": str(int.from_bytes(planted_octets, "big")).encode("ascii"),
    "the decimal number (little endian)": str(int.from_bytes(planted_octets, "little")).encode("ascii"), "a JSON list of numbers": json.dumps(list(planted_octets)).encode("ascii"),
    "a JSON list of numbers without spaces": json.dumps(list(planted_octets), separators=(",", ":")).encode("ascii")}
  require(helpers.list_the_written_forms_of_octets(planted_octets) == forms_written_out_by_this_gate, "the scanner's list of written forms differs from the forms that this gate writes out itself")
  require(forms_written_out_by_this_gate["standard base64, padded"] != forms_written_out_by_this_gate["url-safe base64, padded"], "the planted octets do not tell the standard from the url-safe base64")
  for form_name, form_octets in forms_written_out_by_this_gate.items():
    found = helpers.find_the_written_forms_of_octets_in(b"before " + form_octets + b" after", planted_octets)
    require(form_name in found, f"the scanner does not find {form_name}")
  require(helpers.find_the_written_forms_of_octets_in(b"nothing to see here, 12345", planted_octets) == [], "the scanner finds a form in a text that holds none")
  require(find_a_sensitive_form_in_a_text("a text with " + base64.b64encode(bytes(range(256))).decode("ascii")[40:80] + " inside", [("a long item", bytes(range(256)))]) != [], "the window scan does not find a part of a long item")
  # (b) the textbook RSASSA check
  numbers = world.identity_private_key.public_key().public_numbers()
  message = b"a message to sign"
  signature = world.identity_private_key.sign(message, padding.PKCS1v15(), hashes.SHA256())
  other_signature = world.other_private_key.sign(message, padding.PKCS1v15(), hashes.SHA256())
  pss_signature = world.identity_private_key.sign(message, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32), hashes.SHA256())
  require(helpers.verify_an_rsassa_pkcs1_v1_5_sha256_signature_with_the_textbook_algorithm(numbers.n, numbers.e, message, signature), "the textbook check refuses a valid signature")
  for what, bad_signature, bad_message in (("a signature of another key", other_signature, message), ("a PSS signature", pss_signature, message), ("another message", signature, message + b"x"),
                                           ("a signature with a changed octet", signature[:-1] + bytes([signature[-1] ^ 1]), message), ("a truncated signature", signature[:-1], message), ("a longer signature", b"\x00" + signature, message),
                                           ("an empty signature", b"", message)):
    require(not helpers.verify_an_rsassa_pkcs1_v1_5_sha256_signature_with_the_textbook_algorithm(numbers.n, numbers.e, bad_message, bad_signature), f"the textbook check accepts {what}")
  # signatures that are a CORRECT private key operation over a WRONG padding block: only a check of the whole block (RFC 8017 section 9.2) refuses them, and a check of the digest alone does not
  private_exponent = world.identity_private_key.private_numbers().d
  digest_info_octets = helpers.DIGEST_INFO_PREFIX_OF_SHA256 + hashlib.sha256(message).digest()
  good_block_octets = b"\x00\x01" + b"\xff" * (256 - len(digest_info_octets) - 3) + b"\x00" + digest_info_octets

  def sign_a_padding_block_with_the_private_key_operation(block_octets: bytes) -> bytes:
    return pow(int.from_bytes(block_octets, "big"), private_exponent, numbers.n).to_bytes(256, "big")

  require(sign_a_padding_block_with_the_private_key_operation(good_block_octets) == signature, "the private key operation over the good block is not the PKCS#1 v1.5 signature of the cryptography package")
  for what, bad_block_octets in (("a block with one padding octet changed", good_block_octets[:5] + b"\xfe" + good_block_octets[6:]), ("a block of type 2 instead of type 1", b"\x00\x02" + good_block_octets[2:]),
                                 ("a block that does not start with a zero octet", b"\x01\x01" + good_block_octets[2:]), ("a block whose separator octet is not zero", good_block_octets[:-len(digest_info_octets) - 1] + b"\xff" + digest_info_octets),
                                 ("a block with another digest", good_block_octets[:-1] + bytes([good_block_octets[-1] ^ 1]))):
    require(not helpers.verify_an_rsassa_pkcs1_v1_5_sha256_signature_with_the_textbook_algorithm(numbers.n, numbers.e, message, sign_a_padding_block_with_the_private_key_operation(bad_block_octets)), f"the textbook check accepts {what}")
  # a signature plus the modulus is the same number modulo n but not a signature representative in the range 0 <= s < n (RFC 8017 section 8.2.2 step 1): it must be refused. It needs a signature s with s + n < 2^2048,
  # which a random key and a few thousand messages give (the chance for one message is (2^2048 - n) / n)
  for attempt_number in range(5000):
    message_for_the_range_control = b"a message for the range control " + attempt_number.to_bytes(4, "big")
    signature_for_the_range_control = world.identity_private_key.sign(message_for_the_range_control, padding.PKCS1v15(), hashes.SHA256())
    signature_plus_the_modulus = int.from_bytes(signature_for_the_range_control, "big") + numbers.n
    if signature_plus_the_modulus < (1 << 2048):
      require(helpers.verify_an_rsassa_pkcs1_v1_5_sha256_signature_with_the_textbook_algorithm(numbers.n, numbers.e, message_for_the_range_control, signature_for_the_range_control), "the textbook check refuses a valid signature of the range control")
      require(not helpers.verify_an_rsassa_pkcs1_v1_5_sha256_signature_with_the_textbook_algorithm(numbers.n, numbers.e, message_for_the_range_control, signature_plus_the_modulus.to_bytes(256, "big")),
              "the textbook check accepts a signature plus the modulus (a number that is not below the modulus)")
      break
  else:
    raise AssertionError("no signature s with s + n < 2^2048 was found in 5000 messages: the range control could not be made")
  # (c) the gate's own opening refuses damage
  vault_directory = make_a_new_directory("negative_controls", "vault")
  made = run_a_batch_of_cases("python", [make_a_case("negative-controls-base", vault_directory, helpers.describe_the_rsa_identity(world.identity_private_key), make_the_stand_in_signer_of_a_case("python", "negative-controls-base"),
                                                      make_the_operations_that_open_or_create_the_secrets_of_lists(["negative-list"]))])[0]
  require(all(outcome["ok"] for outcome in made), "the base vault of the negative controls could not be made")
  document = helpers.read_the_sealed_document_of_a_list(vault_directory, "negative-list")
  helpers.open_a_sealed_document_with_a_private_key_or_raise(world.identity_private_key, document, "negative-list")
  damaged_openings = (
    ("another list", lambda: helpers.open_a_sealed_document_with_a_private_key_or_raise(world.identity_private_key, document, "another-list")),
    ("another key", lambda: helpers.open_a_sealed_document_with_a_private_key_or_raise(world.other_private_key, document, "negative-list")),
    ("a changed salt", lambda: helpers.open_a_sealed_document_with_a_private_key_or_raise(world.identity_private_key, with_one_octet_of_a_member_changed(document, "salt_base64", 3), "negative-list")),
    ("a changed ciphertext", lambda: helpers.open_a_sealed_document_with_a_private_key_or_raise(world.identity_private_key, with_one_octet_of_a_member_changed(document, "ciphertext_and_tag_base64", 5), "negative-list")),
    ("a changed nonce", lambda: helpers.open_a_sealed_document_with_a_private_key_or_raise(world.identity_private_key, with_one_octet_of_a_member_changed(document, "nonce_base64", 1), "negative-list")))
  for what, attempt in damaged_openings:
    opened = True
    try:
      attempt()
    except Exception:  # noqa: BLE001
      opened = False
    require(not opened, f"the gate's own opening accepts {what}")
  # (d) planted damage to the real record is refused, each for its own reason
  require(PATH_OF_THE_RECORD.is_file(), "the record of the real TPM does not exist (check 7 says how it is made)")
  record_text = PATH_OF_THE_RECORD.read_text(encoding="utf-8")
  require(PATH_OF_THE_LEVEL_B_RECORD.is_file(), "the C6.9 record of the same TPM does not exist (check 7 says what it is for)")
  level_b_text = PATH_OF_THE_LEVEL_B_RECORD.read_text(encoding="utf-8")
  helpers.check_a_sealing_record_or_raise(record_text, PROJECT_ROOT, "tpm", level_b_text)
  rows: List[Dict[str, str]] = []
  for name, damage, expected_text in make_the_damages_of_the_record():
    damaged_record = json.loads(record_text)
    damage(damaged_record)
    refused_for = None
    try:
      helpers.check_a_sealing_record_or_raise(json.dumps(damaged_record), PROJECT_ROOT, "tpm", level_b_text)
    except helpers.SealingRecordRefused as refusal:
      refused_for = str(refusal)
    require(refused_for is not None, f"the damage `{name}` was not refused by the record check")
    require(expected_text in refused_for, f"the damage `{name}` was refused for another reason than expected ({expected_text!r}): {refused_for}")
    rows.append({"damage": name, "refused_for": refused_for})
  # the comparison with the C6.9 record of the same TPM is refused when that record names another identity or another leaf certificate (the sealing record itself stays as it is)
  level_b_record = json.loads(level_b_text)
  for name, damage_of_the_level_b_record in (
      ("the C6.9 record names another identity URN", lambda level_b: level_b["identity"].update({"agent_identity_urn": "urn:aid:global:id-aaaaa-bbbbb-ccccc-ddddd"})),
      ("the C6.9 record names another leaf certificate", lambda level_b: level_b["identity"].update({"sha256_hexadecimal_of_the_leaf_certificate_in_der_form": "00" * 32}))):
    damaged_level_b_record = copy.deepcopy(level_b_record)
    damage_of_the_level_b_record(damaged_level_b_record)
    refused_for = None
    try:
      helpers.check_a_sealing_record_or_raise(record_text, PROJECT_ROOT, "tpm", json.dumps(damaged_level_b_record))
    except helpers.SealingRecordRefused as refusal:
      refused_for = str(refusal)
    require(refused_for is not None and "names another identity or another leaf certificate" in refused_for, f"the damage `{name}` was not refused as another identity: {refused_for}")
    rows.append({"damage": name, "refused_for": refused_for})
  duplicate_member_text = record_text.replace('"record_format"', '"record_format": "x", "record_format"', 1)
  duplicate_refused = False
  try:
    helpers.check_a_sealing_record_or_raise(duplicate_member_text, PROJECT_ROOT, "tpm", level_b_text)
  except helpers.SealingRecordRefused as refusal:
    duplicate_refused = "strict JSON" in str(refusal)
  require(duplicate_refused, "a record with a duplicate member name was not refused as not strict JSON")
  require(any(refusal_row["damage"] for refusal_row in rows), "no damage was tried")
  evidence["negative_controls"] = {"damages_of_the_record_refused": rows}


# ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- the checks

def make_a_check(number: int, title: str, check_function: Callable[[Dict[str, Any]], None]) -> Callable[[Dict[str, Any]], None]:
  def run_one_check(evidence: Dict[str, Any]) -> None:
    print(f"[{number}/{NUMBER_OF_CHECKS}] {title}")
    started_at = time.monotonic()
    check_function(evidence)
    seconds = round(time.monotonic() - started_at, 1)
    get_the_world().seconds_by_check[f"check_{number}"] = seconds
    print(f"      PASS ({seconds} s)")
  run_one_check.__name__ = f"run_check_{number}"
  return run_one_check


NUMBER_OF_CHECKS = 8
CHECKS = [
  ("structure", make_a_check(1, "STRUCTURE: no process, network or file at import or in the backend; the signer is asked in one place, only with the sealing message; constants equal the typed text; names in both indexes", check_1_the_structure_the_constants_the_names_and_the_import_or_raise)),
  ("honest round trip", make_a_check(2, "THE HONEST ROUND TRIP: seal in one process, open in a new one, the gate's own opening, both languages across each other, the SDK route and the helper route", check_2_the_honest_round_trip_in_both_languages_or_raise)),
  ("every refusal", make_a_check(3, "EVERY REFUSAL WITH ITS OWN REASON: the file, the signer, the helper route, the identity; a refusal writes nothing and changes nothing", check_3_every_refusal_with_its_own_reason_or_raise)),
  ("the signer is asked only for the sealing message", make_a_check(4, "THE SIGNER IS ASKED ONLY FOR THE SEALING MESSAGE: the label, the list and the salt; the purpose guard of the SDK; a Level B signature opens nothing", check_4_the_signer_is_asked_only_for_the_sealing_message_or_raise)),
  ("the vault", make_a_check(5, "THE VAULT OVER THIS BACKEND: 200 lists, restarts, other vaults, both languages, a race, permissions, no secret in the files", check_5_the_vault_over_this_backend_or_raise)),
  ("no secret in any text", make_a_check(6, "NO SECRET, SIGNATURE OR KEY IN ANY ERROR TEXT: markers, written forms, standard errors", check_6_no_secret_in_any_error_text_or_raise)),
  ("the record of the real TPM", make_a_check(7, "THE RECORD OF THE REAL TPM, offline, and the library of both languages opens the real sealed file", check_7_the_record_of_the_real_tpm_or_raise)),
  ("negative controls", make_a_check(8, "NEGATIVE CONTROLS: the gate's own tools refuse what they must; planted damage to the real record is refused for its own reason", check_8_the_negative_controls_or_raise))]
if len(CHECKS) != NUMBER_OF_CHECKS:
  raise AssertionError("NUMBER_OF_CHECKS must be the number of checks in CHECKS")


def main() -> None:
  started_at = time.monotonic()
  print("=== Phase 8 gate C8.8: THE AGENT'S SECRET IS SEALED TO THE KEY THAT SIGNS ITS 1ID IDENTITY ===")
  evidence: Dict[str, Any] = {"written_by_gate": Path(__file__).name, "python": sys.version.split()[0], "node": subprocess.run(["node", "--version"], capture_output=True, text=True).stdout.strip()}
  for _description, check in CHECKS:
    check(evidence)
  world = get_the_world()
  evidence["cases_run_by_language"] = world.numbers_of_cases_run_by_language
  evidence["reasons_seen_with_their_counts"] = dict(sorted(world.reasons_seen.items()))
  evidence["seconds_by_check"] = world.seconds_by_check
  evidence["gate_seconds"] = round(time.monotonic() - started_at, 1)
  toolchain.write_evidence_json("phase_c8_8_sealing_to_the_identity_key", evidence)
  print()
  print(f"=== ALL PHASE 8 SEALING (C8.8) CHECKS PASS === ({evidence['gate_seconds']} s)")


if __name__ == "__main__":
  main()
