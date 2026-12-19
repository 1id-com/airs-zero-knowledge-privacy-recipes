"""The Python half of the driver of gate C8.8 (the agent's secret sealed to the key that signs the 1id identity): reads ONE JSON object from standard input, `{"cases": [...]}`, runs each case against the library in
THIS process (so a gate that wants a "new process" starts this program again), and writes ONE JSON object to standard output, `{"outcomes": [[...], ...]}`, one list of outcomes per case. The JavaScript half
(tools/node_driver_of_the_one_id_identity_sealing_backend_for_gate_c8_8.mjs) reads and writes the same JSON, so that the gate can give both languages the same cases and compare what they answer.

A CASE is {"name", "vault_directory", "identity", "signer", "backend", "environment", "operations"}:
  identity   {"kind": "rsa", "modulus_hex"} or {"kind": "p256", "x_hex", "y_hex"}: the public key that the backend seals to (not used by a `factory` backend, which reads it from a credentials directory);
  signer     what the message signer of the backend does (a stand-in for the device; every field is optional):
             "private_key_pem" (the key that signs), "padding" ("pkcs1_v1_5" by default, "pss" for a randomised RSA signer, "ecdsa" for an EC key: random every time), "reported_scheme" (the short name that the
             signer reports, or null), "second_answer_is" ("a_flipped_bit": from the second call on the signature has its last bit flipped), "signs_this_message_instead_hexadecimal" (the signer signs that message
             and not the one it was asked: a signature made for another purpose), "raises_with_text", "returns" ("a_plain_object": something that is not a message signature), "refuses_with_reason_code"
             (raises OneIdIdentitySignerRefused), "replays_this_signature_base64" with "only_for_this_message_hexadecimal" (answers with that recorded signature for that one message, and
             raises for any other: a stand-in for a device that is not here), "log_path" (every message that it is asked to sign is appended there in hexadecimal, one per line, BEFORE it answers),
             or {"kind": "helper_route", "helper_binary_path", "signing_device_type", "timeout_seconds", "expected_helper_sha256_hexadecimal"}: the library's own helper route (a program that is started);
  backend    {"kind": "direct"} (the default: OneIdIdentitySignatureSealingBackend(signer, the identity's key)) or {"kind": "factory", "route_name", "credentials_directory", "helper_binary_path",
             "signing_device_type", "piv_serial_number", "name_of_the_chain_to_use", "timeout_seconds", "expected_helper_sha256_hexadecimal"}: the one-call function that reads the identity of a credentials directory
             (an option that the case leaves out or null is not passed on);
  environment  environment variables set while the case runs (the `oneid` SDK reads XDG_CONFIG_HOME);
  operations   a list of {"op": "secret_digest", "list"} (opens or creates the secret of the list in a vault and answers the SHA-256 of a label and the secret's 32 octets: the secret itself is never printed),
             {"op": "list_names"}, {"op": "seal", "list", "secret_hexadecimal"} (the backend alone: answers the members that it would write), {"op": "unseal", "list", "members"} (the backend alone: answers the
             digest of the secret that it opened).
An OUTCOME is {"ok": true, "value": ...} or {"ok": false, "error_class", "reason_code", "message"}; the first outcome of a case is the making of the backend.
This program never prints a secret, a signature or a key. It is a test tool: nothing in the library depends on it.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "python"))

from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec, padding  # noqa: E402

import airs_zero_knowledge_privacy_recipes as library  # noqa: E402
from airs_zero_knowledge_privacy_recipes.agent import one_id_identity_message_signers as signers_module  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core import hardware_key_arithmetic_for_level_b as hardware_module  # noqa: E402

TEXT_THAT_STARTS_THE_DIGEST_OF_A_SECRET = b"gate-c8-8-secret-digest"


def describe_a_problem(problem: BaseException) -> Dict[str, Any]:
  return {"ok": False, "error_class": type(problem).__name__, "reason_code": getattr(problem, "reason_code", None), "message": str(problem)}


def build_the_identity_key(identity: Dict[str, Any]) -> Any:
  if identity["kind"] == "rsa":
    return hardware_module.make_an_rsa_2048_hardware_public_key_or_refuse(int(identity["modulus_hex"], 16))
  return hardware_module.make_a_p256_hardware_public_key_or_refuse(int(identity["x_hex"], 16), int(identity["y_hex"], 16))


def sign_with_a_stand_in_key(private_key: Any, padding_name: str, message_octets: bytes) -> bytes:
  if padding_name == "ecdsa":
    return private_key.sign(message_octets, ec.ECDSA(hashes.SHA256()))
  if padding_name == "pss":
    return private_key.sign(message_octets, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32), hashes.SHA256())
  return private_key.sign(message_octets, padding.PKCS1v15(), hashes.SHA256())


def build_the_signer(signer_specification: Dict[str, Any]) -> Any:
  if signer_specification.get("kind") == "helper_route":
    options: Dict[str, Any] = {}
    if signer_specification.get("timeout_seconds") is not None:
      options["timeout_seconds"] = signer_specification["timeout_seconds"]
    return signers_module.make_a_message_signer_that_starts_the_one_id_helper_binary(
      signer_specification["helper_binary_path"], signer_specification.get("signing_device_type") or "tpm", None,
      expected_helper_sha256_hexadecimal=signer_specification.get("expected_helper_sha256_hexadecimal"), **options)
  private_key = serialization.load_pem_private_key(signer_specification["private_key_pem"].encode("ascii"), password=None) if signer_specification.get("private_key_pem") else None
  padding_name = signer_specification.get("padding") or "pkcs1_v1_5"
  number_of_asks = [0]

  def the_signer_of_this_case(message_octets: bytes) -> Any:
    number_of_asks[0] += 1
    if signer_specification.get("log_path"):
      with open(signer_specification["log_path"], "a", encoding="ascii") as log_file:
        log_file.write(bytes(message_octets).hex() + "\n")
    if signer_specification.get("refuses_with_reason_code"):
      raise signers_module.OneIdIdentitySignerRefused(signer_specification["refuses_with_reason_code"], "the stand-in signer was told to refuse")
    if signer_specification.get("raises_with_text"):
      raise RuntimeError(signer_specification["raises_with_text"])
    if signer_specification.get("returns") == "a_plain_object":
      return {"signature_octets": b"\x01" * 256}
    if signer_specification.get("replays_this_signature_base64"):
      # A stand-in for a device that is not here: it answers with a RECORDED signature, and only for the one message that the signature was made for.
      if bytes(message_octets) != bytes.fromhex(signer_specification["only_for_this_message_hexadecimal"]):
        raise RuntimeError("the replaying signer was asked for another message than the recorded one")
      return signers_module.MessageSignatureOfTheOneIdIdentityKey(base64.b64decode(signer_specification["replays_this_signature_base64"]), None, None, "replay_of_a_recorded_answer", "tpm", {})
    message_to_sign = bytes.fromhex(signer_specification["signs_this_message_instead_hexadecimal"]) if signer_specification.get("signs_this_message_instead_hexadecimal") else bytes(message_octets)
    signature_octets = sign_with_a_stand_in_key(private_key, padding_name, message_to_sign)
    if signer_specification.get("second_answer_is") == "a_flipped_bit" and number_of_asks[0] >= 2:
      signature_octets = signature_octets[:-1] + bytes([signature_octets[-1] ^ 1])
    return signers_module.MessageSignatureOfTheOneIdIdentityKey(signature_octets, signer_specification.get("reported_scheme"), None, "stand_in_for_a_device", "tpm", {})
  return the_signer_of_this_case


def build_the_backend(case_definition: Dict[str, Any]) -> Any:
  backend_specification = case_definition.get("backend") or {"kind": "direct"}
  if backend_specification["kind"] == "factory":
    options = {name: backend_specification[name] for name in ("route_name", "credentials_directory", "helper_binary_path", "signing_device_type", "piv_serial_number", "name_of_the_chain_to_use", "timeout_seconds",
                                                              "expected_helper_sha256_hexadecimal")
               if backend_specification.get(name) is not None}
    return library.make_the_vault_sealing_backend_from_the_one_id_identity_of_this_machine(**options)
  return library.OneIdIdentitySignatureSealingBackend(build_the_signer(case_definition.get("signer") or {}), build_the_identity_key(case_definition["identity"]))


def digest_of_a_secret(secret_octets: bytes) -> str:
  return hashlib.sha256(TEXT_THAT_STARTS_THE_DIGEST_OF_A_SECRET + secret_octets).hexdigest()


def run_the_operations(case_definition: Dict[str, Any], backend: Any) -> List[Dict[str, Any]]:
  vault = library.PerListSecretVault(case_definition["vault_directory"], backend)
  outcomes: List[Dict[str, Any]] = []
  for operation in case_definition["operations"]:
    try:
      if operation["op"] == "secret_digest":
        outcomes.append({"ok": True, "value": digest_of_a_secret(vault.get_or_create_secret_scalar_for_list(operation["list"]).to_bytes(32, "big"))})
      elif operation["op"] == "list_names":
        outcomes.append({"ok": True, "value": sorted(vault.list_names_with_a_secret())})
      elif operation["op"] == "seal":
        outcomes.append({"ok": True, "value": backend.seal_secret_octets_for_list(operation["list"], bytes.fromhex(operation["secret_hexadecimal"]))})
      elif operation["op"] == "unseal":
        outcomes.append({"ok": True, "value": digest_of_a_secret(backend.unseal_secret_octets_for_list(operation["list"], operation["members"]))})
      else:
        raise ValueError("unknown operation")
    except Exception as problem:  # noqa: BLE001  (every refusal is an outcome that the gate compares; nothing is hidden)
      outcomes.append(describe_a_problem(problem))
  return outcomes


def run_one_case(case_definition: Dict[str, Any]) -> List[Dict[str, Any]]:
  previous_values: Dict[str, Optional[str]] = {}
  for name, value in (case_definition.get("environment") or {}).items():
    previous_values[name] = os.environ.get(name)
    os.environ[name] = value
  try:
    try:
      backend = build_the_backend(case_definition)
    except Exception as problem:  # noqa: BLE001
      return [describe_a_problem(problem)]
    return [{"ok": True, "value": "the backend was made"}] + run_the_operations(case_definition, backend)
  finally:
    for name, previous_value in previous_values.items():
      if previous_value is None:
        os.environ.pop(name, None)
      else:
        os.environ[name] = previous_value


def main() -> None:
  request = json.loads(sys.stdin.read())
  outcomes = [run_one_case(case_definition) for case_definition in request["cases"]]
  sys.stdout.write(json.dumps({"outcomes": outcomes}))


if __name__ == "__main__":
  main()
