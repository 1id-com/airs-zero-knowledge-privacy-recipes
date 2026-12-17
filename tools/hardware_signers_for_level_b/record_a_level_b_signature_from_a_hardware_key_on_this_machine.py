"""Records what a hardware key on THIS machine does for Level B: its public key (as a JSON Web Key) and its signature over the digest of a challenge. Run on the machine that holds the key (for gate C6.7: the Windows laptop `rog`).

WHY THE PROVER IS NOT RUN HERE. The proof needs the library, the proving key (1.26 GB) and about 5 GB of memory, and the list that contains the key must be built from the key's public key BEFORE the challenge is known. So the
session has two steps, and the machine that holds the library does everything else:
  step 1 `create_the_tpm_key`: the key is made inside the device; this program prints its public key as a JSON Web Key; the library machine builds the list from it.
  step 2 `sign_with_the_tpm_key`: the library machine has chosen a challenge (a number below the BN254 prime); this program signs the Level B digest of it with the device and prints the signature; with `delete_the_key_afterwards` the key
         is removed from the device. The library machine then makes the proof from the recorded signature (the prover's signer is a function that returns the recorded octets for exactly that digest) and verifies it.
WHAT IS PRINTED. Only public data: the public key, the challenge, the digest and the signature. There is no private key to print (the device never gives it out), and no PIN is read or printed.
THE DIGEST. The signed message is the octets of the text `airs-zkpr-v1/level-b-challenge`, one octet 0x00, then the challenge as 32 octets big-endian; the signature is over the SHA-256 digest of that message (spec/protocol_conventions.json,
`level_b`). This file works the digest out again from those words instead of importing the library, because the library is not on the machine that holds the key; the library machine checks that its own digest equals the one recorded.
This program is meant to be imported by a small driver (the Cursor `python` tool of the `rog` machine passes the two source files through environment variables and calls `main`), or run as `python <this file> <action> ...`.
"""
from __future__ import annotations

import hashlib
import json
import sys
import time
from typing import Any, Dict, List, Optional, Sequence

TEXT_THAT_STARTS_THE_LEVEL_B_SIGNED_MESSAGE = b"airs-zkpr-v1/level-b-challenge"
NAME_OF_THE_DEVICE_KIND_OF_THE_WINDOWS_TPM = "windows_tpm_platform_crypto_provider"
PRIME_OF_THE_BN254_SCALAR_FIELD = 21888242871839275222246405745257275088548364400416034343698204186575808495617


def compute_the_level_b_challenge_digest_octets_of_a_challenge_integer(challenge_integer: int) -> bytes:
  if type(challenge_integer) is not int or challenge_integer < 0 or challenge_integer >= PRIME_OF_THE_BN254_SCALAR_FIELD:
    raise ValueError("a challenge is an integer from 0 to the BN254 prime minus 1")
  return hashlib.sha256(TEXT_THAT_STARTS_THE_LEVEL_B_SIGNED_MESSAGE + b"\x00" + challenge_integer.to_bytes(32, "big")).digest()


def create_the_tpm_key_and_report_its_public_key(windows_key_name: str) -> Dict[str, Any]:
  from windows_tpm_p256_signer_through_cng import P256KeyInsideTheTpmOfThisWindowsMachine
  with P256KeyInsideTheTpmOfThisWindowsMachine.create_a_new_non_exportable_signing_key_in_the_tpm_under_this_name(windows_key_name) as tpm_key:
    return {"device_kind": NAME_OF_THE_DEVICE_KIND_OF_THE_WINDOWS_TPM, "windows_key_name": windows_key_name, "public_json_web_key": tpm_key.read_the_public_key_as_a_json_web_key(),
            "properties_that_windows_reports_about_the_key": tpm_key.read_the_properties_that_windows_reports_about_where_this_key_lives(),
            "created_at_unix_seconds": int(time.time()), "the_key_is_still_in_the_device": True}


def sign_the_digests_of_the_challenges_with_the_tpm_key(windows_key_name: str, challenge_integers: Sequence[int], delete_the_key_afterwards: bool) -> Dict[str, Any]:
  from windows_tpm_p256_signer_through_cng import P256KeyInsideTheTpmOfThisWindowsMachine
  records: List[Dict[str, Any]] = []
  key_was_deleted = False
  tpm_key = P256KeyInsideTheTpmOfThisWindowsMachine.open_an_existing_key_of_the_tpm_by_its_name(windows_key_name)
  try:
    public_json_web_key = tpm_key.read_the_public_key_as_a_json_web_key()
    properties_that_windows_reports_about_the_key = tpm_key.read_the_properties_that_windows_reports_about_where_this_key_lives()
    for challenge_integer in challenge_integers:
      digest_octets = compute_the_level_b_challenge_digest_octets_of_a_challenge_integer(challenge_integer)
      signature_octets = tpm_key.sign_a_32_octet_digest_and_return_the_64_octet_signature_r_then_s(digest_octets)
      records.append({"challenge_decimal": str(challenge_integer), "digest_hexadecimal": digest_octets.hex(), "signature_r_then_s_hexadecimal": signature_octets.hex()})
  finally:
    if delete_the_key_afterwards:
      tpm_key.delete_this_key_from_the_tpm_and_free_its_handles()
      key_was_deleted = True
    else:
      tpm_key.free_the_handles_and_keep_the_key_in_the_tpm()
  return {"device_kind": NAME_OF_THE_DEVICE_KIND_OF_THE_WINDOWS_TPM, "windows_key_name": windows_key_name, "public_json_web_key": public_json_web_key,
          "properties_that_windows_reports_about_the_key": properties_that_windows_reports_about_the_key,
          "signed_at_unix_seconds": int(time.time()), "records": records, "the_key_was_deleted_from_the_device_afterwards": key_was_deleted}


def delete_the_tpm_key_by_name(windows_key_name: str) -> Dict[str, Any]:
  from windows_tpm_p256_signer_through_cng import P256KeyInsideTheTpmOfThisWindowsMachine
  P256KeyInsideTheTpmOfThisWindowsMachine.open_an_existing_key_of_the_tpm_by_its_name(windows_key_name).delete_this_key_from_the_tpm_and_free_its_handles()
  return {"device_kind": NAME_OF_THE_DEVICE_KIND_OF_THE_WINDOWS_TPM, "windows_key_name": windows_key_name, "the_key_was_deleted_from_the_device": True}


def main(arguments: Sequence[str]) -> Dict[str, Any]:
  """arguments: ['create_the_tpm_key', name] | ['sign_with_the_tpm_key', name, 'keep'|'delete', challenge, ...] | ['delete_the_tpm_key', name]; returns the report (also printed as JSON)."""
  if len(arguments) < 2:
    raise SystemExit("usage: <action> <windows key name> ...")
  action_name, windows_key_name = arguments[0], arguments[1]
  if action_name == "create_the_tpm_key":
    report = create_the_tpm_key_and_report_its_public_key(windows_key_name)
  elif action_name == "sign_with_the_tpm_key":
    if len(arguments) < 4 or arguments[2] not in ("keep", "delete"):
      raise SystemExit("usage: sign_with_the_tpm_key <windows key name> keep|delete <challenge decimal> [<challenge decimal> ...]")
    report = sign_the_digests_of_the_challenges_with_the_tpm_key(windows_key_name, [int(text, 10) for text in arguments[3:]], arguments[2] == "delete")
  elif action_name == "delete_the_tpm_key":
    report = delete_the_tpm_key_by_name(windows_key_name)
  else:
    raise SystemExit(f"unknown action {action_name!r}")
  print(json.dumps(report, indent=2, sort_keys=True))
  return report


if __name__ == "__main__":
  main(sys.argv[1:])
