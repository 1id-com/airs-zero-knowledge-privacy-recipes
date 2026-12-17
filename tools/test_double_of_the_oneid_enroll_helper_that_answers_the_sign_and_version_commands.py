"""A TEST DOUBLE of the 1id helper program `oneid-enroll`, for gate C6.9 ONLY. It is NOT the helper and proves nothing about the helper: it answers the two commands that the adapters use, in the JSON
shapes that the SDKs read (oneid/helper.py `_run_binary_command` and `sign_challenge_with_tpm` / `sign_challenge_with_piv`), so that the adapters' command lines, answer readers and refusals can be tried
without a TPM or a YubiKey. The real helper is shown by the record of a real signature on `rog` (evidence/level_b_identity_signer_records/).

Usage (the gate writes a one-line executable wrapper around it, so that an adapter starts a PROGRAM, as it starts the real helper):
  python <this file> --behavior NAME [--private-key-pem-file FILE] [--other-private-key-pem-file FILE] [--log-file FILE] -- <the arguments of the helper command>

Behaviors: sign_with_the_private_key (the signature of the key in the PEM file: RSASSA-PKCS1-v1_5 with SHA-256 for an RSA key, ECDSA with SHA-256 in DER form for an EC key; answers `algorithm` as the
helper does: RSASSA-SHA256 or ECDSA-SHA256), sign_with_the_other_private_key (the same with the second key), sign_with_rsa_pss, answer_with_an_empty_signature, answer_with_a_signature_that_is_not_base64, answer_with_a_signature_that_has_stray_characters_around_valid_base64 (the text "AQEB!!!!AQEB": a reader that throws away the characters outside of the base64 alphabet would read
six octets from it, a strict reader refuses it; added for gate C6.9 so that a reader that is not strict is seen: the text of `answer_with_a_signature_that_is_not_base64` has an incorrect length and is refused by both kinds of reader),
answer_with_a_signature_of_<N>_octets (a "signature" of N octets that all have the value 1, in the form of a successful answer: for the size limit that the adapters set on a signature), answer_with_a_json_list, answer_to_the_version_command_with_a_json_list (a list for `version`; every other behavior answers `version` with the usual report), exit_with_status_1_and_a_json_list, answer_with_octets_that_are_not_utf8 (the octets ff fe fd and a brace), answer_with_the_json_text_in_hexadecimal_<HEX> (any answer text,
given as the hexadecimal digits of its UTF-8 octets, exit status 0: the gate uses it to give the answer readers every kind of member), fail_with_the_json_text_in_hexadecimal_<HEX> (the same with exit
status 1: for error codes that must not be read), answer_with_text_that_is_not_json, exit_with_status_3_and_no_output, print_a_valid_looking_answer_and_then_be_killed_by_a_signal (a complete answer of 64 octets of value 1, then SIGKILL to itself: the
helper "ended" without an exit code; added for gate C6.9 after its mutation calibration), report_error_<CODE> (exit status 1 and {"error": ..., "error_code": CODE}), hang_for_thirty_seconds,
report_an_error_whose_text_and_standard_error_carry_secret_looking_text (exit status 1, error code HSM_ACCESS_ERROR, and the text "PIN 482915 ..." both in the JSON `error` member and on standard error:
the adapters must name the error CODE and never repeat the helper's text; added for gate C6.9 check 7).
Every run appends one JSON line {"arguments": [...]} to the log file, so that a gate can compare the arguments that two callers sent. The helper's own refusal of the reserved Mode 1 label
(SIGNING_PURPOSE_SEPARATION) is imitated for every signing behavior.
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import signal
import sys
import time
from pathlib import Path

RESERVED_MODE_1_LABEL_PREFIX_OF_THE_REAL_HELPER = b"AIRS-Email-Mode1-v1\x00"
EXAMPLE_TPM_HANDLE_TEXT = "0x80FFFFFF"
EXAMPLE_YUBIKEY_SERIAL_NUMBER = 12345678


def write_the_json_answer(answer: object, exit_status: int) -> None:
  sys.stdout.write(json.dumps(answer))
  sys.stdout.flush()
  sys.exit(exit_status)


def read_the_value_of_an_option(helper_arguments: list, option_name: str):
  return helper_arguments[helper_arguments.index(option_name) + 1] if option_name in helper_arguments else None


def sign_the_message_with_the_key_in_the_pem_file(message_octets: bytes, pem_file_path: str, use_pss: bool) -> tuple:
  from cryptography.hazmat.primitives import hashes, serialization
  from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
  private_key = serialization.load_pem_private_key(Path(pem_file_path).read_bytes(), password=None)
  if isinstance(private_key, rsa.RSAPrivateKey):
    if use_pss:
      return private_key.sign(message_octets, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32), hashes.SHA256()), "RSASSA-PSS-SHA256"
    return private_key.sign(message_octets, padding.PKCS1v15(), hashes.SHA256()), "RSASSA-SHA256"
  if isinstance(private_key, ec.EllipticCurvePrivateKey):
    return private_key.sign(message_octets, ec.ECDSA(hashes.SHA256())), "ECDSA-SHA256"
  raise SystemExit("the test double signs with RSA and EC keys only")


def main() -> None:
  parser = argparse.ArgumentParser()
  parser.add_argument("--behavior", required=True)
  parser.add_argument("--private-key-pem-file")
  parser.add_argument("--other-private-key-pem-file")
  parser.add_argument("--log-file")
  parser.add_argument("helper_arguments", nargs="*")
  arguments = parser.parse_args()
  helper_arguments = list(arguments.helper_arguments)
  if arguments.log_file:
    with open(arguments.log_file, "a", encoding="utf-8") as log_file:
      log_file.write(json.dumps({"arguments": helper_arguments}) + "\n")
  behavior = arguments.behavior
  if helper_arguments[:1] == ["version"]:
    if behavior == "answer_to_the_version_command_with_a_json_list":
      write_the_json_answer(["not", "an", "object"], 0)
    write_the_json_answer({"version": "3.0.0-test-double", "commit": "none", "build_date": "none"}, 0)
  if behavior == "hang_for_thirty_seconds":
    time.sleep(30)
    write_the_json_answer({"signature_b64": "AAAA", "algorithm": "RSASSA-SHA256"}, 0)
  if behavior == "report_an_error_whose_text_and_standard_error_carry_secret_looking_text":
    sys.stderr.write("fatal: PIN 482915 was wrong for the key file /home/someone/private_key.pem\n")
    write_the_json_answer({"error": "PIN 482915 was wrong for the key file /home/someone/private_key.pem", "error_code": "HSM_ACCESS_ERROR"}, 1)
  if behavior.startswith("report_error_"):
    error_code = behavior[len("report_error_"):]
    write_the_json_answer({"error": "the test double reports an error", "error_code": error_code}, 1)
  if behavior == "exit_with_status_3_and_no_output":
    sys.exit(3)
  if behavior == "print_a_valid_looking_answer_and_then_be_killed_by_a_signal":
    # A helper that is killed (by the system, by another user) AFTER it printed a complete answer: Python reports the status -9, Node reports no exit code and the signal name. A reader that only looks at
    # whether the exit code is "greater than zero" (or that ignores the status when the output reads well) would believe the answer. Added for gate C6.9 after its mutation calibration (a mutant did exactly that).
    sys.stdout.write(json.dumps({"signature_b64": base64.b64encode(b"\x01" * 64).decode("ascii"), "algorithm": "RSASSA-SHA256"}))
    sys.stdout.flush()
    os.kill(os.getpid(), signal.SIGKILL)
  if behavior == "answer_with_text_that_is_not_json":
    sys.stdout.write("this is not json")
    sys.exit(0)
  if behavior == "answer_with_a_json_list":
    write_the_json_answer(["not", "an", "object"], 0)
  if behavior == "exit_with_status_1_and_a_json_list":
    write_the_json_answer(["not", "an", "object"], 1)
  if behavior == "answer_with_octets_that_are_not_utf8":
    sys.stdout.buffer.write(b"\xff\xfe\xfd{")
    sys.stdout.flush()
    sys.exit(0)
  if behavior.startswith("answer_with_the_json_text_in_hexadecimal_"):
    sys.stdout.write(bytes.fromhex(behavior[len("answer_with_the_json_text_in_hexadecimal_"):]).decode("utf-8"))
    sys.stdout.flush()
    sys.exit(0)
  if behavior.startswith("fail_with_the_json_text_in_hexadecimal_"):
    sys.stdout.write(bytes.fromhex(behavior[len("fail_with_the_json_text_in_hexadecimal_"):]).decode("utf-8"))
    sys.stdout.flush()
    sys.exit(1)
  if helper_arguments[:1] != ["sign"]:
    write_the_json_answer({"error": "the test double knows `sign` and `version` only", "error_code": "UNKNOWN_COMMAND"}, 2)
  nonce_text = read_the_value_of_an_option(helper_arguments, "--nonce")
  if nonce_text is None:
    write_the_json_answer({"error": "--nonce is required", "error_code": "INVALID_ARGUMENTS"}, 2)
  message_octets = base64.b64decode(nonce_text)
  if message_octets.startswith(RESERVED_MODE_1_LABEL_PREFIX_OF_THE_REAL_HELPER):
    write_the_json_answer({"error": "the generic purpose does not sign data that begins with the Mode 1 label", "error_code": "SIGNING_PURPOSE_SEPARATION"}, 1)
  if behavior == "answer_with_an_empty_signature":
    write_the_json_answer({"signature_b64": "", "algorithm": "RSASSA-SHA256"}, 0)
  if behavior == "answer_with_a_signature_that_is_not_base64":
    write_the_json_answer({"signature_b64": "this is !!! not base64", "algorithm": "RSASSA-SHA256"}, 0)
  if behavior == "answer_with_a_signature_that_has_stray_characters_around_valid_base64":
    write_the_json_answer({"signature_b64": "AQEB!!!!AQEB", "algorithm": "RSASSA-SHA256"}, 0)
  if behavior.startswith("answer_with_a_signature_of_") and behavior.endswith("_octets"):
    number_of_octets = int(behavior[len("answer_with_a_signature_of_"):-len("_octets")])
    write_the_json_answer({"signature_b64": base64.b64encode(b"\x01" * number_of_octets).decode("ascii"), "algorithm": "RSASSA-SHA256"}, 0)
  if behavior in ("sign_with_the_private_key", "sign_with_the_other_private_key", "sign_with_rsa_pss"):
    pem_file_path = arguments.other_private_key_pem_file if behavior == "sign_with_the_other_private_key" else arguments.private_key_pem_file
    signature_octets, algorithm_text = sign_the_message_with_the_key_in_the_pem_file(message_octets, pem_file_path, behavior == "sign_with_rsa_pss")
    answer = {"signature_b64": base64.b64encode(signature_octets).decode("ascii"), "algorithm": algorithm_text}
    if read_the_value_of_an_option(helper_arguments, "--type") == "yubikey":
      answer["serial_number"] = EXAMPLE_YUBIKEY_SERIAL_NUMBER
    else:
      answer["ak_handle"] = EXAMPLE_TPM_HANDLE_TEXT
    write_the_json_answer(answer, 0)
  write_the_json_answer({"error": "the test double does not know this behavior", "error_code": "UNKNOWN_BEHAVIOR"}, 2)


if __name__ == "__main__":
  main()
