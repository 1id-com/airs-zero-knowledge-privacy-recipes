"""The planted defects of gate C8.8 (the agent's secret sealed to the key that signs its 1id identity; DECISIONS F63): plain data, used by tools/mutation_checks_of_the_phase_8_gates.py.

Each definition is (name, what real defect it stands for, file relative to the project root, the exact old text that appears once in that file, the new text, the set of checks of gate C8.8 in which the gate must
FAIL FIRST) and, for a defect that is two coordinated changes, a seventh member: a tuple of further (old text, new text) pairs for the same file. The checks of the gate are: 1 structure, 2 the honest round
trip, 3 every refusal, 4 the signer is asked only for the sealing message, 5 the vault, 6 no secret in any error text, 7 the record of the real TPM, 8 the negative controls.

THREE ENTRIES (see tools/mutation_checks_of_the_phase_8_gates.py):
  c8_8_python      the defects planted in the Python backend (checks 1-6 run: check 7 binds the record to the hashes of the files that ran, so every defect in a Python library file would be found there)
  c8_8_javascript  the defects planted in the JavaScript backend and in the synchronous helper signer that the JavaScript backend takes (checks 1-6)
  c8_8_oracle_and_record  the defects planted in the gate's own side (tools/phase8_sealing_gate_helpers.py: its own sealing, its textbook RSASSA check, its scanner, the checker of the real record), all 8 checks

HOW THE EXPECTED CHECK WAS CHOSEN. For a defect of a constant, an import, a kept attribute or the call of the signer, the structure check (1) is the one that must see it; for the sealing message, the key derivation, the
associated data and the secret itself, the honest round trip (2) opens the sealed file with the gate's OWN opening; for a refusal that the backend no longer makes it is check 3; for a salt or a nonce that
repeats it is check 5. The first run of each entry showed whether the gate agrees; a defect that was found by an EARLIER check than expected, or by none, was examined and never relabelled blindly (the
notes in tools/mutation_checks_of_the_phase_8_gates.py and DECISIONS F63 say what each such case was).
"""
from __future__ import annotations

from typing import List, Tuple

PYTHON_BACKEND_FILE = "python/airs_zero_knowledge_privacy_recipes/agent/one_id_identity_signature_sealing_backend.py"
JAVASCRIPT_BACKEND_FILE = "javascript/src/agent/one_id_identity_signature_sealing_backend.mjs"
JAVASCRIPT_MESSAGE_SIGNERS_FILE = "javascript/src/agent/one_id_identity_message_signers.mjs"
GATE_HELPERS_FILE = "tools/phase8_sealing_gate_helpers.py"

NUMBER_OF_CHECKS_RUN_AGAINST_A_COPY_WITH_A_DEFECT_IN_A_BACKEND = 6
NUMBER_OF_CHECKS_RUN_AGAINST_A_COPY_WITH_A_DEFECT_IN_THE_GATES_OWN_SIDE = 8


# ============================================================================================================================================ helpers that build the new texts

def split_the_indentation_off_a_line(line_with_line_feed: str) -> Tuple[str, str]:
  stripped_line = line_with_line_feed.lstrip(" ")
  return line_with_line_feed[:len(line_with_line_feed) - len(stripped_line)], stripped_line


def make_a_python_condition_line_that_is_never_true(old_line_with_line_feed: str, comment: str) -> str:
  """`if <condition>:` (or `elif`) becomes `if False:` (`elif False:`); the block under it stays and never runs."""
  indentation, stripped_line = split_the_indentation_off_a_line(old_line_with_line_feed)
  keyword = "elif" if stripped_line.startswith("elif ") else "if"
  return f"{indentation}{keyword} False:  # MUTATION: {comment}\n"


def make_a_javascript_condition_line_that_is_never_true(old_line_with_line_feed: str, comment: str) -> str:
  """`if (<condition>) ...` becomes `if (false) ...` with the text after the condition unchanged."""
  indentation, stripped_line = split_the_indentation_off_a_line(old_line_with_line_feed)
  if not stripped_line.startswith("if ("):
    raise SystemExit(f"not a line that starts with `if (`: {old_line_with_line_feed!r}")
  depth_of_open_parentheses = 0
  for position, character in enumerate(stripped_line):
    if character == "(":
      depth_of_open_parentheses += 1
    elif character == ")":
      depth_of_open_parentheses -= 1
      if depth_of_open_parentheses == 0:
        return f"{indentation}if (false){stripped_line[position + 1:].rstrip(chr(10))}  // MUTATION: {comment}\n"
  raise SystemExit(f"the parentheses of this condition do not close: {old_line_with_line_feed!r}")


def make_a_line_with_one_part_changed(old_line_with_line_feed: str, old_part: str, new_part: str, comment_marker: str, comment: str) -> str:
  if old_line_with_line_feed.count(old_part) != 1:
    raise SystemExit(f"the part {old_part!r} does not appear exactly once in the line {old_line_with_line_feed!r}")
  return old_line_with_line_feed.rstrip("\n").replace(old_part, new_part, 1) + f"  {comment_marker} MUTATION: {comment}\n"


def make_a_python_line_with_one_part_changed(old_line_with_line_feed: str, old_part: str, new_part: str, comment: str) -> str:
  return make_a_line_with_one_part_changed(old_line_with_line_feed, old_part, new_part, "#", comment)


def make_a_javascript_line_with_one_part_changed(old_line_with_line_feed: str, old_part: str, new_part: str, comment: str) -> str:
  return make_a_line_with_one_part_changed(old_line_with_line_feed, old_part, new_part, "//", comment)


def make_a_record_check_line_that_always_passes(old_line_with_line_feed: str, comment: str) -> str:
  """`refuse_a_sealing_record_unless(<condition>, ...` becomes `refuse_a_sealing_record_unless(True or <condition>, ...`: the check can no longer refuse (the condition may go on in the next lines of the call)."""
  call_start = "refuse_a_sealing_record_unless("
  if old_line_with_line_feed.count(call_start) != 1:
    raise SystemExit(f"the line does not hold exactly one `{call_start}`: {old_line_with_line_feed!r}")
  return old_line_with_line_feed.rstrip("\n").replace(call_start, call_start + "True or ", 1) + f"  # MUTATION: {comment}\n"


# ============================================================================================================================================ the exact old lines: Python backend

PY_LABEL_LINE = 'SEALING_MESSAGE_LABEL_OCTETS_FOLLOWED_BY_ONE_ZERO_OCTET: bytes = _BACKEND_SPECIFICATION["sealing_message_label_text"].encode("utf-8") + b"\\x00"\n'
PY_SALT_SIZE_LINE = 'SALT_OCTETS: int = int(_BACKEND_SPECIFICATION["salt_octets"])\n'
PY_IDENTIFIER_LINE = 'ONE_ID_IDENTITY_SIGNATURE_BACKEND_IDENTIFIER: str = _BACKEND_SPECIFICATION["identifier"]\n'
PY_SCHEME_LINE = 'NAME_OF_THE_SIGNATURE_SCHEME_THAT_SEALS = "RS256"\n'
PY_MEMBERS_LINE = 'NAMES_OF_THE_MEMBERS_THAT_THIS_BACKEND_WRITES = ("ciphertext_and_tag_base64", "identity_public_key_sha256_hexadecimal", "nonce_base64", "salt_base64")\n'
PY_PATTERN_LINE = '_PATTERN_OF_A_SHA256_HEXADECIMAL_TEXT = re.compile(r"[0-9a-f]{64}\\Z")\n'
PY_DER_ALGORITHM_LINE = '_DER_OCTETS_OF_THE_ALGORITHM_IDENTIFIER_OF_RSA_ENCRYPTION = bytes.fromhex("300d06092a864886f70d0101010500")\n'
PY_DER_SIGN_LINE = "  if octets[0] & 0x80:\n"
PY_DER_SEQUENCE_LINE = "  rsa_public_key_octets = _encode_one_der_element(0x30, _encode_a_non_negative_integer_as_a_der_integer(modulus) + _encode_a_non_negative_integer_as_a_der_integer(public_exponent))\n"
PY_DER_BIT_STRING_LINE = '  return _encode_one_der_element(0x30, _DER_OCTETS_OF_THE_ALGORITHM_IDENTIFIER_OF_RSA_ENCRYPTION + _encode_one_der_element(0x03, b"\\x00" + rsa_public_key_octets))\n'
PY_KEY_HASH_LINE = "  return hashlib.sha256(encode_an_rsa_public_key_as_der_subject_public_key_info(identity_public_key.rsa_modulus, RSA_PUBLIC_EXPONENT)).hexdigest()\n"
PY_SEALING_MESSAGE_LINE = '  return SEALING_MESSAGE_LABEL_OCTETS_FOLLOWED_BY_ONE_ZERO_OCTET + require_valid_list_name(list_name).encode("utf-8") + b"\\x00" + salt_octets\n'
PY_HKDF_LINE = "  return HKDF(algorithm=hashes.SHA256(), length=_SEALING_KEY_OCTETS, salt=salt_octets, info=associated_data).derive(signature_octets)\n"
PY_ENCRYPT_LINE = "    ciphertext_and_tag_octets = AESGCM(sealing_key_octets).encrypt(nonce_octets, bytes(secret_octets), associated_data)\n"
PY_DECRYPT_LINE = "      return AESGCM(sealing_key_octets).decrypt(nonce_octets, ciphertext_and_tag_octets, associated_data)\n"
PY_NONCE_LINE = "    nonce_octets = os.urandom(_NONCE_OCTETS)\n"
PY_SALT_LINE = "    salt_octets = os.urandom(SALT_OCTETS)\n"
PY_SECOND_ASK_LINE = "    second_answer = self._ask_the_message_signer_to_sign_the_sealing_message(sealing_message_octets)\n"
PY_COMPARE_ANSWERS_LINE = "    if first_answer.signature_octets != second_answer.signature_octets:\n"
PY_VERIFY_LINE = "    if not verify_a_hardware_signature_over_the_challenge_digest(self._identity_public_key, hashlib.sha256(sealing_message_octets).digest(), message_signature.signature_octets):\n"
PY_SCHEME_COMPARE_LINE = "    if reported_scheme_short_name is not None and reported_scheme_short_name != NAME_OF_THE_SIGNATURE_SCHEME_THAT_SEALS:\n"
PY_KEY_HASH_COMPARE_LINE = "    if recorded_key_hash != self._identity_public_key_sha256_hexadecimal:\n"
PY_MEMBERS_COMPARE_LINE = "    if tuple(sorted(backend_members.keys())) != NAMES_OF_THE_MEMBERS_THAT_THIS_BACKEND_WRITES:\n"
PY_HASH_FORM_LINE = "    if not isinstance(recorded_key_hash, str) or _PATTERN_OF_A_SHA256_HEXADECIMAL_TEXT.match(recorded_key_hash) is None:\n"
PY_LENGTHS_LINE = "    if len(salt_octets) != SALT_OCTETS or len(nonce_octets) != _NONCE_OCTETS or len(ciphertext_and_tag_octets) != SECRET_PLAINTEXT_OCTETS + _TAG_OCTETS:\n"
PY_EXCEPTION_LINE = "    except Exception as problem:  # a signer of the caller's own: only the class name is kept, the message of an exception can name a path or a device\n"
PY_EXCEPTION_REFUSAL_LINE = '      raise OneIdIdentitySealingRefused("message_signer_raised_an_exception", f"the message signer raised {type(problem).__name__}") from None\n'
PY_PASS_ON_REFUSAL_LINE = "      raise OneIdIdentitySealingRefused(refusal.reason_code, refusal.safe_message) from None\n"
PY_ANSWER_TYPE_LINE = "    if not isinstance(message_signature, MessageSignatureOfTheOneIdIdentityKey):\n"
PY_KEY_TYPE_LINE = "    if identity_public_key.key_type_name != NAME_OF_THE_RSA_2048_HARDWARE_KEY_TYPE:\n"
PY_SIGNER_CALL_LINE = "      message_signature = self._message_signer(sealing_message_octets)\n"
PY_SECRET_LENGTH_LINE = "    if not (isinstance(secret_octets, (bytes, bytearray)) and len(secret_octets) == SECRET_PLAINTEXT_OCTETS):\n"
PY_TIME_LIMIT_LINE = '    time_limit_options: Dict[str, Any] = {} if timeout_seconds is None else {"timeout_seconds": timeout_seconds}\n'
PY_PIN_LINE = "      chosen_helper_binary_path, chosen_device_type, piv_serial_number, expected_helper_sha256_hexadecimal=expected_helper_sha256_hexadecimal, **time_limit_options)\n"
PY_DEVICE_TYPE_LINE = '    chosen_device_type = signing_device_type if signing_device_type is not None else (facts["local_signing_device_type"] or "tpm")\n'
PY_HELPER_ROUTE_LINE = "  elif route_name == NAME_OF_THE_ROUTE_THROUGH_THE_ONE_ID_HELPER_BINARY:\n"
PY_SDK_DIRECTORY_LINE = "    if type(directory_that_the_sdk_uses)(credentials_directory) != directory_that_the_sdk_uses:\n"
PY_LEAF_KEY_REFUSAL_LINE = '    if refusal.reason_code == "identity_key_type_is_not_supported_by_level_b":\n'
PY_CHAIN_NAME_LINE = '    public_key_reading = read_the_level_b_public_key_of_the_one_id_identity_or_refuse(facts["certificate_chain_pem_texts_by_name"], name_of_the_chain_to_use)\n'
PY_PRINT_ANCHOR_LINE = PY_NONCE_LINE
PY_IMPORT_ANCHOR_TEXT = "import os\nimport re\n"
PY_KEPT_ATTRIBUTE_ANCHOR_LINE = "    self._identity_public_key = identity_public_key\n"
PY_AUTHENTICATION_FAILURE_TEXT = '    except InvalidTag:\n      raise SealedSecretCannotBeOpened("the sealed secret does not open: another key, a changed file, or a file made for another list") from None\n'
PY_IDENTIFIER_PROPERTY_TEXT = "    return ONE_ID_IDENTITY_SIGNATURE_BACKEND_IDENTIFIER\n"
PY_KEY_REFUSAL_BLOCK_TEXT = (
  "    if recorded_key_hash != self._identity_public_key_sha256_hexadecimal:\n"
  "      # refused BEFORE the signer is asked: a file for another identity key cannot be opened by this one, and asking a TPM would only cost a signature\n"
  '      raise OneIdIdentitySealingRefused("sealed_file_was_made_for_another_identity_key", "the sealed file names another identity public key than the one of this backend; the signer was not asked")\n')
PY_OPENING_ASK_LINE = ("    signature_octets = self._refuse_unless_the_signature_is_valid_for_the_identity_key_and_the_message(self._ask_the_message_signer_to_sign_the_sealing_message(sealing_message_octets), "
                       "sealing_message_octets)\n")


DEFINITIONS_OF_THE_PYTHON_BACKEND: List[Tuple] = [
  # ---- constants and the structure of the file (check 1)
  ("python_backend_label_of_the_sealing_message_ends_with_another_octet", "a sealing message whose label is followed by 0x01, so that no other implementation of the specification derives the same key",
   PYTHON_BACKEND_FILE, PY_LABEL_LINE, make_a_python_line_with_one_part_changed(PY_LABEL_LINE, 'b"\\x00"', 'b"\\x01"', "the label is followed by 0x01"), {1}),
  ("python_backend_salt_has_16_octets", "a salt of 16 octets where the specification says 32", PYTHON_BACKEND_FILE, PY_SALT_SIZE_LINE, "SALT_OCTETS: int = 16  # MUTATION: a salt of 16 octets\n", {1}),
  ("python_backend_identifier_is_the_one_of_the_software_backend", "a backend that calls itself by the identifier of the software key file backend, so that the vault cannot tell the two apart",
   PYTHON_BACKEND_FILE, PY_IDENTIFIER_LINE, 'ONE_ID_IDENTITY_SIGNATURE_BACKEND_IDENTIFIER: str = "software-key-file-aes-256-gcm-v1"  # MUTATION: the identifier of the other backend\n', {1}),
  ("python_backend_seals_with_the_name_of_the_pss_scheme", "a backend that expects another signature scheme than RSASSA-PKCS1-v1_5 (RS256), whose signatures are not deterministic",
   PYTHON_BACKEND_FILE, PY_SCHEME_LINE, 'NAME_OF_THE_SIGNATURE_SCHEME_THAT_SEALS = "PS256"  # MUTATION: the scheme name of RSASSA-PSS\n', {1}),
  ("python_backend_writes_a_member_for_a_signature", "a backend that would write a member for the signature into the sealed file",
   PYTHON_BACKEND_FILE, PY_MEMBERS_LINE, make_a_python_line_with_one_part_changed(PY_MEMBERS_LINE, '"salt_base64")', '"salt_base64", "signature_base64")', "a member for a signature"), {1}),
  ("python_backend_der_integer_has_no_sign_octet", "a DER encoder that writes a modulus with a high first bit as a negative INTEGER, so that the key hash is not the one of other programs",
   PYTHON_BACKEND_FILE, PY_DER_SIGN_LINE, make_a_python_condition_line_that_is_never_true(PY_DER_SIGN_LINE, "no 0x00 octet before an integer with a high first bit"), {1}),
  ("python_backend_der_bit_string_has_no_unused_bits_octet", "a SubjectPublicKeyInfo whose BIT STRING lacks the octet for the unused bits",
   PYTHON_BACKEND_FILE, PY_DER_BIT_STRING_LINE, make_a_python_line_with_one_part_changed(PY_DER_BIT_STRING_LINE, 'b"\\x00" + rsa_public_key_octets', "rsa_public_key_octets", "no unused-bits octet"), {1}),
  ("python_backend_der_algorithm_identifier_has_no_null_parameters", "an AlgorithmIdentifier of rsaEncryption without its NULL parameters",
   PYTHON_BACKEND_FILE, PY_DER_ALGORITHM_LINE, '_DER_OCTETS_OF_THE_ALGORITHM_IDENTIFIER_OF_RSA_ENCRYPTION = bytes.fromhex("300b06092a864886f70d010101")  # MUTATION: no NULL parameters\n', {1}),
  ("python_backend_der_exponent_comes_before_the_modulus", "an RSAPublicKey sequence whose two integers are in the other order",
   PYTHON_BACKEND_FILE, PY_DER_SEQUENCE_LINE,
   "  rsa_public_key_octets = _encode_one_der_element(0x30, _encode_a_non_negative_integer_as_a_der_integer(public_exponent) + _encode_a_non_negative_integer_as_a_der_integer(modulus))  # MUTATION: the exponent first\n", {1}),
  ("python_backend_import_of_a_process_module", "a backend that imports the subprocess module although it must start no process", PYTHON_BACKEND_FILE, PY_IMPORT_ANCHOR_TEXT,
   "import os\nimport re\nimport subprocess  # MUTATION: a process module in a backend that must start none\n", {1}),
  ("python_backend_prints_the_signature", "a backend that prints the signature that it was given", PYTHON_BACKEND_FILE, PY_PRINT_ANCHOR_LINE,
   "    print(signature_octets.hex())  # MUTATION: the signature is printed\n" + PY_PRINT_ANCHOR_LINE, {1}),
  ("python_backend_keeps_an_attribute_that_could_hold_a_signature", "a backend object that keeps more than the signer, the public key and its hash", PYTHON_BACKEND_FILE, PY_KEPT_ATTRIBUTE_ANCHOR_LINE,
   PY_KEPT_ATTRIBUTE_ANCHOR_LINE + "    self._last_signature_octets = None  # MUTATION: an attribute that could keep a signature\n", {1}),
  ("python_backend_asks_the_signer_once_only", "a backend that asks the signer once when it seals, so that a signer that does not sign deterministically is not noticed",
   PYTHON_BACKEND_FILE, PY_SECOND_ASK_LINE, "    second_answer = first_answer  # MUTATION: the signer is asked once\n", {1}),
  ("python_backend_calls_the_signer_with_more_than_the_message", "a backend that gives the signer something else than the sealing message (the signer must be asked for nothing else)",
   PYTHON_BACKEND_FILE, PY_SIGNER_CALL_LINE, make_a_python_line_with_one_part_changed(PY_SIGNER_CALL_LINE, "(sealing_message_octets)", '(sealing_message_octets + b"")', "the call is not with the sealing message alone"), {1}),
  # ---- the sealing message, the key derivation and the sealing itself (check 2: the gate's own opening)
  ("python_backend_key_hash_uses_the_exponent_3", "a key hash computed from another public exponent than the key's, so that the file names another key than the one that sealed it",
   PYTHON_BACKEND_FILE, PY_KEY_HASH_LINE, make_a_python_line_with_one_part_changed(PY_KEY_HASH_LINE, "RSA_PUBLIC_EXPONENT)", "3)", "the exponent 3"), {2}),
  ("python_backend_sealing_message_has_no_list_name", "a sealing message that does not name the list, so that the same signature would open the files of every list",
   PYTHON_BACKEND_FILE, PY_SEALING_MESSAGE_LINE, '  return SEALING_MESSAGE_LABEL_OCTETS_FOLLOWED_BY_ONE_ZERO_OCTET + b"\\x00" + salt_octets  # MUTATION: no list name in the sealing message\n', {2}),
  ("python_backend_hkdf_uses_sha1", "a key derivation with SHA-1 instead of SHA-256", PYTHON_BACKEND_FILE, PY_HKDF_LINE, make_a_python_line_with_one_part_changed(PY_HKDF_LINE, "hashes.SHA256()", "hashes.SHA1()", "SHA-1"), {2}),
  ("python_backend_hkdf_has_no_salt", "a key derivation that leaves out the salt", PYTHON_BACKEND_FILE, PY_HKDF_LINE, make_a_python_line_with_one_part_changed(PY_HKDF_LINE, "salt=salt_octets", "salt=None", "no salt"), {2}),
  ("python_backend_hkdf_has_empty_info", "a key derivation that does not bind the key to the backend and the list (empty info)", PYTHON_BACKEND_FILE, PY_HKDF_LINE,
   make_a_python_line_with_one_part_changed(PY_HKDF_LINE, "info=associated_data", 'info=b""', "empty info"), {2}),
  ("python_backend_hkdf_derives_16_octets", "a key derivation that gives 16 octets (an AES-128 key where AES-256 is specified)", PYTHON_BACKEND_FILE, PY_HKDF_LINE,
   make_a_python_line_with_one_part_changed(PY_HKDF_LINE, "length=_SEALING_KEY_OCTETS", "length=16", "16 octets"), {2}),
  ("python_backend_hkdf_takes_the_salt_as_the_input_key_material", "a sealing key that does not depend on the signature at all", PYTHON_BACKEND_FILE, PY_HKDF_LINE,
   make_a_python_line_with_one_part_changed(PY_HKDF_LINE, ".derive(signature_octets)", ".derive(salt_octets)", "the signature is not the input key material"), {2}),
  ("python_backend_seals_without_associated_data", "a sealed file that is not bound to its backend and list by the associated data of AES-GCM", PYTHON_BACKEND_FILE, PY_ENCRYPT_LINE,
   make_a_python_line_with_one_part_changed(PY_ENCRYPT_LINE, "bytes(secret_octets), associated_data)", "bytes(secret_octets), None)", "no associated data"), {2}),
  ("python_backend_opens_without_associated_data", "an opening that ignores the associated data", PYTHON_BACKEND_FILE, PY_DECRYPT_LINE,
   make_a_python_line_with_one_part_changed(PY_DECRYPT_LINE, "ciphertext_and_tag_octets, associated_data)", "ciphertext_and_tag_octets, None)", "no associated data"), {2}),
  ("python_backend_seals_the_secret_reversed", "a backend that seals the octets of the secret in the other order, so that another implementation opens another number", PYTHON_BACKEND_FILE, PY_ENCRYPT_LINE,
   make_a_python_line_with_one_part_changed(PY_ENCRYPT_LINE, "bytes(secret_octets)", "bytes(secret_octets)[::-1]", "the secret is reversed"), {2}),
  ("python_backend_identifier_property_names_the_software_backend", "a backend whose property names the other backend, so that the vault writes the wrong backend into the sealed file", PYTHON_BACKEND_FILE, PY_IDENTIFIER_PROPERTY_TEXT,
   '    return "software-key-file-aes-256-gcm-v1"  # MUTATION: the property names the other backend\n', {2}),
  # ---- a salt or a nonce that repeats (check 5)
  ("python_backend_nonce_is_always_zero", "a backend that seals every file with the nonce zero (with the same key a repeated nonce reuses the key stream of AES-GCM)", PYTHON_BACKEND_FILE, PY_NONCE_LINE,
   "    nonce_octets = bytes(_NONCE_OCTETS)  # MUTATION: the nonce is always zero\n", {5}),
  ("python_backend_salt_is_always_zero", "a backend that uses the salt zero for every file, so that the same list sealed twice with the same key gets the same sealing key", PYTHON_BACKEND_FILE, PY_SALT_LINE,
   "    salt_octets = bytes(SALT_OCTETS)  # MUTATION: the salt is always zero\n", {5}),
  # ---- what the backend refuses (check 3)
  ("python_backend_sealing_message_does_not_validate_the_list_name", "a sealing message that accepts a list name that the vault would refuse (empty, too long, control characters)", PYTHON_BACKEND_FILE, PY_SEALING_MESSAGE_LINE,
   make_a_python_line_with_one_part_changed(PY_SEALING_MESSAGE_LINE, "require_valid_list_name(list_name).encode", "list_name.encode", "the list name is not validated"), {3}),
  ("python_backend_does_not_compare_the_two_answers", "a backend that does not notice that the signer signs differently the second time (an ECDSA-like signer)", PYTHON_BACKEND_FILE, PY_COMPARE_ANSWERS_LINE,
   make_a_python_condition_line_that_is_never_true(PY_COMPARE_ANSWERS_LINE, "the two answers are never compared"), {3}),
  ("python_backend_does_not_verify_the_signature", "a backend that uses whatever signature the signer returns, valid or not", PYTHON_BACKEND_FILE, PY_VERIFY_LINE,
   make_a_python_condition_line_that_is_never_true(PY_VERIFY_LINE, "the signature is not verified"), {3}),
  ("python_backend_verifies_the_signature_over_an_empty_digest", "a verification against the digest of another message, so that an honest signature is refused", PYTHON_BACKEND_FILE, PY_VERIFY_LINE,
   make_a_python_line_with_one_part_changed(PY_VERIFY_LINE, "hashlib.sha256(sealing_message_octets).digest()", 'hashlib.sha256(b"").digest()', "the digest of an empty message"), {2}),
  ("python_backend_accepts_any_reported_signature_scheme", "a backend that accepts a signature that the signer says was made with another scheme", PYTHON_BACKEND_FILE, PY_SCHEME_COMPARE_LINE,
   make_a_python_condition_line_that_is_never_true(PY_SCHEME_COMPARE_LINE, "the reported scheme is not compared"), {3}),
  ("python_backend_refuses_a_signature_that_reports_no_scheme", "a backend that refuses an honest signer that does not report its scheme", PYTHON_BACKEND_FILE, PY_SCHEME_COMPARE_LINE,
   make_a_python_line_with_one_part_changed(PY_SCHEME_COMPARE_LINE, "reported_scheme_short_name is not None and ", "", "a signer that reports no scheme is refused"), {2, 3}),
  ("python_backend_opens_a_file_of_another_key", "a backend that does not notice that a sealed file names another identity key (and asks the signer for nothing useful)", PYTHON_BACKEND_FILE, PY_KEY_HASH_COMPARE_LINE,
   make_a_python_condition_line_that_is_never_true(PY_KEY_HASH_COMPARE_LINE, "the key hash of the file is not compared"), {3}),
  ("python_backend_does_not_check_the_members_of_a_file", "a backend that opens a file that has members that it does not write", PYTHON_BACKEND_FILE, PY_MEMBERS_COMPARE_LINE,
   make_a_python_condition_line_that_is_never_true(PY_MEMBERS_COMPARE_LINE, "the members are not compared"), {3}),
  ("python_backend_does_not_check_the_form_of_the_key_hash", "a backend that accepts any text as the key hash of a file", PYTHON_BACKEND_FILE, PY_HASH_FORM_LINE,
   make_a_python_condition_line_that_is_never_true(PY_HASH_FORM_LINE, "the form of the key hash is not checked"), {3}),
  ("python_backend_does_not_check_the_lengths_of_a_file", "a backend that goes on with a salt, a nonce or a ciphertext of the wrong length", PYTHON_BACKEND_FILE, PY_LENGTHS_LINE,
   make_a_python_condition_line_that_is_never_true(PY_LENGTHS_LINE, "the lengths are not checked"), {3}),
  ("python_backend_accepts_an_upper_case_key_hash", "a key hash pattern that accepts upper case digits (the specification writes lower case)", PYTHON_BACKEND_FILE, PY_PATTERN_LINE,
   '_PATTERN_OF_A_SHA256_HEXADECIMAL_TEXT = re.compile(r"[0-9a-fA-F]{64}\\Z")  # MUTATION: upper case digits are accepted\n', {3}),
  ("python_backend_turns_only_value_errors_of_the_signer_into_refusals", "a backend that lets the exception of a signer of the caller's own pass through (with its message)", PYTHON_BACKEND_FILE, PY_EXCEPTION_LINE,
   make_a_python_line_with_one_part_changed(PY_EXCEPTION_LINE, "except Exception as problem:", "except ValueError as problem:", "only ValueError is turned into a refusal"), {3}),
  ("python_backend_puts_the_message_of_a_signer_exception_into_the_refusal", "a refusal that repeats the message of the signer's exception (which can name a path, a device or a PIN)", PYTHON_BACKEND_FILE, PY_EXCEPTION_REFUSAL_LINE,
   make_a_python_line_with_one_part_changed(PY_EXCEPTION_REFUSAL_LINE, "{type(problem).__name__}", "{problem}", "the message of the exception is repeated"), {3, 6}),
  ("python_backend_changes_the_reason_of_a_refusal_of_the_signer", "a backend that gives every refusal of the signer the same reason, so that the caller cannot tell a missing helper from a wrong hash", PYTHON_BACKEND_FILE, PY_PASS_ON_REFUSAL_LINE,
   make_a_python_line_with_one_part_changed(PY_PASS_ON_REFUSAL_LINE, "refusal.reason_code", '"message_signer_raised_an_exception"', "the reason of the signer's refusal is replaced"), {3}),
  ("python_backend_accepts_an_answer_that_is_not_a_signature_object", "a backend that works with whatever the signer returns", PYTHON_BACKEND_FILE, PY_ANSWER_TYPE_LINE,
   make_a_python_condition_line_that_is_never_true(PY_ANSWER_TYPE_LINE, "the type of the answer is not checked"), {3}),
  ("python_backend_accepts_a_key_that_is_not_rsa_2048", "a backend that is made for an ECDSA key, whose signatures are not deterministic", PYTHON_BACKEND_FILE, PY_KEY_TYPE_LINE,
   make_a_python_condition_line_that_is_never_true(PY_KEY_TYPE_LINE, "the type of the identity key is not checked"), {3}),
  ("python_backend_accepts_a_secret_of_another_length", "a backend that seals a secret that is not 32 octets", PYTHON_BACKEND_FILE, PY_SECRET_LENGTH_LINE,
   make_a_python_condition_line_that_is_never_true(PY_SECRET_LENGTH_LINE, "the length of the secret is not checked"), {3}),
  ("python_backend_turns_an_authentication_failure_into_another_error", "an opening that raises another error than the one that the vault catches when the file does not authenticate", PYTHON_BACKEND_FILE, PY_AUTHENTICATION_FAILURE_TEXT,
   '    except InvalidTag:\n      raise ValueError("the sealed secret does not open") from None  # MUTATION: another error class\n', {3}),
  ("python_backend_refuses_a_file_of_another_key_only_after_asking_the_signer", "a backend that asks the signer (a TPM signature) before it finds out that the file is not for its key", PYTHON_BACKEND_FILE, PY_KEY_REFUSAL_BLOCK_TEXT,
   "", {3}, ((PY_OPENING_ASK_LINE, PY_OPENING_ASK_LINE + PY_KEY_REFUSAL_BLOCK_TEXT.replace("      # refused BEFORE", "      # MUTATION: refused AFTER the signer was asked; the comment said BEFORE")),)),
  # ---- the one call for an agent (check 3)
  ("python_backend_factory_ignores_the_time_limit", "a factory that gives the helper its default time limit whatever the caller asked", PYTHON_BACKEND_FILE, PY_TIME_LIMIT_LINE,
   "    time_limit_options: Dict[str, Any] = {}  # MUTATION: the time limit is ignored\n", {3}),
  ("python_backend_factory_does_not_pin_the_helper_hash", "a factory that starts a helper file whatever its hash", PYTHON_BACKEND_FILE, PY_PIN_LINE,
   make_a_python_line_with_one_part_changed(PY_PIN_LINE, "expected_helper_sha256_hexadecimal=expected_helper_sha256_hexadecimal", "expected_helper_sha256_hexadecimal=None", "the pinned hash is not passed on"), {3}),
  ("python_backend_factory_ignores_the_device_type_of_the_identity", "a factory that asks the helper for the TPM whatever device the identity was enrolled with", PYTHON_BACKEND_FILE, PY_DEVICE_TYPE_LINE,
   make_a_python_line_with_one_part_changed(PY_DEVICE_TYPE_LINE, '(facts["local_signing_device_type"] or "tpm")', '"tpm"', "the enrolled device type is ignored"), {2, 3}),
  ("python_backend_factory_takes_any_route_name_for_the_helper", "a factory that treats an unknown route name as the helper route", PYTHON_BACKEND_FILE, PY_HELPER_ROUTE_LINE,
   "  elif True:  # MUTATION: every other route name is the helper route\n", {3}),
  ("python_backend_factory_accepts_another_credentials_directory_for_the_sdk_route", "a factory that signs through the SDK with a credentials directory that the SDK does not read", PYTHON_BACKEND_FILE, PY_SDK_DIRECTORY_LINE,
   make_a_python_condition_line_that_is_never_true(PY_SDK_DIRECTORY_LINE, "another credentials directory is accepted for the sdk route"), {3}),
  ("python_backend_factory_does_not_name_a_key_that_cannot_seal", "a factory that passes the reason of the Level B reader on instead of saying that the key cannot seal", PYTHON_BACKEND_FILE, PY_LEAF_KEY_REFUSAL_LINE,
   make_a_python_condition_line_that_is_never_true(PY_LEAF_KEY_REFUSAL_LINE, "the refusal of a leaf key that is not RSA-2048 is not converted"), {3}),
  ("python_backend_factory_ignores_the_name_of_the_chain", "a factory that reads the first chain whatever name the caller chose", PYTHON_BACKEND_FILE, PY_CHAIN_NAME_LINE,
   make_a_python_line_with_one_part_changed(PY_CHAIN_NAME_LINE, "name_of_the_chain_to_use)", "None)", "the name of the chain is ignored"), {2, 3}),
]


# ============================================================================================================================================ the exact old lines: JavaScript backend

JS_LABEL_LINE = 'const SEALING_MESSAGE_LABEL_OCTETS_FOLLOWED_BY_ONE_ZERO_OCTET = Buffer.concat([Buffer.from(BACKEND_SPECIFICATION.sealing_message_label_text, "utf8"), Buffer.from([0])]);\n'
JS_SALT_SIZE_LINE = "export const SALT_OCTETS = Number(BACKEND_SPECIFICATION.salt_octets);\n"
JS_IDENTIFIER_LINE = "export const ONE_ID_IDENTITY_SIGNATURE_BACKEND_IDENTIFIER = BACKEND_SPECIFICATION.identifier;\n"
JS_SCHEME_LINE = 'export const NAME_OF_THE_SIGNATURE_SCHEME_THAT_SEALS = "RS256";\n'
JS_MEMBERS_LINE = 'export const NAMES_OF_THE_MEMBERS_THAT_THIS_BACKEND_WRITES = Object.freeze(["ciphertext_and_tag_base64", "identity_public_key_sha256_hexadecimal", "nonce_base64", "salt_base64"]);\n'
JS_PATTERN_LINE = "const PATTERN_OF_A_SHA256_HEXADECIMAL_TEXT = /^[0-9a-f]{64}$/;\n"
JS_DER_ALGORITHM_LINE = 'const DER_OCTETS_OF_THE_ALGORITHM_IDENTIFIER_OF_RSA_ENCRYPTION = Buffer.from("300d06092a864886f70d0101010500", "hex");\n'
JS_DER_SIGN_LINE = "  if ((octets[0] & 0x80) !== 0) { octets = Buffer.concat([Buffer.from([0]), octets]); }\n"
JS_DER_SEQUENCE_LINE = ("  const rsa_public_key_octets = encode_one_der_element(0x30, Buffer.concat([encode_a_non_negative_bigint_as_a_der_integer(modulus), "
                        "encode_a_non_negative_bigint_as_a_der_integer(public_exponent)]));\n")
JS_DER_BIT_STRING_LINE = ("  return encode_one_der_element(0x30, Buffer.concat([DER_OCTETS_OF_THE_ALGORITHM_IDENTIFIER_OF_RSA_ENCRYPTION, "
                          "encode_one_der_element(0x03, Buffer.concat([Buffer.from([0]), rsa_public_key_octets]))]));\n")
JS_KEY_HASH_LINE = '  return createHash("sha256").update(encode_an_rsa_public_key_as_der_subject_public_key_info(identity_public_key.rsa_modulus, RSA_PUBLIC_EXPONENT)).digest("hex");\n'
JS_SEALING_MESSAGE_LINE = ('  return Buffer.concat([SEALING_MESSAGE_LABEL_OCTETS_FOLLOWED_BY_ONE_ZERO_OCTET, Buffer.from(require_valid_list_name(list_name), "utf8"), Buffer.from([0]), '
                           "Buffer.from(salt_octets)]);\n")
JS_HKDF_LINE = '  return Buffer.from(hkdfSync("sha256", Buffer.from(signature_octets), Buffer.from(salt_octets), associated_data, SEALING_KEY_OCTETS));\n'
JS_SEAL_AAD_LINE = "    cipher.setAAD(build_associated_data_octets_binding_a_sealed_secret_to_its_backend_and_list(ONE_ID_IDENTITY_SIGNATURE_BACKEND_IDENTIFIER, list_name));\n"
JS_OPEN_AAD_LINE = "    decipher.setAAD(build_associated_data_octets_binding_a_sealed_secret_to_its_backend_and_list(ONE_ID_IDENTITY_SIGNATURE_BACKEND_IDENTIFIER, list_name));\n"
JS_ENCRYPT_LINE = "    const ciphertext_and_tag_octets = Buffer.concat([cipher.update(Buffer.from(secret_octets)), cipher.final(), cipher.getAuthTag()]);\n"
JS_NONCE_LINE = "    const nonce_octets = randomBytes(NONCE_OCTETS);\n"
JS_SALT_LINE = "    const salt_octets = randomBytes(SALT_OCTETS);\n"
JS_SECOND_ASK_LINE = "    const second_answer = this.#ask_the_message_signer_to_sign_the_sealing_message(sealing_message_octets);\n"
JS_COMPARE_ANSWERS_LINE = "    if (Buffer.compare(Buffer.from(first_answer.signature_octets), Buffer.from(second_answer.signature_octets)) !== 0) {\n"
JS_VERIFY_LINE = ('    if (!verify_a_hardware_signature_over_the_challenge_digest(this.#identity_public_key, createHash("sha256").update(sealing_message_octets).digest(), '
                  "message_signature.signature_octets)) {\n")
JS_SCHEME_COMPARE_LINE = "    if (reported_scheme_short_name !== null && reported_scheme_short_name !== NAME_OF_THE_SIGNATURE_SCHEME_THAT_SEALS) {\n"
JS_KEY_HASH_COMPARE_LINE = "    if (recorded_key_hash !== this.#identity_public_key_sha256_hexadecimal) {\n"
JS_MEMBERS_COMPARE_LINE = ("    if (member_names.length !== NAMES_OF_THE_MEMBERS_THAT_THIS_BACKEND_WRITES.length || member_names.some((member_name, position) => "
                           "member_name !== NAMES_OF_THE_MEMBERS_THAT_THIS_BACKEND_WRITES[position])) {\n")
JS_HASH_FORM_LINE = '    if (typeof recorded_key_hash !== "string" || !PATTERN_OF_A_SHA256_HEXADECIMAL_TEXT.test(recorded_key_hash)) {\n'
JS_LENGTHS_LINE = "    if (salt_octets.length !== SALT_OCTETS || nonce_octets.length !== NONCE_OCTETS || ciphertext_and_tag_octets.length !== SECRET_PLAINTEXT_OCTETS + TAG_OCTETS) {\n"
JS_SIGNER_REFUSAL_PASS_ON_LINE = "      if (problem instanceof OneIdIdentitySignerRefused) { throw new OneIdIdentitySealingRefused(problem.reason_code, problem.safe_message); }\n"
JS_EXCEPTION_REFUSAL_LINE = ('      throw new OneIdIdentitySealingRefused("message_signer_raised_an_exception", `the message signer raised ${problem !== null && typeof problem === "object" && '
                             'typeof problem.name === "string" ? problem.name : typeof problem}`);\n')
JS_PROMISE_LINE = "    if (message_signature instanceof Promise) {\n"
JS_ANSWER_TYPE_LINE = "    if (!(message_signature instanceof MessageSignatureOfTheOneIdIdentityKey)) {\n"
JS_KEY_TYPE_LINE = "    if (identity_public_key.key_type_name !== NAME_OF_THE_RSA_2048_HARDWARE_KEY_TYPE) {\n"
JS_SIGNER_CALL_LINE = "      message_signature = this.#message_signer(Buffer.from(sealing_message_octets));\n"
JS_SECRET_LENGTH_LINE = ("    if (!(secret_octets instanceof Uint8Array && secret_octets.length === SECRET_PLAINTEXT_OCTETS)) { throw new RangeError("
                         "`the secret must be exactly ${SECRET_PLAINTEXT_OCTETS} octets`); }\n")
JS_TIME_LIMIT_LINE = "  const time_limit_options = timeout_seconds === undefined ? {} : { timeout_seconds };\n"
JS_PIN_LINE = "    helper_binary_path: chosen_helper_binary_path, signing_device_type: chosen_device_type, piv_serial_number, expected_helper_sha256_hexadecimal, ...time_limit_options });\n"
JS_DEVICE_TYPE_LINE = '  const chosen_device_type = signing_device_type !== undefined ? signing_device_type : (facts.local_signing_device_type || "tpm");\n'
JS_ROUTE_LINE = "  if (route_name !== NAME_OF_THE_ROUTE_THROUGH_THE_ONE_ID_HELPER_BINARY) {\n"
JS_LEAF_KEY_REFUSAL_LINE = '    if (problem instanceof OneIdIdentitySignerRefused && problem.reason_code === "identity_key_type_is_not_supported_by_level_b") {\n'
JS_CHAIN_NAME_LINE = "    public_key_reading = read_the_level_b_public_key_of_the_one_id_identity_or_refuse(facts.certificate_chain_pem_texts_by_name, name_of_the_chain_to_use);\n"
JS_AUTHENTICATION_FAILURE_TEXT = ('    } catch (_problem) {\n      throw new SealedSecretCannotBeOpened("the sealed secret does not open: another key, a changed file, or a file made for another list");\n')
JS_IDENTIFIER_PROPERTY_LINE = "  get sealing_backend_identifier_text() { return ONE_ID_IDENTITY_SIGNATURE_BACKEND_IDENTIFIER; }\n"
JS_AUTHENTICATION_TAG_LINE = "    decipher.setAuthTag(ciphertext_and_tag_octets.subarray(SECRET_PLAINTEXT_OCTETS));\n"
JS_IMPORT_ANCHOR_LINE = 'import { createCipheriv, createDecipheriv, createHash, hkdfSync, randomBytes } from "node:crypto";\n'
JS_FIELD_DECLARATION_TEXT = "  #message_signer;\n  #identity_public_key;\n  #identity_public_key_sha256_hexadecimal;\n"
JS_KEPT_FIELD_ANCHOR_LINE = "    this.#identity_public_key = identity_public_key;\n"
JS_KEY_REFUSAL_BLOCK_TEXT = (
  "    if (recorded_key_hash !== this.#identity_public_key_sha256_hexadecimal) {\n"
  "      // refused BEFORE the signer is asked: a file for another identity key cannot be opened by this one, and asking a TPM would only cost a signature\n"
  '      throw new OneIdIdentitySealingRefused("sealed_file_was_made_for_another_identity_key", "the sealed file names another identity public key than the one of this backend; the signer was not asked");\n'
  "    }\n")
JS_OPENING_ASK_LINE = ("    const signature_octets = this.#refuse_unless_the_signature_is_valid_for_the_identity_key_and_the_message(this.#ask_the_message_signer_to_sign_the_sealing_message(sealing_message_octets), "
                       "sealing_message_octets);\n")


DEFINITIONS_OF_THE_JAVASCRIPT_BACKEND: List[Tuple] = [
  # ---- constants and the structure of the file (check 1)
  ("javascript_backend_label_of_the_sealing_message_ends_with_another_octet", "a sealing message whose label is followed by 0x01", JAVASCRIPT_BACKEND_FILE, JS_LABEL_LINE,
   make_a_javascript_line_with_one_part_changed(JS_LABEL_LINE, "Buffer.from([0])]);", "Buffer.from([1])]);", "the label is followed by 0x01"), {1}),
  ("javascript_backend_salt_has_16_octets", "a salt of 16 octets where the specification says 32", JAVASCRIPT_BACKEND_FILE, JS_SALT_SIZE_LINE, "export const SALT_OCTETS = 16;  // MUTATION: a salt of 16 octets\n", {1}),
  ("javascript_backend_identifier_is_the_one_of_the_software_backend", "a backend that calls itself by the identifier of the software key file backend", JAVASCRIPT_BACKEND_FILE, JS_IDENTIFIER_LINE,
   'export const ONE_ID_IDENTITY_SIGNATURE_BACKEND_IDENTIFIER = "software-key-file-aes-256-gcm-v1";  // MUTATION: the identifier of the other backend\n', {1}),
  ("javascript_backend_seals_with_the_name_of_the_pss_scheme", "a backend that expects the scheme name of RSASSA-PSS", JAVASCRIPT_BACKEND_FILE, JS_SCHEME_LINE,
   'export const NAME_OF_THE_SIGNATURE_SCHEME_THAT_SEALS = "PS256";  // MUTATION: the scheme name of RSASSA-PSS\n', {1}),
  ("javascript_backend_writes_a_member_for_a_signature", "a backend that would write a member for the signature into the sealed file", JAVASCRIPT_BACKEND_FILE, JS_MEMBERS_LINE,
   make_a_javascript_line_with_one_part_changed(JS_MEMBERS_LINE, '"salt_base64"])', '"salt_base64", "signature_base64"])', "a member for a signature"), {1}),
  ("javascript_backend_der_integer_has_no_sign_octet", "a DER encoder that writes a modulus with a high first bit as a negative INTEGER", JAVASCRIPT_BACKEND_FILE, JS_DER_SIGN_LINE,
   make_a_javascript_condition_line_that_is_never_true(JS_DER_SIGN_LINE, "no 0x00 octet before an integer with a high first bit"), {1}),
  ("javascript_backend_der_bit_string_has_no_unused_bits_octet", "a SubjectPublicKeyInfo whose BIT STRING lacks the octet for the unused bits", JAVASCRIPT_BACKEND_FILE, JS_DER_BIT_STRING_LINE,
   make_a_javascript_line_with_one_part_changed(JS_DER_BIT_STRING_LINE, "encode_one_der_element(0x03, Buffer.concat([Buffer.from([0]), rsa_public_key_octets]))", "encode_one_der_element(0x03, rsa_public_key_octets)", "no unused-bits octet"), {1}),
  ("javascript_backend_der_algorithm_identifier_has_no_null_parameters", "an AlgorithmIdentifier of rsaEncryption without its NULL parameters", JAVASCRIPT_BACKEND_FILE, JS_DER_ALGORITHM_LINE,
   'const DER_OCTETS_OF_THE_ALGORITHM_IDENTIFIER_OF_RSA_ENCRYPTION = Buffer.from("300b06092a864886f70d010101", "hex");  // MUTATION: no NULL parameters\n', {1}),
  ("javascript_backend_der_exponent_comes_before_the_modulus", "an RSAPublicKey sequence whose two integers are in the other order", JAVASCRIPT_BACKEND_FILE, JS_DER_SEQUENCE_LINE,
   ("  const rsa_public_key_octets = encode_one_der_element(0x30, Buffer.concat([encode_a_non_negative_bigint_as_a_der_integer(public_exponent), encode_a_non_negative_bigint_as_a_der_integer(modulus)]));"
    "  // MUTATION: the exponent first\n"), {1}),
  ("javascript_backend_import_of_the_process_module", "a backend that imports the child_process module although it must start no process", JAVASCRIPT_BACKEND_FILE, JS_IMPORT_ANCHOR_LINE,
   JS_IMPORT_ANCHOR_LINE + 'import { spawnSync } from "node:child_process";  // MUTATION: a process module in a backend that must start none\n', {1}),
  ("javascript_backend_prints_the_signature", "a backend that prints the signature that it was given", JAVASCRIPT_BACKEND_FILE, JS_NONCE_LINE,
   '    console.log(signature_octets.toString("hex"));  // MUTATION: the signature is printed\n' + JS_NONCE_LINE, {1}),
  ("javascript_backend_keeps_a_field_that_could_hold_a_signature", "a backend object that keeps more than the signer, the public key and its hash", JAVASCRIPT_BACKEND_FILE, JS_KEPT_FIELD_ANCHOR_LINE,
   JS_KEPT_FIELD_ANCHOR_LINE + "    this.#last_signature_octets = null;  // MUTATION: a field that could keep a signature\n", {1}, ((JS_FIELD_DECLARATION_TEXT, JS_FIELD_DECLARATION_TEXT + "  #last_signature_octets;\n"),)),
  ("javascript_backend_asks_the_signer_once_only", "a backend that asks the signer once when it seals", JAVASCRIPT_BACKEND_FILE, JS_SECOND_ASK_LINE,
   "    const second_answer = first_answer;  // MUTATION: the signer is asked once\n", {1}),
  ("javascript_backend_calls_the_signer_with_more_than_the_message", "a backend that gives the signer something else than the sealing message", JAVASCRIPT_BACKEND_FILE, JS_SIGNER_CALL_LINE,
   make_a_javascript_line_with_one_part_changed(JS_SIGNER_CALL_LINE, "(Buffer.from(sealing_message_octets))", '(Buffer.from(sealing_message_octets), "more")', "a second argument"), {1}),
  # ---- the sealing message, the key derivation and the sealing itself (check 2)
  ("javascript_backend_key_hash_uses_the_exponent_3", "a key hash computed from another public exponent than the key's", JAVASCRIPT_BACKEND_FILE, JS_KEY_HASH_LINE,
   make_a_javascript_line_with_one_part_changed(JS_KEY_HASH_LINE, "RSA_PUBLIC_EXPONENT)", "3n)", "the exponent 3"), {2}),
  ("javascript_backend_sealing_message_has_no_list_name", "a sealing message that does not name the list", JAVASCRIPT_BACKEND_FILE, JS_SEALING_MESSAGE_LINE,
   ("  return Buffer.concat([SEALING_MESSAGE_LABEL_OCTETS_FOLLOWED_BY_ONE_ZERO_OCTET, Buffer.from([0]), Buffer.from(salt_octets)]);  // MUTATION: no list name in the sealing message\n"), {2}),
  ("javascript_backend_hkdf_uses_sha1", "a key derivation with SHA-1 instead of SHA-256", JAVASCRIPT_BACKEND_FILE, JS_HKDF_LINE, make_a_javascript_line_with_one_part_changed(JS_HKDF_LINE, 'hkdfSync("sha256"', 'hkdfSync("sha1"', "SHA-1"), {2}),
  ("javascript_backend_hkdf_has_no_salt", "a key derivation that leaves out the salt", JAVASCRIPT_BACKEND_FILE, JS_HKDF_LINE,
   make_a_javascript_line_with_one_part_changed(JS_HKDF_LINE, "Buffer.from(salt_octets), associated_data", "Buffer.alloc(0), associated_data", "no salt"), {2}),
  ("javascript_backend_hkdf_has_empty_info", "a key derivation that does not bind the key to the backend and the list", JAVASCRIPT_BACKEND_FILE, JS_HKDF_LINE,
   make_a_javascript_line_with_one_part_changed(JS_HKDF_LINE, "Buffer.from(salt_octets), associated_data", "Buffer.from(salt_octets), Buffer.alloc(0)", "empty info"), {2}),
  ("javascript_backend_hkdf_derives_16_octets", "a key derivation that gives 16 octets", JAVASCRIPT_BACKEND_FILE, JS_HKDF_LINE,
   make_a_javascript_line_with_one_part_changed(JS_HKDF_LINE, "associated_data, SEALING_KEY_OCTETS", "associated_data, 16", "16 octets"), {2}),
  ("javascript_backend_hkdf_takes_the_salt_as_the_input_key_material", "a sealing key that does not depend on the signature at all", JAVASCRIPT_BACKEND_FILE, JS_HKDF_LINE,
   make_a_javascript_line_with_one_part_changed(JS_HKDF_LINE, "Buffer.from(signature_octets), Buffer.from(salt_octets)", "Buffer.from(salt_octets), Buffer.from(salt_octets)", "the signature is not the input key material"), {2}),
  ("javascript_backend_seals_without_associated_data", "a sealed file that is not bound to its backend and list by the associated data", JAVASCRIPT_BACKEND_FILE, JS_SEAL_AAD_LINE,
   "    // MUTATION: no associated data when sealing\n", {2}),
  ("javascript_backend_opens_without_associated_data", "an opening that ignores the associated data", JAVASCRIPT_BACKEND_FILE, JS_OPEN_AAD_LINE, "    // MUTATION: no associated data when opening\n", {2}),
  ("javascript_backend_seals_the_secret_reversed", "a backend that seals the octets of the secret in the other order", JAVASCRIPT_BACKEND_FILE, JS_ENCRYPT_LINE,
   make_a_javascript_line_with_one_part_changed(JS_ENCRYPT_LINE, "cipher.update(Buffer.from(secret_octets))", "cipher.update(Buffer.from(secret_octets).reverse())", "the secret is reversed"), {2}),
  ("javascript_backend_leaves_the_authentication_tag_out", "a sealed file without the authentication tag of AES-GCM", JAVASCRIPT_BACKEND_FILE, JS_ENCRYPT_LINE,
   make_a_javascript_line_with_one_part_changed(JS_ENCRYPT_LINE, ", cipher.getAuthTag()])", "])", "no authentication tag"), {2}),
  ("javascript_backend_does_not_set_the_authentication_tag_when_opening", "an opening that never gives AES-GCM the tag to check", JAVASCRIPT_BACKEND_FILE, JS_AUTHENTICATION_TAG_LINE, "    // MUTATION: the tag is not set\n", {2}),
  ("javascript_backend_identifier_property_names_the_software_backend", "a backend whose property names the other backend", JAVASCRIPT_BACKEND_FILE, JS_IDENTIFIER_PROPERTY_LINE,
   '  get sealing_backend_identifier_text() { return "software-key-file-aes-256-gcm-v1"; }  // MUTATION: the property names the other backend\n', {2}),
  # ---- a salt or a nonce that repeats (check 5)
  ("javascript_backend_nonce_is_always_zero", "a backend that seals every file with the nonce zero", JAVASCRIPT_BACKEND_FILE, JS_NONCE_LINE,
   "    const nonce_octets = Buffer.alloc(NONCE_OCTETS);  // MUTATION: the nonce is always zero\n", {5}),
  ("javascript_backend_salt_is_always_zero", "a backend that uses the salt zero for every file", JAVASCRIPT_BACKEND_FILE, JS_SALT_LINE,
   "    const salt_octets = Buffer.alloc(SALT_OCTETS);  // MUTATION: the salt is always zero\n", {5}),
  # ---- what the backend refuses (check 3)
  ("javascript_backend_sealing_message_does_not_validate_the_list_name", "a sealing message that accepts a list name that the vault would refuse", JAVASCRIPT_BACKEND_FILE, JS_SEALING_MESSAGE_LINE,
   make_a_javascript_line_with_one_part_changed(JS_SEALING_MESSAGE_LINE, "Buffer.from(require_valid_list_name(list_name), \"utf8\")", 'Buffer.from(list_name, "utf8")', "the list name is not validated"), {3}),
  ("javascript_backend_does_not_compare_the_two_answers", "a backend that does not notice that the signer signs differently the second time", JAVASCRIPT_BACKEND_FILE, JS_COMPARE_ANSWERS_LINE,
   make_a_javascript_condition_line_that_is_never_true(JS_COMPARE_ANSWERS_LINE, "the two answers are never compared"), {3}),
  ("javascript_backend_does_not_verify_the_signature", "a backend that uses whatever signature the signer returns", JAVASCRIPT_BACKEND_FILE, JS_VERIFY_LINE,
   make_a_javascript_condition_line_that_is_never_true(JS_VERIFY_LINE, "the signature is not verified"), {3}),
  ("javascript_backend_verifies_the_signature_over_an_empty_digest", "a verification against the digest of another message", JAVASCRIPT_BACKEND_FILE, JS_VERIFY_LINE,
   make_a_javascript_line_with_one_part_changed(JS_VERIFY_LINE, "update(sealing_message_octets)", "update(Buffer.alloc(0))", "the digest of an empty message"), {2}),
  ("javascript_backend_accepts_any_reported_signature_scheme", "a backend that accepts a signature that the signer says was made with another scheme", JAVASCRIPT_BACKEND_FILE, JS_SCHEME_COMPARE_LINE,
   make_a_javascript_condition_line_that_is_never_true(JS_SCHEME_COMPARE_LINE, "the reported scheme is not compared"), {3}),
  ("javascript_backend_refuses_a_signature_that_reports_no_scheme", "a backend that refuses an honest signer that does not report its scheme", JAVASCRIPT_BACKEND_FILE, JS_SCHEME_COMPARE_LINE,
   make_a_javascript_line_with_one_part_changed(JS_SCHEME_COMPARE_LINE, "reported_scheme_short_name !== null && ", "", "a signer that reports no scheme is refused"), {2, 3}),
  ("javascript_backend_opens_a_file_of_another_key", "a backend that does not notice that a sealed file names another identity key", JAVASCRIPT_BACKEND_FILE, JS_KEY_HASH_COMPARE_LINE,
   make_a_javascript_condition_line_that_is_never_true(JS_KEY_HASH_COMPARE_LINE, "the key hash of the file is not compared"), {3}),
  ("javascript_backend_does_not_check_the_members_of_a_file", "a backend that opens a file that has members that it does not write", JAVASCRIPT_BACKEND_FILE, JS_MEMBERS_COMPARE_LINE,
   make_a_javascript_condition_line_that_is_never_true(JS_MEMBERS_COMPARE_LINE, "the members are not compared"), {3}),
  ("javascript_backend_does_not_check_the_form_of_the_key_hash", "a backend that accepts any text as the key hash of a file", JAVASCRIPT_BACKEND_FILE, JS_HASH_FORM_LINE,
   make_a_javascript_condition_line_that_is_never_true(JS_HASH_FORM_LINE, "the form of the key hash is not checked"), {3}),
  ("javascript_backend_does_not_check_the_lengths_of_a_file", "a backend that goes on with a salt, a nonce or a ciphertext of the wrong length", JAVASCRIPT_BACKEND_FILE, JS_LENGTHS_LINE,
   make_a_javascript_condition_line_that_is_never_true(JS_LENGTHS_LINE, "the lengths are not checked"), {3}),
  ("javascript_backend_accepts_an_upper_case_key_hash", "a key hash pattern that accepts upper case digits", JAVASCRIPT_BACKEND_FILE, JS_PATTERN_LINE,
   "const PATTERN_OF_A_SHA256_HEXADECIMAL_TEXT = /^[0-9a-fA-F]{64}$/;  // MUTATION: upper case digits are accepted\n", {3}),
  ("javascript_backend_does_not_turn_a_refusal_of_the_signer_into_a_refusal_of_the_backend", "a backend that gives every refusal of the signer the reason of an exception of the caller's own signer", JAVASCRIPT_BACKEND_FILE, JS_SIGNER_REFUSAL_PASS_ON_LINE,
   make_a_javascript_condition_line_that_is_never_true(JS_SIGNER_REFUSAL_PASS_ON_LINE, "the reasons of the signer's refusals are not passed on"), {3}),
  ("javascript_backend_puts_the_message_of_a_signer_error_into_the_refusal", "a refusal that repeats the message of the signer's error", JAVASCRIPT_BACKEND_FILE, JS_EXCEPTION_REFUSAL_LINE,
   make_a_javascript_line_with_one_part_changed(JS_EXCEPTION_REFUSAL_LINE, '${problem !== null && typeof problem === "object" && typeof problem.name === "string" ? problem.name : typeof problem}', "${problem}", "the message of the error is repeated"), {3, 6}),
  ("javascript_backend_accepts_a_signer_that_returns_a_promise", "a backend that goes on with a promise as if it were the answer of the signer", JAVASCRIPT_BACKEND_FILE, JS_PROMISE_LINE,
   make_a_javascript_condition_line_that_is_never_true(JS_PROMISE_LINE, "a promise is not refused"), {3}),
  ("javascript_backend_accepts_an_answer_that_is_not_a_signature_object", "a backend that works with whatever the signer returns", JAVASCRIPT_BACKEND_FILE, JS_ANSWER_TYPE_LINE,
   make_a_javascript_condition_line_that_is_never_true(JS_ANSWER_TYPE_LINE, "the type of the answer is not checked"), {3}),
  ("javascript_backend_accepts_a_key_that_is_not_rsa_2048", "a backend that is made for an ECDSA key", JAVASCRIPT_BACKEND_FILE, JS_KEY_TYPE_LINE,
   make_a_javascript_condition_line_that_is_never_true(JS_KEY_TYPE_LINE, "the type of the identity key is not checked"), {3}),
  ("javascript_backend_accepts_a_secret_of_another_length", "a backend that seals a secret that is not 32 octets", JAVASCRIPT_BACKEND_FILE, JS_SECRET_LENGTH_LINE,
   make_a_javascript_condition_line_that_is_never_true(JS_SECRET_LENGTH_LINE, "the length of the secret is not checked"), {3}),
  ("javascript_backend_turns_an_authentication_failure_into_another_error", "an opening that raises another error than the one that the vault catches when the file does not authenticate", JAVASCRIPT_BACKEND_FILE, JS_AUTHENTICATION_FAILURE_TEXT,
   '    } catch (_problem) {\n      throw new RangeError("the sealed secret does not open");  // MUTATION: another error class\n', {3}),
  ("javascript_backend_refuses_a_file_of_another_key_only_after_asking_the_signer", "a backend that asks the signer (a TPM signature) before it finds out that the file is not for its key", JAVASCRIPT_BACKEND_FILE, JS_KEY_REFUSAL_BLOCK_TEXT,
   "", {3}, ((JS_OPENING_ASK_LINE, JS_OPENING_ASK_LINE + JS_KEY_REFUSAL_BLOCK_TEXT.replace("      // refused BEFORE", "      // MUTATION: refused AFTER the signer was asked; the comment said BEFORE")),)),
  # ---- the one call for an agent (check 3)
  ("javascript_backend_factory_ignores_the_time_limit", "a factory that gives the helper its default time limit whatever the caller asked", JAVASCRIPT_BACKEND_FILE, JS_TIME_LIMIT_LINE,
   "  const time_limit_options = {};  // MUTATION: the time limit is ignored\n", {3}),
  ("javascript_backend_factory_does_not_pin_the_helper_hash", "a factory that starts a helper file whatever its hash", JAVASCRIPT_BACKEND_FILE, JS_PIN_LINE,
   make_a_javascript_line_with_one_part_changed(JS_PIN_LINE, "piv_serial_number, expected_helper_sha256_hexadecimal, ", "piv_serial_number, ", "the pinned hash is not passed on"), {3}),
  ("javascript_backend_factory_ignores_the_device_type_of_the_identity", "a factory that asks the helper for the TPM whatever device the identity was enrolled with", JAVASCRIPT_BACKEND_FILE, JS_DEVICE_TYPE_LINE,
   make_a_javascript_line_with_one_part_changed(JS_DEVICE_TYPE_LINE, '(facts.local_signing_device_type || "tpm")', '"tpm"', "the enrolled device type is ignored"), {2, 3}),
  ("javascript_backend_factory_takes_any_route_name", "a factory that treats an unknown route name as the helper route", JAVASCRIPT_BACKEND_FILE, JS_ROUTE_LINE,
   make_a_javascript_condition_line_that_is_never_true(JS_ROUTE_LINE, "every route name is the helper route"), {3}),
  ("javascript_backend_factory_does_not_name_a_key_that_cannot_seal", "a factory that passes the reason of the Level B reader on instead of saying that the key cannot seal", JAVASCRIPT_BACKEND_FILE, JS_LEAF_KEY_REFUSAL_LINE,
   make_a_javascript_condition_line_that_is_never_true(JS_LEAF_KEY_REFUSAL_LINE, "the refusal of a leaf key that is not RSA-2048 is not converted"), {3}),
  ("javascript_backend_factory_ignores_the_name_of_the_chain", "a factory that reads the first chain whatever name the caller chose", JAVASCRIPT_BACKEND_FILE, JS_CHAIN_NAME_LINE,
   make_a_javascript_line_with_one_part_changed(JS_CHAIN_NAME_LINE, "name_of_the_chain_to_use);", "undefined);", "the name of the chain is ignored"), {2, 3}),
]


# ============================================================================================================================================ the synchronous helper signer of the JavaScript package

JS_SIGNER_CONSOLE_CONSTANT_TEXT = "const THE_HELPER_IS_STARTED_WITHOUT_A_CONSOLE_WINDOW_ON_WINDOWS = true;"
JS_SIGNER_SPAWN_OPTIONS_TEXT = "windowsHide: THE_HELPER_IS_STARTED_WITHOUT_A_CONSOLE_WINDOW_ON_WINDOWS, timeout: timeout_seconds * 1000, maxBuffer: 1 << 20 });"
JS_SIGNER_PIN_CALL_LINE = "  refuse_unless_the_helper_file_has_the_pinned_hash_when_a_hash_is_pinned(helper_binary_path, pinned_helper_sha256_hexadecimal);\n"
JS_SIGNER_STATUS_LINE = "  if (finished_process.status !== 0) {\n"
JS_SIGNER_TIMEOUT_TEXT = 'if (code_of_the_problem === "ETIMEDOUT") { throw new OneIdIdentitySignerRefused("helper_did_not_answer_in_time",'
JS_SIGNER_REASON_LOOKUP_TEXT = ("      const reason_code_of_the_refusal = Object.hasOwn(REASON_CODES_BY_THE_ERROR_CODE_OF_THE_HELPER, error_code_of_the_helper)\n"
                                '        ? REASON_CODES_BY_THE_ERROR_CODE_OF_THE_HELPER[error_code_of_the_helper] : "helper_reported_an_error";\n')
JS_SIGNER_OBJECT_LINE = '  if (answer_of_the_helper === null || typeof answer_of_the_helper !== "object" || Array.isArray(answer_of_the_helper)) {\n'
JS_SHARED_READER_OBJECT_LINE = ('  if (answer === null || typeof answer !== "object" || Array.isArray(answer)) {\n'
                                '    throw new OneIdIdentitySignerRefused("signer_answer_is_not_a_json_object", "the answer of the 1id signer is not a JSON object");\n')  # two lines: the same condition is in the asynchronous route, indented deeper
JS_SIGNER_ERROR_CODE_PATTERN_TEXT = "if (typeof error_code_of_the_helper === \"string\" && PATTERN_OF_AN_ERROR_CODE_OF_THE_HELPER.test(error_code_of_the_helper)) {"
JS_SIGNER_PARSE_TEXT = "try { answer_of_the_helper = JSON.parse(text_that_the_helper_printed); } catch (_problem) { answer_of_the_helper = null; }"
JS_SIGNER_NOT_AVAILABLE_TEXT = 'throw new OneIdIdentitySignerRefused("helper_binary_is_not_available",\n      (code_of_the_problem === "ENOENT"'
JS_SIGNER_LOWER_CASE_TEXT = "if (sha256_hexadecimal_of_the_helper_file_before_it_is_started !== String(pinned_helper_sha256_hexadecimal).toLowerCase()) {"
JS_SIGNER_NO_PIN_TEXT = "if (pinned_helper_sha256_hexadecimal === undefined || pinned_helper_sha256_hexadecimal === null) { return; }"


DEFINITIONS_OF_THE_JAVASCRIPT_SYNCHRONOUS_SIGNER: List[Tuple] = [
  ("javascript_synchronous_signer_starts_the_helper_with_a_console_window_on_windows", "a synchronous signer whose helper opens a console window on Windows (the console-less host of the TPM laptop cannot start one)",
   JAVASCRIPT_MESSAGE_SIGNERS_FILE, JS_SIGNER_CONSOLE_CONSTANT_TEXT, "const THE_HELPER_IS_STARTED_WITHOUT_A_CONSOLE_WINDOW_ON_WINDOWS = false; /* MUTATION: a console window is allowed */", {1}),
  ("javascript_synchronous_signer_does_not_use_the_console_window_constant", "a synchronous signer that never passes the setting on to the process", JAVASCRIPT_MESSAGE_SIGNERS_FILE, JS_SIGNER_SPAWN_OPTIONS_TEXT,
   "windowsHide: false /* MUTATION: the constant is not used */, timeout: timeout_seconds * 1000, maxBuffer: 1 << 20 });", {1}),
  ("javascript_synchronous_signer_has_no_time_limit", "a synchronous signer that waits for a helper for ever", JAVASCRIPT_MESSAGE_SIGNERS_FILE, JS_SIGNER_SPAWN_OPTIONS_TEXT,
   "windowsHide: THE_HELPER_IS_STARTED_WITHOUT_A_CONSOLE_WINDOW_ON_WINDOWS, maxBuffer: 1 << 20 /* MUTATION: no time limit */ });", {1}),
  ("javascript_synchronous_signer_does_not_check_the_pinned_hash", "a synchronous signer that starts a helper file whatever its hash", JAVASCRIPT_MESSAGE_SIGNERS_FILE, JS_SIGNER_PIN_CALL_LINE,
   "  /* MUTATION: the pinned hash is not checked */\n", {3}),
  ("javascript_synchronous_signer_accepts_a_helper_that_ended_with_an_error_status", "a synchronous signer that reads the answer of a helper that failed", JAVASCRIPT_MESSAGE_SIGNERS_FILE, JS_SIGNER_STATUS_LINE,
   "  if (false /* MUTATION: the exit status is not looked at */) {\n", {3}),
  ("javascript_synchronous_signer_gives_a_time_out_another_reason", "a synchronous signer whose time out looks like any other failure", JAVASCRIPT_MESSAGE_SIGNERS_FILE, JS_SIGNER_TIMEOUT_TEXT,
   'if (code_of_the_problem === "ETIMEDOUT") { throw new OneIdIdentitySignerRefused("helper_failed", /* MUTATION: another reason */', {3}),
  ("javascript_synchronous_signer_gives_a_missing_helper_another_reason", "a synchronous signer whose missing helper looks like any other failure", JAVASCRIPT_MESSAGE_SIGNERS_FILE, JS_SIGNER_NOT_AVAILABLE_TEXT,
   'throw new OneIdIdentitySignerRefused("helper_failed", /* MUTATION: another reason */\n      (code_of_the_problem === "ENOENT"', {3}),
  ("javascript_synchronous_signer_counts_names_of_the_object_prototype_as_known_error_codes", "a synchronous signer that looks an error code up in a table that has inherited names", JAVASCRIPT_MESSAGE_SIGNERS_FILE, JS_SIGNER_REASON_LOOKUP_TEXT,
   '      const reason_code_of_the_refusal = REASON_CODES_BY_THE_ERROR_CODE_OF_THE_HELPER[error_code_of_the_helper] ?? "helper_reported_an_error";  // MUTATION: inherited names count as known\n', {3}),
  # EQUIVALENT MUTANT, FOUND BY THE FIRST RUN OF THIS ENTRY (2026-12-17) AND NOT RELABELLED: removing ONLY the object check of the synchronous twin changes nothing that any caller can see, because the answer reader that
  # the twin hands the answer to (`make_the_message_signature_from_the_answer_of_the_one_id_signer`, shared with the asynchronous route) repeats the same check and gives the same refusal with the same reason code.
  # The defect that is NOT equivalent is that BOTH places fail to look, which is what the definition below plants.
  ("javascript_synchronous_signer_accepts_an_answer_that_is_not_an_object_and_its_answer_reader_does_not_look_either", "a synchronous signer that goes on with an answer that is not a JSON object, and an answer reader that does not look either",
   JAVASCRIPT_MESSAGE_SIGNERS_FILE, JS_SIGNER_OBJECT_LINE, "  if (false /* MUTATION: the answer is not checked */) {\n", {3},
   ((JS_SHARED_READER_OBJECT_LINE, '  if (false /* MUTATION: the answer is not checked here either */) {\n    throw new OneIdIdentitySignerRefused("signer_answer_is_not_a_json_object", "the answer of the 1id signer is not a JSON object");\n'),)),
  ("javascript_synchronous_signer_puts_any_error_code_of_the_helper_into_a_refusal", "a synchronous signer that repeats an error code of any form (a helper that says a PIN) in its refusal", JAVASCRIPT_MESSAGE_SIGNERS_FILE, JS_SIGNER_ERROR_CODE_PATTERN_TEXT,
   'if (typeof error_code_of_the_helper === "string" /* MUTATION: the form of the error code is not checked */) {', {3, 6}),
  ("javascript_synchronous_signer_lets_a_parse_error_out", "a synchronous signer that lets the error of the JSON reader out of the helper's answer", JAVASCRIPT_MESSAGE_SIGNERS_FILE, JS_SIGNER_PARSE_TEXT,
   "try { answer_of_the_helper = JSON.parse(text_that_the_helper_printed); } catch (_problem) { throw _problem; /* MUTATION: the parse error is not turned into a refusal */ }", {3}),
  ("javascript_synchronous_signer_compares_the_pinned_hash_with_the_case_as_written", "a synchronous signer that refuses a pinned hash in upper case digits", JAVASCRIPT_MESSAGE_SIGNERS_FILE, JS_SIGNER_LOWER_CASE_TEXT,
   "if (sha256_hexadecimal_of_the_helper_file_before_it_is_started !== String(pinned_helper_sha256_hexadecimal) /* MUTATION: upper case digits are refused */) {", {3}),
  ("javascript_synchronous_signer_checks_a_pin_that_is_null", "a synchronous signer that treats a null pin as a pin that no file matches", JAVASCRIPT_MESSAGE_SIGNERS_FILE, JS_SIGNER_NO_PIN_TEXT,
   "if (pinned_helper_sha256_hexadecimal === undefined /* MUTATION: null is a pin */) { return; }", {3}),
]


# ============================================================================================================================================ the gate's own side

HELPER_SEALING_MESSAGE_LINE = '  return LABEL_OF_THE_SEALING_MESSAGE + b"\\x00" + list_name.encode("utf-8") + b"\\x00" + salt_octets\n'
HELPER_ASSOCIATED_DATA_LINE = '  return f"{FORMAT_TEXT_OF_A_SEALED_FILE}|{backend_identifier}|{list_name}".encode("utf-8")\n'
HELPER_HKDF_LINE = "  return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt_octets, info=make_the_associated_data_octets(list_name)).derive(signature_octets)\n"
HELPER_TEXTBOOK_LENGTH_TEXT = "  if len(signature_octets) != octet_count:\n    return False\n"
HELPER_TEXTBOOK_RANGE_TEXT = "  if signature_integer >= modulus:\n    return False\n"
HELPER_TEXTBOOK_EXPONENT_LINE = '  recovered = pow(signature_integer, public_exponent, modulus).to_bytes(octet_count, "big")\n'
HELPER_TEXTBOOK_MESSAGE_LINE = "  digest_info = DIGEST_INFO_PREFIX_OF_SHA256 + hashlib.sha256(message_octets).digest()\n"
HELPER_TEXTBOOK_BLOCK_LINE = "  return recovered == expected\n"
HELPER_KEY_HASH_LINE = "  return hashlib.sha256(public_key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)).hexdigest()\n"
HELPER_OPEN_WITH_KEY_TEXT = ("  signature_octets = private_key.sign(make_the_sealing_message_octets(list_name, salt_octets), padding.PKCS1v15(), hashes.SHA256())\n"
                             "  return AESGCM(derive_the_sealing_key_octets(signature_octets, salt_octets, list_name)).decrypt(nonce_octets, ciphertext_and_tag_octets, make_the_associated_data_octets(list_name))\n")
HELPER_OPEN_WITH_SIGNATURE_TEXT = ('  ciphertext_and_tag_octets = base64.b64decode(sealed_document["ciphertext_and_tag_base64"], validate=True)\n'
                                   "  return AESGCM(derive_the_sealing_key_octets(signature_octets, salt_octets, list_name)).decrypt(nonce_octets, ciphertext_and_tag_octets, make_the_associated_data_octets(list_name))\n")
HELPER_DIGEST_LINE = "  return hashlib.sha256(TEXT_THAT_STARTS_THE_DIGEST_OF_A_SECRET + secret_octets).hexdigest()\n"
HELPER_FILE_NAME_LINE = '  return hashlib.sha256(list_name.encode("utf-8")).hexdigest() + ".sealed.json"\n'
HELPER_REVERSED_FORM_LINE = '    "the raw octets": octets, "the raw octets reversed": octets[::-1],\n'
HELPER_SCANNER_LINE = "  return [form_name for form_name, form_octets in list_the_written_forms_of_octets(octets).items() if form_octets in data]\n"
HELPER_DUPLICATE_NAME_LINE = "    if len(names) != len(set(names)):\n"
HELPER_RECORD_OPENING_EXCEPTION_LINE = "  except Exception:  # noqa: BLE001  (InvalidTag and the like)\n"
HELPER_CHAIN_LOADING_EXCEPTION_LINE = "  except (AttributeError, UnicodeEncodeError, ValueError):  # a chain that is not text, not ASCII or not PEM certificates: a refusal of the record, not an error of the checker\n"

# the lines of the checker of the real record that are `refuse_a_sealing_record_unless(<condition>, ...` and that each need a planted damage of check 8 to be seen
RECORD_CHECK_LINES_AND_WHAT_EACH_PROTECTS: List[Tuple[str, str, str]] = [
  ("the_record_has_other_members", '  refuse_a_sealing_record_unless(isinstance(record, dict) and set(record) == NAMES_OF_THE_MEMBERS_OF_A_SEALING_RECORD, "the record has other members than the format of the record says")\n',
   "a checker that accepts a record with members that the format does not know"),
  ("a_level_of_the_record_is_not_an_object", '    refuse_a_sealing_record_unless(isinstance(members, dict), f"{level_name} is not an object")\n', "a checker that goes on with a level of the record that is not an object"),
  ("the_identity_of_the_record_has_other_members", '  refuse_a_sealing_record_unless(set(record["identity"]) == NAMES_OF_THE_MEMBERS_OF_THE_IDENTITY_OF_A_SEALING_RECORD, "the identity of the record has other members than the format says")\n',
   "a checker that accepts an identity with other members"),
  ("the_key_machine_of_the_record_has_other_members", '  refuse_a_sealing_record_unless(set(record["key_machine"]) == NAMES_OF_THE_MEMBERS_OF_THE_KEY_MACHINE_OF_A_SEALING_RECORD, "the key machine of the record has other members than the format says")\n',
   "a checker that accepts a key machine with other members"),
  ("a_step_of_the_record_has_other_members", '    refuse_a_sealing_record_unless(set(record[step_name]) == NAMES_OF_THE_MEMBERS_OF_A_STEP_OF_A_SEALING_RECORD, f"{step_name} has other members than the format says")\n',
   "a checker that accepts a step with other members"),
  ("the_helper_version_report_has_other_members", '  refuse_a_sealing_record_unless(isinstance(record["key_machine"]["helper_version_report"], dict) and set(record["key_machine"]["helper_version_report"]) == NAMES_OF_THE_MEMBERS_OF_THE_HELPER_VERSION_REPORT,\n',
   "a checker that accepts a helper version report with other members"),
  ("the_record_format_is_not_the_expected_one", '  refuse_a_sealing_record_unless(record["record_format"] == NAME_OF_THE_RECORD_FORMAT, "the record format text is not the expected one")\n', "a checker that accepts another record format"),
  ("the_test_data_warning_is_missing", '  refuse_a_sealing_record_unless(isinstance(record["test_data_warning"], str) and record["test_data_warning"].startswith("TEST DATA"), "the record does not start its warning with TEST DATA")\n',
   "a checker that accepts a record without the TEST DATA warning"),
  ("the_sentences_about_what_the_record_shows_are_not_the_required_ones", '  refuse_a_sealing_record_unless(record["what_the_record_does_and_does_not_show"] == list(SENTENCES_THAT_THE_RECORD_MUST_SAY), "the sentences of the record about what it shows and does not show are not the required ones")\n',
   "a checker that accepts a record that overstates what it shows"),
  ("the_identity_urn_has_not_the_form_of_an_agent_identity", '  refuse_a_sealing_record_unless(isinstance(identity["agent_identity_urn"], str) and re.match(PATTERN_OF_THE_URN_OF_AN_AGENT_IDENTITY, identity["agent_identity_urn"]) is not None, "the identity URN has not the form of an agent identity")\n',
   "a checker that accepts a text that is not an agent identity URN"),
  ("the_device_type_is_not_the_expected_one", '  refuse_a_sealing_record_unless(identity["local_signing_device_type"] == expected_local_signing_device_type, f"the local signing device type of the identity is not {expected_local_signing_device_type}")\n',
   "a checker that accepts a record of another kind of device"),
  ("the_chain_of_the_identity_key_is_not_in_the_record", '  refuse_a_sealing_record_unless(isinstance(chains, dict) and identity["name_of_the_certificate_chain_whose_leaf_is_the_key"] in chains, "the chain that holds the identity key is not in the record")\n',
   "a checker that accepts a record that names a chain that it does not hold"),
  ("the_common_name_of_the_leaf_is_not_the_identity_urn", '  refuse_a_sealing_record_unless(len(common_names) == 1 and common_names[0].value == identity["agent_identity_urn"] == identity["leaf_certificate_subject_common_name"],\n',
   "a checker that accepts a leaf certificate of another identity"),
  ("the_hash_of_the_leaf_certificate_is_not_the_recorded_one", '  refuse_a_sealing_record_unless(hashlib.sha256(leaf_certificate.public_bytes(serialization.Encoding.DER)).hexdigest() == identity["sha256_hexadecimal_of_the_leaf_certificate_in_der_form"],\n',
   "a checker that accepts a hash that is not the hash of the leaf certificate"),
  ("the_record_was_made_outside_the_validity_of_the_certificate", '  refuse_a_sealing_record_unless(start_of_validity <= made_at <= end_of_validity, "the record was made outside the validity of the leaf certificate")\n',
   "a checker that accepts a record dated outside the validity of the certificate"),
  ("the_leaf_key_is_not_an_rsa_2048_key", '  refuse_a_sealing_record_unless(isinstance(leaf_public_key, rsa.RSAPublicKey) and leaf_public_key.key_size == 2048 and leaf_public_key.public_numbers().e == 65537, "the leaf key is not an RSA-2048 key with exponent 65537")\n',
   "a checker that accepts a leaf key of another kind or size"),
  ("the_sealed_file_text_is_not_text", '  refuse_a_sealing_record_unless(isinstance(record["sealed_file_text"], str), "the sealed file text is not text")\n', "a checker that goes on with a sealed file that is not text"),
  ("the_sealed_file_has_other_members", '  refuse_a_sealing_record_unless(isinstance(sealed_document, dict) and set(sealed_document) == set(NAMES_OF_THE_MEMBERS_OF_A_SEALED_FILE), "the sealed file has other members than the specification says")\n',
   "a checker that accepts a sealed file with other members"),
  ("the_sealed_file_names_another_format_or_backend", '  refuse_a_sealing_record_unless(sealed_document["format"] == FORMAT_TEXT_OF_A_SEALED_FILE and sealed_document["sealing_backend"] == IDENTIFIER_OF_THE_BACKEND, "the sealed file names another format or backend")\n',
   "a checker that accepts a sealed file of another backend"),
  ("the_sealed_file_is_for_another_list", '  refuse_a_sealing_record_unless(sealed_document["list_name"] == record["list_name"], "the sealed file is for another list than the record names")\n',
   "a checker that accepts a sealed file of another list"),
  ("the_sealed_file_names_another_identity_key", '  refuse_a_sealing_record_unless(sealed_document["identity_public_key_sha256_hexadecimal"] == key_hash, "the sealed file names another identity key than the leaf of the certificate chain")\n',
   "a checker that accepts a sealed file that names another key than the identity's"),
  ("a_member_of_the_sealed_file_has_the_wrong_length", '  refuse_a_sealing_record_unless(len(salt_octets) == SALT_OCTETS and len(base64.b64decode(sealed_document["nonce_base64"], validate=True)) == NONCE_OCTETS\n',
   "a checker that accepts a sealed file whose members have the wrong lengths"),
  ("the_signatures_and_the_times_do_not_match_in_number", '    refuse_a_sealing_record_unless(isinstance(step["signatures_base64"], list) and isinstance(step["seconds_per_signature"], list)\n',
   "a checker that accepts a step with another number of times than signatures"),
  ("a_time_of_a_signature_is_not_plausible", '      refuse_a_sealing_record_unless(isinstance(seconds, (int, float)) and not isinstance(seconds, bool) and 0 < seconds < MAXIMUM_SECONDS_THAT_A_SIGNATURE_OF_THE_RECORD_MAY_HAVE_TAKEN,\n',
   "a checker that accepts a signature that took no time or a day"),
  ("the_number_of_signatures_is_not_two_and_one", '  refuse_a_sealing_record_unless(len(record["step_one_sealing"]["signatures_base64"]) == 2 and len(record["step_two_opening"]["signatures_base64"]) == 1, "the record must hold two signatures of step one and one of step two")\n',
   "a checker that accepts a record with another number of signatures"),
  ("the_signatures_are_not_all_the_same", '  refuse_a_sealing_record_unless(len(set(signature_texts)) == 1, "the signatures of the two steps are not all the same")\n', "a checker that accepts signatures that differ (a non-deterministic key)"),
  ("the_signature_does_not_verify_under_the_leaf_key", '  refuse_a_sealing_record_unless(verify_an_rsassa_pkcs1_v1_5_sha256_signature_with_the_textbook_algorithm(leaf_numbers.n, leaf_numbers.e, sealing_message_octets, signature_octets),\n',
   "a checker that accepts a signature that the identity key did not make"),
  ("the_digests_of_the_steps_are_not_the_digest_of_the_opened_value", '  refuse_a_sealing_record_unless(record["step_one_sealing"]["digest_of_the_test_value"] == digest_of_the_plaintext == record["step_two_opening"]["digest_of_the_test_value"],\n',
   "a checker that accepts steps that report another value than the sealed file opens to"),
  ("the_value_that_was_sealed_is_written_in_the_record", '    refuse_a_sealing_record_unless(not find_the_written_forms_of_octets_in(record_bytes, octets), f"{what} is written in the record")\n',
   "a checker that accepts a record that holds the secret or the sealing key"),
  ("a_step_has_no_process_identifier", '    refuse_a_sealing_record_unless(isinstance(step["process_identifier"], int) and not isinstance(step["process_identifier"], bool) and step["process_identifier"] > 0, f"{step_name} has no process identifier")\n',
   "a checker that accepts a step without a process identifier"),
  ("a_step_has_no_duration", '    refuse_a_sealing_record_unless(isinstance(step["seconds_for_the_whole_step"], (int, float)) and not isinstance(step["seconds_for_the_whole_step"], bool) and step["seconds_for_the_whole_step"] > 0,\n',
   "a checker that accepts a step without a duration"),
  ("both_steps_ran_in_the_same_process", '  refuse_a_sealing_record_unless(one["process_identifier"] != two["process_identifier"], "the two steps ran in the same process")\n',
   "a checker that accepts a record whose two steps ran in one process, so that nothing was opened again in a new process"),
  ("the_processes_did_not_run_one_after_the_other", '  refuse_a_sealing_record_unless(started_one <= finished_one <= started_two <= finished_two, "the two processes did not run one after the other")\n',
   "a checker that accepts steps that overlap or run in the wrong order"),
  ("the_record_was_made_before_its_second_step_ended", '  refuse_a_sealing_record_unless(finished_two <= made_at, "the record says it was made before its second step ended")\n', "a checker that accepts a record dated before it was made"),
  ("the_signatures_were_made_outside_the_validity_of_the_certificate", '  refuse_a_sealing_record_unless(start_of_validity <= started_one and finished_two <= end_of_validity, "the signatures were made outside the validity of the leaf certificate")\n',
   "a checker that accepts signatures made when the certificate was not valid"),
  ("the_helper_version_report_is_not_one_of_the_1id_helper", '  refuse_a_sealing_record_unless(helper_report["binary"] == "oneid-enroll" and isinstance(helper_report["version"], str) and helper_report["version"] != "", "the helper version report is not one of the 1id helper")\n',
   "a checker that accepts a record made with another program than the 1id helper"),
  ("the_helper_file_hash_is_not_a_sha256", '  refuse_a_sealing_record_unless(re.match(r"[0-9a-f]{64}\\Z", str(helper_report["sha256_hexadecimal_of_the_helper_file"])) is not None, "the helper file hash is not a SHA-256")\n',
   "a checker that accepts a helper file hash that is not a SHA-256"),
  ("the_pinned_hash_is_not_the_hash_of_the_helper_file", '  refuse_a_sealing_record_unless(record["pinned_helper_sha256_hexadecimal"] == helper_report["sha256_hexadecimal_of_the_helper_file"], "the hash that the run pinned is not the hash of the helper file that ran")\n',
   "a checker that accepts a run that pinned another helper than the one that ran"),
  ("the_key_machine_is_not_described", '  refuse_a_sealing_record_unless(isinstance(key_machine["machine_alias"], str) and key_machine["machine_alias"] != "" and isinstance(key_machine["machine"], dict) and key_machine["machine"], "the key machine is not described")\n',
   "a checker that accepts a record that does not say which machine it was made on"),
  ("the_files_that_ran_are_not_listed_in_the_form_of_the_record", '  refuse_a_sealing_record_unless(isinstance(code_hashes, dict) and set(code_hashes) == {"sha256_hexadecimal_of_each_file_by_path"} and isinstance(code_hashes["sha256_hexadecimal_of_each_file_by_path"], dict),\n',
   "a checker that accepts a record that lists the files that ran in another form"),
  ("a_file_that_must_be_hashed_is_not_hashed", '    refuse_a_sealing_record_unless(required_path in hashes_by_path, f"the record does not hash {required_path}")\n', "a checker that accepts a record that does not hash the backend"),
  ("a_file_that_ran_is_not_in_the_tree", '    refuse_a_sealing_record_unless(path_in_the_tree.is_file(), f"a file that ran is not in the tree: {relative_path}")\n', "a checker that accepts a record of files that are not in the tree"),
  ("a_file_of_the_tree_is_not_the_file_that_ran", '    refuse_a_sealing_record_unless(hashlib.sha256(path_in_the_tree.read_bytes()).hexdigest() == recorded_hash, f"a file of the tree is not the file that ran: {relative_path}")\n',
   "a checker that accepts a record made with other files than the ones of the tree"),
  ("the_level_b_record_names_another_identity", '    refuse_a_sealing_record_unless(level_b_identity["agent_identity_urn"] == identity["agent_identity_urn"]\n', "a checker that accepts a record of another identity than the one of the C6.9 record"),
]


def make_the_definitions_of_the_record_checker() -> List[Tuple]:
  definitions: List[Tuple] = []
  for short_name, old_line, what_it_stands_for in RECORD_CHECK_LINES_AND_WHAT_EACH_PROTECTS:
    definitions.append((f"gate_record_checker_{short_name}_is_not_checked", what_it_stands_for, GATE_HELPERS_FILE, old_line,
                        make_a_record_check_line_that_always_passes(old_line, "this check can no longer refuse"), {8}))
  return definitions


DEFINITIONS_OF_THE_GATES_OWN_SIDE: List[Tuple] = [
  # ---- the gate's own sealing: what it opens the library's files with (check 2 is the first check that opens a file)
  ("gate_oracle_sealing_message_has_another_separator", "an oracle whose sealing message is not the specified one, so that it would call a wrong library right", GATE_HELPERS_FILE, HELPER_SEALING_MESSAGE_LINE,
   make_a_python_line_with_one_part_changed(HELPER_SEALING_MESSAGE_LINE, '+ b"\\x00" + salt_octets', '+ b"\\x01" + salt_octets', "another separator before the salt"), {2}),
  ("gate_oracle_associated_data_has_another_form", "an oracle whose associated data is not the specified one", GATE_HELPERS_FILE, HELPER_ASSOCIATED_DATA_LINE,
   make_a_python_line_with_one_part_changed(HELPER_ASSOCIATED_DATA_LINE, "{FORMAT_TEXT_OF_A_SEALED_FILE}|", "{FORMAT_TEXT_OF_A_SEALED_FILE},", "a comma instead of the bar"), {2}),
  ("gate_oracle_key_derivation_uses_sha1", "an oracle whose key derivation is not the specified one", GATE_HELPERS_FILE, HELPER_HKDF_LINE,
   make_a_python_line_with_one_part_changed(HELPER_HKDF_LINE, "hashes.SHA256()", "hashes.SHA1()", "SHA-1"), {2}),
  ("gate_oracle_digest_of_a_secret_starts_with_another_text", "an oracle that digests the secret differently from the drivers", GATE_HELPERS_FILE, HELPER_DIGEST_LINE,
   make_a_python_line_with_one_part_changed(HELPER_DIGEST_LINE, "TEXT_THAT_STARTS_THE_DIGEST_OF_A_SECRET + secret_octets", "secret_octets", "no text before the secret"), {2}),
  ("gate_oracle_file_name_of_a_list_is_another", "an oracle that looks for the sealed file of a list under another name", GATE_HELPERS_FILE, HELPER_FILE_NAME_LINE,
   make_a_python_line_with_one_part_changed(HELPER_FILE_NAME_LINE, ".hexdigest() +", ".hexdigest()[:63] +", "a file name of 63 digits"), {2}),
  ("gate_oracle_key_hash_is_of_another_encoding", "an oracle that hashes the PKCS#1 encoding of the key instead of its SubjectPublicKeyInfo", GATE_HELPERS_FILE, HELPER_KEY_HASH_LINE,
   make_a_python_line_with_one_part_changed(HELPER_KEY_HASH_LINE, "serialization.PublicFormat.SubjectPublicKeyInfo", "serialization.PublicFormat.PKCS1", "another encoding"), {2}),
  ("gate_oracle_opening_with_a_key_ignores_the_associated_data", "an oracle that opens a sealed file without the associated data", GATE_HELPERS_FILE, HELPER_OPEN_WITH_KEY_TEXT,
   HELPER_OPEN_WITH_KEY_TEXT.replace("make_the_associated_data_octets(list_name))\n", "None)  # MUTATION: no associated data\n"), {2}),
  ("gate_oracle_opening_with_a_signature_ignores_the_associated_data", "an oracle that opens a sealed file from a signature without the associated data", GATE_HELPERS_FILE, HELPER_OPEN_WITH_SIGNATURE_TEXT,
   HELPER_OPEN_WITH_SIGNATURE_TEXT.replace("make_the_associated_data_octets(list_name))\n", "None)  # MUTATION: no associated data\n"), {2, 4, 5, 7}),
  # ---- the gate's own textbook check of an RSASSA-PKCS1-v1_5 signature (used by the record; its controls are in check 8)
  ("gate_oracle_textbook_check_does_not_check_the_length_of_the_signature", "a textbook check that accepts a signature with a leading zero octet", GATE_HELPERS_FILE, HELPER_TEXTBOOK_LENGTH_TEXT,
   "  if False:  # MUTATION: the length of the signature is not checked\n    return False\n", {8}),
  ("gate_oracle_textbook_check_does_not_check_the_range_of_the_signature", "a textbook check that accepts a signature that is not below the modulus (RFC 8017 section 8.2.2)", GATE_HELPERS_FILE, HELPER_TEXTBOOK_RANGE_TEXT,
   "  if False:  # MUTATION: the range of the signature is not checked\n    return False\n", {8}),
  # these two make the textbook check REJECT every honest signature. The first check that puts an honest signature through the textbook check is check 4 (the signature of the SDK over a sealing message;
  # check 2 opens with the `cryptography` package, not with the textbook check), and the driver stops at the first failing check: so the verdict is check 4 and not 2 or 7 (found 2026-12-17 by the first run
  # of this entry: "check 4: AssertionError: the SDK's signature over a sealing message does not verify")
  ("gate_oracle_textbook_check_uses_another_exponent", "a textbook check that raises to another power, so that no honest signature verifies", GATE_HELPERS_FILE, HELPER_TEXTBOOK_EXPONENT_LINE,
   make_a_python_line_with_one_part_changed(HELPER_TEXTBOOK_EXPONENT_LINE, "public_exponent, modulus", "3, modulus", "the exponent 3"), {4}),
  ("gate_oracle_textbook_check_ignores_the_message", "a textbook check that verifies against the digest of an empty message", GATE_HELPERS_FILE, HELPER_TEXTBOOK_MESSAGE_LINE,
   make_a_python_line_with_one_part_changed(HELPER_TEXTBOOK_MESSAGE_LINE, "hashlib.sha256(message_octets)", "hashlib.sha256(b\"\")", "the message is ignored"), {4}),
  ("gate_oracle_textbook_check_compares_only_the_end_of_the_block", "a textbook check that looks at the digest and not at the padding (the Bleichenbacher weakness)", GATE_HELPERS_FILE, HELPER_TEXTBOOK_BLOCK_LINE,
   "  return recovered[-len(digest_info):] == digest_info  # MUTATION: only the end of the block is compared\n", {8}),
  # ---- the scanner for written forms of a secret (check 8 plants every form)
  ("gate_oracle_scanner_does_not_reverse_the_reversed_form", "a scanner whose `reversed` form is not reversed", GATE_HELPERS_FILE, HELPER_REVERSED_FORM_LINE,
   make_a_python_line_with_one_part_changed(HELPER_REVERSED_FORM_LINE, "octets[::-1]", "octets", "the reversed form is not reversed"), {8}),
  ("gate_oracle_scanner_finds_nothing", "a scanner that never finds a secret in a text, so that every check that looks for a leak passes", GATE_HELPERS_FILE, HELPER_SCANNER_LINE,
   "  return []  # MUTATION: nothing is ever found\n", {8}),
  ("gate_oracle_strict_json_reader_accepts_a_duplicate_member_name", "a reader that takes the last of two members of the same name", GATE_HELPERS_FILE, HELPER_DUPLICATE_NAME_LINE,
   make_a_python_condition_line_that_is_never_true(HELPER_DUPLICATE_NAME_LINE, "a duplicate member name is accepted"), {8}),
  ("gate_record_checker_lets_the_error_of_the_opening_out", "a checker whose failure to open the sealed file is an error of the checker and not a refusal of the record", GATE_HELPERS_FILE, HELPER_RECORD_OPENING_EXCEPTION_LINE,
   make_a_python_line_with_one_part_changed(HELPER_RECORD_OPENING_EXCEPTION_LINE, "except Exception:", "except ValueError:", "the authentication failure is not turned into a refusal"), {8}),
  ("gate_record_checker_lets_the_error_of_the_certificate_reader_out", "a checker whose failure to read a certificate chain is an error of the checker and not a refusal of the record", GATE_HELPERS_FILE, HELPER_CHAIN_LOADING_EXCEPTION_LINE,
   make_a_python_line_with_one_part_changed(HELPER_CHAIN_LOADING_EXCEPTION_LINE, "except (AttributeError, UnicodeEncodeError, ValueError):", "except AttributeError:", "the reader's ValueError is not turned into a refusal"), {8}),
] + make_the_definitions_of_the_record_checker()
