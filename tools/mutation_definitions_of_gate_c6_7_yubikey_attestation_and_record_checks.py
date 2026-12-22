"""The planted defects of gate C6.7 in THE GATE ITSELF, in the code that judges the record of a YubiKey (DECISIONS F76), as data for tools/mutation_checks_of_the_phase_6_gates.py (entry c6_7_gate_yubikey_checks).
The entry c6_7 plants defects in the LIBRARY that the records are the oracle of; this entry breaks the ORACLE: the gate's own DER reader, its textbook RSA, its pin of the Yubico root, its checks of names,
validity, key, facts and signer, and each `require` that judges the form of the device member of a YubiKey record. A gate that is wrong in the same way as the thing that it judges is a gate that cannot
fail, and a `require` that nothing tests is a `require` that may be switched off without anyone seeing it: each one that has a planted-damage control in check 6 is switched off here, and the control must
see it. The checks run in order and a run stops at the first one that fails; the expectation says which one that is (2: the real record is judged wrongly; 6: only a planted damage shows it).

Not planted, and why (so that nobody plants them again; the first reading of the gate found these):
  the second verification of each certificate signature with the `cryptography` package (OpenSSL): the gate's own textbook RSA refuses the same damage first, so no consistent damage is seen by only one
  of them (the control that damages a signature expects the text of the textbook verifier, which is what makes the textbook verifier's `return True` visible);
  `len(signature_octets) != modulus_length_in_octets` and `signature_integer >= modulus` of the textbook RSA: the damage that the controls plant (one bit of the last octet) changes neither, and no honest
  certificate meets them; the same wrong signature is refused later by the comparison of the encoded message;
  the common name of the ROOT certificate: the root is pinned by the SHA-256 of its whole DER form, which implies its name, so a root with another name cannot reach that `require` with the real pin, and
  with a forger's root pinned the name is the one thing that the forger copies (a control would have to plant a root that is pinned and misnamed: it is refused by the check of the hash first);
  the requirements that a certificate has the form of RFC 5280 (a sequence of three, unused bits of a bit string, the fields of the part to be signed, an extension that occurs twice, a time that is neither a
  UTCTime nor a GeneralizedTime, a PEM that is not base64) and that an extension is missing or has the wrong number of octets: each refuses an input that no honest record contains and that the controls do not
  plant, and the real record passes them with them switched off (they are the gate's own reader refusing what it cannot read; the reader is exercised by the three real certificates and by the forged ones);
  the RSA key requirement (at least 2048 bits, exponent 65537): a weaker key in a forged chain would have to be signed under a pinned forger's root, so it is the forger's choice and not a damage to a
  record that the gate has to see; the three real keys are of 2048 bits;
  `facts["serial_number"] > 0`: the serial number of a record is the one in the certificate, compared before, and the control that changes it changes it to another positive number;
  the form-factor octet (a missing extension raises a TypeError, a crash that no honest record reaches);
  the helper-kind form requirements are planted through the helper variant that the gate makes of the real record (the real record was signed by a PIV command): if the real record is ever replaced by
  one that the helper signed, the definitions of the PIV command branch will find no real record to meet and must be planted again with a variant of the other kind (the gate says so in its docstring).
"""
from __future__ import annotations

from typing import List, Tuple

FILE_OF_GATE_C6_7 = "gates/gate_c6_7_level_b_proof_signed_by_a_real_hardware_key_checked_again_offline.py"
CHECK_OF_C6_7_THE_RECORD_IS_JUDGED_WRONGLY_THOUGH_IT_IS_THE_REAL_ONE = 2
CHECK_OF_C6_7_ONLY_A_PLANTED_DAMAGE_SHOWS_IT = 6
FORM = CHECK_OF_C6_7_ONLY_A_PLANTED_DAMAGE_SHOWS_IT
REAL = CHECK_OF_C6_7_THE_RECORD_IS_JUDGED_WRONGLY_THOUGH_IT_IS_THE_REAL_ONE

# (name, what real defect it stands for, file, old text that appears once, new text, the check that must fail first)
MutationDefinitionOfTheGate = Tuple[str, str, str, str, str, int]

DEFINITIONS_OF_THE_YUBIKEY_CHECKS_OF_GATE_C6_7: List[MutationDefinitionOfTheGate] = [
  # ------------------------------------------------------------------------------------------------------------------------------------------------------------ the textbook RSA (check 2 and check 6)
  ("yubikey_gate_the_rsa_verification_uses_the_public_exponent_3", "the textbook RSA raises the signature to the third power: no real certificate signature verifies",
   FILE_OF_GATE_C6_7, "pow(signature_integer, public_exponent, modulus).to_bytes(modulus_length_in_octets, \"big\")", "pow(signature_integer, 3, modulus).to_bytes(modulus_length_in_octets, \"big\")  # MUTATION", REAL),
  ("yubikey_gate_the_rsa_padding_has_one_octet_less", "the textbook RSA expects one octet of 0xFF less than the standard padding has: no real certificate signature verifies",
   FILE_OF_GATE_C6_7, 'b"\\xff" * (modulus_length_in_octets - len(suffix) - 3)', 'b"\\xff" * (modulus_length_in_octets - len(suffix) - 2)', REAL),
  ("yubikey_gate_the_rsa_digest_info_header_is_left_out", "the textbook RSA expects the bare hash and not the DigestInfo of SHA-256 after the padding: no real certificate signature verifies",
   FILE_OF_GATE_C6_7, "suffix = OCTETS_OF_THE_DIGEST_INFO_HEADER_OF_SHA256 + hashlib.sha256(signed_octets).digest()", "suffix = hashlib.sha256(signed_octets).digest()  # MUTATION", REAL),
  ("yubikey_gate_the_rsa_verification_says_yes_to_every_signature", "the textbook RSA accepts every signature that has the right length: a certificate whose signature was damaged is accepted by it",
   FILE_OF_GATE_C6_7, "  return encoded_message == expected_message\n", "  return True  # MUTATION\n", FORM),

  # ------------------------------------------------------------------------------------------------------------------------------------------------------------ the DER reader (check 2 and check 6)
  ("yubikey_gate_a_der_length_of_several_octets_is_read_little_endian", "the DER reader reads a long-form length with the least significant octet first: no real certificate can be read",
   FILE_OF_GATE_C6_7, 'length = int.from_bytes(octets[position + 2: position + 2 + number_of_length_octets], "big")', 'length = int.from_bytes(octets[position + 2: position + 2 + number_of_length_octets], "little")  # MUTATION', REAL),
  ("yubikey_gate_an_object_identifier_arc_has_eight_bits", "the object identifier decoder takes 8 bits per octet and not 7: the extensions of Yubico and the key algorithms are not recognised",
   FILE_OF_GATE_C6_7, "    value = (value << 7) | (octet & 0x7F)\n", "    value = (value << 8) | (octet & 0x7F)  # MUTATION\n", REAL),
  ("yubikey_gate_a_generalized_time_is_read_a_hundred_years_early", "a GeneralizedTime (the end of every validity here) is read as 1952: every real certificate had expired",
   FILE_OF_GATE_C6_7, "    year, rest = int(text[0:4]), text[4:14]\n", "    year, rest = int(text[0:4]) - 100, text[4:14]  # MUTATION\n", REAL),
  ("yubikey_gate_a_utc_time_is_always_read_in_the_1900s", "a UTCTime (the start of every validity here) of the years below 50 is read as 19xx: a signing time in 2001 is then inside the validity",
   FILE_OF_GATE_C6_7, "    year, rest = (2000 + two_digit_year if two_digit_year < 50 else 1900 + two_digit_year), text[2:12]\n", "    year, rest = 1900 + two_digit_year, text[2:12]  # MUTATION\n", FORM),
  ("yubikey_gate_the_second_integer_of_a_der_signature_is_the_first_again", "the signer's DER signature is read as (r, r): the signature that the signer returned is not the recorded one",
   FILE_OF_GATE_C6_7, '  return int.from_bytes(integers[0][1], "big"), int.from_bytes(integers[1][1], "big")\n', '  return int.from_bytes(integers[0][1], "big"), int.from_bytes(integers[0][1], "big")  # MUTATION\n', REAL),

  # ------------------------------------------------------------------------------------------------------------------------------------------------------------ the facts of the certificate (check 2 and check 6)
  ("yubikey_gate_the_firmware_version_is_read_backwards", "the three octets of the firmware version are read in the other order: the version differs from the one that the record states",
   FILE_OF_GATE_C6_7, 'f"{firmware_octets[0]}.{firmware_octets[1]}.{firmware_octets[2]}"', 'f"{firmware_octets[2]}.{firmware_octets[1]}.{firmware_octets[0]}"', REAL),
  ("yubikey_gate_the_serial_number_includes_the_der_header", "the serial number is read with the tag and the length of its DER INTEGER: the number differs from the one that the record states",
   FILE_OF_GATE_C6_7, '"serial_number": int.from_bytes(serial_octets[2:], "big")', '"serial_number": int.from_bytes(serial_octets[1:], "big")', REAL),
  ("yubikey_gate_the_pin_policy_is_read_from_the_touch_policy_octet", "the PIN policy is read from the octet of the touch policy (the real key has the same code for both, so only a certificate with two different codes shows it)",
   FILE_OF_GATE_C6_7, '    "personal_identification_number_policy_code": policy_octets[0],\n', '    "personal_identification_number_policy_code": policy_octets[1],  # MUTATION\n', FORM),

  # ------------------------------------------------------------------------------------------------------------------------------------------------------------ the chain: the pin, the names, the issuers, the validity, the key, the facts (check 6)
  ("yubikey_gate_the_root_certificate_is_not_pinned", "the root certificate of the record is not compared with the pinned Yubico root: a chain that a forger made with a root of his own is accepted",
   FILE_OF_GATE_C6_7, "  require(hash_of_the_root == SHA256_OF_THE_DER_FORM_OF_THE_YUBICO_PIV_ROOT_CERTIFICATE_SERIAL_263751,", "  require(True,", FORM),
  ("yubikey_gate_the_hash_of_the_root_in_the_record_is_not_compared", "the record's own hash of its root certificate is not compared with the hash of the certificate that it holds",
   FILE_OF_GATE_C6_7, '  require(attestation["sha256_hexadecimal_of_the_yubico_piv_root_certificate_in_der_form"] == hash_of_the_root,', "  require(True,", FORM),
  ("yubikey_gate_the_name_of_the_attestation_certificate_is_not_checked", "the first certificate need not be the attestation certificate of slot 9a: the intermediate certificate can take its place",
   FILE_OF_GATE_C6_7, '  require(leaf["subject_common_names"] == [COMMON_NAME_OF_THE_ATTESTATION_CERTIFICATE_OF_PIV_SLOT_9A],', "  require(True,", FORM),
  ("yubikey_gate_the_name_of_the_intermediate_certificate_is_not_checked", "the second certificate need not be the intermediate certificate of Yubico",
   FILE_OF_GATE_C6_7, '  require(intermediate["subject_common_names"] == [COMMON_NAME_OF_THE_ATTESTATION_INTERMEDIATE_CERTIFICATE_OF_A_YUBIKEY],', "  require(True,", FORM),
  ("yubikey_gate_the_issuer_of_the_attestation_certificate_is_not_compared", "the attestation certificate may name another issuer than the intermediate certificate",
   FILE_OF_GATE_C6_7, '  require(leaf["issuer_der"] == intermediate["subject_der"],', "  require(True,", FORM),
  ("yubikey_gate_the_issuer_of_the_intermediate_certificate_is_not_compared", "the intermediate certificate may name another issuer than the root",
   FILE_OF_GATE_C6_7, '  require(intermediate["issuer_der"] == root["subject_der"],', "  require(True,", FORM),
  ("yubikey_gate_the_root_need_not_be_self_issued", "the root certificate may name another issuer than itself",
   FILE_OF_GATE_C6_7, '  require(root["issuer_der"] == root["subject_der"],', "  require(True,", FORM),
  ("yubikey_gate_the_validity_is_checked_for_the_attestation_certificate_only", "only the first of the three certificates is checked to be valid when the device signed: an expired root is accepted",
   FILE_OF_GATE_C6_7, "  for certificate, description in zip((leaf, intermediate, root), descriptions):\n", "  for certificate, description in zip((leaf,), descriptions):  # MUTATION\n", FORM),
  ("yubikey_gate_the_end_of_the_validity_is_not_checked", "a certificate that had expired when the device signed is accepted",
   FILE_OF_GATE_C6_7, '    require(certificate["not_before_unix_seconds"] <= signed_at <= certificate["not_after_unix_seconds"],', '    require(certificate["not_before_unix_seconds"] <= signed_at,', FORM),
  ("yubikey_gate_the_start_of_the_validity_is_not_checked", "a certificate that was not yet valid when the device signed is accepted",
   FILE_OF_GATE_C6_7, '    require(certificate["not_before_unix_seconds"] <= signed_at <= certificate["not_after_unix_seconds"],', '    require(signed_at <= certificate["not_after_unix_seconds"],', FORM),
  ("yubikey_gate_the_attested_key_is_not_compared_with_the_key_of_the_record", "the attestation may be of another key than the key that signed: a record can borrow the attestation of any YubiKey",
   FILE_OF_GATE_C6_7, "  require(read_the_p256_public_point_of_a_parsed_certificate_or_raise(leaf) == record_key_point,", "  require(True,", FORM),
  ("yubikey_gate_the_facts_of_the_record_are_not_compared_with_the_certificate", "the record may state a serial number, a firmware or a policy that the certificate does not state",
   FILE_OF_GATE_C6_7, '  require(attestation["facts_that_the_attestation_certificate_states"] == facts,', "  require(True,", FORM),
  ("yubikey_gate_the_serial_number_that_the_helper_reported_is_not_compared", "the helper may have signed with another YubiKey than the one that was attested",
   FILE_OF_GATE_C6_7, '    require(str(device["signer"]["serial_number_in_the_answer"]) == str(facts["serial_number"]),', "    require(True,", FORM),
  ("yubikey_gate_the_signature_of_the_signer_is_not_compared_with_the_recorded_signature", "the record's r and s may be another signature than the one that the signer returned",
   FILE_OF_GATE_C6_7, '  require(len(recorded_octets) == 64 and (signature_r, signature_s) == (int.from_bytes(recorded_octets[:32], "big"), int.from_bytes(recorded_octets[32:], "big")),', "  require(True,", FORM),

  # ------------------------------------------------------------------------------------------------------------------------------------------------------------ the wiring of check 2 (the controls meet the same function)
  ("yubikey_gate_the_attestation_is_not_checked_for_a_yubikey_record", "check 2 does not look at the attestation chain of a YubiKey record at all (the facts are copied from the record)",
   FILE_OF_GATE_C6_7, '    facts_of_the_record["attestation_facts"] = check_the_attestation_chain_of_a_yubikey_record_or_raise(record)\n',
   '    facts_of_the_record["attestation_facts"] = {"facts_that_the_attestation_certificate_states": record["device"]["attestation"]["facts_that_the_attestation_certificate_states"], "sha256_hexadecimal_of_the_pinned_root_certificate": "0" * 64}  # MUTATION\n', FORM),
  ("yubikey_gate_the_signature_of_the_signer_is_not_checked_for_a_yubikey_record", "check 2 does not compare the signature that the signer returned with the recorded one",
   FILE_OF_GATE_C6_7, '    facts_of_the_record["signature_of_the_signer_facts"] = check_that_the_signature_of_the_signer_is_the_recorded_signature_or_raise(record)\n',
   '    facts_of_the_record["signature_of_the_signer_facts"] = {}  # MUTATION\n', FORM),
  ("yubikey_gate_no_record_is_taken_for_a_yubikey_record_in_check_2", "check 2 takes no record for a YubiKey record: neither the signer nor the attestation is looked at",
   FILE_OF_GATE_C6_7, '  if record["device"]["kind"] == NAME_OF_THE_DEVICE_KIND_OF_A_YUBIKEY:\n    facts_of_the_record["signature_of_the_signer_facts"]', '  if False:  # MUTATION\n    facts_of_the_record["signature_of_the_signer_facts"]', REAL),

  # ------------------------------------------------------------------------------------------------------------------------------------------------------------ the form of the device member of a YubiKey record (check 6; the controls plant the damage in check 6)
  ("yubikey_gate_the_session_may_have_created_the_key", "a YubiKey record may say that the session created the key in the device (a key that the session made is not a key that existed)",
   FILE_OF_GATE_C6_7, '  require(device["key_was_created_in_the_device_by_the_session"] is False and device["the_key_stays_in_the_device"] is True,', "  require(True,", FORM),
  ("yubikey_gate_the_record_may_say_that_the_key_is_enrolled_to_an_identity", "the member that says whether the key is a 1id identity's key may say that it is",
   FILE_OF_GATE_C6_7, '  require(device["the_key_is_enrolled_to_a_1id_identity"] is False and TEXT_THAT_A_YUBIKEY_RECORD_MUST_CONTAIN_TO_SAY_THAT_THE_KEY_IS_NOT_AN_IDENTITYS_KEY in record["what_the_record_does_and_does_not_show"],',
   '  require(TEXT_THAT_A_YUBIKEY_RECORD_MUST_CONTAIN_TO_SAY_THAT_THE_KEY_IS_NOT_AN_IDENTITYS_KEY in record["what_the_record_does_and_does_not_show"],', FORM),
  ("yubikey_gate_the_record_need_not_say_in_words_that_the_key_is_not_an_identitys_key", "the words that say that the key is not the key of a 1id identity may be missing from the record",
   FILE_OF_GATE_C6_7, '  require(device["the_key_is_enrolled_to_a_1id_identity"] is False and TEXT_THAT_A_YUBIKEY_RECORD_MUST_CONTAIN_TO_SAY_THAT_THE_KEY_IS_NOT_AN_IDENTITYS_KEY in record["what_the_record_does_and_does_not_show"],',
   '  require(device["the_key_is_enrolled_to_a_1id_identity"] is False,', FORM),
  ("yubikey_gate_the_signing_time_may_be_missing", "the time at which the device signed may be missing or not a number",
   FILE_OF_GATE_C6_7, '  require(isinstance(device["signed_at_unix_seconds"], int) and not isinstance(device["signed_at_unix_seconds"], bool),', "  require(True,", FORM),
  ("yubikey_gate_the_piv_slot_may_be_another", "the record may be of a key of another PIV slot than 9a",
   FILE_OF_GATE_C6_7, '  require(device["piv_slot"] == expectations["piv_slot"],', "  require(True,", FORM),
  ("yubikey_gate_the_device_may_have_any_members", "the device member may have members that the gate does not know",
   FILE_OF_GATE_C6_7, "  require(set(device.keys()) == NAMES_OF_THE_MEMBERS_OF_THE_DEVICE_OF_A_YUBIKEY_RECORD,", "  require(True,", FORM),
  ("yubikey_gate_the_attestation_may_have_any_members", "the attestation member may have members that the gate does not know",
   FILE_OF_GATE_C6_7, "  require(isinstance(attestation, dict) and set(attestation.keys()) == NAMES_OF_THE_MEMBERS_OF_THE_ATTESTATION_OF_A_YUBIKEY_RECORD,", "  require(isinstance(attestation, dict),", FORM),
  ("yubikey_gate_the_source_of_the_root_need_not_say_that_it_is_trusted_on_first_use", "the record need not say that the Yubico root is trusted on first use",
   FILE_OF_GATE_C6_7, '"trusted on first use" in attestation["source_of_the_yubico_piv_root_certificate_text"],', "True,", FORM),
  ("yubikey_gate_the_commands_need_not_be_the_three_read_only_commands", "the attestation session may have sent other commands than SELECT, ATTEST and GET DATA (for example one that generates a key)",
   FILE_OF_GATE_C6_7, '[entry.get("command_hexadecimal") for entry in commands] == list(HEXADECIMAL_TEXTS_OF_THE_COMMANDS_OF_THE_ATTESTATION_SESSION_IN_ORDER)', "True", FORM),
  ("yubikey_gate_the_commands_need_not_be_answered_with_9000", "a command of the attestation session may have been answered with an error",
   FILE_OF_GATE_C6_7, '          and all(entry.get("status_word_hexadecimal") == "9000" for entry in commands),', "          and True,", FORM),
  ("yubikey_gate_the_attestation_may_have_been_read_after_the_signing", "the attestation may have been read after the device signed",
   FILE_OF_GATE_C6_7, 'attestation["read_at_unix_seconds"] <= device["signed_at_unix_seconds"], f"{record_file_name}: the attestation was not read before the device signed"',
   'True, f"{record_file_name}: the attestation was not read before the device signed"', FORM),
  ("yubikey_gate_the_signer_kind_may_be_unknown", "the signer of a YubiKey record may be of a kind that the gate does not know",
   FILE_OF_GATE_C6_7, '  require(isinstance(signer, dict) and signer.get("signer_kind") in NAMES_OF_THE_SIGNER_KINDS_OF_A_YUBIKEY_RECORD,', "  require(isinstance(signer, dict),", FORM),
  ("yubikey_gate_the_signer_may_have_any_members", "the signer member may have other members than its kind has",
   FILE_OF_GATE_C6_7, '  require(set(signer.keys()) == NAMES_OF_THE_MEMBERS_OF_THE_SIGNER_OF_A_YUBIKEY_RECORD_BY_SIGNER_KIND[signer["signer_kind"]],', "  require(True,", FORM),
  ("yubikey_gate_the_command_of_the_signer_need_not_be_general_authenticate_over_the_digest", "the signing command that the record says was sent may be another command or another digest",
   FILE_OF_GATE_C6_7, '    require(signer["apdu_hexadecimal_that_asked_slot_9a_to_sign_the_sha256_of_the_message"] == HEXADECIMAL_OF_THE_COMMAND_THAT_ASKS_SLOT_9A_TO_SIGN_A_32_OCTET_DIGEST_BEFORE_THE_DIGEST + digest_by_hashlib.hex().upper() + "00"',
   "    require(True", FORM),
  ("yubikey_gate_the_signing_command_need_not_be_answered_with_9000", "the signing command may have been answered with an error",
   FILE_OF_GATE_C6_7, '            and signer["status_word_hexadecimal_of_that_apdu"] == "9000",', "            and True,", FORM),
  ("yubikey_gate_the_reason_the_helper_was_not_used_may_be_empty", "a record signed by a PIV command may give no reason why the helper was not used",
   FILE_OF_GATE_C6_7, 'isinstance(signer["reason_the_helper_was_not_used"], str) and signer["reason_the_helper_was_not_used"].strip() != ""', "True", FORM),
  ("yubikey_gate_the_record_need_not_say_that_the_signer_was_not_the_helper", "a record signed by a PIV command need not say in words that the signer was not the 1id helper",
   FILE_OF_GATE_C6_7, "            and TEXT_THAT_A_YUBIKEY_RECORD_MUST_CONTAIN_WHEN_THE_SIGNER_WAS_NOT_THE_ONE_ID_HELPER in record[\"what_the_record_does_and_does_not_show\"],", "            and True,", FORM),
  ("yubikey_gate_the_signer_program_may_be_any_program", "the program that signed may have any file name",
   FILE_OF_GATE_C6_7, 'signer["program_file_name"].startswith("oneid-enroll")', "True", FORM),
  ("yubikey_gate_the_hash_of_the_signer_program_may_be_anything", "the hash of the program that signed may be any text",
   FILE_OF_GATE_C6_7, 're.fullmatch(r"[0-9a-f]{64}", str(signer["sha256_hexadecimal_of_the_program_file"])) is not None', "True", FORM),
  ("yubikey_gate_the_algorithm_that_the_helper_reported_may_be_any", "the helper may have reported another algorithm than ECDSA-SHA256",
   FILE_OF_GATE_C6_7, 'signer["algorithm_text_in_the_answer"] == "ECDSA-SHA256"', "True", FORM),
]
