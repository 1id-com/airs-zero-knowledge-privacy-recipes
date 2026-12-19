"""The planted defects of gate C6.9 in THE GATE ITSELF (its oracles, its own readers, its checks of the real record and its own machinery), as data for tools/mutation_checks_of_the_phase_6_gates.py
(entry c6_9_gate). A gate that is wrong in the same way as the code that it judges is a gate that cannot fail, so each oracle that the gate works out for itself (the signed message, the limbs of the digest,
the scope, the nickname, the key hash, the leaf, the Merkle root, the textbook RSASSA-PKCS1-v1_5, the DER reader, the strict JSON reader) is broken here one rule at a time, and so is each `require` that judges
the real record of the TPM signature (the record is also damaged in 142 places by check 8: a `require` that is switched off must be seen by one of those damages). The checks run in order and a run stops at
the first one that fails; the expectation says which one that is.

Not planted, and why (so that nobody plants them again):
  the comparisons of a table with its expectations inside `require_that_both_languages_meet_every_expectation` and of the verdicts inside `require_that_both_verifiers_give_the_verdicts...`: an honest run
  passes with them switched off, and the gate has no negative control for the comparison itself except the self-test of the comparer (which is mutated below);
  the redundant verifications of the signature of the record with OpenSSL and with the library (the textbook algorithm of the gate refuses the same damage first: no consistent damage is seen by only one of them);
  `modulus_length_in_octets < len(digest_info) + 11` of the textbook RSASSA (true for no modulus that the gate uses);
  the number of limbs of an RSA modulus (a wrong number is an IndexError, a crash and not a verdict);
  the last `require` of `read_the_children_of_a_der_element` ("the DER children do not fill their parent exactly"): it cannot be reached. Every child that the loop reads ends at or before the end of its parent
  (the `require` in the loop refuses the others), and the loop ends only when the position is at or past the end of the parent, so the position is exactly the end. The calibration run planted it, and it
  SURVIVED, because it is EQUIVALENT: no input reaches the difference. (The loop's own `require` is planted, and a control by hand reaches it.)
  the `require` that the describe report of the record says `identity_has_a_software_private_key_in_its_credentials_file` is False (the one with the text "the describe report says that the identity holds a
  software private key"): it cannot be reached with another value. The member's NAME has the secret-like word `private` in it (WORDS_THAT_A_MEMBER_NAME_MUST_NOT_CONTAIN), and the first stage of the record
  check refuses every member whose name has such a word unless its value is exactly False (the exact-name allowance), so a True, a 0 or any other value is refused there, earlier and for a reason that names
  the word. The calibration run planted it, and it SURVIVED, because it is EQUIVALENT; the later `require` is kept as a second line of defence with a clearer text.
"""
from __future__ import annotations

from typing import List

from mutation_definitions_of_gate_c6_9_files_and_checks import (  # noqa: E402
  CHECK_OF_C6_9_THE_KEY_READER_AND_THE_DIGEST_SIGNER_IN_BOTH_LANGUAGES, CHECK_OF_C6_9_THE_LEAK_SCAN_OF_EVERY_ERROR_TEXT,
  CHECK_OF_C6_9_THE_NEGATIVE_CONTROLS_OF_THE_FORMULAS_THE_MACHINERY_AND_THE_RECORD, CHECK_OF_C6_9_THE_REAL_PRESENTATIONS_MADE_THROUGH_THE_ADAPTERS, CHECK_OF_C6_9_THE_RECORD_OF_THE_REAL_TPM_SIGNATURE,
  FILE_OF_GATE_C6_9, MutationDefinitionOfAFileAndTheCheckThatMustFail)

KEY_READER_AND_DIGEST_SIGNER = CHECK_OF_C6_9_THE_KEY_READER_AND_THE_DIGEST_SIGNER_IN_BOTH_LANGUAGES
REAL_PRESENTATIONS = CHECK_OF_C6_9_THE_REAL_PRESENTATIONS_MADE_THROUGH_THE_ADAPTERS
RECORD = CHECK_OF_C6_9_THE_RECORD_OF_THE_REAL_TPM_SIGNATURE
LEAK_SCAN = CHECK_OF_C6_9_THE_LEAK_SCAN_OF_EVERY_ERROR_TEXT
NEGATIVE_CONTROLS = CHECK_OF_C6_9_THE_NEGATIVE_CONTROLS_OF_THE_FORMULAS_THE_MACHINERY_AND_THE_RECORD

DEFINITIONS_OF_THE_ORACLES_AND_THE_RECORD_CHECKS_OF_THE_GATE: List[MutationDefinitionOfAFileAndTheCheckThatMustFail] = [
  # ------------------------------------------------------------------------------------------------------------------------------------------------------------ the signed message and its digest (check 2)
  ("identity_signer_gate_the_message_has_no_zero_octet_after_the_prefix", "the oracle of the signed message leaves out the zero octet between the prefix and the challenge: it is not the message of the specification",
   FILE_OF_GATE_C6_9, r'prefix_text.encode("ascii") + b"\x00" + int(challenge_wire_text, 16)', 'prefix_text.encode("ascii") + int(challenge_wire_text, 16)', KEY_READER_AND_DIGEST_SIGNER),
  ("identity_signer_gate_the_challenge_in_the_message_is_little_endian", "the oracle of the signed message writes the challenge least significant octet first",
   FILE_OF_GATE_C6_9, '.to_bytes(32, "big")\n\n\ndef work_out_the_digest_of_a_challenge_with_hashlib', '.to_bytes(32, "little")\n\n\ndef work_out_the_digest_of_a_challenge_with_hashlib', KEY_READER_AND_DIGEST_SIGNER),
  ("identity_signer_gate_the_digest_is_sha512_cut_to_32_octets", "the oracle of the digest is not SHA-256 of the message",
   FILE_OF_GATE_C6_9, "  return hashlib.sha256(work_out_the_message_octets_of_a_challenge(challenge_wire_text)).digest()\n",
   "  return hashlib.sha512(work_out_the_message_octets_of_a_challenge(challenge_wire_text)).digest()[:32]  # MUTATION\n", KEY_READER_AND_DIGEST_SIGNER),

  # ------------------------------------------------------------------------------------------------------------------------------------------------------------ the statement of a proof (check 5)
  ("identity_signer_gate_the_digest_limbs_are_42_bits_wide", "the oracle of the public signals cuts the digest into limbs of 42 bits (the circuit uses 43)",
   FILE_OF_GATE_C6_9, "NUMBER_OF_BITS_PER_DIGEST_LIMB = 43\n", "NUMBER_OF_BITS_PER_DIGEST_LIMB = 42\n", REAL_PRESENTATIONS),
  ("identity_signer_gate_the_digest_limbs_are_in_the_wrong_order", "the oracle of the public signals lists the limbs most significant first (the circuit lists the least significant first)",
   FILE_OF_GATE_C6_9, "for position in range(NUMBER_OF_DIGEST_LIMBS)]\n\n\ndef work_out_the_scope_field_element_of_a_scope_text", "for position in reversed(range(NUMBER_OF_DIGEST_LIMBS))]\n\n\ndef work_out_the_scope_field_element_of_a_scope_text", REAL_PRESENTATIONS),
  ("identity_signer_gate_the_scope_field_element_takes_32_octets", "the oracle of the scope takes 32 octets of the hash and not the first 31 (it is then not below the field prime)",
   FILE_OF_GATE_C6_9, '.encode("utf-8")).digest()\n  return int.from_bytes(digest[:31], "big")\n', '.encode("utf-8")).digest()\n  return int.from_bytes(digest[:32], "big")  # MUTATION\n', REAL_PRESENTATIONS),
  ("identity_signer_gate_the_scope_has_the_purpose_nickname", "the oracle of the scope hashes the text with another purpose word than the specification gives a scope",
   FILE_OF_GATE_C6_9, r'+ b"scope" + b"\x00" + scope_text.encode("utf-8")', r'+ b"nickname" + b"\x00" + scope_text.encode("utf-8")', REAL_PRESENTATIONS),
  ("identity_signer_gate_the_nickname_arguments_are_exchanged", "the oracle of the nickname hashes the secret where the scope belongs and the other way round",
   FILE_OF_GATE_C6_9, 'poseidon_of([label_value_of_a_label_name("scoped_nickname"), work_out_the_scope_field_element_of_a_scope_text(scope_text), secret_scalar])',
   'poseidon_of([label_value_of_a_label_name("scoped_nickname"), secret_scalar, work_out_the_scope_field_element_of_a_scope_text(scope_text)])', REAL_PRESENTATIONS),
  ("identity_signer_gate_the_nickname_has_another_label", "the oracle of the nickname uses the label of a list entry",
   FILE_OF_GATE_C6_9, 'poseidon_of([label_value_of_a_label_name("scoped_nickname"), work_out_the_scope_field_element_of_a_scope_text(scope_text), secret_scalar])',
   'poseidon_of([label_value_of_a_label_name("list_entry"), work_out_the_scope_field_element_of_a_scope_text(scope_text), secret_scalar])', REAL_PRESENTATIONS),

  # ------------------------------------------------------------------------------------------------------------------------------------------------------------ the key hash, the leaf and the Merkle root (check 6)
  ("identity_signer_gate_the_rsa_limbs_are_120_bits_wide", "the oracle of the key hash cuts the modulus into limbs of 120 bits (the circuit uses 121)",
   FILE_OF_GATE_C6_9, "BITS_PER_LIMB_OF_AN_RSA_MODULUS = 121\n", "BITS_PER_LIMB_OF_AN_RSA_MODULUS = 120\n", RECORD),
  ("identity_signer_gate_the_inner_key_hash_takes_sixteen_limbs", "the oracle of the key hash hashes sixteen limbs in the inner hash and not fifteen",
   FILE_OF_GATE_C6_9, "poseidon_of([label] + limbs[:15]), limbs[15], limbs[16]])", "poseidon_of([label] + limbs[:16]), limbs[15], limbs[16]])", RECORD),
  ("identity_signer_gate_the_outer_key_hash_leaves_out_the_last_limb", "the oracle of the key hash forgets the last limb",
   FILE_OF_GATE_C6_9, "poseidon_of([label] + limbs[:15]), limbs[15], limbs[16]])", "poseidon_of([label] + limbs[:15]), limbs[15], limbs[15]])", RECORD),
  ("identity_signer_gate_the_key_hash_has_the_label_of_the_p256_key", "the oracle of the key hash of an RSA key uses the label of the other key type",
   FILE_OF_GATE_C6_9, '  label = label_value_of_a_label_name("hardware_key_rsa")\n', '  label = label_value_of_a_label_name("hardware_key")  # MUTATION\n', RECORD),
  ("identity_signer_gate_the_leaf_has_the_label_of_the_key", "the oracle of the hardware-bound leaf uses the label of the key hash",
   FILE_OF_GATE_C6_9, 'poseidon_of([label_value_of_a_label_name("hardware_entry"), entry, key_hash])', 'poseidon_of([label_value_of_a_label_name("hardware_key"), entry, key_hash])', RECORD),
  ("identity_signer_gate_the_leaf_hashes_the_key_before_the_entry", "the oracle of the hardware-bound leaf hashes the key hash where the entry belongs",
   FILE_OF_GATE_C6_9, 'poseidon_of([label_value_of_a_label_name("hardware_entry"), entry, key_hash])', 'poseidon_of([label_value_of_a_label_name("hardware_entry"), key_hash, entry])', RECORD),
  ("identity_signer_gate_the_merkle_nodes_have_the_label_of_a_list_entry", "the oracle of the Merkle root hashes nodes with another label",
   FILE_OF_GATE_C6_9, '  label = label_value_of_a_label_name("tree_node")\n  empty_subtree_roots = [0]\n', '  label = label_value_of_a_label_name("list_entry")\n  empty_subtree_roots = [0]\n', RECORD),
  ("identity_signer_gate_the_empty_leaf_is_one", "the oracle of the Merkle root takes 1 and not 0 for an empty position",
   FILE_OF_GATE_C6_9, '  label = label_value_of_a_label_name("tree_node")\n  empty_subtree_roots = [0]\n', '  label = label_value_of_a_label_name("tree_node")\n  empty_subtree_roots = [1]\n', RECORD),
  ("identity_signer_gate_an_odd_level_is_not_padded", "the oracle of the Merkle root does not pad a level that has an odd number of nodes",
   FILE_OF_GATE_C6_9, "    if len(level) % 2 == 1:\n      level.append(empty_subtree_roots[height])\n", "    if False:\n      level.append(empty_subtree_roots[height])\n", RECORD),
  ("identity_signer_gate_an_odd_level_is_padded_with_the_root_of_the_next_height", "the oracle of the Merkle root pads with an empty subtree that is one level too high",
   FILE_OF_GATE_C6_9, "      level.append(empty_subtree_roots[height])\n", "      level.append(empty_subtree_roots[height + 1])\n", RECORD),
  ("identity_signer_gate_the_children_of_a_merkle_node_are_exchanged", "the oracle of the Merkle root hashes the right child before the left one",
   FILE_OF_GATE_C6_9, "poseidon_of([label, level[position], level[position + 1]]) for position in range(0, len(level), 2)]", "poseidon_of([label, level[position + 1], level[position]]) for position in range(0, len(level), 2)]", RECORD),
  ("identity_signer_gate_an_empty_subtree_has_a_wrong_root", "the oracle of the Merkle root works out the empty subtree roots with a zero for the right child",
   FILE_OF_GATE_C6_9, "empty_subtree_roots.append(poseidon_of([label, empty_subtree_roots[-1], empty_subtree_roots[-1]]))", "empty_subtree_roots.append(poseidon_of([label, empty_subtree_roots[-1], 0]))", RECORD),
  ("identity_signer_gate_the_tree_is_one_level_too_low", "the oracle of the Merkle root stops one level before the root of the tree",
   FILE_OF_GATE_C6_9, "  level = list(leaves)\n  for height in range(tree_depth):\n", "  level = list(leaves)\n  for height in range(tree_depth - 1):\n", RECORD),

  # ------------------------------------------------------------------------------------------------------------------------------------------------------------ the textbook RSASSA-PKCS1-v1_5 (check 6: its self-test is the first statement of the check)
  ("identity_signer_gate_the_textbook_rsassa_does_not_check_the_length_of_the_signature", "the oracle accepts a signature that has the right number but not the length of the modulus",
   FILE_OF_GATE_C6_9, "  if len(signature_octets) != modulus_length_in_octets:\n    return False\n", "  if False:\n    return False\n", RECORD),
  ("identity_signer_gate_the_textbook_rsassa_does_not_check_that_the_signature_is_below_the_modulus", "the oracle accepts the signature plus the modulus, which is the same number modulo the modulus",
   FILE_OF_GATE_C6_9, "  if signature_as_a_number >= modulus:\n    return False\n", "  if False:\n    return False\n", RECORD),
  ("identity_signer_gate_the_textbook_rsassa_takes_block_type_2", "the oracle expects the padding of an encryption (block type 2) and not of a signature",
   # check 2 and not 6 (found by the calibration run): check 2 already uses this oracle to decide which signatures are right, so an oracle that refuses a right signature is seen there first
   FILE_OF_GATE_C6_9, r'expected_encoded_message = b"\x00\x01" + b"\xff"', r'expected_encoded_message = b"\x00\x02" + b"\xff"', KEY_READER_AND_DIGEST_SIGNER),
  ("identity_signer_gate_the_textbook_rsassa_does_not_compare_the_digest", "the oracle accepts a signature of another message (the last 32 octets of the encoded message are not compared)",
   FILE_OF_GATE_C6_9, "  return encoded_message == expected_encoded_message\n", "  return encoded_message[:-32] == expected_encoded_message[:-32]  # MUTATION\n", RECORD),
  ("identity_signer_gate_the_textbook_rsassa_has_another_digest_info_prefix", "the oracle expects the DigestInfo of another hash function (the object identifier of SHA-384)",
   # check 2 and not 6: see the mutant of block type 2 above
   FILE_OF_GATE_C6_9, 'bytes.fromhex("3031300d060960864801650304020105000420")', 'bytes.fromhex("3031300d060960864801650304020205000420")', KEY_READER_AND_DIGEST_SIGNER),
  ("identity_signer_gate_the_textbook_rsassa_pads_one_octet_too_few", "the oracle expects a padding of 0xff octets that is one octet too short",
   # check 2 and not 6: see the mutant of block type 2 above
   FILE_OF_GATE_C6_9, "(modulus_length_in_octets - len(digest_info) - 3)", "(modulus_length_in_octets - len(digest_info) - 4)", KEY_READER_AND_DIGEST_SIGNER),

  # ------------------------------------------------------------------------------------------------------------------------------------------------------------ the comparer of outcomes with expectations (check 2: its self-test comes first)
  ("identity_signer_gate_the_comparer_accepts_whatever_a_test_says", "an expectation that is a test accepts every value (the comparer never asks the test)",
   FILE_OF_GATE_C6_9, '    return [] if expected.test(actual) else [f"{path}: {actual!r} is not {expected.description}"]\n', "    return []  # MUTATION\n", KEY_READER_AND_DIGEST_SIGNER),
  ("identity_signer_gate_the_comparer_does_not_miss_a_missing_member", "an outcome that lacks an expected member is not a mismatch",
   FILE_OF_GATE_C6_9, '        mismatches.append(f"{path}.{member_name}: the member is missing (the outcome has {sorted(actual)})")\n', "        pass  # MUTATION\n", KEY_READER_AND_DIGEST_SIGNER),
  ("identity_signer_gate_the_comparer_does_not_compare_the_length_of_a_list", "a list that is shorter or longer than expected is not a mismatch",
   FILE_OF_GATE_C6_9, "    if not isinstance(actual, list) or len(actual) != len(expected):\n", "    if not isinstance(actual, list):  # MUTATION\n", KEY_READER_AND_DIGEST_SIGNER),
  ("identity_signer_gate_the_comparer_takes_a_one_for_a_true", "an expected flag is met by the number 1", FILE_OF_GATE_C6_9,
   "    return [] if actual is expected else [f\"{path}: expected {expected!r}, got {actual!r}\"]\n", "    return [] if actual == expected else [f\"{path}: expected {expected!r}, got {actual!r}\"]  # MUTATION\n", KEY_READER_AND_DIGEST_SIGNER),
  ("identity_signer_gate_the_comparer_takes_a_true_for_a_one", "an expected number is met by a flag", FILE_OF_GATE_C6_9,
   "    return [] if type(actual) is int and actual == expected else [f\"{path}: expected {expected!r}, got {actual!r}\"]\n", "    return [] if actual == expected else [f\"{path}: expected {expected!r}, got {actual!r}\"]  # MUTATION\n", KEY_READER_AND_DIGEST_SIGNER),

  # ------------------------------------------------------------------------------------------------------------------------------------------------------------ the scanner for leaks (check 7: its self-tests come first)
  ("identity_signer_gate_the_forms_of_octets_lack_the_unpadded_url_safe_text", "the scanner does not look for a signature in unpadded base64url",
   FILE_OF_GATE_C6_9, ', base64url_text, base64url_text.rstrip("=")]', ", base64url_text]", LEAK_SCAN),
  ("identity_signer_gate_the_forms_of_octets_lack_the_decimal_number", "the scanner does not look for a key hash written as a decimal number",
   FILE_OF_GATE_C6_9, 'octets.hex().upper(), str(int.from_bytes(octets, "big")), base64_text,', "octets.hex().upper(), base64_text,", LEAK_SCAN),
  ("identity_signer_gate_the_windows_of_a_text_lose_the_last_window", "a leak that is only as long as one window at the very end of a text is not found",
   FILE_OF_GATE_C6_9, "for start in range(0, len(text) - WINDOW_LENGTH_OF_A_LEAK_IN_CHARACTERS + 1))", "for start in range(0, len(text) - WINDOW_LENGTH_OF_A_LEAK_IN_CHARACTERS))", LEAK_SCAN),
  ("identity_signer_gate_the_windows_of_a_text_lose_the_first_window", "a leak that is only as long as one window at the very start of a text is not found",
   FILE_OF_GATE_C6_9, "for start in range(0, len(text) - WINDOW_LENGTH_OF_A_LEAK_IN_CHARACTERS + 1))", "for start in range(1, len(text) - WINDOW_LENGTH_OF_A_LEAK_IN_CHARACTERS + 1))", LEAK_SCAN),
  ("identity_signer_gate_the_scanner_finds_no_candidate", "the scanner never says that a candidate is in a text",
   FILE_OF_GATE_C6_9, "if not windows_of_the_text.isdisjoint(windows)]", "if False]", LEAK_SCAN),
  ("identity_signer_gate_the_scanner_does_not_look_for_secret_looking_pieces", "the scanner never says that a piece of secret-looking text is in a text",
   FILE_OF_GATE_C6_9, "enumerate(PIECES_OF_SECRET_LOOKING_TEXT_THAT_MUST_NEVER_BE_REPEATED) if piece in text)", "enumerate(PIECES_OF_SECRET_LOOKING_TEXT_THAT_MUST_NEVER_BE_REPEATED) if False)", LEAK_SCAN),
  ("identity_signer_gate_the_listing_of_error_texts_does_not_read_the_helper_error_code", "the error code of the helper is not scanned",
   FILE_OF_GATE_C6_9, 'frozenset({"message", "reason_code", "helper_error_code", "error_name"})', 'frozenset({"message", "reason_code", "error_name"})', LEAK_SCAN),
  ("identity_signer_gate_the_listing_of_error_texts_does_not_enter_lists", "the error texts of the calls inside a list of an outcome are not scanned",
   FILE_OF_GATE_C6_9, "  elif isinstance(outcome, list):\n    for item in outcome:\n      texts.extend(list_the_error_texts_inside_an_outcome(item))\n", "  elif isinstance(outcome, list):\n    pass  # MUTATION\n", LEAK_SCAN),

  # ------------------------------------------------------------------------------------------------------------------------------------------------------------ the readers of the gate (check 8: the negative controls)
  ("identity_signer_gate_the_strict_json_reader_accepts_a_member_name_twice", "the reader of the record accepts a member that is there twice (the second silently wins)",
   FILE_OF_GATE_C6_9, "    require(len(set(names)) == len(names), ", "    require(True, ", NEGATIVE_CONTROLS),
  ("identity_signer_gate_the_strict_json_reader_accepts_nan_and_infinity", "the reader of the record accepts the constants that are not JSON",
   FILE_OF_GATE_C6_9, ", parse_constant=refuse_a_constant_that_is_not_a_number)", ")", NEGATIVE_CONTROLS),
  ("identity_signer_gate_the_der_reader_accepts_a_tag_of_more_than_one_octet", "the reader of certificates accepts a tag whose number is 31 or more",
   FILE_OF_GATE_C6_9, "  require(tag & 0x1f != 0x1f, ", "  require(True, ", NEGATIVE_CONTROLS),
  ("identity_signer_gate_the_der_reader_accepts_an_unreadable_length", "the reader of certificates accepts a length of zero octets or of more than four octets",
   FILE_OF_GATE_C6_9, "    require(1 <= number_of_length_octets <= 4 and position + 2 + number_of_length_octets <= len(octets), ", "    require(True, ", NEGATIVE_CONTROLS),
  ("identity_signer_gate_the_der_reader_accepts_an_element_that_is_longer_than_the_data", "the reader of certificates accepts an element that reaches past the end of the data",
   FILE_OF_GATE_C6_9, "  require(content_end <= len(octets), ", "  require(True, ", NEGATIVE_CONTROLS),
  ("identity_signer_gate_the_der_reader_accepts_no_room_for_a_tag_and_a_length", "the reader of certificates accepts data that is too short to hold a tag and a length",
   FILE_OF_GATE_C6_9, "  require(position + 2 <= len(octets), ", "  require(True, ", NEGATIVE_CONTROLS),
  ("identity_signer_gate_the_der_reader_accepts_a_child_that_is_longer_than_its_parent", "the reader of certificates accepts a child element that reaches past the end of its parent",
   FILE_OF_GATE_C6_9, "    require(child.content_end <= parent.content_end, ", "    require(True, ", NEGATIVE_CONTROLS),
  ("identity_signer_gate_the_chain_walk_accepts_another_signature_algorithm", "the walk along the chain accepts a certificate that is not signed with sha256WithRSAEncryption",
   FILE_OF_GATE_C6_9, "    require(certificate.signature_algorithm_object_identifier_content == OBJECT_IDENTIFIER_SHA256_WITH_RSA_ENCRYPTION_CONTENT_TYPED_HERE, ", "    require(True, ", NEGATIVE_CONTROLS),
  ("identity_signer_gate_the_chain_walk_accepts_two_different_signature_algorithms", "the walk along the chain accepts a certificate that names two different signature algorithms",
   FILE_OF_GATE_C6_9, "    require(certificate.outer_signature_algorithm_identifier_der == certificate.inner_signature_algorithm_identifier_der, ", "    require(True, ", NEGATIVE_CONTROLS),
  ("identity_signer_gate_the_chain_walk_accepts_a_certificate_that_is_not_issued_by_the_next_one", "the walk along the chain accepts a certificate whose issuer name is not the subject name of the next certificate",
   FILE_OF_GATE_C6_9, "    require(certificate.issuer_name_der == issuer_certificate.subject_name_der,\n", "    require(True,\n", NEGATIVE_CONTROLS),
  ("identity_signer_gate_the_chain_walk_accepts_an_issuer_without_an_rsa_key", "the walk along the chain accepts an issuer that holds no RSA key",
   FILE_OF_GATE_C6_9, "    require(issuer_certificate.rsa_modulus_or_none is not None and issuer_certificate.rsa_public_exponent_or_none is not None, ", "    require(True, ", NEGATIVE_CONTROLS),
  ("identity_signer_gate_the_chain_walk_does_not_check_the_signatures", "the walk along the chain does not check the signature of any certificate",
   FILE_OF_GATE_C6_9, "    require(verify_an_rsassa_pkcs1_v1_5_sha256_signature_with_the_textbook_algorithm(\n      issuer_certificate.rsa_modulus_or_none,",
   "    require(True or verify_an_rsassa_pkcs1_v1_5_sha256_signature_with_the_textbook_algorithm(\n      issuer_certificate.rsa_modulus_or_none,", NEGATIVE_CONTROLS),
  ("identity_signer_gate_the_record_is_not_scanned_for_secret_patterns", "the check of the record does not apply the secret patterns of the release tool to the text of the record",
   FILE_OF_GATE_C6_9, "    require(expression.search(record_octets) is None, ", "    require(True, ", NEGATIVE_CONTROLS),
  ("identity_signer_gate_a_member_name_with_a_secret_like_word_is_accepted", "the check of the record accepts a member whose name says that it could hold a secret",
   FILE_OF_GATE_C6_9, "      require(secret_like_word not in words_of_the_member_name, ", "      require(True, ", NEGATIVE_CONTROLS),
  ("identity_signer_gate_the_secret_like_member_may_be_true", "the one member name that is allowed to have a secret-like word is accepted with any value (the value must be the boolean false)",
   FILE_OF_GATE_C6_9, "WHILE_THEIR_VALUE_IS_FALSE and member_value is False:\n", "WHILE_THEIR_VALUE_IS_FALSE:  # MUTATION\n", NEGATIVE_CONTROLS),
  ("identity_signer_gate_the_members_of_an_object_are_not_compared_with_the_expected_names", "the check of the record accepts members that are not expected and does not miss members that are expected",
   FILE_OF_GATE_C6_9, "  require(set(value) == set(expected_names), ", "  require(True, ", NEGATIVE_CONTROLS),
  ("identity_signer_gate_a_value_that_is_not_an_object_is_taken_for_one", "the check of the record does not refuse a section that is not an object",
   FILE_OF_GATE_C6_9, '  require(isinstance(value, dict), f"{description} is not an object")\n', "  pass  # MUTATION\n", NEGATIVE_CONTROLS),

  # ------------------------------------------------------------------------------------------------------------------------------------------------------------ what the gate checks of the record of the real TPM signature (each `require` must be seen by one planted damage: check 8)
  ("identity_signer_gate_the_record_format_is_not_checked", "a record with another format text is accepted", FILE_OF_GATE_C6_9, '  require(record["record_format"] == FORMAT_TEXT_OF_A_RECORD, ', "  require(True, ", NEGATIVE_CONTROLS),
  ("identity_signer_gate_the_key_type_of_the_record_is_not_checked", "a record that names another hardware key type is accepted", FILE_OF_GATE_C6_9,
   '  require(record["hardware_key_type_name"] == NAME_OF_THE_HARDWARE_KEY_TYPE, ', "  require(True, ", NEGATIVE_CONTROLS),
  ("identity_signer_gate_the_recipe_of_the_record_is_not_checked", "a record that names another recipe is accepted", FILE_OF_GATE_C6_9, '  require(record["recipe_name"] == NAME_OF_THE_RECIPE, ', "  require(True, ", NEGATIVE_CONTROLS),
  ("identity_signer_gate_the_parameters_directory_of_the_record_is_not_checked", "a record that names other parameters is accepted", FILE_OF_GATE_C6_9,
   '  require(record["parameters_directory"] == NAME_OF_THE_PARAMETERS_DIRECTORY, ', "  require(True, ", NEGATIVE_CONTROLS),
  ("identity_signer_gate_the_test_data_warning_is_not_checked", "a record whose warning does not begin with TEST DATA ONLY is accepted", FILE_OF_GATE_C6_9,
   '  require(record["test_data_warning"].startswith("TEST DATA ONLY."), ', "  require(True, ", NEGATIVE_CONTROLS),
  ("identity_signer_gate_the_statements_of_what_the_record_does_not_show_are_not_checked", "a record that does not say what it does not show is accepted", FILE_OF_GATE_C6_9,
   '    require(phrase_that_must_be_said in record["what_the_record_does_and_does_not_show"], ', "    require(True, ", NEGATIVE_CONTROLS),
  ("identity_signer_gate_the_subject_name_of_the_leaf_is_not_checked", "a record whose leaf certificate is for another name than the identity URN is accepted", FILE_OF_GATE_C6_9,
   "  require(leaf.subject_common_name == urn, ", "  require(True, ", NEGATIVE_CONTROLS),
  ("identity_signer_gate_the_name_of_the_leaf_in_the_record_is_not_checked", "a record whose member for the common name of the leaf is another one is accepted", FILE_OF_GATE_C6_9,
   '  require(identity["leaf_certificate_subject_common_name"] == urn,\n', "  require(True,\n", NEGATIVE_CONTROLS),
  ("identity_signer_gate_the_alternative_name_of_the_leaf_is_not_checked", "a record whose leaf certificate does not name the identity URN as its alternative name is accepted", FILE_OF_GATE_C6_9,
   "  require(urn in names_in_the_subject_alternative_name, ", "  require(True, ", NEGATIVE_CONTROLS),
  ("identity_signer_gate_the_exponent_of_the_leaf_key_is_not_checked", "a record whose leaf key has another public exponent than 65537 is accepted", FILE_OF_GATE_C6_9,
   " and leaf.rsa_public_exponent_or_none == 65537,\n", ",\n", NEGATIVE_CONTROLS),
  ("identity_signer_gate_the_hash_of_the_leaf_certificate_is_not_checked", "a record whose hash of the leaf certificate is not the hash of the certificate is accepted", FILE_OF_GATE_C6_9,
   '  require(hashlib.sha256(leaf.whole_der).hexdigest() == identity["sha256_hexadecimal_of_the_leaf_certificate_in_der_form"], ', "  require(True, ", NEGATIVE_CONTROLS),
  ("identity_signer_gate_the_key_algorithm_of_the_identity_is_not_checked", "a record whose identity has another key algorithm than the device kind needs is accepted", FILE_OF_GATE_C6_9,
   '  require(identity["key_algorithm"] == expectations_of_the_device_kind["key_algorithm"], ', "  require(True, ", NEGATIVE_CONTROLS),
  ("identity_signer_gate_the_chain_of_the_key_must_hold_a_certificate_behind_the_leaf_is_not_checked", "a record whose chain holds only the leaf (no certificate that says who issued it) is accepted", FILE_OF_GATE_C6_9,
   "  require(len(certificates) >= 2, ", "  require(True, ", NEGATIVE_CONTROLS),
  ("identity_signer_gate_the_json_web_key_of_the_record_is_not_checked", "a record whose public key is not the key of the leaf certificate is accepted", FILE_OF_GATE_C6_9,
   '  require(record["public_json_web_key"] == expected_public_json_web_key, ', "  require(True, ", NEGATIVE_CONTROLS),
  ("identity_signer_gate_the_message_of_the_record_is_not_checked", "a record whose signed message is not the Level B message of its challenge is accepted", FILE_OF_GATE_C6_9,
   '  require(record["signed_message_hexadecimal"] == message_octets.hex(), ', "  require(True, ", NEGATIVE_CONTROLS),
  ("identity_signer_gate_the_digest_of_the_record_is_not_checked", "a record whose digest is not the SHA-256 of its message is accepted", FILE_OF_GATE_C6_9,
   '  require(record["signed_message_digest_hexadecimal"] == digest_octets.hex(), ', "  require(True, ", NEGATIVE_CONTROLS),
  ("identity_signer_gate_the_signature_of_the_sign_report_is_not_compared_with_the_record", "a record whose sign report holds another signature than the record is accepted", FILE_OF_GATE_C6_9,
   '  require(sign_report["signature_hexadecimal"] == record["signature_hexadecimal"], ', "  require(True, ", NEGATIVE_CONTROLS),
  ("identity_signer_gate_the_base64_signature_of_the_sign_report_is_not_checked", "a record whose base64 signature is not its signature is accepted", FILE_OF_GATE_C6_9,
   "  require(signature_octets_from_base64 == signature_octets, ", "  require(True, ", NEGATIVE_CONTROLS),
  ("identity_signer_gate_the_message_of_the_sign_report_is_not_checked", "a record whose sign report holds another message than the record is accepted", FILE_OF_GATE_C6_9,
   '  require(sign_report["message_hexadecimal"] == message_octets.hex() and sign_report["message_sha256_hexadecimal"] == digest_octets.hex(), ', "  require(True, ", NEGATIVE_CONTROLS),
  ("identity_signer_gate_the_identity_of_the_sign_report_is_not_checked", "a record whose sign report names another identity is accepted", FILE_OF_GATE_C6_9,
   '  require(sign_report["agent_identity_urn"] == urn, ', "  require(True, ", NEGATIVE_CONTROLS),
  ("identity_signer_gate_the_challenge_of_the_sign_report_is_not_checked", "a record whose sign report names another challenge is accepted", FILE_OF_GATE_C6_9,
   '  require(sign_report["challenge_wire_text"] == challenge, ', "  require(True, ", NEGATIVE_CONTROLS),
  ("identity_signer_gate_the_route_of_the_signature_is_not_checked", "a record whose signature came through another route than the one that this gate expects is accepted", FILE_OF_GATE_C6_9,
   '  require(sign_report["route_name"] == expectations_of_the_device_kind["route_name"], ', "  require(True, ", NEGATIVE_CONTROLS),
  ("identity_signer_gate_the_device_kind_of_the_sign_report_is_not_checked", "a record whose sign report names another device kind than the identity is accepted", FILE_OF_GATE_C6_9,
   '  require(sign_report["local_signing_device_type"] == device_kind, ', "  require(True, ", NEGATIVE_CONTROLS),
  ("identity_signer_gate_the_public_facts_of_the_signer_are_not_checked_to_be_exactly_the_expected_one", "a record whose signer reported more public facts than the one that is expected is accepted", FILE_OF_GATE_C6_9,
   "set(public_facts_of_the_signer) == {name_of_the_public_fact} and ", "", NEGATIVE_CONTROLS),
  ("identity_signer_gate_the_validity_of_the_certificates_at_the_time_of_signing_is_not_checked", "a record whose certificate had expired or was not yet valid when the signature was made is accepted", FILE_OF_GATE_C6_9,
   "    require(certificate.not_before_unix_seconds <= signed_at_unix_seconds <= certificate.not_after_unix_seconds,\n", "    require(True,\n", NEGATIVE_CONTROLS),
  ("identity_signer_gate_the_pin_of_the_device_facing_file_is_not_checked", "a record that was made with another device-facing file than the one of this tree is accepted", FILE_OF_GATE_C6_9,
   "    require(sha256_in_the_record == sha256_of_the_device_facing_file_of_this_tree,\n", "    require(True,\n", NEGATIVE_CONTROLS),
  ("identity_signer_gate_the_pin_of_the_driver_is_not_checked", "a record that was made with another driver than the one of this tree is accepted", FILE_OF_GATE_C6_9,
   "    require(sha256_in_the_record == sha256_of_the_driver_file_of_this_tree,\n", "    require(True,\n", NEGATIVE_CONTROLS),
  ("identity_signer_gate_the_helper_file_hash_must_be_one_hash_is_not_checked", "a record that names two different helper file hashes is accepted", FILE_OF_GATE_C6_9,
   "    require(sha256_in_the_record == sha256_of_the_helper_file, ", "    require(True, ", NEGATIVE_CONTROLS),
  ("identity_signer_gate_the_name_of_the_helper_program_is_not_checked", "a record whose helper reports another program name is accepted", FILE_OF_GATE_C6_9,
   '  require(helper_version_report["binary"] == expectations_of_the_device_kind["helper_program_name"], ', "  require(True, ", NEGATIVE_CONTROLS),
  ("identity_signer_gate_the_entry_of_the_identity_in_the_list_is_not_checked", "a record whose list holds another leaf at the position of the identity is accepted", FILE_OF_GATE_C6_9,
   "  require(list_entries_as_numbers[POSITION_OF_THE_IDENTITY_KEY_IN_THE_LIST] == list_leaf_of_member_zero,\n", "  require(True,\n", NEGATIVE_CONTROLS),
  ("identity_signer_gate_an_entry_that_is_twice_in_the_list_is_not_refused", "a record whose list holds an entry twice is accepted", FILE_OF_GATE_C6_9,
   "  require(len(set(list_entries_as_numbers)) == len(list_entries_as_numbers), ", "  require(True, ", NEGATIVE_CONTROLS),
  ("identity_signer_gate_the_text_of_the_list_is_not_compared_with_the_text_that_the_library_renders", "a record whose list text is not the canonical text is accepted", FILE_OF_GATE_C6_9,
   "  require(text_that_the_library_renders == published_list_text, ", "  require(True, ", NEGATIVE_CONTROLS),
  ("identity_signer_gate_the_nickname_of_member_zero_in_the_world_is_not_checked", "a record whose world names another nickname than the one that this gate works out is accepted", FILE_OF_GATE_C6_9,
   '  require(world["nickname_of_member_zero_wire_text"] == encode_field_element_as_wire_text(nickname_of_member_zero), ', "  require(True, ", NEGATIVE_CONTROLS),
  ("identity_signer_gate_the_root_of_the_signed_root_record_is_not_checked", "a record whose signed root record names another root than the one that this gate works out is accepted", FILE_OF_GATE_C6_9,
   '  require(signed_root_record["root"] == encode_field_element_as_wire_text(merkle_root_of_the_list), ', "  require(True, ", NEGATIVE_CONTROLS),
  ("identity_signer_gate_the_publisher_key_is_not_checked_to_be_the_test_key", "a record whose trusted publisher key is not the test key of the public seed text is accepted", FILE_OF_GATE_C6_9,
   "  require(trusted_publisher_public_key_hexadecimal == public_key_of_the_test_publisher,\n", "  require(True,\n", NEGATIVE_CONTROLS),
  ("identity_signer_gate_the_signature_of_the_signed_root_record_is_not_verified", "a record whose signed root record has a signature that does not verify is accepted", FILE_OF_GATE_C6_9,
   "  verify_the_ed25519_signature_of_a_signed_root_record_with_openssl_or_raise(signed_root_record, description)\n", "  pass  # MUTATION\n", NEGATIVE_CONTROLS),
  ("identity_signer_gate_the_list_root_of_a_presentation_is_not_checked", "a record whose presentation names another list root than the one that this gate works out is accepted", FILE_OF_GATE_C6_9,
   '    require(presentation["list_root"] == encode_field_element_as_wire_text(merkle_root_of_the_list), ', "    require(True, ", NEGATIVE_CONTROLS),
  ("identity_signer_gate_the_nickname_of_a_presentation_is_not_checked", "a record whose presentation names another nickname than member 0 is accepted", FILE_OF_GATE_C6_9,
   '    require(presentation["nickname"] == encode_field_element_as_wire_text(nickname_of_member_zero), ', "    require(True, ", NEGATIVE_CONTROLS),
  ("identity_signer_gate_the_messages_that_the_adapter_signed_are_not_checked", "a record whose adapter did not ask the signer once with the signed message is accepted", FILE_OF_GATE_C6_9,
   '    require(entry["messages_that_the_adapter_asked_the_message_signer_to_sign_hexadecimal"] == [message_octets.hex()], ', "    require(True, ", NEGATIVE_CONTROLS),
  # ------------------------------------------------------------------------------------------------------------------------------------------------------------ the directory of the records (the first statement of check 6)
  # Added with the port of phase 8: the directory also holds the record that gate C8.8 checks. The row shows that the name that is allowed for that record is really used by the comparison (the real directory is the
  # test: with the name taken out of the allowance, check 6 refuses the directory that holds the record). The refusal of a stray file is NOT shown by any planted defect: the machinery changes the text of files
  # that exist and cannot add a file to its copy of the tree, and an honest run never meets a stray file (DECISIONS F70).
  ("identity_signer_gate_the_record_of_the_other_gate_in_the_directory_has_no_place", "the allowance for the record that gate C8.8 checks is empty, so check 6 refuses the real directory that holds it",
   FILE_OF_GATE_C6_9, 'NAMES_OF_THE_RECORD_FILES_IN_THE_SAME_DIRECTORY_THAT_ANOTHER_GATE_CHECKS = ("tpm_identity_key_vault_sealing_of_the_rog_laptop.json",)\n',
   "NAMES_OF_THE_RECORD_FILES_IN_THE_SAME_DIRECTORY_THAT_ANOTHER_GATE_CHECKS = ()\n", RECORD),
]
