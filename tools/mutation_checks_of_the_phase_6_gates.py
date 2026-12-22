"""Meta-test of the Phase 6 gates (Level B, the hardware key): do they have teeth? (Methodology: a gate that has never been seen to fail is not yet evidence.)

It is the same method, and the same machinery, as tools/mutation_checks_of_the_phase_2_gates.py (read the description there): each mutation deliberately breaks ONE behaviour of a private copy of
the project and the checks of the gate are run against that copy; the gate must FAIL, and in the check that is named for that mutation. A mutation that survives means that the gate cannot see that
kind of defect: the gate must then be strengthened, never the mutation weakened. The copy WITHOUT any mutation (the baseline) must pass first. The real project is never touched.

ENTRY c6_1_python and c6_1_javascript: gate C6.1 (the specification of Level B and the arithmetic around the proof, in both languages). The defects planted are those that matter for a hardware key:
the limbs (width, order, a value that does not fit), the signed message and the digest (no zero octet, the challenge in the wrong byte order, a challenge that is not a field element, the digest read
in the wrong order), the keys (a point off the curve, a coordinate not below p so that one key has two spellings, the padding bits of a text, a private member, the curve name, the size, parity and
exponent of an RSA key), the verification of an ECDSA signature (s above n, s zero, the digest shortened, a key that is not validated at the verification, R at infinity accepted, a signature that
is read with r and s swapped, a DER integer that is not minimal, trailing octets), the verification of RSASSA-PKCS1-v1_5 (a signature not below the modulus, only the tail of the block compared, the
DigestInfo left out), the key hashes and the leaf (the wrong label, swapped coordinates, a width of 42 bits, a limb left out, a leaf without the key hash, swapped arguments), the dispatcher that must
say "not valid" for an unreadable signature, and the specification files (a limb width, a label text, a stale generated constant, an unlisted reason code, a curve constant).
Equivalent mutants that were looked at and are NOT planted, with the reason (so that nobody plants them again): the check of (0, 0) as a P-256 key (not on the curve anyway, b is not 0); the check of
r (zero, n, above n) in the verification (the final comparison `R.x mod n == r` already fails for each); the guard `modulus > 0` of the JavaScript twin (a negative BigInt fails `% 2n === 1n`
and has a longer binary text); the regular expression with `$` instead of `\\Z` in Python (the canonical re-encoding refuses the newline); and `R.x mod n` replaced by `R.x` in the ECDSA comparison,
which differs only when R.x lies in [n, p), a chance of about 2^-32 for a signature, so no random vector can show it (the verdicts of 475 signatures equal OpenSSL's).

ENTRY c6_4: gate C6.4 (the hardware key lists of the List Publisher). The defects planted are those of the publisher's own logic: what a leaf is made of, what a removed entry becomes, which keys are
refused and in which order, that a list is at most one kind and keeps it, what the answers say, the migration of an old database, the HTTP status of the refusals, and the prover's lookup of the leaf.

ENTRY c6_6_python and c6_6_javascript: gate C6.6 (the Level B test vectors, run by both libraries; the vectors are what another implementation will be tested with, so each defect that gate C6.1 finds by its
own checks must also be seen by the vectors). The definitions of the entries c6_1_python and c6_1_javascript are planted again, with the check that must fail re-pointed at the check of C6.6 that runs that
library's runner (4 for Python, 3 for JavaScript; their names end in `_and_the_vectors_must_see_it`), plus six defects of the verify function that a vector, not a unit check, shows: the digest limbs of a fixed
challenge, the nickname and the list root swapped, a replayed challenge not refused, the scope not compared, the challenge not compared, the recipe name not compared.

ENTRY c6_7: gate C6.7 (the frozen record of a proof signed by a real TPM key, checked again offline). The record, made once by the correct library, is the oracle; the defects planted are the functions that made a
part of the record (the signed message and the digest, the reading of the device's signature, the key hash and the leaf, the tree node, the scoped nickname, the list entry, the signature of a signed root record) and
the six defects of the verifiers of entry c6_6. Which check must fail first is where the defective function is first used (see the comment above the entry).
ENTRY c6_7_gate_yubikey_checks: the same gate, but THE GATE'S OWN code that judges the record of a YubiKey (DECISIONS F76) is broken, not the library: its DER reader, its textbook RSA, the pin of the Yubico root,
the names, issuers, validity, key and facts of the three certificates, the signature of the signer, the wiring of check 2, and each `require` of the form of the device member. The definitions are plain data in
tools/mutation_definitions_of_gate_c6_7_yubikey_attestation_and_record_checks.py (its docstring lists what is NOT planted and why); the planted-damage controls of check 6 must see each one.

ENTRY c6_3_gate_checks_1_to_4, c6_3_gate_check_5 and c6_3_gate_check_6: gate C6.3 (the Level B parameters: records, installed files, verification keys, ignore rules, release manifest, release tool, provenance pages,
the parameter tool). The gate judges FILES, so what is broken is THE GATE ITSELF: the facts that it types by hand (a constraint count, a power of tau, an address, a hash, a number of lines of the tool), the comparisons
that judge a record, a key, the ignore rules, the manifest and a page, and the places where the gate plants its own damage; the damaged copies of the controls must see each one. The definitions are plain data in
tools/mutation_definitions_of_gate_c6_3_level_b_parameters_own_checks.py (its docstring lists what is NOT planted and why). The mutation meta-test of this gate was OWED since milestone 5 and was written on 2026-12-19;
writing it added rows to the damaged copies of checks 1, 3 and 4 of the gate (marked "added 2026-12-19"), each of which isolates one comparison. A run against one copy costs the checks that come before the failing
one: checks 1 to 4 take 7 s, so the entry c6_3_gate_checks_1_to_4 holds the defects that checks 1 to 4 see; check 5 (the parameter tool, both sets, about 8 minutes) and check 6 (its teeth, 1 minute more) have an entry each.

ENTRY c6_5_python and c6_5_javascript: gate C6.5 (the prover and the verifier of the RSA-2048 recipe in both languages, with real proofs). The defects planted are those of the PROVER (what the device is given and how
often it is asked, the nickname and the digest limbs of the circuit input, the signature check before any proof, the reason codes, every boundary of the cheap refusals, a refusal that repeats a message or a leaf),
those of the arithmetic that an honest RSA presentation meets, and the six defects of the verifier of entry c6_6.

ENTRY c6_8_python and c6_8_javascript: gate C6.8 (the same for the P-256 recipe; a run takes 16 minutes because it makes three real P-256 proofs of about 3.5 minutes each, so a defect that is only found
by a proof costs 4 to 8 minutes). The code that the two recipes share is mutated by the entries of C6.5 (with the RSA circuit, 80 s a run); this entry plants what is SPECIFIC to P-256: how the prover puts the
key and the signature into the circuit input (the two coordinates, r and s, the order of the limbs, the width of a limb), the key hash of a P-256 key, and the reading of a DER signature. Defects of the
verifier of the P-256 recipe are not planted here: it is the same function as for RSA, with the verification key of its recipe, and C6.8 accepts a real P-256 presentation in both languages.
(An entry for C6.8 was first left out because of the 16 minutes a run; it was added on 2026-12-16 when the cost of a defect that is found early turned out to be 4 to 8 minutes.)

ENTRY c6_9_*: gate C6.9 (Level B signs with the signer of the 1id identity, DECISIONS F58: the four adapter files in Python and JavaScript, the record of the real TPM signature that was made with them, and
the gate's own oracles and readers). The definitions are plain data in four modules next to this tool (mutation_definitions_of_gate_c6_9_files_and_checks.py, ..._python_adapters.py, ..._javascript_adapters.py
and ..._oracles_and_record_checks_of_the_gate.py; their docstrings list the equivalent mutants that were looked at and are NOT planted). A run of the gate takes about 80 seconds and a mutant that is first seen
in check 6 to 8 costs the same, so the 436 defects are split over nine entries that can run side by side: c6_9_python_library_facing (the reading of the identity key, the digest signer of one challenge, the
one call), c6_9_python_device_facing_part_1 (structure, the pin of the file, the two rules copied from the SDK, the route through the SDK) and ..._part_2 (the answer reader, the command line of the helper, the
process, the hash of the helper file, the search for the helper, the facts reader), c6_9_javascript_library_facing, c6_9_javascript_device_facing_part_1 (structure, the two rules, the facts reader) and
..._part_2 (answer reader, command line, process, hash, search), and c6_9_gate_oracles (the signed message, the statement of a proof, key hash, leaf, Merkle root, textbook RSASSA, the comparer of outcomes, the
scanner for leaks), c6_9_gate_readers (strict JSON, DER reader, chain walk, secret scan) and c6_9_gate_record_checks (every `require` that judges the real record: each must be seen by one of the 146
planted damages of check 8). (The first calibration run of these entries, on 2026-12-17, found 33 things to correct: 20 defects that the gate could not see, which were closed by new cases and controls in the
gate; 8 expectations that named the wrong check; 2 mutants that crashed on a missing value instead of showing the planted defect; and 3 mutants that are EQUIVALENT: one was replaced by a mutant that differs,
two were taken out and are named in the docstrings of the definition modules.)

Usage:  .venv312/bin/python tools/mutation_checks_of_the_phase_6_gates.py --gate c6_1_python|c6_1_javascript|c6_3_gate_checks_1_to_4|c6_3_gate_check_5|c6_3_gate_check_6|c6_4|c6_5_python|c6_5_javascript|c6_6_python|c6_6_javascript|c6_7|c6_7_gate_yubikey_checks|c6_8_python|c6_8_javascript
          |c6_9_python_library_facing|c6_9_python_device_facing_part_1|c6_9_python_device_facing_part_2|c6_9_javascript_library_facing|c6_9_javascript_device_facing_part_1|c6_9_javascript_device_facing_part_2
          |c6_9_gate_oracles|c6_9_gate_readers|c6_9_gate_record_checks [--only NAME ...]
        .venv312/bin/python tools/mutation_checks_of_the_phase_6_gates.py --check-the-mutation-texts-only
Writes evidence/phase_c6_1_<entry>_gate_mutation_checks.json (only when every mutation of the entry was selected and all were caught as expected).
A run takes ONE frozen snapshot of python/ tools/ recipes/ javascript/ spec/ circuits/ and of the gate when it starts: an edit of any of them, or of the gate, after a run started makes the
evidence of that run NOT CURRENT (tools/report_which_mutation_evidence_still_describes_the_current_files.py).
"""
from __future__ import annotations

import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Dict, List, Set, Tuple

TOOLS_DIRECTORY = Path(__file__).resolve().parent
sys.path.insert(0, str(TOOLS_DIRECTORY))
import mutation_checks_of_the_phase_2_gates as machinery  # noqa: E402  (the machinery of the phase 2 tool is reused as it is)
from mutation_definitions_of_gate_c6_3_level_b_parameters_own_checks import (  # noqa: E402  (the planted defects of the gate C6.3 itself, entries c6_3_gate_checks_1_to_4, c6_3_gate_check_5 and c6_3_gate_check_6)
  DEFINITIONS_OF_CHECK_5_OF_GATE_C6_3, DEFINITIONS_OF_CHECK_6_OF_GATE_C6_3, DEFINITIONS_OF_THE_CHECKS_1_TO_4_OF_GATE_C6_3)
from mutation_definitions_of_gate_c6_7_yubikey_attestation_and_record_checks import DEFINITIONS_OF_THE_YUBIKEY_CHECKS_OF_GATE_C6_7  # noqa: E402  (the planted defects of the gate C6.7 itself, entry c6_7_gate_yubikey_checks)
from mutation_definitions_of_gate_c6_9_files_and_checks import NUMBER_OF_CHECKS_OF_GATE_C6_9  # noqa: E402  (the planted defects of gate C6.9 are plain data in four modules next to this tool)
from mutation_definitions_of_gate_c6_9_javascript_adapters import (  # noqa: E402
  DEFINITIONS_OF_THE_JAVASCRIPT_DEVICE_FACING_ADAPTER, DEFINITIONS_OF_THE_JAVASCRIPT_LIBRARY_FACING_ADAPTER)
from mutation_definitions_of_gate_c6_9_oracles_and_record_checks_of_the_gate import DEFINITIONS_OF_THE_ORACLES_AND_THE_RECORD_CHECKS_OF_THE_GATE  # noqa: E402
from mutation_definitions_of_gate_c6_9_python_adapters import (  # noqa: E402
  DEFINITIONS_OF_THE_PYTHON_DEVICE_FACING_ADAPTER, DEFINITIONS_OF_THE_PYTHON_LIBRARY_FACING_ADAPTER)

Mutation = machinery.Mutation
GateUnderMutationTesting = machinery.GateUnderMutationTesting

PYTHON_LEVEL_B_FILE = "python/airs_zero_knowledge_privacy_recipes/core/hardware_key_arithmetic_for_level_b.py"
JAVASCRIPT_LEVEL_B_FILE = "javascript/src/core/hardware_key_arithmetic_for_level_b.mjs"
PROTOCOL_CONVENTIONS_FILE = "spec/protocol_conventions.json"
LABELS_FILE = "spec/hash_domain_separation_labels.json"
GENERATED_CIRCOM_CONSTANTS_FILE = "circuits/generated/airs_spec_constants.circom"

# the checks of gate C6.1
CHECK_THE_SPECIFICATION = 1
CHECK_LIMBS_AND_DIGESTS = 2
CHECK_P256_KEYS = 3
CHECK_P256_SIGNATURES = 4
CHECK_RSA = 5
CHECK_KEY_HASHES_AND_THE_LEAF = 6

# (name, the real defect it stands for, old text that appears exactly once in the file, new text, the one check in which the gate must fail)
MutationDefinition = Tuple[str, str, str, str, int]

PYTHON_DEFINITIONS: List[MutationDefinition] = [
  ("python_the_digest_limbs_are_of_42_bits", "the six public inputs are cut from 42-bit limbs and no longer fit the circuit's 43-bit limbs",
   'BITS_PER_CHALLENGE_DIGEST_LIMB = int(_LEVEL_B_SPECIFICATION["digest_limbs"]["bits_per_limb"])', "BITS_PER_CHALLENGE_DIGEST_LIMB = 42  # MUTATION", CHECK_LIMBS_AND_DIGESTS),
  ("python_the_limbs_come_out_highest_first", "limbs in the wrong order: every key hash and every public input is wrong",
   "  return [(value >> (bits_per_limb * position)) & mask for position in range(number_of_limbs)]",
   "  return [(value >> (bits_per_limb * position)) & mask for position in reversed(range(number_of_limbs))]  # MUTATION", CHECK_LIMBS_AND_DIGESTS),
  ("python_a_value_that_does_not_fit_is_cut", "a number wider than its limbs is silently truncated, so two different keys can have the same hash",
   '  if not (0 <= value < (1 << (bits_per_limb * number_of_limbs))):\n    raise ValueError(f"the value does not fit in {number_of_limbs} limbs of {bits_per_limb} bits")\n',
   "  # MUTATION: the range is not checked\n", CHECK_LIMBS_AND_DIGESTS),
  ("python_the_challenge_need_not_be_a_field_element", "a challenge that is the field prime or larger is signed and put in the digest",
   '  raise_unless_canonical_field_element(challenge_field_element, "challenge")\n', "  # MUTATION: the challenge need not be a field element\n", CHECK_LIMBS_AND_DIGESTS),
  ("python_the_signed_message_has_no_zero_octet", "the signed message lacks the 0x00 octet after the prefix: a signature made for another purpose could be taken for a Level B signature",
   'SIGNED_MESSAGE_PREFIX_OCTETS_FOLLOWED_BY_ONE_ZERO_OCTET = _LEVEL_B_SPECIFICATION["signed_message_prefix_text"].encode("ascii") + b"\\x00"',
   'SIGNED_MESSAGE_PREFIX_OCTETS_FOLLOWED_BY_ONE_ZERO_OCTET = _LEVEL_B_SPECIFICATION["signed_message_prefix_text"].encode("ascii")  # MUTATION', CHECK_LIMBS_AND_DIGESTS),
  ("python_the_challenge_is_written_little_endian_in_the_message", "the challenge is put into the signed message in the other byte order",
   "  return SIGNED_MESSAGE_PREFIX_OCTETS_FOLLOWED_BY_ONE_ZERO_OCTET + challenge_field_element.to_bytes(32, \"big\")",
   "  return SIGNED_MESSAGE_PREFIX_OCTETS_FOLLOWED_BY_ONE_ZERO_OCTET + challenge_field_element.to_bytes(32, \"little\")  # MUTATION", CHECK_LIMBS_AND_DIGESTS),
  ("python_the_digest_is_read_little_endian_into_limbs", "the six public inputs are made from the digest read in the other byte order: the proof can never verify",
   '  digest_as_number = int.from_bytes(compute_the_level_b_challenge_digest_octets(challenge_field_element), "big")',
   '  digest_as_number = int.from_bytes(compute_the_level_b_challenge_digest_octets(challenge_field_element), "little")  # MUTATION', CHECK_LIMBS_AND_DIGESTS),
  ("python_a_point_off_the_curve_is_accepted", "the publisher puts a key on a list that is not a point of P-256 (the circuit does not check it: DECISIONS F50 hazard a)",
   "  return (public_point_y * public_point_y - (public_point_x * public_point_x * public_point_x + P256_CURVE_A * public_point_x + P256_CURVE_B)) % P256_FIELD_PRIME_P == 0\n",
   "  return True  # MUTATION: the curve equation is not checked\n", CHECK_P256_KEYS),
  ("python_a_coordinate_may_be_p_or_more", "one key with two spellings (x and x + p): two key hashes, two leaves, two nicknames for one device",
   "  if not (0 <= public_point_x < P256_FIELD_PRIME_P and 0 <= public_point_y < P256_FIELD_PRIME_P):\n",
   "  if not (0 <= public_point_x and 0 <= public_point_y):  # MUTATION: no upper bound\n", CHECK_P256_KEYS),
  ("python_the_padding_bits_of_a_coordinate_text_are_not_checked", "a JSON Web Key text with stray bits is accepted: one key with several spellings",
   '  if len(octets) != octet_count or base64.urlsafe_b64encode(octets).rstrip(b"=").decode("ascii") != text:\n', "  if len(octets) != octet_count:  # MUTATION\n", CHECK_P256_KEYS),
  ("python_a_private_member_is_tolerated", "a JSON Web Key with the private scalar d is accepted and the private key travels on",
   "  _refuse_a_json_web_key_that_carries_private_members(json_web_key)\n", "  # MUTATION\n", CHECK_P256_KEYS),
  ("python_the_curve_name_is_not_compared", "a key of another curve (P-384, P-521, secp256k1) is read as a P-256 key",
   '    if json_web_key.get("kty") != "EC" or json_web_key.get("crv") != "P-256":\n', '    if json_web_key.get("kty") != "EC":  # MUTATION\n', CHECK_P256_KEYS),
  ("python_an_ecdsa_s_may_be_above_n", "(r, s + n) is accepted when (r, s) is: a malleable signature that a strict verifier would refuse",
   "  if not (1 <= signature_r < P256_GROUP_ORDER_N and 1 <= signature_s < P256_GROUP_ORDER_N):\n",
   "  if not (1 <= signature_r < P256_GROUP_ORDER_N and 1 <= signature_s):  # MUTATION\n", CHECK_P256_SIGNATURES),
  ("python_an_ecdsa_s_may_be_zero", "s = 0 reaches the modular inverse: an error instead of a refusal",
   "  if not (1 <= signature_r < P256_GROUP_ORDER_N and 1 <= signature_s < P256_GROUP_ORDER_N):\n",
   "  if not (1 <= signature_r < P256_GROUP_ORDER_N and 0 <= signature_s < P256_GROUP_ORDER_N):  # MUTATION\n", CHECK_P256_SIGNATURES),
  ("python_the_digest_is_shortened_in_the_ecdsa_check", "the verification uses 31 octets of the digest: valid signatures fail",
   '  digest_as_number = int.from_bytes(digest_octets, "big")\n', '  digest_as_number = int.from_bytes(digest_octets[:31], "big")  # MUTATION\n', CHECK_P256_SIGNATURES),
  ("python_the_key_is_not_validated_at_the_verification", "the invalid-curve hazard: a signature that verifies under a point that is not on the curve is accepted",
   "  if not is_a_valid_p256_public_key_point(public_point_x, public_point_y):\n    return False\n", "  # MUTATION: the key is not validated at the verification\n", CHECK_P256_SIGNATURES),
  ("python_r_at_infinity_is_accepted", "a signature for which u1 G + u2 Q is the point at infinity is accepted",
   "  if recovered_point is None:\n    return False\n", "  if recovered_point is None:\n    return True  # MUTATION\n", CHECK_P256_SIGNATURES),
  ("python_the_64_octet_signature_is_read_as_s_then_r", "the two halves of a raw signature are read in the other order",
   '    return int.from_bytes(signature_octets[:32], "big"), int.from_bytes(signature_octets[32:], "big")',
   '    return int.from_bytes(signature_octets[32:], "big"), int.from_bytes(signature_octets[:32], "big")  # MUTATION', CHECK_P256_SIGNATURES),
  ("python_a_der_integer_need_not_be_minimal", "a DER signature with a needless leading zero or a negative integer is accepted: several spellings of one signature",
   "    if length == 0 or length >= 0x80 or len(content) != length or content[0] & 0x80 or (length > 1 and content[0] == 0 and not content[1] & 0x80):\n",
   "    if length == 0 or length >= 0x80 or len(content) != length:  # MUTATION\n", CHECK_P256_SIGNATURES),
  ("python_trailing_octets_after_the_der_integers_are_accepted", "a DER signature whose sequence length covers garbage after the two integers is accepted",
   '  if position != len(signature_octets):\n    raise HardwareKeyRefused("hardware_signature_malformed", "the DER signature has trailing octets")\n', "  # MUTATION\n", CHECK_P256_SIGNATURES),
  ("python_an_unreadable_signature_raises_instead_of_being_invalid", "the pre-check of the prover crashes on a malformed device answer instead of refusing it",
   "  except HardwareKeyRefused:\n    return False\n", "  except HardwareKeyRefused:\n    raise  # MUTATION\n", CHECK_P256_SIGNATURES),
  ("python_the_rsa_modulus_size_is_not_checked", "an RSA key of 1024 or 3072 bits (or 2047) is accepted as a Level B key",
   "  return modulus > 0 and modulus.bit_length() == RSA_MODULUS_BIT_LENGTH and modulus % 2 == 1 and public_exponent == RSA_PUBLIC_EXPONENT",
   "  return modulus > 0 and modulus % 2 == 1 and public_exponent == RSA_PUBLIC_EXPONENT  # MUTATION", CHECK_RSA),
  ("python_an_even_rsa_modulus_is_accepted", "an even modulus (never an RSA key) is accepted",
   "  return modulus > 0 and modulus.bit_length() == RSA_MODULUS_BIT_LENGTH and modulus % 2 == 1 and public_exponent == RSA_PUBLIC_EXPONENT",
   "  return modulus > 0 and modulus.bit_length() == RSA_MODULUS_BIT_LENGTH and public_exponent == RSA_PUBLIC_EXPONENT  # MUTATION", CHECK_RSA),
  ("python_the_rsa_exponent_is_not_checked", "a key with the exponent 3 (or any other) is accepted although the circuit is built for 65537",
   "  return modulus > 0 and modulus.bit_length() == RSA_MODULUS_BIT_LENGTH and modulus % 2 == 1 and public_exponent == RSA_PUBLIC_EXPONENT",
   "  return modulus > 0 and modulus.bit_length() == RSA_MODULUS_BIT_LENGTH and modulus % 2 == 1  # MUTATION", CHECK_RSA),
  ("python_a_negative_rsa_modulus_is_accepted", "Python's bit_length ignores the sign and -3 % 2 is 1: a negative modulus of 2048 bits passes",
   "  return modulus > 0 and modulus.bit_length() == RSA_MODULUS_BIT_LENGTH and modulus % 2 == 1 and public_exponent == RSA_PUBLIC_EXPONENT",
   "  return modulus.bit_length() == RSA_MODULUS_BIT_LENGTH and modulus % 2 == 1 and public_exponent == RSA_PUBLIC_EXPONENT  # MUTATION", CHECK_RSA),
  ("python_an_rsa_signature_need_not_be_below_the_modulus", "(s + n) is accepted whenever s is: the same value m^e modulo n has several spellings",
   "  if not (0 <= signature_integer < modulus):\n    return False\n", "  # MUTATION\n", CHECK_RSA),
  ("python_only_the_tail_of_the_rsa_block_is_compared", "the padding is not checked (block type, separator, 0xff octets): the classic forgery family of PKCS#1 v1.5",
   '  return pow(signature_integer, RSA_PUBLIC_EXPONENT, modulus).to_bytes(RSA_SIGNATURE_OCTET_COUNT, "big") == expected_encoded_message',
   '  return pow(signature_integer, RSA_PUBLIC_EXPONENT, modulus).to_bytes(RSA_SIGNATURE_OCTET_COUNT, "big").endswith(_SHA256_DIGEST_INFO_PREFIX_OCTETS + digest_octets)  # MUTATION', CHECK_RSA),
  ("python_the_digest_info_is_left_out_of_the_rsa_block", "the block is built without the algorithm identifier: genuine signatures fail",
   '  expected_encoded_message = b"\\x00\\x01" + b"\\xff" * padding_octet_count + b"\\x00" + _SHA256_DIGEST_INFO_PREFIX_OCTETS + digest_octets',
   '  expected_encoded_message = b"\\x00\\x01" + b"\\xff" * padding_octet_count + b"\\x00" + digest_octets  # MUTATION', CHECK_RSA),
  ("python_the_p256_key_hash_has_the_label_of_the_rsa_key", "the hash of a P-256 key is made with the label of the other key type",
   "    [LABEL_FOR_HARDWARE_KEY] + split_integer_into_little_endian_limbs(public_point_x, BITS_PER_P256_COORDINATE_LIMB, NUMBER_OF_P256_COORDINATE_LIMBS)\n",
   "    [LABEL_FOR_HARDWARE_KEY_RSA] + split_integer_into_little_endian_limbs(public_point_x, BITS_PER_P256_COORDINATE_LIMB, NUMBER_OF_P256_COORDINATE_LIMBS)  # MUTATION\n",
   CHECK_KEY_HASHES_AND_THE_LEAF),
  ("python_the_p256_key_hash_takes_the_coordinates_swapped", "x and y in the other order in the key hash",
   "split_integer_into_little_endian_limbs(public_point_x, BITS_PER_P256_COORDINATE_LIMB, NUMBER_OF_P256_COORDINATE_LIMBS)\n"
   "    + split_integer_into_little_endian_limbs(public_point_y, BITS_PER_P256_COORDINATE_LIMB, NUMBER_OF_P256_COORDINATE_LIMBS))",
   "split_integer_into_little_endian_limbs(public_point_y, BITS_PER_P256_COORDINATE_LIMB, NUMBER_OF_P256_COORDINATE_LIMBS)\n"
   "    + split_integer_into_little_endian_limbs(public_point_x, BITS_PER_P256_COORDINATE_LIMB, NUMBER_OF_P256_COORDINATE_LIMBS))  # MUTATION", CHECK_KEY_HASHES_AND_THE_LEAF),
  ("python_the_p256_coordinate_limbs_are_of_42_bits", "the key hash is made from 42-bit limbs: a coordinate no longer fits",
   'BITS_PER_P256_COORDINATE_LIMB = int(_P256_SPECIFICATION["coordinate_limbs"]["bits_per_limb"])', "BITS_PER_P256_COORDINATE_LIMB = 42  # MUTATION", CHECK_KEY_HASHES_AND_THE_LEAF),
  ("python_the_rsa_key_hash_leaves_out_the_last_limb", "the top limb of the modulus is not part of the key hash: two keys with the same low 2000 bits share a hash",
   "  return poseidon_hash_of_field_elements([LABEL_FOR_HARDWARE_KEY_RSA, hash_of_the_first_fifteen_limbs, limbs[15], limbs[16]])",
   "  return poseidon_hash_of_field_elements([LABEL_FOR_HARDWARE_KEY_RSA, hash_of_the_first_fifteen_limbs, limbs[15], 0])  # MUTATION", CHECK_KEY_HASHES_AND_THE_LEAF),
  ("python_the_rsa_inner_hash_has_only_14_limbs", "limb 14 of the modulus is not part of the key hash",
   "  hash_of_the_first_fifteen_limbs = poseidon_hash_of_field_elements([LABEL_FOR_HARDWARE_KEY_RSA] + limbs[:15])",
   "  hash_of_the_first_fifteen_limbs = poseidon_hash_of_field_elements([LABEL_FOR_HARDWARE_KEY_RSA] + limbs[:14])  # MUTATION", CHECK_KEY_HASHES_AND_THE_LEAF),
  ("python_the_key_hash_of_an_rsa_key_object_uses_the_p256_function", "the dispatcher on the key type picks the wrong hash",
   "    return compute_the_rsa_2048_hardware_key_hash(key.rsa_modulus)\n", "    return compute_the_p256_hardware_key_hash(key.rsa_modulus, key.rsa_modulus)  # MUTATION\n", CHECK_KEY_HASHES_AND_THE_LEAF),
  ("python_the_leaf_does_not_contain_the_key_hash", "the leaf of a Level B list does not depend on the hardware key",
   "  return poseidon_hash_of_field_elements([LABEL_FOR_HARDWARE_ENTRY, entry, hardware_key_hash])", "  return poseidon_hash_of_field_elements([LABEL_FOR_HARDWARE_ENTRY, entry, entry])  # MUTATION",
   CHECK_KEY_HASHES_AND_THE_LEAF),
  ("python_the_leaf_has_the_label_of_the_key_hash", "the leaf is made with another domain separation label",
   "  return poseidon_hash_of_field_elements([LABEL_FOR_HARDWARE_ENTRY, entry, hardware_key_hash])", "  return poseidon_hash_of_field_elements([LABEL_FOR_HARDWARE_KEY, entry, hardware_key_hash])  # MUTATION",
   CHECK_KEY_HASHES_AND_THE_LEAF),
  ("python_the_leaf_arguments_are_swapped", "entry and key hash in the other order",
   "  return poseidon_hash_of_field_elements([LABEL_FOR_HARDWARE_ENTRY, entry, hardware_key_hash])", "  return poseidon_hash_of_field_elements([LABEL_FOR_HARDWARE_ENTRY, hardware_key_hash, entry])  # MUTATION",
   CHECK_KEY_HASHES_AND_THE_LEAF),
]

SPECIFICATION_DEFINITIONS: List[MutationDefinition] = [
  ("the_specification_says_digest_limbs_of_42_bits", "the specification file disagrees with the circuits about the width of a limb",
   '"digest_limbs": {\n      "bits_per_limb": 43,', '"digest_limbs": {\n      "bits_per_limb": 42,', CHECK_THE_SPECIFICATION),
  ("the_specification_changes_the_text_of_a_label", "a label text of the specification no longer matches the circuits' constant (a silent change of a domain separator)",
   '"label_text": "airs-zkpr-v1/hardware-key",', '"label_text": "airs-zkpr-v1/hardware-keys",', CHECK_THE_SPECIFICATION),
  ("the_generated_circom_constants_are_stale", "a circuit constant that was not regenerated after the specification changed",
   "function airs_hash_label_hardware_key() { return 611464422964966066383107337848172824302666145241633351492985; }",
   "function airs_hash_label_hardware_key() { return 611464422964966066383107337848172824302666145241633351492986; }", CHECK_THE_SPECIFICATION),
  ("the_specification_does_not_list_a_reason_code_that_the_libraries_raise", "a refusal reason that is raised but not specified",
   '"hardware_signature_malformed", ', "", CHECK_THE_SPECIFICATION),
  ("the_specification_has_another_digest_info_prefix", "the DigestInfo prefix of the specification is not the one of RFC 8017 for SHA-256",
   '"digest_info_prefix_hexadecimal": "3031300d060960864801650304020105000420"', '"digest_info_prefix_hexadecimal": "3031300d060960864801650304020105000421"', CHECK_THE_SPECIFICATION),
  ("the_specification_has_another_p256_generator", "one hexadecimal digit of the generator of P-256 is wrong in the specification",
   '"generator_x_hexadecimal": "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"', '"generator_x_hexadecimal": "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c297"', CHECK_THE_SPECIFICATION),
  ("the_specification_says_the_rsa_exponent_is_3", "the specification names another public exponent than the circuit is built for", '"public_exponent": 65537', '"public_exponent": 3', CHECK_THE_SPECIFICATION),
]

JAVASCRIPT_DEFINITIONS: List[MutationDefinition] = [
  ("javascript_the_digest_limbs_are_of_42_bits", "the six public inputs are cut from 42-bit limbs and no longer fit the circuit's 43-bit limbs",
   "export const BITS_PER_CHALLENGE_DIGEST_LIMB = Number(LEVEL_B_SPECIFICATION.digest_limbs.bits_per_limb);", "export const BITS_PER_CHALLENGE_DIGEST_LIMB = 42;  // MUTATION", CHECK_LIMBS_AND_DIGESTS),
  ("javascript_the_limbs_come_out_highest_first", "limbs in the wrong order: every key hash and every public input is wrong",
   "  for (let position = 0; position < number_of_limbs; position++) { limbs.push((value >> BigInt(bits_per_limb * position)) & mask); }",
   "  for (let position = 0; position < number_of_limbs; position++) { limbs.unshift((value >> BigInt(bits_per_limb * position)) & mask); }  // MUTATION", CHECK_LIMBS_AND_DIGESTS),
  ("javascript_a_value_that_does_not_fit_is_cut", "a number wider than its limbs is silently truncated, so two different keys can have the same hash",
   "  if (value < 0n || value >= (1n << BigInt(bits_per_limb * number_of_limbs))) { throw new RangeError(`the value does not fit in ${number_of_limbs} limbs of ${bits_per_limb} bits`); }\n",
   "  // MUTATION: the range is not checked\n", CHECK_LIMBS_AND_DIGESTS),
  ("javascript_the_challenge_need_not_be_a_field_element", "a challenge that is the field prime or larger is signed and put in the digest",
   '  raise_unless_canonical_field_element(challenge_field_element, "challenge");\n', "  // MUTATION: the challenge need not be a field element\n", CHECK_LIMBS_AND_DIGESTS),
  ("javascript_the_signed_message_has_no_zero_octet", "the signed message lacks the 0x00 octet after the prefix",
   'Buffer.concat([Buffer.from(LEVEL_B_SPECIFICATION.signed_message_prefix_text, "ascii"), Buffer.from([0])]);', 'Buffer.from(LEVEL_B_SPECIFICATION.signed_message_prefix_text, "ascii");  // MUTATION',
   CHECK_LIMBS_AND_DIGESTS),
  ("javascript_the_challenge_is_written_little_endian_in_the_message", "the challenge is put into the signed message in the other byte order",
   "convert_a_bigint_to_octets_of_an_exact_length(challenge_field_element, 32)]);", "convert_a_bigint_to_octets_of_an_exact_length(challenge_field_element, 32).reverse()]);  // MUTATION", CHECK_LIMBS_AND_DIGESTS),
  ("javascript_the_digest_is_read_little_endian_into_limbs", "the six public inputs are made from the digest read in the other byte order",
   "  const digest_as_number = convert_octets_to_a_bigint(compute_the_level_b_challenge_digest_octets(challenge_field_element));",
   "  const digest_as_number = convert_octets_to_a_bigint(Buffer.from(compute_the_level_b_challenge_digest_octets(challenge_field_element)).reverse());  // MUTATION", CHECK_LIMBS_AND_DIGESTS),
  ("javascript_a_point_off_the_curve_is_accepted", "the publisher puts a key on a list that is not a point of P-256 (the circuit does not check it: DECISIONS F50 hazard a)",
   "  return ((difference % P256_FIELD_PRIME_P) + P256_FIELD_PRIME_P) % P256_FIELD_PRIME_P === 0n;", "  return true;  // MUTATION: the curve equation is not checked", CHECK_P256_KEYS),
  ("javascript_a_coordinate_may_be_p_or_more", "one key with two spellings (x and x + p): two key hashes, two leaves, two nicknames for one device",
   "  if (!(public_point_x >= 0n && public_point_x < P256_FIELD_PRIME_P && public_point_y >= 0n && public_point_y < P256_FIELD_PRIME_P)) { return false; }",
   "  if (!(public_point_x >= 0n && public_point_y >= 0n)) { return false; }  // MUTATION: no upper bound", CHECK_P256_KEYS),
  ("javascript_the_padding_bits_of_a_coordinate_text_are_not_checked", "a JSON Web Key text with stray bits is accepted: one key with several spellings",
   '  if (octets.length !== octet_count || octets.toString("base64url") !== text) {', "  if (octets.length !== octet_count) {  // MUTATION", CHECK_P256_KEYS),
  ("javascript_a_private_member_is_tolerated", "a JSON Web Key with the private scalar d is accepted and the private key travels on",
   "  refuse_a_json_web_key_that_carries_private_members(json_web_key);\n", "  // MUTATION\n", CHECK_P256_KEYS),
  ("javascript_the_curve_name_is_not_compared", "a key of another curve (P-384, P-521, secp256k1) is read as a P-256 key",
   '    if (json_web_key.kty !== "EC" || json_web_key.crv !== "P-256") {', '    if (json_web_key.kty !== "EC") {', CHECK_P256_KEYS),
  ("javascript_an_ecdsa_s_may_be_above_n", "(r, s + n) is accepted when (r, s) is: a malleable signature that a strict verifier would refuse",
   "  if (!(signature_r >= 1n && signature_r < P256_GROUP_ORDER_N && signature_s >= 1n && signature_s < P256_GROUP_ORDER_N)) { return false; }",
   "  if (!(signature_r >= 1n && signature_r < P256_GROUP_ORDER_N && signature_s >= 1n)) { return false; }  // MUTATION", CHECK_P256_SIGNATURES),
  ("javascript_an_ecdsa_s_may_be_zero", "s = 0 reaches the modular inverse: an error instead of a refusal",
   "  if (!(signature_r >= 1n && signature_r < P256_GROUP_ORDER_N && signature_s >= 1n && signature_s < P256_GROUP_ORDER_N)) { return false; }",
   "  if (!(signature_r >= 1n && signature_r < P256_GROUP_ORDER_N && signature_s >= 0n && signature_s < P256_GROUP_ORDER_N)) { return false; }  // MUTATION", CHECK_P256_SIGNATURES),
  ("javascript_the_digest_is_shortened_in_the_ecdsa_check", "the verification uses 31 octets of the digest: valid signatures fail",
   "  const digest_as_number = convert_octets_to_a_bigint(digest_octets);\n", "  const digest_as_number = convert_octets_to_a_bigint(digest_octets.subarray(0, 31));  // MUTATION\n", CHECK_P256_SIGNATURES),
  ("javascript_the_key_is_not_validated_at_the_verification", "the invalid-curve hazard: a signature that verifies under a point that is not on the curve is accepted",
   "  if (!is_a_valid_p256_public_key_point(public_point_x, public_point_y)) { return false; }\n", "  // MUTATION: the key is not validated at the verification\n", CHECK_P256_SIGNATURES),
  ("javascript_r_at_infinity_is_accepted", "a signature for which u1 G + u2 Q is the point at infinity is accepted",
   "  if (recovered_point === null) { return false; }\n", "  if (recovered_point === null) { return true; }  // MUTATION\n", CHECK_P256_SIGNATURES),
  ("javascript_the_64_octet_signature_is_read_as_s_then_r", "the two halves of a raw signature are read in the other order",
   "    return [convert_octets_to_a_bigint(signature_octets.subarray(0, 32)), convert_octets_to_a_bigint(signature_octets.subarray(32))];",
   "    return [convert_octets_to_a_bigint(signature_octets.subarray(32)), convert_octets_to_a_bigint(signature_octets.subarray(0, 32))];  // MUTATION", CHECK_P256_SIGNATURES),
  ("javascript_a_der_integer_need_not_be_minimal", "a DER signature with a needless leading zero or a negative integer is accepted: several spellings of one signature",
   "    if (length === 0 || length >= 0x80 || content.length !== length || (content[0] & 0x80) !== 0 || (length > 1 && content[0] === 0 && (content[1] & 0x80) === 0)) {",
   "    if (length === 0 || length >= 0x80 || content.length !== length) {  // MUTATION", CHECK_P256_SIGNATURES),
  ("javascript_trailing_octets_after_the_der_integers_are_accepted", "a DER signature whose sequence length covers garbage after the two integers is accepted",
   '  if (position !== signature_octets.length) { throw new HardwareKeyRefused("hardware_signature_malformed", "the DER signature has trailing octets"); }\n', "  // MUTATION\n", CHECK_P256_SIGNATURES),
  ("javascript_an_unreadable_signature_raises_instead_of_being_invalid", "the pre-check of the prover crashes on a malformed device answer instead of refusing it",
   "    if (problem instanceof HardwareKeyRefused) { return false; }\n", "    if (problem instanceof HardwareKeyRefused) { throw problem; }  // MUTATION\n", CHECK_P256_SIGNATURES),
  ("javascript_the_rsa_modulus_size_is_not_checked", "an RSA key of 1024 or 3072 bits (or 2047) is accepted as a Level B key",
   "  return modulus > 0n && bit_length_of_a_non_negative_bigint(modulus) === RSA_MODULUS_BIT_LENGTH && modulus % 2n === 1n && public_exponent === RSA_PUBLIC_EXPONENT;",
   "  return modulus > 0n && modulus % 2n === 1n && public_exponent === RSA_PUBLIC_EXPONENT;  // MUTATION", CHECK_RSA),
  ("javascript_an_even_rsa_modulus_is_accepted", "an even modulus (never an RSA key) is accepted",
   "  return modulus > 0n && bit_length_of_a_non_negative_bigint(modulus) === RSA_MODULUS_BIT_LENGTH && modulus % 2n === 1n && public_exponent === RSA_PUBLIC_EXPONENT;",
   "  return modulus > 0n && bit_length_of_a_non_negative_bigint(modulus) === RSA_MODULUS_BIT_LENGTH && public_exponent === RSA_PUBLIC_EXPONENT;  // MUTATION", CHECK_RSA),
  ("javascript_the_rsa_exponent_is_not_checked", "a key with the exponent 3 (or any other) is accepted although the circuit is built for 65537",
   "  return modulus > 0n && bit_length_of_a_non_negative_bigint(modulus) === RSA_MODULUS_BIT_LENGTH && modulus % 2n === 1n && public_exponent === RSA_PUBLIC_EXPONENT;",
   "  return modulus > 0n && bit_length_of_a_non_negative_bigint(modulus) === RSA_MODULUS_BIT_LENGTH && modulus % 2n === 1n;  // MUTATION", CHECK_RSA),
  ("javascript_an_rsa_signature_need_not_be_below_the_modulus", "(s + n) is accepted whenever s is: the same value m^e modulo n has several spellings",
   "  if (!(signature_integer >= 0n && signature_integer < modulus)) { return false; }\n", "  // MUTATION\n", CHECK_RSA),
  ("javascript_only_the_tail_of_the_rsa_block_is_compared", "the padding is not checked (block type, separator, 0xff octets): the classic forgery family of PKCS#1 v1.5",
   "  return convert_a_bigint_to_octets_of_an_exact_length(recovered_message, RSA_SIGNATURE_OCTET_COUNT).equals(expected_encoded_message);",
   "  return convert_a_bigint_to_octets_of_an_exact_length(recovered_message, RSA_SIGNATURE_OCTET_COUNT).subarray(RSA_SIGNATURE_OCTET_COUNT - 51)"
   ".equals(expected_encoded_message.subarray(RSA_SIGNATURE_OCTET_COUNT - 51));  // MUTATION", CHECK_RSA),
  ("javascript_the_digest_info_is_left_out_of_the_rsa_block", "the block is built without the algorithm identifier: genuine signatures fail",
   "Buffer.from([0]), SHA256_DIGEST_INFO_PREFIX_OCTETS, Buffer.from(digest_octets)]);", "Buffer.from([0]), Buffer.from(digest_octets)]);  // MUTATION", CHECK_RSA),
  ("javascript_the_p256_key_hash_has_the_label_of_the_rsa_key", "the hash of a P-256 key is made with the label of the other key type",
   "  return poseidon_hash_of_field_elements([LABEL_FOR_HARDWARE_KEY]\n", "  return poseidon_hash_of_field_elements([LABEL_FOR_HARDWARE_KEY_RSA]  // MUTATION\n", CHECK_KEY_HASHES_AND_THE_LEAF),
  ("javascript_the_p256_key_hash_takes_the_coordinates_swapped", "x and y in the other order in the key hash",
   "    .concat(split_integer_into_little_endian_limbs(public_point_x, BITS_PER_P256_COORDINATE_LIMB, NUMBER_OF_P256_COORDINATE_LIMBS))\n"
   "    .concat(split_integer_into_little_endian_limbs(public_point_y, BITS_PER_P256_COORDINATE_LIMB, NUMBER_OF_P256_COORDINATE_LIMBS)));",
   "    .concat(split_integer_into_little_endian_limbs(public_point_y, BITS_PER_P256_COORDINATE_LIMB, NUMBER_OF_P256_COORDINATE_LIMBS))\n"
   "    .concat(split_integer_into_little_endian_limbs(public_point_x, BITS_PER_P256_COORDINATE_LIMB, NUMBER_OF_P256_COORDINATE_LIMBS)));  // MUTATION", CHECK_KEY_HASHES_AND_THE_LEAF),
  ("javascript_the_p256_coordinate_limbs_are_of_42_bits", "the key hash is made from 42-bit limbs: a coordinate no longer fits",
   "export const BITS_PER_P256_COORDINATE_LIMB = Number(P256_SPECIFICATION.coordinate_limbs.bits_per_limb);", "export const BITS_PER_P256_COORDINATE_LIMB = 42;  // MUTATION", CHECK_KEY_HASHES_AND_THE_LEAF),
  ("javascript_the_rsa_key_hash_leaves_out_the_last_limb", "the top limb of the modulus is not part of the key hash: two keys with the same low 2000 bits share a hash",
   "  return poseidon_hash_of_field_elements([LABEL_FOR_HARDWARE_KEY_RSA, hash_of_the_first_fifteen_limbs, limbs[15], limbs[16]]);",
   "  return poseidon_hash_of_field_elements([LABEL_FOR_HARDWARE_KEY_RSA, hash_of_the_first_fifteen_limbs, limbs[15], 0n]);  // MUTATION", CHECK_KEY_HASHES_AND_THE_LEAF),
  ("javascript_the_rsa_inner_hash_has_only_14_limbs", "limb 14 of the modulus is not part of the key hash",
   "  const hash_of_the_first_fifteen_limbs = poseidon_hash_of_field_elements([LABEL_FOR_HARDWARE_KEY_RSA].concat(limbs.slice(0, 15)));",
   "  const hash_of_the_first_fifteen_limbs = poseidon_hash_of_field_elements([LABEL_FOR_HARDWARE_KEY_RSA].concat(limbs.slice(0, 14)));  // MUTATION", CHECK_KEY_HASHES_AND_THE_LEAF),
  ("javascript_the_key_hash_of_an_rsa_key_object_uses_the_p256_function", "the dispatcher on the key type picks the wrong hash",
   "{ return compute_the_rsa_2048_hardware_key_hash(key.rsa_modulus); }", "{ return compute_the_p256_hardware_key_hash(key.rsa_modulus, key.rsa_modulus); }  // MUTATION", CHECK_KEY_HASHES_AND_THE_LEAF),
  ("javascript_the_leaf_does_not_contain_the_key_hash", "the leaf of a Level B list does not depend on the hardware key",
   "  return poseidon_hash_of_field_elements([LABEL_FOR_HARDWARE_ENTRY, entry, hardware_key_hash]);", "  return poseidon_hash_of_field_elements([LABEL_FOR_HARDWARE_ENTRY, entry, entry]);  // MUTATION",
   CHECK_KEY_HASHES_AND_THE_LEAF),
  ("javascript_the_leaf_has_the_label_of_the_key_hash", "the leaf is made with another domain separation label",
   "  return poseidon_hash_of_field_elements([LABEL_FOR_HARDWARE_ENTRY, entry, hardware_key_hash]);", "  return poseidon_hash_of_field_elements([LABEL_FOR_HARDWARE_KEY, entry, hardware_key_hash]);  // MUTATION",
   CHECK_KEY_HASHES_AND_THE_LEAF),
  ("javascript_the_leaf_arguments_are_swapped", "entry and key hash in the other order",
   "  return poseidon_hash_of_field_elements([LABEL_FOR_HARDWARE_ENTRY, entry, hardware_key_hash]);", "  return poseidon_hash_of_field_elements([LABEL_FOR_HARDWARE_ENTRY, hardware_key_hash, entry]);  // MUTATION",
   CHECK_KEY_HASHES_AND_THE_LEAF),
]

FILE_OF_THE_SPECIFICATION_DEFINITION_BY_NAME = {
  "the_specification_says_digest_limbs_of_42_bits": PROTOCOL_CONVENTIONS_FILE,
  "the_specification_changes_the_text_of_a_label": LABELS_FILE,
  "the_generated_circom_constants_are_stale": GENERATED_CIRCOM_CONSTANTS_FILE,
  "the_specification_does_not_list_a_reason_code_that_the_libraries_raise": PROTOCOL_CONVENTIONS_FILE,
  "the_specification_has_another_digest_info_prefix": PROTOCOL_CONVENTIONS_FILE,
  "the_specification_has_another_p256_generator": PROTOCOL_CONVENTIONS_FILE,
  "the_specification_says_the_rsa_exponent_is_3": PROTOCOL_CONVENTIONS_FILE}


def make_the_mutations(definitions: List[MutationDefinition], file_relative_to_the_project_root_for: object) -> List[Mutation]:
  mutations = []
  for name, what_real_defect_it_stands_for, old_text, new_text, check_number in definitions:
    file_name = file_relative_to_the_project_root_for(name) if callable(file_relative_to_the_project_root_for) else file_relative_to_the_project_root_for
    expected_checks: Set[int] = {check_number}
    mutations.append(Mutation(name, what_real_defect_it_stands_for, file_name, old_text, new_text, expected_checks))
  return mutations


def find_the_gate_file_name_that_starts_with(prefix: str) -> str:
  matches = sorted(path.name for path in (machinery.PROJECT_ROOT / "gates").glob(prefix + "*.py"))
  if len(matches) != 1:
    raise SystemExit(f"expected exactly one gate file that starts with {prefix}, found {matches}")
  return matches[0]


MUTATIONS_OF_ENTRY_C6_1_PYTHON: List[Mutation] = (
  make_the_mutations(PYTHON_DEFINITIONS, PYTHON_LEVEL_B_FILE) + make_the_mutations(SPECIFICATION_DEFINITIONS, lambda name: FILE_OF_THE_SPECIFICATION_DEFINITION_BY_NAME[name]))
MUTATIONS_OF_ENTRY_C6_1_JAVASCRIPT: List[Mutation] = make_the_mutations(JAVASCRIPT_DEFINITIONS, JAVASCRIPT_LEVEL_B_FILE)

# ------------------------------------------------------------------------------------------------------------------------------------------------------------------ entry c6_4
# Gate C6.4: the hardware key lists of the List Publisher. The defects planted are those of the publisher's own logic: what a leaf is made of, what a removed entry becomes, which keys are refused and in
# which order, that a list is at most one kind and keeps it, what the answers say, the migration of an old database, the status of the refusals over HTTP, and (so that the end to end check has its own
# teeth) the prover's lookup of the leaf. The first check of the gate that fails must be the one named (the machinery stops at the first failure).
LIST_PUBLISHER_CORE_FILE = "python/airs_zero_knowledge_privacy_recipes/publisher/list_publisher_core.py"
LIST_PUBLISHER_WSGI_FILE = "python/airs_zero_knowledge_privacy_recipes/publisher/list_publisher_wsgi_application.py"
HARDWARE_KEY_PRESENTATIONS_FILE = "python/airs_zero_knowledge_privacy_recipes/presentations/hardware_key_presentations.py"
CHECK_OF_C6_4_THE_LEAF = 1
CHECK_OF_C6_4_THE_REFUSALS = 2
CHECK_OF_C6_4_THE_KINDS = 3
CHECK_OF_C6_4_OVER_HTTP = 4
CHECK_OF_C6_4_THE_OLD_DATABASE = 5
CHECK_OF_C6_4_END_TO_END = 6

THE_KEY_BLOCK_OF_THE_ENROLLMENT = (
  "      hardware_key_hash_wire_text: Optional[str] = None\n"
  "      if definition.hardware_key_type_name:\n"
  "        # A hardware key list binds the entry to the key that signed this very request (`cnf.jwk` of the access token): the agent proved possession of it a moment ago. The key must\n"
  "        # be of the list's key type and acceptable (a point of the curve; an RSA modulus of exactly 2048 bits with exponent 65537): the proof circuit does not check either.\n"
  "        try:\n"
  "          hardware_public_key = read_a_hardware_public_key_from_a_json_web_key_or_refuse(credential.confirmation_jwk, definition.hardware_key_type_name)\n"
  "        except HardwareKeyRefused as refusal:\n"
  "          raise EnrollmentRefused(refusal.reason_code, refusal.safe_message) from None\n"
  "        hardware_key_hash_wire_text = encode_field_element_as_wire_text(compute_the_hardware_key_hash_of_a_key(hardware_public_key))\n")
THE_TRY_BLOCK_OF_THE_KEY_BLOCK = (
  "        try:\n"
  "          hardware_public_key = read_a_hardware_public_key_from_a_json_web_key_or_refuse(credential.confirmation_jwk, definition.hardware_key_type_name)\n"
  "        except HardwareKeyRefused as refusal:\n"
  "          raise EnrollmentRefused(refusal.reason_code, refusal.safe_message) from None\n"
  "        hardware_key_hash_wire_text = encode_field_element_as_wire_text(compute_the_hardware_key_hash_of_a_key(hardware_public_key))\n")
THE_TIER_CHECK_OF_THE_ENROLLMENT = "      if credential.trust_tier not in definition.qualifying_trust_tiers:\n"
THE_COMMITMENT_CHECK_OF_THE_ENROLLMENT = '        raise EnrollmentRefused("commitment_already_on_the_list", "this commitment is already on the list")\n'

MUTATIONS_OF_ENTRY_C6_4: List[Mutation] = [
  Mutation("a_hardware_key_list_publishes_the_commitment_as_the_leaf", "the key is left out of the leaf: any key can be used with any entry", LIST_PUBLISHER_CORE_FILE,
           '        leaves.append(compute_the_hardware_bound_list_leaf(commitment, decode_field_element_from_wire_text(row["hardware_key_hash"], "stored hardware key hash")))',
           "        leaves.append(commitment)  # MUTATION", {CHECK_OF_C6_4_THE_LEAF}),
  Mutation("a_removed_entry_of_a_hardware_key_list_keeps_a_leaf", "removal does not give the leaf 0: the removed agent's entry stays provable under its key hash", LIST_PUBLISHER_CORE_FILE,
           "      if commitment != 0 and list_is_a_hardware_key_list:\n",
           '      if list_is_a_hardware_key_list and row["hardware_key_hash"] is not None:  # MUTATION: a removed entry (commitment 0) is also given a leaf\n', {CHECK_OF_C6_4_THE_LEAF}),
  Mutation("a_hardware_key_list_that_is_not_stored_as_one_is_an_ordinary_list", "the kind of a new list is not stored: the publisher makes plain commitments the leaves of what is a hardware key list", LIST_PUBLISHER_CORE_FILE,
           "definition.ticket_limit_per_period, 1 if definition.sealed_identifiers else 0, definition.hardware_key_type_name))",
           'definition.ticket_limit_per_period, 1 if definition.sealed_identifiers else 0, ""))  # MUTATION', {CHECK_OF_C6_4_THE_LEAF}),
  Mutation("an_ordinary_list_also_reads_the_key", "every list asks for a hardware key: an ordinary list no longer takes the agents it always took", LIST_PUBLISHER_CORE_FILE,
           "      if definition.hardware_key_type_name:\n        # A hardware key list binds the entry",
           "      if True:  # MUTATION: every list reads the key\n        # A hardware key list binds the entry", {CHECK_OF_C6_4_THE_LEAF}),
  Mutation("the_rsa_key_hash_ignores_the_last_limb", "two RSA keys that differ only in their top bits get one key hash: one entry fits both keys (the publisher's independent formula is a second witness next to C6.1)",
           "python/airs_zero_knowledge_privacy_recipes/core/hardware_key_arithmetic_for_level_b.py",
           "  return poseidon_hash_of_field_elements([LABEL_FOR_HARDWARE_KEY_RSA, hash_of_the_first_fifteen_limbs, limbs[15], limbs[16]])",
           "  return poseidon_hash_of_field_elements([LABEL_FOR_HARDWARE_KEY_RSA, hash_of_the_first_fifteen_limbs, limbs[15], 0])  # MUTATION", {CHECK_OF_C6_4_THE_LEAF}),
  Mutation("the_key_type_of_the_list_is_not_enforced", "a key is read as the type that it says it is: an RSA key can be bound to a P-256 list (and the circuit of that list would then check nothing about it)", LIST_PUBLISHER_CORE_FILE,
           "read_a_hardware_public_key_from_a_json_web_key_or_refuse(credential.confirmation_jwk, definition.hardware_key_type_name)",
           'read_a_hardware_public_key_from_a_json_web_key_or_refuse(credential.confirmation_jwk, "rsa_2048" if isinstance(credential.confirmation_jwk, dict) and credential.confirmation_jwk.get("kty") == "RSA" '
           "else definition.hardware_key_type_name)  # MUTATION", {CHECK_OF_C6_4_THE_REFUSALS}),
  Mutation("a_refused_key_does_not_stop_the_enrollment", "the refusal is swallowed: the entry is made without a key hash", LIST_PUBLISHER_CORE_FILE, THE_TRY_BLOCK_OF_THE_KEY_BLOCK,
           "        try:\n"
           "          hardware_public_key = read_a_hardware_public_key_from_a_json_web_key_or_refuse(credential.confirmation_jwk, definition.hardware_key_type_name)\n"
           "          hardware_key_hash_wire_text = encode_field_element_as_wire_text(compute_the_hardware_key_hash_of_a_key(hardware_public_key))\n"
           "        except HardwareKeyRefused:  # MUTATION: a key that cannot be bound does not stop the enrollment\n"
           "          hardware_key_hash_wire_text = None\n", {CHECK_OF_C6_4_THE_REFUSALS}),
  Mutation("the_refusal_message_repeats_the_key_of_the_credential", "the message of the refusal holds the key that was refused: it travels to the agent, to logs and to whoever sees the answer", LIST_PUBLISHER_CORE_FILE,
           "          raise EnrollmentRefused(refusal.reason_code, refusal.safe_message) from None",
           "          raise EnrollmentRefused(refusal.reason_code, refusal.safe_message + ' ' + json.dumps(credential.confirmation_jwk, default=str)) from None  # MUTATION", {CHECK_OF_C6_4_THE_REFUSALS}),
  Mutation("the_key_is_checked_after_the_identifier_and_the_commitment", "the order of the rules changes: an identifier that is already on the list is reported before a key that cannot be bound", LIST_PUBLISHER_CORE_FILE,
           THE_KEY_BLOCK_OF_THE_ENROLLMENT, "", {CHECK_OF_C6_4_THE_REFUSALS}, ((THE_COMMITMENT_CHECK_OF_THE_ENROLLMENT, THE_COMMITMENT_CHECK_OF_THE_ENROLLMENT + THE_KEY_BLOCK_OF_THE_ENROLLMENT),)),
  Mutation("the_key_is_checked_before_the_tier", "the order of the rules changes: a tier that does not qualify is reported as a key problem", LIST_PUBLISHER_CORE_FILE,
           THE_KEY_BLOCK_OF_THE_ENROLLMENT, "", {CHECK_OF_C6_4_THE_REFUSALS}, ((THE_TIER_CHECK_OF_THE_ENROLLMENT, THE_KEY_BLOCK_OF_THE_ENROLLMENT + THE_TIER_CHECK_OF_THE_ENROLLMENT),)),
  Mutation("a_hardware_key_list_may_also_be_a_sealed_or_a_rate_list", "a list of two kinds: the leaf of one kind is published for entries that the other kind's rules were made for", LIST_PUBLISHER_CORE_FILE,
           '    if definition.hardware_key_type_name != "" and (definition.ticket_limit_per_period is not None or definition.sealed_identifiers):\n'
           '      raise ValueError("a list is at most one kind: a hardware key list (Level B) cannot also be a rate list (R4) or a sealed list (R5)")\n',
           "    # MUTATION: a hardware key list may also be a rate list or a sealed list\n", {CHECK_OF_C6_4_THE_KINDS}),
  Mutation("an_unknown_hardware_key_type_name_is_accepted", "any text names a key type: a list that no key can ever be enrolled in, or a typing mistake that looks like a hardware key list", LIST_PUBLISHER_CORE_FILE,
           '    if not isinstance(definition.hardware_key_type_name, str) or (definition.hardware_key_type_name != "" and definition.hardware_key_type_name not in NAMES_OF_THE_HARDWARE_KEY_TYPES):',
           "    if not isinstance(definition.hardware_key_type_name, str):  # MUTATION: any text is a key type name", {CHECK_OF_C6_4_THE_KINDS}),
  Mutation("the_summary_does_not_name_the_kind_of_a_list", "the summary of a hardware key list says that it is an ordinary list", LIST_PUBLISHER_CORE_FILE,
           'bool(row["sealed_identifiers"]),\n                                     row["hardware_key_type_name"] or ""))',
           'bool(row["sealed_identifiers"]),\n                                     ""))  # MUTATION', {CHECK_OF_C6_4_THE_KINDS}),
  Mutation("a_second_definition_changes_the_kind_of_an_existing_list", "creating a list that exists changes its kind: the leaves of every entry change under the feet of the agents", LIST_PUBLISHER_CORE_FILE,
           '      if connection.execute("SELECT 1 FROM lists WHERE list_name = ?", (definition.list_name,)).fetchone() is not None:\n        return False\n',
           '      if connection.execute("SELECT 1 FROM lists WHERE list_name = ?", (definition.list_name,)).fetchone() is not None:\n'
           '        connection.execute("UPDATE lists SET hardware_key_type_name = ? WHERE list_name = ?", (definition.hardware_key_type_name, definition.list_name))  # MUTATION\n'
           "        return False\n", {CHECK_OF_C6_4_THE_KINDS}),
  Mutation("the_http_listing_does_not_name_the_hardware_key_type", "an agent cannot see from the listing which lists need a hardware key", LIST_PUBLISHER_WSGI_FILE,
           '    if summary.hardware_key_type_name:\n      public_object["hardware_key_type"]', '    if False:  # MUTATION\n      public_object["hardware_key_type"]', {CHECK_OF_C6_4_THE_KINDS}),
  Mutation("the_http_listing_names_an_empty_hardware_key_type_for_every_list", "the answer for every other list has a new member: clients that read the listing strictly stop working", LIST_PUBLISHER_WSGI_FILE,
           '    if summary.hardware_key_type_name:\n      public_object["hardware_key_type"]', '    if True:  # MUTATION\n      public_object["hardware_key_type"]', {CHECK_OF_C6_4_THE_KINDS}),
  Mutation("the_status_of_a_key_of_the_wrong_type_is_400", "the refusal of a key of the wrong type has another status than the other refusals of the credential", LIST_PUBLISHER_WSGI_FILE,
           '"hardware_key_wrong_type": 403', '"hardware_key_wrong_type": 400', {CHECK_OF_C6_4_OVER_HTTP}),
  Mutation("the_status_table_lacks_the_code_for_a_modulus_that_is_not_acceptable", "a refusal for which the table has no status becomes a server error", LIST_PUBLISHER_WSGI_FILE,
           '"hardware_key_not_a_valid_rsa_2048_key": 403}', '"hardware_key_not_a_valid_rsa_2048_key_MUTATION": 403}', {CHECK_OF_C6_4_OVER_HTTP}),
  Mutation("the_status_table_lacks_the_code_for_a_point_off_the_curve", "a refusal (that no honest-looking request reaches over HTTP) has no status: a server error the day a client can reach it",
           LIST_PUBLISHER_WSGI_FILE, '"hardware_key_not_a_valid_p256_point": 403', '"hardware_key_not_a_valid_p256_point_MUTATION": 403', {CHECK_OF_C6_4_OVER_HTTP}),
  Mutation("the_status_table_lacks_the_code_for_a_malformed_key", "the same for a malformed key", LIST_PUBLISHER_WSGI_FILE, '"hardware_key_malformed": 403', '"hardware_key_malformed_MUTATION": 403', {CHECK_OF_C6_4_OVER_HTTP}),
  Mutation("the_http_answer_to_a_refused_key_repeats_the_key", "the application puts the key of the token into the answer (the core's message is clean)", LIST_PUBLISHER_WSGI_FILE,
           "refusal.reason_code, refusal.message)", "refusal.reason_code, refusal.message + ' ' + json.dumps(authenticated.credential.confirmation_jwk))  # MUTATION", {CHECK_OF_C6_4_OVER_HTTP}),
  Mutation("a_damaged_record_is_published_without_its_key", "an entry that has lost its stored key hash is published as a plain commitment instead of stopping the publisher", LIST_PUBLISHER_CORE_FILE,
           '        if row["hardware_key_hash"] is None:\n          raise RuntimeError("an entry of a hardware key list has no stored key hash: the private record is damaged")\n',
           '        if row["hardware_key_hash"] is None:  # MUTATION: a damaged record is published as an entry without a key\n          leaves.append(commitment)\n          continue\n', {CHECK_OF_C6_4_THE_OLD_DATABASE}),
  Mutation("the_entries_table_of_an_old_database_is_not_migrated", "an old database gets no column for the key hash: the first agent of a hardware key list stops the publisher", LIST_PUBLISHER_CORE_FILE,
           '      if "hardware_key_hash" not in existing_entry_column_names:  # every entry of such a database is an entry of a list that is not a hardware key list (NULL)\n'
           '        connection.execute("ALTER TABLE entries ADD COLUMN hardware_key_hash TEXT")\n',
           "      pass  # MUTATION: the entries table of an old database is not migrated\n", {CHECK_OF_C6_4_THE_OLD_DATABASE}),
  Mutation("the_lists_table_of_an_old_database_is_not_migrated", "an old database gets no column for the kind of a list: the publisher cannot read the lists that it has", LIST_PUBLISHER_CORE_FILE,
           '      if "hardware_key_type_name" not in existing_column_names:  # and for a database made before hardware key lists existed (NULL = not a hardware key list)\n'
           '        connection.execute("ALTER TABLE lists ADD COLUMN hardware_key_type_name TEXT")\n',
           "      pass  # MUTATION: the lists table of an old database is not migrated\n", {CHECK_OF_C6_4_THE_OLD_DATABASE}),
  Mutation("the_entries_column_is_added_at_every_opening", "the migration does not look whether the column exists: the second opening of any database fails", LIST_PUBLISHER_CORE_FILE,
           'if "hardware_key_hash" not in existing_entry_column_names:', "if True:  # MUTATION: the column is added every time", {CHECK_OF_C6_4_THE_LEAF}),
  Mutation("the_prover_looks_for_the_commitment_not_the_hardware_leaf", "the agent searches the hardware key list for its plain commitment and never finds it (the end to end check's own tooth)", HARDWARE_KEY_PRESENTATIONS_FILE,
           "  hardware_bound_leaf = compute_the_hardware_bound_list_leaf(entry, compute_the_hardware_key_hash_of_a_key(hardware_public_key))",
           "  hardware_bound_leaf = entry  # MUTATION", {CHECK_OF_C6_4_END_TO_END}),
]

# ------------------------------------------------------------------------------------------------------------------------------------------------------------------ entries c6_6_python and c6_6_javascript
# Gate C6.6: the Level B test vectors run by both libraries. What is mutated is the LIBRARY under test (the vector files and the runners stay as they are, and checks 1 and 2 only read the files, so they pass): a defect
# of the Python library must be reported by check 4 (the Python runner), a defect of the JavaScript library by check 3 (the JavaScript runner). Every defect of the arithmetic that gate C6.1 plants is planted again,
# with the same texts, and is now looked for in the VECTORS; one that survives shows a vector that is missing (the vector is then added, never the mutation weakened). In addition the defects of the Level B
# VERIFIER are planted: the digest limbs of a fixed challenge, the nickname and the list root in each other's places, a replay that is not refused, a scope, a challenge or a recipe name that is not compared.
CHECK_OF_C6_6_THE_JAVASCRIPT_RUNNER = 3
CHECK_OF_C6_6_THE_PYTHON_RUNNER = 4
NUMBER_OF_CHECKS_OF_GATE_C6_6 = 6
COMMON_PRESENTATION_STEPS_PYTHON_FILE = "python/airs_zero_knowledge_privacy_recipes/presentations/common_presentation_verification_steps.py"
COMMON_PRESENTATION_STEPS_JAVASCRIPT_FILE = "javascript/src/presentations/common_presentation_verification_steps.mjs"
HARDWARE_KEY_PRESENTATIONS_JAVASCRIPT_FILE = "javascript/src/presentations/hardware_key_presentations.mjs"


def retarget_the_definitions_of_gate_c6_1_to_gate_c6_6(definitions: List[MutationDefinition], check_number_of_the_runner: int) -> List[MutationDefinition]:
  return [(name + "_and_the_vectors_must_see_it", what_real_defect_it_stands_for, old_text, new_text, check_number_of_the_runner)
          for name, what_real_defect_it_stands_for, old_text, new_text, _check_number_of_gate_c6_1 in definitions]


VERIFIER_DEFINITIONS_OF_C6_6_PYTHON: List[Tuple[str, str, str, str, str]] = [
  ("python_verifier_the_digest_limbs_are_those_of_a_fixed_challenge", "the verifier builds the digest limbs from the challenge 1, not from its own challenge: no genuine proof verifies", HARDWARE_KEY_PRESENTATIONS_FILE,
   "  for limb_position, limb in enumerate(compute_the_six_challenge_digest_limbs(expected_challenge_field_element)):\n",
   "  for limb_position, limb in enumerate(compute_the_six_challenge_digest_limbs(1)):  # MUTATION: the limbs of a fixed challenge\n"),
  ("python_verifier_the_nickname_and_the_list_root_swap_places", "the public signals take the nickname for the list root and the list root for the nickname: no genuine proof verifies", HARDWARE_KEY_PRESENTATIONS_FILE,
   '  public_values: Dict[str, int] = {"list_root": trusted_root.root, "nickname": presented_nickname, "scope": expected_scope_field_element}\n',
   '  public_values: Dict[str, int] = {"list_root": presented_nickname, "nickname": trusted_root.root, "scope": expected_scope_field_element}  # MUTATION\n'),
  ("python_verifier_a_replay_is_not_refused", "the answer of the registry is ignored: a presentation can be shown again and again", HARDWARE_KEY_PRESENTATIONS_FILE,
   '  if not registry.try_to_record_this_challenge_as_accepted_exactly_once(encode_field_element_as_wire_text(expected_challenge_field_element)):\n    raise PresentationRejectedWithReasonCode("challenge_already_used")\n',
   "  registry.try_to_record_this_challenge_as_accepted_exactly_once(encode_field_element_as_wire_text(expected_challenge_field_element))  # MUTATION: the answer is ignored\n"),
  ("python_verifier_the_scope_of_the_presentation_is_not_compared", "a presentation for another origin or period is taken for one for this relying party", HARDWARE_KEY_PRESENTATIONS_FILE,
   '  if presentation["scope"] != expected_scope_text:\n    raise PresentationRejectedWithReasonCode("scope_mismatch")\n', "  # MUTATION: the scope of the presentation is not compared\n"),
  ("python_verifier_the_challenge_of_the_presentation_is_not_compared", "a presentation for another challenge is judged by the proof alone", HARDWARE_KEY_PRESENTATIONS_FILE,
   '  if presented_challenge != expected_challenge_field_element:\n    raise PresentationRejectedWithReasonCode("challenge_mismatch")\n', "  # MUTATION: the challenge of the presentation is not compared\n"),
  ("python_verifier_the_recipe_name_is_not_compared", "a presentation of the other Level B recipe (the other key type), or of plain R1, is taken for this recipe's", COMMON_PRESENTATION_STEPS_PYTHON_FILE,
   '  if presentation.get("recipe") != recipe_definition.recipe_name:\n    raise PresentationRejectedWithReasonCode("presentation_wrong_recipe")\n', "  # MUTATION: the recipe name is not compared\n"),
]

VERIFIER_DEFINITIONS_OF_C6_6_JAVASCRIPT: List[Tuple[str, str, str, str, str]] = [
  ("javascript_verifier_the_digest_limbs_are_those_of_a_fixed_challenge", "the verifier builds the digest limbs from the challenge 1, not from its own challenge: no genuine proof verifies", HARDWARE_KEY_PRESENTATIONS_JAVASCRIPT_FILE,
   "  compute_the_six_challenge_digest_limbs(expected_challenge_field_element).forEach(", "  compute_the_six_challenge_digest_limbs(1n).forEach("),
  ("javascript_verifier_the_nickname_and_the_list_root_swap_places", "the public signals take the nickname for the list root and the list root for the nickname: no genuine proof verifies", HARDWARE_KEY_PRESENTATIONS_JAVASCRIPT_FILE,
   "  const public_values = { list_root: trusted_root.root, nickname: presented_nickname, scope: expected_scope_field_element };\n",
   "  const public_values = { list_root: presented_nickname, nickname: trusted_root.root, scope: expected_scope_field_element };  // MUTATION\n"),
  ("javascript_verifier_a_replay_is_not_refused", "the answer of the registry is ignored: a presentation can be shown again and again", HARDWARE_KEY_PRESENTATIONS_JAVASCRIPT_FILE,
   '  if (!(await registry.try_to_record_this_challenge_as_accepted_exactly_once(encode_field_element_as_wire_text(expected_challenge_field_element)))) {\n    throw new PresentationRejectedWithReasonCode("challenge_already_used");\n  }\n',
   "  await registry.try_to_record_this_challenge_as_accepted_exactly_once(encode_field_element_as_wire_text(expected_challenge_field_element));  // MUTATION: the answer is ignored\n"),
  ("javascript_verifier_the_scope_of_the_presentation_is_not_compared", "a presentation for another origin or period is taken for one for this relying party", HARDWARE_KEY_PRESENTATIONS_JAVASCRIPT_FILE,
   '  if (presentation.scope !== expected_scope_text) { throw new PresentationRejectedWithReasonCode("scope_mismatch"); }\n', "  // MUTATION: the scope of the presentation is not compared\n"),
  ("javascript_verifier_the_challenge_of_the_presentation_is_not_compared", "a presentation for another challenge is judged by the proof alone", HARDWARE_KEY_PRESENTATIONS_JAVASCRIPT_FILE,
   '  if (presented_challenge !== expected_challenge_field_element) { throw new PresentationRejectedWithReasonCode("challenge_mismatch"); }\n', "  // MUTATION: the challenge of the presentation is not compared\n"),
  ("javascript_verifier_the_recipe_name_is_not_compared", "a presentation of the other Level B recipe (the other key type), or of plain R1, is taken for this recipe's", COMMON_PRESENTATION_STEPS_JAVASCRIPT_FILE,
   '  if (!Object.prototype.hasOwnProperty.call(presentation, "recipe") || presentation.recipe !== recipe_definition.recipe_name) {\n    throw new PresentationRejectedWithReasonCode("presentation_wrong_recipe");\n  }\n',
   "  // MUTATION: the recipe name is not compared\n"),
]


def make_the_mutations_of_a_c6_6_entry(arithmetic_definitions: List[MutationDefinition], arithmetic_file: str, verifier_definitions: List[Tuple[str, str, str, str, str]], check_number_of_the_runner: int) -> List[Mutation]:
  mutations = make_the_mutations(retarget_the_definitions_of_gate_c6_1_to_gate_c6_6(arithmetic_definitions, check_number_of_the_runner), arithmetic_file)
  for name, what_real_defect_it_stands_for, file_name, old_text, new_text in verifier_definitions:
    mutations.append(Mutation(name, what_real_defect_it_stands_for, file_name, old_text, new_text, {check_number_of_the_runner}))
  return mutations


MUTATIONS_OF_ENTRY_C6_6_PYTHON: List[Mutation] = make_the_mutations_of_a_c6_6_entry(PYTHON_DEFINITIONS, PYTHON_LEVEL_B_FILE, VERIFIER_DEFINITIONS_OF_C6_6_PYTHON, CHECK_OF_C6_6_THE_PYTHON_RUNNER)
MUTATIONS_OF_ENTRY_C6_6_JAVASCRIPT: List[Mutation] = make_the_mutations_of_a_c6_6_entry(JAVASCRIPT_DEFINITIONS, JAVASCRIPT_LEVEL_B_FILE, VERIFIER_DEFINITIONS_OF_C6_6_JAVASCRIPT, CHECK_OF_C6_6_THE_JAVASCRIPT_RUNNER)


# ------------------------------------------------------------------------------------------------------------------------------------------------------------------ entry c6_7
# Gate C6.7: the frozen records of real hardware keys, checked again offline. What is mutated is the LIBRARY under test; the record (made once by the correct library) is the oracle, so a defect in a function that
# made a part of the record shows as a difference from the record. Which check must fail FIRST depends on where the defective function is first used by the gate (the checks run in order):
#   2 (the digest and the signature): the signed message and the digest of a challenge (compared with hashlib) and the library's verification of the device's real signature;
#   3 (the list): the key hash, the leaf, the entry, the tree node (the leaves and the root of the record are compared with what the library computes);
#   4 (the statement): the scoped nickname of member 0 (compared with the nickname that the proofs carry);
#   5 (both libraries): the public signals of the verifier (digest limbs) and every refusal of the two verifiers (replay, scope, challenge, recipe, nickname/root swap), in both languages;
#   6 (the negative controls): a library check that must REFUSE something that only a planted damage shows (a changed device signature; a changed signature of the signed root record).
CHECK_OF_C6_7_THE_DIGEST_AND_THE_SIGNATURE = 2
CHECK_OF_C6_7_THE_LIST = 3
CHECK_OF_C6_7_THE_STATEMENT = 4
CHECK_OF_C6_7_THE_LIBRARIES = 5
CHECK_OF_C6_7_THE_NEGATIVE_CONTROLS = 6
NUMBER_OF_CHECKS_OF_GATE_C6_7 = 6
HASH_USES_FILE = "python/airs_zero_knowledge_privacy_recipes/core/hash_uses_with_domain_separation_labels.py"
SIGNED_ROOT_RECORDS_FILE = "python/airs_zero_knowledge_privacy_recipes/core/signed_root_records.py"

# (name of a definition of gate C6.1 in PYTHON_DEFINITIONS or JAVASCRIPT_DEFINITIONS) -> the check of gate C6.7 that must fail first; a defect of C6.1 that this gate cannot meet (an RSA defect, the
# validation of an invalid key, a malleable signature form, ...) is deliberately not listed: the record is of a P-256 key and holds only valid data, and the other gates look for those defects
NAMES_OF_THE_PYTHON_DEFINITIONS_FOR_C6_7_AND_THE_CHECK_THAT_MUST_FAIL: Dict[str, int] = {
  "python_the_signed_message_has_no_zero_octet": CHECK_OF_C6_7_THE_DIGEST_AND_THE_SIGNATURE,
  "python_the_challenge_is_written_little_endian_in_the_message": CHECK_OF_C6_7_THE_DIGEST_AND_THE_SIGNATURE,
  "python_the_digest_is_shortened_in_the_ecdsa_check": CHECK_OF_C6_7_THE_DIGEST_AND_THE_SIGNATURE,
  "python_the_64_octet_signature_is_read_as_s_then_r": CHECK_OF_C6_7_THE_DIGEST_AND_THE_SIGNATURE,
  "python_the_p256_key_hash_has_the_label_of_the_rsa_key": CHECK_OF_C6_7_THE_LIST,
  "python_the_p256_key_hash_takes_the_coordinates_swapped": CHECK_OF_C6_7_THE_LIST,
  # first run of this entry (2026-12-16): the expectation was check 3 (the key hash and the leaves), but the library's own reading of the device key splits the coordinates into limbs and raises
  # "the value does not fit in 6 limbs of 42 bits" already when check 2 asks the library to verify the signature: the defect is seen, one check earlier than reasoned
  "python_the_p256_coordinate_limbs_are_of_42_bits": CHECK_OF_C6_7_THE_DIGEST_AND_THE_SIGNATURE,
  "python_the_limbs_come_out_highest_first": CHECK_OF_C6_7_THE_LIST,
  "python_the_leaf_does_not_contain_the_key_hash": CHECK_OF_C6_7_THE_LIST,
  "python_the_leaf_arguments_are_swapped": CHECK_OF_C6_7_THE_LIST,
  "python_the_digest_limbs_are_of_42_bits": CHECK_OF_C6_7_THE_LIBRARIES,
  "python_the_digest_is_read_little_endian_into_limbs": CHECK_OF_C6_7_THE_LIBRARIES}
NAMES_OF_THE_JAVASCRIPT_DEFINITIONS_FOR_C6_7_AND_THE_CHECK_THAT_MUST_FAIL: Dict[str, int] = {
  "javascript_the_digest_limbs_are_of_42_bits": CHECK_OF_C6_7_THE_LIBRARIES,
  "javascript_the_digest_is_read_little_endian_into_limbs": CHECK_OF_C6_7_THE_LIBRARIES,
  "javascript_the_limbs_come_out_highest_first": CHECK_OF_C6_7_THE_LIBRARIES}

# defects that gate C6.1 does not plant: functions that the frozen record is the oracle of (file, old text that appears once, new text)
DEFINITIONS_OF_C6_7_THAT_ONLY_THIS_GATE_PLANTS: List[Tuple[str, str, str, str, str, int]] = [
  ("python_the_ecdsa_verification_accepts_every_signature_that_reaches_its_last_line", "the library's own check of the device's signature says yes whatever the signature: a device that signs something else (or a forger) is accepted",
   PYTHON_LEVEL_B_FILE, "  return recovered_point[0] % P256_GROUP_ORDER_N == signature_r\n", "  return True  # MUTATION: every signature that reaches the last line is accepted\n",
   CHECK_OF_C6_7_THE_NEGATIVE_CONTROLS),
  ("python_the_scoped_nickname_takes_the_secret_and_the_scope_in_the_other_order", "the nickname is the hash of the secret and the scope in the other order: every nickname differs from the one that the circuit computes",
   HASH_USES_FILE, "  return poseidon_hash_of_field_elements([LABEL_FOR_SCOPED_NICKNAME, scope_field_element, secret_scalar])",
   "  return poseidon_hash_of_field_elements([LABEL_FOR_SCOPED_NICKNAME, secret_scalar, scope_field_element])  # MUTATION", CHECK_OF_C6_7_THE_STATEMENT),
  ("python_the_merkle_node_takes_its_children_in_the_other_order", "the tree is built with left and right swapped: every root differs from the root that the circuit computes",
   HASH_USES_FILE, "  return poseidon_hash_of_field_elements([LABEL_FOR_TREE_NODE, left_child, right_child])",
   "  return poseidon_hash_of_field_elements([LABEL_FOR_TREE_NODE, right_child, left_child])  # MUTATION", CHECK_OF_C6_7_THE_LIST),
  ("python_the_list_entry_uses_only_the_x_coordinate", "the entry is a hash of the x coordinate of the member's point only (twice): two members with the same x collide and the entry differs from the circuit's",
   HASH_USES_FILE, "  return poseidon_hash_of_field_elements([LABEL_FOR_LIST_ENTRY, public_key_point[0], public_key_point[1]])",
   "  return poseidon_hash_of_field_elements([LABEL_FOR_LIST_ENTRY, public_key_point[0], public_key_point[0]])  # MUTATION", CHECK_OF_C6_7_THE_LIST),
  ("python_the_signature_of_a_signed_root_record_is_not_verified", "a signed root record with a forged or damaged signature is trusted",
   SIGNED_ROOT_RECORDS_FILE, '  try:\n    public_key.verify(signature, signed_text)\n  except InvalidSignature as problem:\n    raise SignedRootRecordError("the signature does not verify") from problem\n',
   "  # MUTATION: the signature is not verified\n", CHECK_OF_C6_7_THE_NEGATIVE_CONTROLS)]


def select_definitions_of_gate_c6_1_for_gate_c6_7(definitions: List[MutationDefinition], names_and_checks: Dict[str, int], file_of_the_definitions: str,
                                                  suffix_of_the_new_names: str = "_and_the_records_must_see_it") -> List[Mutation]:
  """Also used by the entries of gate C6.5 (suffix_of_the_new_names says who must see the defect); the default is the suffix of the entry c6_7, which the first version of this function made."""
  definitions_by_name = {definition[0]: definition for definition in definitions}
  names_that_do_not_exist = [name for name in names_and_checks if name not in definitions_by_name]
  if names_that_do_not_exist:
    raise AssertionError(f"no such definition of gate C6.1: {names_that_do_not_exist}")
  retargeted = [(name + suffix_of_the_new_names, definitions_by_name[name][1], definitions_by_name[name][2], definitions_by_name[name][3], check) for name, check in names_and_checks.items()]
  return make_the_mutations(retargeted, file_of_the_definitions)


def make_the_mutations_of_entry_c6_7() -> List[Mutation]:
  mutations = select_definitions_of_gate_c6_1_for_gate_c6_7(PYTHON_DEFINITIONS, NAMES_OF_THE_PYTHON_DEFINITIONS_FOR_C6_7_AND_THE_CHECK_THAT_MUST_FAIL, PYTHON_LEVEL_B_FILE)
  mutations += select_definitions_of_gate_c6_1_for_gate_c6_7(JAVASCRIPT_DEFINITIONS, NAMES_OF_THE_JAVASCRIPT_DEFINITIONS_FOR_C6_7_AND_THE_CHECK_THAT_MUST_FAIL, JAVASCRIPT_LEVEL_B_FILE)
  for name, what_real_defect_it_stands_for, file_name, old_text, new_text, check_number in DEFINITIONS_OF_C6_7_THAT_ONLY_THIS_GATE_PLANTS:
    mutations.append(Mutation(name, what_real_defect_it_stands_for, file_name, old_text, new_text, {check_number}))
  # the defects of the two verifiers that gate C6.6 plants: in this gate both verifiers are run by check 5 on the cases of the record
  for name, what_real_defect_it_stands_for, file_name, old_text, new_text in VERIFIER_DEFINITIONS_OF_C6_6_PYTHON + VERIFIER_DEFINITIONS_OF_C6_6_JAVASCRIPT:
    mutations.append(Mutation(name + "_and_the_records_must_see_it", what_real_defect_it_stands_for, file_name, old_text, new_text, {CHECK_OF_C6_7_THE_LIBRARIES}))
  return mutations


MUTATIONS_OF_ENTRY_C6_7: List[Mutation] = make_the_mutations_of_entry_c6_7()

# the defects of the gate's own code that judges the record of a YubiKey (DECISIONS F76): plain data in tools/mutation_definitions_of_gate_c6_7_yubikey_attestation_and_record_checks.py
MUTATIONS_OF_ENTRY_C6_7_GATE_YUBIKEY_CHECKS: List[Mutation] = [
  Mutation(name, what_real_defect_it_stands_for, file_name, old_text, new_text, {check_number})
  for name, what_real_defect_it_stands_for, file_name, old_text, new_text, check_number in DEFINITIONS_OF_THE_YUBIKEY_CHECKS_OF_GATE_C6_7]


# ------------------------------------------------------------------------------------------------------------------------------------------------------------------ entries c6_3_gate_checks_1_to_4, c6_3_gate_check_5, c6_3_gate_check_6
# The defects of the gate C6.3 itself (see the docstring above and tools/mutation_definitions_of_gate_c6_3_level_b_parameters_own_checks.py), as plain data: each definition names the one check that must fail first.
NUMBER_OF_CHECKS_OF_GATE_C6_3 = 6
SECONDS_AFTER_WHICH_A_RUN_AGAINST_ONE_COPY_OF_GATE_C6_3_THAT_RUNS_THE_PARAMETER_TOOL_IS_CALLED_HUNG = 3600  # the honest run of check 5 took 487 s to 671 s on the shared machine; with the P-256 circuit recompiled in a copy and a busy machine, 900 s is too tight


def make_the_mutations_of_a_gate_c6_3_entry_from_definitions(definitions: list) -> List[Mutation]:
  gate_file_of_c6_3 = "gates/" + find_the_gate_file_name_that_starts_with("gate_c6_3_")
  return [Mutation(name, what_real_defect_it_stands_for, gate_file_of_c6_3, old_text, new_text, {check_number}, further_replacements_in_the_same_file)
          for name, what_real_defect_it_stands_for, old_text, new_text, check_number, further_replacements_in_the_same_file in definitions]


MUTATIONS_OF_ENTRY_C6_3_GATE_CHECKS_1_TO_4: List[Mutation] = make_the_mutations_of_a_gate_c6_3_entry_from_definitions(DEFINITIONS_OF_THE_CHECKS_1_TO_4_OF_GATE_C6_3)
MUTATIONS_OF_ENTRY_C6_3_GATE_CHECK_5: List[Mutation] = make_the_mutations_of_a_gate_c6_3_entry_from_definitions(DEFINITIONS_OF_CHECK_5_OF_GATE_C6_3)
MUTATIONS_OF_ENTRY_C6_3_GATE_CHECK_6: List[Mutation] = make_the_mutations_of_a_gate_c6_3_entry_from_definitions(DEFINITIONS_OF_CHECK_6_OF_GATE_C6_3)


# ------------------------------------------------------------------------------------------------------------------------------------------------------------------ entries c6_5_python and c6_5_javascript
# Gate C6.5: the prover and the verifier of the RSA-2048 recipe in both languages, with real proofs (the P-256 recipe is the same code and is run by gate C6.8, which takes 16 minutes: a defect of this shared
# code is looked for here, with the RSA circuit, 80 s per run; what is specific to P-256 is planted by the entries c6_8_python and c6_8_javascript). What is mutated is the LIBRARY under test. The checks run in order, so the check that must fail FIRST is the first one
# that meets the defective behaviour:
#   1 (real presentations by the Python prover): what the signer is given and how often; the nickname, the digest limbs and the leaf of an honest presentation; both verifiers accept it
#   2 (real presentations by the JavaScript prover; the other period): the scope of a presentation is compared by the verifier
#   3 (the refusals of the prover, in both languages): every cheap refusal before the device is asked, the signature check before any proof, the reason codes, the number of calls of the signer
#   4 (the refusals of the verifier): replay, challenge, recipe name
#   5 (two valid but mismatched keys), 6 (what must not appear in any message)
# The defects of the arithmetic that gate C6.1 plants and that an honest RSA presentation meets are planted again (the signed message, the digest limbs, the RSA key hash, the leaf, the DigestInfo of the
# RSA block); the defects of the P-256 only functions, of the readers of keys and of the verification of malformed signatures are looked for by gates C6.1 and C6.6 and are not repeated here.
CHECK_OF_C6_5_THE_REAL_PRESENTATIONS_OF_THE_PYTHON_PROVER = 1
CHECK_OF_C6_5_THE_REAL_PRESENTATIONS_OF_THE_JAVASCRIPT_PROVER = 2
CHECK_OF_C6_5_THE_REFUSALS_OF_THE_PROVER = 3
CHECK_OF_C6_5_THE_REFUSALS_OF_THE_VERIFIER = 4
CHECK_OF_C6_5_WHAT_MUST_NOT_APPEAR = 6
NUMBER_OF_CHECKS_OF_GATE_C6_5 = 7

NAMES_OF_THE_PYTHON_DEFINITIONS_FOR_C6_5_AND_THE_CHECK_THAT_MUST_FAIL: Dict[str, int] = {
  "python_the_digest_limbs_are_of_42_bits": CHECK_OF_C6_5_THE_REAL_PRESENTATIONS_OF_THE_PYTHON_PROVER,
  "python_the_limbs_come_out_highest_first": CHECK_OF_C6_5_THE_REAL_PRESENTATIONS_OF_THE_PYTHON_PROVER,
  "python_the_signed_message_has_no_zero_octet": CHECK_OF_C6_5_THE_REAL_PRESENTATIONS_OF_THE_PYTHON_PROVER,
  "python_the_challenge_is_written_little_endian_in_the_message": CHECK_OF_C6_5_THE_REAL_PRESENTATIONS_OF_THE_PYTHON_PROVER,
  "python_the_digest_is_read_little_endian_into_limbs": CHECK_OF_C6_5_THE_REAL_PRESENTATIONS_OF_THE_PYTHON_PROVER,
  "python_the_digest_info_is_left_out_of_the_rsa_block": CHECK_OF_C6_5_THE_REAL_PRESENTATIONS_OF_THE_PYTHON_PROVER,
  "python_the_rsa_key_hash_leaves_out_the_last_limb": CHECK_OF_C6_5_THE_REAL_PRESENTATIONS_OF_THE_PYTHON_PROVER,
  "python_the_rsa_inner_hash_has_only_14_limbs": CHECK_OF_C6_5_THE_REAL_PRESENTATIONS_OF_THE_PYTHON_PROVER,
  "python_the_key_hash_of_an_rsa_key_object_uses_the_p256_function": CHECK_OF_C6_5_THE_REAL_PRESENTATIONS_OF_THE_PYTHON_PROVER,
  "python_the_leaf_does_not_contain_the_key_hash": CHECK_OF_C6_5_THE_REAL_PRESENTATIONS_OF_THE_PYTHON_PROVER,
  "python_the_leaf_has_the_label_of_the_key_hash": CHECK_OF_C6_5_THE_REAL_PRESENTATIONS_OF_THE_PYTHON_PROVER,
  "python_the_leaf_arguments_are_swapped": CHECK_OF_C6_5_THE_REAL_PRESENTATIONS_OF_THE_PYTHON_PROVER}
# In JavaScript the JavaScript VERIFIER is first used by check 1 (it judges the proof of the Python prover), and it uses the digest, the signed message and the limbs but not the key hash, the leaf or the RSA block;
# those are used first by the JavaScript PROVER, in check 2.
NAMES_OF_THE_JAVASCRIPT_DEFINITIONS_FOR_C6_5_AND_THE_CHECK_THAT_MUST_FAIL: Dict[str, int] = {
  "javascript_the_digest_limbs_are_of_42_bits": CHECK_OF_C6_5_THE_REAL_PRESENTATIONS_OF_THE_PYTHON_PROVER,
  "javascript_the_limbs_come_out_highest_first": CHECK_OF_C6_5_THE_REAL_PRESENTATIONS_OF_THE_PYTHON_PROVER,
  "javascript_the_signed_message_has_no_zero_octet": CHECK_OF_C6_5_THE_REAL_PRESENTATIONS_OF_THE_PYTHON_PROVER,
  "javascript_the_challenge_is_written_little_endian_in_the_message": CHECK_OF_C6_5_THE_REAL_PRESENTATIONS_OF_THE_PYTHON_PROVER,
  "javascript_the_digest_is_read_little_endian_into_limbs": CHECK_OF_C6_5_THE_REAL_PRESENTATIONS_OF_THE_PYTHON_PROVER,
  "javascript_the_digest_info_is_left_out_of_the_rsa_block": CHECK_OF_C6_5_THE_REAL_PRESENTATIONS_OF_THE_JAVASCRIPT_PROVER,
  "javascript_the_rsa_key_hash_leaves_out_the_last_limb": CHECK_OF_C6_5_THE_REAL_PRESENTATIONS_OF_THE_JAVASCRIPT_PROVER,
  "javascript_the_rsa_inner_hash_has_only_14_limbs": CHECK_OF_C6_5_THE_REAL_PRESENTATIONS_OF_THE_JAVASCRIPT_PROVER,
  "javascript_the_key_hash_of_an_rsa_key_object_uses_the_p256_function": CHECK_OF_C6_5_THE_REAL_PRESENTATIONS_OF_THE_JAVASCRIPT_PROVER,
  "javascript_the_leaf_does_not_contain_the_key_hash": CHECK_OF_C6_5_THE_REAL_PRESENTATIONS_OF_THE_JAVASCRIPT_PROVER,
  "javascript_the_leaf_has_the_label_of_the_key_hash": CHECK_OF_C6_5_THE_REAL_PRESENTATIONS_OF_THE_JAVASCRIPT_PROVER,
  "javascript_the_leaf_arguments_are_swapped": CHECK_OF_C6_5_THE_REAL_PRESENTATIONS_OF_THE_JAVASCRIPT_PROVER}

# defects of the PROVER, the same ones in both languages (name, what real defect it stands for, file, old text that appears once, new text, the check that must fail first)
PROVER_DEFINITIONS_OF_C6_5_PYTHON: List[Tuple[str, str, str, str, str, int]] = [
  ("python_prover_the_signer_is_given_the_digest_of_the_next_challenge", "the device is asked to sign the digest of another challenge than the one in the circuit input: the signature does not belong to the proof",
   HARDWARE_KEY_PRESENTATIONS_FILE, "  challenge_digest_octets = compute_the_level_b_challenge_digest_octets(challenge_field_element)\n",
   "  challenge_digest_octets = compute_the_level_b_challenge_digest_octets(challenge_field_element + 1)  # MUTATION: the digest of another challenge\n", CHECK_OF_C6_5_THE_REAL_PRESENTATIONS_OF_THE_PYTHON_PROVER),
  ("python_prover_the_digest_limbs_of_the_circuit_input_are_those_of_the_next_challenge", "the circuit is given the digest limbs of another challenge than the one that the device signed: the circuit refuses the witness",
   HARDWARE_KEY_PRESENTATIONS_FILE, "  digest_limbs = compute_the_six_challenge_digest_limbs(challenge_field_element)\n",
   "  digest_limbs = compute_the_six_challenge_digest_limbs(challenge_field_element + 1)  # MUTATION: the limbs of another challenge\n", CHECK_OF_C6_5_THE_REAL_PRESENTATIONS_OF_THE_PYTHON_PROVER),
  ("python_prover_the_device_is_asked_twice", "a retry that asks the device twice: two PIN prompts or two touches for one presentation",
   HARDWARE_KEY_PRESENTATIONS_FILE, "    signature_octets = hardware_signer(challenge_digest_octets)\n",
   "    hardware_signer(challenge_digest_octets)  # MUTATION: the device is asked twice\n    signature_octets = hardware_signer(challenge_digest_octets)\n", CHECK_OF_C6_5_THE_REAL_PRESENTATIONS_OF_THE_PYTHON_PROVER),
  ("python_prover_the_nickname_is_made_from_the_challenge_instead_of_the_scope", "the library's own nickname is not the circuit's: an honest presentation is never made",
   HARDWARE_KEY_PRESENTATIONS_FILE, "  nickname = compute_scoped_nickname(scope_field_element, secret_scalar)\n",
   "  nickname = compute_scoped_nickname(challenge_field_element, secret_scalar)  # MUTATION\n", CHECK_OF_C6_5_THE_REAL_PRESENTATIONS_OF_THE_PYTHON_PROVER),
  ("python_prover_the_signature_is_not_verified_before_the_proof_is_started", "a wrong signature starts a proof that costs minutes (P-256) and fails inside the circuit: the signature check of the prover is the refusal that spares it",
   HARDWARE_KEY_PRESENTATIONS_FILE,
   '  if not verify_a_hardware_signature_over_the_challenge_digest(hardware_public_key, challenge_digest_octets, signature_octets):\n'
   '    raise PresentationCannotBeCreated("hardware_signature_does_not_verify", "the signature that the hardware signer returned is not a valid signature by the enrolled key on this challenge")\n',
   "  # MUTATION: the signature is not verified here, before the proof is started\n", CHECK_OF_C6_5_THE_REFUSALS_OF_THE_PROVER),
  ("python_prover_a_malformed_signature_is_not_refused_as_malformed", "the refusal of the arithmetic module for an unreadable signature escapes as another exception instead of the reason code hardware_signature_malformed",
   HARDWARE_KEY_PRESENTATIONS_FILE, "    hardware_key_part_of_the_circuit_input = build_the_hardware_key_part_of_the_circuit_input(hardware_public_key, signature_octets)\n  except HardwareKeyRefused:\n",
   "    hardware_key_part_of_the_circuit_input = build_the_hardware_key_part_of_the_circuit_input(hardware_public_key, signature_octets)\n  except KeyboardInterrupt:  # MUTATION: the refusal escapes\n",
   CHECK_OF_C6_5_THE_REFUSALS_OF_THE_PROVER),
  ("python_prover_the_key_type_of_the_recipe_is_not_checked", "a key of the other type is taken for a key of this recipe's type",
   HARDWARE_KEY_PRESENTATIONS_FILE, '  if hardware_public_key.key_type_name != key_type_name:\n    raise PresentationCannotBeCreated("hardware_key_wrong_type", "the hardware key is not of the key type of this recipe")\n',
   "  # MUTATION: the key type of the key is not compared with the key type of the recipe\n", CHECK_OF_C6_5_THE_REFUSALS_OF_THE_PROVER),
  ("python_prover_the_public_signals_of_the_proof_are_not_compared_with_the_relation", "a proof of another relation (or of mismatched parameters) is handed out as a presentation",
   HARDWARE_KEY_PRESENTATIONS_FILE,
   "  if [str(text) for text in proof_and_public_signals.public_signals_as_decimal_strings] != expected_public_signal_texts:\n"
   "    # The circuit and this library disagree about the relation: a bug or mismatched parameters. Never hand out such a presentation.\n"
   '    raise PresentationCannotBeCreated("circuit_outputs_differ_from_the_relation", "the proof\'s public signals differ from the values computed by the library")\n',
   "  # MUTATION: the public signals of the proof are not compared with the values that the library computed\n", CHECK_OF_C6_5_THE_REFUSALS_OF_THE_PROVER),
  ("python_prover_a_root_one_second_too_old_is_used", "the maximum age of the signed root is exceeded by one second and the root is still used",
   HARDWARE_KEY_PRESENTATIONS_FILE, "  if now - trusted_root.issued_at > maximum_root_age_in_seconds:\n",
   "  if now - trusted_root.issued_at > maximum_root_age_in_seconds + 1:  # MUTATION: one second too old is still used\n", CHECK_OF_C6_5_THE_REFUSALS_OF_THE_PROVER),
  ("python_prover_a_list_one_entry_too_small_is_used", "the minimum list size is not enforced at its boundary: too few members to hide among",
   HARDWARE_KEY_PRESENTATIONS_FILE, "  if trusted_root.entry_count < minimum_list_size:\n",
   "  if trusted_root.entry_count < minimum_list_size - 1:  # MUTATION: a list that is one entry too small is used\n", CHECK_OF_C6_5_THE_REFUSALS_OF_THE_PROVER),
  ("python_prover_the_depth_of_the_signed_root_is_not_compared_with_the_circuit", "a signed root of a tree of another depth is used with this circuit",
   HARDWARE_KEY_PRESENTATIONS_FILE,
   '  if trusted_root.tree_depth != recipe_definition.tree_depth:\n    raise PresentationCannotBeCreated("root_depth_mismatch", "the signed root record is for a tree of a different depth than this recipe\'s circuit")\n',
   "  # MUTATION: the depth of the signed root is not compared with the depth of the circuit\n", CHECK_OF_C6_5_THE_REFUSALS_OF_THE_PROVER),
  ("python_prover_a_key_that_is_not_the_enrolled_one_uses_the_first_leaf_and_starts_a_proof", "no leaf for this secret and key: the first leaf's path is used and a proof is started that the circuit cannot satisfy",
   HARDWARE_KEY_PRESENTATIONS_FILE,
   '  if position is None:\n    raise PresentationCannotBeCreated("hardware_key_does_not_match_the_entry", "the list has no entry made from this secret and this hardware key")\n',
   "  if position is None:\n    position = 0  # MUTATION: the path of the first leaf is used\n", CHECK_OF_C6_5_THE_REFUSALS_OF_THE_PROVER),
  ("python_prover_the_device_is_asked_for_a_presentation_that_cannot_be_made", "the device is asked (a PIN, a touch) although the list holds no entry for this secret and key: the cheap refusals must come first",
   HARDWARE_KEY_PRESENTATIONS_FILE, "  position = published_list.position_of_entry_or_none(hardware_bound_leaf)\n",
   "  position = published_list.position_of_entry_or_none(hardware_bound_leaf)\n  if position is None:\n"
   "    hardware_signer(compute_the_level_b_challenge_digest_octets(challenge_field_element))  # MUTATION: the device is asked before the last cheap refusal\n", CHECK_OF_C6_5_THE_REFUSALS_OF_THE_PROVER),
  ("python_prover_a_signer_failure_repeats_the_message_of_the_signer", "the message of a failing device (a PIN prompt, a path) is repeated in the refusal",
   HARDWARE_KEY_PRESENTATIONS_FILE, '    raise PresentationCannotBeCreated("hardware_signer_failed", f"the hardware signer raised {type(problem).__name__}") from None\n',
   '    raise PresentationCannotBeCreated("hardware_signer_failed", f"the hardware signer raised {type(problem).__name__}: {problem}") from None  # MUTATION: the message is repeated\n',
   CHECK_OF_C6_5_WHAT_MUST_NOT_APPEAR),
  ("python_prover_the_refusal_for_a_key_that_is_not_enrolled_names_the_leaf", "a refusal message holds the leaf made from the secret: a value that the agent must never show",
   HARDWARE_KEY_PRESENTATIONS_FILE, '    raise PresentationCannotBeCreated("hardware_key_does_not_match_the_entry", "the list has no entry made from this secret and this hardware key")\n',
   '    raise PresentationCannotBeCreated("hardware_key_does_not_match_the_entry", f"the list has no entry made from this secret and this hardware key (leaf {hardware_bound_leaf})")  # MUTATION\n',
   CHECK_OF_C6_5_WHAT_MUST_NOT_APPEAR)]

PROVER_DEFINITIONS_OF_C6_5_JAVASCRIPT: List[Tuple[str, str, str, str, str, int]] = [
  ("javascript_prover_the_signer_is_given_the_digest_of_the_next_challenge", "the device is asked to sign the digest of another challenge than the one in the circuit input: the signature does not belong to the proof",
   HARDWARE_KEY_PRESENTATIONS_JAVASCRIPT_FILE, "  const challenge_digest_octets = compute_the_level_b_challenge_digest_octets(challenge_field_element);\n",
   "  const challenge_digest_octets = compute_the_level_b_challenge_digest_octets(challenge_field_element + 1n);  // MUTATION: the digest of another challenge\n", CHECK_OF_C6_5_THE_REAL_PRESENTATIONS_OF_THE_JAVASCRIPT_PROVER),
  ("javascript_prover_the_digest_limbs_of_the_circuit_input_are_those_of_the_next_challenge", "the circuit is given the digest limbs of another challenge than the one that the device signed: the circuit refuses the witness",
   HARDWARE_KEY_PRESENTATIONS_JAVASCRIPT_FILE, "  const digest_limbs = compute_the_six_challenge_digest_limbs(challenge_field_element);\n",
   "  const digest_limbs = compute_the_six_challenge_digest_limbs(challenge_field_element + 1n);  // MUTATION: the limbs of another challenge\n", CHECK_OF_C6_5_THE_REAL_PRESENTATIONS_OF_THE_JAVASCRIPT_PROVER),
  ("javascript_prover_the_device_is_asked_twice", "a retry that asks the device twice: two PIN prompts or two touches for one presentation",
   HARDWARE_KEY_PRESENTATIONS_JAVASCRIPT_FILE, "    signature_octets = await hardware_signer(challenge_digest_octets);\n",
   "    await hardware_signer(challenge_digest_octets);  // MUTATION: the device is asked twice\n    signature_octets = await hardware_signer(challenge_digest_octets);\n", CHECK_OF_C6_5_THE_REAL_PRESENTATIONS_OF_THE_JAVASCRIPT_PROVER),
  ("javascript_prover_the_nickname_is_made_from_the_challenge_instead_of_the_scope", "the library's own nickname is not the circuit's: an honest presentation is never made",
   HARDWARE_KEY_PRESENTATIONS_JAVASCRIPT_FILE, "  const nickname = compute_scoped_nickname(scope_field_element, secret_scalar);\n",
   "  const nickname = compute_scoped_nickname(challenge_field_element, secret_scalar);  // MUTATION\n", CHECK_OF_C6_5_THE_REAL_PRESENTATIONS_OF_THE_JAVASCRIPT_PROVER),
  ("javascript_prover_the_signature_is_not_verified_before_the_proof_is_started", "a wrong signature starts a proof that costs minutes (P-256) and fails inside the circuit: the signature check of the prover is the refusal that spares it",
   HARDWARE_KEY_PRESENTATIONS_JAVASCRIPT_FILE,
   "  if (!verify_a_hardware_signature_over_the_challenge_digest(hardware_public_key, challenge_digest_octets, signature_octets)) {\n"
   '    throw new PresentationCannotBeCreated("hardware_signature_does_not_verify", "the signature that the hardware signer returned is not a valid signature by the enrolled key on this challenge");\n  }\n',
   "  // MUTATION: the signature is not verified here, before the proof is started\n", CHECK_OF_C6_5_THE_REFUSALS_OF_THE_PROVER),
  ("javascript_prover_a_malformed_signature_is_not_refused_as_malformed", "the refusal of the arithmetic module for an unreadable signature escapes as another exception instead of the reason code hardware_signature_malformed",
   HARDWARE_KEY_PRESENTATIONS_JAVASCRIPT_FILE, '    if (problem instanceof HardwareKeyRefused) { throw new PresentationCannotBeCreated("hardware_signature_malformed",',
   '    if (problem instanceof RangeError) { throw new PresentationCannotBeCreated("hardware_signature_malformed",', CHECK_OF_C6_5_THE_REFUSALS_OF_THE_PROVER),
  ("javascript_prover_the_key_type_of_the_recipe_is_not_checked", "a key of the other type is taken for a key of this recipe's type",
   HARDWARE_KEY_PRESENTATIONS_JAVASCRIPT_FILE,
   '  if (hardware_public_key.key_type_name !== key_type_name) { throw new PresentationCannotBeCreated("hardware_key_wrong_type", "the hardware key is not of the key type of this recipe"); }\n',
   "  // MUTATION: the key type of the key is not compared with the key type of the recipe\n", CHECK_OF_C6_5_THE_REFUSALS_OF_THE_PROVER),
  ("javascript_prover_the_public_signals_of_the_proof_are_not_compared_with_the_relation", "a proof of another relation (or of mismatched parameters) is handed out as a presentation",
   HARDWARE_KEY_PRESENTATIONS_JAVASCRIPT_FILE,
   "  if (given_public_signal_texts.length !== expected_public_signal_texts.length || given_public_signal_texts.some((text, index) => text !== expected_public_signal_texts[index])) {\n"
   "    // The circuit and this library disagree about the relation: a bug or mismatched parameters. Never hand out such a presentation.\n"
   '    throw new PresentationCannotBeCreated("circuit_outputs_differ_from_the_relation", "the proof\'s public signals differ from the values computed by the library");\n  }\n',
   "  // MUTATION: the public signals of the proof are not compared with the values that the library computed\n", CHECK_OF_C6_5_THE_REFUSALS_OF_THE_PROVER),
  ("javascript_prover_a_root_one_second_too_old_is_used", "the maximum age of the signed root is exceeded by one second and the root is still used",
   HARDWARE_KEY_PRESENTATIONS_JAVASCRIPT_FILE, "  if (now - trusted_root.issued_at > maximum_root_age_in_seconds) {",
   "  if (now - trusted_root.issued_at > maximum_root_age_in_seconds + 1) {  /* MUTATION: one second too old is still used */", CHECK_OF_C6_5_THE_REFUSALS_OF_THE_PROVER),
  ("javascript_prover_a_list_one_entry_too_small_is_used", "the minimum list size is not enforced at its boundary: too few members to hide among",
   HARDWARE_KEY_PRESENTATIONS_JAVASCRIPT_FILE, "  if (trusted_root.entry_count < minimum_list_size) {",
   "  if (trusted_root.entry_count < minimum_list_size - 1) {  /* MUTATION: a list that is one entry too small is used */", CHECK_OF_C6_5_THE_REFUSALS_OF_THE_PROVER),
  ("javascript_prover_the_depth_of_the_signed_root_is_not_compared_with_the_circuit", "a signed root of a tree of another depth is used with this circuit",
   HARDWARE_KEY_PRESENTATIONS_JAVASCRIPT_FILE,
   '  if (trusted_root.tree_depth !== recipe_definition.tree_depth) { throw new PresentationCannotBeCreated("root_depth_mismatch", "the signed root record is for a tree of a different depth than this recipe\'s circuit"); }\n',
   "  // MUTATION: the depth of the signed root is not compared with the depth of the circuit\n", CHECK_OF_C6_5_THE_REFUSALS_OF_THE_PROVER),
  ("javascript_prover_a_key_that_is_not_the_enrolled_one_uses_the_first_leaf_and_starts_a_proof", "no leaf for this secret and key: the first leaf's path is used and a proof is started that the circuit cannot satisfy",
   HARDWARE_KEY_PRESENTATIONS_JAVASCRIPT_FILE,
   '  if (position === null) { throw new PresentationCannotBeCreated("hardware_key_does_not_match_the_entry", "the list has no entry made from this secret and this hardware key"); }\n'
   "  const path = tree.authentication_path_for_leaf_index(position);\n",
   "  const path = tree.authentication_path_for_leaf_index(position === null ? 0 : position);  // MUTATION: the path of the first leaf is used\n", CHECK_OF_C6_5_THE_REFUSALS_OF_THE_PROVER),
  ("javascript_prover_the_device_is_asked_for_a_presentation_that_cannot_be_made", "the device is asked (a PIN, a touch) although the list holds no entry for this secret and key: the cheap refusals must come first",
   HARDWARE_KEY_PRESENTATIONS_JAVASCRIPT_FILE, "  const position = published_list.position_of_entry_or_none(hardware_bound_leaf);\n",
   "  const position = published_list.position_of_entry_or_none(hardware_bound_leaf);\n"
   "  if (position === null) { await hardware_signer(compute_the_level_b_challenge_digest_octets(challenge_field_element)); }  // MUTATION: the device is asked before the last cheap refusal\n",
   CHECK_OF_C6_5_THE_REFUSALS_OF_THE_PROVER),
  ("javascript_prover_a_signer_failure_repeats_the_message_of_the_signer", "the message of a failing device (a PIN prompt, a path) is repeated in the refusal",
   HARDWARE_KEY_PRESENTATIONS_JAVASCRIPT_FILE, '    throw new PresentationCannotBeCreated("hardware_signer_failed", `the hardware signer raised ${problem instanceof Error ? problem.name : typeof problem}`);\n',
   '    throw new PresentationCannotBeCreated("hardware_signer_failed", `the hardware signer raised ${problem instanceof Error ? problem.name + ": " + problem.message : typeof problem}`);  // MUTATION: the message is repeated\n',
   CHECK_OF_C6_5_WHAT_MUST_NOT_APPEAR),
  ("javascript_prover_the_refusal_for_a_key_that_is_not_enrolled_names_the_leaf", "a refusal message holds the leaf made from the secret: a value that the agent must never show",
   HARDWARE_KEY_PRESENTATIONS_JAVASCRIPT_FILE,
   '  if (position === null) { throw new PresentationCannotBeCreated("hardware_key_does_not_match_the_entry", "the list has no entry made from this secret and this hardware key"); }\n',
   '  if (position === null) { throw new PresentationCannotBeCreated("hardware_key_does_not_match_the_entry", `the list has no entry made from this secret and this hardware key (leaf ${hardware_bound_leaf})`); }  // MUTATION\n',
   CHECK_OF_C6_5_WHAT_MUST_NOT_APPEAR)]

# the defects of the verifier of entry c6_6 (VERIFIER_DEFINITIONS_OF_C6_6_*), and the check of gate C6.5 that must fail first for each
CHECKS_OF_C6_5_FOR_THE_VERIFIER_DEFINITIONS_OF_C6_6: Dict[str, int] = {
  "verifier_the_digest_limbs_are_those_of_a_fixed_challenge": CHECK_OF_C6_5_THE_REAL_PRESENTATIONS_OF_THE_PYTHON_PROVER,
  "verifier_the_nickname_and_the_list_root_swap_places": CHECK_OF_C6_5_THE_REAL_PRESENTATIONS_OF_THE_PYTHON_PROVER,
  "verifier_a_replay_is_not_refused": CHECK_OF_C6_5_THE_REFUSALS_OF_THE_VERIFIER,
  "verifier_the_scope_of_the_presentation_is_not_compared": CHECK_OF_C6_5_THE_REAL_PRESENTATIONS_OF_THE_JAVASCRIPT_PROVER,
  "verifier_the_challenge_of_the_presentation_is_not_compared": CHECK_OF_C6_5_THE_REFUSALS_OF_THE_VERIFIER,
  "verifier_the_recipe_name_is_not_compared": CHECK_OF_C6_5_THE_REFUSALS_OF_THE_VERIFIER}


def make_the_mutations_of_a_c6_5_entry(language_prefix: str, arithmetic_definitions: List[MutationDefinition], names_of_the_arithmetic_definitions_and_their_checks: Dict[str, int], arithmetic_file: str,
                                       prover_definitions: List[Tuple[str, str, str, str, str, int]], verifier_definitions: List[Tuple[str, str, str, str, str]]) -> List[Mutation]:
  mutations = select_definitions_of_gate_c6_1_for_gate_c6_7(arithmetic_definitions, names_of_the_arithmetic_definitions_and_their_checks, arithmetic_file, "_and_the_real_proofs_must_see_it")
  for name, what_real_defect_it_stands_for, file_name, old_text, new_text, check_number in prover_definitions:
    mutations.append(Mutation(name, what_real_defect_it_stands_for, file_name, old_text, new_text, {check_number}))
  for name, what_real_defect_it_stands_for, file_name, old_text, new_text in verifier_definitions:
    check_number = CHECKS_OF_C6_5_FOR_THE_VERIFIER_DEFINITIONS_OF_C6_6[name.replace(language_prefix, "", 1)]
    mutations.append(Mutation(name + "_and_the_real_proofs_must_see_it", what_real_defect_it_stands_for, file_name, old_text, new_text, {check_number}))
  return mutations


MUTATIONS_OF_ENTRY_C6_5_PYTHON: List[Mutation] = make_the_mutations_of_a_c6_5_entry(
  "python_", PYTHON_DEFINITIONS, NAMES_OF_THE_PYTHON_DEFINITIONS_FOR_C6_5_AND_THE_CHECK_THAT_MUST_FAIL, PYTHON_LEVEL_B_FILE, PROVER_DEFINITIONS_OF_C6_5_PYTHON, VERIFIER_DEFINITIONS_OF_C6_6_PYTHON)
MUTATIONS_OF_ENTRY_C6_5_JAVASCRIPT: List[Mutation] = make_the_mutations_of_a_c6_5_entry(
  "javascript_", JAVASCRIPT_DEFINITIONS, NAMES_OF_THE_JAVASCRIPT_DEFINITIONS_FOR_C6_5_AND_THE_CHECK_THAT_MUST_FAIL, JAVASCRIPT_LEVEL_B_FILE, PROVER_DEFINITIONS_OF_C6_5_JAVASCRIPT, VERIFIER_DEFINITIONS_OF_C6_6_JAVASCRIPT)

# ------------------------------------------------------------------------------------------------------------------------------------------------------------------ entries c6_8_python and c6_8_javascript
# Gate C6.8: the prover and the verifier of the P-256 recipe in both languages, with real P-256 proofs (3.5 minutes each). Its checks: 1 a real presentation by the Python prover (a P1363 signature), accepted by both
# verifiers; 2 a real presentation by the JavaScript prover (a DER signature); 3 the refusals of the prover (more than 40 cases, with controls that DO reach the engine, among them DER and the high form of s);
# 4 the refusals of the verifier; 5 two valid but mismatched keys (circuit refusals take minutes); 6 what must not appear; 7 negative controls. What is planted here is only what is SPECIFIC to P-256 (the shared
# prover and verifier code is planted by the entries of C6.5 with the RSA circuit, which is 40 times quicker). A defect that makes the circuit refuse the witness is found by the first real proof that meets it:
# a Python defect in check 1 (about 3.5 minutes), a JavaScript defect in check 2 (the Python proof comes first: about 8 minutes). The key hash defects are found before any proof, by the prover's own lookup
# of the leaf. The baseline of each entry takes 16 minutes, so a whole entry takes about 40 minutes (Python) and 60 minutes (JavaScript).
CHECK_OF_C6_8_THE_REAL_PRESENTATION_OF_THE_PYTHON_PROVER = 1
CHECK_OF_C6_8_THE_REAL_PRESENTATION_OF_THE_JAVASCRIPT_PROVER = 2
CHECK_OF_C6_8_THE_REFUSALS_OF_THE_PROVER = 3
NUMBER_OF_CHECKS_OF_GATE_C6_8 = 7
# An honest run of the whole gate takes 988.2 s on a quiet machine (three real P-256 proofs) and longer when several jobs share the machine: the default limit of 900 s called the baseline of the first run
# "hung" (2026-12-16 11:42Z). One hour only protects against a gate that never ends; every check must still pass in the baseline.
SECONDS_AFTER_WHICH_A_RUN_AGAINST_ONE_COPY_OF_GATE_C6_8_IS_CALLED_HUNG = 3600

DEFINITIONS_OF_C6_8_PYTHON: List[Tuple[str, str, str, str, str, int]] = [
  ("python_the_p256_circuit_input_has_the_two_key_coordinates_exchanged", "the circuit is given the key as (y, x): the signature is checked under another key, so no honest proof exists",
   HARDWARE_KEY_PRESENTATIONS_FILE, "        for coordinate in (hardware_public_key.p256_public_point_x, hardware_public_key.p256_public_point_y)],\n",
   "        for coordinate in (hardware_public_key.p256_public_point_y, hardware_public_key.p256_public_point_x)],  # MUTATION\n", CHECK_OF_C6_8_THE_REAL_PRESENTATION_OF_THE_PYTHON_PROVER),
  ("python_the_p256_circuit_input_has_r_and_s_exchanged", "the circuit is given the signature as (s, r): the signature does not verify in the circuit",
   HARDWARE_KEY_PRESENTATIONS_FILE,
   '      "signature_r_limbs": [str(limb) for limb in split_integer_into_little_endian_limbs(signature_r, BITS_PER_P256_COORDINATE_LIMB, NUMBER_OF_P256_COORDINATE_LIMBS)],\n'
   '      "signature_s_limbs": [str(limb) for limb in split_integer_into_little_endian_limbs(signature_s, BITS_PER_P256_COORDINATE_LIMB, NUMBER_OF_P256_COORDINATE_LIMBS)]}\n',
   '      "signature_r_limbs": [str(limb) for limb in split_integer_into_little_endian_limbs(signature_s, BITS_PER_P256_COORDINATE_LIMB, NUMBER_OF_P256_COORDINATE_LIMBS)],  # MUTATION\n'
   '      "signature_s_limbs": [str(limb) for limb in split_integer_into_little_endian_limbs(signature_r, BITS_PER_P256_COORDINATE_LIMB, NUMBER_OF_P256_COORDINATE_LIMBS)]}\n',
   CHECK_OF_C6_8_THE_REAL_PRESENTATION_OF_THE_PYTHON_PROVER),
  ("python_the_p256_circuit_input_has_the_limbs_of_r_most_significant_first", "the limbs of r are given in the other order: the circuit reads another number",
   HARDWARE_KEY_PRESENTATIONS_FILE,
   '      "signature_r_limbs": [str(limb) for limb in split_integer_into_little_endian_limbs(signature_r, BITS_PER_P256_COORDINATE_LIMB, NUMBER_OF_P256_COORDINATE_LIMBS)],\n',
   '      "signature_r_limbs": [str(limb) for limb in reversed(split_integer_into_little_endian_limbs(signature_r, BITS_PER_P256_COORDINATE_LIMB, NUMBER_OF_P256_COORDINATE_LIMBS))],  # MUTATION\n',
   CHECK_OF_C6_8_THE_REAL_PRESENTATION_OF_THE_PYTHON_PROVER),
  ("python_the_p256_circuit_input_has_the_limbs_of_s_in_the_width_of_an_rsa_limb", "the limbs of s are cut at 121 bits, the width of an RSA limb: the circuit's range checks refuse them",
   HARDWARE_KEY_PRESENTATIONS_FILE,
   '      "signature_s_limbs": [str(limb) for limb in split_integer_into_little_endian_limbs(signature_s, BITS_PER_P256_COORDINATE_LIMB, NUMBER_OF_P256_COORDINATE_LIMBS)]}\n',
   '      "signature_s_limbs": [str(limb) for limb in split_integer_into_little_endian_limbs(signature_s, BITS_PER_RSA_LIMB, NUMBER_OF_P256_COORDINATE_LIMBS)]}  # MUTATION\n',
   CHECK_OF_C6_8_THE_REAL_PRESENTATION_OF_THE_PYTHON_PROVER),
  ("python_the_p256_key_hash_has_the_limbs_of_y_before_those_of_x", "the leaf is made from another key hash than the one the circuit works out from the key",
   PYTHON_LEVEL_B_FILE,
   "    [LABEL_FOR_HARDWARE_KEY] + split_integer_into_little_endian_limbs(public_point_x, BITS_PER_P256_COORDINATE_LIMB, NUMBER_OF_P256_COORDINATE_LIMBS)\n"
   "    + split_integer_into_little_endian_limbs(public_point_y, BITS_PER_P256_COORDINATE_LIMB, NUMBER_OF_P256_COORDINATE_LIMBS))\n",
   "    [LABEL_FOR_HARDWARE_KEY] + split_integer_into_little_endian_limbs(public_point_y, BITS_PER_P256_COORDINATE_LIMB, NUMBER_OF_P256_COORDINATE_LIMBS)  # MUTATION\n"
   "    + split_integer_into_little_endian_limbs(public_point_x, BITS_PER_P256_COORDINATE_LIMB, NUMBER_OF_P256_COORDINATE_LIMBS))\n",
   CHECK_OF_C6_8_THE_REAL_PRESENTATION_OF_THE_PYTHON_PROVER),
  ("python_a_p256_signature_in_der_form_is_not_read", "a device that returns DER (Windows CNG and many tokens do) is refused as malformed",
   PYTHON_LEVEL_B_FILE, "  if len(signature_octets) < 8 or signature_octets[0] != 0x30 or signature_octets[1] != len(signature_octets) - 2 or signature_octets[1] >= 0x80:\n",
   "  if len(signature_octets) < 8 or signature_octets[0] != 0x31 or signature_octets[1] != len(signature_octets) - 2 or signature_octets[1] >= 0x80:  # MUTATION\n",
   CHECK_OF_C6_8_THE_REFUSALS_OF_THE_PROVER)]

DEFINITIONS_OF_C6_8_JAVASCRIPT: List[Tuple[str, str, str, str, str, int]] = [
  ("javascript_the_p256_circuit_input_has_the_two_key_coordinates_exchanged", "the circuit is given the key as (y, x): the signature is checked under another key, so no honest proof exists",
   HARDWARE_KEY_PRESENTATIONS_JAVASCRIPT_FILE,
   "      hardware_public_key_limbs: [limb_texts(hardware_public_key.p256_public_point_x), limb_texts(hardware_public_key.p256_public_point_y)],\n",
   "      hardware_public_key_limbs: [limb_texts(hardware_public_key.p256_public_point_y), limb_texts(hardware_public_key.p256_public_point_x)],  // MUTATION\n",
   CHECK_OF_C6_8_THE_REAL_PRESENTATION_OF_THE_JAVASCRIPT_PROVER),
  ("javascript_the_p256_circuit_input_has_r_and_s_exchanged", "the circuit is given the signature as (s, r): the signature does not verify in the circuit",
   HARDWARE_KEY_PRESENTATIONS_JAVASCRIPT_FILE, "      signature_r_limbs: limb_texts(signature_r), signature_s_limbs: limb_texts(signature_s) };\n",
   "      signature_r_limbs: limb_texts(signature_s), signature_s_limbs: limb_texts(signature_r) };  // MUTATION\n", CHECK_OF_C6_8_THE_REAL_PRESENTATION_OF_THE_JAVASCRIPT_PROVER),
  ("javascript_the_p256_circuit_input_has_the_limbs_of_r_most_significant_first", "the limbs of r are given in the other order: the circuit reads another number",
   HARDWARE_KEY_PRESENTATIONS_JAVASCRIPT_FILE, "      signature_r_limbs: limb_texts(signature_r), signature_s_limbs: limb_texts(signature_s) };\n",
   "      signature_r_limbs: limb_texts(signature_r).reverse(), signature_s_limbs: limb_texts(signature_s) };  // MUTATION\n", CHECK_OF_C6_8_THE_REAL_PRESENTATION_OF_THE_JAVASCRIPT_PROVER),
  ("javascript_the_p256_circuit_input_has_the_limbs_of_s_in_the_width_of_an_rsa_limb", "the limbs of s are cut at 121 bits, the width of an RSA limb: the circuit's range checks refuse them",
   HARDWARE_KEY_PRESENTATIONS_JAVASCRIPT_FILE, "      signature_r_limbs: limb_texts(signature_r), signature_s_limbs: limb_texts(signature_s) };\n",
   "      signature_r_limbs: limb_texts(signature_r),\n"
   "      signature_s_limbs: split_integer_into_little_endian_limbs(signature_s, BITS_PER_RSA_LIMB, NUMBER_OF_P256_COORDINATE_LIMBS).map((limb) => limb.toString()) };  // MUTATION\n",
   CHECK_OF_C6_8_THE_REAL_PRESENTATION_OF_THE_JAVASCRIPT_PROVER),
  ("javascript_the_p256_key_hash_has_the_limbs_of_y_before_those_of_x", "the leaf is made from another key hash than the one the circuit works out from the key",
   JAVASCRIPT_LEVEL_B_FILE,
   "    .concat(split_integer_into_little_endian_limbs(public_point_x, BITS_PER_P256_COORDINATE_LIMB, NUMBER_OF_P256_COORDINATE_LIMBS))\n"
   "    .concat(split_integer_into_little_endian_limbs(public_point_y, BITS_PER_P256_COORDINATE_LIMB, NUMBER_OF_P256_COORDINATE_LIMBS)));\n",
   "    .concat(split_integer_into_little_endian_limbs(public_point_y, BITS_PER_P256_COORDINATE_LIMB, NUMBER_OF_P256_COORDINATE_LIMBS))  // MUTATION\n"
   "    .concat(split_integer_into_little_endian_limbs(public_point_x, BITS_PER_P256_COORDINATE_LIMB, NUMBER_OF_P256_COORDINATE_LIMBS)));\n",
   CHECK_OF_C6_8_THE_REAL_PRESENTATION_OF_THE_JAVASCRIPT_PROVER),
  ("javascript_a_p256_signature_in_der_form_is_not_read", "a device that returns DER (Windows CNG and many tokens do) is refused as malformed",
   JAVASCRIPT_LEVEL_B_FILE, "  if (signature_octets.length < 8 || signature_octets[0] !== 0x30 || signature_octets[1] !== signature_octets.length - 2 || signature_octets[1] >= 0x80) {\n",
   "  if (signature_octets.length < 8 || signature_octets[0] !== 0x31 || signature_octets[1] !== signature_octets.length - 2 || signature_octets[1] >= 0x80) {  // MUTATION\n",
   CHECK_OF_C6_8_THE_REAL_PRESENTATION_OF_THE_JAVASCRIPT_PROVER)]

MUTATIONS_OF_ENTRY_C6_8_PYTHON: List[Mutation] = [
  Mutation(name, what_real_defect_it_stands_for, file_name, old_text, new_text, {check_number}) for name, what_real_defect_it_stands_for, file_name, old_text, new_text, check_number in DEFINITIONS_OF_C6_8_PYTHON]
MUTATIONS_OF_ENTRY_C6_8_JAVASCRIPT: List[Mutation] = [
  Mutation(name, what_real_defect_it_stands_for, file_name, old_text, new_text, {check_number}) for name, what_real_defect_it_stands_for, file_name, old_text, new_text, check_number in DEFINITIONS_OF_C6_8_JAVASCRIPT]

# ----- gate C6.9 (Level B signs with the signer of the 1id identity, DECISIONS F58): the definitions are plain data in four modules (see the docstring of this tool); here they are cut into entries
# that can run side by side, because a mutant that is first seen in check 6, 7 or 8 costs a whole run of the gate (about 80 seconds) and the machinery runs the mutants of one entry one after the other.
def split_definitions_in_two_before_the_definition_with_this_name(definitions: list, name_of_the_first_definition_of_the_second_part: str) -> Tuple[list, list]:
  names_of_the_definitions = [definition[0] for definition in definitions]
  number_of_definitions_with_that_name = names_of_the_definitions.count(name_of_the_first_definition_of_the_second_part)
  if number_of_definitions_with_that_name != 1:
    raise SystemExit(f"the split of the definitions of gate C6.9 needs a definition named {name_of_the_first_definition_of_the_second_part} exactly once, it was found {number_of_definitions_with_that_name} times")
  position_of_the_first_definition_of_the_second_part = names_of_the_definitions.index(name_of_the_first_definition_of_the_second_part)
  return definitions[:position_of_the_first_definition_of_the_second_part], definitions[position_of_the_first_definition_of_the_second_part:]


def make_the_mutations_of_gate_c6_9_from_definitions(definitions: list) -> List[Mutation]:
  return [Mutation(name, what_real_defect_it_stands_for, file_name, old_text, new_text, {check_number}) for name, what_real_defect_it_stands_for, file_name, old_text, new_text, check_number in definitions]


DEFINITIONS_OF_C6_9_PYTHON_DEVICE_FACING_PART_1, DEFINITIONS_OF_C6_9_PYTHON_DEVICE_FACING_PART_2 = split_definitions_in_two_before_the_definition_with_this_name(
  DEFINITIONS_OF_THE_PYTHON_DEVICE_FACING_ADAPTER, "identity_signer_python_an_answer_that_is_not_an_object_is_not_refused")
DEFINITIONS_OF_C6_9_JAVASCRIPT_DEVICE_FACING_PART_1, DEFINITIONS_OF_C6_9_JAVASCRIPT_DEVICE_FACING_PART_2 = split_definitions_in_two_before_the_definition_with_this_name(
  DEFINITIONS_OF_THE_JAVASCRIPT_DEVICE_FACING_ADAPTER, "identity_signer_javascript_an_empty_signature_text_is_not_told_from_a_missing_one")
DEFINITIONS_OF_C6_9_GATE_ORACLES, DEFINITIONS_OF_C6_9_GATE_READERS_AND_RECORD_CHECKS = split_definitions_in_two_before_the_definition_with_this_name(
  DEFINITIONS_OF_THE_ORACLES_AND_THE_RECORD_CHECKS_OF_THE_GATE, "identity_signer_gate_the_strict_json_reader_accepts_a_member_name_twice")
DEFINITIONS_OF_C6_9_GATE_READERS, DEFINITIONS_OF_C6_9_GATE_RECORD_CHECKS = split_definitions_in_two_before_the_definition_with_this_name(
  DEFINITIONS_OF_C6_9_GATE_READERS_AND_RECORD_CHECKS, "identity_signer_gate_the_record_format_is_not_checked")

MUTATIONS_OF_ENTRY_C6_9_PYTHON_LIBRARY_FACING: List[Mutation] = make_the_mutations_of_gate_c6_9_from_definitions(DEFINITIONS_OF_THE_PYTHON_LIBRARY_FACING_ADAPTER)
MUTATIONS_OF_ENTRY_C6_9_PYTHON_DEVICE_FACING_PART_1: List[Mutation] = make_the_mutations_of_gate_c6_9_from_definitions(DEFINITIONS_OF_C6_9_PYTHON_DEVICE_FACING_PART_1)
MUTATIONS_OF_ENTRY_C6_9_PYTHON_DEVICE_FACING_PART_2: List[Mutation] = make_the_mutations_of_gate_c6_9_from_definitions(DEFINITIONS_OF_C6_9_PYTHON_DEVICE_FACING_PART_2)
MUTATIONS_OF_ENTRY_C6_9_JAVASCRIPT_LIBRARY_FACING: List[Mutation] = make_the_mutations_of_gate_c6_9_from_definitions(DEFINITIONS_OF_THE_JAVASCRIPT_LIBRARY_FACING_ADAPTER)
MUTATIONS_OF_ENTRY_C6_9_JAVASCRIPT_DEVICE_FACING_PART_1: List[Mutation] = make_the_mutations_of_gate_c6_9_from_definitions(DEFINITIONS_OF_C6_9_JAVASCRIPT_DEVICE_FACING_PART_1)
MUTATIONS_OF_ENTRY_C6_9_JAVASCRIPT_DEVICE_FACING_PART_2: List[Mutation] = make_the_mutations_of_gate_c6_9_from_definitions(DEFINITIONS_OF_C6_9_JAVASCRIPT_DEVICE_FACING_PART_2)
MUTATIONS_OF_ENTRY_C6_9_GATE_ORACLES: List[Mutation] = make_the_mutations_of_gate_c6_9_from_definitions(DEFINITIONS_OF_C6_9_GATE_ORACLES)
MUTATIONS_OF_ENTRY_C6_9_GATE_READERS: List[Mutation] = make_the_mutations_of_gate_c6_9_from_definitions(DEFINITIONS_OF_C6_9_GATE_READERS)
MUTATIONS_OF_ENTRY_C6_9_GATE_RECORD_CHECKS: List[Mutation] = make_the_mutations_of_gate_c6_9_from_definitions(DEFINITIONS_OF_C6_9_GATE_RECORD_CHECKS)

NUMBER_OF_CHECKS_THAT_EVERY_ENTRY_RUNS_AGAINST_EACH_COPY = 7

machinery.GATES.clear()  # the earlier phases have their own tools; this tool offers the entries of the Phase 6 gates
machinery.GATES.update({
  "c6_5_python": GateUnderMutationTesting(find_the_gate_file_name_that_starts_with("gate_c6_5_"), NUMBER_OF_CHECKS_OF_GATE_C6_5, "phase_c6_5_python_gate_mutation_checks", MUTATIONS_OF_ENTRY_C6_5_PYTHON),
  "c6_5_javascript": GateUnderMutationTesting(find_the_gate_file_name_that_starts_with("gate_c6_5_"), NUMBER_OF_CHECKS_OF_GATE_C6_5, "phase_c6_5_javascript_gate_mutation_checks", MUTATIONS_OF_ENTRY_C6_5_JAVASCRIPT),
  "c6_8_python": GateUnderMutationTesting(find_the_gate_file_name_that_starts_with("gate_c6_8_"), NUMBER_OF_CHECKS_OF_GATE_C6_8, "phase_c6_8_python_gate_mutation_checks", MUTATIONS_OF_ENTRY_C6_8_PYTHON,
                                          seconds_after_which_a_run_against_one_copy_of_this_gate_is_called_hung=SECONDS_AFTER_WHICH_A_RUN_AGAINST_ONE_COPY_OF_GATE_C6_8_IS_CALLED_HUNG),
  "c6_8_javascript": GateUnderMutationTesting(find_the_gate_file_name_that_starts_with("gate_c6_8_"), NUMBER_OF_CHECKS_OF_GATE_C6_8, "phase_c6_8_javascript_gate_mutation_checks", MUTATIONS_OF_ENTRY_C6_8_JAVASCRIPT,
                                              seconds_after_which_a_run_against_one_copy_of_this_gate_is_called_hung=SECONDS_AFTER_WHICH_A_RUN_AGAINST_ONE_COPY_OF_GATE_C6_8_IS_CALLED_HUNG),
  "c6_6_python": GateUnderMutationTesting(find_the_gate_file_name_that_starts_with("gate_c6_6_"), NUMBER_OF_CHECKS_OF_GATE_C6_6, "phase_c6_6_python_gate_mutation_checks", MUTATIONS_OF_ENTRY_C6_6_PYTHON),
  "c6_6_javascript": GateUnderMutationTesting(find_the_gate_file_name_that_starts_with("gate_c6_6_"), NUMBER_OF_CHECKS_OF_GATE_C6_6, "phase_c6_6_javascript_gate_mutation_checks", MUTATIONS_OF_ENTRY_C6_6_JAVASCRIPT),
  "c6_7": GateUnderMutationTesting(find_the_gate_file_name_that_starts_with("gate_c6_7_"), NUMBER_OF_CHECKS_OF_GATE_C6_7, "phase_c6_7_gate_mutation_checks", MUTATIONS_OF_ENTRY_C6_7),
  "c6_7_gate_yubikey_checks": GateUnderMutationTesting(find_the_gate_file_name_that_starts_with("gate_c6_7_"), NUMBER_OF_CHECKS_OF_GATE_C6_7, "phase_c6_7_gate_yubikey_checks_gate_mutation_checks",
                                                       MUTATIONS_OF_ENTRY_C6_7_GATE_YUBIKEY_CHECKS),
  "c6_3_gate_checks_1_to_4": GateUnderMutationTesting(find_the_gate_file_name_that_starts_with("gate_c6_3_"), 4, "phase_c6_3_gate_checks_1_to_4_gate_mutation_checks", MUTATIONS_OF_ENTRY_C6_3_GATE_CHECKS_1_TO_4,
                                                      names_of_the_evidence_files_that_the_copy_holds_as_real_copies_because_the_gate_renders_a_provenance_page_from_them=machinery.NAMES_OF_THE_EVIDENCE_FILES_THAT_THE_PROVENANCE_PAGES_ARE_RENDERED_FROM),
  "c6_3_gate_check_5": GateUnderMutationTesting(find_the_gate_file_name_that_starts_with("gate_c6_3_"), 5, "phase_c6_3_gate_check_5_gate_mutation_checks", MUTATIONS_OF_ENTRY_C6_3_GATE_CHECK_5,
                                                the_gate_compiles_circuits_so_the_copy_needs_a_compile_tree_without_links_out_of_it=True,
                                                seconds_after_which_a_run_against_one_copy_of_this_gate_is_called_hung=SECONDS_AFTER_WHICH_A_RUN_AGAINST_ONE_COPY_OF_GATE_C6_3_THAT_RUNS_THE_PARAMETER_TOOL_IS_CALLED_HUNG,
                                                names_of_the_evidence_files_that_the_copy_holds_as_real_copies_because_the_gate_renders_a_provenance_page_from_them=machinery.NAMES_OF_THE_EVIDENCE_FILES_THAT_THE_PROVENANCE_PAGES_ARE_RENDERED_FROM),
  "c6_3_gate_check_6": GateUnderMutationTesting(find_the_gate_file_name_that_starts_with("gate_c6_3_"), NUMBER_OF_CHECKS_OF_GATE_C6_3, "phase_c6_3_gate_check_6_gate_mutation_checks", MUTATIONS_OF_ENTRY_C6_3_GATE_CHECK_6,
                                                the_gate_compiles_circuits_so_the_copy_needs_a_compile_tree_without_links_out_of_it=True,
                                                seconds_after_which_a_run_against_one_copy_of_this_gate_is_called_hung=SECONDS_AFTER_WHICH_A_RUN_AGAINST_ONE_COPY_OF_GATE_C6_3_THAT_RUNS_THE_PARAMETER_TOOL_IS_CALLED_HUNG,
                                                names_of_the_evidence_files_that_the_copy_holds_as_real_copies_because_the_gate_renders_a_provenance_page_from_them=machinery.NAMES_OF_THE_EVIDENCE_FILES_THAT_THE_PROVENANCE_PAGES_ARE_RENDERED_FROM),
  "c6_1_python": GateUnderMutationTesting(find_the_gate_file_name_that_starts_with("gate_c6_1_"), NUMBER_OF_CHECKS_THAT_EVERY_ENTRY_RUNS_AGAINST_EACH_COPY,
                                          "phase_c6_1_python_gate_mutation_checks", MUTATIONS_OF_ENTRY_C6_1_PYTHON),
  "c6_1_javascript": GateUnderMutationTesting(find_the_gate_file_name_that_starts_with("gate_c6_1_"), NUMBER_OF_CHECKS_THAT_EVERY_ENTRY_RUNS_AGAINST_EACH_COPY,
                                              "phase_c6_1_javascript_gate_mutation_checks", MUTATIONS_OF_ENTRY_C6_1_JAVASCRIPT),
  "c6_4": GateUnderMutationTesting(find_the_gate_file_name_that_starts_with("gate_c6_4_"), NUMBER_OF_CHECKS_THAT_EVERY_ENTRY_RUNS_AGAINST_EACH_COPY,
                                   "phase_c6_4_gate_mutation_checks", MUTATIONS_OF_ENTRY_C6_4),
  "c6_9_python_library_facing": GateUnderMutationTesting(find_the_gate_file_name_that_starts_with("gate_c6_9_"), NUMBER_OF_CHECKS_OF_GATE_C6_9,
                                                         "phase_c6_9_python_library_facing_gate_mutation_checks", MUTATIONS_OF_ENTRY_C6_9_PYTHON_LIBRARY_FACING),
  "c6_9_python_device_facing_part_1": GateUnderMutationTesting(find_the_gate_file_name_that_starts_with("gate_c6_9_"), NUMBER_OF_CHECKS_OF_GATE_C6_9,
                                                               "phase_c6_9_python_device_facing_part_1_gate_mutation_checks", MUTATIONS_OF_ENTRY_C6_9_PYTHON_DEVICE_FACING_PART_1),
  "c6_9_python_device_facing_part_2": GateUnderMutationTesting(find_the_gate_file_name_that_starts_with("gate_c6_9_"), NUMBER_OF_CHECKS_OF_GATE_C6_9,
                                                               "phase_c6_9_python_device_facing_part_2_gate_mutation_checks", MUTATIONS_OF_ENTRY_C6_9_PYTHON_DEVICE_FACING_PART_2),
  "c6_9_javascript_library_facing": GateUnderMutationTesting(find_the_gate_file_name_that_starts_with("gate_c6_9_"), NUMBER_OF_CHECKS_OF_GATE_C6_9,
                                                             "phase_c6_9_javascript_library_facing_gate_mutation_checks", MUTATIONS_OF_ENTRY_C6_9_JAVASCRIPT_LIBRARY_FACING),
  "c6_9_javascript_device_facing_part_1": GateUnderMutationTesting(find_the_gate_file_name_that_starts_with("gate_c6_9_"), NUMBER_OF_CHECKS_OF_GATE_C6_9,
                                                                   "phase_c6_9_javascript_device_facing_part_1_gate_mutation_checks", MUTATIONS_OF_ENTRY_C6_9_JAVASCRIPT_DEVICE_FACING_PART_1),
  "c6_9_javascript_device_facing_part_2": GateUnderMutationTesting(find_the_gate_file_name_that_starts_with("gate_c6_9_"), NUMBER_OF_CHECKS_OF_GATE_C6_9,
                                                                   "phase_c6_9_javascript_device_facing_part_2_gate_mutation_checks", MUTATIONS_OF_ENTRY_C6_9_JAVASCRIPT_DEVICE_FACING_PART_2),
  "c6_9_gate_oracles": GateUnderMutationTesting(find_the_gate_file_name_that_starts_with("gate_c6_9_"), NUMBER_OF_CHECKS_OF_GATE_C6_9,
                                                "phase_c6_9_gate_oracles_gate_mutation_checks", MUTATIONS_OF_ENTRY_C6_9_GATE_ORACLES),
  "c6_9_gate_readers": GateUnderMutationTesting(find_the_gate_file_name_that_starts_with("gate_c6_9_"), NUMBER_OF_CHECKS_OF_GATE_C6_9,
                                                "phase_c6_9_gate_readers_gate_mutation_checks", MUTATIONS_OF_ENTRY_C6_9_GATE_READERS),
  "c6_9_gate_record_checks": GateUnderMutationTesting(find_the_gate_file_name_that_starts_with("gate_c6_9_"), NUMBER_OF_CHECKS_OF_GATE_C6_9,
                                                      "phase_c6_9_gate_record_checks_gate_mutation_checks", MUTATIONS_OF_ENTRY_C6_9_GATE_RECORD_CHECKS)})
machinery.__doc__ = __doc__  # the command line description


def check_that_every_old_text_appears_once_and_that_every_mutated_file_still_compiles() -> int:
  """No run: for every mutation of every entry, the old text appears exactly once in its file (as the machinery requires), the new text differs from it, and the mutated file is still a program
  (Python: compile; JavaScript: `node --check`; JSON: parse). Names are unique over all entries. Returns the number of problems."""
  problems: List[str] = []
  names_seen: set = set()
  number_of_mutations = 0
  for entry_name, gate in machinery.GATES.items():
    for mutation in gate.mutations:
      number_of_mutations += 1
      if mutation.name in names_seen:
        problems.append(f"{entry_name}/{mutation.name}: the name is used twice")
      names_seen.add(mutation.name)
      if not mutation.checks_in_which_the_gate_must_fail or not all(1 <= number <= gate.number_of_checks_to_run_against_each_copy for number in mutation.checks_in_which_the_gate_must_fail):
        problems.append(f"{entry_name}/{mutation.name}: the expected failing checks {sorted(mutation.checks_in_which_the_gate_must_fail)} are not among the checks that are run")
      path = machinery.PROJECT_ROOT / mutation.file_relative_to_the_project_root
      if not path.is_file():
        problems.append(f"{entry_name}/{mutation.name}: no file {mutation.file_relative_to_the_project_root}")
        continue
      mutated_text = path.read_text(encoding="utf-8")
      for old_text, new_text in ((mutation.exact_old_text_that_appears_once, mutation.new_text), *mutation.additional_replacements_in_the_same_file):
        occurrences = mutated_text.count(old_text)
        if occurrences != 1:
          problems.append(f"{entry_name}/{mutation.name}: the old text appears {occurrences} times in {mutation.file_relative_to_the_project_root}, it must appear exactly once")
          break
        if new_text == old_text:
          problems.append(f"{entry_name}/{mutation.name}: the new text equals the old text")
        mutated_text = mutated_text.replace(old_text, new_text, 1)
      else:
        if path.suffix == ".py":
          try:
            compile(mutated_text, str(path), "exec")
          except SyntaxError as problem:
            problems.append(f"{entry_name}/{mutation.name}: the mutated Python file does not compile: {problem}")
        elif path.suffix == ".json":
          import json
          try:
            json.loads(mutated_text)
          except ValueError as problem:
            problems.append(f"{entry_name}/{mutation.name}: the mutated JSON file does not parse: {problem}")
        elif path.suffix == ".mjs":
          with tempfile.TemporaryDirectory(prefix="airs_zkpr_mutated_text_check_") as scratch_directory:
            mutated_path = Path(scratch_directory) / path.name
            mutated_path.write_text(mutated_text, encoding="utf-8")
            outcome = subprocess.run([machinery.toolchain.NODE_EXECUTABLE, "--check", str(mutated_path)], capture_output=True, text=True, timeout=60)
            if outcome.returncode != 0:
              problems.append(f"{entry_name}/{mutation.name}: the mutated JavaScript file does not pass `node --check`: {outcome.stderr[-300:]}")
  for problem in problems:
    print("PROBLEM: " + problem)
  print(f"{number_of_mutations} mutations in {len(machinery.GATES)} entries looked at; {len(problems)} problems")
  return len(problems)


if __name__ == "__main__":
  if "--check-the-mutation-texts-only" in sys.argv:
    sys.exit(1 if check_that_every_old_text_appears_once_and_that_every_mutated_file_still_compiles() > 0 else 0)
  machinery.main()
