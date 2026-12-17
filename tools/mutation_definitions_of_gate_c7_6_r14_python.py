"""The defects planted in the PYTHON modules of R14 (sealed evidence) and of the two cores that it stands on (the RFC 9162 Merkle tree and the challenge that covers the message of a composition),
to see whether gate C7.6 has teeth (the method and the machinery are described in tools/mutation_checks_of_the_phase_2_gates.py).

Each definition names ONE real defect, the exact text that makes it (it must appear exactly once in the file, which `--check-the-mutation-texts-only` of tools/mutation_checks_of_the_phase_7_gates.py
verifies), the text that replaces it, and the check of the gate in which the gate must fail. The checks of gate C7.6 are:
  1 the oracles (RFC 9901 examples, digests, signed texts, challenges) and the imports        5 the submission, the entries a log refuses and the monitor
  2 the RFC 9162 core against the recursive oracle (every size, every proof)                  6 the salts (32 random octets, never repeated) and the order of the claims
  3 the honest flow with real presentations in both languages                                7 what it does not do (shown)
  4 the refusals of a disclosure (every damage with its own reason code)                      8 nothing private, the limits and the negative controls
The expectations were typed from the code and from the tables of the gate before the first run; where a defect could be seen first by two checks (the second is reached only when the first passes) both
are named.

Equivalent mutants that were looked at and are NOT planted (so that nobody plants them again): the steps 4a and 5 of the inclusion verification and the step 7 of the consistency verification of
RFC 9162 that only compare the position counters with zero (a path that ends too early or too late can not give the right root hash: the hash comparison that follows makes the counters redundant); the
`surrogatepass` of the digest of a disclosure bundle (a verifier refuses an ill-formed disclosure before the digest is made); the lock of the log (the gate is single threaded); the test for a boolean
index of the entry of the log (the scenario has one entry, so index True = 1 is outside the log in any case); the check that the derived challenge is not zero (a probability of 2^-248); the lower
limit of 1 of the claim count of a bundle (calibration run 2026-12-17: SURVIVED, because the test of the items that follows, `1 <= len(items) <= claim_count`, can only be met by a claim count of at least 1).
"""
from __future__ import annotations

from typing import List

from mutation_definitions_support_for_the_phase_7_gates import Mutation, plant_a_defect_that_the_gate_must_catch_in_the_named_checks as plant

R14_PYTHON_FILE = "recipes/r14-sealed-evidence/python/sealed_evidence.py"
MERKLE_PYTHON_FILE = "python/airs_zero_knowledge_privacy_recipes/core/merkle_tree_hash_and_proofs_of_rfc_9162.py"
CHALLENGE_PYTHON_FILE = "python/airs_zero_knowledge_privacy_recipes/core/challenges_that_cover_the_message_of_a_composition.py"

CHECK_ORACLES = 1
CHECK_RFC_9162_CORE = 2
CHECK_HONEST_FLOW = 3
CHECK_DISCLOSURE_REFUSALS = 4
CHECK_SUBMISSION_AND_LOG = 5
CHECK_SALTS = 6
CHECK_WHAT_IT_DOES_NOT_DO = 7
CHECK_LIMITS_AND_NOTHING_PRIVATE = 8

DEFINITIONS_OF_R14_PYTHON: List[Mutation] = [
  # ----- the challenge that covers the message of a composition (shared by R11 to R15): the oracle of the gate computes it from the specification
  plant("r14_python_core_challenge_prefix_is_changed", "the prefix text of the covering challenge is another text: challenges made by another language or a standard tool no longer match",
        CHALLENGE_PYTHON_FILE, 'COMPOSITION_CHALLENGE_PREFIX_TEXT = "airs-zkpr-v1/composition-challenge/"\n', 'COMPOSITION_CHALLENGE_PREFIX_TEXT = "airs-zkpr-v1/composition-challenge-two/"  # MUTATION\n', CHECK_ORACLES),
  plant("r14_python_core_challenge_has_no_separator_after_the_name", "the composition name is not separated from the fresh challenge: two names can give one input",
        CHALLENGE_PYTHON_FILE, 'composition_name.encode("ascii") + b"\\x00" + fresh_challenge_integer', 'composition_name.encode("ascii") + fresh_challenge_integer', CHECK_ORACLES),
  plant("r14_python_core_challenge_leaves_out_the_fresh_challenge", "the covering challenge does not depend on the relying party's fresh challenge: a presentation of an earlier session is good now",
        CHALLENGE_PYTHON_FILE, 'fresh_challenge_integer.to_bytes(32, "big") +', 'b"" +', CHECK_ORACLES),
  plant("r14_python_core_challenge_leaves_out_the_message", "the covering challenge does not depend on the message: one presentation is good for every message",
        CHALLENGE_PYTHON_FILE, 'hashlib.sha256(bytes(message_octets)).digest()).digest()', 'b"").digest()', CHECK_ORACLES),
  plant("r14_python_core_challenge_takes_30_octets", "the challenge keeps 30 octets of the digest instead of 31: a different value from the specification",
        CHALLENGE_PYTHON_FILE, 'digest[:CHALLENGE_RANDOM_OCTETS]', 'digest[:CHALLENGE_RANDOM_OCTETS - 1]', CHECK_ORACLES),

  # ----- the RFC 9162 Merkle tree (the oracle of check 2 is written from the definitions of RFC 9162 Section 2.1 and does not use this file)
  plant("r14_python_merkle_leaf_prefix_is_changed", "the leaf hash prefix is 0x01 (the prefix of a node): a leaf can be mistaken for a node",
        MERKLE_PYTHON_FILE, 'PREFIX_OCTET_OF_A_LEAF_HASH = b"\\x00"\n', 'PREFIX_OCTET_OF_A_LEAF_HASH = b"\\x01"  # MUTATION\n', {CHECK_ORACLES, CHECK_RFC_9162_CORE}),
  plant("r14_python_merkle_node_prefix_is_changed", "the node hash prefix is 0x02: the tree is not the tree of RFC 9162",
        MERKLE_PYTHON_FILE, 'PREFIX_OCTET_OF_A_NODE_HASH = b"\\x01"\n', 'PREFIX_OCTET_OF_A_NODE_HASH = b"\\x02"  # MUTATION\n', {CHECK_ORACLES, CHECK_RFC_9162_CORE}),
  plant("r14_python_merkle_the_empty_tree_has_another_hash", "the hash of the empty tree is not SHA-256 of the empty string",
        MERKLE_PYTHON_FILE, '  return hashlib.sha256(b"").digest()\n', '  return hashlib.sha256(b"\\x00").digest()  # MUTATION\n', CHECK_RFC_9162_CORE),
  plant("r14_python_merkle_the_split_of_a_power_of_two_is_the_whole", "the left subtree of a tree with a power of two leaves holds all the leaves: the shape of the tree is wrong for sizes 2, 4, 8 and 16",
        MERKLE_PYTHON_FILE, '  return 1 << ((leaf_count_above_one - 1).bit_length() - 1)\n', '  return 1 << (leaf_count_above_one.bit_length() - 1)  # MUTATION\n', {CHECK_ORACLES, CHECK_RFC_9162_CORE}),
  plant("r14_python_merkle_the_remembered_hashes_collide", "the remembered hash of a range of leaves is found by its start only: the hash of one range is given for another",
        MERKLE_PYTHON_FILE, 'self._remembered_hashes_of_leaf_ranges.get((range_start, range_end))', 'self._remembered_hashes_of_leaf_ranges.get((range_start, 0))', {CHECK_ORACLES, CHECK_RFC_9162_CORE},
        (('self._remembered_hashes_of_leaf_ranges[(range_start, range_end)] = computed', 'self._remembered_hashes_of_leaf_ranges[(range_start, 0)] = computed'),)),
  plant("r14_python_merkle_the_hash_of_one_leaf_is_the_empty_hash", "the tree hash of size one is taken for the empty tree",
        MERKLE_PYTHON_FILE, '    if tree_size == 0:\n      return compute_the_hash_of_the_empty_rfc_9162_tree()', '    if tree_size <= 1:\n      return compute_the_hash_of_the_empty_rfc_9162_tree()', CHECK_RFC_9162_CORE),
  plant("r14_python_merkle_the_tree_hash_of_the_full_size_is_refused", "the tree hash of the current size is out of range: no tree head can be made",
        MERKLE_PYTHON_FILE, 'or not (0 <= tree_size <= len(self._leaf_hashes)):', 'or not (0 <= tree_size < len(self._leaf_hashes)):', {CHECK_ORACLES, CHECK_RFC_9162_CORE}),
  plant("r14_python_merkle_the_inclusion_path_goes_the_wrong_way_at_the_split", "the leaf at the first position of the right subtree is looked for in the left subtree",
        MERKLE_PYTHON_FILE, '    if leaf_index - range_start < left_leaf_count:\n', '    if leaf_index - range_start <= left_leaf_count:\n', {CHECK_ORACLES, CHECK_RFC_9162_CORE}),
  plant("r14_python_merkle_the_consistency_proof_goes_the_wrong_way_at_the_split", "the first tree that fills exactly the left subtree is looked for in the right subtree",
        MERKLE_PYTHON_FILE, '    if first_tree_leaf_count <= left_leaf_count:\n', '    if first_tree_leaf_count < left_leaf_count:\n', CHECK_RFC_9162_CORE),
  plant("r14_python_merkle_the_consistency_proof_includes_the_hash_that_the_verifier_has", "the subproof adds the hash of the first tree when the verifier already has it and leaves it out when it does not",
        MERKLE_PYTHON_FILE, '      return [] if the_first_tree_is_a_complete_subtree_whose_hash_is_known else [self._hash_of_the_leaf_range(range_start, range_end)]\n',
        '      return [self._hash_of_the_leaf_range(range_start, range_end)] if the_first_tree_is_a_complete_subtree_whose_hash_is_known else []\n', CHECK_RFC_9162_CORE),
  plant("r14_python_merkle_an_inclusion_proof_of_the_full_size_is_refused", "the log cannot prove an entry in the current tree",
        MERKLE_PYTHON_FILE, 'not (1 <= tree_size <= len(self._leaf_hashes)):', 'not (1 <= tree_size < len(self._leaf_hashes)):', {CHECK_ORACLES, CHECK_RFC_9162_CORE}),
  plant("r14_python_merkle_an_inclusion_proof_for_an_index_equal_to_the_size_is_made", "a proof is made for a leaf that is not in the tree (the index equals the size)",
        MERKLE_PYTHON_FILE, 'not (0 <= leaf_index < tree_size):', 'not (0 <= leaf_index <= tree_size):', CHECK_RFC_9162_CORE),
  plant("r14_python_merkle_a_consistency_proof_from_size_zero_is_attempted", "the proof from the empty tree is attempted (it can not be made): an error that is not a refusal",
        MERKLE_PYTHON_FILE, 'if not (1 <= first_tree_size <= second_tree_size <= len(self._leaf_hashes)):', 'if not (0 <= first_tree_size <= second_tree_size <= len(self._leaf_hashes)):', CHECK_RFC_9162_CORE),
  plant("r14_python_merkle_the_inclusion_verifier_accepts_an_index_equal_to_the_size", "a tree of one leaf: the leaf hash is accepted as the proof of a leaf at index 1",
        MERKLE_PYTHON_FILE, 'if leaf_index < 0 or tree_size < 1 or leaf_index >= tree_size:  # step 1', 'if leaf_index < 0 or tree_size < 1 or leaf_index > tree_size:  # step 1', CHECK_RFC_9162_CORE),
  plant("r14_python_merkle_the_inclusion_verifier_forgets_the_right_edge", "the node at the right edge of the tree is not treated as a right child: proofs of the last leaves do not verify",
        MERKLE_PYTHON_FILE, 'if (running_index & 1) == 1 or running_index == last_index_in_the_tree:         # step 4b', 'if (running_index & 1) == 1:         # step 4b', CHECK_RFC_9162_CORE),
  plant("r14_python_merkle_the_consistency_verifier_takes_a_power_of_two_for_other_sizes", "the first root is added to the proof when the first size is NOT a power of two",
        MERKLE_PYTHON_FILE, 'if (first_tree_size & (first_tree_size - 1)) == 0:  # step 2: an exact power of two', 'if (first_tree_size & (first_tree_size - 1)) != 0:  # step 2: an exact power of two', CHECK_RFC_9162_CORE),
  plant("r14_python_merkle_the_consistency_verifier_accepts_a_proof_for_equal_sizes", "two equal sizes with a non-empty proof are accepted when the roots are equal",
        MERKLE_PYTHON_FILE, 'return len(consistency_path) == 0 and _are_equal_hashes(first_root_hash, second_root_hash)', 'return _are_equal_hashes(first_root_hash, second_root_hash)', CHECK_RFC_9162_CORE),
  plant("r14_python_merkle_the_consistency_verifier_forgets_to_shift_the_second_index", "the loop of step 4 shifts only the first index: the second index is wrong for the next steps",
        MERKLE_PYTHON_FILE, '  while (first_index & 1) == 1:                       # step 4\n    first_index >>= 1\n    second_index >>= 1\n', '  while (first_index & 1) == 1:                       # step 4\n    first_index >>= 1\n', CHECK_RFC_9162_CORE),
  plant("r14_python_merkle_hashes_are_compared_by_their_first_31_octets", "two hashes that differ only in the last octet are taken for equal",
        MERKLE_PYTHON_FILE, 'hmac.compare_digest(bytes(first_hash), bytes(second_hash))', 'hmac.compare_digest(bytes(first_hash)[:31], bytes(second_hash)[:31])', {CHECK_RFC_9162_CORE, CHECK_DISCLOSURE_REFUSALS, CHECK_SUBMISSION_AND_LOG}),

  # ----- the labels, the sizes and the limits of R14
  plant("r14_python_the_log_entry_label_is_changed", "the label of a log entry is another text: an entry made by another language or a standard tool no longer matches",
        R14_PYTHON_FILE, 'LOG_ENTRY_LABEL_TEXT = "airs-zkpr-v1/sealed-evidence-entry"\n', 'LOG_ENTRY_LABEL_TEXT = "airs-zkpr-v1/sealed-evidence-entry-two"  # MUTATION\n', CHECK_ORACLES),
  plant("r14_python_the_tree_head_label_is_changed", "the label of the signed text of a tree head is another text",
        R14_PYTHON_FILE, 'TREE_HEAD_LABEL_TEXT = "airs-zkpr-v1/sealed-evidence-tree-head"\n', 'TREE_HEAD_LABEL_TEXT = "airs-zkpr-v1/sealed-evidence-tree-head-two"  # MUTATION\n', CHECK_ORACLES),
  plant("r14_python_the_disclosure_bundle_label_is_changed", "the label of the digest of a disclosure bundle is another text",
        R14_PYTHON_FILE, 'DISCLOSURE_BUNDLE_LABEL_TEXT = "airs-zkpr-v1/sealed-evidence-disclosure-bundle"\n', 'DISCLOSURE_BUNDLE_LABEL_TEXT = "airs-zkpr-v1/sealed-evidence-disclosure-bundle-two"  # MUTATION\n', CHECK_ORACLES),
  plant("r14_python_the_composition_name_is_changed", "the composition name of the covering challenge is another text",
        R14_PYTHON_FILE, 'COMPOSITION_NAME_FOR_CHALLENGES = "sealed-evidence"\n', 'COMPOSITION_NAME_FOR_CHALLENGES = "sealed-evidences"  # MUTATION\n', CHECK_ORACLES),
  plant("r14_python_the_salt_has_16_octets", "a salt of 16 octets instead of 32: less than the draft promises",
        R14_PYTHON_FILE, 'SALT_OCTET_COUNT_OF_A_CLAIM = 32\n', 'SALT_OCTET_COUNT_OF_A_CLAIM = 16  # MUTATION\n', CHECK_SALTS),
  plant("r14_python_the_maximum_of_claims_is_one_more", "a record may hold 4097 claims and a log entry may say so",
        R14_PYTHON_FILE, 'MAXIMUM_CLAIMS_IN_A_RECORD = 4096\n', 'MAXIMUM_CLAIMS_IN_A_RECORD = 4097  # MUTATION\n', {CHECK_DISCLOSURE_REFUSALS, CHECK_SUBMISSION_AND_LOG}),
  plant("r14_python_the_maximum_of_octets_of_a_claim_is_one_more", "a claim name, value or salt of 4097 octets is accepted",
        R14_PYTHON_FILE, 'MAXIMUM_OCTETS_OF_A_CLAIM_NAME_OR_VALUE = 4096\n', 'MAXIMUM_OCTETS_OF_A_CLAIM_NAME_OR_VALUE = 4097  # MUTATION\n', {CHECK_DISCLOSURE_REFUSALS, CHECK_LIMITS_AND_NOTHING_PRIVATE}),
  plant("r14_python_the_clock_skew_is_one_second_more", "a tree head one second beyond the skew is taken for current",
        R14_PYTHON_FILE, 'MAXIMUM_CLOCK_SKEW_IN_SECONDS = 300\n', 'MAXIMUM_CLOCK_SKEW_IN_SECONDS = 301  # MUTATION\n', CHECK_DISCLOSURE_REFUSALS),
  plant("r14_python_the_largest_number_is_2_to_the_53", "a tree size or a timestamp of 2^53 is accepted (JavaScript can not keep it exactly: the two languages would differ)",
        R14_PYTHON_FILE, 'MAXIMUM_SAFE_INTEGER_OF_BOTH_LANGUAGES = 9007199254740991\n', 'MAXIMUM_SAFE_INTEGER_OF_BOTH_LANGUAGES = 9007199254740992  # MUTATION\n', CHECK_DISCLOSURE_REFUSALS),

  # ----- the disclosure (RFC 9901 Section 4.2): the gate holds the example of the RFC and an oracle that writes the text from the definition
  plant("r14_python_a_disclosure_keeps_the_base64_padding", "base64url text with padding: not the form of RFC 9901",
        R14_PYTHON_FILE, 'return base64.urlsafe_b64encode(bytes(octets)).decode("ascii").rstrip("=")', 'return base64.urlsafe_b64encode(bytes(octets)).decode("ascii")', CHECK_ORACLES),
  plant("r14_python_the_array_of_a_disclosure_has_no_spaces", "the JSON array of a disclosure is written without a space after the commas: not the text of the RFC's example",
        R14_PYTHON_FILE, 'array_text = "[" + ", ".join(', 'array_text = "[" + ",".join(', CHECK_ORACLES),
  plant("r14_python_a_disclosure_escapes_non_ascii_characters", "the JSON array is written with \\u escapes for non-ASCII characters: not the text of the RFC's example (Moebius with an umlaut)",
        R14_PYTHON_FILE, 'json.dumps(element, ensure_ascii=False)', 'json.dumps(element, ensure_ascii=True)', CHECK_ORACLES),
  plant("r14_python_the_digest_of_a_disclosure_leaves_out_its_last_character", "the digest is made over the disclosure without its last character",
        R14_PYTHON_FILE, 'return hashlib.sha256(disclosure_text.encode("ascii")).digest()', 'return hashlib.sha256(disclosure_text.encode("ascii")[:-1]).digest()', CHECK_ORACLES),
  plant("r14_python_a_value_of_the_longest_size_is_refused", "a claim value of exactly 4096 octets is refused (the limit is applied one octet too early)",
        R14_PYTHON_FILE, '  if len(octets) > MAXIMUM_OCTETS_OF_A_CLAIM_NAME_OR_VALUE:\n', '  if len(octets) >= MAXIMUM_OCTETS_OF_A_CLAIM_NAME_OR_VALUE:\n', CHECK_ORACLES),
  plant("r14_python_a_non_canonical_base64url_text_is_accepted", "a disclosure whose last character carries bits that the decoder drops (two texts for one disclosure) is accepted",
        R14_PYTHON_FILE, '  if encode_octets_as_base64url_text_without_padding(decoded) != text:\n', '  if False:\n', CHECK_DISCLOSURE_REFUSALS),
  plant("r14_python_a_base64url_text_of_one_more_than_a_multiple_of_four_is_not_refused", "an impossible length of base64url text is decoded (an exception instead of a refusal)",
        R14_PYTHON_FILE, ' or len(text) % 4 == 1:', ':', CHECK_DISCLOSURE_REFUSALS),
  plant("r14_python_a_disclosure_may_have_more_than_three_elements", "a disclosure array of four texts is accepted",
        R14_PYTHON_FILE, 'isinstance(array, list) and len(array) == 3 and all(', 'isinstance(array, list) and len(array) >= 3 and all(', CHECK_DISCLOSURE_REFUSALS),
  plant("r14_python_the_value_of_a_disclosure_may_be_a_number", "only the salt and the name must be texts: a number as a value is accepted",
        R14_PYTHON_FILE, 'all(isinstance(element, str) for element in array)', 'all(isinstance(element, str) for element in array[:2])', CHECK_DISCLOSURE_REFUSALS),
  plant("r14_python_a_disclosure_may_hold_an_unpaired_surrogate", "the check that every text of a disclosure is well-formed Unicode is not made",
        R14_PYTHON_FILE, '      element.encode("utf-8")\n', '      pass  # MUTATION\n', CHECK_DISCLOSURE_REFUSALS),

  # ----- the record and its commitment
  plant("r14_python_the_claims_are_sorted_by_name", "the leaves of the record are sorted by the claim name instead of by the digest: not the commitment of the specification",
        R14_PYTHON_FILE, '  made.sort(key=lambda item: item[0])\n', '  made.sort(key=lambda item: item[2])\n', {CHECK_ORACLES, CHECK_HONEST_FLOW, CHECK_SALTS}),
  plant("r14_python_the_claims_are_not_sorted", "the leaves are in the order that the caller gave: the order of the claims is visible in the commitment (and in the positions)",
        R14_PYTHON_FILE, '  made.sort(key=lambda item: item[0])\n', '  pass  # MUTATION\n', {CHECK_ORACLES, CHECK_HONEST_FLOW, CHECK_SALTS}),
  plant("r14_python_an_empty_record_is_sealed", "a record of no claims is accepted",
        R14_PYTHON_FILE, 'not (1 <= len(claims) <= MAXIMUM_CLAIMS_IN_A_RECORD):', 'not (0 <= len(claims) <= MAXIMUM_CLAIMS_IN_A_RECORD):', {CHECK_SUBMISSION_AND_LOG, CHECK_LIMITS_AND_NOTHING_PRIVATE}),
  plant("r14_python_a_bundle_may_have_extra_members", "a disclosure bundle with a member that is not defined is accepted",
        R14_PYTHON_FILE, 'isinstance(bundle, dict) and set(bundle.keys()) == {"claim_count", "items"}', 'isinstance(bundle, dict) and set(bundle.keys()) >= {"claim_count", "items"}', CHECK_DISCLOSURE_REFUSALS),
  plant("r14_python_a_bundle_claim_count_may_be_a_boolean", "True is read as the claim count 1",
        R14_PYTHON_FILE, 'if not (isinstance(claim_count, int) and not isinstance(claim_count, bool) and 1 <= claim_count <= MAXIMUM_CLAIMS_IN_A_RECORD):\n    raise _refuse("bundle_malformed"',
        'if not (isinstance(claim_count, int) and 1 <= claim_count <= MAXIMUM_CLAIMS_IN_A_RECORD):\n    raise _refuse("bundle_malformed"', CHECK_DISCLOSURE_REFUSALS),
  plant("r14_python_a_bundle_may_have_no_items", "a bundle that discloses nothing is accepted",
        R14_PYTHON_FILE, 'isinstance(items, list) and 1 <= len(items) <= claim_count', 'isinstance(items, list) and 0 <= len(items) <= claim_count', CHECK_DISCLOSURE_REFUSALS),
  plant("r14_python_a_bundle_may_have_more_items_than_claims", "a bundle with more disclosures than the record has claims is read",
        R14_PYTHON_FILE, 'isinstance(items, list) and 1 <= len(items) <= claim_count', 'isinstance(items, list) and 1 <= len(items)', CHECK_DISCLOSURE_REFUSALS),
  plant("r14_python_an_item_may_have_extra_members", "an item of a bundle with a member that is not defined is accepted",
        R14_PYTHON_FILE, 'isinstance(item, dict) and set(item.keys()) == {"disclosure", "leaf_index", "inclusion_path"}', 'isinstance(item, dict) and set(item.keys()) >= {"disclosure", "leaf_index", "inclusion_path"}', CHECK_DISCLOSURE_REFUSALS),
  plant("r14_python_a_leaf_index_may_equal_the_claim_count", "a leaf index at the end of the record is read",
        R14_PYTHON_FILE, '0 <= item["leaf_index"] < claim_count', '0 <= item["leaf_index"] <= claim_count', CHECK_DISCLOSURE_REFUSALS),
  plant("r14_python_a_leaf_index_may_be_a_boolean", "True is read as the leaf index 1",
        R14_PYTHON_FILE, 'isinstance(item["leaf_index"], int) and not isinstance(item["leaf_index"], bool) and', 'isinstance(item["leaf_index"], int) and', CHECK_DISCLOSURE_REFUSALS),
  plant("r14_python_an_inclusion_path_may_have_33_hashes", "a path of 33 hashes is read (the limit is 32)",
        R14_PYTHON_FILE, 'isinstance(path, list) and len(path) <= 32', 'isinstance(path, list) and len(path) <= 33', {CHECK_DISCLOSURE_REFUSALS, CHECK_LIMITS_AND_NOTHING_PRIVATE}),
  plant("r14_python_a_disclosure_in_a_bundle_may_be_longer", "a disclosure text one character beyond the limit is read",
        R14_PYTHON_FILE, 'len(item["disclosure"]) <= 4 * MAXIMUM_OCTETS_OF_A_CLAIM_NAME_OR_VALUE', 'len(item["disclosure"]) <= 4 * MAXIMUM_OCTETS_OF_A_CLAIM_NAME_OR_VALUE + 1', {CHECK_DISCLOSURE_REFUSALS, CHECK_LIMITS_AND_NOTHING_PRIVATE}),
  plant("r14_python_the_claim_count_of_the_bundle_is_not_compared_with_the_entry", "a bundle that describes a record of another size than the log entry is read",
        R14_PYTHON_FILE, '  if bundle["claim_count"] != claim_count:\n', '  if False:\n', CHECK_DISCLOSURE_REFUSALS),
  plant("r14_python_a_claim_name_may_be_disclosed_twice", "the same claim name twice in a bundle is accepted (the second value replaces the first)",
        R14_PYTHON_FILE, '    if claim_name in claims:\n', '    if False:\n', CHECK_DISCLOSURE_REFUSALS),
  plant("r14_python_the_digest_of_a_bundle_leaves_out_the_claim_count", "the challenge does not cover the claim count of the bundle",
        R14_PYTHON_FILE, 'b"\\x00", struct.pack(">I", bundle["claim_count"])]', 'b"\\x00"]', CHECK_ORACLES),
  plant("r14_python_the_digest_of_a_bundle_leaves_out_the_length_of_a_disclosure", "the challenge does not delimit the disclosure texts: two bundles can give one digest",
        R14_PYTHON_FILE, 'pieces += [struct.pack(">I", len(disclosure_octets)), disclosure_octets, struct.pack(">I", item["leaf_index"]), struct.pack(">B", len(item["inclusion_path"]))]',
        'pieces += [disclosure_octets, struct.pack(">I", item["leaf_index"]), struct.pack(">B", len(item["inclusion_path"]))]', CHECK_ORACLES),
  plant("r14_python_the_digest_of_a_bundle_leaves_out_the_leaf_index", "the challenge does not cover the position of a disclosed claim",
        R14_PYTHON_FILE, 'pieces += [struct.pack(">I", len(disclosure_octets)), disclosure_octets, struct.pack(">I", item["leaf_index"]), struct.pack(">B", len(item["inclusion_path"]))]',
        'pieces += [struct.pack(">I", len(disclosure_octets)), disclosure_octets, struct.pack(">B", len(item["inclusion_path"]))]', CHECK_ORACLES),
  plant("r14_python_the_digest_of_a_bundle_leaves_out_the_length_of_a_path", "the challenge does not delimit the paths",
        R14_PYTHON_FILE, 'pieces += [struct.pack(">I", len(disclosure_octets)), disclosure_octets, struct.pack(">I", item["leaf_index"]), struct.pack(">B", len(item["inclusion_path"]))]',
        'pieces += [struct.pack(">I", len(disclosure_octets)), disclosure_octets, struct.pack(">I", item["leaf_index"])]', CHECK_ORACLES),
  plant("r14_python_the_digest_of_a_bundle_leaves_out_the_paths", "the challenge does not cover the paths of the bundle",
        R14_PYTHON_FILE, '    pieces += [bytes.fromhex(path_hash) for path_hash in item["inclusion_path"]]\n', '    pieces += []  # MUTATION\n', CHECK_ORACLES),

  # ----- the log entries and the signed tree heads
  plant("r14_python_the_nickname_of_an_entry_may_end_in_a_line_feed", "a nickname of 64 digits and a line feed is accepted (the pattern ends with $ instead of the end of the text)",
        R14_PYTHON_FILE, '_NICKNAME_WIRE_TEXT_PATTERN = re.compile(r"0x[0-9a-f]{64}\\Z")\n', '_NICKNAME_WIRE_TEXT_PATTERN = re.compile(r"0x[0-9a-f]{64}$")\n', CHECK_SUBMISSION_AND_LOG),
  plant("r14_python_a_commitment_of_an_entry_may_be_longer", "a record commitment of 33 octets is accepted in an entry",
        R14_PYTHON_FILE, 'isinstance(record_commitment_octets, (bytes, bytearray)) and len(record_commitment_octets) == 32', 'isinstance(record_commitment_octets, (bytes, bytearray)) and len(record_commitment_octets) >= 32', CHECK_SUBMISSION_AND_LOG),
  plant("r14_python_an_entry_may_say_zero_claims", "a log entry with a claim count of zero is made",
        R14_PYTHON_FILE, 'and 1 <= claim_count <= MAXIMUM_CLAIMS_IN_A_RECORD):\n    raise _refuse("log_entry_malformed"', 'and 0 <= claim_count <= MAXIMUM_CLAIMS_IN_A_RECORD):\n    raise _refuse("log_entry_malformed"', CHECK_SUBMISSION_AND_LOG),
  plant("r14_python_an_entry_leaves_out_the_nickname", "the octets of the log entry do not hold the nickname: the entry does not say who logged the record",
        R14_PYTHON_FILE, ' + b"\\x00" + bytes.fromhex(committer_nickname_wire_text[2:]) + bytes(record_commitment_octets) + struct.pack(">I", claim_count)', ' + b"\\x00" + bytes(record_commitment_octets) + struct.pack(">I", claim_count)', CHECK_ORACLES),
  plant("r14_python_an_entry_leaves_out_the_claim_count", "the octets of the log entry do not hold the claim count",
        R14_PYTHON_FILE, ' + bytes(record_commitment_octets) + struct.pack(">I", claim_count)\n\n\ndef parse_the_log_entry_octets_or_refuse', ' + bytes(record_commitment_octets)\n\n\ndef parse_the_log_entry_octets_or_refuse', CHECK_ORACLES),
  plant("r14_python_a_longer_entry_is_read", "an entry with an octet more than the defined size is read",
        R14_PYTHON_FILE, 'len(entry_octets) == LOG_ENTRY_OCTET_COUNT and', 'len(entry_octets) >= LOG_ENTRY_OCTET_COUNT and', CHECK_DISCLOSURE_REFUSALS),
  plant("r14_python_an_entry_with_a_claim_count_of_zero_is_read", "a log entry whose claim count is zero is read",
        R14_PYTHON_FILE, '  if not (1 <= claim_count <= MAXIMUM_CLAIMS_IN_A_RECORD):\n', '  if not (0 <= claim_count <= MAXIMUM_CLAIMS_IN_A_RECORD):\n', CHECK_DISCLOSURE_REFUSALS),
  plant("r14_python_the_nickname_is_read_from_the_wrong_place", "the nickname of an entry is read one octet late",
        R14_PYTHON_FILE, 'nickname = "0x" + bytes(entry_octets[position:position + 32]).hex()', 'nickname = "0x" + bytes(entry_octets[position + 1:position + 33]).hex()', {CHECK_ORACLES, CHECK_HONEST_FLOW}),
  plant("r14_python_the_signed_text_of_a_head_leaves_out_the_length_of_the_identifier", "the identifier is not delimited in the signed text of a tree head",
        R14_PYTHON_FILE, 'struct.pack(">B", len(log_identifier)) + log_identifier.encode("ascii")', 'log_identifier.encode("ascii")', CHECK_ORACLES),
  plant("r14_python_the_signed_text_of_a_head_swaps_the_size_and_the_time", "the tree size and the timestamp are written in the other order",
        R14_PYTHON_FILE, 'struct.pack(">QQ", tree_size, timestamp_unix_seconds)', 'struct.pack(">QQ", timestamp_unix_seconds, tree_size)', CHECK_ORACLES),
  plant("r14_python_a_tree_head_may_have_extra_members", "a tree head with a member that is not defined is accepted",
        R14_PYTHON_FILE, 'isinstance(tree_head, dict) and set(tree_head.keys()) == TREE_HEAD_FIELD_NAMES', 'isinstance(tree_head, dict) and set(tree_head.keys()) >= TREE_HEAD_FIELD_NAMES', CHECK_DISCLOSURE_REFUSALS),
  plant("r14_python_a_tree_size_may_be_a_boolean", "True is read as the tree size 1 in a tree head",
        R14_PYTHON_FILE, 'if not (isinstance(number, int) and not isinstance(number, bool) and 0 <= number <= MAXIMUM_SAFE_INTEGER_OF_BOTH_LANGUAGES):', 'if not (isinstance(number, int) and 0 <= number <= MAXIMUM_SAFE_INTEGER_OF_BOTH_LANGUAGES):', CHECK_DISCLOSURE_REFUSALS),
  plant("r14_python_a_tree_size_may_be_negative", "a negative tree size is not a malformed head (an exception instead of a refusal)",
        R14_PYTHON_FILE, 'and 0 <= number <= MAXIMUM_SAFE_INTEGER_OF_BOTH_LANGUAGES):', 'and -1 <= number <= MAXIMUM_SAFE_INTEGER_OF_BOTH_LANGUAGES):', CHECK_DISCLOSURE_REFUSALS),
  plant("r14_python_the_identifier_of_the_log_is_not_compared", "a head that names another log but is signed by the trusted key is accepted",
        R14_PYTHON_FILE, '  if tree_head["log_identifier"] != trusted_log_identifier:\n', '  if False:\n', CHECK_DISCLOSURE_REFUSALS),
  plant("r14_python_a_bad_signature_is_not_a_refusal", "an invalid signature raises an exception instead of being refused",
        R14_PYTHON_FILE, 'except (InvalidSignature, ValueError) as problem:', 'except ValueError as problem:', CHECK_DISCLOSURE_REFUSALS),
  plant("r14_python_the_signature_is_checked_over_another_text", "the signature of a tree head is checked over the signed text without its last octet: no honest head verifies",
        R14_PYTHON_FILE, '.verify(signature, signed_text)', '.verify(signature, signed_text[:-1])', {CHECK_ORACLES, CHECK_HONEST_FLOW}),
  plant("r14_python_a_head_at_the_edge_of_the_clock_skew_is_refused", "a head exactly at now plus the skew is refused (the comparison is one second too strict)",
        R14_PYTHON_FILE, 'if tree_head["timestamp_unix_seconds"] > current_time + MAXIMUM_CLOCK_SKEW_IN_SECONDS:', 'if tree_head["timestamp_unix_seconds"] >= current_time + MAXIMUM_CLOCK_SKEW_IN_SECONDS:', CHECK_DISCLOSURE_REFUSALS),
  plant("r14_python_a_head_beyond_the_clock_skew_is_accepted", "the skew is applied twice: a head one second beyond the skew is accepted",
        R14_PYTHON_FILE, 'if tree_head["timestamp_unix_seconds"] > current_time + MAXIMUM_CLOCK_SKEW_IN_SECONDS:', 'if tree_head["timestamp_unix_seconds"] > current_time + 2 * MAXIMUM_CLOCK_SKEW_IN_SECONDS:', CHECK_DISCLOSURE_REFUSALS),
  plant("r14_python_the_clock_of_the_verifier_is_not_the_given_time", "the verifier uses the time of the machine and ignores the time that it was given",
        R14_PYTHON_FILE, '  current_time = int(time.time()) if now_unix_seconds is None else now_unix_seconds\n', '  current_time = int(time.time())\n', {CHECK_HONEST_FLOW, CHECK_DISCLOSURE_REFUSALS}),

  # ----- the log (the operator's side) and the monitor
  plant("r14_python_an_entry_at_the_index_of_the_size_is_not_refused", "reading an entry at the index of the tree size raises an IndexError instead of a refusal",
        R14_PYTHON_FILE, 'and 0 <= entry_index < len(self._entries)):', 'and 0 <= entry_index <= len(self._entries)):', CHECK_SUBMISSION_AND_LOG),
  plant("r14_python_the_log_keeps_its_entries_as_changeable_bytes", "the log stores each entry as a bytearray and hands that very object out: a caller that changes the octets changes the entry of the log",
        R14_PYTHON_FILE, '      self._entries.append(entry_octets)\n', '      self._entries.append(bytearray(entry_octets))  # MUTATION\n', CHECK_SUBMISSION_AND_LOG),
  plant("r14_python_the_log_appends_without_its_lock", "the log appends to its list of entries and to its tree without its lock: two appends that arrive together can put the entries and the leaves in different orders (an entry that the tree does not prove at its index) or take the same index twice",
        R14_PYTHON_FILE,
        '    with self._lock:\n'
        '      self._entries.append(entry_octets)\n'
        '      return self._tree.append_the_data_of_one_leaf_and_return_its_index(entry_octets)\n',
        '    self._entries.append(entry_octets)  # MUTATION: no lock\n'
        '    return self._tree.append_the_data_of_one_leaf_and_return_its_index(entry_octets)\n', CHECK_SUBMISSION_AND_LOG),
  plant("r14_python_the_reason_of_a_missing_inclusion_proof_is_another_word", "the refusal of an inclusion proof that can not be made has another reason code",
        R14_PYTHON_FILE, '"entry_not_in_the_log", "the log cannot prove this entry for this tree size"', '"entry_not_found", "the log cannot prove this entry for this tree size"', CHECK_SUBMISSION_AND_LOG),
  plant("r14_python_the_reason_of_a_missing_consistency_proof_is_another_word", "the refusal of a consistency proof that can not be made has another reason code",
        R14_PYTHON_FILE, '"tree_sizes_invalid", "the log cannot prove consistency between these sizes"', '"tree_size_invalid", "the log cannot prove consistency between these sizes"', CHECK_SUBMISSION_AND_LOG),
  plant("r14_python_the_monitor_does_not_compare_the_times", "a later head that is older than the earlier one is accepted by the monitor",
        R14_PYTHON_FILE, '  if second_size < first_size or second_time < first_time:\n', '  if second_size < first_size:\n', CHECK_SUBMISSION_AND_LOG),
  plant("r14_python_the_monitor_does_not_compare_the_sizes", "a later head that is smaller than the earlier one is accepted by the monitor",
        R14_PYTHON_FILE, '  if second_size < first_size or second_time < first_time:\n', '  if second_time < first_time:\n', CHECK_SUBMISSION_AND_LOG),
  plant("r14_python_the_monitor_refuses_the_empty_tree_as_a_start", "a head of the empty tree is not accepted as the start of a log",
        R14_PYTHON_FILE, '  if first_size == 0:  # the empty tree is a prefix of every tree', '  if first_size == 1:  # the empty tree is a prefix of every tree', CHECK_SUBMISSION_AND_LOG),
  plant("r14_python_the_monitor_accepts_a_proof_from_the_empty_tree", "a non-empty proof from the empty tree is accepted",
        R14_PYTHON_FILE, '    if len(path) != 0:\n      raise _refuse("log_is_not_append_only", "a proof from the empty tree is empty")\n', '    if False:\n      raise _refuse("log_is_not_append_only", "a proof from the empty tree is empty")\n', CHECK_SUBMISSION_AND_LOG),
  plant("r14_python_the_monitor_does_not_compare_the_later_root", "the later root is replaced by the earlier root when the proof is checked: a fork is not seen",
        R14_PYTHON_FILE, 'verify_a_consistency_proof_of_rfc_9162(first_size, second_size, first_root, second_root, path)', 'verify_a_consistency_proof_of_rfc_9162(first_size, second_size, first_root, first_root, path)', {CHECK_HONEST_FLOW, CHECK_SUBMISSION_AND_LOG}),

  # ----- the tie to the R1 presentation
  plant("r14_python_the_submission_challenge_has_no_separator", "the submission challenge does not separate its word from the commitment",
        R14_PYTHON_FILE, 'b"submission\\x00" + bytes(record_commitment_octets) + struct.pack(">I", claim_count))', 'b"submission" + bytes(record_commitment_octets) + struct.pack(">I", claim_count))', CHECK_ORACLES),
  plant("r14_python_the_submission_challenge_leaves_out_the_claim_count", "the submission challenge does not cover the claim count",
        R14_PYTHON_FILE, 'b"submission\\x00" + bytes(record_commitment_octets) + struct.pack(">I", claim_count))', 'b"submission\\x00" + bytes(record_commitment_octets))', CHECK_ORACLES),
  plant("r14_python_the_disclosure_challenge_leaves_out_the_position_of_the_entry", "the disclosure challenge does not cover the position of the entry in the log",
        R14_PYTHON_FILE, 'b"disclosure\\x00" + struct.pack(">Q", entry_index) + compute_the_digest_octets_of_a_disclosure_bundle(disclosure_bundle))', 'b"disclosure\\x00" + compute_the_digest_octets_of_a_disclosure_bundle(disclosure_bundle))', CHECK_ORACLES),
  plant("r14_python_the_disclosure_challenge_leaves_out_the_bundle", "the disclosure challenge does not cover the disclosures: a presentation is good for any bundle",
        R14_PYTHON_FILE, 'b"disclosure\\x00" + struct.pack(">Q", entry_index) + compute_the_digest_octets_of_a_disclosure_bundle(disclosure_bundle))', 'b"disclosure\\x00" + struct.pack(">Q", entry_index))', CHECK_ORACLES),
  plant("r14_python_a_refused_submission_is_appended_to_the_log", "the entry is appended before the presentation is judged: a log that holds the entries of proofs that failed",
        R14_PYTHON_FILE, '    return SubmissionVerdict(False, reason, None)\n', '    log.append_the_entry_of_a_committer_and_return_its_index("0x" + "00" * 32, bytes(record_commitment_octets), claim_count)  # MUTATION\n    return SubmissionVerdict(False, reason, None)\n',
        CHECK_SUBMISSION_AND_LOG),
  plant("r14_python_the_time_limit_is_applied_one_second_too_early", "a record logged exactly at the time limit is refused",
        R14_PYTHON_FILE, 'tree_timestamp > must_have_been_logged_no_later_than_unix_seconds:', 'tree_timestamp >= must_have_been_logged_no_later_than_unix_seconds:', {CHECK_HONEST_FLOW, CHECK_DISCLOSURE_REFUSALS}),
  plant("r14_python_the_time_limit_is_not_applied", "a record logged after the time limit is accepted",
        R14_PYTHON_FILE, '      return refused("logged_too_late")\n', '      pass  # MUTATION\n', CHECK_DISCLOSURE_REFUSALS),
  plant("r14_python_the_discloser_need_not_be_the_committer", "a valid proof of another agent of the list (another nickname) is accepted for a record that it did not log",
        R14_PYTHON_FILE, '  if nickname != entry_nickname:\n', '  if False:\n', CHECK_DISCLOSURE_REFUSALS),
  plant("r14_python_the_reason_of_the_presentation_is_lost", "the refusal of the R1 verifier is reported as a general word",
        R14_PYTHON_FILE, '    return refused(reason or "presentation_rejected")\n', '    return refused("presentation_rejected")\n', CHECK_DISCLOSURE_REFUSALS),
  plant("r14_python_a_claim_that_is_not_in_the_record_raises_an_error", "choosing a claim that the record does not hold raises ValueError instead of a refusal",
        R14_PYTHON_FILE, '      if chosen_name not in self._claim_names:\n', '      if False:\n', {CHECK_HONEST_FLOW, CHECK_DISCLOSURE_REFUSALS, CHECK_WHAT_IT_DOES_NOT_DO, CHECK_LIMITS_AND_NOTHING_PRIVATE}),
  plant("r14_python_every_claim_is_at_position_zero", "the party gives every claim the leaf index zero: the proof of any claim but one is wrong",
        R14_PYTHON_FILE, '      position = self._claim_names.index(chosen_name)\n', '      position = 0  # MUTATION\n', {CHECK_ORACLES, CHECK_HONEST_FLOW}),

  # ----- the salts and what must not be shown
  plant("r14_python_the_salt_is_all_zeros", "a salt of zero octets: guessable, and the same for every claim",
        R14_PYTHON_FILE, 'secrets.token_bytes(SALT_OCTET_COUNT_OF_A_CLAIM)', 'bytes(SALT_OCTET_COUNT_OF_A_CLAIM)', CHECK_SALTS),
  plant("r14_python_the_salt_is_made_from_the_claim", "the salt is a hash of the claim itself: a guess at a small value can be tested against the commitment",
        R14_PYTHON_FILE, 'secrets.token_bytes(SALT_OCTET_COUNT_OF_A_CLAIM)', 'hashlib.sha256((name + "/" + value).encode("utf-8")).digest()', CHECK_SALTS),
  plant("r14_python_the_text_of_a_record_shows_its_disclosures", "the printed form of a sealed record holds the disclosures (the salts and the claims)",
        R14_PYTHON_FILE, 'return f"SealedRecord(claim_count={len(self._disclosure_texts)}, commitment={self.record_commitment_octets.hex()})"', 'return f"SealedRecord(claim_count={len(self._disclosure_texts)}, disclosures={self._disclosure_texts})"',
        CHECK_LIMITS_AND_NOTHING_PRIVATE),
  plant("r14_python_the_text_of_a_log_shows_its_signing_key", "the printed form of a log holds its private signing key",
        R14_PYTHON_FILE, 'return f"SealedEvidenceLog(log_identifier={self.log_identifier!r}, entry_count={len(self._entries)})"',
        'return f"SealedEvidenceLog(log_identifier={self.log_identifier!r}, entry_count={len(self._entries)}, key={self._private_key.private_bytes_raw().hex()})"', CHECK_LIMITS_AND_NOTHING_PRIVATE),
]
