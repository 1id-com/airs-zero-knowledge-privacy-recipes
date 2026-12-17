"""Meta-test of gate C6.2: does the Level B circuit oracle have teeth against defects in the Level B CIRCUIT SOURCES themselves?
(Methodology: a gate that has never been seen to fail is not yet evidence.)

Each mutation deliberately breaks ONE line of a private copy of circuits/level_b/ (the real third-party sources are copied beside it unchanged), builds the circuits that the mutation affects
from that copy (the test-only stub builds, the real RSA-2048 circuit or the real P-256 circuit, always at --O2 like the real circuits) and runs, against the compiled mutant, the very same
functions that the gate runs in the checks named in `checks_in_which_the_gate_must_fail`:
  check 1: the scanner for the assignment operators that add no constraint (`<--`, `-->`) in the circuit sources (no compile: it reads the mutated text)
  check 2 / 3 / 4 / 5 / 7: the relation of the real RSA circuit / the relation of the stubs / the constraint system of the stubs / the relation of the real P-256 circuit / the splice test
The gate must FAIL, in an expected check, and for a splice-test mutation the failure message must name the hybrid witness that is meant to find that very defect. A mutation that survives means
the gate cannot see that kind of circuit defect, and the gate must be strengthened (never the mutation weakened). The copy WITHOUT any change (the baseline of each kind of build) must pass
first, otherwise a failure could come from the copy or the build route itself and would prove nothing.

Equivalent mutants (a change that does not make the circuit unsound, so that no check could or should fail) are NOT listed here; they are named in DECISIONS.md: for example, writing the link of
a signature check's own `r` or `s` input with `<--` leaves the circuit sound, because that input is a free private input of the check anyway.

The real circuits, the installed parameters and the real build directory are never touched: the private copies and their compile output live in build/scratch_level_b_circuit_mutants/<name>/.
Usage:  .venv312/bin/python tools/mutation_checks_of_the_level_b_circuits_for_gate_c6_2.py [--only NAME ...] [--parallel N] [--kinds KIND ...]
Writes evidence/phase_c6_2_gate_mutation_checks.json (only when every mutation was selected and all were caught as expected).
A full run takes about an hour (each real P-256 mutant needs about 10 to 15 minutes and runs alone; the rest run in parallel).
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import random
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, NamedTuple, Set

TOOLS_DIRECTORY = Path(__file__).resolve().parent
PROJECT_ROOT = TOOLS_DIRECTORY.parent
sys.path.insert(0, str(TOOLS_DIRECTORY))
sys.path.insert(0, str(PROJECT_ROOT / "python"))
import dev_toolchain as toolchain  # noqa: E402
import mutation_checks_of_the_phase_2_gates as the_machinery_of_the_gate_mutation_checks  # noqa: E402  (only for its function that hashes a snapshot of the project)

GATE_FILE_NAME = "gate_c6_2_level_b_circuits_relation_oracle_with_real_rsa_and_p256_signatures_stub_builds_and_planted_circuit_defects.py"
GATE_FILE_PATH = PROJECT_ROOT / "gates" / GATE_FILE_NAME
LEVEL_B_DIRECTORY = PROJECT_ROOT / "circuits" / "level_b"
THIRD_PARTY_DIRECTORY = PROJECT_ROOT / "circuits" / "third_party"
DIRECTORY_FOR_THE_MUTANT_BUILDS = toolchain.BUILD_DIRECTORY / "scratch_level_b_circuit_mutants"
RESULT_LINE_PREFIX = "MUTANT_RUN_RESULT "
PREFIX_OF_THE_NAME_OF_AN_UNCHANGED_COPY = "BASELINE_unchanged_copy_for_"
SECONDS_AFTER_WHICH_ONE_MUTANT_RUN_IS_CALLED_HUNG_BY_KIND = {"source_scan": 300, "stub_p256": 1800, "stub_rsa_2048": 1800, "stubs_of_both_key_types": 2400, "real_rsa_2048": 2400, "real_p256": 5400}
KIND_OF_THE_BUILDS_THAT_MAY_RUN_ONLY_ONE_AT_A_TIME = "real_p256"  # about 1.4 GB to compile, 8 witness calculations, and a constraint check that may take 12 GB of node heap

# The files that the mutations change, by the name that this tool uses for them.
CORE_FILE = "airs_level_b_scoped_nickname_core.circom"
P256_WRAPPER_FILE = "airs_level_b_p256_scoped_nickname.circom"
RSA_WRAPPER_FILE = "airs_level_b_rsa_2048_scoped_nickname.circom"
# The part of the failure message of check 7 that names its SECOND half (every linked signal of the wrappers is an alias, that is, has no wire of its own, in the compiled circuit); a defect that only the second half can
# find (a link of ONE coordinate, ONE limb, or r or s alone: the intact neighbours refuse every hybrid of the first half) must be found with this text in the message. It must equal the text in the gate (the run says so if not).
TEXT_OF_THE_SECOND_HALF_OF_CHECK_7_IN_ITS_FAILURE_MESSAGE = "is not an alias in the compiled circuit"
# The part of the failure message of check 7 that names its THIRD part (every input of the real circuit has a wire that some constraint mentions): the planted defect
# `rsa_digest_limb_five_link_to_the_signature_check_adds_no_constraint` SURVIVED the first two parts (the input of the bit splitter is merged away by the linear constraint of Num2Bits whichever
# way it is linked, so it has no wire of its own either way) and only this part can find it: the public digest limb that only that link reads is in no constraint. It must equal the gate's
# TEXT_OF_THE_THIRD_PART_OF_CHECK_7_IN_ITS_FAILURE_MESSAGE.
TEXT_OF_THE_THIRD_PART_OF_CHECK_7_IN_ITS_FAILURE_MESSAGE = "the circuit has inputs that no constraint uses"


class LevelBCircuitMutation(NamedTuple):
  name: str
  what_real_defect_it_stands_for: str
  file_name_in_the_level_b_directory: str
  exact_old_text_that_appears_once: str
  new_text: str
  kind_of_the_builds_that_are_tested: str  # source_scan | stub_p256 | stub_rsa_2048 | stubs_of_both_key_types | real_rsa_2048 | real_p256
  checks_in_which_the_gate_must_fail: Set[int]
  text_that_the_failure_message_must_contain: str = ""  # for the splice test: the name of the hybrid that is meant to find this defect


# ---------------------------------------------------------------------------------------------------------------------------------------- the planted defects
MUTATIONS_OF_THE_LEVEL_B_CIRCUITS: List[LevelBCircuitMutation] = [
  # ---- the relation that both key types share (core): the stub builds of both key types, check 3 (against the model) and check 4 (the constraint system)
  LevelBCircuitMutation(
    "leaf_does_not_hold_the_key_hash", "the leaf of the list does not bind the hardware key: any key can be used with a valid entry",
    CORE_FILE, "  hardware_entry_hash.inputs[2] <== hardware_key_hash;\n", "  hardware_entry_hash.inputs[2] <== 0;  // MUTATION\n", "stubs_of_both_key_types", {3}),
  LevelBCircuitMutation(
    "hardware_entry_uses_the_label_of_the_plain_list_entry", "label confusion between the plain R1 entry and the hardware-bound entry",
    CORE_FILE, "  hardware_entry_hash.inputs[0] <== airs_hash_label_hardware_entry();\n", "  hardware_entry_hash.inputs[0] <== airs_hash_label_list_entry();  // MUTATION\n", "stubs_of_both_key_types", {3}),
  LevelBCircuitMutation(
    "leaf_holds_the_public_key_x_instead_of_the_entry", "the leaf holds a part of the key instead of the entry: the leaf the publisher builds is not the leaf the circuit derives",
    CORE_FILE, "  hardware_entry_hash.inputs[1] <== list_entry_hash.out;\n", "  hardware_entry_hash.inputs[1] <== derive_agent_public_key.public_key_x;  // MUTATION\n", "stubs_of_both_key_types", {3}),
  LevelBCircuitMutation(
    "list_entry_uses_the_label_of_the_hardware_entry", "label confusion inside the entry: the R1 entry is not the entry that the publisher's R1 lists hold",
    CORE_FILE, "  list_entry_hash.inputs[0] <== airs_hash_label_list_entry();\n", "  list_entry_hash.inputs[0] <== airs_hash_label_hardware_entry();  // MUTATION\n", "stubs_of_both_key_types", {3}),
  LevelBCircuitMutation(
    "list_entry_ignores_the_y_coordinate", "the entry depends on half of the public key of the secret: two secrets with the same x are one entry",
    CORE_FILE, "  list_entry_hash.inputs[2] <== derive_agent_public_key.public_key_y;\n", "  list_entry_hash.inputs[2] <== 0;  // MUTATION\n", "stubs_of_both_key_types", {3}),
  LevelBCircuitMutation(
    "path_starts_at_the_entry_not_at_the_leaf", "the Merkle path starts at the plain entry: the hardware key plays no part in list membership",
    CORE_FILE, "  path_to_root.leaf <== hardware_entry_hash.out;\n", "  path_to_root.leaf <== list_entry_hash.out;  // MUTATION\n", "stubs_of_both_key_types", {3}),
  LevelBCircuitMutation(
    "sibling_hashes_are_ignored", "the path is not folded: any list root can be claimed for any entry",
    CORE_FILE, "    path_to_root.sibling_hashes[level] <== sibling_hashes[level];\n", "    path_to_root.sibling_hashes[level] <== 0;  // MUTATION\n", "stubs_of_both_key_types", {3}),
  LevelBCircuitMutation(
    "path_direction_bits_are_ignored", "the path always goes left: only the leaf at position 0 can be proven",
    CORE_FILE, "    path_to_root.leaf_index_bits[level] <== leaf_index_bits[level];\n", "    path_to_root.leaf_index_bits[level] <== 0;  // MUTATION\n", "stubs_of_both_key_types", {3}),
  LevelBCircuitMutation(
    "list_root_is_the_leaf", "the output list_root is not the root of the path: a proof names a root that the list never had",
    CORE_FILE, "  list_root <== path_to_root.root;\n", "  list_root <== hardware_entry_hash.out;  // MUTATION\n", "stubs_of_both_key_types", {3}),
  LevelBCircuitMutation(
    "nickname_ignores_the_scope", "one nickname for every service: nicknames of different services are linkable",
    CORE_FILE, "  nickname_hash.inputs[1] <== scope;\n", "  nickname_hash.inputs[1] <== 0;  // MUTATION\n", "stubs_of_both_key_types", {3}),
  LevelBCircuitMutation(
    "nickname_ignores_the_secret", "the nickname does not depend on the agent: everybody has the same nickname at a service",
    CORE_FILE, "  nickname_hash.inputs[2] <== secret;\n", "  nickname_hash.inputs[2] <== 0;  // MUTATION\n", "stubs_of_both_key_types", {3}),
  LevelBCircuitMutation(
    "nickname_uses_the_label_of_the_list_entry", "label confusion: the nickname equals a hash that has another meaning in this system",
    CORE_FILE, "  nickname_hash.inputs[0] <== airs_hash_label_scoped_nickname();\n", "  nickname_hash.inputs[0] <== airs_hash_label_list_entry();  // MUTATION\n", "stubs_of_both_key_types", {3}),
  LevelBCircuitMutation(
    "sibling_link_adds_no_constraint", "a path sibling is given to the Merkle template without a constraint: the circuit says yes to a path that is not the one claimed; the single-wire probe of the stubs sees "
    "an input that no constraint uses",
    CORE_FILE, "    path_to_root.sibling_hashes[level] <== sibling_hashes[level];\n", "    path_to_root.sibling_hashes[level] <-- sibling_hashes[level];  // MUTATION\n", "stubs_of_both_key_types", {4}),
  LevelBCircuitMutation(
    "path_bit_link_adds_no_constraint", "a path direction bit is given to the Merkle template without a constraint",
    CORE_FILE, "    path_to_root.leaf_index_bits[level] <== leaf_index_bits[level];\n", "    path_to_root.leaf_index_bits[level] <-- leaf_index_bits[level];  // MUTATION\n", "stubs_of_both_key_types", {4}),
  # ---- the P-256 wrapper at stub level
  LevelBCircuitMutation(
    "p256_key_hash_ignores_the_y_limbs", "the hashed key is only half of the key: two keys with the same x are one key to the list",
    P256_WRAPPER_FILE, "      hardware_key_hash_of_the_limbs.inputs[1 + coordinate * 6 + limb] <== hardware_public_key_limbs[coordinate][limb];\n",
    "      hardware_key_hash_of_the_limbs.inputs[1 + coordinate * 6 + limb] <== hardware_public_key_limbs[0][limb];  // MUTATION\n", "stub_p256", {3}),
  LevelBCircuitMutation(
    "p256_key_hash_uses_the_label_of_the_rsa_key", "label confusion between key types: a P-256 key hash and an RSA key hash share a domain",
    P256_WRAPPER_FILE, "  hardware_key_hash_of_the_limbs.inputs[0] <== airs_hash_label_hardware_key();\n", "  hardware_key_hash_of_the_limbs.inputs[0] <== airs_hash_label_hardware_key_rsa();  // MUTATION\n", "stub_p256", {3}),
  LevelBCircuitMutation(
    "p256_relation_gets_the_key_hash_0", "the key hash never reaches the leaf: any key will do",
    P256_WRAPPER_FILE, "  relation_without_the_signature.hardware_key_hash <== key_hash_and_signature_check.hardware_key_hash;\n",
    "  relation_without_the_signature.hardware_key_hash <== 0;  // MUTATION\n", "stub_p256", {3}),
  LevelBCircuitMutation(
    "p256_key_link_to_the_wrapper_adds_no_constraint", "the key limbs are given to the wrapper without a constraint: the single-wire probe sees an input that no constraint uses",
    P256_WRAPPER_FILE, "    key_hash_and_signature_check.hardware_public_key_limbs[0][limb] <== hardware_public_key_limbs[0][limb];\n",
    "    key_hash_and_signature_check.hardware_public_key_limbs[0][limb] <-- hardware_public_key_limbs[0][limb];  // MUTATION\n", "stub_p256", {4}),
  # ---- the RSA wrapper at stub level
  LevelBCircuitMutation(
    "rsa_key_hash_uses_limb_0_for_limbs_1_to_14", "the first hash of the modulus repeats one limb: moduli that agree in limb 0 and limbs 15 and 16 are one key",
    RSA_WRAPPER_FILE, "    modulus_first_fifteen_limbs_hash.inputs[1 + limb] <== hardware_public_key_modulus_limbs[limb];\n",
    "    modulus_first_fifteen_limbs_hash.inputs[1 + limb] <== hardware_public_key_modulus_limbs[0];  // MUTATION\n", "stub_rsa_2048", {3}),
  LevelBCircuitMutation(
    "rsa_key_hash_ignores_the_last_limb", "the hashed key leaves out its last limb: two moduli that differ only there are one key",
    RSA_WRAPPER_FILE, "  hardware_key_hash_of_the_limbs.inputs[3] <== hardware_public_key_modulus_limbs[16];\n",
    "  hardware_key_hash_of_the_limbs.inputs[3] <== 0;  // MUTATION\n", "stub_rsa_2048", {3}),
  LevelBCircuitMutation(
    "rsa_key_hash_uses_the_label_of_the_p256_key", "label confusion between key types: an RSA key hash and a P-256 key hash share a domain",
    RSA_WRAPPER_FILE, "  hardware_key_hash_of_the_limbs.inputs[0] <== airs_hash_label_hardware_key_rsa();\n",
    "  hardware_key_hash_of_the_limbs.inputs[0] <== airs_hash_label_hardware_key();  // MUTATION\n", "stub_rsa_2048", {3}),
  LevelBCircuitMutation(
    "rsa_digest_limbs_may_have_44_bits", "a public digest limb of 44 bits is accepted and its 44th bit is dropped: two different public inputs mean one message",
    RSA_WRAPPER_FILE, "    digest_limb_to_bits[limb] = Num2Bits(43);\n", "    digest_limb_to_bits[limb] = Num2Bits(44);  // MUTATION\n", "stub_rsa_2048", {3}),
  LevelBCircuitMutation(
    "rsa_relation_gets_the_key_hash_0", "the key hash never reaches the leaf: any key will do",
    RSA_WRAPPER_FILE, "  relation_without_the_signature.hardware_key_hash <== key_hash_and_signature_check.hardware_key_hash;\n",
    "  relation_without_the_signature.hardware_key_hash <== 0;  // MUTATION\n", "stub_rsa_2048", {3}),
  LevelBCircuitMutation(
    "rsa_key_link_to_the_wrapper_adds_no_constraint", "the modulus limbs are given to the wrapper without a constraint: the single-wire probe sees an input that no constraint uses",
    RSA_WRAPPER_FILE, "    key_hash_and_signature_check.hardware_public_key_modulus_limbs[limb] <== hardware_public_key_modulus_limbs[limb];\n",
    "    key_hash_and_signature_check.hardware_public_key_modulus_limbs[limb] <-- hardware_public_key_modulus_limbs[limb];  // MUTATION\n", "stub_rsa_2048", {4}),
  # ---- the sources: the scanner of check 1 (no compile). Links between two components that the dynamic checks cannot see are refused by this scan alone; the real-circuit mutations below show what
  #      the splice test (check 7) sees of the same defect class once the circuit is compiled.
  LevelBCircuitMutation(
    "secret_link_to_the_key_derivation_adds_no_constraint", "the secret that is hashed is not the secret from which the entry's key is derived (honest runs cannot show it; neither can the probe)",
    CORE_FILE, "  derive_agent_public_key.secret <== secret;\n", "  derive_agent_public_key.secret <-- secret;  // MUTATION\n", "source_scan", {1}),
  LevelBCircuitMutation(
    "leaf_link_to_the_path_adds_no_constraint", "the path starts at a leaf that is not the hash of the entry and the key hash: membership of anything can be shown",
    CORE_FILE, "  path_to_root.leaf <== hardware_entry_hash.out;\n", "  path_to_root.leaf <-- hardware_entry_hash.out;  // MUTATION\n", "source_scan", {1}),
  LevelBCircuitMutation(
    "root_output_adds_no_constraint", "the output list_root is free: a proof can claim any root",
    CORE_FILE, "  list_root <== path_to_root.root;\n", "  list_root <-- path_to_root.root;  // MUTATION\n", "source_scan", {1}),
  LevelBCircuitMutation(
    "nickname_output_adds_no_constraint", "the output nickname is free: a proof can claim any nickname",
    CORE_FILE, "  nickname <== nickname_hash.out;\n", "  nickname <-- nickname_hash.out;  // MUTATION\n", "source_scan", {1}),
  LevelBCircuitMutation(
    "reverse_arrow_in_the_rsa_wrapper", "the same defect written with the reverse operator (a --> b is b <-- a)",
    RSA_WRAPPER_FILE, "      rsa_signature_check.modulus[limb] <== hardware_public_key_modulus_limbs[limb];\n",
    "      hardware_public_key_modulus_limbs[limb] --> rsa_signature_check.modulus[limb];  // MUTATION\n", "source_scan", {1}),
  LevelBCircuitMutation(
    "rsa_single_limb_link_to_its_hash_adds_no_constraint_that_only_the_source_scan_can_see", "ONE modulus limb is hashed without a constraint (the splice test cannot see this one: the intact links of the other limbs "
    "tie the hash chain of any second key to the first key's limbs; the defect is hard to use, because the attacker would need an RSA key that shares its top limbs with the key of the entry, but it is a defect)",
    RSA_WRAPPER_FILE, "  hardware_key_hash_of_the_limbs.inputs[3] <== hardware_public_key_modulus_limbs[16];\n",
    "  hardware_key_hash_of_the_limbs.inputs[3] <-- hardware_public_key_modulus_limbs[16];  // MUTATION\n", "source_scan", {1}),
  LevelBCircuitMutation(
    "signature_input_link_adds_no_constraint_an_equivalent_defect_of_no_consequence", "a signature input of the P-256 check written with <--: sound (the input is free anyway) but the project refuses the operator in its own sources",
    P256_WRAPPER_FILE, "      hardware_signature_check.r[limb] <== signature_r_limbs[limb];\n", "      hardware_signature_check.r[limb] <-- signature_r_limbs[limb];  // MUTATION\n", "source_scan", {1}),
  # ---- the real RSA-2048 circuit (zk-email's RSAVerifier65537): check 2 (relation, refusals) and check 7 (the splice test)
  LevelBCircuitMutation(
    "rsa_key_link_to_the_signature_check_adds_no_constraint", "the key that is hashed (and listed) is not the key that signed",
    RSA_WRAPPER_FILE, "      rsa_signature_check.modulus[limb] <== hardware_public_key_modulus_limbs[limb];\n",
    "      rsa_signature_check.modulus[limb] <-- hardware_public_key_modulus_limbs[limb];  // MUTATION\n", "real_rsa_2048", {7}, "hybrid_key_given_to_the_signature_check"),
  LevelBCircuitMutation(
    "rsa_message_link_to_the_signature_check_adds_no_constraint", "the message that is signed is not the digest of the challenge",
    RSA_WRAPPER_FILE, "        rsa_signature_check.message[limb] <== digest_bits_to_message_limb[limb].out;\n",
    "        rsa_signature_check.message[limb] <-- digest_bits_to_message_limb[limb].out;  // MUTATION\n", "real_rsa_2048", {7}, "hybrid_digest_given_to_the_signature_check"),
  LevelBCircuitMutation(
    "rsa_digest_bits_link_adds_no_constraint", "the bits of the message are not the bits of the public digest limbs",
    RSA_WRAPPER_FILE, "      digest_bits[limb * 43 + bit] <== digest_limb_to_bits[limb].out[bit];\n",
    "      digest_bits[limb * 43 + bit] <-- digest_limb_to_bits[limb].out[bit];  // MUTATION\n", "real_rsa_2048", {7}, "hybrid_digest_bits_given_to_the_signature_check"),
  LevelBCircuitMutation(
    "rsa_key_limb_links_to_their_hash_add_no_constraint", "the key that is hashed (and listed) is not the key that the signature check and the rest of the circuit use: none of the 17 limbs is tied to the hash "
    "(the first run of this tool showed that ONE limb link written with <-- is not found by the splice test, because the 16 intact links tie the hash chain of a second key to the first key's limbs; "
    "it is found by the source scan, see the next mutation)",
    RSA_WRAPPER_FILE,
    "    modulus_first_fifteen_limbs_hash.inputs[1 + limb] <== hardware_public_key_modulus_limbs[limb];\n  }\n  component hardware_key_hash_of_the_limbs = Poseidon(4);\n"
    "  hardware_key_hash_of_the_limbs.inputs[0] <== airs_hash_label_hardware_key_rsa();\n  hardware_key_hash_of_the_limbs.inputs[1] <== modulus_first_fifteen_limbs_hash.out;\n"
    "  hardware_key_hash_of_the_limbs.inputs[2] <== hardware_public_key_modulus_limbs[15];\n  hardware_key_hash_of_the_limbs.inputs[3] <== hardware_public_key_modulus_limbs[16];\n",
    "    modulus_first_fifteen_limbs_hash.inputs[1 + limb] <-- hardware_public_key_modulus_limbs[limb];  // MUTATION\n  }\n  component hardware_key_hash_of_the_limbs = Poseidon(4);\n"
    "  hardware_key_hash_of_the_limbs.inputs[0] <== airs_hash_label_hardware_key_rsa();\n  hardware_key_hash_of_the_limbs.inputs[1] <== modulus_first_fifteen_limbs_hash.out;\n"
    "  hardware_key_hash_of_the_limbs.inputs[2] <-- hardware_public_key_modulus_limbs[15];  // MUTATION\n  hardware_key_hash_of_the_limbs.inputs[3] <-- hardware_public_key_modulus_limbs[16];  // MUTATION\n",
    "real_rsa_2048", {7}, "hybrid_key_limbs_given_to_their_hash"),
  LevelBCircuitMutation(
    "rsa_key_hash_output_of_the_wrapper_adds_no_constraint", "the key hash that goes to the leaf is not the hash of the key limbs",
    RSA_WRAPPER_FILE, "  hardware_key_hash <== hardware_key_hash_of_the_limbs.out;\n", "  hardware_key_hash <-- hardware_key_hash_of_the_limbs.out;  // MUTATION\n",
    "real_rsa_2048", {7}, "hybrid_hash_given_to_the_output_of_the_wrapper"),
  LevelBCircuitMutation(
    "rsa_key_hash_link_to_the_relation_adds_no_constraint", "the leaf holds a key hash that is not the hash of the key that signed",
    RSA_WRAPPER_FILE, "  relation_without_the_signature.hardware_key_hash <== key_hash_and_signature_check.hardware_key_hash;\n",
    "  relation_without_the_signature.hardware_key_hash <-- key_hash_and_signature_check.hardware_key_hash;  // MUTATION\n", "real_rsa_2048", {7}, "hybrid_output_of_the_wrapper_given_to_the_relation"),
  LevelBCircuitMutation(
    "rsa_signature_check_is_not_built", "the signature check is not part of the circuit: every signature is accepted (the stub build, in a real build)",
    RSA_WRAPPER_FILE, "  if (the_hardware_signature_check_is_included == 1) {\n    component rsa_signature_check = RSAVerifier65537(121, 17);\n",
    "  if (the_hardware_signature_check_is_included == 2) {  // MUTATION\n    component rsa_signature_check = RSAVerifier65537(121, 17);\n", "real_rsa_2048", {2}),
  LevelBCircuitMutation(
    "rsa_real_key_hash_ignores_the_last_limb", "the hashed key leaves out its last limb in the real circuit (real moduli use all 17 limbs)",
    RSA_WRAPPER_FILE, "  hardware_key_hash_of_the_limbs.inputs[3] <== hardware_public_key_modulus_limbs[16];\n",
    "  hardware_key_hash_of_the_limbs.inputs[3] <== 0;  // MUTATION\n", "real_rsa_2048", {2}),
  # ---- the real P-256 circuit (privacy-ethereum/circom-ecdsa-p256's ECDSAVerifyNoPubkeyCheck): check 5 (relation, refusals) and check 7 (the splice test)
  LevelBCircuitMutation(
    "p256_signature_result_is_not_asserted", "the circuit computes whether the signature is valid and then does not require it: every signature is accepted",
    P256_WRAPPER_FILE, "    hardware_signature_check.result === 1;\n", "    // MUTATION: the result of the signature check is not required to be 1\n", "real_p256", {5}),
  LevelBCircuitMutation(
    "p256_key_link_to_the_signature_check_adds_no_constraint", "the key that is hashed (and listed) is not the key that signed (the x coordinate; with an invalid-curve key this lets a forger sign for a listed key)",
    P256_WRAPPER_FILE, "      hardware_signature_check.pubkey[0][limb] <== hardware_public_key_limbs[0][limb];\n",
    "      hardware_signature_check.pubkey[0][limb] <-- hardware_public_key_limbs[0][limb];  // MUTATION\n", "real_p256", {7}, TEXT_OF_THE_SECOND_HALF_OF_CHECK_7_IN_ITS_FAILURE_MESSAGE),
  LevelBCircuitMutation(
    "p256_digest_link_to_the_signature_check_adds_no_constraint", "the message that is signed is not the digest of the challenge",
    P256_WRAPPER_FILE, "      hardware_signature_check.msghash[limb] <== challenge_digest_limbs[limb];\n",
    "      hardware_signature_check.msghash[limb] <-- challenge_digest_limbs[limb];  // MUTATION\n", "real_p256", {7}, "hybrid_digest_given_to_the_signature_check"),
  LevelBCircuitMutation(
    "p256_key_limb_link_to_its_hash_adds_no_constraint", "the key that is hashed (and listed) is not the key that the signature check and the rest of the circuit use",
    P256_WRAPPER_FILE, "      hardware_key_hash_of_the_limbs.inputs[1 + coordinate * 6 + limb] <== hardware_public_key_limbs[coordinate][limb];\n",
    "      hardware_key_hash_of_the_limbs.inputs[1 + coordinate * 6 + limb] <-- hardware_public_key_limbs[coordinate][limb];  // MUTATION\n", "real_p256", {7}, "hybrid_key_limbs_given_to_their_hash"),
  LevelBCircuitMutation(
    "p256_key_hash_link_to_the_relation_adds_no_constraint", "the leaf holds a key hash that is not the hash of the key that signed",
    P256_WRAPPER_FILE, "  relation_without_the_signature.hardware_key_hash <== key_hash_and_signature_check.hardware_key_hash;\n",
    "  relation_without_the_signature.hardware_key_hash <-- key_hash_and_signature_check.hardware_key_hash;  // MUTATION\n", "real_p256", {7}, "hybrid_output_of_the_wrapper_given_to_the_relation"),
  # ---- PARTIAL links (added after the first full run of 2026-12-16 let `p256_key_link_to_the_signature_check_adds_no_constraint` SURVIVE): a hybrid of check 7 changes every wire of a block, so the intact links of the
  # neighbours (the y coordinate, the other digest limbs, the other modulus limbs) refuse it and hide a defect that is in ONE link. The second half of check 7 (each linked signal is an alias, so it has no wire of its own
  # in the symbol file) finds each of these except the last one, which the THIRD part (every input is in some constraint) finds; each must be found with the text of the part that finds it in the failure message.
  LevelBCircuitMutation(
    "p256_key_y_link_to_the_signature_check_adds_no_constraint", "the key that is hashed (and listed) is not the key that signed (the y coordinate)",
    P256_WRAPPER_FILE, "      hardware_signature_check.pubkey[1][limb] <== hardware_public_key_limbs[1][limb];\n",
    "      hardware_signature_check.pubkey[1][limb] <-- hardware_public_key_limbs[1][limb];  // MUTATION\n", "real_p256", {7}, TEXT_OF_THE_SECOND_HALF_OF_CHECK_7_IN_ITS_FAILURE_MESSAGE),
  LevelBCircuitMutation(
    "p256_digest_limb_zero_link_to_the_signature_check_adds_no_constraint", "the message that is signed agrees with the challenge's digest in five limbs of six: the lowest 43 bits are the prover's choice",
    P256_WRAPPER_FILE, "      hardware_signature_check.msghash[limb] <== challenge_digest_limbs[limb];\n",
    "      if (limb == 0) {  // MUTATION: only the link of limb 0 is written without a constraint\n        hardware_signature_check.msghash[limb] <-- challenge_digest_limbs[limb];\n      } else {\n"
    "        hardware_signature_check.msghash[limb] <== challenge_digest_limbs[limb];\n      }\n", "real_p256", {7}, TEXT_OF_THE_SECOND_HALF_OF_CHECK_7_IN_ITS_FAILURE_MESSAGE),
  LevelBCircuitMutation(
    "p256_signature_r_link_to_the_signature_check_adds_no_constraint", "the r that is checked is not the r that the prover supplied (the input is ignored; no hybrid can show this, because the outer r is used by this link alone)",
    P256_WRAPPER_FILE, "      hardware_signature_check.r[limb] <== signature_r_limbs[limb];\n", "      hardware_signature_check.r[limb] <-- signature_r_limbs[limb];  // MUTATION\n",
    "real_p256", {7}, TEXT_OF_THE_SECOND_HALF_OF_CHECK_7_IN_ITS_FAILURE_MESSAGE),
  LevelBCircuitMutation(
    "rsa_modulus_limb_zero_link_to_the_signature_check_adds_no_constraint", "the signature is checked under a modulus that agrees with the listed key in sixteen limbs of seventeen: the lowest 121 bits are the prover's choice",
    RSA_WRAPPER_FILE, "      rsa_signature_check.modulus[limb] <== hardware_public_key_modulus_limbs[limb];\n",
    "      if (limb == 0) {  // MUTATION: only the link of limb 0 is written without a constraint\n        rsa_signature_check.modulus[limb] <-- hardware_public_key_modulus_limbs[limb];\n      } else {\n"
    "        rsa_signature_check.modulus[limb] <== hardware_public_key_modulus_limbs[limb];\n      }\n", "real_rsa_2048", {7}, TEXT_OF_THE_SECOND_HALF_OF_CHECK_7_IN_ITS_FAILURE_MESSAGE),
  LevelBCircuitMutation(
    "rsa_digest_limb_five_link_to_the_signature_check_adds_no_constraint", "the signed message agrees with the challenge's digest in five limbs of six: the top limb is the prover's choice (the splitter's input is merged away by the linear constraint of Num2Bits, so only the public digest limb that nothing reads any more shows it)",
    RSA_WRAPPER_FILE, "    digest_limb_to_bits[limb].in <== challenge_digest_limbs[limb];\n",
    "    if (limb == 5) {  // MUTATION: only the link of limb 5 is written without a constraint\n      digest_limb_to_bits[limb].in <-- challenge_digest_limbs[limb];\n    } else {\n"
    "      digest_limb_to_bits[limb].in <== challenge_digest_limbs[limb];\n    }\n", "real_rsa_2048", {7}, TEXT_OF_THE_THIRD_PART_OF_CHECK_7_IN_ITS_FAILURE_MESSAGE),
]


def load_the_gate_module() -> Any:
  specification = importlib.util.spec_from_file_location("gate_c6_2_under_mutation_testing", GATE_FILE_PATH)
  module = importlib.util.module_from_spec(specification)
  specification.loader.exec_module(module)
  return module


def the_unchanged_copy_of_a_kind(kind: str) -> LevelBCircuitMutation:
  return LevelBCircuitMutation(PREFIX_OF_THE_NAME_OF_AN_UNCHANGED_COPY + kind, "no change at all", CORE_FILE, "pragma circom 2.1.5;", "pragma circom 2.1.5;", kind, set())


def find_the_mutation_with_this_name(name_of_the_mutation: str) -> LevelBCircuitMutation:
  if name_of_the_mutation.startswith(PREFIX_OF_THE_NAME_OF_AN_UNCHANGED_COPY):
    return the_unchanged_copy_of_a_kind(name_of_the_mutation[len(PREFIX_OF_THE_NAME_OF_AN_UNCHANGED_COPY):])
  return next(item for item in MUTATIONS_OF_THE_LEVEL_B_CIRCUITS if item.name == name_of_the_mutation)


def make_the_private_copy_of_the_circuit_sources(mutation: LevelBCircuitMutation, working_directory: Path) -> Path:
  """<working_directory>/level_b (with the planted defect) and <working_directory>/third_party (unchanged): circom reads `../third_party/...` from the wrapper files. Returns the level_b copy."""
  if working_directory.exists():
    shutil.rmtree(working_directory)
  shutil.copytree(LEVEL_B_DIRECTORY, working_directory / "level_b")
  shutil.copytree(THIRD_PARTY_DIRECTORY, working_directory / "third_party")
  path_of_the_mutated_file = working_directory / "level_b" / mutation.file_name_in_the_level_b_directory
  text = path_of_the_mutated_file.read_text(encoding="utf-8")
  if not mutation.name.startswith(PREFIX_OF_THE_NAME_OF_AN_UNCHANGED_COPY):
    occurrences = text.count(mutation.exact_old_text_that_appears_once)
    if occurrences != 1:
      raise SystemExit(f"mutation {mutation.name}: the text to replace appears {occurrences} times in {mutation.file_name_in_the_level_b_directory} (the circuit changed? update the mutation); it must appear exactly once")
    path_of_the_mutated_file.write_text(text.replace(mutation.exact_old_text_that_appears_once, mutation.new_text, 1), encoding="utf-8")
  return working_directory / "level_b"


def compile_the_stub_of_a_key_type_from_a_library_copy(gate: Any, key_type_name: str, working_directory: Path, library_directory: Path) -> Dict[str, Any]:
  build_name = "stub_p256" if key_type_name == gate.NAME_OF_THE_P256_KEY_TYPE else "stub_rsa_2048"
  main_file_path = gate.write_the_main_file_of_a_stub_build(working_directory / f"sources_of_{build_name}", key_type_name)
  compiled = gate.compile_a_main_file_into_a_scratch_directory(main_file_path, build_name, level_b_library_directory=library_directory)
  compiled["is_the_unchanged_real_circuit"] = False
  return compiled


def compile_the_real_circuit_of_a_key_type_from_a_library_copy(gate: Any, key_type_name: str, working_directory: Path, library_directory: Path, is_the_unchanged_copy: bool) -> Dict[str, Any]:
  circuit_name = gate.NAME_OF_THE_REAL_P256_CIRCUIT if key_type_name == gate.NAME_OF_THE_P256_KEY_TYPE else gate.NAME_OF_THE_REAL_RSA_CIRCUIT
  compiled = gate.compile_a_main_file_into_a_scratch_directory(gate.RECIPE_CIRCUIT_DIRECTORY / f"{circuit_name}.circom", f"real_{key_type_name}", level_b_library_directory=library_directory)
  compiled["is_the_unchanged_real_circuit"] = is_the_unchanged_copy
  return compiled


def run_one_mutant_in_this_process_and_print_the_result_line(name_of_the_mutation: str) -> None:
  mutation = find_the_mutation_with_this_name(name_of_the_mutation)
  is_the_unchanged_copy = name_of_the_mutation.startswith(PREFIX_OF_THE_NAME_OF_AN_UNCHANGED_COPY)
  started = time.monotonic()
  working_directory = DIRECTORY_FOR_THE_MUTANT_BUILDS / name_of_the_mutation
  library_directory = make_the_private_copy_of_the_circuit_sources(mutation, working_directory)
  gate = load_the_gate_module()
  gate.DIRECTORY_FOR_THE_GATES_OWN_BUILDS = working_directory / "gate_builds"  # the gate's compile function reads this module variable when it is called
  gate.DIRECTORY_FOR_THE_GATES_OWN_BUILDS.mkdir(parents=True, exist_ok=True)
  seconds_of_the_build = 0.0
  kind = mutation.kind_of_the_builds_that_are_tested
  try:
    if kind == "source_scan":
      gate.CHECK_INDEX_OF_THE_CHECK_THAT_IS_RUNNING_NOW = 1
      problems = gate.list_the_uses_of_an_assignment_without_a_constraint_in_the_level_b_circuit_sources(
        {f"circuits/level_b/{file.name}": file.read_text(encoding="utf-8") for file in sorted(library_directory.glob("*.circom"))})
      if problems:
        raise AssertionError("the scanner for assignments without a constraint found: " + "; ".join(problems[:3]))
    elif kind in ("stub_p256", "stub_rsa_2048", "stubs_of_both_key_types"):
      key_types_to_build = {"stub_p256": [gate.NAME_OF_THE_P256_KEY_TYPE], "stub_rsa_2048": [gate.NAME_OF_THE_RSA_KEY_TYPE],
                            "stubs_of_both_key_types": [gate.NAME_OF_THE_P256_KEY_TYPE, gate.NAME_OF_THE_RSA_KEY_TYPE]}[kind]
      stubs = {key_type_name: compile_the_stub_of_a_key_type_from_a_library_copy(gate, key_type_name, working_directory, library_directory) for key_type_name in key_types_to_build}
      seconds_of_the_build = time.monotonic() - started
      gate.CHECK_INDEX_OF_THE_CHECK_THAT_IS_RUNNING_NOW = 3
      gate.run_the_stub_relation_checks(stubs, random.Random(gate.RANDOM_SEED + 3), {})
      gate.CHECK_INDEX_OF_THE_CHECK_THAT_IS_RUNNING_NOW = 4
      gate.run_the_structural_checks_of_the_stubs(stubs, random.Random(gate.RANDOM_SEED + 4), {})
    elif kind == "real_rsa_2048":
      compiled = compile_the_real_circuit_of_a_key_type_from_a_library_copy(gate, gate.NAME_OF_THE_RSA_KEY_TYPE, working_directory, library_directory, is_the_unchanged_copy)
      seconds_of_the_build = time.monotonic() - started
      gate.CHECK_INDEX_OF_THE_CHECK_THAT_IS_RUNNING_NOW = 2
      gate.run_the_real_rsa_checks(compiled, random.Random(gate.RANDOM_SEED + 2), {})
      gate.CHECK_INDEX_OF_THE_CHECK_THAT_IS_RUNNING_NOW = 7
      gate.run_the_splice_test_of_a_real_circuit(compiled, gate.NAME_OF_THE_RSA_KEY_TYPE, random.Random(gate.RANDOM_SEED + 71), {}, "RSA-2048")
    elif kind == "real_p256":
      compiled = compile_the_real_circuit_of_a_key_type_from_a_library_copy(gate, gate.NAME_OF_THE_P256_KEY_TYPE, working_directory, library_directory, is_the_unchanged_copy)
      seconds_of_the_build = time.monotonic() - started
      gate.CHECK_INDEX_OF_THE_CHECK_THAT_IS_RUNNING_NOW = 5
      gate.run_the_real_p256_checks(compiled, random.Random(gate.RANDOM_SEED + 5), {})
      gate.CHECK_INDEX_OF_THE_CHECK_THAT_IS_RUNNING_NOW = 7
      gate.run_the_splice_test_of_a_real_circuit(compiled, gate.NAME_OF_THE_P256_KEY_TYPE, random.Random(gate.RANDOM_SEED + 72), {}, "P-256")
    else:
      raise SystemExit(f"unknown kind of builds {kind}")
  except AssertionError as problem:  # a failed requirement of a check is the gate doing its job; anything else (a compile error, a crash) is NOT a verdict of the gate and ends the worker with a traceback
    print(RESULT_LINE_PREFIX + json.dumps({"failed_check": gate.CHECK_INDEX_OF_THE_CHECK_THAT_IS_RUNNING_NOW, "error_type": type(problem).__name__, "message": str(problem)[:1500],
                                          "seconds_of_the_build": round(seconds_of_the_build, 1), "seconds_in_total": round(time.monotonic() - started, 1)}), flush=True)
    return
  print(RESULT_LINE_PREFIX + json.dumps({"failed_check": None, "seconds_of_the_build": round(seconds_of_the_build, 1), "seconds_in_total": round(time.monotonic() - started, 1)}), flush=True)


def start_a_worker_process_for_one_mutant(name_of_the_mutation: str) -> subprocess.Popen:
  DIRECTORY_FOR_THE_MUTANT_BUILDS.mkdir(parents=True, exist_ok=True)
  log_file = open(DIRECTORY_FOR_THE_MUTANT_BUILDS / f"worker_log_of_{name_of_the_mutation}.txt", "w", encoding="utf-8")
  return subprocess.Popen([sys.executable, "-u", str(Path(__file__).resolve()), "--worker", name_of_the_mutation], stdout=log_file, stderr=subprocess.STDOUT, cwd=str(PROJECT_ROOT))


def read_the_result_of_a_finished_worker(name_of_the_mutation: str) -> Dict[str, Any]:
  log_text = (DIRECTORY_FOR_THE_MUTANT_BUILDS / f"worker_log_of_{name_of_the_mutation}.txt").read_text(encoding="utf-8")
  result_lines = [line for line in log_text.splitlines() if line.startswith(RESULT_LINE_PREFIX)]
  if len(result_lines) != 1:
    return {"outcome": "could_not_run", "log_tail": log_text[-1800:]}
  report = json.loads(result_lines[0][len(RESULT_LINE_PREFIX):])
  report["outcome"] = "all_checks_passed" if report["failed_check"] is None else "a_check_failed"
  return report


def take_the_hashes_of_the_files_that_this_run_tests() -> Dict[str, str]:
  """The evidence describes the project's files as they are when the run starts (the report tool compares them with the files later)."""
  snapshot_root = the_machinery_of_the_gate_mutation_checks.take_one_frozen_snapshot_of_the_project_for_this_run(GATE_FILE_NAME)
  try:
    return the_machinery_of_the_gate_mutation_checks.compute_the_sha256_of_every_file_of_the_frozen_snapshot_by_relative_path(snapshot_root)
  finally:
    shutil.rmtree(snapshot_root, ignore_errors=True)


def check_that_every_old_text_appears_exactly_once(mutations: List[LevelBCircuitMutation]) -> None:
  for mutation in mutations:
    text = (LEVEL_B_DIRECTORY / mutation.file_name_in_the_level_b_directory).read_text(encoding="utf-8")
    occurrences = text.count(mutation.exact_old_text_that_appears_once)
    if occurrences != 1:
      raise SystemExit(f"mutation {mutation.name}: the text to replace appears {occurrences} times in {mutation.file_name_in_the_level_b_directory}; it must appear exactly once")
    if mutation.exact_old_text_that_appears_once == mutation.new_text:
      raise SystemExit(f"mutation {mutation.name}: the new text equals the old text")


def decide_the_verdict_of_a_mutation(mutation: LevelBCircuitMutation, report: Dict[str, Any], problems: List[str]) -> str:
  if report["outcome"] == "a_check_failed" and report["failed_check"] in mutation.checks_in_which_the_gate_must_fail:
    if mutation.text_that_the_failure_message_must_contain and mutation.text_that_the_failure_message_must_contain not in report["message"]:
      problems.append(f"{mutation.name}: failed in check {report['failed_check']} as expected, but the failure message does not name the intended hybrid {mutation.text_that_the_failure_message_must_contain}: {report['message'][:300]}")
      return f"CAUGHT_BUT_BY_ANOTHER_HYBRID (expected {mutation.text_that_the_failure_message_must_contain})"
    return "CAUGHT"
  if report["outcome"] == "a_check_failed":
    problems.append(f"{mutation.name}: failed in check {report['failed_check']} but the expectation was {sorted(mutation.checks_in_which_the_gate_must_fail)}: {report['message'][:300]}")
    return f"CAUGHT_BUT_IN_AN_UNEXPECTED_CHECK ({report['failed_check']}; expected {sorted(mutation.checks_in_which_the_gate_must_fail)})"
  if report["outcome"] == "all_checks_passed":
    problems.append(f"{mutation.name}: SURVIVED -- every check that applies passed against the broken circuit")
    return "SURVIVED (the gate cannot see this defect)"
  problems.append(f"{mutation.name}: {report['outcome']}: {json.dumps(report)[:900]}")
  return f"NOT_CLEAN ({report['outcome']})"


def main() -> None:
  parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
  parser.add_argument("--only", nargs="*", default=None, help="names of the mutations to run (default: all)")
  parser.add_argument("--kinds", nargs="*", default=None, help="run only the mutations of these kinds of builds (source_scan stub_p256 stub_rsa_2048 stubs_of_both_key_types real_rsa_2048 real_p256)")
  parser.add_argument("--parallel", type=int, default=4, help="how many mutants are built and checked at the same time (real P-256 mutants always run one at a time)")
  parser.add_argument("--worker", default=None, help="internal: run one mutant (or the baseline of a kind) in this process")
  arguments = parser.parse_args()
  if arguments.worker is not None:
    run_one_mutant_in_this_process_and_print_the_result_line(arguments.worker)
    return
  names_of_all_mutations = [mutation.name for mutation in MUTATIONS_OF_THE_LEVEL_B_CIRCUITS]
  if len(names_of_all_mutations) != len(set(names_of_all_mutations)):
    raise SystemExit("two mutations have the same name")
  if arguments.only is not None and set(arguments.only) - set(names_of_all_mutations):
    raise SystemExit("unknown mutation name(s) in --only: " + ", ".join(sorted(set(arguments.only) - set(names_of_all_mutations))))
  selected = [mutation for mutation in MUTATIONS_OF_THE_LEVEL_B_CIRCUITS
              if (arguments.only is None or mutation.name in arguments.only) and (arguments.kinds is None or mutation.kind_of_the_builds_that_are_tested in arguments.kinds)]
  if not selected:
    raise SystemExit("no mutation matches --only and --kinds")
  check_that_every_old_text_appears_exactly_once(selected)
  is_a_complete_run = len(selected) == len(MUTATIONS_OF_THE_LEVEL_B_CIRCUITS)
  hashes_of_the_files_that_this_run_tests = take_the_hashes_of_the_files_that_this_run_tests() if is_a_complete_run else {}
  evidence: Dict[str, Any] = {"written_by": "mutation_checks_of_the_level_b_circuits_for_gate_c6_2", "gate": GATE_FILE_NAME, "baselines": {}, "mutations": []}
  problems: List[str] = []

  kinds_to_test = sorted({mutation.kind_of_the_builds_that_are_tested for mutation in selected})
  jobs_waiting: List[str] = [PREFIX_OF_THE_NAME_OF_AN_UNCHANGED_COPY + kind for kind in kinds_to_test] + [mutation.name for mutation in selected]
  kind_of_each_job = {PREFIX_OF_THE_NAME_OF_AN_UNCHANGED_COPY + kind: kind for kind in kinds_to_test}
  kind_of_each_job.update({mutation.name: mutation.kind_of_the_builds_that_are_tested for mutation in selected})
  running: Dict[str, subprocess.Popen] = {}
  started_at: Dict[str, float] = {}
  finished_reports: Dict[str, Dict[str, Any]] = {}
  kinds_whose_baseline_has_passed: Set[str] = set()
  kinds_whose_baseline_has_failed: Set[str] = set()
  print(f"{len(selected)} planted defects over {len(kinds_to_test)} kinds of builds ({', '.join(kinds_to_test)}); the unchanged copy of each kind must pass first", flush=True)
  while jobs_waiting or running:
    for name in list(jobs_waiting):
      if len(running) >= arguments.parallel:
        break
      kind = kind_of_each_job[name]
      is_a_baseline = name.startswith(PREFIX_OF_THE_NAME_OF_AN_UNCHANGED_COPY)
      if not is_a_baseline and kind in kinds_whose_baseline_has_failed:
        jobs_waiting.remove(name)
        finished_reports[name] = {"outcome": "not_run_because_the_baseline_of_its_kind_failed"}
        continue
      if not is_a_baseline and kind not in kinds_whose_baseline_has_passed:
        continue
      if kind == KIND_OF_THE_BUILDS_THAT_MAY_RUN_ONLY_ONE_AT_A_TIME and any(kind_of_each_job[other] == kind for other in running):
        continue
      jobs_waiting.remove(name)
      running[name] = start_a_worker_process_for_one_mutant(name)
      started_at[name] = time.monotonic()
      print(f"  started {name}", flush=True)
    for name in list(running):
      process = running[name]
      if process.poll() is not None:
        finished_reports[name] = read_the_result_of_a_finished_worker(name)
        del running[name]
      elif time.monotonic() - started_at[name] > SECONDS_AFTER_WHICH_ONE_MUTANT_RUN_IS_CALLED_HUNG_BY_KIND[kind_of_each_job[name]]:
        process.kill()
        finished_reports[name] = {"outcome": "hung"}
        del running[name]
      else:
        continue
      if name.startswith(PREFIX_OF_THE_NAME_OF_AN_UNCHANGED_COPY):
        kind = kind_of_each_job[name]
        report = finished_reports[name]
        evidence["baselines"][kind] = report
        if report["outcome"] == "all_checks_passed":
          kinds_whose_baseline_has_passed.add(kind)
          print(f"  baseline of {kind}: passed ({report['seconds_in_total']} s)", flush=True)
        else:
          kinds_whose_baseline_has_failed.add(kind)
          problems.append(f"the unchanged copy of {kind} does not pass: a failure of a mutant would prove nothing; {json.dumps(report)[:900]}")
          print(f"  baseline of {kind}: DID NOT PASS: {json.dumps(report)[:600]}", flush=True)
      else:
        print(f"  finished {name}", flush=True)
    if running or jobs_waiting:
      time.sleep(2.0)

  for mutation in selected:
    report = finished_reports[mutation.name]
    verdict = "NOT_RUN (the baseline of its kind did not pass)" if report["outcome"] == "not_run_because_the_baseline_of_its_kind_failed" else decide_the_verdict_of_a_mutation(mutation, report, problems)
    print(f"  {mutation.name}: {verdict}", flush=True)
    if report["outcome"] == "a_check_failed":
      print(f"      stands for: {mutation.what_real_defect_it_stands_for}", flush=True)
      print(f"      first failure: check {report['failed_check']}: {report['error_type']}: {report['message'][:300]}", flush=True)
    evidence["mutations"].append({"name": mutation.name, "stands_for": mutation.what_real_defect_it_stands_for, "kind_of_the_builds": mutation.kind_of_the_builds_that_are_tested,
                                  "expected_failing_checks": sorted(mutation.checks_in_which_the_gate_must_fail), "hybrid_that_must_be_named": mutation.text_that_the_failure_message_must_contain,
                                  "verdict": verdict, "report": report})
  if problems:
    print("PROBLEMS:", flush=True)
    for problem in problems:
      print("  - " + problem, flush=True)
    raise SystemExit(1)
  if is_a_complete_run:
    evidence["frozen_snapshot_sha256_by_relative_path"] = hashes_of_the_files_that_this_run_tests
    artifact_path = toolchain.write_evidence_json("phase_c6_2_gate_mutation_checks", evidence)
    print(f"all {len(selected)} planted circuit defects were caught as expected; wrote {artifact_path}")
  else:
    print(f"the {len(selected)} selected planted circuit defects were caught as expected (partial run: no evidence file written)")


if __name__ == "__main__":
  main()
