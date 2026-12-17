"""Phase 6 gate C6.2 LEVEL B (THE HARDWARE KEY; EXPERIMENTAL): THE CIRCUITS -- the compiled Level B circuits compute exactly the relation of draft Appendix B ("The hardware key (Level B),
for any recipe built on a secret") and DECISIONS F55, for REAL RSA-2048 and P-256 signatures, and every line of the relation has a failing (tampered) case.

RUN PRECONDITIONS: `npm ci` done; project virtualenv python (.venv312/bin/python) with `cryptography`; the vendored third-party sources in circuits/third_party. No parameters are needed
(this gate compiles the circuits itself and only calculates witnesses), no network. The real P-256 circuit has 1,980,454 constraints: its compile takes about 4 minutes and 1.5 GB and each
of its witnesses about 3 minutes and 0.7 GB (the witness runs are done in parallel processes); the whole gate takes about 17 minutes (measured 1018.5 s on the shared machine, 2026-12-16).

The relation is written IN THIS FILE, line by line, from the draft and the specification files (never taken from the library it serves): it reads the label TEXTS from
spec/hash_domain_separation_labels.json, makes the key hashes of both key types, the leaf, the nickname and the Merkle path itself, and uses only the hash and curve primitives that gates
C1.2, M1.2 and P-1.3 already tied to circomlibjs. The signatures come from the `cryptography` package (OpenSSL), and the verdict on every signature that is given to a circuit is ALSO
taken from that package, from the key and the digest that the circuit is given, so a case cannot be called a refusal case unless it really is one.
The library's own functions are compared with this file's relation afterwards (check 6), never the other way round.

Checks (all GATED):
  1. the sources: the vendored third-party sources (circom-ecdsa-p256, GPL-3.0; zk-email-verify, MIT) equal their manifest (and the upstream checkouts, when present) and carry their licence
     texts; THE STUB GUARD: every instantiation of a Level B main template in any .circom file of this repository gives the signature check flag the literal 1 (a build with 0 accepts ANY
     signature and exists only for the test builds of this gate, which live in build/), the two real main files and the two build list entries are exactly the Level B ones, the recipe
     definitions of the specification name the same circuits, nine public signals in the same order and depth 20; the prototype measurements and this file's numbers agree.
  2. the RSA-2048 circuit: it compiles at O2 with the constraint count of its prototype (194,072), 7 public inputs, 2 outputs (9 public signals: list_root, nickname, scope and six digest
     limbs), 75 private inputs; its witness for a REAL RSA-2048 signature equals this file's model (six honest cases of two real keys, among them the digests 0 and 2^256 - 1 and the
     smallest and largest secret, scope and list); refused (no witness), each with its honest twin accepted: a signature over another digest, a signature with one bit changed (bit 0, bit 1000,
     bit 2047), an RSASSA-PSS signature, a signature not reduced modulo the modulus, the signatures 0 and 1, a digest of 257 bits, a digest limb of 2^43, the signature of ANOTHER key under
     the key of the entry; a valid signature by ANOTHER key gives ANOTHER list_root (the leaf pins the key); DOCUMENTED NON-REFUSAL: a valid signature of a 1024-bit key whose leaf is on
     the list is accepted (the size of the key is enforced by the publisher, gate C6.4). For every case the circuit accepts exactly when the `cryptography` package says that the signature
     is valid under the key and the digest that the circuit is given, and so does the library's own signature check.
  3. the wrapper (everything except the signature check) is built from the SAME source with the signature check flag 0 ("stub", compiles in seconds, for both key types): its nine public
     signals equal the model on 60 seeded valid cases each (the smallest and largest secret, scope, key limbs, digest limbs and list among them); every relation line is tampered (the secret,
     the scope, a sibling, an index bit, EVERY ONE of the 12 limbs of a P-256 key and of the 17 limbs of an RSA modulus, swapped coordinates, each digest limb) and the circuit equals the
     model on the tampered input and differs from the honest claim in exactly the signals that the line feeds; refusals of the wrapper itself (a secret that is not canonical, a path bit that is
     not a bit, a digest limb of 2^43 for RSA), each with its honest twin; LABEL CONFUSION (a list that holds plain R1 entries, a list whose leaves hold a key hash of 0) never gives the
     list's root; the stub accepts a changed signature (this is what a stub is, and why it never gets parameters).
  4. the constraint system of each stub: with exact arithmetic over honest witnesses (tools/r1cs_wire_probe.py) every wire is pinned to one value except the inputs that the stub leaves
     unconstrained by design, each listed with the KIND that was measured (P-256: the digest limbs, r limbs and s limbs are in no constraint, because their only use is the signature check;
     RSA: the signature limbs are in no constraint, and each digest limb is two-valued because the optimiser folded the booleanity of its 43 bits into one constraint; the 43-bit limit
     itself is tested by the refusal cases of check 3): an output that is assigned with `<--` and no constraint, an unconstrained key hash or leaf, a free wire would pass every
     witness-level check and fail here. The negative controls of check 6 prove that the list is checked (one label too few, one too many, the wrong kind). CROSS-CHECK: the inputs that the
     scan of check 7 (part 3 below: by name, through the symbol file and the constraints) finds unused in each stub must be exactly the inputs that the probe reports as in no constraint (two
     independent readings of one compiled circuit; measured: P-256 stub 12 inputs removed by the optimiser and 6 more that no constraint mentions, RSA stub 17 removed).
  5. the P-256 circuit: it compiles at O2 with the constraint count of its prototype (1,980,454), 7 public inputs, 2 outputs, 65 private inputs; its witness for REAL software signatures
     equals the model (the signature, the same signature with the HIGH form of s = n - s that platform keys also make, a digest above the group order); refused: a signature over another
     digest, s = 0, r = 0, the signature of ANOTHER key under the key of the entry ("two valid but mismatched keys"); a valid signature by ANOTHER key gives ANOTHER list_root; the
     verdicts of the `cryptography` package, of the library's pure Python check and of the circuit agree for every case.
  6. the oracle is itself checked: this file's key hashes, leaf and digest limbs equal the library's functions on seeded samples; planted damage to this file's model (the limb width 42
     instead of 43, swapped coordinates, the label of the other key type, big-endian modulus limbs, the digest limbs in reverse order, the plain entry as the leaf) is found by the same
     comparison against a real circuit outcome; the structural check refuses an allow-list with one label too many, one too few and one with the wrong kind; the stub guard finds a main file
     with the flag 0, a main component outside the real main files and a key-specific template with another flag; the scanner for linked signals (check 7 part 2) is run on symbol
     files written from its own table with planted damage (a signal of EVERY family given a wire of its own: reported once and for its family only; a signal missing; a signal that is not in the
     table, removed or with a wire; the named exceptions accepted; a deeper name ignored; an honest file gives nothing) and the scan for inputs that no constraint uses (check 7 part 3) is run on
     a tiny hand-made constraint system and symbol file (an absent name, an input removed by the optimiser, a wire that no constraint mentions, a wire seen in each of the A, B and C parts of a
     constraint, a truncated file): each planted damage must be reported with the exact count.
  7. the SPLICE TEST, for the real RSA-2048 and the real P-256 circuit: a link between the signature check and the rest (the hashed key, the public digest) that is written with `<--`
     instead of `<==` is invisible to every honest-witness oracle and to the single-wire probe of check 4. Three honest witnesses are calculated for one circuit (a key and its
     signature; ANOTHER key and its signature over the same digest; the same key and its signature over ANOTHER digest); every wire of the signature check (named in the symbol file) of
     the first is replaced by the value of the second, and snarkjs must say that the hybrid does NOT satisfy the constraint system, while the honest witnesses and an unchanged control
     hybrid (the same writer, the same checker) DO. RSA additionally splices the 258 digest bit wires (the bits that Num2Bits(43) makes of the public digest limbs and that Bits2Num(121)
     regroups into the message of the RSA check) together with the signature check. LIMITS of this part, measured: a hybrid cannot isolate ONE link.
     PART 2, the ALIAS SCAN: every linked signal family of the two wrappers (the key limbs, the digest limbs, the signature limbs, the recomposed values) must have wire -1 in the symbol file,
     which is what a `<==` link gives it (it is merged into the wire it is linked to); a `<--` leaves the receiving signal a wire of its own. It finds a defect in one single link, which the
     hybrids cannot (found when the P-256 x coordinate link was planted with `<--`: the hybrids did not see it). It is blind where the receiving signal is substituted away by another linear
     constraint anyway (the input of a Num2Bits), which part 3 covers.
     PART 3, EVERY INPUT IS USED: each of the 72 (P-256) or 82 (RSA) inputs of the real main template, by NAME through the symbol file and the constraints, must have a wire that some constraint
     mentions: an unused private input is removed from the numbering by the optimiser (wire -1), an unused public input keeps a wire that no constraint mentions. Found when the link of the
     fifth RSA digest limb was planted with `<--`: the outer public input was then read by nothing, and neither the hybrids nor the alias scan could see it.
     The three parts are in one check and ONE failure message names all that failed (separated by ` || `).

The circuit mutation meta-test is tools/mutation_checks_of_the_level_b_circuits_for_gate_c6_2.py: it plants defects in private copies of the Level B circuit sources, compiles them, and
requires checks 2, 3, 4, 5 or 7 of this very file to fail.

Usage:  .venv312/bin/python -u gates/gate_c6_2_....py [--only 1 3 4 6] [--keep-the-builds]
        (--only runs the named checks and writes no evidence; --keep-the-builds keeps build/scratch_gate_c6_2/ after a successful run)
Artifact: evidence/phase_c6_2_level_b_circuits_relation_oracle.json
Approximate runtime: 17 minutes (measured 1018.5 s on the shared machine with other jobs running, 2026-12-16).
"""
from __future__ import annotations

import concurrent.futures
import hashlib
import json
import random
import re
import shutil
import struct
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, NamedTuple, Optional, Sequence, Set, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "python"))
sys.path.insert(0, str(PROJECT_ROOT / "tools"))
import dev_toolchain as toolchain  # noqa: E402
import vendor_the_third_party_circuits_for_level_b as vendoring  # noqa: E402
from cryptography.hazmat.primitives import hashes  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed, decode_dss_signature, encode_dss_signature  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core import hardware_key_arithmetic_for_level_b as library_level_b  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.baby_jubjub_embedded_curve_arithmetic import derive_public_key_point_from_canonical_secret_scalar  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.bn254_field_and_baby_jubjub_constants import BABY_JUBJUB_PRIME_SUBGROUP_ORDER_L, BN254_SCALAR_FIELD_PRIME  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.hash_uses_with_domain_separation_labels import compute_merkle_tree_node_from_children  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.poseidon_hash_over_bn254_scalar_field import poseidon_hash_of_field_elements  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.recipe_definitions_and_circuit_parameter_files import get_recipe_definition  # noqa: E402

NUMBER_OF_CHECKS = 7
RANDOM_SEED = 20261217
P = BN254_SCALAR_FIELD_PRIME
L = BABY_JUBJUB_PRIME_SUBGROUP_ORDER_L
TREE_DEPTH = 20
NAME_OF_THE_P256_KEY_TYPE = "p256"
NAME_OF_THE_RSA_KEY_TYPE = "rsa_2048"
SIGNAL_NAMES = ["list_root", "nickname", "scope"] + [f"challenge_digest_limb_{limb}" for limb in range(6)]
BITS_PER_DIGEST_LIMB = 43
NUMBER_OF_DIGEST_LIMBS = 6
BITS_PER_P256_LIMB = 43
NUMBER_OF_P256_LIMBS_PER_COORDINATE = 6
BITS_PER_RSA_LIMB = 121
NUMBER_OF_RSA_LIMBS = 17
# FIPS 186-4 D.1.2.3 (typed here from the standard; gate C6.1 compares the specification file with it)
THE_ORDER_OF_THE_P256_GROUP = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
CONSTRAINT_COUNT_OF_THE_RSA_PROTOTYPE_AND_OF_THE_REAL_CIRCUIT = 194072
CONSTRAINT_COUNT_OF_THE_P256_PROTOTYPE_AND_OF_THE_REAL_CIRCUIT = 1980454
NUMBER_OF_PRIVATE_INPUTS_OF_THE_RSA_CIRCUIT = 1 + NUMBER_OF_RSA_LIMBS + NUMBER_OF_RSA_LIMBS + 2 * TREE_DEPTH
NUMBER_OF_PRIVATE_INPUTS_OF_THE_P256_CIRCUIT = 1 + 2 * NUMBER_OF_P256_LIMBS_PER_COORDINATE + 2 * NUMBER_OF_DIGEST_LIMBS + 2 * TREE_DEPTH
WITNESS_TOOL = PROJECT_ROOT / "tools" / "node_witness_batch_for_circuit_gates.mjs"
DIRECTORY_FOR_THE_GATES_OWN_BUILDS = toolchain.BUILD_DIRECTORY / "scratch_gate_c6_2"
LEVEL_B_LIBRARY_DIRECTORY = PROJECT_ROOT / "circuits" / "level_b"
RECIPE_CIRCUIT_DIRECTORY = PROJECT_ROOT / "recipes" / "r1-level-b-hardware-key-for-the-scoped-nickname" / "circuit"
NAME_OF_THE_REAL_P256_CIRCUIT = "r1_level_b_p256_hardware_key_scoped_nickname_tree_depth_20"
NAME_OF_THE_REAL_RSA_CIRCUIT = "r1_level_b_rsa_2048_hardware_key_scoped_nickname_tree_depth_20"
NAMES_OF_THE_TWO_LEVEL_B_RECIPES = {
  NAME_OF_THE_P256_KEY_TYPE: "scoped-nickname-with-p256-hardware-key-presentation", NAME_OF_THE_RSA_KEY_TYPE: "scoped-nickname-with-rsa-2048-hardware-key-presentation"}
NAMES_OF_THE_MAIN_TEMPLATES_OF_THE_TWO_KEY_TYPES = {NAME_OF_THE_P256_KEY_TYPE: "AirsLevelBP256ScopedNickname", NAME_OF_THE_RSA_KEY_TYPE: "AirsLevelBRsa2048ScopedNickname"}
PRAGMA_LINE_OF_THE_MAIN_FILE_OF_A_KEY_TYPE = {NAME_OF_THE_P256_KEY_TYPE: "pragma circom 2.1.5;", NAME_OF_THE_RSA_KEY_TYPE: "pragma circom 2.1.6;"}
NAMES_OF_THE_PLANTED_DAMAGES_TO_THE_MODEL = (
  "p256_limbs_are_42_bits_wide", "p256_coordinates_are_swapped", "p256_key_hash_has_the_label_of_the_rsa_key", "rsa_limbs_are_big_endian",
  "rsa_key_hash_has_the_label_of_the_p256_key", "digest_limbs_in_reverse_order", "the_leaf_is_the_plain_entry")

CHECK_INDEX_OF_THE_CHECK_THAT_IS_RUNNING_NOW = 0  # read by tools/mutation_checks_of_the_level_b_circuits_for_gate_c6_2.py to learn in which check a planted defect was caught
THE_COMPILED_BUILDS_BY_NAME: Dict[str, Any] = {}  # name -> compile record (dict) or a Future that will hold it; see get_the_compiled_build


def require_that(condition: Any, description_of_what_must_hold: str, details: str = "") -> None:
  if not condition:
    raise AssertionError(f"{description_of_what_must_hold}" + (f": {details}" if details else ""))


def print_check_banner(check_index: int, check_count: int, description: str) -> None:
  global CHECK_INDEX_OF_THE_CHECK_THAT_IS_RUNNING_NOW
  CHECK_INDEX_OF_THE_CHECK_THAT_IS_RUNNING_NOW = check_index
  print(f"[{check_index}/{check_count}] {description} ...", flush=True)


# ------------------------------------------------------------------------------------------------------------------------------------ the relation, written out here

LABEL_NUMBER_BY_NAME = {
  entry["name"]: int.from_bytes(entry["label_text"].encode("ascii"), "big")
  for entry in json.loads((PROJECT_ROOT / "spec" / "hash_domain_separation_labels.json").read_text(encoding="utf-8"))["labels"]}
SIGNED_MESSAGE_PREFIX_TEXT_OF_LEVEL_B = json.loads((PROJECT_ROOT / "spec" / "protocol_conventions.json").read_text(encoding="utf-8"))["level_b"]["signed_message_prefix_text"]


def hash_with_label(label_name: str, *field_elements: int) -> int:
  return poseidon_hash_of_field_elements([LABEL_NUMBER_BY_NAME[label_name], *field_elements])


def split_into_little_endian_limbs(value: int, bits_per_limb: int, number_of_limbs: int) -> List[int]:
  if not 0 <= value < (1 << (bits_per_limb * number_of_limbs)):
    raise ValueError(f"the value does not fit into {number_of_limbs} limbs of {bits_per_limb} bits")
  mask_of_one_limb = (1 << bits_per_limb) - 1
  return [(value >> (bits_per_limb * position)) & mask_of_one_limb for position in range(number_of_limbs)]


def join_little_endian_limbs(limbs: Sequence[int], bits_per_limb: int) -> int:
  return sum(int(limb) << (bits_per_limb * position) for position, limb in enumerate(limbs))


def compute_the_roots_of_the_empty_subtrees() -> List[int]:
  roots = [0]
  for _ in range(TREE_DEPTH):
    roots.append(compute_merkle_tree_node_from_children(roots[-1], roots[-1]))
  return roots


EMPTY_SUBTREE_ROOTS = compute_the_roots_of_the_empty_subtrees()


def build_path_and_root_by_hand(leaves: Sequence[int], leaf_index: int) -> Tuple[List[int], List[int], int]:
  """Written independently of the library's tree class: level by level, an absent right neighbour is the root of an empty subtree of that height."""
  level = list(leaves)
  siblings: List[int] = []
  bits: List[int] = []
  position = leaf_index
  for height in range(TREE_DEPTH):
    sibling_position = position ^ 1
    siblings.append(level[sibling_position] if sibling_position < len(level) else EMPTY_SUBTREE_ROOTS[height])
    bits.append(position & 1)
    next_level = []
    for left in range(0, len(level), 2):
      right = level[left + 1] if left + 1 < len(level) else EMPTY_SUBTREE_ROOTS[height]
      next_level.append(compute_merkle_tree_node_from_children(level[left], right))
    level = next_level
    position >>= 1
  return siblings, bits, level[0]


def fold_path_to_root(leaf: int, siblings: Sequence[int], bits: Sequence[int]) -> int:
  current = leaf
  for sibling, bit in zip(siblings, bits):
    current = compute_merkle_tree_node_from_children(sibling, current) if bit == 1 else compute_merkle_tree_node_from_children(current, sibling)
  return current


def model_the_entry_of_a_secret(secret: int) -> int:
  """entry = H(label list_entry, Ax, Ay) with (Ax, Ay) = secret * Base8: the entry that recipe R1 puts on a list."""
  public_key_x, public_key_y = derive_public_key_point_from_canonical_secret_scalar(secret)
  return hash_with_label("list_entry", public_key_x, public_key_y)


def model_the_key_hash(key_type_name: str, key_limbs: Any, planted_damage: Optional[str] = None) -> int:
  """P-256: H(label hardware_key, the 6 limbs of x, the 6 limbs of y) (43 bits each, lowest first). RSA: H(label hardware_key_rsa, H(label hardware_key_rsa, limbs 0 to 14), limb 15, limb 16)
  (121 bits each, lowest first). `planted_damage` exists only for the negative controls of check 6."""
  if key_type_name == NAME_OF_THE_P256_KEY_TYPE:
    x_limbs, y_limbs = list(key_limbs[0]), list(key_limbs[1])
    if planted_damage == "p256_coordinates_are_swapped":
      x_limbs, y_limbs = y_limbs, x_limbs
    if planted_damage == "p256_limbs_are_42_bits_wide":
      x_limbs = [limb & ((1 << 42) - 1) for limb in x_limbs]
      y_limbs = [limb & ((1 << 42) - 1) for limb in y_limbs]
    label_name = "hardware_key_rsa" if planted_damage == "p256_key_hash_has_the_label_of_the_rsa_key" else "hardware_key"
    return hash_with_label(label_name, *x_limbs, *y_limbs)
  limbs = list(key_limbs)
  if planted_damage == "rsa_limbs_are_big_endian":
    limbs.reverse()
  label_name = "hardware_key" if planted_damage == "rsa_key_hash_has_the_label_of_the_p256_key" else "hardware_key_rsa"
  inner_hash_of_the_first_fifteen_limbs = hash_with_label(label_name, *limbs[:15])
  return hash_with_label(label_name, inner_hash_of_the_first_fifteen_limbs, limbs[15], limbs[16])


def model_the_leaf_of_a_case(key_type_name: str, case: Dict[str, Any], planted_damage: Optional[str] = None) -> int:
  entry = model_the_entry_of_a_secret(case["secret"])
  if planted_damage == "the_leaf_is_the_plain_entry":
    return entry
  return hash_with_label("hardware_entry", entry, model_the_key_hash(key_type_name, case["key_limbs"], planted_damage))


def model_the_public_signals(key_type_name: str, case: Dict[str, Any], planted_damage: Optional[str] = None) -> List[int]:
  """The nine public signals in the circuit's order: list_root, nickname, scope, six digest limbs."""
  root = fold_path_to_root(model_the_leaf_of_a_case(key_type_name, case, planted_damage), case["siblings"], case["bits"])
  nickname = hash_with_label("scoped_nickname", case["scope"], case["secret"])
  digest_limbs = list(case["digest_limbs"])
  if planted_damage == "digest_limbs_in_reverse_order":
    digest_limbs.reverse()
  return [root, nickname, case["scope"]] + digest_limbs


def digest_octets_of_a_challenge_number(challenge_number: int) -> bytes:
  return hashlib.sha256(SIGNED_MESSAGE_PREFIX_TEXT_OF_LEVEL_B.encode("ascii") + b"\x00" + challenge_number.to_bytes(32, "big")).digest()


def split_a_digest_into_the_six_limbs(digest_octets: bytes) -> List[int]:
  return split_into_little_endian_limbs(int.from_bytes(digest_octets, "big"), BITS_PER_DIGEST_LIMB, NUMBER_OF_DIGEST_LIMBS)


# ------------------------------------------------------------------------------------------------------------------------------------ the cases

def copy_of_a_case(case: Dict[str, Any], **changes: Any) -> Dict[str, Any]:
  copy = dict(case)
  for member_name in ("siblings", "bits", "digest_limbs"):
    copy[member_name] = list(case[member_name])
  copy["key_limbs"] = json.loads(json.dumps(case["key_limbs"]))
  copy.update(changes)
  return copy


def make_a_case(random_source: random.Random, key_type_name: str, secret: int, scope: int, digest_octets: Optional[bytes], digest_limbs: Optional[List[int]], key_limbs: Any,
                signature_integers: Any, list_size: int, position: int) -> Dict[str, Any]:
  """A case: the leaf made from the secret and the key limbs is put at `position` of a list of `list_size` leaves (the others random), the path is built by hand."""
  case: Dict[str, Any] = {"key_type_name": key_type_name, "secret": secret, "scope": scope, "digest_octets": digest_octets,
                          "digest_limbs": digest_limbs if digest_limbs is not None else split_a_digest_into_the_six_limbs(digest_octets),  # type: ignore[arg-type]
                          "key_limbs": json.loads(json.dumps(key_limbs)), "signature_integers": signature_integers, "siblings": [], "bits": []}
  leaves = [random_source.randrange(1, P) for _ in range(list_size)]
  leaves[position] = model_the_leaf_of_a_case(key_type_name, case)
  siblings, bits, root = build_path_and_root_by_hand(leaves, position)
  case.update(siblings=siblings, bits=bits, root=root, leaves=leaves, position=position)
  return case


def circuit_input_of_a_case(case: Dict[str, Any]) -> Dict[str, Any]:
  circuit_input: Dict[str, Any] = {
    "scope": str(case["scope"]), "challenge_digest_limbs": [str(limb) for limb in case["digest_limbs"]], "secret": str(case["secret"]),
    "sibling_hashes": [str(value) for value in case["siblings"]], "leaf_index_bits": [str(value) for value in case["bits"]]}
  if case["key_type_name"] == NAME_OF_THE_P256_KEY_TYPE:
    signature_r, signature_s = case["signature_integers"]
    circuit_input["hardware_public_key_limbs"] = [[str(limb) for limb in case["key_limbs"][0]], [str(limb) for limb in case["key_limbs"][1]]]
    circuit_input["signature_r_limbs"] = [str(limb) for limb in split_into_little_endian_limbs(signature_r, BITS_PER_P256_LIMB, NUMBER_OF_P256_LIMBS_PER_COORDINATE)]
    circuit_input["signature_s_limbs"] = [str(limb) for limb in split_into_little_endian_limbs(signature_s, BITS_PER_P256_LIMB, NUMBER_OF_P256_LIMBS_PER_COORDINATE)]
  else:
    circuit_input["hardware_public_key_modulus_limbs"] = [str(limb) for limb in case["key_limbs"]]
    circuit_input["signature_limbs"] = [str(limb) for limb in split_into_little_endian_limbs(case["signature_integers"], BITS_PER_RSA_LIMB, NUMBER_OF_RSA_LIMBS)]
  return circuit_input


def require_signals_equal(description: str, circuit_outcome: Dict[str, Any], expected_signals: Sequence[int]) -> None:
  if circuit_outcome["ok"] is not True:
    raise AssertionError(f"{description}: the circuit refused an input that the relation accepts: {circuit_outcome}")
  if [int(value) for value in circuit_outcome["public_signals"]] != [int(value) for value in expected_signals]:
    raise AssertionError(f"{description}: circuit signals {circuit_outcome['public_signals']} differ from the relation {list(expected_signals)}")


def make_a_stub_case(random_source: random.Random, key_type_name: str, case_index: int) -> Dict[str, Any]:
  """Cases for a stub build: the key limbs and the signature are arbitrary numbers of the right widths (the stub checks no signature). The first two cases are the extremes."""
  if key_type_name == NAME_OF_THE_P256_KEY_TYPE:
    maximum_limb, key_shape = (1 << BITS_PER_P256_LIMB) - 1, (2, NUMBER_OF_P256_LIMBS_PER_COORDINATE)
  else:
    maximum_limb, key_shape = (1 << BITS_PER_RSA_LIMB) - 1, (1, NUMBER_OF_RSA_LIMBS)

  def make_key_limbs(limb_chooser: Any) -> Any:
    rows = [[limb_chooser() for _ in range(key_shape[1])] for _ in range(key_shape[0])]
    return rows if key_type_name == NAME_OF_THE_P256_KEY_TYPE else rows[0]

  if case_index == 0:
    secret, scope, key_limbs, digest_limbs, list_size, position = 1, 0, make_key_limbs(lambda: 0), [0] * NUMBER_OF_DIGEST_LIMBS, 1, 0
  elif case_index == 1:
    secret, scope, key_limbs, digest_limbs, list_size, position = (
      L - 1, P - 1, make_key_limbs(lambda: maximum_limb), [(1 << BITS_PER_DIGEST_LIMB) - 1] * NUMBER_OF_DIGEST_LIMBS, 12, 11)
  else:
    list_size = random_source.randint(1, 12)
    secret, scope, key_limbs, position = random_source.randrange(1, L), random_source.randrange(P), make_key_limbs(lambda: random_source.getrandbits(maximum_limb.bit_length())), \
      random_source.randrange(list_size)
    digest_limbs = [random_source.getrandbits(BITS_PER_DIGEST_LIMB) for _ in range(NUMBER_OF_DIGEST_LIMBS)]
  if key_type_name == NAME_OF_THE_P256_KEY_TYPE:
    signature_integers: Any = (random_source.getrandbits(256), random_source.getrandbits(256))
  else:
    signature_integers = random_source.getrandbits(2048)
  return make_a_case(random_source, key_type_name, secret, scope, None, digest_limbs, key_limbs, signature_integers, list_size, position)


def tamper_a_stub_case(key_type_name: str, kind: str, case: Dict[str, Any], random_source: random.Random) -> Tuple[Dict[str, Any], List[int]]:
  """Returns (the tampered case, the indexes of the public signals that must differ from the honest claim). The claim is always the signals of the ORIGINAL case."""
  if kind == "wrong_secret":
    other_secret = random_source.randrange(1, L)
    while other_secret == case["secret"]:
      other_secret = random_source.randrange(1, L)
    return copy_of_a_case(case, secret=other_secret), [0, 1]
  if kind == "wrong_scope_used":
    return copy_of_a_case(case, scope=(case["scope"] + 1) % P), [1, 2]
  if kind == "wrong_sibling":
    siblings = list(case["siblings"])
    level = random_source.randrange(TREE_DEPTH)
    siblings[level] = (siblings[level] + 1) % P
    return copy_of_a_case(case, siblings=siblings), [0]
  if kind == "wrong_index_bit":
    bits = list(case["bits"])
    level = random_source.randrange(TREE_DEPTH)
    bits[level] = 1 - bits[level]
    return copy_of_a_case(case, bits=bits), [0]
  if kind == "the_coordinates_of_the_key_are_swapped":
    return copy_of_a_case(case, key_limbs=[case["key_limbs"][1], case["key_limbs"][0]]), [0]
  if kind.startswith("one_limb_of_the_key_changed:"):
    limb_number = int(kind.split(":")[1])
    key_limbs = json.loads(json.dumps(case["key_limbs"]))
    if key_type_name == NAME_OF_THE_P256_KEY_TYPE:
      key_limbs[limb_number // NUMBER_OF_P256_LIMBS_PER_COORDINATE][limb_number % NUMBER_OF_P256_LIMBS_PER_COORDINATE] ^= 1
    else:
      key_limbs[limb_number] ^= 1
    return copy_of_a_case(case, key_limbs=key_limbs), [0]
  if kind.startswith("one_digest_limb_changed:"):
    limb_number = int(kind.split(":")[1])
    digest_limbs = list(case["digest_limbs"])
    digest_limbs[limb_number] ^= 1
    return copy_of_a_case(case, digest_limbs=digest_limbs), [3 + limb_number]
  raise AssertionError(f"unknown tamper kind {kind}")


# ------------------------------------------------------------------------------------------------------------------------------------ the verdict on a signature, from the cryptography package

def the_cryptography_package_verdict_on_the_signature_of_a_case(case: Dict[str, Any]) -> bool:
  """True exactly when the signature of the case is valid under the key limbs and the digest that the circuit is given, as OpenSSL (through `cryptography`) sees it. A digest that is not
  a 32-octet number (a case with limbs that no SHA-256 output has) has no valid signature."""
  digest_octets = case["digest_octets"]
  if digest_octets is None:
    return False
  if case["key_type_name"] == NAME_OF_THE_P256_KEY_TYPE:
    signature_r, signature_s = case["signature_integers"]
    public_key = ec.EllipticCurvePublicNumbers(join_little_endian_limbs(case["key_limbs"][0], BITS_PER_P256_LIMB), join_little_endian_limbs(case["key_limbs"][1], BITS_PER_P256_LIMB),
                                               ec.SECP256R1()).public_key()
    try:
      public_key.verify(encode_dss_signature(signature_r, signature_s), digest_octets, ec.ECDSA(Prehashed(hashes.SHA256())))
    except Exception:  # InvalidSignature, or a value that cannot even be encoded: not a valid signature
      return False
    return True
  modulus = join_little_endian_limbs(case["key_limbs"], BITS_PER_RSA_LIMB)
  signature_integer = case["signature_integers"]
  public_key = rsa.RSAPublicNumbers(65537, modulus).public_key()
  try:
    # a signature is as many octets as the modulus (256 for 2048 bits, 128 for the 1024-bit key of the documented non-refusal); a larger number cannot be one
    signature_octets = signature_integer.to_bytes((modulus.bit_length() + 7) // 8, "big")
    public_key.verify(signature_octets, digest_octets, padding.PKCS1v15(), Prehashed(hashes.SHA256()))
  except Exception:  # OverflowError (too large) or InvalidSignature (including a value not below the modulus)
    return False
  return True


def the_library_verdict_on_the_signature_of_a_case(case: Dict[str, Any]) -> Optional[bool]:
  """The verdict of the library's own pure Python signature check (None when the library's check does not apply: no 32-octet digest, or a key that is not 2048 bits)."""
  if case["digest_octets"] is None:
    return None
  try:
    if case["key_type_name"] == NAME_OF_THE_P256_KEY_TYPE:
      signature_r, signature_s = case["signature_integers"]
      return bool(library_level_b.verify_a_p256_ecdsa_signature_over_a_digest(
        join_little_endian_limbs(case["key_limbs"][0], BITS_PER_P256_LIMB), join_little_endian_limbs(case["key_limbs"][1], BITS_PER_P256_LIMB), case["digest_octets"], signature_r, signature_s))
    modulus = join_little_endian_limbs(case["key_limbs"], BITS_PER_RSA_LIMB)
    if modulus.bit_length() != 2048:
      return None
    return bool(library_level_b.verify_an_rsassa_pkcs1_v1_5_sha256_signature_over_a_digest(modulus, case["digest_octets"], case["signature_integers"]))
  except (ValueError, OverflowError):
    return False  # the library refuses a value that is out of range: not a valid signature


# ------------------------------------------------------------------------------------------------------------------------------------ compiling and calculating witnesses

def compile_a_main_file_into_a_scratch_directory(main_file_path: Path, scratch_name: str, level_b_library_directory: Path = LEVEL_B_LIBRARY_DIRECTORY) -> Dict[str, Any]:
  output_directory = DIRECTORY_FOR_THE_GATES_OWN_BUILDS / scratch_name
  if output_directory.exists():
    shutil.rmtree(output_directory)
  return toolchain.compile_circuit_with_circom2(main_file_path, output_directory, f"c6_2_{scratch_name}"[:60], extra_circom_flags=["--O2", "-l", str(level_b_library_directory)])


def write_the_main_file_of_a_stub_build(directory: Path, key_type_name: str) -> Path:
  """The test-only main file: the same wrapper source as the real circuit, with the signature check flag 0. It is written into build/, never into the repository tree (check 1 guards this)."""
  directory.mkdir(parents=True, exist_ok=True)
  file_name = f"level_b_{key_type_name}_stub_without_the_signature_check_tree_depth_20.circom"
  wrapper_file_name = "airs_level_b_p256_scoped_nickname.circom" if key_type_name == NAME_OF_THE_P256_KEY_TYPE else "airs_level_b_rsa_2048_scoped_nickname.circom"
  main_file_path = directory / file_name
  main_file_path.write_text(
    f"{PRAGMA_LINE_OF_THE_MAIN_FILE_OF_A_KEY_TYPE[key_type_name]}\n"
    f"// TEST-ONLY build of gate C6.2: the signature check flag is 0, so this circuit accepts ANY signature. It must never get parameters.\n"
    f"include \"{wrapper_file_name}\";\n\n"
    f"component main {{public [scope, challenge_digest_limbs]}} = {NAMES_OF_THE_MAIN_TEMPLATES_OF_THE_TWO_KEY_TYPES[key_type_name]}({TREE_DEPTH}, 0);\n", encoding="utf-8")
  return main_file_path


def run_a_batch_of_witnesses(wasm_path: Path, circuit_inputs: List[Dict[str, Any]], label: str, return_all_wires: bool = False, heavy: bool = False) -> List[Dict[str, Any]]:
  request: Dict[str, Any] = {"wasm_path": str(wasm_path), "number_of_public_signals": len(SIGNAL_NAMES), "inputs": circuit_inputs}
  if return_all_wires:
    request["return_all_wires"] = True
  keyword_arguments: Dict[str, Any] = {"wall_clock_timeout_seconds": 1800.0, "maximum_resident_memory_megabytes": 8000, "node_heap_megabytes": 8000} if heavy else {}
  result = toolchain.run_node_script_under_guardrails(WITNESS_TOOL, [], label, standard_input_bytes=json.dumps(request).encode("utf-8"), **keyword_arguments)
  toolchain.raise_unless_guarded_run_succeeded(result, f"the witness calculator ({label})")
  return json.loads(result.read_captured_standard_output_text())["outcomes"]


def run_many_witnesses_in_parallel_processes(wasm_path: Path, named_circuit_inputs: List[Tuple[str, Dict[str, Any]]], label_prefix: str) -> Dict[str, Dict[str, Any]]:
  """One process per input (the witness of the P-256 circuit takes about 3 minutes of one processor and 0.7 GB)."""
  def run_one(named_input: Tuple[str, Dict[str, Any]]) -> Tuple[str, Dict[str, Any]]:
    name, circuit_input = named_input
    safe_name = re.sub(r"[^a-z0-9]+", "_", name.lower())[:30]
    return name, run_a_batch_of_witnesses(wasm_path, [circuit_input], f"{label_prefix}_{safe_name}", heavy=True)[0]
  with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, len(named_circuit_inputs))) as pool:
    return dict(pool.map(run_one, named_circuit_inputs))


def get_the_compiled_build(build_name: str) -> Dict[str, Any]:
  """The compile record of a build, made on first use (or waited for, when it was started in the background). Names: real_rsa, real_p256, stub_rsa_2048, stub_p256."""
  entry = THE_COMPILED_BUILDS_BY_NAME.get(build_name)
  if isinstance(entry, concurrent.futures.Future):
    entry = entry.result()
    THE_COMPILED_BUILDS_BY_NAME[build_name] = entry
  if entry is None:
    entry = compile_the_build_with_this_name(build_name)
    THE_COMPILED_BUILDS_BY_NAME[build_name] = entry
  return entry  # type: ignore[no-any-return]


def compile_the_build_with_this_name(build_name: str) -> Dict[str, Any]:
  if build_name == "real_rsa":
    return compile_a_main_file_into_a_scratch_directory(RECIPE_CIRCUIT_DIRECTORY / f"{NAME_OF_THE_REAL_RSA_CIRCUIT}.circom", "real_rsa")
  if build_name == "real_p256":
    return compile_a_main_file_into_a_scratch_directory(RECIPE_CIRCUIT_DIRECTORY / f"{NAME_OF_THE_REAL_P256_CIRCUIT}.circom", "real_p256")
  if build_name in ("stub_p256", "stub_rsa_2048"):
    key_type_name = NAME_OF_THE_P256_KEY_TYPE if build_name == "stub_p256" else NAME_OF_THE_RSA_KEY_TYPE
    main_file_path = write_the_main_file_of_a_stub_build(DIRECTORY_FOR_THE_GATES_OWN_BUILDS / f"sources_of_{build_name}", key_type_name)
    return compile_a_main_file_into_a_scratch_directory(main_file_path, build_name)
  raise AssertionError(f"unknown build name {build_name}")


def start_the_compile_of_the_real_p256_circuit_in_the_background(pool: concurrent.futures.ThreadPoolExecutor) -> None:
  THE_COMPILED_BUILDS_BY_NAME["real_p256"] = pool.submit(compile_the_build_with_this_name, "real_p256")


# ------------------------------------------------------------------------------------------------------------------------------------ check 1: the sources and the stub guard

PATTERN_OF_AN_INSTANTIATION_OF_A_LEVEL_B_MAIN_TEMPLATE = re.compile(r"(?<![A-Za-z0-9_])(AirsLevelB(?:P256|Rsa2048)ScopedNickname)\s*\(([^()]*)\)")
PATTERN_OF_AN_INSTANTIATION_OF_A_KEY_SPECIFIC_TEMPLATE = re.compile(r"(?<![A-Za-z0-9_])(AirsLevelB(?:P256|Rsa2048)HardwareKeyHashAndSignatureCheck)\s*\(([^()]*)\)")


def list_the_problems_with_the_signature_check_flags(circuit_texts_by_relative_path: Dict[str, str], relative_paths_of_the_real_main_files: Sequence[str]) -> List[str]:
  """THE STUB GUARD. A Level B circuit made with the flag 0 accepts any signature. Every instantiation of a main template (the `component main ...` line of a real main file, or any other
  line) must give the flag the literal 1, and a main template may be instantiated only by the real main files; the key-specific templates may only get the flag of their enclosing template."""
  problems: List[str] = []
  for relative_path, text in circuit_texts_by_relative_path.items():
    for line in text.splitlines():
      stripped_line = line.strip()
      if stripped_line.startswith("template ") or stripped_line.startswith("//"):
        continue
      for match in PATTERN_OF_AN_INSTANTIATION_OF_A_LEVEL_B_MAIN_TEMPLATE.finditer(line):
        arguments = [argument.strip() for argument in match.group(2).split(",")]
        if relative_path not in relative_paths_of_the_real_main_files:
          problems.append(f"{relative_path}: {match.group(1)} is instantiated outside the real main files: {stripped_line}")
        if len(arguments) != 2 or arguments[1] != "1":
          problems.append(f"{relative_path}: {match.group(1)} is not given the signature check flag 1: {stripped_line}")
      for match in PATTERN_OF_AN_INSTANTIATION_OF_A_KEY_SPECIFIC_TEMPLATE.finditer(line):
        arguments = [argument.strip() for argument in match.group(2).split(",")]
        if arguments != ["the_hardware_signature_check_is_included"]:
          problems.append(f"{relative_path}: {match.group(1)} is not given the flag of its enclosing template: {stripped_line}")
  return problems


PREFIXES_OF_THE_PATHS_OF_THE_LEVEL_B_CIRCUIT_SOURCES_OF_THIS_PROJECT = ("circuits/level_b/", "recipes/r1-level-b-hardware-key-for-the-scoped-nickname/")
PATTERN_OF_AN_ASSIGNMENT_THAT_ADDS_NO_CONSTRAINT = re.compile(r"<--|-->")
PATTERN_OF_A_BLOCK_COMMENT = re.compile(r"/\*.*?\*/", re.DOTALL)


def list_the_uses_of_an_assignment_without_a_constraint_in_the_level_b_circuit_sources(circuit_texts_by_relative_path: Dict[str, str]) -> List[str]:
  """In the Level B circuit sources of this project (the vendored third-party sources are not looked at: they use `<--` for hints and constrain the value on the next line) the operators `<--` and
  `-->` (give a signal a value and add NO constraint) are not used at all: every link between two components is `<==` (give the value and constrain it). The reason: a link written with `<--`
  gives exactly the same values as `<==` in every honest run, so no test that feeds honest inputs can see that the link binds nothing (the single-wire probe of check 4 cannot either); check 7
  shows the same on the compiled circuit, this check shows it on the source, before any compile. Comments are ignored (a `//` comment, a `/* */` comment); the line numbers stay right."""
  problems: List[str] = []
  for relative_path, text in circuit_texts_by_relative_path.items():
    if not relative_path.startswith(PREFIXES_OF_THE_PATHS_OF_THE_LEVEL_B_CIRCUIT_SOURCES_OF_THIS_PROJECT):
      continue
    text_without_block_comments = PATTERN_OF_A_BLOCK_COMMENT.sub(lambda match: "\n" * match.group(0).count("\n"), text)
    for line_number, line in enumerate(text_without_block_comments.splitlines(), start=1):
      code_of_the_line = line.split("//", 1)[0]
      if PATTERN_OF_AN_ASSIGNMENT_THAT_ADDS_NO_CONSTRAINT.search(code_of_the_line):
        problems.append(f"{relative_path}:{line_number}: an assignment that adds no constraint: {line.strip()}")
  return problems


def read_every_circuit_file_of_the_repository_that_is_not_third_party() -> Dict[str, str]:
  texts: Dict[str, str] = {}
  for top_directory_name in ("circuits", "recipes", "prototypes"):
    for path in sorted((PROJECT_ROOT / top_directory_name).rglob("*.circom")):
      relative_path = path.relative_to(PROJECT_ROOT).as_posix()
      if relative_path.startswith("circuits/third_party/"):
        continue
      texts[relative_path] = path.read_text(encoding="utf-8")
  return texts


def run_check_1_the_sources_and_the_stub_guard(evidence: Dict[str, Any]) -> None:
  print_check_banner(1, NUMBER_OF_CHECKS, "the vendored third-party sources equal their manifest; the stub guard; the specification and the build list name these circuits")
  problems = vendoring.list_the_problems_with_the_vendored_directory(True)
  require_that(not problems, "the vendored third-party circuit sources differ from their manifest", "; ".join(problems[:5]))
  manifest = json.loads(vendoring.MANIFEST_PATH.read_text(encoding="utf-8"))
  names_of_the_vendored_sources = sorted(source["vendored_directory_name"] for source in manifest["sources"])
  require_that(names_of_the_vendored_sources == ["circom-ecdsa-p256", "zk-email-verify"], "the vendored sources are not exactly circom-ecdsa-p256 and zk-email-verify", str(names_of_the_vendored_sources))
  for source in manifest["sources"]:
    require_that(re.fullmatch(r"[0-9a-f]{40}", str(source["upstream_commit"])) is not None, f"{source['vendored_directory_name']}: the upstream commit is not recorded as 40 hexadecimal digits")
    require_that(str(source["upstream_repository_url"]).startswith("https://github.com/"), f"{source['vendored_directory_name']}: the upstream repository is not recorded")
    licence_path = vendoring.VENDORED_DIRECTORY / source["vendored_directory_name"] / "LICENSE"
    require_that(licence_path.is_file() and licence_path.stat().st_size > 500, f"{source['vendored_directory_name']}: the licence text is missing or empty")
  upstream_checkouts_present = all((vendoring.UPSTREAM_CHECKOUTS_DIRECTORY / str(description["checkout_directory_name"])).is_dir() for description in vendoring.UPSTREAM_SOURCES)
  print(f"      the {sum(len(source['files_relative_to_the_upstream_checkout']) for source in manifest['sources'])} vendored files equal the manifest "
        f"({'and the upstream checkouts' if upstream_checkouts_present else 'the upstream checkouts are not present: compared with the manifest only'}); licence texts present")

  recipe_relative_paths_of_the_real_main_files = [
    f"recipes/r1-level-b-hardware-key-for-the-scoped-nickname/circuit/{NAME_OF_THE_REAL_P256_CIRCUIT}.circom",
    f"recipes/r1-level-b-hardware-key-for-the-scoped-nickname/circuit/{NAME_OF_THE_REAL_RSA_CIRCUIT}.circom"]
  circuit_texts = read_every_circuit_file_of_the_repository_that_is_not_third_party()
  for relative_path in recipe_relative_paths_of_the_real_main_files:
    require_that(relative_path in circuit_texts, f"the real main file {relative_path} does not exist")
  flag_problems = list_the_problems_with_the_signature_check_flags(circuit_texts, recipe_relative_paths_of_the_real_main_files)
  require_that(not flag_problems, "THE STUB GUARD: a Level B circuit is instantiated with a signature check flag other than 1 (it would accept any signature)", "; ".join(flag_problems[:4]))
  main_instantiations = {relative_path: PATTERN_OF_AN_INSTANTIATION_OF_A_LEVEL_B_MAIN_TEMPLATE.findall(text) for relative_path, text in circuit_texts.items()
                         if "component main" in text and PATTERN_OF_AN_INSTANTIATION_OF_A_LEVEL_B_MAIN_TEMPLATE.search(text)}
  require_that(sorted(main_instantiations) == sorted(recipe_relative_paths_of_the_real_main_files),
               "the files that make a Level B main component are not exactly the two real main files", json.dumps(sorted(main_instantiations)))
  for key_type_name, relative_path in ((NAME_OF_THE_P256_KEY_TYPE, recipe_relative_paths_of_the_real_main_files[0]), (NAME_OF_THE_RSA_KEY_TYPE, recipe_relative_paths_of_the_real_main_files[1])):
    require_that(f"= {NAMES_OF_THE_MAIN_TEMPLATES_OF_THE_TWO_KEY_TYPES[key_type_name]}({TREE_DEPTH}, 1);" in circuit_texts[relative_path],
                 f"{relative_path} does not make its main component with depth {TREE_DEPTH} and the signature check flag 1")
    require_that("{public [scope, challenge_digest_limbs]}" in circuit_texts[relative_path], f"{relative_path}: the public inputs are not exactly scope and challenge_digest_limbs")
  print("      the stub guard: every instantiation of a Level B main template in the repository gives the signature check flag 1; only the two real main files make a main component")
  assignment_problems = list_the_uses_of_an_assignment_without_a_constraint_in_the_level_b_circuit_sources(circuit_texts)
  require_that(not assignment_problems, "a Level B circuit source assigns a signal without adding a constraint (<-- or -->): no honest-input test can see what such a link leaves unbound", "; ".join(assignment_problems[:4]))
  print("      no Level B circuit source of this project uses <-- or --> (every link between two components is a constraint)")

  build_list = json.loads((PROJECT_ROOT / "circuits" / "circuit_build_list.json").read_text(encoding="utf-8"))
  level_b_entries = {entry["name"]: entry for entry in build_list["circuits"] if "level_b" in entry["name"]}
  require_that(sorted(level_b_entries) == sorted([NAME_OF_THE_REAL_P256_CIRCUIT, NAME_OF_THE_REAL_RSA_CIRCUIT]), "the build list does not hold exactly the two Level B circuits", json.dumps(sorted(level_b_entries)))
  for name, entry in level_b_entries.items():
    require_that(entry["source"] == f"recipes/r1-level-b-hardware-key-for-the-scoped-nickname/circuit/{name}.circom", f"{name}: the build list names another source file", entry["source"])
    require_that(entry["circom_flags"] == ["--O2", "-l", "circuits/level_b"], f"{name}: the build list compiles with other flags than --O2 -l circuits/level_b", json.dumps(entry["circom_flags"]))
  for key_type_name, circuit_name, parameters_directory_name in ((NAME_OF_THE_P256_KEY_TYPE, NAME_OF_THE_REAL_P256_CIRCUIT, "r1-level-b-p256-hardware-key"),
                                                                 (NAME_OF_THE_RSA_KEY_TYPE, NAME_OF_THE_REAL_RSA_CIRCUIT, "r1-level-b-rsa-2048-hardware-key")):
    definition = get_recipe_definition(NAMES_OF_THE_TWO_LEVEL_B_RECIPES[key_type_name])
    require_that(definition.circuit_name == circuit_name, f"{key_type_name}: the recipe definition names the circuit {definition.circuit_name}")
    require_that(definition.parameters_directory_name == parameters_directory_name, f"{key_type_name}: the recipe definition names the parameters directory {definition.parameters_directory_name}")
    require_that(definition.tree_depth == TREE_DEPTH, f"{key_type_name}: the recipe definition has the depth {definition.tree_depth}")
    require_that(list(definition.public_signal_order) == SIGNAL_NAMES, f"{key_type_name}: the recipe definition has the public signals {list(definition.public_signal_order)}")
    require_that(level_b_entries[circuit_name]["parameters_directory"] == parameters_directory_name, f"{key_type_name}: the build list names another parameters directory")
  print(f"      the build list and the recipe definitions name the same two circuits, depth {TREE_DEPTH}, the nine public signals {SIGNAL_NAMES}")

  prototype_of_rsa = json.loads((PROJECT_ROOT / "evidence" / "prototype_p6_2_level_b_rsa_2048_scoped_nickname_with_hardware_key.json").read_text(encoding="utf-8"))
  prototype_of_p256 = json.loads((PROJECT_ROOT / "evidence" / "prototype_p6_1_level_b_scoped_nickname_with_hardware_key.json").read_text(encoding="utf-8"))
  require_that(prototype_of_rsa["circuit"]["constraint_count"] == CONSTRAINT_COUNT_OF_THE_RSA_PROTOTYPE_AND_OF_THE_REAL_CIRCUIT, "the RSA prototype record does not hold the constraint count of this file")
  require_that(prototype_of_p256["circuit"]["constraint_count"] == CONSTRAINT_COUNT_OF_THE_P256_PROTOTYPE_AND_OF_THE_REAL_CIRCUIT, "the P-256 prototype record does not hold the constraint count of this file")
  require_that(prototype_of_rsa["public_signal_order"] == SIGNAL_NAMES and prototype_of_p256["public_signal_order"] == SIGNAL_NAMES, "a prototype record has other public signals than this file")
  evidence["check_1"] = {"vendored_files": sum(len(source["files_relative_to_the_upstream_checkout"]) for source in manifest["sources"]), "compared_with_the_upstream_checkouts": upstream_checkouts_present,
                         "circuit_files_scanned_for_the_stub_guard": len(circuit_texts), "real_main_files": recipe_relative_paths_of_the_real_main_files}
  print("      PASS")


# ------------------------------------------------------------------------------------------------------------------------------------ check 2: the real RSA-2048 circuit

def check_the_counts_of_a_compiled_circuit(compiled: Dict[str, Any], expected_constraint_count: Optional[int], expected_number_of_private_inputs: int, description: str) -> None:
  if expected_constraint_count is not None:
    require_that(compiled["constraint_count"] == expected_constraint_count, f"{description}: the constraint count is {compiled['constraint_count']}, the prototype measured {expected_constraint_count}")
  require_that(compiled["public_input_count"] == 7, f"{description}: {compiled['public_input_count']} public inputs (scope and six digest limbs are 7)")
  require_that(compiled["output_count"] == 2, f"{description}: {compiled['output_count']} outputs (list_root and nickname are 2)")
  require_that(compiled["public_input_count"] + compiled["output_count"] == len(SIGNAL_NAMES), f"{description}: not nine public signals")
  require_that(compiled["private_input_count"] == expected_number_of_private_inputs, f"{description}: {compiled['private_input_count']} private inputs, expected {expected_number_of_private_inputs}")


def make_the_real_rsa_cases(random_source: random.Random) -> Tuple[List[Tuple[str, Dict[str, Any], str]], Dict[str, Any]]:
  """Returns the named cases (name, case, the name of its honest twin or an empty text) and facts for the evidence."""
  key_a = rsa.generate_private_key(public_exponent=65537, key_size=2048)
  key_b = rsa.generate_private_key(public_exponent=65537, key_size=2048)
  key_small = rsa.generate_private_key(public_exponent=65537, key_size=1024)

  def modulus_limbs_of(private_key: Any) -> List[int]:
    return split_into_little_endian_limbs(private_key.public_key().public_numbers().n, BITS_PER_RSA_LIMB, NUMBER_OF_RSA_LIMBS)

  def sign_pkcs1_v1_5(private_key: Any, digest_octets: bytes) -> int:
    return int.from_bytes(private_key.sign(digest_octets, padding.PKCS1v15(), Prehashed(hashes.SHA256())), "big")

  digest_one = digest_octets_of_a_challenge_number(random_source.getrandbits(250))
  digest_two = digest_octets_of_a_challenge_number(random_source.getrandbits(250))
  digest_zero, digest_all_ones = bytes(32), b"\xff" * 32
  honest = make_a_case(random_source, NAME_OF_THE_RSA_KEY_TYPE, random_source.randrange(1, L), random_source.randrange(P), digest_one, None, modulus_limbs_of(key_a),
                       sign_pkcs1_v1_5(key_a, digest_one), 9, 5)
  modulus_of_a = key_a.public_key().public_numbers().n
  signature_of_the_honest_case = honest["signature_integers"]
  named_cases: List[Tuple[str, Dict[str, Any], str]] = [
    ("honest", honest, ""),
    ("honest_key_b", make_a_case(random_source, NAME_OF_THE_RSA_KEY_TYPE, random_source.randrange(1, L), random_source.randrange(P), digest_two, None, modulus_limbs_of(key_b),
                                 sign_pkcs1_v1_5(key_b, digest_two), 12, 11), ""),
    ("honest_digest_of_all_zero_octets", make_a_case(random_source, NAME_OF_THE_RSA_KEY_TYPE, random_source.randrange(1, L), random_source.randrange(P), digest_zero, None, modulus_limbs_of(key_a),
                                                     sign_pkcs1_v1_5(key_a, digest_zero), 3, 0), ""),
    ("honest_digest_of_all_ones_octets", make_a_case(random_source, NAME_OF_THE_RSA_KEY_TYPE, random_source.randrange(1, L), random_source.randrange(P), digest_all_ones, None, modulus_limbs_of(key_a),
                                                     sign_pkcs1_v1_5(key_a, digest_all_ones), 6, 5), ""),
    ("honest_smallest_secret_and_scope_in_a_list_of_one", make_a_case(random_source, NAME_OF_THE_RSA_KEY_TYPE, 1, 0, digest_one, None, modulus_limbs_of(key_a),
                                                                     signature_of_the_honest_case, 1, 0), ""),
    ("honest_largest_secret_and_scope", make_a_case(random_source, NAME_OF_THE_RSA_KEY_TYPE, L - 1, P - 1, digest_two, None, modulus_limbs_of(key_a),
                                                    sign_pkcs1_v1_5(key_a, digest_two), 12, 11), ""),
  ]
  other_digest_signature = sign_pkcs1_v1_5(key_a, digest_two)
  pss_signature = int.from_bytes(key_a.sign(digest_one, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32), Prehashed(hashes.SHA256())), "big")
  signature_of_key_b_over_the_digest = sign_pkcs1_v1_5(key_b, digest_one)
  digest_with_bit_256_set_limbs = split_a_digest_into_the_six_limbs(digest_one)
  digest_with_bit_256_set_limbs[5] |= 1 << 41  # bit 256 of the 258 bits
  digest_with_limb_out_of_range_limbs = split_a_digest_into_the_six_limbs(digest_one)
  digest_with_limb_out_of_range_limbs[0] += 1 << BITS_PER_DIGEST_LIMB
  refusals: List[Tuple[str, Dict[str, Any]]] = [
    ("a_signature_over_another_digest", copy_of_a_case(honest, signature_integers=other_digest_signature)),
    ("a_signature_with_bit_0_changed", copy_of_a_case(honest, signature_integers=signature_of_the_honest_case ^ 1)),
    ("a_signature_with_bit_1000_changed", copy_of_a_case(honest, signature_integers=signature_of_the_honest_case ^ (1 << 1000))),
    ("a_signature_with_bit_2047_changed", copy_of_a_case(honest, signature_integers=signature_of_the_honest_case ^ (1 << 2047))),
    ("an_rsa_pss_signature", copy_of_a_case(honest, signature_integers=pss_signature)),
    ("a_signature_not_reduced_modulo_the_modulus", copy_of_a_case(honest, signature_integers=signature_of_the_honest_case + modulus_of_a)),
    ("the_signature_0", copy_of_a_case(honest, signature_integers=0)),
    ("the_signature_1", copy_of_a_case(honest, signature_integers=1)),
    ("a_digest_of_257_bits", copy_of_a_case(honest, digest_limbs=digest_with_bit_256_set_limbs, digest_octets=None)),
    ("a_digest_limb_of_2_to_the_43", copy_of_a_case(honest, digest_limbs=digest_with_limb_out_of_range_limbs, digest_octets=None)),
    ("the_signature_of_another_key_under_the_key_of_the_entry", copy_of_a_case(honest, signature_integers=signature_of_key_b_over_the_digest)),
  ]
  for name, case in refusals:
    named_cases.append((name, case, "honest"))
  another_key_case = copy_of_a_case(honest, key_limbs=modulus_limbs_of(key_b), signature_integers=signature_of_key_b_over_the_digest)
  named_cases.append(("a_valid_signature_by_another_key_gives_another_list_root", another_key_case, "honest"))
  small_digest = digest_one
  small_case = make_a_case(random_source, NAME_OF_THE_RSA_KEY_TYPE, random_source.randrange(1, L), random_source.randrange(P), small_digest, None, modulus_limbs_of(key_small),
                           sign_pkcs1_v1_5(key_small, small_digest), 4, 2)
  named_cases.append(("documented_non_refusal_a_valid_signature_of_a_1024_bit_key_whose_leaf_is_on_the_list", small_case, ""))
  return named_cases, {"modulus_bit_length_of_the_small_key": key_small.public_key().public_numbers().n.bit_length()}


def judge_the_outcomes_of_named_cases(named_cases: Sequence[Tuple[str, Dict[str, Any], str]], outcomes_by_name: Dict[str, Dict[str, Any]], description_of_the_circuit: str) -> Dict[str, Any]:
  """For every case: the circuit accepts exactly when the cryptography package says that the signature is valid under the key and the digest that the circuit is given; an accepted case
  gives exactly the model's nine signals; the library's own check gives the same verdict as the cryptography package (where it applies); every refusal case has an honest twin that is accepted."""
  accepted_names: List[str] = []
  refused_names: List[str] = []
  for name, case, name_of_the_honest_twin in named_cases:
    outcome = outcomes_by_name[name]
    verdict_of_the_cryptography_package = the_cryptography_package_verdict_on_the_signature_of_a_case(case)
    verdict_of_the_library = the_library_verdict_on_the_signature_of_a_case(case)
    if verdict_of_the_library is not None:
      require_that(verdict_of_the_library == verdict_of_the_cryptography_package,
                   f"{description_of_the_circuit} case {name}: the library's signature check says {verdict_of_the_library}, the cryptography package says {verdict_of_the_cryptography_package}")
    if name_of_the_honest_twin == "":
      require_that(verdict_of_the_cryptography_package, f"{description_of_the_circuit} case {name}: an honest case does not have a valid signature (the case is wrong)")
    if verdict_of_the_cryptography_package:
      require_signals_equal(f"{description_of_the_circuit} case {name}", outcome, model_the_public_signals(case["key_type_name"], case))
      accepted_names.append(name)
    else:
      require_that(outcome["ok"] is False, f"{description_of_the_circuit} case {name}: the circuit accepted a case whose signature is not valid: {outcome}")
      refused_names.append(name)
  names_of_the_cases = {name for name, _case, _twin in named_cases}
  for name, _case, name_of_the_honest_twin in named_cases:
    if name_of_the_honest_twin != "":
      require_that(name_of_the_honest_twin in names_of_the_cases and name_of_the_honest_twin in accepted_names, f"{description_of_the_circuit} case {name}: its honest twin is not an accepted case")
  return {"accepted": accepted_names, "refused": refused_names}


def run_the_real_rsa_checks(compiled: Dict[str, Any], random_source: random.Random, evidence: Dict[str, Any]) -> None:
  """Check 2's work, as a function of the compiled circuit (tools/mutation_checks_of_the_level_b_circuits_for_gate_c6_2.py runs it against planted defects)."""
  started = time.monotonic()
  check_the_counts_of_a_compiled_circuit(compiled, CONSTRAINT_COUNT_OF_THE_RSA_PROTOTYPE_AND_OF_THE_REAL_CIRCUIT if compiled.get("is_the_unchanged_real_circuit", True) else None,
                                         NUMBER_OF_PRIVATE_INPUTS_OF_THE_RSA_CIRCUIT, "the RSA-2048 circuit")
  named_cases, facts = make_the_real_rsa_cases(random_source)
  outcomes = run_a_batch_of_witnesses(Path(compiled["wasm_path"]), [circuit_input_of_a_case(case) for _name, case, _twin in named_cases], "c6_2_real_rsa_witnesses")
  outcomes_by_name = {name: outcome for (name, _case, _twin), outcome in zip(named_cases, outcomes)}
  verdicts = judge_the_outcomes_of_named_cases(named_cases, outcomes_by_name, "RSA-2048")
  honest_case = next(case for name, case, _twin in named_cases if name == "honest")
  another_key_outcome = outcomes_by_name["a_valid_signature_by_another_key_gives_another_list_root"]
  require_that(int(another_key_outcome["public_signals"][0]) != honest_case["root"], "a valid signature by ANOTHER key gave the root of the real list (the leaf must pin the key)")
  require_that(model_the_public_signals(NAME_OF_THE_RSA_KEY_TYPE, honest_case)[0] == honest_case["root"], "the model's root differs from the root of the hand-made path")
  small_key_name = "documented_non_refusal_a_valid_signature_of_a_1024_bit_key_whose_leaf_is_on_the_list"
  require_that(small_key_name in verdicts["accepted"], "the circuit refused a valid signature of a 1024-bit key whose leaf is on the list: the documentation says that the publisher alone enforces the key size")
  print(f"      {len(verdicts['accepted'])} accepted cases equal the model, {len(verdicts['refused'])} refused cases have no witness; the circuit says yes exactly when the cryptography package says that "
        f"the signature is valid (and so does the library); a valid signature by ANOTHER key gives another list_root; DOCUMENTED NON-REFUSAL: a 1024-bit key whose leaf is on the list is accepted "
        f"(the publisher enforces the key size); {time.monotonic() - started:.1f} s")
  evidence["rsa_real_circuit"] = {
    "constraint_count": compiled["constraint_count"], "wire_count": compiled["wire_count"], "public_inputs": compiled["public_input_count"], "outputs": compiled["output_count"],
    "private_inputs": compiled["private_input_count"], "accepted_cases": verdicts["accepted"], "refused_cases": verdicts["refused"], **facts}


def run_check_2_the_real_rsa_circuit(evidence: Dict[str, Any]) -> None:
  print_check_banner(2, NUMBER_OF_CHECKS, "the RSA-2048 circuit: counts of its prototype, real signatures equal the model, the refusals, another key gives another list_root")
  compiled = get_the_compiled_build("real_rsa")
  print(f"      compiled at O2: {compiled['constraint_count']} constraints, {compiled['public_input_count']} public inputs, {compiled['output_count']} outputs, {compiled['private_input_count']} private "
        f"inputs; compile {compiled['compile_wall_seconds']:.1f} s, {compiled['compile_peak_rss_megabytes']} MB")
  run_the_real_rsa_checks(compiled, random.Random(RANDOM_SEED + 2), evidence)
  evidence["rsa_real_circuit"]["r1cs_sha256"] = toolchain.sha256_hex_of_file(Path(compiled["r1cs_path"]))
  print("      PASS")


# ------------------------------------------------------------------------------------------------------------------------------------ check 3: the stub builds against the model

def run_the_stub_relation_checks(stub_compiled_by_key_type: Dict[str, Dict[str, Any]], random_source: random.Random, evidence: Dict[str, Any]) -> None:
  """Check 3's work, as a function of the compiled stubs (the mutation tool runs it against stubs of circuit sources with planted defects)."""
  summary: Dict[str, Any] = {}
  for key_type_name in (NAME_OF_THE_P256_KEY_TYPE, NAME_OF_THE_RSA_KEY_TYPE):
    if key_type_name not in stub_compiled_by_key_type:
      continue  # the mutation tool compiles one stub only when the planted defect is in the wrapper of one key type
    started = time.monotonic()
    compiled = stub_compiled_by_key_type[key_type_name]
    wasm_path = Path(compiled["wasm_path"])
    label_prefix = f"c6_2_stub_{key_type_name}"
    check_the_counts_of_a_compiled_circuit(compiled, None, NUMBER_OF_PRIVATE_INPUTS_OF_THE_P256_CIRCUIT if key_type_name == NAME_OF_THE_P256_KEY_TYPE else NUMBER_OF_PRIVATE_INPUTS_OF_THE_RSA_CIRCUIT,
                                           f"the {key_type_name} stub")
    valid_cases = [make_a_stub_case(random_source, key_type_name, index) for index in range(60)]
    outcomes = run_a_batch_of_witnesses(wasm_path, [circuit_input_of_a_case(case) for case in valid_cases], f"{label_prefix}_valid")
    for index, (case, outcome) in enumerate(zip(valid_cases, outcomes)):
      expected = model_the_public_signals(key_type_name, case)
      require_that(expected[0] == case["root"], f"{key_type_name} valid case {index}: the model's root differs from the root of the hand-made path")
      require_signals_equal(f"{key_type_name} stub, valid case {index}", outcome, expected)
    positions_used = sorted({case["position"] for case in valid_cases})
    require_that(sorted({bit for case in valid_cases for bit in case["bits"]}) == [0, 1], f"{key_type_name}: the valid cases do not use both children of the path")
    # tampered relation lines: the circuit equals the model on the tampered input and differs from the honest claim in exactly the signals the line feeds
    number_of_key_limbs = 2 * NUMBER_OF_P256_LIMBS_PER_COORDINATE if key_type_name == NAME_OF_THE_P256_KEY_TYPE else NUMBER_OF_RSA_LIMBS
    kinds_with_the_number_of_base_cases: List[Tuple[str, int]] = [("wrong_secret", 12), ("wrong_scope_used", 12), ("wrong_sibling", 12), ("wrong_index_bit", 12)]
    kinds_with_the_number_of_base_cases += [(f"one_limb_of_the_key_changed:{limb_number}", 2) for limb_number in range(number_of_key_limbs)]
    kinds_with_the_number_of_base_cases += [(f"one_digest_limb_changed:{limb_number}", 2) for limb_number in range(NUMBER_OF_DIGEST_LIMBS)]
    if key_type_name == NAME_OF_THE_P256_KEY_TYPE:
      kinds_with_the_number_of_base_cases.append(("the_coordinates_of_the_key_are_swapped", 10))
    tampered_inputs: List[Dict[str, Any]] = []
    tampered_descriptions: List[Tuple[str, Dict[str, Any], List[int], List[int]]] = []
    for kind, number_of_base_cases in kinds_with_the_number_of_base_cases:
      for base_case in valid_cases[2:2 + number_of_base_cases]:
        honest_signals = model_the_public_signals(key_type_name, base_case)
        tampered_case, differing_indexes = tamper_a_stub_case(key_type_name, kind, base_case, random_source)
        tampered_signals = model_the_public_signals(key_type_name, tampered_case)
        require_that(tampered_signals != honest_signals, f"{key_type_name} {kind}: the tampering did not change the relation's values (the case is vacuous)")
        tampered_inputs.append(circuit_input_of_a_case(tampered_case))
        tampered_descriptions.append((kind, tampered_case, differing_indexes, honest_signals))
    tampered_outcomes = run_a_batch_of_witnesses(wasm_path, tampered_inputs, f"{label_prefix}_tampered")
    for (kind, tampered_case, differing_indexes, honest_signals), outcome in zip(tampered_descriptions, tampered_outcomes):
      expected = model_the_public_signals(key_type_name, tampered_case)
      require_signals_equal(f"{key_type_name} stub, tampered line {kind} (the circuit equals the model on the tampered input)", outcome, expected)
      circuit_signals = [int(value) for value in outcome["public_signals"]]
      for signal_index, signal_name in enumerate(SIGNAL_NAMES):
        if signal_index in differing_indexes:
          require_that(circuit_signals[signal_index] != honest_signals[signal_index], f"{key_type_name} {kind}: the signal {signal_name} equals the honest claim although the line was tampered")
        else:
          require_that(circuit_signals[signal_index] == honest_signals[signal_index], f"{key_type_name} {kind}: the signal {signal_name} changed although this line does not feed it")
    # the stub has no signature check: a changed signature changes nothing (this is what a stub is)
    signature_cases = [copy_of_a_case(case, signature_integers=((case["signature_integers"][0] ^ 1, case["signature_integers"][1] ^ 1) if key_type_name == NAME_OF_THE_P256_KEY_TYPE
                                                                else case["signature_integers"] ^ 1)) for case in valid_cases[2:8]]
    for case, outcome in zip(signature_cases, run_a_batch_of_witnesses(wasm_path, [circuit_input_of_a_case(case) for case in signature_cases], f"{label_prefix}_signature")):
      require_signals_equal(f"{key_type_name} stub, a changed signature (a stub accepts any signature)", outcome, model_the_public_signals(key_type_name, case))
    # refusals of the wrapper itself, each with its honest twin
    base_case = valid_cases[10]
    refusal_cases: List[Tuple[str, Dict[str, Any]]] = [
      ("the secret is 0", copy_of_a_case(base_case, secret=0)), ("the secret is l", copy_of_a_case(base_case, secret=L)), ("the secret is l + 5", copy_of_a_case(base_case, secret=L + 5)),
      ("the secret is 2^253", copy_of_a_case(base_case, secret=1 << 253)),
      ("a path bit is 2", copy_of_a_case(base_case, bits=[2 if level == 3 else bit for level, bit in enumerate(base_case["bits"])])),
      ("a path bit is p - 1", copy_of_a_case(base_case, bits=[P - 1 if level == 7 else bit for level, bit in enumerate(base_case["bits"])]))]
    if key_type_name == NAME_OF_THE_RSA_KEY_TYPE:
      refusal_cases.append(("a digest limb is 2^43", copy_of_a_case(base_case, digest_limbs=[1 << BITS_PER_DIGEST_LIMB] + list(base_case["digest_limbs"][1:]))))
      refusal_cases.append(("the last digest limb is 2^43 + 1", copy_of_a_case(base_case, digest_limbs=list(base_case["digest_limbs"][:5]) + [(1 << BITS_PER_DIGEST_LIMB) + 1])))
    twin_outcomes = run_a_batch_of_witnesses(wasm_path, [circuit_input_of_a_case(base_case)] * len(refusal_cases), f"{label_prefix}_twins")
    refusal_outcomes = run_a_batch_of_witnesses(wasm_path, [circuit_input_of_a_case(case) for _description, case in refusal_cases], f"{label_prefix}_refusals")
    for (description, _case), twin_outcome, refusal_outcome in zip(refusal_cases, twin_outcomes, refusal_outcomes):
      require_signals_equal(f"{key_type_name} stub, honest twin of the refusal case '{description}'", twin_outcome, model_the_public_signals(key_type_name, base_case))
      require_that(refusal_outcome["ok"] is False, f"{key_type_name} stub: the circuit accepted a case that it must refuse: {description}")
    # label confusion: a list that holds the plain R1 entry, and a list whose leaves hold a key hash of 0, never give the root that the circuit computes
    entry_of_the_base_case = model_the_entry_of_a_secret(base_case["secret"])
    for description, foreign_leaf in (("a list that holds plain R1 entries", entry_of_the_base_case),
                                      ("a list whose leaves hold the key hash 0", hash_with_label("hardware_entry", entry_of_the_base_case, 0)),
                                      ("a list whose leaves are made with the label of the plain entry", hash_with_label("list_entry", entry_of_the_base_case, model_the_key_hash(key_type_name, base_case["key_limbs"])))):
      foreign_leaves = list(base_case["leaves"])
      foreign_leaves[base_case["position"]] = foreign_leaf
      foreign_siblings, foreign_bits, foreign_root = build_path_and_root_by_hand(foreign_leaves, base_case["position"])
      confused_case = copy_of_a_case(base_case, siblings=foreign_siblings, bits=foreign_bits)
      confused_outcome = run_a_batch_of_witnesses(wasm_path, [circuit_input_of_a_case(confused_case)], f"{label_prefix}_confusion")[0]
      require_signals_equal(f"{key_type_name} stub, label confusion ({description}): the circuit equals the model on its own inputs", confused_outcome, model_the_public_signals(key_type_name, confused_case))
      require_that(int(confused_outcome["public_signals"][0]) != foreign_root, f"LABEL CONFUSION: the {key_type_name} circuit computed the root of {description}")
    summary[key_type_name] = {
      "constraint_count_of_the_stub": compiled["constraint_count"], "valid_cases": len(valid_cases), "leaf_positions_used": positions_used, "tampered_cases": len(tampered_inputs),
      "tampered_lines": [kind for kind, _count in kinds_with_the_number_of_base_cases], "refusal_cases": [description for description, _case in refusal_cases], "seconds": round(time.monotonic() - started, 1)}
    print(f"      {key_type_name} stub ({compiled['constraint_count']} constraints): 60 valid cases equal the model; {len(tampered_inputs)} tampered cases over {len(kinds_with_the_number_of_base_cases)} relation "
          f"lines each differ in exactly the signals the line feeds (every one of the {number_of_key_limbs} key limbs included); {len(refusal_cases)} refusals with honest twins; 3 label confusions; "
          f"a changed signature is accepted by the stub; {time.monotonic() - started:.1f} s")
  evidence["stub_builds"] = summary


def run_check_3_the_stub_builds_against_the_model(evidence: Dict[str, Any]) -> None:
  print_check_banner(3, NUMBER_OF_CHECKS, "the wrapper built twice from one source: with the signature check flag 0 it equals the model on valid, tampered and refused cases of both key types")
  stub_compiled_by_key_type = {NAME_OF_THE_P256_KEY_TYPE: get_the_compiled_build("stub_p256"), NAME_OF_THE_RSA_KEY_TYPE: get_the_compiled_build("stub_rsa_2048")}
  run_the_stub_relation_checks(stub_compiled_by_key_type, random.Random(RANDOM_SEED + 3), evidence)
  print("      PASS")


# ------------------------------------------------------------------------------------------------------------------------------------ check 4: the constraint system of the stubs

# Helpers of check 4 (the stubs: a cross-check of the scan below against the single-wire probe) and of check 7 (the real circuits): WHICH INPUTS DOES THE CONSTRAINT SYSTEM USE?
# An input that no constraint uses is a value that the circuit ignores. It is how a link written with `<--` shows on the OUTSIDE of a circuit when the outer input is read by that link alone: the optimiser
# gives a PUBLIC input a wire that no constraint mentions, and removes an unused PRIVATE input from the numbering altogether (the symbol file gives it the wire number -1 and every later wire moves
# up: measured on the P-256 stub of 2026-12-16, where the 12 signature limbs are gone and `main.sibling_hashes[0]` is wire 23, not 35). The planted defect
# `rsa_digest_limb_five_link_to_the_signature_check_adds_no_constraint` SURVIVED the hybrids and the alias test of check 7 (the input of the bit splitter is merged away by the linear constraint of
# Num2Bits whatever it is linked to, so it has no wire of its own either way); this scan finds it: `main.challenge_digest_limbs[5]` keeps the wire 9 and no constraint mentions it.
class InputsOfACompiledCircuitThatNoConstraintUses(NamedTuple):
  names_that_the_symbol_file_does_not_have_at_all: Tuple[str, ...]
  names_of_the_inputs_that_the_optimiser_removed_because_nothing_uses_them: Tuple[str, ...]
  names_of_the_inputs_with_a_wire_that_no_constraint_mentions: Tuple[str, ...]

  def names_of_every_input_that_no_constraint_uses(self) -> Tuple[str, ...]:
    return self.names_of_the_inputs_that_the_optimiser_removed_because_nothing_uses_them + self.names_of_the_inputs_with_a_wire_that_no_constraint_mentions

  def has_a_problem_for_a_circuit_that_must_use_every_input(self) -> bool:
    return bool(self.names_that_the_symbol_file_does_not_have_at_all or self.names_of_every_input_that_no_constraint_uses())


def list_the_names_of_all_the_inputs_of_the_main_template(key_type_name: str) -> List[str]:
  """The inputs of the real main template of a key type (72 for P-256: 7 public and 65 private; 82 for RSA: 7 and 75), written out from the draft, never read from the circuit."""
  names = ["main.scope", "main.secret"] + [f"main.challenge_digest_limbs[{limb}]" for limb in range(NUMBER_OF_DIGEST_LIMBS)]
  names += [f"main.sibling_hashes[{level}]" for level in range(TREE_DEPTH)] + [f"main.leaf_index_bits[{level}]" for level in range(TREE_DEPTH)]
  if key_type_name == NAME_OF_THE_P256_KEY_TYPE:
    names += [f"main.hardware_public_key_limbs[{coordinate}][{limb}]" for coordinate in range(2) for limb in range(NUMBER_OF_P256_LIMBS_PER_COORDINATE)]
    names += [f"main.signature_r_limbs[{limb}]" for limb in range(NUMBER_OF_P256_LIMBS_PER_COORDINATE)] + [f"main.signature_s_limbs[{limb}]" for limb in range(NUMBER_OF_P256_LIMBS_PER_COORDINATE)]
  else:
    names += [f"main.hardware_public_key_modulus_limbs[{limb}]" for limb in range(NUMBER_OF_RSA_LIMBS)] + [f"main.signature_limbs[{limb}]" for limb in range(NUMBER_OF_RSA_LIMBS)]
  return names


def read_the_numbers_of_the_wires_that_appear_in_a_constraint(r1cs_path: Path) -> Set[int]:
  """Streams the constraint section of an .r1cs file (iden3 binary format: the magic `r1cs`, a version, a section count, then sections of (type u32, size u64, data); section 1 starts with the
  number of octets of a coefficient and ends with the number of constraints; section 2 holds three linear combinations per constraint, each a count of terms and then (wire number u32,
  coefficient) per term) and returns the numbers of the wires that appear in at least one linear combination. It does not use tools/r1cs_wire_probe.py, which builds Python dictionaries for every
  constraint (the 472 MB constraint system of the P-256 circuit has about 13 million terms); this one only collects wire numbers."""
  data = r1cs_path.read_bytes()
  require_that(data[:4] == b"r1cs", f"{r1cs_path.name} is not an r1cs file")
  _version, number_of_sections = struct.unpack_from("<II", data, 4)
  offset_and_size_of_each_section: Dict[int, Tuple[int, int]] = {}
  position = 12
  for _ in range(number_of_sections):
    section_type, section_size = struct.unpack_from("<IQ", data, position)
    offset_and_size_of_each_section.setdefault(section_type, (position + 12, section_size))
    position += 12 + section_size
  require_that(position == len(data) and 1 in offset_and_size_of_each_section and 2 in offset_and_size_of_each_section, f"{r1cs_path.name}: the sections of the r1cs file are not the expected ones")
  header_offset, _header_size = offset_and_size_of_each_section[1]
  octets_per_coefficient = struct.unpack_from("<I", data, header_offset)[0]
  _number_of_labels, number_of_constraints = struct.unpack_from("<QI", data, header_offset + 4 + octets_per_coefficient + 16)
  constraints_offset, constraints_size = offset_and_size_of_each_section[2]
  one_term = struct.Struct(f"<I{octets_per_coefficient}x")
  numbers_of_the_wires_that_appear: Set[int] = set()
  position = constraints_offset
  for _ in range(number_of_constraints * 3):
    number_of_terms = struct.unpack_from("<I", data, position)[0]
    position += 4
    if number_of_terms:
      end_of_the_terms = position + number_of_terms * one_term.size
      numbers_of_the_wires_that_appear.update([term[0] for term in one_term.iter_unpack(data[position:end_of_the_terms])])
      position = end_of_the_terms
  require_that(position == constraints_offset + constraints_size, f"{r1cs_path.name}: the constraint section does not end where it should")
  return numbers_of_the_wires_that_appear


def read_the_wire_number_of_each_named_signal(symbol_file_path: Path, names_of_the_signals: Sequence[str]) -> Dict[str, int]:
  """A streaming read (the symbol file of the P-256 circuit is 419 MB). The number is -1 for a signal that the optimiser removed; a name that is not in the file has no entry. When a name occurs
  twice the first line counts (the symbol file has one line per signal name)."""
  wanted_names = set(names_of_the_signals)
  wire_number_by_name: Dict[str, int] = {}
  with open(symbol_file_path, "r", encoding="utf-8") as symbol_file:
    for line in symbol_file:
      parts = line.split(",", 3)
      if len(parts) == 4:
        name = parts[3].rstrip("\r\n")
        if name in wanted_names and name not in wire_number_by_name:
          wire_number_by_name[name] = int(parts[1])
  return wire_number_by_name


def find_the_inputs_that_no_constraint_of_a_compiled_circuit_uses(r1cs_path: Path, symbol_file_path: Path, names_of_the_inputs: Sequence[str]) -> InputsOfACompiledCircuitThatNoConstraintUses:
  wire_number_by_name = read_the_wire_number_of_each_named_signal(symbol_file_path, names_of_the_inputs)
  numbers_of_the_wires_that_appear = read_the_numbers_of_the_wires_that_appear_in_a_constraint(r1cs_path)
  names_that_are_not_in_the_symbol_file = tuple(name for name in names_of_the_inputs if name not in wire_number_by_name)
  names_removed = tuple(name for name in names_of_the_inputs if wire_number_by_name.get(name) == NUMBER_OF_THE_WIRE_OF_A_SIGNAL_THAT_THE_OPTIMISER_REMOVED)
  names_without_a_constraint = tuple(name for name in names_of_the_inputs if wire_number_by_name.get(name, NUMBER_OF_THE_WIRE_OF_A_SIGNAL_THAT_THE_OPTIMISER_REMOVED) > 0
                                     and wire_number_by_name[name] not in numbers_of_the_wires_that_appear)
  return InputsOfACompiledCircuitThatNoConstraintUses(names_that_are_not_in_the_symbol_file, names_removed, names_without_a_constraint)


def kinds_of_the_inputs_that_a_stub_does_not_pin_by_design(key_type_name: str) -> Dict[str, str]:
  """Input label -> the kind that the single-wire probe must report for it in the stub (every other wire must be "pinned"). The stub has no signature check, so the signature (and for P-256
  also the digest) is in no constraint at all, or the optimiser removed the input from the system (the symbol file then gives it the wire number -1: such a label has no wire to probe).
  The RSA stub still decomposes the digest limbs into 43 bits, as the real circuit does: once the optimiser has folded one bit into its limb, the limb appears in exactly one constraint, that
  bit's booleanity (bit * (bit - 1) = 0, a product of two linear terms), so the probe reports "two_valued", the behaviour of a boolean. (Measured on the compiled stub: the limb wire is in one
  constraint with 44 terms in A and 43 in B; it is not an assumption.) That the limb really is limited to 43 bits is shown by the refusal case in check 3, not by this probe."""
  if key_type_name == NAME_OF_THE_P256_KEY_TYPE:
    kinds = {f"main.challenge_digest_limbs[{limb}]": "in_no_constraint" for limb in range(NUMBER_OF_DIGEST_LIMBS)}
    kinds.update({f"main.signature_r_limbs[{limb}]": "in_no_constraint" for limb in range(NUMBER_OF_P256_LIMBS_PER_COORDINATE)})
    kinds.update({f"main.signature_s_limbs[{limb}]": "in_no_constraint" for limb in range(NUMBER_OF_P256_LIMBS_PER_COORDINATE)})
    return kinds
  kinds = {f"main.signature_limbs[{limb}]": "in_no_constraint" for limb in range(NUMBER_OF_RSA_LIMBS)}
  kinds.update({f"main.challenge_digest_limbs[{limb}]": "two_valued" for limb in range(NUMBER_OF_DIGEST_LIMBS)})
  return kinds


def labels_of_the_inputs_and_outputs_that_every_stub_constrains(key_type_name: str) -> List[str]:
  labels = ["main.scope", "main.secret", "main.list_root", "main.nickname"] + [f"main.sibling_hashes[{level}]" for level in range(TREE_DEPTH)] + [f"main.leaf_index_bits[{level}]" for level in range(TREE_DEPTH)]
  if key_type_name == NAME_OF_THE_P256_KEY_TYPE:
    labels += [f"main.hardware_public_key_limbs[{coordinate}][{limb}]" for coordinate in range(2) for limb in range(NUMBER_OF_P256_LIMBS_PER_COORDINATE)]
  else:
    labels += [f"main.hardware_public_key_modulus_limbs[{limb}]" for limb in range(NUMBER_OF_RSA_LIMBS)] + [f"main.challenge_digest_limbs[{limb}]" for limb in range(NUMBER_OF_DIGEST_LIMBS)]
  return labels


def run_the_structural_check_of_a_stub(key_type_name: str, compiled: Dict[str, Any], random_source: random.Random, expected_kind_of_each_input_that_is_not_pinned: Dict[str, str],
                                       evidence_of_this_stub: Dict[str, Any], indexes_of_the_honest_cases: Sequence[int] = (0, 1, 2, 3, 4)) -> None:
  """With exact arithmetic over honest witnesses: every wire is pinned to one value except the inputs listed in `expected_kind_of_each_input_that_is_not_pinned` (see
  kinds_of_the_inputs_that_a_stub_does_not_pin_by_design), each of which must have exactly the listed kind; such an input may also have been removed from the system by the optimiser."""
  import r1cs_wire_probe as probe  # noqa: E402  (development tool, imported late)
  r1cs_path = Path(compiled["r1cs_path"])
  system = probe.read_r1cs_file(r1cs_path)
  labels_per_wire = probe.read_every_label_of_every_wire_from_symbol_file(r1cs_path.with_suffix(".sym"))
  wire_of_label = {label: wire_number for wire_number, labels in labels_per_wire.items() for label in labels}
  missing_labels = [label for label in labels_of_the_inputs_and_outputs_that_every_stub_constrains(key_type_name) if label not in wire_of_label]
  require_that(not missing_labels, f"{key_type_name} stub: these inputs or outputs have no wire (the optimiser removed them from the constraint system)", str(missing_labels[:6]))
  evidence_of_this_stub["labels_of_the_expected_unpinned_inputs_that_have_a_wire"] = [label for label in expected_kind_of_each_input_that_is_not_pinned if label in wire_of_label]
  cases = [make_a_stub_case(random_source, key_type_name, index) for index in indexes_of_the_honest_cases]
  outcomes = run_a_batch_of_witnesses(Path(compiled["wasm_path"]), [circuit_input_of_a_case(case) for case in cases], f"c6_2_stub_{key_type_name}_wires", return_all_wires=True)
  witnesses: List[List[int]] = []
  for outcome in outcomes:
    require_that(outcome["ok"] is True, f"{key_type_name} stub: the circuit refused an honest case in the structural check")
    witness = [int(value) for value in outcome["all_wires"]]
    unsatisfied = probe.numbers_of_the_constraints_that_the_witness_does_not_satisfy(system, witness)
    require_that(not unsatisfied, f"{key_type_name} stub: the honest witness does not satisfy the parsed constraints (the parser or the circuit is wrong)", str(unsatisfied[:5]))
    witnesses.append(witness)
  per_witness = [probe.classify_every_wire_under_single_wire_changes(system, witness) for witness in witnesses]
  combined = {wire_number: probe.combine_the_kinds_of_one_wire_over_several_witnesses([classification[wire_number].kind for classification in per_witness])
              for wire_number in range(1, system.number_of_wires)}
  not_pinned = {wire_number: kind for wire_number, kind in combined.items() if kind != "pinned"}
  wires_expected_to_be_unpinned = {wire_of_label[label] for label in expected_kind_of_each_input_that_is_not_pinned if label in wire_of_label}
  unexpected = {wire_number: kind for wire_number, kind in not_pinned.items() if wire_number not in wires_expected_to_be_unpinned}
  require_that(not unexpected, f"{key_type_name} stub: these wires are not pinned to one value by the constraints (an output assigned without a constraint, a free wire)",
               json.dumps({str(wire): [labels_per_wire.get(wire), kind] for wire, kind in list(unexpected.items())[:6]}))
  inputs_with_another_kind = {label: combined[wire_of_label[label]] for label, expected_kind in expected_kind_of_each_input_that_is_not_pinned.items()
                              if label in wire_of_label and combined[wire_of_label[label]] != expected_kind}
  require_that(not inputs_with_another_kind, f"{key_type_name} stub: inputs that the stub must leave unpinned have another kind than expected (the stub changed)", json.dumps(dict(list(inputs_with_another_kind.items())[:4])))
  # CROSS-CHECK of the scan that check 7 runs on the real circuits (find_the_inputs_that_no_constraint_of_a_compiled_circuit_uses): the inputs that it finds unused in this stub (removed from the numbering by
  # the optimiser, or a wire that no constraint mentions) must be exactly the inputs that the single-wire probe above reports as "in_no_constraint". Two independent readings of one compiled circuit, with both
  # kinds of unused input present in it (measured 2026-12-16: P-256 stub 12 removed + 6 unmentioned, RSA stub 17 removed). This comes AFTER the assertions above so that the negative controls of check 6
  # (an allow-list with a label too many, too few, or of the wrong kind) still fail with their own messages.
  inputs_that_no_constraint_of_the_stub_uses = find_the_inputs_that_no_constraint_of_a_compiled_circuit_uses(r1cs_path, r1cs_path.with_suffix(".sym"), list_the_names_of_all_the_inputs_of_the_main_template(key_type_name))
  names_of_the_inputs_that_the_probe_reports_as_in_no_constraint = sorted(label for label, kind in expected_kind_of_each_input_that_is_not_pinned.items() if kind == "in_no_constraint")
  names_of_the_inputs_that_the_scan_finds_unused = sorted(inputs_that_no_constraint_of_the_stub_uses.names_of_every_input_that_no_constraint_uses())
  require_that(not inputs_that_no_constraint_of_the_stub_uses.names_that_the_symbol_file_does_not_have_at_all and names_of_the_inputs_that_the_scan_finds_unused == names_of_the_inputs_that_the_probe_reports_as_in_no_constraint,
               f"{key_type_name} stub: the scan for inputs that no constraint uses and the single-wire probe disagree (the scan finds {len(names_of_the_inputs_that_the_scan_finds_unused)}, the probe {len(names_of_the_inputs_that_the_probe_reports_as_in_no_constraint)}; "
               f"not in the symbol file: {len(inputs_that_no_constraint_of_the_stub_uses.names_that_the_symbol_file_does_not_have_at_all)})",
               json.dumps({"only_the_scan": sorted(set(names_of_the_inputs_that_the_scan_finds_unused) - set(names_of_the_inputs_that_the_probe_reports_as_in_no_constraint))[:4],
                           "only_the_probe": sorted(set(names_of_the_inputs_that_the_probe_reports_as_in_no_constraint) - set(names_of_the_inputs_that_the_scan_finds_unused))[:4]}))
  number_of_removed_inputs = len([label for label in expected_kind_of_each_input_that_is_not_pinned if label not in wire_of_label])
  evidence_of_this_stub.update(
    inputs_that_the_scan_finds_unused_and_that_the_probe_reports_as_in_no_constraint=len(names_of_the_inputs_that_the_scan_finds_unused),
    wires_probed=system.number_of_wires - 1, honest_witnesses=len(witnesses), wires_pinned=sum(1 for kind in combined.values() if kind == "pinned"),
    inputs_unpinned_by_design_with_a_wire=len(wires_expected_to_be_unpinned), inputs_unpinned_by_design_that_the_optimiser_removed=number_of_removed_inputs,
    kinds_of_the_unpinned_inputs=sorted({kind for kind in expected_kind_of_each_input_that_is_not_pinned.values()}))
  print(f"      {key_type_name} stub: {system.number_of_wires - 1} wires probed with {len(witnesses)} honest witnesses; every wire is pinned except {len(wires_expected_to_be_unpinned)} inputs that have a wire "
        f"and {number_of_removed_inputs} inputs that the optimiser removed, all of them the digest and the signature that the stub does not check (kinds: "
        f"{', '.join(sorted({kind for kind in expected_kind_of_each_input_that_is_not_pinned.values()}))})")


def run_the_structural_checks_of_the_stubs(stub_compiled_by_key_type: Dict[str, Dict[str, Any]], random_source: random.Random, evidence: Dict[str, Any]) -> None:
  evidence["stub_structure"] = {}
  for key_type_name in (NAME_OF_THE_P256_KEY_TYPE, NAME_OF_THE_RSA_KEY_TYPE):
    if key_type_name not in stub_compiled_by_key_type:
      continue  # the mutation tool compiles one stub only when the planted defect is in the wrapper of one key type
    evidence["stub_structure"][key_type_name] = {}
    run_the_structural_check_of_a_stub(key_type_name, stub_compiled_by_key_type[key_type_name], random_source, kinds_of_the_inputs_that_a_stub_does_not_pin_by_design(key_type_name),
                                       evidence["stub_structure"][key_type_name])


def run_check_4_the_constraint_system_of_the_stubs(evidence: Dict[str, Any]) -> None:
  print_check_banner(4, NUMBER_OF_CHECKS, "the constraint system of each stub pins every wire except the inputs that the stub leaves unconstrained by design")
  stub_compiled_by_key_type = {NAME_OF_THE_P256_KEY_TYPE: get_the_compiled_build("stub_p256"), NAME_OF_THE_RSA_KEY_TYPE: get_the_compiled_build("stub_rsa_2048")}
  run_the_structural_checks_of_the_stubs(stub_compiled_by_key_type, random.Random(RANDOM_SEED + 4), evidence)
  print("      PASS")


# ------------------------------------------------------------------------------------------------------------------------------------ check 5: the real P-256 circuit

def make_the_real_p256_cases(random_source: random.Random) -> Tuple[List[Tuple[str, Dict[str, Any], str]], Dict[str, Any]]:
  key_a = ec.generate_private_key(ec.SECP256R1())
  key_b = ec.generate_private_key(ec.SECP256R1())

  def key_limbs_of(private_key: Any) -> List[List[int]]:
    numbers = private_key.public_key().public_numbers()
    return [split_into_little_endian_limbs(numbers.x, BITS_PER_P256_LIMB, NUMBER_OF_P256_LIMBS_PER_COORDINATE), split_into_little_endian_limbs(numbers.y, BITS_PER_P256_LIMB, NUMBER_OF_P256_LIMBS_PER_COORDINATE)]

  def sign_ecdsa(private_key: Any, digest_octets: bytes) -> Tuple[int, int]:
    signature_r, signature_s = decode_dss_signature(private_key.sign(digest_octets, ec.ECDSA(Prehashed(hashes.SHA256()))))
    return signature_r, min(signature_s, THE_ORDER_OF_THE_P256_GROUP - signature_s)  # the low form; the high form is made on purpose below

  digest_one = digest_octets_of_a_challenge_number(random_source.getrandbits(250))
  digest_two = digest_octets_of_a_challenge_number(random_source.getrandbits(250))
  digest_all_ones = b"\xff" * 32
  require_that(int.from_bytes(digest_all_ones, "big") >= THE_ORDER_OF_THE_P256_GROUP, "the digest 2^256 - 1 is not above the group order")
  honest = make_a_case(random_source, NAME_OF_THE_P256_KEY_TYPE, random_source.randrange(1, L), random_source.randrange(P), digest_one, None, key_limbs_of(key_a), sign_ecdsa(key_a, digest_one), 7, 4)
  signature_r, signature_s_low = honest["signature_integers"]
  signature_of_another_digest = sign_ecdsa(key_a, digest_two)
  signature_of_key_b = sign_ecdsa(key_b, digest_one)
  named_cases: List[Tuple[str, Dict[str, Any], str]] = [
    ("honest", honest, ""),
    ("honest_with_the_high_form_of_s", copy_of_a_case(honest, signature_integers=(signature_r, THE_ORDER_OF_THE_P256_GROUP - signature_s_low)), ""),
    ("honest_digest_above_the_group_order", make_a_case(random_source, NAME_OF_THE_P256_KEY_TYPE, random_source.randrange(1, L), random_source.randrange(P), digest_all_ones, None,
                                                         key_limbs_of(key_a), sign_ecdsa(key_a, digest_all_ones), 5, 3), ""),
    ("a_signature_over_another_digest", copy_of_a_case(honest, signature_integers=signature_of_another_digest), "honest"),
    ("s_is_0", copy_of_a_case(honest, signature_integers=(signature_r, 0)), "honest"),
    ("r_is_0", copy_of_a_case(honest, signature_integers=(0, signature_s_low)), "honest"),
    ("the_signature_of_another_key_under_the_key_of_the_entry", copy_of_a_case(honest, signature_integers=signature_of_key_b), "honest"),
    ("a_valid_signature_by_another_key_gives_another_list_root", copy_of_a_case(honest, key_limbs=key_limbs_of(key_b), signature_integers=signature_of_key_b), "honest")]
  return named_cases, {"the_digest_above_the_group_order_is_2_to_the_256_minus_1": True}


def run_the_real_p256_checks(compiled: Dict[str, Any], random_source: random.Random, evidence: Dict[str, Any]) -> None:
  """Check 5's work, as a function of the compiled circuit (the mutation tool runs it against planted defects)."""
  started = time.monotonic()
  check_the_counts_of_a_compiled_circuit(compiled, CONSTRAINT_COUNT_OF_THE_P256_PROTOTYPE_AND_OF_THE_REAL_CIRCUIT if compiled.get("is_the_unchanged_real_circuit", True) else None,
                                         NUMBER_OF_PRIVATE_INPUTS_OF_THE_P256_CIRCUIT, "the P-256 circuit")
  named_cases, facts = make_the_real_p256_cases(random_source)
  outcomes_by_name = run_many_witnesses_in_parallel_processes(Path(compiled["wasm_path"]), [(name, circuit_input_of_a_case(case)) for name, case, _twin in named_cases], "c6_2_real_p256")
  verdicts = judge_the_outcomes_of_named_cases(named_cases, outcomes_by_name, "P-256")
  honest_case = next(case for name, case, _twin in named_cases if name == "honest")
  another_key_outcome = outcomes_by_name["a_valid_signature_by_another_key_gives_another_list_root"]
  require_that(int(another_key_outcome["public_signals"][0]) != honest_case["root"], "a valid signature by ANOTHER key gave the root of the real list (the leaf must pin the key)")
  for name in ("honest", "honest_with_the_high_form_of_s", "honest_digest_above_the_group_order"):
    require_that(name in verdicts["accepted"], f"the circuit did not accept the case {name}")
  high_form_signals = [int(value) for value in outcomes_by_name["honest_with_the_high_form_of_s"]["public_signals"]]
  require_that(high_form_signals == [int(value) for value in outcomes_by_name["honest"]["public_signals"]], "the high form of s gave other public signals than the low form")
  print(f"      {len(verdicts['accepted'])} accepted cases equal the model (the high form of s = n - s and a digest above the group order included), {len(verdicts['refused'])} refused cases have no witness; "
        f"the circuit, the cryptography package and the library's own check agree on every case; a valid signature by ANOTHER key gives another list_root; {time.monotonic() - started:.1f} s")
  evidence["p256_real_circuit"] = {
    "constraint_count": compiled["constraint_count"], "wire_count": compiled["wire_count"], "public_inputs": compiled["public_input_count"], "outputs": compiled["output_count"],
    "private_inputs": compiled["private_input_count"], "accepted_cases": verdicts["accepted"], "refused_cases": verdicts["refused"], "seconds_of_the_witness_runs": round(time.monotonic() - started, 1),
    **facts}


def run_check_5_the_real_p256_circuit(evidence: Dict[str, Any]) -> None:
  print_check_banner(5, NUMBER_OF_CHECKS, "the P-256 circuit: counts of its prototype, real signatures equal the model (high s and a digest above the group order included), the refusals")
  compiled = get_the_compiled_build("real_p256")
  print(f"      compiled at O2: {compiled['constraint_count']} constraints, {compiled['public_input_count']} public inputs, {compiled['output_count']} outputs, {compiled['private_input_count']} private "
        f"inputs; compile {compiled['compile_wall_seconds']:.1f} s, {compiled['compile_peak_rss_megabytes']} MB")
  run_the_real_p256_checks(compiled, random.Random(RANDOM_SEED + 5), evidence)
  evidence["p256_real_circuit"]["r1cs_sha256"] = toolchain.sha256_hex_of_file(Path(compiled["r1cs_path"]))
  print("      PASS")


# ------------------------------------------------------------------------------------------------------------------------------------ check 6: the oracle is itself checked

def run_check_6_the_oracle_is_itself_checked(evidence: Dict[str, Any]) -> None:
  print_check_banner(6, NUMBER_OF_CHECKS, "the oracle against the library's functions; planted damage to the model is found; the structural check and the stub guard have teeth")
  random_source = random.Random(RANDOM_SEED + 6)
  # (a) this file's key hashes, leaf and digest limbs equal the library's functions on seeded samples
  for index in range(30):
    private_key = ec.generate_private_key(ec.SECP256R1())
    numbers = private_key.public_key().public_numbers()
    limbs = [split_into_little_endian_limbs(numbers.x, BITS_PER_P256_LIMB, NUMBER_OF_P256_LIMBS_PER_COORDINATE), split_into_little_endian_limbs(numbers.y, BITS_PER_P256_LIMB, NUMBER_OF_P256_LIMBS_PER_COORDINATE)]
    require_that(model_the_key_hash(NAME_OF_THE_P256_KEY_TYPE, limbs) == library_level_b.compute_the_p256_hardware_key_hash(numbers.x, numbers.y), f"P-256 key hash differs from the library's (sample {index})")
  for index in range(4):
    modulus = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key().public_numbers().n
    limbs_of_the_modulus = split_into_little_endian_limbs(modulus, BITS_PER_RSA_LIMB, NUMBER_OF_RSA_LIMBS)
    require_that(model_the_key_hash(NAME_OF_THE_RSA_KEY_TYPE, limbs_of_the_modulus) == library_level_b.compute_the_rsa_2048_hardware_key_hash(modulus), f"RSA key hash differs from the library's (sample {index})")
  for index in range(30):
    entry, key_hash = random_source.randrange(1, P), random_source.randrange(1, P)
    require_that(hash_with_label("hardware_entry", entry, key_hash) == library_level_b.compute_the_hardware_bound_list_leaf(entry, key_hash), f"the leaf differs from the library's (sample {index})")
    challenge_number = random_source.randrange(1, P)
    require_that(split_a_digest_into_the_six_limbs(digest_octets_of_a_challenge_number(challenge_number)) == library_level_b.compute_the_six_challenge_digest_limbs(challenge_number),
                 f"the digest limbs differ from the library's (sample {index})")
  print("      this file's P-256 and RSA key hashes (34 keys), leaf and digest limbs (30 challenges each) equal the library's functions")
  # (b) planted damage to the model is found by the same comparison against a real circuit outcome (the stubs)
  stub_compiled_by_key_type = {NAME_OF_THE_P256_KEY_TYPE: get_the_compiled_build("stub_p256"), NAME_OF_THE_RSA_KEY_TYPE: get_the_compiled_build("stub_rsa_2048")}
  names_of_the_damages_found: List[str] = []
  for key_type_name, compiled in stub_compiled_by_key_type.items():
    case = make_a_stub_case(random_source, key_type_name, 7)
    outcome = run_a_batch_of_witnesses(Path(compiled["wasm_path"]), [circuit_input_of_a_case(case)], f"c6_2_oracle_controls_{key_type_name}")[0]
    require_signals_equal(f"{key_type_name} stub, the undamaged model", outcome, model_the_public_signals(key_type_name, case))
    for damage_name in NAMES_OF_THE_PLANTED_DAMAGES_TO_THE_MODEL:
      if damage_name.startswith("p256_") and key_type_name != NAME_OF_THE_P256_KEY_TYPE or damage_name.startswith("rsa_") and key_type_name != NAME_OF_THE_RSA_KEY_TYPE:
        continue
      try:
        require_signals_equal(f"{key_type_name} stub, the model with the planted damage {damage_name}", outcome, model_the_public_signals(key_type_name, case, planted_damage=damage_name))
      except AssertionError:
        names_of_the_damages_found.append(f"{key_type_name}:{damage_name}")
      else:
        raise AssertionError(f"negative control failed: the model with the planted damage {damage_name} was reported as equal to the {key_type_name} circuit")
  # five damages apply to the P-256 stub (limb width, swapped coordinates, the other key's label, reversed digest limbs, the plain entry) and four to the RSA stub (big-endian limbs, the other key's
  # label, reversed digest limbs, the plain entry)
  require_that(len(names_of_the_damages_found) == 5 + 4, "the planted damages to the model were not all found", str(names_of_the_damages_found))
  print(f"      {len(names_of_the_damages_found)} planted damages to the model are each reported as a mismatch with the circuit: {', '.join(names_of_the_damages_found)}")
  # (c) the structural check refuses an allow-list with one label too many, one too few and one with the wrong kind
  for key_type_name, compiled in stub_compiled_by_key_type.items():
    honest_allow_list = kinds_of_the_inputs_that_a_stub_does_not_pin_by_design(key_type_name)
    control_evidence: Dict[str, Any] = {}
    run_the_structural_check_of_a_stub(key_type_name, compiled, random.Random(RANDOM_SEED + 66), honest_allow_list, control_evidence, indexes_of_the_honest_cases=(2, 3, 4))  # the honest allow-list passes
    first_label_that_has_a_wire = control_evidence["labels_of_the_expected_unpinned_inputs_that_have_a_wire"][0]
    kind_of_that_label = honest_allow_list[first_label_that_has_a_wire]
    damaged_allow_lists = (
      ("one label too few", {label: kind for label, kind in honest_allow_list.items() if label != first_label_that_has_a_wire}),
      ("one pinned label too many", {**honest_allow_list, "main.secret": "in_no_constraint"}),
      ("the wrong kind for one label", {**honest_allow_list, first_label_that_has_a_wire: "two_valued" if kind_of_that_label != "two_valued" else "in_no_constraint"}))
    for description, damaged_allow_list in damaged_allow_lists:
      try:
        run_the_structural_check_of_a_stub(key_type_name, compiled, random.Random(RANDOM_SEED + 66), damaged_allow_list, {}, indexes_of_the_honest_cases=(2, 3, 4))
      except AssertionError:
        pass
      else:
        raise AssertionError(f"negative control failed: the structural check of the {key_type_name} stub accepted an allow-list with {description}")
  print("      the structural check of each stub refuses an allow-list with one label too few, with one pinned label too many and with the wrong kind for one label")
  # (d) the stub guard finds a main file with the flag 0, a main component outside the real files, and a key-specific template with another flag
  real_main_path = "recipes/x/circuit/real_main.circom"
  honest_main_text = "pragma circom 2.1.6;\ncomponent main {public [scope, challenge_digest_limbs]} = AirsLevelBRsa2048ScopedNickname(20, 1);\n"
  require_that(not list_the_problems_with_the_signature_check_flags({real_main_path: honest_main_text}, [real_main_path]), "the stub guard reports a problem in an honest main file")
  require_that(list_the_problems_with_the_signature_check_flags({real_main_path: honest_main_text.replace("(20, 1)", "(20, 0)")}, [real_main_path]),
               "negative control failed: the stub guard did not find a main file with the flag 0")
  require_that(list_the_problems_with_the_signature_check_flags({"prototypes/y/stub.circom": honest_main_text}, [real_main_path]),
               "negative control failed: the stub guard did not find a main component outside the real main files")
  require_that(list_the_problems_with_the_signature_check_flags({"circuits/level_b/w.circom": "  component c = AirsLevelBP256HardwareKeyHashAndSignatureCheck(0);\n"}, [real_main_path]),
               "negative control failed: the stub guard did not find a key-specific template with the flag 0")
  require_that(not list_the_problems_with_the_signature_check_flags({"circuits/level_b/w.circom": "  component c = AirsLevelBP256HardwareKeyHashAndSignatureCheck(the_hardware_signature_check_is_included);\n"}, [real_main_path]),
               "the stub guard reports a problem in a key-specific template that passes its own flag on")
  print("      the stub guard finds a main file with the flag 0, a main component outside the real files and a key-specific template with another flag; it accepts the honest forms")
  # (e) the scanner for assignments that add no constraint finds both operators, ignores comments, and ignores files that are not Level B sources of this project
  scanned_path = "circuits/level_b/w.circom"
  require_that(not list_the_uses_of_an_assignment_without_a_constraint_in_the_level_b_circuit_sources(
    {scanned_path: "  a.in <== b;\n  // c.in <-- d;  a comment\n  /* e.in <-- f;\n     g --> h.in; */\n  i === j;\n  k ==> l.in;\n"}), "the scanner for assignments without a constraint reports a problem in an honest source")
  for description, damaged_text in (("<--", "  a.in <== b;\n  c.in <-- d;\n"), ("-->", "  a.in <== b;\n  d --> c.in;\n"), ("<-- after a block comment on the same line", "/* x */ c.in <-- d;\n"),
                                    ("<-- in the third line after a block comment", "/* one\n two */\n  c.in <-- d;\n")):
    found = list_the_uses_of_an_assignment_without_a_constraint_in_the_level_b_circuit_sources({scanned_path: damaged_text})
    require_that(len(found) == 1, f"negative control failed: the scanner for assignments without a constraint did not find exactly one use of {description}", str(found))
  require_that(list_the_uses_of_an_assignment_without_a_constraint_in_the_level_b_circuit_sources({scanned_path: "\n\n  c.in <-- d;\n"})[0].startswith(f"{scanned_path}:3:"),
               "negative control failed: the scanner for assignments without a constraint gave a wrong line number")
  require_that(not list_the_uses_of_an_assignment_without_a_constraint_in_the_level_b_circuit_sources({"circuits/third_party/x/y.circom": "  c.in <-- d;\n"}), "the scanner for assignments without a constraint looked at a file that is not a Level B source")
  print("      the scanner for <-- and --> finds each operator and its line, ignores comments, and leaves other files alone")
  # (f) the scanner for linked signals that keep a wire of their own (the second half of check 7). A symbol file is written here from the table itself, so the controls need no compiled circuit.
  directory_of_the_symbol_files_of_the_controls = DIRECTORY_FOR_THE_GATES_OWN_BUILDS / "controls_for_the_scanner_of_linked_signals"
  directory_of_the_symbol_files_of_the_controls.mkdir(parents=True, exist_ok=True)

  def write_a_symbol_file_made_from_the_families(file_name: str, families: Sequence[FamilyOfSignalsThatAreLinkedByAnAssignmentWithAConstraint], wire_numbers_by_name: Dict[str, int], names_left_out: Sequence[str] = (),
                                                 extra_names: Sequence[str] = (), wire_number_of_the_extra_names: int = 77) -> Path:
    lines: List[str] = []
    for family in families:
      lines.extend(f"{len(lines)},{wire_numbers_by_name.get(name, -1)},1,{name}" for name in family.names_of_the_signals_that_an_honest_symbol_file_has_in_the_family if name not in names_left_out)
    lines.extend(f"{len(lines) + position},{wire_number_of_the_extra_names},1,{name}" for position, name in enumerate(extra_names))
    lines.append(f"{len(lines)},88,1,{NAME_PREFIX_OF_THE_HASH_AND_SIGNATURE_CHECK_WRAPPER_IN_THE_SYMBOL_FILE}hardware_signature_check.some_inner_component.r[0]")  # a deeper name: the scanner must not look at it
    path = directory_of_the_symbol_files_of_the_controls / file_name
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path
  for key_type_name, families in FAMILIES_OF_LINKED_SIGNALS_BY_KEY_TYPE.items():
    honest_problems = list_the_problems_with_the_linked_signals_that_keep_a_wire_of_their_own(write_a_symbol_file_made_from_the_families(f"honest_{key_type_name}.sym", families, {}), families)
    require_that(not honest_problems, f"the scanner for linked signals that keep a wire reports a problem in an honest {key_type_name} symbol file", "; ".join(honest_problems[:3]))
    first_names_of_the_families = [next(name for name in family.names_of_the_signals_that_an_honest_symbol_file_has_in_the_family
                                        if name not in family.full_names_that_may_keep_a_wire_because_the_optimiser_removed_the_other_side_of_the_link) for family in families]
    # every family is live: giving its first signal a wire is reported once for that family, and for no other
    for family_position, first_name in enumerate(first_names_of_the_families):
      found = list_the_problems_with_the_linked_signals_that_keep_a_wire_of_their_own(
        write_a_symbol_file_made_from_the_families(f"one_wire_{key_type_name}_{family_position}.sym", families, {first_name: 615}), families)
      require_that(len(found) == 1 and first_name in found[0], f"negative control failed: the scanner did not report exactly the signal {first_name} given a wire of its own ({key_type_name})", str(found))
    some_name = first_names_of_the_families[0]
    name_that_the_template_does_not_declare = families[0].literal_start_of_the_name_of_every_signal_of_the_family + "[99]"
    # (the first run of this control, 2026-12-16, expected ONE problem for a name that is not in the table but gave it a wire: the scanner correctly reports TWO then, the name is not declared AND it is not an alias)
    for description, damaged_problems, number_of_problems_that_must_be_reported in (
        ("a signal that is missing", list_the_problems_with_the_linked_signals_that_keep_a_wire_of_their_own(
          write_a_symbol_file_made_from_the_families(f"missing_{key_type_name}.sym", families, {}, names_left_out=[some_name]), families), 1),
        ("a signal that is not in the table and that the optimiser removed", list_the_problems_with_the_linked_signals_that_keep_a_wire_of_their_own(
          write_a_symbol_file_made_from_the_families(f"unexpected_removed_{key_type_name}.sym", families, {}, extra_names=[name_that_the_template_does_not_declare], wire_number_of_the_extra_names=-1), families), 1),
        ("a signal that is not in the table and has a wire of its own (it is not declared, and it is not an alias)", list_the_problems_with_the_linked_signals_that_keep_a_wire_of_their_own(
          write_a_symbol_file_made_from_the_families(f"unexpected_with_a_wire_{key_type_name}.sym", families, {}, extra_names=[name_that_the_template_does_not_declare]), families), 2)):
      require_that(len(damaged_problems) == number_of_problems_that_must_be_reported,
                   f"negative control failed: the scanner for linked signals did not report exactly {number_of_problems_that_must_be_reported} problem(s) for {description} ({key_type_name})", str(damaged_problems))
    for family in families:
      for name_that_may_keep_a_wire in family.full_names_that_may_keep_a_wire_because_the_optimiser_removed_the_other_side_of_the_link:
        found = list_the_problems_with_the_linked_signals_that_keep_a_wire_of_their_own(
          write_a_symbol_file_made_from_the_families(f"exception_{key_type_name}.sym", families, {name_that_may_keep_a_wire: 321}), families)
        require_that(not found, f"negative control failed: the scanner reported the named exception {name_that_may_keep_a_wire} ({key_type_name})", str(found))
  print("      the scanner for linked signals that keep a wire finds, for each family of each key type, a signal with a wire of its own (once and only for its family), a signal that is missing and one that is not in the table, "
        "accepts the named exceptions, and reports nothing in an honest symbol file")
  # (g) the scan for inputs that no constraint uses (the third part of check 7, also cross-checked against the single-wire probe on both stubs in check 4). A tiny constraint system and symbol file are written
  # here, with one input of every kind: used in the A part, in the B part and in the C part of a constraint, in no constraint, removed from the numbering (wire -1) and missing from the symbol file.
  directory_of_the_files_of_the_scan_controls = DIRECTORY_FOR_THE_GATES_OWN_BUILDS / "controls_for_the_scan_of_unused_inputs"
  directory_of_the_files_of_the_scan_controls.mkdir(parents=True, exist_ok=True)

  def write_a_tiny_constraint_system_file(file_name: str, constraints: Sequence[Tuple[Dict[int, int], Dict[int, int], Dict[int, int]]]) -> Path:
    octets_per_coefficient = 32
    header = struct.pack("<I", octets_per_coefficient) + P.to_bytes(octets_per_coefficient, "little") + struct.pack("<IIII", 10, 1, 2, 3) + struct.pack("<QI", 10, len(constraints))
    body = b"".join(struct.pack("<I", len(combination)) + b"".join(struct.pack("<I", wire_number) + coefficient.to_bytes(octets_per_coefficient, "little") for wire_number, coefficient in sorted(combination.items()))
                    for constraint in constraints for combination in constraint)
    path = directory_of_the_files_of_the_scan_controls / file_name
    path.write_bytes(b"r1cs" + struct.pack("<II", 1, 2) + struct.pack("<IQ", 1, len(header)) + header + struct.pack("<IQ", 2, len(body)) + body)
    return path

  wire_numbers_of_the_inputs_of_the_scan_controls = {"main.in_a_part": 3, "main.in_b_part": 4, "main.in_c_part": 5, "main.in_no_constraint": 6, "main.removed": -1}
  symbol_file_of_the_scan_controls = directory_of_the_files_of_the_scan_controls / "tiny.sym"
  symbol_file_of_the_scan_controls.write_text("".join(f"{position},{wire_number},1,{name}\n" for position, (name, wire_number) in enumerate(wire_numbers_of_the_inputs_of_the_scan_controls.items())) + "5,7,1,main.some_inner.signal\n", encoding="utf-8")
  names_of_the_inputs_of_the_scan_controls = list(wire_numbers_of_the_inputs_of_the_scan_controls) + ["main.absent"]
  constraints_that_use_every_input_but_wire_6 = [({3: 1, 7: 2}, {8: 1}, {9: 1}), ({7: 1}, {4: 5, 8: 1}, {8: 1}), ({7: 1}, {7: 1}, {5: P - 1, 9: 1})]
  found_in_the_tiny_system = find_the_inputs_that_no_constraint_of_a_compiled_circuit_uses(
    write_a_tiny_constraint_system_file("tiny.r1cs", constraints_that_use_every_input_but_wire_6), symbol_file_of_the_scan_controls, names_of_the_inputs_of_the_scan_controls)
  require_that(found_in_the_tiny_system == InputsOfACompiledCircuitThatNoConstraintUses(("main.absent",), ("main.removed",), ("main.in_no_constraint",)),
               "negative control failed: the scan for inputs that no constraint uses did not give exactly (absent, removed, wire without a constraint) for the tiny system", str(found_in_the_tiny_system))
  for part_name, constraint_with_wire_6 in (("a", ({6: 1}, {8: 1}, {9: 1})), ("b", ({7: 1}, {6: 1}, {9: 1})), ("c", ({7: 1}, {8: 1}, {6: 1}))):
    found_with_wire_6_in_one_part = find_the_inputs_that_no_constraint_of_a_compiled_circuit_uses(
      write_a_tiny_constraint_system_file(f"tiny_wire_6_in_part_{part_name}.r1cs", constraints_that_use_every_input_but_wire_6 + [constraint_with_wire_6]), symbol_file_of_the_scan_controls, names_of_the_inputs_of_the_scan_controls)
    require_that(found_with_wire_6_in_one_part.names_of_the_inputs_with_a_wire_that_no_constraint_mentions == (), f"negative control failed: the scan did not see a wire that appears only in the {part_name.upper()} part of a constraint",
                 str(found_with_wire_6_in_one_part))
  damaged_file_path = directory_of_the_files_of_the_scan_controls / "tiny_truncated.r1cs"
  damaged_file_path.write_bytes((directory_of_the_files_of_the_scan_controls / "tiny.r1cs").read_bytes()[:-5])
  try:
    read_the_numbers_of_the_wires_that_appear_in_a_constraint(damaged_file_path)
    the_scan_refused_a_truncated_file = False
  except AssertionError:
    the_scan_refused_a_truncated_file = True
  require_that(the_scan_refused_a_truncated_file, "negative control failed: the scan for inputs that no constraint uses accepted a truncated constraint system file")
  print("      the scan for inputs that no constraint uses finds an absent name, a removed input and a wire without a constraint, sees a wire in each of the three parts of a constraint, and refuses a truncated file")
  evidence["check_6"] = {"planted_damages_found": names_of_the_damages_found}
  print("      PASS")


# ------------------------------------------------------------------------------------------------------------------------------------ check 7: the splice test

# A link between two components that is written with `<--` (an assignment without a constraint) instead of `<==` is invisible to every test that only feeds honest inputs to the circuit and to
# the single-wire probe of check 4 (it cannot see a link between two individually pinned wires): the honest witness gives the same values on both sides of the missing link. (Check 1 refuses
# the operator in the sources of this project; this check shows on the COMPILED circuit, the one that gets parameters, that the links which tie the signature check to the hashed key and to the
# public digest, and the hashed key to the leaf, are constraints.) The splice test makes a witness that is NOT honest in exactly one way: the wires of one block of the circuit come from a
# second honest witness (another key and its signature, or another digest and a signature over it), every other wire from the first. The circuit that is built as written must refuse every such
# hybrid: some constraint ties the spliced block to a wire that kept its value from the first witness. A circuit in which the link between the block and its neighbour is not a constraint
# accepts the hybrid: that is the defect "the key that is hashed is not the key that signed" (or "the digest that is signed is not the challenge's digest", or "the leaf does not hold the key
# that signed"), and the planted-defect run of tools/mutation_checks_of_the_level_b_circuits_for_gate_c6_2.py proves, for each hybrid, that a link written with `<--` is found by it.
# The blocks, with the names that the symbol file gives their wires (a signal that the optimiser merged into another wire has the wire number -1 and is not in any block):
PREFIXES_OF_THE_SIGNALS_OF_THE_SIGNATURE_CHECK_AND_OF_THE_OUTER_INPUTS_THAT_ONLY_IT_USES_BY_KEY_TYPE = {
  NAME_OF_THE_P256_KEY_TYPE: ("main.key_hash_and_signature_check.hardware_signature_check.", "main.signature_r_limbs[", "main.signature_s_limbs["),
  NAME_OF_THE_RSA_KEY_TYPE: ("main.key_hash_and_signature_check.rsa_signature_check.", "main.signature_limbs[")}
PREFIXES_OF_THE_SIGNALS_OF_THE_HASH_OF_THE_KEY_LIMBS_BY_KEY_TYPE = {
  NAME_OF_THE_P256_KEY_TYPE: ("main.key_hash_and_signature_check.hardware_key_hash_of_the_limbs.",),
  NAME_OF_THE_RSA_KEY_TYPE: ("main.key_hash_and_signature_check.hardware_key_hash_of_the_limbs.", "main.key_hash_and_signature_check.modulus_first_fifteen_limbs_hash.")}
NAME_OF_THE_OUTPUT_SIGNAL_OF_THE_KEY_HASH_AND_SIGNATURE_CHECK_WRAPPER = "main.key_hash_and_signature_check.hardware_key_hash"
PREFIXES_OF_THE_SIGNALS_OF_THE_RELATION_WITHOUT_THE_SIGNATURE = ("main.relation_without_the_signature.",)
NAMES_OF_THE_PUBLIC_OUTPUT_SIGNALS = ("main.list_root", "main.nickname")
# the RSA wrapper regroups the six 43-bit digest limbs into three 121-bit message limbs through the 258 wires `digest_bits` (measured: 252 of them survive the optimiser; the inputs and outputs of
# Num2Bits and Bits2Num themselves are merged into other wires, so they have none)
PREFIXES_OF_THE_SIGNALS_OF_THE_DIGEST_BITS_OF_THE_RSA_WRAPPER = ("main.key_hash_and_signature_check.digest_bits[",)
MINIMUM_NUMBER_OF_WIRES_THAT_THE_SIGNATURE_CHECK_MUST_HAVE = 1000
MINIMUM_NUMBER_OF_WIRES_OF_EVERY_OTHER_BLOCK_THAT_IS_SPLICED = 100
NODE_TOOL_THAT_CHECKS_WITNESS_FILES_AGAINST_AN_R1CS = PROJECT_ROOT / "tools" / "node_check_witness_files_against_an_r1cs.mjs"


def read_a_witness_file_as_the_octets_before_the_values_and_the_value_octets(witness_file_path: Path) -> Tuple[bytes, bytes, int]:
  """The .wtns format (iden3): 'wtns', version, section count, then sections (id, size, data): section 1 holds the octets per value, the field prime and the number of values, section 2 holds
  the values (little-endian, one per wire, wire 0 first) and is the last thing in the file. Returns (everything before the values, the values, octets per value)."""
  data = witness_file_path.read_bytes()
  require_that(data[:4] == b"wtns", f"{witness_file_path.name} is not a witness file")
  _version, number_of_sections = struct.unpack_from("<II", data, 4)
  offset = 12
  data_offset_and_size_by_section_number: Dict[int, Tuple[int, int]] = {}
  for _ in range(number_of_sections):
    section_number, section_size = struct.unpack_from("<IQ", data, offset)
    data_offset_and_size_by_section_number[section_number] = (offset + 12, section_size)
    offset += 12 + section_size
  require_that(offset == len(data) and sorted(data_offset_and_size_by_section_number) == [1, 2], f"{witness_file_path.name}: the witness file does not have exactly the two sections")
  header_offset, _header_size = data_offset_and_size_by_section_number[1]
  octets_per_value = struct.unpack_from("<I", data, header_offset)[0]
  number_of_values = struct.unpack_from("<I", data, header_offset + 4 + octets_per_value)[0]
  values_offset, values_size = data_offset_and_size_by_section_number[2]
  require_that(values_size == number_of_values * octets_per_value and values_offset + values_size == len(data), f"{witness_file_path.name}: the values are not the last section")
  return data[:values_offset], data[values_offset:], octets_per_value


def read_the_wire_numbers_of_the_signals_whose_names_start_with(symbol_file_path: Path, name_prefixes: Sequence[str], names_that_must_match_exactly: Sequence[str] = ()) -> List[int]:
  """The .sym file has one line per signal: label number, wire number (-1 when the optimiser removed the signal), component number, name. A streaming read: the symbol file of the P-256 circuit
  is 419 MB. Only wires that exist (a number above 0) are returned; the signals that the optimiser merged into another wire have none. A signal is selected when its name starts with one
  of the prefixes OR equals one of the exact names (an exact name is needed for a signal whose name is also the beginning of the names of other signals)."""
  prefixes_as_a_tuple = tuple(name_prefixes)
  exact_names = set(names_that_must_match_exactly)
  wire_numbers = set()
  with open(symbol_file_path, "r", encoding="utf-8") as symbol_file:
    for line in symbol_file:
      parts = line.split(",", 3)
      if len(parts) == 4 and (parts[3].startswith(prefixes_as_a_tuple) or parts[3].rstrip("\r\n") in exact_names):
        wire_number = int(parts[1])
        if wire_number > 0:
          wire_numbers.add(wire_number)
  return sorted(wire_numbers)


def splice_the_wires_of_a_second_witness_into_a_first_witness(first_value_octets: bytes, second_value_octets: bytes, octets_per_value: int, wire_numbers: Sequence[int]) -> Tuple[bytes, int]:
  """Returns the hybrid values (the first witness, except that the given wires have the values of the second) and the number of those wires whose values differ between the two."""
  require_that(len(first_value_octets) == len(second_value_octets), "the two witnesses must have the same number of wires")
  hybrid = bytearray(first_value_octets)
  number_of_wires_whose_values_differ = 0
  for wire_number in wire_numbers:
    start = wire_number * octets_per_value
    value_of_the_second = second_value_octets[start:start + octets_per_value]
    if hybrid[start:start + octets_per_value] != value_of_the_second:
      number_of_wires_whose_values_differ += 1
    hybrid[start:start + octets_per_value] = value_of_the_second
  return bytes(hybrid), number_of_wires_whose_values_differ


def make_the_three_cases_of_the_splice_test(key_type_name: str, random_source: random.Random) -> Tuple[Dict[str, Any], Dict[str, Any], Dict[str, Any]]:
  """(an honest case, the same case with ANOTHER key and its own valid signature over the same digest, the same case with the same key and a valid signature over ANOTHER digest)."""
  digest_one = digest_octets_of_a_challenge_number(random_source.getrandbits(250))
  digest_two = digest_octets_of_a_challenge_number(random_source.getrandbits(250))
  if key_type_name == NAME_OF_THE_RSA_KEY_TYPE:
    key_a = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    key_b = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    def key_limbs_of_an_rsa_key(private_key: Any) -> List[int]:
      return split_into_little_endian_limbs(private_key.public_key().public_numbers().n, BITS_PER_RSA_LIMB, NUMBER_OF_RSA_LIMBS)

    def sign_with_an_rsa_key(private_key: Any, digest_octets: bytes) -> Any:
      return int.from_bytes(private_key.sign(digest_octets, padding.PKCS1v15(), Prehashed(hashes.SHA256())), "big")
    key_limbs_of, sign = key_limbs_of_an_rsa_key, sign_with_an_rsa_key
  else:
    key_a = ec.generate_private_key(ec.SECP256R1())
    key_b = ec.generate_private_key(ec.SECP256R1())

    def key_limbs_of_a_p256_key(private_key: Any) -> List[List[int]]:
      numbers = private_key.public_key().public_numbers()
      return [split_into_little_endian_limbs(numbers.x, BITS_PER_P256_LIMB, NUMBER_OF_P256_LIMBS_PER_COORDINATE),
              split_into_little_endian_limbs(numbers.y, BITS_PER_P256_LIMB, NUMBER_OF_P256_LIMBS_PER_COORDINATE)]

    def sign_with_a_p256_key(private_key: Any, digest_octets: bytes) -> Any:
      signature_r, signature_s = decode_dss_signature(private_key.sign(digest_octets, ec.ECDSA(Prehashed(hashes.SHA256()))))
      return signature_r, signature_s
    key_limbs_of, sign = key_limbs_of_a_p256_key, sign_with_a_p256_key
  honest = make_a_case(random_source, key_type_name, random_source.randrange(1, L), random_source.randrange(P), digest_one, None, key_limbs_of(key_a), sign(key_a, digest_one), 7, 4)
  another_key = copy_of_a_case(honest, key_limbs=key_limbs_of(key_b), signature_integers=sign(key_b, digest_one))
  another_digest = copy_of_a_case(honest, digest_limbs=split_a_digest_into_the_six_limbs(digest_two), digest_octets=digest_two, signature_integers=sign(key_a, digest_two))
  return honest, another_key, another_digest


# ------------------------------------------------------------------------------------------------------------------------------------ check 7, second half: the links are aliases in the compiled circuit
# WHY (found by the planted-defect run of 2026-12-16: the defect `p256_key_link_to_the_signature_check_adds_no_constraint`, whose six x limbs were written with `<--` while the six y limbs stayed `<==`, SURVIVED the
# hybrids above): a hybrid that gives the signature check ANOTHER key differs in the x AND the y wires, so the intact links of the y coordinate refuse it and hide the defect on the x coordinate. The same holds for
# the y coordinate alone, for r alone, for s alone and for one limb of the digest: a hybrid cannot isolate one link. The compiled circuit shows each link directly. With O2 a link `a <== b` between two signals is a
# linear constraint that the optimiser substitutes away, so the signal that receives the value has NO wire of its own in the symbol file (wire number -1); a link written with `<--` leaves the receiving signal a wire of
# its own. Measured on the honest builds of 2026-12-16 (in each family below no signal has a wire of its own; the exceptions are named in the table) and on the planted defect (`...hardware_signature_check.pubkey[0][0]` has
# the wire 615 in its symbol file). This depends on no value, so it also holds for a link that no input can tell apart from a constraint. Exceptions: an input that is fed by the OUTPUT of a hash, where the optimiser removed the
# output side instead (`hardware_key_hash_of_the_limbs.inputs[1]` of the RSA wrapper); the links of the relation core that start at an output of a hash are covered by the stub builds (checks 3 and 4).
NUMBER_OF_THE_WIRE_OF_A_SIGNAL_THAT_THE_OPTIMISER_REMOVED = -1
# The words that the third part of check 7 (every input of the real circuit is used by a constraint; see the helpers in the section of check 4) puts into its failure message. The mutation tool
# tools/mutation_checks_of_the_level_b_circuits_for_gate_c6_2.py looks for these words, so they must not be reworded without changing it.
TEXT_OF_THE_THIRD_PART_OF_CHECK_7_IN_ITS_FAILURE_MESSAGE = "the circuit has inputs that no constraint uses"


class FamilyOfSignalsThatAreLinkedByAnAssignmentWithAConstraint(NamedTuple):
  description_of_the_signals: str
  literal_start_of_the_name_of_every_signal_of_the_family: str
  regular_expression_that_the_whole_name_of_every_signal_of_the_family_matches: str
  names_of_the_signals_that_an_honest_symbol_file_has_in_the_family: Tuple[str, ...]  # written out, so that a signal that is missing or unexpected is a problem too
  full_names_that_may_keep_a_wire_because_the_optimiser_removed_the_other_side_of_the_link: Tuple[str, ...] = ()


def list_the_names_of_the_signals_of_an_array_family(name_without_indexes: str, number_of_index_positions: int, number_of_signals: int) -> Tuple[str, ...]:
  """0 index positions: the signal itself; 1: name[0] .. name[n-1]; 2: name[0][0] .. name[1][n/2-1] (two rows, as the key limbs [coordinate][limb])."""
  if number_of_index_positions == 0:
    return (name_without_indexes,)
  if number_of_index_positions == 1:
    return tuple(f"{name_without_indexes}[{position}]" for position in range(number_of_signals))
  if number_of_index_positions == 2:
    return tuple(f"{name_without_indexes}[{row}][{position}]" for row in range(2) for position in range(number_of_signals // 2))
  raise ValueError("a family has 0, 1 or 2 index positions")


def make_a_family_of_linked_signals(description_of_the_signals: str, name_without_indexes: str, number_of_index_positions: int, number_of_signals: int,
                                    full_names_that_may_keep_a_wire: Tuple[str, ...] = ()) -> FamilyOfSignalsThatAreLinkedByAnAssignmentWithAConstraint:
  return FamilyOfSignalsThatAreLinkedByAnAssignmentWithAConstraint(
    description_of_the_signals, name_without_indexes, re.escape(name_without_indexes) + r"(?:\[\d+\]){" + str(number_of_index_positions) + "}",
    list_the_names_of_the_signals_of_an_array_family(name_without_indexes, number_of_index_positions, number_of_signals), full_names_that_may_keep_a_wire)


NAME_PREFIX_OF_THE_HASH_AND_SIGNATURE_CHECK_WRAPPER_IN_THE_SYMBOL_FILE = "main.key_hash_and_signature_check."
NAME_PREFIX_OF_THE_RELATION_IN_THE_SYMBOL_FILE = "main.relation_without_the_signature."
FAMILIES_OF_LINKED_SIGNALS_OF_THE_RELATION_FOR_BOTH_KEY_TYPES = [
  make_a_family_of_linked_signals("the key hash that the relation receives from the wrapper", NAME_PREFIX_OF_THE_RELATION_IN_THE_SYMBOL_FILE + "hardware_key_hash", 0, 1),
  make_a_family_of_linked_signals("the scope that the relation receives", NAME_PREFIX_OF_THE_RELATION_IN_THE_SYMBOL_FILE + "scope", 0, 1),
  make_a_family_of_linked_signals("the secret that the relation receives", NAME_PREFIX_OF_THE_RELATION_IN_THE_SYMBOL_FILE + "secret", 0, 1),
  make_a_family_of_linked_signals("the sibling hashes that the relation receives", NAME_PREFIX_OF_THE_RELATION_IN_THE_SYMBOL_FILE + "sibling_hashes", 1, TREE_DEPTH),
  make_a_family_of_linked_signals("the path bits that the relation receives", NAME_PREFIX_OF_THE_RELATION_IN_THE_SYMBOL_FILE + "leaf_index_bits", 1, TREE_DEPTH)]
FAMILIES_OF_LINKED_SIGNALS_BY_KEY_TYPE: Dict[str, List[FamilyOfSignalsThatAreLinkedByAnAssignmentWithAConstraint]] = {
  NAME_OF_THE_P256_KEY_TYPE: [
    make_a_family_of_linked_signals("the digest limbs that the wrapper receives", NAME_PREFIX_OF_THE_HASH_AND_SIGNATURE_CHECK_WRAPPER_IN_THE_SYMBOL_FILE + "challenge_digest_limbs", 1, 6),
    make_a_family_of_linked_signals("the key limbs that the wrapper receives", NAME_PREFIX_OF_THE_HASH_AND_SIGNATURE_CHECK_WRAPPER_IN_THE_SYMBOL_FILE + "hardware_public_key_limbs", 2, 12),
    make_a_family_of_linked_signals("the r limbs that the wrapper receives", NAME_PREFIX_OF_THE_HASH_AND_SIGNATURE_CHECK_WRAPPER_IN_THE_SYMBOL_FILE + "signature_r_limbs", 1, 6),
    make_a_family_of_linked_signals("the s limbs that the wrapper receives", NAME_PREFIX_OF_THE_HASH_AND_SIGNATURE_CHECK_WRAPPER_IN_THE_SYMBOL_FILE + "signature_s_limbs", 1, 6),
    make_a_family_of_linked_signals("the inputs of the hash of the key limbs", NAME_PREFIX_OF_THE_HASH_AND_SIGNATURE_CHECK_WRAPPER_IN_THE_SYMBOL_FILE + "hardware_key_hash_of_the_limbs.inputs", 1, 13),
    make_a_family_of_linked_signals("the digest limbs that the signature check receives", NAME_PREFIX_OF_THE_HASH_AND_SIGNATURE_CHECK_WRAPPER_IN_THE_SYMBOL_FILE + "hardware_signature_check.msghash", 1, 6),
    make_a_family_of_linked_signals("the key limbs that the signature check receives (x and y)", NAME_PREFIX_OF_THE_HASH_AND_SIGNATURE_CHECK_WRAPPER_IN_THE_SYMBOL_FILE + "hardware_signature_check.pubkey", 2, 12),
    make_a_family_of_linked_signals("the r limbs that the signature check receives", NAME_PREFIX_OF_THE_HASH_AND_SIGNATURE_CHECK_WRAPPER_IN_THE_SYMBOL_FILE + "hardware_signature_check.r", 1, 6),
    make_a_family_of_linked_signals("the s limbs that the signature check receives", NAME_PREFIX_OF_THE_HASH_AND_SIGNATURE_CHECK_WRAPPER_IN_THE_SYMBOL_FILE + "hardware_signature_check.s", 1, 6)]
  + FAMILIES_OF_LINKED_SIGNALS_OF_THE_RELATION_FOR_BOTH_KEY_TYPES,
  NAME_OF_THE_RSA_KEY_TYPE: [
    make_a_family_of_linked_signals("the digest limbs that the wrapper receives", NAME_PREFIX_OF_THE_HASH_AND_SIGNATURE_CHECK_WRAPPER_IN_THE_SYMBOL_FILE + "challenge_digest_limbs", 1, 6),
    make_a_family_of_linked_signals("the modulus limbs that the wrapper receives", NAME_PREFIX_OF_THE_HASH_AND_SIGNATURE_CHECK_WRAPPER_IN_THE_SYMBOL_FILE + "hardware_public_key_modulus_limbs", 1, 17),
    make_a_family_of_linked_signals("the signature limbs that the wrapper receives", NAME_PREFIX_OF_THE_HASH_AND_SIGNATURE_CHECK_WRAPPER_IN_THE_SYMBOL_FILE + "signature_limbs", 1, 17),
    make_a_family_of_linked_signals("the inputs of the hash of the first fifteen modulus limbs", NAME_PREFIX_OF_THE_HASH_AND_SIGNATURE_CHECK_WRAPPER_IN_THE_SYMBOL_FILE + "modulus_first_fifteen_limbs_hash.inputs", 1, 16),
    make_a_family_of_linked_signals("the inputs of the hash of the key (input 1 is the output of the first hash)", NAME_PREFIX_OF_THE_HASH_AND_SIGNATURE_CHECK_WRAPPER_IN_THE_SYMBOL_FILE + "hardware_key_hash_of_the_limbs.inputs", 1, 4,
                                    (NAME_PREFIX_OF_THE_HASH_AND_SIGNATURE_CHECK_WRAPPER_IN_THE_SYMBOL_FILE + "hardware_key_hash_of_the_limbs.inputs[1]",)),
    FamilyOfSignalsThatAreLinkedByAnAssignmentWithAConstraint(
      "the digest limbs that the bit splitters receive", NAME_PREFIX_OF_THE_HASH_AND_SIGNATURE_CHECK_WRAPPER_IN_THE_SYMBOL_FILE + "digest_limb_to_bits[",
      re.escape(NAME_PREFIX_OF_THE_HASH_AND_SIGNATURE_CHECK_WRAPPER_IN_THE_SYMBOL_FILE + "digest_limb_to_bits[") + r"\d+\]\.in",
      tuple(f"{NAME_PREFIX_OF_THE_HASH_AND_SIGNATURE_CHECK_WRAPPER_IN_THE_SYMBOL_FILE}digest_limb_to_bits[{position}].in" for position in range(6))),
    make_a_family_of_linked_signals("the message limbs that the signature check receives", NAME_PREFIX_OF_THE_HASH_AND_SIGNATURE_CHECK_WRAPPER_IN_THE_SYMBOL_FILE + "rsa_signature_check.message", 1, 17),
    make_a_family_of_linked_signals("the modulus limbs that the signature check receives", NAME_PREFIX_OF_THE_HASH_AND_SIGNATURE_CHECK_WRAPPER_IN_THE_SYMBOL_FILE + "rsa_signature_check.modulus", 1, 17),
    make_a_family_of_linked_signals("the signature limbs that the signature check receives", NAME_PREFIX_OF_THE_HASH_AND_SIGNATURE_CHECK_WRAPPER_IN_THE_SYMBOL_FILE + "rsa_signature_check.signature", 1, 17)]
  + FAMILIES_OF_LINKED_SIGNALS_OF_THE_RELATION_FOR_BOTH_KEY_TYPES}


def list_the_problems_with_the_linked_signals_that_keep_a_wire_of_their_own(symbol_file_path: Path, families: Sequence[FamilyOfSignalsThatAreLinkedByAnAssignmentWithAConstraint]) -> List[str]:
  """One streaming read of the symbol file (the P-256 one is 419 MB). A problem is reported for a family whose signals in the symbol file are not exactly the names that its template declares (the family would be
  checked for nothing, or a signal of it is missing or unexpected) and for every family with a signal that has a wire of its own (a link that is not a constraint)."""
  literal_starts = tuple(family.literal_start_of_the_name_of_every_signal_of_the_family for family in families)
  compiled_patterns = [re.compile(family.regular_expression_that_the_whole_name_of_every_signal_of_the_family_matches) for family in families]
  wire_numbers_by_name_of_each_family: List[Dict[str, int]] = [dict() for _ in families]
  with open(symbol_file_path, "r", encoding="utf-8") as symbol_file:
    for line in symbol_file:
      parts = line.split(",", 3)
      if len(parts) != 4 or not parts[3].startswith(literal_starts):
        continue
      name_of_the_signal = parts[3].rstrip("\r\n")
      for family_position, family in enumerate(families):
        if name_of_the_signal.startswith(family.literal_start_of_the_name_of_every_signal_of_the_family) and compiled_patterns[family_position].fullmatch(name_of_the_signal):
          wire_numbers_by_name_of_each_family[family_position][name_of_the_signal] = int(parts[1])
  problems: List[str] = []
  for family, wire_numbers_by_name in zip(families, wire_numbers_by_name_of_each_family):
    names_that_are_missing = sorted(set(family.names_of_the_signals_that_an_honest_symbol_file_has_in_the_family) - set(wire_numbers_by_name))
    names_that_are_unexpected = sorted(set(wire_numbers_by_name) - set(family.names_of_the_signals_that_an_honest_symbol_file_has_in_the_family))
    if names_that_are_missing or names_that_are_unexpected:
      problems.append(f"{family.description_of_the_signals}: the symbol file does not have exactly the signals that the template declares (missing: {names_that_are_missing[:2]}, unexpected: {names_that_are_unexpected[:2]})")
    names_that_keep_a_wire = sorted(name for name, wire_number in wire_numbers_by_name.items()
                                    if wire_number != NUMBER_OF_THE_WIRE_OF_A_SIGNAL_THAT_THE_OPTIMISER_REMOVED and name not in family.full_names_that_may_keep_a_wire_because_the_optimiser_removed_the_other_side_of_the_link)
    if names_that_keep_a_wire:
      problems.append(f"{family.description_of_the_signals}: {len(names_that_keep_a_wire)} of {len(wire_numbers_by_name)} signals keep a wire of their own (a link that is not a constraint), "
                      f"for example {names_that_keep_a_wire[0]} (wire {wire_numbers_by_name[names_that_keep_a_wire[0]]})")
  return problems


def run_the_splice_test_of_a_real_circuit(compiled: Dict[str, Any], key_type_name: str, random_source: random.Random, evidence: Dict[str, Any], description_of_the_circuit: str) -> None:
  """Check 7's work, as a function of the compiled circuit (the mutation tool runs it against planted defects). The honest witnesses and the control hybrid must satisfy the constraint system
  (so that a refusal of a hybrid cannot be a fault of the files or of the checker); each hybrid must NOT."""
  started = time.monotonic()
  honest, another_key, another_digest = make_the_three_cases_of_the_splice_test(key_type_name, random_source)
  working_directory = Path(compiled["r1cs_path"]).parent / "splice_test"
  working_directory.mkdir(parents=True, exist_ok=True)

  def calculate_one_witness_file(named_case: Tuple[str, Dict[str, Any]]) -> Tuple[str, Path]:
    name, case = named_case
    input_path = working_directory / f"{name}_input.json"
    input_path.write_text(json.dumps(circuit_input_of_a_case(case)), encoding="utf-8")
    witness_path = working_directory / f"{name}.wtns"
    result = toolchain.run_snarkjs_under_guardrails(
      ["wtns", "calculate", str(compiled["wasm_path"]), str(input_path), str(witness_path)], f"c6_2_splice_witness_{key_type_name}_{name}"[:60],
      wall_clock_timeout_seconds=1800.0, maximum_resident_memory_megabytes=8000, node_heap_megabytes=8000)
    toolchain.raise_unless_guarded_run_succeeded(result, f"the witness of the case {name} of the splice test ({description_of_the_circuit})")
    return name, witness_path
  with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
    witness_paths_by_name = dict(pool.map(calculate_one_witness_file, [("honest", honest), ("another_key", another_key), ("another_digest", another_digest)]))
  witness_values_by_name: Dict[str, bytes] = {}
  bytes_before_the_values = b""
  octets_per_value = 32
  for name, witness_path in witness_paths_by_name.items():
    bytes_before_the_values, witness_values_by_name[name], octets_per_value = read_a_witness_file_as_the_octets_before_the_values_and_the_value_octets(witness_path)
  symbol_file_path = Path(compiled["r1cs_path"]).with_suffix(".sym")
  wires_of_each_block: Dict[str, List[int]] = {
    "signature_check": read_the_wire_numbers_of_the_signals_whose_names_start_with(
      symbol_file_path, PREFIXES_OF_THE_SIGNALS_OF_THE_SIGNATURE_CHECK_AND_OF_THE_OUTER_INPUTS_THAT_ONLY_IT_USES_BY_KEY_TYPE[key_type_name]),
    "hash_of_the_key_limbs": read_the_wire_numbers_of_the_signals_whose_names_start_with(symbol_file_path, PREFIXES_OF_THE_SIGNALS_OF_THE_HASH_OF_THE_KEY_LIMBS_BY_KEY_TYPE[key_type_name]),
    "output_of_the_wrapper": read_the_wire_numbers_of_the_signals_whose_names_start_with(symbol_file_path, (), (NAME_OF_THE_OUTPUT_SIGNAL_OF_THE_KEY_HASH_AND_SIGNATURE_CHECK_WRAPPER,)),
    "relation_and_public_outputs": read_the_wire_numbers_of_the_signals_whose_names_start_with(
      symbol_file_path, PREFIXES_OF_THE_SIGNALS_OF_THE_RELATION_WITHOUT_THE_SIGNATURE, NAMES_OF_THE_PUBLIC_OUTPUT_SIGNALS)}
  require_that(len(wires_of_each_block["signature_check"]) >= MINIMUM_NUMBER_OF_WIRES_THAT_THE_SIGNATURE_CHECK_MUST_HAVE,
               f"{description_of_the_circuit}: the signature check has only {len(wires_of_each_block['signature_check'])} wires in the symbol file (the splice would mean nothing)")
  for block_name in ("hash_of_the_key_limbs", "relation_and_public_outputs"):
    require_that(len(wires_of_each_block[block_name]) >= MINIMUM_NUMBER_OF_WIRES_OF_EVERY_OTHER_BLOCK_THAT_IS_SPLICED,
                 f"{description_of_the_circuit}: the block {block_name} has only {len(wires_of_each_block[block_name])} wires in the symbol file (the splice would mean nothing)")
  # (the output signal of the wrapper may have no wire of its own: the optimiser merges it into the output of the hash, so that block may be empty)
  splices: List[Tuple[str, str, List[str]]] = [
    ("hybrid_key_given_to_the_signature_check", "another_key", ["signature_check"]),
    ("hybrid_digest_given_to_the_signature_check", "another_digest", ["signature_check"]),
    ("hybrid_key_limbs_given_to_their_hash", "another_key", ["hash_of_the_key_limbs", "output_of_the_wrapper", "relation_and_public_outputs"]),
    ("hybrid_hash_given_to_the_output_of_the_wrapper", "another_key", ["output_of_the_wrapper", "relation_and_public_outputs"]),
    ("hybrid_output_of_the_wrapper_given_to_the_relation", "another_key", ["relation_and_public_outputs"])]
  if key_type_name == NAME_OF_THE_RSA_KEY_TYPE:
    wires_of_each_block["digest_bits"] = read_the_wire_numbers_of_the_signals_whose_names_start_with(symbol_file_path, PREFIXES_OF_THE_SIGNALS_OF_THE_DIGEST_BITS_OF_THE_RSA_WRAPPER)
    require_that(len(wires_of_each_block["digest_bits"]) >= 200, f"{description_of_the_circuit}: the digest bits have only {len(wires_of_each_block['digest_bits'])} wires in the symbol file")
    splices.insert(2, ("hybrid_digest_bits_given_to_the_signature_check", "another_digest", ["signature_check", "digest_bits"]))
  paths_to_check: List[str] = [str(path) for path in witness_paths_by_name.values()]
  names_of_the_hybrids_that_must_be_refused: List[str] = []
  number_of_wires_that_were_spliced: Dict[str, int] = {}
  number_of_spliced_wires_that_differ: Dict[str, int] = {}
  # the control hybrid: the same writer, the same checker, and no change at all (the honest witness spliced from itself) must be accepted
  for hybrid_name, name_of_the_second_witness, names_of_the_blocks in [("control_hybrid_without_any_change", "honest", ["signature_check"])] + splices:
    wire_numbers = sorted(set().union(*[set(wires_of_each_block[block_name]) for block_name in names_of_the_blocks]))
    hybrid_values, number_that_differ = splice_the_wires_of_a_second_witness_into_a_first_witness(
      witness_values_by_name["honest"], witness_values_by_name[name_of_the_second_witness], octets_per_value, wire_numbers)
    hybrid_path = working_directory / f"{hybrid_name}.wtns"
    hybrid_path.write_bytes(bytes_before_the_values + hybrid_values)
    paths_to_check.append(str(hybrid_path))
    number_of_wires_that_were_spliced[hybrid_name] = len(wire_numbers)
    number_of_spliced_wires_that_differ[hybrid_name] = number_that_differ
    if hybrid_name != "control_hybrid_without_any_change":
      names_of_the_hybrids_that_must_be_refused.append(hybrid_name)
      require_that(number_that_differ >= MINIMUM_NUMBER_OF_WIRES_OF_EVERY_OTHER_BLOCK_THAT_IS_SPLICED,
                   f"{description_of_the_circuit}: the hybrid {hybrid_name} changes only {number_that_differ} wires (the splice would mean nothing)")
  result = toolchain.run_node_script_under_guardrails(
    NODE_TOOL_THAT_CHECKS_WITNESS_FILES_AGAINST_AN_R1CS, [], f"c6_2_splice_check_{key_type_name}", standard_input_bytes=json.dumps({"r1cs_path": str(compiled["r1cs_path"]), "witness_paths": paths_to_check}).encode("utf-8"),
    wall_clock_timeout_seconds=3600.0, maximum_resident_memory_megabytes=16000, node_heap_megabytes=12000)
  toolchain.raise_unless_guarded_run_succeeded(result, f"snarkjs checking the witness files of the splice test ({description_of_the_circuit})")
  satisfied_by_path = {entry["witness_path"]: entry["snarkjs_says_the_witness_satisfies_every_constraint"] for entry in json.loads(result.read_captured_standard_output_text())["results"]}
  for name in ("honest", "another_key", "another_digest", "control_hybrid_without_any_change"):
    require_that(satisfied_by_path[str(working_directory / f"{name}.wtns")] is True,
                 f"{description_of_the_circuit}: snarkjs says that the witness {name} does not satisfy the constraints (it must: it is honest, or an unchanged copy of an honest one)")
  names_of_the_hybrids_that_were_accepted = [hybrid_name for hybrid_name in names_of_the_hybrids_that_must_be_refused if satisfied_by_path[str(working_directory / f"{hybrid_name}.wtns")] is not False]
  families_of_linked_signals = FAMILIES_OF_LINKED_SIGNALS_BY_KEY_TYPE[key_type_name]
  problems_with_the_linked_signals_that_keep_a_wire = list_the_problems_with_the_linked_signals_that_keep_a_wire_of_their_own(symbol_file_path, families_of_linked_signals)
  names_of_all_the_inputs_of_the_main_template = list_the_names_of_all_the_inputs_of_the_main_template(key_type_name)
  inputs_that_no_constraint_uses = find_the_inputs_that_no_constraint_of_a_compiled_circuit_uses(Path(compiled["r1cs_path"]), symbol_file_path, names_of_all_the_inputs_of_the_main_template)
  # ALL findings go into ONE failure, so that a planted defect that the hybrids find is still reported with the name of its hybrid (the mutation tool looks for that name) even when the other parts find it too.
  failure_texts: List[str] = []
  if names_of_the_hybrids_that_were_accepted:
    failure_texts.append(
      f"{description_of_the_circuit}: the circuit ACCEPTS the hybrid witnesses {', '.join(names_of_the_hybrids_that_were_accepted)} (each takes the wires of one block of the circuit, "
      f"{', '.join(str(number_of_spliced_wires_that_differ[name]) for name in names_of_the_hybrids_that_were_accepted)} of them with other values, from a witness for another key or digest, and every other wire "
      f"from the first witness): a link that these hybrids test is not a constraint")
  if problems_with_the_linked_signals_that_keep_a_wire:
    failure_texts.append(f"{description_of_the_circuit}: a link between two components is not an alias in the compiled circuit: {'; '.join(problems_with_the_linked_signals_that_keep_a_wire[:4])}")
  if inputs_that_no_constraint_uses.has_a_problem_for_a_circuit_that_must_use_every_input():
    names_removed = inputs_that_no_constraint_uses.names_of_the_inputs_that_the_optimiser_removed_because_nothing_uses_them
    names_unmentioned = inputs_that_no_constraint_uses.names_of_the_inputs_with_a_wire_that_no_constraint_mentions
    names_unknown = inputs_that_no_constraint_uses.names_that_the_symbol_file_does_not_have_at_all
    failure_texts.append(f"{description_of_the_circuit}: {TEXT_OF_THE_THIRD_PART_OF_CHECK_7_IN_ITS_FAILURE_MESSAGE} (a value that the prover gives such an input is ignored, so a link from it is missing): "
                         f"{len(names_removed)} removed by the optimiser as unused {list(names_removed[:3])}, {len(names_unmentioned)} with a wire that appears in no constraint {list(names_unmentioned[:3])}, "
                         f"{len(names_unknown)} not in the symbol file {list(names_unknown[:3])}")
  require_that(not failure_texts, " || ".join(failure_texts))
  number_of_linked_signals_that_are_aliases = sum(len(family.names_of_the_signals_that_an_honest_symbol_file_has_in_the_family) - len(family.full_names_that_may_keep_a_wire_because_the_optimiser_removed_the_other_side_of_the_link)
                                                  for family in families_of_linked_signals)
  print(f"      {description_of_the_circuit}: the honest witnesses and the unchanged control hybrid satisfy the constraint system; each of the {len(names_of_the_hybrids_that_must_be_refused)} hybrids "
        f"({', '.join(names_of_the_hybrids_that_must_be_refused)}; {', '.join(str(number_of_spliced_wires_that_differ[name]) for name in names_of_the_hybrids_that_must_be_refused)} spliced wires that differ) does not; "
        f"and each of the {number_of_linked_signals_that_are_aliases} linked signals of the {len(families_of_linked_signals)} families (key, digest, signature and relation inputs) has no wire of its own, "
        f"so every link is a constraint; each of the {len(names_of_all_the_inputs_of_the_main_template)} inputs has a wire that some constraint mentions; {time.monotonic() - started:.1f} s")
  evidence[f"every_input_is_used_by_a_constraint_{key_type_name}"] = {"number_of_inputs": len(names_of_all_the_inputs_of_the_main_template)}
  evidence[f"linked_signals_are_aliases_{key_type_name}"] = {
    "number_of_linked_signals_that_are_aliases": number_of_linked_signals_that_are_aliases,
    "numbers_of_signals_by_family": {family.description_of_the_signals: len(family.names_of_the_signals_that_an_honest_symbol_file_has_in_the_family) for family in families_of_linked_signals}}
  evidence[f"splice_test_{key_type_name}"] = {
    "number_of_wires_of_each_block": {block_name: len(wire_numbers_of_the_block) for block_name, wire_numbers_of_the_block in wires_of_each_block.items()},
    "hybrids_refused": names_of_the_hybrids_that_must_be_refused,
    "number_of_wires_spliced": number_of_wires_that_were_spliced, "number_of_spliced_wires_whose_values_differ": number_of_spliced_wires_that_differ}


def run_check_7_the_splice_test(evidence: Dict[str, Any]) -> None:
  print_check_banner(7, NUMBER_OF_CHECKS, "the splice test: the links from the key limbs to their hash, to the signature check and to the leaf, and from the public digest to the signature check, are constraints (links that honest witnesses cannot show); each linked signal is an alias in the compiled circuit; every input is used by a constraint")
  run_the_splice_test_of_a_real_circuit(get_the_compiled_build("real_rsa"), NAME_OF_THE_RSA_KEY_TYPE, random.Random(RANDOM_SEED + 71), evidence, "RSA-2048")
  run_the_splice_test_of_a_real_circuit(get_the_compiled_build("real_p256"), NAME_OF_THE_P256_KEY_TYPE, random.Random(RANDOM_SEED + 72), evidence, "P-256")
  print("      PASS")


CHECKS = [
  ("the_sources_and_the_stub_guard", lambda evidence: run_check_1_the_sources_and_the_stub_guard(evidence)),
  ("the_real_rsa_2048_circuit", lambda evidence: run_check_2_the_real_rsa_circuit(evidence)),
  ("the_stub_builds_against_the_model", lambda evidence: run_check_3_the_stub_builds_against_the_model(evidence)),
  ("the_constraint_system_of_the_stubs", lambda evidence: run_check_4_the_constraint_system_of_the_stubs(evidence)),
  ("the_real_p256_circuit", lambda evidence: run_check_5_the_real_p256_circuit(evidence)),
  ("the_oracle_is_itself_checked", lambda evidence: run_check_6_the_oracle_is_itself_checked(evidence)),
  ("the_splice_test", lambda evidence: run_check_7_the_splice_test(evidence)),
]


def main() -> int:
  arguments = sys.argv[1:]
  keep_the_builds = "--keep-the-builds" in arguments
  selected_check_numbers = [int(argument) for argument in arguments[arguments.index("--only") + 1:] if argument.isdigit()] if "--only" in arguments else list(range(1, NUMBER_OF_CHECKS + 1))
  started = time.time()
  evidence: Dict[str, Any] = {"gate": "C6.2", "checks_run": selected_check_numbers}
  DIRECTORY_FOR_THE_GATES_OWN_BUILDS.mkdir(parents=True, exist_ok=True)
  with concurrent.futures.ThreadPoolExecutor(max_workers=1) as background_compiler:
    if 5 in selected_check_numbers or 7 in selected_check_numbers:
      start_the_compile_of_the_real_p256_circuit_in_the_background(background_compiler)
    for check_number in selected_check_numbers:
      CHECKS[check_number - 1][1](evidence)
  evidence["seconds_whole_gate"] = round(time.time() - started, 1)
  if selected_check_numbers == list(range(1, NUMBER_OF_CHECKS + 1)):
    toolchain.write_evidence_json("phase_c6_2_level_b_circuits_relation_oracle", evidence)
    if not keep_the_builds:
      shutil.rmtree(DIRECTORY_FOR_THE_GATES_OWN_BUILDS, ignore_errors=True)
    print("=== ALL PHASE 6 LEVEL B CIRCUITS RELATION ORACLE (C6.2) CHECKS PASS ===")
  else:
    print(f"=== CHECKS {selected_check_numbers} OF GATE C6.2 PASS (partial run: no evidence file written) ===")
  return 0


if __name__ == "__main__":
  sys.exit(main())
