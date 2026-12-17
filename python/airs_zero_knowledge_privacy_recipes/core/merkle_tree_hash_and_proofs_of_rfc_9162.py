"""The Merkle tree of RFC 9162 (Certificate Transparency 2.0), Section 2.1: the tree hash, inclusion proofs and consistency proofs, with SHA-256. The building block of the append-only
log of recipe R14 (sealed evidence). This is NOT the Poseidon tree of the agents' lists (core/poseidon_merkle_tree_with_fixed_depth.py): that one is made for a zero-knowledge circuit;
this one is made to be audited by anybody with a hash function, and its shape depends only on the number of leaves.

    leaf hash   = SHA-256(0x00 || leaf data)           node hash = SHA-256(0x01 || left || right)           hash of the empty tree = SHA-256("")
    the left subtree of a tree of n > 1 leaves holds the largest power of two that is smaller than n leaves (RFC 9162 Section 2.1.1)

`AppendOnlyRfc9162MerkleTreeKeepingEveryLeafHash` is the log's own tree: it appends leaves and makes proofs for ANY earlier size (a log must answer for old tree heads too). The two
verifiers are plain functions on hashes (a client needs no tree). The verification steps follow the numbered steps of RFC 9162 Sections 2.1.3.2 and 2.1.4.2.

Oracles (gate C7.6): an independent recursive implementation written from the definitions of Section 2.1 (not from this file) that works on lists of leaf data and slices them, every size
from 1 to 17, every inclusion proof, every consistency proof between every pair of sizes up to 17 (a data-free recursive reconstruction gives the verdict on damaged proofs: a proof whose shape fits two
sizes, such as the proof of 1 to 3 that also fits 1 to 4, is accepted for both by the verification steps of the RFC, so a verifier binds the sizes only through the signed tree head); and the seven-leaf
example of Section 2.1.5 with its named nodes.

Not constant-time and not hardened against a malicious LOG operator beyond the verification steps of the RFC (a client must also check the signed tree head: recipe R14).
"""
from __future__ import annotations

import hashlib
import hmac
from typing import Dict, List, Sequence, Tuple

HASH_OCTET_COUNT_OF_AN_RFC_9162_TREE = 32
PREFIX_OCTET_OF_A_LEAF_HASH = b"\x00"
PREFIX_OCTET_OF_A_NODE_HASH = b"\x01"


class Rfc9162TreeRefused(Exception):
  """A request that cannot be answered (an index or size outside the tree). `reason_code` is a short stable word; messages never contain secrets (a tree holds only hashes)."""

  def __init__(self, reason_code: str, safe_message: str) -> None:
    super().__init__(f"{reason_code}: {safe_message}")
    self.reason_code = reason_code
    self.safe_message = safe_message


def hash_the_data_of_one_leaf_of_an_rfc_9162_tree(leaf_data_octets: bytes) -> bytes:
  return hashlib.sha256(PREFIX_OCTET_OF_A_LEAF_HASH + bytes(leaf_data_octets)).digest()


def hash_two_child_nodes_of_an_rfc_9162_tree(left_child_hash: bytes, right_child_hash: bytes) -> bytes:
  return hashlib.sha256(PREFIX_OCTET_OF_A_NODE_HASH + bytes(left_child_hash) + bytes(right_child_hash)).digest()


def compute_the_hash_of_the_empty_rfc_9162_tree() -> bytes:
  return hashlib.sha256(b"").digest()


def find_the_largest_power_of_two_that_is_smaller_than(leaf_count_above_one: int) -> int:
  if leaf_count_above_one < 2:
    raise ValueError("a split exists only for more than one leaf")
  return 1 << ((leaf_count_above_one - 1).bit_length() - 1)


class AppendOnlyRfc9162MerkleTreeKeepingEveryLeafHash:
  """Appends leaves (their data is hashed at once; the data itself is not kept here) and answers tree hashes, inclusion proofs and consistency proofs for every size up to the
  current one. Hashes of sub-ranges are remembered: a range of an append-only tree never changes once all its leaves exist."""

  def __init__(self) -> None:
    self._leaf_hashes: List[bytes] = []
    self._remembered_hashes_of_leaf_ranges: Dict[Tuple[int, int], bytes] = {}

  @property
  def number_of_leaves(self) -> int:
    return len(self._leaf_hashes)

  def append_the_data_of_one_leaf_and_return_its_index(self, leaf_data_octets: bytes) -> int:
    self._leaf_hashes.append(hash_the_data_of_one_leaf_of_an_rfc_9162_tree(leaf_data_octets))
    return len(self._leaf_hashes) - 1

  def get_the_leaf_hash_at_an_index(self, leaf_index: int) -> bytes:
    if not isinstance(leaf_index, int) or isinstance(leaf_index, bool) or not (0 <= leaf_index < len(self._leaf_hashes)):
      raise Rfc9162TreeRefused("leaf_index_out_of_range", "there is no leaf at this index")
    return self._leaf_hashes[leaf_index]

  def _hash_of_the_leaf_range(self, range_start: int, range_end: int) -> bytes:
    # MTH of the sub-list D[range_start:range_end] (recursion of RFC 9162 Section 2.1.1; the range is never empty here)
    leaf_count_of_the_range = range_end - range_start
    if leaf_count_of_the_range == 1:
      return self._leaf_hashes[range_start]
    remembered = self._remembered_hashes_of_leaf_ranges.get((range_start, range_end))
    if remembered is not None:
      return remembered
    left_leaf_count = find_the_largest_power_of_two_that_is_smaller_than(leaf_count_of_the_range)
    computed = hash_two_child_nodes_of_an_rfc_9162_tree(self._hash_of_the_leaf_range(range_start, range_start + left_leaf_count),
                                                        self._hash_of_the_leaf_range(range_start + left_leaf_count, range_end))
    self._remembered_hashes_of_leaf_ranges[(range_start, range_end)] = computed
    return computed

  def compute_the_tree_hash_of_the_first_leaves(self, tree_size: int) -> bytes:
    """The root hash of the tree as it was when it had `tree_size` leaves (0 gives the hash of the empty string)."""
    if not isinstance(tree_size, int) or isinstance(tree_size, bool) or not (0 <= tree_size <= len(self._leaf_hashes)):
      raise Rfc9162TreeRefused("tree_size_out_of_range", "the tree never had this many leaves")
    if tree_size == 0:
      return compute_the_hash_of_the_empty_rfc_9162_tree()
    return self._hash_of_the_leaf_range(0, tree_size)

  def make_an_inclusion_proof_for_a_leaf_in_a_tree_of_a_given_size(self, leaf_index: int, tree_size: int) -> List[bytes]:
    """PATH(m, D_n) of RFC 9162 Section 2.1.3.1 for leaf `leaf_index` (m) in the tree of the first `tree_size` leaves (n)."""
    if not isinstance(tree_size, int) or isinstance(tree_size, bool) or not (1 <= tree_size <= len(self._leaf_hashes)):
      raise Rfc9162TreeRefused("tree_size_out_of_range", "the tree never had this many leaves")
    if not isinstance(leaf_index, int) or isinstance(leaf_index, bool) or not (0 <= leaf_index < tree_size):
      raise Rfc9162TreeRefused("leaf_index_out_of_range", "the leaf index is not below the tree size")
    return self._inclusion_path_in_a_range(leaf_index, 0, tree_size)

  def _inclusion_path_in_a_range(self, leaf_index: int, range_start: int, range_end: int) -> List[bytes]:
    leaf_count_of_the_range = range_end - range_start
    if leaf_count_of_the_range == 1:
      return []
    left_leaf_count = find_the_largest_power_of_two_that_is_smaller_than(leaf_count_of_the_range)
    if leaf_index - range_start < left_leaf_count:
      return self._inclusion_path_in_a_range(leaf_index, range_start, range_start + left_leaf_count) + [self._hash_of_the_leaf_range(range_start + left_leaf_count, range_end)]
    return self._inclusion_path_in_a_range(leaf_index, range_start + left_leaf_count, range_end) + [self._hash_of_the_leaf_range(range_start, range_start + left_leaf_count)]

  def make_a_consistency_proof_between_two_tree_sizes(self, first_tree_size: int, second_tree_size: int) -> List[bytes]:
    """PROOF(m, D_n) of RFC 9162 Section 2.1.4.1 for 0 < m = first_tree_size < n = second_tree_size <= the number of leaves. For m = n the proof is empty (the RFC does not define
    that case; a verifier that is given two equal sizes compares the two hashes)."""
    for size in (first_tree_size, second_tree_size):
      if not isinstance(size, int) or isinstance(size, bool):
        raise Rfc9162TreeRefused("tree_size_out_of_range", "a tree size is a whole number")
    if not (1 <= first_tree_size <= second_tree_size <= len(self._leaf_hashes)):
      raise Rfc9162TreeRefused("tree_size_out_of_range", "the sizes must satisfy 1 <= first <= second <= the number of leaves")
    if first_tree_size == second_tree_size:
      return []
    return self._subproof_in_a_range(first_tree_size, 0, second_tree_size, True)

  def _subproof_in_a_range(self, first_tree_leaf_count: int, range_start: int, range_end: int, the_first_tree_is_a_complete_subtree_whose_hash_is_known: bool) -> List[bytes]:
    leaf_count_of_the_range = range_end - range_start
    if first_tree_leaf_count == leaf_count_of_the_range:
      return [] if the_first_tree_is_a_complete_subtree_whose_hash_is_known else [self._hash_of_the_leaf_range(range_start, range_end)]
    left_leaf_count = find_the_largest_power_of_two_that_is_smaller_than(leaf_count_of_the_range)
    if first_tree_leaf_count <= left_leaf_count:
      return (self._subproof_in_a_range(first_tree_leaf_count, range_start, range_start + left_leaf_count, the_first_tree_is_a_complete_subtree_whose_hash_is_known) +
              [self._hash_of_the_leaf_range(range_start + left_leaf_count, range_end)])
    return (self._subproof_in_a_range(first_tree_leaf_count - left_leaf_count, range_start + left_leaf_count, range_end, False) +
            [self._hash_of_the_leaf_range(range_start, range_start + left_leaf_count)])


def _are_equal_hashes(first_hash: bytes, second_hash: bytes) -> bool:
  return isinstance(first_hash, (bytes, bytearray)) and isinstance(second_hash, (bytes, bytearray)) and hmac.compare_digest(bytes(first_hash), bytes(second_hash))


def _is_a_valid_list_of_hashes(hashes: object) -> bool:
  return isinstance(hashes, (list, tuple)) and all(isinstance(one_hash, (bytes, bytearray)) and len(one_hash) == HASH_OCTET_COUNT_OF_AN_RFC_9162_TREE for one_hash in hashes)


def verify_an_inclusion_proof_of_rfc_9162(leaf_hash: bytes, leaf_index: int, tree_size: int, inclusion_path: Sequence[bytes], root_hash: bytes) -> bool:
  """The numbered steps of RFC 9162 Section 2.1.3.2. `leaf_hash` is the LEAF HASH (SHA-256(0x00 || data)). Returns False (never raises) for anything that does not prove inclusion."""
  if not isinstance(leaf_index, int) or isinstance(leaf_index, bool) or not isinstance(tree_size, int) or isinstance(tree_size, bool):
    return False
  if not (isinstance(leaf_hash, (bytes, bytearray)) and len(leaf_hash) == HASH_OCTET_COUNT_OF_AN_RFC_9162_TREE and _is_a_valid_list_of_hashes(inclusion_path)):
    return False
  if not (isinstance(root_hash, (bytes, bytearray)) and len(root_hash) == HASH_OCTET_COUNT_OF_AN_RFC_9162_TREE):
    return False
  if leaf_index < 0 or tree_size < 1 or leaf_index >= tree_size:  # step 1 (a tree of size 0 has no leaf)
    return False
  running_index = leaf_index                          # step 2: fn
  last_index_in_the_tree = tree_size - 1              # step 2: sn
  running_hash = bytes(leaf_hash)                     # step 3: r
  for path_hash in inclusion_path:                    # step 4
    if last_index_in_the_tree == 0:                   # step 4a
      return False
    if (running_index & 1) == 1 or running_index == last_index_in_the_tree:         # step 4b
      running_hash = hash_two_child_nodes_of_an_rfc_9162_tree(bytes(path_hash), running_hash)
      if (running_index & 1) == 0:
        while (running_index & 1) == 0 and running_index != 0:
          running_index >>= 1
          last_index_in_the_tree >>= 1
    else:
      running_hash = hash_two_child_nodes_of_an_rfc_9162_tree(running_hash, bytes(path_hash))
    running_index >>= 1                               # step 4c
    last_index_in_the_tree >>= 1
  return last_index_in_the_tree == 0 and _are_equal_hashes(running_hash, root_hash)  # step 5


def verify_a_consistency_proof_of_rfc_9162(first_tree_size: int, second_tree_size: int, first_root_hash: bytes, second_root_hash: bytes, consistency_path: Sequence[bytes]) -> bool:
  """The numbered steps of RFC 9162 Section 2.1.4.2 for 0 < first < second. For first = second (not defined by the RFC) the proof must be empty and the two roots equal. Returns False
  (never raises) for anything that does not prove that the larger tree extends the smaller one."""
  if not isinstance(first_tree_size, int) or isinstance(first_tree_size, bool) or not isinstance(second_tree_size, int) or isinstance(second_tree_size, bool):
    return False
  if not (_is_a_valid_list_of_hashes(consistency_path) and isinstance(first_root_hash, (bytes, bytearray)) and isinstance(second_root_hash, (bytes, bytearray))):
    return False
  if len(first_root_hash) != HASH_OCTET_COUNT_OF_AN_RFC_9162_TREE or len(second_root_hash) != HASH_OCTET_COUNT_OF_AN_RFC_9162_TREE:
    return False
  if first_tree_size < 1 or second_tree_size < first_tree_size:
    return False
  if first_tree_size == second_tree_size:
    return len(consistency_path) == 0 and _are_equal_hashes(first_root_hash, second_root_hash)
  path = [bytes(one_hash) for one_hash in consistency_path]
  if len(path) == 0:                                  # step 1
    return False
  if (first_tree_size & (first_tree_size - 1)) == 0:  # step 2: an exact power of two
    path.insert(0, bytes(first_root_hash))
  first_index = first_tree_size - 1                   # step 3: fn
  second_index = second_tree_size - 1                 # step 3: sn
  while (first_index & 1) == 1:                       # step 4
    first_index >>= 1
    second_index >>= 1
  first_running_hash = second_running_hash = path[0]  # step 5: fr, sr
  for path_hash in path[1:]:                          # step 6
    if second_index == 0:                             # step 6a
      return False
    if (first_index & 1) == 1 or first_index == second_index:                       # step 6b
      first_running_hash = hash_two_child_nodes_of_an_rfc_9162_tree(path_hash, first_running_hash)
      second_running_hash = hash_two_child_nodes_of_an_rfc_9162_tree(path_hash, second_running_hash)
      if (first_index & 1) == 0:
        while (first_index & 1) == 0 and first_index != 0:
          first_index >>= 1
          second_index >>= 1
    else:
      second_running_hash = hash_two_child_nodes_of_an_rfc_9162_tree(second_running_hash, path_hash)
    first_index >>= 1                                 # step 6c
    second_index >>= 1
  return second_index == 0 and _are_equal_hashes(first_running_hash, first_root_hash) and _are_equal_hashes(second_running_hash, second_root_hash)  # step 7
