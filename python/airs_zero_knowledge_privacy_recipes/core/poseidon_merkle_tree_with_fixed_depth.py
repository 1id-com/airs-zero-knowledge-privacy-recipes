"""Fixed-depth Poseidon Merkle tree of the recipes' lists (and of R8's marks list).

Conventions (frozen in spec/protocol_conventions.json "merkle_tree"; DECISIONS F14): leaves are appended in order; unused leaf positions hold the
reserved value 0 (so a real leaf may never be 0; a 0 inside the list is an entry that was removed); an internal node is H(tree_node label, left, right); a bit of the leaf index
is 1 when the node on the path is a RIGHT child. Only the used part of each level is stored, the rest comes from the roots of
empty subtrees, so a depth-20 tree of 100 entries costs 100 + 50 + 25 + ... hashes, not a million.
"""
from __future__ import annotations

from typing import List, NamedTuple, Sequence

from .hash_uses_with_domain_separation_labels import compute_merkle_tree_node_from_children
from .poseidon_hash_over_bn254_scalar_field import raise_unless_canonical_field_element

RESERVED_VALUE_OF_AN_UNUSED_LEAF_POSITION = 0
MAXIMUM_SUPPORTED_TREE_DEPTH = 32


class MerkleAuthenticationPath(NamedTuple):
  sibling_hashes_from_leaf_level_upwards: List[int]
  leaf_index_bits_from_leaf_level_upwards: List[int]  # 1 means: the path node at that level is a RIGHT child


def compute_roots_of_completely_empty_subtrees_by_height(tree_depth: int) -> List[int]:
  roots = [RESERVED_VALUE_OF_AN_UNUSED_LEAF_POSITION]
  for _ in range(tree_depth):
    roots.append(compute_merkle_tree_node_from_children(roots[-1], roots[-1]))
  return roots


class PoseidonMerkleTreeWithFixedDepth:
  def __init__(self, tree_depth: int, leaves: Sequence[int]):
    if not (1 <= tree_depth <= MAXIMUM_SUPPORTED_TREE_DEPTH):
      raise ValueError(f"tree depth must be 1..{MAXIMUM_SUPPORTED_TREE_DEPTH}")
    if len(leaves) > (1 << tree_depth):
      raise ValueError("more leaves than the tree can hold")
    for position, leaf in enumerate(leaves):
      # A 0 inside the list is an entry that was REMOVED (its position is kept so that later entries keep theirs). A publisher refuses to append a real
      # entry equal to 0; here a 0 simply stands for an empty position, and no authentication path is given for it.
      raise_unless_canonical_field_element(leaf, f"leaf {position}")
    self.tree_depth = tree_depth
    self.number_of_leaves_in_use = len(leaves)
    self.roots_of_empty_subtrees_by_height = compute_roots_of_completely_empty_subtrees_by_height(tree_depth)
    self.stored_levels_from_leaf_level_upwards: List[List[int]] = [list(leaves)]
    for height in range(1, tree_depth + 1):
      lower_level = self.stored_levels_from_leaf_level_upwards[-1]
      empty_root_below = self.roots_of_empty_subtrees_by_height[height - 1]
      upper_level = []
      for left_position in range(0, len(lower_level), 2):
        right_child = lower_level[left_position + 1] if left_position + 1 < len(lower_level) else empty_root_below
        upper_level.append(compute_merkle_tree_node_from_children(lower_level[left_position], right_child))
      self.stored_levels_from_leaf_level_upwards.append(upper_level)
    top_level = self.stored_levels_from_leaf_level_upwards[-1]
    self.root = top_level[0] if top_level else self.roots_of_empty_subtrees_by_height[tree_depth]

  def _node_at(self, height: int, position: int) -> int:
    stored_level = self.stored_levels_from_leaf_level_upwards[height]
    return stored_level[position] if position < len(stored_level) else self.roots_of_empty_subtrees_by_height[height]

  def authentication_path_for_leaf_index(self, leaf_index: int) -> MerkleAuthenticationPath:
    if not (0 <= leaf_index < self.number_of_leaves_in_use):
      raise ValueError("leaf index is not that of a leaf in use")
    if self.stored_levels_from_leaf_level_upwards[0][leaf_index] == RESERVED_VALUE_OF_AN_UNUSED_LEAF_POSITION:
      raise ValueError("that position is empty (its entry was removed): there is no membership path for it")
    siblings, index_bits = [], []
    position = leaf_index
    for height in range(self.tree_depth):
      siblings.append(self._node_at(height, position ^ 1))
      index_bits.append(position & 1)
      position >>= 1
    return MerkleAuthenticationPath(siblings, index_bits)


def compute_merkle_root_from_leaf_and_authentication_path(leaf: int, authentication_path: MerkleAuthenticationPath) -> int:
  current = leaf
  if len(authentication_path.sibling_hashes_from_leaf_level_upwards) != len(authentication_path.leaf_index_bits_from_leaf_level_upwards):
    raise ValueError("path arrays differ in length")
  for sibling, bit in zip(authentication_path.sibling_hashes_from_leaf_level_upwards, authentication_path.leaf_index_bits_from_leaf_level_upwards):
    if type(bit) is not int or bit not in (0, 1):  # exactly the integers 0 and 1 (not True/False), as in the JavaScript module
      raise ValueError("index bit must be 0 or 1")
    current = compute_merkle_tree_node_from_children(sibling, current) if bit else compute_merkle_tree_node_from_children(current, sibling)
  return current
