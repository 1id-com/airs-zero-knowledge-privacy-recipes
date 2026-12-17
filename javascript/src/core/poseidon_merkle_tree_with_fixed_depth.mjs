// Fixed-depth Poseidon Merkle tree of the recipes' lists (and of R8's marks list); mirror of the Python module.
// Conventions: spec/protocol_conventions.json "merkle_tree". Leaves are appended in order; unused leaf positions hold the reserved
// value 0 (a real leaf is never 0); an internal node is H(tree_node label, left, right); a bit of the leaf index is 1 when the node
// on the path is a RIGHT child. Only the used part of each level is stored, the rest comes from the roots of empty subtrees.
import { compute_merkle_tree_node_from_children } from "./hash_uses_with_domain_separation_labels.mjs";
import { raise_unless_canonical_field_element } from "./poseidon_hash_over_bn254_scalar_field.mjs";

export const RESERVED_VALUE_OF_AN_UNUSED_LEAF_POSITION = 0n;
export const MAXIMUM_SUPPORTED_TREE_DEPTH = 32;

export function compute_roots_of_completely_empty_subtrees_by_height(tree_depth) {
  const roots = [RESERVED_VALUE_OF_AN_UNUSED_LEAF_POSITION];
  for (let height = 0; height < tree_depth; height++) { roots.push(compute_merkle_tree_node_from_children(roots[roots.length - 1], roots[roots.length - 1])); }
  return roots;
}

export class PoseidonMerkleTreeWithFixedDepth {
  constructor(tree_depth, leaves) {
    if (!(Number.isInteger(tree_depth) && tree_depth >= 1 && tree_depth <= MAXIMUM_SUPPORTED_TREE_DEPTH)) {
      throw new RangeError(`tree depth must be 1..${MAXIMUM_SUPPORTED_TREE_DEPTH}`);
    }
    if (BigInt(leaves.length) > (1n << BigInt(tree_depth))) { throw new RangeError("more leaves than the tree can hold"); }
    // A 0 inside the list is an entry that was REMOVED (its position is kept so that later entries keep theirs). A publisher refuses to append a real
    // entry equal to 0; here a 0 simply stands for an empty position, and no authentication path is given for it.
    leaves.forEach((leaf, position) => { raise_unless_canonical_field_element(leaf, `leaf ${position}`); });
    this.tree_depth = tree_depth;
    this.number_of_leaves_in_use = leaves.length;
    this.roots_of_empty_subtrees_by_height = compute_roots_of_completely_empty_subtrees_by_height(tree_depth);
    this.stored_levels_from_leaf_level_upwards = [Array.from(leaves)];
    for (let height = 1; height <= tree_depth; height++) {
      const lower_level = this.stored_levels_from_leaf_level_upwards[this.stored_levels_from_leaf_level_upwards.length - 1];
      const empty_root_below = this.roots_of_empty_subtrees_by_height[height - 1];
      const upper_level = [];
      for (let left_position = 0; left_position < lower_level.length; left_position += 2) {
        const right_child = left_position + 1 < lower_level.length ? lower_level[left_position + 1] : empty_root_below;
        upper_level.push(compute_merkle_tree_node_from_children(lower_level[left_position], right_child));
      }
      this.stored_levels_from_leaf_level_upwards.push(upper_level);
    }
    const top_level = this.stored_levels_from_leaf_level_upwards[this.stored_levels_from_leaf_level_upwards.length - 1];
    this.root = top_level.length > 0 ? top_level[0] : this.roots_of_empty_subtrees_by_height[tree_depth];
  }

  node_at(height, position) {
    const stored_level = this.stored_levels_from_leaf_level_upwards[height];
    return position < stored_level.length ? stored_level[position] : this.roots_of_empty_subtrees_by_height[height];
  }

  authentication_path_for_leaf_index(leaf_index) {
    if (!(Number.isInteger(leaf_index) && leaf_index >= 0 && leaf_index < this.number_of_leaves_in_use)) { throw new RangeError("leaf index is not that of a leaf in use"); }
    if (this.stored_levels_from_leaf_level_upwards[0][leaf_index] === RESERVED_VALUE_OF_AN_UNUSED_LEAF_POSITION) {
      throw new RangeError("that position is empty (its entry was removed): there is no membership path for it");
    }
    const sibling_hashes_from_leaf_level_upwards = [];
    const leaf_index_bits_from_leaf_level_upwards = [];
    let position = leaf_index;
    for (let height = 0; height < this.tree_depth; height++) {
      sibling_hashes_from_leaf_level_upwards.push(this.node_at(height, position ^ 1));
      leaf_index_bits_from_leaf_level_upwards.push(position & 1);
      position >>= 1;
    }
    return { sibling_hashes_from_leaf_level_upwards, leaf_index_bits_from_leaf_level_upwards };
  }
}

export function compute_merkle_root_from_leaf_and_authentication_path(leaf, authentication_path) {
  let current = leaf;
  const siblings = authentication_path.sibling_hashes_from_leaf_level_upwards;
  const bits = authentication_path.leaf_index_bits_from_leaf_level_upwards;
  if (siblings.length !== bits.length) { throw new RangeError("path arrays differ in length"); }
  for (let level = 0; level < siblings.length; level++) {
    if (bits[level] !== 0 && bits[level] !== 1) { throw new RangeError("index bit must be 0 or 1"); }
    current = bits[level] === 1 ? compute_merkle_tree_node_from_children(siblings[level], current) : compute_merkle_tree_node_from_children(current, siblings[level]);
  }
  return current;
}
