// The Merkle tree of RFC 9162 (Certificate Transparency 2.0), Section 2.1: tree hash, inclusion proofs and consistency proofs with SHA-256 (recipe R14, sealed evidence).
// Mirror of the Python module of the same name; see it for the full explanation. Hashes are Buffers (Uint8Array values are accepted and copied); sizes and indices are JavaScript numbers
// (safe integers). The two verifiers return false and never throw for anything that does not prove inclusion or consistency.
import { createHash, timingSafeEqual } from "node:crypto";

export const HASH_OCTET_COUNT_OF_AN_RFC_9162_TREE = 32;
const PREFIX_OCTET_OF_A_LEAF_HASH = Buffer.from([0]);
const PREFIX_OCTET_OF_A_NODE_HASH = Buffer.from([1]);

export class Rfc9162TreeRefused extends Error {
  // A request that cannot be answered (an index or size outside the tree). `reason_code` is a short stable word (the same words as in the Python module).
  constructor(reason_code, safe_message) {
    super(`${reason_code}: ${safe_message}`);
    this.name = "Rfc9162TreeRefused";
    this.reason_code = reason_code;
    this.safe_message = safe_message;
  }
}

export function hash_the_data_of_one_leaf_of_an_rfc_9162_tree(leaf_data_octets) {
  return createHash("sha256").update(PREFIX_OCTET_OF_A_LEAF_HASH).update(leaf_data_octets).digest();
}

export function hash_two_child_nodes_of_an_rfc_9162_tree(left_child_hash, right_child_hash) {
  return createHash("sha256").update(PREFIX_OCTET_OF_A_NODE_HASH).update(left_child_hash).update(right_child_hash).digest();
}

export function compute_the_hash_of_the_empty_rfc_9162_tree() {
  return createHash("sha256").update(Buffer.alloc(0)).digest();
}

export function find_the_largest_power_of_two_that_is_smaller_than(leaf_count_above_one) {
  if (!Number.isSafeInteger(leaf_count_above_one) || leaf_count_above_one < 2) { throw new RangeError("a split exists only for more than one leaf"); }
  let power = 1;
  while (power * 2 < leaf_count_above_one) { power *= 2; }
  return power;
}

function is_a_whole_number(value) {
  return typeof value === "number" && Number.isSafeInteger(value);
}

export class AppendOnlyRfc9162MerkleTreeKeepingEveryLeafHash {
  // Appends leaves (their data is hashed at once; the data itself is not kept here) and answers tree hashes, inclusion proofs and consistency proofs for every size up to the current one.
  constructor() {
    this._leaf_hashes = [];
    this._remembered_hashes_of_leaf_ranges = new Map();
  }

  get number_of_leaves() {
    return this._leaf_hashes.length;
  }

  append_the_data_of_one_leaf_and_return_its_index(leaf_data_octets) {
    this._leaf_hashes.push(hash_the_data_of_one_leaf_of_an_rfc_9162_tree(leaf_data_octets));
    return this._leaf_hashes.length - 1;
  }

  get_the_leaf_hash_at_an_index(leaf_index) {
    if (!is_a_whole_number(leaf_index) || leaf_index < 0 || leaf_index >= this._leaf_hashes.length) { throw new Rfc9162TreeRefused("leaf_index_out_of_range", "there is no leaf at this index"); }
    return this._leaf_hashes[leaf_index];
  }

  _hash_of_the_leaf_range(range_start, range_end) {
    // MTH of the sub-list D[range_start:range_end] (recursion of RFC 9162 Section 2.1.1; the range is never empty here)
    const leaf_count_of_the_range = range_end - range_start;
    if (leaf_count_of_the_range === 1) { return this._leaf_hashes[range_start]; }
    const key = `${range_start}:${range_end}`;
    const remembered = this._remembered_hashes_of_leaf_ranges.get(key);
    if (remembered !== undefined) { return remembered; }
    const left_leaf_count = find_the_largest_power_of_two_that_is_smaller_than(leaf_count_of_the_range);
    const computed = hash_two_child_nodes_of_an_rfc_9162_tree(this._hash_of_the_leaf_range(range_start, range_start + left_leaf_count),
                                                              this._hash_of_the_leaf_range(range_start + left_leaf_count, range_end));
    this._remembered_hashes_of_leaf_ranges.set(key, computed);
    return computed;
  }

  compute_the_tree_hash_of_the_first_leaves(tree_size) {
    // The root hash of the tree as it was when it had `tree_size` leaves (0 gives the hash of the empty string).
    if (!is_a_whole_number(tree_size) || tree_size < 0 || tree_size > this._leaf_hashes.length) { throw new Rfc9162TreeRefused("tree_size_out_of_range", "the tree never had this many leaves"); }
    if (tree_size === 0) { return compute_the_hash_of_the_empty_rfc_9162_tree(); }
    return this._hash_of_the_leaf_range(0, tree_size);
  }

  make_an_inclusion_proof_for_a_leaf_in_a_tree_of_a_given_size(leaf_index, tree_size) {
    // PATH(m, D_n) of RFC 9162 Section 2.1.3.1.
    if (!is_a_whole_number(tree_size) || tree_size < 1 || tree_size > this._leaf_hashes.length) { throw new Rfc9162TreeRefused("tree_size_out_of_range", "the tree never had this many leaves"); }
    if (!is_a_whole_number(leaf_index) || leaf_index < 0 || leaf_index >= tree_size) { throw new Rfc9162TreeRefused("leaf_index_out_of_range", "the leaf index is not below the tree size"); }
    return this._inclusion_path_in_a_range(leaf_index, 0, tree_size);
  }

  _inclusion_path_in_a_range(leaf_index, range_start, range_end) {
    const leaf_count_of_the_range = range_end - range_start;
    if (leaf_count_of_the_range === 1) { return []; }
    const left_leaf_count = find_the_largest_power_of_two_that_is_smaller_than(leaf_count_of_the_range);
    if (leaf_index - range_start < left_leaf_count) {
      return [...this._inclusion_path_in_a_range(leaf_index, range_start, range_start + left_leaf_count), this._hash_of_the_leaf_range(range_start + left_leaf_count, range_end)];
    }
    return [...this._inclusion_path_in_a_range(leaf_index, range_start + left_leaf_count, range_end), this._hash_of_the_leaf_range(range_start, range_start + left_leaf_count)];
  }

  make_a_consistency_proof_between_two_tree_sizes(first_tree_size, second_tree_size) {
    // PROOF(m, D_n) of RFC 9162 Section 2.1.4.1 for 0 < m = first_tree_size < n = second_tree_size <= the number of leaves; for m = n the proof is empty.
    if (!is_a_whole_number(first_tree_size) || !is_a_whole_number(second_tree_size)) { throw new Rfc9162TreeRefused("tree_size_out_of_range", "a tree size is a whole number"); }
    if (!(first_tree_size >= 1 && first_tree_size <= second_tree_size && second_tree_size <= this._leaf_hashes.length)) {
      throw new Rfc9162TreeRefused("tree_size_out_of_range", "the sizes must satisfy 1 <= first <= second <= the number of leaves");
    }
    if (first_tree_size === second_tree_size) { return []; }
    return this._subproof_in_a_range(first_tree_size, 0, second_tree_size, true);
  }

  _subproof_in_a_range(first_tree_leaf_count, range_start, range_end, the_first_tree_is_a_complete_subtree_whose_hash_is_known) {
    const leaf_count_of_the_range = range_end - range_start;
    if (first_tree_leaf_count === leaf_count_of_the_range) {
      return the_first_tree_is_a_complete_subtree_whose_hash_is_known ? [] : [this._hash_of_the_leaf_range(range_start, range_end)];
    }
    const left_leaf_count = find_the_largest_power_of_two_that_is_smaller_than(leaf_count_of_the_range);
    if (first_tree_leaf_count <= left_leaf_count) {
      return [...this._subproof_in_a_range(first_tree_leaf_count, range_start, range_start + left_leaf_count, the_first_tree_is_a_complete_subtree_whose_hash_is_known),
              this._hash_of_the_leaf_range(range_start + left_leaf_count, range_end)];
    }
    return [...this._subproof_in_a_range(first_tree_leaf_count - left_leaf_count, range_start + left_leaf_count, range_end, false), this._hash_of_the_leaf_range(range_start, range_start + left_leaf_count)];
  }
}

function is_a_hash_of_the_right_length(value) {
  return (Buffer.isBuffer(value) || value instanceof Uint8Array) && value.length === HASH_OCTET_COUNT_OF_AN_RFC_9162_TREE;
}

function are_equal_hashes(first_hash, second_hash) {
  return is_a_hash_of_the_right_length(first_hash) && is_a_hash_of_the_right_length(second_hash) && timingSafeEqual(Buffer.from(first_hash), Buffer.from(second_hash));
}

export function verify_an_inclusion_proof_of_rfc_9162(leaf_hash, leaf_index, tree_size, inclusion_path, root_hash) {
  // The numbered steps of RFC 9162 Section 2.1.3.2. `leaf_hash` is the LEAF HASH (SHA-256(0x00 || data)).
  if (!is_a_whole_number(leaf_index) || !is_a_whole_number(tree_size)) { return false; }
  if (!is_a_hash_of_the_right_length(leaf_hash) || !is_a_hash_of_the_right_length(root_hash) || !Array.isArray(inclusion_path) || !inclusion_path.every(is_a_hash_of_the_right_length)) { return false; }
  if (leaf_index < 0 || tree_size < 1 || leaf_index >= tree_size) { return false; } // step 1
  let running_index = BigInt(leaf_index);                  // step 2: fn
  let last_index_in_the_tree = BigInt(tree_size - 1);      // step 2: sn
  let running_hash = Buffer.from(leaf_hash);               // step 3: r
  for (const path_hash of inclusion_path) {                // step 4
    if (last_index_in_the_tree === 0n) { return false; }   // step 4a
    if ((running_index & 1n) === 1n || running_index === last_index_in_the_tree) { // step 4b
      running_hash = hash_two_child_nodes_of_an_rfc_9162_tree(path_hash, running_hash);
      if ((running_index & 1n) === 0n) {
        while ((running_index & 1n) === 0n && running_index !== 0n) {
          running_index >>= 1n;
          last_index_in_the_tree >>= 1n;
        }
      }
    } else {
      running_hash = hash_two_child_nodes_of_an_rfc_9162_tree(running_hash, path_hash);
    }
    running_index >>= 1n;                                  // step 4c
    last_index_in_the_tree >>= 1n;
  }
  return last_index_in_the_tree === 0n && are_equal_hashes(running_hash, root_hash); // step 5
}

export function verify_a_consistency_proof_of_rfc_9162(first_tree_size, second_tree_size, first_root_hash, second_root_hash, consistency_path) {
  // The numbered steps of RFC 9162 Section 2.1.4.2 for 0 < first < second. For first = second (not defined by the RFC) the proof must be empty and the two roots equal.
  if (!is_a_whole_number(first_tree_size) || !is_a_whole_number(second_tree_size)) { return false; }
  if (!Array.isArray(consistency_path) || !consistency_path.every(is_a_hash_of_the_right_length) || !is_a_hash_of_the_right_length(first_root_hash) || !is_a_hash_of_the_right_length(second_root_hash)) { return false; }
  if (first_tree_size < 1 || second_tree_size < first_tree_size) { return false; }
  if (first_tree_size === second_tree_size) { return consistency_path.length === 0 && are_equal_hashes(first_root_hash, second_root_hash); }
  const path = consistency_path.map((one_hash) => Buffer.from(one_hash));
  if (path.length === 0) { return false; }                  // step 1
  if ((BigInt(first_tree_size) & BigInt(first_tree_size - 1)) === 0n) { path.unshift(Buffer.from(first_root_hash)); } // step 2: an exact power of two
  let first_index = BigInt(first_tree_size - 1);             // step 3: fn
  let second_index = BigInt(second_tree_size - 1);           // step 3: sn
  while ((first_index & 1n) === 1n) {                        // step 4
    first_index >>= 1n;
    second_index >>= 1n;
  }
  let first_running_hash = path[0];                          // step 5: fr
  let second_running_hash = path[0];                         // step 5: sr
  for (const path_hash of path.slice(1)) {                   // step 6
    if (second_index === 0n) { return false; }              // step 6a
    if ((first_index & 1n) === 1n || first_index === second_index) {                  // step 6b
      first_running_hash = hash_two_child_nodes_of_an_rfc_9162_tree(path_hash, first_running_hash);
      second_running_hash = hash_two_child_nodes_of_an_rfc_9162_tree(path_hash, second_running_hash);
      if ((first_index & 1n) === 0n) {
        while ((first_index & 1n) === 0n && first_index !== 0n) {
          first_index >>= 1n;
          second_index >>= 1n;
        }
      }
    } else {
      second_running_hash = hash_two_child_nodes_of_an_rfc_9162_tree(second_running_hash, path_hash);
    }
    first_index >>= 1n;                                      // step 6c
    second_index >>= 1n;
  }
  return second_index === 0n && are_equal_hashes(first_running_hash, first_root_hash) && are_equal_hashes(second_running_hash, second_root_hash); // step 7
}
