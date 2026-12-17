pragma circom 2.0.0;

// Shared circuit templates of the recipes R1, R2, R3 (and the building blocks of R4, R5, R8).
// Relation (draft Appendix B, "Nickname, Club Card, One Per Unit"):
//   public inputs: scope, challenge; public outputs: list_root, nickname; private inputs: secret and the Merkle path of the entry.
//   entry = H(label_entry, P(secret)); the path leads from the entry to list_root; nickname = H(label_nickname, scope, secret).
// All labels and curve constants come from the GENERATED file airs_spec_constants.circom (spec/*.json is the single source).

include "circomlib/circuits/poseidon.circom";
include "circomlib/circuits/bitify.circom";
include "circomlib/circuits/comparators.circom";
include "circomlib/circuits/compconstant.circom";
include "circomlib/circuits/escalarmulfix.circom";
include "circomlib/circuits/switcher.circom";
include "airs_spec_constants.circom";

// P(secret) = secret * Base8 on Baby Jubjub, for a CANONICAL secret only: 1 <= secret <= l - 1.
// circomlib's BabyPbk accepts any 253-bit input, so secret and secret + l would give one public key but two different nicknames
// (hazard shown by gate P-1.3). The range check lives here, and the circuit's accepted secrets equal exactly the ones that the
// Python and JavaScript key functions accept.
template AirsBabyJubjubPublicKeyFromCanonicalSecret() {
  signal input secret;
  signal output public_key_x;
  signal output public_key_y;

  component secret_bits = Num2Bits(253);
  secret_bits.in <== secret;

  // CompConstant(c) outputs 1 when its 254-bit input is greater than c; the secret must not be greater than l - 1.
  component secret_is_greater_than_l_minus_one = CompConstant(airs_baby_jubjub_prime_subgroup_order_l_minus_one());
  for (var bit_position = 0; bit_position < 253; bit_position++) {
    secret_is_greater_than_l_minus_one.in[bit_position] <== secret_bits.out[bit_position];
  }
  secret_is_greater_than_l_minus_one.in[253] <== 0;
  secret_is_greater_than_l_minus_one.out === 0;

  component secret_is_zero = IsZero();
  secret_is_zero.in <== secret;
  secret_is_zero.out === 0;

  var base8[2] = [airs_baby_jubjub_base8_x(), airs_baby_jubjub_base8_y()];
  component multiply_base8_by_secret = EscalarMulFix(253, base8);
  for (var bit_position = 0; bit_position < 253; bit_position++) {
    multiply_base8_by_secret.e[bit_position] <== secret_bits.out[bit_position];
  }
  public_key_x <== multiply_base8_by_secret.out[0];
  public_key_y <== multiply_base8_by_secret.out[1];
}

// Walks from a leaf up to the root. leaf_index_bits[level] is 1 when the path node at that level is a RIGHT child.
// Switcher assumes its selector is a bit, so every index bit is constrained to 0 or 1 here.
template AirsPoseidonMerklePathToRoot(tree_depth) {
  signal input leaf;
  signal input sibling_hashes[tree_depth];
  signal input leaf_index_bits[tree_depth];
  signal output root;

  signal node_on_path[tree_depth + 1];
  node_on_path[0] <== leaf;
  component order_children[tree_depth];
  component hash_node[tree_depth];
  for (var level = 0; level < tree_depth; level++) {
    leaf_index_bits[level] * (leaf_index_bits[level] - 1) === 0;
    order_children[level] = Switcher();
    order_children[level].sel <== leaf_index_bits[level];
    order_children[level].L <== node_on_path[level];
    order_children[level].R <== sibling_hashes[level];
    hash_node[level] = Poseidon(3);
    hash_node[level].inputs[0] <== airs_hash_label_tree_node();
    hash_node[level].inputs[1] <== order_children[level].outL;
    hash_node[level].inputs[2] <== order_children[level].outR;
    node_on_path[level + 1] <== hash_node[level].out;
  }
  root <== node_on_path[tree_depth];
}

template AirsScopedNicknameFromListMembership(tree_depth) {
  signal input scope;      // public
  signal input challenge;  // public
  signal input secret;     // private
  signal input sibling_hashes[tree_depth];   // private
  signal input leaf_index_bits[tree_depth];  // private
  signal output list_root;
  signal output nickname;

  component derive_public_key = AirsBabyJubjubPublicKeyFromCanonicalSecret();
  derive_public_key.secret <== secret;

  component entry_hash = Poseidon(3);
  entry_hash.inputs[0] <== airs_hash_label_list_entry();
  entry_hash.inputs[1] <== derive_public_key.public_key_x;
  entry_hash.inputs[2] <== derive_public_key.public_key_y;

  component path_to_root = AirsPoseidonMerklePathToRoot(tree_depth);
  path_to_root.leaf <== entry_hash.out;
  for (var level = 0; level < tree_depth; level++) {
    path_to_root.sibling_hashes[level] <== sibling_hashes[level];
    path_to_root.leaf_index_bits[level] <== leaf_index_bits[level];
  }
  list_root <== path_to_root.root;

  component nickname_hash = Poseidon(3);
  nickname_hash.inputs[0] <== airs_hash_label_scoped_nickname();
  nickname_hash.inputs[1] <== scope;
  nickname_hash.inputs[2] <== secret;
  nickname <== nickname_hash.out;

  // The challenge is a public input that no other constraint uses. This dummy square keeps it in the constraint system, so the
  // proof is bound to it and cannot be replayed with another challenge (the same device as in Semaphore).
  signal challenge_squared_that_only_binds_the_public_input;
  challenge_squared_that_only_binds_the_public_input <== challenge * challenge;
}
