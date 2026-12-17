pragma circom 2.0.0;

// R2 "Club Card": the proof of list membership WITHOUT any nickname-derived output (decision F24: a separate circuit, not R1 with an ignored output,
// so that a presentation cannot be linked even by accident: there is no scope input and no nickname output at all).
// Relation (draft Appendix B, "Nickname, Club Card, One Per Unit" with the nickname line left out):
//   public input: challenge; public output: list_root; private inputs: secret and the Merkle path of the entry.
//   entry = H(label_entry, P(secret)); the path leads from the entry to list_root.
// The templates of the R1 file are reused unchanged (that file is not edited, so the R1 numbers measured in Phase -1 stay valid).

include "airs_scoped_nickname_from_list_membership.circom";

template AirsListMembershipWithoutNickname(tree_depth) {
  signal input challenge;  // public
  signal input secret;     // private
  signal input sibling_hashes[tree_depth];   // private
  signal input leaf_index_bits[tree_depth];  // private
  signal output list_root;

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

  // The challenge is a public input that no other constraint uses: this dummy square keeps it in the constraint system, so the proof is bound
  // to it and cannot be replayed with another challenge (the same device as in R1 and in Semaphore).
  signal challenge_squared_that_only_binds_the_public_input;
  challenge_squared_that_only_binds_the_public_input <== challenge * challenge;
}
