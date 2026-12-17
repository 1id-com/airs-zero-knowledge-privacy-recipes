pragma circom 2.1.5;

// Level B ("hardware key") for R1 "Scoped Nickname": the part of the relation that is the SAME for every kind of hardware key.
// It is shared by the P-256 circuit and the RSA-2048 circuit (and by the test-only builds of gate C6.2), so there is one source for it.
//
// Relation (draft Appendix B, "The hardware key (Level B), for any recipe built on a secret"): "The publisher builds each entry from the operational public key pk that AIRS has
// authenticated for the identity, so that the entry on the list is H(entry, H(pk)), where entry is the entry that the recipe would otherwise use."
// This template proves, for the hash of that key that the key-specific template has computed and has shown to be the key of a valid signature on the challenge:
//   entry = H(label_list_entry, P(secret))                      as in R1 (P(secret) = secret * Base8 on Baby Jubjub, canonical secret only)
//   leaf  = H(label_hardware_entry, entry, hardware_key_hash)   the entry that the publisher put on the list
//   the Merkle path leads from the leaf to list_root;
//   nickname = H(label_scoped_nickname, scope, secret)          as in R1
// The labels come from the GENERATED file airs_spec_constants.circom (spec/*.json is the single source).
//
// The signature check is NOT here: it is in the key-specific templates (airs_level_b_p256_scoped_nickname.circom and airs_level_b_rsa_2048_scoped_nickname.circom).

// Found through the library path `-l circuits/shared`, which every build of this project passes.
include "airs_scoped_nickname_from_list_membership.circom";

template AirsLevelBScopedNicknameCore(tree_depth) {
  signal input scope;                                  // public (the main template makes it so)
  signal input secret;                                 // private
  signal input hardware_key_hash;                      // private: computed by the key-specific template from the key limbs that the signature check also uses
  signal input sibling_hashes[tree_depth];             // private
  signal input leaf_index_bits[tree_depth];            // private
  signal output list_root;
  signal output nickname;

  component derive_agent_public_key = AirsBabyJubjubPublicKeyFromCanonicalSecret();
  derive_agent_public_key.secret <== secret;

  component list_entry_hash = Poseidon(3);
  list_entry_hash.inputs[0] <== airs_hash_label_list_entry();
  list_entry_hash.inputs[1] <== derive_agent_public_key.public_key_x;
  list_entry_hash.inputs[2] <== derive_agent_public_key.public_key_y;

  component hardware_entry_hash = Poseidon(3);
  hardware_entry_hash.inputs[0] <== airs_hash_label_hardware_entry();
  hardware_entry_hash.inputs[1] <== list_entry_hash.out;
  hardware_entry_hash.inputs[2] <== hardware_key_hash;

  component path_to_root = AirsPoseidonMerklePathToRoot(tree_depth);
  path_to_root.leaf <== hardware_entry_hash.out;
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
}
