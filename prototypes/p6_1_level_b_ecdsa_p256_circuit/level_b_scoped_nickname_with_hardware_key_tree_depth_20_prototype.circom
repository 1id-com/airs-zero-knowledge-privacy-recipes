pragma circom 2.1.5;

// PROTOTYPE P-6.1 step 2 (not a recipe circuit yet): R1 "Scoped Nickname" with the Level B hardware-key binding at list depth 20, to measure constraints, compile time and one witness
// BEFORE the relation is frozen.
// Relation (draft Appendix B, "The hardware key (Level B), for any recipe built on a secret"): "The publisher builds each entry from the operational public key pk that AIRS has
// authenticated for the identity, so that the entry on the list is H(entry, H(pk)), where entry is the entry that the recipe would otherwise use. The challenge is a public input, and
// the private inputs pk and sig are added. The proof also shows that: the entry on the path to list_root is H(entry, H(pk)) for this pk; sig is a valid signature on the challenge under pk."
//   public inputs: scope, challenge_digest_limbs (SHA-256 of the challenge as 6 limbs of 43 bits, little-endian limbs: the VERIFIER works it out itself from its own challenge);
//   public outputs: list_root, nickname; private inputs: secret, the public key pk of the hardware key (2 coordinates of 6 limbs), the signature (r, s) (6 limbs each), the Merkle path.
//   entry = H(label_list_entry, P(secret)) as in R1; hardware_key_hash = H(label_hardware_key, the 12 limbs of pk); the leaf = H(label_hardware_entry, entry, hardware_key_hash);
//   the path leads from the leaf to list_root; nickname = H(label_scoped_nickname, scope, secret); (r, s) is a valid ECDSA P-256 signature on the digest under pk.
// The signature check is the third-party template ECDSAVerifyNoPubkeyCheck (privacy-ethereum/circom-ecdsa-p256; unaudited; "Does not check that pubkey is valid"): the key is pinned by
// the leaf (the publisher built the leaf from the key that AIRS authenticated), so the prover cannot choose another point; the PUBLISHER must refuse an enrollment key that is not a P-256 point.
// The two labels below are LOCAL to this prototype (the final labels will be added to spec/hash_domain_separation_labels.json and generated into airs_spec_constants.circom).
include "airs_scoped_nickname_from_list_membership.circom";
// The prepared copy of the upstream sources: its only change is that circomlib is included through this project's library path (see the preparation script in this directory).
include "../../build/third_party/circom_ecdsa_p256_prepared_for_this_project/ecdsa.circom";

function prototype_label_hardware_entry() { return 40072932423432016126483322493217854213499528494555683297825157753; }   // "airs-zkpr-v1/hardware-entry"
function prototype_label_hardware_key() { return 611464422964966066383107337848172824302666145241633351492985; }          // "airs-zkpr-v1/hardware-key"

template AirsScopedNicknameWithHardwareKeyBinding(tree_depth) {
  signal input scope;                                  // public
  signal input challenge_digest_limbs[6];              // public
  signal input secret;                                 // private
  signal input hardware_public_key_limbs[2][6];        // private: pk (x then y), little-endian limbs of 43 bits
  signal input signature_r_limbs[6];                   // private
  signal input signature_s_limbs[6];                   // private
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

  component hardware_key_hash = Poseidon(13);
  hardware_key_hash.inputs[0] <== prototype_label_hardware_key();
  for (var coordinate = 0; coordinate < 2; coordinate++) {
    for (var limb = 0; limb < 6; limb++) {
      hardware_key_hash.inputs[1 + coordinate * 6 + limb] <== hardware_public_key_limbs[coordinate][limb];
    }
  }

  component hardware_entry_hash = Poseidon(3);
  hardware_entry_hash.inputs[0] <== prototype_label_hardware_entry();
  hardware_entry_hash.inputs[1] <== list_entry_hash.out;
  hardware_entry_hash.inputs[2] <== hardware_key_hash.out;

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

  component hardware_signature_check = ECDSAVerifyNoPubkeyCheck(43, 6);
  for (var limb = 0; limb < 6; limb++) {
    hardware_signature_check.r[limb] <== signature_r_limbs[limb];
    hardware_signature_check.s[limb] <== signature_s_limbs[limb];
    hardware_signature_check.msghash[limb] <== challenge_digest_limbs[limb];
    hardware_signature_check.pubkey[0][limb] <== hardware_public_key_limbs[0][limb];
    hardware_signature_check.pubkey[1][limb] <== hardware_public_key_limbs[1][limb];
  }
  hardware_signature_check.result === 1;
}

component main {public [scope, challenge_digest_limbs]} = AirsScopedNicknameWithHardwareKeyBinding(20);
