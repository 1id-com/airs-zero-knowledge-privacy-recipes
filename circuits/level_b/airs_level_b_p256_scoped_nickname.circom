pragma circom 2.1.5;

// Level B for R1 "Scoped Nickname" with a P-256 hardware key (a YubiKey PIV key, a TPM key, a Secure Enclave key, a WebAuthn ES256 credential).
// Relation: see airs_level_b_scoped_nickname_core.circom for everything except the key and the signature; this file adds:
//   hardware_key_hash = H(label_hardware_key, the 12 limbs of pk)       pk = (x, y), each coordinate as 6 little-endian limbs of 43 bits
//   (r, s) is a valid ECDSA P-256 signature, in the form the circuit takes (6 limbs of 43 bits each), on the challenge digest under pk
//   public inputs: scope and challenge_digest_limbs (SHA-256 of the signed message as 6 limbs of 43 bits; the VERIFIER works them out itself from its own challenge)
// The signature check is the third-party template ECDSAVerifyNoPubkeyCheck (privacy-ethereum/circom-ecdsa-p256, GPL-3.0, unaudited, vendored in circuits/third_party): "Does not check that
// pubkey is valid". Here the key is pinned by the leaf (the publisher built the leaf from the key that AIRS authenticated), so the prover cannot choose another point; the PUBLISHER must
// refuse an enrollment key that is not a point of P-256 (hardware_key_arithmetic_for_level_b: refusal reason hardware_key_not_a_valid_p256_point).
//
// `the_hardware_signature_check_is_included` is 1 in every real build. 0 exists ONLY so that gate C6.2 can compile the rest of the relation in seconds (the real build has 1,980,454 constraints
// and compiles in minutes) and test it against an independent model; a circuit made with 0 accepts ANY signature and must never get parameters. The gate checks that every main file in this
// repository, and every build-list entry, uses 1.

include "airs_level_b_scoped_nickname_core.circom";
// The upstream sources, vendored: the only change is that circomlib is included through this project's library path (see tools/vendor_the_third_party_circuits_for_level_b.py).
include "../third_party/circom-ecdsa-p256/circuits/ecdsa.circom";

// Computes the hash of the key and, when `the_hardware_signature_check_is_included` is 1, asserts that the signature is valid for that very key and the challenge digest.
template AirsLevelBP256HardwareKeyHashAndSignatureCheck(the_hardware_signature_check_is_included) {
  signal input challenge_digest_limbs[6];
  signal input hardware_public_key_limbs[2][6];
  signal input signature_r_limbs[6];
  signal input signature_s_limbs[6];
  signal output hardware_key_hash;

  component hardware_key_hash_of_the_limbs = Poseidon(13);
  hardware_key_hash_of_the_limbs.inputs[0] <== airs_hash_label_hardware_key();
  for (var coordinate = 0; coordinate < 2; coordinate++) {
    for (var limb = 0; limb < 6; limb++) {
      hardware_key_hash_of_the_limbs.inputs[1 + coordinate * 6 + limb] <== hardware_public_key_limbs[coordinate][limb];
    }
  }
  hardware_key_hash <== hardware_key_hash_of_the_limbs.out;

  if (the_hardware_signature_check_is_included == 1) {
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
}

template AirsLevelBP256ScopedNickname(tree_depth, the_hardware_signature_check_is_included) {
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

  component key_hash_and_signature_check = AirsLevelBP256HardwareKeyHashAndSignatureCheck(the_hardware_signature_check_is_included);
  for (var limb = 0; limb < 6; limb++) {
    key_hash_and_signature_check.challenge_digest_limbs[limb] <== challenge_digest_limbs[limb];
    key_hash_and_signature_check.signature_r_limbs[limb] <== signature_r_limbs[limb];
    key_hash_and_signature_check.signature_s_limbs[limb] <== signature_s_limbs[limb];
    key_hash_and_signature_check.hardware_public_key_limbs[0][limb] <== hardware_public_key_limbs[0][limb];
    key_hash_and_signature_check.hardware_public_key_limbs[1][limb] <== hardware_public_key_limbs[1][limb];
  }

  component relation_without_the_signature = AirsLevelBScopedNicknameCore(tree_depth);
  relation_without_the_signature.scope <== scope;
  relation_without_the_signature.secret <== secret;
  relation_without_the_signature.hardware_key_hash <== key_hash_and_signature_check.hardware_key_hash;
  for (var level = 0; level < tree_depth; level++) {
    relation_without_the_signature.sibling_hashes[level] <== sibling_hashes[level];
    relation_without_the_signature.leaf_index_bits[level] <== leaf_index_bits[level];
  }
  list_root <== relation_without_the_signature.list_root;
  nickname <== relation_without_the_signature.nickname;
}
