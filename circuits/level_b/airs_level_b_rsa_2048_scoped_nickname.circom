pragma circom 2.1.6;

// Level B for R1 "Scoped Nickname" with an RSA-2048 hardware key (the "sovereign tier" key of the registry draft, public exponent 65537, RSASSA-PKCS1-v1_5 with SHA-256).
// Relation: see airs_level_b_scoped_nickname_core.circom for everything except the key and the signature; this file adds:
//   hardware_key_hash = H(label_hardware_key_rsa, H(label_hardware_key_rsa, modulus limbs 0 to 14), modulus limb 15, modulus limb 16)
//     (the modulus is 17 little-endian limbs of 121 bits; circomlib's Poseidon takes at most 16 inputs, so the 17 limbs are hashed in two steps)
//   sig is a valid RSASSA-PKCS1-v1_5 signature (exponent 65537) over the challenge digest under the modulus
//   public inputs: scope and challenge_digest_limbs (SHA-256 of the signed message as 6 limbs of 43 bits, exactly as for P-256: the VERIFIER works them out itself from its own challenge)
// The signature check is the template RSAVerifier65537 of zkemail/zk-email-verify (MIT; audited by zkSecurity and yAcademy as the upstream README states; vendored in circuits/third_party).
// The modulus is pinned by the leaf (the publisher built the leaf from the key that AIRS authenticated), so the prover cannot choose another modulus. The circuit accepts any modulus that fits
// 17 limbs of 121 bits; the PUBLISHER refuses an enrollment key that is not a 2048-bit modulus with exponent 65537 (refusal reason hardware_key_not_a_valid_rsa_2048_key).
//
// `the_hardware_signature_check_is_included` is 1 in every real build; 0 exists ONLY for the test-only builds of gate C6.2 (see airs_level_b_p256_scoped_nickname.circom for the reason and the
// guard). A circuit made with 0 accepts ANY signature and must never get parameters.

include "airs_level_b_scoped_nickname_core.circom";
include "../third_party/zk-email-verify/packages/circuits/lib/rsa.circom";

template AirsLevelBRsa2048HardwareKeyHashAndSignatureCheck(the_hardware_signature_check_is_included) {
  signal input challenge_digest_limbs[6];
  signal input hardware_public_key_modulus_limbs[17];
  signal input signature_limbs[17];
  signal output hardware_key_hash;

  component modulus_first_fifteen_limbs_hash = Poseidon(16);
  modulus_first_fifteen_limbs_hash.inputs[0] <== airs_hash_label_hardware_key_rsa();
  for (var limb = 0; limb < 15; limb++) {
    modulus_first_fifteen_limbs_hash.inputs[1 + limb] <== hardware_public_key_modulus_limbs[limb];
  }
  component hardware_key_hash_of_the_limbs = Poseidon(4);
  hardware_key_hash_of_the_limbs.inputs[0] <== airs_hash_label_hardware_key_rsa();
  hardware_key_hash_of_the_limbs.inputs[1] <== modulus_first_fifteen_limbs_hash.out;
  hardware_key_hash_of_the_limbs.inputs[2] <== hardware_public_key_modulus_limbs[15];
  hardware_key_hash_of_the_limbs.inputs[3] <== hardware_public_key_modulus_limbs[16];
  hardware_key_hash <== hardware_key_hash_of_the_limbs.out;

  // The digest arrives as six limbs of 43 bits (258 bits, of which the verifier's digest uses 256) and the RSA template wants it as 17 limbs of 121 bits: the same bits, regrouped. The RSA
  // template itself requires every bit from position 256 up to be 0, so a value of 257 or 258 bits cannot pass. (This regrouping is built in every build, with or without the signature check,
  // so that the stub build of gate C6.2 also constrains the digest limbs to 43 bits as the real one does.)
  component digest_limb_to_bits[6];
  signal digest_bits[258];
  for (var limb = 0; limb < 6; limb++) {
    digest_limb_to_bits[limb] = Num2Bits(43);
    digest_limb_to_bits[limb].in <== challenge_digest_limbs[limb];
    for (var bit = 0; bit < 43; bit++) {
      digest_bits[limb * 43 + bit] <== digest_limb_to_bits[limb].out[bit];
    }
  }
  component digest_bits_to_message_limb[3];
  for (var message_limb = 0; message_limb < 3; message_limb++) {
    digest_bits_to_message_limb[message_limb] = Bits2Num(121);
    for (var bit = 0; bit < 121; bit++) {
      var position_in_digest = message_limb * 121 + bit;
      if (position_in_digest < 258) {
        digest_bits_to_message_limb[message_limb].in[bit] <== digest_bits[position_in_digest];
      } else {
        digest_bits_to_message_limb[message_limb].in[bit] <== 0;
      }
    }
  }

  if (the_hardware_signature_check_is_included == 1) {
    component rsa_signature_check = RSAVerifier65537(121, 17);
    for (var limb = 0; limb < 17; limb++) {
      if (limb < 3) {
        rsa_signature_check.message[limb] <== digest_bits_to_message_limb[limb].out;
      } else {
        rsa_signature_check.message[limb] <== 0;
      }
      rsa_signature_check.signature[limb] <== signature_limbs[limb];
      rsa_signature_check.modulus[limb] <== hardware_public_key_modulus_limbs[limb];
    }
  }
}

template AirsLevelBRsa2048ScopedNickname(tree_depth, the_hardware_signature_check_is_included) {
  signal input scope;                                       // public
  signal input challenge_digest_limbs[6];                   // public: 6 limbs of 43 bits (as for P-256)
  signal input secret;                                      // private
  signal input hardware_public_key_modulus_limbs[17];       // private: little-endian limbs of 121 bits
  signal input signature_limbs[17];                         // private: little-endian limbs of 121 bits
  signal input sibling_hashes[tree_depth];                  // private
  signal input leaf_index_bits[tree_depth];                 // private
  signal output list_root;
  signal output nickname;

  component key_hash_and_signature_check = AirsLevelBRsa2048HardwareKeyHashAndSignatureCheck(the_hardware_signature_check_is_included);
  for (var limb = 0; limb < 6; limb++) {
    key_hash_and_signature_check.challenge_digest_limbs[limb] <== challenge_digest_limbs[limb];
  }
  for (var limb = 0; limb < 17; limb++) {
    key_hash_and_signature_check.hardware_public_key_modulus_limbs[limb] <== hardware_public_key_modulus_limbs[limb];
    key_hash_and_signature_check.signature_limbs[limb] <== signature_limbs[limb];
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
