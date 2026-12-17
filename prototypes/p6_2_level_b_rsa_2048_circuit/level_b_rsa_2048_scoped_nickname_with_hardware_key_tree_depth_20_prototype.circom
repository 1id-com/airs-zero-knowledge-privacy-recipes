pragma circom 2.1.6;

// PROTOTYPE P-6.2 step 2 (not a recipe circuit yet): R1 "Scoped Nickname" with the Level B hardware-key binding for an RSA-2048 key (the "sovereign tier" key of the registry draft) at list depth 20,
// to measure constraints, compile time and one witness BEFORE the relation is frozen. It is the twin of P-6.1's prototype for P-256 (same public signals, same entry construction):
// Relation (draft Appendix B, "The hardware key (Level B), for any recipe built on a secret"): "The publisher builds each entry from the operational public key pk that AIRS has authenticated for the
// identity, so that the entry on the list is H(entry, H(pk)) ... The challenge is a public input, and the private inputs pk and sig are added. The proof also shows that: the entry on the path to
// list_root is H(entry, H(pk)) for this pk; sig is a valid signature on the challenge under pk. ... For the RSA-2048 key of the sovereign tier it is RSASSA-PKCS1-v1_5 with SHA-256".
//   public inputs: scope, challenge_digest_limbs (SHA-256 of the signed message as 6 limbs of 43 bits, little-endian limbs, exactly as for P-256: the VERIFIER works it out itself from its own challenge);
//   public outputs: list_root, nickname; private inputs: secret, the modulus of the RSA key (17 limbs of 121 bits), the signature (17 limbs of 121 bits), the Merkle path.
//   entry = H(label_list_entry, P(secret)) as in R1; hardware_key_hash = H(label_rsa, H(label_rsa, modulus limbs 0 to 14), modulus limbs 15 and 16) (circomlib's Poseidon takes at most 16 inputs, so the 17 limbs
//   are hashed in two steps); the leaf = H(label_hardware_entry, entry, hardware_key_hash); the path leads from the leaf to list_root; nickname = H(label_scoped_nickname, scope, secret);
//   sig is a valid RSASSA-PKCS1-v1_5 signature (public exponent 65537) over the digest under the modulus.
// The signature check is the template RSAVerifier65537 of zkemail/zk-email-verify (MIT licence; audited by zkSecurity and yAcademy as the upstream README states). The modulus is pinned by the leaf (the publisher
// built the leaf from the key that AIRS authenticated), so the prover cannot choose another modulus; the PUBLISHER refuses an enrollment key that is not an RSA-2048 key with exponent 65537.
// The two labels below are LOCAL to this prototype (the final labels will be added to spec/hash_domain_separation_labels.json and generated into airs_spec_constants.circom).
include "airs_scoped_nickname_from_list_membership.circom";
include "../../build/third_party/zk-email-verify/packages/circuits/lib/rsa.circom";

function prototype_label_hardware_entry() { return 40072932423432016126483322493217854213499528494555683297825157753; }          // "airs-zkpr-v1/hardware-entry"
function prototype_label_hardware_key_rsa() { return 2626219699302040608865211022915525293735905099419201262285244110893921; }   // "airs-zkpr-v1/hardware-key-rsa"

template AirsScopedNicknameWithRsa2048HardwareKeyBinding(tree_depth) {
  signal input scope;                                       // public
  signal input challenge_digest_limbs[6];                   // public: 6 limbs of 43 bits (as for P-256)
  signal input secret;                                      // private
  signal input hardware_public_key_modulus_limbs[17];       // private: little-endian limbs of 121 bits
  signal input signature_limbs[17];                         // private: little-endian limbs of 121 bits
  signal input sibling_hashes[tree_depth];                  // private
  signal input leaf_index_bits[tree_depth];                 // private
  signal output list_root;
  signal output nickname;

  component derive_agent_public_key = AirsBabyJubjubPublicKeyFromCanonicalSecret();
  derive_agent_public_key.secret <== secret;

  component list_entry_hash = Poseidon(3);
  list_entry_hash.inputs[0] <== airs_hash_label_list_entry();
  list_entry_hash.inputs[1] <== derive_agent_public_key.public_key_x;
  list_entry_hash.inputs[2] <== derive_agent_public_key.public_key_y;

  component modulus_first_fifteen_limbs_hash = Poseidon(16);
  modulus_first_fifteen_limbs_hash.inputs[0] <== prototype_label_hardware_key_rsa();
  for (var limb = 0; limb < 15; limb++) {
    modulus_first_fifteen_limbs_hash.inputs[1 + limb] <== hardware_public_key_modulus_limbs[limb];
  }
  component hardware_key_hash = Poseidon(4);
  hardware_key_hash.inputs[0] <== prototype_label_hardware_key_rsa();
  hardware_key_hash.inputs[1] <== modulus_first_fifteen_limbs_hash.out;
  hardware_key_hash.inputs[2] <== hardware_public_key_modulus_limbs[15];
  hardware_key_hash.inputs[3] <== hardware_public_key_modulus_limbs[16];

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

  // The digest arrives as six limbs of 43 bits (258 bits, of which the verifier's digest uses 256) and the RSA template wants it as 17 limbs of 121 bits: the same bits, regrouped. The RSA template
  // itself requires every bit from position 256 up to be 0, so a value of 257 or 258 bits cannot pass.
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

component main {public [scope, challenge_digest_limbs]} = AirsScopedNicknameWithRsa2048HardwareKeyBinding(20);
