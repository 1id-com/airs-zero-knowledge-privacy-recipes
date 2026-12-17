pragma circom 2.1.6;

// MAIN CIRCUIT of recipe R1 "Scoped Nickname" with the Level B hardware key, key type RSA-2048 (public exponent 65537, RSASSA-PKCS1-v1_5 with SHA-256), list depth 20.
// Statement proved (draft Appendix B, "The hardware key (Level B), for any recipe built on a secret"): the prover knows a secret whose entry, bound to the hash of an RSA-2048 public key,
// is on the list with root list_root; the nickname for this scope is correct; and the prover holds a valid signature by that key on the verifier's challenge digest.
// Public inputs: scope, challenge_digest_limbs (6 limbs of 43 bits: SHA-256 of "airs-zkpr-v1/level-b-challenge" + 0x00 + the challenge, worked out by the VERIFIER itself).
// Public outputs: list_root, nickname. The second argument below, 1, means that the signature check IS part of the circuit (0 is for test builds only: see
// circuits/level_b/airs_level_b_p256_scoped_nickname.circom; gate C6.2 checks that this file and the build list use 1). Built with the library path `-l circuits/level_b`.
// EXPERIMENTAL: the signature check is the RSAVerifier65537 template of zk-email-verify (audited upstream, not reviewed by this project).
include "airs_level_b_rsa_2048_scoped_nickname.circom";

component main {public [scope, challenge_digest_limbs]} = AirsLevelBRsa2048ScopedNickname(20, 1);
