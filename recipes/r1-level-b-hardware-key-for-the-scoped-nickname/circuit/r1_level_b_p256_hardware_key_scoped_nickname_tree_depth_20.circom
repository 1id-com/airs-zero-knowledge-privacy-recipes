pragma circom 2.1.5;

// MAIN CIRCUIT of recipe R1 "Scoped Nickname" with the Level B hardware key, key type P-256, list depth 20 (about 1,048,576 entries).
// Statement proved (draft Appendix B, "The hardware key (Level B), for any recipe built on a secret"): the prover knows a secret whose entry, bound to the hash of a P-256 public key pk,
// is on the list with root list_root; the nickname for this scope is correct; and the prover holds a valid ECDSA signature by pk on the verifier's challenge digest.
// Public inputs: scope, challenge_digest_limbs (6 limbs of 43 bits: SHA-256 of "airs-zkpr-v1/level-b-challenge" + 0x00 + the challenge, worked out by the VERIFIER itself).
// Public outputs: list_root, nickname. The second argument below, 1, means that the signature check IS part of the circuit (0 is for test builds only: see
// circuits/level_b/airs_level_b_p256_scoped_nickname.circom; gate C6.2 checks that this file and the build list use 1). Built with the library path `-l circuits/level_b`.
// EXPERIMENTAL: the signature check is a third-party circuit that has not been audited (docs: Level B status).
include "airs_level_b_p256_scoped_nickname.circom";

component main {public [scope, challenge_digest_limbs]} = AirsLevelBP256ScopedNickname(20, 1);
