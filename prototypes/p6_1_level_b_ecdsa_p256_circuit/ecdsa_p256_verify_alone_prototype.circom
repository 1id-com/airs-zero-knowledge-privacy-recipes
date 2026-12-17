pragma circom 2.1.5;

// PROTOTYPE P-6.1 (not a recipe circuit): the ECDSA P-256 verification circuit of the third-party repository privacy-ethereum/circom-ecdsa-p256 ("proof-of-concept implementations ... for
// demonstration purposes only ... not audited"), ALONE, to measure what Level B (draft Appendix B, "The hardware key (Level B)") would cost before anything is designed around it.
// The repository is cloned into build/third_party/ (never released) with its submodule circom-pairing and one REAL copy of circomlib in each of the two places that its relative includes expect.
// Registers: k = 6 limbs of n = 43 bits for each 256-bit number (r, s, the message hash and the two coordinates of the public key).
include "../../build/third_party/circom-ecdsa-p256/circuits/ecdsa.circom";

component main {public [msghash, pubkey]} = ECDSAVerifyNoPubkeyCheck(43, 6);
