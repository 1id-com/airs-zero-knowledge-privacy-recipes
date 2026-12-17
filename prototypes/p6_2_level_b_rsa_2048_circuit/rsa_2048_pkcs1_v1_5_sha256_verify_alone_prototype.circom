pragma circom 2.1.6;

// PROTOTYPE P-6.2 (not a recipe circuit): the RSASSA-PKCS1-v1_5 / SHA-256 signature verification of the zk-email project (zkemail/zk-email-verify, packages/circuits/lib/rsa.circom, MIT licence), template
// RSAVerifier65537(n, k), ALONE, to measure what Level B for the RSA-2048 key of the sovereign tier (draft Appendix B: "For the RSA-2048 key of the sovereign tier it is RSASSA-PKCS1-v1_5 with SHA-256")
// would cost before anything is designed around it. The repository is cloned into build/third_party/ (never released).
// Registers: k = 17 limbs of n = 121 bits (2057 bits: room for a 2048-bit modulus); the message is the 256-bit SHA-256 digest as a number, in the first 256 bits.
// Its includes read `circomlib/circuits/...`, which the library path `-l node_modules` resolves to this project's single copy of circomlib.
include "../../build/third_party/zk-email-verify/packages/circuits/lib/rsa.circom";

component main {public [message, modulus]} = RSAVerifier65537(121, 17);
