pragma circom 2.0.0;

// Phase -1 prototype P-1.6: R8 with a marks list of capacity 64 (tree depth 6), list depth 20, 8 trusted-issuer slots, weights below 2^8.
include "airs_invisible_reputation_marks_sum.circom";

component main {public [scope, challenge, marks_root, trusted_issuers, refuse_at]} = AirsInvisibleReputationMarksSum(20, 6, 8, 8);
