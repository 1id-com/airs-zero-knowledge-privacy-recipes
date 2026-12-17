pragma circom 2.0.0;

// Phase -1 prototype P-1.6: R8 with a marks list of capacity 256 (tree depth 8), list depth 20, 8 trusted-issuer slots, weights below 2^8.
include "airs_invisible_reputation_marks_sum.circom";

component main {public [scope, challenge, marks_root, trusted_issuers, refuse_at]} = AirsInvisibleReputationMarksSum(20, 8, 8, 8);
