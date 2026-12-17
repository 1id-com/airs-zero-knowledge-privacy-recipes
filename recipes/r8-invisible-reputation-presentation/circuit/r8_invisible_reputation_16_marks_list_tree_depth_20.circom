pragma circom 2.0.0;

// R8 "Invisible Reputation", marks list of at most 16 marks (marks tree depth 4), agent list depth 20 (capacity 1,048,576 entries), 8 trusted-issuer slots, weights of at most 8 bits.
// The relation is stated in the draft's Appendix B ("Invisible Reputation (R8)") and implemented in circuits/shared/airs_invisible_reputation_marks_sum.circom.
// Public signal order (snarkjs: outputs first, then public inputs in this order):
//   list_root, ticket, scope, challenge, marks_root, trusted_issuers[0] .. trusted_issuers[7], refuse_at
include "airs_invisible_reputation_marks_sum.circom";

component main {public [scope, challenge, marks_root, trusted_issuers, refuse_at]} = AirsInvisibleReputationMarksSum(20, 4, 8, 8);
