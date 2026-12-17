pragma circom 2.0.0;

// R1 "Nickname" (and R3 "One Per Unit", which uses this very circuit with a campaign scope): list depth 20, capacity 1,048,576 entries.
// The relation is stated in the draft's Appendix B ("Nickname, Club Card, One Per Unit") and implemented in
// circuits/shared/airs_scoped_nickname_from_list_membership.circom. Public signal order (snarkjs: outputs first, then public inputs in this order):
//   list_root, nickname, scope, challenge
include "airs_scoped_nickname_from_list_membership.circom";

component main {public [scope, challenge]} = AirsScopedNicknameFromListMembership(20);
