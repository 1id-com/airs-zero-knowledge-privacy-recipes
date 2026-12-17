pragma circom 2.0.0;

// R2 "Club Card": membership of a list, proved without a nickname: list depth 20, capacity 1,048,576 entries.
// Implemented in circuits/shared/airs_list_membership_without_nickname.circom. Public signal order (snarkjs: outputs first, then public inputs):
//   list_root, challenge
include "airs_list_membership_without_nickname.circom";

component main {public [challenge]} = AirsListMembershipWithoutNickname(20);
