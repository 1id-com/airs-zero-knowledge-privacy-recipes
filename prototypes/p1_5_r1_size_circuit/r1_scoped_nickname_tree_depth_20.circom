pragma circom 2.0.0;

// Phase -1 prototype P-1.5: the real R1 relation at list depth 20 (capacity 1048576 entries), used to measure cost and time.
include "airs_scoped_nickname_from_list_membership.circom";

component main {public [scope, challenge]} = AirsScopedNicknameFromListMembership(20);
