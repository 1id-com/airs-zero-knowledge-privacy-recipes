pragma circom 2.0.0;

// Phase -1 prototype P-1.5: the real R1 relation at list depth 16 (capacity 65536 entries), used to measure cost and time.
include "airs_scoped_nickname_from_list_membership.circom";

component main {public [scope, challenge]} = AirsScopedNicknameFromListMembership(16);
