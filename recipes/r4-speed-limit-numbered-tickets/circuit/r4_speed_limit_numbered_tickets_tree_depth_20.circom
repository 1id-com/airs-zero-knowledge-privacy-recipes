pragma circom 2.0.0;

// R4 "Speed Limit" (numbered tickets with the self-revealing tripwire): list depth 20, capacity 1,048,576 entries, limit and ticket place of at most 32 bits.
// The relation is stated in the draft's Appendix B ("Speed Limit (R4)") and implemented in circuits/shared/airs_speed_limit_numbered_tickets.circom.
// Public signal order (snarkjs: outputs first, then public inputs in this order):
//   list_root, ticket, line_value, epoch, line_point, limit
include "airs_speed_limit_numbered_tickets.circom";

component main {public [epoch, line_point, limit]} = AirsSpeedLimitNumberedTickets(20, 32);
