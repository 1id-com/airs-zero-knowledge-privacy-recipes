pragma circom 2.0.0;

// R5 "Break-Glass Seal" (EXPERIMENTAL): list depth 20, capacity 1,048,576 entries.
// The relation is stated in the draft's Appendix B ("Break-Glass Seal (R5)") and implemented in circuits/shared/airs_sealed_identifier_for_disclosure_agent.circom.
// Public signal order (snarkjs: outputs first, then public inputs in this order):
//   list_root, nickname, box_ephemeral_public_key_x, box_ephemeral_public_key_y, box_masked_identifier, scope, challenge, disclosure_agent_public_key_x, disclosure_agent_public_key_y
include "airs_sealed_identifier_for_disclosure_agent.circom";

component main {public [scope, challenge, disclosure_agent_public_key_x, disclosure_agent_public_key_y]} = AirsSealedIdentifierForDisclosureAgent(20);
