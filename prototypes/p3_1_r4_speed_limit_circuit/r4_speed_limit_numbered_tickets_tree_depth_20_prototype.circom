pragma circom 2.0.0;

// PROTOTYPE P-3.1 (not a recipe circuit yet): R4 "Speed Limit" at list depth 20, to measure constraints, compile time and proving time BEFORE the relation is frozen.
// Relation (draft Appendix B, "Speed Limit (R4)"):
//   public inputs: e, x, limit; public outputs: list_root, ticket, y; private inputs: secret, n (the place of the ticket in the book), and the Merkle path.
//   entry = H(H(P(secret)), limit) is on the path to list_root;  0 <= n < limit;  k = H(secret, e);  a1 = H(k, n);  y = k + a1 * x;  ticket = H(a1).
// The five labels below are LOCAL to this prototype (the final labels will be added to spec/hash_domain_separation_labels.json and generated into airs_spec_constants.circom).
// x must not be 0 (at x = 0 the line gives y = k, which would hand the key to every verifier): the circuit refuses it too, in addition to the verifier that derives x.

include "airs_scoped_nickname_from_list_membership.circom";

function prototype_label_limit_entry() { return 2388532902206898696809013038469429968322625617270418993785; }   // "airs-zkpr-v1/limit-entry"
function prototype_label_limit_epoch() { return 2388532902206898696809013038469429968322625617270452216680; }   // "airs-zkpr-v1/limit-epoch" (used outside the circuit to make e)
function prototype_label_limit_key() { return 36446119723616007946914871802817229741251001240479097; }          // "airs-zkpr-v1/limit-key"
function prototype_label_limit_slope() { return 2388532902206898696809013038469429968322625617330514653285; }   // "airs-zkpr-v1/limit-slope"
function prototype_label_limit_ticket() { return 611464422964966066383107337848174071890592158037698176312692; } // "airs-zkpr-v1/limit-ticket"

template AirsSpeedLimitNumberedTickets(tree_depth, number_of_bits_of_limit) {
  signal input period_key_scope_e;  // public: e = H(label_epoch, scope, period), made outside the circuit by the agent and the verifier alike
  signal input line_point_x;        // public: x, derived by the verifier from its own fresh challenge, never 0
  signal input limit;               // public: the number of tickets in the book; the list is the list for exactly this limit
  signal input secret;              // private
  signal input ticket_place_n;      // private: 0 <= n < limit
  signal input sibling_hashes[tree_depth];   // private
  signal input leaf_index_bits[tree_depth];  // private
  signal output list_root;
  signal output ticket;
  signal output line_value_y;

  // x is not 0
  component x_is_zero = IsZero();
  x_is_zero.in <== line_point_x;
  x_is_zero.out === 0;

  // 0 <= n < limit < 2^bits: both values are forced into bits first, because LessThan is only meaningful for inputs below 2^bits
  component limit_in_bits = Num2Bits(number_of_bits_of_limit);
  limit_in_bits.in <== limit;
  component place_in_bits = Num2Bits(number_of_bits_of_limit);
  place_in_bits.in <== ticket_place_n;
  component place_is_below_limit = LessThan(number_of_bits_of_limit);
  place_is_below_limit.in[0] <== ticket_place_n;
  place_is_below_limit.in[1] <== limit;
  place_is_below_limit.out === 1;

  // entry = H(H(P(secret)), limit): the inner hash is exactly the enrollment commitment of R1
  component derive_public_key = AirsBabyJubjubPublicKeyFromCanonicalSecret();
  derive_public_key.secret <== secret;
  component commitment_hash = Poseidon(3);
  commitment_hash.inputs[0] <== airs_hash_label_list_entry();
  commitment_hash.inputs[1] <== derive_public_key.public_key_x;
  commitment_hash.inputs[2] <== derive_public_key.public_key_y;
  component entry_hash = Poseidon(3);
  entry_hash.inputs[0] <== prototype_label_limit_entry();
  entry_hash.inputs[1] <== commitment_hash.out;
  entry_hash.inputs[2] <== limit;

  component path_to_root = AirsPoseidonMerklePathToRoot(tree_depth);
  path_to_root.leaf <== entry_hash.out;
  for (var level = 0; level < tree_depth; level++) {
    path_to_root.sibling_hashes[level] <== sibling_hashes[level];
    path_to_root.leaf_index_bits[level] <== leaf_index_bits[level];
  }
  list_root <== path_to_root.root;

  // k = H(secret, e); a1 = H(k, n); y = k + a1 * x; ticket = H(a1)
  component key_hash = Poseidon(3);
  key_hash.inputs[0] <== prototype_label_limit_key();
  key_hash.inputs[1] <== secret;
  key_hash.inputs[2] <== period_key_scope_e;
  component slope_hash = Poseidon(3);
  slope_hash.inputs[0] <== prototype_label_limit_slope();
  slope_hash.inputs[1] <== key_hash.out;
  slope_hash.inputs[2] <== ticket_place_n;
  line_value_y <== key_hash.out + slope_hash.out * line_point_x;
  component ticket_hash = Poseidon(2);
  ticket_hash.inputs[0] <== prototype_label_limit_ticket();
  ticket_hash.inputs[1] <== slope_hash.out;
  ticket <== ticket_hash.out;
}

component main {public [period_key_scope_e, line_point_x, limit]} = AirsSpeedLimitNumberedTickets(20, 32);
