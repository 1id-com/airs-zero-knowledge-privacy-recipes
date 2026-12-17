pragma circom 2.0.0;

// Shared circuit template of recipe R4 "Speed Limit" (draft Appendix B, "Speed Limit (R4)": numbered tickets and the self-revealing tripwire).
// Relation:
//   public inputs:  epoch (the number e = H(scope, period), made OUTSIDE the circuit), line_point (the number x that the verifier works out
//                   itself from its own fresh challenge and the request), limit
//   public outputs: list_root, ticket, line_value (the number y)
//   private inputs: secret, ticket_place (the number n: the place of the ticket in the book), and the Merkle path of the entry
//   entry = H(label_rate_entry, commitment, limit) is on the path to list_root, where commitment = H(label_list_entry, P(secret)) is the
//     enrollment commitment of recipe R1 (the same function, so that one enrollment serves every recipe);
//   0 <= n < limit (both numbers are checked to fit in `number_of_bits_of_limit` bits first, so that nothing can wrap around the field);
//   k = H(label_rate_key, secret, epoch)   (the key of this agent for this scope and period);
//   a1 = H(label_rate_slope, k, n)          (a separate slope for each ticket);
//   line_value = k + a1 * line_point;
//   ticket = H(label_rate_ticket, a1);
//   line_point is not 0 (at 0 the line would give line_value = k and reveal the key in one use).
// The labels, the curve constants and the building blocks come from the generated constants and from the shared R1 file.

include "airs_scoped_nickname_from_list_membership.circom";

template AirsSpeedLimitNumberedTickets(tree_depth, number_of_bits_of_limit) {
  signal input epoch;       // public
  signal input line_point;  // public
  signal input limit;       // public
  signal input secret;      // private
  signal input ticket_place;                 // private
  signal input sibling_hashes[tree_depth];   // private
  signal input leaf_index_bits[tree_depth];  // private
  signal output list_root;
  signal output ticket;
  signal output line_value;

  // The tripwire's point is never 0.
  component line_point_is_zero = IsZero();
  line_point_is_zero.in <== line_point;
  line_point_is_zero.out === 0;

  // 0 <= n < limit, with both numbers proven to fit in the same number of bits first (LessThan is only correct for inputs of that size).
  component limit_in_bits = Num2Bits(number_of_bits_of_limit);
  limit_in_bits.in <== limit;
  component ticket_place_in_bits = Num2Bits(number_of_bits_of_limit);
  ticket_place_in_bits.in <== ticket_place;
  component ticket_place_is_below_limit = LessThan(number_of_bits_of_limit);
  ticket_place_is_below_limit.in[0] <== ticket_place;
  ticket_place_is_below_limit.in[1] <== limit;
  ticket_place_is_below_limit.out === 1;

  // entry = H(label_rate_entry, H(label_list_entry, P(secret)), limit), on the path to list_root.
  component derive_public_key = AirsBabyJubjubPublicKeyFromCanonicalSecret();
  derive_public_key.secret <== secret;
  component enrollment_commitment_hash = Poseidon(3);
  enrollment_commitment_hash.inputs[0] <== airs_hash_label_list_entry();
  enrollment_commitment_hash.inputs[1] <== derive_public_key.public_key_x;
  enrollment_commitment_hash.inputs[2] <== derive_public_key.public_key_y;
  component entry_hash = Poseidon(3);
  entry_hash.inputs[0] <== airs_hash_label_rate_entry();
  entry_hash.inputs[1] <== enrollment_commitment_hash.out;
  entry_hash.inputs[2] <== limit;
  component path_to_root = AirsPoseidonMerklePathToRoot(tree_depth);
  path_to_root.leaf <== entry_hash.out;
  for (var level = 0; level < tree_depth; level++) {
    path_to_root.sibling_hashes[level] <== sibling_hashes[level];
    path_to_root.leaf_index_bits[level] <== leaf_index_bits[level];
  }
  list_root <== path_to_root.root;

  // k, a1, the line and the ticket.
  component key_hash = Poseidon(3);
  key_hash.inputs[0] <== airs_hash_label_rate_key();
  key_hash.inputs[1] <== secret;
  key_hash.inputs[2] <== epoch;
  component slope_hash = Poseidon(3);
  slope_hash.inputs[0] <== airs_hash_label_rate_slope();
  slope_hash.inputs[1] <== key_hash.out;
  slope_hash.inputs[2] <== ticket_place;
  line_value <== key_hash.out + slope_hash.out * line_point;
  component ticket_hash = Poseidon(2);
  ticket_hash.inputs[0] <== airs_hash_label_rate_ticket();
  ticket_hash.inputs[1] <== slope_hash.out;
  ticket <== ticket_hash.out;
}
