pragma circom 2.0.0;

// Shared circuit templates of R8, Invisible Reputation (draft Appendix B, after BLAC).
//   public inputs : scope, challenge, marks_root, trusted_issuers (K slots, 0 pads unused slots), refuse_at
//   public outputs: list_root, ticket
//   private inputs: secret, the list path of the entry, and ALL marks of the marks list (scope_m, challenge_m, ticket_m, issuer_m, weight_m)
// The proof shows: entry on the path to list_root; ticket = H(label, scope, secret, challenge); the marks, as leaves, give marks_root
// (so the prover cannot leave a mark out); each weight is a whole number below 2^W (padding marks have weight 0); total = sum of
// weight_m over the marks with H(label, scope_m, secret, challenge_m) = ticket_m AND issuer_m among trusted_issuers; total < refuse_at.
// Conventions: issuer identifier 0 is never assigned (it pads unused trusted_issuers slots); a padding mark has all five fields 0, so
// its leaf is the constant H(mark_leaf label, 0, 0, 0, 0, 0). The marks tree has exactly 2^marks_tree_depth leaves.

include "airs_scoped_nickname_from_list_membership.circom";

// issuer_is_trusted is 1 only when the issuer is NOT 0 and equals one of the slots. Issuer identifier 0 is not an issuer: it is the padding
// value of the unused slots, so without the "issuer is not 0" factor a mark whose issuer is 0 would equal every padded slot and would count
// for every relying party (phase 4 design decision F40; the Mark Publisher also refuses issuer 0, F17).
template AirsIssuerIsAmongTheTrustedIssuers(number_of_issuer_slots) {
  signal input issuer;
  signal input trusted_issuers[number_of_issuer_slots];
  signal output issuer_is_trusted;  // 1 or 0

  component issuer_equals_slot[number_of_issuer_slots];
  var number_of_slots_equal_to_issuer = 0;
  for (var slot = 0; slot < number_of_issuer_slots; slot++) {
    issuer_equals_slot[slot] = IsEqual();
    issuer_equals_slot[slot].in[0] <== issuer;
    issuer_equals_slot[slot].in[1] <== trusted_issuers[slot];
    number_of_slots_equal_to_issuer += issuer_equals_slot[slot].out;
  }
  component no_slot_is_equal = IsZero();
  no_slot_is_equal.in <== number_of_slots_equal_to_issuer;
  component issuer_is_the_padding_value_zero = IsZero();
  issuer_is_the_padding_value_zero.in <== issuer;
  issuer_is_trusted <== (1 - no_slot_is_equal.out) * (1 - issuer_is_the_padding_value_zero.out);
}

// Root of a complete binary tree of 2^tree_depth leaves; node = H(tree_node label, left, right); leaves in left-to-right order.
template AirsPoseidonMerkleRootOfAllLeaves(tree_depth) {
  var number_of_leaves = 1 << tree_depth;
  signal input leaves[number_of_leaves];
  signal output root;

  // heap layout: node i has children 2i+1 and 2i+2; leaves are the last number_of_leaves entries; the root is entry 0
  signal tree_nodes[2 * number_of_leaves - 1];
  for (var leaf_position = 0; leaf_position < number_of_leaves; leaf_position++) {
    tree_nodes[number_of_leaves - 1 + leaf_position] <== leaves[leaf_position];
  }
  component hash_node[number_of_leaves - 1];
  for (var node_position = number_of_leaves - 2; node_position >= 0; node_position--) {
    hash_node[node_position] = Poseidon(3);
    hash_node[node_position].inputs[0] <== airs_hash_label_tree_node();
    hash_node[node_position].inputs[1] <== tree_nodes[2 * node_position + 1];
    hash_node[node_position].inputs[2] <== tree_nodes[2 * node_position + 2];
    tree_nodes[node_position] <== hash_node[node_position].out;
  }
  root <== tree_nodes[0];
}

template AirsInvisibleReputationMarksSum(list_tree_depth, marks_tree_depth, number_of_issuer_slots, weight_bit_count) {
  var number_of_mark_slots = 1 << marks_tree_depth;
  var comparison_bit_count = weight_bit_count + marks_tree_depth + 1;  // total < number_of_mark_slots * 2^weight_bit_count

  signal input scope;            // public
  signal input challenge;        // public
  signal input marks_root;       // public
  signal input trusted_issuers[number_of_issuer_slots];  // public
  signal input refuse_at;        // public
  signal input secret;           // private
  signal input list_sibling_hashes[list_tree_depth];     // private
  signal input list_leaf_index_bits[list_tree_depth];    // private
  signal input mark_scope[number_of_mark_slots];         // private
  signal input mark_challenge[number_of_mark_slots];     // private
  signal input mark_ticket[number_of_mark_slots];        // private
  signal input mark_issuer[number_of_mark_slots];        // private
  signal input mark_weight[number_of_mark_slots];        // private
  signal output list_root;
  signal output ticket;

  // 1. the agent's entry is on the list
  component derive_public_key = AirsBabyJubjubPublicKeyFromCanonicalSecret();
  derive_public_key.secret <== secret;
  component entry_hash = Poseidon(3);
  entry_hash.inputs[0] <== airs_hash_label_list_entry();
  entry_hash.inputs[1] <== derive_public_key.public_key_x;
  entry_hash.inputs[2] <== derive_public_key.public_key_y;
  component path_to_list_root = AirsPoseidonMerklePathToRoot(list_tree_depth);
  path_to_list_root.leaf <== entry_hash.out;
  for (var level = 0; level < list_tree_depth; level++) {
    path_to_list_root.sibling_hashes[level] <== list_sibling_hashes[level];
    path_to_list_root.leaf_index_bits[level] <== list_leaf_index_bits[level];
  }
  list_root <== path_to_list_root.root;

  // 2. the ticket of this interaction
  component ticket_hash = Poseidon(4);
  ticket_hash.inputs[0] <== airs_hash_label_interaction_ticket();
  ticket_hash.inputs[1] <== scope;
  ticket_hash.inputs[2] <== secret;
  ticket_hash.inputs[3] <== challenge;
  ticket <== ticket_hash.out;

  // 3. every mark: leaf, weight range, ownership, issuer, contribution
  component mark_leaf_hash[number_of_mark_slots];
  component weight_bits[number_of_mark_slots];
  component mark_ticket_hash[number_of_mark_slots];
  component mark_is_the_agents[number_of_mark_slots];
  component issuer_is_trusted[number_of_mark_slots];
  signal mark_counts[number_of_mark_slots];
  signal weight_that_counts[number_of_mark_slots];
  component marks_tree = AirsPoseidonMerkleRootOfAllLeaves(marks_tree_depth);
  var total = 0;
  for (var mark_position = 0; mark_position < number_of_mark_slots; mark_position++) {
    mark_leaf_hash[mark_position] = Poseidon(6);
    mark_leaf_hash[mark_position].inputs[0] <== airs_hash_label_mark_leaf();
    mark_leaf_hash[mark_position].inputs[1] <== mark_scope[mark_position];
    mark_leaf_hash[mark_position].inputs[2] <== mark_challenge[mark_position];
    mark_leaf_hash[mark_position].inputs[3] <== mark_ticket[mark_position];
    mark_leaf_hash[mark_position].inputs[4] <== mark_issuer[mark_position];
    mark_leaf_hash[mark_position].inputs[5] <== mark_weight[mark_position];
    marks_tree.leaves[mark_position] <== mark_leaf_hash[mark_position].out;

    weight_bits[mark_position] = Num2Bits(weight_bit_count);
    weight_bits[mark_position].in <== mark_weight[mark_position];

    mark_ticket_hash[mark_position] = Poseidon(4);
    mark_ticket_hash[mark_position].inputs[0] <== airs_hash_label_interaction_ticket();
    mark_ticket_hash[mark_position].inputs[1] <== mark_scope[mark_position];
    mark_ticket_hash[mark_position].inputs[2] <== secret;
    mark_ticket_hash[mark_position].inputs[3] <== mark_challenge[mark_position];
    mark_is_the_agents[mark_position] = IsEqual();
    mark_is_the_agents[mark_position].in[0] <== mark_ticket_hash[mark_position].out;
    mark_is_the_agents[mark_position].in[1] <== mark_ticket[mark_position];

    issuer_is_trusted[mark_position] = AirsIssuerIsAmongTheTrustedIssuers(number_of_issuer_slots);
    issuer_is_trusted[mark_position].issuer <== mark_issuer[mark_position];
    for (var slot = 0; slot < number_of_issuer_slots; slot++) {
      issuer_is_trusted[mark_position].trusted_issuers[slot] <== trusted_issuers[slot];
    }

    mark_counts[mark_position] <== mark_is_the_agents[mark_position].out * issuer_is_trusted[mark_position].issuer_is_trusted;
    weight_that_counts[mark_position] <== mark_counts[mark_position] * mark_weight[mark_position];
    total += weight_that_counts[mark_position];
  }
  marks_tree.root === marks_root;

  // 4. total < refuse_at; both are small whole numbers (refuse_at is range-checked, total is below 2^comparison_bit_count by construction)
  component refuse_at_is_in_range = Num2Bits(comparison_bit_count);
  refuse_at_is_in_range.in <== refuse_at;
  component total_is_below_refuse_at = LessThan(comparison_bit_count);
  total_is_below_refuse_at.in[0] <== total;
  total_is_below_refuse_at.in[1] <== refuse_at;
  total_is_below_refuse_at.out === 1;

  // 5. the challenge is bound to the proof (dummy square, as in R1)
  signal challenge_squared_that_only_binds_the_public_input;
  challenge_squared_that_only_binds_the_public_input <== challenge * challenge;
}
