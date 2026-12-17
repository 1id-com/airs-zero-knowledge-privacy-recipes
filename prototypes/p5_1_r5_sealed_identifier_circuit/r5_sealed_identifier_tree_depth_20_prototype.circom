pragma circom 2.0.0;

// PROTOTYPE P-5.1 (not a recipe circuit yet): R5 "Break-Glass Seal" at list depth 20, to measure constraints, compile time and one witness BEFORE the relation is frozen.
// Relation (draft Appendix B, "Break-Glass Seal (R5)", which says "As R1, with entry = H(H(P(secret)), v)" and adds a public input pk and a public output box):
//   public inputs: scope, challenge, pk (the Disclosure Agent's public key, two coordinates); public outputs: list_root, nickname, box (three numbers); private inputs: secret, v, r, the Merkle path.
//   commitment = H(label_list_entry, P(secret)) (the very value that an R1 list holds as the entry; the agent hands it to the publisher at enrollment);
//   entry = H(label_sealed_entry, commitment, v) is on the path to list_root, where v is the canonical identifier as a number (the PUBLISHER works the entry out from the commitment and the
//     identifier that it has authenticated, so the agent cannot put another identifier into its entry);
//   nickname = H(label_nickname, scope, secret);
//   box = Enc(pk, v; r) = (R, c): R = P(r) = r * Base8 (the ephemeral public key), S = r * pk (the Diffie-Hellman point), k = H(label_seal_key, S), c = v + H(label_seal_stream, k).
//   The Disclosure Agent with the secret d (pk = P(d)) gets S = d * R, then k, then v = c - H(label_seal_stream, k).
// The three labels below are LOCAL to this prototype (the final labels will be added to spec/hash_domain_separation_labels.json and generated into airs_spec_constants.circom).
// circomlib's EscalarMulAny says: "This function assumes that p is in the subgroup and it is different to 0": the circuit checks only that pk is a point of the curve; that pk is a point of the
// prime-order subgroup, not 0 and not of small order, is checked by the PROVER before it proves (a Relying Party that publishes a small-order key could otherwise read the box) and the
// VERIFIER compares pk with the key in the Relying Party's published policy.
include "airs_scoped_nickname_from_list_membership.circom";
include "circomlib/circuits/escalarmulany.circom";
include "circomlib/circuits/babyjub.circom";

function prototype_label_sealed_entry() { return 611464422964966066383107337848176233393343505971578766914169; }   // "airs-zkpr-v1/sealed-entry"
function prototype_label_seal_key() { return 142367655170375031042636217979755306940837640496505; }                // "airs-zkpr-v1/seal-key"
function prototype_label_seal_stream() { return 2388532902206898696809013038469438411692732324400618365293; }      // "airs-zkpr-v1/seal-stream"

template AirsSealedIdentifierForDisclosureAgent(tree_depth) {
  signal input scope;                                // public
  signal input challenge;                            // public
  signal input disclosure_agent_public_key_x;        // public: from the Relying Party's published policy
  signal input disclosure_agent_public_key_y;        // public
  signal input secret;                               // private
  signal input identifier_as_field_element;          // private: v
  signal input ephemeral_secret;                     // private: r, fresh for every presentation
  signal input sibling_hashes[tree_depth];           // private
  signal input leaf_index_bits[tree_depth];          // private
  signal output list_root;
  signal output nickname;
  signal output box_ephemeral_public_key_x;
  signal output box_ephemeral_public_key_y;
  signal output box_masked_identifier;

  component derive_agent_public_key = AirsBabyJubjubPublicKeyFromCanonicalSecret();
  derive_agent_public_key.secret <== secret;

  component enrollment_commitment_hash = Poseidon(3);
  enrollment_commitment_hash.inputs[0] <== airs_hash_label_list_entry();
  enrollment_commitment_hash.inputs[1] <== derive_agent_public_key.public_key_x;
  enrollment_commitment_hash.inputs[2] <== derive_agent_public_key.public_key_y;

  component sealed_entry_hash = Poseidon(3);
  sealed_entry_hash.inputs[0] <== prototype_label_sealed_entry();
  sealed_entry_hash.inputs[1] <== enrollment_commitment_hash.out;
  sealed_entry_hash.inputs[2] <== identifier_as_field_element;

  component path_to_root = AirsPoseidonMerklePathToRoot(tree_depth);
  path_to_root.leaf <== sealed_entry_hash.out;
  for (var level = 0; level < tree_depth; level++) {
    path_to_root.sibling_hashes[level] <== sibling_hashes[level];
    path_to_root.leaf_index_bits[level] <== leaf_index_bits[level];
  }
  list_root <== path_to_root.root;

  component nickname_hash = Poseidon(3);
  nickname_hash.inputs[0] <== airs_hash_label_scoped_nickname();
  nickname_hash.inputs[1] <== scope;
  nickname_hash.inputs[2] <== secret;
  nickname <== nickname_hash.out;

  // The key of the Disclosure Agent is a point of the curve (see the note at the top about the subgroup) and its x is not 0: the two points of the curve with x = 0 are the neutral point (0, 1)
  // and the point of order 2 (0, -1). circomlib's EscalarMulAny SILENTLY replaces a zero x by a fixed point ("force G8 point if input point is zero"), so with the neutral point as the key the
  // box would be made with a key that everybody can work out, and this circuit would still prove it.
  component disclosure_agent_key_is_on_the_curve = BabyCheck();
  disclosure_agent_key_is_on_the_curve.x <== disclosure_agent_public_key_x;
  disclosure_agent_key_is_on_the_curve.y <== disclosure_agent_public_key_y;
  component disclosure_agent_key_x_is_zero = IsZero();
  disclosure_agent_key_x_is_zero.in <== disclosure_agent_public_key_x;
  disclosure_agent_key_x_is_zero.out === 0;

  // R = P(r), with the same canonical-scalar rule as for the secret (1 <= r <= l - 1).
  component derive_ephemeral_public_key = AirsBabyJubjubPublicKeyFromCanonicalSecret();
  derive_ephemeral_public_key.secret <== ephemeral_secret;
  box_ephemeral_public_key_x <== derive_ephemeral_public_key.public_key_x;
  box_ephemeral_public_key_y <== derive_ephemeral_public_key.public_key_y;

  // S = r * pk (the one expensive part: a multiplication of an arbitrary point, which the fixed-base multiplication above is not).
  component ephemeral_secret_in_bits = Num2Bits(253);
  ephemeral_secret_in_bits.in <== ephemeral_secret;
  component diffie_hellman_point = EscalarMulAny(253);
  diffie_hellman_point.p[0] <== disclosure_agent_public_key_x;
  diffie_hellman_point.p[1] <== disclosure_agent_public_key_y;
  for (var bit_position = 0; bit_position < 253; bit_position++) {
    diffie_hellman_point.e[bit_position] <== ephemeral_secret_in_bits.out[bit_position];
  }

  component box_key_hash = Poseidon(3);
  box_key_hash.inputs[0] <== prototype_label_seal_key();
  box_key_hash.inputs[1] <== diffie_hellman_point.out[0];
  box_key_hash.inputs[2] <== diffie_hellman_point.out[1];

  component box_stream_hash = Poseidon(2);
  box_stream_hash.inputs[0] <== prototype_label_seal_stream();
  box_stream_hash.inputs[1] <== box_key_hash.out;

  box_masked_identifier <== identifier_as_field_element + box_stream_hash.out;

  // The challenge is bound as in R1 (a public input that no other constraint uses).
  signal challenge_squared_that_only_binds_the_public_input;
  challenge_squared_that_only_binds_the_public_input <== challenge * challenge;
}

component main {public [scope, challenge, disclosure_agent_public_key_x, disclosure_agent_public_key_y]} = AirsSealedIdentifierForDisclosureAgent(20);
