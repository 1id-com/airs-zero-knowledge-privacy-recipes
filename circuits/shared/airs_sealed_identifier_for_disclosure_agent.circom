pragma circom 2.0.0;

// Shared circuit template of recipe R5 "Break-Glass Seal" (draft Section 5.5 and Appendix B, "Break-Glass Seal (R5)"; EXPERIMENTAL).
// The draft says: "As R1, with entry = H(H(P(secret)), v), where v is the canonical identifier encoded as a number below the size of the field. The publisher computes the entry from the
// commitment and the identifier it has authenticated. The proof adds a public input pk (the Disclosure Agent's key, which the Relying Party checks against its published policy) and a public
// output box, and shows that box = Enc(pk, v; r) for private fresh randomness r."
// Relation:
//   public inputs:  scope, challenge, pk = (disclosure_agent_public_key_x, disclosure_agent_public_key_y)
//   public outputs: list_root, nickname, box = (box_ephemeral_public_key_x, box_ephemeral_public_key_y, box_masked_identifier)
//   private inputs: secret, v (identifier_as_field_element), r (ephemeral_secret), and the Merkle path of the entry
//   commitment = H(label_list_entry, P(secret)) is the very value that an R1 list holds as its entry (the agent hands it to the publisher at enrollment);
//   entry = H(label_sealed_entry, commitment, v) is on the path to list_root: the PUBLISHER works the entry out from the commitment and the identifier that it has authenticated, so the
//     agent cannot put another identifier into its entry;
//   nickname = H(label_scoped_nickname, scope, secret) as in R1;
//   box = (R, c): R = P(r) = r * Base8 (the ephemeral public key), S = r * pk, k = H(label_seal_key, Sx, Sy), c = v + H(label_seal_stream, k) (in the field).
//   The Disclosure Agent with the secret d (pk = P(d)) works out S = d * R, then k, then v = c - H(label_seal_stream, k).
// HAZARDS (found by prototype P-5.1 and recorded in DECISIONS F49): circomlib's EscalarMulAny "assumes that p is in the subgroup and it is different to 0", and it silently replaces an x of 0 by
// a fixed point ("force G8 point if input point is zero"). With the neutral point as pk the shared point would be r * Base8 = R, which is PUBLISHED, so anybody could open the box and this circuit
// would still prove it. The circuit therefore refuses pk with x = 0 (the neutral point (0, 1) and the point of order 2 (0, -1)) and pk that is not on the curve.
// MEASURED by gate C5.1 check 3 (not assumed): a pk of small order only (order 4 or 8, x not 0) has no proof for any r, because circomlib's BitElementMulAny doubles the base point unconditionally,
// such a base reaches the point of order two, and MontgomeryDouble's constraint cannot hold there; that is an effect of circomlib's internals and nothing relies on it. A pk with a part in the
// prime-order subgroup AND a part of small order (a subgroup point plus a point of order 2, 4 or 8) is NOT excluded inside the circuit (that would take a multiplication by the group order):
// the PROVER function refuses every key outside the prime-order subgroup before it proves, the openers refuse such a box or key, and the VERIFIER compares the key of the presentation with the
// key of its own policy.
// The labels, the curve constants and the building blocks come from the generated constants and from the shared R1 file.

include "airs_scoped_nickname_from_list_membership.circom";
include "circomlib/circuits/escalarmulany.circom";
include "circomlib/circuits/babyjub.circom";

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
  sealed_entry_hash.inputs[0] <== airs_hash_label_sealed_entry();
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

  // The key of the Disclosure Agent is a point of the curve, and its x is not 0 (see the hazards above).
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
  box_key_hash.inputs[0] <== airs_hash_label_seal_key();
  box_key_hash.inputs[1] <== diffie_hellman_point.out[0];
  box_key_hash.inputs[2] <== diffie_hellman_point.out[1];

  component box_stream_hash = Poseidon(2);
  box_stream_hash.inputs[0] <== airs_hash_label_seal_stream();
  box_stream_hash.inputs[1] <== box_key_hash.out;

  box_masked_identifier <== identifier_as_field_element + box_stream_hash.out;

  // The challenge is a public input that no other constraint uses. This dummy square keeps it in the constraint system, so the proof is bound to it (as in R1).
  signal challenge_squared_that_only_binds_the_public_input;
  challenge_squared_that_only_binds_the_public_input <== challenge * challenge;
}
