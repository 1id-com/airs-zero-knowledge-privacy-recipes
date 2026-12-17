pragma circom 2.0.0;

// Phase -1 prototype P-1.1: smallest circuit that uses circomlib Poseidon, with one public input and one output.
// Used only to prove that the pinned toolchain (circom2, circomlib, snarkjs) works end to end. Not a recipe.
include "circomlib/circuits/poseidon.circom";

template ToolchainSmoke() {
  signal input public_value_a;
  signal input private_value_b;
  signal output poseidon_hash_of_a_and_b;
  component hasher = Poseidon(2);
  hasher.inputs[0] <== public_value_a;
  hasher.inputs[1] <== private_value_b;
  poseidon_hash_of_a_and_b <== hasher.out;
}

component main {public [public_value_a]} = ToolchainSmoke();
