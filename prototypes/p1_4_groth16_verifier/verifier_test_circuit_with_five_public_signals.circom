pragma circom 2.0.0;

// Phase -1 prototype P-1.4: a small circuit whose proofs carry FIVE public signals (2 outputs then 3 public inputs), so that the
// verifier's accumulation vk_x = IC[0] + sum(public_i * IC[i+1]) is exercised with several terms.
include "circomlib/circuits/poseidon.circom";

template VerifierTestCircuitWithFivePublicSignals() {
  signal input public_input_a;
  signal input public_input_b;
  signal input public_input_c;
  signal input private_input_d;
  signal output poseidon_of_a_and_b;
  signal output a_times_private_d_plus_c;
  component hasher = Poseidon(2);
  hasher.inputs[0] <== public_input_a;
  hasher.inputs[1] <== public_input_b;
  poseidon_of_a_and_b <== hasher.out;
  a_times_private_d_plus_c <== public_input_a * private_input_d + public_input_c;
}

component main {public [public_input_a, public_input_b, public_input_c]} = VerifierTestCircuitWithFivePublicSignals();
