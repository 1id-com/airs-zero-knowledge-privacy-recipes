pragma circom 2.0.0;

// Phase -1 prototype P-1.2: circomlib Poseidon with 2 input(s), all private, one output (the hash).
// Compared against circomlibjs and against our Python Poseidon by gates/gate_m1_2_poseidon_parity.py.
include "circomlib/circuits/poseidon.circom";

template PoseidonWithFixedInputCount() {
  signal input inputs_to_hash[2];
  signal output poseidon_hash;
  component hasher = Poseidon(2);
  for (var position = 0; position < 2; position++) {
    hasher.inputs[position] <== inputs_to_hash[position];
  }
  poseidon_hash <== hasher.out;
}

component main = PoseidonWithFixedInputCount();
