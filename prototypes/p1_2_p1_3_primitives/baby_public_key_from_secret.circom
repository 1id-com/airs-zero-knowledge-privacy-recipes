pragma circom 2.0.0;

// Phase -1 prototype P-1.3: circomlib BabyPbk (public key = secret * Base8 on Baby Jubjub), all private.
// NOTE: BabyPbk accepts any 253-bit input, i.e. also secret + l: the range check secret < l is NOT inside BabyPbk.
include "circomlib/circuits/babyjub.circom";

template BabyPublicKeyFromSecret() {
  signal input secret_scalar;
  signal output public_key_x;
  signal output public_key_y;
  component derive = BabyPbk();
  derive.in <== secret_scalar;
  public_key_x <== derive.Ax;
  public_key_y <== derive.Ay;
}

component main = BabyPublicKeyFromSecret();
