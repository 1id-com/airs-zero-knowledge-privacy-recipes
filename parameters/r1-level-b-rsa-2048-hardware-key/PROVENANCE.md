# Provenance of the parameters of `r1_level_b_rsa_2048_hardware_key_scoped_nickname_tree_depth_20`

**DEVELOPMENT ONLY, NOT A CEREMONY.** The proving key was made by ONE local phase-2 contribution with throwaway entropy that nobody recorded. Anyone who knew that entropy
could forge proofs. Release 0.1.0 must not be used to protect anything until a public phase-2 ceremony replaces these files (draft Section 8, "Setup and soundness").

## What these files are
- `r1_level_b_rsa_2048_hardware_key_scoped_nickname_tree_depth_20.wasm`: the witness calculator compiled by circom 0.2.23 with flags ['--O2', '-l', 'circuits/level_b'] (5996207 bytes).
- `r1_level_b_rsa_2048_hardware_key_scoped_nickname_tree_depth_20.zkey`: the Groth16 proving key (141263252 bytes; too large to keep in the repository, so it is an asset of the release of the repository: `make parameters` fetches it and checks every byte of it against the SHA-256 in `parameter_files_record.json`).
- `verification_key.json`: the verification key that the verifier libraries bundle.
- `parameter_files_record.json`: the same facts as this page, as data.

## Where they came from
- Circuit main source: `recipes/r1-level-b-hardware-key-for-the-scoped-nickname/circuit/r1_level_b_rsa_2048_hardware_key_scoped_nickname_tree_depth_20.circom`; 194072 constraints, 193188 wires, 7 public inputs, 2 outputs.
- Phase 1: the public Perpetual Powers of Tau of the Privacy and Scaling Explorations project, power 18, downloaded from https://pse-trusted-setup-ppot.s3.eu-central-1.amazonaws.com/pot28_0080/ppot_0080_18.ptau.
  - BLAKE2b-512 of the downloaded file: `6355b8e57582568e1b11efb56719bf20193ce92154c52edb3825e89d47e4c32364134020bca8232671ede0722635e59f528fddfeb24bf95450450fd964142d70`
  - SHA-256 of the file after `snarkjs powersoftau prepare phase2`: `ef40c9b20a3cc75767c91c77ad4fabf905c818b80a041e05112f1f5f4b0c2754`
- Phase 2: `snarkjs groth16 setup` followed by one `snarkjs zkey contribute` (snarkjs 0.8.0); then `snarkjs zkey verify` reported `ZKey Ok!`.
- SHA-256 of the circuit constraint file (`.r1cs`): `cf24f7e143e8ad00d0b1fb8a50890d67b23a069a2827ba1ac984f8457ad64210`
- Built at 2026-12-16T05:10:15Z.

## Upstream circuits inside this circuit
This circuit includes files of other projects, copied into `circuits/third_party/` with their licence files. The facts below are those of `circuits/third_party/MANIFEST.json`:
- `zk-email-verify` (RSAVerifier65537(121, 17): verification of an RSASSA-PKCS1-v1_5 signature with public exponent 65537 over a 2048-bit modulus): https://github.com/zkemail/zk-email-verify at commit `066c8742a5e60519597697e579333b703ffa6ad2`; licence as stated by that repository: MIT (the repository's LICENSE file and the `license` field of packages/circuits/package.json); its licence file is kept at `circuits/third_party/zk-email-verify/LICENSE`.
The vendored files are listed with their hashes, and with what this project changed in them, in `circuits/third_party/MANIFEST.json`. This page states these facts; the licence of this repository is stated in the `LICENSE` file at its top.

## What is and is not established about phase 1
- The PSE project publishes NO hash for this file (its README lists degree, link, number of points and size only; read 2026-12-15). The BLAKE2b-512 above is OUR pin: it was
  recorded at the first download and is trusted on first use. Nobody else vouches for it.
- `snarkjs powersoftau verify` of the raw file as downloaded (SHA-256 `9693220206afab749e3d88d4ab5fdf5d36120ea102e7e587ccea0e7a5208e711`) reported `Powers of Tau Ok!` (snarkjs 0.8.0; gate C2.10 keeps the full output as a
  receipt in `evidence/phase_c2_10_ptau_chain_verification_receipts.json` of the tree where it ran). The file records 62 contributions. The one recorded as #61
  has exactly the three hashes (its challenge, its response and the challenge after it) that the PSE project published for ceremony contribution 80, and the last one is the beacon with the
  published randao_reveal of slot 7,325,000 and 2^31 iterations, applied to that challenge (comparison made by gate C2.10 against the public record copied from README.md and 0080_carter_response/README.md of github.com/privacy-scaling-explorations/perpetualpowersoftau, copied into gate_c2_10 by hand on 2026-12-15).
- The prepared file above (SHA-256 `ef40c9b20a3cc75767c91c77ad4fabf905c818b80a041e05112f1f5f4b0c2754`) is exactly what `snarkjs powersoftau prepare phase2` makes of the raw file: gate C2.10 ran that command again (snarkjs 0.8.0) on the verified raw file and its output has that SHA-256. So the chain verified above is the chain of the file that the proving key was made from.
- What this does NOT show: whoever could build a whole new chain could copy the published values, so the comparison is provenance, not authentication; and nothing here says that
  the circuits are sound (gates C2.1, C2.2 and C2.8 and the planned independent review address that).
- Phase 2 is the single local contribution described at the top of this page: not a ceremony.

## How to check them
In a checkout of the repository, run `make parameters` first: it fetches the proving files that the repository does not carry and checks every byte of every file against `parameter_files_record.json`.

```
python tools/verify_circuit_parameters.py
```
recomputes the SHA-256 of every installed file, recompiles the circuit and compares the constraint file, and (when the powers of tau file is present or can be downloaded)
runs `snarkjs zkey verify` on the proving key. It prints one line per check and exits non-zero on any failure.
