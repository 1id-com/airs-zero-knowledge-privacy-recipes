# Provenance of the parameters of `r8_invisible_reputation_16_marks_list_tree_depth_20`

**DEVELOPMENT ONLY, NOT A CEREMONY.** The proving key was made by ONE local phase-2 contribution with throwaway entropy that nobody recorded. Anyone who knew that entropy
could forge proofs. Release 0.1.0 must not be used to protect anything until a public phase-2 ceremony replaces these files (draft Section 8, "Setup and soundness").

## What these files are
- `r8_invisible_reputation_16_marks_list_tree_depth_20.wasm`: the witness calculator compiled by circom 0.2.23 with flags ['--O2'] (3555631 bytes).
- `r8_invisible_reputation_16_marks_list_tree_depth_20.zkey`: the Groth16 proving key (22324512 bytes; too large to keep in the repository, so it is an asset of the release of the repository: `make parameters` fetches it and checks every byte of it against the SHA-256 in `parameter_files_record.json`).
- `verification_key.json`: the verification key that the verifier libraries bundle.
- `parameter_files_record.json`: the same facts as this page, as data.

## Where they came from
- Circuit main source: `recipes/r8-invisible-reputation-presentation/circuit/r8_invisible_reputation_16_marks_list_tree_depth_20.circom`; 21534 constraints, 21627 wires, 12 public inputs, 2 outputs.
- Phase 1: the public Perpetual Powers of Tau of the Privacy and Scaling Explorations project, power 15, downloaded from https://pse-trusted-setup-ppot.s3.eu-central-1.amazonaws.com/pot28_0080/ppot_0080_15.ptau.
  - BLAKE2b-512 of the downloaded file: `a6dd3adcf80f6716c4d082be2626e790af1f5ed3d760814dc439a07d91e93421382c91d4f705abe8cd90ef1956e4b7eaf58db29d81be5abe624dab4dae827f24`
  - SHA-256 of the file after `snarkjs powersoftau prepare phase2`: `5c7e772315720ce422383b100c4dc9b6db5b1711812f5a0d1d313f4ea54409e7`
- Phase 2: `snarkjs groth16 setup` followed by one `snarkjs zkey contribute` (snarkjs 0.8.0); then `snarkjs zkey verify` reported `ZKey Ok!`.
- SHA-256 of the circuit constraint file (`.r1cs`): `8964236e4c78fe18b302780155e84aa372a63c5be74e51abd074ec71d98788b9`
- Built at 2026-12-15T17:20:58Z.

## What is and is not established about phase 1
- The PSE project publishes NO hash for this file (its README lists degree, link, number of points and size only; read 2026-12-15). The BLAKE2b-512 above is OUR pin: it was
  recorded at the first download and is trusted on first use. Nobody else vouches for it.
- The contribution chain recorded inside this file has NOT been verified and compared with the public ceremony record in this checkout (run gate C2.10, which keeps a receipt).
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
