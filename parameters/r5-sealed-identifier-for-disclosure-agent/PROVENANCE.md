# Provenance of the parameters of `r5_sealed_identifier_for_disclosure_agent_tree_depth_20`

**DEVELOPMENT ONLY, NOT A CEREMONY.** The proving key was made by ONE local phase-2 contribution with throwaway entropy that nobody recorded. Anyone who knew that entropy
could forge proofs. Release 0.1.0 must not be used to protect anything until a public phase-2 ceremony replaces these files (draft Section 8, "Setup and soundness").

## What these files are
- `r5_sealed_identifier_for_disclosure_agent_tree_depth_20.wasm`: the witness calculator compiled by circom 0.2.23 with flags ['--O2'].
- `r5_sealed_identifier_for_disclosure_agent_tree_depth_20.zkey`: the Groth16 proving key (6768984 bytes; not copied by the release tool).
- `verification_key.json`: the verification key that the verifier libraries bundle.
- `parameter_files_record.json`: the same facts as this page, as data.

## Where they came from
- Circuit main source: `recipes/r5-sealed-identifier-for-disclosure-agent/circuit/r5_sealed_identifier_for_disclosure_agent_tree_depth_20.circom`; 11102 constraints, 11124 wires, 4 public inputs, 5 outputs.
- Phase 1: the public Perpetual Powers of Tau of the Privacy and Scaling Explorations project, power 14, downloaded from https://pse-trusted-setup-ppot.s3.eu-central-1.amazonaws.com/pot28_0080/ppot_0080_14.ptau.
  - BLAKE2b-512 of the downloaded file: `a91842802f01b33fd42f5f69c3e49879ae03f0ae1f448b0c151244c9957024bd30bf5e3cc999ff2aeb02ebb959124a3a6a3cc20691cb4843a1234a02232072f3`
  - SHA-256 of the file after `snarkjs powersoftau prepare phase2`: `427b5a6c07ba401548c22b87c2640eba7c63a0259b6a81ede87ff99a7088a119`
- Phase 2: `snarkjs groth16 setup` followed by one `snarkjs zkey contribute` (snarkjs 0.8.0); then `snarkjs zkey verify` reported `ZKey Ok!`.
- SHA-256 of the circuit constraint file (`.r1cs`): `0cb107a4e1e38b08dfd003d8fc22320e10b875800df7cc472bd28b38cb0e769b`
- Built at 2026-12-15T22:43:13Z.

## What is and is not established about phase 1
- The PSE project publishes NO hash for this file (its README lists degree, link, number of points and size only; read 2026-12-15). The BLAKE2b-512 above is OUR pin: it was
  recorded at the first download and is trusted on first use. Nobody else vouches for it.
- The contribution chain recorded inside this file has NOT been verified and compared with the public ceremony record in this checkout (run gate C2.10, which keeps a receipt).
- What this does NOT show: whoever could build a whole new chain could copy the published values, so the comparison is provenance, not authentication; and nothing here says that
  the circuits are sound (gates C2.1, C2.2 and C2.8 and the planned independent review address that).
- Phase 2 is the single local contribution described at the top of this page: not a ceremony.

## How to check them
```
python tools/verify_circuit_parameters.py
```
recomputes the SHA-256 of every installed file, recompiles the circuit and compares the constraint file, and (when the powers of tau file is present or can be downloaded)
runs `snarkjs zkey verify` on the proving key. It prints one line per check and exits non-zero on any failure.
