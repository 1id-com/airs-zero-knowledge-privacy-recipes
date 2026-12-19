# Provenance of the parameters of `r1_level_b_p256_hardware_key_scoped_nickname_tree_depth_20`

**DEVELOPMENT ONLY, NOT A CEREMONY.** The proving key was made by ONE local phase-2 contribution with throwaway entropy that nobody recorded. Anyone who knew that entropy
could forge proofs. Release 0.1.0 must not be used to protect anything until a public phase-2 ceremony replaces these files (draft Section 8, "Setup and soundness").

## What these files are
- `r1_level_b_p256_hardware_key_scoped_nickname_tree_depth_20.wasm`: the witness calculator compiled by circom 0.2.23 with flags ['--O2', '-l', 'circuits/level_b'] (18232630 bytes; too large to keep in the repository, so it is an asset of the release of the repository: `make parameters` fetches it and checks every byte of it against the SHA-256 in `parameter_files_record.json`).
- `r1_level_b_p256_hardware_key_scoped_nickname_tree_depth_20.zkey`: the Groth16 proving key (1255791404 bytes; too large to keep in the repository, so it is an asset of the release of the repository: `make parameters` fetches it and checks every byte of it against the SHA-256 in `parameter_files_record.json`).
- `verification_key.json`: the verification key that the verifier libraries bundle.
- `parameter_files_record.json`: the same facts as this page, as data.

## Where they came from
- Circuit main source: `recipes/r1-level-b-hardware-key-for-the-scoped-nickname/circuit/r1_level_b_p256_hardware_key_scoped_nickname_tree_depth_20.circom`; 1980454 constraints, 1965991 wires, 7 public inputs, 2 outputs.
- Phase 1: the Hermez `powersOfTau28_hez_final_21.ptau` of the public Hermez (Polygon) powers of tau ceremony, power 21, downloaded from https://storage.googleapis.com/zkevm/ptau/powersOfTau28_hez_final_21.ptau.
  A `final` file of that ceremony has the beacon applied and is already prepared for phase 2, so it is used as downloaded (no `prepare phase2` step was run).
  - BLAKE2b-512 of the file: `9aef0573cef4ded9c4a75f148709056bf989f80dad96876aadeb6f1c6d062391f07a394a9e756d16f7eb233198d5b69407cca44594c763ab4a5b67ae73254678` (equal to the value that the snarkjs README lists for this file; compared by the builder and by the verification tool on every use)
  - SHA-256 of the file: `cdc7c94a6635bc91466d8c7d96faefe1d17ecc98a3596a748ca1e6c895f8c2b4`
- Phase 2: `snarkjs groth16 setup` followed by one `snarkjs zkey contribute` (snarkjs 0.8.0); then `snarkjs zkey verify` reported `ZKey Ok!`.
- SHA-256 of the circuit constraint file (`.r1cs`): `aa31c5ef8ad1ab38a9f3afd4707222f0ad2ea02f19a9682299b361ce3d4a8f44`
- Built at 2026-12-16T06:20:56Z.

## Upstream circuits inside this circuit
This circuit includes files of other projects, copied into `circuits/third_party/` with their licence files. The facts below are those of `circuits/third_party/MANIFEST.json`:
- `circom-ecdsa-p256` (ECDSAVerifyNoPubkeyCheck(43, 6): verification of an ECDSA signature over P-256 (does NOT check that the public key is on the curve; the publisher must)): https://github.com/privacy-ethereum/circom-ecdsa-p256 at commit `5b916ea5241d07c5b5953dd5724d7fb771ad76d8`; licence as stated by that repository: GNU General Public License version 3 (the repository's LICENSE file; the vendored files carry no per-file licence notice); its licence file is kept at `circuits/third_party/circom-ecdsa-p256/LICENSE`.
  - inside it, `circuits/circom-pairing`: https://github.com/SleepingShell/circom-pairing.git at commit `32d375466837e98c3aa6102d9f53380f66b439bd`; licence as stated by that repository: GNU General Public License version 3 (the repository's LICENSE.md; byte-identical to the licence text of its parent repository).
The vendored files are listed with their hashes, and with what this project changed in them, in `circuits/third_party/MANIFEST.json`. This page states these facts; it takes no decision about the licence of this repository, which is made before publication.

## What is and is not established about phase 1
- The snarkjs README lists the BLAKE2b-512 of this file, and this checkout compared it (above): that ties our copy to the file that the snarkjs project documents.
- NOT done in this checkout: `snarkjs powersoftau verify` of this file (a very long job) and any comparison of the contribution chain inside it with the public Hermez ceremony record.
- What this does NOT show: that the ceremony itself was honest, and nothing here says that the circuits are sound (gates C2.1, C2.2 and C2.8 and the planned independent review address that).
- Phase 2 is the single local contribution described at the top of this page: not a ceremony.

## How to check them
In a checkout of the repository, run `make parameters` first: it fetches the proving files that the repository does not carry and checks every byte of every file against `parameter_files_record.json`.

```
python tools/verify_circuit_parameters.py
```
recomputes the SHA-256 of every installed file, recompiles the circuit and compares the constraint file, and (when the powers of tau file is present or can be downloaded)
runs `snarkjs zkey verify` on the proving key. It prints one line per check and exits non-zero on any failure.
For THIS circuit the routine run skips `snarkjs zkey verify`: snarkjs zkey verify of this circuit (1,980,454 constraints) takes about 34 minutes and 9 GB (the builder measured 2023.8 s and 8849 MB), too much for a routine run. The builder ran it once and it reported `ZKey Ok!` (2023.8 s, peak 8849 MB); `python tools/verify_circuit_parameters.py --include-the-heavy-zkey-verification <parameters_directory_name>` runs it again.
