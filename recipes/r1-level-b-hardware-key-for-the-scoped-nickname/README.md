# Level B: R1 with a Hardware Key (experimental)

Draft: Section 3.1 ("Two Levels of Proof") and Appendix B ("The hardware key (Level B), for any recipe built on a secret") of [draft-drake-agent-identity-privacy](https://github.com/1id-com/draft-drake-agent-identity-privacy).

**EXPERIMENTAL.** The Level B circuits are large, the parameters are for development only, and nothing here has been independently reviewed. This directory builds Level B for R1 (the scoped nickname) only; the draft allows it for any recipe built on a secret.

**What it does.** The same presentation as [R1](../r1-scoped-nickname-presentation/README.md) (a nickname that only this service and period can compute, shown without revealing which list entry is the agent's), and in addition the agent proves that the entry on the list is bound to a *hardware key* and that this key has just signed the service's challenge. A copy of the agent's secret on another machine cannot make a presentation: it has no way to make the device sign. Two key types: `p256` (a TPM, a YubiKey, a platform authenticator or any P-256 signer) and `rsa_2048` (devices and smart cards with RSA-2048, the "sovereign tier" of the registry).

**Relation (Appendix B).** The publisher builds each entry from the operational public key pk that AIRS has authenticated for the identity, so the entry on the list is H(entry, H(pk)), where entry is the entry R1 would otherwise use. The challenge is a public input, and the private inputs pk and sig are added. The proof also shows that the entry on the path to list_root is H(entry, H(pk)) for this pk, and that sig is a valid signature on the challenge under pk (ECDSA over P-256 with SHA-256, or RSASSA-PKCS1-v1_5 with SHA-256 for RSA-2048).

## Use it

Python (the signer is the function from the 32-octet digest to the signature octets that the device or the application provides):

```python
from airs_zero_knowledge_privacy_recipes import (
    create_scoped_nickname_with_hardware_key_presentation, verify_scoped_nickname_with_hardware_key_presentation)

presentation = create_scoped_nickname_with_hardware_key_presentation(
    hardware_key_type_name="p256", secret_scalar=secret, hardware_public_key=public_key, hardware_signer=device_signs_this_digest,
    published_list_text=list_text, signed_root_record=newest_signed_root, trusted_publisher_public_keys_hexadecimal=[publisher_key],
    relying_party_origin="https://shop.example", challenge=challenge)

result = verify_scoped_nickname_with_hardware_key_presentation(                  # the service
    hardware_key_type_name="p256", presentation=body, relying_party_origin="https://shop.example", nickname_period="2026-12",
    expected_challenge=challenge_sent_to_this_agent, trusted_signed_list_roots=roots)
if not result.is_valid:
    reject(result.reason_for_rejection)
```

JavaScript has the same names and options.

**Signing with the key that already signs for the agent's identity.** The key that stands behind the list entry should be the SAME key that signs for the agent's `urn:aid:...` identity (the TPM, YubiKey, Secure Enclave or software key that the 1id software already signs with, touchlessly), so a machine needs no second key and no person. One call makes the three hardware-key arguments from the identity of this machine:

```python
from airs_zero_knowledge_privacy_recipes import make_the_hardware_key_arguments_of_a_level_b_presentation_from_the_one_id_identity_of_this_machine

key_arguments = make_the_hardware_key_arguments_of_a_level_b_presentation_from_the_one_id_identity_of_this_machine(challenge)
presentation = create_scoped_nickname_with_hardware_key_presentation(
    hardware_key_type_name=key_arguments.hardware_key_type_name, hardware_public_key=key_arguments.hardware_public_key,
    hardware_signer=key_arguments.hardware_signer, secret_scalar=secret, published_list_text=list_text,
    signed_root_record=newest_signed_root, trusted_publisher_public_keys_hexadecimal=[publisher_key],
    relying_party_origin="https://shop.example", challenge=challenge)
```

The signer made for one challenge asks the 1id signer exactly once, signs only the digest of that challenge's Level B message, checks the signature under the identity's public key before it hands it on, and refuses a key that Level B cannot use (Ed25519, P-384, RSA of another size) before anything is signed. No private key is read and no network is used. Route `sdk` signs through the `oneid` Python package; route `helper` starts the 1id helper program for the TPM key (the default) or the YubiKey (`piv`).

## What it does NOT do

- It does not make the proof small or fast. A P-256 proof takes about 3.5 to 4 minutes and about 10 GB of memory on the machine that proves it (212 to 242 seconds in our runs); an RSA-2048 proof takes about 12 seconds. The P-256 proving key is 1.26 GB. The proving keys are not part of a release: `make build` makes them, and the verification keys are small.
- The binding of the hardware key to the list entry is the publisher's rule (the entry is made from the key that AIRS authenticated for the identity); the proof shows that the entry was so made, not that the publisher did it honestly.
- It does not hide the key type: the service knows whether a presentation used `p256` or `rsa_2048`.
- Not every device can sign here: Ed25519 keys and P-384 keys are refused.
- A YubiKey route through the 1id helper exists, but no Level B signature has been made through it yet: the one real YubiKey of this project signed through a standard smart-card command instead, because the helper opens the card exclusively and a web browser held it (the TPM key of a real laptop did sign through the helper: see Status).

## Files

- [`python/scoped_nickname_with_hardware_key_presentation.py`](python/scoped_nickname_with_hardware_key_presentation.py) and [`javascript/scoped_nickname_with_hardware_key_presentation.mjs`](javascript/scoped_nickname_with_hardware_key_presentation.mjs): the prover and the verifier.
- [`circuit/`](circuit/): the P-256 and the RSA-2048 circuits.
- [`../../parameters/r1-level-b-p256-hardware-key/`](../../parameters/r1-level-b-p256-hardware-key/) and [`../../parameters/r1-level-b-rsa-2048-hardware-key/`](../../parameters/r1-level-b-rsa-2048-hardware-key/): verification keys, witness calculators and provenance pages (each says how its files were made).
- [`../../python/airs_zero_knowledge_privacy_recipes/agent/level_b_signers_that_use_the_one_id_identity_signer.py`](../../python/airs_zero_knowledge_privacy_recipes/agent/level_b_signers_that_use_the_one_id_identity_signer.py) and the [JavaScript version](../../javascript/src/agent/level_b_signers_that_use_the_one_id_identity_signer.mjs): the 1id identity signer adapter.
- [`../../vectors/r1-level-b-p256-hardware-key.json`](../../vectors/r1-level-b-p256-hardware-key.json) and [`../../vectors/r1-level-b-rsa-2048-hardware-key.json`](../../vectors/r1-level-b-rsa-2048-hardware-key.json): test vectors for both libraries.

## Run it

- `make parameters`, then `.venv312/bin/python tools/run_all_gates.py --include-slow --only gate_c6_`: the arithmetic, the relation tests, real proofs in both languages and the forged-statement test.
- `.venv312/bin/python tools/run_all_gates.py --include-slow --only gate_c6_9_`: the 1id identity signer adapters (about 80 seconds), with real RSA proofs in both languages and a recorded answer of a real TPM that both languages check.

## Status

Experimental. Development parameters, no independent review. Real P-256 and RSA-2048 proofs are made and verified by both libraries. The adapters were run with the software identity of a test and with a test double of the helper; a challenge signed by the real TPM of a laptop through the 1id helper was recorded, and both libraries accept the recorded answer and refuse altered copies of it. A real YubiKey, whose slot-9a key its own certificate chain (up to Yubico's root) attests, also signed a Level B challenge, through a standard smart-card command and not through the 1id helper, and both libraries accept the proofs made from that signature; that key is not the key of a 1id identity, and the route through the helper for a YubiKey is not recorded yet. The circuits are built on circuits of other projects (circom-ecdsa-p256, under GPL-3.0, and zk-email-verify, under MIT): [`../../circuits/third_party/MANIFEST.json`](../../circuits/third_party/MANIFEST.json) records the upstream commits and the hash of every file, with the changes this project made, and each directory there holds its licence text.
