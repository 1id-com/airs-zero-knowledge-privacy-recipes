# R11 Secret Ballot

Draft: Section 5.11 and Appendix B ("What a presentation must show for R9 to R15") of [draft-drake-agent-identity-privacy](https://github.com/1id-com/draft-drake-agent-identity-privacy).

**What it does.** Each eligible voting right casts one encrypted ballot. The ballot box learns that a ballot is valid and comes from a right that has not voted, and never which choice it holds. The tally is decrypted only by a threshold of authorities, and only as a SUM; anyone can check the whole count from the public board. R11 adds no circuit: a ballot carries a real [R3](../r3-one-participation-per-hardware-unit/README.md) presentation, and the ballot itself is exponential ElGamal on Baby Jubjub with zero-knowledge proofs written in this repository (in Python and in JavaScript, checked against an oracle that the gate writes separately).

**How it works.**

- **Key.** A dealer makes the tally key x, publishes H = xG, shares x among n authorities with Shamir's scheme (the code of R5) and publishes each authority's public share key.
- **Ballot.** For k choices a ballot is k exponential-ElGamal ciphertexts: a 1 in the component of the chosen choice and a 0 in every other. It carries a zero-knowledge proof for every component that it holds a 0 or a 1, and one proof that the components add up to exactly 1, so it is a vote for exactly one existing choice and nothing more is learnt. All proofs are bound to the election and to the fresh challenge of the box for THIS casting, so a ballot copied to another election or another casting fails.
- **Casting.** The voter asks the box for a fresh challenge, makes the ballot, and shows an R3 presentation for the voting-rights list: its campaign is `ballot-<election identifier>`, so a voting right has ONE nickname in this election, and the challenge of the presentation covers a digest of the whole ballot. The box checks, cheapest first: the challenge is one it issued and has not yet used; the ballot and its proofs; then the presentation, which records the nickname (a second ballot of the same right is refused with `participation_already_recorded`). A ballot refused before the presentation is checked never uses up the voting right.
- **Tally.** Anyone adds the ballots component by component. Each authority publishes, for every choice, its partial decryption with a Chaum-Pedersen proof that it used its own key share; any t partial decryptions combine into the sums, and nothing but the sums is ever decrypted.
- **Audit.** `audit_the_published_result` recomputes everything from the public bulletin board: every ballot's proofs and (with the trusted roots) every presentation, the sum, every decryption proof and the counts.

## Use it

Python (the R9 to R15 modules are loaded by name):

```python
from airs_zero_knowledge_privacy_recipes.recipe_modules_locator import load_recipe_module

secret_ballot = load_recipe_module("r11-secret-ballot", "secret_ballot")

dealing = secret_ballot.deal_the_tally_key_to_the_authorities(               # a dealer; hand each authority its own share
    election_identifier="board-2026-12", choice_names=["yes", "no"], threshold=2, number_of_authorities=3)
box = secret_ballot.BallotBox(election_parameters=dealing.election_parameters, verifier_origin="https://vote.example",
                              trusted_signed_list_roots=roots_cached_from_the_publisher)

challenge = box.issue_a_fresh_challenge_for_one_voter()                       # the voter asks the box
ballot = secret_ballot.create_a_ballot(election_parameters=dealing.election_parameters, choice_index=0, fresh_challenge_wire_text_of_the_ballot_box=challenge)
presentation = secret_ballot.create_the_presentation_that_casts_a_ballot(
    secret_scalar=secret, published_list_text=list_text, signed_root_record=newest_signed_root, trusted_publisher_public_keys_hexadecimal=[publisher_key],
    verifier_origin="https://vote.example", election_parameters=dealing.election_parameters, ballot=ballot, fresh_challenge_wire_text_of_the_ballot_box=challenge)
verdict = box.accept_a_ballot(ballot=ballot, presentation=presentation, fresh_challenge_wire_text=challenge)

box.close_the_voting()                                                        # then the authorities each make a decryption share of the encrypted tally,
encrypted_tally = secret_ballot.compute_the_encrypted_tally(election_parameters=dealing.election_parameters, ballots=[entry["ballot"] for entry in box.get_the_bulletin_board()])
# make_the_decryption_share_of_one_authority(...), combine_the_decryption_shares_into_the_counts(...), publish_the_result(...), and anyone can run:
# audit_the_published_result(election_parameters=..., bulletin_entries=..., published_result=...)
```

JavaScript has the same function and class names (`create_a_ballot`, `BallotBox`, `audit_the_published_result`, and so on), with the verdicts as plain objects.

## What it does NOT do

Each limit is shown by a test of gate C7.3, check 7.

- **It is not receipt-free.** A voter who keeps the randomness of the ciphertexts can prove to a buyer or a coercer how they voted, and a coercer who watches the casting sees everything.
- **It does not know people.** The voting-rights list holds hardware units (R3): a person with two admitted units votes twice, and nothing here can tell.
- **The tally key is made by a dealer who sees it** (no distributed key generation), and one party who knows the whole key and sees the board can read every ballot.
- **It does not stop a box from silently dropping a ballot.** There is no signed receipt, and an audit of a board that lacks a ballot passes (the voter can see the omission, not prove it).
- **Who voted is public** (the nickname of each ballot), and in a small or unanimous election the totals themselves reveal votes.
- One choice among k only (no ranking, no write-ins); the arithmetic is not constant-time; no formal proof of ballot privacy is claimed, and no indistinguishability test is run.

## Files

- [`python/secret_ballot.py`](python/secret_ballot.py) and [`javascript/secret_ballot.mjs`](javascript/secret_ballot.mjs): the key dealing, the ballot, the ballot box, the tally and the audit.
- [`../../python/airs_zero_knowledge_privacy_recipes/core/exponential_elgamal_with_zero_knowledge_proofs_on_baby_jubjub.py`](../../python/airs_zero_knowledge_privacy_recipes/core/exponential_elgamal_with_zero_knowledge_proofs_on_baby_jubjub.py) and its [JavaScript version](../../javascript/src/core/exponential_elgamal_with_zero_knowledge_proofs_on_baby_jubjub.mjs): the encryption and its proofs.
- The ballots use the R3 parameters in [`../../parameters/r1-scoped-nickname-presentation/`](../../parameters/r1-scoped-nickname-presentation/).

## Run it

- `.venv312/bin/python tools/run_all_gates.py --include-slow --only gate_c7_3_`: ballots in both languages with real R3 presentations, an oracle written inside the gate for the ElGamal and the proofs, every refusal, and the limits above shown.

## Status

Alpha. The ElGamal and the proofs are this repository's own code (not constant-time, not audited): replacing them with a reviewed implementation is planned. Development parameters for the R3 proofs, and no independent review.
