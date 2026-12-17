"""Phase 7 gate C7.3 R11 SECRET BALLOT (own code, in BOTH languages): an election of k choices in which every ballot is a vector of exponential-ElGamal ciphertexts (the prime-order subgroup of Baby Jubjub) with
a zero-or-one proof for each component and a proof that the components add up to 1, accompanied by a REAL R3 presentation (a Groth16 proof of this repository, a nickname scoped to the ballot) whose challenge
covers the digest of the ballot; the tally key is shared by Shamir shares, the count is decrypted by t authorities, each with a Chaum-Pedersen proof, and anyone audits the whole count from the public board.

RUN PRECONDITIONS: project virtualenv python with `cryptography`; `npm ci` done and the R3 parameters built (`make parameters`); Node 20. No network. About 60 real R3 presentations (2 to 3 s each to make,
1 to 2 s each to check) and the same number of ballots checked in both languages: about 6 minutes (tagged slow).

What this file writes itself (never taken from the library it tests, tools/phase7_secret_ballot_gate_helpers.py): a Baby Jubjub implementation of its own and, from it, independent verifiers of the
ciphertexts, of every zero-or-one proof, of the sum proof, of every decryption share and of the final counts; the contexts and digests that the proofs and the covering challenge are made over; the
composition challenge of the covering rule (`oracle_composition_challenge_wire_text` of tools/phase7_gate_helpers.py); the votes, the expected counts and every expected reason code (typed here); the
cheating ballots (made by hand from the core functions, as a voter who knows the protocol and does not follow it); the written forms of the secrets that are scanned for.

Checks (all GATED; the JavaScript library is driven through one Node session, so every language runs the same scenario with the same inputs):
  1. THE ORACLE AND THE LIBRARIES AGREE ON ONE BALLOT: the oracle's constants equal the library's frozen constants; neither R11 file imports a third-party library (own code: the proofs are written here and
     in the core, and checked against the oracle); both languages make a ballot with the SAME randomness: the ciphertexts are equal to each other and to the oracle's (r G, m G + r H), the proofs differ (they
     are randomized) and BOTH ballots verify under the oracle and under BOTH libraries; the digest of a ballot and the covering challenge of both libraries equal the oracle's; the cheating ballots (two votes,
     nobody, a 2 in one component) are refused by the oracle and by both libraries.
  2. AN HONEST ELECTION OF 20 VOTERS AND 3 CHOICES, THE BOX IN PYTHON: every even voter makes ballot and presentation in Python, every odd voter in JavaScript; the Python box accepts all 20; every ballot
     verifies under the oracle; the covering challenge of every presentation is the oracle's; five authorities (Python and JavaScript alternately) make their decryption shares, every share verifies under the
     oracle and under both libraries; EVERY subset of 3 authorities gives the counts of the votes cast in both languages and in the oracle; both languages publish the same result; the audit of the board with
     all 20 presentations is correct in both languages (the JavaScript audit of a board made in Python and the reverse).
  3. AN ELECTION OF 6 VOTERS, THE BOX AND THE DEALER IN JAVASCRIPT: ballots and presentations made by both languages, accepted by the JavaScript box; Python authorities (using key shares that JavaScript dealt)
     and JavaScript authorities decrypt; the Python audit with presentations is correct; the counts equal the votes cast.
  4. REFUSALS AT THE BOX, THE SAME IN BOTH LANGUAGES: a fresh challenge that the box never issued, a ballot of two votes, of nobody, with a 2, of another election, with four components in a 3-choice election,
     a ballot replayed under another fresh challenge, a presentation that covers another ballot, a second ballot of a right that has voted, a ballot from a right of another publisher's list, the same ballot
     and presentation again, a ballot after the voting is closed; each with its own reason code; a refusal never spends the voting right (the honest ballot of the same right is accepted afterwards) and never
     changes the board.
  5. REFUSALS IN THE TALLY AND THE AUDIT, THE SAME IN BOTH LANGUAGES: a decryption share with a wrong proof, for another tally, relabelled for another authority, of an unknown authority, malformed, too few shares,
     a share twice, a key share that does not belong to the election; an audit of a board with a duplicate nickname, a repeated fresh challenge, an altered ballot, a changed nickname, a presentation moved to
     another entry, a published result whose counts, number of ballots, encrypted tally, election or shares were changed.
  6. WHAT THIS COMPOSITION DOES NOT DO, SHOWN: a RECEIPT (a voter who keeps the randomness proves how they voted: anyone recomputes the ballot from the choice and the randomness; another choice does not fit);
     the DEALER (the whole key reads every ballot of the board; any t key shares rebuild it); a DROPPED BALLOT (a result computed from a board without a ballot passes the audit); PUBLIC PARTICIPATION (the
     board lists the nickname of everyone who voted, and a unanimous small election reveals every vote through the totals); ONE PERSON WITH TWO ADMITTED UNITS votes twice.
  7. NOTHING PRIVATE IN THE TEXT: the boards, results, shares and presentations are scanned for the voters' secrets, the dealer's key and the authorities' key shares (decimal and hexadecimal forms) and for the
     names of the choices; none is found; every ciphertext of every board is fresh (all different, also for voters who chose the same). INDISTINGUISHABILITY OF BALLOTS IS NOT TESTED and no proof of ballot
     privacy is claimed.
  8. NEGATIVE CONTROLS: the honest functions refuse a choice that does not exist and bad randomness with the same reason in both languages; every kind of damage to the election parameters is refused with the same
     reason (inconsistent shares, a neutral tally key, a threshold of 0 or above the number of authorities, duplicate or too few choices, an identifier with capitals, an extra field); an unlisted secret
     cannot make a presentation (`entry_not_on_the_list`); the covering challenge changes with every single digit of the ballot; the oracle is not vacuous (it refuses a ballot whose one digit was changed).

The checks are listed in CHECKS, which is how the mutation meta-test (tools/mutation_checks_of_the_phase_7_gates.py) runs them against private copies of the libraries with one planted defect each.

Artifact: evidence/phase_c7_3_r11_secret_ballot.json
Approximate runtime: about 6 minutes.
"""
from __future__ import annotations

import ast
import hashlib
import itertools
import json
import re
import sys
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "python"))
sys.path.insert(0, str(PROJECT_ROOT / "tools"))
import dev_toolchain as toolchain  # noqa: E402
import phase7_gate_helpers as phase7_helpers  # noqa: E402
import phase7_secret_ballot_gate_helpers as ballot_helpers  # noqa: E402
from phase2_test_world_builder import load_or_build_test_world  # noqa: E402
from phase7_node_session import NodeSessionDrivingTheJavascriptRecipes  # noqa: E402

NUMBER_OF_CHECKS = 8
NOW = phase7_helpers.PHASE_7_WORLD_CLOCK_UNIX_SECONDS
VERIFIER_ORIGIN = "https://ballot.example"
CHOICE_NAMES = ["Aurora", "Basilisk", "Cormorant"]
THRESHOLD_OF_THE_AUTHORITIES = 3
NUMBER_OF_THE_AUTHORITIES = 5
# TEST DATA: the votes of the 20 voters of the honest election (the choice index of each voter) and of the 6 voters of the election of the JavaScript box.
VOTES_OF_THE_TWENTY_VOTERS = [0, 1, 2, 1, 0, 1, 2, 2, 1, 0, 1, 1, 2, 0, 1, 2, 1, 0, 2, 1]
VOTES_OF_THE_SIX_VOTERS = [2, 0, 1, 2, 2, 1]
POSITION_OF_THE_FIRST_VOTER_OF_THE_TWENTY = 0
POSITION_OF_THE_FIRST_VOTER_OF_THE_SIX = 20
POSITION_OF_THE_VOTER_A_OF_THE_REFUSALS = 40
POSITION_OF_THE_VOTER_B_OF_THE_REFUSALS = 41
POSITION_OF_THE_VOTER_WITH_A_RECEIPT = 50
# A canonical nonzero challenge text (its top octet 0x12 keeps the value below the field's modulus) that no box of this gate ever issued
NEVER_ISSUED_FRESH_CHALLENGE_WIRE_TEXT = "0x" + "12" * 31 + "15"
FRESH_CHALLENGE_OF_THE_ORACLE_CASE_WIRE_TEXT = "0x" + "12" * 31 + "14"
FRESH_CHALLENGE_OF_ANOTHER_CASTING_WIRE_TEXT = "0x" + "11" * 31 + "16"

_STATE: Dict[str, Any] = {}


def require_that(condition: Any, description_of_what_must_hold: str, details: str = "") -> None:
  if not condition:
    raise AssertionError(f"{description_of_what_must_hold}" + (f": {details}" if details else ""))


def print_check_banner(check_index: int, description: str) -> None:
  print(f"[{check_index}/{NUMBER_OF_CHECKS}] {description} ...")


# ------------------------------------------------------------------------------------------------------------------------------------ the world of this gate

def get_the_libraries_and_worlds() -> Dict[str, Any]:
  if "session" not in _STATE:
    began = time.time()
    session = NodeSessionDrivingTheJavascriptRecipes(ballot_helpers.MODULE_PATHS_OF_THE_JAVASCRIPT_SESSION)
    _STATE["session"] = session
    _STATE["python"] = ballot_helpers.SecretBallotInPython()
    _STATE["javascript"] = ballot_helpers.SecretBallotInJavascript(session)
    _STATE["agents_world"] = load_or_build_test_world("phase7_agents", 100, "phase7-agents-list", 1, NOW - 3600)
    _STATE["other_world"] = load_or_build_test_world("phase7_other_publisher", 100, "phase7-other-list", 1, NOW - 3600)
    print(f"      (the Node session and the two worlds of voting rights were ready in {time.time() - began:.1f} s)")
  return _STATE


def close_the_node_session() -> None:
  if "session" in _STATE:
    _STATE["session"].close()


def the_other_language(libraries: Dict[str, Any], library: Any) -> Any:
  return libraries["javascript"] if library is libraries["python"] else libraries["python"]


def run_in_one_library_and_describe_the_outcome(function: Callable[[], Any]) -> Tuple[str, Any]:
  """("ok", value) or ("refused", reason code): a refusal of a recipe is an outcome to compare between the languages, anything else is a failure of the gate."""
  try:
    return ("ok", function())
  except ballot_helpers.LibraryRefusal as refusal:
    return ("refused", refusal.reason_code)


def secrets_of_the_agents_world(libraries: Dict[str, Any]) -> Any:
  return libraries["agents_world"].secrets_by_position


def make_one_cast_ballot_and_presentation(creator: Any, libraries: Dict[str, Any], box_library: Any, handle: Any, parameters: Dict[str, Any], position: int, choice_index: int,
                                          world: Any = None) -> Tuple[Dict[str, Any], Dict[str, Any], str]:
  """A voter asks the box for a fresh challenge, makes the ballot and the covering presentation with `creator`'s library; returns (ballot, presentation, fresh challenge)."""
  chosen_world = libraries["agents_world"] if world is None else world
  fresh = box_library.issue_a_fresh_challenge_for_one_voter(handle)
  ballot = creator.create_a_ballot(parameters, choice_index, fresh)
  presentation = creator.create_the_presentation_that_casts_a_ballot(chosen_world, chosen_world.secrets_by_position[position], VERIFIER_ORIGIN, parameters, ballot, fresh, NOW)
  return ballot, presentation, fresh


def counts_of_the_votes(votes: List[int]) -> List[int]:
  return [votes.count(choice_index) for choice_index in range(len(CHOICE_NAMES))]


def flip_the_last_hexadecimal_digit_of_a_text(text: str) -> str:
  return text[:-1] + ("0" if text[-1] != "0" else "1")


# ------------------------------------------------------------------------------------------------------------------------------------ check 1

def list_the_imported_module_names_of_a_python_file(path: Path) -> List[str]:
  names = []
  for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
    if isinstance(node, ast.Import):
      names.extend(alias.name for alias in node.names)
    elif isinstance(node, ast.ImportFrom):
      names.append(("." * node.level) + (node.module or ""))
  return names


def run_check_1_the_oracle_and_the_two_libraries_agree_on_one_ballot(evidence: Dict[str, Any]) -> None:
  print_check_banner(1, "the oracle, the python library and the javascript library agree on one ballot made with the same randomness; the cheating ballots are refused by all three")
  libraries = get_the_libraries_and_worlds()
  python_library = libraries["python"]
  javascript_library = libraries["javascript"]
  differences = ballot_helpers.oracle_constants_differ_from_the_libraries_constants()
  require_that(differences == [], "the oracle's constants equal the library's frozen constants", str(differences))
  python_imports = list_the_imported_module_names_of_a_python_file(PROJECT_ROOT / "recipes" / "r11-secret-ballot" / "python" / "secret_ballot.py")
  allowed_standard_modules = {"__future__", "copy", "hashlib", "re", "struct", "threading", "unicodedata", "typing"}
  third_party_python_imports = [name for name in python_imports if name.split(".")[0] not in allowed_standard_modules and not name.startswith("airs_zero_knowledge_privacy_recipes")]
  require_that(third_party_python_imports == [], "the python R11 imports only the standard library and this repository's own modules", str(third_party_python_imports))
  javascript_text = (PROJECT_ROOT / "recipes" / "r11-secret-ballot" / "javascript" / "secret_ballot.mjs").read_text(encoding="utf-8")
  javascript_sources = re.findall(r'^import\s[^;]*?from\s+"([^"]+)"', javascript_text, flags=re.MULTILINE)
  require_that(len(javascript_sources) >= 5, "the javascript R11 imports its modules (the scan found them)", str(javascript_sources))
  third_party_javascript_imports = [source for source in javascript_sources if not (source.startswith("node:") or source.startswith("."))]
  require_that(third_party_javascript_imports == [], "the javascript R11 imports only node: modules and this repository's own modules", str(third_party_javascript_imports))

  dealing = python_library.deal_the_tally_key("oracle-case-election", CHOICE_NAMES, 2, 3)
  parameters = dealing.election_parameters
  require_that(python_library.check_the_election_parameters(parameters) is None and javascript_library.check_the_election_parameters(parameters) is None,
               "both libraries accept the parameters that the python dealer made")
  tally_public_key = ballot_helpers.oracle_decode_a_point_from_wire_text(parameters["tally_public_key"])
  randomness_scalars = [int.from_bytes(hashlib.sha256(f"airs-zkpr-test/r11/oracle-case/randomness/{index}".encode("ascii")).digest(), "big") % (ballot_helpers.ORACLE_PRIME_SUBGROUP_ORDER_L - 1) + 1
                        for index in range(len(CHOICE_NAMES))]
  chosen_index = 1
  ballots = {library.language_name: library.create_a_ballot(parameters, chosen_index, FRESH_CHALLENGE_OF_THE_ORACLE_CASE_WIRE_TEXT, randomness_scalars) for library in (python_library, javascript_library)}
  require_that(ballots["python"]["ciphertexts"] == ballots["javascript"]["ciphertexts"], "the ciphertexts made with the same randomness are equal in both languages")
  require_that(ballots["python"]["zero_or_one_proofs"] != ballots["javascript"]["zero_or_one_proofs"], "the proofs are randomized (two ballots with equal ciphertexts have different proofs)")
  for component_index, wire_ciphertext in enumerate(ballots["python"]["ciphertexts"]):
    oracle_c1, oracle_c2 = ballot_helpers.oracle_encrypt_a_small_message(tally_public_key, 1 if component_index == chosen_index else 0, randomness_scalars[component_index])
    require_that(wire_ciphertext["c1"] == ballot_helpers.oracle_encode_a_point(oracle_c1).hex() and wire_ciphertext["c2"] == ballot_helpers.oracle_encode_a_point(oracle_c2).hex(),
                 f"component {component_index}: the ciphertext equals the oracle's (r G, m G + r H)")
  for language_name, ballot in ballots.items():
    require_that(ballot_helpers.oracle_every_proof_of_a_ballot_holds(parameters, ballot, FRESH_CHALLENGE_OF_THE_ORACLE_CASE_WIRE_TEXT), f"the ballot made in {language_name} verifies under the oracle (every proof)")
    for library in (python_library, javascript_library):
      require_that(library.check_the_proofs_of_a_ballot(parameters, ballot, FRESH_CHALLENGE_OF_THE_ORACLE_CASE_WIRE_TEXT) is None, f"the {library.language_name} library accepts the ballot made in {language_name}")
      oracle_digest = ballot_helpers.oracle_digest_octets_of_a_ballot(parameters, ballot)
      require_that(library.compute_the_digest_octets_of_a_ballot(parameters, ballot) == oracle_digest, f"the {library.language_name} digest of the ballot made in {language_name} equals the oracle's")
      expected_challenge = phase7_helpers.oracle_composition_challenge_wire_text("secret-ballot", FRESH_CHALLENGE_OF_THE_ORACLE_CASE_WIRE_TEXT, b"ballot\x00" + oracle_digest)
      require_that(library.make_the_challenge_that_covers_a_ballot(parameters, FRESH_CHALLENGE_OF_THE_ORACLE_CASE_WIRE_TEXT, ballot) == expected_challenge,
                   f"the {library.language_name} covering challenge of the ballot made in {language_name} equals the oracle's")
    require_that(not ballot_helpers.oracle_every_proof_of_a_ballot_holds(parameters, ballot, FRESH_CHALLENGE_OF_ANOTHER_CASTING_WIRE_TEXT), f"the ballot made in {language_name} does not verify for another casting (the proofs are bound to the fresh challenge)")
  cheating_messages = {"two votes": [1, 1, 0], "nobody": [0, 0, 0], "a 2 in one component": [2, 0, 0]}
  for description, messages in cheating_messages.items():
    cheating_ballot = ballot_helpers.make_a_ballot_by_hand_with_given_messages(parameters, messages, FRESH_CHALLENGE_OF_THE_ORACLE_CASE_WIRE_TEXT, randomness_scalars)
    require_that(not ballot_helpers.oracle_every_proof_of_a_ballot_holds(parameters, cheating_ballot, FRESH_CHALLENGE_OF_THE_ORACLE_CASE_WIRE_TEXT), f"the oracle refuses the ballot of {description}")
    for library in (python_library, javascript_library):
      require_that(library.check_the_proofs_of_a_ballot(parameters, cheating_ballot, FRESH_CHALLENGE_OF_THE_ORACLE_CASE_WIRE_TEXT) == "ballot_proof_invalid", f"the {library.language_name} library refuses the ballot of {description}: ballot_proof_invalid")
  honest_ballot_of_the_same_form = ballot_helpers.make_a_ballot_by_hand_with_given_messages(parameters, [0, 1, 0], FRESH_CHALLENGE_OF_THE_ORACLE_CASE_WIRE_TEXT, randomness_scalars)
  require_that(ballot_helpers.oracle_every_proof_of_a_ballot_holds(parameters, honest_ballot_of_the_same_form, FRESH_CHALLENGE_OF_THE_ORACLE_CASE_WIRE_TEXT) and
               all(library.check_the_proofs_of_a_ballot(parameters, honest_ballot_of_the_same_form, FRESH_CHALLENGE_OF_THE_ORACLE_CASE_WIRE_TEXT) is None for library in (python_library, javascript_library)),
               "negative control of the cheater: the hand-made ballot with the honest messages [0, 1, 0] is accepted by the oracle and by both libraries (so the refusals above are the cheater's messages, not the maker)")
  evidence["check_1"] = {"ballots_compared": 2, "cheating_ballots_refused_by_the_oracle_and_by_both_libraries": len(cheating_messages), "third_party_python_imports": third_party_python_imports,
                         "third_party_javascript_imports": third_party_javascript_imports}
  print("      one ballot: ciphertexts equal in both languages and equal to the oracle's; both verify under the oracle and both libraries; digests and covering challenges equal")


# ------------------------------------------------------------------------------------------------------------------------------------ check 2

def make_the_decryption_shares_of_all_authorities(libraries: Dict[str, Any], dealing: Any, encrypted_tally: Any, parity_of_the_authorities_made_in_python: int = 1) -> Dict[int, Dict[str, Any]]:
  """Authority i makes its share in Python when i % 2 == parity (default: odd authorities), in JavaScript otherwise; every share is then checked by BOTH libraries and by the oracle."""
  shares_by_authority_index: Dict[int, Dict[str, Any]] = {}
  for key_share in dealing.key_shares:
    maker = libraries["python"] if key_share.index % 2 == parity_of_the_authorities_made_in_python else libraries["javascript"]
    decryption_share = maker.make_the_decryption_share_of_one_authority(dealing.election_parameters, key_share, encrypted_tally)
    for library in (libraries["python"], libraries["javascript"]):
      problem = library.check_a_decryption_share(dealing.election_parameters, encrypted_tally, decryption_share)
      require_that(problem is None, f"the {library.language_name} library accepts the decryption share of authority {key_share.index} made in {maker.language_name}", str(problem))
    require_that(ballot_helpers.oracle_a_decryption_share_holds(dealing.election_parameters, encrypted_tally, decryption_share),
                 f"the oracle accepts the decryption share of authority {key_share.index} made in {maker.language_name}")
    shares_by_authority_index[key_share.index] = decryption_share
  return shares_by_authority_index


def run_check_2_an_honest_election_of_twenty_voters_with_the_box_in_python(evidence: Dict[str, Any]) -> None:
  print_check_banner(2, "an honest election of 20 voters and 3 choices (python box; ballots and real R3 presentations made by python and by javascript): every subset of 3 of 5 authorities gives the count")
  libraries = get_the_libraries_and_worlds()
  python_library = libraries["python"]
  javascript_library = libraries["javascript"]
  began = time.time()
  dealing = python_library.deal_the_tally_key("python-box-election", CHOICE_NAMES, THRESHOLD_OF_THE_AUTHORITIES, NUMBER_OF_THE_AUTHORITIES)
  parameters = dealing.election_parameters
  require_that(python_library.check_the_election_parameters(parameters) is None and javascript_library.check_the_election_parameters(parameters) is None, "both libraries accept the dealt parameters")
  handle = python_library.new_ballot_box(parameters, VERIFIER_ORIGIN, libraries["agents_world"])
  votes = VOTES_OF_THE_TWENTY_VOTERS
  number_of_presentations_made_by_javascript = 0
  presentations_by_voter: List[Dict[str, Any]] = []
  for voter_number, choice_index in enumerate(votes):
    creator = python_library if voter_number % 2 == 0 else javascript_library
    number_of_presentations_made_by_javascript += 0 if creator is python_library else 1
    ballot, presentation, fresh = make_one_cast_ballot_and_presentation(creator, libraries, python_library, handle, parameters, POSITION_OF_THE_FIRST_VOTER_OF_THE_TWENTY + voter_number, choice_index)
    require_that(ballot_helpers.oracle_every_proof_of_a_ballot_holds(parameters, ballot, fresh), f"voter {voter_number}: the ballot made in {creator.language_name} verifies under the oracle")
    expected_challenge = phase7_helpers.oracle_composition_challenge_wire_text("secret-ballot", fresh, b"ballot\x00" + ballot_helpers.oracle_digest_octets_of_a_ballot(parameters, ballot))
    require_that(presentation["challenge"] == expected_challenge, f"voter {voter_number}: the challenge of the presentation made in {creator.language_name} is the oracle's covering challenge")
    verdict = python_library.accept_a_ballot(handle, ballot, presentation, fresh, NOW)
    require_that(verdict.is_accepted and verdict.reason_code is None and verdict.number_of_ballots_accepted == voter_number + 1,
                 f"voter {voter_number}: the python box accepts the ballot and the presentation made in {creator.language_name}", str(verdict))
    presentations_by_voter.append(presentation)
  board = python_library.get_the_bulletin_board(handle)
  require_that(len(board) == 20, "the board holds 20 entries")
  require_that([entry["presentation"]["nickname"] for entry in board] == [entry["nickname"] for entry in board] and len({entry["nickname"] for entry in board}) == 20,
               "the board lists 20 different nicknames, in the order of the ballots, each equal to the nickname of its presentation")
  print(f"      20 ballots accepted in {time.time() - began:.0f} s (10 presentations made by javascript, 10 by python)")
  ballots_of_the_board = [entry["ballot"] for entry in board]
  encrypted_tally_of_python = python_library.compute_the_encrypted_tally(parameters, ballots_of_the_board)
  encrypted_tally_of_javascript = javascript_library.compute_the_encrypted_tally(parameters, ballots_of_the_board)
  require_that(encrypted_tally_of_python == encrypted_tally_of_javascript, "both languages compute the same encrypted tally from the board")
  shares_by_authority_index = make_the_decryption_shares_of_all_authorities(libraries, dealing, encrypted_tally_of_python)
  expected_counts = counts_of_the_votes(votes)
  number_of_subsets = 0
  for subset in itertools.combinations(sorted(shares_by_authority_index), THRESHOLD_OF_THE_AUTHORITIES):
    shares_of_the_subset = [shares_by_authority_index[index] for index in subset]
    for library in (python_library, javascript_library):
      counts = library.combine_the_decryption_shares_into_the_counts(parameters, encrypted_tally_of_python, shares_of_the_subset, len(votes))
      require_that(counts == expected_counts, f"the {library.language_name} library combines the shares of authorities {subset} into the votes cast", f"{counts} != {expected_counts}")
    oracle_counts = ballot_helpers.oracle_decrypt_a_tally_from_public_data(encrypted_tally_of_python, shares_of_the_subset, THRESHOLD_OF_THE_AUTHORITIES, len(votes))
    require_that(oracle_counts == expected_counts, f"the oracle combines the shares of authorities {subset} into the votes cast", f"{oracle_counts} != {expected_counts}")
    number_of_subsets += 1
  require_that(number_of_subsets == 10, "all ten subsets of 3 of the 5 authorities were tried")
  shares_to_publish = [shares_by_authority_index[index] for index in (2, 4, 5)]
  result_of_python = python_library.publish_the_result(parameters, board, shares_to_publish)
  result_of_javascript = javascript_library.publish_the_result(parameters, board, shares_to_publish)
  require_that(result_of_python == result_of_javascript, "both languages publish the same result from the same board and shares")
  require_that(result_of_python["counts"] == expected_counts and result_of_python["number_of_ballots"] == 20, "the published counts are the votes cast")
  for library in (python_library, javascript_library):
    verdict_without_presentations = library.audit_the_published_result(parameters, board, result_of_python)
    require_that(verdict_without_presentations.is_correct and verdict_without_presentations.counts == expected_counts, f"the {library.language_name} audit of the board and the result (proofs, tally, shares, counts) is correct", str(verdict_without_presentations))
  audit_began = time.time()
  for library in (python_library, javascript_library):
    verdict_with_presentations = library.audit_the_published_result(parameters, board, result_of_python, libraries["agents_world"], VERIFIER_ORIGIN, NOW)
    require_that(verdict_with_presentations.is_correct and verdict_with_presentations.counts == expected_counts,
                 f"the {library.language_name} audit that checks all 20 R3 presentations again is correct (the board was made by the python box, the presentations by both languages)", str(verdict_with_presentations))
  print(f"      audits with all 20 presentations in both languages: {time.time() - audit_began:.0f} s; counts {expected_counts} in both languages and in the oracle, for all 10 subsets of authorities")
  _STATE["election_of_the_python_box"] = {"dealing": dealing, "parameters": parameters, "board": board, "result": result_of_python, "shares_by_authority_index": shares_by_authority_index,
                                          "encrypted_tally": encrypted_tally_of_python, "votes": votes, "handle": handle, "presentations_by_voter": presentations_by_voter}
  evidence["check_2"] = {"voters": 20, "choices": 3, "authorities": 5, "threshold": 3, "subsets_tried_in_each_language_and_in_the_oracle": number_of_subsets, "counts": expected_counts,
                         "presentations_made_by_javascript": number_of_presentations_made_by_javascript, "presentations_made_by_python": 20 - number_of_presentations_made_by_javascript,
                         "seconds_for_the_election": round(time.time() - began, 1)}


# ------------------------------------------------------------------------------------------------------------------------------------ check 3

def run_check_3_an_election_with_the_box_and_the_dealer_in_javascript(evidence: Dict[str, Any]) -> None:
  print_check_banner(3, "an election of 6 voters with the box and the dealer in javascript (ballots and presentations from both languages), decrypted by python and javascript authorities and audited by python")
  libraries = get_the_libraries_and_worlds()
  python_library = libraries["python"]
  javascript_library = libraries["javascript"]
  began = time.time()
  dealing = javascript_library.deal_the_tally_key("javascript-box-election", CHOICE_NAMES, 2, 3)
  parameters = dealing.election_parameters
  require_that(python_library.check_the_election_parameters(parameters) is None and javascript_library.check_the_election_parameters(parameters) is None, "both libraries accept the parameters that the javascript dealer made")
  handle = javascript_library.new_ballot_box(parameters, VERIFIER_ORIGIN, libraries["agents_world"])
  votes = VOTES_OF_THE_SIX_VOTERS
  for voter_number, choice_index in enumerate(votes):
    creator = python_library if voter_number % 2 == 0 else javascript_library
    ballot, presentation, fresh = make_one_cast_ballot_and_presentation(creator, libraries, javascript_library, handle, parameters, POSITION_OF_THE_FIRST_VOTER_OF_THE_SIX + voter_number, choice_index)
    require_that(ballot_helpers.oracle_every_proof_of_a_ballot_holds(parameters, ballot, fresh), f"voter {voter_number}: the ballot made in {creator.language_name} verifies under the oracle")
    verdict = javascript_library.accept_a_ballot(handle, ballot, presentation, fresh, NOW)
    require_that(verdict.is_accepted and verdict.number_of_ballots_accepted == voter_number + 1, f"voter {voter_number}: the javascript box accepts the ballot and the presentation made in {creator.language_name}", str(verdict))
  board = javascript_library.get_the_bulletin_board(handle)
  require_that(len(board) == 6 and len({entry["nickname"] for entry in board}) == 6, "the board holds 6 entries with 6 different nicknames")
  ballots_of_the_board = [entry["ballot"] for entry in board]
  encrypted_tally = javascript_library.compute_the_encrypted_tally(parameters, ballots_of_the_board)
  require_that(encrypted_tally == python_library.compute_the_encrypted_tally(parameters, ballots_of_the_board), "both languages compute the same encrypted tally from the javascript board")
  shares_by_authority_index = make_the_decryption_shares_of_all_authorities(libraries, dealing, encrypted_tally, parity_of_the_authorities_made_in_python=1)
  expected_counts = counts_of_the_votes(votes)
  for subset in itertools.combinations(sorted(shares_by_authority_index), 2):
    for library in (python_library, javascript_library):
      counts = library.combine_the_decryption_shares_into_the_counts(parameters, encrypted_tally, [shares_by_authority_index[index] for index in subset], len(votes))
      require_that(counts == expected_counts, f"the {library.language_name} library combines the shares of authorities {subset} into the votes cast", f"{counts} != {expected_counts}")
  result = javascript_library.publish_the_result(parameters, board, [shares_by_authority_index[1], shares_by_authority_index[3]])
  require_that(result == python_library.publish_the_result(parameters, board, [shares_by_authority_index[1], shares_by_authority_index[3]]) and result["counts"] == expected_counts,
               "both languages publish the same result, and its counts are the votes cast")
  verdict = python_library.audit_the_published_result(parameters, board, result, libraries["agents_world"], VERIFIER_ORIGIN, NOW)
  require_that(verdict.is_correct and verdict.counts == expected_counts, "the python audit, presentations included, of the board of the javascript box is correct", str(verdict))
  verdict = javascript_library.audit_the_published_result(parameters, board, result, libraries["agents_world"], VERIFIER_ORIGIN, NOW)
  require_that(verdict.is_correct and verdict.counts == expected_counts, "the javascript audit, presentations included, of its own board is correct", str(verdict))
  _STATE["election_of_the_javascript_box"] = {"dealing": dealing, "parameters": parameters, "board": board, "result": result, "shares_by_authority_index": shares_by_authority_index, "votes": votes}
  evidence["check_3"] = {"voters": 6, "choices": 3, "authorities": 3, "threshold": 2, "counts": expected_counts, "seconds_for_the_election": round(time.time() - began, 1)}
  print(f"      6 ballots accepted by the javascript box, counts {expected_counts} agree in both languages and in the audits ({time.time() - began:.0f} s)")


# ------------------------------------------------------------------------------------------------------------------------------------ check 4

EXPECTED_OUTCOMES_OF_THE_REFUSALS_AT_THE_BOX: List[Tuple[str, bool, Optional[str]]] = [
  ("an honest ballot of voter A", True, None),
  ("a fresh challenge that this box never issued", False, "fresh_challenge_unknown"),
  ("a ballot of two votes", False, "ballot_proof_invalid"),
  ("a ballot for nobody", False, "ballot_proof_invalid"),
  ("a ballot with a 2 in one component", False, "ballot_proof_invalid"),
  ("a ballot of another election", False, "ballot_for_another_election"),
  ("a ballot with four components in an election of three choices", False, "ballot_malformed"),
  ("a ballot replayed under another fresh challenge of the same box", False, "ballot_proof_invalid"),
  ("a presentation that covers another ballot (the presentation of voter A moved to a ballot of voter B)", False, "challenge_mismatch"),
  ("the honest ballot of voter B (the refusals above did not spend the right of voter B)", True, None),
  ("a second ballot of voter A", False, "participation_already_recorded"),
  ("a ballot of a right that is on another publisher's list", False, "root_not_trusted"),
  ("the first ballot, its presentation and its fresh challenge again", False, "fresh_challenge_unknown"),
  ("a ballot after the voting was closed", False, "voting_is_closed")]


def run_the_refusals_against_the_box_of_one_library(libraries: Dict[str, Any], box_library: Any) -> List[Tuple[str, bool, Optional[str], int]]:
  """Every case in the order of EXPECTED_OUTCOMES_OF_THE_REFUSALS_AT_THE_BOX, returns (case, is_accepted, reason, number of ballots on the board AFTER the case); ballots and presentations of the honest
  voters are made by the library of the box (a cheating ballot is data made by the gate)."""
  language_name = box_library.language_name
  dealing = box_library.deal_the_tally_key(f"refusals-in-{language_name}", CHOICE_NAMES, 2, 3)
  parameters = dealing.election_parameters
  parameters_of_another_election = box_library.deal_the_tally_key(f"another-election-{language_name}", CHOICE_NAMES, 2, 3).election_parameters
  handle = box_library.new_ballot_box(parameters, VERIFIER_ORIGIN, libraries["agents_world"])
  agents_world = libraries["agents_world"]
  outcomes: List[Tuple[str, bool, Optional[str], int]] = []

  def record(case: str, verdict: Any) -> None:
    outcomes.append((case, verdict.is_accepted, verdict.reason_code, verdict.number_of_ballots_accepted))

  def randomness_for(label: str, number: int) -> List[int]:
    return [int.from_bytes(hashlib.sha256(f"airs-zkpr-test/r11/{label}/{language_name}/{index}".encode("ascii")).digest(), "big") % (ballot_helpers.ORACLE_PRIME_SUBGROUP_ORDER_L - 1) + 1 for index in range(number)]

  ballot_a, presentation_a, fresh_a = make_one_cast_ballot_and_presentation(box_library, libraries, box_library, handle, parameters, POSITION_OF_THE_VOTER_A_OF_THE_REFUSALS, 0)
  record(EXPECTED_OUTCOMES_OF_THE_REFUSALS_AT_THE_BOX[0][0], box_library.accept_a_ballot(handle, ballot_a, presentation_a, fresh_a, NOW))
  verdict = box_library.accept_a_ballot(handle, box_library.create_a_ballot(parameters, 1, NEVER_ISSUED_FRESH_CHALLENGE_WIRE_TEXT), presentation_a, NEVER_ISSUED_FRESH_CHALLENGE_WIRE_TEXT, NOW)
  record(EXPECTED_OUTCOMES_OF_THE_REFUSALS_AT_THE_BOX[1][0], verdict)
  for case_number, messages in ((2, [1, 1, 0]), (3, [0, 0, 0]), (4, [2, 0, 0])):
    fresh = box_library.issue_a_fresh_challenge_for_one_voter(handle)
    cheating_ballot = ballot_helpers.make_a_ballot_by_hand_with_given_messages(parameters, messages, fresh, randomness_for(f"cheater-{case_number}", 3))
    record(EXPECTED_OUTCOMES_OF_THE_REFUSALS_AT_THE_BOX[case_number][0], box_library.accept_a_ballot(handle, cheating_ballot, presentation_a, fresh, NOW))
  fresh = box_library.issue_a_fresh_challenge_for_one_voter(handle)
  record(EXPECTED_OUTCOMES_OF_THE_REFUSALS_AT_THE_BOX[5][0], box_library.accept_a_ballot(handle, box_library.create_a_ballot(parameters_of_another_election, 0, fresh), presentation_a, fresh, NOW))
  fresh = box_library.issue_a_fresh_challenge_for_one_voter(handle)
  ballot_with_four_components = ballot_helpers.make_a_ballot_by_hand_with_given_messages(parameters, [1, 0, 0, 0], fresh, randomness_for("four-components", 4))
  record(EXPECTED_OUTCOMES_OF_THE_REFUSALS_AT_THE_BOX[6][0], box_library.accept_a_ballot(handle, ballot_with_four_components, presentation_a, fresh, NOW))
  first_fresh = box_library.issue_a_fresh_challenge_for_one_voter(handle)
  second_fresh = box_library.issue_a_fresh_challenge_for_one_voter(handle)
  record(EXPECTED_OUTCOMES_OF_THE_REFUSALS_AT_THE_BOX[7][0], box_library.accept_a_ballot(handle, box_library.create_a_ballot(parameters, 2, first_fresh), presentation_a, second_fresh, NOW))
  fresh_b = box_library.issue_a_fresh_challenge_for_one_voter(handle)
  ballot_b = box_library.create_a_ballot(parameters, 1, fresh_b)
  record(EXPECTED_OUTCOMES_OF_THE_REFUSALS_AT_THE_BOX[8][0], box_library.accept_a_ballot(handle, ballot_b, presentation_a, fresh_b, NOW))
  ballot_b, presentation_b, fresh_b = make_one_cast_ballot_and_presentation(box_library, libraries, box_library, handle, parameters, POSITION_OF_THE_VOTER_B_OF_THE_REFUSALS, 1)
  record(EXPECTED_OUTCOMES_OF_THE_REFUSALS_AT_THE_BOX[9][0], box_library.accept_a_ballot(handle, ballot_b, presentation_b, fresh_b, NOW))
  second_ballot_a, second_presentation_a, second_fresh_a = make_one_cast_ballot_and_presentation(box_library, libraries, box_library, handle, parameters, POSITION_OF_THE_VOTER_A_OF_THE_REFUSALS, 2)
  record(EXPECTED_OUTCOMES_OF_THE_REFUSALS_AT_THE_BOX[10][0], box_library.accept_a_ballot(handle, second_ballot_a, second_presentation_a, second_fresh_a, NOW))
  ballot_of_another_list, presentation_of_another_list, fresh_of_another_list = make_one_cast_ballot_and_presentation(box_library, libraries, box_library, handle, parameters, 0, 2, libraries["other_world"])
  record(EXPECTED_OUTCOMES_OF_THE_REFUSALS_AT_THE_BOX[11][0], box_library.accept_a_ballot(handle, ballot_of_another_list, presentation_of_another_list, fresh_of_another_list, NOW))
  record(EXPECTED_OUTCOMES_OF_THE_REFUSALS_AT_THE_BOX[12][0], box_library.accept_a_ballot(handle, ballot_a, presentation_a, fresh_a, NOW))
  box_library.close_the_voting(handle)
  closed_ballot, closed_presentation, closed_fresh = ballot_a, presentation_a, fresh_a
  record(EXPECTED_OUTCOMES_OF_THE_REFUSALS_AT_THE_BOX[13][0], box_library.accept_a_ballot(handle, closed_ballot, closed_presentation, closed_fresh, NOW))
  board = box_library.get_the_bulletin_board(handle)
  require_that([entry["fresh_challenge_wire_text"] for entry in board] == [fresh_a, fresh_b] and len(board) == 2, f"{language_name} box: the board holds exactly the two honest ballots, in order")
  require_that(ballot_helpers.oracle_every_proof_of_a_ballot_holds(parameters, board[0]["ballot"], fresh_a) and ballot_helpers.oracle_every_proof_of_a_ballot_holds(parameters, board[1]["ballot"], fresh_b),
               f"{language_name} box: the two ballots of the board verify under the oracle")
  return outcomes


def run_check_4_refusals_at_the_box_are_the_same_in_both_languages(evidence: Dict[str, Any]) -> None:
  print_check_banner(4, "refusals at the box: each has its own reason code, both boxes agree, a refusal spends no right and changes no board")
  libraries = get_the_libraries_and_worlds()
  outcomes_by_language: Dict[str, List[Tuple[str, bool, Optional[str], int]]] = {}
  for library in (libraries["python"], libraries["javascript"]):
    began = time.time()
    outcomes_by_language[library.language_name] = run_the_refusals_against_the_box_of_one_library(libraries, library)
    print(f"      the {library.language_name} box: {len(outcomes_by_language[library.language_name])} cases in {time.time() - began:.0f} s")
  for language_name, outcomes in outcomes_by_language.items():
    require_that(len(outcomes) == len(EXPECTED_OUTCOMES_OF_THE_REFUSALS_AT_THE_BOX), f"{language_name}: every case ran")
    numbers_of_ballots_after_each_case = []
    for (case, expected_is_accepted, expected_reason), (ran_case, is_accepted, reason, number_of_ballots) in zip(EXPECTED_OUTCOMES_OF_THE_REFUSALS_AT_THE_BOX, outcomes):
      require_that(ran_case == case, f"{language_name}: the cases ran in the typed order", f"{ran_case!r} != {case!r}")
      require_that(is_accepted == expected_is_accepted and reason == expected_reason, f"{language_name} box, {case}: expected ({expected_is_accepted}, {expected_reason})", f"got ({is_accepted}, {reason})")
      numbers_of_ballots_after_each_case.append(number_of_ballots)
    require_that(numbers_of_ballots_after_each_case == [1, 1, 1, 1, 1, 1, 1, 1, 1, 2, 2, 2, 2, 2], f"{language_name} box: the board grows only with the two honest ballots", str(numbers_of_ballots_after_each_case))
  require_that(outcomes_by_language["python"] == outcomes_by_language["javascript"], "both boxes give the same verdict, reason code and board size for every case")
  evidence["check_4"] = {"cases_in_each_language": len(EXPECTED_OUTCOMES_OF_THE_REFUSALS_AT_THE_BOX), "outcomes_of_the_python_box": [list(outcome) for outcome in outcomes_by_language["python"]],
                         "outcomes_of_the_javascript_box": [list(outcome) for outcome in outcomes_by_language["javascript"]]}


# ------------------------------------------------------------------------------------------------------------------------------------ check 5

def copy_of(value: Any) -> Any:
  return json.loads(json.dumps(value))


def run_check_5_refusals_in_the_tally_and_the_audit_are_the_same_in_both_languages(evidence: Dict[str, Any]) -> None:
  print_check_banner(5, "refusals in the tally and in the audit: each has its own reason code and both languages agree")
  libraries = get_the_libraries_and_worlds()
  election = _STATE["election_of_the_python_box"]
  parameters = election["parameters"]
  board = election["board"]
  result = election["result"]
  encrypted_tally = election["encrypted_tally"]
  shares = election["shares_by_authority_index"]
  dealing = election["dealing"]
  agents_world = libraries["agents_world"]
  agreed_outcomes: Dict[str, str] = {}

  def in_both_languages(case: str, expected_outcome: str, function_of_the_library: Callable[[Any], Any]) -> None:
    """Runs one case in both libraries; the outcome ("ok:<value>" or "refused:<reason>") must be the typed one in both."""
    outcomes = {}
    for library in (libraries["python"], libraries["javascript"]):
      kind, value = run_in_one_library_and_describe_the_outcome(lambda library=library: function_of_the_library(library))
      outcomes[library.language_name] = f"{kind}:{value}"
    require_that(outcomes["python"] == expected_outcome and outcomes["javascript"] == expected_outcome, f"{case}: expected {expected_outcome}", str(outcomes))
    agreed_outcomes[case] = expected_outcome

  # decryption shares
  share_with_a_wrong_proof = copy_of(shares[2])
  share_with_a_wrong_proof["partial_decryptions"][1]["response"] = flip_the_last_hexadecimal_digit_of_a_text(share_with_a_wrong_proof["partial_decryptions"][1]["response"])
  require_that(not ballot_helpers.oracle_a_decryption_share_holds(parameters, encrypted_tally, share_with_a_wrong_proof), "the oracle refuses a share whose proof was changed")
  in_both_languages("a decryption share with a wrong proof (check)", "ok:decryption_share_proof_invalid", lambda library: library.check_a_decryption_share(parameters, encrypted_tally, share_with_a_wrong_proof))
  in_both_languages("a decryption share with a wrong proof (combine)", "refused:decryption_share_proof_invalid",
                    lambda library: library.combine_the_decryption_shares_into_the_counts(parameters, encrypted_tally, [shares[1], share_with_a_wrong_proof, shares[3]], 20))
  encrypted_tally_of_nineteen = libraries["python"].compute_the_encrypted_tally(parameters, [entry["ballot"] for entry in board[:19]])
  share_for_another_tally = libraries["python"].make_the_decryption_share_of_one_authority(parameters, dealing.key_shares[0], encrypted_tally_of_nineteen)
  in_both_languages("a decryption share made for another tally", "ok:decryption_share_proof_invalid", lambda library: library.check_a_decryption_share(parameters, encrypted_tally, share_for_another_tally))
  relabelled_share = copy_of(shares[1])
  relabelled_share["authority_index"] = 2
  in_both_languages("the share of authority 1 labelled as authority 2", "ok:decryption_share_proof_invalid", lambda library: library.check_a_decryption_share(parameters, encrypted_tally, relabelled_share))
  share_of_an_unknown_authority = copy_of(shares[1])
  share_of_an_unknown_authority["authority_index"] = 9
  in_both_languages("a share of an authority that the election does not have", "ok:authority_unknown", lambda library: library.check_a_decryption_share(parameters, encrypted_tally, share_of_an_unknown_authority))
  share_with_a_text_index = copy_of(shares[1])
  share_with_a_text_index["authority_index"] = "1"
  in_both_languages("an authority index written as text", "ok:authority_unknown", lambda library: library.check_a_decryption_share(parameters, encrypted_tally, share_with_a_text_index))
  malformed_share = copy_of(shares[1])
  del malformed_share["partial_decryptions"]
  in_both_languages("a share without its partial decryptions", "ok:decryption_share_malformed", lambda library: library.check_a_decryption_share(parameters, encrypted_tally, malformed_share))
  in_both_languages("an encrypted tally with a component missing", "ok:encrypted_tally_malformed", lambda library: library.check_a_decryption_share(parameters, encrypted_tally[:2], shares[1]))
  in_both_languages("two shares only (the threshold is 3)", "refused:too_few_decryption_shares", lambda library: library.combine_the_decryption_shares_into_the_counts(parameters, encrypted_tally, [shares[1], shares[2]], 20))
  in_both_languages("the share of one authority twice", "refused:decryption_share_repeated", lambda library: library.combine_the_decryption_shares_into_the_counts(parameters, encrypted_tally, [shares[1], shares[1], shares[2]], 20))
  wrong_scalar = ballot_helpers.KeyShare(dealing.key_shares[0].index, (dealing.key_shares[0].share_scalar + 1) % ballot_helpers.ORACLE_PRIME_SUBGROUP_ORDER_L)
  in_both_languages("an authority whose key share is not the one published", "refused:key_share_does_not_match_the_election", lambda library: library.make_the_decryption_share_of_one_authority(parameters, wrong_scalar, encrypted_tally))
  in_both_languages("a key share of an authority that the election does not have", "refused:authority_unknown",
                    lambda library: library.make_the_decryption_share_of_one_authority(parameters, ballot_helpers.KeyShare(9, dealing.key_shares[0].share_scalar), encrypted_tally))
  in_both_languages("combining with a share count above the threshold and one bad share among them", "refused:decryption_share_proof_invalid",
                    lambda library: library.combine_the_decryption_shares_into_the_counts(parameters, encrypted_tally, [shares[1], shares[2], shares[3], share_with_a_wrong_proof], 20))

  # the audit of the published result and the board
  def audit(library: Any, changed_board: Any = None, changed_result: Any = None, with_presentations: bool = False) -> str:
    verdict = library.audit_the_published_result(parameters, board if changed_board is None else changed_board, result if changed_result is None else changed_result,
                                                 agents_world if with_presentations else None, VERIFIER_ORIGIN if with_presentations else None, NOW if with_presentations else None)
    return verdict.reason_code if not verdict.is_correct else "correct"

  in_both_languages("the honest board and result (control)", "ok:correct", lambda library: audit(library))
  swapped_counts = copy_of(result)
  swapped_counts["counts"] = [result["counts"][1], result["counts"][0], result["counts"][2]]
  in_both_languages("counts that were swapped (the total is the same)", "ok:count_does_not_match_the_decryption", lambda library: audit(library, changed_result=swapped_counts))
  wrong_number = copy_of(result)
  wrong_number["number_of_ballots"] = 19
  in_both_languages("a published number of ballots that is not the board's", "ok:number_of_ballots_wrong", lambda library: audit(library, changed_result=wrong_number))
  wrong_tally = copy_of(result)
  wrong_tally["encrypted_tally"] = encrypted_tally_of_nineteen
  in_both_languages("an encrypted tally that is not the sum of the board's ballots", "ok:encrypted_tally_does_not_match_the_ballots", lambda library: audit(library, changed_result=wrong_tally))
  result_of_another_election = copy_of(result)
  result_of_another_election["election_identifier"] = "another-election"
  in_both_languages("a result that names another election", "ok:published_result_malformed", lambda library: audit(library, changed_result=result_of_another_election))
  result_with_an_extra_field = copy_of(result)
  result_with_an_extra_field["winner"] = 2
  in_both_languages("a result with an extra field", "ok:published_result_malformed", lambda library: audit(library, changed_result=result_with_an_extra_field))
  result_with_a_bad_share = copy_of(result)
  result_with_a_bad_share["decryption_shares"][0]["partial_decryptions"][0]["response"] = flip_the_last_hexadecimal_digit_of_a_text(result_with_a_bad_share["decryption_shares"][0]["partial_decryptions"][0]["response"])
  in_both_languages("a published share whose proof was changed", "ok:decryption_share_proof_invalid", lambda library: audit(library, changed_result=result_with_a_bad_share))
  board_with_a_duplicate = copy_of(board) + [copy_of(board[0])]
  in_both_languages("a board with an entry twice", "ok:two_ballots_with_the_same_nickname", lambda library: audit(library, changed_board=board_with_a_duplicate))
  board_with_a_repeated_challenge = copy_of(board)
  board_with_a_repeated_challenge[1]["fresh_challenge_wire_text"] = board_with_a_repeated_challenge[0]["fresh_challenge_wire_text"]
  in_both_languages("a board whose two entries share a fresh challenge", "ok:fresh_challenge_used_twice", lambda library: audit(library, changed_board=board_with_a_repeated_challenge))
  board_with_an_altered_ballot = copy_of(board)
  board_with_an_altered_ballot[0]["ballot"]["sum_proof"]["response"] = flip_the_last_hexadecimal_digit_of_a_text(board_with_an_altered_ballot[0]["ballot"]["sum_proof"]["response"])
  in_both_languages("a board whose first ballot was altered", "ok:ballot_proof_invalid", lambda library: audit(library, changed_board=board_with_an_altered_ballot))
  board_with_a_malformed_entry = copy_of(board)
  del board_with_a_malformed_entry[0]["presentation"]
  in_both_languages("a board entry without its presentation", "ok:bulletin_entry_malformed", lambda library: audit(library, changed_board=board_with_a_malformed_entry))
  board_with_another_nickname = copy_of(board)
  board_with_another_nickname[0]["nickname"] = board[1]["nickname"]
  in_both_languages("a board entry that carries the nickname of the next entry (a duplicate)", "ok:two_ballots_with_the_same_nickname", lambda library: audit(library, changed_board=board_with_another_nickname))
  board_with_a_nickname_not_proved = copy_of(board)
  board_with_a_nickname_not_proved[0]["nickname"] = "0x" + "12" * 31 + "17"
  in_both_languages("an entry whose nickname is not the one its presentation proves (presentations checked)", "ok:nickname_of_the_entry_is_not_the_one_proved", lambda library: audit(library, changed_board=board_with_a_nickname_not_proved, with_presentations=True))
  board_with_a_moved_presentation = copy_of(board)
  board_with_a_moved_presentation[0]["presentation"] = copy_of(board[1]["presentation"])
  in_both_languages("the presentation of entry 2 moved onto entry 1 (presentations checked)", "ok:challenge_mismatch", lambda library: audit(library, changed_board=board_with_a_moved_presentation, with_presentations=True))
  evidence["check_5"] = {"cases_run_in_both_languages": len(agreed_outcomes), "outcomes": agreed_outcomes}
  print(f"      {len(agreed_outcomes)} cases, the same first reason in both languages")


# ------------------------------------------------------------------------------------------------------------------------------------ check 6

def run_check_6_what_this_composition_does_not_do_is_shown(evidence: Dict[str, Any]) -> None:
  print_check_banner(6, "what the composition does not do, shown: a receipt, the dealer, a dropped ballot, public participation, one person with two units")
  libraries = get_the_libraries_and_worlds()
  election = _STATE["election_of_the_python_box"]
  parameters = election["parameters"]
  board = election["board"]
  dealing = election["dealing"]
  votes = election["votes"]
  shares = election["shares_by_authority_index"]
  tally_public_key = ballot_helpers.oracle_decode_a_point_from_wire_text(parameters["tally_public_key"])
  limits_shown: Dict[str, str] = {}

  # (a) a RECEIPT: the randomness of a ballot proves the choice to anybody, in both languages
  for library in (libraries["python"], libraries["javascript"]):
    randomness = [int.from_bytes(hashlib.sha256(f"airs-zkpr-test/r11/receipt/{library.language_name}/{index}".encode("ascii")).digest(), "big") % (ballot_helpers.ORACLE_PRIME_SUBGROUP_ORDER_L - 1) + 1
                  for index in range(3)]
    ballot_of_the_seller = library.create_a_ballot(parameters, 2, FRESH_CHALLENGE_OF_THE_ORACLE_CASE_WIRE_TEXT, randomness)
    for claimed_choice in range(3):
      claimed_ciphertexts = [ballot_helpers.oracle_encrypt_a_small_message(tally_public_key, 1 if component == claimed_choice else 0, randomness[component]) for component in range(3)]
      claimed_wire = [{"c1": ballot_helpers.oracle_encode_a_point(c1).hex(), "c2": ballot_helpers.oracle_encode_a_point(c2).hex()} for c1, c2 in claimed_ciphertexts]
      require_that((claimed_wire == ballot_of_the_seller["ciphertexts"]) == (claimed_choice == 2), f"{library.language_name}: the buyer's recomputation fits the ballot only for the true choice (claimed {claimed_choice})")
  limits_shown["a receipt"] = "the voter's randomness lets anybody recompute the ballot's ciphertexts from the choice: it fits only the true choice, so the voter can prove (and sell) the vote"

  # (b) the DEALER: the whole key reads every ballot of the board; t key shares rebuild the key
  choices_read_by_the_key = [ballot_helpers.oracle_choice_of_a_ballot_read_with_the_whole_tally_key(parameters, entry["ballot"], dealing.secret_tally_key_scalar_that_the_dealer_saw) for entry in board]
  require_that(choices_read_by_the_key == votes, "the whole tally key reads every one of the 20 ballots of the public board: the choices are the votes cast")
  chosen_shares = dealing.key_shares[:THRESHOLD_OF_THE_AUTHORITIES]
  coefficients = ballot_helpers.oracle_lagrange_coefficients_at_zero([share.index for share in chosen_shares])
  rebuilt_key = sum(coefficient * share.share_scalar for coefficient, share in zip(coefficients, chosen_shares)) % ballot_helpers.ORACLE_PRIME_SUBGROUP_ORDER_L
  require_that(rebuilt_key == dealing.secret_tally_key_scalar_that_the_dealer_saw, "any 3 key shares rebuild the whole key (the authorities together can read every ballot)")
  limits_shown["the dealer"] = "the key that the dealer saw reads all 20 ballots; 3 of the 5 key shares rebuild it"

  # (c) a DROPPED ballot: a result computed from a board without one ballot passes the audit
  reduced_board = board[:-1]
  reduced_tally = libraries["python"].compute_the_encrypted_tally(parameters, [entry["ballot"] for entry in reduced_board])
  reduced_shares = [libraries["python"].make_the_decryption_share_of_one_authority(parameters, dealing.key_shares[index], reduced_tally) for index in (0, 1, 2)]
  reduced_result = libraries["python"].publish_the_result(parameters, reduced_board, reduced_shares)
  expected_reduced_counts = counts_of_the_votes(votes[:-1])
  for library in (libraries["python"], libraries["javascript"]):
    verdict = library.audit_the_published_result(parameters, reduced_board, reduced_result)
    require_that(verdict.is_correct and verdict.counts == expected_reduced_counts, f"the {library.language_name} audit of a board that lacks the last ballot passes: the dropped vote is simply not counted", str(verdict))
  require_that(reduced_result["counts"] != counts_of_the_votes(votes) and sum(reduced_result["counts"]) == 19, "the dropped ballot changed the counts (19 votes instead of 20) and nothing in the audit says so")
  limits_shown["a dropped ballot"] = "an audit of a board without the last ballot passes with 19 votes; the voter can see that their nickname is missing, but cannot prove it"

  # (d) PUBLIC participation: the board lists the nickname of everyone who voted; a unanimous election reveals every vote
  require_that(len({entry["nickname"] for entry in board}) == 20 and all(entry["nickname"] == entry["presentation"]["nickname"] for entry in board),
               "the public board lists the nickname of each of the 20 voters who voted (and a right that did not vote has no entry)")
  unanimous_ballots = [libraries["python"].create_a_ballot(parameters, 1, FRESH_CHALLENGE_OF_THE_ORACLE_CASE_WIRE_TEXT) for _ in range(3)]
  unanimous_tally = libraries["python"].compute_the_encrypted_tally(parameters, unanimous_ballots)
  unanimous_shares = [libraries["python"].make_the_decryption_share_of_one_authority(parameters, dealing.key_shares[index], unanimous_tally) for index in (0, 1, 2)]
  unanimous_counts = libraries["javascript"].combine_the_decryption_shares_into_the_counts(parameters, unanimous_tally, unanimous_shares, 3)
  require_that(unanimous_counts == [0, 3, 0], "a unanimous election of 3 voters: the counts [0, 3, 0] reveal what every voter chose")
  limits_shown["public participation"] = "the board lists every voter's nickname; in a unanimous election of 3 the counts [0, 3, 0] tell what each chose"

  # (e) one person with TWO admitted units votes twice (positions 18 and 19 of the election of check 2 are labelled here as ONE person's two hardware units)
  nicknames_of_the_two_units = [board[18]["nickname"], board[19]["nickname"]]
  require_that(nicknames_of_the_two_units[0] != nicknames_of_the_two_units[1] and board[18]["ballot"] != board[19]["ballot"], "the two units of one person have different nicknames and both ballots were accepted: nothing tells that they are one person")
  limits_shown["one person with two admitted units"] = "two units, two nicknames, two accepted ballots (the authority admits one unit per person: no cryptography here can check that)"
  evidence["check_6"] = limits_shown
  print("      shown: a receipt, the dealer's reading of every ballot, a dropped ballot, public participation, one person with two units")


# ------------------------------------------------------------------------------------------------------------------------------------ check 7

def written_forms_of_a_scalar(value: int) -> List[str]:
  return [str(value), format(value, "064x"), "0x" + format(value, "064x")]


def a_text_holds_the_written_form(text: str, written_form: str) -> bool:
  """The boundary rule: a decimal form must not be part of a longer run of digits, a hexadecimal form not of a longer run of hexadecimal digits."""
  if re.fullmatch(r"[0-9]+", written_form):
    return re.search(r"(?<![0-9])" + re.escape(written_form) + r"(?![0-9])", text) is not None
  return re.search(r"(?<![0-9a-f])" + re.escape(written_form.removeprefix("0x")) + r"(?![0-9a-f])", text) is not None


def run_check_7_nothing_private_appears_in_any_text_and_every_ciphertext_is_fresh(evidence: Dict[str, Any]) -> None:
  print_check_banner(7, "nothing private in the texts of the boards, results, shares and presentations; every ciphertext is fresh")
  libraries = get_the_libraries_and_worlds()
  elections = [_STATE["election_of_the_python_box"], _STATE["election_of_the_javascript_box"]]
  texts = []
  for election in elections:
    texts.append(json.dumps(election["board"], sort_keys=True))
    texts.append(json.dumps(election["result"], sort_keys=True))
    texts.append(json.dumps(election["shares_by_authority_index"], sort_keys=True))
  scanned_scalars = [("a voter's secret", secret) for secret in libraries["agents_world"].secrets_by_position[:60]]
  for election_number, election in enumerate(elections):
    scanned_scalars.append((f"the tally key of election {election_number}", election["dealing"].secret_tally_key_scalar_that_the_dealer_saw))
    scanned_scalars.extend((f"a key share of election {election_number}", key_share.share_scalar) for key_share in election["dealing"].key_shares)
  number_of_forms_scanned = 0
  for description, scalar in scanned_scalars:
    for written_form in written_forms_of_a_scalar(scalar):
      number_of_forms_scanned += 1
      for text in texts:
        require_that(not a_text_holds_the_written_form(text, written_form), f"{description} appears in a text of the boards, results or shares", written_form[:6] + "...")
  for choice_name in CHOICE_NAMES:
    for text in texts:
      require_that(choice_name not in text, f"the name of a choice ({choice_name}) appears in a text of the boards, results or shares")
  require_that(a_text_holds_the_written_form("x" + str(libraries["agents_world"].secrets_by_position[3]) + "y", written_forms_of_a_scalar(libraries["agents_world"].secrets_by_position[3])[0]),
               "negative control of the scan: a decimal form inside a text is found (also when letters touch it)")
  require_that(not a_text_holds_the_written_form("1" + str(libraries["agents_world"].secrets_by_position[3]), written_forms_of_a_scalar(libraries["agents_world"].secrets_by_position[3])[0]),
               "negative control of the scan's boundary rule: a decimal form inside a longer run of digits is not counted")
  for election_number, election in enumerate(elections):
    board = election["board"]
    points = [component[name] for entry in board for component in entry["ballot"]["ciphertexts"] for name in ("c1", "c2")]
    require_that(len(points) == len(set(points)), f"every ciphertext point of election {election_number} is different ({len(points)} points): fresh randomness for every component, also for voters who chose the same")
    for entry in board:
      entry_text = json.dumps(entry, sort_keys=True)
      require_that(set(entry["ballot"].keys()) == {"election_identifier", "ciphertexts", "zero_or_one_proofs", "sum_proof"}, "a ballot holds only the election, the ciphertexts and the proofs")
      require_that(not any(name in entry_text for name in CHOICE_NAMES), "no entry of the board names a choice")
  evidence["check_7"] = {"written_forms_scanned": number_of_forms_scanned, "texts_scanned": len(texts),
                         "not_tested": "indistinguishability of ballots (only what is checkable is checked: the absence of the secrets and of the choices, and the freshness of every ciphertext)"}
  print(f"      {number_of_forms_scanned} written forms of secrets, key shares and keys scanned in {len(texts)} texts: none found; indistinguishability is NOT tested")


# ------------------------------------------------------------------------------------------------------------------------------------ check 8

def run_check_8_negative_controls(evidence: Dict[str, Any]) -> None:
  print_check_banner(8, "negative controls: honest refusals, damaged parameters, an unlisted secret, the covering challenge, and the oracle is not vacuous")
  libraries = get_the_libraries_and_worlds()
  election = _STATE["election_of_the_python_box"]
  parameters = election["parameters"]
  agreed: Dict[str, str] = {}

  def in_both_languages(case: str, expected_outcome: str, function_of_the_library: Callable[[Any], Any]) -> None:
    outcomes = {}
    for library in (libraries["python"], libraries["javascript"]):
      kind, value = run_in_one_library_and_describe_the_outcome(lambda library=library: function_of_the_library(library))
      outcomes[library.language_name] = f"{kind}:{value}"
    require_that(outcomes["python"] == expected_outcome and outcomes["javascript"] == expected_outcome, f"{case}: expected {expected_outcome}", str(outcomes))
    agreed[case] = expected_outcome

  for choice_index in (-1, 3, 99):
    in_both_languages(f"the honest function is asked for choice {choice_index}", "refused:choice_unknown", lambda library, choice_index=choice_index: library.create_a_ballot(parameters, choice_index, FRESH_CHALLENGE_OF_THE_ORACLE_CASE_WIRE_TEXT))
  in_both_languages("the honest function is given a choice that is a text", "refused:choice_unknown", lambda library: library.create_a_ballot(parameters, "1", FRESH_CHALLENGE_OF_THE_ORACLE_CASE_WIRE_TEXT))
  in_both_languages("randomness of the wrong length", "refused:randomness_malformed", lambda library: library.create_a_ballot(parameters, 0, FRESH_CHALLENGE_OF_THE_ORACLE_CASE_WIRE_TEXT, [1, 2]))
  in_both_languages("randomness that is zero", "refused:randomness_malformed", lambda library: library.create_a_ballot(parameters, 0, FRESH_CHALLENGE_OF_THE_ORACLE_CASE_WIRE_TEXT, [1, 0, 3]))
  in_both_languages("a fresh challenge that is not a challenge", "refused:fresh_challenge_malformed", lambda library: library.create_a_ballot(parameters, 0, "0x12"))
  damaged_parameters: Dict[str, Dict[str, Any]] = {}
  other_dealing = libraries["python"].deal_the_tally_key("parameter-damage", CHOICE_NAMES, 2, 3)
  base = copy_of(other_dealing.election_parameters)
  swapped_keys = copy_of(base)
  swapped_keys["authority_public_share_keys"]["1"], swapped_keys["authority_public_share_keys"]["2"] = base["authority_public_share_keys"]["2"], base["authority_public_share_keys"]["1"]
  damaged_parameters["public share keys of two authorities swapped"] = swapped_keys
  neutral_key = copy_of(base)
  neutral_key["tally_public_key"] = ballot_helpers.oracle_encode_a_point(ballot_helpers.ORACLE_NEUTRAL_POINT).hex()
  damaged_parameters["a tally public key that is the neutral element"] = neutral_key
  for description, threshold in (("a threshold of 0", 0), ("a threshold above the number of authorities", 4), ("a threshold that is a text", "2")):
    damaged = copy_of(base)
    damaged["threshold"] = threshold
    damaged_parameters[description] = damaged
  duplicate_names = copy_of(base)
  duplicate_names["choice_names"] = ["Aurora", "Aurora", "Cormorant"]
  damaged_parameters["two choices with the same name"] = duplicate_names
  one_choice = copy_of(base)
  one_choice["choice_names"] = ["Aurora"]
  damaged_parameters["an election of one choice"] = one_choice
  capitals = copy_of(base)
  capitals["election_identifier"] = "Parameter-Damage"
  damaged_parameters["an identifier with capitals"] = capitals
  extra_field = copy_of(base)
  extra_field["note"] = "x"
  damaged_parameters["an extra field"] = extra_field
  index_with_a_zero = copy_of(base)
  index_with_a_zero["authority_public_share_keys"] = {"0": base["authority_public_share_keys"]["1"], "1": base["authority_public_share_keys"]["2"], "2": base["authority_public_share_keys"]["3"]}
  damaged_parameters["authority indexes starting at 0"] = index_with_a_zero
  expected_problem_by_description = {"public share keys of two authorities swapped": "election_parameters_inconsistent"}
  for description, damaged in damaged_parameters.items():
    expected_problem = expected_problem_by_description.get(description, "election_parameters_malformed")
    in_both_languages(f"parameters with {description}", f"ok:{expected_problem}", lambda library, damaged=damaged: library.check_the_election_parameters(damaged))
  in_both_languages("the undamaged parameters (control)", "ok:None", lambda library: library.check_the_election_parameters(base))
  in_both_languages("a box over damaged parameters", "refused:election_parameters_malformed", lambda library: library.new_ballot_box(neutral_key, VERIFIER_ORIGIN, libraries["agents_world"]))
  unlisted_secret = phase7_helpers.derive_the_test_secrets_of_a_group_of_people("phase7-not-on-any-list-r11", 1)[0]
  require_that(unlisted_secret not in libraries["agents_world"].secrets_by_position, "the unlisted secret is really not in the agents' world")
  ballot = libraries["python"].create_a_ballot(parameters, 0, FRESH_CHALLENGE_OF_THE_ORACLE_CASE_WIRE_TEXT)
  in_both_languages("a presentation for a secret that is not on the list", "refused:entry_not_on_the_list",
                    lambda library: library.create_the_presentation_that_casts_a_ballot(libraries["agents_world"], unlisted_secret, VERIFIER_ORIGIN, parameters, ballot, FRESH_CHALLENGE_OF_THE_ORACLE_CASE_WIRE_TEXT, NOW))
  # the covering challenge changes with every single hexadecimal digit of the ballot's first ciphertext point and with the election's first proof scalar
  number_of_digits_tried = 0
  for library in (libraries["python"], libraries["javascript"]):
    reference_challenge = library.make_the_challenge_that_covers_a_ballot(parameters, FRESH_CHALLENGE_OF_THE_ORACLE_CASE_WIRE_TEXT, ballot)
    for digit_position in (0, 1, 31, 64, 65, 100, 127):
      damaged_ballot = copy_of(ballot)
      wire_text = damaged_ballot["ciphertexts"][0]["c2"]
      damaged_ballot["ciphertexts"][0]["c2"] = wire_text[:digit_position] + ("0" if wire_text[digit_position] != "0" else "1") + wire_text[digit_position + 1:]
      kind, value = run_in_one_library_and_describe_the_outcome(lambda damaged_ballot=damaged_ballot: library.make_the_challenge_that_covers_a_ballot(parameters, FRESH_CHALLENGE_OF_THE_ORACLE_CASE_WIRE_TEXT, damaged_ballot))
      require_that(kind == "refused" or value != reference_challenge, f"{library.language_name}: a changed digit {digit_position} of a ciphertext changes the covering challenge or the ballot is refused")
      number_of_digits_tried += 1
  damaged_for_the_oracle = copy_of(ballot)
  damaged_for_the_oracle["zero_or_one_proofs"][2]["response_of_the_branch_for_one"] = flip_the_last_hexadecimal_digit_of_a_text(damaged_for_the_oracle["zero_or_one_proofs"][2]["response_of_the_branch_for_one"])
  require_that(ballot_helpers.oracle_every_proof_of_a_ballot_holds(parameters, ballot, FRESH_CHALLENGE_OF_THE_ORACLE_CASE_WIRE_TEXT) and
               not ballot_helpers.oracle_every_proof_of_a_ballot_holds(parameters, damaged_for_the_oracle, FRESH_CHALLENGE_OF_THE_ORACLE_CASE_WIRE_TEXT),
               "the oracle accepts the honest ballot and refuses the same ballot with one proof digit changed (it is not vacuous)")
  in_both_languages("the same ballot with one proof digit changed", "ok:ballot_proof_invalid", lambda library: library.check_the_proofs_of_a_ballot(parameters, damaged_for_the_oracle, FRESH_CHALLENGE_OF_THE_ORACLE_CASE_WIRE_TEXT))
  evidence["check_8"] = {"cases_run_in_both_languages": len(agreed), "outcomes": agreed, "digit_changes_of_the_covered_ballot_tried": number_of_digits_tried}
  print(f"      {len(agreed)} cases, the same outcome in both languages; {number_of_digits_tried} digit changes move the covering challenge")


CHECKS: List[Tuple[str, Callable[[Dict[str, Any]], None]]] = [
  ("the_oracle_and_the_two_libraries_agree_on_one_ballot", lambda evidence: run_check_1_the_oracle_and_the_two_libraries_agree_on_one_ballot(evidence)),
  ("an_honest_election_of_twenty_voters_with_the_box_in_python", lambda evidence: run_check_2_an_honest_election_of_twenty_voters_with_the_box_in_python(evidence)),
  ("an_election_with_the_box_and_the_dealer_in_javascript", lambda evidence: run_check_3_an_election_with_the_box_and_the_dealer_in_javascript(evidence)),
  ("refusals_at_the_box_are_the_same_in_both_languages", lambda evidence: run_check_4_refusals_at_the_box_are_the_same_in_both_languages(evidence)),
  ("refusals_in_the_tally_and_the_audit_are_the_same_in_both_languages", lambda evidence: run_check_5_refusals_in_the_tally_and_the_audit_are_the_same_in_both_languages(evidence)),
  ("what_this_composition_does_not_do_is_shown", lambda evidence: run_check_6_what_this_composition_does_not_do_is_shown(evidence)),
  ("nothing_private_appears_in_any_text_and_every_ciphertext_is_fresh", lambda evidence: run_check_7_nothing_private_appears_in_any_text_and_every_ciphertext_is_fresh(evidence)),
  ("negative_controls", lambda evidence: run_check_8_negative_controls(evidence))]


def main() -> int:
  require_that(len(CHECKS) == NUMBER_OF_CHECKS, "the list of checks has NUMBER_OF_CHECKS entries")
  began = time.time()
  evidence: Dict[str, Any] = {"gate": "C7.3", "checks": [name for name, _function in CHECKS]}
  try:
    for _name, check_function in CHECKS:
      check_function(evidence)
  finally:
    close_the_node_session()
  evidence["seconds"] = round(time.time() - began, 1)
  path = toolchain.write_evidence_json("phase_c7_3_r11_secret_ballot", evidence)
  print(f"evidence written: {path}")
  print("=== ALL PHASE 7 GATE C7.3 CHECKS PASS ===")
  return 0


if __name__ == "__main__":
  sys.exit(main())
