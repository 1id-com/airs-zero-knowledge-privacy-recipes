"""Phase 7 gate C7.3 R11 SECRET BALLOT (own code, in BOTH languages): an election of k choices in which every ballot is a vector of exponential-ElGamal ciphertexts (the prime-order subgroup of Baby Jubjub) with
a zero-or-one proof for each component and a proof that the components add up to 1, accompanied by a REAL R3 presentation (a Groth16 proof of this repository, a nickname scoped to the ballot) whose challenge
covers the digest of the ballot; the tally key is shared by Shamir shares, the count is decrypted by t authorities, each with a Chaum-Pedersen proof, and anyone audits the whole count from the public board.

RUN PRECONDITIONS: project virtualenv python with `cryptography`; `npm ci` done and the R3 parameters built (`make parameters`); Node 20. No network. About 60 real R3 presentations (2 to 3 s each to make,
1 to 2 s each to check) and the same number of ballots checked in both languages: about 20 minutes (tagged slow).

What this file writes itself (never taken from the library it tests, tools/phase7_secret_ballot_gate_helpers.py): a Baby Jubjub implementation of its own and, from it, independent verifiers of the
ciphertexts, of every zero-or-one proof, of the sum proof, of every decryption share and of the final counts; the contexts and digests that the proofs and the covering challenge are made over; the
composition challenge of the covering rule (`oracle_composition_challenge_wire_text` of tools/phase7_gate_helpers.py); the votes, the expected counts and every expected reason code (typed here); the
cheating ballots (made by hand from the core functions, as a voter who knows the protocol and does not follow it); the written forms of the secrets that are scanned for.

Checks (all GATED; the JavaScript library is driven through one Node session, so every language runs the same scenario with the same inputs). The numbers are the order of the run: the checks that need no
large election come first (2, 3 and 4 use at most a small election of 2 voters), so that the mutation meta-test, which runs the checks against a copy of the libraries with one planted defect and stops at the
first check that fails, finds a defect in the parts they test in minutes and not in a quarter of an hour; the elections of 20 and 6 voters follow (5 and 6) and the checks that read them come last (7 and 8).
  1. THE ORACLE AND THE LIBRARIES AGREE ON ONE BALLOT: the oracle's constants equal the library's frozen constants; neither R11 file imports a third-party library (own code: the proofs are written here and
     in the core, and checked against the oracle); both languages make a ballot with the SAME randomness: the ciphertexts are equal to each other and to the oracle's (r G, m G + r H), the proofs differ (they
     are randomized) and BOTH ballots verify under the oracle and under BOTH libraries; the digest of a ballot and the covering challenge of both libraries equal the oracle's; the cheating ballots (two votes,
     nobody, a 2 in one component, and three whose components add up to exactly 1 with one component that is minus one) are refused by the oracle and by both libraries.
  2. REFUSALS AT THE BOX, THE SAME IN BOTH LANGUAGES: a fresh challenge that the box never issued, a ballot of two votes, of nobody, with a 2, of another election, with four components in a 3-choice election,
     a ballot replayed under another fresh challenge, a presentation that covers another ballot, a second ballot of a right that has voted, a ballot from a right of another publisher's list, the same ballot
     and presentation again, a ballot after the voting is closed, an honest ballot for the fresh challenge that a refused attempt spent; each with its own reason code; a refusal never spends the voting right
     (the honest ballot of the same right is accepted afterwards) and never changes the board; the box keeps its own copies (damaging the parameters, a ballot or a presentation after the box took them, or the
     board after it was handed out, changes nothing) and the nickname on the board is the one that an independent computation (the core functions of R3) gives for the campaign of the election.
  3. REFUSALS IN THE TALLY AND THE AUDIT, THE SAME IN BOTH LANGUAGES, on a small honest election of 2 voters (real R3 presentations from both languages): a decryption share with a wrong proof, for another tally,
     relabelled for another authority, of an unknown authority, malformed (every kind of point that is not a point of the group), too few shares, a share twice, a key share that does not belong to the election,
     the neutral tally, a count above the number of ballots; an audit of a board with a duplicate nickname, a repeated fresh challenge, an altered ballot, a changed nickname, a presentation moved to another
     entry, an empty board, damaged election parameters, a published result whose counts, number of ballots (below and above the board's), encrypted tally, election, shares or any other part was changed.
  4. NEGATIVE CONTROLS: the honest functions refuse a choice that does not exist and bad randomness with the same reason in both languages; every kind of damage to the election parameters is refused with the same
     reason (inconsistent shares, a neutral tally key, a threshold of 0 or above the number of authorities, duplicate or too few choices, an identifier with capitals or a letter that is not ASCII, a lone
     surrogate, an extra field); every kind of damage to a ballot (every kind of point in every position, every kind of scalar, every field of every proof); an unlisted secret cannot make a presentation
     (`entry_not_on_the_list`); the covering challenge changes with every single digit of the ballot; the limits of the box and of the audit (age of the signed root, size of the list) are passed on to the
     R3 verifier at their edges; the oracle is not vacuous (it refuses a ballot whose one digit was changed).
  5. AN HONEST ELECTION OF 20 VOTERS AND 3 CHOICES, THE BOX IN PYTHON: every even voter makes ballot and presentation in Python, every odd voter in JavaScript; the Python box accepts all 20; every ballot
     verifies under the oracle; the covering challenge of every presentation is the oracle's; five authorities (Python and JavaScript alternately) make their decryption shares, every share verifies under the
     oracle and under both libraries; EVERY subset of 3 authorities gives the counts of the votes cast in both languages and in the oracle; both languages publish the same result; the audit of the board with
     all 20 presentations is correct in both languages (the JavaScript audit of a board made in Python and the reverse).
  6. AN ELECTION OF 6 VOTERS, THE BOX AND THE DEALER IN JAVASCRIPT: ballots and presentations made by both languages, accepted by the JavaScript box; Python authorities (using key shares that JavaScript dealt)
     and JavaScript authorities decrypt; the Python audit with presentations is correct; the counts equal the votes cast.
  7. WHAT THIS COMPOSITION DOES NOT DO, SHOWN: a RECEIPT (a voter who keeps the randomness proves how they voted: anyone recomputes the ballot from the choice and the randomness; another choice does not fit);
     the DEALER (the whole key reads every ballot of the board; any t key shares rebuild it); a DROPPED BALLOT (a result computed from a board without a ballot passes the audit); PUBLIC PARTICIPATION (the
     board lists the nickname of everyone who voted, and a unanimous small election reveals every vote through the totals); ONE PERSON WITH TWO ADMITTED UNITS votes twice.
  8. NOTHING PRIVATE IN THE TEXT: the boards, results, shares and presentations are scanned for the voters' secrets, the dealer's key and the authorities' key shares (decimal and hexadecimal forms) and for the
     names of the choices, and so are the texts that a log line shows of a dealing; none is found; every ciphertext of every board is fresh (all different, also for voters who chose the same) and so is every
     random scalar of the provers of the ballots and of the authorities. INDISTINGUISHABILITY OF BALLOTS IS NOT TESTED and no proof of ballot privacy is claimed.

The checks are listed in CHECKS, which is how the mutation meta-test (tools/mutation_checks_of_the_phase_7_gates.py) runs them against private copies of the libraries with one planted defect each.

Artifact: evidence/phase_c7_3_r11_secret_ballot.json
Approximate runtime: about 20 to 30 minutes (1,653.9 s on the shared machine on 2026-12-17, with other jobs running; the elections of 20 and 6 voters take most of it; see the seconds in the evidence file).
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
from airs_zero_knowledge_privacy_recipes.core.hash_uses_with_domain_separation_labels import compute_scoped_nickname  # noqa: E402  (the nickname of R1 to R3: their own gates test it; here it is the oracle of the campaign)
from airs_zero_knowledge_privacy_recipes.core.protocol_conventions_and_encodings import convert_origin_and_period_text_to_scope_field_element, encode_field_element_as_wire_text  # noqa: E402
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
VOTES_OF_THE_SMALL_ELECTION = [1, 2]  # the small election of the refusal rows: the counts are [0, 1, 1] (the counts of the choices 0 and 1 differ, so that a swap of two counts is a change; a choice that nobody took is there)
POSITION_OF_THE_FIRST_VOTER_OF_THE_TWENTY = 0
POSITION_OF_THE_FIRST_VOTER_OF_THE_SIX = 20
POSITION_OF_THE_FIRST_VOTER_OF_THE_SMALL_ELECTION = 70
POSITION_OF_THE_VOTER_A_OF_THE_REFUSALS = 40
POSITION_OF_THE_VOTER_B_OF_THE_REFUSALS = 41
POSITION_OF_THE_VOTER_WITH_A_RECEIPT = 50
POSITION_OF_THE_VOTER_OF_THE_LIMIT_ROWS = 60  # a voting right that no other part of this gate uses (every row of the limits makes a new box, so the right is free again for each)
# A canonical nonzero challenge text (its top octet 0x12 keeps the value below the field's modulus) that no box of this gate ever issued
NEVER_ISSUED_FRESH_CHALLENGE_WIRE_TEXT = "0x" + "12" * 31 + "15"
FRESH_CHALLENGE_OF_THE_ORACLE_CASE_WIRE_TEXT = "0x" + "12" * 31 + "14"
FRESH_CHALLENGE_OF_ANOTHER_CASTING_WIRE_TEXT = "0x" + "11" * 31 + "16"
# Points that no part of an election accepts, written the way the wire writes a point (x then y, 32 octets each, big-endian, lowercase hexadecimal). The point (0, -1) is on the curve and of order 2, so
# it is NOT in the prime-order subgroup; (1, 1) is not on the curve; (p, 1) is the neutral element with x written as p instead of 0 (a coordinate that is not below the prime of the field). The neutral
# element itself is accepted only where a sum or a partial decryption may be nothing (the encrypted tally and a partial decryption), and refused everywhere else.
NEUTRAL_POINT_WIRE_TEXT = "00" * 63 + "01"
POINT_OF_ORDER_TWO_WIRE_TEXT = "00" * 32 + format(ballot_helpers.ORACLE_FIELD_PRIME - 1, "064x")
POINT_OFF_THE_CURVE_WIRE_TEXT = "00" * 31 + "01" + "00" * 31 + "01"
POINT_WITH_X_NOT_BELOW_THE_PRIME_WIRE_TEXT = format(ballot_helpers.ORACLE_FIELD_PRIME, "064x") + "00" * 31 + "01"
POINTS_THAT_ARE_NOT_POINTS_OF_THE_GROUP = [("of order two (on the curve, not in the prime-order subgroup)", POINT_OF_ORDER_TWO_WIRE_TEXT), ("off the curve", POINT_OFF_THE_CURVE_WIRE_TEXT),
                                           ("with x not below the prime of the field", POINT_WITH_X_NOT_BELOW_THE_PRIME_WIRE_TEXT)]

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
  # The last three cheats add up to exactly 1 (a component holds the number -1, written l - 1), so the SUM proof is a true statement and only the zero-or-one proof of the one bad component can refuse them:
  # without them a verifier that skipped the zero-or-one proof of a component (or of every component but one) was not seen, because every other cheat also fails the sum proof (found by the mutation meta-test)
  last_message = ballot_helpers.ORACLE_PRIME_SUBGROUP_ORDER_L - 1
  cheating_messages = {"two votes": [1, 1, 0], "nobody": [0, 0, 0], "a 2 in one component": [2, 0, 0],
                       "a minus one in the first component and a sum of exactly 1": [last_message, 1, 1], "a minus one in the middle component and a sum of exactly 1": [1, last_message, 1],
                       "a minus one in the last component and a sum of exactly 1": [1, 1, last_message]}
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


# ------------------------------------------------------------------------------------------------------------------------------------ check 5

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


def get_the_small_election_for_the_refusal_rows(libraries: Dict[str, Any]) -> Dict[str, Any]:
  """A small honest election (2 voters, 3 choices, 3 of 5 authorities, the box in Python, ballots and real R3 presentations from both languages), made once. The checks of the refusals in the tally and the
  audit (3) and of the negative controls (4) only need a board with real presentations, the encrypted tally, the shares and the result, so they do not wait for the elections of 20 and 6 voters: a run of
  one of those checks against a copy with a planted defect (tools/mutation_checks_of_the_phase_7_gates.py) costs a few minutes and not a quarter of an hour. The elections of 20 and 6 voters stay (checks 5
  and 6): they are the honest runs at a scale where every subset of authorities and both boxes are tried."""
  if "small_election" not in _STATE:
    began = time.time()
    python_library = libraries["python"]
    javascript_library = libraries["javascript"]
    dealing = python_library.deal_the_tally_key("small-election", CHOICE_NAMES, THRESHOLD_OF_THE_AUTHORITIES, NUMBER_OF_THE_AUTHORITIES)
    parameters = dealing.election_parameters
    handle = python_library.new_ballot_box(parameters, VERIFIER_ORIGIN, libraries["agents_world"])
    for voter_number, choice_index in enumerate(VOTES_OF_THE_SMALL_ELECTION):
      creator = python_library if voter_number % 2 == 0 else javascript_library
      ballot, presentation, fresh = make_one_cast_ballot_and_presentation(creator, libraries, python_library, handle, parameters, POSITION_OF_THE_FIRST_VOTER_OF_THE_SMALL_ELECTION + voter_number, choice_index)
      verdict = python_library.accept_a_ballot(handle, ballot, presentation, fresh, NOW)
      require_that(verdict.is_accepted and verdict.number_of_ballots_accepted == voter_number + 1,
                   f"the small election, voter {voter_number}: the python box accepts the ballot and the presentation made in {creator.language_name}", str(verdict))
    board = python_library.get_the_bulletin_board(handle)
    encrypted_tally = python_library.compute_the_encrypted_tally(parameters, [entry["ballot"] for entry in board])
    require_that(encrypted_tally == javascript_library.compute_the_encrypted_tally(parameters, [entry["ballot"] for entry in board]), "the small election: both languages compute the same encrypted tally from the board")
    shares_by_authority_index = make_the_decryption_shares_of_all_authorities(libraries, dealing, encrypted_tally)
    result = python_library.publish_the_result(parameters, board, [shares_by_authority_index[index] for index in (2, 4, 5)])
    require_that(result["counts"] == counts_of_the_votes(VOTES_OF_THE_SMALL_ELECTION) and result["number_of_ballots"] == len(VOTES_OF_THE_SMALL_ELECTION),
                 "the small election: the published counts are the votes cast and the number of ballots is the number of voters", str(result["counts"]))
    _STATE["small_election"] = {"dealing": dealing, "parameters": parameters, "board": board, "result": result, "shares_by_authority_index": shares_by_authority_index, "encrypted_tally": encrypted_tally,
                                "votes": list(VOTES_OF_THE_SMALL_ELECTION), "handle": handle}
    print(f"      (the small election of {len(VOTES_OF_THE_SMALL_ELECTION)} voters for the refusal rows was made in {time.time() - began:.0f} s)")
  return _STATE["small_election"]


def run_check_5_an_honest_election_of_twenty_voters_with_the_box_in_python(evidence: Dict[str, Any]) -> None:
  print_check_banner(5, "an honest election of 20 voters and 3 choices (python box; ballots and real R3 presentations made by python and by javascript): every subset of 3 of 5 authorities gives the count")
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
  evidence["check_5"] = {"voters": 20, "choices": 3, "authorities": 5, "threshold": 3, "subsets_tried_in_each_language_and_in_the_oracle": number_of_subsets, "counts": expected_counts,
                         "presentations_made_by_javascript": number_of_presentations_made_by_javascript, "presentations_made_by_python": 20 - number_of_presentations_made_by_javascript,
                         "seconds_for_the_election": round(time.time() - began, 1)}


# ------------------------------------------------------------------------------------------------------------------------------------ check 6

def run_check_6_an_election_with_the_box_and_the_dealer_in_javascript(evidence: Dict[str, Any]) -> None:
  print_check_banner(6, "an election of 6 voters with the box and the dealer in javascript (ballots and presentations from both languages), decrypted by python and javascript authorities and audited by python")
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
  evidence["check_6"] = {"voters": 6, "choices": 3, "authorities": 3, "threshold": 2, "counts": expected_counts, "seconds_for_the_election": round(time.time() - began, 1)}
  print(f"      6 ballots accepted by the javascript box, counts {expected_counts} agree in both languages and in the audits ({time.time() - began:.0f} s)")


# ------------------------------------------------------------------------------------------------------------------------------------ check 2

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
  ("an honest ballot made for the fresh challenge of a refused attempt (a refusal spends the fresh challenge too)", False, "fresh_challenge_unknown"),
  ("a ballot after the voting was closed", False, "voting_is_closed")]


def run_the_refusals_against_the_box_of_one_library(libraries: Dict[str, Any], box_library: Any) -> List[Tuple[str, bool, Optional[str], int]]:
  """Every case in the order of EXPECTED_OUTCOMES_OF_THE_REFUSALS_AT_THE_BOX, returns (case, is_accepted, reason, number of ballots on the board AFTER the case); ballots and presentations of the honest
  voters are made by the library of the box (a cheating ballot is data made by the gate)."""
  language_name = box_library.language_name
  dealing = box_library.deal_the_tally_key(f"refusals-in-{language_name}", CHOICE_NAMES, 2, 3)
  parameters = dealing.election_parameters
  parameters_of_another_election = box_library.deal_the_tally_key(f"another-election-{language_name}", CHOICE_NAMES, 2, 3).election_parameters
  # (the parameters are given as an object that the gate can still alter afterwards: in JavaScript it stays in the Node process, because what travels through the pipe is a copy that the gate could not alter)
  parameters_given_to_the_box = box_library.keep_a_value_so_that_it_can_be_altered_after_a_library_took_it(copy_of(parameters))
  handle = box_library.new_ballot_box(parameters_given_to_the_box, VERIFIER_ORIGIN, libraries["agents_world"])
  # the box made its own copy of the parameters: damaging the caller's copy now changes nothing (found by the mutation meta-test: a box that kept the caller's object was not seen, in Python at once, in
  # JavaScript only after the gate had a way to alter the object that the library holds)
  box_library.alter_a_property_of_a_kept_value(parameters_given_to_the_box, ["election_identifier"], "damaged-after-the-box-was-made")
  box_library.append_to_a_list_of_a_kept_value(parameters_given_to_the_box, ["choice_names"], "a choice that the election does not have")
  agents_world = libraries["agents_world"]
  outcomes: List[Tuple[str, bool, Optional[str], int]] = []

  def record(case: str, verdict: Any) -> None:
    outcomes.append((case, verdict.is_accepted, verdict.reason_code, verdict.number_of_ballots_accepted))

  def randomness_for(label: str, number: int) -> List[int]:
    return [int.from_bytes(hashlib.sha256(f"airs-zkpr-test/r11/{label}/{language_name}/{index}".encode("ascii")).digest(), "big") % (ballot_helpers.ORACLE_PRIME_SUBGROUP_ORDER_L - 1) + 1 for index in range(number)]

  ballot_a, presentation_a, fresh_a = make_one_cast_ballot_and_presentation(box_library, libraries, box_library, handle, parameters, POSITION_OF_THE_VOTER_A_OF_THE_REFUSALS, 0)
  # what the box is given for voter A is given as objects that the gate can still alter after the box took them (see the end of this function); the later cases use the unaltered ballot_a and presentation_a
  ballot_a_given_to_the_box = box_library.keep_a_value_so_that_it_can_be_altered_after_a_library_took_it(copy_of(ballot_a))
  presentation_a_given_to_the_box = box_library.keep_a_value_so_that_it_can_be_altered_after_a_library_took_it(copy_of(presentation_a))
  record(EXPECTED_OUTCOMES_OF_THE_REFUSALS_AT_THE_BOX[0][0], box_library.accept_a_ballot(handle, ballot_a_given_to_the_box, presentation_a_given_to_the_box, fresh_a, NOW))
  verdict = box_library.accept_a_ballot(handle, box_library.create_a_ballot(parameters, 1, NEVER_ISSUED_FRESH_CHALLENGE_WIRE_TEXT), presentation_a, NEVER_ISSUED_FRESH_CHALLENGE_WIRE_TEXT, NOW)
  record(EXPECTED_OUTCOMES_OF_THE_REFUSALS_AT_THE_BOX[1][0], verdict)
  fresh_challenge_of_the_first_refused_attempt = ""
  for case_number, messages in ((2, [1, 1, 0]), (3, [0, 0, 0]), (4, [2, 0, 0])):
    fresh = box_library.issue_a_fresh_challenge_for_one_voter(handle)
    fresh_challenge_of_the_first_refused_attempt = fresh if case_number == 2 else fresh_challenge_of_the_first_refused_attempt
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
  # The fresh challenge of the first refused attempt (the cheating ballot of two votes) was spent by that refusal: an HONEST ballot made for it is refused as unknown, before its proofs are looked at (the
  # presentation of voter A does not cover this ballot, so a box that kept the challenge alive after a refusal would say `challenge_mismatch` here; found by the mutation meta-test)
  honest_ballot_for_the_spent_challenge = box_library.create_a_ballot(parameters, 1, fresh_challenge_of_the_first_refused_attempt)
  record(EXPECTED_OUTCOMES_OF_THE_REFUSALS_AT_THE_BOX[13][0], box_library.accept_a_ballot(handle, honest_ballot_for_the_spent_challenge, presentation_a, fresh_challenge_of_the_first_refused_attempt, NOW))
  box_library.close_the_voting(handle)
  closed_ballot, closed_presentation, closed_fresh = ballot_a, presentation_a, fresh_a
  record(EXPECTED_OUTCOMES_OF_THE_REFUSALS_AT_THE_BOX[14][0], box_library.accept_a_ballot(handle, closed_ballot, closed_presentation, closed_fresh, NOW))
  board = box_library.get_the_bulletin_board(handle)
  # The box keeps copies (found by the mutation meta-test: a box that kept the caller's ballot or presentation, or handed out its own list, was not seen): damaging what the box was given after it
  # accepted it, or the board after it was handed out, changes nothing in the box
  snapshot_of_the_board = json.dumps(board, sort_keys=True)
  # (the objects are altered through the library adapter: in JavaScript they are the very objects that the box was given or handed out, kept in the Node process)
  box_library.alter_a_property_of_a_kept_value(ballot_a_given_to_the_box, ["election_identifier"], "damaged-after-the-box-took-it")
  box_library.alter_a_property_of_a_kept_value(presentation_a_given_to_the_box, ["nickname"], "damaged-after-the-box-took-it")
  board_handed_out_to_be_damaged = box_library.get_the_bulletin_board(handle, keep_the_board_so_that_the_gate_can_alter_it_afterwards=True)
  box_library.alter_a_property_of_a_kept_value(board_handed_out_to_be_damaged, [0, "nickname"], "damaged-after-the-board-was-handed-out")
  box_library.alter_a_property_of_a_kept_value(board_handed_out_to_be_damaged, [1, "ballot", "election_identifier"], "damaged-after-the-board-was-handed-out")
  board = box_library.get_the_bulletin_board(handle)
  require_that(json.dumps(board, sort_keys=True) == snapshot_of_the_board,
               f"{language_name} box: damaging a ballot or a presentation after it was accepted, or the board after it was handed out, does not change the board of the box")
  # The campaign of an election is `ballot-<election identifier>` (found by the mutation meta-test: no row compared a nickname with the nickname of the secret in that scope): the nickname of voter A is the
  # one that the core functions of R1 to R3 give for the secret of voter A in the scope of this election, so a voting right has another nickname in every election
  expected_nickname_of_voter_a = encode_field_element_as_wire_text(compute_scoped_nickname(
    convert_origin_and_period_text_to_scope_field_element(VERIFIER_ORIGIN, f"ballot-refusals-in-{language_name}"), agents_world.secrets_by_position[POSITION_OF_THE_VOTER_A_OF_THE_REFUSALS]))
  require_that(board[0]["nickname"] == expected_nickname_of_voter_a, f"{language_name} box: the nickname of voter A is the nickname of that secret in the scope of the campaign ballot-<election identifier>",
               f"{board[0]['nickname']} != {expected_nickname_of_voter_a}")
  require_that([entry["fresh_challenge_wire_text"] for entry in board] == [fresh_a, fresh_b] and len(board) == 2, f"{language_name} box: the board holds exactly the two honest ballots, in order")
  require_that(ballot_helpers.oracle_every_proof_of_a_ballot_holds(parameters, board[0]["ballot"], fresh_a) and ballot_helpers.oracle_every_proof_of_a_ballot_holds(parameters, board[1]["ballot"], fresh_b),
               f"{language_name} box: the two ballots of the board verify under the oracle")
  return outcomes


def run_check_2_refusals_at_the_box_are_the_same_in_both_languages(evidence: Dict[str, Any]) -> None:
  print_check_banner(2, "refusals at the box: each has its own reason code, both boxes agree, a refusal spends no right and changes no board")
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
    require_that(numbers_of_ballots_after_each_case == [1, 1, 1, 1, 1, 1, 1, 1, 1, 2, 2, 2, 2, 2, 2], f"{language_name} box: the board grows only with the two honest ballots", str(numbers_of_ballots_after_each_case))
  require_that(outcomes_by_language["python"] == outcomes_by_language["javascript"], "both boxes give the same verdict, reason code and board size for every case")
  # TWO CALLS WITH ONE FRESH CHALLENGE THAT ARRIVE TOGETHER ("Thread-safe" is a claim of the module's text; found by reading the module in the calibration of 2026-12-17: no row held a call inside the lock of
  # the box, so a box without its lock was not seen). Python only: a JavaScript box has no threads that share it. The first call is held inside the lock (the text of its fresh challenge waits when the box asks
  # for its hash, which is a thing that a caller may hand over); the second call must wait at the lock; when the first is let go the first reaches the checks of the ballot (a ballot that is nothing is
  # refused as malformed) and the second is refused as `fresh_challenge_unknown`.
  python_library_of_the_race = libraries["python"]
  box_of_the_race = python_library_of_the_race.new_ballot_box(python_library_of_the_race.deal_the_tally_key("race-in-python", CHOICE_NAMES, 2, 3).election_parameters, VERIFIER_ORIGIN, libraries["agents_world"])
  challenge_of_the_race = python_library_of_the_race.issue_a_fresh_challenge_for_one_voter(box_of_the_race)
  waiting_challenge, first_call_is_inside, let_the_first_call_go = phase7_helpers.make_a_text_that_waits_when_a_set_or_a_dictionary_first_asks_for_its_hash(challenge_of_the_race)
  first_result, second_result, second_call_was_held_at_the_lock = phase7_helpers.run_two_calls_so_that_the_second_call_starts_while_the_first_call_is_held_inside_its_critical_section(
    lambda: python_library_of_the_race.accept_a_ballot(box_of_the_race, {}, {}, waiting_challenge, NOW),
    lambda: python_library_of_the_race.accept_a_ballot(box_of_the_race, {}, {}, challenge_of_the_race, NOW), first_call_is_inside, let_the_first_call_go)
  require_that(second_call_was_held_at_the_lock, "python box: while one call is inside the check of a fresh challenge, a second call waits at the lock of the box")
  require_that(not isinstance(first_result, BaseException) and not isinstance(second_result, BaseException)
               and (first_result.reason_code, second_result.reason_code) == ("ballot_malformed", "fresh_challenge_unknown"),
               "python box: of two calls with one fresh challenge that arrive together the first reaches the checks of the ballot and the second is refused as `fresh_challenge_unknown`",
               f"{first_result!r} and {second_result!r}")
  evidence["check_2"] = {"cases_in_each_language": len(EXPECTED_OUTCOMES_OF_THE_REFUSALS_AT_THE_BOX), "outcomes_of_the_python_box": [list(outcome) for outcome in outcomes_by_language["python"]],
                         "outcomes_of_the_javascript_box": [list(outcome) for outcome in outcomes_by_language["javascript"]]}


# ------------------------------------------------------------------------------------------------------------------------------------ check 3

def copy_of(value: Any) -> Any:
  return json.loads(json.dumps(value))


def run_check_3_refusals_in_the_tally_and_the_audit_are_the_same_in_both_languages(evidence: Dict[str, Any]) -> None:
  print_check_banner(3, "refusals in the tally and in the audit: each has its own reason code and both languages agree")
  libraries = get_the_libraries_and_worlds()
  election = get_the_small_election_for_the_refusal_rows(libraries)
  parameters = election["parameters"]
  board = election["board"]
  result = election["result"]
  encrypted_tally = election["encrypted_tally"]
  number_of_ballots_on_the_board = len(board)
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
                    lambda library: library.combine_the_decryption_shares_into_the_counts(parameters, encrypted_tally, [shares[1], share_with_a_wrong_proof, shares[3]], number_of_ballots_on_the_board))
  encrypted_tally_without_the_last_ballot = libraries["python"].compute_the_encrypted_tally(parameters, [entry["ballot"] for entry in board[:-1]])
  share_for_another_tally = libraries["python"].make_the_decryption_share_of_one_authority(parameters, dealing.key_shares[0], encrypted_tally_without_the_last_ballot)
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
  in_both_languages("two shares only (the threshold is 3)", "refused:too_few_decryption_shares", lambda library: library.combine_the_decryption_shares_into_the_counts(parameters, encrypted_tally, [shares[1], shares[2]], number_of_ballots_on_the_board))
  in_both_languages("the share of one authority twice", "refused:decryption_share_repeated",
                    lambda library: library.combine_the_decryption_shares_into_the_counts(parameters, encrypted_tally, [shares[1], shares[1], shares[2]], number_of_ballots_on_the_board))
  wrong_scalar = ballot_helpers.KeyShare(dealing.key_shares[0].index, (dealing.key_shares[0].share_scalar + 1) % ballot_helpers.ORACLE_PRIME_SUBGROUP_ORDER_L)
  in_both_languages("an authority whose key share is not the one published", "refused:key_share_does_not_match_the_election", lambda library: library.make_the_decryption_share_of_one_authority(parameters, wrong_scalar, encrypted_tally))
  in_both_languages("a key share of an authority that the election does not have", "refused:authority_unknown",
                    lambda library: library.make_the_decryption_share_of_one_authority(parameters, ballot_helpers.KeyShare(9, dealing.key_shares[0].share_scalar), encrypted_tally))
  in_both_languages("combining with a share count above the threshold and one bad share among them", "refused:decryption_share_proof_invalid",
                    lambda library: library.combine_the_decryption_shares_into_the_counts(parameters, encrypted_tally, [shares[1], shares[2], shares[3], share_with_a_wrong_proof], number_of_ballots_on_the_board))

  # A change in EACH component of a share (the row above changes only the middle one: a verifier that leaves out one component was not seen), and a neutral partial decryption in each component
  for component_number in range(len(CHOICE_NAMES)):
    for field_name in ("response", "challenge"):
      share_with_one_field_changed = copy_of(shares[2])
      share_with_one_field_changed["partial_decryptions"][component_number][field_name] = flip_the_last_hexadecimal_digit_of_a_text(share_with_one_field_changed["partial_decryptions"][component_number][field_name])
      in_both_languages(f"a share whose partial decryption {component_number} has another {field_name}", "ok:decryption_share_proof_invalid",
                        lambda library, changed=share_with_one_field_changed: library.check_a_decryption_share(parameters, encrypted_tally, changed))
    share_with_a_neutral_partial_decryption = copy_of(shares[2])
    share_with_a_neutral_partial_decryption["partial_decryptions"][component_number]["point"] = NEUTRAL_POINT_WIRE_TEXT
    in_both_languages(f"a share whose partial decryption {component_number} is the neutral element", "ok:decryption_share_proof_invalid",
                      lambda library, changed=share_with_a_neutral_partial_decryption: library.check_a_decryption_share(parameters, encrypted_tally, changed))
  for description, bad_point_wire_text in POINTS_THAT_ARE_NOT_POINTS_OF_THE_GROUP:
    share_with_a_bad_point = copy_of(shares[2])
    share_with_a_bad_point["partial_decryptions"][2]["point"] = bad_point_wire_text
    in_both_languages(f"a share whose last partial decryption is a point {description}", "ok:decryption_share_malformed", lambda library, changed=share_with_a_bad_point: library.check_a_decryption_share(parameters, encrypted_tally, changed))
  share_with_four_partial_decryptions = copy_of(shares[2])
  share_with_four_partial_decryptions["partial_decryptions"].append(copy_of(shares[2]["partial_decryptions"][0]))
  in_both_languages("a share with four partial decryptions in a 3-choice election", "ok:decryption_share_malformed", lambda library: library.check_a_decryption_share(parameters, encrypted_tally, share_with_four_partial_decryptions))
  share_with_a_challenge_equal_to_the_group_order = copy_of(shares[2])
  share_with_a_challenge_equal_to_the_group_order["partial_decryptions"][0]["challenge"] = format(ballot_helpers.ORACLE_PRIME_SUBGROUP_ORDER_L, "064x")
  in_both_languages("a share whose challenge is the group order (not a canonical scalar)", "ok:decryption_share_malformed", lambda library: library.check_a_decryption_share(parameters, encrypted_tally, share_with_a_challenge_equal_to_the_group_order))
  for description, bad_index in (("true", True), ("1.5", 1.5), ("0", 0)):
    share_with_a_bad_index = copy_of(shares[2])
    share_with_a_bad_index["authority_index"] = bad_index
    in_both_languages(f"a share whose authority index is {description}", "ok:authority_unknown", lambda library, changed=share_with_a_bad_index: library.check_a_decryption_share(parameters, encrypted_tally, changed))
  share_with_an_extra_field = copy_of(shares[2])
  share_with_an_extra_field["note"] = 1
  in_both_languages("a share with an extra field", "ok:decryption_share_malformed", lambda library: library.check_a_decryption_share(parameters, encrypted_tally, share_with_an_extra_field))
  in_both_languages("a share that is a text", "ok:decryption_share_malformed", lambda library: library.check_a_decryption_share(parameters, encrypted_tally, "a share"))
  # the encrypted tally that an authority is given: no secret share may ever multiply a point outside the group (the maker refuses), and a tally of the wrong shape is refused by the check
  for description, bad_point_wire_text in POINTS_THAT_ARE_NOT_POINTS_OF_THE_GROUP:
    for component_name in ("c1", "c2"):
      tally_with_a_bad_point = copy_of(encrypted_tally)
      tally_with_a_bad_point[2][component_name] = bad_point_wire_text
      in_both_languages(f"an authority is given a tally whose last {component_name} is a point {description}", "refused:encrypted_tally_malformed",
                        lambda library, changed=tally_with_a_bad_point: library.make_the_decryption_share_of_one_authority(parameters, dealing.key_shares[0], changed))
      in_both_languages(f"a share is checked against a tally whose last {component_name} is a point {description}", "ok:encrypted_tally_malformed",
                        lambda library, changed=tally_with_a_bad_point: library.check_a_decryption_share(parameters, changed, shares[1]))
  in_both_languages("a share is checked against a tally that is a text", "ok:encrypted_tally_malformed", lambda library: library.check_a_decryption_share(parameters, "a tally", shares[1]))
  in_both_languages("a share is checked against a tally of four components", "ok:encrypted_tally_malformed", lambda library: library.check_a_decryption_share(parameters, encrypted_tally + encrypted_tally[:1], shares[1]))
  tally_with_an_extra_field = copy_of(encrypted_tally)
  tally_with_an_extra_field[0]["c3"] = NEUTRAL_POINT_WIRE_TEXT
  in_both_languages("a share is checked against a tally whose component has an extra field", "ok:encrypted_tally_malformed", lambda library: library.check_a_decryption_share(parameters, tally_with_an_extra_field, shares[1]))
  # the neutral element IS allowed in a tally (an election of no ballots adds up to nothing): an authority makes its share of it, the share is accepted for that tally and for no other, and the counts are 0
  neutral_tally = [{"c1": NEUTRAL_POINT_WIRE_TEXT, "c2": NEUTRAL_POINT_WIRE_TEXT} for _ in CHOICE_NAMES]
  shares_of_the_neutral_tally = [libraries["python"].make_the_decryption_share_of_one_authority(parameters, dealing.key_shares[index], neutral_tally) for index in range(THRESHOLD_OF_THE_AUTHORITIES)]
  in_both_languages("the share of the neutral tally is accepted for the neutral tally", "ok:None", lambda library: library.check_a_decryption_share(parameters, neutral_tally, shares_of_the_neutral_tally[0]))
  in_both_languages("the share of the neutral tally is refused for the tally of the election", "ok:decryption_share_proof_invalid", lambda library: library.check_a_decryption_share(parameters, encrypted_tally, shares_of_the_neutral_tally[0]))
  in_both_languages("the share of the election's tally is refused for the neutral tally", "ok:decryption_share_proof_invalid", lambda library: library.check_a_decryption_share(parameters, neutral_tally, shares[1]))
  in_both_languages("an authority makes its own share of the neutral tally and the same language accepts it", "ok:None", lambda library: library.check_a_decryption_share(
    parameters, neutral_tally, library.make_the_decryption_share_of_one_authority(parameters, dealing.key_shares[1], neutral_tally)))
  in_both_languages("the counts of the neutral tally are 0, 0, 0", "ok:[0, 0, 0]", lambda library: library.combine_the_decryption_shares_into_the_counts(parameters, neutral_tally, shares_of_the_neutral_tally, 0))
  # a count above the largest possible count (the number of ballots) is refused, and the count that equals it is found (the last row below finds a count of 1 among 1 ballot)
  tally_of_the_first_ballot = libraries["python"].compute_the_encrypted_tally(parameters, [board[0]["ballot"]])
  shares_of_the_first_ballot = [libraries["python"].make_the_decryption_share_of_one_authority(parameters, dealing.key_shares[index], tally_of_the_first_ballot) for index in range(THRESHOLD_OF_THE_AUTHORITIES)]
  in_both_languages("a tally of one ballot with the largest possible count 0", "refused:count_out_of_range", lambda library: library.combine_the_decryption_shares_into_the_counts(parameters, tally_of_the_first_ballot, shares_of_the_first_ballot, 0))
  in_both_languages("a tally of one ballot with the largest possible count 1", f"ok:{counts_of_the_votes([election['votes'][0]])}",
                    lambda library: library.combine_the_decryption_shares_into_the_counts(parameters, tally_of_the_first_ballot, shares_of_the_first_ballot, 1))

  # the audit of the published result and the board
  def audit(library: Any, changed_board: Any = None, changed_result: Any = None, with_presentations: bool = False, changed_parameters: Any = None) -> str:
    verdict = library.audit_the_published_result(parameters if changed_parameters is None else changed_parameters, board if changed_board is None else changed_board,
                                                 result if changed_result is None else changed_result,
                                                 agents_world if with_presentations else None, VERIFIER_ORIGIN if with_presentations else None, NOW if with_presentations else None)
    return verdict.reason_code if not verdict.is_correct else "correct"

  in_both_languages("the honest board and result (control)", "ok:correct", lambda library: audit(library))
  swapped_counts = copy_of(result)
  swapped_counts["counts"] = [result["counts"][1], result["counts"][0], result["counts"][2]]
  in_both_languages("counts that were swapped (the total is the same)", "ok:count_does_not_match_the_decryption", lambda library: audit(library, changed_result=swapped_counts))
  # The published counts are exactly as many as the choices (found by the mutation meta-test of 2026-12-17: `r11_javascript_the_audit_does_not_compare_the_number_of_counts` SURVIVED the gate without these
  # two rows: no row gave the audit a list of counts of another length than the list of the choices)
  counts_with_one_too_few = copy_of(result)
  counts_with_one_too_few["counts"] = result["counts"][:-1]
  in_both_languages("counts with one count too few (the true counts without the last)", "ok:count_does_not_match_the_decryption", lambda library: audit(library, changed_result=counts_with_one_too_few))
  counts_with_one_too_many = copy_of(result)
  counts_with_one_too_many["counts"] = result["counts"] + [0]
  in_both_languages("counts with one count too many (the true counts and a zero)", "ok:count_does_not_match_the_decryption", lambda library: audit(library, changed_result=counts_with_one_too_many))
  wrong_number = copy_of(result)
  wrong_number["number_of_ballots"] = number_of_ballots_on_the_board - 1
  in_both_languages("a published number of ballots that is not the board's", "ok:number_of_ballots_wrong", lambda library: audit(library, changed_result=wrong_number))
  wrong_tally = copy_of(result)
  wrong_tally["encrypted_tally"] = encrypted_tally_without_the_last_ballot
  in_both_languages("an encrypted tally that is not the sum of the board's ballots", "ok:encrypted_tally_does_not_match_the_ballots", lambda library: audit(library, changed_result=wrong_tally))
  # The published tally has exactly one component for each choice (found by the mutation meta-test of the JavaScript library, which compared the components of the published tally without comparing how many
  # there are: a published tally with a component too few was accepted as the sum of the ballots)
  tally_with_a_component_too_few = copy_of(result)
  tally_with_a_component_too_few["encrypted_tally"] = result["encrypted_tally"][:-1]
  in_both_languages("an encrypted tally with a component too few", "ok:encrypted_tally_does_not_match_the_ballots", lambda library: audit(library, changed_result=tally_with_a_component_too_few))
  tally_with_a_component_too_many = copy_of(result)
  tally_with_a_component_too_many["encrypted_tally"] = result["encrypted_tally"] + [result["encrypted_tally"][0]]
  in_both_languages("an encrypted tally with a component too many", "ok:encrypted_tally_does_not_match_the_ballots", lambda library: audit(library, changed_result=tally_with_a_component_too_many))
  # a component that carries a field besides c1 and c2 (found by the mutation meta-test of 2026-12-17: `r11_javascript_the_comparison_of_the_tallies_ignores_extra_fields` survived)
  tally_with_an_extra_field_in_a_component = copy_of(result)
  tally_with_an_extra_field_in_a_component["encrypted_tally"][0]["a field that a tally component does not have"] = "x"
  in_both_languages("an encrypted tally with a component that has a field besides c1 and c2", "ok:encrypted_tally_does_not_match_the_ballots", lambda library: audit(library, changed_result=tally_with_an_extra_field_in_a_component))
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
  # the small election has only two ballots, so the last one is also the second: an audit that checked the first ballot only, or the ballots but the last, was not seen without this row
  board_with_an_altered_last_ballot = copy_of(board)
  proof_of_the_last_component_of_the_last_ballot = board_with_an_altered_last_ballot[-1]["ballot"]["zero_or_one_proofs"][-1]
  proof_of_the_last_component_of_the_last_ballot["response_of_the_branch_for_one"] = flip_the_last_hexadecimal_digit_of_a_text(proof_of_the_last_component_of_the_last_ballot["response_of_the_branch_for_one"])
  in_both_languages("a board whose last ballot was altered (the proof of its last component)", "ok:ballot_proof_invalid", lambda library: audit(library, changed_board=board_with_an_altered_last_ballot))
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
  # an election of no ballots: the board is empty, the tally is the neutral element in every component, the counts are 0, and the audit is correct (an empty board is a board, not a missing one)
  empty_result_of_python = libraries["python"].publish_the_result(parameters, [], shares_of_the_neutral_tally)
  require_that(empty_result_of_python == libraries["javascript"].publish_the_result(parameters, [], shares_of_the_neutral_tally) and empty_result_of_python["counts"] == [0, 0, 0] and
               empty_result_of_python["number_of_ballots"] == 0 and empty_result_of_python["encrypted_tally"] == neutral_tally,
               "both languages publish the same result of an election of no ballots: 0 ballots, the neutral tally and the counts 0, 0, 0")
  in_both_languages("the audit of an election of no ballots", "ok:correct", lambda library: audit(library, changed_board=[], changed_result=empty_result_of_python))
  in_both_languages("the audit of an empty board against the result of the ballots of the election", "ok:number_of_ballots_wrong", lambda library: audit(library, changed_board=[], changed_result=result))
  # The audit checks the election parameters first, and the shape of every part of the published result (found by the mutation meta-test: no row gave the audit damaged parameters, decryption shares or counts that
  # are not a list, or a published number of ballots above the board's)
  parameters_with_two_keys_swapped = copy_of(parameters)
  parameters_with_two_keys_swapped["authority_public_share_keys"]["1"] = parameters["authority_public_share_keys"]["2"]
  parameters_with_two_keys_swapped["authority_public_share_keys"]["2"] = parameters["authority_public_share_keys"]["1"]
  in_both_languages("the audit of parameters whose public share keys of authorities 1 and 2 are swapped", "ok:election_parameters_inconsistent",
                    lambda library: audit(library, changed_parameters=parameters_with_two_keys_swapped))
  parameters_with_an_extra_field = copy_of(parameters)
  parameters_with_an_extra_field["note"] = "x"
  in_both_languages("the audit of parameters with an extra field", "ok:election_parameters_malformed", lambda library: audit(library, changed_parameters=parameters_with_an_extra_field))
  for description, bad_shares in (("nothing", None), ("a number", 5)):
    result_with_bad_shares = copy_of(result)
    result_with_bad_shares["decryption_shares"] = bad_shares
    in_both_languages(f"a published result whose decryption shares are {description}", "ok:decryption_share_malformed", lambda library, changed=result_with_bad_shares: audit(library, changed_result=changed))
  for description, bad_counts in (("nothing", None), ("a number", 5)):
    result_with_bad_counts = copy_of(result)
    result_with_bad_counts["counts"] = bad_counts
    in_both_languages(f"a published result whose counts are {description}", "ok:count_does_not_match_the_decryption", lambda library, changed=result_with_bad_counts: audit(library, changed_result=changed))
  result_with_too_many_ballots = copy_of(result)
  result_with_too_many_ballots["number_of_ballots"] = number_of_ballots_on_the_board + 1
  in_both_languages("a published number of ballots above the board's", "ok:number_of_ballots_wrong", lambda library: audit(library, changed_result=result_with_too_many_ballots))
  # The published result holds its own copy of the shares that it was given (found by the mutation meta-test: a result that held the caller's shares changed when the caller changed them afterwards, and no row
  # altered the shares after the call; in JavaScript the shares and the result are kept in the Node process, because a gate cannot alter a copy that travelled through the pipe)

  def publish_the_result_and_then_alter_the_shares_that_were_given(library: Any) -> str:
    shares_given_to_the_publication = [library.keep_a_value_so_that_it_can_be_altered_after_a_library_took_it(copy_of(shares[index])) for index in (2, 4, 5)]
    published_result = library.publish_the_result(parameters, board, shares_given_to_the_publication, keep_the_result_so_that_the_gate_can_read_it_after_altering_the_shares=True)
    text_of_the_result_before_the_alteration = library.read_a_kept_value_as_json_text(published_result)
    library.alter_a_property_of_a_kept_value(shares_given_to_the_publication[0], ["partial_decryptions", 0, "response"], "damaged-after-the-result-was-published")
    library.append_to_a_list_of_a_kept_value(shares_given_to_the_publication[1], ["partial_decryptions"], {"response": "a partial decryption that was added after the result was published"})
    return "the published result did not change" if library.read_a_kept_value_as_json_text(published_result) == text_of_the_result_before_the_alteration else "the published result changed"

  in_both_languages("a result that was published, after its caller altered the shares that it had given", "ok:the published result did not change", publish_the_result_and_then_alter_the_shares_that_were_given)
  evidence["check_3"] = {"cases_run_in_both_languages": len(agreed_outcomes), "outcomes": agreed_outcomes}
  print(f"      {len(agreed_outcomes)} cases, the same first reason in both languages")


# ------------------------------------------------------------------------------------------------------------------------------------ check 7

def run_check_7_what_this_composition_does_not_do_is_shown(evidence: Dict[str, Any]) -> None:
  print_check_banner(7, "what the composition does not do, shown: a receipt, the dealer, a dropped ballot, public participation, one person with two units")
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

  # (e) one person with TWO admitted units votes twice (positions 18 and 19 of the election of check 5 are labelled here as ONE person's two hardware units)
  nicknames_of_the_two_units = [board[18]["nickname"], board[19]["nickname"]]
  require_that(nicknames_of_the_two_units[0] != nicknames_of_the_two_units[1] and board[18]["ballot"] != board[19]["ballot"], "the two units of one person have different nicknames and both ballots were accepted: nothing tells that they are one person")
  limits_shown["one person with two admitted units"] = "two units, two nicknames, two accepted ballots (the authority admits one unit per person: no cryptography here can check that)"
  evidence["check_7"] = limits_shown
  print("      shown: a receipt, the dealer's reading of every ballot, a dropped ballot, public participation, one person with two units")


# ------------------------------------------------------------------------------------------------------------------------------------ check 8

def written_forms_of_a_scalar(value: int) -> List[str]:
  # The hexadecimal forms are scanned both zero-padded to 64 digits and unpadded, the way a JavaScript BigInt writes itself with `toString(16)`: a scalar below 2^252 has at most 63 digits, and the padded form is
  # then not part of an unpadded text. Found by the mutation meta-test of 2026-12-17: `r11_javascript_the_json_form_of_a_dealing_shows_the_tally_key` survived, because the JSON text of the mutated dealing
  # held the tally key unpadded and no scanned form matched it.
  return [str(value), format(value, "x"), format(value, "064x"), "0x" + format(value, "x"), "0x" + format(value, "064x")]


def a_text_holds_the_written_form(text: str, written_form: str) -> bool:
  """The boundary rule: a decimal form must not be part of a longer run of digits, a hexadecimal form not of a longer run of hexadecimal digits."""
  if re.fullmatch(r"[0-9]+", written_form):
    return re.search(r"(?<![0-9])" + re.escape(written_form) + r"(?![0-9])", text) is not None
  return re.search(r"(?<![0-9a-f])" + re.escape(written_form.removeprefix("0x")) + r"(?![0-9a-f])", text) is not None


def run_check_8_nothing_private_appears_in_any_text_and_every_ciphertext_is_fresh(evidence: Dict[str, Any]) -> None:
  print_check_banner(8, "nothing private in the texts of the boards, results, shares and presentations; every ciphertext is fresh")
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
  # Every value that a prover chose at random is fresh (found by the mutation meta-test: nothing looked at the nonce of a proof, at the simulated challenge and the simulated response of a zero-or-one proof, or
  # at the nonce of a Chaum-Pedersen proof; a constant simulated challenge shows which branch of every proof was simulated, so it shows every vote, and a repeated nonce of a decryption proof gives a key share
  # away). The scalars of every proof of both boards and of every decryption share, and the commitments that the verification equations recompute, are all different from each other.
  scalars_of_the_provers: List[int] = []
  commitments_of_the_provers: List[Tuple[int, int]] = []
  for election in elections:
    for entry in election["board"]:
      values_of_a_ballot = ballot_helpers.oracle_the_values_that_the_prover_of_a_ballot_chose_at_random(election["parameters"], entry["ballot"])
      scalars_of_the_provers.extend(values_of_a_ballot["scalars"])
      commitments_of_the_provers.extend(values_of_a_ballot["commitments"])
    for decryption_share in election["shares_by_authority_index"].values():
      values_of_a_share = ballot_helpers.oracle_the_values_that_an_authority_chose_at_random_in_a_decryption_share(election["parameters"], election["result"]["encrypted_tally"], decryption_share)
      scalars_of_the_provers.extend(values_of_a_share["scalars"])
      commitments_of_the_provers.extend(values_of_a_share["commitments"])
  require_that(len(scalars_of_the_provers) >= 400 and len(set(scalars_of_the_provers)) == len(scalars_of_the_provers),
               f"every scalar of every proof of the boards and of the decryption shares is different from every other ({len(scalars_of_the_provers)} scalars): the simulated challenges, the simulated responses and the nonces are fresh")
  require_that(len(commitments_of_the_provers) >= 400 and len(set(commitments_of_the_provers)) == len(commitments_of_the_provers),
               f"every commitment that the verification of a proof recomputes is different from every other ({len(commitments_of_the_provers)} commitments): the nonces are fresh")
  # What a log line or a developer's console shows of the result of a key ceremony (found by the mutation meta-test: no row looked at the representation of the object that holds the whole tally key and every
  # key share): the texts that each library makes of a dealing must not hold the tally key or a key share in any written form (Python: repr and str; JavaScript: JSON.stringify, util.inspect and String).
  native_dealing_of_python = libraries["python"].recipe.deal_the_tally_key_to_the_authorities(election_identifier="log-line-election", choice_names=CHOICE_NAMES, threshold=2, number_of_authorities=3)
  secrets_shown_in_no_log_line = [("the tally key of a python dealing", native_dealing_of_python.secret_tally_key_scalar_that_the_dealer_saw)]
  secrets_shown_in_no_log_line.extend((f"key share {share.index} of a python dealing", share.share_scalar) for share in native_dealing_of_python.key_shares_of_the_authorities)
  texts_of_the_log_lines = [repr(native_dealing_of_python), str(native_dealing_of_python)]
  session_of_javascript = libraries["javascript"].session
  reference_to_the_dealing_of_javascript = session_of_javascript.call("r11", "deal_the_tally_key_to_the_authorities", options={
    "election_identifier": "log-line-election", "choice_names": list(CHOICE_NAMES), "threshold": 2, "number_of_authorities": 3})
  secrets_shown_in_no_log_line.append(("the tally key of a javascript dealing", session_of_javascript.get(reference_to_the_dealing_of_javascript, "secret_tally_key_scalar_that_the_dealer_saw")))
  for reference_to_a_key_share in session_of_javascript.get(reference_to_the_dealing_of_javascript, "key_shares_of_the_authorities"):
    secrets_shown_in_no_log_line.append((f"key share {session_of_javascript.get(reference_to_a_key_share, 'index')} of a javascript dealing", session_of_javascript.get(reference_to_a_key_share, "share_scalar")))
  texts_of_the_log_lines.extend(session_of_javascript.show(reference_to_the_dealing_of_javascript).values())
  require_that(len(texts_of_the_log_lines) == 5 and all(isinstance(text, str) and text != "" for text in texts_of_the_log_lines), "the log lines of the two dealings were read (two texts of python, three of javascript)")
  for description, scalar in secrets_shown_in_no_log_line:
    for written_form in written_forms_of_a_scalar(scalar):
      for text in texts_of_the_log_lines:
        require_that(not a_text_holds_the_written_form(text, written_form), f"{description} appears in what a log line shows of a dealing", written_form[:6] + "...")
  evidence["check_8"] = {"written_forms_scanned": number_of_forms_scanned, "texts_scanned": len(texts), "random_scalars_of_the_provers_scanned_for_freshness": len(scalars_of_the_provers),
                         "log_line_texts_of_the_dealings_scanned": len(texts_of_the_log_lines),
                         "not_tested": "indistinguishability of ballots (only what is checkable is checked: the absence of the secrets and of the choices, and the freshness of every ciphertext)"}
  print(f"      {number_of_forms_scanned} written forms of secrets, key shares and keys scanned in {len(texts)} texts: none found; indistinguishability is NOT tested")


# ------------------------------------------------------------------------------------------------------------------------------------ check 4

def run_check_4_negative_controls(evidence: Dict[str, Any]) -> None:
  print_check_banner(4, "negative controls: honest refusals, damaged parameters, an unlisted secret, the covering challenge, and the oracle is not vacuous")
  libraries = get_the_libraries_and_worlds()
  election = get_the_small_election_for_the_refusal_rows(libraries)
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
  damaged_parameters: Dict[str, Any] = {}  # a dictionary of damaged parameters, a list or nothing: the check must refuse all of them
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
  # ---- every limit of the parameters one step beyond (refused here, accepted in the rows after the loop), every kind of point that is no point of the group, and every wrong shape (found by the mutation
  # meta-test: no row showed any of these limits, and no row gave a point that is on the curve but outside the prime-order subgroup)
  authority_keys = base["authority_public_share_keys"]
  names_of_32_choices = [f"choice {number}" for number in range(32)]
  more_damage_to_the_parameters: List[Tuple[str, Dict[str, Any]]] = [
    ("an identifier of 41 characters", {"election_identifier": "a" * 41}), ("an identifier that starts with a hyphen", {"election_identifier": "-a"}),
    ("an identifier with an underscore", {"election_identifier": "a_b"}), ("an identifier that is empty", {"election_identifier": ""}), ("an identifier that is a number", {"election_identifier": 5}),
    ("an identifier that ends with a newline", {"election_identifier": "ab\n"}), ("an identifier with a capital letter", {"election_identifier": "Ab"}), ("an identifier with a capital letter after the first character", {"election_identifier": "aB"}),
    ("an identifier with a letter that is not ASCII", {"election_identifier": "caf\u00e9"}),
    ("33 choices", {"choice_names": names_of_32_choices + ["choice 32"]}), ("a choice name of 81 characters", {"choice_names": ["a" * 81, "b"]}),
    ("a choice name of 81 characters that are not in the basic plane", {"choice_names": ["\U0001F600" * 81, "b"]}), ("a choice name that is empty", {"choice_names": ["", "b"]}),
    ("a choice name with a newline", {"choice_names": ["a\nb", "b"]}), ("a choice name with the character DEL", {"choice_names": ["a\x7fb", "b"]}),
    ("a choice name with a control character of the C1 block", {"choice_names": ["a\u0085b", "b"]}), ("a choice name that is a number", {"choice_names": [5, "b"]}),
    ("a choice name with a lone high surrogate (not well-formed Unicode)", {"choice_names": ["a\ud800b", "b"]}), ("a choice name with a lone low surrogate (not well-formed Unicode)", {"choice_names": ["a\udc00b", "b"]}),
    # (a text of seven different characters: its characters would be seven different one-character choice names, so only the test that the choice names are a list refuses it)
    ("choice names that are one text", {"choice_names": "Aurelia"}), ("choice names that are nothing", {"choice_names": None}),
    ("a threshold that is true", {"threshold": True}), ("a threshold of 2.5", {"threshold": 2.5}), ("a threshold of minus 1", {"threshold": -1}), ("a threshold of 0", {"threshold": 0}),
    ("a threshold above the number of authorities (4 of 3)", {"threshold": 4}),
    ("a threshold of 1 (the lowest public share key is not the tally key)", {"threshold": 1}),
    ("a gap in the authority indexes", {"authority_public_share_keys": {"1": authority_keys["1"], "3": authority_keys["3"], "4": authority_keys["2"]}}),
    ("an authority index written 01", {"authority_public_share_keys": {"01": authority_keys["1"], "2": authority_keys["2"], "3": authority_keys["3"]}}),
    ("an authority index written 1.0", {"authority_public_share_keys": {"1.0": authority_keys["1"], "2": authority_keys["2"], "3": authority_keys["3"]}}),
    ("an authority key that is nothing", {"authority_public_share_keys": {"1": None, "2": authority_keys["2"], "3": authority_keys["3"]}}),
    ("no authority keys", {"authority_public_share_keys": {}}), ("authority keys that are a list", {"authority_public_share_keys": [authority_keys["1"], authority_keys["2"], authority_keys["3"]]}),
    ("a tally key in capitals", {"tally_public_key": base["tally_public_key"].upper()}), ("a tally key of 127 digits", {"tally_public_key": base["tally_public_key"][:127]}),
    ("a tally key that is a number", {"tally_public_key": 5})]
  for description, bad_point_wire_text in POINTS_THAT_ARE_NOT_POINTS_OF_THE_GROUP:
    more_damage_to_the_parameters.append((f"a tally key that is a point {description}", {"tally_public_key": bad_point_wire_text}))
    more_damage_to_the_parameters.append((f"an authority key that is a point {description}", {"authority_public_share_keys": {**authority_keys, "2": bad_point_wire_text}}))
  more_damage_to_the_parameters.append(("an authority key that is the neutral element", {"authority_public_share_keys": {**authority_keys, "2": NEUTRAL_POINT_WIRE_TEXT}}))
  for description, changes in more_damage_to_the_parameters:
    damaged = copy_of(base)
    damaged.update(changes)
    damaged_parameters[description] = damaged
  parameters_without_a_threshold = copy_of(base)
  del parameters_without_a_threshold["threshold"]
  damaged_parameters["no threshold"] = parameters_without_a_threshold
  damaged_parameters["parameters that are a list"] = [copy_of(base)]
  damaged_parameters["parameters that are nothing"] = None
  expected_problem_by_description = {"public share keys of two authorities swapped": "election_parameters_inconsistent",
                                     "a threshold of 1 (the lowest public share key is not the tally key)": "election_parameters_inconsistent"}
  for description, damaged in damaged_parameters.items():
    expected_problem = expected_problem_by_description.get(description, "election_parameters_malformed")
    in_both_languages(f"parameters with {description}", f"ok:{expected_problem}", lambda library, damaged=damaged: library.check_the_election_parameters(damaged))
  in_both_languages("the undamaged parameters (control)", "ok:None", lambda library: library.check_the_election_parameters(base))
  # the same limits one step INSIDE (accepted): without these rows a limit that is too tight is not seen
  accepted_changes_to_the_parameters: List[Tuple[str, Dict[str, Any]]] = [
    ("an identifier of 40 characters", {"election_identifier": "a" * 40}), ("two choices", {"choice_names": ["x", "y"]}), ("32 choices", {"choice_names": names_of_32_choices}),
    ("a choice name of 80 characters", {"choice_names": ["a" * 80, "b"]}), ("a choice name of 80 characters that are not in the basic plane", {"choice_names": ["\U0001F600" * 80, "b"]}),
    ("a choice name with a no-break space (not a control character)", {"choice_names": ["a\u00a0b", "b"]}),
    ("a choice name with a line separator (not a control character)", {"choice_names": ["a\u2028b", "b"]}),
    ("a threshold equal to the number of authorities (3 of 3)", {"threshold": 3}),
    ("a fourth authority key (only the lowest keys are used to rebuild the tally key)", {"authority_public_share_keys": {**authority_keys, "4": authority_keys["1"]}})]
  for description, changes in accepted_changes_to_the_parameters:
    accepted_parameters = copy_of(base)
    accepted_parameters.update(changes)
    in_both_languages(f"parameters with {description}", "ok:None", lambda library, accepted_parameters=accepted_parameters: library.check_the_election_parameters(accepted_parameters))
  # the dealer's own limits
  for description, arguments, expected_outcome in (
      ("32 authorities with a threshold of 32", ("dealt-32-of-32", CHOICE_NAMES, 32, 32), "ok:None"), ("one authority with a threshold of 1", ("dealt-1-of-1", CHOICE_NAMES, 1, 1), "ok:None"),
      ("33 authorities", ("dealt-33", CHOICE_NAMES, 2, 33), "refused:election_parameters_malformed"), ("a threshold of 0", ("dealt-0", CHOICE_NAMES, 0, 3), "refused:election_parameters_malformed"),
      ("a threshold above the number of authorities", ("dealt-4-of-3", CHOICE_NAMES, 4, 3), "refused:election_parameters_malformed"),
      ("an identifier of 41 characters", ("a" * 41, CHOICE_NAMES, 2, 3), "refused:election_parameters_malformed"),
      ("one choice", ("dealt-one-choice", ["x"], 2, 3), "refused:election_parameters_malformed"), ("a threshold that is true", ("dealt-true", CHOICE_NAMES, True, 3), "refused:election_parameters_malformed"),
      ("a number of authorities that is a text", ("dealt-text", CHOICE_NAMES, 2, "3"), "refused:election_parameters_malformed")):
    in_both_languages(f"the dealer is asked for {description}", expected_outcome,
                      lambda library, arguments=arguments, expected_outcome=expected_outcome: (library.check_the_election_parameters(library.deal_the_tally_key(*arguments).election_parameters) if expected_outcome == "ok:None" else library.deal_the_tally_key(*arguments)))
  in_both_languages("a box over damaged parameters", "refused:election_parameters_malformed", lambda library: library.new_ballot_box(neutral_key, VERIFIER_ORIGIN, libraries["agents_world"]))
  in_both_languages("a box over parameters whose public share keys of two authorities are swapped", "refused:election_parameters_inconsistent",
                    lambda library: library.new_ballot_box(damaged_parameters["public share keys of two authorities swapped"], VERIFIER_ORIGIN, libraries["agents_world"]))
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
  # ---- the box and the audit pass their two limits on to the R3 verifier (found by the mutation meta-test: every row used the defaults, so a box or an audit that ignored the limits it was given was not seen).
  # The world of the voting rights has 100 entries and its signed root is 3600 seconds old at the clock of the gate.
  def one_casting_into_a_new_box_with_these_limits(library: Any, **limits: Any) -> str:
    handle = library.new_ballot_box(parameters, VERIFIER_ORIGIN, libraries["agents_world"], **limits)
    ballot_of_the_limit_rows, presentation_of_the_limit_rows, fresh_of_the_limit_rows = make_one_cast_ballot_and_presentation(
      library, libraries, library, handle, parameters, POSITION_OF_THE_VOTER_OF_THE_LIMIT_ROWS, 0)
    verdict_of_the_box = library.accept_a_ballot(handle, ballot_of_the_limit_rows, presentation_of_the_limit_rows, fresh_of_the_limit_rows, NOW)
    return "accepted" if verdict_of_the_box.is_accepted else str(verdict_of_the_box.reason_code)

  in_both_languages("a box that allows signed roots of 3599 seconds (the root is 3600 seconds old)", "ok:root_too_old", lambda library: one_casting_into_a_new_box_with_these_limits(library, maximum_root_age_in_seconds=3599))
  in_both_languages("a box that allows signed roots of 3600 seconds (the root is 3600 seconds old)", "ok:accepted", lambda library: one_casting_into_a_new_box_with_these_limits(library, maximum_root_age_in_seconds=3600))
  in_both_languages("a box that asks for lists of 101 entries (the list has 100)", "ok:list_too_small", lambda library: one_casting_into_a_new_box_with_these_limits(library, minimum_list_size=101))
  in_both_languages("a box that asks for lists of 100 entries (the list has 100)", "ok:accepted", lambda library: one_casting_into_a_new_box_with_these_limits(library, minimum_list_size=100))

  def audit_the_ballots_of_the_small_election_with_these_limits(library: Any, **limits: Any) -> str:
    verdict_of_the_audit = library.audit_the_published_result(election["parameters"], election["board"], election["result"], libraries["agents_world"], VERIFIER_ORIGIN, NOW, **limits)
    return "correct" if verdict_of_the_audit.is_correct else str(verdict_of_the_audit.reason_code)

  in_both_languages("an audit that allows signed roots of 3599 seconds (the root is 3600 seconds old)", "ok:root_too_old", lambda library: audit_the_ballots_of_the_small_election_with_these_limits(library, maximum_root_age_in_seconds=3599))
  in_both_languages("an audit that asks for lists of 101 entries (the list has 100)", "ok:list_too_small", lambda library: audit_the_ballots_of_the_small_election_with_these_limits(library, minimum_list_size=101))
  in_both_languages("an audit that allows signed roots of 3600 seconds (the root is 3600 seconds old)", "ok:correct", lambda library: audit_the_ballots_of_the_small_election_with_these_limits(library, maximum_root_age_in_seconds=3600))
  in_both_languages("an audit that asks for lists of 100 entries (the list has 100)", "ok:correct", lambda library: audit_the_ballots_of_the_small_election_with_these_limits(library, minimum_list_size=100))
  # ---- the shape of a ballot: every kind of point in every position, every kind of scalar, every field (found by the mutation meta-test: no row gave a point outside the group, a scalar that is not below
  # the group order, or a change in the first or last component of a proof)
  def check_a_damaged_ballot(case: str, expected_outcome: str, damage: Callable[[Dict[str, Any]], None]) -> None:
    damaged_ballot = copy_of(ballot)
    damage(damaged_ballot)
    in_both_languages(case, expected_outcome, lambda library: library.check_the_proofs_of_a_ballot(parameters, damaged_ballot, FRESH_CHALLENGE_OF_THE_ORACLE_CASE_WIRE_TEXT))

  for component_number in range(len(CHOICE_NAMES)):
    for point_name in ("c1", "c2"):
      for description, bad_point_wire_text in POINTS_THAT_ARE_NOT_POINTS_OF_THE_GROUP + [("that is the neutral element (a ciphertext may not be nothing)", NEUTRAL_POINT_WIRE_TEXT)]:
        check_a_damaged_ballot(f"a ballot whose component {component_number} has a {point_name} {description}", "ok:ballot_malformed",
                               lambda damaged_ballot, component_number=component_number, point_name=point_name, bad_point_wire_text=bad_point_wire_text:
                               damaged_ballot["ciphertexts"][component_number].__setitem__(point_name, bad_point_wire_text))
  # (the capitals are those of a VALID point and of a valid scalar: a check that ignored the case would accept them, and 128 or 64 hexadecimal digits almost surely hold a letter from a to f)
  require_that(any(letter in ballot["ciphertexts"][0]["c1"] for letter in "abcdef") and all(any(letter in proof[name] for letter in "abcdef") for proof in ballot["zero_or_one_proofs"][1:2] for name in proof),
               "the written forms that are put in capitals below hold at least one letter (so that capitals are a change)")
  check_a_damaged_ballot("a ballot with a point in capitals", "ok:ballot_malformed", lambda damaged_ballot: damaged_ballot["ciphertexts"][0].__setitem__("c1", damaged_ballot["ciphertexts"][0]["c1"].upper()))
  check_a_damaged_ballot("a ballot with a point of 127 digits", "ok:ballot_malformed", lambda damaged_ballot: damaged_ballot["ciphertexts"][0].__setitem__("c1", damaged_ballot["ciphertexts"][0]["c1"][:127]))
  # A written form followed by other characters is another text for the same point or scalar (found by the mutation meta-test of the JavaScript library: a pattern without its anchor at the end accepted
  # whatever came after the digits; a Python pattern anchored with a dollar sign accepts a line feed at the end)
  for description_of_the_suffix, suffix in (("two more hexadecimal digits", "00"), ("a line feed", "\n")):
    check_a_damaged_ballot(f"a ballot with a point followed by {description_of_the_suffix}", "ok:ballot_malformed",
                           lambda damaged_ballot, suffix=suffix: damaged_ballot["ciphertexts"][0].__setitem__("c1", damaged_ballot["ciphertexts"][0]["c1"] + suffix))
  check_a_damaged_ballot("a ballot with a point that is a number", "ok:ballot_malformed", lambda damaged_ballot: damaged_ballot["ciphertexts"][0].__setitem__("c1", 5))
  check_a_damaged_ballot("a ballot whose ciphertext has an extra field", "ok:ballot_malformed", lambda damaged_ballot: damaged_ballot["ciphertexts"][0].__setitem__("c3", NEUTRAL_POINT_WIRE_TEXT))
  check_a_damaged_ballot("a ballot whose ciphertext has no c2", "ok:ballot_malformed", lambda damaged_ballot: damaged_ballot["ciphertexts"][0].pop("c2"))
  check_a_damaged_ballot("a ballot whose ciphertext is a text", "ok:ballot_malformed", lambda damaged_ballot: damaged_ballot["ciphertexts"].__setitem__(0, "a ciphertext"))
  check_a_damaged_ballot("a ballot with two ciphertexts and three proofs", "ok:ballot_malformed", lambda damaged_ballot: damaged_ballot["ciphertexts"].pop())
  check_a_damaged_ballot("a ballot with three ciphertexts and two proofs", "ok:ballot_malformed", lambda damaged_ballot: damaged_ballot["zero_or_one_proofs"].pop())
  check_a_damaged_ballot("a ballot whose ciphertexts are nothing", "ok:ballot_malformed", lambda damaged_ballot: damaged_ballot.__setitem__("ciphertexts", None))
  check_a_damaged_ballot("a ballot whose ciphertexts are a number", "ok:ballot_malformed", lambda damaged_ballot: damaged_ballot.__setitem__("ciphertexts", 5))
  check_a_damaged_ballot("a ballot whose proofs are a text of three characters", "ok:ballot_malformed", lambda damaged_ballot: damaged_ballot.__setitem__("zero_or_one_proofs", "abc"))
  check_a_damaged_ballot("a ballot whose proofs are nothing", "ok:ballot_malformed", lambda damaged_ballot: damaged_ballot.__setitem__("zero_or_one_proofs", None))
  check_a_damaged_ballot("a ballot whose proofs are a number", "ok:ballot_malformed", lambda damaged_ballot: damaged_ballot.__setitem__("zero_or_one_proofs", 5))
  check_a_damaged_ballot("a ballot with an extra field", "ok:ballot_malformed", lambda damaged_ballot: damaged_ballot.__setitem__("note", "x"))
  check_a_damaged_ballot("a ballot whose proof lacks a field", "ok:ballot_malformed", lambda damaged_ballot: damaged_ballot["zero_or_one_proofs"][0].pop("response_of_the_branch_for_one"))
  check_a_damaged_ballot("a ballot whose sum proof has an extra field", "ok:ballot_malformed", lambda damaged_ballot: damaged_ballot["sum_proof"].__setitem__("note", "0"))
  check_a_damaged_ballot("a ballot whose election identifier is a number", "ok:ballot_for_another_election", lambda damaged_ballot: damaged_ballot.__setitem__("election_identifier", 5))
  check_a_damaged_ballot("a ballot whose first two proofs were swapped", "ok:ballot_proof_invalid",
                         lambda damaged_ballot: damaged_ballot["zero_or_one_proofs"].__setitem__(slice(0, 2), [damaged_ballot["zero_or_one_proofs"][1], damaged_ballot["zero_or_one_proofs"][0]]))
  for field_name in ("challenge_of_the_branch_for_zero", "challenge_of_the_branch_for_one", "response_of_the_branch_for_zero", "response_of_the_branch_for_one"):
    check_a_damaged_ballot(f"a ballot whose {field_name} is the group order (not a canonical scalar)", "ok:ballot_malformed",
                           lambda damaged_ballot, field_name=field_name: damaged_ballot["zero_or_one_proofs"][1].__setitem__(field_name, format(ballot_helpers.ORACLE_PRIME_SUBGROUP_ORDER_L, "064x")))
    check_a_damaged_ballot(f"a ballot whose {field_name} is written in capitals", "ok:ballot_malformed",
                           lambda damaged_ballot, field_name=field_name: damaged_ballot["zero_or_one_proofs"][1].__setitem__(field_name, damaged_ballot["zero_or_one_proofs"][1][field_name].upper()))
    for description_of_the_suffix, suffix in (("two more hexadecimal digits", "00"), ("a line feed", "\n")):
      check_a_damaged_ballot(f"a ballot whose {field_name} is followed by {description_of_the_suffix}", "ok:ballot_malformed",
                             lambda damaged_ballot, field_name=field_name, suffix=suffix: damaged_ballot["zero_or_one_proofs"][1].__setitem__(field_name, damaged_ballot["zero_or_one_proofs"][1][field_name] + suffix))
    for component_number in (0, 2):
      check_a_damaged_ballot(f"a ballot whose {field_name} of component {component_number} has one digit changed", "ok:ballot_proof_invalid",
                             lambda damaged_ballot, field_name=field_name, component_number=component_number: damaged_ballot["zero_or_one_proofs"][component_number].__setitem__(
                               field_name, flip_the_last_hexadecimal_digit_of_a_text(damaged_ballot["zero_or_one_proofs"][component_number][field_name])))
  check_a_damaged_ballot("a ballot whose sum challenge is the group order", "ok:ballot_malformed", lambda damaged_ballot: damaged_ballot["sum_proof"].__setitem__("challenge", format(ballot_helpers.ORACLE_PRIME_SUBGROUP_ORDER_L, "064x")))
  for field_name in ("challenge", "response"):
    check_a_damaged_ballot(f"a ballot whose sum {field_name} has one digit changed", "ok:ballot_proof_invalid",
                           lambda damaged_ballot, field_name=field_name: damaged_ballot["sum_proof"].__setitem__(field_name, flip_the_last_hexadecimal_digit_of_a_text(damaged_ballot["sum_proof"][field_name])))
  evidence["check_4"] = {"cases_run_in_both_languages": len(agreed), "outcomes": agreed, "digit_changes_of_the_covered_ballot_tried": number_of_digits_tried}
  print(f"      {len(agreed)} cases, the same outcome in both languages; {number_of_digits_tried} digit changes move the covering challenge")


# The check functions stand in this file in the order in which they were written; the number in the name of each is its place in the order of the run, which is the order of this list (see the docstring of the file for why).
CHECKS: List[Tuple[str, Callable[[Dict[str, Any]], None]]] = [
  ("the_oracle_and_the_two_libraries_agree_on_one_ballot", lambda evidence: run_check_1_the_oracle_and_the_two_libraries_agree_on_one_ballot(evidence)),
  ("refusals_at_the_box_are_the_same_in_both_languages", lambda evidence: run_check_2_refusals_at_the_box_are_the_same_in_both_languages(evidence)),
  ("refusals_in_the_tally_and_the_audit_are_the_same_in_both_languages", lambda evidence: run_check_3_refusals_in_the_tally_and_the_audit_are_the_same_in_both_languages(evidence)),
  ("negative_controls", lambda evidence: run_check_4_negative_controls(evidence)),
  ("an_honest_election_of_twenty_voters_with_the_box_in_python", lambda evidence: run_check_5_an_honest_election_of_twenty_voters_with_the_box_in_python(evidence)),
  ("an_election_with_the_box_and_the_dealer_in_javascript", lambda evidence: run_check_6_an_election_with_the_box_and_the_dealer_in_javascript(evidence)),
  ("what_this_composition_does_not_do_is_shown", lambda evidence: run_check_7_what_this_composition_does_not_do_is_shown(evidence)),
  ("nothing_private_appears_in_any_text_and_every_ciphertext_is_fresh", lambda evidence: run_check_8_nothing_private_appears_in_any_text_and_every_ciphertext_is_fresh(evidence))]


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
