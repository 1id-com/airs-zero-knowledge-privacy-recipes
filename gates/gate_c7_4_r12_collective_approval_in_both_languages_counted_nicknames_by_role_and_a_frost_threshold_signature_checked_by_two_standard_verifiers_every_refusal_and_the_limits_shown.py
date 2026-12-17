"""Phase 7 gate C7.4 R12 COLLECTIVE APPROVAL (own code, in BOTH languages): form 1 counts the REAL R3 presentations (a Groth16 proof of this repository, a nickname scoped to the digest of the exact action
text) of approvers from the lists of their roles (a rule such as 2 of `finance` and 1 of `security`), each nickname once; form 2 is a FROST(Ed25519, SHA-512) threshold signature of RFC 9591, made from t of
n shares of a trusted dealer, that the standard Ed25519 verification of the `cryptography` package and of Node accepts, and that an agent uses together with a REAL R1 presentation.

RUN PRECONDITIONS: project virtualenv python with `cryptography`; `npm ci` done and the R1 and R3 parameters built (`make parameters`); Node 20. No network. About 25 real presentations (2 to 4 s each to make,
1 to 2 s each to check) and a few hundred threshold signatures: about 90 seconds (measured 91 s on 2026-12-17, 72 CPUs shared; tagged slow).

What this file writes itself (never taken from the library it tests, tools/phase7_collective_approval_gate_helpers.py): the action digest, the campaign of an action, the challenges that cover an approval and
the use of an approval, the scope text, and the message that the approvers sign, all from their documented definitions; every expected reason code and every expected count (typed here); the two standard
Ed25519 verifiers (the `cryptography` package and, in a process of its own, the `crypto.verify` of Node); the vector of RFC 9591 Appendix E.1 (tools/extract_the_test_vectors_of_rfc_9591_and_rfc_9474_into_json_files.py
read it out of the RFC text) as the oracle of the FROST arithmetic.

Checks (all GATED; the JavaScript library is driven through one Node session, so both languages run the same scenario with the same inputs):
  1. THE ORACLES AND THE LIBRARIES AGREE: the action digest, the campaign, the covering challenges and the approvers' message of both libraries equal the gate's own for several texts (also non-ASCII and
     the longest action, in OCTETS, not in characters: 8192 octets of two-octet and of four-octet characters are accepted and one character more is refused; the edges of the expiry, 0 and 2^53 - 1;
     an origin written with capitals and the default port gives the canonical message); neither R12 file imports a third-party library (own code, and the two standard Ed25519 verifiers of the
     language); THE VECTOR OF RFC 9591 APPENDIX E.1 is reproduced by BOTH
     libraries: group public key, the three shares, the nonces, their commitments, the binding factors, the signature shares, the signature; the signature verifies under the `cryptography` package, under
     Node and under both libraries' cofactored equation, and no longer when one octet of the message changes.
  2. FORM 1, THE RULE 2 OF `finance` AND 1 OF `security` WITH REAL PRESENTATIONS, a collector in each language, approvals made by both languages: the honest approvals are counted (the counts and the rule
     follow), and every refusal on the way has its own reason code and changes no count: a fresh challenge the collector never issued, a role outside the rule, the SAME approver twice (same nickname), a
     security approver who claims the finance role with the security list, the same approver's approval made for the security role and submitted as finance, an approval made for ANOTHER action, a spent
     fresh challenge used again, a person who is on both lists and has approved as finance and now approves as security (the same nickname), a proof made under an old challenge and presented under a new one
     (and accepted under the challenge it was made for). Both collectors give the same verdicts and the presentations show the oracle's scope and challenge, and the count that each verdict states
     for the role is the oracle's.
  3. FORM 1, WHAT IT DOES NOT DO (shown): one party that holds TWO entries of the finance list (two hardware units) approves twice under two different nicknames and meets a rule of 2 alone.
  4. FORM 2, THE HONEST THRESHOLD SIGNATURES: dealers in both languages deal 2 of 3, 3 of 5 and 4 of 7; EVERY subset of t signers (3 + 10 + 35 subsets, signers alternately in Python and in JavaScript, the
     shares and the group key crossing the language border) makes a signature; each verifies under the `cryptography` package, under Node and under both libraries' cofactored equation; two signatures of
     the same subset on the same message differ (random nonces) and both verify; the last subset of each group also signs in DESCENDING order of its signers (the coordinator sorts).
  5. FORM 2, REFUSALS IN BOTH LANGUAGES: fewer than t signers; a coordinator that lowers the threshold (the aggregate does not verify); a corrupt signature share (the aggregate is refused AND the share
     check names the culprit; two culprits are both named); a signature over another message; an own commitment missing or changed; nonces used twice; an unsorted or repeating commitment list; the shares of
     two different dealers mixed (the culprit named); shares that do not match the participants. THE VALIDATION OF THE CORE, case by case (found by the mutation meta-test: twelve of the twenty reason
     codes had no test): every refusal of the dealer (threshold, maximum, secret, coefficients; a boolean or a fraction raises a TypeError) and the edges that it accepts (the shares and keys of the
     polynomial computed here with the arithmetic of an independent oracle); the identifier, randomness and share of round one (edges accepted); an empty list; identifiers outside 1 to 2^32 - 1;
     fourteen encodings of a group element that FROST must refuse (wrong length, no such point, the identity, a point of order 2, 4 and 8, a point with a component of order 8, non-canonical
     forms) as a hiding commitment, a binding commitment, the group key and the key of a participant; a share check for a stranger; shares that are not canonical (the honest share plus the group
     order); a signature whose response is increased by the group order (refused by the equation AND by both standard verifiers); the lengths of the equation's inputs; and a signature whose R has a
     component of order 8, that the cofactored equation of RFC 9591 accepts and both standard verifiers refuse.
  6. FORM 2, THE USE OF AN APPROVAL WITH A REAL R1 PRESENTATION, both languages: the agent's nickname, computed on its own, is the one that its presentation shows; the approvers' signature names the action, the
     service, the expiry and that nickname; made in either language and verified in both, it is accepted; refused, each with its own reason: an expired approval, another action, another service, another
     group's key, a changed or short signature, the nickname of another agent in the message, ANOTHER AGENT using the approval (valid proof, other nickname), a proof under an old challenge, and the same
     presentation again; and a service origin, a nickname, an expiry (a boolean, a negative number, 2^53, a fraction, a text), a signature and a group key that are malformed in themselves. The approval is
     accepted in the very second of its expiry. A service that scopes its nicknames by ANOTHER period (the approvers sign that nickname; the presentation is made in either language) accepts it, and a
     service that uses the default period refuses it with `scope_mismatch`.
  7. FORM 2, WHAT IT DOES NOT DO (shown): the dealer holds every share and signs alone; an approval is not used up (the same signature is accepted again under a new challenge, until it expires).
  8. NOTHING PRIVATE IN THE TEXT AND NEGATIVE CONTROLS: every presentation, every share representation and every collector text is scanned for the approvers' secrets, the agents' secrets and the FROST shares
     (decimal and hexadecimal forms); none is found, among them the secret NONCES and the share of a round (what `repr`, `str`, JSON.stringify, util.inspect and String show of the handles of both
     languages); damaged rules, roles and actions are refused with the same reason by both libraries (also a role with a non-ASCII letter, an Arabic-Indic digit, an underscore, a space or a newline, a
     rule that asks for true, 2.5 or -1, an action of 4097 two-octet characters) and the edges are accepted (1000 approvals, a role of 40 octets or of one digit or hyphen, an action of 8192 octets);
     the oracles are not vacuous (one letter of an action changes every digest and challenge) and the two standard verifiers refuse a signature with one bit changed.

The checks are listed in CHECKS, which is how the mutation meta-test (tools/mutation_checks_of_the_phase_7_gates.py) runs them against private copies of the libraries with one planted defect each.

Artifact: evidence/phase_c7_4_r12_collective_approval.json
Approximate runtime: about 2 minutes (125.0 s on the shared machine on 2026-12-17, see `total_seconds` in the evidence file).
"""
from __future__ import annotations

import ast
import itertools
import json
import re
import secrets
import signal
import sys
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "python"))
sys.path.insert(0, str(PROJECT_ROOT / "tools"))
import dev_toolchain as toolchain  # noqa: E402
import phase7_collective_approval_gate_helpers as approval_helpers  # noqa: E402
import phase7_gate_helpers as phase7_helpers  # noqa: E402
from phase2_test_world_builder import load_or_build_test_world  # noqa: E402
from phase7_node_session import NodeSessionDrivingTheJavascriptRecipes  # noqa: E402

NUMBER_OF_CHECKS = 8
NOW = phase7_helpers.PHASE_7_WORLD_CLOCK_UNIX_SECONDS
VERIFIER_ORIGIN = "https://approvals.example"
SERVICE_ORIGIN = "https://service.example"
OTHER_SERVICE_ORIGIN = "https://other-service.example"
ACTION_TEXT = "transfer 250000 EUR from account 4711 to account 0815 on 2026-12-16"
OTHER_ACTION_TEXT = "transfer 250000 EUR from account 4711 to account 0816 on 2026-12-16"  # one digit different
THE_RULE_OF_THE_APPROVERS = {"finance": 2, "security": 1}
# TEST DATA: positions of the people in the worlds of the approvers. The last ten people of the finance list (positions 90 to 99) are the first ten of the security list (positions 0 to 9).
POSITION_ON_THE_FINANCE_LIST_OF_THE_FIRST_HONEST_APPROVER = 0
POSITION_ON_THE_FINANCE_LIST_OF_THE_APPROVER_WHO_IS_ON_BOTH_LISTS = 95
POSITION_ON_THE_SECURITY_LIST_OF_THE_APPROVER_WHO_IS_ON_BOTH_LISTS = 5
POSITION_ON_THE_SECURITY_LIST_OF_THE_HONEST_SECURITY_APPROVER = 20
POSITION_ON_THE_SECURITY_LIST_OF_THE_SECURITY_ONLY_APPROVER_WHO_CLAIMS_FINANCE = 21
POSITIONS_ON_THE_FINANCE_LIST_OF_THE_TWO_UNITS_OF_ONE_PARTY = (30, 31)
POSITION_IN_THE_AGENTS_LIST_OF_THE_AGENT = 0
POSITION_IN_THE_AGENTS_LIST_OF_THE_OTHER_AGENT = 1
# A canonical nonzero challenge text (its top octet 0x12 keeps the value below the field's modulus) that no collector of this gate ever issued
NEVER_ISSUED_FRESH_CHALLENGE_WIRE_TEXT = "0x" + "12" * 31 + "15"
VECTOR_FILE_OF_RFC_9591_APPENDIX_E1 = PROJECT_ROOT / "vectors" / "rfc_9591_appendix_e1_frost_ed25519_sha512.json"
NICKNAME_USED_FOR_THE_MESSAGES_OF_THE_FROST_RUNS = "0x" + "12" * 31 + "ab"
GROUP_ORDER_OF_ED25519_AS_WRITTEN_IN_RFC_8032 = 2 ** 252 + 27742317777372353535851937790883648493  # the order l of the base point (the gate's own copy; a corrupt share is made by adding to a share modulo l)
GROUPS_OF_THE_HONEST_FROST_RUNS = (("python", 2, 3), ("javascript", 3, 5), ("python", 4, 7))  # (language of the dealer, t, n)

# What form 1 must do, step by step (typed here; the same for the collector of either language): (step, reason code of the refusal or None when counted, counts after the step, rule met after the step)
EXPECTED_STEPS_OF_FORM_ONE: List[Tuple[str, Optional[str], Dict[str, int], bool]] = [
  ("a_fresh_challenge_that_the_collector_never_issued", "fresh_challenge_unknown", {"finance": 0, "security": 0}, False),
  ("a_role_that_is_not_in_the_rule", "role_unknown", {"finance": 0, "security": 0}, False),
  ("the_first_finance_approver_honestly", None, {"finance": 1, "security": 0}, False),
  ("the_same_approver_again_with_a_new_fresh_challenge", "participation_already_recorded", {"finance": 1, "security": 0}, False),
  ("a_security_approver_claims_the_finance_role_with_the_security_list", "root_not_trusted", {"finance": 1, "security": 0}, False),
  ("a_security_approvers_approval_for_security_submitted_as_finance", "challenge_mismatch", {"finance": 1, "security": 0}, False),
  ("an_approval_made_for_another_action", "scope_mismatch", {"finance": 1, "security": 0}, False),
  ("the_spent_fresh_challenge_used_again", "fresh_challenge_unknown", {"finance": 1, "security": 0}, False),
  ("a_person_on_both_lists_approves_as_finance", None, {"finance": 2, "security": 0}, False),
  ("the_same_person_approves_as_security", "participation_already_recorded", {"finance": 2, "security": 0}, False),
  ("a_proof_made_under_an_old_challenge_presented_under_a_new_one", "challenge_mismatch", {"finance": 2, "security": 0}, False),
  ("the_same_proof_presented_under_the_challenge_it_was_made_for", None, {"finance": 2, "security": 1}, True),
]

_STATE: Dict[str, Any] = {}


def require_that(condition: Any, description_of_what_must_hold: str, details: str = "") -> None:
  if not condition:
    raise AssertionError(f"{description_of_what_must_hold}" + (f": {details}" if details else ""))


def print_check_banner(check_index: int, description: str) -> None:
  print(f"[{check_index}/{NUMBER_OF_CHECKS}] {description} ...")


# ------------------------------------------------------------------------------------------------------------------------------------ the libraries and the worlds of this gate

def get_the_libraries_and_worlds() -> Dict[str, Any]:
  if "session" not in _STATE:
    began = time.time()
    # 240 seconds for one request (the session's default is 1200): the slowest honest request of this gate takes seconds, and a call that does not return (a mutant of the dealer that does not refuse
    # "2^32 participants" goes on to make four billion shares) must end the run with a failure well before the 630 seconds after which the mutation tool calls a run hung
    session = NodeSessionDrivingTheJavascriptRecipes(approval_helpers.MODULE_PATHS_OF_THE_JAVASCRIPT_SESSION_OF_R12, timeout_seconds_for_one_request=240.0)
    _STATE["session"] = session
    _STATE["python"] = approval_helpers.CollectiveApprovalInPython()
    _STATE["javascript"] = approval_helpers.CollectiveApprovalInJavascript(session)
    _STATE["frost_python"] = approval_helpers.FrostCoreInPython()
    _STATE["frost_javascript"] = approval_helpers.FrostCoreInJavascript(session)
    _STATE["finance_world"], _STATE["security_world"] = phase7_helpers.make_the_world_of_the_approvers_with_two_roles()
    _STATE["agents_world"] = load_or_build_test_world("phase7_agents", 100, "phase7-agents-list", 1, NOW - 3600)
    _STATE["texts_to_scan"] = []
    _STATE["secrets_to_scan_for"] = {}
    print(f"      (the Node session and the worlds of the approvers and of the agents were ready in {time.time() - began:.1f} s)")
  return _STATE


def close_the_node_session() -> None:
  if "session" in _STATE:
    _STATE["session"].close()


def the_other_language(libraries: Dict[str, Any], library: Any) -> Any:
  return libraries["javascript"] if library is libraries["python"] else libraries["python"]


def the_frost_core_of_the_same_language(libraries: Dict[str, Any], library: Any) -> Any:
  return libraries["frost_python"] if library is libraries["python"] else libraries["frost_javascript"]


def remember_a_text_for_the_secret_scan(libraries: Dict[str, Any], text_or_value: Any) -> None:
  libraries["texts_to_scan"].append(text_or_value if isinstance(text_or_value, str) else json.dumps(text_or_value, sort_keys=True, default=str))


def remember_a_secret_for_the_secret_scan(libraries: Dict[str, Any], what_it_is: str, secret_scalar: int) -> None:
  libraries["secrets_to_scan_for"][what_it_is] = secret_scalar


def make_a_random_fresh_challenge_wire_text_for_a_service() -> str:
  """A fresh challenge of a service: 31 random octets, read big-endian, written as 0x and 64 hexadecimal digits (the top octet is zero, so the value is below the field's modulus)."""
  return "0x" + format(int.from_bytes(secrets.token_bytes(31), "big"), "064x")


def decode_a_little_endian_hexadecimal_scalar(hexadecimal_text: str) -> int:
  return int.from_bytes(bytes.fromhex(hexadecimal_text), "little")


# ------------------------------------------------------------------------------------------------------------------------------------ check 1: the oracles, the imports and the vector of RFC 9591

TEXTS_FOR_THE_ORACLE_COMPARISONS = [
  ACTION_TEXT, "x", "pay \u00fc\u00e4\u00f6 \u20ac 100 to \u65e5\u672c\u8a9e at \U0001F600", "a" * 8192, OTHER_ACTION_TEXT]
ROLE_OF_EXACTLY_FORTY_OCTETS = "a" * 20 + "-" + "9" * 19  # the longest role name that the rule allows (letters, digits and hyphens; the first run of this gate had typed a 42-octet name, which the library rightly refused)
ROLES_FOR_THE_ORACLE_COMPARISONS = ["finance", "security", "a", ROLE_OF_EXACTLY_FORTY_OCTETS]
# (found by the mutation meta-test: the checks of the message maker that its callers repeat were never tried on their own) description, the arguments (action, nickname, origin, expiry), the reason code
MALFORMED_INPUTS_OF_THE_MESSAGE_THAT_THE_APPROVERS_SIGN = [
  ("a service origin that is a number", (ACTION_TEXT, NICKNAME_USED_FOR_THE_MESSAGES_OF_THE_FROST_RUNS, 5, NOW + 3600), "approval_message_malformed"),
  ("no service origin", (ACTION_TEXT, NICKNAME_USED_FOR_THE_MESSAGES_OF_THE_FROST_RUNS, None, NOW + 3600), "approval_message_malformed"),
  ("a service origin without a scheme", (ACTION_TEXT, NICKNAME_USED_FOR_THE_MESSAGES_OF_THE_FROST_RUNS, "service.example", NOW + 3600), "approval_message_malformed"),
  ("a nickname that is a number", (ACTION_TEXT, 5, SERVICE_ORIGIN, NOW + 3600), "approval_message_malformed"),
  ("no nickname", (ACTION_TEXT, None, SERVICE_ORIGIN, NOW + 3600), "approval_message_malformed"),
  ("an empty nickname", (ACTION_TEXT, "", SERVICE_ORIGIN, NOW + 3600), "approval_message_malformed"),
  ("a nickname of 80 digits", (ACTION_TEXT, "1" * 80, SERVICE_ORIGIN, NOW + 3600), "approval_message_malformed"),
  ("a nickname that is not a field element wire text", (ACTION_TEXT, "0x12", SERVICE_ORIGIN, NOW + 3600), "approval_message_malformed"),
  ("an expiry of -1", (ACTION_TEXT, NICKNAME_USED_FOR_THE_MESSAGES_OF_THE_FROST_RUNS, SERVICE_ORIGIN, -1), "approval_message_malformed"),
  ("an expiry of 2^53", (ACTION_TEXT, NICKNAME_USED_FOR_THE_MESSAGES_OF_THE_FROST_RUNS, SERVICE_ORIGIN, 2 ** 53), "approval_message_malformed"),
  ("an expiry that is the boolean true", (ACTION_TEXT, NICKNAME_USED_FOR_THE_MESSAGES_OF_THE_FROST_RUNS, SERVICE_ORIGIN, True), "approval_message_malformed"),
  ("an expiry that is a fraction", (ACTION_TEXT, NICKNAME_USED_FOR_THE_MESSAGES_OF_THE_FROST_RUNS, SERVICE_ORIGIN, 1.5), "approval_message_malformed"),
  ("an expiry that is a text", (ACTION_TEXT, NICKNAME_USED_FOR_THE_MESSAGES_OF_THE_FROST_RUNS, SERVICE_ORIGIN, "5"), "approval_message_malformed"),
  ("an action that is a number", (12345, NICKNAME_USED_FOR_THE_MESSAGES_OF_THE_FROST_RUNS, SERVICE_ORIGIN, NOW + 3600), "action_malformed"),
  ("an empty action", ("", NICKNAME_USED_FOR_THE_MESSAGES_OF_THE_FROST_RUNS, SERVICE_ORIGIN, NOW + 3600), "action_malformed")]


def run_check_1_the_oracles_the_imports_and_the_vector_of_rfc_9591(libraries: Dict[str, Any], evidence: Dict[str, Any]) -> None:
  print_check_banner(1, "the oracles and both libraries agree, no third-party library is imported, and the vector of RFC 9591 Appendix E.1 is reproduced by both libraries")
  require_that(len(ROLE_OF_EXACTLY_FORTY_OCTETS) == 40 and len("a" * 8192) == 8192, "the longest role and the longest action of the comparisons have the lengths that the rule allows")
  number_of_comparisons = 0
  for library in (libraries["python"], libraries["javascript"]):
    for action_text in TEXTS_FOR_THE_ORACLE_COMPARISONS:
      require_that(library.compute_the_action_digest_octets(action_text) == approval_helpers.oracle_action_digest_octets(action_text), f"{library.language_name}: the action digest equals the oracle's",
                   action_text[:30])
      require_that(library.make_the_campaign_identifier_of_an_action(action_text) == approval_helpers.oracle_campaign_identifier_of_an_action(action_text),
                   f"{library.language_name}: the campaign of the action equals the oracle's", action_text[:30])
      for role_name in ROLES_FOR_THE_ORACLE_COMPARISONS:
        fresh = make_a_random_fresh_challenge_wire_text_for_a_service()
        require_that(library.make_the_challenge_that_covers_an_approval(fresh, action_text, role_name) == approval_helpers.oracle_challenge_that_covers_an_approval(fresh, action_text, role_name),
                     f"{library.language_name}: the challenge that covers an approval equals the oracle's", f"{role_name} {action_text[:20]}")
        number_of_comparisons += 1
      for signature_octets in (bytes(64), secrets.token_bytes(64)):
        fresh = make_a_random_fresh_challenge_wire_text_for_a_service()
        require_that(library.make_the_challenge_that_covers_the_use_of_an_approval(fresh, action_text, signature_octets) == approval_helpers.oracle_challenge_that_covers_the_use_of_an_approval(
          fresh, action_text, signature_octets), f"{library.language_name}: the challenge that covers the use of an approval equals the oracle's", action_text[:30])
        number_of_comparisons += 1
      require_that(library.make_the_message_that_the_approvers_sign(action_text, NICKNAME_USED_FOR_THE_MESSAGES_OF_THE_FROST_RUNS, SERVICE_ORIGIN, NOW + 3600) ==
                   approval_helpers.oracle_message_that_the_approvers_sign(action_text, NICKNAME_USED_FOR_THE_MESSAGES_OF_THE_FROST_RUNS, SERVICE_ORIGIN, NOW + 3600),
                   f"{library.language_name}: the message that the approvers sign equals the oracle's", action_text[:30])
      number_of_comparisons += 1
    # Limits and forms that the loop above does not reach (found by the mutation meta-test): the limit of an action is counted in OCTETS (two or four octets a character), the origin is written in
    # its canonical form in the message, and the expiry may be 0 and 2^53 - 1.
    for text_of_exactly_the_longest_length in ("\u00e9" * 4096, "\U0001F600" * 2048):
      require_that(len(text_of_exactly_the_longest_length.encode("utf-8")) == 8192, "the two long texts of this comparison are exactly 8192 octets")
      require_that(library.compute_the_action_digest_octets(text_of_exactly_the_longest_length) == approval_helpers.oracle_action_digest_octets(text_of_exactly_the_longest_length),
                   f"{library.language_name}: an action of exactly 8192 octets (two or four octets a character) is accepted and has the oracle's digest")
    for text_one_character_too_long in ("\u00e9" * 4097, "\U0001F600" * 2049):
      require_the_refusal(lambda: library.compute_the_action_digest_octets(text_one_character_too_long), "action_malformed",
                          f"{library.language_name}: an action of more than 8192 octets is refused though it has far fewer than 8192 characters")
    for expiry_at_an_edge in (0, 2 ** 53 - 1):
      require_that(library.make_the_message_that_the_approvers_sign(ACTION_TEXT, NICKNAME_USED_FOR_THE_MESSAGES_OF_THE_FROST_RUNS, SERVICE_ORIGIN, expiry_at_an_edge) ==
                   approval_helpers.oracle_message_that_the_approvers_sign(ACTION_TEXT, NICKNAME_USED_FOR_THE_MESSAGES_OF_THE_FROST_RUNS, SERVICE_ORIGIN, expiry_at_an_edge),
                   f"{library.language_name}: an expiry of {expiry_at_an_edge} is accepted and the message equals the oracle's")
    require_that(library.make_the_message_that_the_approvers_sign(ACTION_TEXT, NICKNAME_USED_FOR_THE_MESSAGES_OF_THE_FROST_RUNS, "HTTPS://Service.EXAMPLE:443", NOW + 3600) ==
                 approval_helpers.oracle_message_that_the_approvers_sign(ACTION_TEXT, NICKNAME_USED_FOR_THE_MESSAGES_OF_THE_FROST_RUNS, SERVICE_ORIGIN, NOW + 3600),
                 f"{library.language_name}: the service origin is written in its canonical form in the message (lowercase, default port dropped)")
    number_of_comparisons += 7
    for description, arguments, expected_reason in MALFORMED_INPUTS_OF_THE_MESSAGE_THAT_THE_APPROVERS_SIGN:
      require_the_refusal(lambda: library.make_the_message_that_the_approvers_sign(*arguments), expected_reason, f"{library.language_name}: the message maker refuses {description}")
  # JavaScript only (found while the mutation definitions of JavaScript were written, not by a run): an expiry that is a whole NUMBER above 2^53 - 1, which is what JSON.parse makes of
  # "9007199254740992". The row of 2^53 above reaches JavaScript as a BigInt (a Python integer above the limit cannot travel as a number), so a test that only asks `Number.isInteger` could not be told
  # from `Number.isSafeInteger` by it. Python has no such value: its integer is exact and is refused above the limit by the rows above.
  for unsafe_expiry in (2 ** 53, 2 ** 53 + 2, 2 ** 60):
    require_the_refusal(lambda: libraries["javascript"].make_the_message_that_the_approvers_sign(
      ACTION_TEXT, NICKNAME_USED_FOR_THE_MESSAGES_OF_THE_FROST_RUNS, SERVICE_ORIGIN, approval_helpers.AsDoubleNumber(unsafe_expiry)), "approval_message_malformed",
      f"javascript: the message maker refuses the Number {unsafe_expiry} (above 2^53 - 1) as an expiry")
  print(f"      {number_of_comparisons} comparisons of the covering challenges and messages, plus the digests and campaigns of both libraries, equal the gate's own definitions")
  print(f"      {len(MALFORMED_INPUTS_OF_THE_MESSAGE_THAT_THE_APPROVERS_SIGN)} malformed inputs of the message that the approvers sign are refused with the same reason by both libraries (and three unsafe Numbers by JavaScript)")

  imports_found: Dict[str, List[str]] = {}
  python_recipe_path = PROJECT_ROOT / "recipes" / "r12-collective-approval" / "python" / "collective_approval.py"
  python_tree = ast.parse(python_recipe_path.read_text(encoding="utf-8"))
  imported_top_level_python_names = set()
  for node in ast.walk(python_tree):
    if isinstance(node, ast.Import):
      imported_top_level_python_names.update(alias.name.split(".")[0] for alias in node.names)
    elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
      imported_top_level_python_names.add(node.module.split(".")[0])
  allowed_python_names = {"__future__", "base64", "hashlib", "struct", "threading", "time", "typing", "airs_zero_knowledge_privacy_recipes", "cryptography"}
  imports_found["python"] = sorted(imported_top_level_python_names)
  require_that(imported_top_level_python_names <= allowed_python_names, "the Python R12 file imports only the standard library, this package and `cryptography` (the standard Ed25519 verifier)",
               f"{sorted(imported_top_level_python_names - allowed_python_names)}")
  javascript_recipe_text = (PROJECT_ROOT / "recipes" / "r12-collective-approval" / "javascript" / "collective_approval.mjs").read_text(encoding="utf-8")
  imported_javascript_specifiers = set(re.findall(r'\bfrom\s+"([^"]+)"', javascript_recipe_text)) | set(re.findall(r'\bimport\s+"([^"]+)"', javascript_recipe_text))
  require_that(len(imported_javascript_specifiers) >= 6 and "node:crypto" in imported_javascript_specifiers, "the scan of the JavaScript imports finds the imports that the file has (the scan is not vacuous)",
               f"{sorted(imported_javascript_specifiers)}")
  third_party_javascript_specifiers = sorted(specifier for specifier in imported_javascript_specifiers if not (specifier.startswith("node:") or specifier.startswith(".")))
  imports_found["javascript"] = sorted(imported_javascript_specifiers)
  require_that(not third_party_javascript_specifiers, "the JavaScript R12 file imports only `node:` modules and files of this package", f"{third_party_javascript_specifiers}")
  evidence["imports_of_the_two_r12_files"] = imports_found

  vector = json.loads(VECTOR_FILE_OF_RFC_9591_APPENDIX_E1.read_text(encoding="utf-8"))
  values = vector["values"]
  group_public_key_octets = bytes.fromhex(values["group_public_key"])
  message_octets = bytes.fromhex(values["message"])
  expected_signature_octets = bytes.fromhex(values["sig"])
  for core in (libraries["frost_python"], libraries["frost_javascript"]):
    reproduce_the_vector_of_rfc_9591_with_one_library(core, values, group_public_key_octets, message_octets, expected_signature_octets)
    print(f"      {core.language_name}: group key, shares, nonces, commitments, binding factors, signature shares and the signature equal the RFC's")
  standard_verdicts = approval_helpers.verify_ed25519_signatures_with_the_standard_crypto_module_of_node(
    [(group_public_key_octets, message_octets, expected_signature_octets), (group_public_key_octets, message_octets + b"\x00", expected_signature_octets)])
  require_that(standard_verdicts == [True, False], "Node's crypto.verify accepts the RFC's signature and refuses it for a message with one octet more", f"{standard_verdicts}")
  require_that(approval_helpers.verify_an_ed25519_signature_with_the_cryptography_package(group_public_key_octets, message_octets, expected_signature_octets),
               "the cryptography package accepts the signature of RFC 9591 Appendix E.1")
  require_that(not approval_helpers.verify_an_ed25519_signature_with_the_cryptography_package(group_public_key_octets, message_octets + b"\x00", expected_signature_octets),
               "the cryptography package refuses it for a message with one octet more")
  for core in (libraries["frost_python"], libraries["frost_javascript"]):
    require_that(core.verify_with_the_cofactored_equation(group_public_key_octets, message_octets, expected_signature_octets), f"{core.language_name}: the cofactored equation accepts the RFC's signature")
    require_that(not core.verify_with_the_cofactored_equation(group_public_key_octets, message_octets + b"\x00", expected_signature_octets),
                 f"{core.language_name}: the cofactored equation refuses it for another message")
  print("      the RFC's signature is accepted by the cryptography package, by Node and by both libraries' cofactored equation, and refused for another message by all four")
  evidence["rfc_9591_appendix_e1_reproduced_by_both_libraries"] = True


def reproduce_the_vector_of_rfc_9591_with_one_library(core: Any, values: Dict[str, str], group_public_key_octets: bytes, message_octets: bytes, expected_signature_octets: bytes) -> None:
  name = core.language_name
  group_secret_key_scalar = decode_a_little_endian_hexadecimal_scalar(values["group_secret_key"])
  group_information, shares = core.deal(int(values["MIN_PARTICIPANTS"]), int(values["MAX_PARTICIPANTS"]), group_secret_key_scalar,
                                        [decode_a_little_endian_hexadecimal_scalar(values["share_polynomial_coefficients[1]"])])
  require_that(group_information.group_public_key_octets == group_public_key_octets, f"{name}: the group public key equals the RFC's")
  for identifier in (1, 2, 3):
    require_that(shares[identifier] == decode_a_little_endian_hexadecimal_scalar(values[f"P{identifier} participant_share"]), f"{name}: the share of participant {identifier} equals the RFC's")
  commitments: Dict[int, Any] = {}
  nonce_handles: Dict[int, Any] = {}
  for identifier in (1, 3):
    hiding_randomness = bytes.fromhex(values[f"P{identifier} hiding_nonce_randomness"])
    binding_randomness = bytes.fromhex(values[f"P{identifier} binding_nonce_randomness"])
    require_that(core.nonce_from_randomness_and_share(hiding_randomness, shares[identifier]) == decode_a_little_endian_hexadecimal_scalar(values[f"P{identifier} hiding_nonce"]),
                 f"{name}: the hiding nonce of participant {identifier} equals the RFC's")
    require_that(core.nonce_from_randomness_and_share(binding_randomness, shares[identifier]) == decode_a_little_endian_hexadecimal_scalar(values[f"P{identifier} binding_nonce"]),
                 f"{name}: the binding nonce of participant {identifier} equals the RFC's")
    nonce_handles[identifier], commitments[identifier] = core.make_round_one(identifier, shares[identifier], hiding_randomness, binding_randomness)
    require_that(commitments[identifier].hiding_nonce_commitment_octets == bytes.fromhex(values[f"P{identifier} hiding_nonce_commitment"]),
                 f"{name}: the hiding commitment of participant {identifier} equals the RFC's")
    require_that(commitments[identifier].binding_nonce_commitment_octets == bytes.fromhex(values[f"P{identifier} binding_nonce_commitment"]),
                 f"{name}: the binding commitment of participant {identifier} equals the RFC's")
  commitment_list = [commitments[1], commitments[3]]
  binding_factors = core.compute_the_binding_factors(group_public_key_octets, commitment_list, message_octets, int(values["MIN_PARTICIPANTS"]))
  require_that(binding_factors == {identifier: decode_a_little_endian_hexadecimal_scalar(values[f"P{identifier} binding_factor"]) for identifier in (1, 3)},
               f"{name}: the binding factors equal the RFC's")
  signature_shares: Dict[int, int] = {}
  for identifier in (1, 3):
    signature_shares[identifier] = core.make_round_two_signature_share(identifier, shares[identifier], group_public_key_octets, nonce_handles[identifier], message_octets, commitment_list,
                                                                       int(values["MIN_PARTICIPANTS"]))
    require_that(signature_shares[identifier] == decode_a_little_endian_hexadecimal_scalar(values[f"P{identifier} sig_share"]), f"{name}: the signature share of participant {identifier} equals the RFC's")
    require_that(core.verify_one_signature_share(identifier, group_information.public_key_octets_of_each_participant_by_identifier[identifier], signature_shares[identifier], commitment_list,
                                                 group_public_key_octets, message_octets), f"{name}: the share check accepts the signature share of participant {identifier}")
  require_that(not core.verify_one_signature_share(1, group_information.public_key_octets_of_each_participant_by_identifier[1], signature_shares[3], commitment_list, group_public_key_octets,
                                                   message_octets), f"{name}: the share check refuses participant 3's share as participant 1's (the check is not vacuous)")
  require_that(core.aggregate(group_information, commitment_list, message_octets, signature_shares) == expected_signature_octets, f"{name}: the aggregate signature equals the RFC's")


# ------------------------------------------------------------------------------------------------------------------------------------ checks 2 and 3: form 1

def make_one_approval_presentation_or_describe_the_refusal(creator: Any, world: Any, position: int, action_text: str, role_name: str, fresh: str) -> Dict[str, Any]:
  return creator.create_an_approval_presentation(world, world.secrets_by_position[position], VERIFIER_ORIGIN, action_text, role_name, fresh, NOW)


def run_the_scenario_of_form_one_in_one_collector(libraries: Dict[str, Any], collector_library: Any) -> List[Tuple[str, Optional[str], Dict[str, int], bool]]:
  """Runs EXPECTED_STEPS_OF_FORM_ONE against a collector of `collector_library`; the approvals alternate between the two languages (a step that says `by the other` is made by the other language).
  Returns what happened at each step: (step, reason code or None, counts after, rule met after)."""
  finance_world = libraries["finance_world"]
  security_world = libraries["security_world"]
  other_library = the_other_language(libraries, collector_library)
  handle = collector_library.new_collector(ACTION_TEXT, THE_RULE_OF_THE_APPROVERS, VERIFIER_ORIGIN, {"finance": finance_world, "security": security_world})
  outcomes: List[Tuple[str, Optional[str], Dict[str, int], bool]] = []

  def submit_and_record(step_name: str, role_name: Any, fresh: str, presentation: Any) -> Any:
    verdict = collector_library.submit_an_approval(handle, role_name, fresh, presentation, NOW)
    remember_a_text_for_the_secret_scan(libraries, presentation)
    counts = collector_library.get_the_counts_by_role(handle)
    require_that(verdict.is_the_rule_met == collector_library.is_the_rule_met(handle), f"{collector_library.language_name}: the verdict and the collector agree whether the rule is met", step_name)
    require_that(verdict.number_counted_for_the_role == (counts[role_name] if verdict.is_counted else None),
                 f"{collector_library.language_name}: the verdict names the count of the role after the approval, and no count when the approval was refused", step_name)
    outcomes.append((step_name, verdict.reason_code if not verdict.is_counted else None, counts, verdict.is_the_rule_met))
    return verdict

  first_approver_secret = finance_world.secrets_by_position[POSITION_ON_THE_FINANCE_LIST_OF_THE_FIRST_HONEST_APPROVER]
  both_lists_secret = finance_world.secrets_by_position[POSITION_ON_THE_FINANCE_LIST_OF_THE_APPROVER_WHO_IS_ON_BOTH_LISTS]
  require_that(both_lists_secret == security_world.secrets_by_position[POSITION_ON_THE_SECURITY_LIST_OF_THE_APPROVER_WHO_IS_ON_BOTH_LISTS],
               "the test person who is on both lists has the same secret on both (the world of the approvers is built so)")
  for what_it_is, secret_scalar in (("the first finance approver", first_approver_secret), ("the person on both lists", both_lists_secret),
                                    ("the honest security approver", security_world.secrets_by_position[POSITION_ON_THE_SECURITY_LIST_OF_THE_HONEST_SECURITY_APPROVER]),
                                    ("the security approver who claims finance", security_world.secrets_by_position[POSITION_ON_THE_SECURITY_LIST_OF_THE_SECURITY_ONLY_APPROVER_WHO_CLAIMS_FINANCE])):
    remember_a_secret_for_the_secret_scan(libraries, what_it_is, secret_scalar)

  # 1 and 2: refusals that need no presentation (the checks before the proof)
  submit_and_record(EXPECTED_STEPS_OF_FORM_ONE[0][0], "finance", NEVER_ISSUED_FRESH_CHALLENGE_WIRE_TEXT, {})
  submit_and_record(EXPECTED_STEPS_OF_FORM_ONE[1][0], "auditor", collector_library.issue_a_fresh_challenge_for_one_approver(handle), {})

  # 3: the first finance approver, made by the other language
  fresh_of_the_first_approver = collector_library.issue_a_fresh_challenge_for_one_approver(handle)
  presentation_of_the_first_approver = make_one_approval_presentation_or_describe_the_refusal(
    other_library, finance_world, POSITION_ON_THE_FINANCE_LIST_OF_THE_FIRST_HONEST_APPROVER, ACTION_TEXT, "finance", fresh_of_the_first_approver)
  require_that(presentation_of_the_first_approver["scope"] == approval_helpers.oracle_scope_text_of_an_approval(VERIFIER_ORIGIN, ACTION_TEXT),
               "the presentation shows the scope of this action (the oracle's text)", presentation_of_the_first_approver["scope"])
  require_that(presentation_of_the_first_approver["challenge"] == approval_helpers.oracle_challenge_that_covers_an_approval(fresh_of_the_first_approver, ACTION_TEXT, "finance"),
               "the presentation answers the challenge that covers the action and the role (the oracle's value)")
  submit_and_record(EXPECTED_STEPS_OF_FORM_ONE[2][0], "finance", fresh_of_the_first_approver, presentation_of_the_first_approver)
  # The counts that the collector hands out are a copy: the gate changes them in place (the count of every role of the rule to 1000, and one role that the rule does not have) and the collector still holds the
  # count of the one approval and does not meet its rule (the rule is not met yet: it needs two finance approvals and one security approval). The first version of this gate copied the counts again in its
  # adapters, so a collector that handed out its own counts could not be seen; the mutants `r12_python_the_collector_hands_out_its_own_counts` and `r12_javascript_the_collector_hands_out_its_own_counts` were planted on 2026-12-17.
  counts_of_the_one_approval = dict(collector_library.get_the_counts_by_role(handle))
  collector_library.damage_the_counts_that_the_collector_handed_out(handle, list(THE_RULE_OF_THE_APPROVERS))
  require_that(collector_library.get_the_counts_by_role(handle) == counts_of_the_one_approval and not collector_library.is_the_rule_met(handle),
               f"{collector_library.language_name}: after the caller changed, in place, the counts that the collector handed out, the collector still holds the count of one approval and does not meet its rule",
               f"{collector_library.get_the_counts_by_role(handle)}")

  # 4: the same approver again, with a new fresh challenge, made by the collector's own language
  fresh_of_the_repeat = collector_library.issue_a_fresh_challenge_for_one_approver(handle)
  repeat_presentation = make_one_approval_presentation_or_describe_the_refusal(
    collector_library, finance_world, POSITION_ON_THE_FINANCE_LIST_OF_THE_FIRST_HONEST_APPROVER, ACTION_TEXT, "finance", fresh_of_the_repeat)
  require_that(repeat_presentation["nickname"] == presentation_of_the_first_approver["nickname"], "the same approver has the same nickname for the same action, in either language")
  submit_and_record(EXPECTED_STEPS_OF_FORM_ONE[3][0], "finance", fresh_of_the_repeat, repeat_presentation)

  # 5: a security-only approver claims the finance role with the security list
  fresh_of_the_claim = collector_library.issue_a_fresh_challenge_for_one_approver(handle)
  claim_presentation = make_one_approval_presentation_or_describe_the_refusal(
    other_library, security_world, POSITION_ON_THE_SECURITY_LIST_OF_THE_SECURITY_ONLY_APPROVER_WHO_CLAIMS_FINANCE, ACTION_TEXT, "finance", fresh_of_the_claim)
  submit_and_record(EXPECTED_STEPS_OF_FORM_ONE[4][0], "finance", fresh_of_the_claim, claim_presentation)

  # 6: the same person's honest approval for the security role, submitted as finance
  fresh_of_the_other_role = collector_library.issue_a_fresh_challenge_for_one_approver(handle)
  other_role_presentation = make_one_approval_presentation_or_describe_the_refusal(
    collector_library, security_world, POSITION_ON_THE_SECURITY_LIST_OF_THE_SECURITY_ONLY_APPROVER_WHO_CLAIMS_FINANCE, ACTION_TEXT, "security", fresh_of_the_other_role)
  submit_and_record(EXPECTED_STEPS_OF_FORM_ONE[5][0], "finance", fresh_of_the_other_role, other_role_presentation)

  # 7: an approval made for another action (the first approver, so that the nicknames of two actions can be compared)
  fresh_of_the_other_action = collector_library.issue_a_fresh_challenge_for_one_approver(handle)
  other_action_presentation = make_one_approval_presentation_or_describe_the_refusal(
    other_library, finance_world, POSITION_ON_THE_FINANCE_LIST_OF_THE_FIRST_HONEST_APPROVER, OTHER_ACTION_TEXT, "finance", fresh_of_the_other_action)
  require_that(other_action_presentation["nickname"] != presentation_of_the_first_approver["nickname"],
               "the same person has another nickname for another action (the scope derives from the digest of the exact action text)")
  submit_and_record(EXPECTED_STEPS_OF_FORM_ONE[6][0], "finance", fresh_of_the_other_action, other_action_presentation)

  # 8: the spent fresh challenge of the first approver used again with the accepted presentation
  submit_and_record(EXPECTED_STEPS_OF_FORM_ONE[7][0], "finance", fresh_of_the_first_approver, presentation_of_the_first_approver)

  # 9: the person on both lists approves as finance (made by the collector's language)
  fresh_of_the_person_on_both_lists = collector_library.issue_a_fresh_challenge_for_one_approver(handle)
  presentation_as_finance = make_one_approval_presentation_or_describe_the_refusal(
    collector_library, finance_world, POSITION_ON_THE_FINANCE_LIST_OF_THE_APPROVER_WHO_IS_ON_BOTH_LISTS, ACTION_TEXT, "finance", fresh_of_the_person_on_both_lists)
  submit_and_record(EXPECTED_STEPS_OF_FORM_ONE[8][0], "finance", fresh_of_the_person_on_both_lists, presentation_as_finance)

  # 10: the same person now approves as security (made by the other language)
  fresh_of_the_second_role = collector_library.issue_a_fresh_challenge_for_one_approver(handle)
  presentation_as_security = make_one_approval_presentation_or_describe_the_refusal(
    other_library, security_world, POSITION_ON_THE_SECURITY_LIST_OF_THE_APPROVER_WHO_IS_ON_BOTH_LISTS, ACTION_TEXT, "security", fresh_of_the_second_role)
  require_that(presentation_as_security["nickname"] == presentation_as_finance["nickname"],
               "a person on both lists has ONE nickname for an action, whatever the role (so the collector sees the second approval as the same approver)")
  submit_and_record(EXPECTED_STEPS_OF_FORM_ONE[9][0], "security", fresh_of_the_second_role, presentation_as_security)

  # 11 and 12: the honest security approver's proof, made under an old challenge, presented under a new one, and then under the challenge it was made for
  fresh_that_the_proof_was_made_for = collector_library.issue_a_fresh_challenge_for_one_approver(handle)
  fresh_that_it_is_presented_under = collector_library.issue_a_fresh_challenge_for_one_approver(handle)
  proof_of_the_security_approver = make_one_approval_presentation_or_describe_the_refusal(
    collector_library, security_world, POSITION_ON_THE_SECURITY_LIST_OF_THE_HONEST_SECURITY_APPROVER, ACTION_TEXT, "security", fresh_that_the_proof_was_made_for)
  submit_and_record(EXPECTED_STEPS_OF_FORM_ONE[10][0], "security", fresh_that_it_is_presented_under, proof_of_the_security_approver)
  submit_and_record(EXPECTED_STEPS_OF_FORM_ONE[11][0], "security", fresh_that_the_proof_was_made_for, proof_of_the_security_approver)

  nicknames = {presentation["nickname"] for presentation in (presentation_of_the_first_approver, presentation_as_finance, proof_of_the_security_approver)}
  require_that(len(nicknames) == 3, "the three counted approvers have three distinct nicknames for this action")
  return outcomes


def run_the_collectors_that_keep_their_own_memories_and_use_the_registry_of_the_caller(libraries: Dict[str, Any], collector_library: Any) -> int:
  """Found by the mutation meta-test (two mutants survived: a collector that did not give the participation registry, and one that did not give the challenge registry, to the verifier of R3; the verifier
  then uses a registry of the whole process, and no row had two collectors for one action or looked into the registry that the caller gave): (a) two collectors of the same action each count the same
  approver once (the memory of nicknames belongs to the collector, not to the process); (b) the registry that the caller gave holds the covering challenge of an accepted approval (the verifier recorded it
  there); (c) a registry that already holds the covering challenge makes the approval refused as challenge_already_used, and nothing is counted; (d) a fresh challenge that another collector issued is unknown
  to this one. Returns the number of real presentations that it made."""
  name = collector_library.language_name
  other_library = the_other_language(libraries, collector_library)
  finance_world = libraries["finance_world"]
  number_of_presentations = 0
  nicknames_of_the_approver_at_the_two_collectors: List[str] = []
  handles_of_the_two_collectors = []
  for collector_number, creator in ((1, other_library), (2, collector_library)):
    handle = collector_library.new_collector(ACTION_TEXT, {"finance": 1}, VERIFIER_ORIGIN, {"finance": finance_world})
    fresh = collector_library.issue_a_fresh_challenge_for_one_approver(handle)
    presentation = make_one_approval_presentation_or_describe_the_refusal(creator, finance_world, POSITION_ON_THE_FINANCE_LIST_OF_THE_FIRST_HONEST_APPROVER, ACTION_TEXT, "finance", fresh)
    number_of_presentations += 1
    remember_a_text_for_the_secret_scan(libraries, presentation)
    require_that(collector_library.number_of_challenges_in_a_registry(handle.challenge_registry) == 0, f"{name}: the registry that the gate gives to collector {collector_number} is empty before its first approval")
    verdict = collector_library.submit_an_approval(handle, "finance", fresh, presentation, NOW)
    require_that(verdict.is_counted and verdict.reason_code is None and collector_library.get_the_counts_by_role(handle) == {"finance": 1},
                 f"{name}: collector {collector_number} of the same action counts the same approver (the memory of nicknames belongs to the collector, not to the process)", f"{verdict}")
    nicknames_of_the_approver_at_the_two_collectors.append(presentation["nickname"])
    covering_challenge = approval_helpers.oracle_challenge_that_covers_an_approval(fresh, ACTION_TEXT, "finance")
    require_that(collector_library.number_of_challenges_in_a_registry(handle.challenge_registry) == 1 and collector_library.record_a_challenge_in_a_registry(handle.challenge_registry, covering_challenge) is False,
                 f"{name}: the registry that the caller gave to collector {collector_number} holds the covering challenge of its accepted approval (the verifier recorded it there)")
    handles_of_the_two_collectors.append(handle)
  require_that(nicknames_of_the_approver_at_the_two_collectors[0] == nicknames_of_the_approver_at_the_two_collectors[1], f"{name}: the same approver has the same nickname at the two collectors of one action")
  # (c) a registry that already holds the covering challenge: the real approval is refused by the verifier of R3 for that reason, and nothing is counted
  handle = collector_library.new_collector(ACTION_TEXT, {"finance": 1}, VERIFIER_ORIGIN, {"finance": finance_world})
  fresh = collector_library.issue_a_fresh_challenge_for_one_approver(handle)
  presentation = make_one_approval_presentation_or_describe_the_refusal(other_library, finance_world, POSITION_ON_THE_FINANCE_LIST_OF_THE_APPROVER_WHO_IS_ON_BOTH_LISTS, ACTION_TEXT, "finance", fresh)
  number_of_presentations += 1
  remember_a_text_for_the_secret_scan(libraries, presentation)
  covering_challenge = approval_helpers.oracle_challenge_that_covers_an_approval(fresh, ACTION_TEXT, "finance")
  require_that(collector_library.record_a_challenge_in_a_registry(handle.challenge_registry, covering_challenge) is True, f"{name}: the gate records the covering challenge in the registry that it gave (the control: it was not there)")
  verdict = collector_library.submit_an_approval(handle, "finance", fresh, presentation, NOW)
  require_that(not verdict.is_counted and verdict.reason_code == "challenge_already_used" and verdict.number_counted_for_the_role is None and collector_library.get_the_counts_by_role(handle) == {"finance": 0},
               f"{name}: an approval whose covering challenge the caller's registry already holds is refused as challenge_already_used and nothing is counted (the verifier uses the registry that the caller gave)", f"{verdict}")
  # (d) a fresh challenge that one collector issued is unknown to another (the refusal comes before the presentation is looked at, so nothing needs to be proved)
  fresh_of_the_first_collector = collector_library.issue_a_fresh_challenge_for_one_approver(handles_of_the_two_collectors[0])
  verdict = collector_library.submit_an_approval(handles_of_the_two_collectors[1], "finance", fresh_of_the_first_collector, {}, NOW)
  require_that(not verdict.is_counted and verdict.reason_code == "fresh_challenge_unknown", f"{name}: a fresh challenge that another collector issued is unknown to this one", f"{verdict}")
  return number_of_presentations


def run_check_2_form_one_with_real_presentations_and_every_refusal(libraries: Dict[str, Any], evidence: Dict[str, Any]) -> None:
  print_check_banner(2, "form 1: a rule of 2 of finance and 1 of security counted from real R3 presentations by a collector in each language, with every refusal on the way (own reason, no count changes), and two collectors of one action that keep their own memories and use the registry that the caller gives")
  outcomes_by_language: Dict[str, List[Any]] = {}
  for collector_library in (libraries["python"], libraries["javascript"]):
    began = time.time()
    outcomes = run_the_scenario_of_form_one_in_one_collector(libraries, collector_library)
    outcomes_by_language[collector_library.language_name] = outcomes
    require_that(len(outcomes) == len(EXPECTED_STEPS_OF_FORM_ONE), f"{collector_library.language_name}: every step of the scenario ran", f"{len(outcomes)}")
    for (step_name, reason_code, counts, rule_met), (expected_step, expected_reason, expected_counts, expected_rule_met) in zip(outcomes, EXPECTED_STEPS_OF_FORM_ONE):
      require_that(step_name == expected_step, f"{collector_library.language_name}: the steps run in the typed order", f"{step_name} != {expected_step}")
      require_that(reason_code == expected_reason, f"{collector_library.language_name}: the verdict of the step '{step_name}' has the expected reason code", f"got {reason_code!r}, expected {expected_reason!r}")
      require_that(counts == expected_counts, f"{collector_library.language_name}: the counts after '{step_name}' are the expected ones", f"got {counts}, expected {expected_counts}")
      require_that(rule_met == expected_rule_met, f"{collector_library.language_name}: whether the rule is met after '{step_name}'", f"got {rule_met}, expected {expected_rule_met}")
    print(f"      the collector in {collector_library.language_name}: {len(outcomes)} steps as typed ({sum(1 for outcome in outcomes if outcome[1] is None)} approvals counted, "
          f"{sum(1 for outcome in outcomes if outcome[1] is not None)} refused, each with its own reason) in {time.time() - began:.0f} s")
    began = time.time()
    number_of_presentations_of_the_registry_scenario = run_the_collectors_that_keep_their_own_memories_and_use_the_registry_of_the_caller(libraries, collector_library)
    print(f"      the collectors in {collector_library.language_name}: two collectors of one action each count the same approver, the registry that the caller gives is the one that the verifier fills and consults, "
          f"and a fresh challenge of another collector is unknown to this one ({number_of_presentations_of_the_registry_scenario} more real presentations, {time.time() - began:.0f} s)")
  require_that(outcomes_by_language["python"] == outcomes_by_language["javascript"], "the two collectors give the same verdicts, counts and rule state at every step")
  # TWO CALLS WITH ONE FRESH CHALLENGE THAT ARRIVE TOGETHER ("Thread-safe" is a claim of the module's text; found by reading the module in the calibration of 2026-12-17: no row held a call inside the lock of
  # the collector, so a collector without its lock was not seen). Python only: a JavaScript collector has no threads that share it. The first call is held inside the lock (the text of its fresh challenge
  # waits when the collector asks for its hash, which is a thing that a caller may hand over); the second call must wait at the lock; when the first is let go the first reaches the checks of the
  # presentation (a presentation that is nothing is refused by the verifier of R3 as `presentation_wrong_recipe`: MEASURED on 2026-12-17, the first typed expectation `presentation_malformed` was wrong)
  # and the second is refused as `fresh_challenge_unknown`. Nothing is proved, so the row costs the seconds of the wait only.
  python_library_of_the_race = libraries["python"]
  handle_of_the_race = python_library_of_the_race.new_collector(ACTION_TEXT, {"finance": 1}, VERIFIER_ORIGIN, {"finance": libraries["finance_world"]})
  challenge_of_the_race = python_library_of_the_race.issue_a_fresh_challenge_for_one_approver(handle_of_the_race)
  waiting_challenge, first_call_is_inside, let_the_first_call_go = phase7_helpers.make_a_text_that_waits_when_a_set_or_a_dictionary_first_asks_for_its_hash(challenge_of_the_race)
  first_result, second_result, second_call_was_held_at_the_lock = phase7_helpers.run_two_calls_so_that_the_second_call_starts_while_the_first_call_is_held_inside_its_critical_section(
    lambda: python_library_of_the_race.submit_an_approval(handle_of_the_race, "finance", waiting_challenge, {}, NOW),
    lambda: python_library_of_the_race.submit_an_approval(handle_of_the_race, "finance", challenge_of_the_race, {}, NOW), first_call_is_inside, let_the_first_call_go)
  require_that(second_call_was_held_at_the_lock, "python collector: while one call is inside the check of a fresh challenge, a second call waits at the lock of the collector")
  require_that(not isinstance(first_result, BaseException) and not isinstance(second_result, BaseException)
               and (first_result.reason_code, second_result.reason_code) == ("presentation_wrong_recipe", "fresh_challenge_unknown"),
               "python collector: of two calls with one fresh challenge that arrive together the first reaches the checks of the presentation and the second is refused as `fresh_challenge_unknown`",
               f"{first_result!r} and {second_result!r}")
  evidence["form_one_steps_by_language"] = {language: [{"step": step, "reason_code": reason, "counts": counts, "rule_met": met} for step, reason, counts, met in outcomes]
                                            for language, outcomes in outcomes_by_language.items()}


def run_check_3_form_one_one_party_with_two_entries_meets_a_rule_of_two_alone(libraries: Dict[str, Any], evidence: Dict[str, Any]) -> None:
  print_check_banner(3, "form 1, what it does not do: ONE party that holds two entries of the finance list approves twice under two nicknames and meets a rule of 2 alone")
  finance_world = libraries["finance_world"]
  results: Dict[str, Any] = {}
  for collector_library in (libraries["python"], libraries["javascript"]):
    other_library = the_other_language(libraries, collector_library)
    handle = collector_library.new_collector(ACTION_TEXT, {"finance": 2}, VERIFIER_ORIGIN, {"finance": finance_world})
    nicknames = []
    for unit_number, position in enumerate(POSITIONS_ON_THE_FINANCE_LIST_OF_THE_TWO_UNITS_OF_ONE_PARTY):
      creator = other_library if unit_number == 0 else collector_library
      fresh = collector_library.issue_a_fresh_challenge_for_one_approver(handle)
      presentation = make_one_approval_presentation_or_describe_the_refusal(creator, finance_world, position, ACTION_TEXT, "finance", fresh)
      remember_a_text_for_the_secret_scan(libraries, presentation)
      remember_a_secret_for_the_secret_scan(libraries, f"unit {unit_number + 1} of the one party", finance_world.secrets_by_position[position])
      verdict = collector_library.submit_an_approval(handle, "finance", fresh, presentation, NOW)
      require_that(verdict.is_counted and verdict.reason_code is None, f"{collector_library.language_name}: unit {unit_number + 1} of the party is counted", f"{verdict}")
      nicknames.append(presentation["nickname"])
    require_that(nicknames[0] != nicknames[1], "the two units of the one party have two different nicknames (the collector cannot know that they are one party)")
    require_that(collector_library.is_the_rule_met(handle) and collector_library.get_the_counts_by_role(handle) == {"finance": 2},
                 f"{collector_library.language_name}: ONE party meets the rule of 2 alone: the rule counts nicknames, not parties; the publisher's rule of one entry for each independent party is what prevents this")
    results[collector_library.language_name] = {"counts": collector_library.get_the_counts_by_role(handle), "rule_met": True}
  print("      both collectors: one party with two entries was counted twice and met the rule of 2 alone (the limit that the README must state)")
  evidence["one_party_with_two_entries_meets_the_rule_alone"] = results


# ------------------------------------------------------------------------------------------------------------------------------------ check 4: the honest threshold signatures

def run_check_4_every_subset_of_t_signers_makes_a_signature_that_two_standard_verifiers_accept(libraries: Dict[str, Any], evidence: Dict[str, Any]) -> None:
  print_check_banner(4, "form 2: every subset of t signers (2 of 3, 3 of 5, 4 of 7; dealers and signers in both languages) makes a signature that the cryptography package, Node and both libraries accept")
  cases_for_node: List[Tuple[bytes, bytes, bytes]] = []
  number_of_signatures = 0
  began = time.time()
  for dealer_language_name, minimum_participants, maximum_participants in GROUPS_OF_THE_HONEST_FROST_RUNS:
    dealer_core = libraries["frost_python"] if dealer_language_name == "python" else libraries["frost_javascript"]
    group_information, shares = dealer_core.deal(minimum_participants, maximum_participants)
    for identifier, share in shares.items():
      remember_a_secret_for_the_secret_scan(libraries, f"FROST share {identifier} of the {minimum_participants} of {maximum_participants} group dealt in {dealer_language_name}", share)
    require_that(len(shares) == maximum_participants and sorted(shares) == list(range(1, maximum_participants + 1)), f"the dealer in {dealer_language_name} makes shares 1 to {maximum_participants}")
    signature_of_the_first_subset = None
    for position, subset in enumerate(itertools.combinations(range(1, maximum_participants + 1), minimum_participants)):
      signing_library = libraries["python"] if position % 2 == 0 else libraries["javascript"]
      message_octets = approval_helpers.oracle_message_that_the_approvers_sign(f"{ACTION_TEXT} (subset {subset} of {minimum_participants} of {maximum_participants})",
                                                                                 NICKNAME_USED_FOR_THE_MESSAGES_OF_THE_FROST_RUNS, SERVICE_ORIGIN, NOW + 3600)
      signature_octets = signing_library.sign_a_message_with_the_given_signers_in_one_process(group_information, shares, list(subset), message_octets)
      require_that(len(signature_octets) == 64, "a threshold signature is 64 octets")
      require_that(approval_helpers.verify_an_ed25519_signature_with_the_cryptography_package(group_information.group_public_key_octets, message_octets, signature_octets),
                   f"the cryptography package accepts the signature of signers {subset} ({minimum_participants} of {maximum_participants}, made in {signing_library.language_name})")
      for core in (libraries["frost_python"], libraries["frost_javascript"]):
        require_that(core.verify_with_the_cofactored_equation(group_information.group_public_key_octets, message_octets, signature_octets),
                     f"{core.language_name}: the cofactored equation accepts the signature of signers {subset} ({minimum_participants} of {maximum_participants})")
      cases_for_node.append((group_information.group_public_key_octets, message_octets, signature_octets))
      number_of_signatures += 1
      if signature_of_the_first_subset is None:
        signature_of_the_first_subset = (subset, message_octets, signature_octets)
    # two signatures of the same subset on the same message differ (random nonces) and both verify
    subset, message_octets, first_signature = signature_of_the_first_subset
    second_signature = libraries["javascript"].sign_a_message_with_the_given_signers_in_one_process(group_information, shares, list(subset), message_octets)
    third_signature = libraries["python"].sign_a_message_with_the_given_signers_in_one_process(group_information, shares, list(subset), message_octets)
    require_that(len({first_signature, second_signature, third_signature}) == 3, "three signatures of the same signers on the same message are all different (fresh nonces every time)")
    for signature_octets in (second_signature, third_signature):
      require_that(approval_helpers.verify_an_ed25519_signature_with_the_cryptography_package(group_information.group_public_key_octets, message_octets, signature_octets),
                   "the repeated signature verifies too")
      cases_for_node.append((group_information.group_public_key_octets, message_octets, signature_octets))
      number_of_signatures += 1
    # the signers may be given in any order: the R12 function sorts them by identifier (found by the mutation meta-test: with the sorting taken out, the FROST core refused the list, and nothing gave the signers descending)
    for signing_library in (libraries["python"], libraries["javascript"]):
      descending_signature = signing_library.sign_a_message_with_the_given_signers_in_one_process(group_information, shares, list(reversed(subset)), message_octets)
      require_that(approval_helpers.verify_an_ed25519_signature_with_the_cryptography_package(group_information.group_public_key_octets, message_octets, descending_signature),
                   f"{signing_library.language_name}: signers given in descending order ({list(reversed(subset))}) make a signature that verifies")
      cases_for_node.append((group_information.group_public_key_octets, message_octets, descending_signature))
      number_of_signatures += 1
    print(f"      {minimum_participants} of {maximum_participants} dealt in {dealer_language_name}: {len(list(itertools.combinations(range(1, maximum_participants + 1), minimum_participants)))} subsets signed")
  node_verdicts = approval_helpers.verify_ed25519_signatures_with_the_standard_crypto_module_of_node(cases_for_node)
  require_that(all(node_verdicts) and len(node_verdicts) == number_of_signatures, "Node's crypto.verify accepts every one of the signatures", f"{sum(node_verdicts)} of {len(node_verdicts)}")
  print(f"      {number_of_signatures} signatures: each accepted by the cryptography package, by Node and by both libraries' cofactored equation ({time.time() - began:.0f} s)")
  evidence["number_of_honest_threshold_signatures_verified_by_three_verifiers"] = number_of_signatures


# ------------------------------------------------------------------------------------------------------------------------------------ check 5: refusals of form 2

def run_both_rounds_by_hand(core: Any, group_information: Any, shares: Dict[int, int], signer_identifiers: List[int], message_octets: bytes) -> Tuple[List[Any], Dict[int, int], Dict[int, Any]]:
  nonce_handles: Dict[int, Any] = {}
  commitments: Dict[int, Any] = {}
  for identifier in signer_identifiers:
    nonce_handles[identifier], commitments[identifier] = core.make_round_one(identifier, shares[identifier])
  commitment_list = [commitments[identifier] for identifier in sorted(signer_identifiers)]
  signature_shares = {identifier: core.make_round_two_signature_share(identifier, shares[identifier], group_information.group_public_key_octets, nonce_handles[identifier], message_octets,
                                                                      commitment_list, group_information.minimum_participants) for identifier in sorted(signer_identifiers)}
  return commitment_list, signature_shares, nonce_handles


def describe_what_the_call_does(call: Callable[[], Any]) -> Tuple[str, Any]:
  try:
    return ("ok", call())
  except approval_helpers.LibraryRefusal as refusal:
    return ("refused", refusal.reason_code)


def require_the_refusal(call: Callable[[], Any], expected_reason_code: str, description: str) -> None:
  outcome = describe_what_the_call_does(call)
  require_that(outcome == ("refused", expected_reason_code), description, f"got {outcome}, expected ('refused', {expected_reason_code!r})")


class TheCallOfTheGateDidNotReturnInTime(BaseException):
  """Raised inside a call of the Python library by the alarm of `describe_what_the_call_does_within_seconds`. It is a BaseException so that no `except Exception` of the library can swallow it."""


def describe_what_the_call_does_within_seconds(language_name_of_the_library: str, call: Callable[[], Any], seconds_that_the_call_may_take: float) -> Tuple[str, Any]:
  """Like describe_what_the_call_does, for a call whose refusal comes before work that has no end: found by the mutation meta-test (a dealer whose limit of participants was 2^32 and not 2^32 - 1
  began to make four billion shares and held 47 GB after ten minutes, the run was called hung). In Python an alarm ends the call after the given time and the outcome is ("did_not_return_in_time", seconds).
  In JavaScript the call goes to the Node session and NO alarm is used (an alarm that fired while the session waits would leave the answer of the call unread and put the session out of step): the session's
  own limit for one request (240 seconds in this gate, see get_the_libraries_and_worlds) ends a call that does not return, with an AssertionError."""
  if language_name_of_the_library != "python":
    return describe_what_the_call_does(call)

  def raise_when_the_time_is_over(signal_number: int, frame: Any) -> None:
    raise TheCallOfTheGateDidNotReturnInTime()
  previous_handler = signal.signal(signal.SIGALRM, raise_when_the_time_is_over)
  signal.setitimer(signal.ITIMER_REAL, seconds_that_the_call_may_take)
  try:
    return describe_what_the_call_does(call)
  except TheCallOfTheGateDidNotReturnInTime:
    return ("did_not_return_in_time", seconds_that_the_call_may_take)
  finally:
    signal.setitimer(signal.ITIMER_REAL, 0)
    signal.signal(signal.SIGALRM, previous_handler)


def require_the_refusal_within_seconds(language_name_of_the_library: str, call: Callable[[], Any], expected_reason_code: str, description: str, seconds_that_the_call_may_take: float) -> None:
  outcome = describe_what_the_call_does_within_seconds(language_name_of_the_library, call, seconds_that_the_call_may_take)
  require_that(outcome == ("refused", expected_reason_code), description, f"got {outcome}, expected ('refused', {expected_reason_code!r}) within {seconds_that_the_call_may_take} s")


def describe_whether_the_call_raised_a_type_error(call: Callable[[], Any]) -> bool:
  """True when the call raised a TypeError (Python) or the JavaScript library threw one; False for a refusal with a reason code and for a call that went through."""
  try:
    call()
  except TypeError:
    return True
  except approval_helpers.JavascriptCallRefused as refusal:
    return refusal.error_name == "TypeError"
  except approval_helpers.LibraryRefusal:
    return False
  return False


def run_the_validation_cases_of_the_frost_core(libraries: Dict[str, Any], core: Any, group_information: Any, shares: Dict[int, int], commitment_list: List[Any],
                                               signature_shares: Dict[int, int], honest_signature: bytes, message_octets: bytes) -> int:
  """What one FROST core does with MALFORMED inputs, case by case, with the reason code that both languages give (found by the mutation meta-test: twelve of the twenty reason codes of the core, among them
  every check of a group element, had no test at all). Returns the number of cases. `commitment_list` is the honest list of the signers 1, 3 and 5 of a 3 of 5 group dealt by the other language;
  the nonces of a refused call are not used up (the refusal comes first), so one fresh set of nonces of participant 1 serves every refusal below."""
  name = core.language_name
  group_order = GROUP_ORDER_OF_ED25519_AS_WRITTEN_IN_RFC_8032
  group_public_key_octets = group_information.group_public_key_octets
  public_key_octets_of_participant_3 = group_information.public_key_octets_of_each_participant_by_identifier[3]
  cases = 0

  # ---- the dealer: every refusal, and the edges that must be accepted, with the shares and keys of the polynomial computed here with the oracle's own arithmetic
  dealer_refusals = [
    ("a threshold of 1", (1, 3), "threshold_below_two"), ("a threshold of 0", (0, 3), "threshold_below_two"), ("a negative threshold", (-1, 3), "threshold_below_two"),
    ("a maximum below the minimum", (3, 2), "maximum_below_minimum"), ("more than 2^32 - 1 participants", (2, 2 ** 32), "too_many_participants"),
    ("a group secret key of 0", (2, 3, 0, [5]), "scalar_not_canonical"), ("a negative group secret key", (2, 3, -1, [5]), "scalar_not_canonical"),
    ("a group secret key equal to the group order", (2, 3, group_order, [5]), "scalar_not_canonical"),
    ("a coefficient equal to the group order", (2, 3, 5, [group_order]), "polynomial_coefficients_invalid"), ("a negative coefficient", (2, 3, 5, [-1]), "polynomial_coefficients_invalid"),
    ("no coefficient for a threshold of 2", (2, 3, 5, []), "polynomial_coefficients_invalid"), ("two coefficients for a threshold of 2", (2, 3, 5, [1, 2]), "polynomial_coefficients_invalid"),
    ("one coefficient for a threshold of 3", (3, 5, 5, [1]), "polynomial_coefficients_invalid"),
    ("a polynomial that gives participant 1 the share 0 (its public key would be the identity)", (2, 3, 5, [group_order - 5]), "group_element_is_the_identity")]
  for description, arguments, expected_reason in dealer_refusals:
    # (within 20 seconds: the refusal of "more than 2^32 - 1 participants" must come BEFORE the shares are made, a dealer that did not refuse would go on to make four billion of them)
    require_the_refusal_within_seconds(core.language_name, lambda: core.deal(*arguments), expected_reason, f"{name}: the dealer refuses {description}", 20.0)
  for description, arguments in (("the boolean True as the threshold", (True, 3)), ("a fraction as the number of participants", (2, 3.5)), ("the boolean True as the number of participants", (2, True))):
    require_that(describe_whether_the_call_raised_a_type_error(lambda: core.deal(*arguments)), f"{name}: the dealer raises a TypeError for {description}")
  cases += len(dealer_refusals) + 3
  base_point = approval_helpers.ORACLE_EDWARDS25519_BASE_POINT
  for minimum_participants, maximum_participants, secret_scalar, higher_coefficients in (
      (2, 2, 1, [0]), (3, 3, group_order - 1, [group_order - 1, 0]), (3, 5, 11, [13, 17]), (2, 3, 5, [7]), (4, 6, 123456789, [2 ** 200, 31337, group_order - 2])):
    dealt_information, dealt_shares = core.deal(minimum_participants, maximum_participants, secret_scalar, higher_coefficients)
    coefficients = [secret_scalar] + higher_coefficients
    require_that((dealt_information.minimum_participants, dealt_information.maximum_participants) == (minimum_participants, maximum_participants) and
                 sorted(dealt_shares) == list(range(1, maximum_participants + 1)), f"{name}: the dealer of {minimum_participants} of {maximum_participants} publishes its thresholds and makes shares 1 to {maximum_participants}")
    require_that(dealt_information.group_public_key_octets == approval_helpers.oracle_edwards25519_encode_an_affine_point(approval_helpers.oracle_edwards25519_multiply_an_affine_point(base_point, secret_scalar)),
                 f"{name}: the group public key of the {minimum_participants} of {maximum_participants} group is [secret]B by the oracle's arithmetic")
    for identifier in range(1, maximum_participants + 1):
      expected_share = sum(coefficient * identifier ** power for power, coefficient in enumerate(coefficients)) % group_order
      require_that(dealt_shares[identifier] == expected_share, f"{name}: the share of participant {identifier} of the {minimum_participants} of {maximum_participants} group is the polynomial's value")
      require_that(dealt_information.public_key_octets_of_each_participant_by_identifier[identifier] == approval_helpers.oracle_edwards25519_encode_an_affine_point(
        approval_helpers.oracle_edwards25519_multiply_an_affine_point(base_point, expected_share)), f"{name}: the public key of participant {identifier} is [share]B by the oracle's arithmetic")
    cases += 1

  # ---- round one: the identifier, the randomness and the share; the edges that must be accepted
  for bad_identifier in (0, 2 ** 32, -1, True, "1", 1.5):
    require_the_refusal(lambda: core.make_round_one(bad_identifier, shares[1]), "identifier_invalid", f"{name}: round one refuses the identifier {bad_identifier!r}")
  for good_identifier in (1, 2 ** 32 - 1):
    require_that(core.make_round_one(good_identifier, shares[1])[1].identifier == good_identifier, f"{name}: round one accepts the identifier {good_identifier}")
  for description, hiding_randomness, binding_randomness in (("hiding randomness of 31 octets", bytes(31), bytes(32)), ("binding randomness of 33 octets", bytes(32), bytes(33)), ("no randomness", b"", b"")):
    require_the_refusal(lambda: core.make_round_one(1, shares[1], hiding_randomness, binding_randomness), "nonce_randomness_invalid", f"{name}: round one refuses {description}")
  for bad_share in (group_order, -1):
    require_the_refusal(lambda: core.make_round_one(1, bad_share), "scalar_not_canonical", f"{name}: round one refuses the share {bad_share}")
  for good_share in (0, group_order - 1):
    require_that(core.make_round_one(1, good_share)[1].identifier == 1, f"{name}: round one accepts the share {good_share}")
  cases += 6 + 2 + 3 + 2 + 2
  # the dealer and round one use fresh random values (a constant would give the group secret key or a nonce to everyone who read the code): two deals differ in the group key, in the share of participant 1
  # and in the coefficient above the constant term (for a 2 of 3 deal it is the difference of two shares); two round ones of one participant differ, and hiding and binding commitments differ
  first_information, first_shares_of_a_deal = core.deal(2, 3)
  second_information, second_shares_of_a_deal = core.deal(2, 3)
  require_that(first_information.group_public_key_octets != second_information.group_public_key_octets, f"{name}: two deals make two different group keys")
  require_that(first_shares_of_a_deal[1] != second_shares_of_a_deal[1], f"{name}: two deals make two different shares for participant 1")
  require_that((first_shares_of_a_deal[2] - first_shares_of_a_deal[1]) % group_order != (second_shares_of_a_deal[2] - second_shares_of_a_deal[1]) % group_order,
               f"{name}: the coefficient above the constant term of the polynomial is fresh in every deal")
  _handle_of_the_first_round_one, first_round_one_commitment = core.make_round_one(1, shares[1])
  _handle_of_the_second_round_one, second_round_one_commitment = core.make_round_one(1, shares[1])
  # The hiding and the binding commitment are compared ONE BY ONE: comparing the whole commitments let a constant hiding randomness pass (the binding nonce alone made the commitments differ; found by the
  # mutation meta-test, `frost_the_hiding_randomness_is_a_constant`), and a hiding nonce that repeats is a nonce reuse
  require_that(first_round_one_commitment.hiding_nonce_commitment_octets != second_round_one_commitment.hiding_nonce_commitment_octets,
               f"{name}: two round ones of one participant make two different hiding commitments (the hiding nonce is fresh)")
  require_that(first_round_one_commitment.binding_nonce_commitment_octets != second_round_one_commitment.binding_nonce_commitment_octets,
               f"{name}: two round ones of one participant make two different binding commitments (the binding nonce is fresh)")
  require_that(first_round_one_commitment.hiding_nonce_commitment_octets != first_round_one_commitment.binding_nonce_commitment_octets, f"{name}: the hiding and the binding commitment of one round one differ")
  cases += 6

  # ---- round two and the share check with a list that is malformed
  fresh_nonce_handle_1, fresh_commitment_1 = core.make_round_one(1, shares[1])
  list_with_the_fresh_commitment = [fresh_commitment_1, commitment_list[1], commitment_list[2]]  # participants 1, 3 and 5

  def round_two_with(commitments: List[Any], group_key_octets: bytes = group_public_key_octets, minimum_participants: Optional[int] = 3) -> Callable[[], Any]:
    return lambda: core.make_round_two_signature_share(1, shares[1], group_key_octets, fresh_nonce_handle_1, message_octets, commitments, minimum_participants)

  require_that(describe_whether_the_call_raised_a_type_error(lambda: core.make_round_two_signature_share(1, shares[1], group_public_key_octets, fresh_nonce_handle_1, "a text, not octets",
                                                                                                         list_with_the_fresh_commitment, 3)), f"{name}: round two raises a TypeError for a message that is a text")
  cases += 1
  require_the_refusal(round_two_with([]), "commitment_list_empty", f"{name}: an empty list of commitments is refused")
  require_the_refusal(round_two_with([], minimum_participants=None), "commitment_list_empty", f"{name}: an empty list is refused as empty also when no threshold is given")
  for bad_identifier in (0, 2 ** 32, -3, True, "3", 2.5):
    list_with_a_bad_identifier = [fresh_commitment_1, approval_helpers.RoundOneCommitment(bad_identifier, commitment_list[1].hiding_nonce_commitment_octets, commitment_list[1].binding_nonce_commitment_octets),
                                  commitment_list[2]]
    require_the_refusal(round_two_with(list_with_a_bad_identifier), "identifier_invalid", f"{name}: a commitment list with the identifier {bad_identifier!r} is refused")
  cases += 2 + 6
  for case in approval_helpers.oracle_group_element_encodings_that_frost_must_refuse():
    list_with_a_bad_hiding_commitment = [fresh_commitment_1, approval_helpers.RoundOneCommitment(3, case.encoded_octets, commitment_list[1].binding_nonce_commitment_octets), commitment_list[2]]
    list_with_a_bad_binding_commitment = [fresh_commitment_1, approval_helpers.RoundOneCommitment(3, commitment_list[1].hiding_nonce_commitment_octets, case.encoded_octets), commitment_list[2]]
    require_the_refusal(round_two_with(list_with_a_bad_hiding_commitment), case.reason_code_of_the_refusal, f"{name}: {case.what_it_is} as a hiding commitment is refused")
    require_the_refusal(round_two_with(list_with_a_bad_binding_commitment), case.reason_code_of_the_refusal, f"{name}: {case.what_it_is} as a binding commitment is refused")
    require_the_refusal(round_two_with(list_with_the_fresh_commitment, group_key_octets=case.encoded_octets), case.reason_code_of_the_refusal, f"{name}: {case.what_it_is} as the group public key is refused")
    require_the_refusal(lambda: core.verify_one_signature_share(3, case.encoded_octets, signature_shares[3], commitment_list, group_public_key_octets, message_octets), case.reason_code_of_the_refusal,
                        f"{name}: {case.what_it_is} as the public key of a participant is refused by the share check")
    cases += 4
  require_the_refusal(lambda: core.verify_one_signature_share(2, group_information.public_key_octets_of_each_participant_by_identifier[2], signature_shares[3], commitment_list, group_public_key_octets,
                                                              message_octets), "identifier_not_among_the_participants", f"{name}: the share check refuses a participant who is not in the list of commitments")
  for non_canonical_share in (signature_shares[3] + group_order, -1):
    require_that(core.verify_one_signature_share(3, public_key_octets_of_participant_3, non_canonical_share, commitment_list, group_public_key_octets, message_octets) is False,
                 f"{name}: the share check does not accept a signature share that is not a canonical scalar ({'the honest share plus the group order' if non_canonical_share > 0 else 'minus one'})")
    shares_with_one_not_canonical = {**signature_shares, 3: non_canonical_share}
    require_the_refusal(lambda: core.aggregate(group_information, commitment_list, message_octets, shares_with_one_not_canonical), "scalar_not_canonical",
                        f"{name}: the aggregate refuses a signature share that is not a canonical scalar")
  require_that(core.find_the_identifiers_whose_signature_shares_are_invalid(group_information, commitment_list, message_octets, {**signature_shares, 3: signature_shares[3] + group_order}) == [3],
               f"{name}: the share check names the participant whose share is the honest one plus the group order")
  require_that(core.find_the_identifiers_whose_signature_shares_are_invalid(group_information, commitment_list, message_octets, dict(signature_shares)) == [],
               f"{name}: the share check names nobody when every share is honest")
  shares_given_in_descending_order_with_two_wrong = {5: (signature_shares[5] + 1) % group_order, 3: signature_shares[3], 1: (signature_shares[1] + 1) % group_order}
  require_that(core.find_the_identifiers_whose_signature_shares_are_invalid(group_information, commitment_list, message_octets, shares_given_in_descending_order_with_two_wrong) == [1, 5],
               f"{name}: the culprits are named in ascending order of their identifiers whatever the order in which the shares were given")
  cases += 1 + 2 + 2 + 1 + 1 + 1

  # ---- the cofactored equation of RFC 9591: what it refuses, and the one thing that it accepts and the standard verifiers refuse
  response_plus_the_group_order = honest_signature[:32] + (int.from_bytes(honest_signature[32:], "little") + group_order).to_bytes(32, "little")
  require_that(not core.verify_with_the_cofactored_equation(group_public_key_octets, message_octets, response_plus_the_group_order),
               f"{name}: the cofactored equation refuses a signature whose response is the honest one plus the group order")
  require_that(not approval_helpers.verify_an_ed25519_signature_with_the_cryptography_package(group_public_key_octets, message_octets, response_plus_the_group_order) and
               approval_helpers.verify_ed25519_signatures_with_the_standard_crypto_module_of_node([(group_public_key_octets, message_octets, response_plus_the_group_order)]) == [False],
               f"{name}: the two standard verifiers refuse it too (so the refusal is the standard's)")
  for description, damaged_key, damaged_signature in (
      ("a signature of 63 octets", group_public_key_octets, honest_signature[:63]), ("a signature of 65 octets", group_public_key_octets, honest_signature + b"\x00"),
      ("no signature", group_public_key_octets, b""), ("a public key of 31 octets", group_public_key_octets[:31], honest_signature),
      ("a public key of 33 octets", group_public_key_octets + b"\x00", honest_signature)):
    require_that(core.verify_with_the_cofactored_equation(damaged_key, message_octets, damaged_signature) is False, f"{name}: the cofactored equation answers False for {description} (it never raises)")
  for case in approval_helpers.oracle_group_element_encodings_that_frost_must_refuse():
    if len(case.encoded_octets) != 32 or case.reason_code_of_the_refusal != "point_encoding_invalid":
      continue
    require_that(core.verify_with_the_cofactored_equation(case.encoded_octets, message_octets, honest_signature) is False,
                 f"{name}: the cofactored equation answers False for a public key that is {case.what_it_is} (it never raises)")
    require_that(core.verify_with_the_cofactored_equation(group_public_key_octets, message_octets, case.encoded_octets + honest_signature[32:]) is False,
                 f"{name}: the cofactored equation answers False for a commitment R that is {case.what_it_is} (it never raises)")
    cases += 2
  torsion_public_key_octets, torsion_signature_octets = approval_helpers.oracle_make_an_ed25519_signature_whose_commitment_has_a_component_of_order_eight(
    12345678901234567890123456789, 98765432109876543210987654321, message_octets)
  require_that(core.verify_with_the_cofactored_equation(torsion_public_key_octets, message_octets, torsion_signature_octets),
               f"{name}: the cofactored equation [8][z]B = [8]R + [8][c]PK accepts a signature whose R has a component of order 8 (RFC 9591 Section 6.1: this is what its verification is)")
  require_that(not core.verify_with_the_cofactored_equation(torsion_public_key_octets, message_octets + b"x", torsion_signature_octets),
               f"{name}: and it refuses that signature for another message (the acceptance is not vacuous)")
  require_that(not approval_helpers.verify_an_ed25519_signature_with_the_cryptography_package(torsion_public_key_octets, message_octets, torsion_signature_octets) and
               approval_helpers.verify_ed25519_signatures_with_the_standard_crypto_module_of_node([(torsion_public_key_octets, message_octets, torsion_signature_octets)]) == [False],
               f"{name}: the two standard verifiers refuse the signature with the torsion component (the equation without the cofactor): a service uses a standard verifier, as form 2 says")
  cases += 1 + 1 + 5 + 3
  return cases


def run_check_5_refusals_of_the_threshold_signature_in_both_languages(libraries: Dict[str, Any], evidence: Dict[str, Any]) -> None:
  print_check_banner(5, "form 2 refusals, the same in both languages: fewer than t signers, a coordinator that lowers the threshold, corrupt shares (culprits named), another message, commitments, nonces, mixed dealers")
  group_order = GROUP_ORDER_OF_ED25519_AS_WRITTEN_IN_RFC_8032
  message_octets = approval_helpers.oracle_message_that_the_approvers_sign(ACTION_TEXT, NICKNAME_USED_FOR_THE_MESSAGES_OF_THE_FROST_RUNS, SERVICE_ORIGIN, NOW + 3600)
  other_message_octets = approval_helpers.oracle_message_that_the_approvers_sign(OTHER_ACTION_TEXT, NICKNAME_USED_FOR_THE_MESSAGES_OF_THE_FROST_RUNS, SERVICE_ORIGIN, NOW + 3600)
  cases_run = 0
  for core in (libraries["frost_python"], libraries["frost_javascript"]):
    dealer_core = libraries["frost_javascript"] if core is libraries["frost_python"] else libraries["frost_python"]
    name = core.language_name
    group_information, shares = dealer_core.deal(3, 5)
    other_group_information, other_shares = dealer_core.deal(3, 5)
    for identifier, share in list(shares.items()) + list(other_shares.items()):
      remember_a_secret_for_the_secret_scan(libraries, f"FROST share {identifier} of a group dealt for check 5", share)

    # (a) honest: the baseline that every refusal below is measured against
    commitment_list, signature_shares, _nonces = run_both_rounds_by_hand(core, group_information, shares, [1, 3, 5], message_octets)
    honest_signature = core.aggregate(group_information, commitment_list, message_octets, signature_shares)
    require_that(approval_helpers.verify_an_ed25519_signature_with_the_cryptography_package(group_information.group_public_key_octets, message_octets, honest_signature),
                 f"{name}: the honest run of signers 1, 3 and 5 verifies under the cryptography package")
    require_that(core.find_the_identifiers_whose_signature_shares_are_invalid(group_information, commitment_list, message_octets, signature_shares) == [],
                 f"{name}: the share check names nobody in the honest run")
    cases_run += 1

    # (f) a signature over another message
    for verifier_name, verdict in (
        ("the cryptography package", approval_helpers.verify_an_ed25519_signature_with_the_cryptography_package(group_information.group_public_key_octets, other_message_octets, honest_signature)),
        ("Node", approval_helpers.verify_ed25519_signatures_with_the_standard_crypto_module_of_node([(group_information.group_public_key_octets, other_message_octets, honest_signature)])[0]),
        ("the python cofactored equation", libraries["frost_python"].verify_with_the_cofactored_equation(group_information.group_public_key_octets, other_message_octets, honest_signature)),
        ("the javascript cofactored equation", libraries["frost_javascript"].verify_with_the_cofactored_equation(group_information.group_public_key_octets, other_message_octets, honest_signature))):
      require_that(verdict is False, f"{name}: {verifier_name} refuses the honest signature for another message")
    cases_run += 1

    # (b) a corrupt signature share: the aggregate is refused AND the share check names the culprit (both libraries name the same one)
    corrupt_shares = dict(signature_shares)
    corrupt_shares[3] = (corrupt_shares[3] + 1) % group_order
    require_the_refusal(lambda: core.aggregate(group_information, commitment_list, message_octets, corrupt_shares), "aggregate_signature_does_not_verify",
                        f"{name}: the aggregate of a run with a corrupt share is refused")
    for judge_core in (libraries["frost_python"], libraries["frost_javascript"]):
      require_that(judge_core.find_the_identifiers_whose_signature_shares_are_invalid(group_information, commitment_list, message_octets, corrupt_shares) == [3],
                   f"{name} made the run; {judge_core.language_name}'s share check names participant 3 and nobody else")
    require_that(not core.verify_one_signature_share(3, group_information.public_key_octets_of_each_participant_by_identifier[3], corrupt_shares[3], commitment_list,
                                                     group_information.group_public_key_octets, message_octets), f"{name}: the single share check refuses the corrupt share of participant 3")
    require_that(core.verify_one_signature_share(1, group_information.public_key_octets_of_each_participant_by_identifier[1], corrupt_shares[1], commitment_list,
                                                 group_information.group_public_key_octets, message_octets), f"{name}: and accepts the honest share of participant 1")
    cases_run += 1

    # (c) two corrupt shares: both culprits are named
    two_corrupt_shares = dict(signature_shares)
    two_corrupt_shares[1] = (two_corrupt_shares[1] + 7) % group_order
    two_corrupt_shares[5] = (two_corrupt_shares[5] + 11) % group_order
    require_that(core.find_the_identifiers_whose_signature_shares_are_invalid(group_information, commitment_list, message_octets, two_corrupt_shares) == [1, 5], f"{name}: two culprits are both named")
    cases_run += 1

    # (d) fewer than t: two signers of a 3-of-5 group
    nonce_handle_1, commitment_1 = core.make_round_one(1, shares[1])
    nonce_handle_2, commitment_2 = core.make_round_one(2, shares[2])
    require_the_refusal(lambda: core.make_round_two_signature_share(1, shares[1], group_information.group_public_key_octets, nonce_handle_1, message_octets, [commitment_1, commitment_2], 3),
                        "fewer_participants_than_the_threshold", f"{name}: a signer refuses to sign when the commitment list holds fewer than t participants")
    for signing_library in (libraries["python"], libraries["javascript"]):
      require_the_refusal(lambda: signing_library.sign_a_message_with_the_given_signers_in_one_process(group_information, shares, [1, 2], message_octets), "fewer_participants_than_the_threshold",
                          f"{name} group, {signing_library.language_name}: the R12 function refuses two signers of a 3-of-5 group")
    cases_run += 1

    # (e) a coordinator that LOWERS the threshold so that two signers go ahead: the signature shares are made, and the aggregate does not verify (two points cannot rebuild a degree-2 secret)
    lowered_group_information = approval_helpers.GroupInformation(2, group_information.maximum_participants, group_information.group_public_key_octets,
                                                                  group_information.public_key_octets_of_each_participant_by_identifier)
    lowered_commitment_list, lowered_signature_shares, _lowered_nonces = run_both_rounds_by_hand(core, lowered_group_information, shares, [1, 2], message_octets)
    require_the_refusal(lambda: core.aggregate(lowered_group_information, lowered_commitment_list, message_octets, lowered_signature_shares), "aggregate_signature_does_not_verify",
                        f"{name}: two signers of a 3-of-5 group cannot make a valid signature even when the coordinator lowers the threshold to 2")
    # Every one of the two shares is correct on its own (z_i G = D_i + rho_i E_i + c lambda_i PK_i holds for the lambda_i of the list that the signer was given), so the share check names NOBODY:
    # nobody cheated except the coordinator that lowered the threshold, and only the aggregate shows it (two points cannot rebuild a polynomial of degree 2).
    require_that(core.find_the_identifiers_whose_signature_shares_are_invalid(lowered_group_information, lowered_commitment_list, message_octets, lowered_signature_shares) == [],
                 f"{name}: each of the two shares is correct on its own, so the share check names nobody (the failure is the lowered threshold, not a corrupt share)")
    cases_run += 1

    # (g) an own commitment missing or changed, and nonces used twice (all refused BEFORE a signature share is output)
    nonce_handle_3, commitment_3 = core.make_round_one(3, shares[3])
    nonce_handle_5, commitment_5 = core.make_round_one(5, shares[5])
    require_the_refusal(lambda: core.make_round_two_signature_share(3, shares[3], group_information.group_public_key_octets, nonce_handle_3, message_octets, [commitment_1, commitment_2, commitment_5], 3),
                        "own_commitment_missing", f"{name}: a signer whose own commitment is not in the list refuses")
    changed_commitment_3 = approval_helpers.RoundOneCommitment(3, commitment_5.hiding_nonce_commitment_octets, commitment_3.binding_nonce_commitment_octets)
    require_the_refusal(lambda: core.make_round_two_signature_share(3, shares[3], group_information.group_public_key_octets, nonce_handle_3, message_octets,
                                                                    [commitment_1, changed_commitment_3, commitment_5], 3), "own_commitment_differs",
                        f"{name}: a signer whose commitment was changed in the list refuses")
    list_of_three = [commitment_1, commitment_3, commitment_5]
    first_share_of_the_nonces = core.make_round_two_signature_share(3, shares[3], group_information.group_public_key_octets, nonce_handle_3, message_octets, list_of_three, 3)
    require_that(isinstance(first_share_of_the_nonces, int), f"{name}: the signer signs once when the list is right (the refusals above did not use up its nonces)")
    require_the_refusal(lambda: core.make_round_two_signature_share(3, shares[3], group_information.group_public_key_octets, nonce_handle_3, other_message_octets, list_of_three, 3),
                        "nonces_already_used", f"{name}: the same nonces never sign a second message (RFC 9591 Section 5.2: reuse would reveal the secret share)")
    cases_run += 1

    # (h) an unsorted list and a list with a repeated identifier
    nonce_handle_1b, commitment_1b = core.make_round_one(1, shares[1])
    require_the_refusal(lambda: core.make_round_two_signature_share(1, shares[1], group_information.group_public_key_octets, nonce_handle_1b, message_octets, [commitment_5, commitment_1b, commitment_3], 3),
                        "commitment_list_not_sorted_by_identifier", f"{name}: a commitment list that is not sorted by identifier is refused")
    require_the_refusal(lambda: core.make_round_two_signature_share(1, shares[1], group_information.group_public_key_octets, nonce_handle_1b, message_octets, [commitment_1b, commitment_3, commitment_3], 3),
                        "participants_not_distinct", f"{name}: a commitment list with a repeated identifier is refused")
    # Both refusals above must come BEFORE the nonces are used up (the library says so): the same nonces then sign once with a right list. Without this row a repeated identifier that the list check misses is
    # still refused later by the interpolation (same reason code) but AFTER the nonces were taken, and nothing showed it (found by the mutation meta-test, `frost_a_list_may_repeat_a_participant`)
    require_that(isinstance(core.make_round_two_signature_share(1, shares[1], group_information.group_public_key_octets, nonce_handle_1b, message_octets, [commitment_1b, commitment_3, commitment_5], 3), int),
                 f"{name}: the signer whose lists were refused (not sorted, a repeated identifier) signs once with a right list: a refused list does not use up the nonces")
    cases_run += 1

    # (i) the shares of two different dealers mixed: participant 2's share comes from the other group; the culprit is named
    mixed_commitment_list, mixed_signature_shares, _mixed_nonces = run_both_rounds_by_hand(
      core, group_information, {1: shares[1], 2: other_shares[2], 3: shares[3]}, [1, 2, 3], message_octets)
    require_the_refusal(lambda: core.aggregate(group_information, mixed_commitment_list, message_octets, mixed_signature_shares), "aggregate_signature_does_not_verify",
                        f"{name}: the aggregate of shares of two different dealers is refused")
    require_that(core.find_the_identifiers_whose_signature_shares_are_invalid(group_information, mixed_commitment_list, message_octets, mixed_signature_shares) == [2],
                 f"{name}: the share check names participant 2, whose share came from another dealer")
    cases_run += 1

    # (j) signature shares that do not match the participants of the commitment list
    require_the_refusal(lambda: core.aggregate(group_information, commitment_list, message_octets, {1: signature_shares[1], 3: signature_shares[3]}), "shares_do_not_match_the_participants",
                        f"{name}: an aggregate with a share missing is refused")
    require_the_refusal(lambda: core.aggregate(group_information, commitment_list, message_octets, {**signature_shares, 2: signature_shares[3]}), "shares_do_not_match_the_participants",
                        f"{name}: an aggregate with an extra share is refused")
    cases_run += 1

    # (k) malformed inputs: the dealer's parameters, round one, a commitment list that is empty or holds an invalid group element, the share check, the cofactored equation
    began_the_validation_cases = time.time()
    cases_run += run_the_validation_cases_of_the_frost_core(libraries, core, group_information, shares, commitment_list, signature_shares, honest_signature, message_octets)
    print(f"      {name}: the validation cases of the core ran in {time.time() - began_the_validation_cases:.1f} s")
    print(f"      {name}: the refusals ran with a dealer in the other language")
  evidence["number_of_groups_of_refusal_cases_run"] = cases_run


# ------------------------------------------------------------------------------------------------------------------------------------ checks 6 and 7: form 2 used with a real R1 presentation

def run_check_6_the_use_of_an_approval_with_a_real_r1_presentation(libraries: Dict[str, Any], evidence: Dict[str, Any]) -> None:
  print_check_banner(6, "form 2: an agent uses the approvers' threshold signature with a real R1 presentation; accepted in both languages, and every refusal has its own reason code")
  agents_world = libraries["agents_world"]
  agent_secret = agents_world.secrets_by_position[POSITION_IN_THE_AGENTS_LIST_OF_THE_AGENT]
  other_agent_secret = agents_world.secrets_by_position[POSITION_IN_THE_AGENTS_LIST_OF_THE_OTHER_AGENT]
  remember_a_secret_for_the_secret_scan(libraries, "the agent that uses the approval", agent_secret)
  remember_a_secret_for_the_secret_scan(libraries, "the other agent", other_agent_secret)
  not_after_unix_seconds = NOW + 3600
  group_information, shares = libraries["frost_python"].deal(2, 3)
  other_group_information, _other_shares = libraries["frost_javascript"].deal(2, 3)
  for identifier, share in shares.items():
    remember_a_secret_for_the_secret_scan(libraries, f"FROST share {identifier} of the approvers of check 6", share)
  group_public_key_octets = group_information.group_public_key_octets

  agent_nickname_python = libraries["python"].compute_the_nickname_of_an_agent_at_a_service(agent_secret, SERVICE_ORIGIN)
  agent_nickname_javascript = libraries["javascript"].compute_the_nickname_of_an_agent_at_a_service(agent_secret, SERVICE_ORIGIN)
  require_that(agent_nickname_python == agent_nickname_javascript, "both languages compute the same nickname of the agent at the service")
  other_agent_nickname = libraries["python"].compute_the_nickname_of_an_agent_at_a_service(other_agent_secret, SERVICE_ORIGIN)
  require_that(other_agent_nickname != agent_nickname_python, "two agents have two nicknames at the service")
  message_octets = libraries["python"].make_the_message_that_the_approvers_sign(ACTION_TEXT, agent_nickname_python, SERVICE_ORIGIN, not_after_unix_seconds)
  require_that(message_octets == approval_helpers.oracle_message_that_the_approvers_sign(ACTION_TEXT, agent_nickname_python, SERVICE_ORIGIN, not_after_unix_seconds),
               "the message that the approvers sign is the oracle's")
  signature_made_by_javascript_signers = libraries["javascript"].sign_a_message_with_the_given_signers_in_one_process(group_information, shares, [1, 3], message_octets)
  signature_made_by_python_signers = libraries["python"].sign_a_message_with_the_given_signers_in_one_process(group_information, shares, [2, 3], message_octets)
  for signature_octets in (signature_made_by_javascript_signers, signature_made_by_python_signers):
    require_that(approval_helpers.verify_an_ed25519_signature_with_the_cryptography_package(group_public_key_octets, message_octets, signature_octets), "the approvers' signature verifies as a plain Ed25519 signature")
  node_verdicts = approval_helpers.verify_ed25519_signatures_with_the_standard_crypto_module_of_node(
    [(group_public_key_octets, message_octets, signature_made_by_javascript_signers), (group_public_key_octets, message_octets, signature_made_by_python_signers)])
  require_that(node_verdicts == [True, True], "Node accepts both of the approvers' signatures", f"{node_verdicts}")

  def make_the_presentation(creator: Any, secret_scalar: int, signature_octets: bytes, fresh: str, action_text: str = ACTION_TEXT) -> Dict[str, Any]:
    presentation = creator.create_the_presentation_that_uses_an_approval(agents_world, secret_scalar, SERVICE_ORIGIN, action_text, signature_octets, fresh, NOW)
    remember_a_text_for_the_secret_scan(libraries, presentation)
    return presentation

  def verify_in(verifier: Any, registry: Any, presentation: Any, fresh: str, signature_octets: bytes, action_text: str = ACTION_TEXT, service_origin: str = SERVICE_ORIGIN, claimed_nickname: str = "",
                key_octets: Any = None, not_after: Any = not_after_unix_seconds, now: int = NOW, nickname_period: Optional[str] = None) -> Any:
    return verifier.verify_the_use_of_a_threshold_approval(registry, agents_world, key_octets or group_public_key_octets, action_text, signature_octets, claimed_nickname or agent_nickname_python,
                                                           service_origin, not_after, presentation, fresh, now, nickname_period=nickname_period)

  # honest: a presentation made by one language is verified by BOTH (each with a registry of its own)
  honest_cases = []
  for creator, signature_octets in ((libraries["python"], signature_made_by_javascript_signers), (libraries["javascript"], signature_made_by_python_signers)):
    fresh = make_a_random_fresh_challenge_wire_text_for_a_service()
    presentation = make_the_presentation(creator, agent_secret, signature_octets, fresh)
    require_that(presentation["challenge"] == approval_helpers.oracle_challenge_that_covers_the_use_of_an_approval(fresh, ACTION_TEXT, signature_octets),
                 f"the presentation made in {creator.language_name} answers the oracle's covering challenge")
    require_that(presentation["nickname"] == agent_nickname_python, f"the nickname that the presentation made in {creator.language_name} shows is the one the agent computed on its own")
    require_that(presentation["scope"] == f"airs-ticket-v1|{SERVICE_ORIGIN}|threshold-approval", "the presentation shows the scope of the service and the period 'threshold-approval'")
    registries = {}
    for verifier in (libraries["python"], libraries["javascript"]):
      registries[verifier.language_name] = verifier.make_a_challenge_registry()
      verdict = verify_in(verifier, registries[verifier.language_name], presentation, fresh, signature_octets)
      require_that(verdict.is_accepted and verdict.reason_code is None and verdict.agent_nickname_wire_text == agent_nickname_python,
                   f"{verifier.language_name} accepts the use of the approval (presentation made in {creator.language_name})", f"{verdict}")
    honest_cases.append((creator, signature_octets, presentation, fresh, registries))
  print("      both approvals (signers and agent in different languages) were accepted by the Python and by the JavaScript service")

  creator, signature_octets, presentation, fresh, registries = honest_cases[0]
  expected_outcomes_without_a_new_presentation = [
    ("an_expired_approval", dict(now=not_after_unix_seconds + 1), "approval_expired"),
    ("an_approval_used_for_another_action", dict(action_text=OTHER_ACTION_TEXT), "approval_signature_invalid"),
    ("an_approval_used_at_another_service", dict(service_origin=OTHER_SERVICE_ORIGIN), "approval_signature_invalid"),
    ("a_signature_of_another_groups_key", dict(key_octets=other_group_information.group_public_key_octets), "approval_signature_invalid"),
    ("the_nickname_of_another_agent_claimed", dict(claimed_nickname=other_agent_nickname), "approval_signature_invalid"),
    ("a_different_expiry_claimed", dict(not_after=not_after_unix_seconds + 1), "approval_signature_invalid"),
    ("a_proof_under_an_old_challenge", dict(fresh_override=make_a_random_fresh_challenge_wire_text_for_a_service()), "challenge_mismatch"),
    # inputs that are malformed in themselves (found by the mutation meta-test: none of them had a case, so the checks that refuse them could be taken out unseen)
    ("a_service_origin_that_is_not_an_origin", dict(service_origin="service.example"), "approval_message_malformed"),
    ("a_nickname_that_is_not_a_field_element_text", dict(claimed_nickname="0x12"), "approval_message_malformed"),
    ("an_expiry_that_is_the_boolean_true", dict(not_after=True), "approval_message_malformed"),
    ("a_negative_expiry", dict(not_after=-1), "approval_message_malformed"),
    ("an_expiry_of_two_to_the_53", dict(not_after=2 ** 53), "approval_message_malformed"),
    ("an_expiry_that_is_a_fraction", dict(not_after=1.5), "approval_message_malformed"),
    ("an_expiry_that_is_a_text", dict(not_after="5"), "approval_message_malformed"),
    ("a_signature_that_is_a_text_of_64_characters", dict(signature_override="x" * 64), "approval_signature_invalid"),
    ("a_signature_of_65_octets", dict(signature_override=signature_octets + b"\x00"), "approval_signature_invalid"),
    ("a_group_key_that_is_a_text_of_32_characters", dict(key_octets="x" * 32), "approval_signature_invalid"),
    ("a_group_key_of_31_octets", dict(key_octets=group_public_key_octets[:31]), "approval_signature_invalid")]
  for case_name, changes, expected_reason in expected_outcomes_without_a_new_presentation:
    for verifier in (libraries["python"], libraries["javascript"]):
      changes_for_the_call = dict(changes)
      used_fresh = changes_for_the_call.pop("fresh_override", fresh)
      used_signature = changes_for_the_call.pop("signature_override", signature_octets)
      verdict = verify_in(verifier, verifier.make_a_challenge_registry(), presentation, used_fresh, used_signature, **changes_for_the_call)
      require_that(not verdict.is_accepted and verdict.reason_code == expected_reason, f"{verifier.language_name}: {case_name}", f"got {verdict}, expected {expected_reason}")
  for case_name, damaged_signature in (("a_signature_with_one_bit_changed", bytes([signature_octets[0] ^ 1]) + signature_octets[1:]), ("a_signature_that_is_too_short", signature_octets[:63])):
    for verifier in (libraries["python"], libraries["javascript"]):
      verdict = verify_in(verifier, verifier.make_a_challenge_registry(), presentation, fresh, damaged_signature)
      require_that(not verdict.is_accepted and verdict.reason_code == "approval_signature_invalid", f"{verifier.language_name}: {case_name}", f"got {verdict}")
  # the same presentation again, at the service that already accepted it: the challenge was used
  for verifier in (libraries["python"], libraries["javascript"]):
    verdict = verify_in(verifier, registries[verifier.language_name], presentation, fresh, signature_octets)
    require_that(not verdict.is_accepted and verdict.reason_code == "challenge_already_used", f"{verifier.language_name}: the same presentation a second time at the same service", f"got {verdict}")
  print(f"      {len(expected_outcomes_without_a_new_presentation) + 3} refusals without a new presentation, each with its own reason code, the same in both languages")

  # ANOTHER AGENT uses the approval: the proof is valid, the nickname is not the one the approvers named
  fresh_of_the_other_agent = make_a_random_fresh_challenge_wire_text_for_a_service()
  presentation_of_the_other_agent = make_the_presentation(libraries["javascript"], other_agent_secret, signature_octets, fresh_of_the_other_agent)
  require_that(presentation_of_the_other_agent["nickname"] == other_agent_nickname, "the other agent's presentation shows its own nickname")
  for verifier in (libraries["python"], libraries["javascript"]):
    verdict = verify_in(verifier, verifier.make_a_challenge_registry(), presentation_of_the_other_agent, fresh_of_the_other_agent, signature_octets)
    require_that(not verdict.is_accepted and verdict.reason_code == "agent_is_not_the_one_approved",
                 f"{verifier.language_name}: another agent cannot use the approval (its proof is valid, its nickname is not the approved one)", f"got {verdict}")
  print("      another agent with a valid proof is refused with `agent_is_not_the_one_approved` in both languages")

  # the expiry is the last second of validity: in the very second of the expiry the approval is accepted, one second later it is not (found by the mutation meta-test: `now > expiry` written `now >= expiry` went unseen)
  for verifier in (libraries["python"], libraries["javascript"]):
    verdict = verify_in(verifier, verifier.make_a_challenge_registry(), presentation, fresh, signature_octets, now=not_after_unix_seconds)
    require_that(verdict.is_accepted and verdict.reason_code is None, f"{verifier.language_name}: an approval is accepted in the very second of its expiry", f"{verdict}")
  print("      an approval is accepted in the very second of its expiry and refused one second later, in both languages")

  # a service that scopes its nicknames by another period than the default one: the approvers sign THAT nickname, the agent's presentation shows the scope of THAT period (made in each language), both
  # services accept it when they know the period, and refuse it with their own reason when they use the default period (found by the mutation meta-test: the period was never given to any function)
  name_of_another_period = "daily-2026-12-17"
  nickname_of_the_other_period = libraries["python"].compute_the_nickname_of_an_agent_at_a_service(agent_secret, SERVICE_ORIGIN, name_of_another_period)
  require_that(libraries["javascript"].compute_the_nickname_of_an_agent_at_a_service(agent_secret, SERVICE_ORIGIN, name_of_another_period) == nickname_of_the_other_period,
               "both languages compute the same nickname of the agent for another period")
  require_that(nickname_of_the_other_period != agent_nickname_python, "the nickname of another period is another nickname")
  message_of_the_other_period = libraries["python"].make_the_message_that_the_approvers_sign(ACTION_TEXT, nickname_of_the_other_period, SERVICE_ORIGIN, not_after_unix_seconds)
  signature_of_the_other_period = libraries["python"].sign_a_message_with_the_given_signers_in_one_process(group_information, shares, [1, 2], message_of_the_other_period)
  for creator_of_the_other_period in (libraries["python"], libraries["javascript"]):
    fresh_of_the_other_period = make_a_random_fresh_challenge_wire_text_for_a_service()
    presentation_of_the_other_period = creator_of_the_other_period.create_the_presentation_that_uses_an_approval(
      agents_world, agent_secret, SERVICE_ORIGIN, ACTION_TEXT, signature_of_the_other_period, fresh_of_the_other_period, NOW, nickname_period=name_of_another_period)
    remember_a_text_for_the_secret_scan(libraries, presentation_of_the_other_period)
    require_that(presentation_of_the_other_period["scope"] == f"airs-ticket-v1|{SERVICE_ORIGIN}|{name_of_another_period}" and presentation_of_the_other_period["nickname"] == nickname_of_the_other_period,
                 f"the presentation made in {creator_of_the_other_period.language_name} shows the scope and the nickname of the other period")
    for verifier in (libraries["python"], libraries["javascript"]):
      verdict = verify_in(verifier, verifier.make_a_challenge_registry(), presentation_of_the_other_period, fresh_of_the_other_period, signature_of_the_other_period,
                          claimed_nickname=nickname_of_the_other_period, nickname_period=name_of_another_period)
      require_that(verdict.is_accepted and verdict.agent_nickname_wire_text == nickname_of_the_other_period,
                   f"{verifier.language_name}: the use of the approval for another period is accepted when the service names the period (presentation made in {creator_of_the_other_period.language_name})", f"{verdict}")
      verdict_with_the_default_period = verify_in(verifier, verifier.make_a_challenge_registry(), presentation_of_the_other_period, fresh_of_the_other_period, signature_of_the_other_period,
                                                  claimed_nickname=nickname_of_the_other_period)
      require_that(not verdict_with_the_default_period.is_accepted and verdict_with_the_default_period.reason_code == "scope_mismatch",
                   f"{verifier.language_name}: a service that uses the default period refuses the presentation of another period (its scope is not the service's)", f"{verdict_with_the_default_period}")
  print("      another period: the nickname, the presentation (made in each language) and the verdict of each service follow the period that is given; the default period refuses it")
  _STATE["check_6_values_for_check_7"] = {"signature_octets": signature_made_by_python_signers, "agent_secret": agent_secret, "message_octets": message_octets, "group_information": group_information,
                                          "shares": shares, "agent_nickname": agent_nickname_python, "group_public_key_octets": group_public_key_octets}
  evidence["the_use_of_an_approval_cases"] = {"accepted_in_both_languages": 2, "refused_without_a_new_presentation": len(expected_outcomes_without_a_new_presentation) + 3, "another_agent": 1}


def run_check_7_what_form_two_does_not_do(libraries: Dict[str, Any], evidence: Dict[str, Any]) -> None:
  print_check_banner(7, "form 2, what it does not do: the dealer holds every share and signs alone; an approval is not used up (the same signature is accepted again under a new challenge)")
  values = _STATE["check_6_values_for_check_7"]
  agents_world = libraries["agents_world"]
  # the dealer: it made every share, so it signs with any t of them and nobody else took part
  group_information = values["group_information"]
  dealers_message = approval_helpers.oracle_message_that_the_approvers_sign("an action that nobody approved", values["agent_nickname"], SERVICE_ORIGIN, NOW + 3600)
  dealers_signature = libraries["python"].sign_a_message_with_the_given_signers_in_one_process(group_information, values["shares"], [1, 2], dealers_message)
  require_that(approval_helpers.verify_an_ed25519_signature_with_the_cryptography_package(group_information.group_public_key_octets, dealers_message, dealers_signature),
               "the dealer, holding the shares, makes a signature that every standard verifier accepts as the approvers' (FROST key generation here is a dealer's, not a distributed one)")
  print("      the dealer signed an action nobody approved: the dealer is trusted with every approval (no distributed key generation)")
  # not used up: the signature of check 6 (made for the agent) is used a second time with a new challenge, in both languages
  for creator, verifier in ((libraries["python"], libraries["javascript"]), (libraries["javascript"], libraries["python"])):
    fresh = make_a_random_fresh_challenge_wire_text_for_a_service()
    presentation = creator.create_the_presentation_that_uses_an_approval(agents_world, values["agent_secret"], SERVICE_ORIGIN, ACTION_TEXT, values["signature_octets"], fresh, NOW)
    remember_a_text_for_the_secret_scan(libraries, presentation)
    verdict = verifier.verify_the_use_of_a_threshold_approval(verifier.make_a_challenge_registry(), agents_world, values["group_public_key_octets"], ACTION_TEXT, values["signature_octets"],
                                                              values["agent_nickname"], SERVICE_ORIGIN, NOW + 3600, presentation, fresh, NOW)
    require_that(verdict.is_accepted, f"{verifier.language_name}: the approval is accepted again under a new challenge (it is not used up: a service that must allow it once has to remember it)", f"{verdict}")
  print("      one approval accepted again by both languages under new challenges: the expiry is the only limit unless the service remembers the signature")
  evidence["limits_shown"] = ["the dealer signs alone", "an approval is not used up", "one party with two entries approves twice (check 3)"]


# ------------------------------------------------------------------------------------------------------------------------------------ check 8: nothing private, negative controls

def the_written_forms_of_a_secret(secret_scalar: int) -> List[str]:
  forms = [str(secret_scalar), format(secret_scalar, "x"), format(secret_scalar, "064x")]
  if secret_scalar < 2 ** 256:
    forms.append(secret_scalar.to_bytes(32, "little").hex())
  return forms


def run_check_8_nothing_private_in_the_text_and_the_negative_controls(libraries: Dict[str, Any], evidence: Dict[str, Any]) -> None:
  print_check_banner(8, "nothing private in any text, damaged rules refused in both languages, and the oracles and the standard verifiers are not vacuous")
  texts = [text.lower() for text in libraries["texts_to_scan"]]
  # the representations of shares and collectors in each language must not show a scalar either
  frost_python = libraries["frost_python"]
  sample_share = frost_python.core.FrostSigningShare(1, 123456789012345678901234567890123456789)
  texts.append(repr(sample_share).lower())
  require_that("123456789012345678901234567890123456789" not in repr(sample_share), "a Python signing share does not show its scalar when it is printed", repr(sample_share))
  # the representations of the secret NONCES and of a signing share, in both languages (found by the mutation meta-test: only the Python share was ever printed, and no JavaScript object was): the nonces
  # and the share of this test are known, so the scan can look for them in what `repr`, `str`, JSON.stringify, util.inspect and String show of each object
  test_share_scalar = 0x0a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcde  # TEST data, below the group order
  require_that(test_share_scalar < GROUP_ORDER_OF_ED25519_AS_WRITTEN_IN_RFC_8032, "the test share is a scalar")
  hiding_randomness_of_the_test = bytes(range(1, 33))
  binding_randomness_of_the_test = bytes(range(33, 65))
  libraries["secrets_to_scan_for"]["the share of the representation test"] = test_share_scalar
  for core in (frost_python, libraries["frost_javascript"]):
    nonce_handle, _commitment = core.make_round_one(1, test_share_scalar, hiding_randomness_of_the_test, binding_randomness_of_the_test)
    libraries["secrets_to_scan_for"][f"the hiding nonce made in {core.language_name}"] = core.nonce_from_randomness_and_share(hiding_randomness_of_the_test, test_share_scalar)
    libraries["secrets_to_scan_for"][f"the binding nonce made in {core.language_name}"] = core.nonce_from_randomness_and_share(binding_randomness_of_the_test, test_share_scalar)
    if core is frost_python:
      texts.extend([repr(nonce_handle).lower(), str(nonce_handle).lower()])
    else:
      texts.extend(text.lower() for text in core.session.show(nonce_handle).values())
  javascript_share_reference = libraries["javascript"].session.call("frost", "make_a_frost_signing_share", arguments=[1, approval_helpers.AsBigInt(test_share_scalar)],
                                                                    keep_the_object_result_in_node_and_return_its_reference=True)
  texts.extend(text.lower() for text in libraries["javascript"].session.show(javascript_share_reference).values())
  texts.append(repr(frost_python.core.FrostSigningShare(1, test_share_scalar)).lower())
  secrets_found = []
  for what_it_is, secret_scalar in libraries["secrets_to_scan_for"].items():
    for written_form in the_written_forms_of_a_secret(secret_scalar):
      if len(written_form) < 20:
        continue
      if any(written_form.lower() in text for text in texts):
        secrets_found.append(f"{what_it_is}: a written form of length {len(written_form)}")
  require_that(not secrets_found, "no presentation, share representation or collector text contains a written form of a secret or a share", f"{secrets_found}")
  print(f"      {len(texts)} texts (every presentation and representation of the run) scanned for {len(libraries['secrets_to_scan_for'])} secrets in up to four written forms each: none found")

  finance_world = libraries["finance_world"]
  damaged_rules = [
    ("an empty rule", "rule_malformed", ACTION_TEXT, {}, {"finance": finance_world}),
    ("a rule that asks for no approval", "rule_malformed", ACTION_TEXT, {"finance": 0}, {"finance": finance_world}),
    ("a rule that asks for 1001 approvals", "rule_malformed", ACTION_TEXT, {"finance": 1001}, {"finance": finance_world}),
    ("a rule with a count that is a text", "rule_malformed", ACTION_TEXT, {"finance": "2"}, {"finance": finance_world}),
    ("a rule with a role that has no list", "rule_malformed", ACTION_TEXT, {"finance": 1, "security": 1}, {"finance": finance_world}),
    ("a role with a capital letter", "role_malformed", ACTION_TEXT, {"Finance": 1}, {"Finance": finance_world}),
    ("a role of 41 octets", "role_malformed", ACTION_TEXT, {"r" * 41: 1}, {"r" * 41: finance_world}),
    ("an empty role", "role_malformed", ACTION_TEXT, {"": 1}, {"": finance_world}),
    ("an empty action", "action_malformed", "", {"finance": 1}, {"finance": finance_world}),
    ("an action of 8193 octets", "action_malformed", "a" * 8193, {"finance": 1}, {"finance": finance_world}),
    ("an action that is not well-formed Unicode", "action_malformed", "pay \ud800 now", {"finance": 1}, {"finance": finance_world}),
    # found by the mutation meta-test: none of these had a case
    ("a role with a letter that is not ASCII", "role_malformed", ACTION_TEXT, {"caf\u00e9": 1}, {"caf\u00e9": finance_world}),
    ("a role with an Arabic-Indic digit", "role_malformed", ACTION_TEXT, {"\u0661": 1}, {"\u0661": finance_world}),
    ("a role with an underscore", "role_malformed", ACTION_TEXT, {"fin_ance": 1}, {"fin_ance": finance_world}),
    ("a role with a space", "role_malformed", ACTION_TEXT, {"fin ance": 1}, {"fin ance": finance_world}),
    ("a role with a newline at its end", "role_malformed", ACTION_TEXT, {"finance\n": 1}, {"finance\n": finance_world}),
    ("a rule that asks for the boolean true", "rule_malformed", ACTION_TEXT, {"finance": True}, {"finance": finance_world}),
    ("a rule that asks for 2.5 approvals", "rule_malformed", ACTION_TEXT, {"finance": 2.5}, {"finance": finance_world}),
    ("a rule that asks for a negative number of approvals", "rule_malformed", ACTION_TEXT, {"finance": -1}, {"finance": finance_world}),
    ("an action of 8194 octets that has 4097 characters", "action_malformed", "\u00e9" * 4097, {"finance": 1}, {"finance": finance_world}),
    ("an action that is not text", "action_malformed", None, {"finance": 1}, {"finance": finance_world}),
    ("an action that is a number", "action_malformed", 12345, {"finance": 1}, {"finance": finance_world})]
  for description, expected_reason, action_text, rule, worlds_by_role in damaged_rules:
    for library in (libraries["python"], libraries["javascript"]):
      require_the_refusal(lambda: library.new_collector(action_text, rule, VERIFIER_ORIGIN, worlds_by_role), expected_reason, f"{library.language_name}: {description} is refused")
  print(f"      {len(damaged_rules)} damaged rules, roles and actions refused with the same reason by both libraries")
  # a role that is a number: Python is asked with a dictionary whose key is a number; JavaScript is asked with a Map (the keys of an object that is sent to JavaScript are texts, and the adapter of the
  # helpers sends a Map when a role is not a text). Before the mutation definitions of JavaScript were written only Python was asked, so that the text check of the role of the JavaScript recipe had no case.
  for library in (libraries["python"], libraries["javascript"]):
    require_the_refusal(lambda: library.new_collector(ACTION_TEXT, {5: 1}, VERIFIER_ORIGIN, {5: finance_world}), "role_malformed", f"{library.language_name}: a role that is a number is refused")
  # the edges that must be ACCEPTED (a limit one too low or too high, or a role of one character, must not be refused)
  accepted_rules = [
    ("a rule that asks for exactly 1000 approvals", ACTION_TEXT, {"finance": 1000}), ("a role of exactly 40 octets", ACTION_TEXT, {ROLE_OF_EXACTLY_FORTY_OCTETS: 1}),
    ("a role that is one digit", ACTION_TEXT, {"7": 1}), ("a role that is one hyphen", ACTION_TEXT, {"-": 1}),
    ("an action of exactly 8192 octets", "a" * 8192, {"finance": 1}), ("an action of one character", "x", {"finance": 1})]
  for description, action_text, rule in accepted_rules:
    for library in (libraries["python"], libraries["javascript"]):
      outcome = describe_what_the_call_does(lambda: library.new_collector(action_text, rule, VERIFIER_ORIGIN, {role_name: finance_world for role_name in rule}))
      require_that(outcome[0] == "ok", f"{library.language_name}: {description} is accepted", f"{outcome}")
  print(f"      {len(accepted_rules)} edges of the rule, the role and the action are accepted by both libraries")

  # the oracles are not vacuous: one letter of the action changes every derived value
  changed_digest = approval_helpers.oracle_action_digest_octets(OTHER_ACTION_TEXT)
  require_that(changed_digest != approval_helpers.oracle_action_digest_octets(ACTION_TEXT), "one digit of the action changes its digest")
  fresh = make_a_random_fresh_challenge_wire_text_for_a_service()
  require_that(approval_helpers.oracle_challenge_that_covers_an_approval(fresh, ACTION_TEXT, "finance") != approval_helpers.oracle_challenge_that_covers_an_approval(fresh, OTHER_ACTION_TEXT, "finance"),
               "one digit of the action changes the covering challenge")
  require_that(approval_helpers.oracle_challenge_that_covers_an_approval(fresh, ACTION_TEXT, "finance") != approval_helpers.oracle_challenge_that_covers_an_approval(fresh, ACTION_TEXT, "security"),
               "the role changes the covering challenge")
  require_that(approval_helpers.oracle_message_that_the_approvers_sign(ACTION_TEXT, NICKNAME_USED_FOR_THE_MESSAGES_OF_THE_FROST_RUNS, SERVICE_ORIGIN, NOW) !=
               approval_helpers.oracle_message_that_the_approvers_sign(ACTION_TEXT, NICKNAME_USED_FOR_THE_MESSAGES_OF_THE_FROST_RUNS, SERVICE_ORIGIN, NOW + 1), "the expiry changes the approvers' message")
  # the standard verifiers refuse a damaged signature (so that their acceptance above means something)
  values = _STATE["check_6_values_for_check_7"]
  damaged = bytes([values["signature_octets"][10] ^ 0x10]) + b""
  damaged_signature = values["signature_octets"][:10] + damaged + values["signature_octets"][11:]
  require_that(not approval_helpers.verify_an_ed25519_signature_with_the_cryptography_package(values["group_public_key_octets"], values["message_octets"], damaged_signature),
               "the cryptography package refuses a signature with one bit changed")
  require_that(approval_helpers.verify_ed25519_signatures_with_the_standard_crypto_module_of_node([(values["group_public_key_octets"], values["message_octets"], damaged_signature)]) == [False],
               "Node refuses a signature with one bit changed")
  print("      the oracles change with every input and both standard verifiers refuse a signature with one bit changed")
  evidence["number_of_damaged_rules_refused"] = len(damaged_rules)


CHECKS: List[Tuple[str, Callable[[Dict[str, Any], Dict[str, Any]], None]]] = [
  ("the oracles, the imports and the vector of RFC 9591 Appendix E.1", lambda libraries, evidence: run_check_1_the_oracles_the_imports_and_the_vector_of_rfc_9591(libraries, evidence)),
  ("form 1 with real presentations and every refusal", lambda libraries, evidence: run_check_2_form_one_with_real_presentations_and_every_refusal(libraries, evidence)),
  ("form 1: one party with two entries meets a rule of two alone", lambda libraries, evidence: run_check_3_form_one_one_party_with_two_entries_meets_a_rule_of_two_alone(libraries, evidence)),
  ("form 2: every subset of t signers makes a signature that two standard verifiers accept",
   lambda libraries, evidence: run_check_4_every_subset_of_t_signers_makes_a_signature_that_two_standard_verifiers_accept(libraries, evidence)),
  ("form 2: refusals in both languages", lambda libraries, evidence: run_check_5_refusals_of_the_threshold_signature_in_both_languages(libraries, evidence)),
  ("form 2: the use of an approval with a real R1 presentation", lambda libraries, evidence: run_check_6_the_use_of_an_approval_with_a_real_r1_presentation(libraries, evidence)),
  ("form 2: what it does not do", lambda libraries, evidence: run_check_7_what_form_two_does_not_do(libraries, evidence)),
  ("nothing private and the negative controls", lambda libraries, evidence: run_check_8_nothing_private_in_the_text_and_the_negative_controls(libraries, evidence)),
]


def main() -> None:
  require_that(len(CHECKS) == NUMBER_OF_CHECKS, "the list of checks has the number of checks that the banners say")
  evidence: Dict[str, Any] = {"gate": "C7.4 R12 collective approval", "number_of_checks": NUMBER_OF_CHECKS, "check_seconds": {}}
  began = time.time()
  try:
    libraries = get_the_libraries_and_worlds()
    for _index, (name, check) in enumerate(CHECKS, start=1):
      check_began = time.time()
      check(libraries, evidence)
      evidence["check_seconds"][name] = round(time.time() - check_began, 1)
  finally:
    close_the_node_session()
  evidence["total_seconds"] = round(time.time() - began, 1)
  toolchain.write_evidence_json("phase_c7_4_r12_collective_approval", evidence)
  print(f"=== ALL PHASE 7 GATE C7.4 CHECKS PASS === ({evidence['total_seconds']:.0f} s)")


if __name__ == "__main__":
  main()
