"""Phase 7 gate C7.5 R13 PRIVATE ALLOWANCE (own code, in BOTH languages): an allowance that an agent receives once for each hardware unit and period (a REAL R3 presentation, a Groth16 proof of this
repository, whose challenge covers the request) and spends in pieces. The tokens are RSA blind signatures of RFC 9474 (RSABSSA-SHA384-PSS-Randomized) under one RSA-2048 key of the mint for each denomination
(1, 2, 4, 8, 16): the mint signs a blinded message and so never sees the serial of a token; a spend hands over tokens worth at least the amount and receives the change as fresh blind-signed tokens; a spent
token is refused for ever (the nullifier).

RUN PRECONDITIONS: project virtualenv python with `cryptography`; `npm ci` done and the R3 parameters built (`make parameters`); Node 20. No network. About 35 real presentations (1.5 to 3 s each to make,
about 1 s each to check) and about 300 RSA operations: a few minutes (tagged slow when ported).

What this file writes itself (never taken from the library it tests, tools/phase7_private_allowance_gate_helpers.py): the message that a token's signature is about, the nullifier of a token, the digests of a grant
request and of a spend request, the challenge that covers a grant request, the campaign and the scope of a grant, the greedy decomposition of an amount, the mint's blind signature (the textbook RSA private
operation with the gate's own copy of each private exponent: the gate generates the keys, with the `cryptography` package, and builds the mint of each language from the same numbers), every expected reason
code and every expected balance (typed here), and the standard verifier of the finished tokens (RSASSA-PSS of the `cryptography` package, which this repository did not write). The vectors of RFC 9474
Appendix A (tools/extract_the_test_vectors_of_rfc_9591_and_rfc_9474_into_json_files.py read them out of the RFC text) are the oracle of the blind signature arithmetic.

Checks (all GATED; the JavaScript library is driven through one Node session, so both languages run the same scenarios with the same inputs):
  1. THE ORACLES AND THE LIBRARIES AGREE: the decomposition of every amount from 0 to 100 (and the limits of 64 pieces) , the message and the nullifier of a token, the digests of requests, the covering challenge and the
     campaign equal the gate's own for both libraries; neither R13 file imports a third-party library (own code; the only import is `cryptography` for the key generation of Python and `node:crypto` for that of
     JavaScript); THE FOUR VECTORS OF RFC 9474 APPENDIX A are reproduced by BOTH libraries (prepared message, encoded message, blinded message, blind signature, finished signature) and each signature verifies under
     the `cryptography` package; a changed message and a changed signature are refused by both libraries and by `cryptography`; the refusals of the RFC (size, range, invalid signature) carry the same reason in both
     languages; each library makes an RSA-2048 key with the public exponent 65537 that signs.
  2. THE HONEST RUN IN ONE LANGUAGE (Python mint with Python wallet, JavaScript mint with JavaScript wallet): a REAL R3 presentation whose challenge covers the request (the gate's own challenge and scope), the
     mint's answer is the gate's own RSA private operation, grant 21 gives 16, 4 and 1, spending 5, then 7, then 9 leaves 0 (the tokens, the change and the balance after each step typed here), every token
     (the grant's and the change's) verifies under the `cryptography` package, the nullifiers and request digests in the mint's log equal the gate's own.
  3. THE HONEST RUN ACROSS THE LANGUAGES (Python wallet with a JavaScript mint, JavaScript wallet with a Python mint): the same sequence; the tokens that a language blinded and the other signed verify under `cryptography`.
  4. GRANT REFUSALS in each language: malformed requests, an unknown denomination, a wrong amount, a fresh challenge that this mint never issued, every shape of bad presentation, a presentation for another period,
     another mint or another request or another fresh challenge, a changed nickname (each with its own reason code; none of the refusals before the presentation uses up the fresh challenge); then the honest
     grant, its replay, a second grant for the same unit and period, a grant for the next period and a grant for another unit.
  5. SPEND REFUSALS in each language (the same reason in both): spending more than the sum, change that does not add up (too little, none, too much), an unknown denomination of a token or of the change, a token whose
     value was changed (a 16 signature presented as 1), a signature, a serial or a prefix that is not the signed one, a token of another mint with other keys, a token of a mint with the same keys and another
     identifier, a token twice in one request, and every malformed shape; no refusal changes the mint's log.
  6. DOUBLE SPENDING in each language: the answer that was lost is repeated (the same answer, one log entry) and the wallet can finish it once; the same tokens in another request and a copy of the tokens made before
     the first spend are refused for ever; 8 simultaneous spends of one token (Python threads) or 8 in a row (JavaScript, whose spend has no await) give exactly one acceptance; a wallet refuses damaged answers (an answer
     the gate made itself is accepted) and an answer twice.
  7. WHAT THE MINT CAN AND CANNOT LINK, AND WHAT IT DOES NOT DO (shown): no value that the mint saw at the grant (the blinded messages, the blind signatures, the nickname, the challenge, the proof) appears in what
     it saw at the spends and the other way round (unlinkability is NOT proved: the gate checks only that no value is shared, and the scan is shown to find a planted one); the mint SEES every denomination, so it ties a later
     spend to the earlier spend whose change it presents, and the anonymity set of a denomination shrinks as tokens are spent; the record of spent tokens lives in the mint object (a second mint object with the same keys
     accepts a token that the first accepted); a copy of a wallet's tokens spends them first (bearer tokens).
  8. NOTHING PRIVATE IN THE TEXT AND THE NEGATIVE CONTROLS: every request, answer, presentation, log and representation of the run is scanned for the agents' secrets, the mint's private exponents and the wallets' blinding
     inverses (decimal and hexadecimal forms); damaged mints, wallet calls and periods are refused with the same reason by both libraries; the oracles change with every input and the standard verifier and the
     scan are not vacuous.

The checks are listed in CHECKS, which is how the mutation meta-test (tools/mutation_checks_of_the_phase_7_gates.py) runs them against private copies of the libraries with one planted defect each.

Artifact: evidence/phase_c7_5_r13_private_allowance.json
Approximate runtime: a few minutes.
"""
from __future__ import annotations

import ast
import copy
import hashlib
import json
import pickle
import re
import secrets
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, NamedTuple, Optional, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "python"))
sys.path.insert(0, str(PROJECT_ROOT / "tools"))
import dev_toolchain as toolchain  # noqa: E402
import phase7_gate_helpers as phase7_helpers  # noqa: E402
import phase7_private_allowance_gate_helpers as allowance_helpers  # noqa: E402
from phase2_test_world_builder import load_or_build_test_world  # noqa: E402
from phase7_node_session import NodeSessionDrivingTheJavascriptRecipes  # noqa: E402

NUMBER_OF_CHECKS = 8
NOW = phase7_helpers.PHASE_7_WORLD_CLOCK_UNIX_SECONDS
MINT_IDENTIFIER = "gate-mint"
OTHER_MINT_IDENTIFIER = "other-mint"
MINT_ORIGIN = "https://mint.example"
OTHER_MINT_ORIGIN = "https://other-mint.example"
GRANT_AMOUNT = 21
FIRST_PERIOD = "2026-12"
SECOND_PERIOD = "2027-01"
DENOMINATIONS = (1, 2, 4, 8, 16)
MAXIMUM_PIECES_IN_ONE_REQUEST = 64
VECTOR_FILE_OF_RFC_9474_APPENDIX_A = PROJECT_ROOT / "vectors" / "rfc_9474_appendix_a_rsabssa_sha384_variants.json"
# RFC 9474 Section 5: the salt length of each of the four variants (the gate's own copy of the table; the standard verifier needs it)
SALT_LENGTH_IN_OCTETS_BY_VARIANT_NAME = {
  "RSABSSA-SHA384-PSS-Randomized": 48, "RSABSSA-SHA384-PSSZERO-Randomized": 0, "RSABSSA-SHA384-PSS-Deterministic": 48, "RSABSSA-SHA384-PSSZERO-Deterministic": 0}

# TEST DATA: the position in the agents' world of the agent of each role of this gate; the Python mint's agent has the number, the JavaScript mint's agent the number plus one
POSITION_BASE_OF_THE_AGENT_BY_ROLE = {
  "honest_run_in_one_language": 30, "honest_run_across_the_languages": 40, "grant_refusals_first_agent": 50, "grant_refusals_second_agent": 52, "spend_refusals_agent": 54,
  "mint_with_other_keys_agent": 56, "mint_with_other_identifier_agent": 58, "linkage_first_agent": 60, "linkage_second_agent": 62}

# What the honest run does, step by step (typed here; from the documented rule of the wallet: the smallest tokens first until their value covers the amount):
# (amount, denominations of the tokens handed over, denominations of the change, balance afterwards)
EXPECTED_SPENDS_OF_THE_HONEST_RUN: List[Tuple[int, List[int], List[int], int]] = [(5, [1, 4], [], 16), (7, [16], [8, 1], 9), (9, [1, 8], [], 0)]

_STATE: Dict[str, Any] = {}


def require_that(condition: Any, description_of_what_must_hold: str, details: str = "") -> None:
  if not condition:
    raise AssertionError(f"{description_of_what_must_hold}" + (f": {details}" if details else ""))


def print_check_banner(check_index: int, description: str) -> None:
  print(f"[{check_index}/{NUMBER_OF_CHECKS}] {description} ...")


def position_of_the_agent(role_name: str, language_name_of_the_mint: str) -> int:
  return POSITION_BASE_OF_THE_AGENT_BY_ROLE[role_name] + (0 if language_name_of_the_mint == "python" else 1)


# ------------------------------------------------------------------------------------------------------------------------------------ the libraries, the keys and the worlds of this gate

def get_the_libraries_and_worlds() -> Dict[str, Any]:
  if "session" not in _STATE:
    began = time.time()
    session = NodeSessionDrivingTheJavascriptRecipes(allowance_helpers.MODULE_PATHS_OF_THE_JAVASCRIPT_SESSION_OF_R13)
    _STATE["session"] = session
    _STATE["python"] = allowance_helpers.PrivateAllowanceInPython()
    _STATE["javascript"] = allowance_helpers.PrivateAllowanceInJavascript(session)
    _STATE["agents_world"] = load_or_build_test_world("phase7_agents", 100, "phase7-agents-list", 1, NOW - 3600)
    # TEST DATA: two sets of RSA-2048 keys, made here with the `cryptography` package (they protect nothing). The first set is the mint's; the second set is another mint's.
    _STATE["key_numbers"] = {denomination: allowance_helpers.make_the_rsa_2048_key_numbers_for_a_denomination_with_the_cryptography_package(denomination) for denomination in DENOMINATIONS}
    _STATE["other_key_numbers"] = {denomination: allowance_helpers.make_the_rsa_2048_key_numbers_for_a_denomination_with_the_cryptography_package(denomination) for denomination in DENOMINATIONS}
    _STATE["texts_to_scan"] = []
    _STATE["secrets_to_scan_for"] = {}
    for set_name, key_numbers in (("first set", _STATE["key_numbers"]), ("second set", _STATE["other_key_numbers"])):
      for denomination, numbers in key_numbers.items():
        _STATE["secrets_to_scan_for"][f"private exponent of the {set_name} key of denomination {denomination}"] = numbers.private_exponent_d
    _STATE["honest_runs"] = []
    _STATE["number_of_real_presentations"] = 0
    _STATE["number_of_tokens_verified_by_cryptography"] = 0
    _STATE["salts_of_the_tokens_by_serial"] = {}
    _STATE["spend_fixtures"] = {}
    print(f"      (the Node session, the world of the agents and 10 RSA-2048 keys were ready in {time.time() - began:.1f} s)")
  return _STATE


def close_the_node_session() -> None:
  if "session" in _STATE:
    _STATE["session"].close()


def the_other_language(libraries: Dict[str, Any], library: Any) -> Any:
  return libraries["javascript"] if library is libraries["python"] else libraries["python"]


def remember_a_text_for_the_secret_scan(libraries: Dict[str, Any], text_or_value: Any) -> None:
  libraries["texts_to_scan"].append(text_or_value if isinstance(text_or_value, str) else json.dumps(text_or_value, sort_keys=True, default=str))


def remember_a_secret_for_the_secret_scan(libraries: Dict[str, Any], what_it_is: str, secret_value: int) -> None:
  libraries["secrets_to_scan_for"][what_it_is] = secret_value


def build_a_mint(libraries: Dict[str, Any], mint_library: Any, mint_identifier: str, mint_origin: str, key_numbers_by_denomination: Dict[int, Any],
                 grant_amount: int = GRANT_AMOUNT) -> allowance_helpers.MintHandle:
  """A mint of one language from the gate's own key numbers; the public keys that it reports must be the gate's."""
  keys = {denomination: mint_library.build_a_mint_key(numbers) for denomination, numbers in key_numbers_by_denomination.items()}
  handle = mint_library.new_mint(mint_identifier, mint_origin, keys, grant_amount)
  require_that(handle.public_keys_by_denomination == {denomination: (numbers.modulus_n, numbers.public_exponent_e) for denomination, numbers in key_numbers_by_denomination.items()},
               f"{mint_library.language_name}: the public keys that the mint reports are the numbers of the keys it was built from")
  return handle


# ------------------------------------------------------------------------------------------------------------------------------------ one grant and one spend, with every text remembered for the scan

class GrantRecord(NamedTuple):
  pending: allowance_helpers.PendingHandle
  request: Dict[str, Any]
  presentation: Dict[str, Any]
  fresh_challenge: str
  verdict: allowance_helpers.GrantVerdictOfOneLanguage
  balance_after: Optional[int]


class SpendRecord(NamedTuple):
  pending: allowance_helpers.PendingHandle
  request: Dict[str, Any]
  verdict: allowance_helpers.SpendVerdictOfOneLanguage
  balance_after: Optional[int]


def remember_the_blinding_secrets_of_a_pending_request(libraries: Dict[str, Any], wallet_library: Any, pending: allowance_helpers.PendingHandle, what_it_is: str) -> None:
  for position, inverse in enumerate(wallet_library.hidden_secret_of_a_pending_request(pending)):
    remember_a_secret_for_the_secret_scan(libraries, f"blinding inverse {position} of the {what_it_is} of the {wallet_library.language_name} wallet (request number {len(libraries['secrets_to_scan_for'])})", inverse)


def make_a_grant_request_and_its_presentation(libraries: Dict[str, Any], mint_library: Any, wallet_library: Any, mint: allowance_helpers.MintHandle, wallet: allowance_helpers.WalletHandle,
                                              agent_position: int, period_text: str, amount: int = GRANT_AMOUNT, mint_origin_of_the_presentation: Optional[str] = None
                                              ) -> Tuple[allowance_helpers.PendingHandle, Dict[str, Any], str]:
  """The wallet blinds the pieces, the mint issues a fresh challenge, the agent's language makes a REAL R3 presentation whose challenge covers both."""
  world = libraries["agents_world"]
  pending = wallet_library.make_a_grant_request(wallet, amount, period_text)
  fresh_challenge = mint_library.issue_a_fresh_challenge_for_one_grant(mint)
  secret_scalar = world.secrets_by_position[agent_position]
  remember_a_secret_for_the_secret_scan(libraries, f"secret of the agent at position {agent_position}", secret_scalar)
  presentation = wallet_library.make_a_grant_presentation(world, secret_scalar, MINT_ORIGIN if mint_origin_of_the_presentation is None else mint_origin_of_the_presentation, pending.request,
                                                          fresh_challenge, NOW)
  libraries["number_of_real_presentations"] += 1
  remember_a_text_for_the_secret_scan(libraries, pending.request)
  remember_a_text_for_the_secret_scan(libraries, presentation)
  remember_the_blinding_secrets_of_a_pending_request(libraries, wallet_library, pending, "grant request")
  return pending, presentation, fresh_challenge


def ask_for_a_grant(libraries: Dict[str, Any], mint_library: Any, wallet_library: Any, mint: allowance_helpers.MintHandle, wallet: allowance_helpers.WalletHandle, agent_position: int,
                    period_text: str, amount: int = GRANT_AMOUNT) -> GrantRecord:
  pending, presentation, fresh_challenge = make_a_grant_request_and_its_presentation(libraries, mint_library, wallet_library, mint, wallet, agent_position, period_text, amount)
  verdict = mint_library.grant(mint, pending.request, presentation, fresh_challenge, libraries["agents_world"], NOW)
  remember_a_text_for_the_secret_scan(libraries, list(verdict.blind_signatures_hexadecimal or []))
  balance_after = None
  if verdict.is_granted:
    balance_after = wallet_library.accept_the_answer_to_a_grant(wallet, pending, verdict.blind_signatures_hexadecimal)
  return GrantRecord(pending, pending.request, presentation, fresh_challenge, verdict, balance_after)


def spend_from_a_wallet(libraries: Dict[str, Any], mint_library: Any, wallet_library: Any, mint: allowance_helpers.MintHandle, wallet: allowance_helpers.WalletHandle, amount: int, memo: str,
                        accept_the_answer: bool = True) -> SpendRecord:
  pending = wallet_library.make_a_spend_request(wallet, amount, memo)
  remember_a_text_for_the_secret_scan(libraries, pending.request)
  remember_the_blinding_secrets_of_a_pending_request(libraries, wallet_library, pending, "spend request")
  verdict = mint_library.spend(mint, pending.request)
  remember_a_text_for_the_secret_scan(libraries, list(verdict.change_blind_signatures_hexadecimal or []))
  balance_after = None
  if verdict.is_accepted and accept_the_answer:
    balance_after = wallet_library.accept_the_answer_to_a_spend(wallet, pending, verdict.change_blind_signatures_hexadecimal)
  return SpendRecord(pending, pending.request, verdict, balance_after)


def verify_every_token_with_the_cryptography_package(libraries: Dict[str, Any], tokens: List[Dict[str, Any]], mint_identifier: str, key_numbers_by_denomination: Dict[int, Any], description: str) -> None:
  """Each token is an ordinary RSASSA-PSS signature (SHA-384, MGF1, 48 octets of salt) on the 32-octet prefix and the message that the GATE writes itself."""
  for token in tokens:
    numbers = key_numbers_by_denomination[token["denomination"]]
    require_that(len(token["message_prefix_hexadecimal"]) == 64 and len(token["serial_hexadecimal"]) == 64 and len(token["signature_hexadecimal"]) == 512,
                 f"{description}: a token has a 32-octet prefix, a 32-octet serial and a 256-octet signature", f"{ {name: len(text) for name, text in token.items() if name != 'denomination'} }")
    prepared_message = allowance_helpers.oracle_prepared_message_octets_of_a_token(mint_identifier, token)
    require_that(allowance_helpers.verify_a_signature_with_the_cryptography_package(numbers.modulus_n, numbers.public_exponent_e, prepared_message, bytes.fromhex(token["signature_hexadecimal"])),
                 f"{description}: the token of denomination {token['denomination']} verifies as an RSASSA-PSS signature under the `cryptography` package")
    # the salt of the signature (the gate recovers it with the public key, from the RFC): the variant says 48 random octets, so it is never all zero, and (check 8) no two tokens share one
    salt_octets = extract_the_salt_of_a_finished_signature_in_the_way_of_the_gate(numbers.modulus_n, numbers.public_exponent_e, bytes.fromhex(token["signature_hexadecimal"]), 48)
    require_that(salt_octets != bytes(48), f"{description}: the 48 octets of salt of the token of denomination {token['denomination']} are not all zero (the variant says they are random)")
    libraries["salts_of_the_tokens_by_serial"][token["serial_hexadecimal"]] = salt_octets
    libraries["number_of_tokens_verified_by_cryptography"] += 1


def require_the_balance_and_the_denominations_of_a_wallet(wallet_library: Any, wallet: allowance_helpers.WalletHandle, expected_denominations: List[int], description: str) -> List[Dict[str, Any]]:
  tokens = wallet_library.tokens_of_a_wallet(wallet)
  require_that(sorted(token["denomination"] for token in tokens) == sorted(expected_denominations) and wallet_library.balance_of_a_wallet(wallet) == sum(expected_denominations)
               and wallet_library.number_of_tokens_of_a_wallet(wallet) == len(expected_denominations), f"{description}: the wallet holds the tokens {sorted(expected_denominations)}",
               f"holds {sorted(token['denomination'] for token in tokens)}, balance {wallet_library.balance_of_a_wallet(wallet)}")
  return tokens


def describe_what_the_call_does(call: Callable[[], Any]) -> Tuple[str, Any]:
  try:
    return ("ok", call())
  except allowance_helpers.LibraryRefusal as refusal:
    return ("refused", refusal.reason_code)


def require_the_refusal(call: Callable[[], Any], expected_reason_code: str, description: str) -> None:
  outcome = describe_what_the_call_does(call)
  require_that(outcome == ("refused", expected_reason_code), description, f"got {outcome}, expected ('refused', {expected_reason_code!r})")


# ------------------------------------------------------------------------------------------------------------------------------------ check 1: the oracles, the imports, the vectors of RFC 9474 and the keys

def make_a_synthetic_grant_request(period_text: str, number_of_pieces: int) -> Dict[str, Any]:
  return {"period": period_text, "blinded_messages": [{"denomination": DENOMINATIONS[index % len(DENOMINATIONS)], "blinded_message_hexadecimal": secrets.token_hex(256)} for index in range(number_of_pieces)]}


def make_a_synthetic_spend_request(amount: int, memo: str, number_of_tokens: int, number_of_change_pieces: int) -> Dict[str, Any]:
  return {"amount": amount, "memo": memo,
          "tokens": [{"denomination": DENOMINATIONS[index % len(DENOMINATIONS)], "message_prefix_hexadecimal": secrets.token_hex(32), "serial_hexadecimal": secrets.token_hex(32),
                      "signature_hexadecimal": secrets.token_hex(256)} for index in range(number_of_tokens)],
          "change": [{"denomination": DENOMINATIONS[index % len(DENOMINATIONS)], "blinded_message_hexadecimal": secrets.token_hex(256)} for index in range(number_of_change_pieces)]}


def make_a_random_fresh_challenge_wire_text() -> str:
  """31 random octets, read big-endian, written as 0x and 64 hexadecimal digits (a canonical value: the top octet is zero)."""
  return "0x" + format(int.from_bytes(secrets.token_bytes(31), "big"), "064x")


def run_check_1_the_oracles_the_imports_the_vectors_of_rfc_9474_and_the_keys(libraries: Dict[str, Any], evidence: Dict[str, Any]) -> None:
  print_check_banner(1, "the oracles and both libraries agree, no third-party library is imported, the four vectors of RFC 9474 Appendix A are reproduced by both libraries, and each library makes a key that signs")
  python_library, javascript_library = libraries["python"], libraries["javascript"]
  number_of_comparisons = 0
  for library in (python_library, javascript_library):
    for amount in list(range(0, 101)) + [1023, 1024, 1040]:
      expected_pieces = allowance_helpers.oracle_greedy_decomposition_of_an_amount(amount, DENOMINATIONS)
      if expected_pieces is not None and len(expected_pieces) <= MAXIMUM_PIECES_IN_ONE_REQUEST:
        require_that(library.decompose_an_amount_into_denominations(amount, DENOMINATIONS) == expected_pieces, f"{library.language_name}: the decomposition of {amount} equals the gate's own", f"{expected_pieces}")
      else:
        require_the_refusal(lambda: library.decompose_an_amount_into_denominations(amount, DENOMINATIONS), "amount_invalid", f"{library.language_name}: {amount} needs more pieces than a request may hold")
      number_of_comparisons += 1
    require_that(library.decompose_an_amount_into_denominations(21, DENOMINATIONS) == [16, 4, 1] and library.decompose_an_amount_into_denominations(40, DENOMINATIONS) == [16, 16, 8],
                 f"{library.language_name}: 21 is 16, 4 and 1; 40 is 16, 16 and 8")
    for amount in range(0, 31):
      expected_pieces = allowance_helpers.oracle_greedy_decomposition_of_an_amount(amount, (3, 5))
      if expected_pieces is not None:
        require_that(library.decompose_an_amount_into_denominations(amount, (3, 5)) == expected_pieces, f"{library.language_name}: the decomposition of {amount} into 3 and 5 equals the gate's own")
      else:
        require_the_refusal(lambda: library.decompose_an_amount_into_denominations(amount, (3, 5)), "amount_invalid", f"{library.language_name}: {amount} cannot be made of 3 and 5")
      number_of_comparisons += 1
    for bad_amount in (-1, True, "5", None, 2 ** 31):
      require_the_refusal(lambda: library.decompose_an_amount_into_denominations(bad_amount, DENOMINATIONS), "amount_invalid", f"{library.language_name}: the amount {bad_amount!r} is refused")
    for mint_identifier, denomination, serial_octets in ((MINT_IDENTIFIER, 16, secrets.token_bytes(32)), ("m", 1, bytes(32)), ("a" * 60, 65535, bytes(range(32)))):
      expected_message = allowance_helpers.oracle_signed_message_octets_of_a_token(mint_identifier, denomination, serial_octets)
      require_that(library.compute_the_signed_message_octets_of_a_token(mint_identifier, denomination, serial_octets) == expected_message, f"{library.language_name}: the message of a token equals the gate's own",
                   f"{mint_identifier} {denomination}")
      prepared_message = secrets.token_bytes(32) + expected_message
      require_that(library.compute_the_nullifier_hexadecimal_of_a_token(denomination, prepared_message) == allowance_helpers.oracle_nullifier_hexadecimal_of_a_token(denomination, prepared_message),
                   f"{library.language_name}: the nullifier of a token equals the gate's own", f"{denomination}")
      number_of_comparisons += 2
    # the periods of exactly 40 octets (the longest that is allowed) in ASCII and in two-octet characters (20 characters of 2 octets: a limit counted in characters or in UTF-16 units would let 41 octets in)
    for period_text, number_of_pieces in ((FIRST_PERIOD, 3), ("p\u00e9riode \u20ac", 1), ("x", MAXIMUM_PIECES_IN_ONE_REQUEST), ("x" * 40, 1), ("\u00e9" * 20, 1)):
      grant_request = make_a_synthetic_grant_request(period_text, number_of_pieces)
      require_that(library.compute_the_digest_octets_of_a_grant_request(grant_request) == allowance_helpers.oracle_digest_octets_of_a_grant_request(grant_request),
                   f"{library.language_name}: the digest of a grant request equals the gate's own", f"{period_text} {number_of_pieces}")
      fresh = make_a_random_fresh_challenge_wire_text()
      require_that(library.make_the_challenge_that_covers_a_grant_request(fresh, grant_request) == allowance_helpers.oracle_challenge_that_covers_a_grant_request(fresh, grant_request),
                   f"{library.language_name}: the challenge that covers a grant request equals the gate's own", f"{period_text} {number_of_pieces}")
      require_that(library.make_the_campaign_identifier_of_a_grant(period_text) == allowance_helpers.oracle_campaign_identifier_of_a_grant(period_text),
                   f"{library.language_name}: the campaign of a grant equals the gate's own", period_text)
      number_of_comparisons += 3
    for amount, memo, number_of_tokens, number_of_change_pieces in ((1, "", 1, 0), (5, "x", 3, 2), (2 ** 31 - 1, "caf\u00e9 \u20ac \U0001F600", MAXIMUM_PIECES_IN_ONE_REQUEST, MAXIMUM_PIECES_IN_ONE_REQUEST),
                                                                       (7, "m" * 200, 2, 1)):
      spend_request = make_a_synthetic_spend_request(amount, memo, number_of_tokens, number_of_change_pieces)
      require_that(library.compute_the_digest_octets_of_a_spend_request(spend_request) == allowance_helpers.oracle_digest_octets_of_a_spend_request(spend_request),
                   f"{library.language_name}: the digest of a spend request equals the gate's own", f"{amount} {number_of_tokens} {number_of_change_pieces}")
      number_of_comparisons += 1
  print(f"      {number_of_comparisons} comparisons (decompositions, token messages, nullifiers, request digests, covering challenges, campaigns) of both libraries equal the gate's own definitions")

  python_tree = ast.parse((PROJECT_ROOT / "recipes" / "r13-private-allowance" / "python" / "private_allowance.py").read_text(encoding="utf-8"))
  imported_python_names = set()
  for node in ast.walk(python_tree):
    if isinstance(node, ast.Import):
      imported_python_names.update(alias.name.split(".")[0] for alias in node.names)
    elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
      imported_python_names.add(node.module.split(".")[0])
  allowed_python_names = {"__future__", "hashlib", "secrets", "struct", "threading", "time", "typing", "airs_zero_knowledge_privacy_recipes", "cryptography"}
  require_that(imported_python_names <= allowed_python_names, "the Python R13 file imports only the standard library, this package and `cryptography` (the key generation)", f"{sorted(imported_python_names - allowed_python_names)}")
  javascript_text = (PROJECT_ROOT / "recipes" / "r13-private-allowance" / "javascript" / "private_allowance.mjs").read_text(encoding="utf-8")
  imported_javascript_specifiers = set(re.findall(r'\bfrom\s+"([^"]+)"', javascript_text)) | set(re.findall(r'\bimport\s+"([^"]+)"', javascript_text))
  require_that(len(imported_javascript_specifiers) >= 5 and "node:crypto" in imported_javascript_specifiers, "the scan of the JavaScript imports finds the imports that the file has (the scan is not vacuous)", f"{sorted(imported_javascript_specifiers)}")
  third_party_specifiers = sorted(specifier for specifier in imported_javascript_specifiers if not (specifier.startswith("node:") or specifier.startswith(".")))
  require_that(not third_party_specifiers, "the JavaScript R13 file imports only `node:` modules and files of this package", f"{third_party_specifiers}")
  evidence["imports_of_the_two_r13_files"] = {"python": sorted(imported_python_names), "javascript": sorted(imported_javascript_specifiers)}

  vectors = json.loads(VECTOR_FILE_OF_RFC_9474_APPENDIX_A.read_text(encoding="utf-8"))["vectors"]
  require_that(sorted(vector["variant_name"] for vector in vectors) == sorted(SALT_LENGTH_IN_OCTETS_BY_VARIANT_NAME), "the vector file holds the four variants of RFC 9474", f"{[vector['variant_name'] for vector in vectors]}")
  for library in (python_library, javascript_library):
    for vector in vectors:
      reproduce_one_vector_of_rfc_9474_with_one_library(library, vector)
      require_the_refusals_of_the_core_and_its_strict_verification_with_one_vector(library, vector)
    print(f"      {library.language_name}: prepared message, encoded message, blinded message, blind signature and finished signature equal the RFC's for all four variants; each signature verifies under `cryptography`")
    print(f"      {library.language_name}: the refusals that the vectors cannot show (variant, prefix, salt, public key, weak modulus, encoding size, faulty private exponent) and a verification that refuses every damaged encoding")
  evidence["rfc_9474_appendix_a_reproduced_by_both_libraries"] = True

  for library in (python_library, javascript_library):
    first_key = library.generate_a_mint_key_with_the_library(16)
    second_key = library.generate_a_mint_key_with_the_library(16)
    modulus_n, public_exponent_e = library.public_numbers_of_a_mint_key(first_key)
    require_that(modulus_n.bit_length() == 2048 and public_exponent_e == 65537 and modulus_n % 2 == 1, f"{library.language_name}: the library's key has a 2048-bit odd modulus and the public exponent 65537", f"{modulus_n.bit_length()} {public_exponent_e}")
    require_that(library.public_numbers_of_a_mint_key(second_key)[0] != modulus_n, f"{library.language_name}: two generated keys differ")
    blinded_integer = int.from_bytes(secrets.token_bytes(255), "big")  # below the modulus
    signature_octets = library.sign_a_blinded_message_with_a_mint_key(first_key, blinded_integer.to_bytes(256, "big"))
    require_that(pow(int.from_bytes(signature_octets, "big"), public_exponent_e, modulus_n) == blinded_integer and int.from_bytes(signature_octets, "big") != blinded_integer,
                 f"{library.language_name}: the generated key signs (the signature raised to the public exponent gives the message)")
  print("      both libraries make RSA-2048 keys (exponent 65537) that sign, and two keys differ")
  evidence["number_of_oracle_comparisons"] = number_of_comparisons


def flip_one_bit_of_an_octet_string(octets: bytes, octet_position: int) -> bytes:
  return octets[:octet_position] + bytes([octets[octet_position] ^ 0x01]) + octets[octet_position + 1:]


def reproduce_one_vector_of_rfc_9474_with_one_library(library: Any, vector: Dict[str, Any]) -> None:
  name = f"{library.language_name} {vector['variant_name']}"
  variant = library.blind_core_look_up_variant(vector["variant_name"])
  modulus_n, public_exponent_e, private_exponent_d = int(vector["n"], 16), int(vector["e"], 16), int(vector["d"], 16)
  message_octets = bytes.fromhex(vector["msg"])
  prefix_octets = bytes.fromhex(vector["msg_prefix"]) if vector["msg_prefix"] else None
  prepared_message = library.blind_core_prepare(variant, message_octets, prefix_octets)
  require_that(prepared_message.hex() == vector["prepared_msg"], f"{name}: the prepared message equals the RFC's")
  salt_octets = bytes.fromhex(vector["salt"])
  require_that(library.blind_core_encode_with_emsa_pss(prepared_message, modulus_n.bit_length() - 1, salt_octets).hex() == vector["encoded_msg"], f"{name}: the encoded message equals the RFC's")
  blinded_message, inverse = library.blind_core_blind(modulus_n, public_exponent_e, variant, prepared_message, salt_octets, int(vector["inv"], 16))
  require_that(blinded_message.hex() == vector["blinded_msg"] and inverse == int(vector["inv"], 16), f"{name}: the blinded message equals the RFC's")
  blind_signature = library.blind_core_sign(modulus_n, public_exponent_e, private_exponent_d, blinded_message)
  require_that(blind_signature.hex() == vector["blind_sig"], f"{name}: the blind signature equals the RFC's")
  signature = library.blind_core_finalize(modulus_n, public_exponent_e, variant, prepared_message, blind_signature, inverse)
  require_that(signature.hex() == vector["sig"], f"{name}: the finished signature equals the RFC's")
  salt_length = SALT_LENGTH_IN_OCTETS_BY_VARIANT_NAME[vector["variant_name"]]
  require_that(library.blind_core_verify(modulus_n, public_exponent_e, variant, prepared_message, signature), f"{name}: the library verifies the finished signature")
  require_that(allowance_helpers.verify_a_signature_with_the_cryptography_package(modulus_n, public_exponent_e, prepared_message, signature, salt_length),
               f"{name}: the `cryptography` package verifies the finished signature (RSASSA-PSS, SHA-384, MGF1, salt of {salt_length} octets)")
  # the standard verifier and the library refuse a changed message and a changed signature (so that their acceptance above means something)
  require_that(not library.blind_core_verify(modulus_n, public_exponent_e, variant, prepared_message + b"\x00", signature) and
               not allowance_helpers.verify_a_signature_with_the_cryptography_package(modulus_n, public_exponent_e, prepared_message + b"\x00", signature, salt_length),
               f"{name}: a message with one octet more is refused by the library and by `cryptography`")
  damaged_signature = flip_one_bit_of_an_octet_string(signature, 100)
  require_that(not library.blind_core_verify(modulus_n, public_exponent_e, variant, prepared_message, damaged_signature) and
               not allowance_helpers.verify_a_signature_with_the_cryptography_package(modulus_n, public_exponent_e, prepared_message, damaged_signature, salt_length),
               f"{name}: a signature with one bit changed is refused by the library and by `cryptography`")
  # the refusals that RFC 9474 names, with the same reason in both languages
  require_the_refusal(lambda: library.blind_core_sign(modulus_n, public_exponent_e, private_exponent_d, blinded_message[:-1]), "unexpected_input_size", f"{name}: a blinded message that is too short is refused (RFC 9474 Section 4.3)")
  require_the_refusal(lambda: library.blind_core_sign(modulus_n, public_exponent_e, private_exponent_d, modulus_n.to_bytes((modulus_n.bit_length() + 7) // 8, "big")),
                      "message_representative_out_of_range", f"{name}: a blinded message that is not below the modulus (it equals the modulus) is refused")
  require_the_refusal(lambda: library.blind_core_finalize(modulus_n, public_exponent_e, variant, prepared_message, flip_one_bit_of_an_octet_string(blind_signature, 7), inverse), "invalid_signature",
                      f"{name}: a blind signature that does not unblind to a valid signature is refused")
  require_the_refusal(lambda: library.blind_core_finalize(modulus_n, public_exponent_e, variant, prepared_message, blind_signature[:-1], inverse), "unexpected_input_size", f"{name}: a blind signature of the wrong size is refused")


def generate_a_mask_with_mgf1_of_sha384_in_the_way_of_the_gate(seed_octets: bytes, mask_octet_count: int) -> bytes:
  """MGF1 of RFC 8017 Appendix B.2.1 with SHA-384, written here from the RFC (the gate's own; never taken from a library that is under test)."""
  return b"".join(hashlib.sha384(seed_octets + counter.to_bytes(4, "big")).digest() for counter in range((mask_octet_count + 47) // 48))[:mask_octet_count]


def encode_a_message_with_emsa_pss_in_the_way_of_the_gate(message_octets: bytes, encoded_message_bit_length: int, salt_octets: bytes, damage: Optional[str] = None) -> bytes:
  """EMSA-PSS-ENCODE of RFC 8017 Section 9.1.1 (SHA-384, MGF1 with SHA-384), written here from the RFC. `damage` plants ONE defect into the encoding, so that a verifier can be shown to refuse it:
  "trailer" (the last octet is 0xbd), "top_bit" (the bit that the encoding must leave clear is set), "padding" (one octet of the zero padding is 1), "separator" (the octet that separates the padding
  from the salt is 0x02 and not 0x01)."""
  encoded_octet_count = (encoded_message_bit_length + 7) // 8
  hash_of_the_padded_message = hashlib.sha384(b"\x00" * 8 + hashlib.sha384(message_octets).digest() + salt_octets).digest()
  padding_length = encoded_octet_count - len(salt_octets) - 48 - 2
  data_block = bytearray(b"\x00" * padding_length + b"\x01" + salt_octets)
  if damage == "padding":
    data_block[padding_length // 2] = 1
  if damage == "separator":
    data_block[padding_length] = 2
  mask = generate_a_mask_with_mgf1_of_sha384_in_the_way_of_the_gate(hash_of_the_padded_message, encoded_octet_count - 48 - 1)
  masked_data_block = bytearray(first ^ second for first, second in zip(data_block, mask))
  masked_data_block[0] &= 0xFF >> (8 * encoded_octet_count - encoded_message_bit_length)
  if damage == "top_bit":
    masked_data_block[0] |= 0x80
  return bytes(masked_data_block) + hash_of_the_padded_message + (b"\xbd" if damage == "trailer" else b"\xbc")


def extract_the_salt_of_a_finished_signature_in_the_way_of_the_gate(modulus_n: int, public_exponent_e: int, signature_octets: bytes, salt_length_in_octets: int) -> bytes:
  """RFC 8017 Section 9.1.2, steps 7 to 10, on the encoding that the public key recovers from the signature: the salt that the encoding of the signature used (the gate's own code)."""
  encoded_bit_length = modulus_n.bit_length() - 1
  encoded_octet_count = (encoded_bit_length + 7) // 8
  encoded = pow(int.from_bytes(signature_octets, "big"), public_exponent_e, modulus_n).to_bytes(encoded_octet_count, "big")
  masked_data_block = encoded[:encoded_octet_count - 48 - 1]
  hash_of_the_padded_message = encoded[encoded_octet_count - 48 - 1:-1]
  data_block = bytearray(first ^ second for first, second in zip(masked_data_block, generate_a_mask_with_mgf1_of_sha384_in_the_way_of_the_gate(hash_of_the_padded_message, len(masked_data_block))))
  data_block[0] &= 0xFF >> (8 * encoded_octet_count - encoded_bit_length)
  return bytes(data_block[len(data_block) - salt_length_in_octets:]) if salt_length_in_octets > 0 else b""


def require_the_refusals_of_the_core_and_its_strict_verification_with_one_vector(library: Any, vector: Dict[str, Any]) -> None:
  """What the four vectors cannot show (found by reading the core while the mutation checks of this gate were written: no check named these refusals): the refusals that the core makes before it computes
  anything (variant, prefix, salt, public key, a modulus with a small factor, the size of the encoding, a faulty private exponent), and a verifier that refuses every encoding that RFC 8017 names. The gate
  signs each damaged encoding with the vector's private exponent, so that the signature is a valid RSA signature and only its encoding is wrong; `cryptography` (OpenSSL) refuses the same signatures, which
  shows that every damage is real, and the undamaged control of each is accepted by both, which shows that the refusal is not vacuous."""
  name = f"{library.language_name} {vector['variant_name']}"
  variant = library.blind_core_look_up_variant(vector["variant_name"])
  modulus_n, public_exponent_e, private_exponent_d = int(vector["n"], 16), int(vector["e"], 16), int(vector["d"], 16)
  modulus_octet_count = (modulus_n.bit_length() + 7) // 8
  salt_octets = bytes.fromhex(vector["salt"])
  salt_length = len(salt_octets)
  message_octets = bytes.fromhex(vector["msg"])
  prepared_message = bytes.fromhex(vector["prepared_msg"])
  inverse = int(vector["inv"], 16)
  # the variant, the prefix and the salt
  require_the_refusal(lambda: library.blind_core_look_up_variant(vector["variant_name"] + "-x"), "variant_unknown", f"{name}: a variant name that RFC 9474 does not define is refused")
  if vector["msg_prefix"]:
    prefix_octets = bytes.fromhex(vector["msg_prefix"])
    for description, damaged_prefix in (("one octet too short", prefix_octets[:-1]), ("one octet too long", prefix_octets + b"\x00"), ("empty", b"")):
      require_the_refusal(lambda: library.blind_core_prepare(variant, message_octets, damaged_prefix), "message_prefix_invalid", f"{name}: a message prefix that is {description} is refused")
  require_the_refusal(lambda: library.blind_core_blind(modulus_n, public_exponent_e, variant, prepared_message, salt_octets + b"\x00", inverse), "salt_length_wrong", f"{name}: a salt that is one octet too long is refused")
  if salt_length > 0:
    require_the_refusal(lambda: library.blind_core_blind(modulus_n, public_exponent_e, variant, prepared_message, salt_octets[:-1], inverse), "salt_length_wrong", f"{name}: a salt that is one octet too short is refused")
  # the public key: every function that takes one refuses an invalid key; a key at the edge of the valid is accepted (the call then goes on and is refused for the size of the message that follows)
  short_blinded_message = bytes(10)
  for description, bad_modulus, exponent in (("an even modulus", modulus_n + 1, public_exponent_e), ("a modulus of 1023 bits", (1 << 1022) | 1, public_exponent_e),
                                             ("an even public exponent", modulus_n, 65536), ("the public exponent 1", modulus_n, 1), ("a public exponent that equals the modulus", modulus_n, modulus_n)):
    require_the_refusal(lambda: library.blind_core_sign(bad_modulus, exponent, private_exponent_d, short_blinded_message), "public_key_invalid", f"{name}: signing with {description} is refused as an invalid public key")
  for description, edge_modulus, exponent in (("a modulus of exactly 1024 bits", (1 << 1023) | 1, public_exponent_e), ("the public exponent 3", modulus_n, 3),
                                              ("the largest odd public exponent below the modulus", modulus_n, modulus_n - 2)):
    require_the_refusal(lambda: library.blind_core_sign(edge_modulus, exponent, private_exponent_d, short_blinded_message), "unexpected_input_size",
                        f"{name}: {description} is accepted as a public key (the call is then refused for the size of the message)")
  require_the_refusal(lambda: library.blind_core_blind(modulus_n + 1, public_exponent_e, variant, prepared_message, salt_octets, inverse), "public_key_invalid", f"{name}: blinding with an even modulus is refused as an invalid public key")
  require_the_refusal(lambda: library.blind_core_finalize(modulus_n + 1, public_exponent_e, variant, prepared_message, bytes.fromhex(vector["blind_sig"]), inverse), "public_key_invalid",
                      f"{name}: finalizing with an even modulus is refused as an invalid public key")
  require_that(not library.blind_core_verify(modulus_n + 1, public_exponent_e, variant, prepared_message, bytes.fromhex(vector["sig"])) and
               not library.blind_core_verify(modulus_n, 65536, variant, prepared_message, bytes.fromhex(vector["sig"])), f"{name}: verifying with an invalid public key gives false (it does not raise)")
  # a modulus with a small factor: the encoded message has the factor 3, so it is not coprime with the modulus (RFC 9474 Section 4.2: invalid input)
  weak_modulus = 3 * ((1 << 1022) + 1)
  for attempt in range(600):
    weak_candidate_message = bytes([attempt // 256, attempt % 256])
    if int.from_bytes(encode_a_message_with_emsa_pss_in_the_way_of_the_gate(weak_candidate_message, weak_modulus.bit_length() - 1, salt_octets), "big") % 3 == 0:
      break
  else:
    require_that(False, f"{name}: the gate found a message whose encoding is a multiple of 3 (the search is not vacuous)")
  require_the_refusal(lambda: library.blind_core_blind(weak_modulus, 65537, variant, weak_candidate_message, salt_octets, None), "invalid_input",
                      f"{name}: a message whose encoding shares a factor with the modulus is refused as invalid input")
  # the size of the encoding: the smallest size that holds the hash, the salt and the two fixed octets is accepted (also when its last octet is only partly used), one octet less is refused
  needed_octet_count = 48 + salt_length + 2
  require_the_refusal(lambda: library.blind_core_encode_with_emsa_pss(prepared_message, 8 * (needed_octet_count - 1), salt_octets), "encoding_error", f"{name}: an encoding of {needed_octet_count - 1} octets is too short and refused")
  for edge_bit_length in (8 * needed_octet_count, 8 * needed_octet_count - 7):
    require_that(library.blind_core_encode_with_emsa_pss(prepared_message, edge_bit_length, salt_octets) == encode_a_message_with_emsa_pss_in_the_way_of_the_gate(prepared_message, edge_bit_length, salt_octets),
                 f"{name}: an encoding of {edge_bit_length} bits (the smallest size) equals the gate's own")
  # a private exponent that is wrong: the signature does not raise back to the message and is never released (RFC 9474 Section 7.1)
  require_the_refusal(lambda: library.blind_core_sign(modulus_n, public_exponent_e, private_exponent_d + 2, bytes.fromhex(vector["blinded_msg"])), "signing_failure", f"{name}: a wrong private exponent gives signing_failure and no signature")
  # the strict verification: the encoding that the gate makes equals the RFC's, and the textbook signature of it equals the RFC's signature
  embits = modulus_n.bit_length() - 1
  require_that(encode_a_message_with_emsa_pss_in_the_way_of_the_gate(prepared_message, embits, salt_octets).hex() == vector["encoded_msg"], f"{name}: the encoding that the gate makes equals the RFC's (the gate's encoder is not vacuous)")

  def sign_the_encoding_of_the_gate(message_for_the_verifier: bytes, damage: Optional[str]) -> Optional[bytes]:
    encoded_integer = int.from_bytes(encode_a_message_with_emsa_pss_in_the_way_of_the_gate(message_for_the_verifier, embits, salt_octets, damage), "big")
    return pow(encoded_integer, private_exponent_d, modulus_n).to_bytes(modulus_octet_count, "big") if encoded_integer < modulus_n else None

  control_signature = sign_the_encoding_of_the_gate(prepared_message, None)
  require_that(control_signature is not None and control_signature.hex() == vector["sig"], f"{name}: the textbook RSA signature of the gate's encoding equals the RFC's signature")

  def is_accepted_by_the_library_and_by_cryptography(message_for_the_verifier: bytes, signature: bytes) -> Tuple[bool, bool]:
    return (bool(library.blind_core_verify(modulus_n, public_exponent_e, variant, message_for_the_verifier, signature)),
            allowance_helpers.verify_a_signature_with_the_cryptography_package(modulus_n, public_exponent_e, message_for_the_verifier, signature, salt_length))

  for damage, description in (("trailer", "a last octet that is not 0xbc"), ("top_bit", "the bit that must stay clear set"), ("padding", "one octet of the zero padding that is 1"),
                              ("separator", "the octet 0x02 where 0x01 must separate the padding from the salt")):
    for attempt in range(400):
      message_for_the_verifier = prepared_message if attempt == 0 else prepared_message + bytes([attempt // 256, attempt % 256])
      damaged_signature = sign_the_encoding_of_the_gate(message_for_the_verifier, damage)
      if damaged_signature is not None:
        break
    require_that(damaged_signature is not None, f"{name}: the gate found an encoding with {description} that is below the modulus (the search is not vacuous)")
    require_that(is_accepted_by_the_library_and_by_cryptography(message_for_the_verifier, sign_the_encoding_of_the_gate(message_for_the_verifier, None) or b"") == (True, True),
                 f"{name}: the undamaged signature of the same message is accepted by the library and by `cryptography` (the control of {damage})")
    require_that(is_accepted_by_the_library_and_by_cryptography(message_for_the_verifier, damaged_signature) == (False, False),
                 f"{name}: a valid RSA signature of an encoding with {description} is refused by the library and by `cryptography`")
  # the form of the signature: one octet too long (a leading zero), and the signature plus the modulus (the same value modulo the modulus, but not a signature in the range 0 to n - 1)
  require_that(is_accepted_by_the_library_and_by_cryptography(prepared_message, b"\x00" + control_signature) == (False, False), f"{name}: a signature with an extra leading zero octet is refused by the library and by `cryptography`")
  for attempt in range(1000):
    message_for_the_verifier = prepared_message if attempt == 0 else prepared_message + bytes([attempt // 256, attempt % 256])
    signature_below_the_modulus = sign_the_encoding_of_the_gate(message_for_the_verifier, None)
    if int.from_bytes(signature_below_the_modulus, "big") + modulus_n < 1 << (8 * modulus_octet_count):
      break
  else:
    require_that(False, f"{name}: the gate found a signature that stays below 2^{8 * modulus_octet_count} when the modulus is added (the search is not vacuous)")
  require_that(is_accepted_by_the_library_and_by_cryptography(message_for_the_verifier, signature_below_the_modulus) == (True, True), f"{name}: the control of the signature plus the modulus is accepted")
  signature_plus_the_modulus = (int.from_bytes(signature_below_the_modulus, "big") + modulus_n).to_bytes(modulus_octet_count, "big")
  require_that(is_accepted_by_the_library_and_by_cryptography(message_for_the_verifier, signature_plus_the_modulus) == (False, False),
               f"{name}: the signature plus the modulus (the same value modulo the modulus) is refused by the library and by `cryptography`")


# ------------------------------------------------------------------------------------------------------------------------------------ checks 2 and 3: the honest runs

class HonestRun(NamedTuple):
  """Everything that the later checks need of one honest run: who held what, and what the mint saw (the grant view and the spend view)."""
  description: str
  mint_library: Any
  wallet_library: Any
  mint: allowance_helpers.MintHandle
  wallet: allowance_helpers.WalletHandle
  grant_request: Dict[str, Any]
  presentation: Dict[str, Any]
  fresh_challenge: str
  blind_signatures_of_the_grant: List[str]
  tokens_after_the_grant: List[Dict[str, Any]]
  spend_requests: List[Dict[str, Any]]
  change_blind_signatures_of_each_spend: List[List[str]]


def run_the_honest_allowance(libraries: Dict[str, Any], mint_library: Any, wallet_library: Any, agent_position: int) -> HonestRun:
  description = f"mint {mint_library.language_name}, wallet {wallet_library.language_name}"
  key_numbers = libraries["key_numbers"]
  mint = build_a_mint(libraries, mint_library, MINT_IDENTIFIER, MINT_ORIGIN, key_numbers)
  wallet = wallet_library.new_wallet(MINT_IDENTIFIER, mint.public_keys_by_denomination)
  grant = ask_for_a_grant(libraries, mint_library, wallet_library, mint, wallet, agent_position, FIRST_PERIOD)
  require_that(grant.verdict.is_granted and grant.verdict.reason_code is None, f"{description}: the grant is made", f"{grant.verdict.reason_code}")
  request = grant.request
  require_that(request["period"] == FIRST_PERIOD and [piece["denomination"] for piece in request["blinded_messages"]] == [16, 4, 1],
               f"{description}: the wallet asks for 21 as the pieces 16, 4 and 1 (largest first) in the period {FIRST_PERIOD}", f"{request['period']}")
  for piece in request["blinded_messages"]:
    blinded_text = piece["blinded_message_hexadecimal"]
    require_that(len(blinded_text) == 512 and blinded_text == blinded_text.lower() and int(blinded_text, 16) < key_numbers[piece["denomination"]].modulus_n,
                 f"{description}: a blinded message is 256 octets of lowercase hexadecimal below the modulus of its denomination")
  expected_digest = allowance_helpers.oracle_digest_octets_of_a_grant_request(request)
  require_that(mint_library.compute_the_digest_octets_of_a_grant_request(request) == expected_digest == wallet_library.compute_the_digest_octets_of_a_grant_request(request),
               f"{description}: both libraries compute the digest of the grant request that the gate computes")
  require_that(grant.presentation["challenge"] == allowance_helpers.oracle_challenge_that_covers_a_grant_request(grant.fresh_challenge, request),
               f"{description}: the presentation answers the challenge that covers the fresh challenge and THIS request (the gate's own computation)")
  require_that(grant.presentation["scope"] == allowance_helpers.oracle_scope_text_of_a_grant(MINT_ORIGIN, FIRST_PERIOD), f"{description}: the presentation shows the scope of this mint and period (the gate's own text)",
               f"{grant.presentation['scope']}")
  for piece, signature_text in zip(request["blinded_messages"], grant.verdict.blind_signatures_hexadecimal):
    numbers = key_numbers[piece["denomination"]]
    require_that(bytes.fromhex(signature_text) == allowance_helpers.oracle_blind_signature_octets(numbers.modulus_n, numbers.private_exponent_d, bytes.fromhex(piece["blinded_message_hexadecimal"])),
                 f"{description}: the mint's answer for the piece of denomination {piece['denomination']} is the gate's own RSA private operation")
  tokens = require_the_balance_and_the_denominations_of_a_wallet(wallet_library, wallet, [16, 4, 1], f"{description}: after the grant")
  require_that(grant.balance_after == GRANT_AMOUNT, f"{description}: the wallet reports the balance 21 when it accepts the answer", f"{grant.balance_after}")
  require_that(len({token["serial_hexadecimal"] for token in tokens}) == 3 and len({token["message_prefix_hexadecimal"] for token in tokens}) == 3,
               f"{description}: the three tokens have three different serials and three different prefixes")
  for token, piece, signature_text in zip(sorted(tokens, key=lambda candidate: -candidate["denomination"]), request["blinded_messages"], grant.verdict.blind_signatures_hexadecimal):
    require_that(token["signature_hexadecimal"] != signature_text and token["signature_hexadecimal"] != piece["blinded_message_hexadecimal"],
                 f"{description}: the finished signature of a token is neither the blinded message nor the blind signature (the unblinding changed it)")
  verify_every_token_with_the_cryptography_package(libraries, tokens, MINT_IDENTIFIER, key_numbers, f"{description}: after the grant")
  tokens_after_the_grant = copy.deepcopy(tokens)  # the copy of the double-spending check: made before the first spend
  spend_requests: List[Dict[str, Any]] = []
  change_signatures_of_each_spend: List[List[str]] = []
  blinding_inverses_of_every_request_of_this_run = list(wallet_library.hidden_secret_of_a_pending_request(grant.pending))
  for step, (amount, expected_token_denominations, expected_change_denominations, expected_balance) in enumerate(EXPECTED_SPENDS_OF_THE_HONEST_RUN, start=1):
    memo = f"call batch worth {amount}"
    spend = spend_from_a_wallet(libraries, mint_library, wallet_library, mint, wallet, amount, memo)
    spend_request = spend.request
    blinding_inverses_of_every_request_of_this_run.extend(wallet_library.hidden_secret_of_a_pending_request(spend.pending))
    require_that([token["denomination"] for token in spend_request["tokens"]] == expected_token_denominations and [piece["denomination"] for piece in spend_request["change"]] == expected_change_denominations,
                 f"{description}: spend {amount} hands over the tokens {expected_token_denominations} and asks for the change {expected_change_denominations}",
                 f"{[token['denomination'] for token in spend_request['tokens']]} {[piece['denomination'] for piece in spend_request['change']]}")
    expected_digest = allowance_helpers.oracle_digest_octets_of_a_spend_request(spend_request)
    require_that(mint_library.compute_the_digest_octets_of_a_spend_request(spend_request) == expected_digest == wallet_library.compute_the_digest_octets_of_a_spend_request(spend_request),
                 f"{description}: both libraries compute the digest of spend request {step} that the gate computes")
    require_that(spend.verdict.is_accepted and spend.verdict.reason_code is None, f"{description}: spend {amount} is accepted", f"{spend.verdict.reason_code}")
    for piece, signature_text in zip(spend_request["change"], spend.verdict.change_blind_signatures_hexadecimal):
      numbers = key_numbers[piece["denomination"]]
      require_that(bytes.fromhex(signature_text) == allowance_helpers.oracle_blind_signature_octets(numbers.modulus_n, numbers.private_exponent_d, bytes.fromhex(piece["blinded_message_hexadecimal"])),
                   f"{description}: the mint's answer for the change piece of denomination {piece['denomination']} is the gate's own RSA private operation")
    require_that(spend.balance_after == expected_balance == wallet_library.balance_of_a_wallet(wallet), f"{description}: the balance after spend {amount} is {expected_balance}", f"{spend.balance_after}")
    log_entry = mint_library.spend_log_of_a_mint(mint)[-1]
    require_that(log_entry["nullifiers_hexadecimal"] == [allowance_helpers.oracle_nullifier_hexadecimal_of_a_token(token["denomination"], allowance_helpers.oracle_prepared_message_octets_of_a_token(MINT_IDENTIFIER, token))
                                                         for token in spend_request["tokens"]]
                 and log_entry["request_digest_hexadecimal"] == expected_digest.hex() and log_entry["amount"] == amount and log_entry["memo"] == memo
                 and log_entry["denominations_of_the_tokens"] == expected_token_denominations and log_entry["denominations_of_the_change"] == expected_change_denominations,
                 f"{description}: the mint's log of spend {amount} holds the nullifiers, the digest, the amount, the memo and the denominations that the gate computes", f"{sorted(log_entry)}")
    require_that(log_entry["serials_hexadecimal"] == [token["serial_hexadecimal"] for token in spend_request["tokens"]] and abs(log_entry["accepted_at_unix_seconds"] - time.time()) < 600,
                 f"{description}: the mint's log of spend {amount} holds the serials of the tokens and the time (by the clock of this machine, within ten minutes) at which it accepted them", f"{log_entry.get('accepted_at_unix_seconds')}")
    held_after_the_step = wallet_library.tokens_of_a_wallet(wallet)
    verify_every_token_with_the_cryptography_package(libraries, held_after_the_step, MINT_IDENTIFIER, key_numbers, f"{description}: after spend {amount}")
    spend_requests.append(copy.deepcopy(spend_request))
    change_signatures_of_each_spend.append(list(spend.verdict.change_blind_signatures_hexadecimal))
  require_the_balance_and_the_denominations_of_a_wallet(wallet_library, wallet, [], f"{description}: after the last spend")
  grant_log = mint_library.grant_log_of_a_mint(mint)
  require_that(len(mint_library.spend_log_of_a_mint(mint)) == 3 and len(grant_log) == 1 and grant_log[0]["period"] == FIRST_PERIOD and grant_log[0]["granted_amount"] == GRANT_AMOUNT
               and grant_log[0]["piece_count"] == 3, f"{description}: the mint's logs hold three spends and one grant of 21 in the period {FIRST_PERIOD}", f"{grant_log}")
  require_that(abs(grant_log[0]["granted_at_unix_seconds"] - time.time()) < 600, f"{description}: the mint's log of the grant holds the time (by the clock of this machine, within ten minutes) of the grant",
               f"{grant_log[0].get('granted_at_unix_seconds')}")
  # the blinding of the wallet is fresh for every blinded message: the grant blinded 3 messages and the change of spend 7 blinded 2 (a factor that repeated would repeat the hiding; the grant and the
  # change of spend 7 both hold a piece of denomination 1, whose key is the same, so a constant factor shows as a repeated inverse)
  expected_number_of_blinded_messages = 3 + sum(len(change) for _amount, _tokens, change, _balance in EXPECTED_SPENDS_OF_THE_HONEST_RUN)
  require_that(len(blinding_inverses_of_every_request_of_this_run) == expected_number_of_blinded_messages and len(set(blinding_inverses_of_every_request_of_this_run)) == expected_number_of_blinded_messages
               and all(inverse > 1 for inverse in blinding_inverses_of_every_request_of_this_run),
               f"{description}: the {expected_number_of_blinded_messages} blinded messages of the run have {expected_number_of_blinded_messages} different blinding inverses (none of them 0 or 1)",
               f"{len(blinding_inverses_of_every_request_of_this_run)} inverses, {len(set(blinding_inverses_of_every_request_of_this_run))} different")
  run = HonestRun(description, mint_library, wallet_library, mint, wallet, copy.deepcopy(request), copy.deepcopy(grant.presentation), grant.fresh_challenge,
                  list(grant.verdict.blind_signatures_hexadecimal), tokens_after_the_grant, spend_requests, change_signatures_of_each_spend)
  libraries["honest_runs"].append(run)
  return run


def run_check_2_the_honest_run_in_one_language(libraries: Dict[str, Any], evidence: Dict[str, Any]) -> None:
  print_check_banner(2, "the honest run in one language: a real presentation, grant 21, spend 5, 7 and 9 leaves 0, every token verified by `cryptography`, the mint's answers are the gate's own RSA operation")
  for library in (libraries["python"], libraries["javascript"]):
    began = time.time()
    run_the_honest_allowance(libraries, library, library, position_of_the_agent("honest_run_in_one_language", library.language_name))
    print(f"      {library.language_name}: grant 21 gave 16, 4 and 1; spends 5, 7 and 9 left 0; all tokens verify under `cryptography` ({time.time() - began:.1f} s)")
  evidence["honest_runs_in_one_language"] = 2


def run_check_3_the_honest_run_across_the_languages(libraries: Dict[str, Any], evidence: Dict[str, Any]) -> None:
  print_check_banner(3, "the honest run across the languages: a Python wallet with a JavaScript mint, a JavaScript wallet with a Python mint")
  for mint_library, wallet_library in ((libraries["javascript"], libraries["python"]), (libraries["python"], libraries["javascript"])):
    began = time.time()
    run_the_honest_allowance(libraries, mint_library, wallet_library, position_of_the_agent("honest_run_across_the_languages", mint_library.language_name))
    print(f"      wallet {wallet_library.language_name} with mint {mint_library.language_name}: the same sequence, every token verifies under `cryptography` ({time.time() - began:.1f} s)")
  evidence["honest_runs_across_the_languages"] = 2


# ------------------------------------------------------------------------------------------------------------------------------------ check 4: the grant refusals

def expect_the_grant_to_be_refused(mint_library: Any, language_pair: str, libraries: Dict[str, Any], mint: allowance_helpers.MintHandle, description: str, expected_reason_code: str,
                                   grant_request: Any, presentation: Any, fresh_challenge: Any, refusals_seen: List[Tuple[str, str]]) -> None:
  verdict = mint_library.grant(mint, grant_request, presentation, fresh_challenge, libraries["agents_world"], NOW)
  require_that(not verdict.is_granted and verdict.reason_code == expected_reason_code and verdict.blind_signatures_hexadecimal is None,
               f"{language_pair}: {description} is refused as {expected_reason_code}", f"{verdict}")
  refusals_seen.append((description, expected_reason_code))


def run_the_grant_refusals_against_one_mint(libraries: Dict[str, Any], mint_library: Any) -> Dict[str, Any]:
  wallet_library = the_other_language(libraries, mint_library)
  language_pair = f"mint {mint_library.language_name}, wallet {wallet_library.language_name}"
  world = libraries["agents_world"]
  key_numbers = libraries["key_numbers"]
  mint = build_a_mint(libraries, mint_library, MINT_IDENTIFIER, MINT_ORIGIN, key_numbers)
  wallet = wallet_library.new_wallet(MINT_IDENTIFIER, mint.public_keys_by_denomination)
  first_position = position_of_the_agent("grant_refusals_first_agent", mint_library.language_name)
  second_position = position_of_the_agent("grant_refusals_second_agent", mint_library.language_name)
  refusals_seen: List[Tuple[str, str]] = []
  pending, presentation, fresh = make_a_grant_request_and_its_presentation(libraries, mint_library, wallet_library, mint, wallet, first_position, FIRST_PERIOD)
  request = pending.request

  def refused(description: str, expected_reason_code: str, grant_request: Any, grant_presentation: Any, fresh_challenge: Any) -> None:
    expect_the_grant_to_be_refused(mint_library, language_pair, libraries, mint, description, expected_reason_code, grant_request, grant_presentation, fresh_challenge, refusals_seen)

  # (a) requests that are malformed or cannot be granted: refused before the fresh challenge is looked at, so the fresh challenge of the honest grant below is still good
  def request_with(change: Callable[[Dict[str, Any]], None]) -> Dict[str, Any]:
    damaged = copy.deepcopy(request)
    change(damaged)
    return damaged
  refused("a request that is not an object", "grant_request_malformed", None, presentation, fresh)
  refused("a request with an extra field", "grant_request_malformed", request_with(lambda damaged: damaged.update(note="x")), presentation, fresh)
  refused("a request without any piece", "grant_request_malformed", request_with(lambda damaged: damaged.update(blinded_messages=[])), presentation, fresh)
  refused("a period with the character |", "grant_request_malformed", request_with(lambda damaged: damaged.update(period="2026|12")), presentation, fresh)
  refused("a piece with an extra field", "grant_request_malformed", request_with(lambda damaged: damaged["blinded_messages"][0].update(note="x")), presentation, fresh)
  refused("a blinded message that is two characters too short", "grant_request_malformed",
          request_with(lambda damaged: damaged["blinded_messages"][0].update(blinded_message_hexadecimal=damaged["blinded_messages"][0]["blinded_message_hexadecimal"][:-2])), presentation, fresh)
  refused("a blinded message in capital letters", "grant_request_malformed",
          request_with(lambda damaged: damaged["blinded_messages"][0].update(blinded_message_hexadecimal=damaged["blinded_messages"][0]["blinded_message_hexadecimal"].upper())), presentation, fresh)
  refused("a blinded message that is not below the modulus", "grant_request_malformed",
          request_with(lambda damaged: damaged["blinded_messages"][0].update(blinded_message_hexadecimal="ff" * 256)), presentation, fresh)
  refused("a piece of a denomination that the mint has no key for", "denomination_unknown", request_with(lambda damaged: damaged["blinded_messages"][0].update(denomination=3)), presentation, fresh)
  # the edges of the denominations (found by reading the validators while the mutation checks of this gate were written: no row had named them): 65535 is the largest number that a request may
  # carry (the mint has no key for it), 65536, 0 and a boolean are not denominations at all
  refused("a piece of the denomination 65535 (the largest that a request may carry)", "denomination_unknown", request_with(lambda damaged: damaged["blinded_messages"][0].update(denomination=65535)), presentation, fresh)
  refused("a piece of the denomination 65536", "grant_request_malformed", request_with(lambda damaged: damaged["blinded_messages"][0].update(denomination=65536)), presentation, fresh)
  refused("a piece of the denomination 0", "grant_request_malformed", request_with(lambda damaged: damaged["blinded_messages"][0].update(denomination=0)), presentation, fresh)
  refused("a piece whose denomination is true", "grant_request_malformed", request_with(lambda damaged: damaged["blinded_messages"][0].update(denomination=True)), presentation, fresh)
  refused("a blinded message that equals the modulus of its denomination", "grant_request_malformed",
          request_with(lambda damaged: damaged["blinded_messages"][0].update(blinded_message_hexadecimal=key_numbers[damaged["blinded_messages"][0]["denomination"]].modulus_n.to_bytes(256, "big").hex())), presentation, fresh)
  refused("a blinded message that is a number", "grant_request_malformed", request_with(lambda damaged: damaged["blinded_messages"][0].update(blinded_message_hexadecimal=5)), presentation, fresh)
  refused("65 pieces", "grant_request_malformed", request_with(lambda damaged: damaged.update(blinded_messages=[copy.deepcopy(damaged["blinded_messages"][0]) for _index in range(65)])), presentation, fresh)
  for description, bad_period in (("a period of 41 octets", "x" * 41), ("a period of 21 characters of 2 octets each (42 octets)", "\u00e9" * 21), ("an empty period", ""), ("a period that is a number", 5),
                                  ("a period with the character DEL", "a\x7fb"), ("a period with a control character", "a\x1fb")):
    refused(description, "grant_request_malformed", request_with(lambda damaged: damaged.update(period=bad_period)), presentation, fresh)
  for wrong_amount in (20, 22):
    wrong_pending = wallet_library.make_a_grant_request(wallet, wrong_amount, FIRST_PERIOD)
    refused(f"a request for {wrong_amount} when the grant is 21", "grant_amount_wrong", wrong_pending.request, presentation, fresh)
  # (b) a fresh challenge that this mint never issued: refused, and the real one is not used up
  refused("a fresh challenge that this mint never issued", "fresh_challenge_unknown", request, presentation, make_a_random_fresh_challenge_wire_text())
  refused("a fresh challenge that is nothing", "fresh_challenge_unknown", request, presentation, None)
  refused("a fresh challenge that is an empty text", "fresh_challenge_unknown", request, presentation, "")
  # (c) the shapes of a bad presentation (each with a fresh challenge of its own: the format of the presentation is judged after the fresh challenge)
  refused("a presentation that is nothing", "presentation_not_an_object", request, None, mint_library.issue_a_fresh_challenge_for_one_grant(mint))
  refused("a presentation without any member", "presentation_wrong_recipe", request, {}, mint_library.issue_a_fresh_challenge_for_one_grant(mint))
  without_nickname = copy.deepcopy(presentation)
  del without_nickname["nickname"]
  refused("a presentation without its nickname", "presentation_field_missing", request, without_nickname, mint_library.issue_a_fresh_challenge_for_one_grant(mint))
  with_extra_member = copy.deepcopy(presentation)
  with_extra_member["note"] = "x"
  refused("a presentation with a member that its recipe does not define", "presentation_field_malformed", request, with_extra_member, mint_library.issue_a_fresh_challenge_for_one_grant(mint))
  # (d) real presentations made for something else: each is a real proof of this repository that the mint refuses for its own reason
  other_period_pending, other_period_presentation, other_period_fresh = make_a_grant_request_and_its_presentation(libraries, mint_library, wallet_library, mint, wallet, first_position, SECOND_PERIOD)
  refused("a presentation made for the next period", "scope_mismatch", request, other_period_presentation, other_period_fresh)
  _unused_pending, other_mint_presentation, other_mint_fresh = make_a_grant_request_and_its_presentation(libraries, mint_library, wallet_library, mint, wallet, first_position, FIRST_PERIOD,
                                                                                                         mint_origin_of_the_presentation=OTHER_MINT_ORIGIN)
  refused("a presentation made for another mint", "scope_mismatch", request, other_mint_presentation, other_mint_fresh)
  _another_pending, presentation_for_another_request, fresh_for_another_request = make_a_grant_request_and_its_presentation(libraries, mint_library, wallet_library, mint, wallet, first_position, FIRST_PERIOD)
  refused("a presentation made for another request of the same period", "challenge_mismatch", request, presentation_for_another_request, fresh_for_another_request)
  _third_pending, presentation_for_the_first_fresh_challenge, first_of_two_fresh_challenges = make_a_grant_request_and_its_presentation(libraries, mint_library, wallet_library, mint, wallet,
                                                                                                                                         first_position, FIRST_PERIOD)
  refused("a presentation made for another fresh challenge", "challenge_mismatch", _third_pending.request, presentation_for_the_first_fresh_challenge, mint_library.issue_a_fresh_challenge_for_one_grant(mint))
  nickname_of_another_agent = libraries["honest_runs"][0].presentation["nickname"]  # an agent's nickname at this mint and period (public: every honest presentation shows it)
  _fourth_pending, presentation_with_a_borrowed_nickname, fresh_for_the_borrowed_nickname = make_a_grant_request_and_its_presentation(libraries, mint_library, wallet_library, mint, wallet,
                                                                                                                                      first_position, FIRST_PERIOD)
  honest_presentation_of_the_fourth_request = copy.deepcopy(presentation_with_a_borrowed_nickname)
  presentation_with_a_borrowed_nickname["nickname"] = nickname_of_another_agent
  refused("a presentation whose nickname was replaced by another agent's", "proof_invalid", _fourth_pending.request, presentation_with_a_borrowed_nickname, fresh_for_the_borrowed_nickname)
  # a refused presentation uses up its fresh challenge (the mint takes it back whatever the outcome): the honest presentation of the same request, made for the same fresh challenge, comes too late
  # (found by reading while the mutation checks were written: no row asked for it; a mint that took the challenge back only after a good presentation would let anybody retry one challenge)
  refused("the honest presentation of that request after a refused one used up the fresh challenge", "fresh_challenge_unknown", _fourth_pending.request, honest_presentation_of_the_fourth_request,
          fresh_for_the_borrowed_nickname)
  # (e) the honest grant: nothing above used up its fresh challenge; then the rules about repeating
  verdict = mint_library.grant(mint, request, presentation, fresh, world, NOW)
  require_that(verdict.is_granted and verdict.reason_code is None, f"{language_pair}: after {len(refusals_seen)} refusals the honest grant is made (its fresh challenge was not used up)", f"{verdict}")
  require_that(wallet_library.accept_the_answer_to_a_grant(wallet, pending, verdict.blind_signatures_hexadecimal) == GRANT_AMOUNT, f"{language_pair}: the wallet holds 21 after the honest grant")
  refused("the honest grant again (its fresh challenge is spent)", "fresh_challenge_unknown", request, presentation, fresh)
  second_pending, second_presentation, second_fresh = make_a_grant_request_and_its_presentation(libraries, mint_library, wallet_library, mint, wallet, first_position, FIRST_PERIOD)
  refused("a second grant for the same unit and period (a new request, a new fresh challenge, a valid proof)", "participation_already_recorded", second_pending.request, second_presentation, second_fresh)
  next_period_record = ask_for_a_grant(libraries, mint_library, wallet_library, mint, wallet, first_position, SECOND_PERIOD)
  require_that(next_period_record.verdict.is_granted and next_period_record.balance_after == 2 * GRANT_AMOUNT,
               f"{language_pair}: the same unit receives a grant for the next period ({next_period_record.verdict.reason_code})")
  second_wallet = wallet_library.new_wallet(MINT_IDENTIFIER, mint.public_keys_by_denomination)
  other_unit_record = ask_for_a_grant(libraries, mint_library, wallet_library, mint, second_wallet, second_position, FIRST_PERIOD)
  require_that(other_unit_record.verdict.is_granted and other_unit_record.balance_after == GRANT_AMOUNT, f"{language_pair}: another unit receives a grant for the first period ({other_unit_record.verdict.reason_code})")
  grant_log = mint_library.grant_log_of_a_mint(mint)
  require_that([(entry["period"], entry["granted_amount"], entry["piece_count"]) for entry in grant_log] == [(FIRST_PERIOD, GRANT_AMOUNT, 3), (SECOND_PERIOD, GRANT_AMOUNT, 3), (FIRST_PERIOD, GRANT_AMOUNT, 3)],
               f"{language_pair}: the mint's grant log holds exactly the three grants that were made", f"{grant_log}")
  return {"language_pair": language_pair, "number_of_refusals": len(refusals_seen), "refusals": refusals_seen}


def run_check_4_the_grant_refusals(libraries: Dict[str, Any], evidence: Dict[str, Any]) -> None:
  print_check_banner(4, "grant refusals in each language: every shape of bad request and presentation with its own reason, real presentations made for something else, then the honest grant, its replay, a second grant and the next period")
  evidence["grant_refusals"] = {}
  for mint_library in (libraries["python"], libraries["javascript"]):
    began = time.time()
    result = run_the_grant_refusals_against_one_mint(libraries, mint_library)
    evidence["grant_refusals"][mint_library.language_name] = result
    print(f"      {result['language_pair']}: {result['number_of_refusals']} refusals each with its own reason, then 3 grants (honest, next period, other unit) and the replay and the second grant refused ({time.time() - began:.1f} s)")


# ------------------------------------------------------------------------------------------------------------------------------------ check 5: the spend refusals

class SpendFixture(NamedTuple):
  """A mint R of one language with a wallet that holds 21 (a REAL grant), and the tokens of two other mints: D has the same identifier and other keys, E has the same keys and another identifier."""
  mint_library: Any
  wallet_library: Any
  mint: allowance_helpers.MintHandle
  wallet: allowance_helpers.WalletHandle
  tokens_of_the_mint_with_other_keys: List[Dict[str, Any]]
  tokens_of_the_mint_with_another_identifier: List[Dict[str, Any]]


def get_the_spend_fixture(libraries: Dict[str, Any], mint_library: Any) -> SpendFixture:
  language_name = mint_library.language_name
  if language_name not in libraries["spend_fixtures"]:
    wallet_library = the_other_language(libraries, mint_library)
    mint = build_a_mint(libraries, mint_library, MINT_IDENTIFIER, MINT_ORIGIN, libraries["key_numbers"])
    wallet = wallet_library.new_wallet(MINT_IDENTIFIER, mint.public_keys_by_denomination)
    record = ask_for_a_grant(libraries, mint_library, wallet_library, mint, wallet, position_of_the_agent("spend_refusals_agent", language_name), FIRST_PERIOD)
    require_that(record.verdict.is_granted, f"mint {language_name}: the grant for the spend fixture is made", f"{record.verdict.reason_code}")
    # D: the same identifier, other keys
    mint_with_other_keys = build_a_mint(libraries, mint_library, MINT_IDENTIFIER, MINT_ORIGIN, libraries["other_key_numbers"])
    wallet_with_other_keys = wallet_library.new_wallet(MINT_IDENTIFIER, mint_with_other_keys.public_keys_by_denomination)
    record_d = ask_for_a_grant(libraries, mint_library, wallet_library, mint_with_other_keys, wallet_with_other_keys, position_of_the_agent("mint_with_other_keys_agent", language_name), FIRST_PERIOD)
    require_that(record_d.verdict.is_granted, f"mint {language_name}: the grant of the mint with other keys is made", f"{record_d.verdict.reason_code}")
    # E: the same keys, another identifier
    mint_with_another_identifier = build_a_mint(libraries, mint_library, OTHER_MINT_IDENTIFIER, MINT_ORIGIN, libraries["key_numbers"])
    wallet_with_another_identifier = wallet_library.new_wallet(OTHER_MINT_IDENTIFIER, mint_with_another_identifier.public_keys_by_denomination)
    record_e = ask_for_a_grant(libraries, mint_library, wallet_library, mint_with_another_identifier, wallet_with_another_identifier,
                               position_of_the_agent("mint_with_other_identifier_agent", language_name), FIRST_PERIOD)
    require_that(record_e.verdict.is_granted, f"mint {language_name}: the grant of the mint with another identifier is made", f"{record_e.verdict.reason_code}")
    libraries["spend_fixtures"][language_name] = SpendFixture(mint_library, wallet_library, mint, wallet, wallet_library.tokens_of_a_wallet(wallet_with_other_keys),
                                                              wallet_library.tokens_of_a_wallet(wallet_with_another_identifier))
  return libraries["spend_fixtures"][language_name]


def flip_one_hexadecimal_digit(text: str, position: int) -> str:
  return text[:position] + format(int(text[position], 16) ^ 1, "x") + text[position + 1:]


def run_the_spend_refusals_against_one_mint(libraries: Dict[str, Any], mint_library: Any) -> Dict[str, Any]:
  fixture = get_the_spend_fixture(libraries, mint_library)
  language_pair = f"mint {mint_library.language_name}, wallet {fixture.wallet_library.language_name}"
  require_the_balance_and_the_denominations_of_a_wallet(fixture.wallet_library, fixture.wallet, [16, 4, 1], f"{language_pair}: before the refusals")
  base_pending = fixture.wallet_library.make_a_spend_request(fixture.wallet, 7, "a base request")
  base = base_pending.request
  require_that([token["denomination"] for token in base["tokens"]] == [1, 4, 16] and [piece["denomination"] for piece in base["change"]] == [8, 4, 2],
               f"{language_pair}: the base request spends 7 with the tokens 1, 4 and 16 and asks for the change 8, 4 and 2", f"{base}"[:200])
  token_of_the_mint_with_other_keys = [token for token in fixture.tokens_of_the_mint_with_other_keys if token["denomination"] == 16][0]
  token_of_the_mint_with_another_identifier = [token for token in fixture.tokens_of_the_mint_with_another_identifier if token["denomination"] == 16][0]
  cases: List[Tuple[str, str, Any]] = []

  def case(description: str, expected_reason_code: str, change: Callable[[Dict[str, Any]], None]) -> None:
    damaged = copy.deepcopy(base)
    change(damaged)
    cases.append((description, expected_reason_code, damaged))

  # the sum and the change
  case("spending 22 with tokens worth 21", "amount_exceeds_tokens", lambda damaged: damaged.update(amount=22))
  case("a change that is one too little (amount 6 asks for the change 15, the pieces make 14)", "change_does_not_add_up", lambda damaged: damaged.update(amount=6))
  case("no change at all when 14 is due", "change_does_not_add_up", lambda damaged: damaged.update(change=[]))
  case("change when nothing is due (amount 21 and the pieces 8, 4 and 2)", "change_does_not_add_up", lambda damaged: damaged.update(amount=21))
  case("a change piece of a denomination that the mint has no key for", "change_denomination_unknown", lambda damaged: damaged["change"][0].update(denomination=3))
  # the tokens
  case("a token of a denomination that the mint has no key for", "token_denomination_unknown", lambda damaged: damaged["tokens"][0].update(denomination=32))
  case("a token whose value was changed: the 16 signature presented as 1", "token_signature_invalid", lambda damaged: damaged["tokens"][2].update(denomination=1))
  case("a token whose value was changed: the 1 signature presented as 2", "token_signature_invalid", lambda damaged: damaged["tokens"][0].update(denomination=2))
  case("a signature with one hexadecimal digit changed", "token_signature_invalid",
       lambda damaged: damaged["tokens"][0].update(signature_hexadecimal=flip_one_hexadecimal_digit(damaged["tokens"][0]["signature_hexadecimal"], 300)))
  case("a serial with one hexadecimal digit changed", "token_signature_invalid", lambda damaged: damaged["tokens"][0].update(serial_hexadecimal=flip_one_hexadecimal_digit(damaged["tokens"][0]["serial_hexadecimal"], 10)))
  case("a message prefix with one hexadecimal digit changed", "token_signature_invalid",
       lambda damaged: damaged["tokens"][0].update(message_prefix_hexadecimal=flip_one_hexadecimal_digit(damaged["tokens"][0]["message_prefix_hexadecimal"], 10)))
  case("a token of a mint with the same identifier and other keys", "token_signature_invalid",
       lambda damaged: damaged.update(amount=16, tokens=[copy.deepcopy(token_of_the_mint_with_other_keys)], change=[]))
  case("a token of a mint with the same keys and another identifier", "token_signature_invalid",
       lambda damaged: damaged.update(amount=16, tokens=[copy.deepcopy(token_of_the_mint_with_another_identifier)], change=[]))
  case("the same token twice in one request", "token_repeated_in_one_request", lambda damaged: damaged.update(tokens=[damaged["tokens"][0], copy.deepcopy(damaged["tokens"][0])]))
  # the shapes
  case("a request with an extra field", "spend_request_malformed", lambda damaged: damaged.update(note="x"))
  case("a request without a memo", "spend_request_malformed", lambda damaged: damaged.pop("memo"))
  for bad_amount in (0, -1, True, "7", 2 ** 31):
    case(f"the amount {bad_amount!r}", "spend_request_malformed", lambda damaged, bad_amount=bad_amount: damaged.update(amount=bad_amount))
  case("the largest amount that a request may carry, 2 ** 31 - 1, with tokens worth 21", "amount_exceeds_tokens", lambda damaged: damaged.update(amount=2 ** 31 - 1))
  case("a memo that is a number", "spend_request_malformed", lambda damaged: damaged.update(memo=7))
  case("a memo of 201 octets", "spend_request_malformed", lambda damaged: damaged.update(memo="m" * 201))
  case("a memo that is not well-formed Unicode", "spend_request_malformed", lambda damaged: damaged.update(memo="pay \ud800 now"))
  case("no token at all", "spend_request_malformed", lambda damaged: damaged.update(tokens=[]))
  case("65 tokens", "spend_request_malformed", lambda damaged: damaged.update(tokens=[copy.deepcopy(damaged["tokens"][0]) for _index in range(65)]))
  case("a token with an extra field", "spend_request_malformed", lambda damaged: damaged["tokens"][0].update(note="x"))
  case("a token that is not an object", "spend_request_malformed", lambda damaged: damaged["tokens"].__setitem__(0, "a token"))
  case("a serial of 62 hexadecimal digits", "spend_request_malformed", lambda damaged: damaged["tokens"][0].update(serial_hexadecimal=damaged["tokens"][0]["serial_hexadecimal"][:-2]))
  case("a signature in capital letters", "spend_request_malformed", lambda damaged: damaged["tokens"][0].update(signature_hexadecimal=damaged["tokens"][0]["signature_hexadecimal"].upper()))
  case("a message prefix of 31 octets", "spend_request_malformed", lambda damaged: damaged["tokens"][0].update(message_prefix_hexadecimal=damaged["tokens"][0]["message_prefix_hexadecimal"][:-2]))
  case("a change piece with an extra field", "spend_request_malformed", lambda damaged: damaged["change"][0].update(note="x"))
  case("a change piece two characters too short", "spend_request_malformed",
       lambda damaged: damaged["change"][0].update(blinded_message_hexadecimal=damaged["change"][0]["blinded_message_hexadecimal"][:-2]))
  case("a change piece that is not below the modulus", "spend_request_malformed", lambda damaged: damaged["change"][0].update(blinded_message_hexadecimal="ff" * 256))
  # the edges of the denominations, of the change and of the modulus (found by reading the validators while the mutation checks of this gate were written: no row had named them)
  case("a token of the denomination 65535 (the largest that a request may carry; the mint has no key for it)", "token_denomination_unknown", lambda damaged: damaged["tokens"][0].update(denomination=65535))
  case("a token of the denomination 65536", "spend_request_malformed", lambda damaged: damaged["tokens"][0].update(denomination=65536))
  case("a token of the denomination 0", "spend_request_malformed", lambda damaged: damaged["tokens"][0].update(denomination=0))
  case("a token whose denomination is true", "spend_request_malformed", lambda damaged: damaged["tokens"][0].update(denomination=True))
  case("a token field that is a number", "spend_request_malformed", lambda damaged: damaged["tokens"][0].update(serial_hexadecimal=5))
  case("a change piece of the denomination 65535 (the mint has no key for it)", "change_denomination_unknown", lambda damaged: damaged["change"][0].update(denomination=65535))
  case("a change piece of the denomination 65536", "spend_request_malformed", lambda damaged: damaged["change"][0].update(denomination=65536))
  case("a change piece that equals the modulus of its denomination", "spend_request_malformed",
       lambda damaged: damaged["change"][0].update(blinded_message_hexadecimal=libraries["key_numbers"][damaged["change"][0]["denomination"]].modulus_n.to_bytes(256, "big").hex()))
  case("65 change pieces", "spend_request_malformed", lambda damaged: damaged.update(change=[copy.deepcopy(damaged["change"][0]) for _index in range(65)]))
  case("change that is not a list", "spend_request_malformed", lambda damaged: damaged.update(change="none"))
  case("tokens that are not a list", "spend_request_malformed", lambda damaged: damaged.update(tokens="all"))
  number_of_log_entries_before = len(mint_library.spend_log_of_a_mint(fixture.mint))
  for description, expected_reason_code, damaged_request in cases:
    verdict = mint_library.spend(fixture.mint, damaged_request)
    require_that(not verdict.is_accepted and verdict.reason_code == expected_reason_code and verdict.change_blind_signatures_hexadecimal is None,
                 f"{language_pair}: {description} is refused as {expected_reason_code}", f"{verdict}")
  require_that(len(mint_library.spend_log_of_a_mint(fixture.mint)) == number_of_log_entries_before == 0, f"{language_pair}: none of the {len(cases)} refusals added anything to the mint's log")
  require_the_balance_and_the_denominations_of_a_wallet(fixture.wallet_library, fixture.wallet, [16, 4, 1], f"{language_pair}: after the refusals")
  # a mint whose key for the denomination 8 holds a wrong private exponent releases no signature that it cannot check (RFC 9474 Section 7.1): the tokens are good but the change of 8 cannot be signed, so the
  # spend is refused as signing_failure, again and again (the tokens were not recorded as spent before the signing failed) and its log stays empty (found by reading the mint while the mutation checks
  # of this gate were written: no row made a mint sign wrongly, so the reason code of that failure was never seen)
  numbers_of_eight = libraries["key_numbers"][8]
  key_numbers_with_a_faulty_key_for_eight = dict(libraries["key_numbers"])
  key_numbers_with_a_faulty_key_for_eight[8] = allowance_helpers.MintKeyNumbersMadeByTheGate(8, numbers_of_eight.modulus_n, numbers_of_eight.public_exponent_e, numbers_of_eight.private_exponent_d + 2)
  mint_with_a_faulty_key = build_a_mint(libraries, mint_library, MINT_IDENTIFIER, MINT_ORIGIN, key_numbers_with_a_faulty_key_for_eight)
  for attempt in (1, 2):
    verdict = mint_library.spend(mint_with_a_faulty_key, copy.deepcopy(base))
    require_that(not verdict.is_accepted and verdict.reason_code == "signing_failure" and verdict.change_blind_signatures_hexadecimal is None,
                 f"{language_pair}: attempt {attempt} of the same spend at a mint whose key for 8 is faulty is refused as signing_failure (never token_already_spent: nothing was recorded)", f"{verdict}")
  require_that(len(mint_library.spend_log_of_a_mint(mint_with_a_faulty_key)) == 0, f"{language_pair}: the faulty mint's log is empty")
  return {"language_pair": language_pair, "number_of_refusals": len(cases) + 2}


def run_check_5_the_spend_refusals(libraries: Dict[str, Any], evidence: Dict[str, Any]) -> None:
  print_check_banner(5, "spend refusals in each language: more than the sum, change that does not add up, a token with a changed value, another mint's token (other keys; same keys and another identifier), and every malformed shape")
  evidence["spend_refusals"] = {}
  for mint_library in (libraries["python"], libraries["javascript"]):
    began = time.time()
    result = run_the_spend_refusals_against_one_mint(libraries, mint_library)
    evidence["spend_refusals"][mint_library.language_name] = result
    print(f"      {result['language_pair']}: {result['number_of_refusals']} refusals each with its own reason; the mint's log is still empty and the wallet still holds its 21 ({time.time() - began:.1f} s)")


# ------------------------------------------------------------------------------------------------------------------------------------ check 6: double spending, the lost answer and the race

def make_an_answer_of_the_gate_for_the_pieces_of_a_request(key_numbers_by_denomination: Dict[int, Any], request: Dict[str, Any], member_name_of_the_pieces: str) -> List[str]:
  """The blind signatures that a mint would give, made by the GATE (textbook RSA with its own copy of the private exponents)."""
  signatures = []
  for piece in request[member_name_of_the_pieces]:
    numbers = key_numbers_by_denomination[piece["denomination"]]
    signatures.append(allowance_helpers.oracle_blind_signature_octets(numbers.modulus_n, numbers.private_exponent_d, bytes.fromhex(piece["blinded_message_hexadecimal"])).hex())
  return signatures


def run_the_double_spending_scenarios_against_one_mint(libraries: Dict[str, Any], mint_library: Any) -> Dict[str, Any]:
  fixture = get_the_spend_fixture(libraries, mint_library)
  wallet_library = fixture.wallet_library
  mint, wallet = fixture.mint, fixture.wallet
  language_pair = f"mint {mint_library.language_name}, wallet {wallet_library.language_name}"
  key_numbers = libraries["key_numbers"]
  copy_of_the_tokens = copy.deepcopy(require_the_balance_and_the_denominations_of_a_wallet(wallet_library, wallet, [16, 4, 1], f"{language_pair}: the tokens of the spend fixture, after the refusals of check 5"))
  # (a) the lost answer: the mint accepts, the answer never arrives, the wallet asks again with the identical request and gets the identical answer
  lost_answer_spend = spend_from_a_wallet(libraries, mint_library, wallet_library, mint, wallet, 7, "the answer is lost", accept_the_answer=False)
  require_that(lost_answer_spend.verdict.is_accepted and [piece["denomination"] for piece in lost_answer_spend.request["change"]] == [8, 4, 2],
               f"{language_pair}: the mint accepts a spend of 7 with the tokens 1, 4 and 16 (every token of the wallet is still good after the refusals of check 5)", f"{lost_answer_spend.verdict}")
  repeated_verdict = mint_library.spend(mint, copy.deepcopy(lost_answer_spend.request))
  require_that(repeated_verdict.is_accepted and repeated_verdict.change_blind_signatures_hexadecimal == lost_answer_spend.verdict.change_blind_signatures_hexadecimal,
               f"{language_pair}: an identical request that is repeated gets the identical answer (so a lost answer is not a lost change)", f"{repeated_verdict.reason_code}")
  require_that(len(mint_library.spend_log_of_a_mint(mint)) == 1, f"{language_pair}: the repeat added nothing to the mint's log")
  require_that(wallet_library.accept_the_answer_to_a_spend(wallet, lost_answer_spend.pending, repeated_verdict.change_blind_signatures_hexadecimal) == 14,
               f"{language_pair}: the wallet finishes the spend with the repeated answer and holds 14")
  require_the_refusal(lambda: wallet_library.accept_the_answer_to_a_spend(wallet, lost_answer_spend.pending, repeated_verdict.change_blind_signatures_hexadecimal), "request_already_finished",
                      f"{language_pair}: the wallet refuses the same answer a second time")
  tokens_after_the_lost_answer = require_the_balance_and_the_denominations_of_a_wallet(wallet_library, wallet, [8, 4, 2], f"{language_pair}: after the repeated answer")
  verify_every_token_with_the_cryptography_package(libraries, tokens_after_the_lost_answer, MINT_IDENTIFIER, key_numbers, f"{language_pair}: the change")
  # (b) the same tokens again: in another request, as a copy made before the first spend, singly and all together
  another_request = copy.deepcopy(lost_answer_spend.request)
  another_request["memo"] = "the same tokens in another request"
  verdict = mint_library.spend(mint, another_request)
  require_that(not verdict.is_accepted and verdict.reason_code == "token_already_spent", f"{language_pair}: the same tokens in a request with another memo are refused", f"{verdict}")
  for token in copy_of_the_tokens:
    verdict = mint_library.spend(mint, {"amount": token["denomination"], "memo": "a copy made before the first spend", "tokens": [copy.deepcopy(token)], "change": []})
    require_that(not verdict.is_accepted and verdict.reason_code == "token_already_spent", f"{language_pair}: a copy of the token of denomination {token['denomination']} is refused for ever", f"{verdict}")
  verdict = mint_library.spend(mint, {"amount": 21, "memo": "all the copies", "tokens": copy.deepcopy(copy_of_the_tokens), "change": []})
  require_that(not verdict.is_accepted and verdict.reason_code == "token_already_spent", f"{language_pair}: all three copies together are refused", f"{verdict}")
  require_that(len(mint_library.spend_log_of_a_mint(mint)) == 1, f"{language_pair}: none of the refusals added anything to the mint's log")
  # (c) eight spends of one set of tokens at the same time (Python: threads; JavaScript: in a row, its spend has no await)
  pendings = [wallet_library.make_a_spend_request(wallet, 14, f"race {index}") for index in range(8)]
  verdicts: List[Optional[allowance_helpers.SpendVerdictOfOneLanguage]] = [None] * 8
  if mint_library.language_name == "python":
    barrier = threading.Barrier(8)
    previous_switch_interval = sys.getswitchinterval()
    sys.setswitchinterval(1e-6)  # the interpreter may then change thread after almost any instruction, which gives a mint without its lock the best chance to accept two spends

    def spend_when_every_thread_is_ready(index: int) -> None:
      barrier.wait()
      verdicts[index] = mint_library.spend(mint, pendings[index].request)

    threads = [threading.Thread(target=spend_when_every_thread_is_ready, args=(index,)) for index in range(8)]
    try:
      for thread in threads:
        thread.start()
      for thread in threads:
        thread.join(timeout=300)
    finally:
      sys.setswitchinterval(previous_switch_interval)
    require_that(all(verdict is not None for verdict in verdicts), f"{language_pair}: all eight simultaneous spends finished")
  else:
    for index in range(8):
      verdicts[index] = mint_library.spend(mint, pendings[index].request)
  accepted_indexes = [index for index, verdict in enumerate(verdicts) if verdict is not None and verdict.is_accepted]
  require_that(len(accepted_indexes) == 1, f"{language_pair}: of eight spends of the same tokens exactly one is accepted", f"accepted: {accepted_indexes}")
  require_that(all(verdict.reason_code == "token_already_spent" for index, verdict in enumerate(verdicts) if index not in accepted_indexes),
               f"{language_pair}: the seven others are refused as token_already_spent", f"{[verdict.reason_code for verdict in verdicts if verdict is not None]}")
  require_that(wallet_library.accept_the_answer_to_a_spend(wallet, pendings[accepted_indexes[0]], verdicts[accepted_indexes[0]].change_blind_signatures_hexadecimal) == 0,
               f"{language_pair}: the wallet finishes the winning spend (14 spent, no change) and holds nothing")
  require_that(len(mint_library.spend_log_of_a_mint(mint)) == 2, f"{language_pair}: the mint's log holds the spend of 7 and the winner of the race and nothing else")
  return {"language_pair": language_pair, "winner_of_the_race": accepted_indexes[0]}


def run_the_wallet_refusals_with_answers_made_by_the_gate(libraries: Dict[str, Any], wallet_library: Any) -> int:
  """A wallet of one language gets answers that the GATE made (textbook RSA with its own copy of the private exponents), damaged in every way, and then the right answer."""
  key_numbers = libraries["key_numbers"]
  other_key_numbers = libraries["other_key_numbers"]
  wallet = wallet_library.new_wallet(MINT_IDENTIFIER, {denomination: (numbers.modulus_n, numbers.public_exponent_e) for denomination, numbers in key_numbers.items()})
  pending = wallet_library.make_a_grant_request(wallet, GRANT_AMOUNT, "2030-01")
  remember_a_text_for_the_secret_scan(libraries, pending.request)
  remember_the_blinding_secrets_of_a_pending_request(libraries, wallet_library, pending, "grant request of the wallet refusal test")
  right_answer = make_an_answer_of_the_gate_for_the_pieces_of_a_request(key_numbers, pending.request, "blinded_messages")
  answer_of_another_mint = make_an_answer_of_the_gate_for_the_pieces_of_a_request(other_key_numbers, pending.request, "blinded_messages")
  language = wallet_library.language_name
  damaged_answers = [
    ("an answer with too few signatures", "answer_malformed", right_answer[:2]),
    ("an answer with too many signatures", "answer_malformed", right_answer + [right_answer[0]]),
    ("an answer that is a text", "answer_malformed", "not a list"),
    ("a signature two characters too short", "answer_malformed", [right_answer[0][:-2]] + right_answer[1:]),
    ("a signature in capital letters", "answer_malformed", [right_answer[0].upper()] + right_answer[1:]),
    ("a signature with one hexadecimal digit changed", "answer_invalid", [right_answer[0], flip_one_hexadecimal_digit(right_answer[1], 100), right_answer[2]]),
    ("the signatures of two pieces swapped", "answer_invalid", [right_answer[1], right_answer[0], right_answer[2]]),
    ("the answer of another mint (other keys)", "answer_invalid", answer_of_another_mint)]
  for description, expected_reason_code, answer in damaged_answers:
    require_the_refusal(lambda: wallet_library.accept_the_answer_to_a_grant(wallet, pending, answer), expected_reason_code, f"{language}: the wallet refuses {description}")
    require_that(wallet_library.balance_of_a_wallet(wallet) == 0 and wallet_library.number_of_tokens_of_a_wallet(wallet) == 0, f"{language}: the wallet kept nothing from {description}")
  require_that(wallet_library.accept_the_answer_to_a_grant(wallet, pending, right_answer) == GRANT_AMOUNT,
               f"{language}: after {len(damaged_answers)} refusals the wallet accepts the answer that the gate made (its pending request was not used up by the refusals)")
  verify_every_token_with_the_cryptography_package(libraries, wallet_library.tokens_of_a_wallet(wallet), MINT_IDENTIFIER, key_numbers, f"{language}: the tokens made from the gate's answer")
  require_the_refusal(lambda: wallet_library.accept_the_answer_to_a_grant(wallet, pending, right_answer), "request_already_finished", f"{language}: the wallet refuses the right answer a second time")
  require_that(wallet_library.balance_of_a_wallet(wallet) == GRANT_AMOUNT, f"{language}: the second attempt did not add a second 21")
  return len(damaged_answers)


def run_check_6_double_spending_the_lost_answer_the_race_and_the_wallet(libraries: Dict[str, Any], evidence: Dict[str, Any]) -> None:
  print_check_banner(6, "double spending in each language: the lost answer repeated, the same tokens again, a copy made before the first spend, eight spends at once; a wallet refuses damaged answers")
  evidence["double_spending"] = {}
  for mint_library in (libraries["python"], libraries["javascript"]):
    began = time.time()
    result = run_the_double_spending_scenarios_against_one_mint(libraries, mint_library)
    evidence["double_spending"][mint_library.language_name] = result
    print(f"      {result['language_pair']}: the repeated answer was identical, the copies and the same tokens in other requests were refused, one of eight spends won ({time.time() - began:.1f} s)")
  javascript_text = (PROJECT_ROOT / "recipes" / "r13-private-allowance" / "javascript" / "private_allowance.mjs").read_text(encoding="utf-8")
  method_match = re.search(r"\n  spend_tokens\(spend_request\) \{\n(.*?)\n  \}\n\}\n", javascript_text, re.DOTALL)
  require_that(method_match is not None and "token_already_spent" in method_match.group(1) and "this.#spent_nullifiers_hexadecimal.add" in method_match.group(1),
               "the gate finds the body of the JavaScript spend method (the search is not vacuous)")
  def code_of_a_javascript_method_without_its_line_comments(method_text: str) -> str:
    # The method's own comment says "this method has no await": the word in a comment is not an await in the code (the first run of this check found exactly that text)
    return "\n".join(re.sub(r"//.*$", "", line) for line in method_text.split("\n"))

  grant_method_match = re.search(r"\n  async grant_an_allowance\(\{(.*?)\n  \}\n\n  spend_tokens\(", javascript_text, re.DOTALL)
  require_that(grant_method_match is not None and re.search(r"\bawait\b", code_of_a_javascript_method_without_its_line_comments(grant_method_match.group(1))) is not None,
               "the scan for an await finds the await in the grant method of the same file (the scan is not vacuous)")
  require_that(re.search(r"\bawait\b", code_of_a_javascript_method_without_its_line_comments(method_match.group(1))) is None,
               "the JavaScript spend method has no await in its code between the check of the spent tokens and their recording (two spends cannot interleave in Node)")
  print("      the JavaScript spend method has no await in its code (the scan finds the await of the grant method): the check of the spent tokens and their recording cannot be interleaved by another spend")
  number_of_damaged_answers = 0
  for wallet_library in (libraries["python"], libraries["javascript"]):
    number_of_damaged_answers = run_the_wallet_refusals_with_answers_made_by_the_gate(libraries, wallet_library)
    print(f"      {wallet_library.language_name} wallet: {number_of_damaged_answers} damaged answers refused, nothing kept; the answer made by the gate accepted; the same answer a second time refused")
  evidence["number_of_damaged_answers_each_wallet_refused"] = number_of_damaged_answers


# ------------------------------------------------------------------------------------------------------------------------------------ check 7: what the mint can and cannot link, and what it does not do

class MintEvent(NamedTuple):
  """One thing that a mint SEES: a grant (the denominations of the pieces that it blind-signs) or a spend (the denominations of the tokens handed over and of the change that it blind-signs)."""
  kind: str
  name: str
  denominations_handed_over: List[int]
  denominations_issued: List[int]


def analyze_what_the_mint_can_tie_together(events: List[MintEvent]) -> List[Dict[str, Any]]:
  """What anybody who sees only the denominations (the mint, or anybody who reads its log) can say about where each spent token comes from: for every token of a spend, how many tokens of that
  denomination were outstanding and which earlier events could have issued one of them."""
  outstanding_count_by_denomination: Dict[int, int] = {}
  possible_origins_by_denomination: Dict[int, set] = {}
  findings: List[Dict[str, Any]] = []
  for event in events:
    findings_of_the_tokens: List[Dict[str, Any]] = []
    for denomination in event.denominations_handed_over:
      count_before = outstanding_count_by_denomination[denomination]
      findings_of_the_tokens.append({"denomination": denomination, "outstanding_before": count_before, "possible_origins": sorted(possible_origins_by_denomination[denomination])})
      outstanding_count_by_denomination[denomination] = count_before - 1
      if count_before - 1 == 0:
        possible_origins_by_denomination[denomination] = set()
    for denomination in event.denominations_issued:
      outstanding_count_by_denomination[denomination] = outstanding_count_by_denomination.get(denomination, 0) + 1
      possible_origins_by_denomination.setdefault(denomination, set()).add(event.name)
    if event.kind == "spend":
      findings.append({"event": event.name, "tokens": findings_of_the_tokens})
  return findings


def collect_the_long_texts_of_a_value(value: Any, minimum_length: int = 16) -> List[str]:
  """Every text (and every whole number written in decimal) of a nested value that is at least `minimum_length` characters long: the values that could be recognised again elsewhere."""
  found: List[str] = []
  pending_items: List[Any] = [value]
  while pending_items:
    item = pending_items.pop()
    if isinstance(item, dict):
      pending_items.extend(item.values())
    elif isinstance(item, (list, tuple)):
      pending_items.extend(item)
    elif isinstance(item, str):
      if len(item) >= minimum_length:
        found.append(item)
    elif isinstance(item, int) and not isinstance(item, bool):
      if len(str(item)) >= minimum_length:
        found.append(str(item))
  return found


def find_the_values_that_two_views_of_the_mint_share(first_view: Any, second_view: Any) -> List[str]:
  """The long values of one view that occur as a part of the text of the other view, in either direction."""
  first_text = json.dumps(first_view, sort_keys=True, default=str)
  second_text = json.dumps(second_view, sort_keys=True, default=str)
  shared = [text for text in collect_the_long_texts_of_a_value(first_view) if text in second_text]
  return shared + [text for text in collect_the_long_texts_of_a_value(second_view) if text in first_text]


def run_the_linkage_scenario_against_one_mint(libraries: Dict[str, Any], mint_library: Any) -> Dict[str, Any]:
  wallet_library = the_other_language(libraries, mint_library)
  language_pair = f"mint {mint_library.language_name}, wallet {wallet_library.language_name}"
  key_numbers = libraries["key_numbers"]
  mint = build_a_mint(libraries, mint_library, MINT_IDENTIFIER, MINT_ORIGIN, key_numbers)
  wallet_of_x = wallet_library.new_wallet(MINT_IDENTIFIER, mint.public_keys_by_denomination)
  wallet_of_y = wallet_library.new_wallet(MINT_IDENTIFIER, mint.public_keys_by_denomination)
  grant_of_x = ask_for_a_grant(libraries, mint_library, wallet_library, mint, wallet_of_x, position_of_the_agent("linkage_first_agent", mint_library.language_name), FIRST_PERIOD)
  grant_of_y = ask_for_a_grant(libraries, mint_library, wallet_library, mint, wallet_of_y, position_of_the_agent("linkage_second_agent", mint_library.language_name), FIRST_PERIOD)
  require_that(grant_of_x.verdict.is_granted and grant_of_y.verdict.is_granted, f"{language_pair}: both agents receive their grant", f"{grant_of_x.verdict.reason_code} {grant_of_y.verdict.reason_code}")
  copy_of_the_tokens_of_y = copy.deepcopy(wallet_library.tokens_of_a_wallet(wallet_of_y))
  spend_1 = spend_from_a_wallet(libraries, mint_library, wallet_library, mint, wallet_of_x, 11, "first spend of x")
  spend_2 = spend_from_a_wallet(libraries, mint_library, wallet_library, mint, wallet_of_y, 1, "the only spend of y")
  spend_3 = spend_from_a_wallet(libraries, mint_library, wallet_library, mint, wallet_of_x, 8, "second spend of x")
  require_that(spend_1.verdict.is_accepted and spend_2.verdict.is_accepted and spend_3.verdict.is_accepted and (spend_1.balance_after, spend_2.balance_after, spend_3.balance_after) == (10, 20, 2),
               f"{language_pair}: the three spends are accepted and leave the balances 10, 20 and 2", f"{(spend_1.balance_after, spend_2.balance_after, spend_3.balance_after)}")
  events = [MintEvent("grant", "grant_x", [], [piece["denomination"] for piece in grant_of_x.request["blinded_messages"]]),
            MintEvent("grant", "grant_y", [], [piece["denomination"] for piece in grant_of_y.request["blinded_messages"]])]
  for name, spend in (("spend_1", spend_1), ("spend_2", spend_2), ("spend_3", spend_3)):
    events.append(MintEvent("spend", name, [token["denomination"] for token in spend.request["tokens"]], [piece["denomination"] for piece in spend.request["change"]]))
  for entry, event in zip(mint_library.spend_log_of_a_mint(mint), events[2:]):
    require_that(entry["denominations_of_the_tokens"] == event.denominations_handed_over and entry["denominations_of_the_change"] == event.denominations_issued,
                 f"{language_pair}: the mint's own log of {event.name} holds the denominations that the analysis uses (the mint can make this analysis from its own log)")
  findings = analyze_what_the_mint_can_tie_together(events)
  every_grant = ["grant_x", "grant_y"]
  expected_findings = [
    {"event": "spend_1", "tokens": [{"denomination": 1, "outstanding_before": 2, "possible_origins": every_grant}, {"denomination": 4, "outstanding_before": 2, "possible_origins": every_grant},
                                    {"denomination": 16, "outstanding_before": 2, "possible_origins": every_grant}]},
    {"event": "spend_2", "tokens": [{"denomination": 1, "outstanding_before": 1, "possible_origins": every_grant}]},
    {"event": "spend_3", "tokens": [{"denomination": 2, "outstanding_before": 1, "possible_origins": ["spend_1"]}, {"denomination": 8, "outstanding_before": 1, "possible_origins": ["spend_1"]}]}]
  require_that(findings == expected_findings, f"{language_pair}: what the denominations alone tell the mint is what the gate typed (the first spends fit both grants; spend 3 can only come from the change of spend 1)", f"{findings}")
  # THE BEARER LIMIT: whoever holds a copy of a token spends it first; the owner is then refused
  token_of_y_that_is_worth_four = [token for token in copy_of_the_tokens_of_y if token["denomination"] == 4][0]
  thief_verdict = mint_library.spend(mint, {"amount": 4, "memo": "a thief with a copy", "tokens": [copy.deepcopy(token_of_y_that_is_worth_four)], "change": []})
  require_that(thief_verdict.is_accepted, f"{language_pair}: a copy of a token that was made before is accepted if it comes first (a token is a bearer instrument)", f"{thief_verdict.reason_code}")
  owner_pending = wallet_library.make_a_spend_request(wallet_of_y, 4, "the owner comes later")
  owner_verdict = mint_library.spend(mint, owner_pending.request)
  require_that(not owner_verdict.is_accepted and owner_verdict.reason_code == "token_already_spent", f"{language_pair}: the owner of the token is then refused as token_already_spent", f"{owner_verdict}")
  # THE MEMORY LIMIT: the record of spent tokens lives in the mint object; a second mint object with the same keys accepts what the first one accepted before
  first_run_of_this_mint_language = [run for run in libraries["honest_runs"] if run.mint_library is mint_library][0]
  second_mint_object = build_a_mint(libraries, mint_library, MINT_IDENTIFIER, MINT_ORIGIN, key_numbers)
  request_with_spent_tokens = {"amount": GRANT_AMOUNT, "memo": "after a restart", "tokens": copy.deepcopy(first_run_of_this_mint_language.tokens_after_the_grant), "change": []}
  first_verdict = mint_library.spend(first_run_of_this_mint_language.mint, copy.deepcopy(request_with_spent_tokens))
  require_that(not first_verdict.is_accepted and first_verdict.reason_code == "token_already_spent", f"{language_pair}: the first mint object refuses the tokens that it accepted before", f"{first_verdict}")
  second_verdict = mint_library.spend(second_mint_object, copy.deepcopy(request_with_spent_tokens))
  require_that(second_verdict.is_accepted, f"{language_pair}: a second mint object with the same keys accepts the same tokens (its record of spent tokens is empty: the record must be kept in a store that survives a restart)",
               f"{second_verdict.reason_code}")
  return {"language_pair": language_pair, "findings": findings}


def run_check_7_what_the_mint_can_and_cannot_link_and_what_it_does_not_do(libraries: Dict[str, Any], evidence: Dict[str, Any]) -> None:
  print_check_banner(7, "what the mint can and cannot link (no value is shared between its view of a grant and of a spends; the denominations tie later spends to earlier ones) and the limits shown")
  number_of_runs_scanned = 0
  for run in libraries["honest_runs"]:
    grant_view = {"request": run.grant_request, "presentation": run.presentation, "fresh_challenge": run.fresh_challenge, "answer": run.blind_signatures_of_the_grant, "log": run.mint_library.grant_log_of_a_mint(run.mint)}
    spend_view = {"requests": run.spend_requests, "answers": run.change_blind_signatures_of_each_spend, "log": run.mint_library.spend_log_of_a_mint(run.mint)}
    shared = find_the_values_that_two_views_of_the_mint_share(grant_view, spend_view)
    require_that(not shared, f"{run.description}: no value that the mint saw at the grant (blinded messages, blind signatures, nickname, challenge, proof) appears in what it saw at the spends, nor the other way round", f"{len(shared)} shared")
    # the scan compares the long values of the two views: it means something only if the values that matter are among them (named here, from what the gate itself sent and received)
    values_that_the_mint_saw_at_the_grant = ([piece["blinded_message_hexadecimal"] for piece in run.grant_request["blinded_messages"]] + list(run.blind_signatures_of_the_grant) +
                                             [run.presentation["nickname"], run.presentation["challenge"], run.fresh_challenge])
    values_that_the_mint_saw_at_the_spends = ([token[field_name] for request in run.spend_requests for token in request["tokens"]
                                               for field_name in ("message_prefix_hexadecimal", "serial_hexadecimal", "signature_hexadecimal")] +
                                              [piece["blinded_message_hexadecimal"] for request in run.spend_requests for piece in request["change"]] +
                                              [signature for answer in run.change_blind_signatures_of_each_spend for signature in answer])
    long_values_of_the_grant_view = set(collect_the_long_texts_of_a_value(grant_view))
    long_values_of_the_spend_view = set(collect_the_long_texts_of_a_value(spend_view))
    require_that(all(value in long_values_of_the_grant_view for value in values_that_the_mint_saw_at_the_grant) and all(value in long_values_of_the_spend_view for value in values_that_the_mint_saw_at_the_spends),
                 f"{run.description}: the long values that the scan compares include every blinded message, blind signature, nickname and challenge of the grant and every prefix, serial, signature and change of the spends",
                 f"{len(values_that_the_mint_saw_at_the_grant)} and {len(values_that_the_mint_saw_at_the_spends)} named values")
    # the scan is not vacuous: one value of each view planted into the other is found
    planted_into_the_spends = copy.deepcopy(spend_view)
    planted_into_the_spends["answers"].append(run.grant_request["blinded_messages"][0]["blinded_message_hexadecimal"])
    require_that(run.grant_request["blinded_messages"][0]["blinded_message_hexadecimal"] in find_the_values_that_two_views_of_the_mint_share(grant_view, planted_into_the_spends),
                 f"{run.description}: a blinded message planted into the spend view is found by the scan")
    planted_into_the_grant = copy.deepcopy(grant_view)
    planted_into_the_grant["answer"].append(run.spend_requests[0]["tokens"][0]["serial_hexadecimal"])
    require_that(run.spend_requests[0]["tokens"][0]["serial_hexadecimal"] in find_the_values_that_two_views_of_the_mint_share(planted_into_the_grant, spend_view),
                 f"{run.description}: a serial planted into the grant view is found by the scan")
    for request in run.spend_requests:
      for token in request["tokens"]:
        require_that(token["serial_hexadecimal"] not in {piece["blinded_message_hexadecimal"] for piece in run.grant_request["blinded_messages"]}, f"{run.description}: no blinded message is the serial of a token")
    number_of_runs_scanned += 1
  print(f"      {number_of_runs_scanned} honest runs: no value is shared between the mint's view of the grant and its view of the spends (and a planted value is found, both ways)")
  print("      NOT proved here: unlinkability itself. The gate checks that nothing is shared; the property is that of blind signatures (RFC 9474), whose unblinding the vectors of check 1 reproduce.")
  evidence["honest_runs_scanned_for_shared_values"] = number_of_runs_scanned
  evidence["linkage"] = {}
  for mint_library in (libraries["python"], libraries["javascript"]):
    began = time.time()
    result = run_the_linkage_scenario_against_one_mint(libraries, mint_library)
    evidence["linkage"][mint_library.language_name] = result
    print(f"      {result['language_pair']}: the mint sees every denomination: the first spends fit both grants, spend 3 ties itself to spend 1 (its change); a copy of a token spends first (bearer); "
          f"a second mint object accepts tokens that the first accepted ({time.time() - began:.1f} s)")
  evidence["limits_shown"] = ["the mint sees every denomination and amount", "later spends can be tied to earlier ones by their change", "the anonymity set of a denomination shrinks as tokens are spent",
                              "the record of spent tokens is held in the mint object", "a token is a bearer instrument", "the mint operator holds the keys", "unlinkability is not proved here"]


# ------------------------------------------------------------------------------------------------------------------------------------ check 8: nothing private in any text, the negative controls

def the_written_forms_of_a_secret(secret_value: int) -> List[str]:
  forms = [str(secret_value), format(secret_value, "x"), format(secret_value, "064x"), format(secret_value, "0512x")]
  if secret_value < 2 ** 256:
    forms.append(secret_value.to_bytes(32, "little").hex())
  return forms


class FundedWalletMadeFromTheAnswersOfTheGate(NamedTuple):
  wallet: allowance_helpers.WalletHandle
  pending: allowance_helpers.PendingHandle
  tokens: List[Dict[str, Any]]


def make_a_funded_wallet_from_the_answers_of_the_gate(libraries: Dict[str, Any], wallet_library: Any, period_text: str) -> FundedWalletMadeFromTheAnswersOfTheGate:
  """A wallet that holds 21 from a grant that the GATE answered itself (no mint of a language is involved; the tokens are never sent anywhere, so every written form of them is a secret of this run)."""
  key_numbers = libraries["key_numbers"]
  wallet = wallet_library.new_wallet(MINT_IDENTIFIER, {denomination: (numbers.modulus_n, numbers.public_exponent_e) for denomination, numbers in key_numbers.items()})
  pending = wallet_library.make_a_grant_request(wallet, GRANT_AMOUNT, period_text)
  remember_the_blinding_secrets_of_a_pending_request(libraries, wallet_library, pending, "grant request of the funded wallet")
  answer = make_an_answer_of_the_gate_for_the_pieces_of_a_request(key_numbers, pending.request, "blinded_messages")
  require_that(wallet_library.accept_the_answer_to_a_grant(wallet, pending, answer) == GRANT_AMOUNT, f"{wallet_library.language_name}: the funded wallet holds 21")
  tokens = wallet_library.tokens_of_a_wallet(wallet)
  for token in tokens:
    for field_name in ("message_prefix_hexadecimal", "serial_hexadecimal", "signature_hexadecimal"):
      remember_a_secret_for_the_secret_scan(libraries, f"{field_name} of a token of the funded {wallet_library.language_name} wallet (denomination {token['denomination']})", int(token[field_name], 16))
  return FundedWalletMadeFromTheAnswersOfTheGate(wallet, pending, tokens)


def try_to_build_a_mint_with(libraries: Dict[str, Any], library: Any, mint_identifier: Any = MINT_IDENTIFIER, denominations_of_the_keys: Tuple[int, ...] = DENOMINATIONS,
                             key_filing_swapped: bool = False, grant_amount: Any = GRANT_AMOUNT) -> allowance_helpers.MintHandle:
  keys = {denomination: library.build_a_mint_key(libraries["key_numbers"][denomination]) for denomination in denominations_of_the_keys}
  if key_filing_swapped:
    keys = {1: keys[2], 2: keys[1]}
  return library.new_mint(mint_identifier, MINT_ORIGIN, keys, grant_amount)


def run_check_8_nothing_private_in_the_text_and_the_negative_controls(libraries: Dict[str, Any], evidence: Dict[str, Any]) -> None:
  print_check_banner(8, "nothing private in any text, damaged mints, wallet calls and periods refused with the same reason by both libraries, and the oracles, the standard verifier and the scan are not vacuous")
  key_numbers = libraries["key_numbers"]
  funded_wallets: Dict[str, FundedWalletMadeFromTheAnswersOfTheGate] = {}
  number_of_representations = 0
  for library in (libraries["python"], libraries["javascript"]):
    funded = make_a_funded_wallet_from_the_answers_of_the_gate(libraries, library, "2031-01")
    funded_wallets[library.language_name] = funded
    key = library.build_a_mint_key(key_numbers[16])
    mint = build_a_mint(libraries, library, MINT_IDENTIFIER, MINT_ORIGIN, key_numbers)
    for what_it_is, thing in (("a mint key", key), ("a mint", mint.mint), ("a wallet that holds tokens", funded.wallet.wallet), ("a finished pending request", funded.pending.pending)):
      representation = library.represent_as_text(thing)
      require_that(len(representation) > 0, f"{library.language_name}: the representation of {what_it_is} is not empty")
      remember_a_text_for_the_secret_scan(libraries, representation)
      number_of_representations += 1
  lowercase_texts_to_scan = [text.lower() for text in libraries["texts_to_scan"]]
  secrets_found = []
  for what_it_is, secret_value in libraries["secrets_to_scan_for"].items():
    for written_form in the_written_forms_of_a_secret(secret_value):
      if len(written_form) < 20:
        continue
      if any(written_form.lower() in text for text in lowercase_texts_to_scan):
        secrets_found.append(f"{what_it_is}: a written form of length {len(written_form)}")
  require_that(not secrets_found, "no request, answer, presentation, log or representation contains a written form of a private exponent, a blinding inverse, an agent secret or an unsent token", f"{secrets_found}")
  print(f"      {len(lowercase_texts_to_scan)} texts (every request, answer, presentation, log and representation of the run) scanned for {len(libraries['secrets_to_scan_for'])} secrets in up to five written forms each: none found")
  evidence["number_of_texts_scanned"] = len(lowercase_texts_to_scan)
  evidence["number_of_secrets_scanned_for"] = len(libraries["secrets_to_scan_for"])
  evidence["number_of_representations_scanned"] = number_of_representations
  # the randomness of the wallets over the whole run: no two blinding inverses are equal and no two salts of tokens are equal (a factor or a salt that repeated would repeat the hiding of the
  # blinded messages: the gate's own computation of the salt is that of RFC 8017, from the signature and the public key)
  blinding_inverses_of_the_whole_run = [value for name, value in libraries["secrets_to_scan_for"].items() if name.startswith("blinding inverse")]
  require_that(len(blinding_inverses_of_the_whole_run) >= 30 and len(set(blinding_inverses_of_the_whole_run)) == len(blinding_inverses_of_the_whole_run),
               f"the {len(blinding_inverses_of_the_whole_run)} blinding inverses of the whole run are all different", f"{len(set(blinding_inverses_of_the_whole_run))} different")
  salts_of_the_whole_run = list(libraries["salts_of_the_tokens_by_serial"].values())
  require_that(len(salts_of_the_whole_run) >= 20 and len(set(salts_of_the_whole_run)) == len(salts_of_the_whole_run),
               f"the {len(salts_of_the_whole_run)} salts of the tokens that the gate verified are all different", f"{len(set(salts_of_the_whole_run))} different")
  evidence["number_of_blinding_inverses_compared"] = len(blinding_inverses_of_the_whole_run)
  evidence["number_of_salts_compared"] = len(salts_of_the_whole_run)
  # the scan is not vacuous: a private exponent written into a log line is found
  planted_log_line = "mint started with private exponent " + format(key_numbers[16].private_exponent_d, "x")
  require_that(any(written_form.lower() in planted_log_line.lower() for written_form in the_written_forms_of_a_secret(key_numbers[16].private_exponent_d) if len(written_form) >= 20),
               "the scan finds a private exponent that was written into a log line")
  # a key of the Python mint cannot be serialized (the refusal is its own: it holds a secret)
  try:
    pickle.dumps(libraries["python"].build_a_mint_key(key_numbers[16]))
    the_python_key_was_serialized = True
  except TypeError:
    the_python_key_was_serialized = False
  require_that(not the_python_key_was_serialized, "a Python mint key refuses to be serialized with pickle")

  damaged_mints = [
    ("an identifier with a capital letter", {"mint_identifier": "Gate-Mint"}), ("an empty identifier", {"mint_identifier": ""}), ("an identifier of 61 octets", {"mint_identifier": "m" * 61}),
    ("an identifier that is not ASCII", {"mint_identifier": "g\u00e4te-mint"}), ("an identifier that is a number", {"mint_identifier": 7}), ("a grant amount of zero", {"grant_amount": 0}),
    ("a negative grant amount", {"grant_amount": -1}), ("a grant amount that is true", {"grant_amount": True}), ("a grant amount that is a text", {"grant_amount": "21"}),
    ("a grant amount above the maximum", {"grant_amount": 2 ** 31}), ("an odd grant amount for keys of 2 and 4 only", {"denominations_of_the_keys": (2, 4)}), ("no key at all", {"denominations_of_the_keys": ()}),
    ("a key filed under another denomination", {"key_filing_swapped": True})]
  for description, changes in damaged_mints:
    for library in (libraries["python"], libraries["javascript"]):
      require_the_refusal(lambda: try_to_build_a_mint_with(libraries, library, **changes), "mint_malformed", f"{library.language_name}: a mint with {description} is refused")
  print(f"      {len(damaged_mints)} damaged mints refused as mint_malformed by both libraries")
  evidence["number_of_damaged_mints_refused"] = len(damaged_mints)

  number_of_damaged_wallet_calls = 0
  for library in (libraries["python"], libraries["javascript"]):
    empty_wallet = library.new_wallet(MINT_IDENTIFIER, {denomination: (numbers.modulus_n, numbers.public_exponent_e) for denomination, numbers in key_numbers.items()})
    for bad_amount in (0, -1, True, "5", 2 ** 31):
      require_the_refusal(lambda: library.make_a_spend_request(empty_wallet, bad_amount, "x"), "amount_invalid", f"{library.language_name}: a spend of {bad_amount!r} is refused")
      require_the_refusal(lambda: library.make_a_grant_request(empty_wallet, bad_amount, "2030-01"), "amount_invalid", f"{library.language_name}: a grant request for {bad_amount!r} is refused")
      number_of_damaged_wallet_calls += 2
    require_the_refusal(lambda: library.make_a_spend_request(empty_wallet, 5, "x"), "balance_too_low", f"{library.language_name}: a spend of 5 from an empty wallet is refused")
    require_the_refusal(lambda: library.make_a_grant_request(empty_wallet, 1040, "2030-01"), "amount_invalid", f"{library.language_name}: a grant request that needs 65 pieces is refused")
    require_the_refusal(lambda: library.make_a_spend_request(funded_wallets[library.language_name].wallet, 22, "x"), "balance_too_low", f"{library.language_name}: a spend of 22 from a wallet that holds 21 is refused")
    for description, period_text in (("a period with the character |", "a|b"), ("an empty period", ""), ("a period of 41 octets", "x" * 41), ("a period with a control character", "tab\there"),
                                     ("a period that is not well-formed Unicode", "pay \ud800"), ("a period of 21 characters of 2 octets each (42 octets)", "\u00e9" * 21),
                                     ("a period with the character DEL", "a\x7fb"), ("a period that is a number", 5), ("a period that is nothing", None)):
      require_the_refusal(lambda: library.make_a_grant_request(empty_wallet, GRANT_AMOUNT, period_text), "grant_request_malformed", f"{library.language_name}: {description} is refused")
      number_of_damaged_wallet_calls += 1
    # the longest periods that are allowed are accepted: 40 octets in ASCII and 20 characters of two octets each (the limit counts octets, not characters)
    for description, good_period_text in (("a period of exactly 40 octets", "x" * 40), ("a period of 20 characters of 2 octets each (exactly 40 octets)", "\u00e9" * 20)):
      accepted_pending = library.make_a_grant_request(empty_wallet, GRANT_AMOUNT, good_period_text)
      require_that(accepted_pending.request["period"] == good_period_text, f"{library.language_name}: {description} is accepted")
    number_of_damaged_wallet_calls += 2
  print(f"      {number_of_damaged_wallet_calls} damaged wallet calls (amounts, balances, periods) refused with the same reason by both libraries")
  evidence["number_of_damaged_wallet_calls_refused"] = number_of_damaged_wallet_calls

  # the oracles are not vacuous: one change of an input changes every derived value, and the standard verifier refuses a token that is about something else
  grant_request = make_a_synthetic_grant_request(FIRST_PERIOD, 3)
  other_period_request = copy.deepcopy(grant_request)
  other_period_request["period"] = SECOND_PERIOD
  other_piece_request = copy.deepcopy(grant_request)
  other_piece_request["blinded_messages"][0]["blinded_message_hexadecimal"] = flip_one_hexadecimal_digit(other_piece_request["blinded_messages"][0]["blinded_message_hexadecimal"], 5)
  digests = {allowance_helpers.oracle_digest_octets_of_a_grant_request(candidate) for candidate in (grant_request, other_period_request, other_piece_request)}
  require_that(len(digests) == 3, "the period and one digit of a blinded message change the digest of a grant request")
  fresh = make_a_random_fresh_challenge_wire_text()
  require_that(allowance_helpers.oracle_challenge_that_covers_a_grant_request(fresh, grant_request) != allowance_helpers.oracle_challenge_that_covers_a_grant_request(fresh, other_period_request),
               "the period changes the challenge that covers a grant request")
  spend_request = make_a_synthetic_spend_request(7, "memo", 2, 1)
  changed_requests = [copy.deepcopy(spend_request) for _index in range(4)]
  changed_requests[0]["amount"] = 8
  changed_requests[1]["memo"] = "memo."
  changed_requests[2]["tokens"][0]["serial_hexadecimal"] = flip_one_hexadecimal_digit(changed_requests[2]["tokens"][0]["serial_hexadecimal"], 3)
  changed_requests[3]["change"][0]["denomination"] = 2 if changed_requests[3]["change"][0]["denomination"] != 2 else 4
  digests_of_spends = {allowance_helpers.oracle_digest_octets_of_a_spend_request(candidate) for candidate in [spend_request] + changed_requests}
  require_that(len(digests_of_spends) == 5, "the amount, the memo, one digit of a serial and a denomination of the change each change the digest of a spend request")
  serial = secrets.token_bytes(32)
  messages = {allowance_helpers.oracle_signed_message_octets_of_a_token(identifier, denomination, serial_octets)
              for identifier, denomination, serial_octets in ((MINT_IDENTIFIER, 16, serial), (OTHER_MINT_IDENTIFIER, 16, serial), (MINT_IDENTIFIER, 8, serial), (MINT_IDENTIFIER, 16, secrets.token_bytes(32)))}
  require_that(len(messages) == 4, "the mint identifier, the denomination and the serial each change the message of a token")
  prepared = secrets.token_bytes(32) + allowance_helpers.oracle_signed_message_octets_of_a_token(MINT_IDENTIFIER, 16, serial)
  require_that(allowance_helpers.oracle_nullifier_hexadecimal_of_a_token(16, prepared) != allowance_helpers.oracle_nullifier_hexadecimal_of_a_token(8, prepared) and
               allowance_helpers.oracle_nullifier_hexadecimal_of_a_token(16, prepared) != allowance_helpers.oracle_nullifier_hexadecimal_of_a_token(16, bytes([prepared[0] ^ 1]) + prepared[1:]),
               "the denomination and the prepared message each change the nullifier")
  token_of_the_funded_wallet = [token for token in funded_wallets["python"].tokens if token["denomination"] == 16][0]
  numbers_of_sixteen = key_numbers[16]
  signature_octets = bytes.fromhex(token_of_the_funded_wallet["signature_hexadecimal"])
  require_that(allowance_helpers.verify_a_signature_with_the_cryptography_package(numbers_of_sixteen.modulus_n, numbers_of_sixteen.public_exponent_e,
                                                                                  allowance_helpers.oracle_prepared_message_octets_of_a_token(MINT_IDENTIFIER, token_of_the_funded_wallet), signature_octets),
               "the standard verifier accepts a token that the gate's own answer made")
  require_that(not allowance_helpers.verify_a_signature_with_the_cryptography_package(numbers_of_sixteen.modulus_n, numbers_of_sixteen.public_exponent_e,
                                                                                      allowance_helpers.oracle_prepared_message_octets_of_a_token(OTHER_MINT_IDENTIFIER, token_of_the_funded_wallet), signature_octets),
               "the standard verifier refuses the same signature for another mint identifier")
  require_that(not allowance_helpers.verify_a_signature_with_the_cryptography_package(numbers_of_sixteen.modulus_n, numbers_of_sixteen.public_exponent_e,
                                                                                      allowance_helpers.oracle_prepared_message_octets_of_a_token(MINT_IDENTIFIER, token_of_the_funded_wallet),
                                                                                      flip_one_bit_of_an_octet_string(signature_octets, 10)), "the standard verifier refuses a signature with one bit changed")
  other_numbers = libraries["other_key_numbers"][16]
  require_that(allowance_helpers.oracle_blind_signature_octets(numbers_of_sixteen.modulus_n, numbers_of_sixteen.private_exponent_d, bytes([0x01]) * 256) !=
               allowance_helpers.oracle_blind_signature_octets(other_numbers.modulus_n, other_numbers.private_exponent_d, bytes([0x01]) * 256), "two keys give two different blind signatures of the same message")
  print("      the oracles change with every input; the standard verifier refuses a token about another mint and a signature with one bit changed; the scan finds a planted exponent")
  evidence["number_of_real_presentations_made_by_the_gate"] = libraries["number_of_real_presentations"]
  evidence["number_of_tokens_verified_by_the_cryptography_package"] = libraries["number_of_tokens_verified_by_cryptography"]


CHECKS: List[Tuple[str, Callable[[Dict[str, Any], Dict[str, Any]], None]]] = [
  ("the oracles, the imports, the vectors of RFC 9474 and the keys", lambda libraries, evidence: run_check_1_the_oracles_the_imports_the_vectors_of_rfc_9474_and_the_keys(libraries, evidence)),
  ("the honest run in one language", lambda libraries, evidence: run_check_2_the_honest_run_in_one_language(libraries, evidence)),
  ("the honest run across the languages", lambda libraries, evidence: run_check_3_the_honest_run_across_the_languages(libraries, evidence)),
  ("grant refusals in each language", lambda libraries, evidence: run_check_4_the_grant_refusals(libraries, evidence)),
  ("spend refusals in each language", lambda libraries, evidence: run_check_5_the_spend_refusals(libraries, evidence)),
  ("double spending, the lost answer, the race and the wallet", lambda libraries, evidence: run_check_6_double_spending_the_lost_answer_the_race_and_the_wallet(libraries, evidence)),
  ("what the mint can and cannot link, and the limits", lambda libraries, evidence: run_check_7_what_the_mint_can_and_cannot_link_and_what_it_does_not_do(libraries, evidence)),
  ("nothing private and the negative controls", lambda libraries, evidence: run_check_8_nothing_private_in_the_text_and_the_negative_controls(libraries, evidence)),
]


def main() -> None:
  require_that(len(CHECKS) == NUMBER_OF_CHECKS, "the list of checks has the number of checks that the banners say")
  evidence: Dict[str, Any] = {"gate": "C7.5 R13 private allowance", "number_of_checks": NUMBER_OF_CHECKS, "check_seconds": {}}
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
  toolchain.write_evidence_json("phase_c7_5_r13_private_allowance", evidence)
  print(f"=== ALL PHASE 7 GATE C7.5 CHECKS PASS === ({evidence['total_seconds']:.0f} s)")


if __name__ == "__main__":
  main()
