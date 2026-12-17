"""Phase 7 gate C7.7 R15 PRIVATE DELEGATION (own code, in BOTH languages): an AUTHORITY delegates a permission to a party who may pass it on; a link is a credential from a delegator to a delegate signed with
ECDSA P-256 and SHA-256 (the scheme of the marks of R8; keys are JSON Web Keys as in Level B); the AUTHORITY's REGISTRAR checks a whole chain of links and enrols the final delegate's list entry into the
CAPABILITY LIST of the action, which it publishes with a signed root; the SERVICE then verifies only a REAL R2 list-membership proof (a Groth16 proof of this repository) for that list, tied to the request
by a challenge that covers the action and the request text, so it sees no link, no key of a party in the middle and no serial.

RUN PRECONDITIONS: project virtualenv python with `cryptography`; `npm ci` done and the R2 parameters built (`make parameters`); Node 20. No network. Five real R2 presentations (1 to 3 s each to make; a
valid one is checked by each language more than once) and some thousand chain checks.

What this file writes itself (never taken from the library it tests, tools/phase7_private_delegation_gate_helpers.py): the strict form of a link and of a JWK (the point on the curve is checked by the
`cryptography` package), the signed octets of a link, of an enrolment request and of a delegated request, the challenge that covers a delegated request, the FIRST FAILED CHECK of a chain in the order that the
recipe's module text states (a pure function of the chain, the action, the authority, the limit, the time and the revoked serials, with ECDSA checked by the `cryptography` package directly), and the
reason codes of every named case (typed here). The JavaScript library is driven through one Node session, so both languages run the same scenario with the same inputs; the links, requests and registrars
of the scenario are made by BOTH languages in turn (a chain whose links come from both).

Checks (all GATED):
  1. THE ORACLES AND BOTH LIBRARIES AGREE: links made by each language (actions given unsorted and repeated, the smallest and largest expiry, 32 actions of 40 characters) are well formed by the gate's definition,
     verify under the `cryptography` package over the gate's own octets, equal what each library parses and signs; enrolment messages, request digests and covering challenges equal the oracle's for
     ASCII, non-ASCII, control characters and the longest request; neither R15 file imports a third-party library (own code, `cryptography` and the standard ECDSA of the language).
  2. THE HONEST FLOW WITH REAL PROOFS: a chain of three links (authority to a regional manager to a team lead to a clerk; the middle link adds an action, the last link is narrower and may not be passed on; the
     links come from both languages) and 110 other delegates are enrolled by a Python registrar and a JavaScript registrar that get the same requests: the capability list text and its signed root are
     IDENTICAL, equal the oracle's entries, and a list of 111 entries is the size that the service needs (the default minimum of 100); the clerk proves membership with a real proof made in Python and again made
     in JavaScript; both services accept both, and the challenge in the presentation is the oracle's.
  3. THE REFUSALS OF A CHAIN: every named case with the reason code typed here (a link whose delegator is not the previous delegate, a link after one that may not be passed on, an expired link with the
     boundary, a revoked link, a chain that widens the permissions, a chain of the wrong authority, a chain deeper than the limit, a forged signature, a link made for another party, an action that no link
     permits, malformed actions and links), and 353 damaged chains (every member of every link replaced by every kind of wrong value, the signature changed in every way, links dropped, doubled,
     swapped and reversed), each asked in four settings (the action that every link permits, the second action that the last link does not permit, a time after the shortest link ended, the middle link
     revoked), get from each language exactly the verdict of the oracle, with every reason code of the chain checks seen.
  4. THE ENROLMENT REQUEST: every damage of a request (not an object, members missing or added, no chain, a damaged link, an action that is not permitted or malformed, a signature by another key, a request
     replayed for another entry, another action or another link of the same delegate, every damage of the signature, an entry of zero, an entry that is not in the canonical form, below the field modulus) is
     refused with its own reason code in both languages and CHANGES NOTHING (the published list text and signed root are identical to what they were); the honest request for a second action enrols, a
     second enrolment of the same entry is refused.
  5. THE SERVICE'S SIDE: the same presentation is refused when the request text, the action or the service's fresh challenge is another, when the list or the root is not trusted, when the signer of the roots is
     another registrar, when the list is smaller than the minimum, when the clock puts the root in the past or the future (with the edges of both), when a member or the proof is damaged, when a proof is moved
     to another request by rewriting the visible challenge, and on a replay; a service with another registry accepts the replay (the memory is the service's); A PROOF FOR THE LIST OF ONE ACTION IS
     REFUSED FOR ANOTHER ACTION EVEN BY A SERVICE THAT HOLDS THE ROOTS OF BOTH LISTS (a hole that this gate found in the first version of both libraries: the prover chooses what the covering challenge
     covers, so only the list name ties a proof to the action; the libraries now count only the roots of the requested action's own list); the transcript that the service sees (presentation, challenge,
     verdicts, every refusal message) holds no key of any party of the chain, no serial, no link signature, no private key and no secret, and the same scan finds all of them in what the registrar receives.
  6. REVOCATION, EXPIRY AND THE VERSIONS: revoking the link above the clerk removes the clerk's entry (new list version, new signed root, every other position unchanged) in both languages with equal
     texts; chains with the revoked link and enrolments under it are refused; the clerk cannot make a presentation for the new list; an earlier presentation is refused by a service that trusts only the new root;
     a fresh chain enrols the same entry again (a new position) and a real proof under the new root is accepted; the sweep of expired links removes exactly the delegates with an expired link (and none at the
     boundary second), is idempotent, and every list that changed has a new version and a new signed root.
  7. WHAT IT DOES NOT DO (shown): the registrar sees the whole chain (the request that it receives holds every key and serial, the service's transcript none); the capability list is only as private as it is
     large (a list of two cannot give a presentation under the default minimum, and with a minimum of two the service accepts it and learns that the sender is one of two); a removal takes effect only
     when the service no longer trusts an older root (the earlier presentation is accepted by a service that still trusts the older root); one chain can enrol more than one entry (and revoking a link
     above removes all of them).
  8. THE LIMITS AND NOTHING PRIVATE: the limits of actions, links, serials, keys, signatures, expiries, depths, requests and private keys are the same in both languages (a trailing newline is not an end,
     a non-canonical text is refused, the largest and smallest valid values are accepted); no private key and no secret of the run is in any text; the negative controls show that the scanners, the oracle and
     the comparisons are not vacuous.

The checks are listed in CHECKS, which is how the mutation meta-test (tools/mutation_checks_of_the_phase_7_gates.py) runs them against private copies of the libraries with one planted defect each.

Artifact: evidence/phase_c7_7_r15_private_delegation.json
Approximate runtime: about 1 to 1.5 minutes (79.7 s on the shared machine on 2026-12-17 with other jobs running, see `total_seconds` in the evidence file; 48 s when it was first run to the end).
"""
from __future__ import annotations

import ast
import base64
import copy
import hashlib
import json
import re
import secrets
import sys
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "python"))
sys.path.insert(0, str(PROJECT_ROOT / "tools"))
import dev_toolchain as toolchain  # noqa: E402
import phase7_gate_helpers as phase7_helpers  # noqa: E402
import phase7_private_delegation_gate_helpers as delegation_helpers  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.baby_jubjub_embedded_curve_arithmetic import derive_public_key_point_from_canonical_secret_scalar  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.hash_uses_with_domain_separation_labels import compute_list_entry_from_public_key_point  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.protocol_conventions_and_encodings import encode_field_element_as_wire_text  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec, rsa  # noqa: E402
from phase7_node_session import NodeSessionDrivingTheJavascriptRecipes  # noqa: E402

NUMBER_OF_CHECKS = 8
NOW = phase7_helpers.PHASE_7_WORLD_CLOCK_UNIX_SECONDS
SECONDS_PER_DAY = 86400
ACTION = "approve-invoices"
ACTION_OF_THE_SECOND_LIST = "approve-refunds"
ACTION_THAT_ONLY_A_MIDDLE_LINK_ADDS = "view-reports"
ACTION_THAT_NO_LINK_PERMITS = "delete-everything"
SEED_OF_THE_REGISTRAR = "11" * 32  # TEST DATA
SEED_OF_ANOTHER_REGISTRAR = "22" * 32  # TEST DATA
REQUEST_TEXT_OF_THE_FIRST_REQUEST = "pay invoice INV-2026-0042: 1250.00 EUR to ACME GmbH"
REQUEST_TEXT_OF_THE_SECOND_REQUEST = "pay invoice INV-2026-0043: 80.50 EUR to Beta AG"
NUMBER_OF_FILLER_DELEGATES = 110
NUMBER_OF_SHORT_LIVED_FILLER_DELEGATES = 5
EXPIRY_OF_THE_SHORT_LIVED_LINKS = NOW + 3600
DEFAULT_MINIMUM_LIST_SIZE_OF_THE_SERVICE = 100  # typed from the draft and the R2 recipe: fewer live entries than this and no presentation is made or accepted
TIME_OF_THE_SERVICE = NOW + 60
LARGEST_NUMBER_THAT_BOTH_LANGUAGES_KEEP_EXACTLY = 2 ** 53 - 1
LARGEST_ENTRY_BELOW_THE_FIELD_MODULUS_WIRE_TEXT = "0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000000"  # r - 1 of BN254 (typed from the curve's specification)
FIELD_MODULUS_WIRE_TEXT = "0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001"  # r itself: not a canonical entry
_DELETE_THIS_MEMBER = object()
NOT_TYPED = object()  # a named case whose reason code is whatever the oracle says (the damaged chains of the big table)

_STATE: Dict[str, Any] = {}


def require_that(condition: Any, description_of_what_must_hold: str, details: str = "") -> None:
  if not condition:
    raise AssertionError(f"{description_of_what_must_hold}" + (f": {details}" if details else ""))


def print_check_banner(check_index: int, description: str) -> None:
  print(f"[{check_index}/{NUMBER_OF_CHECKS}] {description} ...")


def remember_a_text_for_the_scans(text_or_value: Any, texts_the_service_sees: bool = False) -> None:
  text = text_or_value if isinstance(text_or_value, str) else json.dumps(text_or_value, sort_keys=True, default=lambda value: bytes(value).hex())
  _STATE["texts_to_scan"].append(text)
  if texts_the_service_sees:
    _STATE["texts_the_service_sees"].append(text)


def require_the_refusal(action: Callable[[], Any], expected_reason_code: str, description: str) -> None:
  """The call must be refused by the library with exactly this reason code (the text of the refusal is kept for the scans of checks 5 and 8)."""
  try:
    action()
  except delegation_helpers.DelegationLibraryRefusal as refusal:
    remember_a_text_for_the_scans(str(refusal))
    require_that(refusal.reason_code == expected_reason_code, f"{description}: the reason code", f"expected {expected_reason_code!r}, got {refusal.reason_code!r} ({refusal.error_name})")
    return
  raise AssertionError(f"{description}: expected a refusal with {expected_reason_code!r} but the call returned")


def make_a_fresh_challenge_wire_text() -> str:
  """A fresh challenge of a service: 31 random octets, read big-endian, written as 0x and 64 hexadecimal digits (the top octet is zero, so the value is below the field's modulus)."""
  return "0x" + format(int.from_bytes(secrets.token_bytes(31), "big"), "064x")


def make_the_wire_text_of_the_list_entry_of_a_secret(secret_scalar: int) -> str:
  return encode_field_element_as_wire_text(compute_list_entry_from_public_key_point(derive_public_key_point_from_canonical_secret_scalar(secret_scalar)))


def make_a_copy_with_one_member_changed(dictionary: Any, member_name: str, new_value: Any) -> Any:
  copied = copy.deepcopy(dictionary)
  if new_value is _DELETE_THIS_MEMBER:
    del copied[member_name]
  else:
    copied[member_name] = new_value
  return copied


def make_a_chain_with_one_link_member_changed(chain: List[Dict[str, Any]], position: int, member_name: str, new_value: Any) -> List[Dict[str, Any]]:
  damaged = copy.deepcopy(chain)
  if new_value is _DELETE_THIS_MEMBER:
    del damaged[position][member_name]
  else:
    damaged[position][member_name] = new_value
  return damaged


def flip_one_bit_of_a_standard_base64_text(text: str, bit_index_counted_from_the_start: int) -> str:
  octets = bytearray(base64.b64decode(text))
  octets[bit_index_counted_from_the_start // 8] ^= 1 << (7 - bit_index_counted_from_the_start % 8)
  return base64.b64encode(bytes(octets)).decode("ascii")


def make_a_non_canonical_base64url_coordinate(coordinate_text: str) -> str:
  """The same 32 octets written with other bits in the last character (a 43-character text holds 258 bits for 256, so the last character has two spare bits that must be zero)."""
  alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
  return coordinate_text[:-1] + alphabet[alphabet.index(coordinate_text[-1]) + 1]


def get_the_body_lines_of_a_pem_text(pem_text: str) -> List[str]:
  return [line for line in pem_text.strip().splitlines() if not line.startswith("-----")]


def find_what_must_not_appear_in_texts(texts: List[str], secret_scalars_by_description: Dict[str, int], strings_by_description: Dict[str, str]) -> List[str]:
  """The gate's scanner: every text is searched for each secret scalar (decimal, hexadecimal with and without 0x, 32 octets big-endian and little-endian as hexadecimal) and for each string (a key
  coordinate, a serial, a signature text, the body of a private key) and returns what it found. Hexadecimal is compared in lowercase."""
  needles: Dict[str, List[str]] = {}
  for description, scalar in secret_scalars_by_description.items():
    needles[description] = [str(scalar), format(scalar, "x"), format(scalar, "064x"), scalar.to_bytes(32, "big").hex(), scalar.to_bytes(32, "little").hex()]
  for description, text in strings_by_description.items():
    needles[description] = [text]
  findings = []
  for index, text in enumerate(texts):
    lowered = text.lower()
    for description, forms in needles.items():
      for form in forms:
        if form in text or form.lower() in lowered:
          findings.append(f"text {index} contains {description}")
          break
  return findings


# ------------------------------------------------------------------------------------------------------------------------------------------ the libraries, the parties, the scenario

def get_the_libraries() -> Dict[str, Any]:
  if "session" not in _STATE:
    began = time.time()
    session = NodeSessionDrivingTheJavascriptRecipes(delegation_helpers.MODULE_PATHS_OF_THE_JAVASCRIPT_SESSION_OF_R15)
    _STATE["session"] = session
    _STATE["python"] = delegation_helpers.PrivateDelegationInPython()
    _STATE["javascript"] = delegation_helpers.PrivateDelegationInJavascript(session)
    _STATE["texts_to_scan"] = []
    _STATE["texts_the_service_sees"] = []
    # the signing seeds of the two registrars are secrets too (a registrar that showed its seed in its description or in a refusal would let anyone publish lists in its name)
    _STATE["private_strings_to_scan_for"] = {"the signing seed of the registrar (TEST DATA)": SEED_OF_THE_REGISTRAR, "the signing seed of the other registrar (TEST DATA)": SEED_OF_ANOTHER_REGISTRAR}
    _STATE["secret_scalars_to_scan_for"] = {}
    _STATE["strings_the_service_must_not_see"] = {}
    print(f"      (the Node session was ready in {time.time() - began:.1f} s)")
  return _STATE


def close_the_node_session() -> None:
  if "session" in _STATE:
    _STATE["session"].close()


def make_a_party(library: Any, name: str) -> Dict[str, Any]:
  """A party of a delegation: a P-256 key pair made by the given language (TEST DATA). The private key's text is remembered for the scans and never printed."""
  private_key_pem_text, public_jwk = library.generate_a_key_pair()
  body_lines = get_the_body_lines_of_a_pem_text(private_key_pem_text)
  _STATE["private_strings_to_scan_for"][f"the private key of {name} (the body)"] = "".join(body_lines)
  _STATE["private_strings_to_scan_for"][f"the private key of {name} (its first line)"] = body_lines[0]
  _STATE["strings_the_service_must_not_see"][f"the x coordinate of the key of {name}"] = public_jwk["x"]
  _STATE["strings_the_service_must_not_see"][f"the y coordinate of the key of {name}"] = public_jwk["y"]
  return {"name": name, "language_that_made_the_key": library.language_name, "private_key_pem_text": private_key_pem_text, "public_jwk": public_jwk}


def make_a_link_between_parties(library: Any, delegator: Dict[str, Any], delegate: Dict[str, Any], permitted_actions: List[str], not_after_unix_seconds: int, may_be_passed_on: bool,
                                serial_hexadecimal: Optional[str] = None) -> Dict[str, Any]:
  link = library.create_a_link(delegator_private_key_pem_text=delegator["private_key_pem_text"], delegate_public_jwk=delegate["public_jwk"], permitted_actions=permitted_actions,
                               not_after_unix_seconds=not_after_unix_seconds, may_be_passed_on=may_be_passed_on, serial_hexadecimal=serial_hexadecimal)
  # a counter makes every label unique: several links are made between the same two parties (a label that repeated would replace the text of an earlier link in the scan)
  _STATE["number_of_links_made"] = _STATE.get("number_of_links_made", 0) + 1
  label_of_the_link = f"link number {_STATE['number_of_links_made']} ({delegator['name']} to {delegate['name']})"
  _STATE["strings_the_service_must_not_see"][f"the serial of {label_of_the_link}"] = link["serial_hexadecimal"]
  _STATE["strings_the_service_must_not_see"][f"the signature of {label_of_the_link}"] = link["signature_der_base64"]
  return link


def enrol_in_both_registrars(libraries: Dict[str, Any], registrars: Dict[str, Any], enrolment_request: Dict[str, Any], now_unix_seconds: int) -> Dict[str, Any]:
  verdicts = {library.language_name: library.enrol_the_final_delegate(registrars[library.language_name], enrolment_request, now_unix_seconds) for library in (libraries["python"], libraries["javascript"])}
  require_that(verdicts["python"] == verdicts["javascript"], "both registrars give the same verdict to an enrolment request", f"{verdicts}")
  return verdicts["python"]


def build_the_scenario(libraries: Dict[str, Any]) -> Dict[str, Any]:
  """The authority and three parties in a chain (their keys and links made by BOTH languages), 110 more delegates with a link of their own, two registrars (one in each language, the same list
  publisher seed) and the enrolment of everybody into the capability list of ACTION at the same time in both."""
  began = time.time()
  python_library, javascript_library = libraries["python"], libraries["javascript"]
  both = (python_library, javascript_library)
  authority = make_a_party(python_library, "the authority")
  regional_manager = make_a_party(javascript_library, "the regional manager")
  team_lead = make_a_party(python_library, "the team lead")
  clerk = make_a_party(javascript_library, "the clerk")
  second_clerk = make_a_party(python_library, "the second clerk")
  link_authority_to_regional_manager = make_a_link_between_parties(
    python_library, authority, regional_manager, [ACTION_OF_THE_SECOND_LIST, ACTION], NOW + 30 * SECONDS_PER_DAY, True, "0a" * 16)
  link_regional_manager_to_team_lead = make_a_link_between_parties(
    javascript_library, regional_manager, team_lead, [ACTION, ACTION_OF_THE_SECOND_LIST, ACTION_THAT_ONLY_A_MIDDLE_LINK_ADDS], NOW + 20 * SECONDS_PER_DAY, True, "0b" * 16)
  link_team_lead_to_clerk = make_a_link_between_parties(python_library, team_lead, clerk, [ACTION], NOW + 10 * SECONDS_PER_DAY, False, "0c" * 16)
  chain = [link_authority_to_regional_manager, link_regional_manager_to_team_lead, link_team_lead_to_clerk]
  registrars = {library.language_name: library.new_registrar(authority_public_jwk=authority["public_jwk"], list_publisher_signing_seed_hexadecimal=SEED_OF_THE_REGISTRAR) for library in both}
  publisher_key_hexadecimal = python_library.get_the_list_publisher_public_key_hexadecimal(registrars["python"])
  require_that(publisher_key_hexadecimal == javascript_library.get_the_list_publisher_public_key_hexadecimal(registrars["javascript"]), "both registrars derive the same list publisher key from the same seed")
  filler_secrets = phase7_helpers.derive_the_test_secrets_of_a_group_of_people("phase7-r15-fillers", NUMBER_OF_FILLER_DELEGATES)
  entries_of_the_fillers: List[str] = []
  for index in range(NUMBER_OF_FILLER_DELEGATES):
    maker_of_the_key_and_the_link, maker_of_the_request = both[index % 2], both[(index + 1) % 2]
    filler = make_a_party(maker_of_the_key_and_the_link, f"filler {index}")
    expiry = EXPIRY_OF_THE_SHORT_LIVED_LINKS if index < NUMBER_OF_SHORT_LIVED_FILLER_DELEGATES else NOW + 30 * SECONDS_PER_DAY
    link = make_a_link_between_parties(maker_of_the_key_and_the_link, authority, filler, [ACTION], expiry, False)
    entry_wire_text = make_the_wire_text_of_the_list_entry_of_a_secret(filler_secrets[index])
    request = maker_of_the_request.make_an_enrolment_request(delegate_private_key_pem_text=filler["private_key_pem_text"], chain=[link], requested_action=ACTION, list_entry_wire_text=entry_wire_text)
    verdict = enrol_in_both_registrars(libraries, registrars, request, NOW)
    require_that(verdict.is_enrolled and verdict.list_version == index + 1, f"filler {index} is enrolled as version {index + 1}", f"{verdict}")
    entries_of_the_fillers.append(entry_wire_text)
  clerk_secret = phase7_helpers.derive_the_test_secrets_of_a_group_of_people("phase7-r15-clerk", 1)[0]
  clerk_entry_wire_text = make_the_wire_text_of_the_list_entry_of_a_secret(clerk_secret)
  _STATE["secret_scalars_to_scan_for"]["the AIRS secret of the clerk"] = clerk_secret
  for index in (0, 1, NUMBER_OF_FILLER_DELEGATES - 1):
    _STATE["secret_scalars_to_scan_for"][f"the AIRS secret of filler {index}"] = filler_secrets[index]
  enrolment_request_of_the_clerk = javascript_library.make_an_enrolment_request(delegate_private_key_pem_text=clerk["private_key_pem_text"], chain=chain, requested_action=ACTION, list_entry_wire_text=clerk_entry_wire_text)
  verdict_of_the_clerk = enrol_in_both_registrars(libraries, registrars, enrolment_request_of_the_clerk, NOW)
  require_that(verdict_of_the_clerk.is_enrolled and verdict_of_the_clerk.list_version == NUMBER_OF_FILLER_DELEGATES + 1, "the clerk is enrolled last", f"{verdict_of_the_clerk}")
  print(f"      (the scenario of {NUMBER_OF_FILLER_DELEGATES + 1} enrolments in two registrars was built in {time.time() - began:.1f} s)")
  return {"authority": authority, "regional_manager": regional_manager, "team_lead": team_lead, "clerk": clerk, "second_clerk": second_clerk, "links": chain, "chain": chain, "registrars": registrars,
          "publisher_key_hexadecimal": publisher_key_hexadecimal, "clerk_secret": clerk_secret, "clerk_entry_wire_text": clerk_entry_wire_text, "entries_of_the_fillers": entries_of_the_fillers,
          "enrolment_request_of_the_clerk": enrolment_request_of_the_clerk, "filler_secrets": filler_secrets}


def get_the_capability_lists_of_both_registrars(libraries: Dict[str, Any], scenario: Dict[str, Any], action: str) -> Dict[str, Any]:
  return {library.language_name: library.get_the_capability_list(scenario["registrars"][library.language_name], action) for library in (libraries["python"], libraries["javascript"])}


def make_the_trusted_roots_of_both_languages(libraries: Dict[str, Any], signed_root_records: List[Dict[str, Any]], public_key_hexadecimal_texts: List[str]) -> Dict[str, Any]:
  return {library.language_name: library.make_trusted_roots(signed_root_records, public_key_hexadecimal_texts) for library in (libraries["python"], libraries["javascript"])}


def ask_the_service(library: Any, scenario: Dict[str, Any], *, presentation: Any, action: str, request_text: str, fresh_challenge: str, roots: Dict[str, Any], registry: Any = None,
                    minimum_list_size: Optional[int] = None, now: Optional[int] = TIME_OF_THE_SERVICE) -> Any:
  verdict = library.verify_a_delegated_request(
    requested_action=action, request_text=request_text, presentation=presentation, fresh_challenge_wire_text=fresh_challenge, trusted_signed_list_roots=roots[library.language_name],
    challenge_registry=library.make_a_challenge_registry() if registry is None else registry, minimum_list_size=minimum_list_size, now_unix_seconds=now)
  remember_a_text_for_the_scans(repr(tuple(verdict)), True)
  return verdict


def make_a_presentation(library: Any, scenario: Dict[str, Any], capability_list: Any, *, secret_scalar: int, action: str, request_text: str, fresh_challenge: str, minimum_list_size: Optional[int] = None,
                        publisher_key_hexadecimal: Optional[str] = None, now: int = TIME_OF_THE_SERVICE) -> Dict[str, Any]:
  presentation = library.create_the_presentation_for_a_delegated_request(
    secret_scalar=secret_scalar, capability_list=capability_list, list_publisher_public_key_hexadecimal=publisher_key_hexadecimal or scenario["publisher_key_hexadecimal"], requested_action=action,
    request_text=request_text, fresh_challenge_wire_text=fresh_challenge, minimum_list_size=minimum_list_size, now_unix_seconds=now)
  remember_a_text_for_the_scans(presentation, True)
  return presentation


# ------------------------------------------------------------------------------------------------------------------------------------------ check 1

def run_check_1_the_oracles_and_the_imports(libraries: Dict[str, Any], evidence: Dict[str, Any]) -> None:
  print_check_banner(1, "the oracles and both libraries agree on links, signatures, enrolment messages, request digests and challenges, and no third-party library is imported")
  python_library, javascript_library = libraries["python"], libraries["javascript"]
  both = (python_library, javascript_library)
  authority = make_a_party(python_library, "the authority of check 1")
  delegate_made_in = {library.language_name: make_a_party(library, f"the delegate of check 1 (key made in {library.language_name})") for library in both}
  cases_of_links = [
    ("one action, expiry now, may be passed on", [ACTION], NOW, True, None),
    ("three actions given unsorted with a repeat", ["c-act", "a-act", "b-act", "a-act"], NOW + 1, False, "ab" * 16),
    ("the largest expiry", ["a"], LARGEST_NUMBER_THAT_BOTH_LANGUAGES_KEEP_EXACTLY, True, None),
    ("the smallest expiry", ["a"], 0, False, None),
    ("32 actions of 40 characters", [f"{index:02d}" + "x" * 38 for index in range(32)], NOW, True, None),
    ("an action of one character and the lowest serial", ["z"], NOW, False, "00" * 16),
    ("digits and hyphens and the highest serial", ["0-9-a"], NOW, True, "ff" * 16)]
  number_of_links = 0
  for creating_library in both:
    for description, given_actions, not_after, may_be_passed_on, serial in cases_of_links:
      link = make_a_link_between_parties(creating_library, authority, delegate_made_in[creating_library.language_name], given_actions, not_after, may_be_passed_on, serial)
      label = f"{creating_library.language_name}: {description}"
      require_that(link["permitted_actions"] == sorted(set(given_actions)), f"{label}: the actions are sorted and distinct", f"{link['permitted_actions'][:3]}")
      require_that(link["not_after_unix_seconds"] == not_after and link["may_be_passed_on"] is may_be_passed_on, f"{label}: the expiry and the flag are as given")
      require_that(serial is None or link["serial_hexadecimal"] == serial, f"{label}: the given serial is used")
      require_that(delegation_helpers.oracle_link_is_well_formed(link), f"{label}: the link is well formed by the gate's definition")
      require_that(delegation_helpers.oracle_signature_of_a_link_verifies(link), f"{label}: the signature verifies under the `cryptography` package over the gate's own octets")
      octets_of_the_oracle = delegation_helpers.oracle_signed_octets_of_a_link(link)
      for library in both:
        require_that(library.compute_the_signed_octets_of_a_link(link) == octets_of_the_oracle, f"{label}: {library.language_name} computes the oracle's signed octets")
        require_that(library.parse_a_link(link) == link, f"{label}: {library.language_name} parses the link to an equal copy")
      damaged = make_a_copy_with_one_member_changed(link, "signature_der_base64", flip_one_bit_of_a_standard_base64_text(link["signature_der_base64"], 20))
      require_that(delegation_helpers.oracle_link_is_well_formed(damaged) and not delegation_helpers.oracle_signature_of_a_link_verifies(damaged), f"{label}: the oracle refuses a signature with one bit changed")
      number_of_links += 1
  print(f"      {number_of_links} links made by the two languages are well formed, verify under the standard ECDSA verifier over the gate's own signed octets, and are signed and parsed alike by both libraries")
  # --- enrolment messages, request digests and the challenges that cover a request
  entries = [make_the_wire_text_of_the_list_entry_of_a_secret(secret) for secret in phase7_helpers.derive_the_test_secrets_of_a_group_of_people("phase7-r15-check-1", 3)]
  entries += ["0x" + "00" * 31 + "01", LARGEST_ENTRY_BELOW_THE_FIELD_MODULUS_WIRE_TEXT]
  number_of_messages = 0
  for entry_wire_text in entries:
    for action, serial in ((ACTION, "0c" * 16), ("a", "00" * 16), ("x" * 40, "ff" * 16)):
      expected_octets = delegation_helpers.oracle_enrolment_message_octets(entry_wire_text, action, serial)
      for library in both:
        require_that(library.compute_the_enrolment_message_octets(entry_wire_text, action, serial) == expected_octets, f"{library.language_name}: the enrolment message equals the oracle's", f"{entry_wire_text[:12]} {action[:8]}")
      number_of_messages += 1
  texts_of_requests = ["pay 5", REQUEST_TEXT_OF_THE_FIRST_REQUEST, "pr\u00fcfen: \u20ac 5", "line\nbreak and\ttab and \u2028 separator", "\U0001f600 emoji", "\x01\x1f\x7f controls", "a",
                       "\u20ac" * 1365 + "a"]  # the last one is exactly 4096 octets
  require_that(len("\u20ac".encode("utf-8")) * 1365 + 1 == 4096 and len(texts_of_requests[-1].encode("utf-8")) == 4096, "the longest request text has 4096 octets")
  fresh_challenges = ["0x" + "00" * 31 + "01", "0x" + "12" * 31 + "15", make_a_fresh_challenge_wire_text(), make_a_fresh_challenge_wire_text()]
  number_of_challenges = 0
  for action in (ACTION, "a", "x" * 40):
    for request_text in texts_of_requests:
      expected_digest = delegation_helpers.oracle_digest_octets_of_a_delegated_request(action, request_text)
      expected_challenge = delegation_helpers.oracle_challenge_that_covers_a_delegated_request(fresh_challenges[number_of_challenges % len(fresh_challenges)], action, request_text)
      for library in both:
        require_that(library.compute_the_digest_octets_of_a_delegated_request(action, request_text) == expected_digest, f"{library.language_name}: the request digest equals the oracle's", f"{action[:8]} {request_text[:12]!r}")
        require_that(library.make_the_challenge_that_covers_a_delegated_request(fresh_challenges[number_of_challenges % len(fresh_challenges)], action, request_text) == expected_challenge,
                     f"{library.language_name}: the challenge that covers the request equals the oracle's", f"{action[:8]} {request_text[:12]!r}")
      number_of_challenges += 1
  distinct_challenges = {delegation_helpers.oracle_challenge_that_covers_a_delegated_request(fresh_challenges[1], ACTION, text) for text in texts_of_requests}
  require_that(len(distinct_challenges) == len(texts_of_requests), "different request texts give different covering challenges (the oracle is not constant)")
  require_that(delegation_helpers.oracle_challenge_that_covers_a_delegated_request(fresh_challenges[1], "a", "pay 5") != delegation_helpers.oracle_challenge_that_covers_a_delegated_request(fresh_challenges[1], "b", "pay 5"),
               "another action gives another covering challenge")
  print(f"      {number_of_messages} enrolment messages, and {number_of_challenges} request digests and covering challenges (ASCII, non-ASCII, control characters, the longest request, two fresh challenges of random "
        "octets) equal the oracle's in both languages")
  # --- no third-party library
  allowed_python_modules = {"__future__", "base64", "binascii", "hashlib", "re", "secrets", "struct", "threading", "time", "typing", "cryptography", "airs_zero_knowledge_privacy_recipes"}
  python_source = (PROJECT_ROOT / "recipes" / "r15-private-delegation" / "python" / "private_delegation.py").read_text(encoding="utf-8")
  imported_python_modules = set()
  for node in ast.walk(ast.parse(python_source)):
    if isinstance(node, ast.Import):
      imported_python_modules.update(alias.name.split(".")[0] for alias in node.names)
    elif isinstance(node, ast.ImportFrom) and node.module is not None and node.level == 0:
      imported_python_modules.add(node.module.split(".")[0])
  require_that(imported_python_modules and imported_python_modules <= allowed_python_modules and "cryptography" in imported_python_modules, "the Python R15 file imports only the standard library, `cryptography` and this repository",
               f"{sorted(imported_python_modules)}")
  javascript_source = (PROJECT_ROOT / "recipes" / "r15-private-delegation" / "javascript" / "private_delegation.mjs").read_text(encoding="utf-8")
  imported_javascript_specifiers = re.findall(r'^(?:import|export)\s[^;]*?from\s+"([^"]+)"', javascript_source, flags=re.MULTILINE)
  require_that(len(imported_javascript_specifiers) >= 7 and "node:crypto" in imported_javascript_specifiers, "the scan of the JavaScript R15 file finds its imports (it is not vacuous)", f"{imported_javascript_specifiers}")
  for specifier in imported_javascript_specifiers:
    require_that(specifier == "node:crypto" or specifier.startswith("../../../javascript/src/core/") or specifier.startswith("../../r2-list-membership-property-proof/javascript/"),
                 "the JavaScript R15 file imports only `node:crypto` and this repository", specifier)
  print(f"      neither R15 file imports a third-party library (Python: {sorted(imported_python_modules)}; JavaScript: {len(imported_javascript_specifiers)} imports, `node:crypto` and this repository)")
  evidence["oracles"] = {"links": number_of_links, "enrolment_messages": number_of_messages, "request_digests_and_challenges": number_of_challenges}


# ------------------------------------------------------------------------------------------------------------------------------------------ check 2

def run_check_2_the_honest_flow_with_real_proofs(libraries: Dict[str, Any], evidence: Dict[str, Any]) -> None:
  print_check_banner(2, "the honest flow: a chain of links from both languages, two registrars that enrol the same requests, equal capability lists, and real R2 proofs checked by both services")
  python_library, javascript_library = libraries["python"], libraries["javascript"]
  both = (python_library, javascript_library)
  scenario = build_the_scenario(libraries)
  _STATE["scenario"] = scenario
  chain, registrars = scenario["chain"], scenario["registrars"]
  # --- the chain is valid for the action that every link permits, in both languages and by the oracle
  for library in both:
    require_that(library.check_a_chain(registrars[library.language_name], chain, ACTION, NOW) is None, f"{library.language_name}: the honest chain is valid for {ACTION}")
  require_that(delegation_helpers.oracle_first_failed_check_of_a_chain(chain, ACTION, scenario["authority"]["public_jwk"], 4, NOW, []) is None, "the oracle accepts the honest chain")
  # --- the capability lists of the two registrars are identical and equal the oracle's entries
  lists = get_the_capability_lists_of_both_registrars(libraries, scenario, ACTION)
  require_that(lists["python"] == lists["javascript"], "the capability list (text and signed root) of the Python registrar equals the JavaScript registrar's")
  document = json.loads(lists["python"].published_list_text)
  expected_entries = scenario["entries_of_the_fillers"] + [scenario["clerk_entry_wire_text"]]
  require_that(document["entries"] == expected_entries and document["list_name"] == f"capability-{ACTION}" and document["list_version"] == NUMBER_OF_FILLER_DELEGATES + 1,
               "the published list holds the entries in the order of enrolment under the name capability-<action>", f"{document['list_name']} v{document['list_version']} {len(document['entries'])} entries")
  record = lists["python"].signed_root_record
  require_that(record["list_name"] == f"capability-{ACTION}" and record["list_version"] == NUMBER_OF_FILLER_DELEGATES + 1 and record["entry_count"] == NUMBER_OF_FILLER_DELEGATES + 1 and record["issued_at"] == NOW
               and record["publisher_public_key"] == scenario["publisher_key_hexadecimal"], "the signed root names the list, the version, the live entries, the time and the registrar's key", f"{ {key: value for key, value in record.items() if key != 'signature'} }")
  require_that(all(library.get_the_capability_list(registrars[library.language_name], ACTION_OF_THE_SECOND_LIST) is None for library in both), "nobody is enrolled for the second action yet, so it has no list")
  print(f"      the two registrars hold the identical list capability-{ACTION}: {len(document['entries'])} entries, version {record['list_version']}, one signed root; the chain checks out by the oracle and by both")
  # --- real proofs: made in Python and made in JavaScript, each checked by both services
  roots = make_the_trusted_roots_of_both_languages(libraries, [record], [scenario["publisher_key_hexadecimal"]])
  _STATE["roots_of_version_of_the_clerk"] = roots
  _STATE["capability_list_of_the_clerks_enrolment"] = lists["python"]
  presentations: Dict[str, Dict[str, Any]] = {}
  for maker, request_text in ((python_library, REQUEST_TEXT_OF_THE_FIRST_REQUEST), (javascript_library, REQUEST_TEXT_OF_THE_SECOND_REQUEST)):
    fresh_challenge = make_a_fresh_challenge_wire_text()
    began = time.time()
    presentation = make_a_presentation(maker, scenario, lists[maker.language_name], secret_scalar=scenario["clerk_secret"], action=ACTION, request_text=request_text, fresh_challenge=fresh_challenge)
    print(f"      the clerk made a real list-membership proof in {maker.language_name} ({time.time() - began:.1f} s)")
    require_that(presentation["challenge"] == delegation_helpers.oracle_challenge_that_covers_a_delegated_request(fresh_challenge, ACTION, request_text),
                 f"the challenge in the presentation made in {maker.language_name} is the oracle's challenge that covers the action and the request")
    require_that(set(presentation.keys()) == {"format", "recipe", "list", "list_root", "challenge", "proof"} and presentation["list"] == f"capability-{ACTION}",
                 "the presentation of an R2 proof has exactly its members and names the capability list", f"{sorted(presentation.keys())}")
    for service in both:
      verdict = ask_the_service(service, scenario, presentation=presentation, action=ACTION, request_text=request_text, fresh_challenge=fresh_challenge, roots=roots)
      require_that(verdict.is_accepted and verdict.reason_code is None, f"the {service.language_name} service accepts the proof that was made in {maker.language_name}", f"{verdict}")
    presentations[maker.language_name] = {"presentation": presentation, "request_text": request_text, "fresh_challenge": fresh_challenge}
  _STATE["presentations_of_the_clerk"] = presentations
  print("      both services accept the clerk's real proofs made in each language (the same list, the same root, the covering challenge of the oracle)")
  evidence["honest_flow"] = {"entries": len(document["entries"]), "list_version": record["list_version"], "proofs": 2}


# ------------------------------------------------------------------------------------------------------------------------------------------ check 3

def check_a_chain_in_both_languages_against_the_oracle(libraries: Dict[str, Any], registrars: Dict[str, Any], description: str, chain: Any, requested_action: Any, now_unix_seconds: int,
                                                       authority_public_jwk: Dict[str, str], maximum_chain_depth: int, revoked_serials: List[str], typed_reason_code: Any = NOT_TYPED) -> Optional[str]:
  oracle_reason = delegation_helpers.oracle_first_failed_check_of_a_chain(chain, requested_action, authority_public_jwk, maximum_chain_depth, now_unix_seconds, revoked_serials)
  if typed_reason_code is not NOT_TYPED:
    require_that(oracle_reason == typed_reason_code, f"{description}: the oracle gives the reason code that is typed in the gate", f"typed {typed_reason_code!r}, the oracle {oracle_reason!r}")
  for library in (libraries["python"], libraries["javascript"]):
    got = library.check_a_chain(registrars[library.language_name], chain, requested_action, now_unix_seconds)
    require_that(got == oracle_reason, f"{library.language_name}: {description}: check_a_chain gives the oracle's verdict", f"expected {oracle_reason!r}, got {got!r}")
  return oracle_reason


def make_the_registrars_for_the_chain_tables(libraries: Dict[str, Any], authority_public_jwk: Dict[str, str], maximum_chain_depth: Optional[int] = None,
                                             serials_to_revoke: Tuple[str, ...] = ()) -> Dict[str, Any]:
  registrars = {library.language_name: library.new_registrar(authority_public_jwk=authority_public_jwk, list_publisher_signing_seed_hexadecimal=SEED_OF_THE_REGISTRAR, maximum_chain_depth=maximum_chain_depth)
                for library in (libraries["python"], libraries["javascript"])}
  for serial in serials_to_revoke:
    for library in (libraries["python"], libraries["javascript"]):
      require_that(library.revoke_a_link(registrars[library.language_name], serial, NOW) == 0, f"{library.language_name}: a link that nobody enrolled under removes no entry")
  return registrars


def make_the_damaged_versions_of_a_chain(chain: List[Dict[str, Any]], stranger: Dict[str, Any], other_chain: List[Dict[str, Any]]) -> List[Tuple[str, Any]]:
  """Every member of every link replaced by every kind of wrong value, the signature changed in every way, links dropped, doubled, swapped and reversed. The oracle gives the verdict of each."""
  variants: List[Tuple[str, Any]] = [("the chain is None", None), ("the chain is an object", {"links": chain}), ("the chain is a text", "a chain"), ("the chain is empty", []),
                                     ("the chain holds a None", chain + [None]), ("the chain holds a text", chain + ["a link"]), ("an exact copy of the chain (a control that stays valid)", copy.deepcopy(chain))]
  for position in range(len(chain)):
    variants += [(f"link {position} dropped", chain[:position] + chain[position + 1:]), (f"link {position} doubled", chain[:position + 1] + chain[position:])]
  variants += [("the first two links swapped", [chain[1], chain[0]] + chain[2:]), ("the last two links swapped", chain[:-2] + [chain[-1], chain[-2]]), ("the chain reversed", chain[::-1]),
               ("the chain of another authority in front", other_chain + chain), ("the chain of another authority behind", chain + other_chain), ("only the last link", chain[-1:]), ("only the first link", chain[:1])]
  wrong_values_for_any_member = [("nothing", None), ("a number", 7), ("an empty text", ""), ("an empty list", []), ("an empty object", {}), ("true", True), ("a text", "abc")]
  for position in range(len(chain)):
    link = chain[position]
    serial = link["serial_hexadecimal"]
    signature_text = link["signature_der_base64"]
    for member_name in sorted(link.keys()):
      variants.append((f"link {position} without {member_name}", make_a_chain_with_one_link_member_changed(chain, position, member_name, _DELETE_THIS_MEMBER)))
      for kind, value in wrong_values_for_any_member:
        variants.append((f"link {position}: {member_name} is {kind}", make_a_chain_with_one_link_member_changed(chain, position, member_name, value)))
    variants.append((f"link {position} with an extra member", make_a_chain_with_one_link_member_changed(chain, position, "extra", 1)))
    specific: List[Tuple[str, str, Any]] = [
      ("serial_hexadecimal", "the serial in capital letters", serial.upper()), ("serial_hexadecimal", "the serial of 31 digits", serial[:-1]), ("serial_hexadecimal", "the serial of 33 digits", serial + "0"),
      ("serial_hexadecimal", "the serial with a newline in place of the last digit", serial[:-1] + "\n"), ("serial_hexadecimal", "the serial with non-hexadecimal digits", "g" * 32),
      ("serial_hexadecimal", "another valid serial", "cd" * 16),
      ("delegator_public_jwk", "the key of a stranger", stranger["public_jwk"]), ("delegate_public_jwk", "the key of a stranger", stranger["public_jwk"]),
      ("delegator_public_jwk", "an extra member d", {**link["delegator_public_jwk"], "d": "AAAA"}), ("delegate_public_jwk", "the curve P-384", {**link["delegate_public_jwk"], "crv": "P-384"}),
      ("delegate_public_jwk", "the key type RSA", {**link["delegate_public_jwk"], "kty": "RSA"}), ("delegate_public_jwk", "no y", {k: v for k, v in link["delegate_public_jwk"].items() if k != "y"}),
      ("delegator_public_jwk", "the x of another key (a point that is not on the curve)", {**link["delegator_public_jwk"], "x": stranger["public_jwk"]["x"]}),
      ("delegate_public_jwk", "the x with padding", {**link["delegate_public_jwk"], "x": link["delegate_public_jwk"]["x"] + "="}),
      ("delegate_public_jwk", "the x of 42 characters", {**link["delegate_public_jwk"], "x": link["delegate_public_jwk"]["x"][:-1]}),
      ("delegate_public_jwk", "the x in a non-canonical form", {**link["delegate_public_jwk"], "x": make_a_non_canonical_base64url_coordinate(link["delegate_public_jwk"]["x"])}),
      ("delegator_public_jwk", "the y in a non-canonical form", {**link["delegator_public_jwk"], "y": make_a_non_canonical_base64url_coordinate(link["delegator_public_jwk"]["y"])}),
      ("permitted_actions", "the actions reversed (not sorted)" if len(link["permitted_actions"]) > 1 else "the action repeated", link["permitted_actions"][::-1] if len(link["permitted_actions"]) > 1 else link["permitted_actions"] * 2),
      ("permitted_actions", "an action repeated", link["permitted_actions"] + link["permitted_actions"][:1]), ("permitted_actions", "33 actions", [f"a{index:02d}" for index in range(33)]),
      ("permitted_actions", "an action with a capital letter", ["Approve"]), ("permitted_actions", "an action with an underscore", ["approve_invoices"]), ("permitted_actions", "an action of 41 characters", ["a" * 41]),
      ("permitted_actions", "an empty action", [""]), ("permitted_actions", "an action that is a number", [5]), ("permitted_actions", "the actions as one text", ACTION), ("permitted_actions", "another valid action", ["zzz"]),
      ("permitted_actions", "the action that only the middle link adds", [ACTION_THAT_ONLY_A_MIDDLE_LINK_ADDS]),
      ("not_after_unix_seconds", "a negative expiry", -1), ("not_after_unix_seconds", "an expiry of 2^53", 2 ** 53), ("not_after_unix_seconds", "an expiry that is a text", "123"),
      ("not_after_unix_seconds", "an expiry with a fraction", 1.5), ("not_after_unix_seconds", "another valid expiry", link["not_after_unix_seconds"] + 1),
      ("not_after_unix_seconds", "an expiry in the past", NOW - 1), ("may_be_passed_on", "the flag as a number 0", 0), ("may_be_passed_on", "the flag as a number 1", 1),
      ("may_be_passed_on", "the flag as a text", "true"), ("may_be_passed_on", "the flag the other way", not link["may_be_passed_on"]),
      ("signature_der_base64", "a signature that is not canonical base64", "AB=="), ("signature_der_base64", "a signature of 4 characters", "AAAA"), ("signature_der_base64", "a signature of 3 characters", "AAA"),
      ("signature_der_base64", "characters outside base64", "!!!!"), ("signature_der_base64", "a signature of 200 characters that is not a DER signature", "A" * 200),
      ("signature_der_base64", "a signature of 204 characters", "A" * 204), ("signature_der_base64", "a signature with whitespace", signature_text[:8] + " " + signature_text[8:]),
      ("signature_der_base64", "a signature with a newline at the end", signature_text + "\n"), ("signature_der_base64", "a signature that is cut short", signature_text[:-8]),
      ("signature_der_base64", "the signature of another link", chain[(position + 1) % len(chain)]["signature_der_base64"])]
    for bit_index in (0, 7, 8, 100, 200, 8 * len(base64.b64decode(signature_text)) - 1):
      specific.append(("signature_der_base64", f"one bit {bit_index} of the signature changed", flip_one_bit_of_a_standard_base64_text(signature_text, bit_index)))
    for member_name, kind, value in specific:
      variants.append((f"link {position}: {kind}", make_a_chain_with_one_link_member_changed(chain, position, member_name, value)))
  return variants


def run_check_3_the_refusals_of_a_chain(libraries: Dict[str, Any], evidence: Dict[str, Any]) -> None:
  print_check_banner(3, "the refusals of a chain: every named case with its reason code, and every damaged chain gets the oracle's verdict from both languages")
  python_library, javascript_library = libraries["python"], libraries["javascript"]
  both = (python_library, javascript_library)
  scenario = _STATE["scenario"]
  authority_jwk = scenario["authority"]["public_jwk"]
  chain = scenario["chain"]
  link_1, link_2, link_3 = chain
  authority, regional_manager, team_lead, clerk = scenario["authority"], scenario["regional_manager"], scenario["team_lead"], scenario["clerk"]
  stranger = make_a_party(python_library, "a stranger")
  other_authority = make_a_party(javascript_library, "another authority")
  # --- the parties of the other chains: a chain of the other authority, a chain that may not be passed on in the middle, a deep chain of five links
  other_chain = [make_a_link_between_parties(javascript_library, other_authority, stranger, [ACTION], NOW + SECONDS_PER_DAY, False, "dd" * 16)]
  link_2_that_may_not_be_passed_on = make_a_link_between_parties(javascript_library, regional_manager, team_lead, [ACTION], NOW + 20 * SECONDS_PER_DAY, False, "0e" * 16)
  link_3_after_it = make_a_link_between_parties(python_library, team_lead, clerk, [ACTION], NOW + 10 * SECONDS_PER_DAY, False, "0f" * 16)
  expired_link_2 = make_a_link_between_parties(javascript_library, regional_manager, team_lead, [ACTION], NOW - 1, True, "1a" * 16)
  expired_link_3 = make_a_link_between_parties(python_library, team_lead, clerk, [ACTION], NOW - 1, False, "1b" * 16)
  link_3_of_a_look_alike_team_lead = make_a_link_between_parties(python_library, stranger, clerk, [ACTION], NOW + 10 * SECONDS_PER_DAY, False, "1c" * 16)
  link_for_the_stranger_signed_by_the_clerk = make_a_link_between_parties(javascript_library, clerk, stranger, [ACTION], NOW + SECONDS_PER_DAY, False, "1d" * 16)
  deep_parties = [authority] + [make_a_party(both[index % 2], f"deep party {index}") for index in range(1, 6)]
  deep_chain = [make_a_link_between_parties(both[index % 2], deep_parties[index], deep_parties[index + 1], [ACTION], NOW + SECONDS_PER_DAY, index < 4, f"{index + 2:02x}" * 16) for index in range(5)]
  registrars = make_the_registrars_for_the_chain_tables(libraries, authority_jwk)
  registrars_of_depth_two = make_the_registrars_for_the_chain_tables(libraries, authority_jwk, 2)
  registrars_of_depth_three = make_the_registrars_for_the_chain_tables(libraries, authority_jwk, 3)
  registrars_of_depth_five = make_the_registrars_for_the_chain_tables(libraries, authority_jwk, 5)
  registrars_with_the_middle_link_revoked = make_the_registrars_for_the_chain_tables(libraries, authority_jwk, None, (link_2["serial_hexadecimal"],))
  registrars_with_the_first_link_revoked = make_the_registrars_for_the_chain_tables(libraries, authority_jwk, None, (link_1["serial_hexadecimal"],))
  # --- the named cases, each with its reason code typed here: (description, chain, action, now, registrars, depth, revoked serials, reason code)
  expiry_of_the_earliest_link = link_3["not_after_unix_seconds"]
  named_cases: List[Tuple[str, Any, Any, int, Dict[str, Any], int, List[str], Optional[str]]] = [
    ("the honest chain of three links", chain, ACTION, NOW, registrars, 4, [], None),
    ("the honest chain asks for the second action that the last link does not permit", chain, ACTION_OF_THE_SECOND_LIST, NOW, registrars, 4, [], "action_not_permitted"),
    ("the first two links only, asking for the second action (which both permit)", chain[:2], ACTION_OF_THE_SECOND_LIST, NOW, registrars, 4, [], None),
    ("the first link only", chain[:1], ACTION_OF_THE_SECOND_LIST, NOW, registrars, 4, [], None),
    ("a chain that widens the permissions: the middle link adds an action that the first link does not permit", chain[:2], ACTION_THAT_ONLY_A_MIDDLE_LINK_ADDS, NOW, registrars, 4, [], "action_not_permitted"),
    ("the same widening in a chain of three links", chain, ACTION_THAT_ONLY_A_MIDDLE_LINK_ADDS, NOW, registrars, 4, [], "action_not_permitted"),
    ("an action that no link permits", chain, ACTION_THAT_NO_LINK_PERMITS, NOW, registrars, 4, [], "action_not_permitted"),
    ("an action in capital letters", chain, "Approve-Invoices", NOW, registrars, 4, [], "action_malformed"),
    ("an action of 41 characters", chain, "a" * 41, NOW, registrars, 4, [], "action_malformed"),
    ("an action with a newline at the end", chain, ACTION + "\n", NOW, registrars, 4, [], "action_malformed"),
    ("an action that is not a text", chain, 5, NOW, registrars, 4, [], "action_malformed"),
    ("an empty chain", [], ACTION, NOW, registrars, 4, [], "chain_empty"),
    ("a link whose delegator is not the previous delegate: the middle link is skipped", [link_1, link_3], ACTION, NOW, registrars, 4, [], "link_does_not_follow_the_previous_one"),
    ("a link made by a look-alike of the team lead", [link_1, link_2, link_3_of_a_look_alike_team_lead], ACTION, NOW, registrars, 4, [], "link_does_not_follow_the_previous_one"),
    ("the links in the wrong order", [link_2, link_1, link_3], ACTION, NOW, registrars, 4, [], "chain_of_another_authority"),
    ("a chain that starts below the authority", [link_2, link_3], ACTION, NOW, registrars, 4, [], "chain_of_another_authority"),
    ("a chain of the wrong authority", other_chain, ACTION, NOW, registrars, 4, [], "chain_of_another_authority"),
    ("a link after one that may not be passed on", [link_1, link_2_that_may_not_be_passed_on, link_3_after_it], ACTION, NOW, registrars, 4, [], "link_may_not_be_passed_on"),
    ("a link after the clerk's link that may not be passed on", [link_1, link_2, link_3, link_for_the_stranger_signed_by_the_clerk], ACTION, NOW, registrars, 4, [], "link_may_not_be_passed_on"),
    ("the last second of the shortest link", chain, ACTION, expiry_of_the_earliest_link, registrars, 4, [], None),
    ("one second after the end of the shortest link", chain, ACTION, expiry_of_the_earliest_link + 1, registrars, 4, [], "link_expired"),
    ("an expired link in the middle (its signature is good, the expiry is one second ago)", [link_1, expired_link_2, link_3_after_it], ACTION, NOW, registrars, 4, [], "link_expired"),
    ("a chain of two expired links", [link_1, expired_link_2, expired_link_3], ACTION, NOW, registrars, 4, [], "link_expired"),
    ("a chain of three links at a time long after all of them", chain, ACTION, NOW + 365 * SECONDS_PER_DAY, registrars, 4, [], "link_expired"),
    ("a chain with a revoked middle link", chain, ACTION, NOW, registrars_with_the_middle_link_revoked, 4, [link_2["serial_hexadecimal"]], "link_revoked"),
    ("a chain with a revoked first link", chain, ACTION, NOW, registrars_with_the_first_link_revoked, 4, [link_1["serial_hexadecimal"]], "link_revoked"),
    ("the first link alone while only the middle link is revoked", chain[:1], ACTION, NOW, registrars_with_the_middle_link_revoked, 4, [link_2["serial_hexadecimal"]], None),
    ("a chain deeper than the limit: five links and a limit of four", deep_chain, ACTION, NOW, registrars, 4, [], "chain_too_deep"),
    ("five links and a limit of five", deep_chain, ACTION, NOW, registrars_of_depth_five, 5, [], None),
    ("three links and a limit of two", chain, ACTION, NOW, registrars_of_depth_two, 2, [], "chain_too_deep"),
    ("three links and a limit of three", chain, ACTION, NOW, registrars_of_depth_three, 3, [], None),
    ("a forged signature: one bit of the last link's signature", make_a_chain_with_one_link_member_changed(chain, 2, "signature_der_base64", flip_one_bit_of_a_standard_base64_text(link_3["signature_der_base64"], 30)), ACTION, NOW,
     registrars, 4, [], "link_signature_invalid"),
    ("a link whose delegate was changed after signing (the last link now names the stranger)", make_a_chain_with_one_link_member_changed(chain, 2, "delegate_public_jwk", stranger["public_jwk"]), ACTION, NOW,
     registrars, 4, [], "link_signature_invalid"),
    ("a link whose expiry was extended after signing", make_a_chain_with_one_link_member_changed(chain, 2, "not_after_unix_seconds", link_3["not_after_unix_seconds"] + SECONDS_PER_DAY), ACTION, NOW,
     registrars, 4, [], "link_signature_invalid"),
    ("a link whose flag was changed after signing (the last link now says it may be passed on)", make_a_chain_with_one_link_member_changed(chain, 2, "may_be_passed_on", True), ACTION, NOW,
     registrars, 4, [], "link_signature_invalid"),
    ("a link whose actions were widened after signing", make_a_chain_with_one_link_member_changed(chain, 2, "permitted_actions", [ACTION, ACTION_OF_THE_SECOND_LIST]), ACTION_OF_THE_SECOND_LIST, NOW,
     registrars, 4, [], "link_signature_invalid"),
    ("a link signed by the key of another party (the signature of the stranger's link)", make_a_chain_with_one_link_member_changed(chain, 2, "signature_der_base64", other_chain[0]["signature_der_base64"]), ACTION, NOW,
     registrars, 4, [], "link_signature_invalid"),
    ("a link with a member missing", make_a_chain_with_one_link_member_changed(chain, 1, "serial_hexadecimal", _DELETE_THIS_MEMBER), ACTION, NOW, registrars, 4, [], "link_malformed"),
    ("a link that is not an object", chain[:2] + ["a link"], ACTION, NOW, registrars, 4, [], "link_malformed"),
    ("a chain that is not a list", {"links": chain}, ACTION, NOW, registrars, 4, [], "chain_empty")]
  number_of_named_cases = 0
  reason_codes_of_the_named_cases: Set[Optional[str]] = set()
  for description, case_chain, action, now, case_registrars, depth, revoked, typed_reason in named_cases:
    check_a_chain_in_both_languages_against_the_oracle(libraries, case_registrars, description, case_chain, action, now, authority_jwk, depth, revoked, typed_reason)
    reason_codes_of_the_named_cases.add(typed_reason)
    number_of_named_cases += 1
  required_reason_codes = {None, "chain_empty", "chain_too_deep", "action_malformed", "link_malformed", "chain_of_another_authority", "link_does_not_follow_the_previous_one", "link_may_not_be_passed_on",
                           "link_signature_invalid", "link_expired", "link_revoked", "action_not_permitted"}
  require_that(required_reason_codes <= reason_codes_of_the_named_cases, "the named cases cover every reason code of the chain checks and the accepted chain", f"missing {sorted(str(code) for code in required_reason_codes - reason_codes_of_the_named_cases)}")
  print(f"      {number_of_named_cases} named cases: every reason code of the chain checks (and the accepted chain) is shown by a case typed in the gate, and both languages give each one the oracle's verdict")
  # --- the damaged chains, each asked in four settings. A damage shows itself only when no earlier check fires first, and the permitted actions are covered by the signatures (so every damage to them is
  #     link_signature_invalid, never action_not_permitted): the settings move the later checks into view. They are: the action that every link permits; the second action, which the last link does not
  #     permit; a time after the shortest link ended; and a registrar that has revoked the middle link.
  variants = make_the_damaged_versions_of_a_chain(chain, stranger, other_chain)
  settings_of_the_sweep = [
    ("the action that every link permits", ACTION, NOW, registrars, []),
    ("the second action that the last link does not permit", ACTION_OF_THE_SECOND_LIST, NOW, registrars, []),
    ("a time after the shortest link ended", ACTION, expiry_of_the_earliest_link + 1, registrars, []),
    ("the middle link revoked", ACTION, NOW, registrars_with_the_middle_link_revoked, [link_2["serial_hexadecimal"]])]
  reasons_seen: Dict[Optional[str], int] = {}
  number_of_asks = 0
  for description_of_the_setting, action_of_the_setting, time_of_the_setting, registrars_of_the_setting, revoked_serials_of_the_setting in settings_of_the_sweep:
    for description, variant in variants:
      reason = check_a_chain_in_both_languages_against_the_oracle(libraries, registrars_of_the_setting, f"{description} ({description_of_the_setting})", variant, action_of_the_setting, time_of_the_setting, authority_jwk, 4,
                                                                  revoked_serials_of_the_setting)
      reasons_seen[reason] = reasons_seen.get(reason, 0) + 1
      number_of_asks += 1
  number_refused = sum(count for reason, count in reasons_seen.items() if reason is not None)
  require_that(len(variants) >= 300 and number_refused >= 0.85 * number_of_asks and reasons_seen.get(None, 0) >= 2, "the damaged chains are many, mostly refused, and some stay valid (the controls)",
               f"{len(variants)} variants, {number_of_asks} asks, {number_refused} refused, {reasons_seen}")
  require_that({"chain_empty", "link_malformed", "chain_of_another_authority", "link_does_not_follow_the_previous_one", "link_may_not_be_passed_on", "link_signature_invalid", "link_expired", "link_revoked", "action_not_permitted"}
               <= set(reasons_seen), "the damaged chains show the reason codes that a damage can cause", f"{sorted(str(reason) for reason in reasons_seen)}")
  print(f"      {len(variants)} damaged chains in four settings ({number_of_asks} asks), each checked by both languages and by the oracle: {number_refused} refused (" +
        ", ".join(f"{reason} {count}" for reason, count in sorted(reasons_seen.items(), key=lambda item: str(item[0]))) + ")")
  evidence["chain_refusals"] = {"named_cases": number_of_named_cases, "damaged_chains": len(variants), "asks_in_four_settings": number_of_asks, "asks_refused": number_refused,
                                "reasons_seen": {str(reason): count for reason, count in reasons_seen.items()}}


# ------------------------------------------------------------------------------------------------------------------------------------------ check 4

def run_check_4_the_enrolment_request(libraries: Dict[str, Any], evidence: Dict[str, Any]) -> None:
  print_check_banner(4, "the enrolment request: every damage is refused with its own reason code in both languages and changes nothing; the honest request for a second action enrols")
  python_library, javascript_library = libraries["python"], libraries["javascript"]
  both = (python_library, javascript_library)
  scenario = _STATE["scenario"]
  registrars = scenario["registrars"]
  authority, team_lead, second_clerk = scenario["authority"], scenario["team_lead"], scenario["second_clerk"]
  link_for_the_second_clerk = make_a_link_between_parties(python_library, authority, second_clerk, [ACTION, ACTION_OF_THE_SECOND_LIST], NOW + 5 * SECONDS_PER_DAY, False, "05" * 16)
  another_link_for_the_second_clerk = make_a_link_between_parties(javascript_library, authority, second_clerk, [ACTION, ACTION_OF_THE_SECOND_LIST], NOW + 6 * SECONDS_PER_DAY, False, "06" * 16)
  secrets_of_the_second_clerk = phase7_helpers.derive_the_test_secrets_of_a_group_of_people("phase7-r15-second-clerk", 3)
  _STATE["secret_scalars_to_scan_for"]["the AIRS secret of the second clerk"] = secrets_of_the_second_clerk[0]
  entry_1, entry_2, entry_3 = (make_the_wire_text_of_the_list_entry_of_a_secret(secret) for secret in secrets_of_the_second_clerk)
  chain = [link_for_the_second_clerk]
  honest_request = python_library.make_an_enrolment_request(delegate_private_key_pem_text=second_clerk["private_key_pem_text"], chain=chain, requested_action=ACTION_OF_THE_SECOND_LIST, list_entry_wire_text=entry_1)
  request_of_the_same_party_for_the_other_link = javascript_library.make_an_enrolment_request(
    delegate_private_key_pem_text=second_clerk["private_key_pem_text"], chain=[another_link_for_the_second_clerk], requested_action=ACTION_OF_THE_SECOND_LIST, list_entry_wire_text=entry_1)
  request_signed_by_the_team_lead = python_library.make_an_enrolment_request(delegate_private_key_pem_text=team_lead["private_key_pem_text"], chain=chain, requested_action=ACTION_OF_THE_SECOND_LIST, list_entry_wire_text=entry_1)
  request_for_the_first_action = javascript_library.make_an_enrolment_request(delegate_private_key_pem_text=second_clerk["private_key_pem_text"], chain=chain, requested_action=ACTION, list_entry_wire_text=entry_1)
  signature_text = honest_request["signature_der_base64"]
  require_that(honest_request["list_entry_wire_text"] == entry_1 and honest_request["requested_action"] == ACTION_OF_THE_SECOND_LIST and honest_request["chain"] == chain and set(honest_request) == {"chain", "requested_action", "list_entry_wire_text", "signature_der_base64"},
               "an enrolment request has exactly the chain, the action, the entry and the signature")
  require_that(delegation_helpers.oracle_ecdsa_signature_verifies(delegation_helpers.oracle_octets_of_a_canonical_public_jwk_or_none(second_clerk["public_jwk"]), delegation_helpers.oracle_enrolment_message_octets(entry_1, ACTION_OF_THE_SECOND_LIST, "05" * 16),
                                                                    delegation_helpers.oracle_octets_of_a_canonical_standard_base64_text_or_none(signature_text)), "the signature of an enrolment request verifies under the `cryptography` package over the oracle's message")
  cases: List[Tuple[str, Any, str]] = [
    ("a request that is no object", None, "enrolment_malformed"), ("a request that is a list", [honest_request], "enrolment_malformed"), ("a request with an extra member", {**honest_request, "extra": 1}, "enrolment_malformed")]
  for member_name in ("chain", "requested_action", "list_entry_wire_text", "signature_der_base64"):
    cases.append((f"a request without {member_name}", make_a_copy_with_one_member_changed(honest_request, member_name, _DELETE_THIS_MEMBER), "enrolment_malformed"))
  cases += [
    ("a request with an empty chain", make_a_copy_with_one_member_changed(honest_request, "chain", []), "chain_empty"),
    ("a request whose chain holds a link with one bit of its signature changed", make_a_copy_with_one_member_changed(honest_request, "chain", make_a_chain_with_one_link_member_changed(
      chain, 0, "signature_der_base64", flip_one_bit_of_a_standard_base64_text(link_for_the_second_clerk["signature_der_base64"], 9))), "link_signature_invalid"),
    # the order in which the registrar judges a request: its form, then the chain, then the entry, then the signature (a request with two damages shows which damage is named; a registrar that judged the
    # signature or the entry before the chain would name another reason)
    ("a request whose chain AND enrolment signature are both damaged (the chain is judged first)", {**make_a_copy_with_one_member_changed(honest_request, "chain", make_a_chain_with_one_link_member_changed(
      chain, 0, "signature_der_base64", flip_one_bit_of_a_standard_base64_text(link_for_the_second_clerk["signature_der_base64"], 9))), "signature_der_base64": flip_one_bit_of_a_standard_base64_text(signature_text, 64)}, "link_signature_invalid"),
    ("a request whose chain is damaged and whose entry is zero (the chain is judged first)", {**make_a_copy_with_one_member_changed(honest_request, "chain", make_a_chain_with_one_link_member_changed(
      chain, 0, "signature_der_base64", flip_one_bit_of_a_standard_base64_text(link_for_the_second_clerk["signature_der_base64"], 9))), "list_entry_wire_text": "0x" + "00" * 32}, "link_signature_invalid"),
    ("a request whose entry is zero and whose signature is damaged (the entry is judged before the signature)", {**honest_request, "list_entry_wire_text": "0x" + "00" * 32, "signature_der_base64": flip_one_bit_of_a_standard_base64_text(signature_text, 64)}, "enrolment_malformed"),
    ("a request for an action that no link permits", make_a_copy_with_one_member_changed(honest_request, "requested_action", ACTION_THAT_NO_LINK_PERMITS), "action_not_permitted"),
    ("a request for an action in capital letters", make_a_copy_with_one_member_changed(honest_request, "requested_action", "Approve"), "action_malformed"),
    ("a request signed by the team lead (another key than the last link names)", request_signed_by_the_team_lead, "enrolment_signature_invalid"),
    ("a request replayed for another entry (the entry was changed after signing)", make_a_copy_with_one_member_changed(honest_request, "list_entry_wire_text", entry_2), "enrolment_signature_invalid"),
    ("a request replayed for another action (both are permitted)", make_a_copy_with_one_member_changed(honest_request, "requested_action", ACTION), "enrolment_signature_invalid"),
    ("a request replayed with another link of the same delegate", make_a_copy_with_one_member_changed(honest_request, "chain", [another_link_for_the_second_clerk]), "enrolment_signature_invalid"),
    ("a request signed for the first action but sent for the second", make_a_copy_with_one_member_changed(request_for_the_first_action, "requested_action", ACTION_OF_THE_SECOND_LIST), "enrolment_signature_invalid"),
    ("a request with the signature of the request for the other link", make_a_copy_with_one_member_changed(honest_request, "signature_der_base64", request_of_the_same_party_for_the_other_link["signature_der_base64"]), "enrolment_signature_invalid"),
    ("a request with a signature that is not canonical base64", make_a_copy_with_one_member_changed(honest_request, "signature_der_base64", "AB=="), "enrolment_signature_invalid"),
    ("a request with a signature that is not DER", make_a_copy_with_one_member_changed(honest_request, "signature_der_base64", "AAAA"), "enrolment_signature_invalid"),
    ("a request with an empty signature", make_a_copy_with_one_member_changed(honest_request, "signature_der_base64", ""), "enrolment_signature_invalid"),
    ("a request with a signature that is no text", make_a_copy_with_one_member_changed(honest_request, "signature_der_base64", 5), "enrolment_signature_invalid"),
    ("a request with the entry zero", make_a_copy_with_one_member_changed(honest_request, "list_entry_wire_text", "0x" + "00" * 32), "enrolment_malformed"),
    ("a request with an entry in capital letters", make_a_copy_with_one_member_changed(honest_request, "list_entry_wire_text", "0x" + entry_1[2:].upper().replace("X", "x")), "enrolment_malformed"),
    ("a request with an entry of 63 digits", make_a_copy_with_one_member_changed(honest_request, "list_entry_wire_text", entry_1[:-1]), "enrolment_malformed"),
    ("a request with an entry without 0x", make_a_copy_with_one_member_changed(honest_request, "list_entry_wire_text", entry_1[2:]), "enrolment_malformed"),
    ("a request with an entry that is a number", make_a_copy_with_one_member_changed(honest_request, "list_entry_wire_text", 5), "enrolment_malformed"),
    ("a request with an entry that is the field modulus", make_a_copy_with_one_member_changed(honest_request, "list_entry_wire_text", FIELD_MODULUS_WIRE_TEXT), "enrolment_malformed"),
    ("a request with an entry above the field modulus", make_a_copy_with_one_member_changed(honest_request, "list_entry_wire_text", "0x" + "ff" * 32), "enrolment_malformed")]
  for bit_index in (0, 8, 64, 200, 8 * len(base64.b64decode(signature_text)) - 1):
    cases.append((f"a request with bit {bit_index} of the signature changed", make_a_copy_with_one_member_changed(honest_request, "signature_der_base64", flip_one_bit_of_a_standard_base64_text(signature_text, bit_index)),
                  "enrolment_signature_invalid"))
  lists_before = {action: get_the_capability_lists_of_both_registrars(libraries, scenario, action) for action in (ACTION, ACTION_OF_THE_SECOND_LIST)}
  for description, request, expected_reason in cases:
    for library in both:
      verdict = library.enrol_the_final_delegate(registrars[library.language_name], request, NOW)
      require_that(not verdict.is_enrolled and verdict.reason_code == expected_reason and verdict.list_version is None, f"{library.language_name}: {description}: the verdict", f"expected {expected_reason!r}, got {verdict}")
      remember_a_text_for_the_scans(repr(tuple(verdict)))
  lists_after = {action: get_the_capability_lists_of_both_registrars(libraries, scenario, action) for action in (ACTION, ACTION_OF_THE_SECOND_LIST)}
  require_that(lists_after == lists_before, "no refusal changed any published list or signed root (the text, the version and the signature are what they were)")
  require_that(lists_before[ACTION_OF_THE_SECOND_LIST] == {"python": None, "javascript": None}, "the second action still has no list after all the refusals")
  print(f"      {len(cases)} damaged enrolment requests are refused with their own reason codes by both languages, and the published lists and signed roots are unchanged afterwards")
  # --- the honest request for the second action enrols; the same entry again is refused
  for library in both:
    verdict = library.enrol_the_final_delegate(registrars[library.language_name], honest_request, NOW + 1)
    require_that(verdict.is_enrolled and verdict.reason_code is None and verdict.list_version == 1, f"{library.language_name}: the honest request for the second action enrols as version 1", f"{verdict}")
  second_lists = get_the_capability_lists_of_both_registrars(libraries, scenario, ACTION_OF_THE_SECOND_LIST)
  require_that(second_lists["python"] == second_lists["javascript"] and second_lists["python"] is not None, "both registrars publish the identical list of the second action")
  second_document = json.loads(second_lists["python"].published_list_text)
  require_that(second_document["entries"] == [entry_1] and second_document["list_name"] == f"capability-{ACTION_OF_THE_SECOND_LIST}" and second_lists["python"].signed_root_record["issued_at"] == NOW + 1 and
               second_lists["python"].signed_root_record["entry_count"] == 1, "the list of the second action holds the one entry, under its own name and the time of the enrolment")
  require_that(get_the_capability_lists_of_both_registrars(libraries, scenario, ACTION) == lists_before[ACTION], "enrolling for the second action left the list of the first action alone")
  for library in both:
    verdict = library.enrol_the_final_delegate(registrars[library.language_name], honest_request, NOW + 2)
    require_that(not verdict.is_enrolled and verdict.reason_code == "entry_already_on_the_list", f"{library.language_name}: the same entry again is refused", f"{verdict}")
  require_that(get_the_capability_lists_of_both_registrars(libraries, scenario, ACTION_OF_THE_SECOND_LIST) == second_lists, "the refused second enrolment changed nothing")
  _STATE["second_clerk_chain"] = chain
  _STATE["second_clerk_entries"] = [entry_1, entry_2, entry_3]
  _STATE["second_clerk_secrets"] = secrets_of_the_second_clerk
  print("      the honest request for the second action enrols (identical lists in both languages), and the same entry again is refused with entry_already_on_the_list without a change")
  evidence["enrolment_requests"] = {"damaged_requests": len(cases), "per_language_verdicts": 2 * len(cases)}


# ------------------------------------------------------------------------------------------------------------------------------------------ check 5

def run_check_5_the_service_side(libraries: Dict[str, Any], evidence: Dict[str, Any]) -> None:
  print_check_banner(5, "the service's side: only an R2 proof; every other request, action, challenge, root and damage is refused; and the transcript that the service sees holds nothing of the chain")
  python_library, javascript_library = libraries["python"], libraries["javascript"]
  both = (python_library, javascript_library)
  scenario = _STATE["scenario"]
  roots = _STATE["roots_of_version_of_the_clerk"]
  made = _STATE["presentations_of_the_clerk"]["python"]
  presentation, request_text, fresh_challenge = made["presentation"], made["request_text"], made["fresh_challenge"]
  record_of_the_clerks_list = _STATE["capability_list_of_the_clerks_enrolment"].signed_root_record
  # Another registrar (another list publisher key) of the same authority with a list of the same name that holds one other delegate: a service that trusts only ITS roots does not trust the clerk's list.
  other_registrar = python_library.new_registrar(authority_public_jwk=scenario["authority"]["public_jwk"], list_publisher_signing_seed_hexadecimal=SEED_OF_ANOTHER_REGISTRAR)
  other_delegate = make_a_party(python_library, "a delegate of the other registrar")
  link_of_the_other_delegate = make_a_link_between_parties(python_library, scenario["authority"], other_delegate, [ACTION], NOW + SECONDS_PER_DAY, False)
  entry_of_the_other_delegate = make_the_wire_text_of_the_list_entry_of_a_secret(phase7_helpers.derive_the_test_secrets_of_a_group_of_people("phase7-r15-other-registrar", 1)[0])
  verdict_of_the_other_registrar = python_library.enrol_the_final_delegate(other_registrar, python_library.make_an_enrolment_request(
    delegate_private_key_pem_text=other_delegate["private_key_pem_text"], chain=[link_of_the_other_delegate], requested_action=ACTION, list_entry_wire_text=entry_of_the_other_delegate), NOW)
  require_that(verdict_of_the_other_registrar.is_enrolled, "the other registrar enrols its delegate", f"{verdict_of_the_other_registrar}")
  record_of_the_other_registrar = python_library.get_the_capability_list(other_registrar, ACTION).signed_root_record
  public_key_of_the_other_registrar = python_library.get_the_list_publisher_public_key_hexadecimal(other_registrar)
  require_that(public_key_of_the_other_registrar != scenario["publisher_key_hexadecimal"], "the other registrar has another list publisher key")
  roots_of_the_other_registrar_only = make_the_trusted_roots_of_both_languages(libraries, [record_of_the_other_registrar], [public_key_of_the_other_registrar])
  # A service that is configured with a signed root that its trusted key did not sign fails when it is configured, in both languages (the first record that does not verify raises: nothing is partly trusted).
  for library in both:
    try:
      library.make_trusted_roots([record_of_the_clerks_list], [public_key_of_the_other_registrar])
    except Exception as configuration_error:  # the two languages raise their own classes; the name is what is compared
      name_of_the_error = getattr(configuration_error, "error_name", type(configuration_error).__name__)
      require_that(name_of_the_error == "SignedRootRecordError", f"{library.language_name}: trusting a root that the trusted key did not sign fails with SignedRootRecordError", f"{name_of_the_error}: {configuration_error}")
    else:
      raise AssertionError(f"{library.language_name}: trusting a signed root record under a key that did not sign it returned without an error")
  second_lists = get_the_capability_lists_of_both_registrars(libraries, scenario, ACTION_OF_THE_SECOND_LIST)
  roots_of_the_other_list_only = make_the_trusted_roots_of_both_languages(libraries, [second_lists["python"].signed_root_record], [scenario["publisher_key_hexadecimal"]])
  other_fresh_challenge = make_a_fresh_challenge_wire_text()
  members = sorted(presentation.keys())
  # each case: description, overrides of the arguments of the service, expected reason code
  cases: List[Tuple[str, Dict[str, Any], str]] = [
    ("another request text", dict(request_text=REQUEST_TEXT_OF_THE_SECOND_REQUEST), "challenge_mismatch"),
    ("another action (the service trusts a list for it as well)", dict(action=ACTION_OF_THE_SECOND_LIST), "challenge_mismatch"),
    ("another fresh challenge of the service", dict(fresh_challenge=other_fresh_challenge), "challenge_mismatch"),
    ("a request text that differs in its last character", dict(request_text=request_text[:-1] + ("X" if request_text[-1] != "X" else "Y")), "challenge_mismatch"),
    ("a trailing space in the request text", dict(request_text=request_text + " "), "challenge_mismatch"),
    ("a service that trusts only the roots of another registrar (another list publisher key, a list of the same name)", dict(roots=roots_of_the_other_registrar_only), "root_not_trusted"),
    ("a service whose roots are no list", dict(roots={"python": 5, "javascript": 5}), "roots_not_verified"),
    ("a service whose roots are not trusted-root objects", dict(roots={"python": [{}], "javascript": [{}]}), "roots_not_verified"),
    ("a service that trusts no root at all", dict(roots={"python": [], "javascript": []}), "root_not_trusted"),
    ("the root of the other list only", dict(roots=roots_of_the_other_list_only), "root_not_trusted"),
    ("a minimum list size above the entries of the list", dict(minimum_list_size=len(scenario["entries_of_the_fillers"]) + 2), "list_too_small"),
    ("a service clock far after the root (the root is too old)", dict(now=NOW + 400 * SECONDS_PER_DAY), "root_too_old"),
    ("a service clock long before the root (the root is from the future)", dict(now=NOW - 2 * SECONDS_PER_DAY), "root_issued_in_the_future"),
    ("a presentation that is no object", dict(presentation=None), "presentation_not_an_object"),
    ("a presentation that is a list", dict(presentation=[presentation]), "presentation_not_an_object"),
    ("a presentation of another recipe", dict(presentation=make_a_copy_with_one_member_changed(presentation, "recipe", "another-recipe")), "presentation_wrong_recipe"),
    ("a presentation with an extra member", dict(presentation={**presentation, "scope": "x"}), "presentation_field_malformed"),
    ("a presentation naming another list", dict(presentation=make_a_copy_with_one_member_changed(presentation, "list", "capability-" + ACTION_OF_THE_SECOND_LIST)), "root_not_trusted"),
    ("a presentation with another list root that is well formed", dict(presentation=make_a_copy_with_one_member_changed(presentation, "list_root", "0x" + "01" * 32)), "root_not_trusted"),
    ("a presentation with a list root in capital letters", dict(presentation=make_a_copy_with_one_member_changed(presentation, "list_root", "0x" + presentation["list_root"][2:].upper())), "presentation_field_malformed"),
    ("a presentation with a list name that is no list name", dict(presentation=make_a_copy_with_one_member_changed(presentation, "list", "Capability List")), "presentation_field_malformed"),
    ("a presentation with a list name that is no text", dict(presentation=make_a_copy_with_one_member_changed(presentation, "list", 5)), "presentation_field_malformed"),
    ("a presentation with another format", dict(presentation=make_a_copy_with_one_member_changed(presentation, "format", "airs-zkpr-v0")), "presentation_field_malformed"),
    ("a presentation with a proof that is no text", dict(presentation=make_a_copy_with_one_member_changed(presentation, "proof", 5)), "presentation_field_malformed"),
    ("a presentation with a challenge that is not canonical", dict(presentation=make_a_copy_with_one_member_changed(presentation, "challenge", "0x" + "FF" * 32)), "presentation_field_malformed"),
    ("a presentation with another challenge", dict(presentation=make_a_copy_with_one_member_changed(presentation, "challenge", delegation_helpers.oracle_challenge_that_covers_a_delegated_request(other_fresh_challenge, ACTION, request_text))),
     "challenge_mismatch"),
    ("a request that is empty", dict(request_text=""), "request_malformed"), ("a request with an unpaired surrogate", dict(request_text="pay \ud800"), "request_malformed"),
    ("a request of 4097 octets", dict(request_text="a" * 4097), "request_malformed"), ("an action in capital letters", dict(action="Approve"), "request_malformed"),
    ("an action that is no text", dict(action=5), "request_malformed")]
  for member_name in members:
    # the recipe member is read first (a presentation without it is of the wrong recipe), every other missing member is a missing field (the order of spec/error_codes.json)
    cases.append((f"a presentation without {member_name}", dict(presentation=make_a_copy_with_one_member_changed(presentation, member_name, _DELETE_THIS_MEMBER)),
                  "presentation_wrong_recipe" if member_name == "recipe" else "presentation_field_missing"))
  for description, overrides, expected_reason in cases:
    arguments = dict(presentation=presentation, action=ACTION, request_text=request_text, fresh_challenge=fresh_challenge, roots=roots)
    arguments.update(overrides)
    for library in both:
      verdict = ask_the_service(library, scenario, **arguments)
      require_that(not verdict.is_accepted and verdict.reason_code == expected_reason, f"{library.language_name}: {description}: the service's verdict", f"expected {expected_reason!r}, got {verdict}")
  print(f"      {len(cases)} refusals of the service (another request, action, challenge, root, registrar, list size or clock; a presentation damaged in every member; a request that cannot be covered) have their own reason codes in both languages")
  # --- a damaged proof is refused (the exact code depends on how the damage lands: malformed or invalid, the same in both languages)
  proof_text = presentation["proof"]
  damaged_proof_texts = [proof_text[:-4] + ("AAAA" if proof_text[-4:] != "AAAA" else "BBBB"), proof_text[: len(proof_text) // 2] + ("A" if proof_text[len(proof_text) // 2] != "A" else "B") + proof_text[len(proof_text) // 2 + 1:], proof_text[:-8], proof_text + "AAAA", ""]
  reasons_of_damaged_proofs = []
  for damaged_proof_text in damaged_proof_texts:
    verdicts = {library.language_name: ask_the_service(library, scenario, presentation=make_a_copy_with_one_member_changed(presentation, "proof", damaged_proof_text), action=ACTION, request_text=request_text,
                                                       fresh_challenge=fresh_challenge, roots=roots) for library in both}
    require_that(not verdicts["python"].is_accepted and verdicts["python"] == verdicts["javascript"] and verdicts["python"].reason_code in {"proof_malformed", "proof_invalid"},
                 "a damaged proof is refused with the same reason code in both languages (proof_malformed or proof_invalid)", f"{verdicts}")
    reasons_of_damaged_proofs.append(verdicts["python"].reason_code)
  print(f"      five damaged proofs are refused by both languages with the same codes ({sorted(set(reasons_of_damaged_proofs))})")
  # --- a proof cannot be moved to another request, even when the visible challenge member is rewritten to the challenge that covers the other request: the proof was made for the first challenge, so it
  #     does not verify for the second (proof_invalid, the same in both languages: this is the binding of the proof to the request text)
  moved_presentation = make_a_copy_with_one_member_changed(presentation, "challenge", delegation_helpers.oracle_challenge_that_covers_a_delegated_request(fresh_challenge, ACTION, REQUEST_TEXT_OF_THE_SECOND_REQUEST))
  for library in both:
    moved_verdict = ask_the_service(library, scenario, presentation=moved_presentation, action=ACTION, request_text=REQUEST_TEXT_OF_THE_SECOND_REQUEST, fresh_challenge=fresh_challenge, roots=roots)
    require_that(not moved_verdict.is_accepted and moved_verdict.reason_code == "proof_invalid", f"{library.language_name}: a proof moved to another request text by rewriting the visible challenge is refused as invalid", f"{moved_verdict}")
  print("      a proof moved to another request text by rewriting the visible challenge is refused with proof_invalid in both languages (the proof is bound to the request it was made for)")
  # --- the replay: the same challenge twice at the same service is refused, at another service (another memory) it is accepted
  for library in both:
    registry = library.make_a_challenge_registry()
    first = ask_the_service(library, scenario, presentation=presentation, action=ACTION, request_text=request_text, fresh_challenge=fresh_challenge, roots=roots, registry=registry)
    second = ask_the_service(library, scenario, presentation=presentation, action=ACTION, request_text=request_text, fresh_challenge=fresh_challenge, roots=roots, registry=registry)
    third = ask_the_service(library, scenario, presentation=presentation, action=ACTION, request_text=request_text, fresh_challenge=fresh_challenge, roots=roots, registry=library.make_a_challenge_registry())
    require_that(first.is_accepted and not second.is_accepted and second.reason_code == "challenge_already_used" and third.is_accepted, f"{library.language_name}: a replay at the same service is refused, at another service (another memory) it is accepted",
                 f"{first} {second} {third}")
  print("      a replay at the same service is refused (challenge_already_used); a service with another memory accepts it (the memory is the service's)")
  # --- the clock of the service: a root is good for 86400 seconds (the default maximum root age, typed from spec/protocol_conventions.json) and may be 300 seconds ahead of the clock (typed from
  #     spec/recipes_circuits_and_presentation_formats.json); the very same presentation is asked at the edges (the root was issued at NOW)
  seconds_a_root_is_good_for_by_default, seconds_a_root_may_be_ahead_of_the_clock = 86400, 300
  for description, service_time, expected_is_accepted, expected_reason in (
      ("the last second of the root's age", NOW + seconds_a_root_is_good_for_by_default, True, None), ("one second older", NOW + seconds_a_root_is_good_for_by_default + 1, False, "root_too_old"),
      ("the root as far ahead of the clock as is allowed", NOW - seconds_a_root_may_be_ahead_of_the_clock, True, None),
      ("one second further ahead", NOW - seconds_a_root_may_be_ahead_of_the_clock - 1, False, "root_issued_in_the_future")):
    for library in both:
      verdict = ask_the_service(library, scenario, presentation=presentation, action=ACTION, request_text=request_text, fresh_challenge=fresh_challenge, roots=roots, now=service_time)
      require_that(verdict.is_accepted is expected_is_accepted and verdict.reason_code == expected_reason, f"{library.language_name}: the service's clock at {description}", f"{verdict}")
  print("      the service's clock: a root is good up to the last second of its age limit (86400 s) and up to 300 s ahead of the clock, and refused one second beyond either edge, in both languages")
  # --- a proof for the capability list of ONE action must not authorise ANOTHER action, even when the service trusts the roots of both lists (a service that offers two actions holds both). The
  #     clerk is on the list of the first action only; the proof is real and names that list, but the challenge covers the SECOND action and a request for it (the prover chooses what the challenge covers,
  #     because the service tells every caller which action and request it is about to check). A service that took every trusted root for every action would accept it.
  roots_of_the_lists_of_both_actions = make_the_trusted_roots_of_both_languages(libraries, [record_of_the_clerks_list, second_lists["python"].signed_root_record], [scenario["publisher_key_hexadecimal"]])
  fresh_challenge_for_the_other_action = make_a_fresh_challenge_wire_text()
  request_text_for_the_other_action = "refund 5000 EUR to Gamma BV"
  presentation_for_the_other_action = make_a_presentation(python_library, scenario, _STATE["capability_list_of_the_clerks_enrolment"], secret_scalar=scenario["clerk_secret"], action=ACTION_OF_THE_SECOND_LIST,
                                                          request_text=request_text_for_the_other_action, fresh_challenge=fresh_challenge_for_the_other_action)
  require_that(presentation_for_the_other_action["list"] == f"capability-{ACTION}", "the clerk's proof names the list of the first action (the only list that the clerk is on)", presentation_for_the_other_action["list"])
  for library in both:
    control = ask_the_service(library, scenario, presentation=presentation, action=ACTION, request_text=request_text, fresh_challenge=fresh_challenge, roots=roots_of_the_lists_of_both_actions)
    require_that(control.is_accepted, f"{library.language_name}: a service that holds the roots of both lists accepts the clerk's proof for the first action (the control: the setup works)", f"{control}")
    verdict = ask_the_service(library, scenario, presentation=presentation_for_the_other_action, action=ACTION_OF_THE_SECOND_LIST, request_text=request_text_for_the_other_action,
                              fresh_challenge=fresh_challenge_for_the_other_action, roots=roots_of_the_lists_of_both_actions)
    require_that(not verdict.is_accepted and verdict.reason_code == "root_not_trusted", f"{library.language_name}: a proof for the list of one action does not authorise another action when the service holds the roots of both lists",
                 f"{verdict}")
  print("      a proof for the list of the first action is refused for the second action even by a service that holds the roots of both lists (root_not_trusted: only the roots of the action's own list count), "
        "while the same service accepts it for the first action")
  # --- the transcript of the service holds nothing of the chain, and the same scan finds it all in what the registrar receives
  _STATE["texts_the_service_sees"].append(json.dumps(roots["python"], default=repr) if not isinstance(roots["python"], str) else roots["python"])
  _STATE["texts_the_service_sees"].append(_STATE["capability_list_of_the_clerks_enrolment"].published_list_text)
  _STATE["texts_the_service_sees"].append(json.dumps(record_of_the_clerks_list, sort_keys=True))
  texts_of_the_registrar = [json.dumps(scenario["enrolment_request_of_the_clerk"], sort_keys=True)]
  strings_to_look_for = dict(_STATE["strings_the_service_must_not_see"])
  findings_in_the_service_texts = find_what_must_not_appear_in_texts(_STATE["texts_the_service_sees"], {}, strings_to_look_for)
  require_that(not findings_in_the_service_texts, "nothing that the service sees holds a key, a serial or a link signature of any party of the chain", f"{findings_in_the_service_texts[:5]}")
  chain_party_strings = {description: text for description, text in strings_to_look_for.items() if any(name in description for name in ("regional manager", "team lead", "clerk", "authority"))}
  findings_in_the_registrar_text = find_what_must_not_appear_in_texts(texts_of_the_registrar, {}, chain_party_strings)
  names_found_in_the_registrar_text = {finding.split(" contains ", 1)[1] for finding in findings_in_the_registrar_text}
  require_that(len(names_found_in_the_registrar_text) >= 12, "the same scan finds the keys, the serials and the signatures of the chain in the enrolment request that the registrar receives (the scan is not vacuous)", f"{len(names_found_in_the_registrar_text)} found")
  print(f"      the service's {len(_STATE['texts_the_service_sees'])} texts hold none of {len(strings_to_look_for)} keys, serials and signatures of the parties; the registrar's request holds {len(names_found_in_the_registrar_text)} of them")
  evidence["service_side"] = {"refusal_cases": len(cases), "texts_the_service_sees": len(_STATE["texts_the_service_sees"]), "strings_looked_for": len(strings_to_look_for), "found_in_the_registrar_request": len(names_found_in_the_registrar_text)}


def run_the_stress_rows_of_the_python_registrar(python_library: Any, authority: Dict[str, Any], delegate: Dict[str, Any]) -> Dict[str, int]:
  """THE LOCK OF THE REGISTRAR. The module says "Thread-safe"; no row enrolled from more than one thread, so a registrar without its lock was not seen (found by reading the module in the mutation
  calibration of 2026-12-17). THESE ARE STRESS ROWS AND SAY SO (the helper's text has the reason: nothing of the caller runs while the registrar holds its lock, so there is no deterministic form through the
  public interface): the honest registrar never fails them, a registrar without its lock fails them when two enrolments interleave, which the rows make likely by starting the threads together and asking the
  interpreter to switch threads every microsecond. A registrar of its own is made for the rows (the registrars of the scenario are compared with the JavaScript ones in the other checks and stay untouched).
  The JavaScript registrar has one thread: nothing to test there. Returns the numbers for the evidence.

  MEASURED on 2026-12-17 (a scratch script, 12 runs of each, the mutant `r15_python_the_registrar_enrols_without_its_lock` made by the definitions of the mutation meta-test): against the registrar without its
  lock the SECOND wave saw it in 12 of 12 runs (the versions that came back repeated: 10, 10, 11, ... instead of 2 to 25 once each); the FIRST wave saw it in 0 of 12 runs (the first thread to arrive finishes its
  enrolment and its publication before another thread tests for the duplicate, so the test for a duplicate is not what a missing lock breaks); against the unchanged registrar neither wave saw anything in
  12 of 12 runs. The first wave stays as a check that the exactly-once rule holds under load, not as the row that catches the missing lock."""
  registrar = python_library.new_registrar(authority_public_jwk=authority["public_jwk"], list_publisher_signing_seed_hexadecimal=SEED_OF_THE_REGISTRAR)
  link = make_a_link_between_parties(python_library, authority, delegate, [ACTION], NOW + 30 * SECONDS_PER_DAY, False)
  number_of_threads = 8
  number_of_different_entries_for_each_thread_in_the_second_wave = 3
  secrets_of_the_entries = phase7_helpers.derive_the_test_secrets_of_a_group_of_people("phase7-r15-stress-row", 1 + number_of_threads * number_of_different_entries_for_each_thread_in_the_second_wave)
  entry_wire_texts = [make_the_wire_text_of_the_list_entry_of_a_secret(secret) for secret in secrets_of_the_entries]
  requests = [python_library.make_an_enrolment_request(delegate_private_key_pem_text=delegate["private_key_pem_text"], chain=[link], requested_action=ACTION, list_entry_wire_text=entry_wire_text)
              for entry_wire_text in entry_wire_texts]
  # --- the first wave: every thread enrols THE SAME entry; exactly one may succeed, the others are told that the entry is on the list already
  verdicts_of_the_first_wave, problems_of_the_first_wave = phase7_helpers.run_calls_in_threads_that_start_together_while_the_interpreter_switches_threads_every_microsecond(
    [(lambda: python_library.enrol_the_final_delegate(registrar, requests[0], NOW)) for _ in range(number_of_threads)])
  require_that(not problems_of_the_first_wave, "python registrar: threads that enrol the same entry all end without an error", f"{problems_of_the_first_wave!r}")
  list_after_the_first_wave = python_library.get_the_capability_list(registrar, ACTION)
  document_after_the_first_wave = json.loads(list_after_the_first_wave.published_list_text)
  require_that(sorted(str((verdict.is_enrolled, verdict.reason_code)) for verdict in verdicts_of_the_first_wave) == sorted([str((True, None))] + [str((False, "entry_already_on_the_list"))] * (number_of_threads - 1)),
               f"python registrar: of {number_of_threads} threads that enrol the same entry at once exactly one is enrolled and the others are told that the entry is on the list already",
               f"{verdicts_of_the_first_wave}")
  require_that(document_after_the_first_wave["entries"] == [entry_wire_texts[0]] and document_after_the_first_wave["list_version"] == 1 and list_after_the_first_wave.signed_root_record["list_version"] == 1
               and list_after_the_first_wave.signed_root_record["entry_count"] == 1,
               "python registrar: the list after the same entry was enrolled by several threads holds that entry once, as version 1, with a signed root that counts one live entry", f"{document_after_the_first_wave}")
  # --- the second wave: every thread enrols entries of its own; all must be enrolled, each as a version of its own, and the published list must hold every one of them
  requests_of_each_thread = [requests[1 + thread_number * number_of_different_entries_for_each_thread_in_the_second_wave:1 + (thread_number + 1) * number_of_different_entries_for_each_thread_in_the_second_wave]
                             for thread_number in range(number_of_threads)]
  verdict_lists_of_the_second_wave, problems_of_the_second_wave = phase7_helpers.run_calls_in_threads_that_start_together_while_the_interpreter_switches_threads_every_microsecond(
    [(lambda requests_of_this_thread=requests_of_this_thread: [python_library.enrol_the_final_delegate(registrar, request, NOW) for request in requests_of_this_thread]) for requests_of_this_thread in requests_of_each_thread])
  require_that(not problems_of_the_second_wave, "python registrar: threads that enrol entries of their own all end without an error", f"{problems_of_the_second_wave!r}")
  verdicts_of_the_second_wave = [verdict for verdicts_of_one_thread in verdict_lists_of_the_second_wave for verdict in verdicts_of_one_thread]
  number_of_entries_in_the_second_wave = number_of_threads * number_of_different_entries_for_each_thread_in_the_second_wave
  require_that(all(verdict.is_enrolled for verdict in verdicts_of_the_second_wave) and sorted(verdict.list_version for verdict in verdicts_of_the_second_wave) == list(range(2, 2 + number_of_entries_in_the_second_wave)),
               f"python registrar: {number_of_entries_in_the_second_wave} entries enrolled by {number_of_threads} threads at once are all enrolled, each as a version of its own (every version from 2 to {1 + number_of_entries_in_the_second_wave} once)",
               f"{sorted(str((verdict.is_enrolled, verdict.reason_code, verdict.list_version)) for verdict in verdicts_of_the_second_wave)}")
  list_after_the_second_wave = python_library.get_the_capability_list(registrar, ACTION)
  document_after_the_second_wave = json.loads(list_after_the_second_wave.published_list_text)
  record_after_the_second_wave = list_after_the_second_wave.signed_root_record
  require_that(sorted(document_after_the_second_wave["entries"]) == sorted(entry_wire_texts) and document_after_the_second_wave["list_version"] == 1 + number_of_entries_in_the_second_wave
               and record_after_the_second_wave["list_version"] == 1 + number_of_entries_in_the_second_wave and record_after_the_second_wave["entry_count"] == 1 + number_of_entries_in_the_second_wave,
               "python registrar: after the second wave the published list holds every enrolled entry exactly once and its text and its signed root are of the last version",
               f"{len(document_after_the_second_wave['entries'])} entries, text version {document_after_the_second_wave['list_version']}, record version {record_after_the_second_wave['list_version']}, record count {record_after_the_second_wave['entry_count']}")
  return {"threads": number_of_threads, "entries_of_the_first_wave": 1, "entries_of_the_second_wave": number_of_entries_in_the_second_wave}


# ------------------------------------------------------------------------------------------------------------------------------------------ check 6

def run_check_6_revocation_expiry_and_the_versions(libraries: Dict[str, Any], evidence: Dict[str, Any]) -> None:
  print_check_banner(6, "revocation, expiry and the versions: a revoked link removes the delegate, the clerk cannot prove membership of the new list, and a fresh chain enrols the entry again")
  python_library, javascript_library = libraries["python"], libraries["javascript"]
  both = (python_library, javascript_library)
  scenario = _STATE["scenario"]
  registrars = scenario["registrars"]
  chain = scenario["chain"]
  link_2 = chain[1]
  clerk = scenario["clerk"]
  list_before = get_the_capability_lists_of_both_registrars(libraries, scenario, ACTION)["python"]
  entries_before = json.loads(list_before.published_list_text)["entries"]
  version_before = list_before.signed_root_record["list_version"]
  clerk_position = entries_before.index(scenario["clerk_entry_wire_text"])
  # The registrar hands out a COPY of its signed root record: what a caller does to the record that it was given must not change what the registrar holds and publishes next. Both registrars are tested in
  # place: the Python one is called directly, and the JavaScript one keeps the record in the Node process, where the gate changes it. (The first version of this row tested the Python registrar only, because
  # the JavaScript registrar is reached through JSON, which copies by itself, so the copy of the JavaScript registrar was never tested; its mutant `r15_javascript_the_registrar_hands_out_its_own_signed_root_record`
  # was planted on 2026-12-17.)
  for library in both:
    library.damage_the_signed_root_record_that_the_registrar_handed_out(registrars[library.language_name], ACTION)
    require_that(library.get_the_capability_list(registrars[library.language_name], ACTION).signed_root_record == list_before.signed_root_record,
                 f"a change to the signed root record that the {library.language_name} registrar handed out does not change the record that it holds")
  # --- the lock of the registrar (stress rows: see the function; a registrar of its own, so the registrars of the scenario stay as they are)
  numbers_of_the_stress_rows = run_the_stress_rows_of_the_python_registrar(python_library, scenario["authority"], scenario["second_clerk"])
  print(f"      {numbers_of_the_stress_rows['threads']} threads enrolled the same entry (exactly one was enrolled) and then {numbers_of_the_stress_rows['entries_of_the_second_wave']} entries of their own (all enrolled, a version each) in a registrar of its own: "
        "the published list holds every entry once (stress rows)")
  # --- the revocation of the link above the clerk
  time_of_the_revocation = NOW + 120
  for library in both:
    require_that(library.revoke_a_link(registrars[library.language_name], link_2["serial_hexadecimal"], time_of_the_revocation) == 1, f"{library.language_name}: revoking the middle link removes exactly one entry (the clerk's)")
  lists_after = get_the_capability_lists_of_both_registrars(libraries, scenario, ACTION)
  require_that(lists_after["python"] == lists_after["javascript"], "after the revocation both registrars publish the identical list")
  document_after = json.loads(lists_after["python"].published_list_text)
  expected_entries_after = [("0x" + "00" * 32 if position == clerk_position else entry) for position, entry in enumerate(entries_before)]
  require_that(document_after["entries"] == expected_entries_after, "the clerk's position holds zero and every other position is unchanged", f"{len(document_after['entries'])} entries")
  record_after = lists_after["python"].signed_root_record
  require_that(record_after["list_version"] == version_before + 1 and record_after["entry_count"] == len(entries_before) - 1 and record_after["issued_at"] == time_of_the_revocation and record_after["root"] != list_before.signed_root_record["root"]
               and record_after["signature"] != list_before.signed_root_record["signature"] and record_after["publisher_public_key"] == scenario["publisher_key_hexadecimal"],
               "the revocation published the next version with one live entry fewer, the time of the revocation, a new root and a new signature under the same key")
  for library in both:
    registrar = registrars[library.language_name]
    require_that(library.check_a_chain(registrar, chain, ACTION, time_of_the_revocation) == "link_revoked", f"{library.language_name}: the chain with the revoked link is refused")
    require_that(library.check_a_chain(registrar, chain[:1], ACTION, time_of_the_revocation) is None, f"{library.language_name}: the link above the revoked one is still good")
    verdict = library.enrol_the_final_delegate(registrar, scenario["enrolment_request_of_the_clerk"], time_of_the_revocation)
    require_that(not verdict.is_enrolled and verdict.reason_code == "link_revoked", f"{library.language_name}: an enrolment under the revoked link is refused", f"{verdict}")
    require_that(library.revoke_a_link(registrar, link_2["serial_hexadecimal"], time_of_the_revocation) == 0, f"{library.language_name}: revoking the same link again removes nothing")
    require_the_refusal(lambda: library.revoke_a_link(registrar, "XYZ", time_of_the_revocation), "serial_malformed", f"{library.language_name}: a malformed serial cannot be revoked")
    require_the_refusal(lambda: library.revoke_a_link(registrar, "0" * 32 + "\n", time_of_the_revocation), "serial_malformed", f"{library.language_name}: a serial of 32 digits and a newline at the end cannot be revoked")
    require_the_refusal(lambda: library.revoke_a_link(registrar, link_2["serial_hexadecimal"].upper(), time_of_the_revocation), "serial_malformed", f"{library.language_name}: a serial in capital letters cannot be revoked")
    require_that(library.revoke_a_link(registrar, "ee" * 16, time_of_the_revocation) == 0, f"{library.language_name}: a link that nobody enrolled under removes nothing (and is revoked from now on)")
  require_that(get_the_capability_lists_of_both_registrars(libraries, scenario, ACTION) == lists_after, "the repeated and the empty revocations published nothing")
  print(f"      revoking the middle link removed the clerk's entry in both registrars: version {version_before} to {record_after['list_version']}, {record_after['entry_count']} live entries, every other position unchanged, equal texts and equal signed roots")
  # --- the clerk can no longer prove membership of the new list; an earlier presentation is refused by a service that trusts only the new root
  for library in both:
    require_the_refusal(lambda: make_a_presentation(library, scenario, lists_after[library.language_name], secret_scalar=scenario["clerk_secret"], action=ACTION, request_text="pay 1", fresh_challenge=make_a_fresh_challenge_wire_text(),
                                                    now=time_of_the_revocation + 60), "entry_not_on_the_list", f"{library.language_name}: the clerk cannot make a presentation for the new list")
  roots_of_the_new_list_only = make_the_trusted_roots_of_both_languages(libraries, [record_after], [scenario["publisher_key_hexadecimal"]])
  roots_of_both_lists = make_the_trusted_roots_of_both_languages(libraries, [list_before.signed_root_record, record_after], [scenario["publisher_key_hexadecimal"]])
  _STATE["roots_of_the_new_list_only"] = roots_of_the_new_list_only
  _STATE["roots_of_both_lists"] = roots_of_both_lists
  made = _STATE["presentations_of_the_clerk"]["javascript"]
  for library in both:
    refused = ask_the_service(library, scenario, presentation=made["presentation"], action=ACTION, request_text=made["request_text"], fresh_challenge=made["fresh_challenge"], roots=roots_of_the_new_list_only)
    require_that(not refused.is_accepted and refused.reason_code == "root_not_trusted", f"{library.language_name}: a service that trusts only the new root refuses the clerk's earlier presentation", f"{refused}")
  print("      the clerk cannot make a presentation for the new list (entry_not_on_the_list), and a service that trusts only the new root refuses the earlier presentation (root_not_trusted)")
  # --- a fresh chain enrols the same entry again, in a new position, and a real proof under the new root is accepted
  # The fresh chain has TWO links of different expiry (the first link, of the authority to the regional manager, lives 30 days and is not revoked; the new link of the regional manager to the clerk lives
  # 10 days): a sweep must go by the EARLIEST expiry of the chain (check 7 sweeps just after day 10).
  link_of_the_regional_manager_to_the_clerk = make_a_link_between_parties(javascript_library, scenario["regional_manager"], clerk, [ACTION], NOW + 10 * SECONDS_PER_DAY, False, "99" * 16)
  fresh_chain = [chain[0], link_of_the_regional_manager_to_the_clerk]
  require_that(chain[0]["not_after_unix_seconds"] > link_of_the_regional_manager_to_the_clerk["not_after_unix_seconds"], "the first link of the fresh chain outlives its last link (so the earliest expiry is not the first link's)")
  request_again = javascript_library.make_an_enrolment_request(delegate_private_key_pem_text=clerk["private_key_pem_text"], chain=fresh_chain, requested_action=ACTION, list_entry_wire_text=scenario["clerk_entry_wire_text"])
  time_of_the_new_enrolment = NOW + 240
  verdict_again = enrol_in_both_registrars(libraries, registrars, request_again, time_of_the_new_enrolment)
  require_that(verdict_again.is_enrolled and verdict_again.list_version == version_before + 2, "a fresh chain enrols the clerk's entry again as the next version", f"{verdict_again}")
  lists_again = get_the_capability_lists_of_both_registrars(libraries, scenario, ACTION)
  require_that(lists_again["python"] == lists_again["javascript"], "the registrars publish the identical list after the new enrolment")
  document_again = json.loads(lists_again["python"].published_list_text)
  require_that(document_again["entries"] == expected_entries_after + [scenario["clerk_entry_wire_text"]], "the entry is appended in a new position and the old position still holds zero")
  record_again = lists_again["python"].signed_root_record
  roots_of_the_newest_list_only = make_the_trusted_roots_of_both_languages(libraries, [record_again], [scenario["publisher_key_hexadecimal"]])
  fresh_challenge = make_a_fresh_challenge_wire_text()
  presentation = make_a_presentation(javascript_library, scenario, lists_again["javascript"], secret_scalar=scenario["clerk_secret"], action=ACTION, request_text=REQUEST_TEXT_OF_THE_FIRST_REQUEST, fresh_challenge=fresh_challenge,
                                     now=time_of_the_new_enrolment + 60)
  for library in both:
    verdict = ask_the_service(library, scenario, presentation=presentation, action=ACTION, request_text=REQUEST_TEXT_OF_THE_FIRST_REQUEST, fresh_challenge=fresh_challenge, roots=roots_of_the_newest_list_only, now=time_of_the_new_enrolment + 60)
    require_that(verdict.is_accepted, f"the {library.language_name} service accepts the real proof under the newest root", f"{verdict}")
    stale = ask_the_service(library, scenario, presentation=_STATE["presentations_of_the_clerk"]["python"]["presentation"], action=ACTION, request_text=_STATE["presentations_of_the_clerk"]["python"]["request_text"],
                            fresh_challenge=_STATE["presentations_of_the_clerk"]["python"]["fresh_challenge"], roots=roots_of_the_newest_list_only, now=time_of_the_new_enrolment + 60)
    require_that(not stale.is_accepted and stale.reason_code == "root_not_trusted", f"the {library.language_name} service that trusts only the newest root refuses the presentation of the first version", f"{stale}")
  _STATE["capability_list_after_the_new_enrolment"] = lists_again["python"]
  print(f"      a fresh chain enrols the clerk's entry again (version {record_again['list_version']}, a new position, the old one zero); a real proof under the newest root is accepted and the first version's presentation is refused")
  # --- the sweep of the expired links
  for library in both:
    registrar = registrars[library.language_name]
    require_that(library.remove_the_delegates_whose_links_have_expired(registrar, EXPIRY_OF_THE_SHORT_LIVED_LINKS) == 0, f"{library.language_name}: at the last second of the short links the sweep removes nobody")
  require_that(get_the_capability_lists_of_both_registrars(libraries, scenario, ACTION) == lists_again, "a sweep that removes nobody publishes nothing")
  time_of_the_sweep = EXPIRY_OF_THE_SHORT_LIVED_LINKS + 1
  for library in both:
    require_that(library.remove_the_delegates_whose_links_have_expired(registrars[library.language_name], time_of_the_sweep) == NUMBER_OF_SHORT_LIVED_FILLER_DELEGATES,
                 f"{library.language_name}: one second later the sweep removes exactly the {NUMBER_OF_SHORT_LIVED_FILLER_DELEGATES} short-lived delegates")
  lists_swept = get_the_capability_lists_of_both_registrars(libraries, scenario, ACTION)
  require_that(lists_swept["python"] == lists_swept["javascript"], "after the sweep both registrars publish the identical list")
  document_swept = json.loads(lists_swept["python"].published_list_text)
  expected_entries_swept = [("0x" + "00" * 32 if position < NUMBER_OF_SHORT_LIVED_FILLER_DELEGATES else entry) for position, entry in enumerate(document_again["entries"])]
  require_that(document_swept["entries"] == expected_entries_swept, "the sweep zeroed exactly the positions of the short-lived delegates")
  record_swept = lists_swept["python"].signed_root_record
  require_that(record_swept["list_version"] == record_again["list_version"] + 1 and record_swept["entry_count"] == record_again["entry_count"] - NUMBER_OF_SHORT_LIVED_FILLER_DELEGATES and record_swept["issued_at"] == time_of_the_sweep,
               "the sweep published the next version with the live entries that are left")
  for library in both:
    require_that(library.remove_the_delegates_whose_links_have_expired(registrars[library.language_name], time_of_the_sweep + 10) == 0, f"{library.language_name}: a second sweep removes nobody")
  require_that(get_the_capability_lists_of_both_registrars(libraries, scenario, ACTION) == lists_swept, "the second sweep published nothing")
  require_that(record_swept["entry_count"] >= DEFAULT_MINIMUM_LIST_SIZE_OF_THE_SERVICE, "the list that is left is still above the minimum size of the service")
  print(f"      the sweep at the boundary second removes nobody, one second later it removes exactly the {NUMBER_OF_SHORT_LIVED_FILLER_DELEGATES} short-lived delegates (version {record_swept['list_version']}, {record_swept['entry_count']} live entries); a second sweep removes nobody")
  evidence["revocation_and_expiry"] = {"version_before": version_before, "version_after_the_revocation": record_after["list_version"], "version_after_the_new_enrolment": record_again["list_version"],
                                       "version_after_the_sweep": record_swept["list_version"], "live_entries_at_the_end": record_swept["entry_count"], "proofs": 1, "stress_rows_of_the_python_registrar": numbers_of_the_stress_rows}


# ------------------------------------------------------------------------------------------------------------------------------------------ check 7

def run_check_7_what_it_does_not_do(libraries: Dict[str, Any], evidence: Dict[str, Any]) -> None:
  print_check_banner(7, "what it does not do (shown): the registrar sees the chain, a small list is a small crowd, a removal needs the service to drop the old root, one chain can enrol several entries")
  python_library, javascript_library = libraries["python"], libraries["javascript"]
  both = (python_library, javascript_library)
  scenario = _STATE["scenario"]
  registrars = scenario["registrars"]
  # --- the registrar sees the whole chain (the request that it receives holds every key and serial), the service's transcript none (check 5 scanned it)
  request_text_that_the_registrar_receives = json.dumps(scenario["enrolment_request_of_the_clerk"], sort_keys=True)
  for party_name in ("the authority", "the regional manager", "the team lead", "the clerk"):
    party = {"the authority": scenario["authority"], "the regional manager": scenario["regional_manager"], "the team lead": scenario["team_lead"], "the clerk": scenario["clerk"]}[party_name]
    require_that(party["public_jwk"]["x"] in request_text_that_the_registrar_receives and party["public_jwk"]["y"] in request_text_that_the_registrar_receives, f"the registrar receives the key of {party_name}")
  for link in scenario["chain"]:
    require_that(link["serial_hexadecimal"] in request_text_that_the_registrar_receives and link["signature_der_base64"] in request_text_that_the_registrar_receives, "the registrar receives the serial and the signature of every link")
  print("      the registrar receives every key, serial and signature of the chain (it sees the whole chain); the service saw none of them (check 5); a chain hidden even from the registrar is not built")
  # --- the capability list is only as private as it is large: the second list holds one entry
  second_lists = get_the_capability_lists_of_both_registrars(libraries, scenario, ACTION_OF_THE_SECOND_LIST)
  entries_of_the_second_clerk = _STATE["second_clerk_entries"]
  secrets_of_the_second_clerk = _STATE["second_clerk_secrets"]
  chain_of_the_second_clerk = _STATE["second_clerk_chain"]
  second_clerk = scenario["second_clerk"]
  # one chain can enrol more than one entry (the registrar checks the key of the last link, not whose entry it is) and revoking a link above removes all of them
  for index in (1, 2):
    request = python_library.make_an_enrolment_request(delegate_private_key_pem_text=second_clerk["private_key_pem_text"], chain=chain_of_the_second_clerk, requested_action=ACTION_OF_THE_SECOND_LIST,
                                                       list_entry_wire_text=entries_of_the_second_clerk[index])
    verdict = enrol_in_both_registrars(libraries, registrars, request, NOW + 10 + index)
    require_that(verdict.is_enrolled and verdict.list_version == index + 1, f"the same chain enrols a second and a third entry (version {index + 1})", f"{verdict}")
  second_lists = get_the_capability_lists_of_both_registrars(libraries, scenario, ACTION_OF_THE_SECOND_LIST)
  require_that(second_lists["python"] == second_lists["javascript"] and json.loads(second_lists["python"].published_list_text)["entries"] == entries_of_the_second_clerk,
               "one chain enrolled three entries and both registrars publish the identical list of three")
  print(f"      one chain enrolled three entries into the list of {ACTION_OF_THE_SECOND_LIST} (the registrar checks the key of the last link, not whose entry it is); revoking a link above removes all three together")
  record_of_three = second_lists["python"].signed_root_record
  # a presentation under the default minimum cannot be made for a list of three; with a minimum of three the service learns only that the sender is one of three
  for library in both:
    require_the_refusal(lambda: make_a_presentation(library, scenario, second_lists[library.language_name], secret_scalar=secrets_of_the_second_clerk[0], action=ACTION_OF_THE_SECOND_LIST, request_text="refund 5",
                                                    fresh_challenge=make_a_fresh_challenge_wire_text()), "list_too_small", f"{library.language_name}: no presentation is made under the default minimum for a list of three")
  # BOTH languages make the proof with the minimum of three (found by the mutation meta-test: with only Python making it, a JavaScript delegate that dropped the minimum it was given passed the gate)
  fresh_challenges_for_three = {}
  presentations_for_three = {}
  for presenting_library in both:
    began = time.time()
    fresh_challenges_for_three[presenting_library.language_name] = make_a_fresh_challenge_wire_text()
    presentations_for_three[presenting_library.language_name] = make_a_presentation(
      presenting_library, scenario, second_lists[presenting_library.language_name], secret_scalar=secrets_of_the_second_clerk[0], action=ACTION_OF_THE_SECOND_LIST, request_text="refund 5",
      fresh_challenge=fresh_challenges_for_three[presenting_library.language_name], minimum_list_size=3, now=NOW + 120)
    print(f"      with a minimum of 3 the second clerk made a real proof for the list of three in {presenting_library.language_name} ({time.time() - began:.1f} s)")
  roots_of_the_second_list = make_the_trusted_roots_of_both_languages(libraries, [record_of_three], [scenario["publisher_key_hexadecimal"]])
  for presenting_library in both:
    for library in both:
      small_service = ask_the_service(library, scenario, presentation=presentations_for_three[presenting_library.language_name], action=ACTION_OF_THE_SECOND_LIST, request_text="refund 5",
                                      fresh_challenge=fresh_challenges_for_three[presenting_library.language_name], roots=roots_of_the_second_list, minimum_list_size=3, now=NOW + 120)
      default_service = ask_the_service(library, scenario, presentation=presentations_for_three[presenting_library.language_name], action=ACTION_OF_THE_SECOND_LIST, request_text="refund 5",
                                        fresh_challenge=fresh_challenges_for_three[presenting_library.language_name], roots=roots_of_the_second_list, now=NOW + 120)
      require_that(small_service.is_accepted and not default_service.is_accepted and default_service.reason_code == "list_too_small",
                   f"{library.language_name}: a service with a minimum of three accepts the proof of the {presenting_library.language_name} delegate for a list of three (the sender is one of three), the default service refuses it",
                   f"{small_service} {default_service}")
  print("      a list of three is accepted only by a service whose minimum is three (the proof of either language, checked by either language), and then the service learns that the sender is one of three; "
        "the default minimum of 100 refuses it (list_too_small)")
  # --- a removal takes effect only when the service no longer trusts the older root
  roots_of_both_versions = _STATE["roots_of_both_lists"]
  made = _STATE["presentations_of_the_clerk"]["javascript"]
  for library in both:
    verdict = ask_the_service(library, scenario, presentation=made["presentation"], action=ACTION, request_text=made["request_text"], fresh_challenge=made["fresh_challenge"], roots=roots_of_both_versions)
    require_that(verdict.is_accepted, f"{library.language_name}: a service that still trusts the older root accepts the earlier presentation of the removed clerk (the removal has not reached it)", f"{verdict}")
  print("      a service that still trusts the older root accepts the removed clerk's earlier presentation: a removal takes effect when the service trusts the new signed root and no older one")
  # --- revoking the link above the three entries removes all three
  for library in both:
    require_that(library.revoke_a_link(registrars[library.language_name], chain_of_the_second_clerk[0]["serial_hexadecimal"], NOW + 300) == 3, f"{library.language_name}: revoking the one link removes the three entries together")
  second_after = get_the_capability_lists_of_both_registrars(libraries, scenario, ACTION_OF_THE_SECOND_LIST)
  require_that(second_after["python"] == second_after["javascript"] and second_after["python"].signed_root_record["entry_count"] == 0 and json.loads(second_after["python"].published_list_text)["entries"] == ["0x" + "00" * 32] * 3,
               "after the revocation the list of the second action holds three zeros and no live entry")
  print("      revoking the one link removed the three entries together (an empty list: three zeros, no live entry), in both languages with equal texts")
  # --- a sweep goes by the EARLIEST expiry of a delegate's chain: the clerk's fresh chain (check 6) holds a link that lives 30 days and one that lives 10 days, so a sweep one second after day 10 removes the
  # clerk although the first link still lives (a sweep by the LATEST expiry, or by the first link's, would leave the clerk on the list for 20 more days)
  lists_before_the_late_sweep = get_the_capability_lists_of_both_registrars(libraries, scenario, ACTION)
  entries_before_the_late_sweep = json.loads(lists_before_the_late_sweep["python"].published_list_text)["entries"]
  position_of_the_clerk_in_the_fresh_chain_enrolment = len(entries_before_the_late_sweep) - 1
  require_that(entries_before_the_late_sweep[position_of_the_clerk_in_the_fresh_chain_enrolment] == scenario["clerk_entry_wire_text"], "the clerk's entry of the fresh chain is the last position of the list")
  time_of_the_late_sweep = NOW + 10 * SECONDS_PER_DAY + 1
  for library in both:
    require_that(library.remove_the_delegates_whose_links_have_expired(registrars[library.language_name], time_of_the_late_sweep - 1) == 0, f"{library.language_name}: at the last second of the shorter link of the clerk's chain the sweep removes nobody")
  require_that(get_the_capability_lists_of_both_registrars(libraries, scenario, ACTION) == lists_before_the_late_sweep, "the sweep at the last second published nothing")
  for library in both:
    require_that(library.remove_the_delegates_whose_links_have_expired(registrars[library.language_name], time_of_the_late_sweep) == 1,
                 f"{library.language_name}: one second after the shorter link of its chain the sweep removes the clerk (the first link of that chain still lives)")
  lists_after_the_late_sweep = get_the_capability_lists_of_both_registrars(libraries, scenario, ACTION)
  require_that(lists_after_the_late_sweep["python"] == lists_after_the_late_sweep["javascript"], "after the late sweep both registrars publish the identical list")
  require_that(json.loads(lists_after_the_late_sweep["python"].published_list_text)["entries"] == entries_before_the_late_sweep[:position_of_the_clerk_in_the_fresh_chain_enrolment] + ["0x" + "00" * 32],
               "the late sweep zeroed exactly the clerk's position")
  require_that(lists_after_the_late_sweep["python"].signed_root_record["list_version"] == lists_before_the_late_sweep["python"].signed_root_record["list_version"] + 1
               and lists_after_the_late_sweep["python"].signed_root_record["entry_count"] == lists_before_the_late_sweep["python"].signed_root_record["entry_count"] - 1,
               "the late sweep published the next version with one live entry fewer")
  print("      a sweep goes by the EARLIEST expiry of the chain: one second after the shorter link of the clerk's chain ended it removed the clerk although the first link of the chain still lived")
  # --- the same sweep when the SHORTEST link is the FIRST link of the chain: the team lead is enrolled once more (a new entry) under a chain whose first link lives 2 days and whose last link lives 30 days.
  # A sweep by the LAST link of a chain, or by its latest expiry, would keep the team lead on the list for 28 more days (the clerk's chain above had the shortest link LAST)
  secret_of_the_team_lead = phase7_helpers.derive_the_test_secrets_of_a_group_of_people("phase7-r15-team-lead-with-a-short-first-link", 1)[0]
  entry_of_the_team_lead = make_the_wire_text_of_the_list_entry_of_a_secret(secret_of_the_team_lead)
  expiry_of_the_short_first_link = time_of_the_late_sweep + 2 * SECONDS_PER_DAY
  short_first_link = make_a_link_between_parties(python_library, scenario["authority"], scenario["regional_manager"], [ACTION], expiry_of_the_short_first_link, True, "7a" * 16)
  long_last_link = make_a_link_between_parties(javascript_library, scenario["regional_manager"], scenario["team_lead"], [ACTION], time_of_the_late_sweep + 30 * SECONDS_PER_DAY, False, "7b" * 16)
  require_that(short_first_link["not_after_unix_seconds"] < long_last_link["not_after_unix_seconds"], "the first link of the team lead's chain ends before its last link")
  request_of_the_team_lead = javascript_library.make_an_enrolment_request(delegate_private_key_pem_text=scenario["team_lead"]["private_key_pem_text"], chain=[short_first_link, long_last_link],
                                                                          requested_action=ACTION, list_entry_wire_text=entry_of_the_team_lead)
  verdict_of_the_team_lead = enrol_in_both_registrars(libraries, registrars, request_of_the_team_lead, time_of_the_late_sweep + 100)
  require_that(verdict_of_the_team_lead.is_enrolled and verdict_of_the_team_lead.list_version == lists_after_the_late_sweep["python"].signed_root_record["list_version"] + 1,
               "the team lead is enrolled once more, under a chain whose first link is the shorter one", f"{verdict_of_the_team_lead}")
  lists_before_the_second_late_sweep = get_the_capability_lists_of_both_registrars(libraries, scenario, ACTION)
  entries_before_the_second_late_sweep = json.loads(lists_before_the_second_late_sweep["python"].published_list_text)["entries"]
  require_that(entries_before_the_second_late_sweep[-1] == entry_of_the_team_lead, "the entry of the team lead is the last position of the list")
  for library in both:
    require_that(library.remove_the_delegates_whose_links_have_expired(registrars[library.language_name], expiry_of_the_short_first_link) == 0,
                 f"{library.language_name}: at the last second of the first link of the team lead's chain the sweep removes nobody")
  require_that(get_the_capability_lists_of_both_registrars(libraries, scenario, ACTION) == lists_before_the_second_late_sweep, "the sweep at the last second of the first link published nothing")
  for library in both:
    require_that(library.remove_the_delegates_whose_links_have_expired(registrars[library.language_name], expiry_of_the_short_first_link + 1) == 1,
                 f"{library.language_name}: one second after the first link of the team lead's chain the sweep removes the team lead (the last link of that chain still lives for 28 more days)")
  lists_after_the_second_late_sweep = get_the_capability_lists_of_both_registrars(libraries, scenario, ACTION)
  require_that(lists_after_the_second_late_sweep["python"] == lists_after_the_second_late_sweep["javascript"], "after the second late sweep both registrars publish the identical list")
  require_that(json.loads(lists_after_the_second_late_sweep["python"].published_list_text)["entries"] == entries_before_the_second_late_sweep[:-1] + ["0x" + "00" * 32],
               "the second late sweep zeroed exactly the position of the team lead")
  require_that(lists_after_the_second_late_sweep["python"].signed_root_record["list_version"] == lists_before_the_second_late_sweep["python"].signed_root_record["list_version"] + 1
               and lists_after_the_second_late_sweep["python"].signed_root_record["entry_count"] == lists_before_the_second_late_sweep["python"].signed_root_record["entry_count"] - 1,
               "the second late sweep published the next version with one live entry fewer")
  print("      the same sweep when the first link is the shortest: the team lead's chain (first link 2 days, last link 30 days) was swept one second after the first link ended, not 28 days later")
  evidence["what_it_does_not_do"] = {"entries_enrolled_by_one_chain": 3, "proofs": 1}


# ------------------------------------------------------------------------------------------------------------------------------------------ check 8

def make_a_private_key_pem_text_of_another_kind(kind: str) -> str:
  if kind == "p384":
    private_key: Any = ec.generate_private_key(ec.SECP384R1())
  else:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
  return private_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode("ascii")


def run_check_8_the_limits_nothing_private_and_the_negative_controls(libraries: Dict[str, Any], evidence: Dict[str, Any]) -> None:
  print_check_banner(8, "the limits are the same in both languages, nothing private is in any text, and the negative controls show that the scans, the oracle and the comparisons are not vacuous")
  python_library, javascript_library = libraries["python"], libraries["javascript"]
  both = (python_library, javascript_library)
  scenario = _STATE["scenario"]
  authority, team_lead, clerk = scenario["authority"], scenario["team_lead"], scenario["clerk"]
  limits = 0
  # --- the links that the libraries make: the values at the edges are accepted, the others refused with link_malformed
  accepted_edges = [("an action of one character", dict(permitted_actions=["a"])), ("an action of 40 characters", dict(permitted_actions=["a" * 40])), ("32 actions", dict(permitted_actions=[f"a{index:02d}" for index in range(32)])),
                    ("the expiry 0", dict(not_after_unix_seconds=0)), ("the largest expiry", dict(not_after_unix_seconds=LARGEST_NUMBER_THAT_BOTH_LANGUAGES_KEEP_EXACTLY)), ("an action of digits and hyphens", dict(permitted_actions=["0-9"]))]
  refused_edges = [("33 actions", dict(permitted_actions=[f"a{index:02d}" for index in range(33)])), ("no action", dict(permitted_actions=[])), ("an action of 41 characters", dict(permitted_actions=["a" * 41])),
                   ("an empty action", dict(permitted_actions=[""])), ("an action with a capital letter", dict(permitted_actions=["Approve"])), ("an action with an underscore", dict(permitted_actions=["a_b"])),
                   ("an action with a non-ASCII letter", dict(permitted_actions=["caf\u00e9"])), ("an action with a newline at the end", dict(permitted_actions=["abc\n"])), ("an action that is no text", dict(permitted_actions=[7])),
                   ("a negative expiry", dict(not_after_unix_seconds=-1)), ("an expiry of 2^53", dict(not_after_unix_seconds=2 ** 53)), ("an expiry that is a boolean", dict(not_after_unix_seconds=True)),
                   ("a flag that is a number", dict(may_be_passed_on=1)), ("a flag that is a text", dict(may_be_passed_on="false")),
                   ("a serial in capital letters", dict(serial_hexadecimal="AB" * 16)), ("a serial of 31 digits", dict(serial_hexadecimal="a" * 31)), ("a serial of 33 digits", dict(serial_hexadecimal="a" * 33)),
                   ("a serial with a newline in place of the last digit", dict(serial_hexadecimal="a" * 31 + "\n")), ("a serial with a space", dict(serial_hexadecimal="a" * 31 + " ")),
                   ("a serial of 32 digits and a newline at the end", dict(serial_hexadecimal="a" * 32 + "\n"))]
  base_arguments = dict(permitted_actions=[ACTION], not_after_unix_seconds=NOW, may_be_passed_on=False, serial_hexadecimal=None)
  for library in both:
    for description, overrides in accepted_edges:
      link = library.create_a_link(delegator_private_key_pem_text=authority["private_key_pem_text"], delegate_public_jwk=clerk["public_jwk"], **{**base_arguments, **overrides})
      require_that(delegation_helpers.oracle_link_is_well_formed(link) and delegation_helpers.oracle_signature_of_a_link_verifies(link), f"{library.language_name}: {description} gives a good link")
      limits += 1
    for description, overrides in refused_edges:
      require_the_refusal(lambda: library.create_a_link(delegator_private_key_pem_text=authority["private_key_pem_text"], delegate_public_jwk=clerk["public_jwk"], **{**base_arguments, **overrides}), "link_malformed",
                          f"{library.language_name}: {description}")
      limits += 1
    require_the_refusal(lambda: library.create_a_link(delegator_private_key_pem_text=authority["private_key_pem_text"], delegate_public_jwk={**clerk["public_jwk"], "x": make_a_non_canonical_base64url_coordinate(clerk["public_jwk"]["x"])},
                                                      **base_arguments), "link_malformed", f"{library.language_name}: a delegate key with a non-canonical coordinate")
    require_the_refusal(lambda: library.create_a_link(delegator_private_key_pem_text=authority["private_key_pem_text"], delegate_public_jwk={**clerk["public_jwk"], "crv": "P-384"}, **base_arguments), "link_malformed",
                        f"{library.language_name}: a delegate key on another curve")
    limits += 2
  # --- private keys that are not an unencrypted P-256 key
  pem_of_a_p384_key, pem_of_an_rsa_key = make_a_private_key_pem_text_of_another_kind("p384"), make_a_private_key_pem_text_of_another_kind("rsa")
  for library in both:
    for description, pem_text in (("a text that is no key", "not a key"), ("an empty text", ""), ("an ECDSA P-384 key", pem_of_a_p384_key), ("an RSA key", pem_of_an_rsa_key), ("the public part of a key", "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n")):
      require_the_refusal(lambda: library.create_a_link(delegator_private_key_pem_text=pem_text, delegate_public_jwk=clerk["public_jwk"], **base_arguments), "key_malformed", f"{library.language_name}: a delegator key that is {description}")
      require_the_refusal(lambda: library.make_an_enrolment_request(delegate_private_key_pem_text=pem_text, chain=scenario["chain"], requested_action=ACTION, list_entry_wire_text=scenario["clerk_entry_wire_text"]), "key_malformed",
                          f"{library.language_name}: a delegate key that is {description}")
      limits += 2
    require_the_refusal(lambda: library.make_an_enrolment_request(delegate_private_key_pem_text=clerk["private_key_pem_text"], chain=[], requested_action=ACTION, list_entry_wire_text=scenario["clerk_entry_wire_text"]), "chain_empty",
                        f"{library.language_name}: an enrolment request without a chain")
    for description, arguments in (("an entry that is not a wire text", ("12", ACTION, "0a" * 16)), ("an action in capital letters", (scenario["clerk_entry_wire_text"], "Approve", "0a" * 16)),
                                   ("a serial with a newline at the end", (scenario["clerk_entry_wire_text"], ACTION, "0" * 31 + "\n")), ("the field modulus as an entry", (FIELD_MODULUS_WIRE_TEXT, ACTION, "0a" * 16)),
                                   ("an entry in capital letters", ("0x" + scenario["clerk_entry_wire_text"][2:].upper(), ACTION, "0a" * 16))):
      require_the_refusal(lambda: library.compute_the_enrolment_message_octets(*arguments), "enrolment_malformed", f"{library.language_name}: an enrolment message with {description}")
      limits += 1
    require_that(library.compute_the_enrolment_message_octets(LARGEST_ENTRY_BELOW_THE_FIELD_MODULUS_WIRE_TEXT, ACTION, "0a" * 16) == delegation_helpers.oracle_enrolment_message_octets(
      LARGEST_ENTRY_BELOW_THE_FIELD_MODULUS_WIRE_TEXT, ACTION, "0a" * 16), f"{library.language_name}: the largest entry below the field modulus is accepted")
    limits += 1
  # --- the registrar's constructor and the depth limit
  for library in both:
    for depth in (1, 2, 16):
      library.new_registrar(authority_public_jwk=authority["public_jwk"], maximum_chain_depth=depth)
      limits += 1
    for description, depth in (("a depth of 0", 0), ("a depth of 17", 17), ("a depth that is a boolean", True), ("a depth that is a text", "4"), ("a depth of 2^53", 2 ** 53), ("a negative depth", -1)):
      require_the_refusal(lambda: library.new_registrar(authority_public_jwk=authority["public_jwk"], maximum_chain_depth=depth), "depth_malformed", f"{library.language_name}: {description}")
      limits += 1
    for description, jwk in (("a key that is no object", "key"), ("a key without y", {k: v for k, v in authority["public_jwk"].items() if k != "y"}), ("a key with an extra member", {**authority["public_jwk"], "d": "AAAA"}),
                             ("a key on P-384", {**authority["public_jwk"], "crv": "P-384"}), ("a key with a coordinate that is not canonical", {**authority["public_jwk"], "y": make_a_non_canonical_base64url_coordinate(authority["public_jwk"]["y"])}),
                             ("a key that is not on the curve", {**authority["public_jwk"], "x": team_lead["public_jwk"]["x"]})):
      require_the_refusal(lambda: library.new_registrar(authority_public_jwk=jwk), "authority_key_malformed", f"{library.language_name}: an authority with {description}")
      limits += 1
  # --- the requests that the service covers: the longest is 4096 octets (octets, not characters)
  requests_at_the_edge = [("4096 octets of ASCII", "a" * 4096, True), ("4097 octets of ASCII", "a" * 4097, False), ("1365 euro signs and one letter (4096 octets)", "\u20ac" * 1365 + "a", True), ("1365 euro signs and two letters (4097 octets)", "\u20ac" * 1365 + "ab", False),
                          ("1366 euro signs (4098 octets in 1366 characters)", "\u20ac" * 1366, False), ("one character", "a", True), ("an unpaired low surrogate", "x\udc00", False), ("an empty text", "", False)]
  for library in both:
    for description, text, is_accepted in requests_at_the_edge:
      if is_accepted:
        require_that(library.compute_the_digest_octets_of_a_delegated_request(ACTION, text) == delegation_helpers.oracle_digest_octets_of_a_delegated_request(ACTION, text), f"{library.language_name}: a request of {description} is covered")
      else:
        require_the_refusal(lambda: library.compute_the_digest_octets_of_a_delegated_request(ACTION, text), "request_malformed", f"{library.language_name}: a request of {description}")
      limits += 1
  # --- the clock of the registrar when no time is given: the real clock of the machine
  for library in both:
    registrar = library.new_registrar(authority_public_jwk=authority["public_jwk"], list_publisher_signing_seed_hexadecimal=SEED_OF_THE_REGISTRAR)
    link_that_never_expires = make_a_link_between_parties(library, authority, clerk, [ACTION], LARGEST_NUMBER_THAT_BOTH_LANGUAGES_KEEP_EXACTLY, False)
    link_that_expired_long_ago = make_a_link_between_parties(library, authority, clerk, [ACTION], 0, False)
    require_that(library.check_a_chain(registrar, [link_that_never_expires], ACTION) is None and library.check_a_chain(registrar, [link_that_expired_long_ago], ACTION) == "link_expired",
                 f"{library.language_name}: without a given time the registrar uses the clock of the machine")
    require_that(library.remove_the_delegates_whose_links_have_expired(registrar) == 0, f"{library.language_name}: the sweep without a given time uses the clock and finds nobody on an empty registrar")
    limits += 2
  print(f"      {limits} limit cases are the same in both languages: actions, links, serials, keys, signatures' form, expiries, flags, depths, authority keys, private keys, request octets and the clock")
  # --- nothing private in any text of the run
  texts = list(_STATE["texts_to_scan"]) + list(_STATE["texts_the_service_sees"])
  for key in ("enrolment_request_of_the_clerk",):
    texts.append(json.dumps(scenario[key], sort_keys=True))
  texts.append(json.dumps(scenario["chain"], sort_keys=True))
  texts.append(delegation_helpers_text_of_registrars(libraries, scenario))
  secrets_to_look_for = dict(_STATE["secret_scalars_to_scan_for"])
  private_strings = dict(_STATE["private_strings_to_scan_for"])
  require_that(len(secrets_to_look_for) >= 5 and len(private_strings) >= 20 and len(texts) >= 40, "the scan has things to look for and texts to look in (it is not vacuous)", f"{len(secrets_to_look_for)} secrets, {len(private_strings)} private strings, {len(texts)} texts")
  findings = find_what_must_not_appear_in_texts(texts, secrets_to_look_for, private_strings)
  require_that(not findings, "no text of the run (presentations, requests, links, lists, registrar descriptions, every refusal message) holds a private key or a secret", f"{findings[:5]}")
  print(f"      {len(texts)} texts hold none of {len(secrets_to_look_for)} secrets and {len(private_strings)} private-key strings")
  # --- the negative controls
  planted_private_key = {"a planted private key": private_strings[next(iter(private_strings))]}
  require_that(find_what_must_not_appear_in_texts(["nothing here", "x" + planted_private_key["a planted private key"] + "y"], {}, planted_private_key) == ["text 1 contains a planted private key"],
               "the scanner finds a planted private key (and only there)")
  planted_secret = {"a planted secret": scenario["clerk_secret"]}
  for form in (str(scenario["clerk_secret"]), format(scenario["clerk_secret"], "064x"), "0x" + format(scenario["clerk_secret"], "x").upper()):
    require_that(find_what_must_not_appear_in_texts(["clean", f"a text with {form} inside"], planted_secret, {}) == ["text 1 contains a planted secret"], f"the scanner finds a planted secret in the form {form[:10]}")
  require_that(find_what_must_not_appear_in_texts(["clean"], planted_secret, planted_private_key) == [], "the scanner finds nothing in a clean text")
  require_the_negative_control_of_the_refusal_helper()
  stranger = make_a_party(python_library, "a stranger of check 8")
  chain = scenario["chain"]
  require_that(delegation_helpers.oracle_first_failed_check_of_a_chain(chain, ACTION, authority["public_jwk"], 4, NOW, []) is None
               and delegation_helpers.oracle_first_failed_check_of_a_chain(chain, ACTION, stranger["public_jwk"], 4, NOW, []) == "chain_of_another_authority"
               and delegation_helpers.oracle_first_failed_check_of_a_chain(chain, ACTION, authority["public_jwk"], 2, NOW, []) == "chain_too_deep"
               and delegation_helpers.oracle_first_failed_check_of_a_chain(chain, ACTION, authority["public_jwk"], 4, NOW, [chain[0]["serial_hexadecimal"]]) == "link_revoked"
               and delegation_helpers.oracle_first_failed_check_of_a_chain(chain, ACTION, authority["public_jwk"], 4, NOW + 365 * SECONDS_PER_DAY, []) == "link_expired"
               and delegation_helpers.oracle_first_failed_check_of_a_chain(chain, ACTION_THAT_NO_LINK_PERMITS, authority["public_jwk"], 4, NOW, []) == "action_not_permitted"
               and delegation_helpers.oracle_first_failed_check_of_a_chain(chain[::-1], ACTION, authority["public_jwk"], 4, NOW, []) == "chain_of_another_authority",
               "the oracle gives each reason code when the chain, the authority, the limit, the time, the revocations or the action are changed (it is not constant)")
  broken_comparison_was_caught = False
  try:
    check_a_chain_in_both_languages_against_the_oracle(libraries, scenario["registrars"], "a negative control with a wrong typed reason", chain, ACTION, NOW, authority["public_jwk"], 4, [], "link_expired")
  except AssertionError:
    broken_comparison_was_caught = True
  require_that(broken_comparison_was_caught, "the comparison fails when the typed reason code is wrong (it does not just repeat the oracle)")
  damaged_to_equal_the_other = copy.deepcopy(chain)
  damaged_to_equal_the_other[1]["permitted_actions"] = [ACTION_THAT_NO_LINK_PERMITS]
  require_that(delegation_helpers.oracle_first_failed_check_of_a_chain(damaged_to_equal_the_other, ACTION, authority["public_jwk"], 4, NOW, []) == "link_signature_invalid",
               "the oracle refuses a link whose actions were changed after signing")
  print("      the scanners find a planted private key and a planted secret in every written form, the refusal helper and the comparison fail when they must, and the oracle gives every reason code when its inputs change")
  evidence["limits_and_nothing_private"] = {"limit_cases": limits, "texts_scanned": len(texts), "secrets_looked_for": len(secrets_to_look_for), "private_strings_looked_for": len(private_strings)}


def delegation_helpers_text_of_registrars(libraries: Dict[str, Any], scenario: Dict[str, Any]) -> str:
  """What each registrar says about itself (the Python repr and the JavaScript JSON): counts and names of actions, never a key."""
  return " | ".join(library.get_the_text_that_describes_the_registrar(scenario["registrars"][library.language_name]) for library in (libraries["python"], libraries["javascript"]))


def require_the_negative_control_of_the_refusal_helper() -> None:
  """require_the_refusal must fail when the call returns, and when the reason code is another one."""
  failures = 0
  for action, reason in ((lambda: None, "x"), (lambda: (_ for _ in ()).throw(delegation_helpers.DelegationLibraryRefusal("another_reason", "DelegationRefused")), "x")):
    try:
      require_the_refusal(action, reason, "a negative control")
    except AssertionError:
      failures += 1
  require_that(failures == 2, "the refusal helper fails both when the call returns and when the reason code is another one")


CHECKS: List[Tuple[str, Callable[[Dict[str, Any], Dict[str, Any]], None]]] = [
  ("the oracles and the imports", lambda libraries, evidence: run_check_1_the_oracles_and_the_imports(libraries, evidence)),
  ("the honest flow with real proofs", lambda libraries, evidence: run_check_2_the_honest_flow_with_real_proofs(libraries, evidence)),
  ("the refusals of a chain", lambda libraries, evidence: run_check_3_the_refusals_of_a_chain(libraries, evidence)),
  ("the enrolment request", lambda libraries, evidence: run_check_4_the_enrolment_request(libraries, evidence)),
  ("the service's side", lambda libraries, evidence: run_check_5_the_service_side(libraries, evidence)),
  ("revocation, expiry and the versions", lambda libraries, evidence: run_check_6_revocation_expiry_and_the_versions(libraries, evidence)),
  ("what it does not do", lambda libraries, evidence: run_check_7_what_it_does_not_do(libraries, evidence)),
  ("the limits, nothing private and the negative controls", lambda libraries, evidence: run_check_8_the_limits_nothing_private_and_the_negative_controls(libraries, evidence)),
]


def main() -> None:
  require_that(len(CHECKS) == NUMBER_OF_CHECKS, "the list of checks has the number of checks that the banners say")
  evidence: Dict[str, Any] = {"gate": "C7.7 R15 private delegation", "number_of_checks": NUMBER_OF_CHECKS, "check_seconds": {}}
  began = time.time()
  try:
    libraries = get_the_libraries()
    for _index, (name, check) in enumerate(CHECKS, start=1):
      check_began = time.time()
      check(libraries, evidence)
      evidence["check_seconds"][name] = round(time.time() - check_began, 1)
  finally:
    close_the_node_session()
  evidence["total_seconds"] = round(time.time() - began, 1)
  toolchain.write_evidence_json("phase_c7_7_r15_private_delegation", evidence)
  print(f"=== ALL PHASE 7 GATE C7.7 CHECKS PASS === ({evidence['total_seconds']:.0f} s)")


if __name__ == "__main__":
  main()
