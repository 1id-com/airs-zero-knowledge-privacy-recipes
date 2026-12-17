"""Phase 4 gate C4.3 THE MARK PUBLISHER (contract RC-22, decision F42): authenticated intake, an issuer's own scope only, one active mark per ticket (with the identical repeat, withdrawal,
replay and correction), separate bad and good lists, a signed marks root for every version and a hash-chained public log, expiry left out of each new root, capacity and quota, marks only (no
agent identifier anywhere), the audit that finds every planted defect, and the HTTP interface with the library's own client.
RUN PRECONDITIONS: project virtualenv python (.venv312/bin/python). Localhost files and sockets only; no network, no proofs.

What is under test is the REAL component: the Mark Publisher (SQLite file in a temporary directory), its audit functions, its WSGI application on a real socket (wsgiref, 127.0.0.1) and the
library's own HTTP client. The issuers are real: each signs its marks with its own throw-away P-256 key and the publisher holds only their public keys. The expectations are written HERE, by
hand, from contract RC-22 and the decisions F42 and F17: the refusal code of each rule, the order in which an offer is judged, the digest of a mark (SHA-256 of the signed text, written out
below line by line), the status code of each refusal, and the words in which the audit names each defect.

Checks -- GATED vs REPORTED:
   1. every field of a mark is authenticated at intake: GATED -- an honest mark is taken; a copy with ONE signed member changed (ticket, scope, challenge, weight, reason, expires) and the old
      signature, a signature of the same issuer over another mark, a signature that another issuer's key made over the same text, and a signature that is no signature at all are refused
      (`signature_invalid`); 43 malformed offers (not an object, an agent member added, each of the eight members missing, non-canonical numbers, a ticket or challenge of 0, a scope that is not
      canonical, a reason outside the catalogue, bad dates, signatures of an implausible length or in non-canonical base64) are refused (`mark_malformed`); a weight of 0 is `weight_not_allowed`;
      an issuer that the publisher has no key for is `issuer_unknown` even when its signature is valid; an unknown list is `list_unknown`; after every refusal the list, its version, its count and
      its log are exactly as before, and the honest mark is still taken (the refusals left nothing behind).
   2. an issuer's own scope only (RC-22 test): GATED -- shop-a signs a mark for a visit to shop-c and shop-c signs one for a visit to shop-a: both are refused (`scope_is_not_the_issuers_own`)
      although the signatures are valid; each issuer's mark for its own scope, in any period, is taken.
   3. one active mark per ticket (RC-22 test), the identical repeat, withdrawal, replay and correction: GATED -- the digest of an accepted mark equals the SHA-256 that the gate writes out by hand;
      the identical mark again changes nothing (same version, same log, `mark_was_new` false); a different mark for the same ticket is refused (`mark_ticket_already_has_an_active_mark`) and
      one for another ticket of the same holder is taken; the issuer's signed withdrawal takes its mark out of the next version; the same withdrawal again changes nothing; the withdrawn mark
      offered again is refused (`mark_was_withdrawn`); a corrected mark for that ticket is then taken; withdrawals that are malformed, dated in the future, signed by another issuer's key, naming
      another issuer or an unknown digest, or aimed at an unknown list are refused with their own codes.
   4. separate bad and good lists: GATED -- all five bad reasons are refused on a good list and both good reasons on a bad list (`reason_not_for_this_list`), a reason outside the catalogue is
      malformed; the two lists have their own versions, roots and logs; one ticket can be on both; a list's own maximum weight (10) and its own longest lifetime (30 days) are enforced.
   5. the signed marks root and the public log: GATED -- a new list has version 1 and an empty signed root; every accepted mark and every withdrawal makes exactly the next version, a signed root
      (Ed25519, the publisher's key) whose count, tree depth, issue time and root equal what the gate computes from the published marks (and the root equals the one the JavaScript library
      computes), and a log entry; every older version of the list can still be fetched and matches its record; a re-issue keeps the version, the root and the count and moves the time; the
      log verifies as an unbroken chain; a signed list root is not accepted as a marks root and the reverse (the formats are separate); versions that do not exist are not served.
   6. expiry, capacity and quota: GATED -- a mark counts until 00:00:00 UTC of its `expires` date: still in the root one second before, out of the next root at that second; the sweep at intake
      leaves an expired mark out of the version that the next mark makes; an expired mark offered is `mark_already_expired`; an expiry beyond the list's longest lifetime is
      `expiry_too_far_in_the_future` (400 days by default, to the day); a list of 16 places takes 16 marks and refuses the 17th (`marks_list_is_full`), takes it after a withdrawal or after a
      mark has expired; a per-issuer quota (2) is enforced for that issuer only (`issuer_quota_reached`).
   7. the published list holds marks only (RC-22 test): GATED -- the file has exactly its four members and each mark exactly its eight; none of the secrets of the agents (decimal, hexadecimal and
      wire spellings), none of the list entries of the agents, no `urn:aid:` and not the word agent is anywhere in the database file, the published files of every version, the log or any
      answer of the HTTP interface; the scanner finds a planted entry (negative control); the tables of the database have no column that could hold an agent.
   8. the audit finds every planted defect (RC-22 test: "the audit of a published list finds every planted defect"): GATED -- a clean list gives no problem; 18 defective lists (each
      signed by the test publisher's own key, so that only the planted defect is wrong) each give a problem in the words of the audit; 3 lists that only look odd (weight 255, weight 1, an
      expiry tomorrow) give none; 13 damaged logs and 4 logs made with the publisher's key but against the rules are each refused, an undamaged log is accepted. (Not constructible, REPORTED:
      a mark whose issuer origin hashes to the padding number 0.)
   9. the HTTP interface: GATED -- the library's client posts, withdraws and reads; the status code of each refusal is the documented one; GET answers are public (`Access-Control-Allow-Origin: *`)
      and POST answers are not; malformed requests (method, path, content type, missing and malformed length, too large, not JSON, wrong members, query strings) get their own answers; a client
      that trusts another publisher's key refuses every signed record; 8 simultaneous posts of the same mark make one new mark and seven repeats, and 8 simultaneous different marks for one
      ticket make one mark and seven refusals; every answer is JSON or the published file and none mentions an agent.
  10. the relying party's cache of signed marks roots (the library's `TrustedMarksRootsCache`): GATED -- the first call asks the publisher once for each list and serves the newest record of each
      version issued within the window; inside the minimum time between refreshes it does not ask again (a new version is not yet seen) and after it, it does; when the publisher cannot be
      reached the older roots keep being served, the failure is recorded and the publisher is not asked again before the minimum time has passed; a root that has aged out of the window is
      no longer served (the verifier would refuse it anyway) and a re-issued root of the same version replaces the older record; a client that trusts another publisher's key serves nothing,
      and a cache that has never fetched anything while the publisher is down raises instead of serving an empty set.

Artifact: evidence/phase_c4_3_mark_publisher.json
Approximate runtime: about 1 minute (no proofs; a few hundred ECDSA signatures and checks, a few hundred HTTP requests).
"""
import base64
import concurrent.futures
import copy
import hashlib
import http.client
import json
import sys
import time
import urllib.parse
from pathlib import Path
from typing import Any, Dict, List, NamedTuple, Optional, Sequence, Tuple

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "python"))
sys.path.insert(0, str(PROJECT_ROOT / "tools"))
import dev_toolchain as toolchain  # noqa: E402
import phase4_gate_helpers as helpers  # noqa: E402
from airs_zero_knowledge_privacy_recipes.clients.list_publisher_http_client import UrllibHttpTransport  # noqa: E402
from airs_zero_knowledge_privacy_recipes.clients.mark_publisher_http_client import (MarkPublisherAnswerNotTrusted, MarkPublisherRefusedRequest,  # noqa: E402
                                                                                    TrustedMarksRootsCache)
from airs_zero_knowledge_privacy_recipes.core.bn254_field_and_baby_jubjub_constants import BN254_SCALAR_FIELD_PRIME  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.mark_signatures_and_issuer_key_directories import (sign_reputation_mark_of_one_visit_as_a_json_object,  # noqa: E402
                                                                                                 sign_withdrawal_of_one_mark_as_a_json_object)
from airs_zero_knowledge_privacy_recipes.core.protocol_conventions_and_encodings import (build_scope_string_from_origin_and_period_text,  # noqa: E402
                                                                                         decode_field_element_from_wire_text, encode_field_element_as_wire_text)
from airs_zero_knowledge_privacy_recipes.core.public_log_chain import EMPTY_LOG_HASH_HEXADECIMAL, PublicLogChainBroken, compute_public_log_entry_hash_hexadecimal  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.reputation_marks_and_published_marks_lists import (PublishedMarksList, compute_root_of_the_marks_tree_of_marks,  # noqa: E402
                                                                                                 parse_one_reputation_mark_from_a_json_value_strictly, parse_published_marks_list_text,
                                                                                                 render_published_marks_list_text)
from airs_zero_knowledge_privacy_recipes.core.signed_marks_root_records import (SignedMarksRootRecordError, create_signed_marks_root_record,  # noqa: E402
                                                                                trust_signed_marks_root, verify_signed_marks_root_record_against_trusted_publisher_keys)
from airs_zero_knowledge_privacy_recipes.core.signed_root_records import SignedRootRecordError, trust_signed_list_root  # noqa: E402
from airs_zero_knowledge_privacy_recipes.publisher.mark_publisher_core import MarkRefused, MarksListDefinition, WithdrawalRefused  # noqa: E402
from airs_zero_knowledge_privacy_recipes.publisher.marks_list_audit import (audit_published_marks_list,  # noqa: E402
                                                                            verify_marks_log_entries_form_an_unbroken_chain_or_raise)

NUMBER_OF_CHECKS = 10
WORLD_SEED_TEXT = "c4_3_world"
SHOP_A, SHOP_C, SHOP_Z, UNKNOWN_ISSUER = helpers.ISSUER_ORIGIN_SHOP_A, helpers.ISSUER_ORIGIN_SHOP_C, helpers.ISSUER_ORIGIN_SHOP_Z, helpers.ISSUER_ORIGIN_UNKNOWN_TO_THE_PUBLISHER
SECONDS_PER_DAY = 86400
BAD_REASONS_AS_THE_DRAFT_LISTS_THEM = ("payment-fraud", "abuse-of-service", "spam", "violated-terms", "chargeback")
GOOD_REASONS_AS_THE_DRAFT_LISTS_THEM = ("completed-transaction", "good-standing")
NAMES_OF_THE_EIGHT_MEMBERS_OF_A_MARK = ("ticket", "scope", "challenge", "weight", "reason", "issuer", "expires", "signature")
NAMES_OF_THE_FOUR_MEMBERS_OF_A_PUBLISHED_MARKS_LIST = ("format", "list_name", "list_version", "marks")
# the status code of each refusal, written from the interface description (400 malformed or not acceptable, 401 the signature does not verify, 403 the issuer is not accepted,
# 404 unknown list or mark, 409 conflicts with what the list holds)
HTTP_STATUS_CODE_OF_EACH_MARK_REFUSAL = {
  "list_unknown": 404, "mark_malformed": 400, "reason_not_for_this_list": 400, "scope_is_not_the_issuers_own": 403, "weight_not_allowed": 400, "mark_already_expired": 400,
  "expiry_too_far_in_the_future": 400, "issuer_unknown": 403, "signature_invalid": 401, "mark_was_withdrawn": 409, "mark_ticket_already_has_an_active_mark": 409,
  "issuer_quota_reached": 403, "marks_list_is_full": 409}
HTTP_STATUS_CODE_OF_EACH_WITHDRAWAL_REFUSAL = {"list_unknown": 404, "withdrawal_malformed": 400, "withdrawal_time_invalid": 400, "mark_unknown": 404, "issuer_unknown": 403, "signature_invalid": 401}


def print_check_banner(check_index, check_count, description):
  print(f"[{check_index}/{check_count}] {description} ...")


def require_that(condition, description_of_what_must_hold, details=""):
  if not condition:
    raise AssertionError(f"{description_of_what_must_hold} {details}".strip())


def date_text_of_unix_seconds(unix_seconds: int) -> str:
  return time.strftime("%Y-%m-%d", time.gmtime(unix_seconds))


def unix_seconds_of_midnight_utc_of_date_text(date_text: str) -> int:
  return int(time.mktime(time.strptime(date_text, "%Y-%m-%d"))) - time.timezone  # time.mktime reads local time; time.timezone is its offset from UTC


def make_the_digest_of_a_mark_by_hand(mark_as_json: Dict[str, Any]) -> str:
  """SHA-256 of the signed text, written out by hand: the format line, then `name=value` for the seven signed members in the fixed order, each line ended by a line feed."""
  lines = ["airs-zkpr-mark-v1"] + [f"{name}={mark_as_json[name]}" for name in ("ticket", "scope", "challenge", "weight", "reason", "issuer", "expires")]
  return hashlib.sha256(("\n".join(lines) + "\n").encode("utf-8")).hexdigest()


def make_a_fresh_marks_list(world: helpers.ReputationWorld, short_name: str, list_kind: str, marks_tree_depth: int = 4, **definition_options: Any) -> str:
  list_name = f"https://registrar.example/marks/{short_name}"
  was_created = world.mark_publisher.create_marks_list_if_absent(MarksListDefinition(list_name, marks_tree_depth, list_kind, **definition_options))
  require_that(was_created, f"the list {short_name} existed already")
  return list_name


def the_state_of_a_list(world: helpers.ReputationWorld, list_name: str) -> Tuple[Any, ...]:
  """What a refusal must leave exactly as it was: version, count, the published file of the current version and the number of log entries."""
  summary = next(item for item in world.mark_publisher.list_summaries() if item.list_name == list_name)
  return (summary.list_version, summary.mark_count, world.mark_publisher.get_published_marks_list_text(list_name), len(world.mark_publisher.get_public_log_entries(list_name, 0, 100000)))


def require_that_intake_refuses(world: helpers.ReputationWorld, list_name: str, mark_offered: Any, expected_reason_code: str, description: str) -> None:
  state_before = the_state_of_a_list(world, list_name)
  try:
    world.mark_publisher.accept_mark(list_name, mark_offered)
  except MarkRefused as problem:
    require_that(problem.reason_code == expected_reason_code, f"the publisher refused {description!r} for another reason than {expected_reason_code!r}", f"{problem.reason_code}: {problem.message}")
  else:
    raise AssertionError(f"the publisher took {description!r}, which it must refuse ({expected_reason_code})")
  require_that(the_state_of_a_list(world, list_name) == state_before, f"the refusal of {description!r} left a trace: the list, its version, its count or its log changed")


def require_that_withdrawal_is_refused(world: helpers.ReputationWorld, list_name: str, withdrawal_offered: Any, expected_reason_code: str, description: str) -> None:
  state_before = the_state_of_a_list(world, list_name)
  try:
    world.mark_publisher.withdraw_mark(list_name, withdrawal_offered)
  except WithdrawalRefused as problem:
    require_that(problem.reason_code == expected_reason_code, f"the publisher refused {description!r} for another reason than {expected_reason_code!r}", f"{problem.reason_code}: {problem.message}")
  else:
    raise AssertionError(f"the publisher took {description!r}, which it must refuse ({expected_reason_code})")
  require_that(the_state_of_a_list(world, list_name) == state_before, f"the refusal of {description!r} left a trace: the list, its version, its count or its log changed")


def require_that_the_published_file_of_the_version_holds_the_mark_at_the_told_position(world: helpers.ReputationWorld, list_name: str, outcome: Any, mark_as_json: Dict[str, Any], description: str) -> None:
  """`position` in an outcome is the place of the mark in the published file of that version: the file is read back and the mark must be found exactly there (the marks are in the order in
  which they were accepted)."""
  published_marks = parse_published_marks_list_text(world.mark_publisher.get_published_marks_list_text(list_name, outcome.list_version)).marks
  require_that(0 <= outcome.position < len(published_marks) and published_marks[outcome.position].ticket == decode_field_element_from_wire_text(mark_as_json["ticket"], "ticket"),
               f"in the published file of version {outcome.list_version} the mark is not at position {outcome.position}, which the publisher told ({description})")


def make_a_withdrawal(world: helpers.ReputationWorld, issuer_whose_key_signs: str, mark_as_json: Dict[str, Any], withdrawn_at: Optional[int] = None) -> Dict[str, Any]:
  return sign_withdrawal_of_one_mark_as_a_json_object(world.issuer_private_key_pem_by_origin[issuer_whose_key_signs], parse_one_reputation_mark_from_a_json_value_strictly(mark_as_json),
                                                      int(world.clock()) if withdrawn_at is None else withdrawn_at)


def make_a_withdrawal_signed_by_hand(issuer_private_key_pem_text: str, mark_digest_hexadecimal: str, issuer_text: str, withdrawn_at_unix_seconds: int) -> Dict[str, Any]:
  """A withdrawal made WITHOUT the library's signer: what it names is written out here, member by member (the format line of the draft's mark withdrawal, then the three signed members,
  each line ended by a line feed) and signed with the issuer's key (ECDSA P-256, SHA-256, DER, base64). It lets a gate sign what the library's signer would never produce: a properly signed
  withdrawal that names another issuer's mark. The gate shows that this is the text that the publisher checks by having the publisher take such a withdrawal for a mark of the signer's own."""
  signed_text = f"airs-zkpr-mark-withdrawal-v1\nmark_digest={mark_digest_hexadecimal}\nissuer={issuer_text}\nwithdrawn_at={withdrawn_at_unix_seconds}\n".encode("utf-8")
  private_key = serialization.load_pem_private_key(issuer_private_key_pem_text.encode("ascii"), password=None)
  signature_octets = private_key.sign(signed_text, ec.ECDSA(hashes.SHA256()))
  return {"mark_digest": mark_digest_hexadecimal, "issuer": issuer_text, "withdrawn_at": withdrawn_at_unix_seconds, "signature": base64.b64encode(signature_octets).decode("ascii")}


def move_the_clock_to_the_start_of_the_world(world: helpers.ReputationWorld) -> None:
  world.clock.move_to(helpers.WORLD_CLOCK_UNIX_SECONDS)


# ==========================================================================================================================================================================
# Check 1

def check_1_every_field_of_a_mark_is_authenticated_at_intake(world, evidence):
  move_the_clock_to_the_start_of_the_world(world)
  list_name = make_a_fresh_marks_list(world, "c4-3-authentication", "bad")
  secrets = world.agent_secrets
  honest = world.make_signed_mark(SHOP_A, secrets[0], 3, "spam").mark_as_json
  state_at_the_start = the_state_of_a_list(world, list_name)
  another_mark_of_shop_a = world.make_signed_mark(SHOP_A, secrets[1], 4, "spam").mark_as_json
  signature_that_shop_c_made_over_the_text_of_the_honest_mark = sign_reputation_mark_of_one_visit_as_a_json_object(
    world.issuer_private_key_pem_by_origin[SHOP_C], ticket_wire_text=honest["ticket"], scope_text=honest["scope"], challenge_wire_text=honest["challenge"], weight=honest["weight"],
    reason=honest["reason"], issuer_origin_text=SHOP_A, expires_date_text=honest["expires"])["signature"]
  ticket_plus_one = encode_field_element_as_wire_text(decode_field_element_from_wire_text(honest["ticket"], "ticket") + 1)
  challenge_plus_one = encode_field_element_as_wire_text(decode_field_element_from_wire_text(honest["challenge"], "challenge") + 1)
  variants_that_must_fail_the_signature = {
    "ticket changed": dict(honest, ticket=ticket_plus_one), "scope changed to another period of the same issuer": dict(honest, scope=build_scope_string_from_origin_and_period_text(SHOP_A, "2026-10")),
    "challenge changed": dict(honest, challenge=challenge_plus_one), "weight changed from 3 to 4": dict(honest, weight=4), "reason changed to another bad reason": dict(honest, reason="abuse-of-service"),
    "expires changed by one day": dict(honest, expires="2027-12-17"), "the signature of another mark of the same issuer": dict(honest, signature=another_mark_of_shop_a["signature"]),
    "a signature that shop-c's key made over the same text": dict(honest, signature=signature_that_shop_c_made_over_the_text_of_the_honest_mark),
    "a signature that is no signature (70 octets of 0x42)": dict(honest, signature=base64.b64encode(b"\x42" * 70).decode("ascii"))}
  for description, mark_offered in variants_that_must_fail_the_signature.items():
    require_that_intake_refuses(world, list_name, mark_offered, "signature_invalid", description)
  print(f"      {len(variants_that_must_fail_the_signature)} marks with one signed member or the signature changed: all refused (signature_invalid), the list untouched each time")
  malformed_offers: Dict[str, Any] = {"not an object: a list": [], "not an object: a text": "mark", "not an object: null": None, "not an object: a number": 12,
                                      "an agent member added": dict(honest, agent="urn:aid:global:id-aaaaa-aaaaa-aaaaa-aaaaa"), "an empty object": {}}
  for name in NAMES_OF_THE_EIGHT_MEMBERS_OF_A_MARK:
    malformed_offers[f"the member {name} missing"] = {key: value for key, value in honest.items() if key != name}
  malformed_offers.update({
    "ticket in upper case": dict(honest, ticket="0x" + "A" * 64), "ticket with 63 digits": dict(honest, ticket="0x" + "a" * 63), "ticket of 0": dict(honest, ticket="0x" + "0" * 64),
    "ticket not below the field prime": dict(honest, ticket="0x" + format(BN254_SCALAR_FIELD_PRIME, "064x")), "ticket without the 0x": dict(honest, ticket="a" * 64),
    "challenge of 0": dict(honest, challenge="0x" + "0" * 64), "challenge that is a number": dict(honest, challenge=12345),
    "scope with an upper case origin": dict(honest, scope="airs-ticket-v1|https://SHOP-A.example|2026-11"), "scope that is not a scope string": dict(honest, scope="https://shop-a.example"),
    "scope that is a number": dict(honest, scope=7), "reason outside the catalogue": dict(honest, reason="friendly"), "reason in upper case": dict(honest, reason="Spam"),
    "reason that is a number": dict(honest, reason=5), "issuer in upper case": dict(honest, issuer="https://Shop-A.example"), "issuer with a path": dict(honest, issuer="https://shop-a.example/x"),
    "expires that is not a date": dict(honest, expires="2027-13-40"), "expires without leading zeros": dict(honest, expires="2027-1-1"), "expires that is a number": dict(honest, expires=20271216),
    "expires before 1970": dict(honest, expires="1969-12-31"), "signature of 3 octets": dict(honest, signature=base64.b64encode(b"abc").decode("ascii")),
    "signature of 100 octets": dict(honest, signature=base64.b64encode(b"x" * 100).decode("ascii")),
    # 70 octets always make base64 text that ends in two padding characters, so this is the same text on every run (a real signature varies in length from run to run)
    "signature without base64 padding": dict(honest, signature=base64.b64encode(b"\x42" * 70).decode("ascii").rstrip("=")),
    "signature that is not base64": dict(honest, signature="not base64 at all!!"), "weight 256": dict(honest, weight=256), "weight -1": dict(honest, weight=-1), "weight 1.5": dict(honest, weight=1.5),
    "weight as text": dict(honest, weight="3"), "weight true": dict(honest, weight=True), "weight null": dict(honest, weight=None)})
  for description, mark_offered in malformed_offers.items():
    require_that_intake_refuses(world, list_name, mark_offered, "mark_malformed", description)
  print(f"      {len(malformed_offers)} malformed offers (shape, the eight members, numbers, scope, reason, issuer, dates, signature, weight): all refused (mark_malformed), the list untouched each time")
  require_that_intake_refuses(world, list_name, world.make_signed_mark(SHOP_A, secrets[0], 0, "spam").mark_as_json, "weight_not_allowed", "weight 0")
  require_that_intake_refuses(world, list_name, world.make_signed_mark(UNKNOWN_ISSUER, secrets[0], 2, "spam").mark_as_json, "issuer_unknown", "a valid mark of an issuer that the publisher has no key for")
  try:
    world.mark_publisher.accept_mark("https://registrar.example/marks/does-not-exist", honest)
  except MarkRefused as problem:
    require_that(problem.reason_code == "list_unknown", "an unknown list was refused for another reason", problem.reason_code)
  else:
    raise AssertionError("the publisher took a mark for a list that it does not have")
  for not_a_list_name in (None, 12, ["x"]):
    try:
      world.mark_publisher.accept_mark(not_a_list_name, honest)
    except MarkRefused as problem:
      require_that(problem.reason_code == "list_unknown", f"a list name {not_a_list_name!r} was refused for another reason", problem.reason_code)
    else:
      raise AssertionError(f"the publisher took a mark for the list name {not_a_list_name!r}")
  require_that(the_state_of_a_list(world, list_name) == state_at_the_start, "the refusals changed the list")
  outcome = world.mark_publisher.accept_mark(list_name, honest)
  require_that(outcome.mark_was_new is True and outcome.list_version == state_at_the_start[0] + 1 and outcome.position == 0, "the honest mark was not taken after all the refusals", str(outcome))
  print("      weight 0 (weight_not_allowed), an issuer without a key (issuer_unknown) and an unknown list (list_unknown) are refused; then the honest mark is taken: the refusals left nothing behind")
  evidence["signature_variants_refused"] = len(variants_that_must_fail_the_signature)
  evidence["malformed_offers_refused"] = len(malformed_offers)


# ==========================================================================================================================================================================
# Check 2

def check_2_an_issuer_marks_only_its_own_scope(world, evidence):
  move_the_clock_to_the_start_of_the_world(world)
  list_name = make_a_fresh_marks_list(world, "c4-3-own-scope", "bad")
  secrets = world.agent_secrets
  scope_of_shop_c = build_scope_string_from_origin_and_period_text(SHOP_C, "2026-11")
  scope_of_shop_a = build_scope_string_from_origin_and_period_text(SHOP_A, "2026-11")
  shop_a_marks_a_visit_to_shop_c = world.make_signed_mark(SHOP_A, secrets[0], 2, "spam", scope_text=scope_of_shop_c).mark_as_json
  shop_c_marks_a_visit_to_shop_a = world.make_signed_mark(SHOP_C, secrets[0], 2, "spam", scope_text=scope_of_shop_a).mark_as_json
  require_that(shop_a_marks_a_visit_to_shop_c["issuer"] == SHOP_A and shop_a_marks_a_visit_to_shop_c["scope"] == scope_of_shop_c, "control: the first offer is not shop-a for the scope of shop-c")
  require_that_intake_refuses(world, list_name, shop_a_marks_a_visit_to_shop_c, "scope_is_not_the_issuers_own", "shop-a marks a visit to shop-c (valid signature)")
  require_that_intake_refuses(world, list_name, shop_c_marks_a_visit_to_shop_a, "scope_is_not_the_issuers_own", "shop-c marks a visit to shop-a (valid signature)")
  require_that_intake_refuses(world, list_name, world.make_signed_mark(SHOP_A, secrets[0], 2, "spam", scope_text=build_scope_string_from_origin_and_period_text(SHOP_Z, "2026-11")).mark_as_json,
                              "scope_is_not_the_issuers_own", "shop-a marks a visit to shop-z")
  print("      shop-a marking a visit to shop-c or shop-z, and shop-c marking a visit to shop-a: refused (scope_is_not_the_issuers_own) although every signature is valid")
  for issuer in (SHOP_A, SHOP_C, SHOP_Z):
    for period_text in ("2026-11", "2026-12", "2027-01"):
      outcome = world.mark_publisher.accept_mark(list_name, world.make_signed_mark(issuer, secrets[2], 1, "spam", period_text=period_text).mark_as_json)
      require_that(outcome.mark_was_new is True, f"the mark of {issuer} for its own scope in period {period_text} was not taken")
  print("      each of three issuers' marks for its own scope, in three periods, is taken (9 marks, 9 different tickets)")
  evidence["marks_taken_for_the_issuers_own_scope"] = 9


# ==========================================================================================================================================================================
# Check 3

def check_3_one_active_mark_per_ticket_the_identical_repeat_withdrawal_replay_and_correction(world, evidence):
  move_the_clock_to_the_start_of_the_world(world)
  list_name = make_a_fresh_marks_list(world, "c4-3-one-per-ticket", "bad")
  publisher = world.mark_publisher
  secrets = world.agent_secrets
  first = world.make_signed_mark(SHOP_A, secrets[0], 2, "payment-fraud")
  outcome = publisher.accept_mark(list_name, first.mark_as_json)
  require_that(outcome.mark_was_new is True and outcome.position == 0 and outcome.list_version == 2, "the first mark was not taken as a new mark at position 0 in version 2", str(outcome))
  require_that(outcome.mark_digest_hexadecimal == make_the_digest_of_a_mark_by_hand(first.mark_as_json), "the digest of the mark is not the SHA-256 of its signed text as written out by hand")
  require_that_the_published_file_of_the_version_holds_the_mark_at_the_told_position(world, list_name, outcome, first.mark_as_json, "the first mark")
  state_after_the_first = the_state_of_a_list(world, list_name)
  again = publisher.accept_mark(list_name, first.mark_as_json)
  require_that(again.mark_was_new is False and again.list_version == 2 and again.position == 0 and again.mark_digest_hexadecimal == outcome.mark_digest_hexadecimal, "the identical mark again was not a quiet repeat", str(again))
  require_that(the_state_of_a_list(world, list_name) == state_after_the_first, "the identical mark again changed the list or its log")
  print("      the digest of the mark equals the SHA-256 of its signed text written out by hand; the identical mark again: not new, same version, same position, no new log entry")
  heavier_for_the_same_ticket = world.make_signed_mark(SHOP_A, secrets[0], 5, "payment-fraud", challenge=first.challenge)
  require_that(heavier_for_the_same_ticket.ticket == first.ticket and heavier_for_the_same_ticket.mark_as_json != first.mark_as_json, "control: the heavier mark is not another mark for the same ticket")
  require_that_intake_refuses(world, list_name, heavier_for_the_same_ticket.mark_as_json, "mark_ticket_already_has_an_active_mark", "a heavier mark for the same ticket")
  other_reason_same_ticket = world.make_signed_mark(SHOP_A, secrets[0], 2, "spam", challenge=first.challenge)
  require_that_intake_refuses(world, list_name, other_reason_same_ticket.mark_as_json, "mark_ticket_already_has_an_active_mark", "another reason for the same ticket")
  # nobody without a valid signature can find out what the list holds: the same two offers with the signature of the mark that IS on the list are refused for the signature, not for the ticket
  require_that_intake_refuses(world, list_name, dict(heavier_for_the_same_ticket.mark_as_json, signature=first.mark_as_json["signature"]), "signature_invalid",
                              "a heavier mark for the ticket of a mark on the list, with the signature of that mark (it must not be told that the ticket has a mark)")
  second = world.make_signed_mark(SHOP_A, secrets[0], 3, "spam")
  outcome_of_the_second = publisher.accept_mark(list_name, second.mark_as_json)
  require_that(outcome_of_the_second.mark_was_new is True and outcome_of_the_second.position == 1 and outcome_of_the_second.list_version == 3 and second.ticket != first.ticket,
               "a mark for another ticket of the same holder was not taken as position 1 of version 3", str(outcome_of_the_second))
  require_that_the_published_file_of_the_version_holds_the_mark_at_the_told_position(world, list_name, outcome_of_the_second, second.mark_as_json, "the second mark")
  require_that([mark.ticket for mark in parse_published_marks_list_text(publisher.get_published_marks_list_text(list_name, 3)).marks] == [first.ticket, second.ticket],
               "version 3 does not hold the two marks in the order in which they were accepted")
  print("      a different mark for the same ticket is refused (a heavier one, one with another reason; one with a signature that does not fit is refused for the signature); a mark for another ticket "
        "of the same holder is taken (version 3, position 1, the marks in the order of acceptance)")
  # the issuer takes its first mark back: next version, without it
  withdrawal = make_a_withdrawal(world, SHOP_A, first.mark_as_json)
  withdrawn = publisher.withdraw_mark(list_name, withdrawal)
  require_that(withdrawn.withdrawal_changed_the_list is True and withdrawn.list_version == 4, "the withdrawal did not make version 4", str(withdrawn))
  listed_after_the_withdrawal = parse_published_marks_list_text(publisher.get_published_marks_list_text(list_name))
  require_that([mark.ticket for mark in listed_after_the_withdrawal.marks] == [second.ticket], "after the withdrawal the list does not hold exactly the second mark")
  require_that(first.mark_as_json["ticket"] not in publisher.get_published_marks_list_text(list_name), "the withdrawn mark is still in the published file")
  state_after_the_withdrawal = the_state_of_a_list(world, list_name)
  repeated_withdrawal = publisher.withdraw_mark(list_name, withdrawal)
  require_that(repeated_withdrawal.withdrawal_changed_the_list is False and repeated_withdrawal.list_version == 4, "the same withdrawal again changed the list", str(repeated_withdrawal))
  require_that(the_state_of_a_list(world, list_name) == state_after_the_withdrawal, "the same withdrawal again changed the list or its log")
  require_that_intake_refuses(world, list_name, first.mark_as_json, "mark_was_withdrawn", "the withdrawn mark offered again (replay)")
  corrected = world.make_signed_mark(SHOP_A, secrets[0], 1, "payment-fraud", challenge=first.challenge)
  require_that(corrected.ticket == first.ticket, "control: the corrected mark is not for the same ticket")
  outcome_of_the_correction = publisher.accept_mark(list_name, corrected.mark_as_json)
  require_that(outcome_of_the_correction.mark_was_new is True and outcome_of_the_correction.list_version == 5 and outcome_of_the_correction.position == 1, "the corrected mark was not taken as the last of version 5",
               str(outcome_of_the_correction))
  require_that_the_published_file_of_the_version_holds_the_mark_at_the_told_position(world, list_name, outcome_of_the_correction, corrected.mark_as_json, "the corrected mark")
  print("      the withdrawal takes the mark out of the next version (4), the same withdrawal again changes nothing, the withdrawn mark offered again is refused (mark_was_withdrawn), "
        "a corrected mark for that ticket is taken (version 5)")
  # withdrawals that must be refused
  valid_withdrawal_of_the_corrected_mark = make_a_withdrawal(world, SHOP_A, corrected.mark_as_json)
  now = int(world.clock())
  digest_of_the_second = make_the_digest_of_a_mark_by_hand(second.mark_as_json)
  malformed_withdrawals: Dict[str, Any] = {
    "not an object": [], "a member too many": dict(valid_withdrawal_of_the_corrected_mark, agent="x"), "the signature missing": {key: value for key, value in valid_withdrawal_of_the_corrected_mark.items() if key != "signature"},
    "the digest in upper case": dict(valid_withdrawal_of_the_corrected_mark, mark_digest=valid_withdrawal_of_the_corrected_mark["mark_digest"].upper()),
    "a digest of 63 digits": dict(valid_withdrawal_of_the_corrected_mark, mark_digest=valid_withdrawal_of_the_corrected_mark["mark_digest"][:63]),
    "the issuer not in canonical form": dict(valid_withdrawal_of_the_corrected_mark, issuer="https://Shop-A.example"), "withdrawn_at negative": dict(valid_withdrawal_of_the_corrected_mark, withdrawn_at=-1),
    "withdrawn_at true": dict(valid_withdrawal_of_the_corrected_mark, withdrawn_at=True), "withdrawn_at 1.5": dict(valid_withdrawal_of_the_corrected_mark, withdrawn_at=1.5),
    "withdrawn_at as text": dict(valid_withdrawal_of_the_corrected_mark, withdrawn_at=str(now)), "the signature not base64": dict(valid_withdrawal_of_the_corrected_mark, signature="@@@@")}
  for description, withdrawal_offered in malformed_withdrawals.items():
    require_that_withdrawal_is_refused(world, list_name, withdrawal_offered, "withdrawal_malformed", description)
  require_that_withdrawal_is_refused(world, list_name, make_a_withdrawal(world, SHOP_A, corrected.mark_as_json, now + SECONDS_PER_DAY), "withdrawal_time_invalid", "a withdrawal dated one day ahead")
  require_that_withdrawal_is_refused(world, list_name, sign_withdrawal_of_one_mark_as_a_json_object(world.issuer_private_key_pem_by_origin[SHOP_C],
                                                                                                     parse_one_reputation_mark_from_a_json_value_strictly(corrected.mark_as_json), now),
                                     "signature_invalid", "a withdrawal of shop-a's mark signed with shop-c's key")
  mark_of_shop_c_on_this_list = world.make_signed_mark(SHOP_C, secrets[3], 2, "spam")
  publisher.accept_mark(list_name, mark_of_shop_c_on_this_list.mark_as_json)
  # shop-c signs, with its own key and naming itself as the issuer, a withdrawal for the digest of a mark of shop-a: nothing is wrong with the withdrawal except what it asks for
  withdrawal_by_shop_c_naming_the_mark_of_shop_a = make_a_withdrawal_signed_by_hand(world.issuer_private_key_pem_by_origin[SHOP_C], digest_of_the_second, SHOP_C, now)
  require_that_withdrawal_is_refused(world, list_name, withdrawal_by_shop_c_naming_the_mark_of_shop_a, "mark_unknown",
                                     "shop-c withdraws a mark of shop-a with a valid signature of its own (the same answer as for an unknown mark)")
  require_that_withdrawal_is_refused(world, list_name, dict(valid_withdrawal_of_the_corrected_mark, mark_digest="0" * 64), "mark_unknown", "a digest that no mark has")
  another_list_of_the_same_publisher = make_a_fresh_marks_list(world, "c4-3-one-per-ticket-the-other-list", "bad")
  require_that_withdrawal_is_refused(world, another_list_of_the_same_publisher, valid_withdrawal_of_the_corrected_mark, "mark_unknown", "a valid withdrawal posted to another list than the one that holds the mark")
  try:
    publisher.withdraw_mark("https://registrar.example/marks/does-not-exist", valid_withdrawal_of_the_corrected_mark)
  except WithdrawalRefused as problem:
    require_that(problem.reason_code == "list_unknown", "a withdrawal for an unknown list was refused for another reason", problem.reason_code)
  else:
    raise AssertionError("the publisher took a withdrawal for a list that it does not have")
  print(f"      {len(malformed_withdrawals)} malformed withdrawals (withdrawal_malformed), one dated a day ahead (withdrawal_time_invalid), one signed by shop-c's key for shop-a's mark (signature_invalid), "
        "one that shop-c signed properly for a mark of shop-a, one with an unknown digest and one posted to the wrong list (mark_unknown), one for an unknown list (list_unknown): each refused, "
        "the list untouched")
  # the control for the hand-made signature: the same kind of withdrawal, signed by hand by shop-a for shop-a's own mark, is taken: the text that the gate signs is the text that the publisher checks
  state_before_the_control = the_state_of_a_list(world, list_name)
  outcome_of_the_control = publisher.withdraw_mark(list_name, make_a_withdrawal_signed_by_hand(world.issuer_private_key_pem_by_origin[SHOP_A], digest_of_the_second, SHOP_A, now))
  require_that(outcome_of_the_control.withdrawal_changed_the_list is True and outcome_of_the_control.list_version == state_before_the_control[0] + 1, "control: a withdrawal that shop-a signed by hand for its own mark was not taken",
               str(outcome_of_the_control))
  print("      control: a withdrawal that shop-a signed by hand (the text written out in the gate) for its own mark is taken, so the refusals above are about what the withdrawals ask for")
  evidence["malformed_withdrawals_refused"] = len(malformed_withdrawals)


# ==========================================================================================================================================================================
# Check 4

def check_4_bad_and_good_marks_are_on_separate_lists(world, evidence):
  move_the_clock_to_the_start_of_the_world(world)
  bad_list = make_a_fresh_marks_list(world, "c4-3-separate-bad", "bad")
  good_list = make_a_fresh_marks_list(world, "c4-3-separate-good", "good")
  publisher = world.mark_publisher
  secrets = world.agent_secrets
  for reason in GOOD_REASONS_AS_THE_DRAFT_LISTS_THEM:
    require_that_intake_refuses(world, bad_list, world.make_signed_mark(SHOP_A, secrets[0], 2, reason).mark_as_json, "reason_not_for_this_list", f"the good reason {reason} on a bad list")
  for reason in BAD_REASONS_AS_THE_DRAFT_LISTS_THEM:
    require_that_intake_refuses(world, good_list, world.make_signed_mark(SHOP_A, secrets[0], 2, reason).mark_as_json, "reason_not_for_this_list", f"the bad reason {reason} on a good list")
  require_that_intake_refuses(world, bad_list, dict(world.make_signed_mark(SHOP_A, secrets[0], 2, "spam").mark_as_json, reason="praise"), "mark_malformed", "a reason outside the catalogue")
  print("      the two good reasons are refused on a bad list and the five bad reasons on a good list (reason_not_for_this_list); a reason outside the catalogue is malformed")
  version_of_the_good_list_before = the_state_of_a_list(world, good_list)[0]
  bad_mark = world.make_signed_mark(SHOP_A, secrets[0], 3, "spam")
  publisher.accept_mark(bad_list, bad_mark.mark_as_json)
  require_that(the_state_of_a_list(world, good_list)[0] == version_of_the_good_list_before, "a mark on the bad list changed the version of the good list")
  good_mark_for_the_same_ticket = world.make_signed_mark(SHOP_A, secrets[0], 6, "good-standing", challenge=bad_mark.challenge)
  require_that(good_mark_for_the_same_ticket.ticket == bad_mark.ticket, "control: the good mark is not for the same ticket")
  outcome = publisher.accept_mark(good_list, good_mark_for_the_same_ticket.mark_as_json)
  require_that(outcome.mark_was_new is True and outcome.position == 0, "one ticket cannot be on both lists", str(outcome))
  records = {name: publisher.get_current_signed_marks_root_record(name) for name in (bad_list, good_list)}
  require_that(records[bad_list]["root"] != records[good_list]["root"] and records[bad_list]["list_name"] == bad_list and records[good_list]["list_name"] == good_list,
               "the two lists share a root or a list name")
  logs = {name: publisher.get_public_log_entries(name, 0, 1000) for name in (bad_list, good_list)}
  require_that([entry["sequence_number"] for entry in logs[bad_list]] == [1, 2] and [entry["sequence_number"] for entry in logs[good_list]] == [1, 2], "the lists do not have logs of their own")
  print("      the two lists have their own versions, roots and logs; one ticket can carry a bad mark and a good mark at the same time (they never meet)")
  # a list's own maximum weight and longest lifetime
  small_weight_list = make_a_fresh_marks_list(world, "c4-3-maximum-weight", "bad", maximum_weight_of_one_mark=10)
  publisher.accept_mark(small_weight_list, world.make_signed_mark(SHOP_A, secrets[1], 10, "spam").mark_as_json)
  require_that_intake_refuses(world, small_weight_list, world.make_signed_mark(SHOP_A, secrets[1], 11, "spam").mark_as_json, "weight_not_allowed", "weight 11 on a list whose maximum is 10")
  short_lifetime_list = make_a_fresh_marks_list(world, "c4-3-lifetime", "bad", maximum_mark_lifetime_in_days=30)
  now = int(world.clock())
  last_date_that_is_allowed = date_text_of_unix_seconds(now + 30 * SECONDS_PER_DAY)
  first_date_that_is_too_far = date_text_of_unix_seconds(now + 31 * SECONDS_PER_DAY)
  require_that(unix_seconds_of_midnight_utc_of_date_text(last_date_that_is_allowed) - now <= 30 * SECONDS_PER_DAY < unix_seconds_of_midnight_utc_of_date_text(first_date_that_is_too_far) - now,
               "control: the two dates of the gate do not lie on the two sides of 30 days")
  publisher.accept_mark(short_lifetime_list, world.make_signed_mark(SHOP_A, secrets[1], 2, "spam", expires_date_text=last_date_that_is_allowed).mark_as_json)
  require_that_intake_refuses(world, short_lifetime_list, world.make_signed_mark(SHOP_A, secrets[1], 2, "spam", expires_date_text=first_date_that_is_too_far).mark_as_json, "expiry_too_far_in_the_future",
                              f"an expiry of {first_date_that_is_too_far} on a list whose longest lifetime is 30 days")
  print(f"      a list's own maximum weight (10 taken, 11 refused) and own longest lifetime (30 days: {last_date_that_is_allowed} taken, {first_date_that_is_too_far} refused) are enforced")


# ==========================================================================================================================================================================
# Check 5

def check_5_the_signed_marks_root_and_the_public_log(world, evidence):
  move_the_clock_to_the_start_of_the_world(world)
  list_name = make_a_fresh_marks_list(world, "c4-3-roots", "bad")
  publisher = world.mark_publisher
  secrets = world.agent_secrets
  keys = [world.mark_publisher_public_key_hexadecimal]
  record_of_the_empty_list = publisher.get_current_signed_marks_root_record(list_name)
  verify_signed_marks_root_record_against_trusted_publisher_keys(record_of_the_empty_list, keys)
  require_that(record_of_the_empty_list["list_version"] == 1 and record_of_the_empty_list["mark_count"] == 0 and record_of_the_empty_list["tree_depth"] == 4 and record_of_the_empty_list["list_name"] == list_name
               and record_of_the_empty_list["issued_at"] == helpers.WORLD_CLOCK_UNIX_SECONDS, "the first signed root of a new list is not version 1 with no marks at tree depth 4", str(record_of_the_empty_list))
  require_that(decode_field_element_from_wire_text(record_of_the_empty_list["root"], "root") == compute_root_of_the_marks_tree_of_marks([], 4), "the root of the empty list is not the root of a tree of padding leaves")
  made = []
  records_by_version: Dict[int, Dict[str, Any]] = {1: record_of_the_empty_list}
  for step in range(1, 5):
    world.clock.move_to(helpers.WORLD_CLOCK_UNIX_SECONDS + 60 * step)
    mark = world.make_signed_mark(SHOP_A if step % 2 else SHOP_C, secrets[step], step, "spam")
    made.append(mark)
    outcome = publisher.accept_mark(list_name, mark.mark_as_json)
    records_by_version[outcome.list_version] = outcome.signed_marks_root_record
  world.clock.move_to(helpers.WORLD_CLOCK_UNIX_SECONDS + 300)
  outcome_of_the_withdrawal = publisher.withdraw_mark(list_name, make_a_withdrawal(world, SHOP_A, made[0].mark_as_json))
  records_by_version[outcome_of_the_withdrawal.list_version] = outcome_of_the_withdrawal.signed_marks_root_record
  require_that(sorted(records_by_version) == [1, 2, 3, 4, 5, 6], "four marks and one withdrawal did not make exactly the versions 2 to 6", str(sorted(records_by_version)))
  expected_counts = {1: 0, 2: 1, 3: 2, 4: 3, 5: 4, 6: 3}
  for version, record in sorted(records_by_version.items()):
    verify_signed_marks_root_record_against_trusted_publisher_keys(record, keys)
    text_of_this_version = publisher.get_published_marks_list_text(list_name, version)
    marks_of_this_version = parse_published_marks_list_text(text_of_this_version)
    require_that(marks_of_this_version.list_version == version and marks_of_this_version.list_name == list_name and len(marks_of_this_version.marks) == expected_counts[version] == record["mark_count"],
                 f"version {version} does not hold {expected_counts[version]} marks as its record says", str(record))
    require_that(decode_field_element_from_wire_text(record["root"], "root") == compute_root_of_the_marks_tree_of_marks(marks_of_this_version.marks, 4), f"the root of version {version} is not the root of its marks")
    require_that(record["list_version"] == version and record["tree_depth"] == 4 and record["list_name"] == list_name, f"the record of version {version} names another version, depth or list", str(record))
  require_that([records_by_version[version]["issued_at"] for version in sorted(records_by_version)] == [helpers.WORLD_CLOCK_UNIX_SECONDS, *[helpers.WORLD_CLOCK_UNIX_SECONDS + 60 * step for step in range(1, 5)],
                                                                                                         helpers.WORLD_CLOCK_UNIX_SECONDS + 300], "the issue times of the records are not the clock times of the changes")
  for not_a_version in (0, 7, 100):
    require_that(publisher.get_published_marks_list_text(list_name, not_a_version) is None, f"version {not_a_version} (which does not exist) was served")
  require_that(publisher.get_published_marks_list_text("https://registrar.example/marks/does-not-exist") is None, "the file of an unknown list was served")
  final_text = publisher.get_published_marks_list_text(list_name)
  facts = helpers.run_reputation_scenario_in_javascript(world, [{"name": "marks root in JavaScript", "action": "marks_list_facts", "marks_text": final_text, "marks_tree_depth": 4}])[0]
  require_that(facts["ok"] is True and facts["marks_root"] == records_by_version[6]["root"], "the JavaScript library computes another marks root from the published file than the signed one", str(facts))
  print("      a new list is version 1 with an empty signed root; four marks and a withdrawal made exactly the versions 2 to 6; each record verifies, names its version, count, depth and list, and its "
        "root is the root of the marks of that version (and the JavaScript library computes the same root); every older version is still served; versions that do not exist are not")
  # re-issue keeps the version, the root and the count, and moves the time
  world.clock.move_to(helpers.WORLD_CLOCK_UNIX_SECONDS + 3600)
  reissued = publisher.reissue_current_signed_marks_root(list_name)
  require_that(reissued["list_version"] == 6 and reissued["root"] == records_by_version[6]["root"] and reissued["mark_count"] == 3 and reissued["issued_at"] == helpers.WORLD_CLOCK_UNIX_SECONDS + 3600,
               "a re-issued record does not keep version, root and count and move the time", str(reissued))
  verify_signed_marks_root_record_against_trusted_publisher_keys(reissued, keys)
  maintained = publisher.maintain_marks_list(list_name)
  require_that(maintained["list_version"] == 6 and maintained["root"] == reissued["root"], "the upkeep of a list with nothing expired made a new version or another root", str(maintained))
  entries = publisher.get_public_log_entries(list_name, 0, 1000)
  require_that(len(entries) == 8 and [entry["sequence_number"] for entry in entries] == list(range(1, 9)), "the log does not hold one entry for each of the 6 versions, the re-issue and the upkeep", str(len(entries)))
  last_hash = verify_marks_log_entries_form_an_unbroken_chain_or_raise(entries, keys, list_name)
  require_that(last_hash == entries[-1]["entry_hash"], "the log verifies but does not return the hash of its last entry")
  print("      a re-issue keeps version 6, root and count and moves the time; the upkeep of a list with nothing expired signs the same root again; the log holds 8 entries and verifies as an unbroken chain")
  # the formats are separate: a signed list root is not a marks root and the reverse
  list_root_record = world.list_world.signed_root_record
  try:
    trust_signed_marks_root(list_root_record, [world.list_publisher_public_key_hexadecimal])
  except SignedMarksRootRecordError:
    pass
  else:
    raise AssertionError("a signed LIST root was accepted as a marks root")
  try:
    trust_signed_list_root(reissued, [world.mark_publisher_public_key_hexadecimal])
  except SignedRootRecordError:
    pass
  else:
    raise AssertionError("a signed MARKS root was accepted as a list root")
  print("      a signed list root is not accepted as a marks root, and a signed marks root is not accepted as a list root (the signed texts differ)")
  # every member of the record is covered by the signature: change any one of them and keep the old signature
  other_publisher_key = helpers.ReputationWorld("c4_3_roots_other_publisher_world", 2).mark_publisher_public_key_hexadecimal
  members_changed_one_at_a_time = {
    "format": "airs-zkpr-signed-root-v1", "list_name": "https://registrar.example/marks/another", "list_version": reissued["list_version"] + 1, "mark_count": reissued["mark_count"] + 1,
    "issued_at": reissued["issued_at"] + 1, "tree_depth": 6, "root": encode_field_element_as_wire_text(decode_field_element_from_wire_text(reissued["root"], "root") + 1),
    "publisher_public_key": other_publisher_key, "signature": ("0" if reissued["signature"][0] != "0" else "1") + reissued["signature"][1:]}
  require_that(set(members_changed_one_at_a_time) == set(reissued.keys()), "control: the gate changes every member of a record, one at a time", str(sorted(set(reissued.keys()) ^ set(members_changed_one_at_a_time))))
  for member_name, other_value in members_changed_one_at_a_time.items():
    try:
      verify_signed_marks_root_record_against_trusted_publisher_keys(dict(reissued, **{member_name: other_value}), keys + [other_publisher_key])
    except SignedMarksRootRecordError:
      pass
    else:
      raise AssertionError(f"a signed marks root record whose member {member_name} was changed after signing was accepted")
  print(f"      each of the {len(members_changed_one_at_a_time)} members of a signed marks root record (format, list, version, count, time, depth, root, key, signature), changed alone, makes the record fail")
  evidence["versions_made"] = sorted(records_by_version)
  evidence["log_entries"] = len(entries)


# ==========================================================================================================================================================================
# Check 6

def check_6_expiry_capacity_and_quota(world, evidence):
  move_the_clock_to_the_start_of_the_world(world)
  publisher = world.mark_publisher
  secrets = world.agent_secrets
  keys = [world.mark_publisher_public_key_hexadecimal]
  # a mark counts until 00:00:00 UTC of its expires date
  list_name = make_a_fresh_marks_list(world, "c4-3-expiry", "bad")
  date_of_expiry = date_text_of_unix_seconds(helpers.WORLD_CLOCK_UNIX_SECONDS + 2 * SECONDS_PER_DAY)
  midnight = unix_seconds_of_midnight_utc_of_date_text(date_of_expiry)
  require_that(helpers.WORLD_CLOCK_UNIX_SECONDS < midnight - SECONDS_PER_DAY, "control: the gate's expiry date is not at least a day ahead")
  expiring = world.make_signed_mark(SHOP_A, secrets[0], 2, "spam", expires_date_text=date_of_expiry)
  lasting = world.make_signed_mark(SHOP_A, secrets[1], 3, "spam", expires_date_text=helpers.EXPIRES_DATE_TEXT_OF_THE_TEST_MARKS)
  publisher.accept_mark(list_name, expiring.mark_as_json)
  publisher.accept_mark(list_name, lasting.mark_as_json)
  world.clock.move_to(midnight - 1)
  record = publisher.maintain_marks_list(list_name)
  require_that(record["mark_count"] == 2 and record["list_version"] == 3, "one second before midnight of its expiry date the mark has already left the root", str(record))
  world.clock.move_to(midnight)
  record = publisher.maintain_marks_list(list_name)
  require_that(record["mark_count"] == 1 and record["list_version"] == 4, "at 00:00:00 of its expiry date the mark has not left the root", str(record))
  require_that(expiring.mark_as_json["ticket"] not in publisher.get_published_marks_list_text(list_name), "the expired mark is still in the current published file")
  require_that(expiring.mark_as_json["ticket"] in publisher.get_published_marks_list_text(list_name, 3), "the history was changed: the file of version 3 no longer holds the mark that expired later")
  require_that_intake_refuses(world, list_name, expiring.mark_as_json, "mark_already_expired", "the mark that expired, offered again")
  print(f"      a mark that expires on {date_of_expiry} is in the root one second before 00:00:00 UTC of that date and out of the next root at that second (version 4); version 3 still holds it; offered again it is refused (mark_already_expired)")
  # the sweep at intake leaves an expired mark out of the version that the next mark makes
  list_for_the_sweep = make_a_fresh_marks_list(world, "c4-3-sweep-at-intake", "bad")
  world.clock.move_to(helpers.WORLD_CLOCK_UNIX_SECONDS)
  publisher.accept_mark(list_for_the_sweep, world.make_signed_mark(SHOP_A, secrets[0], 2, "spam", expires_date_text=date_of_expiry).mark_as_json)
  stays = world.make_signed_mark(SHOP_A, secrets[1], 3, "spam", expires_date_text=helpers.EXPIRES_DATE_TEXT_OF_THE_TEST_MARKS)
  publisher.accept_mark(list_for_the_sweep, stays.mark_as_json)
  world.clock.move_to(midnight + 10)
  newcomer = world.make_signed_mark(SHOP_C, secrets[2], 1, "spam", expires_date_text=helpers.EXPIRES_DATE_TEXT_OF_THE_TEST_MARKS)
  outcome = publisher.accept_mark(list_for_the_sweep, newcomer.mark_as_json)
  tickets_now = [mark.ticket for mark in parse_published_marks_list_text(publisher.get_published_marks_list_text(list_for_the_sweep)).marks]
  require_that(tickets_now == [stays.ticket, newcomer.ticket] and outcome.list_version == 4, "the version that the next mark makes still holds the expired mark", str(tickets_now))
  print("      a mark that is offered after another has expired makes a version without the expired one (it holds the mark that stays and the newcomer)")
  # a refusal that comes AFTER the publisher has swept an expired mark must undo the sweep: the expired mark has to leave the list with the next version, not stay in the root for ever
  list_for_the_refusal_after_the_sweep = make_a_fresh_marks_list(world, "c4-3-refusal-after-the-sweep", "bad")
  move_the_clock_to_the_start_of_the_world(world)
  publisher.accept_mark(list_for_the_refusal_after_the_sweep, world.make_signed_mark(SHOP_A, secrets[0], 2, "spam", expires_date_text=date_of_expiry).mark_as_json)
  stays_on_the_list = world.make_signed_mark(SHOP_A, secrets[1], 3, "spam", expires_date_text=helpers.EXPIRES_DATE_TEXT_OF_THE_TEST_MARKS)
  publisher.accept_mark(list_for_the_refusal_after_the_sweep, stays_on_the_list.mark_as_json)
  world.clock.move_to(midnight + 10)
  second_mark_for_the_ticket_that_stays = world.make_signed_mark(SHOP_A, secrets[1], 9, "spam", challenge=stays_on_the_list.challenge, expires_date_text=helpers.EXPIRES_DATE_TEXT_OF_THE_TEST_MARKS)
  require_that(second_mark_for_the_ticket_that_stays.ticket == stays_on_the_list.ticket, "control: the second offer is not for the ticket of the mark that stays")
  require_that_intake_refuses(world, list_for_the_refusal_after_the_sweep, second_mark_for_the_ticket_that_stays.mark_as_json, "mark_ticket_already_has_an_active_mark",
                              "a second mark for a ticket, offered after another mark has expired")
  record_after_the_upkeep = publisher.maintain_marks_list(list_for_the_refusal_after_the_sweep)
  require_that(record_after_the_upkeep["list_version"] == 4 and record_after_the_upkeep["mark_count"] == 1, "after a refused offer the expired mark did not leave the list with the next version", str(record_after_the_upkeep))
  print("      an offer that is refused after the publisher swept an expired mark undoes the sweep: the next upkeep still makes version 4 without the expired mark")
  # the longest lifetime of a list, to the day (400 days by default), judged at midnight so that the limit itself can be tried; and an expiry at the very instant of now
  world.clock.move_to(helpers.WORLD_CLOCK_UNIX_SECONDS - 8 * 3600)  # 2027-01-15T00:00:00Z
  list_for_the_lifetime = make_a_fresh_marks_list(world, "c4-3-default-lifetime", "bad")
  now = int(world.clock())
  require_that(now % SECONDS_PER_DAY == 0, "control: the clock of this part of the gate is not at midnight UTC", str(now))
  last_date_that_is_allowed = date_text_of_unix_seconds(now + 400 * SECONDS_PER_DAY)
  first_date_that_is_too_far = date_text_of_unix_seconds(now + 401 * SECONDS_PER_DAY)
  require_that(unix_seconds_of_midnight_utc_of_date_text(last_date_that_is_allowed) - now == 400 * SECONDS_PER_DAY and unix_seconds_of_midnight_utc_of_date_text(first_date_that_is_too_far) - now == 401 * SECONDS_PER_DAY,
               "control: the two dates of the gate are not exactly 400 and 401 days ahead")
  publisher.accept_mark(list_for_the_lifetime, world.make_signed_mark(SHOP_A, secrets[0], 2, "spam", expires_date_text=last_date_that_is_allowed).mark_as_json)
  require_that_intake_refuses(world, list_for_the_lifetime, world.make_signed_mark(SHOP_A, secrets[1], 2, "spam", expires_date_text=first_date_that_is_too_far).mark_as_json, "expiry_too_far_in_the_future",
                              f"an expiry of {first_date_that_is_too_far} (the default longest lifetime is 400 days)")
  require_that_intake_refuses(world, list_for_the_lifetime, world.make_signed_mark(SHOP_A, secrets[2], 2, "spam", expires_date_text=date_text_of_unix_seconds(now)).mark_as_json, "mark_already_expired",
                              "a mark whose expiry is 00:00:00 UTC of today, offered at 00:00:00 UTC of today")
  require_that(publisher.accept_mark(list_for_the_lifetime, world.make_signed_mark(SHOP_A, secrets[2], 2, "spam", expires_date_text=date_text_of_unix_seconds(now + SECONDS_PER_DAY)).mark_as_json).mark_was_new is True,
               "a mark that expires tomorrow, offered today, was not taken")
  print(f"      at 00:00:00 UTC the default longest lifetime of 400 days is exact: {last_date_that_is_allowed} (400 days ahead) is taken and {first_date_that_is_too_far} (401 days) is refused "
        "(expiry_too_far_in_the_future); a mark that expires at that very instant is refused (mark_already_expired) and one that expires tomorrow is taken")
  # capacity: 16 places
  list_for_the_capacity = make_a_fresh_marks_list(world, "c4-3-capacity", "bad")
  marks_of_the_full_list = [world.make_signed_mark(SHOP_A, secrets[index % 6], 1, "spam", expires_date_text=(date_of_expiry if index == 0 else helpers.EXPIRES_DATE_TEXT_OF_THE_TEST_MARKS)) for index in range(17)]
  for mark in marks_of_the_full_list[:16]:
    require_that(publisher.accept_mark(list_for_the_capacity, mark.mark_as_json).mark_was_new is True, "a mark was refused before the list was full")
  require_that_intake_refuses(world, list_for_the_capacity, marks_of_the_full_list[16].mark_as_json, "marks_list_is_full", "the 17th mark of a list of 16 places")
  require_that_intake_refuses(world, list_for_the_capacity, dict(marks_of_the_full_list[16].mark_as_json, signature=marks_of_the_full_list[0].mark_as_json["signature"]), "signature_invalid",
                              "a mark with a signature that does not fit, offered to a full list (it must not be told that the list is full)")
  require_that(parse_published_marks_list_text(publisher.get_published_marks_list_text(list_for_the_capacity)).marks.__len__() == 16, "the full list does not hold 16 marks")
  publisher.withdraw_mark(list_for_the_capacity, make_a_withdrawal(world, SHOP_A, marks_of_the_full_list[5].mark_as_json))
  require_that(publisher.accept_mark(list_for_the_capacity, marks_of_the_full_list[16].mark_as_json).mark_was_new is True, "the place that a withdrawal freed was not used")
  require_that_intake_refuses(world, list_for_the_capacity, world.make_signed_mark(SHOP_A, secrets[0], 1, "spam").mark_as_json, "marks_list_is_full", "a mark for a list that is full again")
  world.clock.move_to(midnight + 10)  # the mark of index 0 has expired now: its place is free before the next mark is judged
  newcomer_after_the_expiry = world.make_signed_mark(SHOP_C, secrets[0], 1, "spam", expires_date_text=helpers.EXPIRES_DATE_TEXT_OF_THE_TEST_MARKS)
  require_that(publisher.accept_mark(list_for_the_capacity, newcomer_after_the_expiry.mark_as_json).mark_was_new is True, "the place of an expired mark was not used by the next mark")
  require_that(len(parse_published_marks_list_text(publisher.get_published_marks_list_text(list_for_the_capacity)).marks) == 16, "the list that took a newcomer in the place of an expired mark does not hold 16 marks")
  print("      a list of 16 places takes 16 marks and refuses the 17th (marks_list_is_full); a withdrawal frees a place; the place of an expired mark is used by the next mark")
  # per-issuer quota
  move_the_clock_to_the_start_of_the_world(world)
  list_with_a_quota = make_a_fresh_marks_list(world, "c4-3-quota", "bad", maximum_active_marks_per_issuer=2)
  from_shop_a = [world.make_signed_mark(SHOP_A, secrets[index], 1, "spam") for index in range(3)]
  publisher.accept_mark(list_with_a_quota, from_shop_a[0].mark_as_json)
  publisher.accept_mark(list_with_a_quota, from_shop_a[1].mark_as_json)
  require_that_intake_refuses(world, list_with_a_quota, from_shop_a[2].mark_as_json, "issuer_quota_reached", "a third active mark of one issuer under a quota of 2")
  require_that_intake_refuses(world, list_with_a_quota, dict(from_shop_a[2].mark_as_json, signature=from_shop_a[0].mark_as_json["signature"]), "signature_invalid",
                              "a mark with a signature that does not fit, from an issuer at its quota (it must not be told of the quota)")
  require_that(publisher.accept_mark(list_with_a_quota, world.make_signed_mark(SHOP_C, secrets[0], 1, "spam").mark_as_json).mark_was_new is True, "the quota of shop-a stopped shop-c")
  publisher.withdraw_mark(list_with_a_quota, make_a_withdrawal(world, SHOP_A, from_shop_a[0].mark_as_json))
  require_that(publisher.accept_mark(list_with_a_quota, from_shop_a[2].mark_as_json).mark_was_new is True, "a withdrawal did not free a place under the quota")
  print("      a quota of 2 active marks for each issuer is enforced for that issuer only (issuer_quota_reached) and a withdrawal frees a place under it")
  verify_marks_log_entries_form_an_unbroken_chain_or_raise(publisher.get_public_log_entries(list_for_the_capacity, 0, 100000), keys, list_for_the_capacity)
  move_the_clock_to_the_start_of_the_world(world)


# ==========================================================================================================================================================================
# Check 7

def find_every_needle_in_the_texts(needles_by_label: Dict[str, List[str]], texts_by_name: Dict[str, str]) -> List[str]:
  found = []
  for label, spellings in needles_by_label.items():
    for text_name, text in texts_by_name.items():
      if any(spelling in text for spelling in spellings):
        found.append(f"{label} in {text_name}")
  return found


def make_the_texts_of_every_public_surface_of_the_publisher(world: helpers.ReputationWorld, service: Optional[helpers.RunningMarkPublisherService]) -> Dict[str, str]:
  publisher = world.mark_publisher
  texts: Dict[str, str] = {}
  for summary in publisher.list_summaries():
    texts[f"the listing line of {summary.list_name}"] = json.dumps(summary._asdict())
    for version in range(1, summary.list_version + 1):
      texts[f"the file of {summary.list_name} version {version}"] = publisher.get_published_marks_list_text(summary.list_name, version)
    texts[f"the log of {summary.list_name}"] = json.dumps(publisher.get_public_log_entries(summary.list_name, 0, 100000))
  if service is not None:
    client = service.make_client()
    texts["the HTTP listing"] = json.dumps(client.fetch_marks_lists_listing())
    for summary in publisher.list_summaries():
      texts[f"the HTTP signed roots of {summary.list_name}"] = json.dumps(client.fetch_signed_marks_root_records(summary.list_name, 0))
      texts[f"the HTTP log of {summary.list_name}"] = json.dumps(client.fetch_public_log_entries(summary.list_name))
  return texts


def check_7_the_published_list_holds_marks_only_and_no_agent_identifier_is_anywhere(world, evidence):
  move_the_clock_to_the_start_of_the_world(world)
  publisher = world.mark_publisher
  secrets = world.agent_secrets
  list_name = make_a_fresh_marks_list(world, "c4-3-marks-only", "bad")
  for index in range(4):
    publisher.accept_mark(list_name, world.make_signed_mark(SHOP_A if index % 2 == 0 else SHOP_C, secrets[index], index + 1, "violated-terms").mark_as_json)
  good_list = make_a_fresh_marks_list(world, "c4-3-marks-only-good", "good")
  publisher.accept_mark(good_list, world.make_signed_mark(SHOP_A, secrets[0], 9, "completed-transaction").mark_as_json)
  with helpers.RunningMarkPublisherService(world) as service:
    texts = make_the_texts_of_every_public_surface_of_the_publisher(world, service)
    texts["the database file"] = (world.directory / f"publisher_of_{WORLD_SEED_TEXT}.sqlite").read_bytes().decode("latin-1")
  require_that(len(texts) > 20, "the gate looked at too few texts", str(len(texts)))
  # the structure of the published file: exactly four members, each mark exactly eight
  for name in (list_name, good_list):
    document = json.loads(publisher.get_published_marks_list_text(name))
    require_that(tuple(document.keys()) == NAMES_OF_THE_FOUR_MEMBERS_OF_A_PUBLISHED_MARKS_LIST, f"the file of {name} does not have exactly its four members in order", str(list(document)))
    for mark in document["marks"]:
      require_that(tuple(mark.keys()) == NAMES_OF_THE_EIGHT_MEMBERS_OF_A_MARK, "a published mark does not have exactly its eight members in order", str(list(mark)))
  # what is NOT anywhere: the secrets of the agents, their list entries, an identifier, the word agent
  needles: Dict[str, List[str]] = {}
  for index, secret in enumerate(secrets):
    needles[f"the secret of agent {index}"] = [str(secret), format(secret, "x").rjust(64, "0"), format(secret, "x"), encode_field_element_as_wire_text(secret)]
  published_list_of_the_agents = json.loads(world.list_world.published_list_text)
  entries_of_the_agents = sorted({text for text in json.dumps(published_list_of_the_agents).replace('"', " ").replace(",", " ").split() if text.startswith("0x") and len(text) == 66})
  require_that(len(entries_of_the_agents) >= len(secrets), "control: the gate found fewer list entries of the agents than there are agents", str(len(entries_of_the_agents)))
  for index, entry in enumerate(entries_of_the_agents):
    needles[f"list entry {index} of the agents"] = [entry, entry[2:]]
  needles["an AIRS identifier"] = ["urn:aid:"]
  needles["the word agent"] = ["agent"]
  needles["the word account"] = ["account"]
  found = find_every_needle_in_the_texts(needles, texts)
  require_that(not found, "an agent identifier, a secret or a list entry of an agent is in a file or an answer of the publisher", str(found[:5]))
  print(f"      {len(texts)} texts (the database file, every version of every published file, the logs, the listing, the HTTP answers) hold none of {len(needles)} needles: the secrets of {len(secrets)} agents "
        f"(4 spellings), {len(entries_of_the_agents)} list entries, urn:aid:, the words agent and account")
  planted = dict(texts)
  planted["a published file with one list entry planted"] = texts[f"the file of {list_name} version 2"] + entries_of_the_agents[0]
  require_that(find_every_needle_in_the_texts(needles, {"the planted file": planted["a published file with one list entry planted"]}) != [], "negative control failed: the scanner did not find a planted list entry")
  print("      negative control: the scanner finds a list entry of an agent planted into a copy of a published file")
  # the tables of the database have no column that could hold an agent
  import sqlite3
  connection = sqlite3.connect(str(world.directory / f"publisher_of_{WORLD_SEED_TEXT}.sqlite"))
  try:
    columns_by_table = {table: [row[1] for row in connection.execute(f"PRAGMA table_info({table})").fetchall()]
                        for (table,) in connection.execute("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'").fetchall()}
  finally:
    connection.close()
  expected_columns_by_table = {
    "marks_lists": ["list_name", "marks_tree_depth", "list_kind", "maximum_weight_of_one_mark", "maximum_mark_lifetime_in_days", "maximum_active_marks_per_issuer", "description_text", "current_version"],
    "marks": ["list_name", "mark_digest", "ticket", "scope", "challenge", "weight", "reason", "issuer", "expires", "signature", "status", "accepted_sequence", "accepted_in_version", "ended_in_version"],
    "published_versions": ["list_name", "list_version", "published_marks_list_text"],
    "signed_marks_root_log": ["list_name", "sequence_number", "signed_marks_root_record_json", "previous_entry_hash", "entry_hash"], "publisher_meta": ["name", "value"]}
  require_that(columns_by_table == expected_columns_by_table, "the tables of the database are not the five tables with the columns that the gate expects (none of them holds an agent)", str(columns_by_table))
  print("      the database has five tables and no column that could hold an agent: lists, marks (the eight members and bookkeeping), published versions, the log, the publisher's key")
  evidence["texts_scanned"] = len(texts)
  evidence["needles"] = len(needles)


# ==========================================================================================================================================================================
# Check 8

class DefectiveList(NamedTuple):
  list_text: str
  signed_record: Dict[str, Any]
  expected_phrases: Tuple[str, ...]
  audit_options: Dict[str, Any]


def sign_a_list_as_the_test_publisher_would(world: helpers.ReputationWorld, list_name: str, list_version: int, marks_as_json: Sequence[Dict[str, Any]], marks_tree_depth: int = 4,
                                            count_in_the_record: Optional[int] = None, root_in_the_record: Optional[int] = None, record_list_name: Optional[str] = None,
                                            record_list_version: Optional[int] = None, seed_hexadecimal: Optional[str] = None, issued_at: Optional[int] = None) -> Tuple[str, Dict[str, Any]]:
  """The test publisher knows its own signing seed, so a gate can have it 'sign' a list with exactly one planted defect: everything else about the list and its record is right."""
  marks = [parse_one_reputation_mark_from_a_json_value_strictly(mark) for mark in marks_as_json]
  text = render_published_marks_list_text(PublishedMarksList(list_name, list_version, marks))
  root = compute_root_of_the_marks_tree_of_marks(marks[:1 << marks_tree_depth], marks_tree_depth) if root_in_the_record is None else root_in_the_record
  record = create_signed_marks_root_record(world.mark_publisher_signing_seed_hexadecimal if seed_hexadecimal is None else seed_hexadecimal, list_name if record_list_name is None else record_list_name,
                                           list_version if record_list_version is None else record_list_version, len(marks) if count_in_the_record is None else count_in_the_record,
                                           helpers.WORLD_CLOCK_UNIX_SECONDS if issued_at is None else issued_at, marks_tree_depth, root)
  return text, record


def run_the_audit(world: helpers.ReputationWorld, list_text: str, record: Dict[str, Any], **options: Any) -> List[str]:
  parameters = {"trusted_mark_publisher_public_keys_hexadecimal": [world.mark_publisher_public_key_hexadecimal], "issuer_key_directory": world.issuer_key_directory, "expected_list_kind": "bad",
                "expected_marks_tree_depth": 4, "now_unix_seconds": helpers.WORLD_CLOCK_UNIX_SECONDS}
  parameters.update(options)
  return audit_published_marks_list(list_text, record, **parameters)


def make_log_entries_from_records(records: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
  previous_hash = EMPTY_LOG_HASH_HEXADECIMAL
  entries = []
  for sequence_number, record in enumerate(records, start=1):
    entry_hash = compute_public_log_entry_hash_hexadecimal(previous_hash, sequence_number, record)
    entries.append({"sequence_number": sequence_number, "previous_entry_hash": previous_hash, "entry_hash": entry_hash, "signed_marks_root_record": record})
    previous_hash = entry_hash
  return entries


def check_8_the_audit_finds_every_planted_defect(world, evidence):
  move_the_clock_to_the_start_of_the_world(world)
  secrets = world.agent_secrets
  list_name = helpers.BAD_MARKS_LIST_NAME
  honest_marks = [world.make_signed_mark(SHOP_A if index % 2 == 0 else SHOP_C, secrets[index], index + 1, "spam").mark_as_json for index in range(5)]
  clean_text, clean_record = sign_a_list_as_the_test_publisher_would(world, list_name, 7, honest_marks)
  problems_of_the_clean_list = run_the_audit(world, clean_text, clean_record)
  require_that(problems_of_the_clean_list == [], "the audit reports a problem in a clean list", str(problems_of_the_clean_list))
  print("      a clean list of 5 marks (signed by the test publisher's key) gives no problem")
  # lists that only look odd must give no problem
  for description, mark in (("weight 255", world.make_signed_mark(SHOP_A, secrets[0], 255, "spam").mark_as_json), ("weight 1", world.make_signed_mark(SHOP_A, secrets[0], 1, "spam").mark_as_json),
                            ("an expiry tomorrow", world.make_signed_mark(SHOP_A, secrets[0], 2, "spam", expires_date_text=date_text_of_unix_seconds(helpers.WORLD_CLOCK_UNIX_SECONDS + SECONDS_PER_DAY)).mark_as_json)):
    text, record = sign_a_list_as_the_test_publisher_would(world, list_name, 7, honest_marks[:2] + [mark])
    require_that(run_the_audit(world, text, record) == [], f"the audit reports a problem in a list whose only oddity is {description}")
  print("      three lists that only look odd (a mark of weight 255, one of weight 1, one that expires tomorrow) give no problem")
  defects: Dict[str, DefectiveList] = {}
  third = parse_one_reputation_mark_from_a_json_value_strictly(honest_marks[2])
  # (1) signatures: edited in the file only (the leaf does not contain the signature, so the root still matches)
  with_a_bad_signature = copy.deepcopy(honest_marks)
  with_a_bad_signature[2]["signature"] = base64.b64encode(b"\x42" * 70).decode("ascii")
  defects["a mark whose signature is not a signature"] = DefectiveList(*sign_a_list_as_the_test_publisher_would(world, list_name, 7, with_a_bad_signature), ("the signature does not verify under any key of the issuer",), {})
  with_the_signature_of_another_mark = copy.deepcopy(honest_marks)
  with_the_signature_of_another_mark[2]["signature"] = honest_marks[0]["signature"]
  defects["a mark that carries the signature of another mark"] = DefectiveList(*sign_a_list_as_the_test_publisher_would(world, list_name, 7, with_the_signature_of_another_mark),
                                                                               ("the signature does not verify under any key of the issuer",), {})
  # (2) a mark of an issuer with no key in the directory, valid under its own key
  defects["a mark of an issuer that has no key in the directory"] = DefectiveList(*sign_a_list_as_the_test_publisher_would(
    world, list_name, 7, honest_marks[:2] + [world.make_signed_mark(UNKNOWN_ISSUER, secrets[2], 2, "spam").mark_as_json]), ("no key is known for the issuer",), {})
  # (3) two marks for one ticket, both properly signed
  same_visit_first = world.make_signed_mark(SHOP_A, secrets[2], 2, "spam")
  same_visit_second = world.make_signed_mark(SHOP_A, secrets[2], 4, "spam", challenge=same_visit_first.challenge)
  defects["two properly signed marks for one ticket"] = DefectiveList(*sign_a_list_as_the_test_publisher_would(
    world, list_name, 7, honest_marks[:2] + [same_visit_first.mark_as_json, same_visit_second.mark_as_json]), ("a second mark for the ticket of mark 2",), {})
  defects["the same signed mark twice"] = DefectiveList(*sign_a_list_as_the_test_publisher_would(world, list_name, 7, honest_marks[:2] + [honest_marks[1]]), ("the same signed mark as mark 1",), {})
  # (4) an expired mark that still counts in the root
  defects["an expired mark that still counts in the root"] = DefectiveList(*sign_a_list_as_the_test_publisher_would(
    world, list_name, 7, honest_marks[:2] + [world.make_signed_mark(SHOP_A, secrets[2], 2, "spam", expires_date_text="2027-01-01").mark_as_json]), ("the mark has expired (2027-01-01) and still counts in this root",), {})
  # (5) a mark of the other kind
  defects["a good mark on a bad list"] = DefectiveList(*sign_a_list_as_the_test_publisher_would(
    world, list_name, 7, honest_marks[:2] + [world.make_signed_mark(SHOP_A, secrets[2], 2, "good-standing").mark_as_json]), ("the reason belongs to a list of the other kind",), {})
  # (6) the scope of another party
  defects["a mark of shop-a for a visit to shop-c"] = DefectiveList(*sign_a_list_as_the_test_publisher_would(
    world, list_name, 7, honest_marks[:2] + [world.make_signed_mark(SHOP_A, secrets[2], 2, "spam", scope_text=build_scope_string_from_origin_and_period_text(SHOP_C, "2026-11")).mark_as_json]),
                                                                  ("the scope is not the issuer's own",), {})
  # (7) weights outside the list's range
  defects["a mark of weight 0"] = DefectiveList(*sign_a_list_as_the_test_publisher_would(world, list_name, 7, honest_marks[:2] + [world.make_signed_mark(SHOP_A, secrets[2], 0, "spam").mark_as_json]),
                                                ("the weight 0 is not from 1 to 255",), {})
  defects["a mark of weight 11 on a list whose maximum is 10"] = DefectiveList(*sign_a_list_as_the_test_publisher_would(
    world, list_name, 7, honest_marks[:2] + [world.make_signed_mark(SHOP_A, secrets[2], 11, "spam").mark_as_json]), ("the weight 11 is not from 1 to 10",), {"maximum_weight_of_one_mark": 10})
  # (8) the record does not fit the list
  root_of_fewer_marks = compute_root_of_the_marks_tree_of_marks([parse_one_reputation_mark_from_a_json_value_strictly(mark) for mark in honest_marks[:4]], 4)
  defects["a signed root that is not the root of the published marks"] = DefectiveList(*sign_a_list_as_the_test_publisher_would(world, list_name, 7, honest_marks, root_in_the_record=root_of_fewer_marks),
                                                                                       ("the root recomputed from the published marks differs from the signed marks root",), {})
  defects["a signed count that is not the number of published marks"] = DefectiveList(*sign_a_list_as_the_test_publisher_would(world, list_name, 7, honest_marks, count_in_the_record=4),
                                                                                       ("counts 4 marks and the list holds 5",), {})
  defects["a record for another version of the list"] = DefectiveList(*sign_a_list_as_the_test_publisher_would(world, list_name, 7, honest_marks, record_list_version=8),
                                                                      ("another list name or version",), {})
  defects["a record for another list"] = DefectiveList(*sign_a_list_as_the_test_publisher_would(world, list_name, 7, honest_marks, record_list_name=helpers.GOOD_MARKS_LIST_NAME),
                                                       ("another list name or version",), {})
  defects["a list audited for another capacity"] = DefectiveList(clean_text, clean_record, ("tree depth 4, not 6",), {"expected_marks_tree_depth": 6})
  defects["a root signed by another key"] = DefectiveList(*sign_a_list_as_the_test_publisher_would(world, list_name, 7, honest_marks, seed_hexadecimal="42" * 32), ("the signed marks root record does not verify",), {})
  defects["a file that is not a marks list"] = DefectiveList("this is not a published marks list", clean_record, ("the marks list cannot be read",), {})
  seventeen_marks = [world.make_signed_mark(SHOP_A, secrets[index % 6], 1, "spam").mark_as_json for index in range(17)]
  too_many_text, _ignored_record = sign_a_list_as_the_test_publisher_would(world, list_name, 7, seventeen_marks[:16])
  text_with_seventeen = json.dumps(dict(json.loads(too_many_text), marks=seventeen_marks), separators=(",", ":")) + "\n"
  defects["17 marks in a list of 16 places"] = DefectiveList(text_with_seventeen, _ignored_record, ("more marks than the tree has places",), {})
  for description, defective in defects.items():
    problems = run_the_audit(world, defective.list_text, defective.signed_record, **defective.audit_options)
    require_that(problems != [], f"the audit found nothing wrong with {description!r}")
    for phrase in defective.expected_phrases:
      require_that(any(phrase in problem for problem in problems), f"the audit did not say {phrase!r} about {description!r}", str(problems))
    require_that(all("urn:aid" not in problem and "secret" not in problem.lower() for problem in problems), f"a problem about {description!r} names an agent or a secret", str(problems))
  print(f"      {len(defects)} lists with ONE planted defect each, signed by the test publisher's own key (a signature that is none, another mark's signature, an issuer without a key, two marks for "
        "one ticket, the same mark twice, an expired mark, a good mark on a bad list, shop-a marking a visit to shop-c, weight 0, weight above the list's maximum, a root, a count, a version, a list "
        "or a capacity that does not fit, a root signed by another key, a file that is no list, 17 marks in 16 places): each is found, in the words of the audit")
  # the log: undamaged is accepted, damaged or against the rules is refused
  list_for_the_log = make_a_fresh_marks_list(world, "c4-3-log-audit", "bad")
  for step in range(1, 5):
    world.clock.move_to(helpers.WORLD_CLOCK_UNIX_SECONDS + 60 * step)
    world.mark_publisher.accept_mark(list_for_the_log, world.make_signed_mark(SHOP_A, secrets[step], step, "spam").mark_as_json)
  entries = world.mark_publisher.get_public_log_entries(list_for_the_log, 0, 1000)
  keys = [world.mark_publisher_public_key_hexadecimal]
  require_that(len(entries) == 5, "the log of the audit does not hold 5 entries", str(len(entries)))
  require_that(verify_marks_log_entries_form_an_unbroken_chain_or_raise(entries, keys, list_for_the_log) == entries[-1]["entry_hash"], "an undamaged log was not accepted")
  damaged_logs: Dict[str, List[Dict[str, Any]]] = {}
  damaged_logs["the second entry dropped"] = [entries[0]] + entries[2:]
  damaged_logs["an entry repeated"] = entries[:3] + [entries[2]] + entries[3:]
  damaged_logs["two entries swapped"] = [entries[0], entries[2], entries[1]] + entries[3:]
  damaged_logs["an entry hash edited"] = [entries[0], dict(entries[1], entry_hash="ab" * 32)] + entries[2:]
  # the two cases below are the ones that only a RECOMPUTATION of the entry hash can see (found by the mutation run: with the recomputation removed from the audit, "an entry hash edited" was
  # still refused, because the NEXT entry's previous hash no longer matched): nothing follows the last entry, and in the second case the next entry's previous hash was made to fit
  damaged_logs["the hash of the LAST entry edited (nothing follows it)"] = entries[:-1] + [dict(entries[-1], entry_hash="ab" * 32)]
  damaged_logs["an entry hash edited and the next entry's previous hash made to fit"] = [entries[0], dict(entries[1], entry_hash="ab" * 32), dict(entries[2], previous_entry_hash="ab" * 32)] + entries[3:]
  damaged_logs["a previous hash edited"] = entries[:2] + [dict(entries[2], previous_entry_hash="cd" * 32)] + entries[3:]
  damaged_logs["the mark count of a record edited"] = entries[:2] + [dict(entries[2], signed_marks_root_record=dict(entries[2]["signed_marks_root_record"], mark_count=99))] + entries[3:]
  damaged_logs["a sequence number edited"] = entries[:2] + [dict(entries[2], sequence_number=7)] + entries[3:]
  damaged_logs["an entry with a member too many"] = [dict(entries[0], extra="x")] + entries[1:]
  damaged_logs["an entry with a member missing"] = [{key: value for key, value in entries[0].items() if key != "entry_hash"}] + entries[1:]
  damaged_logs["an entry that is not an object"] = ["entry"] + entries[1:]
  forged_record = create_signed_marks_root_record("42" * 32, list_for_the_log, entries[1]["signed_marks_root_record"]["list_version"], entries[1]["signed_marks_root_record"]["mark_count"],
                                                 entries[1]["signed_marks_root_record"]["issued_at"], 4, decode_field_element_from_wire_text(entries[1]["signed_marks_root_record"]["root"], "root"))
  damaged_logs["a record signed by another key (the hashes made to fit)"] = make_log_entries_from_records([entries[0]["signed_marks_root_record"], forged_record] + [entry["signed_marks_root_record"] for entry in entries[2:]])
  for description, damaged in damaged_logs.items():
    try:
      verify_marks_log_entries_form_an_unbroken_chain_or_raise(damaged, keys, list_for_the_log)
    except PublicLogChainBroken:
      pass
    else:
      raise AssertionError(f"a log with {description} was accepted")
  records = [entry["signed_marks_root_record"] for entry in entries]
  seed = world.mark_publisher_signing_seed_hexadecimal

  def record_like(template: Dict[str, Any], **changes: Any) -> Dict[str, Any]:
    fields = {"list_name": template["list_name"], "list_version": template["list_version"], "mark_count": template["mark_count"], "issued_at": template["issued_at"], "tree_depth": template["tree_depth"],
              "root": decode_field_element_from_wire_text(template["root"], "root")}
    fields.update(changes)
    return create_signed_marks_root_record(seed, fields["list_name"], fields["list_version"], fields["mark_count"], fields["issued_at"], fields["tree_depth"], fields["root"])

  logs_against_the_rules: Dict[str, Tuple[List[Dict[str, Any]], str]] = {
    "the version jumps by two": (make_log_entries_from_records(records[:3] + [record_like(records[3], list_version=records[2]["list_version"] + 2)]), "jumps"),
    "the issue time goes backwards": (make_log_entries_from_records(records[:3] + [record_like(records[3], issued_at=records[2]["issued_at"] - 1)]), "goes backwards"),
    "a re-issued record changes the root of its version": (make_log_entries_from_records(records[:3] + [record_like(records[2], issued_at=records[2]["issued_at"] + 5, root=12345)]),
                                                         "re-issued record changes the root"),
    "a record names another list": (make_log_entries_from_records(records[:3] + [record_like(records[3], list_name=helpers.GOOD_MARKS_LIST_NAME)]), "names another list")}
  for description, (broken_log, phrase) in logs_against_the_rules.items():
    try:
      verify_marks_log_entries_form_an_unbroken_chain_or_raise(broken_log, keys, list_for_the_log)
    except PublicLogChainBroken as problem:
      require_that(phrase in str(problem), f"the log with {description!r} was refused, but not in the words {phrase!r}", str(problem))
    else:
      raise AssertionError(f"a log in which {description} was accepted")
  require_that(verify_marks_log_entries_form_an_unbroken_chain_or_raise(make_log_entries_from_records(records), keys, list_for_the_log) == entries[-1]["entry_hash"],
               "control: a log made again from the same records (with the same hashes) was not accepted")
  print(f"      the log: an undamaged log is accepted; {len(damaged_logs)} damaged logs (an entry dropped, repeated, swapped, a hash, a previous hash, a count, a sequence number, members too many or missing, a "
        f"record signed by another key) and {len(logs_against_the_rules)} logs made with the publisher's own key against the rules (a version jump, time going backwards, a re-issue that changes the root, "
        "another list) are all refused")
  move_the_clock_to_the_start_of_the_world(world)
  evidence["defective_lists_found"] = len(defects)
  evidence["damaged_logs_refused"] = len(damaged_logs) + len(logs_against_the_rules)


# ==========================================================================================================================================================================
# Check 9

class RawAnswer(NamedTuple):
  status_code: int
  headers: Dict[str, str]
  body_octets: bytes


def send_a_raw_request(base_url: str, method: str, path_and_query: str, headers: Optional[Dict[str, str]] = None, body_octets: Optional[bytes] = None, send_no_content_length: bool = False,
                       content_length_to_declare: Optional[str] = None) -> RawAnswer:
  """A request made with http.client, so that a gate can send what the library's client never sends: no Content-Length, a malformed one, a wrong method."""
  parts = urllib.parse.urlsplit(base_url)
  connection = http.client.HTTPConnection(parts.hostname, parts.port, timeout=30)
  try:
    connection.putrequest(method, path_and_query, skip_accept_encoding=True)
    for name, value in (headers or {}).items():
      connection.putheader(name, value)
    if not send_no_content_length:
      connection.putheader("Content-Length", content_length_to_declare if content_length_to_declare is not None else str(0 if body_octets is None else len(body_octets)))
    connection.endheaders(body_octets if body_octets is not None else None)
    response = connection.getresponse()
    return RawAnswer(response.status, {name.lower(): value for name, value in response.getheaders()}, response.read())
  finally:
    connection.close()


def post_json_text_raw(base_url: str, path: str, body_text: str, content_type: str = "application/json") -> RawAnswer:
  return send_a_raw_request(base_url, "POST", path, {"Content-Type": content_type}, body_text.encode("utf-8"))


class TransportThatAsksForAnotherListThanTheCallerNamed(UrllibHttpTransport):
  """A misrouting (or lying) path between a client and the publisher: whatever list the caller names, the request that goes out names `list_that_is_asked_for_instead`. The publisher's answer is
  genuine and properly signed, but it is about another list than the one that the caller asked about."""

  def __init__(self, list_that_the_caller_names: str, list_that_is_asked_for_instead: str) -> None:
    super().__init__(allow_plain_http_for_testing=True)
    self._encoded_list_that_the_caller_names = urllib.parse.quote(list_that_the_caller_names, safe="")
    self._encoded_list_that_is_asked_for_instead = urllib.parse.quote(list_that_is_asked_for_instead, safe="")

  def send_request(self, method, absolute_url, headers, body_octets):
    if self._encoded_list_that_the_caller_names not in absolute_url:
      raise AssertionError("the gate's misrouting transport did not find the list name in the URL: the client builds its URLs in another way than the gate assumes")
    return super().send_request(method, absolute_url.replace(self._encoded_list_that_the_caller_names, self._encoded_list_that_is_asked_for_instead), headers, body_octets)


def check_9_the_http_interface(world, evidence):
  move_the_clock_to_the_start_of_the_world(world)
  secrets = world.agent_secrets
  publisher = world.mark_publisher
  list_name = make_a_fresh_marks_list(world, "c4-3-http", "bad")
  encoded_list_name = urllib.parse.quote(list_name, safe="")
  with helpers.RunningMarkPublisherService(world) as service:
    client = service.make_client()
    base_url = service.base_url
    first = world.make_signed_mark(SHOP_A, secrets[0], 2, "spam")
    receipt = client.post_mark(list_name, first.mark_as_json)
    require_that(receipt.mark_was_new is True and receipt.position == 0 and receipt.list_version == 2 and receipt.mark_digest_hexadecimal == make_the_digest_of_a_mark_by_hand(first.mark_as_json),
                 "the receipt of the first mark is not new, at position 0 of version 2, with the hand-written digest", str(receipt))
    raw_first = post_json_text_raw(base_url, "/airs-zkpr/v1/marks", json.dumps({"list": list_name, "mark": first.mark_as_json}))
    require_that(raw_first.status_code == 200 and json.loads(raw_first.body_octets)["list_version"] == 2, "the identical mark again over HTTP is not 200 with the same version", str(raw_first))
    second = world.make_signed_mark(SHOP_A, secrets[1], 3, "spam")
    raw_second = post_json_text_raw(base_url, "/airs-zkpr/v1/marks", json.dumps({"list": list_name, "mark": second.mark_as_json}))
    require_that(raw_second.status_code == 201 and json.loads(raw_second.body_octets)["position"] == 1, "a new mark over HTTP is not 201 at position 1", str(raw_second))
    print("      the client posts a mark (new, position 0, version 2, the hand-written digest); the identical mark again is 200 and a new mark is 201")
    # every refusal has its documented status code and reason code (through the client and as raw HTTP)
    refused_offers: Dict[str, Tuple[Any, str]] = {
      "a heavier mark for the ticket": (world.make_signed_mark(SHOP_A, secrets[0], 9, "spam", challenge=first.challenge).mark_as_json, "mark_ticket_already_has_an_active_mark"),
      "a mark with a changed weight": (dict(first.mark_as_json, weight=7), "signature_invalid"),
      "a mark of an issuer without a key": (world.make_signed_mark(UNKNOWN_ISSUER, secrets[0], 2, "spam").mark_as_json, "issuer_unknown"),
      "shop-a marking a visit to shop-c": (world.make_signed_mark(SHOP_A, secrets[0], 2, "spam", scope_text=build_scope_string_from_origin_and_period_text(SHOP_C, "2026-11")).mark_as_json,
                                           "scope_is_not_the_issuers_own"),
      "a malformed mark": (dict(first.mark_as_json, ticket="0x00"), "mark_malformed"), "a good reason on a bad list": (world.make_signed_mark(SHOP_A, secrets[0], 2, "good-standing").mark_as_json,
                                                                                                                      "reason_not_for_this_list"),
      "weight 0": (world.make_signed_mark(SHOP_A, secrets[0], 0, "spam").mark_as_json, "weight_not_allowed"),
      "an expired mark": (world.make_signed_mark(SHOP_A, secrets[0], 2, "spam", expires_date_text="2027-01-01").mark_as_json, "mark_already_expired"),
      "an expiry in 500 days": (world.make_signed_mark(SHOP_A, secrets[0], 2, "spam", expires_date_text=date_text_of_unix_seconds(helpers.WORLD_CLOCK_UNIX_SECONDS + 500 * SECONDS_PER_DAY)).mark_as_json,
                                "expiry_too_far_in_the_future")}
    for description, (mark_offered, expected_reason_code) in refused_offers.items():
      try:
        client.post_mark(list_name, mark_offered)
      except MarkPublisherRefusedRequest as problem:
        require_that(problem.reason_code == expected_reason_code and problem.status_code == HTTP_STATUS_CODE_OF_EACH_MARK_REFUSAL[expected_reason_code],
                     f"{description!r} over HTTP: expected {HTTP_STATUS_CODE_OF_EACH_MARK_REFUSAL[expected_reason_code]} {expected_reason_code}", f"{problem.status_code} {problem.reason_code}")
      else:
        raise AssertionError(f"the publisher took {description!r} over HTTP")
    try:
      client.post_mark("https://registrar.example/marks/does-not-exist", first.mark_as_json)
    except MarkPublisherRefusedRequest as problem:
      require_that((problem.status_code, problem.reason_code) == (404, "list_unknown"), "an unknown list over HTTP is not 404 list_unknown", f"{problem.status_code} {problem.reason_code}")
    else:
      raise AssertionError("the publisher took a mark for an unknown list over HTTP")
    withdrawal = make_a_withdrawal(world, SHOP_A, first.mark_as_json)
    withdrawal_receipt = client.post_withdrawal(list_name, withdrawal)
    require_that(withdrawal_receipt.withdrawal_changed_the_list is True and withdrawal_receipt.list_version == 4, "the withdrawal over HTTP did not make version 4", str(withdrawal_receipt))
    require_that(client.post_withdrawal(list_name, withdrawal).withdrawal_changed_the_list is False, "the same withdrawal again over HTTP changed the list")
    try:
      client.post_mark(list_name, first.mark_as_json)
    except MarkPublisherRefusedRequest as problem:
      require_that((problem.status_code, problem.reason_code) == (409, "mark_was_withdrawn"), "a withdrawn mark offered over HTTP is not 409 mark_was_withdrawn", f"{problem.status_code} {problem.reason_code}")
    else:
      raise AssertionError("the publisher took a withdrawn mark over HTTP")
    for description, withdrawal_offered, expected_reason_code in (
        ("a withdrawal signed by shop-c", sign_withdrawal_of_one_mark_as_a_json_object(world.issuer_private_key_pem_by_origin[SHOP_C], parse_one_reputation_mark_from_a_json_value_strictly(second.mark_as_json),
                                                                                       int(world.clock())), "signature_invalid"),
        ("an unknown digest", dict(withdrawal, mark_digest="0" * 64), "mark_unknown"), ("a malformed withdrawal", dict(withdrawal, withdrawn_at=-1), "withdrawal_malformed"),
        ("a withdrawal dated a day ahead", make_a_withdrawal(world, SHOP_A, second.mark_as_json, int(world.clock()) + SECONDS_PER_DAY), "withdrawal_time_invalid")):
      try:
        client.post_withdrawal(list_name, withdrawal_offered)
      except MarkPublisherRefusedRequest as problem:
        require_that(problem.reason_code == expected_reason_code and problem.status_code == HTTP_STATUS_CODE_OF_EACH_WITHDRAWAL_REFUSAL[expected_reason_code],
                     f"{description!r} over HTTP: expected {HTTP_STATUS_CODE_OF_EACH_WITHDRAWAL_REFUSAL[expected_reason_code]} {expected_reason_code}", f"{problem.status_code} {problem.reason_code}")
      else:
        raise AssertionError(f"the publisher took {description!r} over HTTP")
    print(f"      {len(refused_offers) + 1} refused marks and {4 + 1} refused withdrawals over HTTP each give the documented status code and reason code; the withdrawal, its repeat and the replay of the mark "
          "behave as in the library")
    # reading
    listing = client.fetch_marks_lists_listing()
    line = next(item for item in listing["marks_lists"] if item["list_name"] == list_name)
    require_that(listing["publisher_public_key"] == world.mark_publisher_public_key_hexadecimal and line["list_version"] == 4 and line["mark_count"] == 1 and line["list_kind"] == "bad"
                 and line["marks_tree_depth"] == 4, "the listing does not show the publisher's key and the list at version 4 with 1 bad mark at depth 4", str(line))
    current = client.fetch_signed_marks_root_records(list_name)
    require_that(len(current) == 1 and current[0]["list_version"] == 4, "the current signed root is not exactly one record at version 4")
    history = client.fetch_signed_marks_root_records(list_name, 0)
    require_that([record["list_version"] for record in history] == [1, 2, 3, 4], "the history of signed roots is not the versions 1 to 4, oldest first", str([record["list_version"] for record in history]))
    text_of_version_2 = client.fetch_published_marks_list_text(list_name, 2)
    require_that(text_of_version_2 == publisher.get_published_marks_list_text(list_name, 2) and len(parse_published_marks_list_text(text_of_version_2).marks) == 1, "the file of version 2 over HTTP is not the stored one")
    entries = client.fetch_public_log_entries(list_name)
    require_that(len(entries) == 4 and len(client.fetch_public_log_entries(list_name, 2)) == 2, "the log over HTTP is not 4 entries (2 after the second)")
    verify_marks_log_entries_form_an_unbroken_chain_or_raise(entries, [world.mark_publisher_public_key_hexadecimal], list_name)
    record, text = client.fetch_newest_signed_marks_root_record_and_the_published_marks_list_text_of_the_same_version(list_name)
    require_that(decode_field_element_from_wire_text(record["root"], "root") == compute_root_of_the_marks_tree_of_marks(parse_published_marks_list_text(text).marks, 4) and record["list_version"] == 4,
                 "the newest record and the file of its version do not belong together")
    for description, request_path in (("a version that does not exist", f"/airs-zkpr/v1/published-marks-list?list={encoded_list_name}&version=99"),
                                      ("an unknown list", "/airs-zkpr/v1/published-marks-list?list=https%3A%2F%2Fnowhere.example%2Fx")):
      answer = send_a_raw_request(base_url, "GET", request_path)
      require_that(answer.status_code == 404, f"{description} is not 404", str(answer.status_code))
    answer = send_a_raw_request(base_url, "GET", "/airs-zkpr/v1/signed-marks-roots?list=https%3A%2F%2Fnowhere.example%2Fx")
    require_that(answer.status_code == 404 and json.loads(answer.body_octets)["error"] == "list_unknown", "the signed roots of an unknown list are not 404 list_unknown")
    print("      the client reads the listing (key, version, count, kind, depth), the current signed root, the history oldest first, an older file, the log (and the part after an entry, which verifies as a "
          "chain) and the newest record with the file of the same version; a version that does not exist and an unknown list are 404")
    # a client that trusts another key refuses every signed record
    other_key = helpers.ReputationWorld("c4_3_other_publisher_world", 2).mark_publisher_public_key_hexadecimal
    client_with_another_key = service.make_client([other_key])
    for description, call in (("the current signed root", lambda: client_with_another_key.fetch_signed_marks_root_records(list_name)),
                              ("the history", lambda: client_with_another_key.fetch_signed_marks_root_records(list_name, 0)),
                              ("the newest record and file", lambda: client_with_another_key.fetch_newest_signed_marks_root_record_and_the_published_marks_list_text_of_the_same_version(list_name))):
      try:
        call()
      except MarkPublisherAnswerNotTrusted:
        pass
      else:
        raise AssertionError(f"a client that trusts another publisher's key accepted {description}")
    print("      a client that trusts another publisher's key refuses the current signed root, the history and the newest record (MarkPublisherAnswerNotTrusted)")
    # a genuine, signed answer about ANOTHER list than the one that the client asked about is refused too
    misrouted_client = service.make_client(http_transport=TransportThatAsksForAnotherListThanTheCallerNamed(list_name, helpers.BAD_MARKS_LIST_NAME))
    for description, call in (("the current signed root", lambda: misrouted_client.fetch_signed_marks_root_records(list_name)),
                              ("the history", lambda: misrouted_client.fetch_signed_marks_root_records(list_name, 0)),
                              ("the newest record and file", lambda: misrouted_client.fetch_newest_signed_marks_root_record_and_the_published_marks_list_text_of_the_same_version(list_name))):
      try:
        call()
      except MarkPublisherAnswerNotTrusted:
        pass
      else:
        raise AssertionError(f"a client accepted {description} of another list than the one it asked about")
    require_that(len(service.make_client().fetch_signed_marks_root_records(helpers.BAD_MARKS_LIST_NAME)) == 1, "control: the other list of the misrouting test has no current signed root")
    print("      a genuine, properly signed answer about another list than the one asked about is refused by the client too (MarkPublisherAnswerNotTrusted)")
    # raw requests that the client never sends
    status_and_headers = {}
    for description, answer, expected_status, expected_error in (
        ("GET on the mark path", send_a_raw_request(base_url, "GET", "/airs-zkpr/v1/marks"), 405, "method_not_allowed"),
        ("POST on the listing", post_json_text_raw(base_url, "/airs-zkpr/v1/marks-lists", "{}"), 405, "method_not_allowed"),
        ("DELETE on the mark path", send_a_raw_request(base_url, "DELETE", "/airs-zkpr/v1/marks"), 405, "method_not_allowed"),
        ("an unknown path", send_a_raw_request(base_url, "GET", "/airs-zkpr/v1/agents"), 404, "path_unknown"), ("the root path", send_a_raw_request(base_url, "GET", "/"), 404, "path_unknown"),
        ("a body of another content type", post_json_text_raw(base_url, "/airs-zkpr/v1/marks", "{}", "text/plain"), 415, "content_type_not_json"),
        ("a body without Content-Length", send_a_raw_request(base_url, "POST", "/airs-zkpr/v1/marks", {"Content-Type": "application/json"}, None, send_no_content_length=True), 411, "content_length_required"),
        ("a malformed Content-Length", send_a_raw_request(base_url, "POST", "/airs-zkpr/v1/marks", {"Content-Type": "application/json"}, b"{}", content_length_to_declare="abc"), 400, "content_length_malformed"),
        ("a body of 9000 octets", post_json_text_raw(base_url, "/airs-zkpr/v1/marks", json.dumps({"list": list_name, "mark": "x" * 9000})), 413, "body_too_large"),
        ("a body that is not JSON", post_json_text_raw(base_url, "/airs-zkpr/v1/marks", "{not json"), 400, "body_not_json"),
        ("a body with the wrong members", post_json_text_raw(base_url, "/airs-zkpr/v1/marks", json.dumps({"list": list_name, "mark": first.mark_as_json, "agent": "x"})), 400, "body_malformed"),
        ("a body that is a list", post_json_text_raw(base_url, "/airs-zkpr/v1/marks", "[]"), 400, "body_malformed"),
        ("a body whose list is not a text", post_json_text_raw(base_url, "/airs-zkpr/v1/marks", json.dumps({"list": 7, "mark": first.mark_as_json})), 400, "body_malformed"),
        ("a query string on a POST", post_json_text_raw(base_url, "/airs-zkpr/v1/marks?x=1", "{}"), 400, "query_malformed"),
        ("the list parameter missing", send_a_raw_request(base_url, "GET", "/airs-zkpr/v1/published-marks-list"), 400, "query_malformed"),
        ("the list parameter twice", send_a_raw_request(base_url, "GET", f"/airs-zkpr/v1/published-marks-list?list={encoded_list_name}&list={encoded_list_name}"), 400, "query_malformed"),
        ("an unknown query parameter", send_a_raw_request(base_url, "GET", f"/airs-zkpr/v1/published-marks-list?list={encoded_list_name}&extra=1"), 400, "query_malformed"),
        ("a version that is not a plain number", send_a_raw_request(base_url, "GET", f"/airs-zkpr/v1/published-marks-list?list={encoded_list_name}&version=01"), 400, "query_malformed"),
        ("a negative version", send_a_raw_request(base_url, "GET", f"/airs-zkpr/v1/published-marks-list?list={encoded_list_name}&version=-1"), 400, "query_malformed"),
        ("a query on the listing", send_a_raw_request(base_url, "GET", "/airs-zkpr/v1/marks-lists?x=1"), 400, "query_malformed")):
      require_that(answer.status_code == expected_status, f"{description}: expected status {expected_status}", f"got {answer.status_code}: {answer.body_octets[:200]!r}")
      require_that(json.loads(answer.body_octets).get("error") == expected_error, f"{description}: expected the error {expected_error!r}", answer.body_octets[:200].decode("utf-8", "replace"))
      require_that(answer.headers.get("x-content-type-options") == "nosniff" and answer.headers.get("content-type", "").startswith("application/json"), f"{description}: the answer is not JSON with nosniff")
      status_and_headers[description] = answer.status_code
    print(f"      {len(status_and_headers)} requests that the client never sends (wrong methods, unknown paths, a body of another type, no or malformed length, 9000 octets, not JSON, wrong members, "
          "query strings) each get their own status and error code, as JSON")
    # public reads are open to browsers; posts are not; options
    public_read = send_a_raw_request(base_url, "GET", f"/airs-zkpr/v1/signed-marks-roots?list={encoded_list_name}")
    file_read = send_a_raw_request(base_url, "GET", f"/airs-zkpr/v1/published-marks-list?list={encoded_list_name}")
    post_answer = post_json_text_raw(base_url, "/airs-zkpr/v1/marks", json.dumps({"list": list_name, "mark": second.mark_as_json}))
    require_that(public_read.headers.get("access-control-allow-origin") == "*" and file_read.headers.get("access-control-allow-origin") == "*", "a public read does not carry Access-Control-Allow-Origin: *")
    require_that("access-control-allow-origin" not in post_answer.headers and post_answer.headers.get("cache-control") == "no-store", "a POST answer is open to browsers or may be cached")
    options_answer = send_a_raw_request(base_url, "OPTIONS", "/airs-zkpr/v1/marks-lists")
    require_that(options_answer.status_code == 200 and "GET" in options_answer.headers.get("access-control-allow-methods", "") and "POST" not in options_answer.headers.get("access-control-allow-methods", ""),
                 "OPTIONS on a public read does not allow GET only")
    require_that(send_a_raw_request(base_url, "OPTIONS", "/airs-zkpr/v1/marks").status_code == 405, "OPTIONS on the mark path is not refused: a browser must not be invited to post")
    print("      public reads carry Access-Control-Allow-Origin: *; a POST answer does not and is not cacheable; OPTIONS allows GET on the public paths and is refused on the mark path")
    # simultaneous requests: one winner, decided one after the other
    concurrent_list = make_a_fresh_marks_list(world, "c4-3-http-concurrent", "bad")
    same_mark = world.make_signed_mark(SHOP_A, secrets[2], 2, "spam")
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
      receipts = list(pool.map(lambda _index: service.make_client().post_mark(concurrent_list, same_mark.mark_as_json), range(8)))
    require_that(sum(1 for item in receipts if item.mark_was_new) == 1 and sum(1 for item in receipts if not item.mark_was_new) == 7, "8 simultaneous posts of one mark did not make exactly one new mark",
                 str([item.mark_was_new for item in receipts]))
    base_mark = world.make_signed_mark(SHOP_A, secrets[3], 1, "spam")
    competing = [base_mark] + [world.make_signed_mark(SHOP_A, secrets[3], weight, "spam", challenge=base_mark.challenge) for weight in range(2, 9)]
    require_that(len({item.ticket for item in competing}) == 1 and len({item.mark_as_json["weight"] for item in competing}) == 8, "control: the 8 competing marks are not 8 different marks for one ticket")

    def post_and_report(mark: helpers.MarkMadeForTheTest) -> str:
      try:
        service.make_client().post_mark(concurrent_list, mark.mark_as_json)
        return "taken"
      except MarkPublisherRefusedRequest as problem:
        return problem.reason_code

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
      verdicts = list(pool.map(post_and_report, competing))
    require_that(verdicts.count("taken") == 1 and verdicts.count("mark_ticket_already_has_an_active_mark") == 7, "8 simultaneous different marks for one ticket did not make one mark and seven refusals", str(verdicts))
    final_marks = parse_published_marks_list_text(publisher.get_published_marks_list_text(concurrent_list)).marks
    require_that(len(final_marks) == 2 and len({mark.ticket for mark in final_marks}) == 2, "the list after the simultaneous posts does not hold exactly two marks with two tickets")
    print("      8 simultaneous posts of the same mark make one new mark and seven repeats; 8 simultaneous different marks for one ticket make one mark and seven refusals; "
          "the list ends with two marks on two tickets")
    # no answer mentions an agent
    texts = make_the_texts_of_every_public_surface_of_the_publisher(world, service)
    found = find_every_needle_in_the_texts({"an AIRS identifier": ["urn:aid:"], "the word agent": ["agent"], "the word account": ["account"]}, texts)
    require_that(not found, "an answer or a file of the HTTP interface names an agent or an account", str(found[:3]))
    print(f"      none of the {len(texts)} answers and files of the publisher mentions an AIRS identifier, an agent or an account")
  evidence["raw_requests_judged"] = len(status_and_headers)
  evidence["refused_marks_over_http"] = len(refused_offers) + 1
  move_the_clock_to_the_start_of_the_world(world)


# ==========================================================================================================================================================================
# Check 10

class TransportThatCountsItsRequestsAndCanBeCut(UrllibHttpTransport):
  """A path between a client and the publisher that counts every request that is tried and that the gate can cut: while it is cut, a request fails as a network failure does (OSError), so
  that 'the publisher is down' can be played without stopping the publisher."""

  def __init__(self) -> None:
    super().__init__(allow_plain_http_for_testing=True)
    self.number_of_requests_that_were_tried = 0
    self.the_publisher_cannot_be_reached = False

  def send_request(self, method, absolute_url, headers, body_octets):
    self.number_of_requests_that_were_tried += 1
    if self.the_publisher_cannot_be_reached:
      raise OSError("the gate has cut the connection to the publisher")
    return super().send_request(method, absolute_url, headers, body_octets)


def check_10_the_relying_partys_cache_of_signed_marks_roots(world, evidence):
  move_the_clock_to_the_start_of_the_world(world)
  start = helpers.WORLD_CLOCK_UNIX_SECONDS
  secrets = world.agent_secrets
  publisher = world.mark_publisher
  list_a = make_a_fresh_marks_list(world, "c4-3-cache-a", "bad")
  list_b = make_a_fresh_marks_list(world, "c4-3-cache-b", "good")
  window_in_seconds = 3600
  seconds_between_refreshes = 60

  def the_root_that_the_publisher_signed(list_name: str, list_version: int) -> int:
    records_of_that_version = [record for record in publisher.get_signed_marks_root_records_issued_at_or_after(list_name, 0) if record["list_version"] == list_version]
    require_that(records_of_that_version != [], f"the publisher's log has no record of version {list_version} of {list_name}")
    return decode_field_element_from_wire_text(records_of_that_version[-1]["root"], "root")

  def what_the_cache_must_serve(issue_time_by_list_and_version: Dict[Tuple[str, int], int]) -> Dict[Tuple[str, int], Tuple[int, int]]:
    """Written from the schedule of this check (the times at which the gate moved the clock before each change), with the roots that the publisher signed."""
    return {key: (issued_at, the_root_that_the_publisher_signed(*key)) for key, issued_at in issue_time_by_list_and_version.items()}

  def what_the_cache_serves(cache: TrustedMarksRootsCache) -> Dict[Tuple[str, int], Tuple[int, int]]:
    return {(item.list_name, item.list_version): (item.issued_at, item.root) for item in cache.get_trusted_signed_marks_roots()}

  with helpers.RunningMarkPublisherService(world) as service:
    transport = TransportThatCountsItsRequestsAndCanBeCut()
    cache = TrustedMarksRootsCache(service.make_client(http_transport=transport), [list_a, list_b], maximum_root_age_in_seconds=window_in_seconds,
                                   minimum_seconds_between_refreshes=seconds_between_refreshes, clock_returning_unix_seconds=world.clock)
    # the first call asks the publisher once for each list and serves what the publisher signed
    served = what_the_cache_serves(cache)
    require_that(transport.number_of_requests_that_were_tried == 2, "the first call did not ask the publisher exactly once for each of the two lists", str(transport.number_of_requests_that_were_tried))
    require_that(served == what_the_cache_must_serve({(list_a, 1): start, (list_b, 1): start}), "the first call did not serve the version 1 roots of both lists", str(served))
    # a mark is taken 30 s later: inside the minimum time between refreshes the cache does not ask again, so the new version is not yet seen
    world.clock.move_to(start + 30)
    publisher.accept_mark(list_a, world.make_signed_mark(SHOP_A, secrets[0], 2, "spam").mark_as_json)
    require_that(what_the_cache_serves(cache) == served and transport.number_of_requests_that_were_tried == 2,
                 "inside the minimum time between refreshes the cache asked the publisher again or changed what it serves", str(transport.number_of_requests_that_were_tried))
    require_that(what_the_cache_must_serve({(list_a, 1): start, (list_a, 2): start + 30, (list_b, 1): start}) != served, "control: the publisher holds nothing newer than the cache")
    # after the minimum time it asks again and serves every version that was issued within the window
    world.clock.move_to(start + seconds_between_refreshes)
    served = what_the_cache_serves(cache)
    require_that(transport.number_of_requests_that_were_tried == 4, "after the minimum time the cache did not ask the publisher once more for each list", str(transport.number_of_requests_that_were_tried))
    versions_of_the_early_schedule = {(list_a, 1): start, (list_a, 2): start + 30, (list_b, 1): start}
    require_that(served == what_the_cache_must_serve(versions_of_the_early_schedule), "after the minimum time the cache does not serve the three records that the publisher signed", str(served))
    print("      the first call asks once for each list; inside the minimum time it does not ask again and does not see the new version; after it, it asks and serves all three records of the window")
    # the publisher cannot be reached: the older roots keep being served, the failure is recorded, and the publisher is not asked again before the minimum time has passed
    transport.the_publisher_cannot_be_reached = True
    world.clock.move_to(start + 130)
    require_that(what_the_cache_serves(cache) == served, "while the publisher could not be reached the cache did not keep serving the older roots")
    require_that(transport.number_of_requests_that_were_tried == 5, "the cache did not try the publisher once when the minimum time had passed", str(transport.number_of_requests_that_were_tried))
    require_that(cache.last_refresh_failure_text is not None and cache.last_refresh_failure_text.startswith("OSError"), "the cache did not record the failure of the refresh", str(cache.last_refresh_failure_text))
    world.clock.move_to(start + 131)
    what_the_cache_serves(cache)
    require_that(transport.number_of_requests_that_were_tried == 5, "the cache asked a publisher that is down again inside the minimum time")
    world.clock.move_to(start + 130 + seconds_between_refreshes)
    require_that(what_the_cache_serves(cache) == served and transport.number_of_requests_that_were_tried == 6, "the cache did not try again, or did not keep serving, when the minimum time had passed",
                 str(transport.number_of_requests_that_were_tried))
    transport.the_publisher_cannot_be_reached = False
    world.clock.move_to(start + 130 + 2 * seconds_between_refreshes)
    served = what_the_cache_serves(cache)
    require_that(transport.number_of_requests_that_were_tried == 8 and served == what_the_cache_must_serve(versions_of_the_early_schedule), "after the publisher came back the cache did not refresh",
                 str(transport.number_of_requests_that_were_tried))
    require_that(cache.last_refresh_failure_text is None, "after the publisher came back and the cache refreshed, it still reports the failure of the earlier refresh", str(cache.last_refresh_failure_text))
    print("      with the publisher cut off the older roots are still served, the failure is recorded, and the publisher is asked again only when the minimum time has passed; "
          "once the publisher is back the failure is no longer reported")
    # a root that has aged out of the window is no longer served; a re-issued root of one version replaces the older record of that version
    world.clock.move_to(start + 250 + window_in_seconds + 100)
    served = what_the_cache_serves(cache)
    require_that(served == {}, "the cache serves roots that are older than the window", str(served))
    require_that(len(publisher.get_signed_marks_root_records_issued_at_or_after(list_a, 0)) == 2, "control: the publisher's log of list a does not hold both of its old records")
    world.clock.move_to(start + 3960)
    publisher.reissue_current_signed_marks_root(list_a)
    world.clock.move_to(start + 4000)
    publisher.reissue_current_signed_marks_root(list_a)
    publisher.maintain_marks_list(list_b)
    world.clock.move_to(start + 4020)
    served = what_the_cache_serves(cache)
    require_that(served == what_the_cache_must_serve({(list_a, 2): start + 4000, (list_b, 1): start + 4000}),
                 "the cache did not serve exactly the newest record of each version within the window (version 1 of list a is outside it; version 2 was issued at +3960 and again at +4000)", str(served))
    print("      a root older than the window is dropped; of the two records of one version within the window the newer one is served")
    # a client that trusts another publisher's key serves nothing; a cache that never fetched anything while the publisher is down raises
    other_publisher = world.make_another_mark_publisher_with_the_same_issuer_directory("publisher_of_the_cache_check")
    cache_that_trusts_another_key = TrustedMarksRootsCache(service.make_client([other_publisher.publisher_public_key_hexadecimal], TransportThatCountsItsRequestsAndCanBeCut()), [list_a],
                                                           maximum_root_age_in_seconds=window_in_seconds, minimum_seconds_between_refreshes=seconds_between_refreshes,
                                                           clock_returning_unix_seconds=world.clock)
    try:
      cache_that_trusts_another_key.get_trusted_signed_marks_roots()
    except MarkPublisherAnswerNotTrusted:
      pass
    else:
      raise AssertionError("a cache whose client trusts another publisher's key served roots signed by the genuine publisher")
    cut_transport = TransportThatCountsItsRequestsAndCanBeCut()
    cut_transport.the_publisher_cannot_be_reached = True
    cache_that_never_fetched = TrustedMarksRootsCache(service.make_client(http_transport=cut_transport), [list_a], maximum_root_age_in_seconds=window_in_seconds,
                                                      minimum_seconds_between_refreshes=seconds_between_refreshes, clock_returning_unix_seconds=world.clock)
    try:
      cache_that_never_fetched.get_trusted_signed_marks_roots()
    except OSError:
      pass
    else:
      raise AssertionError("a cache that has never fetched anything served an empty set while the publisher was down")
    print("      a cache whose client trusts another key refuses what the publisher signed; a cache that has never fetched anything raises when the publisher is down")
    evidence["requests_that_the_cache_tried"] = transport.number_of_requests_that_were_tried
  move_the_clock_to_the_start_of_the_world(world)


# ==========================================================================================================================================================================

# The checks in their order, each as (description, function(world, evidence)); the gate runs them in this order, and tools/mutation_checks_of_the_phase_4_gates.py runs them against
# deliberately broken copies of the library.
CHECKS = [
  ("every field of a mark is authenticated at intake -- six changed members, three false signatures, 43 malformed offers, weight 0, an issuer without a key, an unknown list; refusals leave nothing behind",
   check_1_every_field_of_a_mark_is_authenticated_at_intake),
  ("an issuer marks only its own scope -- shop-a for shop-c and shop-c for shop-a are refused although the signatures are valid", check_2_an_issuer_marks_only_its_own_scope),
  ("one active mark per ticket, the identical repeat, withdrawal, replay and correction -- the hand-written digest, the versions, the refusals of every withdrawal that is not right",
   check_3_one_active_mark_per_ticket_the_identical_repeat_withdrawal_replay_and_correction),
  ("bad and good marks are on separate lists -- the seven reasons, separate versions, roots and logs, a list's own maximum weight and longest lifetime", check_4_bad_and_good_marks_are_on_separate_lists),
  ("the signed marks root and the public log -- a version and a signed root for every change, every old version served, re-issue, an unbroken chain, separate formats",
   check_5_the_signed_marks_root_and_the_public_log),
  ("expiry, capacity and quota -- 00:00:00 UTC of the expires date, the sweep at intake, 400 days to the day, 16 places, a per-issuer quota", check_6_expiry_capacity_and_quota),
  ("the published list holds marks only -- no secret, list entry, identifier or the word agent anywhere in files, logs, answers or the database; no column that could hold an agent",
   check_7_the_published_list_holds_marks_only_and_no_agent_identifier_is_anywhere),
  ("the audit finds every planted defect -- 18 defective lists, three odd-looking ones that are fine, 17 broken logs and an undamaged one", check_8_the_audit_finds_every_planted_defect),
  ("the HTTP interface -- the client posts, withdraws and reads; documented status codes; raw requests that the client never sends; public reads and posts; simultaneous requests; no agent in any answer",
   check_9_the_http_interface),
  ("the relying party's cache of signed marks roots -- one request per list, the minimum time between refreshes, the older roots kept while the publisher is down, the window, the newest record of a "
   "version, another publisher's key, nothing fetched yet", check_10_the_relying_partys_cache_of_signed_marks_roots)]
if len(CHECKS) != NUMBER_OF_CHECKS:
  raise AssertionError("the list of checks and NUMBER_OF_CHECKS disagree")


def make_a_check_that_is_called_with_the_evidence_first_and_the_shared_material_second(check_that_takes_the_world_first):
  """The mutation tool and this gate's main() call check(evidence, shared_material); the checks above read more naturally with the world first."""
  return lambda evidence, material: check_that_takes_the_world_first(material, evidence)


CHECKS = [(description, make_a_check_that_is_called_with_the_evidence_first_and_the_shared_material_second(check)) for description, check in CHECKS]


def build_shared_material() -> helpers.ReputationWorld:
  """One world for all the checks: a real Mark Publisher, three issuers with their own keys, and six agents (each check makes the lists that it needs and sets the clock itself)."""
  return helpers.ReputationWorld(WORLD_SEED_TEXT, 6)


def main() -> None:
  started = time.monotonic()
  evidence: Dict[str, Any] = {"world_seed_text": WORLD_SEED_TEXT, "checks": {}}
  world = build_shared_material()
  for check_index, (description, check) in enumerate(CHECKS, start=1):
    print_check_banner(check_index, NUMBER_OF_CHECKS, description)
    evidence_of_this_check: Dict[str, Any] = {}
    check_started = time.monotonic()
    check(evidence_of_this_check, world)
    evidence_of_this_check["seconds"] = round(time.monotonic() - check_started, 1)
    evidence["checks"][str(check_index)] = evidence_of_this_check
    print(f"      PASS ({evidence_of_this_check['seconds']} s)")
  evidence["seconds_whole_gate"] = round(time.monotonic() - started, 1)
  toolchain.write_evidence_json("phase_c4_3_mark_publisher", evidence)
  print(f"      whole gate {evidence['seconds_whole_gate']} s")
  print("\n=== ALL PHASE 4 MARK PUBLISHER (C4.3) CHECKS PASS ===")


if __name__ == "__main__":
  main()
