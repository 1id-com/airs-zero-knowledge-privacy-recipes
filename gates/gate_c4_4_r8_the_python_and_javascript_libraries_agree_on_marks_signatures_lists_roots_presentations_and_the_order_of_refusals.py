"""Phase 4 gate C4.4 R8 "INVISIBLE REPUTATION" -- the Python library and the JavaScript library are one library: marks, signatures, withdrawals, dates, marks lists, signed marks roots,
presentations, and the order in which a verifier refuses. (This gate is the builder's addition to PHASE_GATES, as C3.4 is for R4: the project releases the interpreted Python library and
its JavaScript mirror together -- DECISIONS, the human's direction "a mirror version in TypeScript/JavaScript is built and released simultaneously".)
RUN PRECONDITIONS: `npm ci` done; project virtualenv python (.venv312/bin/python); parameters built (`make parameters`). Localhost files only; no network.

What is under test is the REAL libraries: both public APIs (real Groth16 proofs made by the Python prover and by the Node snarkjs worker, judged by the pure-Python verifier and by the Node
verifier), driven through tools/node_invisible_reputation_scenario_driver_for_the_javascript_gates.mjs, which only carries text to the public functions of the JavaScript library. The
expectations are written HERE, by hand, from the meaning of the contract and the draft (the digest of a mark, the days of a calendar, the totals that follow from the marks that this gate
makes, the order of the refusals in spec/error_codes.json); a disagreement between the libraries and an agreement on a wrong value both fail.

Checks -- GATED vs REPORTED:
   1. marks, signatures, withdrawals and dates are the same in both languages: GATED -- 24 marks signed in Python and 24 signed in JavaScript (random tickets, scopes with five kinds of period
      text, every reason of the catalogue, weights up to 255, five expiry dates) are read, rendered, identified (the SHA-256 that this gate writes out by hand) and checked by both
      languages, each signed mark verifies in the OTHER language, and under another issuer's key it does not; 56 tampered copies (each of the seven signed members changed) are refused by
      both; 47 malformed values are refused and 7 unusual-but-valid ones are read to the same rendering by both; withdrawals are signed in one language and checked in the other, 4 tampered
      withdrawals fail in both and 15 malformed ones are refused by both; 8 dates give the same instant (the hand-computed one) and 11 are refused by both; every reason is put on the same
      list by both, and a mark counts until 00:00:00 UTC of its date and not from that second on, in both.
   2. marks lists, roots and totals are the same in both languages: GATED -- 7 published marks lists (0, 1, 2, 5 and 16 marks at depth 4; 3 and 40 at depth 6; weights up to 255; issuers from
      the three shops and five more) give the same root, leaves, padding leaf, numbers of every mark, digests, padded issuer numbers, the same marks that the holder of a secret owns and
      the same total weight that counts, and the total equals the one that this gate adds up from the marks it made; the text of each list is the same after a round trip in both
      languages; 14 damaged list files are refused by both; the largest refuse_at of 14 tree depths (1 to 32, the deepest that the protocol supports) is 2^(8 + depth) - 1 in both (found by
      the first run of this gate: JavaScript shifted on 32 bits and gave 0 at depth 24; fixed).
   3. signed marks roots are the same in both languages: GATED -- 14 records (four list names, versions, counts, issue times, depths 1, 4, 6, 20, 21 and 32 -- the deepest tree that the
      protocol supports) are trusted by both with the same fields, and the same record with its members in another order is trusted by both; 40 cases that must not be trusted (38 records:
      each of the nine members changed after signing, each of the nine members missing, an extra member, not an object, a record signed by another publisher, a list root record offered as
      a marks root, and 15 records with a VALID signature over a value that breaks exactly one rule -- list name, list version, mark count above the capacity of the tree, issue time, tree depth
      0 and 33, root in upper case, of 63 digits and equal to the field prime, a publisher key of 31 octets or in upper case -- so that each rule is shown to refuse on its own; and 2 lists of
      trusted keys: the publisher's key written in upper case, and no key) are refused by both with the same error, and a marks root offered as a list root is refused by both. A hand-signed record
      of unchanged fields must equal the library's own (the control that the hand-written signed text is right).
   4. each language makes the same presentation and judges the other's: GATED -- the same agent (A0, total 2 against refuse_at 3) makes a presentation in Python and one in JavaScript for the
      same challenge: all members but the proof are equal, each proof is accepted by BOTH verifiers (real proofs, four verdicts).
   5. both verifiers refuse for the same first reason: GATED -- 53 variations of one honest presentation (37 with one thing changed, 15 with two things wrong at once so that the ORDER of
      the checks shows, and the honest one) are judged by both verifiers, each at a fresh server; both give the reason that this gate lists (the first failing check of
      spec/error_codes.json "verification_order"; the gate checks its own two-fault list against that order) and both accept the honest one.
   6. a challenge is spent only after the proof verifies, and the JavaScript challenge registry is atomic: GATED -- (a) at one server in each language a presentation with a changed ticket is
      refused as `proof_invalid`, the genuine presentation for the same challenge is then accepted, and its repeat is refused as `challenge_already_used`; (b) one honest presentation judged
      six times at the same moment by one JavaScript server (Promise.all) is accepted once and refused five times as `challenge_already_used`.

Artifact: evidence/phase_c4_4_python_and_javascript_agree_on_r8.json
Approximate runtime: about 40 seconds on the shared machine (3 real proofs, 122 verdicts on presentations -- 4 in check 4, 106 in check 5, 12 in check 6 -- and a few thousand small comparisons in
a handful of Node processes).
"""
import base64
import calendar
import copy
import hashlib
import json
import random
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, NamedTuple, Optional, Sequence, Tuple

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "python"))
sys.path.insert(0, str(PROJECT_ROOT / "tools"))
import dev_toolchain as toolchain  # noqa: E402
import phase4_gate_helpers as helpers  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.bn254_field_and_baby_jubjub_constants import BN254_SCALAR_FIELD_PRIME  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.hash_uses_with_domain_separation_labels import compute_interaction_ticket  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.mark_signatures_and_issuer_key_directories import (IssuerSignatureError, generate_issuer_signing_key_as_pkcs8_pem_text_and_public_jwk,  # noqa: E402
                                                                                                 mark_is_signed_by_one_of_the_issuers_public_keys, parse_one_withdrawal_from_a_json_value_strictly,
                                                                                                 sign_reputation_mark_of_one_visit_as_a_json_object, sign_withdrawal_of_one_mark_as_a_json_object,
                                                                                                 withdrawal_is_signed_by_one_of_the_issuers_public_keys)
from airs_zero_knowledge_privacy_recipes.core.protocol_conventions_and_encodings import (build_scope_string_from_origin_and_period_text,  # noqa: E402
                                                                                         convert_text_to_field_element_by_purpose, decode_field_element_from_wire_text,
                                                                                         encode_field_element_as_wire_text)
from airs_zero_knowledge_privacy_recipes.core.reputation_marks_and_published_marks_lists import (  # noqa: E402
  PublishedMarksList, MarkError, build_the_leaves_of_a_marks_tree_with_padding, compute_identity_of_a_mark_as_sha256_hexadecimal_of_its_signed_text, compute_leaf_of_the_numbers_of_a_mark,
  compute_root_of_the_marks_tree_of_marks, compute_the_largest_refuse_at_that_the_circuit_accepts, compute_the_padding_leaf, compute_total_weight_of_the_marks_that_count,
  convert_expires_date_text_to_unix_seconds_of_midnight_utc, convert_mark_to_the_numbers_the_circuit_reads, convert_trusted_issuer_origins_to_the_padded_issuer_numbers_of_the_circuit,
  decide_which_list_a_reason_belongs_to, find_the_marks_of_a_list_that_are_owned_by_the_holder_of_this_secret, mark_counts_at_this_moment, parse_one_reputation_mark_from_a_json_value_strictly,
  parse_published_marks_list_text, render_one_reputation_mark_as_a_json_object, render_published_marks_list_text)
from airs_zero_knowledge_privacy_recipes.core.signed_marks_root_records import (SignedMarksRootRecordError, create_signed_marks_root_record,  # noqa: E402
                                                                                trust_signed_marks_root, trust_signed_marks_roots)
from airs_zero_knowledge_privacy_recipes.core.signed_root_records import SignedRootRecordError, create_signed_root_record, trust_signed_list_root  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.single_use_challenge_registry import SingleUseChallengeRegistryHeldInProcessMemory  # noqa: E402

NUMBER_OF_CHECKS = 6
WORLD_SEED_TEXT = "c4_4_world"
SEED_OF_THE_RANDOM_CASES = 20261224
SHOP_A, SHOP_C, SHOP_Z = helpers.ISSUER_ORIGIN_SHOP_A, helpers.ISSUER_ORIGIN_SHOP_C, helpers.ISSUER_ORIGIN_SHOP_Z
SHOP_B = helpers.VERIFIER_ORIGIN_SHOP_B
BAD_REASONS_AS_THE_DRAFT_LISTS_THEM = ("payment-fraud", "abuse-of-service", "spam", "violated-terms", "chargeback")
GOOD_REASONS_AS_THE_DRAFT_LISTS_THEM = ("completed-transaction", "good-standing")
NAMES_OF_THE_EIGHT_MEMBERS_OF_A_MARK = ("ticket", "scope", "challenge", "weight", "reason", "issuer", "expires", "signature")
NAMES_OF_THE_SEVEN_SIGNED_MEMBERS_OF_A_MARK = NAMES_OF_THE_EIGHT_MEMBERS_OF_A_MARK[:-1]
PERIOD_TEXTS_OF_THE_RANDOM_MARKS = ("", "2026-11", "2027", "2026-12-16", "q4-2026")
EXPIRY_DATES_OF_THE_RANDOM_MARKS = ("2027-12-16", "2028-02-29", "2027-01-01", "2030-12-31", "2099-06-30")
A_LIST_OF_THE_PUBLISHER_THAT_IS_NOT_THE_BAD_LIST = helpers.GOOD_MARKS_LIST_NAME


def print_check_banner(check_index, check_count, description):
  print(f"[{check_index}/{check_count}] {description} ...")


def require_that(condition, description_of_what_must_hold, details=""):
  if not condition:
    raise AssertionError(f"{description_of_what_must_hold} {details}".strip())


def make_the_digest_of_a_mark_by_hand(mark_as_json: Dict[str, Any]) -> str:
  """SHA-256 of the signed text, written out by hand: the format line, then `name=value` for the seven signed members in the fixed order, each line ended by a line feed."""
  lines = ["airs-zkpr-mark-v1"] + [f"{name}={mark_as_json[name]}" for name in NAMES_OF_THE_SEVEN_SIGNED_MEMBERS_OF_A_MARK]
  return hashlib.sha256(("\n".join(lines) + "\n").encode("utf-8")).hexdigest()


def make_a_random_nonzero_field_element_wire_text(random_source: random.Random) -> str:
  return encode_field_element_as_wire_text(random_source.randrange(1, BN254_SCALAR_FIELD_PRIME))


# ==========================================================================================================================================================================
# The shared material: a world with real marks left through the real intake, and the real presentations that the later checks reuse

class Material(NamedTuple):
  world: helpers.ReputationWorld
  bad_snapshot: helpers.MarksSnapshot
  good_snapshot: helpers.MarksSnapshot
  presentations_that_a_later_check_reuses: Dict[str, Any]


def build_shared_material() -> Material:
  world = helpers.ReputationWorld(WORLD_SEED_TEXT, 6)
  secrets = world.agent_secrets
  for issuer, agent_index, weight, reason in ((SHOP_A, 0, 2, "payment-fraud"), (SHOP_Z, 0, 5, "abuse-of-service"), (SHOP_A, 1, 3, "spam"), (SHOP_C, 1, 1, "violated-terms"),
                                              (SHOP_A, 4, 4, "chargeback"), (SHOP_C, 1, 20, "completed-transaction"), (SHOP_A, 3, 10, "good-standing")):
    world.leave_mark(issuer, secrets[agent_index], weight, reason)
  return Material(world, world.snapshot_of(helpers.BAD_MARKS_LIST_NAME), world.snapshot_of(helpers.GOOD_MARKS_LIST_NAME), {})


def run_in_javascript(material: Material, steps: Sequence[Dict[str, Any]], **options: Any) -> List[Dict[str, Any]]:
  return helpers.run_reputation_scenario_in_javascript(material.world, steps, **options)


def describe_python_refusal(call_that_must_be_refused) -> Dict[str, Any]:
  """What the Python library does with a value: `{"ok": True, "value": ...}` or `{"ok": False, "error_name": <the class of the refusal>}`. Only the refusals that the library itself
  defines are caught: any other exception is a defect that must stop the gate."""
  try:
    return {"ok": True, "value": call_that_must_be_refused()}
  except (MarkError, IssuerSignatureError, SignedMarksRootRecordError, SignedRootRecordError) as problem:
    return {"ok": False, "error_name": type(problem).__name__}


# ==========================================================================================================================================================================
# Check 1: marks, signatures, withdrawals, dates

def make_the_random_fields_of_a_mark(random_source: random.Random, issuer_origin_text: str) -> Dict[str, Any]:
  scope_text = build_scope_string_from_origin_and_period_text(issuer_origin_text, random_source.choice(PERIOD_TEXTS_OF_THE_RANDOM_MARKS))
  return {"ticket_wire_text": make_a_random_nonzero_field_element_wire_text(random_source), "scope_text": scope_text, "challenge_wire_text": make_a_random_nonzero_field_element_wire_text(random_source),
          "weight": random_source.choice([1, 2, 3, 7, 100, 254, 255, random_source.randint(1, 255)]), "reason": random_source.choice(BAD_REASONS_AS_THE_DRAFT_LISTS_THEM + GOOD_REASONS_AS_THE_DRAFT_LISTS_THEM),
          "issuer_origin_text": issuer_origin_text, "expires_date_text": random_source.choice(EXPIRY_DATES_OF_THE_RANDOM_MARKS)}


def make_the_variants_of_a_mark_with_one_signed_member_changed(mark_as_json: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
  """Each of the seven signed members changed to another VALID value (so that reading the mark succeeds and only the signature can fail)."""
  other_origin = SHOP_Z if mark_as_json["issuer"] != SHOP_Z else SHOP_A
  other_reason = "spam" if mark_as_json["reason"] != "spam" else "chargeback"
  return {
    "ticket": dict(mark_as_json, ticket=encode_field_element_as_wire_text(decode_field_element_from_wire_text(mark_as_json["ticket"], "ticket") % (BN254_SCALAR_FIELD_PRIME - 1) + 1)),
    "scope": dict(mark_as_json, scope=build_scope_string_from_origin_and_period_text(other_origin, "2026-11")),
    "challenge": dict(mark_as_json, challenge=encode_field_element_as_wire_text(decode_field_element_from_wire_text(mark_as_json["challenge"], "challenge") % (BN254_SCALAR_FIELD_PRIME - 1) + 1)),
    "weight": dict(mark_as_json, weight=mark_as_json["weight"] - 1 if mark_as_json["weight"] > 1 else 2),
    "reason": dict(mark_as_json, reason=other_reason), "issuer": dict(mark_as_json, issuer=other_origin),
    "expires": dict(mark_as_json, expires="2027-12-17" if mark_as_json["expires"] != "2027-12-17" else "2027-12-18")}


def make_the_malformed_marks(honest: Dict[str, Any]) -> Dict[str, Any]:
  malformed: Dict[str, Any] = {"not an object: a list": [], "not an object: a text": "mark", "not an object: null": None, "not an object: a number": 12,
                               "an agent member added": dict(honest, agent="urn:aid:global:id-aaaaa-aaaaa-aaaaa-aaaaa"), "an empty object": {}}
  for name in NAMES_OF_THE_EIGHT_MEMBERS_OF_A_MARK:
    malformed[f"the member {name} missing"] = {key: value for key, value in honest.items() if key != name}
  malformed.update({
    "ticket in upper case": dict(honest, ticket="0x" + "A" * 64), "ticket with 63 digits": dict(honest, ticket="0x" + "a" * 63), "ticket of 0": dict(honest, ticket="0x" + "0" * 64),
    "ticket not below the field prime": dict(honest, ticket="0x" + format(BN254_SCALAR_FIELD_PRIME, "064x")), "ticket without the 0x": dict(honest, ticket="a" * 64),
    "challenge of 0": dict(honest, challenge="0x" + "0" * 64), "challenge that is a number": dict(honest, challenge=12345),
    "scope with an upper case origin": dict(honest, scope="airs-ticket-v1|https://SHOP-A.example|2026-11"), "scope that is not a scope string": dict(honest, scope="https://shop-a.example"),
    "scope that is a number": dict(honest, scope=7), "scope with a bar in the period": dict(honest, scope="airs-ticket-v1|https://shop-a.example|2026|11"),
    "reason outside the catalogue": dict(honest, reason="friendly"), "reason in upper case": dict(honest, reason="Spam"), "reason that is a number": dict(honest, reason=5),
    "issuer in upper case": dict(honest, issuer="https://Shop-A.example"), "issuer with a path": dict(honest, issuer="https://shop-a.example/x"),
    "expires that is not a date": dict(honest, expires="2027-13-40"), "expires without leading zeros": dict(honest, expires="2027-1-1"), "expires that is a number": dict(honest, expires=20271216),
    "expires before 1970": dict(honest, expires="1969-12-31"), "expires on a day that does not exist": dict(honest, expires="2027-02-29"),
    "signature of 3 octets": dict(honest, signature=base64.b64encode(b"abc").decode("ascii")), "signature of 100 octets": dict(honest, signature=base64.b64encode(b"x" * 100).decode("ascii")),
    # 70 octets always make base64 text that ends in two padding characters, so these texts are the same on every run (a real signature varies in length from run to run)
    "signature without base64 padding": dict(honest, signature=base64.b64encode(b"\x42" * 70).decode("ascii").rstrip("=")),
    "signature that is not base64": dict(honest, signature="not base64 at all!!"), "signature that is a number": dict(honest, signature=5),
    "weight 256": dict(honest, weight=256), "weight -1": dict(honest, weight=-1), "weight 1.5": dict(honest, weight=1.5), "weight as text": dict(honest, weight="3"),
    "weight true": dict(honest, weight=True), "weight null": dict(honest, weight=None), "weight 2^64": dict(honest, weight=2 ** 64)})
  return malformed


def make_the_unusual_but_valid_marks(honest: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
  """Values that a strict reader accepts (they are not signed for these values: only the reading is compared)."""
  return {"weight 0": dict(honest, weight=0), "weight 1": dict(honest, weight=1), "weight 255": dict(honest, weight=255), "a weight written as 3.0": dict(honest, weight=3.0),
          "a scope with an empty period": dict(honest, scope=build_scope_string_from_origin_and_period_text(SHOP_A, "")), "a leap day": dict(honest, expires="2028-02-29"),
          "the first day of the epoch": dict(honest, expires="1970-01-01")}


def hand_written_unix_seconds_of_midnight_utc(date_text: str) -> int:
  year, month, day = (int(part) for part in date_text.split("-"))
  return calendar.timegm((year, month, day, 0, 0, 0))


DATES_THAT_MUST_GIVE_THE_SAME_INSTANT = ("2027-12-16", "2028-02-29", "1970-01-01", "1970-01-02", "2000-02-29", "2100-03-01", "9999-12-31", "2027-01-01")
DATES_THAT_MUST_BE_REFUSED = ("2027-02-29", "2027-04-31", "2027-13-01", "2027-00-10", "2027-1-1", "27-01-01", "2027-01-01T00:00:00Z", "", " 2027-01-01", "1969-12-31", "2027/01/01")


def check_1_marks_signatures_withdrawals_and_dates_are_the_same_in_both_languages(material: Material, evidence: Dict[str, Any]) -> None:
  world = material.world
  random_source = random.Random(SEED_OF_THE_RANDOM_CASES + 1)
  issuer_origins = (SHOP_A, SHOP_C, SHOP_Z)
  number_per_language = 24
  fields_of_all_marks = [make_the_random_fields_of_a_mark(random_source, issuer_origins[number % 3]) for number in range(2 * number_per_language)]
  fields_for_python, fields_for_javascript = fields_of_all_marks[:number_per_language], fields_of_all_marks[number_per_language:]
  python_marks = [sign_reputation_mark_of_one_visit_as_a_json_object(world.issuer_private_key_pem_by_origin[fields["issuer_origin_text"]], **fields) for fields in fields_for_python]
  jwk_of = world.issuer_public_jwk_by_origin

  def python_checks_signature(mark_as_json: Dict[str, Any], issuer_origin_whose_key_is_used: str) -> bool:
    return mark_is_signed_by_one_of_the_issuers_public_keys(parse_one_reputation_mark_from_a_json_value_strictly(mark_as_json), [jwk_of[issuer_origin_whose_key_is_used]])

  honest = python_marks[0]
  malformed = make_the_malformed_marks(honest)
  unusual = make_the_unusual_but_valid_marks(honest)
  python_withdrawals_by_index = {number: sign_withdrawal_of_one_mark_as_a_json_object(world.issuer_private_key_pem_by_origin[python_marks[number]["issuer"]],
                                                                                    parse_one_reputation_mark_from_a_json_value_strictly(python_marks[number]), 1_800_000_000 + number)
                                 for number in range(6)}
  malformed_withdrawals = make_the_malformed_withdrawals(python_withdrawals_by_index[0])
  tampered_python_marks = {(number, member): variant for number in range(4) for member, variant in make_the_variants_of_a_mark_with_one_signed_member_changed(python_marks[number]).items()}

  # ---- the first JavaScript process: signs 24 marks, reads and checks the Python marks, reads the strange values, checks the Python withdrawals, signs withdrawals, reads the dates
  first_steps: List[Dict[str, Any]] = []
  for number, fields in enumerate(fields_for_javascript):
    first_steps.append({"name": f"js signs mark {number}", "action": "sign_mark", "issuer_private_key_pem": world.issuer_private_key_pem_by_origin[fields["issuer_origin_text"]], "fields": fields})
  for number, mark in enumerate(python_marks):
    issuer = mark["issuer"]
    other_issuer = issuer_origins[(issuer_origins.index(issuer) + 1) % 3]
    first_steps.append({"name": f"js reads python mark {number}", "action": "parse_mark", "mark": mark})
    first_steps.append({"name": f"js checks python mark {number} under its issuer's key", "action": "check_mark_signature", "mark": mark, "issuer_public_jwks": [jwk_of[issuer]]})
    first_steps.append({"name": f"js checks python mark {number} under another issuer's key", "action": "check_mark_signature", "mark": mark, "issuer_public_jwks": [jwk_of[other_issuer]]})
  for (number, member), variant in tampered_python_marks.items():
    first_steps.append({"name": f"js checks python mark {number} with its {member} changed", "action": "check_mark_signature", "mark": variant, "issuer_public_jwks": [jwk_of[python_marks[number]["issuer"]]]})
  for description, value in malformed.items():
    first_steps.append({"name": f"js reads malformed: {description}", "action": "parse_mark", "mark": value})
  for description, value in unusual.items():
    first_steps.append({"name": f"js reads unusual: {description}", "action": "parse_mark", "mark": value})
  for number, withdrawal in python_withdrawals_by_index.items():
    first_steps.append({"name": f"js checks python withdrawal {number}", "action": "check_withdrawal_signature", "withdrawal": withdrawal, "issuer_public_jwks": [jwk_of[python_marks[number]["issuer"]]]})
  tampered_withdrawals = make_the_tampered_withdrawals(python_withdrawals_by_index[0], python_marks[0]["issuer"])
  for description, value in tampered_withdrawals.items():
    first_steps.append({"name": f"js checks tampered withdrawal: {description}", "action": "check_withdrawal_signature", "withdrawal": value, "issuer_public_jwks": [jwk_of[python_marks[0]["issuer"]]]})
  for description, value in malformed_withdrawals.items():
    first_steps.append({"name": f"js reads malformed withdrawal: {description}", "action": "check_withdrawal_signature", "withdrawal": value, "issuer_public_jwks": [jwk_of[python_marks[0]["issuer"]]]})
  for number in range(6):
    first_steps.append({"name": f"js signs a withdrawal of python mark {number}", "action": "sign_withdrawal", "issuer_private_key_pem": world.issuer_private_key_pem_by_origin[python_marks[number]["issuer"]],
                        "mark": python_marks[number], "withdrawn_at_unix_seconds": 1_800_000_100 + number})
  for date_text in DATES_THAT_MUST_GIVE_THE_SAME_INSTANT + DATES_THAT_MUST_BE_REFUSED:
    first_steps.append({"name": f"js reads the date {date_text!r}", "action": "expires_to_unix", "expires_date_text": date_text})
  for reason in BAD_REASONS_AS_THE_DRAFT_LISTS_THEM + GOOD_REASONS_AS_THE_DRAFT_LISTS_THEM + ("friendly", "Spam", ""):
    first_steps.append({"name": f"js puts the reason {reason!r} on a list", "action": "list_kind_of_reason", "reason": reason})
  for number, mark in enumerate(python_marks[:6]):
    for now in (hand_written_unix_seconds_of_midnight_utc(mark["expires"]) - 1, hand_written_unix_seconds_of_midnight_utc(mark["expires"]), hand_written_unix_seconds_of_midnight_utc(mark["expires"]) + 1):
      first_steps.append({"name": f"js asks whether python mark {number} counts at {now}", "action": "mark_counts_at", "mark": mark, "now_unix_seconds": now})
  first_outcomes = run_in_javascript(material, first_steps)
  outcome_by_name = {outcome["name"]: outcome for outcome in first_outcomes}
  require_that(len(outcome_by_name) == len(first_steps), "two steps of the first JavaScript run have the same name")

  javascript_marks = []
  for number, fields in enumerate(fields_for_javascript):
    outcome = outcome_by_name[f"js signs mark {number}"]
    require_that(outcome["ok"] is True, f"the JavaScript signer refused to sign mark {number}", str(outcome))
    javascript_marks.append(outcome["mark"])

  # ---- the Python marks: read, rendered, identified and checked the same by both languages
  for number, mark in enumerate(python_marks):
    python_rendering = render_one_reputation_mark_as_a_json_object(parse_one_reputation_mark_from_a_json_value_strictly(mark))
    javascript_reading = outcome_by_name[f"js reads python mark {number}"]
    require_that(javascript_reading["ok"] is True and javascript_reading["mark_as_rendered"] == python_rendering == mark and list(javascript_reading["mark_as_rendered"]) == list(NAMES_OF_THE_EIGHT_MEMBERS_OF_A_MARK),
                 f"python mark {number} is not read and rendered identically by both languages (members in the order of Appendix A)", str(javascript_reading))
    digest_by_hand = make_the_digest_of_a_mark_by_hand(mark)
    parsed = parse_one_reputation_mark_from_a_json_value_strictly(mark)
    own_check = outcome_by_name[f"js checks python mark {number} under its issuer's key"]
    require_that(compute_identity_of_a_mark_as_sha256_hexadecimal_of_its_signed_text(parsed) == digest_by_hand and own_check["mark_digest"] == digest_by_hand,
                 f"the digest of python mark {number} is not the SHA-256 that this gate wrote out by hand in both languages", f"{digest_by_hand} {own_check.get('mark_digest')}")
    require_that(own_check["ok"] is True and own_check["signature_verifies"] is True and python_checks_signature(mark, mark["issuer"]) is True,
                 f"python mark {number} does not verify under its issuer's key in both languages")
    other_issuer = issuer_origins[(issuer_origins.index(mark["issuer"]) + 1) % 3]
    foreign_check = outcome_by_name[f"js checks python mark {number} under another issuer's key"]
    require_that(foreign_check["ok"] is True and foreign_check["signature_verifies"] is False and python_checks_signature(mark, other_issuer) is False,
                 f"python mark {number} verifies under another issuer's key in one of the languages")
  # ---- the marks that the JavaScript signer made (a second JavaScript process reads them, Python reads them here)
  second_steps: List[Dict[str, Any]] = []
  tampered_javascript_marks = {(number, member): variant for number in range(4) for member, variant in make_the_variants_of_a_mark_with_one_signed_member_changed(javascript_marks[number]).items()}
  for number, mark in enumerate(javascript_marks):
    second_steps.append({"name": f"js reads js mark {number}", "action": "parse_mark", "mark": mark})
    second_steps.append({"name": f"js checks js mark {number}", "action": "check_mark_signature", "mark": mark, "issuer_public_jwks": [jwk_of[mark["issuer"]]]})
  for (number, member), variant in tampered_javascript_marks.items():
    second_steps.append({"name": f"js checks js mark {number} with its {member} changed", "action": "check_mark_signature", "mark": variant, "issuer_public_jwks": [jwk_of[javascript_marks[number]["issuer"]]]})
  javascript_withdrawals = {}
  for number in range(6):
    outcome = outcome_by_name[f"js signs a withdrawal of python mark {number}"]
    require_that(outcome["ok"] is True, f"the JavaScript signer refused to sign a withdrawal of python mark {number}", str(outcome))
    javascript_withdrawals[number] = outcome["withdrawal"]
    second_steps.append({"name": f"js checks its own withdrawal {number}", "action": "check_withdrawal_signature", "withdrawal": outcome["withdrawal"], "issuer_public_jwks": [jwk_of[python_marks[number]["issuer"]]]})
  second_outcomes = {outcome["name"]: outcome for outcome in run_in_javascript(material, second_steps)}
  for number, mark in enumerate(javascript_marks):
    python_rendering = render_one_reputation_mark_as_a_json_object(parse_one_reputation_mark_from_a_json_value_strictly(mark))
    javascript_reading = second_outcomes[f"js reads js mark {number}"]
    require_that(javascript_reading["ok"] is True and javascript_reading["mark_as_rendered"] == python_rendering == mark, f"JavaScript mark {number} is not read and rendered identically by both languages")
    digest_by_hand = make_the_digest_of_a_mark_by_hand(mark)
    check = second_outcomes[f"js checks js mark {number}"]
    require_that(compute_identity_of_a_mark_as_sha256_hexadecimal_of_its_signed_text(parse_one_reputation_mark_from_a_json_value_strictly(mark)) == digest_by_hand and check["mark_digest"] == digest_by_hand,
                 f"the digest of JavaScript mark {number} is not the SHA-256 that this gate wrote out by hand in both languages")
    require_that(check["signature_verifies"] is True and python_checks_signature(mark, mark["issuer"]) is True, f"JavaScript mark {number} does not verify in both languages (signed in JavaScript)")
    require_that(mark["scope"] == fields_for_javascript[number]["scope_text"] and mark["weight"] == fields_for_javascript[number]["weight"] and mark["reason"] == fields_for_javascript[number]["reason"],
                 f"the JavaScript signer changed a member of mark {number}")
  # ---- the tampered marks: every one fails in both languages, for every signed member
  for (number, member), variant in tampered_python_marks.items():
    outcome = outcome_by_name[f"js checks python mark {number} with its {member} changed"]
    require_that(outcome["ok"] is True and outcome["signature_verifies"] is False and python_checks_signature(variant, python_marks[number]["issuer"]) is False,
                 f"python mark {number} with its {member} changed still verifies in one of the languages", str(outcome))
  for (number, member), variant in tampered_javascript_marks.items():
    outcome = second_outcomes[f"js checks js mark {number} with its {member} changed"]
    require_that(outcome["ok"] is True and outcome["signature_verifies"] is False and python_checks_signature(variant, javascript_marks[number]["issuer"]) is False,
                 f"JavaScript mark {number} with its {member} changed still verifies in one of the languages", str(outcome))
  print(f"      {len(python_marks)} marks signed in Python and {len(javascript_marks)} signed in JavaScript are read, rendered, identified (the hand-written SHA-256) and verified the same by both languages, "
        f"each under its issuer's key and not under another's; {len(tampered_python_marks) + len(tampered_javascript_marks)} copies with one signed member changed fail in both")
  # ---- malformed and unusual values
  for description, value in malformed.items():
    python_result = describe_python_refusal(lambda value=value: parse_one_reputation_mark_from_a_json_value_strictly(value))
    javascript_result = outcome_by_name[f"js reads malformed: {description}"]
    require_that(python_result == {"ok": False, "error_name": "MarkError"} and javascript_result["ok"] is False and javascript_result["error_name"] == "MarkError",
                 f"the malformed mark {description!r} is not refused with a MarkError by both languages", f"python {python_result}, javascript {javascript_result}")
  for description, value in unusual.items():
    python_result = describe_python_refusal(lambda value=value: render_one_reputation_mark_as_a_json_object(parse_one_reputation_mark_from_a_json_value_strictly(value)))
    javascript_result = outcome_by_name[f"js reads unusual: {description}"]
    require_that(python_result["ok"] is True and javascript_result["ok"] is True and python_result["value"] == javascript_result["mark_as_rendered"],
                 f"the unusual mark {description!r} is not read the same way by both languages", f"python {python_result}, javascript {javascript_result}")
  print(f"      {len(malformed)} malformed values are refused by both languages (MarkError) and {len(unusual)} unusual but valid values (weights 0, 1, 255 and 3.0, an empty period, a leap day, "
        "the first day of the epoch) are read to the same rendering")
  # ---- withdrawals
  for number, withdrawal in python_withdrawals_by_index.items():
    outcome = outcome_by_name[f"js checks python withdrawal {number}"]
    issuer_key = jwk_of[python_marks[number]["issuer"]]
    require_that(outcome["ok"] is True and outcome["signature_verifies"] is True and withdrawal_is_signed_by_one_of_the_issuers_public_keys(parse_one_withdrawal_from_a_json_value_strictly(withdrawal), [issuer_key]) is True,
                 f"the Python withdrawal {number} does not verify in both languages")
    require_that(withdrawal["mark_digest"] == make_the_digest_of_a_mark_by_hand(python_marks[number]) and withdrawal["issuer"] == python_marks[number]["issuer"],
                 f"the Python withdrawal {number} does not name the mark by the hand-written digest and its issuer")
    own = second_outcomes[f"js checks its own withdrawal {number}"]
    javascript_withdrawal = javascript_withdrawals[number]
    require_that(own["signature_verifies"] is True and withdrawal_is_signed_by_one_of_the_issuers_public_keys(parse_one_withdrawal_from_a_json_value_strictly(javascript_withdrawal), [issuer_key]) is True
                 and javascript_withdrawal["mark_digest"] == withdrawal["mark_digest"] and javascript_withdrawal["issuer"] == withdrawal["issuer"],
                 f"the JavaScript withdrawal {number} does not verify in both languages or names another mark than the Python one")
  for description, value in tampered_withdrawals.items():
    javascript_result = outcome_by_name[f"js checks tampered withdrawal: {description}"]
    python_verifies = withdrawal_is_signed_by_one_of_the_issuers_public_keys(parse_one_withdrawal_from_a_json_value_strictly(value), [jwk_of[python_marks[0]["issuer"]]])
    require_that(javascript_result["ok"] is True and javascript_result["signature_verifies"] is False and python_verifies is False, f"the tampered withdrawal {description!r} verifies in one of the languages")
  for description, value in malformed_withdrawals.items():
    python_result = describe_python_refusal(lambda value=value: parse_one_withdrawal_from_a_json_value_strictly(value))
    javascript_result = outcome_by_name[f"js reads malformed withdrawal: {description}"]
    require_that(python_result == {"ok": False, "error_name": "IssuerSignatureError"} and javascript_result["ok"] is False and javascript_result["error_name"] == "IssuerSignatureError",
                 f"the malformed withdrawal {description!r} is not refused with an IssuerSignatureError by both languages", f"python {python_result}, javascript {javascript_result}")
  print(f"      {len(python_withdrawals_by_index)} withdrawals signed in Python and {len(javascript_withdrawals)} in JavaScript verify in the other language; {len(tampered_withdrawals)} tampered ones fail in both; "
        f"{len(malformed_withdrawals)} malformed ones are refused by both")
  # ---- dates, reasons, the moment at which a mark stops counting
  for date_text in DATES_THAT_MUST_GIVE_THE_SAME_INSTANT:
    expected = hand_written_unix_seconds_of_midnight_utc(date_text)
    outcome = outcome_by_name[f"js reads the date {date_text!r}"]
    require_that(convert_expires_date_text_to_unix_seconds_of_midnight_utc(date_text) == expected and outcome["ok"] is True and outcome["unix_seconds"] == expected,
                 f"the date {date_text!r} does not give the hand-computed instant {expected} in both languages", str(outcome))
  for date_text in DATES_THAT_MUST_BE_REFUSED:
    python_result = describe_python_refusal(lambda date_text=date_text: convert_expires_date_text_to_unix_seconds_of_midnight_utc(date_text))
    outcome = outcome_by_name[f"js reads the date {date_text!r}"]
    require_that(python_result == {"ok": False, "error_name": "MarkError"} and outcome["ok"] is False and outcome["error_name"] == "MarkError", f"the date {date_text!r} is not refused with a MarkError by both languages",
                 f"python {python_result}, javascript {outcome}")
  for reason in BAD_REASONS_AS_THE_DRAFT_LISTS_THEM + GOOD_REASONS_AS_THE_DRAFT_LISTS_THEM:
    expected_kind = "bad" if reason in BAD_REASONS_AS_THE_DRAFT_LISTS_THEM else "good"
    outcome = outcome_by_name[f"js puts the reason {reason!r} on a list"]
    require_that(decide_which_list_a_reason_belongs_to(reason) == expected_kind and outcome["ok"] is True and outcome["list_kind"] == expected_kind, f"the reason {reason!r} is not on the {expected_kind} list in both languages")
  for reason in ("friendly", "Spam", ""):
    python_result = describe_python_refusal(lambda reason=reason: decide_which_list_a_reason_belongs_to(reason))
    outcome = outcome_by_name[f"js puts the reason {reason!r} on a list"]
    require_that(python_result == {"ok": False, "error_name": "MarkError"} and outcome["ok"] is False and outcome["error_name"] == "MarkError", f"the reason {reason!r} is not refused by both languages")
  for number, mark in enumerate(python_marks[:6]):
    midnight = hand_written_unix_seconds_of_midnight_utc(mark["expires"])
    parsed = parse_one_reputation_mark_from_a_json_value_strictly(mark)
    for now, expected_to_count in ((midnight - 1, True), (midnight, False), (midnight + 1, False)):
      outcome = outcome_by_name[f"js asks whether python mark {number} counts at {now}"]
      require_that(mark_counts_at_this_moment(parsed, now) is expected_to_count and outcome["counts"] is expected_to_count,
                   f"python mark {number} does not {'count' if expected_to_count else 'stop counting'} at {now} (its date's 00:00:00 UTC is {midnight}) in both languages")
  print(f"      {len(DATES_THAT_MUST_GIVE_THE_SAME_INSTANT)} dates give the hand-computed instant in both languages and {len(DATES_THAT_MUST_BE_REFUSED)} are refused by both; the seven reasons are on the same lists; "
        "a mark counts until 00:00:00 UTC of its date in both")
  evidence["marks_signed_in_python"], evidence["marks_signed_in_javascript"] = len(python_marks), len(javascript_marks)
  evidence["tampered_marks"] = len(tampered_python_marks) + len(tampered_javascript_marks)
  evidence["malformed_marks"], evidence["unusual_but_valid_marks"] = len(malformed), len(unusual)
  evidence["withdrawals_tampered"], evidence["withdrawals_malformed"] = len(tampered_withdrawals), len(malformed_withdrawals)
  evidence["dates_with_an_instant"], evidence["dates_refused"] = len(DATES_THAT_MUST_GIVE_THE_SAME_INSTANT), len(DATES_THAT_MUST_BE_REFUSED)


def make_the_tampered_withdrawals(honest_withdrawal: Dict[str, Any], issuer_of_the_withdrawal: str) -> Dict[str, Dict[str, Any]]:
  other_issuer = SHOP_Z if issuer_of_the_withdrawal != SHOP_Z else SHOP_A
  return {"another mark digest": dict(honest_withdrawal, mark_digest="ab" * 32), "another issuer": dict(honest_withdrawal, issuer=other_issuer),
          "another time": dict(honest_withdrawal, withdrawn_at=honest_withdrawal["withdrawn_at"] + 1),
          "a signature of 70 octets of 0x42": dict(honest_withdrawal, signature=base64.b64encode(b"\x42" * 70).decode("ascii"))}


def make_the_malformed_withdrawals(honest_withdrawal: Dict[str, Any]) -> Dict[str, Any]:
  malformed: Dict[str, Any] = {"not an object: a list": [], "not an object: a text": "withdrawal", "not an object: null": None, "an extra member": dict(honest_withdrawal, agent="x"), "an empty object": {}}
  for name in ("mark_digest", "issuer", "withdrawn_at", "signature"):
    malformed[f"the member {name} missing"] = {key: value for key, value in honest_withdrawal.items() if key != name}
  malformed.update({"digest in upper case": dict(honest_withdrawal, mark_digest="AB" * 32), "digest of 63 digits": dict(honest_withdrawal, mark_digest="a" * 63),
                    "issuer in upper case": dict(honest_withdrawal, issuer="https://Shop-A.example"), "time below zero": dict(honest_withdrawal, withdrawn_at=-1),
                    "time with a fraction": dict(honest_withdrawal, withdrawn_at=1.5), "time as text": dict(honest_withdrawal, withdrawn_at="1800000000")})
  return malformed


# ==========================================================================================================================================================================
# Check 2: marks lists, roots, totals

NUMBER_OF_ISSUER_SLOTS_OF_THE_CIRCUIT = 8


def check_2_marks_lists_roots_leaves_numbers_and_totals_are_the_same_in_both_languages(material: Material, evidence: Dict[str, Any]) -> None:
  world = material.world
  random_source = random.Random(SEED_OF_THE_RANDOM_CASES + 2)
  holder_secrets = list(world.agent_secrets) + [random_source.randrange(1, BN254_SCALAR_FIELD_PRIME) for _ in range(2)]
  extra_issuers = {f"https://issuer-{number}.example": generate_issuer_signing_key_as_pkcs8_pem_text_and_public_jwk()[0] for number in range(5)}
  key_pem_by_issuer = dict(world.issuer_private_key_pem_by_origin)
  key_pem_by_issuer.update(extra_issuers)
  origins_that_can_issue = [SHOP_A, SHOP_C, SHOP_Z] + list(extra_issuers)
  policies = [(SHOP_A,), (SHOP_A, SHOP_C), (SHOP_Z, SHOP_C, SHOP_A), tuple(origins_that_can_issue), (SHOP_B,)]
  require_that(len(origins_that_can_issue) == NUMBER_OF_ISSUER_SLOTS_OF_THE_CIRCUIT, "the policy with every issuer does not fill the 8 slots of the circuit")
  shapes = [(4, 0), (4, 1), (4, 2), (4, 5), (4, 16), (6, 3), (6, 40)]
  lists_made: List[Dict[str, Any]] = []
  for depth, count in shapes:
    marks_as_json: List[Dict[str, Any]] = []
    bookkeeping: List[Tuple[int, str, int]] = []   # (which holder, issuer, weight) of every mark, as this gate made it
    for _ in range(count):
      holder_index = random_source.randrange(len(holder_secrets))
      issuer = random_source.choice(origins_that_can_issue)
      weight = random_source.choice([1, 2, 3, 10, 100, 255, random_source.randint(1, 255)])
      scope_text = build_scope_string_from_origin_and_period_text(issuer, random_source.choice(PERIOD_TEXTS_OF_THE_RANDOM_MARKS))
      challenge = random_source.randrange(1, BN254_SCALAR_FIELD_PRIME)
      ticket = compute_interaction_ticket(convert_text_to_field_element_by_purpose("scope", scope_text), holder_secrets[holder_index], challenge)
      marks_as_json.append(sign_reputation_mark_of_one_visit_as_a_json_object(
        key_pem_by_issuer[issuer], ticket_wire_text=encode_field_element_as_wire_text(ticket), scope_text=scope_text, challenge_wire_text=encode_field_element_as_wire_text(challenge), weight=weight,
        reason=random_source.choice(BAD_REASONS_AS_THE_DRAFT_LISTS_THEM), issuer_origin_text=issuer, expires_date_text=random_source.choice(EXPIRY_DATES_OF_THE_RANDOM_MARKS)))
      bookkeeping.append((holder_index, issuer, weight))
    marks = [parse_one_reputation_mark_from_a_json_value_strictly(item) for item in marks_as_json]
    text = render_published_marks_list_text(PublishedMarksList(helpers.BAD_MARKS_LIST_NAME, 1 + count, marks))
    lists_made.append({"depth": depth, "count": count, "marks_as_json": marks_as_json, "marks": marks, "bookkeeping": bookkeeping, "text": text})
  holders_asked_about = [0, 1, 2, 6]
  steps: List[Dict[str, Any]] = []
  for list_number, made in enumerate(lists_made):
    steps.append({"name": f"list {list_number} round trip", "action": "render_marks_list", "marks_text": made["text"]})
    for holder_index in holders_asked_about:
      for policy_number, policy in enumerate(policies):
        steps.append({"name": f"list {list_number} holder {holder_index} policy {policy_number}", "action": "marks_list_facts", "marks_text": made["text"], "marks_tree_depth": made["depth"],
                      "secret_scalar_decimal_text": str(holder_secrets[holder_index]), "trusted_issuers": list(policy)})
  damaged_texts = make_the_damaged_marks_list_texts(lists_made[3])
  for description, text in damaged_texts.items():
    steps.append({"name": f"damaged: {description}", "action": "marks_list_facts", "marks_text": text, "marks_tree_depth": 4})
  depths_asked_about = [1, 2, 3, 4, 6, 8, 12, 16, 20, 22, 23, 24, 30, 32]  # 32 is the deepest tree that the protocol supports; JavaScript shifts on 32 bits, so 23 and 24 are the depths that matter
  for depth in depths_asked_about:
    steps.append({"name": f"largest refuse_at at depth {depth}", "action": "largest_refuse_at", "marks_tree_depth": depth})
  outcomes = {outcome["name"]: outcome for outcome in run_in_javascript(material, steps)}
  require_that(len(outcomes) == len(steps), "two steps of the lists run have the same name")
  number_of_facts_compared = 0
  for list_number, made in enumerate(lists_made):
    parsed_list = parse_published_marks_list_text(made["text"])
    require_that(render_published_marks_list_text(parsed_list) == made["text"] and outcomes[f"list {list_number} round trip"]["ok"] is True
                 and outcomes[f"list {list_number} round trip"]["rendered_text"] == made["text"], f"list {list_number} is not the same text after a round trip in both languages")
    marks_numbers = [convert_mark_to_the_numbers_the_circuit_reads(mark) for mark in parsed_list.marks]
    leaves_by_python = build_the_leaves_of_a_marks_tree_with_padding(parsed_list.marks, made["depth"])
    root_by_python = compute_root_of_the_marks_tree_of_marks(parsed_list.marks, made["depth"])
    digests_by_hand = [make_the_digest_of_a_mark_by_hand(item) for item in made["marks_as_json"]]
    for holder_index in holders_asked_about:
      secret = holder_secrets[holder_index]
      digests_of_the_holders_marks_by_hand = [digest for digest, (owner, _issuer, _weight) in zip(digests_by_hand, made["bookkeeping"]) if owner == holder_index]
      for policy_number, policy in enumerate(policies):
        facts = outcomes[f"list {list_number} holder {holder_index} policy {policy_number}"]
        require_that(facts["ok"] is True, f"the JavaScript library could not read list {list_number}", str(facts)[:400])
        padded_by_python = convert_trusted_issuer_origins_to_the_padded_issuer_numbers_of_the_circuit(policy)
        total_by_python = compute_total_weight_of_the_marks_that_count(marks_numbers, secret, padded_by_python)
        total_by_hand = sum(weight for owner, issuer, weight in made["bookkeeping"] if owner == holder_index and issuer in policy)
        require_that(total_by_python == total_by_hand and facts["total_weight_that_counts"] == str(total_by_hand),
                     f"list {list_number}, holder {holder_index}, policy {policy_number}: the total weight that counts is not the hand-added {total_by_hand} in both languages",
                     f"python {total_by_python}, javascript {facts['total_weight_that_counts']}")
        own_marks_by_python = [compute_identity_of_a_mark_as_sha256_hexadecimal_of_its_signed_text(mark) for mark in find_the_marks_of_a_list_that_are_owned_by_the_holder_of_this_secret(parsed_list, secret)]
        require_that(own_marks_by_python == digests_of_the_holders_marks_by_hand == facts["digests_of_the_agents_own_marks"],
                     f"list {list_number}, holder {holder_index}: the marks that the holder owns are not the ones this gate made for it in both languages")
        require_that(facts["issuer_numbers"] == [encode_field_element_as_wire_text(number) for number in padded_by_python], f"list {list_number}, policy {policy_number}: the padded issuer numbers differ")
        number_of_facts_compared += 1
    facts_of_the_list = outcomes[f"list {list_number} holder {holders_asked_about[0]} policy 0"]
    require_that(facts_of_the_list["marks_root"] == encode_field_element_as_wire_text(root_by_python), f"list {list_number}: the root of the marks tree differs between the languages")
    require_that(facts_of_the_list["leaves"] == [encode_field_element_as_wire_text(leaf) for leaf in leaves_by_python] and len(leaves_by_python) == (1 << made["depth"]),
                 f"list {list_number}: the leaves (marks and padding) differ between the languages, or the tree does not have 2^depth places")
    require_that(facts_of_the_list["padding_leaf"] == encode_field_element_as_wire_text(compute_the_padding_leaf()) and leaves_by_python[made["count"]:] == [compute_the_padding_leaf()] * ((1 << made["depth"]) - made["count"]),
                 f"list {list_number}: the padding leaf differs, or the places after the marks are not all the padding leaf")
    require_that(facts_of_the_list["mark_digests"] == digests_by_hand, f"list {list_number}: the mark digests differ from the hand-written SHA-256 values")
    require_that(facts_of_the_list["numbers_of_the_marks"] == [[encode_field_element_as_wire_text(value) for value in (numbers.scope_field_element, numbers.challenge_field_element, numbers.ticket_field_element,
                                                                                                                       numbers.issuer_field_element, numbers.weight)] for numbers in marks_numbers],
                 f"list {list_number}: the numbers of the marks differ between the languages")
    require_that(facts_of_the_list["leaves_of_the_numbers"] == [encode_field_element_as_wire_text(compute_leaf_of_the_numbers_of_a_mark(numbers)) for numbers in marks_numbers],
                 f"list {list_number}: the leaves of the numbers differ between the languages")
  print(f"      {len(lists_made)} marks lists (0, 1, 2, 5, 16 marks at depth 4; 3 and 40 at depth 6) give the same root, leaves, padding leaf, numbers and digests in both languages; {number_of_facts_compared} "
        "(holder, policy) pairs give the same issuer numbers, the same marks owned and the total that this gate adds up by hand; the text of every list survives a round trip in both")
  for description, text in damaged_texts.items():
    python_result = describe_python_refusal(lambda text=text: parse_published_marks_list_text(text))
    javascript_result = outcomes[f"damaged: {description}"]
    require_that(python_result == {"ok": False, "error_name": "MarkError"} and javascript_result["ok"] is False and javascript_result["error_name"] == "MarkError",
                 f"the damaged list file {description!r} is not refused with a MarkError by both languages", f"python {python_result}, javascript {javascript_result}")
  for depth in depths_asked_about:
    expected = (1 << (8 + depth)) - 1
    require_that(compute_the_largest_refuse_at_that_the_circuit_accepts(depth) == expected and outcomes[f"largest refuse_at at depth {depth}"]["largest_refuse_at"] == expected,
                 f"the largest refuse_at at depth {depth} is not 2^(8 + {depth}) - 1 = {expected} in both languages", str(outcomes[f"largest refuse_at at depth {depth}"]))
  print(f"      {len(damaged_texts)} damaged list files are refused by both languages; the largest refuse_at is 2^(8 + depth) - 1 in both for {len(depths_asked_about)} depths")
  evidence["marks_lists"] = len(lists_made)
  evidence["holder_policy_pairs_compared"] = number_of_facts_compared
  evidence["damaged_list_files"], evidence["depths_of_the_largest_refuse_at"] = len(damaged_texts), len(depths_asked_about)


def make_the_damaged_marks_list_texts(made_list: Dict[str, Any]) -> Dict[str, str]:
  document = json.loads(made_list["text"])
  honest_marks = document["marks"]
  damaged: Dict[str, str] = {
    "not JSON at all": "this is not json", "an empty text": "", "JSON but not an object": "[]", "trailing text after the JSON": made_list["text"].strip() + " extra",
    "another format": json.dumps(dict(document, format="airs-zkpr-published-list-v1")), "an extra member": json.dumps(dict(document, extra=1)),
    "a member missing": json.dumps({key: value for key, value in document.items() if key != "list_version"}), "a list name that is not a list name": json.dumps(dict(document, list_name="not a name")),
    "a version of 0.5": json.dumps(dict(document, list_version=0.5)), "a version as text": json.dumps(dict(document, list_version="1")), "a negative version": json.dumps(dict(document, list_version=-1)),
    "marks that are not a list": json.dumps(dict(document, marks="none")),
    "one mark that is null": json.dumps(dict(document, marks=honest_marks[:1] + [None] + honest_marks[2:])),
    "one mark with a weight of 256": json.dumps(dict(document, marks=[dict(honest_marks[0], weight=256)] + honest_marks[1:]))}
  return damaged


# ==========================================================================================================================================================================
# Check 3: signed marks roots

def sign_a_marks_root_record_by_hand_over_the_fields_exactly_as_given(signing_seed_hexadecimal: str, fields: Dict[str, Any]) -> Dict[str, Any]:
  """A record with a VALID signature over fields that may break a rule -- as a publisher that made a mistake, or somebody who holds its key, would sign it. A verifier that checks the signature
  FIRST would not need its other rules for such a record, so only this kind of record shows that each rule is checked on its own. The library's own create function refuses to sign a broken
  record, so the signed text is written here by hand from spec/protocol_conventions.json `signed_marks_root_record`: the format line, then `name=value` for list_name, list_version,
  mark_count, issued_at, tree_depth, root and publisher_public_key, in that order, every line ended by a line feed, as UTF-8. `publisher_public_key` is the key of the seed unless given."""
  private_key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(signing_seed_hexadecimal))
  members = {**fields}
  members.setdefault("publisher_public_key", private_key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex())
  signed_text = "airs-zkpr-signed-marks-root-v1\n" + "".join(f"{name}={members[name]}\n" for name in ("list_name", "list_version", "mark_count", "issued_at", "tree_depth", "root", "publisher_public_key"))
  return {"format": "airs-zkpr-signed-marks-root-v1", **members, "signature": private_key.sign(signed_text.encode("utf-8")).hex()}


def check_3_signed_marks_roots_are_the_same_in_both_languages(material: Material, evidence: Dict[str, Any]) -> None:
  world = material.world
  random_source = random.Random(SEED_OF_THE_RANDOM_CASES + 3)
  seed = world.mark_publisher_signing_seed_hexadecimal
  trusted_key = world.mark_publisher_public_key_hexadecimal
  other_seed = "07" * 32
  names_of_lists = (helpers.BAD_MARKS_LIST_NAME, helpers.GOOD_MARKS_LIST_NAME, "https://registrar.example/marks/other-list_2", "https://registry.example.org:8443/airs/marks/a-b")
  records_to_trust = []
  for number in range(12):
    depth = (1, 4, 6, 20)[number % 4]
    records_to_trust.append(create_signed_marks_root_record(
      seed, names_of_lists[number % 4], random_source.choice((1, 2, 17, 2 ** 31)), random_source.choice((0, 1, 1 << min(depth, 10))), random_source.choice((0, 1_800_000_000, 2 ** 40)), depth,
      random_source.randrange(0, BN254_SCALAR_FIELD_PRIME)))
  for depth in (21, 32):  # the protocol supports trees up to depth 32 (spec/protocol_conventions.json merkle_tree.maximum_supported_depth): both verifiers must trust the deepest one
    records_to_trust.append(create_signed_marks_root_record(seed, names_of_lists[depth % 4], 1, 3, 1_800_000_000, depth, random_source.randrange(0, BN254_SCALAR_FIELD_PRIME)))
  honest = records_to_trust[0]
  reordered = {name: honest[name] for name in reversed(list(honest))}
  list_root_record = create_signed_root_record(seed, helpers.BAD_MARKS_LIST_NAME, 3, 5, 1_800_000_000, 4, 12345)
  records_to_refuse: Dict[str, Any] = {}
  for member, replacement in (("list_name", "https://registrar.example/marks/other"), ("list_version", honest["list_version"] + 1), ("mark_count", honest["mark_count"] + 1), ("issued_at", honest["issued_at"] + 1),
                              ("tree_depth", honest["tree_depth"] + 1), ("root", encode_field_element_as_wire_text(decode_field_element_from_wire_text(honest["root"], "root") + 1)),
                              ("publisher_public_key", "ab" * 32), ("signature", ("0" if honest["signature"][0] != "0" else "1") + honest["signature"][1:]), ("format", "airs-zkpr-signed-marks-root-v2")):
    records_to_refuse[f"{member} changed after signing"] = dict(honest, **{member: replacement})
  for member in list(honest):
    records_to_refuse[f"the member {member} missing"] = {key: value for key, value in honest.items() if key != member}
  records_to_refuse.update({
    "an extra member": dict(honest, agent="x"), "not an object: a list": [], "not an object: null": None,
    "the key of another publisher with a signature of its own": create_signed_marks_root_record(other_seed, helpers.BAD_MARKS_LIST_NAME, 2, 1, 1_800_000_000, 4, 5),
    "a list root record offered as a marks root": list_root_record})
  # Each of these has a VALID signature over a value that breaks exactly one rule, so that only that rule can refuse it (see the helper above).
  fields_of_the_honest_record = {name: honest[name] for name in ("list_name", "list_version", "mark_count", "issued_at", "tree_depth", "root")}
  root_with_letters_in_its_digits = encode_field_element_as_wire_text(int("0a" + "bc" * 31, 16))
  require_that(root_with_letters_in_its_digits != "0x" + root_with_letters_in_its_digits[2:].upper(), "control: the root that this gate upper-cases has no letter to change")
  for description, changed_fields in (
      ("signed: list_name that is not a list name", {"list_name": "not a name"}), ("signed: list_version of -1", {"list_version": -1}), ("signed: list_version beyond 2^53", {"list_version": 2 ** 53 + 2}),
      ("signed: list_version of 3.5", {"list_version": 3.5}), ("signed: list_version as text", {"list_version": "3"}), ("signed: list_version true", {"list_version": True}),
      ("signed: mark_count above the capacity of the tree", {"mark_count": (1 << honest["tree_depth"]) + 1}), ("signed: issued_at of -1", {"issued_at": -1}),
      ("signed: tree_depth of 0", {"tree_depth": 0}), ("signed: tree_depth of 33, deeper than the protocol supports", {"tree_depth": 33}),
      ("signed: root in upper case", {"root": "0x" + root_with_letters_in_its_digits[2:].upper()}), ("signed: root of 63 digits", {"root": "0x" + "a" * 63}),
      ("signed: root that is the field prime itself", {"root": "0x" + BN254_SCALAR_FIELD_PRIME.to_bytes(32, "big").hex()}), ("signed: publisher_public_key of 31 octets", {"publisher_public_key": "ab" * 31}),
      ("signed: publisher_public_key in upper case", {"publisher_public_key": trusted_key.upper()})):
    records_to_refuse[description] = sign_a_marks_root_record_by_hand_over_the_fields_exactly_as_given(seed, {**fields_of_the_honest_record, **changed_fields})
  control_record = sign_a_marks_root_record_by_hand_over_the_fields_exactly_as_given(seed, fields_of_the_honest_record)
  require_that(control_record["signature"] == honest["signature"] and control_record["publisher_public_key"] == honest["publisher_public_key"],
               "control: the hand-signed record of unchanged fields is not the record that the library signed (the hand-written signed text is wrong)")
  require_that(len(records_to_refuse) == 38, "the list of records to refuse is not the 38 that the header of this gate promises", str(len(records_to_refuse)))
  # Two cases isolate the rule about the TEXT of the publisher's key: the key that the record carries is also the one that the verifier is told to trust, so that nothing but that rule can refuse it.
  trusted_keys_of_the_cases_that_differ = {"signed: publisher_public_key of 31 octets": ["ab" * 31], "signed: publisher_public_key in upper case": [trusted_key.upper()]}
  steps = [{"name": f"trust record {number}", "action": "trust_marks_root", "record": record, "trusted_keys": [trusted_key]} for number, record in enumerate(records_to_trust)]
  steps.append({"name": "trust the same record with its members in another order", "action": "trust_marks_root", "record": reordered, "trusted_keys": [trusted_key]})
  steps += [{"name": f"refuse: {description}", "action": "trust_marks_root", "record": record, "trusted_keys": trusted_keys_of_the_cases_that_differ.get(description, [trusted_key])}
            for description, record in records_to_refuse.items()]
  steps.append({"name": "refuse: the key is trusted only in upper case", "action": "trust_marks_root", "record": honest, "trusted_keys": [trusted_key.upper()]})
  steps.append({"name": "refuse: no key is trusted", "action": "trust_marks_root", "record": honest, "trusted_keys": []})
  steps.append({"name": "a marks root offered as a list root", "action": "verify", "server": "server for the confusion", "presentation": {}, "trusted_signed_list_root_records": [honest],
                "options": helpers.make_the_options_of_a_javascript_verifier_step(SHOP_B, [SHOP_A], 3, "0x" + "11" * 32)})
  outcomes = {outcome["name"]: outcome for outcome in run_in_javascript(material, steps)}
  for number, record in enumerate(records_to_trust + [reordered]):
    name = f"trust record {number}" if number < len(records_to_trust) else "trust the same record with its members in another order"
    trusted = trust_signed_marks_root(record, [trusted_key])
    expected = {"list_name": trusted.list_name, "list_version": trusted.list_version, "mark_count": trusted.mark_count, "issued_at": trusted.issued_at, "tree_depth": trusted.tree_depth,
                "root": encode_field_element_as_wire_text(trusted.root)}
    outcome = outcomes[name]
    require_that(outcome["ok"] is True and {key: outcome[key] for key in expected} == expected and expected["list_name"] == record["list_name"] and expected["list_version"] == record["list_version"]
                 and expected["mark_count"] == record["mark_count"] and expected["issued_at"] == record["issued_at"] and expected["tree_depth"] == record["tree_depth"] and expected["root"] == record["root"],
                 f"{name}: the two languages do not trust the record with the same fields (or not with the fields that were signed)", f"python {expected}, javascript {outcome}")
  for description, record in records_to_refuse.items():
    python_result = describe_python_refusal(lambda record=record, description=description: trust_signed_marks_root(record, trusted_keys_of_the_cases_that_differ.get(description, [trusted_key])))
    outcome = outcomes[f"refuse: {description}"]
    require_that(python_result == {"ok": False, "error_name": "SignedMarksRootRecordError"} and outcome["ok"] is False and outcome["error_name"] == "SignedMarksRootRecordError",
                 f"the record {description!r} is not refused with a SignedMarksRootRecordError by both languages", f"python {python_result}, javascript {outcome}")
  for name, trusted_keys in (("refuse: the key is trusted only in upper case", [trusted_key.upper()]), ("refuse: no key is trusted", [])):
    python_result = describe_python_refusal(lambda trusted_keys=trusted_keys: trust_signed_marks_root(honest, trusted_keys))
    require_that(python_result == {"ok": False, "error_name": "SignedMarksRootRecordError"} and outcomes[name]["ok"] is False and outcomes[name]["error_name"] == "SignedMarksRootRecordError",
                 f"{name}: not refused with a SignedMarksRootRecordError by both languages")
  python_confusion = describe_python_refusal(lambda: trust_signed_list_root(honest, [trusted_key]))
  javascript_confusion = outcomes["a marks root offered as a list root"]
  require_that(python_confusion == {"ok": False, "error_name": "SignedRootRecordError"} and javascript_confusion["ok"] is False and javascript_confusion["error_name"] == "SignedRootRecordError",
               "a marks root offered as a list root is not refused with a SignedRootRecordError by both languages", f"python {python_confusion}, javascript {javascript_confusion}")
  print(f"      {len(records_to_trust)} signed marks roots (four list names, depths 1, 4, 6, 20, 21 and 32) and one with its members in another order are trusted by both languages with the same fields; "
        f"{len(records_to_refuse) + 2} records that must not be trusted are refused by both with the same error; a marks root offered as a list root is refused by both")
  evidence["records_trusted"], evidence["records_refused"] = len(records_to_trust) + 1, len(records_to_refuse) + 2


# ==========================================================================================================================================================================
# Check 4: the same presentation from each language, judged by each language

class PolicyOfTheRelyingParty(NamedTuple):
  verifier_origin: str
  trusted_issuers: Tuple[str, ...]
  refuse_at: int


POLICY_OF_B = PolicyOfTheRelyingParty(SHOP_B, (SHOP_A, SHOP_C), 3)
AGENT_WITH_TOTAL_2_AT_B = 0


def judge_in_python(material: Material, presentation: Any, policy: PolicyOfTheRelyingParty, expected_challenge: Any, trusted_marks_root_records: Optional[Sequence[Dict[str, Any]]] = None,
                    **replacements: Any) -> Tuple[bool, Optional[str]]:
  records = [material.bad_snapshot.signed_marks_root_record] if trusted_marks_root_records is None else list(trusted_marks_root_records)
  replacements.setdefault("challenge_registry", SingleUseChallengeRegistryHeldInProcessMemory())
  result = helpers.verify_presentation_in_python(material.world, presentation, policy.verifier_origin, policy.trusted_issuers, policy.refuse_at, expected_challenge,
                                                trust_signed_marks_roots(records, [material.world.mark_publisher_public_key_hexadecimal]), **replacements)
  require_that(result.is_valid == (result.reason_for_rejection is None), "is_valid and the reason disagree in Python", str(result))
  return result.is_valid, result.reason_for_rejection


def get_the_honest_presentations(material: Material) -> Dict[str, Any]:
  """The presentations of agent 0 at B for ONE challenge, made by the Python prover and by the JavaScript prover (real proofs), and a third one for another challenge; made once."""
  reuse = material.presentations_that_a_later_check_reuses
  if "by_python" not in reuse:
    world = material.world
    challenge = helpers.make_fresh_challenge_wire_text()
    other_challenge = helpers.make_fresh_challenge_wire_text()
    secret = world.agent_secrets[AGENT_WITH_TOTAL_2_AT_B]
    reuse["challenge"], reuse["other_challenge"] = challenge, other_challenge
    reuse["by_python"] = helpers.create_presentation_in_python(world, secret, POLICY_OF_B.verifier_origin, POLICY_OF_B.trusted_issuers, POLICY_OF_B.refuse_at, challenge, material.bad_snapshot)
    outcomes = run_in_javascript(material, [
      helpers.make_a_javascript_create_step(world, "agent 0 at B, challenge 1", secret, POLICY_OF_B.verifier_origin, POLICY_OF_B.trusted_issuers, POLICY_OF_B.refuse_at, challenge, material.bad_snapshot),
      helpers.make_a_javascript_create_step(world, "agent 0 at B, challenge 2", secret, POLICY_OF_B.verifier_origin, POLICY_OF_B.trusted_issuers, POLICY_OF_B.refuse_at, other_challenge,
                                            material.bad_snapshot)])
    require_that(all(outcome["ok"] is True for outcome in outcomes), "the JavaScript prover refused to make a presentation for agent 0 at B", str(outcomes)[:600])
    reuse["by_javascript"], reuse["by_javascript_for_the_other_challenge"] = outcomes[0]["presentation"], outcomes[1]["presentation"]
  return reuse


def check_4_each_language_makes_the_same_presentation_and_judges_the_others(material: Material, evidence: Dict[str, Any]) -> None:
  reuse = get_the_honest_presentations(material)
  by_python, by_javascript, challenge = reuse["by_python"], reuse["by_javascript"], reuse["challenge"]
  require_that(list(by_python) == list(by_javascript), "the two provers do not make presentations with the same members in the same order", f"{list(by_python)} {list(by_javascript)}")
  differing = [name for name in by_python if name != "proof" and by_python[name] != by_javascript[name]]
  require_that(not differing, "the two provers made presentations that differ in a member other than the proof", str(differing))
  require_that(by_python["proof"] != by_javascript["proof"], "control: the two proofs are identical (proofs are re-randomized, so they must differ)")
  require_that(by_python["challenge"] == challenge and by_python["scope"] == build_scope_string_from_origin_and_period_text(SHOP_B, helpers.PERIOD_TEXT_OF_THE_PRESENTATIONS)
               and by_python["trusted_issuers"] == list(POLICY_OF_B.trusted_issuers) and by_python["refuse_at"] == POLICY_OF_B.refuse_at and by_python["marks_list"] == helpers.BAD_MARKS_LIST_NAME,
               "the presentation does not carry the challenge, scope, policy and list that the agent was asked for")
  verdicts_of_python = [judge_in_python(material, presentation, POLICY_OF_B, challenge) for presentation in (by_python, by_javascript)]
  outcomes = run_in_javascript(material, [helpers.make_a_javascript_verify_step(f"javascript judges the presentation made in {name}", f"server {name}", presentation, POLICY_OF_B.verifier_origin,
                                                                                 POLICY_OF_B.trusted_issuers, POLICY_OF_B.refuse_at, challenge, [material.bad_snapshot.signed_marks_root_record])
                                          for name, presentation in (("python", by_python), ("javascript", by_javascript))])
  verdicts_of_javascript = [(outcome["result"]["is_valid"], outcome["result"]["reason_for_rejection"]) for outcome in outcomes]
  require_that(verdicts_of_python == [(True, None), (True, None)] and verdicts_of_javascript == [(True, None), (True, None)],
               "not every verdict on the two presentations is acceptance (python judging python's and javascript's, javascript judging python's and javascript's)", f"{verdicts_of_python} {verdicts_of_javascript}")
  print("      agent 0 at B for one challenge: the Python prover and the JavaScript prover make presentations that are equal in every member but the proof; each proof is accepted by BOTH verifiers (4 verdicts)")
  evidence["members_compared"] = len(by_python) - 1
  evidence["verdicts"] = 4


# ==========================================================================================================================================================================
# Check 5: the order in which the verifiers refuse

class Variation(NamedTuple):
  name: str
  expected_reason: Optional[str]            # None: the presentation is accepted
  reason_of_the_second_fault: Optional[str]  # for the variations with two faults: the reason that the second fault alone gives (it must come later in the written order)
  changes: Dict[str, Any]


def make_the_marks_root_records_that_are_crafted(material: Material, issued_at: int, tree_depth: int) -> List[Dict[str, Any]]:
  """The genuine bad list's marks root with another issue time or tree depth, signed by the same (test) publisher: what the verifier would be handed after a late, early or odd re-issue."""
  genuine = trust_signed_marks_root(material.bad_snapshot.signed_marks_root_record, [material.world.mark_publisher_public_key_hexadecimal])
  return [create_signed_marks_root_record(material.world.mark_publisher_signing_seed_hexadecimal, genuine.list_name, genuine.list_version, genuine.mark_count, issued_at, tree_depth, genuine.root)]


def make_the_variations(material: Material) -> List[Variation]:
  reuse = get_the_honest_presentations(material)
  honest, challenge, other_challenge = reuse["by_python"], reuse["challenge"], reuse["other_challenge"]
  proof_of_another_statement = reuse["by_javascript_for_the_other_challenge"]["proof"]
  without_the_ticket = {name: value for name, value in honest.items() if name != "ticket"}
  tampered_ticket = encode_field_element_as_wire_text((decode_field_element_from_wire_text(honest["ticket"], "ticket") + 1) % BN254_SCALAR_FIELD_PRIME)
  zero_challenge = "0x" + "00" * 32
  now = helpers.VERIFIERS_CLOCK_UNIX_SECONDS
  records_too_old = make_the_marks_root_records_that_are_crafted(material, now - 200_000, helpers.MARKS_TREE_DEPTH_OF_THE_SMALL_WORLD)
  records_in_the_future = make_the_marks_root_records_that_are_crafted(material, now + 1_000, helpers.MARKS_TREE_DEPTH_OF_THE_SMALL_WORLD)
  records_of_another_depth = make_the_marks_root_records_that_are_crafted(material, now - 10, helpers.MARKS_TREE_DEPTH_OF_THE_SMALL_WORLD + 2)
  many_issuers = [f"https://issuer-{number}.example" for number in range(9)]
  single_faults = [
    Variation("the honest presentation", None, None, {}),
    Variation("the presentation is a list", "presentation_not_an_object", None, {"presentation": []}),
    Variation("the presentation is a text", "presentation_not_an_object", None, {"presentation": "a text"}),
    Variation("the presentation names another recipe", "presentation_wrong_recipe", None, {"presentation": {**honest, "recipe": "r1-anonymous-list-membership"}}),
    Variation("a member is missing", "presentation_field_missing", None, {"presentation": without_the_ticket}),
    Variation("the format member is another format", "presentation_field_malformed", None, {"presentation": {**honest, "format": "another-format"}}),
    Variation("an extra member", "presentation_field_malformed", None, {"presentation": {**honest, "extra": "member"}}),
    Variation("the list member is not a list name", "presentation_field_malformed", None, {"presentation": {**honest, "list": "not a name"}}),
    Variation("the marks_list member is not a list name", "presentation_field_malformed", None, {"presentation": {**honest, "marks_list": "not a name"}}),
    Variation("the trusted_issuers member is a text", "presentation_field_malformed", None, {"presentation": {**honest, "trusted_issuers": "https://shop-a.example"}}),
    Variation("the trusted_issuers member has nine entries", "presentation_field_malformed", None, {"presentation": {**honest, "trusted_issuers": many_issuers}}),
    Variation("the refuse_at member is a text", "presentation_field_malformed", None, {"presentation": {**honest, "refuse_at": "3"}}),
    Variation("the refuse_at member has a fraction", "presentation_field_malformed", None, {"presentation": {**honest, "refuse_at": 3.5}}),
    Variation("the ticket member is not the wire text of a field element", "presentation_field_malformed", None, {"presentation": {**honest, "ticket": "0x12"}}),
    Variation("the scope member is not a text", "presentation_field_malformed", None, {"presentation": {**honest, "scope": 5}}),
    Variation("the origin of the service is not an origin", "relying_party_origin_invalid", None, {"relying_party_origin": "not an origin"}),
    Variation("the period text of the service has a bar", "reputation_period_invalid", None, {"period_text": "a|b"}),
    Variation("the challenge of the service is zero", "expected_challenge_invalid", None, {"expected_challenge": zero_challenge}),
    Variation("the service is another origin", "scope_mismatch", None, {"relying_party_origin": "https://other.example"}),
    Variation("the service is in another period", "scope_mismatch", None, {"period_text": "2026-11"}),
    Variation("the service issued another challenge", "challenge_mismatch", None, {"expected_challenge": other_challenge}),
    Variation("the service trusts another set of issuers", "trusted_issuers_mismatch", None, {"trusted_issuers": [SHOP_A]}),
    Variation("the service trusts the same issuers in another order", "trusted_issuers_mismatch", None, {"trusted_issuers": [SHOP_C, SHOP_A]}),
    Variation("the service refuses at another weight", "refuse_at_mismatch", None, {"refuse_at": 4}),
    Variation("the service names the good list", "marks_list_mismatch", None, {"marks_list_name": helpers.GOOD_MARKS_LIST_NAME}),
    Variation("the service trusts no list root", "root_not_trusted", None, {"trusted_list_roots_are_empty": True}),
    Variation("the list root is older than the service accepts", "root_too_old", None, {"maximum_root_age_in_seconds": 10}),
    Variation("the list is smaller than the service accepts", "list_too_small", None, {"minimum_list_size": 100}),
    Variation("the service trusts no marks root", "marks_root_not_trusted", None, {"marks_root_records": []}),
    Variation("the marks root is older than the service accepts", "marks_root_too_old", None, {"marks_root_records": records_too_old}),
    Variation("the marks root was issued in the future", "marks_root_issued_in_the_future", None, {"marks_root_records": records_in_the_future}),
    Variation("the marks root is of a tree of another depth", "marks_root_depth_mismatch", None, {"marks_root_records": records_of_another_depth}),
    Variation("the proof is not a proof", "proof_malformed", None, {"presentation": {**honest, "proof": "###"}}),
    Variation("the proof text is empty", "proof_malformed", None, {"presentation": {**honest, "proof": ""}}),
    Variation("the proof is the proof of another statement", "proof_invalid", None, {"presentation": {**honest, "proof": proof_of_another_statement}}),
    Variation("the ticket was changed", "proof_invalid", None, {"presentation": {**honest, "ticket": tampered_ticket}}),
    Variation("the list_root member is not one the service trusts", "root_not_trusted", None, {"presentation": {**honest, "list_root": encode_field_element_as_wire_text(12345)}}),
    Variation("the marks_root member is not one the service trusts", "marks_root_not_trusted", None, {"presentation": {**honest, "marks_root": encode_field_element_as_wire_text(12345)}})]
  two_faults = [
    Variation("another recipe and a missing member", "presentation_wrong_recipe", "presentation_field_missing", {"presentation": {**without_the_ticket, "recipe": "r1-anonymous-list-membership"}}),
    Variation("a missing member and a malformed member", "presentation_field_missing", "presentation_field_malformed", {"presentation": {**without_the_ticket, "marks_root": "0x12"}}),
    Variation("a malformed member and an origin that is not an origin", "presentation_field_malformed", "relying_party_origin_invalid",
              {"presentation": {**honest, "ticket": "0x12"}, "relying_party_origin": "not an origin"}),
    Variation("the origin and the period text of the service are both invalid", "relying_party_origin_invalid", "reputation_period_invalid", {"relying_party_origin": "not an origin", "period_text": "a|b"}),
    Variation("the period text and the challenge of the service are both invalid", "reputation_period_invalid", "expected_challenge_invalid", {"period_text": "a|b", "expected_challenge": zero_challenge}),
    Variation("the challenge of the service is invalid and its origin is another one", "expected_challenge_invalid", "scope_mismatch", {"expected_challenge": zero_challenge, "relying_party_origin": "https://other.example"}),
    Variation("another origin and another challenge", "scope_mismatch", "challenge_mismatch", {"relying_party_origin": "https://other.example", "expected_challenge": other_challenge}),
    Variation("another challenge and other issuers", "challenge_mismatch", "trusted_issuers_mismatch", {"expected_challenge": other_challenge, "trusted_issuers": [SHOP_A]}),
    Variation("other issuers and another refuse_at", "trusted_issuers_mismatch", "refuse_at_mismatch", {"trusted_issuers": [SHOP_A], "refuse_at": 4}),
    Variation("another refuse_at and the good list", "refuse_at_mismatch", "marks_list_mismatch", {"refuse_at": 4, "marks_list_name": helpers.GOOD_MARKS_LIST_NAME}),
    Variation("the good list and no trusted list root", "marks_list_mismatch", "root_not_trusted", {"marks_list_name": helpers.GOOD_MARKS_LIST_NAME, "trusted_list_roots_are_empty": True}),
    Variation("no trusted list root and no trusted marks root", "root_not_trusted", "marks_root_not_trusted", {"trusted_list_roots_are_empty": True, "marks_root_records": []}),
    Variation("a list that is too small and no trusted marks root", "list_too_small", "marks_root_not_trusted", {"minimum_list_size": 100, "marks_root_records": []}),
    Variation("no trusted marks root and a proof that is not a proof", "marks_root_not_trusted", "proof_malformed", {"marks_root_records": [], "presentation": {**honest, "proof": "###"}}),
    Variation("a proof that is not a proof and a ticket that was changed", "proof_malformed", "proof_invalid", {"presentation": {**honest, "proof": "###", "ticket": tampered_ticket}})]
  return single_faults + two_faults


def check_5_both_verifiers_refuse_for_the_same_first_reason(material: Material, evidence: Dict[str, Any]) -> None:
  reuse = get_the_honest_presentations(material)
  honest, challenge = reuse["by_python"], reuse["challenge"]
  variations = make_the_variations(material)
  order_written_in_the_specification = json.loads((PROJECT_ROOT / "spec" / "error_codes.json").read_text(encoding="utf-8"))["verification_order"]
  require_that(len(variations) == 53, "the list of variations is not the 53 that the header of this gate promises (the honest one, 37 with one fault, 15 with two)", str(len(variations)))
  for variation in variations:
    if variation.expected_reason is not None:
      require_that(variation.expected_reason in order_written_in_the_specification, f"{variation.name}: the reason {variation.expected_reason!r} is not in spec/error_codes.json verification_order")
    if variation.reason_of_the_second_fault is not None:
      require_that(order_written_in_the_specification.index(variation.expected_reason) < order_written_in_the_specification.index(variation.reason_of_the_second_fault),
                   f"{variation.name}: this gate lists the first reason {variation.expected_reason!r} but the specification puts {variation.reason_of_the_second_fault!r} before it")
  python_verdicts: List[Tuple[bool, Optional[str]]] = []
  for variation in variations:
    changes = variation.changes
    replacements: Dict[str, Any] = {}
    for option_name in ("period_text", "marks_list_name", "minimum_list_size", "maximum_root_age_in_seconds"):
      if option_name in changes:
        replacements[option_name] = changes[option_name]
    if changes.get("trusted_list_roots_are_empty"):
      replacements["trusted_signed_list_roots"] = []
    python_verdicts.append(judge_in_python(
      material, changes.get("presentation", honest), PolicyOfTheRelyingParty(changes.get("relying_party_origin", POLICY_OF_B.verifier_origin), tuple(changes.get("trusted_issuers", POLICY_OF_B.trusted_issuers)),
                                                                            changes.get("refuse_at", POLICY_OF_B.refuse_at)),
      changes.get("expected_challenge", challenge), changes.get("marks_root_records"), **replacements))
  javascript_steps = []
  for number, variation in enumerate(variations):
    changes = variation.changes
    replacements = {name: changes[name] for name in ("period_text", "marks_list_name", "minimum_list_size", "maximum_root_age_in_seconds") if name in changes}
    step = helpers.make_a_javascript_verify_step(
      variation.name, f"fresh server {number}", changes.get("presentation", honest), changes.get("relying_party_origin", POLICY_OF_B.verifier_origin),
      list(changes.get("trusted_issuers", POLICY_OF_B.trusted_issuers)), changes.get("refuse_at", POLICY_OF_B.refuse_at), changes.get("expected_challenge", challenge),
      [material.bad_snapshot.signed_marks_root_record] if "marks_root_records" not in changes else list(changes["marks_root_records"]), **replacements)
    if changes.get("trusted_list_roots_are_empty"):
      step["trusted_signed_list_root_records"] = []
    javascript_steps.append(step)
  javascript_outcomes = run_in_javascript(material, javascript_steps)
  reasons_in_the_order_of_the_contract: Dict[str, Optional[str]] = {}
  for variation, python_verdict, javascript_outcome in zip(variations, python_verdicts, javascript_outcomes):
    require_that(javascript_outcome["ok"] is True, f"{variation.name}: the JavaScript verifier threw instead of judging", str(javascript_outcome)[:400])
    javascript_verdict = (javascript_outcome["result"]["is_valid"], javascript_outcome["result"]["reason_for_rejection"])
    expected_verdict = (variation.expected_reason is None, variation.expected_reason)
    require_that(python_verdict == expected_verdict, f"{variation.name}: the Python verifier's verdict is not the one this gate lists", f"{python_verdict} vs {expected_verdict}")
    require_that(javascript_verdict == expected_verdict, f"{variation.name}: the JavaScript verifier's verdict is not the one this gate lists", f"{javascript_verdict} vs {expected_verdict}")
    reasons_in_the_order_of_the_contract[variation.name] = variation.expected_reason
  evidence["variations_and_the_reason_both_verifiers_gave"] = reasons_in_the_order_of_the_contract
  print(f"      {len(variations)} variations of one presentation: both verifiers gave the listed reason for each ({len({reason for reason in reasons_in_the_order_of_the_contract.values() if reason})} different "
        "reasons; 15 of them with two faults, ordered as spec/error_codes.json orders them) and both accepted the honest one")


# ==========================================================================================================================================================================
# Check 6: the JavaScript registry under concurrent use

def check_6_a_challenge_is_spent_only_after_the_proof_verifies_and_the_javascript_registry_is_atomic(material: Material, evidence: Dict[str, Any]) -> None:
  reuse = get_the_honest_presentations(material)
  honest, challenge = reuse["by_javascript"], reuse["challenge"]
  # (a) the challenge is spent only AFTER the proof verifies (spec/error_codes.json: "the challenge is spent only after the proof verifies"): a presentation that is refused for its proof leaves
  # the challenge unspent, so the genuine presentation for it is still accepted once and its repeat is a replay -- in the same order in both languages
  def ticket_changed_by_one(presentation: Dict[str, Any]) -> str:
    return encode_field_element_as_wire_text((decode_field_element_from_wire_text(presentation["ticket"], "ticket") + 1) % BN254_SCALAR_FIELD_PRIME)

  honest_made_in_python = reuse["by_python"]
  registry_in_python = SingleUseChallengeRegistryHeldInProcessMemory()
  sequence_in_python = [judge_in_python(material, presentation, POLICY_OF_B, challenge, None, challenge_registry=registry_in_python)
                        for presentation in ({**honest_made_in_python, "ticket": ticket_changed_by_one(honest_made_in_python)}, honest_made_in_python, honest_made_in_python)]
  order_that_the_contract_demands = [(False, "proof_invalid"), (True, None), (False, "challenge_already_used")]
  require_that(sequence_in_python == order_that_the_contract_demands, "the Python verifier did not refuse a presentation with a changed ticket, then accept the genuine one for the same challenge, then refuse its repeat",
               str(sequence_in_python))
  steps_of_the_sequence = [helpers.make_a_javascript_verify_step(name, "the server of the order of spending", presentation, POLICY_OF_B.verifier_origin, POLICY_OF_B.trusted_issuers, POLICY_OF_B.refuse_at,
                                                                  challenge, [material.bad_snapshot.signed_marks_root_record])
                           for name, presentation in (("the changed ticket", {**honest, "ticket": ticket_changed_by_one(honest)}), ("the genuine presentation", honest), ("its repeat", honest))]
  sequence_in_javascript = [(outcome["result"]["is_valid"], outcome["result"]["reason_for_rejection"]) for outcome in run_in_javascript(material, steps_of_the_sequence)]
  require_that(sequence_in_javascript == order_that_the_contract_demands, "the JavaScript verifier did not refuse a presentation with a changed ticket, then accept the genuine one for the same challenge, then refuse its repeat",
               str(sequence_in_javascript))
  print("      a presentation refused for its proof does not spend the challenge: the genuine one is then accepted once and its repeat is refused (challenge_already_used), by both verifiers")
  # (b) one presentation judged six times at the same moment by one JavaScript server
  options = helpers.make_the_options_of_a_javascript_verifier_step(POLICY_OF_B.verifier_origin, POLICY_OF_B.trusted_issuers, POLICY_OF_B.refuse_at, challenge)
  cases = [{"name": f"the same presentation, judged {number}", "presentation": copy.deepcopy(honest), "options": options} for number in range(6)]
  outcomes = run_in_javascript(material, [{"name": "six at once", "action": "verify_all_at_once", "server": "the server of the race", "cases": cases}],
                               snapshots_that_the_verifiers_trust=[material.bad_snapshot])
  require_that(outcomes[0]["ok"] is True, "the JavaScript race step failed", str(outcomes[0])[:600])
  results = [entry["result"] for entry in outcomes[0]["results"]]
  accepted = [result for result in results if result["is_valid"]]
  refused = [result for result in results if not result["is_valid"]]
  require_that(len(accepted) == 1 and len(refused) == 5 and all(result["reason_for_rejection"] == "challenge_already_used" for result in refused),
               "one presentation judged six times at one moment was not accepted exactly once and refused five times as challenge_already_used", str([(r["is_valid"], r["reason_for_rejection"]) for r in results]))
  print("      one presentation judged six times at the same moment by one JavaScript server: accepted once, refused five times (challenge_already_used)")
  evidence["accepted"], evidence["challenge_already_used"] = len(accepted), len(refused)


# ==========================================================================================================================================================================

# The checks in their order, each as (description, function(evidence, material)); the gate runs them in this order, and tools/mutation_checks_of_the_phase_4_gates.py runs them against
# deliberately broken copies of the libraries.
CHECKS = [
  ("marks, signatures, withdrawals, dates and reasons are the same in both languages -- signed in one and checked in the other, tampered, malformed, hand-written digests and instants",
   lambda evidence, material: check_1_marks_signatures_withdrawals_and_dates_are_the_same_in_both_languages(material, evidence)),
  ("marks lists, roots, leaves, numbers and totals are the same in both languages and the totals equal the hand-added weights",
   lambda evidence, material: check_2_marks_lists_roots_leaves_numbers_and_totals_are_the_same_in_both_languages(material, evidence)),
  ("signed marks roots are trusted and refused the same way in both languages", lambda evidence, material: check_3_signed_marks_roots_are_the_same_in_both_languages(material, evidence)),
  ("each language makes the same presentation and judges the other's -- real proofs", lambda evidence, material: check_4_each_language_makes_the_same_presentation_and_judges_the_others(material, evidence)),
  ("both verifiers refuse for the same first reason -- 53 variations, 15 with two faults, in the order of the specification",
   lambda evidence, material: check_5_both_verifiers_refuse_for_the_same_first_reason(material, evidence)),
  ("a challenge is spent only after the proof verifies (both languages) and the JavaScript challenge registry is atomic under concurrent use",
   lambda evidence, material: check_6_a_challenge_is_spent_only_after_the_proof_verifies_and_the_javascript_registry_is_atomic(material, evidence))]
if len(CHECKS) != NUMBER_OF_CHECKS:
  raise AssertionError("the list of checks and NUMBER_OF_CHECKS disagree")


def main() -> None:
  started = time.monotonic()
  evidence: Dict[str, Any] = {"world_seed_text": WORLD_SEED_TEXT, "seed_of_the_random_cases": SEED_OF_THE_RANDOM_CASES, "checks": {}}
  material = build_shared_material()
  for check_index, (description, check) in enumerate(CHECKS, start=1):
    print_check_banner(check_index, NUMBER_OF_CHECKS, description)
    evidence_of_this_check: Dict[str, Any] = {}
    check_started = time.monotonic()
    check(evidence_of_this_check, material)
    evidence_of_this_check["seconds"] = round(time.monotonic() - check_started, 1)
    evidence["checks"][str(check_index)] = evidence_of_this_check
    print(f"      PASS ({evidence_of_this_check['seconds']} s)")
  evidence["seconds_whole_gate"] = round(time.monotonic() - started, 1)
  toolchain.write_evidence_json("phase_c4_4_python_and_javascript_agree_on_r8", evidence)
  print(f"      whole gate {evidence['seconds_whole_gate']} s")
  print("\n=== ALL PHASE 4 PYTHON-AND-JAVASCRIPT-AGREE (C4.4) CHECKS PASS ===")


if __name__ == "__main__":
  main()
