"""Phase 3 gate C3.2 R4 "SPEED LIMIT" -- contract RC-25 tests 1, 2 and 4, the agent's ticket book (reserve the place BEFORE proving), the rate list of the real List Publisher,
and the order of every refusal of the R4 verifier.
Contract RC-25 (REPO_CONTRACT line 166): "record first use atomically; test simultaneous claims and key recovery; derive a separate slope for each ticket (a1 = H(k, n)); two distinct
challenge points on one ticket permit recovery; an exact replay gives no second point; reserve slots before sending." PHASE_GATES C3.2.
RUN PRECONDITIONS: `npm ci` done; project virtualenv python (.venv312/bin/python); parameters built (`make parameters`). Localhost sockets only; no other network.

What is under test is the REAL library: the recipe's public create and verify functions (real Groth16 proofs made by the Node snarkjs worker and checked by the pure-Python verifier), the
ticket books and the seen-ticket registries, and the real List Publisher (SQLite; HTTP in check 1) with a rate list. The expectations are written HERE, by hand, from the meaning of the
contract: the expected tickets and line values come from the executable relation of Appendix B (the oracle that gate C3.1 compared with the compiled circuit), the recovered key is checked
against the formula of a line through two points written in this file, and the order of the refusals is written out below from spec/error_codes.json "verification_order".

Checks -- GATED vs REPORTED:
   1. the rate list of the real publisher: GATED -- over HTTP (the real signed enrollment flow), a list made with a limit is listed with `ticket_limit_per_period` and an ordinary list's
      answer is unchanged; the published file of a rate list holds H(rate_entry, commitment, limit) for each entry and the file of an ordinary list the commitments; a limit that is not a
      whole number from 1 to 2^32 - 1 is refused when the list is made; a real presentation made from the list and the root that the client fetched is accepted.
   2. the honest flow: GATED -- an agent uses its three tickets for three requests with three fresh challenges; each presentation has exactly the documented members and no value that names
      the agent; the tickets and line values are the oracle's; each is accepted; the fourth request is refused by the AGENT (`ticket_book_used_up`) and no proof is made for it; another
      agent, another origin and another period give tickets that collide with none of these.
   3. RC-25 TEST 1, two shares of one ticket reveal the key exactly: GATED -- an agent that lost its book uses ticket 0 again with a new challenge: the relying party refuses the use
      (`speed_limit_ticket_already_used`) and returns the agent's key, equal to the formula of the line through the two points and to the key of the relation; 200 random cases at the
      registry in both orders and both storages recover exactly k; the first use of a ticket recovers nothing.
   4. RC-25 TEST 2, the key makes no valid proof: GATED -- the recovered key (and every reduction of it) is refused as a secret by the agent's creation function; a presentation whose
      proof is a genuine proof but whose ticket and line value are the ones the key makes is refused as `proof_invalid` (by a relying party that knows the key as well as by one that
      does not); the key recognises its own tickets and no one else's.
   5. RC-25 TEST 4, an identical repeat gives no second point: GATED -- the exact repeat of a request (same place, same challenge, a new proof) has the same ticket, the same x and the same
      y; a second server that shares the seen-ticket registry refuses it as already used and recovers no key; a later use at another x still recovers the key; the agent refuses a repeat
      with another challenge, of a place that was never reserved and of a place outside its book.
   6. reserve before proving (RC-25): GATED -- when the proof engine runs, the place is already reserved in the durable book (seen through a second connection); a crash while proving
      burns the place; threads and processes never get one place twice (the processes are held back until all are ready and then start at the same moment, so that they really
      write at the same moment: 4 x 3 reservations in a book of 8 and 4 x 25 in a book of 100); the book survives a restart, is kept in an owner-only file, and one book serves every list of an agent.
   7. the order of the refusals: GATED -- 26 cases (every reachable code of `verification_order`: 23 of its 34 codes, the other 11 being the two that recipes R1 and R3 give and the nine that
      recipe R8 gives, written out below by hand; the line-point-is-zero code and its agent-side twin by fault injection,
      since x = 0 has a chance of 2^-253) each give exactly the expected first reason, and no refusal records a ticket or a challenge; the one accepted case records both.

Artifact: evidence/phase_c3_2_rc25_tests.json
Approximate runtime: 2 minutes (18 real proofs and 51 judged presentations; measured 98 s once on the shared 72-CPU machine).
"""
import concurrent.futures
import json
import os
import random
import stat
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from unittest import mock

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "python"))
sys.path.insert(0, str(PROJECT_ROOT / "tools"))
import dev_toolchain as toolchain  # noqa: E402
import phase2_test_world_builder as world_builder  # noqa: E402
import phase3_gate_helpers as helpers  # noqa: E402
import publisher_test_support as support  # noqa: E402
from airs_zero_knowledge_privacy_recipes.agent.speed_limit_ticket_books_that_reserve_each_place_before_proving import (  # noqa: E402
  SpeedLimitTicketBookHeldInProcessMemory, SpeedLimitTicketBookStoredInSqliteDatabase, TicketBookIsUsedUp)
from airs_zero_knowledge_privacy_recipes.core import speed_limit_tickets_and_the_tripwire as tripwire  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.baby_jubjub_embedded_curve_arithmetic import derive_public_key_point_from_canonical_secret_scalar  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.bn254_field_and_baby_jubjub_constants import BABY_JUBJUB_PRIME_SUBGROUP_ORDER_L, BN254_SCALAR_FIELD_PRIME  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.hash_uses_with_domain_separation_labels import (  # noqa: E402
  compute_list_entry_from_public_key_point, compute_speed_limit_agent_key_for_one_epoch, compute_speed_limit_line_value,
  compute_speed_limit_list_entry_from_enrollment_commitment_and_limit, compute_speed_limit_slope_of_one_ticket, compute_speed_limit_ticket_from_slope)
from airs_zero_knowledge_privacy_recipes.core.protocol_conventions_and_encodings import (DEFAULT_MAXIMUM_ROOT_AGE_IN_SECONDS, decode_challenge_from_wire_text,  # noqa: E402
                                                                                         encode_field_element_as_wire_text)
from airs_zero_knowledge_privacy_recipes.core.published_list_files import parse_published_list_text  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.signed_root_records import create_signed_root_record, trust_signed_list_roots  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.single_use_challenge_registry import SingleUseChallengeRegistryHeldInProcessMemory  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.speed_limit_seen_ticket_registries_of_the_relying_party import (  # noqa: E402
  OUTCOME_FIRST_USE_OF_THIS_TICKET_WAS_RECORDED, OUTCOME_IDENTICAL_REPEAT_OF_AN_EARLIER_USE_GIVES_NO_SECOND_POINT,
  OUTCOME_SAME_LINE_POINT_WITH_ANOTHER_LINE_VALUE_IS_INCONSISTENT, OUTCOME_SECOND_POINT_OF_ONE_TICKET_RECOVERED_THE_AGENT_KEY, SeenTicketRegistryHeldInProcessMemory,
  SeenTicketRegistryStoredInSqliteDatabase)
from airs_zero_knowledge_privacy_recipes.presentations.list_membership_presentations import PresentationCannotBeCreated  # noqa: E402
from airs_zero_knowledge_privacy_recipes.publisher.list_publisher_core import ListDefinition  # noqa: E402

RANDOM_SEED = 20261222
NUMBER_OF_CHECKS = 7
ORACLE_PRIME = BN254_SCALAR_FIELD_PRIME
SCRATCH_DIRECTORY = PROJECT_ROOT / "build" / "scratch_c3_2"


def print_check_banner(check_index, check_count, description):
  print(f"[{check_index}/{check_count}] {description} ...")


def require_that(condition, description_of_what_must_hold, details=""):
  if not condition:
    raise AssertionError(f"{description_of_what_must_hold} {details}".strip())


def expect_creation_refused(reason_code: str, description: str, action) -> None:
  try:
    action()
  except PresentationCannotBeCreated as refusal:
    require_that(refusal.reason_code == reason_code, f"{description}: expected the refusal {reason_code}, got {refusal.reason_code}")
    return
  raise AssertionError(f"{description}: the agent made a presentation but must refuse with {reason_code}")


# ==========================================================================================================================================================================
# the world and what the oracle says

class Material:
  """The rate world (real publisher, 6 agents, two rate lists), counters of the real work done, and the oracle."""

  def __init__(self):
    self.world = helpers.build_rate_world("c3-2-world")
    self.epoch = tripwire.derive_speed_limit_epoch_from_origin_and_period_text(self.world.relying_party_origin, self.world.period_text)
    self.proofs_made = 0
    self.presentations_judged = 0
    self.seconds_proving = 0.0
    self.seconds_verifying = 0.0

  def line_point_of(self, challenge: str, request_text: str) -> int:
    return tripwire.derive_speed_limit_line_point_from_challenge_and_request_text(decode_challenge_from_wire_text(challenge), request_text)

  def oracle_ticket_and_value(self, agent, place: int, challenge: str, request_text: str) -> Tuple[int, int]:
    return tripwire.compute_speed_limit_ticket_and_line_value_of_one_use(agent.secret_scalar, self.epoch.epoch_field_element, place, self.line_point_of(challenge, request_text))

  def create(self, agent_index: int, request_text: str, challenge: str, book: Any, **options) -> Dict[str, Any]:
    """Counts a proof only when the create function returned a presentation (a refusal or a crash is not a proof made)."""
    started = time.monotonic()
    presentation = helpers.create_presentation_with_the_recipe_function(self.world, self.world.agents[agent_index], request_text, challenge, book, **options)
    self.seconds_proving += time.monotonic() - started
    self.proofs_made += 1
    return presentation

  def judge(self, presentation: Any, request_text: Any, challenge: Any, seen_registry: Any, challenge_registry: Any = None, **options) -> Any:
    started = time.monotonic()
    result = helpers.verify_presentation_with_the_recipe_function(
      self.world, presentation, request_text, challenge, seen_registry, SingleUseChallengeRegistryHeldInProcessMemory() if challenge_registry is None else challenge_registry,
      **options)
    self.seconds_verifying += time.monotonic() - started
    self.presentations_judged += 1
    return result


def line_through_two_points_gives_the_key(first_point: Tuple[int, int], second_point: Tuple[int, int]) -> int:
  """k = y1 - a1 * x1 with a1 = (y1 - y2) / (x1 - x2): the formula of a line through two points, written here independently of the library."""
  (x1, y1), (x2, y2) = first_point, second_point
  slope = ((y1 - y2) * pow((x1 - x2) % ORACLE_PRIME, -1, ORACLE_PRIME)) % ORACLE_PRIME
  return (y1 - slope * x1) % ORACLE_PRIME


# ==========================================================================================================================================================================
# 1. the rate list of the real publisher

def check_1_the_rate_list_of_the_real_publisher_over_http(material: Material, evidence: Dict[str, Any]) -> None:
  registrar = support.LocalTestRegistrar()
  clock = support.ManualClock(helpers.WORLD_CLOCK_UNIX_SECONDS)
  seed_text = "c3-2-http-world"
  with support.RunningListPublisherService(registrar, clock, signing_seed_hexadecimal=world_builder.derive_test_publisher_signing_seed_hexadecimal(seed_text)) as service:
    publisher = service.publisher
    require_that(publisher.create_list_if_absent(ListDefinition("http-rate-list", ("sovereign",), 20, "a rate list over http", 3)) is True, "the rate list could not be made")
    require_that(publisher.create_list_if_absent(ListDefinition("http-ordinary-list", ("sovereign",), 20, "an ordinary list over http")) is True, "the ordinary list could not be made")
    refused_limits = []
    for bad_limit, expected_exception in ((0, ValueError), (-1, ValueError), (1 << 32, ValueError), (True, TypeError), ("3", TypeError), (2.5, TypeError)):
      try:
        publisher.create_list_if_absent(ListDefinition(f"bad-limit-{len(refused_limits)}", ("sovereign",), 20, "refused", bad_limit))
      except expected_exception:
        refused_limits.append(repr(bad_limit))
        continue
      raise AssertionError(f"a list with the limit {bad_limit!r} was made but must be refused with {expected_exception.__name__}")
    require_that(sorted(summary.list_name for summary in publisher.list_summaries()) == ["http-ordinary-list", "http-rate-list"], "a refused list was made nevertheless")
    client = service.make_client()
    listing = client.fetch_publisher_listing()
    by_name = {entry["list_name"]: entry for entry in listing["lists"]}
    require_that(by_name["http-rate-list"].get("ticket_limit_per_period") == 3, "the listing of the rate list does not show its limit", json.dumps(by_name["http-rate-list"]))
    require_that(sorted(by_name["http-ordinary-list"].keys()) == sorted(["list_name", "list_version", "live_entry_count", "qualifying_trust_tiers", "tree_depth", "description",
                                                                          "current_signed_root_issued_at"]),
                 "the listing of an ordinary list changed: it must have the members it always had", json.dumps(by_name["http-ordinary-list"]))
    agents = []
    for index in range(2):
      secret = world_builder.derive_test_secret_from_seed_text_and_index(seed_text, index)
      commitment = compute_list_entry_from_public_key_point(derive_public_key_point_from_canonical_secret_scalar(secret))
      identity = support.TestAgentIdentity(f"{seed_text}-agent-{index}")
      agents.append((secret, commitment))
      for list_name in ("http-rate-list", "http-ordinary-list"):
        clock.advance(1)
        client.enroll_commitment_in_list(
          list_name=list_name, commitment_wire_text=encode_field_element_as_wire_text(commitment), access_token_text=registrar.issue_token_text(identity, "sovereign", clock.unix_seconds_now),
          confirmation_jwk=identity.confirmation_jwk, sign_signature_base_with_confirmation_key=identity.sign_signature_base, now_unix_seconds_as_the_issuer_sees_it=clock.unix_seconds_now)
    rate_record, rate_text = client.fetch_newest_signed_root_record_and_the_published_list_text_of_the_same_version("http-rate-list")
    ordinary_record, ordinary_text = client.fetch_newest_signed_root_record_and_the_published_list_text_of_the_same_version("http-ordinary-list")
    rate_entries = parse_published_list_text(rate_text).entries
    ordinary_entries = parse_published_list_text(ordinary_text).entries
    expected_rate_entries = tuple(compute_speed_limit_list_entry_from_enrollment_commitment_and_limit(commitment, 3) for _, commitment in agents)
    require_that(rate_entries == expected_rate_entries, "the published file of the rate list does not hold H(rate_entry, commitment, limit) for each entry")
    require_that(ordinary_entries == tuple(commitment for _, commitment in agents), "the published file of the ordinary list is not the commitments")
    require_that(all(entry not in ordinary_entries for entry in rate_entries), "an entry of the rate list is also an entry of the ordinary list")
    listing_after = {entry["list_name"]: entry for entry in client.fetch_publisher_listing()["lists"]}
    require_that(listing_after["http-rate-list"]["live_entry_count"] == 2 and listing_after["http-rate-list"]["ticket_limit_per_period"] == 3, "the listing after the joins is wrong")
    # the end-to-end flow: an agent that took the list and the root from the client makes a presentation, a relying party that trusts the publisher's key accepts it
    r4 = helpers.load_python_r4_module()
    challenge = helpers.make_fresh_challenge_wire_text()
    book = SpeedLimitTicketBookHeldInProcessMemory()
    started = time.monotonic()
    presentation = r4.create_speed_limit_presentation(
      secret_scalar=agents[1][0], published_list_text=rate_text, signed_root_record=rate_record, trusted_publisher_public_keys_hexadecimal=[service.publisher_public_key_hexadecimal],
      relying_party_origin="https://api.example", period_text="2026-12-15", request_text="GET /from-the-http-list", challenge=challenge, ticket_limit_per_period=3,
      ticket_book=book, minimum_list_size=2, now_unix_seconds=clock.unix_seconds_now)
    material.proofs_made += 1
    result = r4.verify_speed_limit_presentation(
      presentation=presentation, relying_party_origin="https://api.example", period_text="2026-12-15", request_text="GET /from-the-http-list", expected_challenge=challenge,
      ticket_limit_per_period=3, trusted_signed_list_roots=trust_signed_list_roots([rate_record], [service.publisher_public_key_hexadecimal]), minimum_list_size=2,
      challenge_registry=SingleUseChallengeRegistryHeldInProcessMemory(), seen_ticket_registry=SeenTicketRegistryHeldInProcessMemory(), now_unix_seconds=clock.unix_seconds_now)
    material.presentations_judged += 1
    require_that(result.is_valid and result.reason_for_rejection is None, "a presentation made from the list and the root fetched over HTTP was refused", str(result))
    # an agent of the ORDINARY list is not on the rate list (its commitment is not a rate entry), and the rate list's entry is not what the agent would need for another limit
    expect_creation_refused("entry_not_on_the_list", "an agent made a presentation for another limit than the list's", lambda: r4.create_speed_limit_presentation(
      secret_scalar=agents[1][0], published_list_text=rate_text, signed_root_record=rate_record, trusted_publisher_public_keys_hexadecimal=[service.publisher_public_key_hexadecimal],
      relying_party_origin="https://api.example", period_text="2026-12-15", request_text="GET /x", challenge=helpers.make_fresh_challenge_wire_text(), ticket_limit_per_period=4,
      ticket_book=book, minimum_list_size=2, now_unix_seconds=clock.unix_seconds_now))
    require_that(book.number_of_ticket_places_reserved_in_this_book(tripwire.compute_the_book_identity_of_an_agent_for_one_epoch(
      agents[1][0], material.epoch.epoch_field_element)) == 1, "a refused attempt reserved a place of the book")
  print(f"      over HTTP: the rate list shows limit 3 and the ordinary list's answer is unchanged; the file of the rate list holds H(rate_entry, commitment, 3) for both entries; "
        f"6 invalid limits refused ({', '.join(refused_limits)})")
  print("      a presentation made from the fetched list and root is accepted; the same agent for another limit than the list's is refused before a place is reserved")
  evidence["check_1"] = {"refused_limits": refused_limits, "entries_of_the_rate_list": 2, "presentation_from_the_http_list_accepted": True}


# ==========================================================================================================================================================================
# 2. the honest flow

def check_2_the_honest_flow_and_the_fourth_ticket(material: Material, evidence: Dict[str, Any]) -> None:
  world = material.world
  agent, other_agent = world.agents[0], world.agents[1]
  book = SpeedLimitTicketBookHeldInProcessMemory()
  engine = helpers.ProofEngineThatRecordsEveryCallAndCanBeToldToFail()
  seen = SeenTicketRegistryHeldInProcessMemory()
  requests = ["GET /alpha", "GET /beta", "POST /gamma"]
  tickets: List[str] = []
  documented_members = ["format", "recipe", "list", "list_root", "scope", "period", "challenge", "ticket", "line_value", "proof"]
  presentations_for_the_scan = []
  for place, request_text in enumerate(requests):
    challenge = helpers.make_fresh_challenge_wire_text()
    presentation = material.create(0, request_text, challenge, book, engine=engine)
    presentations_for_the_scan.append(presentation)
    require_that(list(presentation.keys()) == documented_members, f"place {place}: the members are not the documented ones in the documented order", str(list(presentation.keys())))
    require_that(presentation["format"] == "airs-zkpr-presentation-v1" and presentation["recipe"] == "speed-limit-numbered-tickets" and presentation["list"] == world.rate_list_name,
                 f"place {place}: format, recipe or list is wrong")
    require_that(presentation["scope"] == "airs-ticket-v1|https://api.example|" and presentation["period"] == "2026-12-15",
                 f"place {place}: the scope must be the origin with an empty period part (written by hand) and the period the period text", presentation["scope"])
    expected_ticket, expected_value = material.oracle_ticket_and_value(agent, place, challenge, request_text)
    require_that(presentation["ticket"] == encode_field_element_as_wire_text(expected_ticket), f"place {place}: the ticket is not the one of the relation")
    require_that(presentation["line_value"] == encode_field_element_as_wire_text(expected_value), f"place {place}: the line value is not the one of the relation")
    require_that(presentation["challenge"] == challenge, f"place {place}: the presentation does not carry the relying party's challenge")
    require_that(engine.circuit_inputs_of_every_call[-1]["ticket_place"] == str(place), f"place {place}: the circuit was given another ticket place", str(engine.circuit_inputs_of_every_call[-1]))
    result = material.judge(presentation, request_text, challenge, seen)
    require_that(result.is_valid and result.reason_for_rejection is None and result.ticket == presentation["ticket"] and result.agent_key_recovered_by_this_presentation is None,
                 f"place {place}: the honest presentation was refused or the result is wrong", str(result))
    tickets.append(presentation["ticket"])
  require_that(len(set(tickets)) == 3, "the three tickets of one book are not three different values")
  require_that(seen.number_of_tickets_currently_remembered() == 3, "the relying party did not record three tickets")
  # the fourth request: refused by the agent, no proof is made, no place is reserved, nothing is sent
  calls_before = engine.number_of_calls
  expect_creation_refused("ticket_book_used_up", "the fourth ticket of a book of three", lambda: material.create(0, "GET /delta", helpers.make_fresh_challenge_wire_text(), book, engine=engine))
  require_that(engine.number_of_calls == calls_before, "a proof was made for the fourth request although the book is used up")
  # nothing in a presentation names the agent
  forbidden = {"the secret": [str(agent.secret_scalar), hex(agent.secret_scalar)[2:]], "the enrollment commitment": [str(agent.enrollment_commitment), hex(agent.enrollment_commitment)[2:]],
               "the identifier": [agent.canonical_identifier, agent.canonical_identifier.split(":")[-1]]}
  for presentation in presentations_for_the_scan:
    document_text = json.dumps(presentation)
    for what, spellings in forbidden.items():
      for spelling in spellings:
        require_that(spelling not in document_text, f"a presentation contains {what}")
  # another agent has its own book and unrelated tickets; the same agent for another origin and another period has unrelated tickets, each accepted by the verifier for that scope
  other_book = SpeedLimitTicketBookHeldInProcessMemory()
  other_challenge = helpers.make_fresh_challenge_wire_text()
  other_presentation = material.create(1, "GET /alpha", other_challenge, other_book)
  require_that(other_presentation["ticket"] not in tickets, "another agent's first ticket equals one of the first agent's tickets")
  require_that(material.judge(other_presentation, "GET /alpha", other_challenge, seen).is_valid, "another agent's presentation was refused")
  next_period_challenge = helpers.make_fresh_challenge_wire_text()
  next_period = material.create(0, "GET /alpha", next_period_challenge, book, period_text="2026-12-16")
  require_that(next_period["ticket"] not in tickets and next_period["period"] == "2026-12-16", "the next period's ticket equals one of this period's, or the period is wrong")
  require_that(material.judge(next_period, "GET /alpha", next_period_challenge, seen, period_text="2026-12-16").is_valid,
               "the same agent's presentation for the next period was refused (a new period is a new book)")
  other_origin = "https://other.example"
  other_origin_challenge = helpers.make_fresh_challenge_wire_text()
  other_origin_presentation = material.create(0, "GET /alpha", other_origin_challenge, book, relying_party_origin=other_origin)
  require_that(other_origin_presentation["ticket"] not in tickets and other_origin_presentation["scope"] == "airs-ticket-v1|https://other.example|",
               "the ticket for another origin equals one for this origin, or the scope is wrong")
  require_that(material.judge(other_origin_presentation, "GET /alpha", other_origin_challenge, seen, relying_party_origin=other_origin).is_valid,
               "the same agent's presentation for another origin was refused (another origin is another book)")
  print("      3 tickets for 3 requests: the members are the documented ones in the documented order; scope 'airs-ticket-v1|https://api.example|'; every ticket and line value equals the relation's; all accepted")
  print("      the fourth request is refused by the agent (ticket_book_used_up) with no proof made; no presentation contains the secret, the commitment or the identifier in any spelling")
  print("      another agent, the next period and another origin each give new tickets that are accepted for their own scope")
  evidence["check_2"] = {"tickets_of_one_book": tickets, "proof_engine_calls_before_the_fourth_request": calls_before, "members": documented_members}


# ==========================================================================================================================================================================
# 3. RC-25 test 1

def check_3_two_shares_of_one_ticket_reveal_the_key_exactly(material: Material, evidence: Dict[str, Any]) -> Dict[str, Any]:
  world = material.world
  agent = world.agents[2]
  seen_at_server_a = SeenTicketRegistryHeldInProcessMemory()
  challenges_of_server_a = SingleUseChallengeRegistryHeldInProcessMemory()
  expected_key = compute_speed_limit_agent_key_for_one_epoch(agent.secret_scalar, material.epoch.epoch_field_element)
  first_challenge, first_request = helpers.make_fresh_challenge_wire_text(), "GET /first"
  first_book = SpeedLimitTicketBookHeldInProcessMemory()
  first = material.create(2, first_request, first_challenge, first_book)
  first_result = material.judge(first, first_request, first_challenge, seen_at_server_a, challenges_of_server_a)
  require_that(first_result.is_valid and first_result.agent_key_recovered_by_this_presentation is None, "the first use of a ticket was refused or recovered a key", str(first_result))
  require_that(seen_at_server_a.list_the_recovered_agent_keys_of_one_epoch(material.epoch.epoch_field_element) == [], "a key was recovered from one point")
  # the agent loses its book (restored from an older backup, or a process that never kept it) and uses ticket 0 again for a new request with a new challenge
  second_challenge, second_request = helpers.make_fresh_challenge_wire_text(), "GET /second"
  second = material.create(2, second_request, second_challenge, SpeedLimitTicketBookHeldInProcessMemory())
  require_that(second["ticket"] == first["ticket"], "the agent with a new book did not use ticket 0 again (the same ticket value is what this test is about)")
  first_point = (material.line_point_of(first_challenge, first_request), int(first["line_value"], 16))
  second_point = (material.line_point_of(second_challenge, second_request), int(second["line_value"], 16))
  require_that(first_point[0] != second_point[0] and first_point[1] != second_point[1], "the two uses have the same x or the same y")
  second_result = material.judge(second, second_request, second_challenge, seen_at_server_a, challenges_of_server_a)
  require_that(second_result.is_valid is False and second_result.reason_for_rejection == "speed_limit_ticket_already_used" and second_result.ticket is None,
               "the second use of ticket 0 was not refused as already used", str(second_result))
  key_from_the_formula = line_through_two_points_gives_the_key(first_point, second_point)
  require_that(second_result.agent_key_recovered_by_this_presentation == encode_field_element_as_wire_text(key_from_the_formula),
               "the key returned by the relying party is not the key given by the line through the two points", str(second_result))
  require_that(key_from_the_formula == expected_key, "the line through the two points does not give the key of the relation: the circuit's line is not the relation's")
  require_that(seen_at_server_a.list_the_recovered_agent_keys_of_one_epoch(material.epoch.epoch_field_element) == [expected_key], "the recovered key was not recorded")
  # the ticket numbers 1 and 2 of that agent are recognised from now on (one more proof, by the agent with its old, good book)
  third_challenge, third_request = helpers.make_fresh_challenge_wire_text(), "GET /third"
  third = material.create(2, third_request, third_challenge, first_book)
  third_result = material.judge(third, third_request, third_challenge, seen_at_server_a, SingleUseChallengeRegistryHeldInProcessMemory())
  require_that(third_result.is_valid is False and third_result.reason_for_rejection == "speed_limit_agent_banned_for_this_period",
               "a never-used ticket of the caught agent was not refused as banned", str(third_result))
  # the arithmetic at the registry, 200 random cases, both storages, both orders of the two points
  random_source = random.Random(RANDOM_SEED)
  scratch = Path(tempfile.mkdtemp(prefix="c3_2_registry_"))
  counts = {"recovered": 0, "identical_repeat": 0, "inconsistent": 0}
  for case_index in range(200):
    secret = random_source.randrange(1, BABY_JUBJUB_PRIME_SUBGROUP_ORDER_L)
    epoch_element = random_source.randrange(1, ORACLE_PRIME)
    place = random_source.randrange(0, 1 << 32)
    x1, x2 = random_source.randrange(1, ORACLE_PRIME), random_source.randrange(1, ORACLE_PRIME)
    ticket, y1 = tripwire.compute_speed_limit_ticket_and_line_value_of_one_use(secret, epoch_element, place, x1)
    _, y2 = tripwire.compute_speed_limit_ticket_and_line_value_of_one_use(secret, epoch_element, place, x2)
    key = compute_speed_limit_agent_key_for_one_epoch(secret, epoch_element)
    for order_index, (first_x, first_y, second_x, second_y) in enumerate(((x1, y1, x2, y2), (x2, y2, x1, y1))):
      # a NEW registry for every case and every order (a SQLite file is a new file too: reusing one file would carry the records of the first order into the second)
      registry = SeenTicketRegistryHeldInProcessMemory() if case_index % 2 == 0 else SeenTicketRegistryStoredInSqliteDatabase(scratch / f"registry_{case_index}_order_{order_index}.sqlite")
      first_outcome = registry.record_the_use_of_a_ticket_in_one_atomic_step(epoch_element, ticket, first_x, first_y)
      require_that(first_outcome.outcome_name == OUTCOME_FIRST_USE_OF_THIS_TICKET_WAS_RECORDED and first_outcome.recovered_agent_key is None, f"case {case_index}: first use")
      repeat = registry.record_the_use_of_a_ticket_in_one_atomic_step(epoch_element, ticket, first_x, first_y)
      require_that(repeat.outcome_name == OUTCOME_IDENTICAL_REPEAT_OF_AN_EARLIER_USE_GIVES_NO_SECOND_POINT and repeat.recovered_agent_key is None
                   and registry.list_the_recovered_agent_keys_of_one_epoch(epoch_element) == [], f"case {case_index}: an identical repeat gave a point or a key")
      counts["identical_repeat"] += 1
      other_value = registry.record_the_use_of_a_ticket_in_one_atomic_step(epoch_element, ticket, first_x, (first_y + 1) % ORACLE_PRIME)
      require_that(other_value.outcome_name == OUTCOME_SAME_LINE_POINT_WITH_ANOTHER_LINE_VALUE_IS_INCONSISTENT and other_value.recovered_agent_key is None
                   and registry.list_the_recovered_agent_keys_of_one_epoch(epoch_element) == [], f"case {case_index}: the same x with another y recovered a key or was not flagged")
      counts["inconsistent"] += 1
      off_the_line = registry.record_the_use_of_a_ticket_in_one_atomic_step(epoch_element, ticket, second_x, (second_y + 1) % ORACLE_PRIME)
      require_that(off_the_line.outcome_name == OUTCOME_SAME_LINE_POINT_WITH_ANOTHER_LINE_VALUE_IS_INCONSISTENT and registry.list_the_recovered_agent_keys_of_one_epoch(epoch_element) == [],
                   f"case {case_index}: a point off the line of this ticket recovered a 'key'")
      second_outcome = registry.record_the_use_of_a_ticket_in_one_atomic_step(epoch_element, ticket, second_x, second_y)
      require_that(second_outcome.outcome_name == OUTCOME_SECOND_POINT_OF_ONE_TICKET_RECOVERED_THE_AGENT_KEY and second_outcome.recovered_agent_key == key,
                   f"case {case_index}: the second point did not recover the key exactly")
      require_that(registry.list_the_recovered_agent_keys_of_one_epoch(epoch_element) == [key], f"case {case_index}: the recovered key was not recorded once")
      counts["recovered"] += 1
  print("      the agent that lost its book used ticket 0 again: the relying party refused it (speed_limit_ticket_already_used) and returned the key = the line through the two points = the relation's key")
  print(f"      then a ticket never used before by that agent was refused as banned; 200 random cases x 2 orders ({counts['recovered']} recoveries, {counts['identical_repeat']} identical repeats, "
        f"{counts['inconsistent']} inconsistent points), in memory and in SQLite: the key is recovered exactly and only from two points of one ticket")
  evidence["check_3"] = {"recovered_key": encode_field_element_as_wire_text(expected_key), "random_cases": 200, "counts": counts}
  return {"agent_index": 2, "key": expected_key, "server_a_seen_registry": seen_at_server_a, "first_presentation": first, "first_book": first_book}


# ==========================================================================================================================================================================
# 4. RC-25 test 2

def check_4_the_key_makes_no_valid_proof(material: Material, evidence: Dict[str, Any], caught: Dict[str, Any]) -> None:
  world = material.world
  agent = world.agents[2]
  key = caught["key"]
  banning_registry = caught["server_a_seen_registry"]
  book = SpeedLimitTicketBookHeldInProcessMemory()
  engine = helpers.ProofEngineThatRecordsEveryCallAndCanBeToldToFail()
  # (a) the key as a secret
  attempts = {}
  for description, candidate in (("the key itself", key), ("the key reduced modulo l", key % BABY_JUBJUB_PRIME_SUBGROUP_ORDER_L), ("the key reduced modulo l, plus one", key % BABY_JUBJUB_PRIME_SUBGROUP_ORDER_L + 1)):
    expected_reason = "secret_not_canonical" if not (1 <= candidate < BABY_JUBJUB_PRIME_SUBGROUP_ORDER_L) else "entry_not_on_the_list"
    try:
      helpers.create_presentation_with_the_recipe_function(world, helpers.AgentOfTheRateWorld(99, candidate, "urn:aid:global:id-zzzzz-zzzzz-zzzzz-zzzzz", 0), "GET /with-the-key",
                                                          helpers.make_fresh_challenge_wire_text(), book, engine=engine)
    except PresentationCannotBeCreated as refusal:
      require_that(refusal.reason_code == expected_reason, f"{description} as a secret: expected {expected_reason}, got {refusal.reason_code}")
      attempts[description] = refusal.reason_code
      continue
    raise AssertionError(f"{description} was accepted as a secret by the agent's creation function")
  require_that(engine.number_of_calls == 0, "a proof was attempted with the key as the secret")
  # (b) a genuine proof under the ticket and line value that the key makes (the relying party knows x: it chose the challenge)
  genuine = caught["first_presentation"]   # a valid presentation of the caught agent for its ticket 0; its proof is genuine
  forged_attempts = {}
  other_book_for_the_forgery = SpeedLimitTicketBookHeldInProcessMemory()
  for forged_place in (0, 1, 2):
    forged_challenge = helpers.make_fresh_challenge_wire_text()
    forged_request = f"GET /forged-{forged_place}"
    forged_x = material.line_point_of(forged_challenge, forged_request)
    forged_slope = compute_speed_limit_slope_of_one_ticket(key, forged_place)
    forged = dict(genuine)
    forged["challenge"] = forged_challenge
    forged["ticket"] = encode_field_element_as_wire_text(compute_speed_limit_ticket_from_slope(forged_slope))
    forged["line_value"] = encode_field_element_as_wire_text(compute_speed_limit_line_value(key, forged_slope, forged_x))
    for description, registry in (("a relying party that does not know the key", SeenTicketRegistryHeldInProcessMemory()), ("a relying party that knows the key", banning_registry)):
      result = material.judge(forged, forged_request, forged_challenge, registry)
      require_that(result.is_valid is False and result.reason_for_rejection == "proof_invalid",
                   f"place {forged_place}: a presentation with the ticket and line value of the key and a genuine proof was not refused as proof_invalid by {description}", str(result))
      forged_attempts[f"place_{forged_place}_{description}"] = result.reason_for_rejection
  # (c) the key recognises its own tickets at any point, and no one else's, and a ticket that is changed by one is not recognised
  for place in range(3):
    own_slope = compute_speed_limit_slope_of_one_ticket(key, place)
    own_ticket = compute_speed_limit_ticket_from_slope(own_slope)
    for point in (1, 2, 12345):
      own_value = compute_speed_limit_line_value(key, own_slope, point)
      require_that(tripwire.presentation_was_made_with_this_recovered_agent_key(key, own_ticket, point, own_value), f"the key does not recognise its own ticket {place} at x = {point}")
      require_that(not tripwire.presentation_was_made_with_this_recovered_agent_key(key, own_ticket, point, (own_value + 1) % ORACLE_PRIME),
                   f"the key recognises ticket {place} at x = {point} with a changed line value")
      require_that(not tripwire.presentation_was_made_with_this_recovered_agent_key(key, (own_ticket + 1) % ORACLE_PRIME, point, own_value),
                   f"the key recognises a changed ticket {place} at x = {point}")
  other_key = compute_speed_limit_agent_key_for_one_epoch(world.agents[1].secret_scalar, material.epoch.epoch_field_element)
  other_slope = compute_speed_limit_slope_of_one_ticket(other_key, 0)
  require_that(not tripwire.presentation_was_made_with_this_recovered_agent_key(key, compute_speed_limit_ticket_from_slope(other_slope), 7, compute_speed_limit_line_value(other_key, other_slope, 7)),
               "the key of a caught agent recognises the ticket of another agent")
  innocent_book = SpeedLimitTicketBookHeldInProcessMemory()
  innocent_challenge = helpers.make_fresh_challenge_wire_text()
  innocent_presentation = material.create(1, "GET /innocent", innocent_challenge, innocent_book)
  innocent_result = material.judge(innocent_presentation, "GET /innocent", innocent_challenge, banning_registry)
  require_that(innocent_result.is_valid, "another agent's presentation was refused by a relying party that knows the key of a caught agent", str(innocent_result))
  require_that(banning_registry.list_the_recovered_agent_keys_of_one_epoch(material.epoch.epoch_field_element) == [key], "the registry's keys changed")
  print(f"      the key as a secret: {attempts}; no proof was attempted")
  print("      3 forged presentations (genuine proof, the ticket and line value that the key makes for places 0, 1, 2) refused as proof_invalid by a relying party that knows the key and by one that does not")
  print("      the key recognises its own 3 tickets at 3 points each (and not with a ticket or value changed by one, nor another agent's ticket); another agent's presentation is accepted where the key is held")
  evidence["check_4"] = {"key_as_secret": attempts, "forged_presentations_refused": forged_attempts, "innocent_agent_accepted_where_the_key_is_known": True}


# ==========================================================================================================================================================================
# 5. RC-25 test 4

def check_5_an_identical_repeat_gives_no_second_point(material: Material, evidence: Dict[str, Any]) -> None:
  world = material.world
  agent = world.agents[4]
  epoch_element = material.epoch.epoch_field_element
  shared_seen_registry = SeenTicketRegistryHeldInProcessMemory()       # the two servers keep one registry (a database both use)
  challenges_of_server_one = SingleUseChallengeRegistryHeldInProcessMemory()
  challenges_of_server_two = SingleUseChallengeRegistryHeldInProcessMemory()
  book = SpeedLimitTicketBookHeldInProcessMemory()
  challenge, request_text = helpers.make_fresh_challenge_wire_text(), "PUT /the-one-request"
  first = material.create(4, request_text, challenge, book)
  first_result = material.judge(first, request_text, challenge, shared_seen_registry, challenges_of_server_one)
  require_that(first_result.is_valid, "the first use was refused", str(first_result))
  # the exact repeat: the same place, the same challenge and request, a new proof
  repeat = material.create(4, request_text, challenge, book, ticket_place_of_an_earlier_attempt_to_repeat_exactly=0)
  require_that(repeat["ticket"] == first["ticket"] and repeat["line_value"] == first["line_value"] and repeat["challenge"] == first["challenge"],
               "the exact repeat has another ticket, another y or another challenge: it must have the same ticket, the same x and the same y")
  require_that(repeat["proof"] != first["proof"], "the exact repeat carries the very same proof bytes (proofs are randomised: this suggests a replay of a stored value)")
  require_that(book.number_of_ticket_places_reserved_in_this_book(tripwire.compute_the_book_identity_of_an_agent_for_one_epoch(agent.secret_scalar, epoch_element)) == 1,
               "the exact repeat reserved a second place")
  same_server_result = material.judge(repeat, request_text, challenge, shared_seen_registry, challenges_of_server_one)
  require_that(same_server_result.is_valid is False and same_server_result.reason_for_rejection == "challenge_already_used",
               "the same server did not refuse the repeat as a replayed challenge (the challenge check comes before the ticket check)", str(same_server_result))
  other_server_result = material.judge(repeat, request_text, challenge, shared_seen_registry, challenges_of_server_two)
  require_that(other_server_result.is_valid is False and other_server_result.reason_for_rejection == "speed_limit_ticket_already_used"
               and other_server_result.agent_key_recovered_by_this_presentation is None, "a second server did not refuse the repeat as already used, or recovered a key", str(other_server_result))
  require_that(shared_seen_registry.list_the_recovered_agent_keys_of_one_epoch(epoch_element) == [], "an identical repeat recovered a key")
  exported = shared_seen_registry.export_every_record_for_comparison_with_another_registry()
  matching_records = [record for record in exported["seen_tickets"] if record["ticket"] == first["ticket"]]
  require_that(len(matching_records) == 1 and exported["recovered_agent_keys"] == [], "the registry holds more than the first point of the ticket")
  require_that(matching_records[0]["line_value"] == first["line_value"], "the registry's point is not the first use's")
  # a later use of the same place at another x still recovers the key (the repeat did not spoil the first point)
  later_challenge, later_request = helpers.make_fresh_challenge_wire_text(), "PUT /another-request"
  later = material.create(4, later_request, later_challenge, SpeedLimitTicketBookHeldInProcessMemory())
  later_result = material.judge(later, later_request, later_challenge, shared_seen_registry, SingleUseChallengeRegistryHeldInProcessMemory())
  expected_key = compute_speed_limit_agent_key_for_one_epoch(agent.secret_scalar, epoch_element)
  require_that(later_result.reason_for_rejection == "speed_limit_ticket_already_used" and later_result.agent_key_recovered_by_this_presentation == encode_field_element_as_wire_text(expected_key),
               "a later use at another x did not recover the key after an identical repeat", str(later_result))
  # what the agent refuses to repeat
  wrong_challenge = helpers.make_fresh_challenge_wire_text()
  expect_creation_refused("ticket_place_belongs_to_another_request", "a repeat with another challenge (another x)", lambda: material.create(
    4, request_text, wrong_challenge, book, ticket_place_of_an_earlier_attempt_to_repeat_exactly=0))
  expect_creation_refused("ticket_place_belongs_to_another_request", "a repeat with another request (another x)", lambda: material.create(
    4, "PUT /not-the-one-request", challenge, book, ticket_place_of_an_earlier_attempt_to_repeat_exactly=0))
  expect_creation_refused("ticket_place_was_never_reserved", "a repeat of a place that was never reserved", lambda: material.create(
    4, request_text, challenge, book, ticket_place_of_an_earlier_attempt_to_repeat_exactly=1))
  expect_creation_refused("ticket_place_outside_the_book", "a repeat of a place outside the book", lambda: material.create(
    4, request_text, challenge, book, ticket_place_of_an_earlier_attempt_to_repeat_exactly=world.ticket_limit_per_period))
  print("      the exact repeat (same place, same challenge, new proof) has the same ticket, the same x and the same y; the same server refuses it as a replayed challenge")
  print("      a second server with the shared registry refuses it as already used and recovers no key; the registry still holds exactly the first point; a later use at another x recovers the key")
  print("      the agent refuses a repeat with another challenge or request, of a place never reserved and of a place outside its book")
  evidence["check_5"] = {"repeat_has_same_ticket_and_value": True, "recovered_key_after_the_later_use": encode_field_element_as_wire_text(expected_key)}


# ==========================================================================================================================================================================
# 6. reserve before proving

RESERVING_SUBPROCESS_SOURCE = """
import os, sys
sys.path.insert(0, sys.argv[1])
from airs_zero_knowledge_privacy_recipes.agent.speed_limit_ticket_books_that_reserve_each_place_before_proving import SpeedLimitTicketBookStoredInSqliteDatabase, TicketBookIsUsedUp
book = SpeedLimitTicketBookStoredInSqliteDatabase(sys.argv[2])
print("ready", flush=True)
while not os.path.exists(sys.argv[5]):  # every process waits here until the gate has seen all of them ready, so that they all start to reserve at the same moment
  pass
places = []
for attempt in range(int(sys.argv[3])):
  try:
    places.append(book.reserve_the_next_ticket_place_for_one_line_point_before_proving(12345, int(sys.argv[4]), 777 + attempt))
  except TicketBookIsUsedUp:
    places.append(-1)
print(",".join(str(place) for place in places))
"""


def run_simultaneous_reserving_processes(database_path: Path, number_of_processes: int, reservations_per_process: int, limit: int) -> List[int]:
  """Starts the processes, waits until every one of them has opened the book and says 'ready', then lets them all begin at the same moment (a file appears) and returns every place that
  they were given (-1 where the book was used up). Without this common start the processes would run one after the other (each needs a moment to start Python), two processes would
  hardly ever write at the same moment, and a book that took no write lock first would not be seen failing: gate mutation checks found that (phase 3, first run). A process that fails -
  for example with `database is locked`, which is what two writers at the same moment get from a transaction that took no write lock first - fails the gate."""
  go_path = database_path.with_suffix(".go")
  processes = [subprocess.Popen([sys.executable, "-c", RESERVING_SUBPROCESS_SOURCE, str(PROJECT_ROOT / "python"), str(database_path), str(reservations_per_process), str(limit), str(go_path)],
                                stdout=subprocess.PIPE, text=True) for _ in range(number_of_processes)]
  places: List[int] = []
  try:
    for process in processes:
      require_that(process.stdout.readline().strip() == "ready", "a reserving process did not report that it was ready")
    go_path.write_text("go")
    for process in processes:
      output, _ = process.communicate(timeout=120)
      require_that(process.returncode == 0, "a reserving process failed (two processes that write to one book at the same moment must wait for each other, not fail)")
      places.extend(int(text) for text in output.strip().split(","))
  finally:
    go_path.write_text("go")  # no process may stay behind waiting for it, whatever happened
    for process in processes:
      if process.poll() is None:
        process.kill()
  return places


def check_6_the_place_is_reserved_before_proving(material: Material, evidence: Dict[str, Any]) -> None:
  world = material.world
  epoch_element = material.epoch.epoch_field_element
  scratch = Path(tempfile.mkdtemp(prefix="c3_2_books_"))
  agent = world.agents[5]
  book_identity = tripwire.compute_the_book_identity_of_an_agent_for_one_epoch(agent.secret_scalar, epoch_element)
  durable_book = SpeedLimitTicketBookStoredInSqliteDatabase(scratch / "book.sqlite")
  second_connection_to_the_same_book = SpeedLimitTicketBookStoredInSqliteDatabase(scratch / "book.sqlite")
  seen_by_the_observer: List[int] = []
  engine = helpers.ProofEngineThatRecordsEveryCallAndCanBeToldToFail(
    numbers_of_the_calls_that_crash=(1,), observer_called_before_the_real_engine=lambda circuit_input: seen_by_the_observer.append(
      second_connection_to_the_same_book.number_of_ticket_places_reserved_in_this_book(book_identity)))
  # attempt 1 crashes while proving: the place was reserved first and stays used up
  crashed_challenge = helpers.make_fresh_challenge_wire_text()
  try:
    material.create(5, "GET /crash", crashed_challenge, durable_book, engine=engine)
  except RuntimeError as crash:
    require_that("simulated crash" in str(crash), "the failure of the attempt is not the simulated crash")
  else:
    raise AssertionError("the simulated crash did not reach the caller")
  require_that(seen_by_the_observer == [1], "when the proof engine ran, the place was not yet reserved in the durable book (seen through a second connection)", str(seen_by_the_observer))
  require_that(durable_book.number_of_ticket_places_reserved_in_this_book(book_identity) == 1, "the crashed attempt did not leave its place used up")
  # attempt 2 (a new challenge, as the agent would have to ask for) takes place 1, not place 0
  second_challenge = helpers.make_fresh_challenge_wire_text()
  second = material.create(5, "GET /after-the-crash", second_challenge, durable_book, engine=engine)
  require_that(engine.circuit_inputs_of_every_call[-1]["ticket_place"] == "1", "the attempt after a crash did not take the next place", str(engine.circuit_inputs_of_every_call[-1]))
  require_that(seen_by_the_observer == [1, 2], "the second attempt did not reserve before proving", str(seen_by_the_observer))
  second_result = material.judge(second, "GET /after-the-crash", second_challenge, SeenTicketRegistryHeldInProcessMemory())
  require_that(second_result.is_valid, "the presentation after the crash was refused", str(second_result))
  # the book survives a restart (a new object on the same file), is in an owner-only file, and one book serves every list of the agent
  restarted = SpeedLimitTicketBookStoredInSqliteDatabase(scratch / "book.sqlite")
  require_that(restarted.number_of_ticket_places_reserved_in_this_book(book_identity) == 2, "the restarted book does not remember its reservations")
  file_mode = stat.S_IMODE(os.stat(scratch / "book.sqlite").st_mode)
  require_that(file_mode == 0o600, f"the book file is not readable by its owner only (mode {oct(file_mode)})")
  list_two_challenge = helpers.make_fresh_challenge_wire_text()
  list_two_presentation = material.create(5, "GET /on-the-second-list", list_two_challenge, restarted, ticket_limit_per_period=world.second_rate_list_ticket_limit_per_period,
                                          published_list_text=world.second_published_list_text, signed_root_record=world.second_signed_root_record)
  expected_ticket, _ = tripwire.compute_speed_limit_ticket_and_line_value_of_one_use(
    agent.secret_scalar, epoch_element, 2, material.line_point_of(list_two_challenge, "GET /on-the-second-list"))
  require_that(list_two_presentation["ticket"] == encode_field_element_as_wire_text(expected_ticket),
               "the second list's presentation did not use place 2 of the SAME book (two lists must not hand out one place twice)")
  require_that(material.judge(list_two_presentation, "GET /on-the-second-list", list_two_challenge, SeenTicketRegistryHeldInProcessMemory(),
                              ticket_limit_per_period=world.second_rate_list_ticket_limit_per_period, trusted_signed_list_roots=world.second_trusted_signed_list_roots).is_valid,
               "the second list's presentation was refused")
  # three places of the shared book are now used (0 by the crash, 1 on the first list, 2 on the second list): the first list's limit of 3 is reached although only one of its own
  # presentations was made, and the second list (limit 4) still has place 3
  calls_before_the_refusal = engine.number_of_calls
  expect_creation_refused("ticket_book_used_up", "the fourth place of a book that serves a list with limit 3, after places were used on both lists", lambda: material.create(
    5, "GET /one-too-many", helpers.make_fresh_challenge_wire_text(), restarted, engine=engine))
  require_that(engine.number_of_calls == calls_before_the_refusal, "a proof was made for a refused request")
  require_that(restarted.number_of_ticket_places_reserved_in_this_book(book_identity) == 3, "the refused request reserved a place")
  # simultaneous reservations: threads (memory and SQLite) and processes (SQLite)
  limit_for_the_race = 5
  results_by_storage: Dict[str, List[int]] = {}
  for storage_name, make_book in (("memory", SpeedLimitTicketBookHeldInProcessMemory), ("sqlite", lambda: SpeedLimitTicketBookStoredInSqliteDatabase(scratch / "race.sqlite"))):
    shared_book = make_book()
    barrier = threading.Barrier(8)

    def reserve_one(thread_index: int) -> int:
      barrier.wait()
      try:
        return shared_book.reserve_the_next_ticket_place_for_one_line_point_before_proving(4242, limit_for_the_race, 100 + thread_index)
      except TicketBookIsUsedUp:
        return -1
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
      outcomes = list(pool.map(reserve_one, range(8)))
    results_by_storage[storage_name] = sorted(outcomes)
    require_that(sorted(place for place in outcomes if place >= 0) == list(range(limit_for_the_race)) and outcomes.count(-1) == 8 - limit_for_the_race,
                 f"{storage_name}: 8 simultaneous reservations in a book of {limit_for_the_race} did not give each place exactly once and refuse the rest", str(sorted(outcomes)))
  places_of_the_processes = run_simultaneous_reserving_processes(scratch / "processes.sqlite", 4, 3, 8)
  granted = sorted(place for place in places_of_the_processes if place >= 0)
  require_that(granted == list(range(8)) and places_of_the_processes.count(-1) == 12 - 8, "4 processes x 3 reservations in a book of 8 did not give each place exactly once", str(sorted(places_of_the_processes)))
  places_of_the_many_reservations = run_simultaneous_reserving_processes(scratch / "many_reservations.sqlite", 4, 25, 100)
  require_that(sorted(places_of_the_many_reservations) == list(range(100)), "4 processes x 25 reservations in a book of 100 did not give each of the 100 places exactly once",
               str(sorted(places_of_the_many_reservations))[:300])
  durable_book.forget_this_book(book_identity)
  require_that(durable_book.number_of_ticket_places_reserved_in_this_book(book_identity) == 0, "a forgotten book still has reservations")
  print("      when the proof engine ran, the place was already reserved in the durable book (seen through a second connection); a crash while proving used its place up; the next attempt took place 1")
  print("      the book survived a restart, is an owner-only file (0600), and serves both lists of the agent: place 2 went to the second list, and the first list (limit 3) was then used up")
  print(f"      8 threads x book of 5: memory {results_by_storage['memory']}, SQLite {results_by_storage['sqlite']}; 4 processes (started together) x 3 reservations in a book of 8: places {granted}")
  print("      4 processes (started together) x 25 reservations in a book of 100: every place from 0 to 99 was given exactly once and no process failed")
  evidence["check_6"] = {"seen_before_proving": seen_by_the_observer, "race_results": results_by_storage, "places_granted_to_4_processes": granted,
                         "places_granted_to_4_processes_with_25_reservations_each": len(places_of_the_many_reservations)}


# ==========================================================================================================================================================================
# 7. the order of the refusals

def check_7_every_refusal_of_the_verifier_in_the_documented_order(material: Material, evidence: Dict[str, Any]) -> None:
  world = material.world
  agent = world.agents[3]
  spec_order = json.loads((PROJECT_ROOT / "spec" / "error_codes.json").read_text(encoding="utf-8"))["verification_order"]
  book = SpeedLimitTicketBookHeldInProcessMemory()
  request_text = "GET /the-base-request"
  challenge = helpers.make_fresh_challenge_wire_text()
  base = material.create(3, request_text, challenge, book)
  other_ticket_challenge, other_ticket_request = helpers.make_fresh_challenge_wire_text(), "GET /another-request"
  other_ticket = material.create(3, other_ticket_request, other_ticket_challenge, book)
  signing_seed = world.publisher_signing_seed_hexadecimal
  root_number = int(base["list_root"], 16)
  record = world.signed_root_record

  def depth_nineteen_record() -> Dict[str, Any]:
    return create_signed_root_record(signing_seed, world.rate_list_name, record["list_version"], record["entry_count"], record["issued_at"], 19, root_number)

  def copy_with(**changes) -> Dict[str, Any]:
    changed = dict(base)
    changed.update(changes)
    return changed

  banned_registry = SeenTicketRegistryHeldInProcessMemory()
  caught_key = compute_speed_limit_agent_key_for_one_epoch(agent.secret_scalar, material.epoch.epoch_field_element)
  banned_registry.import_the_records_of_another_registry_and_return_the_newly_recovered_keys(
    {"seen_tickets": [], "recovered_agent_keys": [{"epoch": encode_field_element_as_wire_text(material.epoch.epoch_field_element), "agent_key": encode_field_element_as_wire_text(caught_key)}]})
  spent_challenge_registry = SingleUseChallengeRegistryHeldInProcessMemory()
  require_that(spent_challenge_registry.try_to_record_this_challenge_as_accepted_exactly_once(challenge), "the registry for the replay case was not empty")
  already_seen_registry = SeenTicketRegistryHeldInProcessMemory()
  already_seen_registry.record_the_use_of_a_ticket_in_one_atomic_step(
    material.epoch.epoch_field_element, int(base["ticket"], 16), material.line_point_of(challenge, request_text), int(base["line_value"], 16))
  lone_surrogate = "GET /\ud800"

  # each case: (expected first reason, keyword options of the verifier call, the presentation, the request text, the challenge the verifier expects, registries or None for fresh ones)
  cases: List[Tuple[str, Dict[str, Any]]] = [
    ("presentation_not_an_object", dict(presentation=["not", "an", "object"])),
    ("presentation_wrong_recipe", dict(presentation=copy_with(recipe="scoped-nickname-presentation"))),
    ("presentation_field_missing", dict(presentation={name: value for name, value in base.items() if name != "ticket"})),
    ("presentation_field_malformed", dict(presentation=copy_with(ticket="0x12"))),
    ("presentation_field_malformed", dict(presentation=copy_with(period=2026))),
    ("relying_party_origin_invalid", dict(relying_party_origin="ftp://api.example")),
    ("speed_limit_period_invalid", dict(period_text="2026|12")),
    ("speed_limit_request_invalid", dict(request_text=lone_surrogate)),
    ("expected_challenge_invalid", dict(expected_challenge="not-a-challenge")),
    ("scope_mismatch", dict(relying_party_origin="https://other.example")),
    ("speed_limit_period_mismatch", dict(period_text="2026-12-16")),
    ("challenge_mismatch", dict(expected_challenge=helpers.make_fresh_challenge_wire_text())),
    ("roots_not_verified", dict(trusted_signed_list_roots=[record])),
    ("root_not_trusted", dict(trusted_signed_list_roots=world.second_trusted_signed_list_roots)),
    ("root_too_old", dict(now_unix_seconds=helpers.WORLD_CLOCK_UNIX_SECONDS + DEFAULT_MAXIMUM_ROOT_AGE_IN_SECONDS + 1)),
    ("root_issued_in_the_future", dict(now_unix_seconds=helpers.WORLD_CLOCK_UNIX_SECONDS - 10 ** 5)),
    ("root_depth_mismatch", dict(trusted_signed_list_roots=trust_signed_list_roots([depth_nineteen_record()], [world.publisher_public_key_hexadecimal]))),
    ("list_too_small", dict(minimum_list_size=7)),
    ("proof_malformed", dict(presentation=copy_with(proof="!!! not base64 !!!"))),
    ("proof_invalid", dict(presentation=copy_with(ticket=other_ticket["ticket"]))),
    ("proof_invalid", dict(presentation=copy_with(line_value=encode_field_element_as_wire_text((int(base["line_value"], 16) + 1) % ORACLE_PRIME)))),
    ("proof_invalid", dict(presentation=copy_with(proof=other_ticket["proof"]))),
    ("proof_invalid", dict(ticket_limit_per_period=world.ticket_limit_per_period + 1)),
    ("speed_limit_agent_banned_for_this_period", dict(seen_ticket_registry=banned_registry)),
    ("challenge_already_used", dict(challenge_registry=spent_challenge_registry)),
    ("speed_limit_ticket_already_used", dict(seen_ticket_registry=already_seen_registry)),
  ]
  reasons_seen_in_order: List[str] = []
  for expected_reason, options in cases:
    presentation = options.pop("presentation", base)
    case_request = options.pop("request_text", request_text)
    case_challenge = options.pop("expected_challenge", challenge)
    seen_registry = options.pop("seen_ticket_registry", None)
    seen_registry = SeenTicketRegistryHeldInProcessMemory() if seen_registry is None else seen_registry     # `is None`, never truthiness: a registry of the case is used as it is
    challenge_registry = options.pop("challenge_registry", None)
    challenge_registry = SingleUseChallengeRegistryHeldInProcessMemory() if challenge_registry is None else challenge_registry
    tickets_before = seen_registry.number_of_tickets_currently_remembered()
    challenges_before = challenge_registry.number_of_challenges_currently_remembered()
    result = material.judge(presentation, case_request, case_challenge, seen_registry, challenge_registry, **options)
    require_that(result.is_valid is False and result.reason_for_rejection == expected_reason and result.ticket is None,
                 f"expected the refusal {expected_reason}, got {result}", json.dumps({key: value for key, value in options.items() if key in ("period_text", "relying_party_origin", "minimum_list_size")}))
    if expected_reason not in ("challenge_already_used", "speed_limit_ticket_already_used"):
      require_that(seen_registry.number_of_tickets_currently_remembered() == tickets_before, f"{expected_reason}: the refusal recorded a ticket")
      require_that(challenge_registry.number_of_challenges_currently_remembered() == challenges_before, f"{expected_reason}: the refusal spent a challenge")
    reasons_seen_in_order.append(expected_reason)
  # the order itself: the codes of the cases that are in the documented list never come back in an earlier position than the case before them
  positions = [spec_order.index(reason) for reason in reasons_seen_in_order]
  require_that(positions == sorted(positions), "the cases are not in the documented order of the checks: the gate itself is inconsistent", str(positions))
  # the line point of 0 (a chance of 2^-253): fault injection into the hash that derives x, the agent side and the verifier side
  with mock.patch.object(tripwire, "compute_speed_limit_line_point_from_challenge_and_request", return_value=0):
    book_for_the_zero = SpeedLimitTicketBookHeldInProcessMemory()
    engine_for_the_zero = helpers.ProofEngineThatRecordsEveryCallAndCanBeToldToFail()
    expect_creation_refused("line_point_is_zero", "the agent was given a challenge whose x is 0", lambda: material.create(
      3, request_text, challenge, book_for_the_zero, engine=engine_for_the_zero))
    require_that(engine_for_the_zero.number_of_calls == 0 and book_for_the_zero.number_of_ticket_places_reserved_in_this_book(
      tripwire.compute_the_book_identity_of_an_agent_for_one_epoch(agent.secret_scalar, material.epoch.epoch_field_element)) == 0,
      "the agent reserved a place or made a proof for x = 0")
    zero_result = material.judge(base, request_text, challenge, SeenTicketRegistryHeldInProcessMemory())
    require_that(zero_result.is_valid is False and zero_result.reason_for_rejection == "speed_limit_line_point_is_zero", "the verifier did not refuse x = 0", str(zero_result))
  reasons_seen_in_order.insert(reasons_seen_in_order.index("scope_mismatch"), "speed_limit_line_point_is_zero")
  # the accepted case records exactly one ticket and one challenge
  final_seen, final_challenges = SeenTicketRegistryHeldInProcessMemory(), SingleUseChallengeRegistryHeldInProcessMemory()
  accepted = material.judge(base, request_text, challenge, final_seen, final_challenges)
  require_that(accepted.is_valid and final_seen.number_of_tickets_currently_remembered() == 1 and final_challenges.number_of_challenges_currently_remembered() == 1,
               "the honest presentation was not accepted exactly once with one ticket and one challenge recorded", str(accepted))
  # The codes that R4 cannot give, written out by hand (never taken from the `when` text of the specification: a wrong label there must not be able to take a code that R4 CAN give out of this check).
  # The first two belong to R1 to R3; the nine after them belong to recipe R8 (phase 4, DECISIONS F43), whose verifier has its own gate (C4.2, C4.4). They were added to `verification_order`
  # in phase 4; the obligation of this check, that every code R4 can give is exercised, is unchanged.
  # The last one, `disclosure_agent_key_mismatch`, belongs to recipe R5 (phase 5, DECISIONS F49 and F53), whose verifier has its own gates (C5.2, C5.4): the only code that raises it is
  # `verify_sealed_identifier_presentation_or_reject` of the Python and the JavaScript library (`rg disclosure_agent_key_mismatch python javascript` finds no other file). This check failed on it in the
  # final-tree regression of milestone 3 (a code added to `verification_order` in phase 5 that this hand-written list did not yet know); the obligation of the check is unchanged.
  codes_that_r4_cannot_give = ["nickname_period_invalid", "participation_already_recorded",
                               "reputation_period_invalid", "trusted_issuers_mismatch", "refuse_at_mismatch", "marks_list_mismatch", "marks_roots_not_verified", "marks_root_not_trusted",
                               "marks_root_too_old", "marks_root_issued_in_the_future", "marks_root_depth_mismatch", "disclosure_agent_key_mismatch"]
  require_that(all(code in spec_order for code in codes_that_r4_cannot_give), "a code that R4 is said not to give is not in the documented order (a mistyped name)")
  reachable = [code for code in spec_order if code not in codes_that_r4_cannot_give]
  not_exercised = [code for code in reachable if code not in reasons_seen_in_order]
  require_that(not not_exercised, f"codes of the documented order that R4 can give and no case covers: {not_exercised}")
  print(f"      {len(cases)} cases + the x = 0 fault injection (agent and verifier): every reachable code of the documented order ({len(reachable)}) was the first refusal exactly once or more, none recorded a ticket or spent a challenge")
  print("      the codes that R4 cannot give are `nickname_period_invalid` (R1, R3), `participation_already_recorded` (R3), the nine codes of recipe R8 and `disclosure_agent_key_mismatch` (R5); the one accepted case recorded one ticket and one challenge")
  evidence["check_7"] = {"cases": len(cases), "reachable_codes_in_the_documented_order": reachable, "codes_that_r4_cannot_give": codes_that_r4_cannot_give}


# ==========================================================================================================================================================================

def run_check_3_and_keep_what_it_caught_for_check_4(evidence: Dict[str, Any], material: Material) -> None:
  material.what_check_3_caught = check_3_two_shares_of_one_ticket_reveal_the_key_exactly(material, evidence)


def run_check_4_with_what_check_3_caught(evidence: Dict[str, Any], material: Material) -> None:
  check_4_the_key_makes_no_valid_proof(material, evidence, material.what_check_3_caught)


# The checks in their order, each as (description, function(evidence, material)); the gate runs them in this order, and tools/mutation_checks_of_the_phase_3_gates.py runs the first
# checks against deliberately broken copies of the library.
CHECKS = [
  ("the rate list of the real publisher, over HTTP: the limit is public, the file holds the rate entries, a real presentation from the fetched list is accepted",
   lambda evidence, material: check_1_the_rate_list_of_the_real_publisher_over_http(material, evidence)),
  ("the honest flow: three tickets, three requests, the fourth refused by the agent with no proof made",
   lambda evidence, material: check_2_the_honest_flow_and_the_fourth_ticket(material, evidence)),
  ("RC-25 test 1: two shares of one ticket reveal the agent's key, exactly", run_check_3_and_keep_what_it_caught_for_check_4),
  ("RC-25 test 2: the key makes no valid proof", run_check_4_with_what_check_3_caught),
  ("RC-25 test 4: an identical repeat gives no second point", lambda evidence, material: check_5_an_identical_repeat_gives_no_second_point(material, evidence)),
  ("reserve the place before proving: durable, crash-safe, race-free, one book for every list of an agent",
   lambda evidence, material: check_6_the_place_is_reserved_before_proving(material, evidence)),
  ("the order of the refusals of the R4 verifier, and what a refusal does not record",
   lambda evidence, material: check_7_every_refusal_of_the_verifier_in_the_documented_order(material, evidence))]
if len(CHECKS) != NUMBER_OF_CHECKS:
  raise AssertionError("the list of checks and NUMBER_OF_CHECKS disagree")


def build_shared_material() -> Material:
  return Material()


def main() -> None:
  evidence: Dict[str, Any] = {"random_seed": RANDOM_SEED}
  started = time.monotonic()
  material = build_shared_material()
  for check_index, (description, check) in enumerate(CHECKS, start=1):
    print_check_banner(check_index, NUMBER_OF_CHECKS, description)
    check(evidence, material)
    print("      PASS")
  evidence["totals"] = {"real_proofs_made": material.proofs_made, "presentations_judged": material.presentations_judged,
                        "seconds_proving": round(material.seconds_proving, 1), "seconds_verifying": round(material.seconds_verifying, 1), "seconds_whole_gate": round(time.monotonic() - started, 1)}
  toolchain.write_evidence_json("phase_c3_2_rc25_tests", evidence)
  print(f"      real proofs {material.proofs_made}, presentations judged {material.presentations_judged}, whole gate {time.monotonic() - started:.0f} s")
  print("\n=== ALL PHASE 3 R4 RC-25 TESTS (C3.2) CHECKS PASS ===")


if __name__ == "__main__":
  main()
