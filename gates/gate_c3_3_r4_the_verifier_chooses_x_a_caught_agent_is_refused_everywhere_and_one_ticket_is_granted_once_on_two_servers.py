"""Phase 3 gate C3.3 R4 "SPEED LIMIT" -- the verifier chooses x; a caught agent is refused everywhere that was told; one ticket is granted once on two servers.
PHASE_GATES C3.3: "Verifier-side x derivation from the verifier's own challenge; tickets of a caught agent all refused; simultaneous use of one ticket on two servers grants once
(atomic spent set)." Contract RC-25 (REPO_CONTRACT line 166): "record first use atomically; test simultaneous claims and key recovery".
RUN PRECONDITIONS: `npm ci` done; project virtualenv python (.venv312/bin/python); parameters built (`make parameters`). Localhost files only; no network.

What is under test is the REAL library: the recipe's public create and verify functions (real Groth16 proofs made by the Node snarkjs worker and checked by the pure-Python verifier), the
ticket books and the seen-ticket registries (in memory and in SQLite files shared by several threads, connections and processes). The expectations are written HERE, by hand, from the
meaning of the contract: the verifier's line point is worked out in this file from the Poseidon hash and the label, not by the library's own derivation function; the agent's key and the
tickets it makes come from the executable relation of Appendix B (the oracle that gate C3.1 compared with the compiled circuit); the counts of the races are written out below.

Checks -- GATED vs REPORTED:
   1. the verifier chooses x: GATED -- neither public function has a parameter through which a presenter or an agent could hand over x, the epoch or the scope (the parameter lists are written
      out in this file); the x that a verifier uses is H(rate_x, ITS challenge, string_to_field(request, ITS request text)): 200 random pairs equal the oracle's, are never 0, and change when
      either the challenge or the request changes; a presentation made for one challenge is refused by a verifier that issued another (`challenge_mismatch`); for the right challenge but another
      request text it is refused as `proof_invalid`; a presentation whose challenge member was changed to the verifier's own is refused as `proof_invalid` (the proof is bound to the x of
      the original challenge); two servers that issue different challenges to one agent for the same request text get different points and each accepts only its own.
   2. a caught agent is refused everywhere that was told: GATED -- after a second point of ticket 0 was used at server A, A refuses every ticket of that agent for that period (the first
      presentation again, the unused places 1 and 2, and place 3 of the agent's second list: one book serves every list) as `speed_limit_agent_banned_for_this_period`; another agent, the next
      period and another origin are accepted; a server B that was not told still accepts the agent; after the records of A went through JSON text into B, B refuses the agent too and a second
      import changes nothing; a server C that was never told still accepts it; imports that are malformed in any way change nothing, even when their first records are good.
   3. one ticket used at the same moment is granted once: GATED -- 24 threads (one registry in memory; one SQLite file with a registry object for each thread) and 4 processes (one SQLite
      file) record, at one start signal, many tickets that each get one use per thread or process: for every ticket exactly one use is `first_use_of_this_ticket_was_recorded`, every other use
      of a different point recovers the same key (once), and identical points never recover a key; two servers on one SQLite file, judging two real presentations of one ticket at the same
      moment, accept exactly one (and the other is refused with the recovered key); one presentation judged at the same moment by two servers is accepted once and recovers no key.
   4. two servers that share nothing: GATED -- an agent that uses ticket 0 once at each of two servers is accepted by both (neither has two points); neither recovers a key alone; after each
      has imported the other's records both have the key and refuse every other ticket of the agent.

Artifact: evidence/phase_c3_3_the_verifier_chooses_x_the_ban_and_the_race.json
Approximate runtime: 3 minutes (23 real proofs and 38 judged presentations; measured 165 s once on the shared 72-CPU machine).
"""
import concurrent.futures
import inspect
import json
import random
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "python"))
sys.path.insert(0, str(PROJECT_ROOT / "tools"))
import dev_toolchain as toolchain  # noqa: E402
import phase3_gate_helpers as helpers  # noqa: E402
from airs_zero_knowledge_privacy_recipes.agent.speed_limit_ticket_books_that_reserve_each_place_before_proving import SpeedLimitTicketBookHeldInProcessMemory  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core import speed_limit_tickets_and_the_tripwire as tripwire  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.bn254_field_and_baby_jubjub_constants import BABY_JUBJUB_PRIME_SUBGROUP_ORDER_L  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.hash_uses_with_domain_separation_labels import (  # noqa: E402
  LABEL_FOR_RATE_X, compute_speed_limit_agent_key_for_one_epoch, compute_speed_limit_slope_of_one_ticket, compute_speed_limit_ticket_from_slope)
from airs_zero_knowledge_privacy_recipes.core.poseidon_hash_over_bn254_scalar_field import poseidon_hash_of_field_elements  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.protocol_conventions_and_encodings import (  # noqa: E402
  convert_text_to_field_element_by_purpose, decode_challenge_from_wire_text, encode_field_element_as_wire_text)
from airs_zero_knowledge_privacy_recipes.core.single_use_challenge_registry import SingleUseChallengeRegistryHeldInProcessMemory  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.speed_limit_seen_ticket_registries_of_the_relying_party import (  # noqa: E402
  OUTCOME_FIRST_USE_OF_THIS_TICKET_WAS_RECORDED, OUTCOME_IDENTICAL_REPEAT_OF_AN_EARLIER_USE_GIVES_NO_SECOND_POINT, OUTCOME_SECOND_POINT_OF_ONE_TICKET_RECOVERED_THE_AGENT_KEY,
  SeenTicketRegistryHeldInProcessMemory, SeenTicketRegistryStoredInSqliteDatabase)

RANDOM_SEED = 20261223
NUMBER_OF_CHECKS = 4


def print_check_banner(check_index, check_count, description):
  print(f"[{check_index}/{check_count}] {description} ...")


def require_that(condition, description_of_what_must_hold, details=""):
  if not condition:
    raise AssertionError(f"{description_of_what_must_hold} {details}".strip())


class Server:
  """One server of a relying party: its own seen-ticket registry (which may be shared with other servers) and its own challenge registry, as one process would have."""

  def __init__(self, name: str, seen_ticket_registry: Any = None) -> None:
    self.name = name
    self.seen = SeenTicketRegistryHeldInProcessMemory() if seen_ticket_registry is None else seen_ticket_registry
    self.challenges = SingleUseChallengeRegistryHeldInProcessMemory()


class Material:
  """The rate world (real publisher, 6 agents, two rate lists) and counters of the real work done."""

  def __init__(self):
    self.world = helpers.build_rate_world("c3-3-world")
    self.epoch = tripwire.derive_speed_limit_epoch_from_origin_and_period_text(self.world.relying_party_origin, self.world.period_text)
    self.proofs_made = 0
    self.presentations_judged = 0

  def create(self, agent_index: int, request_text: str, challenge: str, book: Any, **options) -> Dict[str, Any]:
    presentation = helpers.create_presentation_with_the_recipe_function(self.world, self.world.agents[agent_index], request_text, challenge, book, **options)
    self.proofs_made += 1
    return presentation

  def judge_at(self, server: Server, presentation: Any, request_text: Any, challenge: Any, **options) -> Any:
    result = helpers.verify_presentation_with_the_recipe_function(self.world, presentation, request_text, challenge, server.seen, server.challenges, **options)
    self.presentations_judged += 1
    return result


def the_line_point_that_a_verifier_works_out_written_in_this_gate(challenge_wire_text: str, request_text: str) -> int:
  """x = H(label rate_x, challenge, string_to_field(request, request text)): the Poseidon hash and the label, not the library's derivation function."""
  return poseidon_hash_of_field_elements([LABEL_FOR_RATE_X, decode_challenge_from_wire_text(challenge_wire_text), convert_text_to_field_element_by_purpose("request", request_text)])


# ==========================================================================================================================================================================
# 1. the verifier chooses x

PARAMETER_NAMES_OF_THE_CREATE_FUNCTION_AS_WRITTEN_BY_HAND = {
  "secret_scalar", "published_list_text", "signed_root_record", "trusted_publisher_public_keys_hexadecimal", "relying_party_origin", "period_text", "request_text", "challenge",
  "ticket_limit_per_period", "ticket_book", "ticket_place_of_an_earlier_attempt_to_repeat_exactly", "minimum_list_size", "maximum_root_age_in_seconds", "now_unix_seconds",
  "groth16_proof_generation_engine"}
PARAMETER_NAMES_OF_THE_VERIFY_FUNCTION_AS_WRITTEN_BY_HAND = {
  "presentation", "relying_party_origin", "period_text", "request_text", "expected_challenge", "ticket_limit_per_period", "trusted_signed_list_roots", "maximum_root_age_in_seconds",
  "minimum_list_size", "challenge_registry", "seen_ticket_registry", "now_unix_seconds", "groth16_verification_engine"}


def check_1_the_verifier_chooses_x(material: Material, evidence: Dict[str, Any]) -> None:
  world = material.world
  module = helpers.load_python_r4_module()
  # (a) no parameter hands over x, the epoch, the scope, the line value or the ticket
  create_parameters = set(inspect.signature(module.create_speed_limit_presentation).parameters)
  verify_parameters = set(inspect.signature(module.verify_speed_limit_presentation).parameters)
  require_that(create_parameters == PARAMETER_NAMES_OF_THE_CREATE_FUNCTION_AS_WRITTEN_BY_HAND,
               "the create function's parameters are not the ones this gate lists (a new parameter must be examined: can it hand over x?)", str(sorted(create_parameters ^ PARAMETER_NAMES_OF_THE_CREATE_FUNCTION_AS_WRITTEN_BY_HAND)))
  require_that(verify_parameters == PARAMETER_NAMES_OF_THE_VERIFY_FUNCTION_AS_WRITTEN_BY_HAND,
               "the verify function's parameters are not the ones this gate lists (a new parameter must be examined: can it hand over x?)", str(sorted(verify_parameters ^ PARAMETER_NAMES_OF_THE_VERIFY_FUNCTION_AS_WRITTEN_BY_HAND)))
  for fragment in ("line_point", "line_value", "epoch", "scope", "slope", "ticket_value", "x"):
    require_that(not any(name == fragment or name.startswith(fragment + "_") or name.endswith("_" + fragment) for name in create_parameters | verify_parameters),
                 f"a parameter of the public functions names {fragment!r}")
  # (b) the x of a verifier is H(rate_x, its challenge, its request): 200 random pairs
  random_source = random.Random(RANDOM_SEED)
  distinct_points = set()
  for _ in range(200):
    challenge = helpers.make_fresh_challenge_wire_text()
    request_text = f"GET /item/{random_source.randrange(10 ** 9)}"
    expected_x = the_line_point_that_a_verifier_works_out_written_in_this_gate(challenge, request_text)
    require_that(expected_x != 0, "x came out as 0 in 200 random cases (chance about 2^-245)")
    require_that(tripwire.derive_speed_limit_line_point_from_challenge_and_request_text(decode_challenge_from_wire_text(challenge), request_text) == expected_x,
                 "the library's x is not H(rate_x, challenge, request)")
    other_challenge = helpers.make_fresh_challenge_wire_text()
    require_that(the_line_point_that_a_verifier_works_out_written_in_this_gate(other_challenge, request_text) != expected_x, "another challenge gave the same x")
    require_that(the_line_point_that_a_verifier_works_out_written_in_this_gate(challenge, request_text + "?") != expected_x, "another request text gave the same x")
    distinct_points.add(expected_x)
  require_that(len(distinct_points) == 200, "two of 200 random (challenge, request) pairs gave the same x")
  # (c) what a verifier does with a presentation made for another challenge, another request, or relabelled
  agent_index = 0
  book = SpeedLimitTicketBookHeldInProcessMemory()
  challenge_one, request_one = helpers.make_fresh_challenge_wire_text(), "GET /search?q=one"
  presentation = material.create(agent_index, request_one, challenge_one, book)
  server = Server("the verifier")
  other_challenge, other_request = helpers.make_fresh_challenge_wire_text(), "GET /search?q=two"
  refusals = {}
  for description, expected_reason, request_text, expected_challenge in (
      ("the verifier issued another challenge", "challenge_mismatch", request_one, other_challenge),
      ("the verifier's request text is another one", "proof_invalid", other_request, challenge_one)):
    result = material.judge_at(server, presentation, request_text, expected_challenge)
    require_that(result.is_valid is False and result.reason_for_rejection == expected_reason, f"{description}: expected {expected_reason}", str(result))
    refusals[description] = result.reason_for_rejection
  relabelled = dict(presentation)
  relabelled["challenge"] = other_challenge
  result = material.judge_at(server, relabelled, request_one, other_challenge)
  require_that(result.is_valid is False and result.reason_for_rejection == "proof_invalid", "a presentation relabelled with the verifier's own challenge was not refused as proof_invalid", str(result))
  refusals["the challenge member was changed to the verifier's own"] = result.reason_for_rejection
  require_that(server.seen.number_of_tickets_currently_remembered() == 0 and server.challenges.number_of_challenges_currently_remembered() == 0, "a refusal recorded something")
  accepted = material.judge_at(server, presentation, request_one, challenge_one)
  require_that(accepted.is_valid, "the honest presentation was refused after the refusals", str(accepted))
  # (d) two servers that issue different challenges to one agent for the same request text get different points, and each accepts only its own presentation
  server_one, server_two = Server("server one"), Server("server two")
  challenge_of_one, challenge_of_two, shared_request = helpers.make_fresh_challenge_wire_text(), helpers.make_fresh_challenge_wire_text(), "GET /same-request-text"
  presentation_for_one = material.create(agent_index, shared_request, challenge_of_one, book)       # place 1 of the same book
  presentation_for_two = material.create(agent_index, shared_request, challenge_of_two, book)       # place 2
  x_of_one = the_line_point_that_a_verifier_works_out_written_in_this_gate(challenge_of_one, shared_request)
  x_of_two = the_line_point_that_a_verifier_works_out_written_in_this_gate(challenge_of_two, shared_request)
  require_that(x_of_one != x_of_two, "two servers' challenges gave the same x for the same request text")
  require_that(material.judge_at(server_one, presentation_for_one, shared_request, challenge_of_one).is_valid and material.judge_at(server_two, presentation_for_two, shared_request, challenge_of_two).is_valid,
               "a server refused the presentation made for its own challenge")
  cross_one = material.judge_at(Server("another server"), presentation_for_one, shared_request, challenge_of_two)
  cross_two = material.judge_at(Server("yet another server"), presentation_for_two, shared_request, challenge_of_one)
  require_that(cross_one.reason_for_rejection == "challenge_mismatch" and cross_two.reason_for_rejection == "challenge_mismatch", "a presentation was accepted or refused for the wrong reason at the other server's challenge",
               f"{cross_one} {cross_two}")
  print("      neither public function has a parameter through which x, the epoch, the scope or the ticket could be handed over (both parameter lists are written out in this gate)")
  print("      x = H(rate_x, the verifier's challenge, the verifier's request text): 200 random pairs equal the hand-written derivation, are never 0, and each of the two inputs changes x")
  print(f"      refusals: {refusals}; each recorded nothing; the honest presentation was then accepted; two servers with two challenges gave two points and each accepted only its own")
  evidence["check_1"] = {"random_pairs": 200, "refusals": refusals, "create_parameters": sorted(create_parameters), "verify_parameters": sorted(verify_parameters)}


# ==========================================================================================================================================================================
# 2. a caught agent is refused everywhere that was told

BAD_IMPORTS = {
  "not an object": [],
  "an extra member": {"seen_tickets": [], "recovered_agent_keys": [], "extra": 1},
  "a missing member": {"seen_tickets": []},
  "a record that lacks a member": {"seen_tickets": [{"epoch": "0x" + "00" * 31 + "01"}], "recovered_agent_keys": []},
  "a value that is not wire text": {"seen_tickets": [], "recovered_agent_keys": [{"epoch": "5", "agent_key": "6"}]},
  "a value that is not canonical": {"seen_tickets": [], "recovered_agent_keys": [{"epoch": "0x" + "ff" * 32, "agent_key": "0x" + "00" * 31 + "01"}]},
}


def check_2_a_caught_agent_is_refused_everywhere_that_was_told(material: Material, evidence: Dict[str, Any]) -> None:
  world = material.world
  epoch = material.epoch.epoch_field_element
  agent_x, agent_y = world.agents[1], world.agents[2]
  key = compute_speed_limit_agent_key_for_one_epoch(agent_x.secret_scalar, epoch)
  server_a, server_b, server_c = Server("A"), Server("B"), Server("C")
  book_of_x = SpeedLimitTicketBookHeldInProcessMemory()
  asked = [(f"GET /x{place}", helpers.make_fresh_challenge_wire_text()) for place in range(3)]
  presentations = [material.create(1, request, challenge, book_of_x) for request, challenge in asked]                       # places 0, 1, 2 of the first list
  second_list_request, second_list_challenge = "GET /x3-on-the-second-list", helpers.make_fresh_challenge_wire_text()
  presentation_on_second_list = material.create(1, second_list_request, second_list_challenge, book_of_x, ticket_limit_per_period=world.second_rate_list_ticket_limit_per_period,
                                                published_list_text=world.second_published_list_text, signed_root_record=world.second_signed_root_record)   # place 3
  second_list_options = {"ticket_limit_per_period": world.second_rate_list_ticket_limit_per_period, "trusted_signed_list_roots": world.second_trusted_signed_list_roots}
  tickets_of_the_key = [compute_speed_limit_ticket_from_slope(compute_speed_limit_slope_of_one_ticket(key, place)) for place in range(4)]
  for place, presentation in enumerate(presentations + [presentation_on_second_list]):
    require_that(presentation["ticket"] == encode_field_element_as_wire_text(tickets_of_the_key[place]), f"place {place}: the presentation's ticket is not the one the key makes for that place")
  # the first use of ticket 0 at A is accepted
  first = material.judge_at(server_a, presentations[0], *asked[0])
  require_that(first.is_valid and first.agent_key_recovered_by_this_presentation is None, "the first use of ticket 0 was refused or recovered a key", str(first))
  # the agent lost its book and uses ticket 0 again, for another request: the tripwire goes off at A
  lost_request, lost_challenge = "GET /after-the-book-was-lost", helpers.make_fresh_challenge_wire_text()
  lost = material.create(1, lost_request, lost_challenge, SpeedLimitTicketBookHeldInProcessMemory())
  require_that(lost["ticket"] == presentations[0]["ticket"], "the agent with a new book did not use ticket 0 again")
  caught = material.judge_at(server_a, lost, lost_request, lost_challenge)
  require_that(caught.is_valid is False and caught.reason_for_rejection == "speed_limit_ticket_already_used" and caught.agent_key_recovered_by_this_presentation == encode_field_element_as_wire_text(key),
               "the second use of ticket 0 was not refused with the agent's key", str(caught))
  require_that(server_a.seen.list_the_recovered_agent_keys_of_one_epoch(epoch) == [key], "A did not record the recovered key")
  # from now on A refuses EVERY ticket of the agent for this period: the one it accepted, the unused places 1 and 2, and place 3 of the second list
  refused_as_banned = []
  for description, presentation, (request, challenge), options in (
      ("the first presentation again (it was accepted before)", presentations[0], asked[0], {}), ("place 1, never used", presentations[1], asked[1], {}),
      ("place 2, never used", presentations[2], asked[2], {}), ("place 3, only the second list has it", presentation_on_second_list, (second_list_request, second_list_challenge), second_list_options)):
    result = material.judge_at(server_a, presentation, request, challenge, **options)
    require_that(result.is_valid is False and result.reason_for_rejection == "speed_limit_agent_banned_for_this_period", f"{description}: not refused as banned at A", str(result))
    refused_as_banned.append(description)
  # the ban is exactly as wide as that agent, that period, that origin
  innocent_request, innocent_challenge = "GET /y0", helpers.make_fresh_challenge_wire_text()
  innocent = material.create(2, innocent_request, innocent_challenge, SpeedLimitTicketBookHeldInProcessMemory())
  require_that(material.judge_at(server_a, innocent, innocent_request, innocent_challenge).is_valid, "another agent was refused at A")
  next_period_request, next_period_challenge = "GET /x-next-period", helpers.make_fresh_challenge_wire_text()
  next_period = material.create(1, next_period_request, next_period_challenge, SpeedLimitTicketBookHeldInProcessMemory(), period_text="2026-12-16")
  require_that(next_period["ticket"] != presentations[0]["ticket"], "the next period gave the same ticket")
  require_that(material.judge_at(server_a, next_period, next_period_request, next_period_challenge, period_text="2026-12-16").is_valid, "the same agent was refused in the NEXT period")
  other_origin_request, other_origin_challenge = "GET /x-other-origin", helpers.make_fresh_challenge_wire_text()
  other_origin = material.create(1, other_origin_request, other_origin_challenge, SpeedLimitTicketBookHeldInProcessMemory(), relying_party_origin="https://other.example")
  require_that(material.judge_at(server_a, other_origin, other_origin_request, other_origin_challenge, relying_party_origin="https://other.example").is_valid, "the same agent was refused at ANOTHER origin")
  for other_epoch in (tripwire.derive_speed_limit_epoch_from_origin_and_period_text(world.relying_party_origin, "2026-12-16").epoch_field_element,
                      tripwire.derive_speed_limit_epoch_from_origin_and_period_text("https://other.example", world.period_text).epoch_field_element):
    require_that(server_a.seen.list_the_recovered_agent_keys_of_one_epoch(other_epoch) == [], "a key was recorded for another period or another origin")
  # B was never told: it accepts the agent's place 1; then it is told (the records go through JSON text) and refuses the agent
  at_b = material.judge_at(server_b, presentations[1], *asked[1])
  require_that(at_b.is_valid, "a server that has not been told refused the agent's place 1", str(at_b))
  exported_by_a = json.loads(json.dumps(server_a.seen.export_every_record_for_comparison_with_another_registry()))
  newly_recovered = server_b.seen.import_the_records_of_another_registry_and_return_the_newly_recovered_keys(exported_by_a)
  require_that(newly_recovered == [(epoch, key)], "importing A's records did not report exactly the one newly recovered key", str(newly_recovered))
  for description, presentation, (request, challenge) in (("place 2", presentations[2], asked[2]), ("place 1 again (B accepted it before it was told)", presentations[1], asked[1])):
    result = material.judge_at(server_b, presentation, request, challenge)
    require_that(result.is_valid is False and result.reason_for_rejection == "speed_limit_agent_banned_for_this_period", f"{description}: B did not refuse it as banned after the import", str(result))
  require_that(server_b.seen.import_the_records_of_another_registry_and_return_the_newly_recovered_keys(exported_by_a) == [], "a second import of the same records reported something new")
  require_that(server_b.seen.list_the_recovered_agent_keys_of_one_epoch(epoch) == [key], "B holds the key more than once or not at all")
  # C was never told: the ban does not spread by itself
  at_c = material.judge_at(server_c, presentations[2], *asked[2])
  require_that(at_c.is_valid, "a server that was never told refused the agent (the ban must only spread by an operator's deliberate reconciliation)", str(at_c))
  # imports that are malformed in any way change nothing, even when their first records are good
  good_first_record = exported_by_a["seen_tickets"][0]
  bad_after_good = {"seen_tickets": [good_first_record, {"epoch": good_first_record["epoch"]}], "recovered_agent_keys": []}
  state_of_c_before = json.dumps(server_c.seen.export_every_record_for_comparison_with_another_registry(), sort_keys=True)
  malformed_refused = []
  for description, bad_records in list(BAD_IMPORTS.items()) + [("a good record followed by a bad one", bad_after_good)]:
    try:
      server_c.seen.import_the_records_of_another_registry_and_return_the_newly_recovered_keys(bad_records)
    except (ValueError, TypeError):
      malformed_refused.append(description)
      continue
    raise AssertionError(f"C accepted an import that is {description}")
  require_that(json.dumps(server_c.seen.export_every_record_for_comparison_with_another_registry(), sort_keys=True) == state_of_c_before, "a refused import changed the registry of C")
  print("      A refused every ticket of the caught agent as banned: the one it had accepted, the unused places 1 and 2, and place 3 of the second list (one book serves every list)")
  print("      another agent, the next period and another origin were accepted at A; B (not told) accepted place 1, was told through JSON text, and then refused places 1 and 2; C (never told) still accepts")
  print(f"      a second import changed nothing; {len(malformed_refused)} kinds of malformed import were refused and changed nothing: {malformed_refused}")
  evidence["check_2"] = {"refused_as_banned_at_a": refused_as_banned, "malformed_imports_refused": malformed_refused, "recovered_key": encode_field_element_as_wire_text(key)}


# ==========================================================================================================================================================================
# 3. one ticket used at the same moment is granted once

RACING_PROCESS_SOURCE = """
import json
import sys
import time
sys.path.insert(0, sys.argv[1])
from airs_zero_knowledge_privacy_recipes.core.speed_limit_seen_ticket_registries_of_the_relying_party import SeenTicketRegistryStoredInSqliteDatabase
request = json.loads(sys.stdin.read())
registry = SeenTicketRegistryStoredInSqliteDatabase(request["database_path"])
while time.time() < request["start_at_unix_seconds"]:
  pass
outcomes = []
for use in request["uses"]:
  outcome = registry.record_the_use_of_a_ticket_in_one_atomic_step(*[int(text) for text in use])
  outcomes.append([outcome.outcome_name, None if outcome.recovered_agent_key is None else str(outcome.recovered_agent_key)])
print(json.dumps(outcomes))
"""


def make_tickets_with_points_on_their_lines(random_source: random.Random, epoch: int, number_of_tickets: int, points_per_ticket: int) -> List[Dict[str, Any]]:
  """For each of `number_of_tickets` agents (random secrets): its key, its ticket 0, and `points_per_ticket` distinct points (x, y) on that ticket's line (all computed with the oracle)."""
  tickets = []
  for _ in range(number_of_tickets):
    secret = random_source.randrange(1, BABY_JUBJUB_PRIME_SUBGROUP_ORDER_L)
    key = compute_speed_limit_agent_key_for_one_epoch(secret, epoch)
    xs = random_source.sample(range(1, 10 ** 12), points_per_ticket)
    points, ticket = [], None
    for x in xs:
      ticket, y = tripwire.compute_speed_limit_ticket_and_line_value_of_one_use(secret, epoch, 0, x)
      points.append((x, y))
    tickets.append({"key": key, "ticket": ticket, "points": points})
  return tickets


def run_threads_at_one_start_signal(number_of_threads: int, work_of_one_thread) -> List[Any]:
  barrier = threading.Barrier(number_of_threads)

  def start_together(thread_index: int) -> Any:
    barrier.wait()
    return work_of_one_thread(thread_index)
  with concurrent.futures.ThreadPoolExecutor(max_workers=number_of_threads) as pool:
    return list(pool.map(start_together, range(number_of_threads)))


def the_outcomes_of_one_ticket_must_be_one_first_use_and_the_rest(outcome_names_and_keys: List[Tuple[str, Any]], what_the_rest_must_be: str, expected_key: Any, description: str) -> None:
  names = [name for name, _ in outcome_names_and_keys]
  require_that(names.count(OUTCOME_FIRST_USE_OF_THIS_TICKET_WAS_RECORDED) == 1, f"{description}: {names.count(OUTCOME_FIRST_USE_OF_THIS_TICKET_WAS_RECORDED)} uses were granted as the first use instead of exactly 1")
  require_that(names.count(what_the_rest_must_be) == len(names) - 1, f"{description}: the other {len(names) - 1} uses were not all {what_the_rest_must_be}", str(sorted(names)))
  keys = [key for name, key in outcome_names_and_keys if name == OUTCOME_SECOND_POINT_OF_ONE_TICKET_RECOVERED_THE_AGENT_KEY]
  require_that(all(key == expected_key for key in keys) and (len(keys) == 0) == (expected_key is None), f"{description}: a recovered key is not the agent's key (or a key was recovered when none may be)")


def check_3_one_ticket_used_at_the_same_moment_is_granted_once(material: Material, evidence: Dict[str, Any]) -> None:
  world = material.world
  epoch = material.epoch.epoch_field_element
  random_source = random.Random(RANDOM_SEED + 3)
  scratch = Path(tempfile.mkdtemp(prefix="c3_3_races_"))
  summary: Dict[str, Any] = {}
  # (a) threads on one registry in memory and on one SQLite file (a registry object for each thread, so a connection for each thread): 24 threads, 20 tickets, a point of its own per thread
  for storage_name in ("memory", "sqlite"):
    for same_point_for_all_threads in (False, True):
      number_of_threads, number_of_tickets = 24, 20
      tickets = make_tickets_with_points_on_their_lines(random_source, epoch, number_of_tickets, number_of_threads)
      shared_memory_registry = SeenTicketRegistryHeldInProcessMemory()
      database_path = scratch / f"threads_{storage_name}_{'same' if same_point_for_all_threads else 'different'}.sqlite"
      registries_by_thread = [shared_memory_registry if storage_name == "memory" else SeenTicketRegistryStoredInSqliteDatabase(database_path) for _ in range(number_of_threads)]
      for ticket in tickets:
        def use_the_ticket(thread_index: int, ticket=ticket) -> Tuple[str, Any]:
          x, y = ticket["points"][0] if same_point_for_all_threads else ticket["points"][thread_index]
          outcome = registries_by_thread[thread_index].record_the_use_of_a_ticket_in_one_atomic_step(epoch, ticket["ticket"], x, y)
          return outcome.outcome_name, outcome.recovered_agent_key
        outcomes = run_threads_at_one_start_signal(number_of_threads, use_the_ticket)
        the_outcomes_of_one_ticket_must_be_one_first_use_and_the_rest(
          outcomes, OUTCOME_IDENTICAL_REPEAT_OF_AN_EARLIER_USE_GIVES_NO_SECOND_POINT if same_point_for_all_threads else OUTCOME_SECOND_POINT_OF_ONE_TICKET_RECOVERED_THE_AGENT_KEY,
          None if same_point_for_all_threads else ticket["key"], f"{storage_name}, {'one point' if same_point_for_all_threads else 'a point for each thread'}, one of {number_of_tickets} tickets")
      keys_in_the_registry = registries_by_thread[0].list_the_recovered_agent_keys_of_one_epoch(epoch)
      if same_point_for_all_threads:
        require_that(keys_in_the_registry == [], f"{storage_name}: identical uses recovered a key")
      else:
        require_that(sorted(keys_in_the_registry) == sorted(ticket["key"] for ticket in tickets), f"{storage_name}: the registry does not hold each recovered key exactly once", f"{len(keys_in_the_registry)} keys")
      summary[f"threads_{storage_name}_{'one_point' if same_point_for_all_threads else 'different_points'}"] = {"tickets": number_of_tickets, "threads_per_ticket": number_of_threads}
  # (b) four processes on one SQLite file, 25 tickets each used by every process at its own point (or at one point), starting at one signal
  for same_point_for_all_processes in (False, True):
    number_of_processes, number_of_tickets = 4, 25
    tickets = make_tickets_with_points_on_their_lines(random_source, epoch, number_of_tickets, number_of_processes)
    database_path = scratch / f"processes_{'same' if same_point_for_all_processes else 'different'}.sqlite"
    SeenTicketRegistryStoredInSqliteDatabase(database_path)   # creates the file and its tables before the processes start
    start_at = time.time() + 4.0
    processes = []
    for process_index in range(number_of_processes):
      uses = [[str(value) for value in (epoch, ticket["ticket"], *(ticket["points"][0] if same_point_for_all_processes else ticket["points"][process_index]))] for ticket in tickets]
      process = subprocess.Popen([sys.executable, "-c", RACING_PROCESS_SOURCE, str(PROJECT_ROOT / "python")], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
      process.stdin.write(json.dumps({"database_path": str(database_path), "start_at_unix_seconds": start_at, "uses": uses}))
      process.stdin.close()
      processes.append(process)
    results_by_process = []
    for process in processes:
      standard_output = process.stdout.read()
      standard_error = process.stderr.read()
      require_that(process.wait(timeout=180) == 0, "a racing process failed", standard_error[-600:])
      results_by_process.append(json.loads(standard_output))
    for ticket_index, ticket in enumerate(tickets):
      outcomes = [(results_by_process[process_index][ticket_index][0], None if results_by_process[process_index][ticket_index][1] is None else int(results_by_process[process_index][ticket_index][1]))
                  for process_index in range(number_of_processes)]
      the_outcomes_of_one_ticket_must_be_one_first_use_and_the_rest(
        outcomes, OUTCOME_IDENTICAL_REPEAT_OF_AN_EARLIER_USE_GIVES_NO_SECOND_POINT if same_point_for_all_processes else OUTCOME_SECOND_POINT_OF_ONE_TICKET_RECOVERED_THE_AGENT_KEY,
        None if same_point_for_all_processes else ticket["key"], f"4 processes, {'one point' if same_point_for_all_processes else 'a point for each process'}, ticket {ticket_index}")
    keys_in_the_file = SeenTicketRegistryStoredInSqliteDatabase(database_path).list_the_recovered_agent_keys_of_one_epoch(epoch)
    require_that(sorted(keys_in_the_file) == ([] if same_point_for_all_processes else sorted(ticket["key"] for ticket in tickets)), "the file does not hold each recovered key exactly once (or holds a key that no use recovered)")
    summary[f"processes_{'one_point' if same_point_for_all_processes else 'different_points'}"] = {"tickets": number_of_tickets, "processes": number_of_processes}
  # (c) two servers on one SQLite file judge two real presentations of one ticket at the same moment: exactly one is accepted, the other is refused with the key
  trials = []
  for trial_index in range(3):
    agent_index = trial_index
    agent = world.agents[agent_index]
    shared_file = scratch / f"two_servers_different_points_{trial_index}.sqlite"
    server_one, server_two = Server("one", SeenTicketRegistryStoredInSqliteDatabase(shared_file)), Server("two", SeenTicketRegistryStoredInSqliteDatabase(shared_file))
    first_request, first_challenge = f"GET /trial-{trial_index}-first", helpers.make_fresh_challenge_wire_text()
    second_request, second_challenge = f"GET /trial-{trial_index}-second", helpers.make_fresh_challenge_wire_text()
    first = material.create(agent_index, first_request, first_challenge, SpeedLimitTicketBookHeldInProcessMemory())
    second = material.create(agent_index, second_request, second_challenge, SpeedLimitTicketBookHeldInProcessMemory())
    require_that(first["ticket"] == second["ticket"], "the two presentations are not of one ticket")
    results = run_threads_at_one_start_signal(2, lambda thread_index: material.judge_at((server_one, server_two)[thread_index], (first, second)[thread_index], (first_request, second_request)[thread_index],
                                                                                         (first_challenge, second_challenge)[thread_index]))
    accepted = [result for result in results if result.is_valid]
    refused = [result for result in results if not result.is_valid]
    key = compute_speed_limit_agent_key_for_one_epoch(agent.secret_scalar, epoch)
    require_that(len(accepted) == 1 and len(refused) == 1, f"two servers on one file accepted {len(accepted)} of two presentations of one ticket judged at the same moment (exactly 1 is correct)", str(results))
    require_that(refused[0].reason_for_rejection == "speed_limit_ticket_already_used" and refused[0].agent_key_recovered_by_this_presentation == encode_field_element_as_wire_text(key),
                 "the refused use was not refused as already used with the agent's key", str(refused[0]))
    trials.append({"agent_index": agent_index, "accepted": 1, "refused_with_the_key": 1})
  for trial_index in range(3, 6):
    agent_index = trial_index
    shared_file = scratch / f"two_servers_identical_presentation_{trial_index}.sqlite"
    server_one, server_two = Server("one", SeenTicketRegistryStoredInSqliteDatabase(shared_file)), Server("two", SeenTicketRegistryStoredInSqliteDatabase(shared_file))
    request_text, challenge = f"GET /trial-{trial_index}-identical", helpers.make_fresh_challenge_wire_text()
    presentation = material.create(agent_index, request_text, challenge, SpeedLimitTicketBookHeldInProcessMemory())
    results = run_threads_at_one_start_signal(2, lambda thread_index: material.judge_at((server_one, server_two)[thread_index], presentation, request_text, challenge))
    accepted = [result for result in results if result.is_valid]
    refused = [result for result in results if not result.is_valid]
    require_that(len(accepted) == 1 and len(refused) == 1, f"one presentation judged at the same moment by two servers on one file was accepted {len(accepted)} times (exactly 1 is correct)", str(results))
    require_that(refused[0].reason_for_rejection == "speed_limit_ticket_already_used" and refused[0].agent_key_recovered_by_this_presentation is None,
                 "the identical presentation was not refused as already used without a key", str(refused[0]))
    require_that(server_one.seen.list_the_recovered_agent_keys_of_one_epoch(epoch) == [], "an identical presentation recovered a key")
    trials.append({"agent_index": agent_index, "accepted": 1, "refused_without_a_key": 1})
  summary["two_servers_on_one_file_real_presentations"] = trials
  print("      24 threads x 20 tickets, in memory and on a SQLite file (a connection for each thread), at one start signal: for every ticket exactly one use was the first; with a point for each thread the other 23 recovered the key, with one point they recovered nothing")
  print("      4 processes x 25 tickets on one SQLite file at one start signal: the same, for different points and for one point; every recovered key is in the file exactly once")
  print("      two servers on one file, two real presentations of one ticket at the same moment: exactly one accepted, the other refused with the key (3 trials); one presentation at both servers: accepted once, no key (3 trials)")
  evidence["check_3"] = summary


# ==========================================================================================================================================================================
# 4. two servers that share nothing

def check_4_two_servers_that_share_nothing(material: Material, evidence: Dict[str, Any]) -> None:
  world = material.world
  epoch = material.epoch.epoch_field_element
  agent = world.agents[4]
  key = compute_speed_limit_agent_key_for_one_epoch(agent.secret_scalar, epoch)
  server_one, server_two = Server("one"), Server("two")
  first_request, first_challenge = "GET /at-server-one", helpers.make_fresh_challenge_wire_text()
  second_request, second_challenge = "GET /at-server-two", helpers.make_fresh_challenge_wire_text()
  honest_book = SpeedLimitTicketBookHeldInProcessMemory()
  presentation_for_one = material.create(4, first_request, first_challenge, honest_book)                                  # place 0
  presentation_for_two = material.create(4, second_request, second_challenge, SpeedLimitTicketBookHeldInProcessMemory())  # place 0 again (a second book)
  require_that(presentation_for_one["ticket"] == presentation_for_two["ticket"], "the agent's two books did not both start with ticket 0")
  result_one = material.judge_at(server_one, presentation_for_one, first_request, first_challenge)
  result_two = material.judge_at(server_two, presentation_for_two, second_request, second_challenge)
  require_that(result_one.is_valid and result_two.is_valid, "a server that had seen only one point of the ticket refused it", f"{result_one} {result_two}")
  require_that(server_one.seen.list_the_recovered_agent_keys_of_one_epoch(epoch) == [] and server_two.seen.list_the_recovered_agent_keys_of_one_epoch(epoch) == [],
               "a key was recovered from one point")
  later_request, later_challenge = "GET /place-1", helpers.make_fresh_challenge_wire_text()
  later = material.create(4, later_request, later_challenge, honest_book)                                                   # place 1
  untold = material.judge_at(Server("a third server that was never told"), later, later_request, later_challenge)
  require_that(untold.is_valid, "a server that was never told refused place 1")
  # reconciliation: each server imports the records of the other
  records_of_one = json.loads(json.dumps(server_one.seen.export_every_record_for_comparison_with_another_registry()))
  records_of_two = json.loads(json.dumps(server_two.seen.export_every_record_for_comparison_with_another_registry()))
  newly_at_one = server_one.seen.import_the_records_of_another_registry_and_return_the_newly_recovered_keys(records_of_two)
  newly_at_two = server_two.seen.import_the_records_of_another_registry_and_return_the_newly_recovered_keys(records_of_one)
  require_that(newly_at_one == [(epoch, key)] and newly_at_two == [(epoch, key)], "the reconciliation did not recover exactly the agent's key at both servers", f"{newly_at_one} {newly_at_two}")
  for server in (server_one, server_two):
    result = material.judge_at(server, later, later_request, later_challenge)
    require_that(result.is_valid is False and result.reason_for_rejection == "speed_limit_agent_banned_for_this_period", f"after the reconciliation server {server.name} did not refuse place 1 as banned", str(result))
  print("      the agent used ticket 0 once at each of two servers that share nothing: both accepted it, neither recovered a key; after each imported the other's records both have the key and refuse place 1")
  evidence["check_4"] = {"recovered_key": encode_field_element_as_wire_text(key)}


# ==========================================================================================================================================================================

# The checks in their order, each as (description, function(evidence, material)); the gate runs them in this order, and tools/mutation_checks_of_the_phase_3_gates.py runs the first
# checks against deliberately broken copies of the library.
CHECKS = [
  ("the verifier chooses x: no way to hand it over, it is H(rate_x, the verifier's challenge, the verifier's request), another challenge or request fails",
   lambda evidence, material: check_1_the_verifier_chooses_x(material, evidence)),
  ("a caught agent is refused everywhere that was told: every ticket, every list, and only that agent, period and origin",
   lambda evidence, material: check_2_a_caught_agent_is_refused_everywhere_that_was_told(material, evidence)),
  ("one ticket used at the same moment is granted once (threads, processes, two servers on one file)",
   lambda evidence, material: check_3_one_ticket_used_at_the_same_moment_is_granted_once(material, evidence)),
  ("two servers that share nothing: each accepts one use, the reconciliation finds the key",
   lambda evidence, material: check_4_two_servers_that_share_nothing(material, evidence))]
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
  evidence["totals"] = {"real_proofs_made": material.proofs_made, "presentations_judged": material.presentations_judged, "seconds_whole_gate": round(time.monotonic() - started, 1)}
  toolchain.write_evidence_json("phase_c3_3_the_verifier_chooses_x_the_ban_and_the_race", evidence)
  print(f"      real proofs {material.proofs_made}, presentations judged {material.presentations_judged}, whole gate {time.monotonic() - started:.0f} s")
  print("\n=== ALL PHASE 3 R4 VERIFIER-CHOSEN X, BAN AND RACE (C3.3) CHECKS PASS ===")


if __name__ == "__main__":
  main()
