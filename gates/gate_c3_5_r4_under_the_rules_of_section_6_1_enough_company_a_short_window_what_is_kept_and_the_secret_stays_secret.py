"""Phase 3 gate C3.5 R4 "SPEED LIMIT" under the rules of draft Section 6.1 that gate C2.5 applied to R1: rule 3 (enough company), rule 4 (a short window for the signed root), rule 6 (what the
relying party keeps) and rule 7 (protect the secret), in both languages. (This gate is the builder's addition to PHASE_GATES: C2.5 named the seven rules for R1 only, and R4 has its own
create and verify functions with their own defaults and its own state, so the rules must be shown for R4 as well; rules 1 and 2 are shown for R4 by C2.5 check 1 and by C3.2-C3.4.)
RUN PRECONDITIONS: `npm ci` done; project virtualenv python (.venv312/bin/python); parameters built (`make parameters`). Localhost files only; no network.

What is under test is the REAL library: the recipe's public create and verify functions in Python and in JavaScript (real Groth16 proofs made by the Node snarkjs worker and checked by the
pure-Python verifier or by Node), the real List Publisher (SQLite) that makes the rate list, the ticket books and the seen-ticket registries (also as SQLite files). The expectations are
written HERE, by hand, from the rules of the draft: the default minimum list size is 100 (a list of 99 is refused by default, a list of 100 is enough), the default maximum age of a
signed root is 86400 seconds (86400 accepted, 86401 refused), and nothing that identifies or can unmask an agent is kept or revealed.

Checks -- GATED vs REPORTED:
   1. rule 3, there must be enough company: GATED -- a rate list of 99 members (made by the real publisher; 100 members after one more enrollment): by default both provers refuse the 99
      list (`list_too_small`) and both make a presentation from the 100 list; by default both verifiers refuse the presentations of the 99 list (`list_too_small`) and accept those of the
      100 list; with `minimum_list_size=99` the 99 list is accepted by both provers and both verifiers; a minimum of 0 or -1 is an error in all four functions (the rule cannot be switched
      off by accident).
   2. rule 4, use a short window for the root: GATED -- with no option given, both verifiers accept a root that is exactly 86400 s old and refuse one that is 86401 s old (`root_too_old`);
      both provers refuse a root older than 86400 s (`signed_root_too_old`) and, at exactly 86400 s, go on until the proof engine (which is made to fail there, so that no proof is needed);
      a maximum root age of -1 is an error in all four functions (0 is valid: only a root issued at this very second).
   3. rule 6, the relying party keeps only what it must: GATED -- after one accepted presentation the seen-ticket registry (in memory and as a SQLite file, in both languages) holds
      exactly the epoch, the ticket, the line point and the line value (public numbers that name no agent), and the SQLite file holds none of the proof, the list name, the request text,
      the origin text or the challenge; the challenge registry holds exactly one challenge.
   4. rule 7, protect the secret: GATED -- no form of the secret (10 forms) and no form of the agent's key for the period is in a presentation, in any error text of the provers (Python
      message, repr and traceback, JavaScript reply: for a secret that is not on the list, a secret that is not canonical, a bad origin, a used-up book, a place that belongs to another
      request, a place never reserved), in the command line or environment of any process seen while proving, in any file written under /tmp, /dev/shm or build/ while proving, or in
      the ticket book, the registry and the publisher's database files; the scanners themselves are shown to find a planted secret (negative controls).

Artifact: evidence/phase_c3_5_r4_under_the_rules_of_section_6_1.json
Approximate runtime: 2 minutes (6 real proofs, about 14 judged presentations and the enrollment of 100 agents; measured once, see the evidence file).
"""
import base64
import json
import os
import stat
import subprocess
import sys
import tempfile
import threading
import time
import traceback
from pathlib import Path
from typing import Any, Dict, List, NamedTuple, Optional, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "python"))
sys.path.insert(0, str(PROJECT_ROOT / "tools"))
import dev_toolchain as toolchain  # noqa: E402
import phase2_test_world_builder as world_builder  # noqa: E402
import phase3_gate_helpers as helpers  # noqa: E402
from airs_zero_knowledge_privacy_recipes.agent.speed_limit_ticket_books_that_reserve_each_place_before_proving import (  # noqa: E402
  SpeedLimitTicketBookHeldInProcessMemory, SpeedLimitTicketBookStoredInSqliteDatabase)
from airs_zero_knowledge_privacy_recipes.core.baby_jubjub_embedded_curve_arithmetic import derive_public_key_point_from_canonical_secret_scalar  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.bn254_field_and_baby_jubjub_constants import BABY_JUBJUB_PRIME_SUBGROUP_ORDER_L  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.hash_uses_with_domain_separation_labels import (  # noqa: E402
  compute_list_entry_from_public_key_point, compute_speed_limit_agent_key_for_one_epoch)
from airs_zero_knowledge_privacy_recipes.core.protocol_conventions_and_encodings import decode_challenge_from_wire_text, encode_field_element_as_wire_text  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.signed_root_records import trust_signed_list_roots  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.single_use_challenge_registry import SingleUseChallengeRegistryHeldInProcessMemory  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.speed_limit_seen_ticket_registries_of_the_relying_party import (  # noqa: E402
  SeenTicketRegistryHeldInProcessMemory, SeenTicketRegistryStoredInSqliteDatabase)
from airs_zero_knowledge_privacy_recipes.core.speed_limit_tickets_and_the_tripwire import (  # noqa: E402
  compute_the_book_identity_of_an_agent_for_one_epoch, derive_speed_limit_epoch_from_origin_and_period_text, derive_speed_limit_line_point_from_challenge_and_request_text)
from airs_zero_knowledge_privacy_recipes.presentations.list_membership_presentations import PresentationCannotBeCreated  # noqa: E402
from airs_zero_knowledge_privacy_recipes.publisher.agent_credential_validation import ValidatedAgentCredential  # noqa: E402
from airs_zero_knowledge_privacy_recipes.publisher.list_publisher_core import ListDefinition, ListPublisher  # noqa: E402

NUMBER_OF_CHECKS = 4
WORLD_SEED_TEXT = "c3-5-world"
RATE_LIST_NAME = "rate-demo-list"
SCRATCH_DIRECTORY = PROJECT_ROOT / "build" / "scratch_c3_5"
DEFAULT_MINIMUM_LIST_SIZE_AS_THE_DRAFT_SAYS = 100
DEFAULT_MAXIMUM_ROOT_AGE_IN_SECONDS_AS_THE_DRAFT_SAYS = 86400
NUMBER_OF_AGENTS_BELOW_THE_DEFAULT_MINIMUM = DEFAULT_MINIMUM_LIST_SIZE_AS_THE_DRAFT_SAYS - 1


def print_check_banner(check_index, check_count, description):
  print(f"[{check_index}/{check_count}] {description} ...")


def require_that(condition, description_of_what_must_hold, details=""):
  if not condition:
    raise AssertionError(f"{description_of_what_must_hold} {details}".strip())


# ==========================================================================================================================================================================
# The world: one real rate list, 99 agents (one fewer than the default minimum), and the same list after one more enrollment

class WorldWithOneRateList(NamedTuple):
  """Exactly the attributes that tools/phase3_gate_helpers.py reads from a world; the world of the helpers has three lists, and enrolling 100 agents in three lists takes three times
  as long, so this gate makes its own world with the one list that it needs."""
  directory: Path
  publisher: ListPublisher
  rate_list_name: str
  ticket_limit_per_period: int
  agents: Tuple[helpers.AgentOfTheRateWorld, ...]
  published_list_text: str
  signed_root_record: Dict[str, Any]
  trusted_signed_list_roots: List[Any]
  publisher_public_key_hexadecimal: str
  relying_party_origin: str
  period_text: str


def make_the_canonical_identifier_of_agent_number(agent_number: int) -> str:
  """urn:aid:global:id-<5 letters>-aaaaa-aaaaa-aaaaa, with the first group counting in base 26 (the pattern of the publisher allows only the letters a-z in a group)."""
  first_group = "aaa" + chr(ord("a") + agent_number // 26) + chr(ord("a") + agent_number % 26)
  return f"urn:aid:global:id-{first_group}-aaaaa-aaaaa-aaaaa"


def enroll_one_more_agent_through_the_real_publisher(publisher: ListPublisher, agent_number: int) -> helpers.AgentOfTheRateWorld:
  secret = world_builder.derive_test_secret_from_seed_text_and_index(WORLD_SEED_TEXT, agent_number)
  commitment = compute_list_entry_from_public_key_point(derive_public_key_point_from_canonical_secret_scalar(secret))
  identifier = make_the_canonical_identifier_of_agent_number(agent_number)
  credential = ValidatedAgentCredential(identifier, "sovereign", {}, f"token-{agent_number}", "https://issuer.example", helpers.WORLD_CLOCK_UNIX_SECONDS + 10 ** 6)
  publisher.enroll_commitment_for_authenticated_agent(RATE_LIST_NAME, encode_field_element_as_wire_text(commitment), credential)
  return helpers.AgentOfTheRateWorld(agent_number, secret, identifier, commitment)


def take_a_snapshot_of_the_world_as_the_publisher_has_it_now(directory: Path, publisher: ListPublisher, agents: List[helpers.AgentOfTheRateWorld]) -> WorldWithOneRateList:
  record = publisher.get_current_signed_root_record(RATE_LIST_NAME)
  return WorldWithOneRateList(directory, publisher, RATE_LIST_NAME, 3, tuple(agents), publisher.get_published_list_text(RATE_LIST_NAME), record,
                              trust_signed_list_roots([record], [publisher.publisher_public_key_hexadecimal]), publisher.publisher_public_key_hexadecimal, "https://api.example", "2026-12-15")


class Material:
  """The two snapshots of the list (99 and 100 members) and what the checks hand on to each other."""

  def __init__(self):
    directory = Path(tempfile.mkdtemp(prefix="airs_zkpr_c3_5_world_"))
    publisher = ListPublisher(directory / "publisher.sqlite", world_builder.derive_test_publisher_signing_seed_hexadecimal(WORLD_SEED_TEXT),
                              clock_returning_unix_seconds=lambda: helpers.WORLD_CLOCK_UNIX_SECONDS)
    publisher.create_list_if_absent(ListDefinition(RATE_LIST_NAME, ("sovereign",), 20, "a rate list for recipe R4", 3))
    agents = [enroll_one_more_agent_through_the_real_publisher(publisher, agent_number) for agent_number in range(NUMBER_OF_AGENTS_BELOW_THE_DEFAULT_MINIMUM)]
    self.world_with_99_members = take_a_snapshot_of_the_world_as_the_publisher_has_it_now(directory, publisher, agents)
    agents.append(enroll_one_more_agent_through_the_real_publisher(publisher, NUMBER_OF_AGENTS_BELOW_THE_DEFAULT_MINIMUM))
    self.world_with_100_members = take_a_snapshot_of_the_world_as_the_publisher_has_it_now(directory, publisher, agents)
    require_that(self.world_with_99_members.signed_root_record["entry_count"] == 99 and self.world_with_100_members.signed_root_record["entry_count"] == 100,
                 "the two snapshots do not hold 99 and 100 entries", str((self.world_with_99_members.signed_root_record["entry_count"], self.world_with_100_members.signed_root_record["entry_count"])))
    self.issued_at_of_the_root = int(self.world_with_100_members.signed_root_record["issued_at"])
    self.module = helpers.load_python_r4_module()
    self.proofs_made = 0
    self.presentations_judged = 0
    # what check 1 makes and the checks after it use (the real presentations of the 100-member list, one from each language)
    self.python_presentation_of_the_100_list: Any = None
    self.python_request_and_challenge_of_that_presentation: Tuple[str, str] = ("", "")
    self.javascript_presentation_of_the_100_list: Any = None
    self.javascript_request_and_challenge_of_that_presentation: Tuple[str, str] = ("", "")


# ==========================================================================================================================================================================
# The public functions, called with only the options that the check names (every other option is the world's own; an option that a check leaves out takes the library's default)

def python_create_options(world: WorldWithOneRateList, agent: helpers.AgentOfTheRateWorld, request_text: str, challenge: str, ticket_book: Any, now_unix_seconds: int,
                          **options_under_test) -> Dict[str, Any]:
  options = dict(secret_scalar=agent.secret_scalar, published_list_text=world.published_list_text, signed_root_record=world.signed_root_record,
                 trusted_publisher_public_keys_hexadecimal=[world.publisher_public_key_hexadecimal], relying_party_origin=world.relying_party_origin, period_text=world.period_text,
                 request_text=request_text, challenge=challenge, ticket_limit_per_period=world.ticket_limit_per_period, ticket_book=ticket_book, now_unix_seconds=now_unix_seconds)
  options.update(options_under_test)
  return options


def python_verify_options(world: WorldWithOneRateList, presentation: Any, request_text: str, challenge: str, seen_ticket_registry: Any, challenge_registry: Any,
                          now_unix_seconds: int, **options_under_test) -> Dict[str, Any]:
  options = dict(presentation=presentation, relying_party_origin=world.relying_party_origin, period_text=world.period_text, request_text=request_text, expected_challenge=challenge,
                 ticket_limit_per_period=world.ticket_limit_per_period, trusted_signed_list_roots=world.trusted_signed_list_roots, challenge_registry=challenge_registry,
                 seen_ticket_registry=seen_ticket_registry, now_unix_seconds=now_unix_seconds)
  options.update(options_under_test)
  return options


def javascript_create_step(world: WorldWithOneRateList, agent: helpers.AgentOfTheRateWorld, step_name: str, book_name: str, request_text: str, challenge: str, now_unix_seconds: int,
                           names_of_options_left_to_the_default: Tuple[str, ...] = ("minimum_list_size",), **options_under_test) -> Dict[str, Any]:
  step = helpers.make_a_javascript_create_step(world, agent, step_name, book_name, request_text, challenge)
  step["options"]["now_unix_seconds"] = now_unix_seconds
  for name in names_of_options_left_to_the_default:
    del step["options"][name]
  step["options"].update(options_under_test)
  return step


def javascript_verify_step(world: WorldWithOneRateList, step_name: str, server_name: str, presentation: Any, request_text: str, challenge: str, now_unix_seconds: int,
                           names_of_options_left_to_the_default: Tuple[str, ...] = ("minimum_list_size",), **options_under_test) -> Dict[str, Any]:
  step = helpers.make_a_javascript_verify_step(world, step_name, server_name, presentation, request_text, challenge)
  step["options"]["now_unix_seconds"] = now_unix_seconds
  for name in names_of_options_left_to_the_default:
    del step["options"][name]
  step["options"].update(options_under_test)
  return step


def reason_of_a_python_refusal_or_none_if_a_presentation_was_made(material: Material, options: Dict[str, Any]) -> Any:
  """Returns the reason code of PresentationCannotBeCreated, or the presentation itself when one was made (counted as a real proof). Any other failure is raised."""
  try:
    presentation = material.module.create_speed_limit_presentation(**options)
  except PresentationCannotBeCreated as refusal:
    return refusal.reason_code
  material.proofs_made += 1
  return presentation


def outcome_of_a_python_call_that_is_an_error_not_a_refusal(function, options: Dict[str, Any]) -> str:
  """Returns the name of the exception class that a programming error raises (ValueError, TypeError ...), or 'NO_ERROR_RAISED'."""
  try:
    function(**options)
  except PresentationCannotBeCreated as refusal:
    return f"PresentationCannotBeCreated({refusal.reason_code})"
  except Exception as error:  # noqa: BLE001 (any other exception is the answer that is being asked for)
    return type(error).__name__
  return "NO_ERROR_RAISED"


def require_a_javascript_refusal(outcome: Dict[str, Any], expected_reason_code: str, description: str) -> None:
  require_that(outcome.get("ok") is False and outcome.get("reason_code") == expected_reason_code, f"{description}: expected the refusal {expected_reason_code!r}", str(outcome)[:400])


def require_a_javascript_error_that_is_not_a_refusal(outcome: Dict[str, Any], description: str) -> None:
  """An option below its minimum is the application's own configuration error: the JavaScript library throws a RangeError (Python: a ValueError), it is not a reason to refuse a presentation."""
  require_that(outcome.get("ok") is False and outcome.get("reason_code") is None and outcome.get("error_name") == "RangeError",
               f"{description}: expected a RangeError (an error, not a refusal)", str(outcome)[:400])


def require_accepted(result: Any, description: str) -> None:
  require_that(result.is_valid is True and result.reason_for_rejection is None, f"{description}: expected ACCEPTED", str(result)[:300])


def require_refused(result: Any, expected_reason: str, description: str) -> None:
  require_that(result.is_valid is False and result.reason_for_rejection == expected_reason, f"{description}: expected the refusal {expected_reason!r}", str(result)[:300])


def require_javascript_accepted(outcome: Dict[str, Any], description: str) -> None:
  require_that(outcome.get("ok") is True and outcome["result"]["is_valid"] is True, f"{description}: expected ACCEPTED", str(outcome)[:400])


def require_javascript_refused(outcome: Dict[str, Any], expected_reason: str, description: str) -> None:
  require_that(outcome.get("ok") is True and outcome["result"]["is_valid"] is False and outcome["result"]["reason_for_rejection"] == expected_reason,
               f"{description}: expected the refusal {expected_reason!r}", str(outcome)[:400])


# ==========================================================================================================================================================================
# 1. rule 3, there must be enough company

def check_1_there_must_be_enough_company(material: Material, evidence: Dict[str, Any]) -> None:
  world_99, world_100 = material.world_with_99_members, material.world_with_100_members
  module = material.module
  now = material.issued_at_of_the_root + 100

  # (a) the provers, by default (no minimum_list_size given)
  agent_of_the_99_list, agent_of_the_100_list = world_99.agents[7], world_100.agents[8]
  request_of_the_99_list, request_of_the_100_list = "GET /enough-company-99", "GET /enough-company-100"
  challenge_python_99, challenge_python_100, challenge_javascript_99, challenge_javascript_100 = (helpers.make_fresh_challenge_wire_text() for _ in range(4))
  refused_by_python = reason_of_a_python_refusal_or_none_if_a_presentation_was_made(
    material, python_create_options(world_99, agent_of_the_99_list, request_of_the_99_list, helpers.make_fresh_challenge_wire_text(), SpeedLimitTicketBookHeldInProcessMemory(), now))
  require_that(refused_by_python == "list_too_small", "the Python prover did not refuse the 99-member list by default", str(refused_by_python)[:200])
  default_steps = [
    javascript_create_step(world_99, agent_of_the_99_list, "the 99 list by default", "book one", request_of_the_99_list, helpers.make_fresh_challenge_wire_text(), now),
    javascript_create_step(world_99, agent_of_the_99_list, "the 99 list with the minimum 99", "book two", request_of_the_99_list, challenge_javascript_99, now, minimum_list_size=99),
    javascript_create_step(world_100, agent_of_the_100_list, "the 100 list by default", "book three", request_of_the_100_list, challenge_javascript_100, now)]
  outcomes = helpers.run_speed_limit_scenario_in_javascript(world_100, default_steps)  # the trusted record is not used by creation; both lists are passed to the agent as options
  require_a_javascript_refusal(outcomes[0], "list_too_small", "the JavaScript prover, the 99-member list, by default")
  require_that(outcomes[1].get("ok") is True and outcomes[2].get("ok") is True, "the JavaScript prover did not make the presentations that it must make", str((outcomes[1], outcomes[2]))[:500])
  material.proofs_made += 2
  javascript_presentation_of_the_99_list, material.javascript_presentation_of_the_100_list = outcomes[1]["presentation"], outcomes[2]["presentation"]
  material.javascript_request_and_challenge_of_that_presentation = (request_of_the_100_list, challenge_javascript_100)
  print("      the 99-member list: by default both provers refuse it (list_too_small); with minimum_list_size=99 the JavaScript prover makes a presentation")

  python_presentation_of_the_99_list = reason_of_a_python_refusal_or_none_if_a_presentation_was_made(
    material, python_create_options(world_99, agent_of_the_99_list, request_of_the_99_list, challenge_python_99, SpeedLimitTicketBookHeldInProcessMemory(), now, minimum_list_size=99))
  require_that(isinstance(python_presentation_of_the_99_list, dict), "the Python prover did not make a presentation from the 99-member list when 99 was configured", str(python_presentation_of_the_99_list)[:200])
  material.python_presentation_of_the_100_list = reason_of_a_python_refusal_or_none_if_a_presentation_was_made(
    material, python_create_options(world_100, world_100.agents[9], request_of_the_100_list, challenge_python_100, SpeedLimitTicketBookHeldInProcessMemory(), now))
  require_that(isinstance(material.python_presentation_of_the_100_list, dict), "the Python prover did not make a presentation from the 100-member list by default (a list of exactly 100 is enough)",
               str(material.python_presentation_of_the_100_list)[:200])
  material.python_request_and_challenge_of_that_presentation = (request_of_the_100_list, challenge_python_100)
  print("      the 100-member list: both provers make a presentation by default; the Python prover also makes one from the 99-member list when 99 is configured")

  # (b) the verifiers, by default and configured; every judgement at a fresh server
  cases_of_the_99_list = [("made by Python", python_presentation_of_the_99_list, challenge_python_99), ("made by JavaScript", javascript_presentation_of_the_99_list, challenge_javascript_99)]
  cases_of_the_100_list = [("made by Python", material.python_presentation_of_the_100_list, challenge_python_100),
                           ("made by JavaScript", material.javascript_presentation_of_the_100_list, challenge_javascript_100)]
  for name, presentation, challenge in cases_of_the_99_list:
    by_default = module.verify_speed_limit_presentation(**python_verify_options(world_99, presentation, request_of_the_99_list, challenge, SeenTicketRegistryHeldInProcessMemory(),
                                                                                SingleUseChallengeRegistryHeldInProcessMemory(), now))
    material.presentations_judged += 1
    require_refused(by_default, "list_too_small", f"the Python verifier by default, 99-member list, presentation {name}")
    configured = module.verify_speed_limit_presentation(**python_verify_options(world_99, presentation, request_of_the_99_list, challenge, SeenTicketRegistryHeldInProcessMemory(),
                                                                                SingleUseChallengeRegistryHeldInProcessMemory(), now, minimum_list_size=99))
    material.presentations_judged += 1
    require_accepted(configured, f"the Python verifier with minimum 99, 99-member list, presentation {name}")
  for name, presentation, challenge in cases_of_the_100_list:
    by_default = module.verify_speed_limit_presentation(**python_verify_options(world_100, presentation, request_of_the_100_list, challenge, SeenTicketRegistryHeldInProcessMemory(),
                                                                                SingleUseChallengeRegistryHeldInProcessMemory(), now))
    material.presentations_judged += 1
    require_accepted(by_default, f"the Python verifier by default, 100-member list, presentation {name}")
  verify_steps = []
  for number, (name, presentation, challenge) in enumerate(cases_of_the_99_list):
    verify_steps.append(javascript_verify_step(world_99, f"99 by default {name}", f"server a{number}", presentation, request_of_the_99_list, challenge, now))
    verify_steps.append(javascript_verify_step(world_99, f"99 minimum 99 {name}", f"server b{number}", presentation, request_of_the_99_list, challenge, now, minimum_list_size=99))
  for number, (name, presentation, challenge) in enumerate(cases_of_the_100_list):
    verify_steps.append(javascript_verify_step(world_100, f"100 by default {name}", f"server c{number}", presentation, request_of_the_100_list, challenge, now))
  # the trusted record of each list is a step option: the scenario's default is the record of the world passed to the runner, so the two lists run in two scenarios
  outcomes_for_the_99_list = helpers.run_speed_limit_scenario_in_javascript(world_99, verify_steps[:4])
  outcomes_for_the_100_list = helpers.run_speed_limit_scenario_in_javascript(world_100, verify_steps[4:])
  material.presentations_judged += len(verify_steps)
  for number, (name, _presentation, _challenge) in enumerate(cases_of_the_99_list):
    require_javascript_refused(outcomes_for_the_99_list[2 * number], "list_too_small", f"the JavaScript verifier by default, 99-member list, presentation {name}")
    require_javascript_accepted(outcomes_for_the_99_list[2 * number + 1], f"the JavaScript verifier with minimum 99, 99-member list, presentation {name}")
  for number, (name, _presentation, _challenge) in enumerate(cases_of_the_100_list):
    require_javascript_accepted(outcomes_for_the_100_list[number], f"the JavaScript verifier by default, 100-member list, presentation {name}")
  print("      both verifiers: by default the presentations of the 99 list are refused (list_too_small) and those of the 100 list accepted; with minimum_list_size=99 the 99 list is accepted")

  # (c) a minimum of 0 or -1 is a programming error in all four functions, not a way to switch the rule off
  for bad_minimum in (0, -1):
    python_error_of_the_creator = outcome_of_a_python_call_that_is_an_error_not_a_refusal(
      module.create_speed_limit_presentation, python_create_options(world_99, agent_of_the_99_list, request_of_the_99_list, helpers.make_fresh_challenge_wire_text(),
                                                                     SpeedLimitTicketBookHeldInProcessMemory(), now, minimum_list_size=bad_minimum))
    python_error_of_the_verifier = outcome_of_a_python_call_that_is_an_error_not_a_refusal(
      module.verify_speed_limit_presentation, python_verify_options(world_99, python_presentation_of_the_99_list, request_of_the_99_list, challenge_python_99,
                                                                    SeenTicketRegistryHeldInProcessMemory(), SingleUseChallengeRegistryHeldInProcessMemory(), now, minimum_list_size=bad_minimum))
    require_that(python_error_of_the_creator == "ValueError" and python_error_of_the_verifier == "ValueError",
                 f"minimum_list_size={bad_minimum} is not an error in the Python functions", str((python_error_of_the_creator, python_error_of_the_verifier)))
    error_steps = [javascript_create_step(world_99, agent_of_the_99_list, "creator", "book", request_of_the_99_list, helpers.make_fresh_challenge_wire_text(), now, minimum_list_size=bad_minimum),
                   javascript_verify_step(world_99, "verifier", "server", javascript_presentation_of_the_99_list, request_of_the_99_list, challenge_javascript_99, now,
                                          minimum_list_size=bad_minimum)]
    error_outcomes = helpers.run_speed_limit_scenario_in_javascript(world_99, error_steps)
    require_a_javascript_error_that_is_not_a_refusal(error_outcomes[0], f"the JavaScript prover with minimum_list_size={bad_minimum}")
    require_a_javascript_error_that_is_not_a_refusal(error_outcomes[1], f"the JavaScript verifier with minimum_list_size={bad_minimum}")
  print("      minimum_list_size of 0 or -1 is an error (not a refusal, not accepted) in the Python prover and verifier and in the JavaScript prover and verifier")
  evidence["check_1"] = {"list_sizes_tested": [99, 100], "default_minimum_list_size_as_the_gate_assumes_it": DEFAULT_MINIMUM_LIST_SIZE_AS_THE_DRAFT_SAYS}


# ==========================================================================================================================================================================
# 2. rule 4, a short window for the signed root

def check_2_a_short_window_for_the_signed_root(material: Material, evidence: Dict[str, Any]) -> None:
  world = material.world_with_100_members
  module = material.module
  issued_at = material.issued_at_of_the_root
  limit = DEFAULT_MAXIMUM_ROOT_AGE_IN_SECONDS_AS_THE_DRAFT_SAYS
  require_that(material.python_presentation_of_the_100_list is not None and material.javascript_presentation_of_the_100_list is not None, "check 1 did not hand over its presentations")
  python_request, python_challenge = material.python_request_and_challenge_of_that_presentation
  javascript_request, javascript_challenge = material.javascript_request_and_challenge_of_that_presentation

  # (a) the verifiers, no age option given
  for seconds_old, expected_reason in ((limit, None), (limit + 1, "root_too_old")):
    for name, presentation, request, challenge in (("made by Python", material.python_presentation_of_the_100_list, python_request, python_challenge),
                                                   ("made by JavaScript", material.javascript_presentation_of_the_100_list, javascript_request, javascript_challenge)):
      result = module.verify_speed_limit_presentation(**python_verify_options(world, presentation, request, challenge, SeenTicketRegistryHeldInProcessMemory(),
                                                                              SingleUseChallengeRegistryHeldInProcessMemory(), issued_at + seconds_old))
      material.presentations_judged += 1
      if expected_reason is None:
        require_accepted(result, f"the Python verifier, a root exactly {seconds_old} s old, presentation {name}")
      else:
        require_refused(result, expected_reason, f"the Python verifier, a root {seconds_old} s old, presentation {name}")
    java_steps = [javascript_verify_step(world, f"{seconds_old} s old {name}", f"server {seconds_old} {name}", presentation, request, challenge, issued_at + seconds_old)
                  for name, presentation, request, challenge in (("made by Python", material.python_presentation_of_the_100_list, python_request, python_challenge),
                                                                 ("made by JavaScript", material.javascript_presentation_of_the_100_list, javascript_request, javascript_challenge))]
    java_outcomes = helpers.run_speed_limit_scenario_in_javascript(world, java_steps)
    material.presentations_judged += len(java_steps)
    for outcome in java_outcomes:
      if expected_reason is None:
        require_javascript_accepted(outcome, f"the JavaScript verifier, a root exactly {seconds_old} s old")
      else:
        require_javascript_refused(outcome, expected_reason, f"the JavaScript verifier, a root {seconds_old} s old")
  print("      both verifiers, no option given: a root exactly 86400 s old is accepted and a root 86401 s old is refused (root_too_old)")

  # (b) the provers, no age option given: refuse beyond, and at exactly 86400 s go on as far as the proof engine (which is made to fail, so that no proof is needed)
  stale_python = reason_of_a_python_refusal_or_none_if_a_presentation_was_made(
    material, python_create_options(world, world.agents[11], "GET /stale", helpers.make_fresh_challenge_wire_text(), SpeedLimitTicketBookHeldInProcessMemory(), issued_at + limit + 1))
  require_that(stale_python == "signed_root_too_old", "the Python prover did not refuse a root 86401 s old by default", str(stale_python)[:200])
  engine_that_fails = helpers.ProofEngineThatRecordsEveryCallAndCanBeToldToFail(numbers_of_the_calls_that_crash=[1])
  try:
    material.module.create_speed_limit_presentation(**python_create_options(world, world.agents[11], "GET /boundary", helpers.make_fresh_challenge_wire_text(),
                                                                            SpeedLimitTicketBookHeldInProcessMemory(), issued_at + limit, groth16_proof_generation_engine=engine_that_fails))
  except RuntimeError as simulated_crash:
    require_that("simulated crash while proving" in str(simulated_crash), "the Python prover at exactly 86400 s failed for another reason than the planted engine", str(simulated_crash)[:200])
  except PresentationCannotBeCreated as refusal:
    raise AssertionError(f"the Python prover refused a root exactly 86400 s old: {refusal.reason_code}") from None
  else:
    raise AssertionError("the planted proof engine was never reached by the Python prover at exactly 86400 s")
  require_that(engine_that_fails.number_of_calls == 1, "the planted proof engine of the Python prover was not called exactly once", str(engine_that_fails.number_of_calls))
  boundary_steps = [javascript_create_step(world, world.agents[11], "stale", "book a", "GET /stale", helpers.make_fresh_challenge_wire_text(), issued_at + limit + 1),
                    javascript_create_step(world, world.agents[11], "boundary", "book b", "GET /boundary", helpers.make_fresh_challenge_wire_text(), issued_at + limit,
                                           engine_for_the_test="crashes_before_proving")]
  boundary_outcomes = helpers.run_speed_limit_scenario_in_javascript(world, boundary_steps)
  require_a_javascript_refusal(boundary_outcomes[0], "signed_root_too_old", "the JavaScript prover, a root 86401 s old, by default")
  require_that(boundary_outcomes[1].get("ok") is False and boundary_outcomes[1].get("reason_code") is None and "proof engine crashed" in boundary_outcomes[1].get("message", ""),
               "the JavaScript prover at exactly 86400 s did not go on as far as the planted proof engine", str(boundary_outcomes[1])[:400])
  print("      both provers, no option given: a root 86401 s old is refused (signed_root_too_old); at exactly 86400 s both go on to the proof engine (made to fail here)")

  # (c) a maximum root age below 0 is an error in all four functions
  for bad_age in (-1,):
    python_error_of_the_creator = outcome_of_a_python_call_that_is_an_error_not_a_refusal(
      module.create_speed_limit_presentation, python_create_options(world, world.agents[11], "GET /bad-age", helpers.make_fresh_challenge_wire_text(),
                                                                     SpeedLimitTicketBookHeldInProcessMemory(), issued_at + 1, maximum_root_age_in_seconds=bad_age))
    python_error_of_the_verifier = outcome_of_a_python_call_that_is_an_error_not_a_refusal(
      module.verify_speed_limit_presentation, python_verify_options(world, material.python_presentation_of_the_100_list, python_request, python_challenge,
                                                                    SeenTicketRegistryHeldInProcessMemory(), SingleUseChallengeRegistryHeldInProcessMemory(), issued_at + 1,
                                                                    maximum_root_age_in_seconds=bad_age))
    require_that(python_error_of_the_creator == "ValueError" and python_error_of_the_verifier == "ValueError",
                 f"maximum_root_age_in_seconds={bad_age} is not an error in the Python functions", str((python_error_of_the_creator, python_error_of_the_verifier)))
    error_steps = [javascript_create_step(world, world.agents[11], "creator", "book", "GET /bad-age", helpers.make_fresh_challenge_wire_text(), issued_at + 1, maximum_root_age_in_seconds=bad_age),
                   javascript_verify_step(world, "verifier", "server", material.python_presentation_of_the_100_list, python_request, python_challenge, issued_at + 1,
                                          maximum_root_age_in_seconds=bad_age)]
    error_outcomes = helpers.run_speed_limit_scenario_in_javascript(world, error_steps)
    require_a_javascript_error_that_is_not_a_refusal(error_outcomes[0], f"the JavaScript prover with maximum_root_age_in_seconds={bad_age}")
    require_a_javascript_error_that_is_not_a_refusal(error_outcomes[1], f"the JavaScript verifier with maximum_root_age_in_seconds={bad_age}")
  print("      a maximum root age of -1 is an error (not a refusal, not accepted) in all four functions")
  evidence["check_2"] = {"default_maximum_root_age_in_seconds_as_the_gate_assumes_it": limit}


# ==========================================================================================================================================================================
# 3. rule 6, the relying party keeps only what it must

# The four public numbers that a relying party must keep to find a reused ticket and to recover a key (written here by hand, not read from the library), in sorted order.
MEMBER_NAMES_OF_ONE_SEEN_TICKET_RECORD = ["epoch", "line_point", "line_value", "ticket"]


def require_that_the_record_holds_only_the_public_numbers_of_this_presentation(record: Dict[str, Any], presentation: Dict[str, Any], challenge: str, request_text: str, epoch: int,
                                                                              description_of_the_registry: str) -> None:
  require_that(sorted(record.keys()) == MEMBER_NAMES_OF_ONE_SEEN_TICKET_RECORD,
               f"{description_of_the_registry}: a seen ticket record has members other than the epoch, the ticket, the line point and the line value", str(sorted(record.keys())))
  expected_line_point = derive_speed_limit_line_point_from_challenge_and_request_text(decode_challenge_from_wire_text(challenge), request_text)
  require_that(record["ticket"] == presentation["ticket"] and record["line_value"] == presentation["line_value"] and record["epoch"] == encode_field_element_as_wire_text(epoch)
               and record["line_point"] == encode_field_element_as_wire_text(expected_line_point),
               f"{description_of_the_registry}: the record does not hold the ticket, the line value, the epoch and the line point of the presentation", str(record)[:300])


def check_3_the_relying_party_keeps_only_what_it_must(material: Material, evidence: Dict[str, Any]) -> None:
  world = material.world_with_100_members
  module = material.module
  issued_at = material.issued_at_of_the_root
  now = issued_at + 100
  epoch = derive_speed_limit_epoch_from_origin_and_period_text(world.relying_party_origin, world.period_text).epoch_field_element
  python_request, python_challenge = material.python_request_and_challenge_of_that_presentation
  javascript_request, javascript_challenge = material.javascript_request_and_challenge_of_that_presentation
  presentations = [("made by Python", material.python_presentation_of_the_100_list, python_request, python_challenge),
                   ("made by JavaScript", material.javascript_presentation_of_the_100_list, javascript_request, javascript_challenge)]

  SCRATCH_DIRECTORY.mkdir(parents=True, exist_ok=True)
  for name, presentation, request_text, challenge in presentations:
    database_path = SCRATCH_DIRECTORY / f"registry_of_the_server_that_judged_the_presentation_{name.replace(' ', '_')}.sqlite"
    if database_path.exists():
      database_path.unlink()
    for registry in (SeenTicketRegistryHeldInProcessMemory(), SeenTicketRegistryStoredInSqliteDatabase(database_path)):
      challenges = SingleUseChallengeRegistryHeldInProcessMemory()
      result = module.verify_speed_limit_presentation(**python_verify_options(world, presentation, request_text, challenge, registry, challenges, now))
      material.presentations_judged += 1
      require_accepted(result, f"the Python server, presentation {name}")
      exported = registry.export_every_record_for_comparison_with_another_registry()
      require_that(sorted(exported.keys()) == ["recovered_agent_keys", "seen_tickets"] and exported["recovered_agent_keys"] == [] and len(exported["seen_tickets"]) == 1,
                   "the registry does not hold exactly one seen ticket and no key", str(exported)[:300])
      require_that_the_record_holds_only_the_public_numbers_of_this_presentation(exported["seen_tickets"][0], presentation, challenge, request_text, epoch, f"the Python {type(registry).__name__}")
      require_that(challenges.number_of_challenges_currently_remembered() == 1, "the challenge registry does not hold exactly one challenge")
    database_bytes = database_path.read_bytes()
    things_that_must_not_be_kept = {"the proof": presentation["proof"][:60], "the list name": presentation["list"], "the request text": request_text, "the origin text": world.relying_party_origin,
                                    "the challenge (wire text)": challenge, "the list root": presentation["list_root"]}
    for description, text in things_that_must_not_be_kept.items():
      require_that(text.encode("utf-8") not in database_bytes, f"the SQLite registry file of the server holds {description}")
    require_that(stat.S_IMODE(database_path.stat().st_mode) == 0o600, "the registry file is not owner-only", oct(database_path.stat().st_mode))
  print("      Python: after one accepted presentation each registry (memory and SQLite) holds exactly the epoch, the ticket, the line point and the line value, no key; the SQLite file holds none of "
        "the proof, the list name, the request text, the origin, the challenge or the root; the challenge registry holds one challenge")

  steps = []
  for number, (name, presentation, request_text, challenge) in enumerate(presentations):
    steps.append(javascript_verify_step(world, f"judge {name}", f"server {number}", presentation, request_text, challenge, now))
    steps.append({"name": f"export {name}", "action": "export_registry", "server": f"server {number}"})
  outcomes = helpers.run_speed_limit_scenario_in_javascript(world, steps)
  material.presentations_judged += len(presentations)
  for number, (name, presentation, request_text, challenge) in enumerate(presentations):
    require_javascript_accepted(outcomes[2 * number], f"the JavaScript server, presentation {name}")
    exported = outcomes[2 * number + 1]["records"]
    require_that(sorted(exported.keys()) == ["recovered_agent_keys", "seen_tickets"] and exported["recovered_agent_keys"] == [] and len(exported["seen_tickets"]) == 1,
                 "the JavaScript registry does not hold exactly one seen ticket and no key", str(exported)[:300])
    require_that_the_record_holds_only_the_public_numbers_of_this_presentation(exported["seen_tickets"][0], presentation, challenge, request_text, epoch, "the JavaScript registry")
  print("      JavaScript: the registry of a server that accepted one presentation exports exactly the same four members, with the same values")
  evidence["check_3"] = {"members_of_a_seen_ticket_record": MEMBER_NAMES_OF_ONE_SEEN_TICKET_RECORD}


# ==========================================================================================================================================================================
# 4. rule 7, protect the secret

def forms_of_a_number_that_must_stay_secret(secret_number: int) -> Dict[str, bytes]:
  raw_octets = secret_number.to_bytes(32, "big")
  return {
    "decimal text": str(secret_number).encode("ascii"),
    "hexadecimal text, lower case, without leading zeros": format(secret_number, "x").encode("ascii"),
    "hexadecimal text, lower case, 64 digits": format(secret_number, "064x").encode("ascii"),
    "hexadecimal text, upper case, without leading zeros": format(secret_number, "X").encode("ascii"),
    "hexadecimal text, upper case, 64 digits": format(secret_number, "064X").encode("ascii"),
    "32 raw octets, big endian": raw_octets,
    "32 raw octets, little endian": raw_octets[::-1],
    "standard base64 of the big endian octets": base64.b64encode(raw_octets),
    "standard base64 of the little endian octets": base64.b64encode(raw_octets[::-1]),
    "url-safe base64 of the big endian octets": base64.urlsafe_b64encode(raw_octets)}


def names_of_the_forms_of_a_number_found_in(secret_number: int, data_octets: bytes) -> List[str]:
  return [form_name for form_name, form_octets in forms_of_a_number_that_must_stay_secret(secret_number).items() if form_octets in data_octets]


def require_no_form_of_any_secret_number_in(secret_numbers: Dict[str, int], data_octets: bytes, description_of_the_place: str) -> None:
  for name_of_the_number, number in secret_numbers.items():
    found = names_of_the_forms_of_a_number_found_in(number, data_octets)
    require_that(not found, f"{description_of_the_place} contains {name_of_the_number}", f"(forms found: {found})")


def list_all_descendant_process_ids(root_process_id: int) -> List[int]:
  """Reads /proc: the parent of every process is field 4 of /proc/<pid>/stat (after the last ')' of the command name)."""
  parent_by_process = {}
  for entry in os.listdir("/proc"):
    if entry.isdigit():
      try:
        stat_text = Path(f"/proc/{entry}/stat").read_text()
        parent_by_process[int(entry)] = int(stat_text[stat_text.rindex(")") + 2:].split()[1])
      except (OSError, ValueError):
        continue
  descendants: List[int] = []
  frontier = [root_process_id]
  while frontier:
    current = frontier.pop()
    for process_id, parent in parent_by_process.items():
      if parent == current and process_id not in descendants:
        descendants.append(process_id)
        frontier.append(process_id)
  return descendants


class ChildProcessInspector:
  """Polls /proc every 20 ms while its block runs and remembers the command line and the environment of every process below this one (the prover worker, the JavaScript driver), so that
  they can be searched afterwards: a secret passed in an argument or an environment variable would be visible there."""

  def __enter__(self):
    self.observations: Dict[int, Tuple[bytes, bytes]] = {}
    self._stop_requested = threading.Event()
    self._poller = threading.Thread(target=self._poll, daemon=True)
    self._poller.start()
    return self

  def _poll(self):
    while not self._stop_requested.is_set():
      for process_id in list_all_descendant_process_ids(os.getpid()):
        if process_id not in self.observations:
          try:
            self.observations[process_id] = (Path(f"/proc/{process_id}/cmdline").read_bytes(), Path(f"/proc/{process_id}/environ").read_bytes())
          except OSError:
            continue
      self._stop_requested.wait(0.02)

  def __exit__(self, exception_type, exception, trace):
    self._stop_requested.set()
    self._poller.join(timeout=5)
    return False


def find_files_modified_since(directories: List[Path], since_unix_seconds: float, excluded_directories: set) -> List[Path]:
  found: List[Path] = []
  for directory in directories:
    for current_directory, subdirectory_names, file_names in os.walk(directory):
      subdirectory_names[:] = [name for name in subdirectory_names if str(Path(current_directory) / name) not in excluded_directories]
      for file_name in file_names:
        path = Path(current_directory) / file_name
        try:
          information = path.lstat()
        except OSError:
          continue
        if stat.S_ISREG(information.st_mode) and information.st_mtime >= since_unix_seconds and information.st_size < 64 * 1024 * 1024:
          found.append(path)
  return found


def names_of_files_containing_a_secret_number(secret_numbers: Dict[str, int], paths: List[Path]) -> List[str]:
  hits = []
  for path in paths:
    try:
      content = path.read_bytes()
    except OSError:
      continue
    if any(names_of_the_forms_of_a_number_found_in(number, content) for number in secret_numbers.values()):
      hits.append(str(path))
  return hits


def texts_of_a_python_refusal(problem: BaseException) -> List[str]:
  return [str(problem), repr(problem), "".join(traceback.format_exception(type(problem), problem, problem.__traceback__))]


def check_4_the_secret_stays_secret(material: Material, evidence: Dict[str, Any]) -> None:
  world = material.world_with_100_members
  module = material.module
  now = material.issued_at_of_the_root + 100
  agent = world.agents[13]
  secret = agent.secret_scalar
  epoch = derive_speed_limit_epoch_from_origin_and_period_text(world.relying_party_origin, world.period_text).epoch_field_element
  agent_key = compute_speed_limit_agent_key_for_one_epoch(secret, epoch)
  not_on_the_list_secret = 123456789123456789123456789123456789
  not_on_the_list_agent = helpers.AgentOfTheRateWorld(999, not_on_the_list_secret, "urn:aid:global:id-zzzzz-zzzzz-zzzzz-zzzzz", 0)
  not_canonical_secret = BABY_JUBJUB_PRIME_SUBGROUP_ORDER_L + 12345  # at or above l: not a secret scalar at all
  not_canonical_agent = helpers.AgentOfTheRateWorld(998, not_canonical_secret, "urn:aid:global:id-yyyyy-yyyyy-yyyyy-yyyyy", 0)
  secret_numbers = {"the secret": secret, "the agent's key for the period": agent_key, "the secret that is not on the list": not_on_the_list_secret,
                    "the secret that is not canonical": not_canonical_secret}
  SCRATCH_DIRECTORY.mkdir(parents=True, exist_ok=True)
  book_path = SCRATCH_DIRECTORY / "ticket_book_of_the_agent.sqlite"
  if book_path.exists():
    book_path.unlink()
  durable_book = SpeedLimitTicketBookStoredInSqliteDatabase(book_path)
  book_identity = compute_the_book_identity_of_an_agent_for_one_epoch(secret, epoch)
  start_time = time.time() - 2.0  # two seconds of margin: a file system may round the modification time of a file to the second

  # (a) a real presentation from each language (the Python one through a durable book), watched from outside: child processes and files
  challenge_of_the_python_presentation = helpers.make_fresh_challenge_wire_text()
  with ChildProcessInspector() as inspector:
    python_presentation = reason_of_a_python_refusal_or_none_if_a_presentation_was_made(
      material, python_create_options(world, agent, "GET /secret-check", challenge_of_the_python_presentation, durable_book, now))
    require_that(isinstance(python_presentation, dict), "the Python prover refused a valid request", str(python_presentation)[:300])
    javascript_outcomes = helpers.run_speed_limit_scenario_in_javascript(
      world, [javascript_create_step(world, agent, "secret check", "book of the agent", "GET /secret-check-js", helpers.make_fresh_challenge_wire_text(), now)])
    require_that(javascript_outcomes[0].get("ok") is True, "the JavaScript prover refused a valid request", str(javascript_outcomes[0])[:300])
    material.proofs_made += 1
  javascript_presentation = javascript_outcomes[0]["presentation"]
  require_no_form_of_any_secret_number_in(secret_numbers, json.dumps(python_presentation).encode("utf-8"), "the Python presentation")
  require_no_form_of_any_secret_number_in(secret_numbers, json.dumps(javascript_presentation).encode("utf-8"), "the JavaScript presentation")
  names_of_observed_programs = []
  for process_id, (command_line, environment) in inspector.observations.items():
    require_no_form_of_any_secret_number_in(secret_numbers, command_line, f"the command line of process {process_id}")
    require_no_form_of_any_secret_number_in(secret_numbers, environment, f"the environment of process {process_id}")
    names_of_observed_programs.append(command_line.replace(b"\0", b" ").decode("utf-8", "replace"))
  require_that(any("groth16_prover_worker_for_python.mjs" in name for name in names_of_observed_programs),
               "the Python prover's worker process was never observed (the check would prove nothing)", str([name[-110:] for name in names_of_observed_programs]))
  require_that(any("node_speed_limit_scenario_driver_for_the_javascript_gates.mjs" in name for name in names_of_observed_programs),
               "the JavaScript prover's process was never observed (the check would prove nothing)", str([name[-110:] for name in names_of_observed_programs]))
  print(f"      a presentation from each language holds no form of the secret or of the agent's key; {len(inspector.observations)} child processes seen while proving (the Python prover's "
        "worker, the JavaScript driver): no form of either in their command lines or environments")
  # the durable ticket book that the Python prover just used: it must hold the reservations and nothing that could unmask the agent, and only its owner may read it
  require_no_form_of_any_secret_number_in(secret_numbers, book_path.read_bytes(), "the SQLite ticket book of the agent")
  require_that(stat.S_IMODE(book_path.stat().st_mode) == 0o600, "the ticket book file is not owner-only", oct(book_path.stat().st_mode))
  require_that(durable_book.number_of_ticket_places_reserved_in_this_book(book_identity) == 1, "the durable book does not hold exactly the one reservation of the real presentation")

  # (b) every way that the provers can refuse leaves no form of a secret in any error text
  python_texts: List[str] = []
  refusal_cases_in_python = {
    "a secret that is not on the list": (not_on_the_list_agent, {}, "entry_not_on_the_list"),
    "a secret that is not canonical": (not_canonical_agent, {}, "secret_not_canonical"),
    "a bad origin": (agent, {"relying_party_origin": "shop.example/path"}, "scope_inputs_invalid")}
  for description, (refused_agent, extra_options, expected_reason) in refusal_cases_in_python.items():
    try:
      module.create_speed_limit_presentation(**python_create_options(world, refused_agent, "GET /refused", helpers.make_fresh_challenge_wire_text(), SpeedLimitTicketBookHeldInProcessMemory(),
                                                                     now, **extra_options))
    except PresentationCannotBeCreated as problem:
      require_that(problem.reason_code == expected_reason, f"the Python prover gave another reason for {description}", problem.reason_code)
      python_texts.extend(texts_of_a_python_refusal(problem))
    else:
      raise AssertionError(f"the Python prover did not refuse {description}")
  # a used-up book, a place that belongs to another request, a place that was never reserved: made with the book alone, no proof is needed
  book_used_up = SpeedLimitTicketBookHeldInProcessMemory()
  for number in range(world.ticket_limit_per_period):
    book_used_up.reserve_the_next_ticket_place_for_one_line_point_before_proving(book_identity, world.ticket_limit_per_period, 1 + number)
  book_with_place_zero = SpeedLimitTicketBookHeldInProcessMemory()
  book_with_place_zero.reserve_the_next_ticket_place_for_one_line_point_before_proving(book_identity, world.ticket_limit_per_period, 12345)
  for description, ticket_book, extra_options, expected_reason in (
      ("a used-up book", book_used_up, {}, "ticket_book_used_up"),
      ("a place that belongs to another request", book_with_place_zero, {"ticket_place_of_an_earlier_attempt_to_repeat_exactly": 0}, "ticket_place_belongs_to_another_request"),
      ("a place that was never reserved", SpeedLimitTicketBookHeldInProcessMemory(), {"ticket_place_of_an_earlier_attempt_to_repeat_exactly": 2}, "ticket_place_was_never_reserved")):
    try:
      module.create_speed_limit_presentation(**python_create_options(world, agent, "GET /refused", helpers.make_fresh_challenge_wire_text(), ticket_book, now, **extra_options))
    except PresentationCannotBeCreated as problem:
      require_that(problem.reason_code == expected_reason, f"the Python prover gave another reason for {description}", problem.reason_code)
      python_texts.extend(texts_of_a_python_refusal(problem))
    else:
      raise AssertionError(f"the Python prover did not refuse {description}")
  for text in python_texts:
    require_no_form_of_any_secret_number_in(secret_numbers, text.encode("utf-8"), "an error text of the Python prover")
  steps = [
    javascript_create_step(world, not_on_the_list_agent, "not on the list", "book 1", "GET /refused", helpers.make_fresh_challenge_wire_text(), now),
    javascript_create_step(world, not_canonical_agent, "not canonical", "book 1b", "GET /refused", helpers.make_fresh_challenge_wire_text(), now),
    javascript_create_step(world, agent, "bad origin", "book 2", "GET /refused", helpers.make_fresh_challenge_wire_text(), now, relying_party_origin="shop.example/path")]
  for number in range(world.ticket_limit_per_period):  # three attempts that crash after reserving use the book up without a proof
    steps.append(javascript_create_step(world, agent, f"burn {number}", "book 3", f"GET /burn-{number}", helpers.make_fresh_challenge_wire_text(), now, engine_for_the_test="crashes_before_proving"))
  steps.append(javascript_create_step(world, agent, "used up", "book 3", "GET /refused", helpers.make_fresh_challenge_wire_text(), now))
  steps.append(javascript_create_step(world, agent, "burn for the other request", "book 4", "GET /burn-first", helpers.make_fresh_challenge_wire_text(), now, engine_for_the_test="crashes_before_proving"))
  steps.append(javascript_create_step(world, agent, "another request", "book 4", "GET /refused", helpers.make_fresh_challenge_wire_text(), now, ticket_place_of_an_earlier_attempt_to_repeat_exactly=0))
  steps.append(javascript_create_step(world, agent, "never reserved", "book 5", "GET /refused", helpers.make_fresh_challenge_wire_text(), now, ticket_place_of_an_earlier_attempt_to_repeat_exactly=2))
  javascript_replies = helpers.run_speed_limit_scenario_in_javascript(world, steps)
  expected_reasons_in_javascript = {"not on the list": "entry_not_on_the_list", "not canonical": "secret_not_canonical", "bad origin": "scope_inputs_invalid", "used up": "ticket_book_used_up",
                                    "another request": "ticket_place_belongs_to_another_request", "never reserved": "ticket_place_was_never_reserved"}
  javascript_texts: List[str] = []
  for reply in javascript_replies:
    if reply["name"] in expected_reasons_in_javascript:
      require_a_javascript_refusal(reply, expected_reasons_in_javascript[reply["name"]], f"the JavaScript prover, {reply['name']}")
    else:
      require_that(reply["name"].startswith("burn") and reply.get("ok") is False and "proof engine crashed" in reply.get("message", ""),
                   f"the JavaScript step {reply['name']!r} did not fail the way that the gate made it fail", str(reply)[:300])
    javascript_texts.append(json.dumps(reply))
  for text in javascript_texts:
    require_no_form_of_any_secret_number_in(secret_numbers, text.encode("utf-8"), "a reply of the JavaScript prover")
  print(f"      {len(python_texts)} Python error texts (message, repr and traceback of 6 kinds of refusal) and {len(javascript_texts)} JavaScript replies (6 refusals and 4 failures that the gate "
        "made) hold no form of the secret or of the agent's key")

  # (c) files written while proving, and the durable files of the ticket book and a registry
  excluded = {str(SCRATCH_DIRECTORY)}  # the ticket book and the registry of this check live there and are read explicitly below
  directories_to_scan = [Path("/tmp"), Path("/dev/shm"), PROJECT_ROOT / "build"]
  modified_files = find_files_modified_since([directory for directory in directories_to_scan if directory.is_dir()], start_time, excluded)
  hits = names_of_files_containing_a_secret_number(secret_numbers, modified_files)
  require_that(not hits, "files written while proving contain a secret or a key", str(hits))
  registry_path = SCRATCH_DIRECTORY / "registry_for_the_secret_check.sqlite"
  if registry_path.exists():
    registry_path.unlink()
  registry = SeenTicketRegistryStoredInSqliteDatabase(registry_path)
  result = module.verify_speed_limit_presentation(**python_verify_options(world, python_presentation, "GET /secret-check", challenge_of_the_python_presentation,
                                                                          registry, SingleUseChallengeRegistryHeldInProcessMemory(), now))
  require_accepted(result, "the Python verifier, the presentation of the secret check")
  material.presentations_judged += 1
  require_no_form_of_any_secret_number_in(secret_numbers, registry_path.read_bytes(), "the SQLite registry of the relying party")
  # the publisher holds only commitments: its database and its published list hold no form of the secret of any agent of the world
  secrets_of_every_agent_of_the_world = {f"the secret of agent {each_agent.index}": each_agent.secret_scalar for each_agent in world.agents}
  require_no_form_of_any_secret_number_in(secrets_of_every_agent_of_the_world, (world.directory / "publisher.sqlite").read_bytes(), "the database of the List Publisher")
  require_no_form_of_any_secret_number_in(secrets_of_every_agent_of_the_world, world.published_list_text.encode("utf-8"), "the published list")
  print(f"      {len(modified_files)} files written under /tmp, /dev/shm and build/ since the check began: none holds a form of the secret or of the key; the ticket book file, the registry "
        "file (owner-only), the publisher's database and the published list hold none either")

  # (d) negative controls: the scanners find a planted secret
  planted = {"planted": 1234567890123456789012345678901234567890}
  require_that(names_of_the_forms_of_a_number_found_in(planted["planted"], str(planted["planted"]).encode("ascii") + b" and more"), "the scanner did not find a planted decimal secret")
  require_that(names_of_the_forms_of_a_number_found_in(planted["planted"], base64.b64encode(planted["planted"].to_bytes(32, "big"))), "the scanner did not find a planted base64 secret")
  require_that(not names_of_the_forms_of_a_number_found_in(planted["planted"], b"nothing that looks like it"), "the scanner found a secret in unrelated text")
  planted_file = Path(tempfile.mkdtemp(prefix="airs_zkpr_c3_5_planted_")) / "leak.txt"
  planted_file.write_bytes(b"prefix " + format(planted["planted"], "x").encode("ascii") + b" suffix")
  require_that(names_of_files_containing_a_secret_number(planted, [planted_file]) == [str(planted_file)], "the file scanner did not find a planted secret")
  with ChildProcessInspector() as planted_inspector:
    planted_child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(0.6)", str(planted["planted"])])
    planted_child.wait()
  require_that(any(names_of_the_forms_of_a_number_found_in(planted["planted"], command_line) for command_line, _environment in planted_inspector.observations.values()),
               "the process inspector did not see a planted secret in the command line of a child process")
  print("      negative controls: the scanners find a planted secret in text, in base64, in a file and in the command line of a child process, and stay silent on unrelated text")
  evidence["check_4"] = {"forms_searched_for_each_number": len(forms_of_a_number_that_must_stay_secret(secret)), "files_scanned_for_leaks": len(modified_files),
                         "child_processes_observed": len(inspector.observations), "python_error_texts_scanned": len(python_texts), "javascript_replies_scanned": len(javascript_texts)}


# ==========================================================================================================================================================================

# The checks in their order, each as (description, function(evidence, material)); the gate runs them in this order, and tools/mutation_checks_of_the_phase_3_gates.py runs the first
# checks against deliberately broken copies of the library.
CHECKS = [
  ("rule 3: enough company -- 99 members are refused and 100 are enough by default, in both provers and both verifiers; the rule cannot be switched off by accident",
   lambda evidence, material: check_1_there_must_be_enough_company(material, evidence)),
  ("rule 4: a short window for the signed root -- 86400 s accepted and 86401 s refused by default, in both provers and both verifiers",
   lambda evidence, material: check_2_a_short_window_for_the_signed_root(material, evidence)),
  ("rule 6: the relying party keeps only what it must -- four public numbers per ticket, no proof, list, request, origin or challenge",
   lambda evidence, material: check_3_the_relying_party_keeps_only_what_it_must(material, evidence)),
  ("rule 7: the secret stays secret -- presentations, error texts, child processes, files, the ticket book and the registry; the scanners find a planted secret",
   lambda evidence, material: check_4_the_secret_stays_secret(material, evidence))]
if len(CHECKS) != NUMBER_OF_CHECKS:
  raise AssertionError("the list of checks and NUMBER_OF_CHECKS disagree")


def build_shared_material() -> Material:
  return Material()


def main() -> None:
  evidence: Dict[str, Any] = {"world_seed_text": WORLD_SEED_TEXT}
  started = time.monotonic()
  material = build_shared_material()
  print(f"      the world: one real rate list of 99 members and the same list after one more enrollment (100 members), made in {time.monotonic() - started:.0f} s")
  for check_index, (description, check) in enumerate(CHECKS, start=1):
    print_check_banner(check_index, NUMBER_OF_CHECKS, description)
    check(evidence, material)
    print("      PASS")
  evidence["totals"] = {"real_proofs_made": material.proofs_made, "presentations_judged": material.presentations_judged, "seconds_whole_gate": round(time.monotonic() - started, 1)}
  toolchain.write_evidence_json("phase_c3_5_r4_under_the_rules_of_section_6_1", evidence)
  print(f"      real proofs {material.proofs_made}, presentations judged {material.presentations_judged}, whole gate {time.monotonic() - started:.0f} s")
  print("\n=== ALL PHASE 3 R4 UNDER THE RULES OF SECTION 6.1 (C3.5) CHECKS PASS ===")


if __name__ == "__main__":
  main()
