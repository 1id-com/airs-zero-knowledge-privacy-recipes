"""Phase 3 gate C3.4 R4 "SPEED LIMIT" -- the Python library and the JavaScript library are one library: the arithmetic, the registry, the ticket book, the verifier, and each other's
presentations. (This gate is the builder's addition to PHASE_GATES: the project releases the interpreted Python library and its JavaScript mirror together -- DECISIONS, the human's
direction "a mirror version in TypeScript/JavaScript is built and released simultaneously" -- and gates C1.5, C2.4 and C2.5 do the same for the earlier recipes.)
RUN PRECONDITIONS: `npm ci` done; project virtualenv python (.venv312/bin/python); parameters built (`make parameters`). Localhost files only; no network.

What is under test is the REAL libraries: both public APIs (real Groth16 proofs made by the Node snarkjs worker and checked by the pure-Python verifier or by Node), driven through the
dispatchers of tools/cross_language_parity_tools.py and tools/node_speed_limit_scenario_driver_for_the_javascript_gates.mjs, which only carry text to the public functions. The
expectations are written HERE, by hand, from the meaning of the contract (the Poseidon hash with the labels, the line through two points, the rules of the scope string), not taken from
either library; a disagreement between the libraries and an agreement on a wrong value both fail.

Checks -- GATED vs REPORTED:
   1. the arithmetic and the conventions are the same in both languages: GATED -- about 1500 operations (every hash use of R4 with random and edge inputs, the epoch of an origin and a
      period, the line point of a challenge and a request text, the ticket and line value of one use, the book identity, the recovery of a key from two points, the test of a recovered key,
      the checks of the limit and of the ticket place with JSON values of every type) give the same accepted values and the same refusals in both libraries AND the value that this gate
      works out by hand; every input that must be refused is refused by both.
   2. the seen-ticket registry decides the same in both languages: GATED -- 190 random sequences of uses (first uses, identical repeats, same x with another y, further points on the line,
      points off the line) give the same outcomes, the same recovered keys, the same count and byte-identical exports in both libraries and equal a hand-written model of the rules; 40
      sequences that import the export of ANOTHER sequence made by the OTHER language give the same newly recovered keys and equal the model; 7 kinds of malformed import are refused by both.
   3. each language accepts the other's presentations and recovers the key from them: GATED -- the same agent's tickets 0 and 1 made by a Python agent and by a JavaScript agent have the
      same ticket numbers; a Python server accepts the JavaScript presentation of ticket 0 and refuses the Python one with the recovered key (and the reverse at a JavaScript server); a
      server of one language that imports the records of the other language's server refuses the agent's other ticket as banned.
   4. the JavaScript ticket book keeps the rules of RC-25: GATED -- the place is reserved before proving begins; a crash while proving burns the place and the next attempt takes the next
      one; a used-up book refuses without reserving; an exact repeat of an earlier attempt is allowed only for the same line point (and gives the same ticket and the same y) and a repeat
      for another request, outside the book, or never reserved is refused; no book at all is a TypeError; the presentations are accepted by the Python verifier, and the identical repeat of
      an accepted presentation gives no second point at a server that was told about the first.
   5. both verifiers refuse for the same first reason: GATED -- 40 variations of one honest presentation (26 with one thing changed, 14 with two things wrong at once so that the ORDER of
      the checks shows) are judged by both verifiers, each at a fresh server; both give the reason that this gate lists (the first failing check of spec/error_codes.json
      "verification_order"), and the honest one is accepted by both.
   6. the JavaScript registry is atomic under concurrent use: GATED -- six real presentations of one ticket judged at the same moment by one JavaScript server (Promise.all): exactly one is
      accepted, five are refused as `speed_limit_ticket_already_used` with the key, and the server holds the key once; one presentation judged six times at the same moment: accepted once,
      five `challenge_already_used`.

Artifact: evidence/phase_c3_4_python_and_javascript_agree.json
Approximate runtime: 1 minute (14 real proofs, 2 made by Python and 12 by JavaScript, and 83 judged presentations; measured 58 s once on the shared 72-CPU machine).
"""
import json
import random
import re
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, NamedTuple, Optional, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "python"))
sys.path.insert(0, str(PROJECT_ROOT / "tools"))
import cross_language_parity_tools as parity  # noqa: E402
import dev_toolchain as toolchain  # noqa: E402
import phase3_gate_helpers as helpers  # noqa: E402
from airs_zero_knowledge_privacy_recipes.agent.speed_limit_ticket_books_that_reserve_each_place_before_proving import SpeedLimitTicketBookHeldInProcessMemory  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core import speed_limit_tickets_and_the_tripwire as tripwire  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.bn254_field_and_baby_jubjub_constants import BN254_SCALAR_FIELD_PRIME  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.hash_uses_with_domain_separation_labels import (  # noqa: E402
  LABEL_FOR_RATE_ENTRY, LABEL_FOR_RATE_EPOCH, LABEL_FOR_RATE_KEY, LABEL_FOR_RATE_SLOPE, LABEL_FOR_RATE_TICKET, LABEL_FOR_RATE_X)
from airs_zero_knowledge_privacy_recipes.core.poseidon_hash_over_bn254_scalar_field import poseidon_hash_of_field_elements  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.protocol_conventions_and_encodings import (  # noqa: E402
  convert_text_to_field_element_by_purpose, decode_challenge_from_wire_text, encode_field_element_as_wire_text)
from airs_zero_knowledge_privacy_recipes.core.single_use_challenge_registry import SingleUseChallengeRegistryHeldInProcessMemory  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.speed_limit_seen_ticket_registries_of_the_relying_party import (  # noqa: E402
  OUTCOME_FIRST_USE_OF_THIS_TICKET_WAS_RECORDED, OUTCOME_IDENTICAL_REPEAT_OF_AN_EARLIER_USE_GIVES_NO_SECOND_POINT,
  OUTCOME_SAME_LINE_POINT_WITH_ANOTHER_LINE_VALUE_IS_INCONSISTENT, OUTCOME_SECOND_POINT_OF_ONE_TICKET_RECOVERED_THE_AGENT_KEY, SeenTicketRegistryHeldInProcessMemory)

RANDOM_SEED = 20261224
NUMBER_OF_CHECKS = 6
PRIME = BN254_SCALAR_FIELD_PRIME
MAXIMUM_TICKET_PLACE = (1 << 32) - 1
THE_BATCH_COMMAND = "speed_limit_arithmetic_batch"

EXPECT_A_VALUE = "a_value_that_this_gate_worked_out_by_hand"
EXPECT_A_REFUSAL = "a_refusal"


def print_check_banner(check_index, check_count, description):
  print(f"[{check_index}/{check_count}] {description} ...")


def require_that(condition, description_of_what_must_hold, details=""):
  if not condition:
    raise AssertionError(f"{description_of_what_must_hold} {details}".strip())


# ======================================================================================================================================================================
# what this gate works out by hand (the contract of Appendix B and of spec/protocol_conventions.json, section speed_limit)

def the_hash_with_a_label(label_field_element: int, *inputs: int) -> int:
  return poseidon_hash_of_field_elements([label_field_element, *inputs])


def the_line_point_that_this_gate_works_out(challenge_as_integer: int, request_text: str) -> int:
  """x = H(label rate_x, challenge, string_to_field(request, request text))."""
  return the_hash_with_a_label(LABEL_FOR_RATE_X, challenge_as_integer, convert_text_to_field_element_by_purpose("request", request_text))


def the_key_slope_ticket_and_line_value_that_this_gate_works_out(secret: int, epoch: int, place: int, line_point: int) -> Tuple[int, int, int, int]:
  """k = H(rate_key, secret, e); a1 = H(rate_slope, k, n); ticket = H(rate_ticket, a1); y = k + a1 * x (modulo the field prime)."""
  key = the_hash_with_a_label(LABEL_FOR_RATE_KEY, secret, epoch)
  slope = the_hash_with_a_label(LABEL_FOR_RATE_SLOPE, key, place)
  return key, slope, the_hash_with_a_label(LABEL_FOR_RATE_TICKET, slope), (key + slope * line_point) % PRIME


def decimal_text_is_a_canonical_field_element(text: Any) -> bool:
  return isinstance(text, str) and re.fullmatch(r"(0|[1-9][0-9]*)", text) is not None and int(text) < PRIME


class PythonServer:
  """One server of a relying party in the Python library: its seen-ticket registry and its challenge registry."""

  def __init__(self) -> None:
    self.seen = SeenTicketRegistryHeldInProcessMemory()
    self.challenges = SingleUseChallengeRegistryHeldInProcessMemory()


class Material:
  """The rate world (a real publisher with six agents and two rate lists), the numbers of real proofs and judgements of both languages, and what a later check reuses."""

  def __init__(self) -> None:
    self.world = helpers.build_rate_world("c3-4-world")
    self.epoch = tripwire.derive_speed_limit_epoch_from_origin_and_period_text(self.world.relying_party_origin, self.world.period_text)
    self.epoch_wire_text = encode_field_element_as_wire_text(self.epoch.epoch_field_element)
    self.proofs_made_by_python = 0
    self.proofs_made_by_javascript = 0
    self.presentations_judged_by_python = 0
    self.presentations_judged_by_javascript = 0
    self.presentations_that_a_later_check_reuses: Dict[str, Any] = {}

  def python_creates(self, agent_index: int, request_text: str, challenge: str, book: Any, **options) -> Dict[str, Any]:
    presentation = helpers.create_presentation_with_the_recipe_function(self.world, self.world.agents[agent_index], request_text, challenge, book, **options)
    self.proofs_made_by_python += 1
    return presentation

  def python_judges(self, server: PythonServer, presentation: Any, request_text: Any, challenge: Any, **options) -> Any:
    result = helpers.verify_presentation_with_the_recipe_function(self.world, presentation, request_text, challenge, server.seen, server.challenges, **options)
    self.presentations_judged_by_python += 1
    return result

  def javascript_runs(self, steps: List[Dict[str, Any]], **options) -> List[Dict[str, Any]]:
    outcomes = helpers.run_speed_limit_scenario_in_javascript(self.world, steps, **options)
    for step, outcome in zip(steps, outcomes):
      if step["action"] == "create" and outcome["ok"]:
        self.proofs_made_by_javascript += 1
      elif step["action"] == "verify":
        self.presentations_judged_by_javascript += 1
      elif step["action"] == "verify_all_at_once":
        self.presentations_judged_by_javascript += len(step["cases"])
    return outcomes


# ======================================================================================================================================================================
# 1. the arithmetic and the conventions

HASH_OPERATIONS_AS_THE_CONTRACT_DEFINES_THEM = {
  "rate_entry": (("commitment", "limit"), lambda commitment, limit: the_hash_with_a_label(LABEL_FOR_RATE_ENTRY, commitment, limit)),
  "rate_epoch": (("scope", "period"), lambda scope, period: the_hash_with_a_label(LABEL_FOR_RATE_EPOCH, scope, period)),
  "rate_x": (("challenge", "request"), lambda challenge, request: the_hash_with_a_label(LABEL_FOR_RATE_X, challenge, request)),
  "rate_key": (("secret", "epoch"), lambda secret, epoch: the_hash_with_a_label(LABEL_FOR_RATE_KEY, secret, epoch)),
  "rate_slope": (("key", "place"), lambda key, place: the_hash_with_a_label(LABEL_FOR_RATE_SLOPE, key, place)),
  "rate_ticket": (("slope",), lambda slope: the_hash_with_a_label(LABEL_FOR_RATE_TICKET, slope)),
  "rate_line_value": (("key", "slope", "x"), lambda key, slope, x: (key + slope * x) % PRIME)}

TEXTS_THAT_ARE_EDGES_OR_NOT_CANONICAL_DECIMAL_FIELD_ELEMENTS = ["0", "1", str(PRIME - 1), str(PRIME), str(PRIME + 1), "-1", "007", "+5", "0x10", ""]

# (origin text, period text, canonical origin that the scope string must show, or None when both libraries must refuse)
EPOCH_CASES_WRITTEN_BY_HAND: List[Tuple[Any, Any, Optional[str]]] = [
  ("https://api.example", "2026-12-15", "https://api.example"),
  ("https://api.example", "", "https://api.example"),
  ("https://api.example:8443", "2026-W51", "https://api.example:8443"),
  ("http://localhost:8080", "x", "http://localhost:8080"),
  ("https://a.b-c.example", "\u00fcn\u00ef \u65e5\u672c\u8a9e \U0001f600", "https://a.b-c.example"),
  ("https://api.example", "a" * 64, "https://api.example"),
  ("HTTPS://API.EXAMPLE:443", "p", "https://api.example"),          # the origin rules lower-case scheme and host and drop the default port
  ("http://API.Example:80", "p", "http://api.example"),
  ("https://api.example", "a" * 65, None),                           # more than 64 octets
  ("https://api.example", "a|b", None),                              # the bar is the separator of the scope string
  ("https://api.example", "line\nbreak", None),                      # a control character
  ("https://api.example", "\ud800", None),                           # a lone surrogate is not well-formed text
  ("https://api.example", 5, None),                                  # not text
  ("api.example", "p", None),                                        # no scheme
  ("https://api.example/", "p", None),                               # not even a slash
  ("https://api.example/path", "p", None),
  ("https://api.example?q=1", "p", None),
  ("https://user@api.example", "p", None),
  ("https://api.example.", "p", None),                               # a trailing dot
  ("ftp://api.example", "p", None),
  ("https://api.example:0", "p", None),
  ("https://api.example:65536", "p", None),
  ("https://api.example:08443", "p", None),                          # a leading zero in the port
  ("https://\u00fcber.example", "p", None),                          # an internationalized host must be given in its ASCII form
  (None, "p", None),
  (5, "p", None)]

REQUEST_TEXTS_FOR_THE_LINE_POINT = ["", "GET /", "GET /a/b?c=d", "\u00fcn\u00ef", "\u65e5\u672c\u8a9e", "\U0001f600 an astral character", "a" * 1000, "\u0000 a control character", "line\nbreak"]


def build_the_hash_operations(random_source: random.Random) -> Tuple[List[Dict[str, Any]], List[Tuple[str, Any]]]:
  operations: List[Dict[str, Any]] = []
  expectations: List[Tuple[str, Any]] = []

  def add(kind: str, field_texts: List[str]) -> None:
    names, function = HASH_OPERATIONS_AS_THE_CONTRACT_DEFINES_THEM[kind]
    operations.append({"op": kind, **dict(zip(names, field_texts))})
    if all(decimal_text_is_a_canonical_field_element(text) for text in field_texts):
      expectations.append((EXPECT_A_VALUE, str(function(*[int(text) for text in field_texts]))))
    else:
      expectations.append((EXPECT_A_REFUSAL, None))

  def random_field_text() -> str:
    return str(random_source.randrange(0, PRIME))

  for kind, (names, _function) in HASH_OPERATIONS_AS_THE_CONTRACT_DEFINES_THEM.items():
    for _ in range(40):
      add(kind, [random_field_text() for _ in names])
    for position in range(len(names)):
      for edge_text in TEXTS_THAT_ARE_EDGES_OR_NOT_CANONICAL_DECIMAL_FIELD_ELEMENTS:
        texts = [random_field_text() for _ in names]
        texts[position] = edge_text
        add(kind, texts)
    if len(names) == 2:
      for first_text in TEXTS_THAT_ARE_EDGES_OR_NOT_CANONICAL_DECIMAL_FIELD_ELEMENTS[:6]:
        for second_text in TEXTS_THAT_ARE_EDGES_OR_NOT_CANONICAL_DECIMAL_FIELD_ELEMENTS[:6]:
          add(kind, [first_text, second_text])
  return operations, expectations


def build_the_epoch_and_line_point_operations(random_source: random.Random) -> Tuple[List[Dict[str, Any]], List[Tuple[str, Any]]]:
  operations: List[Dict[str, Any]] = []
  expectations: List[Tuple[str, Any]] = []
  for origin_text, period_text, canonical_origin in EPOCH_CASES_WRITTEN_BY_HAND:
    operations.append({"op": "epoch_from_texts", "origin": origin_text, "period": period_text})
    if canonical_origin is None:
      expectations.append((EXPECT_A_REFUSAL, None))
    else:
      scope_text = f"airs-ticket-v1|{canonical_origin}|"
      scope_field_element = convert_text_to_field_element_by_purpose("scope", scope_text)
      period_field_element = convert_text_to_field_element_by_purpose("period", period_text)
      epoch = the_hash_with_a_label(LABEL_FOR_RATE_EPOCH, scope_field_element, period_field_element)
      expectations.append((EXPECT_A_VALUE, [scope_text, str(scope_field_element), str(period_field_element), str(epoch)]))
  challenge_texts = [str(random_source.randrange(1, PRIME)) for _ in range(12)] + ["0", "1", str(PRIME - 1)]
  for challenge_text in challenge_texts:
    for request_text in REQUEST_TEXTS_FOR_THE_LINE_POINT:
      operations.append({"op": "line_point_from_texts", "challenge": challenge_text, "request_text": request_text})
      expectations.append((EXPECT_A_VALUE, str(the_line_point_that_this_gate_works_out(int(challenge_text), request_text))))
  for bad_challenge_text in (str(PRIME), str(PRIME + 1), "-1", "007", "+5", "0x10", ""):
    operations.append({"op": "line_point_from_texts", "challenge": bad_challenge_text, "request_text": "GET /"})
    expectations.append((EXPECT_A_REFUSAL, None))
  for bad_request_text in ("\ud800", "a\udfffb", 5, None):
    operations.append({"op": "line_point_from_texts", "challenge": "12345", "request_text": bad_request_text})
    expectations.append((EXPECT_A_REFUSAL, None))
  return operations, expectations


def build_the_tripwire_operations(random_source: random.Random) -> Tuple[List[Dict[str, Any]], List[Tuple[str, Any]]]:
  operations: List[Dict[str, Any]] = []
  expectations: List[Tuple[str, Any]] = []
  good_places = [0, 1, 2, 3, 7, 100, 65535, MAXIMUM_TICKET_PLACE]
  for _ in range(80):
    secret, epoch, line_point = random_source.randrange(0, PRIME), random_source.randrange(0, PRIME), random_source.choice([random_source.randrange(0, PRIME), 0, 1, PRIME - 1])
    place = random_source.choice(good_places)
    operations.append({"op": "ticket_and_line_value", "secret": str(secret), "epoch": str(epoch), "place": place, "x": str(line_point)})
    _key, _slope, ticket, line_value = the_key_slope_ticket_and_line_value_that_this_gate_works_out(secret, epoch, place, line_point)
    expectations.append((EXPECT_A_VALUE, [str(ticket), str(line_value)]))
    operations.append({"op": "book_identity", "secret": str(secret), "epoch": str(epoch)})
    key = the_hash_with_a_label(LABEL_FOR_RATE_KEY, secret, epoch)
    expectations.append((EXPECT_A_VALUE, str(the_hash_with_a_label(LABEL_FOR_RATE_TICKET, the_hash_with_a_label(LABEL_FOR_RATE_SLOPE, key, 0)))))
  for bad_place in (-1, MAXIMUM_TICKET_PLACE + 1, 1 << 40, True, False, "5", 2.5, None, [], {}):
    operations.append({"op": "ticket_and_line_value", "secret": "12345", "epoch": "678", "place": bad_place, "x": "9"})
    expectations.append((EXPECT_A_REFUSAL, None))
  for field_name in ("secret", "epoch", "x"):
    for bad_text in (str(PRIME), "-1", "007", ""):
      fields = {"secret": "12345", "epoch": "678", "x": "9"}
      fields[field_name] = bad_text
      operations.append({"op": "ticket_and_line_value", "place": 0, **fields})
      expectations.append((EXPECT_A_REFUSAL, None))
  for bad_text in (str(PRIME), "-1", ""):
    operations.append({"op": "book_identity", "secret": bad_text, "epoch": "678"})
    expectations.append((EXPECT_A_REFUSAL, None))
    operations.append({"op": "book_identity", "secret": "12345", "epoch": bad_text})
    expectations.append((EXPECT_A_REFUSAL, None))
  # the recovery of a key from two points of one ticket, and the test of a recovered key
  for _ in range(40):
    secret, epoch, place = random_source.randrange(1, PRIME), random_source.randrange(0, PRIME), random_source.choice(good_places)
    first_x, second_x = random_source.randrange(1, PRIME), random_source.randrange(1, PRIME)
    key, slope, ticket, first_y = the_key_slope_ticket_and_line_value_that_this_gate_works_out(secret, epoch, place, first_x)
    second_y = (key + slope * second_x) % PRIME
    first_point, second_point = [str(first_x), str(first_y)], [str(second_x), str(second_y)]
    for first, second, expectation in (
        (first_point, second_point, (EXPECT_A_VALUE, [str(key), str(slope)])),
        (second_point, first_point, (EXPECT_A_VALUE, [str(key), str(slope)])),
        (first_point, first_point, (EXPECT_A_REFUSAL, None)),                                              # an identical repeat gives no second point
        (first_point, [str(first_x), str((first_y + 1) % PRIME)], (EXPECT_A_REFUSAL, None)),               # the same x with another y
        (first_point, [str(second_x), str((second_y + 1) % PRIME)], (EXPECT_A_REFUSAL, None)),             # a point that is not on the line
        (first_point, [str(second_x + PRIME), str(second_y)], (EXPECT_A_REFUSAL, None)),                   # not a canonical field element
        (first_point, [str(second_x), "-1"], (EXPECT_A_REFUSAL, None))):
      operations.append({"op": "recover_key", "ticket": str(ticket), "first_point": first, "second_point": second})
      expectations.append(expectation)
    operations.append({"op": "recover_key", "ticket": str((ticket + 1) % PRIME), "first_point": first_point, "second_point": second_point})   # the points of another ticket
    expectations.append((EXPECT_A_REFUSAL, None))
    for key_text, ticket_text, x_text, y_text, expectation in (
        (str(key), str(ticket), str(first_x), str(first_y), (EXPECT_A_VALUE, True)),
        (str((key + 1) % PRIME), str(ticket), str(first_x), str(first_y), (EXPECT_A_VALUE, False)),
        (str(key), str((ticket + 1) % PRIME), str(first_x), str(first_y), (EXPECT_A_VALUE, False)),
        (str(key), str(ticket), str(first_x), str((first_y + 1) % PRIME), (EXPECT_A_VALUE, False)),
        (str(key), str(ticket), "0", str(first_y), (EXPECT_A_VALUE, False)),                               # x = 0 is never a presentation of a ticket
        (str(PRIME), str(ticket), str(first_x), str(first_y), (EXPECT_A_REFUSAL, None))):
      operations.append({"op": "is_key_of_presentation", "key": key_text, "ticket": ticket_text, "x": x_text, "y": y_text})
      expectations.append(expectation)
  return operations, expectations


def build_the_type_check_operations() -> Tuple[List[Dict[str, Any]], List[Tuple[str, Any]]]:
  operations: List[Dict[str, Any]] = []
  expectations: List[Tuple[str, Any]] = []
  for good_limit in (1, 2, 3, 100, MAXIMUM_TICKET_PLACE):
    operations.append({"op": "valid_limit", "value": good_limit})
    expectations.append((EXPECT_A_VALUE, good_limit))
  for bad_limit in (0, MAXIMUM_TICKET_PLACE + 1, -1, 1 << 40, True, False, "3", 2.5, None, [], {}):
    operations.append({"op": "valid_limit", "value": bad_limit})
    expectations.append((EXPECT_A_REFUSAL, None))
  for good_place in (0, 1, 2, 100, MAXIMUM_TICKET_PLACE):
    operations.append({"op": "valid_place", "value": good_place})
    expectations.append((EXPECT_A_VALUE, good_place))
  for bad_place in (MAXIMUM_TICKET_PLACE + 1, -1, 1 << 40, True, False, "0", 2.5, None, [], {}):
    operations.append({"op": "valid_place", "value": bad_place})
    expectations.append((EXPECT_A_REFUSAL, None))
  return operations, expectations


def run_one_family_in_both_libraries_and_compare_with_the_hand_written_expectations(
    family_name: str, operations: List[Dict[str, Any]], expectations: List[Tuple[str, Any]]) -> Dict[str, Any]:
  python_outcomes = parity.run_batch_on_the_python_library(THE_BATCH_COMMAND, {"operations": operations})
  javascript_outcomes = parity.run_batch_on_the_javascript_library(THE_BATCH_COMMAND, {"operations": operations})
  comparison = parity.compare_outcome_lists(python_outcomes, javascript_outcomes)
  require_that(comparison["disagreement_count"] == 0, f"{family_name}: the Python and the JavaScript library disagree", json.dumps(comparison["first_disagreements"])[:2500])
  require_that(len(operations) == len(expectations) == comparison["total"], f"{family_name}: the numbers of operations and expectations differ")
  for position, (operation, (expectation_kind, expected_value)) in enumerate(zip(operations, expectations)):
    outcome = python_outcomes[position]  # equal to the JavaScript outcome: the comparison above found no disagreement
    if expectation_kind == EXPECT_A_VALUE:
      require_that(outcome["ok"], f"{family_name}: operation {position} was refused but must give a value", f"{json.dumps(operation)[:600]} -> {outcome}")
      require_that(outcome["value"] == expected_value, f"{family_name}: operation {position} gave another value than the one worked out by hand",
                   f"{json.dumps(operation)[:600]} -> {outcome['value']!r}, expected {expected_value!r}")
    elif expectation_kind == EXPECT_A_REFUSAL:
      require_that(not outcome["ok"], f"{family_name}: operation {position} was accepted but must be refused by both libraries", f"{json.dumps(operation)[:600]} -> {outcome}")
  return {"operations": comparison["total"], "both_accepted": comparison["both_accepted"], "both_refused": comparison["both_refused"]}


def check_1_the_arithmetic_and_the_conventions_are_the_same_in_both_languages(material: Material, evidence: Dict[str, Any]) -> None:
  random_source = random.Random(RANDOM_SEED + 1)
  families = {
    "hash_uses": build_the_hash_operations(random_source),
    "epoch_and_line_point": build_the_epoch_and_line_point_operations(random_source),
    "tripwire_and_book_identity": build_the_tripwire_operations(random_source),
    "limit_and_place_types": build_the_type_check_operations()}
  results: Dict[str, Any] = {}
  for family_name, (operations, expectations) in families.items():
    results[family_name] = run_one_family_in_both_libraries_and_compare_with_the_hand_written_expectations(family_name, operations, expectations)
    require_that(results[family_name]["both_accepted"] > 0 and results[family_name]["both_refused"] > 0,
                 f"{family_name}: the family exercised only one kind of outcome (no accepted or no refused case)", str(results[family_name]))
  total = sum(result["operations"] for result in results.values())
  require_that(total >= 1500, f"fewer operations than the gate promises: {total}")
  evidence["check_1"] = {"families": results, "total_operations": total}
  print(f"      {total} operations in {len(results)} families: equal in both libraries and equal to the values worked out by hand: {json.dumps({name: [r['both_accepted'], r['both_refused']] for name, r in results.items()})} [accepted, refused]")


# ======================================================================================================================================================================
# 2. the seen-ticket registry

class HandWrittenModelOfTheSeenTicketRegistry:
  """The rules of the registry, written out here from the contract (not taken from either library): the first use of a ticket in an epoch is recorded; the same point again gives
  nothing new; the same x with another y is inconsistent; another x on the line of the ticket recovers a1 = (y1 - y2) / (x1 - x2) and k = y1 - a1 * x1, accepted only when
  H(rate_ticket, a1) is the ticket; another x that is not on that line is inconsistent."""

  def __init__(self) -> None:
    self.first_use_by_epoch_and_ticket: Dict[Tuple[int, int], Tuple[int, int]] = {}
    self.recovered_keys_in_the_order_of_recovery: List[Tuple[int, int]] = []

  def record(self, epoch: int, ticket: int, line_point: int, line_value: int) -> Tuple[str, Optional[int]]:
    if (epoch, ticket) not in self.first_use_by_epoch_and_ticket:
      self.first_use_by_epoch_and_ticket[(epoch, ticket)] = (line_point, line_value)
      return OUTCOME_FIRST_USE_OF_THIS_TICKET_WAS_RECORDED, None
    first_point, first_value = self.first_use_by_epoch_and_ticket[(epoch, ticket)]
    if first_point == line_point:
      return (OUTCOME_IDENTICAL_REPEAT_OF_AN_EARLIER_USE_GIVES_NO_SECOND_POINT if first_value == line_value else OUTCOME_SAME_LINE_POINT_WITH_ANOTHER_LINE_VALUE_IS_INCONSISTENT), None
    slope = ((first_value - line_value) * pow(first_point - line_point, -1, PRIME)) % PRIME
    if the_hash_with_a_label(LABEL_FOR_RATE_TICKET, slope) != ticket:
      return OUTCOME_SAME_LINE_POINT_WITH_ANOTHER_LINE_VALUE_IS_INCONSISTENT, None
    key = (first_value - slope * first_point) % PRIME
    if (epoch, key) not in self.recovered_keys_in_the_order_of_recovery:
      self.recovered_keys_in_the_order_of_recovery.append((epoch, key))
    return OUTCOME_SECOND_POINT_OF_ONE_TICKET_RECOVERED_THE_AGENT_KEY, key

  def import_the_records_of_another_registry(self, exported_records: Dict[str, Any]) -> List[Tuple[int, int]]:
    keys_before = list(self.recovered_keys_in_the_order_of_recovery)
    for record in exported_records["seen_tickets"]:
      self.record(int(record["epoch"], 16), int(record["ticket"], 16), int(record["line_point"], 16), int(record["line_value"], 16))
    for record in exported_records["recovered_agent_keys"]:
      pair = (int(record["epoch"], 16), int(record["agent_key"], 16))
      if pair not in self.recovered_keys_in_the_order_of_recovery:
        self.recovered_keys_in_the_order_of_recovery.append(pair)
    return [pair for pair in self.recovered_keys_in_the_order_of_recovery if pair not in keys_before]

  def seen_tickets_as_exported(self) -> List[Dict[str, str]]:
    return [{"epoch": encode_field_element_as_wire_text(epoch), "ticket": encode_field_element_as_wire_text(ticket), "line_point": encode_field_element_as_wire_text(point),
             "line_value": encode_field_element_as_wire_text(value)} for (epoch, ticket), (point, value) in self.first_use_by_epoch_and_ticket.items()]

  def keys_as_a_set_of_wire_text_pairs(self) -> set:
    return {(encode_field_element_as_wire_text(epoch), encode_field_element_as_wire_text(key)) for epoch, key in self.recovered_keys_in_the_order_of_recovery}


class TicketOfThePool(NamedTuple):
  epoch: int
  key: int
  slope: int
  ticket: int


def make_a_pool_of_tickets(random_source: random.Random) -> List[TicketOfThePool]:
  """Five tickets of three agents in two epochs (two tickets of one agent share its key, so that one key is recovered through two different tickets)."""
  epochs = [random_source.randrange(1, PRIME) for _ in range(2)]
  keys = [random_source.randrange(1, PRIME) for _ in range(3)]
  members = [(epochs[0], keys[0], 0), (epochs[0], keys[0], 1), (epochs[0], keys[1], 0), (epochs[1], keys[2], 0), (epochs[1], keys[2], 1)]
  pool = []
  for epoch, key, place in members:
    slope = the_hash_with_a_label(LABEL_FOR_RATE_SLOPE, key, place)
    pool.append(TicketOfThePool(epoch, key, slope, the_hash_with_a_label(LABEL_FOR_RATE_TICKET, slope)))
  return pool


def build_one_sequence_of_uses(random_source: random.Random, pool: List[TicketOfThePool]) -> List[List[str]]:
  points_by_ticket_index: Dict[int, List[Tuple[int, int]]] = {}
  uses: List[List[str]] = []
  for _ in range(random_source.randrange(6, 15)):
    ticket_index = random_source.randrange(len(pool))
    member = pool[ticket_index]
    points_on_the_line = points_by_ticket_index.setdefault(ticket_index, [])
    mode = random_source.choice(("on_the_line", "on_the_line", "on_the_line", "repeat", "same_x_other_y", "off_the_line"))
    if mode == "repeat" and points_on_the_line:
      line_point, line_value = random_source.choice(points_on_the_line)
    elif mode == "same_x_other_y" and points_on_the_line:
      line_point, line_value = random_source.choice(points_on_the_line)
      line_value = (line_value + 1) % PRIME
    elif mode == "off_the_line":
      line_point, line_value = random_source.randrange(1, PRIME), random_source.randrange(0, PRIME)
    else:
      line_point = random_source.randrange(1, PRIME)
      line_value = (member.key + member.slope * line_point) % PRIME
      points_on_the_line.append((line_point, line_value))
    uses.append([str(member.epoch), str(member.ticket), str(line_point), str(line_value)])
  return uses


def what_the_hand_written_model_says_about_a_sequence(uses: List[List[str]], records_to_import: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
  model = HandWrittenModelOfTheSeenTicketRegistry()
  outcomes = []
  for epoch_text, ticket_text, point_text, value_text in uses:
    outcome_name, key = model.record(int(epoch_text), int(ticket_text), int(point_text), int(value_text))
    outcomes.append([outcome_name, None if key is None else str(key)])
  epochs = sorted({int(use[0]) for use in uses})
  result: Dict[str, Any] = {
    "outcomes": outcomes,
    "recovered_keys_by_epoch": {str(epoch): [str(key) for key_epoch, key in model.recovered_keys_in_the_order_of_recovery if key_epoch == epoch] for epoch in epochs},
    "number_of_tickets_remembered": len(model.first_use_by_epoch_and_ticket),
    "seen_tickets_exported": model.seen_tickets_as_exported(), "keys_exported": model.keys_as_a_set_of_wire_text_pairs()}
  if records_to_import is not None:
    newly_recovered = model.import_the_records_of_another_registry(records_to_import)
    result["newly_recovered_keys_by_the_import"] = [[str(epoch), str(key)] for epoch, key in newly_recovered]
    result["seen_tickets_exported_after_the_import"] = model.seen_tickets_as_exported()
    result["keys_exported_after_the_import"] = model.keys_as_a_set_of_wire_text_pairs()
  return result


def require_that_a_library_result_equals_the_model(description: str, library_value: Dict[str, Any], model_result: Dict[str, Any]) -> None:
  for member_name in ("outcomes", "recovered_keys_by_epoch", "number_of_tickets_remembered"):
    require_that(library_value[member_name] == model_result[member_name], f"{description}: {member_name} differ from the hand-written model", f"{library_value[member_name]!r} vs {model_result[member_name]!r}")
  exported = library_value["exported_records"]
  require_that(exported["seen_tickets"] == model_result["seen_tickets_exported"], f"{description}: the exported seen tickets differ from the model's")
  require_that({(record["epoch"], record["agent_key"]) for record in exported["recovered_agent_keys"]} == model_result["keys_exported"], f"{description}: the exported keys differ from the model's")
  if "newly_recovered_keys_by_the_import" in model_result:
    # as a set: the ORDER in which a registry reports several new keys of different epochs is its own (both libraries group them by epoch, and the comparison of the two libraries is strict)
    require_that(sorted(library_value["newly_recovered_keys_by_the_import"]) == sorted(model_result["newly_recovered_keys_by_the_import"]),
                 f"{description}: the keys that the import reported as new differ from the model's", f"{library_value['newly_recovered_keys_by_the_import']!r} vs {model_result['newly_recovered_keys_by_the_import']!r}")
    exported_after = library_value["exported_records_after_the_import"]
    require_that(exported_after["seen_tickets"] == model_result["seen_tickets_exported_after_the_import"], f"{description}: the seen tickets after the import differ from the model's")
    require_that({(record["epoch"], record["agent_key"]) for record in exported_after["recovered_agent_keys"]} == model_result["keys_exported_after_the_import"],
                 f"{description}: the keys after the import differ from the model's")


MALFORMED_IMPORTS_WRITTEN_BY_HAND = {
  "not an object": [],
  "an extra member": {"seen_tickets": [], "recovered_agent_keys": [], "extra": []},
  "a missing member": {"seen_tickets": []},
  "a record that lacks a member": {"seen_tickets": [{"epoch": "0x" + "00" * 32, "ticket": "0x" + "00" * 32, "line_point": "0x" + "00" * 32}], "recovered_agent_keys": []},
  "a value that is not wire text": {"seen_tickets": [{"epoch": 5, "ticket": "0x" + "00" * 32, "line_point": "0x" + "00" * 32, "line_value": "0x" + "00" * 32}], "recovered_agent_keys": []},
  "a value that is not canonical": {"seen_tickets": [], "recovered_agent_keys": [{"epoch": "0x" + "ff" * 32, "agent_key": "0x" + "00" * 32}]},
  "a good record followed by a bad one": {"seen_tickets": [{"epoch": "0x" + "00" * 31 + "01", "ticket": "0x" + "00" * 31 + "02", "line_point": "0x" + "00" * 31 + "03", "line_value": "0x" + "00" * 31 + "04"},
                                                           {"epoch": "nonsense", "ticket": "0x" + "00" * 32, "line_point": "0x" + "00" * 32, "line_value": "0x" + "00" * 32}],
                                          "recovered_agent_keys": []}}


def check_2_the_seen_ticket_registry_decides_the_same_in_both_languages(material: Material, evidence: Dict[str, Any]) -> None:
  random_source = random.Random(RANDOM_SEED + 2)
  pool = make_a_pool_of_tickets(random_source)
  standalone_sequences = [build_one_sequence_of_uses(random_source, pool) for _ in range(150)]
  donor_sequences = [build_one_sequence_of_uses(random_source, pool) for _ in range(40)]
  # (a) 190 sequences: both libraries, byte-identical results, equal to the model
  operations = [{"op": "registry_sequence", "uses": uses} for uses in standalone_sequences + donor_sequences]
  python_outcomes = parity.run_batch_on_the_python_library(THE_BATCH_COMMAND, {"operations": operations})
  javascript_outcomes = parity.run_batch_on_the_javascript_library(THE_BATCH_COMMAND, {"operations": operations})
  comparison = parity.compare_outcome_lists(python_outcomes, javascript_outcomes)
  require_that(comparison["disagreement_count"] == 0 and comparison["both_refused"] == 0, "the registries of the two libraries disagree", json.dumps(comparison["first_disagreements"])[:2500])
  names_seen: Dict[str, int] = {}
  sequences_that_recovered_a_key = 0
  for position, (uses, outcome) in enumerate(zip(standalone_sequences + donor_sequences, python_outcomes)):
    require_that_a_library_result_equals_the_model(f"sequence {position}", outcome["value"], what_the_hand_written_model_says_about_a_sequence(uses))
    for name, key in outcome["value"]["outcomes"]:
      names_seen[name] = names_seen.get(name, 0) + 1
    if any(key is not None for _name, key in outcome["value"]["outcomes"]):
      sequences_that_recovered_a_key += 1
  for outcome_name in (OUTCOME_FIRST_USE_OF_THIS_TICKET_WAS_RECORDED, OUTCOME_IDENTICAL_REPEAT_OF_AN_EARLIER_USE_GIVES_NO_SECOND_POINT,
                       OUTCOME_SAME_LINE_POINT_WITH_ANOTHER_LINE_VALUE_IS_INCONSISTENT, OUTCOME_SECOND_POINT_OF_ONE_TICKET_RECOVERED_THE_AGENT_KEY):
    require_that(names_seen.get(outcome_name, 0) >= 20, f"the random sequences produced fewer than 20 cases of {outcome_name}", str(names_seen))
  require_that(sequences_that_recovered_a_key >= 60, "fewer than 60 sequences recovered a key", str(sequences_that_recovered_a_key))
  # (b) 40 sequences that import the export of ANOTHER sequence that the OTHER language made
  importing_sequences = [build_one_sequence_of_uses(random_source, pool) for _ in range(40)]
  donor_python_outcomes = python_outcomes[len(standalone_sequences):]
  donor_javascript_outcomes = javascript_outcomes[len(standalone_sequences):]
  python_operations = [{"op": "registry_sequence", "uses": uses, "import_after_the_uses": donor["value"]["exported_records"]} for uses, donor in zip(importing_sequences, donor_javascript_outcomes)]
  javascript_operations = [{"op": "registry_sequence", "uses": uses, "import_after_the_uses": donor["value"]["exported_records"]} for uses, donor in zip(importing_sequences, donor_python_outcomes)]
  python_import_outcomes = parity.run_batch_on_the_python_library(THE_BATCH_COMMAND, {"operations": python_operations})          # imports what the JAVASCRIPT registries exported
  javascript_import_outcomes = parity.run_batch_on_the_javascript_library(THE_BATCH_COMMAND, {"operations": javascript_operations})  # imports what the PYTHON registries exported
  import_comparison = parity.compare_outcome_lists(python_import_outcomes, javascript_import_outcomes)
  require_that(import_comparison["disagreement_count"] == 0 and import_comparison["both_refused"] == 0, "importing the other language's export gave different results",
               json.dumps(import_comparison["first_disagreements"])[:2500])
  imports_that_found_a_new_key = 0
  for position, (uses, outcome) in enumerate(zip(importing_sequences, python_import_outcomes)):
    require_that_a_library_result_equals_the_model(f"importing sequence {position}", outcome["value"],
                                                  what_the_hand_written_model_says_about_a_sequence(uses, donor_python_outcomes[position]["value"]["exported_records"]))
    if outcome["value"]["newly_recovered_keys_by_the_import"]:
      imports_that_found_a_new_key += 1
  require_that(imports_that_found_a_new_key >= 10, "fewer than 10 imports recovered a key that the importing registry did not have", str(imports_that_found_a_new_key))
  # (c) malformed imports are refused by both (the whole import is checked before anything changes)
  malformed_operations = [{"op": "registry_sequence", "uses": [], "import_after_the_uses": value} for value in MALFORMED_IMPORTS_WRITTEN_BY_HAND.values()]
  python_malformed = parity.run_batch_on_the_python_library(THE_BATCH_COMMAND, {"operations": malformed_operations})
  javascript_malformed = parity.run_batch_on_the_javascript_library(THE_BATCH_COMMAND, {"operations": malformed_operations})
  for kind, python_outcome, javascript_outcome in zip(MALFORMED_IMPORTS_WRITTEN_BY_HAND, python_malformed, javascript_malformed):
    require_that(not python_outcome["ok"] and not javascript_outcome["ok"], f"a malformed import ({kind}) was accepted by one of the libraries", f"{python_outcome} / {javascript_outcome}")
  evidence["check_2"] = {"sequences_compared_with_the_model": len(operations), "outcome_counts": names_seen, "sequences_that_recovered_a_key": sequences_that_recovered_a_key,
                         "sequences_that_imported_the_export_of_the_other_language": len(importing_sequences), "imports_that_found_a_new_key": imports_that_found_a_new_key,
                         "malformed_imports_refused_by_both": list(MALFORMED_IMPORTS_WRITTEN_BY_HAND)}
  print(f"      {len(operations)} sequences: equal results, byte-identical exports and equal to the hand-written model; outcomes seen {json.dumps(names_seen)}; "
        f"{len(importing_sequences)} imports of the other language's export ({imports_that_found_a_new_key} found a new key); {len(MALFORMED_IMPORTS_WRITTEN_BY_HAND)} kinds of malformed import refused by both")


# ======================================================================================================================================================================
# 3. each language accepts the other's presentations and recovers the key from them

def check_3_each_language_accepts_the_others_presentations_and_recovers_the_key_from_them(material: Material, evidence: Dict[str, Any]) -> None:
  world = material.world
  agent_index = 0
  agent = world.agents[agent_index]
  epoch_field_element = material.epoch.epoch_field_element
  agent_key = the_hash_with_a_label(LABEL_FOR_RATE_KEY, agent.secret_scalar, epoch_field_element)
  agent_key_wire_text = encode_field_element_as_wire_text(agent_key)
  requests_and_challenges = {name: (f"GET /{name}", helpers.make_fresh_challenge_wire_text()) for name in ("python_place_0", "python_place_1", "javascript_place_0", "javascript_place_1")}
  # the agent in Python (one book), and the same agent in JavaScript (a book of its own: as if it had lost the first one)
  python_book = SpeedLimitTicketBookHeldInProcessMemory()
  python_place_0 = material.python_creates(agent_index, *requests_and_challenges["python_place_0"], python_book)
  python_place_1 = material.python_creates(agent_index, *requests_and_challenges["python_place_1"], python_book)
  javascript_outcomes = material.javascript_runs([
    helpers.make_a_javascript_create_step(world, agent, "javascript_place_0", "javascript_book", *requests_and_challenges["javascript_place_0"]),
    helpers.make_a_javascript_create_step(world, agent, "javascript_place_1", "javascript_book", *requests_and_challenges["javascript_place_1"])])
  require_that(all(outcome["ok"] for outcome in javascript_outcomes), "the JavaScript agent could not make its presentations", str(javascript_outcomes))
  javascript_place_0, javascript_place_1 = javascript_outcomes[0]["presentation"], javascript_outcomes[1]["presentation"]
  presentations = {"python_place_0": python_place_0, "python_place_1": python_place_1, "javascript_place_0": javascript_place_0, "javascript_place_1": javascript_place_1}
  # the same agent has the same ticket numbers in both languages, and each presentation carries the ticket and the line value that this gate works out by hand
  for name, presentation in presentations.items():
    place = 0 if name.endswith("place_0") else 1
    request_text, challenge = requests_and_challenges[name]
    line_point = the_line_point_that_this_gate_works_out(decode_challenge_from_wire_text(challenge), request_text)
    _key, _slope, ticket, line_value = the_key_slope_ticket_and_line_value_that_this_gate_works_out(agent.secret_scalar, epoch_field_element, place, line_point)
    require_that(presentation["ticket"] == encode_field_element_as_wire_text(ticket), f"{name}: the ticket is not the one worked out by hand for place {place}")
    require_that(presentation["line_value"] == encode_field_element_as_wire_text(line_value), f"{name}: the line value is not the one worked out by hand")
  require_that(python_place_0["ticket"] == javascript_place_0["ticket"] and python_place_1["ticket"] == javascript_place_1["ticket"] and python_place_0["ticket"] != python_place_1["ticket"],
               "the two languages do not give one agent the same ticket numbers")
  material.presentations_that_a_later_check_reuses.update({"presentations": presentations, "requests_and_challenges": requests_and_challenges})
  # the Python server: the JavaScript presentation of place 0 first, then the Python one (the second point), then place 1 (banned); its records are exported
  python_one = PythonServer()
  first = material.python_judges(python_one, javascript_place_0, *requests_and_challenges["javascript_place_0"])
  second = material.python_judges(python_one, python_place_0, *requests_and_challenges["python_place_0"])
  third = material.python_judges(python_one, javascript_place_1, *requests_and_challenges["javascript_place_1"])
  require_that(first.is_valid, "the Python server refused the JavaScript presentation of place 0", str(first))
  require_that((not second.is_valid) and second.reason_for_rejection == "speed_limit_ticket_already_used" and second.agent_key_recovered_by_this_presentation == agent_key_wire_text,
               "the Python server did not recover the agent's key from the Python presentation after the JavaScript one", str(second))
  require_that((not third.is_valid) and third.reason_for_rejection == "speed_limit_agent_banned_for_this_period", "the Python server did not refuse the JavaScript presentation of place 1 as banned", str(third))
  records_of_the_python_server = json.loads(json.dumps(python_one.seen.export_every_record_for_comparison_with_another_registry()))
  # the JavaScript servers: the same, the other way round; then a second JavaScript server imports the records of the PYTHON server
  javascript_steps = [
    helpers.make_a_javascript_verify_step(world, "python_place_0_at_javascript_one", "javascript_one", python_place_0, *requests_and_challenges["python_place_0"]),
    helpers.make_a_javascript_verify_step(world, "javascript_place_0_at_javascript_one", "javascript_one", javascript_place_0, *requests_and_challenges["javascript_place_0"]),
    helpers.make_a_javascript_verify_step(world, "python_place_1_at_javascript_one", "javascript_one", python_place_1, *requests_and_challenges["python_place_1"]),
    {"name": "export_of_javascript_one", "action": "export_registry", "server": "javascript_one"},
    {"name": "keys_of_javascript_one", "action": "list_recovered_keys", "server": "javascript_one", "epoch": material.epoch_wire_text},
    {"name": "import_into_javascript_two", "action": "import_registry", "server": "javascript_two", "records": records_of_the_python_server},
    helpers.make_a_javascript_verify_step(world, "javascript_place_1_at_javascript_two", "javascript_two", javascript_place_1, *requests_and_challenges["javascript_place_1"]),
    helpers.make_a_javascript_verify_step(world, "python_place_1_at_javascript_two", "javascript_two", python_place_1, *requests_and_challenges["python_place_1"])]
  outcomes = material.javascript_runs(javascript_steps)
  by_name = {outcome["name"]: outcome for outcome in outcomes}
  require_that(all(outcome["ok"] for outcome in outcomes), "a JavaScript step failed", str([outcome for outcome in outcomes if not outcome["ok"]]))
  require_that(by_name["python_place_0_at_javascript_one"]["result"]["is_valid"], "the JavaScript server refused the Python presentation of place 0", str(by_name["python_place_0_at_javascript_one"]))
  result = by_name["javascript_place_0_at_javascript_one"]["result"]
  require_that((not result["is_valid"]) and result["reason_for_rejection"] == "speed_limit_ticket_already_used" and result["agent_key_recovered_by_this_presentation"] == agent_key_wire_text,
               "the JavaScript server did not recover the agent's key from the JavaScript presentation after the Python one", str(result))
  result = by_name["python_place_1_at_javascript_one"]["result"]
  require_that((not result["is_valid"]) and result["reason_for_rejection"] == "speed_limit_agent_banned_for_this_period", "the JavaScript server did not refuse the Python presentation of place 1 as banned", str(result))
  require_that(by_name["keys_of_javascript_one"]["agent_keys"] == [agent_key_wire_text], "the JavaScript server does not hold the recovered key exactly once", str(by_name["keys_of_javascript_one"]))
  require_that(by_name["import_into_javascript_two"]["newly_recovered_keys"] == [{"epoch": material.epoch_wire_text, "agent_key": agent_key_wire_text}],
               "importing the Python server's records did not give the JavaScript server the key", str(by_name["import_into_javascript_two"]))
  for name in ("javascript_place_1_at_javascript_two", "python_place_1_at_javascript_two"):
    result = by_name[name]["result"]
    require_that((not result["is_valid"]) and result["reason_for_rejection"] == "speed_limit_agent_banned_for_this_period", f"{name}: the JavaScript server that imported the Python server's records did not refuse as banned", str(result))
  # the Python server that imports the records of the JAVASCRIPT server
  python_two = PythonServer()
  newly_recovered = python_two.seen.import_the_records_of_another_registry_and_return_the_newly_recovered_keys(by_name["export_of_javascript_one"]["records"])
  require_that(newly_recovered == [(epoch_field_element, agent_key)], "importing the JavaScript server's records did not give the Python server the key", str(newly_recovered))
  for name in ("python_place_1", "javascript_place_1"):
    result = material.python_judges(python_two, presentations[name], *requests_and_challenges[name])
    require_that((not result.is_valid) and result.reason_for_rejection == "speed_limit_agent_banned_for_this_period", f"{name}: the Python server that imported the JavaScript server's records did not refuse as banned", str(result))
  evidence["check_3"] = {"ticket_of_place_0": python_place_0["ticket"], "ticket_of_place_1": python_place_1["ticket"], "recovered_key_wire_text": agent_key_wire_text,
                         "python_server_refused_with_the_key": True, "javascript_server_refused_with_the_key": True, "imports_in_both_directions": True}
  print("      the same agent has the same two ticket numbers in both languages; the Python server accepted the JavaScript presentation of place 0 and refused the Python one with the key, and the JavaScript server did the reverse")
  print("      a Python server told the records of a JavaScript server (and a JavaScript server told the records of a Python server) refused both languages' presentations of place 1 as banned")


# ======================================================================================================================================================================
# 4. the JavaScript ticket book

def check_4_the_javascript_ticket_book_keeps_the_rules_of_rc_25(material: Material, evidence: Dict[str, Any]) -> None:
  world = material.world
  agent_index = 3
  agent = world.agents[agent_index]
  epoch_field_element = material.epoch.epoch_field_element
  book_identity_wire_text = encode_field_element_as_wire_text(tripwire.compute_the_book_identity_of_an_agent_for_one_epoch(agent.secret_scalar, epoch_field_element))
  asked = {name: (f"GET /book/{name}", helpers.make_fresh_challenge_wire_text()) for name in ("one", "two", "three", "four")}
  other_request_for_the_first_challenge = ("GET /book/another-request", asked["one"][1])

  def create(step_name: str, book_name: str, request_and_challenge: Tuple[str, str], **options) -> Dict[str, Any]:
    return helpers.make_a_javascript_create_step(world, agent, step_name, book_name, *request_and_challenge, **options)

  no_book_step = create("no_book", "book_of_nobody", asked["one"])
  no_book_step["options"]["ticket_book_is_none_for_the_test"] = True
  steps = [
    create("place_0_with_a_spy", "book", asked["one"], engine_for_the_test="spy_on_the_reservation_then_prove_for_real"),
    create("a_crash_while_proving", "book", asked["two"], engine_for_the_test="crashes_before_proving"),
    {"name": "count_after_the_crash", "action": "count_reserved_places", "book": "book", "book_identity": book_identity_wire_text},
    create("the_attempt_after_the_crash", "book", asked["three"]),
    create("the_book_is_used_up", "book", asked["four"]),
    {"name": "count_when_the_book_is_used_up", "action": "count_reserved_places", "book": "book", "book_identity": book_identity_wire_text},
    create("an_exact_repeat_of_place_0", "book", asked["one"], ticket_place_of_an_earlier_attempt_to_repeat_exactly=0),
    create("a_retry_of_the_crashed_attempt", "book", asked["two"], ticket_place_of_an_earlier_attempt_to_repeat_exactly=1),
    create("a_repeat_for_another_request", "book", other_request_for_the_first_challenge, ticket_place_of_an_earlier_attempt_to_repeat_exactly=0),
    create("a_repeat_outside_the_book", "book", asked["one"], ticket_place_of_an_earlier_attempt_to_repeat_exactly=7),
    create("a_repeat_of_a_place_never_reserved", "an_empty_book", asked["one"], ticket_place_of_an_earlier_attempt_to_repeat_exactly=1),
    no_book_step]
  outcomes = material.javascript_runs(steps)
  by_name = {outcome["name"]: outcome for outcome in outcomes}

  def expected_for(place: int, name: str) -> Tuple[str, str]:
    request_text, challenge = asked[name]
    line_point = the_line_point_that_this_gate_works_out(decode_challenge_from_wire_text(challenge), request_text)
    _key, _slope, ticket, line_value = the_key_slope_ticket_and_line_value_that_this_gate_works_out(agent.secret_scalar, epoch_field_element, place, line_point)
    return encode_field_element_as_wire_text(ticket), encode_field_element_as_wire_text(line_value)

  first = by_name["place_0_with_a_spy"]
  require_that(first["ok"], "the first JavaScript presentation was refused", str(first))
  require_that(first["observations"] == {"number_of_places_reserved_when_proving_began": 1, "ticket_place_in_the_circuit_input": 0},
               "the place was not reserved before proving began, or the circuit got another place", str(first["observations"]))
  require_that((first["presentation"]["ticket"], first["presentation"]["line_value"]) == expected_for(0, "one"), "the first presentation is not place 0 as worked out by hand")
  require_that((not by_name["a_crash_while_proving"]["ok"]) and "crashed" in by_name["a_crash_while_proving"]["message"], "the crash while proving did not surface", str(by_name["a_crash_while_proving"]))
  require_that(by_name["count_after_the_crash"]["number_of_places_reserved"] == 2, "a crash while proving did not leave the place burned", str(by_name["count_after_the_crash"]))
  after_the_crash = by_name["the_attempt_after_the_crash"]
  require_that(after_the_crash["ok"] and (after_the_crash["presentation"]["ticket"], after_the_crash["presentation"]["line_value"]) == expected_for(2, "three"),
               "the attempt after the crash did not take place 2", str(after_the_crash)[:600])
  used_up = by_name["the_book_is_used_up"]
  require_that((not used_up["ok"]) and used_up["reason_code"] == "ticket_book_used_up", "a used-up book did not refuse with ticket_book_used_up", str(used_up))
  require_that(by_name["count_when_the_book_is_used_up"]["number_of_places_reserved"] == 3, "a refused attempt reserved a place", str(by_name["count_when_the_book_is_used_up"]))
  repeat = by_name["an_exact_repeat_of_place_0"]
  require_that(repeat["ok"] and (repeat["presentation"]["ticket"], repeat["presentation"]["line_value"]) == expected_for(0, "one"),
               "an exact repeat of place 0 did not give the same ticket and the same line value", str(repeat)[:600])
  retry = by_name["a_retry_of_the_crashed_attempt"]
  require_that(retry["ok"] and (retry["presentation"]["ticket"], retry["presentation"]["line_value"]) == expected_for(1, "two"), "the retry of the crashed attempt did not use place 1", str(retry)[:600])
  for step_name, reason in (("a_repeat_for_another_request", "ticket_place_belongs_to_another_request"), ("a_repeat_outside_the_book", "ticket_place_outside_the_book"),
                            ("a_repeat_of_a_place_never_reserved", "ticket_place_was_never_reserved")):
    require_that((not by_name[step_name]["ok"]) and by_name[step_name]["reason_code"] == reason, f"{step_name}: not refused with {reason}", str(by_name[step_name]))
  require_that((not by_name["no_book"]["ok"]) and by_name["no_book"]["error_name"] == "TypeError", "creating with no book was not a TypeError", str(by_name["no_book"]))
  # the presentations are accepted by the Python verifier (each at a fresh server), and by JavaScript servers
  made_in_javascript = {"place_0": (first["presentation"], asked["one"]), "place_2": (after_the_crash["presentation"], asked["three"]),
                        "place_1": (retry["presentation"], asked["two"]), "place_0_again": (repeat["presentation"], asked["one"])}
  for name, (presentation, (request_text, challenge)) in made_in_javascript.items():
    result = material.python_judges(PythonServer(), presentation, request_text, challenge)
    require_that(result.is_valid, f"the Python verifier refused the JavaScript presentation {name}", str(result))
  second_run = material.javascript_runs([
    helpers.make_a_javascript_verify_step(world, "place_0_at_a", "server_a", made_in_javascript["place_0"][0], *made_in_javascript["place_0"][1]),
    helpers.make_a_javascript_verify_step(world, "place_2_at_a", "server_a", made_in_javascript["place_2"][0], *made_in_javascript["place_2"][1]),
    helpers.make_a_javascript_verify_step(world, "place_1_at_a", "server_a", made_in_javascript["place_1"][0], *made_in_javascript["place_1"][1]),
    {"name": "export_of_a", "action": "export_registry", "server": "server_a"}])
  require_that(all(outcome["ok"] and outcome.get("result", {"is_valid": True})["is_valid"] for outcome in second_run), "a JavaScript server refused a JavaScript presentation of a different place", str(second_run)[:900])
  records_of_a = second_run[3]["records"]
  # the identical repeat of place 0 gives no second point at a server that was told about the first use (a JavaScript server and a Python server)
  third_run = material.javascript_runs([
    {"name": "import_into_b", "action": "import_registry", "server": "server_b", "records": records_of_a},
    helpers.make_a_javascript_verify_step(world, "the_repeat_at_b", "server_b", made_in_javascript["place_0_again"][0], *made_in_javascript["place_0_again"][1]),
    {"name": "keys_of_b", "action": "list_recovered_keys", "server": "server_b", "epoch": material.epoch_wire_text}])
  repeat_at_b = third_run[1]["result"]
  require_that((not repeat_at_b["is_valid"]) and repeat_at_b["reason_for_rejection"] == "speed_limit_ticket_already_used" and repeat_at_b["agent_key_recovered_by_this_presentation"] is None,
               "the identical repeat was not refused as already used without a key at the JavaScript server", str(repeat_at_b))
  require_that(third_run[0]["newly_recovered_keys"] == [] and third_run[2]["agent_keys"] == [], "an identical repeat produced a key", str(third_run))
  python_told = PythonServer()
  require_that(python_told.seen.import_the_records_of_another_registry_and_return_the_newly_recovered_keys(records_of_a) == [], "the records of server a held a key")
  repeat_at_python = material.python_judges(python_told, made_in_javascript["place_0_again"][0], *made_in_javascript["place_0_again"][1])
  require_that((not repeat_at_python.is_valid) and repeat_at_python.reason_for_rejection == "speed_limit_ticket_already_used" and repeat_at_python.agent_key_recovered_by_this_presentation is None,
               "the identical repeat was not refused as already used without a key at the Python server", str(repeat_at_python))
  evidence["check_4"] = {"observations_of_the_first_presentation": first["observations"], "places_reserved_after_the_crash": 2, "places_reserved_when_used_up": 3,
                         "refusals": {"used_up": "ticket_book_used_up", "another_request": "ticket_place_belongs_to_another_request", "outside": "ticket_place_outside_the_book",
                                      "never_reserved": "ticket_place_was_never_reserved", "no_book": "TypeError"}}
  print("      the place is reserved before proving; a crash burns it; the next attempt takes the next place; a used-up book refuses without reserving; an exact repeat gives the same ticket and y")
  print("      a repeat for another request, outside the book, never reserved, and no book at all are refused; the presentations are accepted by the Python verifier; an identical repeat gives no key in either language")


# ======================================================================================================================================================================
# 5. both verifiers refuse for the same first reason

def check_5_both_verifiers_refuse_for_the_same_first_reason(material: Material, evidence: Dict[str, Any]) -> None:
  world = material.world
  presentations = material.presentations_that_a_later_check_reuses["presentations"]
  requests_and_challenges = material.presentations_that_a_later_check_reuses["requests_and_challenges"]
  honest = presentations["python_place_0"]
  request_text, challenge = requests_and_challenges["python_place_0"]
  another_proof = presentations["javascript_place_0"]["proof"]
  another_challenge = helpers.make_fresh_challenge_wire_text()
  tampered_ticket = encode_field_element_as_wire_text((int(honest["ticket"], 16) + 1) % PRIME)
  tampered_line_value = encode_field_element_as_wire_text((int(honest["line_value"], 16) + 1) % PRIME)
  without_the_ticket = {name: value for name, value in honest.items() if name != "ticket"}
  # (name of the variation, the reason that this gate lists or None for acceptance, the changes)
  variations: List[Tuple[str, Optional[str], Dict[str, Any]]] = [
    ("the honest presentation", None, {}),
    ("the presentation is not an object", "presentation_not_an_object", {"presentation": []}),
    ("the presentation is a text", "presentation_not_an_object", {"presentation": "a text"}),
    ("the presentation names another recipe", "presentation_wrong_recipe", {"presentation": {**honest, "recipe": "r1-anonymous-list-membership"}}),
    ("a member is missing", "presentation_field_missing", {"presentation": without_the_ticket}),
    ("a member is not the wire text of a field element", "presentation_field_malformed", {"presentation": {**honest, "ticket": "0x12"}}),
    ("the period member is not text", "presentation_field_malformed", {"presentation": {**honest, "period": 5}}),
    ("an extra member", "presentation_field_malformed", {"presentation": {**honest, "extra": "member"}}),
    ("the origin of the service is not an origin", "relying_party_origin_invalid", {"relying_party_origin": "not an origin"}),
    ("the period text of the service has a bar", "speed_limit_period_invalid", {"period_text": "a|b"}),
    ("the request text of the service is not well-formed", "speed_limit_request_invalid", {"request_text": "\ud800"}),
    ("the challenge of the service is zero", "expected_challenge_invalid", {"expected_challenge": "0x" + "00" * 32}),
    ("the service is another origin", "scope_mismatch", {"relying_party_origin": "https://other.example"}),
    ("the service is in another period", "speed_limit_period_mismatch", {"period_text": "2026-12-16"}),
    ("the service issued another challenge", "challenge_mismatch", {"expected_challenge": another_challenge}),
    ("the service trusts no root", "root_not_trusted", {"trusted_roots_are_empty": True}),
    ("the root is older than the service accepts", "root_too_old", {"maximum_root_age_in_seconds": 10}),
    ("the list is smaller than the service accepts", "list_too_small", {"minimum_list_size": 100}),
    ("the service has another limit", "proof_invalid", {"ticket_limit_per_period": world.ticket_limit_per_period + 1}),
    ("the service asked another request", "proof_invalid", {"request_text": request_text + "?"}),
    ("the proof is the proof of another presentation", "proof_invalid", {"presentation": {**honest, "proof": another_proof}}),
    ("the ticket was changed", "proof_invalid", {"presentation": {**honest, "ticket": tampered_ticket}}),
    ("the line value was changed", "proof_invalid", {"presentation": {**honest, "line_value": tampered_line_value}}),
    ("the proof is not a proof", "proof_malformed", {"presentation": {**honest, "proof": "###"}}),
    ("the proof text is empty", "proof_malformed", {"presentation": {**honest, "proof": ""}}),
    ("the list root is not one the service trusts", "root_not_trusted", {"presentation": {**honest, "list_root": encode_field_element_as_wire_text(12345)}})]
  # Two things wrong at once: the reason that comes FIRST in spec/error_codes.json "verification_order" must be given, by both verifiers (a verifier that judges in another order
  # gives the same reasons for every single fault and is only seen here).
  variations += [
    ("a recipe that is not this one and a member that is missing", "presentation_wrong_recipe", {"presentation": {**without_the_ticket, "recipe": "r1-anonymous-list-membership"}}),
    ("a member that is missing and a member that is malformed", "presentation_field_missing", {"presentation": {**without_the_ticket, "line_value": "0x12"}}),
    ("the origin and the period text of the service are both invalid", "relying_party_origin_invalid", {"relying_party_origin": "not an origin", "period_text": "a|b"}),
    ("the period text and the request text of the service are both invalid", "speed_limit_period_invalid", {"period_text": "a|b", "request_text": "\ud800"}),
    ("the request text and the challenge of the service are both invalid", "speed_limit_request_invalid", {"request_text": "\ud800", "expected_challenge": "0x" + "00" * 32}),
    ("the challenge of the service is invalid and its origin is another one", "expected_challenge_invalid", {"expected_challenge": "0x" + "00" * 32, "relying_party_origin": "https://other.example"}),
    ("another origin and another period", "scope_mismatch", {"relying_party_origin": "https://other.example", "period_text": "2026-12-16"}),
    ("another period and another challenge", "speed_limit_period_mismatch", {"period_text": "2026-12-16", "expected_challenge": another_challenge}),
    ("another challenge and no trusted root", "challenge_mismatch", {"expected_challenge": another_challenge, "trusted_roots_are_empty": True}),
    ("no trusted root and a root that is too old", "root_not_trusted", {"trusted_roots_are_empty": True, "maximum_root_age_in_seconds": 10}),
    ("a root that is too old and a list that is too small", "root_too_old", {"maximum_root_age_in_seconds": 10, "minimum_list_size": 100}),
    ("a list that is too small and a proof that is not a proof", "list_too_small", {"minimum_list_size": 100, "presentation": {**honest, "proof": "###"}}),
    ("a proof that is not a proof and a ticket that was changed", "proof_malformed", {"presentation": {**honest, "proof": "###", "ticket": tampered_ticket}}),
    ("another limit and another request", "proof_invalid", {"ticket_limit_per_period": world.ticket_limit_per_period + 1, "request_text": request_text + "?"})]
  require_that(len(variations) == 40, "the list of variations is not the 40 that the header of this gate promises (26 with one fault, 14 with two)")

  def effective(changes: Dict[str, Any], name: str, default: Any) -> Any:
    return changes.get(name, default)

  python_reasons: List[Optional[str]] = []
  for name, _expected_reason, changes in variations:
    options: Dict[str, Any] = {}
    for option_name in ("relying_party_origin", "period_text", "ticket_limit_per_period", "minimum_list_size", "maximum_root_age_in_seconds"):
      if option_name in changes:
        options[option_name] = changes[option_name]
    if changes.get("trusted_roots_are_empty"):
      options["trusted_signed_list_roots"] = []
    result = material.python_judges(PythonServer(), effective(changes, "presentation", honest), effective(changes, "request_text", request_text), effective(changes, "expected_challenge", challenge), **options)
    python_reasons.append(result.reason_for_rejection)
    require_that(result.is_valid == (result.reason_for_rejection is None), f"{name}: is_valid and the reason disagree in Python", str(result))
  javascript_steps = []
  for index, (name, _expected_reason, changes) in enumerate(variations):
    step = helpers.make_a_javascript_verify_step(
      world, name, f"fresh_server_{index}", effective(changes, "presentation", honest), effective(changes, "request_text", request_text), effective(changes, "expected_challenge", challenge),
      relying_party_origin=changes.get("relying_party_origin"), period_text=changes.get("period_text"), ticket_limit_per_period=changes.get("ticket_limit_per_period"))
    if "minimum_list_size" in changes:
      step["options"]["minimum_list_size"] = changes["minimum_list_size"]
    if "maximum_root_age_in_seconds" in changes:
      step["options"]["maximum_root_age_in_seconds"] = changes["maximum_root_age_in_seconds"]
    if changes.get("trusted_roots_are_empty"):
      step["trusted_signed_list_root_records"] = []
    javascript_steps.append(step)
  javascript_outcomes = material.javascript_runs(javascript_steps)
  reasons_in_the_order_of_the_contract = {}
  for (name, expected_reason, _changes), python_reason, javascript_outcome in zip(variations, python_reasons, javascript_outcomes):
    require_that(javascript_outcome["ok"], f"{name}: the JavaScript verifier threw instead of refusing", str(javascript_outcome))
    javascript_reason = javascript_outcome["result"]["reason_for_rejection"]
    require_that(python_reason == expected_reason, f"{name}: the Python verifier's reason is not the one this gate lists", f"{python_reason!r} vs {expected_reason!r}")
    require_that(javascript_reason == expected_reason, f"{name}: the JavaScript verifier's reason is not the one this gate lists", f"{javascript_reason!r} vs {expected_reason!r}")
    require_that(javascript_outcome["result"]["is_valid"] == (expected_reason is None), f"{name}: the JavaScript is_valid disagrees with its reason", str(javascript_outcome["result"]))
    reasons_in_the_order_of_the_contract[name] = expected_reason
  evidence["check_5"] = {"variations_and_the_reasons_both_verifiers_gave": reasons_in_the_order_of_the_contract}
  print(f"      {len(variations)} variations of one presentation: both verifiers gave the listed reason for each ({len(set(reason for reason in reasons_in_the_order_of_the_contract.values() if reason))} different reasons) and both accepted the honest one")


# ======================================================================================================================================================================
# 6. the JavaScript registry under concurrent use

def check_6_the_javascript_registry_is_atomic_under_concurrent_use(material: Material, evidence: Dict[str, Any]) -> None:
  world = material.world
  agent_index = 5
  agent = world.agents[agent_index]
  agent_key_wire_text = encode_field_element_as_wire_text(the_hash_with_a_label(LABEL_FOR_RATE_KEY, agent.secret_scalar, material.epoch.epoch_field_element))
  asked = [(f"GET /race/{number}", helpers.make_fresh_challenge_wire_text()) for number in range(6)]
  creation_outcomes = material.javascript_runs([helpers.make_a_javascript_create_step(world, agent, f"place_0_of_book_{number}", f"book_{number}", *asked[number]) for number in range(6)])
  require_that(all(outcome["ok"] for outcome in creation_outcomes), "a JavaScript presentation for the race could not be made", str(creation_outcomes)[:600])
  presentations = [outcome["presentation"] for outcome in creation_outcomes]
  require_that(len({presentation["ticket"] for presentation in presentations}) == 1 and len({presentation["line_value"] for presentation in presentations}) == 6,
               "the six presentations are not six points of one ticket")
  cases_of_six = [{"name": f"presentation_{number}", "presentation": presentations[number], "options": helpers.make_the_verify_options_of_a_javascript_step(world, *asked[number])} for number in range(6)]
  cases_of_one = [{"name": f"same_presentation_{number}", "presentation": presentations[0], "options": helpers.make_the_verify_options_of_a_javascript_step(world, *asked[0])} for number in range(6)]
  outcomes = material.javascript_runs([
    {"name": "six_points_at_once", "action": "verify_all_at_once", "server": "race_server", "cases": cases_of_six},
    {"name": "keys_after_the_race", "action": "list_recovered_keys", "server": "race_server", "epoch": material.epoch_wire_text},
    {"name": "one_presentation_six_times", "action": "verify_all_at_once", "server": "replay_server", "cases": cases_of_one},
    {"name": "keys_after_the_replays", "action": "list_recovered_keys", "server": "replay_server", "epoch": material.epoch_wire_text}])
  require_that(all(outcome["ok"] for outcome in outcomes), "a JavaScript step of the race failed", str(outcomes)[:900])
  results = [entry["result"] for entry in outcomes[0]["results"]]
  accepted = [result for result in results if result["is_valid"]]
  refused = [result for result in results if not result["is_valid"]]
  require_that(len(accepted) == 1 and len(refused) == 5, "six points of one ticket at one moment were not accepted exactly once", str([(r["is_valid"], r["reason_for_rejection"]) for r in results]))
  # A point that is judged after another point has recovered the key is refused as BANNED (the agent is caught: the ban is looked up before the ticket is recorded); the point that recovers
  # the key itself is refused as already used and carries the key. Which of the five is which depends on the timing, so the gate requires the two reasons and the key, not the split.
  reasons_of_the_refusals = [result["reason_for_rejection"] for result in refused]
  require_that(all(reason in ("speed_limit_ticket_already_used", "speed_limit_agent_banned_for_this_period") for reason in reasons_of_the_refusals),
               "a refused point of the race was refused for another reason than a second use or the ban", str(reasons_of_the_refusals))
  require_that("speed_limit_ticket_already_used" in reasons_of_the_refusals, "no point of the race recovered the key (none was refused as a second use)", str(reasons_of_the_refusals))
  require_that(all(result["agent_key_recovered_by_this_presentation"] == agent_key_wire_text for result in refused if result["reason_for_rejection"] == "speed_limit_ticket_already_used"),
               "a point refused as a second use did not carry the agent's key", str(refused))
  require_that(outcomes[1]["agent_keys"] == [agent_key_wire_text], "the server does not hold the recovered key exactly once after the race", str(outcomes[1]))
  replay_results = [entry["result"] for entry in outcomes[2]["results"]]
  require_that(sum(1 for result in replay_results if result["is_valid"]) == 1 and all(result["reason_for_rejection"] == "challenge_already_used" for result in replay_results if not result["is_valid"])
               and sum(1 for result in replay_results if not result["is_valid"]) == 5, "one presentation judged six times at one moment was not accepted exactly once", str([(r["is_valid"], r["reason_for_rejection"]) for r in replay_results]))
  require_that(outcomes[3]["agent_keys"] == [], "replays of one presentation produced a key", str(outcomes[3]))
  evidence["check_6"] = {"six_points_of_one_ticket": {"accepted": 1, "reasons_of_the_five_refusals": sorted(reasons_of_the_refusals)}, "one_presentation_six_times": {"accepted": 1, "challenge_already_used": 5}}
  print(f"      six real presentations of one ticket at one moment at one JavaScript server: 1 accepted, 5 refused ({sorted(reasons_of_the_refusals)}), the key held once; "
        "one presentation six times: 1 accepted, 5 challenge_already_used")


# The checks in their order, each as (description, function(evidence, material)); the gate runs them in this order, and tools/mutation_checks_of_the_phase_3_gates.py runs the first
# checks against deliberately broken copies of the library.
CHECKS = [
  ("the arithmetic and the conventions of R4 are the same in both languages and equal the values worked out by hand",
   lambda evidence, material: check_1_the_arithmetic_and_the_conventions_are_the_same_in_both_languages(material, evidence)),
  ("the seen-ticket registry decides the same in both languages, equals the hand-written model, and imports the other language's export",
   lambda evidence, material: check_2_the_seen_ticket_registry_decides_the_same_in_both_languages(material, evidence)),
  ("each language accepts the other's presentations and recovers the key from them",
   lambda evidence, material: check_3_each_language_accepts_the_others_presentations_and_recovers_the_key_from_them(material, evidence)),
  ("the JavaScript ticket book keeps the rules of RC-25", lambda evidence, material: check_4_the_javascript_ticket_book_keeps_the_rules_of_rc_25(material, evidence)),
  ("both verifiers refuse for the same first reason", lambda evidence, material: check_5_both_verifiers_refuse_for_the_same_first_reason(material, evidence)),
  ("the JavaScript registry is atomic under concurrent use", lambda evidence, material: check_6_the_javascript_registry_is_atomic_under_concurrent_use(material, evidence))]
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
  evidence["totals"] = {"real_proofs_made_by_python": material.proofs_made_by_python, "real_proofs_made_by_javascript": material.proofs_made_by_javascript,
                        "presentations_judged_by_python": material.presentations_judged_by_python, "presentations_judged_by_javascript": material.presentations_judged_by_javascript,
                        "seconds_whole_gate": round(time.monotonic() - started, 1)}
  toolchain.write_evidence_json("phase_c3_4_python_and_javascript_agree", evidence)
  print(f"      real proofs: Python {material.proofs_made_by_python}, JavaScript {material.proofs_made_by_javascript}; presentations judged: Python {material.presentations_judged_by_python}, "
        f"JavaScript {material.presentations_judged_by_javascript}; whole gate {time.monotonic() - started:.0f} s")
  print("\n=== ALL PHASE 3 R4 PYTHON AND JAVASCRIPT AGREEMENT (C3.4) CHECKS PASS ===")


if __name__ == "__main__":
  main()
