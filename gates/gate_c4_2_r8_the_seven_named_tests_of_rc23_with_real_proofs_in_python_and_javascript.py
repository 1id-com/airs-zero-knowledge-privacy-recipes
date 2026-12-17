"""Phase 4 gate C4.2 R8 "INVISIBLE REPUTATION": the seven named tests of contract RC-23 (a) to (g), and its last clause (weights outside 0 to the stated maximum, or a sum that would wrap
around the field, are rejected), with REAL Groth16 proofs, in Python and in JavaScript.
RUN PRECONDITIONS: `npm ci` done; project virtualenv python (.venv312/bin/python); parameters built (`make parameters`). Localhost files only; no network.

What is under test is the REAL library: the R8 recipe's public create and verify functions in Python and in JavaScript (real proofs made by the Node snarkjs worker and checked by the pure-Python
verifier or by Node), the real Mark Publisher (SQLite) with a bad list and a good list and three issuers that sign with their own P-256 keys. The expectations are written HERE, by hand, from
the contract and the draft: who owns which mark, which issuer a policy trusts, and the totals that follow (hand-written below, then compared with what both libraries compute).

The world (all weights from real signed intake): agent A0 has a mark of weight 2 from shop-a and a mark of weight 5 from shop-z; A1 has weight 3 from shop-a and weight 1 from shop-c (and,
on the GOOD list, a mark of weight 20 from shop-c); A2 has none; A3 has only a good mark (weight 10 from shop-a); A4 has weight 4 from shop-a; A5 has none. Three relying parties set their own
policy: B (trusts shop-a and shop-c, refuses at 3), D (trusts shop-z, refuses at 5), E (trusts shop-a and shop-z, refuses at 8). A policy admits an agent when the weight of ITS OWN marks from the
issuers that the policy trusts adds up to LESS than the number at which it refuses: A0 totals 2 at B, 5 at D, 7 at E; A1 totals 4 at B, 0 at D, 3 at E.

Checks -- GATED vs REPORTED:
   1. (a) the owner of a bad mark cannot make a presentation that meets the policy: GATED -- both provers refuse A1 at B (total 4, refuse_at 3), A0 at a policy that refuses at exactly its
      total (2), and A0 at D (total 5, refuse_at 5), each with `agent_marks_reach_the_refusal_weight`; a presentation that A0 made for a more lenient policy is refused by both verifiers when
      it is shown to a stricter one (`refuse_at_mismatch`), and with its refuse_at member rewritten to the stricter number the proof no longer fits (`proof_invalid`).
   2. (b) other agents can: GATED -- A2 (no marks) is admitted at B with a presentation made by Python and one of A0 (total 2 < 3) made by JavaScript; each is accepted by BOTH verifiers.
   3. (c) two relying parties with different policies get different outcomes from one list: GATED -- from ONE marks list: A0 is admitted at B and E and refused at D, A1 is refused at B and
      admitted at D and E (real proofs for every admission, accepted by both verifiers; refusals by both provers), the hand-written totals equal what both libraries compute, and a
      presentation made for one relying party is refused at the others (`scope_mismatch`).
   4. (d) the presentation reveals neither the marks nor which of them are the agent's: GATED -- as the contract asks, "a check that proof and public outputs contain no function of the marks":
      the circuit gave exactly 14 public signals and they equal, signal by signal, the values that the gate computes WITHOUT looking at any mark (list root, the visit's ticket from the secret, scope,
      challenge, the published marks root, the policy), so no signal is a function of which marks are the agent's; the verification key has exactly 14 public inputs; the presentation has exactly
      its twelve members; none of the numbers of any mark (ticket, challenge, leaf, as hexadecimal or decimal text) appears in a presentation or in the public signals; two proofs of one statement
      differ (the proof is re-randomized); the scanner is shown to find a planted number. (What this does NOT test: the zero-knowledge property of Groth16 itself, a property of the proof system.)
   5. (e) a marks list from which the agent's bad mark was left out fails against the signed root: GATED -- three different alterations of the list (a mark removed, a weight changed, two marks
      swapped) are refused by both provers with the genuine signed root (`published_marks_list_does_not_match_signed_root`); a signed root that the agent made itself is refused by both provers
      (`signed_marks_root_not_trusted`); and the attack that survives the prover (a second Mark Publisher that the AGENT trusts, whose list omits the agent's marks, so a real proof is made) is
      refused by both verifiers because they trust only the real publisher's roots (`marks_root_not_trusted`).
   6. (f) a duplicate mark for one ticket counts once: GATED -- through the real intake: the identical mark again changes nothing; a heavier mark for the same ticket is refused
      (`mark_ticket_already_has_an_active_mark`); the ticket is in the published list once; the agent's total is its weight once (4, not 8), shown by a real proof at refuse_at 5 (admitted) and
      by the refusal at refuse_at 4, in both languages.
   7. (g) good marks cannot offset bad ones: GATED -- the publisher refuses a good reason on the bad list and a bad reason on the good list (`reason_not_for_this_list`); A1's good mark (weight 20)
      leaves its total at B unchanged (4: still refused); a presentation made over the GOOD list is refused by both verifiers at a relying party that names the bad list
      (`marks_list_mismatch`), and with its list member rewritten to the bad list's name it is refused again (`marks_root_not_trusted`: the root is the good list's).
   8. the last clause of RC-23, weights and the sum: GATED -- the strict mark reader of both languages rejects a weight of 256, -1, 1.5, "3", true, null and 2^64 and accepts 0, 1 and 255; both
      signers refuse 256; the publisher refuses a weight that the list does not take (0, and above the list's maximum) and a malformed weight; both provers refuse a refuse_at of 0, -1, 4096 (one
      past the largest that the circuit accepts at 16 marks), true, 2.5, "3" and null (`reputation_policy_invalid`) and make real proofs at refuse_at 1 and at 4095 (the largest); the largest
      possible total (every place of the tree at the maximum weight) is within the largest refuse_at at both capacities, and far below the field prime (no wrap). REPORTED, not repeated here:
      the circuit's own refusal of an out-of-range weight and its no-wrap scenarios at 16 and 64 marks, which gate C4.1 shows against the compiled circuits.

Artifact: evidence/phase_c4_2_r8_rc23_named_tests.json
Approximate runtime: 1.5 to 2 minutes (14 real proofs of about 4.5 s each, about 40 judged presentations, a few dozen Node processes of a second or two each; measured 97 s once, see the evidence file).
"""
import base64
import copy
import json
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, NamedTuple, Optional, Sequence, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "python"))
sys.path.insert(0, str(PROJECT_ROOT / "tools"))
import dev_toolchain as toolchain  # noqa: E402
import phase4_gate_helpers as helpers  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.bn254_field_and_baby_jubjub_constants import BN254_SCALAR_FIELD_PRIME  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.hash_uses_with_domain_separation_labels import compute_interaction_ticket  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.mark_signatures_and_issuer_key_directories import sign_reputation_mark_of_one_visit_as_a_json_object  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.protocol_conventions_and_encodings import (convert_text_to_field_element_by_purpose,  # noqa: E402
                                                                                         decode_field_element_from_wire_text, encode_field_element_as_wire_text)
from airs_zero_knowledge_privacy_recipes.core.recipe_definitions_and_circuit_parameter_files import get_recipe_definition, load_bundled_verification_key  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.reputation_marks_and_published_marks_lists import (MAXIMUM_WEIGHT_OF_ONE_MARK, MarkError,  # noqa: E402
                                                                                                 compute_leaf_of_a_mark, compute_the_largest_refuse_at_that_the_circuit_accepts,
                                                                                                 compute_total_weight_of_the_marks_that_count, convert_mark_to_the_numbers_the_circuit_reads,
                                                                                                 convert_trusted_issuer_origins_to_the_padded_issuer_numbers_of_the_circuit,
                                                                                                 parse_one_reputation_mark_from_a_json_value_strictly, parse_published_marks_list_text)
from airs_zero_knowledge_privacy_recipes.core.single_use_challenge_registry import SingleUseChallengeRegistryHeldInProcessMemory  # noqa: E402
from airs_zero_knowledge_privacy_recipes.presentations.list_membership_presentations import PresentationCannotBeCreated  # noqa: E402
from airs_zero_knowledge_privacy_recipes.publisher.mark_publisher_core import MarkRefused, MarksListDefinition  # noqa: E402

NUMBER_OF_CHECKS = 8
WORLD_SEED_TEXT = "c4_2_world"
REFUSED_BECAUSE_THE_MARKS_REACH_THE_LIMIT = "agent_marks_reach_the_refusal_weight"
# the members of an R8 presentation, written here from the draft's example in its Appendix A (recipe, list, list_root, marks_list, marks_root, trusted_issuers, refuse_at, scope, challenge, ticket,
# proof) with the `format` member that every presentation of this library starts with; the order is the order of the example
MEMBER_NAMES_OF_AN_R8_PRESENTATION_AS_THE_DRAFT_SHOWS_THEM_AND_THE_FORMAT_MEMBER = ("format", "recipe", "list", "list_root", "marks_list", "marks_root", "trusted_issuers", "refuse_at", "scope",
                                                                                    "challenge", "ticket", "proof")
SHOP_A, SHOP_C, SHOP_Z = helpers.ISSUER_ORIGIN_SHOP_A, helpers.ISSUER_ORIGIN_SHOP_C, helpers.ISSUER_ORIGIN_SHOP_Z


def print_check_banner(check_index, check_count, description):
  print(f"[{check_index}/{check_count}] {description} ...")


def require_that(condition, description_of_what_must_hold, details=""):
  if not condition:
    raise AssertionError(f"{description_of_what_must_hold} {details}".strip())


class Policy(NamedTuple):
  """The relying party's OWN policy: whom it trusts to mark and the weight at which it refuses."""
  letter: str
  verifier_origin: str
  trusted_issuers: Tuple[str, ...]
  refuse_at: Any


POLICY_B = Policy("B", helpers.VERIFIER_ORIGIN_SHOP_B, (SHOP_A, SHOP_C), 3)
POLICY_D = Policy("D", helpers.VERIFIER_ORIGIN_SHOP_D, (SHOP_Z,), 5)
POLICY_E = Policy("E", helpers.VERIFIER_ORIGIN_SHOP_E, (SHOP_A, SHOP_Z), 8)
POLICY_THAT_REFUSES_AT_EXACTLY_THE_TOTAL_OF_A0_AT_B = Policy("B2", helpers.VERIFIER_ORIGIN_SHOP_B, (SHOP_A, SHOP_C), 2)
POLICIES_BY_LETTER = {"B": POLICY_B, "D": POLICY_D, "E": POLICY_E}

# HAND-WRITTEN from the marks that the world makes (see the header): the total weight that counts for (agent index, policy letter)
EXPECTED_TOTALS_BY_AGENT_AND_POLICY = {(0, "B"): 2, (0, "D"): 5, (0, "E"): 7, (1, "B"): 4, (1, "D"): 0, (1, "E"): 3, (2, "B"): 0, (2, "D"): 0, (2, "E"): 0, (3, "B"): 0, (4, "B"): 4}


# ==========================================================================================================================================================================
# The world, and the two languages side by side

class TheWorld(NamedTuple):
  world: helpers.ReputationWorld
  marks_made: Dict[str, helpers.MarkMadeForTheTest]
  bad_snapshot: helpers.MarksSnapshot
  good_snapshot: helpers.MarksSnapshot
  presentations_made_so_far_by_name: Dict[str, Any]   # a cache: a real proof is made once and then shown to every check that needs it


def build_the_world_with_its_marks_through_the_real_intake() -> TheWorld:
  world = helpers.ReputationWorld(WORLD_SEED_TEXT, 6)
  secrets = world.agent_secrets
  marks_made: Dict[str, helpers.MarkMadeForTheTest] = {}
  for name, issuer, agent_index, weight, reason in (("a0_shop_a", SHOP_A, 0, 2, "payment-fraud"), ("a0_shop_z", SHOP_Z, 0, 5, "abuse-of-service"),
                                                    ("a1_shop_a", SHOP_A, 1, 3, "spam"), ("a1_shop_c", SHOP_C, 1, 1, "violated-terms"),
                                                    ("a4_shop_a", SHOP_A, 4, 4, "chargeback"),
                                                    ("a1_good_shop_c", SHOP_C, 1, 20, "completed-transaction"), ("a3_good_shop_a", SHOP_A, 3, 10, "good-standing")):
    marks_made[name], _outcome = world.leave_mark(issuer, secrets[agent_index], weight, reason)
  return TheWorld(world, marks_made, world.snapshot_of(helpers.BAD_MARKS_LIST_NAME), world.snapshot_of(helpers.GOOD_MARKS_LIST_NAME), {})


class Judgement(NamedTuple):
  python_is_valid: bool
  python_reason: Optional[str]
  javascript_is_valid: bool
  javascript_reason: Optional[str]


class CaseToJudge(NamedTuple):
  """One presentation shown to one verifier (both languages). `trusted_snapshots`: the marks lists whose signed roots the verifier trusts (default: the bad list's), signed by
  `trusted_mark_publisher_public_keys_hexadecimal` (default: the real Mark Publisher)."""
  name: str
  presentation: Any
  policy: Policy
  expected_challenge: str
  expected_reason: Optional[str]
  trusted_snapshots: Optional[Sequence[helpers.MarksSnapshot]] = None
  marks_list_name: str = helpers.BAD_MARKS_LIST_NAME
  trusted_mark_publisher_public_keys_hexadecimal: Optional[Sequence[str]] = None


def judge_every_case_in_both_languages(the_world: TheWorld, cases: Sequence[CaseToJudge]) -> List[Judgement]:
  """Each case goes to the real Python verifier (a registry of its own) and to the real JavaScript verifier (a server of its own, all cases that trust the same publisher keys together in
  ONE Node process); a case fails the gate unless BOTH give the expected verdict and reason."""
  world = the_world.world
  snapshots_of_each_case = [list(case.trusted_snapshots) if case.trusted_snapshots is not None else [the_world.bad_snapshot] for case in cases]
  keys_of_each_case = [tuple(case.trusted_mark_publisher_public_keys_hexadecimal) if case.trusted_mark_publisher_public_keys_hexadecimal is not None
                       else (world.mark_publisher_public_key_hexadecimal,) for case in cases]
  python_verdicts: List[Tuple[bool, Optional[str]]] = []
  for case, snapshots, keys in zip(cases, snapshots_of_each_case, keys_of_each_case):
    result = helpers.verify_presentation_in_python(
      world, case.presentation, case.policy.verifier_origin, case.policy.trusted_issuers, case.policy.refuse_at, case.expected_challenge, world.trusted_marks_roots_of(snapshots, keys),
      marks_list_name=case.marks_list_name, challenge_registry=SingleUseChallengeRegistryHeldInProcessMemory())
    python_verdicts.append((result.is_valid, result.reason_for_rejection))
  javascript_verdicts: List[Optional[Tuple[bool, Optional[str]]]] = [None] * len(cases)
  for keys in sorted(set(keys_of_each_case)):
    indexes_of_these_keys = [index for index in range(len(cases)) if keys_of_each_case[index] == keys]
    steps = [helpers.make_a_javascript_verify_step(
      f"case {index}: {cases[index].name}", f"server {index}", cases[index].presentation, cases[index].policy.verifier_origin, cases[index].policy.trusted_issuers, cases[index].policy.refuse_at,
      cases[index].expected_challenge, trusted_signed_marks_root_records=[snapshot.signed_marks_root_record for snapshot in snapshots_of_each_case[index]],
      marks_list_name=cases[index].marks_list_name) for index in indexes_of_these_keys]
    outcomes = helpers.run_reputation_scenario_in_javascript(world, steps, trusted_mark_publisher_public_keys_hexadecimal=list(keys))
    for index, outcome in zip(indexes_of_these_keys, outcomes):
      require_that(outcome["ok"] is True, f"the JavaScript verifier raised for the case {cases[index].name!r}", str(outcome))
      javascript_verdicts[index] = (outcome["result"]["is_valid"], outcome["result"]["reason_for_rejection"])
  judgements: List[Judgement] = []
  for case, python_verdict, javascript_verdict in zip(cases, python_verdicts, javascript_verdicts):
    judgement = Judgement(python_verdict[0], python_verdict[1], javascript_verdict[0], javascript_verdict[1])
    judgements.append(judgement)
    expected_valid = case.expected_reason is None
    require_that(judgement.python_is_valid == expected_valid and judgement.python_reason == case.expected_reason,
                 f"the PYTHON verifier gave the wrong verdict for {case.name!r}: expected reason {case.expected_reason!r}", str(judgement))
    require_that(judgement.javascript_is_valid == expected_valid and judgement.javascript_reason == case.expected_reason,
                 f"the JAVASCRIPT verifier gave the wrong verdict for {case.name!r}: expected reason {case.expected_reason!r}", str(judgement))
  return judgements


class MadePresentation(NamedTuple):
  presentation: Dict[str, Any]
  challenge: str
  policy: Policy
  agent_index: int
  made_by: str
  seconds: float


def make_a_presentation(the_world: TheWorld, language: str, agent_index: int, policy: Policy, snapshot: Optional[helpers.MarksSnapshot] = None, challenge: Optional[str] = None,
                        **prover_replacements: Any) -> MadePresentation:
  """The agent side in one language: a REAL proof. A refusal by the library is an AssertionError here (this function is only for presentations that must exist)."""
  world = the_world.world
  snapshot = the_world.bad_snapshot if snapshot is None else snapshot
  challenge = helpers.make_fresh_challenge_wire_text() if challenge is None else challenge
  started = time.monotonic()
  if language == "python":
    presentation = helpers.create_presentation_in_python(world, world.agent_secrets[agent_index], policy.verifier_origin, policy.trusted_issuers, policy.refuse_at, challenge, snapshot,
                                                         **prover_replacements)
  else:
    step = helpers.make_a_javascript_create_step(world, "create", world.agent_secrets[agent_index], policy.verifier_origin, policy.trusted_issuers, policy.refuse_at, challenge, snapshot,
                                                 **prover_replacements)
    outcome = helpers.run_reputation_scenario_in_javascript(world, [step])[0]
    require_that(outcome["ok"] is True, f"the JavaScript prover refused agent {agent_index} at policy {policy.letter}", str(outcome))
    presentation = outcome["presentation"]
  return MadePresentation(presentation, challenge, policy, agent_index, language, time.monotonic() - started)


def get_the_presentation_of_a0_at_b_made_by_javascript(the_world: TheWorld) -> MadePresentation:
  """A0 (total 2 < 3) admitted at B, made once by the JavaScript prover and shown to the checks that need it."""
  name = "a0_at_b_made_by_javascript"
  if name not in the_world.presentations_made_so_far_by_name:
    the_world.presentations_made_so_far_by_name[name] = make_a_presentation(the_world, "javascript", 0, POLICY_B)
  return the_world.presentations_made_so_far_by_name[name]


def require_python_prover_refuses(the_world: TheWorld, agent_index: int, policy: Policy, expected_reason_code: str, snapshot: Optional[helpers.MarksSnapshot] = None,
                                  **replacements: Any) -> None:
  world = the_world.world
  try:
    helpers.create_presentation_in_python(world, world.agent_secrets[agent_index], policy.verifier_origin, policy.trusted_issuers, policy.refuse_at, helpers.make_fresh_challenge_wire_text(),
                                          the_world.bad_snapshot if snapshot is None else snapshot, **replacements)
  except PresentationCannotBeCreated as problem:
    require_that(problem.reason_code == expected_reason_code, f"the Python prover refused agent {agent_index} at policy {policy.letter} for another reason than {expected_reason_code!r}",
                 str(problem))
    return
  raise AssertionError(f"the Python prover made a presentation for agent {agent_index} at policy {policy.letter} that it must refuse ({expected_reason_code})")


def make_a_javascript_prover_step_that_must_be_refused(the_world: TheWorld, name: str, agent_index: int, policy: Policy, snapshot: Optional[helpers.MarksSnapshot] = None,
                                                       **replacements: Any) -> Dict[str, Any]:
  world = the_world.world
  return helpers.make_a_javascript_create_step(world, name, world.agent_secrets[agent_index], policy.verifier_origin, policy.trusted_issuers, policy.refuse_at,
                                               helpers.make_fresh_challenge_wire_text(), the_world.bad_snapshot if snapshot is None else snapshot, **replacements)


def require_javascript_outcomes_are_refusals(outcomes: Sequence[Dict[str, Any]], expected_reason_codes: Sequence[str]) -> None:
  require_that(len(outcomes) == len(expected_reason_codes), "the JavaScript scenario returned a different number of outcomes than expected refusals")
  for outcome, expected_reason_code in zip(outcomes, expected_reason_codes):
    require_that(outcome["ok"] is False and outcome["reason_code"] == expected_reason_code,
                 f"the JavaScript prover must refuse step {outcome['name']!r} with {expected_reason_code!r}", str(outcome))


def total_weight_in_python(the_world: TheWorld, agent_index: int, policy: Policy, snapshot: Optional[helpers.MarksSnapshot] = None) -> int:
  marks_list = parse_published_marks_list_text((the_world.bad_snapshot if snapshot is None else snapshot).published_marks_list_text)
  return compute_total_weight_of_the_marks_that_count(
    [convert_mark_to_the_numbers_the_circuit_reads(mark) for mark in marks_list.marks], the_world.world.agent_secrets[agent_index],
    convert_trusted_issuer_origins_to_the_padded_issuer_numbers_of_the_circuit(policy.trusted_issuers))


# ==========================================================================================================================================================================
# Check 1: (a)

def check_1_a_the_owner_of_a_bad_mark_cannot_make_a_presentation_that_meets_the_policy(the_world, evidence):
  refused_pairs = [(1, POLICY_B, "A1 at B (total 4, refuse_at 3)"), (0, POLICY_THAT_REFUSES_AT_EXACTLY_THE_TOTAL_OF_A0_AT_B, "A0 at a policy that refuses at 2 (total 2)"),
                   (0, POLICY_D, "A0 at D (total 5, refuse_at 5)")]
  for agent_index, policy, _description in refused_pairs:
    require_python_prover_refuses(the_world, agent_index, policy, REFUSED_BECAUSE_THE_MARKS_REACH_THE_LIMIT)
  outcomes = helpers.run_reputation_scenario_in_javascript(
    the_world.world, [make_a_javascript_prover_step_that_must_be_refused(the_world, description, agent_index, policy) for agent_index, policy, description in refused_pairs])
  require_javascript_outcomes_are_refusals(outcomes, [REFUSED_BECAUSE_THE_MARKS_REACH_THE_LIMIT] * len(refused_pairs))
  print("      both provers refuse: " + "; ".join(description for _a, _p, description in refused_pairs) + f" -> {REFUSED_BECAUSE_THE_MARKS_REACH_THE_LIMIT}")
  # a presentation that A0 made for the lenient policy (B: refuse_at 3) shown to a stricter relying party (same origin and issuers, refuse_at 2)
  lenient = get_the_presentation_of_a0_at_b_made_by_javascript(the_world)
  stricter = POLICY_THAT_REFUSES_AT_EXACTLY_THE_TOTAL_OF_A0_AT_B
  rewritten = copy.deepcopy(lenient.presentation)
  rewritten["refuse_at"] = stricter.refuse_at
  judge_every_case_in_both_languages(the_world, [
    CaseToJudge("control: the presentation at the policy it was made for", lenient.presentation, POLICY_B, lenient.challenge, None),
    CaseToJudge("the lenient presentation shown to a stricter policy", lenient.presentation, stricter, lenient.challenge, "refuse_at_mismatch"),
    CaseToJudge("the same with its refuse_at member rewritten to the stricter number", rewritten, stricter, lenient.challenge, "proof_invalid")])
  print("      A0's presentation for refuse_at 3 is accepted at 3 by both verifiers; shown to a policy that refuses at 2 it is refused (refuse_at_mismatch); with its member rewritten to 2 the proof "
        "does not fit (proof_invalid)")
  evidence["refused_pairs"] = [description for _a, _p, description in refused_pairs]


# ==========================================================================================================================================================================
# Check 2: (b)

def check_2_b_other_agents_can(the_world, evidence):
  by_python = make_a_presentation(the_world, "python", 2, POLICY_B)
  by_javascript = get_the_presentation_of_a0_at_b_made_by_javascript(the_world)
  judge_every_case_in_both_languages(the_world, [
    CaseToJudge("A2 (no marks) at B, made by Python", by_python.presentation, POLICY_B, by_python.challenge, None),
    CaseToJudge("A0 (total 2 < 3) at B, made by JavaScript", by_javascript.presentation, POLICY_B, by_javascript.challenge, None),
    CaseToJudge("A2's presentation shown to a verifier that sent another challenge", by_python.presentation, POLICY_B, helpers.make_fresh_challenge_wire_text(), "challenge_mismatch"),
    CaseToJudge("A0's presentation shown to a verifier that sent another challenge", by_javascript.presentation, POLICY_B, helpers.make_fresh_challenge_wire_text(), "challenge_mismatch")])
  print(f"      A2 (no marks, Python proof {by_python.seconds:.1f} s) and A0 (total 2 < 3, JavaScript proof {by_javascript.seconds:.1f} s) are admitted at B: each presentation is accepted by BOTH verifiers; "
        "shown to a verifier that sent another challenge each is refused (challenge_mismatch)")
  # a presentation that is shown twice is a replay: the first showing spends its challenge (in both languages, with the registry that the verifier keeps)
  world = the_world.world
  replay_registry = SingleUseChallengeRegistryHeldInProcessMemory()
  showings_in_python = [helpers.verify_presentation_in_python(world, by_python.presentation, POLICY_B.verifier_origin, POLICY_B.trusted_issuers, POLICY_B.refuse_at, by_python.challenge,
                                                              world.trusted_marks_roots_of([the_world.bad_snapshot]), marks_list_name=helpers.BAD_MARKS_LIST_NAME, challenge_registry=replay_registry)
                        for _showing in range(2)]
  require_that((showings_in_python[0].is_valid, showings_in_python[1].is_valid, showings_in_python[1].reason_for_rejection) == (True, False, "challenge_already_used"),
               "the Python verifier did not accept the first showing and refuse the second one as a replay", str(showings_in_python))
  steps_of_the_replay = [helpers.make_a_javascript_verify_step(f"showing {number}", "the server that is shown the same presentation twice", by_python.presentation, POLICY_B.verifier_origin,
                                                               POLICY_B.trusted_issuers, POLICY_B.refuse_at, by_python.challenge,
                                                               trusted_signed_marks_root_records=[the_world.bad_snapshot.signed_marks_root_record], marks_list_name=helpers.BAD_MARKS_LIST_NAME)
                         for number in (1, 2)]
  outcomes_of_the_replay = helpers.run_reputation_scenario_in_javascript(world, steps_of_the_replay)
  require_that([(outcome["ok"], outcome["result"]["is_valid"], outcome["result"]["reason_for_rejection"]) for outcome in outcomes_of_the_replay] == [(True, True, None), (True, False, "challenge_already_used")],
               "the JavaScript verifier did not accept the first showing and refuse the second one as a replay", str(outcomes_of_the_replay))
  print("      the same presentation shown twice to one verifier: accepted the first time, refused the second time (challenge_already_used), by both verifiers")
  evidence["seconds_of_the_proofs"] = {"python_a2_at_b": round(by_python.seconds, 1), "javascript_a0_at_b": round(by_javascript.seconds, 1)}


# ==========================================================================================================================================================================
# Check 3: (c)

def check_3_c_two_relying_parties_with_different_policies_get_different_outcomes_from_one_list(the_world, evidence):
  world = the_world.world
  keys_in_order = sorted(EXPECTED_TOTALS_BY_AGENT_AND_POLICY)
  facts_steps = [{"name": f"totals of A{agent_index} at {letter}", "action": "marks_list_facts", "marks_text": the_world.bad_snapshot.published_marks_list_text,
                  "marks_tree_depth": helpers.MARKS_TREE_DEPTH_OF_THE_SMALL_WORLD, "secret_scalar_decimal_text": str(world.agent_secrets[agent_index]),
                  "trusted_issuers": list(POLICIES_BY_LETTER[letter].trusted_issuers)} for agent_index, letter in keys_in_order]
  facts = helpers.run_reputation_scenario_in_javascript(world, facts_steps)
  for (agent_index, letter), step_facts in zip(keys_in_order, facts):
    expected = EXPECTED_TOTALS_BY_AGENT_AND_POLICY[(agent_index, letter)]
    python_total = total_weight_in_python(the_world, agent_index, POLICIES_BY_LETTER[letter])
    require_that(python_total == expected, f"the Python total of A{agent_index} at {letter} is not the hand-written {expected}", str(python_total))
    require_that(step_facts["ok"] is True and int(step_facts["total_weight_that_counts"]) == expected, f"the JavaScript total of A{agent_index} at {letter} is not the hand-written {expected}",
                 str(step_facts))
  print(f"      the hand-written totals equal what both libraries compute from the one list: {len(keys_in_order)} (agent, policy) pairs")
  # the matrix: admitted exactly when total < refuse_at; every admission is a real proof, accepted by both verifiers; every refusal is the prover's
  made: Dict[Tuple[int, str], MadePresentation] = {}
  for agent_index, policy, language in ((0, POLICY_E, "python"), (1, POLICY_D, "javascript"), (1, POLICY_E, "python")):
    made[(agent_index, policy.letter)] = make_a_presentation(the_world, language, agent_index, policy)
  made[(0, "B")] = get_the_presentation_of_a0_at_b_made_by_javascript(the_world)
  for (agent_index, letter) in sorted(made):
    require_that(EXPECTED_TOTALS_BY_AGENT_AND_POLICY[(agent_index, letter)] < POLICIES_BY_LETTER[letter].refuse_at, f"A{agent_index} at {letter} must be admitted by the hand-written totals")
  judge_every_case_in_both_languages(the_world, [
    CaseToJudge(f"A{agent_index} at {letter} (made by {made[(agent_index, letter)].made_by})", made[(agent_index, letter)].presentation, POLICIES_BY_LETTER[letter],
                made[(agent_index, letter)].challenge, None) for (agent_index, letter) in sorted(made)])
  refused_pairs = ((0, "D"), (1, "B"))
  for (agent_index, letter) in refused_pairs:
    require_that(EXPECTED_TOTALS_BY_AGENT_AND_POLICY[(agent_index, letter)] >= POLICIES_BY_LETTER[letter].refuse_at, f"A{agent_index} at {letter} must be refused by the hand-written totals")
    require_python_prover_refuses(the_world, agent_index, POLICIES_BY_LETTER[letter], REFUSED_BECAUSE_THE_MARKS_REACH_THE_LIMIT)
  outcomes = helpers.run_reputation_scenario_in_javascript(
    world, [make_a_javascript_prover_step_that_must_be_refused(the_world, f"A{agent_index} at {letter}", agent_index, POLICIES_BY_LETTER[letter]) for (agent_index, letter) in refused_pairs])
  require_javascript_outcomes_are_refusals(outcomes, [REFUSED_BECAUSE_THE_MARKS_REACH_THE_LIMIT] * len(refused_pairs))
  matrix = {f"A{agent_index} at {letter}": ("admitted" if EXPECTED_TOTALS_BY_AGENT_AND_POLICY[(agent_index, letter)] < POLICIES_BY_LETTER[letter].refuse_at else "refused")
            for agent_index in (0, 1) for letter in ("B", "D", "E")}
  require_that(matrix == {"A0 at B": "admitted", "A0 at D": "refused", "A0 at E": "admitted", "A1 at B": "refused", "A1 at D": "admitted", "A1 at E": "admitted"},
               "the matrix of outcomes is not the hand-written one", str(matrix))
  print("      one marks list, three policies: " + "; ".join(f"{pair} {outcome}" for pair, outcome in sorted(matrix.items())))
  # a presentation made for one relying party is refused at another (its scope is not theirs)
  a0_at_e = made[(0, "E")]
  judge_every_case_in_both_languages(the_world, [
    CaseToJudge("A0's presentation for E shown at B", a0_at_e.presentation, Policy("B-as-E", helpers.VERIFIER_ORIGIN_SHOP_B, POLICY_E.trusted_issuers, POLICY_E.refuse_at), a0_at_e.challenge, "scope_mismatch"),
    CaseToJudge("A0's presentation for E shown at D", a0_at_e.presentation, Policy("D-as-E", helpers.VERIFIER_ORIGIN_SHOP_D, POLICY_E.trusted_issuers, POLICY_E.refuse_at), a0_at_e.challenge, "scope_mismatch"),
    # the same relying party with another list of trusted issuers: the issuers that the presentation was made for are not the verifier's
    CaseToJudge("A0's presentation for E shown at E with the trusted issuers of B", a0_at_e.presentation, Policy("E-with-the-issuers-of-B", POLICY_E.verifier_origin, POLICY_B.trusted_issuers, POLICY_E.refuse_at),
                a0_at_e.challenge, "trusted_issuers_mismatch"),
    # when several things are wrong the reason is the first one in the order of the specification: scope, challenge, trusted issuers, refuse_at
    CaseToJudge("A0's presentation for E shown at E with the issuers and the refuse_at of B (the issuers are judged before refuse_at)", a0_at_e.presentation,
                Policy("E-as-B", POLICY_E.verifier_origin, POLICY_B.trusted_issuers, POLICY_B.refuse_at), a0_at_e.challenge, "trusted_issuers_mismatch"),
    CaseToJudge("A0's presentation for E shown at B with the issuers and the refuse_at of B (the scope is judged first)", a0_at_e.presentation, POLICY_B, a0_at_e.challenge, "scope_mismatch"),
    CaseToJudge("A0's presentation for E shown at E with the issuers of B and another challenge (the challenge is judged before the issuers)", a0_at_e.presentation,
                Policy("E-with-the-issuers-of-B", POLICY_E.verifier_origin, POLICY_B.trusted_issuers, POLICY_E.refuse_at), helpers.make_fresh_challenge_wire_text(), "challenge_mismatch")])
  print("      a presentation made for one relying party is refused at the others (scope_mismatch) by both verifiers; shown with another list of trusted issuers it is refused (trusted_issuers_mismatch); "
        "when several things are wrong the first reason in the order scope, challenge, trusted issuers is the one given")
  evidence["matrix"] = matrix
  evidence["expected_totals"] = {f"A{agent_index} at {letter}": total for (agent_index, letter), total in sorted(EXPECTED_TOTALS_BY_AGENT_AND_POLICY.items())}


# ==========================================================================================================================================================================
# Check 4: (d)

def collect_every_text_that_a_scanner_must_search(presentation: Dict[str, Any], public_signal_texts: Sequence[str]) -> List[str]:
  """The presentation as JSON text, each of its members, the proof text and its decoded JSON, and the public signals as decimal text and as hexadecimal text."""
  texts = [json.dumps(presentation, sort_keys=True)] + [value if isinstance(value, str) else json.dumps(value) for value in presentation.values()]
  texts.append(base64.b64decode(presentation["proof"]).decode("utf-8"))
  for signal in public_signal_texts:
    texts += [signal, format(int(signal), "x")]
  return texts


def numbers_of_the_marks_as_search_needles(the_world: TheWorld, secret_of_the_agent: int) -> Dict[str, List[str]]:
  """Every number of every mark of the bad list that could give away a mark or which marks are the agent's: ticket, challenge, leaf, scope number, and the agent's own ticket for each mark --
  as decimal text, as hexadecimal text and in wire form."""
  needles: Dict[str, List[str]] = {}
  for index, mark in enumerate(parse_published_marks_list_text(the_world.bad_snapshot.published_marks_list_text).marks):
    numbers = convert_mark_to_the_numbers_the_circuit_reads(mark)
    for label, value in (("ticket", mark.ticket), ("challenge", mark.challenge), ("leaf", compute_leaf_of_a_mark(mark)), ("scope_number", numbers.scope_field_element)):
      needles[f"mark {index} {label}"] = [str(value), format(value, "x"), encode_field_element_as_wire_text(value)]
    own_ticket = compute_interaction_ticket(numbers.scope_field_element, secret_of_the_agent, numbers.challenge_field_element)
    needles[f"mark {index} ticket as computed from the agent's secret"] = [str(own_ticket), format(own_ticket, "x"), encode_field_element_as_wire_text(own_ticket)]
  return needles


def find_needles_in_texts(needles: Dict[str, List[str]], texts: Sequence[str]) -> List[str]:
  return [label for label, spellings in needles.items() if any(spelling in text for spelling in spellings for text in texts if len(spelling) >= 8)]


def check_4_d_the_presentation_reveals_neither_the_marks_nor_which_are_the_agents(the_world, evidence):
  world = the_world.world
  recorder = helpers.ProofEngineThatRecordsWhatItWasAskedAndWhatItAnswered()
  agent_index = 0
  challenge = helpers.make_fresh_challenge_wire_text()
  first = make_a_presentation(the_world, "python", agent_index, POLICY_E, challenge=challenge, groth16_proof_generation_engine=recorder)
  second = make_a_presentation(the_world, "python", agent_index, POLICY_E, challenge=challenge, groth16_proof_generation_engine=recorder)
  require_that(len(recorder.public_signals_of_every_call) == 2, "the recording engine did not see both proofs")
  signals = recorder.public_signals_of_every_call[0]
  # (1) exactly fourteen public signals, and the verification key has exactly fourteen public inputs
  recipe_definition = get_recipe_definition("invisible-reputation-16-marks")
  verification_key = load_bundled_verification_key(recipe_definition)
  require_that(len(signals) == 14 and verification_key["nPublic"] == 14, "the circuit has more or fewer than 14 public signals", f"{len(signals)} signals, nPublic {verification_key['nPublic']}")
  # (2) each signal equals a value that the gate computes WITHOUT looking at any mark
  scope_text = f"airs-ticket-v1|{POLICY_E.verifier_origin}|{helpers.PERIOD_TEXT_OF_THE_PRESENTATIONS}"
  scope_number = convert_text_to_field_element_by_purpose("scope", scope_text)
  challenge_number = decode_field_element_from_wire_text(challenge, "challenge")
  expected_signals = [decode_field_element_from_wire_text(world.list_world.signed_root_record["root"], "list root"),
                      compute_interaction_ticket(scope_number, world.agent_secrets[agent_index], challenge_number), scope_number, challenge_number,
                      decode_field_element_from_wire_text(the_world.bad_snapshot.signed_marks_root_record["root"], "marks root"),
                      *convert_trusted_issuer_origins_to_the_padded_issuer_numbers_of_the_circuit(POLICY_E.trusted_issuers), POLICY_E.refuse_at]
  require_that([int(text) for text in signals] == expected_signals, "the public signals differ from the values computed from the list, the secret, the scope, the challenge, the published marks root and the policy",
               f"{signals} versus {expected_signals}")
  print("      the circuit gave exactly 14 public signals (the verification key has 14 public inputs) and each equals a value computed WITHOUT any mark: list root, the visit's ticket from the secret, "
        "scope, challenge, the published marks root, 8 issuer slots, refuse_at")
  # (3) the presentation has exactly its twelve members (the draft's eleven and `format`), in the order of the draft's example: nothing else rides along, such as a total or a mark
  require_that(tuple(first.presentation) == MEMBER_NAMES_OF_AN_R8_PRESENTATION_AS_THE_DRAFT_SHOWS_THEM_AND_THE_FORMAT_MEMBER and list(recipe_definition.presentation_member_names) == list(first.presentation),
               "the presentation does not have exactly the twelve members that the draft shows (and `format`), in that order", str(list(first.presentation)))
  require_that(tuple(get_the_presentation_of_a0_at_b_made_by_javascript(the_world).presentation) == MEMBER_NAMES_OF_AN_R8_PRESENTATION_AS_THE_DRAFT_SHOWS_THEM_AND_THE_FORMAT_MEMBER,
               "the JavaScript-made presentation does not have exactly the twelve members that the draft shows (and `format`), in that order")
  # (4) no number of any mark, and no ticket made from the agent's secret for any mark, appears anywhere in the presentations or the public signals
  needles = numbers_of_the_marks_as_search_needles(the_world, world.agent_secrets[agent_index])
  found = find_needles_in_texts(needles, collect_every_text_that_a_scanner_must_search(first.presentation, signals))
  require_that(not found, "a number of a mark (or the agent's own ticket for a mark) appears in the presentation or the public signals", str(found))
  made_by_javascript = get_the_presentation_of_a0_at_b_made_by_javascript(the_world)
  found_in_the_javascript_presentation = find_needles_in_texts(needles, collect_every_text_that_a_scanner_must_search(made_by_javascript.presentation, []))
  require_that(not found_in_the_javascript_presentation, "a number of a mark appears in the JavaScript-made presentation", str(found_in_the_javascript_presentation))
  print(f"      none of the {len(needles)} numbers of the marks (tickets, challenges, leaves, scopes, and the agent's own ticket for each mark; decimal, hexadecimal and wire spellings) is in the "
        "Python-made or the JavaScript-made presentation, its decoded proof or the public signals")
  # (5) the scanner is able to find what it looks for (negative control)
  planted = copy.deepcopy(first.presentation)
  planted["challenge"] = encode_field_element_as_wire_text(parse_published_marks_list_text(the_world.bad_snapshot.published_marks_list_text).marks[0].ticket)
  require_that(find_needles_in_texts(needles, collect_every_text_that_a_scanner_must_search(planted, signals)) != [], "negative control failed: the scanner did not find a planted ticket")
  print("      negative control: the scanner finds a mark's ticket planted into a copy of the presentation")
  # (6) the proof is re-randomized: two proofs of ONE statement (same inputs) differ in the proof, and have the same public signals
  require_that(recorder.public_signals_of_every_call[0] == recorder.public_signals_of_every_call[1] and recorder.circuit_inputs_of_every_call[0] == recorder.circuit_inputs_of_every_call[1],
               "the two proofs were not of one statement (control)")
  require_that(first.presentation["proof"] != second.presentation["proof"], "two proofs of one statement are identical: the proof is not re-randomized")
  print("      two proofs of the same statement (same secret, scope, challenge and marks) differ: the proof is re-randomized and is not a function of the witness alone")
  judge_every_case_in_both_languages(the_world, [CaseToJudge("the presentation that the checks above looked at", first.presentation, POLICY_E, challenge, None)])
  evidence.update({"public_signals_count": len(signals), "needles_scanned": len(needles), "presentation_members": list(first.presentation)})


# ==========================================================================================================================================================================
# Check 5: (e)

def edit_the_marks_list_text(marks_list_text: str, how: str, index_of_the_mark: int) -> str:
  document = json.loads(marks_list_text)
  if how == "remove":
    del document["marks"][index_of_the_mark]
  elif how == "change_the_weight":
    document["marks"][index_of_the_mark]["weight"] = 1 if document["marks"][index_of_the_mark]["weight"] != 1 else 2
  elif how == "swap_two_marks":
    document["marks"][index_of_the_mark], document["marks"][index_of_the_mark + 1] = document["marks"][index_of_the_mark + 1], document["marks"][index_of_the_mark]
  else:
    raise AssertionError("unknown edit")
  return json.dumps(document, separators=(",", ":")) + "\n"


def check_5_e_a_marks_list_from_which_the_agents_bad_mark_was_left_out_fails_against_the_signed_root(the_world, evidence):
  world = the_world.world
  marks = parse_published_marks_list_text(the_world.bad_snapshot.published_marks_list_text).marks
  index_of_a1_shop_a = next(index for index, mark in enumerate(marks) if mark.ticket == the_world.marks_made["a1_shop_a"].ticket)
  text_of_the_list = the_world.bad_snapshot.published_marks_list_text
  alterations = {"a mark removed": edit_the_marks_list_text(text_of_the_list, "remove", index_of_a1_shop_a),
                 "a weight changed": edit_the_marks_list_text(text_of_the_list, "change_the_weight", index_of_a1_shop_a),
                 "two marks swapped": edit_the_marks_list_text(text_of_the_list, "swap_two_marks", 0)}
  expected = "published_marks_list_does_not_match_signed_root"
  for altered_text in alterations.values():
    require_python_prover_refuses(the_world, 1, POLICY_D, expected, published_marks_list_text=altered_text)
  outcomes = helpers.run_reputation_scenario_in_javascript(
    world, [make_a_javascript_prover_step_that_must_be_refused(the_world, description, 1, POLICY_D, published_marks_list_text=altered_text) for description, altered_text in alterations.items()])
  require_javascript_outcomes_are_refusals(outcomes, [expected] * len(alterations))
  print("      " + ", ".join(alterations) + f": refused by both provers with the genuine signed root ({expected}); A1 at D would otherwise be admitted (total 0)")
  # a second publisher, run by the agent: its own key and its list without the marks of A1 (and without the marks of the good list, which belong to another list)
  forger = world.make_another_mark_publisher_with_the_same_issuer_directory("forger_of_the_agent")
  forger.create_marks_list_if_absent(MarksListDefinition(helpers.BAD_MARKS_LIST_NAME, helpers.MARKS_TREE_DEPTH_OF_THE_SMALL_WORLD, "bad"))
  for name in ("a0_shop_a", "a0_shop_z", "a4_shop_a"):
    forger.accept_mark(helpers.BAD_MARKS_LIST_NAME, the_world.marks_made[name].mark_as_json)
  forged_snapshot = world.snapshot_of(helpers.BAD_MARKS_LIST_NAME, forger)
  require_that(forged_snapshot.signed_marks_root_record["root"] != the_world.bad_snapshot.signed_marks_root_record["root"], "the forged list has the same root as the genuine one (control)")
  # a signed root that the agent made itself is refused by the provers that trust the real publisher
  require_python_prover_refuses(the_world, 1, POLICY_D, "signed_marks_root_not_trusted", snapshot=forged_snapshot)
  outcomes = helpers.run_reputation_scenario_in_javascript(world, [make_a_javascript_prover_step_that_must_be_refused(the_world, "the agent's own root, real publisher trusted", 1, POLICY_D, snapshot=forged_snapshot)])
  require_javascript_outcomes_are_refusals(outcomes, ["signed_marks_root_not_trusted"])
  print("      a signed marks root made by the agent's own key is refused by both provers that trust the real publisher (signed_marks_root_not_trusted)")
  # the attack that survives the prover: the AGENT trusts its own mark publisher, so it can make a real proof over a list that omits its marks (A1 at B: total 0 there, admitted)
  forger_keys = [forger.publisher_public_key_hexadecimal]
  attack_by_python = make_a_presentation(the_world, "python", 1, POLICY_B, snapshot=forged_snapshot, trusted_mark_publisher_public_keys_hexadecimal=forger_keys)
  attack_by_javascript = make_a_presentation(the_world, "javascript", 1, POLICY_B, snapshot=forged_snapshot, trusted_mark_publisher_public_keys_hexadecimal=forger_keys)
  judge_every_case_in_both_languages(the_world, [
    CaseToJudge("control: the same presentation at a verifier that trusts the agent's publisher", attack_by_python.presentation, POLICY_B, attack_by_python.challenge, None,
                trusted_snapshots=[forged_snapshot], trusted_mark_publisher_public_keys_hexadecimal=forger_keys),
    CaseToJudge("the forged-list presentation (made by Python) at a verifier that trusts the real publisher", attack_by_python.presentation, POLICY_B, attack_by_python.challenge,
                "marks_root_not_trusted"),
    CaseToJudge("the forged-list presentation (made by JavaScript) at a verifier that trusts the real publisher", attack_by_javascript.presentation, POLICY_B, attack_by_javascript.challenge,
                "marks_root_not_trusted")])
  print("      A1 made REAL proofs (Python and JavaScript) over a list of its own publisher that omits its marks (admitted at B there, total 0): the verifier that trusts only the real publisher's "
        "roots refuses both (marks_root_not_trusted), while a verifier that trusted the agent's publisher would have accepted (control)")
  evidence["alterations_refused_by_both_provers"] = list(alterations)


# ==========================================================================================================================================================================
# Check 6: (f)

def check_6_f_a_duplicate_mark_for_one_ticket_counts_once(the_world, evidence):
  world = the_world.world
  publisher = world.mark_publisher
  summary_before = next(summary for summary in publisher.list_summaries() if summary.list_name == helpers.BAD_MARKS_LIST_NAME)
  original = the_world.marks_made["a4_shop_a"]
  again = publisher.accept_mark(helpers.BAD_MARKS_LIST_NAME, original.mark_as_json)
  require_that(again.mark_was_new is False and again.list_version == summary_before.list_version, "the identical mark again changed the list", str(again))
  heavier = world.make_signed_mark(SHOP_A, world.agent_secrets[4], 9, "chargeback", challenge=original.challenge)
  require_that(heavier.ticket == original.ticket and heavier.mark_as_json != original.mark_as_json, "the heavier mark is not another mark for the same ticket (control)")
  try:
    publisher.accept_mark(helpers.BAD_MARKS_LIST_NAME, heavier.mark_as_json)
  except MarkRefused as problem:
    require_that(problem.reason_code == "mark_ticket_already_has_an_active_mark", "a heavier mark for one ticket was refused for another reason", problem.reason_code)
  else:
    raise AssertionError("the publisher took a second active mark for one ticket")
  summary_after = next(summary for summary in publisher.list_summaries() if summary.list_name == helpers.BAD_MARKS_LIST_NAME)
  require_that(summary_after == summary_before, "the list changed although only a duplicate and a refused mark were offered", f"{summary_before} versus {summary_after}")
  published_text = publisher.get_published_marks_list_text(helpers.BAD_MARKS_LIST_NAME)
  require_that(published_text.count(encode_field_element_as_wire_text(original.ticket)) == 1, "the ticket is not in the published list exactly once")
  print("      the publisher: the identical mark again changes nothing (same version, same count); a heavier mark for the same ticket is refused (mark_ticket_already_has_an_active_mark); "
        "the ticket is in the published list once")
  # the agent's total is its weight once: admitted at refuse_at 5 (total 4), refused at 4, in both languages
  policy_refusing_at_5 = Policy("A5", helpers.VERIFIER_ORIGIN_SHOP_B, (SHOP_A,), 5)
  policy_refusing_at_4 = Policy("A4", helpers.VERIFIER_ORIGIN_SHOP_B, (SHOP_A,), 4)
  require_that(total_weight_in_python(the_world, 4, policy_refusing_at_5) == 4, "the total of A4 is not 4 (hand-written: one mark of weight 4)")
  admitted_by_python = make_a_presentation(the_world, "python", 4, policy_refusing_at_5)
  admitted_by_javascript = make_a_presentation(the_world, "javascript", 4, policy_refusing_at_5)
  judge_every_case_in_both_languages(the_world, [
    CaseToJudge("A4 (one mark of weight 4, offered three times) at refuse_at 5, made by Python", admitted_by_python.presentation, policy_refusing_at_5, admitted_by_python.challenge, None),
    CaseToJudge("the same, made by JavaScript", admitted_by_javascript.presentation, policy_refusing_at_5, admitted_by_javascript.challenge, None)])
  require_python_prover_refuses(the_world, 4, policy_refusing_at_4, REFUSED_BECAUSE_THE_MARKS_REACH_THE_LIMIT)
  outcomes = helpers.run_reputation_scenario_in_javascript(world, [make_a_javascript_prover_step_that_must_be_refused(the_world, "A4 at refuse_at 4", 4, policy_refusing_at_4)])
  require_javascript_outcomes_are_refusals(outcomes, [REFUSED_BECAUSE_THE_MARKS_REACH_THE_LIMIT])
  print("      A4's total is 4, not 8 or 13: admitted at refuse_at 5 (real proofs by both provers, accepted by both verifiers) and refused at refuse_at 4 (both provers)")
  evidence["list_version_unchanged_by_the_duplicate_and_the_refused_mark"] = summary_before.list_version


# ==========================================================================================================================================================================
# Check 7: (g)

def check_7_g_good_marks_cannot_offset_bad_ones(the_world, evidence):
  world = the_world.world
  publisher = world.mark_publisher
  good_mark = the_world.marks_made["a1_good_shop_c"]
  bad_mark = the_world.marks_made["a1_shop_a"]
  for list_name, mark in ((helpers.BAD_MARKS_LIST_NAME, good_mark), (helpers.GOOD_MARKS_LIST_NAME, bad_mark)):
    try:
      publisher.accept_mark(list_name, mark.mark_as_json)
    except MarkRefused as problem:
      require_that(problem.reason_code == "reason_not_for_this_list", f"a mark of the wrong kind on {list_name} was refused for another reason", problem.reason_code)
    else:
      raise AssertionError(f"the publisher took a mark of the wrong kind on {list_name}")
  print("      the publisher refuses a good reason on the bad list and a bad reason on the good list (reason_not_for_this_list)")
  # A1 has a good mark of weight 20 on the good list; its total on the BAD list is unchanged (4), so it is still refused at B
  require_that(total_weight_in_python(the_world, 1, POLICY_B) == 4, "the total of A1 at B is not 4 although it has a good mark of weight 20")
  require_python_prover_refuses(the_world, 1, POLICY_B, REFUSED_BECAUSE_THE_MARKS_REACH_THE_LIMIT)
  outcomes = helpers.run_reputation_scenario_in_javascript(world, [make_a_javascript_prover_step_that_must_be_refused(the_world, "A1 at B with a good mark of weight 20", 1, POLICY_B)])
  require_javascript_outcomes_are_refusals(outcomes, [REFUSED_BECAUSE_THE_MARKS_REACH_THE_LIMIT])
  print("      A1's good mark (weight 20, good list) does not lower its total on the bad list: still 4, still refused at B by both provers")
  # a presentation over the GOOD list: refused at a relying party that names the bad list
  policy_for_the_good_list = Policy("G", helpers.VERIFIER_ORIGIN_SHOP_B, (SHOP_C,), 21)
  over_the_good_list = make_a_presentation(the_world, "python", 1, policy_for_the_good_list, snapshot=the_world.good_snapshot)
  rewritten = copy.deepcopy(over_the_good_list.presentation)
  rewritten["marks_list"] = helpers.BAD_MARKS_LIST_NAME
  judge_every_case_in_both_languages(the_world, [
    CaseToJudge("control: a verifier that names the good list accepts it", over_the_good_list.presentation, policy_for_the_good_list, over_the_good_list.challenge, None,
                trusted_snapshots=[the_world.good_snapshot], marks_list_name=helpers.GOOD_MARKS_LIST_NAME),
    CaseToJudge("a verifier that names the bad list refuses a presentation over the good list", over_the_good_list.presentation, policy_for_the_good_list, over_the_good_list.challenge,
                "marks_list_mismatch", trusted_snapshots=[the_world.bad_snapshot, the_world.good_snapshot]),
    CaseToJudge("the same with its marks_list member rewritten to the bad list's name", rewritten, policy_for_the_good_list, over_the_good_list.challenge, "marks_root_not_trusted",
                trusted_snapshots=[the_world.bad_snapshot]),
    # the trusted roots of BOTH lists are held: a root is trusted for the list it was signed for and for no other, so the good list's root cannot stand in for a root of the bad list
    CaseToJudge("the same at a verifier that trusts the signed roots of both lists", rewritten, policy_for_the_good_list, over_the_good_list.challenge, "marks_root_not_trusted",
                trusted_snapshots=[the_world.bad_snapshot, the_world.good_snapshot])])
  print("      a presentation over the good list is refused by both verifiers at a relying party that names the bad list (marks_list_mismatch; rewritten, marks_root_not_trusted, also when the "
        "verifier holds the signed roots of both lists), and accepted at one that names the good list (control)")


# ==========================================================================================================================================================================
# Check 8: the last clause of RC-23

def check_8_weights_outside_their_range_and_a_sum_that_would_wrap(the_world, evidence):
  world = the_world.world
  valid_mark = the_world.marks_made["a0_shop_a"].mark_as_json
  weights_and_whether_the_mark_reader_must_reject_them = [(256, True), (-1, True), (1.5, True), ("3", True), (True, True), (None, True), (2 ** 64, True), (0, False), (1, False), (255, False)]
  steps = [{"name": f"parse weight {weight!r}", "action": "parse_mark", "mark": dict(valid_mark, weight=weight)} for weight, _must_reject in weights_and_whether_the_mark_reader_must_reject_them]
  outcomes = helpers.run_reputation_scenario_in_javascript(world, steps)
  for (weight, must_reject), outcome in zip(weights_and_whether_the_mark_reader_must_reject_them, outcomes):
    try:
      parse_one_reputation_mark_from_a_json_value_strictly(dict(valid_mark, weight=weight))
      python_rejected = False
    except MarkError:
      python_rejected = True
    require_that(python_rejected == must_reject, f"the Python mark reader gave the wrong verdict for weight {weight!r}", f"rejected={python_rejected}")
    require_that((outcome["ok"] is False) == must_reject, f"the JavaScript mark reader gave the wrong verdict for weight {weight!r}", str(outcome))
  print("      both mark readers reject the weights " + ", ".join(repr(weight) for weight, must_reject in weights_and_whether_the_mark_reader_must_reject_them if must_reject)
        + " and accept " + ", ".join(repr(weight) for weight, must_reject in weights_and_whether_the_mark_reader_must_reject_them if not must_reject))
  # signing refuses a weight outside 0..255 in both languages
  fields_of_a_mark_of_weight_256 = {"ticket_wire_text": valid_mark["ticket"], "scope_text": valid_mark["scope"], "challenge_wire_text": valid_mark["challenge"], "weight": 256, "reason": "spam",
                                    "issuer_origin_text": SHOP_A, "expires_date_text": helpers.EXPIRES_DATE_TEXT_OF_THE_TEST_MARKS}
  sign_outcome = helpers.run_reputation_scenario_in_javascript(
    world, [{"name": "sign weight 256", "action": "sign_mark", "issuer_private_key_pem": world.issuer_private_key_pem_by_origin[SHOP_A], "fields": fields_of_a_mark_of_weight_256}])[0]
  require_that(sign_outcome["ok"] is False, "the JavaScript signer made a mark of weight 256", str(sign_outcome))
  try:
    sign_reputation_mark_of_one_visit_as_a_json_object(world.issuer_private_key_pem_by_origin[SHOP_A], **fields_of_a_mark_of_weight_256)
  except (ValueError, MarkError):
    pass
  else:
    raise AssertionError("the Python signer made a mark of weight 256")
  # the publisher: a weight of 0 or above the list's maximum, and a malformed weight
  small_list_name = "https://registrar.example/marks/bad-small"
  world.mark_publisher.create_marks_list_if_absent(MarksListDefinition(small_list_name, helpers.MARKS_TREE_DEPTH_OF_THE_SMALL_WORLD, "bad", maximum_weight_of_one_mark=10))
  for description, weight, list_name in (("weight 0", 0, helpers.BAD_MARKS_LIST_NAME), ("weight 11 on a list whose maximum is 10", 11, small_list_name)):
    made = world.make_signed_mark(SHOP_A, world.agent_secrets[5], weight, "spam")
    try:
      world.mark_publisher.accept_mark(list_name, made.mark_as_json)
    except MarkRefused as problem:
      require_that(problem.reason_code == "weight_not_allowed", f"the publisher refused {description} for another reason", problem.reason_code)
    else:
      raise AssertionError(f"the publisher took {description}")
  try:
    world.mark_publisher.accept_mark(helpers.BAD_MARKS_LIST_NAME, dict(valid_mark, weight=256))
  except MarkRefused as problem:
    require_that(problem.reason_code == "mark_malformed", "the publisher refused a hand-made weight of 256 for another reason", problem.reason_code)
  else:
    raise AssertionError("the publisher took a mark of weight 256")
  print("      both signers refuse weight 256; the publisher refuses weight 0 and weight 11 on a list whose maximum is 10 (weight_not_allowed) and a hand-made weight of 256 (mark_malformed)")
  # refuse_at: values that the library refuses, in both provers; the largest accepted (4095) and the smallest (1) give real proofs
  values_that_are_refused = [0, -1, 4096, True, 2.5, "3", None]
  policy_template = Policy("R", helpers.VERIFIER_ORIGIN_SHOP_B, (SHOP_A,), 3)
  for value in values_that_are_refused:
    require_python_prover_refuses(the_world, 2, policy_template._replace(refuse_at=value), "reputation_policy_invalid")
  outcomes = helpers.run_reputation_scenario_in_javascript(
    world, [make_a_javascript_prover_step_that_must_be_refused(the_world, f"refuse_at {value!r}", 2, policy_template._replace(refuse_at=value)) for value in values_that_are_refused])
  require_javascript_outcomes_are_refusals(outcomes, ["reputation_policy_invalid"] * len(values_that_are_refused))
  largest = compute_the_largest_refuse_at_that_the_circuit_accepts(helpers.MARKS_TREE_DEPTH_OF_THE_SMALL_WORLD)
  require_that(largest == 4095, "the largest refuse_at of the 16-marks circuit is not 2^12 - 1", str(largest))
  at_the_largest = make_a_presentation(the_world, "python", 2, policy_template._replace(refuse_at=largest))
  at_the_smallest = make_a_presentation(the_world, "javascript", 2, policy_template._replace(refuse_at=1))
  judge_every_case_in_both_languages(the_world, [
    CaseToJudge(f"A2 at refuse_at {largest} (the largest), made by Python", at_the_largest.presentation, policy_template._replace(refuse_at=largest), at_the_largest.challenge, None),
    CaseToJudge("A2 at refuse_at 1 (the smallest), made by JavaScript", at_the_smallest.presentation, policy_template._replace(refuse_at=1), at_the_smallest.challenge, None)])
  print(f"      both provers refuse refuse_at {values_that_are_refused} (reputation_policy_invalid); real proofs at refuse_at {largest} (made by Python) and 1 (made by JavaScript) are accepted by both verifiers")
  # the sum cannot wrap: every place of the tree at the maximum weight is within the largest refuse_at, and far below the field prime
  for marks_tree_depth in (4, 6):
    largest_possible_total = (1 << marks_tree_depth) * MAXIMUM_WEIGHT_OF_ONE_MARK
    require_that(largest_possible_total <= compute_the_largest_refuse_at_that_the_circuit_accepts(marks_tree_depth) and largest_possible_total < BN254_SCALAR_FIELD_PRIME // (1 << 200),
                 f"the largest possible total at {1 << marks_tree_depth} marks is not safely within the range of the comparison and far below the field", str(largest_possible_total))
  print(f"      the largest possible totals (16 x 255 = {16 * 255}, 64 x 255 = {64 * 255}) are within the largest refuse_at of each capacity ({compute_the_largest_refuse_at_that_the_circuit_accepts(4)}, "
        f"{compute_the_largest_refuse_at_that_the_circuit_accepts(6)}) and below 2^14, far below the field prime")
  evidence["refuse_at_values_refused"] = [repr(value) for value in values_that_are_refused]
  evidence["largest_refuse_at_at_16_marks"] = largest


# ==========================================================================================================================================================================

# The checks in their order, each as (description, function(the_world, evidence)); the gate runs them in this order, and tools/mutation_checks_of_the_phase_4_gates.py runs the first
# checks against deliberately broken copies of the library.
CHECKS = [
  ("(a) the owner of a bad mark cannot make a presentation that meets the policy -- both provers refuse, and a lenient presentation does not fit a stricter policy",
   check_1_a_the_owner_of_a_bad_mark_cannot_make_a_presentation_that_meets_the_policy),
  ("(b) other agents can -- agents with no marks, or with marks below the limit, are admitted: real proofs in both languages, accepted by both verifiers",
   check_2_b_other_agents_can),
  ("(c) two relying parties with different policies get different outcomes from one list -- a matrix of six, hand-written totals, scopes that do not travel",
   check_3_c_two_relying_parties_with_different_policies_get_different_outcomes_from_one_list),
  ("(d) the presentation reveals neither the marks nor which of them are the agent's -- 14 public signals equal to values computed without any mark, no mark number anywhere",
   check_4_d_the_presentation_reveals_neither_the_marks_nor_which_are_the_agents),
  ("(e) a marks list from which the agent's bad mark was left out fails against the signed root -- altered lists, a root of the agent's own, a publisher that the verifier does not trust",
   check_5_e_a_marks_list_from_which_the_agents_bad_mark_was_left_out_fails_against_the_signed_root),
  ("(f) a duplicate mark for one ticket counts once -- the publisher refuses a second mark, the agent's total is its weight once",
   check_6_f_a_duplicate_mark_for_one_ticket_counts_once),
  ("(g) good marks cannot offset bad ones -- separate lists, the publisher keeps them apart, a presentation over the good list does not serve a policy on the bad list",
   check_7_g_good_marks_cannot_offset_bad_ones),
  ("the last clause of RC-23 -- weights outside 0 to 255, refuse_at outside its range and a sum that would wrap are rejected",
   check_8_weights_outside_their_range_and_a_sum_that_would_wrap)]
if len(CHECKS) != NUMBER_OF_CHECKS:
  raise AssertionError("the list of checks and NUMBER_OF_CHECKS disagree")


def make_a_check_that_is_called_with_the_evidence_first_and_the_shared_material_second(check_that_takes_the_world_first):
  """The mutation tool and this gate's main() call check(evidence, shared_material); the checks above read more naturally with the world first."""
  return lambda evidence, material: check_that_takes_the_world_first(material, evidence)


CHECKS = [(description, make_a_check_that_is_called_with_the_evidence_first_and_the_shared_material_second(check)) for description, check in CHECKS]


def build_shared_material() -> TheWorld:
  """The world that the checks share (the mutation tool, tools/mutation_checks_of_the_phase_4_gates.py, calls this and then check(evidence, material) for the first checks)."""
  return build_the_world_with_its_marks_through_the_real_intake()


def main() -> None:
  started = time.monotonic()
  evidence: Dict[str, Any] = {"world_seed_text": WORLD_SEED_TEXT, "checks": {}}
  print("building the world: the real Mark Publisher with a bad list and a good list, three issuers with their own keys, seven marks through the real signed intake ...")
  the_world = build_shared_material()
  counts = {"bad_list": the_world.bad_snapshot.signed_marks_root_record["mark_count"], "good_list": the_world.good_snapshot.signed_marks_root_record["mark_count"]}
  require_that(counts == {"bad_list": 5, "good_list": 2}, "the world does not hold the 5 bad marks and 2 good marks that the header describes", str(counts))
  evidence["marks_in_the_world"] = counts
  for check_index, (description, check) in enumerate(CHECKS, start=1):
    print_check_banner(check_index, NUMBER_OF_CHECKS, description)
    evidence_of_this_check: Dict[str, Any] = {}
    check_started = time.monotonic()
    check(evidence_of_this_check, the_world)
    evidence_of_this_check["seconds"] = round(time.monotonic() - check_started, 1)
    evidence["checks"][str(check_index)] = evidence_of_this_check
    print(f"      PASS ({evidence_of_this_check['seconds']} s)")
  evidence["seconds_whole_gate"] = round(time.monotonic() - started, 1)
  toolchain.write_evidence_json("phase_c4_2_r8_rc23_named_tests", evidence)
  print(f"      whole gate {evidence['seconds_whole_gate']} s")
  print("\n=== ALL PHASE 4 R8 RC-23 NAMED TESTS (C4.2) CHECKS PASS ===")


if __name__ == "__main__":
  main()
