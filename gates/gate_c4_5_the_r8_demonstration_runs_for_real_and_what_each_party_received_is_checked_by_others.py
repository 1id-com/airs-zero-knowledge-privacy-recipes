"""Phase 4 gate C4.5: the demonstration program of R8 "Invisible Reputation" (RC-05) -- the worked example of Appendix A of the draft, run for real.

The program (tools/demonstration_r8_a_robot_is_marked_at_shop_a_and_refused_at_shop_b.py) is the COMPONENT under test and is run exactly as a user runs it, as a child process: the gate
never imports it and never calls what it calls. What the program prints and records is then judged by people other than the program: the library's own public verifiers (in Python AND in
JavaScript), hand-written computations of tickets, and text searches for the values that must never leave a robot.

  1. THE PROGRAM RUNS: GATED -- exit status 0, nothing on the error output, the seven steps in order, the three acceptances, the refusal of robot 1 at shop B for the reason that the
     specification names, and `make -n demo` names the program. The output is saved as evidence/phase_c4_5_demonstration_output.txt (RC-05: "show real output").
  2. THE STORY HAPPENED, JUDGED AGAIN BY THE LIBRARY: GATED -- the three presentations that the shops received are accepted again by the Python verifier AND by the JavaScript verifier
     (real proofs; the roots, the list and the clock are the program's own); two controls (the same presentation shown at the other shop, and a ticket with one digit changed) are refused with
     the codes that the specification names; the mark that shop A left is signed by shop A and by nobody else, carries the ticket, scope and challenge that shop A kept, is the only mark on
     the published list, and the signed marks root covers exactly that list; with the secrets (from the private notes) the gate works out by hand which robot made which presentation: robot 1
     visited shop A only, robot 2 visited both, and only robot 1 owns the mark.
  3. NOTHING THAT IDENTIFIES A ROBOT REACHED A PARTY THAT SHOULD NOT HAVE IT: GATED -- no secret, list entry (commitment) or canonical identifier of either robot in the program's output,
     in what the two shops received, in what the Mark Publisher received, or in the transcript outside the two public sections; and the List Publisher received no visit (no ticket, challenge,
     scope, shop, reason or signature). The scanner is shown to find a planted value of each kind (a scan that cannot find anything proves nothing).
  4. WHAT THE TWO SHOPS CAN COMPARE: GATED -- computed here from the raw records, not read from the program's summary: the only values that both shops received are public ones (the
     policy, the recipe, the list names and the two roots), every value that belongs to one visit (scope, challenge, ticket, proof) is held by one shop only, and the planted-value control
     shows the comparison would see a shared ticket.
  5. APPENDIX A OF THE DRAFT AGAINST THE REAL OUTPUT: GATED -- the two JSON examples of Appendix A are taken from the draft (when the draft is next to this project; otherwise from the stored
     copy in vectors/) and compared member by member with what the program really made; the differences must be EXACTLY the known ones (listed in this file with their explanation), so a new
     difference, or a known difference that has gone, fails the gate. The list is saved as evidence/phase_c4_5_appendix_a_diff_list.md for the author. REPORTED, not gated: whether the draft
     was present, and what the author decides to do about each difference.

The demonstration is in Python only; a JavaScript demonstration (RC-05 allows "or equivalent") is not built: the JavaScript verifier is used here to judge what Python made.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, NamedTuple, Optional, Sequence, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "python"))
sys.path.insert(0, str(PROJECT_ROOT / "tools"))
import dev_toolchain as toolchain  # noqa: E402
import phase4_gate_helpers as helpers  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.hash_uses_with_domain_separation_labels import compute_interaction_ticket  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.mark_signatures_and_issuer_key_directories import mark_is_signed_by_one_of_the_issuers_public_keys  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.protocol_conventions_and_encodings import (convert_text_to_field_element_by_purpose, decode_field_element_from_wire_text,  # noqa: E402
                                                                                         encode_field_element_as_wire_text)
from airs_zero_knowledge_privacy_recipes.core.reputation_marks_and_published_marks_lists import (compute_root_of_the_marks_tree_of_marks,  # noqa: E402
                                                                                                 find_the_marks_of_a_list_that_are_owned_by_the_holder_of_this_secret,
                                                                                                 parse_one_reputation_mark_from_a_json_value_strictly, parse_published_marks_list_text)
from airs_zero_knowledge_privacy_recipes.core.signed_marks_root_records import trust_signed_marks_root  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.signed_root_records import trust_signed_list_roots  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.single_use_challenge_registry import SingleUseChallengeRegistryHeldInProcessMemory  # noqa: E402

NUMBER_OF_CHECKS = 5
PROGRAM_PATH_RELATIVE_TO_THE_PROJECT = Path("tools") / "demonstration_r8_a_robot_is_marked_at_shop_a_and_refused_at_shop_b.py"
SECONDS_AFTER_WHICH_THE_PROGRAM_IS_CALLED_HUNG = 900
SECONDS_AFTER_WHICH_THE_JAVASCRIPT_VERIFIERS_ARE_CALLED_HUNG = 900
SHOP_A_ORIGIN = "https://shop-a.example"
SHOP_B_ORIGIN = "https://shop-b.example"
REASON_CODE_THAT_THE_SPECIFICATION_NAMES_FOR_A_ROBOT_WHOSE_MARKS_REACH_THE_REFUSAL_WEIGHT = "agent_marks_reach_the_refusal_weight"
WEIGHT_OF_THE_MARK_THAT_SHOP_A_LEAVES = 3
REASON_OF_THE_MARK_THAT_SHOP_A_LEAVES = "payment-fraud"
OUTPUT_FILE_OF_THE_DEMONSTRATION = PROJECT_ROOT / "evidence" / "phase_c4_5_demonstration_output.txt"
DIFF_LIST_FILE_FOR_THE_AUTHOR = PROJECT_ROOT / "evidence" / "phase_c4_5_appendix_a_diff_list.md"
APPENDIX_A_VECTOR_FILE = PROJECT_ROOT / "vectors" / "draft_appendix_a_examples_as_of_draft_00_2026_12_15.json"
DRAFT_FILE_NEXT_TO_THIS_PROJECT = PROJECT_ROOT.parent / "draft-drake-agent-identity-privacy-00.txt"
ENVIRONMENT_VARIABLE_THAT_REFRESHES_THE_APPENDIX_A_VECTOR = "AZPR_REFRESH_APPENDIX_A_VECTOR"


def print_check_banner(check_index, check_count, description):
  print(f"[{check_index}/{check_count}] {description} ...")


def require_that(condition, description_of_what_must_hold, details=""):
  if not condition:
    raise AssertionError(f"{description_of_what_must_hold} {details}".strip())


# ==========================================================================================================================================================================
# The shared material: ONE run of the program (about 30 s, three real proofs), read back by every check

class Material(NamedTuple):
  exit_status: int
  output_text: str
  error_text: str
  seconds: float
  transcript: Optional[Dict[str, Any]]
  private_notes: Optional[Dict[str, Any]]


def turn_what_a_timed_out_process_wrote_into_text(value: Any) -> str:
  if value is None:
    return ""
  return value.decode("utf-8", "replace") if isinstance(value, bytes) else str(value)


def build_shared_material() -> Material:
  """Runs the program once as a user would, asking for its transcript and (for this gate only) its private notes. A failure of the program is NOT raised here: check 1 reports it."""
  with tempfile.TemporaryDirectory(prefix="airs_zkpr_c4_5_") as directory_text:
    transcript_path = Path(directory_text) / "transcript.json"
    private_notes_path = Path(directory_text) / "private_notes.json"
    started = time.monotonic()
    try:
      completed = subprocess.run([sys.executable, "-u", str(PROJECT_ROOT / PROGRAM_PATH_RELATIVE_TO_THE_PROJECT), "--transcript-json", str(transcript_path),
                                  "--private-notes-for-the-gate-json", str(private_notes_path)],
                                 capture_output=True, text=True, timeout=SECONDS_AFTER_WHICH_THE_PROGRAM_IS_CALLED_HUNG, cwd=PROJECT_ROOT)
      exit_status, output_text, error_text = completed.returncode, completed.stdout, completed.stderr
    except subprocess.TimeoutExpired as expired:
      exit_status = -1
      output_text = turn_what_a_timed_out_process_wrote_into_text(expired.stdout)
      error_text = turn_what_a_timed_out_process_wrote_into_text(expired.stderr) + f"\nthe program was stopped after {SECONDS_AFTER_WHICH_THE_PROGRAM_IS_CALLED_HUNG} s"
    seconds = time.monotonic() - started
    transcript = json.loads(transcript_path.read_text(encoding="utf-8")) if transcript_path.is_file() else None
    private_notes = json.loads(private_notes_path.read_text(encoding="utf-8")) if private_notes_path.is_file() else None
  return Material(exit_status, output_text, error_text, seconds, transcript, private_notes)


def require_the_material_of_a_finished_run(material: Material) -> Tuple[Dict[str, Any], Dict[str, Any]]:
  """The transcript and the private notes, or a failure that says that the program did not finish (check 1 says why)."""
  require_that(material.transcript is not None and material.private_notes is not None,
               "the program left no transcript or no private notes (it did not finish: see check 1)", f"exit status {material.exit_status}")
  return material.transcript, material.private_notes


def list_the_presentations_that_a_shop_received(received_records_of_a_shop: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
  return [record for record in received_records_of_a_shop if record["kind"] == "a_presentation_was_received"]


def list_the_challenges_that_a_shop_sent(received_records_of_a_shop: Sequence[Dict[str, Any]]) -> List[str]:
  return [record["challenge"] for record in received_records_of_a_shop if record["kind"] == "a_challenge_was_sent_to_a_visitor"]


# ==========================================================================================================================================================================
# Check 1: the program runs

def check_1_the_program_runs_to_the_end_and_tells_the_story_in_order(material: Material, evidence: Dict[str, Any]) -> None:
  end_of_the_output = material.output_text[-700:]
  require_that(material.exit_status == 0, "the demonstration program did not finish with exit status 0",
               f"(exit status {material.exit_status}; end of its output: {end_of_the_output!r}; end of its error output: {material.error_text[-500:]!r})")
  require_that(material.error_text.strip() == "", "the demonstration program wrote to its error output", repr(material.error_text[-500:]))
  require_that(material.transcript is not None and material.private_notes is not None, "the program did not write the transcript and the private notes that were asked for")
  positions_of_the_steps = [material.output_text.find(f"STEP {step_number}.  ") for step_number in range(1, 8)]
  require_that(all(position >= 0 for position in positions_of_the_steps) and positions_of_the_steps == sorted(positions_of_the_steps),
               "the seven steps are not all in the output, in order", str(positions_of_the_steps))
  number_of_acceptances = material.output_text.count("ACCEPTED")
  require_that(number_of_acceptances == 3, "the output does not show exactly three acceptances (robot 1 at shop A, robot 2 at shop B, robot 2 at shop A)", f"found {number_of_acceptances}")
  require_that(REASON_CODE_THAT_THE_SPECIFICATION_NAMES_FOR_A_ROBOT_WHOSE_MARKS_REACH_THE_REFUSAL_WEIGHT in material.output_text,
               "the output does not show the refusal of robot 1 at shop B with the reason that the specification names")
  require_that("RESULT: robot 1 was let in at shop A, marked there (weight 3), and could not make a proof for shop B; robot 2, with no marks, was let in at both shops." in material.output_text,
               "the output does not end with the RESULT sentence of the story")
  require_that(material.transcript["reason_code_when_robot_1_tried_to_prove_for_shop_b"] == REASON_CODE_THAT_THE_SPECIFICATION_NAMES_FOR_A_ROBOT_WHOSE_MARKS_REACH_THE_REFUSAL_WEIGHT,
               "the transcript names another reason for the refusal of robot 1 at shop B")
  OUTPUT_FILE_OF_THE_DEMONSTRATION.parent.mkdir(parents=True, exist_ok=True)
  OUTPUT_FILE_OF_THE_DEMONSTRATION.write_text(material.output_text, encoding="utf-8")
  made_for_the_user = subprocess.run(["make", "-n", "demo"], cwd=PROJECT_ROOT, capture_output=True, text=True, timeout=120)
  require_that(made_for_the_user.returncode == 0 and PROGRAM_PATH_RELATIVE_TO_THE_PROJECT.name in made_for_the_user.stdout,
               "`make -n demo` does not name the demonstration program", f"(exit {made_for_the_user.returncode}; {made_for_the_user.stdout[-300:]!r} {made_for_the_user.stderr[-300:]!r})")
  print(f"      the program finished in {material.seconds:.1f} s: exit 0, empty error output, 7 steps in order, 3 acceptances, the named refusal; output saved to {OUTPUT_FILE_OF_THE_DEMONSTRATION.name}; "
        f"`make -n demo` names it")
  evidence["program_seconds"] = round(material.seconds, 1)
  evidence["output_lines"] = len(material.output_text.splitlines())
  evidence["output_sha256"] = hashlib.sha256(material.output_text.encode("utf-8")).hexdigest()


# ==========================================================================================================================================================================
# Check 2: the story happened -- judged again by the library in both languages, and attributed by hand

def work_out_the_ticket_that_a_secret_gives_for_a_scope_and_a_challenge(secret_scalar: int, scope_text: str, challenge_wire_text: str) -> str:
  return encode_field_element_as_wire_text(compute_interaction_ticket(convert_text_to_field_element_by_purpose("scope", scope_text), secret_scalar,
                                                                      decode_field_element_from_wire_text(challenge_wire_text)))


def change_the_last_hexadecimal_digit_of_a_wire_text(wire_text: str) -> str:
  last_digit = int(wire_text[-1], 16)
  return wire_text[:-1] + format(last_digit ^ 1, "x")


class JudgedPresentation(NamedTuple):
  name: str
  shop_origin: str
  presentation: Dict[str, Any]
  expected_challenge_wire_text: str
  kept_ticket_wire_text: Optional[str]


def run_the_javascript_verifiers(transcript: Dict[str, Any], steps: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
  request = {"trusted_list_publisher_public_keys_hexadecimal": [transcript["list_publisher_public_key_hexadecimal"]],
             "trusted_mark_publisher_public_keys_hexadecimal": [transcript["mark_publisher_public_key_hexadecimal"]],
             "trusted_signed_list_root_records": [transcript["the_signed_list_root_record_that_the_robots_used"]], "trusted_signed_marks_root_records": [], "steps": list(steps)}
  completed = subprocess.run(["node", str(helpers.JAVASCRIPT_REPUTATION_SCENARIO_DRIVER_PATH)], input=json.dumps(request), capture_output=True, text=True,
                             timeout=SECONDS_AFTER_WHICH_THE_JAVASCRIPT_VERIFIERS_ARE_CALLED_HUNG, cwd=PROJECT_ROOT)
  require_that(completed.returncode == 0 and completed.stdout.strip() != "", "the JavaScript scenario driver failed", f"(exit {completed.returncode}; {completed.stderr[-600:]!r})")
  reply = json.loads(completed.stdout)
  require_that(reply.get("ok") is True and len(reply["steps"]) == len(steps), "the JavaScript scenario driver did not answer every step", str(reply)[:500])
  return reply["steps"]


def check_2_the_story_is_confirmed_by_the_library_in_both_languages_and_by_hand(material: Material, evidence: Dict[str, Any]) -> None:
  transcript, private_notes = require_the_material_of_a_finished_run(material)
  policy = transcript["policy_of_both_shops"]
  finished_at = transcript["finished_at_unix_seconds"]
  mark_publisher_key = transcript["mark_publisher_public_key_hexadecimal"]
  list_record = transcript["the_signed_list_root_record_that_the_robots_used"]
  marks_record_before = transcript["the_signed_marks_root_record_before_the_mark"]
  marks_record_after = transcript["the_signed_marks_root_record_after_the_mark"]
  trusted_list_roots = trust_signed_list_roots([list_record], [transcript["list_publisher_public_key_hexadecimal"]])
  marks_records_by_root = {record["root"]: record for record in (marks_record_before, marks_record_after)}
  require_that(len(marks_records_by_root) == 2, "the marks root did not change when the mark was left")

  presentations_of_shop_a = list_the_presentations_that_a_shop_received(transcript["received_by_shop_a"])
  presentations_of_shop_b = list_the_presentations_that_a_shop_received(transcript["received_by_shop_b"])
  require_that((len(presentations_of_shop_a), len(presentations_of_shop_b)) == (2, 1), "shop A should have received 2 presentations and shop B 1", f"{len(presentations_of_shop_a)} {len(presentations_of_shop_b)}")
  judged = [JudgedPresentation(f"presentation {position} that shop A received", SHOP_A_ORIGIN, record["presentation"], record["challenge_it_answers"], record["kept_ticket"])
            for position, record in enumerate(presentations_of_shop_a, start=1)]
  judged += [JudgedPresentation("the presentation that shop B received", SHOP_B_ORIGIN, record["presentation"], record["challenge_it_answers"], record["kept_ticket"]) for record in presentations_of_shop_b]
  for one in judged:
    require_that(one.presentation["marks_root"] in marks_records_by_root, f"{one.name} names a marks root that is neither the one before nor the one after the mark")

  # ---- the controls: the first presentation of shop A shown at shop B (single fault: the scope) and with one digit of the ticket changed (single fault: the proof)
  first_of_shop_a = judged[0]
  replayed_at_shop_b = dict(first_of_shop_a.presentation)
  changed_ticket = dict(first_of_shop_a.presentation)
  changed_ticket["ticket"] = change_the_last_hexadecimal_digit_of_a_wire_text(changed_ticket["ticket"])
  controls = [("control: the presentation that shop A received, shown at shop B", SHOP_B_ORIGIN, replayed_at_shop_b, first_of_shop_a.expected_challenge_wire_text, "scope_mismatch"),
              ("control: the same presentation with one digit of its ticket changed, at shop A", SHOP_A_ORIGIN, changed_ticket, first_of_shop_a.expected_challenge_wire_text, "proof_invalid")]

  # ---- Python judges every presentation and every control, each time with a challenge registry of its own and the program's own clock
  recipe_module = helpers.load_python_r8_module()
  verdicts_of_python: List[Tuple[bool, Optional[str], Optional[str]]] = []
  for name, origin, presentation, expected_challenge in ([(one.name, one.shop_origin, one.presentation, one.expected_challenge_wire_text) for one in judged]
                                                          + [(control[0], control[1], control[2], control[3]) for control in controls]):
    trusted_marks_root = trust_signed_marks_root(marks_records_by_root[presentation["marks_root"]], [mark_publisher_key])
    result = recipe_module.verify_invisible_reputation_presentation(
      presentation=presentation, relying_party_origin=origin, period_text=transcript["period_text"], expected_challenge=expected_challenge, trusted_issuers=policy["trusted_issuers"],
      refuse_at=policy["refuse_at"], marks_list_name=transcript["marks_list_name"], trusted_signed_list_roots=trusted_list_roots, trusted_signed_marks_roots=[trusted_marks_root],
      mark_capacity=policy["mark_capacity"], minimum_list_size=policy["minimum_list_size"], challenge_registry=SingleUseChallengeRegistryHeldInProcessMemory(), now_unix_seconds=finished_at)
    verdicts_of_python.append((result.is_valid, result.reason_for_rejection, result.ticket))

  # ---- JavaScript judges the same ones
  steps = []
  for index, (name, origin, presentation, expected_challenge) in enumerate([(one.name, one.shop_origin, one.presentation, one.expected_challenge_wire_text) for one in judged]
                                                                          + [(control[0], control[1], control[2], control[3]) for control in controls]):
    steps.append(helpers.make_a_javascript_verify_step(name, f"server {index}", presentation, origin, policy["trusted_issuers"], policy["refuse_at"], expected_challenge,
                                                       [marks_records_by_root[presentation["marks_root"]]], period_text=transcript["period_text"], marks_list_name=transcript["marks_list_name"],
                                                       mark_capacity=policy["mark_capacity"], minimum_list_size=policy["minimum_list_size"], now_unix_seconds=finished_at))
  outcomes_of_javascript = run_the_javascript_verifiers(transcript, steps)
  require_that(all(outcome["ok"] is True for outcome in outcomes_of_javascript), "the JavaScript verifier raised instead of judging", str(outcomes_of_javascript)[:500])
  verdicts_of_javascript = [(outcome["result"]["is_valid"], outcome["result"]["reason_for_rejection"], outcome["result"].get("ticket")) for outcome in outcomes_of_javascript]

  expected_verdicts = [(True, None, one.kept_ticket_wire_text) for one in judged] + [(False, control[4], None) for control in controls]
  names_of_what_was_judged = [one.name for one in judged] + [control[0] for control in controls]
  for language_name, verdicts in (("Python", verdicts_of_python), ("JavaScript", verdicts_of_javascript)):
    for position, expected in enumerate(expected_verdicts):
      require_that(verdicts[position][:2] == expected[:2], f"{language_name} judged '{names_of_what_was_judged[position]}' differently from what the story needs",
                   f"(got is_valid={verdicts[position][0]} reason={verdicts[position][1]}; expected is_valid={expected[0]} reason={expected[1]})")
      if expected[0]:
        require_that(verdicts[position][2] == expected[2], f"{language_name} returned another ticket for '{names_of_what_was_judged[position]}' than the one that the shop kept")

  # ---- the mark that shop A left, checked from the outside
  mark_as_json = transcript["the_mark_that_shop_a_left"]
  mark = parse_one_reputation_mark_from_a_json_value_strictly(mark_as_json)
  require_that(mark_is_signed_by_one_of_the_issuers_public_keys(mark, [transcript["shop_issuer_public_jwks"][SHOP_A_ORIGIN]]), "the mark is not signed by shop A's key")
  require_that(not mark_is_signed_by_one_of_the_issuers_public_keys(mark, [transcript["shop_issuer_public_jwks"][SHOP_B_ORIGIN]]), "control: the mark verifies under shop B's key as well")
  require_that((mark_as_json["issuer"], mark_as_json["weight"], mark_as_json["reason"]) == (SHOP_A_ORIGIN, WEIGHT_OF_THE_MARK_THAT_SHOP_A_LEAVES, REASON_OF_THE_MARK_THAT_SHOP_A_LEAVES),
               "the mark is not shop A's mark of weight 3 for payment-fraud")
  first_visit_at_shop_a = presentations_of_shop_a[0]
  require_that((mark_as_json["ticket"], mark_as_json["scope"], mark_as_json["challenge"]) == (first_visit_at_shop_a["kept_ticket"], first_visit_at_shop_a["kept_scope"], first_visit_at_shop_a["kept_challenge"]),
               "the mark is not against the ticket, scope and challenge that shop A kept from the first visit")
  list_after = parse_published_marks_list_text(transcript["the_marks_list_text_published_after_the_mark"])
  list_before = parse_published_marks_list_text(transcript["the_marks_list_text_published_before_the_mark"])
  require_that(len(list_before.marks) == 0 and len(list_after.marks) == 1 and list_after.list_version == list_before.list_version + 1,
               "the marks list was not empty before the mark and one mark long after it, one version later", f"{len(list_before.marks)} {len(list_after.marks)} {list_before.list_version} {list_after.list_version}")
  require_that(list_after.marks[0] == mark, "the one mark on the published list is not the mark that shop A left")
  marks_tree_depth = {16: 4, 64: 6}[policy["mark_capacity"]]
  for record, list_of_the_record in ((marks_record_before, list_before), (marks_record_after, list_after)):
    trust_signed_marks_root(record, [mark_publisher_key])
    require_that(record["root"] == encode_field_element_as_wire_text(compute_root_of_the_marks_tree_of_marks(list_of_the_record.marks, marks_tree_depth)) and record["mark_count"] == len(list_of_the_record.marks),
                 "a signed marks root does not cover exactly the list that was published with it")

  # ---- who is who, worked out by hand from the secrets of the private notes
  secrets = {name: int(notes["secret_decimal_text"]) for name, notes in private_notes["robots"].items()}
  require_that(set(secrets) == {"robot 1", "robot 2"}, "the private notes do not hold exactly robot 1 and robot 2")
  who_made = []
  for one in judged:
    makers = [name for name, secret in secrets.items()
              if work_out_the_ticket_that_a_secret_gives_for_a_scope_and_a_challenge(secret, one.presentation["scope"], one.presentation["challenge"]) == one.presentation["ticket"]]
    require_that(len(makers) == 1, f"{one.name} was made by {len(makers)} of the two robots (it should be exactly one)")
    who_made.append(makers[0])
  require_that(who_made == ["robot 1", "robot 2", "robot 2"], "the presentations were not made by robot 1 at shop A, then robot 2 at shop A and robot 2 at shop B", str(who_made))
  own_marks = {name: find_the_marks_of_a_list_that_are_owned_by_the_holder_of_this_secret(list_after, secret) for name, secret in secrets.items()}
  require_that(own_marks["robot 1"] == [mark] and own_marks["robot 2"] == [], "the mark is not owned by robot 1 alone", f"{len(own_marks['robot 1'])} {len(own_marks['robot 2'])}")
  require_that(len(find_the_marks_of_a_list_that_are_owned_by_the_holder_of_this_secret(list_before, secrets["robot 1"])) == 0, "control: robot 1 owned a mark before it was left")
  print(f"      {len(judged)} presentations accepted by the Python AND the JavaScript verifier (tickets equal the kept ones) and {len(controls)} controls refused by both with the named codes; "
        f"the mark is shop A's alone, on the list alone, covered by the signed root; by hand: robot 1 visited shop A only, robot 2 both, only robot 1 owns the mark")
  evidence["presentations_judged_by_each_language"] = len(judged)
  evidence["controls_refused_by_each_language"] = len(controls)
  evidence["who_made_the_presentations_in_the_order_shop_a_first_shop_a_second_shop_b"] = who_made


# ==========================================================================================================================================================================
# Check 3: nothing that identifies a robot reached a party that should not have it; the List Publisher learned of no visit

def collect_the_texts_that_would_show_a_private_value_of_a_robot(notes_of_one_robot: Dict[str, Any]) -> Dict[str, List[str]]:
  """Every form in which each private value could be written down (decimal; hexadecimal in both cases, with and without 0x and padded to 64 digits); labels only ever name the kind."""
  secret_scalar = int(notes_of_one_robot["secret_decimal_text"])
  entry_wire_text = notes_of_one_robot["list_entry_and_commitment_wire_text"]
  entry_without_prefix = entry_wire_text[2:]
  forms_of_the_secret = {str(secret_scalar), format(secret_scalar, "x"), format(secret_scalar, "X"), "0x" + format(secret_scalar, "x"), format(secret_scalar, "064x"), format(secret_scalar, "064X"),
                         "0x" + format(secret_scalar, "064x")}
  forms_of_the_entry = {entry_wire_text, entry_wire_text.lower(), entry_without_prefix.lower(), entry_without_prefix.upper(), str(int(entry_without_prefix, 16))}
  return {"secret": sorted(forms_of_the_secret), "list entry (commitment)": sorted(forms_of_the_entry), "canonical identifier": [notes_of_one_robot["canonical_identifier_text"]]}


def find_the_kinds_of_private_value_that_occur_in_a_text(text: str, private_forms_by_robot_and_kind: Dict[str, Dict[str, List[str]]], kinds_to_look_for: Sequence[str]) -> List[str]:
  found = []
  for robot_name, forms_by_kind in private_forms_by_robot_and_kind.items():
    for kind in kinds_to_look_for:
      if any(form in text for form in forms_by_kind[kind]):
        found.append(f"{robot_name}: {kind}")
  return found


def collect_every_string_that_a_visit_leaves_in_the_records(records: Sequence[Dict[str, Any]], transcript: Dict[str, Any]) -> Dict[str, str]:
  """Values that belong to visits and to marks (tickets, challenges, scopes, proofs, shops, the reason, the signature), labelled by kind, for the search in what the List Publisher received."""
  values: Dict[str, str] = {}
  for position, record in enumerate([record for record in records if record["kind"] == "a_presentation_was_received"], start=1):
    for member_name in ("ticket", "challenge", "scope", "proof"):
      values[f"{member_name} of presentation {position}"] = record["presentation"][member_name]
  mark = transcript["the_mark_that_shop_a_left"]
  for member_name in ("ticket", "challenge", "scope", "reason", "signature"):
    values[f"{member_name} of the mark"] = mark[member_name]
  values["origin of shop A"] = SHOP_A_ORIGIN
  values["origin of shop B"] = SHOP_B_ORIGIN
  values["host of shop A"] = "shop-a.example"
  values["host of shop B"] = "shop-b.example"
  return values


def find_the_labels_of_the_visit_values_that_occur_in_a_text(text: str, visit_values_by_label: Dict[str, str]) -> List[str]:
  return [label for label, value in visit_values_by_label.items() if value in text]


def check_3_nothing_that_identifies_a_robot_reached_a_party_that_should_not_have_it(material: Material, evidence: Dict[str, Any]) -> None:
  transcript, private_notes = require_the_material_of_a_finished_run(material)
  private_forms = {robot_name: collect_the_texts_that_would_show_a_private_value_of_a_robot(notes) for robot_name, notes in private_notes["robots"].items()}
  for robot_name, forms_by_kind in private_forms.items():
    require_that(all(len(form) >= 8 for forms in forms_by_kind.values() for form in forms), f"a private form of {robot_name} is shorter than 8 characters, which a text search cannot tell from chance")
  all_kinds = ("secret", "list entry (commitment)", "canonical identifier")
  json_of = lambda value: json.dumps(value, sort_keys=True)  # noqa: E731
  texts_that_must_hold_no_private_value = {
    "the program's output": material.output_text, "the program's error output": material.error_text,
    "everything shop A received": json_of(transcript["received_by_shop_a"]), "everything shop B received": json_of(transcript["received_by_shop_b"]),
    "everything the Mark Publisher received": json_of(transcript["received_by_the_mark_publisher"]),
    "the transcript outside its two public sections": json_of({key: value for key, value in transcript.items()
                                                                if key not in ("the_agents_list_text_that_the_robots_used", "received_by_the_list_publisher")})}
  for label, text in texts_that_must_hold_no_private_value.items():
    found = find_the_kinds_of_private_value_that_occur_in_a_text(text, private_forms, all_kinds)
    require_that(not found, f"{label} holds a private value of a robot", f"({found})")
  # the List Publisher legitimately receives each robot's commitment (that is what enrolling is) and the token of the Registrar, but never a secret
  found_in_the_list_publisher_records = find_the_kinds_of_private_value_that_occur_in_a_text(json_of(transcript["received_by_the_list_publisher"]), private_forms, ("secret",))
  require_that(not found_in_the_list_publisher_records, "what the List Publisher received holds a secret of a robot", f"({found_in_the_list_publisher_records})")
  # ... and never a visit
  visit_values = collect_every_string_that_a_visit_leaves_in_the_records(transcript["received_by_shop_a"] + transcript["received_by_shop_b"], transcript)
  text_of_the_list_publisher = json_of(transcript["received_by_the_list_publisher"])
  visit_values_found_at_the_list_publisher = find_the_labels_of_the_visit_values_that_occur_in_a_text(text_of_the_list_publisher, visit_values)
  require_that(not visit_values_found_at_the_list_publisher, "what the List Publisher received holds values that belong to a visit or to a mark", f"({visit_values_found_at_the_list_publisher})")

  # ---- the scanners must see what they look for: plant each kind of value and find it
  first_robot_forms = private_forms["robot 1"]
  for kind in all_kinds:
    planted = "harmless text " + first_robot_forms[kind][0] + " more harmless text"
    require_that(find_the_kinds_of_private_value_that_occur_in_a_text(planted, private_forms, all_kinds) == [f"robot 1: {kind}"], f"control: the scanner did not find a planted {kind}")
  require_that("ticket of the mark" in find_the_labels_of_the_visit_values_that_occur_in_a_text(text_of_the_list_publisher + " " + visit_values["ticket of the mark"], visit_values),
               "control: planting the mark's ticket in the List Publisher's records must make the scan for visit values find it")
  print(f"      searched {len(texts_that_must_hold_no_private_value)} texts for {sum(len(forms) for forms_by_kind in private_forms.values() for forms in forms_by_kind.values())} written forms of the secrets, "
        f"commitments and identifiers of both robots: none found; the List Publisher's {len(transcript['received_by_the_list_publisher'])} requests hold none of {len(visit_values)} visit values; planted values are found")
  evidence["texts_searched_for_private_values"] = len(texts_that_must_hold_no_private_value)
  evidence["visit_values_searched_for_at_the_list_publisher"] = len(visit_values)


# ==========================================================================================================================================================================
# Check 4: what the two shops can compare

# The program labels each record of what a shop received with its kind ("a_presentation_was_received", ...). That label is the program's own bookkeeping, not data that a shop received,
# so it is left out when the strings that two shops hold are compared (the first run of this gate found the label as a "shared string" and said so).
MEMBER_NAMES_OF_THE_RECORDS_THAT_ARE_LABELS_OF_THE_PROGRAM_AND_NOT_RECEIVED_DATA = ("kind",)


def collect_the_strings_in_a_json_value_with_their_member_names(value: Any, member_name: str = "") -> List[Tuple[str, str]]:
  found: List[Tuple[str, str]] = []
  if isinstance(value, str):
    if len(value) >= 8:
      found.append((member_name, value))
  elif isinstance(value, list):
    for item in value:
      found += collect_the_strings_in_a_json_value_with_their_member_names(item, member_name)
  elif isinstance(value, dict):
    for key, item in value.items():
      if key not in MEMBER_NAMES_OF_THE_RECORDS_THAT_ARE_LABELS_OF_THE_PROGRAM_AND_NOT_RECEIVED_DATA:
        found += collect_the_strings_in_a_json_value_with_their_member_names(item, key)
  return found


def check_4_what_the_two_shops_can_compare(material: Material, evidence: Dict[str, Any]) -> None:
  transcript, _private_notes = require_the_material_of_a_finished_run(material)
  records_of_shop_a, records_of_shop_b = transcript["received_by_shop_a"], transcript["received_by_shop_b"]
  presentations_of_shop_b = list_the_presentations_that_a_shop_received(records_of_shop_b)
  require_that(len(presentations_of_shop_b) == 1, "shop B should have received exactly one presentation")
  presentation_of_robot_two_at_shop_b = presentations_of_shop_b[0]["presentation"]
  presentation_of_robot_two_at_shop_a = list_the_presentations_that_a_shop_received(records_of_shop_a)[1]["presentation"]
  public_members = ("format", "recipe", "list", "list_root", "marks_list", "marks_root", "trusted_issuers", "refuse_at")
  public_strings = {value for member_name in public_members for _name, value in collect_the_strings_in_a_json_value_with_their_member_names(presentation_of_robot_two_at_shop_b[member_name], member_name)}
  require_that(len(public_strings) >= 7, "the public members of a presentation hold fewer strings than expected", str(len(public_strings)))
  member_names_of_a_visit = ("scope", "challenge", "ticket", "proof")

  strings_of_shop_a = dict((value, name) for name, value in collect_the_strings_in_a_json_value_with_their_member_names(records_of_shop_a))
  strings_of_shop_b = dict((value, name) for name, value in collect_the_strings_in_a_json_value_with_their_member_names(records_of_shop_b))
  shared_strings = set(strings_of_shop_a) & set(strings_of_shop_b)
  unexpected = sorted(f"{strings_of_shop_a[value]}" for value in shared_strings - public_strings)
  require_that(not unexpected, "the two shops received strings in common that are not public", f"(member names: {unexpected})")
  require_that({presentation_of_robot_two_at_shop_b["list_root"], presentation_of_robot_two_at_shop_b["marks_root"]} <= shared_strings,
               "control: the list root and the marks root should be among the strings that both shops received (they are shared by every user of the lists)")
  for member_name in member_names_of_a_visit:
    require_that(presentation_of_robot_two_at_shop_b[member_name] != presentation_of_robot_two_at_shop_a[member_name], f"robot 2 showed the same {member_name} at both shops")
    require_that(presentation_of_robot_two_at_shop_b[member_name] not in strings_of_shop_a and presentation_of_robot_two_at_shop_a[member_name] not in strings_of_shop_b,
                 f"the {member_name} of a visit to one shop appears in what the other shop received")
  challenges_sent = list_the_challenges_that_a_shop_sent(records_of_shop_a) + list_the_challenges_that_a_shop_sent(records_of_shop_b)
  require_that(len(challenges_sent) == 4 and len(set(challenges_sent)) == 4, "the two shops sent four challenges in all (two each) and every one must be different", f"{len(challenges_sent)} sent, {len(set(challenges_sent))} different")
  # robot 1 never visited shop B: nothing of robot 1's visit to shop A is among what shop B holds
  presentation_of_robot_one_at_shop_a = list_the_presentations_that_a_shop_received(records_of_shop_a)[0]
  values_of_the_first_visit = {presentation_of_robot_one_at_shop_a["presentation"][name] for name in member_names_of_a_visit} | {presentation_of_robot_one_at_shop_a["kept_ticket"], presentation_of_robot_one_at_shop_a["kept_challenge"]}
  require_that(not (values_of_the_first_visit & set(strings_of_shop_b)), "something of robot 1's visit to shop A is among what shop B received")
  # the control: a ticket that is shared must be seen by this comparison
  planted_records_of_shop_b = records_of_shop_b + [{"kind": "planted", "ticket": presentation_of_robot_two_at_shop_a["ticket"]}]
  planted_shared = set(strings_of_shop_a) & {value for _name, value in collect_the_strings_in_a_json_value_with_their_member_names(planted_records_of_shop_b)}
  require_that(presentation_of_robot_two_at_shop_a["ticket"] in planted_shared and presentation_of_robot_two_at_shop_a["ticket"] not in shared_strings,
               "control: a ticket planted into shop B's records must be found among the shared strings, and it must not be there without the plant")
  print(f"      the two shops hold {len(shared_strings)} strings in common, all public ({', '.join(sorted({strings_of_shop_a[value] for value in shared_strings}))}); the scope, challenge, ticket and proof of "
        f"every visit are held by one shop only; the four challenges differ; a planted shared ticket would be seen")
  evidence["strings_that_both_shops_hold"] = len(shared_strings)
  evidence["member_names_of_the_strings_that_both_shops_hold"] = sorted({strings_of_shop_a[value] for value in shared_strings})


# ==========================================================================================================================================================================
# Check 5: Appendix A of the draft against the real output

def extract_the_two_json_examples_from_the_text_of_the_draft(draft_text: str) -> Dict[str, Any]:
  heading_of_appendix_a = re.search(r"^Appendix A\.  A Worked Example$", draft_text, flags=re.M)
  heading_of_appendix_b = re.search(r"^Appendix B\.  What Each Proof States$", draft_text, flags=re.M)
  require_that(heading_of_appendix_a is not None and heading_of_appendix_b is not None and heading_of_appendix_a.start() < heading_of_appendix_b.start(),
               "the headings of Appendix A and Appendix B were not found in the text of the draft (their wording changed?)")
  section = draft_text[heading_of_appendix_a.end():heading_of_appendix_b.start()].replace("\f", "\n")
  lines_without_the_page_headers_and_footers = [line for line in section.split("\n")
                                                if not re.match(r"^Drake\s+Expires .*\[Page \d+\]\s*$", line) and not re.match(r"^Internet-Draft\s+Agent Identity Privacy Recipes\s+\w+ \d{4}\s*$", line)]
  blocks = re.findall(r"^   \{\n(?:.*\n)*?   \}$", "\n".join(lines_without_the_page_headers_and_footers), flags=re.M)
  require_that(len(blocks) == 2, "Appendix A of the draft should hold exactly two JSON examples (the presentation and the mark)", f"found {len(blocks)}")
  documents = [json.loads(block) for block in blocks]
  presentations = [document for document in documents if "recipe" in document]
  marks = [document for document in documents if "weight" in document]
  require_that(len(presentations) == 1 and len(marks) == 1, "the two JSON examples of Appendix A are not one presentation and one mark")
  return {"presentation": presentations[0], "mark": marks[0]}


def read_the_appendix_a_examples_that_the_comparison_uses(evidence: Dict[str, Any]) -> Dict[str, Any]:
  draft_is_present = DRAFT_FILE_NEXT_TO_THIS_PROJECT.is_file()
  evidence["the_draft_was_present_next_to_the_project"] = draft_is_present
  if draft_is_present and os.environ.get(ENVIRONMENT_VARIABLE_THAT_REFRESHES_THE_APPENDIX_A_VECTOR) == "1":
    examples_in_the_draft = extract_the_two_json_examples_from_the_text_of_the_draft(DRAFT_FILE_NEXT_TO_THIS_PROJECT.read_text(encoding="utf-8"))
    refreshed_document = {"what_this_is": "the two JSON examples of Appendix A of draft-drake-agent-identity-privacy-00, as the author wrote them; gate C4.5 compares them with what the demonstration really prints",
                          "source_file": "rfc/draft-drake-agent-identity-privacy-00.txt (Appendix A. A Worked Example)", "taken_on": time.strftime("%Y-%m-%d"), "examples": examples_in_the_draft}
    APPENDIX_A_VECTOR_FILE.write_text(json.dumps(refreshed_document, indent=2) + "\n", encoding="utf-8")
    print(f"      (the stored copy {APPENDIX_A_VECTOR_FILE.name} was refreshed from the draft because {ENVIRONMENT_VARIABLE_THAT_REFRESHES_THE_APPENDIX_A_VECTOR}=1)")
    return examples_in_the_draft
  examples_in_the_vector = json.loads(APPENDIX_A_VECTOR_FILE.read_text(encoding="utf-8"))["examples"]
  if not draft_is_present:
    return examples_in_the_vector
  examples_in_the_draft = extract_the_two_json_examples_from_the_text_of_the_draft(DRAFT_FILE_NEXT_TO_THIS_PROJECT.read_text(encoding="utf-8"))
  require_that(examples_in_the_draft == examples_in_the_vector,
               "Appendix A of the draft is not what vectors/ holds any more (the author changed the examples): run this gate once with "
               f"{ENVIRONMENT_VARIABLE_THAT_REFRESHES_THE_APPENDIX_A_VECTOR}=1 to refresh the stored copy and read the new diff list")
  return examples_in_the_vector


ELIDED_FIELD_ELEMENT_PATTERN = re.compile(r"^0x[0-9a-f]{4}\.\.\.[0-9a-f]{2}$")
FULL_FIELD_ELEMENT_PATTERN = re.compile(r"^0x[0-9a-f]{64}$")
SCOPE_PATTERN = re.compile(r"^airs-ticket-v1\|(https://[^|]+)\|(\d{4}-\d{2})$")
DATE_PATTERN = re.compile(r"^\d{4}-\d{2}-\d{2}$")
ELISION_SUFFIX = "...(elided)"
START_OF_A_DER_ECDSA_SIGNATURE_IN_BASE64_PATTERN = re.compile(r"^ME[QUY]C")


def decide_whether_a_draft_value_and_a_real_value_are_the_same_example(member_name: str, draft_value: Any, real_value: Any) -> bool:
  """Equal, or equal as an EXAMPLE: the draft shows field elements and long texts shortened (0x2f9c...e1, ...(elided)), a scope for the month in which it was written and an expiry date
  that depends on the day; a real value of the same kind (the full 64 digits, the same first characters, the same origin, any date) is the same example."""
  if draft_value == real_value:
    return True
  if not (isinstance(draft_value, str) and isinstance(real_value, str)):
    return False
  if ELIDED_FIELD_ELEMENT_PATTERN.match(draft_value) and FULL_FIELD_ELEMENT_PATTERN.match(real_value):
    return True
  if member_name == "proof" and draft_value.endswith(ELISION_SUFFIX):
    return real_value.startswith(draft_value[:-len(ELISION_SUFFIX)])
  if member_name == "signature" and draft_value.endswith(ELISION_SUFFIX):
    return START_OF_A_DER_ECDSA_SIGNATURE_IN_BASE64_PATTERN.match(draft_value) is not None and START_OF_A_DER_ECDSA_SIGNATURE_IN_BASE64_PATTERN.match(real_value) is not None
  if member_name == "scope":
    draft_match, real_match = SCOPE_PATTERN.match(draft_value), SCOPE_PATTERN.match(real_value)
    return draft_match is not None and real_match is not None and draft_match.group(1) == real_match.group(1)
  if member_name == "expires":
    return DATE_PATTERN.match(draft_value) is not None and DATE_PATTERN.match(real_value) is not None
  return False


def find_the_differences_between_a_draft_example_and_a_real_document(document_name: str, draft_example: Dict[str, Any], real_document: Dict[str, Any]) -> List[Dict[str, Any]]:
  differences: List[Dict[str, Any]] = []
  draft_names, real_names = list(draft_example.keys()), list(real_document.keys())
  for name in real_names:
    if name not in draft_names:
      differences.append({"document": document_name, "kind": "member_only_in_the_code", "member": name, "draft_value": None, "code_value": real_document[name]})
  for name in draft_names:
    if name not in real_names:
      differences.append({"document": document_name, "kind": "member_only_in_the_draft", "member": name, "draft_value": draft_example[name], "code_value": None})
  names_in_the_draft_order = [name for name in draft_names if name in real_names]
  names_in_the_code_order = [name for name in real_names if name in draft_names]
  if names_in_the_draft_order != names_in_the_code_order:
    differences.append({"document": document_name, "kind": "member_order_differs", "member": "(the order of the members that both have)", "draft_value": names_in_the_draft_order, "code_value": names_in_the_code_order})
  for name in names_in_the_draft_order:
    if not decide_whether_a_draft_value_and_a_real_value_are_the_same_example(name, draft_example[name], real_document[name]):
      differences.append({"document": document_name, "kind": "value_differs", "member": name, "draft_value": draft_example[name], "code_value": real_document[name]})
  return differences


# The differences that exist TODAY between Appendix A of draft-00 and the library, each with what the author needs to decide. The gate fails when another difference appears and when one of these is gone,
# so that this list is always the truth. (Nothing here is a defect of the library: the specification file names both on purpose.)
KNOWN_DIFFERENCES_BETWEEN_APPENDIX_A_AND_THE_LIBRARY = (
  {"id": "D1", "document": "presentation", "kind": "member_only_in_the_code", "member": "format", "code_value_must_be": "airs-zkpr-presentation-v1",
   "what_it_is": "The library puts a first member \"format\": \"airs-zkpr-presentation-v1\" in every presentation of every recipe (spec/recipes_circuits_and_presentation_formats.json, presentation_format_text). "
                 "The example in Appendix A has no such member.",
   "options_for_the_author": ["Add the member to the example (and wherever the draft defines the members of a presentation).",
                              "Or decide that presentations carry no format member and have the library drop it from all recipes (a verifier could then not refuse a presentation of a later format by its format)."]},
  {"id": "D2", "document": "presentation", "kind": "value_differs", "member": "recipe", "draft_value_must_be": "invisible-reputation-presentation", "code_value_must_be": "invisible-reputation-16-marks",
   "what_it_is": "The example names the recipe \"invisible-reputation-presentation\". The library names it after its capacity, \"invisible-reputation-16-marks\" or \"invisible-reputation-64-marks\": there are two circuits "
                 "(a marks list of up to 16 or up to 64 marks) with different verification keys, and the first check of a verifier (presentation_wrong_recipe) must refuse a presentation of the other capacity "
                 "(spec/recipes_circuits_and_presentation_formats.json, the note of the recipe).",
   "options_for_the_author": ["Change the example to \"invisible-reputation-16-marks\" and say that the name carries the capacity of the marks list.",
                              "Or keep one name in the draft and carry the capacity in another member (a change of the library, of the circuit's recipe table and of the verifiers)."]})


def write_the_diff_list_for_the_author(differences: List[Dict[str, Any]], matches: Dict[str, List[str]], evidence: Dict[str, Any]) -> None:
  known_by_key = {(known["document"], known["kind"], known["member"]): known for known in KNOWN_DIFFERENCES_BETWEEN_APPENDIX_A_AND_THE_LIBRARY}
  lines = ["# Appendix A of draft-drake-agent-identity-privacy-00 compared with what the R8 demonstration really printed", "",
           "Written by gate C4.5 (`gates/gate_c4_5_the_r8_demonstration_runs_for_real_and_what_each_party_received_is_checked_by_others.py`) on "
           f"{time.strftime('%Y-%m-%d')}. The draft's two JSON examples (a presentation and a mark) are compared member by member with the presentation that shop A received from robot 1 and the mark "
           "that shop A then left, as the program made them (`evidence/phase_c4_5_demonstration_output.txt` shows the same documents shortened for the screen).", "",
           f"The story itself agrees: a robot is let in at shop A, is marked there for payment fraud with weight 3, and cannot make the proof for shop B (refuse_at 3). "
           f"Members that agree (equal, or equal as examples): presentation {', '.join(matches['presentation'])}; mark {', '.join(matches['mark'])}.", "",
           f"## {len(differences)} difference(s), each decided by the author", ""]
  for difference in differences:
    known = known_by_key[(difference["document"], difference["kind"], difference["member"])]
    lines.append(f"### {known['id']}: {difference['document']}, member `{difference['member']}` ({difference['kind'].replace('_', ' ')})")
    lines.append("")
    lines.append(f"- Draft: `{json.dumps(difference['draft_value'])}`" if difference["draft_value"] is not None else "- Draft: (absent)")
    lines.append(f"- Library: `{json.dumps(difference['code_value'])}`" if difference["code_value"] is not None else "- Library: (absent)")
    lines.append(f"- What it is: {known['what_it_is']}")
    lines.append("- Options:")
    lines += [f"  - {option}" for option in known["options_for_the_author"]]
    lines.append("")
  lines += ["## How the comparison treats values that are examples", "",
            "- A field element shown shortened in the draft (`0x2f9c...e1`) matches any real 64-digit field element; `proof` shown with `...(elided)` matches a proof that starts with the same characters; "
            "a signature shown with `...(elided)` matches any DER ECDSA signature in base64; a `scope` matches when the origin is the same (the period is the month of the run); `expires` matches any date.",
            "- Everything else must be equal: the names and order of the members, the list names, the issuers, `refuse_at`, `weight`, `reason`.",
            "- When the draft changes, the gate fails until the stored copy (`vectors/draft_appendix_a_examples_as_of_draft_00_2026_12_15.json`) is refreshed on purpose "
            f"(run the gate once with `{ENVIRONMENT_VARIABLE_THAT_REFRESHES_THE_APPENDIX_A_VECTOR}=1`), and it fails when a difference above is gone or a new one appears, so this list stays true.", ""]
  DIFF_LIST_FILE_FOR_THE_AUTHOR.parent.mkdir(parents=True, exist_ok=True)
  DIFF_LIST_FILE_FOR_THE_AUTHOR.write_text("\n".join(lines), encoding="utf-8")
  evidence["diff_list_file"] = DIFF_LIST_FILE_FOR_THE_AUTHOR.name


def check_5_appendix_a_of_the_draft_against_the_real_output(material: Material, evidence: Dict[str, Any]) -> None:
  transcript, _private_notes = require_the_material_of_a_finished_run(material)
  draft_examples = read_the_appendix_a_examples_that_the_comparison_uses(evidence)
  real_presentation = list_the_presentations_that_a_shop_received(transcript["received_by_shop_a"])[0]["presentation"]
  real_mark = transcript["the_mark_that_shop_a_left"]
  differences = (find_the_differences_between_a_draft_example_and_a_real_document("presentation", draft_examples["presentation"], real_presentation)
                 + find_the_differences_between_a_draft_example_and_a_real_document("mark", draft_examples["mark"], real_mark))
  found_keys = {(difference["document"], difference["kind"], difference["member"]) for difference in differences}
  known_keys = {(known["document"], known["kind"], known["member"]) for known in KNOWN_DIFFERENCES_BETWEEN_APPENDIX_A_AND_THE_LIBRARY}
  require_that(found_keys - known_keys == set(), "Appendix A and the real output differ in a way that is not in the known list (a new difference: the author must see it)",
               f"({sorted(found_keys - known_keys)}; {[difference for difference in differences if (difference['document'], difference['kind'], difference['member']) not in known_keys]})")
  require_that(known_keys - found_keys == set(), "a known difference between Appendix A and the library is gone (good news: remove it from KNOWN_DIFFERENCES_BETWEEN_APPENDIX_A_AND_THE_LIBRARY so that the list stays true)",
               f"({sorted(known_keys - found_keys)})")
  for known in KNOWN_DIFFERENCES_BETWEEN_APPENDIX_A_AND_THE_LIBRARY:
    difference = next(difference for difference in differences if (difference["document"], difference["kind"], difference["member"]) == (known["document"], known["kind"], known["member"]))
    if "draft_value_must_be" in known:
      require_that(difference["draft_value"] == known["draft_value_must_be"], f"known difference {known['id']}: the draft's value is not the one that the list describes", f"({difference['draft_value']!r})")
    if "code_value_must_be" in known:
      require_that(difference["code_value"] == known["code_value_must_be"], f"known difference {known['id']}: the library's value is not the one that the list describes", f"({difference['code_value']!r})")
  matches = {"presentation": [name for name in draft_examples["presentation"] if name in real_presentation and decide_whether_a_draft_value_and_a_real_value_are_the_same_example(name, draft_examples["presentation"][name], real_presentation[name])],
             "mark": [name for name in draft_examples["mark"] if name in real_mark and decide_whether_a_draft_value_and_a_real_value_are_the_same_example(name, draft_examples["mark"][name], real_mark[name])]}
  require_that(len(matches["presentation"]) == len(draft_examples["presentation"]) - 1 and len(matches["mark"]) == len(draft_examples["mark"]),
               "the members that agree are not all the members but the one that differs in value (recipe) -- the comparison found a member that neither agrees nor is listed", str(matches))
  # ---- the comparison must be able to see each kind of difference (a comparison that has never reported anything proves nothing): a copy of the real document changed in ONE way must give
  # exactly the known differences plus that one, and a copy that agrees with the draft must give none
  presentation_that_agrees_with_the_draft = {name: value for name, value in real_presentation.items() if name != "format"}
  presentation_that_agrees_with_the_draft["recipe"] = draft_examples["presentation"]["recipe"]
  require_that(find_the_differences_between_a_draft_example_and_a_real_document("presentation", draft_examples["presentation"], presentation_that_agrees_with_the_draft) == [],
               "control: a presentation without the format member and with the draft's recipe name must show no difference from the draft's example")
  copies_of_the_real_documents_with_one_more_difference = {
    "a member that only the library has": ("presentation", {**real_presentation, "an_extra_member": "x"}, "member_only_in_the_code", "an_extra_member"),
    "a member that only the draft has": ("presentation", {name: value for name, value in real_presentation.items() if name != "ticket"}, "member_only_in_the_draft", "ticket"),
    "the members that both have, in another order": ("presentation", dict(reversed(list(real_presentation.items()))), "member_order_differs", "(the order of the members that both have)"),
    "another refuse_at": ("presentation", {**real_presentation, "refuse_at": real_presentation["refuse_at"] + 1}, "value_differs", "refuse_at"),
    "another list name": ("presentation", {**real_presentation, "list": "https://registrar.example/lists/another"}, "value_differs", "list"),
    "a proof that starts differently": ("presentation", {**real_presentation, "proof": "AAAA" + real_presentation["proof"][4:]}, "value_differs", "proof"),
    "a mark of another weight": ("mark", {**real_mark, "weight": real_mark["weight"] + 1}, "value_differs", "weight"),
    "a mark signature that is not a DER signature": ("mark", {**real_mark, "signature": "XXXX" + real_mark["signature"][4:]}, "value_differs", "signature")}
  for description, (document_name, changed_document, kind_of_the_difference, member_of_the_difference) in copies_of_the_real_documents_with_one_more_difference.items():
    keys_found = {(difference["document"], difference["kind"], difference["member"])
                  for difference in find_the_differences_between_a_draft_example_and_a_real_document(document_name, draft_examples[document_name], changed_document)}
    keys_expected = {key for key in known_keys if key[0] == document_name} | {(document_name, kind_of_the_difference, member_of_the_difference)}
    require_that(keys_found == keys_expected, f"control: the comparison does not report exactly '{description}' besides the known differences", f"(found {sorted(keys_found)})")
  write_the_diff_list_for_the_author(differences, matches, evidence)
  print(f"      Appendix A's presentation ({len(draft_examples['presentation'])} members) and mark ({len(draft_examples['mark'])} members) against the real ones: {len(matches['presentation'])} + {len(matches['mark'])} members agree, "
        f"{len(differences)} known differences ({', '.join(known['id'] for known in KNOWN_DIFFERENCES_BETWEEN_APPENDIX_A_AND_THE_LIBRARY)}) and no other; list saved as {DIFF_LIST_FILE_FOR_THE_AUTHOR.name}")
  ids_of_the_known_differences = {(known["document"], known["kind"], known["member"]): known["id"] for known in KNOWN_DIFFERENCES_BETWEEN_APPENDIX_A_AND_THE_LIBRARY}
  evidence["differences"] = [{"id": ids_of_the_known_differences[(difference["document"], difference["kind"], difference["member"])], "document": difference["document"], "kind": difference["kind"],
                              "member": difference["member"]} for difference in differences]
  evidence["members_that_agree"] = matches


# The checks in their order, each as (description, function(evidence, material)); the gate runs them in this order, and tools/mutation_checks_of_the_phase_4_gates.py runs them against
# deliberately broken copies of the program and of the libraries.
CHECKS = [
  ("the program runs to the end as a user runs it: exit 0, empty error output, seven steps in order, three acceptances, the named refusal; the output is saved; `make -n demo` names it",
   lambda evidence, material: check_1_the_program_runs_to_the_end_and_tells_the_story_in_order(material, evidence)),
  ("the story is confirmed by others: the presentations are accepted again by the Python and the JavaScript verifier (real proofs), the controls are refused, the mark and the signed roots are checked, "
   "and by hand robot 1 visited shop A only, robot 2 both, and only robot 1 owns the mark",
   lambda evidence, material: check_2_the_story_is_confirmed_by_the_library_in_both_languages_and_by_hand(material, evidence)),
  ("no secret, commitment or identifier of a robot reached a shop, the Mark Publisher, the transcript or the screen, and the List Publisher received no visit -- the scanner finds planted values",
   lambda evidence, material: check_3_nothing_that_identifies_a_robot_reached_a_party_that_should_not_have_it(material, evidence)),
  ("what the two shops can compare, computed from the raw records: only public values are shared, every value of a visit is held by one shop only, a planted shared ticket would be seen",
   lambda evidence, material: check_4_what_the_two_shops_can_compare(material, evidence)),
  ("Appendix A of the draft against the real output: exactly the known differences (listed with their explanation) and no other; the diff list is saved for the author",
   lambda evidence, material: check_5_appendix_a_of_the_draft_against_the_real_output(material, evidence))]
if len(CHECKS) != NUMBER_OF_CHECKS:
  raise AssertionError("the list of checks and NUMBER_OF_CHECKS disagree")


def main() -> None:
  started = time.monotonic()
  evidence: Dict[str, Any] = {"checks": {}}
  material = build_shared_material()
  evidence["program_exit_status"] = material.exit_status
  for check_index, (description, check) in enumerate(CHECKS, start=1):
    print_check_banner(check_index, NUMBER_OF_CHECKS, description)
    evidence_of_this_check: Dict[str, Any] = {}
    check_started = time.monotonic()
    check(evidence_of_this_check, material)
    evidence_of_this_check["seconds"] = round(time.monotonic() - check_started, 1)
    evidence["checks"][str(check_index)] = evidence_of_this_check
    print(f"      PASS ({evidence_of_this_check['seconds']} s)")
  evidence["seconds_whole_gate_without_the_program"] = round(time.monotonic() - started, 1)
  toolchain.write_evidence_json("phase_c4_5_r8_demonstration", evidence)
  print(f"      whole gate {evidence['seconds_whole_gate_without_the_program']} s (the program itself took {material.seconds:.1f} s of it)")
  print("\n=== ALL PHASE 4 R8-DEMONSTRATION (C4.5) CHECKS PASS ===")


if __name__ == "__main__":
  main()
