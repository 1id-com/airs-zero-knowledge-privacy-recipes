"""Phase 5 gate C5.5: the demonstration program of R5 "Break-Glass Seal" (as C4.5 for R8) -- a shop cannot read the box, and the Disclosure Agent opens it only on its published conditions, run for real.

The program (tools/demonstration_r5_a_shop_cannot_read_the_box_and_the_disclosure_agent_opens_it_only_on_its_published_conditions.py) is the COMPONENT under test and is run exactly as a user runs
it, as a child process: the gate never calls what the story calls (the one exception: check 3 feeds the program's own RECORDER of the List Publisher's requests with requests of the gate's own, to
show that what the recorder writes down is what a request held). What the program prints and records is then judged by people other than the program: the library's own public
verifiers (in Python AND in JavaScript), the library's own box opener used with the key that the program only wrote into private notes, a hand-written hash chain, hand-written computations of
nicknames, and text searches for the values that must never leave a robot or a key share holder.

  1. THE PROGRAM RUNS: GATED -- exit status 0, nothing on the error output, the seven steps in order, the three acceptances, the five answers of the Disclosure Agent with the reasons that the
     published conditions name, the RESULT sentence, and `make -n demo-r5` names the program. The output is saved as evidence/phase_c5_5_demonstration_output.txt (RC-05: "show real output").
  2. THE STORY HAPPENED, JUDGED AGAIN BY OTHERS: GATED -- the three presentations that the shop received are accepted again by the Python verifier AND by the JavaScript verifier (real proofs; the
     roots, the key and the clock are the program's own), four controls (the same presentation at another origin, with one digit of its box changed, against another Disclosure Agent key, and
     replayed against one registry) are refused with the codes that the specification names; the nicknames are worked out by hand from the secrets (robots 1, 2, 1); the boxes are opened by the
     library's opener with the Disclosure Agent key from the private notes (each opens to its robot's identifier; another key opens none); the log is an unbroken chain by the library AND by a hand-
     written SHA-256 chain, and every damaged copy of it is found.
  3. NOTHING THAT IDENTIFIES A ROBOT REACHED A PARTY THAT SHOULD NOT HAVE IT: GATED -- no secret, commitment, Disclosure Agent key or key share in the program's output or in the transcript (outside
     what the List Publisher legitimately received: the commitments); the published list holds no identifier and no identifier number; the identifier of robot 2 is nowhere; the identifier of
     robot 1 is exactly where the story puts it (the one answer that opened a box, in the shop's records, in the Disclosure Agent's answer and in its log entry 3) and nowhere else; the List
     Publisher received no visit; a key share holder received nothing but R. The scanner is shown to find a planted value of each kind and a planted identifier in a wrong place.
  4. WHAT THE POLICY, THE LOG AND THE KEY SHARE HOLDERS RECORDED: GATED -- computed here from the raw records, not read from the program's summary: the five requests were decided as the published
     conditions say (no order refused, order with two holders recorded as not opened, order with three holders opened, another box refused, an outsider refused), the digests in the log are the
     SHA-256 of the boxes and of the evidence that the Disclosure Agent received, only the one granted record holds an identifier, and the key share holders were sent exactly R of the harmful box
     (and the holders that were away did not receive it).
  5. THE KEY IS NEVER IN ONE PLACE AND NEVER SHOWN: GATED -- with the five shares of the private notes: any three rebuild the key whose public key the shop used, no two do, no share is the key; no
     form of the key or of a share is in the output or the transcript; the program text never calls the function that rebuilds the key. The scan is shown to find a planted share.

The demonstration is in Python only; the JavaScript library is used here to judge what Python made. (The JavaScript Disclosure Agent is not built in 0.1: DECISIONS.)
"""
from __future__ import annotations

import copy
import hashlib
import importlib.util
import io
import itertools
import json
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, NamedTuple, Optional, Sequence, Set, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "python"))
sys.path.insert(0, str(PROJECT_ROOT / "tools"))
import dev_toolchain as toolchain  # noqa: E402
import phase5_cross_language_helpers as cross  # noqa: E402
import phase5_gate_helpers as helpers  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.baby_jubjub_embedded_curve_arithmetic import derive_public_key_point_from_canonical_secret_scalar  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.hash_uses_with_domain_separation_labels import compute_scoped_nickname  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.protocol_conventions_and_encodings import (convert_text_to_field_element_by_purpose, decode_field_element_from_wire_text,  # noqa: E402
                                                                                         encode_field_element_as_wire_text)
from airs_zero_knowledge_privacy_recipes.core.sealed_identifiers_and_boxes_for_the_disclosure_agent import (SealedBoxDoesNotOpenToAValidIdentifierNumber,  # noqa: E402
                                                                                                           convert_canonical_identifier_text_to_identifier_number,
                                                                                                           convert_identifier_number_to_canonical_identifier_text, convert_wire_texts_to_box,
                                                                                                           open_the_box_with_the_disclosure_agent_secret_scalar)
from airs_zero_knowledge_privacy_recipes.core.signed_root_records import trust_signed_list_roots  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.single_use_challenge_registry import SingleUseChallengeRegistryHeldInProcessMemory  # noqa: E402
from airs_zero_knowledge_privacy_recipes.disclosure.disclosure_agent_that_opens_sealed_boxes_and_records_every_request_in_a_hash_chain import (  # noqa: E402
    DisclosureLogChainBroken, verify_disclosure_request_log_entries_form_an_unbroken_chain_or_raise)
from airs_zero_knowledge_privacy_recipes.disclosure.shamir_shares_of_the_disclosure_agent_secret_with_partial_box_openings import (  # noqa: E402
    ShamirShareOfTheDisclosureAgentSecret, combine_shamir_shares_into_the_secret_for_the_key_ceremony_or_tests_only)

NUMBER_OF_CHECKS = 5
PROGRAM_PATH_RELATIVE_TO_THE_PROJECT = Path("tools") / "demonstration_r5_a_shop_cannot_read_the_box_and_the_disclosure_agent_opens_it_only_on_its_published_conditions.py"
MAKE_TARGET_THAT_RUNS_THE_PROGRAM = "demo-r5"
SECONDS_AFTER_WHICH_THE_PROGRAM_IS_CALLED_HUNG = 900
SHOP_ORIGIN = "https://shop.example"
ANOTHER_ORIGIN_FOR_THE_CONTROL = "https://other-shop.example"
REQUESTER_TEXT_OF_THE_SHOP = "legal department of https://shop.example"
REQUESTER_TEXT_OF_THE_OUTSIDER = "an outsider with a copy of the court order"
OUTPUT_FILE_OF_THE_DEMONSTRATION = PROJECT_ROOT / "evidence" / "phase_c5_5_demonstration_output.txt"
NUMBER_OF_KEY_SHARES = 5
THRESHOLD_OF_KEY_SHARES = 3
# What the specification names (spec/error_codes.json, recipe R5 and the common steps) for the four single faults of the controls of check 2.
CODE_FOR_A_PRESENTATION_SHOWN_AT_ANOTHER_ORIGIN = "scope_mismatch"
CODE_FOR_A_PRESENTATION_WHOSE_BOX_WAS_CHANGED_AFTER_THE_PROOF_WAS_MADE = "proof_invalid"
CODE_FOR_A_PRESENTATION_MADE_FOR_ANOTHER_DISCLOSURE_AGENT_KEY = "disclosure_agent_key_mismatch"
CODE_FOR_A_CHALLENGE_THAT_WAS_ALREADY_USED = "challenge_already_used"
# The decisions of the five requests, in order, and the reason of each (the reason of the granted request ends the sentence of its condition).
THE_FIVE_REQUESTS_AS_THE_PUBLISHED_CONDITIONS_DECIDE_THEM = (
  ("refused", "the evidence is not a court order"),
  ("granted_but_the_box_did_not_open", "a court order names this box and the requester is accepted; the box did not open: 2 of the 3 key share holders needed answered"),
  ("granted_and_opened", "a court order names this box and the requester is accepted"),
  ("refused", "the court order does not name this box"),
  ("refused", "the requester is not on the list of accepted requesters"))
THE_SENTENCES_THAT_THE_OUTPUT_MUST_SHOW = (
  "Disclosure Agent: REFUSED (the evidence is not a court order); recorded as entry 1.",
  "so the box did NOT open; recorded as entry 2.",
  "Disclosure Agent: GRANTED (a court order names this box and the requester is accepted); 3 key share holders answered (the others were not asked); recorded as entry 3.",
  "Disclosure Agent: REFUSED (the court order does not name this box); recorded as entry 4.",
  "Disclosure Agent: REFUSED (the requester is not on the list of accepted requesters); recorded as entry 5.",
  "the shop tries to open the box with a key of its own: the box does not open to an identifier.",
  "RESULT: the shop accepted two robots and could read neither box.")
THE_INDEXES_OF_THE_KEY_SHARE_HOLDERS_THAT_ARE_AWAY_DURING_THE_SECOND_REQUEST = (3, 4, 5)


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
  program_source_text: str


def turn_what_a_timed_out_process_wrote_into_text(value: Any) -> str:
  if value is None:
    return ""
  return value.decode("utf-8", "replace") if isinstance(value, bytes) else str(value)


def build_shared_material() -> Material:
  """Runs the program once as a user would, asking for its transcript and (for this gate only) its private notes. A failure of the program is NOT raised here: check 1 reports it."""
  with tempfile.TemporaryDirectory(prefix="airs_zkpr_c5_5_") as directory_text:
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
  program_source_text = (PROJECT_ROOT / PROGRAM_PATH_RELATIVE_TO_THE_PROJECT).read_text(encoding="utf-8")
  return Material(exit_status, output_text, error_text, seconds, transcript, private_notes, program_source_text)


def require_the_material_of_a_finished_run(material: Material) -> Tuple[Dict[str, Any], Dict[str, Any]]:
  """The transcript and the private notes, or a failure that says that the program did not finish (check 1 says why)."""
  require_that(material.transcript is not None and material.private_notes is not None,
               "the program left no transcript or no private notes (it did not finish: see check 1)", f"exit status {material.exit_status}")
  return material.transcript, material.private_notes


def list_the_presentations_that_the_shop_received(received_records_of_the_shop: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
  return [record for record in received_records_of_the_shop if record["kind"] == "a_presentation_was_received"]


def list_the_answers_that_the_shop_received_from_the_disclosure_agent(received_records_of_the_shop: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
  return [record for record in received_records_of_the_shop if record["kind"] == "the_disclosure_agent_answered_a_request"]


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
  require_that(number_of_acceptances == 3, "the output does not show exactly three acceptances (robot 1, robot 2, robot 1 again)", f"found {number_of_acceptances}")
  for sentence in THE_SENTENCES_THAT_THE_OUTPUT_MUST_SHOW:
    require_that(sentence in material.output_text, "the output does not show a sentence that the story needs", repr(sentence))
  OUTPUT_FILE_OF_THE_DEMONSTRATION.parent.mkdir(parents=True, exist_ok=True)
  OUTPUT_FILE_OF_THE_DEMONSTRATION.write_text(material.output_text, encoding="utf-8")
  made_for_the_user = subprocess.run(["make", "-n", MAKE_TARGET_THAT_RUNS_THE_PROGRAM], cwd=PROJECT_ROOT, capture_output=True, text=True, timeout=120)
  require_that(made_for_the_user.returncode == 0 and PROGRAM_PATH_RELATIVE_TO_THE_PROJECT.name in made_for_the_user.stdout,
               f"`make -n {MAKE_TARGET_THAT_RUNS_THE_PROGRAM}` does not name the demonstration program", f"(exit {made_for_the_user.returncode}; {made_for_the_user.stdout[-300:]!r} {made_for_the_user.stderr[-300:]!r})")
  print(f"      the program finished in {material.seconds:.1f} s: exit 0, empty error output, 7 steps in order, 3 acceptances, the five answers of the Disclosure Agent with the reasons of the published "
        f"conditions; output saved to {OUTPUT_FILE_OF_THE_DEMONSTRATION.name}; `make -n {MAKE_TARGET_THAT_RUNS_THE_PROGRAM}` names it")
  evidence["program_seconds"] = round(material.seconds, 1)
  evidence["output_lines"] = len(material.output_text.splitlines())
  evidence["output_sha256"] = hashlib.sha256(material.output_text.encode("utf-8")).hexdigest()


# ==========================================================================================================================================================================
# Check 2: the story happened -- judged again by the library in both languages, opened by hand, chained by hand

def change_the_last_hexadecimal_digit_of_a_wire_text(wire_text: str) -> str:
  last_digit = int(wire_text[-1], 16)
  return wire_text[:-1] + format(last_digit ^ 1, "x")


def compute_the_hash_of_one_log_entry_by_hand(previous_entry_hash_hexadecimal: str, sequence_number: int, record: Dict[str, Any]) -> str:
  """The formula of the log (core/public_log_chain.py and the Disclosure Agent's module): SHA-256 of the previous hash (32 octets), the sequence number (8 octets, big endian) and the record as canonical JSON."""
  canonical_octets = json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
  return hashlib.sha256(bytes.fromhex(previous_entry_hash_hexadecimal) + sequence_number.to_bytes(8, "big") + canonical_octets).hexdigest()


def find_what_is_wrong_with_a_log_chain_by_hand(entries: Sequence[Dict[str, Any]]) -> Optional[str]:
  previous_hash = "00" * 32
  for position, entry in enumerate(entries, start=1):
    if entry["sequence_number"] != position:
      return f"entry {position} has the sequence number {entry['sequence_number']}"
    if entry["previous_entry_hash"] != previous_hash:
      return f"entry {position} does not continue the entry before it"
    if entry["entry_hash"] != compute_the_hash_of_one_log_entry_by_hand(previous_hash, position, entry["record"]):
      return f"entry {position} does not hash to its entry_hash"
    previous_hash = entry["entry_hash"]
  return None


def work_out_the_nickname_that_a_secret_gives_for_a_scope(secret_scalar: int, scope_text: str) -> str:
  return encode_field_element_as_wire_text(compute_scoped_nickname(convert_text_to_field_element_by_purpose("scope", scope_text), secret_scalar))


def open_a_box_by_hand_with_a_key_or_say_that_it_does_not_open(box_wire_texts: Sequence[str], disclosure_agent_secret_scalar: int) -> Optional[str]:
  try:
    return convert_identifier_number_to_canonical_identifier_text(open_the_box_with_the_disclosure_agent_secret_scalar(convert_wire_texts_to_box(box_wire_texts), disclosure_agent_secret_scalar))
  except SealedBoxDoesNotOpenToAValidIdentifierNumber:
    return None


def check_2_the_story_is_confirmed_by_the_library_in_both_languages_and_by_hand(material: Material, evidence: Dict[str, Any]) -> None:
  transcript, private_notes = require_the_material_of_a_finished_run(material)
  finished_at = transcript["finished_at_unix_seconds"]
  publisher_key = transcript["list_publisher_public_key_hexadecimal"]
  list_record = transcript["the_signed_list_root_record_that_the_robots_used"]
  minimum_list_size = transcript["policy_of_the_shop"]["minimum_list_size"]
  trusted_list_roots = trust_signed_list_roots([list_record], [publisher_key])
  disclosure_agent_public_key = (decode_field_element_from_wire_text(transcript["disclosure_agent_public_key_wire_texts"][0]), decode_field_element_from_wire_text(transcript["disclosure_agent_public_key_wire_texts"][1]))
  presentation_records = list_the_presentations_that_the_shop_received(transcript["received_by_the_shop"])
  require_that(len(presentation_records) == 3, "the shop should have received 3 presentations", str(len(presentation_records)))

  # ---- the controls, each of ONE fault: shown at another origin, one digit of the box changed, judged against another Disclosure Agent key, and the same one judged twice at one registry
  first_record = presentation_records[0]
  presentation_with_a_changed_box = copy.deepcopy(first_record["presentation"])
  presentation_with_a_changed_box["box"][2] = change_the_last_hexadecimal_digit_of_a_wire_text(presentation_with_a_changed_box["box"][2])
  another_disclosure_agent_key = derive_public_key_point_from_canonical_secret_scalar(123456789)
  require_that(another_disclosure_agent_key != disclosure_agent_public_key, "the key of the control is the key of the program")
  # (name, presentation, origin, challenge, key, name of a registry shared with the next case or None, expected reason)
  judged: List[Tuple[str, Dict[str, Any], str, str, Tuple[int, int], Optional[str], Optional[str]]] = []
  for position, record in enumerate(presentation_records, start=1):
    judged.append((f"presentation {position} that the shop received", record["presentation"], SHOP_ORIGIN, record["challenge_it_answers"], disclosure_agent_public_key, None, None))
  judged.append(("control: the first presentation shown at another origin", first_record["presentation"], ANOTHER_ORIGIN_FOR_THE_CONTROL, first_record["challenge_it_answers"], disclosure_agent_public_key, None,
                 CODE_FOR_A_PRESENTATION_SHOWN_AT_ANOTHER_ORIGIN))
  judged.append(("control: the first presentation with one digit of its box changed", presentation_with_a_changed_box, SHOP_ORIGIN, first_record["challenge_it_answers"], disclosure_agent_public_key, None,
                 CODE_FOR_A_PRESENTATION_WHOSE_BOX_WAS_CHANGED_AFTER_THE_PROOF_WAS_MADE))
  judged.append(("control: the first presentation judged against another Disclosure Agent key", first_record["presentation"], SHOP_ORIGIN, first_record["challenge_it_answers"], another_disclosure_agent_key, None,
                 CODE_FOR_A_PRESENTATION_MADE_FOR_ANOTHER_DISCLOSURE_AGENT_KEY))
  judged.append(("the second presentation judged again, at the registry that the replay control shares", presentation_records[1]["presentation"], SHOP_ORIGIN, presentation_records[1]["challenge_it_answers"],
                 disclosure_agent_public_key, "the registry of the replay control", None))
  judged.append(("control: the same presentation judged again at the same registry", presentation_records[1]["presentation"], SHOP_ORIGIN, presentation_records[1]["challenge_it_answers"],
                 disclosure_agent_public_key, "the registry of the replay control", CODE_FOR_A_CHALLENGE_THAT_WAS_ALREADY_USED))

  # ---- Python judges every one, each time with a challenge registry of its own (or the shared one of the replay control) and the program's own clock
  recipe_module = helpers.load_python_r5_module()
  python_registries_by_name: Dict[str, Any] = {}
  verdicts_of_python: List[Tuple[bool, Optional[str], Optional[str], Optional[List[str]]]] = []
  for name, presentation, origin, challenge, key, registry_name, expected_reason in judged:
    registry = SingleUseChallengeRegistryHeldInProcessMemory() if registry_name is None else python_registries_by_name.setdefault(registry_name, SingleUseChallengeRegistryHeldInProcessMemory())
    result = recipe_module.verify_sealed_identifier_presentation(
      presentation=presentation, relying_party_origin=origin, nickname_period=transcript["period_text"], expected_challenge=challenge, disclosure_agent_public_key=key,
      trusted_signed_list_roots=trusted_list_roots, minimum_list_size=minimum_list_size, challenge_registry=registry, now_unix_seconds=finished_at)
    verdicts_of_python.append((result.is_valid, result.reason_for_rejection, result.nickname, list(result.box) if result.box is not None else None))

  # ---- JavaScript judges the same ones
  cases = []
  for name, presentation, origin, challenge, key, registry_name, expected_reason in judged:
    options: Dict[str, Any] = {"relying_party_origin": origin, "nickname_period": transcript["period_text"], "expected_challenge": challenge,
                               "disclosure_agent_public_key_decimal_texts": [str(key[0]), str(key[1])], "minimum_list_size": minimum_list_size, "now_unix_seconds": finished_at}
    if registry_name is not None:
      options["registry_name"] = registry_name
    cases.append({"name": name, "presentation": presentation, "options": options})
  outcomes_of_javascript = cross.verify_presentations_in_javascript([list_record], [publisher_key], cases)
  require_that(all(outcome["ok"] is True for outcome in outcomes_of_javascript), "the JavaScript verifier raised instead of judging", str(outcomes_of_javascript)[:500])
  verdicts_of_javascript = [(outcome["result"]["is_valid"], outcome["result"]["reason_for_rejection"], outcome["result"]["nickname"], outcome["result"]["box"]) for outcome in outcomes_of_javascript]

  for language_name, verdicts in (("Python", verdicts_of_python), ("JavaScript", verdicts_of_javascript)):
    for position, (name, presentation, origin, challenge, key, registry_name, expected_reason) in enumerate(judged):
      is_valid, reason, nickname, box = verdicts[position]
      require_that(is_valid == (expected_reason is None) and reason == expected_reason, f"{language_name} judged '{name}' differently from what the story needs",
                   f"(got is_valid={is_valid} reason={reason}; expected reason={expected_reason})")
      if expected_reason is None:
        require_that(nickname == presentation["nickname"] and list(box) == list(presentation["box"]), f"{language_name} returned another nickname or box for '{name}' than the presentation holds")
  number_of_accepted = sum(1 for _name, _presentation, _origin, _challenge, _key, _registry_name, expected_reason in judged if expected_reason is None)

  # ---- what the SHOP wrote down about its three visitors (its verdict, the nickname and the box it kept) is what both verifiers return for the same presentation; a record of the shop that is
  # never compared with anything is not evidence of what the shop kept (the first judgements of `judged` are the three presentations in the order in which the shop received them)
  for position, record in enumerate(presentation_records):
    require_that(record["verdict_is_valid"] is True and record["verdict_reason_for_rejection"] is None, f"the shop's record of presentation {position + 1} does not say that it was accepted")
    require_that(record["kept_nickname"] == verdicts_of_python[position][2] == verdicts_of_javascript[position][2] == record["presentation"]["nickname"],
                 f"the nickname that the shop kept for presentation {position + 1} is not the one that both verifiers return and that the presentation holds")
    require_that(record["kept_box"] == verdicts_of_python[position][3] == verdicts_of_javascript[position][3] == list(record["presentation"]["box"]),
                 f"the box that the shop kept for presentation {position + 1} is not the one that both verifiers return and that the presentation holds")
  challenges_that_the_shop_says_it_sent = [record["challenge"] for record in transcript["received_by_the_shop"] if record["kind"] == "a_challenge_was_sent_to_a_visitor"]
  require_that(challenges_that_the_shop_says_it_sent == [record["challenge_it_answers"] for record in presentation_records] == [record["presentation"]["challenge"] for record in presentation_records]
               and len(set(challenges_that_the_shop_says_it_sent)) == 3,
               "the three challenges that the shop says it sent are not, in order and all different, the challenges that the three presentations answer")

  # ---- who is who: the nicknames worked out by hand from the secrets of the private notes; the boxes opened by the library's opener with the key of the private notes
  secrets = {name: int(notes["secret_decimal_text"]) for name, notes in private_notes["robots"].items()}
  require_that(set(secrets) == {"robot 1", "robot 2"}, "the private notes do not hold exactly robot 1 and robot 2")
  who_made = []
  for position, record in enumerate(presentation_records, start=1):
    makers = [name for name, secret in secrets.items() if work_out_the_nickname_that_a_secret_gives_for_a_scope(secret, record["presentation"]["scope"]) == record["presentation"]["nickname"]]
    require_that(len(makers) == 1, f"presentation {position} was made by {len(makers)} of the two robots (it should be exactly one)")
    who_made.append(makers[0])
  require_that(who_made == ["robot 1", "robot 2", "robot 1"], "the presentations were not made by robot 1, then robot 2, then robot 1 again", str(who_made))
  disclosure_agent_secret_scalar = int(private_notes["disclosure_agent_secret_decimal_text"])
  identifiers_by_robot = {name: notes["canonical_identifier_text"] for name, notes in private_notes["robots"].items()}
  opened_by_hand = [open_a_box_by_hand_with_a_key_or_say_that_it_does_not_open(record["presentation"]["box"], disclosure_agent_secret_scalar) for record in presentation_records]
  require_that(opened_by_hand == [identifiers_by_robot[name] for name in who_made], "the boxes do not open, with the key of the private notes, to the identifiers of the robots that made them", str(opened_by_hand))
  keys_of_the_controls = (123456789, disclosure_agent_secret_scalar + 1, 1)
  for key_of_a_control in keys_of_the_controls:
    require_that(all(open_a_box_by_hand_with_a_key_or_say_that_it_does_not_open(record["presentation"]["box"], key_of_a_control) is None for record in presentation_records),
                 "control: a key that is not the Disclosure Agent's opened a box", str(key_of_a_control))
  require_that(derive_public_key_point_from_canonical_secret_scalar(disclosure_agent_secret_scalar) == disclosure_agent_public_key, "the key of the private notes is not the key that the shop used")
  require_that(len({tuple(record["presentation"]["box"][:2]) for record in presentation_records}) == 3, "two presentations have the same ephemeral public key R")

  # ---- the log: unbroken by the library and by hand; every damaged copy is found by both
  entries = transcript["the_log_entries_of_the_disclosure_agent"]
  require_that(len(entries) == 5, "the log should hold 5 entries", str(len(entries)))
  require_that(verify_disclosure_request_log_entries_form_an_unbroken_chain_or_raise(entries) == transcript["the_last_entry_hash_that_an_auditor_kept"], "the last hash of the library's audit is not the one the program kept")
  require_that(find_what_is_wrong_with_a_log_chain_by_hand(entries) is None and entries[-1]["entry_hash"] == transcript["the_last_entry_hash_that_an_auditor_kept"], "the hand-written chain check does not accept the log")
  damaged_copies: Dict[str, List[Dict[str, Any]]] = {}
  one_reason_changed = copy.deepcopy(entries)
  one_reason_changed[0]["record"]["reason"] = "the request was granted"
  damaged_copies["one reason changed"] = one_reason_changed
  one_decision_changed = copy.deepcopy(entries)
  one_decision_changed[3]["record"]["decision"] = "granted_and_opened"
  damaged_copies["one refusal changed into a grant"] = one_decision_changed
  one_entry_dropped = copy.deepcopy(entries)
  del one_entry_dropped[2]
  damaged_copies["the entry that opened the box dropped"] = one_entry_dropped
  two_entries_swapped = copy.deepcopy(entries)
  two_entries_swapped[1], two_entries_swapped[2] = two_entries_swapped[2], two_entries_swapped[1]
  damaged_copies["two entries swapped"] = two_entries_swapped
  one_entry_repeated = copy.deepcopy(entries)
  one_entry_repeated.insert(1, copy.deepcopy(entries[0]))
  damaged_copies["one entry repeated"] = one_entry_repeated
  one_hash_changed = copy.deepcopy(entries)
  one_hash_changed[1]["entry_hash"] = change_the_last_hexadecimal_digit_of_a_wire_text(one_hash_changed[1]["entry_hash"])
  damaged_copies["one entry hash changed"] = one_hash_changed
  for name_of_the_damage, damaged_entries in damaged_copies.items():
    found_by_the_library = False
    try:
      verify_disclosure_request_log_entries_form_an_unbroken_chain_or_raise(damaged_entries)
    except DisclosureLogChainBroken:
      found_by_the_library = True
    require_that(found_by_the_library, f"the library's audit did not find the damage '{name_of_the_damage}'")
    require_that(find_what_is_wrong_with_a_log_chain_by_hand(damaged_entries) is not None, f"the hand-written chain check did not find the damage '{name_of_the_damage}'")
  cut_short = entries[:-1]
  require_that(verify_disclosure_request_log_entries_form_an_unbroken_chain_or_raise(cut_short) != transcript["the_last_entry_hash_that_an_auditor_kept"] and find_what_is_wrong_with_a_log_chain_by_hand(cut_short) is None,
               "control: a log cut short must be an unbroken chain that ends at another hash")
  print(f"      {len(presentation_records)} presentations accepted by the Python AND the JavaScript verifier in {number_of_accepted} judgements (nickname and box equal the kept ones), {len(judged) - number_of_accepted} controls refused by both with the named codes; "
        f"by hand: nicknames of robot 1, robot 2, robot 1, and each box opens (with the key of the private notes) to its robot's identifier, no other key opens one; the log is an unbroken chain by the library "
        f"and by hand and {len(damaged_copies)} damaged copies are found by both")
  evidence["presentations_judged_by_each_language"] = number_of_accepted
  evidence["controls_refused_by_each_language"] = len(judged) - number_of_accepted
  evidence["who_made_the_presentations_in_the_order_of_the_visits"] = who_made
  evidence["damaged_copies_of_the_log_found_by_both_audits"] = len(damaged_copies)


# ==========================================================================================================================================================================
# Check 3: nothing that identifies a robot reached a party that should not have it

def write_down_the_forms_of_a_number(number: int) -> List[str]:
  """Every form in which a secret number could be written down (decimal; hexadecimal in both cases, with and without 0x and padded to 64 digits)."""
  return sorted({str(number), format(number, "x"), format(number, "X"), "0x" + format(number, "x"), format(number, "064x"), format(number, "064X"), "0x" + format(number, "064x")})


def write_down_the_forms_of_a_wire_text(wire_text: str) -> List[str]:
  without_prefix = wire_text[2:]
  return sorted({wire_text, wire_text.lower(), without_prefix.lower(), without_prefix.upper(), str(int(without_prefix, 16))})


def collect_the_private_forms(private_notes: Dict[str, Any]) -> Dict[str, Dict[str, List[str]]]:
  """The written forms of every private value, by owner and kind. Robots: secret, commitment, identifier, the identifier number (decimal and hexadecimal). The Disclosure Agent: its key and each share."""
  forms: Dict[str, Dict[str, List[str]]] = {}
  for robot_name, notes in private_notes["robots"].items():
    identifier_number = convert_canonical_identifier_text_to_identifier_number(notes["canonical_identifier_text"])
    forms[robot_name] = {"secret": write_down_the_forms_of_a_number(int(notes["secret_decimal_text"])), "commitment": write_down_the_forms_of_a_wire_text(notes["commitment_wire_text"]),
                         "identifier": [notes["canonical_identifier_text"]], "identifier number": [str(identifier_number), format(identifier_number, "x")]}
  forms["the Disclosure Agent"] = {"key": write_down_the_forms_of_a_number(int(private_notes["disclosure_agent_secret_decimal_text"]))}
  for share in private_notes["disclosure_agent_key_shares"]:
    forms[f"key share {share['index']}"] = {"share": write_down_the_forms_of_a_number(int(share["share_scalar_decimal_text"]))}
  return forms


def find_the_private_values_that_occur_in_a_text(text: str, forms_by_owner_and_kind: Dict[str, Dict[str, List[str]]], kinds_to_look_for: Set[str]) -> List[str]:
  found = []
  for owner, forms_by_kind in forms_by_owner_and_kind.items():
    for kind, forms in forms_by_kind.items():
      if kind in kinds_to_look_for and any(form in text for form in forms):
        found.append(f"{owner}: {kind}")
  return found


def list_the_paths_of_the_strings_that_contain_one_of_these_texts(value: Any, texts: Sequence[str], path: Tuple[Any, ...] = ()) -> List[Tuple[Any, ...]]:
  if isinstance(value, str):
    return [path] if any(text in value for text in texts) else []
  paths: List[Tuple[Any, ...]] = []
  if isinstance(value, dict):
    for member_name, inner in value.items():
      paths += list_the_paths_of_the_strings_that_contain_one_of_these_texts(inner, texts, path + (member_name,))
  elif isinstance(value, list):
    for position, inner in enumerate(value):
      paths += list_the_paths_of_the_strings_that_contain_one_of_these_texts(inner, texts, path + (position,))
  return paths


def work_out_where_the_identifier_of_robot_one_may_be_in_the_transcript(transcript: Dict[str, Any]) -> Set[Tuple[Any, ...]]:
  """The three places that the story puts it, found by position: the third answer that the shop received, the third request that the Disclosure Agent answered, the third log entry."""
  answers_to_the_shop = [position for position, record in enumerate(transcript["received_by_the_shop"]) if record["kind"] == "the_disclosure_agent_answered_a_request"]
  return {("received_by_the_shop", answers_to_the_shop[2], "canonical_identifier_text"), ("received_by_the_disclosure_agent", 2, "answer", "canonical_identifier_text"),
          ("the_log_entries_of_the_disclosure_agent", 2, "record", "identifier")}


def collect_the_values_that_belong_to_visits(transcript: Dict[str, Any]) -> Dict[str, str]:
  """What the shop received from each visit (nickname, challenge, scope, proof, the three members of the box) and where it is (its origin): the List Publisher must never see any of it."""
  values: Dict[str, str] = {}
  for position, record in enumerate(list_the_presentations_that_the_shop_received(transcript["received_by_the_shop"]), start=1):
    for member_name in ("nickname", "challenge", "scope", "proof"):
      values[f"{member_name} of presentation {position}"] = record["presentation"][member_name]
    for box_position, box_member in enumerate(record["presentation"]["box"]):
      values[f"box member {box_position} of presentation {position}"] = box_member
  values["origin of the shop"] = SHOP_ORIGIN
  values["host of the shop"] = "shop.example"
  return values


def load_the_demonstration_program_as_a_module() -> Any:
  """The program of the copy under test, loaded as a module by its path (it runs nothing when it is imported: its `main()` is guarded)."""
  specification = importlib.util.spec_from_file_location("the_demonstration_program_of_r5_under_test", PROJECT_ROOT / PROGRAM_PATH_RELATIVE_TO_THE_PROJECT)
  require_that(specification is not None and specification.loader is not None, "the demonstration program cannot be loaded as a module")
  module = importlib.util.module_from_spec(specification)
  specification.loader.exec_module(module)
  return module


def show_that_the_recorder_of_the_list_publishers_requests_writes_down_what_a_request_held() -> int:
  """The program's own recorder around the List Publisher is fed two requests of this file's own. Every claim of check 3 about what the List Publisher received rests on what this recorder
  wrote down, so a recorder that dropped the query, the body, the path or a header name would make 'the List Publisher received no visit' true for the wrong reason. Returns the number of requests fed."""
  program = load_the_demonstration_program_as_a_module()
  requests_to_feed = (
    {"REQUEST_METHOD": "GET", "PATH_INFO": "/airs-zkpr/v1/a-path-of-the-control", "QUERY_STRING": "shop=https://shop.example&agent=urn:aid:test:id-bcdfg-hjkmn-pqrst-vwxzb", "body": b"",
     "HTTP_ACCEPT": "application/json", "expected_header_names": ["accept"]},
    {"REQUEST_METHOD": "POST", "PATH_INFO": "/airs-zkpr/v1/another-path-of-the-control", "QUERY_STRING": "", "body": b'{"a_member_of_the_control": "a value of the control"}',
     "HTTP_AUTHORIZATION": "Bearer x", "HTTP_X_ANOTHER_HEADER": "1", "expected_header_names": ["authorization", "x-another-header"]})
  for request in requests_to_feed:
    records: List[Dict[str, Any]] = []
    seen_by_the_wrapped_application: List[Tuple[str, str, bytes]] = []
    statuses_given_to_the_server: List[str] = []

    def wrapped_application_that_answers_ok(environ, start_response):
      seen_by_the_wrapped_application.append((environ["REQUEST_METHOD"], environ["PATH_INFO"], environ["wsgi.input"].read()))
      start_response("200 OK", [("Content-Type", "text/plain")])
      return [b"an answer of the control"]

    def start_response_of_the_server(status, response_headers, exc_info=None):
      statuses_given_to_the_server.append(status)

    environ = {key: value for key, value in request.items() if key not in ("body", "expected_header_names")}
    environ["CONTENT_LENGTH"] = str(len(request["body"]))
    environ["wsgi.input"] = io.BytesIO(request["body"])
    recorder = program.RecordingMiddlewareThatNotesEveryRequestThatTheWrappedPublisherReceives(wrapped_application_that_answers_ok, records)
    answer = recorder(environ, start_response_of_the_server)
    label = f"the {request['REQUEST_METHOD']} request of the control"
    require_that(answer == [b"an answer of the control"] and statuses_given_to_the_server == ["200 OK"], f"the recorder changed the answer or the status of {label}")
    require_that(seen_by_the_wrapped_application == [(request["REQUEST_METHOD"], request["PATH_INFO"], request["body"])], f"the recorder changed what the wrapped application received for {label}")
    require_that(len(records) == 1, f"the recorder did not write down exactly one record for {label}", str(records))
    record = records[0]
    require_that(record["method"] == request["REQUEST_METHOD"] and record["path"] == request["PATH_INFO"] and record["query"] == request["QUERY_STRING"]
                 and record["body_text"] == request["body"].decode("utf-8") and record["answer_status"] == "200 OK" and record["header_names_that_were_sent"] == request["expected_header_names"],
                 f"the recorder did not write down the method, the path, the query, the body, the header names and the status of {label}", str(record))
  return len(requests_to_feed)


def check_3_nothing_that_identifies_a_robot_reached_a_party_that_should_not_have_it(material: Material, evidence: Dict[str, Any]) -> None:
  transcript, private_notes = require_the_material_of_a_finished_run(material)
  private_forms = collect_the_private_forms(private_notes)
  for owner, forms_by_kind in private_forms.items():
    for kind, forms in forms_by_kind.items():
      require_that(all(len(form) >= 8 for form in forms), f"a private form of {owner} ({kind}) is shorter than 8 characters, which a text search cannot tell from chance")
  json_of = lambda value: json.dumps(value, sort_keys=True)  # noqa: E731
  kinds_that_no_text_may_hold = {"secret", "key", "share"}
  everything_but_the_list_publishers_requests = {key: value for key, value in transcript.items() if key != "received_by_the_list_publisher"}
  texts_that_must_hold_no_secret_and_no_commitment = {
    "the program's output": material.output_text, "the program's error output": material.error_text, "the transcript (without the List Publisher's requests)": json_of(everything_but_the_list_publishers_requests),
    "everything the shop received": json_of(transcript["received_by_the_shop"]), "everything the Disclosure Agent received": json_of(transcript["received_by_the_disclosure_agent"]),
    "everything the key share holders received": json_of(transcript["received_by_each_key_share_holder"]), "the log": json_of(transcript["the_log_entries_of_the_disclosure_agent"])}
  for label, text in texts_that_must_hold_no_secret_and_no_commitment.items():
    found = find_the_private_values_that_occur_in_a_text(text, private_forms, kinds_that_no_text_may_hold | {"commitment"})
    require_that(not found, f"{label} holds a private value", f"({found})")
  # the List Publisher legitimately receives each robot's commitment (that is what enrolling is) and the token of the Registrar, but never a secret, a key or a share
  found_at_the_list_publisher = find_the_private_values_that_occur_in_a_text(json_of(transcript["received_by_the_list_publisher"]), private_forms, kinds_that_no_text_may_hold)
  require_that(not found_at_the_list_publisher, "what the List Publisher received holds a secret, a key or a share", f"({found_at_the_list_publisher})")
  # ---- the published list holds no identifier and no identifier number (the entry of an agent is one hash)
  list_text = transcript["the_sealed_list_text_that_the_robots_used"]
  found_in_the_list = find_the_private_values_that_occur_in_a_text(list_text, private_forms, {"identifier", "identifier number", "commitment", "secret"})
  require_that(not found_in_the_list, "the published list holds an identifier, an identifier number, a commitment or a secret of a robot", f"({found_in_the_list})")
  require_that("urn:aid:" not in list_text, "the published list holds the start of an identifier")
  # ---- the identifier of robot 2 is nowhere; the identifier of robot 1 is where the story puts it and nowhere else
  identifier_of_robot_one = private_notes["robots"]["robot 1"]["canonical_identifier_text"]
  identifier_of_robot_two = private_notes["robots"]["robot 2"]["canonical_identifier_text"]
  require_that(identifier_of_robot_two not in material.output_text and identifier_of_robot_two not in material.error_text, "the identifier of robot 2 is in the program's output")
  paths_of_robot_two = list_the_paths_of_the_strings_that_contain_one_of_these_texts(everything_but_the_list_publishers_requests, [identifier_of_robot_two])
  require_that(paths_of_robot_two == [], "the identifier of robot 2 is in the transcript", str(paths_of_robot_two))
  allowed_paths_of_robot_one = work_out_where_the_identifier_of_robot_one_may_be_in_the_transcript(transcript)
  paths_of_robot_one = list_the_paths_of_the_strings_that_contain_one_of_these_texts(everything_but_the_list_publishers_requests, [identifier_of_robot_one])
  require_that(set(paths_of_robot_one) == allowed_paths_of_robot_one and len(paths_of_robot_one) == 3,
               "the identifier of robot 1 is not exactly in the three places that the story puts it (the answer to the shop, the answer of the Disclosure Agent, its log entry 3)", f"(found at {paths_of_robot_one})")
  lines_of_the_output_with_the_identifier_of_robot_one = [line for line in material.output_text.splitlines() if identifier_of_robot_one in line]
  require_that(len(lines_of_the_output_with_the_identifier_of_robot_one) == 2 and "The box opened. The shop receives the identifier" in lines_of_the_output_with_the_identifier_of_robot_one[0]
               and lines_of_the_output_with_the_identifier_of_robot_one[1].lstrip().startswith("entry 3  granted_and_opened"),
               "the identifier of robot 1 is not printed exactly where the box opens and in the log's third entry", str(lines_of_the_output_with_the_identifier_of_robot_one))
  # ---- the List Publisher received no visit; a key share holder received nothing but R
  visit_values = collect_the_values_that_belong_to_visits(transcript)
  text_of_the_list_publisher = json_of(transcript["received_by_the_list_publisher"])
  visit_values_found_at_the_list_publisher = [label for label, value in visit_values.items() if value in text_of_the_list_publisher]
  require_that(not visit_values_found_at_the_list_publisher, "what the List Publisher received holds values that belong to a visit", f"({visit_values_found_at_the_list_publisher})")
  for holder_index, records_of_the_holder in transcript["received_by_each_key_share_holder"].items():
    for record in records_of_the_holder:
      require_that(set(record.keys()) == {"box_ephemeral_public_key", "was_delivered_to_the_holder"} and len(record["box_ephemeral_public_key"]) == 2,
                   f"a request to key share holder {holder_index} holds something besides R", str(record.keys()))
  masked_numbers_of_the_boxes = [record["presentation"]["box"][2] for record in list_the_presentations_that_the_shop_received(transcript["received_by_the_shop"])]
  text_of_the_holders = json_of(transcript["received_by_each_key_share_holder"])
  require_that(not any(masked_number in text_of_the_holders for masked_number in masked_numbers_of_the_boxes), "a key share holder received the masked identifier c of a box")

  # ---- the scanners must see what they look for: plant each kind of value, and an identifier in the wrong place, and find it
  first_robot_forms = private_forms["robot 1"]
  for kind in ("secret", "commitment", "identifier", "identifier number"):
    planted = "harmless text " + first_robot_forms[kind][0] + " more harmless text"
    require_that(find_the_private_values_that_occur_in_a_text(planted, private_forms, {kind}) == [f"robot 1: {kind}"], f"control: the scanner did not find a planted {kind}")
  planted_key = "harmless text " + private_forms["the Disclosure Agent"]["key"][0] + " more"
  require_that(find_the_private_values_that_occur_in_a_text(planted_key, private_forms, {"key"}) == ["the Disclosure Agent: key"], "control: the scanner did not find a planted key of the Disclosure Agent")
  # (the owners that the scanner must report for a planted share are worked out here by a plain membership test, not assumed to be key share 2 alone: if the shares were all one number -- the defect
  # that check 5 is there to find -- the scanner would rightly name all five, and this control must not be what stops the gate before check 5 can say so)
  planted_share_form = private_forms["key share 2"]["share"][0]
  owners_of_the_planted_share_form = [f"{owner}: share" for owner, forms_by_kind in private_forms.items() if planted_share_form in forms_by_kind.get("share", [])]
  require_that(find_the_private_values_that_occur_in_a_text("harmless text " + planted_share_form + " more", private_forms, {"share"}) == owners_of_the_planted_share_form and "key share 2: share" in owners_of_the_planted_share_form,
               "control: the scanner did not find a planted key share, or named other owners than those whose forms hold it", str(owners_of_the_planted_share_form))
  copy_with_robot_two_in_the_answer = copy.deepcopy(transcript)
  copy_with_robot_two_in_the_answer["received_by_the_shop"][0]["challenge"] = identifier_of_robot_two
  require_that(list_the_paths_of_the_strings_that_contain_one_of_these_texts(copy_with_robot_two_in_the_answer, [identifier_of_robot_two]) == [("received_by_the_shop", 0, "challenge")],
               "control: the path finder did not find a planted identifier of robot 2")
  copy_with_robot_one_before_the_opening = copy.deepcopy(transcript)
  copy_with_robot_one_before_the_opening["received_by_the_shop"][1]["kept_nickname"] = identifier_of_robot_one
  require_that(set(list_the_paths_of_the_strings_that_contain_one_of_these_texts(copy_with_robot_one_before_the_opening, [identifier_of_robot_one])) != allowed_paths_of_robot_one,
               "control: an identifier of robot 1 at the visit (before the opening) must make the set of places differ from the allowed one")
  require_that("nickname of presentation 1" in [label for label, value in visit_values.items() if value in text_of_the_list_publisher + " " + visit_values["nickname of presentation 1"]],
               "control: planting the nickname in the List Publisher's records must make the scan for visit values find it")
  require_that("box member 2 of presentation 1" in [label for label, value in visit_values.items() if value in json_of(transcript["received_by_each_key_share_holder"]) + " " + visit_values["box member 2 of presentation 1"]],
               "control: planting c in the key share holders' records must make the scan find it")
  number_of_requests_fed_to_the_recorder = show_that_the_recorder_of_the_list_publishers_requests_writes_down_what_a_request_held()
  print(f"      the program's own recorder of the List Publisher's requests wrote down the method, path, query, body, header names and status of {number_of_requests_fed_to_the_recorder} requests of this gate's own")
  print(f"      searched {len(texts_that_must_hold_no_secret_and_no_commitment)} texts for the written forms of {sum(len(forms) for forms_by_kind in private_forms.values() for forms in forms_by_kind.values())} private values "
        f"(secrets, commitments, the Disclosure Agent's key, the five shares, identifiers): none found; the list holds no identifier; the identifier of robot 2 is nowhere; the identifier of robot 1 is in "
        f"exactly the 3 places of the story and on 2 lines of the output; the List Publisher's {len(transcript['received_by_the_list_publisher'])} requests hold none of {len(visit_values)} visit values; "
        f"the key share holders received R only; planted values are found")
  evidence["texts_searched_for_private_values"] = len(texts_that_must_hold_no_secret_and_no_commitment) + 2
  evidence["requests_of_the_gate_fed_to_the_recorder_of_the_list_publishers_requests"] = number_of_requests_fed_to_the_recorder
  evidence["places_of_the_identifier_of_robot_one_in_the_transcript"] = sorted(str(path) for path in paths_of_robot_one)


# ==========================================================================================================================================================================
# Check 4: what the policy, the log and the key share holders recorded -- computed from the raw records

def check_4_what_the_policy_the_log_and_the_key_share_holders_recorded(material: Material, evidence: Dict[str, Any]) -> None:
  transcript, private_notes = require_the_material_of_a_finished_run(material)
  entries = transcript["the_log_entries_of_the_disclosure_agent"]
  requests = transcript["received_by_the_disclosure_agent"]
  require_that(len(entries) == 5 and len(requests) == 5, "the log and the Disclosure Agent's requests should both hold 5 items", f"{len(entries)} {len(requests)}")
  presentation_records = list_the_presentations_that_the_shop_received(transcript["received_by_the_shop"])
  box_of_the_harmful_visit = list(presentation_records[2]["presentation"]["box"])
  box_of_robot_two = list(presentation_records[1]["presentation"]["box"])
  court_order_text = transcript["the_court_order_text_for_the_box_of_the_harmful_visit"]
  digest_of_the_harmful_box = hashlib.sha256("|".join(box_of_the_harmful_visit).encode("utf-8")).hexdigest()
  digest_of_the_box_of_robot_two = hashlib.sha256("|".join(box_of_robot_two).encode("utf-8")).hexdigest()
  require_that(digest_of_the_harmful_box != digest_of_the_box_of_robot_two, "the two boxes have the same digest")
  require_that(digest_of_the_harmful_box in court_order_text and digest_of_the_box_of_robot_two not in court_order_text and court_order_text.startswith("COURT ORDER "),
               "the court order does not name exactly the box of the harmful visit by its digest")
  expected_boxes = [box_of_the_harmful_visit, box_of_the_harmful_visit, box_of_the_harmful_visit, box_of_robot_two, box_of_the_harmful_visit]
  expected_requesters = [REQUESTER_TEXT_OF_THE_SHOP] * 4 + [REQUESTER_TEXT_OF_THE_OUTSIDER]
  for position in range(5):
    decision_expected, reason_expected = THE_FIVE_REQUESTS_AS_THE_PUBLISHED_CONDITIONS_DECIDE_THEM[position]
    record = entries[position]["record"]
    request = requests[position]
    label = f"request {position + 1}"
    require_that(request["box"] == expected_boxes[position] and request["requester"] == expected_requesters[position], f"{label} was not about the box and from the requester that the story says")
    require_that(record["decision"] == decision_expected and record["reason"] == reason_expected, f"the log's record of {label} does not hold the decision and the reason of the published conditions",
                 f"(got {record['decision']!r} / {record['reason']!r})")
    require_that(record["requester"] == expected_requesters[position], f"the log's record of {label} names another requester")
    require_that(record["box_digest"] == hashlib.sha256("|".join(request["box"]).encode("utf-8")).hexdigest(), f"the box digest in the log's record of {label} is not the SHA-256 of the box that the Disclosure Agent received")
    require_that(record["evidence_digest"] == hashlib.sha256(request["evidence_text"].encode("utf-8")).hexdigest(), f"the evidence digest in the log's record of {label} is not the SHA-256 of the evidence that the Disclosure Agent received")
    require_that(request["answer"]["log_sequence_number"] == position + 1 and entries[position]["sequence_number"] == position + 1, f"{label} was not recorded as entry {position + 1}")
    require_that(request["answer"]["was_opened"] == (decision_expected == "granted_and_opened"), f"the answer to {label} says it opened or did not open another way than the log")
    require_that((record["identifier"] is not None) == (position == 2) and (request["answer"]["canonical_identifier_text"] is not None) == (position == 2), f"an identifier is in the answer or in the record of {label} when it should not be, or missing")
  require_that(requests[0]["evidence_text"] != court_order_text and all(request["evidence_text"] == court_order_text for request in requests[1:]), "the evidence of the requests is not: an internal report, then the court order four times")
  require_that(not requests[0]["evidence_text"].startswith("COURT ORDER "), "the evidence of the first request must not be a court order")
  require_that(entries[2]["record"]["identifier"] == private_notes["robots"]["robot 1"]["canonical_identifier_text"], "the identifier in the granted record is not robot 1's")
  # ---- what the shop was told by the Disclosure Agent, in order
  answers_to_the_shop = list_the_answers_that_the_shop_received_from_the_disclosure_agent(transcript["received_by_the_shop"])
  require_that(len(answers_to_the_shop) == 4, "the shop should have received 4 answers (the outsider is not the shop)", str(len(answers_to_the_shop)))
  require_that([answer["about_the_box_of"] for answer in answers_to_the_shop] == ["robot 1, second visit"] * 3 + ["robot 2"], "the shop's answers are not about the boxes that the story says")
  require_that([answer["was_opened"] for answer in answers_to_the_shop] == [False, False, True, False], "the shop's answers do not say: not opened, not opened, opened, not opened")
  require_that([answer["log_sequence_number"] for answer in answers_to_the_shop] == [1, 2, 3, 4], "the shop's answers do not carry the log's sequence numbers 1 to 4")
  position_of_the_first_answer = next(position for position, record in enumerate(transcript["received_by_the_shop"]) if record["kind"] == "the_disclosure_agent_answered_a_request")
  require_that(all(record["kind"] in ("a_challenge_was_sent_to_a_visitor", "a_presentation_was_received") for record in transcript["received_by_the_shop"][:position_of_the_first_answer]) and position_of_the_first_answer == 6,
               "the shop's answers do not come after its three visits (6 records: 3 challenges and 3 presentations)")
  # ---- what the key share holders were sent: exactly R of the harmful box; the holders that were away did not receive it; the holders asked in the order 1..5 and only as far as needed
  harmful_r = box_of_the_harmful_visit[:2]
  holders = transcript["received_by_each_key_share_holder"]
  require_that(sorted(holders.keys()) == [str(index) for index in range(1, NUMBER_OF_KEY_SHARES + 1)], "the transcript does not hold the requests of exactly the five key share holders")
  away = THE_INDEXES_OF_THE_KEY_SHARE_HOLDERS_THAT_ARE_AWAY_DURING_THE_SECOND_REQUEST
  for index in range(1, NUMBER_OF_KEY_SHARES + 1):
    expected_for_this_holder = [{"box_ephemeral_public_key": harmful_r, "was_delivered_to_the_holder": index not in away}]  # the second request: asked, delivered unless the holder is away
    if index <= THRESHOLD_OF_KEY_SHARES:
      expected_for_this_holder.append({"box_ephemeral_public_key": harmful_r, "was_delivered_to_the_holder": True})  # the third request: the first three are asked, and answer
    require_that(holders[str(index)] == expected_for_this_holder, f"the requests that key share holder {index} was sent are not those of the story", f"(got {holders[str(index)]})")
  number_delivered = sum(1 for records in holders.values() for record in records if record["was_delivered_to_the_holder"])
  require_that(number_delivered == 2 + THRESHOLD_OF_KEY_SHARES, "the number of requests that reached a key share holder is not 2 (second request) + 3 (third request)", str(number_delivered))
  require_that(all(request["evidence_text"] != "" for request in requests), "a request has no evidence")
  # ---- the published conditions are in the output and the transcript, all five
  for number in range(1, 6):
    require_that(f"  {number}. " in transcript["published_conditions_of_the_disclosure_agent_as_text"] and f"  {number}. " in material.output_text, f"the published conditions do not hold condition {number}")
  print(f"      5 requests decided as the published conditions say ({', '.join(decision for decision, _reason in THE_FIVE_REQUESTS_AS_THE_PUBLISHED_CONDITIONS_DECIDE_THEM)}); the digests in the log are the SHA-256 "
        f"of the boxes and evidence that the Disclosure Agent received; one granted record holds the identifier of robot 1, the others none; the shop's 4 answers match; the {NUMBER_OF_KEY_SHARES} holders were sent "
        f"R of the harmful box {number_delivered} times in all (the three away holders never received it in the second request)")
  evidence["decisions_in_order"] = [entry["record"]["decision"] for entry in entries]
  evidence["requests_that_reached_a_key_share_holder"] = number_delivered


# ==========================================================================================================================================================================
# Check 5: the key is never in one place and never shown

def check_5_the_key_is_never_in_one_place_and_never_shown(material: Material, evidence: Dict[str, Any]) -> None:
  transcript, private_notes = require_the_material_of_a_finished_run(material)
  disclosure_agent_secret_scalar = int(private_notes["disclosure_agent_secret_decimal_text"])
  shares = [ShamirShareOfTheDisclosureAgentSecret(share["index"], int(share["share_scalar_decimal_text"])) for share in private_notes["disclosure_agent_key_shares"]]
  require_that([share.index for share in shares] == list(range(1, NUMBER_OF_KEY_SHARES + 1)), "the private notes do not hold the shares 1 to 5")
  require_that(all(share.share_scalar != disclosure_agent_secret_scalar for share in shares) and len({share.share_scalar for share in shares}) == NUMBER_OF_KEY_SHARES,
               "a share equals the key, or two shares are equal (the sharing is not a sharing)")
  for chosen in itertools.combinations(shares, THRESHOLD_OF_KEY_SHARES):
    require_that(combine_shamir_shares_into_the_secret_for_the_key_ceremony_or_tests_only(list(chosen)) == disclosure_agent_secret_scalar,
                 "three shares do not rebuild the key", str([share.index for share in chosen]))
  for chosen in itertools.combinations(shares, THRESHOLD_OF_KEY_SHARES - 1):
    require_that(combine_shamir_shares_into_the_secret_for_the_key_ceremony_or_tests_only(list(chosen)) != disclosure_agent_secret_scalar,
                 "two shares rebuild the key", str([share.index for share in chosen]))
  for chosen in itertools.combinations(shares, 1):
    require_that(chosen[0].share_scalar != disclosure_agent_secret_scalar, "one share is the key")
  require_that(derive_public_key_point_from_canonical_secret_scalar(disclosure_agent_secret_scalar) == (decode_field_element_from_wire_text(transcript["disclosure_agent_public_key_wire_texts"][0]),
                                                                                                 decode_field_element_from_wire_text(transcript["disclosure_agent_public_key_wire_texts"][1])),
               "the key of the private notes does not give the public key that the shop used")
  require_that((transcript["number_of_key_share_holders"], transcript["number_of_key_share_holders_that_must_answer"]) == (NUMBER_OF_KEY_SHARES, THRESHOLD_OF_KEY_SHARES), "the transcript does not say 5 holders and 3 needed")
  # ---- no form of the key or of a share anywhere in what the program showed or recorded
  forms_of_the_key_and_the_shares = {"key": write_down_the_forms_of_a_number(disclosure_agent_secret_scalar)}
  for share in shares:
    forms_of_the_key_and_the_shares[f"share {share.index}"] = write_down_the_forms_of_a_number(share.share_scalar)
  json_of_the_whole_transcript = json.dumps(transcript, sort_keys=True)
  for label, text in (("the output", material.output_text), ("the error output", material.error_text), ("the whole transcript", json_of_the_whole_transcript)):
    found = [name for name, forms in forms_of_the_key_and_the_shares.items() if any(form in text for form in forms)]
    require_that(not found, f"{label} holds a form of the key or of a share", str(found))
  def names_of_the_key_and_the_shares_whose_forms_occur_in(text: str) -> List[str]:
    return [name for name, forms in forms_of_the_key_and_the_shares.items() if any(form in text for form in forms)]

  for name, forms in forms_of_the_key_and_the_shares.items():
    for form in forms:
      require_that(names_of_the_key_and_the_shares_whose_forms_occur_in(json_of_the_whole_transcript + " " + form) == [name], f"control: planting the form {form[:12]}... of {name} in the transcript must be seen as that value and no other")
  # ---- the program text never calls the function that rebuilds the key (the library says: for the key ceremony and for tests)
  name_of_the_function_that_rebuilds_the_key = "combine_shamir_shares_into_the_secret_for_the_key_ceremony_or_tests_only"
  require_that(name_of_the_function_that_rebuilds_the_key not in material.program_source_text, "the program text names the function that rebuilds the key")
  require_that("split_the_secret_into_shamir_shares_for_a_threshold_of_parties(" in material.program_source_text and "BoxOpeningByCombiningPartialOpeningsOfKeyShareHolders(" in material.program_source_text,
               "the program text does not split the key and open boxes by combining partial openings")
  print(f"      the five shares: any 3 rebuild the key whose public key the shop used (10 of 10), no 2 do (10 of 10), no share is the key; no form of the key or of a share is in the output, the error output "
        f"or the transcript; the program never names the function that rebuilds the key; the scan finds each planted form")
  evidence["triples_of_shares_that_rebuild_the_key"] = 10
  evidence["pairs_of_shares_that_do_not"] = 10


# The checks in their order, each as (description, function(evidence, material)); the gate runs them in this order, and tools/mutation_checks_of_the_phase_5_gates.py runs them against
# deliberately broken copies of the program and of the libraries.
CHECKS = [
  ("the program runs to the end as a user runs it: exit 0, empty error output, seven steps in order, three acceptances, the five answers of the Disclosure Agent with the reasons of its published "
   "conditions; the output is saved; `make -n demo-r5` names it",
   lambda evidence, material: check_1_the_program_runs_to_the_end_and_tells_the_story_in_order(material, evidence)),
  ("the story is confirmed by others: the presentations are accepted again by the Python and the JavaScript verifier (real proofs), the controls are refused, the nicknames are worked out by hand, the boxes "
   "open with the key of the private notes to the right identifiers, and the log is an unbroken chain by the library and by hand",
   lambda evidence, material: check_2_the_story_is_confirmed_by_the_library_in_both_languages_and_by_hand(material, evidence)),
  ("no secret, commitment, key or share reached a screen, a shop, the Disclosure Agent, a key share holder or the transcript; the list holds no identifier; the identifier of robot 1 is only where the box "
   "opens; robot 2's is nowhere; the List Publisher received no visit -- the scanner finds planted values",
   lambda evidence, material: check_3_nothing_that_identifies_a_robot_reached_a_party_that_should_not_have_it(material, evidence)),
  ("what the policy, the log and the key share holders recorded, computed from the raw records: the five decisions, the digests of the boxes and of the evidence, the one identifier, the shop's four "
   "answers, and R as the only thing a key share holder was sent",
   lambda evidence, material: check_4_what_the_policy_the_log_and_the_key_share_holders_recorded(material, evidence)),
  ("the key is never in one place and never shown: any three of the five shares rebuild the key, no two do, no form of the key or a share is shown, the program never rebuilds the key",
   lambda evidence, material: check_5_the_key_is_never_in_one_place_and_never_shown(material, evidence))]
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
  toolchain.write_evidence_json("phase_c5_5_r5_demonstration", evidence)
  print(f"      whole gate {evidence['seconds_whole_gate_without_the_program']} s (the program itself took {material.seconds:.1f} s of it)")
  print("\n=== ALL PHASE 5 R5-DEMONSTRATION (C5.5) CHECKS PASS ===")


if __name__ == "__main__":
  main()
