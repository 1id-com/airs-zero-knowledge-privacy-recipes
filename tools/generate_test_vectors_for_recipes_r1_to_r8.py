"""Makes the test vector files vectors/<recipe directory>.json (format airs-zkpr-test-vectors-v1, described in vectors/README.md) for the recipes R1 to R8.

A MAKER RUN BY HAND, NEVER BY A GATE: a Groth16 proof is random, so each run makes different proofs; a vector file is made once and then FROZEN (the gate C8.1 reads the frozen files and runs
them with both libraries). Run it again only to add recipes or cases, and then commit the new files:
  .venv312/bin/python tools/generate_test_vectors_for_recipes_r1_to_r8.py [--only r1 r2 r3 r6 r7 ...] [--output-directory vectors]

WHERE THE EXPECTED VERDICTS COME FROM (the oracle): the expected reason of every refused case is written HERE by hand, from the meaning of the code in spec/error_codes.json and its
`verification_order` (the first check that fails decides the code), never from the output of either library; the expected values of function vectors are computed with the Python standard
library (hashlib, hmac) from the rule that the specification states, or are taken from a proof that a verifier accepted (the circuit is the oracle of a nickname), and the known answers of RFC 4231
are checked against the standard library here before they are used. A vector file therefore tests the libraries; it is not made by them. The proofs ARE made by the Python library (the one
thing that nothing else can make), and R1 also holds proofs made by the JavaScript library.

Every secret in a vector file is TEST DATA (derived from a public seed text) and is labelled as such; a vector file holds no private key of anything real.
"""
from __future__ import annotations

import argparse
import base64
import copy
import hashlib
import hmac
import json
import shutil
import sys
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "python"))
sys.path.insert(0, str(PROJECT_ROOT / "tools"))

import phase2_gate_helpers as helpers  # noqa: E402
import phase2_test_world_builder as world_builder  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.bn254_field_and_baby_jubjub_constants import BN254_SCALAR_FIELD_PRIME  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.protocol_conventions_and_encodings import encode_field_element_as_wire_text  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.signed_root_records import create_signed_root_record  # noqa: E402

VECTOR_FILE_FORMAT_TEXT = "airs-zkpr-test-vectors-v1"
TEST_DATA_WARNING_TEXT = ("TEST DATA ONLY: every secret and every key in this file is derived from a public seed text and can be recomputed by anyone; never use them for anything real. "
                          "The proofs were made once with the bundled DEVELOPMENT-ONLY proving keys (not the result of a real ceremony).")
BASE_FIELD_PRIME_Q = 21888242871839275222246405745257275088696311157297823662689037894645226208583
WORLD_ISSUED_AT = 1800000000
NOW_UNIX_SECONDS_OF_THE_VERIFIER = WORLD_ISSUED_AT + 100
ORIGIN_OF_THE_VERIFIER = "https://shop.example"
OTHER_ORIGIN = "https://other-shop.example"
PERIOD_OF_THE_VERIFIER = "2026-12"
OTHER_PERIOD = "2027-01"
SPECIFICATION_DIRECTORY = PROJECT_ROOT / "spec"

RECIPE_DIRECTORY_AND_NAME_AND_PARAMETERS_DIRECTORY_BY_SHORT_NAME = {
  "r1": ("r1-scoped-nickname-presentation", "scoped-nickname-presentation", "r1-scoped-nickname-presentation"),
  "r2": ("r2-list-membership-property-proof", "list-membership-property-proof", "r2-list-membership-property-proof"),
  "r3": ("r3-one-participation-per-hardware-unit", "one-participation-per-hardware-unit", "r1-scoped-nickname-presentation"),
  "r4": ("r4-speed-limit-numbered-tickets", "speed-limit-numbered-tickets", "r4-speed-limit-numbered-tickets"),
  "r5": ("r5-sealed-identifier-for-disclosure-agent", "sealed-identifier-for-disclosure-agent", "r5-sealed-identifier-for-disclosure-agent"),
  "r6": ("r6-rotating-presence-tags", "rotating-presence-tags", None),
  "r7": ("r7-person-fact-bound-to-agent-nickname", "person-fact-bound-to-agent-nickname", None),
  "r8": ("r8-invisible-reputation-presentation", "invisible-reputation-16-marks", "r8-invisible-reputation-16-marks"),
}


# ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
# small shared helpers
# ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------

def say(text: str) -> None:
  print(text, flush=True)


def read_the_string_to_field_prefix_text_from_the_specification() -> str:
  return json.loads((SPECIFICATION_DIRECTORY / "protocol_conventions.json").read_text(encoding="utf-8"))["string_to_field"]["prefix_text"]


def compute_string_to_field_with_the_standard_library_only(purpose_text: str, text: str) -> int:
  """The rule of spec/protocol_conventions.json (string_to_field), written a second time here so that no library output is needed: the first 31 octets of
  SHA-256(prefix_text, purpose, 0x00, UTF-8 text), read as a big-endian integer."""
  digest = hashlib.sha256(read_the_string_to_field_prefix_text_from_the_specification().encode("ascii") + purpose_text.encode("ascii") + b"\x00" + text.encode("utf-8")).digest()
  return int.from_bytes(digest[:31], "big")


def compute_sha256_hexadecimal_of_a_file(path_of_the_file: Path) -> str:
  return hashlib.sha256(path_of_the_file.read_bytes()).hexdigest()


def encode_a_proof_object_as_the_proof_text_of_a_presentation(proof_object: Any) -> str:
  return base64.b64encode(json.dumps(proof_object, separators=(",", ":")).encode("utf-8")).decode("ascii")


def decode_the_proof_text_of_a_presentation(proof_text: str) -> Any:
  return json.loads(base64.b64decode(proof_text))


def make_a_case(name: str, presentation: Any, expected_challenge: Any, expected_reason: Optional[str], *, members_that_a_refusal_leaves_empty: Sequence[str] = (),
                expected_when_accepted: Optional[Dict[str, Any]] = None, options_override: Optional[Dict[str, Any]] = None, roots_override: Optional[Dict[str, Any]] = None,
                marks_roots_override: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
  """One case of a presentation sequence. `expected_reason` None means ACCEPTED (and `expected_when_accepted` names what the verdict must carry); a reason means refused (and the
  members named in `members_that_a_refusal_leaves_empty` must be null)."""
  expected: Dict[str, Any] = {"is_valid": expected_reason is None, "reason_for_rejection": expected_reason}
  if expected_reason is None:
    expected.update(expected_when_accepted or {})
  else:
    expected.update({member_name: None for member_name in members_that_a_refusal_leaves_empty})
  case: Dict[str, Any] = {"name": name, "presentation": presentation, "expected_challenge": expected_challenge, "expected": expected}
  if options_override:
    case["options_override"] = options_override
  if roots_override:
    case["roots_override"] = roots_override
  if marks_roots_override:
    case["marks_roots_override"] = marks_roots_override
  return case


def arrange_cases_into_sequences_that_keep_every_case_independent(cases: List[Dict[str, Any]], name_of_the_control_case: str, replay_expected_reason: str = "challenge_already_used",
                                                                  members_that_a_refusal_leaves_empty: Sequence[str] = ()) -> List[Dict[str, Any]]:
  """A challenge is spent only by an ACCEPTED presentation. So: ONE sequence holds every refused case in its order, then the control (accepted), then the control again (the replay, refused with
  `challenge_already_used`) -- this also shows that a refusal does not spend the challenge; every other accepted case (a boundary) is a sequence of its own with a fresh registry."""
  refused_cases = [case for case in cases if case["expected"]["is_valid"] is False]
  accepted_cases = [case for case in cases if case["expected"]["is_valid"] is True]
  control_case = next(case for case in accepted_cases if case["name"] == name_of_the_control_case)
  replay_case = make_a_case(f"replay of the control: {name_of_the_control_case}", copy.deepcopy(control_case["presentation"]), control_case["expected_challenge"], replay_expected_reason,
                            members_that_a_refusal_leaves_empty=members_that_a_refusal_leaves_empty, options_override=control_case.get("options_override"),
                            roots_override=control_case.get("roots_override"), marks_roots_override=control_case.get("marks_roots_override"))
  sequences = [{"name": "every refused case, then the control accepted, then the control again (a replay)", "cases": refused_cases + [control_case, replay_case]}]
  for accepted_case in accepted_cases:
    if accepted_case is not control_case:
      sequences.append({"name": f"alone: {accepted_case['name']}", "cases": [accepted_case]})
  return sequences


def count_the_distinct_reasons_in_sequences(sequences: Sequence[Dict[str, Any]]) -> Tuple[int, int, int]:
  """(refused cases, accepted cases, distinct reasons)"""
  reasons = [case["expected"]["reason_for_rejection"] for sequence in sequences for case in sequence["cases"]]
  refused = [reason for reason in reasons if reason is not None]
  return len(refused), len(reasons) - len(refused), len(set(refused))


def assemble_the_vector_document(short_name: str, description: str, function_vectors: List[Dict[str, Any]], presentation_vectors: Optional[Dict[str, Any]]) -> Dict[str, Any]:
  recipe_directory, recipe_name, parameters_directory = RECIPE_DIRECTORY_AND_NAME_AND_PARAMETERS_DIRECTORY_BY_SHORT_NAME[short_name]
  document: Dict[str, Any] = {
    "vector_file_format": VECTOR_FILE_FORMAT_TEXT, "recipe_directory": recipe_directory, "recipe_name": recipe_name, "description": description, "test_data_warning": TEST_DATA_WARNING_TEXT,
    "parameters_directory": parameters_directory,
    "verification_key_sha256_hexadecimal": (None if parameters_directory is None else compute_sha256_hexadecimal_of_a_file(PROJECT_ROOT / "parameters" / parameters_directory / "verification_key.json")),
    "function_vectors": function_vectors}
  if presentation_vectors is not None:
    document["presentation_vectors"] = presentation_vectors
    names_seen = set()
    for sequence in presentation_vectors["sequences"]:
      for case in sequence["cases"]:
        if (sequence["name"], case["name"]) in names_seen:
          raise AssertionError(f"{short_name}: the case {case['name']!r} occurs twice in the sequence {sequence['name']!r}")
        names_seen.add((sequence["name"], case["name"]))
  return document


def write_the_vector_document(document: Dict[str, Any], output_directory: Path) -> Path:
  output_directory.mkdir(parents=True, exist_ok=True)
  path_of_the_file = output_directory / f"{document['recipe_directory']}.json"
  temporary_path = path_of_the_file.with_suffix(".json.part")
  temporary_path.write_text(json.dumps(document, indent=1, sort_keys=True, ensure_ascii=True) + "\n", encoding="utf-8")
  temporary_path.replace(path_of_the_file)
  return path_of_the_file


# ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
# the generic table: refusals that every list-membership style presentation has in common (R1, R2, R3, and in part R4, R5, R8)
# ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------

def build_the_common_cases_of_a_list_membership_style_presentation(
    *, base_presentation: Dict[str, Any], base_challenge: str, other_presentation: Dict[str, Any], other_challenge: str, name_of_another_recipe: str,
    members_of_the_recipe: Sequence[str], field_element_members: Sequence[str], members_bound_by_the_proof_with_another_valid_value: Dict[str, str],
    members_that_a_refusal_leaves_empty: Sequence[str], expected_when_accepted: Dict[str, Any], issued_at_of_the_signed_root: int, list_name: str,
    depth_lie_record: Dict[str, Any], minimum_list_size_that_is_met_exactly: int, number_of_live_entries: int) -> List[Dict[str, Any]]:
  """Every case's expected reason is written by hand from spec/error_codes.json (the code's `when` and the `verification_order`). `base_presentation` is accepted by the verifier of the world;
  `other_presentation` is another valid presentation (another challenge) of the same agent."""
  cases: List[Dict[str, Any]] = []

  def add(name: str, presentation: Any, expected_reason: Optional[str], **keywords: Any) -> None:
    cases.append(make_a_case(name, presentation, keywords.pop("expected_challenge", base_challenge), expected_reason, members_that_a_refusal_leaves_empty=members_that_a_refusal_leaves_empty,
                             expected_when_accepted=expected_when_accepted, **keywords))

  def changed(member_name: str, new_value: Any) -> Dict[str, Any]:
    mutated = copy.deepcopy(base_presentation)
    mutated[member_name] = new_value
    return mutated

  def without(member_name: str) -> Dict[str, Any]:
    mutated = copy.deepcopy(base_presentation)
    del mutated[member_name]
    return mutated

  def with_the_proof_object_changed(change_function: Callable[[Any], None]) -> Dict[str, Any]:
    proof_object = decode_the_proof_text_of_a_presentation(base_presentation["proof"])
    change_function(proof_object)
    return changed("proof", encode_a_proof_object_as_the_proof_text_of_a_presentation(proof_object))

  control_name = "control: the unchanged presentation"
  # A. structure of the presentation (reasons presentation_not_an_object, presentation_wrong_recipe, presentation_field_missing, presentation_field_malformed)
  add(control_name, copy.deepcopy(base_presentation), None)
  add("presentation is a string", "a string", "presentation_not_an_object")
  add("presentation is a list holding the presentation", [copy.deepcopy(base_presentation)], "presentation_not_an_object")
  add("presentation is null", None, "presentation_not_an_object")
  add("presentation is a number", 7, "presentation_not_an_object")
  add("recipe member names another recipe", changed("recipe", name_of_another_recipe), "presentation_wrong_recipe")
  add("recipe member removed", without("recipe"), "presentation_wrong_recipe")
  for member_name in members_of_the_recipe:
    if member_name != "recipe":
      add(f"member {member_name} removed", without(member_name), "presentation_field_missing")
  add("an extra member is added", changed("tracking_value", "abc"), "presentation_field_malformed")
  add("format text changed", changed("format", "airs-zkpr-presentation-v2"), "presentation_field_malformed")
  add("list is a number", changed("list", 5), "presentation_field_malformed")
  add("list name contains a space", changed("list", "airs test list"), "presentation_field_malformed")
  add("proof is a number", changed("proof", 5), "presentation_field_malformed")
  for member_name in field_element_members:
    original_text = base_presentation[member_name]
    uppercase_text = "0x" + original_text[2:].upper()
    if uppercase_text != original_text:
      add(f"{member_name} in upper case", changed(member_name, uppercase_text), "presentation_field_malformed")
    add(f"{member_name} without the 0x prefix", changed(member_name, original_text[2:]), "presentation_field_malformed")
    add(f"{member_name} too short", changed(member_name, original_text[:60]), "presentation_field_malformed")
    add(f"{member_name} equal to the field prime", changed(member_name, "0x" + format(BN254_SCALAR_FIELD_PRIME, "064x")), "presentation_field_malformed")
    add(f"{member_name} is a number", changed(member_name, 5), "presentation_field_malformed")

  # B. the verifier's own challenge (expected_challenge_invalid, challenge_mismatch)
  add("expected challenge is malformed", copy.deepcopy(base_presentation), "expected_challenge_invalid", expected_challenge="0x1234")
  add("expected challenge is zero", copy.deepcopy(base_presentation), "expected_challenge_invalid", expected_challenge="0x" + "00" * 32)
  add("expected challenge is another valid value", copy.deepcopy(base_presentation), "challenge_mismatch", expected_challenge=other_challenge)
  add("the presentation's challenge was replaced by another valid value", changed("challenge", other_challenge), "challenge_mismatch")

  # C. the signed roots, the clock and the size of the list (roots_not_verified, root_not_trusted, root_too_old, root_issued_in_the_future, root_depth_mismatch, list_too_small)
  add("the verifier trusts no roots", copy.deepcopy(base_presentation), "root_not_trusted", roots_override={"signed_root_records": []})
  add("the verifier passes unverified records as roots", copy.deepcopy(base_presentation), "roots_not_verified", roots_override={"records_passed_without_verification": True})
  add("list name differs from every trusted root", changed("list", list_name + "-other"), "root_not_trusted")
  original_root_number = int(base_presentation["list_root"], 16)
  add("list_root differs from every trusted root", changed("list_root", encode_field_element_as_wire_text((original_root_number + 1) % BN254_SCALAR_FIELD_PRIME)), "root_not_trusted")
  add("the signed root is one second older than the maximum age", copy.deepcopy(base_presentation), "root_too_old", options_override={"now_unix_seconds": issued_at_of_the_signed_root + 86401})
  add("boundary: the signed root is exactly as old as the maximum age", copy.deepcopy(base_presentation), None, options_override={"now_unix_seconds": issued_at_of_the_signed_root + 86400})
  add("maximum root age 0 and one second has passed", copy.deepcopy(base_presentation), "root_too_old",
      options_override={"now_unix_seconds": issued_at_of_the_signed_root + 1, "maximum_root_age_in_seconds": 0})
  add("the signed root is issued 301 seconds in the future", copy.deepcopy(base_presentation), "root_issued_in_the_future", options_override={"now_unix_seconds": issued_at_of_the_signed_root - 301})
  add("boundary: the signed root is issued exactly 300 seconds in the future", copy.deepcopy(base_presentation), None, options_override={"now_unix_seconds": issued_at_of_the_signed_root - 300})
  add(f"the list has {number_of_live_entries} members and the minimum is {minimum_list_size_that_is_met_exactly + 1}", copy.deepcopy(base_presentation), "list_too_small",
      options_override={"minimum_list_size": minimum_list_size_that_is_met_exactly + 1})
  add(f"boundary: the list has {number_of_live_entries} members and the minimum is {minimum_list_size_that_is_met_exactly}", copy.deepcopy(base_presentation), None,
      options_override={"minimum_list_size": minimum_list_size_that_is_met_exactly})
  add("the signed root declares a tree of another depth", copy.deepcopy(base_presentation), "root_depth_mismatch", roots_override={"signed_root_records": [depth_lie_record]})

  # D. the proof text and the proof shape (proof_malformed) and the proof itself (proof_invalid)
  add("proof text is not base64", changed("proof", "!!!not base64!!!"), "proof_malformed")
  add("proof text has a line break inside", changed("proof", base_presentation["proof"][:100] + "\n" + base_presentation["proof"][100:]), "proof_malformed")
  add("proof text lacks its padding", changed("proof", base_presentation["proof"].rstrip("=") if base_presentation["proof"].endswith("=") else base_presentation["proof"][:-1]), "proof_malformed")
  add("proof text is empty", changed("proof", ""), "proof_malformed")
  add("proof text decodes to something that is not JSON", changed("proof", base64.b64encode(b"not json").decode("ascii")), "proof_malformed")
  add("proof text decodes to a JSON list", changed("proof", base64.b64encode(b"[1,2,3]").decode("ascii")), "proof_malformed")
  add("proof protocol changed to plonk", with_the_proof_object_changed(lambda proof: proof.__setitem__("protocol", "plonk")), "proof_malformed")
  add("proof curve changed", with_the_proof_object_changed(lambda proof: proof.__setitem__("curve", "bls12381")), "proof_malformed")
  add("proof has an extra member", with_the_proof_object_changed(lambda proof: proof.__setitem__("extra", "x")), "proof_malformed")
  add("proof coordinate with a leading zero", with_the_proof_object_changed(lambda proof: proof["pi_a"].__setitem__(0, "0" + proof["pi_a"][0])), "proof_malformed")
  add("proof coordinate is a number", with_the_proof_object_changed(lambda proof: proof["pi_a"].__setitem__(0, int(proof["pi_a"][0]))), "proof_malformed")
  add("proof coordinate is not below the base field prime", with_the_proof_object_changed(lambda proof: proof["pi_a"].__setitem__(0, str(int(proof["pi_a"][0]) + BASE_FIELD_PRIME_Q))), "proof_malformed")
  add("proof pi_a is not in affine form", with_the_proof_object_changed(lambda proof: proof["pi_a"].__setitem__(2, "2")), "proof_malformed")
  add("proof pi_b lacks a pair", with_the_proof_object_changed(lambda proof: proof.__setitem__("pi_b", proof["pi_b"][:2])), "proof_malformed")
  add("proof text longer than the maximum length", changed("proof", base64.b64encode(json.dumps({"padding": "A" * 7000}).encode("utf-8")).decode("ascii")), "proof_malformed")
  add("proof JSON begins with a byte order mark",
      changed("proof", base64.b64encode(b"\xef\xbb\xbf" + json.dumps(decode_the_proof_text_of_a_presentation(base_presentation["proof"])).encode("utf-8")).decode("ascii")), "proof_malformed")
  add("proof pi_a x coordinate moved off the curve", with_the_proof_object_changed(lambda proof: proof["pi_a"].__setitem__(0, str((int(proof["pi_a"][0]) + 1) % BASE_FIELD_PRIME_Q))), "proof_invalid")
  add("proof pi_c replaced by a copy of pi_a", with_the_proof_object_changed(lambda proof: proof.__setitem__("pi_c", list(proof["pi_a"]))), "proof_invalid")
  add("a valid proof made for another challenge", changed("proof", other_presentation["proof"]), "proof_invalid")
  for member_name, other_valid_value in members_bound_by_the_proof_with_another_valid_value.items():
    add(f"{member_name} replaced by another valid value", changed(member_name, other_valid_value), "proof_invalid")
  return cases


def make_a_record_that_claims_another_tree_depth(real_record: Dict[str, Any], publisher_signing_seed_hexadecimal: str, claimed_tree_depth: int = 16) -> Dict[str, Any]:
  """A record signed by the REAL publisher key that names the real list and the real root but claims a tree of another depth (the signature is genuine; only the depth is wrong)."""
  return create_signed_root_record(publisher_signing_seed_hexadecimal, real_record["list_name"], real_record["list_version"], real_record["entry_count"], real_record["issued_at"],
                                   claimed_tree_depth, int(real_record["root"], 16))


def make_the_depth_lie_record(world: Any) -> Dict[str, Any]:
  return make_a_record_that_claims_another_tree_depth(world.signed_root_record, world.publisher_signing_seed_hexadecimal)


def make_the_test_world_of_one_hundred_members():
  return world_builder.load_or_build_test_world("phase2_main", 100, "airs-test-list", 1, WORLD_ISSUED_AT)


# ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
# R1, R2, R3
# ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------

def make_the_vectors_of_r1_the_scoped_nickname(output_directory: Path) -> Path:
  say("[R1] making the world and four valid presentations (two proved by each library) ...")
  recipe_name = "scoped-nickname-presentation"
  world = make_the_test_world_of_one_hundred_members()
  position_of_the_agent, position_of_another_agent = 7, 8
  agent_secret, other_agent_secret = world.secrets_by_position[position_of_the_agent], world.secrets_by_position[position_of_another_agent]
  prover_options = {"secret_scalar": agent_secret, "published_list_text": world.published_list_text, "signed_root_record": world.signed_root_record,
                    "trusted_publisher_public_keys_hexadecimal": [world.publisher_public_key_hexadecimal], "relying_party_origin": ORIGIN_OF_THE_VERIFIER,
                    "nickname_period": PERIOD_OF_THE_VERIFIER, "now_unix_seconds": NOW_UNIX_SECONDS_OF_THE_VERIFIER}
  presentations_and_challenges = []
  for language in ("python", "python", "javascript", "javascript"):
    challenge = helpers.make_fresh_challenge_wire_text()
    if language == "python":
      presentation, _ = helpers.create_presentation_in_python(recipe_name, dict(prover_options, challenge=challenge))
    else:
      presentation, reply, _ = helpers.create_presentation_in_javascript(recipe_name, dict(prover_options, challenge=challenge))
      if presentation is None:
        raise AssertionError(f"the JavaScript prover refused a valid request: {reply}")
    presentations_and_challenges.append((language, presentation, challenge))
  other_agent_presentation, _ = helpers.create_presentation_in_python(recipe_name, dict(prover_options, secret_scalar=other_agent_secret, challenge=helpers.make_fresh_challenge_wire_text()))
  # the nickname of an agent is what the CIRCUIT computes: the proofs above were checked against it by the maker's own acceptance run below, so the nicknames are anchored in the circuit
  nickname_of_the_agent = presentations_and_challenges[0][1]["nickname"]
  nickname_of_the_other_agent = other_agent_presentation["nickname"]
  for language, presentation, _ in presentations_and_challenges:
    if presentation["nickname"] != nickname_of_the_agent:
      raise AssertionError(f"the {language} prover gave another nickname to the same secret and scope")
  base_language, base_presentation, base_challenge = presentations_and_challenges[0]
  _, other_presentation, other_challenge = presentations_and_challenges[1]
  expected_when_accepted = {"nickname": nickname_of_the_agent}
  verifier_world = {
    "note": "The verifier of these vectors: one list of 100 members, one signed root of it, one trusted publisher key, the options below; the clock is 100 seconds after the root was issued.",
    "trusted_publisher_public_keys_hexadecimal": [world.publisher_public_key_hexadecimal], "signed_root_records": [world.signed_root_record],
    "options": {"relying_party_origin": ORIGIN_OF_THE_VERIFIER, "nickname_period": PERIOD_OF_THE_VERIFIER, "maximum_root_age_in_seconds": 86400, "minimum_list_size": 100,
                "now_unix_seconds": NOW_UNIX_SECONDS_OF_THE_VERIFIER}}
  cases = build_the_common_cases_of_a_list_membership_style_presentation(
    base_presentation=base_presentation, base_challenge=base_challenge, other_presentation=other_presentation, other_challenge=other_challenge,
    name_of_another_recipe="one-participation-per-hardware-unit", members_of_the_recipe=["format", "recipe", "list", "list_root", "scope", "challenge", "nickname", "proof"],
    field_element_members=["list_root", "challenge", "nickname"], members_bound_by_the_proof_with_another_valid_value={"nickname": nickname_of_the_other_agent},
    members_that_a_refusal_leaves_empty=["nickname"], expected_when_accepted=expected_when_accepted, issued_at_of_the_signed_root=world.issued_at, list_name=world.list_name,
    depth_lie_record=make_the_depth_lie_record(world), minimum_list_size_that_is_met_exactly=100, number_of_live_entries=100)

  def changed(member_name: str, new_value: Any) -> Dict[str, Any]:
    mutated = copy.deepcopy(base_presentation)
    mutated[member_name] = new_value
    return mutated

  def add(name: str, presentation: Any, expected_reason: Optional[str], **keywords: Any) -> None:
    cases.append(make_a_case(name, presentation, keywords.pop("expected_challenge", base_challenge), expected_reason, members_that_a_refusal_leaves_empty=["nickname"],
                             expected_when_accepted=expected_when_accepted, **keywords))

  # R1 only: the scope (spec/error_codes.json: scope_mismatch; relying_party_origin_invalid; nickname_period_invalid)
  add("scope is a number", changed("scope", 5), "presentation_field_malformed")
  add("scope of another origin inside the presentation", changed("scope", f"airs-ticket-v1|{OTHER_ORIGIN}|{PERIOD_OF_THE_VERIFIER}"), "scope_mismatch")
  add("scope of another period inside the presentation", changed("scope", f"airs-ticket-v1|{ORIGIN_OF_THE_VERIFIER}|{OTHER_PERIOD}"), "scope_mismatch")
  add("the verifier's own origin differs", copy.deepcopy(base_presentation), "scope_mismatch", options_override={"relying_party_origin": OTHER_ORIGIN})
  add("the verifier's own period differs", copy.deepcopy(base_presentation), "scope_mismatch", options_override={"nickname_period": OTHER_PERIOD})
  add("the verifier's origin is not an origin", copy.deepcopy(base_presentation), "relying_party_origin_invalid", options_override={"relying_party_origin": "shop.example/path"})
  add("the verifier's period contains a bar", copy.deepcopy(base_presentation), "nickname_period_invalid", options_override={"nickname_period": "2026|12"})
  add("the nickname plus one", changed("nickname", encode_field_element_as_wire_text((int(nickname_of_the_agent, 16) + 1) % BN254_SCALAR_FIELD_PRIME)), "proof_invalid")
  # an R3 presentation (the same circuit) is another recipe for an R1 verifier: the check of the recipe member comes first
  add("a presentation of recipe R3 shown to the R1 verifier", changed("recipe", "one-participation-per-hardware-unit"), "presentation_wrong_recipe")
  sequences = arrange_cases_into_sequences_that_keep_every_case_independent(cases, "control: the unchanged presentation", members_that_a_refusal_leaves_empty=["nickname"])
  sequences.append({"name": "four valid presentations (two proved by each library) with distinct challenges, then the other agent",
                    "cases": [make_a_case(f"made by the {language} library, no. {index}", presentation, challenge, None, expected_when_accepted=expected_when_accepted)
                              for index, (language, presentation, challenge) in enumerate(presentations_and_challenges)] + [
                      make_a_case("another agent's presentation: another nickname", other_agent_presentation, other_agent_presentation["challenge"], None,
                                  expected_when_accepted={"nickname": nickname_of_the_other_agent})]})
  scope_text = f"airs-ticket-v1|{ORIGIN_OF_THE_VERIFIER}|{PERIOD_OF_THE_VERIFIER}"
  scope_field_element = compute_string_to_field_with_the_standard_library_only("scope", scope_text)
  function_vectors = [
    {"name": "scope string of an origin and a period", "batch_command": "encoding_batch", "operation": {"op": "scope_string", "origin": ORIGIN_OF_THE_VERIFIER, "period": PERIOD_OF_THE_VERIFIER},
     "expected": {"ok": True, "value": scope_text}},
    {"name": "scope string of an origin with default port and capital letters (canonicalised) and an empty period", "batch_command": "encoding_batch",
     "operation": {"op": "scope_string", "origin": "HTTPS://Shop.Example:443", "period": ""}, "expected": {"ok": True, "value": "airs-ticket-v1|https://shop.example|"}},
    {"name": "scope field element of the scope string (first 31 octets of SHA-256, computed here with hashlib)", "batch_command": "encoding_batch",
     "operation": {"op": "scope_field", "origin": ORIGIN_OF_THE_VERIFIER, "period": PERIOD_OF_THE_VERIFIER}, "expected": {"ok": True, "value": str(scope_field_element)}},
    {"name": "origin with a path is refused", "batch_command": "encoding_batch", "operation": {"op": "canonicalize_origin", "text": "https://shop.example/path"}, "expected": {"ok": False}},
    {"name": "origin with a scheme other than http or https is refused", "batch_command": "encoding_batch", "operation": {"op": "canonicalize_origin", "text": "ftp://shop.example"}, "expected": {"ok": False}},
    {"name": "origin with user information is refused", "batch_command": "encoding_batch", "operation": {"op": "canonicalize_origin", "text": "https://user@shop.example"}, "expected": {"ok": False}},
    {"name": "origin that is only a host is refused", "batch_command": "encoding_batch", "operation": {"op": "canonicalize_origin", "text": "shop.example"}, "expected": {"ok": False}},
    {"name": "period containing the bar character is refused", "batch_command": "encoding_batch", "operation": {"op": "scope_string", "origin": ORIGIN_OF_THE_VERIFIER, "period": "2026|12"},
     "expected": {"ok": False}},
    {"name": "scoped nickname of the TEST agent (anchored: the circuit computed it in the accepted proofs)", "batch_command": "hash_use_batch",
     "operation": {"op": "scoped_nickname", "scope": str(scope_field_element), "secret": str(agent_secret)}, "expected": {"ok": True, "value": str(int(nickname_of_the_agent, 16))}},
    {"name": "scoped nickname of the other TEST agent", "batch_command": "hash_use_batch",
     "operation": {"op": "scoped_nickname", "scope": str(scope_field_element), "secret": str(other_agent_secret)}, "expected": {"ok": True, "value": str(int(nickname_of_the_other_agent, 16))}},
    {"name": "the field element 0 in wire form", "batch_command": "encoding_batch", "operation": {"op": "encode_field_wire", "value": "0"}, "expected": {"ok": True, "value": "0x" + "00" * 32}},
    {"name": "a wire text in upper case is refused", "batch_command": "encoding_batch", "operation": {"op": "decode_field_wire", "text": "0x" + "AB" * 32}, "expected": {"ok": False}},
    {"name": "a wire text equal to the field prime is refused", "batch_command": "encoding_batch",
     "operation": {"op": "decode_field_wire", "text": "0x" + format(BN254_SCALAR_FIELD_PRIME, "064x")}, "expected": {"ok": False}},
  ]
  presentation_vectors = {"verify_function": "verify_scoped_nickname_presentation", "verifier_world": verifier_world, "sequences": sequences}
  refused, accepted, reasons = count_the_distinct_reasons_in_sequences(sequences)
  say(f"[R1] {refused} refused cases with {reasons} distinct reasons, {accepted} accepted cases, {len(function_vectors)} function vectors")
  document = assemble_the_vector_document(
    "r1", "R1 Scoped Nickname: a presentation proves that the agent is on a list and shows its nickname for one origin and period. The verifier world is one list of 100 test members; every case has the presentation, "
          "the challenge the verifier sent, the options that differ and the expected verdict.", function_vectors, presentation_vectors)
  return write_the_vector_document(document, output_directory)


def make_the_vectors_of_r2_the_list_membership_property(output_directory: Path) -> Path:
  say("[R2] making valid presentations ...")
  recipe_name = "list-membership-property-proof"
  world = make_the_test_world_of_one_hundred_members()
  agent_secret = world.secrets_by_position[11]
  prover_options = {"secret_scalar": agent_secret, "published_list_text": world.published_list_text, "signed_root_record": world.signed_root_record,
                    "trusted_publisher_public_keys_hexadecimal": [world.publisher_public_key_hexadecimal], "now_unix_seconds": NOW_UNIX_SECONDS_OF_THE_VERIFIER}
  made = []
  for _ in range(3):
    challenge = helpers.make_fresh_challenge_wire_text()
    presentation, _ = helpers.create_presentation_in_python(recipe_name, dict(prover_options, challenge=challenge))
    made.append((presentation, challenge))
  (base_presentation, base_challenge), (other_presentation, other_challenge), (third_presentation, third_challenge) = made
  # an R1 presentation (it has a scope and a nickname) shown to the R2 verifier: the recipe member is checked first
  foreign_presentation, _ = helpers.create_presentation_in_python("scoped-nickname-presentation", {
    "secret_scalar": agent_secret, "published_list_text": world.published_list_text, "signed_root_record": world.signed_root_record,
    "trusted_publisher_public_keys_hexadecimal": [world.publisher_public_key_hexadecimal], "relying_party_origin": ORIGIN_OF_THE_VERIFIER, "nickname_period": PERIOD_OF_THE_VERIFIER,
    "now_unix_seconds": NOW_UNIX_SECONDS_OF_THE_VERIFIER, "challenge": base_challenge})
  verifier_world = {
    "note": "The verifier of these vectors: the list of 100 members of R1's vectors, its signed root, one trusted publisher key; R2 shows nothing but 'this agent is on the list' (no scope, no nickname).",
    "trusted_publisher_public_keys_hexadecimal": [world.publisher_public_key_hexadecimal], "signed_root_records": [world.signed_root_record],
    "options": {"maximum_root_age_in_seconds": 86400, "minimum_list_size": 100, "now_unix_seconds": NOW_UNIX_SECONDS_OF_THE_VERIFIER}}
  cases = build_the_common_cases_of_a_list_membership_style_presentation(
    base_presentation=base_presentation, base_challenge=base_challenge, other_presentation=other_presentation, other_challenge=other_challenge,
    name_of_another_recipe="scoped-nickname-presentation", members_of_the_recipe=["format", "recipe", "list", "list_root", "challenge", "proof"], field_element_members=["list_root", "challenge"],
    members_bound_by_the_proof_with_another_valid_value={}, members_that_a_refusal_leaves_empty=[], expected_when_accepted={}, issued_at_of_the_signed_root=world.issued_at,
    list_name=world.list_name, depth_lie_record=make_the_depth_lie_record(world), minimum_list_size_that_is_met_exactly=100, number_of_live_entries=100)
  cases.append(make_a_case("a real presentation of recipe R1 (with a scope and a nickname) shown to the R2 verifier", foreign_presentation, base_challenge, "presentation_wrong_recipe"))
  cases.append(make_a_case("the presentation of R2 with the members of R1 added (scope and nickname)", dict(copy.deepcopy(base_presentation), scope=foreign_presentation["scope"],
                                                                                                    nickname=foreign_presentation["nickname"]), base_challenge, "presentation_field_malformed"))
  sequences = arrange_cases_into_sequences_that_keep_every_case_independent(cases, "control: the unchanged presentation")
  sequences.append({"name": "two more valid presentations of the same agent with distinct challenges (R2 shows no nickname, so nothing links them)",
                    "cases": [make_a_case("second valid presentation", other_presentation, other_challenge, None), make_a_case("third valid presentation", third_presentation, third_challenge, None)]})
  presentation_vectors = {"verify_function": "verify_list_membership_property_presentation", "verifier_world": verifier_world, "sequences": sequences}
  refused, accepted, reasons = count_the_distinct_reasons_in_sequences(sequences)
  say(f"[R2] {refused} refused cases with {reasons} distinct reasons, {accepted} accepted cases")
  document = assemble_the_vector_document(
    "r2", "R2 List-Membership Property: a presentation proves that the agent is on a list and nothing else (no scope, no nickname). The verifier world is the list of 100 test members of the R1 vectors.",
    [], presentation_vectors)
  return write_the_vector_document(document, output_directory)


def make_the_vectors_of_r3_one_participation_per_hardware_unit(output_directory: Path) -> Path:
  say("[R3] making valid presentations ...")
  recipe_name = "one-participation-per-hardware-unit"
  world = make_the_test_world_of_one_hundred_members()
  campaign = "campaign-2026-spring"
  other_campaign = "campaign-2026-autumn"
  secret_of_unit_a, secret_of_unit_b = world.secrets_by_position[21], world.secrets_by_position[22]
  common_prover_options = {"published_list_text": world.published_list_text, "signed_root_record": world.signed_root_record,
                           "trusted_publisher_public_keys_hexadecimal": [world.publisher_public_key_hexadecimal], "relying_party_origin": ORIGIN_OF_THE_VERIFIER,
                           "now_unix_seconds": NOW_UNIX_SECONDS_OF_THE_VERIFIER}

  def prove(secret: int, campaign_identifier: str) -> Tuple[Dict[str, Any], str]:
    challenge = helpers.make_fresh_challenge_wire_text()
    presentation, _ = helpers.create_presentation_in_python(recipe_name, dict(common_prover_options, secret_scalar=secret, campaign_identifier=campaign_identifier, challenge=challenge))
    return presentation, challenge

  (base_presentation, base_challenge), (other_presentation, other_challenge) = prove(secret_of_unit_a, campaign), prove(secret_of_unit_a, campaign)
  second_presentation_of_unit_a, second_challenge_of_unit_a = other_presentation, other_challenge
  presentation_of_unit_b, challenge_of_unit_b = prove(secret_of_unit_b, campaign)
  presentation_of_unit_a_for_the_other_campaign, challenge_of_unit_a_other_campaign = prove(secret_of_unit_a, other_campaign)
  nickname_of_unit_a_in_the_campaign = base_presentation["nickname"]
  nickname_of_unit_b_in_the_campaign = presentation_of_unit_b["nickname"]
  verifier_world = {
    "note": "The verifier of these vectors: the list of 100 members of R1's vectors; a campaign scope instead of a period; a participation registry that records each accepted nickname once.",
    "trusted_publisher_public_keys_hexadecimal": [world.publisher_public_key_hexadecimal], "signed_root_records": [world.signed_root_record],
    "options": {"relying_party_origin": ORIGIN_OF_THE_VERIFIER, "campaign_identifier": campaign, "maximum_root_age_in_seconds": 86400, "minimum_list_size": 100,
                "now_unix_seconds": NOW_UNIX_SECONDS_OF_THE_VERIFIER}}
  expected_when_accepted = {"nickname": nickname_of_unit_a_in_the_campaign}
  cases = build_the_common_cases_of_a_list_membership_style_presentation(
    base_presentation=base_presentation, base_challenge=base_challenge, other_presentation=other_presentation, other_challenge=other_challenge,
    name_of_another_recipe="scoped-nickname-presentation", members_of_the_recipe=["format", "recipe", "list", "list_root", "scope", "challenge", "nickname", "proof"],
    field_element_members=["list_root", "challenge", "nickname"], members_bound_by_the_proof_with_another_valid_value={"nickname": nickname_of_unit_b_in_the_campaign},
    members_that_a_refusal_leaves_empty=["nickname"], expected_when_accepted=expected_when_accepted, issued_at_of_the_signed_root=world.issued_at, list_name=world.list_name,
    depth_lie_record=make_the_depth_lie_record(world), minimum_list_size_that_is_met_exactly=100, number_of_live_entries=100)
  cases.append(make_a_case("the verifier's campaign differs from the campaign of the presentation", copy.deepcopy(base_presentation), base_challenge, "scope_mismatch",
                           members_that_a_refusal_leaves_empty=["nickname"], options_override={"campaign_identifier": other_campaign}))
  cases.append(make_a_case("the campaign identifier contains a bar", copy.deepcopy(base_presentation), base_challenge, "nickname_period_invalid",
                           members_that_a_refusal_leaves_empty=["nickname"], options_override={"campaign_identifier": "spring|2026"}))
  cases.append(make_a_case("the verifier's own origin differs", copy.deepcopy(base_presentation), base_challenge, "scope_mismatch",
                           members_that_a_refusal_leaves_empty=["nickname"], options_override={"relying_party_origin": OTHER_ORIGIN}))
  cases.append(make_a_case("the verifier's origin is not an origin", copy.deepcopy(base_presentation), base_challenge, "relying_party_origin_invalid",
                           members_that_a_refusal_leaves_empty=["nickname"], options_override={"relying_party_origin": "shop.example/path"}))
  sequences = arrange_cases_into_sequences_that_keep_every_case_independent(cases, "control: the unchanged presentation", members_that_a_refusal_leaves_empty=["nickname"])
  # the participation rule: the same unit twice in one campaign is refused (with a fresh challenge), another unit and another campaign are accepted
  sequences.append({"name": "one participation per unit and campaign", "cases": [
    make_a_case("unit A takes part in the campaign", base_presentation, base_challenge, None, expected_when_accepted={"nickname": nickname_of_unit_a_in_the_campaign}),
    make_a_case("unit A tries again in the same campaign with a fresh challenge and a fresh proof", second_presentation_of_unit_a, second_challenge_of_unit_a, "participation_already_recorded",
                members_that_a_refusal_leaves_empty=["nickname"]),
    make_a_case("unit B takes part in the same campaign", presentation_of_unit_b, challenge_of_unit_b, None, expected_when_accepted={"nickname": nickname_of_unit_b_in_the_campaign}),
    make_a_case("unit A takes part in ANOTHER campaign (another scope, so another nickname)", presentation_of_unit_a_for_the_other_campaign, challenge_of_unit_a_other_campaign, None,
                expected_when_accepted={"nickname": presentation_of_unit_a_for_the_other_campaign["nickname"]}, options_override={"campaign_identifier": other_campaign})]})
  if presentation_of_unit_a_for_the_other_campaign["nickname"] == nickname_of_unit_a_in_the_campaign:
    raise AssertionError("the nickname of one unit is the same in two campaigns")
  presentation_vectors = {"verify_function": "verify_one_participation_presentation", "verifier_world": verifier_world, "sequences": sequences}
  refused, accepted, reasons = count_the_distinct_reasons_in_sequences(sequences)
  say(f"[R3] {refused} refused cases with {reasons} distinct reasons, {accepted} accepted cases")
  document = assemble_the_vector_document(
    "r3", "R3 One Participation per Hardware Unit: R1's circuit with a campaign scope, and a verifier that records each accepted nickname once. The verifier world is the list of 100 test members of the R1 vectors.",
    [], presentation_vectors)
  return write_the_vector_document(document, output_directory)


# ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
# R4: numbered tickets with a tripwire (a second use of one ticket gives a second point of a line and so reveals the agent's key)
# ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------

def recover_the_agent_key_from_two_points_of_one_line_with_plain_integer_arithmetic(first_x: int, first_y: int, second_x: int, second_y: int) -> int:
  """The line is y = key + slope * x over the BN254 scalar field; two points give the key (y at x = 0). Plain Python integers: an oracle that no library function takes part in."""
  slope = ((second_y - first_y) * pow((second_x - first_x) % BN254_SCALAR_FIELD_PRIME, -1, BN254_SCALAR_FIELD_PRIME)) % BN254_SCALAR_FIELD_PRIME
  return (first_y - slope * first_x) % BN254_SCALAR_FIELD_PRIME


def make_the_vectors_of_r4_speed_limit_numbered_tickets(output_directory: Path) -> Path:
  say("[R4] building a rate world (a real publisher, 6 agents, 3 tickets per period) and making presentations ...")
  import phase3_gate_helpers as rate_helpers
  from airs_zero_knowledge_privacy_recipes.core import hash_uses_with_domain_separation_labels as hash_uses
  from airs_zero_knowledge_privacy_recipes.core import speed_limit_tickets_and_the_tripwire as tripwire
  world = rate_helpers.build_rate_world("phase8-vectors-r4", number_of_agents=6, ticket_limit_per_period=3)
  module = rate_helpers.load_python_r4_module()
  request_text = "GET /search"
  agent_a, agent_b = world.agents[0], world.agents[1]
  book_of_agent_a_first, book_of_agent_a_second, book_of_agent_b = (module.SpeedLimitTicketBookHeldInProcessMemory() for _ in range(3))
  challenge_1, challenge_2, challenge_3, challenge_4 = (rate_helpers.make_fresh_challenge_wire_text() for _ in range(4))
  presentation_1 = rate_helpers.create_presentation_with_the_recipe_function(world, agent_a, request_text, challenge_1, book_of_agent_a_first)    # place 0 of agent A
  presentation_2 = rate_helpers.create_presentation_with_the_recipe_function(world, agent_a, request_text, challenge_2, book_of_agent_a_second)   # place 0 of agent A AGAIN (a second book)
  presentation_3 = rate_helpers.create_presentation_with_the_recipe_function(world, agent_a, request_text, challenge_3, book_of_agent_a_first)    # place 1 of agent A
  presentation_4 = rate_helpers.create_presentation_with_the_recipe_function(world, agent_b, request_text, challenge_4, book_of_agent_b)          # place 0 of agent B
  if presentation_1["ticket"] != presentation_2["ticket"] or presentation_1["ticket"] == presentation_3["ticket"] or presentation_1["ticket"] == presentation_4["ticket"]:
    raise AssertionError("the tickets are not as designed: the same place of the same agent must give the same ticket, another place or another agent another ticket")
  # the key that the second use reveals: worked out here from the two points of the line with plain integers (the line points are the verifier's own values, bound into both proofs)
  request_field_element = compute_string_to_field_with_the_standard_library_only("request", request_text)
  line_points = [hash_uses.compute_speed_limit_line_point_from_challenge_and_request(int(challenge, 16), request_field_element) for challenge in (challenge_1, challenge_2)]
  recovered_key = recover_the_agent_key_from_two_points_of_one_line_with_plain_integer_arithmetic(
    line_points[0], int(presentation_1["line_value"], 16), line_points[1], int(presentation_2["line_value"], 16))
  epoch = tripwire.derive_speed_limit_epoch_from_origin_and_period_text(world.relying_party_origin, world.period_text)
  if recovered_key != hash_uses.compute_speed_limit_agent_key_for_one_epoch(agent_a.secret_scalar, epoch.epoch_field_element):
    raise AssertionError("the key worked out from two points is not the key that the library derives from the secret and the epoch: the line formula of this maker is wrong")
  recovered_key_wire_text = encode_field_element_as_wire_text(recovered_key)
  say("      the key revealed by the second use (worked out by interpolation) equals the key derived from the secret: the tripwire arithmetic is anchored")
  verifier_world = {
    "note": "The verifier of these vectors: a real publisher's rate list of 6 agents (a limit of 3 tickets per period), one signed root, one trusted publisher key; the options below; request 'GET /search'.",
    "trusted_publisher_public_keys_hexadecimal": [world.publisher_public_key_hexadecimal], "signed_root_records": [world.signed_root_record],
    "options": {"relying_party_origin": world.relying_party_origin, "period_text": world.period_text, "request_text": request_text, "ticket_limit_per_period": world.ticket_limit_per_period,
                "maximum_root_age_in_seconds": 86400, "minimum_list_size": 2, "now_unix_seconds": rate_helpers.WORLD_CLOCK_UNIX_SECONDS + 100}}
  refusal_leaves_empty = ["ticket", "agent_key_recovered_by_this_presentation"]
  expected_when_accepted = {"ticket": presentation_1["ticket"], "agent_key_recovered_by_this_presentation": None}
  record = world.signed_root_record
  cases = build_the_common_cases_of_a_list_membership_style_presentation(
    base_presentation=presentation_1, base_challenge=challenge_1, other_presentation=presentation_3, other_challenge=challenge_3, name_of_another_recipe="scoped-nickname-presentation",
    members_of_the_recipe=["format", "recipe", "list", "list_root", "scope", "period", "challenge", "ticket", "line_value", "proof"], field_element_members=["list_root", "challenge", "ticket", "line_value"],
    members_bound_by_the_proof_with_another_valid_value={"ticket": presentation_4["ticket"], "line_value": presentation_4["line_value"]}, members_that_a_refusal_leaves_empty=refusal_leaves_empty,
    expected_when_accepted=expected_when_accepted, issued_at_of_the_signed_root=record["issued_at"], list_name=record["list_name"],
    depth_lie_record=make_a_record_that_claims_another_tree_depth(record, world.publisher_signing_seed_hexadecimal), minimum_list_size_that_is_met_exactly=6, number_of_live_entries=6)

  def changed(member_name: str, new_value: Any) -> Dict[str, Any]:
    mutated = copy.deepcopy(presentation_1)
    mutated[member_name] = new_value
    return mutated

  def add(name: str, presentation: Any, expected_reason: Optional[str], **keywords: Any) -> None:
    cases.append(make_a_case(name, presentation, keywords.pop("expected_challenge", challenge_1), expected_reason, members_that_a_refusal_leaves_empty=refusal_leaves_empty,
                             expected_when_accepted=expected_when_accepted, **keywords))

  # R4 only (spec/error_codes.json: scope_mismatch, relying_party_origin_invalid, speed_limit_period_invalid, speed_limit_period_mismatch, speed_limit_request_invalid, proof_invalid)
  add("scope is a number", changed("scope", 5), "presentation_field_malformed")
  add("period is a number", changed("period", 5), "presentation_field_malformed")
  add("scope of another origin inside the presentation", changed("scope", "airs-ticket-v1|https://other-api.example|"), "scope_mismatch")
  add("the verifier's own origin differs", copy.deepcopy(presentation_1), "scope_mismatch", options_override={"relying_party_origin": "https://other-api.example"})
  add("the verifier's origin is not an origin", copy.deepcopy(presentation_1), "relying_party_origin_invalid", options_override={"relying_party_origin": "api.example/path"})
  add("the period inside the presentation differs from the verifier's period", changed("period", "2026-12-16"), "speed_limit_period_mismatch")
  add("the verifier's own period differs", copy.deepcopy(presentation_1), "speed_limit_period_mismatch", options_override={"period_text": "2026-12-16"})
  add("the verifier's period contains a bar", copy.deepcopy(presentation_1), "speed_limit_period_invalid", options_override={"period_text": "2026-12|15"})
  add("the verifier's period contains a control character", copy.deepcopy(presentation_1), "speed_limit_period_invalid", options_override={"period_text": "2026-12\n15"})
  add("the verifier's request text is not well-formed Unicode (a lone surrogate)", copy.deepcopy(presentation_1), "speed_limit_request_invalid", options_override={"request_text": "GET /\ud800"})
  add("the verifier's request is another request (another line point)", copy.deepcopy(presentation_1), "proof_invalid", options_override={"request_text": "GET /other"})
  add("the verifier's limit is 4 and the proof was made for 3", copy.deepcopy(presentation_1), "proof_invalid", options_override={"ticket_limit_per_period": 4})
  add("the ticket of another place of the same agent", changed("ticket", presentation_3["ticket"]), "proof_invalid")
  sequences = arrange_cases_into_sequences_that_keep_every_case_independent(cases, "control: the unchanged presentation", members_that_a_refusal_leaves_empty=refusal_leaves_empty)
  second_use_of_place_0 = make_a_case("agent A uses place 0 AGAIN with a fresh challenge: the second point of the line reveals the key", presentation_2, challenge_2,
                                      "speed_limit_ticket_already_used", members_that_a_refusal_leaves_empty=["ticket"])
  second_use_of_place_0["expected"]["agent_key_recovered_by_this_presentation"] = recovered_key_wire_text  # worked out above by interpolation with plain integers
  sequences.append({"name": "the tripwire: a second use of one ticket reveals the agent's key and bans the agent for the period", "cases": [
    make_a_case("agent A uses place 0 of its book", presentation_1, challenge_1, None, expected_when_accepted={"ticket": presentation_1["ticket"], "agent_key_recovered_by_this_presentation": None}),
    make_a_case("an identical repeat of the same presentation is refused as a used challenge (the challenge is checked first)", copy.deepcopy(presentation_1), challenge_1, "challenge_already_used",
                members_that_a_refusal_leaves_empty=refusal_leaves_empty),
    make_a_case("agent B uses place 0 of its own book (another agent, another ticket)", presentation_4, challenge_4, None,
                expected_when_accepted={"ticket": presentation_4["ticket"], "agent_key_recovered_by_this_presentation": None}),
    second_use_of_place_0,
    make_a_case("agent A now tries place 1 (a ticket it never used): refused, its key is known", presentation_3, challenge_3, "speed_limit_agent_banned_for_this_period",
                members_that_a_refusal_leaves_empty=refusal_leaves_empty)]})
  presentation_vectors = {"verify_function": "verify_speed_limit_presentation", "verifier_world": verifier_world, "sequences": sequences}
  refused, accepted, reasons = count_the_distinct_reasons_in_sequences(sequences)
  say(f"[R4] {refused} refused cases with {reasons} distinct reasons, {accepted} accepted cases")
  document = assemble_the_vector_document(
    "r4", "R4 Speed Limit: numbered tickets. A relying party gives each agent of a list a fixed number of uses per period; using one ticket twice reveals the agent's key and bans it for the period. "
          "The verifier world is a rate list of 6 test agents (limit 3).", [], presentation_vectors)
  shutil.rmtree(world.directory, ignore_errors=True)  # the temporary directory of the rate world's publisher database
  return write_the_vector_document(document, output_directory)


# ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
# R5: the sealed identifier (the "Break-Glass Seal", EXPERIMENTAL): a box that only the Disclosure Agent can open
# ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------

def compute_the_identifier_number_of_a_canonical_identifier_with_the_rule_of_the_specification(canonical_identifier_text: str) -> int:
  """v = 8 * N + namespace code, N = the 20 consonants read as base-19 digits, the first most significant (spec/protocol_conventions.json, sealed_identifier). Written here a second time."""
  conventions = json.loads((SPECIFICATION_DIRECTORY / "protocol_conventions.json").read_text(encoding="utf-8"))["sealed_identifier"]
  alphabet, namespace_codes = conventions["consonant_alphabet"], conventions["namespace_codes"]
  parts = canonical_identifier_text.split(":")
  if len(parts) != 4 or parts[0] != "urn" or parts[1] != "aid" or not parts[3].startswith("id-"):
    raise ValueError("not an urn:aid identifier")
  namespace_name, consonants = parts[2], parts[3][len("id-"):].replace("-", "")
  number = 0
  for consonant in consonants:
    number = number * len(alphabet) + alphabet.index(consonant)
  return 8 * number + namespace_codes[namespace_name]


def make_the_vectors_of_r5_the_sealed_identifier(output_directory: Path) -> Path:
  say("[R5] building a sealed world (a real publisher, 5 agents with their identifiers, a Disclosure Agent) and making presentations ...")
  import phase5_gate_helpers as sealed_helpers
  from airs_zero_knowledge_privacy_recipes.core.baby_jubjub_embedded_curve_arithmetic import derive_public_key_point_from_canonical_secret_scalar
  from airs_zero_knowledge_privacy_recipes.core.bn254_field_and_baby_jubjub_constants import BABY_JUBJUB_PRIME_SUBGROUP_ORDER_L
  from airs_zero_knowledge_privacy_recipes.core.published_list_files import parse_published_list_text
  world = sealed_helpers.build_sealed_world("phase8-vectors-r5")
  try:
    agent_with_the_longest_identifier, agent_in_the_test_namespace = world.agents[0], world.agents[3]
    disclosure_agent_secret, disclosure_agent_key = world.disclosure_agent_secret_scalar, world.disclosure_agent_public_key
    other_disclosure_agent_key = derive_public_key_point_from_canonical_secret_scalar(world.disclosure_agent_secret_scalar + 1)
    base_challenge, other_challenge, challenge_of_the_other_agent, challenge_of_the_fixed_randomness = (helpers.make_fresh_challenge_wire_text() for _ in range(4))
    base_presentation = sealed_helpers.create_presentation_with_the_recipe_function(world, agent_with_the_longest_identifier, base_challenge)
    other_presentation = sealed_helpers.create_presentation_with_the_recipe_function(world, agent_with_the_longest_identifier, other_challenge)
    presentation_of_the_other_agent = sealed_helpers.create_presentation_with_the_recipe_function(world, agent_in_the_test_namespace, challenge_of_the_other_agent)
    fixed_ephemeral_secret = 123456789123456789
    presentation_with_fixed_randomness = sealed_helpers.create_presentation_with_the_recipe_function(
      world, agent_with_the_longest_identifier, challenge_of_the_fixed_randomness, ephemeral_secret_scalar_for_tests_only=fixed_ephemeral_secret)
    if base_presentation["box"] == other_presentation["box"]:
      raise AssertionError("two presentations of one agent carry the same box: the randomness of the box is not fresh")
    nickname_of_the_agent, nickname_of_the_other_agent = base_presentation["nickname"], presentation_of_the_other_agent["nickname"]
    verifier_world = {
      "note": "The verifier of these vectors: a SEALED list of 5 test agents (entries bound to their identifiers) published by a real publisher, one signed root, one trusted publisher key, and the public key of its "
              "Disclosure Agent (decimal texts of x and y); the options below.",
      "trusted_publisher_public_keys_hexadecimal": [world.publisher_public_key_hexadecimal], "signed_root_records": [world.signed_root_record],
      "options": {"relying_party_origin": world.relying_party_origin, "nickname_period": world.period_text,
                  "disclosure_agent_public_key_decimal_texts": [str(disclosure_agent_key[0]), str(disclosure_agent_key[1])],
                  "maximum_root_age_in_seconds": 86400, "minimum_list_size": 2, "now_unix_seconds": sealed_helpers.WORLD_CLOCK_UNIX_SECONDS + 100}}
    refusal_leaves_empty = ["nickname", "box"]
    expected_when_accepted = {"nickname": nickname_of_the_agent, "box": base_presentation["box"]}
    record = world.signed_root_record
    cases = build_the_common_cases_of_a_list_membership_style_presentation(
      base_presentation=base_presentation, base_challenge=base_challenge, other_presentation=other_presentation, other_challenge=other_challenge,
      name_of_another_recipe="scoped-nickname-presentation",
      members_of_the_recipe=["format", "recipe", "list", "list_root", "scope", "challenge", "nickname", "disclosure_agent_public_key", "box", "proof"],
      field_element_members=["list_root", "challenge", "nickname"], members_bound_by_the_proof_with_another_valid_value={"nickname": nickname_of_the_other_agent},
      members_that_a_refusal_leaves_empty=refusal_leaves_empty, expected_when_accepted=expected_when_accepted, issued_at_of_the_signed_root=record["issued_at"], list_name=record["list_name"],
      depth_lie_record=make_a_record_that_claims_another_tree_depth(record, world.publisher_signing_seed_hexadecimal), minimum_list_size_that_is_met_exactly=5, number_of_live_entries=5)

    def changed(member_name: str, new_value: Any) -> Dict[str, Any]:
      mutated = copy.deepcopy(base_presentation)
      mutated[member_name] = new_value
      return mutated

    def add(name: str, presentation: Any, expected_reason: Optional[str], **keywords: Any) -> None:
      cases.append(make_a_case(name, presentation, keywords.pop("expected_challenge", base_challenge), expected_reason, members_that_a_refusal_leaves_empty=refusal_leaves_empty,
                               expected_when_accepted=expected_when_accepted, **keywords))

    # R5 only: the scope, the key of the Disclosure Agent (always the verifier's own, never the presenter's), and the box that the proof binds
    wire = encode_field_element_as_wire_text
    key_text, box_text = base_presentation["disclosure_agent_public_key"], base_presentation["box"]
    add("scope is a number", changed("scope", 5), "presentation_field_malformed")
    add("scope of another origin inside the presentation", changed("scope", f"airs-ticket-v1|{OTHER_ORIGIN}|{world.period_text}"), "scope_mismatch")
    add("the verifier's own origin differs", copy.deepcopy(base_presentation), "scope_mismatch", options_override={"relying_party_origin": OTHER_ORIGIN})
    add("the verifier's own period differs", copy.deepcopy(base_presentation), "scope_mismatch", options_override={"nickname_period": OTHER_PERIOD})
    add("the verifier's origin is not an origin", copy.deepcopy(base_presentation), "relying_party_origin_invalid", options_override={"relying_party_origin": "shop.example/path"})
    add("the verifier's period contains a bar", copy.deepcopy(base_presentation), "nickname_period_invalid", options_override={"nickname_period": "2026|12"})
    add("disclosure_agent_public_key is a string", changed("disclosure_agent_public_key", "abc"), "presentation_field_malformed")
    add("disclosure_agent_public_key has one element", changed("disclosure_agent_public_key", key_text[:1]), "presentation_field_malformed")
    add("disclosure_agent_public_key has three elements", changed("disclosure_agent_public_key", key_text + [key_text[0]]), "presentation_field_malformed")
    add("disclosure_agent_public_key x is a number", changed("disclosure_agent_public_key", [5, key_text[1]]), "presentation_field_malformed")
    add("disclosure_agent_public_key y equal to the field prime", changed("disclosure_agent_public_key", [key_text[0], "0x" + format(BN254_SCALAR_FIELD_PRIME, "064x")]), "presentation_field_malformed")
    add("disclosure_agent_public_key x without the 0x prefix", changed("disclosure_agent_public_key", [key_text[0][2:], key_text[1]]), "presentation_field_malformed")
    add("the presentation names another valid key of a Disclosure Agent (the verifier's own key is the policy)",
        changed("disclosure_agent_public_key", [wire(other_disclosure_agent_key[0]), wire(other_disclosure_agent_key[1])]), "disclosure_agent_key_mismatch")
    add("the presentation names the neutral point as the key", changed("disclosure_agent_public_key", [wire(0), wire(1)]), "disclosure_agent_key_mismatch")
    add("the verifier's own key is another valid key", copy.deepcopy(base_presentation), "disclosure_agent_key_mismatch",
        options_override={"disclosure_agent_public_key_decimal_texts": [str(other_disclosure_agent_key[0]), str(other_disclosure_agent_key[1])]})
    add("box is a string", changed("box", "abc"), "presentation_field_malformed")
    add("box has two elements", changed("box", box_text[:2]), "presentation_field_malformed")
    add("box has four elements", changed("box", box_text + [box_text[0]]), "presentation_field_malformed")
    for position, part_name in enumerate(("the ephemeral key x", "the ephemeral key y", "the masked identifier")):
      def with_box_element(new_value: Any, position: int = position) -> Dict[str, Any]:
        elements = list(box_text)
        elements[position] = new_value
        return changed("box", elements)
      uppercase_text = "0x" + box_text[position][2:].upper()
      if uppercase_text != box_text[position]:
        add(f"box: {part_name} in upper case", with_box_element(uppercase_text), "presentation_field_malformed")
      add(f"box: {part_name} equal to the field prime", with_box_element("0x" + format(BN254_SCALAR_FIELD_PRIME, "064x")), "presentation_field_malformed")
      add(f"box: {part_name} is a number", with_box_element(5), "presentation_field_malformed")
      add(f"box: {part_name} replaced by another canonical value (the proof binds the box)", with_box_element(wire((int(box_text[position], 16) + 1) % BN254_SCALAR_FIELD_PRIME)), "proof_invalid")
    add("the box of another presentation of the same agent (another randomness)", changed("box", other_presentation["box"]), "proof_invalid")
    add("the nickname of the agent with the identifier of another namespace", changed("nickname", nickname_of_the_other_agent), "proof_invalid")
    sequences = arrange_cases_into_sequences_that_keep_every_case_independent(cases, "control: the unchanged presentation", members_that_a_refusal_leaves_empty=refusal_leaves_empty)
    sequences.append({"name": "three more valid presentations: another agent (a test-namespace identifier), and one made with a fixed test randomness", "cases": [
      make_a_case("another agent of the list", presentation_of_the_other_agent, challenge_of_the_other_agent, None,
                  expected_when_accepted={"nickname": nickname_of_the_other_agent, "box": presentation_of_the_other_agent["box"]}),
      make_a_case("the first agent again with a fresh randomness (another box, the same nickname)", other_presentation, other_challenge, None,
                  expected_when_accepted={"nickname": nickname_of_the_agent, "box": other_presentation["box"]}),
      make_a_case("the first agent with the fixed test randomness r = 123456789123456789", presentation_with_fixed_randomness, challenge_of_the_fixed_randomness, None,
                  expected_when_accepted={"nickname": nickname_of_the_agent, "box": presentation_with_fixed_randomness["box"]})]})
    # FUNCTION vectors: the identifier encoding is the specification's rule (computed here a second time); every box below is the box of an ACCEPTED proof, so the circuit is the oracle of the box
    list_entries = parse_published_list_text(world.published_list_text).entries
    function_vectors: List[Dict[str, Any]] = []

    def core_vector(name: str, operation: Dict[str, Any], expected: Dict[str, Any]) -> None:
      function_vectors.append({"name": name, "batch_command": "r5_core_operations", "operation": operation, "expected": expected})

    alphabet = "bcdfghjkmnpqrstvwxz"
    for name, text in (("the first identifier of the global namespace", "urn:aid:global:id-" + "-".join([alphabet[0] * 5] * 4)),
                       ("the last identifier of the global namespace (the longest, 41 characters)", "urn:aid:global:id-" + "-".join([alphabet[-1] * 5] * 4)),
                       ("the first identifier of the test namespace", "urn:aid:test:id-" + "-".join([alphabet[0] * 5] * 4)),
                       ("the last identifier of the test namespace", "urn:aid:test:id-" + "-".join([alphabet[-1] * 5] * 4)),
                       ("an identifier with every consonant once", "urn:aid:global:id-bcdfg-hjkmn-pqrst-vwxzb"), ("an identifier that differs in its last consonant only", "urn:aid:global:id-bcdfg-hjkmn-pqrst-vwxzc")):
      number = compute_the_identifier_number_of_a_canonical_identifier_with_the_rule_of_the_specification(text)
      core_vector(f"identifier to number: {name}", {"op": "identifier_to_number", "text": text}, {"ok": True, "value": str(number)})
      core_vector(f"number to identifier: {name}", {"op": "number_to_identifier", "number": str(number)}, {"ok": True, "value": text})
    for name, text in (("a handle, not an identifier", "agent-007"), ("a vowel in a group", "urn:aid:global:id-bcdfa-hjkmn-pqrst-vwxzb"), ("upper case letters", "urn:aid:global:id-BCDFG-HJKMN-PQRST-VWXZB"),
                       ("a group of four consonants", "urn:aid:global:id-bcdf-hjkmn-pqrst-vwxzb"), ("only three groups", "urn:aid:global:id-bcdfg-hjkmn-pqrst"), ("another namespace", "urn:aid:prod:id-bcdfg-hjkmn-pqrst-vwxzb"),
                       ("no urn prefix", "aid:global:id-bcdfg-hjkmn-pqrst-vwxzb"), ("trailing white space", "urn:aid:global:id-bcdfg-hjkmn-pqrst-vwxzb ")):
      core_vector(f"identifier to number is refused: {name}", {"op": "identifier_to_number", "text": text}, {"ok": False})
    number_after_the_last = 8 * 19 ** 20
    for name, number in (("a number with the reserved namespace code 2", 2), ("a number with the reserved namespace code 7", 15), ("the first number that is too large", number_after_the_last), ("a negative number", -1)):
      core_vector(f"number to identifier is refused: {name}", {"op": "number_to_identifier", "number": str(number)}, {"ok": False})
    for agent in (agent_with_the_longest_identifier, agent_in_the_test_namespace):
      number = compute_the_identifier_number_of_a_canonical_identifier_with_the_rule_of_the_specification(agent.canonical_identifier_text)
      # the publisher gives positions in the order of enrollment, and the world enrolls the agents in the order of their index
      core_vector(f"the sealed list entry of {agent.canonical_identifier_text} equals the entry that the accepted proof binds (anchored by the circuit)",
                  {"op": "sealed_entry", "commitment": str(agent.enrollment_commitment), "number": str(number)}, {"ok": True, "value": str(list_entries[agent.index])})
    number_of_the_longest = compute_the_identifier_number_of_a_canonical_identifier_with_the_rule_of_the_specification(agent_with_the_longest_identifier.canonical_identifier_text)
    number_of_the_test_agent = compute_the_identifier_number_of_a_canonical_identifier_with_the_rule_of_the_specification(agent_in_the_test_namespace.canonical_identifier_text)

    def box_as_decimal_texts(presentation: Dict[str, Any]) -> List[str]:
      return [str(int(element, 16)) for element in presentation["box"]]

    for name, presentation, number in (("the box of the first accepted presentation", base_presentation, number_of_the_longest), ("the box of the second accepted presentation of the same agent", other_presentation, number_of_the_longest),
                                       ("the box of the other agent", presentation_of_the_other_agent, number_of_the_test_agent)):
      core_vector(f"the Disclosure Agent opens {name} (a box made by the circuit) to the identifier number", {"op": "open_box_with_secret", "box": box_as_decimal_texts(presentation), "secret": str(disclosure_agent_secret)},
                  {"ok": True, "value": str(number)})
    core_vector("another key opens the box to something that is not the identifier number", {"op": "open_box_with_secret", "box": box_as_decimal_texts(base_presentation), "secret": str(disclosure_agent_secret + 1)},
                {"ok": False})
    core_vector("sealing the identifier number to the key of the Disclosure Agent with r = 123456789123456789 gives the box of the accepted proof (anchored by the circuit)",
                {"op": "seal_box", "number": str(number_of_the_longest), "key": [str(disclosure_agent_key[0]), str(disclosure_agent_key[1])], "ephemeral": str(fixed_ephemeral_secret)},
                {"ok": True, "value": box_as_decimal_texts(presentation_with_fixed_randomness)})
    honest_point = (disclosure_agent_key[0], disclosure_agent_key[1])
    core_vector("the honest key of the Disclosure Agent is acceptable for sealing", {"op": "accepts_key_for_sealing", "point": [str(honest_point[0]), str(honest_point[1])]}, {"ok": True, "value": True})
    core_vector("the honest ephemeral key of a box is acceptable for opening", {"op": "accepts_ephemeral_key_for_opening", "point": [str(int(base_presentation['box'][0], 16)), str(int(base_presentation['box'][1], 16))]},
                {"ok": True, "value": True})
    for bad_point in sealed_helpers.make_the_points_that_no_key_and_no_box_may_be(honest_point, BABY_JUBJUB_PRIME_SUBGROUP_ORDER_L):
      core_vector(f"a key that no Disclosure Agent may have is refused for sealing: {bad_point.description}", {"op": "accepts_key_for_sealing", "point": [str(bad_point.point[0]), str(bad_point.point[1])]}, {"ok": False})
      core_vector(f"a box whose ephemeral key is bad is refused for opening: {bad_point.description}", {"op": "accepts_ephemeral_key_for_opening", "point": [str(bad_point.point[0]), str(bad_point.point[1])]},
                  {"ok": False})
    # the key shares of the Disclosure Agent (Shamir, threshold 3 of 5) with plain integer arithmetic as the oracle
    order = BABY_JUBJUB_PRIME_SUBGROUP_ORDER_L
    coefficients = [987654321987654321987654321 % order, 55555555555555555555555555 % order]
    expected_shares = [[str(index), str((disclosure_agent_secret + coefficients[0] * index + coefficients[1] * index * index) % order)] for index in range(1, 6)]
    core_vector("Shamir split of the Disclosure Agent's secret, threshold 3, 5 parties, fixed coefficients (polynomial evaluated with plain integers)",
                {"op": "shamir_split", "secret": str(disclosure_agent_secret), "threshold": 3, "parties": 5, "coefficients": [str(value) for value in coefficients]}, {"ok": True, "value": expected_shares})
    core_vector("Lagrange coefficients at zero for the holders 1, 2 and 3 are 3, -3 and 1", {"op": "lagrange", "indexes": ["1", "2", "3"]}, {"ok": True, "value": ["3", str(order - 3), "1"]})
    core_vector("three shares give the secret back", {"op": "shamir_combine", "shares": [expected_shares[0], expected_shares[2], expected_shares[4]]}, {"ok": True, "value": str(disclosure_agent_secret)})
    ephemeral_key = (int(base_presentation["box"][0], 16), int(base_presentation["box"][1], 16))
    shared_point = sealed_helpers.multiply_a_point_by_a_non_negative_integer_by_double_and_add(ephemeral_key, disclosure_agent_secret)
    partial_openings = []
    for share in (expected_shares[0], expected_shares[2], expected_shares[4]):
      partial_point = sealed_helpers.multiply_a_point_by_a_non_negative_integer_by_double_and_add(ephemeral_key, int(share[1]))
      partial_openings.append([share[0], [str(partial_point[0]), str(partial_point[1])]])
      core_vector(f"the partial opening of the box by the key share of holder {share[0]} is share * R (point arithmetic of the maker)",
                  {"op": "partial_opening", "ephemeral_public_key": [str(ephemeral_key[0]), str(ephemeral_key[1])], "share": share}, {"ok": True, "value": partial_openings[-1]})
    core_vector("three partial openings combine to d * R, the shared point of the box (d never rebuilt)", {"op": "combine_partials", "partials": partial_openings},
                {"ok": True, "value": [str(shared_point[0]), str(shared_point[1])]})
    presentation_vectors = {"verify_function": "verify_sealed_identifier_presentation", "verifier_world": verifier_world, "sequences": sequences}
    refused, accepted, reasons = count_the_distinct_reasons_in_sequences(sequences)
    say(f"[R5] {refused} refused cases with {reasons} distinct reasons, {accepted} accepted cases, {len(function_vectors)} function vectors")
    document = assemble_the_vector_document(
      "r5", "R5 Sealed Identifier (the Break-Glass Seal, EXPERIMENTAL): R1 plus a box that only the Disclosure Agent can open. The verifier world is a sealed list of 5 test agents and the public key of a test "
            "Disclosure Agent; function vectors give the identifier encoding, the box and the key shares.", function_vectors, presentation_vectors)
    return write_the_vector_document(document, output_directory)
  finally:
    sealed_helpers.remove_the_world(world)


# ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
# R8: invisible reputation (a proof that the weights of the agent's marks from trusted issuers add up to less than the verifier's refusal weight)
# ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------

def make_the_vectors_of_r8_the_invisible_reputation(output_directory: Path) -> Path:
  say("[R8] building a reputation world (a real Mark Publisher, three issuers, 6 agents) and making presentations ...")
  import phase4_gate_helpers as reputation_helpers
  from airs_zero_knowledge_privacy_recipes.core.hash_uses_with_domain_separation_labels import compute_interaction_ticket
  from airs_zero_knowledge_privacy_recipes.core.signed_marks_root_records import create_signed_marks_root_record
  world = reputation_helpers.ReputationWorld("phase8-vectors-r8")
  try:
    issuer_a, issuer_c = reputation_helpers.ISSUER_ORIGIN_SHOP_A, reputation_helpers.ISSUER_ORIGIN_SHOP_C
    verifier_origin, other_verifier_origin = reputation_helpers.VERIFIER_ORIGIN_SHOP_B, reputation_helpers.VERIFIER_ORIGIN_SHOP_D
    period_text = reputation_helpers.PERIOD_TEXT_OF_THE_PRESENTATIONS
    bad_marks_list_name = reputation_helpers.BAD_MARKS_LIST_NAME
    refuse_at = 5
    secret_of_agent_0, secret_of_agent_1, secret_of_agent_2 = world.agent_secrets[0], world.agent_secrets[1], world.agent_secrets[2]
    # marks of the BAD list: agent 0 has weight 2 (issuer A) and 1 (issuer C): 3 in all; agent 1 has 4 from issuer C; agent 2 has 9 from issuer A (too much for refuse_at 5, enough for 10)
    for issuer_origin, secret, weight in ((issuer_a, secret_of_agent_0, 2), (issuer_c, secret_of_agent_0, 1), (issuer_c, secret_of_agent_1, 4), (issuer_a, secret_of_agent_2, 9)):
      world.leave_mark(issuer_origin, secret, weight)
    snapshot = world.snapshot_of(bad_marks_list_name)
    make_challenge = reputation_helpers.make_fresh_challenge_wire_text
    base_challenge, other_challenge, challenge_of_agent_1, challenge_of_agent_2_for_10, challenge_of_agent_2_issuers_c, challenge_at_other_verifier = (make_challenge() for _ in range(6))
    trusted_issuers = [issuer_a, issuer_c]
    base_presentation = reputation_helpers.create_presentation_in_python(world, secret_of_agent_0, verifier_origin, trusted_issuers, refuse_at, base_challenge, snapshot)
    other_presentation = reputation_helpers.create_presentation_in_python(world, secret_of_agent_0, verifier_origin, trusted_issuers, refuse_at, other_challenge, snapshot)
    presentation_of_agent_1 = reputation_helpers.create_presentation_in_python(world, secret_of_agent_1, verifier_origin, trusted_issuers, refuse_at, challenge_of_agent_1, snapshot)
    presentation_of_agent_2_for_refuse_at_10 = reputation_helpers.create_presentation_in_python(world, secret_of_agent_2, verifier_origin, trusted_issuers, 10, challenge_of_agent_2_for_10, snapshot)
    presentation_of_agent_2_that_trusts_only_issuer_c = reputation_helpers.create_presentation_in_python(world, secret_of_agent_2, verifier_origin, [issuer_c], refuse_at, challenge_of_agent_2_issuers_c, snapshot)
    presentation_at_another_verifier = reputation_helpers.create_presentation_in_python(world, secret_of_agent_0, other_verifier_origin, trusted_issuers, refuse_at, challenge_at_other_verifier, snapshot)
    # tickets: the same agent at the same verifier and period gets one ticket per challenge; at another verifier another one; another agent another one
    if len({base_presentation["ticket"], other_presentation["ticket"], presentation_of_agent_1["ticket"], presentation_at_another_verifier["ticket"]}) != 4:
      raise AssertionError("two of the four tickets are equal: a ticket must change with the agent, the challenge and the scope")
    marks_record = snapshot.signed_marks_root_record
    mark_publisher_seed = world.mark_publisher_signing_seed_hexadecimal
    now = reputation_helpers.VERIFIERS_CLOCK_UNIX_SECONDS

    def marks_root_record(issued_at: int, tree_depth: int) -> Dict[str, Any]:
      return create_signed_marks_root_record(mark_publisher_seed, marks_record["list_name"], marks_record["list_version"], marks_record["mark_count"], issued_at, tree_depth, int(marks_record["root"], 16))

    verifier_world = {
      "note": "The verifier of these vectors: the list of 6 test agents of a real list publisher and the BAD marks list of a real Mark Publisher (3 issuers; 4 marks), each with one signed root and one trusted "
              "publisher key; the policy below (trusted issuers in this order, refusal weight 5, the BAD marks list, capacity 16 marks).",
      "trusted_publisher_public_keys_hexadecimal": [world.list_publisher_public_key_hexadecimal], "signed_root_records": [world.list_world.signed_root_record],
      "trusted_mark_publisher_public_keys_hexadecimal": [world.mark_publisher_public_key_hexadecimal], "signed_marks_root_records": [marks_record],
      "options": {"relying_party_origin": verifier_origin, "period_text": period_text, "trusted_issuers": trusted_issuers, "refuse_at": refuse_at, "marks_list_name": bad_marks_list_name,
                  "mark_capacity": 16, "maximum_root_age_in_seconds": 86400, "minimum_list_size": 1, "now_unix_seconds": now}}
    refusal_leaves_empty = ["ticket", "scope", "challenge"]
    expected_when_accepted = {"ticket": base_presentation["ticket"], "scope": base_presentation["scope"], "challenge": base_challenge}
    list_record = world.list_world.signed_root_record
    cases = build_the_common_cases_of_a_list_membership_style_presentation(
      base_presentation=base_presentation, base_challenge=base_challenge, other_presentation=other_presentation, other_challenge=other_challenge, name_of_another_recipe="scoped-nickname-presentation",
      members_of_the_recipe=["format", "recipe", "list", "list_root", "marks_list", "marks_root", "trusted_issuers", "refuse_at", "scope", "challenge", "ticket", "proof"],
      field_element_members=["list_root", "marks_root", "challenge", "ticket"], members_bound_by_the_proof_with_another_valid_value={"ticket": presentation_of_agent_1["ticket"]},
      members_that_a_refusal_leaves_empty=refusal_leaves_empty, expected_when_accepted=expected_when_accepted, issued_at_of_the_signed_root=list_record["issued_at"], list_name=list_record["list_name"],
      depth_lie_record=make_a_record_that_claims_another_tree_depth(list_record, world.list_world.publisher_signing_seed_hexadecimal), minimum_list_size_that_is_met_exactly=6, number_of_live_entries=6)

    def changed(member_name: str, new_value: Any) -> Dict[str, Any]:
      mutated = copy.deepcopy(base_presentation)
      mutated[member_name] = new_value
      return mutated

    def add(name: str, presentation: Any, expected_reason: Optional[str], **keywords: Any) -> None:
      cases.append(make_a_case(name, presentation, keywords.pop("expected_challenge", base_challenge), expected_reason, members_that_a_refusal_leaves_empty=refusal_leaves_empty,
                               expected_when_accepted=expected_when_accepted, **keywords))

    wire = encode_field_element_as_wire_text
    # R8 only: the scope, the policy that the presentation repeats, the marks list and its signed root
    add("scope is a number", changed("scope", 5), "presentation_field_malformed")
    add("marks_list is a number", changed("marks_list", 5), "presentation_field_malformed")
    add("trusted_issuers is a string", changed("trusted_issuers", "https://shop-a.example"), "presentation_field_malformed")
    add("trusted_issuers holds a number", changed("trusted_issuers", [issuer_a, 5]), "presentation_field_malformed")
    add("trusted_issuers holds nine origins (the most is eight)", changed("trusted_issuers", [f"https://issuer-{index}.example" for index in range(9)]), "presentation_field_malformed")
    add("refuse_at is a text", changed("refuse_at", "5"), "presentation_field_malformed")
    add("scope of another origin inside the presentation", changed("scope", f"airs-ticket-v1|{other_verifier_origin}|{period_text}"), "scope_mismatch")
    add("the verifier's own origin differs", copy.deepcopy(base_presentation), "scope_mismatch", options_override={"relying_party_origin": other_verifier_origin})
    add("the verifier's own period differs", copy.deepcopy(base_presentation), "scope_mismatch", options_override={"period_text": "2027-01"})
    add("the verifier's origin is not an origin", copy.deepcopy(base_presentation), "relying_party_origin_invalid", options_override={"relying_party_origin": "shop-b.example/path"})
    add("the verifier's period contains a bar", copy.deepcopy(base_presentation), "reputation_period_invalid", options_override={"period_text": "2026|12"})
    add("the verifier's period contains a control character", copy.deepcopy(base_presentation), "reputation_period_invalid", options_override={"period_text": "2026-12\n"})
    add("the presentation names other trusted issuers than the verifier (it trusts only issuer C)", presentation_of_agent_2_that_trusts_only_issuer_c, "trusted_issuers_mismatch",
        expected_challenge=challenge_of_agent_2_issuers_c)
    add("the verifier trusts the same issuers in another order", copy.deepcopy(base_presentation), "trusted_issuers_mismatch", options_override={"trusted_issuers": [issuer_c, issuer_a]})
    add("the verifier trusts one issuer fewer", copy.deepcopy(base_presentation), "trusted_issuers_mismatch", options_override={"trusted_issuers": [issuer_a]})
    add("the presentation was made for refusal weight 10 and the verifier's is 5", presentation_of_agent_2_for_refuse_at_10, "refuse_at_mismatch", expected_challenge=challenge_of_agent_2_for_10)
    add("the verifier's refusal weight is 6", copy.deepcopy(base_presentation), "refuse_at_mismatch", options_override={"refuse_at": 6})
    add("the presentation names another marks list", changed("marks_list", "https://registrar.example/marks/good"), "marks_list_mismatch")
    add("the verifier reads another marks list", copy.deepcopy(base_presentation), "marks_list_mismatch", options_override={"marks_list_name": "https://registrar.example/marks/good"})
    add("marks_root differs from every trusted marks root", changed("marks_root", wire((int(base_presentation["marks_root"], 16) + 1) % BN254_SCALAR_FIELD_PRIME)), "marks_root_not_trusted")
    add("the verifier trusts no marks roots", copy.deepcopy(base_presentation), "marks_root_not_trusted", marks_roots_override={"signed_marks_root_records": []})
    add("the verifier passes unverified records as marks roots", copy.deepcopy(base_presentation), "marks_roots_not_verified", marks_roots_override={"records_passed_without_verification": True})
    add("the signed marks root is one second older than the maximum age", copy.deepcopy(base_presentation), "marks_root_too_old", marks_roots_override={"signed_marks_root_records": [marks_root_record(now - 86401, 4)]})
    add("boundary: the signed marks root is exactly as old as the maximum age", copy.deepcopy(base_presentation), None, marks_roots_override={"signed_marks_root_records": [marks_root_record(now - 86400, 4)]})
    add("the signed marks root is issued 301 seconds in the future", copy.deepcopy(base_presentation), "marks_root_issued_in_the_future", marks_roots_override={"signed_marks_root_records": [marks_root_record(now + 301, 4)]})
    add("boundary: the signed marks root is issued exactly 300 seconds in the future", copy.deepcopy(base_presentation), None, marks_roots_override={"signed_marks_root_records": [marks_root_record(now + 300, 4)]})
    add("the signed marks root declares a tree of another depth", copy.deepcopy(base_presentation), "marks_root_depth_mismatch", marks_roots_override={"signed_marks_root_records": [marks_root_record(marks_record["issued_at"], 3)]})
    add("the recipe member names the 64-mark capacity class while this verifier is of the 16-mark class", changed("recipe", "invisible-reputation-64-marks"), "presentation_wrong_recipe")
    sequences = arrange_cases_into_sequences_that_keep_every_case_independent(cases, "control: the unchanged presentation", members_that_a_refusal_leaves_empty=refusal_leaves_empty)
    sequences.append({"name": "more valid presentations: another agent, the same agent at another verifier (another scope, another ticket), a presentation at a higher refusal weight", "cases": [
      make_a_case("another agent (weight 4 from issuer C)", presentation_of_agent_1, challenge_of_agent_1, None,
                  expected_when_accepted={"ticket": presentation_of_agent_1["ticket"], "scope": presentation_of_agent_1["scope"], "challenge": challenge_of_agent_1}),
      make_a_case("the first agent again with a fresh challenge", other_presentation, other_challenge, None,
                  expected_when_accepted={"ticket": other_presentation["ticket"], "scope": other_presentation["scope"], "challenge": other_challenge}),
      make_a_case("the first agent at another verifier (another scope)", presentation_at_another_verifier, challenge_at_other_verifier, None,
                  expected_when_accepted={"ticket": presentation_at_another_verifier["ticket"], "scope": presentation_at_another_verifier["scope"], "challenge": challenge_at_other_verifier},
                  options_override={"relying_party_origin": other_verifier_origin}),
      make_a_case("an agent with weight 9 passes a verifier whose refusal weight is 10", presentation_of_agent_2_for_refuse_at_10, challenge_of_agent_2_for_10, None,
                  expected_when_accepted={"ticket": presentation_of_agent_2_for_refuse_at_10["ticket"], "scope": presentation_of_agent_2_for_refuse_at_10["scope"], "challenge": challenge_of_agent_2_for_10},
                  options_override={"refuse_at": 10})]})
    scope_field_element = compute_string_to_field_with_the_standard_library_only("scope", base_presentation["scope"])
    function_vectors = [
      {"name": "ticket of the first test agent for the scope and challenge of the control (anchored: the circuit computed it in the accepted proof)", "batch_command": "hash_use_batch",
       "operation": {"op": "interaction_ticket", "scope": str(scope_field_element), "secret": str(secret_of_agent_0), "challenge": str(int(base_challenge, 16))},
       "expected": {"ok": True, "value": str(int(base_presentation["ticket"], 16))}},
      {"name": "ticket of the same agent for another challenge is another ticket (anchored)", "batch_command": "hash_use_batch",
       "operation": {"op": "interaction_ticket", "scope": str(scope_field_element), "secret": str(secret_of_agent_0), "challenge": str(int(other_challenge, 16))},
       "expected": {"ok": True, "value": str(int(other_presentation["ticket"], 16))}}]
    if compute_interaction_ticket(scope_field_element, secret_of_agent_0, int(base_challenge, 16)) != int(base_presentation["ticket"], 16):
      raise AssertionError("the library's ticket function does not give the ticket that the circuit proved")
    presentation_vectors = {"verify_function": "verify_invisible_reputation_presentation", "verifier_world": verifier_world, "sequences": sequences}
    refused, accepted, reasons = count_the_distinct_reasons_in_sequences(sequences)
    say(f"[R8] {refused} refused cases with {reasons} distinct reasons, {accepted} accepted cases, {len(function_vectors)} function vectors")
    document = assemble_the_vector_document(
      "r8", "R8 Invisible Reputation (marks list of at most 16 marks): a presentation proves that the weights of the agent's marks from the verifier's trusted issuers add up to less than the verifier's refusal "
            "weight, without showing who the agent is or which marks it has. The verifier world is a list of 6 test agents and the BAD marks list of a test Mark Publisher.", function_vectors, presentation_vectors)
    return write_the_vector_document(document, output_directory)
  finally:
    shutil.rmtree(world.directory, ignore_errors=True)


# ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
# R6 and R7: no proof, only HMAC-SHA-256 and SHA-256: function vectors computed with the standard library
# ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------

RFC_4231_KNOWN_ANSWERS_OF_HMAC_SHA256 = [
  # (test case number, key, data, HMAC-SHA-256) from RFC 4231 section 4 (test cases 1, 2 and 3)
  ("RFC 4231 test case 1", bytes.fromhex("0b" * 20), b"Hi There", "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"),
  ("RFC 4231 test case 2", b"Jefe", b"what do ya want for nothing?", "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"),
  ("RFC 4231 test case 3", bytes.fromhex("aa" * 20), bytes.fromhex("dd" * 50), "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"),
]


def make_the_vectors_of_r6_rotating_presence_tags(output_directory: Path) -> Path:
  say("[R6] computing rotating tag vectors with hmac and hashlib ...")
  function_vectors: List[Dict[str, Any]] = []
  for label, key_octets, data_octets, expected_digest_hexadecimal in RFC_4231_KNOWN_ANSWERS_OF_HMAC_SHA256:
    if hmac.new(key_octets, data_octets, hashlib.sha256).hexdigest() != expected_digest_hexadecimal:
      raise AssertionError(f"the standard library does not give the RFC 4231 known answer of {label}: the maker's oracle is wrong")
    function_vectors.append({"name": f"HMAC-SHA-256, {label} (the known answer of the RFC)", "batch_command": "rotating_tag_batch",
                             "operation": {"op": "hmac_sha256", "key_hex": key_octets.hex(), "message_hex": data_octets.hex()}, "expected": {"ok": True, "value": expected_digest_hexadecimal}})

  def tag_of(key_octets: bytes, period_number: int) -> str:
    return hmac.new(key_octets, period_number.to_bytes(8, "big"), hashlib.sha256).digest()[:16].hex()

  tag_key_a = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
  tag_key_b = hashlib.sha256(b"airs-zkpr test vector tag key B (TEST DATA)").digest()
  for key_label, key_octets in (("the 16-octet key 000102...0f", tag_key_a), ("a 32-octet key (SHA-256 of a test text)", tag_key_b)):
    for period_number in (0, 1, 2, 20000, 2 ** 32, 2 ** 63, 2 ** 64 - 1):
      function_vectors.append({"name": f"tag of period {period_number} with {key_label}", "batch_command": "rotating_tag_batch",
                               "operation": {"op": "tag", "key_hex": key_octets.hex(), "period": str(period_number)}, "expected": {"ok": True, "value": tag_of(key_octets, period_number)}})
  # inputs that must be refused (spec/protocol_conventions.json rotating_tag: key of at least 16 octets, period 0 to 2^64 - 1)
  function_vectors.append({"name": "a key of 15 octets is refused", "batch_command": "rotating_tag_batch", "operation": {"op": "tag", "key_hex": "00" * 15, "period": "1"}, "expected": {"ok": False}})
  function_vectors.append({"name": "an empty key is refused", "batch_command": "rotating_tag_batch", "operation": {"op": "tag", "key_hex": "", "period": "1"}, "expected": {"ok": False}})
  function_vectors.append({"name": "period 2^64 is refused", "batch_command": "rotating_tag_batch", "operation": {"op": "tag", "key_hex": tag_key_a.hex(), "period": str(2 ** 64)}, "expected": {"ok": False}})
  function_vectors.append({"name": "a negative period is refused", "batch_command": "rotating_tag_batch", "operation": {"op": "tag", "key_hex": tag_key_a.hex(), "period": "-1"}, "expected": {"ok": False}})
  # recognising a tag in the window of periods around the observer's clock
  current_period = 5000
  for offset, expected_period in ((0, "5000"), (-1, "4999"), (1, "5001"), (-2, None), (2, None)):
    function_vectors.append({"name": f"recognise the tag of period {current_period + offset} at the observer's period {current_period} (window 1 before, 1 after)", "batch_command": "rotating_tag_batch",
                             "operation": {"op": "recognize", "observed_tag": tag_of(tag_key_a, current_period + offset), "key_hex": tag_key_a.hex(), "current_period": str(current_period)},
                             "expected": {"ok": True, "value": expected_period}})
  function_vectors.append({"name": "a tag of another key is not recognised", "batch_command": "rotating_tag_batch",
                           "operation": {"op": "recognize", "observed_tag": tag_of(tag_key_b, current_period), "key_hex": tag_key_a.hex(), "current_period": str(current_period)}, "expected": {"ok": True, "value": None}})
  function_vectors.append({"name": "a tag in upper case is not recognised", "batch_command": "rotating_tag_batch",
                           "operation": {"op": "recognize", "observed_tag": tag_of(tag_key_a, current_period).upper(), "key_hex": tag_key_a.hex(), "current_period": str(current_period)},
                           "expected": {"ok": True, "value": None}})
  function_vectors.append({"name": "a tag of the wrong length is not recognised", "batch_command": "rotating_tag_batch",
                           "operation": {"op": "recognize", "observed_tag": tag_of(tag_key_a, current_period)[:-2], "key_hex": tag_key_a.hex(), "current_period": str(current_period)},
                           "expected": {"ok": True, "value": None}})
  function_vectors.append({"name": "a window of 0 periods on each side recognises only the current period", "batch_command": "rotating_tag_batch",
                           "operation": {"op": "recognize", "observed_tag": tag_of(tag_key_a, current_period - 1), "key_hex": tag_key_a.hex(), "current_period": str(current_period),
                                         "periods_before": 0, "periods_after": 0}, "expected": {"ok": True, "value": None}})
  function_vectors.append({"name": "a window larger than 16 periods is refused", "batch_command": "rotating_tag_batch",
                           "operation": {"op": "recognize", "observed_tag": tag_of(tag_key_a, current_period), "key_hex": tag_key_a.hex(), "current_period": str(current_period),
                                         "periods_before": 17, "periods_after": 0}, "expected": {"ok": False}})
  function_vectors.append({"name": "the window does not wrap around below period 0", "batch_command": "rotating_tag_batch",
                           "operation": {"op": "recognize", "observed_tag": tag_of(tag_key_a, 2 ** 64 - 1), "key_hex": tag_key_a.hex(), "current_period": "0"}, "expected": {"ok": True, "value": None}})
  # The top end of the period range (added 2026-12-16 after the mutation meta-test of gate C8.1 found that no case reached it: a window that is not clipped at 2^64 - 1 would ask for the tag of
  # period 2^64, which is refused, so the recognition would fail instead of recognising). Expected values written by hand from the rule "clipped at period 0 and at 2^64 - 1, no wrap-around".
  function_vectors.append({"name": "the tag of the largest period is recognised at the largest period (the window is clipped at 2^64 - 1)", "batch_command": "rotating_tag_batch",
                           "operation": {"op": "recognize", "observed_tag": tag_of(tag_key_a, 2 ** 64 - 1), "key_hex": tag_key_a.hex(), "current_period": str(2 ** 64 - 1)},
                           "expected": {"ok": True, "value": str(2 ** 64 - 1)}})
  function_vectors.append({"name": "the tag of the period before the largest is recognised at the largest period", "batch_command": "rotating_tag_batch",
                           "operation": {"op": "recognize", "observed_tag": tag_of(tag_key_a, 2 ** 64 - 2), "key_hex": tag_key_a.hex(), "current_period": str(2 ** 64 - 1)},
                           "expected": {"ok": True, "value": str(2 ** 64 - 2)}})
  function_vectors.append({"name": "the window does not wrap around above 2^64 - 1", "batch_command": "rotating_tag_batch",
                           "operation": {"op": "recognize", "observed_tag": tag_of(tag_key_a, 0), "key_hex": tag_key_a.hex(), "current_period": str(2 ** 64 - 1)}, "expected": {"ok": True, "value": None}})
  document = assemble_the_vector_document(
    "r6", "R6 Rotating Tags: tag(t) is the first 16 octets of HMAC-SHA-256(tag_key, t as 8 octets big-endian). No proof is involved. Expected values are computed with the Python standard library "
          "(hmac) and the HMAC primitive is checked against the known answers of RFC 4231.", function_vectors, None)
  return write_the_vector_document(document, output_directory)


def make_the_vectors_of_r7_the_bound_fact(output_directory: Path) -> Path:
  say("[R7] computing bound fact vectors with hashlib ...")
  function_vectors: List[Dict[str, Any]] = []

  def binding_of(challenge_number: int, nickname_number: int) -> str:
    return hashlib.sha256(challenge_number.to_bytes(32, "big") + nickname_number.to_bytes(32, "big")).hexdigest()

  field_prime = BN254_SCALAR_FIELD_PRIME
  pairs = [("challenge 1 and nickname 1", 1, 1), ("challenge 1 and nickname 2", 1, 2), ("challenge 2 and nickname 1", 2, 1), ("challenge 0 and nickname 0", 0, 0),
           ("the largest canonical value (the field prime minus one) as challenge and as nickname", field_prime - 1, field_prime - 1),
           ("two numbers of 20 digits", 12345678901234567890, 98765432109876543210), ("challenge 2^248 and nickname 2^200 + 7", 2 ** 248, 2 ** 200 + 7)]
  for pair_description, challenge_number, nickname_number in pairs:
    function_vectors.append({"name": f"binding of {pair_description}", "batch_command": "bound_fact_batch",
                             "operation": {"op": "binding", "challenge": str(challenge_number), "nickname": str(nickname_number)}, "expected": {"ok": True, "value": binding_of(challenge_number, nickname_number)}})
  if binding_of(1, 2) == binding_of(2, 1):
    raise AssertionError("the binding of (1, 2) equals the binding of (2, 1): the parts are not ordered")
  function_vectors.append({"name": "challenge equal to the field prime is refused", "batch_command": "bound_fact_batch",
                           "operation": {"op": "binding", "challenge": str(field_prime), "nickname": "1"}, "expected": {"ok": False}})
  function_vectors.append({"name": "nickname equal to the field prime is refused", "batch_command": "bound_fact_batch",
                           "operation": {"op": "binding", "challenge": "1", "nickname": str(field_prime)}, "expected": {"ok": False}})
  function_vectors.append({"name": "a negative challenge is refused", "batch_command": "bound_fact_batch", "operation": {"op": "binding", "challenge": "-1", "nickname": "1"}, "expected": {"ok": False}})
  correct_binding = binding_of(1234, 5678)
  flipped_binding = ("1" if correct_binding[0] != "1" else "2") + correct_binding[1:]
  for name, binding_text, expected_value in (("the correct binding is accepted", correct_binding, True), ("one changed digit is refused", flipped_binding, False),
                                             ("upper case spelling is refused", correct_binding.upper(), False), ("a binding that is too short is refused", correct_binding[:-2], False),
                                             ("a binding that is too long is refused", correct_binding + "00", False), ("an empty binding is refused", "", False)):
    function_vectors.append({"name": f"check of a binding: {name}", "batch_command": "bound_fact_batch",
                             "operation": {"op": "check", "binding": binding_text, "challenge": "1234", "nickname": "5678"}, "expected": {"ok": True, "value": expected_value}})
  function_vectors.append({"name": "the binding of another challenge is refused", "batch_command": "bound_fact_batch",
                           "operation": {"op": "check", "binding": correct_binding, "challenge": "1235", "nickname": "5678"}, "expected": {"ok": True, "value": False}})
  function_vectors.append({"name": "the binding of another nickname is refused", "batch_command": "bound_fact_batch",
                           "operation": {"op": "check", "binding": correct_binding, "challenge": "1234", "nickname": "5679"}, "expected": {"ok": True, "value": False}})
  document = assemble_the_vector_document(
    "r7", "R7 Bound Fact: binding = SHA-256(challenge || nickname), each value 32 octets big-endian, shown as 64 lowercase hexadecimal digits. No proof is involved. Expected values are computed with hashlib.",
    function_vectors, None)
  return write_the_vector_document(document, output_directory)


MAKER_BY_SHORT_NAME: Dict[str, Callable[[Path], Path]] = {
  "r1": make_the_vectors_of_r1_the_scoped_nickname, "r2": make_the_vectors_of_r2_the_list_membership_property, "r3": make_the_vectors_of_r3_one_participation_per_hardware_unit,
  "r4": make_the_vectors_of_r4_speed_limit_numbered_tickets, "r5": make_the_vectors_of_r5_the_sealed_identifier, "r6": make_the_vectors_of_r6_rotating_presence_tags,
  "r7": make_the_vectors_of_r7_the_bound_fact, "r8": make_the_vectors_of_r8_the_invisible_reputation}


def main() -> int:
  parser = argparse.ArgumentParser(description="Make the test vector files of the recipes R1 to R8 (a maker run by hand; see the module text).")
  parser.add_argument("--only", nargs="+", default=None, choices=sorted(MAKER_BY_SHORT_NAME), help="make only these recipes (default: every recipe that has a maker)")
  parser.add_argument("--output-directory", default=str(PROJECT_ROOT / "vectors"))
  arguments = parser.parse_args()
  started_at = time.monotonic()
  for short_name in (arguments.only or sorted(MAKER_BY_SHORT_NAME)):
    written_path = MAKER_BY_SHORT_NAME[short_name](Path(arguments.output_directory))
    say(f"wrote {written_path} ({written_path.stat().st_size} bytes)")
  say(f"done in {time.monotonic() - started_at:.0f} s")
  return 0


if __name__ == "__main__":
  sys.exit(main())
