"""Phase 2 gate C2.3 INTEROPERABILITY -- R1 presentations made by either library are accepted by both, and the same mutated presentations are refused by both with the same reason.
RUN PRECONDITIONS: `npm ci` done; project virtualenv python (.venv312/bin/python); parameters built (`make parameters`: parameters/r1-scoped-nickname-presentation/). No network.

Case (PHASE_GATES C2.3, contract RC-04 and RC-06): JS-prover -> JS-verifier, JS-prover -> Python-verifier, Python-prover -> JS-verifier and Python-prover -> Python-verifier all accept
valid presentations; the same N >= 20 mutated presentations are refused by both verifiers with the same machine-readable reason.

The expected reason of every case below is written HERE, by hand, from the meaning of the code in spec/error_codes.json -- it is NOT taken from either library's output (the oracle is
the specification; the two libraries are the things under test, and agreement between them alone would not be enough).

Checks -- GATED vs REPORTED:
  1. test world and four valid presentations: GATED -- a 100-member list (deterministic seed), two presentations proved by the Python library and two by the JavaScript library;
     each prover's output has a proof text that decodes, and the Python and JavaScript provers give the SAME nickname to the same secret and scope.
  2. interoperability matrix: GATED -- each of the 4 presentations is accepted by the Python verifier AND by the JavaScript verifier, with the nickname equal to the expected one.
  3. mutated presentations and verifier options: GATED -- every case of the table below: both verifiers return the hand-written expected verdict and reason; 0 disagreements.
  4. replay: GATED -- a presentation accepted once is refused with `challenge_already_used` the second time, by both verifiers.
  5. boundaries: GATED -- the exact boundaries accepted (root age = maximum, issued 300 s ahead = allowed skew, list size = minimum) and one step beyond refused, by both.
  6. negative controls: GATED -- the expectation checker raises on a wrong expectation; the comparison reports a flipped verdict.

Artifact: evidence/phase_c2_3_interoperability.json
Approximate runtime: 2-4 minutes (8 proofs' worth of Python verification at ~1.2 s, snarkjs verification and four proofs at ~2.7 s each, many short processes).
"""
import base64
import copy
import json
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "python"))
sys.path.insert(0, str(PROJECT_ROOT / "tools"))
import dev_toolchain as toolchain  # noqa: E402
import phase2_gate_helpers as helpers  # noqa: E402
import phase2_test_world_builder as world_builder  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.bn254_field_and_baby_jubjub_constants import BN254_SCALAR_FIELD_PRIME  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.hash_uses_with_domain_separation_labels import compute_scoped_nickname  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.protocol_conventions_and_encodings import (convert_origin_and_period_text_to_scope_field_element,  # noqa: E402
                                                                                         encode_field_element_as_wire_text)
from airs_zero_knowledge_privacy_recipes.core.signed_root_records import create_signed_root_record  # noqa: E402

RECIPE_NAME = "scoped-nickname-presentation"
ORIGIN = "https://shop.example"
OTHER_ORIGIN = "https://other-shop.example"
PERIOD = "2026-12"
OTHER_PERIOD = "2027-01"
BASE_FIELD_PRIME_Q = 21888242871839275222246405745257275088696311157297823662689037894645226208583
WORLD_ISSUED_AT = 1800000000
NOW = WORLD_ISSUED_AT + 100


def print_check_banner(check_index, check_count, description):
  print(f"[{check_index}/{check_count}] {description} ...")


def encode_proof_object_as_presentation_text(proof_object):
  return base64.b64encode(json.dumps(proof_object, separators=(",", ":")).encode("utf-8")).decode("ascii")


def decode_presentation_proof_text(proof_text):
  return json.loads(base64.b64decode(proof_text))


def require_outcome_equals_expectation(description, outcome_result, expected_reason):
  """expected_reason None means the presentation must be accepted."""
  actual_reason = outcome_result["reason_for_rejection"]
  if expected_reason is None:
    if not (outcome_result["is_valid"] is True and actual_reason is None):
      raise AssertionError(f"{description}: expected ACCEPTED, got {outcome_result}")
  else:
    if not (outcome_result["is_valid"] is False and actual_reason == expected_reason and outcome_result.get("nickname") is None):
      raise AssertionError(f"{description}: expected refusal with reason {expected_reason!r}, got {outcome_result}")


def build_mutation_cases(world, base_presentation, base_challenge, other_presentation, other_challenge, nickname_of_another_agent_wire_text):
  """Returns a list of cases: name, presentation, expected_challenge, option_changes, roots_mode ("normal", "none", "unverified", "depth_lie"), expected_reason (None = accepted)."""
  cases: List[Dict[str, Any]] = []

  def add(name, presentation, expected_reason, expected_challenge=None, option_changes=None, roots_mode="normal"):
    cases.append({"name": name, "presentation": presentation, "expected_challenge": expected_challenge or base_challenge, "option_changes": option_changes or {},
                  "roots_mode": roots_mode, "expected_reason": expected_reason})

  def changed(member_name, new_value):
    mutated = copy.deepcopy(base_presentation)
    mutated[member_name] = new_value
    return mutated

  def without(member_name):
    mutated = copy.deepcopy(base_presentation)
    del mutated[member_name]
    return mutated

  def with_proof_object_changed(change_function):
    proof_object = decode_presentation_proof_text(base_presentation["proof"])
    change_function(proof_object)
    return changed("proof", encode_proof_object_as_presentation_text(proof_object))

  # A. structure of the presentation
  add("control: the unchanged presentation", copy.deepcopy(base_presentation), None)
  add("presentation is a string", "a string", "presentation_not_an_object")
  add("presentation is a list", [copy.deepcopy(base_presentation)], "presentation_not_an_object")
  add("presentation is null", None, "presentation_not_an_object")
  add("presentation is a number", 7, "presentation_not_an_object")
  add("recipe member names another recipe", changed("recipe", "one-participation-per-hardware-unit"), "presentation_wrong_recipe")
  add("recipe member removed", without("recipe"), "presentation_wrong_recipe")
  for member_name in ("format", "list", "list_root", "scope", "challenge", "nickname", "proof"):
    add(f"member {member_name} removed", without(member_name), "presentation_field_missing")
  add("an extra member is added", changed("tracking_value", "abc"), "presentation_field_malformed")
  add("format text changed", changed("format", "airs-zkpr-presentation-v2"), "presentation_field_malformed")
  add("list is a number", changed("list", 5), "presentation_field_malformed")
  add("list name contains a space", changed("list", "airs test list"), "presentation_field_malformed")
  add("proof is a number", changed("proof", 5), "presentation_field_malformed")
  add("scope is a number", changed("scope", 5), "presentation_field_malformed")
  add("list_root in upper case", changed("list_root", "0x" + base_presentation["list_root"][2:].upper()), "presentation_field_malformed")
  add("list_root without the 0x prefix", changed("list_root", base_presentation["list_root"][2:]), "presentation_field_malformed")
  add("challenge too short", changed("challenge", base_presentation["challenge"][:60]), "presentation_field_malformed")
  add("nickname equal to the field prime", changed("nickname", "0x" + format(BN254_SCALAR_FIELD_PRIME, "064x")), "presentation_field_malformed")
  add("nickname is a number", changed("nickname", 5), "presentation_field_malformed")

  # B. scope and challenge against the verifier's own values
  add("scope of another origin inside the presentation", changed("scope", f"airs-ticket-v1|{OTHER_ORIGIN}|{PERIOD}"), "scope_mismatch")
  add("scope of another period inside the presentation", changed("scope", f"airs-ticket-v1|{ORIGIN}|{OTHER_PERIOD}"), "scope_mismatch")
  add("the verifier's own origin differs", copy.deepcopy(base_presentation), "scope_mismatch", option_changes={"relying_party_origin": OTHER_ORIGIN})
  add("the verifier's own period differs", copy.deepcopy(base_presentation), "scope_mismatch", option_changes={"nickname_period": OTHER_PERIOD})
  add("the verifier's origin is not an origin", copy.deepcopy(base_presentation), "relying_party_origin_invalid", option_changes={"relying_party_origin": "shop.example/path"})
  add("the verifier's period contains a bar", copy.deepcopy(base_presentation), "nickname_period_invalid", option_changes={"nickname_period": "2026|12"})
  add("expected challenge is malformed", copy.deepcopy(base_presentation), "expected_challenge_invalid", expected_challenge="0x1234")
  add("expected challenge is zero", copy.deepcopy(base_presentation), "expected_challenge_invalid", expected_challenge="0x" + "00" * 32)
  add("expected challenge is another valid value", copy.deepcopy(base_presentation), "challenge_mismatch", expected_challenge=other_challenge)
  add("the presentation's challenge was replaced by another valid value", changed("challenge", other_challenge), "challenge_mismatch")

  # C. roots
  add("the verifier trusts no roots", copy.deepcopy(base_presentation), "root_not_trusted", roots_mode="none")
  add("the verifier passes unverified records as roots", copy.deepcopy(base_presentation), "roots_not_verified", roots_mode="unverified")
  add("list name differs from every trusted root", changed("list", "airs-test-list-other"), "root_not_trusted")
  add("list_root differs from every trusted root", changed("list_root", encode_field_element_as_wire_text((int(base_presentation["list_root"], 16) + 1) % BN254_SCALAR_FIELD_PRIME)),
      "root_not_trusted")
  add("the signed root is one second older than the maximum age", copy.deepcopy(base_presentation), "root_too_old", option_changes={"now_unix_seconds": WORLD_ISSUED_AT + 86401})
  add("boundary: the signed root is exactly as old as the maximum age", copy.deepcopy(base_presentation), None, option_changes={"now_unix_seconds": WORLD_ISSUED_AT + 86400})
  add("maximum root age 0 and one second has passed", copy.deepcopy(base_presentation), "root_too_old", option_changes={"now_unix_seconds": WORLD_ISSUED_AT + 1, "maximum_root_age_in_seconds": 0})
  add("the signed root is issued 301 seconds in the future", copy.deepcopy(base_presentation), "root_issued_in_the_future", option_changes={"now_unix_seconds": WORLD_ISSUED_AT - 301})
  add("boundary: the signed root is issued exactly 300 seconds in the future", copy.deepcopy(base_presentation), None, option_changes={"now_unix_seconds": WORLD_ISSUED_AT - 300})
  add("the list has 100 members and the minimum is 101", copy.deepcopy(base_presentation), "list_too_small", option_changes={"minimum_list_size": 101})
  add("boundary: the list has 100 members and the minimum is 100", copy.deepcopy(base_presentation), None, option_changes={"minimum_list_size": 100})
  add("the signed root declares a tree of another depth", copy.deepcopy(base_presentation), "root_depth_mismatch", roots_mode="depth_lie")

  # D. proof text and proof shape
  add("proof text is not base64", changed("proof", "!!!not base64!!!"), "proof_malformed")
  add("proof text has a line break inside", changed("proof", base_presentation["proof"][:100] + "\n" + base_presentation["proof"][100:]), "proof_malformed")
  add("proof text lacks its padding", changed("proof", base_presentation["proof"].rstrip("=") if base_presentation["proof"].endswith("=") else base_presentation["proof"][:-1]),
      "proof_malformed")
  add("proof text is empty", changed("proof", ""), "proof_malformed")
  add("proof text decodes to something that is not JSON", changed("proof", base64.b64encode(b"not json").decode("ascii")), "proof_malformed")
  add("proof text decodes to a JSON list", changed("proof", base64.b64encode(b"[1,2,3]").decode("ascii")), "proof_malformed")
  add("proof protocol changed to plonk", with_proof_object_changed(lambda proof: proof.__setitem__("protocol", "plonk")), "proof_malformed")
  add("proof curve changed", with_proof_object_changed(lambda proof: proof.__setitem__("curve", "bls12381")), "proof_malformed")
  add("proof has an extra member", with_proof_object_changed(lambda proof: proof.__setitem__("extra", "x")), "proof_malformed")
  add("proof coordinate with a leading zero", with_proof_object_changed(lambda proof: proof["pi_a"].__setitem__(0, "0" + proof["pi_a"][0])), "proof_malformed")
  add("proof coordinate is a number", with_proof_object_changed(lambda proof: proof["pi_a"].__setitem__(0, int(proof["pi_a"][0]))), "proof_malformed")
  add("proof coordinate is not below the base field prime", with_proof_object_changed(lambda proof: proof["pi_a"].__setitem__(0, str(int(proof["pi_a"][0]) + BASE_FIELD_PRIME_Q))),
      "proof_malformed")
  add("proof pi_a is not in affine form", with_proof_object_changed(lambda proof: proof["pi_a"].__setitem__(2, "2")), "proof_malformed")
  add("proof pi_b lacks a pair", with_proof_object_changed(lambda proof: proof.__setitem__("pi_b", proof["pi_b"][:2])), "proof_malformed")
  add("proof text longer than the maximum length", changed("proof", base64.b64encode(json.dumps({"padding": "A" * 7000}).encode("utf-8")).decode("ascii")), "proof_malformed")
  add("proof JSON begins with a byte order mark", changed("proof", base64.b64encode(b"\xef\xbb\xbf" + json.dumps(decode_presentation_proof_text(base_presentation["proof"])).encode("utf-8")).decode("ascii")),
      "proof_malformed")
  add("proof pi_a x coordinate moved off the curve", with_proof_object_changed(lambda proof: proof["pi_a"].__setitem__(0, str((int(proof["pi_a"][0]) + 1) % BASE_FIELD_PRIME_Q))),
      "proof_invalid")
  add("proof pi_c replaced by a copy of pi_a", with_proof_object_changed(lambda proof: proof.__setitem__("pi_c", list(proof["pi_a"]))), "proof_invalid")
  add("a valid proof made for another challenge", changed("proof", other_presentation["proof"]), "proof_invalid")
  add("the nickname of another agent (a valid field element)", changed("nickname", nickname_of_another_agent_wire_text), "proof_invalid")
  add("the nickname plus one", changed("nickname", encode_field_element_as_wire_text((int(base_presentation["nickname"], 16) + 1) % BN254_SCALAR_FIELD_PRIME)), "proof_invalid")
  return cases


def make_depth_lie_record(world):
  """A record signed by the REAL publisher key that names the real list and the real root but claims a tree of depth 16."""
  return create_signed_root_record(world.publisher_signing_seed_hexadecimal, world.list_name, world.list_version, 100, world.issued_at, 16, int(world.signed_root_record["root"], 16))


def run_cases_in_both_languages(world, cases):
  """Groups the cases by their verifier options and roots, runs each group once in Python and once in JavaScript, returns per-case results of both."""
  groups: Dict[str, List[Dict[str, Any]]] = {}
  for one_case in cases:
    groups.setdefault(json.dumps([one_case["option_changes"], one_case["roots_mode"]], sort_keys=True), []).append(one_case)
  results_by_name = {}
  for group_key, group_cases in groups.items():
    option_changes, roots_mode = json.loads(group_key)
    options = {"relying_party_origin": ORIGIN, "nickname_period": PERIOD, "now_unix_seconds": NOW}
    options.update(option_changes)
    records = {"normal": [world.signed_root_record], "none": [], "unverified": [world.signed_root_record], "depth_lie": [make_depth_lie_record(world)]}[roots_mode]
    unverified = roots_mode == "unverified"
    keys = [world.publisher_public_key_hexadecimal]
    case_inputs = [{"name": one["name"], "presentation": one["presentation"], "expected_challenge": one["expected_challenge"]} for one in group_cases]
    python_outcomes = helpers.verify_cases_in_python(RECIPE_NAME, options, case_inputs, records, keys, pass_the_records_unverified_as_the_trusted_roots=unverified,
                                                     use_one_registry_for_all_cases=False)
    javascript_outcomes = helpers.verify_cases_in_javascript(RECIPE_NAME, options, case_inputs, records, keys, pass_the_records_unverified_as_the_trusted_roots=unverified,
                                                             use_one_registry_for_all_cases=False)
    for one_case, python_outcome, javascript_outcome in zip(group_cases, python_outcomes, javascript_outcomes):
      results_by_name[one_case["name"]] = {"python": python_outcome, "javascript": javascript_outcome}
  return results_by_name


def main():
  check_count = 6
  evidence: Dict[str, Any] = {"written_by_gate": "gate_c2_3_interoperability_and_mutated_presentations"}

  print_check_banner(1, check_count, "test world and four valid presentations (two made by each library)")
  world = world_builder.load_or_build_test_world("phase2_main", 100, "airs-test-list", 1, WORLD_ISSUED_AT)
  agent_secret = world.secrets_by_position[7]
  other_agent_secret = world.secrets_by_position[8]
  challenges = [helpers.make_fresh_challenge_wire_text() for _ in range(5)]
  prover_options_common = {"secret_scalar": agent_secret, "published_list_text": world.published_list_text, "signed_root_record": world.signed_root_record,
                           "trusted_publisher_public_keys_hexadecimal": [world.publisher_public_key_hexadecimal], "relying_party_origin": ORIGIN, "nickname_period": PERIOD,
                           "now_unix_seconds": NOW}
  presentations = []
  proving_seconds = {"python": [], "javascript": []}
  for index, (language, challenge) in enumerate((("python", challenges[0]), ("python", challenges[1]), ("javascript", challenges[2]), ("javascript", challenges[3]))):
    options = dict(prover_options_common, challenge=challenge)
    if language == "python":
      presentation, seconds = helpers.create_presentation_in_python(RECIPE_NAME, options)
    else:
      presentation, reply, seconds = helpers.create_presentation_in_javascript(RECIPE_NAME, options)
      if presentation is None:
        raise AssertionError(f"the JavaScript prover refused a valid request: {reply}")
    proving_seconds[language].append(round(seconds, 2))
    presentations.append({"name": f"made by the {language} library, no. {index}", "presentation": presentation, "expected_challenge": challenge, "language": language})
  expected_nickname = encode_field_element_as_wire_text(compute_scoped_nickname(convert_origin_and_period_text_to_scope_field_element(ORIGIN, PERIOD), agent_secret))
  for item in presentations:
    if item["presentation"]["nickname"] != expected_nickname:
      raise AssertionError(f"{item['name']}: the nickname differs from the one computed from the secret and the scope")
    if json.loads(base64.b64decode(item["presentation"]["proof"]))["protocol"] != "groth16":
      raise AssertionError(f"{item['name']}: the proof text does not decode to a groth16 proof")
  print(f"      4 presentations; proving seconds Python {proving_seconds['python']}, JavaScript {proving_seconds['javascript']}; all carry the nickname {expected_nickname[:18]}...")
  evidence["proving_seconds"] = proving_seconds
  print("      PASS")

  print_check_banner(2, check_count, "interoperability matrix: each presentation is accepted by BOTH verifiers")
  records = [world.signed_root_record]
  keys = [world.publisher_public_key_hexadecimal]
  verifier_options = {"relying_party_origin": ORIGIN, "nickname_period": PERIOD, "now_unix_seconds": NOW}
  case_inputs = [{"name": item["name"], "presentation": item["presentation"], "expected_challenge": item["expected_challenge"]} for item in presentations]
  python_outcomes = helpers.verify_cases_in_python(RECIPE_NAME, verifier_options, case_inputs, records, keys)
  javascript_outcomes = helpers.verify_cases_in_javascript(RECIPE_NAME, verifier_options, case_inputs, records, keys)
  matrix = []
  for item, python_outcome, javascript_outcome in zip(presentations, python_outcomes, javascript_outcomes):
    for verifier_name, outcome in (("python", python_outcome), ("javascript", javascript_outcome)):
      if not (outcome["result"]["is_valid"] is True and outcome["result"]["reason_for_rejection"] is None and outcome["result"]["nickname"] == expected_nickname):
        raise AssertionError(f"{item['name']} was not accepted (with the expected nickname) by the {verifier_name} verifier: {outcome['result']}")
      matrix.append({"made_by": item["language"], "verified_by": verifier_name, "seconds": round(outcome["seconds"], 2)})
  print(f"      {len(matrix)} of {len(matrix)} combinations accepted; verification seconds: Python "
        f"{[round(o['seconds'], 2) for o in python_outcomes]}, JavaScript {[round(o['seconds'], 2) for o in javascript_outcomes]}")
  evidence["interoperability_matrix"] = matrix
  print("      PASS")

  print_check_banner(3, check_count, "mutated presentations and verifier options: both verifiers, the hand-written expected reasons")
  base_presentation, base_challenge = presentations[0]["presentation"], presentations[0]["expected_challenge"]
  other_presentation, other_challenge = presentations[1]["presentation"], presentations[1]["expected_challenge"]
  scope_field_element = convert_origin_and_period_text_to_scope_field_element(ORIGIN, PERIOD)
  nickname_of_another_agent = encode_field_element_as_wire_text(compute_scoped_nickname(scope_field_element, other_agent_secret))
  cases = build_mutation_cases(world, base_presentation, base_challenge, other_presentation, other_challenge, nickname_of_another_agent)
  names = [one_case["name"] for one_case in cases]
  if len(set(names)) != len(names):
    raise AssertionError("two cases of the table have the same name")
  results_by_name = run_cases_in_both_languages(world, cases)
  disagreements = []
  refusal_reason_counts: Dict[str, int] = {}
  for one_case in cases:
    outcome_pair = results_by_name[one_case["name"]]
    require_outcome_equals_expectation(f"Python verifier, case {one_case['name']!r}", outcome_pair["python"]["result"], one_case["expected_reason"])
    require_outcome_equals_expectation(f"JavaScript verifier, case {one_case['name']!r}", outcome_pair["javascript"]["result"], one_case["expected_reason"])
    if outcome_pair["python"]["result"] != outcome_pair["javascript"]["result"]:
      disagreements.append(one_case["name"])
    if one_case["expected_reason"] is not None:
      refusal_reason_counts[one_case["expected_reason"]] = refusal_reason_counts.get(one_case["expected_reason"], 0) + 1
  if disagreements:
    raise AssertionError(f"the two verifiers disagree on: {disagreements}")
  number_refused = sum(refusal_reason_counts.values())
  if number_refused < 20:
    raise AssertionError(f"the contract needs at least 20 refused mutations; the table has {number_refused}")
  print(f"      {len(cases)} cases ({number_refused} refused, {len(cases) - number_refused} accepted controls and boundaries): both verifiers returned the expected verdict and reason, 0 disagreements")
  print(f"      refusal reasons exercised: {json.dumps(refusal_reason_counts, sort_keys=True)}")
  evidence["mutation_case_count"] = len(cases)
  evidence["mutation_cases_refused"] = number_refused
  evidence["refusal_reason_counts"] = refusal_reason_counts
  evidence["mutation_case_names_and_expected_reasons"] = [[one_case["name"], one_case["expected_reason"]] for one_case in cases]
  print("      PASS")

  print_check_banner(4, check_count, "replay: the second presentation of an accepted challenge is refused")
  replay_cases = [{"name": "first presentation", "presentation": presentations[2]["presentation"], "expected_challenge": presentations[2]["expected_challenge"]},
                  {"name": "the same presentation again", "presentation": presentations[2]["presentation"], "expected_challenge": presentations[2]["expected_challenge"]}]
  replay_python = helpers.verify_cases_in_python(RECIPE_NAME, verifier_options, replay_cases, records, keys, use_one_registry_for_all_cases=True)
  replay_javascript = helpers.verify_cases_in_javascript(RECIPE_NAME, verifier_options, replay_cases, records, keys, use_one_registry_for_all_cases=True)
  for language_name, outcomes in (("Python", replay_python), ("JavaScript", replay_javascript)):
    require_outcome_equals_expectation(f"{language_name} verifier, first presentation", outcomes[0]["result"], None)
    require_outcome_equals_expectation(f"{language_name} verifier, replay", outcomes[1]["result"], "challenge_already_used")
  print("      both verifiers: first accepted, the identical second presentation refused with challenge_already_used")
  print("      PASS")

  print_check_banner(5, check_count, "boundaries were part of the table above; recount them")
  boundary_names = [name for name in names if name.startswith("boundary:")]
  if len(boundary_names) != 3:
    raise AssertionError(f"expected 3 boundary cases in the table, found {boundary_names}")
  for name in boundary_names:
    if results_by_name[name]["python"]["result"]["is_valid"] is not True or results_by_name[name]["javascript"]["result"]["is_valid"] is not True:
      raise AssertionError(f"boundary case {name!r} was not accepted by both")
  print(f"      {len(boundary_names)} boundary cases accepted by both; the case one step beyond each boundary was refused by both (checks 3)")
  print("      PASS")

  print_check_banner(6, check_count, "negative controls")
  try:
    require_outcome_equals_expectation("control", {"is_valid": True, "reason_for_rejection": None, "nickname": "0x1"}, "proof_invalid")
  except AssertionError:
    print("      the expectation checker raises when an accepted presentation was expected to be refused")
  else:
    raise AssertionError("negative control failed: the expectation checker accepted a wrong expectation")
  try:
    require_outcome_equals_expectation("control", {"is_valid": False, "reason_for_rejection": "proof_invalid", "nickname": None}, "proof_malformed")
  except AssertionError:
    print("      the expectation checker raises when the refusal reason differs from the expected one")
  else:
    raise AssertionError("negative control failed: the expectation checker accepted a wrong reason")
  flipped = dict(results_by_name[names[1]]["python"]["result"])
  flipped["reason_for_rejection"] = "proof_invalid"
  if flipped == results_by_name[names[1]]["javascript"]["result"]:
    raise AssertionError("negative control failed: a changed reason still compares equal")
  print("      a changed reason is reported as a disagreement between the two verifiers")
  print("      PASS")

  artifact_path = toolchain.write_evidence_json("phase_c2_3_interoperability", evidence)
  if not (artifact_path.is_file() and artifact_path.stat().st_size > 0):
    raise AssertionError(f"evidence artifact missing or empty: {artifact_path}")
  print(f"      wrote {artifact_path}")
  print()
  print("=== ALL PHASE 2 INTEROPERABILITY (C2.3) CHECKS PASS ===")


if __name__ == "__main__":
  main()
