"""Phase 2 gate C2.9 DEPTH PINNING (DECISIONS F22) -- a signed root record is used only for the tree depth of the circuit that makes the proof; the verifiers refuse any other depth and the
provers refuse to prove against it, in both languages.
RUN PRECONDITIONS: `npm ci` done; project virtualenv python (.venv312/bin/python); parameters built (`make parameters`) and the circuits compiled (`make circuits`). No network.

Why it matters (gate C1.3 check 4 showed it on the tree itself): an internal node of a depth-20 tree, offered as a leaf with the path that is one step shorter, reaches the true root. The
circuits of R1 and R2 have exactly 20 path steps, so a shortened path cannot be offered to them; but a signed record that claims another depth for the SAME root would make a verifier
believe that the root belongs to another kind of list. The verifier therefore compares the record's `tree_depth` with the depth of the circuit that the recipe uses (20), and the prover
refuses to build a path against a record of another depth. The expectations below are written HERE, by hand, from the meaning of the specification.

Checks -- GATED vs REPORTED:
  1. the number that is compared is the circuit's real depth: GATED -- the recipe definitions of R1, R2 and R3 say 20; the compiled R1 and R2 have the signals sibling_hashes[0..19] and
     leaf_index_bits[0..19] and no element 20; the signed root records that the test world uses say 20.
  2. verifier, both languages, R1 and R2: GATED -- a real presentation is ACCEPTED with the genuine depth-20 record and refused with root_depth_mismatch (nickname absent) when the trusted
     record is for the same list, version, root, issue time and entry count but says tree_depth 1 (with 2 entries), 19, 21 or 32: identical outcomes in Python and JavaScript.
  3. order of the refusals: GATED -- with a wrong depth the answer is root_depth_mismatch also when the list is too small for the Relying Party (depth 1, 2 entries, minimum 100) and also
     when the proof is damaged (well formed but wrong) or malformed; it is not proof_invalid, proof_malformed or list_too_small.
  4. several trusted records of one list: GATED -- the newest matching record decides: a wrong-depth record that is NEWER than the genuine one is refused (fail closed); one that is OLDER is
     ignored and the presentation is accepted; two records of the SAME newest issue time that disagree on the depth are refused whatever order the trusted set is in (the outcome must not depend
     on the order of a list), and two that agree on the depth but differ in the entry count are judged by the smaller count: identical in both languages.
  5. the shortened-path scenario of gate C1.3 check 4, as a full presentation: GATED -- with the library's tree of the 100-entry list: the internal node of height one above an entry,
     with the path that is one step shorter (19 siblings), reaches the SAME root as the entry with its full path, and that node is not an entry of the list (so a depth-19 reading of the
     root accepts a value that no member made); a validly signed depth-19 record for that root (50 entries, minimum list size 50, so the size is not the reason) does not make the
     verifiers accept a real depth-20 presentation (root_depth_mismatch in both languages), and a prover given that record refuses with root_depth_mismatch BEFORE it compares the record
     with the list (the list has 100 entries, the record says 50).
  6. provers, both languages, R1 and R2: GATED -- a trusted record of depth 1, 19, 21 or 32 makes the prover refuse with the reason code root_depth_mismatch (the genuine record gives a presentation:
     check 2 made them).

Artifact: evidence/phase_c2_9_depth_pinning.json
Approximate runtime: 3-5 minutes (2 real proofs; every refusal happens before any proof is checked).
"""
import json
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "python"))
sys.path.insert(0, str(PROJECT_ROOT / "tools"))
import dev_toolchain as toolchain  # noqa: E402
import phase2_gate_helpers as helpers  # noqa: E402
import phase2_test_world_builder as world_builder  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.poseidon_merkle_tree_with_fixed_depth import MerkleAuthenticationPath, compute_merkle_root_from_leaf_and_authentication_path  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.protocol_conventions_and_encodings import decode_field_element_from_wire_text  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.published_list_files import parse_published_list_text  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.recipe_definitions_and_circuit_parameter_files import get_recipe_definition  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.signed_root_records import create_signed_root_record  # noqa: E402
from airs_zero_knowledge_privacy_recipes.presentations.common_presentation_verification_steps import (decode_proof_text_into_snarkjs_proof_object_or_reject,  # noqa: E402
                                                                                                     encode_snarkjs_proof_object_as_presentation_proof_text)
from airs_zero_knowledge_privacy_recipes.presentations.list_membership_presentations import PresentationCannotBeCreated  # noqa: E402

R1_RECIPE_NAME = "scoped-nickname-presentation"
R2_RECIPE_NAME = "list-membership-property-proof"
R3_RECIPE_NAME = "one-participation-per-hardware-unit"
WORLD_ISSUED_AT = 1800000000
NOW_UNIX_SECONDS = WORLD_ISSUED_AT + 100
ORIGIN = "https://depth.example"
PERIOD = "2027-01"
CIRCUIT_DEPTH = 20
WRONG_DEPTHS = (1, 19, 21, 32)
SCRATCH_DIRECTORY = PROJECT_ROOT / "build" / "scratch_c2_9"


def require_that(condition, description_of_what_must_hold, details=""):
  if not condition:
    raise AssertionError(f"{description_of_what_must_hold} {details}".strip())


def print_check_banner(check_index, check_count, description):
  print(f"[{check_index}/{check_count}] {description} ...")


class Material:
  """The 100-member test world, one genuine presentation per recipe (made by the real prover), and the helpers that sign records of other depths."""

  def __init__(self) -> None:
    self.world = world_builder.load_or_build_test_world("phase2_main", 100, "airs-test-list", 1, WORLD_ISSUED_AT)
    self.keys = [self.world.publisher_public_key_hexadecimal]
    self.genuine_root_as_integer = decode_field_element_from_wire_text(self.world.signed_root_record["root"])
    self.genuine_presentations: Dict[str, Dict[str, Any]] = {}
    self.challenges: Dict[str, str] = {}

  def record_with(self, tree_depth: int, entry_count: Optional[int] = None, issued_at: Optional[int] = None, root: Optional[int] = None) -> Dict[str, Any]:
    """A VALIDLY SIGNED record (the test world's publisher key) of the same list and version; only the named members differ from the genuine record."""
    return create_signed_root_record(self.world.publisher_signing_seed_hexadecimal, self.world.list_name, self.world.list_version,
                                     self.world.signed_root_record["entry_count"] if entry_count is None else entry_count,
                                     self.world.issued_at if issued_at is None else issued_at, tree_depth, self.genuine_root_as_integer if root is None else root)

  def verification_options(self, recipe_name: str, **more_options: Any) -> Dict[str, Any]:
    options: Dict[str, Any] = {"now_unix_seconds": NOW_UNIX_SECONDS}
    if recipe_name == R1_RECIPE_NAME:
      options.update({"relying_party_origin": ORIGIN, "nickname_period": PERIOD})
    options.update(more_options)
    return options

  def creation_options(self, recipe_name: str, challenge: str, signed_root_record: Dict[str, Any], published_list_text: Optional[str] = None) -> Dict[str, Any]:
    options: Dict[str, Any] = {"secret_scalar": self.world.secrets_by_position[0], "published_list_text": self.world.published_list_text if published_list_text is None else published_list_text,
                               "signed_root_record": signed_root_record, "trusted_publisher_public_keys_hexadecimal": self.keys, "challenge": challenge, "now_unix_seconds": NOW_UNIX_SECONDS}
    if recipe_name == R1_RECIPE_NAME:
      options.update({"relying_party_origin": ORIGIN, "nickname_period": PERIOD})
    return options

  def make_the_genuine_presentations(self) -> None:
    for recipe_name in (R1_RECIPE_NAME, R2_RECIPE_NAME):
      challenge = helpers.make_fresh_challenge_wire_text()
      presentation, _seconds = helpers.create_presentation_in_python(recipe_name, self.creation_options(recipe_name, challenge, self.world.signed_root_record))
      self.genuine_presentations[recipe_name] = presentation
      self.challenges[recipe_name] = challenge


def build_shared_material() -> Material:
  """A function of its own so that the gate mutation tool can run the same checks (tools/mutation_checks_of_the_phase_2_gates.py)."""
  return Material()


def verify_in_both_languages(material: Material, recipe_name: str, presentation: Dict[str, Any], records: Sequence[Dict[str, Any]], **more_options: Any) -> Dict[str, Any]:
  """Verifies one presentation against the given trusted records with the Python and the JavaScript verifier (each with a fresh challenge registry); the two outcomes must be identical."""
  case = [{"name": "case", "presentation": presentation, "expected_challenge": material.challenges[recipe_name]}]
  options = material.verification_options(recipe_name, **more_options)
  python_outcome = helpers.verify_cases_in_python(recipe_name, options, case, records, material.keys, use_one_registry_for_all_cases=False)[0]["result"]
  javascript_outcome = helpers.verify_cases_in_javascript(recipe_name, options, case, records, material.keys, use_one_registry_for_all_cases=False)[0]["result"]
  require_that(python_outcome == javascript_outcome, f"{recipe_name}: the Python and the JavaScript verifier disagree", json.dumps({"python": python_outcome, "javascript": javascript_outcome}))
  return python_outcome


def require_refused_with(outcome: Dict[str, Any], expected_reason: str, description: str) -> None:
  require_that(outcome["is_valid"] is False and outcome["reason_for_rejection"] == expected_reason and outcome.get("nickname") is None,
               f"{description}: expected refusal {expected_reason!r} (and no nickname)", json.dumps(outcome))


def require_accepted(outcome: Dict[str, Any], description: str) -> None:
  require_that(outcome["is_valid"] is True and outcome["reason_for_rejection"] is None, f"{description}: expected ACCEPTED", json.dumps(outcome))


# ------------------------------------------------------------------------------------------------------------------ check 1
def check_1_the_number_that_is_compared_is_the_circuits_real_depth(evidence: Dict[str, Any], material: Material) -> None:
  for recipe_name in (R1_RECIPE_NAME, R2_RECIPE_NAME, R3_RECIPE_NAME):
    require_that(get_recipe_definition(recipe_name).tree_depth == CIRCUIT_DEPTH, f"the recipe definition of {recipe_name} does not say depth {CIRCUIT_DEPTH}")
  require_that(material.world.tree_depth == CIRCUIT_DEPTH and material.world.signed_root_record["tree_depth"] == CIRCUIT_DEPTH, "the test world's record does not say depth 20")
  shapes = {}
  for circuit_name in ("r1_scoped_nickname_presentation_tree_depth_20", "r2_list_membership_property_proof_tree_depth_20"):
    symbol_text = (PROJECT_ROOT / "build" / "circuits" / circuit_name / f"{circuit_name}.sym").read_text()
    names = {line.split(",", 3)[3] for line in symbol_text.splitlines() if line.count(",") >= 3}
    for signal in ("sibling_hashes", "leaf_index_bits"):
      require_that(f"main.{signal}[{CIRCUIT_DEPTH - 1}]" in names and f"main.{signal}[{CIRCUIT_DEPTH}]" not in names,
                   f"{circuit_name}: the circuit does not have exactly {CIRCUIT_DEPTH} elements of {signal}")
    shapes[circuit_name] = {"sibling_hashes_elements": CIRCUIT_DEPTH, "leaf_index_bits_elements": CIRCUIT_DEPTH}
  evidence["check_1"] = {"recipes_say": CIRCUIT_DEPTH, "compiled_circuits": shapes}
  print(f"      R1, R2 and R3 say depth {CIRCUIT_DEPTH}; the compiled R1 and R2 have exactly {CIRCUIT_DEPTH} sibling_hashes and {CIRCUIT_DEPTH} leaf_index_bits; the test world's record says {CIRCUIT_DEPTH}")


# ------------------------------------------------------------------------------------------------------------------ check 2
def check_2_the_verifiers_refuse_every_other_depth(evidence: Dict[str, Any], material: Material) -> None:
  material.make_the_genuine_presentations()
  results: Dict[str, Any] = {}
  for recipe_name in (R1_RECIPE_NAME, R2_RECIPE_NAME):
    presentation = material.genuine_presentations[recipe_name]
    require_accepted(verify_in_both_languages(material, recipe_name, presentation, [material.world.signed_root_record]), f"{recipe_name} with the genuine record")
    per_depth = {}
    for depth in WRONG_DEPTHS:
      record = material.record_with(depth, entry_count=2 if depth == 1 else None)
      outcome = verify_in_both_languages(material, recipe_name, presentation, [record])
      require_refused_with(outcome, "root_depth_mismatch", f"{recipe_name} with a record of depth {depth}")
      per_depth[str(depth)] = outcome["reason_for_rejection"]
    results[recipe_name] = per_depth
  evidence["check_2"] = results
  print(f"      R1 and R2: a real presentation is accepted with the genuine depth-{CIRCUIT_DEPTH} record and refused with root_depth_mismatch for records of depth {', '.join(map(str, WRONG_DEPTHS))} (same list, version, root and time)")
  print("      by BOTH verifiers, with identical outcomes")


# ------------------------------------------------------------------------------------------------------------------ check 3
def damage_a_proof_but_keep_it_well_formed(presentation: Dict[str, Any]) -> Dict[str, Any]:
  damaged = dict(presentation)
  proof = decode_proof_text_into_snarkjs_proof_object_or_reject(presentation["proof"])
  proof["pi_c"] = list(proof["pi_a"])
  damaged["proof"] = encode_snarkjs_proof_object_as_presentation_proof_text(proof)
  return damaged


def check_3_the_order_of_the_refusals(evidence: Dict[str, Any], material: Material) -> None:
  results = {}
  for recipe_name in (R1_RECIPE_NAME, R2_RECIPE_NAME):
    presentation = material.genuine_presentations[recipe_name]
    wrong_depth_and_too_small = material.record_with(1, entry_count=2)
    outcome = verify_in_both_languages(material, recipe_name, presentation, [wrong_depth_and_too_small])
    require_refused_with(outcome, "root_depth_mismatch", f"{recipe_name}: wrong depth and a list too small for the minimum (2 entries, minimum 100)")
    # control: the same record with the right depth is refused for its size, which shows that the size check really was reachable
    right_depth_but_too_small = material.record_with(CIRCUIT_DEPTH, entry_count=2)
    require_refused_with(verify_in_both_languages(material, recipe_name, presentation, [right_depth_but_too_small]), "list_too_small", f"{recipe_name}: control, right depth but 2 entries")
    wrong_depth = material.record_with(19)
    damaged = damage_a_proof_but_keep_it_well_formed(presentation)
    require_refused_with(verify_in_both_languages(material, recipe_name, damaged, [wrong_depth]), "root_depth_mismatch", f"{recipe_name}: wrong depth and a well-formed wrong proof")
    require_refused_with(verify_in_both_languages(material, recipe_name, damaged, [material.world.signed_root_record]), "proof_invalid", f"{recipe_name}: control, right depth and the same wrong proof")
    malformed = dict(presentation, proof="not a proof")
    require_refused_with(verify_in_both_languages(material, recipe_name, malformed, [wrong_depth]), "root_depth_mismatch", f"{recipe_name}: wrong depth and a malformed proof")
    require_refused_with(verify_in_both_languages(material, recipe_name, malformed, [material.world.signed_root_record]), "proof_malformed", f"{recipe_name}: control, right depth and the same malformed proof")
    results[recipe_name] = {"wrong_depth_and_too_small": "root_depth_mismatch", "wrong_depth_and_wrong_proof": "root_depth_mismatch", "wrong_depth_and_malformed_proof": "root_depth_mismatch",
                            "controls_with_the_right_depth": ["list_too_small", "proof_invalid", "proof_malformed"]}
  evidence["check_3"] = results
  print("      R1 and R2, both verifiers: a wrong depth is reported (root_depth_mismatch) before list_too_small, proof_invalid and proof_malformed; each control with the RIGHT depth gives that other reason,")
  print("      so those later checks were reachable")


# ------------------------------------------------------------------------------------------------------------------ check 4
def check_4_several_trusted_records_of_one_list(evidence: Dict[str, Any], material: Material) -> None:
  results = {}
  for recipe_name in (R1_RECIPE_NAME, R2_RECIPE_NAME):
    presentation = material.genuine_presentations[recipe_name]
    genuine = material.world.signed_root_record
    newer_wrong = material.record_with(19, issued_at=WORLD_ISSUED_AT + 50)
    older_wrong = material.record_with(19, issued_at=WORLD_ISSUED_AT - 50)
    require_refused_with(verify_in_both_languages(material, recipe_name, presentation, [genuine, newer_wrong]), "root_depth_mismatch", f"{recipe_name}: a NEWER wrong-depth record next to the genuine one")
    require_refused_with(verify_in_both_languages(material, recipe_name, presentation, [newer_wrong, genuine]), "root_depth_mismatch", f"{recipe_name}: the same two records in the other order")
    require_accepted(verify_in_both_languages(material, recipe_name, presentation, [genuine, older_wrong]), f"{recipe_name}: an OLDER wrong-depth record next to the genuine one")
    require_accepted(verify_in_both_languages(material, recipe_name, presentation, [older_wrong, genuine]), f"{recipe_name}: the same two records in the other order")
    same_time_wrong_depth = material.record_with(19)
    for order_name, records in (("genuine first", [genuine, same_time_wrong_depth]), ("wrong depth first", [same_time_wrong_depth, genuine])):
      require_refused_with(verify_in_both_languages(material, recipe_name, presentation, records), "root_depth_mismatch", f"{recipe_name}: two records of the same newest time that disagree on the depth ({order_name})")
    same_time_smaller_count = material.record_with(CIRCUIT_DEPTH, entry_count=60)
    for order_name, records in (("genuine first", [genuine, same_time_smaller_count]), ("smaller count first", [same_time_smaller_count, genuine])):
      require_accepted(verify_in_both_languages(material, recipe_name, presentation, records, minimum_list_size=60), f"{recipe_name}: same newest time, counts 100 and 60, minimum 60 ({order_name})")
      require_refused_with(verify_in_both_languages(material, recipe_name, presentation, records, minimum_list_size=61), "list_too_small", f"{recipe_name}: same newest time, counts 100 and 60, minimum 61 ({order_name})")
    results[recipe_name] = {"newer_wrong_depth_record": "refused (root_depth_mismatch) in both orders", "older_wrong_depth_record": "ignored, accepted in both orders",
                            "same_time_records_that_disagree_on_depth": "refused in both orders", "same_time_records_that_disagree_on_the_count": "the smaller count decides, in both orders"}
  evidence["check_4"] = results
  print("      R1 and R2, both verifiers: the newest matching record decides -- a newer wrong-depth record next to the genuine one is refused, an older one is ignored (either order of the list);")
  print("      two records of the SAME newest time: a disagreement on the depth is refused and a disagreement on the count is judged by the smaller count, whatever the order of the list")


# ------------------------------------------------------------------------------------------------------------------ check 5
def check_5_the_shortened_path_scenario_as_a_full_presentation(evidence: Dict[str, Any], material: Material) -> None:
  published_list = parse_published_list_text(material.world.published_list_text)
  entries = list(published_list.entries)
  require_that(len(entries) == 100, "the test world has 100 entries")
  tree = published_list.build_merkle_tree(CIRCUIT_DEPTH)
  require_that(tree.root == material.genuine_root_as_integer, "the tree built from the published list must have the signed root")
  position = 37
  full_path = tree.authentication_path_for_leaf_index(position)
  require_that(compute_merkle_root_from_leaf_and_authentication_path(entries[position], full_path) == tree.root, "control: the entry with its full path must reach the root")
  node_of_height_one_above_the_entry = tree.stored_levels_from_leaf_level_upwards[1][position >> 1]
  shortened_path = MerkleAuthenticationPath(full_path.sibling_hashes_from_leaf_level_upwards[1:], full_path.leaf_index_bits_from_leaf_level_upwards[1:])
  require_that(len(shortened_path.sibling_hashes_from_leaf_level_upwards) == CIRCUIT_DEPTH - 1, "the shortened path must have one step less")
  require_that(compute_merkle_root_from_leaf_and_authentication_path(node_of_height_one_above_the_entry, shortened_path) == tree.root,
               "the internal node of height one with the path that is one step shorter must reach the same root (the property of gate C1.3 check 4)")
  require_that(node_of_height_one_above_the_entry not in entries, "the internal node must not be an entry of the list")
  record_that_reads_the_root_at_depth_19 = material.record_with(CIRCUIT_DEPTH - 1, entry_count=50)
  results = {}
  for recipe_name in (R1_RECIPE_NAME, R2_RECIPE_NAME):
    presentation = material.genuine_presentations[recipe_name]
    outcome = verify_in_both_languages(material, recipe_name, presentation, [record_that_reads_the_root_at_depth_19], minimum_list_size=50)
    require_refused_with(outcome, "root_depth_mismatch", f"{recipe_name}: a real presentation against a depth-19 record of the same root (50 entries, minimum list size 50, so the size is not the reason)")
    results[recipe_name] = {"verifiers": outcome["reason_for_rejection"]}
    options = material.creation_options(recipe_name, helpers.make_fresh_challenge_wire_text(), record_that_reads_the_root_at_depth_19)
    reasons = {"python": python_prover_refusal_reason(recipe_name, options), "javascript": javascript_prover_refusal_reason(recipe_name, options)}
    require_that(reasons == {"python": "root_depth_mismatch", "javascript": "root_depth_mismatch"},
                 f"{recipe_name}: the provers must refuse with root_depth_mismatch before comparing the record's 50 entries with the list's 100", json.dumps(reasons))
    results[recipe_name]["provers"] = reasons
  evidence["check_5"] = {"entries": 100, "position_used": position, "shortened_path_steps": CIRCUIT_DEPTH - 1, "shortened_path_from_the_internal_node_reaches_the_root": True,
                         "internal_node_is_an_entry": False, "results": results}
  print("      library tree of the 100-entry list: the internal node above entry 37 with the 19-step path reaches the SAME root as the entry with its 20 steps, and is no entry of the list;")
  print("      a validly signed depth-19 record for that root does not make either verifier accept a real depth-20 presentation (root_depth_mismatch; minimum list size lowered to 50 so the size is not")
  print("      the reason), and both provers refuse against it with root_depth_mismatch before they compare the record's 50 entries with the list's 100")


# ------------------------------------------------------------------------------------------------------------------ check 6
def python_prover_refusal_reason(recipe_name: str, options: Dict[str, Any]) -> str:
  try:
    helpers.create_presentation_in_python(recipe_name, options)
  except PresentationCannotBeCreated as refusal:
    return refusal.reason_code
  return "CREATED"


def javascript_prover_refusal_reason(recipe_name: str, options: Dict[str, Any]) -> str:
  presentation, reply, _seconds = helpers.create_presentation_in_javascript(recipe_name, options)
  if presentation is not None:
    return "CREATED"
  require_that(reply.get("error_name") == "PresentationCannotBeCreated", f"the JavaScript prover failed with something other than a refusal: {json.dumps(reply)[:300]}")
  return reply["reason_code"]


def check_6_the_provers_refuse_every_other_depth(evidence: Dict[str, Any], material: Material) -> None:
  results: Dict[str, Any] = {}
  for recipe_name in (R1_RECIPE_NAME, R2_RECIPE_NAME):
    per_depth = {}
    for depth in WRONG_DEPTHS:
      record = material.record_with(depth, entry_count=2 if depth == 1 else None)
      options = material.creation_options(recipe_name, helpers.make_fresh_challenge_wire_text(), record)
      reasons = {"python": python_prover_refusal_reason(recipe_name, options), "javascript": javascript_prover_refusal_reason(recipe_name, options)}
      require_that(reasons == {"python": "root_depth_mismatch", "javascript": "root_depth_mismatch"}, f"{recipe_name}: the provers with a record of depth {depth}", json.dumps(reasons))
      per_depth[str(depth)] = reasons
    results[recipe_name] = per_depth
  evidence["check_6"] = results
  print(f"      R1 and R2: with a trusted record of depth {', '.join(map(str, WRONG_DEPTHS))} the Python and the JavaScript prover both refuse with the reason code root_depth_mismatch")


CHECKS = [
  ("the number that is compared is the circuit's real depth", check_1_the_number_that_is_compared_is_the_circuits_real_depth),
  ("the verifiers of both languages refuse every other depth", check_2_the_verifiers_refuse_every_other_depth),
  ("a wrong depth is reported before the list size and before any proof problem", check_3_the_order_of_the_refusals),
  ("several trusted records of one list: the newest decides, and ties do not depend on the order", check_4_several_trusted_records_of_one_list),
  ("the shortened-path scenario of gate C1.3 as a full presentation", check_5_the_shortened_path_scenario_as_a_full_presentation),
  ("the provers of both languages refuse every other depth", check_6_the_provers_refuse_every_other_depth),
]


def main():
  check_count = len(CHECKS)
  evidence: Dict[str, Any] = {"written_by_gate": "gate_c2_9_depth_pinning_in_the_verifiers_and_the_provers_of_both_languages"}
  SCRATCH_DIRECTORY.mkdir(parents=True, exist_ok=True)
  material = build_shared_material()
  for index, (description, check) in enumerate(CHECKS, start=1):
    print_check_banner(index, check_count, description)
    started = time.monotonic()
    check(evidence, material)
    print(f"      PASS ({time.monotonic() - started:.0f} s)")
  artifact_path = toolchain.write_evidence_json("phase_c2_9_depth_pinning", evidence)
  require_that(artifact_path.is_file() and artifact_path.stat().st_size > 0, f"evidence artifact missing or empty: {artifact_path}")
  print(f"      wrote {artifact_path}")
  print()
  print("=== ALL PHASE 2 DEPTH PINNING (C2.9) CHECKS PASS ===")


if __name__ == "__main__":
  main()
