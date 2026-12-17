"""Phase 2 gate C2.2 THE THREE EXTRA RC-13 FAILURES -- (a) a value made under one label is refused under another, (b) a non-canonical secret (s + l) is refused, (c) a non-canonical
field element or encoding is refused; each one fails closed in the prover AND in the verifier, in BOTH languages.
RUN PRECONDITIONS: `npm ci` done; project virtualenv python (.venv312/bin/python); parameters built (`make parameters`: parameters/r1-scoped-nickname-presentation/). No network.

Case (PHASE_GATES C2.2, contract RC-13 "three extra failing tests"). The expected reason of every case is written HERE, by hand, from the specification (spec/error_codes.json for the
verifier; the documented prover reason codes for the prover) -- never copied from library output.

Checks -- GATED vs REPORTED:
  1. labels are domain separators: GATED -- the five labels are pairwise different and, for the same inputs, the Poseidon values under each pair of labels are pairwise different, and the
     library's use functions that share an input shape (entry / tree node: two inputs; nickname / list-entry-style: scope, secret) give different values.
  2. (a) prover side, both languages: GATED -- a list whose entries were made under the wrong label (all four wrong labels) and a root made with the wrong tree-node label are refused
     (`entry_not_on_the_list`, `published_list_does_not_match_signed_root`).
  3. (a) circuit and verifier side, both languages: GATED -- the circuit's nickname equals H(scoped_nickname label, scope, secret) and equals none of the four values made under another
     label; its root equals the right-label tree root and none of the eight wrong-label roots; a real presentation whose nickname is replaced by a wrong-label value, or whose list root is
     replaced by a wrong-label root, is refused (`proof_invalid`) by both verifiers.
  4. (b) non-canonical secrets: GATED -- the hazard is real (P(s) == P(s + l) while the nicknames differ); both provers refuse 13 integer values and the wrong types; the circuit refuses the
     same values and accepts 1 and l - 1; presentations for the secrets 1 and l - 1 are made by both provers and accepted by both verifiers (the range check is not off by one);
     NEGATIVE CONTROL: planted circuits without the range check / without the zero check accept the values, and the very same check function flags them.
  5. (c) non-canonical encodings: GATED -- the verifier refuses every bad encoding of list_root, challenge and nickname (`presentation_field_malformed`) and of each proof coordinate
     (`proof_malformed`); the prover refuses bad challenge, origin and period texts (`challenge_invalid`, `scope_inputs_invalid`); both languages agree on every case.
  6. negative controls: GATED -- the expectation checkers raise when expectations are wrong.

Artifact: evidence/phase_c2_2_three_extra_failures.json
Approximate runtime: 4-6 minutes (about 12 proofs, a few hundred short verifications, two small circuit compilations).
"""
import base64
import copy
import json
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "python"))
sys.path.insert(0, str(PROJECT_ROOT / "tools"))
import dev_toolchain as toolchain  # noqa: E402
import phase2_gate_helpers as helpers  # noqa: E402
import phase2_test_world_builder as world_builder  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.baby_jubjub_embedded_curve_arithmetic import (derive_public_key_point_from_canonical_secret_scalar,  # noqa: E402
                                                                                           multiply_baby_jubjub_point_by_unreduced_scalar)
from airs_zero_knowledge_privacy_recipes.core.bn254_field_and_baby_jubjub_constants import (BABY_JUBJUB_BASE8_GENERATOR_OF_THE_PRIME_SUBGROUP,  # noqa: E402
                                                                                           BABY_JUBJUB_PRIME_SUBGROUP_ORDER_L, BN254_SCALAR_FIELD_PRIME)
from airs_zero_knowledge_privacy_recipes.core.hash_uses_with_domain_separation_labels import (LABEL_FIELD_ELEMENTS_BY_NAME,  # noqa: E402
                                                                                              compute_interaction_ticket, compute_list_entry_from_public_key_point,
                                                                                              compute_merkle_tree_node_from_children, compute_scoped_nickname)
from airs_zero_knowledge_privacy_recipes.core.poseidon_hash_over_bn254_scalar_field import poseidon_hash_of_field_elements  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.protocol_conventions_and_encodings import (convert_origin_and_period_text_to_scope_field_element,  # noqa: E402
                                                                                         encode_field_element_as_wire_text)
from airs_zero_knowledge_privacy_recipes.core.published_list_files import PublishedList, parse_published_list_text, render_published_list_text  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.signed_root_records import (create_signed_root_record,  # noqa: E402
                                                                          derive_public_key_hexadecimal_from_signing_seed_hexadecimal)
from airs_zero_knowledge_privacy_recipes.presentations.list_membership_presentations import PresentationCannotBeCreated  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.recipe_definitions_and_circuit_parameter_files import (get_recipe_definition, locate_proving_artifact_paths)  # noqa: E402

RECIPE_NAME = "scoped-nickname-presentation"
ORIGIN = "https://shop.example"
PERIOD = "2026-12"
WORLD_ISSUED_AT = 1800000000
NOW = WORLD_ISSUED_AT + 100
P = BN254_SCALAR_FIELD_PRIME
L = BABY_JUBJUB_PRIME_SUBGROUP_ORDER_L
BASE_FIELD_PRIME_Q = 21888242871839275222246405745257275088696311157297823662689037894645226208583
LABEL_NAMES = ("list_entry", "tree_node", "scoped_nickname", "interaction_ticket", "mark_leaf")
WITNESS_TOOL = PROJECT_ROOT / "tools" / "node_witness_batch_for_circuit_gates.mjs"
PLANTED_CIRCUITS_DIRECTORY = PROJECT_ROOT / "build" / "gate_c2_2_planted_circuits"
SHARED_TEMPLATE_PATH = PROJECT_ROOT / "circuits" / "shared" / "airs_scoped_nickname_from_list_membership.circom"
RANGE_CHECK_LINE = "  secret_is_greater_than_l_minus_one.out === 0;\n"
ZERO_CHECK_LINE = "  secret_is_zero.out === 0;\n"


def print_check_banner(check_index, check_count, description):
  print(f"[{check_index}/{check_count}] {description} ...")


def require_that(condition, description):
  if not condition:
    raise AssertionError(description)


# ---------------------------------------------------------------------------------------------------------------------------------------------- prover calls
def python_prover_reason_or_none(options: Dict[str, Any]) -> Optional[str]:
  """None when a presentation was made; else the reason code. Any other failure (an exception that is not a PresentationCannotBeCreated) is a library defect and propagates."""
  try:
    helpers.create_presentation_in_python(RECIPE_NAME, options)
    return None
  except PresentationCannotBeCreated as refusal:
    return refusal.reason_code


def javascript_prover_reason_or_none(options: Dict[str, Any], secret_type: Optional[str] = None) -> Optional[str]:
  prepared_options = dict(options)
  if secret_type is not None:
    prepared_options["secret_scalar_javascript_type_for_the_test"] = secret_type
  presentation, reply, _ = helpers.create_presentation_in_javascript(RECIPE_NAME, prepared_options)
  if presentation is not None:
    return None
  if reply.get("reason_code") is None:
    raise AssertionError(f"the JavaScript prover failed without a reason code (a library defect): {reply}")
  return reply["reason_code"]


def base_prover_options(world, secret: int, challenge: Optional[str] = None) -> Dict[str, Any]:
  return {"secret_scalar": secret, "published_list_text": world.published_list_text, "signed_root_record": world.signed_root_record,
          "trusted_publisher_public_keys_hexadecimal": [world.publisher_public_key_hexadecimal], "relying_party_origin": ORIGIN, "nickname_period": PERIOD,
          "challenge": challenge or helpers.make_fresh_challenge_wire_text(), "minimum_list_size": 100, "maximum_root_age_in_seconds": 86400, "now_unix_seconds": NOW}


def require_reason_equals(description: str, actual_reason: Optional[str], expected_reason: Optional[str]) -> None:
  if actual_reason != expected_reason:
    raise AssertionError(f"{description}: expected {expected_reason!r}, got {actual_reason!r}")


# ------------------------------------------------------------------------------------------------------------------------------- hand-written wrong-label trees
def fold_root_of_a_list_with_chosen_node_label(leaves: List[int], node_label: int, tree_depth: int = 20) -> int:
  """The root of a depth-`tree_depth` tree over `leaves` (padded with 0) where every internal node is H(node_label, left, right). Written here, independent of the library's tree."""
  empty_subtree_roots = [0]
  for _ in range(tree_depth):
    empty_subtree_roots.append(poseidon_hash_of_field_elements([node_label, empty_subtree_roots[-1], empty_subtree_roots[-1]]))
  level = list(leaves)
  for height in range(tree_depth):
    next_level = []
    for left_position in range(0, len(level), 2):
      right = level[left_position + 1] if left_position + 1 < len(level) else empty_subtree_roots[height]
      next_level.append(poseidon_hash_of_field_elements([node_label, level[left_position], right]))
    level = next_level
    if not level:
      level = [empty_subtree_roots[height + 1]]
  return level[0]


def entries_of_secrets_under_entry_label(secrets: List[int], entry_label: int) -> List[int]:
  entries = []
  for secret in secrets:
    point = derive_public_key_point_from_canonical_secret_scalar(secret)
    entries.append(poseidon_hash_of_field_elements([entry_label, point[0], point[1]]))
  return entries


# ------------------------------------------------------------------------------------------------------------------------------------------------ circuit access
def run_witness_tool(wasm_path, number_of_public_signals, inputs):
  request = {"wasm_path": str(wasm_path), "number_of_public_signals": number_of_public_signals, "inputs": inputs}
  completed = subprocess.run(["node", str(WITNESS_TOOL)], input=json.dumps(request), capture_output=True, text=True, timeout=900, cwd=PROJECT_ROOT)
  if completed.returncode != 0:
    raise AssertionError(f"the witness tool failed: {completed.stderr[-500:]}")
  return json.loads(completed.stdout)["outcomes"]


def circuit_input_for_secret_with_empty_path(secret: int, tree_depth: int) -> Dict[str, Any]:
  return {"challenge": "7", "scope": "9", "secret": str(secret), "sibling_hashes": ["0"] * tree_depth, "leaf_index_bits": ["0"] * tree_depth}


SECRETS_THE_CIRCUIT_MUST_REFUSE = [("zero", 0), ("l", L), ("l + 1", L + 1), ("5 + l", 5 + L), ("2l - 1", 2 * L - 1), ("2 ** 253 - 1", 2 ** 253 - 1), ("2 ** 253", 2 ** 253),
                                   ("field prime - 1", P - 1)]
SECRETS_THE_CIRCUIT_MUST_ACCEPT = [("one", 1), ("two", 2), ("l - 2", L - 2), ("l - 1", L - 1), ("12345", 12345)]


def require_range_check_is_enforced_by_circuit(wasm_path, tree_depth: int, description: str) -> Tuple[int, int]:
  """The check function of obligation (b) at circuit level. Raises when the circuit accepts a secret that is not in [1, l - 1] or refuses one that is."""
  all_cases = SECRETS_THE_CIRCUIT_MUST_REFUSE + SECRETS_THE_CIRCUIT_MUST_ACCEPT
  outcomes = run_witness_tool(wasm_path, 4, [circuit_input_for_secret_with_empty_path(secret, tree_depth) for _, secret in all_cases])
  refused = accepted = 0
  for (name, secret), outcome in zip(all_cases, outcomes):
    must_be_refused = (name, secret) in SECRETS_THE_CIRCUIT_MUST_REFUSE
    if must_be_refused and outcome["ok"] is True:
      raise AssertionError(f"{description}: the circuit ACCEPTED the non-canonical secret {name}")
    if (not must_be_refused) and outcome["ok"] is not True:
      raise AssertionError(f"{description}: the circuit REFUSED the canonical secret {name}: {outcome}")
    refused += must_be_refused
    accepted += not must_be_refused
  return refused, accepted


def compile_planted_depth_two_circuit(variant_name: str, lines_to_remove: List[str]) -> Path:
  """Copies the shared template with some check lines removed (a PLANTED weakness), plus a depth-2 main file, and compiles them. Returns the wasm path."""
  directory = PLANTED_CIRCUITS_DIRECTORY / variant_name
  directory.mkdir(parents=True, exist_ok=True)
  template_text = SHARED_TEMPLATE_PATH.read_text()
  for line_text in lines_to_remove:
    if template_text.count(line_text) != 1:
      raise AssertionError(f"the shared template does not contain exactly one occurrence of {line_text!r}: the planted-weakness recipe is stale")
    template_text = template_text.replace(line_text, "  // PLANTED WEAKNESS: a check was removed from this copy for the negative control of gate C2.2\n")
  (directory / SHARED_TEMPLATE_PATH.name).write_text(template_text)
  main_path = directory / f"planted_{variant_name}_depth_2.circom"
  main_path.write_text('pragma circom 2.0.0;\ninclude "airs_scoped_nickname_from_list_membership.circom";\ncomponent main {public [scope, challenge]} = AirsScopedNicknameFromListMembership(2);\n')
  compiled = toolchain.compile_circuit_with_circom2(main_path, directory / "compiled", f"c2_2_{variant_name}", extra_circom_flags=["--O2"])
  return Path(compiled["wasm_path"])


# ------------------------------------------------------------------------------------------------------------------------------------------ expectation checkers
def require_verifier_outcomes_equal_expectations(description: str, cases: List[Dict[str, Any]], python_outcomes: List[Dict[str, Any]], javascript_outcomes: List[Dict[str, Any]]) -> None:
  for case, python_outcome, javascript_outcome in zip(cases, python_outcomes, javascript_outcomes):
    for language_name, outcome in (("Python", python_outcome), ("JavaScript", javascript_outcome)):
      result = outcome["result"]
      expected_reason = case["expected_reason"]
      if expected_reason is None:
        if not (result["is_valid"] is True and result["reason_for_rejection"] is None):
          raise AssertionError(f"{description} / {case['name']}: {language_name} expected ACCEPTED, got {result}")
      elif not (result["is_valid"] is False and result["reason_for_rejection"] == expected_reason and result.get("nickname") is None):
        raise AssertionError(f"{description} / {case['name']}: {language_name} expected refusal {expected_reason!r}, got {result}")


def verify_cases_in_both_languages(cases: List[Dict[str, Any]], world, options: Dict[str, Any], records=None, keys=None) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
  records = records if records is not None else [world.signed_root_record]
  keys = keys if keys is not None else [world.publisher_public_key_hexadecimal]
  python_outcomes = helpers.verify_cases_in_python(RECIPE_NAME, options, cases, records, keys, use_one_registry_for_all_cases=False)
  javascript_outcomes = helpers.verify_cases_in_javascript(RECIPE_NAME, options, cases, records, keys, use_one_registry_for_all_cases=False)
  return python_outcomes, javascript_outcomes


def main():
  check_count = 6
  evidence: Dict[str, Any] = {"written_by_gate": "gate_c2_2_the_three_extra_failures_labels_noncanonical_secret_noncanonical_encodings"}
  world = world_builder.load_or_build_test_world("phase2_main", 100, "airs-test-list", 1, WORLD_ISSUED_AT)
  member_secret = world.secrets_by_position[7]
  verify_options = {"relying_party_origin": ORIGIN, "nickname_period": PERIOD, "now_unix_seconds": NOW, "maximum_root_age_in_seconds": 86400, "minimum_list_size": 100}

  # ------------------------------------------------------------------------------------------------------------------------------------------------- 1
  print_check_banner(1, check_count, "labels are domain separators")
  labels = [LABEL_FIELD_ELEMENTS_BY_NAME[name] for name in LABEL_NAMES]
  require_that(len(set(labels)) == len(LABEL_NAMES) == 5, "the five labels must be pairwise different field elements")
  sample_inputs = [(11, 22), (P - 1, 5), (0, 0)]
  pair_count = 0
  for first_index in range(5):
    for second_index in range(first_index + 1, 5):
      for first_input, second_input in sample_inputs:
        first_value = poseidon_hash_of_field_elements([labels[first_index], first_input, second_input])
        second_value = poseidon_hash_of_field_elements([labels[second_index], first_input, second_input])
        require_that(first_value != second_value, f"labels {LABEL_NAMES[first_index]} and {LABEL_NAMES[second_index]} gave one value for inputs ({first_input}, {second_input})")
        pair_count += 1
  point = derive_public_key_point_from_canonical_secret_scalar(member_secret)
  require_that(compute_list_entry_from_public_key_point(point) != compute_merkle_tree_node_from_children(point[0], point[1]),
               "a list entry and a tree node over the same two inputs must differ (label separation)")
  scope = convert_origin_and_period_text_to_scope_field_element(ORIGIN, PERIOD)
  require_that(compute_scoped_nickname(scope, member_secret) != poseidon_hash_of_field_elements([LABEL_FIELD_ELEMENTS_BY_NAME["list_entry"], scope, member_secret]),
               "a nickname and the same three inputs under the list-entry label must differ")
  require_that(compute_interaction_ticket(scope, member_secret, 5) != compute_scoped_nickname(scope, member_secret), "a ticket and a nickname must differ")
  print(f"      5 labels pairwise different; {pair_count} (label pair, input) comparisons all differ; the library's use functions of equal shape differ")
  evidence["label_separation"] = {"labels": len(labels), "pair_comparisons": pair_count}
  print("      PASS")

  # ------------------------------------------------------------------------------------------------------------------------------------------------- 2
  print_check_banner(2, check_count, "(a) prover side: lists made under a wrong label are refused, by both provers")
  member_entries_right_label = world.published_list_text
  prover_refusal_table = []
  secrets_of_the_world = list(world.secrets_by_position)
  for wrong_label_name in ("tree_node", "scoped_nickname", "interaction_ticket", "mark_leaf"):
    wrong_entries = entries_of_secrets_under_entry_label(secrets_of_the_world, LABEL_FIELD_ELEMENTS_BY_NAME[wrong_label_name])
    wrong_list = PublishedList(world.list_name, world.list_version, wrong_entries)
    wrong_record = create_signed_root_record(world.publisher_signing_seed_hexadecimal, world.list_name, world.list_version, 100, WORLD_ISSUED_AT, 20,
                                             wrong_list.build_merkle_tree(20).root)
    options = base_prover_options(world, member_secret)
    options["published_list_text"] = render_published_list_text(wrong_list)
    options["signed_root_record"] = wrong_record
    python_reason = python_prover_reason_or_none(options)
    javascript_reason = javascript_prover_reason_or_none(options)
    require_reason_equals(f"entries made under label {wrong_label_name}: Python prover", python_reason, "entry_not_on_the_list")
    require_reason_equals(f"entries made under label {wrong_label_name}: JavaScript prover", javascript_reason, "entry_not_on_the_list")
    prover_refusal_table.append({"case": f"entries under label {wrong_label_name}", "python": python_reason, "javascript": javascript_reason})
  right_entries = [int(entry, 16) for entry in json.loads(world.published_list_text)["entries"]]
  roots_made_with_a_wrong_node_label = {}
  for wrong_label_name in ("list_entry", "scoped_nickname", "interaction_ticket", "mark_leaf"):
    wrong_root = fold_root_of_a_list_with_chosen_node_label(right_entries, LABEL_FIELD_ELEMENTS_BY_NAME[wrong_label_name])
    roots_made_with_a_wrong_node_label[wrong_label_name] = wrong_root
    wrong_record = create_signed_root_record(world.publisher_signing_seed_hexadecimal, world.list_name, world.list_version, 100, WORLD_ISSUED_AT, 20, wrong_root)
    options = base_prover_options(world, member_secret)
    options["signed_root_record"] = wrong_record
    python_reason = python_prover_reason_or_none(options)
    javascript_reason = javascript_prover_reason_or_none(options)
    require_reason_equals(f"root made with node label {wrong_label_name}: Python prover", python_reason, "published_list_does_not_match_signed_root")
    require_reason_equals(f"root made with node label {wrong_label_name}: JavaScript prover", javascript_reason, "published_list_does_not_match_signed_root")
    prover_refusal_table.append({"case": f"root with node label {wrong_label_name}", "python": python_reason, "javascript": javascript_reason})
  require_that(len(set(roots_made_with_a_wrong_node_label.values())) == 4, "the four wrong-label roots must be different")
  right_root = int(world.signed_root_record["root"], 16)
  require_that(right_root not in roots_made_with_a_wrong_node_label.values(), "a wrong-label root equals the right root: the labels would not separate trees")
  print(f"      {len(prover_refusal_table)} wrong-label lists and roots: each refused by the Python and by the JavaScript prover with the hand-written reason")
  evidence["wrong_label_prover_refusals"] = prover_refusal_table
  print("      PASS")

  # ------------------------------------------------------------------------------------------------------------------------------------------------- 3
  print_check_banner(3, check_count, "(a) circuit and verifier side: a value made under another label does not equal the circuit's value, and is refused")
  r1_definition = get_recipe_definition(RECIPE_NAME)
  r1_wasm, _ = locate_proving_artifact_paths(r1_definition)
  # the circuit's outputs for a few members, against the values the relation gives under the right label and under every wrong label
  checked_members = 0
  published_list = parse_published_list_text(world.published_list_text)
  tree = published_list.build_merkle_tree(20)
  inputs, expectations = [], []
  for position in (0, 3, 7, 50, 99):
    secret = world.secrets_by_position[position]
    path = tree.authentication_path_for_leaf_index(position)
    inputs.append({"challenge": "7", "scope": str(scope), "secret": str(secret), "sibling_hashes": [str(value) for value in path.sibling_hashes_from_leaf_level_upwards],
                   "leaf_index_bits": [str(bit) for bit in path.leaf_index_bits_from_leaf_level_upwards]})
    expectations.append((position, secret))
  outcomes = run_witness_tool(r1_wasm, 4, inputs)
  for (position, secret), outcome in zip(expectations, outcomes):
    require_that(outcome["ok"] is True, f"the circuit refused the honest member at position {position}: {outcome}")
    circuit_root, circuit_nickname = int(outcome["public_signals"][0]), int(outcome["public_signals"][1])
    require_that(circuit_nickname == poseidon_hash_of_field_elements([LABEL_FIELD_ELEMENTS_BY_NAME["scoped_nickname"], scope, secret]), "the circuit's nickname differs from H(scoped_nickname, scope, secret)")
    for wrong_label_name in ("list_entry", "tree_node", "interaction_ticket", "mark_leaf"):
      wrong_value = poseidon_hash_of_field_elements([LABEL_FIELD_ELEMENTS_BY_NAME[wrong_label_name], scope, secret])
      require_that(circuit_nickname != wrong_value, f"the circuit's nickname equals the value made under the wrong label {wrong_label_name}")
    require_that(circuit_root == right_root, "the circuit's root differs from the right-label tree root")
    for wrong_label_name, wrong_root in roots_made_with_a_wrong_node_label.items():
      require_that(circuit_root != wrong_root, f"the circuit's root equals the root made with the wrong node label {wrong_label_name}")
    checked_members += 1
  # a real presentation, then wrong-label substitutions
  challenge = helpers.make_fresh_challenge_wire_text()
  honest_presentation, proving_seconds = helpers.create_presentation_in_python(RECIPE_NAME, base_prover_options(world, member_secret, challenge))
  substitution_cases = [{"name": "the unchanged presentation", "presentation": copy.deepcopy(honest_presentation), "expected_challenge": challenge, "expected_reason": None}]
  for wrong_label_name in ("list_entry", "tree_node", "interaction_ticket", "mark_leaf"):
    substituted = copy.deepcopy(honest_presentation)
    substituted["nickname"] = encode_field_element_as_wire_text(poseidon_hash_of_field_elements([LABEL_FIELD_ELEMENTS_BY_NAME[wrong_label_name], scope, member_secret]))
    substitution_cases.append({"name": f"nickname made under label {wrong_label_name}", "presentation": substituted, "expected_challenge": challenge, "expected_reason": "proof_invalid"})
  python_outcomes, javascript_outcomes = verify_cases_in_both_languages(substitution_cases, world, verify_options)
  require_verifier_outcomes_equal_expectations("wrong-label nickname", substitution_cases, python_outcomes, javascript_outcomes)
  # a wrong-label root that the verifier is told to trust: the proof's root is the right one, so the pairing fails
  one_wrong_label_name = "list_entry"
  wrong_root_record = create_signed_root_record(world.publisher_signing_seed_hexadecimal, world.list_name, world.list_version, 100, WORLD_ISSUED_AT, 20,
                                                roots_made_with_a_wrong_node_label[one_wrong_label_name])
  substituted_root_presentation = copy.deepcopy(honest_presentation)
  substituted_root_presentation["list_root"] = encode_field_element_as_wire_text(roots_made_with_a_wrong_node_label[one_wrong_label_name])
  root_cases = [{"name": "list_root of a tree made with the wrong node label, and a verifier that trusts that root", "presentation": substituted_root_presentation,
                 "expected_challenge": challenge, "expected_reason": "proof_invalid"}]
  python_outcomes_root, javascript_outcomes_root = verify_cases_in_both_languages(root_cases, world, verify_options, records=[wrong_root_record])
  require_verifier_outcomes_equal_expectations("wrong-label root", root_cases, python_outcomes_root, javascript_outcomes_root)
  print(f"      circuit outputs of {checked_members} members equal the right-label relation and none of 4 wrong-label nicknames or 4 wrong-label roots; "
        f"proof made in {proving_seconds:.1f} s; {len(substitution_cases) - 1} wrong-label nickname substitutions and 1 wrong-label root substitution refused by both verifiers (proof_invalid)")
  evidence["wrong_label_circuit_and_verifier"] = {"members_checked": checked_members, "substitutions_refused_by_both": len(substitution_cases) - 1 + 1}
  print("      PASS")

  # ------------------------------------------------------------------------------------------------------------------------------------------------- 4
  print_check_banner(4, check_count, "(b) non-canonical secrets: the hazard, both provers, the circuit, the boundaries, and a planted weakness")
  base_eight = BABY_JUBJUB_BASE8_GENERATOR_OF_THE_PRIME_SUBGROUP
  small_secret = 5
  require_that(multiply_baby_jubjub_point_by_unreduced_scalar(base_eight, small_secret) == multiply_baby_jubjub_point_by_unreduced_scalar(base_eight, small_secret + L),
               "the hazard is gone: P(s) differs from P(s + l)")
  require_that(compute_scoped_nickname(scope, small_secret) != compute_scoped_nickname(scope, small_secret + L), "the nicknames of s and s + l were equal")
  print("      hazard confirmed: P(5) == P(5 + l) but the nicknames differ (two nicknames for one entry) -- which is why the secret must be canonical")
  bad_integer_secrets = [0, L, L + 1, 5 + L, 2 * L - 1, 2 ** 253 - 1, 2 ** 253, P - 1, P, P + 1, 2 ** 300, -1, -L]
  python_refusals = javascript_refusals = 0
  for bad_secret in bad_integer_secrets:
    options = base_prover_options(world, bad_secret)
    require_reason_equals(f"Python prover, secret {bad_secret}", python_prover_reason_or_none(options), "secret_not_canonical")
    python_refusals += 1
    require_reason_equals(f"JavaScript prover, secret {bad_secret}", javascript_prover_reason_or_none(options), "secret_not_canonical")
    javascript_refusals += 1
  for bad_secret_of_wrong_type in (True, False, 5.0, "5", None, b"5"):
    options = base_prover_options(world, 5)
    options["secret_scalar"] = bad_secret_of_wrong_type
    require_reason_equals(f"Python prover, secret of type {type(bad_secret_of_wrong_type).__name__}", python_prover_reason_or_none(options), "secret_not_canonical")
    python_refusals += 1
  for secret_type_name in ("number", "string", "null", "undefined"):
    options = base_prover_options(world, 5)
    require_reason_equals(f"JavaScript prover, secret of JavaScript type {secret_type_name}", javascript_prover_reason_or_none(options, secret_type_name), "secret_not_canonical")
    javascript_refusals += 1
  print(f"      provers: Python refused {python_refusals} bad secrets, JavaScript refused {javascript_refusals}, all with `secret_not_canonical`")
  refused_by_circuit, accepted_by_circuit = require_range_check_is_enforced_by_circuit(r1_wasm, 20, "the R1 circuit (depth 20)")
  print(f"      circuit (depth 20): refused {refused_by_circuit} non-canonical secrets and accepted {accepted_by_circuit} canonical ones, including 1 and l - 1")
  reduced_outcome = run_witness_tool(r1_wasm, 4, [circuit_input_for_secret_with_empty_path(P + 1, 20)])[0]
  field_reduction_note = ("the circuit reads its inputs as field elements, so the integer field prime + 1 is the field element 1 and is accepted by the circuit; the library's provers refuse "
                          "it before it reaches the circuit (it is not in [1, l - 1] as an integer)") if reduced_outcome["ok"] else "the circuit refused field prime + 1 as well"
  print(f"      REPORTED: {field_reduction_note}")
  # boundary secrets: members 1 and l - 1 on a list, presentations from both provers, accepted by both verifiers
  boundary_seed_text = "phase2_c2_2_boundary_secrets"
  boundary_secrets = [1, L - 1] + [world_builder.derive_test_secret_from_seed_text_and_index(boundary_seed_text, index) for index in range(98)]
  boundary_entries = entries_of_secrets_under_entry_label(boundary_secrets, LABEL_FIELD_ELEMENTS_BY_NAME["list_entry"])
  boundary_list = PublishedList("airs-test-boundary-list", 1, boundary_entries)
  boundary_signing_seed = world_builder.derive_test_publisher_signing_seed_hexadecimal(boundary_seed_text)
  boundary_record = create_signed_root_record(boundary_signing_seed, "airs-test-boundary-list", 1, 100, WORLD_ISSUED_AT, 20, boundary_list.build_merkle_tree(20).root)
  boundary_public_key = derive_public_key_hexadecimal_from_signing_seed_hexadecimal(boundary_signing_seed)
  boundary_cases = []
  for language_name in ("Python", "JavaScript"):
    for secret_name, secret in (("1", 1), ("l - 1", L - 1)):
      challenge_for_boundary = helpers.make_fresh_challenge_wire_text()
      options = {"secret_scalar": secret, "published_list_text": render_published_list_text(boundary_list), "signed_root_record": boundary_record,
                 "trusted_publisher_public_keys_hexadecimal": [boundary_public_key], "relying_party_origin": ORIGIN, "nickname_period": PERIOD, "challenge": challenge_for_boundary,
                 "minimum_list_size": 100, "maximum_root_age_in_seconds": 86400, "now_unix_seconds": NOW}
      if language_name == "Python":
        presentation, _ = helpers.create_presentation_in_python(RECIPE_NAME, options)
      else:
        presentation, reply, _ = helpers.create_presentation_in_javascript(RECIPE_NAME, options)
        require_that(presentation is not None, f"the JavaScript prover refused the canonical boundary secret {secret_name}: {reply}")
      require_that(presentation["nickname"] == encode_field_element_as_wire_text(compute_scoped_nickname(scope, secret)), f"{language_name}: nickname of boundary secret {secret_name} is not the relation's")
      boundary_cases.append({"name": f"{language_name} presentation for secret {secret_name}", "presentation": presentation, "expected_challenge": challenge_for_boundary, "expected_reason": None})
  boundary_world_stub = type("BoundaryWorldStub", (), {"signed_root_record": boundary_record, "publisher_public_key_hexadecimal": boundary_public_key})()
  python_boundary_outcomes, javascript_boundary_outcomes = verify_cases_in_both_languages(boundary_cases, boundary_world_stub, verify_options)
  require_verifier_outcomes_equal_expectations("boundary secrets", boundary_cases, python_boundary_outcomes, javascript_boundary_outcomes)
  print(f"      boundary secrets 1 and l - 1: {len(boundary_cases)} presentations (2 by each prover) accepted by both verifiers")
  # NEGATIVE CONTROL: planted weaknesses
  correct_wasm = compile_planted_depth_two_circuit("unchanged_copy_of_the_template", [])
  require_range_check_is_enforced_by_circuit(correct_wasm, 2, "control: an unchanged copy of the template at depth 2")
  weak_range_wasm = compile_planted_depth_two_circuit("without_the_range_check", [RANGE_CHECK_LINE])
  weak_zero_wasm = compile_planted_depth_two_circuit("without_the_zero_check", [ZERO_CHECK_LINE])
  flagged = []
  for variant_name, wasm_path in (("without_the_range_check", weak_range_wasm), ("without_the_zero_check", weak_zero_wasm)):
    try:
      require_range_check_is_enforced_by_circuit(wasm_path, 2, f"planted circuit {variant_name}")
    except AssertionError as flagged_problem:
      flagged.append({"variant": variant_name, "flagged_by_the_gate": str(flagged_problem)[:160]})
    else:
      raise AssertionError(f"NEGATIVE CONTROL FAILED: the check function did not flag the planted circuit {variant_name}")
  print(f"      negative control: the check function that passes the real circuit flags both planted weaknesses ({', '.join(item['variant'] for item in flagged)})")
  evidence["non_canonical_secret"] = {"bad_integer_secrets": len(bad_integer_secrets), "python_refusals": python_refusals, "javascript_refusals": javascript_refusals,
                                      "circuit_refused": refused_by_circuit, "circuit_accepted": accepted_by_circuit, "boundary_presentations_accepted_by_both": len(boundary_cases),
                                      "planted_weaknesses_flagged": flagged, "field_reduction_note": field_reduction_note}
  print("      PASS")

  # ------------------------------------------------------------------------------------------------------------------------------------------------- 5
  print_check_banner(5, check_count, "(c) non-canonical field elements and encodings: verifier tables and prover tables, both languages")
  wire_member_bad_texts = {
    "uppercase hexadecimal digits": lambda wire: "0x" + wire[2:].upper().replace("0X", "0x"),
    "no 0x prefix": lambda wire: wire[2:],
    "0X prefix": lambda wire: "0X" + wire[2:],
    "63 hexadecimal digits": lambda wire: wire[:-1],
    "65 hexadecimal digits": lambda wire: wire + "0",
    "equal to the field prime": lambda wire: "0x" + format(P, "064x"),
    "field prime plus one": lambda wire: "0x" + format(P + 1, "064x"),
    "2 ** 256 - 1": lambda wire: "0x" + "f" * 64,
    "leading space": lambda wire: " " + wire,
    "trailing newline": lambda wire: wire + "\n",
    "a non-hexadecimal digit": lambda wire: wire[:-1] + "g",
    "empty text": lambda wire: "",
    "a plus sign": lambda wire: "+" + wire[2:],
    "a decimal number text": lambda wire: str(int(wire, 16)),
    "an integer instead of text": lambda wire: int(wire, 16) % 1000,
    "null": lambda wire: None,
  }
  encoding_cases = []
  for member_name in ("list_root", "challenge", "nickname"):
    for description, make_bad_text in wire_member_bad_texts.items():
      presentation = copy.deepcopy(honest_presentation)
      presentation[member_name] = make_bad_text(honest_presentation[member_name])
      encoding_cases.append({"name": f"{member_name}: {description}", "presentation": presentation, "expected_challenge": challenge, "expected_reason": "presentation_field_malformed"})
  proof_object = json.loads(base64.b64decode(honest_presentation["proof"]))
  coordinate_paths = [("pi_a", (0,)), ("pi_a", (1,)), ("pi_b", (0, 0)), ("pi_b", (0, 1)), ("pi_b", (1, 0)), ("pi_b", (1, 1)), ("pi_c", (0,)), ("pi_c", (1,))]
  coordinate_bad_encodings = {
    "a leading zero": lambda value: "0" + value, "equal to q": lambda value: str(BASE_FIELD_PRIME_Q), "above q": lambda value: str(int(value) + BASE_FIELD_PRIME_Q),
    "negative": lambda value: "-" + value, "hexadecimal": lambda value: hex(int(value)), "a decimal point": lambda value: value + ".0", "a JSON number": lambda value: int(value),
    "empty text": lambda value: "", "a leading space": lambda value: " " + value, "more than 77 digits": lambda value: value + "0" * 80}
  for member_name, indexes in coordinate_paths:
    for description, make_bad_value in coordinate_bad_encodings.items():
      mutated_proof = copy.deepcopy(proof_object)
      target = mutated_proof[member_name]
      for index in indexes[:-1]:
        target = target[index]
      target[indexes[-1]] = make_bad_value(target[indexes[-1]])
      presentation = copy.deepcopy(honest_presentation)
      presentation["proof"] = base64.b64encode(json.dumps(mutated_proof, separators=(",", ":")).encode("utf-8")).decode("ascii")
      encoding_cases.append({"name": f"proof {member_name}{list(indexes)}: {description}", "presentation": presentation, "expected_challenge": challenge, "expected_reason": "proof_malformed"})
  for member_name, index, bad_text in (("pi_a", 2, "2"), ("pi_c", 2, "0")):
    mutated_proof = copy.deepcopy(proof_object)
    mutated_proof[member_name][index] = bad_text
    presentation = copy.deepcopy(honest_presentation)
    presentation["proof"] = base64.b64encode(json.dumps(mutated_proof, separators=(",", ":")).encode("utf-8")).decode("ascii")
    encoding_cases.append({"name": f"proof {member_name}[{index}] is {bad_text!r} instead of the constant", "presentation": presentation, "expected_challenge": challenge, "expected_reason": "proof_malformed"})
  encoding_cases.append({"name": "control: the unchanged presentation is accepted", "presentation": copy.deepcopy(honest_presentation), "expected_challenge": challenge, "expected_reason": None})
  python_encoding_outcomes, javascript_encoding_outcomes = verify_cases_in_both_languages(encoding_cases, world, verify_options)
  require_verifier_outcomes_equal_expectations("non-canonical encodings", encoding_cases, python_encoding_outcomes, javascript_encoding_outcomes)
  print(f"      verifier: {len(encoding_cases) - 1} bad encodings (3 field-element members x {len(wire_member_bad_texts)}, 8 proof coordinates x {len(coordinate_bad_encodings)}, 2 constants) refused by both "
        "with the hand-written reason; the unchanged presentation (control) accepted by both")
  prover_encoding_refusals = 0
  bad_challenges = {"uppercase hexadecimal": "0x" + "AB" * 31 + "CD", "no prefix": "ab" * 32, "63 digits": "0x" + "1" * 63, "65 digits": "0x" + "1" * 65, "equal to the field prime": "0x" + format(P, "064x"),
                    "zero": "0x" + "0" * 64, "leading space": " 0x" + "1" * 64}
  for description, bad_challenge in bad_challenges.items():
    options = base_prover_options(world, member_secret, bad_challenge)
    require_reason_equals(f"Python prover, challenge {description}", python_prover_reason_or_none(options), "challenge_invalid")
    require_reason_equals(f"JavaScript prover, challenge {description}", javascript_prover_reason_or_none(options), "challenge_invalid")
    prover_encoding_refusals += 2
  bad_origins = {"a path": "https://shop.example/path", "a trailing slash": "https://shop.example/", "userinfo": "https://user@shop.example", "a query": "https://shop.example?x=1",
                 "a fragment": "https://shop.example#top", "scheme ftp": "ftp://shop.example", "no scheme": "shop.example", "port 0": "https://shop.example:0", "port 65536": "https://shop.example:65536",
                 "a port with a leading zero": "https://shop.example:0443", "a trailing dot": "https://shop.example.", "a non-ASCII host": "https://sh\u00f6p.example", "a space": "https://shop .example",
                 "empty text": ""}
  for description, bad_origin in bad_origins.items():
    options = base_prover_options(world, member_secret)
    options["relying_party_origin"] = bad_origin
    require_reason_equals(f"Python prover, origin with {description}", python_prover_reason_or_none(options), "scope_inputs_invalid")
    require_reason_equals(f"JavaScript prover, origin with {description}", javascript_prover_reason_or_none(options), "scope_inputs_invalid")
    prover_encoding_refusals += 2
  bad_periods = {"a bar": "2026|12", "a control character": "2026\n12", "65 octets": "x" * 65, "a DEL character": "2026\x7f12"}
  for description, bad_period in bad_periods.items():
    options = base_prover_options(world, member_secret)
    options["nickname_period"] = bad_period
    require_reason_equals(f"Python prover, period with {description}", python_prover_reason_or_none(options), "scope_inputs_invalid")
    require_reason_equals(f"JavaScript prover, period with {description}", javascript_prover_reason_or_none(options), "scope_inputs_invalid")
    prover_encoding_refusals += 2
  print(f"      prover: {prover_encoding_refusals} refusals by the two provers (7 challenges, {len(bad_origins)} origins, {len(bad_periods)} periods), each with the hand-written reason")
  evidence["non_canonical_encodings"] = {"verifier_cases": len(encoding_cases), "prover_refusals": prover_encoding_refusals}
  print("      PASS")

  # ------------------------------------------------------------------------------------------------------------------------------------------------- 6
  print_check_banner(6, check_count, "negative controls: the expectation checkers raise on wrong expectations")
  wrong_expectation_case = [{"name": "wrong expectation", "expected_reason": "presentation_field_malformed"}]
  accepted_outcome = [{"result": {"is_valid": True, "reason_for_rejection": None, "nickname": "0x1"}}]
  refused_other_reason = [{"result": {"is_valid": False, "reason_for_rejection": "proof_invalid", "nickname": None}}]
  for outcomes_to_try, description in ((accepted_outcome, "an accepted presentation that was expected to be refused"), (refused_other_reason, "a refusal with another reason")):
    try:
      require_verifier_outcomes_equal_expectations("negative control", wrong_expectation_case, outcomes_to_try, outcomes_to_try)
    except AssertionError:
      print(f"      the checker raises for {description}")
    else:
      raise AssertionError(f"NEGATIVE CONTROL FAILED: the checker accepted {description}")
  try:
    require_reason_equals("negative control", "secret_not_canonical", "challenge_invalid")
  except AssertionError:
    print("      the reason comparison raises when the reasons differ")
  else:
    raise AssertionError("NEGATIVE CONTROL FAILED: the reason comparison did not raise")
  print("      PASS")

  evidence_path = toolchain.write_evidence_json("phase_c2_2_three_extra_failures", evidence)
  print(f"      wrote {evidence_path}")
  print("\n=== ALL PHASE 2 THREE EXTRA FAILURES (C2.2) CHECKS PASS ===")


if __name__ == "__main__":
  main()
