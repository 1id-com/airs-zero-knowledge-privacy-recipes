"""Phase 1 gate C1.2 POSEIDON AND BABY JUBJUB IN BOTH LANGUAGES -- our Python equals our JavaScript equals circomlibjs.
RUN PRECONDITIONS: `npm ci` done; project virtualenv python (.venv312/bin/python). No network.

Case (PHASE_GATES C1.2): the hash H and the key map P(secret) are implemented three times independently (our Python, our JavaScript, circomlibjs 0.1.7 as the
trusted oracle); every one of the five hash uses of the recipes is then rebuilt HERE from the oracle alone (label first, as the specification says) and compared.

Checks -- GATED vs REPORTED:
  1. Poseidon: GATED -- at least 10 000 seeded vectors, arities 1..16 (620 random per arity plus 8 structured per arity: zeros, p-1, ascending, single
     non-zero element, alternating): Python == JavaScript == circomlibjs (wasm build) on every vector, 0 mismatches; circomlibjs' three builds agree with
     each other on a 1000-vector sample (the slow reference build is not run on all vectors).
  2. Poseidon refusals: GATED -- arity 0, arity 17 and 20, and any element that is not a canonical field element (p, p+1, 2^256, -1) are refused by BOTH our languages.
  3. Baby Jubjub key map: GATED -- P(secret) for 400 seeded secrets plus {1, 2, 3, l-2, l-1}: Python == JavaScript == circomlibjs; non-canonical secrets
     (0, l, l+1, p, -1, 2^253) refused by both.
  4. Baby Jubjub unreduced multiplication: GATED -- 200 scalars (random up to 2^253, plus l, l+1, 2l, 2^252, 2^253-1): Python == JavaScript == circomlibjs.
  5. Baby Jubjub addition and on-curve test: GATED -- 300 random pairs plus the special pairs (doubling, neutral, P + (-P), the order-2 point, neutral + neutral): Python ==
     JavaScript == circomlibjs; the on-curve test equals the curve equation evaluated HERE on 200 points (on and off the curve).
  6. the five hash uses against the oracle: GATED -- list entry, scoped nickname, interaction ticket, mark leaf and tree node, 200 seeded cases each,
     equal to H([label, ...inputs]) computed by circomlibjs with the label computed HERE from the raw spec text; non-canonical inputs refused by both languages.
  7. negative controls: GATED -- a tampered oracle answer is reported by the comparison; a nickname made under the wrong label differs from the right one; and
     swapped argument order of a tree node differs (the node is not symmetric).
  8. speed: REPORTED -- milliseconds per hash in each language.

Artifact: evidence/phase_c1_2_poseidon_and_baby_jubjub_in_both_languages.json
Approximate runtime: 90 s on an idle machine (this machine is shared and heavily loaded: allow 3 minutes).
"""
import copy
import json
import random
import sys
import time
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "python"))
sys.path.insert(0, str(PROJECT_ROOT / "tools"))
import cross_language_parity_tools as parity  # noqa: E402
import dev_toolchain as toolchain  # noqa: E402

RANDOM_SEED = 20261215
P = 21888242871839275222246405745257275088548364400416034343698204186575808495617
L = 2736030358979909402780800718157159386076813972158567259200215660948447373041
A = 168700
D = 168696
BASE8 = (5299619240641551281634865583518297030282874472190772894086521144482721001553, 16950150798460657717958625567821834550301663161624707787222815936182638968203)
NEUTRAL_POINT = (0, 1)
ORDER_TWO_POINT = (0, P - 1)


def print_check_banner(check_index, check_count, description):
  print(f"[{check_index}/{check_count}] {description} ...")


def run_on_both_sides(command, field_name, items):
  python_outcomes = parity.run_batch_on_the_python_library(command, {field_name: items})
  start = time.perf_counter()
  javascript_outcomes = parity.run_batch_on_the_javascript_library(command, {field_name: items})
  javascript_seconds = time.perf_counter() - start
  comparison = parity.compare_outcome_lists(python_outcomes, javascript_outcomes)
  if comparison["disagreement_count"] != 0:
    raise AssertionError(f"Python and JavaScript disagree on {command}: {json.dumps(comparison['first_disagreements'], indent=1)[:2500]}")
  return python_outcomes, javascript_outcomes, javascript_seconds


def require_all_accepted(outcomes, description):
  refused = [position for position, outcome in enumerate(outcomes) if not outcome["ok"]]
  if refused:
    raise AssertionError(f"{description}: {len(refused)} valid inputs were refused (first positions {refused[:5]}): {outcomes[refused[0]]}")


def decimal_pair(texts):
  return (int(texts[0]), int(texts[1]))


def main():
  random_generator = random.Random(RANDOM_SEED)
  check_count = 8
  evidence = {"random_seed": RANDOM_SEED}
  labels_document = json.loads((PROJECT_ROOT / "spec" / "hash_domain_separation_labels.json").read_text(encoding="utf-8"))
  label_value_by_name = {entry["name"]: int.from_bytes(entry["label_text"].encode("ascii"), "big") for entry in labels_document["labels"]}

  print_check_banner(1, check_count, "Poseidon: Python == JavaScript == circomlibjs on >= 10 000 vectors, arities 1..16 (and circomlibjs' three builds agree on a sample)")
  vectors = []
  for arity in range(1, 17):
    for _ in range(620):
      vectors.append([random_generator.randrange(P) for _ in range(arity)])
    vectors.append([0] * arity)
    vectors.append([P - 1] * arity)
    vectors.append(list(range(arity)))
    vectors.append([P - 1] + [0] * (arity - 1))
    vectors.append([0] * (arity - 1) + [P - 1])
    vectors.append([1 if position % 2 == 0 else 0 for position in range(arity)])
    vectors.append([random_generator.randrange(2 ** 64) for _ in range(arity)])
    vectors.append([P - 1 - position for position in range(arity)])
  decimal_vectors = [[str(value) for value in vector] for vector in vectors]
  print(f"      {len(vectors)} vectors; per arity: {len(vectors) // 16}")
  python_start = time.perf_counter()
  python_outcomes = parity.run_batch_on_the_python_library("poseidon_batch", {"vectors": decimal_vectors})
  python_seconds = time.perf_counter() - python_start
  javascript_start = time.perf_counter()
  javascript_outcomes = parity.run_batch_on_the_javascript_library("poseidon_batch", {"vectors": decimal_vectors})
  javascript_seconds = time.perf_counter() - javascript_start
  oracle_reply = toolchain.run_node_oracle_command({"command": "poseidon_three_implementations", "vectors": decimal_vectors, "builds": ["wasm"]}, "c1_2_poseidon_oracle")
  # circomlibjs' three builds are compared with each other on a 1000-vector sample (the reference build is slow); the wasm build answers all vectors.
  sample_positions = list(range(0, len(decimal_vectors), len(decimal_vectors) // 1000))[:1000]
  sample_reply = toolchain.run_node_oracle_command(
    {"command": "poseidon_three_implementations", "vectors": [decimal_vectors[position] for position in sample_positions]}, "c1_2_poseidon_oracle_three_builds_sample")
  require_all_accepted(python_outcomes, "Python Poseidon")
  require_all_accepted(javascript_outcomes, "JavaScript Poseidon")
  comparison = parity.compare_outcome_lists(python_outcomes, javascript_outcomes)
  if comparison["disagreement_count"] != 0:
    raise AssertionError(f"Python and JavaScript Poseidon disagree: {json.dumps(comparison['first_disagreements'], indent=1)[:2000]}")
  oracle_builds_disagree = sum(1 for wasm, reference, optimized in zip(sample_reply["wasm"], sample_reply["reference"], sample_reply["optimized"]) if not (wasm == reference == optimized))
  if oracle_builds_disagree != 0:
    raise AssertionError(f"circomlibjs' own three Poseidon builds disagree on {oracle_builds_disagree} of {len(sample_positions)} sample vectors; the oracle is not trustworthy")
  if len(oracle_reply["wasm"]) != len(vectors) or len(sample_reply["wasm"]) != len(sample_positions):
    raise AssertionError("the oracle answered a different number of vectors")
  if [oracle_reply["wasm"][position] for position in sample_positions] != sample_reply["wasm"]:
    raise AssertionError("the oracle's wasm build answered the same vectors differently in two calls")
  mismatches_with_oracle = [position for position, (outcome, expected) in enumerate(zip(python_outcomes, oracle_reply["wasm"])) if outcome["value"] != expected]
  print(f"      Python vs JavaScript differences: 0; circomlibjs builds disagreeing among themselves: 0; ours vs circomlibjs mismatches: {len(mismatches_with_oracle)}")
  if mismatches_with_oracle:
    raise AssertionError(f"{len(mismatches_with_oracle)} of {len(vectors)} Poseidon outputs differ from circomlibjs; first vector {decimal_vectors[mismatches_with_oracle[0]]}")
  evidence["poseidon"] = {
    "vectors": len(vectors), "arities": "1..16", "mismatches_python_vs_javascript": 0, "mismatches_ours_vs_circomlibjs": 0,
    "python_milliseconds_per_hash_average": python_seconds / len(vectors) * 1000, "javascript_milliseconds_per_hash_average_including_process_start": javascript_seconds / len(vectors) * 1000}
  print("      PASS")

  print_check_banner(2, check_count, "Poseidon refusals: arity 0, 17, 20 and non-canonical elements")
  refusal_vectors = [[], [str(P)] * 1, [str(P + 1), "1"], [str(2 ** 256)], ["-1"], ["1"] * 17, ["1"] * 20, ["0", str(P)], ["0", "1", "-1"]]
  python_outcomes = parity.run_batch_on_the_python_library("poseidon_batch", {"vectors": refusal_vectors})
  javascript_outcomes = parity.run_batch_on_the_javascript_library("poseidon_batch", {"vectors": refusal_vectors})
  for vector, python_outcome, javascript_outcome in zip(refusal_vectors, python_outcomes, javascript_outcomes):
    if python_outcome["ok"] or javascript_outcome["ok"]:
      raise AssertionError(f"input {vector} must be refused by both languages: python ok={python_outcome['ok']}, javascript ok={javascript_outcome['ok']}")
  print(f"      {len(refusal_vectors)} invalid inputs refused by both")
  print("      PASS")

  print_check_banner(3, check_count, "key map P(secret): Python == JavaScript == circomlibjs; non-canonical secrets refused")
  secrets = [1, 2, 3, L - 2, L - 1] + [random_generator.randrange(1, L) for _ in range(400)]
  python_outcomes, javascript_outcomes, _ = run_on_both_sides("baby_jubjub_batch", "operations", [{"op": "derive_public_key", "secret": str(secret)} for secret in secrets])
  require_all_accepted(python_outcomes, "Python key map")
  oracle_points = toolchain.run_node_oracle_command({"command": "babyjub_multiply_base8", "scalars": [str(secret) for secret in secrets]}, "c1_2_babyjub_oracle")["points"]
  mismatches = [position for position, (outcome, expected) in enumerate(zip(python_outcomes, oracle_points)) if outcome["value"] != expected]
  print(f"      {len(secrets)} secrets; Python/JavaScript differences: 0; ours vs circomlibjs mismatches: {len(mismatches)}")
  if mismatches:
    raise AssertionError(f"{len(mismatches)} key-map values differ from circomlibjs; first secret {secrets[mismatches[0]]}")
  non_canonical_secrets = [0, L, L + 1, P, -1, 2 ** 253, 2 ** 256]
  python_outcomes = parity.run_batch_on_the_python_library("baby_jubjub_batch", {"operations": [{"op": "derive_public_key", "secret": str(value)} for value in non_canonical_secrets]})
  javascript_outcomes = parity.run_batch_on_the_javascript_library("baby_jubjub_batch", {"operations": [{"op": "derive_public_key", "secret": str(value)} for value in non_canonical_secrets]})
  for value, python_outcome, javascript_outcome in zip(non_canonical_secrets, python_outcomes, javascript_outcomes):
    if python_outcome["ok"] or javascript_outcome["ok"]:
      raise AssertionError(f"non-canonical secret {value} was accepted (python ok={python_outcome['ok']}, javascript ok={javascript_outcome['ok']})")
  print(f"      {len(non_canonical_secrets)} non-canonical secrets refused by both")
  evidence["key_map"] = {"secrets": len(secrets), "mismatches_ours_vs_circomlibjs": 0, "non_canonical_secrets_refused": len(non_canonical_secrets)}
  print("      PASS")

  print_check_banner(4, check_count, "unreduced multiplication of Base8: Python == JavaScript == circomlibjs")
  scalars = [L, L + 1, 2 * L, 2 ** 252, 2 ** 253 - 1, 0, 1] + [random_generator.randrange(2 ** 253) for _ in range(193)]
  python_outcomes, javascript_outcomes, _ = run_on_both_sides(
    "baby_jubjub_batch", "operations", [{"op": "multiply_unreduced", "point": [str(BASE8[0]), str(BASE8[1])], "scalar": str(scalar)} for scalar in scalars])
  require_all_accepted(python_outcomes, "Python unreduced multiplication")
  oracle_points = toolchain.run_node_oracle_command({"command": "babyjub_multiply_base8", "scalars": [str(scalar) for scalar in scalars]}, "c1_2_babyjub_oracle_unreduced")["points"]
  mismatches = [position for position, (outcome, expected) in enumerate(zip(python_outcomes, oracle_points)) if outcome["value"] != expected]
  print(f"      {len(scalars)} scalars; ours vs circomlibjs mismatches: {len(mismatches)}")
  if mismatches:
    raise AssertionError(f"{len(mismatches)} unreduced multiplications differ from circomlibjs; first scalar {scalars[mismatches[0]]}")
  evidence["unreduced_multiplication"] = {"scalars": len(scalars), "mismatches_ours_vs_circomlibjs": 0}
  print("      PASS")

  print_check_banner(5, check_count, "addition and on-curve test")
  random_points = [BASE8]
  point_secrets = [random_generator.randrange(1, L) for _ in range(120)]
  point_reply = toolchain.run_node_oracle_command({"command": "babyjub_multiply_base8", "scalars": [str(secret) for secret in point_secrets]}, "c1_2_points")["points"]
  random_points += [decimal_pair(point) for point in point_reply]
  negated_base8 = ((P - BASE8[0]) % P, BASE8[1])
  pairs = [(random_generator.choice(random_points), random_generator.choice(random_points)) for _ in range(300)]
  pairs += [(BASE8, BASE8), (BASE8, NEUTRAL_POINT), (NEUTRAL_POINT, BASE8), (BASE8, negated_base8), (BASE8, ORDER_TWO_POINT), (ORDER_TWO_POINT, ORDER_TWO_POINT),
            (NEUTRAL_POINT, NEUTRAL_POINT), (random_points[5], random_points[5]), (ORDER_TWO_POINT, NEUTRAL_POINT)]
  python_outcomes, javascript_outcomes, _ = run_on_both_sides(
    "baby_jubjub_batch", "operations", [{"op": "add", "first": [str(first[0]), str(first[1])], "second": [str(second[0]), str(second[1])]} for first, second in pairs])
  require_all_accepted(python_outcomes, "Python addition")
  oracle_points = toolchain.run_node_oracle_command(
    {"command": "babyjub_add_points", "pairs": [[[str(first[0]), str(first[1])], [str(second[0]), str(second[1])]] for first, second in pairs]}, "c1_2_add_oracle")["points"]
  mismatches = [position for position, (outcome, expected) in enumerate(zip(python_outcomes, oracle_points)) if outcome["value"] != expected]
  print(f"      {len(pairs)} additions; ours vs circomlibjs mismatches: {len(mismatches)}")
  if mismatches:
    raise AssertionError(f"{len(mismatches)} additions differ from circomlibjs; first pair {pairs[mismatches[0]]}")
  neutral_checks = {"P + (-P) is neutral": decimal_pair(python_outcomes[300 + 3]["value"]) == NEUTRAL_POINT,
                    "P + neutral is P": decimal_pair(python_outcomes[300 + 1]["value"]) == BASE8,
                    "order-2 point doubled is neutral": decimal_pair(python_outcomes[300 + 5]["value"]) == NEUTRAL_POINT}
  if not all(neutral_checks.values()):
    raise AssertionError(f"group-law facts failed: {neutral_checks}")
  on_curve_points = random_points[:100] + [NEUTRAL_POINT, ORDER_TWO_POINT, negated_base8]
  off_curve_points = [((x + 1) % P, y) for x, y in random_points[:80]] + [(0, 0), (1, 1), (2, 3), (P - 1, P - 1)]
  all_points = on_curve_points + off_curve_points
  python_outcomes, javascript_outcomes, _ = run_on_both_sides(
    "baby_jubjub_batch", "operations", [{"op": "is_on_curve", "point": [str(point[0]), str(point[1])]} for point in all_points])
  for position, point in enumerate(all_points):
    truth = (A * point[0] * point[0] + point[1] * point[1]) % P == (1 + D * point[0] * point[0] * point[1] * point[1]) % P
    if python_outcomes[position]["value"] != truth:
      raise AssertionError(f"on-curve test disagrees with the curve equation at point {point}: library says {python_outcomes[position]['value']}, equation says {truth}")
  print(f"      on-curve test equals the curve equation on {len(all_points)} points ({len(on_curve_points)} on the curve, {len(off_curve_points)} off it)")
  evidence["addition"] = {"pairs": len(pairs), "mismatches_ours_vs_circomlibjs": 0, "points_tested_on_curve_equation": len(all_points)}
  print("      PASS")

  print_check_banner(6, check_count, "the five hash uses equal H([label, ...]) computed by circomlibjs with the label computed here")

  def oracle_hash(vector_list, label_for_oracle):
    reply = toolchain.run_node_oracle_command({"command": "poseidon_three_implementations", "vectors": [[str(value) for value in vector] for vector in vector_list]}, label_for_oracle)
    if not (reply["wasm"] == reply["reference"] == reply["optimized"]):
      raise AssertionError("the oracle's builds disagree")
    return reply["wasm"]

  cases = 200
  list_entry_secrets = [random_generator.randrange(1, L) for _ in range(cases)]
  oracle_public_keys = [decimal_pair(point) for point in toolchain.run_node_oracle_command(
    {"command": "babyjub_multiply_base8", "scalars": [str(secret) for secret in list_entry_secrets]}, "c1_2_entry_keys")["points"]]
  expected_by_use = {
    "list_entry": oracle_hash([[label_value_by_name["list_entry"], key[0], key[1]] for key in oracle_public_keys], "c1_2_entry_oracle"),
  }
  scopes = [random_generator.randrange(P) for _ in range(cases)]
  nickname_secrets = [random_generator.randrange(1, L) for _ in range(cases)]
  challenges = [random_generator.randrange(1, P) for _ in range(cases)]
  expected_by_use["scoped_nickname"] = oracle_hash([[label_value_by_name["scoped_nickname"], scope, secret] for scope, secret in zip(scopes, nickname_secrets)], "c1_2_nickname_oracle")
  expected_by_use["interaction_ticket"] = oracle_hash(
    [[label_value_by_name["interaction_ticket"], scope, secret, challenge] for scope, secret, challenge in zip(scopes, nickname_secrets, challenges)], "c1_2_ticket_oracle")
  mark_fields = [[random_generator.randrange(P), random_generator.randrange(P), random_generator.randrange(P), random_generator.randrange(1, 2 ** 32), random_generator.randrange(0, 2 ** 16)] for _ in range(cases)]
  mark_fields[0] = [0, 0, 0, 0, 0]  # the padding mark
  expected_by_use["mark_leaf"] = oracle_hash([[label_value_by_name["mark_leaf"], *fields] for fields in mark_fields], "c1_2_mark_oracle")
  node_children = [(random_generator.randrange(P), random_generator.randrange(P)) for _ in range(cases)]
  expected_by_use["tree_node"] = oracle_hash([[label_value_by_name["tree_node"], left, right] for left, right in node_children], "c1_2_node_oracle")
  operations_by_use = {
    "list_entry": [{"op": "list_entry", "secret": str(secret)} for secret in list_entry_secrets],
    "scoped_nickname": [{"op": "scoped_nickname", "scope": str(scope), "secret": str(secret)} for scope, secret in zip(scopes, nickname_secrets)],
    "interaction_ticket": [{"op": "interaction_ticket", "scope": str(scope), "secret": str(secret), "challenge": str(challenge)} for scope, secret, challenge in zip(scopes, nickname_secrets, challenges)],
    "mark_leaf": [{"op": "mark_leaf", "scope": str(f[0]), "challenge": str(f[1]), "ticket": str(f[2]), "issuer": str(f[3]), "weight": str(f[4])} for f in mark_fields],
    "tree_node": [{"op": "tree_node", "left": str(left), "right": str(right)} for left, right in node_children]}
  for use_name, operations in operations_by_use.items():
    python_outcomes, javascript_outcomes, _ = run_on_both_sides("hash_use_batch", "operations", operations)
    require_all_accepted(python_outcomes, f"Python {use_name}")
    mismatches = [position for position, (outcome, expected) in enumerate(zip(python_outcomes, expected_by_use[use_name])) if outcome["value"] != expected]
    print(f"      {use_name:20s} {cases} cases; ours vs circomlibjs mismatches: {len(mismatches)}")
    if mismatches:
      raise AssertionError(f"{use_name}: {len(mismatches)} values differ from H([label, ...]) by circomlibjs; first case {operations[mismatches[0]]}")
  non_canonical_hash_inputs = [
    {"op": "scoped_nickname", "scope": str(P), "secret": "1"}, {"op": "scoped_nickname", "scope": "1", "secret": str(P)}, {"op": "interaction_ticket", "scope": "1", "secret": "1", "challenge": str(P + 5)},
    {"op": "mark_leaf", "scope": "1", "challenge": "1", "ticket": "1", "issuer": "1", "weight": str(P)}, {"op": "tree_node", "left": str(P), "right": "1"},
    {"op": "scoped_nickname", "scope": "-1", "secret": "1"}, {"op": "list_entry", "secret": "0"}]
  python_outcomes = parity.run_batch_on_the_python_library("hash_use_batch", {"operations": non_canonical_hash_inputs})
  javascript_outcomes = parity.run_batch_on_the_javascript_library("hash_use_batch", {"operations": non_canonical_hash_inputs})
  for operation, python_outcome, javascript_outcome in zip(non_canonical_hash_inputs, python_outcomes, javascript_outcomes):
    if python_outcome["ok"] or javascript_outcome["ok"]:
      raise AssertionError(f"non-canonical input {operation} was accepted (python ok={python_outcome['ok']}, javascript ok={javascript_outcome['ok']})")
  print(f"      {len(non_canonical_hash_inputs)} non-canonical hash-use inputs refused by both")
  evidence["hash_uses"] = {use_name: {"cases": cases, "mismatches_ours_vs_circomlibjs": 0} for use_name in operations_by_use}
  print("      PASS")

  print_check_banner(7, check_count, "negative controls")
  genuine_outcomes = parity.run_batch_on_the_python_library("poseidon_batch", {"vectors": decimal_vectors[:20]})
  tampered = copy.deepcopy(genuine_outcomes)
  tampered[7]["value"] = str(int(tampered[7]["value"]) + 1)
  if parity.compare_outcome_lists(genuine_outcomes, tampered)["disagreement_count"] != 1:
    raise AssertionError("negative control failed: a tampered answer was not reported as exactly one disagreement")
  print("      a tampered answer is reported as exactly 1 disagreement")
  wrong_label_nickname = oracle_hash([[label_value_by_name["list_entry"], scopes[0], nickname_secrets[0]]], "c1_2_wrong_label")[0]
  if wrong_label_nickname == expected_by_use["scoped_nickname"][0]:
    raise AssertionError("negative control failed: the nickname did not change when the label changed")
  print("      the same inputs under another label give a different value (labels separate the uses)")
  swapped = oracle_hash([[label_value_by_name["tree_node"], node_children[0][1], node_children[0][0]]], "c1_2_swapped_children")[0]
  if node_children[0][0] != node_children[0][1] and swapped == expected_by_use["tree_node"][0]:
    raise AssertionError("negative control failed: a tree node is symmetric in its children")
  print("      swapping the two children of a tree node changes the node")
  print("      PASS")

  print_check_banner(8, check_count, "speed (reported, not gated)")
  print(f"      Python: {evidence['poseidon']['python_milliseconds_per_hash_average']:.2f} ms per hash on average over arities 1..16")
  print(f"      JavaScript: {evidence['poseidon']['javascript_milliseconds_per_hash_average_including_process_start']:.2f} ms per hash on average (includes starting node and parsing the batch)")

  artifact_path = toolchain.write_evidence_json("phase_c1_2_poseidon_and_baby_jubjub_in_both_languages", evidence)
  if not (artifact_path.is_file() and artifact_path.stat().st_size > 0):
    raise AssertionError(f"evidence artifact missing or empty: {artifact_path}")
  print(f"      wrote {artifact_path}")
  print()
  print("=== ALL PHASE 1 POSEIDON AND BABY JUBJUB IN BOTH LANGUAGES (C1.2) CHECKS PASS ===")


if __name__ == "__main__":
  main()
