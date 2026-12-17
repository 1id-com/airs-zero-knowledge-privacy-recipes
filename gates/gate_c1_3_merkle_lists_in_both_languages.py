"""Phase 1 gate C1.3 MERKLE LISTS -- build, path and verify in both languages; roots and paths equal; independent oracle implementations agree; tampered paths fail.
RUN PRECONDITIONS: `npm ci` done; project virtualenv python (.venv312/bin/python). No network.

Case (PHASE_GATES C1.3): the fixed-depth Poseidon Merkle tree of the lists. Conventions are frozen in spec/protocol_conventions.json: node = H(tree_node label, left,
right); empty leaf 0; a bit of the leaf index is 1 when the path node is the RIGHT child; entries appended in order; a removed entry becomes 0.

The ORACLE here is circomlibjs's Poseidon, used by two tree algorithms written in this gate and structured differently from the library's:
  dense  -- trees of depth <= 6 are padded to all 2^depth leaves and hashed level by level (also gives the expected value of every sibling);
  sparse -- every tree is hashed level by level with the roots of empty subtrees supplied from the oracle, one level at a time.

Checks -- GATED vs REPORTED:
  1. random trees: GATED -- 1000 seeded trees (depths 1..20 and one of depth 32; 0..40 leaves, full trees for small depths, some with removed (0) leaves):
     Python == JavaScript on the root, every sibling, every index bit and every recomputed root (0 disagreements); both equal the oracle's roots.
  2. paths: GATED -- for every probed leaf the library's path, folded HERE with the oracle's hash, gives the tree root; on dense trees every sibling equals the
     dense tree's node at that position.
  3. tampered paths: GATED -- for 12 trees: a changed sibling at three levels, a flipped index bit at every level (unless the two children are equal), a changed leaf
     and an internal node offered as a leaf at full depth each give a different root, identically in both languages.
  4. depth pinning: GATED (a documented property) -- an internal node offered as a leaf with the SHORTENED path gives the true root in both languages, which is why a
     verifier must pin the path length to the depth in the signed record; and an empty path returns the leaf unchanged.
  5. refusals: GATED -- non-canonical siblings and leaves, bits other than the integers 0 and 1, mismatched array lengths, depth 0 and 33, too many leaves,
     leaves >= p, and a path for a removed (0) position are refused by both languages.
  6. empty and removed: GATED -- the root of the empty tree equals the oracle's empty root of that height; removing an entry changes the root and keeps the positions of later entries.
  7. negative control: GATED -- a root with one corrupted leaf is reported as a disagreement by the comparison.

Artifact: evidence/phase_c1_3_merkle_lists.json
Approximate runtime: 90 s.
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

RANDOM_SEED = 20261216
P = 21888242871839275222246405745257275088548364400416034343698204186575808495617
DENSE_MAXIMUM_DEPTH = 6


def print_check_banner(check_index, check_count, description):
  print(f"[{check_index}/{check_count}] {description} ...")


class OracleNodeHasher:
  """H(label tree_node, left, right) computed by circomlibjs, with the label computed from the raw spec text."""

  def __init__(self):
    labels = json.loads((PROJECT_ROOT / "spec" / "hash_domain_separation_labels.json").read_text(encoding="utf-8"))["labels"]
    self.label_of_tree_node = next(int.from_bytes(entry["label_text"].encode("ascii"), "big") for entry in labels if entry["name"] == "tree_node")
    self.number_of_oracle_calls = 0
    self.number_of_hashes = 0

  def hash_pairs(self, pairs):
    if not pairs:
      return []
    self.number_of_oracle_calls += 1
    self.number_of_hashes += len(pairs)
    reply = toolchain.run_node_oracle_command(
      {"command": "poseidon_three_implementations", "vectors": [[str(self.label_of_tree_node), str(left), str(right)] for left, right in pairs], "builds": ["wasm"]},
      f"c1_3_oracle_{self.number_of_oracle_calls}")
    return [int(text) for text in reply["wasm"]]


def independent_roots_and_dense_levels(tree_specifications, hasher):
  """Per tree: root by the SPARSE algorithm, and (for depth <= 6) root and all levels by the DENSE algorithm. Both written here, hashing through the oracle."""
  maximum_depth = max(depth for depth, _ in tree_specifications)
  sparse_levels = [list(leaves) for _, leaves in tree_specifications]
  dense_levels = []
  for depth, leaves in tree_specifications:
    dense_levels.append([list(leaves) + [0] * ((1 << depth) - len(leaves))] if depth <= DENSE_MAXIMUM_DEPTH else None)
  roots_of_empty_subtrees = [0]
  for height in range(1, maximum_depth + 1):
    pairs = [(roots_of_empty_subtrees[height - 1], roots_of_empty_subtrees[height - 1])]
    slices = []
    for tree_index, (depth, _) in enumerate(tree_specifications):
      if depth < height:
        continue
      sparse_level = sparse_levels[tree_index]
      start = len(pairs)
      for position in range(0, len(sparse_level), 2):
        right_child = sparse_level[position + 1] if position + 1 < len(sparse_level) else roots_of_empty_subtrees[height - 1]
        pairs.append((sparse_level[position], right_child))
      sparse_slice = (tree_index, "sparse", start, len(pairs))
      slices.append(sparse_slice)
      if dense_levels[tree_index] is not None:
        dense_level = dense_levels[tree_index][-1]
        start = len(pairs)
        for position in range(0, len(dense_level), 2):
          pairs.append((dense_level[position], dense_level[position + 1]))
        slices.append((tree_index, "dense", start, len(pairs)))
    results = hasher.hash_pairs(pairs)
    roots_of_empty_subtrees.append(results[0])
    for tree_index, kind, start, end in slices:
      if kind == "sparse":
        sparse_levels[tree_index] = results[start:end]
      else:
        dense_levels[tree_index].append(results[start:end])
  sparse_roots = []
  dense_roots = []
  for tree_index, (depth, _) in enumerate(tree_specifications):
    sparse_roots.append(sparse_levels[tree_index][0] if sparse_levels[tree_index] else roots_of_empty_subtrees[depth])
    dense_roots.append(dense_levels[tree_index][-1][0] if dense_levels[tree_index] is not None else None)
  return sparse_roots, dense_roots, dense_levels, roots_of_empty_subtrees


def fold_paths_with_oracle(path_requests, hasher):
  """path_requests: list of (leaf, siblings, bits). Returns, per request, the list of nodes along the path (leaf first, root last)."""
  nodes_along_path = [[leaf] for leaf, _, _ in path_requests]
  maximum_depth = max(len(siblings) for _, siblings, _ in path_requests)
  for level in range(maximum_depth):
    pairs, owners = [], []
    for request_index, (leaf, siblings, bits) in enumerate(path_requests):
      if level < len(siblings):
        current = nodes_along_path[request_index][-1]
        pairs.append((siblings[level], current) if bits[level] == 1 else (current, siblings[level]))
        owners.append(request_index)
    for owner, result in zip(owners, hasher.hash_pairs(pairs)):
      nodes_along_path[owner].append(result)
  return nodes_along_path


def main():
  random_generator = random.Random(RANDOM_SEED)
  check_count = 7
  evidence = {"random_seed": RANDOM_SEED}
  hasher = OracleNodeHasher()

  print_check_banner(1, check_count, "1000 seeded random trees: Python == JavaScript == oracle (sparse and dense algorithms)")
  depth_choices = [1, 2, 3, 4, 5, 6, 8, 10, 13, 16, 20]
  tree_cases = []
  for tree_number in range(999):
    depth = random_generator.choice(depth_choices)
    maximum_leaves = min(1 << depth, 40)
    kind = random_generator.random()
    if kind < 0.15:
      leaf_count = 0
    elif kind < 0.30:
      leaf_count = min(1 << depth, 64) if depth <= 6 else maximum_leaves  # a FULL tree when it is small
    elif kind < 0.40:
      leaf_count = 1
    else:
      leaf_count = random_generator.randint(1, maximum_leaves)
    leaves = [random_generator.randrange(1, P) for _ in range(leaf_count)]
    if leaf_count >= 3 and random_generator.random() < 0.15:
      for removed_position in random_generator.sample(range(leaf_count), random_generator.randint(1, min(3, leaf_count - 1))):
        leaves[removed_position] = 0
    nonzero_positions = [position for position, leaf in enumerate(leaves) if leaf != 0]
    probes = []
    if nonzero_positions:
      probes = sorted(set([nonzero_positions[0], nonzero_positions[-1]] + [random_generator.choice(nonzero_positions) for _ in range(2)]))
    tree_cases.append({"depth": depth, "leaves": [str(leaf) for leaf in leaves], "probe_indices": probes})
  tree_cases.append({"depth": 32, "leaves": [str(random_generator.randrange(1, P)) for _ in range(3)], "probe_indices": [0, 2]})
  start = time.perf_counter()
  python_outcomes = parity.run_batch_on_the_python_library("merkle_tree_batch", {"cases": tree_cases})
  python_seconds = time.perf_counter() - start
  javascript_outcomes = parity.run_batch_on_the_javascript_library("merkle_tree_batch", {"cases": tree_cases})
  comparison = parity.compare_outcome_lists(python_outcomes, javascript_outcomes)
  print(f"      {len(tree_cases)} trees, {sum(len(case['probe_indices']) for case in tree_cases)} probed leaves; Python vs JavaScript disagreements: {comparison['disagreement_count']}")
  if comparison["disagreement_count"] != 0:
    raise AssertionError(f"Python and JavaScript trees disagree: {json.dumps(comparison['first_disagreements'], indent=1)[:2500]}")
  refused_valid = [position for position, outcome in enumerate(python_outcomes) if not outcome["ok"]]
  if refused_valid:
    raise AssertionError(f"valid trees were refused (first {refused_valid[:5]}): {python_outcomes[refused_valid[0]]}")
  tree_specifications = [(case["depth"], [int(text) for text in case["leaves"]]) for case in tree_cases]
  sparse_roots, dense_roots, dense_levels, roots_of_empty_subtrees = independent_roots_and_dense_levels(tree_specifications, hasher)
  root_mismatches = 0
  dense_trees = 0
  for position, outcome in enumerate(python_outcomes):
    library_root = int(outcome["value"]["root"])
    if library_root != sparse_roots[position]:
      root_mismatches += 1
    if dense_roots[position] is not None:
      dense_trees += 1
      if dense_roots[position] != sparse_roots[position] or library_root != dense_roots[position]:
        root_mismatches += 1
  print(f"      oracle roots computed by the sparse algorithm for all {len(tree_cases)} trees and by the dense algorithm for {dense_trees} of depth <= {DENSE_MAXIMUM_DEPTH}; "
        f"mismatches with the library: {root_mismatches}; oracle calls: {hasher.number_of_oracle_calls}, hashes: {hasher.number_of_hashes}")
  if root_mismatches:
    raise AssertionError(f"{root_mismatches} roots differ between the library and the oracle's independent tree algorithms")
  evidence["random_trees"] = {
    "trees": len(tree_cases), "dense_trees_also_checked": dense_trees, "probed_leaves": sum(len(case["probe_indices"]) for case in tree_cases),
    "disagreements_python_vs_javascript": 0, "mismatches_library_vs_oracle_roots": 0, "python_seconds": python_seconds}
  print("      PASS")

  print_check_banner(2, check_count, "paths: folded here with the oracle hash they give the root; on dense trees siblings are the dense nodes")
  path_requests = []
  path_owner = []
  for position, (case, outcome) in enumerate(zip(tree_cases, python_outcomes)):
    for probe in outcome["value"]["probes"]:
      leaf = int(case["leaves"][probe["leaf_index"]])
      path_requests.append((leaf, [int(text) for text in probe["sibling_hashes"]], probe["index_bits"]))
      path_owner.append((position, probe))
  folded = fold_paths_with_oracle(path_requests, hasher)
  bad_folds = 0
  bad_siblings = 0
  checked_siblings = 0
  for (position, probe), nodes in zip(path_owner, folded):
    if nodes[-1] != sparse_roots[position] or int(probe["recomputed_root"]) != sparse_roots[position]:
      bad_folds += 1
    if len(probe["sibling_hashes"]) != tree_cases[position]["depth"] or len(probe["index_bits"]) != tree_cases[position]["depth"]:
      bad_folds += 1
    reconstructed_index = sum(bit << level for level, bit in enumerate(probe["index_bits"]))
    if reconstructed_index != probe["leaf_index"]:
      bad_folds += 1
    if dense_levels[position] is not None:
      for height in range(tree_cases[position]["depth"]):
        checked_siblings += 1
        if int(probe["sibling_hashes"][height]) != dense_levels[position][height][(probe["leaf_index"] >> height) ^ 1]:
          bad_siblings += 1
  print(f"      {len(path_requests)} paths folded with the oracle: bad folds {bad_folds}; {checked_siblings} siblings compared with dense-tree nodes: bad {bad_siblings}")
  if bad_folds or bad_siblings:
    raise AssertionError(f"paths are wrong: {bad_folds} bad folds, {bad_siblings} bad siblings")
  evidence["paths"] = {"paths_folded_with_oracle": len(path_requests), "siblings_compared_with_dense_nodes": checked_siblings, "bad": 0}
  print("      PASS")

  print_check_banner(3, check_count, "tampered paths give a different root, identically in both languages")
  candidates = [position for position, (case, outcome) in enumerate(zip(tree_cases, python_outcomes))
                if case["depth"] >= 8 and len(case["leaves"]) >= 5 and outcome["value"]["probes"] and 0 not in [int(text) for text in case["leaves"]]]
  chosen_trees = candidates[:12]
  if len(chosen_trees) < 12:
    raise AssertionError("not enough suitable trees for the tampering experiments")
  tamper_cases, tamper_descriptions, true_root_of_each_case, free_children_equal_flags = [], [], [], []
  # the nodes along every chosen path, from ONE batched pass of oracle calls (one call per level, not per tree)
  chosen_requests = []
  for position in chosen_trees:
    first_probe = python_outcomes[position]["value"]["probes"][0]
    chosen_requests.append((int(tree_cases[position]["leaves"][first_probe["leaf_index"]]), [int(text) for text in first_probe["sibling_hashes"]], list(first_probe["index_bits"])))
  nodes_along_each_chosen_path = fold_paths_with_oracle(chosen_requests, hasher)
  for chosen_number, position in enumerate(chosen_trees):
    case, outcome = tree_cases[position], python_outcomes[position]
    leaf, siblings, bits = chosen_requests[chosen_number]
    depth = case["depth"]
    nodes_along_path = nodes_along_each_chosen_path[chosen_number]
    true_root = int(outcome["value"]["root"])

    def add(description, leaf_value, sibling_values, bit_values, may_equal_when_children_are_equal=False, level=None):
      tamper_cases.append({"leaf": str(leaf_value), "sibling_hashes": [str(value) for value in sibling_values], "index_bits": bit_values})
      tamper_descriptions.append(description)
      true_root_of_each_case.append(true_root)
      free_children_equal_flags.append(may_equal_when_children_are_equal and nodes_along_path[level] == siblings[level])

    add("untampered", leaf, siblings, bits)
    for level in (0, depth // 2, depth - 1):
      changed = list(siblings)
      changed[level] = (changed[level] + 1) % P
      add(f"sibling at level {level} changed", leaf, changed, bits)
    for level in range(depth):
      flipped = list(bits)
      flipped[level] = 1 - flipped[level]
      add(f"index bit at level {level} flipped", leaf, siblings, flipped, True, level)
    add("leaf changed", (leaf + 1) % P, siblings, bits)
    add("an internal node (height 1) offered as a leaf at full depth", nodes_along_path[1], siblings, bits)
  python_outcomes_path = parity.run_batch_on_the_python_library("merkle_path_check_batch", {"cases": tamper_cases})
  javascript_outcomes_path = parity.run_batch_on_the_javascript_library("merkle_path_check_batch", {"cases": tamper_cases})
  comparison = parity.compare_outcome_lists(python_outcomes_path, javascript_outcomes_path)
  if comparison["disagreement_count"] != 0:
    raise AssertionError(f"Python and JavaScript disagree on tampered paths: {json.dumps(comparison['first_disagreements'], indent=1)[:2000]}")
  wrongly_accepted, wrongly_rejected, equal_children_cases = 0, 0, 0
  for index, (description, outcome) in enumerate(zip(tamper_descriptions, python_outcomes_path)):
    true_root = true_root_of_each_case[index]
    if not outcome["ok"]:
      raise AssertionError(f"a canonical tampered path was refused instead of giving a different root: {description}: {outcome}")
    if description == "untampered":
      if int(outcome["value"]) != true_root:
        wrongly_rejected += 1
    elif int(outcome["value"]) == true_root:
      if free_children_equal_flags[index]:
        equal_children_cases += 1
      else:
        wrongly_accepted += 1
  print(f"      {len(tamper_cases)} tampered/untampered paths over {len(chosen_trees)} trees; tampered paths with the true root: {wrongly_accepted}; "
        f"untampered paths that missed the root: {wrongly_rejected}; flipped bits where both children were equal: {equal_children_cases}")
  if wrongly_accepted or wrongly_rejected:
    raise AssertionError(f"tamper detection failed: {wrongly_accepted} tampered paths reached the true root, {wrongly_rejected} untampered paths did not")
  evidence["tampered_paths"] = {"cases": len(tamper_cases), "trees": len(chosen_trees), "tampered_with_true_root": 0, "untampered_missing_root": 0}
  print("      PASS")

  print_check_banner(4, check_count, "depth pinning: a shortened path from an internal node reaches the true root; an empty path returns the leaf")
  shortened_cases, shortened_expected = [], []
  for chosen_number, position in enumerate(chosen_trees[:6]):
    leaf, siblings, bits = chosen_requests[chosen_number]
    node_at_height_one = nodes_along_each_chosen_path[chosen_number][1]  # the oracle's node one level above the leaf
    shortened_cases.append({"leaf": str(node_at_height_one), "sibling_hashes": [str(value) for value in siblings[1:]], "index_bits": bits[1:]})
    shortened_expected.append(int(python_outcomes[position]["value"]["root"]))
  shortened_cases.append({"leaf": "12345", "sibling_hashes": [], "index_bits": []})
  shortened_expected.append(12345)
  python_outcomes_short = parity.run_batch_on_the_python_library("merkle_path_check_batch", {"cases": shortened_cases})
  javascript_outcomes_short = parity.run_batch_on_the_javascript_library("merkle_path_check_batch", {"cases": shortened_cases})
  for case_number, (expected, python_outcome, javascript_outcome) in enumerate(zip(shortened_expected, python_outcomes_short, javascript_outcomes_short)):
    for side_name, outcome in (("python", python_outcome), ("javascript", javascript_outcome)):
      if not outcome["ok"] or int(outcome["value"]) != expected:
        raise AssertionError(f"case {case_number}: {side_name} gave {outcome}, expected the root {expected}")
  print(f"      {len(shortened_cases)} cases: the shortened path reaches the true root in both languages (so the verifier must check path length == tree_depth)")
  evidence["depth_pinning_property_documented"] = {"cases": len(shortened_cases), "all_reach_the_true_root": True}
  print("      PASS")

  print_check_banner(5, check_count, "refusals")
  # Not tested: an index bit spelled 1.0. JavaScript cannot tell 1.0 from 1 once JSON is parsed, and paths never arrive as JSON in the real protocol (they are
  # private witness data produced by the tree itself), so the case has no meaning here.
  reference_case = tamper_cases[0]
  refusal_path_cases = []
  for description, modify in [
      ("sibling equal to p", lambda c: c["sibling_hashes"].__setitem__(2, str(P))), ("sibling above p", lambda c: c["sibling_hashes"].__setitem__(2, str(P + 7))),
      ("negative sibling", lambda c: c["sibling_hashes"].__setitem__(2, "-1")), ("leaf equal to p", lambda c: c.update(leaf=str(P))),
      ("bit equal to 2", lambda c: c["index_bits"].__setitem__(1, 2)), ("bit equal to -1", lambda c: c["index_bits"].__setitem__(1, -1)),
      ("bit as text", lambda c: c["index_bits"].__setitem__(1, "1")), ("bit as true", lambda c: c["index_bits"].__setitem__(1, True)),
      ("bit as null", lambda c: c["index_bits"].__setitem__(1, None)),
      ("fewer bits than siblings", lambda c: c["index_bits"].pop()), ("fewer siblings than bits", lambda c: c["sibling_hashes"].pop())]:
    refused_case = copy.deepcopy(reference_case)
    modify(refused_case)
    refusal_path_cases.append((description, refused_case))
  python_outcomes_refusals = parity.run_batch_on_the_python_library("merkle_path_check_batch", {"cases": [case for _, case in refusal_path_cases]})
  javascript_outcomes_refusals = parity.run_batch_on_the_javascript_library("merkle_path_check_batch", {"cases": [case for _, case in refusal_path_cases]})
  for (description, _), python_outcome, javascript_outcome in zip(refusal_path_cases, python_outcomes_refusals, javascript_outcomes_refusals):
    if python_outcome["ok"] or javascript_outcome["ok"]:
      raise AssertionError(f"'{description}' was accepted (python ok={python_outcome['ok']}, javascript ok={javascript_outcome['ok']}); it must be refused")
  print(f"      {len(refusal_path_cases)} malformed paths refused by both")
  constructor_cases = [
    ("depth 0", {"depth": 0, "leaves": ["1"], "probe_indices": []}), ("depth 33", {"depth": 33, "leaves": ["1"], "probe_indices": []}), ("depth -1", {"depth": -1, "leaves": [], "probe_indices": []}),
    ("depth 2.5", {"depth": 2.5, "leaves": [], "probe_indices": []}), ("depth as text", {"depth": "3", "leaves": [], "probe_indices": []}),
    ("5 leaves at depth 2", {"depth": 2, "leaves": ["1", "2", "3", "4", "5"], "probe_indices": []}), ("leaf equal to p", {"depth": 3, "leaves": [str(P)], "probe_indices": []}),
    ("negative leaf", {"depth": 3, "leaves": ["-5"], "probe_indices": []}), ("probe index beyond the leaves in use", {"depth": 3, "leaves": ["1", "2"], "probe_indices": [2]}),
    ("negative probe index", {"depth": 3, "leaves": ["1", "2"], "probe_indices": [-1]}), ("path for a removed (0) position", {"depth": 3, "leaves": ["1", "0", "3"], "probe_indices": [1]}),
    ("path for a removed first position", {"depth": 3, "leaves": ["0", "2"], "probe_indices": [0]})]
  python_outcomes_ctor = parity.run_batch_on_the_python_library("merkle_tree_batch", {"cases": [case for _, case in constructor_cases]})
  javascript_outcomes_ctor = parity.run_batch_on_the_javascript_library("merkle_tree_batch", {"cases": [case for _, case in constructor_cases]})
  for (description, _), python_outcome, javascript_outcome in zip(constructor_cases, python_outcomes_ctor, javascript_outcomes_ctor):
    if python_outcome["ok"] or javascript_outcome["ok"]:
      raise AssertionError(f"'{description}' was accepted (python ok={python_outcome['ok']}, javascript ok={javascript_outcome['ok']}); it must be refused")
  print(f"      {len(constructor_cases)} invalid trees/probes refused by both (including the path for a removed position)")
  evidence["refusals"] = {"malformed_paths": len(refusal_path_cases), "invalid_trees_or_probes": len(constructor_cases)}
  print("      PASS")

  print_check_banner(6, check_count, "empty tree and removal")
  empty_depth_cases = [{"depth": depth, "leaves": [], "probe_indices": []} for depth in (1, 5, 20, 32)]
  python_outcomes_empty = parity.run_batch_on_the_python_library("merkle_tree_batch", {"cases": empty_depth_cases})
  javascript_outcomes_empty = parity.run_batch_on_the_javascript_library("merkle_tree_batch", {"cases": empty_depth_cases})
  if parity.compare_outcome_lists(python_outcomes_empty, javascript_outcomes_empty)["disagreement_count"] != 0:
    raise AssertionError("empty trees: Python and JavaScript disagree")
  for case, outcome in zip(empty_depth_cases, python_outcomes_empty):
    if int(outcome["value"]["root"]) != roots_of_empty_subtrees[case["depth"]]:
      raise AssertionError(f"the root of the empty tree of depth {case['depth']} is not the oracle's empty root of that height")
  print(f"      empty roots of heights {[case['depth'] for case in empty_depth_cases]} equal the oracle's")
  original_leaves = [random_generator.randrange(1, P) for _ in range(9)]
  removed_leaves = list(original_leaves)
  removed_leaves[3] = 0
  removal_cases = [{"depth": 5, "leaves": [str(leaf) for leaf in original_leaves], "probe_indices": [3, 7, 8]},
                   {"depth": 5, "leaves": [str(leaf) for leaf in removed_leaves], "probe_indices": [2, 4, 7, 8]}]
  python_outcomes_removal = parity.run_batch_on_the_python_library("merkle_tree_batch", {"cases": removal_cases})
  javascript_outcomes_removal = parity.run_batch_on_the_javascript_library("merkle_tree_batch", {"cases": removal_cases})
  if parity.compare_outcome_lists(python_outcomes_removal, javascript_outcomes_removal)["disagreement_count"] != 0:
    raise AssertionError("removal trees: Python and JavaScript disagree")
  before, after = python_outcomes_removal[0]["value"], python_outcomes_removal[1]["value"]
  if before["root"] == after["root"]:
    raise AssertionError("removing an entry did not change the root")
  before_probe_7 = next(probe for probe in before["probes"] if probe["leaf_index"] == 7)
  after_probe_7 = next(probe for probe in after["probes"] if probe["leaf_index"] == 7)
  if before_probe_7["index_bits"] != after_probe_7["index_bits"]:
    raise AssertionError("an entry after the removed one changed its position")
  sparse_roots_removal, dense_roots_removal, _, _ = independent_roots_and_dense_levels([(5, original_leaves), (5, removed_leaves)], hasher)
  if [int(before["root"]), int(after["root"])] != sparse_roots_removal or [int(before["root"]), int(after["root"])] != dense_roots_removal:
    raise AssertionError("the roots before and after removal differ from the oracle's independent roots")
  print("      removal changes the root, later entries keep their positions, and both roots equal the oracle's (sparse and dense)")
  evidence["empty_and_removal"] = {"empty_heights_checked": [case["depth"] for case in empty_depth_cases], "removal_roots_match_oracle": True}
  print("      PASS")

  print_check_banner(7, check_count, "negative control: one corrupted leaf is reported by the comparison")
  corrupted = copy.deepcopy(python_outcomes)
  corrupted[10]["value"]["root"] = str(int(corrupted[10]["value"]["root"]) + 1)
  if parity.compare_outcome_lists(python_outcomes, corrupted)["disagreement_count"] != 1:
    raise AssertionError("negative control failed: a corrupted root was not reported as exactly one disagreement")
  corrupted_leaf_cases = copy.deepcopy(tree_cases[:50])
  target_tree = next(index for index, case in enumerate(corrupted_leaf_cases) if case["leaves"])
  corrupted_leaf_cases[target_tree]["leaves"][0] = str(int(corrupted_leaf_cases[target_tree]["leaves"][0]) % (P - 1) + 1)
  python_with_corrupted_leaf = parity.run_batch_on_the_python_library("merkle_tree_batch", {"cases": corrupted_leaf_cases})
  different = sum(1 for original, changed in zip(python_outcomes[:50], python_with_corrupted_leaf) if original["value"]["root"] != changed["value"]["root"])
  print(f"      a corrupted root is reported as exactly 1 disagreement; one changed leaf changes {different} of 50 roots (must be 1)")
  if different != 1:
    raise AssertionError("negative control failed: changing one leaf must change exactly one of the 50 roots")
  print("      PASS")

  artifact_path = toolchain.write_evidence_json("phase_c1_3_merkle_lists", evidence)
  if not (artifact_path.is_file() and artifact_path.stat().st_size > 0):
    raise AssertionError(f"evidence artifact missing or empty: {artifact_path}")
  print(f"      wrote {artifact_path}")
  print()
  print("=== ALL PHASE 1 MERKLE LISTS (C1.3) CHECKS PASS ===")


if __name__ == "__main__":
  main()
