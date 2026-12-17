"""Phase 3 gate C3.1 R4 RELATION ORACLE -- the compiled R4 "Speed Limit" circuit computes exactly the relation of draft Appendix B, every relation line has a failing (tampered) case, and the
refusals that the relation states (0 <= n < limit, x not 0, a canonical secret, a ticket place that cannot wrap around the field) are refusals of the circuit itself.
RUN PRECONDITIONS: `npm ci` done; project virtualenv python (.venv312/bin/python); parameters built (`make parameters`: parameters/r4-speed-limit-numbered-tickets). No network.

Case (PHASE_GATES C3.1, contract RC-13 and RC-25): an executable Python relation of Appendix B equals the circuit's public outputs on 200 seeded valid cases; for EACH relation line a tampered
case fails; an out-of-range n is refused; x = 0 is refused.

The relation is written IN THIS FILE, line by line, from the draft's Appendix B ("Speed Limit (R4)") and from spec/protocol_conventions.json (`speed_limit`): it reads the label TEXTS from
spec/hash_domain_separation_labels.json itself, folds the Merkle path itself, and uses only the hash primitives that gates C1.2 and M1.2 already tied to circomlibjs. The library's own R4 functions
are compared with it afterwards (check 5), never the other way round. The circuit's outputs come from the compiled witness calculator that the library bundles (circom 2, --O2, circomlib 2.0.5).

Checks -- GATED vs REPORTED:
  1. valid cases: GATED -- 200 seeded cases (lists of 1 to 12 entries inside a depth-20 tree; limits from 1 to 2^32 - 1; the first and the last place of the book included; random e and x): the six
     public signals the circuit gives (list_root, ticket, line_value, epoch, line_point, limit) equal the relation's values, every time.
  2. tampered cases: GATED -- for each of 7 relation lines (wrong entry, wrong limit used, wrong sibling, wrong index bit, wrong epoch used, wrong ticket place used, wrong line point used) 30 cases:
     the circuit's outputs equal the relation computed on the tampered inputs and differ from the honest claim in exactly the signals that the line feeds; two more lines (a wrong ticket claimed,
     a wrong line value claimed) 30 cases each differ from the circuit.
  3. refusals of the circuit itself: GATED -- no witness exists (the circuit refuses) for n = limit, n = limit + 1, n = 2^32 - 1 with a smaller limit, n = 2^32 (more than 32 bits), n = p - 1
     (a "negative" n), limit = 0, limit = 2^32 (more than 32 bits), limit = p - 1, x = 0 (RC-25: x = 0 is refused), secret = 0, secret = l, secret = l + 5 and secret = 2^253; each refusal case has an
     honest twin (the same case with the one value put right) that the circuit accepts. LABEL CONFUSION (RC-13 extra test): a list built from R1-style entries (the commitment itself as the leaf)
     is NOT the root the R4 circuit computes for the same secret.
  4. the proof binds every public signal: GATED -- a real proof verifies with its true six signals, and with ANY ONE of the six changed by one it does not verify.
  5. the relation oracle is itself checked: GATED -- on 100 samples the library's R4 functions (entry, epoch, line point, key, slope, ticket, line value) equal this file's relation, and the roots
     and paths equal the library tree's.
  6. the specification and the installed parameters agree with the circuit: GATED -- the verification key has 6 public signals, the recorded public signal order is the one of this file, the
     parameter record names the same circuit and its constraint count equals the count of the compiled R1CS.
  7. negative controls: GATED -- a deliberately wrong claim is reported as failing, and flipping one signal of a circuit outcome is reported as a mismatch.

Artifact: evidence/phase_c3_1_r4_relation_oracle.json
Approximate runtime: 1-2 minutes.
"""
import json
import random
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "python"))
sys.path.insert(0, str(PROJECT_ROOT / "tools"))
import dev_toolchain as toolchain  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.baby_jubjub_embedded_curve_arithmetic import derive_public_key_point_from_canonical_secret_scalar  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.bn254_field_and_baby_jubjub_constants import BABY_JUBJUB_PRIME_SUBGROUP_ORDER_L, BN254_SCALAR_FIELD_PRIME  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.hash_uses_with_domain_separation_labels import (compute_list_entry_from_public_key_point,  # noqa: E402
                                                                                              compute_merkle_tree_node_from_children,
                                                                                              compute_speed_limit_agent_key_for_one_epoch,
                                                                                              compute_speed_limit_epoch_from_scope_and_period,
                                                                                              compute_speed_limit_line_point_from_challenge_and_request,
                                                                                              compute_speed_limit_line_value,
                                                                                              compute_speed_limit_list_entry_from_enrollment_commitment_and_limit,
                                                                                              compute_speed_limit_slope_of_one_ticket,
                                                                                              compute_speed_limit_ticket_from_slope)
from airs_zero_knowledge_privacy_recipes.core.poseidon_hash_over_bn254_scalar_field import poseidon_hash_of_field_elements  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.poseidon_merkle_tree_with_fixed_depth import PoseidonMerkleTreeWithFixedDepth  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.recipe_definitions_and_circuit_parameter_files import (find_parameters_directory, get_recipe_definition,  # noqa: E402
                                                                                                     load_bundled_verification_key, locate_proving_artifact_paths)
from airs_zero_knowledge_privacy_recipes.proving.groth16_proof_verifier_in_pure_python_using_py_ecc import PurePythonGroth16ProofVerifierUsingPyEcc  # noqa: E402
from airs_zero_knowledge_privacy_recipes.proving.groth16_prover_through_a_local_node_snarkjs_worker import NodeSnarkjsGroth16ProverWorkerClient  # noqa: E402
from airs_zero_knowledge_privacy_recipes.proving.proof_engine_interfaces import CircuitArtifactPaths  # noqa: E402

RANDOM_SEED = 20261221
P = BN254_SCALAR_FIELD_PRIME
L = BABY_JUBJUB_PRIME_SUBGROUP_ORDER_L
TREE_DEPTH = 20
LIMIT_BITS = 32
MAXIMUM_LIMIT = (1 << LIMIT_BITS) - 1
WITNESS_TOOL = PROJECT_ROOT / "tools" / "node_witness_batch_for_circuit_gates.mjs"
SIGNAL_NAMES = ["list_root", "ticket", "line_value", "epoch", "line_point", "limit"]

# The labels are read from the specification file as TEXT and turned into numbers HERE (big-endian integer of the ASCII octets), not taken from the library.
LABEL_TEXT_BY_NAME = {entry["name"]: entry["label_text"] for entry in json.loads((PROJECT_ROOT / "spec" / "hash_domain_separation_labels.json").read_text(encoding="utf-8"))["labels"]}
LABEL = {name: int.from_bytes(text.encode("ascii"), "big") for name, text in LABEL_TEXT_BY_NAME.items()}


CHECK_INDEX_OF_THE_CHECK_THAT_IS_RUNNING_NOW = 0  # read by tools/mutation_checks_of_the_r4_circuit_for_gate_c3_1.py to learn in which check a planted defect was caught


def print_check_banner(check_index, check_count, description):
  global CHECK_INDEX_OF_THE_CHECK_THAT_IS_RUNNING_NOW
  CHECK_INDEX_OF_THE_CHECK_THAT_IS_RUNNING_NOW = check_index
  print(f"[{check_index}/{check_count}] {description} ...")


# ------------------------------------------------------------------------------------------------------------------ the relation of Appendix B, written out here
def hash_with_label(label_name, *inputs):
  return poseidon_hash_of_field_elements([LABEL[label_name], *inputs])


def compute_roots_of_empty_subtrees():
  roots = [0]
  for _ in range(TREE_DEPTH):
    roots.append(compute_merkle_tree_node_from_children(roots[-1], roots[-1]))
  return roots


EMPTY_SUBTREE_ROOTS = compute_roots_of_empty_subtrees()


def build_path_and_root_by_hand(leaves, leaf_index):
  """Written independently of the library's tree class: level by level, an absent right neighbour is the root of an empty subtree of that height."""
  level = list(leaves)
  siblings, bits = [], []
  position = leaf_index
  for height in range(TREE_DEPTH):
    sibling_position = position ^ 1
    siblings.append(level[sibling_position] if sibling_position < len(level) else EMPTY_SUBTREE_ROOTS[height])
    bits.append(position & 1)
    next_level = []
    for left in range(0, len(level), 2):
      right = level[left + 1] if left + 1 < len(level) else EMPTY_SUBTREE_ROOTS[height]
      next_level.append(compute_merkle_tree_node_from_children(level[left], right))
    level = next_level
    position >>= 1
  return siblings, bits, level[0]


def fold_path_to_root(leaf, siblings, bits):
  current = leaf
  for sibling, bit in zip(siblings, bits):
    current = compute_merkle_tree_node_from_children(sibling, current) if bit == 1 else compute_merkle_tree_node_from_children(current, sibling)
  return current


def enrollment_commitment_of(secret):
  """commitment = H(label list_entry, Ax, Ay) with (Ax, Ay) = P(secret): the R1 entry."""
  public_key_x, public_key_y = derive_public_key_point_from_canonical_secret_scalar(secret)
  return hash_with_label("list_entry", public_key_x, public_key_y)


def rate_entry_of(secret, limit):
  """entry = H(label rate_entry, commitment, limit)."""
  return hash_with_label("rate_entry", enrollment_commitment_of(secret), limit)


def relation_outputs_for_r4(secret, epoch, line_point, limit, ticket_place, siblings, bits):
  """The public signals of R4 in the circuit's order: list_root, ticket, line_value, epoch, line_point, limit. Computed line by line from Appendix B."""
  list_root = fold_path_to_root(rate_entry_of(secret, limit), siblings, bits)
  key = hash_with_label("rate_key", secret, epoch)
  slope = hash_with_label("rate_slope", key, ticket_place)
  line_value = (key + slope * line_point) % P
  ticket = hash_with_label("rate_ticket", slope)
  return [list_root, ticket, line_value, epoch, line_point, limit]


def relation_holds_for_claim(claimed_signals, computed_signals):
  return [int(value) for value in claimed_signals] == [int(value) for value in computed_signals]


# ------------------------------------------------------------------------------------------------------------------ cases
INTERESTING_LIMITS = [1, 2, 3, 10, 100, 1000, 65535, 65536, MAXIMUM_LIMIT, MAXIMUM_LIMIT - 1]


def make_valid_case(random_source, case_index):
  secret = random_source.randrange(1, L)
  limit = INTERESTING_LIMITS[case_index % len(INTERESTING_LIMITS)] if case_index < 40 else random_source.randint(1, MAXIMUM_LIMIT)
  if case_index % 4 == 0:
    ticket_place = 0
  elif case_index % 4 == 1:
    ticket_place = limit - 1
  else:
    ticket_place = random_source.randrange(limit)
  leaf_count = random_source.randint(1, 12)
  position = random_source.randrange(leaf_count)
  leaves = [random_source.randrange(1, P) for _ in range(leaf_count)]
  leaves[position] = rate_entry_of(secret, limit)
  siblings, bits, root = build_path_and_root_by_hand(leaves, position)
  return {"secret": secret, "epoch": random_source.randrange(P), "line_point": random_source.randrange(1, P), "limit": limit, "ticket_place": ticket_place,
          "siblings": siblings, "bits": bits, "root": root, "leaves": leaves, "position": position}


def circuit_input_for_r4(case):
  return {"epoch": str(case["epoch"]), "line_point": str(case["line_point"]), "limit": str(case["limit"]), "secret": str(case["secret"]), "ticket_place": str(case["ticket_place"]),
          "sibling_hashes": [str(value) for value in case["siblings"]], "leaf_index_bits": [str(value) for value in case["bits"]]}


def relation_outputs_of_case(case):
  return relation_outputs_for_r4(case["secret"], case["epoch"], case["line_point"], case["limit"], case["ticket_place"], case["siblings"], case["bits"])


def run_witness_tool(wasm_path, inputs):
  request = {"wasm_path": str(wasm_path), "number_of_public_signals": len(SIGNAL_NAMES), "inputs": inputs}
  completed = subprocess.run(["node", str(WITNESS_TOOL)], input=json.dumps(request), capture_output=True, text=True, timeout=900, cwd=PROJECT_ROOT)
  if completed.returncode != 0:
    raise AssertionError(f"the witness tool failed: {completed.stderr[-500:]}")
  return json.loads(completed.stdout)["outcomes"]


def require_signals_equal(description, circuit_outcome, expected_signals):
  if circuit_outcome["ok"] is not True:
    raise AssertionError(f"{description}: the circuit refused an input that the relation accepts: {circuit_outcome}")
  if [int(value) for value in circuit_outcome["public_signals"]] != [int(value) for value in expected_signals]:
    raise AssertionError(f"{description}: circuit signals {circuit_outcome['public_signals']} differ from the relation {expected_signals}")


def tampered_copy(case, **changes):
  copy = dict(case, siblings=list(case["siblings"]), bits=list(case["bits"]))
  copy.update(changes)
  return copy


def tamper_r4_case(kind, case, random_source):
  """Returns (tampered case, the indexes of the public signals that must differ from the honest claim). The claim is always the signals of the ORIGINAL (honest) case."""
  if kind == "wrong_entry":
    other_secret = random_source.randrange(1, L)
    while other_secret == case["secret"]:
      other_secret = random_source.randrange(1, L)
    return tampered_copy(case, secret=other_secret), [0, 1, 2]
  if kind == "wrong_limit_used":
    new_limit = case["limit"] + 1 if case["limit"] < MAXIMUM_LIMIT else case["limit"] - 1
    return tampered_copy(case, limit=new_limit), [0, 5]
  if kind == "wrong_sibling":
    level = random_source.randrange(TREE_DEPTH)
    siblings = list(case["siblings"])
    siblings[level] = (siblings[level] + 1) % P
    return tampered_copy(case, siblings=siblings), [0]
  if kind == "wrong_index_bit":
    level = random_source.randrange(TREE_DEPTH)
    bits = list(case["bits"])
    bits[level] = 1 - bits[level]
    return tampered_copy(case, bits=bits), [0]
  if kind == "wrong_epoch_used":
    return tampered_copy(case, epoch=(case["epoch"] + 1) % P), [1, 2, 3]
  if kind == "wrong_ticket_place_used":
    if case["limit"] < 2:
      raise AssertionError("a book of one ticket has no second place: the caller must choose cases with a limit of at least 2 for this line")
    new_place = case["ticket_place"] + 1 if case["ticket_place"] + 1 < case["limit"] else case["ticket_place"] - 1
    return tampered_copy(case, ticket_place=new_place), [1, 2]
  if kind == "wrong_line_point_used":
    return tampered_copy(case, line_point=(case["line_point"] % (P - 1)) + 1), [2, 4]
  raise AssertionError(f"unknown tamper kind {kind}")


def run_the_circuit_checks_1_to_3(r4_wasm, random_source, evidence, check_count):
  """Checks 1 to 3 need only the compiled circuit's witness calculator. main() runs them against the installed circuit;
  tools/mutation_checks_of_the_r4_circuit_for_gate_c3_1.py runs the very same function against circuits with one planted defect and requires it to fail. Returns the 200 valid cases."""
  print_check_banner(1, check_count, "R4: 200 seeded valid cases -- the circuit's public signals equal the relation of Appendix B")
  started = time.monotonic()
  valid_cases = [make_valid_case(random_source, index) for index in range(200)]
  outcomes = run_witness_tool(r4_wasm, [circuit_input_for_r4(case) for case in valid_cases])
  for index, (case, outcome) in enumerate(zip(valid_cases, outcomes)):
    expected = relation_outputs_of_case(case)
    if expected[0] != case["root"]:
      raise AssertionError(f"case {index}: the relation's root differs from the root of the path builder")
    require_signals_equal(f"R4 valid case {index}", outcome, expected)
  positions_used = sorted({case["position"] for case in valid_cases})
  limits_used = sorted({case["limit"] for case in valid_cases})
  places_at_the_edges = sum(1 for case in valid_cases if case["ticket_place"] in (0, case["limit"] - 1))
  if not (MAXIMUM_LIMIT in limits_used and 1 in limits_used and places_at_the_edges >= 100):
    raise AssertionError("the case mix does not cover the limit 1, the limit 2^32 - 1 and the first and last places of the book")
  print(f"      200 of 200 cases equal; limits {limits_used[:4]}..{limits_used[-1]}, first or last place of the book in {places_at_the_edges} cases, list sizes "
        f"{min(len(c['leaves']) for c in valid_cases)}..{max(len(c['leaves']) for c in valid_cases)}, leaf positions {positions_used}, "
        f"left and right children both present: {sorted({bit for c in valid_cases for bit in c['bits']})}; {time.monotonic() - started:.1f} s")
  evidence["valid_cases_equal"] = 200
  evidence["limits_used"] = limits_used
  print("      PASS")

  print_check_banner(2, check_count, "R4: seven relation lines, each tampered 30 times, and two wrong claims -- every one fails")
  tamper_counts = {}
  cases_with_a_second_place = [case for case in valid_cases if case["limit"] >= 2]
  for kind in ("wrong_entry", "wrong_limit_used", "wrong_sibling", "wrong_index_bit", "wrong_epoch_used", "wrong_ticket_place_used", "wrong_line_point_used"):
    base_cases = (cases_with_a_second_place if kind == "wrong_ticket_place_used" else valid_cases)[:30]
    inputs, claims, expected_differences, expected_computed = [], [], [], []
    for case in base_cases:
      honest_signals = relation_outputs_of_case(case)
      tampered, differing = tamper_r4_case(kind, case, random_source)
      inputs.append(circuit_input_for_r4(tampered))
      claims.append(list(honest_signals))
      expected_differences.append(differing)
      expected_computed.append(relation_outputs_of_case(tampered))
    for index, (claim, differing, computed, outcome) in enumerate(zip(claims, expected_differences, expected_computed, run_witness_tool(r4_wasm, inputs))):
      if relation_holds_for_claim(claim, computed):
        raise AssertionError(f"{kind} case {index}: the tampering did not change the relation's values (the case is vacuous)")
      require_signals_equal(f"{kind} case {index} (circuit equals the relation on the tampered inputs)", outcome, computed)
      circuit_signals = [int(value) for value in outcome["public_signals"]]
      for signal_index in range(len(SIGNAL_NAMES)):
        if signal_index in differing and circuit_signals[signal_index] == claim[signal_index]:
          raise AssertionError(f"{kind} case {index}: signal {SIGNAL_NAMES[signal_index]} equals the claim although the relation line was tampered")
        if signal_index not in differing and circuit_signals[signal_index] != claim[signal_index]:
          raise AssertionError(f"{kind} case {index}: signal {SIGNAL_NAMES[signal_index]} changed although this relation line does not feed it")
    tamper_counts[kind] = len(base_cases)
  for kind in ("wrong_ticket_claimed", "wrong_line_value_claimed"):
    claimed_cases = valid_cases[:30]
    outcomes_for_claims = run_witness_tool(r4_wasm, [circuit_input_for_r4(case) for case in claimed_cases])
    for index, (case, outcome) in enumerate(zip(claimed_cases, outcomes_for_claims)):
      claim = list(relation_outputs_of_case(case))
      claim[1 if kind == "wrong_ticket_claimed" else 2] = (claim[1 if kind == "wrong_ticket_claimed" else 2] + 1) % P
      if relation_holds_for_claim(claim, [int(value) for value in outcome["public_signals"]]):
        raise AssertionError(f"{kind} case {index}: the circuit's outputs equal a claim that was changed by one")
    tamper_counts[kind] = len(claimed_cases)
  print(f"      {sum(tamper_counts.values())} tampered cases over {len(tamper_counts)} relation lines: each differs from the claim in exactly the signals the line feeds, and the circuit equals the relation")
  evidence["tampered_cases_by_relation_line"] = tamper_counts
  print("      PASS")

  print_check_banner(3, check_count, "R4: the circuit itself refuses an out-of-range n, a limit that does not fit, x = 0 and a non-canonical secret; label confusion does not reach the list")
  honest_base = valid_cases[1]  # limit 2, a book of two tickets
  if honest_base["limit"] < 2:
    raise AssertionError("the base case of the refusal checks must have a limit of at least 2")
  big_limit_case = next(case for case in valid_cases if case["limit"] == MAXIMUM_LIMIT)

  def with_change(case, **changes):
    """The same case with one value changed; the entry and the path are rebuilt only when the change is the limit (so that the refusal is about the changed value alone)."""
    changed = tampered_copy(case, **changes)
    if "limit" in changes:
      leaves = list(case["leaves"])
      leaves[case["position"]] = rate_entry_of(changed["secret"], changed["limit"])
      siblings, bits, root = build_path_and_root_by_hand(leaves, case["position"])
      changed.update(siblings=siblings, bits=bits, root=root, leaves=leaves)
    return changed

  # (description, the honest twin, the case with ONE value put wrong): the twin is accepted by the circuit, the wrong case must be refused
  refusal_cases = [
    ("n equals the limit", honest_base, with_change(honest_base, ticket_place=honest_base["limit"])),
    ("n is the limit plus one", honest_base, with_change(honest_base, ticket_place=honest_base["limit"] + 1)),
    ("n is 2^32 - 1 with a smaller limit", honest_base, with_change(honest_base, ticket_place=MAXIMUM_LIMIT)),
    ("n needs more than 32 bits", big_limit_case, with_change(big_limit_case, ticket_place=1 << LIMIT_BITS)),
    ("n is p - 1 (a negative n)", honest_base, with_change(honest_base, ticket_place=P - 1)),
    ("limit is 0", honest_base, with_change(honest_base, limit=0, ticket_place=0)),
    ("limit needs more than 32 bits", honest_base, with_change(honest_base, limit=1 << LIMIT_BITS, ticket_place=0)),
    ("limit is p - 1", honest_base, with_change(honest_base, limit=P - 1, ticket_place=0)),
    ("x is 0 (RC-25)", honest_base, with_change(honest_base, line_point=0)),
    ("secret is 0", honest_base, with_change(honest_base, secret=0)),
    ("secret is l", honest_base, with_change(honest_base, secret=L)),
    ("secret is l + 5 (not canonical)", honest_base, with_change(honest_base, secret=L + 5)),
    ("secret is 2^253", honest_base, with_change(honest_base, secret=1 << 253)),
  ]
  twin_outcomes = run_witness_tool(r4_wasm, [circuit_input_for_r4(twin) for _, twin, _ in refusal_cases])
  refusal_outcomes = run_witness_tool(r4_wasm, [circuit_input_for_r4(refused) for _, _, refused in refusal_cases])
  for (description, twin, _), twin_outcome, refusal_outcome in zip(refusal_cases, twin_outcomes, refusal_outcomes):
    require_signals_equal(f"honest twin of the refusal case '{description}'", twin_outcome, relation_outputs_of_case(twin))
    if refusal_outcome["ok"] is not False:
      raise AssertionError(f"the circuit accepted a case that it must refuse: {description}: {refusal_outcome}")
  print(f"      {len(refusal_cases)} cases are refused by the circuit itself ({', '.join(description for description, _, _ in refusal_cases[:3])}, ...); each honest twin is accepted")
  evidence["circuit_refusals"] = [description for description, _, _ in refusal_cases]
  # label confusion: the same secret, but the list holds the R1-style entry (the commitment itself) instead of the R4 entry
  confusion_case = tampered_copy(honest_base)
  confusion_leaves = list(honest_base["leaves"])
  confusion_leaves[honest_base["position"]] = enrollment_commitment_of(honest_base["secret"])
  confusion_siblings, confusion_bits, confusion_root = build_path_and_root_by_hand(confusion_leaves, honest_base["position"])
  confusion_case.update(siblings=confusion_siblings, bits=confusion_bits)
  confusion_outcome = run_witness_tool(r4_wasm, [circuit_input_for_r4(confusion_case)])[0]
  if confusion_outcome["ok"] is not True:
    raise AssertionError("label confusion case: the circuit unexpectedly refused (it has no way to know which list it is offered)")
  if int(confusion_outcome["public_signals"][0]) == confusion_root:
    raise AssertionError("LABEL CONFUSION: the R4 circuit computed the root of a list that holds R1 entries for the same secret")
  require_signals_equal("label confusion case (the circuit equals the relation on its own inputs)", confusion_outcome, relation_outputs_of_case(confusion_case))
  print("      label confusion: with an R1-style list the circuit's list_root is not the list's root (the proof could never be offered against that list)")
  evidence["label_confusion_root_differs"] = True
  print("      PASS")
  return valid_cases


def main():
  check_count = 7
  random_source = random.Random(RANDOM_SEED)
  evidence: Dict[str, Any] = {"random_seed": RANDOM_SEED, "written_by_gate": "gate_c3_1_r4_relation_oracle_against_the_speed_limit_circuit"}
  r4_definition = get_recipe_definition("speed-limit-numbered-tickets")
  r4_wasm, r4_zkey = locate_proving_artifact_paths(r4_definition)
  r4_verification_key = load_bundled_verification_key(r4_definition)
  valid_cases = run_the_circuit_checks_1_to_3(r4_wasm, random_source, evidence, check_count)

  print_check_banner(4, check_count, "a real R4 proof binds every public signal")
  honest_case = valid_cases[0]
  proof_and_signals = NodeSnarkjsGroth16ProverWorkerClient().generate_groth16_proof_from_circuit_input(CircuitArtifactPaths(r4_wasm, r4_zkey), circuit_input_for_r4(honest_case))
  verifier = PurePythonGroth16ProofVerifierUsingPyEcc()
  true_signals = list(proof_and_signals.public_signals_as_decimal_strings)
  if [int(value) for value in true_signals] != relation_outputs_of_case(honest_case):
    raise AssertionError("the proof's public signals differ from the relation")
  if not verifier.verify_groth16_proof_given_in_snarkjs_json_form(r4_verification_key, proof_and_signals.proof_in_snarkjs_json_form, true_signals).proof_is_valid_for_this_verification_key_and_these_public_signals:
    raise AssertionError("the genuine proof was not accepted by the Python verifier")
  for signal_index, signal_name in enumerate(SIGNAL_NAMES):
    changed = list(true_signals)
    changed[signal_index] = str((int(changed[signal_index]) + 1) % P)
    verdict = verifier.verify_groth16_proof_given_in_snarkjs_json_form(r4_verification_key, proof_and_signals.proof_in_snarkjs_json_form, changed)
    if verdict.proof_is_valid_for_this_verification_key_and_these_public_signals:
      raise AssertionError(f"the proof still verified after the public signal {signal_name} was changed")
  print(f"      the genuine proof verifies; changing {', '.join(SIGNAL_NAMES)} by one makes it fail ({len(SIGNAL_NAMES)} of {len(SIGNAL_NAMES)})")
  evidence["signals_bound_by_the_proof"] = SIGNAL_NAMES
  print("      PASS")

  print_check_banner(5, check_count, "the relation oracle is itself checked against the library's functions and tree")
  for sample in valid_cases[:100]:
    library_tree = PoseidonMerkleTreeWithFixedDepth(TREE_DEPTH, sample["leaves"])
    if library_tree.root != sample["root"]:
      raise AssertionError("the hand-written path builder and the library tree disagree about the root")
    library_path = library_tree.authentication_path_for_leaf_index(sample["position"])
    if list(library_path.sibling_hashes_from_leaf_level_upwards) != sample["siblings"] or list(library_path.leaf_index_bits_from_leaf_level_upwards) != sample["bits"]:
      raise AssertionError("the hand-written path builder and the library tree disagree about the path")
    library_commitment = compute_list_entry_from_public_key_point(derive_public_key_point_from_canonical_secret_scalar(sample["secret"]))
    if compute_speed_limit_list_entry_from_enrollment_commitment_and_limit(library_commitment, sample["limit"]) != sample["leaves"][sample["position"]]:
      raise AssertionError("the library's rate entry differs from the relation's")
    library_key = compute_speed_limit_agent_key_for_one_epoch(sample["secret"], sample["epoch"])
    library_slope = compute_speed_limit_slope_of_one_ticket(library_key, sample["ticket_place"])
    library_signals = [sample["root"], compute_speed_limit_ticket_from_slope(library_slope), compute_speed_limit_line_value(library_key, library_slope, sample["line_point"]),
                       sample["epoch"], sample["line_point"], sample["limit"]]
    if library_signals != relation_outputs_of_case(sample):
      raise AssertionError("the library's key, slope, ticket and line value differ from the relation's")
    scope_number, period_number, request_number, challenge_number = (random_source.randrange(P) for _ in range(4))
    if (compute_speed_limit_epoch_from_scope_and_period(scope_number, period_number) != hash_with_label("rate_epoch", scope_number, period_number)
        or compute_speed_limit_line_point_from_challenge_and_request(challenge_number, request_number) != hash_with_label("rate_x", challenge_number, request_number)):
      raise AssertionError("the library's epoch or line point differs from the relation's")
  print("      roots, paths, entries, epochs, line points, keys, slopes, tickets and line values of 100 samples equal the library's (cross-method)")
  print("      PASS")

  print_check_banner(6, check_count, "the specification and the installed parameters agree with the circuit")
  if r4_verification_key["nPublic"] != len(SIGNAL_NAMES):
    raise AssertionError(f"the R4 verification key has {r4_verification_key['nPublic']} public signals; expected {len(SIGNAL_NAMES)}")
  if list(r4_definition.public_signal_order) != SIGNAL_NAMES:
    raise AssertionError(f"the recorded public signal order is {list(r4_definition.public_signal_order)}; the circuit gives {SIGNAL_NAMES}")
  if r4_definition.tree_depth != TREE_DEPTH:
    raise AssertionError("the recorded tree depth is not 20")
  record = json.loads((find_parameters_directory(r4_definition.parameters_directory_name) / "parameter_files_record.json").read_text(encoding="utf-8"))
  if record["circuit_name"] != r4_definition.circuit_name:
    raise AssertionError("the parameter record names another circuit")
  r1cs_info = subprocess.run(["node", "node_modules/snarkjs/build/cli.cjs", "r1cs", "info", str(PROJECT_ROOT / "build" / "circuits" / r4_definition.circuit_name / f"{r4_definition.circuit_name}.r1cs")],
                             capture_output=True, text=True, timeout=300, cwd=PROJECT_ROOT)
  if r1cs_info.returncode != 0 or f"# of Constraints: {record['constraint_count']}" not in r1cs_info.stdout + r1cs_info.stderr:
    raise AssertionError(f"snarkjs r1cs info does not report the {record['constraint_count']} constraints of the parameter record: {(r1cs_info.stdout + r1cs_info.stderr)[-300:]}")
  print(f"      verification key: {r4_verification_key['nPublic']} public signals; order {SIGNAL_NAMES}; depth 20; the parameter record says {record['constraint_count']} constraints and snarkjs agrees")
  evidence["constraint_count"] = record["constraint_count"]
  print("      PASS")

  print_check_banner(7, check_count, "negative controls")
  honest_signals = relation_outputs_of_case(honest_case)
  wrong_claim = list(honest_signals)
  wrong_claim[0] = (wrong_claim[0] + 1) % P
  if relation_holds_for_claim(wrong_claim, honest_signals):
    raise AssertionError("negative control failed: a claim differing in the root was reported as holding")
  print("      a claim that differs by one in the root is reported as failing")
  flipped_outcome = {"ok": True, "public_signals": list(true_signals)}
  flipped_outcome["public_signals"][1] = str((int(flipped_outcome["public_signals"][1]) + 1) % P)
  try:
    require_signals_equal("control", flipped_outcome, honest_signals)
  except AssertionError:
    print("      a circuit outcome with one signal changed by one is reported as a mismatch")
  else:
    raise AssertionError("negative control failed: a changed circuit outcome was reported as equal to the relation")
  print("      PASS")

  artifact_path = toolchain.write_evidence_json("phase_c3_1_r4_relation_oracle", evidence)
  if not (artifact_path.is_file() and artifact_path.stat().st_size > 0):
    raise AssertionError(f"evidence artifact missing or empty: {artifact_path}")
  print(f"      wrote {artifact_path}")
  print()
  print("=== ALL PHASE 3 R4 RELATION ORACLE (C3.1) CHECKS PASS ===")


if __name__ == "__main__":
  main()
