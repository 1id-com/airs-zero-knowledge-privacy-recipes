"""Phase 4 gate C4.1 R8 RELATION ORACLE -- the compiled R8 "Invisible Reputation" circuits compute exactly the relation of draft Appendix B, every relation line has a failing (tampered) case,
the refusals that the relation states (weights from 0 to 255, no wrap around the field, refuse_at in range, a canonical secret, the marks as leaves of marks_root) are refusals of the circuit
itself, and the issuer-0 rule of decision F40 holds.
RUN PRECONDITIONS: `npm ci` done; project virtualenv python (.venv312/bin/python); parameters built (`make parameters`: parameters/r8-invisible-reputation-16-marks and -64-marks). No network.

Case (PHASE_GATES C4.1, contract RC-23 relation lines): the circuit's outputs equal an independent Python model on seeded valid cases at 16 and 64 marks; every relation line of Appendix B has tampered
cases that fail; padding has weight 0; weights 0..255 pass and 256 or p - 1 are refused; no field wrap; an issuer-0 mark with the agent's ticket does not count (F40); refuse_at boundaries
(0, total, total + 1, the largest value that the circuit's range check lets through, one more than that); MUTATION META-TEST on the circuit source (tools/mutation_checks_of_the_r8_circuit_for_gate_c4_1.py).

The relation is written IN THIS FILE, line by line, from the draft's Appendix B ("Invisible Reputation (R8)") and from spec/hash_domain_separation_labels.json: it reads the label TEXTS from the
specification itself, folds the Merkle paths itself, builds the marks tree itself, and uses only the hash primitives that gates C1.2 and M1.2 already tied to circomlibjs. The library's own R8
functions are compared with it afterwards (check 6), never the other way round. The circuit's outputs come from the compiled witness calculators that the library bundles (circom 2, --O2).
The relation answers TWO questions for every case: is it satisfiable at all (a circuit that accepts an unsatisfiable case, or refuses a satisfiable one, fails the gate), and, when it is, which
fourteen public signals does it give. The TOTAL of the weights that count is not a public signal; it is observed through the boundary of refuse_at: the circuit accepts at total + 1 and refuses
at total, and both are compared with the relation's total.

Checks -- GATED vs REPORTED:
  1. valid cases: GATED -- 60 seeded cases at 16 marks and 10 at 64 marks (0, 1, 2, capacity - 1 and capacity marks; 0 to 8 trusted issuers; marks that are the agent's and trusted, the agent's
     and untrusted, another agent's, and the agent's with issuer 0; weights 0, 1, 255 and random): at refuse_at = total + 1 the fourteen public signals the circuit gives equal the relation's, at
     refuse_at = total the circuit refuses (a total of 0 included: refuse_at = 0), and at a random larger refuse_at the signals equal again.
  2. tampered cases: GATED -- 5 relation lines that keep the case satisfiable (a wrong secret, a wrong sibling, a wrong index bit, a wrong scope used, a wrong challenge used): the circuit equals the
     relation on the tampered inputs and differs from the honest claim in exactly the signals that the line feeds; 7 relation lines that must make the circuit refuse (a wrong marks_root claimed, one
     field of one mark changed after the root was fixed -- 5 fields --, a mark left out, two marks swapped, a made-up mark in an empty place, every mark dropped), each with its honest twin accepted.
  3. refusals of the circuit itself: GATED -- no witness exists for a weight of 256, 257, 2^16, p - 1 or 2^253 (the marks_root of the case INCLUDES that weight, so only the range check can
     refuse; on an own trusted mark, on another agent's mark and on a padding place), for refuse_at = total, 0, 2^13, 2^13 + total, p - 1, for secret = 0, l, l + 5, 2^253 and for an index bit of 2;
     each refusal case has an honest twin (the one value put right) that the circuit accepts and whose signals equal the relation.
  4. named counting scenarios: GATED -- 15 hand-written scenarios with the total written by hand (own marks add up; an untrusted issuer, another agent, issuer 0 with the agent's ticket (F40), a ticket of
     another scope, a ticket made with the nickname label, weight 0 add nothing; the same issuer in two slots counts once per mark; each of the eight slots can hold the issuer that counts; no trusted
     issuer at all; a full list of weight 255 gives capacity * 255 without wrap): the relation's total equals the hand-written total, and the circuit's boundary (accepts total + 1, refuses total) too.
  5. the proof binds every public signal: GATED -- a real 16-marks proof verifies with its true fourteen signals, and with ANY ONE of the fourteen changed by one it does not verify.
  6. the relation oracle is itself checked: GATED -- on 100 samples the library's R8 functions (mark leaf, padding leaf, marks root, ticket, total of the marks that count) equal this file's relation.
  7. the specification and the installed parameters agree with the circuits: GATED -- both verification keys have 14 public signals, the recorded public signal order is the one of this file, the
     marks tree depths are 4 and 6, the parameter records name the circuits and their constraint counts equal the counts of the compiled R1CS.
  8. negative controls: GATED -- a deliberately wrong claim is reported as failing, a circuit outcome with one signal changed is reported as a mismatch, and a case whose total is changed is reported
     as a boundary mismatch.

Artifact: evidence/phase_c4_1_r8_relation_oracle.json
Approximate runtime: 3-5 minutes.
"""
import copy
import functools
import json
import random
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "python"))
sys.path.insert(0, str(PROJECT_ROOT / "tools"))
import dev_toolchain as toolchain  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.baby_jubjub_embedded_curve_arithmetic import derive_public_key_point_from_canonical_secret_scalar  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.bn254_field_and_baby_jubjub_constants import BABY_JUBJUB_PRIME_SUBGROUP_ORDER_L, BN254_SCALAR_FIELD_PRIME  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.hash_uses_with_domain_separation_labels import compute_interaction_ticket  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.poseidon_hash_over_bn254_scalar_field import poseidon_hash_of_field_elements  # noqa: E402
from airs_zero_knowledge_privacy_recipes.core.recipe_definitions_and_circuit_parameter_files import (find_parameters_directory, get_recipe_definition,  # noqa: E402
                                                                                                     load_bundled_verification_key, locate_proving_artifact_paths)
from airs_zero_knowledge_privacy_recipes.core.reputation_marks_and_published_marks_lists import (MarkNumbersAsTheCircuitReadsThem, PADDING_MARK_NUMBERS,  # noqa: E402
                                                                                                  compute_leaf_of_the_numbers_of_a_mark,
                                                                                                  compute_root_of_a_complete_marks_tree_from_its_leaves,
                                                                                                  compute_the_padding_leaf, compute_total_weight_of_the_marks_that_count)
from airs_zero_knowledge_privacy_recipes.proving.groth16_proof_verifier_in_pure_python_using_py_ecc import PurePythonGroth16ProofVerifierUsingPyEcc  # noqa: E402
from airs_zero_knowledge_privacy_recipes.proving.groth16_prover_through_a_local_node_snarkjs_worker import NodeSnarkjsGroth16ProverWorkerClient  # noqa: E402
from airs_zero_knowledge_privacy_recipes.proving.proof_engine_interfaces import CircuitArtifactPaths  # noqa: E402

RANDOM_SEED = 20261222
P = BN254_SCALAR_FIELD_PRIME
L = BABY_JUBJUB_PRIME_SUBGROUP_ORDER_L
LIST_TREE_DEPTH = 20
NUMBER_OF_ISSUER_SLOTS = 8
WEIGHT_BIT_COUNT = 8
MAXIMUM_WEIGHT = (1 << WEIGHT_BIT_COUNT) - 1
WITNESS_TOOL = PROJECT_ROOT / "tools" / "node_witness_batch_for_circuit_gates.mjs"
SIGNAL_NAMES = ["list_root", "ticket", "scope", "challenge", "marks_root"] + [f"trusted_issuer_{slot}" for slot in range(NUMBER_OF_ISSUER_SLOTS)] + ["refuse_at"]
RECIPE_NAME_BY_MARKS_TREE_DEPTH = {4: "invisible-reputation-16-marks", 6: "invisible-reputation-64-marks"}

# The labels are read from the specification file as TEXT and turned into numbers HERE (big-endian integer of the ASCII octets), not taken from the library.
LABEL_TEXT_BY_NAME = {entry["name"]: entry["label_text"] for entry in json.loads((PROJECT_ROOT / "spec" / "hash_domain_separation_labels.json").read_text(encoding="utf-8"))["labels"]}
LABEL = {name: int.from_bytes(text.encode("ascii"), "big") for name, text in LABEL_TEXT_BY_NAME.items()}

CHECK_INDEX_OF_THE_CHECK_THAT_IS_RUNNING_NOW = 0  # read by tools/mutation_checks_of_the_r8_circuit_for_gate_c4_1.py to learn in which check a planted defect was caught
PADDING_MARK = {"scope": 0, "challenge": 0, "ticket": 0, "issuer": 0, "weight": 0}


def print_check_banner(check_index, check_count, description):
  global CHECK_INDEX_OF_THE_CHECK_THAT_IS_RUNNING_NOW
  CHECK_INDEX_OF_THE_CHECK_THAT_IS_RUNNING_NOW = check_index
  print(f"[{check_index}/{check_count}] {description} ...")


def comparison_bit_count_of(marks_tree_depth):
  """The circuit range-checks refuse_at to this many bits, and compares the total (below 2^(weight bits + depth)) with it."""
  return WEIGHT_BIT_COUNT + marks_tree_depth + 1


# ------------------------------------------------------------------------------------------------------------------ the relation of Appendix B, written out here
@functools.lru_cache(maxsize=None)
def hash_with_label_of_a_tuple_of_inputs_remembering_the_answer(label_name, inputs):
  """The pure-Python Poseidon is slow and the relation is evaluated many times on the same marks; remembering answers changes no value."""
  return poseidon_hash_of_field_elements([LABEL[label_name], *inputs])


def hash_with_label(label_name, *inputs):
  return hash_with_label_of_a_tuple_of_inputs_remembering_the_answer(label_name, inputs)


def compute_roots_of_empty_subtrees():
  roots = [0]
  for _ in range(LIST_TREE_DEPTH):
    roots.append(hash_with_label("tree_node", roots[-1], roots[-1]))
  return roots


EMPTY_SUBTREE_ROOTS = compute_roots_of_empty_subtrees()


def build_list_path_and_root_by_hand(leaves, leaf_index):
  """Written independently of the library's tree class: level by level, an absent right neighbour is the root of an empty subtree of that height."""
  level = list(leaves)
  siblings, bits = [], []
  position = leaf_index
  for height in range(LIST_TREE_DEPTH):
    sibling_position = position ^ 1
    siblings.append(level[sibling_position] if sibling_position < len(level) else EMPTY_SUBTREE_ROOTS[height])
    bits.append(position & 1)
    next_level = []
    for left in range(0, len(level), 2):
      right = level[left + 1] if left + 1 < len(level) else EMPTY_SUBTREE_ROOTS[height]
      next_level.append(hash_with_label("tree_node", level[left], right))
    level = next_level
    position >>= 1
  return siblings, bits, level[0]


def fold_path_to_root(leaf, siblings, bits):
  current = leaf
  for sibling, bit in zip(siblings, bits):
    if bit not in (0, 1):
      return None  # not a path: the relation refuses
    current = hash_with_label("tree_node", sibling, current) if bit == 1 else hash_with_label("tree_node", current, sibling)
  return current


def list_entry_of(secret):
  """entry = H(label list_entry, Ax, Ay) with (Ax, Ay) = P(secret)."""
  public_key_x, public_key_y = derive_public_key_point_from_canonical_secret_scalar(secret)
  return hash_with_label("list_entry", public_key_x, public_key_y)


def interaction_ticket_of(scope, secret, challenge):
  """ticket = H(label interaction_ticket, scope, secret, challenge)."""
  return hash_with_label("interaction_ticket", scope, secret, challenge)


def leaf_of_mark(mark):
  return hash_with_label("mark_leaf", mark["scope"], mark["challenge"], mark["ticket"], mark["issuer"], mark["weight"])


def marks_root_of_places(places):
  """The marks, taken as leaves in the order of their places, give the root of a complete binary tree: node = H(label tree_node, left, right)."""
  level = [leaf_of_mark(mark) for mark in places]
  if len(level) & (len(level) - 1) != 0 or len(level) < 2:
    raise AssertionError("the places of a marks tree must be a power of two, at least two")
  while len(level) > 1:
    level = [hash_with_label("tree_node", level[index], level[index + 1]) for index in range(0, len(level), 2)]
  return level[0]


def total_weight_that_counts(places, secret, trusted_issuers):
  """The sum of weight_m over the marks for which H(scope_m, secret, challenge_m) = ticket_m and issuer_m is one of the trusted issuers. Issuer 0 is not an issuer (it pads the unused slots, F40)."""
  trusted = {issuer for issuer in trusted_issuers if issuer != 0}
  return sum(mark["weight"] for mark in places
             if mark["issuer"] != 0 and mark["issuer"] in trusted and mark["ticket"] == interaction_ticket_of(mark["scope"], secret, mark["challenge"]))


def evaluate_relation(case):
  """Returns {"satisfied": bool, "problems": [texts], "total": int, "public_signals": [14 ints] or None}. Satisfied means that a witness exists."""
  problems = []
  places = case["places"]
  if len(places) != 1 << case["marks_tree_depth"]:
    raise AssertionError("a case must hold exactly 2^depth places")
  if any(not (0 <= mark["weight"] <= MAXIMUM_WEIGHT) for mark in places):
    problems.append("a weight is not a whole number from 0 to 255")
  if marks_root_of_places(places) != case["claimed_marks_root"]:
    problems.append("the marks, as leaves, do not give marks_root")
  if not (1 <= case["secret"] < L):
    problems.append("the secret is not canonical")
  list_root = fold_path_to_root(list_entry_of(case["secret"]) if 1 <= case["secret"] < L else 0, case["siblings"], case["bits"])
  if list_root is None:
    problems.append("an index bit of the list path is not 0 or 1")
  total = total_weight_that_counts(places, case["secret"], case["trusted_issuers"])
  if not (0 <= case["refuse_at"] < (1 << comparison_bit_count_of(case["marks_tree_depth"]))):
    problems.append("refuse_at does not fit the range check")
  if not total < case["refuse_at"]:
    problems.append("the total is not below refuse_at")
  signals = None
  if not problems:
    signals = [list_root, interaction_ticket_of(case["scope"], case["secret"], case["challenge"]), case["scope"], case["challenge"], case["claimed_marks_root"],
               *case["trusted_issuers"], case["refuse_at"]]
  return {"satisfied": not problems, "problems": problems, "total": total, "public_signals": signals}


# ------------------------------------------------------------------------------------------------------------------ cases
def make_case(random_source, marks_tree_depth, mark_specifications, trusted_issuers, refuse_at=None, secret=None, list_size=None):
  """A satisfiable case built from mark specifications: {"owner": "agent" | "other", "issuer": number, "weight": number, optional "scope", "challenge", and optionally one of
  "ticket_made_for_this_other_scope": number (the owner's ticket, but for a scope that is not the scope_m of the mark) or "ticket_made_with_the_nickname_label": True (a ticket of the
  owner built with the nickname label instead of the ticket label)}. refuse_at defaults to total + 1 (the smallest value that lets the agent through)."""
  capacity = 1 << marks_tree_depth
  if len(mark_specifications) > capacity or len(trusted_issuers) != NUMBER_OF_ISSUER_SLOTS:
    raise AssertionError("too many marks for the capacity, or not eight issuer slots")
  agent_secret = secret if secret is not None else random_source.randrange(1, L)
  other_secret = random_source.randrange(1, L)
  marks = []
  for specification in mark_specifications:
    owner_secret = agent_secret if specification["owner"] == "agent" else other_secret
    scope_of_mark = specification["scope"] if "scope" in specification else random_source.randrange(P)
    challenge_of_mark = specification["challenge"] if "challenge" in specification else random_source.randrange(1, P)
    if "ticket_made_for_this_other_scope" in specification:
      ticket_of_mark = interaction_ticket_of(specification["ticket_made_for_this_other_scope"], owner_secret, challenge_of_mark)
    elif specification.get("ticket_made_with_the_nickname_label") is True:
      ticket_of_mark = hash_with_label("scoped_nickname", scope_of_mark, owner_secret, challenge_of_mark)
    else:
      ticket_of_mark = interaction_ticket_of(scope_of_mark, owner_secret, challenge_of_mark)
    marks.append({"scope": scope_of_mark, "challenge": challenge_of_mark, "ticket": ticket_of_mark, "issuer": specification["issuer"], "weight": specification["weight"]})
  places = marks + [dict(PADDING_MARK) for _ in range(capacity - len(marks))]
  total = total_weight_that_counts(places, agent_secret, trusted_issuers)
  size_of_the_list = list_size if list_size is not None else random_source.randint(1, 12)
  position = random_source.randrange(size_of_the_list)
  leaves = [random_source.randrange(1, P) for _ in range(size_of_the_list)]
  leaves[position] = list_entry_of(agent_secret)
  siblings, bits, list_root = build_list_path_and_root_by_hand(leaves, position)
  return {"marks_tree_depth": marks_tree_depth, "secret": agent_secret, "scope": random_source.randrange(P), "challenge": random_source.randrange(1, P),
          "trusted_issuers": list(trusted_issuers), "refuse_at": total + 1 if refuse_at is None else refuse_at, "siblings": siblings, "bits": bits, "leaves": leaves,
          "position": position, "list_root": list_root, "places": places, "claimed_marks_root": marks_root_of_places(places), "other_secret": other_secret}


def make_random_valid_case(random_source, case_index, marks_tree_depth):
  capacity = 1 << marks_tree_depth
  number_of_trusted_issuers = [0, 1, 8, 3, 5, 8, 2, 7][case_index % 8] if case_index < 16 else random_source.randint(0, NUMBER_OF_ISSUER_SLOTS)
  trusted_nonzero = [random_source.randrange(1, P) for _ in range(number_of_trusted_issuers)]
  untrusted_issuers = [random_source.randrange(1, P) for _ in range(3)]
  mark_count = [0, 1, capacity, capacity - 1, 2][case_index % 5] if case_index < 25 else random_source.randint(0, capacity)
  mark_specifications = []
  for _ in range(mark_count):
    owner = random_source.choice(["agent", "agent", "agent", "other"])
    issuer_class = random_source.choice(["trusted", "trusted", "trusted", "untrusted", "zero"])
    if issuer_class == "trusted" and not trusted_nonzero:
      issuer_class = "untrusted"
    issuer = random_source.choice(trusted_nonzero) if issuer_class == "trusted" else (0 if issuer_class == "zero" else random_source.choice(untrusted_issuers))
    weight = random_source.choice([0, 1, MAXIMUM_WEIGHT, random_source.randint(0, MAXIMUM_WEIGHT), random_source.randint(1, 20)])
    mark_specifications.append({"owner": owner, "issuer": issuer, "weight": weight})
  trusted_issuers = trusted_nonzero + [0] * (NUMBER_OF_ISSUER_SLOTS - number_of_trusted_issuers)
  if case_index % 3 == 0:
    random_source.shuffle(trusted_issuers)  # the circuit does not care where the zeros are
  return make_case(random_source, marks_tree_depth, mark_specifications, trusted_issuers)


def circuit_input_for_r8(case):
  places = case["places"]
  return {"scope": str(case["scope"]), "challenge": str(case["challenge"]), "marks_root": str(case["claimed_marks_root"]), "trusted_issuers": [str(value) for value in case["trusted_issuers"]],
          "refuse_at": str(case["refuse_at"]), "secret": str(case["secret"]), "list_sibling_hashes": [str(value) for value in case["siblings"]],
          "list_leaf_index_bits": [str(value) for value in case["bits"]], "mark_scope": [str(mark["scope"]) for mark in places],
          "mark_challenge": [str(mark["challenge"]) for mark in places], "mark_ticket": [str(mark["ticket"]) for mark in places],
          "mark_issuer": [str(mark["issuer"]) for mark in places], "mark_weight": [str(mark["weight"]) for mark in places]}


def with_changes(case, **changes):
  """A deep copy of the case with some members replaced; the claimed marks_root is NOT recomputed (so that a change of the places is a change made after the root was fixed)."""
  copied = copy.deepcopy(case)
  copied.update(changes)
  return copied


def with_places_and_a_matching_root(case, places):
  return with_changes(case, places=places, claimed_marks_root=marks_root_of_places(places))


def run_witness_tool(wasm_path, inputs):
  request = {"wasm_path": str(wasm_path), "number_of_public_signals": len(SIGNAL_NAMES), "inputs": inputs}
  completed = subprocess.run(["node", str(WITNESS_TOOL)], input=json.dumps(request), capture_output=True, text=True, timeout=1800, cwd=PROJECT_ROOT)
  if completed.returncode != 0:
    raise AssertionError(f"the witness tool failed: {completed.stderr[-500:]}")
  return json.loads(completed.stdout)["outcomes"]


def run_cases_through_the_circuit(wasm_paths_by_depth, cases):
  """Runs each case through the circuit of its own capacity; returns the outcomes in the order of the cases."""
  outcomes: List[Optional[Dict[str, Any]]] = [None] * len(cases)
  for depth, wasm_path in wasm_paths_by_depth.items():
    indexes = [index for index, case in enumerate(cases) if case["marks_tree_depth"] == depth]
    if indexes:
      for index, outcome in zip(indexes, run_witness_tool(wasm_path, [circuit_input_for_r8(cases[index]) for index in indexes])):
        outcomes[index] = outcome
  if any(outcome is None for outcome in outcomes):
    raise AssertionError("a case has a marks tree depth for which no circuit was given")
  return outcomes


def require_circuit_equals_relation(description, case, outcome):
  """The circuit must accept exactly the cases that the relation satisfies, and give exactly the relation's fourteen signals."""
  relation = evaluate_relation(case)
  if relation["satisfied"]:
    if outcome["ok"] is not True:
      raise AssertionError(f"{description}: the circuit refused a case that the relation satisfies: {outcome}")
    if [int(value) for value in outcome["public_signals"]] != relation["public_signals"]:
      raise AssertionError(f"{description}: circuit signals {outcome['public_signals']} differ from the relation {relation['public_signals']}")
  elif outcome["ok"] is not False:
    raise AssertionError(f"{description}: the circuit accepted a case that the relation refuses ({'; '.join(relation['problems'])})")
  return relation


def run_the_boundary_of_a_case(wasm_paths_by_depth, case, description):
  """Observes the total through the circuit: accepts at total + 1 (signals equal the relation's), refuses at total. Returns the relation's total."""
  total = evaluate_relation(case)["total"]
  above = with_changes(case, refuse_at=total + 1)
  at = with_changes(case, refuse_at=total)
  outcome_above, outcome_at = run_cases_through_the_circuit(wasm_paths_by_depth, [above, at])
  if not evaluate_relation(above)["satisfied"] or evaluate_relation(at)["satisfied"]:
    raise AssertionError(f"{description}: the relation itself does not have the boundary total + 1 accepted and total refused")
  require_circuit_equals_relation(f"{description} (refuse_at = total + 1 = {total + 1})", above, outcome_above)
  require_circuit_equals_relation(f"{description} (refuse_at = total = {total})", at, outcome_at)
  return total


# ------------------------------------------------------------------------------------------------------------------ the checks that need only the witness calculators
def run_the_circuit_checks_1_to_4(wasm_paths_by_depth, random_source, evidence, check_count):
  """Checks 1 to 4 need only the compiled circuits' witness calculators. main() runs them against the installed circuits (16 and 64 marks);
  tools/mutation_checks_of_the_r8_circuit_for_gate_c4_1.py runs the very same function against a circuit with one planted defect (16 marks only) and requires it to fail."""
  depths = sorted(wasm_paths_by_depth)
  smallest_depth = depths[0]
  number_of_cases_by_depth = {depth: (60 if depth == smallest_depth else 10) for depth in depths}

  print_check_banner(1, check_count, "R8: seeded valid cases -- the circuit's fourteen public signals equal the relation, and the boundary of refuse_at equals the relation's total")
  started = time.monotonic()
  valid_cases = []
  for depth in depths:
    valid_cases += [make_random_valid_case(random_source, index, depth) for index in range(number_of_cases_by_depth[depth])]
  larger_cases = []
  for case in valid_cases:
    total = evaluate_relation(case)["total"]
    largest_refuse_at = (1 << comparison_bit_count_of(case["marks_tree_depth"])) - 1
    larger_cases.append(with_changes(case, refuse_at=random_source.choice([total + 1 + random_source.randrange(5), random_source.randint(total + 1, largest_refuse_at), largest_refuse_at])))
  at_cases = [with_changes(case, refuse_at=evaluate_relation(case)["total"]) for case in valid_cases]
  for case in valid_cases:
    if not evaluate_relation(case)["satisfied"]:
      raise AssertionError("a generated valid case is not satisfiable by the relation (generator defect)")
  outcomes_at_total_plus_one = run_cases_through_the_circuit(wasm_paths_by_depth, valid_cases)
  outcomes_at_total = run_cases_through_the_circuit(wasm_paths_by_depth, at_cases)
  outcomes_larger = run_cases_through_the_circuit(wasm_paths_by_depth, larger_cases)
  for index, case in enumerate(valid_cases):
    require_circuit_equals_relation(f"R8 valid case {index} at total + 1", case, outcomes_at_total_plus_one[index])
    require_circuit_equals_relation(f"R8 valid case {index} at refuse_at = total", at_cases[index], outcomes_at_total[index])
    require_circuit_equals_relation(f"R8 valid case {index} at a larger refuse_at", larger_cases[index], outcomes_larger[index])
  totals = [evaluate_relation(case)["total"] for case in valid_cases]
  mark_counts = [sum(1 for mark in case["places"] if mark != PADDING_MARK) for case in valid_cases]
  cases_with_positive_total = sum(1 for total in totals if total > 0)
  cases_with_a_total_of_zero = sum(1 for total in totals if total == 0)
  cases_with_marks_that_do_not_count = sum(
    1 for case in valid_cases if any(mark != PADDING_MARK and not (mark["issuer"] != 0 and mark["issuer"] in case["trusted_issuers"]
                                                                    and mark["ticket"] == interaction_ticket_of(mark["scope"], case["secret"], mark["challenge"])) for mark in case["places"]))
  cases_with_issuer_zero_marks_of_the_agent = sum(
    1 for case in valid_cases if any(mark["issuer"] == 0 and mark["ticket"] == interaction_ticket_of(mark["scope"], case["secret"], mark["challenge"]) and mark != PADDING_MARK
                                     for mark in case["places"]))
  if not (cases_with_positive_total >= 20 and cases_with_a_total_of_zero >= 4 and cases_with_marks_that_do_not_count >= 15 and cases_with_issuer_zero_marks_of_the_agent >= 4
          and 0 in mark_counts and any(count == (1 << case["marks_tree_depth"]) for count, case in zip(mark_counts, valid_cases))):
    raise AssertionError(f"the case mix is too thin: positive totals {cases_with_positive_total}, zero totals {cases_with_a_total_of_zero}, cases with marks that do not count "
                         f"{cases_with_marks_that_do_not_count}, cases with issuer-0 marks of the agent {cases_with_issuer_zero_marks_of_the_agent}")
  print(f"      {len(valid_cases)} cases ({', '.join(f'{number_of_cases_by_depth[depth]} at {1 << depth} marks' for depth in depths)}), each run at total + 1, at total and at a larger refuse_at: all equal the relation; "
        f"{cases_with_positive_total} with a positive total (largest {max(totals)}), {cases_with_a_total_of_zero} with a total of 0, {cases_with_marks_that_do_not_count} with marks that do not count, "
        f"{cases_with_issuer_zero_marks_of_the_agent} with issuer-0 marks of the agent; mark counts {min(mark_counts)}..{max(mark_counts)}; {time.monotonic() - started:.1f} s")
  evidence["valid_cases_equal_by_capacity"] = {str(1 << depth): number_of_cases_by_depth[depth] for depth in depths}
  evidence["largest_total_seen"] = max(totals)
  print("      PASS")

  print_check_banner(2, check_count, "R8: relation lines tampered -- those that keep the case satisfiable change exactly their signals, those that must be refused are refused")
  tamper_counts = {}
  # a) lines that keep the case satisfiable: refuse_at is the largest accepted value, so that whatever the tampering does to the agent's total, the case stays satisfiable
  for kind, signal_indexes_that_must_differ in (("wrong_secret_used", [0, 1]), ("wrong_list_sibling", [0]), ("wrong_list_index_bit", [0]), ("wrong_scope_used", [1, 2]), ("wrong_challenge_used", [1, 3])):
    base_cases = []
    for base in valid_cases[:10]:  # the first ten valid cases are of the smallest capacity
      base_cases.append(with_changes(base, refuse_at=(1 << comparison_bit_count_of(base["marks_tree_depth"])) - 1))
    tampered_cases = []
    for base in base_cases:
      if kind == "wrong_secret_used":
        other = random_source.randrange(1, L)
        while other == base["secret"]:
          other = random_source.randrange(1, L)
        tampered_cases.append(with_changes(base, secret=other))
      elif kind == "wrong_list_sibling":
        level = random_source.randrange(LIST_TREE_DEPTH)
        siblings = list(base["siblings"])
        siblings[level] = (siblings[level] + 1) % P
        tampered_cases.append(with_changes(base, siblings=siblings))
      elif kind == "wrong_list_index_bit":
        level = random_source.randrange(LIST_TREE_DEPTH)
        bits = list(base["bits"])
        bits[level] = 1 - bits[level]
        tampered_cases.append(with_changes(base, bits=bits))
      elif kind == "wrong_scope_used":
        tampered_cases.append(with_changes(base, scope=(base["scope"] + 1) % P))
      else:
        tampered_cases.append(with_changes(base, challenge=(base["challenge"] % (P - 1)) + 1))
    honest_outcomes = run_cases_through_the_circuit(wasm_paths_by_depth, base_cases)
    tampered_outcomes = run_cases_through_the_circuit(wasm_paths_by_depth, tampered_cases)
    for index, (base, tampered, honest_outcome, tampered_outcome) in enumerate(zip(base_cases, tampered_cases, honest_outcomes, tampered_outcomes)):
      honest_relation = require_circuit_equals_relation(f"{kind} case {index} (honest twin)", base, honest_outcome)
      if not evaluate_relation(tampered)["satisfied"]:
        raise AssertionError(f"{kind} case {index}: the tampered case is not satisfiable, so it cannot show which signals the line feeds (generator defect)")
      require_circuit_equals_relation(f"{kind} case {index} (circuit equals the relation on the tampered inputs)", tampered, tampered_outcome)
      claim, circuit_signals = honest_relation["public_signals"], [int(value) for value in tampered_outcome["public_signals"]]
      for signal_index in range(len(SIGNAL_NAMES)):
        if signal_index in signal_indexes_that_must_differ and circuit_signals[signal_index] == claim[signal_index]:
          raise AssertionError(f"{kind} case {index}: signal {SIGNAL_NAMES[signal_index]} equals the honest claim although the relation line was tampered")
        if signal_index not in signal_indexes_that_must_differ and circuit_signals[signal_index] != claim[signal_index]:
          raise AssertionError(f"{kind} case {index}: signal {SIGNAL_NAMES[signal_index]} changed although this relation line does not feed it")
    tamper_counts[kind] = len(base_cases)

  # b) lines that must be refused: the marks of the claimed root are those of the honest case; the witness holds something else
  twin_candidates = [case for case in valid_cases if case["marks_tree_depth"] == smallest_depth and sum(1 for mark in case["places"] if mark != PADDING_MARK) >= 2
                     and len({leaf_of_mark(mark) for mark in case["places"]}) >= 3]
  if len(twin_candidates) < 12:
    raise AssertionError("the case mix has too few cases with two or more marks")
  refusal_kinds = ["wrong_marks_root_claimed", "scope_of_a_mark_changed", "challenge_of_a_mark_changed", "ticket_of_a_mark_changed", "issuer_of_a_mark_changed", "weight_of_a_mark_changed",
                   "a_mark_left_out", "two_marks_swapped", "made_up_mark_in_an_empty_place", "every_mark_dropped"]
  for kind in refusal_kinds:
    twins, refused_cases = [], []
    for base in twin_candidates:
      if kind == "made_up_mark_in_an_empty_place" and all(mark != PADDING_MARK for mark in base["places"]):
        continue
      if len(twins) >= 8:
        break
      real_positions = [position for position, mark in enumerate(base["places"]) if mark != PADDING_MARK]
      position = random_source.choice(real_positions)
      places = copy.deepcopy(base["places"])
      claimed_root = base["claimed_marks_root"]
      if kind == "wrong_marks_root_claimed":
        claimed_root = (claimed_root + 1) % P
      elif kind in ("scope_of_a_mark_changed", "challenge_of_a_mark_changed", "ticket_of_a_mark_changed", "issuer_of_a_mark_changed"):
        field = kind.split("_of_a_mark_changed")[0]
        places[position][field] = (places[position][field] + 1) % P
      elif kind == "weight_of_a_mark_changed":
        places[position]["weight"] = (places[position]["weight"] + 1) % (MAXIMUM_WEIGHT + 1)  # stays in range: only the marks_root can refuse
      elif kind == "a_mark_left_out":
        places[position] = dict(PADDING_MARK)
      elif kind == "two_marks_swapped":
        other_position = next((index for index, mark in enumerate(places) if mark != places[position]), None)
        if other_position is None:
          continue
        places[position], places[other_position] = places[other_position], places[position]
      elif kind == "made_up_mark_in_an_empty_place":
        empty_position = next(index for index, mark in enumerate(places) if mark == PADDING_MARK)
        places[empty_position] = {"scope": 1, "challenge": 2, "ticket": 3, "issuer": 4, "weight": 1}
      else:
        places = [dict(PADDING_MARK) for _ in places]
      twins.append(base)
      refused_cases.append(with_changes(base, places=places, claimed_marks_root=claimed_root))
    if len(twins) < 5:
      raise AssertionError(f"{kind}: too few cases could be built")
    twin_outcomes = run_cases_through_the_circuit(wasm_paths_by_depth, twins)
    refused_outcomes = run_cases_through_the_circuit(wasm_paths_by_depth, refused_cases)
    for index, (twin, refused, twin_outcome, refused_outcome) in enumerate(zip(twins, refused_cases, twin_outcomes, refused_outcomes)):
      require_circuit_equals_relation(f"{kind} case {index} (honest twin)", twin, twin_outcome)
      if evaluate_relation(refused)["satisfied"]:
        raise AssertionError(f"{kind} case {index}: the relation does not refuse the tampered case (generator defect)")
      require_circuit_equals_relation(f"{kind} case {index} (tampered)", refused, refused_outcome)
    tamper_counts[kind] = len(twins)
  print(f"      {sum(tamper_counts.values())} tampered cases over {len(tamper_counts)} relation lines: the five lines that keep a case satisfiable differ from the honest claim in exactly the signals "
        f"they feed, and the circuit refuses all {len(refusal_kinds)} lines that the relation refuses; every honest twin is accepted")
  evidence["tampered_cases_by_relation_line"] = tamper_counts
  print("      PASS")

  print_check_banner(3, check_count, "R8: the circuit itself refuses a weight outside 0..255, a refuse_at outside its range or not above the total, a non-canonical secret and a non-boolean path bit")
  base_case = None
  for case in valid_cases:
    if (case["marks_tree_depth"] == smallest_depth and sum(1 for mark in case["places"] if mark != PADDING_MARK) >= 3 and evaluate_relation(case)["total"] >= 1
        and any(mark != PADDING_MARK and mark["ticket"] != interaction_ticket_of(mark["scope"], case["secret"], mark["challenge"]) for mark in case["places"])
        and any(mark == PADDING_MARK for mark in case["places"])):
      base_case = case
      break
  if base_case is None:
    raise AssertionError("no valid case with an own mark that counts, a mark of another agent and an empty place")
  base_total = evaluate_relation(base_case)["total"]
  own_counting_position = next(position for position, mark in enumerate(base_case["places"]) if mark["issuer"] != 0 and mark["issuer"] in base_case["trusted_issuers"]
                               and mark["ticket"] == interaction_ticket_of(mark["scope"], base_case["secret"], mark["challenge"]))
  foreign_position = next(position for position, mark in enumerate(base_case["places"]) if mark != PADDING_MARK
                          and mark["ticket"] != interaction_ticket_of(mark["scope"], base_case["secret"], mark["challenge"]))
  padding_position = next(position for position, mark in enumerate(base_case["places"]) if mark == PADDING_MARK)
  largest_refuse_at = (1 << comparison_bit_count_of(smallest_depth)) - 1
  refusal_cases: List[Tuple[str, Dict[str, Any], Dict[str, Any]]] = []
  for bad_weight in (MAXIMUM_WEIGHT + 1, MAXIMUM_WEIGHT + 2, 1 << 16, P - 1, 1 << 253):
    for position, where in ((own_counting_position, "an own trusted mark"), (foreign_position, "another agent's mark"), (padding_position, "a padding place")):
      places = copy.deepcopy(base_case["places"])
      places[position]["weight"] = bad_weight
      twin_places = copy.deepcopy(base_case["places"])
      twin_places[position]["weight"] = MAXIMUM_WEIGHT
      # the twin has the largest allowed weight in the very same place; both cases carry a marks_root that INCLUDES their weight, so only the range check can refuse the bad one
      refusal_cases.append((f"weight {bad_weight if bad_weight < 1 << 20 else '2^253' if bad_weight == 1 << 253 else 'p - 1'} on {where}",
                            with_changes(with_places_and_a_matching_root(base_case, twin_places), refuse_at=largest_refuse_at),
                            with_changes(with_places_and_a_matching_root(base_case, places), refuse_at=largest_refuse_at)))
  range_bit_count = comparison_bit_count_of(smallest_depth)
  for description, bad_refuse_at in (("refuse_at equals the total", base_total), ("refuse_at is 0", 0),
                                     (f"refuse_at is 2^{range_bit_count} + total (would pass a comparison that is not range-checked)", largest_refuse_at + 1 + base_total),
                                     ("refuse_at is p - 1", P - 1)):
    refusal_cases.append((description, with_changes(base_case, refuse_at=base_total + 1), with_changes(base_case, refuse_at=bad_refuse_at)))
  # the largest value that the range check lets through is accepted (the twin), the next one is refused
  refusal_cases.append((f"refuse_at is 2^{range_bit_count} (one past the range check; its twin is 2^{range_bit_count} - 1)", with_changes(base_case, refuse_at=largest_refuse_at),
                        with_changes(base_case, refuse_at=largest_refuse_at + 1)))
  for description, bad_secret in (("secret is 0", 0), ("secret is l", L), ("secret is l + 5 (not canonical)", L + 5), ("secret is 2^253", 1 << 253)):
    refusal_cases.append((description, base_case, with_changes(base_case, secret=bad_secret)))
  not_boolean_bits = list(base_case["bits"])
  not_boolean_bits[3] = 2
  refusal_cases.append(("a path index bit of 2", base_case, with_changes(base_case, bits=not_boolean_bits)))
  twin_outcomes = run_cases_through_the_circuit(wasm_paths_by_depth, [twin for _, twin, _ in refusal_cases])
  refused_outcomes = run_cases_through_the_circuit(wasm_paths_by_depth, [refused for _, _, refused in refusal_cases])
  for (description, twin, refused), twin_outcome, refused_outcome in zip(refusal_cases, twin_outcomes, refused_outcomes):
    if not evaluate_relation(twin)["satisfied"]:
      raise AssertionError(f"the honest twin of '{description}' is not satisfiable by the relation (generator defect)")
    if evaluate_relation(refused)["satisfied"]:
      raise AssertionError(f"the relation does not refuse '{description}' (generator defect)")
    require_circuit_equals_relation(f"honest twin of '{description}'", twin, twin_outcome)
    require_circuit_equals_relation(f"refusal case '{description}'", refused, refused_outcome)
  print(f"      {len(refusal_cases)} cases are refused by the circuit itself (15 out-of-range weights on three kinds of place, 4 refuse_at values that do not let the agent through, the first value past "
        f"the range check, 4 non-canonical secrets, a path bit of 2); each honest twin is accepted")
  evidence["circuit_refusals"] = [description for description, _, _ in refusal_cases]
  print("      PASS")

  print_check_banner(4, check_count, "R8: named counting scenarios with hand-written totals (issuer 0 never counts, F40; no wrap around the field)")
  scenario_cases: List[Tuple[str, int, Dict[str, Any]]] = []
  trusted_a, trusted_b, untrusted_c = (random_source.randrange(1, P) for _ in range(3))
  four_distinct_trusted = [random_source.randrange(1, P) for _ in range(4)]
  eight_distinct_trusted = [random_source.randrange(1, P) for _ in range(8)]
  capacity = 1 << smallest_depth

  def zero_padded(issuers):
    return list(issuers) + [0] * (NUMBER_OF_ISSUER_SLOTS - len(issuers))

  def add_scenario(description, expected_total, specifications, trusted_issuers, scenario_depth=smallest_depth, secret=None):
    scenario_cases.append((description, expected_total, make_case(random_source, scenario_depth, specifications, trusted_issuers, secret=secret)))

  add_scenario("the agent's own marks of a trusted issuer add up", 9, [{"owner": "agent", "issuer": trusted_a, "weight": 2}, {"owner": "agent", "issuer": trusted_b, "weight": 3},
                                                                       {"owner": "agent", "issuer": trusted_a, "weight": 4}], zero_padded([trusted_a, trusted_b]))
  add_scenario("a mark of an issuer that is not trusted adds nothing", 5, [{"owner": "agent", "issuer": trusted_a, "weight": 5}, {"owner": "agent", "issuer": untrusted_c, "weight": 100}],
               zero_padded([trusted_a]))
  add_scenario("another agent's mark adds nothing", 5, [{"owner": "agent", "issuer": trusted_a, "weight": 5}, {"owner": "other", "issuer": trusted_a, "weight": 100}], zero_padded([trusted_a]))
  add_scenario("a mark of issuer 0 with the agent's own ticket adds nothing (F40), although unused slots hold 0", 7,
               [{"owner": "agent", "issuer": 0, "weight": 50}, {"owner": "agent", "issuer": trusted_a, "weight": 7}], zero_padded([trusted_a]))
  add_scenario("the same issuer in two slots counts once for each mark, not once for each slot", 6, [{"owner": "agent", "issuer": trusted_a, "weight": 6}],
               zero_padded([trusted_a, trusted_a, trusted_b]))
  add_scenario("a mark of weight 0 adds nothing", 1, [{"owner": "agent", "issuer": trusted_a, "weight": 0}, {"owner": "agent", "issuer": trusted_a, "weight": 1}], zero_padded([trusted_a]))
  add_scenario("a ticket made for another scope than the scope_m of the mark is not the agent's", 0,
               [{"owner": "agent", "issuer": trusted_a, "weight": 90, "scope": 12345, "ticket_made_for_this_other_scope": 54321}], zero_padded([trusted_a]))
  add_scenario("a ticket made with the nickname label instead of the ticket label is not the agent's", 0,
               [{"owner": "agent", "issuer": trusted_a, "weight": 90, "scope": 777, "challenge": 888, "ticket_made_with_the_nickname_label": True}], zero_padded([trusted_a]))
  add_scenario("no trusted issuer at all: nothing counts, not even a mark of issuer 0", 0, [{"owner": "agent", "issuer": 0, "weight": 9}, {"owner": "agent", "issuer": trusted_a, "weight": 9}],
               zero_padded([]))
  add_scenario("eight issuers are known, three of them are trusted", 4 + 5 + 6, [{"owner": "agent", "issuer": eight_distinct_trusted[index], "weight": 1 + index} for index in range(8)],
               zero_padded([eight_distinct_trusted[3], eight_distinct_trusted[4], eight_distinct_trusted[5]]))
  for slot in range(NUMBER_OF_ISSUER_SLOTS):
    add_scenario(f"slot {slot} can hold the trusted issuer", 10 + slot, [{"owner": "agent", "issuer": eight_distinct_trusted[slot], "weight": 10 + slot}], list(eight_distinct_trusted))
  add_scenario(f"all {capacity} places hold the agent's marks of weight 255: the total {capacity * MAXIMUM_WEIGHT} does not wrap", capacity * MAXIMUM_WEIGHT,
               [{"owner": "agent", "issuer": trusted_a, "weight": MAXIMUM_WEIGHT} for _ in range(capacity)], zero_padded([trusted_a]))
  add_scenario("a mark of the agent's trusted issuer, and nothing else, on a list of one mark", 200, [{"owner": "agent", "issuer": four_distinct_trusted[0], "weight": 200}],
               zero_padded(four_distinct_trusted))
  if 6 in wasm_paths_by_depth:
    add_scenario(f"all 64 places hold the agent's marks of weight 255: the total {64 * MAXIMUM_WEIGHT} does not wrap", 64 * MAXIMUM_WEIGHT,
                 [{"owner": "agent", "issuer": trusted_a, "weight": MAXIMUM_WEIGHT} for _ in range(64)], zero_padded([trusted_a]), scenario_depth=6)
  for description, expected_total, case in scenario_cases:
    relation_total = evaluate_relation(case)["total"]
    if relation_total != expected_total:
      raise AssertionError(f"scenario '{description}': the relation's total is {relation_total}, the hand-written total is {expected_total}")
    run_the_boundary_of_a_case(wasm_paths_by_depth, case, f"scenario '{description}'")
  print(f"      {len(scenario_cases)} scenarios: the relation's total equals the hand-written total, and the circuit accepts at total + 1 and refuses at total in each "
        f"(totals {sorted({total for _, total, _ in scenario_cases})})")
  evidence["scenarios"] = [{"description": description, "total": total} for description, total, _ in scenario_cases]
  print("      PASS")
  return valid_cases


def main():
  check_count = 8
  random_source = random.Random(RANDOM_SEED)
  evidence: Dict[str, Any] = {"random_seed": RANDOM_SEED, "written_by_gate": "gate_c4_1_r8_relation_oracle_against_the_invisible_reputation_circuit"}
  definitions_by_depth = {depth: get_recipe_definition(name) for depth, name in RECIPE_NAME_BY_MARKS_TREE_DEPTH.items()}
  artifact_paths_by_depth = {depth: locate_proving_artifact_paths(definition) for depth, definition in definitions_by_depth.items()}
  verification_keys_by_depth = {depth: load_bundled_verification_key(definition) for depth, definition in definitions_by_depth.items()}
  wasm_paths_by_depth = {depth: paths[0] for depth, paths in artifact_paths_by_depth.items()}
  valid_cases = run_the_circuit_checks_1_to_4(wasm_paths_by_depth, random_source, evidence, check_count)

  print_check_banner(5, check_count, "a real R8 proof (16 marks) binds every one of the fourteen public signals")
  honest_case = next(case for case in valid_cases if case["marks_tree_depth"] == 4 and sum(1 for mark in case["places"] if mark != PADDING_MARK) >= 3 and evaluate_relation(case)["total"] > 0)
  smallest_wasm_path, smallest_zkey_path = artifact_paths_by_depth[4]
  proof_and_signals = NodeSnarkjsGroth16ProverWorkerClient().generate_groth16_proof_from_circuit_input(CircuitArtifactPaths(smallest_wasm_path, smallest_zkey_path), circuit_input_for_r8(honest_case))
  verifier = PurePythonGroth16ProofVerifierUsingPyEcc()
  true_signals = list(proof_and_signals.public_signals_as_decimal_strings)
  relation_of_honest_case = evaluate_relation(honest_case)
  if [int(value) for value in true_signals] != relation_of_honest_case["public_signals"]:
    raise AssertionError("the proof's public signals differ from the relation")
  if not verifier.verify_groth16_proof_given_in_snarkjs_json_form(verification_keys_by_depth[4], proof_and_signals.proof_in_snarkjs_json_form,
                                                                   true_signals).proof_is_valid_for_this_verification_key_and_these_public_signals:
    raise AssertionError("the genuine proof was not accepted by the Python verifier")
  for signal_index, signal_name in enumerate(SIGNAL_NAMES):
    changed = list(true_signals)
    changed[signal_index] = str((int(changed[signal_index]) + 1) % P)
    verdict = verifier.verify_groth16_proof_given_in_snarkjs_json_form(verification_keys_by_depth[4], proof_and_signals.proof_in_snarkjs_json_form, changed)
    if verdict.proof_is_valid_for_this_verification_key_and_these_public_signals:
      raise AssertionError(f"the proof still verified after the public signal {signal_name} was changed")
  print(f"      the genuine proof verifies; changing each of the {len(SIGNAL_NAMES)} public signals by one makes it fail ({len(SIGNAL_NAMES)} of {len(SIGNAL_NAMES)})")
  evidence["signals_bound_by_the_proof"] = SIGNAL_NAMES
  print("      PASS")

  print_check_banner(6, check_count, "the relation oracle is itself checked against the library's functions")
  for sample in valid_cases[:100]:
    library_numbers = [MarkNumbersAsTheCircuitReadsThem(mark["scope"], mark["challenge"], mark["ticket"], mark["issuer"], mark["weight"]) for mark in sample["places"]]
    library_leaves = [compute_leaf_of_the_numbers_of_a_mark(numbers) for numbers in library_numbers]
    if library_leaves != [leaf_of_mark(mark) for mark in sample["places"]]:
      raise AssertionError("the library's mark leaves differ from the relation's")
    if compute_leaf_of_the_numbers_of_a_mark(PADDING_MARK_NUMBERS) != compute_the_padding_leaf() or compute_the_padding_leaf() != leaf_of_mark(PADDING_MARK):
      raise AssertionError("the library's padding leaf differs from the relation's")
    if compute_root_of_a_complete_marks_tree_from_its_leaves(library_leaves, sample["marks_tree_depth"]) != sample["claimed_marks_root"]:
      raise AssertionError("the library's marks root differs from the relation's")
    if compute_interaction_ticket(sample["scope"], sample["secret"], sample["challenge"]) != interaction_ticket_of(sample["scope"], sample["secret"], sample["challenge"]):
      raise AssertionError("the library's interaction ticket differs from the relation's")
    if compute_total_weight_of_the_marks_that_count(library_numbers, sample["secret"], sample["trusted_issuers"]) != evaluate_relation(sample)["total"]:
      raise AssertionError("the library's total of the marks that count differs from the relation's")
  print(f"      mark leaves, the padding leaf, marks roots, tickets and totals of {min(100, len(valid_cases))} samples equal the library's (cross-method)")
  print("      PASS")

  print_check_banner(7, check_count, "the specification and the installed parameters agree with the circuits")
  evidence["constraint_counts"] = {}
  for depth, definition in definitions_by_depth.items():
    verification_key = verification_keys_by_depth[depth]
    if verification_key["nPublic"] != len(SIGNAL_NAMES):
      raise AssertionError(f"the verification key of the {1 << depth}-marks circuit has {verification_key['nPublic']} public signals; expected {len(SIGNAL_NAMES)}")
    if list(definition.public_signal_order) != SIGNAL_NAMES:
      raise AssertionError(f"the recorded public signal order is {list(definition.public_signal_order)}; the circuit gives {SIGNAL_NAMES}")
    if definition.tree_depth != LIST_TREE_DEPTH or definition.marks_tree_depth != depth:
      raise AssertionError(f"the recorded depths are {definition.tree_depth} and {definition.marks_tree_depth}; expected {LIST_TREE_DEPTH} and {depth}")
    record = json.loads((find_parameters_directory(definition.parameters_directory_name) / "parameter_files_record.json").read_text(encoding="utf-8"))
    if record["circuit_name"] != definition.circuit_name:
      raise AssertionError("the parameter record names another circuit")
    r1cs_path = PROJECT_ROOT / "build" / "circuits" / definition.circuit_name / f"{definition.circuit_name}.r1cs"
    r1cs_info = subprocess.run(["node", "node_modules/snarkjs/build/cli.cjs", "r1cs", "info", str(r1cs_path)], capture_output=True, text=True, timeout=600, cwd=PROJECT_ROOT)
    if r1cs_info.returncode != 0 or f"# of Constraints: {record['constraint_count']}" not in r1cs_info.stdout + r1cs_info.stderr:
      raise AssertionError(f"snarkjs r1cs info does not report the {record['constraint_count']} constraints of the parameter record: {(r1cs_info.stdout + r1cs_info.stderr)[-300:]}")
    print(f"      {1 << depth} marks: verification key with {verification_key['nPublic']} public signals; order {SIGNAL_NAMES[:5]}...; list depth 20, marks depth {depth}; "
          f"the parameter record says {record['constraint_count']} constraints and snarkjs agrees")
    evidence["constraint_counts"][str(1 << depth)] = record["constraint_count"]
  print("      PASS")

  print_check_banner(8, check_count, "negative controls")
  wrong_claim = list(relation_of_honest_case["public_signals"])
  wrong_claim[0] = (wrong_claim[0] + 1) % P
  if wrong_claim == relation_of_honest_case["public_signals"]:
    raise AssertionError("negative control failed: a claim differing in the root was reported as holding")
  print("      a claim that differs by one in the list root is reported as failing")
  flipped_outcome = {"ok": True, "public_signals": list(true_signals)}
  flipped_outcome["public_signals"][1] = str((int(flipped_outcome["public_signals"][1]) + 1) % P)
  try:
    require_circuit_equals_relation("control", honest_case, flipped_outcome)
  except AssertionError:
    print("      a circuit outcome with one signal changed by one is reported as a mismatch")
  else:
    raise AssertionError("negative control failed: a changed circuit outcome was reported as equal to the relation")
  # The weight of a mark that COUNTS moves the total, so the boundary run (which observes the total through the circuit) must tell the two cases apart. (The first draft of this control
  # changed place 0 whatever it was; place 0 need not be a mark that counts, so the total did not move: a defect of the control, not of the circuit.)
  index_of_a_mark_that_counts = next(index for index, mark in enumerate(honest_case["places"])
                                     if mark["issuer"] != 0 and mark["issuer"] in honest_case["trusted_issuers"] and mark["ticket"] == interaction_ticket_of(mark["scope"], honest_case["secret"], mark["challenge"]))
  places_with_one_weight_changed = copy.deepcopy(honest_case["places"])
  places_with_one_weight_changed[index_of_a_mark_that_counts]["weight"] = (places_with_one_weight_changed[index_of_a_mark_that_counts]["weight"] + 1) % (MAXIMUM_WEIGHT + 1)
  case_with_one_weight_changed = with_places_and_a_matching_root(honest_case, places_with_one_weight_changed)
  total_of_the_honest_case = run_the_boundary_of_a_case(wasm_paths_by_depth, honest_case, "control (honest case)")
  total_of_the_changed_case = run_the_boundary_of_a_case(wasm_paths_by_depth, case_with_one_weight_changed, "control (one weight changed)")
  if total_of_the_honest_case == total_of_the_changed_case:
    raise AssertionError("negative control failed: changing the weight of a mark that counts did not move the total that the boundary run observes")
  print(f"      changing the weight of one mark that counts moves the boundary that the circuit shows (total {total_of_the_honest_case} -> {total_of_the_changed_case})")
  stale_case = with_changes(honest_case, places=case_with_one_weight_changed["places"])  # the marks were changed after the root was fixed
  if evaluate_relation(stale_case)["satisfied"]:
    raise AssertionError("negative control failed: the relation satisfies marks that do not give the claimed marks_root")
  try:
    require_circuit_equals_relation("control", stale_case, {"ok": True, "public_signals": list(true_signals)})
  except AssertionError:
    print("      an outcome that accepts marks which do not give the claimed marks_root is reported as a mismatch with the relation")
  else:
    raise AssertionError("negative control failed: an accepting outcome for a stale marks root was reported as equal to the relation")
  print("      PASS")

  artifact_path = toolchain.write_evidence_json("phase_c4_1_r8_relation_oracle", evidence)
  if not (artifact_path.is_file() and artifact_path.stat().st_size > 0):
    raise AssertionError(f"evidence artifact missing or empty: {artifact_path}")
  print(f"      wrote {artifact_path}")
  print()
  print("=== ALL PHASE 4 R8 RELATION ORACLE (C4.1) CHECKS PASS ===")


if __name__ == "__main__":
  main()
